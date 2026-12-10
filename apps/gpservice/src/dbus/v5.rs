//! `GPService1`, wire protocol 5, as GP Client 1.6.1 uses it: the same
//! members, errors and JSON as 1.6.1, over the one attempt state.

use std::sync::Arc;

use gp_protocol::v5::{ConnectAuthRequest, ConnectRequest, ProbeRequest};
use log::warn;
use serde::de::DeserializeOwned;
use zbus::fdo;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;

use super::{Active, Core, IN_USE, INTERFACE_V5, Interface, NotStarted, OBJ_PATH, RESTARTING, Refused, v5_json};
use crate::attempt::{AttemptInput, Request, TEARDOWN_LIMIT, V5Answer};
use crate::compat_v5;
use crate::guard::{self, Caller, Rejection, Vetted};
use crate::legacy::LegacyInput;

pub(crate) struct Service1 {
  core: Arc<Core>,
}

impl Service1 {
  pub(crate) fn new(core: Arc<Core>) -> Self {
    Self { core }
  }

  async fn admit(&self, header: &Header<'_>) -> fdo::Result<(Caller, Active)> {
    self
      .core
      .admit(header, Interface::V5)
      .await
      .map_err(|refused| match refused {
        Refused::Denied => denied(),
        Refused::Closing => fdo::Error::Failed(RESTARTING.into()),
      })
  }

  fn check_control(&self, caller: Caller, what: &str) -> fdo::Result<()> {
    if self.core.controls(caller) {
      Ok(())
    } else {
      Err(in_use(caller, what))
    }
  }

  async fn vet<T: Send + 'static>(
    &self,
    caller: Caller,
    check: impl FnOnce() -> Result<T, Rejection> + Send + 'static,
  ) -> fdo::Result<T> {
    self
      .core
      .vet(check)
      .await
      .ok_or_else(|| fdo::Error::Failed("request check failed".into()))?
      .map_err(|err| rejected(caller, &err))
  }

  /// Start the attempt. A connect sent right after a disconnect, while the
  /// cancelled attempt still tears down, starts once that ends, as 1.6.1
  /// served it. While an attempt runs, the caller's connect does nothing and
  /// the caller gets the current state again, as 1.6.1 did.
  async fn start(&self, header: &Header<'_>, caller: Caller, input: AttemptInput) -> fdo::Result<()> {
    if self.core.controls(caller) {
      self.core.machine.torn_down(TEARDOWN_LIMIT).await;
    }
    match self.core.start(header, caller, input) {
      Ok(_) => Ok(()),
      Err(NotStarted::InUse) => Err(in_use(caller, "a connect")),
      Err(NotStarted::Busy) => {
        warn!("An attempt is running; ignoring the connect request");
        if let (Some(sender), Some(conn)) = (header.sender(), self.core.conn.get()) {
          let state = v5_json(&self.core.visible(Some(caller)));
          let sent = conn
            .emit_signal(
              Some(sender.clone()),
              OBJ_PATH,
              INTERFACE_V5,
              "VpnStateChanged",
              &(state,),
            )
            .await;
          if let Err(err) = sent {
            warn!("Failed to send VpnStateChanged to {sender}: {err}");
          }
        }
        Ok(())
      }
    }
  }
}

fn denied() -> fdo::Error {
  fdo::Error::AccessDenied("not authorised to manage the VPN".into())
}

/// The refusal of `what` from `caller` while another user uses the VPN.
fn in_use(caller: Caller, what: &str) -> fdo::Error {
  warn!(
    "refused {what} from uid {} while another user's connection or probe is in progress",
    caller.uid
  );
  fdo::Error::Failed(IN_USE.into())
}

fn parse<T: DeserializeOwned>(request: &str, kind: &str) -> fdo::Result<T> {
  serde_json::from_str(request).map_err(|e| fdo::Error::InvalidArgs(format!("invalid {kind}: {e}")))
}

/// The caller gets the rejection's message; the cause, which can name what
/// root sees, stays in the service log.
fn rejected(caller: Caller, err: &Rejection) -> fdo::Error {
  warn!("rejected a request from uid {}: {}", caller.uid, err.logged());
  fdo::Error::InvalidArgs(err.to_string())
}

#[zbus::interface(name = "io.github.techneut92.GPService1")]
impl Service1 {
  /// Start a connection with a gateway cookie. `request` is the JSON
  /// `ConnectRequest` ({info, args}).
  pub(crate) async fn connect(&self, #[zbus(header)] header: Header<'_>, request: String) -> fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    let request: ConnectRequest = parse(&request, "ConnectRequest")?;
    let (request, vetted) = self.vet(caller, move || Vetted::connect(request, caller)).await?;
    let info = request.info();
    let input = AttemptInput {
      request: Request::GatewayCookie {
        portal: info.portal().to_string(),
        gateway: compat_v5::gateway(info.gateway()),
        gateways: info.gateways().iter().map(compat_v5::gateway).collect(),
      },
      flags: crate::attempt::AttemptFlags { v5: true },
      caller,
      legacy: Some(LegacyInput::Cookie(Box::new(request), vetted)),
    };
    self.start(&header, caller, input).await
  }

  pub(crate) async fn disconnect(&self, #[zbus(header)] header: Header<'_>) -> fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    if self.core.disconnect(&header, caller).await {
      Ok(())
    } else {
      Err(in_use(caller, "a disconnect"))
    }
  }

  /// Run prelogin and return the required auth as a JSON `ProbeReply`. The
  /// prelogin runs as root with the caller's credentials, so it is gated
  /// and vetted like a connect, and refused like one while another user
  /// uses the VPN.
  pub(crate) async fn probe(&self, #[zbus(header)] header: Header<'_>, request: String) -> fdo::Result<String> {
    let (caller, _active) = self.admit(&header).await?;
    let probing = self.core.start_probe(caller).ok_or_else(|| in_use(caller, "a probe"))?;
    let request: ProbeRequest = parse(&request, "ProbeRequest")?;
    let (request, vetted) = self
      .vet(caller, move || {
        Vetted::probe(&request, caller).map(|vetted| (request, vetted))
      })
      .await?;
    let reply = self
      .core
      .tokio
      .spawn(crate::auth_flow::probe(request, vetted, probing))
      .await
      .map_err(|e| fdo::Error::Failed(format!("probe task failed: {e}")))?;
    serde_json::to_string(&reply).map_err(|e| fdo::Error::Failed(e.to_string()))
  }

  /// Sign in with a captured credential and start the tunnel. Progress
  /// arrives as `VpnStateChanged`.
  pub(crate) async fn connect_auth(&self, #[zbus(header)] header: Header<'_>, request: String) -> fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    let request: ConnectAuthRequest = parse(&request, "ConnectAuthRequest")?;
    let (request, vetted) = self
      .vet(caller, move || {
        Vetted::connect_auth(&request, caller).map(|vetted| (request, vetted))
      })
      .await?;
    let (converted, flags) = compat_v5::request(&request, &vetted).map_err(|err| {
      warn!("rejected a request from uid {}: {err}", caller.uid);
      fdo::Error::InvalidArgs(err.to_string())
    })?;
    let input = AttemptInput {
      request: Request::SignIn(Box::new(converted)),
      flags,
      caller,
      legacy: Some(LegacyInput::SignIn(Box::new(request), vetted)),
    };
    self.start(&header, caller, input).await
  }

  /// Answer the MFA challenge with the one-time code; without one, nothing
  /// happens.
  pub(crate) async fn submit_mfa(&self, #[zbus(header)] header: Header<'_>, code: String) -> fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    self.check_control(caller, "an MFA code")?;
    let _ = self.core.machine.answer_v5(V5Answer::Mfa(code));
    Ok(())
  }

  /// Answer the gateway choice with the address of an offered gateway.
  pub(crate) async fn select_gateway(&self, #[zbus(header)] header: Header<'_>, gateway: String) -> fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    self.check_control(caller, "a gateway choice")?;
    guard::plain("chosen gateway", &gateway).map_err(|err| rejected(caller, &err))?;
    self
      .core
      .machine
      .answer_v5(V5Answer::Gateway(gateway))
      .map_err(|_| fdo::Error::InvalidArgs("The chosen gateway is not one the portal offered".into()))
  }

  /// GP codes come from the user's authenticator, so there is nothing to
  /// send again; kept so the GUI's "resend" has an endpoint.
  pub(crate) async fn resend_mfa(&self, #[zbus(header)] header: Header<'_>) -> fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    self.check_control(caller, "an MFA resend")
  }

  /// The state as JSON, as `VpnStateChanged` carries it. A caller who does
  /// not see the attempt gets the disconnected state.
  pub(crate) async fn status(&self, #[zbus(header)] header: Header<'_>) -> fdo::Result<String> {
    let (caller, _active) = self.admit(&header).await?;
    Ok(v5_json(&self.core.visible(Some(caller))))
  }

  /// For the package upgrade hook (`gpservice --stop-idle`), root only: exit
  /// now if nothing uses the service, and tell whether it does. Not a call
  /// of its own: it neither counts as activity nor receives state.
  pub(crate) async fn stop_if_idle(&self, #[zbus(header)] header: Header<'_>) -> fdo::Result<bool> {
    let caller = self.core.gate.admit(&header).await.map_err(|_| denied())?;
    self
      .core
      .stop_if_idle(caller)
      .ok_or_else(|| fdo::Error::AccessDenied("only root may stop the service".into()))
  }

  #[zbus(signal)]
  pub(crate) async fn vpn_state_changed(emitter: &SignalEmitter<'_>, state: String) -> zbus::Result<()>;
}
