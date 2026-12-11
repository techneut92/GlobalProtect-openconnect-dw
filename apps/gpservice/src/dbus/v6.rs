//! `GPService2`, wire protocol 6 (design 3.3): JSON in `s` arguments, typed
//! errors under `io.github.techneut92.GPService2.Error`.

use std::sync::Arc;

use gp_protocol::{AuthCredential, ConnectAuthRequest, ProbeRequest, PromptAnswer};
use log::warn;
use serde::de::DeserializeOwned;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;

use super::{Active, Core, IN_USE, Interface, NotStarted, RESTARTING, Refused, state_json};
use crate::attempt::{AnswerError, AttemptFlags, AttemptInput, ExtendError, Request};
use crate::cli::VERSION;
use crate::guard::{self, Caller, Refusal};

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "io.github.techneut92.GPService2.Error")]
pub(crate) enum V6Error {
  #[zbus(error)]
  ZBus(zbus::Error),
  NotAuthorized(String),
  Busy(String),
  NotController(String),
  StalePrompt(String),
  InvalidRequest(String),
  /// The description is the `Failure` JSON.
  Rejected(String),
  NotConnected(String),
  NotAllowed(String),
}

type Result<T> = std::result::Result<T, V6Error>;

pub(crate) struct Service2 {
  core: Arc<Core>,
}

impl Service2 {
  pub(crate) fn new(core: Arc<Core>) -> Self {
    Self { core }
  }

  async fn admit(&self, header: &Header<'_>) -> Result<(Caller, Active)> {
    self
      .core
      .admit(header, Interface::V6)
      .await
      .map_err(|refused| match refused {
        Refused::Denied => V6Error::NotAuthorized("Not authorised to manage the VPN".into()),
        Refused::Closing => V6Error::Busy(RESTARTING.into()),
      })
  }

  fn controller(&self, header: &Header<'_>, attempt: Option<u64>) -> Result<()> {
    if self.core.is_controller(header, attempt) {
      Ok(())
    } else {
      Err(V6Error::NotController(
        "Only the caller that started the attempt may do this".into(),
      ))
    }
  }
}

fn parse<T: DeserializeOwned>(request: &str, kind: &str) -> Result<T> {
  serde_json::from_str(request).map_err(|e| {
    V6Error::InvalidRequest(format!(
      "invalid {kind}: {:?} at line {} column {}",
      e.classify(),
      e.line(),
      e.column()
    ))
  })
}

fn refused(refusal: Refusal) -> V6Error {
  match refusal {
    Refusal::Rejected(failure) => V6Error::Rejected(serde_json::to_string(&failure).unwrap_or_default()),
    Refusal::Invalid(message) => V6Error::InvalidRequest(message),
  }
}

fn in_use() -> V6Error {
  V6Error::Busy(IN_USE.into())
}

fn json<T: serde::Serialize>(value: &T) -> Result<String> {
  serde_json::to_string(value).map_err(|e| V6Error::ZBus(zbus::Error::Failure(e.to_string())))
}

/// Refuse an answer with a control character in what reaches a server.
fn plain_answer(answer: &PromptAnswer) -> std::result::Result<(), guard::Rejection> {
  match answer {
    PromptAnswer::Gateway { address } => guard::plain("gateway", address),
    PromptAnswer::Credential {
      credential: AuthCredential::Password { username, .. } | AuthCredential::Saml { username, .. },
    } => guard::plain("username", username),
    _ => Ok(()),
  }
}

#[zbus::interface(name = "io.github.techneut92.GPService2")]
impl Service2 {
  /// Prelogin only: what the server asks for. Never changes the state.
  pub(crate) async fn probe(&self, #[zbus(header)] header: Header<'_>, request: String) -> Result<String> {
    let (caller, _active) = self.admit(&header).await?;
    let request: ProbeRequest = parse(&request, "ProbeRequest")?;
    let probing = self.core.start_probe(caller).ok_or_else(in_use)?;
    let target = self
      .core
      .vet(move || guard::vet_target(&request.target, caller).map(|()| request.target))
      .await
      .ok_or_else(|| V6Error::ZBus(zbus::Error::Failure("request check failed".into())))?
      .map_err(refused)?;
    let reply = self
      .core
      .tokio
      .spawn(crate::auth_flow::probe_target(target, caller, probing))
      .await
      .map_err(|e| V6Error::ZBus(zbus::Error::Failure(format!("probe task failed: {e}"))))?;
    json(&reply)
  }

  /// Start an attempt; the caller becomes its controller.
  pub(crate) async fn connect_auth(&self, #[zbus(header)] header: Header<'_>, request: String) -> Result<u64> {
    let (caller, _active) = self.admit(&header).await?;
    let request: ConnectAuthRequest = parse(&request, "ConnectAuthRequest")?;
    if self.core.machine.active() {
      return Err(V6Error::Busy("An attempt is running".into()));
    }
    let request = self
      .core
      .vet(move || {
        let mut request = request;
        guard::vet_sign_in(&mut request, caller).map(|()| request)
      })
      .await
      .ok_or_else(|| V6Error::ZBus(zbus::Error::Failure("request check failed".into())))?
      .map_err(refused)?;
    let input = AttemptInput {
      request: Request::SignIn(Box::new(request)),
      flags: AttemptFlags::default(),
      caller,
      legacy: None,
    };
    self.core.start(&header, caller, input).map_err(|not| match not {
      NotStarted::InUse => in_use(),
      NotStarted::Busy => V6Error::Busy("An attempt is running".into()),
    })
  }

  /// End the attempt: `user` from its controller, `externalRequest` from
  /// anyone else. Without an attempt, nothing happens.
  pub(crate) async fn disconnect(&self, #[zbus(header)] header: Header<'_>) -> Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    if self.core.disconnect(&header, caller).await {
      Ok(())
    } else {
      Err(V6Error::NotController(IN_USE.into()))
    }
  }

  pub(crate) async fn answer(&self, #[zbus(header)] header: Header<'_>, prompt_id: u64, answer: String) -> Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    self.controller(&header, None)?;
    let answer: PromptAnswer = parse(&answer, "PromptAnswer")?;
    plain_answer(&answer).map_err(|err| {
      warn!("rejected an answer from uid {}: {}", caller.uid, err.logged());
      V6Error::InvalidRequest(err.to_string())
    })?;
    self.core.machine.answer(prompt_id, answer).map_err(|err| match err {
      AnswerError::Stale => V6Error::StalePrompt(format!("Prompt {prompt_id} is not the current one")),
      AnswerError::Invalid => V6Error::InvalidRequest(format!("The answer does not fit prompt {prompt_id}")),
    })
  }

  pub(crate) async fn extend_session(&self, #[zbus(header)] header: Header<'_>) -> Result<()> {
    let (_caller, _active) = self.admit(&header).await?;
    self.controller(&header, None)?;
    self.core.machine.extend().map_err(|err| match err {
      ExtendError::NotConnected => V6Error::NotConnected("No tunnel is up".into()),
      ExtendError::NotAllowed => V6Error::NotAllowed("The portal does not allow extending this session".into()),
      ExtendError::Busy => V6Error::Busy("An extension is running".into()),
    })
  }

  /// The portal cookies `attempt` was issued, once: JSON `SavedSignIn` or
  /// `null`.
  pub(crate) async fn take_issued_sign_in(&self, #[zbus(header)] header: Header<'_>, attempt: u64) -> Result<String> {
    let (_caller, _active) = self.admit(&header).await?;
    self.controller(&header, Some(attempt))?;
    json(&self.core.machine.take_issued(attempt))
  }

  /// The full prompt of the current `authRequired`, as JSON `AuthPrompt`.
  pub(crate) async fn prompt_details(&self, #[zbus(header)] header: Header<'_>, prompt_id: u64) -> Result<String> {
    let (_caller, _active) = self.admit(&header).await?;
    self.controller(&header, None)?;
    let prompt = self
      .core
      .machine
      .prompt_details(prompt_id)
      .map_err(|_| V6Error::StalePrompt(format!("Prompt {prompt_id} is not the current one")))?;
    json(&prompt)
  }

  /// The state as JSON `ServiceState`. Another user's attempt is not shown.
  pub(crate) async fn state(&self, #[zbus(header)] header: Header<'_>) -> Result<String> {
    let caller = self.core.identify(&header, Interface::V6).await;
    Ok(state_json(&self.core.visible(caller)))
  }

  /// The tunnel's counters as JSON, `null` unless connected or reconnecting.
  pub(crate) async fn statistics(&self, #[zbus(header)] header: Header<'_>) -> Result<String> {
    let caller = self.core.gate.identify(&header).await.ok();
    let sees = caller.is_some_and(|caller| self.core.clients().sees(caller.uid));
    let statistics = if sees {
      let machine = self.core.machine.clone();
      self
        .core
        .tokio
        .spawn_blocking(move || machine.statistics())
        .await
        .ok()
        .flatten()
    } else {
      None
    };
    json(&statistics)
  }

  /// The vpnc-scripts a request may name.
  pub(crate) async fn vpnc_scripts(&self) -> Result<Vec<String>> {
    self
      .core
      .vet(|| Ok::<_, ()>(guard::vpnc_scripts()))
      .await
      .and_then(|scripts| scripts.ok())
      .ok_or_else(|| V6Error::ZBus(zbus::Error::Failure("listing the scripts failed".into())))
  }

  #[zbus(property(emits_changed_signal = "const"))]
  pub(crate) fn protocol_range(&self) -> (u32, u32) {
    (gp_protocol::v5::PROTOCOL_MIN, gp_protocol::PROTOCOL_MAX)
  }

  #[zbus(property(emits_changed_signal = "const"))]
  pub(crate) fn version(&self) -> String {
    VERSION.to_string()
  }

  #[zbus(signal)]
  pub(crate) async fn state_changed(emitter: &SignalEmitter<'_>, state: &str) -> zbus::Result<()>;
}
