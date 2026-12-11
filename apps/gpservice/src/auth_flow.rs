//! The sign-in (design 3.7, 3.8): prelogin, portal config, the gateway modes
//! and failover, the gateway's own sign-in when it cannot take or refuses the
//! portal cookie, saved sign-ins and MFA, up to an issued gateway session; and
//! the probes of both interfaces.
//!
//! The runner drops a sign-in when its attempt is cancelled. Every issued
//! session is held by a [`Ticket`] from the moment the login returns it, and
//! a login the runner drops while its request is out is logged out by gpapi,
//! which sends it from a task of its own. Both run on the service's runtime,
//! which outlives every login.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use futures::future::BoxFuture;
use gp_protocol::v5;
use gp_protocol::{
  AuthCredential, AuthPrompt, AuthStep, ClientOs as WireOs, ConnectAuthRequest, Failure, FailureKind,
  Gateway as WireGateway, GatewayMode, GatewayTry, ProbeReply, SamlMethod, SavedSignIn, Secret, SessionInfo, SignInUse,
  SkipReason, SkippedGateway, SsoMode, Target,
};
use gpapi::auth::SamlAuthData;
use gpapi::credential::{AuthCookieCredential, Credential, EMPTY_PORTAL_COOKIE, PasswordCredential};
use gpapi::error::{ServerTlsErrorKind, TokenError};
use gpapi::gateway::{Gateway, GatewayLogin, GatewayLoginContext, GatewaySelection, gateway_login};
use gpapi::gp_params::{ClientOs, GpParams};
use gpapi::portal::{
  PortalConfig, PortalConfigResult, Prelogin, PreloginBrowserMode, SamlMethod as PreloginSamlMethod,
  can_use_external_browser, prelogin, retrieve_config,
};
use gpapi::utils::host_utils;
use log::{info, warn};
use tokio::sync::oneshot;

use crate::attempt::{Attempt, AttemptInput, AuthAnswer, AuthFlow, GatewayChoice, Request, Signed};
use crate::client_identity::ClientIdentity;
use crate::compat_v5;
use crate::dbus::Probing;
use crate::failure;
use crate::gateway_sessions::Ticket;
use crate::guard::{Caller, Vetted};
use crate::session_runtime::SessionRuntime;
use crate::vpn_task::{TunnelSession, TunnelSpec};

/// How long a v5 probe may take, so neither a server that never answers nor
/// a token that stops responding keeps the call or another user's connect
/// waiting.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a v6 probe may take, within the D-Bus call timeout.
const PROBE_LIMIT: Duration = Duration::from_secs(20);
/// The probe threads that may run at once, ones stuck in a token call past
/// their limit included.
const MAX_PROBES: usize = 4;
static PROBES: ProbeSlots = ProbeSlots::new(MAX_PROBES);

/// The running probe threads, of which there may be at most `max`: one stuck
/// in a token call holds its thread until the call returns, so they must not
/// pile up.
pub(crate) struct ProbeSlots {
  running: AtomicUsize,
  max: usize,
}

impl ProbeSlots {
  pub(crate) const fn new(max: usize) -> Self {
    Self {
      running: AtomicUsize::new(0),
      max,
    }
  }

  fn take(&'static self) -> Option<ProbeSlot> {
    self
      .running
      .try_update(Ordering::AcqRel, Ordering::Acquire, |running| {
        (running < self.max).then_some(running + 1)
      })
      .ok()
      .map(|_| ProbeSlot(self))
  }
}

/// A probe thread counted in its [`ProbeSlots`] until it drops.
struct ProbeSlot(&'static ProbeSlots);

impl Drop for ProbeSlot {
  fn drop(&mut self) {
    self.0.running.fetch_sub(1, Ordering::AcqRel);
  }
}

/// The reply of a probe that did not run to its end.
pub(crate) trait ProbeFailed: Send + 'static {
  fn probe_failed(kind: FailureKind, message: String, server: &str) -> Self;
}

impl ProbeFailed for v5::ProbeReply {
  fn probe_failed(_kind: FailureKind, message: String, _server: &str) -> Self {
    v5::ProbeReply::Error {
      message,
      cert_needed: false,
    }
  }
}

impl ProbeFailed for ProbeReply {
  fn probe_failed(kind: FailureKind, message: String, server: &str) -> Self {
    ProbeReply::Error {
      failure: failure::of(kind, &message, Some(server)),
    }
  }
}

/// The v5 `Probe`: the 1.6.1 prelogin, within [`PROBE_TIMEOUT`]. `probing`
/// goes with the probe's thread, which a blocking token call can keep past
/// the reply.
pub(crate) async fn probe(req: v5::ProbeRequest, vetted: Vetted, probing: Probing) -> v5::ProbeReply {
  let server = req.server.clone();
  probe_within(&PROBES, PROBE_TIMEOUT, &server, probing, move || async move {
    v5_prelogin_reply(&req, &vetted).await
  })
  .await
}

/// The v6 `Probe` of a checked target, within [`PROBE_LIMIT`].
pub(crate) async fn probe_target(target: Target, caller: Caller, probing: Probing) -> ProbeReply {
  let server = target.server.clone();
  probe_within(&PROBES, PROBE_LIMIT, &server, probing, move || async move {
    prelogin_reply(&target, caller).await
  })
  .await
}

/// Run `prelogin` on a thread of its own, if `slots` has room, and wait at
/// most `limit` for its reply. The thread drops the prelogin after `limit`,
/// which ends a server that never answers, but not a token call: that blocks
/// the thread, so on expiry the thread is left to finish on its own, keeping
/// its slot and `held` until then.
pub(crate) async fn probe_within<R, F>(
  slots: &'static ProbeSlots,
  limit: Duration,
  server: &str,
  held: impl Send + 'static,
  prelogin: impl FnOnce() -> F + Send + 'static,
) -> R
where
  R: ProbeFailed,
  F: Future<Output = R>,
{
  let Some(slot) = slots.take() else {
    warn!("refused a probe of {server}: {} probes are still running", slots.max);
    return R::probe_failed(
      FailureKind::Internal,
      "Too many probes are still running. Try again later.".to_string(),
      server,
    );
  };
  let (reply_tx, reply_rx) = oneshot::channel();
  let probed = server.to_string();
  let spawned = thread::Builder::new().name("probe".to_string()).spawn(move || {
    let _held = (slot, held);
    let _ = reply_tx.send(run_probe(&probed, limit, prelogin()));
  });
  if let Err(err) = spawned {
    warn!("cannot start the probe of {server}: {err}");
    return R::probe_failed(FailureKind::Internal, format!("Cannot probe {server}: {err}"), server);
  }
  match tokio::time::timeout(limit, reply_rx).await {
    Ok(Ok(reply)) => reply,
    Ok(Err(_)) => {
      warn!("the probe of {server} ended without a reply");
      R::probe_failed(FailureKind::Internal, format!("The probe of {server} failed"), server)
    }
    Err(_) => {
      warn!("the probe of {server} did not finish within {limit:?}");
      overdue(server, limit)
    }
  }
}

/// `prelogin` on a runtime of its own, for the probe's thread, dropped after
/// `limit`, which closes its connection and token session.
fn run_probe<R: ProbeFailed>(server: &str, limit: Duration, prelogin: impl Future<Output = R>) -> R {
  let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
    Ok(runtime) => runtime,
    Err(err) => return R::probe_failed(FailureKind::Internal, format!("Cannot probe {server}: {err}"), server),
  };
  let reply = runtime.block_on(async {
    tokio::time::timeout(limit, prelogin).await.unwrap_or_else(|_| {
      warn!("stopped the probe of {server} after {limit:?}");
      overdue(server, limit)
    })
  });
  // A name lookup still running on the blocking pool holds nothing of the
  // probe's, so the thread need not wait for it.
  runtime.shutdown_background();
  reply
}

fn overdue<R: ProbeFailed>(server: &str, limit: Duration) -> R {
  R::probe_failed(
    FailureKind::Network,
    format!(
      "The probe of {server} did not finish within {} seconds",
      limit.as_secs()
    ),
    server,
  )
}

/// The 1.6.1 prelogin parameters of a v5 request.
fn v5_params(vetted: &Vetted, req: &v5::ProbeRequest) -> GpParams {
  let mut builder = GpParams::builder();
  if let Some(user_agent) = req.user_agent.as_deref() {
    builder.user_agent(user_agent);
  }
  if let Some(os) = &req.os {
    builder.client_os(compat_v5::client_os(os));
  }
  builder
    .os_version(req.os_version.clone())
    .ignore_tls_errors(vetted.ignore_tls_errors)
    .certificate(vetted.certificate_arg())
    .sslkey(vetted.sslkey_arg())
    .key_password(req.key_password.clone())
    .pkcs11_user(vetted.uid)
    .is_gateway(req.as_gateway);
  builder.build()
}

async fn v5_prelogin_reply(req: &v5::ProbeRequest, vetted: &Vetted) -> v5::ProbeReply {
  match prelogin(&req.server, &v5_params(vetted, req)).await {
    Ok(Prelogin::Saml(saml)) => v5::ProbeReply::Saml {
      saml_request: saml.saml_request().to_string(),
      supports_browser: saml.support_default_browser(),
    },
    Ok(Prelogin::Standard(standard)) => v5::ProbeReply::Standard {
      username_label: standard.label_username().to_string(),
      password_label: standard.label_password().to_string(),
    },
    Err(err) => {
      let message = err.to_string();
      let cert_needed = match ServerTlsErrorKind::from_error(&err) {
        Some(kind) => kind == ServerTlsErrorKind::ClientCertificateRequired,
        None => message.to_lowercase().contains("certificate"),
      };
      v5::ProbeReply::Error { message, cert_needed }
    }
  }
}

/// What the server of a v6 target asks for, from a prelogin in the target's
/// browser mode.
async fn prelogin_reply(target: &Target, caller: Caller) -> ProbeReply {
  let client = match Client::new(target, false, caller) {
    Ok(client) => client,
    Err(failure) => return ProbeReply::Error { failure },
  };
  match prelogin(&target.server, &client.params(target.as_gateway)).await {
    Ok(prelogin) => ProbeReply::Prompt {
      prompt: prompt(prelogin, client.external),
    },
    Err(err) => ProbeReply::Error {
      failure: failure::failure(&err, Some(&target.server)),
    },
  }
}

/// The sign-in prompt of a prelogin answer. `browser_allowed`: a gateway
/// may use the system browser.
fn prompt(prelogin: Prelogin, browser_allowed: bool) -> AuthPrompt {
  match prelogin {
    Prelogin::Saml(saml) => AuthPrompt::Saml {
      supports_browser: can_use_external_browser(&saml, browser_allowed),
      saml_method: match saml.saml_method() {
        PreloginSamlMethod::Redirect => SamlMethod::Redirect,
        PreloginSamlMethod::Post => SamlMethod::Post,
      },
      saml_request: saml.saml_request().to_string(),
    },
    Prelogin::Standard(standard) => AuthPrompt::Password {
      username_label: standard.label_username().to_string(),
      password_label: standard.label_password().to_string(),
    },
  }
}

/// How an attempt presents itself to the portal and its gateways.
pub(crate) struct Client {
  identity: Option<ClientIdentity>,
  os: ClientOs,
  os_version: Option<String>,
  user_agent: String,
  client_version: String,
  host_id: String,
  uid: u32,
  ignore_tls_errors: bool,
  mode: PreloginBrowserMode,
  /// The user asked for the system browser.
  external: bool,
}

impl Client {
  /// The client of a checked target. Without a version, the official client
  /// version of the OS; without an OS version, the per-OS default, except
  /// for v5, which sends what GP Client 1.6.1 sent.
  fn new(target: &Target, v5: bool, caller: Caller) -> Result<Self, Failure> {
    let identity = target
      .client_certificate
      .as_ref()
      .map(ClientIdentity::new)
      .transpose()
      .map_err(|err| {
        failure::of(
          FailureKind::Internal,
          &format!("Cannot hold the client certificate: {err}"),
          None,
        )
      })?;
    let profile = &target.profile;
    let os = match profile.os {
      WireOs::Linux => ClientOs::Linux,
      WireOs::Windows => ClientOs::Windows,
      WireOs::Mac => ClientOs::Mac,
    };
    let os_version = profile.os_version.clone().or_else(|| {
      (!v5).then(|| {
        match profile.os {
          WireOs::Linux => host_utils::get_linux_os_string(),
          WireOs::Windows => host_utils::get_windows_os_string(),
          WireOs::Mac => host_utils::get_macos_os_string(),
        }
        .to_string()
      })
    });
    let external = target.sso == SsoMode::External;
    Ok(Self {
      identity,
      client_version: profile
        .client_version
        .clone()
        .unwrap_or_else(|| os.default_client_version().to_string()),
      os,
      os_version,
      user_agent: profile
        .user_agent
        .clone()
        .unwrap_or_else(|| common::constants::GP_USER_AGENT.to_string()),
      host_id: host_utils::derive_uuid(&[]),
      uid: caller.uid,
      ignore_tls_errors: target.ignore_tls_errors,
      mode: match (v5, external) {
        (true, _) => PreloginBrowserMode::Legacy,
        (false, true) => PreloginBrowserMode::External,
        (false, false) => PreloginBrowserMode::Embedded,
      },
      external,
    })
  }

  /// The parameters of a request to the portal, or to a gateway.
  fn params(&self, is_gateway: bool) -> GpParams {
    let mut builder = GpParams::builder();
    builder
      .is_gateway(is_gateway)
      .user_agent(&self.user_agent)
      .client_os(self.os.clone())
      .os_version(self.os_version.clone())
      .client_version(Some(self.client_version.clone()))
      .host_id(&self.host_id)
      .prelogin_browser_mode(self.mode)
      .ignore_tls_errors(self.ignore_tls_errors)
      .pkcs11_user(self.uid);
    if let Some(identity) = &self.identity {
      identity.apply(&mut builder);
    }
    builder.build()
  }
}

/// An issued gateway session: what the tunnel starts on, what the extension
/// logs in with, and, in automatic mode, the gateways still to try.
pub(crate) struct GatewaySession {
  ticket: Ticket,
  peer_cert_pin: Option<String>,
  client: Option<Arc<Client>>,
  runtime: SessionRuntime,
  next: Option<Box<Walk>>,
}

impl GatewaySession {
  /// The v5 `Connect`: a cookie the caller signed in for.
  fn given(gateway: &str, cookie: &str) -> Self {
    Self {
      ticket: Ticket::given(gateway, cookie),
      peer_cert_pin: None,
      client: None,
      runtime: SessionRuntime::fixed(),
      next: None,
    }
  }

  pub(crate) fn gateway(&self) -> &str {
    self.ticket.gateway()
  }

  /// A session issued to the client of `request`, which is never logged out.
  #[cfg(test)]
  fn of_request(request: &ConnectAuthRequest, caller: Caller, gateway: &str, cookie: &str) -> Self {
    Self {
      client: Some(Arc::new(Client::new(&request.target, false, caller).unwrap())),
      ..Self::given(gateway, cookie)
    }
  }
}

impl TunnelSession for GatewaySession {
  /// For a sign-in: the issued cookie, the pin of the certificate its login
  /// verified, the client the sign-in presented, with its host ID, and the
  /// request's checked tunnel options, run as the caller. For the v5
  /// `Connect`: what its checked request names.
  fn tunnel_spec(&self, input: &AttemptInput) -> Result<TunnelSpec, Failure> {
    let (request, client) = match (&input.request, &self.client) {
      (Request::GatewayCookie { tunnel, .. }, _) => return Ok((**tunnel).clone()),
      (Request::SignIn(request), Some(client)) => (request, client),
      (Request::SignIn(_), None) => {
        return Err(failure::of(
          FailureKind::Internal,
          "The session has no client to start the tunnel with",
          Some(self.gateway()),
        ));
      }
    };
    let identity = client.identity.as_ref();
    let vetted = Vetted {
      certificate: identity.map(ClientIdentity::credential),
      sslkey: identity.and_then(ClientIdentity::key_credential),
      vpnc_script: request.tunnel.vpnc_script.clone(),
      csd_wrapper: None,
      uid: input.caller.uid,
      ignore_tls_errors: request.target.ignore_tls_errors,
    };
    let mut spec =
      TunnelSpec::new(self.gateway(), Secret::new(self.ticket.cookie()), vetted).with_options(&request.tunnel);
    spec.user_agent = Some(client.user_agent.clone());
    spec.os = Some(client.os.to_openconnect_os().to_string());
    spec.os_version.clone_from(&client.os_version);
    spec.client_version = Some(client.client_version.clone());
    spec.key_password = identity.and_then(ClientIdentity::key_password).map(Secret::new);
    spec.peer_cert_pin.clone_from(&self.peer_cert_pin);
    spec.host_id = Some(client.host_id.clone());
    spec.portal.can_extend = self.runtime.can_extend();
    Ok(spec)
  }
}

/// The sign-in of the v6 `ConnectAuth` and of the v5 one, converted.
pub(crate) struct GatewayAuth;

impl AuthFlow for GatewayAuth {
  type Session = GatewaySession;

  fn sign_in<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
  ) -> BoxFuture<'a, Result<Signed<GatewaySession>, Failure>> {
    Box::pin(async move {
      match &input.request {
        Request::GatewayCookie {
          gateway,
          gateways,
          tunnel,
          ..
        } => Ok(Signed {
          session: GatewaySession::given(&gateway.address, tunnel.cookie.expose()),
          gateway: gateway.clone(),
          gateways: gateways.clone(),
          trying: None,
          skipped: Vec::new(),
          sign_in: SignInUse::Interactive,
          issued: None,
        }),
        Request::SignIn(request) => {
          let client = Client::new(&request.target, input.flags.v5, input.caller)?;
          let flow = Flow {
            attempt,
            request,
            v5: input.flags.v5,
            client: Arc::new(client),
          };
          flow.run().await.inspect_err(|failure| {
            if !attempt.token().is_cancelled() {
              warn!("The sign-in of attempt {} failed: {}", attempt.id(), failure.detail);
            }
          })
        }
      }
    })
  }

  /// In automatic mode, the next gateway of the portal, or
  /// `allGatewaysFailed` once none is left; else the failure.
  fn fall_back<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
    failed: Signed<GatewaySession>,
    failure: Failure,
  ) -> BoxFuture<'a, Result<Signed<GatewaySession>, Failure>> {
    let Signed { session, gateway, .. } = failed;
    let GatewaySession {
      ticket, next, client, ..
    } = session;
    attempt.detach(ticket.logout());
    Box::pin(async move {
      let (Some(mut walk), Some(client), Request::SignIn(request)) = (next, client, &input.request) else {
        return Err(failure);
      };
      warn!(
        "Automatic mode: the tunnel to {} failed: {}",
        gateway.address, failure.detail
      );
      // The runner adds this one to the attempt's list itself.
      walk.skipped.push(SkippedGateway {
        gateway,
        reason: SkipReason::TunnelFailed,
      });
      let reported = walk.skipped.len();
      let flow = Flow {
        attempt,
        request,
        v5: input.flags.v5,
        client,
      };
      flow.walk(*walk, Some(failure), reported).await
    })
  }

  fn logout(&self, session: GatewaySession) -> BoxFuture<'static, ()> {
    session.ticket.logout()
  }

  fn extend<'a>(
    &'a self,
    _attempt: &'a Attempt,
    _input: &'a AttemptInput,
    session: &'a GatewaySession,
  ) -> BoxFuture<'a, Result<SessionInfo, Failure>> {
    Box::pin(session.runtime.extend(session.gateway()))
  }

  /// openconnect connected with the session, which is now its to log out.
  fn up(&self, session: &GatewaySession, reported: Option<SessionInfo>) -> Option<SessionInfo> {
    session.ticket.hand_over();
    session.runtime.up(reported)
  }
}

/// What a gateway login issued.
struct Issued {
  ticket: Ticket,
  peer_cert_pin: Option<String>,
  /// The credential and parameters it was made with, without an MFA answer.
  credential: Credential,
  params: GpParams,
  /// Issued for the portal's cookies, which `TakeIssuedSignIn` may then hand
  /// out (upstream-client 3.1).
  portal_cookie: bool,
}

/// What every gateway of a portal sign-in shares.
#[derive(Clone)]
struct Portal {
  /// What the gateways are signed in to with first, when they can take it:
  /// the portal's cookies, with the password the user typed for the portal.
  credential: Credential,
  browser_allowed: bool,
  can_extend: bool,
  offer: Vec<WireGateway>,
  /// The portal cookies for `TakeIssuedSignIn`, without the gateway.
  issued: Option<SavedSignIn>,
  sign_in: SignInUse,
}

/// The gateways automatic mode still tries, in order.
struct Walk {
  tries: VecDeque<(Gateway, GatewayLoginContext)>,
  done: u32,
  total: u32,
  portal: Portal,
  /// Every gateway the attempt skipped so far, in order.
  skipped: Vec<SkippedGateway>,
}

/// Whether a failure ends the walk: a cancelled attempt, the smart card, or a
/// rejected MFA response would fail the same way at every gateway.
fn ends_walk(kind: &FailureKind) -> bool {
  matches!(
    kind,
    FailureKind::PinIncorrect
      | FailureKind::PinLocked
      | FailureKind::PinRejected
      | FailureKind::TokenRemoved
      | FailureKind::TokenError
      | FailureKind::MfaRejected
  )
}

/// Whether a gateway can take `credential` without a sign-in of its own:
/// for the portal's cookies, at least one that is set (upstream-client 3.8).
fn can_authenticate_gateway(credential: &Credential) -> bool {
  match credential {
    Credential::AuthCookie(cookie) => cookie.can_authenticate_gateway(),
    _ => true,
  }
}

/// The failure of automatic mode once no gateway is left, naming every
/// gateway it skipped and why.
fn all_failed(server: &str, skipped: &[SkippedGateway], last: Option<Failure>) -> Failure {
  let gateways = skipped
    .iter()
    .map(|skipped| {
      let reason = match skipped.reason {
        SkipReason::Unreachable => "unreachable",
        SkipReason::Rejected => "sign-in rejected",
        SkipReason::TunnelFailed => "tunnel failed",
      };
      format!("{} ({reason})", skipped.gateway.address)
    })
    .collect::<Vec<_>>()
    .join(", ");
  let last = last.map_or_else(|| "none".to_string(), |last| last.detail);
  failure::of(
    FailureKind::AllGatewaysFailed {
      count: u32::try_from(skipped.len()).unwrap_or(u32::MAX),
    },
    &format!("No gateway could be used: {gateways}. The last error: {last}"),
    Some(server),
  )
}

fn wire(gateway: &Gateway) -> WireGateway {
  WireGateway {
    name: gateway.name.clone(),
    address: gateway.address.clone(),
  }
}

fn cancelled() -> Failure {
  failure::of(FailureKind::Internal, "The attempt was cancelled", None)
}

/// One attempt's sign-in.
struct Flow<'a> {
  attempt: &'a Attempt,
  request: &'a ConnectAuthRequest,
  v5: bool,
  client: Arc<Client>,
}

impl Flow<'_> {
  fn server(&self) -> &str {
    &self.request.target.server
  }

  async fn run(&self) -> Result<Signed<GatewaySession>, Failure> {
    let credential = match &self.request.credential {
      AuthCredential::SavedSignIn { sign_in } => return self.saved(sign_in).await,
      answer => credential(answer)?,
    };
    if self.request.target.as_gateway {
      let gateway = Gateway::new(self.server().to_string(), self.server().to_string());
      let shown = wire(&gateway);
      self
        .attempt
        .authenticating(AuthStep::GatewayLogin, Some(shown.clone()), None);
      let issued = self.login(&gateway, &credential, None, &shown).await?;
      let portal = Portal {
        credential,
        browser_allowed: self.client.external,
        can_extend: false,
        offer: vec![shown.clone()],
        issued: None,
        sign_in: SignInUse::Interactive,
      };
      return Ok(self.signed(issued, shown, None, &portal));
    }
    let region = self.region().await?;
    self.attempt.authenticating(AuthStep::PortalConfig, None, None);
    let config = self.portal_config(&credential).await?;
    self
      .go_on(config, &region, Vec::new(), SignInUse::Interactive, None, None)
      .await
  }

  /// The portal's region, which orders its gateways; none when the prelogin
  /// fails, unless a smart card failed, which the config request would only
  /// repeat.
  async fn region(&self) -> Result<String, Failure> {
    match prelogin(self.server(), &self.client.params(false)).await {
      Ok(prelogin) => Ok(prelogin.region().to_string()),
      Err(err) if TokenError::from_error(&err).is_some() => Err(failure::failure(&err, Some(self.server()))),
      Err(err) => {
        info!("The portal prelogin gave no region: {err:#}");
        Ok(String::new())
      }
    }
  }

  /// The portal config, answering its MFA challenges. A response the portal
  /// then refuses is `mfaRejected`.
  async fn portal_config(&self, credential: &Credential) -> Result<PortalConfig, Failure> {
    let base = self.client.params(false);
    let mut params = base.clone();
    let mut answered = false;
    loop {
      match retrieve_config(self.server(), credential, &params).await {
        Ok(PortalConfigResult::Config(config)) => return Ok(*config),
        Ok(PortalConfigResult::Mfa(message, input)) => {
          let response = self.attempt.ask_mfa(None, message).await.map_err(|_| cancelled())?;
          params = base.clone();
          params.set_input_str(&input);
          params.set_otp(response.expose());
          answered = true;
        }
        Err(err) => {
          let mut failure = failure::failure(&err, Some(self.server()));
          if answered && failure.kind == FailureKind::PortalRejected {
            failure.kind = FailureKind::MfaRejected;
          }
          return Err(failure);
        }
      }
    }
  }

  /// A gateway login, answering its MFA challenges. The session is
  /// registered as soon as it is issued; one that is not a tunnel is logged
  /// out and refused.
  async fn login(
    &self,
    gateway: &Gateway,
    credential: &Credential,
    context: Option<&GatewayLoginContext>,
    shown: &WireGateway,
  ) -> Result<Issued, Failure> {
    let server = gateway.server();
    let base = self.client.params(true);
    let mut params = base.clone();
    let mut answered = false;
    loop {
      match gateway_login(server, credential, &params, context).await {
        Ok(GatewayLogin::Authenticated(authentication)) => {
          let peer_cert_pin = authentication.peer_cert_pin();
          let tunnel = authentication.require_tunnel();
          let ticket = Ticket::issued(server, authentication.into_cookie(), Arc::new(base.clone()));
          if let Err(err) = tunnel {
            warn!("The gateway {server} issued a session that is not a tunnel; logging it out");
            self.attempt.detach(ticket.logout());
            return Err(failure::failure(&anyhow::Error::new(err), Some(server)));
          }
          info!("The gateway {server} issued a session");
          return Ok(Issued {
            ticket,
            peer_cert_pin,
            credential: credential.clone(),
            params: base,
            portal_cookie: false,
          });
        }
        Ok(GatewayLogin::Mfa(message, input)) => {
          let response = self
            .attempt
            .ask_mfa(Some(shown.clone()), message)
            .await
            .map_err(|_| cancelled())?;
          params = base.clone();
          params.set_input_str(&input);
          params.set_otp(response.expose());
          answered = true;
        }
        Err(err) => {
          let mut failure = failure::failure(&err, Some(server));
          if answered && failure.kind == FailureKind::GatewayRejected {
            failure.kind = FailureKind::MfaRejected;
          }
          return Err(failure);
        }
      }
    }
  }

  /// The gateway's prompt, from its prelogin.
  async fn gateway_prompt(&self, gateway: &Gateway, browser_allowed: bool) -> Result<AuthPrompt, Failure> {
    let mut params = self.client.params(true);
    params.set_prelogin_browser_mode(self.client.mode.for_gateway(browser_allowed));
    prelogin(gateway.server(), &params)
      .await
      .map(|answer| prompt(answer, browser_allowed))
      .map_err(|err| failure::failure(&err, Some(gateway.server())))
  }

  /// Sign in to a gateway of the portal (upstream-client 3.8): with the
  /// portal's cookies when a gateway can take them, and when it cannot or
  /// the gateway refuses them, with the gateway's own sign-in: its prelogin,
  /// then `AuthRequired`. v5 has no `AuthRequired`, so it always logs in
  /// with the portal's cookies and stops there, as 1.6.1 did.
  async fn gateway_sign_in(
    &self,
    gateway: &Gateway,
    shown: &WireGateway,
    context: Option<&GatewayLoginContext>,
    portal: &Portal,
  ) -> Result<Issued, Failure> {
    if self.v5 || can_authenticate_gateway(&portal.credential) {
      match self.login(gateway, &portal.credential, context, shown).await {
        Ok(issued) => {
          return Ok(Issued {
            portal_cookie: true,
            ..issued
          });
        }
        Err(failure)
          if !self.v5 && matches!(failure.kind, FailureKind::GatewayRejected | FailureKind::PortalRejected) =>
        {
          info!(
            "The gateway {} refused the portal cookie; asking for its own sign-in",
            gateway.server()
          );
        }
        Err(failure) => return Err(failure),
      }
    } else {
      info!(
        "The portal gave no cookie the gateway {} can take; asking for its own sign-in",
        gateway.server()
      );
    }
    let mut prompt = self.gateway_prompt(gateway, portal.browser_allowed).await?;
    let mut rejected = false;
    loop {
      match self.attempt.ask_auth(shown.clone(), prompt.clone(), rejected).await {
        Err(_) => return Err(cancelled()),
        Ok(AuthAnswer::RefreshPrelogin) => {
          prompt = self.gateway_prompt(gateway, portal.browser_allowed).await?;
          rejected = false;
        }
        Ok(AuthAnswer::Credential(answer)) => {
          let credential = credential(&answer)?;
          match self.login(gateway, &credential, context, shown).await {
            Ok(issued) => return Ok(issued),
            Err(failure) if failure.kind == FailureKind::GatewayRejected => rejected = true,
            Err(failure) => return Err(failure),
          }
        }
      }
    }
  }

  /// Go on from a portal config in the request's gateway mode, leaving out
  /// `unreachable`. `fallback`, the saved sign-in, signs in to the gateways
  /// when the config gives no cookie they can take.
  async fn go_on(
    &self,
    mut config: PortalConfig,
    region: &str,
    skipped: Vec<SkippedGateway>,
    sign_in: SignInUse,
    unreachable: Option<&str>,
    fallback: Option<Credential>,
  ) -> Result<Signed<GatewaySession>, Failure> {
    if !config.gateways().is_empty() {
      config.sort_gateways(region);
    }
    let gateways: Vec<Gateway> = config
      .gateways()
      .into_iter()
      .filter(|gateway| Some(gateway.server()) != unreachable)
      .cloned()
      .collect();
    let Some(first) = gateways.first() else {
      return Err(failure::of(
        FailureKind::NoGateways,
        "The portal offers no gateway to try",
        Some(self.server()),
      ));
    };
    let preferred = Some(config.find_preferred_gateway(region))
      .filter(|gateway| Some(gateway.server()) != unreachable)
      .unwrap_or(first)
      .clone();
    let cookies = config.auth_cookie();
    let usable = cookies.can_authenticate_gateway();
    let issued = (self.request.remember_sign_in && usable).then(|| SavedSignIn {
      server: self.server().to_string(),
      username: cookies.username().to_string(),
      host_id: self.client.host_id.clone(),
      last_gateway: wire(&preferred),
      user_auth_cookie: Secret::new(cookies.user_auth_cookie()),
      prelogon_user_auth_cookie: Some(cookies.prelogon_user_auth_cookie())
        .filter(|cookie| !cookie.is_empty() && *cookie != EMPTY_PORTAL_COOKIE)
        .map(Secret::new),
    });
    let portal = Portal {
      credential: match fallback {
        Some(fallback) if !usable => fallback,
        _ => config.gateway_credential(),
      },
      browser_allowed: config.gateway_browser_allowed(self.client.external),
      can_extend: config.allow_extend_session() == Some(true),
      offer: gateways.iter().map(wire).collect(),
      issued,
      sign_in,
    };
    let walk_of = |order: Vec<Gateway>, skipped: Vec<SkippedGateway>| Walk {
      total: u32::try_from(order.len()).unwrap_or(u32::MAX),
      done: 0,
      tries: order
        .into_iter()
        .map(|gateway| {
          let context = config.gateway_login_context(&gateway, GatewaySelection::Auto);
          (gateway, context)
        })
        .collect(),
      portal: portal.clone(),
      skipped,
    };
    // `manual` only for a fixed gateway; a picked one is `auto`, as upstream
    // sends it (upstream-client 3.10).
    let chosen = match &self.request.gateway {
      GatewayMode::Fixed { address } => {
        let gateway = gateways
          .iter()
          .find(|gateway| gateway.server() == address)
          .ok_or_else(|| {
            failure::of(
              FailureKind::GatewayNotOffered {
                address: address.clone(),
              },
              "The portal does not offer this gateway",
              Some(self.server()),
            )
          })?;
        (gateway.clone(), GatewaySelection::Manual)
      }
      GatewayMode::Ask if gateways.len() > 1 => {
        match self
          .attempt
          .ask_gateway(preferred.address.clone(), portal.offer.clone())
          .await
        {
          Ok(GatewayChoice::Address(address)) => {
            let gateway = gateways
              .iter()
              .find(|gateway| gateway.server() == address)
              .ok_or_else(cancelled)?;
            (gateway.clone(), GatewaySelection::Auto)
          }
          Ok(GatewayChoice::Auto) => {
            let mut order = gateways.clone();
            if let Some(at) = order.iter().position(|gateway| gateway.server() == preferred.server()) {
              let gateway = order.remove(at);
              order.insert(0, gateway);
            }
            return self.walk(walk_of(order, skipped), None, 0).await;
          }
          Err(_) => return Err(cancelled()),
        }
      }
      GatewayMode::Ask => (first.clone(), GatewaySelection::Auto),
      GatewayMode::Auto => return self.walk(walk_of(gateways.clone(), skipped), None, 0).await,
    };
    let (gateway, selection) = chosen;
    let context = config.gateway_login_context(&gateway, selection);
    let mut signed = self.try_gateway(&gateway, Some(&context), &portal, None).await?;
    signed.skipped = skipped;
    Ok(signed)
  }

  async fn try_gateway(
    &self,
    gateway: &Gateway,
    context: Option<&GatewayLoginContext>,
    portal: &Portal,
    trying: Option<GatewayTry>,
  ) -> Result<Signed<GatewaySession>, Failure> {
    let shown = wire(gateway);
    info!("Signing in to the gateway {}", gateway.server());
    self
      .attempt
      .authenticating(AuthStep::GatewayLogin, Some(shown.clone()), trying);
    let issued = self.gateway_sign_in(gateway, &shown, context, portal).await?;
    Ok(self.signed(issued, shown, trying, portal))
  }

  /// Try the gateways of `walk` in order until one issues a session. The
  /// walk goes with the session, for the next gateway after a tunnel that
  /// fails before it comes up. The first `reported` of its skipped gateways
  /// are already in the attempt's list.
  async fn walk(
    &self,
    mut walk: Walk,
    mut last: Option<Failure>,
    reported: usize,
  ) -> Result<Signed<GatewaySession>, Failure> {
    while let Some((gateway, context)) = walk.tries.pop_front() {
      walk.done += 1;
      let trying = GatewayTry {
        index: walk.done,
        total: walk.total,
      };
      match self
        .try_gateway(&gateway, Some(&context), &walk.portal, Some(trying))
        .await
      {
        Ok(mut signed) => {
          signed.skipped = walk.skipped.get(reported..).unwrap_or_default().to_vec();
          signed.session.next = Some(Box::new(walk));
          return Ok(signed);
        }
        Err(failure) if self.attempt.token().is_cancelled() || ends_walk(&failure.kind) => return Err(failure),
        Err(failure) => {
          warn!(
            "Automatic mode: the gateway {} failed: {}",
            gateway.server(),
            failure.detail
          );
          walk.skipped.push(SkippedGateway {
            gateway: wire(&gateway),
            reason: if failure.kind == FailureKind::Network {
              SkipReason::Unreachable
            } else {
              SkipReason::Rejected
            },
          });
          last = Some(failure);
        }
      }
    }
    Err(all_failed(self.server(), &walk.skipped, last))
  }

  fn signed(
    &self,
    issued: Issued,
    shown: WireGateway,
    trying: Option<GatewayTry>,
    portal: &Portal,
  ) -> Signed<GatewaySession> {
    let Issued {
      ticket,
      peer_cert_pin,
      credential,
      params,
      portal_cookie,
    } = issued;
    Signed {
      session: GatewaySession {
        ticket,
        peer_cert_pin,
        client: Some(Arc::clone(&self.client)),
        runtime: SessionRuntime::new(portal.can_extend, Some((credential, params))),
        next: None,
      },
      issued: portal
        .issued
        .clone()
        .filter(|_| portal_cookie)
        .map(|issued| SavedSignIn {
          last_gateway: shown.clone(),
          ..issued
        }),
      gateway: shown,
      gateways: portal.offer.clone(),
      trying,
      skipped: Vec::new(),
      sign_in: portal.sign_in,
    }
  }

  /// A saved sign-in logs in to its gateway directly (design 3.8): the fixed
  /// one, else the last one. When that gateway cannot be reached in `ask` or
  /// `auto` mode, the portal is asked once with the saved cookies for its
  /// other gateways.
  async fn saved(&self, saved: &SavedSignIn) -> Result<Signed<GatewaySession>, Failure> {
    let rejected = |detail: &str| failure::of(FailureKind::SavedSignInRejected, detail, Some(self.server()));
    if saved.server != self.server() || saved.host_id != self.client.host_id {
      return Err(rejected("The saved sign-in belongs to another portal or computer"));
    }
    let cookie = AuthCookieCredential::new(
      &saved.username,
      saved.user_auth_cookie.expose(),
      saved
        .prelogon_user_auth_cookie
        .as_ref()
        .map_or(EMPTY_PORTAL_COOKIE, Secret::expose),
    );
    if !cookie.can_authenticate_gateway() {
      return Err(rejected("The saved sign-in holds no cookie a gateway can take"));
    }
    let credential = Credential::AuthCookie(cookie);
    let (shown, fixed) = match &self.request.gateway {
      GatewayMode::Fixed { address } if *address == saved.last_gateway.address => (saved.last_gateway.clone(), true),
      GatewayMode::Fixed { address } => (
        WireGateway {
          name: address.clone(),
          address: address.clone(),
        },
        true,
      ),
      GatewayMode::Ask | GatewayMode::Auto => (saved.last_gateway.clone(), false),
    };
    let gateway = Gateway::new(shown.name.clone(), shown.address.clone());
    self
      .attempt
      .authenticating(AuthStep::SavedSignIn, Some(shown.clone()), None);
    // Only a refused cookie is `savedSignInRejected`, which makes the GUI
    // forget it; every other failure stays as it is.
    let refused = |failure: Failure| match failure.kind {
      FailureKind::GatewayRejected | FailureKind::PortalRejected => Failure {
        kind: FailureKind::SavedSignInRejected,
        ..failure
      },
      _ => failure,
    };
    let unreachable = match self.login(&gateway, &credential, None, &shown).await {
      Ok(issued) => {
        let portal = Portal {
          credential,
          browser_allowed: false,
          can_extend: false,
          offer: vec![shown.clone()],
          issued: None,
          sign_in: SignInUse::Saved,
        };
        return Ok(self.signed(issued, shown, None, &portal));
      }
      Err(failure) if failure.kind == FailureKind::Network && !fixed => failure,
      Err(failure) => return Err(refused(failure)),
    };
    info!(
      "The last gateway {} is unreachable; asking the portal for its gateways",
      gateway.server()
    );
    self.attempt.authenticating(AuthStep::PortalConfig, None, None);
    let config = self.portal_config(&credential).await.map_err(refused)?;
    let others = config
      .gateways()
      .iter()
      .any(|candidate| candidate.server() != gateway.server());
    if !others {
      return Err(unreachable);
    }
    let skipped = vec![SkippedGateway {
      gateway: shown,
      reason: SkipReason::Unreachable,
    }];
    self
      .go_on(
        config,
        "",
        skipped,
        SignInUse::Saved,
        Some(gateway.server()),
        Some(credential),
      )
      .await
  }
}

/// The gateway credential of a sign-in answer.
fn credential(answer: &AuthCredential) -> Result<Credential, Failure> {
  let unusable = || {
    failure::of(
      FailureKind::Protocol,
      "The SAML result holds no usable cookie or token",
      None,
    )
  };
  match answer {
    AuthCredential::Password { username, password } => Ok(PasswordCredential::new(username, password.expose()).into()),
    AuthCredential::Saml {
      username,
      prelogin_cookie,
      portal_userauthcookie,
      token,
    } => {
      let value = |secret: &Option<Secret>| {
        secret
          .as_ref()
          .map(|secret| secret.expose().to_string())
          .filter(|value| !value.is_empty())
      };
      let (prelogin_cookie, portal_userauthcookie) = (value(prelogin_cookie), value(portal_userauthcookie));
      let data = if prelogin_cookie.is_some() || portal_userauthcookie.is_some() {
        SamlAuthData::new(Some(username.clone()), prelogin_cookie, portal_userauthcookie)
      } else {
        SamlAuthData::from_token(Some(username.clone()), value(token))
      };
      data.map(Credential::from).map_err(|_| unusable())
    }
    AuthCredential::SavedSignIn { .. } => Err(failure::of(
      FailureKind::Internal,
      "A saved sign-in cannot answer a prompt",
      None,
    )),
  }
}

#[cfg(test)]
mod tests {
  use std::io::{Read, Write};
  use std::net::TcpListener;
  use std::sync::{Condvar, Mutex};
  use std::time::Instant;

  use gp_protocol::{
    AuthPromptKind, ClientCertificate, DisconnectReason, Extension, IpPreference, PromptAnswer, SecretBytes,
    ServiceState, SessionWarning, TunnelOptions, VpnState,
  };
  use gpapi::testing::TlsServer;
  use tokio::sync::mpsc;

  use super::*;
  use crate::attempt::fake::{self, Events, FakeTunnel, SharedLog};
  use crate::attempt::{AttemptFlags, Machine, TunnelEnd, TunnelEvent};
  use crate::vpn_task::VpnTunnel;
  use crate::vpn_task::openconnect_fake::{Act, FakeHost, FakeOpenconnect, session_from_openconnect};

  fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap()
  }

  fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
      .worker_threads(2)
      .enable_all()
      .build()
      .unwrap()
  }

  fn v5_error(message: &str) -> v5::ProbeReply {
    v5::ProbeReply::Error {
      message: message.to_string(),
      cert_needed: false,
    }
  }

  fn timed_out(reply: &v5::ProbeReply) -> bool {
    matches!(reply, v5::ProbeReply::Error { message, cert_needed: false } if message.contains("did not finish"))
  }

  fn wait_until(done: impl Fn() -> bool, why: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
      assert!(Instant::now() < deadline, "{why}");
      thread::sleep(Duration::from_millis(10));
    }
  }

  #[test]
  fn a_probe_of_a_server_that_never_answers_ends_in_time_and_frees_its_slot() {
    static SLOTS: ProbeSlots = ProbeSlots::new(1);
    let limit = Duration::from_millis(300);
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let req = v5::ProbeRequest {
      server: format!("127.0.0.1:{}", silent.local_addr().unwrap().port()),
      as_gateway: true,
      certificate: None,
      sslkey: None,
      key_password: None,
      ignore_tls_errors: false,
      os: None,
      os_version: None,
      user_agent: None,
    };
    let vetted = Vetted {
      certificate: None,
      sslkey: None,
      vpnc_script: None,
      csd_wrapper: None,
      uid: 4242,
      ignore_tls_errors: false,
    };
    let server = req.server.clone();
    let held = Arc::new(());
    let in_thread = Arc::clone(&held);

    let started = Instant::now();
    let reply = current_thread().block_on(probe_within(&SLOTS, limit, &server, in_thread, move || async move {
      v5_prelogin_reply(&req, &vetted).await
    }));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(timed_out(&reply), "{reply:?}");

    wait_until(
      || SLOTS.running.load(Ordering::Acquire) == 0 && Arc::strong_count(&held) == 1,
      "the stopped probe kept its slot",
    );
    let next = current_thread().block_on(probe_within(&SLOTS, limit, &server, (), || async { v5_error("ran") }));
    assert!(
      matches!(&next, v5::ProbeReply::Error { message, .. } if message == "ran"),
      "{next:?}"
    );
    drop(silent);
  }

  #[test]
  fn a_probe_stuck_in_a_blocking_call_ends_in_time_and_keeps_its_slot() {
    static SLOTS: ProbeSlots = ProbeSlots::new(1);
    let limit = Duration::from_millis(300);
    let (release, stuck) = std::sync::mpsc::channel::<()>();
    let held = Arc::new(());
    let in_thread = Arc::clone(&held);
    // Like a C_Login on a hung pcscd: a call that blocks its thread.
    let blocked = move || async move {
      let _ = stuck.recv();
      v5_error("released")
    };

    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
      let reply = current_thread().block_on(probe_within(&SLOTS, limit, "vpn.example.com", in_thread, blocked));
      let _ = reply_tx.send(reply);
    });
    let reply = reply_rx
      .recv_timeout(Duration::from_secs(5))
      .expect("the probe outlasted its time limit");
    assert!(timed_out(&reply), "{reply:?}");

    thread::sleep(limit);
    assert_eq!(Arc::strong_count(&held), 2, "the stuck probe let go of what it holds");
    let refused = current_thread().block_on(probe_within(
      &SLOTS,
      limit,
      "vpn.example.com",
      (),
      || -> std::future::Ready<ProbeReply> { unreachable!("a probe ran beyond the limit") },
    ));
    assert!(
      matches!(&refused, ProbeReply::Error { failure } if failure.detail.contains("Too many")),
      "{refused:?}"
    );

    drop(release);
    wait_until(
      || SLOTS.running.load(Ordering::Acquire) == 0 && Arc::strong_count(&held) == 1,
      "the released probe kept its slot",
    );
  }

  /// What a fake portal or gateway answers a request with.
  enum Answer {
    Ok(String),
    /// Refused as a GlobalProtect server refuses: status 512 with its reason.
    Refused,
    /// Never answered.
    Silent,
    /// Answered once the server's gate opens.
    Held(String),
  }

  type Handler = dyn Fn(&str, &str) -> Answer + Send + Sync;
  type Seen = Arc<Mutex<Vec<(String, String)>>>;
  type Gate = Arc<(Mutex<bool>, Condvar)>;

  /// A plain-HTTP portal or gateway on localhost, one thread per connection,
  /// that records the path and form of every request.
  struct Server {
    url: String,
    seen: Seen,
    gate: Gate,
  }

  impl Server {
    fn start(handler: impl Fn(&str, &str) -> Answer + Send + Sync + 'static) -> Self {
      Self::serving(None, handler)
    }

    /// A server behind TLS with the certificate of `GATEWAY_PEM`.
    fn start_tls(handler: impl Fn(&str, &str) -> Answer + Send + Sync + 'static) -> Self {
      Self::serving(Some(TlsServer::from_pem(GATEWAY_PEM).unwrap()), handler)
    }

    fn serving(tls: Option<TlsServer>, handler: impl Fn(&str, &str) -> Answer + Send + Sync + 'static) -> Self {
      let listener = TcpListener::bind("127.0.0.1:0").unwrap();
      let scheme = if tls.is_some() { "https" } else { "http" };
      let url = format!("{scheme}://{}", listener.local_addr().unwrap());
      let seen = Seen::default();
      let gate = Gate::default();
      let handler: Arc<Handler> = Arc::new(handler);
      let tls = tls.map(Arc::new);
      let (log, opened) = (Arc::clone(&seen), Arc::clone(&gate));
      thread::spawn(move || {
        for stream in listener.incoming() {
          let Ok(stream) = stream else { return };
          stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
          let (handler, log, opened, tls) = (Arc::clone(&handler), Arc::clone(&log), Arc::clone(&opened), tls.clone());
          thread::spawn(move || match tls {
            Some(tls) => {
              if let Some(stream) = tls.accept(stream) {
                serve(stream, &*handler, &log, &opened);
              }
            }
            None => serve(stream, &*handler, &log, &opened),
          });
        }
      });
      Self { url, seen, gate }
    }

    fn open(&self) {
      let (open, changed) = &*self.gate;
      *open.lock().unwrap() = true;
      changed.notify_all();
    }

    fn seen(&self, path: &str) -> Vec<String> {
      let seen = self.seen.lock().unwrap();
      seen
        .iter()
        .filter(|(seen, _)| seen == path)
        .map(|(_, form)| form.clone())
        .collect()
    }

    /// The forms of `path` once it was requested `count` times.
    async fn requested(&self, path: &str, count: usize) -> Vec<String> {
      let deadline = Instant::now() + Duration::from_secs(10);
      loop {
        let seen = self.seen(path);
        if seen.len() >= count {
          return seen;
        }
        assert!(Instant::now() < deadline, "{path} was requested {} times", seen.len());
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    }
  }

  fn serve(
    mut stream: impl Read + Write,
    handler: &Handler,
    seen: &Mutex<Vec<(String, String)>>,
    gate: &(Mutex<bool>, Condvar),
  ) {
    let Some((path, form)) = read_request(&mut stream) else {
      return;
    };
    let answer = handler(&path, &form);
    seen.lock().unwrap().push((path, form));
    let response = match answer {
      Answer::Ok(body) => response("200 OK", "", &body),
      Answer::Refused => response("512 Custom Error", "x-private-pan-globalprotect: auth-failed\r\n", ""),
      Answer::Silent => {
        let mut buf = [0; 512];
        while matches!(stream.read(&mut buf), Ok(1..)) {}
        return;
      }
      Answer::Held(body) => {
        let (open, changed) = gate;
        let open = changed
          .wait_timeout_while(open.lock().unwrap(), Duration::from_secs(10), |open| !*open)
          .unwrap();
        drop(open);
        response("200 OK", "", &body)
      }
    };
    let _ = stream.write_all(response.as_bytes());
  }

  fn read_request(stream: &mut impl Read) -> Option<(String, String)> {
    let mut request = Vec::new();
    let mut buf = [0; 4096];
    loop {
      let n = stream.read(&mut buf).ok()?;
      request.extend_from_slice(&buf[..n]);
      let text = String::from_utf8_lossy(&request);
      if let Some(end) = text.find("\r\n\r\n") {
        let length = text[..end]
          .lines()
          .find_map(|line| {
            line
              .to_ascii_lowercase()
              .strip_prefix("content-length:")
              .map(str::to_owned)
          })
          .and_then(|value| value.trim().parse::<usize>().ok())
          .unwrap_or(0);
        if request.len() >= end + 4 + length {
          let path = text.split_whitespace().nth(1)?.to_string();
          return Some((path, text[end + 4..].to_string()));
        }
      }
      if n == 0 {
        return None;
      }
    }
  }

  fn response(status: &str, headers: &str, body: &str) -> String {
    format!(
      "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
      body.len()
    )
  }

  /// The address of a port nothing listens on.
  fn closed() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    format!("http://{}", listener.local_addr().unwrap())
  }

  /// The certificate and key the TLS gateway presents, and the
  /// `pin-sha256:` of that certificate, as `openssl x509 -pubkey | openssl
  /// pkey -pubin -outform der | openssl dgst -sha256 -binary | base64` gives it.
  const GATEWAY_PEM: &[u8] = include_bytes!("../../../crates/gpapi/tests/files/badssl.com-client-unencrypted.pem");
  const GATEWAY_PIN: &str = "pin-sha256:xeS+GfyBMEE1aYu1+ap6mDdfmOfonB1OVUvHYJCHqXY=";
  const PORTAL_PRELOGIN: &str = "<prelogin-response><status>Success</status><region>NL</region>\
    <username-label>Username</username-label><password-label>Password</password-label></prelogin-response>";
  const SAML_URL: &str = "https://idp.example.com/sso?SAMLRequest=SAMLRequest-SENTINEL-0451";
  const PORTAL_MFA: &str = "var respStatus = \"Challenge\";\nvar respMsg = \"Enter the portal code\";\nthisForm.inputStr.value = \"INPUT-1\";\n";
  const GATEWAY_MFA: &str = "var respStatus = \"Challenge\";\nvar respMsg = \"Enter the gateway code\";\nthisForm.inputStr.value = \"INPUT-2\";\n";
  const LOGIN: &str = "/ssl-vpn/login.esp";
  const LOGOUT: &str = "/ssl-vpn/logout.esp";
  const GATEWAY_PRELOGIN: &str = "/ssl-vpn/prelogin.esp";
  const PRELOGIN: &str = "/global-protect/prelogin.esp";
  const CONFIG: &str = "/global-protect/getconfig.esp";

  fn saml_prelogin(browser: bool) -> String {
    format!(
      "<prelogin-response><status>Success</status><region>NL</region>\
       <saml-auth-method>REDIRECT</saml-auth-method><saml-request>{}</saml-request>\
       <saml-default-browser>{}</saml-default-browser></prelogin-response>",
      gpapi::utils::base64::encode(SAML_URL.as_bytes()),
      if browser { "yes" } else { "no" }
    )
  }

  fn config(gateways: &[&str]) -> String {
    let entries: String = gateways
      .iter()
      .enumerate()
      .map(|(at, address)| {
        format!(
          "<entry name=\"{address}\"><description>GW {n}</description><priority-rule>\
           <entry name=\"Any\"><priority>{n}</priority></entry></priority-rule></entry>",
          n = at + 1
        )
      })
      .collect();
    format!(
      "<policy><portal-userauthcookie>PORTAL-COOKIE</portal-userauthcookie>\
       <portal-prelogonuserauthcookie>empty</portal-prelogonuserauthcookie>\
       <gateways><external><list>{entries}</list></external></gateways>\
       <allow-extend-session>yes</allow-extend-session></policy>"
    )
  }

  /// A gateway login answer that issues a tunnel session with `cookie`.
  fn session(cookie: &str) -> String {
    format!(
      "<jnlp><application-desc><argument></argument><argument>{cookie}</argument>\
       <argument>PERSISTENT</argument><argument>vpn.example.com</argument><argument>alice</argument>\
       <argument>LDAP-auth</argument><argument>vsys1</argument><argument>(empty_domain)</argument>\
       <argument></argument><argument></argument><argument></argument><argument></argument>\
       <argument>tunnel</argument><argument>-1</argument><argument>4100</argument>\
       <argument>10.0.0.10</argument></application-desc></jnlp>"
    )
  }

  /// A gateway that issues a session with `cookie` to a login with the
  /// portal's cookie and answers logouts.
  fn gateway(cookie: &'static str) -> Server {
    Server::start(move |path, form| match path {
      LOGIN if form.contains("portal-userauthcookie=PORTAL-COOKIE") => Answer::Ok(session(cookie)),
      LOGOUT => Answer::Ok(String::new()),
      _ => Answer::Refused,
    })
  }

  /// A portal that signs alice in and offers `gateways`.
  fn portal(gateways: &[&str]) -> Server {
    let config = config(gateways);
    Server::start(move |path, form| match path {
      PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
      CONFIG if form.contains("passwd=hunter2-pw") => Answer::Ok(config.clone()),
      _ => Answer::Refused,
    })
  }

  fn sign_in(server: &str, mode: GatewayMode) -> ConnectAuthRequest {
    let mut request = fake::request();
    request.target.server = server.to_string();
    request.target.client_certificate = None;
    request.gateway = mode;
    request
  }

  fn input(request: ConnectAuthRequest, v5: bool) -> AttemptInput {
    AttemptInput {
      request: Request::SignIn(Box::new(request)),
      flags: AttemptFlags { v5 },
      caller: Caller { uid: 4242 },
    }
  }

  fn saved(server: &str, last_gateway: &str) -> SavedSignIn {
    SavedSignIn {
      server: server.to_string(),
      username: "alice".to_string(),
      host_id: host_utils::derive_uuid(&[]),
      last_gateway: WireGateway {
        name: "GW 1".to_string(),
        address: last_gateway.to_string(),
      },
      user_auth_cookie: Secret::new("SAVED-COOKIE"),
      prelogon_user_auth_cookie: None,
    }
  }

  fn with_saved(server: &str, mode: GatewayMode, saved: SavedSignIn) -> ConnectAuthRequest {
    let mut request = sign_in(server, mode);
    request.credential = AuthCredential::SavedSignIn { sign_in: saved };
    request
  }

  struct Rig {
    machine: Machine,
    events: Events,
    _log: SharedLog,
  }

  fn rig() -> Rig {
    let log = SharedLog::default();
    let tunnel = FakeTunnel::new(Arc::clone(&log));
    let events = Arc::clone(&tunnel.events);
    Rig {
      machine: Machine::new(GatewayAuth, tunnel),
      events,
      _log: log,
    }
  }

  impl Rig {
    /// Send `event` to the tunnel that runs, once it has started.
    async fn tunnel(&self, mut event: TunnelEvent) {
      let deadline = Instant::now() + Duration::from_secs(10);
      loop {
        let events = self.events.lock().unwrap().clone();
        if let Some(events) = events {
          match events.send(event) {
            Ok(()) => return,
            Err(mpsc::error::SendError(unsent)) => event = unsent,
          }
        }
        assert!(Instant::now() < deadline, "no tunnel runs");
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    }

    async fn until(&self, what: &str, done: impl Fn(&VpnState) -> bool) -> VpnState {
      let deadline = Instant::now() + Duration::from_secs(10);
      loop {
        let ServiceState { state, .. } = self.machine.current();
        if done(&state) {
          return state;
        }
        assert!(Instant::now() < deadline, "not {what}: {state:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    }

    async fn connecting_to(&self, address: &str) {
      self
        .until(
          address,
          |state| matches!(state, VpnState::Connecting { gateway, .. } if gateway.address == address),
        )
        .await;
    }

    async fn connected(&self) -> ConnectedInfo {
      self.tunnel(fake::up("tun0")).await;
      match self
        .until("connected", |state| matches!(state, VpnState::Connected { .. }))
        .await
      {
        VpnState::Connected { info } => *info,
        _ => unreachable!(),
      }
    }

    async fn failed(&self) -> FailureKind {
      self.failure().await.kind
    }

    async fn failure(&self) -> Failure {
      let state = self
        .until("failed", |state| {
          matches!(
            state,
            VpnState::Disconnected {
              reason: DisconnectReason::Failed { .. }
            }
          )
        })
        .await;
      let VpnState::Disconnected {
        reason: DisconnectReason::Failed { failure },
      } = state
      else {
        unreachable!();
      };
      failure
    }

    async fn prompt(&self, what: &str, done: impl Fn(&VpnState) -> bool) -> u64 {
      let state = self.until(what, done).await;
      fake::prompt_id(&state).expect("a prompt")
    }

    /// A `Disconnect` now ends the attempt as the user's within a second.
    async fn disconnect_within_a_second(&self) {
      let started = Instant::now();
      assert!(self.machine.disconnect(DisconnectReason::User).await);
      self
        .until("ended by the user", |state| {
          matches!(
            state,
            VpnState::Disconnected {
              reason: DisconnectReason::User
            }
          )
        })
        .await;
      assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    }
  }

  type ConnectedInfo = gp_protocol::ConnectedInfo;

  #[test]
  fn a_portal_sign_in_connects_issues_the_sign_in_and_extends_the_session() {
    runtime().block_on(async {
      let gateway = gateway("GW-COOKIE");
      let portal = portal(&[&gateway.url]);
      let rig = rig();
      let mut request = sign_in(&portal.url, GatewayMode::Ask);
      request.remember_sign_in = true;
      let id = rig.machine.begin(input(request, false)).unwrap();
      rig.connecting_to(&gateway.url).await;
      let info = rig.connected().await;

      assert_eq!(info.gateway.address, gateway.url);
      assert_eq!(info.sign_in, SignInUse::Issued);
      let session = info.session.expect("the session times");
      assert!(session.can_extend);
      assert_eq!(
        session.lifetime_warning,
        Some(SessionWarning {
          prior_secs: 600,
          message: String::new()
        })
      );
      let issued = rig.machine.take_issued(id).expect("the issued sign-in");
      assert_eq!(issued.server, portal.url);
      assert_eq!(issued.username, "alice");
      assert_eq!(issued.host_id, host_utils::derive_uuid(&[]));
      assert_eq!(issued.last_gateway.address, gateway.url);
      assert_eq!(issued.user_auth_cookie.expose(), "PORTAL-COOKIE");
      assert!(issued.prelogon_user_auth_cookie.is_none());
      assert!(rig.machine.take_issued(id).is_none(), "taken twice");

      let login = &gateway.seen(LOGIN)[0];
      assert!(login.contains("clientos=Linux"), "{login}");
      let version = format!("clientgpversion={}", ClientOs::Linux.default_client_version());
      assert!(login.contains(&version), "{login}");
      assert!(login.contains("selection-type=auto"), "{login}");
      assert!(
        gateway.seen(GATEWAY_PRELOGIN).is_empty(),
        "the cookie login comes first"
      );

      rig.machine.extend().unwrap();
      rig
        .until("extended", |state| {
          matches!(state, VpnState::Connected { info }
            if matches!(info.session.as_ref().map(|session| &session.extension), Some(Extension::Extended { .. })))
        })
        .await;
      let logins = gateway.seen(LOGIN);
      assert_eq!(logins.len(), 2);
      assert!(logins[1].contains("extend-lifetime=true"), "{}", logins[1]);

      rig.machine.disconnect(DisconnectReason::User).await;
      rig
        .until("disconnected", |state| matches!(state, VpnState::Disconnected { .. }))
        .await;
      tokio::time::sleep(Duration::from_millis(200)).await;
      assert!(gateway.seen(LOGOUT).is_empty(), "openconnect owns the session");
    });
  }

  /// A portal that signs alice in with her password and gives no cookie.
  fn cookieless_portal(gateway: &str) -> Server {
    let config = config(&[gateway]).replace("PORTAL-COOKIE", "");
    Server::start(move |path, _| match path {
      PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
      CONFIG => Answer::Ok(config.clone()),
      _ => Answer::Refused,
    })
  }

  #[test]
  fn a_portal_without_cookies_leaves_the_gateway_to_its_own_sign_in() {
    runtime().block_on(async {
      let gateway = Server::start(|path, form| match path {
        GATEWAY_PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
        LOGIN if form.contains("passwd=gateway-pw") => Answer::Ok(session("OWN-SESSION")),
        _ => Answer::Refused,
      });
      let portal = cookieless_portal(&gateway.url);
      let rig = rig();
      let mut request = sign_in(&portal.url, GatewayMode::Ask);
      request.remember_sign_in = true;
      let id = rig.machine.begin(input(request, false)).unwrap();
      let prompt = rig
        .prompt("asking for the gateway's sign-in", |state| {
          matches!(
            state,
            VpnState::AuthRequired {
              prompt_kind: AuthPromptKind::Password,
              rejected: false,
              ..
            }
          )
        })
        .await;
      assert!(gateway.seen(LOGIN).is_empty(), "no login with the empty cookies");
      let credential = AuthCredential::Password {
        username: "alice".to_string(),
        password: Secret::new("gateway-pw"),
      };
      rig
        .machine
        .answer(prompt, PromptAnswer::Credential { credential })
        .unwrap();
      rig.connecting_to(&gateway.url).await;
      let info = rig.connected().await;
      assert_eq!(info.sign_in, SignInUse::Interactive);
      assert!(rig.machine.take_issued(id).is_none(), "no cookie to remember");
      assert_eq!(gateway.seen(LOGIN).len(), 1);
    });
  }

  #[test]
  fn a_v5_portal_without_cookies_hands_its_password_to_the_gateway() {
    runtime().block_on(async {
      let gateway = Server::start(|path, form| match path {
        LOGIN if form.contains("passwd=hunter2-pw") && form.contains("portal-userauthcookie=empty") => {
          Answer::Ok(session("PASSWORD-SESSION"))
        }
        _ => Answer::Refused,
      });
      let portal = cookieless_portal(&gateway.url);
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Ask), true))
        .unwrap();
      rig.connecting_to(&gateway.url).await;
      assert!(gateway.seen(GATEWAY_PRELOGIN).is_empty());
    });
  }

  #[test]
  fn only_a_fixed_gateway_is_a_manual_selection() {
    runtime().block_on(async {
      let (first, second) = (gateway("COOKIE-1"), gateway("COOKIE-2"));
      let portal = portal(&[&first.url, &second.url]);
      let picking = rig();
      picking
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Ask), false))
        .unwrap();
      let prompt = picking
        .prompt("asking for a gateway", |state| {
          matches!(state, VpnState::GatewaySelect { preferred, gateways, .. }
            if *preferred == first.url && gateways.len() == 2)
        })
        .await;
      let address = second.url.clone();
      picking
        .machine
        .answer(prompt, PromptAnswer::Gateway { address })
        .unwrap();
      picking.connecting_to(&second.url).await;
      assert!(first.seen(LOGIN).is_empty());
      let picked = &second.seen(LOGIN)[0];
      assert!(picked.contains("selection-type=auto"), "{picked}");

      let fixing = rig();
      let fixed = GatewayMode::Fixed {
        address: first.url.clone(),
      };
      fixing.machine.begin(input(sign_in(&portal.url, fixed), false)).unwrap();
      fixing.connecting_to(&first.url).await;
      let fixed = &first.seen(LOGIN)[0];
      assert!(fixed.contains("selection-type=manual"), "{fixed}");
    });
  }

  #[test]
  fn automatic_mode_skips_an_unreachable_gateway_and_one_whose_tunnel_fails() {
    runtime().block_on(async {
      let unreachable = closed();
      let (second, third) = (gateway("COOKIE-2"), gateway("COOKIE-3"));
      let portal = portal(&[&unreachable, &second.url, &third.url]);
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Auto), false))
        .unwrap();
      rig.connecting_to(&second.url).await;
      let ended = failure::of(FailureKind::TunnelFailed, "openconnect ended", None);
      rig.tunnel(TunnelEvent::Ended(TunnelEnd::Failed(ended))).await;
      rig.connecting_to(&third.url).await;
      let info = rig.connected().await;

      assert_eq!(info.gateway.address, third.url);
      let skipped: Vec<_> = info
        .skipped
        .iter()
        .map(|skipped| (skipped.gateway.address.as_str(), skipped.reason))
        .collect();
      assert_eq!(
        skipped,
        [
          (unreachable.as_str(), SkipReason::Unreachable),
          (second.url.as_str(), SkipReason::TunnelFailed)
        ]
      );
      let logouts = second.requested(LOGOUT, 1).await;
      assert!(logouts[0].starts_with("authcookie=COOKIE-2&"), "{}", logouts[0]);
      let tries: Vec<_> = rig
        .machine
        .history()
        .into_iter()
        .filter_map(|state| match state.state {
          VpnState::Authenticating {
            step: AuthStep::GatewayLogin,
            trying: Some(trying),
            gateway: Some(gateway),
            ..
          } => Some((trying.index, trying.total, gateway.address)),
          _ => None,
        })
        .collect();
      let tried = |at: u32, address: &str| tries.contains(&(at, 3, address.to_string()));
      assert!(
        tried(1, &unreachable) && tried(2, &second.url) && tried(3, &third.url),
        "{tries:?}"
      );
      assert!(third.seen(LOGOUT).is_empty());
    });
  }

  #[test]
  fn automatic_mode_fails_once_every_gateway_failed() {
    runtime().block_on(async {
      let refusing = Server::start(|_, _| Answer::Refused);
      let unreachable = closed();
      let portal = portal(&[&unreachable, &refusing.url]);
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Auto), true))
        .unwrap();
      let failure = rig.failure().await;
      assert_eq!(failure.kind, FailureKind::AllGatewaysFailed { count: 2 });
      let listed = format!("{} (unreachable), {} (sign-in rejected)", unreachable, refusing.url);
      assert!(failure.detail.contains(&listed), "{}", failure.detail);
      assert!(refusing.seen(GATEWAY_PRELOGIN).is_empty(), "v5 asks no gateway sign-in");
    });
  }

  #[test]
  fn automatic_mode_fails_with_every_gateway_when_the_last_tunnel_fails() {
    runtime().block_on(async {
      let unreachable = closed();
      let last = gateway("COOKIE-2");
      let portal = portal(&[&unreachable, &last.url]);
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Auto), false))
        .unwrap();
      rig.connecting_to(&last.url).await;
      let ended = failure::of(FailureKind::TunnelFailed, "openconnect ended", None);
      rig.tunnel(TunnelEvent::Ended(TunnelEnd::Failed(ended))).await;

      let failure = rig.failure().await;
      assert_eq!(failure.kind, FailureKind::AllGatewaysFailed { count: 2 });
      let listed = format!("{} (unreachable), {} (tunnel failed)", unreachable, last.url);
      assert!(failure.detail.contains(&listed), "{}", failure.detail);
      assert!(failure.detail.contains("openconnect ended"), "{}", failure.detail);
      let logouts = last.requested(LOGOUT, 1).await;
      assert!(logouts[0].starts_with("authcookie=COOKIE-2&"), "{}", logouts[0]);
    });
  }

  #[test]
  fn a_gateway_that_refuses_the_portal_cookie_asks_for_its_own_sign_in() {
    runtime().block_on(async {
      let prelogins = Arc::new(AtomicUsize::new(0));
      let counted = Arc::clone(&prelogins);
      let gateway = Server::start(move |path, form| match path {
        GATEWAY_PRELOGIN if counted.fetch_add(1, Ordering::SeqCst) == 0 => Answer::Ok(saml_prelogin(true)),
        GATEWAY_PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
        LOGIN if form.contains("passwd=right-pw") => Answer::Ok(session("OWN-COOKIE")),
        _ => Answer::Refused,
      });
      let portal = portal(&[&gateway.url]);
      let rig = rig();
      let mut request = sign_in(&portal.url, GatewayMode::Ask);
      request.remember_sign_in = true;
      let id = rig.machine.begin(input(request, false)).unwrap();

      let saml = rig
        .prompt("asking for a SAML sign-in", |state| {
          matches!(state, VpnState::AuthRequired { prompt_kind: AuthPromptKind::Saml, rejected: false, gateway: shown, .. }
            if shown.address == gateway.url)
        })
        .await;
      assert_eq!(
        rig.machine.prompt_details(saml).unwrap(),
        AuthPrompt::Saml {
          saml_request: SAML_URL.to_string(),
          saml_method: SamlMethod::Redirect,
          supports_browser: false,
        },
        "the portal allows no browser for its gateways"
      );
      assert!(gateway.seen(LOGIN)[0].contains("portal-userauthcookie=PORTAL-COOKIE"));
      rig.machine.answer(saml, PromptAnswer::RefreshPrelogin).unwrap();

      let password = rig
        .prompt("asking for a password", |state| {
          matches!(state, VpnState::AuthRequired { prompt_id, prompt_kind: AuthPromptKind::Password, .. }
            if *prompt_id != saml)
        })
        .await;
      assert!(matches!(
        rig.machine.prompt_details(password).unwrap(),
        AuthPrompt::Password { ref username_label, .. } if username_label == "Username"
      ));
      let answer = |password: &str| PromptAnswer::Credential {
        credential: AuthCredential::Password {
          username: "alice".to_string(),
          password: Secret::new(password),
        },
      };
      rig.machine.answer(password, answer("wrong-pw")).unwrap();
      let again = rig
        .prompt("asking again", |state| {
          matches!(state, VpnState::AuthRequired { rejected: true, .. })
        })
        .await;
      rig.machine.answer(again, answer("right-pw")).unwrap();
      rig.connecting_to(&gateway.url).await;
      assert_eq!(gateway.seen(LOGIN).len(), 3);
      assert_eq!(prelogins.load(Ordering::SeqCst), 2);
      let info = rig.connected().await;
      assert_eq!(info.sign_in, SignInUse::Interactive);
      assert!(
        rig.machine.take_issued(id).is_none(),
        "the gateway refused the portal cookie, so there is nothing to remember"
      );
    });
  }

  #[test]
  fn a_v5_attempt_stops_at_the_refused_portal_cookie() {
    runtime().block_on(async {
      let gateway = Server::start(|path, _| match path {
        GATEWAY_PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
        _ => Answer::Refused,
      });
      let portal = portal(&[&gateway.url]);
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Ask), true))
        .unwrap();
      assert_eq!(rig.failed().await, FailureKind::GatewayRejected);
      assert!(gateway.seen(GATEWAY_PRELOGIN).is_empty());
      let prelogin = &portal.seen(PRELOGIN)[0];
      assert!(prelogin.contains("default-browser=1"), "the 1.6.1 prelogin: {prelogin}");
      assert!(!prelogin.contains("&data="), "{prelogin}");
    });
  }

  #[test]
  fn mfa_answers_reach_the_portal_and_the_gateway() {
    runtime().block_on(async {
      let gateway = Server::start(|path, form| match path {
        LOGIN if form.contains("inputStr=INPUT-2") && form.contains("passwd=654321") => {
          Answer::Ok(session("MFA-COOKIE"))
        }
        LOGIN => Answer::Ok(GATEWAY_MFA.to_string()),
        _ => Answer::Refused,
      });
      let config = config(&[&gateway.url]);
      let portal = Server::start(move |path, form| match path {
        PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
        CONFIG if form.contains("inputStr=INPUT-1") && form.contains("passwd=123456") => Answer::Ok(config.clone()),
        CONFIG => Answer::Ok(PORTAL_MFA.to_string()),
        _ => Answer::Refused,
      });
      let rig = rig();
      rig.machine.begin(input(sign_in(&portal.url, GatewayMode::Ask), false)).unwrap();
      let code = |response: &str| PromptAnswer::Mfa {
        response: Secret::new(response),
      };
      let first = rig
        .prompt("the portal's MFA", |state| {
          matches!(state, VpnState::MfaChallenge { gateway: None, message, .. } if message == "Enter the portal code")
        })
        .await;
      rig.machine.answer(first, code("123456")).unwrap();
      let second = rig
        .prompt("the gateway's MFA", |state| {
          matches!(state, VpnState::MfaChallenge { gateway: Some(_), message, .. } if message == "Enter the gateway code")
        })
        .await;
      rig.machine.answer(second, code("654321")).unwrap();
      rig.connecting_to(&gateway.url).await;
    });
  }

  #[test]
  fn an_mfa_response_the_portal_refuses_is_mfa_rejected() {
    runtime().block_on(async {
      let portal = Server::start(|path, form| match path {
        PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
        CONFIG if form.contains("inputStr=INPUT-1") => Answer::Refused,
        CONFIG => Answer::Ok(PORTAL_MFA.to_string()),
        _ => Answer::Refused,
      });
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Ask), false))
        .unwrap();
      let prompt = rig
        .prompt("the portal's MFA", |state| {
          matches!(state, VpnState::MfaChallenge { .. })
        })
        .await;
      let response = Secret::new("000000");
      rig.machine.answer(prompt, PromptAnswer::Mfa { response }).unwrap();
      assert_eq!(rig.failed().await, FailureKind::MfaRejected);
    });
  }

  #[test]
  fn a_disconnect_in_the_prelogin_ends_the_attempt_within_a_second() {
    runtime().block_on(async {
      let portal = Server::start(|_, _| Answer::Silent);
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Ask), false))
        .unwrap();
      portal.requested(PRELOGIN, 1).await;
      rig.disconnect_within_a_second().await;
      assert!(portal.seen(CONFIG).is_empty());
    });
  }

  #[test]
  fn a_disconnect_at_the_mfa_prompt_ends_the_attempt_within_a_second() {
    runtime().block_on(async {
      let gateway = gateway("NEVER");
      let portal = Server::start(|path, _| match path {
        PRELOGIN => Answer::Ok(PORTAL_PRELOGIN.to_string()),
        _ => Answer::Ok(PORTAL_MFA.to_string()),
      });
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Ask), false))
        .unwrap();
      rig
        .prompt("the portal's MFA", |state| {
          matches!(state, VpnState::MfaChallenge { .. })
        })
        .await;
      rig.disconnect_within_a_second().await;
      assert!(gateway.seen(LOGIN).is_empty());
    });
  }

  #[test]
  fn a_disconnect_at_the_gateway_choice_ends_the_attempt_within_a_second() {
    runtime().block_on(async {
      let (first, second) = (gateway("COOKIE-1"), gateway("COOKIE-2"));
      let portal = portal(&[&first.url, &second.url]);
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Ask), false))
        .unwrap();
      rig
        .prompt("asking for a gateway", |state| {
          matches!(state, VpnState::GatewaySelect { .. })
        })
        .await;
      rig.disconnect_within_a_second().await;
      assert!(first.seen(LOGIN).is_empty() && second.seen(LOGIN).is_empty());
    });
  }

  #[test]
  fn a_disconnect_in_the_gateway_login_ends_the_attempt_and_logs_out_what_it_issues() {
    runtime().block_on(async {
      let gateway = Server::start(|path, _| match path {
        LOGIN => Answer::Held(session("LATE-COOKIE")),
        LOGOUT => Answer::Ok(String::new()),
        _ => Answer::Refused,
      });
      let portal = portal(&[&gateway.url]);
      let rig = rig();
      rig
        .machine
        .begin(input(sign_in(&portal.url, GatewayMode::Ask), false))
        .unwrap();
      gateway.requested(LOGIN, 1).await;
      rig.disconnect_within_a_second().await;
      gateway.open();
      let logouts = gateway.requested(LOGOUT, 1).await;
      assert!(logouts[0].starts_with("authcookie=LATE-COOKIE&"), "{}", logouts[0]);
    });
  }

  #[test]
  fn a_saved_sign_in_logs_in_to_its_last_gateway_directly() {
    runtime().block_on(async {
      let gateway = Server::start(|path, form| match path {
        LOGIN if form.contains("portal-userauthcookie=SAVED-COOKIE") => Answer::Ok(session("SAVED-SESSION")),
        _ => Answer::Refused,
      });
      let portal = Server::start(|_, _| Answer::Refused);
      let rig = rig();
      let request = with_saved(&portal.url, GatewayMode::Ask, saved(&portal.url, &gateway.url));
      rig.machine.begin(input(request, false)).unwrap();
      rig.connecting_to(&gateway.url).await;
      let info = rig.connected().await;
      assert_eq!(info.sign_in, SignInUse::Saved);
      assert!(portal.seen.lock().unwrap().is_empty(), "no portal config");
      assert!(rig.machine.history().iter().any(|state| matches!(
        state.state,
        VpnState::Authenticating {
          step: AuthStep::SavedSignIn,
          gateway: Some(_),
          ..
        }
      )));
    });
  }

  #[test]
  fn a_saved_sign_in_whose_gateway_is_unreachable_asks_the_portal_once() {
    runtime().block_on(async {
      let unreachable = closed();
      let second = gateway("COOKIE-2");
      let config = config(&[&unreachable, &second.url]);
      let portal = Server::start(move |path, form| match path {
        CONFIG if form.contains("portal-userauthcookie=SAVED-COOKIE") => Answer::Ok(config.clone()),
        _ => Answer::Refused,
      });
      let rig = rig();
      let request = with_saved(&portal.url, GatewayMode::Auto, saved(&portal.url, &unreachable));
      rig.machine.begin(input(request, false)).unwrap();
      rig.connecting_to(&second.url).await;
      let info = rig.connected().await;
      assert_eq!(info.sign_in, SignInUse::Saved);
      assert_eq!(info.skipped.len(), 1);
      assert_eq!(info.skipped[0].gateway.address, unreachable);
      assert_eq!(info.skipped[0].reason, SkipReason::Unreachable);
      assert_eq!(portal.seen(CONFIG).len(), 1);
    });
  }

  #[test]
  fn a_saved_sign_in_fails_by_the_rule_of_its_mode() {
    runtime().block_on(async {
      let refusing = Server::start(|_, _| Answer::Refused);
      let portal = Server::start(|_, _| Answer::Refused);
      let unreachable = closed();
      let fixed = GatewayMode::Fixed {
        address: unreachable.clone(),
      };
      let cases = [
        (
          with_saved(&portal.url, GatewayMode::Ask, saved(&portal.url, &refusing.url)),
          FailureKind::SavedSignInRejected,
        ),
        (
          with_saved(&portal.url, fixed, saved(&portal.url, &refusing.url)),
          FailureKind::Network,
        ),
        (
          with_saved(&portal.url, GatewayMode::Auto, saved(&portal.url, &unreachable)),
          FailureKind::SavedSignInRejected,
        ),
        (
          with_saved(
            &portal.url,
            GatewayMode::Ask,
            SavedSignIn {
              host_id: "another-computer".to_string(),
              ..saved(&portal.url, &refusing.url)
            },
          ),
          FailureKind::SavedSignInRejected,
        ),
      ];
      for (request, kind) in cases {
        let rig = rig();
        rig.machine.begin(input(request, false)).unwrap();
        assert_eq!(rig.failed().await, kind);
      }
      assert_eq!(
        portal.seen(CONFIG).len(),
        1,
        "only the unreachable gateway in auto mode asks the portal"
      );
    });
  }

  #[test]
  fn a_saved_sign_in_keeps_a_failure_that_is_not_about_its_cookie() {
    runtime().block_on(async {
      let mfa = Server::start(|path, form| match path {
        LOGIN if form.contains("inputStr=INPUT-2") => Answer::Refused,
        LOGIN if form.contains("portal-userauthcookie=SAVED-COOKIE") => Answer::Ok(GATEWAY_MFA.to_string()),
        _ => Answer::Refused,
      });
      let mfa_rig = rig();
      let request = with_saved(&mfa.url, GatewayMode::Ask, saved(&mfa.url, &mfa.url));
      mfa_rig.machine.begin(input(request, false)).unwrap();
      let prompt = mfa_rig
        .prompt("the gateway's MFA", |state| {
          matches!(state, VpnState::MfaChallenge { .. })
        })
        .await;
      let response = Secret::new("000000");
      mfa_rig.machine.answer(prompt, PromptAnswer::Mfa { response }).unwrap();
      assert_eq!(mfa_rig.failed().await, FailureKind::MfaRejected);

      let internal = Server::start(|path, _| match path {
        LOGIN => {
          Answer::Ok(session("INTERNAL-COOKIE").replace("<argument>tunnel</argument>", "<argument>internal</argument>"))
        }
        LOGOUT => Answer::Ok(String::new()),
        _ => Answer::Refused,
      });
      let internal_rig = rig();
      let request = with_saved(&internal.url, GatewayMode::Ask, saved(&internal.url, &internal.url));
      internal_rig.machine.begin(input(request, false)).unwrap();
      assert_eq!(internal_rig.failed().await, FailureKind::NonTunnelGateway);
      let logouts = internal.requested(LOGOUT, 1).await;
      assert!(logouts[0].starts_with("authcookie=INTERNAL-COOKIE&"), "{}", logouts[0]);

      let untouched = Server::start(|_, _| Answer::Refused);
      let empty_rig = rig();
      let empty = SavedSignIn {
        user_auth_cookie: Secret::new(EMPTY_PORTAL_COOKIE),
        ..saved(&untouched.url, &untouched.url)
      };
      empty_rig
        .machine
        .begin(input(with_saved(&untouched.url, GatewayMode::Ask, empty), false))
        .unwrap();
      assert_eq!(empty_rig.failed().await, FailureKind::SavedSignInRejected);
      assert!(
        untouched.seen.lock().unwrap().is_empty(),
        "an empty cookie is never sent"
      );
    });
  }

  #[test]
  fn the_ledger_logs_out_what_the_service_issued_and_nothing_else() {
    runtime().block_on(async {
      let gateway = Server::start(|path, _| match path {
        LOGOUT => Answer::Ok(String::new()),
        _ => Answer::Refused,
      });
      let params = Arc::new(GpParams::builder().build());
      let cookie = |name: &str| format!("authcookie={name}&user=alice&portal=vpn.example.com");
      Ticket::issued(&gateway.url, cookie("UNUSED"), Arc::clone(&params))
        .logout()
        .await;
      let handed = Ticket::issued(&gateway.url, cookie("HANDED"), Arc::clone(&params));
      handed.hand_over();
      assert!(handed.handed());
      handed.logout().await;
      Ticket::given(&gateway.url, &cookie("GIVEN")).logout().await;
      drop(Ticket::issued(&gateway.url, cookie("DROPPED"), params));

      gateway.requested(LOGOUT, 2).await;
      tokio::time::sleep(Duration::from_millis(200)).await;
      let mut logouts: Vec<_> = gateway
        .seen(LOGOUT)
        .iter()
        .map(|form| form.split('&').next().unwrap_or_default().to_string())
        .collect();
      logouts.sort();
      assert_eq!(logouts, ["authcookie=DROPPED", "authcookie=UNUSED"]);
    });
  }

  #[test]
  fn a_client_without_a_version_sends_the_official_one_of_its_os() {
    let mut target = fake::request().target;
    target.client_certificate = None;
    let caller = Caller { uid: 4242 };
    for (wire, os) in [
      (WireOs::Linux, ClientOs::Linux),
      (WireOs::Windows, ClientOs::Windows),
      (WireOs::Mac, ClientOs::Mac),
    ] {
      target.profile.os = wire;
      let v6 = Client::new(&target, false, caller).unwrap();
      assert_eq!(v6.client_version, os.default_client_version());
      assert!(v6.os_version.is_some());
      assert_eq!(v6.user_agent, common::constants::GP_USER_AGENT);
      assert_eq!(v6.mode, PreloginBrowserMode::Embedded);
      let v5 = Client::new(&target, true, caller).unwrap();
      assert_eq!(v5.client_version, os.default_client_version());
      assert_eq!(v5.os_version, None);
      assert_eq!(v5.mode, PreloginBrowserMode::Legacy);
    }
    target.profile.client_version = Some("6.2.1-30".to_string());
    target.sso = SsoMode::External;
    let own = Client::new(&target, false, caller).unwrap();
    assert_eq!(own.client_version, "6.2.1-30");
    assert_eq!(own.mode, PreloginBrowserMode::External);
  }

  #[test]
  fn a_v6_probe_reports_the_prompt_or_the_typed_failure() {
    runtime().block_on(async {
      let portal = Server::start(|path, _| match path {
        PRELOGIN => Answer::Ok(saml_prelogin(true)),
        _ => Answer::Refused,
      });
      let mut target = sign_in(&portal.url, GatewayMode::Ask).target;
      target.sso = SsoMode::External;
      let caller = Caller { uid: 4242 };
      assert_eq!(
        prelogin_reply(&target, caller).await,
        ProbeReply::Prompt {
          prompt: AuthPrompt::Saml {
            saml_request: SAML_URL.to_string(),
            saml_method: SamlMethod::Redirect,
            supports_browser: true,
          }
        }
      );
      target.server = closed();
      let ProbeReply::Error { failure } = prelogin_reply(&target, caller).await else {
        panic!("a closed port answered");
      };
      assert_eq!(failure.kind, FailureKind::Network);
      assert_eq!(failure.server.as_deref(), Some(target.server.as_str()));
    });
  }

  const CALLER: u32 = 4242;
  /// What the request carries after `guard::vet_sign_in`: a trusted script
  /// at its canonical path.
  const SCRIPT: &str = "/usr/libexec/gpclient/vpnc-script";

  /// A session gw1.example.com issued with `GW-COOKIE` to the client of a
  /// sign-in with `certificate` and `tunnel`.
  fn issued_to(certificate: ClientCertificate, tunnel: TunnelOptions) -> (AttemptInput, GatewaySession) {
    let mut request = fake::request();
    request.target.client_certificate = Some(certificate);
    request.target.profile.os_version = Some("Fedora 44".to_string());
    request.tunnel = tunnel;
    let session = GatewaySession::of_request(&request, Caller { uid: CALLER }, "gw1.example.com", "GW-COOKIE");
    (input(request, false), session)
  }

  #[test]
  fn a_sign_in_runs_its_tunnel_as_the_caller_with_its_checked_options() {
    let tunnel = TunnelOptions {
      mtu: 1300,
      reconnect_timeout_secs: 120,
      force_dpd_secs: 30,
      disable_ipv6: true,
      no_dtls: true,
      no_xmlpost: true,
      local_hostname: Some("laptop".to_string()),
      vpnc_script: Some(SCRIPT.to_string()),
      dns_domains: vec!["corp.example.com".to_string()],
      hip: true,
      gateway_ip: IpPreference::Ipv6,
      auto_extend_session: false,
    };
    let certificate = ClientCertificate::Pkcs11 {
      uri: "pkcs11:token=PIV;id=%01".to_string(),
      pin: Some(Secret::new("4711&x")),
    };
    let (input, mut session) = issued_to(certificate, tunnel);
    session.peer_cert_pin = Some(GATEWAY_PIN.to_string());
    let spec = session.tunnel_spec(&input).unwrap();

    assert_eq!(spec.gateway, "gw1.example.com");
    assert_eq!(spec.cookie.expose(), "GW-COOKIE");
    assert_eq!(
      spec.vetted.uid, CALLER,
      "the CSD wrapper and the token run as the caller"
    );
    assert_eq!(spec.vetted.csd_wrapper, None);
    assert_eq!(spec.vetted.vpnc_script.as_deref(), Some(SCRIPT));
    assert_eq!(
      spec.vetted.certificate_arg().as_deref(),
      Some("pkcs11:token=PIV;id=%01?pin-value=4711%26x")
    );
    assert_eq!(spec.vetted.sslkey_arg(), None);
    assert!(spec.key_password.is_none());
    assert_eq!((spec.mtu, spec.reconnect_timeout, spec.dpd_interval), (1300, 120, 30));
    assert!(spec.no_dtls && spec.hip && spec.disable_ipv6 && spec.no_xmlpost);
    assert_eq!(spec.dns_domains, ["corp.example.com"]);
    assert_eq!(spec.local_hostname.as_deref(), Some("laptop"));
    assert_eq!(spec.gateway_ip_family, 6);
    assert_eq!(spec.os.as_deref(), Some("linux"));
    assert_eq!(spec.os_version.as_deref(), Some("Fedora 44"));
    assert_eq!(
      spec.client_version.as_deref(),
      Some(ClientOs::Linux.default_client_version())
    );
    assert_eq!(spec.user_agent.as_deref(), Some(common::constants::GP_USER_AGENT));
    assert_eq!(spec.peer_cert_pin.as_deref(), Some(GATEWAY_PIN));
    assert_eq!(spec.host_id, Some(host_utils::derive_uuid(&[])));
    assert!(!spec.vetted.ignore_tls_errors);
    assert!(!spec.portal.can_extend);
    let debug = format!("{spec:?}");
    assert!(!debug.contains("4711") && !debug.contains("GW-COOKIE"), "{debug}");
  }

  #[test]
  fn a_certificate_file_reaches_openconnect_as_a_sealed_memfd() {
    let certificate = ClientCertificate::File {
      certificate: SecretBytes::new(b"CERTIFICATE".to_vec()).unwrap(),
      key: Some(SecretBytes::new(b"KEY".to_vec()).unwrap()),
      key_password: Some(Secret::new("hunter2-pw")),
    };
    let (input, session) = issued_to(certificate, fake::request().tunnel);
    let spec = session.tunnel_spec(&input).unwrap();

    for (path, contents) in [
      (spec.vetted.certificate_arg().unwrap(), &b"CERTIFICATE"[..]),
      (spec.vetted.sslkey_arg().unwrap(), &b"KEY"[..]),
    ] {
      assert!(path.starts_with("/proc/self/fd/"), "{path}");
      let target = std::fs::read_link(&path).unwrap();
      assert!(
        target.to_string_lossy().starts_with("/memfd:gp-client-cert"),
        "{}",
        target.display()
      );
      assert_eq!(std::fs::read(&path).unwrap(), contents);
    }
    assert_eq!(spec.key_password.as_ref().map(Secret::expose), Some("hunter2-pw"));
    assert_eq!(spec.vetted.vpnc_script, None, "openconnect's default script");
    assert_eq!(spec.reconnect_timeout, 300, "openconnect's default without one");
  }

  #[test]
  fn a_v5_connect_runs_its_tunnel_on_its_own_request() {
    let gateway = WireGateway {
      name: "GW 1".to_string(),
      address: "gw1.example.com".to_string(),
    };
    let vetted = Vetted {
      certificate: None,
      sslkey: None,
      vpnc_script: None,
      csd_wrapper: None,
      uid: CALLER,
      ignore_tls_errors: false,
    };
    let mut spec = TunnelSpec::new("gw1.example.com", Secret::new("authcookie=GIVEN&user=alice"), vetted);
    spec.os = Some("win".to_string());
    let connect = AttemptInput {
      request: Request::GatewayCookie {
        portal: "vpn.example.com".to_string(),
        gateway: gateway.clone(),
        gateways: vec![gateway],
        tunnel: Box::new(spec),
      },
      flags: AttemptFlags { v5: true },
      caller: Caller { uid: CALLER },
    };
    let session = GatewaySession::given("gw1.example.com", "authcookie=GIVEN&user=alice");
    let spec = session.tunnel_spec(&connect).unwrap();
    assert_eq!(spec.cookie.expose(), "authcookie=GIVEN&user=alice");
    assert_eq!(spec.os.as_deref(), Some("win"));
    assert_eq!(spec.host_id, None);

    let refused = session.tunnel_spec(&input(fake::request(), true)).unwrap_err();
    assert_eq!(refused.kind, FailureKind::Internal);
  }

  /// The machine with this sign-in and the tunnel on fake openconnect.
  struct Joined {
    rig: Rig,
    openconnect: Arc<FakeOpenconnect>,
    host: Arc<FakeHost>,
  }

  fn joined() -> Joined {
    let openconnect = Arc::new(FakeOpenconnect::default());
    let host = Arc::new(FakeHost::new());
    let tunnel = VpnTunnel::with(Arc::clone(&openconnect) as _, Arc::clone(&host) as _);
    Joined {
      rig: Rig {
        machine: Machine::new(GatewayAuth, tunnel),
        events: Events::default(),
        _log: SharedLog::default(),
      },
      openconnect,
      host,
    }
  }

  impl Joined {
    /// The attempt ends as the user's, and its tunnel thread with it.
    async fn disconnect(&self) {
      assert!(self.rig.machine.disconnect(DisconnectReason::User).await);
      self
        .rig
        .until("ended by the user", |state| {
          matches!(
            state,
            VpnState::Disconnected {
              reason: DisconnectReason::User
            }
          )
        })
        .await;
      let deadline = Instant::now() + Duration::from_secs(10);
      while self.rig.machine.busy() {
        assert!(Instant::now() < deadline, "the tunnel or a logout still runs");
        tokio::time::sleep(Duration::from_millis(5)).await;
      }
    }
  }

  /// A TLS gateway that issues a session with `cookie` to a login with the
  /// portal's cookie and answers logouts.
  fn tls_gateway(cookie: &'static str) -> Server {
    Server::start_tls(move |path, form| match path {
      LOGIN if form.contains("portal-userauthcookie=PORTAL-COOKIE") => Answer::Ok(session(cookie)),
      LOGOUT => Answer::Ok(String::new()),
      _ => Answer::Refused,
    })
  }

  /// The whole path of a protocol 6 `ConnectAuth`: the sign-in against the
  /// portal and a TLS gateway, the tunnel on fake openconnect with the pin of
  /// the certificate the login saw and the host ID the sign-in sent, and the
  /// gateway session logged out by the service only until the first `Up`.
  #[test]
  fn a_protocol_6_sign_in_runs_its_tunnel_and_hands_the_session_over_at_the_first_up() {
    runtime().block_on(async {
      let gateway = tls_gateway("E2E-COOKIE");
      let portal = portal(&[&gateway.url]);
      let joined = joined();
      let mut request = sign_in(&portal.url, GatewayMode::Ask);
      request.target.ignore_tls_errors = true;
      request.tunnel.mtu = 1300;
      request.tunnel.gateway_ip = IpPreference::Ipv6;

      joined.rig.machine.begin(input(request.clone(), false)).unwrap();
      joined.rig.connecting_to(&gateway.url).await;
      let first = joined.openconnect.link(0).await;
      let spec = joined.openconnect.spec(0);
      assert_eq!(spec.gateway, gateway.url);
      assert!(spec.cookie.expose().starts_with("authcookie=E2E-COOKIE&"), "{spec:?}");
      assert_eq!(spec.peer_cert_pin.as_deref(), Some(GATEWAY_PIN));
      assert_eq!(spec.host_id, Some(host_utils::derive_uuid(&[])));
      assert_eq!((spec.vetted.uid, spec.vetted.ignore_tls_errors), (4242, true));
      assert_eq!(spec.os.as_deref(), Some("linux"));
      assert!(spec.os_version.is_some(), "the OS version the sign-in sent");
      assert_eq!(
        spec.client_version.as_deref(),
        Some(ClientOs::Linux.default_client_version())
      );
      assert_eq!((spec.mtu, spec.gateway_ip_family), (1300, 6));
      assert!(spec.portal.can_extend);

      joined.disconnect().await;
      assert!(first.cancelled());
      let logouts = gateway.requested(LOGOUT, 1).await;
      assert!(
        logouts[0].starts_with("authcookie=E2E-COOKIE&"),
        "a session openconnect never took over is the service's to end: {}",
        logouts[0]
      );

      joined.rig.machine.begin(input(request, false)).unwrap();
      let second = joined.openconnect.link(1).await;
      second.act(Act::Up(session_from_openconnect("tun0")));
      let state = joined
        .rig
        .until("connected", |state| matches!(state, VpnState::Connected { .. }))
        .await;
      let VpnState::Connected { info } = state else {
        unreachable!();
      };
      assert_eq!(info.gateway.address, gateway.url);
      assert_eq!(info.tunnel.interface, "tun0");
      assert!(info.session.is_some_and(|session| session.can_extend));
      assert_eq!(joined.openconnect.spec(1).peer_cert_pin.as_deref(), Some(GATEWAY_PIN));

      joined.disconnect().await;
      assert!(second.cancelled(), "openconnect ends the session with its logout");
      assert!(joined.host.noted("revert tun0") >= 1, "{:?}", joined.host.log());
      tokio::time::sleep(Duration::from_millis(200)).await;
      assert_eq!(
        gateway.seen(LOGOUT).len(),
        1,
        "openconnect owns the session from its first Up"
      );
      assert_eq!(joined.openconnect.built(), 2);
    });
  }

  /// The same path for GP Client 1.6.1's `ConnectAuth`, converted at the
  /// protocol 5 edge.
  #[test]
  fn a_protocol_5_sign_in_runs_its_tunnel_on_the_same_path() {
    runtime().block_on(async {
      let gateway = tls_gateway("V5-COOKIE");
      let portal = portal(&[&gateway.url]);
      let joined = joined();
      let mut v5_request = crate::compat_v5::tests::v5_request(v5::AuthCredential::Password {
        username: "alice".to_string(),
        password: "hunter2-pw".to_string(),
      });
      v5_request.server = portal.url.clone();
      let caller = Caller { uid: 4242 };
      let vetted = Vetted::connect_auth(&v5_request, caller).unwrap();
      let (converted, flags) = compat_v5::request(&v5_request, &vetted).unwrap();
      let attempt = AttemptInput {
        request: Request::SignIn(Box::new(converted)),
        flags,
        caller,
      };

      joined.rig.machine.begin(attempt).unwrap();
      joined.rig.connecting_to(&gateway.url).await;
      let link = joined.openconnect.link(0).await;
      let spec = joined.openconnect.spec(0);
      assert!(spec.cookie.expose().starts_with("authcookie=V5-COOKIE&"), "{spec:?}");
      assert_eq!(spec.peer_cert_pin.as_deref(), Some(GATEWAY_PIN));
      assert_eq!(spec.host_id, Some(host_utils::derive_uuid(&[])));
      assert_eq!((spec.vetted.uid, spec.vetted.ignore_tls_errors), (4242, true));
      assert_eq!(spec.os.as_deref(), Some("mac-intel"));
      assert_eq!(spec.os_version.as_deref(), Some("14"), "what GP Client 1.6.1 sent");
      assert_eq!(spec.client_version.as_deref(), Some("6.3.0"));
      assert_eq!((spec.mtu, spec.reconnect_timeout), (1300, 120));
      assert!(spec.no_dtls && spec.hip);
      assert_eq!(spec.dns_domains, ["corp.example.com"]);
      assert!(
        gateway.seen(LOGIN)[0].contains("passwd=hunter2-pw"),
        "the forwarded password"
      );

      link.act(Act::Up(session_from_openconnect("tun0")));
      joined
        .rig
        .until("connected", |state| matches!(state, VpnState::Connected { .. }))
        .await;
      assert!(matches!(
        compat_v5::state(&joined.rig.machine.current()),
        v5::VpnState::Connected(_)
      ));

      joined.disconnect().await;
      assert!(link.cancelled());
      tokio::time::sleep(Duration::from_millis(200)).await;
      assert!(gateway.seen(LOGOUT).is_empty(), "openconnect owns the session");
    });
  }
}
