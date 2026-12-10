//! The 1.6.1 sign-in and tunnel behind the attempt traits, until the sign-in
//! and the tunnel of 1.7.0 replace them. v6 requests are checked as their v5
//! form, with the certificate data in sealed in-memory files.

use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::future::BoxFuture;
use gp_protocol::v5;
use gp_protocol::{
  AuthCredential, AuthPrompt, AuthStep, CertificateReason, ClientCertificate, ClientOs, ConnectAuthRequest, Extension,
  Failure, FailureKind, FileField, GatewayMode, ProbeReply, RejectedField, SamlMethod, SessionInfo, SessionWarning,
  SignInUse, Target, TunnelAddress, TunnelConfiguration, TunnelStatistics, TunnelTransport,
};
use log::{info, warn};
use tokio::sync::{mpsc, watch};

use crate::attempt::{
  Attempt, AttemptInput, AuthFlow, GatewayChoice, Signed, Tunnel, TunnelEnd, TunnelEvent, TunnelRun, TunnelUp,
};
use crate::auth_flow::{self, GatewayPrompter, GatewaySlot, MfaPrompter, MfaSlot};
use crate::backoff::Budget;
use crate::compat_v5;
use crate::dbus::Probing;
use crate::failure;
use crate::guard::{Caller, Credential, Rejection, TRUSTED_PROGRAM_DIRS, Vetted};
use crate::vpn_task::VpnTaskContext;

/// How long a v6 probe may take.
const PROBE_LIMIT: Duration = Duration::from_secs(20);

/// What the 1.6.1 engine runs an attempt on.
pub(crate) enum LegacyInput {
  SignIn(Box<v5::ConnectAuthRequest>, Vetted),
  Cookie(Box<v5::ConnectRequest>, Vetted),
}

/// An issued gateway cookie, as the request openconnect is started with.
pub(crate) struct LegacySession {
  request: v5::ConnectRequest,
  vetted: Vetted,
}

/// Why a v6 request is refused before anything runs.
#[derive(Debug)]
pub(crate) enum Refusal {
  /// The request asks for something the service does not allow: `Rejected`.
  Rejected(Failure),
  /// The request is malformed: `InvalidRequest`.
  Invalid(String),
}

fn rejected(kind: FailureKind, detail: &str) -> Refusal {
  Refusal::Rejected(failure::of(kind, detail, None))
}

fn refusal(caller: Caller, rejection: Rejection) -> Refusal {
  warn!("rejected a request from uid {}: {}", caller.uid, rejection.logged());
  let detail = rejection.to_string();
  match &rejection {
    Rejection::Program { .. } => rejected(
      FailureKind::RequestRejected {
        field: RejectedField::VpncScript,
      },
      &detail,
    ),
    Rejection::File { what, .. } => rejected(
      FailureKind::FileUnreadable {
        field: if *what == "client key" {
          FileField::Key
        } else {
          FileField::Certificate
        },
      },
      &detail,
    ),
    Rejection::Pkcs11Attribute { .. } => rejected(
      FailureKind::RequestRejected {
        field: RejectedField::Pkcs11Uri,
      },
      &detail,
    ),
    Rejection::ControlCharacter { .. } => Refusal::Invalid(detail),
  }
}

/// A v6 target's prelogin fields in their v5 form. Certificate data goes into
/// sealed in-memory files once the rest passed the checks.
struct Prelogin {
  certificate: Option<String>,
  files: Option<(Vec<u8>, Option<Vec<u8>>)>,
  key_password: Option<String>,
  os: v5::ClientOs,
}

fn prelogin(target: &Target) -> Result<Prelogin, Refusal> {
  let mut prelogin = Prelogin {
    certificate: None,
    files: None,
    key_password: None,
    os: match target.profile.os {
      ClientOs::Linux => v5::ClientOs::Linux,
      ClientOs::Windows => v5::ClientOs::Windows,
      ClientOs::Mac => v5::ClientOs::Mac,
    },
  };
  match &target.client_certificate {
    None => {}
    Some(ClientCertificate::Pkcs11 { uri, pin }) => {
      if uri.contains('?') {
        return Err(rejected(
          FailureKind::RequestRejected {
            field: RejectedField::Pkcs11Uri,
          },
          "A pkcs11: URI may only name a token and an object; the PIN goes in its own field",
        ));
      }
      prelogin.certificate = Some(match pin {
        Some(pin) => format!("{uri}?pin-value={}", urlencoding::encode(pin.expose())),
        None => uri.clone(),
      });
    }
    Some(ClientCertificate::File {
      certificate,
      key,
      key_password,
    }) => {
      if certificate.expose().is_empty() {
        return Err(rejected(
          FailureKind::FileUnreadable {
            field: FileField::Certificate,
          },
          "The client certificate is empty",
        ));
      }
      prelogin.files = Some((
        certificate.expose().to_vec(),
        key.as_ref().map(|key| key.expose().to_vec()),
      ));
      prelogin.key_password = key_password.as_ref().map(|password| password.expose().to_string());
    }
  }
  Ok(prelogin)
}

/// `bytes` in a new in-memory file, sealed against any change.
fn sealed(bytes: &[u8]) -> std::io::Result<OwnedFd> {
  // SAFETY: a NUL-terminated name and plain flags.
  let fd = unsafe {
    libc::memfd_create(
      c"gpservice-credential".as_ptr(),
      libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
    )
  };
  if fd < 0 {
    return Err(std::io::Error::last_os_error());
  }
  // SAFETY: memfd_create returned a new descriptor that nothing else owns.
  let mut file = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(fd) };
  file.write_all(bytes)?;
  let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
  // SAFETY: fcntl on an open descriptor with plain flags.
  if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
    return Err(std::io::Error::last_os_error());
  }
  Ok(OwnedFd::from(file))
}

fn pin_files(vetted: &mut Vetted, files: Option<(Vec<u8>, Option<Vec<u8>>)>) -> Result<(), Refusal> {
  let Some((certificate, key)) = files else {
    return Ok(());
  };
  let file = |bytes: &[u8], field| {
    sealed(bytes)
      .map(|fd| Credential::File(Arc::new(fd)))
      .map_err(|err| rejected(FailureKind::FileUnreadable { field }, &err.to_string()))
  };
  vetted.certificate = Some(file(&certificate, FileField::Certificate)?);
  vetted.sslkey = key.map(|key| file(&key, FileField::Key)).transpose()?;
  Ok(())
}

/// A v6 `Probe` checked as the v5 probe it runs as.
pub(crate) fn vet_probe(target: &Target, caller: Caller) -> Result<(v5::ProbeRequest, Vetted), Refusal> {
  let prelogin = prelogin(target)?;
  let request = v5::ProbeRequest {
    server: target.server.clone(),
    as_gateway: target.as_gateway,
    certificate: prelogin.certificate,
    sslkey: None,
    key_password: prelogin.key_password,
    ignore_tls_errors: target.ignore_tls_errors,
    os: Some(prelogin.os),
    os_version: target.profile.os_version.clone(),
    user_agent: target.profile.user_agent.clone(),
  };
  let mut vetted = Vetted::probe(&request, caller).map_err(|rejection| refusal(caller, rejection))?;
  pin_files(&mut vetted, prelogin.files)?;
  Ok((request, vetted))
}

/// A v6 `ConnectAuth` checked as the v5 sign-in it runs as.
pub(crate) fn vet_sign_in(request: &ConnectAuthRequest, caller: Caller) -> Result<LegacyInput, Refusal> {
  let credential = match &request.credential {
    AuthCredential::Password { username, password } => v5::AuthCredential::Password {
      username: username.clone(),
      password: password.expose().to_string(),
    },
    AuthCredential::Saml {
      username,
      prelogin_cookie,
      portal_userauthcookie,
      ..
    } if prelogin_cookie.is_some() || portal_userauthcookie.is_some() => v5::AuthCredential::Saml {
      username: username.clone(),
      prelogin_cookie: prelogin_cookie.as_ref().map(|cookie| cookie.expose().to_string()),
      portal_userauthcookie: portal_userauthcookie.as_ref().map(|cookie| cookie.expose().to_string()),
    },
    AuthCredential::Saml { .. } => {
      return Err(rejected(
        FailureKind::SamlRejected {
          status: "token".to_string(),
        },
        "This backend cannot sign in with a SAML token only",
      ));
    }
    AuthCredential::SavedSignIn { .. } => {
      return Err(rejected(
        FailureKind::SavedSignInRejected,
        "This backend cannot use a saved sign-in",
      ));
    }
  };
  if let GatewayMode::Fixed { address } = &request.gateway {
    crate::guard::plain("gateway", address).map_err(|rejection| refusal(caller, rejection))?;
  }
  let target = &request.target;
  let prelogin = prelogin(target)?;
  let options = &request.tunnel;
  let server = target.server.clone();
  let info = v5::ConnectInfo::new(
    server.clone(),
    v5::Gateway::new(server.clone(), server.clone()),
    Vec::new(),
  );
  let mut args = v5::ConnectRequest::new(info, String::new())
    .with_mtu(options.mtu)
    .with_force_dpd(options.force_dpd_secs)
    .with_disable_ipv6(options.disable_ipv6)
    .with_no_dtls(options.no_dtls)
    .with_no_xmlpost(options.no_xmlpost)
    .with_hip(options.hip)
    .with_dns_domains(options.dns_domains.clone())
    .with_local_hostname(options.local_hostname.clone())
    .with_vpnc_script(options.vpnc_script.clone());
  if options.reconnect_timeout_secs > 0 {
    args = args.with_reconnect_timeout(options.reconnect_timeout_secs);
  }
  if let Some(version) = &target.profile.client_version {
    args = args.with_client_version(version);
  }
  let v5_request = v5::ConnectAuthRequest {
    server,
    credential,
    as_gateway: target.as_gateway,
    certificate: prelogin.certificate,
    sslkey: None,
    key_password: prelogin.key_password,
    ignore_tls_errors: target.ignore_tls_errors,
    os: Some(prelogin.os),
    os_version: target.profile.os_version.clone(),
    user_agent: target.profile.user_agent.clone(),
    args: args.args().clone(),
  };
  let mut vetted = Vetted::connect_auth(&v5_request, caller).map_err(|rejection| refusal(caller, rejection))?;
  pin_files(&mut vetted, prelogin.files)?;
  Ok(LegacyInput::SignIn(Box::new(v5_request), vetted))
}

/// The v6 `Probe`: the 1.6.1 prelogin, within [`PROBE_LIMIT`].
pub(crate) async fn probe(request: v5::ProbeRequest, vetted: Vetted, probing: Probing) -> ProbeReply {
  let server = request.server.clone();
  match tokio::time::timeout(PROBE_LIMIT, auth_flow::probe(request, vetted, probing)).await {
    Ok(reply) => probe_reply(reply, &server),
    Err(_) => ProbeReply::Error {
      failure: failure::of(
        FailureKind::Network,
        &format!("The server did not answer within {} seconds", PROBE_LIMIT.as_secs()),
        Some(&server),
      ),
    },
  }
}

fn probe_reply(reply: v5::ProbeReply, server: &str) -> ProbeReply {
  match reply {
    v5::ProbeReply::Saml {
      saml_request,
      supports_browser,
    } => ProbeReply::Prompt {
      prompt: AuthPrompt::Saml {
        saml_method: if saml_request.starts_with("http") {
          SamlMethod::Redirect
        } else {
          SamlMethod::Post
        },
        saml_request,
        supports_browser,
      },
    },
    v5::ProbeReply::Standard {
      username_label,
      password_label,
    } => ProbeReply::Prompt {
      prompt: AuthPrompt::Password {
        username_label,
        password_label,
      },
    },
    v5::ProbeReply::Error { message, cert_needed } => ProbeReply::Error {
      failure: failure::of(said(&message, cert_needed), &message, Some(server)),
    },
  }
}

/// What a 1.6.1 probe error says, from the texts gpapi writes.
fn said(message: &str, cert_needed: bool) -> FailureKind {
  const SAID: &[(&str, FailureKind)] = &[
    ("Incorrect PIN", FailureKind::PinIncorrect),
    ("The smart card PIN is locked", FailureKind::PinLocked),
    ("The smart card rejected the PIN", FailureKind::PinRejected),
    ("The smart card was removed", FailureKind::TokenRemoved),
    ("The smart card could not be read", FailureKind::TokenError),
    (
      "The server requires a client certificate",
      FailureKind::ClientCertificateRequired,
    ),
    (
      "The server did not accept the client certificate",
      FailureKind::ClientCertificateRejected,
    ),
    ("A secure connection to the server", FailureKind::TlsHandshake),
    ("did not finish within", FailureKind::Network),
    ("Unsupported SAML binding", FailureKind::Protocol),
    ("Too many probes", FailureKind::Internal),
  ];
  const CERTIFICATE: &[(&str, CertificateReason)] = &[
    ("issued by an untrusted authority", CertificateReason::Untrusted),
    ("certificate has expired", CertificateReason::Expired),
    ("certificate is not valid yet", CertificateReason::NotYetValid),
    ("does not match its hostname", CertificateReason::HostnameMismatch),
    ("certificate could not be verified", CertificateReason::Invalid),
  ];
  if let Some((_, reason)) = CERTIFICATE.iter().find(|(text, _)| message.contains(text)) {
    return FailureKind::ServerCertificate { reason: *reason };
  }
  if let Some((_, kind)) = SAID.iter().find(|(text, _)| message.contains(text)) {
    return kind.clone();
  }
  if cert_needed {
    return FailureKind::ClientCertificateRequired;
  }
  failure::classify(&anyhow::anyhow!("{message}"))
}

/// The executables in the allowed directories that the checks accept as a
/// vpnc-script, sorted.
pub(crate) fn vpnc_scripts() -> Vec<String> {
  // SAFETY: geteuid cannot fail.
  let caller = Caller {
    uid: unsafe { libc::geteuid() },
  };
  let mut scripts: Vec<String> = TRUSTED_PROGRAM_DIRS
    .iter()
    .filter_map(|dir| std::fs::read_dir(dir).ok())
    .flat_map(|entries| entries.filter_map(Result::ok))
    .map(|entry| entry.path().to_string_lossy().into_owned())
    .filter(|path| {
      let gateway = v5::Gateway::new(String::new(), "vpn.example.com".to_string());
      let info = v5::ConnectInfo::new(String::new(), gateway, Vec::new());
      let request = v5::ConnectRequest::new(info, String::new()).with_vpnc_script(Some(path.clone()));
      Vetted::connect(request, caller).is_ok()
    })
    .collect();
  scripts.sort();
  scripts.dedup();
  scripts
}

pub(crate) struct LegacyAuth;

impl LegacyAuth {
  async fn sign_in_v5(
    attempt: &Attempt,
    input: &AttemptInput,
    request: &v5::ConnectAuthRequest,
    vetted: &Vetted,
  ) -> Result<Signed<LegacySession>, Failure> {
    let (prompts_tx, mut prompts) = watch::channel(v5::VpnState::disconnected());
    let prompts_tx = Arc::new(prompts_tx);
    let mfa_slot: MfaSlot = Arc::default();
    let gateway_slot: GatewaySlot = Arc::default();
    let mfa = MfaPrompter::new(Arc::clone(&prompts_tx), Arc::clone(&mfa_slot));
    let picker = GatewayPrompter::new(prompts_tx, Arc::clone(&gateway_slot));
    let mode = input.gateway_mode();
    let mut step = if request.as_gateway {
      AuthStep::GatewayLogin
    } else {
      AuthStep::PortalConfig
    };
    let mut refused = None;
    let signing_in = auth_flow::build_connect_request(request, vetted, &mfa, &picker);
    tokio::pin!(signing_in);
    let signed_in = loop {
      tokio::select! {
        signed_in = &mut signing_in => break signed_in,
        Ok(()) = prompts.changed() => {
          let prompt = prompts.borrow_and_update().clone();
          match prompt {
            v5::VpnState::MfaChallenge(challenge) => {
              let code = attempt.ask_mfa(None, challenge.message().to_string()).await.ok();
              if let Some(answer) = mfa_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = answer.send(code.map(|code| code.expose().to_string()));
              }
            }
            v5::VpnState::GatewaySelect(offer) => {
              let preferred = offer.gateway().address.clone();
              let offered: Vec<_> = offer.gateways().iter().map(compat_v5::gateway).collect();
              let choice = match &mode {
                GatewayMode::Ask => match attempt.ask_gateway(preferred.clone(), offered).await {
                  Ok(GatewayChoice::Address(address)) => Some(address),
                  Ok(GatewayChoice::Auto) => Some(preferred),
                  Err(_) => None,
                },
                GatewayMode::Auto => Some(preferred),
                GatewayMode::Fixed { address } if offered.iter().any(|gateway| gateway.address == *address) => {
                  Some(address.clone())
                }
                GatewayMode::Fixed { address } => {
                  refused = Some(failure::of(
                    FailureKind::GatewayNotOffered { address: address.clone() },
                    "The portal does not offer this gateway",
                    Some(&request.server),
                  ));
                  None
                }
              };
              if let Some(answer) = gateway_slot.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = answer.send(choice);
              }
              step = AuthStep::GatewayLogin;
            }
            _ => continue,
          }
          attempt.authenticating(step, None, None);
        }
      }
    };
    let signed = signed_in.map_err(|error| {
      warn!("Sign-in of attempt {} failed: {error:#}", attempt.id());
      refused.unwrap_or_else(|| failure::failure(&error, Some(&request.server)))
    })?;
    Ok(Self::signed(signed, vetted.clone()))
  }

  fn signed(request: v5::ConnectRequest, vetted: Vetted) -> Signed<LegacySession> {
    let info = request.info();
    Signed {
      gateway: compat_v5::gateway(info.gateway()),
      gateways: info.gateways().iter().map(compat_v5::gateway).collect(),
      trying: None,
      skipped: Vec::new(),
      sign_in: SignInUse::Interactive,
      issued: None,
      session: LegacySession { request, vetted },
    }
  }
}

impl AuthFlow for LegacyAuth {
  type Session = LegacySession;

  fn sign_in<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
  ) -> BoxFuture<'a, Result<Signed<LegacySession>, Failure>> {
    Box::pin(async move {
      match &input.legacy {
        Some(LegacyInput::SignIn(request, vetted)) => Self::sign_in_v5(attempt, input, request, vetted).await,
        Some(LegacyInput::Cookie(request, vetted)) => Ok(Self::signed((**request).clone(), vetted.clone())),
        None => Err(failure::of(FailureKind::Internal, "the attempt has no request", None)),
      }
    })
  }

  /// The 1.6.1 sign-in leaves a cookie that never reached openconnect to
  /// expire on the gateway.
  fn logout(&self, session: LegacySession) -> BoxFuture<'static, ()> {
    info!(
      "Not starting the tunnel to {}; its gateway session expires on its own",
      session.request.gateway().server()
    );
    drop(session);
    Box::pin(async {})
  }

  fn extend<'a>(
    &'a self,
    _attempt: &'a Attempt,
    _input: &'a AttemptInput,
    _session: &'a LegacySession,
  ) -> BoxFuture<'a, Result<SessionInfo, Failure>> {
    Box::pin(async {
      Err(failure::of(
        FailureKind::Internal,
        "This backend cannot extend a session",
        None,
      ))
    })
  }
}

/// The 1.6.1 tunnel: one connection context for the process, which the
/// sleep monitor also drives, and the state it reports.
pub(crate) struct LegacyTunnel {
  context: Arc<VpnTaskContext>,
  states: watch::Receiver<v5::VpnState>,
}

impl LegacyTunnel {
  pub(crate) fn new() -> (Self, Arc<VpnTaskContext>) {
    let (states_tx, states) = watch::channel(v5::VpnState::disconnected());
    let context = Arc::new(VpnTaskContext::new(states_tx));
    let tunnel = Self {
      context: Arc::clone(&context),
      states,
    };
    (tunnel, context)
  }
}

impl Tunnel<LegacySession> for LegacyTunnel {
  fn start<'a>(
    &'a self,
    attempt: &'a Attempt,
    _input: &'a AttemptInput,
    signed: &'a Signed<LegacySession>,
    events: mpsc::UnboundedSender<TunnelEvent>,
  ) -> BoxFuture<'a, Result<Arc<dyn TunnelRun>, Failure>> {
    Box::pin(async move {
      let server = signed.gateway.address.clone();
      let mut states = self.states.clone();
      states.mark_unchanged();
      let LegacySession { request, vetted } = &signed.session;
      self.context.connect(request.clone(), vetted.clone()).await;
      if matches!(*states.borrow(), v5::VpnState::Disconnected(_)) {
        return Err(failure::of(
          FailureKind::TunnelFailed,
          "openconnect could not start the tunnel",
          Some(&server),
        ));
      }
      let run = Arc::new(LegacyRun {
        context: Arc::clone(&self.context),
        stopping: AtomicBool::new(false),
        interface: Mutex::new(None),
      });
      info!("Attempt {}: openconnect started for {server}", attempt.id());
      tokio::spawn(forward(states, events, Arc::clone(&run), server));
      Ok(run as Arc<dyn TunnelRun>)
    })
  }

  /// The connection thread runs, also past the attempt when its teardown
  /// outlasts the stop limit, as 1.6.1 counted it.
  fn busy(&self) -> bool {
    self.context.busy()
  }
}

struct LegacyRun {
  context: Arc<VpnTaskContext>,
  stopping: AtomicBool,
  interface: Mutex<Option<String>>,
}

impl TunnelRun for LegacyRun {
  fn stop(&self) -> BoxFuture<'static, ()> {
    self.stopping.store(true, Ordering::SeqCst);
    let context = Arc::clone(&self.context);
    Box::pin(async move {
      context.disconnect().await;
    })
  }

  fn statistics(&self) -> Option<TunnelStatistics> {
    let interface = self.interface.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
    let valid = !interface.starts_with('.')
      && interface
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
      return None;
    }
    let read = |name: &str| -> Option<u64> {
      std::fs::read_to_string(format!("/sys/class/net/{interface}/statistics/{name}"))
        .ok()?
        .trim()
        .parse()
        .ok()
    };
    Some(TunnelStatistics {
      rx_bytes: read("rx_bytes")?,
      tx_bytes: read("tx_bytes")?,
      rx_packets: read("rx_packets")?,
      tx_packets: read("tx_packets")?,
      age_ms: 0,
    })
  }
}

fn now_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |since| since.as_secs())
}

/// The tunnel's v5 states as tunnel events, until it ends or is stopped.
async fn forward(
  mut states: watch::Receiver<v5::VpnState>,
  events: mpsc::UnboundedSender<TunnelEvent>,
  run: Arc<LegacyRun>,
  server: String,
) {
  let mut up_once = false;
  let mut retries = 0;
  let mut budget: Option<Budget> = None;
  loop {
    let state = states.borrow_and_update().clone();
    let event = match state {
      v5::VpnState::Connected(info) => {
        up_once = true;
        retries = 0;
        budget = None;
        *run.interface.lock().unwrap_or_else(|e| e.into_inner()) = info.tun_iface().map(str::to_owned);
        Some(TunnelEvent::Up(Box::new(tunnel_up(&info))))
      }
      v5::VpnState::Reconnecting(_) if up_once => {
        retries += 1;
        let budget = *budget.get_or_insert_with(|| Budget::starting(now_secs()));
        Some(TunnelEvent::Reconnecting {
          retry: retries,
          gives_up_at: budget.gives_up_at(),
        })
      }
      v5::VpnState::Disconnected(_) if run.stopping.load(Ordering::SeqCst) => return,
      v5::VpnState::Disconnected(reason) => {
        let end = match reason {
          v5::DisconnectReason::SmartCardUnavailable => TunnelEnd::SmartCardRemoved,
          v5::DisconnectReason::User if up_once => TunnelEnd::Dropped { retries, failure: None },
          v5::DisconnectReason::User => TunnelEnd::Failed(failure::of(
            FailureKind::TunnelFailed,
            "openconnect ended before the tunnel came up",
            Some(&server),
          )),
        };
        let _ = events.send(TunnelEvent::Ended(end));
        return;
      }
      _ => None,
    };
    if let Some(event) = event
      && events.send(event).is_err()
    {
      return;
    }
    if states.changed().await.is_err() {
      return;
    }
  }
}

fn tunnel_up(info: &v5::ConnectedInfo) -> TunnelUp {
  let address = |text: &str, full: u8| match text.split_once('/') {
    Some((address, prefix)) => TunnelAddress {
      address: address.to_string(),
      prefix_length: prefix.parse().unwrap_or(full),
    },
    None => TunnelAddress {
      address: text.to_string(),
      prefix_length: full,
    },
  };
  TunnelUp {
    tunnel: TunnelConfiguration {
      interface: info.tun_iface().unwrap_or_default().to_string(),
      ipv4: info.ipv4().map(|text| address(text, 32)),
      ipv6: info.ipv6().map(|text| address(text, 128)),
      gateway_ip: String::new(),
      dns: Vec::new(),
      search_domains: Vec::new(),
      split_dns: Vec::new(),
      included_routes: Vec::new(),
      excluded_routes: Vec::new(),
      mtu: 0,
      truncated: false,
    },
    transport: TunnelTransport::Negotiating,
    session: info.session_info().map(|session| {
      let warning = |warning: &v5::SessionWarning| SessionWarning {
        prior_secs: warning.prior_secs,
        message: warning.message.clone(),
      };
      SessionInfo {
        expires_at: session
          .user_expires
          .map(u64::from)
          .or_else(|| session.lifetime_secs.map(|lifetime| now_secs() + u64::from(lifetime))),
        lifetime_warning: session.lifetime_warning.as_ref().map(warning),
        inactivity_warning: session.inactivity_warning.as_ref().map(warning),
        admin_logout_message: session.admin_logout_message.clone(),
        can_extend: false,
        extension: Extension::None,
      }
    }),
  }
}

#[cfg(test)]
mod tests {
  use std::io::{Read, Seek};

  use gp_protocol::{ClientProfile, IpPreference, Secret, SecretBytes, SsoMode, TunnelOptions};

  use super::*;

  const CALLER: Caller = Caller { uid: 4242 };

  fn target(certificate: Option<ClientCertificate>) -> Target {
    Target {
      server: "vpn.example.com".to_string(),
      as_gateway: false,
      client_certificate: certificate,
      ignore_tls_errors: false,
      profile: ClientProfile {
        os: ClientOs::Windows,
        os_version: Some("10".to_string()),
        user_agent: None,
        client_version: Some("6.3.0".to_string()),
      },
      sso: SsoMode::Embedded,
    }
  }

  fn request(certificate: Option<ClientCertificate>, vpnc_script: Option<&str>) -> ConnectAuthRequest {
    ConnectAuthRequest {
      target: target(certificate),
      credential: AuthCredential::Password {
        username: "alice".to_string(),
        password: Secret::new("hunter2-pw"),
      },
      gateway: GatewayMode::Ask,
      remember_sign_in: false,
      tunnel: TunnelOptions {
        mtu: 1300,
        reconnect_timeout_secs: 0,
        force_dpd_secs: 0,
        disable_ipv6: false,
        no_dtls: true,
        no_xmlpost: false,
        local_hostname: None,
        vpnc_script: vpnc_script.map(str::to_owned),
        dns_domains: vec![],
        hip: false,
        gateway_ip: IpPreference::Auto,
        auto_extend_session: false,
      },
    }
  }

  fn rejected_kind(refusal: Refusal) -> FailureKind {
    match refusal {
      Refusal::Rejected(failure) => failure.kind,
      Refusal::Invalid(message) => panic!("invalid: {message}"),
    }
  }

  #[test]
  fn a_v6_sign_in_runs_as_its_v5_form() {
    let pkcs11 = ClientCertificate::Pkcs11 {
      uri: "pkcs11:token=PIV;id=%01".to_string(),
      pin: Some(Secret::new("S3cr3t-PIN-4711&x")),
    };
    let Ok(LegacyInput::SignIn(v5_request, vetted)) = vet_sign_in(&request(Some(pkcs11), None), CALLER) else {
      panic!("refused");
    };
    assert_eq!(
      vetted.certificate_arg().as_deref(),
      Some("pkcs11:token=PIV;id=%01?pin-value=S3cr3t-PIN-4711%26x")
    );
    assert_eq!(vetted.uid, CALLER.uid);
    assert!(!v5_request.as_gateway);
    assert_eq!(v5_request.os.as_ref().map(v5::ClientOs::as_str), Some("Windows"));
    assert_eq!(v5_request.args.mtu(), 1300);
    assert!(v5_request.args.no_dtls());
    assert_eq!(v5_request.args.reconnect_timeout(), 300);
    assert_eq!(v5_request.args.client_version().as_deref(), Some("6.3.0"));
    assert!(matches!(
      v5_request.credential,
      v5::AuthCredential::Password { ref password, .. } if password == "hunter2-pw"
    ));
  }

  #[test]
  fn certificate_data_is_pinned_in_sealed_memory() {
    let file = ClientCertificate::File {
      certificate: SecretBytes::new(b"CERTIFICATE".to_vec()).unwrap(),
      key: Some(SecretBytes::new(b"KEY".to_vec()).unwrap()),
      key_password: Some(Secret::new("hunter2-pw")),
    };
    let (probe, vetted) = vet_probe(&target(Some(file)), CALLER).unwrap();
    assert_eq!(probe.key_password.as_deref(), Some("hunter2-pw"));
    assert_eq!(probe.certificate, None);
    let Some(Credential::File(certificate)) = &vetted.certificate else {
      panic!("no certificate");
    };
    let path = vetted.certificate_arg().unwrap();
    assert!(path.starts_with("/proc/self/fd/"), "{path}");
    let mut contents = String::new();
    File::open(&path).unwrap().read_to_string(&mut contents).unwrap();
    assert_eq!(contents, "CERTIFICATE");
    let mut copy = File::from(certificate.try_clone().unwrap());
    copy.rewind().unwrap();
    assert!(copy.write_all(b"changed").is_err(), "the copy is not sealed");
    assert!(copy.set_len(0).is_err(), "the copy is not sealed");
    assert!(matches!(vetted.sslkey, Some(Credential::File(_))));
  }

  #[test]
  fn refusals_name_the_field() {
    let with_pin = ClientCertificate::Pkcs11 {
      uri: "pkcs11:id=%01?pin-value=1234".to_string(),
      pin: None,
    };
    assert_eq!(
      rejected_kind(vet_probe(&target(Some(with_pin)), CALLER).unwrap_err()),
      FailureKind::RequestRejected {
        field: RejectedField::Pkcs11Uri
      }
    );
    let module = ClientCertificate::Pkcs11 {
      uri: "pkcs11:module-path=/tmp/evil.so;id=%01".to_string(),
      pin: None,
    };
    assert_eq!(
      rejected_kind(vet_sign_in(&request(Some(module), None), CALLER).err().unwrap()),
      FailureKind::RequestRejected {
        field: RejectedField::Pkcs11Uri
      }
    );
    assert_eq!(
      rejected_kind(
        vet_sign_in(&request(None, Some("/tmp/script.sh")), CALLER)
          .err()
          .unwrap()
      ),
      FailureKind::RequestRejected {
        field: RejectedField::VpncScript
      }
    );
    let empty = ClientCertificate::File {
      certificate: SecretBytes::default(),
      key: None,
      key_password: None,
    };
    assert_eq!(
      rejected_kind(vet_probe(&target(Some(empty)), CALLER).unwrap_err()),
      FailureKind::FileUnreadable {
        field: FileField::Certificate
      }
    );
    let mut nul = request(None, None);
    nul.target.profile.user_agent = Some("x\0".to_string());
    assert!(matches!(vet_sign_in(&nul, CALLER), Err(Refusal::Invalid(_))));
    let mut saved = request(None, None);
    saved.credential = AuthCredential::Saml {
      username: "alice".into(),
      prelogin_cookie: None,
      portal_userauthcookie: None,
      token: Some(Secret::new("cookie-ABCDEF")),
    };
    assert!(matches!(
      rejected_kind(vet_sign_in(&saved, CALLER).err().unwrap()),
      FailureKind::SamlRejected { .. }
    ));
  }

  #[test]
  fn probe_errors_keep_their_kind() {
    let table = [
      ("Incorrect PIN: C_Login", false, FailureKind::PinIncorrect),
      (
        "The server's certificate has expired: vpn.example.com",
        false,
        FailureKind::ServerCertificate {
          reason: CertificateReason::Expired,
        },
      ),
      (
        "The server requires a client certificate: vpn.example.com",
        true,
        FailureKind::ClientCertificateRequired,
      ),
      ("handshake failure", true, FailureKind::ClientCertificateRequired),
      ("Prelogin error: x", false, FailureKind::Protocol),
      ("Unsupported SAML binding: ARTIFACT", false, FailureKind::Protocol),
      (
        "The probe of vpn.example.com did not finish within 30 seconds",
        false,
        FailureKind::Network,
      ),
      ("something", false, FailureKind::Internal),
    ];
    for (message, cert_needed, kind) in table {
      let reply = probe_reply(
        v5::ProbeReply::Error {
          message: message.to_string(),
          cert_needed,
        },
        "vpn.example.com",
      );
      let ProbeReply::Error { failure } = reply else {
        panic!("{reply:?}");
      };
      assert_eq!(failure.kind, kind, "{message}");
      assert_eq!(failure.server.as_deref(), Some("vpn.example.com"));
    }
    let saml = probe_reply(
      v5::ProbeReply::Saml {
        saml_request: "https://idp.example.com/sso".to_string(),
        supports_browser: true,
      },
      "vpn.example.com",
    );
    assert!(matches!(
      saml,
      ProbeReply::Prompt {
        prompt: AuthPrompt::Saml {
          saml_method: SamlMethod::Redirect,
          ..
        }
      }
    ));
  }

  #[test]
  fn v5_tunnel_facts_become_a_tunnel_configuration() {
    let gateway = v5::Gateway::new("gw".into(), "gw.example.com".into());
    let info = v5::ConnectInfo::new("vpn.example.com".into(), gateway, vec![]);
    let session = v5::SessionInfo {
      user_expires: Some(1_700_043_200),
      lifetime_secs: Some(43_200),
      allow_extend_session: true,
      ..Default::default()
    };
    let connected = v5::ConnectedInfo::new(info, Some(session)).with_tunnel(
      Some("tun0".into()),
      Some("10.0.0.2".into()),
      Some("fd00::2/64".into()),
    );
    let up = tunnel_up(&connected);
    assert_eq!(up.tunnel.interface, "tun0");
    assert_eq!(up.tunnel.ipv4.as_ref().unwrap().prefix_length, 32);
    let ipv6 = up.tunnel.ipv6.unwrap();
    assert_eq!((ipv6.address.as_str(), ipv6.prefix_length), ("fd00::2", 64));
    let session = up.session.unwrap();
    assert_eq!(session.expires_at, Some(1_700_043_200));
    assert!(!session.can_extend, "this backend cannot extend");
  }

  #[test]
  fn listed_scripts_pass_the_checks() {
    for script in vpnc_scripts() {
      assert!(
        TRUSTED_PROGRAM_DIRS.iter().any(|dir| script.starts_with(dir)),
        "{script}"
      );
    }
  }
}
