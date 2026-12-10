//! Server-side authentication handoff (wire-protocol v3).
//!
//! The GUI hands the backend a [`ProbeRequest`] / [`ConnectAuthRequest`]
//! instead of doing the portal HTTP itself. The backend owns the whole flow —
//! prelogin (including the PKCS#11 mTLS), gateway login, and starting the
//! tunnel — so a GUI that links none of this (gp-client) can still connect.
//!
//! This mirrors the proven client-side prelogin/gateway-login flow, moved into
//! the service so the (webkit-free) GUI never links it.

use anyhow::{Context, bail};
use gp_protocol::v5::{
  AuthCredential, ConnectAuthRequest, ConnectInfo, ConnectRequest, MfaChallengeInfo, ProbeReply, ProbeRequest, VpnState,
};
use gpapi::{
  auth::SamlAuthData,
  credential::{Credential, PasswordCredential},
  error::{ServerTlsErrorKind, TokenError},
  gateway::{Gateway, GatewayLogin, gateway_login},
  gp_params::{ClientOs, GpParams},
  portal::{PortalConfig, PortalConfigResult, Prelogin, prelogin, retrieve_config},
};
use log::{info, warn};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tokio::sync::{oneshot, watch};

use crate::compat_v5;
use crate::dbus_service::Probing;
use crate::guard::Vetted;

/// How long a probe may take, so neither a server that never answers nor a
/// token that stops responding keeps the call or another user's connect
/// waiting.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// The probe threads that may run at once, ones stuck in a token call past
/// [`PROBE_TIMEOUT`] included.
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

/// Parked interactive-MFA request: the connect flow stores a oneshot here while
/// the GUI is prompted for the code; `submit_mfa` resolves it with the code,
/// and a disconnect cancels the sign-in waiting on it.
pub type MfaSlot = Arc<Mutex<Option<oneshot::Sender<Option<String>>>>>;

/// Emits the `MfaChallenge` state to the GUI and awaits the entered one-time
/// code. Mirrors the GUI-side PIN prompt bridge, one hop further back.
pub struct MfaPrompter {
  vpn_state_tx: Arc<watch::Sender<VpnState>>,
  slot: MfaSlot,
}

impl MfaPrompter {
  pub fn new(vpn_state_tx: Arc<watch::Sender<VpnState>>, slot: MfaSlot) -> Self {
    Self { vpn_state_tx, slot }
  }

  /// Show the challenge and wait for the code; `None` if the user cancelled.
  pub(crate) async fn prompt(&self, message: String) -> Option<String> {
    let (tx, rx) = oneshot::channel::<Option<String>>();
    *self.slot.lock().unwrap() = Some(tx);
    self
      .vpn_state_tx
      .send(VpnState::MfaChallenge(Box::new(MfaChallengeInfo::new(message))))
      .ok();
    rx.await.unwrap_or(None)
  }
}

/// Parked gateway-selection request: the portal connect flow stores a oneshot
/// here while the GUI shows the gateway picker; `select_gateway` resolves it
/// with the chosen gateway's address, and a disconnect cancels the sign-in
/// waiting on it.
pub type GatewaySlot = Arc<Mutex<Option<oneshot::Sender<Option<String>>>>>;

/// Emits the `GatewaySelect` state to the GUI and awaits the chosen gateway.
/// Mirrors [`MfaPrompter`] for the portal's multi-gateway case.
pub struct GatewayPrompter {
  vpn_state_tx: Arc<watch::Sender<VpnState>>,
  slot: GatewaySlot,
}

impl GatewayPrompter {
  pub fn new(vpn_state_tx: Arc<watch::Sender<VpnState>>, slot: GatewaySlot) -> Self {
    Self { vpn_state_tx, slot }
  }

  /// Show the picker (preferred pre-selected, full list attached) and wait for
  /// the chosen gateway address; `None` if the user cancelled.
  pub(crate) async fn prompt(&self, portal: String, preferred: &Gateway, gateways: &[Gateway]) -> Option<String> {
    let (tx, rx) = oneshot::channel::<Option<String>>();
    *self.slot.lock().unwrap() = Some(tx);
    self
      .vpn_state_tx
      .send(VpnState::GatewaySelect(Box::new(compat_v5::connect_info(
        portal, preferred, gateways,
      ))))
      .ok();
    rx.await.unwrap_or(None)
  }
}

/// Gateway login that answers interactive MFA / token challenges: on a
/// `Challenge`, prompt the GUI, then resubmit with the entered code + the
/// challenge token until the gateway returns a cookie (or the user cancels).
async fn gateway_login_mfa(
  server: &str,
  cred: &Credential,
  params: &GpParams,
  mfa: &MfaPrompter,
) -> anyhow::Result<String> {
  let mut result = gateway_login(server, cred, params, None)
    .await
    .context("gateway login failed")?;
  loop {
    match result {
      GatewayLogin::Authenticated(authentication) => return Ok(authentication.into_cookie()),
      GatewayLogin::Mfa(message, input_str) => {
        info!("Gateway issued an MFA challenge; prompting the user for a code");
        let code = mfa.prompt(message).await.context("MFA challenge cancelled")?;
        let mut p = params.clone();
        p.set_input_str(&input_str);
        p.set_otp(&code);
        result = gateway_login(server, cred, &p, None)
          .await
          .context("MFA gateway login failed")?;
      }
    }
  }
}

/// Portal getconfig that answers interactive MFA / token challenges, the same
/// way [`gateway_login_mfa`] does for the gateway: in portal mode the RSA/OTP
/// challenge is normally issued by the *portal*, and the later gateway login
/// reuses the portal cookie without re-challenging.
async fn retrieve_config_mfa(
  server: &str,
  cred: &Credential,
  params: &GpParams,
  mfa: &MfaPrompter,
) -> anyhow::Result<PortalConfig> {
  let mut result = retrieve_config(server, cred, params)
    .await
    .context("failed to retrieve the portal configuration")?;
  loop {
    match result {
      PortalConfigResult::Config(config) => return Ok(*config),
      PortalConfigResult::Mfa(message, input_str) => {
        info!("Portal issued an MFA challenge; prompting the user for a code");
        let code = mfa.prompt(message).await.context("MFA challenge cancelled")?;
        let mut p = params.clone();
        p.set_input_str(&input_str);
        p.set_otp(&code);
        result = retrieve_config(server, cred, &p)
          .await
          .context("MFA portal config retrieval failed")?;
      }
    }
  }
}

/// Rebuild the `GpParams` the portal HTTP needs, with the vetted client
/// certificate/key, TLS policy and caller, for whom token logins are made.
/// `is_gateway` selects the prelogin/config
/// endpoint family: the direct-gateway flow (`true`) or the portal flow
/// (`false`).
fn gp_params(
  vetted: &Vetted,
  key_password: Option<String>,
  os: Option<ClientOs>,
  os_version: Option<String>,
  user_agent: Option<String>,
  is_gateway: bool,
) -> GpParams {
  let mut builder = GpParams::builder();
  if let Some(ua) = user_agent.as_deref() {
    builder.user_agent(ua);
  }
  if let Some(os) = os {
    builder.client_os(os);
  }
  if let Some(v) = os_version {
    builder.os_version(v);
  }
  builder
    .ignore_tls_errors(vetted.ignore_tls_errors)
    .certificate(vetted.certificate_arg())
    .sslkey(vetted.sslkey_arg())
    .key_password(key_password)
    .pkcs11_user(vetted.uid);

  let mut params = builder.build();
  params.set_is_gateway(is_gateway);
  params
}

/// `GpParams` built from a [`ConnectAuthRequest`]'s prelogin/mTLS context.
fn gp_params_from(req: &ConnectAuthRequest, vetted: &Vetted, is_gateway: bool) -> GpParams {
  gp_params(
    vetted,
    req.key_password.clone(),
    req.os.as_ref().map(compat_v5::client_os),
    req.os_version.clone(),
    req.user_agent.clone(),
    is_gateway,
  )
}

/// Run prelogin and report which authentication the server wants, within
/// [`PROBE_TIMEOUT`]. The mTLS client cert (PKCS#11) is exercised here: a
/// `cert_needed` error means the server rejected the TLS handshake or
/// demanded a cert we didn't present. `probing` goes with the probe's
/// thread, which a blocking token call can keep past the reply.
pub async fn probe(req: ProbeRequest, vetted: Vetted, probing: Probing) -> ProbeReply {
  let server = req.server.clone();
  probe_within(&PROBES, PROBE_TIMEOUT, &server, probing, move || async move {
    prelogin_reply(&req, &vetted).await
  })
  .await
}

/// Run `prelogin` on a thread of its own, if `slots` has room, and wait at
/// most `limit` for its reply. The thread drops the prelogin after `limit`,
/// which ends a server that never answers, but not a token call: that blocks
/// the thread, so on expiry the thread is left to finish on its own, keeping
/// its slot and `held` until then.
pub(crate) async fn probe_within<F>(
  slots: &'static ProbeSlots,
  limit: Duration,
  server: &str,
  held: impl Send + 'static,
  prelogin: impl FnOnce() -> F + Send + 'static,
) -> ProbeReply
where
  F: Future<Output = ProbeReply>,
{
  let Some(slot) = slots.take() else {
    warn!("refused a probe of {server}: {} probes are still running", slots.max);
    return probe_error("Too many probes are still running. Try again later.".to_string());
  };
  let (reply_tx, reply_rx) = oneshot::channel();
  let probed = server.to_string();
  let spawned = thread::Builder::new().name("probe".to_string()).spawn(move || {
    let _held = (slot, held);
    let _ = reply_tx.send(run_probe(&probed, limit, prelogin()));
  });
  if let Err(err) = spawned {
    warn!("cannot start the probe of {server}: {err}");
    return probe_error(format!("Cannot probe {server}: {err}"));
  }
  match tokio::time::timeout(limit, reply_rx).await {
    Ok(Ok(reply)) => reply,
    Ok(Err(_)) => {
      warn!("the probe of {server} ended without a reply");
      probe_error(format!("The probe of {server} failed"))
    }
    Err(_) => {
      warn!("the probe of {server} did not finish within {limit:?}");
      overdue(server, limit)
    }
  }
}

/// `prelogin` on a runtime of its own, for the probe's thread, dropped after
/// `limit`, which closes its connection and token session.
fn run_probe(server: &str, limit: Duration, prelogin: impl Future<Output = ProbeReply>) -> ProbeReply {
  let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
    Ok(runtime) => runtime,
    Err(err) => return probe_error(format!("Cannot probe {server}: {err}")),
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

fn overdue(server: &str, limit: Duration) -> ProbeReply {
  probe_error(format!(
    "The probe of {server} did not finish within {} seconds",
    limit.as_secs()
  ))
}

fn probe_error(message: String) -> ProbeReply {
  ProbeReply::Error {
    message,
    cert_needed: false,
  }
}

async fn prelogin_reply(req: &ProbeRequest, vetted: &Vetted) -> ProbeReply {
  let params = gp_params(
    vetted,
    req.key_password.clone(),
    req.os.as_ref().map(compat_v5::client_os),
    req.os_version.clone(),
    req.user_agent.clone(),
    req.as_gateway,
  );

  match prelogin(&req.server, &params).await {
    Ok(Prelogin::Saml(saml)) => ProbeReply::Saml {
      saml_request: saml.saml_request().to_string(),
      supports_browser: saml.support_default_browser(),
    },
    Ok(Prelogin::Standard(standard)) => ProbeReply::Standard {
      username_label: standard.label_username().to_string(),
      password_label: standard.label_password().to_string(),
    },
    Err(err) => {
      let message = err.to_string();
      let cert_needed = match ServerTlsErrorKind::from_error(&err) {
        Some(kind) => kind == ServerTlsErrorKind::ClientCertificateRequired,
        None => message.to_lowercase().contains("certificate"),
      };
      ProbeReply::Error { message, cert_needed }
    }
  }
}

/// Build the gateway `Credential` from the GUI-supplied auth result.
///
/// For `CertOnly` we don't yet know the exact credential a pure-cert gateway
/// expects — that depends on what its prelogin returns — so we run prelogin and
/// surface the answer as an error the GUI can act on (fall into the password or
/// SAML flow). This is intentionally explicit until verified against a real
/// cert-auth gateway.
async fn resolve_credential(req: &ConnectAuthRequest, params: &GpParams) -> anyhow::Result<Credential> {
  match &req.credential {
    AuthCredential::Password { username, password } => Ok(PasswordCredential::new(username, password).into()),

    AuthCredential::Saml {
      username,
      prelogin_cookie,
      portal_userauthcookie,
    } => {
      let data = SamlAuthData::new(
        Some(username.clone()),
        prelogin_cookie.clone(),
        portal_userauthcookie.clone(),
      )
      .context("invalid SAML auth data")?;
      Ok(Credential::from(data))
    }

    AuthCredential::CertOnly => match prelogin(&req.server, params).await? {
      Prelogin::Standard(_) => bail!(
        "This gateway asks for a username and password — probe it and provide credentials \
         (cert-only login for standard-auth gateways is not implemented yet)"
      ),
      Prelogin::Saml(_) => bail!(
        "This gateway uses SAML SSO — run the sign-in flow and pass the resulting cookie \
         (cert-only cannot complete SAML on its own)"
      ),
    },
  }
}

/// Full connect: prelogin context → credential → gateway login → build a
/// [`ConnectRequest`] with the resulting cookie. The caller feeds the request
/// to the existing tunnel path (`VpnTaskContext::connect`), so all state
/// broadcasting is unchanged.
pub async fn build_connect_request(
  req: &ConnectAuthRequest,
  vetted: &Vetted,
  mfa: &MfaPrompter,
  gw: &GatewayPrompter,
) -> anyhow::Result<ConnectRequest> {
  // Prelogin/mTLS + credential resolution use the endpoint family the server
  // is (gateway or portal); `resolve_credential`'s CertOnly prelogin must hit
  // the same one.
  let params = gp_params_from(req, vetted, req.as_gateway);
  let cred = resolve_credential(req, &params).await?;

  let (info, cookie) = if req.as_gateway {
    connect_via_gateway(req, &cred, &params, mfa).await?
  } else {
    connect_via_portal(req, &cred, &params, mfa, gw).await?
  };

  // The GUI's `args` carry the tunnel options; the cookie is filled in here.
  // Credentials, programs and the CSD uid come from `vetted`.
  let a = &req.args;
  let mut request = ConnectRequest::new(info, cookie)
    .with_key_password(req.key_password.clone())
    .with_user_agent(req.user_agent.clone())
    .with_os(req.os.clone())
    .with_os_version(req.os_version.clone())
    .with_mtu(a.mtu())
    .with_disable_ipv6(a.disable_ipv6())
    .with_no_dtls(a.no_dtls())
    .with_no_xmlpost(a.no_xmlpost())
    .with_force_dpd(a.force_dpd())
    .with_hip(a.hip())
    .with_allow_extend_session(a.allow_extend_session())
    .with_dns_domains(a.dns_domains());

  if a.reconnect_timeout() > 0 {
    request = request.with_reconnect_timeout(a.reconnect_timeout());
  }
  if let Some(host) = a.local_hostname() {
    request = request.with_local_hostname(Some(host));
  }
  if let Some(v) = a.client_version() {
    request = request.with_client_version(&v);
  }

  Ok(vetted.apply(request))
}

/// Direct-gateway login: the server is its own only gateway.
async fn connect_via_gateway(
  req: &ConnectAuthRequest,
  cred: &Credential,
  params: &GpParams,
  mfa: &MfaPrompter,
) -> anyhow::Result<(ConnectInfo, String)> {
  info!("Performing gateway login for {}", req.server);
  let cookie = gateway_login_mfa(&req.server, cred, params, mfa).await?;

  let gateway = Gateway::new(req.server.clone(), req.server.clone());
  let info = compat_v5::connect_info(req.server.clone(), &gateway, std::slice::from_ref(&gateway));
  Ok((info, cookie))
}

/// Portal login: retrieve the gateway list with the portal credential, pick a
/// gateway, and log into it with the portal cookie (no second interactive
/// auth). `portal_params` must have `is_gateway = false`.
async fn connect_via_portal(
  req: &ConnectAuthRequest,
  cred: &Credential,
  portal_params: &GpParams,
  mfa: &MfaPrompter,
  gw: &GatewayPrompter,
) -> anyhow::Result<(ConnectInfo, String)> {
  info!("Retrieving portal config for {}", req.server);

  // Region drives gateway preference; best-effort (an empty region falls back
  // to the lowest-priority gateway). A smart-card error ends the connect: the
  // config retrieval would try a PIN the card refused again.
  let region = match prelogin(&req.server, portal_params).await {
    Ok(prelogin) => prelogin.region().to_string(),
    Err(err) if TokenError::from_error(&err).is_some() => return Err(err),
    Err(_) => String::new(),
  };

  let mut portal_config = retrieve_config_mfa(&req.server, cred, portal_params, mfa).await?;

  if portal_config.gateways().is_empty() {
    bail!("the portal returned no gateways");
  }
  portal_config.sort_gateways(&region);

  // Clone out of the borrow so the async gateway login below doesn't hold it.
  let preferred = portal_config.find_preferred_gateway(&region).clone();
  let all_gateways: Vec<Gateway> = portal_config.gateways().into_iter().cloned().collect();

  // More than one gateway: let the user pick (preferred pre-selected). A single
  // gateway connects straight through, and a cancelled picker aborts the
  // connect like a cancelled MFA prompt.
  let selected = if all_gateways.len() > 1 {
    info!("Portal offered {} gateways; prompting for a choice", all_gateways.len());
    let chosen = gw
      .prompt(req.server.clone(), &preferred, &all_gateways)
      .await
      .context("gateway selection cancelled")?;
    all_gateways
      .iter()
      .find(|g| g.server() == chosen)
      .cloned()
      .ok_or_else(|| anyhow::anyhow!("selected gateway is not in the portal's list: {chosen}"))?
  } else {
    preferred
  };
  info!("Portal selected gateway: {} ({})", selected.name(), selected.server());

  // The gateway login authenticates with the portal's auth cookie, over the
  // gateway endpoint family.
  let mut gateway_params = portal_params.clone();
  gateway_params.set_is_gateway(true);
  let gw_cred: Credential = portal_config.auth_cookie().into();
  let cookie = gateway_login_mfa(selected.server(), &gw_cred, &gateway_params, mfa).await?;

  let info = compat_v5::connect_info(req.server.clone(), &selected, &all_gateways);
  Ok((info, cookie))
}

#[cfg(test)]
mod tests {
  use std::net::TcpListener;
  use std::time::Instant;

  use super::*;

  fn current_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap()
  }

  fn timed_out(reply: &ProbeReply) -> bool {
    matches!(reply, ProbeReply::Error { message, cert_needed: false } if message.contains("did not finish"))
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
    let req = ProbeRequest {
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
      prelogin_reply(&req, &vetted).await
    }));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(timed_out(&reply), "{reply:?}");

    wait_until(
      || SLOTS.running.load(Ordering::Acquire) == 0 && Arc::strong_count(&held) == 1,
      "the stopped probe kept its slot",
    );
    let next = current_thread().block_on(probe_within(&SLOTS, limit, &server, (), || async {
      probe_error("ran".to_string())
    }));
    assert!(
      matches!(&next, ProbeReply::Error { message, .. } if message == "ran"),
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
      probe_error("released".to_string())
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
      matches!(&refused, ProbeReply::Error { message, .. } if message.contains("Too many")),
      "{refused:?}"
    );

    drop(release);
    wait_until(
      || SLOTS.running.load(Ordering::Acquire) == 0 && Arc::strong_count(&held) == 1,
      "the released probe kept its slot",
    );
  }
}
