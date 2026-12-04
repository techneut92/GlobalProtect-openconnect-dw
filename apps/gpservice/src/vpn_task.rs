use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use std::{sync::Arc, thread};

use gpapi::{
  service::{
    request::{ConnectAuthRequest, ConnectRequest},
    vpn_state::{ConnectedInfo, DisconnectReason, VpnState},
  },
  session::{SessionInfo, SessionWarning},
  utils::pkcs11::token_present,
};
use log::{info, warn};
use openconnect::{ConnectEnd, Vpn, VpnBuilder};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::gateway_pin::GatewayRoute;
use crate::guard::{Credential, Vetted};

/// A request from the D-Bus front-end, already admitted and vetted there.
pub(crate) enum ServiceRequest {
  Connect(Box<ConnectRequest>, Vetted, Starting),
  ConnectAuth(Box<ConnectAuthRequest>, Vetted, Starting),
  Disconnect,
}

/// A connect from the moment it is queued until it has started its tunnel or
/// failed, so [`VpnTaskContext::busy`] covers the sign-in before the tunnel.
pub(crate) struct Starting(Arc<AtomicUsize>);

impl Drop for Starting {
  fn drop(&mut self) {
    self.0.fetch_sub(1, Ordering::SeqCst);
  }
}

/// How long to wait for the network to come back (polled every second) before
/// (re)attempting a reconnect, and how many times to re-establish a tunnel that
/// died unexpectedly (e.g. openconnect's own reconnect gave up after a resume)
/// before giving up.
const NETWORK_WAIT: Duration = Duration::from_secs(10);
/// How long a disconnect waits for openconnect to tear the tunnel down before
/// giving up. A logout POST against an already-dead gateway session can hang;
/// neither a user disconnect nor a service shutdown (which awaits `disconnect`)
/// may block on it, or systemd SIGABRTs the stop job (GPS-3).
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RECONNECT_ATTEMPTS: u32 = 10;
/// On resume, how many seconds to keep retrying the gateway re-pin (polled every
/// second) while the NIC comes back before triggering openconnect's reconnect.
const RESUME_NETWORK_WAIT_SECS: u32 = 10;
/// How long a connect waits for the previous connection thread to finish
/// once that thread has reported the tunnel down.
const THREAD_END_GRACE: Duration = Duration::from_secs(2);

/// A tunnel and the checked inputs it was built from. openconnect opens the
/// certificate and key through their `/proc/self/fd` paths only after it has
/// reached the gateway, so their descriptors must live as long as the `Vpn`.
struct Tunnel {
  vpn: Vpn,
  _pinned: Vetted,
}

pub(crate) struct VpnTaskContext {
  vpn_handle: Arc<RwLock<Option<Tunnel>>>,
  vpn_state_tx: Arc<watch::Sender<VpnState>>,
  disconnect_rx: RwLock<Option<oneshot::Receiver<()>>>,
  /// Last `ConnectedInfo` sent, kept so the Reconnecting/re-Connected
  /// transitions can carry the same gateway/session details. Std mutex: it is
  /// touched from openconnect's callback thread, never held across awaits.
  connected_info: Arc<std::sync::Mutex<Option<Box<ConnectedInfo>>>>,
  /// The connection thread, which owns its request and checked inputs until
  /// it ends. Locked for the whole of a connect, so only one starts at a time.
  connection: Mutex<Option<JoinHandle<()>>>,
  /// Connects queued or signing in; see [`Starting`].
  starting: Arc<AtomicUsize>,
  /// Set when the user asked to disconnect, so the connection thread knows an
  /// exit was intentional and must NOT be retried.
  user_disconnect: Arc<AtomicBool>,
  /// The gateway's host route (captured over the physical NIC at connect time),
  /// re-asserted on resume so openconnect's in-place reconnect reaches the portal
  /// even after the NIC flap drops the route. Std mutex: touched from openconnect's
  /// callback thread, never held across awaits.
  gateway_route: Arc<std::sync::Mutex<Option<GatewayRoute>>>,
}

impl VpnTaskContext {
  pub fn new(vpn_state_tx: watch::Sender<VpnState>) -> Self {
    Self {
      vpn_handle: Default::default(),
      vpn_state_tx: Arc::new(vpn_state_tx),
      disconnect_rx: Default::default(),
      connected_info: Default::default(),
      connection: Default::default(),
      starting: Default::default(),
      user_disconnect: Arc::new(AtomicBool::new(false)),
      gateway_route: Default::default(),
    }
  }

  /// Build an MFA prompter that emits `MfaChallenge` on this task's state
  /// channel and awaits the code parked in `slot` (resolved by `submit_mfa`).
  pub fn mfa_prompter(&self, slot: crate::auth_flow::MfaSlot) -> crate::auth_flow::MfaPrompter {
    crate::auth_flow::MfaPrompter::new(self.vpn_state_tx.clone(), slot)
  }

  /// Build a gateway prompter that emits `GatewaySelect` on this task's state
  /// channel and awaits the pick parked in `slot` (resolved by `select_gateway`).
  pub fn gateway_prompter(&self, slot: crate::auth_flow::GatewaySlot) -> crate::auth_flow::GatewayPrompter {
    crate::auth_flow::GatewayPrompter::new(self.vpn_state_tx.clone(), slot)
  }

  /// Count a connect as [`busy`](Self::busy) until the guard drops.
  pub fn starting(&self) -> Starting {
    self.starting.fetch_add(1, Ordering::SeqCst);
    Starting(Arc::clone(&self.starting))
  }

  /// Start a tunnel, unless a connection thread is still running: the
  /// published state is not proof of that, since a failed or prompting
  /// ConnectAuth also sets it. A refused connect publishes the current state
  /// again, so a client waiting on it stops waiting.
  pub async fn connect(&self, req: ConnectRequest, vetted: Vetted) {
    let mut connection = self.connection.lock().await;
    if let Some(thread) = connection.as_ref()
      && !ended(thread, THREAD_END_GRACE).await
    {
      warn!("A VPN connection is still running or shutting down; ignoring the connect request");
      self.vpn_state_tx.send_modify(|_| ());
      return;
    }

    // Fresh connection: clear the disconnect flag.
    self.user_disconnect.store(false, Ordering::SeqCst);

    let vpn_state_tx = self.vpn_state_tx.clone();
    let info = req.info().clone();
    let allow_extend_session = req.args().allow_extend_session();
    let server = host_of(req.gateway().server());
    // Resolve the gateway once now, while the network is healthy, so the
    // connection thread can capture its physical route without a DNS lookup that
    // would later route through a dead tunnel.
    let gateway_ip = resolve_ip(&server);
    let vpn_handle = Arc::clone(&self.vpn_handle);
    let connected_info = Arc::clone(&self.connected_info);
    let user_disconnect = Arc::clone(&self.user_disconnect);
    let gateway_route = Arc::clone(&self.gateway_route);

    let Some(tunnel) = build_vpn(&req, &vetted, &connected_info, &vpn_state_tx) else {
      vpn_state_tx.send(VpnState::disconnected()).ok();
      return;
    };

    vpn_handle.write().await.replace(tunnel);
    let connect_info = Box::new(info.clone());
    vpn_state_tx.send(VpnState::Connecting(connect_info)).ok();

    let (disconnect_tx, disconnect_rx) = oneshot::channel::<()>();
    self.disconnect_rx.write().await.replace(disconnect_rx);

    // Spawn a new thread to process the VPN connection, cannot use tokio::spawn here.
    // Otherwise, it will block the tokio runtime and cannot send the VPN state to the channel.
    // The thread owns `req` and `vetted`, which a rebuild after an unexpected
    // drop starts from (same cookie, no re-auth).
    *connection = Some(thread::spawn(move || {
      let mut attempt = 0u32;
      // Set once we detect the smart card was pulled, so the terminal
      // Disconnected carries the reason (GPS-2) and the retry loop stops
      // immediately instead of burning its whole budget re-failing the
      // client-cert lookup against an absent token.
      let mut reason = DisconnectReason::User;
      loop {
        // A disconnect that arrived while we were rebuilding (below) must not
        // resurrect the tunnel to Connected. This top-of-loop check catches a
        // request that landed before we re-enter the mainloop; the callback
        // below catches the residual window (request lands after this check but
        // before the new session's command pipe is live). Together they close
        // GPS-7.
        if user_disconnect.load(Ordering::SeqCst) {
          break;
        }
        // Run openconnect's mainloop (blocks). The callback fires on each
        // (re)connect; openconnect handles its own internal reconnects too.
        let end = {
          let vpn_state_tx = vpn_state_tx.clone();
          let connected_info_clone = Arc::clone(&connected_info);
          let info = info.clone();
          let gateway_route = Arc::clone(&gateway_route);
          let gateway_ip = gateway_ip.clone();
          let user_disconnect_cb = Arc::clone(&user_disconnect);
          vpn_handle.blocking_read().as_ref().map(|tunnel| {
            tunnel.vpn.connect(move |vpn_session_info| {
              // If a disconnect was requested during the rebuild, it may have
              // been lost against the previous session's command pipe. This
              // session's pipe is live now, so cancel it immediately and skip
              // the Connected transition — the mainloop exits and the loop
              // breaks on the flag. Closes the GPS-7 race.
              if user_disconnect_cb.load(Ordering::SeqCst) {
                openconnect::request_cancel();
                return;
              }
              let tun_iface = vpn_session_info.tun_iface.clone();
              let ipv4 = vpn_session_info.ipv4.clone();
              let ipv6 = vpn_session_info.ipv6.clone();
              let session_info = SessionInfo::from_vpn_session_fields(
                vpn_session_info.lifetime_secs,
                vpn_session_info.user_expires,
                vpn_session_info.lifetime_warning.map(|warning| SessionWarning {
                  prior_secs: warning.prior_secs,
                  message: warning.message,
                }),
                allow_extend_session,
              );
              info!("VPN session info: {}", session_info.log_summary());
              info!("Tunnel: iface={:?} ipv4={:?} ipv6={:?}", tun_iface, ipv4, ipv6);
              let connected_info =
                Box::new(ConnectedInfo::new(info.clone(), Some(session_info)).with_tunnel(tun_iface, ipv4, ipv6));
              // Keep a copy for the Reconnecting/re-Connected transitions.
              *connected_info_clone.lock().unwrap() = Some(connected_info.clone());
              vpn_state_tx.send(VpnState::Connected(connected_info)).ok();
              // Capture the gateway's physical host route so it can be re-pinned on
              // resume: a NIC flap drops that route, and without it openconnect's
              // reconnect sockets fall back to the dead tunnel and hang for the full
              // TCP timeout.
              if let Some(ip) = gateway_ip.as_deref()
                && let Some(route) = GatewayRoute::capture(ip)
              {
                *gateway_route.lock().unwrap() = Some(route);
              }
            })
          })
        };

        // The mainloop exited. If the user asked to disconnect, we're done.
        if user_disconnect.load(Ordering::SeqCst) {
          break;
        }
        if refused_for_good(end, connected_info.lock().unwrap().is_some()) {
          warn!(
            "not starting the tunnel to {server}: its TLS certificate failed verification (reason above) \
             and this connection does not ignore TLS errors. The tunnel trusts the system CA store that \
             update-ca-trust or update-ca-certificates maintains, not a certificate only linked into \
             OpenSSL's certificate directory, which the sign-in also accepts"
          );
          break;
        }
        // A smart-card tunnel that just dropped won't come back if the card is
        // gone — the reconnect's client-cert lookup would fail every attempt.
        // Classify it and stop retrying immediately (GPS-2).
        if smart_card_lost(&vetted) {
          warn!("smart-card token no longer present; the card was removed — not retrying");
          reason = DisconnectReason::SmartCardUnavailable;
          break;
        }
        attempt += 1;
        if attempt > MAX_RECONNECT_ATTEMPTS {
          warn!(
            "tunnel did not recover after {} attempts; giving up",
            MAX_RECONNECT_ATTEMPTS
          );
          break;
        }
        warn!(
          "tunnel exited unexpectedly; re-establishing (attempt {}/{})",
          attempt, MAX_RECONNECT_ATTEMPTS
        );
        // Stay in Reconnecting while we wait for the network and rebuild.
        if let Some(ci) = connected_info.lock().unwrap().clone() {
          vpn_state_tx.send(VpnState::Reconnecting(ci)).ok();
        }
        wait_for_network(&server, NETWORK_WAIT);
        if user_disconnect.load(Ordering::SeqCst) {
          break;
        }
        // Re-establish the tunnel from this thread's request (same cookie, no re-auth).
        match build_vpn(&req, &vetted, &connected_info, &vpn_state_tx) {
          Some(tunnel) => {
            vpn_handle.blocking_write().replace(tunnel);
          }
          None => {
            warn!("could not rebuild the tunnel; giving up");
            break;
          }
        }
      }

      // Notify the VPN is disconnected. Whatever ended the session — clean
      // disconnect, retries exhausted, rebuild failure — drop the per-link DNS
      // config the vpnc-script pushed to systemd-resolved. The script's own
      // `reason=disconnect` revert only runs when openconnect tears down
      // cleanly; without this, an abnormal end leaves the (dead) corporate
      // resolvers pinned as the system's default DNS route.
      if let Some(ci) = connected_info.lock().unwrap().take()
        && let Some(iface) = ci.tun_iface()
      {
        revert_tun_dns(iface);
      }
      vpn_state_tx.send(VpnState::Disconnected(reason)).ok();
      // Remove the VPN handle
      vpn_handle.blocking_write().take();

      disconnect_tx.send(()).ok();
    }));
  }

  /// Whether a connection thread is running, or a connect is queued, signing
  /// in or starting one.
  pub fn busy(&self) -> bool {
    self.starting.load(Ordering::SeqCst) > 0
      || self.connection.try_lock().map_or(true, |thread| {
        thread.as_ref().is_some_and(|thread| !thread.is_finished())
      })
  }

  /// Force an immediate in-place reconnect of the live tunnel, reusing the
  /// existing session (no re-auth). Called on resume from sleep, where the peer is
  /// dead but DPD would take minutes to notice. No-op unless Connected.
  pub async fn reconnect(&self) {
    let state = self.vpn_state_tx.borrow().clone();
    let VpnState::Connected(info) = state else {
      info!("VPN is not connected, skip reconnect");
      return;
    };
    self.vpn_state_tx.send(VpnState::Reconnecting(info)).ok();

    // Re-pin the gateway's host route to the physical NIC before poking
    // openconnect. On resume the NIC flap drops that route, so openconnect's
    // reconnect/logout sockets fall back to the default route — which still points
    // at the dead tun0 — and hang for the full TCP timeout (~2 min). Re-asserting
    // it lets that control traffic escape over the physical NIC. We deliberately do
    // NOT tear tun0 down: keeping it up means everything except the pinned gateway
    // stays bound to the dead tunnel (fail-closed), so no traffic can leak.
    //
    // Crucially, the resume signal arrives *before* the NIC has carrier, so the
    // re-pin (and any reconnect socket) would fail against a still-dead path. Retry
    // until the re-pin succeeds — a successful `ip route replace` means the NIC is
    // up and the next-hop is on-link — and only then trigger the reconnect, so
    // openconnect connects against a good route instead of hanging on a dead one.
    // Clone the route out (dropping the std MutexGuard) before any await below.
    let route = self.gateway_route.lock().unwrap().clone();
    if let Some(route) = route {
      let mut pinned = false;
      for attempt in 1..=RESUME_NETWORK_WAIT_SECS {
        if route.reassert() {
          pinned = true;
          break;
        }
        info!("waiting for the network to return before reconnect ({attempt}/{RESUME_NETWORK_WAIT_SECS})");
        tokio::time::sleep(Duration::from_secs(1)).await;
      }
      if !pinned {
        warn!("network still down after {RESUME_NETWORK_WAIT_SECS}s; reconnecting anyway");
      }
    } else {
      warn!("no captured gateway route to re-pin; reconnect may be slow");
    }

    if let Some(tunnel) = self.vpn_handle.read().await.as_ref() {
      info!("Resume: gateway re-pinned; triggering in-place reconnect (tunnel stays up)");
      tunnel.vpn.pause();
    }
  }

  /// Return to Disconnected after a failed connect attempt (e.g. the v3
  /// ConnectAuth auth step failed before a tunnel existed). A live tunnel
  /// keeps its state; one going down after a disconnect does not.
  pub async fn fail_connect(&self) {
    if !self.user_disconnect.load(Ordering::SeqCst) && self.vpn_handle.read().await.is_some() {
      return;
    }
    self.vpn_state_tx.send(VpnState::disconnected()).ok();
  }

  pub async fn disconnect(&self) -> bool {
    // Mark this exit intentional so the connection thread does not retry.
    self.user_disconnect.store(true, Ordering::SeqCst);
    if let Some(disconnect_rx) = self.disconnect_rx.write().await.take() {
      info!("Disconnecting VPN...");
      // Snapshot the tun iface up front so the (blocking) DNS revert below does
      // not run while we hold the vpn_handle read guard.
      let iface = self
        .connected_info
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|ci| ci.tun_iface().map(str::to_owned));
      if let Some(tunnel) = self.vpn_handle.read().await.as_ref() {
        info!("VPN is connected, start disconnecting...");
        self.vpn_state_tx.send(VpnState::Disconnecting).ok();
        tunnel.vpn.disconnect()
      }
      // Restore DNS up front (before awaiting teardown): if the gateway-side
      // session is already gone the logout can hang, and the system shouldn't
      // sit on dead corporate resolvers meanwhile. Run it off the runtime —
      // resolvectl can stall when resolved is busy — and only after dropping
      // the vpn_handle guard above. The connection thread's epilogue reverts
      // again on exit; a double revert is harmless.
      if let Some(iface) = iface {
        tokio::task::spawn_blocking(move || revert_tun_dns(&iface)).await.ok();
      }
      // Wait for the tunnel to tear down, but bounded: a dead-session logout
      // can hang, and this is awaited by the service-shutdown path — a stop job
      // that never returns gets SIGABRTed (GPS-3). On timeout, force the state
      // to Disconnected and move on; the connection thread is detached, so a
      // hung openconnect mainloop is reaped when the process exits.
      if tokio::time::timeout(DISCONNECT_TIMEOUT, disconnect_rx).await.is_err() {
        warn!("disconnect timed out after {DISCONNECT_TIMEOUT:?}; logout likely hung, forcing Disconnected");
        self.vpn_state_tx.send(VpnState::disconnected()).ok();
      } else {
        info!("VPN disconnected");
      }

      true
    } else {
      info!("VPN is not connected, skip disconnect");
      self.vpn_state_tx.send(VpnState::disconnected()).ok();
      false
    }
  }
}

/// True if the connection used a smart-card (`pkcs11:`) client certificate and
/// that token is no longer present — i.e. the card was pulled, which is why the
/// tunnel dropped and won't recover (GPS-2). Non-smart-card connections and
/// connections whose token is still readable return `false`.
fn smart_card_lost(vetted: &Vetted) -> bool {
  matches!(&vetted.certificate, Some(Credential::Pkcs11(uri)) if !token_present(uri))
}

/// Whether `thread` has finished, waiting up to `grace` for it.
async fn ended(thread: &JoinHandle<()>, grace: Duration) -> bool {
  let deadline = Instant::now() + grace;
  while !thread.is_finished() {
    if Instant::now() >= deadline {
      return false;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
  true
}

/// A gateway certificate refused before the session ever came up will be
/// refused again. Mid-session it is retried: a captive portal's certificate
/// goes away once the user signs in.
fn refused_for_good(end: Option<ConnectEnd>, was_connected: bool) -> bool {
  end == Some(ConnectEnd::PeerCertRejected) && !was_connected
}

/// Build an openconnect `Vpn` from a request and wire its on-reconnected callback
/// (each internal reconnect flips the state back to Connected with the details
/// captured at connect time). Returns `None` if the VPN can't be created.
fn build_vpn(
  req: &ConnectRequest,
  vetted: &Vetted,
  connected_info: &Arc<std::sync::Mutex<Option<Box<ConnectedInfo>>>>,
  vpn_state_tx: &Arc<watch::Sender<VpnState>>,
) -> Option<Tunnel> {
  let vpn = match tunnel_builder(req, vetted).build() {
    Ok(vpn) => vpn,
    Err(err) => {
      warn!("Failed to create VPN: {}", err);
      return None;
    }
  };

  let vpn_state_tx = vpn_state_tx.clone();
  let connected_info = Arc::clone(connected_info);
  vpn.set_on_reconnected(move || {
    if let Some(info) = connected_info.lock().unwrap().clone() {
      vpn_state_tx.send(VpnState::Connected(info)).ok();
    }
  });
  Some(Tunnel {
    vpn,
    _pinned: vetted.clone(),
  })
}

/// The tunnel settings for a request. Programs, credentials, the CSD uid and
/// the TLS policy come from `vetted`, never from the request.
fn tunnel_builder(req: &ConnectRequest, vetted: &Vetted) -> VpnBuilder {
  let args = req.args();
  Vpn::builder(req.gateway().server(), args.cookie())
    .script(vetted.vpnc_script.clone())
    .user_agent(args.user_agent())
    .os(args.openconnect_os())
    .os_version(args.os_version())
    .client_version(args.client_version())
    .certificate(vetted.certificate_arg())
    .sslkey(vetted.sslkey_arg())
    .key_password(args.key_password())
    .hip(args.hip())
    .csd_uid(vetted.uid)
    .csd_wrapper(vetted.csd_wrapper.clone())
    .ignore_tls_errors(vetted.ignore_tls_errors)
    .reconnect_timeout(args.reconnect_timeout())
    .mtu(args.mtu())
    .disable_ipv6(args.disable_ipv6())
    .no_dtls(args.no_dtls())
    .local_hostname(args.local_hostname())
    .dpd_interval(args.force_dpd())
    .no_xmlpost(args.no_xmlpost())
    .dns_domains(scoped_dns_domains(args.dns_domains()))
}

/// Scoped-DNS opt-in (protocol v4): validate the client's domain list and
/// comma-join it for the vpnc-script. The script word-splits the value
/// unquoted and hands it to a root-run `resolvectl`, so validation is strict:
/// dot-separated labels of `[A-Za-z0-9_-]` that don't start or end with `-`.
/// That rejects option-injection shapes (leading `-`), empty labels (`..`,
/// leading/trailing dots — one bad token would make resolved reject the whole
/// domain set), and resolved's `~` routing syntax (`~.` would silently
/// re-widen the tunnel to catch-all DNS). Returns `None` when nothing
/// survives — the default behavior.
fn scoped_dns_domains(domains: Vec<String>) -> Option<String> {
  fn valid_domain(d: &str) -> bool {
    !d.is_empty()
      && d.split('.').all(|label| {
        !label.is_empty()
          && !label.starts_with('-')
          && !label.ends_with('-')
          && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
      })
  }
  let valid: Vec<String> = domains
    .into_iter()
    .filter(|d| {
      let ok = valid_domain(d);
      if !ok {
        warn!("ignoring invalid DNS domain in connect request: {:?}", d);
      }
      ok
    })
    .collect();
  if valid.is_empty() {
    None
  } else {
    info!("Scoping tunnel DNS to client-provided domains: {}", valid.join(", "));
    Some(valid.join(","))
  }
}

/// Best-effort: drop the per-link DNS configuration the vpnc-script pushed to
/// systemd-resolved for the tunnel link, then flush the resolver cache so
/// negative answers from the (now unreachable) corporate resolvers don't
/// linger. Safe to call redundantly: the script's own `reason=disconnect`
/// revert, an already-vanished link, or a system without resolved all make
/// this a no-op (logged at debug).
fn revert_tun_dns(iface: &str) {
  match std::process::Command::new("resolvectl")
    .args(["revert", iface])
    .output()
  {
    Ok(out) if out.status.success() => {
      info!("reverted resolved DNS configuration on {iface}");
      if let Err(err) = std::process::Command::new("resolvectl").arg("flush-caches").output() {
        log::debug!("resolvectl flush-caches failed: {err}");
      }
    }
    Ok(out) => {
      log::debug!(
        "resolvectl revert {iface} exited with {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
      );
    }
    Err(err) => log::debug!("resolvectl not available, skipping DNS revert: {err}"),
  }
}

/// Bare host from a gateway server value (strip scheme/path/port) for a plain TCP
/// reachability probe.
fn host_of(server: &str) -> String {
  server
    .trim_start_matches("https://")
    .trim_start_matches("http://")
    .split('/')
    .next()
    .unwrap_or(server)
    .split(':')
    .next()
    .unwrap_or(server)
    .to_string()
}

/// Resolve a bare host to its first IP address (as a string), for capturing the
/// gateway's physical route. Returns `None` if resolution fails.
fn resolve_ip(host: &str) -> Option<String> {
  use std::net::ToSocketAddrs;
  (host, 443u16)
    .to_socket_addrs()
    .ok()
    .and_then(|mut addrs| addrs.next())
    .map(|addr| addr.ip().to_string())
}

/// Block until `host:443` is reachable or `max` elapses. Runs on the (blocking)
/// connection thread before re-establishing a tunnel that died on a not-yet-ready
/// network after a resume.
fn wait_for_network(host: &str, max: Duration) {
  use std::net::ToSocketAddrs;
  let deadline = std::time::Instant::now() + max;
  loop {
    let reachable = (host, 443u16)
      .to_socket_addrs()
      .ok()
      .and_then(|mut addrs| addrs.next())
      .map(|addr| std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok())
      .unwrap_or(false);
    if reachable {
      info!("network reachable ({host})");
      return;
    }
    if std::time::Instant::now() >= deadline {
      warn!("network still unreachable after {:?}; proceeding anyway", max);
      return;
    }
    std::thread::sleep(Duration::from_secs(1));
  }
}

pub(crate) struct VpnTask {
  req_rx: mpsc::Receiver<ServiceRequest>,
  ctx: Arc<VpnTaskContext>,
  cancel_token: CancellationToken,
  mfa_slot: crate::auth_flow::MfaSlot,
  gw_slot: crate::auth_flow::GatewaySlot,
}

impl VpnTask {
  pub fn new(
    req_rx: mpsc::Receiver<ServiceRequest>,
    vpn_state_tx: watch::Sender<VpnState>,
    mfa_slot: crate::auth_flow::MfaSlot,
    gw_slot: crate::auth_flow::GatewaySlot,
  ) -> Self {
    let ctx = Arc::new(VpnTaskContext::new(vpn_state_tx));
    let cancel_token = CancellationToken::new();

    Self {
      req_rx,
      ctx,
      cancel_token,
      mfa_slot,
      gw_slot,
    }
  }

  pub fn cancel_token(&self) -> CancellationToken {
    self.cancel_token.clone()
  }

  pub async fn start(&mut self, server_cancel_token: CancellationToken) {
    let cancel_token = self.cancel_token.clone();

    tokio::select! {
        _ = self.recv() => {
            info!("VPN task stopped");
        }
        _ = cancel_token.cancelled() => {
            info!("VPN task cancelled");
            self.ctx.disconnect().await;
        }
    }

    server_cancel_token.cancel();
  }

  pub fn context(&self) -> Arc<VpnTaskContext> {
    Arc::clone(&self.ctx)
  }

  /// Run each request on a task of its own. A disconnect cancels the
  /// sign-ins queued before it, in queue order, so it never cancels the
  /// connect a client sends right after it.
  async fn recv(&mut self) {
    let mut sign_ins = CancellationToken::new();
    while let Some(req) = self.req_rx.recv().await {
      if matches!(req, ServiceRequest::Disconnect) {
        std::mem::take(&mut sign_ins).cancel();
      }
      tokio::spawn(process_request(
        req,
        self.ctx.clone(),
        sign_ins.clone(),
        self.mfa_slot.clone(),
        self.gw_slot.clone(),
      ));
    }
  }
}

async fn process_request(
  req: ServiceRequest,
  ctx: Arc<VpnTaskContext>,
  cancelled: CancellationToken,
  mfa_slot: crate::auth_flow::MfaSlot,
  gw_slot: crate::auth_flow::GatewaySlot,
) {
  match req {
    ServiceRequest::Connect(req, vetted, _starting) => {
      ctx.connect(*req, vetted).await;
    }
    ServiceRequest::Disconnect => {
      ctx.disconnect().await;
    }
    ServiceRequest::ConnectAuth(req, vetted, _starting) => {
      // v3 handoff: the backend authenticates (prelogin + gateway login,
      // including any interactive MFA challenge) then starts the tunnel via the
      // normal connect path, so state broadcasting is unchanged.
      let mfa = ctx.mfa_prompter(mfa_slot);
      let gw = ctx.gateway_prompter(gw_slot);
      let signed_in = tokio::select! {
        biased;
        () = cancelled.cancelled() => Err(anyhow::anyhow!("cancelled by a disconnect")),
        signed_in = crate::auth_flow::build_connect_request(&req, &vetted, &mfa, &gw) => signed_in,
      };
      match signed_in {
        Ok(request) => ctx.connect(request, vetted).await,
        Err(err) => {
          warn!("ConnectAuth failed: {:#}", err);
          // Surface the failure as a return to Disconnected (the GUI shows the
          // error via its own probe/labels; a dedicated error channel is TODO).
          ctx.fail_connect().await;
        }
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use std::fs::{self, File};
  use std::os::fd::OwnedFd;

  use gp_protocol::Gateway;
  use gpapi::service::request::AuthCredential;
  use gpapi::service::vpn_state::ConnectInfo;

  use super::*;

  fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap()
      .block_on(future)
  }

  fn connect_info() -> ConnectInfo {
    let gateway = Gateway::new("gw".to_string(), "vpn.example.com".to_string());
    ConnectInfo::new("vpn.example.com".to_string(), gateway.clone(), vec![gateway])
  }

  fn request() -> ConnectRequest {
    ConnectRequest::new(connect_info(), "authcookie=x".to_string())
  }

  fn vetted(ignore_tls_errors: bool) -> Vetted {
    Vetted {
      certificate: None,
      sslkey: None,
      vpnc_script: Some("/etc/vpnc/vpnc-script".to_string()),
      csd_wrapper: None,
      uid: 4242,
      ignore_tls_errors,
    }
  }

  #[test]
  fn refused_certificate_ends_only_a_connect_that_never_came_up() {
    assert!(refused_for_good(Some(ConnectEnd::PeerCertRejected), false));
    assert!(!refused_for_good(Some(ConnectEnd::PeerCertRejected), true));
    assert!(!refused_for_good(Some(ConnectEnd::Exited(1)), false));
    assert!(!refused_for_good(None, false));
  }

  #[test]
  fn tunnel_takes_programs_credentials_csd_uid_and_tls_policy_from_the_vetted_values() {
    let hostile = request()
      .with_vpnc_script("/tmp/evil".to_string())
      .with_csd_wrapper("/tmp/evil".to_string())
      .with_csd_uid(0)
      .with_certificate("/root/key.pem".to_string())
      .with_sslkey("/root/key.pem".to_string())
      .with_hip(true);
    let checked = vetted(false);
    let sanitized = checked.apply(hostile.clone());

    assert!(tunnel_builder(&hostile, &checked) == tunnel_builder(&sanitized, &checked));
    assert!(tunnel_builder(&hostile, &vetted(true)) != tunnel_builder(&hostile, &vetted(false)));
  }

  #[test]
  fn ignore_tls_errors_is_the_only_tls_setting_taken_from_the_vetted_values() {
    let req = request();
    let verifying = tunnel_builder(&req, &vetted(false));
    assert!(verifying == tunnel_builder(&req, &vetted(true)).ignore_tls_errors(false));
  }

  #[test]
  fn tunnel_keeps_the_checked_files_open_after_its_request_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cert.pem");
    fs::write(&path, "cert").unwrap();
    let checked = Vetted {
      certificate: Some(Credential::File(Arc::new(OwnedFd::from(File::open(&path).unwrap())))),
      ..vetted(false)
    };
    let cert_path = checked.certificate_arg().unwrap();
    let (state_tx, _state_rx) = watch::channel(VpnState::disconnected());

    let tunnel = build_vpn(&request(), &checked, &Default::default(), &Arc::new(state_tx)).unwrap();
    drop(checked);
    fs::remove_file(&path).unwrap();

    assert_eq!(fs::read_to_string(&cert_path).unwrap(), "cert");
    drop(tunnel);
  }

  #[test]
  fn tunnel_that_cannot_take_the_request_is_not_built() {
    let (state_tx, _state_rx) = watch::channel(VpnState::disconnected());
    let state_tx = Arc::new(state_tx);
    let checked = vetted(false);
    assert!(build_vpn(&request(), &checked, &Default::default(), &state_tx).is_some());
    let nul = request().with_user_agent("agent\0".to_string());
    assert!(build_vpn(&nul, &checked, &Default::default(), &state_tx).is_none());
  }

  /// A context whose connection thread runs until the returned sender is
  /// used or dropped, with its tunnel in place, as a tunnel that is up.
  async fn running_tunnel(state: VpnState) -> (VpnTaskContext, watch::Receiver<VpnState>, std::sync::mpsc::Sender<()>) {
    let (state_tx, state_rx) = watch::channel(state);
    let ctx = VpnTaskContext::new(state_tx);
    let tunnel = build_vpn(&request(), &vetted(false), &ctx.connected_info, &ctx.vpn_state_tx).unwrap();
    ctx.vpn_handle.write().await.replace(tunnel);
    let (release, held) = std::sync::mpsc::channel::<()>();
    *ctx.connection.lock().await = Some(thread::spawn(move || {
      held.recv().ok();
    }));
    (ctx, state_rx, release)
  }

  async fn end(ctx: &VpnTaskContext, release: std::sync::mpsc::Sender<()>) {
    drop(release);
    let thread = ctx.connection.lock().await;
    assert!(ended(thread.as_ref().unwrap(), Duration::from_secs(5)).await);
  }

  #[test]
  fn failed_sign_in_and_second_connect_leave_a_live_tunnel_alone() {
    block_on(async {
      let connected = VpnState::Connected(Box::new(ConnectedInfo::new(connect_info(), None)));
      let (ctx, mut state_rx, release) = running_tunnel(connected).await;

      assert!(ctx.busy());
      ctx.fail_connect().await;
      assert!(matches!(*state_rx.borrow_and_update(), VpnState::Connected(_)));
      ctx.connect(request(), vetted(false)).await;
      assert!(state_rx.has_changed().unwrap(), "the refused connect published nothing");
      assert!(
        matches!(*state_rx.borrow_and_update(), VpnState::Connected(_)),
        "a second tunnel was started"
      );

      end(&ctx, release).await;
      assert!(!ctx.busy());
    });
  }

  #[test]
  fn connect_and_failed_sign_in_after_a_timed_out_disconnect_end_in_disconnected() {
    block_on(async {
      // What `disconnect` leaves when the teardown outlasts its timeout.
      let (ctx, mut state_rx, release) = running_tunnel(VpnState::disconnected()).await;
      ctx.user_disconnect.store(true, Ordering::SeqCst);
      state_rx.mark_unchanged();

      ctx.connect(request(), vetted(false)).await;
      assert!(state_rx.has_changed().unwrap(), "the refused connect published nothing");
      assert!(matches!(*state_rx.borrow_and_update(), VpnState::Disconnected(_)));
      ctx.fail_connect().await;
      assert!(state_rx.has_changed().unwrap(), "the failed sign-in published nothing");
      assert!(matches!(*state_rx.borrow_and_update(), VpnState::Disconnected(_)));

      end(&ctx, release).await;
    });
  }

  fn sign_in_to(server: String) -> Box<ConnectAuthRequest> {
    Box::new(ConnectAuthRequest {
      server,
      credential: AuthCredential::Password {
        username: "user".to_string(),
        password: "secret".to_string(),
      },
      as_gateway: true,
      certificate: None,
      sslkey: None,
      key_password: None,
      ignore_tls_errors: false,
      os: None,
      os_version: None,
      user_agent: None,
      args: request().args().clone(),
    })
  }

  #[test]
  fn a_disconnect_ends_the_sign_ins_queued_before_it_and_no_later_one() {
    block_on(async {
      let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
      let server = format!("127.0.0.1:{}", silent.local_addr().unwrap().port());
      let (req_tx, req_rx) = mpsc::channel(4);
      let (state_tx, _state_rx) = watch::channel(VpnState::disconnected());
      let mut task = VpnTask::new(req_rx, state_tx, Default::default(), Default::default());
      let ctx = task.context();
      tokio::spawn(async move { task.recv().await });

      req_tx.send(ServiceRequest::Disconnect).await.unwrap();
      let sign_in = ServiceRequest::ConnectAuth(sign_in_to(server), vetted(false), ctx.starting());
      req_tx.send(sign_in).await.unwrap();
      tokio::time::sleep(Duration::from_millis(300)).await;
      assert!(ctx.busy(), "the sign-in ended before the server answered");

      req_tx.send(ServiceRequest::Disconnect).await.unwrap();
      let deadline = Instant::now() + Duration::from_secs(5);
      while ctx.busy() {
        assert!(Instant::now() < deadline, "the disconnect left the sign-in running");
        tokio::time::sleep(Duration::from_millis(10)).await;
      }
      drop(silent);
    });
  }

  #[test]
  fn queued_or_signing_in_connect_keeps_the_service_busy() {
    let (state_tx, _state_rx) = watch::channel(VpnState::disconnected());
    let ctx = VpnTaskContext::new(state_tx);
    assert!(!ctx.busy());
    let (first, second) = (ctx.starting(), ctx.starting());
    drop(first);
    assert!(ctx.busy());
    drop(second);
    assert!(!ctx.busy());
  }

  #[test]
  fn maps_openconnect_session_metadata_to_service_session_info() {
    let info = SessionInfo::from_vpn_session_fields(
      Some(43_200),
      None,
      Some(SessionWarning {
        prior_secs: 1_800,
        message: "Session expires soon".to_string(),
      }),
      true,
    );

    assert_eq!(info.lifetime_secs, Some(43_200));
    assert_eq!(info.expires_in_human.as_deref(), Some("12h"));
    assert_eq!(info.lifetime_warning.unwrap().prior_secs, 1_800);
    assert!(info.allow_extend_session);
  }

  #[test]
  fn direct_request_session_metadata_keeps_extension_disabled() {
    let info = SessionInfo::from_vpn_session_fields(
      Some(43_200),
      None,
      Some(SessionWarning {
        prior_secs: 1_800,
        message: "Session expires soon".to_string(),
      }),
      false,
    );

    assert_eq!(info.lifetime_secs, Some(43_200));
    assert!(!info.allow_extend_session);
  }
}
