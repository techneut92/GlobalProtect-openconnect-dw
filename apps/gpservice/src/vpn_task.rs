//! The tunnel (design 3.7, 4.1): openconnect on an issued gateway session,
//! its reconnects with backoff inside a 600 s budget, why it ended, its
//! configuration and counters, and the reconnect after a resume.
//!
//! Each tunnel runs on a thread of its own, since openconnect blocks. Only one
//! runs openconnect at a time: a new tunnel waits for the previous one to end
//! its teardown, so the two never share the tun device, routes or DNS.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::constants::GP_USER_AGENT;
use futures::future::BoxFuture;
use gp_protocol::{
  CertificateReason, ClientOs, ClientProfile, Extension, Failure, FailureKind, IpPreference, Secret, SessionInfo,
  SessionWarning, TunnelAddress, TunnelConfiguration, TunnelOptions, TunnelStatistics, TunnelTransport,
};
use gpapi::gateway::GatewayAuthentication;
use gpapi::gp_params;
use log::{info, warn};
use openconnect::{
  CertificateProblem, Configuration, ConnectEnd, InterfaceAddress, PeerCertRejection, Statistics, Transport, Vpn,
  VpnBuilder, VpnSessionInfo,
};
use tokio::sync::{mpsc, watch};

use crate::attempt::{Attempt, AttemptInput, Signed, Tunnel, TunnelEnd, TunnelEvent, TunnelRun, TunnelUp};
use crate::backoff::{self, Budget};
use crate::failure;
use crate::gateway_pin::GatewayRoute;
use crate::guard::{Credential, Vetted};

/// openconnect's own reconnect timeout when the request names none. For this
/// long openconnect reconnects in place while the state stays `Connected`
/// (design 3.7); only then does the tunnel end and the 600 s budget start.
const DEFAULT_RECONNECT_TIMEOUT: u32 = 300;
/// How long a new tunnel waits for the previous one to end its teardown.
const PREVIOUS_LIMIT: Duration = Duration::from_secs(10);
/// How often a new tunnel looks whether the previous one has ended.
const PREVIOUS_POLL: Duration = Duration::from_millis(50);
/// How long the reachability probe waits for the gateway, per address, so
/// that a stop during a probe still ends within the stop limit.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// The addresses of the gateway the reachability probe tries.
const PROBE_ADDRESSES: usize = 2;
/// On a resume, how often the gateway route is pinned again, a second apart,
/// while the network comes back.
const RESUME_PIN_TRIES: u32 = 10;

/// What openconnect starts from: the gateway session a sign-in issued and the
/// checked request. Programs, credentials, the CSD uid and the TLS policy come
/// from `vetted` only.
#[derive(Debug, Clone)]
pub(crate) struct TunnelSpec {
  /// The gateway address openconnect connects to.
  pub gateway: String,
  pub cookie: Secret,
  pub vetted: Vetted,
  pub user_agent: Option<String>,
  /// In openconnect's `--os` vocabulary.
  pub os: Option<String>,
  pub os_version: Option<String>,
  pub client_version: Option<String>,
  pub key_password: Option<Secret>,
  pub hip: bool,
  pub reconnect_timeout: u32,
  pub mtu: u32,
  pub disable_ipv6: bool,
  pub no_dtls: bool,
  pub local_hostname: Option<String>,
  pub dpd_interval: u32,
  pub no_xmlpost: bool,
  pub dns_domains: Vec<String>,
  /// The address family tried first for the gateway: 4, 6, or 0 for the
  /// system's order.
  pub gateway_ip_family: u8,
  /// `pin-sha256:` of the certificate the gateway login verified.
  pub peer_cert_pin: Option<String>,
  /// The host ID the sign-in sent.
  pub host_id: Option<String>,
  pub portal: PortalSession,
}

/// What the portal said about the session, which openconnect does not know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PortalSession {
  pub can_extend: bool,
  pub inactivity_warning: Option<SessionWarning>,
  pub admin_logout_message: Option<String>,
}

impl TunnelSpec {
  pub(crate) fn new(gateway: impl Into<String>, cookie: Secret, vetted: Vetted) -> Self {
    Self {
      gateway: gateway.into(),
      cookie,
      vetted,
      user_agent: None,
      os: None,
      os_version: None,
      client_version: None,
      key_password: None,
      hip: false,
      reconnect_timeout: DEFAULT_RECONNECT_TIMEOUT,
      mtu: 0,
      disable_ipv6: false,
      no_dtls: false,
      local_hostname: None,
      dpd_interval: 0,
      no_xmlpost: false,
      dns_domains: Vec::new(),
      gateway_ip_family: 0,
      peer_cert_pin: None,
      host_id: None,
      portal: PortalSession::default(),
    }
  }

  /// The tunnel on the session a gateway login issued, which trusts the
  /// certificate that login verified.
  #[allow(dead_code, reason = "the 1.7.0 sign-in uses it")]
  pub(crate) fn issued(gateway: impl Into<String>, authentication: &GatewayAuthentication, vetted: Vetted) -> Self {
    let mut spec = Self::new(gateway, Secret::new(authentication.cookie()), vetted);
    spec.peer_cert_pin = authentication.peer_cert_pin();
    spec
  }

  /// The tunnel options and the client profile of a protocol 6 request.
  #[allow(dead_code, reason = "the 1.7.0 sign-in uses it")]
  pub(crate) fn with_request(mut self, options: &TunnelOptions, profile: &ClientProfile) -> Self {
    let os = match profile.os {
      ClientOs::Linux => gp_params::ClientOs::Linux,
      ClientOs::Windows => gp_params::ClientOs::Windows,
      ClientOs::Mac => gp_params::ClientOs::Mac,
    };
    self.user_agent = Some(profile.user_agent.clone().unwrap_or_else(|| GP_USER_AGENT.to_string()));
    self.os = Some(os.to_openconnect_os().to_string());
    self.os_version = profile.os_version.clone();
    self.client_version = Some(
      profile
        .client_version
        .clone()
        .unwrap_or_else(|| os.default_client_version().to_string()),
    );
    self.hip = options.hip;
    if options.reconnect_timeout_secs > 0 {
      self.reconnect_timeout = options.reconnect_timeout_secs;
    }
    self.mtu = options.mtu;
    self.disable_ipv6 = options.disable_ipv6;
    self.no_dtls = options.no_dtls;
    self.local_hostname = options.local_hostname.clone();
    self.dpd_interval = options.force_dpd_secs;
    self.no_xmlpost = options.no_xmlpost;
    self.dns_domains = options.dns_domains.clone();
    self.gateway_ip_family = ip_family(options.gateway_ip);
    self
  }
}

/// The address family openconnect tries first for `preference`.
pub(crate) fn ip_family(preference: IpPreference) -> u8 {
  match preference {
    IpPreference::Auto => 0,
    IpPreference::Ipv4 => 4,
    IpPreference::Ipv6 => 6,
  }
}

/// A gateway session the tunnel can run on.
pub(crate) trait TunnelSession: Send + Sync + 'static {
  /// What openconnect starts from for the attempt of `input`.
  fn tunnel_spec(&self, input: &AttemptInput) -> Result<TunnelSpec, Failure>;
}

/// The openconnect settings of `spec`.
pub(crate) fn vpn_builder(spec: &TunnelSpec) -> VpnBuilder {
  let vetted = &spec.vetted;
  Vpn::builder(&spec.gateway, spec.cookie.expose())
    .script(vetted.vpnc_script.clone())
    .user_agent(spec.user_agent.clone())
    .os(spec.os.clone())
    .os_version(spec.os_version.clone())
    .client_version(spec.client_version.clone())
    .certificate(vetted.certificate_arg())
    .sslkey(vetted.sslkey_arg())
    .key_password(spec.key_password.as_ref().map(|password| password.expose().to_string()))
    .hip(spec.hip)
    .csd_uid(vetted.uid)
    .csd_wrapper(vetted.csd_wrapper.clone())
    .ignore_tls_errors(vetted.ignore_tls_errors)
    .reconnect_timeout(spec.reconnect_timeout)
    .mtu(spec.mtu)
    .disable_ipv6(spec.disable_ipv6)
    .no_dtls(spec.no_dtls)
    .local_hostname(spec.local_hostname.clone())
    .dpd_interval(spec.dpd_interval)
    .no_xmlpost(spec.no_xmlpost)
    .dns_domains(scoped_dns_domains(&spec.dns_domains))
    .gateway_ip_family(spec.gateway_ip_family)
    .peer_cert_pin(spec.peer_cert_pin.clone())
    .host_id(spec.host_id.clone())
}

/// Scoped DNS: the domains to scope the tunnel's DNS to, comma-joined for the
/// vpnc-script, which word-splits the value unquoted and hands it to a
/// root-run `resolvectl`. Only dot-separated labels of `[A-Za-z0-9_-]` that do
/// not start or end with `-` pass: no option, no empty label and no `~`
/// routing syntax. `None` when nothing passes, the default behaviour.
fn scoped_dns_domains(domains: &[String]) -> Option<String> {
  fn valid(domain: &str) -> bool {
    !domain.is_empty()
      && domain.split('.').all(|label| {
        !label.is_empty()
          && !label.starts_with('-')
          && !label.ends_with('-')
          && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
      })
  }
  let valid: Vec<&str> = domains
    .iter()
    .map(String::as_str)
    .filter(|domain| {
      let ok = valid(domain);
      if !ok {
        warn!("Ignoring an invalid DNS domain in the request: {domain:?}");
      }
      ok
    })
    .collect();
  (!valid.is_empty()).then(|| valid.join(","))
}

pub(crate) type OnConnected = Box<dyn FnOnce(VpnSessionInfo) + Send + Sync>;

/// One openconnect connection: a [`Vpn`] in the service, a fake in tests.
pub(crate) trait Link: Send + Sync {
  /// Runs until the connection ends; `on_connected` fires once the tunnel is
  /// up. The callbacks run on this thread.
  fn connect(&self, on_connected: OnConnected) -> ConnectEnd;
  fn set_on_reconnected(&self, callback: Box<dyn Fn() + Send + Sync>);
  fn set_on_transport_changed(&self, callback: Box<dyn Fn(Transport) + Send + Sync>);
  /// Ends the connection with a logout, also one that has not started yet.
  fn disconnect(&self);
  fn pause(&self);
  fn configuration(&self) -> Option<Configuration>;
  fn transport(&self) -> Option<Transport>;
  fn statistics(&self) -> Option<Statistics>;
  fn last_error_line(&self) -> Option<String>;
  fn peer_cert_rejection(&self) -> Option<PeerCertRejection>;
}

impl Link for Vpn {
  fn connect(&self, on_connected: OnConnected) -> ConnectEnd {
    Vpn::connect(self, on_connected)
  }

  fn set_on_reconnected(&self, callback: Box<dyn Fn() + Send + Sync>) {
    Vpn::set_on_reconnected(self, callback);
  }

  fn set_on_transport_changed(&self, callback: Box<dyn Fn(Transport) + Send + Sync>) {
    Vpn::set_on_transport_changed(self, callback);
  }

  fn disconnect(&self) {
    Vpn::disconnect(self);
  }

  fn pause(&self) {
    Vpn::pause(self);
  }

  fn configuration(&self) -> Option<Configuration> {
    Vpn::configuration(self)
  }

  fn transport(&self) -> Option<Transport> {
    Vpn::transport(self)
  }

  fn statistics(&self) -> Option<Statistics> {
    Vpn::statistics(self)
  }

  fn last_error_line(&self) -> Option<String> {
    Vpn::last_error_line(self)
  }

  fn peer_cert_rejection(&self) -> Option<PeerCertRejection> {
    Vpn::peer_cert_rejection(self)
  }
}

/// Builds the connections of a tunnel.
pub(crate) trait Openconnect: Send + Sync {
  fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String>;
}

struct Library;

impl Openconnect for Library {
  fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String> {
    let vpn = vpn_builder(spec).build().map_err(|err| err.to_string())?;
    Ok(Arc::new(vpn))
  }
}

/// What the tunnel does to the machine besides openconnect: a fake in tests,
/// which must never change the host's routes or DNS.
pub(crate) trait Host: Send + Sync {
  /// Unix seconds.
  fn now(&self) -> u64;
  /// A number from `[0, 1)` for the backoff.
  fn jitter(&self) -> f64;
  /// Waits `duration` unless `stop` comes first; true when stopped.
  fn wait(&self, stop: &Stop, duration: Duration) -> bool;
  /// Whether `host` answers a TCP connection on `port`, trying the addresses
  /// of `family` (4, 6 or 0 for any) first.
  fn reachable(&self, host: &str, port: u16, family: u8) -> bool;
  fn capture_route(&self, gateway_ip: &str) -> Option<GatewayRoute>;
  fn reassert_route(&self, route: &GatewayRoute) -> bool;
  /// Drops the DNS settings the vpnc-script gave `interface`.
  fn revert_dns(&self, interface: &str);
  fn token_present(&self, uri: &str) -> bool;
}

struct System;

impl Host for System {
  fn now(&self) -> u64 {
    now_secs()
  }

  fn jitter(&self) -> f64 {
    backoff::jitter()
  }

  fn wait(&self, stop: &Stop, duration: Duration) -> bool {
    stop.wait(duration)
  }

  fn reachable(&self, host: &str, port: u16, family: u8) -> bool {
    let Ok(addresses) = (host, port).to_socket_addrs() else {
      return false;
    };
    let mut addresses: Vec<SocketAddr> = addresses.collect();
    addresses.sort_by_key(|address| !in_family(address, family));
    addresses
      .iter()
      .take(PROBE_ADDRESSES)
      .any(|address| TcpStream::connect_timeout(address, PROBE_TIMEOUT).is_ok())
  }

  fn capture_route(&self, gateway_ip: &str) -> Option<GatewayRoute> {
    GatewayRoute::capture(gateway_ip)
  }

  fn reassert_route(&self, route: &GatewayRoute) -> bool {
    route.reassert()
  }

  fn revert_dns(&self, interface: &str) {
    revert_tun_dns(interface);
  }

  fn token_present(&self, uri: &str) -> bool {
    gpapi::utils::pkcs11::token_present(uri)
  }
}

fn in_family(address: &SocketAddr, family: u8) -> bool {
  match family {
    4 => address.is_ipv4(),
    6 => address.is_ipv6(),
    _ => true,
  }
}

/// Best effort: drop the DNS settings the vpnc-script gave the tunnel's link
/// in systemd-resolved, then flush its cache, so an abnormal end does not
/// leave the corporate resolvers as the default DNS route. A vanished link or
/// a system without resolved makes this a no-op.
fn revert_tun_dns(interface: &str) {
  match std::process::Command::new("resolvectl")
    .args(["revert", interface])
    .output()
  {
    Ok(out) if out.status.success() => {
      info!("Reverted the resolved DNS settings of {interface}");
      if let Err(err) = std::process::Command::new("resolvectl").arg("flush-caches").output() {
        log::debug!("resolvectl flush-caches failed: {err}");
      }
    }
    Ok(out) => log::debug!(
      "resolvectl revert {interface} exited with {}: {}",
      out.status,
      String::from_utf8_lossy(&out.stderr).trim()
    ),
    Err(err) => log::debug!("resolvectl is not available, so no DNS revert: {err}"),
  }
}

/// A stop request a tunnel's waits wake up for.
#[derive(Default)]
pub(crate) struct Stop {
  stopped: Mutex<bool>,
  woken: Condvar,
}

impl Stop {
  fn lock(&self) -> MutexGuard<'_, bool> {
    self.stopped.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  fn set(&self) {
    *self.lock() = true;
    self.woken.notify_all();
  }

  #[cfg(test)]
  pub(crate) fn is_set(&self) -> bool {
    *self.lock()
  }

  /// Waits up to `duration`; true when stopped.
  pub(crate) fn wait(&self, duration: Duration) -> bool {
    let (stopped, _) = self
      .woken
      .wait_timeout_while(self.lock(), duration, |stopped| !*stopped)
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    *stopped
  }
}

/// The tunnels started through one [`VpnTunnel`].
#[derive(Default)]
struct Hub {
  /// Tunnel threads that have not ended.
  running: AtomicUsize,
  /// The tunnel whose thread runs openconnect, by id.
  line: Mutex<Option<u64>>,
  /// The latest tunnel, which a resume reconnects.
  current: Mutex<Option<Arc<Run>>>,
  ids: AtomicU64,
}

impl Hub {
  fn line(&self) -> MutexGuard<'_, Option<u64>> {
    self.line.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  fn current(&self) -> MutexGuard<'_, Option<Arc<Run>>> {
    self.current.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }
}

/// openconnect for the attempt traits.
pub(crate) struct VpnTunnel {
  openconnect: Arc<dyn Openconnect>,
  host: Arc<dyn Host>,
  hub: Arc<Hub>,
}

impl VpnTunnel {
  pub(crate) fn new() -> Self {
    Self::with(Arc::new(Library), Arc::new(System))
  }

  pub(crate) fn with(openconnect: Arc<dyn Openconnect>, host: Arc<dyn Host>) -> Self {
    Self {
      openconnect,
      host,
      hub: Arc::default(),
    }
  }

  /// What the sleep monitor reconnects the tunnel through.
  pub(crate) fn resumer(&self) -> Resumer {
    Resumer {
      hub: Arc::clone(&self.hub),
    }
  }

  /// Starts openconnect for attempt `attempt` on its own thread.
  fn launch(
    &self,
    attempt: u64,
    spec: TunnelSpec,
    events: mpsc::UnboundedSender<TunnelEvent>,
  ) -> Result<Arc<Run>, Failure> {
    let link = self.openconnect.build(&spec).map_err(|err| {
      warn!("Attempt {attempt}: openconnect cannot take the request: {err}");
      tunnel_failed(&format!("openconnect cannot start: {err}"), &spec.gateway)
    })?;
    let run = Arc::new(Run {
      id: self.hub.ids.fetch_add(1, Ordering::SeqCst) + 1,
      attempt,
      server: spec.gateway.clone(),
      portal: spec.portal.clone(),
      host: Arc::clone(&self.host),
      events,
      slot: Mutex::new(Slot {
        link: Some(Arc::clone(&link)),
        stopping: false,
        interface: None,
      }),
      stop: Stop::default(),
      retrying: Mutex::new(None),
      up: AtomicBool::new(false),
      up_once: AtomicBool::new(false),
      tunnel: Mutex::new(None),
      route: Mutex::new(None),
      ended: watch::channel(false).0,
    });
    self.hub.running.fetch_add(1, Ordering::SeqCst);
    *self.hub.current() = Some(Arc::clone(&run));
    let worker = Worker {
      run: Arc::clone(&run),
      hub: Arc::clone(&self.hub),
      openconnect: Arc::clone(&self.openconnect),
      spec,
    };
    thread::Builder::new()
      .name(format!("tunnel-{attempt}"))
      .spawn(move || worker.work(link))
      .map_err(|err| tunnel_failed(&format!("cannot start the tunnel thread: {err}"), &run.server))?;
    info!("Attempt {attempt}: openconnect started for {}", run.server);
    Ok(run)
  }
}

impl<S: TunnelSession> Tunnel<S> for VpnTunnel {
  fn start<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
    signed: &'a Signed<S>,
    events: mpsc::UnboundedSender<TunnelEvent>,
  ) -> BoxFuture<'a, Result<Arc<dyn TunnelRun>, Failure>> {
    Box::pin(async move {
      let spec = signed.session.tunnel_spec(input)?;
      let run = self.launch(attempt.id(), spec, events)?;
      Ok(run as Arc<dyn TunnelRun>)
    })
  }

  /// A tunnel thread runs, also one whose teardown outlasted the stop limit.
  fn busy(&self) -> bool {
    self.hub.running.load(Ordering::SeqCst) > 0
  }
}

/// Reconnects the tunnel after a resume from sleep.
#[derive(Clone)]
pub(crate) struct Resumer {
  hub: Arc<Hub>,
}

impl Resumer {
  /// An in-place reconnect of the tunnel that is up, with the same cookie:
  /// after a resume the gateway is gone, and openconnect's dead peer
  /// detection would take minutes to notice.
  pub(crate) async fn resume(&self) {
    let run = self.hub.current().clone();
    let Some(run) = run else {
      info!("No tunnel runs; nothing to reconnect after the resume");
      return;
    };
    if let Err(err) = tokio::task::spawn_blocking(move || run.resume()).await {
      warn!("The reconnect after the resume failed: {err}");
    }
  }
}

/// The reconnect run in progress.
#[derive(Debug, Clone, Copy)]
struct Retrying {
  budget: Budget,
  retries: u32,
}

/// The connection a tunnel runs and whether it is being stopped, under one
/// lock, so no connection starts once a stop was asked.
struct Slot {
  link: Option<Arc<dyn Link>>,
  stopping: bool,
  /// The tunnel's interface once it was up.
  interface: Option<String>,
}

/// One started tunnel, as its thread, its callbacks and the attempt share it.
struct Run {
  id: u64,
  attempt: u64,
  server: String,
  portal: PortalSession,
  host: Arc<dyn Host>,
  events: mpsc::UnboundedSender<TunnelEvent>,
  slot: Mutex<Slot>,
  stop: Stop,
  retrying: Mutex<Option<Retrying>>,
  /// The current connection is up.
  up: AtomicBool,
  /// A connection of this tunnel was up.
  up_once: AtomicBool,
  /// The configuration last reported.
  tunnel: Mutex<Option<TunnelConfiguration>>,
  route: Mutex<Option<GatewayRoute>>,
  ended: watch::Sender<bool>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Run {
  fn slot(&self) -> MutexGuard<'_, Slot> {
    locked(&self.slot)
  }

  fn link(&self) -> Option<Arc<dyn Link>> {
    self.slot().link.clone()
  }

  fn stopping(&self) -> bool {
    self.slot().stopping
  }

  /// Ends the connection, and every one it would start; the interface to
  /// revert the DNS of.
  fn request_stop(&self) -> Option<String> {
    let interface = {
      let mut slot = self.slot();
      slot.stopping = true;
      if let Some(link) = &slot.link {
        link.disconnect();
      }
      slot.interface.clone()
    };
    self.stop.set();
    interface
  }

  /// Makes `link` the connection, unless a stop was asked.
  fn install(&self, link: Arc<dyn Link>) -> bool {
    let mut slot = self.slot();
    if slot.stopping {
      return false;
    }
    slot.link = Some(link);
    true
  }

  fn emit(&self, event: TunnelEvent) {
    if self.events.send(event).is_err() {
      warn!(
        "Attempt {}: nothing follows its tunnel any more; stopping it",
        self.attempt
      );
      self.request_stop();
    }
  }

  fn connected(&self, link: &dyn Link, info: VpnSessionInfo) {
    if self.stopping() {
      return;
    }
    let first = !self.up_once.swap(true, Ordering::SeqCst);
    self.up.store(true, Ordering::SeqCst);
    locked(&self.retrying).take();
    let configuration = link.configuration();
    let gateway_ip = configuration
      .as_ref()
      .and_then(|configuration| configuration.gateway_ip.clone());
    let tunnel = tunnel_configuration(configuration, Some(&info));
    if !tunnel.interface.is_empty() {
      self.slot().interface = Some(tunnel.interface.clone());
    }
    *locked(&self.route) = gateway_ip.and_then(|ip| self.host.capture_route(&ip));
    // A later connection reports the session again only with an absolute
    // expiry: its lifetime counts from the sign-in, not from now.
    let session = (first || info.user_expires.is_some()).then(|| session_info(&info, &self.portal, self.host.now()));
    info!(
      "Attempt {}: the tunnel is up on {:?}, {:?} {:?}",
      self.attempt, tunnel.interface, tunnel.ipv4, tunnel.ipv6
    );
    *locked(&self.tunnel) = Some(tunnel.clone());
    self.emit(TunnelEvent::Up(Box::new(TunnelUp {
      tunnel,
      transport: tunnel_transport(link.transport()),
      session,
    })));
  }

  fn reconnected(&self, link: &dyn Link) {
    if !self.up.load(Ordering::SeqCst) || self.stopping() {
      return;
    }
    locked(&self.retrying).take();
    self.report(link, link.transport());
  }

  fn transport_changed(&self, link: &dyn Link, transport: Transport) {
    if !self.up.load(Ordering::SeqCst) || locked(&self.retrying).is_some() || self.stopping() {
      return;
    }
    self.report(link, Some(transport));
  }

  /// `Up` with the configuration read again and the session unchanged.
  fn report(&self, link: &dyn Link, transport: Option<Transport>) {
    let tunnel = match link.configuration() {
      Some(configuration) => tunnel_configuration(Some(configuration), None),
      None => locked(&self.tunnel)
        .clone()
        .unwrap_or_else(|| tunnel_configuration(None, None)),
    };
    *locked(&self.tunnel) = Some(tunnel.clone());
    self.emit(TunnelEvent::Up(Box::new(TunnelUp {
      tunnel,
      transport: tunnel_transport(transport),
      session: None,
    })));
  }

  /// Shows `Reconnecting`, pins the gateway route again once the network is
  /// back, then has openconnect reconnect in place: the tun device stays up,
  /// so nothing but the pinned gateway leaves outside the tunnel meanwhile.
  fn resume(&self) {
    if !self.up.load(Ordering::SeqCst) || self.stopping() {
      info!("The tunnel is not up; no reconnect after the resume");
      return;
    }
    let budget = {
      let mut retrying = locked(&self.retrying);
      if retrying.is_some() {
        return;
      }
      let budget = Budget::starting(self.host.now());
      *retrying = Some(Retrying { budget, retries: 1 });
      budget
    };
    self.emit(TunnelEvent::Reconnecting {
      retry: 1,
      gives_up_at: budget.gives_up_at(),
    });
    let route = locked(&self.route).clone();
    match route {
      Some(route) => {
        let mut pinned = false;
        for attempt in 1..=RESUME_PIN_TRIES {
          if self.host.reassert_route(&route) {
            pinned = true;
            break;
          }
          info!("Waiting for the network to return before the reconnect ({attempt}/{RESUME_PIN_TRIES})");
          if self.host.wait(&self.stop, Duration::from_secs(1)) {
            return;
          }
        }
        if !pinned {
          warn!("The network is still down after {RESUME_PIN_TRIES} s; reconnecting anyway");
        }
      }
      None => warn!("No gateway route was captured to pin again; the reconnect may be slow"),
    }
    if let Some(link) = self.link() {
      info!("Resume: reconnecting the tunnel of attempt {} in place", self.attempt);
      link.pause();
    }
  }
}

impl TunnelRun for Run {
  fn stop(&self) -> BoxFuture<'static, ()> {
    let interface = self.request_stop();
    let host = Arc::clone(&self.host);
    let mut ended = self.ended.subscribe();
    Box::pin(async move {
      // The logout can wait for a gateway that is gone; the DNS settings of
      // the tunnel should not stay meanwhile.
      if let Some(interface) = interface {
        let _ = tokio::task::spawn_blocking(move || host.revert_dns(&interface)).await;
      }
      let _ = ended.wait_for(|ended| *ended).await;
    })
  }

  fn statistics(&self) -> Option<TunnelStatistics> {
    let sample = self.link()?.statistics()?;
    Some(TunnelStatistics {
      rx_bytes: sample.rx_bytes,
      tx_bytes: sample.tx_bytes,
      rx_packets: sample.rx_packets,
      tx_packets: sample.tx_packets,
      age_ms: u64::try_from(sample.sampled_at.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
  }
}

/// The thread of one tunnel. Dropping it ends the tunnel: its DNS settings
/// go, then the next tunnel may run openconnect, and this one no longer
/// counts as running. That also happens when its thread never started.
struct Worker {
  run: Arc<Run>,
  hub: Arc<Hub>,
  openconnect: Arc<dyn Openconnect>,
  spec: TunnelSpec,
}

impl Drop for Worker {
  fn drop(&mut self) {
    let run = &self.run;
    let interface = {
      let mut slot = run.slot();
      slot.link = None;
      slot.interface.take()
    };
    if let Some(interface) = interface {
      run.host.revert_dns(&interface);
    }
    {
      let mut line = self.hub.line();
      if *line == Some(run.id) {
        *line = None;
      }
    }
    {
      let mut current = self.hub.current();
      if current.as_ref().is_some_and(|current| Arc::ptr_eq(current, run)) {
        *current = None;
      }
    }
    self.hub.running.fetch_sub(1, Ordering::SeqCst);
    run.ended.send_replace(true);
    info!("Attempt {}: the tunnel thread ended", run.attempt);
  }
}

impl Worker {
  fn work(self, first: Arc<dyn Link>) {
    let run = &self.run;
    if !self.take_line() {
      return;
    }
    let mut link = first;
    loop {
      let end = self.connect(&link);
      run.up.store(false, Ordering::SeqCst);
      if run.stopping() {
        info!("Attempt {}: the tunnel ended as asked ({end:?})", run.attempt);
        return;
      }
      warn!(
        "Attempt {}: openconnect ended ({end:?}): {}",
        run.attempt,
        failure::detail(&link.last_error_line().unwrap_or_default())
      );
      if self.smart_card_removed() {
        return;
      }
      if !run.up_once.load(Ordering::SeqCst) {
        if end == ConnectEnd::PeerCertRejected {
          warn!(
            "The tunnel refused the gateway's certificate. It trusts the system CA store that update-ca-trust or \
             update-ca-certificates maintains, not a certificate only linked into OpenSSL's directory, which the \
             sign-in also accepts"
          );
        }
        run.emit(TunnelEvent::Ended(TunnelEnd::Failed(self.failure(end, &*link))));
        return;
      }
      if end.session_ended() {
        info!("Attempt {}: the gateway no longer accepts the session", run.attempt);
        run.emit(TunnelEvent::Ended(TunnelEnd::SessionEnded {
          message: run.portal.admin_logout_message.clone(),
        }));
        return;
      }
      match self.reconnect(self.failure(end, &*link)) {
        Some(next) => link = next,
        None => return,
      }
    }
  }

  /// Waits for the previous tunnel to end, so only one runs openconnect.
  fn take_line(&self) -> bool {
    let run = &self.run;
    let deadline = Instant::now() + PREVIOUS_LIMIT;
    let mut waiting = false;
    loop {
      {
        let mut line = self.hub.line();
        if line.is_none() {
          *line = Some(run.id);
          return true;
        }
      }
      if !waiting {
        info!("Attempt {}: waiting for the previous tunnel to end", run.attempt);
        waiting = true;
      }
      if Instant::now() >= deadline {
        warn!("Attempt {}: the previous tunnel did not end in time", run.attempt);
        run.emit(TunnelEvent::Ended(TunnelEnd::Failed(tunnel_failed(
          "The previous connection is still shutting down",
          &run.server,
        ))));
        return false;
      }
      if run.stop.wait(PREVIOUS_POLL) {
        return false;
      }
    }
  }

  fn connect(&self, link: &Arc<dyn Link>) -> ConnectEnd {
    let weak: Weak<dyn Link> = Arc::downgrade(link);
    let run = Arc::downgrade(&self.run);
    {
      let (run, weak) = (run.clone(), weak.clone());
      link.set_on_reconnected(Box::new(move || {
        if let (Some(run), Some(link)) = (run.upgrade(), weak.upgrade()) {
          run.reconnected(&*link);
        }
      }));
    }
    {
      let (run, weak) = (run.clone(), weak.clone());
      link.set_on_transport_changed(Box::new(move |transport| {
        if let (Some(run), Some(link)) = (run.upgrade(), weak.upgrade()) {
          run.transport_changed(&*link, transport);
        }
      }));
    }
    link.connect(Box::new(move |info| {
      if let (Some(run), Some(link)) = (run.upgrade(), weak.upgrade()) {
        run.connected(&*link, info);
      }
    }))
  }

  /// Ends the tunnel when its smart card is gone: no reconnect can sign the
  /// handshake without it.
  fn smart_card_removed(&self) -> bool {
    let Some(Credential::Pkcs11(uri)) = &self.spec.vetted.certificate else {
      return false;
    };
    if self.run.host.token_present(uri) {
      return false;
    }
    warn!(
      "Attempt {}: the smart card was removed; not reconnecting",
      self.run.attempt
    );
    self.run.emit(TunnelEvent::Ended(TunnelEnd::SmartCardRemoved));
    true
  }

  fn failure(&self, end: ConnectEnd, link: &dyn Link) -> Failure {
    ended_failure(end, link, &self.run.server)
  }

  /// Retries with backoff inside the budget, from the run a resume started
  /// or a new one, until a connection starts; `None` once the tunnel ended.
  fn reconnect(&self, mut failure: Failure) -> Option<Arc<dyn Link>> {
    let run = &self.run;
    let host = &run.host;
    let (gateway, port) = host_port(&self.spec.gateway);
    loop {
      let (retry, budget) = {
        let mut retrying = locked(&run.retrying);
        let retrying = retrying.get_or_insert_with(|| Retrying {
          budget: Budget::starting(host.now()),
          retries: 0,
        });
        retrying.retries += 1;
        (retrying.retries, retrying.budget)
      };
      let Some(wait) = budget.next(retry, host.now(), host.jitter()) else {
        warn!(
          "Attempt {}: the tunnel did not come back within the budget",
          run.attempt
        );
        run.emit(TunnelEvent::Ended(TunnelEnd::Dropped {
          retries: retry - 1,
          failure: Some(failure),
        }));
        return None;
      };
      run.emit(TunnelEvent::Reconnecting {
        retry,
        gives_up_at: budget.gives_up_at(),
      });
      info!("Attempt {}: reconnect {retry} in {wait:?}", run.attempt);
      if host.wait(&run.stop, wait) || run.stopping() {
        return None;
      }
      if self.smart_card_removed() {
        return None;
      }
      if !host.reachable(&gateway, port, self.spec.gateway_ip_family) {
        info!("Attempt {}: {gateway}:{port} does not answer yet", run.attempt);
        failure = failure::of(
          FailureKind::Network,
          &format!("The gateway did not answer on port {port}"),
          Some(&run.server),
        );
        continue;
      }
      let next = match self.openconnect.build(&self.spec) {
        Ok(next) => next,
        Err(err) => {
          warn!("Attempt {}: cannot build the tunnel again: {err}", run.attempt);
          run.emit(TunnelEvent::Ended(TunnelEnd::Dropped {
            retries: retry,
            failure: Some(tunnel_failed(&format!("openconnect cannot start: {err}"), &run.server)),
          }));
          return None;
        }
      };
      return run.install(Arc::clone(&next)).then_some(next);
    }
  }
}

fn tunnel_failed(detail: &str, server: &str) -> Failure {
  failure::of(FailureKind::TunnelFailed, detail, Some(server))
}

/// Why a connection ended, for the state.
fn ended_failure(end: ConnectEnd, link: &dyn Link, server: &str) -> Failure {
  let line = link.last_error_line();
  match end {
    ConnectEnd::PeerCertRejected => {
      let rejection = link.peer_cert_rejection();
      let reason = rejection.as_ref().map_or(CertificateReason::Invalid, |rejection| {
        certificate_reason(rejection.problem())
      });
      let detail = line.unwrap_or_else(|| "The gateway's certificate was refused".to_string());
      failure::of(FailureKind::ServerCertificate { reason }, &detail, Some(server))
    }
    ConnectEnd::Cancelled => tunnel_failed(&line.unwrap_or_else(|| "The tunnel was cancelled".into()), server),
    ConnectEnd::Exited(code) => tunnel_failed(
      &line.unwrap_or_else(|| format!("openconnect ended with code {code}")),
      server,
    ),
  }
}

fn certificate_reason(problem: CertificateProblem) -> CertificateReason {
  match problem {
    CertificateProblem::Untrusted => CertificateReason::Untrusted,
    CertificateProblem::Expired => CertificateReason::Expired,
    CertificateProblem::NotYetValid => CertificateReason::NotYetValid,
    CertificateProblem::HostnameMismatch => CertificateReason::HostnameMismatch,
    CertificateProblem::Invalid => CertificateReason::Invalid,
  }
}

fn tunnel_transport(transport: Option<Transport>) -> TunnelTransport {
  match transport {
    None | Some(Transport::Negotiating) => TunnelTransport::Negotiating,
    Some(Transport::Esp) => TunnelTransport::Esp,
    Some(Transport::Tls) => TunnelTransport::Tls,
  }
}

fn tunnel_address(address: InterfaceAddress) -> TunnelAddress {
  TunnelAddress {
    address: address.address,
    prefix_length: address.prefix_length,
  }
}

/// The tunnel's settings as the state shows them, from openconnect's
/// configuration, else from what its connected callback named.
fn tunnel_configuration(configuration: Option<Configuration>, info: Option<&VpnSessionInfo>) -> TunnelConfiguration {
  let tunnel = match configuration {
    Some(configuration) => TunnelConfiguration {
      interface: configuration.interface,
      ipv4: configuration.ipv4.map(tunnel_address),
      ipv6: configuration.ipv6.map(tunnel_address),
      gateway_ip: configuration.gateway_ip.unwrap_or_default(),
      dns: configuration.dns,
      search_domains: configuration.search_domains,
      split_dns: configuration.split_dns,
      included_routes: configuration.included_routes,
      excluded_routes: configuration.excluded_routes,
      mtu: configuration.mtu.unwrap_or(0),
      truncated: configuration.truncated,
    },
    None => {
      let address = |text: &Option<String>, full: u8| {
        text.as_deref().map(|text| match text.split_once('/') {
          Some((address, length)) => TunnelAddress {
            address: address.to_string(),
            prefix_length: length.parse().unwrap_or(full),
          },
          None => TunnelAddress {
            address: text.to_string(),
            prefix_length: full,
          },
        })
      };
      TunnelConfiguration {
        interface: info.and_then(|info| info.tun_iface.clone()).unwrap_or_default(),
        ipv4: info.and_then(|info| address(&info.ipv4, 32)),
        ipv6: info.and_then(|info| address(&info.ipv6, 128)),
        gateway_ip: String::new(),
        dns: Vec::new(),
        search_domains: Vec::new(),
        split_dns: Vec::new(),
        included_routes: Vec::new(),
        excluded_routes: Vec::new(),
        mtu: 0,
        truncated: false,
      }
    }
  };
  fit(tunnel)
}

fn json_len<T: serde::Serialize + ?Sized>(value: &T) -> usize {
  serde_json::to_string(value).map_or(usize::MAX, |json| json.len())
}

/// `tunnel` cut to [`TunnelConfiguration::MAX_JSON_LEN`] serialized: the last
/// excluded, then included routes go first, then the DNS lists.
fn fit(mut tunnel: TunnelConfiguration) -> TunnelConfiguration {
  let mut size = json_len(&tunnel);
  if size <= TunnelConfiguration::MAX_JSON_LEN {
    return tunnel;
  }
  if !tunnel.truncated {
    tunnel.truncated = true;
    size = json_len(&tunnel);
  }
  let TunnelConfiguration {
    excluded_routes,
    included_routes,
    split_dns,
    search_domains,
    dns,
    ..
  } = &mut tunnel;
  for list in [excluded_routes, included_routes, split_dns, search_domains, dns] {
    while size > TunnelConfiguration::MAX_JSON_LEN {
      let Some(entry) = list.pop() else {
        break;
      };
      let separator = usize::from(!list.is_empty());
      size = size.saturating_sub(json_len(&entry) + separator);
    }
  }
  tunnel
}

fn session_info(info: &VpnSessionInfo, portal: &PortalSession, now: u64) -> SessionInfo {
  SessionInfo {
    expires_at: info.user_expires.map(u64::from).or_else(|| {
      info
        .lifetime_secs
        .map(|lifetime| now.saturating_add(u64::from(lifetime)))
    }),
    lifetime_warning: info.lifetime_warning.as_ref().map(|warning| SessionWarning {
      prior_secs: warning.prior_secs,
      message: warning.message.clone(),
    }),
    inactivity_warning: portal.inactivity_warning.clone(),
    admin_logout_message: portal.admin_logout_message.clone(),
    can_extend: portal.can_extend,
    extension: Extension::None,
  }
}

/// The host and the port of a gateway address such as `gw.example.com`,
/// `gw.example.com:4443`, `https://gw.example.com:4443/ssl-vpn` or
/// `[2001:db8::1]:443`; the port is 443 when none is named.
fn host_port(server: &str) -> (String, u16) {
  const HTTPS: u16 = 443;
  let rest = server.split_once("://").map_or(server, |(_, rest)| rest);
  let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
  let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
  if let Some((host, rest)) = authority
    .strip_prefix('[')
    .and_then(|bracketed| bracketed.split_once(']'))
  {
    let port = rest
      .strip_prefix(':')
      .and_then(|port| port.parse().ok())
      .unwrap_or(HTTPS);
    return (host.to_string(), port);
  }
  match authority.rsplit_once(':') {
    Some((host, port)) if !host.contains(':') => (host.to_string(), port.parse().unwrap_or(HTTPS)),
    _ => (authority.to_string(), HTTPS),
  }
}

fn now_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
  use std::collections::VecDeque;
  use std::fs::{self, File};
  use std::os::fd::OwnedFd;

  use gp_protocol::{ClientCertificate, ConnectedInfo, DisconnectReason, ServiceState, VpnState};
  use openconnect::VpnSessionWarning;

  use super::*;
  use crate::attempt::fake::{self, FakeAuth, FakeSession, SharedLog, Step};
  use crate::attempt::{Machine, Request};

  /// The fake clock's start, in unix seconds.
  const START: u64 = 1_700_000_000;
  const PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

  /// What a fake connection does next.
  enum Act {
    Up(VpnSessionInfo),
    Reconnected,
    Transport(Transport),
    End(ConnectEnd),
  }

  type Callback<T> = Mutex<Option<Box<T>>>;

  /// A connection a test drives step by step.
  #[derive(Default)]
  struct FakeLink {
    acts: Mutex<VecDeque<Act>>,
    woken: Condvar,
    cancelled: AtomicBool,
    /// A disconnect is not taken until released, as a logout that hangs.
    hang: AtomicBool,
    connects: AtomicUsize,
    pauses: AtomicUsize,
    configuration: Mutex<Option<Configuration>>,
    transport: Mutex<Option<Transport>>,
    statistics: Mutex<Option<Statistics>>,
    error_line: Mutex<Option<String>>,
    rejection: Mutex<Option<PeerCertRejection>>,
    on_reconnected: Callback<dyn Fn() + Send + Sync>,
    on_transport: Callback<dyn Fn(Transport) + Send + Sync>,
  }

  impl FakeLink {
    fn act(&self, act: Act) {
      locked(&self.acts).push_back(act);
      self.woken.notify_all();
    }

    fn release(&self) {
      self.hang.store(false, Ordering::SeqCst);
      let _acts = locked(&self.acts);
      self.woken.notify_all();
    }

    fn cancelled(&self) -> bool {
      self.cancelled.load(Ordering::SeqCst)
    }
  }

  impl Link for FakeLink {
    fn connect(&self, on_connected: OnConnected) -> ConnectEnd {
      self.connects.fetch_add(1, Ordering::SeqCst);
      let mut on_connected = Some(on_connected);
      let mut acts = locked(&self.acts);
      loop {
        if self.cancelled() && !self.hang.load(Ordering::SeqCst) {
          return ConnectEnd::Cancelled;
        }
        let Some(act) = acts.pop_front() else {
          acts = self.woken.wait(acts).unwrap();
          continue;
        };
        drop(acts);
        match act {
          Act::Up(info) => {
            if let Some(on_connected) = on_connected.take() {
              on_connected(info);
            }
          }
          Act::Reconnected => {
            if let Some(callback) = locked(&self.on_reconnected).as_ref() {
              callback();
            }
          }
          Act::Transport(transport) => {
            *locked(&self.transport) = Some(transport);
            if let Some(callback) = locked(&self.on_transport).as_ref() {
              callback(transport);
            }
          }
          Act::End(end) => return end,
        }
        acts = locked(&self.acts);
      }
    }

    fn set_on_reconnected(&self, callback: Box<dyn Fn() + Send + Sync>) {
      *locked(&self.on_reconnected) = Some(callback);
    }

    fn set_on_transport_changed(&self, callback: Box<dyn Fn(Transport) + Send + Sync>) {
      *locked(&self.on_transport) = Some(callback);
    }

    fn disconnect(&self) {
      self.cancelled.store(true, Ordering::SeqCst);
      let _acts = locked(&self.acts);
      self.woken.notify_all();
    }

    fn pause(&self) {
      self.pauses.fetch_add(1, Ordering::SeqCst);
    }

    fn configuration(&self) -> Option<Configuration> {
      locked(&self.configuration).clone()
    }

    fn transport(&self) -> Option<Transport> {
      *locked(&self.transport)
    }

    fn statistics(&self) -> Option<Statistics> {
      *locked(&self.statistics)
    }

    fn last_error_line(&self) -> Option<String> {
      locked(&self.error_line).clone()
    }

    fn peer_cert_rejection(&self) -> Option<PeerCertRejection> {
      locked(&self.rejection).clone()
    }
  }

  /// Builds fake connections, each with [`configuration`], and keeps them
  /// and the specs they were built from.
  #[derive(Default)]
  struct FakeOpenconnect {
    links: Mutex<Vec<Arc<FakeLink>>>,
    specs: Mutex<Vec<TunnelSpec>>,
    refuse: AtomicBool,
    /// New connections hang on a disconnect.
    hang: AtomicBool,
  }

  impl FakeOpenconnect {
    fn built(&self) -> usize {
      locked(&self.links).len()
    }

    fn spec(&self, index: usize) -> TunnelSpec {
      locked(&self.specs)[index].clone()
    }

    async fn link(&self, index: usize) -> Arc<FakeLink> {
      until(&format!("connection {index} was not built"), || self.built() > index).await;
      Arc::clone(&locked(&self.links)[index])
    }
  }

  impl Openconnect for FakeOpenconnect {
    fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String> {
      if self.refuse.load(Ordering::SeqCst) {
        return Err("The host ID contains a NUL character".to_string());
      }
      locked(&self.specs).push(spec.clone());
      let link = Arc::new(FakeLink::default());
      *locked(&link.configuration) = Some(configuration("tun0"));
      link.hang.store(self.hang.load(Ordering::SeqCst), Ordering::SeqCst);
      locked(&self.links).push(Arc::clone(&link));
      Ok(link)
    }
  }

  /// A clock that moves only when the tunnel waits, and a host whose routes,
  /// DNS and token are only noted.
  struct FakeHost {
    now: AtomicU64,
    reachable: AtomicBool,
    token: AtomicBool,
    pinned: AtomicBool,
    /// Waits block until this is cleared or the tunnel stops.
    hold: AtomicBool,
    log: Mutex<Vec<String>>,
  }

  impl FakeHost {
    fn new() -> Self {
      Self {
        now: AtomicU64::new(START),
        reachable: AtomicBool::new(true),
        token: AtomicBool::new(true),
        pinned: AtomicBool::new(true),
        hold: AtomicBool::new(false),
        log: Mutex::default(),
      }
    }

    fn note(&self, entry: String) {
      locked(&self.log).push(entry);
    }

    fn log(&self) -> Vec<String> {
      locked(&self.log).clone()
    }

    fn noted(&self, entry: &str) -> usize {
      self.log().iter().filter(|noted| *noted == entry).count()
    }
  }

  impl Host for FakeHost {
    fn now(&self) -> u64 {
      self.now.load(Ordering::SeqCst)
    }

    fn jitter(&self) -> f64 {
      1.0
    }

    fn wait(&self, stop: &Stop, duration: Duration) -> bool {
      self.note(format!("wait {}", duration.as_secs()));
      while self.hold.load(Ordering::SeqCst) {
        if stop.wait(Duration::from_millis(5)) {
          return true;
        }
      }
      self.now.fetch_add(duration.as_secs(), Ordering::SeqCst);
      stop.is_set()
    }

    fn reachable(&self, host: &str, port: u16, family: u8) -> bool {
      self.note(format!("probe {host}:{port} family {family}"));
      self.reachable.load(Ordering::SeqCst)
    }

    fn capture_route(&self, gateway_ip: &str) -> Option<GatewayRoute> {
      self.note(format!("capture {gateway_ip}"));
      Some(GatewayRoute::fixed(gateway_ip, "eth0"))
    }

    fn reassert_route(&self, route: &GatewayRoute) -> bool {
      self.note(format!("pin {}", route.gateway_ip()));
      self.pinned.load(Ordering::SeqCst)
    }

    fn revert_dns(&self, interface: &str) {
      self.note(format!("revert {interface}"));
    }

    fn token_present(&self, uri: &str) -> bool {
      self.note(format!("token {uri}"));
      self.token.load(Ordering::SeqCst)
    }
  }

  impl TunnelSession for FakeSession {
    fn tunnel_spec(&self, input: &AttemptInput) -> Result<TunnelSpec, Failure> {
      let Request::SignIn(request) = &input.request else {
        return Err(failure::of(FailureKind::Internal, "not a sign-in", None));
      };
      let certificate = match &request.target.client_certificate {
        Some(ClientCertificate::Pkcs11 { uri, .. }) => Some(Credential::Pkcs11(uri.clone())),
        _ => None,
      };
      let vetted = Vetted {
        certificate,
        sslkey: None,
        vpnc_script: None,
        csd_wrapper: None,
        uid: input.caller.uid,
        ignore_tls_errors: false,
      };
      let gateway = format!("{}:4443", fake::gateway(self.id).address);
      let mut spec = TunnelSpec::new(gateway, Secret::new(fake::SECRET_SENTINELS[0]), vetted)
        .with_request(&request.tunnel, &request.target.profile);
      spec.peer_cert_pin = Some(PIN.to_string());
      spec.host_id = Some("host-1".to_string());
      Ok(spec)
    }
  }

  fn configuration(interface: &str) -> Configuration {
    Configuration {
      interface: interface.to_string(),
      ipv4: Some(InterfaceAddress {
        address: "10.0.0.2".to_string(),
        prefix_length: 32,
      }),
      ipv6: Some(InterfaceAddress {
        address: "fd00::2".to_string(),
        prefix_length: 64,
      }),
      gateway_ip: Some("192.0.2.1".to_string()),
      mtu: Some(1400),
      dns: vec!["10.0.0.53".to_string()],
      search_domains: vec!["corp.example.com".to_string()],
      split_dns: vec![],
      included_routes: vec!["10.20.0.0/16".to_string()],
      excluded_routes: vec!["10.20.5.0/24".to_string()],
      truncated: false,
    }
  }

  fn session_from_openconnect(interface: &str) -> VpnSessionInfo {
    VpnSessionInfo {
      lifetime_secs: Some(3_600),
      user_expires: None,
      lifetime_warning: Some(VpnSessionWarning {
        prior_secs: 300,
        message: "Your session ends soon".to_string(),
      }),
      tun_iface: Some(interface.to_string()),
      ipv4: Some("10.0.0.2".to_string()),
      ipv6: None,
    }
  }

  fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap()
  }

  async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
      assert!(Instant::now() < deadline, "{what}");
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
  }

  /// A machine on the fake sign-in and this tunnel on fake openconnect.
  struct Rig {
    machine: Machine,
    steps: fake::Steps,
    openconnect: Arc<FakeOpenconnect>,
    host: Arc<FakeHost>,
    resumer: Resumer,
  }

  fn rig() -> Rig {
    let (auth, steps) = FakeAuth::new(SharedLog::default());
    let openconnect = Arc::new(FakeOpenconnect::default());
    let host = Arc::new(FakeHost::new());
    let tunnel = VpnTunnel::with(Arc::clone(&openconnect) as _, Arc::clone(&host) as _);
    let resumer = tunnel.resumer();
    Rig {
      machine: Machine::new(auth, tunnel),
      steps,
      openconnect,
      host,
      resumer,
    }
  }

  impl Rig {
    fn state(&self) -> VpnState {
      self.machine.current().state
    }

    fn kind(&self) -> String {
      fake::kind(&self.state())
    }

    fn info(&self) -> ConnectedInfo {
      match self.state() {
        VpnState::Connected { info } | VpnState::Reconnecting { info, .. } => *info,
        state => panic!("not connected: {state:?}"),
      }
    }

    fn history(&self) -> Vec<ServiceState> {
      self.machine.history()
    }

    /// The `(retry, givesUpAt)` of every `Reconnecting` shown.
    fn reconnects(&self) -> Vec<(u32, u64)> {
      self
        .history()
        .into_iter()
        .filter_map(|state| match state.state {
          VpnState::Reconnecting { retry, gives_up_at, .. } => Some((retry, gives_up_at)),
          _ => None,
        })
        .collect()
    }

    async fn reaches(&self, kind: &str) {
      until(&format!("never {kind}, last {:?}", self.state()), || {
        self.kind() == kind
      })
      .await;
    }

    async fn disconnected(&self) -> DisconnectReason {
      until(&format!("never disconnected, last {:?}", self.state()), || {
        matches!(self.state(), VpnState::Disconnected { .. })
      })
      .await;
      match self.state() {
        VpnState::Disconnected { reason } => reason,
        _ => unreachable!(),
      }
    }

    /// Starts an attempt that signs in at once; its first connection.
    async fn start(&self, input: AttemptInput) -> Arc<FakeLink> {
      self.machine.begin(input).unwrap();
      self.steps.send(Step::Succeed).unwrap();
      self.openconnect.link(0).await
    }

    /// An attempt whose tunnel is up.
    async fn up(&self) -> Arc<FakeLink> {
      let link = self.start(fake::input(false)).await;
      link.act(Act::Up(session_from_openconnect("tun0")));
      self.reaches("connected").await;
      link
    }

    async fn end(&self) {
      self.machine.disconnect(DisconnectReason::User).await;
      self.disconnected().await;
      until("the tunnel thread still runs", || !self.machine.busy()).await;
    }
  }

  #[test]
  fn the_tunnel_comes_up_with_openconnects_configuration_and_its_sign_in() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      let info = rig.info();
      assert_eq!(info.tunnel.interface, "tun0");
      assert_eq!(
        info.tunnel.ipv4,
        Some(TunnelAddress {
          address: "10.0.0.2".into(),
          prefix_length: 32
        })
      );
      assert_eq!(
        info.tunnel.ipv6,
        Some(TunnelAddress {
          address: "fd00::2".into(),
          prefix_length: 64
        })
      );
      assert_eq!(info.tunnel.gateway_ip, "192.0.2.1");
      assert_eq!(info.tunnel.dns, ["10.0.0.53"]);
      assert_eq!(info.tunnel.search_domains, ["corp.example.com"]);
      assert_eq!(info.tunnel.included_routes, ["10.20.0.0/16"]);
      assert_eq!(info.tunnel.excluded_routes, ["10.20.5.0/24"]);
      assert_eq!(info.tunnel.mtu, 1400);
      assert!(!info.tunnel.truncated);
      assert_eq!(info.transport, TunnelTransport::Negotiating);
      let session = info.session.unwrap();
      assert_eq!(session.expires_at, Some(START + 3_600));
      assert_eq!(session.lifetime_warning.unwrap().prior_secs, 300);
      assert!(!session.can_extend);
      assert!(rig.host.log().contains(&"capture 192.0.2.1".to_string()));

      let spec = rig.openconnect.spec(0);
      assert_eq!(spec.gateway, "gw1.example.com:4443");
      assert_eq!(spec.cookie.expose(), fake::SECRET_SENTINELS[0]);
      assert_eq!(spec.peer_cert_pin.as_deref(), Some(PIN));
      assert_eq!(spec.host_id.as_deref(), Some("host-1"));
      assert_eq!(spec.gateway_ip_family, 0);
      assert_eq!(spec.vetted.uid, 4242);

      rig.end().await;
      assert_eq!(rig.disconnected().await, DisconnectReason::User);
      assert!(link.cancelled());
      assert!(rig.host.noted("revert tun0") >= 1, "{:?}", rig.host.log());
      assert_eq!(rig.openconnect.built(), 1);
    });
  }

  #[test]
  fn the_gateway_ip_family_of_the_request_reaches_openconnect_and_the_probe() {
    runtime().block_on(async {
      let rig = rig();
      let mut input = fake::input(false);
      if let Request::SignIn(request) = &mut input.request {
        request.tunnel.gateway_ip = IpPreference::Ipv6;
      }
      let link = rig.start(input).await;
      link.act(Act::Up(session_from_openconnect("tun0")));
      rig.reaches("connected").await;
      assert_eq!(rig.openconnect.spec(0).gateway_ip_family, 6);
      link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      rig.openconnect.link(1).await;
      assert!(
        rig
          .host
          .log()
          .contains(&"probe gw1.example.com:4443 family 6".to_string())
      );
      assert_eq!(rig.openconnect.spec(1).gateway_ip_family, 6);
      rig.end().await;
    });
  }

  #[test]
  fn the_configuration_is_read_again_after_a_reconnect_and_a_transport_change() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      let first = rig.info();
      let mut changed = configuration("tun0");
      changed.dns = vec!["10.0.0.54".to_string()];
      *locked(&link.configuration) = Some(changed);

      link.act(Act::Reconnected);
      until("the reconnect was not shown", || rig.info().tunnel.dns == ["10.0.0.54"]).await;
      link.act(Act::Transport(Transport::Esp));
      until("the transport was not shown", || {
        rig.info().transport == TunnelTransport::Esp
      })
      .await;
      let info = rig.info();
      assert_eq!(info.established_at, first.established_at);
      assert_eq!(info.session, first.session, "a reconnect keeps the session");
      let connected = rig
        .history()
        .iter()
        .filter(|state| matches!(state.state, VpnState::Connected { .. }))
        .count();
      assert_eq!(connected, 3);

      link.act(Act::Transport(Transport::Esp));
      link.act(Act::Reconnected);
      link.act(Act::Transport(Transport::Esp));
      tokio::time::sleep(Duration::from_millis(50)).await;
      let again = rig
        .history()
        .iter()
        .filter(|state| matches!(state.state, VpnState::Connected { .. }))
        .count();
      assert_eq!(again, 3, "an unchanged tunnel is not shown again");
      rig.end().await;
    });
  }

  #[test]
  fn a_dropped_tunnel_comes_back_on_the_gateways_port_with_its_first_establishment() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      let first = rig.info();
      *locked(&link.error_line) = Some("Failed to read from SSL socket".to_string());
      link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      let next = rig.openconnect.link(1).await;
      fake::settle().await;
      assert_eq!(rig.kind(), "reconnecting");
      assert_eq!(rig.reconnects(), [(1, START + 600)]);
      let log = rig.host.log();
      assert!(log.contains(&"wait 2".to_string()), "{log:?}");
      assert!(
        log.contains(&"probe gw1.example.com:4443 family 0".to_string()),
        "{log:?}"
      );

      *locked(&next.configuration) = Some(configuration("tun1"));
      next.act(Act::Up(session_from_openconnect("tun1")));
      until("the rebuilt tunnel was not shown", || {
        rig.kind() == "connected" && rig.info().tunnel.interface == "tun1"
      })
      .await;
      let info = rig.info();
      assert_eq!(info.established_at, first.established_at);
      assert_eq!(
        info.session.unwrap().expires_at,
        Some(START + 3_600),
        "a lifetime counts from the sign-in"
      );
      rig.end().await;
      assert!(next.cancelled());
    });
  }

  #[test]
  fn reconnects_stop_once_the_600_s_budget_is_spent() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.host.reachable.store(false, Ordering::SeqCst);
      link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      let reason = rig.disconnected().await;
      let DisconnectReason::Dropped { retries, failure } = reason else {
        panic!("{reason:?}");
      };
      assert_eq!(retries, 14);
      let failure = failure.unwrap();
      assert_eq!(failure.kind, FailureKind::Network);
      assert_eq!(failure.server.as_deref(), Some("gw1.example.com:4443"));
      let expected: Vec<(u32, u64)> = (1..=14).map(|retry| (retry, START + 600)).collect();
      assert_eq!(rig.reconnects(), expected);
      let waits: Vec<String> = rig
        .host
        .log()
        .into_iter()
        .filter(|entry| entry.starts_with("wait"))
        .collect();
      let mut expected = ["wait 2", "wait 4", "wait 8", "wait 16", "wait 32"]
        .map(String::from)
        .to_vec();
      expected.extend(std::iter::repeat_n("wait 60".to_string(), 8));
      expected.push("wait 58".to_string());
      assert_eq!(waits, expected, "2 to 60 s, never past the budget");
      assert_eq!(rig.openconnect.built(), 1, "an unreachable gateway gets no connection");
      until("the tunnel thread still runs", || !rig.machine.busy()).await;
    });
  }

  #[test]
  fn a_session_the_gateway_ended_is_not_retried() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      link.act(Act::End(ConnectEnd::Exited(-libc::EPERM)));
      assert_eq!(
        rig.disconnected().await,
        DisconnectReason::SessionEnded { message: None }
      );
      assert_eq!(rig.openconnect.built(), 1);
      assert!(rig.reconnects().is_empty());
      until("the tunnel thread still runs", || !rig.machine.busy()).await;
      assert!(rig.host.noted("revert tun0") >= 1);
    });
  }

  #[test]
  fn a_removed_smart_card_ends_the_tunnel_without_retries() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.host.token.store(false, Ordering::SeqCst);
      link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      assert_eq!(rig.disconnected().await, DisconnectReason::SmartCardRemoved);
      assert_eq!(rig.openconnect.built(), 1);
      assert!(rig.host.log().contains(&"token pkcs11:id=%01".to_string()));
    });
  }

  #[test]
  fn a_smart_card_removed_while_reconnecting_ends_the_tunnel() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.host.hold.store(true, Ordering::SeqCst);
      link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      rig.reaches("reconnecting").await;
      rig.host.token.store(false, Ordering::SeqCst);
      rig.host.hold.store(false, Ordering::SeqCst);
      assert_eq!(rig.disconnected().await, DisconnectReason::SmartCardRemoved);
      assert_eq!(rig.openconnect.built(), 1);
    });
  }

  #[test]
  fn a_tunnel_that_never_came_up_fails_with_openconnects_reason() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.start(fake::input(false)).await;
      *locked(&link.error_line) = Some("Failed to connect to host gw1.example.com".to_string());
      link.act(Act::End(ConnectEnd::Exited(-libc::ECONNREFUSED)));
      let reason = rig.disconnected().await;
      let DisconnectReason::Failed { failure } = reason else {
        panic!("{reason:?}");
      };
      assert_eq!(failure.kind, FailureKind::TunnelFailed);
      assert_eq!(failure.detail, "Failed to connect to host gw1.example.com");
      assert_eq!(failure.server.as_deref(), Some("gw1.example.com:4443"));
      assert_eq!(rig.openconnect.built(), 1, "no reconnect before the tunnel was up");
      assert!(rig.reconnects().is_empty());
    });
  }

  #[test]
  fn a_refused_certificate_fails_a_new_tunnel_and_is_retried_in_one_that_was_up() {
    runtime().block_on(async {
      let rejection = PeerCertRejection {
        pin: PIN.to_string(),
        reason: "certificate expired".to_string(),
      };
      let rig = rig();
      let link = rig.start(fake::input(false)).await;
      *locked(&link.rejection) = Some(rejection.clone());
      link.act(Act::End(ConnectEnd::PeerCertRejected));
      let reason = rig.disconnected().await;
      let DisconnectReason::Failed { failure } = reason else {
        panic!("{reason:?}");
      };
      assert_eq!(
        failure.kind,
        FailureKind::ServerCertificate {
          reason: CertificateReason::Expired
        }
      );

      // A captive portal's certificate goes away once the user signs in.
      let rig = self::rig();
      let link = rig.up().await;
      *locked(&link.rejection) = Some(rejection);
      link.act(Act::End(ConnectEnd::PeerCertRejected));
      rig.openconnect.link(1).await;
      fake::settle().await;
      assert_eq!(rig.reconnects(), [(1, START + 600)]);
      rig.end().await;
    });
  }

  #[test]
  fn a_disconnect_during_the_backoff_ends_the_wait_at_once() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.host.hold.store(true, Ordering::SeqCst);
      link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      rig.reaches("reconnecting").await;
      let asked = Instant::now();
      rig.end().await;
      assert!(asked.elapsed() < Duration::from_secs(1), "took {:?}", asked.elapsed());
      assert_eq!(rig.disconnected().await, DisconnectReason::User);
      assert_eq!(rig.openconnect.built(), 1);
    });
  }

  #[test]
  fn statistics_are_openconnects_counters() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      *locked(&link.statistics) = Some(Statistics {
        rx_bytes: 10,
        tx_bytes: 20,
        rx_packets: 3,
        tx_packets: 4,
        sampled_at: Instant::now(),
      });
      let statistics = rig.machine.statistics().unwrap();
      assert_eq!(
        (
          statistics.rx_bytes,
          statistics.tx_bytes,
          statistics.rx_packets,
          statistics.tx_packets
        ),
        (10, 20, 3, 4)
      );
      assert!(statistics.age_ms < 1_000);
      rig.end().await;
      assert_eq!(rig.machine.statistics(), None);
    });
  }

  #[test]
  fn a_resume_pins_the_gateway_route_and_reconnects_in_place() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.resumer.resume().await;
      rig.reaches("reconnecting").await;
      assert_eq!(rig.reconnects(), [(1, START + 600)]);
      assert_eq!(rig.host.noted("pin 192.0.2.1"), 1);
      assert_eq!(link.pauses.load(Ordering::SeqCst), 1);
      link.act(Act::Reconnected);
      rig.reaches("connected").await;
      assert_eq!(rig.openconnect.built(), 1, "the tunnel reconnects in place");

      // A network that is slow to come back: pinned again each second, then
      // reconnected anyway.
      rig.host.pinned.store(false, Ordering::SeqCst);
      rig.resumer.resume().await;
      assert_eq!(rig.host.noted("pin 192.0.2.1"), 1 + RESUME_PIN_TRIES as usize);
      assert_eq!(link.pauses.load(Ordering::SeqCst), 2);
      rig.end().await;

      rig.resumer.resume().await;
      assert_eq!(link.pauses.load(Ordering::SeqCst), 2, "nothing runs to reconnect");
    });
  }

  /// openconnect reports the resume as its main loop starts again, before the
  /// gateway answers; when the gateway then does not answer within the
  /// reconnect timeout, a new reconnect run starts.
  #[test]
  fn a_resume_shows_connected_before_the_gateway_answers() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.resumer.resume().await;
      rig.reaches("reconnecting").await;
      link.act(Act::Reconnected);
      rig.reaches("connected").await;
      assert_eq!(rig.reconnects(), [(1, START + 600)]);

      rig.host.now.fetch_add(300, Ordering::SeqCst);
      link.act(Act::End(ConnectEnd::Exited(-libc::ETIMEDOUT)));
      rig.openconnect.link(1).await;
      fake::settle().await;
      assert_eq!(
        rig.reconnects(),
        [(1, START + 600), (1, START + 300 + 600)],
        "a new run, with its own budget"
      );
      rig.end().await;
    });
  }

  #[test]
  fn a_resume_whose_reconnect_fails_goes_on_with_the_backoff() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.resumer.resume().await;
      link.act(Act::End(ConnectEnd::Exited(-libc::EINTR)));
      rig.openconnect.link(1).await;
      fake::settle().await;
      assert_eq!(rig.reconnects(), [(1, START + 600), (2, START + 600)]);
      rig.end().await;
    });
  }

  #[test]
  fn a_tunnel_that_openconnect_refuses_fails_the_attempt() {
    runtime().block_on(async {
      let rig = rig();
      rig.openconnect.refuse.store(true, Ordering::SeqCst);
      rig.machine.begin(fake::input(false)).unwrap();
      rig.steps.send(Step::Succeed).unwrap();
      let reason = rig.disconnected().await;
      let DisconnectReason::Failed { failure } = reason else {
        panic!("{reason:?}");
      };
      assert_eq!(failure.kind, FailureKind::TunnelFailed);
      assert!(failure.detail.contains("NUL"), "{}", failure.detail);
      assert!(!rig.machine.busy());
    });
  }

  fn spec() -> TunnelSpec {
    let vetted = Vetted {
      certificate: None,
      sslkey: None,
      vpnc_script: Some("/bin/sh".to_string()),
      csd_wrapper: None,
      uid: 4242,
      ignore_tls_errors: false,
    };
    TunnelSpec::new("gw.example.com", Secret::new("authcookie=x&user=alice"), vetted)
  }

  fn events() -> (mpsc::UnboundedSender<TunnelEvent>, mpsc::UnboundedReceiver<TunnelEvent>) {
    mpsc::unbounded_channel()
  }

  fn busy(tunnel: &VpnTunnel) -> bool {
    Tunnel::<FakeSession>::busy(tunnel)
  }

  #[test]
  fn a_teardown_that_outlasts_the_stop_keeps_the_tunnel_busy_and_the_next_one_waiting() {
    runtime().block_on(async {
      let openconnect = Arc::new(FakeOpenconnect::default());
      let host = Arc::new(FakeHost::new());
      let tunnel = VpnTunnel::with(Arc::clone(&openconnect) as _, Arc::clone(&host) as _);
      openconnect.hang.store(true, Ordering::SeqCst);
      let (first_events, mut first_rx) = events();
      let first = tunnel.launch(1, spec(), first_events).unwrap();
      let hanging = openconnect.link(0).await;
      hanging.act(Act::Up(session_from_openconnect("tun0")));
      assert!(matches!(first_rx.recv().await, Some(TunnelEvent::Up(_))));
      assert!(busy(&tunnel));

      let stopped = tokio::time::timeout(Duration::from_millis(100), first.stop()).await;
      assert!(stopped.is_err(), "the teardown ended");
      assert!(hanging.cancelled());
      assert!(busy(&tunnel), "a teardown that outlasted the stop is not counted");

      openconnect.hang.store(false, Ordering::SeqCst);
      let (next_events, _next_rx) = events();
      let next = tunnel.launch(2, spec(), next_events).unwrap();
      let waiting = openconnect.link(1).await;
      tokio::time::sleep(Duration::from_millis(200)).await;
      assert_eq!(waiting.connects.load(Ordering::SeqCst), 0, "two tunnels ran at once");

      hanging.release();
      until("the next tunnel did not start", || {
        waiting.connects.load(Ordering::SeqCst) == 1
      })
      .await;
      assert_eq!(host.noted("revert tun0"), 2, "{:?}", host.log());
      next.stop().await;
      assert!(!busy(&tunnel));
    });
  }

  #[test]
  fn a_tunnel_nobody_follows_any_more_stops_itself() {
    runtime().block_on(async {
      let openconnect = Arc::new(FakeOpenconnect::default());
      let tunnel = VpnTunnel::with(Arc::clone(&openconnect) as _, Arc::new(FakeHost::new()) as _);
      let (sender, receiver) = events();
      let _run = tunnel.launch(1, spec(), sender).unwrap();
      let link = openconnect.link(0).await;
      drop(receiver);
      link.act(Act::Up(session_from_openconnect("tun0")));
      until("the tunnel still runs", || !busy(&tunnel)).await;
      assert!(link.cancelled());
    });
  }

  #[test]
  fn a_stop_before_the_tunnel_starts_starts_nothing() {
    runtime().block_on(async {
      let openconnect = Arc::new(FakeOpenconnect::default());
      let tunnel = VpnTunnel::with(Arc::clone(&openconnect) as _, Arc::new(FakeHost::new()) as _);
      openconnect.hang.store(true, Ordering::SeqCst);
      let (first_events, _first_rx) = events();
      let first = tunnel.launch(1, spec(), first_events).unwrap();
      let hanging = openconnect.link(0).await;
      let _ = tokio::time::timeout(Duration::from_millis(50), first.stop()).await;

      let (next_events, mut next_rx) = events();
      let next = tunnel.launch(2, spec(), next_events).unwrap();
      let waiting = openconnect.link(1).await;
      next.stop().await;
      hanging.release();
      until("the first tunnel still runs", || !busy(&tunnel)).await;
      assert_eq!(waiting.connects.load(Ordering::SeqCst), 0);
      assert!(next_rx.try_recv().is_err(), "a stopped tunnel reported");
    });
  }

  #[test]
  fn the_spec_reaches_openconnect_with_its_pin_host_id_and_ip_family() {
    let mut spec = spec();
    spec.user_agent = Some("PAN GlobalProtect".into());
    spec.os = Some("win".into());
    spec.os_version = Some("Microsoft Windows 10 Pro, 64-bit".into());
    spec.client_version = Some("6.3.3-650".into());
    spec.key_password = Some(Secret::new("hunter2"));
    spec.hip = false;
    spec.reconnect_timeout = 120;
    spec.mtu = 1300;
    spec.disable_ipv6 = true;
    spec.no_dtls = true;
    spec.local_hostname = Some("laptop".into());
    spec.dpd_interval = 30;
    spec.no_xmlpost = true;
    spec.dns_domains = vec!["corp.example.com".into(), "-bad".into(), "lab.example.com".into()];
    spec.gateway_ip_family = 6;
    spec.peer_cert_pin = Some(PIN.into());
    spec.host_id = Some("host-1".into());
    let expected = Vpn::builder("gw.example.com", "authcookie=x&user=alice")
      .script("/bin/sh".to_string())
      .user_agent("PAN GlobalProtect".to_string())
      .os("win".to_string())
      .os_version("Microsoft Windows 10 Pro, 64-bit".to_string())
      .client_version("6.3.3-650".to_string())
      .key_password("hunter2".to_string())
      .csd_uid(4242)
      .reconnect_timeout(120)
      .mtu(1300)
      .disable_ipv6(true)
      .no_dtls(true)
      .local_hostname("laptop".to_string())
      .dpd_interval(30)
      .no_xmlpost(true)
      .dns_domains("corp.example.com,lab.example.com".to_string())
      .gateway_ip_family(6)
      .peer_cert_pin(Some(PIN.to_string()))
      .host_id("host-1".to_string());
    assert!(vpn_builder(&spec) == expected);
    assert!(vpn_builder(&spec) != expected.ignore_tls_errors(true));
    assert!(Library.build(&spec).is_ok());

    spec.vetted.ignore_tls_errors = true;
    let ignoring = vpn_builder(&spec);
    spec.vetted.ignore_tls_errors = false;
    assert!(ignoring == vpn_builder(&spec).ignore_tls_errors(true));

    spec.user_agent = Some("agent\0".into());
    let refused = Library.build(&spec).err().unwrap();
    assert!(refused.contains("user agent"), "{refused}");
  }

  #[test]
  fn an_issued_session_brings_its_cookie_and_the_pin_of_the_logins_certificate() {
    let pem = include_str!("../../../crates/gpapi/tests/files/badssl.com-client-unencrypted.pem");
    let body: String = pem
      .split("-----BEGIN CERTIFICATE-----")
      .nth(1)
      .and_then(|rest| rest.split("-----END CERTIFICATE-----").next())
      .unwrap()
      .split_whitespace()
      .collect();
    let der = gpapi::utils::base64::decode_to_vec(&body).unwrap();
    let cookie = "authcookie=x&user=alice";

    let issued = GatewayAuthentication::tunnel_for_test(cookie, Some(der)).unwrap();
    let spec = TunnelSpec::issued("gw.example.com", &issued, self::spec().vetted);
    assert_eq!(spec.gateway, "gw.example.com");
    assert_eq!(spec.cookie.expose(), cookie);
    let pin = "pin-sha256:xeS+GfyBMEE1aYu1+ap6mDdfmOfonB1OVUvHYJCHqXY=";
    assert_eq!(spec.peer_cert_pin.as_deref(), Some(pin));
    let mut expected = self::spec();
    expected.peer_cert_pin = Some(pin.to_string());
    assert!(
      vpn_builder(&spec) == vpn_builder(&expected),
      "the rest are the defaults"
    );

    let without = GatewayAuthentication::tunnel_for_test(cookie, None).unwrap();
    let spec = TunnelSpec::issued("gw.example.com", &without, self::spec().vetted);
    assert_eq!(spec.peer_cert_pin, None);
    assert!(vpn_builder(&spec) == vpn_builder(&self::spec()));
  }

  #[test]
  fn protocol_6_options_and_profile_become_openconnect_settings() {
    let mut request = fake::request();
    request.tunnel.mtu = 1300;
    request.tunnel.reconnect_timeout_secs = 0;
    request.tunnel.force_dpd_secs = 30;
    request.tunnel.disable_ipv6 = true;
    request.tunnel.no_dtls = true;
    request.tunnel.no_xmlpost = true;
    request.tunnel.local_hostname = Some("laptop".into());
    request.tunnel.dns_domains = vec!["corp.example.com".into()];
    request.tunnel.hip = true;
    request.tunnel.gateway_ip = IpPreference::Ipv4;
    request.target.profile.os = ClientOs::Mac;
    request.target.profile.os_version = Some("macOS 15".into());
    request.target.profile.client_version = Some("6.3.3-915".into());
    let spec = self::spec().with_request(&request.tunnel, &request.target.profile);
    assert_eq!(spec.mtu, 1300);
    assert_eq!(
      spec.reconnect_timeout, DEFAULT_RECONNECT_TIMEOUT,
      "0 keeps openconnect's"
    );
    assert_eq!(spec.dpd_interval, 30);
    assert!(spec.disable_ipv6 && spec.no_dtls && spec.no_xmlpost && spec.hip);
    assert_eq!(spec.local_hostname.as_deref(), Some("laptop"));
    assert_eq!(spec.dns_domains, ["corp.example.com"]);
    assert_eq!(spec.gateway_ip_family, 4);
    assert_eq!(spec.os.as_deref(), Some("mac-intel"));
    assert_eq!(spec.os_version.as_deref(), Some("macOS 15"));
    assert_eq!(spec.client_version.as_deref(), Some("6.3.3-915"));
    assert_eq!(spec.user_agent.as_deref(), Some("PAN GlobalProtect"));
    assert_eq!(
      spec.vetted.vpnc_script.as_deref(),
      Some("/bin/sh"),
      "programs stay the vetted ones"
    );

    request.tunnel.reconnect_timeout_secs = 90;
    request.target.profile.os = ClientOs::Linux;
    request.target.profile.client_version = None;
    request.target.profile.user_agent = Some("Custom".into());
    let spec = self::spec().with_request(&request.tunnel, &request.target.profile);
    assert_eq!(spec.reconnect_timeout, 90);
    assert_eq!(spec.os.as_deref(), Some("linux"));
    assert_eq!(
      spec.client_version.as_deref(),
      Some("6.3.3-619"),
      "the official client's"
    );
    assert_eq!(spec.user_agent.as_deref(), Some("Custom"));
    assert_eq!(
      [IpPreference::Auto, IpPreference::Ipv4, IpPreference::Ipv6].map(ip_family),
      [0, 4, 6]
    );
  }

  #[test]
  fn the_tunnel_keeps_the_checked_files_open_after_the_caller_file_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cert.pem");
    fs::write(&path, "cert").unwrap();
    let mut spec = spec();
    spec.vetted.certificate = Some(Credential::File(Arc::new(OwnedFd::from(File::open(&path).unwrap()))));
    let pinned = spec.vetted.certificate_arg().unwrap();
    let link = Library.build(&spec).unwrap();
    fs::remove_file(&path).unwrap();
    assert_eq!(fs::read_to_string(&pinned).unwrap(), "cert");
    drop((link, spec));
  }

  #[test]
  fn a_configuration_over_16_kib_is_cut_routes_first() {
    let mut big = configuration("tun0");
    big.included_routes = (0..2_000).map(|n| format!("10.{}.{}.0/24", n / 256, n % 256)).collect();
    big.excluded_routes = (0..1_000)
      .map(|n| format!("172.16.{}.{}/32", n / 256, n % 256))
      .collect();
    let tunnel = tunnel_configuration(Some(big), None);
    let size = serde_json::to_string(&tunnel).unwrap().len();
    assert!(size <= TunnelConfiguration::MAX_JSON_LEN, "{size}");
    assert!(
      size > TunnelConfiguration::MAX_JSON_LEN - 64,
      "cut more than needed: {size}"
    );
    assert!(tunnel.truncated);
    assert!(tunnel.excluded_routes.is_empty(), "excluded routes go first");
    assert!(!tunnel.included_routes.is_empty());
    assert_eq!(tunnel.included_routes[0], "10.0.0.0/24");
    assert_eq!(tunnel.dns, ["10.0.0.53"]);

    let small = tunnel_configuration(Some(configuration("tun0")), None);
    assert!(!small.truncated);
    assert_eq!(small.excluded_routes, ["10.20.5.0/24"]);
  }

  #[test]
  fn without_openconnects_configuration_the_callbacks_facts_are_shown() {
    let tunnel = tunnel_configuration(
      None,
      Some(&VpnSessionInfo {
        ipv6: Some("fd00::2/64".into()),
        ..session_from_openconnect("tun3")
      }),
    );
    assert_eq!(tunnel.interface, "tun3");
    assert_eq!(tunnel.ipv4.unwrap().prefix_length, 32);
    let ipv6 = tunnel.ipv6.unwrap();
    assert_eq!((ipv6.address.as_str(), ipv6.prefix_length), ("fd00::2", 64));
  }

  #[test]
  fn the_session_has_openconnects_expiry_and_what_the_portal_said() {
    let portal = PortalSession {
      can_extend: true,
      inactivity_warning: Some(SessionWarning {
        prior_secs: 60,
        message: "Idle".into(),
      }),
      admin_logout_message: Some("Logged out by the administrator".into()),
    };
    let lifetime = session_info(&session_from_openconnect("tun0"), &portal, START);
    assert_eq!(lifetime.expires_at, Some(START + 3_600));
    assert!(lifetime.can_extend);
    assert_eq!(lifetime.inactivity_warning, portal.inactivity_warning);
    assert_eq!(lifetime.admin_logout_message, portal.admin_logout_message);
    assert_eq!(lifetime.extension, Extension::None);
    let absolute = VpnSessionInfo {
      user_expires: Some(1_800_000_000),
      lifetime_warning: None,
      ..session_from_openconnect("tun0")
    };
    let absolute = session_info(&absolute, &PortalSession::default(), START);
    assert_eq!(absolute.expires_at, Some(1_800_000_000));
    assert_eq!(absolute.lifetime_warning, None);
  }

  #[test]
  fn the_gateways_port_comes_from_its_address() {
    for (server, host, port) in [
      ("gw.example.com", "gw.example.com", 443),
      ("gw.example.com:4443", "gw.example.com", 4443),
      ("https://gw.example.com:8443/ssl-vpn/", "gw.example.com", 8443),
      ("https://gw.example.com", "gw.example.com", 443),
      ("[2001:db8::1]:10443", "2001:db8::1", 10443),
      ("https://[2001:db8::1]/", "2001:db8::1", 443),
      ("2001:db8::1", "2001:db8::1", 443),
      ("192.0.2.1:not-a-port", "192.0.2.1", 443),
    ] {
      assert_eq!(host_port(server), (host.to_string(), port), "{server}");
    }
  }

  #[test]
  fn scoped_dns_domains_keep_only_plain_names() {
    let domains = |list: &[&str]| scoped_dns_domains(&list.iter().map(|d| d.to_string()).collect::<Vec<_>>());
    assert_eq!(
      domains(&["corp.example.com", "lab_1.example.com"]).as_deref(),
      Some("corp.example.com,lab_1.example.com")
    );
    for bad in [
      "-x.example.com",
      "~.",
      "a..b",
      ".example.com",
      "x-.example.com",
      "a b",
      "",
    ] {
      assert_eq!(domains(&[bad]), None, "{bad:?}");
    }
  }

  #[test]
  fn a_stop_wakes_a_wait_at_once() {
    let stop = Arc::new(Stop::default());
    let waiter = {
      let stop = Arc::clone(&stop);
      thread::spawn(move || stop.wait(Duration::from_secs(30)))
    };
    thread::sleep(Duration::from_millis(20));
    let asked = Instant::now();
    stop.set();
    assert!(waiter.join().unwrap());
    assert!(asked.elapsed() < Duration::from_secs(1));
    assert!(!Stop::default().wait(Duration::from_millis(1)));
  }
}
