//! The tunnel (design 3.7, 4.1): the engine on an issued gateway session, its
//! reconnects with backoff inside a 600 s budget, why it ended, its
//! configuration and counters, and the reconnect after a resume.
//!
//! Each tunnel runs on a thread of its own, since the engine blocks. Only one
//! has an engine running at a time: a new tunnel waits for the previous one to
//! end its teardown, so the two never share the tun device, routes or DNS.

#[cfg(unix)]
use std::net::IpAddr;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::future::BoxFuture;
use gp_protocol::{
  CertificateReason, Extension, Failure, FailureKind, IpPreference, Secret, SessionInfo, SessionWarning, TunnelAddress,
  TunnelConfiguration, TunnelEngine, TunnelOptions, TunnelRekey, TunnelStatistics, TunnelTransport,
};
use gpapi::gp_params::ClientOs;
#[cfg(windows)]
use gpapi::utils::cng::CardIdentity;
use gpapi::utils::pkcs11::{TokenError, TokenErrorKind};
use log::{info, warn};
use tokio::sync::{mpsc, watch};
use tunnel_types::settings_file::{self, Anchor, ChosenProxy, EngineSettings};
use tunnel_types::{
  CertificateProblem, Configuration, ConnectEnd, ISSUES, InterfaceAddress, PeerCertRejection, RekeyPolicy, Statistics,
  Transport, VpnSessionInfo, WITHOUT_A_PIN, host_port,
};

use crate::attempt::{Attempt, AttemptInput, Signed, Tunnel, TunnelEnd, TunnelEvent, TunnelRun, TunnelUp};
use crate::backoff::{self, Budget};
use crate::client_identity::RefusedPin;
use crate::failure;
#[cfg(unix)]
use crate::gateway_pin::GatewayRoute;
use crate::guard::{Credential, Vetted};
use crate::native;
#[cfg(windows)]
use crate::network::TunnelNetwork;

/// The engine's own reconnect timeout when the request names none. For this
/// long the engine reconnects in place while the state stays `Connected`
/// (design 3.7); only then does the tunnel end and the 600 s budget start.
const DEFAULT_RECONNECT_TIMEOUT: u32 = 300;
/// How long a new tunnel waits for the previous one to end its teardown.
const PREVIOUS_LIMIT: Duration = Duration::from_secs(10);
/// How often a new tunnel looks whether the previous one has ended.
const PREVIOUS_POLL: Duration = Duration::from_millis(50);
/// How long the reachability probe waits for the gateway, whose answer can take
/// 2 s, also when the first packet gets lost. A stop during a probe still ends
/// within the stop limit.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
/// The addresses of the gateway the reachability probe tries at once.
const PROBE_ADDRESSES: usize = 2;
/// On a resume, how often the gateway route is pinned again, a second apart,
/// while the network comes back.
const RESUME_PIN_TRIES: u32 = 10;
/// What the tunnel trusts, for the log line about a certificate it refused.
#[cfg(unix)]
const TRUSTED: &str = "the certificate authorities in the system's CA bundle and in its certificate directories, such as \
                       /etc/ssl/certs";
#[cfg(windows)]
const TRUSTED: &str = "the root certificates in the store of this computer, as the sign-in does, not one that only a \
                       user has added";

/// What the engine starts from: the gateway session a sign-in issued and the
/// checked request. Programs, credentials, the CSD uid and the TLS policy come
/// from `vetted` only.
#[derive(Debug, Clone)]
pub(crate) struct TunnelSpec {
  /// What the sign-in request names, for the notices that openconnect is gone.
  pub requested_engine: Option<TunnelEngine>,
  /// None leaves it to `tunnel.conf`.
  pub requested_rekey: Option<RekeyPolicy>,
  /// Chosen once per attempt, as it starts.
  pub rekey: RekeyPolicy,
  /// The gateway address the engine connects to.
  pub gateway: String,
  pub cookie: Secret,
  pub vetted: Vetted,
  /// Shared with the client of the sign-in.
  pub refused_pin: RefusedPin,
  pub user_agent: Option<String>,
  pub os: ClientOs,
  pub os_version: Option<String>,
  pub client_version: Option<String>,
  pub key_password: Option<Secret>,
  pub hip: bool,
  pub reconnect_timeout: u32,
  pub mtu: u32,
  pub disable_ipv6: bool,
  pub no_dtls: bool,
  pub dpd_interval: u32,
  pub dns_domains: Vec<String>,
  /// The address family tried first for the gateway: 4, 6, or 0 for the
  /// system's order.
  pub gateway_ip_family: u8,
  /// `pin-sha256:` of the certificate the gateway login verified.
  pub peer_cert_pin: Option<String>,
  /// The host ID the sign-in sent.
  pub host_id: Option<String>,
  /// The proxy of the sign-in.
  pub proxy: Option<ChosenProxy>,
  pub portal: PortalSession,
}

/// What the portal said about the session, which the engine does not know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PortalSession {
  pub can_extend: bool,
  pub inactivity_warning: Option<SessionWarning>,
  pub admin_logout_message: Option<String>,
}

impl TunnelSpec {
  pub(crate) fn new(gateway: impl Into<String>, cookie: Secret, vetted: Vetted) -> Self {
    Self {
      requested_engine: None,
      requested_rekey: None,
      rekey: RekeyPolicy::default(),
      gateway: gateway.into(),
      cookie,
      vetted,
      refused_pin: RefusedPin::default(),
      user_agent: None,
      os: ClientOs::Linux,
      os_version: None,
      client_version: None,
      key_password: None,
      hip: false,
      reconnect_timeout: DEFAULT_RECONNECT_TIMEOUT,
      mtu: 0,
      disable_ipv6: false,
      no_dtls: false,
      dpd_interval: 0,
      dns_domains: Vec::new(),
      gateway_ip_family: 0,
      peer_cert_pin: None,
      host_id: None,
      proxy: None,
      portal: PortalSession::default(),
    }
  }

  /// The tunnel options of a sign-in request, but for `local_hostname` and
  /// `no_xmlpost`, which the engine has no use for.
  pub(crate) fn with_options(mut self, options: &TunnelOptions) -> Self {
    self.requested_engine = options.engine;
    self.requested_rekey = options.rekey.map(rekey_policy);
    self.hip = options.hip;
    if options.reconnect_timeout_secs > 0 {
      self.reconnect_timeout = options.reconnect_timeout_secs;
    }
    self.mtu = options.mtu;
    self.disable_ipv6 = options.disable_ipv6;
    self.no_dtls = options.no_dtls;
    self.dpd_interval = options.force_dpd_secs;
    self.dns_domains = options.dns_domains.clone();
    self.gateway_ip_family = ip_family(options.gateway_ip);
    self
  }
}

/// Whether an attempt asks for openconnect, which none gets any more. The
/// request went before `engine` in the file, and `native = off` before both.
fn asks_for_openconnect(requested: Option<TunnelEngine>, settings: &EngineSettings) -> bool {
  let asked = match requested {
    Some(engine) => engine == TunnelEngine::Openconnect,
    None => settings.openconnect,
  };
  asked || settings.native_off
}

fn rekey_policy(rekey: TunnelRekey) -> RekeyPolicy {
  match rekey {
    TunnelRekey::Gateway => RekeyPolicy::Gateway,
    TunnelRekey::Lifetime => RekeyPolicy::Lifetime,
    TunnelRekey::Off => RekeyPolicy::Off,
    TunnelRekey::Seconds(seconds) => RekeyPolicy::every(seconds.into()).unwrap_or_else(|| {
      warn!(
        "The request asks for new tunnel keys every {seconds} seconds, which is not from {} to {}; using the \
         gateway policy",
        RekeyPolicy::SECONDS.start(),
        RekeyPolicy::SECONDS.end()
      );
      RekeyPolicy::Gateway
    }),
  }
}

/// The address family the engine tries first for `preference`.
fn ip_family(preference: IpPreference) -> u8 {
  match preference {
    IpPreference::Auto => 0,
    IpPreference::Ipv4 => 4,
    IpPreference::Ipv6 => 6,
  }
}

/// A gateway session the tunnel can run on.
pub(crate) trait TunnelSession: Send + Sync + 'static {
  /// What the engine starts from for the attempt of `input`.
  fn tunnel_spec(&self, input: &AttemptInput) -> Result<TunnelSpec, Failure>;
}

/// Scoped DNS: the domains to scope the tunnel's DNS to, comma-joined for the
/// vpnc-script, which word-splits the value unquoted and hands it to a
/// root-run `resolvectl`. Only dot-separated labels of `[A-Za-z0-9_-]` that do
/// not start or end with `-` pass: no option, no empty label and no `~`
/// routing syntax. `None` when nothing passes, the default behaviour.
pub(crate) fn scoped_dns_domains(domains: &[String]) -> Option<String> {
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

/// One connection of the engine: a `gpst::Tunnel` in the service, a fake in
/// tests.
pub(crate) trait Link: Send + Sync {
  /// Runs until the connection ends; `on_connected` fires once the tunnel is
  /// up. The callbacks run on this thread.
  fn connect(&self, on_connected: OnConnected) -> ConnectEnd;
  fn set_on_reconnected(&self, callback: Box<dyn Fn() + Send + Sync>);
  fn set_on_transport_changed(&self, callback: Box<dyn Fn(Transport) + Send + Sync>);
  /// `callback` gets the end that `connect` will give. The logout can take
  /// longer than the device.
  fn set_on_device_gone(&self, callback: Box<dyn Fn(ConnectEnd) + Send + Sync>);
  /// Ends the connection with a logout, also one that has not started yet.
  fn disconnect(&self);
  fn pause(&self);
  fn configuration(&self) -> Option<Configuration>;
  /// The addresses that its interface has, or had when it has ended.
  #[cfg(unix)]
  fn addresses(&self) -> Vec<IpAddr>;
  fn transport(&self) -> Option<Transport>;
  fn statistics(&self) -> Option<Statistics>;
  fn last_error_line(&self) -> Option<String>;
  fn peer_cert_rejection(&self) -> Option<PeerCertRejection>;
  /// What the engine cannot serve, when the connection ended for it.
  fn unsupported(&self) -> Option<String>;
  /// How the smart card refused the PIN, once it has.
  fn refused_pin(&self) -> Option<TokenErrorKind>;
  /// Says that the card refused the PIN beside the connection, which must not
  /// give it again.
  fn refuse_pin(&self, error: &TokenError);
}

/// Builds the connections of a tunnel.
pub(crate) trait LinkBuilder: Send + Sync {
  fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String>;
}

/// What the tunnel does to the machine besides its engine: a fake in tests,
/// which must never change the host's routes or DNS.
pub(crate) trait Host: Send + Sync {
  /// Unix seconds.
  fn now(&self) -> u64;
  /// A number from `[0, 1)` for the backoff.
  fn jitter(&self) -> f64;
  /// Waits `duration` unless `stop` comes first; true when stopped.
  fn wait(&self, stop: &Stop, duration: Duration) -> bool;
  /// Whether `host` answers a TCP connection on `port`. The addresses of
  /// `family` (4, 6 or 0 for any) come first.
  fn reachable(&self, host: &str, port: u16, family: u8) -> bool;
  #[cfg(unix)]
  fn capture_route(&self, gateway_ip: &str) -> Option<GatewayRoute>;
  #[cfg(unix)]
  fn reassert_route(&self, route: &GatewayRoute) -> bool;
  /// Gives the gateway the way outside the tunnel that the network has for it
  /// now. False when there is none. Without a tunnel it takes back what an
  /// earlier one left.
  #[cfg(windows)]
  fn repair_routes(&self) -> bool;
  /// Why no tunnel can start on this computer now.
  #[cfg(windows)]
  fn refusal(&self) -> Option<String>;
  /// Drops the DNS settings that `interface` got for the tunnel.
  fn revert_dns(&self, interface: &str);
  /// Closes what programs still have from `addresses` of a tunnel, which are
  /// gone. Windows does that itself.
  #[cfg(unix)]
  fn close_connections(&self, addresses: &[IpAddr]);
  fn token_present(&self, uri: &str) -> bool;
  #[cfg(windows)]
  fn card_present(&self, card: &CardIdentity) -> bool {
    card.present()
  }
  /// What `tunnel.conf` says now.
  fn engine_settings(&self) -> EngineSettings;
}

pub(crate) struct System {
  #[cfg(windows)]
  pub(crate) network: TunnelNetwork,
}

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
    let (tell, told) = std::sync::mpsc::channel();
    for address in addresses.into_iter().take(PROBE_ADDRESSES) {
      let tell = tell.clone();
      let _ = thread::Builder::new().spawn(move || {
        if TcpStream::connect_timeout(&address, PROBE_TIMEOUT).is_ok() {
          let _ = tell.send(());
        }
      });
    }
    drop(tell);
    told.recv().is_ok()
  }

  #[cfg(unix)]
  fn capture_route(&self, gateway_ip: &str) -> Option<GatewayRoute> {
    GatewayRoute::capture(gateway_ip)
  }

  #[cfg(unix)]
  fn reassert_route(&self, route: &GatewayRoute) -> bool {
    route.reassert()
  }

  #[cfg(windows)]
  fn repair_routes(&self) -> bool {
    self.network.repair()
  }

  #[cfg(windows)]
  fn refusal(&self) -> Option<String> {
    self.network.refusal()
  }

  #[cfg(unix)]
  fn revert_dns(&self, interface: &str) {
    revert_tun_dns(interface);
  }

  /// The network knows its tunnel.
  #[cfg(windows)]
  fn revert_dns(&self, _interface: &str) {
    self.network.revert_dns();
  }

  #[cfg(unix)]
  fn close_connections(&self, addresses: &[IpAddr]) {
    gpst::close_connections(addresses);
  }

  fn token_present(&self, uri: &str) -> bool {
    gpapi::utils::pkcs11::token_present(uri)
  }

  fn engine_settings(&self) -> EngineSettings {
    read_engine_settings(&Anchor::system())
  }
}

fn read_engine_settings(anchor: &Anchor) -> EngineSettings {
  let (settings, warnings) = settings_file::read(anchor);
  for warning in warnings {
    warn!("{warning}");
  }
  settings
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
#[cfg(unix)]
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
  /// The tunnel whose thread runs the engine, by id.
  line: Mutex<Option<u64>>,
  /// The latest tunnel, which a resume reconnects.
  current: Mutex<Option<Arc<Run>>>,
  ids: AtomicU64,
  /// The latest attempt whose log says that openconnect is gone. Automatic mode
  /// starts a tunnel for each gateway it tries.
  warned: AtomicU64,
}

impl Hub {
  fn line(&self) -> MutexGuard<'_, Option<u64>> {
    self.line.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  fn current(&self) -> MutexGuard<'_, Option<Arc<Run>>> {
    self.current.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }
}

/// The engine for the attempt traits.
pub(crate) struct VpnTunnel {
  links: Arc<dyn LinkBuilder>,
  host: Arc<dyn Host>,
  hub: Arc<Hub>,
}

impl VpnTunnel {
  #[cfg(unix)]
  pub(crate) fn new() -> Self {
    Self::with(Arc::new(native::Builder::default()), Arc::new(System {}))
  }

  /// Each tunnel gets `network`.
  #[cfg(windows)]
  pub(crate) fn new(network: TunnelNetwork) -> Self {
    let links = Arc::new(native::Builder::new(network.clone()));
    Self::with(links, Arc::new(System { network }))
  }

  pub(crate) fn with(links: Arc<dyn LinkBuilder>, host: Arc<dyn Host>) -> Self {
    Self {
      links,
      host,
      hub: Arc::default(),
    }
  }

  /// What the sleep monitor reconnects the tunnel through.
  pub(crate) fn resumer(&self) -> Resumer {
    Resumer {
      hub: Arc::clone(&self.hub),
      #[cfg(windows)]
      host: Arc::clone(&self.host),
    }
  }

  /// Chooses the rekey policy for attempt `attempt`, which every reconnect
  /// keeps, and starts the engine on a thread of its own.
  fn launch(
    &self,
    attempt: u64,
    mut spec: TunnelSpec,
    events: mpsc::UnboundedSender<TunnelEvent>,
  ) -> Result<Arc<Run>, Failure> {
    let settings = self.host.engine_settings();
    let rekey = settings.choose_rekey(spec.requested_rekey);
    info!("Attempt {attempt}: tunnel engine native, {rekey}");
    // About the file its reader has warned.
    if spec.requested_engine == Some(TunnelEngine::Openconnect)
      && self.hub.warned.swap(attempt, Ordering::SeqCst) != attempt
    {
      warn!(
        "Attempt {attempt}: the request asks for openconnect, which is no longer a tunnel engine; using the native \
         engine. If that does not work, report it at {ISSUES}"
      );
    }
    spec.rekey = rekey.policy;
    let link = self.links.build(&spec).map_err(|err| {
      warn!("Attempt {attempt}: the native tunnel cannot take the request: {err}");
      tunnel_failed(&format!("The tunnel cannot start: {err}"), &spec.gateway)
    })?;
    let run = Arc::new(Run {
      id: self.hub.ids.fetch_add(1, Ordering::SeqCst) + 1,
      attempt,
      advised_engine: asks_for_openconnect(spec.requested_engine, &settings).then_some(TunnelEngine::Native),
      server: spec.gateway.clone(),
      #[cfg(unix)]
      proxied: spec.proxy.is_some(),
      portal: spec.portal.clone(),
      host: Arc::clone(&self.host),
      events: Mutex::new(Some(events)),
      slot: Mutex::new(Slot {
        link: Some(Arc::clone(&link)),
        stopping: false,
        interface: None,
        #[cfg(windows)]
        card: match &spec.vetted.certificate {
          Some(Credential::Card(card)) => Some(card.clone()),
          _ => None,
        },
      }),
      stop: Stop::default(),
      retrying: Mutex::new(None),
      up: AtomicBool::new(false),
      up_once: AtomicBool::new(false),
      tunnel: Mutex::new(None),
      #[cfg(unix)]
      route: Mutex::new(None),
      #[cfg(unix)]
      addresses: Mutex::default(),
      ended: watch::channel(false).0,
    });
    self.hub.running.fetch_add(1, Ordering::SeqCst);
    *self.hub.current() = Some(Arc::clone(&run));
    let worker = Worker {
      run: Arc::clone(&run),
      hub: Arc::clone(&self.hub),
      links: Arc::clone(&self.links),
      spec,
    };
    thread::Builder::new()
      .name(format!("tunnel-{attempt}"))
      .spawn(move || worker.work(link))
      .map_err(|err| tunnel_failed(&format!("cannot start the tunnel thread: {err}"), &run.server))?;
    info!("Attempt {attempt}: the native tunnel started for {}", run.server);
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

  #[cfg(windows)]
  fn refusal(&self) -> Option<String> {
    self.host.refusal()
  }
}

/// Reconnects the tunnel after a resume from sleep.
#[derive(Clone)]
pub(crate) struct Resumer {
  hub: Arc<Hub>,
  #[cfg(windows)]
  host: Arc<dyn Host>,
}

impl Resumer {
  /// The tunnel can notice the end of the sleep before `resume` comes.
  #[cfg(windows)]
  pub(crate) fn sleeps(&self) {
    if let Some(run) = &*self.hub.current()
      && let Some(card) = &run.slot().card
    {
      card.sleeps();
    }
  }

  /// An in-place reconnect of the tunnel that is up, with the same cookie:
  /// after a resume the gateway is gone, and dead peer detection would take
  /// long to notice.
  pub(crate) async fn resume(&self) {
    let run = self.hub.current().clone();
    let Some(run) = run else {
      info!("No tunnel runs; nothing to reconnect after the resume");
      #[cfg(windows)]
      {
        let host = Arc::clone(&self.host);
        if !matches!(
          tokio::task::spawn_blocking(move || host.repair_routes()).await,
          Ok(true)
        ) {
          warn!("Not all that an earlier tunnel left could be taken back");
        }
      }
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
  /// The tunnel's interface once it was up. On Linux until its device is gone:
  /// another program can have the name after that.
  interface: Option<String>,
  /// Gone with the tunnel: the last copy ends the process that has its PIN.
  #[cfg(windows)]
  card: Option<CardIdentity>,
}

/// One started tunnel, as its thread, its callbacks and the attempt share it.
struct Run {
  id: u64,
  attempt: u64,
  /// The native one when the attempt asked for openconnect, though it has got
  /// it already: GP Client 2.1.0 shows its notice about openconnect for this.
  advised_engine: Option<TunnelEngine>,
  server: String,
  /// The engine connects to a proxy, and the gateway address it reports is
  /// that one's.
  #[cfg(unix)]
  proxied: bool,
  portal: PortalSession,
  host: Arc<dyn Host>,
  /// None once the attempt has heard of the end.
  events: Mutex<Option<mpsc::UnboundedSender<TunnelEvent>>>,
  slot: Mutex<Slot>,
  stop: Stop,
  retrying: Mutex<Option<Retrying>>,
  /// The current connection is up.
  up: AtomicBool,
  /// A connection of this tunnel was up.
  up_once: AtomicBool,
  /// The configuration last reported.
  tunnel: Mutex<Option<TunnelConfiguration>>,
  #[cfg(unix)]
  route: Mutex<Option<GatewayRoute>>,
  /// Those that programs can have connections from: of the connection that is
  /// up, or of the one before it while a reconnect builds the next, which can
  /// have the same.
  #[cfg(unix)]
  addresses: Mutex<Vec<IpAddr>>,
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

  /// After an end nothing is sent.
  fn emit(&self, event: TunnelEvent) {
    let events = match event {
      TunnelEvent::Ended(_) => locked(&self.events).take(),
      _ => locked(&self.events).clone(),
    };
    if events.is_some_and(|events| events.send(event).is_err()) {
      warn!(
        "Attempt {}: nothing follows its tunnel any more; stopping it",
        self.attempt
      );
      self.request_stop();
    }
  }

  /// Notes the addresses of `link`, which is up, and closes the connections
  /// from those that the tunnel had before and has no more. A `link` that
  /// tells no address changes nothing.
  #[cfg(unix)]
  fn has_addresses(&self, link: &dyn Link) {
    let addresses = link.addresses();
    if addresses.is_empty() {
      return;
    }
    let mut gone = std::mem::replace(&mut *locked(&self.addresses), addresses.clone());
    gone.retain(|address| !addresses.contains(address));
    if !gone.is_empty() {
      self.host.close_connections(&gone);
    }
  }

  /// The device of `link` is gone, though its logout can go on. Everything goes
  /// outside the tunnel from here on, so the state says so now. If no other link
  /// follows, what programs still have over it is closed. Else that waits for the
  /// next one, which can have the same address.
  #[cfg_attr(windows, expect(unused_variables, reason = "Windows closes them itself"))]
  fn device_gone(&self, link: &dyn Link, end: ConnectEnd) {
    self.up.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    {
      self.slot().interface = None;
    }
    let stopping = self.stopping();
    if !stopping && self.up_once.load(Ordering::SeqCst) {
      if end.session_ended() {
        self.session_ended();
      } else {
        self.start_reconnecting(0);
      }
    }
    #[cfg(unix)]
    {
      let mut addresses = locked(&self.addresses);
      for address in link.addresses() {
        if !addresses.contains(&address) {
          addresses.push(address);
        }
      }
      drop(addresses);
      if stopping || end.session_ended() {
        self.close_connections();
      }
    }
  }

  fn session_ended(&self) {
    self.emit(TunnelEvent::Ended(TunnelEnd::SessionEnded {
      message: self.portal.admin_logout_message.clone(),
    }));
  }

  /// Starts a reconnect run that has counted `retries` so far, and shows its
  /// first one. False when one is in progress.
  fn start_reconnecting(&self, retries: u32) -> bool {
    let budget = {
      let mut retrying = locked(&self.retrying);
      if retrying.is_some() {
        return false;
      }
      let budget = Budget::starting(self.host.now());
      *retrying = Some(Retrying { budget, retries });
      budget
    };
    self.emit(TunnelEvent::Reconnecting {
      retry: 1,
      gives_up_at: budget.gives_up_at(),
    });
    true
  }

  #[cfg(unix)]
  fn close_connections(&self) {
    let addresses = std::mem::take(&mut *locked(&self.addresses));
    if !addresses.is_empty() {
      self.host.close_connections(&addresses);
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
    #[cfg(unix)]
    let gateway_ip = configuration
      .as_ref()
      .and_then(|configuration| configuration.gateway_ip.clone());
    let tunnel = tunnel_configuration(configuration, Some(&info));
    if !tunnel.interface.is_empty() {
      self.slot().interface = Some(tunnel.interface.clone());
    }
    #[cfg(unix)]
    {
      // A proxy on this machine has no route to lose.
      let local = |ip: &String| self.proxied && ip.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback());
      *locked(&self.route) = gateway_ip
        .filter(|ip| !local(ip))
        .and_then(|ip| self.host.capture_route(&ip));
    }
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
      advised_engine: self.advised_engine,
      session,
    })));
    #[cfg(unix)]
    self.has_addresses(link);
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
      advised_engine: self.advised_engine,
      session: None,
    })));
    #[cfg(unix)]
    self.has_addresses(link);
  }

  /// Shows `Reconnecting`, pins the gateway route again once the network is
  /// back, then has the engine reconnect in place: the tun device stays up,
  /// so nothing but the pinned gateway leaves outside the tunnel meanwhile.
  fn resume(&self) {
    // Also of a tunnel that noticed it by itself and reconnects already.
    #[cfg(windows)]
    if let Some(card) = &self.slot().card {
      card.woke();
    }
    if !self.up.load(Ordering::SeqCst) || self.stopping() {
      info!("The tunnel is not up; no reconnect after the resume");
      return;
    }
    if !self.start_reconnecting(1) || self.pin_again() {
      return;
    }
    if let Some(link) = self.link() {
      info!("Resume: reconnecting the tunnel of attempt {} in place", self.attempt);
      link.pause();
    }
  }

  /// True when the tunnel was stopped or lost its device meanwhile.
  #[cfg(unix)]
  fn pin_again(&self) -> bool {
    let route = locked(&self.route).clone();
    match route {
      Some(route) => return self.wait_for_network(|| self.host.reassert_route(&route)),
      None if self.proxied => info!("There is no route to the proxy to pin again before the reconnect"),
      None => warn!("No gateway route was captured to pin again; the reconnect may be slow"),
    }
    false
  }

  /// The network of the tunnel knows the gateway, and passes over one that needs
  /// no route.
  #[cfg(windows)]
  fn pin_again(&self) -> bool {
    self.wait_for_network(|| self.host.repair_routes())
  }

  /// Tries `pin` until the network is back for it. True when the tunnel was
  /// stopped or lost its device meanwhile, and nothing would take the route back.
  fn wait_for_network(&self, pin: impl Fn() -> bool) -> bool {
    for attempt in 1..=RESUME_PIN_TRIES {
      if !self.up.load(Ordering::SeqCst) {
        return true;
      }
      if pin() {
        return false;
      }
      info!("Waiting for the network to return before the reconnect ({attempt}/{RESUME_PIN_TRIES})");
      if self.host.wait(&self.stop, Duration::from_secs(1)) {
        return true;
      }
    }
    warn!("The network is still down after {RESUME_PIN_TRIES} s; reconnecting anyway");
    false
  }
}

impl TunnelRun for Run {
  fn stop(&self) -> BoxFuture<'static, ()> {
    let interface = self.request_stop();
    let host = Arc::clone(&self.host);
    let mut ended = self.ended.subscribe();
    Box::pin(async move {
      // The script of the tunnel does it too, but it can wait for one that
      // runs, or hang.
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

/// The thread of one tunnel. Dropping it ends the tunnel: its DNS settings go
/// and the attempt hears of the end, then what programs still have over it is
/// closed, the next tunnel may run its engine, and this one no longer counts as
/// running. That also happens when its thread never started.
struct Worker {
  run: Arc<Run>,
  hub: Arc<Hub>,
  links: Arc<dyn LinkBuilder>,
  spec: TunnelSpec,
}

impl Drop for Worker {
  fn drop(&mut self) {
    let run = &self.run;
    let interface = {
      let mut slot = run.slot();
      slot.link = None;
      #[cfg(windows)]
      {
        slot.card = None;
      }
      slot.interface.take()
    };
    if let Some(interface) = interface {
      run.host.revert_dns(&interface);
    }
    {
      let mut current = self.hub.current();
      if current.as_ref().is_some_and(|current| Arc::ptr_eq(current, run)) {
        *current = None;
      }
    }
    run.ended.send_replace(true);
    // The next tunnel can get the same address, so before its turn.
    #[cfg(unix)]
    run.close_connections();
    {
      let mut line = self.hub.line();
      if *line == Some(run.id) {
        *line = None;
      }
    }
    self.hub.running.fetch_sub(1, Ordering::SeqCst);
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
      // Kept from here on, also when the tunnel ended as asked: the logout asks.
      let refused_pin = self.spec.refused_pin.get();
      run.up.store(false, Ordering::SeqCst);
      if run.stopping() {
        info!("Attempt {}: the tunnel ended as asked ({end:?})", run.attempt);
        return;
      }
      warn!(
        "Attempt {}: the tunnel ended ({end:?}): {}",
        run.attempt,
        failure::detail(&link.last_error_line().unwrap_or_default())
      );
      if self.smart_card_removed() {
        return;
      }
      if !run.up_once.load(Ordering::SeqCst) {
        if end == ConnectEnd::PeerCertRejected {
          warn!("The tunnel refused the gateway's certificate. It trusts {TRUSTED}");
        }
        run.emit(TunnelEvent::Ended(TunnelEnd::Failed(self.failure(end, &*link))));
        return;
      }
      if end.session_ended() {
        info!("Attempt {}: the gateway no longer accepts the session", run.attempt);
        run.session_ended();
        return;
      }
      let failure = self.failure(end, &*link);
      // A rebuild would give the card the same PIN again, and it locks after a
      // few wrong ones; what the engine cannot serve does not pass either.
      if refused_pin.is_some() || link.unsupported().is_some() {
        let retries = locked(&run.retrying).map_or(0, |retrying| retrying.retries);
        self.cannot_reconnect(retries, failure);
        return;
      }
      match self.reconnect(failure) {
        Some(next) => link = next,
        None => return,
      }
    }
  }

  /// Waits for the previous tunnel to end, so only one engine runs.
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
    self.spec.refused_pin.follow(link);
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
    {
      let (run, weak) = (run.clone(), weak.clone());
      link.set_on_device_gone(Box::new(move |end| {
        if let (Some(run), Some(link)) = (run.upgrade(), weak.upgrade()) {
          run.device_gone(&*link, end);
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
    let present = match &self.spec.vetted.certificate {
      Some(Credential::Pkcs11(uri)) => self.run.host.token_present(uri),
      #[cfg(windows)]
      Some(Credential::Card(card)) => self.run.host.card_present(card),
      _ => true,
    };
    if present {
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
    match self.spec.refused_pin.get() {
      // By an extension; the end of the link says nothing of it.
      Some(refused) if link.refused_pin().is_none() => failure::refused_pin(refused, &self.run.server),
      _ => {
        let mut failure = ended_failure(end, link, &self.run.server);
        if self.run.advised_engine.is_some()
          && let Some(reason) = &mut failure.unsupported
        {
          *reason = failure::without_openconnect(reason);
          failure.detail = tunnel_types::cannot_serve("this gateway", reason);
        }
        let unpinned = self.spec.proxy.is_some() && self.spec.peer_cert_pin.is_none();
        if end != ConnectEnd::PeerCertRejected || !unpinned {
          return failure;
        }
        let detail = format!("{}. {WITHOUT_A_PIN}", failure.detail);
        failure::of(failure.kind, &detail, Some(&self.run.server))
      }
    }
  }

  /// Ends a tunnel that was up, for a `failure` that waiting does not mend.
  fn cannot_reconnect(&self, retries: u32, failure: Failure) {
    warn!(
      "Attempt {}: a reconnect cannot help; not reconnecting",
      self.run.attempt
    );
    self.run.emit(TunnelEvent::Ended(TunnelEnd::Dropped {
      retries,
      failure: Some(failure),
    }));
  }

  /// Retries with backoff inside the budget, from the run a resume started
  /// or a new one, until a connection starts; `None` once the tunnel ended.
  fn reconnect(&self, mut failure: Failure) -> Option<Arc<dyn Link>> {
    let run = &self.run;
    let host = &run.host;
    // The gateway's name is only for a proxy to look up.
    let proxy = self.spec.proxy.as_ref().map(|chosen| &chosen.proxy);
    let (peer, port) = match proxy {
      Some(proxy) => (proxy.host().to_string(), proxy.port()),
      None => host_port(&self.spec.gateway),
    };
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
      // An extension that was under way can have met it since.
      if let Some(refused) = self.spec.refused_pin.get() {
        self.cannot_reconnect(retry - 1, failure::refused_pin(refused, &run.server));
        return None;
      }
      if !host.reachable(&peer, port, self.spec.gateway_ip_family) {
        info!("Attempt {}: {peer}:{port} does not answer yet", run.attempt);
        let detail = match proxy {
          Some(proxy) => format!("The proxy {} did not answer", proxy.address()),
          None => format!("The gateway did not answer on port {port}"),
        };
        failure = failure::of(FailureKind::Network, &detail, Some(&run.server));
        continue;
      }
      let next = match self.links.build(&self.spec) {
        Ok(next) => next,
        Err(err) => {
          warn!("Attempt {}: cannot build the tunnel again: {err}", run.attempt);
          run.emit(TunnelEvent::Ended(TunnelEnd::Dropped {
            retries: retry,
            failure: Some(tunnel_failed(&format!("The tunnel cannot start: {err}"), &run.server)),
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
  if let Some(refused) = link.refused_pin() {
    let failure = failure::refused_pin(refused, server);
    return match line {
      Some(line) => failure::of(failure.kind, &line, Some(server)),
      None => failure,
    };
  }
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
    ConnectEnd::Exited(code) => Failure {
      unsupported: link.unsupported().map(|reason| failure::detail(&reason)),
      ..tunnel_failed(
        &line.unwrap_or_else(|| format!("The tunnel ended with code {code}")),
        server,
      )
    },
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

/// The tunnel's settings as the state shows them, from the engine's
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

fn now_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
pub(crate) mod fake_engine {
  //! An engine and the host as a test drives them.

  use std::collections::VecDeque;

  use tunnel_types::VpnSessionWarning;

  use super::*;

  /// The fake clock's start, in unix seconds.
  pub(crate) const START: u64 = 1_700_000_000;

  /// What a fake connection does next.
  pub(crate) enum Act {
    Up(VpnSessionInfo),
    Reconnected,
    Transport(Transport),
    End(ConnectEnd),
  }

  pub(crate) type Callback<T> = Mutex<Option<Box<T>>>;

  /// A connection a test drives step by step.
  #[derive(Default)]
  pub(crate) struct FakeLink {
    pub(crate) acts: Mutex<VecDeque<Act>>,
    pub(crate) woken: Condvar,
    pub(crate) cancelled: AtomicBool,
    /// The device goes at once and the end waits until released, as with a
    /// logout that hangs.
    pub(crate) hang: AtomicBool,
    pub(crate) connects: AtomicUsize,
    pub(crate) pauses: AtomicUsize,
    pub(crate) configuration: Mutex<Option<Configuration>>,
    pub(crate) transport: Mutex<Option<Transport>>,
    pub(crate) statistics: Mutex<Option<Statistics>>,
    pub(crate) error_line: Mutex<Option<String>>,
    pub(crate) rejection: Mutex<Option<PeerCertRejection>>,
    pub(crate) unsupported: Mutex<Option<String>>,
    pub(crate) refused_pin: Mutex<Option<TokenErrorKind>>,
    pub(crate) on_reconnected: Callback<dyn Fn() + Send + Sync>,
    pub(crate) on_transport: Callback<dyn Fn(Transport) + Send + Sync>,
    pub(crate) on_device_gone: Callback<dyn Fn(ConnectEnd) + Send + Sync>,
  }

  impl FakeLink {
    pub(crate) fn act(&self, act: Act) {
      locked(&self.acts).push_back(act);
      self.woken.notify_all();
    }

    pub(crate) fn release(&self) {
      self.hang.store(false, Ordering::SeqCst);
      let _acts = locked(&self.acts);
      self.woken.notify_all();
    }

    pub(crate) fn cancelled(&self) -> bool {
      self.cancelled.load(Ordering::SeqCst)
    }

    fn device_gone(&self, end: ConnectEnd) {
      if let Some(callback) = locked(&self.on_device_gone).take() {
        callback(end);
      }
    }
  }

  impl Link for FakeLink {
    fn connect(&self, on_connected: OnConnected) -> ConnectEnd {
      self.connects.fetch_add(1, Ordering::SeqCst);
      let mut on_connected = Some(on_connected);
      let mut acts = locked(&self.acts);
      loop {
        if self.cancelled() && on_connected.is_none() {
          self.device_gone(ConnectEnd::Cancelled);
        }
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
          Act::End(end) => {
            if on_connected.is_none() {
              self.device_gone(end);
              let mut acts = locked(&self.acts);
              while self.hang.load(Ordering::SeqCst) {
                acts = self.woken.wait(acts).unwrap();
              }
            }
            return if self.cancelled() { ConnectEnd::Cancelled } else { end };
          }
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

    fn set_on_device_gone(&self, callback: Box<dyn Fn(ConnectEnd) + Send + Sync>) {
      *locked(&self.on_device_gone) = Some(callback);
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

    #[cfg(unix)]
    fn addresses(&self) -> Vec<IpAddr> {
      let configuration = self.configuration();
      configuration.map_or_else(Vec::new, |configuration| configuration.addresses())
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

    fn unsupported(&self) -> Option<String> {
      locked(&self.unsupported).clone()
    }

    fn refused_pin(&self) -> Option<TokenErrorKind> {
      *locked(&self.refused_pin)
    }

    fn refuse_pin(&self, error: &TokenError) {
      locked(&self.refused_pin).get_or_insert(error.kind);
    }
  }

  /// Builds fake connections, each with [`configuration`], and keeps them
  /// and the specs they were built from.
  #[derive(Default)]
  pub(crate) struct FakeEngine {
    pub(crate) links: Mutex<Vec<Arc<FakeLink>>>,
    pub(crate) specs: Mutex<Vec<TunnelSpec>>,
    pub(crate) refuse: AtomicBool,
    /// New connections hang on a disconnect.
    pub(crate) hang: AtomicBool,
  }

  impl FakeEngine {
    pub(crate) fn built(&self) -> usize {
      locked(&self.links).len()
    }

    pub(crate) fn spec(&self, index: usize) -> TunnelSpec {
      locked(&self.specs)[index].clone()
    }

    pub(crate) async fn link(&self, index: usize) -> Arc<FakeLink> {
      until(&format!("connection {index} was not built"), || self.built() > index).await;
      Arc::clone(&locked(&self.links)[index])
    }
  }

  impl LinkBuilder for FakeEngine {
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
  pub(crate) struct FakeHost {
    pub(crate) now: AtomicU64,
    pub(crate) reachable: AtomicBool,
    pub(crate) token: AtomicBool,
    pub(crate) pinned: AtomicBool,
    /// Waits block until this is cleared or the tunnel stops.
    pub(crate) hold: AtomicBool,
    /// Closing connections takes until this is cleared.
    #[cfg(unix)]
    pub(crate) closing: AtomicBool,
    pub(crate) log: Mutex<Vec<String>>,
    pub(crate) settings: Mutex<EngineSettings>,
  }

  impl FakeHost {
    pub(crate) fn new() -> Self {
      Self {
        now: AtomicU64::new(START),
        reachable: AtomicBool::new(true),
        token: AtomicBool::new(true),
        pinned: AtomicBool::new(true),
        hold: AtomicBool::new(false),
        #[cfg(unix)]
        closing: AtomicBool::new(false),
        log: Mutex::default(),
        settings: Mutex::default(),
      }
    }

    pub(crate) fn note(&self, entry: String) {
      locked(&self.log).push(entry);
    }

    pub(crate) fn log(&self) -> Vec<String> {
      locked(&self.log).clone()
    }

    pub(crate) fn noted(&self, entry: &str) -> usize {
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

    #[cfg(unix)]
    fn capture_route(&self, gateway_ip: &str) -> Option<GatewayRoute> {
      self.note(format!("capture {gateway_ip}"));
      Some(GatewayRoute::fixed(gateway_ip, "eth0"))
    }

    #[cfg(unix)]
    fn reassert_route(&self, route: &GatewayRoute) -> bool {
      self.note(format!("pin {}", route.gateway_ip()));
      self.pinned.load(Ordering::SeqCst)
    }

    #[cfg(windows)]
    fn repair_routes(&self) -> bool {
      self.note("repair".to_string());
      self.pinned.load(Ordering::SeqCst)
    }

    #[cfg(windows)]
    fn refusal(&self) -> Option<String> {
      None
    }

    fn revert_dns(&self, interface: &str) {
      self.note(format!("revert {interface}"));
    }

    #[cfg(unix)]
    fn close_connections(&self, addresses: &[IpAddr]) {
      let addresses: Vec<String> = addresses.iter().map(IpAddr::to_string).collect();
      self.note(format!("close {}", addresses.join(" ")));
      while self.closing.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(1));
      }
    }

    fn token_present(&self, uri: &str) -> bool {
      self.note(format!("token {uri}"));
      self.token.load(Ordering::SeqCst)
    }

    fn engine_settings(&self) -> EngineSettings {
      locked(&self.settings).clone()
    }
  }

  pub(crate) fn configuration(interface: &str) -> Configuration {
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

  pub(crate) fn session_from_engine(interface: &str) -> VpnSessionInfo {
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

  pub(crate) async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
      assert!(Instant::now() < deadline, "{what}");
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
  }
}

#[cfg(test)]
pub(crate) mod engine_tests;

#[cfg(test)]
mod tests {
  use gp_protocol::{ClientCertificate, ConnectedInfo, DisconnectReason, ServiceState, VpnState};

  use super::fake_engine::*;
  use super::*;
  use crate::attempt::fake::{self, FakeAuth, FakeSession, SharedLog, Step};
  use crate::attempt::{Machine, Request};
  #[cfg(windows)]
  use crate::client_identity::ClientIdentity;
  use crate::proxy;

  const PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

  impl TunnelSession for FakeSession {
    fn tunnel_spec(&self, input: &AttemptInput) -> Result<TunnelSpec, Failure> {
      let Request::SignIn(request) = &input.request else {
        return Err(failure::of(FailureKind::Internal, "not a sign-in", None));
      };
      let certificate = match &request.target.client_certificate {
        Some(ClientCertificate::Pkcs11 { uri, .. }) => Some(Credential::Pkcs11(uri.clone())),
        #[cfg(windows)]
        Some(card @ ClientCertificate::SmartCard { .. }) => Some(ClientIdentity::new(card).unwrap().credential()),
        _ => None,
      };
      let vetted = Vetted {
        certificate,
        sslkey: None,
        vpnc_script: Some("/bin/sh".to_string()),
        csd_wrapper: Some("/bin/sh".to_string()),
        uid: input.caller.uid,
        ignore_tls_errors: false,
      };
      let gateway = format!("{}:4443", fake::gateway(self.id).address);
      let mut spec =
        TunnelSpec::new(gateway, Secret::new(fake::SECRET_SENTINELS[0]), vetted).with_options(&request.tunnel);
      spec.peer_cert_pin = Some(PIN.to_string());
      spec.host_id = Some("host-1".to_string());
      spec.proxy = request.target.proxy.as_ref().map(proxy::fake::chosen);
      Ok(spec)
    }
  }

  pub(super) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap()
  }

  /// A machine on the fake sign-in and this tunnel on `engine`.
  pub(super) struct Rig<E = FakeEngine> {
    pub(super) machine: Machine,
    pub(super) steps: fake::Steps,
    pub(super) engine: Arc<E>,
    pub(super) host: Arc<FakeHost>,
    pub(super) resumer: Resumer,
    pub(super) sessions: SharedLog,
  }

  fn rig() -> Rig {
    rig_with(Arc::default())
  }

  pub(super) fn rig_with<E: LinkBuilder + 'static>(engine: Arc<E>) -> Rig<E> {
    let sessions = SharedLog::default();
    let (auth, steps) = FakeAuth::new(Arc::clone(&sessions));
    let host = Arc::new(FakeHost::new());
    let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::clone(&host) as _);
    let resumer = tunnel.resumer();
    Rig {
      machine: Machine::new(auth, tunnel),
      steps,
      engine,
      host,
      resumer,
      sessions,
    }
  }

  impl<E> Rig<E> {
    pub(super) fn state(&self) -> VpnState {
      self.machine.current().state
    }

    fn kind(&self) -> String {
      fake::kind(&self.state())
    }

    pub(super) fn info(&self) -> ConnectedInfo {
      match self.state() {
        VpnState::Connected { info } | VpnState::Reconnecting { info, .. } => *info,
        state => panic!("not connected: {state:?}"),
      }
    }

    fn history(&self) -> Vec<ServiceState> {
      self.machine.history()
    }

    /// The `(retry, givesUpAt)` of every `Reconnecting` shown.
    pub(super) fn reconnects(&self) -> Vec<(u32, u64)> {
      self
        .history()
        .into_iter()
        .filter_map(|state| match state.state {
          VpnState::Reconnecting { retry, gives_up_at, .. } => Some((retry, gives_up_at)),
          _ => None,
        })
        .collect()
    }

    pub(super) async fn reaches(&self, kind: &str) {
      until(&format!("never {kind}, last {:?}", self.state()), || {
        self.kind() == kind
      })
      .await;
    }

    pub(super) async fn disconnected(&self) -> DisconnectReason {
      until(&format!("never disconnected, last {:?}", self.state()), || {
        matches!(self.state(), VpnState::Disconnected { .. })
      })
      .await;
      match self.state() {
        VpnState::Disconnected { reason } => reason,
        _ => unreachable!(),
      }
    }

    pub(super) fn begin(&self, input: AttemptInput) {
      self.machine.begin(input).unwrap();
      self.steps.send(Step::Succeed).unwrap();
    }

    pub(super) async fn end(&self) {
      self.machine.disconnect(DisconnectReason::User).await;
      self.disconnected().await;
      until("the tunnel thread still runs", || !self.machine.busy()).await;
    }
  }

  impl Rig {
    /// Starts an attempt that signs in at once; its first connection.
    async fn start(&self, input: AttemptInput) -> Arc<FakeLink> {
      self.begin(input);
      self.engine.link(0).await
    }

    /// An attempt whose tunnel is up.
    async fn up(&self) -> Arc<FakeLink> {
      let link = self.start(fake::input(false)).await;
      link.act(Act::Up(session_from_engine("tun0")));
      self.reaches("connected").await;
      link
    }
  }

  #[test]
  fn the_tunnel_comes_up_with_the_engines_configuration_and_its_sign_in() {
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
      #[cfg(unix)]
      assert!(rig.host.log().contains(&"capture 192.0.2.1".to_string()));

      let spec = rig.engine.spec(0);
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
      assert_eq!(rig.engine.built(), 1);
    });
  }

  #[test]
  fn the_gateway_ip_family_of_the_request_reaches_the_engine_and_the_probe() {
    runtime().block_on(async {
      let rig = rig();
      let mut input = fake::input(false);
      if let Request::SignIn(request) = &mut input.request {
        request.tunnel.gateway_ip = IpPreference::Ipv6;
      }
      let link = rig.start(input).await;
      link.act(Act::Up(session_from_engine("tun0")));
      rig.reaches("connected").await;
      assert_eq!(rig.engine.spec(0).gateway_ip_family, 6);
      link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      rig.engine.link(1).await;
      assert!(
        rig
          .host
          .log()
          .contains(&"probe gw1.example.com:4443 family 6".to_string())
      );
      assert_eq!(rig.engine.spec(1).gateway_ip_family, 6);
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
      let next = rig.engine.link(1).await;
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
      next.act(Act::Up(session_from_engine("tun1")));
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
      assert_eq!(rig.engine.built(), 1, "an unreachable gateway gets no connection");
      until("the tunnel thread still runs", || !rig.machine.busy()).await;
    });
  }

  /// The gateway's name is only for the proxy to look up.
  #[test]
  fn a_reconnect_through_a_proxy_asks_the_proxy_whether_the_network_is_back() {
    for (proxy, probed, failed) in [
      (
        Some("http://proxy.example.com:3128"),
        "probe proxy.example.com:3128 family 0",
        "The proxy proxy.example.com:3128 did not answer",
      ),
      (
        Some("socks5://[2001:db8::7]:1080"),
        "probe 2001:db8::7:1080 family 0",
        "The proxy [2001:db8::7]:1080 did not answer",
      ),
      (
        None,
        "probe gw1.example.com:4443 family 0",
        "The gateway did not answer on port 4443",
      ),
    ] {
      runtime().block_on(async {
        let rig = rig();
        let mut input = fake::input(false);
        let Request::SignIn(request) = &mut input.request else {
          unreachable!();
        };
        request.target.proxy = proxy.map(|url| proxy::fake::options(url, None, None));
        let link = rig.start(input).await;
        link.act(Act::Up(session_from_engine("tun0")));
        rig.reaches("connected").await;
        #[cfg(unix)]
        assert_eq!(
          rig.host.noted("capture 192.0.2.1"),
          1,
          "the route to what it connects to"
        );
        rig.host.reachable.store(false, Ordering::SeqCst);
        link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
        let DisconnectReason::Dropped {
          retries: 14,
          failure: Some(failure),
        } = rig.disconnected().await
        else {
          panic!("{:?}", rig.state());
        };
        assert_eq!((failure.kind, failure.detail.as_str()), (FailureKind::Network, failed));
        assert_eq!(rig.host.noted(probed), 14, "{:?}", rig.host.log());
        let probes = rig.host.log().into_iter().filter(|entry| entry.starts_with("probe"));
        assert_eq!(probes.count(), 14, "and nothing else");
        assert_eq!(rig.engine.built(), 1);
      });
    }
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
      assert_eq!(rig.engine.built(), 1);
      assert!(rig.reconnects().is_empty());
      until("the tunnel thread still runs", || !rig.machine.busy()).await;
      assert_eq!(rig.host.noted("revert tun0"), usize::from(cfg!(windows)));
    });
  }

  /// Nothing goes into the tunnel any more, whatever the gateway does with the
  /// logout.
  #[test]
  fn a_lost_tunnel_is_not_shown_as_connected_while_its_logout_goes_on() {
    runtime().block_on(async {
      for stopped in [false, true] {
        let rig = rig();
        let link = rig.up().await;
        link.hang.store(true, Ordering::SeqCst);
        link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
        rig.reaches("reconnecting").await;
        rig.resumer.resume().await;
        assert_eq!(rig.host.noted(PINNED), 0, "nothing would take the route back");
        assert_eq!(link.pauses.load(Ordering::SeqCst), 0);
        assert!(rig.machine.busy());
        assert_eq!(rig.engine.built(), 1, "two tunnels at once");
        let release = async {
          tokio::time::sleep(Duration::from_millis(50)).await;
          link.release();
        };
        if stopped {
          tokio::join!(rig.end(), release);
          assert_eq!(rig.disconnected().await, DisconnectReason::User);
          assert_eq!(rig.engine.built(), 1);
          assert_eq!(rig.host.noted("revert tun0"), 2 * usize::from(cfg!(windows)));
        } else {
          release.await;
          rig.engine.link(1).await.act(Act::Up(session_from_engine("tun0")));
          rig.reaches("connected").await;
          rig.end().await;
        }
        assert_eq!(rig.reconnects(), [(1, START + 600)], "shown once");
      }
    });
  }

  #[test]
  fn an_ended_session_is_shown_while_its_logout_goes_on() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      link.hang.store(true, Ordering::SeqCst);
      link.act(Act::End(ConnectEnd::Exited(-libc::EPERM)));
      let ended = DisconnectReason::SessionEnded { message: None };
      assert_eq!(rig.disconnected().await, ended);
      assert!(rig.machine.busy(), "the next tunnel does not wait");
      // What the thread finds after that comes too late.
      rig.host.token.store(false, Ordering::SeqCst);
      link.release();
      until("the tunnel thread still runs", || !rig.machine.busy()).await;
      assert_eq!(rig.disconnected().await, ended);
      assert!(rig.reconnects().is_empty());
    });
  }

  /// The script has taken the route away, and nothing would do that again.
  #[test]
  fn a_resume_pins_no_route_once_the_device_is_gone() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      link.hang.store(true, Ordering::SeqCst);
      rig.host.pinned.store(false, Ordering::SeqCst);
      rig.host.hold.store(true, Ordering::SeqCst);
      let resumer = rig.resumer.clone();
      let resume = tokio::spawn(async move { resumer.resume().await });
      until("no route was pinned", || rig.host.noted(PINNED) == 1).await;
      link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
      until("the device is still there", || locked(&link.on_device_gone).is_none()).await;
      rig.host.pinned.store(true, Ordering::SeqCst);
      rig.host.hold.store(false, Ordering::SeqCst);
      resume.await.unwrap();
      assert_eq!(rig.host.noted(PINNED), 1);
      assert_eq!(link.pauses.load(Ordering::SeqCst), 0);
      link.release();
      rig.end().await;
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
      assert_eq!(rig.engine.built(), 1);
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
      assert_eq!(rig.engine.built(), 1);
    });
  }

  /// The reader of the card comes back some seconds after the computer.
  #[cfg(windows)]
  #[test]
  fn a_tunnel_waits_for_its_smart_card_only_after_a_sleep() {
    runtime().block_on(async {
      for (sleeps, wakes) in [(false, false), (true, false), (true, true)] {
        let rig = rig();
        let card = gpapi::utils::cng::FakeCard::new();
        let mut input = fake::input(false);
        if let Request::SignIn(request) = &mut input.request {
          request.target.client_certificate = Some(fake::on_a_card(&card, "the-card-of-a-computer-that-sleeps"));
        }
        let link = rig.start(input).await;
        link.act(Act::Up(session_from_engine("tun0")));
        rig.reaches("connected").await;
        if sleeps {
          rig.resumer.sleeps();
        }
        if wakes {
          rig.resumer.resume().await;
        }
        card.pull();
        link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
        if sleeps {
          rig.engine.link(1).await;
          rig.end().await;
        } else {
          assert_eq!(rig.disconnected().await, DisconnectReason::SmartCardRemoved);
          assert_eq!(rig.engine.built(), 1);
        }
      }
    });
  }

  #[test]
  fn a_tunnel_that_never_came_up_fails_with_the_engines_reason() {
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
      assert_eq!(rig.engine.built(), 1, "no reconnect before the tunnel was up");
      assert!(rig.reconnects().is_empty());
    });
  }

  #[test]
  fn a_refused_certificate_fails_a_new_tunnel_and_is_retried_in_one_that_was_up() {
    engine_tests::keep_log();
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
      let said = engine_tests::logged("The tunnel refused the gateway's certificate");
      let of_linux = said.first().map(|line| line.contains("/etc/ssl/certs"));
      assert_eq!(of_linux, Some(cfg!(unix)), "{said:?}");

      // A captive portal's certificate goes away once the user signs in.
      let rig = self::rig();
      let link = rig.up().await;
      *locked(&link.rejection) = Some(rejection);
      link.act(Act::End(ConnectEnd::PeerCertRejected));
      rig.engine.link(1).await;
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
      assert_eq!(rig.engine.built(), 1);
    });
  }

  /// What the host notes when connections from both addresses of
  /// [`configuration`] are closed.
  #[cfg(unix)]
  const CLOSED: &str = "close 10.0.0.2 fd00::2";

  /// Every closing that the host noted.
  #[cfg(unix)]
  fn closings(host: &FakeHost) -> Vec<String> {
    let log = host.log().into_iter();
    log.filter(|entry| entry.starts_with("close")).collect()
  }

  #[cfg(unix)]
  #[test]
  fn every_end_of_a_tunnel_closes_the_connections_from_its_addresses_once() {
    const IO: ConnectEnd = ConnectEnd::Exited(-libc::EIO);
    /// How the tunnel ends, with what the host says and the ends of its links.
    type End = (&'static str, fn(&FakeHost), &'static [ConnectEnd]);
    let ends: [End; 5] = [
      ("the user", |_| (), &[]),
      ("the gateway", |_| (), &[ConnectEnd::Exited(-libc::EPERM)]),
      ("the card", |host| host.token.store(false, Ordering::SeqCst), &[IO]),
      (
        "the network",
        |host| host.reachable.store(false, Ordering::SeqCst),
        &[IO],
      ),
      ("a second link", |_| (), &[IO, ConnectEnd::Exited(-libc::EPERM)]),
    ];
    for (what, prepare, links) in ends {
      runtime().block_on(async {
        let rig = rig();
        rig.up().await;
        prepare(&rig.host);
        for (index, end) in links.iter().enumerate() {
          assert!(closings(&rig.host).is_empty(), "{what}: a tunnel can still follow");
          rig.engine.link(index).await.act(Act::End(*end));
        }
        if links.is_empty() {
          rig.machine.disconnect(DisconnectReason::User).await;
        }
        rig.disconnected().await;
        until("the tunnel thread still runs", || !rig.machine.busy()).await;
        assert_eq!(closings(&rig.host), [CLOSED], "{what}");
      });
    }
  }

  #[cfg(unix)]
  #[test]
  fn a_reconnect_closes_only_connections_from_an_address_that_is_gone() {
    let with = |ipv4: Option<&str>, ipv6: Option<&str>| {
      let address = |address: Option<&str>, prefix_length| {
        address.map(|address| InterfaceAddress {
          address: address.to_string(),
          prefix_length,
        })
      };
      Configuration {
        ipv4: address(ipv4, 32),
        ipv6: address(ipv6, 64),
        ..configuration("tun0")
      }
    };
    let (own, own6) = (Some("10.0.0.2"), Some("fd00::2"));
    for (next, closed, at_the_end) in [
      (Some(with(own, own6)), None, CLOSED),
      // Nothing says that the tunnel has other ones.
      (None, None, CLOSED),
      (Some(with(None, None)), None, CLOSED),
      (Some(with(Some("(null)"), None)), None, CLOSED),
      (
        Some(with(Some("10.0.0.3"), own6)),
        Some("close 10.0.0.2"),
        "close 10.0.0.3 fd00::2",
      ),
      (Some(with(own, None)), Some("close fd00::2"), "close 10.0.0.2"),
      (Some(with(Some("10.0.0.3"), None)), Some(CLOSED), "close 10.0.0.3"),
    ] {
      for in_place in [true, false] {
        runtime().block_on(async {
          let rig = rig();
          let link = rig.up().await;
          let shown = || {
            rig
              .history()
              .iter()
              .filter(|state| fake::kind(&state.state) == "connected")
              .count()
          };
          if in_place {
            rig.resumer.resume().await;
            rig.reaches("reconnecting").await;
            (*locked(&link.configuration)).clone_from(&next);
            link.act(Act::Reconnected);
          } else {
            link.act(Act::End(ConnectEnd::Exited(-libc::EIO)));
            let link = rig.engine.link(1).await;
            (*locked(&link.configuration)).clone_from(&next);
            link.act(Act::Up(session_from_engine("tun0")));
          }
          until("the tunnel did not come back", || shown() == 2).await;
          rig.end().await;
          let expected: Vec<&str> = closed.into_iter().chain([at_the_end]).collect();
          assert_eq!(closings(&rig.host), expected, "in place: {in_place}, {next:?}");
        });
      }
    }
  }

  /// What closes them must not wait for a gateway that is slow or gone, and the
  /// next tunnel waits for both.
  #[cfg(unix)]
  #[test]
  fn a_stop_closes_connections_while_the_logout_goes_on() {
    runtime().block_on(async {
      let engine = Arc::new(FakeEngine::default());
      let host = Arc::new(FakeHost::new());
      let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::clone(&host) as _);
      engine.hang.store(true, Ordering::SeqCst);
      let (first_events, _first_rx) = events();
      let first = tunnel.launch(1, spec(), first_events).unwrap();
      let hanging = engine.link(0).await;
      hanging.act(Act::Up(session_from_engine("tun0")));
      until("not up", || first.up.load(Ordering::SeqCst)).await;
      let stopping = tokio::spawn(first.stop());
      until("nothing was closed", || host.noted(CLOSED) == 1).await;
      assert!(!stopping.is_finished(), "the logout ended");

      engine.hang.store(false, Ordering::SeqCst);
      let (next_events, _next_rx) = events();
      let next = tunnel.launch(2, spec(), next_events).unwrap();
      let waiting = engine.link(1).await;
      tokio::time::sleep(Duration::from_millis(100)).await;
      assert_eq!(waiting.connects.load(Ordering::SeqCst), 0, "two tunnels ran at once");
      hanging.release();
      stopping.await.unwrap();
      until("the next tunnel did not start", || {
        waiting.connects.load(Ordering::SeqCst) == 1
      })
      .await;
      assert_eq!(closings(&host), [CLOSED], "the next one has the address now");
      next.stop().await;
      until("the next tunnel still runs", || !busy(&tunnel)).await;
    });
  }

  #[cfg(unix)]
  #[test]
  fn closing_connections_holds_up_no_failure_and_ends_before_the_service() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.host.closing.store(true, Ordering::SeqCst);
      rig.host.token.store(false, Ordering::SeqCst);
      link.act(Act::End(ConnectEnd::Exited(-libc::ENODEV)));
      assert_eq!(rig.disconnected().await, DisconnectReason::SmartCardRemoved);
      until("nothing was closed", || rig.host.noted(CLOSED) == 1).await;
      let host = Arc::clone(&rig.host);
      let ends = async {
        assert!(rig.machine.busy());
        tokio::time::sleep(Duration::from_millis(100)).await;
        host.closing.store(false, Ordering::SeqCst);
      };
      let ((), ()) = tokio::join!(rig.machine.shutdown(), ends);
      assert!(!rig.host.closing.load(Ordering::SeqCst), "the service did not wait");
      assert!(!rig.machine.busy());
    });
  }

  #[test]
  fn statistics_are_the_engines_counters() {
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
      let statistics = rig.machine.statistics(1).unwrap();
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
      assert_eq!(rig.machine.statistics(1), None);
    });
  }

  /// What the host notes when the gateway gets its route again.
  const PINNED: &str = if cfg!(unix) { "pin 192.0.2.1" } else { "repair" };

  #[test]
  fn a_resume_pins_the_gateway_route_and_reconnects_in_place() {
    runtime().block_on(async {
      let rig = rig();
      let link = rig.up().await;
      rig.resumer.resume().await;
      rig.reaches("reconnecting").await;
      assert_eq!(rig.reconnects(), [(1, START + 600)]);
      assert_eq!(rig.host.noted(PINNED), 1);
      assert_eq!(link.pauses.load(Ordering::SeqCst), 1);
      link.act(Act::Reconnected);
      rig.reaches("connected").await;
      assert_eq!(rig.engine.built(), 1, "the tunnel reconnects in place");

      // A network that is slow to come back: pinned again each second, then
      // reconnected anyway.
      rig.host.pinned.store(false, Ordering::SeqCst);
      rig.resumer.resume().await;
      let pinned = 1 + RESUME_PIN_TRIES as usize;
      assert_eq!(rig.host.noted(PINNED), pinned);
      assert_eq!(link.pauses.load(Ordering::SeqCst), 2);
      rig.end().await;

      rig.resumer.resume().await;
      assert_eq!(link.pauses.load(Ordering::SeqCst), 2, "nothing runs to reconnect");
      // Windows can still have the routes of a tunnel that ended.
      let after = usize::from(cfg!(windows));
      assert_eq!(rig.host.noted(PINNED), pinned + after);
    });
  }

  /// The reconnect in place has ended the run of the resume.
  #[test]
  fn a_tunnel_lost_after_a_resume_starts_a_new_reconnect_run() {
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
      rig.engine.link(1).await;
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
      rig.engine.link(1).await;
      fake::settle().await;
      assert_eq!(rig.reconnects(), [(1, START + 600), (2, START + 600)]);
      rig.end().await;
    });
  }

  #[test]
  fn a_tunnel_that_the_engine_refuses_fails_the_attempt() {
    runtime().block_on(async {
      let rig = rig();
      rig.engine.refuse.store(true, Ordering::SeqCst);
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

  pub(super) fn spec() -> TunnelSpec {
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

  /// The kernel drops what asks for a connection while the queue of the listener
  /// is full, and the client asks again: so the answer takes 3 s here.
  #[cfg(unix)]
  #[test]
  fn a_gateway_far_away_is_reachable() {
    use std::os::fd::AsRawFd as _;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    // SAFETY: the listener is open.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    let address = listener.local_addr().unwrap();
    let _first = TcpStream::connect(address).unwrap();
    let start = Instant::now();
    let reachable = thread::spawn(move || System {}.reachable("127.0.0.1", address.port(), 0));
    thread::sleep(Duration::from_millis(2_200));
    listener.accept().unwrap();
    assert!(reachable.join().unwrap());
    assert!(start.elapsed() > Duration::from_millis(2_200), "the queue had room");
  }

  #[test]
  fn a_teardown_that_outlasts_the_stop_keeps_the_tunnel_busy_and_the_next_one_waiting() {
    runtime().block_on(async {
      let engine = Arc::new(FakeEngine::default());
      let host = Arc::new(FakeHost::new());
      let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::clone(&host) as _);
      engine.hang.store(true, Ordering::SeqCst);
      let (first_events, mut first_rx) = events();
      let first = tunnel.launch(1, spec(), first_events).unwrap();
      let hanging = engine.link(0).await;
      hanging.act(Act::Up(session_from_engine("tun0")));
      assert!(matches!(first_rx.recv().await, Some(TunnelEvent::Up(_))));
      assert!(busy(&tunnel));

      let stopped = tokio::time::timeout(Duration::from_millis(100), first.stop()).await;
      assert!(stopped.is_err(), "the teardown ended");
      assert!(hanging.cancelled());
      assert!(busy(&tunnel), "a teardown that outlasted the stop is not counted");

      engine.hang.store(false, Ordering::SeqCst);
      let (next_events, _next_rx) = events();
      let next = tunnel.launch(2, spec(), next_events).unwrap();
      let waiting = engine.link(1).await;
      tokio::time::sleep(Duration::from_millis(200)).await;
      assert_eq!(waiting.connects.load(Ordering::SeqCst), 0, "two tunnels ran at once");

      hanging.release();
      until("the next tunnel did not start", || {
        waiting.connects.load(Ordering::SeqCst) == 1
      })
      .await;
      // Another program can have the name of a device that is gone. On Windows
      // it is the adapter of the service.
      let reverts = 1 + usize::from(cfg!(windows));
      assert_eq!(host.noted("revert tun0"), reverts, "{:?}", host.log());
      next.stop().await;
      until("the next tunnel still runs", || !busy(&tunnel)).await;
    });
  }

  #[test]
  fn a_tunnel_nobody_follows_any_more_stops_itself() {
    runtime().block_on(async {
      let engine = Arc::new(FakeEngine::default());
      let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::new(FakeHost::new()) as _);
      let (sender, receiver) = events();
      let _run = tunnel.launch(1, spec(), sender).unwrap();
      let link = engine.link(0).await;
      drop(receiver);
      link.act(Act::Up(session_from_engine("tun0")));
      until("the tunnel still runs", || !busy(&tunnel)).await;
      assert!(link.cancelled());
    });
  }

  #[test]
  fn a_stop_before_the_tunnel_starts_starts_nothing() {
    runtime().block_on(async {
      let engine = Arc::new(FakeEngine::default());
      let tunnel = VpnTunnel::with(Arc::clone(&engine) as _, Arc::new(FakeHost::new()) as _);
      engine.hang.store(true, Ordering::SeqCst);
      let (first_events, _first_rx) = events();
      let first = tunnel.launch(1, spec(), first_events).unwrap();
      let hanging = engine.link(0).await;
      let _ = tokio::time::timeout(Duration::from_millis(50), first.stop()).await;

      let (next_events, mut next_rx) = events();
      let next = tunnel.launch(2, spec(), next_events).unwrap();
      let waiting = engine.link(1).await;
      next.stop().await;
      hanging.release();
      until("the first tunnel still runs", || !busy(&tunnel)).await;
      assert_eq!(waiting.connects.load(Ordering::SeqCst), 0);
      assert!(next_rx.try_recv().is_err(), "a stopped tunnel reported");
    });
  }

  #[test]
  fn protocol_6_tunnel_options_become_the_settings_of_the_tunnel() {
    let mut options = fake::request().tunnel;
    options.mtu = 1300;
    options.reconnect_timeout_secs = 0;
    options.force_dpd_secs = 30;
    options.disable_ipv6 = true;
    options.no_dtls = true;
    options.dns_domains = vec!["corp.example.com".into()];
    options.hip = true;
    options.gateway_ip = IpPreference::Ipv4;
    let spec = self::spec().with_options(&options);
    assert_eq!(spec.mtu, 1300);
    assert_eq!(spec.reconnect_timeout, DEFAULT_RECONNECT_TIMEOUT, "0 keeps the default");
    assert_eq!(spec.dpd_interval, 30);
    assert!(spec.disable_ipv6 && spec.no_dtls && spec.hip);
    assert_eq!(spec.dns_domains, ["corp.example.com"]);
    assert_eq!(spec.gateway_ip_family, 4);
    assert_eq!(
      spec.vetted.vpnc_script.as_deref(),
      Some("/bin/sh"),
      "programs stay the vetted ones"
    );

    options.reconnect_timeout_secs = 90;
    assert_eq!(self::spec().with_options(&options).reconnect_timeout, 90);
    assert_eq!(
      [IpPreference::Auto, IpPreference::Ipv4, IpPreference::Ipv6].map(ip_family),
      [0, 4, 6]
    );
  }

  #[cfg(unix)]
  #[test]
  fn the_tunnel_keeps_the_checked_files_open_after_the_caller_file_is_gone() {
    use std::fs::{self, File};
    use std::os::fd::OwnedFd;

    use gpst::ClientCert;

    let dir = tempfile::tempdir().unwrap();
    let mut spec = spec();
    for (name, credential) in [("cert", &mut spec.vetted.certificate), ("key", &mut spec.vetted.sslkey)] {
      let path = dir.path().join(name);
      fs::write(&path, name).unwrap();
      *credential = Some(Credential::File(Arc::new(OwnedFd::from(File::open(&path).unwrap()))));
      fs::remove_file(&path).unwrap();
      fs::write(&path, "another").unwrap();
    }
    // A reconnect reads them again.
    for _ in 0..2 {
      let Some(ClientCert::File { cert, key, .. }) = native::gpst_spec(&spec).unwrap().client_cert else {
        panic!("no certificate from files");
      };
      assert_eq!((cert.as_slice(), key.as_deref()), (&b"cert"[..], Some(&b"key"[..])));
    }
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
  fn without_the_engines_configuration_the_callbacks_facts_are_shown() {
    let tunnel = tunnel_configuration(
      None,
      Some(&VpnSessionInfo {
        ipv6: Some("fd00::2/64".into()),
        ..session_from_engine("tun3")
      }),
    );
    assert_eq!(tunnel.interface, "tun3");
    assert_eq!(tunnel.ipv4.unwrap().prefix_length, 32);
    let ipv6 = tunnel.ipv6.unwrap();
    assert_eq!((ipv6.address.as_str(), ipv6.prefix_length), ("fd00::2", 64));
  }

  #[test]
  fn the_session_has_the_engines_expiry_and_what_the_portal_said() {
    let portal = PortalSession {
      can_extend: true,
      inactivity_warning: Some(SessionWarning {
        prior_secs: 60,
        message: "Idle".into(),
      }),
      admin_logout_message: Some("Logged out by the administrator".into()),
    };
    let lifetime = session_info(&session_from_engine("tun0"), &portal, START);
    assert_eq!(lifetime.expires_at, Some(START + 3_600));
    assert!(lifetime.can_extend);
    assert_eq!(lifetime.inactivity_warning, portal.inactivity_warning);
    assert_eq!(lifetime.admin_logout_message, portal.admin_logout_message);
    assert_eq!(lifetime.extension, Extension::None);
    let absolute = VpnSessionInfo {
      user_expires: Some(1_800_000_000),
      lifetime_warning: None,
      ..session_from_engine("tun0")
    };
    let absolute = session_info(&absolute, &PortalSession::default(), START);
    assert_eq!(absolute.expires_at, Some(1_800_000_000));
    assert_eq!(absolute.lifetime_warning, None);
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
