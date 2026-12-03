//! D-Bus system-service front-end for gpservice.
//!
//! An alternative to the loopback WebSocket: a Flatpak-sandboxed GUI can't reach
//! the loopback socket or read `/var/run`, but it *can* talk to a host D-Bus
//! system service via `--system-talk-name`. This exposes the same operations
//! (Connect / Disconnect / Status + a VpnStateChanged signal) and forwards them
//! into the `VpnTask` channel.
//!
//! Every method passes the [`Gate`] (polkit action
//! `io.github.techneut92.gpservice.manage`, which also yields the caller's
//! uid), and a request is vetted by [`crate::guard`] before it is queued.
//! The service serves one user at a time: while a user's connection is up or
//! starting, only that user and root may end it, answer its prompts or read
//! its state, and another user's connect or probe is refused, as it is while
//! another user's probe runs. `VpnStateChanged` goes only to the admitted
//! callers of the user who started the current connection.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use gp_protocol::v5::{ConnectAuthRequest, ConnectRequest, ProbeRequest, VpnState};
use log::{info, warn};
use serde::de::DeserializeOwned;
use tokio::sync::{Notify, OnceCell, mpsc, watch};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus_polkit::policykit1::{AuthorityProxy, CheckAuthorizationFlags, Subject};

use crate::guard::{self, Caller, Rejection, Vetted};
use crate::vpn_task::{ServiceRequest, Starting, VpnTaskContext};

/// Unique bus name of the GUI that owns the current tunnel (the last caller of
/// `Connect`). Watched so we can drop the tunnel if that process dies without an
/// explicit `Disconnect` — see [`watch_controller`].
type Controller = Arc<Mutex<Option<String>>>;

pub const BUS_NAME: &str = "io.github.techneut92.GPService";
pub const OBJ_PATH: &str = "/io/github/techneut92/GPService";
/// Must match the `zbus::interface` name below.
pub const INTERFACE: &str = "io.github.techneut92.GPService1";
/// The method the package upgrade hook calls; not part of the client protocol.
pub const STOP_IF_IDLE: &str = "StopIfIdle";
const POLKIT_ACTION: &str = "io.github.techneut92.gpservice.manage";
/// How long the service stays up with no tunnel, no controlling GUI and no
/// authorised calls. D-Bus starts it again on the next call, so an upgraded
/// binary takes over without a reboot.
const IDLE_EXIT: Duration = Duration::from_secs(60);
const IDLE_CHECK: Duration = Duration::from_secs(5);
/// How much longer than [`IDLE_EXIT`] a caller check still waiting on polkit,
/// such as an admin password prompt, keeps the service up. Counted from the
/// last admitted call, so unanswered prompts cannot keep it up for good.
const PROMPT_WAIT: Duration = Duration::from_secs(300);

/// The admitted calls being served, when the last one began or ended, the
/// caller checks polkit has not decided yet, and whether the service has
/// closed to calls because it is exiting. Checks that end in a refusal are
/// not counted as calls.
struct Activity {
  calls: Mutex<Calls>,
  closed: Notify,
}

struct Calls {
  in_flight: usize,
  checking: usize,
  last: Instant,
  closing: bool,
}

impl Calls {
  /// How long no admitted call has been served, or `None` while one is.
  fn quiet_for(&self) -> Option<Duration> {
    (self.in_flight == 0).then(|| self.last.elapsed())
  }

  /// [`quiet_for`](Self::quiet_for), less [`PROMPT_WAIT`] while a caller
  /// check is undecided: what the idle exit goes by.
  fn idle_for(&self) -> Option<Duration> {
    let wait = if self.checking > 0 { PROMPT_WAIT } else { Duration::ZERO };
    self.quiet_for().map(|quiet| quiet.saturating_sub(wait))
  }
}

impl Activity {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      calls: Mutex::new(Calls {
        in_flight: 0,
        checking: 0,
        last: Instant::now(),
        closing: false,
      }),
      closed: Notify::new(),
    })
  }

  /// Count a caller check as undecided until the returned guard drops.
  fn check(self: &Arc<Self>) -> Checking {
    self.calls.lock().unwrap().checking += 1;
    Checking(Arc::clone(self))
  }

  /// Count an admitted call until the returned guard drops, or `None` once
  /// the service is closing: it must not start what it would then abandon.
  fn begin(self: &Arc<Self>) -> Option<Active> {
    let mut calls = self.calls.lock().unwrap();
    if calls.closing {
      return None;
    }
    calls.in_flight += 1;
    calls.last = Instant::now();
    Some(Active(Arc::clone(self)))
  }

  /// Close the service to calls if `ready` agrees, given the calls. Only the
  /// first close succeeds.
  fn close_if(&self, ready: impl FnOnce(&Calls) -> bool) -> bool {
    let mut calls = self.calls.lock().unwrap();
    if calls.closing || !ready(&calls) {
      return false;
    }
    calls.closing = true;
    self.closed.notify_one();
    true
  }
}

struct Active(Arc<Activity>);

impl Drop for Active {
  fn drop(&mut self) {
    let mut calls = self.0.calls.lock().unwrap();
    calls.in_flight -= 1;
    calls.last = Instant::now();
  }
}

struct Checking(Arc<Activity>);

impl Drop for Checking {
  fn drop(&mut self) {
    self.0.calls.lock().unwrap().checking -= 1;
  }
}

/// Whether nothing uses the service: no admitted call in flight, and no
/// tunnel up, starting or signing in.
fn unused(quiet_for: Option<Duration>, state: &VpnState, tunnel_busy: bool) -> bool {
  quiet_for.is_some() && matches!(state, VpnState::Disconnected(_)) && !tunnel_busy
}

/// Whether the service exits on its own: unused for [`IDLE_EXIT`] by
/// [`Calls::idle_for`] and no controlling GUI.
fn idle(idle_for: Option<Duration>, controlled: bool, state: &VpnState, tunnel_busy: bool) -> bool {
  idle_for.is_some_and(|idle| idle >= IDLE_EXIT) && !controlled && unused(idle_for, state, tunnel_busy)
}

/// The callers the gate admitted, by unique bus name with their uid, the uid
/// that started the connection the VPN state describes, which changes only
/// while no other user's connection is up or starting, and the probes
/// running, by uid. A name is dropped when it leaves the bus.
#[derive(Default)]
struct Listeners {
  admitted: HashMap<String, u32>,
  owner: Option<u32>,
  probing: HashMap<u32, usize>,
}

type SharedListeners = Arc<Mutex<Listeners>>;

impl Listeners {
  fn admit(&mut self, name: &str, uid: u32) {
    self.admitted.insert(name.to_string(), uid);
  }

  /// `uid` started the connection the state describes from now on.
  fn own(&mut self, uid: u32) {
    self.owner = Some(uid);
  }

  fn remove(&mut self, name: &str) {
    self.admitted.remove(name);
  }

  /// The receivers of `VpnStateChanged`: the owner's admitted callers, none
  /// before anyone started a connection.
  fn recipients(&self) -> Vec<String> {
    self
      .admitted
      .iter()
      .filter(|(_, uid)| Some(**uid) == self.owner)
      .map(|(name, _)| name.clone())
      .collect()
  }

  /// Whether a user other than `uid` has the connection up or starting
  /// (`busy`), or a probe running. Either can keep a PKCS#11 token unlocked
  /// for the whole process, so two users never overlap.
  fn used_by_other(&self, uid: u32, busy: bool) -> bool {
    (busy && self.owner.is_some_and(|owner| owner != uid)) || self.probing.keys().any(|&other| other != uid)
  }

  /// Whether `uid` may read the state: `uid` started the connection it
  /// describes, or is root.
  fn sees(&self, uid: u32) -> bool {
    uid == 0 || self.owner == Some(uid)
  }

  /// Whether `uid` may act on the connection: none is up or starting, or
  /// `uid` [`sees`](Self::sees) it.
  fn controls(&self, uid: u32, busy: bool) -> bool {
    !busy || self.sees(uid)
  }
}

/// A probe counted in [`Listeners::probing`] until it drops, with the
/// probe's thread: [`crate::auth_flow::probe`] takes it, so the call cannot
/// keep it.
pub(crate) struct Probing {
  listeners: SharedListeners,
  uid: u32,
}

impl Drop for Probing {
  fn drop(&mut self) {
    let mut listeners = self.listeners.lock().unwrap();
    if let Some(count) = listeners.probing.get_mut(&self.uid) {
      *count -= 1;
      if *count == 0 {
        listeners.probing.remove(&self.uid);
      }
    }
  }
}

/// The refusal of `what` from `caller` while another user uses the VPN.
fn in_use(caller: Caller, what: &str) -> zbus::fdo::Error {
  warn!(
    "refused {what} from uid {} while another user's connection or probe is in progress",
    caller.uid
  );
  zbus::fdo::Error::Failed("Another user is using the VPN. Try again once their connection has ended.".into())
}

/// How callers are admitted, fixed at startup by the bus the service runs on.
enum Gate {
  /// System bus: polkit authorises the caller.
  Polkit,
  /// `GP_DBUS_SESSION` development mode: no polkit on the session bus.
  Session,
  /// Tests: admit as this uid, or refuse.
  #[cfg(test)]
  Fixed(Option<u32>),
  /// Tests: answer as `Fixed` once notified, like a polkit prompt.
  #[cfg(test)]
  Prompt(Arc<Notify>, Option<u32>),
}

impl Gate {
  /// Admit the caller of a method that acts as root, identified by the Unix
  /// uid the bus reports for its connection, or refuse it.
  async fn admit(&self, header: &Header<'_>) -> zbus::fdo::Result<Caller> {
    let denied = || zbus::fdo::Error::AccessDenied("not authorised to manage the VPN".into());
    #[cfg(test)]
    match self {
      Gate::Fixed(uid) => return uid.map(|uid| Caller { uid }).ok_or_else(denied),
      Gate::Prompt(answered, uid) => {
        answered.notified().await;
        return uid.map(|uid| Caller { uid }).ok_or_else(denied);
      }
      _ => {}
    }
    let conn = self.bus().await.map_err(|err| {
      warn!("cannot reach the bus to check the caller: {err}");
      denied()
    })?;
    if matches!(self, Gate::Polkit) && !polkit_authorized(conn, header).await {
      return Err(denied());
    }
    let sender = header.sender().ok_or_else(denied)?;
    let uid = zbus::fdo::DBusProxy::new(conn)
      .await?
      .get_connection_unix_user(sender.clone().into())
      .await
      .map_err(|err| {
        warn!("cannot determine the uid of {sender}: {err}");
        denied()
      })?;
    Ok(Caller { uid })
  }

  /// One shared connection for the caller checks, on the bus the service is
  /// on; opening one per call was wasteful on a hot path.
  async fn bus(&self) -> zbus::Result<&'static zbus::Connection> {
    static BUS: OnceCell<zbus::Connection> = OnceCell::const_new();
    BUS
      .get_or_try_init(|| async move {
        match self {
          Gate::Session => zbus::Connection::session().await,
          _ => zbus::Connection::system().await,
        }
      })
      .await
  }
}

async fn polkit_authorized(conn: &zbus::Connection, header: &Header<'_>) -> bool {
  let Ok(authority) = AuthorityProxy::new(conn).await else {
    return false;
  };
  let Ok(subject) = Subject::new_for_message_header(header) else {
    return false;
  };
  match authority
    .check_authorization(
      &subject,
      POLKIT_ACTION,
      &HashMap::new(),
      CheckAuthorizationFlags::AllowUserInteraction.into(),
      "",
    )
    .await
  {
    Ok(result) => result.is_authorized,
    Err(err) => {
      warn!("polkit check failed: {err}");
      false
    }
  }
}

/// The JSON `VpnStateChanged` and `Status` carry.
fn state_json(state: &VpnState) -> String {
  serde_json::to_string(state).unwrap_or_else(|_| "null".into())
}

fn parse<T: DeserializeOwned>(request: &str, kind: &str) -> zbus::fdo::Result<T> {
  serde_json::from_str(request).map_err(|e| zbus::fdo::Error::InvalidArgs(format!("invalid {kind}: {e}")))
}

/// The caller gets the rejection's message; the cause, which can name what
/// root sees, stays in the service log.
fn rejected(caller: Caller, err: Rejection) -> zbus::fdo::Error {
  warn!("rejected a request from uid {}: {}", caller.uid, err.logged());
  zbus::fdo::Error::InvalidArgs(err.to_string())
}

struct GpService {
  req_tx: mpsc::Sender<ServiceRequest>,
  vpn_state_rx: watch::Receiver<VpnState>,
  vpn: Arc<VpnTaskContext>,
  controller: Controller,
  listeners: SharedListeners,
  activity: Arc<Activity>,
  gate: Gate,
  /// The parked interactive-MFA oneshot the connect pipeline is waiting on;
  /// `submit_mfa` resolves it with the entered code.
  mfa_slot: crate::auth_flow::MfaSlot,
  /// The parked gateway-selection oneshot the portal connect pipeline is
  /// waiting on; `select_gateway` resolves it with the chosen address.
  gw_slot: crate::auth_flow::GatewaySlot,
  /// zbus runs interface methods on its own executor, which is not a tokio
  /// runtime — so `reqwest`-based work (prelogin) must be spawned onto tokio.
  tokio: tokio::runtime::Handle,
}

impl GpService {
  /// Admit the caller through the [`Gate`] and add it to the [`Listeners`].
  /// The check keeps the service up while polkit decides (see
  /// [`PROMPT_WAIT`]); once admitted, the call counts as activity until the
  /// returned guard drops. A service that is exiting refuses it.
  async fn admit(&self, header: &Header<'_>) -> zbus::fdo::Result<(Caller, Active)> {
    let checking = self.activity.check();
    let caller = self.gate.admit(header).await?;
    let active = self
      .activity
      .begin()
      .ok_or_else(|| zbus::fdo::Error::Failed("gpservice is restarting; try again".into()))?;
    drop(checking);
    if let Some(sender) = header.sender() {
      self.listeners.lock().unwrap().admit(sender, caller.uid);
    }
    Ok((caller, active))
  }

  /// Take the connection the caller asks for: its GUI becomes the controller,
  /// which the watchdog drops the tunnel for if that process dies without
  /// disconnecting (a frontend crash), its user the owner, whose callers
  /// receive the state, and the connect counts as starting. Refused while
  /// another user uses the VPN ([`Listeners::used_by_other`]), which keeps
  /// that user's connection and state.
  fn claim(&self, header: &Header<'_>, caller: Caller) -> zbus::fdo::Result<Starting> {
    let mut listeners = self.listeners.lock().unwrap();
    if listeners.used_by_other(caller.uid, self.vpn.busy()) {
      return Err(in_use(caller, "a connect"));
    }
    listeners.own(caller.uid);
    if let Some(sender) = header.sender() {
      *self.controller.lock().unwrap() = Some(sender.to_string());
    }
    Ok(self.vpn.starting())
  }

  /// Count a probe from `caller` until the returned guard drops. Refused
  /// while another user uses the VPN ([`Listeners::used_by_other`]).
  fn start_probe(&self, caller: Caller) -> zbus::fdo::Result<Probing> {
    let mut listeners = self.listeners.lock().unwrap();
    if listeners.used_by_other(caller.uid, self.vpn.busy()) {
      return Err(in_use(caller, "a probe"));
    }
    *listeners.probing.entry(caller.uid).or_default() += 1;
    Ok(Probing {
      listeners: Arc::clone(&self.listeners),
      uid: caller.uid,
    })
  }

  /// Refuse `what` from `caller` unless it controls the connection
  /// ([`Listeners::controls`]).
  fn check_control(&self, caller: Caller, what: &str) -> zbus::fdo::Result<()> {
    if self.listeners.lock().unwrap().controls(caller.uid, self.vpn.busy()) {
      Ok(())
    } else {
      Err(in_use(caller, what))
    }
  }

  /// Vet a request on tokio's blocking pool: the checks open caller paths,
  /// which can stall (e.g. on a FUSE mount the caller serves), and must not
  /// hold up the bus.
  async fn vet<T: Send + 'static>(
    &self,
    caller: Caller,
    vet: impl FnOnce() -> Result<T, Rejection> + Send + 'static,
  ) -> zbus::fdo::Result<T> {
    self
      .tokio
      .spawn_blocking(vet)
      .await
      .map_err(|e| zbus::fdo::Error::Failed(format!("request check failed: {e}")))?
      .map_err(|err| rejected(caller, err))
  }

  async fn send(&self, req: ServiceRequest) -> zbus::fdo::Result<()> {
    self
      .req_tx
      .send(req)
      .await
      .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
  }
}

#[zbus::interface(name = "io.github.techneut92.GPService1")]
impl GpService {
  /// Start a connection. `request` is the JSON `ConnectRequest` ({info, args}).
  async fn connect(&self, #[zbus(header)] header: Header<'_>, request: String) -> zbus::fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    let req: ConnectRequest = parse(&request, "ConnectRequest")?;
    let (req, vetted) = self.vet(caller, move || Vetted::connect(req, caller)).await?;
    let starting = self.claim(&header, caller)?;
    self
      .send(ServiceRequest::Connect(Box::new(req), vetted, starting))
      .await
  }

  async fn disconnect(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    self.check_control(caller, "a disconnect")?;
    // Explicit disconnect: stop watching the caller.
    *self.controller.lock().unwrap() = None;
    self.send(ServiceRequest::Disconnect).await
  }

  /// v3 handoff: run prelogin and return the required auth as a JSON
  /// `ProbeReply`. The prelogin runs as root with the caller's credentials,
  /// so it is gated and vetted like a connect, and refused like one while
  /// another user uses the VPN. The caller counts as probing until the
  /// probe's thread ends, which a blocking token call can delay past the
  /// reply.
  async fn probe(&self, #[zbus(header)] header: Header<'_>, request: String) -> zbus::fdo::Result<String> {
    let (caller, _active) = self.admit(&header).await?;
    let probing = self.start_probe(caller)?;
    let req: ProbeRequest = parse(&request, "ProbeRequest")?;
    let (req, vetted) = self
      .vet(caller, move || Vetted::probe(&req, caller).map(|vetted| (req, vetted)))
      .await?;
    // Wait on the tokio runtime, whose timer the probe's time limit needs; the
    // zbus executor has none.
    let reply = self
      .tokio
      .spawn(crate::auth_flow::probe(req, vetted, probing))
      .await
      .map_err(|e| zbus::fdo::Error::Failed(format!("probe task failed: {e}")))?;
    serde_json::to_string(&reply).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
  }

  /// v3 handoff: authenticate with a captured credential and start the tunnel.
  /// `request` is the JSON `ConnectAuthRequest`. Progress arrives via
  /// `VpnStateChanged`, exactly like `connect`.
  async fn connect_auth(&self, #[zbus(header)] header: Header<'_>, request: String) -> zbus::fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    let req: ConnectAuthRequest = parse(&request, "ConnectAuthRequest")?;
    let (req, vetted) = self
      .vet(caller, move || {
        Vetted::connect_auth(&req, caller).map(|vetted| (req, vetted))
      })
      .await?;
    let starting = self.claim(&header, caller)?;
    self
      .send(ServiceRequest::ConnectAuth(Box::new(req), vetted, starting))
      .await
  }

  /// Answer an interactive MFA challenge with the one-time code. Resolves the
  /// oneshot the connect pipeline parked while emitting `MfaChallenge`; the
  /// backend then resubmits the gateway login with the code.
  async fn submit_mfa(&self, #[zbus(header)] header: Header<'_>, code: String) -> zbus::fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    self.check_control(caller, "an MFA code")?;
    if let Some(tx) = self.mfa_slot.lock().unwrap().take() {
      let _ = tx.send(Some(code));
    }
    Ok(())
  }

  /// Answer a `GatewaySelect` prompt with the chosen gateway's address (the
  /// `server` field of one of the offered gateways). Resolves the oneshot the
  /// portal connect pipeline parked; the backend then logs into that gateway
  /// and continues.
  async fn select_gateway(&self, #[zbus(header)] header: Header<'_>, gateway: String) -> zbus::fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    self.check_control(caller, "a gateway choice")?;
    guard::plain("chosen gateway", &gateway).map_err(|err| rejected(caller, err))?;
    if let Some(tx) = self.gw_slot.lock().unwrap().take() {
      let _ = tx.send(Some(gateway));
    }
    Ok(())
  }

  /// Re-request the MFA challenge. GP code challenges come from the user's
  /// authenticator, so there is nothing to re-send server-side yet — this is a
  /// no-op placeholder so the GUI's "resend" affordance has an endpoint.
  async fn resend_mfa(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<()> {
    let (caller, _active) = self.admit(&header).await?;
    self.check_control(caller, "an MFA resend")
  }

  /// Current VPN state as JSON (mirrors the `VpnStateChanged` payload). A
  /// caller who does not [`see`](Listeners::sees) it gets the disconnected
  /// state, with none of another user's details.
  async fn status(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<String> {
    let (caller, _active) = self.admit(&header).await?;
    let state = if self.listeners.lock().unwrap().sees(caller.uid) {
      self.vpn_state_rx.borrow().clone()
    } else {
      VpnState::disconnected()
    };
    Ok(state_json(&state))
  }

  /// For the package upgrade hook (`gpservice --stop-idle`), root only: exit
  /// now if nothing uses the service, and tell whether it does. Not a call
  /// of its own: it neither counts as activity nor receives state.
  async fn stop_if_idle(&self, #[zbus(header)] header: Header<'_>) -> zbus::fdo::Result<bool> {
    if self.gate.admit(&header).await?.uid != 0 {
      return Err(zbus::fdo::Error::AccessDenied("only root may stop the service".into()));
    }
    let stopping = self
      .activity
      .close_if(|calls| unused(calls.quiet_for(), &self.vpn_state_rx.borrow(), self.vpn.busy()));
    if stopping {
      info!("Nothing uses the service; stopping it for an upgrade");
    }
    Ok(stopping)
  }

  #[zbus(signal)]
  async fn vpn_state_changed(emitter: &SignalEmitter<'_>, state: String) -> zbus::Result<()>;
}

/// Claim the bus name, serve the object, and send `VpnStateChanged` to the
/// [`Listeners::recipients`] on every state change. Runs until `vpn_state_rx`
/// closes.
/// Uses the **session** bus when `GP_DBUS_SESSION` is set (for development),
/// otherwise the **system** bus.
pub async fn run(
  req_tx: mpsc::Sender<ServiceRequest>,
  mut vpn_state_rx: watch::Receiver<VpnState>,
  shutdown_tx: mpsc::Sender<()>,
  mfa_slot: crate::auth_flow::MfaSlot,
  gw_slot: crate::auth_flow::GatewaySlot,
  vpn: Arc<VpnTaskContext>,
) -> anyhow::Result<()> {
  // Read once, at startup: the connect path later setenv()s GP_DNS_DOMAINS on
  // the connection thread, and glibc getenv is not safe against a concurrent
  // setenv that grows the environment.
  let session = std::env::var("GP_DBUS_SESSION").is_ok();
  let controller: Controller = Arc::new(Mutex::new(None));
  let listeners: SharedListeners = Default::default();
  let activity = Activity::new();
  let service = GpService {
    req_tx: req_tx.clone(),
    vpn_state_rx: vpn_state_rx.clone(),
    vpn: vpn.clone(),
    controller: controller.clone(),
    listeners: listeners.clone(),
    activity: activity.clone(),
    gate: if session { Gate::Session } else { Gate::Polkit },
    mfa_slot,
    gw_slot,
    tokio: tokio::runtime::Handle::current(),
  };

  let builder = if session {
    zbus::connection::Builder::session()?
  } else {
    zbus::connection::Builder::system()?
  };

  let conn = builder.name(BUS_NAME)?.serve_at(OBJ_PATH, service)?.build().await?;
  info!(
    "gpservice D-Bus interface ready on the {} bus: {BUS_NAME}",
    if session { "session" } else { "system" }
  );

  // Watchdog: this service is long-lived, so if the GUI that started the tunnel
  // vanishes from the bus (crash / kill — not a clean Disconnect) the tunnel
  // would otherwise stay up with no controlling frontend. Drop it — and then exit
  // — when that happens, mirroring the WS path's exit-on-client-loss policy.
  {
    let conn = conn.clone();
    let controller = controller.clone();
    let listeners = listeners.clone();
    let req_tx = req_tx.clone();
    let shutdown_tx = shutdown_tx.clone();
    tokio::spawn(async move {
      if let Err(e) = watch_controller(conn, controller, listeners, req_tx, shutdown_tx).await {
        warn!("D-Bus controller watchdog stopped: {e}");
      }
    });
  }

  {
    let vpn_state_rx = vpn_state_rx.clone();
    let is_idle = move |calls: &Calls| {
      let controlled = controller.lock().unwrap().is_some();
      idle(calls.idle_for(), controlled, &vpn_state_rx.borrow(), vpn.busy())
    };
    tokio::spawn(exit_when_closed(conn.clone(), activity, is_idle, shutdown_tx));
  }

  // Send VPN state changes to the admitted callers of the connection's user.
  let iface_ref = conn.object_server().interface::<_, GpService>(OBJ_PATH).await?;
  loop {
    if vpn_state_rx.changed().await.is_err() {
      break;
    }
    let state = state_json(&vpn_state_rx.borrow());
    let names = listeners.lock().unwrap().recipients();
    for name in names {
      let Ok(destination) = BusName::try_from(name.as_str()) else {
        continue;
      };
      let emitter = iface_ref.signal_emitter().clone().set_destination(destination);
      if let Err(e) = GpService::vpn_state_changed(&emitter, state.clone()).await {
        warn!("Failed to send VpnStateChanged to {name}: {e}");
      }
    }
  }

  Ok(())
}

/// Close the service once it is [`idle`], or once `StopIfIdle` closed it,
/// and exit. The bus name goes first, so a call from then on starts a new
/// instance (the installed binary) instead of reaching this one.
async fn exit_when_closed(
  conn: zbus::Connection,
  activity: Arc<Activity>,
  is_idle: impl Fn(&Calls) -> bool,
  shutdown_tx: mpsc::Sender<()>,
) {
  loop {
    tokio::select! {
      () = activity.closed.notified() => break,
      () = tokio::time::sleep(IDLE_CHECK) => {
        if activity.close_if(&is_idle) {
          info!("Idle for {IDLE_EXIT:?}; shutting the service down");
          break;
        }
      }
    }
  }
  if let Err(err) = conn.release_name(BUS_NAME).await {
    warn!("cannot release {BUS_NAME}: {err}");
  }
  let _ = shutdown_tx.send(()).await;
}

/// Watch the bus for the controlling GUI disappearing. When the tracked unique
/// name loses its owner (the GUI process died), disconnect the tunnel and then
/// exit the service — mirroring the WS path's exit-on-client-loss policy. The
/// D-Bus `.service` re-activates a fresh `gpservice` on the next `Connect`, so
/// each GUI session gets a freshly-initialised PKCS#11 module, which avoids the
/// stale smart-card handle that made reconnects fail ("data not available").
/// An explicit `Disconnect()` call does NOT come through here, so it keeps the
/// service alive for the next `Connect` as before.
async fn watch_controller(
  conn: zbus::Connection,
  controller: Controller,
  listeners: SharedListeners,
  req_tx: mpsc::Sender<ServiceRequest>,
  shutdown_tx: mpsc::Sender<()>,
) -> anyhow::Result<()> {
  let dbus = zbus::fdo::DBusProxy::new(&conn).await?;
  let mut changes = dbus.receive_name_owner_changed().await?;
  while let Some(signal) = changes.next().await {
    let Ok(args) = signal.args() else {
      continue;
    };
    // A name that gained an owner isn't a disconnect; only releases matter.
    if args.new_owner().is_some() {
      continue;
    }
    let gone = args.name().to_string();
    listeners.lock().unwrap().remove(&gone);
    let is_controller = controller.lock().unwrap().as_deref() == Some(gone.as_str());
    if is_controller {
      info!("Controlling GUI {gone} left the bus; disconnecting the tunnel");
      let _ = req_tx.send(ServiceRequest::Disconnect).await;
      *controller.lock().unwrap() = None;
      // Brief grace: let the disconnect's openconnect/vpnc teardown run, and let
      // a fast GUI relaunch re-claim (a new Connect sets `controller` again)
      // before we exit — same shape as the WS wrapper's post-disconnect grace.
      tokio::time::sleep(std::time::Duration::from_secs(2)).await;
      if controller.lock().unwrap().is_some() {
        continue; // a new GUI reconnected within the grace period
      }
      info!("No controlling GUI; shutting the service down");
      let _ = shutdown_tx.send(()).await;
      break;
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use gp_protocol::v5::{AuthCredential, ConnectInfo, ConnectedInfo, Gateway, ProbeReply};
  use gpapi::gateway::{Gateway as PortalGateway, PriorityRule};
  use openconnect::{VpnSessionInfo, VpnSessionWarning};
  use zbus::message::Message;

  use super::*;
  use crate::auth_flow::{ProbeSlots, probe_within};
  use crate::compat_v5;
  use crate::vpn_task::connected_details;

  const UID: u32 = 4242;
  const SENDER: &str = ":1.42";

  fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
      .worker_threads(1)
      .enable_all()
      .build()
      .unwrap()
      .block_on(future)
  }

  fn service(gate: Gate) -> (GpService, mpsc::Receiver<ServiceRequest>) {
    service_in(gate, VpnState::disconnected())
  }

  fn service_in(gate: Gate, state: VpnState) -> (GpService, mpsc::Receiver<ServiceRequest>) {
    service_on(gate, watch::channel(state).0)
  }

  fn service_on(gate: Gate, vpn_state_tx: watch::Sender<VpnState>) -> (GpService, mpsc::Receiver<ServiceRequest>) {
    let (req_tx, req_rx) = mpsc::channel(4);
    let service = GpService {
      req_tx,
      vpn_state_rx: vpn_state_tx.subscribe(),
      vpn: Arc::new(VpnTaskContext::new(vpn_state_tx)),
      controller: Default::default(),
      listeners: Default::default(),
      activity: Activity::new(),
      gate,
      mfa_slot: Default::default(),
      gw_slot: Default::default(),
      tokio: tokio::runtime::Handle::current(),
    };
    (service, req_rx)
  }

  fn call(method: &str) -> Message {
    Message::method_call(OBJ_PATH, method)
      .unwrap()
      .sender(SENDER)
      .unwrap()
      .build(&())
      .unwrap()
  }

  fn probe_json(certificate: &str) -> String {
    serde_json::to_string(&ProbeRequest {
      server: "vpn.example.com".to_string(),
      as_gateway: true,
      certificate: Some(certificate.to_string()),
      sslkey: None,
      key_password: None,
      ignore_tls_errors: false,
      os: None,
      os_version: None,
      user_agent: None,
    })
    .unwrap()
  }

  fn connect_request(build: impl FnOnce(ConnectRequest) -> ConnectRequest) -> ConnectRequest {
    let gateway = Gateway::new("gw".to_string(), "vpn.example.com".to_string());
    let info = ConnectInfo::new("vpn.example.com".to_string(), gateway.clone(), vec![gateway]);
    build(ConnectRequest::new(info, "authcookie=x".to_string()))
  }

  fn connect_auth_json() -> String {
    serde_json::to_string(&ConnectAuthRequest {
      server: "vpn.example.com".to_string(),
      credential: AuthCredential::CertOnly,
      as_gateway: true,
      certificate: None,
      sslkey: None,
      key_password: None,
      ignore_tls_errors: false,
      os: None,
      os_version: None,
      user_agent: None,
      args: connect_request(|req| req).args().clone(),
    })
    .unwrap()
  }

  fn is_denied<T>(result: zbus::fdo::Result<T>) -> bool {
    matches!(result, Err(zbus::fdo::Error::AccessDenied(_)))
  }

  /// Pretend no admitted call came for `quiet`.
  fn quiet(activity: &Activity, quiet: Duration) {
    activity.calls.lock().unwrap().last = Instant::now() - quiet;
  }

  fn quiet_for(activity: &Activity) -> Option<Duration> {
    activity.calls.lock().unwrap().quiet_for()
  }

  #[test]
  fn probe_requires_authorization() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(None));
      let msg = call("Probe");
      assert!(is_denied(service.probe(msg.header(), probe_json("/nonexistent")).await));
    });
  }

  #[test]
  fn authorised_probe_vets_its_certificate() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(Some(UID)));
      let msg = call("Probe");
      let result = service.probe(msg.header(), probe_json("/nonexistent/cert.pem")).await;
      assert!(matches!(result, Err(zbus::fdo::Error::InvalidArgs(_))));
    });
  }

  #[test]
  fn every_method_requires_authorization() {
    block_on(async {
      let (service, mut rx) = service(Gate::Fixed(None));
      let connect = serde_json::to_string(&connect_request(|req| req)).unwrap();
      let msg = call("Any");
      assert!(is_denied(service.connect(msg.header(), connect).await));
      assert!(is_denied(service.connect_auth(msg.header(), connect_auth_json()).await));
      assert!(is_denied(service.disconnect(msg.header()).await));
      assert!(is_denied(service.submit_mfa(msg.header(), "123456".to_string()).await));
      assert!(is_denied(service.select_gateway(msg.header(), "gw".to_string()).await));
      assert!(is_denied(service.resend_mfa(msg.header()).await));
      assert!(is_denied(service.status(msg.header()).await));
      assert!(is_denied(service.stop_if_idle(msg.header()).await));
      assert!(rx.try_recv().is_err());
      assert!(service.controller.lock().unwrap().is_none());
      assert!(service.listeners.lock().unwrap().admitted.is_empty());
    });
  }

  #[test]
  fn refused_calls_do_not_keep_the_service_up() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(None));
      quiet(&service.activity, IDLE_EXIT);
      let msg = call("Status");
      assert!(is_denied(service.status(msg.header()).await));
      assert!(quiet_for(&service.activity).is_some_and(|quiet| quiet >= IDLE_EXIT));
    });
  }

  fn exits_when_idle(activity: &Activity) -> bool {
    activity.close_if(|calls| idle(calls.idle_for(), false, &VpnState::disconnected(), false))
  }

  #[test]
  fn an_undecided_check_holds_the_idle_exit_off_for_a_while() {
    block_on(async {
      let answered = Arc::new(Notify::new());
      let (service, _rx) = service(Gate::Prompt(Arc::clone(&answered), Some(UID)));
      quiet(&service.activity, IDLE_EXIT);
      let msg = call("Status");
      let prompt = async {
        tokio::task::yield_now().await;
        let held = !exits_when_idle(&service.activity);
        answered.notify_one();
        held
      };
      let (status, held) = tokio::join!(service.status(msg.header()), prompt);
      assert!(held, "the service exited during the prompt");
      assert!(status.is_ok(), "{status:?}");
      assert!(quiet_for(&service.activity).is_some_and(|quiet| quiet < IDLE_EXIT));
    });
  }

  #[test]
  fn an_undecided_check_does_not_hold_the_idle_exit_off_for_good() {
    let activity = Activity::new();
    let checking = activity.check();
    quiet(&activity, IDLE_EXIT + PROMPT_WAIT - Duration::from_secs(1));
    assert!(!exits_when_idle(&activity));
    quiet(&activity, IDLE_EXIT + PROMPT_WAIT);
    assert!(exits_when_idle(&activity));
    drop(checking);
  }

  #[test]
  fn admitted_calls_count_as_activity_until_they_return() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(Some(UID)));
      quiet(&service.activity, IDLE_EXIT);
      let msg = call("Status");
      let (_, active) = service.admit(&msg.header()).await.unwrap();
      assert_eq!(quiet_for(&service.activity), None);
      drop(active);
      assert!(quiet_for(&service.activity).is_some_and(|quiet| quiet < IDLE_EXIT));
    });
  }

  #[test]
  fn closing_needs_no_call_in_flight_and_then_admits_none() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(Some(UID)));
      let msg = call("Status");
      let (_, active) = service.admit(&msg.header()).await.unwrap();
      assert!(!service.activity.close_if(|calls| calls.quiet_for().is_some()));
      drop(active);
      assert!(service.activity.close_if(|calls| calls.quiet_for().is_some()));
      assert!(!service.activity.close_if(|_| true), "closed twice");

      service.listeners.lock().unwrap().remove(SENDER);
      let refused = service.status(msg.header()).await;
      assert!(matches!(refused, Err(zbus::fdo::Error::Failed(_))), "{refused:?}");
      assert!(service.listeners.lock().unwrap().admitted.is_empty());
    });
  }

  #[test]
  fn stop_if_idle_is_for_root_only() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(Some(UID)));
      let msg = call(STOP_IF_IDLE);
      assert!(is_denied(service.stop_if_idle(msg.header()).await));
      assert!(service.status(msg.header()).await.is_ok(), "the service closed");
    });
  }

  #[test]
  fn stop_if_idle_waits_for_a_connect_that_is_signing_in() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(Some(0)));
      let msg = call(STOP_IF_IDLE);
      let signing_in = service.vpn.starting();
      assert!(!service.stop_if_idle(msg.header()).await.unwrap());
      drop(signing_in);
      assert!(service.stop_if_idle(msg.header()).await.unwrap());
      assert!(
        service.status(msg.header()).await.is_err(),
        "the closed service took a call"
      );
    });
  }

  #[test]
  fn state_changes_go_only_to_the_callers_of_the_connections_user() {
    let mut listeners = Listeners::default();
    listeners.admit(":1.1", 1000);
    listeners.admit(":1.2", 1000);
    listeners.admit(":1.3", 1001);
    let sorted = |listeners: &Listeners| {
      let mut names = listeners.recipients();
      names.sort();
      names
    };

    assert!(sorted(&listeners).is_empty());
    listeners.own(1000);
    assert_eq!(sorted(&listeners), [":1.1", ":1.2"]);
    listeners.own(1001);
    assert_eq!(sorted(&listeners), [":1.3"]);
    listeners.remove(":1.3");
    assert!(sorted(&listeners).is_empty());
  }

  fn sorted_recipients(service: &GpService) -> Vec<String> {
    let mut names = service.listeners.lock().unwrap().recipients();
    names.sort();
    names
  }

  /// A connection of user `UID + 1`, starting until the guard drops.
  fn others_connection(service: &GpService) -> Starting {
    let owner = ":1.7";
    service.listeners.lock().unwrap().admit(owner, UID + 1);
    service.listeners.lock().unwrap().own(UID + 1);
    *service.controller.lock().unwrap() = Some(owner.to_string());
    service.vpn.starting()
  }

  fn is_in_use<T: std::fmt::Debug>(result: zbus::fdo::Result<T>) -> bool {
    matches!(&result, Err(zbus::fdo::Error::Failed(message)) if message.contains("Another user"))
  }

  #[test]
  fn another_users_probe_is_refused_while_a_connection_is_busy() {
    block_on(async {
      let (mut service, _rx) = service(Gate::Fixed(Some(UID)));
      let _starting = others_connection(&service);
      let msg = call("Probe");
      let smart_card = probe_json("pkcs11:manufacturer=piv_II;id=%01;type=cert?pin-value=0");
      assert!(is_in_use(service.probe(msg.header(), smart_card).await));
      assert!(service.listeners.lock().unwrap().probing.is_empty());

      service.gate = Gate::Fixed(Some(UID + 1));
      let own = service.probe(msg.header(), probe_json("/nonexistent/cert.pem")).await;
      assert!(matches!(own, Err(zbus::fdo::Error::InvalidArgs(_))), "{own:?}");
      assert!(service.listeners.lock().unwrap().probing.is_empty());
    });
  }

  #[test]
  fn another_users_connect_and_probe_wait_for_a_running_probe() {
    block_on(async {
      let (service, mut rx) = service(Gate::Fixed(Some(UID)));
      let probing = service.start_probe(Caller { uid: UID + 1 }).unwrap();
      let msg = call("Any");
      let connect = || serde_json::to_string(&connect_request(|req| req)).unwrap();

      assert!(is_in_use(service.connect(msg.header(), connect()).await));
      assert!(is_in_use(service.connect_auth(msg.header(), connect_auth_json()).await));
      assert!(is_in_use(service.probe(msg.header(), probe_json("/nonexistent")).await));
      assert!(
        service.start_probe(Caller { uid: UID + 1 }).is_ok(),
        "the same user's probe"
      );
      assert!(rx.try_recv().is_err());
      assert_eq!(service.listeners.lock().unwrap().owner, None);

      drop(probing);
      service.connect(msg.header(), connect()).await.unwrap();
      assert!(matches!(rx.try_recv(), Ok(ServiceRequest::Connect(..))));
    });
  }

  #[test]
  fn a_probe_stuck_past_its_reply_keeps_other_users_out_until_its_thread_ends() {
    static SLOTS: ProbeSlots = ProbeSlots::new(1);
    block_on(async {
      let (service, mut rx) = service(Gate::Fixed(Some(UID)));
      let probing = service.start_probe(Caller { uid: UID + 1 }).unwrap();
      let (release, stuck) = std::sync::mpsc::channel::<()>();
      // Like a C_Login on a hung pcscd, with the token logged in.
      let blocked = move || async move {
        let _ = stuck.recv();
        ProbeReply::Error {
          message: "released".to_string(),
          cert_needed: false,
        }
      };
      let reply = probe_within(&SLOTS, Duration::from_millis(100), "vpn.example.com", probing, blocked).await;
      assert!(
        matches!(&reply, ProbeReply::Error { message, .. } if message.contains("did not finish")),
        "{reply:?}"
      );

      let msg = call("Any");
      let connect = || serde_json::to_string(&connect_request(|req| req)).unwrap();
      assert!(is_in_use(service.connect(msg.header(), connect()).await));
      assert!(is_in_use(service.probe(msg.header(), probe_json("/nonexistent")).await));
      assert!(rx.try_recv().is_err());

      drop(release);
      let deadline = Instant::now() + Duration::from_secs(5);
      while !service.listeners.lock().unwrap().probing.is_empty() {
        assert!(Instant::now() < deadline, "the ended probe kept other users out");
        tokio::time::sleep(Duration::from_millis(10)).await;
      }
      service.connect(msg.header(), connect()).await.unwrap();
      assert!(matches!(rx.try_recv(), Ok(ServiceRequest::Connect(..))));
    });
  }

  #[test]
  fn a_gateway_choice_with_a_control_character_is_refused() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(Some(UID)));
      let (gw_tx, mut gw_rx) = tokio::sync::oneshot::channel();
      *service.gw_slot.lock().unwrap() = Some(gw_tx);
      let msg = call("SelectGateway");
      let forged = "gw\n[2026-12-02T10:00:00Z INFO  gpservice::vpn_task] VPN disconnected";

      let refused = service.select_gateway(msg.header(), forged.to_string()).await;
      assert!(matches!(refused, Err(zbus::fdo::Error::InvalidArgs(_))), "{refused:?}");
      assert!(gw_rx.try_recv().is_err() && service.gw_slot.lock().unwrap().is_some());
      service.select_gateway(msg.header(), "gw".to_string()).await.unwrap();
      assert_eq!(gw_rx.try_recv().unwrap().as_deref(), Some("gw"));
    });
  }

  #[test]
  fn only_the_owner_and_root_act_on_a_busy_connection() {
    block_on(async {
      let (mut service, mut rx) = service(Gate::Fixed(Some(UID)));
      let starting = others_connection(&service);
      let (mfa_tx, mut mfa_rx) = tokio::sync::oneshot::channel();
      *service.mfa_slot.lock().unwrap() = Some(mfa_tx);
      let msg = call("Any");

      assert!(is_in_use(service.disconnect(msg.header()).await));
      assert!(is_in_use(service.submit_mfa(msg.header(), "123456".to_string()).await));
      assert!(is_in_use(service.select_gateway(msg.header(), "gw".to_string()).await));
      assert!(is_in_use(service.resend_mfa(msg.header()).await));
      assert!(rx.try_recv().is_err());
      assert!(mfa_rx.try_recv().is_err() && service.mfa_slot.lock().unwrap().is_some());
      assert!(service.controller.lock().unwrap().is_some());

      for uid in [UID + 1, 0] {
        service.gate = Gate::Fixed(Some(uid));
        service.resend_mfa(msg.header()).await.unwrap();
      }
      service.submit_mfa(msg.header(), "123456".to_string()).await.unwrap();
      assert_eq!(mfa_rx.try_recv().unwrap().as_deref(), Some("123456"));
      service.disconnect(msg.header()).await.unwrap();
      assert!(matches!(rx.try_recv(), Ok(ServiceRequest::Disconnect)));

      drop(starting);
      service.gate = Gate::Fixed(Some(UID));
      service.disconnect(msg.header()).await.unwrap();
    });
  }

  #[test]
  fn status_shows_a_connection_only_to_its_user_and_root() {
    block_on(async {
      let connected = VpnState::Connected(Box::new(ConnectedInfo::new(
        connect_request(|req| req).info().clone(),
        None,
      )));
      let (mut service, _rx) = service_in(Gate::Fixed(Some(UID)), connected.clone());
      let starting = others_connection(&service);
      let msg = call("Status");
      let json = |state: &VpnState| serde_json::to_string(state).unwrap();

      assert_eq!(
        service.status(msg.header()).await.unwrap(),
        json(&VpnState::disconnected())
      );
      for uid in [UID + 1, 0] {
        service.gate = Gate::Fixed(Some(uid));
        assert_eq!(service.status(msg.header()).await.unwrap(), json(&connected));
      }
      drop(starting);
      service.gate = Gate::Fixed(Some(UID));
      assert_eq!(
        service.status(msg.header()).await.unwrap(),
        json(&VpnState::disconnected())
      );
    });
  }

  #[test]
  fn another_users_connect_is_refused_while_a_connection_is_busy() {
    block_on(async {
      let (service, mut rx) = service(Gate::Fixed(Some(UID)));
      let signing_in = others_connection(&service);
      let owner = ":1.7";
      let msg = call("ConnectAuth");
      let connect = || serde_json::to_string(&connect_request(|req| req)).unwrap();

      assert!(is_in_use(service.connect_auth(msg.header(), connect_auth_json()).await));
      assert!(is_in_use(service.connect(msg.header(), connect()).await));
      assert_eq!(sorted_recipients(&service), [owner]);
      assert_eq!(service.controller.lock().unwrap().as_deref(), Some(owner));
      assert!(rx.try_recv().is_err());

      drop(signing_in);
      service.connect(msg.header(), connect()).await.unwrap();
      assert_eq!(sorted_recipients(&service), [SENDER]);
      assert_eq!(service.controller.lock().unwrap().as_deref(), Some(SENDER));
    });
  }

  #[test]
  fn the_owners_own_connect_is_passed_on_while_a_connection_is_busy() {
    block_on(async {
      let (service, mut rx) = service(Gate::Fixed(Some(UID)));
      service.listeners.lock().unwrap().admit(":1.7", UID);
      service.listeners.lock().unwrap().own(UID);
      let _running = service.vpn.starting();
      let msg = call("ConnectAuth");
      service.connect_auth(msg.header(), connect_auth_json()).await.unwrap();
      assert!(matches!(rx.try_recv(), Ok(ServiceRequest::ConnectAuth(..))));
      assert_eq!(sorted_recipients(&service), [":1.42", ":1.7"]);
    });
  }

  #[test]
  fn connect_makes_its_user_the_receiver_of_state_changes() {
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(Some(UID)));
      service.listeners.lock().unwrap().admit(":1.7", UID + 1);
      let request = serde_json::to_string(&connect_request(|req| req)).unwrap();
      let msg = call("Connect");
      service.connect(msg.header(), request).await.unwrap();
      assert_eq!(service.listeners.lock().unwrap().recipients(), [SENDER]);
    });
  }

  #[test]
  fn idle_needs_quiet_no_controller_and_no_tunnel() {
    let down = VpnState::disconnected();
    let connecting = VpnState::Connecting(Box::new(connect_request(|req| req).info().clone()));
    assert!(idle(Some(IDLE_EXIT), false, &down, false));
    assert!(!idle(Some(IDLE_EXIT - Duration::from_secs(1)), false, &down, false));
    assert!(!idle(None, false, &down, false));
    assert!(!idle(Some(IDLE_EXIT), true, &down, false));
    assert!(!idle(Some(IDLE_EXIT), false, &connecting, false));
    assert!(!idle(Some(IDLE_EXIT), false, &down, true));
  }

  #[test]
  fn unused_needs_no_call_and_no_tunnel_but_no_quiet_period() {
    let down = VpnState::disconnected();
    let connecting = VpnState::Connecting(Box::new(connect_request(|req| req).info().clone()));
    assert!(unused(Some(Duration::ZERO), &down, false));
    assert!(!unused(None, &down, false));
    assert!(!unused(Some(Duration::ZERO), &connecting, false));
    assert!(!unused(Some(Duration::ZERO), &VpnState::Disconnecting, false));
    assert!(!unused(Some(Duration::ZERO), &down, true));
  }

  #[test]
  fn interface_constants_name_the_served_interface_and_method() {
    assert_eq!(
      <GpService as zbus::object_server::Interface>::name().as_str(),
      INTERFACE
    );
    block_on(async {
      let (service, _rx) = service(Gate::Fixed(None));
      let mut xml = String::new();
      zbus::object_server::Interface::introspect_to_writer(&service, &mut xml, 0);
      assert!(xml.contains(&format!("<method name=\"{STOP_IF_IDLE}\">")), "{xml}");
    });
  }

  #[test]
  fn connect_queues_the_vetted_request_with_the_callers_uid() {
    block_on(async {
      let (service, mut rx) = service(Gate::Fixed(Some(UID)));
      let request = serde_json::to_string(&connect_request(|req| req.with_hip(true).with_csd_uid(0))).unwrap();
      let msg = call("Connect");
      service.connect(msg.header(), request).await.unwrap();

      let Ok(ServiceRequest::Connect(req, vetted, starting)) = rx.try_recv() else {
        panic!("no Connect queued");
      };
      assert_eq!(vetted.uid, UID);
      assert_eq!(req.args().csd_uid(), UID);
      assert!(!vetted.ignore_tls_errors);
      assert_eq!(service.controller.lock().unwrap().as_deref(), Some(SENDER));
      assert!(service.vpn.busy(), "a queued connect does not keep the service busy");
      drop(starting);
      assert!(!service.vpn.busy());
    });
  }

  #[test]
  fn connect_with_a_nul_in_its_text_is_rejected() {
    block_on(async {
      let (service, mut rx) = service(Gate::Fixed(Some(UID)));
      let request = serde_json::to_string(&connect_request(|req| req.with_user_agent("x\0".to_string()))).unwrap();
      assert!(request.contains("\\u0000"), "{request}");
      let msg = call("Connect");
      let result = service.connect(msg.header(), request).await;
      assert!(matches!(result, Err(zbus::fdo::Error::InvalidArgs(_))), "{result:?}");
      assert!(rx.try_recv().is_err());
    });
  }

  #[test]
  fn rejected_connect_queues_nothing() {
    block_on(async {
      let (service, mut rx) = service(Gate::Fixed(Some(UID)));
      let request = connect_request(|req| req.with_vpnc_script("/tmp/script.sh".to_string()));
      let msg = call("Connect");
      let result = service
        .connect(msg.header(), serde_json::to_string(&request).unwrap())
        .await;
      let Err(zbus::fdo::Error::InvalidArgs(message)) = result else {
        panic!("not rejected: {result:?}");
      };
      assert!(!message.contains(&UID.to_string()), "cause in the reply: {message}");
      assert!(rx.try_recv().is_err());
      assert!(service.controller.lock().unwrap().is_none());
    });
  }

  const PORTAL: &str = "vpn.example.com";
  const PAST_EXPIRY: u32 = 1_700_000_000;

  /// The `VpnStateChanged` payloads and `Status` replies of one connect, in
  /// order.
  struct Recorded {
    changes: watch::Receiver<VpnState>,
    lines: Vec<String>,
  }

  impl Recorded {
    async fn status(&mut self, service: &GpService) {
      let msg = call("Status");
      let status = service.status(msg.header()).await.unwrap();
      self.lines.push(format!("Status {status}"));
    }

    async fn observe(&mut self, service: &GpService) {
      assert!(self.changes.has_changed().unwrap(), "no state change to record");
      let state = state_json(&self.changes.borrow_and_update());
      self.lines.push(format!("VpnStateChanged {state}"));
      self.status(service).await;
    }
  }

  fn portal_gateways() -> Vec<PortalGateway> {
    let rule = |name: &str, priority| PriorityRule {
      name: name.to_string(),
      priority,
    };
    vec![
      PortalGateway {
        name: "EU-West".to_string(),
        address: "gw1.example.com".to_string(),
        priority: 1,
        priority_rules: vec![rule("EU", 1), rule("Any", 5)],
      },
      PortalGateway {
        name: "US-East".to_string(),
        address: "gw2.example.com".to_string(),
        priority: 2,
        priority_rules: vec![rule("US", 1)],
      },
      PortalGateway {
        name: "Fallback".to_string(),
        address: "gw3.example.com:8443".to_string(),
        priority: u32::MAX,
        priority_rules: vec![],
      },
    ]
  }

  fn portal_sign_in() -> String {
    serde_json::to_string(&ConnectAuthRequest {
      server: PORTAL.to_string(),
      credential: AuthCredential::Saml {
        username: "user@example.com".to_string(),
        prelogin_cookie: None,
        portal_userauthcookie: Some("cookie".to_string()),
      },
      as_gateway: false,
      certificate: None,
      sslkey: None,
      key_password: None,
      ignore_tls_errors: false,
      os: None,
      os_version: None,
      user_agent: None,
      args: connect_request(|req| req).args().clone(),
    })
    .unwrap()
  }

  /// A portal sign-in with MFA, a gateway choice, a reconnect and a
  /// disconnect, as GP Client 1.6.1 drives it. The fixture holds what the
  /// 1.6.1 backend sent for it.
  #[test]
  fn a_portal_connect_sends_what_the_1_6_1_backend_sent() {
    block_on(async {
      let state_tx = watch::channel(VpnState::disconnected()).0;
      let (service, mut rx) = service_on(Gate::Fixed(Some(UID)), state_tx.clone());
      let mut recorded = Recorded {
        changes: state_tx.subscribe(),
        lines: Vec::new(),
      };
      recorded.status(&service).await;

      let msg = call("ConnectAuth");
      service.connect_auth(msg.header(), portal_sign_in()).await.unwrap();
      let Ok(ServiceRequest::ConnectAuth(_, _, signing_in)) = rx.try_recv() else {
        panic!("no ConnectAuth queued");
      };

      let mfa = service.vpn.mfa_prompter(service.mfa_slot.clone());
      let (code, ()) = tokio::join!(mfa.prompt("Enter the code from your token".to_string()), async {
        recorded.observe(&service).await;
        let msg = call("SubmitMfa");
        service.submit_mfa(msg.header(), "123456".to_string()).await.unwrap();
      });
      assert_eq!(code.as_deref(), Some("123456"));

      let gateways = portal_gateways();
      let picker = service.vpn.gateway_prompter(service.gw_slot.clone());
      let (chosen, ()) = tokio::join!(picker.prompt(PORTAL.to_string(), &gateways[0], &gateways), async {
        recorded.observe(&service).await;
        let msg = call("SelectGateway");
        service
          .select_gateway(msg.header(), gateways[1].address.clone())
          .await
          .unwrap();
      });
      assert_eq!(chosen.as_deref(), Some(gateways[1].address.as_str()));

      let info = compat_v5::connect_info(PORTAL.to_string(), &gateways[1], &gateways);
      state_tx.send(VpnState::Connecting(Box::new(info.clone()))).unwrap();
      recorded.observe(&service).await;
      let session = VpnSessionInfo {
        lifetime_secs: Some(43_200),
        user_expires: Some(PAST_EXPIRY),
        lifetime_warning: Some(VpnSessionWarning {
          prior_secs: 1_800,
          message: "Your session expires in 30 minutes".to_string(),
        }),
        tun_iface: Some("tun0".to_string()),
        ipv4: Some("10.0.0.2".to_string()),
        ipv6: Some("fd00::2".to_string()),
      };
      let connected = connected_details(&info, session, true);
      for state in [
        VpnState::Connected(connected.clone()),
        VpnState::Reconnecting(connected.clone()),
        VpnState::Connected(connected),
      ] {
        state_tx.send(state).unwrap();
        recorded.observe(&service).await;
      }

      let msg = call("Disconnect");
      service.disconnect(msg.header()).await.unwrap();
      for state in [VpnState::Disconnecting, VpnState::disconnected()] {
        state_tx.send(state).unwrap();
        recorded.observe(&service).await;
      }
      drop(signing_in);

      let text = recorded.lines.join("\n") + "\n";
      assert_eq!(text, include_str!("../testdata/v5_connect_scenario.txt"));
    });
  }
}
