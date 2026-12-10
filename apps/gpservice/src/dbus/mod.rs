//! The D-Bus front-end: `GPService1` (protocol 5, as 1.6.1 served it) and
//! `GPService2` (protocol 6) on one object, over one attempt state, one
//! controller slot and one authorization path (design 3.3).
//!
//! The service serves one user at a time, as 1.6.1 did: while a user's
//! attempt runs, only that user and root may end it or read its state, and
//! another user's sign-in or probe is refused, as it is while another user's
//! probe runs. State changes go only to the callers of the user who started
//! the attempt.

mod authz;
mod v5;
mod v6;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use futures::StreamExt;
use gp_protocol::{DisconnectReason, ServiceState, VpnState};
use log::{info, warn};
use tokio::sync::{Notify, broadcast, mpsc};
use zbus::message::Header;
use zbus::names::BusName;

use crate::attempt::{AttemptInput, Machine};
use crate::compat_v5;
use crate::guard::Caller;

pub(crate) use authz::Gate;

pub(crate) const BUS_NAME: &str = "io.github.techneut92.GPService";
pub(crate) const OBJ_PATH: &str = "/io/github/techneut92/GPService";
pub(crate) const INTERFACE_V5: &str = "io.github.techneut92.GPService1";
pub(crate) const INTERFACE_V6: &str = "io.github.techneut92.GPService2";
/// The method the package upgrade hook calls; not part of the client protocol.
pub(crate) const STOP_IF_IDLE: &str = "StopIfIdle";
/// How long the service stays up with no attempt, no controller and no
/// authorised calls. D-Bus starts it again on the next call, so an upgraded
/// binary takes over without a reboot.
const IDLE_EXIT: Duration = Duration::from_secs(60);
const IDLE_CHECK: Duration = Duration::from_secs(5);
/// How much longer than [`IDLE_EXIT`] a caller check still waiting on polkit,
/// such as an admin password prompt, keeps the service up. Counted from the
/// last admitted call, so unanswered prompts cannot keep it up for good.
const PROMPT_WAIT: Duration = Duration::from_secs(300);
const IN_USE: &str = "Another user is using the VPN. Try again once their connection has ended.";
const RESTARTING: &str = "gpservice is restarting; try again";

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

  fn calls(&self) -> MutexGuard<'_, Calls> {
    self.calls.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// Count a caller check as undecided until the returned guard drops.
  fn check(self: &Arc<Self>) -> Checking {
    self.calls().checking += 1;
    Checking(Arc::clone(self))
  }

  /// Count an admitted call until the returned guard drops, or `None` once
  /// the service is closing: it must not start what it would then abandon.
  fn begin(self: &Arc<Self>) -> Option<Active> {
    let mut calls = self.calls();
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
    let mut calls = self.calls();
    if calls.closing || !ready(&calls) {
      return false;
    }
    calls.closing = true;
    self.closed.notify_one();
    true
  }
}

pub(crate) struct Active(Arc<Activity>);

impl Drop for Active {
  fn drop(&mut self) {
    let mut calls = self.0.calls();
    calls.in_flight -= 1;
    calls.last = Instant::now();
  }
}

struct Checking(Arc<Activity>);

impl Drop for Checking {
  fn drop(&mut self) {
    self.0.calls().checking -= 1;
  }
}

/// Whether nothing uses the service: no admitted call in flight, no attempt
/// and no logout or teardown left.
fn unused(quiet_for: Option<Duration>, state: &ServiceState, busy: bool) -> bool {
  quiet_for.is_some() && matches!(state.state, VpnState::Disconnected { .. }) && !busy
}

/// Whether the service exits on its own: unused for [`IDLE_EXIT`] by
/// [`Calls::idle_for`] and no controller.
fn idle(idle_for: Option<Duration>, controlled: bool, state: &ServiceState, busy: bool) -> bool {
  idle_for.is_some_and(|idle| idle >= IDLE_EXIT) && !controlled && unused(idle_for, state, busy)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interface {
  V5,
  V6,
}

#[derive(Debug, Clone, Copy, Default)]
struct Listener {
  uid: u32,
  v5: bool,
  v6: bool,
}

/// The callers by unique name with their uid and the interfaces they used,
/// the uid that started the attempt the state describes, which changes only
/// while no other user's attempt runs, the caller that started it, and the
/// probes running, by uid. A name is dropped when it leaves the bus.
#[derive(Default)]
struct Clients {
  listeners: HashMap<String, Listener>,
  owner: Option<u32>,
  /// The caller that started the last attempt, and that attempt.
  controller: Option<(String, u64)>,
  /// The controller whose leaving the bus ends its attempt; an explicit
  /// `Disconnect` stops the watch.
  watched: Option<String>,
  probing: HashMap<u32, usize>,
}

impl Clients {
  fn listen(&mut self, name: &str, uid: u32, interface: Interface) {
    let listener = self.listeners.entry(name.to_string()).or_default();
    listener.uid = uid;
    match interface {
      Interface::V5 => listener.v5 = true,
      Interface::V6 => listener.v6 = true,
    }
  }

  fn remove(&mut self, name: &str) {
    self.listeners.remove(name);
  }

  /// The receivers of a state change on `interface`: the owner's callers,
  /// none before anyone started an attempt.
  fn recipients(&self, interface: Interface) -> Vec<String> {
    self
      .listeners
      .iter()
      .filter(|(_, listener)| Some(listener.uid) == self.owner)
      .filter(|(_, listener)| match interface {
        Interface::V5 => listener.v5,
        Interface::V6 => listener.v6,
      })
      .map(|(name, _)| name.clone())
      .collect()
  }

  /// Whether a user other than `uid` has an attempt (`busy`) or a probe
  /// running. Either can keep a PKCS#11 token unlocked for the whole
  /// process, so two users never overlap.
  fn used_by_other(&self, uid: u32, busy: bool) -> bool {
    (busy && self.owner.is_some_and(|owner| owner != uid)) || self.probing.keys().any(|&other| other != uid)
  }

  /// Whether `uid` may read the state: `uid` started the attempt it
  /// describes, or is root.
  fn sees(&self, uid: u32) -> bool {
    uid == 0 || self.owner == Some(uid)
  }

  /// Whether `uid` may act on the attempt: none runs, or `uid`
  /// [`sees`](Self::sees) it.
  fn controls(&self, uid: u32, busy: bool) -> bool {
    !busy || self.sees(uid)
  }

  fn is_controller(&self, name: &str, attempt: Option<u64>) -> bool {
    self
      .controller
      .as_ref()
      .is_some_and(|(controller, of)| controller == name && attempt.is_none_or(|attempt| attempt == *of))
  }
}

/// A probe counted in [`Clients::probing`] until it drops, with the probe's
/// thread: [`crate::auth_flow::probe`] takes it, so the call cannot keep it.
pub(crate) struct Probing {
  clients: Arc<Mutex<Clients>>,
  uid: u32,
}

impl Drop for Probing {
  fn drop(&mut self) {
    let mut clients = self.clients.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(count) = clients.probing.get_mut(&self.uid) {
      *count -= 1;
      if *count == 0 {
        clients.probing.remove(&self.uid);
      }
    }
  }
}

/// Why a gated call was refused before it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
  Denied,
  Closing,
}

/// Why an attempt did not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotStarted {
  /// Another user's attempt or probe runs.
  InUse,
  /// An attempt runs.
  Busy,
}

/// What both interfaces share: the machine, the callers and the gate.
pub(crate) struct Core {
  machine: Machine,
  clients: Arc<Mutex<Clients>>,
  activity: Arc<Activity>,
  gate: Gate,
  tokio: tokio::runtime::Handle,
  /// `GP_DBUS_SESSION`: the service runs as the user, who may stop it.
  session: bool,
  conn: OnceLock<zbus::Connection>,
}

impl Core {
  pub(crate) fn new(machine: Machine, gate: Gate, session: bool) -> Arc<Self> {
    Arc::new(Self {
      machine,
      clients: Arc::default(),
      activity: Activity::new(),
      gate,
      tokio: tokio::runtime::Handle::current(),
      session,
      conn: OnceLock::new(),
    })
  }

  fn clients(&self) -> MutexGuard<'_, Clients> {
    self.clients.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// Admit the caller through the [`Gate`] and add it to the listeners of
  /// `interface`. The check keeps the service up while polkit decides (see
  /// [`PROMPT_WAIT`]); once admitted, the call counts as activity until the
  /// returned guard drops. A service that is exiting refuses it.
  async fn admit(&self, header: &Header<'_>, interface: Interface) -> Result<(Caller, Active), Refused> {
    let checking = self.activity.check();
    let caller = self.gate.admit(header).await.map_err(|_| Refused::Denied)?;
    let active = self.activity.begin().ok_or(Refused::Closing)?;
    drop(checking);
    if let Some(sender) = header.sender() {
      self.clients().listen(sender, caller.uid, interface);
    }
    Ok((caller, active))
  }

  /// The caller of an ungated member, added to the listeners of `interface`.
  async fn identify(&self, header: &Header<'_>, interface: Interface) -> Option<Caller> {
    let caller = self.gate.identify(header).await.ok()?;
    if let Some(sender) = header.sender() {
      self.clients().listen(sender, caller.uid, interface);
    }
    Some(caller)
  }

  /// The state as `caller` may see it: another user's attempt is not shown.
  fn visible(&self, caller: Option<Caller>) -> ServiceState {
    if caller.is_some_and(|caller| self.clients().sees(caller.uid)) {
      self.machine.current()
    } else {
      ServiceState {
        attempt: 0,
        state: VpnState::Disconnected {
          reason: DisconnectReason::Idle,
        },
      }
    }
  }

  /// Start an attempt for `caller`: its user becomes the owner, whose
  /// callers receive the state, and the caller the controller, whose leaving
  /// the bus ends the attempt.
  fn start(&self, header: &Header<'_>, caller: Caller, input: AttemptInput) -> Result<u64, NotStarted> {
    let mut clients = self.clients();
    if clients.used_by_other(caller.uid, self.machine.busy()) {
      warn!(
        "refused a sign-in from uid {} while another user uses the VPN",
        caller.uid
      );
      return Err(NotStarted::InUse);
    }
    let attempt = self.machine.begin(input).map_err(|_| NotStarted::Busy)?;
    clients.owner = Some(caller.uid);
    if let Some(sender) = header.sender() {
      clients.controller = Some((sender.to_string(), attempt));
      clients.watched = Some(sender.to_string());
    }
    Ok(attempt)
  }

  /// Count a probe from `caller` until the returned guard drops. Refused
  /// while another user uses the VPN.
  fn start_probe(&self, caller: Caller) -> Option<Probing> {
    let mut clients = self.clients();
    if clients.used_by_other(caller.uid, self.machine.busy()) {
      warn!(
        "refused a probe from uid {} while another user uses the VPN",
        caller.uid
      );
      return None;
    }
    *clients.probing.entry(caller.uid).or_default() += 1;
    Some(Probing {
      clients: Arc::clone(&self.clients),
      uid: caller.uid,
    })
  }

  /// Whether `caller` may act on the attempt by uid, as v5 does.
  fn controls(&self, caller: Caller) -> bool {
    self.clients().controls(caller.uid, self.machine.busy())
  }

  /// Whether the caller started `attempt`, or the current one.
  fn is_controller(&self, header: &Header<'_>, attempt: Option<u64>) -> bool {
    let Some(sender) = header.sender() else {
      return false;
    };
    let attempt = attempt.or_else(|| Some(self.machine.current().attempt));
    self.clients().is_controller(sender, attempt)
  }

  /// End the attempt for `caller`: `user` from its controller, an external
  /// request from anyone else of its user or root. `false` when another
  /// user's attempt runs.
  async fn disconnect(&self, header: &Header<'_>, caller: Caller) -> bool {
    let reason = {
      let mut clients = self.clients();
      if !clients.controls(caller.uid, self.machine.busy()) {
        warn!("refused a disconnect from uid {} of another user's attempt", caller.uid);
        return false;
      }
      clients.watched = None;
      if header
        .sender()
        .is_some_and(|sender| clients.is_controller(sender, None))
      {
        DisconnectReason::User
      } else {
        DisconnectReason::ExternalRequest
      }
    };
    self.machine.disconnect(reason).await;
    true
  }

  /// Run `check` on tokio's blocking pool: the checks open caller paths,
  /// which can stall (e.g. on a FUSE mount the caller serves), and must not
  /// hold up the bus.
  async fn vet<T: Send + 'static, E: Send + 'static>(
    &self,
    check: impl FnOnce() -> Result<T, E> + Send + 'static,
  ) -> Option<Result<T, E>> {
    self.tokio.spawn_blocking(check).await.ok()
  }

  /// Exit if nothing uses the service, for the upgrade hook: root, or in
  /// session mode the service's own user.
  fn stop_if_idle(&self, caller: Caller) -> Option<bool> {
    // SAFETY: geteuid cannot fail.
    let own = self.session && caller.uid == unsafe { libc::geteuid() };
    if caller.uid != 0 && !own {
      return None;
    }
    let state = self.machine.current();
    let busy = self.machine.busy();
    let stopping = self.activity.close_if(|calls| unused(calls.quiet_for(), &state, busy));
    if stopping {
      info!("Nothing uses the service; stopping it for an upgrade");
    }
    Some(stopping)
  }
}

fn state_json(state: &ServiceState) -> String {
  serde_json::to_string(state).unwrap_or_else(|_| "null".into())
}

fn v5_json(state: &ServiceState) -> String {
  serde_json::to_string(&compat_v5::state(state)).unwrap_or_else(|_| "null".into())
}

/// Serve both interfaces on `conn` under [`BUS_NAME`], send the state to
/// the owner's callers on every change, end the attempt of a controller
/// that leaves the bus, and exit once idle. Runs until it closes.
pub(crate) async fn run(machine: Machine, session: bool, shutdown: mpsc::Sender<()>) -> anyhow::Result<()> {
  let conn = if session {
    zbus::Connection::session().await?
  } else {
    zbus::Connection::system().await?
  };
  let gate = if session {
    Gate::Session(conn.clone())
  } else {
    Gate::Polkit(conn.clone())
  };
  let core = Core::new(machine, gate, session);
  serve(&conn, &core).await?;
  info!(
    "gpservice serves {INTERFACE_V5} and {INTERFACE_V6} on the {} bus as {BUS_NAME}",
    if session { "session" } else { "system" }
  );
  tokio::spawn(watch_controller(conn.clone(), Arc::clone(&core)));
  tokio::spawn(exit_when_idle(conn.clone(), Arc::clone(&core), shutdown));
  broadcast(&conn, &core).await
}

/// Serve both interfaces, then take the name, so a call that starts the
/// service finds them.
async fn serve(conn: &zbus::Connection, core: &Arc<Core>) -> zbus::Result<()> {
  let _ = core.conn.set(conn.clone());
  let server = conn.object_server();
  server.at(OBJ_PATH, v5::Service1::new(Arc::clone(core))).await?;
  server.at(OBJ_PATH, v6::Service2::new(Arc::clone(core))).await?;
  conn.request_name(BUS_NAME).await
}

/// Send each state to the owner's callers: `StateChanged` to those of
/// `GPService2`, and `VpnStateChanged` to those of `GPService1` when the v5
/// state changed.
async fn broadcast(conn: &zbus::Connection, core: &Core) -> anyhow::Result<()> {
  let v5_iface = conn.object_server().interface::<_, v5::Service1>(OBJ_PATH).await?;
  let v6_iface = conn.object_server().interface::<_, v6::Service2>(OBJ_PATH).await?;
  let mut events = core.machine.events();
  let mut last_v5 = v5_json(&core.machine.current());
  loop {
    let state = match events.recv().await {
      Ok(state) => state,
      Err(broadcast::error::RecvError::Lagged(_)) => core.machine.current(),
      Err(broadcast::error::RecvError::Closed) => break,
    };
    let (v6_names, v5_names) = {
      let clients = core.clients();
      (clients.recipients(Interface::V6), clients.recipients(Interface::V5))
    };
    let json = state_json(&state);
    for name in v6_names {
      let Ok(destination) = BusName::try_from(name.as_str()) else {
        continue;
      };
      let emitter = v6_iface.signal_emitter().clone().set_destination(destination);
      if let Err(err) = v6::Service2::state_changed(&emitter, &json).await {
        warn!("Failed to send StateChanged to {name}: {err}");
      }
    }
    let projected = v5_json(&state);
    if projected == last_v5 {
      continue;
    }
    for name in v5_names {
      let Ok(destination) = BusName::try_from(name.as_str()) else {
        continue;
      };
      let emitter = v5_iface.signal_emitter().clone().set_destination(destination);
      if let Err(err) = v5::Service1::vpn_state_changed(&emitter, projected.clone()).await {
        warn!("Failed to send VpnStateChanged to {name}: {err}");
      }
    }
    last_v5 = projected;
  }
  Ok(())
}

/// Close the service once it is [`idle`], or once `StopIfIdle` closed it,
/// and exit. The bus name goes first, so a call from then on starts a new
/// instance (the installed binary) instead of reaching this one.
async fn exit_when_idle(conn: zbus::Connection, core: Arc<Core>, shutdown: mpsc::Sender<()>) {
  let is_idle = |calls: &Calls| {
    let controlled = core.clients().watched.is_some();
    idle(
      calls.idle_for(),
      controlled,
      &core.machine.current(),
      core.machine.busy(),
    )
  };
  loop {
    tokio::select! {
      () = core.activity.closed.notified() => break,
      () = tokio::time::sleep(IDLE_CHECK) => {
        if core.activity.close_if(is_idle) {
          info!("Idle for {IDLE_EXIT:?}; shutting the service down");
          break;
        }
      }
    }
  }
  if let Err(err) = conn.release_name(BUS_NAME).await {
    warn!("cannot release {BUS_NAME}: {err}");
  }
  let _ = shutdown.send(()).await;
}

/// End the attempt of a controller that leaves the bus (a GUI that crashed
/// or was killed, not a clean `Disconnect`), and forget every caller that
/// leaves.
async fn watch_controller(conn: zbus::Connection, core: Arc<Core>) {
  let changes = async {
    let dbus = zbus::fdo::DBusProxy::new(&conn).await?;
    dbus.receive_name_owner_changed().await
  };
  let mut changes = match changes.await {
    Ok(changes) => changes,
    Err(err) => {
      warn!("D-Bus controller watchdog unavailable: {err}");
      return;
    }
  };
  while let Some(signal) = changes.next().await {
    let Ok(args) = signal.args() else {
      continue;
    };
    if args.new_owner().is_some() {
      continue;
    }
    let gone = args.name().to_string();
    let lost = {
      let mut clients = core.clients();
      clients.remove(&gone);
      let lost = clients.watched.as_deref() == Some(gone.as_str());
      if lost {
        clients.watched = None;
      }
      lost
    };
    if lost && core.machine.disconnect(DisconnectReason::ControllerLost).await {
      info!("The controller {gone} left the bus; ended its attempt");
    }
  }
}
