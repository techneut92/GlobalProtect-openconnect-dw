//! The D-Bus front-end: `GPService1` (protocol 5, as 1.6.1 served it) and
//! `GPService2` (protocol 6) on one object, over one [`Api`] and one
//! authorization path (design 3.3). State changes go only to the callers of
//! the user who started the attempt.

mod authz;
mod v5;
mod v6;

#[cfg(test)]
pub(crate) mod tests;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use futures::StreamExt;
use gp_protocol::{ServiceState, VpnState};
use log::{info, warn};
use tokio::sync::{Notify, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tunnel_types::settings_file::Anchor;
use zbus::message::Header;
use zbus::names::BusName;

use crate::api::{Api, Connection};
use crate::attempt::Machine;
use crate::caller::Caller;
use crate::compat_v5;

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
  fn begin(self: &Arc<Self>, connection: Connection) -> Option<Active> {
    let mut calls = self.calls();
    if calls.closing {
      return None;
    }
    calls.in_flight += 1;
    calls.last = Instant::now();
    Some(Active {
      activity: Arc::clone(self),
      connection,
    })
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

pub(crate) struct Active {
  activity: Arc<Activity>,
  connection: Connection,
}

impl Drop for Active {
  fn drop(&mut self) {
    let mut calls = self.activity.calls();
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

/// The callers by unique name, with their uid and the interfaces they used. A
/// name is dropped when it leaves the bus.
#[derive(Default)]
struct Listeners(HashMap<String, Listener>);

impl Listeners {
  fn listen(&mut self, name: &str, uid: u32, interface: Interface) {
    let listener = self.0.entry(name.to_string()).or_default();
    listener.uid = uid;
    match interface {
      Interface::V5 => listener.v5 = true,
      Interface::V6 => listener.v6 = true,
    }
  }

  fn remove(&mut self, name: &str) {
    self.0.remove(name);
  }

  /// The receivers of a state change on `interface`: the callers of `owner`,
  /// none before anyone started an attempt.
  fn recipients(&self, owner: Option<u32>, interface: Interface) -> Vec<String> {
    self
      .0
      .iter()
      .filter(|(_, listener)| Some(listener.uid) == owner)
      .filter(|(_, listener)| match interface {
        Interface::V5 => listener.v5,
        Interface::V6 => listener.v6,
      })
      .map(|(name, _)| name.clone())
      .collect()
  }
}

/// Why a gated call was refused before it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
  Denied,
  Closing,
}

/// What both interfaces share: the calls, the callers and the gate.
pub(crate) struct Core {
  api: Api,
  listeners: Mutex<Listeners>,
  activity: Arc<Activity>,
  gate: Gate,
  /// `GP_DBUS_SESSION`: the service runs as the user, who may stop it.
  session: bool,
  /// Set before the service takes its name.
  conn: OnceLock<zbus::Connection>,
}

impl Core {
  pub(crate) fn new(machine: Machine, gate: Gate, session: bool, settings: Anchor) -> Arc<Self> {
    Arc::new(Self {
      api: Api::new(machine, settings),
      listeners: Mutex::default(),
      activity: Activity::new(),
      gate,
      session,
      conn: OnceLock::new(),
    })
  }

  fn listeners(&self) -> MutexGuard<'_, Listeners> {
    self.listeners.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// Admit the caller through the [`Gate`] and add it to the listeners of
  /// `interface`. The check keeps the service up while polkit decides (see
  /// [`PROMPT_WAIT`]); once admitted, the call counts as activity until the
  /// returned guard drops. A service that is exiting refuses it.
  async fn admit(&self, header: &Header<'_>, interface: Interface) -> Result<(Caller, Active), Refused> {
    let checking = self.activity.check();
    // Before the gate, which asks the bus who calls: from then on it can leave.
    let connection = self.api.connection(sender(header));
    let caller = self
      .gate
      .admit(self.conn.get(), header)
      .await
      .map_err(|_| Refused::Denied)?;
    let active = self.activity.begin(connection).ok_or(Refused::Closing)?;
    drop(checking);
    self.listeners().listen(sender(header), caller.uid, interface);
    Ok((caller, active))
  }

  /// The caller of an ungated member, added to the listeners of `interface`.
  async fn identify(&self, header: &Header<'_>, interface: Interface) -> Option<Caller> {
    let caller = self.gate.identify(self.conn.get(), header).await.ok()?;
    self.listeners().listen(sender(header), caller.uid, interface);
    Some(caller)
  }

  /// Whether `caller` may act on the attempt by uid, as v5 does.
  fn controls(&self, caller: Caller) -> bool {
    self.api.clients().controls(caller, self.api.machine.busy())
  }

  /// Exit if nothing uses the service, for the upgrade hook: root, or in
  /// session mode the service's own user.
  fn stop_if_idle(&self, caller: Caller) -> Option<bool> {
    // SAFETY: geteuid cannot fail.
    let own = self.session && caller.uid == unsafe { libc::geteuid() };
    if caller.uid != 0 && !own {
      return None;
    }
    let state = self.api.machine.current();
    let busy = self.api.machine.busy();
    let stopping = self.activity.close_if(|calls| unused(calls.quiet_for(), &state, busy));
    if stopping {
      info!("Nothing uses the service; stopping it for an upgrade");
    }
    Some(stopping)
  }
}

/// The connection a call came from. The [`Gate`] refuses a call without one.
fn sender<'a>(header: &'a Header<'_>) -> &'a str {
  header.sender().map_or("", |sender| sender.as_str())
}

fn state_json(state: &ServiceState) -> String {
  serde_json::to_string(state).unwrap_or_else(|_| "null".into())
}

fn v5_json(state: &ServiceState) -> String {
  serde_json::to_string(&compat_v5::state(state)).unwrap_or_else(|_| "null".into())
}

/// Serve both interfaces on the bus under [`BUS_NAME`], send the state to
/// the owner's callers on every change, end the attempt of a controller
/// that leaves the bus, and exit once idle or `ended`. Runs until it closes.
pub(crate) async fn run(
  machine: Machine,
  session: bool,
  ended: CancellationToken,
  shutdown: mpsc::Sender<()>,
) -> anyhow::Result<()> {
  let (bus, gate) = if session {
    (zbus::connection::Builder::session(), Gate::Session)
  } else {
    (zbus::connection::Builder::system(), Gate::Polkit)
  };
  let core = Core::new(machine, gate, session, Anchor::system());
  let conn = serve(bus, &core).await?;
  info!(
    "gpservice serves {INTERFACE_V5} and {INTERFACE_V6} on the {} bus as {BUS_NAME}",
    if session { "session" } else { "system" }
  );
  tokio::spawn(watch_controller(conn.clone(), Arc::clone(&core)));
  tokio::spawn(exit_when_idle(conn.clone(), Arc::clone(&core), ended, shutdown));
  broadcast(&conn, &core).await
}

/// Connect to `bus` with both interfaces, then take the name, so a call that
/// starts the service finds them. The builder waits until the connection takes
/// calls. `ObjectServer::at` does not, and nobody answers a call before that.
async fn serve(bus: zbus::connection::Builder<'_>, core: &Arc<Core>) -> zbus::Result<zbus::Connection> {
  let conn = bus
    .serve_at(OBJ_PATH, v5::Service1::new(Arc::clone(core)))
    .serve_at(OBJ_PATH, v6::Service2::new(Arc::clone(core)))
    .build()
    .await?;
  let _ = core.conn.set(conn.clone());
  conn.request_name(BUS_NAME).await?;
  Ok(conn)
}

/// Send each state to the owner's callers: `StateChanged` to those of
/// `GPService2`, and `VpnStateChanged` to those of `GPService1` when the v5
/// state changed.
async fn broadcast(conn: &zbus::Connection, core: &Core) -> anyhow::Result<()> {
  let v5_iface = conn.object_server().interface::<_, v5::Service1>(OBJ_PATH).await?;
  let v6_iface = conn.object_server().interface::<_, v6::Service2>(OBJ_PATH).await?;
  let mut events = core.api.machine.events();
  let mut last_v5 = v5_json(&core.api.machine.current());
  loop {
    let state = match events.recv().await {
      Ok(state) => state,
      Err(broadcast::error::RecvError::Lagged(_)) => core.api.machine.current(),
      Err(broadcast::error::RecvError::Closed) => break,
    };
    let (v6_names, v5_names) = {
      let owner = core.api.clients().owner;
      let listeners = core.listeners();
      (
        listeners.recipients(owner, Interface::V6),
        listeners.recipients(owner, Interface::V5),
      )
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

/// Close the service once it is [`idle`], once `StopIfIdle` closed it, or once
/// `ended`, and exit. The bus name goes first, so a call from then on starts a
/// new instance (the installed binary) instead of reaching this one.
async fn exit_when_idle(conn: zbus::Connection, core: Arc<Core>, ended: CancellationToken, shutdown: mpsc::Sender<()>) {
  let is_idle = |calls: &Calls| {
    let controlled = core.api.clients().watched.is_some();
    idle(
      calls.idle_for(),
      controlled,
      &core.api.machine.current(),
      core.api.machine.busy(),
    )
  };
  loop {
    tokio::select! {
      () = core.activity.closed.notified() => break,
      () = ended.cancelled() => break,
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
    core.listeners().remove(&gone);
    if core.api.gone(&gone).await {
      info!("The controller {gone} left the bus; ended its attempt");
    }
  }
}
