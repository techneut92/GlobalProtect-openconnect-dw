//! The tun device and the runs of the vpnc-script, one at a time (design
//! §5.1, §5.3).

use std::{collections::VecDeque, net::IpAddr};

use super::{
  Core, Phase, TunConfiguration,
  io::{Action, Event, ScriptReason, ScriptStatus},
  reconnect,
};
use crate::{
  Failure, Line, TaskId,
  reset::Own,
  script_env::{self, Environment},
};
use tunnel_types::{Proxy, VpnSessionInfo, VpnSessionWarning, configuration::split_route};

#[cfg(not(windows))]
const NO_DEVICE: &str = "Failed to open the tun device";
#[cfg(windows)]
const NO_DEVICE: &str = "The adapter of the tunnel cannot be opened";
#[cfg(not(windows))]
const DEVICE_FAILED: &str = "The tun device failed";
#[cfg(windows)]
const DEVICE_FAILED: &str = "The adapter of the tunnel failed";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Tun {
  #[default]
  Down,
  /// The pre-init script runs.
  PreInit,
  /// The driver creates the device.
  Creating,
  /// The connect script runs.
  Connecting(String),
  Up(String),
}

/// The device, the environment of its scripts, and their runs.
#[derive(Default)]
pub(super) struct Scripts {
  tun: Tun,
  env: Environment,
  running: Option<(TaskId, ScriptReason)>,
  waiting: VecDeque<(TaskId, ScriptReason)>,
  /// The addresses that the device got, whatever a later configuration says.
  pub own: Own,
  /// The log has the line about connections from before the tunnel.
  pub told_of_earlier: bool,
}

impl Scripts {
  /// The device's name, once it exists.
  pub fn device(&self) -> Option<&str> {
    match &self.tun {
      Tun::Down | Tun::PreInit | Tun::Creating => None,
      Tun::Connecting(name) | Tun::Up(name) => Some(name),
    }
  }

  /// Whether the device is up, or on its way.
  pub fn brought_up(&self) -> bool {
    self.tun != Tun::Down
  }

  /// Whether the connect script is done, so that the device takes packets.
  pub fn is_up(&self) -> bool {
    matches!(self.tun, Tun::Up(_))
  }

  pub fn running(&self) -> Option<TaskId> {
    self.running.map(|(task, _)| task)
  }

  /// Drops the runs that did not start yet.
  pub fn drop_waiting(&mut self) {
    self.waiting.clear();
  }

  /// Drops the run that `task` names, if it did not start yet.
  pub fn drop_run(&mut self, task: TaskId) {
    self.waiting.retain(|(waiting, _)| *waiting != task);
  }

  fn next(&mut self) -> Option<Action> {
    if self.running.is_some() || self.tun == Tun::Creating {
      return None;
    }
    let (task, reason) = self.waiting.pop_front()?;
    self.running = Some((task, reason));
    Some(Action::RunScript {
      task,
      reason,
      env: self.env.vars().to_vec(),
    })
  }
}

fn positive<T: TryInto<u32>>(value: T) -> Option<u32> {
  value.try_into().ok().filter(|value| *value > 0)
}

/// The warning for a proxy on this machine whose own connections would go into
/// the tunnel, which hangs on them. Nobody here knows where they lead.
fn relay_in_the_tunnel(proxy: &Proxy, configured: &TunConfiguration) -> Option<Line> {
  let ip: IpAddr = configured.gateway.parse().ok()?;
  let ip = ip.to_canonical();
  // A connection to another address of this machine has it at both ends.
  if !ip.is_loopback() && ip != configured.local.to_canonical() {
    return None;
  }
  let settings = &configured.settings;
  let families = [("IPv4", &settings.addr, false), ("IPv6", &settings.addr6, true)];
  let taken: Vec<_> = families
    .into_iter()
    .filter(|(_, address, v6)| {
      let mut routes = settings
        .split_includes
        .iter()
        .filter(|route| route.contains(':') == *v6);
      address.as_ref().is_some_and(|address| !address.is_empty())
        && (routes.clone().next().is_none() || routes.any(|route| is_a_default(route)))
    })
    .map(|(family, ..)| family)
    .collect();
  (!taken.is_empty()).then(|| {
    Line::warning(format!(
      "The proxy {} is on this machine and the tunnel takes all {} traffic. The server that the proxy connects to \
       needs a route of its own outside the tunnel, or the tunnel stops",
      proxy.address(),
      taken.join(" and "),
    ))
  })
}

/// Whether `route` is a default route or one half of it.
fn is_a_default(route: &str) -> bool {
  let length = split_route(route).and_then(|route| route.rsplit_once('/')?.1.parse().ok());
  length.is_some_and(|length: u8| length <= 1)
}

/// What a run of the script for `reason` has to say, when it did not go well.
#[cfg(not(windows))]
fn script_line(reason: &str, status: &ScriptStatus) -> Option<String> {
  match status {
    ScriptStatus::Exited(0) => None,
    ScriptStatus::Exited(status) => Some(format!("The vpnc-script returned error {status} ({reason})")),
    ScriptStatus::Killed(signal) => Some(format!("The vpnc-script exited abnormally, signal {signal} ({reason})")),
    ScriptStatus::NotStarted(error) => Some(format!("Failed to run the vpnc-script ({reason}): {error}")),
  }
}

/// Windows runs no script: the program sets up the network itself.
#[cfg(windows)]
fn script_line(reason: &str, status: &ScriptStatus) -> Option<String> {
  match status {
    ScriptStatus::Exited(0) => None,
    ScriptStatus::Exited(_) | ScriptStatus::Killed(_) => {
      Some(format!("The setup of the network failed in part ({reason})"))
    }
    ScriptStatus::NotStarted(error) => Some(format!("The network cannot be set up ({reason}): {error}")),
  }
}

impl Core {
  /// The first time something carries the tunnel, the device comes up, with
  /// the settings of the latest setup.
  pub(super) fn bring_up(&mut self) {
    if self.scripts.brought_up() || !matches!(self.phase, Phase::Running) || !self.carries() {
      return;
    }
    let Some(configured) = &self.for_tun else {
      return;
    };
    let mut lines = Vec::new();
    self.scripts.env = script_env::build(
      &configured.settings,
      &script_env::Inputs {
        gateway_ip: Some(&configured.gateway),
        pid: self.config.pid,
        tundev: None,
        dns_domains: self.config.dns_domains.as_deref(),
      },
      &mut lines,
    );
    self.scripts.own = Own::new(configured.settings.addresses());
    lines.extend(
      self
        .config
        .proxy
        .as_ref()
        .and_then(|proxy| relay_in_the_tunnel(proxy, configured)),
    );
    self.out.lines(lines);
    self.scripts.tun = Tun::PreInit;
    self.run_script(ScriptReason::PreInit);
  }

  /// Runs the script once those before it are done.
  pub(super) fn run_script(&mut self, reason: ScriptReason) -> TaskId {
    let task = self.out.task();
    self.scripts.waiting.push_back((task, reason));
    self.next_script();
    task
  }

  fn next_script(&mut self) {
    if let Some(action) = self.scripts.next() {
      self.out.push(action);
    }
  }

  pub(super) fn tun_up(&mut self, name: String) {
    // A device that came up after the quit was never configured, and goes with
    // the driver.
    if self.scripts.tun != Tun::Creating || matches!(self.phase, Phase::Quitting(_)) {
      return;
    }
    // The driver waits for the device, which can take Windows longer than a
    // gateway may be silent.
    self.nobody_listened();
    self.scripts.env.set_tundev(Some(&name));
    if let Some(configured) = &self.for_tun {
      let configuration = configured.settings.configuration(&name, Some(&configured.gateway));
      self.out.push(Action::Event(Event::Settings(configuration)));
    }
    self.scripts.tun = Tun::Connecting(name);
    let task = self.out.task();
    // Before a run that a reconnect asked for meanwhile.
    self.scripts.waiting.push_front((task, ScriptReason::Connect));
    self.next_script();
  }

  /// The device could not be created, or is gone.
  pub(super) fn tun_failed(&mut self, error: &str) {
    let line = if self.scripts.tun == Tun::Creating {
      self.scripts.tun = Tun::Down;
      format!("{NO_DEVICE}: {error}")
    } else if self.scripts.device().is_some() {
      format!("{DEVICE_FAILED}: {error}")
    } else {
      return;
    };
    self.out.line(Line::error(line));
    self.quit("Set up tun device failed", Some(Failure::Local));
  }

  pub(super) fn tun_program_exited(&mut self) {
    if self.scripts.device().is_none() {
      return;
    }
    const EXITED: &str = "Tunnel script exited";
    self.out.line(Line::error(EXITED));
    self.quit(EXITED, Some(Failure::TunProgramExited));
  }

  pub(super) fn script_done(&mut self, task: TaskId, status: &ScriptStatus) {
    let Some((_, reason)) = self.scripts.running.take_if(|(running, _)| *running == task) else {
      return;
    };
    if let Some(line) = script_line(reason.name(), status) {
      self.out.line(Line::error(line));
    }
    let started = !matches!(status, ScriptStatus::NotStarted(_));
    let quitting = matches!(self.phase, Phase::Quitting(_));
    match reason {
      ScriptReason::PreInit if quitting => self.scripts.tun = Tun::Down,
      ScriptReason::PreInit if started => {
        self.scripts.tun = Tun::Creating;
        self.out.push(Action::CreateTun);
      }
      ScriptReason::PreInit => {
        self.scripts.tun = Tun::Down;
        self.quit("Set up tun device failed", Some(Failure::Local));
      }
      ScriptReason::Connect => {
        if let Tun::Connecting(name) = &self.scripts.tun {
          self.scripts.tun = Tun::Up(name.clone());
        }
        if !started {
          self.quit("Set up tun device failed", Some(Failure::Local));
        } else if !quitting {
          let info = self.session_info();
          self.out.push(Action::Event(Event::TunnelUp(info)));
          self.release();
        }
      }
      ScriptReason::AttemptReconnect => {
        if matches!(&self.phase, Phase::Reconnecting(reconnect) if reconnect.step == reconnect::Step::Script(task)) {
          self.next_try();
        } else {
          self.rekey_script_done(task);
        }
      }
      ScriptReason::Reconnect if quitting => {}
      ScriptReason::Reconnect => {
        self.out.line(Line::info("Tunnel re-established"));
        self.out.push(Action::Event(Event::Reconnected));
      }
      ScriptReason::Disconnect => {
        self.scripts.tun = Tun::Down;
        self.out.push(Action::CloseTun(self.ends_as()));
      }
    }
    self.next_script();
    self.go_on_quitting();
  }

  /// What the gateway said of the session. A number that is not above 0 and an
  /// empty text say nothing.
  fn session_info(&self) -> VpnSessionInfo {
    let Some(TunConfiguration {
      settings,
      gateway: _,
      local: _,
      at,
    }) = &self.for_tun
    else {
      return VpnSessionInfo::default();
    };
    let text = |value: &Option<String>| value.clone().filter(|value| !value.is_empty());
    let login_ends = settings.lifetime.map(|lifetime| {
      let now = self.unix.saturating_add(at.since(self.started).as_secs());
      i64::try_from(now).unwrap_or(i64::MAX).saturating_add(lifetime)
    });
    let warning = settings
      .lifetime_notify_prior
      .and_then(positive)
      .zip(text(&settings.lifetime_notify_message));
    VpnSessionInfo {
      lifetime_secs: settings.lifetime_secs().and_then(positive),
      user_expires: settings
        .user_expires
        .and_then(positive)
        .or(login_ends.and_then(positive)),
      lifetime_warning: warning.map(|(prior_secs, message)| VpnSessionWarning { prior_secs, message }),
      tun_iface: self.scripts.device().map(str::to_owned).filter(|name| !name.is_empty()),
      ipv4: text(&settings.addr),
      ipv6: text(&settings.addr6),
    }
  }

  /// Runs the disconnect script if a device is there to take down; whether
  /// one is left to wait for.
  pub(super) fn take_down(&mut self) -> bool {
    if self.scripts.running.is_some() {
      return true;
    }
    if self.scripts.device().is_none() {
      self.scripts.tun = Tun::Down;
      return false;
    }
    self.run_script(ScriptReason::Disconnect);
    true
  }
}
