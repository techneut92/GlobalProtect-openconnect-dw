//! Sets up the network of the machine for a tunnel, and takes it back.
//!
//! The MTU, the address and the routes of the tunnel lie on its own adapter and
//! go with it. The routes that keep the gateway and the exclusions outside the
//! tunnel lie on the adapters of the network and stay when the process dies, and
//! a release build dies at any panic. So the [`Journal`] names each of those
//! before it is made, and [`Machine::start`] takes back what an earlier process
//! left:
//!
//! | The process is killed | What stays | What the next start does |
//! |---|---|---|
//! | before a line of the journal is whole | nothing: no route of it was made | drops the line |
//! | when the lines are there, or some of their routes too | those routes | deletes them, and passes over the ones that are not there |
//! | when the adapter has its address or routes, or the tunnel is up | the routes outside the tunnel. They lead where the traffic goes without a tunnel, but a machine that moves to another network does not reach the gateway and the exclusions until they are gone | deletes them |
//! | when a reconnect puts new routes in the place of old ones | some of both | deletes both, as both are in the journal |
//! | when `Disconnect` deletes them | the rest of them | deletes the rest: the journal is emptied last |
//! | with a restart of the machine | nothing, since Windows does not keep such routes (not tested) | finds nothing to delete |
//! | when names go to the DNS servers of the tunnel, or while that is set or taken back | our rules for names. Those names, or every name of the machine, go to servers that nobody reaches | deletes the rules, and lets the DNS client of Windows read them again |
//!
//! So the rules are worse to leave behind than a route, and a service that does not
//! start again helps nobody:
//!
//! - They lie in keys of the registry that Windows does not keep over a restart of
//!   the machine. With fast startup, its default, Windows keeps its kernel over a
//!   shutdown, and probably these keys too. So who has no names has to choose
//!   Restart.
//! - Their keys have fixed names. [`Machine::start`] and each `Disconnect` delete
//!   all of those, whatever the journal says, and the start does so too when it
//!   cannot open that. Only a journal that another process uses keeps them. An
//!   uninstaller that starts a [`Machine`] and drops it takes back the routes and
//!   the rules. Without the program it can delete the [keys](crate::dns::rule_keys)
//!   by name. Then it also has to tell the DNS client, which can go on with rules
//!   that are gone: `sc.exe control dnscache paramchange`, and
//!   `ipconfig.exe /flushdns` for the answers that it keeps.
//!
//! The servers and the search list of the adapter go with that.
//!
//! The rules of an organization and of other programs are read and never changed.
//! Where a policy has rules, Windows ignores those of the machine, so there are
//! none of ours then: see [`Dns::without_rules`]. OpenVPN and Tailscale say that an
//! empty place for the rules of a policy does the same, so it counts as one here
//! (not tested).
//!
//! A route that is there already is not made, and does not come into the journal.
//! A line of the journal only says that such a route was made once, and when others
//! could write in its folder it does not even say that. So each route outside the
//! tunnel gets the metric [`OURS`], and only one that has it is deleted. One with
//! the same network, next hop and interface and another metric is that of somebody
//! else, who made it when ours was gone. It stays, and the log says so.
//!
//! The log and a `NotStarted` never name an address, a network or a domain of the
//! tunnel, since the configuration of the gateway stays out of the log. Only the
//! refusal of a run for tests does.

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{
  collections::{BTreeMap, BTreeSet},
  io,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
  sync::{Mutex, MutexGuard, PoisonError},
};

use gpst_core::core::{ScriptReason, ScriptStatus};
use ipnet::{IpNet, Ipv4Net};
use log::{Level, info, log, warn};

use crate::{
  dns::{Dns, Rule, rule_keys},
  folder::Folder,
  journal::Journal,
  plan::Plan,
  route::{OURS, Route, Row, Table, Way},
};

/// All calls that read or change the network of the machine. A fake takes their
/// place in tests.
pub(crate) trait System: Send + Sync {
  /// The LUID of the interface with this name.
  fn interface(&self, name: &str) -> io::Result<u64>;
  /// The routing table.
  fn rows(&self) -> io::Result<Vec<Row>>;
  /// `metric` is None for the one that the system chooses.
  fn set_interface(&self, interface: u64, v6: bool, mtu: u32, metric: Option<u32>) -> io::Result<()>;
  /// Returns once the address can be used.
  fn add_address(&self, interface: u64, address: IpAddr) -> io::Result<()>;
  fn delete_address(&self, interface: u64, address: IpAddr) -> io::Result<()>;
  /// False when there is such a route already, with any metric.
  fn add_route(&self, route: &Route, metric: u32) -> io::Result<bool>;
  /// Deletes the route that has exactly this network, next hop and interface.
  /// False when there is none.
  fn delete_route(&self, route: &Route) -> io::Result<bool>;
  /// What decides over names on this machine and is not ours.
  fn others(&self) -> io::Result<Others>;
  /// The DNS servers and the search list of one family on the interface, each
  /// separated by commas, in the place of those that it has.
  fn set_dns(&self, interface: u64, v6: bool, servers: &str, search: &str) -> io::Result<()>;
  /// Makes a rule for names, which a restart of the machine takes away.
  fn add_rule(&self, rule: &Rule) -> io::Result<()>;
  /// Deletes the rule with this key, one of [`rule_keys`]. False when there is
  /// none.
  fn delete_rule(&self, key: &str) -> io::Result<bool>;
  /// Lets the DNS client of Windows read its settings again and forget the
  /// answers that it has.
  fn refresh_dns(&self) -> io::Result<()>;
}

/// The settings for names of the organization and of other programs.
#[derive(Debug, Clone, Default)]
pub(crate) struct Others {
  /// A policy has a place for rules, so Windows ignores those of the machine.
  pub policy: bool,
  /// The machine has a search list, so Windows does not take that of an adapter.
  pub search: bool,
  /// What the rules of other programs are for.
  pub names: Vec<String>,
}

/// How much of the machine a [`Machine`] may change. It is a part of its type
/// and has no default, so that no test and no example gets all of it by accident.
pub trait Reach: Send + Sync {
  /// What `plan` asks for that is not allowed.
  fn refused(&self, plan: &Plan) -> Vec<String>;
  /// Whether the adapter with this name may become the one of the tunnel.
  fn allows_tunnel(&self, adapter: &str) -> bool;
  /// Whether `route`, which is not one of the tunnel, may be made or deleted.
  fn allows(&self, route: &Route) -> bool;
  /// Whether the DNS settings may change, those of the adapter of the tunnel too.
  fn allows_dns(&self) -> bool;
}

/// Everything that a gateway asks for: the default route, the DNS settings and
/// the routes of any adapter. Only for the service.
pub struct WholeMachine;

impl Reach for WholeMachine {
  fn refused(&self, _plan: &Plan) -> Vec<String> {
    Vec::new()
  }

  fn allows_tunnel(&self, _adapter: &str) -> bool {
    true
  }

  fn allows(&self, _route: &Route) -> bool {
    true
  }

  fn allows_dns(&self) -> bool {
    true
  }
}

/// Only 198.18.0.0/15, which is set apart for tests of networks (RFC 2544), and
/// only on the adapter named [`TUNNEL`](Self::TUNNEL). Anything else is refused
/// before the first call, each DNS server among it.
pub struct TestNetwork {
  /// The LUIDs of the adapters of the test that stand for a network card. No
  /// route outside the tunnel lies on any other.
  pub cards: Vec<u64>,
}

impl TestNetwork {
  pub const RANGE: IpNet = IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15));
  /// The adapter of the tunnel in a test. Its MTU and more of it changes, which
  /// nothing puts back, so it is never one that a caller chooses.
  pub const TUNNEL: &str = "GP Client Test";
}

impl Reach for TestNetwork {
  fn refused(&self, plan: &Plan) -> Vec<String> {
    plan.outside(Self::RANGE)
  }

  fn allows_tunnel(&self, adapter: &str) -> bool {
    adapter == Self::TUNNEL
  }

  fn allows(&self, route: &Route) -> bool {
    Self::RANGE.contains(&route.to) && self.cards.contains(&route.interface)
  }

  fn allows_dns(&self) -> bool {
    false
  }
}

/// The network of this machine, for one tunnel at a time. It lives as long as the
/// process. Dropping it takes nothing back, as when the process is killed.
pub struct Machine<R> {
  reach: R,
  system: Box<dyn System>,
  state: Mutex<State>,
}

struct State {
  journal: Journal,
  tunnel: Option<Tunnel>,
}

/// What came of a [`Machine::repair`].
struct Repaired {
  /// The gateway has its way outside the tunnel.
  gateway: bool,
  /// And so has each exclusion, and the old ways are gone.
  all: bool,
}

/// A tunnel that is up, or on its way.
struct Tunnel {
  adapter: String,
  interface: u64,
  gateway: Option<IpNet>,
  exclusions: Vec<IpNet>,
  /// What we set on its adapter.
  addresses: Vec<IpAddr>,
  routes: Vec<Route>,
  dns: bool,
}

/// Logs `texts` behind `what`, one line for all that are the same: a gateway can
/// name very many routes.
fn log_each(level: Level, what: &str, texts: &[String]) {
  let mut times = BTreeMap::new();
  for text in texts {
    let count = times.entry(text).or_insert(0_usize);
    *count = count.saturating_add(1);
  }
  for (text, count) in times {
    log!(target: "gpst", level, "{what}: {text} ({count})");
  }
}

fn places<'a>(routes: impl IntoIterator<Item = &'a Route>) -> Vec<String> {
  let places = routes
    .into_iter()
    .map(|route| format!("a route on interface {}", route.interface));
  places.collect()
}

fn family(v6: bool) -> &'static str {
  if v6 { "IPv6" } else { "IPv4" }
}

/// The routes to make for `networks` to stay outside the tunnel, and `what` they
/// are for each that has no way there.
fn missing(table: &Table, what: &str, networks: impl IntoIterator<Item = IpNet>) -> (BTreeSet<Route>, Vec<String>) {
  let (mut routes, mut failed) = (BTreeSet::new(), Vec::new());
  for network in networks {
    match table.way(network) {
      Way::None => failed.push(format!("{what} has no way outside the tunnel")),
      Way::Here | Way::Over { present: true, .. } => {}
      Way::Over { route, present: false } => {
        routes.insert(route);
      }
    }
  }
  (routes, failed)
}

/// Both, for the gateway and the exclusions.
fn outside(table: &Table, gateway: Option<IpNet>, exclusions: &[IpNet]) -> [(BTreeSet<Route>, Vec<String>); 2] {
  let (pin, no_pin) = missing(table, "the gateway", gateway);
  let (mut others, no_way) = missing(table, "an exclusion", exclusions.iter().copied());
  others.retain(|route| !pin.contains(route));
  [(pin, no_pin), (others, no_way)]
}

/// The length of the longest prefix of `networks` that `address` is in.
fn longest(networks: &[IpNet], address: &IpAddr) -> Option<u8> {
  let around = networks.iter().filter(|network| network.contains(address));
  around.map(IpNet::prefix_len).max()
}

/// Whether the names of a rule for `part` are a part of those of one for `whole`.
fn is_part(part: &str, whole: &str) -> bool {
  let ends = part.len() > whole.len() && part.to_ascii_lowercase().ends_with(whole);
  part != whole && (whole == "." || whole.starts_with('.') && ends)
}

/// Deletes each rule for names that there can be: they are ours, whatever the
/// journal says. Returns whether there was one, and what failed.
fn delete_rules(system: &dyn System) -> (bool, Vec<String>) {
  let (mut there, mut failed) = (false, Vec::new());
  for key in rule_keys() {
    match system.delete_rule(&key) {
      Ok(deleted) => there |= deleted,
      Err(error) => failed.push(format!(
        "a rule for names, which only a restart of Windows takes away then (Restart, not Shut down): {error}"
      )),
    }
  }
  (there, failed)
}

/// Lets the DNS client of Windows read its settings, and returns what failed.
fn tell_client(system: &dyn System) -> Option<String> {
  let error = system.refresh_dns().err()?;
  Some(format!("the DNS client of Windows: {error}"))
}

impl<R: Reach> Machine<R> {
  /// Takes the network of Windows in hand, and takes back what an earlier process
  /// left. `folder` holds the journal: always the same one, that exists and that
  /// only administrators can write. Only one process at a time can use it, which
  /// also keeps the rules for names of a tunnel that is up. A journal that cannot be
  /// opened ends the start, but the names come back first.
  #[cfg(windows)]
  pub fn start(folder: &Folder, reach: R) -> io::Result<Machine<R>> {
    Machine::with(Box::new(crate::net::IpHelper), folder, reach)
  }

  fn with(system: Box<dyn System>, folder: &Folder, reach: R) -> io::Result<Machine<R>> {
    let journal = Journal::open(folder).inspect_err(|error| {
      // The names do not wait for a journal that works. But another process that has
      // it can have a tunnel up.
      if error.kind() != io::ErrorKind::ResourceBusy && reach.allows_dns() {
        let (_, mut failed) = delete_rules(system.as_ref());
        failed.extend(tell_client(system.as_ref()));
        log_each(Level::Error, "Failed to take back a part of the network", &failed);
      }
    })?;
    let left = journal.routes().len();
    if left > 0 || journal.dns() {
      let dns = if journal.dns() { " and the DNS settings" } else { "" };
      info!(target: "gpst", "Taking back what an earlier run left: {left} routes{dns}");
    }
    let machine = Machine {
      reach,
      system,
      state: Mutex::new(State { journal, tunnel: None }),
    };
    machine.take_back();
    Ok(machine)
  }

  /// Does what the vpnc-script does for `reason` with the environment `env`.
  ///
  /// `NotStarted` means that no tunnel works, or that it would look fine with its
  /// traffic beside it. After one at `Connect` a `Disconnect` takes back what was
  /// done. `Exited(1)` means that a part failed, which the log names, and that
  /// the rest is done.
  pub fn run(&self, reason: ScriptReason, env: &[(String, Option<String>)]) -> ScriptStatus {
    let done = match reason {
      // Before there is an adapter. Nothing is left behind.
      ScriptReason::PreInit => self.plan(env).map(|_| true),
      ScriptReason::Connect => self.connect(env),
      ScriptReason::AttemptReconnect => Ok(self.repaired().all),
      ScriptReason::Reconnect => Ok(true),
      ScriptReason::Disconnect => Ok(self.take_back()),
    };
    match done {
      Ok(true) => ScriptStatus::Exited(0),
      Ok(false) => ScriptStatus::Exited(1),
      Err(why) => ScriptStatus::NotStarted(why),
    }
  }

  fn state(&self) -> MutexGuard<'_, State> {
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// The plan for `env`, when all of it is allowed. Makes no call.
  fn plan(&self, env: &[(String, Option<String>)]) -> Result<Plan, String> {
    let plan = Plan::read(env)?;
    let refused = self.reach.refused(&plan);
    match refused.first() {
      None => Ok(plan),
      Some(first) => Err(format!(
        "this run is not allowed to set {first} ({} refused)",
        refused.len()
      )),
    }
  }

  /// False when a part failed.
  fn connect(&self, env: &[(String, Option<String>)]) -> Result<bool, String> {
    let mut plan = self.plan(env)?;
    let adapter = env.iter().find(|(name, _)| name == "TUNDEV");
    let adapter = adapter.and_then(|(_, value)| value.as_deref());
    let adapter = adapter.ok_or("the tunnel has no adapter")?;
    if !self.reach.allows_tunnel(adapter) {
      return Err(format!("this run is not allowed to set up the adapter {adapter}"));
    }
    let mut state = self.state();
    // There is something only when the end of an earlier tunnel failed.
    self.undo(&mut state);

    let interface = self.system.interface(adapter);
    let interface = interface.map_err(|error| format!("the adapter {adapter}: {error}"))?;
    let rows = self
      .system
      .rows()
      .map_err(|error| format!("the routing table: {error}"))?;
    // All ways come from the table as it is before the first change.
    let table = Table::new(rows, interface, state.journal.routes());
    let [(pin, no_pin), (exclusions, _)] = outside(&table, plan.pinned(), &plan.exclusions);
    let refused = pin.iter().chain(&exclusions).filter(|route| !self.reach.allows(route));
    if let Some(first) = places(refused).first() {
      return Err(format!("this run is not allowed to make {first}"));
    }

    let State { journal, tunnel } = &mut *state;
    let tunnel = tunnel.insert(Tunnel {
      adapter: adapter.to_owned(),
      interface,
      gateway: plan.pinned(),
      exclusions: Vec::new(),
      addresses: Vec::new(),
      routes: Vec::new(),
      dns: false,
    });
    let (pinned, mut failed) = self.make(journal, &pin);
    failed.extend(no_pin);
    if plan.takes_gateway()
      && let Some(why) = failed.first()
    {
      return Err(format!("the tunnel would take the connection that carries it: {why}"));
    }

    for address in plan.addresses.clone() {
      let v6 = address.is_ipv6();
      let default = if v6 { plan.default_v6 } else { plan.default_v4 };
      // The lowest there is, to go before the default route of any other adapter.
      let set = self.system.set_interface(interface, v6, plan.mtu, default.then_some(0));
      let set = set.map_err(|error| format!("the MTU of {}: {error}", family(v6)));
      let set = set.and_then(|()| {
        let added = self.system.add_address(interface, address);
        added.map_err(|error| format!("the address of {}: {error}", family(v6)))
      });
      match set {
        Ok(()) => tunnel.addresses.push(address),
        // IPv4 is there: its address comes first.
        Err(why) if v6 && plan.addresses.len() > 1 => {
          plan.without_ipv6();
          failed.push(format!("IPv6 stays beside the tunnel, {why}"));
        }
        Err(why) => return Err(why),
      }
    }

    // Again, as IPv6 can be out of the plan by now, with its exclusions.
    let [_, (exclusions, no_way)] = outside(&table, plan.pinned(), &plan.exclusions);
    tunnel.exclusions.clone_from(&plan.exclusions);
    failed.extend(no_way);
    failed.extend(self.make(journal, &exclusions).1);

    let families = plan.addresses.len();
    let mut inside = Vec::new();
    for to in plan.into_tunnel() {
      let via = if to.addr().is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
      } else {
        Ipv6Addr::UNSPECIFIED.into()
      };
      let route = Route { to, via, interface };
      match self.system.add_route(&route, 0) {
        Ok(new) => {
          inside.push(to);
          // Or the system made it with the address, or the gateway named it twice.
          if new {
            tunnel.routes.push(route);
          }
        }
        Err(error) if to.prefix_len() == 0 && (to.addr().is_ipv4() || families == 1) => {
          let family = family(to.addr().is_ipv6());
          return Err(format!("the default route of {family} into the tunnel: {error}"));
        }
        Err(error) => failed.push(format!("a route into the tunnel: {error}")),
      }
    }

    // The names would go to whoever has the address of such a server outside the
    // tunnel.
    let servers = plan.servers.len();
    plan
      .servers
      .retain(|server| longest(&inside, server) > longest(&plan.exclusions, server));
    let lost = servers.saturating_sub(plan.servers.len());
    if lost > 0 {
      failed.push(format!(
        "{lost} DNS servers have no way into the tunnel, and get no names"
      ));
    }

    // As the last, when the servers can be reached. `undo` begins with them.
    if let Some(dns) = Dns::of(&plan) {
      failed.extend(self.set_dns(journal, tunnel, dns, &plan));
    }

    log_each(Level::Info, "The gateway stays outside the tunnel", &places(&pinned));
    info!(
      target: "gpst",
      "The network of the tunnel is set: MTU {}, {} routes into it, {} exclusions",
      plan.mtu,
      tunnel.routes.len(),
      plan.exclusions.len()
    );
    log_each(Level::Warn, "Left out of the network of the tunnel", &plan.left_out);
    log_each(Level::Error, "Failed to set a part of the network", &failed);
    Ok(failed.is_empty())
  }

  /// Sends names into the tunnel, and returns what failed.
  fn set_dns(&self, journal: &mut Journal, tunnel: &mut Tunnel, mut dns: Dns, plan: &Plan) -> Vec<String> {
    // The plan of such a run is refused before, as it has servers.
    if !self.reach.allows_dns() {
      return vec!["this run is not allowed to set the DNS".to_owned()];
    }
    let mut failed = Vec::new();
    let others = self.system.others().unwrap_or_else(|error| {
      failed.push(format!("the rules for names of others: {error}"));
      Others::default()
    });
    if others.policy {
      let what = match plan.scope {
        None => "Windows can ask other DNS servers than those of the tunnel too",
        Some(_) => "the chosen domains do not go to the DNS servers of the tunnel",
      };
      warn!(
        target: "gpst",
        "A policy of the organization has the rules for names of this machine, and Windows ignores all others: {what}"
      );
      dns = dns.without_rules();
    }
    if dns == Dns::default() {
      return failed;
    }
    // Nothing is set that nobody would find again.
    if let Err(error) = journal.set_dns(true) {
      failed.push(format!("the journal of the DNS settings: {error}"));
      return failed;
    }
    tunnel.dns = true;
    failed.extend(self.set_adapter_dns(tunnel, &dns));
    for rule in &dns.rules {
      if let Err(error) = self.system.add_rule(rule) {
        failed.push(format!("a rule for names: {error}"));
      }
    }
    failed.extend(tell_client(self.system.as_ref()));

    let names = || dns.rules.iter().flat_map(|rule| &rule.names);
    // Without rules the line about the policy says it, and after a failure nobody
    // knows.
    if !others.policy && failed.is_empty() {
      let what = match plan.scope {
        None => "every name".to_owned(),
        Some(_) => format!(
          "the names in {} domains",
          names().filter(|name| name.starts_with('.')).count()
        ),
      };
      info!(target: "gpst", "The DNS servers of the tunnel ({}) get {what}", plan.servers.len());
    }
    let shared = names().filter(|name| others.names.iter().any(|other| other.eq_ignore_ascii_case(name)));
    let shared = shared.count();
    let theirs = others
      .names
      .iter()
      .filter(|other| names().any(|name| is_part(other, name)));
    let theirs = theirs.count();
    let mut limits = Vec::new();
    if dns.left_out > 0 {
      limits.push(format!("{} names have no room in the rules", dns.left_out));
    }
    if shared > 0 {
      // Microsoft says so of the rules of two policies.
      limits.push(format!(
        "{shared} names have a rule of another program too, and Windows may follow neither"
      ));
    }
    if theirs > 0 {
      // And that the more specific rule goes first.
      limits.push(format!("{theirs} names stay with a rule of another program"));
    }
    if others.search && !dns.search.is_empty() {
      limits.push("this machine has a search list, so short names do not get the domains of the tunnel".to_owned());
    }
    log_each(Level::Warn, "The DNS settings of the tunnel do not all work", &limits);
    failed
  }

  /// Sets the servers and the search list of the adapter, for the families that it
  /// has, and returns what failed.
  fn set_adapter_dns(&self, tunnel: &Tunnel, dns: &Dns) -> Vec<String> {
    let mut failed = Vec::new();
    for v6 in tunnel.addresses.iter().map(IpAddr::is_ipv6) {
      let servers = if v6 { &dns.servers_v6 } else { &dns.servers_v4 };
      if let Err(error) = self.system.set_dns(tunnel.interface, v6, servers, &dns.search) {
        failed.push(format!("the DNS settings of {} on the adapter: {error}", family(v6)));
      }
    }
    failed
  }

  /// Gives the gateway and the exclusions the way that the network of now has for
  /// them, without the tunnel. When that did not change, nothing is done. The
  /// service calls it too, when the machine wakes up.
  ///
  /// False when the gateway has no way, so that it is worth waiting for a network.
  /// An exclusion does not count: a network with only IPv4 never gets a way for one
  /// of IPv6. Without a tunnel it tries again to take back what is still there of an
  /// earlier one, and false means that a part of that stays.
  pub fn repair(&self) -> bool {
    self.repaired().gateway
  }

  fn repaired(&self) -> Repaired {
    let mut state = self.state();
    let State {
      journal,
      tunnel: Some(tunnel),
    } = &mut *state
    else {
      let all = self.undo(&mut state);
      return Repaired { gateway: all, all };
    };
    let rows = match self.system.rows() {
      Ok(rows) => rows,
      Err(error) => {
        log_each(Level::Error, "Failed to read the routing table", &[error.to_string()]);
        return Repaired {
          gateway: false,
          all: false,
        };
      }
    };
    let table = Table::new(rows, tunnel.interface, journal.routes());
    let [(pin, no_pin), (exclusions, no_way)] = outside(&table, tunnel.gateway, &tunnel.exclusions);
    let has_way = no_pin.is_empty();
    let all = pin.iter().chain(&exclusions).copied();
    let (new, refused): (BTreeSet<Route>, BTreeSet<Route>) = all.partition(|route| self.reach.allows(route));
    let mut failed = [no_pin, no_way].concat();
    failed.extend(
      places(&refused)
        .iter()
        .map(|route| format!("this run is not allowed to make {route}")),
    );
    let (made, not_made) = self.make(journal, &new);
    failed.extend(not_made);
    // The old ones go last, and only when the way in their place is there, so that
    // there is a way at each moment. One without another way stays: its network can
    // come back.
    let old = journal.routes().iter().filter(|old| match table.way(old.to) {
      Way::None => false,
      Way::Here => true,
      Way::Over { route, present } => route != **old && (present || made.contains(&route)),
    });
    let old: BTreeSet<Route> = old.copied().collect();
    failed.extend(self.unmake(journal, &old));

    log_each(Level::Info, "A new way outside the tunnel", &places(&made));
    log_each(Level::Error, "Failed to repair the way outside the tunnel", &failed);
    Repaired {
      gateway: has_way && pin.is_subset(&made),
      all: failed.is_empty(),
    }
  }

  /// Takes back all that we made, also when it is done twice or when the adapter
  /// is gone. A route outside the tunnel or a rule for names that could not be
  /// deleted is tried again the next time. What could not be taken from the
  /// adapter of the tunnel goes with that, which the engine closes after each
  /// attempt.
  pub fn take_back(&self) -> bool {
    self.undo(&mut self.state())
  }

  /// Gives the machine its names back, and leaves the rest of the tunnel. A stop
  /// asks for it, whatever the engine still waits for. It can be done twice, and
  /// when the adapter is gone. It can take some seconds.
  pub fn revert_dns(&self) -> bool {
    let failed = self.undo_dns(&mut self.state());
    log_each(Level::Error, "Failed to take back a part of the network", &failed);
    failed.is_empty()
  }

  /// Returns what failed.
  fn undo_dns(&self, state: &mut State) -> Vec<String> {
    let State { journal, tunnel } = state;
    let mut changed = journal.dns();
    if !self.reach.allows_dns() {
      let left = changed.then(|| "this run is not allowed to take back the DNS".to_owned());
      return left.into_iter().collect();
    }
    let (there, mut failed) = delete_rules(self.system.as_ref());
    changed |= there;
    if let Some(tunnel) = tunnel.as_mut().filter(|tunnel| tunnel.dns) {
      if self.is_there(tunnel) {
        failed.extend(self.set_adapter_dns(tunnel, &Dns::default()));
      }
      tunnel.dns = !failed.is_empty();
    }
    if !changed {
      return failed;
    }
    failed.extend(tell_client(self.system.as_ref()));
    // What failed is tried again the next time, also by the next process.
    if let Err(error) = journal.set_dns(!failed.is_empty()) {
      failed.push(format!("the journal of the DNS settings: {error}"));
    }
    failed
  }

  /// When the adapter is gone, all that lies on it is too, and its LUID can be that
  /// of an adapter of another program by now.
  fn is_there(&self, tunnel: &Tunnel) -> bool {
    let now = self.system.interface(&tunnel.adapter);
    now.is_ok_and(|now| now == tunnel.interface)
  }

  fn undo(&self, state: &mut State) -> bool {
    let mut failed = self.undo_dns(state);
    if let Some(tunnel) = state.tunnel.take()
      && self.is_there(&tunnel)
    {
      for route in tunnel.routes.iter().rev() {
        if let Err(error) = self.system.delete_route(route) {
          failed.push(format!("a route into the tunnel: {error}"));
        }
      }
      for address in tunnel.addresses.iter().rev() {
        if let Err(error) = self.system.delete_address(tunnel.interface, *address) {
          failed.push(format!("the address of {}: {error}", family(address.is_ipv6())));
        }
      }
    }
    let ours = state.journal.routes().clone();
    failed.extend(self.unmake(&mut state.journal, &ours));
    log_each(Level::Error, "Failed to take back a part of the network", &failed);
    failed.is_empty()
  }

  /// Makes `routes`, which lie on an adapter that is not ours. Returns those that
  /// are there now, and what failed.
  fn make(&self, journal: &mut Journal, routes: &BTreeSet<Route>) -> (BTreeSet<Route>, Vec<String>) {
    let new = match journal.add(routes) {
      Ok(new) => new,
      // Nothing is made that nobody would find again.
      Err(error) => return (BTreeSet::new(), vec![format!("the journal of routes: {error}")]),
    };
    let (mut there, mut failed, mut not_ours) = (BTreeSet::new(), Vec::new(), BTreeSet::new());
    for route in routes {
      let made = self.system.add_route(route, OURS);
      // Somebody else was first, or it failed. One that we made before stays ours.
      if !matches!(made, Ok(true)) && new.contains(route) {
        not_ours.insert(*route);
      }
      match made {
        Ok(_) => {
          there.insert(*route);
        }
        Err(error) => failed.push(format!("a route on interface {}: {error}", route.interface)),
      }
    }
    failed.extend(forget(journal, &not_ours));
    (there, failed)
  }

  /// Deletes `routes` of the journal, as far as they are ours, and returns what
  /// failed. That stays in it.
  fn unmake(&self, journal: &mut Journal, routes: &BTreeSet<Route>) -> Vec<String> {
    let (routes, refused): (BTreeSet<Route>, BTreeSet<Route>) =
      routes.iter().partition(|route| self.reach.allows(route));
    let refused = places(&refused).into_iter();
    let mut failed: Vec<String> = refused
      .map(|route| format!("this run is not allowed to delete {route}"))
      .collect();
    if routes.is_empty() {
      return failed;
    }
    let rows = match self.system.rows() {
      Ok(rows) => rows,
      Err(error) => {
        failed.push(format!("the routing table: {error}"));
        return failed;
      }
    };
    let there: BTreeMap<Route, bool> = rows.iter().map(|row| (row.route, row.is_ours())).collect();
    let (mut gone, mut theirs) = (BTreeSet::new(), BTreeSet::new());
    for route in routes {
      match there.get(&route) {
        None => {
          gone.insert(route);
        }
        Some(false) => {
          theirs.insert(route);
        }
        Some(true) => match self.system.delete_route(&route) {
          Ok(_) => {
            gone.insert(route);
          }
          Err(error) => failed.push(format!("a route on interface {}: {error}", route.interface)),
        },
      }
    }
    log_each(
      Level::Warn,
      "The journal names a route that somebody else made, so it stays",
      &places(&theirs),
    );
    gone.append(&mut theirs);
    failed.extend(forget(journal, &gone));
    failed
  }
}

fn forget(journal: &mut Journal, routes: &BTreeSet<Route>) -> Option<String> {
  let error = journal.remove(routes).err()?;
  Some(format!("the journal of routes: {error}"))
}

#[cfg(test)]
#[allow(
  clippy::unwrap_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]
mod tests {
  use std::{
    cell::RefCell,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
  };

  use gpst_core::core::{
    ScriptReason::{AttemptReconnect, Connect, Disconnect, PreInit, Reconnect},
    ScriptStatus::{Exited, NotStarted},
  };
  use log::{LevelFilter, Log, Metadata, Record};
  use tempfile::TempDir;

  use super::*;

  const TUNNEL: u64 = 9;
  const CABLE: u64 = 1;
  const WIFI: u64 = 2;
  const ADAPTER: &str = TestNetwork::TUNNEL;

  type Env = Vec<(String, Option<String>)>;

  fn text(route: &Route) -> String {
    let Route { to, via, interface } = route;
    if via.is_unspecified() {
      format!("{to} on interface {interface}")
    } else {
      format!("{to} over {via} on interface {interface}")
    }
  }

  thread_local! {
    static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
  }

  /// Keeps the lines of each test apart.
  struct Lines;

  impl Log for Lines {
    fn enabled(&self, _metadata: &Metadata) -> bool {
      true
    }

    fn log(&self, record: &Record) {
      LINES.with_borrow_mut(|lines| lines.push(record.args().to_string()));
    }

    fn flush(&self) {}
  }

  fn keep_lines() {
    let _ = log::set_logger(&Lines);
    log::set_max_level(LevelFilter::Trace);
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  enum Trouble {
    Fails,
    KilledBefore,
    KilledAfter,
  }

  /// A network that only these tests see.
  #[derive(Default)]
  struct Net {
    adapters: Vec<(&'static str, u64)>,
    /// What the network gives by itself. It is in `rows` too.
    given: Vec<Row>,
    /// None when the system does not tell.
    rows: Option<Vec<Row>>,
    /// Routes that are there and that `rows` does not show.
    hidden: Vec<Route>,
    addresses: Vec<(u64, IpAddr)>,
    /// The servers and the search list of the adapters, for each family.
    dns: BTreeMap<(u64, bool), (String, String)>,
    /// Those of other programs too.
    rules: Vec<Rule>,
    /// What the DNS client of the system read the last time.
    known: Vec<Rule>,
    policy: bool,
    search: bool,
    /// The settings of others cannot be read.
    unreadable: bool,
    /// Each change that was asked for.
    calls: Vec<String>,
    /// What happens at the change with this number.
    trouble: Option<(usize, Trouble)>,
  }

  #[derive(Clone, Default)]
  struct Fake(Arc<Mutex<Net>>);

  impl Fake {
    fn net(&self) -> MutexGuard<'_, Net> {
      self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn change<T>(&self, call: String, change: impl FnOnce(&mut Net) -> T) -> io::Result<T> {
      let mut net = self.net();
      let number = net.calls.len();
      net.calls.push(call);
      let trouble = net.trouble.filter(|(at, _)| *at == number).map(|(_, trouble)| trouble);
      match trouble {
        Some(Trouble::Fails) => return Err(io::Error::other("a test")),
        Some(Trouble::KilledBefore) => panic!("killed before {number}"),
        Some(Trouble::KilledAfter) | None => {}
      }
      let done = change(&mut net);
      assert_eq!(trouble, None, "killed after {number}");
      Ok(done)
    }
  }

  impl System for Fake {
    fn interface(&self, name: &str) -> io::Result<u64> {
      let net = self.net();
      let found = net.adapters.iter().find(|(adapter, _)| *adapter == name);
      found.map(|(_, luid)| *luid).ok_or(io::ErrorKind::NotFound.into())
    }

    fn rows(&self) -> io::Result<Vec<Row>> {
      self.net().rows.clone().ok_or(io::Error::other("a test"))
    }

    fn set_interface(&self, interface: u64, v6: bool, mtu: u32, metric: Option<u32>) -> io::Result<()> {
      let family = if v6 { "IPv6" } else { "IPv4" };
      let metric = metric.map_or("any".to_owned(), |metric| metric.to_string());
      let call = format!("{family} of interface {interface}: MTU {mtu}, metric {metric}");
      self.change(call, |_| ())
    }

    fn add_address(&self, interface: u64, address: IpAddr) -> io::Result<()> {
      let call = format!("+ {address} on interface {interface}");
      self.change(call, |net| net.addresses.push((interface, address)))
    }

    fn delete_address(&self, interface: u64, address: IpAddr) -> io::Result<()> {
      let call = format!("- {address} on interface {interface}");
      self.change(call, |net| net.addresses.retain(|set| *set != (interface, address)))
    }

    fn add_route(&self, route: &Route, metric: u32) -> io::Result<bool> {
      self.change(format!("+ {}", text(route)), |net| {
        let rows = net.rows.as_mut().unwrap();
        let new = !net.hidden.contains(route) && !rows.iter().any(|row| row.route == *route);
        if new {
          rows.push(Row {
            metric,
            ..row(*route, 0)
          });
        }
        new
      })
    }

    fn delete_route(&self, route: &Route) -> io::Result<bool> {
      self.change(format!("- {}", text(route)), |net| {
        let rows = net.rows.as_mut().unwrap();
        let before = rows.len();
        rows.retain(|row| row.route != *route);
        rows.len() < before
      })
    }

    fn others(&self) -> io::Result<Others> {
      let net = self.net();
      if net.unreadable {
        return Err(io::Error::other("a test"));
      }
      let theirs = net.rules.iter().filter(|rule| !is_ours(&rule.key));
      Ok(Others {
        policy: net.policy,
        search: net.search,
        names: theirs.flat_map(|rule| rule.names.clone()).collect(),
      })
    }

    fn set_dns(&self, interface: u64, v6: bool, servers: &str, search: &str) -> io::Result<()> {
      let family = if v6 { "IPv6" } else { "IPv4" };
      let call = format!("{family} of interface {interface}: DNS [{servers}], search [{search}]");
      self.change(call, |net| {
        assert!(net.adapters.contains(&(ADAPTER, interface)), "it is not ours");
        if servers.is_empty() && search.is_empty() {
          net.dns.remove(&(interface, v6));
        } else {
          net.dns.insert((interface, v6), (servers.into(), search.into()));
        }
      })
    }

    fn add_rule(&self, rule: &Rule) -> io::Result<()> {
      let number = rule_keys().position(|key| key == rule.key).unwrap();
      let call = format!("+ rule {number}: {} to {}", rule.names.join(" "), rule.servers);
      self.change(call, |net| {
        assert!(net.rules.iter().all(|other| other.key != rule.key), "it is there");
        net.rules.push(rule.clone());
      })
    }

    /// One that is not there is no change.
    fn delete_rule(&self, key: &str) -> io::Result<bool> {
      let number = rule_keys().position(|ours| ours == key).unwrap();
      if !self.net().rules.iter().any(|rule| rule.key == key) {
        return Ok(false);
      }
      self.change(format!("- rule {number}"), |net| {
        net.rules.retain(|rule| rule.key != key);
        true
      })
    }

    fn refresh_dns(&self) -> io::Result<()> {
      self.change("the DNS client reads".to_owned(), |net| {
        net.known.clone_from(&net.rules)
      })
    }
  }

  fn is_ours(key: &str) -> bool {
    rule_keys().any(|ours| ours == key)
  }

  fn route(to: &str, via: &str, interface: u64) -> Route {
    Route {
      to: to.parse().unwrap(),
      via: via.parse().unwrap(),
      interface,
    }
  }

  fn row(route: Route, interface_metric: u32) -> Row {
    Row {
      route,
      metric: 0,
      interface_metric,
      connected: true,
      loopback: false,
    }
  }

  /// The routes of a network with a router, in both families.
  fn network(interface: u64, router: &str, router_v6: &str, metric: u32) -> Vec<Row> {
    vec![
      row(route("0.0.0.0/0", router, interface), metric),
      row(route("::/0", router_v6, interface), metric),
    ]
  }

  /// The network at the cable, with an address of this machine, and Wi-Fi.
  fn home() -> Vec<Row> {
    let mut here = row(route("10.1.0.7/32", "0.0.0.0", CABLE), 25);
    here.loopback = true;
    let link = row(route("10.1.0.0/24", "0.0.0.0", CABLE), 25);
    let cable = network(CABLE, "10.1.0.1", "fe80::1", 25);
    [cable, vec![link, here], network(WIFI, "10.2.0.1", "fe80::2", 50)].concat()
  }

  fn away() -> Vec<Row> {
    network(WIFI, "10.2.0.1", "fe80::2", 50)
  }

  struct Laptop {
    fake: Fake,
    folder: TempDir,
  }

  impl Laptop {
    fn new(rows: Vec<Row>) -> Laptop {
      let laptop = Laptop {
        fake: Fake::default(),
        folder: TempDir::new().unwrap(),
      };
      laptop.adapter();
      laptop.moves(rows, true);
      laptop
    }

    /// The driver makes the adapter before each `Connect`.
    fn adapter(&self) {
      self.fake.net().adapters = vec![(ADAPTER, TUNNEL)];
    }

    /// The adapter goes, with all that is on it.
    fn no_adapter(&self) {
      let mut net = self.fake.net();
      net.adapters.clear();
      net.addresses.clear();
      net.dns.clear();
      net.rows.as_mut().unwrap().retain(|row| row.route.interface != TUNNEL);
    }

    /// Another network. `drops` when the system takes the routes of the old one
    /// away that others made.
    fn moves(&self, rows: Vec<Row>, drops: bool) {
      let mut net = self.fake.net();
      let mut left = net.rows.take().unwrap_or_default();
      left.retain(|row| !net.given.contains(row) && (!drops || row.route.interface == TUNNEL));
      net.rows = Some([left, rows.clone()].concat());
      net.given = rows;
    }

    fn trouble(&self, trouble: Option<(usize, Trouble)>) {
      self.fake.net().trouble = trouble;
    }

    fn start<R: Reach>(&self, reach: R) -> Machine<R> {
      let folder = Folder::at(self.folder.path()).unwrap();
      Machine::with(Box::new(self.fake.clone()), &folder, reach).unwrap()
    }

    fn machine(&self) -> Machine<WholeMachine> {
      self.start(WholeMachine)
    }

    /// The calls since the last time.
    fn calls(&self) -> Vec<String> {
      std::mem::take(&mut self.fake.net().calls)
    }

    /// Whether nothing is left of us, on any adapter and in the names.
    fn is_clean(&self) -> bool {
      let net = self.fake.net();
      let sorted = |rows: &[Row]| rows.iter().map(|row| row.route).collect::<BTreeSet<_>>();
      let on_adapters = net.addresses.is_empty() && net.dns.is_empty();
      on_adapters && sorted(net.rows.as_ref().unwrap()) == sorted(&net.given) && self.has_its_names(&net)
    }

    /// Whether the DNS client follows no rule of ours, and no other is lost.
    fn has_its_names(&self, net: &Net) -> bool {
      !net.rules.iter().any(|rule| is_ours(&rule.key)) && net.known == net.rules
    }
  }

  fn env(more: &[(&str, &str)]) -> Env {
    let always = [
      ("VPNGATEWAY", "192.0.2.10"),
      ("TUNDEV", ADAPTER),
      ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
      ("INTERNAL_IP4_MTU", "1400"),
    ];
    changed(changed(Env::new(), &always), more)
  }

  fn changed(mut env: Env, changes: &[(&str, &str)]) -> Env {
    for (name, value) in changes {
      env.retain(|(set, _)| set != name);
      env.push((name.to_string(), Some(value.to_string())));
    }
    env
  }

  /// All traffic goes into the tunnel.
  fn full() -> Env {
    env(&[("INTERNAL_IP6_ADDRESS", "fd00::2")])
  }

  /// Some networks go into the tunnel, without the gateway.
  fn split() -> Env {
    env(&[
      ("INTERNAL_IP6_ADDRESS", "fd00::2"),
      ("CISCO_SPLIT_INC", "1"),
      ("CISCO_SPLIT_INC_0_ADDR", "10.20.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
      ("CISCO_IPV6_SPLIT_INC", "1"),
      ("CISCO_IPV6_SPLIT_INC_0_ADDR", "fd00:20::"),
      ("CISCO_IPV6_SPLIT_INC_0_MASKLEN", "48"),
      ("CISCO_SPLIT_EXC", "1"),
      ("CISCO_SPLIT_EXC_0_ADDR", "10.20.5.0"),
      ("CISCO_SPLIT_EXC_0_MASKLEN", "24"),
      ("CISCO_IPV6_SPLIT_EXC", "1"),
      ("CISCO_IPV6_SPLIT_EXC_0_ADDR", "fd00:20:5::"),
      ("CISCO_IPV6_SPLIT_EXC_0_MASKLEN", "64"),
    ])
  }

  /// All traffic and every name go into the tunnel.
  fn full_names() -> Env {
    let names = [
      ("INTERNAL_IP4_DNS", "10.0.0.53 fd00::53"),
      ("CISCO_DEF_DOMAIN", "example.com"),
    ];
    changed(full(), &names)
  }

  /// Some networks, and the names in the domains of the gateway and the user.
  fn split_names() -> Env {
    let names = [
      ("INTERNAL_IP4_DNS", "10.20.0.53 fd00:20::53"),
      ("CISCO_DEF_DOMAIN", "example.com"),
      ("GP_DNS_DOMAINS", "corp.example"),
    ];
    changed(split(), &names)
  }

  const DONE: ScriptStatus = Exited(0);

  #[test]
  fn each_part_is_set_in_its_order_and_taken_back() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(PreInit, &split()), DONE);
    assert_eq!(laptop.calls(), [""; 0]);
    assert_eq!(machine.run(Connect, &split()), DONE);
    assert_eq!(
      laptop.calls(),
      [
        "+ 192.0.2.10/32 over 10.1.0.1 on interface 1",
        "IPv4 of interface 9: MTU 1400, metric any",
        "+ 10.0.0.2 on interface 9",
        "IPv6 of interface 9: MTU 1400, metric any",
        "+ fd00::2 on interface 9",
        "+ 10.20.5.0/24 over 10.1.0.1 on interface 1",
        "+ fd00:20:5::/64 over fe80::1 on interface 1",
        "+ 10.20.0.0/16 on interface 9",
        "+ fd00:20::/48 on interface 9",
      ]
    );
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    assert_eq!(machine.run(Reconnect, &split()), DONE);
    assert_eq!(laptop.calls(), [""; 0], "the way did not change");
    assert_eq!(machine.run(Disconnect, &split()), DONE);
    assert_eq!(
      laptop.calls(),
      [
        "- fd00:20::/48 on interface 9",
        "- 10.20.0.0/16 on interface 9",
        "- fd00::2 on interface 9",
        "- 10.0.0.2 on interface 9",
        "- 10.20.5.0/24 over 10.1.0.1 on interface 1",
        "- 192.0.2.10/32 over 10.1.0.1 on interface 1",
        "- fd00:20:5::/64 over fe80::1 on interface 1",
      ]
    );
    assert!(laptop.is_clean());

    assert_eq!(machine.run(Connect, &full()), DONE);
    assert_eq!(
      laptop.calls(),
      [
        "+ 192.0.2.10/32 over 10.1.0.1 on interface 1",
        "IPv4 of interface 9: MTU 1400, metric 0",
        "+ 10.0.0.2 on interface 9",
        "IPv6 of interface 9: MTU 1400, metric 0",
        "+ fd00::2 on interface 9",
        "+ 0.0.0.0/0 on interface 9",
        "+ ::/0 on interface 9",
      ]
    );
  }

  #[test]
  fn names_go_into_the_tunnel_last_and_come_back_first() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    let last = |env: &Env, count: usize| {
      assert_eq!(machine.run(PreInit, env), DONE);
      assert_eq!(laptop.calls(), [""; 0]);
      assert_eq!(machine.run(Connect, env), DONE);
      let calls = laptop.calls();
      assert_eq!(machine.run(AttemptReconnect, env), DONE);
      assert_eq!(machine.run(Reconnect, env), DONE);
      assert_eq!(laptop.calls(), [""; 0], "the names stay as they are");
      calls[calls.len() - count..].to_vec()
    };
    assert_eq!(
      last(&split_names(), 6),
      [
        "+ 10.20.0.53/32 on interface 9",
        "+ fd00:20::53/128 on interface 9",
        "IPv4 of interface 9: DNS [], search [example.com]",
        "IPv6 of interface 9: DNS [], search [example.com]",
        "+ rule 0: .corp.example .example.com corp.example example.com to 10.20.0.53;fd00:20::53",
        "the DNS client reads",
      ]
    );
    assert_eq!(machine.run(Disconnect, &split_names()), DONE);
    assert_eq!(
      laptop.calls()[..5],
      [
        "- rule 0",
        "IPv4 of interface 9: DNS [], search []",
        "IPv6 of interface 9: DNS [], search []",
        "the DNS client reads",
        "- fd00:20::53/128 on interface 9",
      ]
    );
    assert!(laptop.is_clean());

    assert_eq!(
      last(&full_names(), 6),
      [
        "+ 0.0.0.0/0 on interface 9",
        "+ ::/0 on interface 9",
        "IPv4 of interface 9: DNS [10.0.0.53], search [example.com]",
        "IPv6 of interface 9: DNS [fd00::53], search [example.com]",
        "+ rule 0: . to 10.0.0.53;fd00::53",
        "the DNS client reads",
      ]
    );
    assert_eq!(machine.run(Disconnect, &full_names()), DONE);
    assert!(laptop.is_clean());

    // The gateway names no server, or none that is one, and then no other setting
    // of it counts.
    laptop.calls();
    for servers in ["", "0.0.0.0 dns.example.com"] {
      let env = changed(split_names(), &[("INTERNAL_IP4_DNS", servers)]);
      for reason in [Connect, Disconnect] {
        assert_eq!(machine.run(reason, &env), DONE);
        assert!(!laptop.calls().iter().any(|call| is_of_names(call)), "{servers}");
      }
    }
  }

  fn is_of_names(call: &str) -> bool {
    ["DNS", "rule", "search"].iter().any(|word| call.contains(word))
  }

  #[test]
  fn names_come_back_alone_and_only_once() {
    for env in [split_names(), full_names()] {
      let laptop = Laptop::new(home());
      let machine = laptop.machine();
      assert!(machine.revert_dns(), "there is no tunnel");
      assert_eq!(laptop.calls(), [""; 0]);
      assert_eq!(machine.run(Connect, &env), DONE);
      laptop.calls();
      assert!(machine.revert_dns());
      let calls = laptop.calls();
      assert_eq!(calls.len(), 4);
      assert!(calls.iter().all(|call| is_of_names(call)), "{calls:?}");
      assert!(laptop.has_its_names(&laptop.fake.net()));
      assert!(machine.revert_dns());
      assert_eq!(laptop.calls(), [""; 0]);
      assert_eq!(machine.run(Disconnect, &env), DONE);
      assert!(!laptop.calls().iter().any(|call| is_of_names(call)));
      assert!(laptop.is_clean());

      // The adapter is gone, and another program has its number.
      assert_eq!(machine.run(Connect, &env), DONE);
      laptop.no_adapter();
      laptop.fake.net().adapters.push(("other", TUNNEL));
      laptop.calls();
      assert!(machine.revert_dns());
      assert_eq!(laptop.calls(), ["- rule 0", "the DNS client reads"]);
      assert_eq!(machine.run(Disconnect, &env), DONE);
      assert!(laptop.is_clean());
    }
  }

  #[test]
  fn names_that_did_not_come_back_are_tried_again() {
    for number in 0..4 {
      let laptop = Laptop::new(home());
      let machine = laptop.machine();
      assert_eq!(machine.run(Connect, &full_names()), DONE);
      laptop.calls();
      laptop.trouble(Some((number, Trouble::Fails)));
      assert!(!machine.revert_dns());
      assert_eq!(laptop.calls().len(), 4, "the rest is done");
      laptop.trouble(None);
      if number == 0 {
        assert!(machine.revert_dns());
        assert_eq!(laptop.calls().len(), 4);
      } else {
        assert_eq!(machine.run(Disconnect, &full_names()), DONE);
      }
      assert!(laptop.has_its_names(&laptop.fake.net()), "{number}");
      assert!(machine.revert_dns());

      // At a wake-up without a tunnel.
      assert_eq!(machine.run(Connect, &full_names()), DONE);
      laptop.calls();
      laptop.trouble(Some((number, Trouble::Fails)));
      assert_eq!(machine.run(Disconnect, &full_names()), Exited(1));
      laptop.trouble(None);
      laptop.no_adapter();
      assert!(machine.repair());
      assert!(laptop.is_clean(), "{number}");
    }
  }

  #[test]
  fn a_policy_for_names_is_followed_and_told() {
    keep_lines();
    let laptop = Laptop::new(home());
    laptop.fake.net().policy = true;
    let machine = laptop.machine();
    let told = |what: &str| {
      let lines = LINES.take();
      assert!(
        lines
          .iter()
          .any(|line| line.contains("A policy of the organization") && line.contains(what)),
        "{lines:?}"
      );
      assert!(!lines.iter().any(|line| line.contains(") get ")), "{lines:?}");
    };
    LINES.take();
    assert_eq!(machine.run(Connect, &split_names()), DONE);
    told("the chosen domains do not go");
    assert!(!laptop.calls().iter().any(|call| is_of_names(call)));
    assert_eq!(machine.run(Disconnect, &split_names()), DONE);
    assert!(laptop.is_clean());

    laptop.calls();
    assert_eq!(machine.run(Connect, &full_names()), DONE);
    told("Windows can ask other DNS servers");
    let calls = laptop.calls();
    assert_eq!(
      calls[calls.len() - 3..],
      [
        "IPv4 of interface 9: DNS [10.0.0.53], search [example.com]",
        "IPv6 of interface 9: DNS [fd00::53], search [example.com]",
        "the DNS client reads",
      ]
    );
    assert_eq!(machine.run(Disconnect, &full_names()), DONE);
    assert!(laptop.is_clean());

    assert_eq!(machine.run(Connect, &full()), DONE);
    assert!(
      !LINES.take().iter().any(|line| line.contains("policy")),
      "it changes nothing"
    );
  }

  /// A laptop on which the change of `Connect` that begins with `what` failed, and
  /// what the log says of it.
  fn failing(env: &Env, what: &str) -> (Laptop, Machine<WholeMachine>, Vec<String>) {
    let laptop = Laptop::new(home());
    assert_eq!(laptop.machine().run(Connect, env), DONE);
    let number = laptop.calls().iter().position(|call| call.starts_with(what)).unwrap();
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    laptop.trouble(Some((number, Trouble::Fails)));
    LINES.take();
    assert_eq!(machine.run(Connect, env), Exited(1), "{what}");
    laptop.trouble(None);
    (laptop, machine, LINES.take())
  }

  #[test]
  fn a_dns_server_without_a_way_into_the_tunnel_gets_no_names() {
    for (env, servers, left) in [
      (split_names(), "10.9.0.53", None),
      (split_names(), "10.9.0.53 10.20.0.53", Some("10.20.0.53")),
      // In the exclusion, which goes before the wider network.
      (split_names(), "10.20.5.53", None),
      // Another route leads there.
      (split_names(), "10.20.0.53", Some("10.20.0.53")),
      (full_names(), "10.0.0.53", Some("10.0.0.53")),
    ] {
      let env = changed(env, &[("INTERNAL_IP4_DNS", servers)]);
      let route = format!("+ {}/32", servers.split(' ').next().unwrap());
      let (laptop, machine, _) = failing(&env, &route);
      let known = laptop.fake.net().known.clone();
      let got: Vec<&str> = known.iter().map(|rule| rule.servers.as_str()).collect();
      assert_eq!(got, left.into_iter().collect::<Vec<_>>(), "{servers}");
      assert_eq!(machine.run(Disconnect, &env), DONE);
      assert!(laptop.is_clean());
    }
  }

  #[test]
  fn the_log_does_not_say_that_names_go_into_the_tunnel_after_a_failure() {
    keep_lines();
    for env in [split_names(), full_names()] {
      for what in ["IPv4 of interface 9: DNS", "+ rule 0", "the DNS client reads"] {
        let (.., lines) = failing(&env, what);
        assert!(!lines.iter().any(|line| line.contains(") get ")), "{what}: {lines:?}");
      }
    }
  }

  /// There can be a policy then, and Windows would ignore the rules.
  #[test]
  fn settings_of_others_that_cannot_be_read_are_told() {
    keep_lines();
    for env in [split_names(), full_names()] {
      let laptop = Laptop::new(home());
      laptop.fake.net().unreadable = true;
      let machine = laptop.machine();
      LINES.take();
      assert_eq!(machine.run(Connect, &env), Exited(1));
      let lines = LINES.take();
      let told = "Failed to set a part of the network: the rules for names of others: a test (1)";
      assert!(lines.iter().any(|line| line == told), "{lines:?}");
      assert!(!lines.iter().any(|line| line.contains(") get ")), "{lines:?}");
      assert_eq!(laptop.fake.net().known.len(), 1, "the rules are set all the same");
      assert_eq!(machine.run(Disconnect, &env), DONE);
      assert!(laptop.is_clean());
    }
  }

  /// Rules of another program. One is for a name that ours are for too, and one for
  /// a part of those.
  fn theirs() -> Vec<Rule> {
    let rule = |key: &str, names: &[&str]| Rule {
      key: key.to_owned(),
      names: names.iter().map(|name| name.to_string()).collect(),
      servers: "10.9.0.53".to_owned(),
    };
    vec![
      rule(
        "{00000000-0000-4000-8000-000000000001}",
        &[".Example.com", "host.CORP.example", "notexample.com"],
      ),
      rule("another program", &[]),
    ]
  }

  #[test]
  fn the_rules_of_other_programs_stay() {
    keep_lines();
    for env in [split_names(), full_names()] {
      let laptop = Laptop::new(home());
      laptop.fake.net().rules = theirs();
      laptop.fake.net().known = theirs();
      let machine = laptop.machine();
      LINES.take();
      assert_eq!(machine.run(Connect, &env), DONE);
      let lines = LINES.take();
      let told = |what: &str| lines.iter().any(|line| line.contains(what));
      let split = env == split_names();
      assert_eq!(told("1 names have a rule of another program too"), split, "{lines:?}");
      assert_eq!(told("1 names stay with a rule of another program"), split, "{lines:?}");
      assert_eq!(told("3 names stay with a rule of another program"), !split, "{lines:?}");
      // Killed.
      drop(machine);
      laptop.no_adapter();
      assert_eq!(laptop.fake.net().known.len(), 3);
      let machine = laptop.machine();
      assert_eq!(laptop.fake.net().rules, theirs());
      assert!(laptop.is_clean());
      laptop.adapter();
      assert_eq!(machine.run(Connect, &env), DONE);
      assert_eq!(machine.run(Disconnect, &env), DONE);
      assert_eq!(laptop.fake.net().rules, theirs());
      assert!(laptop.is_clean());
    }
  }

  #[test]
  fn a_search_list_of_the_machine_is_told() {
    keep_lines();
    let laptop = Laptop::new(home());
    laptop.fake.net().search = true;
    let machine = laptop.machine();
    for (env, told) in [
      (split_names(), true),
      (changed(split_names(), &[("CISCO_DEF_DOMAIN", "")]), false),
    ] {
      LINES.take();
      assert_eq!(machine.run(Connect, &env), DONE);
      let lines = LINES.take();
      assert_eq!(
        lines.iter().any(|line| line.contains("has a search list")),
        told,
        "{lines:?}"
      );
    }
  }

  /// Rules are kept over a crash, and not over a restart of the machine.
  #[test]
  fn names_come_back_without_the_journal_and_after_a_restart() {
    const DELETED: &str = "- rule 0";
    const TOLD: &str = "the DNS client reads";
    // The journal, when it is not the one that the process left. Whether the rule is
    // gone, and whether the DNS client knows that.
    for (journal, gone, known, expected) in [
      (None, true, true, &[TOLD][..]),
      (Some(""), true, true, &[]),
      (Some(""), false, false, &[DELETED, TOLD]),
      (Some("?\n"), false, false, &[DELETED, TOLD]),
      // Killed between the two.
      (Some("?\n"), true, false, &[TOLD]),
    ] {
      let laptop = Laptop::new(home());
      assert_eq!(laptop.machine().run(Connect, &full_names()), DONE);
      laptop.no_adapter();
      laptop.moves(home(), true);
      if let Some(text) = journal {
        fs::write(laptop.folder.path().join("routes.journal"), text).unwrap();
      }
      if gone {
        laptop.fake.net().rules.clear();
      }
      if known {
        laptop.fake.net().known.clear();
      }
      laptop.calls();
      laptop.machine();
      assert_eq!(laptop.calls(), expected, "{journal:?}");
      assert!(laptop.is_clean(), "{journal:?}");
      laptop.machine();
      assert_eq!(laptop.calls(), [""; 0], "once is enough");
    }
  }

  #[test]
  fn names_come_back_when_the_journal_cannot_be_opened() {
    keep_lines();
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &full_names()), DONE);
    laptop.calls();
    // A folder has the place of the journal.
    let other = TempDir::new().unwrap();
    fs::create_dir(other.path().join("routes.journal")).unwrap();
    let [folder, other] = [&laptop.folder, &other].map(|folder| Folder::at(folder.path()).unwrap());
    let start = |folder: &Folder| Machine::with(Box::new(laptop.fake.clone()), folder, WholeMachine).err();
    let refused = start(&folder).unwrap();
    assert_eq!(refused.kind(), io::ErrorKind::ResourceBusy);
    assert_eq!(laptop.calls(), [""; 0], "the tunnel of another process keeps its names");

    // Killed.
    drop(machine);
    laptop.no_adapter();
    let run = TestNetwork { cards: vec![CABLE] };
    assert!(Machine::with(Box::new(laptop.fake.clone()), &other, run).is_err());
    assert_eq!(laptop.calls(), [""; 0], "a run for tests changes no names");
    LINES.take();
    for (trouble, calls) in [
      (Some((0, Trouble::Fails)), &["- rule 0", "the DNS client reads"][..]),
      (Some((1, Trouble::Fails)), &["- rule 0", "the DNS client reads"]),
      (None, &["the DNS client reads"]),
    ] {
      laptop.trouble(trouble);
      assert_ne!(start(&other).unwrap().kind(), io::ErrorKind::ResourceBusy);
      assert_eq!(laptop.calls(), calls);
      let told = LINES.take().iter().any(|line| line.contains("a test"));
      assert_eq!(told, trouble.is_some());
    }
    assert!(laptop.has_its_names(&laptop.fake.net()));
  }

  /// How many changes `Connect` makes.
  fn changes(env: &Env) -> usize {
    let laptop = Laptop::new(home());
    assert_eq!(laptop.machine().run(Connect, env), DONE);
    laptop.calls().len()
  }

  #[test]
  fn a_disconnect_takes_back_what_was_done_before_a_failure() {
    // Whether the tunnel starts without the part that fails.
    for (env, starts) in [
      (split(), "yes no no yes yes yes yes yes yes"),
      (full(), "no no no yes yes no yes"),
      (
        split_names(),
        "yes no no yes yes yes yes yes yes yes yes yes yes yes yes",
      ),
      (full_names(), "no no no yes yes yes yes no yes yes yes yes yes"),
    ] {
      let starts: Vec<bool> = starts.split(' ').map(|starts| starts == "yes").collect();
      assert_eq!(changes(&env), starts.len());
      for (number, starts) in starts.into_iter().enumerate() {
        let laptop = Laptop::new(home());
        let machine = laptop.machine();
        laptop.trouble(Some((number, Trouble::Fails)));
        let status = machine.run(Connect, &env);
        let calls = laptop.calls();
        let failed = &calls[number];
        match status {
          Exited(1) => assert!(starts, "{failed}"),
          NotStarted(why) => assert!(!starts && why.contains("a test"), "{failed}: {why}"),
          status => panic!("{failed}: {status:?}"),
        }
        laptop.trouble(None);
        assert_eq!(machine.run(Disconnect, &env), DONE, "{failed}");
        assert!(laptop.is_clean(), "{failed}");
        laptop.calls();
        assert_eq!(machine.run(Disconnect, &env), DONE, "{failed}");
        drop(machine);
        laptop.machine();
        assert_eq!(laptop.calls(), [""; 0], "nothing is left to do: {failed}");
      }
    }
  }

  #[test]
  fn what_a_disconnect_could_not_take_back_goes_later() {
    for (env, deletes) in [(split(), 7), (split_names(), 13), (full_names(), 11)] {
      for number in 0..deletes {
        for again in ["disconnect", "connect", "a wake-up", "the next process"] {
          let laptop = Laptop::new(home());
          let machine = laptop.machine();
          assert_eq!(machine.run(Connect, &env), DONE);
          laptop.calls();
          laptop.trouble(Some((number, Trouble::Fails)));
          assert_eq!(machine.run(Disconnect, &env), Exited(1));
          assert_eq!(laptop.calls().len(), deletes, "the rest is done");
          laptop.trouble(None);
          // As the engine does after each attempt.
          laptop.no_adapter();
          match again {
            "disconnect" => assert_eq!(machine.run(Disconnect, &env), DONE),
            "connect" => {
              laptop.adapter();
              assert_eq!(machine.run(Connect, &env), DONE);
              assert_eq!(machine.run(Disconnect, &env), DONE);
            }
            "a wake-up" => assert!(machine.repair()),
            _ => {
              drop(machine);
              laptop.machine();
            }
          }
          assert!(laptop.is_clean(), "{number}, {again}");
        }
      }
    }
  }

  #[test]
  fn an_adapter_that_is_gone_takes_its_part_with_it() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &full()), DONE);
    laptop.no_adapter();
    // Another program gets the same LUID, with the same route.
    let other = row(route("0.0.0.0/0", "0.0.0.0", TUNNEL), 5);
    laptop.fake.net().adapters.push(("other", TUNNEL));
    laptop.fake.net().rows.as_mut().unwrap().push(other);
    laptop.fake.net().given.push(other);
    laptop.calls();
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert_eq!(laptop.calls(), ["- 192.0.2.10/32 over 10.1.0.1 on interface 1"]);
    assert!(laptop.is_clean());
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert_eq!(laptop.calls(), [""; 0]);

    // The adapter was never there.
    laptop.fake.net().adapters.clear();
    let status = machine.run(Connect, &full());
    assert!(
      matches!(&status, NotStarted(why) if why.contains(ADAPTER)),
      "{status:?}"
    );
    assert_eq!(laptop.calls(), [""; 0]);
  }

  /// Runs a tunnel on a laptop that changes its network, and that kills the
  /// process at the change `number`. False when there is no such change.
  fn killed(env: &Env, number: usize, trouble: Trouble, drops: bool) -> bool {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    laptop.trouble(Some((number, trouble)));
    let run = catch_unwind(AssertUnwindSafe(|| {
      machine.run(Connect, env);
      laptop.moves(away(), drops);
      machine.run(AttemptReconnect, env);
      machine.run(Disconnect, env);
    }));
    if run.is_ok() {
      return false;
    }
    laptop.trouble(None);
    drop(machine);
    laptop.no_adapter();
    let what = format!("{number}, {trouble:?}: {:?}", laptop.calls());
    laptop.machine();
    assert!(laptop.is_clean(), "{what}");
    laptop.calls();
    laptop.machine();
    assert_eq!(laptop.calls(), [""; 0], "once is enough: {what}");
    true
  }

  #[test]
  fn the_next_start_takes_back_what_a_killed_process_left() {
    for env in [split(), full(), split_names(), full_names()] {
      for trouble in [Trouble::KilledBefore, Trouble::KilledAfter] {
        for drops in [true, false] {
          let number = (0..).take_while(|number| killed(&env, *number, trouble, drops)).count();
          assert!(number > changes(&env), "{number}");
        }
      }
    }
  }

  #[test]
  fn a_route_of_somebody_else_stays() {
    let theirs = [
      route("192.0.2.10/32", "10.2.0.1", WIFI),
      route("10.20.5.0/24", "10.1.0.1", CABLE),
    ];
    let mut rows = home();
    rows.extend(theirs.map(|route| row(route, 25)));
    let laptop = Laptop::new(rows);
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &split()), DONE);
    let outside = |calls: Vec<String>| {
      let calls = calls.into_iter().filter(|call| !call.contains("interface 9"));
      calls.collect::<Vec<_>>()
    };
    assert_eq!(
      outside(laptop.calls()),
      ["+ fd00:20:5::/64 over fe80::1 on interface 1"]
    );
    assert_eq!(machine.run(Disconnect, &split()), DONE);
    assert!(laptop.is_clean());

    // They make it after our look at the table.
    let laptop = Laptop::new(home());
    let ours = route("192.0.2.10/32", "10.1.0.1", CABLE);
    laptop.fake.net().hidden.push(ours);
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &full()), DONE);
    laptop.calls();
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert_eq!(outside(laptop.calls()), [""; 0]);

    // Ours is not in the table at one look. The one at the next look says itself
    // whose it is.
    for (metric, expected) in [(OURS, &["- 192.0.2.10/32 over 10.1.0.1 on interface 1"][..]), (0, &[])] {
      laptop.fake.net().hidden.clear();
      laptop.moves(home(), true);
      assert_eq!(machine.run(Connect, &full()), DONE);
      laptop.fake.net().hidden.push(ours);
      laptop.fake.net().rows.as_mut().unwrap().retain(|row| row.route != ours);
      assert_eq!(machine.run(AttemptReconnect, &full()), DONE);
      laptop.fake.net().hidden.clear();
      let by_now = Row {
        metric,
        ..row(ours, 25)
      };
      laptop.fake.net().rows.as_mut().unwrap().push(by_now);
      laptop.calls();
      assert_eq!(machine.run(Disconnect, &full()), DONE);
      assert_eq!(outside(laptop.calls()), expected);
    }
  }

  /// A program could change it as long as others could write in the folder.
  #[test]
  fn a_journal_that_somebody_changed_takes_no_route_of_others_away() {
    keep_lines();
    let laptop = Laptop::new(home());
    let mut rows = home();
    // The route to the gateway of another VPN, and what a user made.
    rows.push(row(route("198.51.100.7/32", "10.1.0.1", CABLE), 25));
    rows.push(row(route("172.16.0.0/12", "10.1.0.9", CABLE), 25));
    laptop.moves(rows.clone(), true);
    assert_eq!(laptop.machine().run(Connect, &full()), DONE);
    laptop.no_adapter();

    let journal = laptop.folder.path().join("routes.journal");
    let mut text = fs::read_to_string(&journal).unwrap();
    for Route { to, via, interface } in rows.iter().map(|row| row.route) {
      text.push_str(&format!("+ {to} {via} {interface}\n"));
    }
    text.push_str("+ 203.0.113.0/24 10.1.0.1 1\n");
    fs::write(&journal, text).unwrap();
    laptop.calls();
    LINES.take();
    laptop.machine();
    assert_eq!(
      laptop.calls(),
      ["- 192.0.2.10/32 over 10.1.0.1 on interface 1"],
      "only the one that we made"
    );
    assert!(laptop.is_clean());
    let said = "The journal names a route that somebody else made, so it stays: a route on interface";
    let lines = LINES.take();
    let cable = rows.iter().filter(|row| row.route.interface == CABLE).count();
    for (interface, count) in [(CABLE, cable), (WIFI, 2)] {
      let line = format!("{said} {interface} ({count})");
      assert!(lines.contains(&line), "{line}: {lines:?}");
    }
    LINES.take();
    laptop.machine();
    assert_eq!((laptop.calls(), LINES.take()), (vec![], vec![]), "once is enough");
  }

  #[test]
  fn nothing_is_deleted_while_nobody_knows_whose_a_route_is() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &full()), DONE);
    laptop.no_adapter();
    laptop.calls();
    let rows = laptop.fake.net().rows.take();
    assert_eq!(machine.run(Disconnect, &full()), Exited(1));
    assert_eq!(laptop.calls(), [""; 0]);
    laptop.fake.net().rows = rows;
    assert_eq!(machine.run(Disconnect, &full()), DONE);
    assert!(laptop.is_clean());
  }

  #[test]
  fn a_reconnect_finds_the_way_of_the_network_of_now() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(AttemptReconnect, &full()), DONE, "there is no tunnel");
    assert_eq!(machine.run(Connect, &split()), DONE);
    laptop.calls();

    // From the cable to Wi-Fi.
    laptop.moves(away(), false);
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    assert_eq!(
      laptop.calls(),
      [
        "+ 10.20.5.0/24 over 10.2.0.1 on interface 2",
        "+ 192.0.2.10/32 over 10.2.0.1 on interface 2",
        "+ fd00:20:5::/64 over fe80::2 on interface 2",
        "- 10.20.5.0/24 over 10.1.0.1 on interface 1",
        "- 192.0.2.10/32 over 10.1.0.1 on interface 1",
        "- fd00:20:5::/64 over fe80::1 on interface 1",
      ]
    );

    // The adapter was down for a moment, and Windows dropped its routes.
    laptop.moves(away(), true);
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    let again = laptop.calls();
    assert_eq!(again.len(), 3);
    assert!(again.iter().all(|call| call.starts_with('+')), "{again:?}");
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    assert_eq!(laptop.calls(), [""; 0]);

    // Without a network the old way stays, as it can come back.
    laptop.moves(Vec::new(), false);
    assert_eq!(machine.run(AttemptReconnect, &split()), Exited(1));
    assert_eq!(laptop.calls(), [""; 0]);
    let rows = laptop.fake.net().rows.take();
    assert_eq!(machine.run(AttemptReconnect, &split()), Exited(1));
    assert_eq!(laptop.calls(), [""; 0]);
    laptop.fake.net().rows = rows;

    // Another network on the same adapter.
    laptop.moves(network(WIFI, "10.3.0.1", "fe80::3", 50), false);
    assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
    assert_eq!(laptop.calls().len(), 6);
    assert_eq!(machine.run(Disconnect, &split()), DONE);
    assert!(laptop.is_clean());
  }

  /// A split tunnel of both families wakes up on a network with IPv4 only.
  #[test]
  fn an_exclusion_without_a_way_is_no_reason_to_wait_for_a_network() {
    let mut v4_only = away();
    v4_only.retain(|row| row.route.to.addr().is_ipv4());
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    assert_eq!(machine.run(Connect, &split()), DONE);
    laptop.moves(v4_only, true);
    assert!(machine.repair());
    let rows = laptop.fake.net().rows.clone().unwrap();
    for to in ["192.0.2.10/32", "10.20.5.0/24"] {
      let way = route(to, "10.2.0.1", WIFI);
      assert!(rows.iter().any(|row| row.route == way), "{to}");
    }
    assert_eq!(machine.run(AttemptReconnect, &split()), Exited(1), "the engine is told");

    laptop.moves(Vec::new(), true);
    assert!(!machine.repair(), "the gateway has no way");
    laptop.fake.net().rows = None;
    assert!(!machine.repair(), "nobody knows");
  }

  #[test]
  fn only_a_change_that_the_gateway_needs_counts_as_no_network() {
    // Three routes are made, the one to the gateway as the second, and then three
    // are deleted.
    for number in 0..6 {
      let laptop = Laptop::new(home());
      let machine = laptop.machine();
      assert_eq!(machine.run(Connect, &split()), DONE);
      laptop.moves(away(), false);
      laptop.calls();
      laptop.trouble(Some((number, Trouble::Fails)));
      let there = machine.repair();
      assert_eq!(there, number != 1, "{:?}", laptop.calls());
    }
  }

  #[test]
  fn an_old_way_stays_until_the_new_one_is_there() {
    keep_lines();
    // Both networks are there from now on. Three routes are made, and then three
    // are deleted.
    for number in 0..6 {
      let laptop = Laptop::new(away());
      let machine = laptop.machine();
      assert_eq!(machine.run(Connect, &split()), DONE);
      laptop.moves(home(), false);
      laptop.calls();
      LINES.take();
      laptop.trouble(Some((number, Trouble::Fails)));
      assert_eq!(machine.run(AttemptReconnect, &split()), Exited(1));
      let calls = laptop.calls();
      let rows = || laptop.fake.net().rows.clone().unwrap();
      for to in ["192.0.2.10/32", "10.20.5.0/24", "fd00:20:5::/64"] {
        let to: IpNet = to.parse().unwrap();
        assert!(rows().iter().any(|row| row.route.to == to), "{to}, {number}: {calls:?}");
      }
      let made = if number < 3 { 2 } else { 3 };
      let line = format!("A new way outside the tunnel: a route on interface 1 ({made})");
      let lines = LINES.take();
      assert!(lines.contains(&line), "{number}: {lines:?}");

      laptop.trouble(None);
      assert_eq!(machine.run(AttemptReconnect, &split()), DONE, "it is tried again");
      let old = |row: &Row| row.route.interface == WIFI && row.route.to.prefix_len() > 0;
      assert!(!rows().iter().any(old), "{number}");
      assert_eq!(machine.run(Disconnect, &split()), DONE);
      assert!(laptop.is_clean(), "{number}");
    }
  }

  #[test]
  fn ipv6_beside_the_tunnel_has_no_exclusions() {
    // Its MTU, and its address.
    for number in [3, 4] {
      let laptop = Laptop::new(home());
      let machine = laptop.machine();
      laptop.trouble(Some((number, Trouble::Fails)));
      assert_eq!(machine.run(Connect, &split()), Exited(1));
      assert_eq!(
        laptop.calls()[number + 1..],
        [
          "+ 10.20.5.0/24 over 10.1.0.1 on interface 1",
          "+ 10.20.0.0/16 on interface 9",
        ]
      );
      laptop.trouble(None);

      // A network without IPv6 lacks nothing.
      let mut v4_only = away();
      v4_only.retain(|row| row.route.to.addr().is_ipv4());
      laptop.moves(v4_only, true);
      assert_eq!(machine.run(AttemptReconnect, &split()), DONE);
      assert_eq!(machine.run(Disconnect, &split()), DONE);
      assert!(laptop.is_clean());
    }
  }

  #[test]
  fn the_way_to_the_gateway_is_the_one_that_it_has_now() {
    let specific = row(route("192.0.2.0/24", "10.2.0.9", WIFI), 50);
    let mut both = home();
    both.push(specific);
    let mut wifi_first = home();
    wifi_first[0].metric = 100;
    let v6_only = [("INTERNAL_IP4_ADDRESS", ""), ("INTERNAL_IP6_ADDRESS", "fd00::2")];
    let inside = [
      ("CISCO_SPLIT_INC", "1"),
      ("CISCO_SPLIT_INC_0_ADDR", "10.20.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "16"),
    ];
    for (rows, gateway, more, pin) in [
      (
        home(),
        "192.0.2.10",
        &[][..],
        Some("192.0.2.10/32 over 10.1.0.1 on interface 1"),
      ),
      (
        wifi_first,
        "192.0.2.10",
        &[],
        Some("192.0.2.10/32 over 10.2.0.1 on interface 2"),
      ),
      (
        both,
        "192.0.2.10",
        &[],
        Some("192.0.2.10/32 over 10.2.0.9 on interface 2"),
      ),
      (home(), "10.1.0.20", &[], Some("10.1.0.20/32 on interface 1")),
      (
        home(),
        "10.20.7.7",
        &inside,
        Some("10.20.7.7/32 over 10.1.0.1 on interface 1"),
      ),
      (
        home(),
        "2001:db8::10",
        &v6_only,
        Some("2001:db8::10/128 over fe80::1 on interface 1"),
      ),
      (home(), "10.1.0.7", &[], None),
      (home(), "127.0.0.1", &[], None),
    ] {
      let laptop = Laptop::new(rows);
      let machine = laptop.machine();
      let env = env(&[&[("VPNGATEWAY", gateway)], more].concat());
      assert_eq!(machine.run(Connect, &env), DONE, "{gateway}");
      let calls = laptop.calls();
      let outside: Vec<&str> = calls.iter().filter_map(|call| call.strip_prefix("+ ")).collect();
      let outside: Vec<&str> = outside
        .into_iter()
        .filter(|call| !call.contains("interface 9"))
        .collect();
      assert_eq!(outside, pin.into_iter().collect::<Vec<_>>(), "{gateway}");
      if pin.is_some() {
        assert!(calls[0].contains("/32") || calls[0].contains("/128"), "it is the first");
      }
      let v4 = calls.iter().any(|call| call.contains("IPv4"));
      assert_eq!(v4, more != v6_only, "{gateway}");
      assert_eq!(machine.run(Disconnect, &env), DONE);
      assert!(laptop.is_clean());
    }
  }

  #[test]
  fn a_gateway_without_a_way_ends_only_a_tunnel_that_would_take_it() {
    let laptop = Laptop::new(Vec::new());
    let machine = laptop.machine();
    let status = machine.run(Connect, &full());
    assert!(
      matches!(&status, NotStarted(why) if why.contains("the gateway has no way")),
      "{status:?}"
    );
    assert_eq!(laptop.calls(), [""; 0]);
    assert_eq!(machine.run(Connect, &split()), Exited(1));
    assert_eq!(machine.run(Disconnect, &split()), DONE);
    laptop.calls();
    laptop.fake.net().rows = None;
    assert!(matches!(machine.run(Connect, &split()), NotStarted(_)));
    assert_eq!(laptop.calls(), [""; 0]);
  }

  /// An environment inside the range for tests.
  fn inside(more: &[(&str, &str)]) -> Env {
    let always = [
      ("VPNGATEWAY", "198.19.7.7"),
      ("INTERNAL_IP4_ADDRESS", "198.18.0.2"),
      ("CISCO_SPLIT_INC", "1"),
      ("CISCO_SPLIT_INC_0_ADDR", "198.18.0.0"),
      ("CISCO_SPLIT_INC_0_MASKLEN", "15"),
    ];
    env(&[&always, more].concat())
  }

  #[test]
  fn a_run_for_tests_refuses_the_rest_of_the_machine_before_the_first_change() {
    let laptop = Laptop::new(home());
    let machine = laptop.start(TestNetwork { cards: vec![CABLE] });
    for more in [
      ("CISCO_SPLIT_INC", ""),
      ("CISCO_SPLIT_INC_0_MASKLEN", "14"),
      ("INTERNAL_IP4_DNS", "198.18.0.53"),
      ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
      ("INTERNAL_IP6_ADDRESS", "fd00::2"),
      ("VPNGATEWAY", "192.0.2.10"),
    ] {
      for reason in [PreInit, Connect] {
        let status = machine.run(reason, &inside(&[more]));
        assert!(
          matches!(&status, NotStarted(why) if why.contains("not allowed")),
          "{more:?}: {status:?}"
        );
      }
    }
    assert_eq!(laptop.calls(), [""; 0]);
    drop(machine);

    // The adapter is a card of the machine.
    let machine = laptop.start(TestNetwork { cards: vec![WIFI] });
    laptop.fake.net().adapters.push(("Wi-Fi", WIFI));
    let status = machine.run(Connect, &inside(&[("VPNGATEWAY", "127.0.0.1"), ("TUNDEV", "Wi-Fi")]));
    assert!(
      matches!(&status, NotStarted(why) if why.contains("not allowed")),
      "{status:?}"
    );
    assert_eq!(laptop.calls(), [""; 0]);
    drop(machine);

    // The gateway is inside the range, and its way is over a card of the machine.
    let machine = laptop.start(TestNetwork { cards: vec![WIFI] });
    let status = machine.run(Connect, &inside(&[]));
    assert!(
      matches!(&status, NotStarted(why) if why.contains("not allowed")),
      "{status:?}"
    );
    assert_eq!(machine.run(Disconnect, &inside(&[])), DONE);
    assert_eq!(laptop.calls(), [""; 0]);
    drop(machine);

    let machine = laptop.start(TestNetwork { cards: vec![CABLE] });
    assert_eq!(machine.run(Connect, &inside(&[])), DONE);
    laptop.calls();
    laptop.moves(away(), false);
    assert_eq!(machine.run(AttemptReconnect, &inside(&[])), Exited(1));
    assert_eq!(laptop.calls(), [""; 0], "the old way stays");
  }

  #[test]
  fn a_run_for_tests_never_changes_the_names() {
    let laptop = Laptop::new(home());
    let ours = Dns::of(&Plan::read(&full_names()).unwrap()).unwrap().rules;
    laptop.fake.net().rules.clone_from(&ours);
    let machine = laptop.start(TestNetwork { cards: vec![CABLE] });
    let domains = [
      ("CISCO_DEF_DOMAIN", "example.com . -"),
      ("GP_DNS_DOMAINS", "corp.example,~."),
    ];
    for servers in [
      "",
      "0.0.0.0",
      "nonsense",
      "198.18.0.53",
      "10.0.0.53 198.18.0.53",
      "::ffff:198.18.0.53",
      "fd00::53",
    ] {
      for domains in [&[][..], &domains] {
        let env = inside(&[&[("INTERNAL_IP4_DNS", servers)], domains].concat());
        let refused = Plan::read(&env).is_ok_and(|plan| !plan.servers.is_empty());
        for reason in [PreInit, Connect, AttemptReconnect, Reconnect, Disconnect] {
          let status = machine.run(reason, &env);
          let starts = !refused || !matches!(reason, PreInit | Connect);
          assert_eq!(status == DONE, starts, "{servers}: {status:?}");
        }
        assert!(machine.revert_dns() && machine.repair() && machine.take_back());
        assert!(!laptop.calls().iter().any(|call| is_of_names(call)), "{servers}");
      }
    }
    assert_eq!(laptop.fake.net().rules, ours);
    drop(machine);

    /// Lets a plan with servers through.
    struct Careless;
    impl Reach for Careless {
      fn refused(&self, _plan: &Plan) -> Vec<String> {
        Vec::new()
      }
      fn allows_tunnel(&self, _adapter: &str) -> bool {
        true
      }
      fn allows(&self, _route: &Route) -> bool {
        true
      }
      fn allows_dns(&self) -> bool {
        false
      }
    }
    let machine = laptop.start(Careless);
    assert_eq!(machine.run(Connect, &full_names()), Exited(1));
    assert_eq!(machine.run(Disconnect, &full_names()), DONE);
    assert!(!laptop.calls().iter().any(|call| is_of_names(call)));
  }

  #[test]
  fn a_run_for_tests_takes_nothing_back_of_the_service() {
    let laptop = Laptop::new(home());
    assert_eq!(laptop.machine().run(Connect, &full_names()), DONE);
    laptop.no_adapter();
    laptop.calls();
    let machine = laptop.start(TestNetwork { cards: vec![CABLE] });
    assert!(!machine.revert_dns() && !machine.take_back());
    drop(machine);
    assert_eq!(laptop.calls(), [""; 0]);
    laptop.machine();
    assert!(laptop.is_clean());
  }

  #[test]
  fn nothing_is_guessed_from_a_journal_that_cannot_be_read() {
    for can_be_kept in [true, false] {
      let laptop = Laptop::new(home());
      let file = |name: &str| laptop.folder.path().join(name);
      fs::write(
        file("routes.journal"),
        "gpst-windows routes 2\n+ 0.0.0.0/0 10.1.0.1 1\n",
      )
      .unwrap();
      if !can_be_kept {
        fs::create_dir(file("routes.unreadable")).unwrap();
      }
      let machine = laptop.machine();
      assert_eq!(laptop.calls(), ["the DNS client reads"], "no route");
      assert_eq!(machine.run(Connect, &full()), DONE);
      assert_eq!(machine.run(Disconnect, &full()), DONE);
      assert!(laptop.is_clean());
    }
  }

  #[test]
  fn the_configuration_of_the_gateway_stays_out_of_the_log() {
    keep_lines();
    let mut refused = env(&[
      ("INTERNAL_IP4_ADDRESS", "10.0.0.x"),
      ("INTERNAL_IP4_DNS", "10.0.0.53 10.0.0.y"),
      ("CISCO_DEF_DOMAIN", "example.com -.example.com"),
      ("CISCO_SPLIT_EXC", "2"),
      ("CISCO_SPLIT_EXC_0_ADDR", "127.0.0.0"),
      ("CISCO_SPLIT_EXC_0_MASKLEN", "8"),
      ("CISCO_SPLIT_EXC_1_ADDR", "10.20.5.0"),
      ("CISCO_SPLIT_EXC_1_MASKLEN", "z"),
    ]);
    let mut said = vec![format!("{:?}", Laptop::new(home()).machine().run(PreInit, &refused))];
    refused.retain(|(name, _)| name != "INTERNAL_IP4_ADDRESS");
    refused.push(("INTERNAL_IP4_ADDRESS".into(), Some("10.0.0.2".into())));
    for env in [refused, split(), full(), split_names(), full_names()] {
      for number in 0..20 {
        let laptop = Laptop::new(home());
        laptop.fake.net().rules = theirs();
        laptop.fake.net().search = true;
        laptop.fake.net().policy = number % 2 == 1;
        let machine = laptop.machine();
        laptop.trouble(Some((number, Trouble::Fails)));
        for reason in [Connect, AttemptReconnect, Disconnect] {
          said.push(format!("{:?}", machine.run(reason, &env)));
          laptop.moves(if reason == Connect { away() } else { Vec::new() }, true);
        }
        machine.run(Connect, &env);
      }
    }
    said.extend(LINES.take());
    assert!(said.iter().any(|line| line.contains("DNS servers")));
    assert!(
      said
        .iter()
        .any(|line| line.ends_with("a DNS server that is no address of one (1)"))
    );
    for line in said {
      let secret = ["10.", "127.", "192.", "fd00", "fe80", "example"];
      assert!(!secret.iter().any(|secret| line.contains(secret)), "{line}");
    }
  }

  #[test]
  fn there_is_no_tunnel_without_what_it_needs() {
    let laptop = Laptop::new(home());
    let machine = laptop.machine();
    for missing in ["INTERNAL_IP4_ADDRESS", "INTERNAL_IP4_MTU", "VPNGATEWAY"] {
      let mut env = env(&[]);
      env.retain(|(name, _)| name != missing);
      for reason in [PreInit, Connect] {
        assert!(matches!(machine.run(reason, &env), NotStarted(_)), "{missing}");
      }
    }
    let mut env = env(&[]);
    env.retain(|(name, _)| name != "TUNDEV");
    assert_eq!(machine.run(PreInit, &env), DONE, "there is none yet");
    assert!(matches!(machine.run(Connect, &env), NotStarted(_)));
    assert_eq!(laptop.calls(), [""; 0]);
  }
}
