//! The actions on their way to the driver, the identifiers they take, and an
//! account of what they opened, against which [`Core::check_invariants`]
//! holds the core's state.
//!
//! [`Core::check_invariants`]: super::Core::check_invariants

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use tunnel_types::Proxy;

use super::{Violation, esp::Retired, io::Action};
use crate::{ConnId, Line, Packet, TaskId, UdpGen, codec::nlb};

/// What a task does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Work {
  Lookup,
  Script,
  Hip,
}

/// What a datagram carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cargo {
  Data,
  Probe,
  /// A probe that the health asked for.
  HealthProbe,
  /// An NLB control request of this many bytes, the only datagram that is not
  /// ESP.
  Request(usize),
  Keepalive(Keepalive),
}

/// What an NLB keepalive is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Keepalive {
  /// It is this one of the burst after a control exchange.
  Activation(u32),
  /// It asks whether the gateway still knows the client.
  Restoration,
}

enum Queued {
  Action(Action, Option<Cargo>),
  /// The last line of an association: its datagrams are ahead of it, and each
  /// may still turn out not to have left.
  Retired(Retired),
}

#[derive(Default)]
pub(super) struct Out {
  queue: VecDeque<Queued>,
  last_conn: ConnId,
  last_task: TaskId,
  last_socket: UdpGen,
  /// The datagram the driver took last.
  taken: Option<(UdpGen, Cargo)>,
  /// The attempt has its reason to end, so no later line is its cause
  /// (design §6.6).
  pub quitting: bool,
  conns: BTreeSet<ConnId>,
  tasks: BTreeMap<TaskId, Work>,
  /// The one UDP socket.
  socket: Option<UdpGen>,
  /// The SPI of the outbound association: no other datagram goes out.
  pub spi: Option<u32>,
  /// But for one control request, which the state of the exchange with an NLB
  /// gateway has to allow.
  pub asking: bool,
  /// The host of the proxy, if there is one. Nothing but that is looked up
  /// then, every connection goes through it, and nothing goes over UDP.
  proxy: Option<String>,
  ended: bool,
  violation: Option<Violation>,
}

impl Out {
  pub fn new(proxy: Option<&str>) -> Out {
    Out {
      proxy: proxy.map(str::to_owned),
      ..Out::default()
    }
  }

  pub fn conn(&mut self) -> ConnId {
    self.last_conn = self.last_conn.next();
    self.last_conn
  }

  pub fn task(&mut self) -> TaskId {
    self.last_task = self.last_task.next();
    self.last_task
  }

  pub fn socket(&mut self) -> UdpGen {
    self.last_socket = self.last_socket.next();
    self.last_socket
  }

  pub fn pop(&mut self) -> Option<Action> {
    let (action, cargo) = match self.queue.pop_front()? {
      Queued::Action(action, cargo) => (action, cargo),
      Queued::Retired(retired) => return Some(Action::Log(retired.line())),
    };
    if let Action::SendUdp { socket, .. } = &action {
      self.taken = cargo.map(|cargo| (*socket, cargo));
    }
    Some(action)
  }

  pub fn push(&mut self, action: Action) {
    self.push_with(action, None);
  }

  pub fn send(&mut self, socket: UdpGen, datagram: Packet, cargo: Cargo) {
    self.push_with(Action::SendUdp { socket, datagram }, Some(cargo));
  }

  fn push_with(&mut self, action: Action, cargo: Option<Cargo>) {
    self.account(&action, cargo);
    self.queue.push_back(Queued::Action(action, cargo));
  }

  pub fn retire(&mut self, retired: Retired) {
    self.queue.push_back(Queued::Retired(retired));
  }

  /// The association that the driver's last action belongs to, if it ended
  /// since.
  pub fn retired(&mut self) -> Option<&mut Retired> {
    self.queue.iter_mut().find_map(|queued| match queued {
      Queued::Retired(retired) => Some(retired),
      Queued::Action(..) => None,
    })
  }

  /// The datagram that the driver took last, once: it left, unless the
  /// driver says otherwise before it takes another action.
  pub fn taken(&mut self) -> Option<(UdpGen, Cargo)> {
    self.taken.take()
  }

  /// `socket` never opened, so the driver gets no more actions for it. The
  /// datagrams that waited for it.
  pub fn not_opened(&mut self, socket: UdpGen) -> Vec<Cargo> {
    self.socket.take_if(|open| *open == socket);
    let mut dropped = Vec::new();
    self.queue.retain(|queued| match queued {
      Queued::Action(Action::SendUdp { socket: to, .. }, cargo) if *to == socket => {
        dropped.extend(*cargo);
        false
      }
      Queued::Action(Action::CloseUdp { socket: to }, _) => *to != socket,
      _ => true,
    });
    dropped
  }

  pub fn line(&mut self, mut line: Line) {
    line.cause &= !self.quitting;
    self.push(Action::Log(line));
  }

  pub fn lines(&mut self, lines: Vec<Line>) {
    for line in lines {
      self.line(line);
    }
  }

  /// The driver told of the end of a task; false when no such work runs, as
  /// for a late result that nobody waits for.
  pub fn finished(&mut self, task: TaskId, work: Work) -> bool {
    let runs = self.tasks.get(&task) == Some(&work);
    if runs {
      self.tasks.remove(&task);
    }
    runs
  }

  fn account(&mut self, action: &Action, cargo: Option<Cargo>) {
    let sound = !self.ended
      && match action {
        Action::Connect { conn, proxy, .. } => {
          self.proxy.as_deref() == proxy.as_ref().map(Proxy::host) && self.conns.insert(*conn)
        }
        Action::SendTls { conn, .. } => self.conns.contains(conn),
        Action::Close { conn } => self.conns.remove(conn),
        Action::Resolve { task, host, .. } => {
          self.proxy.as_ref().is_none_or(|proxy| proxy == host) && self.begin(*task, Work::Lookup)
        }
        Action::RunScript { task, .. } => self.begin(*task, Work::Script),
        Action::RunHip { task, .. } => self.begin(*task, Work::Hip),
        Action::Abandon { task } => self.tasks.remove(task).is_some_and(|work| work != Work::Script),
        Action::OpenUdp { socket, .. } => {
          self.proxy.is_none() && self.spi.is_some() && self.socket.replace(*socket).is_none()
        }
        Action::SendUdp { socket, datagram } => {
          let spi = datagram.data().first_chunk().copied().map(u32::from_be_bytes);
          let sound = match cargo {
            Some(Cargo::Request(_)) => std::mem::take(&mut self.asking) && datagram.data().starts_with(nlb::REQUEST),
            _ => spi.is_some() && spi == self.spi,
          };
          self.socket == Some(*socket) && sound
        }
        Action::CloseUdp { socket } => self.socket.take() == Some(*socket),
        Action::End(_) => {
          self.ended = true;
          self.conns.is_empty() && self.tasks.is_empty() && self.socket.is_none()
        }
        Action::CreateTun | Action::CloseTun(_) | Action::WriteTun(_) | Action::Log(_) | Action::Event(_) => true,
      };
    if !sound && self.violation.is_none() {
      self.violation = Some(Violation(format!(
        "{action:?} with the connections {:?}, the tasks {:?} and the socket {:?} for the SPI {:x?}, ended: {}",
        self.conns, self.tasks, self.socket, self.spi, self.ended
      )));
    }
  }

  /// One script and one HIP wrapper at a time.
  fn begin(&mut self, task: TaskId, work: Work) -> bool {
    let alone = work == Work::Lookup || !self.tasks.values().any(|running| *running == work);
    self.tasks.insert(task, work).is_none() && alone
  }

  /// The first action that broke a rule, or a difference between what is
  /// open and what the core holds: `conns`, each with a role, `tasks` and the
  /// UDP `socket`.
  pub fn check(&self, conns: &[ConnId], tasks: &[TaskId], socket: Option<UdpGen>) -> Result<(), Violation> {
    if let Some(violation) = &self.violation {
      return Err(violation.clone());
    }
    if !self.conns.iter().eq(BTreeSet::from_iter(conns.iter().copied()).iter()) {
      return Err(Violation(format!(
        "the connections {:?} are open, {conns:?} have a role",
        self.conns
      )));
    }
    if !self.tasks.keys().eq(BTreeSet::from_iter(tasks.iter().copied()).iter()) {
      return Err(Violation(format!(
        "the tasks {:?} run, {tasks:?} are awaited",
        self.tasks
      )));
    }
    if self.socket != socket {
      return Err(Violation(format!(
        "the UDP socket {:?} is open, {socket:?} is used",
        self.socket
      )));
    }
    Ok(())
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
  use super::*;
  use crate::{
    VerifyPolicy,
    core::io::{End, ScriptReason},
  };

  fn connect(conn: ConnId) -> Action {
    Action::Connect {
      conn,
      addr: "192.0.2.10:443".parse().unwrap(),
      server_name: "gw.example.com".into(),
      port: 443,
      proxy: None,
      verify: VerifyPolicy::default(),
      keeps_way: false,
    }
  }

  fn script(task: TaskId) -> Action {
    Action::RunScript {
      task,
      reason: ScriptReason::Connect,
      env: Vec::new(),
    }
  }

  fn send(conn: ConnId) -> Action {
    Action::SendTls {
      conn,
      data: Packet::new(b"x"),
    }
  }

  const SPI: u32 = 0x1122_3344;

  fn open(socket: UdpGen) -> Action {
    Action::OpenUdp {
      socket,
      local: None,
      remote: "192.0.2.10:4501".parse().unwrap(),
      send_buffer: 1,
    }
  }

  fn datagram(socket: UdpGen, spi: u32) -> Action {
    Action::SendUdp {
      socket,
      datagram: Packet::new(&spi.to_be_bytes()),
    }
  }

  #[test]
  fn each_rule_has_an_action_that_breaks_it() {
    let end = || Action::End(End::default());
    let (one, two) = (ConnId(1), TaskId(2));
    let (socket, other) = (UdpGen(3), UdpGen(4));
    let close = |socket| Action::CloseUdp { socket };
    let broken: [(&str, Vec<Action>); 16] = [
      ("two connections of one id", vec![connect(one), connect(one)]),
      ("a write to a connection never opened", vec![send(one)]),
      (
        "a write after the close",
        vec![connect(one), Action::Close { conn: one }, send(one)],
      ),
      (
        "a second close",
        vec![connect(one), Action::Close { conn: one }, Action::Close { conn: one }],
      ),
      ("two scripts at once", vec![script(two), script(two.next())]),
      ("a script killed", vec![script(two), Action::Abandon { task: two }]),
      ("an end with a connection open", vec![connect(one), end()]),
      ("an end with a script running", vec![script(two), end()]),
      ("an action after the end", vec![end(), Action::CreateTun]),
      ("two sockets at once", vec![open(socket), open(other)]),
      ("a datagram without a socket", vec![datagram(socket, SPI)]),
      (
        "a datagram for another socket",
        vec![open(socket), datagram(socket, SPI), datagram(other, SPI)],
      ),
      (
        "a datagram under other keys",
        vec![open(socket), datagram(socket, SPI), datagram(socket, SPI ^ 1)],
      ),
      (
        "a datagram after the close",
        vec![open(socket), close(socket), datagram(socket, SPI)],
      ),
      (
        "a second close of the socket",
        vec![open(socket), close(socket), close(socket)],
      ),
      ("an end with the socket open", vec![open(socket), end()]),
    ];
    for (what, actions) in broken {
      let mut out = Out {
        spi: Some(SPI),
        ..Out::default()
      };
      let last = actions.len().saturating_sub(1);
      for (index, action) in actions.into_iter().enumerate() {
        out.push(action);
        assert_eq!(out.violation.is_some(), index == last, "{what}, action {index}");
      }
    }
  }

  #[test]
  fn with_a_proxy_every_way_out_is_through_it() {
    let proxy = |url| Some(Proxy::parse(url).unwrap());
    let through = |proxy| match connect(ConnId(1)) {
      Action::Connect {
        conn,
        addr,
        server_name,
        port,
        verify,
        keeps_way,
        ..
      } => Action::Connect {
        conn,
        addr,
        server_name,
        port,
        proxy,
        verify,
        keeps_way,
      },
      other => other,
    };
    let look_up = |host: &str| Action::Resolve {
      task: TaskId(1),
      host: host.into(),
      port: 3128,
    };
    for (action, sound) in [
      (through(proxy("http://proxy.example.com:3128")), true),
      (through(None), false),
      (through(proxy("http://other.example.com:3128")), false),
      (look_up("proxy.example.com"), true),
      (look_up("gw.example.com"), false),
      (open(UdpGen(1)), false),
      (datagram(UdpGen(1), SPI), false),
    ] {
      let mut out = Out {
        spi: Some(SPI),
        ..Out::new(Some("proxy.example.com"))
      };
      out.push(action.clone());
      assert_eq!(out.violation.is_none(), sound, "{action:?}");
    }
    let mut out = Out::new(None);
    out.push(through(proxy("http://proxy.example.com:3128")));
    assert!(out.violation.is_some(), "a proxy that is not set");
  }

  #[test]
  fn nothing_goes_over_udp_without_an_association() {
    let mut out = Out::default();
    out.push(open(UdpGen(1)));
    assert!(out.violation.is_some());

    let mut out = Out {
      spi: Some(SPI),
      ..Out::default()
    };
    out.push(open(UdpGen(1)));
    out.push(datagram(UdpGen(1), SPI));
    assert_eq!(out.check(&[], &[], Some(UdpGen(1))), Ok(()));
    out.spi = None;
    out.push(datagram(UdpGen(1), SPI));
    assert!(out.violation.is_some());
  }

  #[test]
  fn only_a_control_request_goes_out_beside_esp_and_only_when_it_may() {
    let request = [&nlb::REQUEST[..], b"\x01\x01"].concat();
    let sent = |asking, datagram: &[u8], cargo| {
      let mut out = Out {
        spi: Some(SPI),
        asking,
        ..Out::default()
      };
      out.push(open(UdpGen(1)));
      out.send(UdpGen(1), Packet::new(datagram), cargo);
      out.violation.is_none()
    };
    let cargo = Cargo::Request(request.len());
    assert!(sent(true, &request, cargo));
    assert!(sent(true, &SPI.to_be_bytes(), Cargo::Probe));
    assert!(!sent(false, &request, cargo), "in a state that sends none");
    assert!(!sent(true, &request, Cargo::Probe), "as a probe");
    assert!(!sent(true, &SPI.to_be_bytes(), cargo), "a probe as a request");

    let mut out = Out {
      spi: Some(SPI),
      asking: true,
      ..Out::default()
    };
    out.push(open(UdpGen(1)));
    out.send(UdpGen(1), Packet::new(&request), cargo);
    assert!(out.violation.is_none());
    out.send(UdpGen(1), Packet::new(&request), cargo);
    assert!(out.violation.is_some(), "each one has to be allowed");
  }

  #[test]
  fn a_socket_that_does_not_open_gets_no_more_actions() {
    let (failed, next) = (UdpGen(1), UdpGen(2));
    let mut out = Out {
      spi: Some(SPI),
      ..Out::default()
    };
    let probe = |out: &mut Out, socket| out.send(socket, Packet::new(&SPI.to_be_bytes()), Cargo::Probe);
    out.push(open(failed));
    probe(&mut out, failed);
    probe(&mut out, failed);
    out.push(Action::CloseUdp { socket: failed });
    out.push(open(next));
    probe(&mut out, next);
    assert_eq!(out.pop(), Some(open(failed)));
    assert_eq!(out.not_opened(failed), [Cargo::Probe; 2]);
    assert_eq!(out.check(&[], &[], Some(next)), Ok(()), "the socket after it stays");
    assert_eq!(out.pop(), Some(open(next)));
    assert_eq!(out.taken(), None);
    assert_eq!(out.pop(), Some(datagram(next, SPI)));
    assert_eq!(out.taken(), Some((next, Cargo::Probe)));
    assert_eq!(out.taken(), None, "it counts once");
    assert_eq!(out.pop(), None);
    assert_eq!(out.not_opened(next), []);
    assert_eq!(out.check(&[], &[], None), Ok(()));
  }

  #[test]
  fn what_is_open_must_be_what_the_core_holds() {
    let mut out = Out::default();
    out.push(connect(ConnId(1)));
    out.push(script(TaskId(1)));
    assert_eq!(out.check(&[ConnId(1)], &[TaskId(1)], None), Ok(()));
    assert!(
      out.check(&[], &[TaskId(1)], None).is_err(),
      "a connection without a role"
    );
    assert!(out.check(&[ConnId(1)], &[], None).is_err(), "a script nobody waits for");
    assert!(out.check(&[ConnId(2)], &[TaskId(1)], None).is_err());
    assert!(out.check(&[ConnId(1)], &[TaskId(1)], Some(UdpGen(1))).is_err());
    out.push(Action::Close { conn: ConnId(1) });
    assert!(!out.finished(TaskId(1), Work::Hip), "another task's result");
    assert!(out.finished(TaskId(1), Work::Script));
    assert!(!out.finished(TaskId(1), Work::Script), "a late result");
    out.push(Action::End(End::default()));
    assert_eq!(out.check(&[], &[], None), Ok(()));
  }

  #[test]
  fn no_line_is_the_cause_once_the_attempt_quits() {
    let mut out = Out::default();
    out.line(Line::error("Reconnect failed"));
    out.quitting = true;
    out.line(Line::error("Logout failed."));
    let causes: Vec<bool> = std::iter::from_fn(|| out.pop())
      .map(|action| match action {
        Action::Log(line) => line.cause,
        other => panic!("{other:?}"),
      })
      .collect();
    assert_eq!(causes, [true, false]);
  }
}
