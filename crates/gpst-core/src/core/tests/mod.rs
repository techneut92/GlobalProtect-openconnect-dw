//! The core on a scripted gateway: every input by hand, every action looked
//! at, and the invariants after each step. The runs against the gateway model
//! are in `tests/sim`.

#![allow(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

mod background;
mod conn;
mod data;
mod end;
mod esp;
mod hip;
mod nlb;
mod proxy;
mod reconnect;
mod setup;
mod tun;

use std::{collections::VecDeque, net::SocketAddr, time::Duration};

use super::*;
use crate::{
  Bytes, Cookie, Failure, Line, VerifyPolicy, codec::gpst, esp::PathInfo, line::Level, reset, rng::RngError,
  verify::Acceptance,
};

const COOKIE: &str = "authcookie=0123456789abcdef&portal=GP-Portal&user=u1&domain=example&computer=host\
                      &preferred-ip=10.0.0.2";
const FIRST: &str = "192.0.2.10:443";
const SECOND: &str = "192.0.2.11:443";
const DEVICE: &str = "tun7";
/// The gateway's key.
const KEY: [u8; 32] = [7; 32];

const NO_HIP: &str = "<response><hip-report-needed>no</hip-report-needed></response>";
const HIP_NEEDED: &str = "<response><hip-report-needed>yes</hip-report-needed></response>";
const DONE: &str = "<response status=\"success\"></response>";

/// A TCP packet of a connection from before the tunnel, from 192.0.2.2 to
/// 10.99.0.9, with an ACK and nothing else.
const EARLIER: [u8; 40] = [
  0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0x6e, 0x62, 192, 0, 2, 2, 10, 99, 0, 9, 0x9c, 0x40, 1, 0xbb, 0, 0, 3, 232, 0,
  0, 7, 208, 0x50, 0x10, 1, 0, 0x38, 0xb3, 0, 0,
];
const ENDING: &str = "Ending connections from before the tunnel, which cannot go on in it";

/// [`EARLIER`] from another address.
fn tcp_from(source: [u8; 4]) -> Packet {
  let mut packet = EARLIER;
  packet[12..16].copy_from_slice(&source);
  Packet::new(&packet)
}

struct NoRng;

impl Rng for NoRng {
  fn fill(&mut self, _: &mut [u8]) -> Result<(), RngError> {
    panic!("the TLS mode needs no random numbers");
  }
}

fn getconfig(addr: &str) -> String {
  format!(
    "<response status=\"success\"><need-tunnel>yes</need-tunnel>\
     <ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>\
     <lifetime>86400</lifetime><timeout>10800</timeout>\
     <lifetime-notify-prior>1800</lifetime-notify-prior>\
     <lifetime-notify-message>Ends soon</lifetime-notify-message>\
     <gw-address>192.0.2.10</gw-address><ip-address>{addr}</ip-address>\
     <netmask>255.255.255.255</netmask><dns><member>10.99.0.1</member></dns>\
     <access-routes><member>10.99.0.0/16</member></access-routes></response>"
  )
}

fn addrs(list: &[&str]) -> Vec<SocketAddr> {
  list.iter().map(|addr| addr.parse().unwrap()).collect()
}

fn config() -> CoreConfig {
  CoreConfig {
    app_version: "6.3.0-33".into(),
    os_version: "Linux".into(),
    ..CoreConfig::new("gw.example.com", Cookie::new(COOKIE))
  }
}

fn response(status: &str, headers: &str, body: &str) -> Vec<u8> {
  format!(
    "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
    body.len()
  )
  .into_bytes()
}

/// A frame of the tunnel with an IPv4 packet of `len` bytes.
fn frame(len: usize) -> Vec<u8> {
  let mut packet = vec![0_u8; len];
  packet[0] = 0x45;
  gpst::encode(Packet::new(&packet)).to_vec()
}

struct Rig {
  core: Core,
  now: Time,
  /// The actions but the logs, the events, the end and the one that lets go of
  /// the device.
  actions: VecDeque<Action>,
  lines: Vec<Line>,
  events: Vec<Event>,
  /// The end that came with the device's own.
  gone: Option<tunnel_types::ConnectEnd>,
  end: Option<End>,
  /// Every action, by its name or as its text.
  order: Vec<String>,
  /// The error with which each UDP socket fails to open, and each datagram to
  /// leave.
  no_socket: Option<NetError>,
  no_sending: Option<NetError>,
  /// How many datagrams still leave before that.
  leaving: usize,
}

impl Rig {
  fn new(config: CoreConfig) -> Rig {
    Rig::with_rng(config, NoRng)
  }

  fn with_rng(config: CoreConfig, rng: impl Rng + Send + 'static) -> Rig {
    Rig {
      core: Core::new(config, Box::new(rng)),
      now: Time::from_secs(1000),
      actions: VecDeque::new(),
      lines: Vec::new(),
      events: Vec::new(),
      gone: None,
      end: None,
      order: Vec::new(),
      no_socket: None,
      no_sending: None,
      leaving: 0,
    }
  }

  /// Started, with the gateway's addresses looked up.
  fn started(config: CoreConfig, list: &[&str]) -> Rig {
    let mut rig = Rig::new(config);
    rig.start(list);
    rig
  }

  fn start(&mut self, list: &[&str]) {
    self.input(Input::Start { unix: 1_800_000_000 });
    self.look_up(list);
  }

  /// The tunnel is up over TLS, and so is the device; its connection.
  fn up(config: CoreConfig) -> (Rig, ConnId) {
    let mut rig = Rig::started(config, &[FIRST]);
    let conn = rig.open(FIRST);
    rig.serve_setup(conn);
    rig.bring_up_device();
    rig.quiet();
    (rig, conn)
  }

  fn input(&mut self, input: Input) {
    self.handle(input);
    while let Some(action) = self.core.poll_action() {
      assert_eq!(self.end, None, "an action after the end: {action:?}");
      self.order.push(match &action {
        Action::Log(line) => line.text.clone(),
        Action::Event(event) => format!("{event:?}"),
        other => format!("{other:?}").split([' ', '(']).next().unwrap().to_owned(),
      });
      match &action {
        Action::OpenUdp { socket, .. } => match self.no_socket.clone() {
          Some(error) => self.handle(Input::UdpOpenFailed { socket: *socket, error }),
          None => self.handle(Input::UdpOpened { socket: *socket }),
        },
        Action::SendUdp { socket, .. } => {
          if self.leaving > 0 {
            self.leaving -= 1;
          } else if let Some(error) = self.no_sending.clone() {
            self.handle(Input::UdpSendFailed { socket: *socket, error });
          }
        }
        _ => {}
      }
      match action {
        Action::Log(line) => self.lines.push(line),
        Action::Event(event) => self.events.push(event),
        Action::CloseTun(end) => assert_eq!(self.gone.replace(end), None, "the device goes once"),
        Action::End(end) => self.end = Some(end),
        other => self.actions.push_back(other),
      }
    }
  }

  fn handle(&mut self, input: Input) {
    self.core.handle(self.now, input);
    self.core.check_invariants().unwrap();
  }

  /// Lets `duration` pass, with a tick at each deadline on the way.
  fn pass(&mut self, duration: Duration) {
    let until = self.now.after(duration);
    let mut ticks = 0;
    while let Some(deadline) = self.core.poll_deadline().filter(|deadline| *deadline <= until) {
      ticks += 1;
      assert!(ticks < 10_000, "a deadline that does not move: {deadline:?}");
      self.now = deadline;
      self.input(Input::Tick);
    }
    self.now = until;
  }

  fn secs(&mut self, secs: u64) {
    self.pass(Duration::from_secs(secs));
  }

  /// Seconds since the start.
  fn elapsed(&self) -> f64 {
    self.now.since(Time::from_secs(1000)).as_secs_f64()
  }

  fn next(&mut self) -> Action {
    self.actions.pop_front().expect("no action")
  }

  /// Nothing more was asked of the driver.
  fn quiet(&self) {
    assert_eq!(self.actions, [], "after {:?}", self.texts());
  }

  fn look_up(&mut self, list: &[&str]) {
    let proxy = self.core.config.proxy.clone();
    let expected = proxy.as_ref().map(|proxy| (proxy.host(), proxy.port()));
    match self.next() {
      Action::Resolve { task, host, port } => {
        assert_eq!((host.as_str(), port), expected.unwrap_or(("gw.example.com", 443)));
        self.input(Input::Resolved {
          task,
          addrs: addrs(list),
        });
      }
      other => panic!("{other:?}"),
    }
  }

  fn connect(&mut self, to: &str) -> ConnId {
    let verify = self.core.config.verify.clone();
    self.connect_with(to, &verify)
  }

  fn connect_with(&mut self, to: &str, policy: &VerifyPolicy) -> ConnId {
    match self.next() {
      Action::Connect {
        conn,
        addr,
        server_name,
        port,
        proxy,
        verify,
        keeps_way,
      } => {
        assert_eq!(
          keeps_way,
          matches!(self.core.phase, Phase::Quitting(_)),
          "the logout alone"
        );
        assert_eq!(proxy, self.core.config.proxy);
        assert_eq!(addr, to.parse().unwrap());
        assert_eq!((server_name.as_str(), port), ("gw.example.com", 443));
        assert_eq!(verify, *policy);
        conn
      }
      other => panic!("{other:?}"),
    }
  }

  fn connected(&mut self, conn: ConnId, peer: &str) {
    self.shows(conn, peer, KEY);
  }

  /// The handshake is done, with a certificate of this key.
  fn shows(&mut self, conn: ConnId, peer: &str, spki: [u8; 32]) {
    self.input(Input::TcpConnected { conn });
    if self.core.config.proxy.is_some() {
      self.input(Input::ProxyConnected { conn });
    }
    self.input(Input::Connected {
      conn,
      local: "192.0.2.77:50000".parse().unwrap(),
      peer: peer.parse().unwrap(),
      spki,
      path: PathInfo::default(),
      accepted: Acceptance::WebPki,
    });
  }

  fn open(&mut self, to: &str) -> ConnId {
    let conn = self.connect(to);
    self.connected(conn, to);
    conn
  }

  fn refuse(&mut self, to: &str) -> ConnId {
    let conn = self.connect(to);
    self.fail(conn, ConnError::Refused);
    conn
  }

  fn fail(&mut self, conn: ConnId, error: ConnError) {
    self.input(Input::ConnectFailed { conn, error });
    self.closes(conn);
  }

  fn closes(&mut self, conn: ConnId) {
    assert_eq!(self.next(), Action::Close { conn });
  }

  /// The next request, which goes to `path`, as text.
  fn request(&mut self, on: ConnId, path: &str) -> String {
    match self.next() {
      Action::SendTls { conn, data } => {
        assert_eq!(conn, on);
        let text = String::from_utf8(data.to_vec()).unwrap();
        let target = text.split(' ').nth(1).unwrap();
        assert_eq!(target.split('?').next().unwrap(), path, "{text}");
        text
      }
      other => panic!("{other:?}"),
    }
  }

  fn data(&mut self, conn: ConnId, data: impl Into<Vec<u8>>) {
    self.input(Input::TlsData {
      conn,
      data: Bytes(data.into()),
    });
  }

  fn answer(&mut self, conn: ConnId, body: &str) {
    self.data(conn, response("200 OK", "", body));
  }

  fn closed_by_gateway(&mut self, conn: ConnId) {
    self.input(Input::TlsClosed { conn, error: None });
  }

  /// A packet from before the tunnel comes from the device, which gets the
  /// reset, and nothing else happens.
  fn ends_an_earlier_one(&mut self) {
    let before = self.core.counters();
    self.quiet();
    self.input(Input::Tun(Packet::new(&EARLIER)));
    let reset = reset::answer(&EARLIER).unwrap();
    assert_eq!(self.next(), Action::WriteTun(reset));
    self.quiet();
    assert_eq!(self.core.counters(), before);
    assert_eq!(self.count(ENDING), 1);
  }

  /// Answers the requests of a setup but a tunnel GET.
  fn configure(&mut self, conn: ConnId, configuration: &str) {
    self.request(conn, "/ssl-vpn/getconfig.esp");
    self.answer(conn, configuration);
    self.request(conn, "/ssl-vpn/hipreportcheck.esp");
    self.answer(conn, NO_HIP);
  }

  /// Answers a setup up to its tunnel GET, which is left unanswered.
  fn serve_configuration(&mut self, conn: ConnId) {
    self.configure(conn, &getconfig("10.0.0.2"));
    self.request(conn, "/ssl-tunnel-connect.sslvpn");
  }

  fn serve_setup(&mut self, conn: ConnId) {
    self.serve_configuration(conn);
    self.data(conn, "START_TUNNEL");
  }

  fn script(&mut self, reason: ScriptReason) -> TaskId {
    match self.next() {
      Action::RunScript { task, reason: ran, .. } => {
        assert_eq!(ran, reason);
        task
      }
      other => panic!("{other:?}"),
    }
  }

  fn script_done(&mut self, task: TaskId) {
    self.input(Input::ScriptDone {
      task,
      status: ScriptStatus::Exited(0),
    });
  }

  fn runs(&mut self, reason: ScriptReason) {
    let task = self.script(reason);
    self.script_done(task);
  }

  fn bring_up_device(&mut self) {
    self.runs(ScriptReason::PreInit);
    assert_eq!(self.next(), Action::CreateTun);
    self.input(Input::TunUp { name: DEVICE.into() });
    self.runs(ScriptReason::Connect);
  }

  /// Runs the disconnect script if the device is up, which goes then, and
  /// answers the logout.
  fn serve_logout(&mut self, device: bool) {
    if device {
      // Behind the logout when it had to wait for another script.
      let script = self
        .actions
        .iter()
        .position(|action| matches!(action, Action::RunScript { .. }));
      let script = self.actions.remove(script.expect("no script")).unwrap();
      self.actions.push_front(script);
      self.runs(ScriptReason::Disconnect);
    }
    assert_eq!(self.gone.is_some(), device);
    self.logs_out();
  }

  fn logs_out(&mut self) {
    let conn = self.open(FIRST);
    self.request(conn, "/ssl-vpn/logout.esp");
    self.answer(conn, DONE);
    self.closes(conn);
    assert!(self.logged("Logout successful."));
    self.quiet();
  }

  fn texts(&self) -> Vec<&str> {
    self.lines.iter().map(|line| line.text.as_str()).collect()
  }

  fn logged(&self, text: &str) -> bool {
    self.lines.iter().any(|line| line.text == text)
  }

  fn count(&self, text: &str) -> usize {
    self.lines.iter().filter(|line| line.text == text).count()
  }

  /// What gpservice shows as the reason of the end.
  fn last_error(&self) -> Option<&str> {
    let mut causes = self.lines.iter().filter(|line| line.cause);
    causes.next_back().map(|line| {
      assert_eq!(line.level, Level::Error);
      line.text.as_str()
    })
  }

  fn reconnected(&self) -> usize {
    self.events.iter().filter(|event| **event == Event::Reconnected).count()
  }

  #[track_caller]
  fn ended(&self) -> &End {
    self.end.as_ref().expect("the attempt has not ended")
  }

  #[track_caller]
  fn failed_first(&self, failure: Failure) {
    let end = self.ended();
    assert_eq!(end.failure, Some(failure));
    assert!(end.never_up && !end.cancelled);
    assert_eq!(self.events, [], "gpservice heard of a tunnel");
  }

  fn is_running(&self) -> bool {
    self.end.is_none() && self.core.tunnel_conn().is_some()
  }

  fn transports(&self) -> Vec<Transport> {
    let reported = self.events.iter().filter_map(|event| match event {
      Event::Transport(transport) => Some(*transport),
      _ => None,
    });
    reported.collect()
  }

  /// The lengths of the packets for the device, with nothing else asked for.
  fn written(&mut self) -> Vec<usize> {
    let actions = std::mem::take(&mut self.actions);
    let lengths = actions.into_iter().map(|action| match action {
      Action::WriteTun(packet) => packet.len(),
      other => panic!("{other:?}"),
    });
    lengths.collect()
  }
}
