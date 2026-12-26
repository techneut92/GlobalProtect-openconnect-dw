//! The core against gp-testgw's gateway model in virtual time: a network
//! between them, a device that pings, and the scripts and the HIP wrapper of
//! a driver. Nothing here reads a clock or sleeps; every delay comes from the
//! seed.

use std::{
  collections::{BTreeMap, VecDeque},
  net::{IpAddr, Ipv4Addr, SocketAddr},
  sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
  },
  time::Duration,
};

use gp_testgw::{
  At, ClientEspDrops, ClientReport, DeviceLog, GatewayModel, Measures, Records, Scenario,
  device::{Answer, DEVICE, ECHO_ID, HOST, ping},
  esp::{EspCodec, OpenError, Opened, OpensslEsp, Sa},
  frame,
  icmp::Echo,
  model::{self, Addresses, ListenerState, Output},
  rng::Rng,
  scenario::ClientAction,
};
use gpst_core::{
  Action, Bytes, ConnId, Cookie, Core, CoreConfig, End, Event, HipConfig, Input, Limits, Line, Packet, RngError,
  TaskId, Time, UdpGen, VerifyPolicy,
  config::ClientOs,
  core::{ConnError, EspCounts, NetError, ScriptReason, ScriptStatus},
  esp::PathInfo,
  verify::Acceptance,
};
use tunnel_types::{ConnectEnd, Transport};

pub const PORT: u16 = 4443;
pub const SECOND_PORT: u16 = 4444;
const UDP_PORT: u16 = 4501;
/// The client's UDP port is this and the number of the socket.
const CLIENT_UDP: u16 = 50_000;
/// The length of a datagram with a probe or its answer, with AES-CBC and
/// HMAC-SHA-1, and that of a client with NLB: no other packet of such a run
/// has it.
const PROBE: usize = 84;
const NLB_PROBE: usize = 132;
/// The payload of a ping, which is thus longer than any probe.
const PING: usize = 72;
/// The line with which the tunnel makes way for a rekey.
pub const REKEY: &str = "GlobalProtect rekey due";
const COOKIE: &str = "authcookie=0123456789abcdef0123456789abcdef&portal=portal.example.com&user=jdoe&\
                      domain=EXAMPLE&preferred-ip=10.0.0.2&computer=host";
const HIP_REPORT: &str = "<hip-report name=\"hip-report\"><host-name>host</host-name></hip-report>";
/// The core's clock when the gateway starts: no test may lean on 0.
const EPOCH: Duration = Duration::from_secs(5000);
const TO_GATEWAY: usize = 0;
const TO_CORE: usize = 1;
/// The most plaintext of a TLS record.
const RECORD: usize = 16 * 1024;
/// When Linux sends a SYN again that got no answer.
const SYN_AGAIN: [u64; 3] = [1, 3, 7];
/// The gateway's key.
const KEY: [u8; 32] = [7; 32];
/// What the session's own connections check.
const VERIFY: VerifyPolicy = VerifyPolicy::Main {
  ignore_errors: true,
  pin: None,
};
/// Packets the kernel keeps for a reader of the device.
const TUN_QUEUE: usize = 500;
/// The jitter of a way to a gateway far away.
const FAR_JITTER: Duration = Duration::from_millis(20);
/// How long TCP waits over the round trip before it sends a segment again.
const SEGMENT_AGAIN: Duration = Duration::from_millis(200);
/// The ICMP id of the packets of [`Plan::greeting`] and [`Plan::download`].
const GREETING_ID: u16 = 0x4752;

pub fn millis(millis: u64) -> Duration {
  Duration::from_millis(millis)
}

pub fn secs(secs: u64) -> Duration {
  Duration::from_secs(secs)
}

/// A break in the harness itself, to see that the checks notice it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sabotage {
  None,
  /// Every n-th packet from the tun never reaches the core.
  LosePackets(u64),
  /// Two of the client's records reach the gateway as one.
  JoinRecords,
  /// The connect script ends before the device is up.
  DeviceUpLate,
  /// Nothing of the tunnel is read while a connection beside it is open.
  HoldTunnel,
}

/// Packets of 1000 bytes that the gateway sends behind each `START_TUNNEL`
/// and behind its first answer to a probe, at once or spread over a time.
#[derive(Debug, Clone, Copy, Default)]
pub struct Greeting {
  pub packets: u16,
  pub over: Duration,
}

/// A scenario with what the shell adds to it.
#[derive(Debug, Clone)]
pub struct Plan {
  pub scenario: Scenario,
  /// How many addresses the gateway's name has.
  pub addresses: u8,
  /// How long the gateway's UDP port is closed, from the first datagram on.
  pub udp_closed: Duration,
  /// From when to when it is closed once more, or to the end.
  pub udp_closed_again: Option<(At, Option<At>)>,
  pub greeting: Greeting,
  /// How much longer the connect script takes than the others.
  pub connect_script: Duration,
  /// How much longer the HIP wrapper takes.
  pub wrapper: Duration,
  /// The round trip to a gateway far away; without one the seed gives a short
  /// one.
  pub round_trip: Option<Duration>,
  /// How many of 1000 datagrams, and of 1000 segments, get lost on their way.
  pub loss: u64,
  /// Packets of 1000 bytes that come behind each answer over ESP.
  pub download: u16,
  pub sabotage: Sabotage,
}

impl Plan {
  pub fn new(scenario: Scenario) -> Plan {
    Plan {
      scenario,
      addresses: 1,
      udp_closed: Duration::ZERO,
      udp_closed_again: None,
      greeting: Greeting::default(),
      connect_script: Duration::ZERO,
      wrapper: Duration::ZERO,
      round_trip: None,
      loss: 0,
      download: 0,
      sabotage: Sabotage::None,
    }
  }
}

/// What a run gave.
#[derive(Debug)]
pub struct Run {
  pub name: String,
  pub seed: u64,
  pub measures: Measures,
  pub records: Records,
  pub device: DeviceLog,
  pub transports: Vec<(Duration, Transport)>,
  pub reconnects: Vec<Duration>,
  /// When the tunnel came up for gpservice.
  pub ups: Vec<Duration>,
  /// How the client ended by itself or by the scenario, and when.
  pub end: Option<(End, Duration)>,
  /// How it ended after the run, once disconnected.
  pub end_after_run: Option<End>,
  pub lines: Vec<(Duration, Line)>,
  /// The scripts that ran: the start, the end and the reason.
  pub scripts: Vec<(Duration, Duration, ScriptReason)>,
  pub connects: Vec<(Duration, SocketAddr)>,
  /// Those of the work beside the tunnel, which must show the session's key.
  pub beside: Vec<Duration>,
  /// The numbers of the [`Plan::greeting`] that the device got.
  pub greeted: Vec<(Duration, u16)>,
  /// Reads of the tunnel that waited in the socket for the core.
  pub left_in_the_socket: usize,
  pub sockets: Vec<Duration>,
  /// The datagrams the core sent, and those it read and took for the
  /// gateway's: when and how long.
  pub esp_out: Vec<(Duration, usize)>,
  pub esp_in: Vec<(Duration, usize)>,
  /// The length of a probe.
  pub probe: usize,
  pub esp: EspCounts,
  /// What the connect script got.
  pub environment: Vec<(String, Option<String>)>,
}

impl Run {
  pub fn has_nlb(&self) -> bool {
    self.probe == NLB_PROBE
  }

  /// When the core sent the control requests.
  pub fn asked_nlb(&self) -> Vec<Duration> {
    let sent = |(_, line): &&(Duration, Line)| line.text.starts_with("Sent NLB tunnel-control request ");
    self.lines.iter().filter(sent).map(|(at, _)| *at).collect()
  }

  pub fn variable(&self, name: &str) -> Option<&str> {
    let variable = self.environment.iter().find(|(known, _)| known == name)?;
    variable.1.as_deref()
  }

  /// The access routes of both families, sorted.
  pub fn access_routes(&self) -> Vec<String> {
    let mut routes = Vec::new();
    for family in ["CISCO_SPLIT_INC", "CISCO_IPV6_SPLIT_INC"] {
      let count = self.variable(family).map_or(0, |count| count.parse::<usize>().unwrap());
      for index in 0..count {
        let part = |name| self.variable(&format!("{family}_{index}_{name}")).unwrap();
        routes.push(format!("{}/{}", part("ADDR"), part("MASKLEN")));
      }
    }
    routes.sort();
    routes
  }

  /// When the control requests of the `config`-th configuration reached the
  /// gateway, after that configuration, and whether it answered each.
  pub fn control_requests(&self, config: u32) -> Vec<(Duration, bool)> {
    let start = self.records.configs[usize::try_from(config).unwrap() - 1].at;
    let requests = self.records.control_requests.iter();
    requests
      .filter(|request| request.config == config)
      .map(|request| (request.at - start, request.answered))
      .collect()
  }
  /// When `text` was logged, each time.
  pub fn logged(&self, text: &str) -> Vec<Duration> {
    let lines = self.lines.iter().filter(|(_, line)| line.text == text);
    lines.map(|(at, _)| *at).collect()
  }

  /// When a line that starts so was logged first.
  #[track_caller]
  pub fn first(&self, start: &str) -> Duration {
    let line = self.lines.iter().find(|(_, line)| line.text.starts_with(start));
    line.unwrap_or_else(|| panic!("no {start:?} in {self}")).0
  }

  #[track_caller]
  pub fn once(&self, text: &str) -> Duration {
    let at = self.logged(text);
    assert_eq!(at.len(), 1, "{text:?} in {self}");
    at[0]
  }

  pub fn connect_end(&self) -> Option<ConnectEnd> {
    self.end.as_ref().map(|(end, _)| end.connect_end())
  }

  #[track_caller]
  pub fn ended(&self) -> Duration {
    self.end.as_ref().unwrap_or_else(|| panic!("still running: {self}")).1
  }

  pub fn ran(&self) -> Vec<ScriptReason> {
    self.scripts.iter().map(|(_, _, reason)| *reason).collect()
  }

  /// The transports in the order the core reported them.
  pub fn carriers(&self) -> Vec<Transport> {
    self.transports.iter().map(|(_, transport)| *transport).collect()
  }

  /// When the core sent the probes from `from` on.
  pub fn probes(&self, from: Duration) -> Vec<Duration> {
    let probes = self
      .esp_out
      .iter()
      .filter(|(at, len)| *at >= from && *len == self.probe);
    probes.map(|(at, _)| *at).collect()
  }

  /// When the core last heard the gateway over ESP before `until`.
  #[track_caller]
  pub fn last_heard(&self, until: Duration) -> Duration {
    let before = self.esp_in.iter().rfind(|(at, _)| *at < until);
    before
      .unwrap_or_else(|| panic!("nothing came before {until:?}: {self}"))
      .0
  }

  pub fn last_error(&self) -> Option<&str> {
    let causes = self.lines.iter().rev().map(|(_, line)| line);
    causes.filter(|line| line.cause).map(|line| line.text.as_str()).next()
  }
}

impl std::fmt::Display for Run {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    writeln!(f, "{} seed {}: end {:?}", self.name, self.seed, self.end)?;
    writeln!(f, "transports: {:?}", self.transports)?;
    writeln!(f, "scripts: {:?}", self.scripts)?;
    writeln!(f, "requests: {:?}", self.records.requests_per_connection())?;
    writeln!(f, "violations: {:?}", self.records.violations)?;
    for (at, line) in &self.lines {
      writeln!(f, "  {:9.4} {:?} {}", at.as_secs_f64(), line.level, line.text)?;
    }
    Ok(())
  }
}

/// The core draws no random number while ESP is off.
struct NoRng;

impl gpst_core::Rng for NoRng {
  fn fill(&mut self, _: &mut [u8]) -> Result<(), RngError> {
    panic!("the TLS mode needs no random numbers");
  }
}

struct Random(Rng);

impl gpst_core::Rng for Random {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    out.copy_from_slice(&self.0.bytes(out.len()));
    Ok(())
  }
}

/// The gateway's ESP, whose sequence numbers leave room for those of the
/// greeting.
struct Shifted(Arc<AtomicU32>);

impl EspCodec for Shifted {
  fn seal(&mut self, sa: &Sa, seq: u32, iv: &[u8], inner: &[u8], next_header: u8) -> Vec<u8> {
    OpensslEsp.seal(sa, seq + self.0.load(Ordering::Relaxed), iv, inner, next_header)
  }

  fn open(&mut self, sa: &Sa, datagram: &[u8]) -> Result<Opened, OpenError> {
    OpensslEsp.open(sa, datagram)
  }
}

#[derive(Debug)]
enum What {
  ToCore(Input),
  /// The end of a script, for the log.
  ScriptEnds(usize, TaskId),
  /// A SYN of a connection, the n-th.
  Syn(ConnId, usize),
  /// To the gateway, on its connection.
  Handshake(usize),
  ClientHello(usize),
  Records(usize, Vec<u8>),
  Closed(usize),
  Datagram(UdpGen, Vec<u8>),
  /// A record of the plan's greeting leaves the gateway.
  Greets(ConnId, Vec<u8>),
  Ping,
  Act(ClientAction),
  Stop,
}

/// One connection as the network sees it.
struct Wire {
  addr: SocketAddr,
  /// It carries work beside the tunnel.
  beside: bool,
  /// The gateway's number for it, once accepted.
  gateway: Option<usize>,
  open: bool,
  closed_by_core: bool,
  /// When the last thing under way arrives, either way: TCP keeps the order.
  to_core: Duration,
  to_gateway: Duration,
}

/// One direction of the UDP path: when the last datagram arrives, its place
/// among the events, and whether another one passed it.
#[derive(Clone, Copy, Default)]
struct Lane {
  at: Duration,
  serial: u64,
  passed: bool,
}

struct World {
  plan: Plan,
  now: Duration,
  core: Core,
  gateway: GatewayModel,
  rng: Rng,
  /// The shortest way through the network, and the most that comes on top.
  latency: Duration,
  jitter: Duration,
  events: BTreeMap<(Duration, u64), What>,
  serial: u64,
  wires: BTreeMap<ConnId, Wire>,
  accepted: Vec<ConnId>,
  /// The core's UDP socket.
  socket: Option<UdpGen>,
  /// Whether the gateway has its own, and from when on, once a datagram came.
  udp_open: bool,
  udp_opens: Option<Duration>,
  /// The UDP path to the gateway and back.
  lanes: [Lane; 2],
  /// The greeting's sequence numbers over ESP, once it came.
  greeting: Arc<AtomicU32>,
  /// What the core does not read yet of the tunnel's connection and of the
  /// UDP socket.
  unread: VecDeque<Input>,
  /// Packets in the device that the core did not take yet.
  tun: VecDeque<Packet>,
  tun_made: bool,
  /// The connect script is done; before that, a write to the device fails.
  tun_up: bool,
  packets: u64,
  joined: Option<(usize, Vec<u8>)>,
  device: DeviceLog,
  stopped: bool,
  tunnels_lost: Vec<Duration>,
  run: Run,
}

/// Runs `plan` with `seed`: every step is checked against the core's own
/// rules, and the gateway runs in strict mode.
pub fn run(plan: &Plan, seed: u64) -> Run {
  let scenario = &plan.scenario;
  let greeting = Arc::new(AtomicU32::new(0));
  let gateway = GatewayModel::with_codec(
    scenario.gateway_for(seed).strict(),
    Addresses {
      port: PORT,
      udp_port: UDP_PORT,
      second_port: scenario.gateway.second_listener.then_some(SECOND_PORT),
    },
    Box::new(Shifted(greeting.clone())),
  );
  let mut rng = Rng::new(seed ^ 0x5eed);
  let near = Duration::from_micros(50 + rng.next_u64() % 1950);
  let (latency, jitter) = match plan.round_trip {
    Some(round_trip) => (round_trip / 2, FAR_JITTER),
    None => (near, near / 2),
  };
  let random: Box<dyn gpst_core::Rng + Send> = if scenario.client.no_esp {
    Box::new(NoRng)
  } else {
    Box::new(Random(Rng::new(seed ^ 0xe5b)))
  };
  let mut world = World {
    core: Core::new(config(scenario), random),
    plan: plan.clone(),
    now: Duration::ZERO,
    gateway,
    rng,
    latency,
    jitter,
    events: BTreeMap::new(),
    serial: 0,
    wires: BTreeMap::new(),
    accepted: Vec::new(),
    socket: None,
    udp_open: true,
    udp_opens: None,
    lanes: [Lane::default(); 2],
    greeting,
    unread: VecDeque::new(),
    tun: VecDeque::new(),
    tun_made: false,
    tun_up: false,
    packets: 0,
    joined: None,
    device: DeviceLog::default(),
    stopped: false,
    tunnels_lost: Vec::new(),
    run: Run {
      name: scenario.name.clone(),
      seed,
      measures: Measures::of(
        &DeviceLog::default(),
        &Records::default(),
        &ClientReport::default(),
        None,
      ),
      records: Records::default(),
      device: DeviceLog::default(),
      transports: Vec::new(),
      reconnects: Vec::new(),
      ups: Vec::new(),
      end: None,
      end_after_run: None,
      lines: Vec::new(),
      scripts: Vec::new(),
      connects: Vec::new(),
      beside: Vec::new(),
      greeted: Vec::new(),
      left_in_the_socket: 0,
      sockets: Vec::new(),
      esp_out: Vec::new(),
      esp_in: Vec::new(),
      probe: if scenario.gateway.nlb.is_some() {
        NLB_PROBE
      } else {
        PROBE
      },
      esp: EspCounts::default(),
      environment: Vec::new(),
    },
  };
  world.go();
  world.report()
}

fn config(scenario: &Scenario) -> CoreConfig {
  let knobs = &scenario.client;
  CoreConfig {
    port: PORT,
    client_os: ClientOs::Linux,
    os_version: "Linux".into(),
    app_version: "6.3.0-33".into(),
    dpd: Some(knobs.dpd),
    esp: !knobs.no_esp,
    reconnect_timeout: secs(knobs.reconnect_timeout.into()),
    rekey: knobs.rekey,
    limits: Limits {
      rekey_floor: knobs
        .rekey_floor
        .map_or(Limits::DEFAULT.rekey_floor, |floor| secs(floor.into())),
      rekey_after_loss: knobs
        .rekey_after_loss
        .map_or(Limits::DEFAULT.rekey_after_loss, |wait| secs(wait.into())),
      ..Limits::DEFAULT
    },
    hip: Some(HipConfig {
      interval: secs(knobs.hip_interval.unwrap_or(3600).into()),
    }),
    verify: VERIFY,
    ..CoreConfig::new("127.0.0.1", Cookie::new(knobs.cookie.as_deref().unwrap_or(COOKIE)))
  }
}

fn greeting(number: u16) -> Echo {
  Echo {
    source: IpAddr::V4(HOST),
    destination: IpAddr::V4(DEVICE),
    request: true,
    id: GREETING_ID,
    seq: number,
    payload: vec![0; 972],
  }
}

/// When the tunnel moved between ESP and TLS, as tunnel-compare counts it.
fn switches(transports: &[(Duration, Transport)]) -> Vec<Duration> {
  let carriers = transports.iter().filter(|(_, on)| *on != Transport::Negotiating);
  let carriers: Vec<_> = carriers.collect();
  let changes = carriers.windows(2).filter(|pair| pair[0].1 != pair[1].1);
  changes.map(|pair| pair[1].0).collect()
}

impl World {
  fn go(&mut self) {
    for (at, action) in self.plan.scenario.actions.clone() {
      self.at(at, What::Act(action));
    }
    self.at(self.plan.scenario.duration, What::Stop);
    self.gateway_outputs();
    self.tell(Input::Start { unix: 1_800_000_000 });
    // The end of the run is the client's, but for what is under way.
    while self.run.end.is_none() && self.run.end_after_run.is_none() {
      let next = self.events.keys().next().map(|(at, _)| *at);
      let core = self.core.poll_deadline().map(|deadline| deadline.0 - EPOCH);
      let due = [next, core, self.gateway.deadline()].into_iter().flatten().min();
      let due = due.unwrap_or_else(|| panic!("nothing is left to wait for: {}", self.run));
      assert!(due >= self.now, "a deadline in the past");
      let longest = self.plan.scenario.duration + secs(4000);
      assert!(due < longest, "the run does not end: {}", self.run);
      self.now = due;
      if next == Some(due) {
        let (_, what) = self.events.pop_first().unwrap();
        self.happens(what);
      } else if core == Some(due) {
        self.tell(Input::Tick);
      } else {
        self.gateway.handle(self.now, model::Input::Tick);
        self.gateway_outputs();
      }
      while self.core.accepts_data()
        && let Some(input) = self.unread.pop_front()
      {
        self.tell(input);
      }
    }
    // What was still under way reaches a core that has ended, and the gateway:
    // the kernel sends on what was written before the close.
    while let Some(((at, _), what)) = self.events.pop_first() {
      self.now = self.now.max(at);
      match what {
        What::ToCore(input) => self.tell(input),
        What::Handshake(_) | What::Records(..) => self.happens(what),
        _ => {}
      }
    }
  }

  fn report(self) -> Run {
    let mut run = self.run;
    let mut log = self.device;
    if !self.stopped {
      log.until = run.end.as_ref().map_or(self.now, |(_, at)| *at);
    }
    let records = self.gateway.records().clone();
    run.esp = self.core.counters().esp;
    let report = ClientReport {
      switches: switches(&run.transports),
      // A ping under way when the client learned of the loss is cut off too.
      reconnects: run.reconnects.iter().chain(&self.tunnels_lost).copied().collect(),
      end: run
        .end
        .as_ref()
        .map(|(end, at)| (format!("{:?}", end.connect_end()), *at)),
      esp_drops: ClientEspDrops {
        unknown_spi: run.esp.unknown_spi,
        forged: run.esp.forged,
        replayed: run.esp.stale,
        malformed: run.esp.malformed,
      },
    };
    let window = self.plan.scenario.window.and_then(|(from, until)| {
      let from = from.time(&records)?;
      Some((from, until.and_then(|until| until.time(&records))))
    });
    run.measures = Measures::of(&log, &records, &report, window);
    run.records = records;
    run.device = log;
    run
  }

  fn at(&mut self, at: Duration, what: What) {
    // Each leaves room for one that passes it.
    self.serial += 2;
    self.events.insert((at.max(self.now), self.serial), what);
  }

  /// A datagram on its way on a lane, behind the one before it, or now and
  /// then ahead of that one.
  fn fly(&mut self, lane: usize, what: What) {
    if self.loses() {
      return;
    }
    let at = self.now + self.trip();
    let last = self.lanes[lane];
    if last.at > self.now && !last.passed && self.rng.next_u64().is_multiple_of(8) {
      self.events.insert((last.at, last.serial - 1), what);
      self.lanes[lane].passed = true;
    } else {
      self.fly_at(lane, at.max(last.at), what);
    }
  }

  fn fly_at(&mut self, lane: usize, at: Duration, what: What) {
    self.at(at, what);
    self.lanes[lane] = Lane {
      at,
      serial: self.serial,
      passed: false,
    };
  }

  fn under(&mut self, most: Duration) -> Duration {
    let most = u64::try_from(most.as_micros()).unwrap().max(1);
    Duration::from_micros(self.rng.next_u64() % most)
  }

  /// One way through the network.
  fn trip(&mut self) -> Duration {
    self.latency + self.under(self.jitter)
  }

  /// The same for TCP, which sends again what got lost.
  fn segment(&mut self) -> Duration {
    let mut trip = self.trip();
    while self.loses() {
      trip += self.latency * 2 + SEGMENT_AGAIN;
    }
    trip
  }

  fn loses(&mut self) -> bool {
    self.plan.loss > 0 && self.rng.next_u64() % 1000 < self.plan.loss
  }

  fn happens(&mut self, what: What) {
    match what {
      What::ToCore(input) => self.arrives(input),
      What::ScriptEnds(index, task) => {
        self.run.scripts[index].1 = self.now;
        let brings_up = self.run.scripts[index].2 == ScriptReason::Connect;
        self.tun_up |= brings_up && self.plan.sabotage != Sabotage::DeviceUpLate;
        self.tell(Input::ScriptDone {
          task,
          status: ScriptStatus::Exited(0),
        });
        if brings_up {
          self.tun_up = true;
          self.at(self.now, What::Ping);
        }
      }
      What::Syn(conn, nth) => self.syn(conn, nth),
      What::Handshake(conn) => {
        self.gateway.handle(self.now, model::Input::Handshake { conn });
        self.gateway_outputs();
      }
      What::ClientHello(conn) => {
        self.gateway.handle(self.now, model::Input::ClientHello { conn });
        self.gateway_outputs();
      }
      What::Records(conn, data) => {
        self.gateway.handle(self.now, model::Input::Bytes { conn, data: &data });
        self.gateway_outputs();
      }
      What::Closed(conn) => {
        self.gateway.handle(self.now, model::Input::Closed { conn });
        self.gateway_outputs();
      }
      What::Datagram(socket, data) => self.datagram(socket, &data),
      What::Greets(conn, record) => self.record(conn, record),
      What::Ping => self.ping(),
      What::Act(ClientAction::Pause) => self.tell(Input::Pause),
      What::Act(ClientAction::Disconnect) => self.tell(Input::Cancel),
      What::Stop => {
        self.stopped = true;
        self.device.until = self.now;
        self.tell(Input::Cancel);
      }
    }
  }

  /// An input that got here. What the core does not read of the tunnel waits
  /// in the socket, and so does all that comes behind it. What comes on an
  /// old UDP socket was on its way to the core as it closed.
  fn arrives(&mut self, input: Input) {
    let tunnel = match &input {
      Input::TlsData { conn, .. } | Input::TlsClosed { conn, .. } => Some(*conn) == self.core.tunnel_conn(),
      Input::Udp { socket, .. } | Input::UdpError { socket, .. } => Some(*socket) == self.socket,
      _ => false,
    };
    let beside = |wire: &Wire| wire.beside && !wire.closed_by_core;
    if tunnel && self.plan.sabotage == Sabotage::HoldTunnel && self.wires.values().any(beside) {
      self.at(self.now + millis(10), What::ToCore(input));
    } else if tunnel && (!self.core.accepts_data() || !self.unread.is_empty()) {
      self.run.left_in_the_socket += 1;
      self.unread.push_back(input);
    } else {
      self.tell(input);
    }
  }

  /// One input, with everything the core asks for and the check of its
  /// rules.
  fn tell(&mut self, input: Input) {
    let datagram = match &input {
      Input::Udp { datagram, .. } => datagram.len(),
      _ => 0,
    };
    let taken = self.core.counters().esp.received;
    let now = Time(EPOCH + self.now);
    self.core.handle(now, input);
    if self.core.counters().esp.received > taken {
      self.run.esp_in.push((self.now, datagram));
    }
    self.checked();
    while let Some(action) = self.core.poll_action() {
      let ended = self.run.end.is_some() || self.run.end_after_run.is_some();
      assert!(!ended, "{action:?} after the end: {}", self.run);
      self.act(action);
    }
    while self.core.accepts_tun()
      && let Some(packet) = self.tun.pop_front()
    {
      self.packets += 1;
      match self.plan.sabotage {
        Sabotage::LosePackets(every) if self.packets.is_multiple_of(every) => {}
        _ => self.tell(Input::Tun(packet)),
      }
    }
  }

  fn checked(&self) {
    if let Err(violation) = self.core.check_invariants() {
      panic!("{violation} in {}", self.run);
    }
  }

  fn act(&mut self, action: Action) {
    match action {
      Action::Resolve { task, host, port } => {
        assert_eq!(host, "127.0.0.1", "a name the gateway never gave");
        let addrs =
          (1..=self.plan.addresses).map(|last| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), port));
        let input = Input::Resolved {
          task,
          addrs: addrs.collect(),
        };
        let after = self.under(millis(20));
        self.at(self.now + after, What::ToCore(input));
      }
      Action::Connect { conn, addr, verify, .. } => {
        self.run.connects.push((self.now, addr));
        let beside = verify != VERIFY;
        if beside {
          assert_eq!(verify, VerifyPolicy::KnownKey(KEY));
          self.run.beside.push(self.now);
        }
        let wire = Wire {
          addr,
          beside,
          gateway: None,
          open: false,
          closed_by_core: false,
          to_core: self.now,
          to_gateway: self.now,
        };
        assert!(self.wires.insert(conn, wire).is_none(), "{conn:?} again");
        let trip = self.segment();
        self.at(self.now + trip, What::Syn(conn, 0));
      }
      Action::SendTls { conn, data } => self.send(conn, data.data()),
      Action::Close { conn } => {
        let wire = self.wires.get_mut(&conn).expect("a close of nothing");
        wire.closed_by_core = true;
        if wire.gateway.is_some() {
          self.carry(conn, What::Closed);
        }
      }
      Action::OpenUdp {
        socket, local, remote, ..
      } => {
        assert_eq!(self.socket.replace(socket), None, "a second socket");
        assert_eq!(remote, SocketAddr::from(([127, 0, 0, 1], UDP_PORT)));
        assert_eq!(local, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        self.run.sockets.push(self.now);
        self.core.handle(Time(EPOCH + self.now), Input::UdpOpened { socket });
        self.checked();
      }
      Action::SendUdp { socket, datagram } => {
        assert_eq!(self.socket, Some(socket));
        self.run.esp_out.push((self.now, datagram.len()));
        self.fly(TO_GATEWAY, What::Datagram(socket, datagram.to_vec()));
      }
      Action::CloseUdp { socket } => assert_eq!(self.socket.take(), Some(socket)),
      Action::CreateTun => {
        assert!(!self.tun_made, "a second device");
        self.tun_made = true;
        self
          .core
          .handle(Time(EPOCH + self.now), Input::TunUp { name: "tun0".into() });
        self.checked();
      }
      Action::CloseTun(_) => assert!(std::mem::take(&mut self.tun_made), "no device to let go of"),
      Action::WriteTun(packet) => self.receive(packet.data()),
      Action::RunScript { task, reason, env } => {
        let device = env
          .iter()
          .find(|(name, _)| name == "TUNDEV")
          .and_then(|(_, value)| value.as_deref());
        assert_eq!(device, self.tun_made.then_some("tun0"), "TUNDEV for {reason:?}");
        let mut after = self.under(millis(150));
        if reason == ScriptReason::Connect {
          after += self.plan.connect_script;
          self.run.environment.clone_from(&env);
        }
        self.run.scripts.push((self.now, self.now, reason));
        self.at(self.now + after, What::ScriptEnds(self.run.scripts.len() - 1, task));
      }
      Action::RunHip { task, .. } => {
        let after = self.plan.wrapper + self.under(millis(300));
        let input = Input::HipDone {
          task,
          result: Ok(HIP_REPORT.as_bytes().to_vec().into()),
        };
        self.at(self.now + after, What::ToCore(input));
      }
      // The result comes still, as one that was on its way would.
      Action::Abandon { .. } => {}
      Action::Log(line) => {
        if line.text == REKEY {
          // It cuts off what is under way as any reconnect does.
          self.tunnels_lost.push(self.now);
        }
        self.run.lines.push((self.now, line));
      }
      Action::Event(event) => match event {
        Event::Transport(transport) => self.run.transports.push((self.now, transport)),
        Event::Reconnected => self.run.reconnects.push(self.now),
        Event::TunnelUp(_) => self.run.ups.push(self.now),
        Event::Settings(settings) => assert_eq!(settings.interface, "tun0"),
      },
      Action::End(end) => {
        assert!(!self.tun_made, "the device outlives the attempt");
        if self.stopped {
          self.run.end_after_run = Some(end);
        } else {
          self.run.end = Some((end, self.now));
        }
      }
    }
  }

  /// A datagram at the gateway. If nothing has its port, the client's socket
  /// hears of it.
  fn datagram(&mut self, socket: UdpGen, data: &[u8]) {
    let opens = *self.udp_opens.get_or_insert(self.now + self.plan.udp_closed);
    let reached = |at: At| at.time(self.gateway.records()).is_some_and(|time| self.now >= time);
    let again = self.plan.udp_closed_again;
    let closed = again.is_some_and(|(from, until)| reached(from) && !until.is_some_and(reached));
    if !self.udp_open || self.now < opens || closed {
      let trip = self.trip();
      let error = NetError("Connection refused".into());
      return self.at(self.now + trip, What::ToCore(Input::UdpError { socket, error }));
    }
    let port = CLIENT_UDP + u16::try_from(socket.0).unwrap();
    let from = SocketAddr::from(([127, 0, 0, 1], port));
    self.gateway.handle(self.now, model::Input::Datagram { from, data });
    self.gateway_outputs();
  }

  /// To the client's socket behind `to`; the first one over ESP with the
  /// greeting right behind it, or each with a part of the download.
  fn answer(&mut self, to: SocketAddr, data: Vec<u8>) {
    let socket = UdpGen((to.port() - CLIENT_UDP).into());
    let over_esp = data[..4] != [0; 4];
    let seq = u32::from_be_bytes(data[4..8].try_into().unwrap());
    let datagram = Packet::new(&data);
    self.fly(TO_CORE, What::ToCore(Input::Udp { socket, datagram }));
    let Greeting { packets, over } = match self.plan.download {
      0 if self.greeting.load(Ordering::Relaxed) > 0 => return,
      0 => self.plan.greeting,
      packets => Greeting {
        packets,
        over: Duration::ZERO,
      },
    };
    if packets == 0 || !over_esp {
      return;
    }
    self.greeting.fetch_add(packets.into(), Ordering::Relaxed);
    let sa = self.gateway.keys().unwrap().1.clone();
    let mut at = self.lanes[TO_CORE].at;
    for number in 0..packets {
      let greeting = greeting(number).packet();
      let sealed = OpensslEsp.seal(&sa, seq + 1 + u32::from(number), &[7; 16], &greeting, 4);
      let datagram = Packet::new(&sealed);
      if !over.is_zero() {
        at += self.under(over / u32::from(packets));
      }
      if self.loses() {
        continue;
      }
      self.fly_at(TO_CORE, at, What::ToCore(Input::Udp { socket, datagram }));
    }
  }

  /// A SYN at the gateway, whose listener is in the state the model gives.
  fn syn(&mut self, conn: ConnId, nth: usize) {
    let trip = self.trip();
    let wire = &self.wires[&conn];
    if wire.closed_by_core {
      return;
    }
    let listener = usize::from(wire.addr.port() == SECOND_PORT);
    match self.gateway.listener(listener) {
      ListenerState::Refusing => {
        let input = Input::ConnectFailed {
          conn,
          error: ConnError::Refused,
        };
        self.at(self.now + trip, What::ToCore(input));
      }
      ListenerState::Full => {
        if let Some(again) = SYN_AGAIN.get(nth) {
          let before = nth.checked_sub(1).map_or(0, |last| SYN_AGAIN[last]);
          self.at(self.now + secs(again - before), What::Syn(conn, nth + 1));
        }
      }
      ListenerState::Open => {
        let number = self.accepted.len();
        self.accepted.push(conn);
        self.wires.get_mut(&conn).unwrap().gateway = Some(number);
        self.deliver(conn, Input::TcpConnected { conn });
        let accepted = model::Input::Accepted { conn: number, listener };
        self.gateway.handle(self.now, accepted);
        self.gateway_outputs();
      }
    }
  }

  /// To the core on `conn`, behind what is under way there.
  fn deliver(&mut self, conn: ConnId, input: Input) -> Duration {
    let trip = self.segment();
    let wire = self.wires.get_mut(&conn).unwrap();
    wire.to_core = wire.to_core.max(self.now + trip);
    let at = wire.to_core;
    self.at(at, What::ToCore(input));
    at
  }

  fn carry(&mut self, conn: ConnId, what: impl FnOnce(usize) -> What) {
    let trip = self.segment();
    let wire = self.wires.get_mut(&conn).unwrap();
    wire.to_gateway = wire.to_gateway.max(self.now + trip);
    let (at, number) = (wire.to_gateway, wire.gateway.unwrap());
    self.at(at, what(number));
  }

  fn send(&mut self, conn: ConnId, data: &[u8]) {
    assert!(self.wires[&conn].open, "a request before the handshake");
    for record in data.chunks(RECORD) {
      let mut record = record.to_vec();
      let number = self.wires[&conn].gateway.unwrap();
      if self.plan.sabotage == Sabotage::JoinRecords {
        match self.joined.take() {
          Some((before, mut first)) if before == number => {
            first.append(&mut record);
            record = first;
          }
          _ if self.core.tunnel_conn() == Some(conn) => {
            self.joined = Some((number, record));
            continue;
          }
          _ => {}
        }
      }
      self.carry(conn, |number| What::Records(number, record));
    }
  }

  fn gateway_outputs(&mut self) {
    while let Some(output) = self.gateway.poll_output() {
      match output {
        Output::StartTls { conn: number } => self.handshake(number),
        Output::HoldHandshake { conn: number } => {
          let trip = self.trip();
          self.at(self.now + trip * 2, What::ClientHello(number));
        }
        Output::Send { conn: number, data } => {
          let conn = self.accepted[number];
          for record in self.greet(conn, data) {
            self.record(conn, record);
          }
        }
        Output::Close { conn: number } => {
          let conn = self.accepted[number];
          let wire = &self.wires[&conn];
          let (open, closed) = (wire.open, wire.closed_by_core);
          let input = if open {
            Input::TlsClosed { conn, error: None }
          } else {
            Input::ConnectFailed {
              conn,
              error: ConnError::Tls("The TLS connection was non-properly terminated".into()),
            }
          };
          let at = self.deliver(conn, input);
          if !closed && self.gateway.records().connections[number].tunnel.is_some() {
            self.tunnels_lost.push(at);
          }
        }
        Output::Datagram { to, data } => self.answer(to, data),
        Output::CloseUdp => self.udp_open = false,
        // The shell asks for the state at each SYN.
        Output::Listener { .. } => {}
        Output::StopReading { .. } => panic!("{output:?} without a full socket"),
      }
    }
  }

  /// The plan's packets, a record each, behind the answer to a tunnel GET:
  /// at once, the first one now and then in the same read, or spread over
  /// the plan's time.
  fn greet(&mut self, conn: ConnId, mut data: Vec<u8>) -> Vec<Vec<u8>> {
    let Greeting { packets, over } = self.plan.greeting;
    let starts_a_tunnel = data == b"START_TUNNEL" || data.starts_with(b"110 ");
    if !starts_a_tunnel || packets == 0 {
      return vec![data];
    }
    let records = (0..packets).map(|number| frame::data(&greeting(number).packet()));
    let mut records: VecDeque<Vec<u8>> = records.collect();
    if !over.is_zero() {
      let mut at = self.now;
      for record in records {
        at += self.under(over / u32::from(packets));
        self.at(at, What::Greets(conn, record));
      }
      return vec![data];
    }
    if self.rng.next_u64().is_multiple_of(2) {
      data.extend(records.pop_front().unwrap());
    }
    records.push_front(data);
    records.into()
  }

  /// A record of the gateway on its way to the core.
  fn record(&mut self, conn: ConnId, record: Vec<u8>) {
    for piece in self.pieces(record) {
      let data = Bytes(piece);
      self.deliver(conn, Input::TlsData { conn, data });
    }
  }

  /// Now and then a record reaches the core in pieces.
  fn pieces(&mut self, data: Vec<u8>) -> Vec<Vec<u8>> {
    if data.len() < 3 || !self.rng.next_u64().is_multiple_of(8) {
      return vec![data];
    }
    let cut = 1 + usize::try_from(self.rng.next_u64()).unwrap() % (data.len() - 1);
    let (first, second) = data.split_at(cut);
    vec![first.to_vec(), second.to_vec()]
  }

  /// Two round trips, and the client's signature: up to 400 ms on a smart
  /// card.
  fn handshake(&mut self, number: usize) {
    let conn = self.accepted[number];
    let signing = if self.rng.next_u64().is_multiple_of(4) {
      self.under(millis(400))
    } else {
      Duration::ZERO
    };
    let (trip, back) = (self.segment(), self.segment());
    let wire = self.wires.get_mut(&conn).unwrap();
    let done = wire.to_core.max(self.now) + trip + back + signing;
    wire.to_core = done;
    wire.to_gateway = done + trip;
    wire.open = true;
    let connected = Input::Connected {
      conn,
      local: "127.0.0.1:50000".parse().unwrap(),
      peer: wire.addr,
      spki: KEY,
      path: PathInfo {
        path_mtu: Some(1500),
        mss: Some(1460),
      },
      accepted: if wire.beside {
        Acceptance::KnownKey("signer not found".into())
      } else {
        Acceptance::ErrorsIgnored("signer not found".into())
      },
    };
    let at = wire.to_gateway;
    self.at(done, What::ToCore(connected));
    self.at(at, What::Handshake(number));
  }

  /// The device's next ping. What the core does not take waits in it.
  fn ping(&mut self) {
    if self.stopped {
      return;
    }
    let knobs = &self.plan.scenario.device;
    let quiet = knobs
      .quiet
      .iter()
      .any(|(from, until)| (*from..*until).contains(&self.now));
    let next = self.now + knobs.interval;
    self.at(next, What::Ping);
    if quiet || self.tun.len() >= TUN_QUEUE {
      return;
    }
    let number = u64::try_from(self.device.sent.len()).unwrap();
    self.device.sent.push(self.now);
    let mut ping = ping(number);
    ping.payload.resize(PING, 0);
    self.tun.push_back(Packet::new(&ping.packet()));
    self.tell(Input::Tick);
  }

  fn receive(&mut self, packet: &[u8]) {
    assert!(self.tun_up, "a packet for a device that is not up");
    let echo = Echo::parse(packet);
    if let Some(greeting) = echo.as_ref().filter(|echo| echo.id == GREETING_ID) {
      self.run.greeted.push((self.now, greeting.seq));
      return;
    }
    let answer = echo
      .filter(|echo| !echo.request && echo.id == ECHO_ID && echo.source == IpAddr::V4(HOST))
      .map(|echo| u64::from_be_bytes(echo.payload[..8].try_into().unwrap()));
    match answer {
      Some(ping) => self.device.answers.push(Answer {
        ping,
        sent: self.device.sent[usize::try_from(ping).unwrap()],
        received: self.now,
      }),
      None => self.device.other += 1,
    }
  }
}
