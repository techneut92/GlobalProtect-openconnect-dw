use std::ops::{Deref, DerefMut};

use super::{
  esp::{self, CBC, DEAD, FALLBACK, TUNNEL, getconfig_with_keys, loses_most_packets, packet, with_nlb},
  *,
};
use crate::{
  HipConfig, Limits,
  esp::sa::{SEQ_END, SEQ_REKEY},
  fuzzing::CountingRng,
  verify::Rejection,
};
use tunnel_types::{ConnectEnd, RekeyPolicy};

use Over::*;

const HIP_DUE: &str = "GlobalProtect HIP check due; doing it beside the tunnel";
const HIP_DONE: &str = "GlobalProtect HIP check done";
const HIP_AGAIN: &str = "GlobalProtect HIP check failed; trying again in 60 seconds";
const HIP_FAILED: &str = "HIP check or report failed";
const IN_VAIN: &str = "ESP was lost, and two tries to bring it back were in vain; using HTTPS until the next reconnect";
const LOST: &str = "ESP was lost; fetching new keys in 120 seconds";
const PREPARING: &str = "GlobalProtect rekey due; preparing it beside the tunnel";
const REKEY: &str = "GlobalProtect rekey due";
const TLS_DEAD: &str = "GPST Dead Peer Detection detected dead peer!";
const GETCONFIG: &str = "/ssl-vpn/getconfig.esp";
const HIP_CHECK: &str = "/ssl-vpn/hipreportcheck.esp";
const HIP_REPORT: &str = "/ssl-vpn/hipreport.esp";

/// What carries the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Over {
  Tls,
  Esp,
  /// ESP with an NLB gateway.
  Nlb,
}

const ALL: [Over; 3] = [Tls, Esp, Nlb];

impl Over {
  fn transport(self) -> Transport {
    match self {
      Tls => Transport::Tls,
      Esp | Nlb => Transport::Esp,
    }
  }

  /// The client's address in the tunnel.
  fn address(self) -> &'static str {
    match self {
      Tls | Esp => "10.0.0.2",
      Nlb => gp_testgw::nlb::VIP,
    }
  }
}

/// Timed rekeys, and a HIP check every 100 s, with a wrapper, and no dead peer
/// detection.
fn hip_every_100_s() -> CoreConfig {
  CoreConfig {
    hip: Some(HipConfig {
      interval: Duration::from_secs(100),
    }),
    ..no_hip()
  }
}

/// Timed rekeys, and no HIP check within the hour, and no dead peer detection.
fn no_hip() -> CoreConfig {
  CoreConfig {
    dpd: Some(100_000),
    ..timed()
  }
}

/// A rekey a minute before the `<timeout>`.
fn timed() -> CoreConfig {
  CoreConfig {
    rekey: RekeyPolicy::Gateway,
    ..config()
  }
}

/// Configuration `n` of a gateway that has the tunnel go `over` this, with
/// this `<timeout>`.
fn configuration(over: Over, n: u32, timeout: u32) -> String {
  let configuration = match over {
    Tls => getconfig("10.0.0.2"),
    Esp => getconfig_with_keys(n),
    Nlb => with_nlb(&getconfig_with_keys(n), n),
  };
  configuration.replace("<timeout>10800<", &format!("<timeout>{timeout}<"))
}

/// A tunnel that is up, and the gateway's side of it.
struct Tunnel {
  esp: esp::Esp,
  over: Over,
  /// The connection of a tunnel over TLS.
  main: Option<ConnId>,
  /// The last configuration.
  n: u32,
  timeout: u32,
  /// What the device sent while nothing carried it.
  waiting: Vec<[u8; 4]>,
}

impl Deref for Tunnel {
  type Target = esp::Esp;

  fn deref(&self) -> &esp::Esp {
    &self.esp
  }
}

impl DerefMut for Tunnel {
  fn deref_mut(&mut self) -> &mut esp::Esp {
    &mut self.esp
  }
}

impl Tunnel {
  /// Up over ESP or TLS, with a rekey `rekey` seconds after each
  /// configuration by the policy `gateway`.
  fn up(over: Over, config: CoreConfig, rekey: u32) -> Tunnel {
    let timeout = rekey + 60;
    Tunnel::up_with(over, config, timeout, &configuration(over, 1, timeout))
  }

  fn up_with(over: Over, config: CoreConfig, timeout: u32, first: &str) -> Tunnel {
    let (esp, main) = if over != Tls {
      (esp::Esp::up_with(config, first), None)
    } else {
      let mut rig = Rig::with_rng(config, CountingRng(1));
      rig.start(&[FIRST]);
      let conn = rig.open(FIRST);
      rig.configure(conn, first);
      rig.request(conn, TUNNEL);
      rig.data(conn, "START_TUNNEL");
      rig.bring_up_device();
      (esp::Esp::new(rig, CBC), Some(conn))
    };
    esp.quiet();
    Tunnel::new(esp, over, main, timeout)
  }

  fn new(esp: esp::Esp, over: Over, main: Option<ConnId>, timeout: u32) -> Tunnel {
    Tunnel {
      esp,
      over,
      main,
      n: 1,
      timeout,
      waiting: Vec::new(),
    }
  }

  /// A packet of the device for which nothing is there yet.
  #[track_caller]
  fn waits(&mut self, packet: [u8; 4]) {
    self.tun(packet);
    self.quiet();
    self.waiting.push(packet);
  }

  /// The packets that waited go out.
  #[track_caller]
  fn goes_out(&mut self) {
    let waited = std::mem::take(&mut self.waiting);
    match self.main {
      Some(main) => {
        for packet in waited {
          let Action::SendTls { conn, data } = self.next() else {
            panic!("the packet is lost");
          };
          assert_eq!((conn, &data.data()[16..]), (main, &packet[..]));
        }
      }
      None => assert_eq!(self.sent(), waited),
    }
  }

  fn answer(&mut self, conn: ConnId, body: &str) {
    Rig::answer(&mut self.esp, conn, body);
  }

  fn answer_probe(&mut self) {
    self.esp.answer();
  }

  /// A packet goes out and one comes in, at once and with nothing else.
  #[track_caller]
  fn carries(&mut self) {
    self.quiet();
    self.tun(packet(9));
    match self.main {
      Some(main) => {
        assert!(matches!(self.next(), Action::SendTls { conn, .. } if conn == main));
        self.data(main, frame(100));
      }
      None => {
        assert_eq!(self.sent(), [packet(9)]);
        self.receives(100);
      }
    }
    assert_eq!(self.written(), [100]);
  }

  /// A connection beside the tunnel, which takes the gateway's key.
  #[track_caller]
  fn connect_beside(&mut self) -> ConnId {
    self.connect_with(FIRST, &VerifyPolicy::KnownKey(KEY))
  }

  /// The same, open and with its HIP check.
  #[track_caller]
  fn checks_beside(&mut self) -> ConnId {
    let conn = self.connect_beside();
    self.carries();
    self.connected(conn, FIRST);
    self.request(conn, HIP_CHECK);
    self.carries();
    conn
  }

  /// The old transport closes.
  fn leaves_the_tunnel(&mut self) {
    match self.main.take() {
      Some(main) => self.closes(main),
      None => self.closes_udp(),
    }
  }

  /// The gateway answers a setup on `conn`, after which the tunnel is up
  /// again, over what `configuration` gives.
  fn sets_up(&mut self, conn: ConnId) {
    self.n += 1;
    let configuration = configuration(self.over, self.n, self.timeout);
    self.configure(conn, &configuration);
    self.starts(conn);
  }

  /// The end of a setup, behind its HIP check.
  fn starts(&mut self, conn: ConnId) {
    if self.over != Tls {
      let n = self.n;
      self.takes_keys(n);
      self.runs(ScriptReason::Reconnect);
      self.begins();
      self.answer_probe();
      self.closes(conn);
    } else {
      self.request(conn, TUNNEL);
      self.data(conn, "START_TUNNEL");
      self.runs(ScriptReason::Reconnect);
      self.main = Some(conn);
    }
    self.goes_out();
    self.carries();
  }

  /// Until a rekey is prepared on this connection and its script runs.
  fn prepares(&mut self) -> (ConnId, TaskId) {
    let conn = self.checks_beside();
    self.answer(conn, NO_HIP);
    let script = self.script(ScriptReason::AttemptReconnect);
    self.carries();
    (conn, script)
  }

  fn is_up(&self) -> bool {
    self.end.is_none() && self.core.transport() == Some(self.over.transport())
  }

  /// The text of the last line that starts so.
  fn last(&self, start: &str) -> &str {
    let texts = self.texts();
    texts.into_iter().rfind(|text| text.starts_with(start)).expect(start)
  }
}

#[test]
fn a_hip_check_runs_beside_the_tunnel() {
  for over in ALL {
    let mut tunnel = Tunnel::up(over, hip_every_100_s(), 10_000);
    tunnel.pass(Duration::from_millis(99_999));
    tunnel.quiet();
    tunnel.pass(Duration::from_millis(1));
    assert_eq!(tunnel.count(HIP_DUE), 1);
    let conn = tunnel.checks_beside();
    // The gateway takes 7 s over its first answer.
    for _ in 0..7 {
      tunnel.secs(1);
      tunnel.carries();
    }
    tunnel.answer(conn, NO_HIP);
    tunnel.closes(conn);
    assert_eq!(tunnel.count(HIP_DONE), 1);
    tunnel.carries();
    assert!(tunnel.is_up());

    // The next one 100 s after this one began.
    tunnel.pass(Duration::from_millis(92_999));
    tunnel.quiet();
    tunnel.pass(Duration::from_millis(1));
    tunnel.checks_beside();
    assert_eq!(tunnel.reconnected(), 0);
    assert_eq!(tunnel.count(HIP_DUE), 2);
  }
}

#[test]
fn a_report_beside_the_tunnel_holds_nothing_up() {
  for over in ALL {
    let mut tunnel = Tunnel::up(over, hip_every_100_s(), 10_000);
    tunnel.secs(100);
    let conn = tunnel.checks_beside();
    tunnel.answer(conn, HIP_NEEDED);
    let Action::RunHip { task, args, .. } = tunnel.next() else {
      panic!("no wrapper");
    };
    assert!(args.windows(2).any(|pair| pair == ["--client-ip", over.address()]));
    tunnel.secs(59);
    tunnel.carries();
    tunnel.input(Input::HipDone {
      task,
      result: Ok(b"<hip-report/>".to_vec().into()),
    });
    assert!(tunnel.request(conn, HIP_REPORT).contains("report=%3chip-report"));
    tunnel.carries();
    tunnel.answer(conn, DONE);
    tunnel.closes(conn);
    tunnel.carries();
    assert!(tunnel.logged("HIP report submitted successfully."));
    assert!(tunnel.logged(HIP_DONE));
  }
}

#[test]
fn without_a_wrapper_the_check_goes_out_every_hour() {
  for hip in [
    None,
    Some(HipConfig {
      interval: Duration::ZERO,
    }),
  ] {
    let mut tunnel = Tunnel::up(Tls, CoreConfig { hip, ..no_hip() }, 10_000);
    tunnel.secs(3599);
    tunnel.quiet();
    tunnel.secs(1);
    let conn = tunnel.checks_beside();
    tunnel.answer(conn, if hip.is_none() { HIP_NEEDED } else { NO_HIP });
    tunnel.closes(conn);
    assert!(tunnel.logged(HIP_DONE));
    assert!(!tunnel.texts().iter().any(|text| text.contains("not configured")));
  }
}

#[test]
fn a_rekey_is_prepared_beside_the_tunnel() {
  for over in ALL {
    let mut tunnel = Tunnel::up(over, no_hip(), 100);
    let before = tunnel.transports();
    tunnel.pass(Duration::from_millis(99_999));
    tunnel.quiet();
    tunnel.pass(Duration::from_millis(1));
    assert_eq!(tunnel.count(PREPARING), 1);
    let conn = tunnel.checks_beside();
    for _ in 0..7 {
      tunnel.secs(1);
      tunnel.carries();
    }
    tunnel.answer(conn, NO_HIP);
    // The tunnel goes on during the script too, and then moves.
    let script = tunnel.script(ScriptReason::AttemptReconnect);
    tunnel.secs(1);
    tunnel.carries();
    assert_eq!(tunnel.count(REKEY), 0);
    tunnel.script_done(script);
    assert_eq!(tunnel.count(REKEY), 1);
    tunnel.leaves_the_tunnel();
    // What the device sends meanwhile waits.
    tunnel.tun(packet(1));
    tunnel.request(conn, GETCONFIG);
    tunnel.quiet();
    tunnel.n = 2;
    let (over, timeout) = (tunnel.over, tunnel.timeout);
    tunnel.answer(conn, &configuration(over, 2, timeout));
    tunnel.request(conn, HIP_CHECK);
    tunnel.answer(conn, NO_HIP);
    if over != Tls {
      tunnel.takes_keys(2);
      tunnel.runs(ScriptReason::Reconnect);
      tunnel.begins();
      tunnel.answer_probe();
      tunnel.closes(conn);
      assert_eq!(tunnel.sent(), [packet(1)]);
    } else {
      tunnel.request(conn, TUNNEL);
      tunnel.data(conn, "START_TUNNEL");
      tunnel.runs(ScriptReason::Reconnect);
      assert!(
        matches!(tunnel.next(), Action::SendTls { .. }),
        "the packet that waited"
      );
      tunnel.main = Some(conn);
    }
    tunnel.carries();
    assert_eq!(tunnel.reconnected(), 1);
    assert_eq!(tunnel.count("Tunnel re-established"), 1);
    // ESP is set up again, and TLS is not told of.
    let again: &[Transport] = if over != Tls {
      &[Transport::Negotiating, Transport::Esp]
    } else {
      &[]
    };
    assert_eq!(tunnel.transports(), [&before[..], again].concat());

    // The next one counts from the new configuration.
    tunnel.secs(99);
    tunnel.quiet();
    tunnel.secs(1);
    let (conn, script) = tunnel.prepares();
    tunnel.script_done(script);
    tunnel.leaves_the_tunnel();
    tunnel.sets_up(conn);
    assert!(tunnel.logged("Rekey 1 by policy gateway (timer): 108 s after the start"));
    assert!(tunnel.logged("Rekey 2 by policy gateway (timer): 208 s after the start, 100 s after the one before"));
  }
}

/// One that the gateway will not have, does not answer in time or breaks off.
type Breaks = fn(&mut Tunnel, ConnId);

fn refused(tunnel: &mut Tunnel, conn: ConnId) {
  tunnel.data(conn, response("403 Forbidden", "", ""));
}

fn bad_credentials(tunnel: &mut Tunnel, conn: ConnId) {
  tunnel.data(conn, response("512 Custom", "", ""));
}

fn silent(tunnel: &mut Tunnel, _: ConnId) {
  tunnel.secs(30);
}

/// Any other failure: no answer to the request.
fn dropped(tunnel: &mut Tunnel, conn: ConnId) {
  tunnel.closed_by_gateway(conn);
}

fn redirected(tunnel: &mut Tunnel, conn: ConnId) {
  let to = "Location: https://other.example.com/x\r\nSet-Cookie: moved=1\r\n";
  tunnel.data(conn, response("302 Found", to, ""));
}

#[test]
fn a_rekey_that_cannot_be_prepared_goes_on_on_a_new_connection() {
  let breaks: [Breaks; 5] = [refused, bad_credentials, silent, dropped, redirected];
  for over in ALL {
    for breaks in breaks {
      let mut tunnel = Tunnel::up(over, no_hip(), 100);
      tunnel.secs(100);
      let conn = tunnel.checks_beside();
      breaks(&mut tunnel, conn);
      tunnel.closes(conn);
      assert_eq!(tunnel.count(REKEY), 1);
      tunnel.leaves_the_tunnel();
      tunnel.runs(ScriptReason::AttemptReconnect);
      // To the session's own gateway, whatever the other connection was told.
      let conn = tunnel.open(FIRST);
      tunnel.sets_up(conn);
      assert!(tunnel.is_up());
      assert_eq!(tunnel.reconnected(), 1);
    }
  }
}

#[test]
fn a_prepared_connection_that_closes_meanwhile_is_replaced() {
  for over in ALL {
    let mut tunnel = Tunnel::up(over, no_hip(), 100);
    tunnel.secs(100);
    let (conn, script) = tunnel.prepares();
    tunnel.closed_by_gateway(conn);
    tunnel.closes(conn);
    tunnel.carries();
    tunnel.script_done(script);
    tunnel.leaves_the_tunnel();
    let conn = tunnel.open(FIRST);
    tunnel.sets_up(conn);
  }
}

/// Where a run beside the tunnel is stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
  Connecting,
  Asking,
  Reporting,
  /// The script of a rekey that is prepared.
  Moving,
}

/// A run beside the tunnel up to `stage`: its connection and its wrapper.
fn beside_until(tunnel: &mut Tunnel, stage: Stage) -> (ConnId, Option<TaskId>) {
  if stage == Stage::Connecting {
    let conn = tunnel.connect_beside();
    tunnel.carries();
    return (conn, None);
  }
  let conn = tunnel.checks_beside();
  match stage {
    Stage::Connecting | Stage::Asking => (conn, None),
    Stage::Reporting => {
      tunnel.answer(conn, HIP_NEEDED);
      let Action::RunHip { task, .. } = tunnel.next() else {
        panic!("no wrapper");
      };
      (conn, Some(task))
    }
    Stage::Moving => {
      tunnel.answer(conn, NO_HIP);
      tunnel.script(ScriptReason::AttemptReconnect);
      (conn, None)
    }
  }
}

/// The connection goes and nobody waits for the wrapper; a late word of
/// either changes nothing.
#[track_caller]
fn stopped(tunnel: &mut Tunnel, (conn, wrapper): (ConnId, Option<TaskId>)) {
  tunnel.closes(conn);
  if let Some(task) = wrapper {
    assert_eq!(tunnel.next(), Action::Abandon { task });
  }
}

fn late(tunnel: &mut Tunnel, (conn, wrapper): (ConnId, Option<TaskId>)) {
  let waiting = tunnel.actions.len();
  tunnel.answer(conn, NO_HIP);
  tunnel.closed_by_gateway(conn);
  if let Some(task) = wrapper {
    let result = Ok(b"<hip-report/>".to_vec().into());
    tunnel.input(Input::HipDone { task, result });
  }
  assert_eq!(tunnel.actions.len(), waiting);
}

/// Each run beside a tunnel, with its stages.
fn runs_to_stop() -> impl Iterator<Item = (CoreConfig, u32, &'static str, Stage)> {
  use Stage::*;
  let hip = [Connecting, Asking, Reporting].map(|stage| (hip_every_100_s(), 10_000, HIP_DUE, stage));
  let wrapper = CoreConfig {
    hip: Some(HipConfig::default()),
    ..no_hip()
  };
  let rekey = [Connecting, Asking, Reporting, Moving].map(|stage| (wrapper.clone(), 100, PREPARING, stage));
  hip.into_iter().chain(rekey)
}

#[test]
fn a_pause_or_cancel_stops_the_background_work_and_makes_it_due_again() {
  for (config, rekey, due, stage) in runs_to_stop() {
    let mut tunnel = Tunnel::up(Esp, config.clone(), rekey);
    tunnel.secs(100);
    let run = beside_until(&mut tunnel, stage);
    tunnel.input(Input::Pause);
    stopped(&mut tunnel, run);
    tunnel.closes_udp();
    tunnel.opens();
    tunnel.probes();
    late(&mut tunnel, run);
    // Nothing runs beside a tunnel that is not up.
    assert_eq!(tunnel.count(due), 1, "{stage:?}");
    tunnel.answer_probe();
    assert_eq!(tunnel.count(due), 2, "{stage:?}");
    tunnel.checks_beside();
    assert_eq!(tunnel.count(REKEY), 0);

    // Over TLS a pause fetches new keys, so nothing is due.
    let mut tunnel = Tunnel::up(Tls, config.clone(), rekey);
    tunnel.secs(100);
    let run = beside_until(&mut tunnel, stage);
    tunnel.input(Input::Pause);
    tunnel.leaves_the_tunnel();
    stopped(&mut tunnel, run);
    if stage == Stage::Moving {
      // The script of the rekey goes on, and the reconnect has its own.
      tunnel.quiet();
      let running = tunnel.core.scripts.running().unwrap();
      tunnel.script_done(running);
    }
    tunnel.runs(ScriptReason::AttemptReconnect);
    late(&mut tunnel, run);
    let conn = tunnel.open(FIRST);
    tunnel.sets_up(conn);
    tunnel.secs(99);
    assert_eq!(tunnel.count(due), 1, "{stage:?}");
    tunnel.secs(1);
    assert_eq!(tunnel.count(due), 2, "{stage:?}");

    for over in ALL {
      let mut tunnel = Tunnel::up(over, config.clone(), rekey);
      tunnel.secs(100);
      let run = beside_until(&mut tunnel, stage);
      let running = tunnel.core.scripts.running();
      tunnel.input(Input::Cancel);
      if over == Tls {
        tunnel.leaves_the_tunnel();
        stopped(&mut tunnel, run);
      } else {
        stopped(&mut tunnel, run);
        tunnel.leaves_the_tunnel();
      }
      if let Some(script) = running {
        tunnel.script_done(script);
      }
      late(&mut tunnel, run);
      tunnel.serve_logout(true);
      assert_eq!(tunnel.ended().connect_end(), ConnectEnd::Cancelled);
    }
  }
}

#[test]
fn a_tunnel_that_fails_stops_the_background_work_and_makes_it_due_again() {
  // A rekey that is prepared goes on (below).
  for (config, rekey, due, stage) in runs_to_stop().filter(|(.., stage)| *stage != Stage::Moving) {
    // ESP fails: the work waits until TLS carries the tunnel.
    let mut tunnel = Tunnel::up(Esp, config.clone(), rekey);
    tunnel.secs(100);
    let run = beside_until(&mut tunnel, stage);
    tunnel.error();
    stopped(&mut tunnel, run);
    tunnel.closes_udp();
    late(&mut tunnel, run);
    let conn = tunnel.falls_back();
    tunnel.quiet();
    assert_eq!(tunnel.count(due), 1, "{stage:?}");
    tunnel.data(conn, "START_TUNNEL");
    tunnel.main = Some(conn);
    assert_eq!(tunnel.count(due), 2, "{stage:?}");
    tunnel.checks_beside();

    // The gateway closes the tunnel: the reconnect does the work.
    let mut tunnel = Tunnel::up(Tls, config, rekey);
    tunnel.secs(100);
    let run = beside_until(&mut tunnel, stage);
    closed(&mut tunnel);
    tunnel.leaves_the_tunnel();
    stopped(&mut tunnel, run);
    tunnel.runs(ScriptReason::AttemptReconnect);
    let conn = tunnel.open(FIRST);
    tunnel.sets_up(conn);
    assert_eq!((tunnel.count(due), tunnel.count(REKEY)), (1, 0), "{stage:?}");
  }
}

/// What carries the tunnel fails.
type Fault = fn(&mut Tunnel);

fn closed(tunnel: &mut Tunnel) {
  let main = tunnel.main.unwrap();
  tunnel.closed_by_gateway(main);
}

fn reset(tunnel: &mut Tunnel) {
  let conn = tunnel.main.unwrap();
  let error = Some(NetError("Connection reset by peer".into()));
  tunnel.input(Input::TlsClosed { conn, error });
}

fn unknown_packet(tunnel: &mut Tunnel) {
  let main = tunnel.main.unwrap();
  tunnel.data(main, [0; 16]);
}

fn receive_error(tunnel: &mut Tunnel) {
  tunnel.error();
}

/// With a dead peer detection of 10 s.
fn dead_peer(tunnel: &mut Tunnel) {
  tunnel.pass(Duration::from_millis(20_001));
  only_what_closes(tunnel);
}

fn most_packets_lost(tunnel: &mut Tunnel) {
  loses_most_packets(tunnel);
}

fn numbers_used_up(tunnel: &mut Tunnel) {
  sequence_number(tunnel, SEQ_END - 2);
  tunnel.tun(packet(1));
  tunnel.tun(packet(2));
  only_what_closes(tunnel);
}

/// Without what the old transport still sent.
fn only_what_closes(tunnel: &mut Tunnel) {
  let sent = |action: &Action| matches!(action, Action::SendTls { .. } | Action::SendUdp { .. });
  tunnel.actions.retain(|action| !sent(action));
}

/// Whether ESP is on trial, as with the keys of a rekey: it stays off if it
/// loses most packets now.
fn on_trial(tunnel: &mut Tunnel) -> bool {
  let now = tunnel.now;
  tunnel.core.health.failed(now, true, &mut Vec::new());
  tunnel.core.health.replaced(now, &mut Vec::new())
}

/// A rekey that is prepared, on this connection and with its script, and a
/// dead peer detection of 10 s.
fn moving(over: Over) -> (Tunnel, ConnId, TaskId) {
  let config = CoreConfig {
    dpd: Some(10),
    ..timed()
  };
  let mut tunnel = Tunnel::up(over, config, 5);
  tunnel.secs(5);
  let (conn, script) = tunnel.prepares();
  (tunnel, conn, script)
}

/// The rekey has a connection of its own, so no failure of the old one undoes
/// a preparation that succeeded.
#[test]
fn a_prepared_rekey_goes_on_when_the_tunnel_fails_during_its_script() {
  let faults: [(Over, Fault, &str, &str); 12] = [
    (
      Tls,
      closed,
      "Read error on SSL session: the gateway closed the connection",
      "",
    ),
    (Tls, reset, "Read error on SSL session: Connection reset by peer", ""),
    (Tls, dead_peer, TLS_DEAD, ""),
    (Tls, unknown_packet, "Unknown packet. Header dump follows:", ""),
    (
      Esp,
      receive_error,
      "ESP receive error: Connection refused",
      "(receive error)",
    ),
    (Esp, dead_peer, DEAD, "(dead peer)"),
    (Esp, most_packets_lost, "ESP loses most packets", "(most packets lost)"),
    (
      Nlb,
      receive_error,
      "ESP receive error: Connection refused",
      "(receive error)",
    ),
    (Nlb, dead_peer, DEAD, "(dead peer)"),
    (Nlb, most_packets_lost, "ESP loses most packets", "(most packets lost)"),
    (
      Nlb,
      numbers_used_up,
      "ESP sequence numbers used up",
      "(sequence numbers used up)",
    ),
    (
      Esp,
      numbers_used_up,
      "ESP sequence numbers used up",
      "(sequence numbers used up)",
    ),
  ];
  for (over, fault, line, why) in faults {
    let (mut tunnel, conn, script) = moving(over);
    fault(&mut tunnel);
    assert_eq!((tunnel.count(line), tunnel.count(REKEY)), (1, 1), "{line}");
    tunnel.leaves_the_tunnel();
    if over != Tls {
      assert!(tunnel.retired().contains(why), "{}", tunnel.retired());
    }
    // Nothing goes out before the script is done, and there is no other one.
    tunnel.waits(packet(1));
    tunnel.secs(1);
    tunnel.quiet();
    tunnel.script_done(script);
    tunnel.sets_up(conn);
    assert!(tunnel.is_up(), "{line}");
    assert_eq!((tunnel.count(PREPARING), tunnel.reconnected()), (1, 1), "{line}");
    assert_eq!(tunnel.count(FALLBACK), 0, "{line}");
    assert!(on_trial(&mut tunnel), "{line}");
  }
}

#[test]
fn a_rekey_whose_tunnel_failed_can_still_lose_its_connection_or_end() {
  let faults: [(Over, Fault); 3] = [(Tls, closed), (Esp, receive_error), (Nlb, receive_error)];
  for (over, fault) in faults {
    // Another connection does it, if the prepared one closes before the
    // tunnel fails or after it.
    for before in [true, false] {
      let (mut tunnel, conn, script) = moving(over);
      if before {
        tunnel.closed_by_gateway(conn);
        tunnel.closes(conn);
      }
      fault(&mut tunnel);
      tunnel.leaves_the_tunnel();
      if !before {
        tunnel.closed_by_gateway(conn);
        tunnel.closes(conn);
      }
      tunnel.quiet();
      tunnel.script_done(script);
      let conn = tunnel.open(FIRST);
      tunnel.sets_up(conn);
      assert!(on_trial(&mut tunnel));
    }

    // A pause makes a reconnect of it, with a script of its own.
    let (mut tunnel, conn, script) = moving(over);
    fault(&mut tunnel);
    tunnel.leaves_the_tunnel();
    tunnel.input(Input::Pause);
    tunnel.closes(conn);
    tunnel.quiet();
    tunnel.script_done(script);
    tunnel.runs(ScriptReason::AttemptReconnect);
    let conn = tunnel.open(FIRST);
    tunnel.sets_up(conn);
    assert!(!on_trial(&mut tunnel));

    let (mut tunnel, conn, script) = moving(over);
    fault(&mut tunnel);
    tunnel.leaves_the_tunnel();
    tunnel.input(Input::Cancel);
    tunnel.closes(conn);
    tunnel.script_done(script);
    tunnel.serve_logout(true);
    assert_eq!(tunnel.ended().connect_end(), ConnectEnd::Cancelled);
  }
}

#[test]
fn a_rekey_due_during_a_hip_only_run_joins_it() {
  for over in ALL {
    let mut tunnel = Tunnel::up(over, hip_every_100_s(), 103);
    tunnel.secs(100);
    let conn = tunnel.checks_beside();
    tunnel.secs(3);
    tunnel.quiet();
    assert_eq!((tunnel.count(HIP_DUE), tunnel.count(PREPARING)), (1, 0));
    tunnel.answer(conn, NO_HIP);
    tunnel.runs(ScriptReason::AttemptReconnect);
    assert_eq!((tunnel.count(HIP_DONE), tunnel.count(REKEY)), (0, 1));
    tunnel.leaves_the_tunnel();
    // The one connection does it all.
    tunnel.sets_up(conn);

    // Stopped after it joined, it is a rekey that is due.
    let mut tunnel = Tunnel::up(Esp, hip_every_100_s(), 103);
    tunnel.secs(100);
    let conn = tunnel.checks_beside();
    tunnel.secs(3);
    tunnel.carries();
    tunnel.input(Input::Pause);
    tunnel.closes(conn);
    tunnel.closes_udp();
    tunnel.opens();
    tunnel.probes();
    tunnel.answer_probe();
    assert_eq!((tunnel.count(HIP_DUE), tunnel.count(PREPARING)), (1, 1));
  }
}

/// The HIP check that is due fails as `breaks` has it.
fn fails(tunnel: &mut Tunnel, breaks: Breaks) {
  let conn = tunnel.checks_beside();
  breaks(tunnel, conn);
  tunnel.closes(conn);
}

#[test]
fn out_of_reach_between_two_other_failures_resets_the_count() {
  for over in ALL {
    for other in [dropped as Breaks, redirected] {
      let mut tunnel = Tunnel::up(over, hip_every_100_s(), 10_000);
      tunnel.secs(100);
      for (count, breaks) in (1..).zip([other, silent, other, silent, silent, silent, other]) {
        fails(&mut tunnel, breaks);
        assert_eq!(tunnel.count(HIP_AGAIN), count);
        tunnel.carries();
        tunnel.pass(Duration::from_millis(59_999));
        tunnel.quiet();
        tunnel.pass(Duration::from_millis(1));
      }
      // Two in a row end the session, with a logout.
      let conn = tunnel.checks_beside();
      other(&mut tunnel, conn);
      ends(&mut tunnel, conn, Failure::Invalid);
      assert_eq!(tunnel.count(HIP_AGAIN), 7);
    }
  }
}

#[test]
fn a_check_that_succeeds_or_a_setup_resets_the_count() {
  let mut tunnel = Tunnel::up(Tls, hip_every_100_s(), 10_000);
  tunnel.secs(100);
  fails(&mut tunnel, dropped);
  tunnel.secs(60);
  let conn = tunnel.checks_beside();
  tunnel.answer(conn, NO_HIP);
  tunnel.closes(conn);
  tunnel.secs(100);
  fails(&mut tunnel, dropped);
  assert_eq!(tunnel.count(HIP_AGAIN), 2);
  tunnel.input(Input::Pause);
  tunnel.leaves_the_tunnel();
  tunnel.runs(ScriptReason::AttemptReconnect);
  let conn = tunnel.open(FIRST);
  tunnel.sets_up(conn);
  tunnel.secs(100);
  fails(&mut tunnel, dropped);
  assert_eq!(tunnel.count(HIP_AGAIN), 3);
  tunnel.carries();
}

/// The session ends for the HIP check on `conn`, with a logout.
#[track_caller]
fn ends(tunnel: &mut Tunnel, conn: ConnId, failure: Failure) {
  let old = match tunnel.main.take() {
    Some(main) => Action::Close { conn: main },
    None => {
      let mut actions = tunnel.actions.iter();
      let socket = actions.find(|action| matches!(action, Action::CloseUdp { .. }));
      socket.unwrap().clone()
    }
  };
  assert!(
    tunnel.actions.len() >= 2,
    "{:?} after {:?}",
    tunnel.actions,
    tunnel.texts()
  );
  let closed: Vec<Action> = tunnel.actions.drain(..2).collect();
  assert!(
    closed.contains(&old) && closed.contains(&Action::Close { conn }),
    "{closed:?}"
  );
  tunnel.serve_logout(true);
  let end = tunnel.ended();
  assert_eq!(end.failure, Some(failure));
  assert!(!end.never_up && !end.cancelled);
  assert_eq!(tunnel.last_error(), Some(HIP_FAILED));
}

#[test]
fn a_hip_check_that_the_gateway_refuses_ends_the_session() {
  for over in ALL {
    let refusals: [(Breaks, Failure); 2] = [(refused, Failure::Refused), (bad_credentials, Failure::BadCredentials)];
    for (breaks, failure) in refusals {
      let mut tunnel = Tunnel::up(over, hip_every_100_s(), 10_000);
      tunnel.secs(100);
      let conn = tunnel.checks_beside();
      breaks(&mut tunnel, conn);
      ends(&mut tunnel, conn, failure);
      assert_eq!(tunnel.count(HIP_AGAIN), 0);
    }
  }
}

#[test]
fn a_smart_card_that_does_not_sign_counts_as_out_of_reach() {
  for over in ALL {
    let mut tunnel = Tunnel::up(over, hip_every_100_s(), 10_000);
    tunnel.secs(100);
    fails(&mut tunnel, dropped);
    for count in 2..6 {
      tunnel.secs(60);
      let conn = tunnel.connect_beside();
      let error = match count % 2 {
        0 => ConnError::TokenGone,
        _ => ConnError::PinRefused("Incorrect PIN".into()),
      };
      tunnel.fail(conn, error);
      assert_eq!(tunnel.count(HIP_AGAIN), count);
      tunnel.carries();
    }
    tunnel.secs(60);
    fails(&mut tunnel, dropped);
    assert!(tunnel.is_up());
  }
}

/// The certificate of a gateway beside the tunnel says nothing of the
/// session's own.
#[test]
fn another_key_beside_the_tunnel_is_out_of_reach() {
  let mut tunnel = Tunnel::up(Tls, hip_every_100_s(), 10_000);
  tunnel.secs(100);
  for count in 1..4 {
    let conn = tunnel.connect_beside();
    let rejection = Rejection {
      pin: "pin-sha256:other".into(),
      reason: "unknown issuer".into(),
    };
    tunnel.fail(conn, ConnError::CertRejected(rejection));
    assert_eq!(tunnel.count(HIP_AGAIN), count);
    tunnel.carries();
    tunnel.secs(60);
  }
  let conn = tunnel.connect_beside();
  tunnel.input(Input::Cancel);
  tunnel.leaves_the_tunnel();
  tunnel.closes(conn);
  tunnel.serve_logout(true);
  assert_eq!(tunnel.ended().connect_end(), ConnectEnd::Cancelled);
}

/// The gateway that the session is on, and not the first of its name.
#[test]
fn the_check_goes_to_the_address_of_the_session() {
  let mut rig = Rig::started(hip_every_100_s(), &[FIRST, SECOND]);
  rig.refuse(FIRST);
  let main = rig.open(SECOND);
  rig.serve_setup(main);
  rig.bring_up_device();
  rig.secs(100);
  let conn = rig.connect_with(SECOND, &VerifyPolicy::KnownKey(KEY));
  // It holds the key of the connection that the tunnel is on.
  rig.shows(conn, SECOND, KEY);
  rig.request(conn, HIP_CHECK);
}

#[test]
fn a_wrapper_that_fails_beside_the_tunnel_is_run_once_more() {
  for over in ALL {
    // The last one hangs.
    for result in [Some(Err(HipError::Exited(1))), Some(Ok(Vec::new().into())), None] {
      let mut tunnel = Tunnel::up(over, hip_every_100_s(), 10_000);
      tunnel.secs(100);
      for round in 0..2 {
        let conn = tunnel.checks_beside();
        tunnel.answer(conn, HIP_NEEDED);
        let Action::RunHip { task, .. } = tunnel.next() else {
          panic!("no wrapper");
        };
        tunnel.carries();
        if let Some(result) = result.clone() {
          tunnel.input(Input::HipDone { task, result });
        } else {
          tunnel.secs(60);
          assert_eq!(tunnel.next(), Action::Abandon { task });
        }
        if round == 0 {
          tunnel.closes(conn);
          assert_eq!(tunnel.count(HIP_AGAIN), 1);
          tunnel.carries();
          tunnel.secs(60);
        } else {
          ends(&mut tunnel, conn, Failure::Invalid);
        }
      }
    }
  }
}

/// A run that is due after 19 s and ends in the step of a dead peer.
fn ends_with_a_dead_peer(over: Over, hip: u64, rekey: u32) -> (Tunnel, ConnId) {
  let config = CoreConfig {
    dpd: Some(10),
    hip: Some(HipConfig {
      interval: Duration::from_secs(hip),
    }),
    ..timed()
  };
  let mut tunnel = Tunnel::up(over, config, rekey);
  tunnel.secs(19);
  tunnel.actions.retain(|action| matches!(action, Action::Connect { .. }));
  let conn = tunnel.connect_beside();
  tunnel.connected(conn, FIRST);
  tunnel.request(conn, HIP_CHECK);
  // Both at once: nothing woke the core in between.
  tunnel.now = tunnel.now.after(Duration::from_millis(1_001));
  tunnel.answer(conn, NO_HIP);
  (tunnel, conn)
}

/// Over TLS a run that ended is looked at before the dead peer detection, over
/// ESP after it.
#[test]
fn a_run_that_ended_comes_before_a_dead_peer_over_tls_and_after_it_over_esp() {
  for over in ALL {
    let (mut tunnel, conn) = ends_with_a_dead_peer(over, 19, 10_000);
    if over == Tls {
      let done = tunnel.since(HIP_DONE);
      assert!(done.contains(&TLS_DEAD), "{done:?}");
      tunnel.closes(conn);
      tunnel.leaves_the_tunnel();
      tunnel.runs(ScriptReason::AttemptReconnect);
    } else {
      assert_eq!((tunnel.count(DEAD), tunnel.count(HIP_DONE)), (1, 0));
      tunnel.closes(conn);
      tunnel.closes_udp();
    }
  }
}

/// So over TLS the rekey is prepared and goes on, and over ESP it is stopped.
#[test]
fn a_rekey_prepared_in_the_step_of_a_dead_peer_goes_on_over_tls() {
  let (mut tunnel, conn) = ends_with_a_dead_peer(Tls, 10_000, 19);
  assert_eq!((tunnel.count(TLS_DEAD), tunnel.count(REKEY)), (1, 1));
  let script = tunnel.script(ScriptReason::AttemptReconnect);
  tunnel.leaves_the_tunnel();
  tunnel.waits(packet(1));
  tunnel.script_done(script);
  tunnel.sets_up(conn);
  assert_eq!((tunnel.count(PREPARING), tunnel.reconnected()), (1, 1));
  assert!(on_trial(&mut tunnel));

  let (mut tunnel, conn) = ends_with_a_dead_peer(Esp, 10_000, 19);
  assert_eq!((tunnel.count(DEAD), tunnel.count(REKEY)), (1, 0));
  tunnel.closes(conn);
  tunnel.closes_udp();
  let main = tunnel.falls_back();
  assert_eq!(tunnel.count(PREPARING), 1);
  tunnel.data(main, "START_TUNNEL");
  tunnel.main = Some(main);
  assert_eq!(tunnel.count(PREPARING), 2, "due again");
  tunnel.checks_beside();
}

/// Over TLS the HIP check that is due starts first and the rekey joins it,
/// over ESP the rekey starts.
#[test]
fn a_check_and_a_rekey_that_are_due_together_run_once() {
  for (over, counts) in [(Tls, (1, 0)), (Esp, (0, 1))] {
    let mut tunnel = Tunnel::up(over, hip_every_100_s(), 100);
    tunnel.secs(100);
    assert_eq!((tunnel.count(HIP_DUE), tunnel.count(PREPARING)), counts);
    let (conn, script) = tunnel.prepares();
    tunnel.script_done(script);
    tunnel.leaves_the_tunnel();
    tunnel.sets_up(conn);
    // The setup checked HIP.
    tunnel.secs(99);
    tunnel.quiet();
    assert_eq!(tunnel.count(HIP_DUE) + tunnel.count(PREPARING), 1);
  }
}

#[test]
fn the_policies_give_the_time_of_the_rekey_and_say_so() {
  let every = |secs| RekeyPolicy::Interval(Duration::from_secs(secs));
  // `<timeout>` 160 and `<lifetime>` 86400, unless said otherwise.
  let rows: [(RekeyPolicy, &str, Option<u64>, &str); 7] = [
    (
      RekeyPolicy::OnLoss,
      "",
      None,
      "on-loss: no timed rekey, but new keys when ESP is lost",
    ),
    (RekeyPolicy::Gateway, "", Some(100), "gateway: next rekey in 100 s"),
    (
      RekeyPolicy::Lifetime,
      "",
      Some(86_340),
      "lifetime: next rekey in 86340 s",
    ),
    (every(120), "", Some(120), "120: next rekey in 120 s"),
    (RekeyPolicy::Off, "", None, "off: no timed rekey"),
    (
      RekeyPolicy::Lifetime,
      "<lifetime>86400</lifetime>",
      None,
      "lifetime: no timed rekey",
    ),
    (
      RekeyPolicy::Gateway,
      "<timeout>160</timeout>",
      None,
      "gateway: no timed rekey",
    ),
  ];
  for over in ALL {
    for (policy, without, due, said) in rows {
      let config = CoreConfig {
        rekey: policy,
        limits: Limits {
          hip_interval: Duration::from_secs(1_000_000),
          ..Limits::default()
        },
        ..no_hip()
      };
      let configuration = configuration(over, 1, 160).replace(without, "");
      let mut tunnel = Tunnel::up_with(over, config, 160, &configuration);
      let lifetime = if without.contains("lifetime") {
        "not given"
      } else {
        "1440 minutes"
      };
      let line = format!("Session lifetime is {lifetime}; rekey policy {said}");
      assert!(tunnel.logged(&line), "{line}: {:?}", tunnel.texts());
      match due {
        Some(due) => {
          tunnel.secs(due - 1);
          tunnel.quiet();
          tunnel.secs(1);
          tunnel.checks_beside();
          assert_eq!(tunnel.count(PREPARING), 1);
        }
        None => {
          tunnel.secs(90_000);
          tunnel.quiet();
        }
      }
    }
  }
}

#[test]
fn an_interval_below_the_floor_makes_no_storm_of_rekeys() {
  for secs in [0, 1, 59] {
    let config = CoreConfig {
      rekey: RekeyPolicy::Interval(Duration::from_secs(secs)),
      ..no_hip()
    };
    let mut tunnel = Tunnel::up(Tls, config, 10_000);
    tunnel.secs(59);
    tunnel.quiet();
    tunnel.secs(1);
    tunnel.checks_beside();
    assert!(tunnel.last("Session lifetime is").ends_with("next rekey in 60 s"));
  }
}

/// Moves the counter of what goes out over ESP.
fn sequence_number(tunnel: &mut Tunnel, next: u64) {
  let Plane::Esp(association) = &mut tunnel.core.plane else {
    panic!("no ESP");
  };
  association.outbound().set_next_seq(next);
}

#[test]
fn the_sequence_numbers_never_wrap() {
  let policies = [
    RekeyPolicy::OnLoss,
    RekeyPolicy::Gateway,
    RekeyPolicy::Lifetime,
    RekeyPolicy::Interval(Duration::from_secs(5000)),
    RekeyPolicy::Off,
  ];
  for policy in policies {
    let config = CoreConfig {
      rekey: policy,
      ..no_hip()
    };
    let mut tunnel = Tunnel::up(Esp, config.clone(), 10_000);
    sequence_number(&mut tunnel, SEQ_REKEY - 2);
    tunnel.tun(packet(1));
    assert_eq!(tunnel.sent(), [packet(1)]);
    tunnel.quiet();
    tunnel.tun(packet(1));
    assert_eq!(tunnel.sent(), [packet(1)]);
    assert_eq!(tunnel.count(PREPARING), 1, "{policy}");
    let (conn, script) = tunnel.prepares();
    tunnel.script_done(script);
    let line = format!("Rekey 1 by policy {policy} (ESP sequence numbers used up): 0 s after the start");
    assert!(tunnel.logged(&line), "{:?}", tunnel.texts());
    tunnel.leaves_the_tunnel();
    // The new keys start over.
    tunnel.sets_up(conn);
    tunnel.secs(1);
    tunnel.quiet();
    assert_eq!(tunnel.count(PREPARING), 1);

    // With no answer beside the tunnel, the packets go on up to the last
    // number, and then over TLS, where the rekey goes on.
    let mut tunnel = Tunnel::up(Esp, config, 10_000);
    sequence_number(&mut tunnel, SEQ_REKEY);
    tunnel.tun(packet(1));
    assert_eq!(tunnel.sent(), [packet(1)]);
    let beside = tunnel.checks_beside();
    sequence_number(&mut tunnel, SEQ_END - 2);
    tunnel.tun(packet(1));
    assert_eq!(tunnel.actions.len(), 1);
    tunnel.actions.clear();
    tunnel.tun(packet(2));
    let Action::SendUdp { datagram, .. } = tunnel.next() else {
      panic!("the packet is lost");
    };
    assert_eq!(datagram.data()[4..8], [0xff, 0xff, 0xff, 0xfe]);
    tunnel.closes(beside);
    tunnel.closes_udp();
    let conn = tunnel.falls_back();
    tunnel.tun(packet(3));
    tunnel.quiet();
    tunnel.data(conn, "START_TUNNEL");
    tunnel.main = Some(conn);
    assert!(
      matches!(tunnel.next(), Action::SendTls { .. }),
      "the packet that waited"
    );
    assert!(tunnel.logged("ESP sequence numbers used up"));
    assert!(
      tunnel.retired().contains("(sequence numbers used up)"),
      "{}",
      tunnel.retired()
    );
    assert_eq!(tunnel.count(PREPARING), 2);
    let (conn, script) = tunnel.prepares();
    tunnel.script_done(script);
    tunnel.leaves_the_tunnel();
    tunnel.sets_up(conn);
    assert!(tunnel.is_up(), "back on ESP");
    assert_eq!(tunnel.count(LOST), 0);
  }
}

#[test]
fn a_loss_soon_after_a_rekey_keeps_esp_off_until_the_next_login() {
  let mut tunnel = Tunnel::up(Esp, timed(), 100);
  tunnel.stays_up(9);
  tunnel.secs(10);
  tunnel.probes();
  let conn = tunnel.connect_beside();
  tunnel.connected(conn, FIRST);
  tunnel.request(conn, HIP_CHECK);
  tunnel.answer(conn, NO_HIP);
  tunnel.runs(ScriptReason::AttemptReconnect);
  tunnel.leaves_the_tunnel();
  tunnel.sets_up(conn);
  loses_most_packets(&mut tunnel);
  tunnel.closes_udp();
  tunnel.actions.retain(|action| {
    !matches!(
      action,
      Action::OpenUdp { .. } | Action::SendUdp { .. } | Action::CloseUdp { .. }
    )
  });
  let conn = tunnel.falls_back();
  tunnel.data(conn, "START_TUNNEL");
  assert!(tunnel.logged("ESP failed soon after a rekey, while HTTPS works; using HTTPS until the next login"));

  tunnel.closed_by_gateway(conn);
  tunnel.closes(conn);
  tunnel.runs(ScriptReason::AttemptReconnect);
  let conn = tunnel.open(FIRST);
  tunnel.configure(conn, &getconfig_with_keys(3));
  tunnel.request(conn, TUNNEL);
  tunnel.data(conn, "START_TUNNEL");
  assert!(tunnel.is_running());
  assert_eq!(tunnel.count(FALLBACK), 1);
}

/// The default policy, and no HIP check within the hour.
fn on_loss(dpd: u32) -> CoreConfig {
  CoreConfig {
    dpd: Some(dpd),
    ..config()
  }
}

/// ESP carried the tunnel until `fault`, and TLS does from here on.
fn lost(over: Over, config: CoreConfig, fault: Fault) -> Tunnel {
  let mut tunnel = Tunnel::up(over, config, 10_740);
  fault(&mut tunnel);
  while tunnel.count(FALLBACK) == 0 {
    tunnel.secs(1);
  }
  tunnel.actions.retain(|action| {
    !matches!(
      action,
      Action::OpenUdp { .. } | Action::SendUdp { .. } | Action::CloseUdp { .. }
    )
  });
  let conn = tunnel.falls_back();
  assert_eq!(tunnel.count(LOST), 0);
  tunnel.data(conn, "START_TUNNEL");
  tunnel.main = Some(conn);
  assert_eq!(tunnel.count(LOST), 1);
  tunnel.carries();
  tunnel
}

/// The rekey that is due brings ESP back.
#[track_caller]
fn new_keys_come(tunnel: &mut Tunnel) {
  let (conn, script) = tunnel.prepares();
  assert_eq!(tunnel.count(REKEY), 0);
  tunnel.script_done(script);
  assert!(
    tunnel
      .last("Rekey ")
      .starts_with("Rekey 1 by policy on-loss (ESP was lost): ")
  );
  tunnel.leaves_the_tunnel();
  tunnel.sets_up(conn);
  assert!(tunnel.is_up());
  assert_eq!(tunnel.count(REKEY), 1);
}

#[test]
fn new_keys_come_once_tls_has_carried_the_tunnel_for_a_while() {
  let pause: Fault = |tunnel| tunnel.input(Input::Pause);
  for over in [Esp, Nlb] {
    for fault in [receive_error as Fault, dead_peer, most_packets_lost, pause] {
      let mut tunnel = lost(over, on_loss(10), fault);
      for _ in 0..119 {
        tunnel.secs(1);
        tunnel.carries();
      }
      tunnel.pass(Duration::from_millis(999));
      assert_eq!(tunnel.count(PREPARING), 0);
      tunnel.pass(Duration::from_millis(1));
      assert_eq!(tunnel.count(PREPARING), 1);
      new_keys_come(&mut tunnel);
      assert_eq!(tunnel.count(LOST), 1);
      assert!(on_trial(&mut tunnel));
    }
  }
}

#[test]
fn a_lost_esp_that_stays_off_until_the_next_login_asks_for_no_keys() {
  let mut tunnel = lost(Esp, on_loss(100_000), receive_error);
  tunnel.secs(120);
  new_keys_come(&mut tunnel);
  most_packets_lost(&mut tunnel);
  only_what_closes(&mut tunnel);
  tunnel.closes_udp();
  let conn = tunnel.falls_back();
  tunnel.data(conn, "START_TUNNEL");
  tunnel.main = Some(conn);
  assert!(tunnel.logged("ESP failed soon after a rekey, while HTTPS works; using HTTPS until the next login"));
  tunnel.secs(3500);
  tunnel.carries();
  assert_eq!((tunnel.count(LOST), tunnel.count(PREPARING)), (1, 1));
}

#[test]
fn under_another_policy_a_lost_esp_asks_for_no_keys() {
  for rekey in [
    RekeyPolicy::Gateway,
    RekeyPolicy::Lifetime,
    RekeyPolicy::Interval(Duration::from_secs(5000)),
    RekeyPolicy::Off,
  ] {
    let mut tunnel = Tunnel::up(Esp, CoreConfig { rekey, ..no_hip() }, 10_000);
    tunnel.secs(6);
    receive_error(&mut tunnel);
    tunnel.closes_udp();
    let conn = tunnel.falls_back();
    tunnel.data(conn, "START_TUNNEL");
    tunnel.main = Some(conn);
    tunnel.secs(3500);
    tunnel.carries();
    assert_eq!((tunnel.count(LOST), tunnel.count(PREPARING)), (0, 0), "{rekey}");
  }
}

#[test]
fn a_rekey_for_a_lost_esp_joins_the_hip_check() {
  let config = CoreConfig {
    rekey: RekeyPolicy::OnLoss,
    ..hip_every_100_s()
  };
  let mut tunnel = lost(Esp, config, receive_error);
  tunnel.secs(100);
  let conn = tunnel.checks_beside();
  tunnel.secs(20);
  tunnel.quiet();
  assert_eq!((tunnel.count(HIP_DUE), tunnel.count(PREPARING)), (1, 0));
  tunnel.answer(conn, NO_HIP);
  tunnel.runs(ScriptReason::AttemptReconnect);
  assert_eq!((tunnel.count(HIP_DONE), tunnel.count(REKEY)), (0, 1));
  tunnel.leaves_the_tunnel();
  tunnel.sets_up(conn);
  assert!(tunnel.is_up());
}

#[test]
fn a_new_configuration_takes_back_the_rekey_for_a_lost_esp() {
  let mut tunnel = lost(Esp, on_loss(100_000), receive_error);
  tunnel.secs(60);
  closed(&mut tunnel);
  tunnel.leaves_the_tunnel();
  tunnel.runs(ScriptReason::AttemptReconnect);
  let conn = tunnel.open(FIRST);
  tunnel.sets_up(conn);
  tunnel.secs(3599);
  tunnel.quiet();
  assert_eq!((tunnel.count(LOST), tunnel.count(PREPARING)), (1, 0));
}

/// The tunnel stays on TLS, and new keys come later.
#[test]
fn a_rekey_for_a_lost_esp_that_cannot_be_prepared_leaves_the_tunnel_alone() {
  // A HIP check that failed is tried again after 60 s.
  for breaks in [silent as Breaks, dropped, redirected] {
    let mut tunnel = lost(Esp, on_loss(100_000), receive_error);
    tunnel.secs(120);
    fails(&mut tunnel, breaks);
    tunnel.carries();
    assert_eq!((tunnel.count(HIP_AGAIN), tunnel.count(LOST)), (1, 2));
    tunnel.secs(60);
    let conn = tunnel.checks_beside();
    tunnel.answer(conn, NO_HIP);
    tunnel.closes(conn);
    assert_eq!((tunnel.count(HIP_DUE), tunnel.count(HIP_DONE)), (1, 1));
    tunnel.pass(Duration::from_millis(59_999));
    tunnel.quiet();
    tunnel.pass(Duration::from_millis(1));
    new_keys_come(&mut tunnel);
  }

  for closes in [closes_with_its_answer as Breaks, closes_during_the_script] {
    let mut tunnel = lost(Esp, on_loss(100_000), receive_error);
    tunnel.secs(120);
    let conn = tunnel.checks_beside();
    closes(&mut tunnel, conn);
    tunnel.carries();
    assert_eq!((tunnel.count(HIP_DONE), tunnel.count(LOST)), (1, 2));
    tunnel.pass(Duration::from_millis(119_999));
    tunnel.quiet();
    tunnel.pass(Duration::from_millis(1));
    new_keys_come(&mut tunnel);
  }
}

/// The check is done, but its connection is no longer there for the rekey.
fn closes_with_its_answer(tunnel: &mut Tunnel, conn: ConnId) {
  tunnel.data(conn, response("200 OK", "Connection: close\r\n", NO_HIP));
  tunnel.closes(conn);
}

fn closes_during_the_script(tunnel: &mut Tunnel, conn: ConnId) {
  tunnel.answer(conn, NO_HIP);
  let script = tunnel.script(ScriptReason::AttemptReconnect);
  tunnel.closed_by_gateway(conn);
  tunnel.closes(conn);
  tunnel.script_done(script);
}

#[test]
fn a_gateway_that_keeps_no_connection_open_is_asked_for_new_keys_twice() {
  for closes in [closes_with_its_answer as Breaks, closes_during_the_script] {
    let mut tunnel = lost(Esp, on_loss(100_000), receive_error);
    for tries in 1..=2 {
      assert_eq!((tunnel.count(PREPARING), tunnel.count(IN_VAIN)), (tries - 1, 0));
      tunnel.secs(120);
      let conn = tunnel.checks_beside();
      closes(&mut tunnel, conn);
    }
    assert_eq!((tunnel.count(LOST), tunnel.count(IN_VAIN)), (2, 1));
    tunnel.secs(3000);
    tunnel.carries();
    assert_eq!((tunnel.count(PREPARING), tunnel.count(REKEY)), (2, 0));
  }
}

/// A check that failed is tried again after 60 s, and the rekey has one of its
/// own: before that it would meet the same trouble and end the session.
#[test]
fn a_rekey_for_a_lost_esp_waits_for_the_next_try_of_a_hip_check_that_failed() {
  for breaks in [dropped as Breaks, silent] {
    let hip = Some(HipConfig {
      interval: Duration::from_secs(80),
    });
    let mut tunnel = lost(
      Esp,
      CoreConfig {
        hip,
        ..on_loss(100_000)
      },
      receive_error,
    );
    while tunnel.count(HIP_DUE) == 0 {
      tunnel.secs(1);
    }
    fails(&mut tunnel, breaks);
    tunnel.pass(Duration::from_millis(59_999));
    tunnel.quiet();
    assert_eq!((tunnel.count(HIP_AGAIN), tunnel.count(PREPARING)), (1, 0));
    tunnel.pass(Duration::from_millis(1));
    assert_eq!(tunnel.count(HIP_DUE), 2);
    new_keys_come(&mut tunnel);
  }
}

#[test]
fn a_rekey_for_a_lost_esp_ends_the_session_as_its_hip_check_does() {
  let refusals: [(Breaks, Failure); 2] = [(refused, Failure::Refused), (bad_credentials, Failure::BadCredentials)];
  for (breaks, failure) in refusals {
    let mut tunnel = lost(Esp, on_loss(100_000), receive_error);
    tunnel.secs(120);
    let conn = tunnel.checks_beside();
    breaks(&mut tunnel, conn);
    ends(&mut tunnel, conn, failure);
    assert_eq!((tunnel.count(HIP_AGAIN), tunnel.count(LOST)), (0, 1));
  }

  // Two other failures in a row do so too.
  let mut tunnel = lost(Esp, on_loss(100_000), receive_error);
  tunnel.secs(120);
  fails(&mut tunnel, dropped);
  tunnel.secs(60);
  let conn = tunnel.checks_beside();
  dropped(&mut tunnel, conn);
  ends(&mut tunnel, conn, Failure::Invalid);
}

/// The rule that says so is one that can fail.
#[test]
fn a_rekey_for_a_lost_esp_while_esp_is_up_breaks_a_rule() {
  let mut tunnel = Tunnel::up(Esp, on_loss(10), 100);
  tunnel.core.esp_replaced();
  let broken = tunnel.core.check_invariants().unwrap_err();
  assert_eq!(broken.0, "a rekey for a lost ESP while ESP has new keys");
}

/// `rekeyed` holds for every try of a rekey, and a pause ends it.
#[test]
fn keys_of_a_later_try_of_a_rekey_are_on_trial_too() {
  for pause in [false, true] {
    let mut tunnel = Tunnel::up(Esp, no_hip(), 100);
    tunnel.secs(100);
    let conn = tunnel.checks_beside();
    dropped(&mut tunnel, conn);
    tunnel.closes(conn);
    tunnel.leaves_the_tunnel();
    tunnel.runs(ScriptReason::AttemptReconnect);
    tunnel.refuse(FIRST);
    if pause {
      tunnel.input(Input::Pause);
    } else {
      tunnel.secs(10);
    }
    tunnel.runs(ScriptReason::AttemptReconnect);
    let conn = tunnel.open(FIRST);
    tunnel.sets_up(conn);
    tunnel.secs(5);
    assert_eq!(on_trial(&mut tunnel), !pause);
  }
}

/// A rekey that is prepared on this connection while the connect script runs,
/// so that its own script waits.
fn prepared_as_the_device_comes_up(over: Over) -> (Tunnel, ConnId, TaskId) {
  let mut rig = Rig::with_rng(no_hip(), CountingRng(1));
  rig.start(&[FIRST]);
  let main = rig.open(FIRST);
  rig.configure(main, &configuration(over, 1, 160));
  let mut esp = esp::Esp::new(rig, CBC);
  esp.nlb = over == Nlb;
  if over != Tls {
    esp.begins();
    esp::Esp::answer(&mut esp);
    esp.closes(main);
  } else {
    esp.request(main, TUNNEL);
    esp.data(main, "START_TUNNEL");
  }
  esp.runs(ScriptReason::PreInit);
  assert_eq!(esp.next(), Action::CreateTun);
  esp.input(Input::TunUp { name: DEVICE.into() });
  let connect = esp.script(ScriptReason::Connect);
  let mut tunnel = Tunnel::new(esp, over, (over == Tls).then_some(main), 160);
  tunnel.secs(100);
  let conn = tunnel.connect_beside();
  tunnel.connected(conn, FIRST);
  tunnel.request(conn, HIP_CHECK);
  tunnel.answer(conn, NO_HIP);
  tunnel.quiet();
  (tunnel, conn, connect)
}

/// The device is brought up with the first configuration: the rekey that is
/// prepared meanwhile fetches the next one once the device is up.
#[test]
fn no_configuration_comes_while_the_device_comes_up() {
  for over in ALL {
    let (mut tunnel, conn, connect) = prepared_as_the_device_comes_up(over);
    // The rekey waits for the connect script.
    tunnel.secs(1);
    tunnel.quiet();
    assert!(!tunnel.events.iter().any(|event| matches!(event, Event::TunnelUp(_))));
    tunnel.script_done(connect);
    let up = tunnel.events.iter().find_map(|event| match event {
      Event::TunnelUp(settings) => Some(settings.clone()),
      _ => None,
    });
    assert!(format!("{:?}", up.unwrap()).contains(over.address()));
    tunnel.runs(ScriptReason::AttemptReconnect);
    tunnel.leaves_the_tunnel();
    tunnel.request(conn, GETCONFIG);
  }
}

/// A script that waits still is taken back with the rekey that a pause stops.
#[test]
fn a_rekey_that_is_stopped_never_runs_the_script_that_waited() {
  // Over ESP the keys stay, and the rekey is prepared again.
  let (mut tunnel, conn, connect) = prepared_as_the_device_comes_up(Esp);
  // With a packet just before it, the pause starts a new attempt.
  tunnel.tun(packet(1));
  assert_eq!(tunnel.sent(), [packet(1)]);
  tunnel.input(Input::Pause);
  tunnel.closes(conn);
  tunnel.closes_udp();
  tunnel.opens();
  tunnel.probes();
  tunnel.answer_probe();
  let conn = tunnel.connect_beside();
  tunnel.script_done(connect);
  tunnel.quiet();
  tunnel.connected(conn, FIRST);
  tunnel.request(conn, HIP_CHECK);
  tunnel.answer(conn, NO_HIP);
  tunnel.runs(ScriptReason::AttemptReconnect);
  tunnel.leaves_the_tunnel();
  tunnel.sets_up(conn);
  assert_eq!((tunnel.count(PREPARING), tunnel.count(REKEY)), (2, 1));

  // Over TLS the reconnect has a script of its own.
  let (mut tunnel, conn, connect) = prepared_as_the_device_comes_up(Tls);
  tunnel.input(Input::Pause);
  tunnel.leaves_the_tunnel();
  tunnel.closes(conn);
  tunnel.quiet();
  tunnel.script_done(connect);
  tunnel.runs(ScriptReason::AttemptReconnect);
  let conn = tunnel.open(FIRST);
  tunnel.sets_up(conn);
  assert_eq!((tunnel.count(PREPARING), tunnel.count(REKEY)), (1, 0));
}

/// The script that waits serves the rekey that goes on without the tunnel.
#[test]
fn a_tunnel_that_fails_as_the_device_comes_up_leaves_the_rekey_its_script() {
  let faults: [(Over, Fault); 3] = [(Tls, closed), (Esp, receive_error), (Nlb, receive_error)];
  for (over, fault) in faults {
    let (mut tunnel, conn, connect) = prepared_as_the_device_comes_up(over);
    fault(&mut tunnel);
    tunnel.leaves_the_tunnel();
    tunnel.waits(packet(1));
    tunnel.script_done(connect);
    tunnel.runs(ScriptReason::AttemptReconnect);
    tunnel.sets_up(conn);
    assert_eq!((tunnel.count(PREPARING), tunnel.count(REKEY)), (1, 1));
  }
}

/// The rule that says so is one that can fail.
#[test]
fn a_setup_while_the_device_comes_up_breaks_a_rule() {
  let mut coming_up = Rig::new(config());
  coming_up.start(&[FIRST]);
  let conn = coming_up.open(FIRST);
  coming_up.configure(conn, &getconfig("10.0.0.2"));
  coming_up.request(conn, TUNNEL);
  coming_up.data(conn, "START_TUNNEL");
  coming_up.runs(ScriptReason::PreInit);
  assert_eq!(coming_up.next(), Action::CreateTun);

  let mut setup = Rig::new(config());
  setup.start(&[FIRST]);
  setup.open(FIRST);
  setup.core.scripts = coming_up.core.scripts;
  let broken = setup.core.check_invariants().unwrap_err();
  assert_eq!(
    broken.0,
    "a setup while the device comes up with the configuration before it"
  );
}
