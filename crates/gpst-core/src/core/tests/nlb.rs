//! The control exchange with an NLB gateway, call by call, and the `110 `
//! line. `background` has the work beside such a tunnel.

use gp_testgw::nlb::{self, Framing, PRIVATE_GATEWAY, VIP};

use super::{
  esp::{
    self, CBC, DEAD, Esp, FALLBACK, TUNNEL, UP, getconfig_with_keys, hs_key, loses_most_packets, packet, with_ipsec,
    with_nlb,
  },
  *,
};
use crate::{codec::nlb::REQUEST, esp::probe::PAYLOAD, fuzzing::CountingRng};
use tunnel_types::RekeyPolicy;

const GETCONFIG: &str = "/ssl-vpn/getconfig.esp";
const HIP_CHECK: &str = "/ssl-vpn/hipreportcheck.esp";
const OWN: &str = "10.0.0.2";
const BURST: &str = "Sent NLB ESP activation burst (3 keepalives)";
const RESTORED: &str = "NLB tunnel restored by ESP keepalive; tunnel-control exchange not required";
const TIMED_OUT: &str = "NLB restoration keepalive timed out; restarting tunnel control";
const INVALID: &str = "Dropped invalid NLB tunnel-control response";
const LINE: &str = "110 10.107.0.108   10.107.0.1     c057fc7f START_TUNNEL";

/// Configuration `n`, with access routes, which names the client's own
/// address.
fn configuration(n: u32) -> String {
  with_nlb(&getconfig_with_keys(n), n)
}

/// A client up to the end of its first setup, which gave `configuration`: its
/// first actions over UDP are there. The main connection.
fn set_up_with(config: CoreConfig, rng: impl Rng + Send + 'static, configuration: &str) -> (Esp, ConnId) {
  set_up_on(Rig::with_rng(config, rng), configuration)
}

fn set_up_on(mut rig: Rig, configuration: &str) -> (Esp, ConnId) {
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  rig.configure(conn, configuration);
  let mut esp = Esp::new(rig, CBC);
  esp.nlb = true;
  (esp, conn)
}

/// The control request is out.
fn asking() -> (Esp, ConnId) {
  let (mut esp, conn) = set_up_with(config(), CountingRng(1), &configuration(1));
  esp.opens();
  esp.takes_request();
  esp.quiet();
  (esp, conn)
}

/// The tunnel and the device are up.
fn up() -> Esp {
  Esp::up_with(config(), &configuration(1))
}

/// A tunnel that was up for a minute and is paused, and opened its next
/// socket. `before` comes just ahead of the pause.
fn paused(before: impl FnOnce(&mut Esp)) -> Esp {
  let mut esp = up();
  esp.stays_up(6);
  before(&mut esp);
  esp.input(Input::Pause);
  esp.closes_udp();
  esp.opens();
  esp
}

fn unreachable() -> Option<NetError> {
  Some(NetError("Network is unreachable".into()))
}

/// The level and the text of each line from the last `first` on.
fn told<'a>(esp: &'a Esp, first: &str) -> Vec<(Level, &'a str)> {
  let lines = &esp.lines;
  let start = lines.iter().rposition(|line| line.text == first).expect(first);
  lines[start..]
    .iter()
    .map(|line| (line.level, line.text.as_str()))
    .collect()
}

fn has(esp: &Esp, start: &str) -> usize {
  esp.texts().iter().filter(|text| text.starts_with(start)).count()
}

/// The environment of the next script.
struct Env(Vec<(String, Option<String>)>);

impl Env {
  fn of(rig: &mut Rig, reason: ScriptReason) -> (Env, TaskId) {
    let Some(Action::RunScript { env, .. }) = rig.actions.front() else {
      panic!("{:?}", rig.actions);
    };
    let env = Env(env.clone());
    (env, rig.script(reason))
  }

  fn get(&self, name: &str) -> Option<&str> {
    let var = self.0.iter().find(|(var, _)| var == name);
    var.and_then(|(_, value)| value.as_deref())
  }
}

#[test]
fn the_response_gives_the_address_and_the_keepalives_bring_esp_up() {
  let (mut esp, conn) = asking();
  assert_eq!(esp.transports(), [Transport::Negotiating]);
  esp.responds();
  assert_eq!(
    esp.probes(),
    [0, 1, 2],
    "the burst, from the VIP to the private gateway"
  );
  esp.quiet();
  assert!(!esp.logged(UP));
  let sent = told(&esp, "Send ESP probes");
  let request = sent[1].1;
  assert!(request.starts_with("Sent NLB tunnel-control request 1 ("), "{request}");
  let keepalive = "Send NLB ESP keepalive packet to 10.107.0.1: wire_len=132";
  assert_eq!(
    sent[3..],
    [
      (Level::Debug, "NLB tunnel-info verified: ipv4=yes ipv6=no dns=2 wins=0"),
      (Level::Info, "NLB: add an access route for NLB private ip: 10.107.0.1."),
      (
        Level::Info,
        "NLB tunnel-control established: vip=10.107.0.108 inner_gw=10.107.0.1"
      ),
      (Level::Debug, keepalive),
      (Level::Debug, keepalive),
      (Level::Debug, keepalive),
      (Level::Debug, BURST),
    ]
  );

  esp.answer();
  esp.closes(conn);
  assert!(esp.is_up());
  assert_eq!(esp.count(RESTORED), 0);

  // The device comes up with what the gateway gave.
  let (env, script) = Env::of(&mut esp, ScriptReason::PreInit);
  assert_eq!(env.get("INTERNAL_IP4_ADDRESS"), Some(VIP));
  assert_eq!(env.get("INTERNAL_IP4_DNS"), Some("10.107.0.53 10.107.0.54"));
  assert_eq!(env.get("CISCO_SPLIT_INC"), Some("2"));
  assert_eq!(env.get("CISCO_SPLIT_INC_0_ADDR"), Some(PRIVATE_GATEWAY));
  assert_eq!(env.get("CISCO_SPLIT_INC_0_MASKLEN"), Some("32"));
  assert_eq!(env.get("CISCO_SPLIT_INC_1_ADDR"), Some("10.99.0.0"));
  esp.script_done(script);
  assert_eq!(esp.next(), Action::CreateTun);
  esp.input(Input::TunUp { name: DEVICE.into() });
  esp.runs(ScriptReason::Connect);
  let Some(Event::Settings(settings)) = esp.events.iter().find(|event| matches!(event, Event::Settings(_))) else {
    panic!("no settings");
  };
  let settings = format!("{settings:?}");
  assert!(settings.contains(VIP) && !settings.contains(OWN), "{settings}");
  let Some(Event::TunnelUp(info)) = esp.events.last() else {
    panic!("{:?}", esp.events);
  };
  assert_eq!(info.ipv4.as_deref(), Some(VIP));
  esp.tun(packet(7));
  assert_eq!(esp.sent(), [packet(7)]);
  // The probes after it count from the exchange, and have their own numbers.
  esp.secs(10);
  assert_eq!(esp.probes(), [1]);
}

#[test]
fn three_requests_go_out_a_second_apart_and_then_tls_takes_over() {
  let (mut esp, conn) = asking();
  for _ in 0..2 {
    esp.pass(Duration::from_millis(999));
    esp.quiet();
    esp.pass(Duration::from_millis(1));
    esp.takes_request();
    esp.quiet();
  }
  let failed = "NLB tunnel-control failed: no valid response after 3 requests";
  esp.pass(Duration::from_millis(999));
  assert_eq!(esp.count(failed), 0);
  esp.pass(Duration::from_millis(1));
  assert_eq!((esp.count(failed), esp.elapsed()), (1, 3.0));
  esp.pass(Duration::from_millis(1_999));
  esp.quiet();
  esp.pass(Duration::from_millis(1));
  esp.closes_udp();
  let request = esp.request(conn, TUNNEL);
  assert!(
    request.contains(&format!("&install=yes&preferred-ip={OWN} HTTP/1.1\r\n")),
    "{request}"
  );
  assert_eq!(
    told(&esp, "NLB tunnel control did not complete after 3 request(s)")[..2],
    [
      (Level::Error, "NLB tunnel control did not complete after 3 request(s)"),
      (Level::Error, FALLBACK),
    ]
  );
  assert_eq!(esp.count(failed), 1);
  assert_eq!(esp.last_error(), Some(FALLBACK));
  esp.data(conn, LINE);
  assert!(esp.is_running());
  let (env, _) = Env::of(&mut esp, ScriptReason::PreInit);
  assert_eq!(env.get("INTERNAL_IP4_ADDRESS"), Some(VIP));
}

#[test]
fn a_later_request_can_still_be_answered() {
  let (mut esp, conn) = asking();
  for _ in 0..2 {
    esp.secs(1);
    esp.takes_request();
  }
  esp.pass(Duration::from_millis(900));
  esp.responds();
  assert_eq!(esp.probes(), [0, 1, 2]);
  esp.answer();
  esp.closes(conn);
  assert!(esp.is_up());
}

#[test]
fn a_response_that_comes_too_late_is_no_longer_one() {
  let (mut esp, _) = asking();
  esp.secs(3);
  esp.actions.clear();
  esp.responds();
  esp.quiet();
  assert_eq!(has(&esp, "NLB tunnel-control established"), 0);
  assert_eq!(esp.core.counters().esp.unknown_spi, 1);
}

#[test]
fn a_request_that_does_not_leave_is_tried_again_and_not_counted() {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.no_sending = unreachable();
  let (mut esp, _) = set_up_on(rig, &configuration(1));
  let line = "Failed to send NLB tunnel-control request: Network is unreachable";
  assert_eq!(told(&esp, line), [(Level::Error, line)]);
  esp.opens();
  esp.takes_request();
  esp.quiet();
  esp.secs(1);
  assert_eq!(esp.count(line), 2);
  esp.actions.clear();
  esp.no_sending = None;
  esp.secs(1);
  esp.takes_request();
  esp.quiet();
  assert_eq!(has(&esp, "Sent NLB tunnel-control request 1 ("), 1);
  assert_eq!(esp.core.counters().esp, EspCounts::default(), "a request is no ESP");
  esp.secs(3);
  assert!(esp.logged("NLB tunnel control did not complete after 3 request(s)"));
}

#[test]
fn a_socket_that_does_not_open_changes_no_state() {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.no_socket = Some(NetError("Too many open files".into()));
  let (mut esp, conn) = set_up_on(rig, &configuration(1));
  esp.opens();
  esp.quiet();
  assert_eq!(esp.count("Connect UDP socket: Too many open files"), 1);
  assert_eq!(has(&esp, "Sent NLB"), 0);
  esp.no_socket = None;
  esp.secs(1);
  esp.begins();
  esp.answer();
  esp.closes(conn);
  assert!(esp.is_up());
}

/// Design §3.18, N10.
#[test]
fn a_request_that_is_too_long_fails_the_exchange_with_one_line() {
  let long = configuration(1).replace("<enc-hs-key>", &format!("<enc-hs-key>{}", "x".repeat(2048)));
  let (mut esp, conn) = set_up_with(config(), CountingRng(1), &long);
  esp.opens();
  esp.quiet();
  esp.pass(Duration::from_millis(4_999));
  esp.quiet();
  esp.pass(Duration::from_millis(1));
  esp.closes_udp();
  esp.request(conn, TUNNEL);
  let line = "Failed to send NLB tunnel-control request: Argument list too long";
  assert_eq!(esp.count(line), 1);
  assert!(esp.logged("NLB tunnel control did not complete after 0 request(s)"));
}

#[test]
fn random_numbers_with_too_few_digits_send_no_request() {
  /// Zeros, up to the call that gives `after`.
  struct Zeros {
    after: u32,
    rest: CountingRng,
  }
  impl Rng for Zeros {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
      if out.len() == 32 {
        match self.after.checked_sub(1) {
          Some(after) => self.after = after,
          None => return self.rest.fill(out),
        }
        out.fill(0);
        return Ok(());
      }
      self.rest.fill(out)
    }
  }
  let zeros = Zeros {
    after: 4,
    rest: CountingRng(1),
  };
  let (mut esp, _) = set_up_with(config(), zeros, &configuration(1));
  let line = "Failed to send NLB tunnel-control request: Invalid argument";
  assert_eq!(esp.count(line), 3, "each call of the burst tries");
  esp.opens();
  esp.quiet();
  esp.secs(1);
  assert_eq!(esp.count(line), 4);
  esp.quiet();
  esp.secs(1);
  esp.takes_request();
}

/// The next one goes out a second after the last datagram that left.
#[test]
fn an_activation_burst_that_fails_half_way_is_repeated_in_full() {
  let (mut esp, conn) = asking();
  esp.pass(Duration::from_millis(900));
  esp.no_sending = unreachable();
  esp.leaving = 1;
  esp.responds();
  assert_eq!(esp.probes(), [0, 1]);
  let line = "Failed to send NLB ESP activation keepalive 2 of 3";
  assert_eq!(
    told(&esp, "Failed to send NLB ESP keepalive: Network is unreachable"),
    [
      (Level::Debug, "Failed to send NLB ESP keepalive: Network is unreachable"),
      (Level::Error, line),
    ]
  );
  esp.no_sending = None;
  esp.pass(Duration::from_millis(999));
  esp.quiet();
  esp.pass(Duration::from_millis(1));
  assert_eq!(esp.probes(), [2, 3, 4]);
  assert_eq!((esp.count(line), esp.count(BURST)), (1, 1));
  let counts = esp.core.counters().esp;
  assert_eq!((counts.sent, counts.probes, counts.send_errors), (4, 4, 1));
  esp.secs(1);
  assert_eq!(esp.probes(), [2], "a probe, with the number of its call");
  esp.answer();
  esp.closes(conn);
  assert!(esp.is_up());
  assert_eq!(esp.count(RESTORED), 0);
}

#[test]
fn each_keepalive_of_the_burst_that_left_puts_off_the_next_try() {
  // Without any, the request is what left last, 900 ms before.
  for (leaving, wait) in [(0, 100), (1, 1_000), (2, 1_000)] {
    let (mut esp, _) = asking();
    esp.pass(Duration::from_millis(900));
    esp.no_sending = unreachable();
    esp.leaving = leaving;
    esp.responds();
    assert_eq!(esp.probes().len(), leaving + 1);
    esp.no_sending = None;
    esp.pass(Duration::from_millis(wait - 1));
    esp.quiet();
    esp.pass(Duration::from_millis(1));
    assert_eq!(esp.probes().len(), 3, "{leaving} left");
  }
}

#[test]
fn a_pause_is_restored_by_a_keepalive() {
  let mut esp = paused(|_| {});
  assert_eq!(esp.probes(), [3], "one keepalive, and no request");
  esp.quiet();
  assert_eq!(esp.core.transport(), Some(Transport::Negotiating));
  esp.tun(packet(1));
  esp.pass(Duration::from_millis(1_999));
  esp.quiet();
  esp.answer();
  assert!(esp.is_up());
  assert_eq!(esp.sent(), [packet(1)], "what waited");
  esp.quiet();
  assert_eq!(esp.count(RESTORED), 1);
  assert_eq!(esp.count(BURST), 1, "that of the start");
  let closed = "NLB UDP socket closed; restoration will try ESP before tunnel control";
  let waiting = "Sent NLB restoration keepalive; waiting 2 seconds for ESP response";
  for (line, level) in [(closed, Level::Debug), (waiting, Level::Debug), (RESTORED, Level::Info)] {
    assert_eq!((esp.count(line), told(&esp, line)[0].0), (1, level), "{line}");
  }
  // Its probes are probes again.
  esp.secs(10);
  assert_eq!(esp.probes().len(), 1);
}

#[test]
fn a_restoration_that_goes_unanswered_starts_a_new_exchange_after_2_s() {
  let mut esp = paused(|_| {});
  assert_eq!(esp.probes(), [3]);
  esp.pass(Duration::from_millis(1_999));
  esp.quiet();
  assert_eq!(esp.count(TIMED_OUT), 0);
  esp.pass(Duration::from_millis(1));
  esp.takes_request();
  assert_eq!(esp.count(TIMED_OUT), 1);
  let sent = told(&esp, TIMED_OUT);
  assert!(sent[1].1.starts_with("Sent NLB tunnel-control request 1 ("), "{sent:?}");
  esp.responds();
  assert_eq!(esp.probes(), [4, 5, 6], "the burst of the new exchange");
  esp.answer();
  assert!(esp.is_up());
  assert_eq!(esp.count(BURST), 2);
  assert_eq!(esp.count(RESTORED), 0);
}

#[test]
fn an_answer_during_the_new_exchange_still_restores_the_tunnel() {
  let mut esp = paused(|_| {});
  assert_eq!(esp.probes(), [3]);
  esp.secs(2);
  esp.takes_request();
  esp.answer();
  assert!(esp.is_up());
  assert_eq!(esp.count(RESTORED), 1);
  // The response that comes then gives nothing new.
  esp.responds();
  assert!(esp.is_up());
  esp.quiet();
  assert_eq!(has(&esp, "NLB tunnel-control established"), 1);
}

#[test]
fn a_restoration_keepalive_that_does_not_leave_sends_the_request_in_the_same_call() {
  let mut esp = paused(|esp| esp.no_sending = unreachable());
  let behind = esp.actions.pop_back().unwrap();
  assert_eq!(esp.probes(), [3]);
  // Behind it, on the same socket.
  esp.actions.push_back(behind);
  esp.takes_request();
  esp.quiet();
  let line = "NLB restoration keepalive failed; restarting tunnel control";
  assert_eq!(
    told(&esp, line),
    [
      (Level::Debug, line),
      (
        Level::Error,
        "Failed to send NLB tunnel-control request: Network is unreachable"
      ),
    ]
  );
  esp.no_sending = None;
  esp.secs(1);
  esp.takes_request();
  esp.responds();
  assert_eq!(esp.probes(), [4, 5, 6]);
  esp.answer();
  assert!(esp.is_up());
}

#[test]
fn a_socket_that_closes_while_restoring_brings_another_keepalive_and_no_request() {
  let mut esp = paused(|_| {});
  assert_eq!(esp.probes(), [3]);
  esp.pass(Duration::from_millis(1_500));
  esp.input(Input::Pause);
  esp.closes_udp();
  esp.opens();
  assert_eq!(esp.probes(), [4]);
  // Its own 2 s.
  esp.pass(Duration::from_millis(1_999));
  esp.quiet();
  esp.answer();
  assert!(esp.is_up());
  assert_eq!((esp.count(RESTORED), esp.count(TIMED_OUT)), (1, 0));
  assert_eq!(has(&esp, "NLB UDP socket closed"), 1);
}

#[test]
fn a_pause_before_any_response_starts_the_exchange_over() {
  let (mut esp, conn) = asking();
  esp.secs(1);
  esp.takes_request();
  esp.input(Input::Pause);
  esp.closes(conn);
  esp.closes_udp();
  esp.opens();
  esp.takes_request();
  assert_eq!(has(&esp, "Sent NLB tunnel-control request 1 ("), 2);
  for _ in 0..2 {
    esp.secs(1);
    esp.takes_request();
  }
  assert_eq!(has(&esp, "Sent NLB tunnel-control request 3 ("), 1);
}

/// The rule of when a request may go out (design §2.7) is one that can fail.
#[test]
fn a_request_in_a_state_that_sends_none_breaks_a_rule() {
  let ready = || {
    let (mut esp, _) = asking();
    esp.responds();
    esp
  };
  let failed = || {
    let (mut esp, _) = asking();
    esp.secs(3);
    esp
  };
  let states = [
    ("Waiting", asking().0, true),
    ("Ready", ready(), false),
    ("Ready, with ESP up", up(), false),
    ("Restoring", paused(|_| {}), false),
    ("Failed", failed(), false),
  ];
  for (state, mut esp, sends) in states {
    assert_eq!(esp.core.check_invariants(), Ok(()), "{state}");
    esp.core.send_request();
    assert_eq!(esp.core.check_invariants().is_ok(), sends, "{state}");
  }
}

/// The line before the fallback tells how far the exchange was.
#[test]
fn the_reason_of_the_fallback_goes_by_the_state() {
  let reasons = [
    "NLB tunnel control succeeded, but no valid ESP keepalive response was received",
    "NLB tunnel restoration did not receive a valid ESP response",
    "NLB tunnel control did not complete after",
  ];
  let reason = |esp: &Esp| {
    let given: Vec<usize> = reasons.iter().map(|reason| has(esp, reason)).collect();
    assert_eq!(esp.count(FALLBACK), 1);
    given
  };

  let (mut esp, _) = asking();
  esp.responds();
  esp.secs(5);
  assert_eq!(reason(&esp), [1, 0, 0]);

  // Past the 5 s of the attempt, so TLS does not wait.
  let mut esp = up();
  esp.secs(8);
  esp.error();
  assert_eq!(reason(&esp), [0, 1, 0]);

  let (mut esp, _) = asking();
  esp.secs(5);
  assert_eq!(reason(&esp), [0, 0, 1]);

  // A lossy verdict has its own reason.
  let mut esp = up();
  esp.stays_up(6);
  loses_most_packets(&mut esp);
  assert_eq!(reason(&esp), [0, 0, 0]);
  assert!(
    told(&esp, "ESP loses most packets")
      .iter()
      .any(|(_, text)| *text == FALLBACK)
  );
}

#[test]
fn a_dead_peer_is_restored_too() {
  let mut esp = up();
  esp.stays_up(6);
  esp.pass(Duration::from_millis(20_001));
  assert_eq!(esp.count(DEAD), 1);
  let closed = esp
    .actions
    .iter()
    .position(|action| matches!(action, Action::CloseUdp { .. }));
  esp.actions.drain(..closed.unwrap());
  esp.closes_udp();
  esp.opens();
  assert_eq!(esp.probes(), [3]);
  esp.answer();
  assert!(esp.is_up());
  assert_eq!(esp.count(RESTORED), 1);
}

/// Nothing of a response that fails a check stays (design §3.18, N7).
#[test]
fn a_refused_response_changes_nothing_and_the_exchange_goes_on() {
  for fault in nlb::ResponseFault::ALL {
    let (mut esp, conn) = asking();
    let ipv4 = nlb::Families {
      ipv4: true,
      ipv6: false,
    };
    let datagram = |fault| nlb::response(Framing::Ctpg, fault, &hs_key(1), &[9; 12], ipv4);
    let before = esp.core.attempt.previous.clone();
    let response = datagram(Some(fault));
    let valid = response == datagram(None);
    esp.datagram(Packet::new(&response));
    if valid {
      // There is no IPv6 for this client to miss.
      assert_eq!(fault, nlb::ResponseFault::NoIpv6);
      continue;
    }
    esp.quiet();
    assert_eq!(esp.core.attempt.previous, before, "{fault:?}");
    let stray = matches!(fault, nlb::ResponseFault::Short | nlb::ResponseFault::Header);
    assert_eq!(esp.count(INVALID), usize::from(!stray), "{fault:?}");
    esp.secs(1);
    esp.takes_request();
    esp.responds();
    assert_eq!(esp.probes(), [0, 1, 2]);
    esp.answer();
    esp.closes(conn);
    assert!(esp.is_up(), "{fault:?}");
  }
}

#[test]
fn a_flood_of_datagrams_leaves_a_few_lines() {
  let (mut esp, _) = asking();
  let lines = esp.lines.len();
  let refused = nlb::datagram(Framing::ZeroPrefix, &[]);
  let stray = [&[7; 4][..], b"GPTC", &[0; 40]].concat();
  for _ in 0..1000 {
    esp.datagram(Packet::new(&refused));
    esp.datagram(Packet::new(&stray));
    esp.datagram(Packet::new(b"short"));
  }
  esp.quiet();
  assert_eq!(esp.count(INVALID), 8);
  assert_eq!(has(&esp, "NLB tunnel-control received"), 1);
  assert_eq!(esp.lines.len() - lines, 8 * 3 + 1);
  assert_eq!(esp.core.counters().esp.unknown_spi, 1000);
  // The response that comes then counts.
  esp.responds();
  assert_eq!(esp.probes(), [0, 1, 2]);
}

/// Design §3.18, N9.
#[test]
fn an_esp_packet_during_the_exchange_is_authenticated_and_no_stray() {
  let mut esp = paused(|_| {});
  esp.probes();
  esp.secs(2);
  esp.takes_request();
  // The gateway still sends to the client.
  esp.receives(200);
  assert_eq!(esp.written(), [200]);
  assert_eq!(has(&esp, "NLB tunnel-control received"), 0);
  let mut forged = esp.seal(&[0x45; 60], 4).data().to_vec();
  forged[20] ^= 1;
  esp.datagram(Packet::new(&forged));
  assert_eq!(has(&esp, "NLB tunnel-control received"), 0, "ESP's own to refuse");
  esp.datagram(Packet::new(&[1; 60]));
  esp.datagram(Packet::new(&[2; 60]));
  let stray = "NLB tunnel-control received unexpected datagram: len=60 word0=0x01010101 marker=01010101";
  assert_eq!((has(&esp, "NLB tunnel-control received"), esp.count(stray)), (1, 1));
  esp.quiet();
}

#[test]
fn before_the_exchange_no_packet_is_the_answer_to_a_probe() {
  let (mut esp, _) = asking();
  // An echo reply as if from the VIP candidate.
  let probe = crate::esp::Probe::nlb("192.0.2.10".parse().unwrap(), OWN.parse().unwrap()).unwrap();
  let mut reply = probe.packet(0, &mut CountingRng(1)).to_vec();
  reply[20] = 0;
  let datagram = esp.seal(&reply, 4);
  esp.datagram(datagram);
  esp.quiet();
  assert!(!esp.logged(UP) && !esp.logged(RESTORED));
  assert_eq!(esp.core.counters().esp.answers, 0);
  esp.responds();
  assert_eq!(esp.probes(), [0, 1, 2]);
}

/// Design §3.18, N3.
#[test]
fn incomplete_elements_leave_the_tunnel_to_tls() {
  let whole = configuration(1);
  let key = "NLB requires a 256-bit hs-key for the tunnel-control exchange";
  let texts = "NLB requires enc-hs-key and tunnel-opaque for the tunnel-control exchange";
  let short = whole.replace("<hs-key><bits>256</bits><val>01", "<hs-key><bits>248</bits><val>");
  let [enc_hs_key, tunnel_opaque] = esp::blobs(1);
  let cases = [
    (short, key),
    (whole.replace("hs-key>", "other>"), texts),
    (whole.replace(&enc_hs_key, ""), texts),
    (whole.replace(&tunnel_opaque, ""), texts),
  ];
  for (index, (configuration, line)) in cases.iter().enumerate() {
    assert_ne!(*configuration, whole);
    let line = if index == 1 { key } else { *line };
    let (mut esp, conn) = set_up_with(config(), CountingRng(1), configuration);
    assert_eq!(told(&esp, line)[0], (Level::Error, line));
    let request = esp.request(conn, TUNNEL);
    assert!(
      request.contains(&format!("&install=yes&preferred-ip={OWN} HTTP/1.1")),
      "{request}"
    );
    esp.data(conn, LINE);
    esp.bring_up_device();
    assert!(esp.is_running());
    assert_eq!(esp.transports(), [Transport::Tls]);
  }
}

/// Design §3.18, N4 and N12.
#[test]
fn a_plain_start_tunnel_leaves_the_client_its_address() {
  let started = |configuration: &str| {
    let config = CoreConfig { esp: false, ..config() };
    let (mut esp, conn) = set_up_with(config, CountingRng(1), configuration);
    let request = esp.request(conn, TUNNEL);
    esp.data(conn, "START_TUNNEL");
    let (env, _) = Env::of(&mut esp, ScriptReason::PreInit);
    assert_eq!(env.get("INTERNAL_IP4_ADDRESS"), Some(OWN));
    let told = esp.count("NLB SSL tunnel response: START_TUNNEL len=12");
    (request.contains("&install=yes&"), told)
  };
  assert_eq!(started(&configuration(1)), (true, 1));
  assert_eq!(started(&getconfig_with_keys(1)), (false, 0), "without NLB");
}

/// A VIP of zeros is none, and a private gateway of zeros has no route. Each
/// counts for itself (design §3.18, N8).
#[test]
fn zeros_in_the_110_line_are_left_out_and_the_tunnel_runs() {
  let zeros = "0.0.0.0";
  for (vip, gateway) in [
    (VIP, PRIVATE_GATEWAY),
    (VIP, zeros),
    (zeros, PRIVATE_GATEWAY),
    (zeros, zeros),
  ] {
    let config = CoreConfig { esp: false, ..config() };
    let (mut esp, conn) = set_up_with(config, CountingRng(1), &configuration(1));
    esp.request(conn, TUNNEL);
    esp.data(conn, format!("110 {vip:<15}{gateway:<15}START_TUNNEL"));
    let (env, script) = Env::of(&mut esp, ScriptReason::PreInit);
    let address = if vip == zeros { OWN } else { VIP };
    assert_eq!(env.get("INTERNAL_IP4_ADDRESS"), Some(address), "{vip} {gateway}");
    let routes = ["CISCO_SPLIT_INC_0_ADDR", "CISCO_SPLIT_INC_1_ADDR"].map(|route| env.get(route));
    let expected = if gateway == zeros {
      [Some("10.99.0.0"), None]
    } else {
      [Some(PRIVATE_GATEWAY), Some("10.99.0.0")]
    };
    assert_eq!(routes, expected, "{vip} {gateway}");
    esp.script_done(script);
    assert_eq!(esp.next(), Action::CreateTun);
    esp.input(Input::TunUp { name: DEVICE.into() });
    esp.runs(ScriptReason::Connect);
    esp.data(conn, frame(100));
    assert_eq!(esp.written(), [100]);
    assert!(esp.is_running());
  }
}

/// What comes behind the line is the tunnel's, however it is cut (design §3.18,
/// N13).
#[test]
fn frames_behind_the_110_line_reach_the_device() {
  let stream = [LINE.as_bytes(), b" and more\r\n", &frame(100), &frame(60)].concat();
  for cut in 0..stream.len() {
    let config = CoreConfig { esp: false, ..config() };
    let (mut esp, conn) = set_up_with(config, CountingRng(1), &configuration(1));
    esp.request(conn, TUNNEL);
    esp.data(conn, &stream[..cut]);
    esp.data(conn, &stream[cut..]);
    // Both came before the device was up.
    esp.bring_up_device();
    assert_eq!(esp.written(), [100, 60], "cut at {cut}");
    assert!(esp.is_running());
  }
}

#[test]
fn the_110_line_tells_of_the_certificates_checksum() {
  for (checksum, told) in [("", "missing"), ("<in-tunnel-gw-cert-chksum/>", "present")] {
    let configuration = configuration(1).replace("<need-tunnel>", &format!("{checksum}<need-tunnel>"));
    let config = CoreConfig { esp: false, ..config() };
    let (mut esp, conn) = set_up_with(config, CountingRng(1), &configuration);
    esp.request(conn, TUNNEL);
    esp.data(conn, LINE);
    let line = format!("NLB SSL tunnel response: vip=10.107.0.108 inner_gw=10.107.0.1 ipv6=absent cert_hash={told}");
    let route = "NLB: add an access route for NLB private ip: 10.107.0.1.";
    assert_eq!(told_info(&esp, &line), [line.as_str(), route]);
  }
}

fn told_info<'a>(esp: &'a Esp, first: &str) -> Vec<&'a str> {
  let lines = told(esp, first).into_iter();
  lines
    .filter(|(level, _)| *level == Level::Info)
    .map(|(_, text)| text)
    .collect()
}

/// A client with IPv6 alone, though the gateway also names IPv4 (design §3.18,
/// N14).
#[test]
fn a_client_with_ipv6_alone_probes_the_ipv6_private_gateway() {
  let addresses = "<ip-address-v6>fd00::2/64</ip-address-v6><gw-address-v6>fd00::1</gw-address-v6>";
  let ipv4 = "<ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask>";
  let ipv6 = getconfig(OWN).replace(ipv4, addresses);
  assert!(ipv6.contains(addresses));
  let (mut esp, conn) = set_up_with(config(), CountingRng(1), &with_nlb(&with_ipsec(&ipv6, CBC, 1), 1));
  esp.opens();
  esp.takes_request();
  let both = nlb::Families { ipv4: true, ipv6: true };
  let response = nlb::response(Framing::ZeroPrefix, None, &hs_key(1), &[9; 12], both);
  esp.datagram(Packet::new(&response));
  let sent = esp.sent();
  assert_eq!(sent.len(), 3);
  let ends = [nlb::VIP6, nlb::PRIVATE_GATEWAY6].map(|addr| addr.parse::<std::net::Ipv6Addr>().unwrap().octets());
  for packet in &sent {
    assert_eq!((&packet[8..40], packet[40]), (&ends.concat()[..], 128));
    assert!(packet.ends_with(&nlb::PROBE_PAYLOAD));
  }
  assert_eq!(has(&esp, "Send NLB ESP keepalive packet to ESP magic: wire_len="), 3);
  let mut reply = sent[2].clone();
  reply[8..40].rotate_left(16);
  reply[40] = 129;
  let datagram = esp.seal(&reply, 41);
  esp.datagram(datagram);
  esp.closes(conn);
  assert!(esp.is_up());
  let (env, _) = Env::of(&mut esp, ScriptReason::PreInit);
  assert_eq!(env.get("INTERNAL_IP6_ADDRESS"), Some(nlb::VIP6));
  assert_eq!(env.get("INTERNAL_IP4_ADDRESS"), None);
}

/// A tunnel over TLS that the gateway closes, up to the requests of the
/// reconnect.
fn reconnects(esp: &mut Esp, conn: ConnId) -> ConnId {
  esp.closed_by_gateway(conn);
  esp.closes(conn);
  esp.runs(ScriptReason::AttemptReconnect);
  esp.open(FIRST)
}

/// A rekey that brings `configuration`, the gateway's number `n`, up to the
/// first actions over UDP. The connection of its setup.
fn rekeys(esp: &mut Esp, n: u32, configuration: &str) -> ConnId {
  esp.secs(100);
  let conn = esp.connect_with(FIRST, &VerifyPolicy::KnownKey(KEY));
  esp.connected(conn, FIRST);
  esp.request(conn, HIP_CHECK);
  Rig::answer(esp, conn, NO_HIP);
  esp.runs(ScriptReason::AttemptReconnect);
  esp.closes_udp();
  esp.configure(conn, configuration);
  esp.takes_keys(n);
  esp.runs(ScriptReason::Reconnect);
  conn
}

/// A configuration without the elements asks nothing with those of the one
/// before, and one that has them again starts an exchange of its own (design
/// §3.18, N1).
#[test]
fn nlb_may_come_and_go_between_configurations() {
  let every_100_s = |addr: &str, n| {
    let configuration = with_ipsec(&getconfig(addr), CBC, n);
    configuration.replace("<timeout>10800<", "<timeout>160<")
  };
  // Either address that a getconfig may name now.
  for names in [OWN, VIP] {
    let config = CoreConfig {
      dpd: Some(100_000),
      rekey: RekeyPolicy::Gateway,
      ..config()
    };
    let mut esp = Esp::up_with(config, &with_nlb(&every_100_s(OWN, 1), 1));
    let requests = has(&esp, "Sent NLB tunnel-control request");
    assert_eq!(requests, 1);

    let conn = rekeys(&mut esp, 2, &every_100_s(names, 2));
    esp.opens();
    let datagrams = esp.actions.iter().map(|action| match action {
      Action::SendUdp { datagram, .. } => datagram.data(),
      other => panic!("{other:?}"),
    });
    let datagrams: Vec<&[u8]> = datagrams.collect();
    assert_eq!(datagrams.len(), 3);
    for datagram in datagrams {
      assert!(!datagram.starts_with(REQUEST), "a request with the old elements");
      assert_eq!(datagram[..4], esp::spis(2).0.to_be_bytes());
    }
    let ends = [names, "192.0.2.10"].map(|addr| addr.parse::<std::net::Ipv4Addr>().unwrap());
    (esp.nlb, esp.ends) = (false, ends);
    for (seq, probe) in (0..).zip(esp.sent()) {
      assert_eq!(probe[12..20], ends.map(|end| end.octets()).concat());
      assert_eq!((probe[20], probe[27], &probe[28..]), (8, seq, &PAYLOAD[..]));
    }
    // The repeat, a second later, is one too.
    esp.secs(1);
    assert_eq!(esp.probes(), [3]);
    esp.answer();
    esp.closes(conn);
    assert!(esp.is_up());
    assert_eq!(has(&esp, "Sent NLB tunnel-control request"), requests);
    esp.tun(packet(1));
    assert_eq!(esp.sent(), [packet(1)]);

    let conn = rekeys(&mut esp, 3, &with_nlb(&every_100_s(names, 3), 3));
    esp.nlb = true;
    esp.begins();
    esp.answer();
    esp.closes(conn);
    assert!(esp.is_up());
    assert_eq!(has(&esp, "Sent NLB tunnel-control request"), requests + 1);
    assert_eq!(esp.reconnected(), 2);
    assert_eq!(esp.count(FALLBACK), 0);
  }
}

/// Each configuration starts from its own elements, and the one after a `110 `
/// line needs none (design §3.18, N1, N2 and N5).
#[test]
fn nlb_may_come_and_go_over_tls_too() {
  let config = CoreConfig { esp: false, ..config() };
  let plain = getconfig(OWN);
  let (mut esp, mut conn) = set_up_with(config, CountingRng(1), &plain);
  assert!(!esp.request(conn, TUNNEL).contains("install=yes"));
  esp.data(conn, LINE);
  esp.bring_up_device();
  assert!(esp.logged("NLB SSL tunnel response: vip=10.107.0.108 inner_gw=10.107.0.1 ipv6=absent cert_hash=missing"));

  // The gateway repeats its own address, or gives the VIP.
  let steps = [
    (OWN, true, LINE, VIP, OWN),
    (VIP, false, "START_TUNNEL", VIP, VIP),
    (VIP, true, LINE, VIP, VIP),
    (OWN, false, LINE, VIP, OWN),
  ];
  let refusal = "Cookie is no longer valid, ending session";
  for (index, (names, nlb, answer, offers, takes)) in steps.into_iter().enumerate() {
    conn = reconnects(&mut esp, conn);
    let request = esp.request(conn, GETCONFIG);
    assert!(
      request.contains(&format!("&preferred-ip={offers}&preferred-ipv6=&")),
      "{request}"
    );
    let mut configuration = getconfig(names);
    if nlb {
      configuration = with_nlb(&configuration, 1);
    }
    Rig::answer(&mut esp, conn, &configuration);
    if index == 3 {
      // Neither the last getconfig nor the last line named that one.
      assert!(esp.logged(refusal), "{:?}", esp.texts());
      return;
    }
    esp.request(conn, HIP_CHECK);
    Rig::answer(&mut esp, conn, NO_HIP);
    let request = esp.request(conn, TUNNEL);
    assert_eq!(
      request.contains(&format!("&install=yes&preferred-ip={takes} ")),
      nlb,
      "{request}"
    );
    esp.data(conn, answer);
    esp.runs(ScriptReason::Reconnect);
    assert!(esp.is_running());
  }
}

/// The interface keeps the address it came up with, and the log says so when
/// the gateway gives the client another one.
#[test]
fn another_address_later_leaves_the_interface_as_it_is() {
  let config = CoreConfig { esp: false, ..config() };
  let (mut esp, conn) = set_up_with(config, CountingRng(1), &with_nlb(&getconfig(OWN), 1));
  esp.request(conn, TUNNEL);
  esp.data(conn, LINE);
  esp.bring_up_device();
  let conn = reconnects(&mut esp, conn);
  esp.configure(conn, &with_nlb(&getconfig(OWN), 2));
  esp.request(conn, TUNNEL);
  esp.data(conn, LINE.replace(VIP, "10.107.0.109"));
  let keeps = |other: &str| {
    format!("The gateway gives the client the address {other} in the tunnel, but the interface keeps {VIP}")
  };
  assert_eq!(told(&esp, &keeps("10.107.0.109"))[0].0, Level::Error);
  let (env, _) = Env::of(&mut esp, ScriptReason::Reconnect);
  assert_eq!(env.get("INTERNAL_IP4_ADDRESS"), Some(VIP));
  assert!(!esp.lines.iter().any(|line| line.text.contains("keeps") && line.cause));

  // So its connections go on, and one with the other address is not its own.
  esp.actions.clear();
  esp.input(Input::Tun(tcp_from([10, 107, 0, 108])));
  assert!(matches!(esp.next(), Action::SendTls { .. }));
  esp.input(Input::Tun(tcp_from([10, 107, 0, 109])));
  assert!(matches!(esp.next(), Action::WriteTun(_)));
}

/// A call of the health that sends the burst says nothing of the loss (design
/// §3.18, N11).
#[test]
fn only_a_probe_that_left_counts_for_the_health() {
  let (mut esp, conn) = asking();
  esp.no_sending = unreachable();
  esp.leaving = 1;
  esp.responds();
  esp.no_sending = None;
  esp.probes();
  esp.answer();
  esp.closes(conn);
  esp.bring_up_device();
  assert!(esp.is_up());
  for n in 0..6 {
    esp.tun(packet(n));
  }
  assert_eq!(esp.sent().len(), 6);
  let asked = |esp: &Esp| {
    let health = format!("{:?}", esp.core.health);
    let (_, rest) = health.split_once(" probes: ").unwrap();
    rest.split_once(',').unwrap().0.to_owned()
  };
  esp.secs(2);
  assert_eq!(esp.probes(), [2, 3, 4], "the burst that is due still");
  assert_eq!(asked(&esp), "0");
  esp.secs(1);
  assert_eq!(esp.probes().len(), 1);
  assert_eq!(asked(&esp), "1");
}
