use std::ops::{Deref, DerefMut};

use super::*;
use crate::{
  Limits, UdpGen,
  esp::{
    Inbound, Outbound, Suite,
    keys::{DirectionKeys, EspKeys},
    sa,
  },
  fuzzing::{CountingRng, test_keys},
};
use gp_testgw::nlb;
use std::net::Ipv4Addr;
use tunnel_types::ConnectEnd;

pub(super) const TUNNEL: &str = "/ssl-tunnel-connect.sslvpn";
pub(super) const UP: &str = "ESP session established with server";
pub(super) const DEAD: &str = "ESP detected dead peer";
const LOSSY: &str = "ESP loses most packets";
pub(super) const FALLBACK: &str = "Failed to connect ESP tunnel; using HTTPS instead.";
pub(super) const CBC: Suite = Suite::Aes128CbcSha1;
const GCM: Suite = Suite::Aes256Gcm16;

/// The client's outbound and inbound SPI of configuration `n`.
pub(super) fn spis(n: u32) -> (u32, u32) {
  (0x1000 + n, 0x2000 + n)
}

pub(super) fn with_ipsec(configuration: &str, suite: Suite, n: u32) -> String {
  let DirectionKeys { enc, salt, mac } = &test_keys(suite);
  let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
  let key = |name: &str, bytes: &[u8]| {
    let bits = bytes.len() * 8;
    format!("<{name}><bits>{bits}</bits><val>{}</val></{name}>", hex(bytes))
  };
  let keys = if suite.is_gcm() {
    let enc = [&enc[..], salt].concat();
    format!(
      "<enc-algo>aes-256-gcm</enc-algo>{}{}",
      key("ekey-c2s", &enc),
      key("ekey-s2c", &enc)
    )
  } else {
    format!(
      "<enc-algo>aes-128-cbc</enc-algo><hmac-algo>sha1</hmac-algo>{}{}{}{}",
      key("ekey-c2s", enc),
      key("ekey-s2c", enc),
      key("akey-c2s", mac),
      key("akey-s2c", mac)
    )
  };
  let (out, back) = spis(n);
  configuration.replace(
    "</response>",
    &format!(
      "<ipsec><udp-port>4501</udp-port><c2s-spi>0x{out:08x}</c2s-spi><s2c-spi>0x{back:08x}</s2c-spi>{keys}</ipsec>\
       </response>"
    ),
  )
}

/// Configuration `n`, each with keys of its own.
pub(super) fn getconfig_with_keys(n: u32) -> String {
  with_ipsec(&getconfig("10.0.0.2"), CBC, n)
}

/// The `hs-key` of configuration `n` of an NLB gateway.
pub(super) fn hs_key(n: u32) -> [u8; 32] {
  [n as u8; 32]
}

/// The two texts of it that go back to the gateway.
pub(super) fn blobs(n: u32) -> [String; 2] {
  [format!("ZW5jLWhzLWtleQ{n}"), format!("dHVubmVsLW9wYXF1ZQ{n}")]
}

/// `configuration` as number `n` of an NLB gateway.
pub(super) fn with_nlb(configuration: &str, n: u32) -> String {
  let hs_key: String = hs_key(n).iter().map(|byte| format!("{byte:02x}")).collect();
  let [enc_hs_key, tunnel_opaque] = blobs(n);
  configuration.replace(
    "</response>",
    &format!(
      "<hs-key><bits>256</bits><val>{hs_key}</val></hs-key><enc-hs-key>{enc_hs_key}</enc-hs-key>\
       <tunnel-opaque><val>{tunnel_opaque}</val></tunnel-opaque></response>"
    ),
  )
}

pub(super) fn packet(n: u8) -> [u8; 4] {
  [0x45, n, 0, 0]
}

/// An attempt with ESP, and the gateway's side of it.
pub(super) struct Esp {
  rig: Rig,
  outbound: Outbound,
  pub(super) inbound: Inbound,
  pub(super) socket: UdpGen,
  /// The last probe that came.
  probe: Vec<u8>,
  /// The number of the gateway's configuration.
  n: u32,
  /// The addresses that probes come from and go to.
  pub(super) ends: [Ipv4Addr; 2],
  /// The gateway is NLB.
  pub(super) nlb: bool,
}

impl Deref for Esp {
  type Target = Rig;

  fn deref(&self) -> &Rig {
    &self.rig
  }
}

impl DerefMut for Esp {
  fn deref_mut(&mut self) -> &mut Rig {
    &mut self.rig
  }
}

fn gateway_side(suite: Suite, n: u32) -> (Outbound, Inbound) {
  let (spi_in, spi_out) = spis(n);
  let keys = EspKeys {
    suite,
    spi_out,
    spi_in,
    outbound: test_keys(suite),
    inbound: test_keys(suite),
  };
  sa::install(&keys, &mut CountingRng(2)).unwrap()
}

impl Esp {
  pub(super) fn new(rig: Rig, suite: Suite) -> Esp {
    let (outbound, inbound) = gateway_side(suite, 1);
    Esp {
      rig,
      outbound,
      inbound,
      socket: UdpGen(0),
      probe: Vec::new(),
      n: 1,
      ends: ["10.0.0.2", "192.0.2.10"].map(|addr| addr.parse().unwrap()),
      nlb: false,
    }
  }

  /// The first setup gave keys, so the first three probes are out; the main
  /// connection.
  pub(super) fn probing(config: CoreConfig) -> (Esp, ConnId) {
    Esp::probing_with(config, &getconfig_with_keys(1))
  }

  pub(super) fn probing_with(config: CoreConfig, configuration: &str) -> (Esp, ConnId) {
    let mut rig = Rig::with_rng(config, CountingRng(1));
    rig.start(&[FIRST]);
    let conn = rig.open(FIRST);
    rig.configure(conn, configuration);
    let mut esp = Esp::new(rig, CBC);
    esp.nlb = configuration.contains("<hs-key>");
    esp.begins();
    esp.quiet();
    (esp, conn)
  }

  /// The first three probes on a new socket, with NLB behind the control
  /// exchange.
  pub(super) fn begins(&mut self) {
    self.opens();
    if self.nlb {
      self.takes_request();
      self.responds();
    }
    assert_eq!(self.probes(), [0, 1, 2]);
  }

  /// The next datagram is the control request of this client.
  pub(super) fn takes_request(&mut self) {
    let Action::SendUdp { socket, datagram } = self.next() else {
      panic!("no control request");
    };
    assert_eq!(socket, self.socket);
    let [enc_hs_key, tunnel_opaque] = &blobs(self.n);
    let settings = self.core.attempt.previous.clone().unwrap();
    let expected = nlb::Expected {
      enc_hs_key,
      tunnel_opaque,
      ip: settings.addr.as_deref(),
      ipv6: settings.addr6.as_deref(),
    };
    let time = nlb::check_request(datagram.data(), &expected).unwrap();
    let elapsed = self.now.since(Time::from_secs(1000)).as_secs();
    assert_eq!(u64::from(time), 1_800_000_000 + elapsed);
  }

  /// The response that the gateway has for a client with IPv4.
  pub(super) fn response(&self) -> Packet {
    let ipv4 = nlb::Families {
      ipv4: true,
      ipv6: false,
    };
    let response = nlb::response(nlb::Framing::ZeroPrefix, None, &hs_key(self.n), &[9; 12], ipv4);
    Packet::new(&response)
  }

  pub(super) fn responds(&mut self) {
    self.ends = [nlb::VIP, nlb::PRIVATE_GATEWAY].map(|addr| addr.parse().unwrap());
    let response = self.response();
    self.datagram(response);
  }

  /// ESP and the device are up.
  pub(super) fn up(config: CoreConfig) -> Esp {
    Esp::up_with(config, &getconfig_with_keys(1))
  }

  /// The same with a configuration that has the keys of the first one.
  pub(super) fn up_with(config: CoreConfig, configuration: &str) -> Esp {
    let (mut esp, conn) = Esp::probing_with(config, configuration);
    esp.answer();
    esp.closes(conn);
    esp.bring_up_device();
    esp.quiet();
    esp
  }

  pub(super) fn opens(&mut self) {
    match self.next() {
      Action::OpenUdp { socket, remote, .. } => {
        assert_eq!(remote, "192.0.2.10:4501".parse().unwrap());
        assert_ne!(socket, self.socket, "an old generation");
        self.socket = socket;
      }
      other => panic!("{other:?}"),
    }
  }

  pub(super) fn closes_udp(&mut self) {
    let socket = self.socket;
    assert_eq!(self.next(), Action::CloseUdp { socket });
  }

  /// What the next datagrams carry.
  pub(super) fn sent(&mut self) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    while let Some(Action::SendUdp { .. }) = self.actions.front() {
      let Action::SendUdp { socket, datagram } = self.next() else {
        unreachable!();
      };
      assert_eq!(socket, self.socket);
      packets.push(self.inbound.open(datagram).unwrap().packet.to_vec());
    }
    packets
  }

  /// The sequence numbers of the next probes, with no other datagram.
  pub(super) fn probes(&mut self) -> Vec<u16> {
    let ends = self.ends.map(|end| end.octets()).concat();
    let probes = self.sent().into_iter().map(|packet| {
      assert_eq!((&packet[12..20], packet[20]), (&ends[..], 8), "no probe");
      assert!(!self.nlb || packet.ends_with(&nlb::PROBE_PAYLOAD));
      let seq = u16::from_be_bytes([packet[26], packet[27]]);
      self.probe = packet;
      seq
    });
    probes.collect()
  }

  pub(super) fn seal(&mut self, packet: &[u8], next_header: u8) -> Packet {
    let packet = Packet::new(packet);
    let sealed = self
      .outbound
      .seal(packet, Some(next_header), &mut CountingRng(3), &mut Vec::new());
    sealed.unwrap()
  }

  pub(super) fn datagram(&mut self, datagram: Packet) {
    let socket = self.socket;
    self.input(Input::Udp { socket, datagram });
  }

  /// A packet of `len` bytes comes from the gateway.
  pub(super) fn receives(&mut self, len: usize) {
    let mut packet = vec![0; len];
    packet[0] = 0x45;
    let datagram = self.seal(&packet, 4);
    self.datagram(datagram);
  }

  pub(super) fn answer_datagram(&mut self) -> Packet {
    self.answer_labelled(4)
  }

  fn answer_labelled(&mut self, next_header: u8) -> Packet {
    let mut reply = self.probe.clone();
    reply[12..20].rotate_left(4);
    reply[20] = 0;
    self.seal(&reply, next_header)
  }

  /// The gateway answers the last probe.
  pub(super) fn answer(&mut self) {
    let datagram = self.answer_datagram();
    self.datagram(datagram);
  }

  pub(super) fn error(&mut self) {
    let socket = self.socket;
    self.input(Input::UdpError {
      socket,
      error: NetError("Connection refused".into()),
    });
  }

  /// The tunnel goes over TLS, on a new connection: ESP closed the last one.
  pub(super) fn falls_back(&mut self) -> ConnId {
    assert!(self.logged(FALLBACK));
    let conn = self.open(FIRST);
    self.request(conn, TUNNEL);
    conn
  }

  /// The gateway has the keys of configuration `n` from here on.
  pub(super) fn takes_keys(&mut self, n: u32) {
    (self.outbound, self.inbound) = gateway_side(CBC, n);
    self.n = n;
  }

  /// The gateway answers each probe of dead peer detection, for `rounds` of
  /// 10 s.
  pub(super) fn stays_up(&mut self, rounds: u32) {
    for _ in 0..rounds {
      self.secs(10);
      assert_eq!(self.probes().len(), 1);
      self.answer();
    }
    self.quiet();
  }

  pub(super) fn tun(&mut self, packet: [u8; 4]) {
    self.input(Input::Tun(Packet::new(&packet)));
  }

  pub(super) fn is_up(&self) -> bool {
    self.end.is_none() && self.core.transport() == Some(Transport::Esp)
  }

  /// The line of the keys that went last.
  pub(super) fn retired(&self) -> &str {
    let texts = self.texts();
    let line = texts.iter().rfind(|text| text.starts_with("ESP keys "));
    line.expect("no keys were retired")
  }

  /// What was asked of the driver from the last `first` on.
  pub(super) fn since(&self, first: &str) -> Vec<&str> {
    let start = self.order.iter().rposition(|action| action == first).expect(first);
    self.order[start..].iter().map(String::as_str).collect()
  }
}

/// ESP and the device were up, and the tunnel GET waits for its answer.
pub(super) fn falling_back() -> (Rig, ConnId) {
  let mut esp = Esp::up(config());
  esp.secs(6);
  esp.error();
  esp.closes_udp();
  let conn = esp.falls_back();
  (esp.rig, conn)
}

/// With `esp_wait` out of the way, to see what comes after it.
fn patient() -> CoreConfig {
  CoreConfig {
    limits: Limits {
      esp_wait: Duration::from_secs(1000),
      ..Limits::DEFAULT
    },
    ..config()
  }
}

fn dpd(secs: u32) -> CoreConfig {
  CoreConfig {
    dpd: Some(secs),
    ..config()
  }
}

#[test]
fn keys_open_a_socket_and_send_three_probes() {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  let configuration = getconfig_with_keys(1).replace("<ip-address>", "<mtu>1400</mtu><ip-address>");
  rig.configure(conn, &configuration);
  let mut esp = Esp::new(rig, CBC);
  let Some(Action::OpenUdp { local, send_buffer, .. }) = esp.actions.front() else {
    panic!("{:?}", esp.actions);
  };
  assert_eq!(*local, Some("192.0.2.77".parse().unwrap()), "as the main connection");
  assert_eq!(*send_buffer, 32 * 1400);
  esp.opens();
  let probes = esp.actions.clone();
  for (action, seq) in probes.iter().zip(1..) {
    let Action::SendUdp { datagram, .. } = action else {
      panic!("{action:?}");
    };
    let header = [spis(1).0.to_be_bytes(), u32::to_be_bytes(seq)].concat();
    assert_eq!(datagram.data()[..8], header);
  }
  assert_eq!(esp.probes(), [0, 1, 2]);
  esp.quiet();
  assert_eq!(esp.transports(), [Transport::Negotiating]);
  assert_eq!(esp.core.tunnel_conn(), None);
}

#[test]
fn an_ipv6_probe_takes_the_v6_addresses() {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  let configuration = getconfig("10.0.0.2").replace(
    "<netmask>",
    "<ip-address-v6>2001:db8::2</ip-address-v6><gw-address-v6>2001:db8::1</gw-address-v6><netmask>",
  );
  rig.configure(conn, &with_ipsec(&configuration, GCM, 1));
  let mut esp = Esp::new(rig, GCM);
  esp.opens();
  let probes = esp.sent();
  assert_eq!(probes.len(), 3);
  let addresses = ["2001:db8::2", "2001:db8::1"].map(|addr| addr.parse::<std::net::Ipv6Addr>().unwrap().octets());
  assert_eq!(probes[2][8..41], [&addresses.concat()[..], &[128]].concat());

  let mut reply = probes[2].clone();
  reply[8..40].rotate_left(16);
  reply[40] = 129;
  let datagram = esp.seal(&reply, 41);
  esp.datagram(datagram);
  esp.closes(conn);
  assert!(esp.is_up());
}

#[test]
fn probes_repeat_every_second_up_to_number_6() {
  let (mut esp, _) = Esp::probing(patient());
  for seq in 3..=6 {
    esp.pass(Duration::from_millis(999));
    esp.quiet();
    esp.pass(Duration::from_millis(1));
    assert_eq!(esp.probes(), [seq]);
  }
  esp.pass(Duration::from_millis(55_999));
  esp.input(Input::Tick);
  esp.quiet();
  assert_eq!(esp.elapsed(), 59.999);
  // A new attempt, 60 s after the last one.
  esp.pass(Duration::from_millis(1));
  esp.input(Input::Tick);
  assert_eq!(esp.probes(), [1]);
  esp.secs(5);
  assert_eq!(esp.probes(), [2, 3, 4, 5, 6]);
  esp.secs(54);
  esp.input(Input::Tick);
  esp.quiet();
  esp.secs(1);
  esp.input(Input::Tick);
  assert_eq!(esp.probes(), [1]);
}

#[test]
fn tls_takes_over_5_s_after_the_configuration() {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.answer(conn, &getconfig_with_keys(1));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  // The HIP check is part of the 5 s.
  rig.secs(2);
  rig.answer(conn, NO_HIP);
  let mut esp = Esp::new(rig, CBC);
  esp.opens();
  assert_eq!(esp.probes(), [0, 1, 2]);
  esp.pass(Duration::from_millis(2_999));
  assert_eq!(esp.probes(), [3, 4]);
  esp.quiet();
  esp.pass(Duration::from_millis(1));
  assert_eq!(esp.probes(), [5], "in the step of the fallback");
  esp.closes_udp();
  // The main connection is still there.
  esp.request(conn, TUNNEL);
  esp.quiet();
  assert!(esp.logged(FALLBACK));

  // The keys are gone, and the socket's last datagram goes nowhere.
  esp.answer();
  esp.secs(4);
  esp.quiet();
  assert_eq!(esp.transports(), [Transport::Negotiating], "nothing carries it yet");
  esp.data(conn, "START_TUNNEL");
  esp.bring_up_device();
  assert!(esp.is_running());
  assert_eq!(esp.transports(), [Transport::Negotiating, Transport::Tls]);
  esp.answer();
  esp.secs(9);
  assert!(
    esp
      .actions
      .iter()
      .all(|action| matches!(action, Action::SendTls { .. }))
  );
  assert_eq!(
    esp.retired(),
    "ESP keys 0x00001001/0x00002001 retired after 5 s (no probe answered): in 0, out 6, probes 0/6 answered; \
     dropped 0 with an unknown SPI (last 0x00000000), 0 not authentic, 0 old or repeated, 0 malformed; 0 send \
     errors, 0 receive errors"
  );
}

#[test]
fn a_probe_answer_brings_esp_up_and_closes_the_main_connection() {
  let (mut esp, conn) = Esp::probing(config());
  // A packet that is no answer changes nothing, and has no device to go to.
  esp.receives(40);
  esp.quiet();
  esp.answer();
  esp.closes(conn);
  assert!(esp.is_up());
  esp.bring_up_device();
  assert_eq!(esp.transports(), [Transport::Negotiating, Transport::Esp]);

  esp.tun(packet(7));
  assert_eq!(esp.sent(), [packet(7)]);
  esp.receives(100);
  assert_eq!(esp.written(), [100]);
  assert_eq!(
    esp.core.counters(),
    Counters {
      tx_packets: 1,
      tx_bytes: 4,
      rx_packets: 1,
      rx_bytes: 100,
      esp: EspCounts {
        received: 3,
        sent: 4,
        probes: 3,
        answers: 1,
        ..EspCounts::default()
      },
    }
  );
  esp.secs(9);
  esp.quiet();
}

#[test]
fn transport_events_come_in_the_order_of_what_carries_the_tunnel() {
  let mut esp = Esp::up(dpd(3));
  let start = esp.order.iter().position(|line| line == "Transport(Negotiating)");
  assert_eq!(
    esp.order[start.unwrap()..][..12],
    [
      "Transport(Negotiating)",
      "Send ESP probes",
      "OpenUdp",
      "SendUdp",
      "SendUdp",
      "SendUdp",
      UP,
      "Close",
      "ESP tunnel connected; exiting HTTPS mainloop.",
      "Transport(Esp)",
      "RunScript",
      "CreateTun",
    ]
  );

  // Dead, with a configuration that is 6 s old.
  esp.pass(Duration::from_millis(6_001));
  assert_eq!(esp.probes(), [3, 4, 5, 6], "dead peer detection's");
  esp.closes_udp();
  let conn = esp.falls_back();
  let dead = esp.since(DEAD);
  assert!(dead[1].starts_with("ESP carried the tunnel for 6 s and received 0 packets"));
  assert!(dead[4].starts_with("ESP keys "));
  assert_eq!(dead[2..4], ["CloseUdp", FALLBACK]);
  assert_eq!(dead[5..7], ["Connecting to HTTPS tunnel endpoint ...", "Connect"]);
  // Only what carries the tunnel is told.
  assert!(!dead.iter().any(|told| told.starts_with("Transport(")), "{dead:?}");
  let told = esp.order.len();
  esp.data(conn, "START_TUNNEL");
  let lost = "ESP was lost; fetching new keys in 120 seconds";
  assert_eq!(esp.order[told..], [lost, "Transport(Tls)"]);

  // New keys: the transport, the script, and the probes.
  esp.closed_by_gateway(conn);
  esp.closes(conn);
  esp.runs(ScriptReason::AttemptReconnect);
  let conn = esp.open(FIRST);
  esp.configure(conn, &getconfig_with_keys(2));
  assert_eq!(
    esp.since("Transport(Negotiating)"),
    [
      "Transport(Negotiating)",
      "RunScript",
      "Send ESP probes",
      "OpenUdp",
      "SendUdp",
      "SendUdp",
      "SendUdp"
    ]
  );
}

#[test]
fn a_dead_peer_goes_back_to_the_probes_with_the_same_keys() {
  // The configuration is over 60 s old, so this is a new attempt.
  let mut esp = Esp::up(config());
  esp.stays_up(5);
  esp.secs(5);
  esp.receives(100);
  esp.actions.clear();
  let heard = esp.now;
  esp.secs(20);
  assert_eq!(esp.probes().len(), 3, "at 10, 15 and 20 s of silence");
  assert_eq!(esp.count(DEAD), 0);
  esp.pass(Duration::from_millis(1));
  assert_eq!(esp.count(DEAD), 1);
  assert_eq!(esp.now.since(heard), Duration::from_millis(20_001));
  esp.closes_udp();
  esp.opens();
  assert_eq!(esp.probes(), [1], "a new attempt");
  esp.quiet();
  assert_eq!(esp.core.transport(), Some(Transport::Negotiating));

  // Packets wait, and what comes is delivered still.
  esp.tun(packet(1));
  esp.quiet();
  esp.receives(200);
  assert_eq!(esp.written(), [200]);
  esp.secs(3);
  assert_eq!(esp.probes(), [2, 3, 4]);
  esp.answer();
  assert_eq!(esp.sent(), [packet(1)]);
  esp.quiet();
  assert!(esp.is_up());

  // Dead again, and for good.
  esp.pass(Duration::from_millis(20_001));
  let fallback = esp
    .actions
    .iter()
    .position(|action| matches!(action, Action::Connect { .. }));
  assert_eq!(esp.count(FALLBACK), 1);
  esp.actions.drain(..fallback.unwrap());
  let conn = esp.falls_back();
  esp.tun(packet(2));
  esp.quiet();
  esp.data(conn, "START_TUNNEL");
  assert!(matches!(esp.next(), Action::SendTls { .. }), "the packet that waited");
  esp.quiet();
  assert!(esp.is_running());
  assert!(esp.retired().contains("(dead peer)"), "{}", esp.retired());
}

/// Six packets go out and few come back, while the gateway leaves its probes
/// unanswered, which it answered before.
pub(super) fn loses_most_packets(esp: &mut Esp) {
  esp.secs(10);
  esp.probes();
  esp.answer();
  for n in 0..6 {
    esp.tun(packet(n));
  }
  assert_eq!(esp.sent().len(), 6);
  for _ in 0..9 {
    esp.quiet();
    esp.secs(1);
    if esp.logged(LOSSY) {
      return;
    }
    esp.probes();
    esp.receives(100);
    assert_eq!(esp.written(), [100]);
  }
  panic!("no verdict: {:?}", esp.texts());
}

#[test]
fn a_lossy_verdict_falls_back_at_once() {
  let mut esp = Esp::up(config());
  esp.stays_up(6);
  loses_most_packets(&mut esp);
  esp.closes_udp();
  esp.opens();
  assert_eq!(esp.probes(), [1], "a new attempt, for which TLS does not wait");
  esp.closes_udp();
  let conn = esp.falls_back();
  esp.data(conn, "START_TUNNEL");
  assert!(esp.is_running());
  assert!(esp.retired().contains("(most packets lost)"), "{}", esp.retired());
  let lossy = esp.since(LOSSY);
  assert!(lossy[1].starts_with("ESP carried the tunnel for"));
  assert!(lossy[2].starts_with("Since few packets came in: 0 of 6 probes answered, 6 other packets"));
}

#[test]
fn a_loss_before_a_reconnect_leaves_the_new_keys_their_time() {
  let mut esp = Esp::up(config());
  loses_most_packets(&mut esp);
  let fallback = esp
    .actions
    .iter()
    .position(|action| matches!(action, Action::Connect { .. }));
  esp.actions.drain(..fallback.unwrap());
  let conn = esp.falls_back();
  esp.secs(30);
  esp.closes(conn);
  esp.runs(ScriptReason::AttemptReconnect);
  let conn = esp.open(FIRST);
  esp.configure(conn, &getconfig_with_keys(2));
  esp.runs(ScriptReason::Reconnect);
  esp.takes_keys(2);
  esp.opens();
  assert_eq!(esp.probes(), [0, 1, 2]);
  esp.quiet();
  esp.pass(Duration::from_millis(4_999));
  assert_eq!(esp.probes(), [3, 4, 5, 6]);
  esp.answer();
  esp.closes(conn);
  assert!(esp.is_up());
  assert_eq!(esp.count(FALLBACK), 1);
}

#[test]
fn the_deadline_waits_for_no_window_below_5_packets() {
  for (packets, wait) in [(4, 10), (5, 2)] {
    let mut esp = Esp::up(config());
    for n in 0..packets {
      esp.tun(packet(n));
    }
    let due = esp.core.poll_deadline().unwrap();
    assert_eq!(due.since(esp.now), Duration::from_secs(wait), "{packets} packets");
  }
}

#[test]
fn packets_that_did_not_leave_say_nothing_of_the_loss() {
  let mut esp = Esp::up(config());
  esp.no_sending = Some(NetError("Network is unreachable".into()));
  for n in 0..6 {
    esp.tun(packet(n));
  }
  esp.actions.clear();
  esp.no_sending = None;
  let due = esp.core.poll_deadline().unwrap();
  assert_eq!(due.since(esp.now), Duration::from_secs(10));
  assert_eq!(esp.count("Failed to send ESP packet: Network is unreachable"), 6);
  let EspCounts {
    sent,
    probes,
    send_errors,
    ..
  } = esp.core.counters().esp;
  assert_eq!((sent, probes, send_errors), (3, 3, 6));

  esp.secs(1);
  esp.tun(packet(9));
  esp.actions.clear();
  esp.secs(9);
  assert_eq!(esp.actions.len(), 1, "a probe");
  assert!(esp.is_up());
}

#[test]
fn a_probe_that_did_not_leave_is_repeated_and_not_counted() {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.no_sending = Some(NetError("Network is unreachable".into()));
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  rig.configure(conn, &getconfig_with_keys(1));
  assert_eq!(rig.count("Failed to send ESP probe"), 3);
  assert_eq!(
    rig.last_error(),
    Some("No MTU received. Calculated 1326 for ESP tunnel")
  );
  let counts = rig.core.counters().esp;
  assert_eq!((counts.sent, counts.probes, counts.send_errors), (0, 0, 3));
  rig.no_sending = None;
  let mut esp = Esp::new(rig, CBC);
  esp.opens();
  esp.actions.clear();
  esp.pass(Duration::from_millis(999));
  esp.quiet();
  esp.pass(Duration::from_millis(1));
  assert_eq!(esp.probes(), [3]);
  esp.answer();
  assert!(esp.is_up());
}

#[test]
fn a_socket_that_does_not_open_is_tried_again_by_the_next_probe() {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.no_socket = Some(NetError("Too many open files".into()));
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  rig.configure(conn, &getconfig_with_keys(1));
  let mut esp = Esp::new(rig, CBC);
  esp.opens();
  esp.quiet();
  assert_eq!(esp.count("Connect UDP socket: Too many open files"), 1);
  esp.secs(1);
  esp.opens();
  esp.quiet();
  let expected = EspCounts {
    send_errors: 4,
    ..EspCounts::default()
  };
  assert_eq!(esp.core.counters().esp, expected);
  esp.no_socket = None;
  esp.secs(1);
  esp.opens();
  assert_eq!(esp.probes(), [4]);
  esp.answer();
  esp.closes(conn);
  assert!(esp.is_up());
  assert_eq!(esp.count("Connect UDP socket: Too many open files"), 2);
}

/// The driver tells it at once; one that does not finds a core that goes on.
#[test]
fn a_late_word_that_the_socket_did_not_open_costs_a_socket() {
  let mut esp = Esp::up(config());
  esp.secs(2);
  let socket = esp.socket;
  let error = NetError("Too many open files".into());
  esp.input(Input::UdpOpenFailed { socket, error });
  esp.opens();
  assert_eq!(esp.probes(), [3]);
  esp.answer();
  assert!(esp.is_up());
}

#[test]
fn without_a_socket_the_tunnel_falls_back_to_tls_in_time() {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.no_socket = Some(NetError("Too many open files".into()));
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  rig.configure(conn, &getconfig_with_keys(1));
  rig.pass(Duration::from_millis(4_999));
  assert!(!rig.logged(FALLBACK));
  rig.pass(Duration::from_millis(1));
  rig.actions.retain(|action| !matches!(action, Action::OpenUdp { .. }));
  rig.request(conn, TUNNEL);
  rig.data(conn, "START_TUNNEL");
  assert!(rig.is_running());
}

/// ESP up, then a pause at `at` milliseconds, with what the gateway hears of
/// it before.
fn paused(config: CoreConfig, at: u64, before: impl FnOnce(&mut Esp)) -> Esp {
  let mut esp = Esp::up(config);
  before(&mut esp);
  let left = Duration::from_millis(at).saturating_sub(esp.now.since(Time::from_secs(1000)));
  esp.pass(left);
  esp.actions.clear();
  esp.input(Input::Pause);
  assert_eq!(esp.reconnected(), 1);
  assert!(esp.since("CloseUdp").len() >= 4, "{:?}", esp.since("CloseUdp"));
  esp
}

#[test]
fn a_connection_from_before_the_tunnel_ends_with_esp_and_after_a_pause() {
  let mut esp = Esp::up(config());
  esp.ends_an_earlier_one();
  esp.tun(packet(1));
  assert_eq!(esp.sent(), [packet(1)]);

  let mut esp = paused(config(), 3_000, |_| {});
  esp.closes_udp();
  esp.opens();
  assert_eq!(esp.probes(), [3]);
  esp.closes_udp();
  let conn = esp.falls_back();
  esp.ends_an_earlier_one();
  esp.data(conn, "START_TUNNEL");
  esp.ends_an_earlier_one();
}

#[test]
fn a_pause_keeps_the_probe_count_and_last_tx() {
  // Quiet: a repeat, for which nobody waits.
  let mut esp = paused(config(), 3_000, |_| {});
  esp.closes_udp();
  esp.opens();
  assert_eq!(esp.probes(), [3]);
  esp.closes_udp();
  let conn = esp.falls_back();
  esp.data(conn, "START_TUNNEL");
  assert!(esp.is_running());
  assert!(esp.retired().contains("(pause)"), "{}", esp.retired());

  // ESP carried a packet in the last second: a new attempt.
  let mut esp = paused(config(), 3_000, |esp| {
    esp.pass(Duration::from_millis(2_001));
    esp.tun(packet(1));
  });
  esp.closes_udp();
  esp.opens();
  assert_eq!(esp.probes(), [1]);
  esp.quiet();
  esp.pass(Duration::from_millis(50));
  esp.answer();
  assert!(esp.is_up());
  esp.quiet();
  assert_eq!(esp.reconnected(), 1, "ESP does not make it a second one");

  // So it is after probes that used up the repeats.
  let mut esp = paused(dpd(3), 6_000, |_| {});
  esp.closes_udp();
  esp.opens();
  assert_eq!(esp.probes(), [1]);
  esp.quiet();
  // The attempt has its 5 s.
  esp.pass(Duration::from_millis(4_999));
  assert_eq!(esp.probes(), [2, 3, 4, 5]);
  esp.quiet();
  esp.pass(Duration::from_millis(1));
  assert_eq!(esp.probes(), [6]);
  esp.closes_udp();
  esp.falls_back();
}

/// The probe goes out in the step of the fallback, so the keys are retired
/// before the driver tries to send it.
#[test]
fn the_line_of_retired_keys_knows_a_last_probe_that_did_not_leave() {
  type Fault = fn(&mut Rig, Option<NetError>);
  let unreachable = || Some(NetError("Network is unreachable".into()));
  let cases: [(&str, Fault); 3] = [
    ("it left", |_, _| {}),
    ("not sent", |rig, error| rig.no_sending = error),
    ("no socket", |rig, error| rig.no_socket = error),
  ];
  for (name, fail) in cases {
    let mut esp = Esp::up(config());
    esp.secs(3);
    fail(&mut esp, unreachable());
    esp.input(Input::Pause);
    assert!(esp.logged(FALLBACK), "{name}");
    let left = u64::from(name == "it left");
    let expected = EspCounts {
      received: 1,
      sent: 3 + left,
      probes: 3 + left,
      answers: 1,
      send_errors: 1 - left,
      ..EspCounts::default()
    };
    assert_eq!(esp.core.counters().esp, expected, "{name}");
    let retired = esp.retired();
    let out = format!("(pause): in 1, out {0}, probes 1/{0} answered;", 3 + left);
    let errors = format!("0 malformed; {} send errors, 0 receive errors", 1 - left);
    assert!(
      retired.contains(&out) && retired.ends_with(&errors),
      "{name}: {retired}"
    );
  }
}

#[test]
fn the_line_of_retired_keys_knows_a_last_packet_that_did_not_leave() {
  let mut esp = Esp::up(config());
  let Plane::Esp(association) = &mut esp.core.plane else {
    panic!("no ESP");
  };
  association.outbound().set_next_seq(sa::SEQ_END - 1);
  esp.no_sending = Some(NetError("Network is unreachable".into()));
  esp.tun(packet(1));
  assert!(matches!(esp.next(), Action::SendUdp { .. }));
  esp.closes_udp();
  esp.falls_back();
  let counts = esp.core.counters().esp;
  assert_eq!((counts.sent, counts.probes, counts.send_errors), (3, 3, 1));
  let retired = esp.retired();
  assert!(
    retired.contains("(sequence numbers used up): in 1, out 3, probes 1/3") && retired.contains("; 1 send errors"),
    "{retired}"
  );
}

#[test]
fn a_pause_is_told_before_what_follows_it() {
  let esp = paused(config(), 3_000, |_| {});
  let told = esp.since("CloseUdp");
  // The second socket closes for the fallback.
  let first = esp
    .order
    .iter()
    .rposition(|action| action == "Caller paused the connection")
    .unwrap();
  assert_eq!(
    esp.order[first - 2..first + 7],
    [
      "CloseUdp",
      "Transport(Negotiating)",
      "Caller paused the connection",
      "Resuming after a pause; reconnecting",
      "Reconnected",
      "Send ESP probes",
      "OpenUdp",
      "SendUdp",
      FALLBACK
    ]
  );
  assert!(told[1].starts_with("ESP keys "));
  assert_eq!(told[2..], ["Connecting to HTTPS tunnel endpoint ...", "Connect"]);
}

#[test]
fn a_probe_on_a_tunnel_that_is_up_or_a_packet_that_did_not_leave_keeps_last_tx() {
  type Before<'a> = &'a dyn Fn(&mut Esp);
  // What the second before the pause has.
  let dpd_probe = |esp: &mut Esp| {
    esp.pass(Duration::from_millis(3_500));
    assert_eq!(esp.probes(), [3]);
  };
  let unsent = |esp: &mut Esp| {
    dpd_probe(esp);
    esp.no_sending = Some(NetError("Network is unreachable".into()));
    esp.tun(packet(1));
    esp.no_sending = None;
  };
  let health_probe = |esp: &mut Esp| {
    for n in 0..5 {
      esp.tun(packet(n));
    }
    assert_eq!(esp.sent().len(), 5);
    esp.pass(Duration::from_millis(1_999));
    esp.quiet();
    esp.pass(Duration::from_millis(1));
    assert_eq!(esp.probes(), [3], "the window is over");
  };
  let cases: [(CoreConfig, u64, Before); 3] = [
    (dpd(3), 3_500, &dpd_probe),
    (dpd(3), 3_500, &unsent),
    (config(), 2_500, &health_probe),
  ];
  for (config, at, before) in cases {
    let mut esp = paused(config, at, before);
    esp.closes_udp();
    esp.opens();
    assert_eq!(esp.probes(), [4], "a repeat, for which nobody waits");
    esp.closes_udp();
    esp.falls_back();
  }
}

#[test]
fn a_packet_left_when_the_driver_took_it() {
  let mut esp = Esp::up(config());
  esp.pass(Duration::from_millis(1_500));
  esp.handle(Input::Tun(Packet::new(&packet(1))));
  assert!(matches!(esp.core.poll_action(), Some(Action::SendUdp { .. })));
  // The driver tells more before it asks for the next action.
  esp.pass(Duration::from_millis(500));
  esp.handle(Input::Pause);
  esp.input(Input::Tick);
  esp.closes_udp();
  esp.opens();
  esp.actions.truncate(1);
  let Action::SendUdp { datagram, .. } = esp.next() else {
    panic!("no probe");
  };
  let probe = esp.inbound.open(datagram).unwrap().packet;
  assert_eq!(probe.data()[26..28], [0, 1], "a new attempt, as less than a second ago");
}

#[test]
fn a_udp_receive_error_falls_back_without_counting_a_failure() {
  let mut esp = Esp::up(config());
  esp.secs(6);
  esp.quiet();
  esp.tun(packet(1));
  esp.actions.clear();
  esp.error();
  esp.closes_udp();
  let conn = esp.falls_back();
  esp.data(conn, "START_TUNNEL");
  esp.quiet();
  assert!(esp.is_running());
  assert_eq!(esp.count("ESP receive error: Connection refused"), 1);
  assert!(
    !esp
      .texts()
      .iter()
      .any(|text| text.starts_with("ESP carried the tunnel"))
  );
  assert!(esp.retired().contains("(receive error)") && esp.retired().ends_with("1 receive errors"));
  assert_eq!(esp.elapsed(), 6.0);
}

/// An answer brings ESP up on the socket after the first one, on which nothing
/// that is still under way counts.
fn comes_up_on_another_socket(esp: &mut Esp) {
  let datagram = esp.answer_datagram();
  let socket = UdpGen(1);
  assert_ne!(esp.socket, socket);
  esp.input(Input::Udp { socket, datagram });
  let error = NetError("Connection refused".into());
  esp.input(Input::UdpError { socket, error });
  esp.quiet();
  assert!(!esp.is_up());
  esp.answer();
  assert!(esp.is_up());
  assert!(!esp.logged(FALLBACK));
  esp.input(Input::Cancel);
  let retired = esp.retired();
  assert!(
    retired.contains("(the end of the session)"),
    "the error is over: {retired}"
  );
}

#[test]
fn a_udp_receive_error_within_5_s_leaves_esp_its_time() {
  let mut esp = Esp::up(config());
  esp.secs(2);
  esp.error();
  esp.closes_udp();
  esp.quiet();
  assert_eq!(esp.core.transport(), Some(Transport::Negotiating));
  // The next deadline is that of the fallback.
  let due = esp.core.poll_deadline().unwrap();
  assert_eq!(due.since(Time::from_secs(1000)), Duration::from_secs(5));
  esp.secs(1);
  esp.quiet();
  esp.input(Input::Tick);
  esp.opens();
  assert_eq!(esp.probes(), [3]);
  comes_up_on_another_socket(&mut esp);
}

#[test]
fn before_the_device_is_up_the_probes_go_on_a_second_after_a_receive_error() {
  let (mut esp, conn) = Esp::probing(config());
  esp.pass(Duration::from_millis(1_300));
  assert_eq!(esp.probes(), [3]);
  esp.error();
  esp.closes_udp();
  esp.pass(Duration::from_millis(999));
  esp.quiet();
  esp.pass(Duration::from_millis(1));
  esp.opens();
  assert_eq!(esp.probes(), [4]);
  esp.quiet();
  comes_up_on_another_socket(&mut esp);
  esp.closes(conn);

  // An input in between is a step too.
  let (mut esp, _) = Esp::probing(config());
  esp.pass(Duration::from_millis(990));
  esp.error();
  esp.closes_udp();
  esp.pass(Duration::from_millis(5));
  esp.input(Input::Tick);
  esp.quiet();
  esp.pass(Duration::from_millis(5));
  esp.opens();
  assert_eq!(esp.probes(), [3], "a second after the first ones");
}

#[test]
fn a_port_that_stays_closed_gets_four_more_probes_before_tls() {
  let (mut esp, conn) = Esp::probing(config());
  for seq in 3..=6 {
    esp.pass(Duration::from_millis(10));
    esp.error();
    esp.closes_udp();
    esp.pass(Duration::from_millis(999));
    esp.quiet();
    esp.pass(Duration::from_millis(1));
    esp.opens();
    assert_eq!(esp.probes(), [seq]);
  }
  esp.error();
  esp.closes_udp();
  assert_eq!(esp.elapsed(), 4.04);
  esp.pass(Duration::from_millis(959));
  esp.quiet();
  esp.pass(Duration::from_millis(1));
  assert!(esp.logged(FALLBACK));
  esp.request(conn, TUNNEL);
  esp.data(conn, "START_TUNNEL");
  assert!(esp.is_running());
  assert!(esp.retired().contains("retired after 5 s (no probe answered)"));
  assert!(esp.retired().ends_with("5 receive errors"), "{}", esp.retired());
}

#[test]
fn a_probe_waits_a_second_after_a_packet() {
  // Without it the next probe is due 1 s after the first ones.
  for (with_packet, wait) in [(false, 0), (true, 400)] {
    let mut esp = Esp::up(config());
    esp.pass(Duration::from_millis(900));
    if with_packet {
      esp.tun(packet(1));
      esp.actions.clear();
    }
    esp.pass(Duration::from_millis(600));
    esp.error();
    esp.closes_udp();
    esp.input(Input::Tick);
    if with_packet {
      esp.quiet();
      esp.pass(Duration::from_millis(wait - 1));
      esp.quiet();
      esp.pass(Duration::from_millis(1));
    }
    esp.opens();
    assert_eq!(esp.probes(), [3]);
  }
}

#[test]
fn new_keys_restart_the_bring_up_probe_count() {
  let mut esp = Esp::up(dpd(3));
  esp.pass(Duration::from_millis(6_001));
  assert_eq!(esp.probes(), [3, 4, 5, 6]);
  esp.closes_udp();
  let conn = esp.falls_back();
  esp.data(conn, "START_TUNNEL");
  esp.closed_by_gateway(conn);
  esp.closes(conn);
  esp.runs(ScriptReason::AttemptReconnect);
  let conn = esp.open(FIRST);
  esp.configure(conn, &getconfig_with_keys(2));
  esp.runs(ScriptReason::Reconnect);
  esp.takes_keys(2);
  esp.opens();
  assert_eq!(esp.probes(), [0, 1, 2]);
  esp.secs(4);
  assert_eq!(esp.probes(), [3, 4, 5, 6], "each repeat of the new keys");
  // Nothing of the old keys counts.
  let (mut old, _) = gateway_side(CBC, 1);
  let stray = old
    .seal(Packet::new(&[0x45; 40]), Some(4), &mut CountingRng(3), &mut Vec::new())
    .unwrap();
  esp.datagram(stray);
  esp.quiet();
  esp.answer();
  esp.closes(conn);
  assert!(esp.is_up());
  assert_eq!(esp.reconnected(), 1);

  let counts = esp.core.counters().esp;
  assert_eq!(
    counts,
    EspCounts {
      received: 2,
      sent: 14,
      probes: 14,
      answers: 2,
      unknown_spi: 1,
      ..EspCounts::default()
    },
    "of both configurations"
  );
  assert!(esp.retired().contains("0x00001001/0x00002001"));
  esp.input(Input::Cancel);
  assert!(esp.retired().starts_with(
    "ESP keys 0x00001002/0x00002002 retired after 4 s (the end of the session): in 1, out 7, probes 1/7 answered; \
     dropped 1 with an unknown SPI (last 0x00002001)"
  ));
  assert_eq!(esp.core.counters().esp, counts);
}

#[test]
fn what_the_client_drops_is_counted_and_changes_nothing() {
  let (mut esp, conn) = Esp::probing(config());
  let answer = esp.answer_datagram();
  let mut forged = answer.to_vec();
  forged[30] ^= 1;
  let mut stranger = answer.to_vec();
  stranger[0] ^= 1;
  for datagram in [&forged[..], &stranger, &answer.data()[..20], &[]] {
    esp.datagram(Packet::new(datagram));
    esp.quiet();
  }
  assert_eq!(esp.core.transport(), Some(Transport::Negotiating));
  esp.datagram(answer.clone());
  esp.closes(conn);
  esp.bring_up_device();
  esp.datagram(answer);
  let lines = esp.lines.len();
  for next_header in [99, 99, 6] {
    let unknown = esp.seal(&[0x45; 40], next_header);
    esp.datagram(unknown);
    esp.quiet();
  }
  let line = Line::error("Received ESP packet of 48 bytes with unrecognised payload type 63");
  assert_eq!(esp.lines[lines..], [line], "the first one's");
  let counts = esp.core.counters().esp;
  assert_eq!(
    (counts.received, counts.answers, counts.unknown_spi, counts.forged),
    (1, 1, 1, 1)
  );
  assert_eq!((counts.stale, counts.malformed), (1, 3));
  assert!(esp.is_up());
  // Another kind has a line of its own.
  let payload = [&[0x45; 40][..], &[9; 6], &[6, 4]].concat();
  let seq = esp.outbound.next_seq() as u32 + 1;
  let padded = esp.outbound.seal_payload(Packet::new(&payload), seq, &[7; 16]);
  esp.datagram(padded.unwrap());
  assert_eq!(esp.count("Invalid padding bytes in ESP"), 1);
  esp.receives(60);
  assert_eq!(esp.written(), [60]);
}

#[test]
fn packets_over_esp_wait_until_the_connect_script_is_done() {
  let (mut esp, conn) = Esp::probing(config());
  // Without a device to come, the packet has nowhere to go.
  esp.receives(50);
  esp.answer();
  esp.closes(conn);
  let script = esp.script(ScriptReason::PreInit);
  esp.receives(100);
  esp.script_done(script);
  assert_eq!(esp.next(), Action::CreateTun);
  esp.receives(200);
  esp.input(Input::TunUp { name: DEVICE.into() });
  let script = esp.script(ScriptReason::Connect);
  esp.receives(300);
  esp.quiet();
  assert_eq!(esp.core.counters().rx_packets, 0);
  esp.script_done(script);
  assert_eq!(esp.written(), [100, 200, 300]);
  esp.receives(400);
  assert_eq!(esp.written(), [400]);
}

#[test]
fn a_flood_over_esp_before_the_device_is_up_stays_in_the_socket() {
  for len in [1400, 1] {
    let (mut esp, conn) = Esp::probing(config());
    esp.answer();
    esp.closes(conn);
    esp.runs(ScriptReason::PreInit);
    assert_eq!(esp.next(), Action::CreateTun);
    esp.input(Input::TunUp { name: DEVICE.into() });
    let script = esp.script(ScriptReason::Connect);
    let mut count = 0;
    while esp.core.accepts_data() {
      esp.receives(len);
      count += 1;
      assert!(count * (len + 105) < 80 * 1024, "{count} packets of {len} and no end");
    }
    // Nobody hears the gateway now, so it is neither asked nor dead.
    esp.secs(100);
    esp.quiet();
    assert!(!esp.logged(DEAD));

    esp.script_done(script);
    assert!(esp.core.accepts_data());
    assert_eq!(esp.written().len(), count, "of {len} bytes");
    assert!(esp.is_up());
    // The timers go on from here.
    esp.secs(20);
    assert_eq!(esp.probes().len(), 3);
    esp.pass(Duration::from_millis(1));
    assert!(esp.logged(DEAD));
  }
}

#[test]
fn a_device_that_is_long_in_coming_does_not_make_the_gateway_dead() {
  let (mut esp, conn) = Esp::probing(config());
  esp.answer();
  esp.closes(conn);
  esp.runs(ScriptReason::PreInit);
  assert_eq!(esp.next(), Action::CreateTun);
  // The driver waits for the device, so it tells the core no time either.
  esp.now = esp.now.after(Duration::from_secs(60));
  esp.input(Input::TunUp { name: DEVICE.into() });
  esp.runs(ScriptReason::Connect);
  assert!(!esp.logged(DEAD));
  assert!(esp.is_up());
  // The timers go on from here.
  esp.secs(20);
  assert_eq!(esp.probes().len(), 3);
  esp.pass(Duration::from_millis(1));
  assert!(esp.logged(DEAD));
}

#[test]
fn a_pause_while_the_device_comes_up_keeps_what_waits_for_it() {
  let (mut esp, conn) = Esp::probing(config());
  esp.answer();
  esp.closes(conn);
  esp.runs(ScriptReason::PreInit);
  assert_eq!(esp.next(), Action::CreateTun);
  esp.input(Input::TunUp { name: DEVICE.into() });
  let script = esp.script(ScriptReason::Connect);
  let mut count = 0;
  while esp.core.accepts_data() {
    esp.receives(1400);
    count += 1;
  }
  esp.input(Input::Pause);
  esp.closes_udp();
  esp.secs(100);
  esp.quiet();
  esp.script_done(script);
  assert!(matches!(esp.next(), Action::WriteTun(_)));
  esp.actions.drain(..count - 1);
  esp.opens();
  assert_eq!(esp.probes(), [3], "for which TLS does not wait");
  esp.closes_udp();
  esp.falls_back();
}

/// The engine asks for no compression, so next header 5 is an unknown type
/// like any other: as if nothing had come, but for its count and one line.
#[test]
fn a_packet_labelled_as_compressed_is_of_an_unknown_type() {
  for (label, up) in [(4, true), (5, false), (99, false)] {
    let (mut esp, _) = Esp::probing(config());
    let answer = esp.answer_labelled(label);
    esp.datagram(answer);
    assert_eq!(esp.is_up(), up, "an answer under {label}");
  }

  // The gateway answered a probe before, and now sends under `label` alone.
  let run = |label: Option<u8>| {
    let mut esp = Esp::up(config());
    esp.stays_up(1);
    for n in 0..6 {
      esp.tun(packet(n));
    }
    for _ in 0..20 {
      esp.secs(1);
      if let Some(label) = label {
        let datagram = esp.seal(&[0x45; 40], label);
        esp.datagram(datagram);
      }
    }
    esp.pass(Duration::from_millis(1));
    esp
  };
  let silent = run(None);
  assert_eq!((silent.count(DEAD), silent.count(LOSSY)), (1, 0));
  let heard = run(Some(4));
  assert_eq!((heard.count(DEAD), heard.count(LOSSY)), (0, 1));
  for label in [5, 99] {
    let esp = run(Some(label));
    assert_eq!((esp.count(DEAD), esp.count(LOSSY)), (1, 0), "{label}");
    assert_eq!(esp.actions, silent.actions, "{label}");
    let line = format!("Received ESP packet of 48 bytes with unrecognised payload type {label:02x}");
    assert_eq!(esp.count(&line), 1);
    let counts = EspCounts {
      malformed: 20,
      ..silent.core.counters().esp
    };
    assert_eq!(esp.core.counters().esp, counts, "{label}");
  }
}

/// Gives the bytes of `left` calls, then fails.
struct Failing {
  left: u32,
}

impl Rng for Failing {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    self.left = self.left.checked_sub(1).ok_or(RngError)?;
    out.fill(7);
    Ok(())
  }
}

#[test]
fn keys_without_an_iv_mean_tls_for_the_session() {
  let mut rig = Rig::with_rng(config(), Failing { left: 0 });
  rig.start(&[FIRST]);
  let mut conn = rig.open(FIRST);
  for n in 1..=2 {
    rig.configure(conn, &getconfig_with_keys(n));
    rig.request(conn, TUNNEL);
    rig.data(conn, "START_TUNNEL");
    if n == 1 {
      rig.bring_up_device();
      assert!(rig.is_running());
      rig.closed_by_gateway(conn);
      rig.closes(conn);
      rig.runs(ScriptReason::AttemptReconnect);
      conn = rig.open(FIRST);
    }
  }
  assert!(rig.is_running());
  assert_eq!(rig.count("Failed to generate initial IV for ESP"), 1);
  assert_eq!(rig.count("Failed to setup ESP keys."), 1);
  assert_eq!(rig.transports(), [Transport::Tls]);
}

#[test]
fn a_packet_without_an_iv_is_dropped_and_not_counted() {
  let mut rig = Rig::with_rng(config(), Failing { left: 3 });
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  rig.configure(conn, &with_ipsec(&getconfig("10.0.0.2"), GCM, 1));
  let mut esp = Esp::new(rig, GCM);
  esp.opens();
  assert_eq!(esp.probes(), [0, 1, 2]);
  esp.answer();
  esp.closes(conn);
  esp.bring_up_device();
  esp.tun(packet(1));
  esp.quiet();
  assert_eq!(esp.count("Failed to generate ESP GCM IV"), 1);
  assert_eq!(esp.core.counters().esp.sent, 3);
  assert!(esp.is_up());
}

#[test]
fn a_main_connection_that_the_gateway_closes_is_replaced_for_the_fallback() {
  let (mut esp, conn) = Esp::probing(config());
  esp.secs(1);
  esp.actions.clear();
  esp.closed_by_gateway(conn);
  esp.closes(conn);
  esp.quiet();
  esp.secs(4);
  esp.probes();
  esp.closes_udp();
  let conn = esp.falls_back();
  esp.data(conn, "START_TUNNEL");
  esp.bring_up_device();
  assert!(esp.is_running());
}

/// The reason stays the last error line, until a request of the reconnect
/// fails too.
#[test]
fn a_fallback_without_a_connection_leaves_the_reason_as_the_last_error_line() {
  let mut esp = Esp::up(config());
  esp.secs(6);
  esp.error();
  esp.closes_udp();
  let conn = esp.connect(FIRST);
  esp.secs(10);
  esp.closes(conn);
  let not_opened = "Failed to open HTTPS connection to gw.example.com";
  let reason = "Failed to reconnect to host gw.example.com: Connection timed out";
  assert_eq!(esp.last_error(), Some(reason));
  assert!(!esp.logged(not_opened));

  esp.runs(ScriptReason::AttemptReconnect);
  let conn = esp.connect(FIRST);
  esp.secs(10);
  esp.closes(conn);
  assert_eq!(esp.last_error(), Some(not_opened));
}

#[test]
fn a_fallback_that_the_gateway_refuses_ends_the_session() {
  let refusals: [(&str, i32); 2] = [
    ("HTTP/1.1 502 Bad Gateway\r\n\r\n", -1),
    ("HTTP/1.1 404 Not Found\r\n\r\n", -22),
  ];
  for (answer, code) in refusals {
    let mut esp = Esp::up(config());
    esp.secs(6);
    esp.error();
    esp.closes_udp();
    let conn = esp.falls_back();
    esp.data(conn, answer);
    esp.closes(conn);
    esp.serve_logout(true);
    assert_eq!(esp.ended().connect_end(), ConnectEnd::Exited(code), "{answer}");
    assert_eq!(esp.reconnected(), 0);
    assert!(esp.logged("Ending the session: GPST connect failed"));
  }
}

#[test]
fn a_cancel_or_a_pause_finds_esp_in_any_state() {
  let up: fn() -> Esp = || {
    let mut esp = Esp::up(config());
    esp.secs(2);
    esp
  };
  let dead: fn() -> Esp = || {
    let mut esp = Esp::up(config());
    esp.secs(2);
    esp.error();
    esp.closes_udp();
    esp
  };
  let falling: fn() -> Esp = || {
    let mut esp = Esp::up(config());
    esp.secs(6);
    esp.error();
    esp.closes_udp();
    esp.falls_back();
    esp
  };
  for (state, reach) in [("up", up), ("dead", dead), ("falling back", falling)] {
    let mut esp = reach();
    let transports = esp.transports();
    esp.input(Input::Cancel);
    let closed = esp.next();
    match state {
      "up" => assert!(matches!(closed, Action::CloseUdp { .. })),
      "falling back" => assert!(matches!(closed, Action::Close { .. })),
      _ => esp.actions.push_front(closed),
    }
    esp.serve_logout(true);
    assert_eq!(esp.ended().connect_end(), ConnectEnd::Cancelled, "{state}");
    assert_eq!(esp.transports(), transports, "{state}: no carrier is news at the end");
    assert_eq!(
      esp.texts().iter().filter(|text| text.starts_with("ESP keys")).count(),
      1,
      "{state}"
    );

    let mut esp = reach();
    esp.input(Input::Pause);
    assert_eq!(esp.reconnected(), 1, "{state}");
    if state == "falling back" {
      assert_eq!(esp.transports().last(), Some(&Transport::Tls), "without ESP");
      // No keys any more: a reconnect.
      let closed = esp.next();
      assert!(matches!(closed, Action::Close { .. }));
      esp.runs(ScriptReason::AttemptReconnect);
      let conn = esp.open(FIRST);
      esp.configure(conn, &getconfig_with_keys(2));
      esp.runs(ScriptReason::Reconnect);
      esp.takes_keys(2);
      esp.opens();
      assert_eq!(esp.probes(), [0, 1, 2]);
      esp.answer();
      assert!(esp.is_up());
    } else {
      esp.actions.retain(|action| matches!(action, Action::Connect { .. }));
      let conn = esp.falls_back();
      esp.data(conn, "START_TUNNEL");
      assert!(esp.is_running(), "{state}");
    }
  }
}
