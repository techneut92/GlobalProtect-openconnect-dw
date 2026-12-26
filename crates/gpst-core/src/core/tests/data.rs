use super::*;

const DEAD: &str = "GPST Dead Peer Detection detected dead peer!";

fn sent(rig: &mut Rig, conn: ConnId) -> Vec<Vec<u8>> {
  let actions = std::mem::take(&mut rig.actions);
  let frames = actions.into_iter().map(|action| match action {
    Action::SendTls { conn: on, data } => {
      assert_eq!(on, conn);
      data.to_vec()
    }
    other => panic!("{other:?}"),
  });
  frames.collect()
}

#[test]
fn packets_go_both_ways_one_record_each_and_are_counted() {
  let (mut rig, conn) = Rig::up(config());
  let packet = Packet::new(&[0x45; 60]);
  rig.input(Input::Tun(packet.clone()));
  assert_eq!(sent(&mut rig, conn), [frame_of(&packet)]);

  // Two and a half frames in one read, then the rest.
  let mut stream = [frame(100), frame(200), frame(300)].concat();
  let rest = stream.split_off(stream.len() - 150);
  rig.data(conn, stream);
  assert_eq!(rig.written(), [100, 200]);
  rig.data(conn, rest);
  assert_eq!(rig.written(), [300]);
  assert_eq!(
    rig.core.counters(),
    Counters {
      tx_packets: 1,
      tx_bytes: 60,
      rx_packets: 3,
      rx_bytes: 600,
      ..Counters::default()
    }
  );
}

fn frame_of(packet: &Packet) -> Vec<u8> {
  gpst::encode(packet.clone()).to_vec()
}

fn with_start_tunnel(rest: &[u8]) -> Vec<u8> {
  [b"START_TUNNEL", rest].concat()
}

/// The tunnel GET of a first setup waits for its answer.
fn at_the_tunnel_get() -> (Rig, ConnId) {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.serve_configuration(conn);
  (rig, conn)
}

/// The connect script runs; its task.
fn at_the_connect_script(rig: &mut Rig) -> TaskId {
  rig.runs(ScriptReason::PreInit);
  assert_eq!(rig.next(), Action::CreateTun);
  rig.input(Input::TunUp { name: DEVICE.into() });
  rig.script(ScriptReason::Connect)
}

#[test]
fn packets_wait_until_the_connect_script_is_done() {
  let (mut rig, conn) = at_the_tunnel_get();
  rig.data(conn, with_start_tunnel(&frame(100)));
  let script = rig.script(ScriptReason::PreInit);
  rig.data(conn, frame(200));
  rig.quiet();
  rig.script_done(script);
  assert_eq!(rig.next(), Action::CreateTun);
  rig.data(conn, frame(300));
  rig.quiet();
  rig.input(Input::TunUp { name: DEVICE.into() });
  let script = rig.script(ScriptReason::Connect);
  rig.data(conn, frame(400));
  rig.quiet();
  assert_eq!(rig.core.counters(), Counters::default());

  rig.script_done(script);
  assert_eq!(rig.written(), [100, 200, 300, 400]);
  assert_eq!(rig.core.counters().rx_packets, 4);
  rig.data(conn, frame(500));
  assert_eq!(rig.written(), [500]);
  assert!(rig.is_running());
}

/// Such a packet has an address that the gateway does not know (design §5.5).
#[test]
fn a_connection_from_before_the_tunnel_ends_and_the_gateway_gets_nothing() {
  let (mut rig, conn) = Rig::up(config());
  for _ in 0..3 {
    rig.ends_an_earlier_one();
  }
  // From the address of the device, what has no answer, and a family of which
  // the device has no address.
  let with = |at: usize, value: u8| {
    let mut packet = EARLIER;
    packet[at] = value;
    Packet::new(&packet)
  };
  let ipv6 = [&[0x60, 0, 0, 0, 0, 20, 6, 64][..], &[0xfd; 32], &EARLIER[20..]].concat();
  for packet in [tcp_from([10, 0, 0, 2]), with(9, 17), with(33, 4), Packet::new(&ipv6)] {
    rig.input(Input::Tun(packet.clone()));
    assert_eq!(sent(&mut rig, conn), [frame_of(&packet)]);
  }
  assert_eq!(rig.core.counters().tx_packets, 4);
}

/// The script can still lead it past the tunnel.
#[test]
fn a_connection_from_before_the_tunnel_ends_only_when_the_connect_script_is_done() {
  let (mut rig, conn) = at_the_tunnel_get();
  rig.data(conn, "START_TUNNEL");
  let script = at_the_connect_script(&mut rig);
  assert!(rig.core.accepts_tun());
  rig.input(Input::Tun(Packet::new(&EARLIER)));
  rig.quiet();
  // What is not of such a connection goes to the gateway.
  let own = tcp_from([10, 0, 0, 2]);
  rig.input(Input::Tun(own.clone()));
  assert_eq!(sent(&mut rig, conn), [frame_of(&own)]);

  rig.script_done(script);
  rig.quiet();
  assert_eq!((rig.core.counters().tx_packets, rig.count(ENDING)), (1, 0));
  rig.ends_an_earlier_one();
}

#[test]
fn a_device_that_is_long_in_coming_does_not_make_the_gateway_dead() {
  let (mut rig, conn) = at_the_tunnel_get();
  rig.data(conn, "START_TUNNEL");
  rig.runs(ScriptReason::PreInit);
  assert_eq!(rig.next(), Action::CreateTun);
  // The driver waits for the device, so it tells the core no time either.
  rig.now = rig.now.after(Duration::from_secs(60));
  rig.input(Input::TunUp { name: DEVICE.into() });
  rig.runs(ScriptReason::Connect);
  assert_eq!(sent(&mut rig, conn), [gpst::KEEPALIVE], "the keepalive that is overdue");
  assert!(!rig.logged(DEAD));
  // The timers go on from here.
  rig.secs(20);
  assert!(!rig.logged(DEAD));
  rig.pass(Duration::from_millis(1));
  assert!(rig.logged(DEAD));
}

#[test]
fn a_frame_that_start_tunnel_cuts_goes_on_in_the_next_read() {
  let frames = [frame(100), frame(200)].concat();
  // In the first frame's header, in its packet, at its end and beyond it.
  for cut in [0, 7, 16, 60, 116, 125, 200] {
    let (first, rest) = frames.split_at(cut);
    let (mut rig, conn) = at_the_tunnel_get();
    rig.data(conn, with_start_tunnel(first));
    let script = at_the_connect_script(&mut rig);
    rig.data(conn, rest);
    rig.script_done(script);
    assert_eq!(rig.written(), [100, 200], "a first setup, cut at {cut}");
    assert!(rig.is_running());

    rig.closed_by_gateway(conn);
    rig.closes(conn);
    rig.runs(ScriptReason::AttemptReconnect);
    let conn = rig.open(FIRST);
    rig.serve_configuration(conn);
    rig.data(conn, with_start_tunnel(first));
    rig.runs(ScriptReason::Reconnect);
    let mut lengths = rig.written();
    rig.data(conn, rest);
    lengths.extend(rig.written());
    assert_eq!(lengths, [100, 200], "a reconnect, cut at {cut}");
    assert!(rig.is_running());
  }
}

#[test]
fn a_flood_before_the_device_is_up_stays_in_the_socket() {
  // Packets of the largest size a tunnel has, and tiny ones, of which the
  // room around them takes the most.
  for len in [1400, 1] {
    let (mut rig, conn) = at_the_tunnel_get();
    rig.data(conn, "START_TUNNEL");
    let script = at_the_connect_script(&mut rig);
    let mut count = 0;
    while rig.core.accepts_data() {
      rig.data(conn, frame(len));
      count += 1;
      assert!(count * (len + 105) < 80 * 1024, "{count} packets of {len} and no end");
    }
    // A read that was under way.
    rig.data(conn, frame(len));
    rig.quiet();

    // Nobody hears the gateway now, so it is neither asked nor dead.
    rig.secs(60);
    rig.quiet();
    assert_eq!(rig.count(DEAD), 0);

    rig.script_done(script);
    assert!(rig.core.accepts_data());
    let done = std::mem::take(&mut rig.actions);
    let (packets, others): (Vec<_>, Vec<_>) = done
      .into_iter()
      .partition(|action| matches!(action, Action::WriteTun(_)));
    assert_eq!(packets.len(), count + 1, "of {len} bytes");
    assert_eq!(others.len(), 1, "the keepalive that is overdue: {others:?}");
    assert!(rig.is_running());

    // The timers go on from here.
    rig.secs(20);
    assert_eq!(rig.count(DEAD), 0);
    assert!(!sent(&mut rig, conn).is_empty(), "no question");
    rig.pass(Duration::from_millis(1));
    assert_eq!(rig.count(DEAD), 1);
  }
}

#[test]
fn a_silent_gateway_is_asked_and_dead_after_two_intervals() {
  let (mut rig, conn) = Rig::up(CoreConfig {
    dpd: Some(3),
    ..config()
  });
  rig.data(conn, frame(100));
  rig.actions.clear();
  rig.pass(Duration::from_millis(6_000));
  let asked = sent(&mut rig, conn);
  assert_eq!(asked, vec![gpst::KEEPALIVE.to_vec(); 4], "at 3, 4, 5 and 6 s");
  assert_eq!(rig.count(DEAD), 0);
  rig.pass(Duration::from_millis(1));
  assert_eq!(rig.count(DEAD), 1);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
}

#[test]
fn answers_and_data_keep_the_tunnel_alive() {
  let (mut rig, conn) = Rig::up(config());
  for round in 0..20 {
    rig.secs(11);
    assert!(!sent(&mut rig, conn).is_empty(), "no question after 10 s of silence");
    if round % 2 == 0 {
      rig.data(conn, gpst::KEEPALIVE.to_vec());
      rig.quiet();
    } else {
      rig.data(conn, frame(100));
      assert_eq!(rig.written(), [100]);
    }
  }
  assert!(rig.is_running());
  assert_eq!(rig.count(DEAD), 0);
}

#[test]
fn an_answer_that_waits_at_the_deadline_still_counts() {
  let (mut rig, conn) = Rig::up(config());
  rig.pass(Duration::from_secs(15));
  // The machine slept: the packet is read long after the peer would be dead.
  rig.now = rig.now.after(Duration::from_secs(100));
  rig.data(conn, frame(100));
  assert_eq!(rig.count(DEAD), 0);
  assert!(rig.is_running());
}

#[test]
fn an_unknown_packet_ends_the_session_with_a_logout() {
  let (mut rig, conn) = Rig::up(config());
  let mut stream = frame(100);
  stream.extend([0xff; 40]);
  stream.extend(frame(100));
  rig.data(conn, stream);
  assert!(matches!(rig.next(), Action::WriteTun(_)), "the frame before it");
  rig.closes(conn);
  rig.serve_logout(true);
  assert_eq!(rig.ended().connect_end(), tunnel_types::ConnectEnd::Exited(-5));
}

#[test]
fn a_reconnect_keeps_32_packets_and_reads_no_more() {
  let (mut rig, conn) = Rig::up(config());
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  let mut kept = Vec::new();
  for n in 0..32_u8 {
    assert!(rig.core.accepts_tun(), "packet {n}");
    // It takes none of the room.
    rig.ends_an_earlier_one();
    let packet = Packet::new(&[0x45, n, 0, 0]);
    kept.push(frame_of(&packet));
    rig.input(Input::Tun(packet));
  }
  assert!(!rig.core.accepts_tun());
  rig.input(Input::Tun(Packet::new(&[0x45, 32])));
  rig.ends_an_earlier_one();

  rig.answer(conn, &getconfig("10.0.0.2"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  let script = rig.script(ScriptReason::Reconnect);
  assert_eq!(sent(&mut rig, conn), kept, "in order, and not the one too many");
  assert!(rig.core.accepts_tun());
  rig.script_done(script);
}

#[test]
fn the_transport_is_reported_once_and_stays_through_a_reconnect() {
  let (mut rig, conn) = Rig::up(config());
  assert_eq!(rig.core.transport(), Some(Transport::Tls));
  rig.closed_by_gateway(conn);
  assert_eq!(rig.core.transport(), Some(Transport::Tls));
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  assert_eq!(rig.core.tunnel_conn(), None);
  rig.serve_setup(conn);
  rig.runs(ScriptReason::Reconnect);
  let reports = rig.events.iter().filter(|event| matches!(event, Event::Transport(_)));
  assert_eq!(reports.count(), 1);
}

#[test]
fn empty_packets_go_nowhere() {
  let (mut rig, _) = Rig::up(config());
  rig.input(Input::Tun(Packet::new(&[])));
  rig.quiet();
  assert_eq!(rig.core.counters(), Counters::default());
}
