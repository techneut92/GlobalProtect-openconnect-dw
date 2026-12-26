use super::*;
use crate::fuzzing::CountingRng;
use tunnel_types::ConnectEnd;

/// Up, then closed by the gateway; the first try has begun.
fn lost(config: CoreConfig) -> Rig {
  let (mut rig, conn) = Rig::up(config);
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  rig
}

/// Lets a try get as far as its getconfig.
fn at_the_getconfig(config: CoreConfig) -> (Rig, ConnId) {
  let mut rig = lost(config);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  (rig, conn)
}

fn refuse_every_try(budget: u64) -> (Rig, Vec<u64>) {
  let mut rig = lost(CoreConfig {
    reconnect_timeout: Duration::from_secs(budget),
    ..config()
  });
  let mut tries = Vec::new();
  loop {
    tries.push(rig.elapsed() as u64);
    rig.refuse(FIRST);
    if rig.logged("Reconnect failed") {
      return (rig, tries);
    }
    rig.quiet();
    while rig.actions.is_empty() {
      rig.secs(1);
    }
    rig.runs(ScriptReason::AttemptReconnect);
  }
}

#[test]
fn reconnects_wait_10_20_and_so_on_up_to_100_s_within_the_budget() {
  let (mut rig, tries) = refuse_every_try(300);
  assert_eq!(tries, [0, 10, 30, 60, 100, 150, 210, 280, 360]);
  assert!(rig.logged("sleep 80s, remaining timeout 20s"));
  rig.serve_logout(true);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(-5));
  assert_eq!(rig.last_error(), Some("Reconnect failed"));

  let (_, tries) = refuse_every_try(1000);
  let waits: Vec<u64> = tries.windows(2).map(|pair| pair[1] - pair[0]).collect();
  assert_eq!(
    waits,
    [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 100, 100, 100, 100, 100],
    "the wait stays at 100 s"
  );
}

#[test]
fn the_time_of_a_try_is_not_taken_from_the_budget() {
  let mut rig = lost(CoreConfig {
    reconnect_timeout: Duration::from_secs(30),
    ..config()
  });
  for (interval, left) in [(10, 30), (20, 20)] {
    let conn = rig.connect(FIRST);
    rig.secs(10);
    rig.closes(conn);
    assert!(rig.logged(&format!("sleep {interval}s, remaining timeout {left}s")));
    rig.secs(interval);
    rig.runs(ScriptReason::AttemptReconnect);
  }
  let conn = rig.connect(FIRST);
  rig.secs(10);
  rig.closes(conn);
  assert_eq!(rig.elapsed(), 60.0);
  rig.serve_logout(true);
}

#[test]
fn a_budget_of_0_means_one_try() {
  let (rig, tries) = refuse_every_try(0);
  assert_eq!(tries, [0]);
  assert_eq!(rig.count("Reconnect failed"), 1);
}

#[test]
fn a_refused_cookie_ends_the_reconnects() {
  let error = |text: &str| format!("<response status=\"error\"><error>{text}</error></response>");
  let prelogin = |text: &str| format!("<prelogin-response><status>Error</status><msg>{text}</msg></prelogin-response>");
  let texts = [
    "Invalid authentication cookie",
    "Portal name not found",
    "Valid client certificate is required",
    "Allow Automatic Restoration of SSL VPN is disabled",
  ];
  let mut answers = vec![
    response("403 Forbidden", "", ""),
    response("200 OK", "", "errors getting SSL/VPN config"),
    response("200 OK", "", &getconfig("10.0.0.3")),
  ];
  for text in texts {
    answers.push(response("200 OK", "", &error(text)));
    answers.push(response("200 OK", "", &prelogin(text)));
  }
  for answer in answers {
    let shown = String::from_utf8_lossy(&answer).into_owned();
    let (mut rig, conn) = at_the_getconfig(config());
    rig.data(conn, answer);
    rig.closes(conn);
    rig.serve_logout(true);
    assert_eq!(rig.ended().failure, Some(Failure::Refused), "{shown}");
    assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(-1));
    assert_eq!(rig.count("Cookie is no longer valid, ending session"), 1);
    assert_eq!(rig.last_error(), Some("Reconnect failed"));
    assert_eq!(rig.elapsed(), 0.0, "a second try");
  }

  let (mut rig, conn) = at_the_getconfig(config());
  rig.answer(conn, &getconfig("10.0.0.2"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n");
  rig.closes(conn);
  rig.serve_logout(true);
  assert_eq!(rig.ended().failure, Some(Failure::Refused));
}

#[test]
fn a_401_or_512_at_a_reconnect_is_tried_again() {
  for status in ["401 Unauthorized", "512 Custom", "500 Internal Server Error"] {
    let (mut rig, conn) = at_the_getconfig(config());
    rig.data(conn, response(status, "", ""));
    rig.quiet();
    assert!(!rig.logged("Cookie is no longer valid, ending session"));
    rig.pass(Duration::from_millis(9_999));
    rig.quiet();
    rig.pass(Duration::from_millis(1));
    rig.runs(ScriptReason::AttemptReconnect);
    // The gateway kept the connection open, and so does the core.
    rig.serve_setup(conn);
    rig.runs(ScriptReason::Reconnect);
    assert!(rig.is_running(), "{status}");
    assert_eq!(rig.reconnected(), 1);
  }
}

#[test]
fn a_connection_the_gateway_closes_during_the_wait_is_replaced() {
  let (mut rig, conn) = at_the_getconfig(config());
  rig.data(conn, response("512 Custom", "", ""));
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.quiet();
  rig.secs(10);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  assert!(rig.is_running());
}

fn pause_restarts(mut rig: Rig, tun_up: bool) {
  let lost = rig.elapsed();
  for wait in [10, 20] {
    rig.refuse(FIRST);
    rig.secs(wait);
    if tun_up {
      rig.runs(ScriptReason::AttemptReconnect);
    }
  }
  rig.refuse(FIRST);
  rig.secs(5);
  rig.quiet();
  rig.input(Input::Pause);
  assert_eq!(
    rig.reconnected(),
    1,
    "gpservice hears of it whether or not the tun is up"
  );
  assert!(rig.logged("Caller paused the connection"));
  assert!(rig.logged("Resuming after a pause; reconnecting"));
  if tun_up {
    rig.runs(ScriptReason::AttemptReconnect);
  }
  assert_eq!(rig.elapsed() - lost, 35.0);
  rig.refuse(FIRST);
  assert_eq!(rig.count("sleep 10s, remaining timeout 300s"), 2, "a fresh budget");
  rig.secs(10);
  if tun_up {
    rig.runs(ScriptReason::AttemptReconnect);
  }
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  if tun_up {
    rig.runs(ScriptReason::Reconnect);
  } else {
    rig.bring_up_device();
  }
  assert_eq!(rig.reconnected(), 1 + usize::from(tun_up));
  assert_eq!(rig.count("Tunnel re-established"), usize::from(tun_up));
  assert!(rig.is_running());
}

#[test]
fn a_pause_during_the_reconnect_loop_restarts_it() {
  pause_restarts(lost(config()), true);
}

/// The first try after a fallback from ESP that the gateway did not answer,
/// before the device was up.
fn lost_without_a_device() -> Rig {
  let mut rig = Rig::with_rng(config(), CountingRng(1));
  rig.start(&[FIRST]);
  let conn = rig.open(FIRST);
  rig.configure(conn, &esp::getconfig_with_keys(1));
  rig.secs(5);
  rig
    .actions
    .retain(|action| matches!(action, Action::SendTls { .. } | Action::Close { .. }));
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.secs(30);
  rig.closes(conn);
  assert_eq!(rig.end, None);
  rig
}

#[test]
fn out_of_reach_means_reconnect_not_the_end() {
  let silent: fn(&mut Rig, ConnId) = |rig, _| rig.secs(30);
  let reset: fn(&mut Rig, ConnId) = |rig, conn| {
    let error = Some(NetError("Connection reset by peer".into()));
    rig.input(Input::TlsClosed { conn, error });
  };
  let cut_off: fn(&mut Rig, ConnId) = |rig, conn| {
    rig.data(conn, "START_");
    rig.closed_by_gateway(conn);
  };
  for lose in [silent, reset, cut_off] {
    let (mut rig, conn) = esp::falling_back();
    lose(&mut rig, conn);
    rig.closes(conn);
    rig.runs(ScriptReason::AttemptReconnect);
    let conn = rig.open(FIRST);
    rig.serve_setup(conn);
    rig.runs(ScriptReason::Reconnect);
    assert!(rig.is_running());
    assert_eq!(rig.reconnected(), 1);
    assert!(!rig.logged("Ending the session: GPST connect failed"));
  }

  // One that closed at once refused.
  let (mut rig, conn) = esp::falling_back();
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.serve_logout(true);
  assert!(rig.logged("Ending the session: GPST connect failed"));
  assert_eq!(rig.reconnected(), 0);
}

#[test]
fn a_pause_during_a_reconnect_without_a_device_restarts_it_too() {
  pause_restarts(lost_without_a_device(), false);
}

#[test]
fn a_device_that_was_not_up_comes_up_with_the_latest_configuration() {
  let mut rig = lost_without_a_device();
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.answer(conn, &getconfig("10.0.0.2").replace("10.99.0.1", "10.98.0.1"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  rig.bring_up_device();
  let dns = rig.events.iter().find_map(|event| match event {
    Event::Settings(settings) => Some(format!("{settings:?}")),
    _ => None,
  });
  assert!(dns.is_some_and(|settings| settings.contains("10.98.0.1")));
}

#[test]
fn a_pause_of_a_running_tunnel_is_a_reconnect() {
  let (mut rig, conn) = Rig::up(config());
  rig.input(Input::Pause);
  rig.closes(conn);
  assert_eq!(rig.reconnected(), 1, "before the gateway answers");
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  rig.runs(ScriptReason::Reconnect);
  assert_eq!(rig.reconnected(), 2);
  assert!(rig.is_running());
}

#[test]
fn two_pauses_run_one_script_at_a_time() {
  let (mut rig, conn) = Rig::up(config());
  rig.input(Input::Pause);
  rig.closes(conn);
  let first = rig.script(ScriptReason::AttemptReconnect);
  rig.input(Input::Pause);
  rig.input(Input::Pause);
  rig.quiet();
  rig.script_done(first);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  rig.runs(ScriptReason::Reconnect);
  rig.quiet();
  assert!(rig.is_running());
}

#[test]
fn a_tls_dead_peer_reconnects() {
  let (mut rig, conn) = Rig::up(config());
  rig.pass(Duration::from_millis(20_001));
  assert!(rig.logged("GPST Dead Peer Detection detected dead peer!"));
  rig.actions.retain(|action| !matches!(action, Action::SendTls { .. }));
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  rig.runs(ScriptReason::Reconnect);
  assert!(rig.is_running());
  assert!(rig.logged("Tunnel re-established"));
}

#[test]
fn a_closed_tunnel_connection_reconnects() {
  for error in [None, Some(NetError("Connection reset by peer".into()))] {
    let (mut rig, conn) = Rig::up(config());
    rig.input(Input::TlsClosed { conn, error });
    rig.closes(conn);
    rig.runs(ScriptReason::AttemptReconnect);
    let conn = rig.open(FIRST);
    rig.serve_setup(conn);
    let script = rig.script(ScriptReason::Reconnect);
    assert_eq!(rig.reconnected(), 0, "the script runs still");
    rig.script_done(script);
    assert_eq!(rig.reconnected(), 1);
    assert!(rig.is_running());
  }
}

#[test]
fn a_cancel_during_the_reconnect_loop_quits_with_a_logout() {
  // While it waits, and during a try.
  let mut waiting = lost(config());
  waiting.refuse(FIRST);
  waiting.secs(3);
  waiting.input(Input::Cancel);
  waiting.serve_logout(true);
  assert_eq!(waiting.ended().connect_end(), ConnectEnd::Cancelled);

  let (mut trying, conn) = at_the_getconfig(config());
  trying.input(Input::Cancel);
  trying.closes(conn);
  trying.serve_logout(true);
  assert_eq!(trying.ended().connect_end(), ConnectEnd::Cancelled);
}

#[test]
fn a_vanished_token_ends_the_reconnects_at_once() {
  let mut rig = lost(config());
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, ConnError::TokenGone);
  rig.runs(ScriptReason::Disconnect);
  let logout = rig.connect(FIRST);
  rig.fail(logout, ConnError::TokenGone);
  assert_eq!(rig.elapsed(), 0.0);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(-19));
}

/// A smart card locks after a few wrong PINs.
#[test]
fn a_refused_pin_ends_the_reconnects_at_once() {
  let refused = || ConnError::PinRefused("Incorrect PIN".into());
  let mut rig = lost(config());
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, refused());
  assert!(rig.logged("Reconnect failed"));
  assert_eq!(rig.last_error(), Some("SSL connection failure: Incorrect PIN"));
  rig.runs(ScriptReason::Disconnect);
  let logout = rig.connect(FIRST);
  rig.fail(logout, refused());
  assert_eq!(rig.elapsed(), 0.0);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(-129));
}

#[test]
fn a_silent_gateway_fails_a_try_after_30_s() {
  let (mut rig, conn) = at_the_getconfig(config());
  rig.pass(Duration::from_millis(29_999));
  rig.quiet();
  rig.pass(Duration::from_millis(1));
  rig.closes(conn);
  rig.quiet();
  assert!(rig.logged("sleep 10s, remaining timeout 300s"));
  assert_eq!(rig.end, None);
}

#[test]
fn a_later_configuration_changes_nothing_on_the_device() {
  let (mut rig, conn) = at_the_getconfig(config());
  rig.answer(conn, &getconfig("10.0.0.2").replace("10.99.0.0/16", "10.98.0.0/16"));
  rig.request(conn, "/ssl-vpn/hipreportcheck.esp");
  rig.answer(conn, NO_HIP);
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  let Action::RunScript { env, .. } = rig.next() else {
    panic!("no script");
  };
  assert!(env.iter().any(|(_, value)| value.as_deref() == Some("10.99.0.0")));
  assert!(!env.iter().any(|(_, value)| value.as_deref() == Some("10.98.0.0")));
  let settings = rig.events.iter().filter(|event| matches!(event, Event::Settings(_)));
  assert_eq!(settings.count(), 1);
}
