use super::*;
use tunnel_types::ConnectEnd;

#[test]
fn a_cancel_closes_the_tunnel_takes_the_device_down_and_logs_out() {
  let (mut rig, conn) = Rig::up(config());
  rig.input(Input::Cancel);
  rig.closes(conn);
  let script = rig.script(ScriptReason::Disconnect);
  let logout = rig.open(FIRST);
  let request = rig.request(logout, "/ssl-vpn/logout.esp");
  assert!(
    request.ends_with(&format!("\r\n\r\n{COOKIE}")),
    "the whole cookie: {request}"
  );
  assert!(!rig.core.accepts_tun());
  rig.input(Input::Tun(Packet::new(&[0x45; 20])));
  rig.quiet();
  assert_eq!(rig.gone, None);
  rig.script_done(script);
  assert_eq!(rig.gone, Some(ConnectEnd::Cancelled), "without the logout");
  assert_eq!(rig.end, None);
  rig.answer(logout, DONE);
  rig.closes(logout);
  rig.quiet();
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
  assert!(rig.logged("Logout successful."));
}

#[test]
fn a_disconnect_script_that_hangs_holds_up_the_end_and_not_the_logout() {
  let (mut rig, conn) = Rig::up(config());
  rig.input(Input::Cancel);
  rig.closes(conn);
  let script = rig.script(ScriptReason::Disconnect);
  let logout = rig.open(FIRST);
  rig.request(logout, "/ssl-vpn/logout.esp");
  rig.answer(logout, DONE);
  rig.closes(logout);
  assert!(rig.logged("Logout successful."));
  rig.secs(3600);
  rig.quiet();
  assert_eq!((&rig.gone, &rig.end), (&None, &None));
  rig.script_done(script);
  assert_eq!(rig.gone, Some(ConnectEnd::Cancelled));
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
}

#[test]
fn the_device_goes_with_the_end_of_the_session() {
  let (mut rig, conn) = Rig::up(config());
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  rig.data(conn, response("403 Forbidden", "", ""));
  rig.closes(conn);
  rig.serve_logout(true);
  assert_eq!(rig.gone, Some(rig.ended().connect_end()));
  assert!(rig.gone.unwrap().session_ended());
}

#[test]
fn a_logout_gets_5_s_with_its_connect_and_its_failure_is_no_cause() {
  let connecting: fn(&mut Rig) -> ConnId = |rig| rig.connect(FIRST);
  let waiting: fn(&mut Rig) -> ConnId = |rig| {
    let conn = rig.connect(FIRST);
    rig.secs(3);
    rig.connected(conn, FIRST);
    rig.request(conn, "/ssl-vpn/logout.esp");
    conn
  };
  for (reach, took) in [(connecting, 5000), (waiting, 2000)] {
    let (mut rig, conn) = Rig::up(config());
    let before = rig.last_error().map(str::to_owned);
    rig.input(Input::Cancel);
    rig.closes(conn);
    rig.runs(ScriptReason::Disconnect);
    let logout = reach(&mut rig);
    rig.pass(Duration::from_millis(took - 1));
    rig.quiet();
    rig.pass(Duration::from_millis(1));
    rig.closes(logout);
    assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
    assert!(rig.logged("Logout failed."));
    assert_eq!(rig.last_error().map(str::to_owned), before);
  }
}

#[test]
fn a_logout_that_the_gateway_refuses_has_failed() {
  for answer in [
    response("200 OK", "", "<response status=\"error\"><error>x</error></response>"),
    response("403 Forbidden", "", ""),
    response("200 OK", "", ""),
  ] {
    let (mut rig, conn) = Rig::up(config());
    rig.input(Input::Cancel);
    rig.closes(conn);
    rig.runs(ScriptReason::Disconnect);
    let logout = rig.open(FIRST);
    rig.request(logout, "/ssl-vpn/logout.esp");
    rig.data(logout, answer);
    rig.closes(logout);
    assert!(rig.logged("Logout failed.") && !rig.logged("Logout successful."));
    assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
  }
}

#[test]
fn a_second_cancel_and_a_pause_do_not_disturb_the_logout() {
  let (mut rig, conn) = Rig::up(config());
  rig.input(Input::Cancel);
  rig.closes(conn);
  rig.input(Input::Cancel);
  rig.input(Input::Pause);
  rig.serve_logout(true);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
  assert_eq!(rig.reconnected(), 0);
}

#[test]
fn a_cancel_during_the_logout_of_a_failure_makes_it_a_cancel() {
  let (mut rig, conn) = Rig::up(config());
  rig.data(conn, [0xff; 40]);
  rig.closes(conn);
  rig.input(Input::Cancel);
  rig.serve_logout(true);
  let end = rig.ended();
  assert_eq!(end.failure, Some(Failure::OutOfReach));
  assert_eq!(end.connect_end(), ConnectEnd::Cancelled);
}

#[test]
fn nothing_comes_after_the_end() {
  let (mut rig, conn) = Rig::up(config());
  rig.input(Input::Cancel);
  rig.closes(conn);
  rig.serve_logout(true);
  let lines = rig.lines.len();
  assert_eq!(rig.core.poll_deadline(), None);
  for input in [
    Input::Tick,
    Input::Cancel,
    Input::Pause,
    Input::Start { unix: 0 },
    Input::Tun(Packet::new(&[0x45; 20])),
    Input::TunFailed { error: "x".into() },
    Input::TunProgramExited,
  ] {
    rig.input(input);
  }
  rig.data(conn, frame(100));
  rig.quiet();
  assert_eq!(rig.lines.len(), lines);
}
