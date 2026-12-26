use super::*;
use tunnel_types::{ConnectEnd, VpnSessionInfo, VpnSessionWarning};

fn at_the_first_script() -> (Rig, ConnId) {
  let mut rig = Rig::started(config(), &[FIRST]);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  (rig, conn)
}

fn value<'a>(env: &'a [(String, Option<String>)], name: &str) -> Option<&'a str> {
  let (_, value) = env.iter().find(|(key, _)| key == name).expect(name);
  value.as_deref()
}

#[test]
fn the_device_comes_up_between_its_scripts() {
  let mut rig = Rig::started(
    CoreConfig {
      pid: 4711,
      dns_domains: Some("example.com".into()),
      ..config()
    },
    &[FIRST],
  );
  let conn = rig.open(FIRST);
  rig.secs(5);
  rig.serve_setup(conn);
  assert!(!rig.core.accepts_tun());
  let Action::RunScript { task, reason, env } = rig.next() else {
    panic!("no script");
  };
  assert_eq!(reason, ScriptReason::PreInit);
  assert_eq!(value(&env, "TUNDEV"), None);
  assert_eq!(value(&env, "VPNGATEWAY"), Some("192.0.2.10"));
  assert_eq!(value(&env, "VPNPID"), Some("4711"));
  assert_eq!(value(&env, "GP_DNS_DOMAINS"), Some("example.com"));
  rig.quiet();
  rig.script_done(task);
  assert_eq!(rig.next(), Action::CreateTun);
  rig.quiet();
  assert_eq!(rig.events, [Event::Transport(Transport::Tls)]);

  rig.input(Input::TunUp { name: DEVICE.into() });
  assert!(rig.core.accepts_tun());
  let Action::RunScript { task, reason, env } = rig.next() else {
    panic!("no script");
  };
  assert_eq!(reason, ScriptReason::Connect);
  assert_eq!(value(&env, "TUNDEV"), Some(DEVICE));
  let Some(Event::Settings(settings)) = rig.events.get(1) else {
    panic!("{:?}", rig.events);
  };
  assert_eq!(settings.interface, DEVICE);
  assert_eq!(rig.events.len(), 2);

  rig.script_done(task);
  assert_eq!(
    rig.events.get(2),
    Some(&Event::TunnelUp(VpnSessionInfo {
      lifetime_secs: Some(86_400),
      user_expires: Some(1_800_086_405),
      lifetime_warning: Some(VpnSessionWarning {
        prior_secs: 1800,
        message: "Ends soon".into(),
      }),
      tun_iface: Some(DEVICE.into()),
      ipv4: Some("10.0.0.2".into()),
      ipv6: None,
    }))
  );
  rig.quiet();
}

/// The time of the session is the low 32 bits of `<lifetime>`; the end of the
/// login counts from the whole number.
#[test]
fn a_lifetime_out_of_range_gives_no_end_of_the_login() {
  const DAY: u32 = 86_400;
  // The end counts from when the test's gateway answers.
  let rows: [(&str, Option<u32>, Option<u32>); 7] = [
    ("86400", Some(DAY), Some(DAY)),
    ("0", None, Some(0)),
    ("12x", Some(12), Some(12)),
    ("2147483648", None, Some(1 << 31)),
    ("4294967297", Some(1), None),
    ("99999999999999999999", None, None),
    ("-99999999999999999999", None, None),
  ];
  let given = format!("<lifetime>{DAY}</lifetime>");
  for (lifetime, lasts, ends) in rows {
    let mut rig = Rig::started(config(), &[FIRST]);
    let conn = rig.open(FIRST);
    let document = getconfig("10.0.0.2");
    assert!(document.contains(&given));
    let document = document.replace(&given, &format!("<lifetime>{lifetime}</lifetime>"));
    rig.configure(conn, &document);
    rig.request(conn, "/ssl-tunnel-connect.sslvpn");
    rig.data(conn, "START_TUNNEL");
    rig.runs(ScriptReason::PreInit);
    assert_eq!(rig.next(), Action::CreateTun);
    rig.input(Input::TunUp { name: DEVICE.into() });
    rig.runs(ScriptReason::Connect);
    let Some(Event::TunnelUp(info)) = rig.events.last() else {
      panic!("{lifetime}: {:?}", rig.events);
    };
    assert_eq!(info.lifetime_secs, lasts, "{lifetime}");
    let start = 1_800_000_000;
    assert_eq!(info.user_expires, ends.map(|ends| start + ends), "{lifetime}");
  }
}

#[test]
fn a_script_that_fails_is_logged_and_nothing_more() {
  let (mut rig, _) = at_the_first_script();
  let task = rig.script(ScriptReason::PreInit);
  rig.input(Input::ScriptDone {
    task,
    status: ScriptStatus::Exited(1),
  });
  assert_eq!(rig.next(), Action::CreateTun);
  rig.input(Input::TunUp { name: DEVICE.into() });
  let task = rig.script(ScriptReason::Connect);
  rig.input(Input::ScriptDone {
    task,
    status: ScriptStatus::Killed(15),
  });
  let expected = if cfg!(windows) {
    [
      "The setup of the network failed in part (pre-init)",
      "The setup of the network failed in part (connect)",
    ]
  } else {
    [
      "The vpnc-script returned error 1 (pre-init)",
      "The vpnc-script exited abnormally, signal 15 (connect)",
    ]
  };
  for line in expected {
    assert!(rig.logged(line), "{line}");
  }
  assert!(rig.is_running());
  assert!(matches!(rig.events.last(), Some(Event::TunnelUp(_))));
}

#[test]
fn a_script_that_cannot_start_ends_the_attempt_with_a_logout() {
  for reason in [ScriptReason::PreInit, ScriptReason::Connect] {
    let (mut rig, conn) = at_the_first_script();
    if reason == ScriptReason::Connect {
      rig.runs(ScriptReason::PreInit);
      assert_eq!(rig.next(), Action::CreateTun);
      rig.input(Input::TunUp { name: DEVICE.into() });
    }
    let task = rig.script(reason);
    rig.input(Input::ScriptDone {
      task,
      status: ScriptStatus::NotStarted("Permission denied".into()),
    });
    rig.closes(conn);
    rig.serve_logout(reason == ScriptReason::Connect);
    assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(1));
    assert!(!rig.ended().never_up);
    let what = if cfg!(windows) {
      "The network cannot be set up"
    } else {
      "Failed to run the vpnc-script"
    };
    let line = format!("{what} ({}): Permission denied", reason.name());
    assert_eq!(rig.last_error(), Some(line.as_str()));
  }
}

#[test]
fn a_script_that_cannot_start_later_does_not_end_the_session() {
  let (mut rig, conn) = Rig::up(config());
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  let not_started = |rig: &mut Rig, reason| {
    let task = rig.script(reason);
    rig.input(Input::ScriptDone {
      task,
      status: ScriptStatus::NotStarted("Too many open files".into()),
    });
  };
  not_started(&mut rig, ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  not_started(&mut rig, ScriptReason::Reconnect);
  assert!(rig.is_running());
  assert_eq!(rig.reconnected(), 1);

  rig.input(Input::Cancel);
  rig.closes(conn);
  not_started(&mut rig, ScriptReason::Disconnect);
  assert_eq!(rig.gone, Some(ConnectEnd::Cancelled));
  rig.logs_out();
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
}

#[test]
fn a_device_that_cannot_be_created_ends_the_attempt_with_a_logout() {
  let (mut rig, conn) = at_the_first_script();
  rig.runs(ScriptReason::PreInit);
  assert_eq!(rig.next(), Action::CreateTun);
  rig.input(Input::TunFailed {
    error: "Operation not permitted".into(),
  });
  rig.closes(conn);
  rig.serve_logout(false);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(1));
  assert_eq!(
    rig.last_error(),
    Some(if cfg!(windows) {
      "The adapter of the tunnel cannot be opened: Operation not permitted"
    } else {
      "Failed to open the tun device: Operation not permitted"
    })
  );
}

#[test]
fn a_device_that_goes_away_ends_the_attempt_and_is_taken_down() {
  let (mut rig, conn) = Rig::up(config());
  rig.input(Input::TunFailed {
    error: "Transport endpoint is not connected".into(),
  });
  rig.closes(conn);
  rig.serve_logout(true);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(1));
}

#[test]
fn a_program_that_ends_in_the_place_of_the_device_ends_the_attempt() {
  let (mut rig, conn) = Rig::up(config());
  rig.input(Input::TunProgramExited);
  rig.closes(conn);
  rig.serve_logout(true);
  assert_eq!(rig.last_error(), Some("Tunnel script exited"));
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(-32));
}

#[test]
fn a_cancel_waits_for_the_script_that_runs() {
  // During pre-init no device is made; during connect it is taken down.
  for reason in [ScriptReason::PreInit, ScriptReason::Connect] {
    let (mut rig, conn) = at_the_first_script();
    if reason == ScriptReason::Connect {
      rig.runs(ScriptReason::PreInit);
      assert_eq!(rig.next(), Action::CreateTun);
      rig.input(Input::TunUp { name: DEVICE.into() });
    }
    let task = rig.script(reason);
    rig.data(conn, frame(100));
    rig.input(Input::Cancel);
    rig.closes(conn);
    let logout = rig.open(FIRST);
    rig.request(logout, "/ssl-vpn/logout.esp");
    rig.answer(logout, DONE);
    rig.closes(logout);
    rig.quiet();
    assert_eq!(rig.end, None, "the script runs still");
    rig.script_done(task);
    if reason == ScriptReason::Connect {
      rig.runs(ScriptReason::Disconnect);
    }
    rig.quiet();
    assert_eq!(rig.gone.is_some(), reason == ScriptReason::Connect);
    assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
    assert!(!rig.events.iter().any(|event| matches!(event, Event::TunnelUp(_))));
    assert_eq!(rig.core.counters(), Counters::default(), "a packet after the cancel");
  }
}

#[test]
fn a_device_that_comes_up_after_a_cancel_is_left_alone() {
  let (mut rig, conn) = at_the_first_script();
  rig.runs(ScriptReason::PreInit);
  assert_eq!(rig.next(), Action::CreateTun);
  rig.input(Input::Cancel);
  rig.closes(conn);
  rig.input(Input::TunUp { name: DEVICE.into() });
  rig.serve_logout(false);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
}

#[test]
fn a_tunnel_lost_while_the_device_comes_up_keeps_the_scripts_in_order() {
  let (mut rig, conn) = at_the_first_script();
  let task = rig.script(ScriptReason::PreInit);
  rig.data(conn, frame(100));
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.quiet();
  rig.script_done(task);
  assert_eq!(rig.next(), Action::CreateTun);
  rig.quiet();
  rig.input(Input::TunUp { name: DEVICE.into() });
  rig.runs(ScriptReason::Connect);
  assert!(
    matches!(rig.next(), Action::WriteTun(_)),
    "what came before the end of the connection"
  );
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  rig.runs(ScriptReason::Reconnect);
  rig.quiet();
  assert_eq!(rig.reconnected(), 1);
  assert!(rig.is_running());
}
