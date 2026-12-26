//! The contract of a tunnel towards its owner.

use std::time::{Duration, Instant};
#[cfg(unix)]
use std::{
  fs,
  sync::{Arc, Mutex},
};

use gp_testgw::{
  Answer, At, ConfigTemplate, Conns, Fault, Gateway, RequestKind, Setup, Suite, certs::HOST, device::ping, icmp::Echo,
};
use gpst::{ConnectEnd, RekeyPolicy, Transport, Tunnel};
use log::Level;

#[cfg(unix)]
use crate::support::Script;
use crate::support::{LONG, Run, Seen, client, idle_wrapper, limits};

fn setup(suite: Option<Suite>) -> Setup {
  suite.map_or_else(Setup::tls_only, Setup::esp).strict()
}

#[test]
fn every_suite_carries_pings_and_ends_with_a_logout() {
  for suite in Suite::ALL.into_iter().map(Some).chain([None]) {
    let gateway = Gateway::start(setup(suite));
    let run = Run::start(&gateway, |_, _| ());
    let info = run.up();
    assert_eq!(info.tun_iface.as_deref(), Some("injected"));
    assert_eq!(info.ipv4.as_deref(), Some("10.0.0.2"));
    let carrier = if suite.is_some() {
      Transport::Esp
    } else {
      Transport::Tls
    };
    run.carries(carrier);

    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("50 answers", || (device.log().answers.len() >= 50).then_some(()));
    let log = device.stop();
    assert_eq!(log.other, 0, "{suite:?}");
    run.wait("the count of them", || {
      let statistics = run.tunnel.statistics().unwrap();
      (statistics.rx_packets >= 50 && statistics.tx_packets >= 50).then_some(())
    });

    let ended = run.disconnect();
    assert!(ended.has(Level::Info, "Logout successful."), "{:#?}", ended.lines);
    assert_eq!(ended.tunnel.statistics(), None);
    assert_eq!(ended.tunnel.transport(), Some(carrier));
    let ups = ended.seen.iter().filter(|seen| matches!(seen, Seen::Up(_)));
    assert_eq!(ups.count(), 1);
    assert_eq!(gateway.records().count(RequestKind::Logout), 1);
  }
}

#[test]
fn the_configuration_is_the_one_of_the_gateway() {
  let gateway = Gateway::start(Setup::tls_only().strict().config(|config| ConfigTemplate {
    dns: vec!["10.0.0.53".into()],
    access_routes: vec!["10.99.0.0/16".into()],
    mtu: Some("1300".into()),
    lifetime: Some("3600".into()),
    ..config
  }));
  let run = Run::start(&gateway, |_, _| ());
  let info = run.up();
  assert_eq!(info.lifetime_secs, Some(3600));
  let configuration = run.tunnel.configuration().unwrap();
  assert_eq!(configuration.interface, "injected");
  assert_eq!(configuration.mtu, Some(1300));
  assert_eq!(configuration.dns, ["10.0.0.53"]);
  assert_eq!(configuration.gateway_ip.as_deref(), Some("127.0.0.1"));
  run.disconnect();
  let requests = gateway.stop().connections.swap_remove(0).requests;
  assert!(requests[0].http.header("Host").unwrap().starts_with(HOST));
}

#[test]
fn a_stop_is_latched_and_contacts_no_gateway() {
  let gateway = Gateway::start(Setup::tls_only());
  let run = Run::start(&gateway, |_, _| ());
  run.up();
  let device = run.device.try_clone().unwrap();
  let ended = run.disconnect();
  let connections = gateway.records().connections.len();
  let again = Run::again(ended.tunnel, device).ended();
  assert_eq!(again.end, ConnectEnd::Cancelled);
  assert_eq!(gateway.records().connections.len(), connections);
}

#[test]
fn each_pause_is_told_before_the_gateway_answers() {
  let silent = Fault::Answer {
    request: RequestKind::Getconfig,
    connections: Conns::Only(1),
    opening_only: false,
    times: None,
    answer: Answer::Silent,
  };
  let gateway = Gateway::start(Setup::tls_only().fault(silent));
  let run = Run::start(&gateway, |_, _| ());
  run.up();
  let configuration = run.tunnel.configuration();
  assert_eq!(
    run.seen()[0],
    Seen::Transport(Transport::Tls),
    "first, before the tunnel is up"
  );
  run.tunnel.pause();
  run.wait("the gateway keeps silent", || {
    gateway.records().connections.get(1)?.silent
  });
  assert_eq!(run.count(&Seen::Reconnected), 1);
  assert_eq!(run.tunnel.configuration(), configuration);
  assert!(run.tunnel.statistics().is_some());
  run.tunnel.pause();
  run.wait_line("Tunnel re-established");
  assert_eq!(run.count(&Seen::Reconnected), 3, "each pause, and the end of it");
  assert_eq!(run.tunnel.configuration(), configuration);
  assert_eq!(gateway.records().connections.len(), 3);
  let ended = run.disconnect();
  // A pause after a stop does nothing.
  ended.tunnel.pause();
  assert_eq!(ended.tunnel.configuration(), configuration);
}

#[test]
fn a_stop_or_a_pause_reaches_every_wait_of_the_first_setup() {
  type Command = fn(&Tunnel);
  for silence in [
    Fault::SilentHandshake {
      connections: Conns::All,
    },
    Fault::silent_at(RequestKind::Getconfig),
    Fault::silent_at(RequestKind::HipCheck),
    Fault::silent_at(RequestKind::TunnelGet),
  ] {
    let paused = "The tunnel was paused before it was up";
    for (command, end, line) in [
      (Tunnel::disconnect as Command, ConnectEnd::Cancelled, None),
      (Tunnel::pause, ConnectEnd::Exited(-libc::EINTR), Some(paused)),
    ] {
      let gateway = Gateway::start(Setup::tls_only().fault(silence.clone()));
      let run = Run::start(&gateway, |_, hooks| {
        hooks.limits = limits(|limits| limits.logout = Duration::from_millis(100));
      });
      run.wait("the gateway keeps silent", || {
        gateway.records().connections.first()?.silent
      });
      let start = Instant::now();
      command(&run.tunnel);
      let ended = run.ended();
      assert_eq!(ended.end, end, "{silence:?}");
      assert!(start.elapsed() < Duration::from_secs(1), "{silence:?}");
      if let Some(line) = line {
        assert_eq!(ended.tunnel.last_error_line().as_deref(), Some(line), "{silence:?}");
      }
      assert_eq!(ended.tunnel.statistics(), None);
    }
  }
}

#[cfg(unix)]
#[test]
fn a_stop_lets_go_of_the_device_while_the_logout_goes_on() {
  const LOGOUT: Duration = Duration::from_secs(2);
  let script = Script::new("echo $reason >>$DIR/reasons");
  let gateway = Gateway::start(Setup::tls_only().fault(Fault::silent_at(RequestKind::Logout)));
  let run = Run::start(&gateway, |spec, hooks| {
    script.beside(&mut spec.network);
    hooks.limits = limits(|limits| limits.logout = LOGOUT);
  });
  run.up();
  let gone = Arc::new(Mutex::new(None));
  let told = Arc::clone(&gone);
  run
    .tunnel
    .set_on_device_gone(move |end| *told.lock().unwrap() = Some((end, Instant::now())));
  let start = Instant::now();
  run.tunnel.disconnect();
  let ended = run.ended();
  let (end, at) = gone.lock().unwrap().expect("nobody told");
  assert_eq!((end, ended.end), (ConnectEnd::Cancelled, ConnectEnd::Cancelled));
  assert_eq!(script.read("reasons").lines().last(), Some("disconnect"));
  assert!(start.elapsed() >= LOGOUT, "the logout ended early");
  assert!(at - start < LOGOUT / 2, "the device waited for the logout");
  assert_eq!(gateway.records().count(RequestKind::Logout), 1);
}

#[test]
fn a_refused_session_ends_the_attempt_for_good() {
  for (from, reconnects) in [(Conns::All, false), (Conns::LATER, true)] {
    let refused = Fault::Answer {
      request: RequestKind::Getconfig,
      connections: from,
      opening_only: false,
      times: None,
      answer: Answer::Status(403),
    };
    let gateway = Gateway::start(Setup::tls_only().fault(refused));
    let run = Run::start(&gateway, |_, _| ());
    if reconnects {
      run.up();
      run.tunnel.pause();
    }
    let ended = run.ended();
    assert_eq!(ended.end, ConnectEnd::Exited(-libc::EPERM));
    assert!(ended.end.session_ended());
    let line = "Cookie is no longer valid, ending session";
    assert_eq!(ended.has(Level::Warn, line), reconnects, "{:#?}", ended.lines);
  }
}

#[test]
fn a_second_attempt_at_the_same_time_is_refused() {
  let gateway = Gateway::start(Setup::tls_only().strict());
  let run = Run::start(&gateway, |_, _| ());
  run.up();
  assert_eq!(run.tunnel.connect(|_| ()), ConnectEnd::Exited(1));
  assert!(run.tunnel.statistics().is_some(), "the first one goes on");
  run.disconnect();
}

#[test]
fn statistics_count_tun_packets_and_bytes() {
  for setup in [Setup::esp(Suite::Aes128CbcSha1), Setup::tls_only()] {
    let gateway = Gateway::start(setup.strict());
    let run = Run::start(&gateway, |spec, _| spec.dpd = 2);
    run.up();
    let zero = run.tunnel.statistics().unwrap();
    assert_eq!((zero.rx_packets, zero.tx_packets), (0, 0), "probes do not count");
    let device = run.ping(&gateway, Duration::from_millis(1));
    run.wait("30 answers", || (device.log().answers.len() >= 30).then_some(()));
    let log = device.stop();
    let size = gp_testgw::device::ping(0).packet().len();
    let sent = log.sent.len() as u64;
    let statistics = run.wait("the last answer", || {
      let statistics = run.tunnel.statistics().unwrap();
      (statistics.rx_packets == sent).then_some(statistics)
    });
    assert_eq!((statistics.tx_packets, statistics.tx_bytes), (sent, sent * size as u64));
    assert_eq!(statistics.rx_bytes, sent * size as u64);
    run.disconnect();
  }
}

/// A packet counts when it is read, whatever becomes of it.
#[test]
fn statistics_count_a_packet_that_never_leaves() {
  const QUEUE: u64 = 32;
  // After the pause nothing carries: no probe is answered, or no getconfig.
  let probes = Fault::ProbesUnanswered {
    from: At::START,
    first_answered: true,
  };
  let getconfig = Fault::Answer {
    request: RequestKind::Getconfig,
    connections: Conns::LATER,
    opening_only: false,
    times: None,
    answer: Answer::Silent,
  };
  for (suite, silent, transport) in [
    (Some(Suite::Aes128Gcm16), probes, Transport::Esp),
    (None, getconfig, Transport::Tls),
  ] {
    let gateway = Gateway::start(setup(suite).fault(silent));
    let run = Run::start(&gateway, |_, _| ());
    run.carries(transport);
    run.tunnel.pause();
    run.wait_line("Resuming after a pause");
    let counted = || {
      let statistics = run.tunnel.statistics().unwrap();
      (statistics.tx_packets, statistics.tx_bytes)
    };
    assert_eq!(counted(), (0, 0));

    run.device.set_write_timeout(Some(LONG)).unwrap();
    for number in 0..QUEUE {
      run.device.send(&ping(number).packet()).unwrap();
    }
    run.wait("the driver reads them", || (counted().0 == QUEUE).then_some(()));
    assert_eq!(counted().1, QUEUE * ping(0).packet().len() as u64);
    run.disconnect();
    assert_eq!(gateway.records().data().count(), 0, "{suite:?}: one has left");
  }
}

#[test]
fn an_empty_packet_from_the_device_hides_none_behind_it() {
  for suite in [Some(Suite::Aes128Gcm16), None] {
    let gateway = Gateway::start(setup(suite));
    let (spec, hooks, device) = client(&gateway, gateway.port());
    device.send(b"").unwrap();
    device.send(&ping(0).packet()).unwrap();
    device.set_read_timeout(Some(LONG)).unwrap();
    let run = Run::of(Tunnel::with_test_hooks(spec, hooks).unwrap(), device);
    // Again once the tunnel is up and the driver has read all there was.
    for number in 0..3 {
      let mut answer = [0; 2048];
      let len = run.device.recv(&mut answer).unwrap();
      assert_eq!(Echo::parse(&answer[..len]), Some(ping(number).reply()));
      let statistics = run.tunnel.statistics().unwrap();
      assert_eq!(statistics.tx_packets, number + 1, "an empty one does not count");
      run.device.send(b"").unwrap();
      run.device.send(&ping(number + 1).packet()).unwrap();
    }
    run.disconnect();
  }
}

/// The most memory this process has had, in KiB.
#[cfg(unix)]
fn most_memory() -> u64 {
  let status = fs::read_to_string("/proc/self/status").unwrap();
  let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:")).unwrap();
  line.trim().trim_end_matches(" kB").parse().unwrap()
}

/// The same, also what it never touched: Windows sets that aside as well.
#[cfg(windows)]
fn most_memory() -> u64 {
  use windows_sys::Win32::System::{
    ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
    Threading::GetCurrentProcess,
  };

  let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
  let mut memory = PROCESS_MEMORY_COUNTERS::default();
  // SAFETY: the handle of this process is always valid, and the call writes no
  // more than `size` bytes.
  let told = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &raw mut memory, size) };
  assert_ne!(told, 0, "{}", std::io::Error::last_os_error());
  memory.PeakPagefileUsage as u64 / 1024
}

#[test]
fn an_mtu_beyond_any_packet_costs_no_memory_and_carries() {
  for (suite, transport) in [(Some(Suite::Aes256CbcSha256), Transport::Esp), (None, Transport::Tls)] {
    let gateway = Gateway::start(setup(suite).config(|config| ConfigTemplate {
      mtu: Some(i32::MAX.to_string()),
      ..config
    }));
    let run = Run::start(&gateway, |_, _| ());
    run.carries(transport);
    run.device.set_read_timeout(Some(LONG)).unwrap();
    // More than the buffers for an MTU of 1500 take.
    for size in [0, 9000] {
      let request = Echo {
        payload: vec![7; size],
        ..ping(0)
      };
      run.device.send(&request.packet()).unwrap();
      let mut answer = vec![0; 1 << 16];
      let len = run.device.recv(&mut answer).unwrap();
      assert_eq!(Echo::parse(&answer[..len]), Some(request.reply()));
    }
    run.disconnect();
  }
  let most = most_memory();
  assert!(most < 1 << 20, "{most} KiB");
}

/// The driver holds 64 KiB for a connection that takes nothing, and leaves
/// the rest to the device.
#[test]
fn a_rekey_during_a_stalled_write_is_prepared_beside_the_tunnel() {
  let setup = Setup::tls_only().config(|config| config.rekey_every(Duration::from_secs(1)));
  let gateway = Gateway::start(setup.fault(Fault::TunnelNotRead {
    at: At::Config(1, Duration::from_millis(50)),
  }));
  let run = Run::start(&gateway, |spec, _| {
    spec.hip = Some(idle_wrapper());
    spec.rekey = RekeyPolicy::Gateway;
  });
  run.up();
  run.device.set_nonblocking(true).unwrap();
  let packet = gp_testgw::icmp::Echo {
    payload: vec![0; 1300],
    ..gp_testgw::device::ping(0)
  };
  let packet = packet.packet();
  let sent = |run: &Run| run.tunnel.statistics().unwrap().tx_packets;
  let (mut last, mut since) = (0, Instant::now());
  run.wait("the driver takes no more", || {
    // More than either of them holds. On Windows a full device takes them too,
    // and drops them.
    for _ in 0..1000 {
      if run.device.send(&packet).is_err() {
        break;
      }
    }
    if sent(&run) != last {
      (last, since) = (sent(&run), Instant::now());
    }
    (last > 0 && since.elapsed() > Duration::from_millis(100)).then_some(())
  });
  assert!(!run.logged("GlobalProtect rekey due"));
  run.wait_line("GlobalProtect rekey due; preparing it beside the tunnel");
  assert_eq!(sent(&run), last, "it still takes no more");
  run.wait_request(&gateway, RequestKind::TunnelGet, 1);
  use RequestKind::{Getconfig, HipCheck, TunnelGet};
  assert_eq!(
    gateway.records().requests_on(1),
    [HipCheck, Getconfig, HipCheck, TunnelGet]
  );
  run.wait_line("Tunnel re-established");
  run.wait("the device's packets go on", || (sent(&run) > last).then_some(()));
  run.disconnect();
}

/// The client asks nobody for a report then, and the tunnel comes up.
#[test]
fn a_report_that_nobody_can_write_is_not_sent_and_the_log_says_so() {
  let gateway = Gateway::start(setup(None).fault(Fault::HipReportNeeded));
  let run = Run::start(&gateway, |_, _| ());
  run.up();
  let ended = run.disconnect();
  let line = "Gateway requested a HIP report, but HIP reporting is not configured. \
              VPN connectivity may be disabled or limited without HIP report submission.";
  assert!(ended.has(Level::Warn, line), "{:#?}", ended.lines);
  let records = gateway.stop();
  assert_eq!(records.count(RequestKind::HipCheck), 1);
  assert_eq!(records.count(RequestKind::HipReport), 0);
}
