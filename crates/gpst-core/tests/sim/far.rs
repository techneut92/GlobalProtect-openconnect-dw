//! A gateway far away: a round trip of 1 s and of 2 s, also with a loss of
//! 2 % each way. No limit of the engine may take the distance for a failure.

use gp_testgw::scenario::Setup;

use super::*;

const NEAR_AND_FAR: [Option<Duration>; 3] = [None, Some(Duration::from_secs(1)), Some(Duration::from_secs(2))];
/// Of 1000.
const LOSS: u64 = 20;
/// The most jitter of a few round trips.
const JITTER: Duration = Duration::from_millis(150);

fn scenario(name: &str, duration: Duration, gateway: Setup) -> Scenario {
  let mut scenario = Scenario::new(name, duration, gateway);
  // The default of the engine.
  scenario.client.dpd = 10;
  scenario
}

fn far(round_trip: Option<Duration>, scenario: Scenario) -> Plan {
  Plan {
    round_trip,
    ..Plan::new(scenario)
  }
}

/// Runs `plan` at some seeds. A lost ping is no fault of the engine here.
fn each(plan: &Plan, seeds: u64, check: impl Fn(&Run)) {
  for seed in 1..=seeds {
    let run = run(plan, seed);
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
    check(&run);
  }
}

/// The disconnect script starts at `at`, whatever becomes of the logout, and
/// the attempt ends with the later of the two.
#[track_caller]
fn down_at_once(run: &Run, at: Duration) -> Duration {
  assert_eq!(run.connect_end(), Some(ConnectEnd::Cancelled), "{run}");
  let (from, gone, reason) = *run.scripts.last().unwrap();
  assert_eq!((from, reason), (at, ScriptReason::Disconnect), "{run}");
  between(gone, at, SCRIPT, run);
  let logged_out = [run.logged("Logout successful."), run.logged("Logout failed.")].concat();
  assert_eq!(logged_out.len(), 1, "{run}");
  assert_eq!(run.ended(), gone.max(logged_out[0]), "{run}");
  logged_out[0]
}

#[test]
fn a_disconnect_gives_the_network_back_at_once() {
  let at = secs(20);
  for round_trip in NEAR_AND_FAR {
    for silent in [false, true] {
      let mut gateway = Setup::default();
      if silent {
        gateway = gateway.fault(Fault::silent_at(RequestKind::Logout));
      }
      let mut scenario = scenario("disconnect", secs(60), gateway);
      scenario.actions = vec![(at, ClientAction::Disconnect)];
      for scenario in both(scenario) {
        each(&far(round_trip, scenario), 20, |run| {
          let logged_out = down_at_once(run, at);
          assert_eq!(run.connects.last().unwrap().0, at, "the logout: {run}");
          // The connection and the handshake take two round trips, and the
          // answer one more.
          if silent || round_trip == Some(secs(2)) {
            assert_eq!(logged_out, at + secs(5), "{run}");
          } else {
            between(logged_out, at + round_trip.unwrap_or_default() * 3, SETUP, run);
          }
          assert_eq!(run.measures.gateway_load.logouts, 1, "{run}");
        });
      }
    }
  }
}

#[test]
fn a_disconnect_waits_for_the_script_that_runs_but_not_for_the_logout() {
  for round_trip in NEAR_AND_FAR {
    let mut scenario = scenario("disconnect", secs(60), Setup::default());
    // While the connect script runs.
    let at = secs(12);
    scenario.actions = vec![(at, ClientAction::Disconnect)];
    let plan = Plan {
      connect_script: secs(20),
      ..far(round_trip, scenario)
    };
    each(&plan, 20, |run| {
      let connected = run.scripts[1];
      assert_eq!(connected.2, ScriptReason::Connect, "{run}");
      assert!(connected.0 < at && connected.1 > at, "{run}");
      down_at_once(run, connected.1);
      assert_eq!(run.connects.last().unwrap().0, at, "the logout: {run}");
    });
  }
}

/// The burst went out at the time it gives, and ESP is up a round trip later.
#[track_caller]
fn esp_after_the_burst(run: &Run, round_trip: Option<Duration>) -> Duration {
  running_after_any(run, &[Negotiating, Esp]);
  let burst = run.logged("Send ESP probes")[0];
  between(run.once(ESP_UP), burst + round_trip.unwrap_or_default(), JITTER, run);
  burst
}

#[track_caller]
fn running_after_any(run: &Run, transports: &[Transport]) {
  assert_eq!(run.end, None, "{run}");
  assert_eq!(run.carriers(), transports, "{run}");
  assert_eq!((run.ups.len(), run.reconnects.len()), (1, 0), "{run}");
}

#[test]
fn esp_comes_up_behind_a_hip_check_of_any_length() {
  for round_trip in NEAR_AND_FAR {
    for wrapper in [0, 2_500, 20_000].map(millis) {
      let scenario = scenario("hip", secs(60), Setup::default().fault(Fault::HipReportNeeded));
      let plan = Plan {
        wrapper,
        ..far(round_trip, scenario)
      };
      each(&plan, 20, |run| {
        let burst = esp_after_the_burst(run, round_trip);
        assert!(burst > wrapper, "{run}");
      });
    }
  }
}

#[test]
fn an_esp_that_stays_out_makes_way_5_s_after_the_burst() {
  for round_trip in NEAR_AND_FAR {
    let gateway = Setup::default().fault(Fault::HipReportNeeded).fault(Fault::EspLoss {
      from: At::START,
      rate: 1.0,
      bad_spi: None,
    });
    let plan = Plan {
      wrapper: millis(2_500),
      ..far(round_trip, scenario("blocked", secs(60), gateway))
    };
    each(&plan, 20, |run| {
      running_after_any(run, &[Negotiating, Tls]);
      let burst = run.logged("Send ESP probes")[0];
      assert_eq!(run.once(FALLBACK), burst + secs(5), "{run}");
      let tls = run.transports[1].0;
      between(tls, burst + secs(5) + round_trip.unwrap_or_default(), JITTER, run);
      assert_eq!(
        run.connects.len(),
        2,
        "the main connection, and the logout after the run: {run}"
      );
    });
  }
}

#[test]
fn a_gateway_behind_a_load_balancer_gives_esp_as_well() {
  for round_trip in NEAR_AND_FAR {
    let gateway = Setup::default().fault(Fault::HipReportNeeded);
    let plan = Plan {
      wrapper: millis(2_500),
      ..far(round_trip, with_nlb(scenario("nlb", secs(60), gateway)))
    };
    each(&plan, 20, |run| {
      running_after_any(run, &[Negotiating, Esp]);
      has_the_vip(run);
    });
  }
}

#[test]
fn a_pause_keeps_esp() {
  let at = secs(100);
  for round_trip in NEAR_AND_FAR {
    let mut scenario = scenario("pause", secs(120), Setup::default());
    scenario.actions = vec![(at, ClientAction::Pause)];
    for scenario in both(scenario) {
      each(&far(round_trip, scenario), 20, |run| {
        assert_eq!(run.carriers(), [Negotiating, Esp, Negotiating, Esp], "{run}");
        let back = run.transports[3].0;
        between(back, at, round_trip.unwrap_or_default() + JITTER, run);
      });
    }
  }
}

#[test]
fn a_rekey_with_a_hip_report_keeps_esp() {
  for round_trip in NEAR_AND_FAR {
    let gateway = Setup::default()
      .config(|config| config.rekey_every(secs(60)))
      .fault(Fault::HipReportNeeded);
    for scenario in both(scenario("rekey", secs(200), gateway)) {
      let plan = Plan {
        wrapper: millis(2_500),
        ..far(round_trip, scenario)
      };
      each(&plan, 10, |run| {
        assert_eq!(run.end, None, "{run}");
        assert!(run.reconnects.len() >= 2, "{run}");
        assert!(!run.carriers().contains(&Tls), "{run}");
        assert_eq!(run.logged(UNTIL_LOGIN), [], "{run}");
      });
    }
  }
}

#[test]
fn a_tunnel_over_tls_that_closes_is_back_at_the_first_try() {
  for round_trip in NEAR_AND_FAR {
    let gateway = Setup::default().fault(Fault::CloseTunnel { at: At::secs(20) });
    let mut scenario = scenario("close", secs(60), gateway);
    scenario.client.no_esp = true;
    let plan = Plan {
      loss: LOSS,
      ..far(round_trip, scenario)
    };
    each(&plan, 20, |run| {
      assert_eq!(run.end, None, "{run}");
      assert_eq!((run.ups.len(), run.reconnects.len()), (1, 1), "{run}");
      assert_eq!(run.connects.len(), 3, "one try, and the logout after the run: {run}");
    });
  }
}

/// How the device uses the tunnel, and how many packets come behind each
/// answer.
fn idle(scenario: &mut Scenario) -> u16 {
  scenario.device.quiet = vec![(secs(30), scenario.duration)];
  0
}

/// 5 s in each minute, 20 packets a second.
fn bursts(scenario: &mut Scenario) -> u16 {
  scenario.device.interval = millis(50);
  let minutes = 0..scenario.duration.as_secs() / 60;
  scenario.device.quiet = minutes
    .map(|minute| (secs(minute * 60 + 5), secs(minute * 60 + 60)))
    .collect();
  0
}

fn upload(scenario: &mut Scenario) -> u16 {
  let one_in = Fault::DataAnsweredOneIn { from: At::START, k: 20 };
  scenario.gateway.faults.push(one_in);
  0
}

fn download(_: &mut Scenario) -> u16 {
  4
}

/// An hour with `traffic`, in which nothing happens to the tunnel.
fn hour(traffic: fn(&mut Scenario) -> u16, no_esp: bool) {
  for round_trip in NEAR_AND_FAR {
    for (loss, seeds) in [(0, 1), (LOSS, 3)] {
      let mut scenario = scenario("hour", secs(3600), Setup::default());
      scenario.device.interval = millis(250);
      scenario.client.no_esp = no_esp;
      let download = traffic(&mut scenario);
      let plan = Plan {
        loss,
        download,
        ..far(round_trip, scenario)
      };
      each(&plan, seeds, |run| {
        let transports: &[Transport] = if no_esp { &[Tls] } else { &[Negotiating, Esp] };
        running_after_any(run, transports);
        assert!(run.measures.answers > 50, "{run}");
        assert_eq!(run.connects.len(), 2, "no other but the logout after the run: {run}");
        for line in [DEAD, ESP_DEAD, LOSSY] {
          assert_eq!(run.logged(line), [], "{run}");
        }
      });
    }
  }
}

#[test]
fn an_idle_hour() {
  hour(idle, false);
}

#[test]
fn an_hour_with_bursts() {
  hour(bursts, false);
}

#[test]
fn an_hour_with_an_upload() {
  hour(upload, false);
}

#[test]
fn an_hour_with_a_download() {
  hour(download, false);
}

#[test]
fn an_idle_hour_over_tls() {
  hour(idle, true);
}
