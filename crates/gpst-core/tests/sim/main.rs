//! L2 of design §8.3: the core against the gateway model in virtual time.
//! Each row of the scenario matrix (§8.5) runs at 100 seeds with its exact
//! expectation. The seed gives the network's latency and jitter, the time of
//! the scripts, the HIP wrapper and the signer, and how reads are cut.

mod far;
mod nlb;
mod world;

use std::{cell::Cell, time::Duration};

use gp_testgw::{
  Answer, At, Conns, Fault, Location, Nlb, RequestKind, Scenario, matrix, nlb::VIP, scenario::ClientAction,
};
use gpst_core::{Failure, core::ScriptReason};
use tunnel_types::{
  ConnectEnd, RekeyPolicy,
  Transport::{self, Esp, Negotiating, Tls},
};
use world::{Greeting, Plan, REKEY, Run, SECOND_PORT, Sabotage, millis, run, secs};

const SEEDS: u64 = 100;
const NANO: Duration = Duration::from_nanos(1);
/// The longest time between two answers while a tunnel just works: a ping goes
/// out every 50 ms, and no round trip takes 10 ms.
const STEADY: Duration = Duration::from_millis(60);
/// The most a round of a rekey's requests takes here, and a probe.
const ROUND: Duration = Duration::from_millis(30);
/// The most a script and the HIP wrapper take here, and the slowest
/// connection with a setup on it.
const SCRIPT: Duration = Duration::from_millis(150);
const WRAPPER: Duration = Duration::from_millis(300);
const SETUP: Duration = Duration::from_millis(800);

/// Runs `plan` at every seed and holds each run to what every row asks:
/// nothing sent that the gateway's rules forbid, no ping lost outside the
/// fault window, no packet the device did not ask for, and a clean end.
fn at_every_seed(plan: &Plan, check: impl Fn(&Run)) {
  runs(plan, Logout::Answered, check);
}

/// What the logout of a client that ran to the end comes to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Logout {
  Answered,
  /// The gateway takes longer over it than the client waits.
  TooLate,
  /// The gateway takes no connection any more.
  Unheard,
}

/// Runs `plan` as it is, and at a gateway behind a load balancer: nothing of
/// what it asks changes there.
fn runs(plan: &Plan, logout: Logout, check: impl Fn(&Run)) {
  runs_as_is(plan, logout, &check);
  if plan.scenario.gateway.nlb.is_none() {
    let scenario = with_nlb(plan.scenario.clone());
    let plan = Plan {
      scenario,
      ..plan.clone()
    };
    runs_as_is(&plan, logout, |run| {
      has_the_vip(run);
      check(run);
    });
  }
}

fn runs_as_is(plan: &Plan, logout: Logout, check: impl Fn(&Run)) {
  for seed in 1..=SEEDS {
    let run = run(plan, seed);
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
    assert_eq!(run.measures.lost_outside_window, 0, "{run}");
    assert_eq!(run.device.other, 0, "{run}");
    beside_the_tunnel(&run);
    match (&run.end, &run.end_after_run) {
      (Some(_), None) => {}
      (None, Some(end)) => {
        assert_eq!(end.connect_end(), ConnectEnd::Cancelled, "{run}");
        let heard = usize::from(logout != Logout::Unheard);
        assert_eq!(run.measures.gateway_load.logouts, heard, "{run}");
        let answered = usize::from(logout == Logout::Answered);
        assert_eq!(run.logged("Logout successful.").len(), answered, "{run}");
        assert_eq!(run.ran().last(), Some(&ScriptReason::Disconnect), "{run}");
      }
      other => panic!("{other:?}: {run}"),
    }
    check(&run);
  }
}

fn with_nlb(mut scenario: Scenario) -> Scenario {
  scenario.gateway = scenario.gateway.nlb(Nlb::default());
  scenario
}

/// The scenario, and the same one behind a load balancer.
fn both(scenario: Scenario) -> [Scenario; 2] {
  [scenario.clone(), with_nlb(scenario)]
}

/// The device came up with the address that the load balancer's gateway gives.
#[track_caller]
fn has_the_vip(run: &Run) {
  assert!(run.has_nlb(), "{run}");
  if run.ran().contains(&ScriptReason::Connect) {
    assert_eq!(run.variable("INTERNAL_IP4_ADDRESS"), Some(VIP), "{run}");
  }
}

/// Every connection with the policy of the work beside the tunnel is of a run
/// that was due, and each is held to the session's key.
#[track_caller]
fn beside_the_tunnel(run: &Run) {
  let mut due = [run.logged(HIP_DUE), run.logged(PREPARING)].concat();
  due.sort();
  assert_eq!(run.beside, due, "{run}");
}

fn row(name: &str, check: impl Fn(&Run)) {
  row_with(name, Logout::Answered, check);
}

fn row_with(name: &str, logout: Logout, check: impl Fn(&Run)) {
  let scenarios = matrix::scenarios(name);
  assert!(!scenarios.is_empty());
  for scenario in scenarios {
    runs(&Plan::new(scenario), logout, &check);
  }
}

fn only(name: &str) -> Scenario {
  let mut scenarios = matrix::scenarios(name);
  assert_eq!(scenarios.len(), 1);
  scenarios.remove(0)
}

/// The row's scenario with a client that uses no ESP.
fn only_tls(name: &str) -> Scenario {
  let mut scenario = only(name);
  scenario.client.no_esp = true;
  scenario
}

#[track_caller]
fn between(at: Duration, from: Duration, most: Duration, run: &Run) {
  assert!(
    (from..=from + most).contains(&at),
    "{at:?}, not {from:?} + {most:?}: {run}"
  );
}

/// The tunnel is up from the start to the end of the run, over each of
/// `transports` in turn, with `reconnects` in between.
#[track_caller]
fn running(run: &Run, transports: &[Transport], reconnects: usize) {
  running_after(run, transports, Duration::ZERO);
  assert_eq!(run.reconnects.len(), reconnects, "{run}");
}

/// The same without a reconnect, for a tunnel that took `wait` longer to come
/// up.
#[track_caller]
fn running_after(run: &Run, transports: &[Transport], wait: Duration) {
  assert_eq!(run.end, None, "{run}");
  assert_eq!(run.carriers(), transports, "{run}");
  assert_eq!(run.ups.len(), 1, "{run}");
  between(run.ups[0], wait, SETUP + SCRIPT * 2, run);
  assert!(run.measures.answers > 0, "{run}");
}

/// The attempt ended before gpservice heard of a tunnel.
#[track_caller]
fn never_up(run: &Run, end: ConnectEnd) {
  assert_eq!(run.connect_end(), Some(end), "{run}");
  assert!(run.end.as_ref().is_some_and(|(end, _)| end.never_up), "{run}");
  assert_eq!(
    (run.ups.len(), run.transports.len(), run.scripts.len()),
    (0, 0, 0),
    "{run}"
  );
  assert_eq!(run.measures.gateway_load.logouts, 0, "gpservice logs out: {run}");
}

const DEAD: &str = "GPST Dead Peer Detection detected dead peer!";
const BACK: &str = "Tunnel re-established";
const COOKIE_REFUSED: &str = "Cookie is no longer valid, ending session";
const RESUMED: &str = "Resuming after a pause; reconnecting";
const ESP_DEAD: &str = "ESP detected dead peer";
const LOSSY: &str = "ESP loses most packets";
const FALLBACK: &str = "Failed to connect ESP tunnel; using HTTPS instead.";
const ESP_UP: &str = "ESP session established with server";
const HIP_DUE: &str = "GlobalProtect HIP check due; doing it beside the tunnel";
const HIP_DONE: &str = "GlobalProtect HIP check done";
const HIP_AGAIN: &str = "GlobalProtect HIP check failed; trying again in 60 seconds";
const PREPARING: &str = "GlobalProtect rekey due; preparing it beside the tunnel";
/// How the line starts with which a lost ESP asks for new keys.
const LOST: &str = "ESP was lost; fetching new keys in ";
const IN_VAIN: &str = "ESP was lost, and two tries to bring it back were in vain; using HTTPS until the next reconnect";
const UNTIL_LOGIN: &str = "ESP failed soon after a rekey, while HTTPS works; using HTTPS until the next login";
const ACTIVATED: &str = "Sent NLB ESP activation burst (3 keepalives)";
const RESTORING: &str = "Sent NLB restoration keepalive; waiting 2 seconds for ESP response";
const SETUP_REQUESTS: [RequestKind; 3] = [RequestKind::Getconfig, RequestKind::HipCheck, RequestKind::TunnelGet];

#[test]
fn hip_report_needed() {
  row("hip_report_needed", |run| {
    running(run, &[Negotiating, Esp], 0);
    run.once("HIP report submitted successfully.");
    assert_eq!(
      run.measures.requests_per_connection[0],
      [RequestKind::Getconfig, RequestKind::HipCheck, RequestKind::HipReport],
      "{run}"
    );
    assert!(run.measures.longest_gap_rtt.unwrap() < millis(60), "{run}");
    assert_eq!(run.measures.lost, 0, "{run}");
  });
}

/// The row's end at 30 s after the request, and with a disconnect at 3 s an
/// end in that very step.
fn silent_at(name: &str, from: &str) {
  row(name, |run| {
    never_up(run, ConnectEnd::Exited(-5));
    assert_eq!(run.ended(), run.first(from) + secs(30), "{run}");
    assert!(run.first("The gateway did not answer") == run.ended(), "{run}");
  });
  let mut scenario = only(name);
  scenario.actions = vec![(secs(3), ClientAction::Disconnect)];
  at_every_seed(&Plan::new(scenario), |run| {
    never_up(run, ConnectEnd::Cancelled);
    assert_eq!(run.ended(), secs(3), "{run}");
  });
}

#[test]
fn silent_at_handshake() {
  silent_at(
    "silent_at_handshake",
    "POST https://127.0.0.1:4443/ssl-vpn/getconfig.esp",
  );
}

#[test]
fn silent_at_getconfig() {
  silent_at(
    "silent_at_getconfig",
    "POST https://127.0.0.1:4443/ssl-vpn/getconfig.esp",
  );
}

#[test]
fn silent_at_hip_check() {
  silent_at(
    "silent_at_hip_check",
    "POST https://127.0.0.1:4443/ssl-vpn/hipreportcheck.esp",
  );
}

#[test]
fn no_listener() {
  for addresses in 1..=3_u8 {
    let plan = Plan {
      addresses,
      ..Plan::new(only("no_listener"))
    };
    at_every_seed(&plan, |run| {
      never_up(run, ConnectEnd::Exited(-5));
      between(run.ended(), Duration::ZERO, millis(50), run);
      assert_eq!(run.connects.len(), usize::from(addresses), "{run}");
      for (at, addr) in &run.connects {
        let refused = run.once(&format!("Failed to connect to {addr}: Connection refused"));
        between(refused, *at, millis(10), run);
      }
      assert_eq!(run.last_error(), Some("Failed to open HTTPS connection to 127.0.0.1"));
    });
  }
}

#[test]
fn full_backlog() {
  for addresses in 1..=2_u8 {
    let plan = Plan {
      addresses,
      scenario: Scenario {
        duration: secs(30),
        ..only("full_backlog")
      },
      ..Plan::new(only("full_backlog"))
    };
    at_every_seed(&plan, |run| {
      never_up(run, ConnectEnd::Exited(-5));
      let first = run.connects[0].0;
      let starts: Vec<Duration> = run.connects.iter().map(|(at, _)| *at - first).collect();
      assert_eq!(starts, [secs(0), secs(10)][..usize::from(addresses)], "{run}");
      assert_eq!(run.ended(), first + secs(10) * addresses.into(), "{run}");
      assert!(run.records.connections.is_empty());
    });
  }
}

#[test]
fn unanswered_logout() {
  row("unanswered_logout", |run| {
    assert_eq!(run.connect_end(), Some(ConnectEnd::Cancelled), "{run}");
    assert_eq!(run.measures.gateway_load.logouts, 1, "{run}");
    assert_eq!(run.once("Logout failed."), secs(15), "{run}");
    let (from, until, reason) = *run.scripts.last().unwrap();
    assert_eq!((from, reason), (secs(10), ScriptReason::Disconnect), "{run}");
    between(until, from, SCRIPT, run);
    assert_eq!(run.ended(), secs(15), "{run}");
    let cause = run.last_error().unwrap();
    assert!(
      cause.starts_with("No MTU received"),
      "a logout's failure is no cause: {run}"
    );
  });
}

#[test]
fn pause_and_disconnect_at_each_stage() {
  let mut seen = 0;
  for scenario in matrix::scenarios("pause_and_disconnect_at_each_stage") {
    let name = scenario.name.clone();
    at_every_seed(&Plan::new(scenario), |run| match name.as_str() {
      "pause_on_a_running_tunnel" => {
        running(run, &[Negotiating, Esp, Negotiating, Esp], 1);
        assert_eq!(run.once(RESUMED), secs(5), "{run}");
        assert_eq!(run.reconnects[0], secs(5), "before the gateway answers: {run}");
        between(run.transports[3].0, secs(5), millis(10), run);
      }
      "disconnect_on_a_running_tunnel" => {
        assert_eq!(run.connect_end(), Some(ConnectEnd::Cancelled), "{run}");
        assert_eq!(run.measures.gateway_load.logouts, 1, "{run}");
        between(run.ended(), secs(5), SETUP + SCRIPT, run);
      }
      stage => {
        let end = if stage.starts_with("pause_at_") {
          ConnectEnd::Exited(-4)
        } else {
          assert!(stage.starts_with("disconnect_at_"), "{stage}");
          ConnectEnd::Cancelled
        };
        never_up(run, end);
        assert_eq!(run.ended(), secs(2), "{run}");
      }
    });
    seen += 1;
  }
  assert_eq!(seen, 8);
}

#[test]
fn getconfig_redirected_to_another_host() {
  row("getconfig_redirected_to_another_host", |run| {
    never_up(run, ConnectEnd::Exited(-22));
    assert_eq!(
      run.measures.requests_per_connection,
      [[RequestKind::Getconfig]],
      "{run}"
    );
    assert!(run.records.connections.iter().all(|conn| conn.listener == 0), "{run}");
  });

  // On a reconnect the session has moved: the next try goes to the second host.
  let mut scenario = only_tls("getconfig_redirected_to_another_host");
  scenario.duration = secs(40);
  scenario.gateway.faults = vec![
    Fault::CloseTunnel { at: At::secs(10) },
    Fault::Answer {
      request: RequestKind::Getconfig,
      connections: Conns::Only(1),
      opening_only: false,
      times: Some(1),
      answer: Answer::Redirect(Location::SecondListener {
        path: "/ssl-vpn/getconfig.esp".into(),
      }),
    },
  ];
  at_every_seed(&Plan::new(scenario), |run| {
    running(run, &[Tls], 1);
    let slept = run.once("sleep 10s, remaining timeout 300s");
    between(slept, secs(10), SETUP + SCRIPT, run);
    between(run.once(BACK), slept + secs(10), SETUP + SCRIPT * 2, run);
    let requests = &run.measures.requests_per_connection;
    assert_eq!(requests[1], [RequestKind::Getconfig], "{run}");
    assert_eq!(requests[2], SETUP_REQUESTS, "{run}");
    let second = &run.records.connections[2];
    assert_eq!(second.listener, 1, "{run}");
    let host = second.requests[0].http.header("host");
    assert_eq!(host, Some(format!("127.0.0.1:{SECOND_PORT}").as_str()), "{run}");
  });
}

#[test]
fn outage_on_tls() {
  row("outage_on_tls", |run| {
    running(run, &[Tls], 1);
    let last_rx = run.device.answers.iter().map(|answer| answer.received);
    let last_rx = last_rx.filter(|at| *at < secs(15)).max().unwrap();
    between(last_rx, millis(9_900), millis(110), run);
    let dead = run.once(DEAD);
    assert_eq!(dead, last_rx + secs(6) + NANO, "{run}");
    // The first try meets the outage and gives up after 10 s; the next one
    // finds the gateway back.
    assert_eq!(run.connects.len(), 4, "a connection, two tries and the logout: {run}");
    between(run.connects[1].0, dead, SCRIPT, run);
    let slept = run.once("sleep 10s, remaining timeout 300s");
    assert_eq!(slept, run.connects[1].0 + secs(10), "{run}");
    between(run.connects[2].0, slept + secs(10), SCRIPT, run);
    assert!(
      run.connects[2].0 > secs(28) && run.connects[2].0 < millis(36_400),
      "{run}"
    );
    between(run.once(BACK), run.connects[2].0, SETUP + SCRIPT, run);
  });
}

#[test]
fn reconnect_budget_spent() {
  row("reconnect_budget_spent", |run| {
    assert_eq!(run.connect_end(), Some(ConnectEnd::Exited(-5)), "{run}");
    assert_eq!(run.connects.len(), 6, "a connection, four tries and the logout: {run}");
    // Each try starts with the script, after the wait of the one before.
    let mut from = secs(10);
    for (index, (interval, left)) in [(10, 60), (20, 50), (30, 30)].into_iter().enumerate() {
      between(run.connects[index + 1].0, from, SCRIPT + millis(20), run);
      let slept = run.once(&format!("sleep {interval}s, remaining timeout {left}s"));
      between(slept, run.connects[index + 1].0, millis(20), run);
      from = slept + secs(interval);
    }
    between(run.connects[4].0, from, SCRIPT, run);
    between(run.connects[4].0, secs(70), millis(700), run);
    let failed = run.once("Reconnect failed");
    between(failed, run.connects[4].0, millis(20), run);
    assert_eq!(run.last_error(), Some("Reconnect failed"), "{run}");
    let logout = run.once("Logout failed.");
    between(logout, failed, millis(20), run);
    assert_eq!(run.ended(), logout.max(run.scripts.last().unwrap().1), "{run}");
    assert_eq!(run.ran().last(), Some(&ScriptReason::Disconnect), "{run}");
    assert_eq!(run.reconnects, [], "{run}");
  });
}

#[test]
fn refused_at_a_reconnect() {
  row("refused_at_a_reconnect", |run| {
    assert_eq!(run.connect_end(), Some(ConnectEnd::Exited(-1)), "{run}");
    let (end, at) = run.end.as_ref().unwrap();
    assert_eq!(end.failure, Some(Failure::Refused));
    between(*at, secs(10), SETUP * 2 + SCRIPT * 2, run);
    run.once(COOKIE_REFUSED);
    assert_eq!(run.last_error(), Some("Reconnect failed"), "{run}");
    let load = run.measures.gateway_load;
    assert_eq!((load.connections, load.getconfigs, load.logouts), (3, 2, 1), "{run}");
  });
}

/// Up again at the second try, 10 s after the first.
fn tried_again(name: &str, line: &str) {
  row(name, |run| {
    running(run, &[Tls], 1);
    run.once(line);
    assert_eq!(run.logged(COOKIE_REFUSED), [], "{run}");
    let slept = run.once("sleep 10s, remaining timeout 300s");
    between(slept, secs(10), SETUP + SCRIPT, run);
    let mut requests = vec![RequestKind::Getconfig];
    requests.extend(SETUP_REQUESTS);
    assert_eq!(run.measures.requests_per_connection[1], requests, "{run}");
    let tries = &run.records.connections[1].requests;
    between(tries[1].at, slept + secs(10), SCRIPT + millis(10), run);
    assert_eq!(run.reconnects, [run.once(BACK)], "{run}");
    between(run.reconnects[0], slept + secs(10), SETUP + SCRIPT * 2, run);
  });
}

#[test]
fn bad_credentials_at_a_reconnect() {
  tried_again(
    "bad_credentials_at_a_reconnect",
    "Unexpected empty response body from server",
  );
}

#[test]
fn unauthorized_at_a_reconnect() {
  tried_again("unauthorized_at_a_reconnect", "Unexpected 401 result from server");
}

#[test]
fn pause_during_the_reconnect_loop() {
  row("pause_during_the_reconnect_loop", |run| {
    running(run, &[Tls], 2);
    let slept = run.once("sleep 10s, remaining timeout 300s");
    between(slept, secs(10), SCRIPT + millis(20), run);
    assert_eq!(run.once(RESUMED), secs(15), "{run}");
    assert_eq!(run.reconnects[0], secs(15), "{run}");
    assert_eq!(run.connects.len(), 4, "no try at 20 s: {run}");
    between(run.connects[2].0, secs(15), SCRIPT, run);
    assert_eq!(run.reconnects[1], run.once(BACK), "{run}");
    between(run.reconnects[1], secs(15), SETUP + SCRIPT * 2, run);
  });
}

/// When each line that starts so was logged.
fn times(run: &Run, start: &str) -> Vec<Duration> {
  let lines = run.lines.iter().filter(|(_, line)| line.text.starts_with(start));
  lines.map(|(at, _)| *at).collect()
}

/// When the client took each configuration.
fn configured(run: &Run) -> Vec<Duration> {
  times(run, "Session lifetime is ")
}

/// Each time of `at` is that of `from` with `after` on top, as far as the run
/// goes.
#[track_caller]
fn each_after(at: &[Duration], from: &[Duration], after: Duration, run: &Run) {
  let due = from
    .iter()
    .map(|from| *from + after)
    .filter(|due| *due < run.device.until);
  assert_eq!(at, due.collect::<Vec<_>>(), "{run}");
}

/// Beside a tunnel that carries on as if nothing ran there: no ping is lost,
/// and none waits longer than another.
#[track_caller]
fn unnoticed(run: &Run) {
  assert_eq!(run.measures.lost, 0, "{run}");
  assert!(run.measures.longest_gap_rtt.unwrap() < STEADY, "{run}");
  assert!(run.measures.longest_gap_up.unwrap() < STEADY, "{run}");
}

/// Every rekey cost at most a round of its requests, and at most the ping
/// that was on its way as the old transport closed (§8.6).
#[track_caller]
fn hardly_noticed(run: &Run) {
  let rekeys = run.logged(REKEY);
  assert!(!rekeys.is_empty(), "{run}");
  // The run may end during the script of the last one.
  let done = rekeys.iter().filter(|at| **at + ROUND + SCRIPT < run.device.until);
  assert!((done.count()..=rekeys.len()).contains(&run.reconnects.len()), "{run}");
  for (rekey, back) in rekeys.iter().zip(&run.reconnects) {
    // gpservice hears of it once the script is done.
    between(*back, *rekey, ROUND + SCRIPT, run);
  }
  assert!(run.measures.lost <= rekeys.len(), "{run}");
  // The measures count no ping of the last second as lost.
  let maybe_lost = run.measures.lost > 0 || rekeys.iter().any(|at| *at + secs(1) > run.device.until);
  let pings = if maybe_lost { STEADY * 2 } else { STEADY };
  for gap in [run.measures.longest_gap_rtt, run.measures.longest_gap_up] {
    let gap = gap.unwrap();
    assert!(gap < pings + ROUND, "{gap:?} with {} lost: {run}", run.measures.lost);
  }
}

/// A gateway that takes 7 s over the first answer on a connection.
fn hip_check_beside(name: &str, transports: &[Transport], checks: usize) {
  row_with(name, Logout::TooLate, |run| {
    running(run, transports, 0);
    unnoticed(run);
    let first = run.first("Gateway says no HIP report submission is needed.");
    let due: Vec<Duration> = (1..=2_u32).map(|nth| first + secs(15) * nth).collect();
    assert_eq!(run.logged(HIP_DUE), due[..checks], "{run}");
    let done = run.logged(HIP_DONE);
    assert_eq!(done.len(), checks, "{run}");
    for (done, due) in done.into_iter().zip(due) {
      between(done, due + secs(7), millis(500), run);
    }
    let requests = &run.measures.requests_per_connection;
    assert_eq!(requests.len(), checks + 2, "{run}");
    for beside in &requests[1..=checks] {
      assert_eq!(beside, &[RequestKind::HipCheck], "{run}");
    }
  });
}

#[test]
fn hip_check_beside_esp() {
  hip_check_beside("hip_check_beside_esp", &[Negotiating, Esp], 2);
}

#[test]
fn hip_check_beside_tls() {
  hip_check_beside("hip_check_beside_tls", &[Tls], 1);
}

/// The requests of a rekey on ESP, all on one connection; on TLS the tunnel
/// GET comes behind them.
const REKEY_REQUESTS: [RequestKind; 4] = [
  RequestKind::HipCheck,
  RequestKind::Getconfig,
  RequestKind::HipCheck,
  RequestKind::TunnelGet,
];

#[test]
fn rekey_beside_tls() {
  row_with("rekey_beside_tls", Logout::TooLate, |run| {
    running(run, &[Tls], 1);
    hardly_noticed(run);
    each_after(&run.logged(PREPARING), &configured(run)[..1], secs(15), run);
    between(run.once(REKEY), run.beside[0] + secs(7), millis(500) + SCRIPT, run);
    assert_eq!(run.measures.requests_per_connection[1], REKEY_REQUESTS, "{run}");
    assert_eq!(run.connects.len(), 3, "the logout has the third one: {run}");
  });
}

#[test]
fn rekey_beside_esp_with_a_slow_gateway() {
  row("rekey_beside_esp_with_a_slow_gateway", |run| {
    let rekeys = run.logged(REKEY).len();
    assert!(rekeys >= 3, "{run}");
    running(run, &[Negotiating, Esp].repeat(rekeys + 1), rekeys);
    hardly_noticed(run);
    each_after(&run.logged(PREPARING), &configured(run), secs(1), run);
    let requests = &run.measures.requests_per_connection;
    assert_eq!(requests[0], SETUP_REQUESTS[..2], "{run}");
    for rekey in &requests[1..=rekeys] {
      assert_eq!(rekey, &REKEY_REQUESTS[..3], "{run}");
    }
  });
}

/// Not a row: the wrapper is part of the preparation, and runs again after a
/// configuration if the gateway asks for a report each time. Only that run
/// holds the tunnel up.
#[test]
fn a_rekey_with_a_report() {
  for (tls, transports) in [(true, &[Tls][..]), (false, &[Negotiating, Esp, Negotiating, Esp])] {
    let mut scenario = only("rekey_beside_tls");
    if !tls {
      scenario.gateway.esp = only("hip_report_needed").gateway.esp;
    }
    scenario.gateway.faults.push(Fault::HipReportNeeded);
    runs(&Plan::new(scenario), Logout::TooLate, |run| {
      running(run, transports, 1);
      assert_eq!(run.logged("HIP report submitted successfully.").len(), 3, "{run}");
      let gap = run.measures.longest_gap_rtt.unwrap();
      assert!(gap < WRAPPER + STEADY * 2 + ROUND, "{run}");
    });
  }
}

/// Not a row: the connect script takes longer than the first rekey needs to
/// be prepared. The device comes up with the first configuration, and the
/// gateway hands out no other one before that.
#[test]
fn a_rekey_waits_for_the_device() {
  let mut on_tls = only("rekey_beside_esp_with_a_slow_gateway");
  on_tls.gateway.esp = None;
  for scenario in [only("rekey_beside_esp_with_a_slow_gateway"), on_tls] {
    let plan = Plan {
      connect_script: secs(6),
      ..Plan::new(scenario)
    };
    at_every_seed(&plan, |run| {
      assert_eq!(run.end, None, "{run}");
      hardly_noticed(run);
      let (_, up, _) = run.scripts[1];
      assert_eq!(run.ups, [up], "{run}");
      assert!(run.logged(PREPARING)[0] < up - secs(4), "{run}");
      assert_eq!(run.scripts[2].0, up, "the rekey's script waited: {run}");
      assert!(run.records.configs[1].at > up, "{run}");
      assert!(run.logged(REKEY).len() >= 2, "{run}");
    });
  }
}

/// ESP is dead soon after the outage began, and TLS up at the first try after
/// it; the next rekey brings ESP back.
#[test]
fn outage_right_after_a_rekey() {
  row("outage_right_after_a_rekey", |run| {
    running(run, &[Negotiating, Esp, Negotiating, Esp, Tls, Negotiating, Esp], 2);
    let configured = configured(run);
    each_after(&run.logged(PREPARING), &configured, secs(18), run);
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    assert_eq!(run.once(FALLBACK), dead, "{run}");
    assert_eq!(run.connects[2].0, dead, "{run}");
    // The third SYN again of the tunnel GET's connection gets through.
    let (tls, _) = run.transports[4];
    between(tls, dead + secs(7), SETUP, run);
    between(run.measures.time_to_tls.unwrap(), dead + secs(7) - secs(20), SETUP, run);
    assert_eq!(run.logged(UNTIL_LOGIN), [], "one failure is none: {run}");
    let (up, _) = run.transports[6];
    between(up, run.logged(REKEY)[1], ROUND, run);
    let requests = &run.measures.requests_per_connection;
    assert_eq!(requests[2], [RequestKind::TunnelGet], "{run}");
    assert_eq!(requests[3], REKEY_REQUESTS[..3], "{run}");
  });
}

#[test]
fn stray_packets_on_old_spis() {
  row("stray_packets_on_old_spis", |run| {
    running(run, &[Negotiating, Esp].repeat(3), 2);
    let gap = run.measures.longest_gap_rtt.unwrap();
    // The control exchange of the rekey takes a round trip more.
    let limit = if run.has_nlb() { millis(160) } else { millis(150) };
    assert!(gap < limit, "{gap:?}: {run}");
    let configs = &run.records.configs;
    let current = |at: Duration| configs.iter().rfind(|config| config.at <= at).unwrap();
    let strays = run
      .records
      .departures
      .iter()
      .filter(|packet| !packet.probe && packet.spi != current(packet.at).s2c.as_ref().map(|sa| sa.spi));
    let strays = u64::try_from(strays.count()).unwrap();
    assert!(strays > 50, "{run}");
    // One may be on its way at a rekey and at the end.
    let dropped = run.esp.unknown_spi;
    assert!((strays - 3..=strays).contains(&dropped), "{dropped} of {strays}: {run}");
    // An undamaged window takes every other answer.
    assert_eq!((run.esp.forged, run.esp.stale, run.esp.malformed), (0, 0, 0), "{run}");
    assert!(run.measures.lost as u64 <= strays + 2, "{run}");
  });
}

/// TLS after the first rekey, and never ESP again.
#[test]
fn probes_answered_only_while_esp_comes_up() {
  row("probes_answered_only_while_esp_comes_up", |run| {
    let rekeys = run.logged(REKEY).len();
    running(run, &[Negotiating, Esp, Negotiating, Esp, Tls], rekeys);
    assert!((2..=3).contains(&rekeys), "{run}");
    assert_eq!(run.measures.switches, 1, "{run}");
    let lossy = run.once(LOSSY);
    assert_eq!(run.once(FALLBACK), lossy, "{run}");
    assert!(run.once(UNTIL_LOGIN) > lossy, "{run}");
    each_after(&run.logged(PREPARING), &configured(run), secs(12), run);
    let requests = &run.measures.requests_per_connection;
    assert_eq!(requests[0], SETUP_REQUESTS[..2], "{run}");
    assert_eq!(requests[1], REKEY_REQUESTS[..3], "{run}");
    assert_eq!(requests[2], [RequestKind::TunnelGet], "{run}");
    assert_eq!(requests[3], REKEY_REQUESTS, "{run}");
  });
}

/// A check that fails while the gateway is there: again after 60 s, and then
/// the end.
fn hip_check_fails_twice(name: &str) {
  row(name, |run| {
    assert_eq!(run.connect_end(), Some(ConnectEnd::Exited(-22)), "{run}");
    assert_eq!(run.carriers(), [Negotiating, Esp], "{run}");
    let due = run.logged(HIP_DUE);
    let first = run.first("Gateway says no HIP report submission is needed.");
    let failed = run.once(HIP_AGAIN);
    between(failed, first + secs(15), millis(500), run);
    assert_eq!(due, [first + secs(15), failed + secs(60)], "{run}");
    ends_for_a_hip_check(run, due[1]);
    assert_eq!(
      run.measures.requests_per_connection[1..],
      [
        vec![RequestKind::HipCheck],
        vec![RequestKind::HipCheck],
        vec![RequestKind::Logout]
      ],
      "{run}"
    );
  });
}

/// The session ends for the check that began at `due`, with a logout, and the
/// tunnel worked until then.
#[track_caller]
fn ends_for_a_hip_check(run: &Run, due: Duration) {
  assert_eq!(run.last_error(), Some("HIP check or report failed"), "{run}");
  let failed = run.once("HIP check or report failed");
  between(failed, due, millis(500), run);
  between(run.ended(), failed, SETUP + SCRIPT, run);
  run.once("Logout successful.");
  let gap = run
    .device
    .answers
    .windows(2)
    .map(|pair| pair[1].received - pair[0].received);
  assert!(gap.max().unwrap() < STEADY, "{run}");
  between(
    run.device.answers.last().unwrap().received,
    failed - STEADY,
    STEADY,
    run,
  );
}

#[test]
fn hip_check_dropped() {
  hip_check_fails_twice("hip_check_dropped");
}

#[test]
fn hip_check_redirected() {
  hip_check_fails_twice("hip_check_redirected");
}

#[test]
fn hip_check_refused() {
  row("hip_check_refused", |run| {
    assert_eq!(run.connect_end(), Some(ConnectEnd::Exited(-1)), "{run}");
    let first = run.first("Gateway says no HIP report submission is needed.");
    assert_eq!(run.once(HIP_DUE), first + secs(15), "{run}");
    ends_for_a_hip_check(run, first + secs(15));
    assert_eq!(run.logged(HIP_AGAIN), [], "{run}");
  });
}

/// Out of reach is no failure of the check, however often.
#[test]
fn gateway_gone_after_the_first_connection() {
  let mut longer = only("gateway_gone_after_the_first_connection");
  longer.duration = secs(300);
  for (scenario, checks) in [(only("gateway_gone_after_the_first_connection"), 2), (longer, 5)] {
    runs(&Plan::new(scenario), Logout::Unheard, |run| {
      running(run, &[Negotiating, Esp], 0);
      unnoticed(run);
      let first = run.first("Gateway says no HIP report submission is needed.");
      let due = run.logged(HIP_DUE);
      assert_eq!(due.len(), checks, "{run}");
      assert_eq!(due[0], first + secs(15), "{run}");
      each_after(&due[1..], &run.logged(HIP_AGAIN), secs(60), run);
      assert_eq!(run.records.connections.len(), 1, "{run}");
    });
  }
}

/// When the HIP checks beside the tunnel are due: `every` so often from the
/// end of each setup's own check, until that of the next setup.
fn hip_checks_due(run: &Run, every: Duration) -> Vec<Duration> {
  let ended = run.logged("Gateway says no HIP report submission is needed.");
  let of_setups: Vec<Duration> = configured(run)
    .into_iter()
    .filter_map(|at| ended.iter().copied().find(|end| *end > at))
    .collect();
  let mut due = Vec::new();
  for (nth, from) in of_setups.iter().enumerate() {
    let until = of_setups.get(nth + 1).unwrap_or(&run.device.until);
    let mut next = *from + every;
    while next < *until {
      due.push(next);
      next += every;
    }
  }
  due
}

/// The rekeys and the HIP checks beside the tunnel, by the second in which
/// they are due after the first configuration.
fn rekey_policy(name: &str, rekeys: &[u64], checks: &[u64], every: Option<u64>) {
  row(name, |run| {
    let transports = [Negotiating, Esp].repeat(rekeys.len() + 1);
    running(run, &transports, rekeys.len());
    let configured = configured(run);
    let preparing = run.logged(PREPARING);
    match every {
      Some(every) => each_after(&preparing, &configured, secs(every), run),
      None => assert_eq!(preparing, [], "{run}"),
    }
    // Each rekey moves the next one by the time it took.
    let started = |at: &[Duration], due: &[u64]| {
      assert_eq!(at.len(), due.len(), "{run}");
      for (at, due) in at.iter().zip(due) {
        between(*at, configured[0] + secs(*due), millis(2_500), run);
      }
    };
    started(&preparing, rekeys);
    let due = run.logged(HIP_DUE);
    started(&due, checks);
    assert_eq!(due, hip_checks_due(run, secs(20)), "{run}");
    if rekeys.is_empty() {
      unnoticed(run);
    } else {
      hardly_noticed(run);
    }
  });
}

#[test]
fn rekey_policy_gateway() {
  rekey_policy("rekey_policy_gateway", &[15, 30, 45], &[], Some(15));
}

#[test]
fn rekey_policy_lifetime() {
  rekey_policy("rekey_policy_lifetime", &[25, 50], &[20, 45], Some(25));
}

#[test]
fn rekey_policy_interval() {
  rekey_policy("rekey_policy_interval", &[12, 24, 36, 48], &[], Some(12));
}

#[test]
fn rekey_policy_off() {
  rekey_policy("rekey_policy_off", &[], &[20, 40], None);
}

/// The gateway drops the keys 20 s after each configuration, and the client
/// has new ones 10 s after TLS took over.
#[test]
fn rekey_policy_on_loss() {
  row("rekey_policy_on_loss", |run| {
    running(run, &[Negotiating, Esp, Tls, Negotiating, Esp], 1);
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    falls_back(run, dead);
    let lost = times(run, LOST);
    assert_eq!(lost.len(), 1, "{run}");
    between(lost[0], dead, SETUP, run);
    assert_eq!(run.logged(PREPARING), [lost[0] + secs(10)], "{run}");
    assert!(
      run
        .first("Rekey 1 by policy on-loss (ESP was lost): ")
        .eq(&run.once(REKEY)),
      "{run}"
    );
    let (back, _) = run.transports[4];
    between(back, run.once(REKEY), ROUND * 2, run);
  });
}

/// Not a row: a session of `hours`, on a gateway that gives a `<timeout>` of
/// three.
fn long_session(hours: u64, rekey: RekeyPolicy) -> Scenario {
  let mut scenario = only("rekey_beside_esp_with_a_slow_gateway");
  scenario.duration = secs(hours * 3600);
  scenario.device.interval = secs(1);
  scenario.client.rekey = rekey;
  scenario.gateway.config.timeout = Some("10800".to_owned());
  scenario.gateway.config.lifetime = Some("43200".to_owned());
  scenario
}

/// ESP carries it to the end on its first keys, through each hour's HIP check
/// (#85).
#[test]
fn a_session_of_twelve_hours_keeps_its_keys() {
  let scenario = long_session(12, RekeyPolicy::default());
  for seed in 1..=3 {
    let run = run(&Plan::new(scenario.clone()), seed);
    running(&run, &[Negotiating, Esp], 0);
    beside_the_tunnel(&run);
    assert_eq!(run.measures.gateway_load.getconfigs, 1, "{run}");
    assert_eq!((times(&run, LOST).len(), run.logged(PREPARING).len()), (0, 0), "{run}");
    assert_eq!(run.logged(HIP_DUE), hip_checks_due(&run, secs(3600)), "{run}");
    assert_eq!(run.logged(HIP_DONE).len(), 11, "{run}");
    assert_eq!(run.measures.lost, 0, "{run}");
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
  }
}

/// A gateway that drops the keys at its `<timeout>` costs a gap and some two
/// minutes over TLS each time, here with the dead peer detection of a client
/// that nobody told another.
#[test]
fn a_gateway_that_drops_the_keys_at_its_timeout() {
  let mut scenario = long_session(12, RekeyPolicy::default());
  scenario.client.dpd = 10;
  scenario.gateway.faults = vec![Fault::EspIgnored {
    from: At::EachConfig {
      from: 1,
      after: secs(10_800),
    },
  }];
  for seed in 1..=3 {
    let run = run(&Plan::new(scenario.clone()), seed);
    let transports = [&[Negotiating, Esp, Negotiating, Tls].repeat(3)[..], &[Negotiating, Esp]].concat();
    running(&run, &transports, 3);
    beside_the_tunnel(&run);
    let lost = times(&run, LOST);
    assert_eq!(lost.len(), 3, "{run}");
    each_after(&run.logged(PREPARING), &lost, secs(120), &run);
    let back: Vec<Duration> = run.transports.iter().skip(5).step_by(4).map(|(at, _)| *at).collect();
    let answers: Vec<Duration> = run.device.answers.iter().map(|answer| answer.received).collect();
    let gaps = answers.windows(2).filter(|pair| pair[1] - pair[0] > millis(1_100));
    let gaps: Vec<(Duration, Duration)> = gaps.map(|pair| (pair[0], pair[1])).collect();
    assert_eq!((back.len(), gaps.len()), (3, 3), "{run}");
    for ((lost, back), (from, to)) in lost.iter().zip(&back).zip(gaps) {
      // Two intervals without a packet, and 5 s for an answer to new probes.
      between(to - from, secs(25), secs(2), &run);
      between(*lost, to - secs(1), secs(1), &run);
      between(*back, *lost + secs(120), SETUP + SCRIPT, &run);
    }
    assert_eq!(run.logged(UNTIL_LOGIN), [], "{run}");
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
  }
}

/// The end of a session: ESP stops, the gateway closes the tunnel 48 s later
/// and refuses the cookie. The client ends as it does without any rekey.
#[test]
fn the_end_of_a_session_brings_no_rekey() {
  let end = |rekey| {
    let mut scenario = long_session(1, rekey);
    scenario.gateway.faults = vec![
      Fault::EspIgnored { from: At::secs(600) },
      Fault::CloseTunnel { at: At::secs(659) },
      Fault::on_later_connections(
        RequestKind::Getconfig,
        Answer::Error("Invalid authentication cookie".to_owned()),
        None,
      ),
    ];
    let run = run(&Plan::new(scenario), 1);
    assert_eq!(run.connect_end(), Some(ConnectEnd::Exited(-1)), "{run}");
    assert_eq!(run.last_error(), Some("Reconnect failed"), "{run}");
    run
  };
  let (off, on_loss) = (end(RekeyPolicy::Off), end(RekeyPolicy::default()));
  let lost = times(&on_loss, LOST);
  assert_eq!(lost.len(), 1, "{on_loss}");
  between(lost[0], secs(610), secs(2), &on_loss);
  assert_eq!(on_loss.ended(), off.ended(), "{on_loss}");
  assert_eq!(
    on_loss.records.requests_per_connection(),
    off.records.requests_per_connection()
  );
  // The policy's line and that one are all that differs.
  let lines = |run: &Run| {
    let lines = run.lines.iter().map(|(at, line)| (*at, line.text.clone()));
    let own = |text: &str| text.starts_with(LOST) || text.starts_with("Session lifetime is ");
    lines.filter(|(_, text)| !own(text)).collect::<Vec<_>>()
  };
  assert_eq!(lines(&on_loss), lines(&off));
}

/// ESP is gone at 20 s, and the rekey that is to bring it back is due 120 s
/// after TLS took over; `fault` meets its preparation.
fn lost_with(fault: Fault, duration: u64) -> Plan {
  let mut scenario = only("rekey_policy_on_loss");
  scenario.duration = secs(duration);
  scenario.device.interval = secs(1);
  scenario.client.rekey_after_loss = None;
  scenario.client.hip_interval = None;
  scenario.window = Some((At::Config(1, secs(20)), Some(At::Config(1, secs(28)))));
  scenario.gateway.faults = vec![
    Fault::EspIgnored {
      from: At::EachConfig {
        from: 1,
        after: secs(20),
      },
    },
    fault,
  ];
  Plan::new(scenario)
}

/// The tunnel stays on TLS through a rekey that cannot be prepared, and loses
/// nothing.
#[test]
fn a_rekey_for_a_lost_esp_that_fails_is_tried_again() {
  let once = |answer| Fault::Answer {
    request: RequestKind::HipCheck,
    connections: Conns::LATER,
    opening_only: true,
    times: Some(1),
    answer,
  };
  let out_of_reach = Fault::ListenerRefuses {
    from: At::secs(60),
    until: Some(At::secs(200)),
  };
  for (fault, ends_within) in [(out_of_reach, 1), (once(Answer::Drop), 1), (once(Answer::Silent), 31)] {
    // The new keys last to the end of the run.
    at_every_seed(&lost_with(fault, 280 + ends_within), |run| {
      let lost = times(run, LOST);
      let preparing = run.logged(PREPARING);
      assert_eq!((lost.len(), preparing.len()), (2, 2), "{run}");
      let failed = run.once(HIP_AGAIN);
      between(failed, preparing[0], secs(ends_within), run);
      assert_eq!(lost[1], failed, "{run}");
      assert_eq!(preparing, [lost[0] + secs(120), lost[1] + secs(120)], "{run}");
      assert_eq!(run.logged(HIP_DUE), [failed + secs(60)], "{run}");
      assert_eq!(run.logged(HIP_DONE).len(), 1, "{run}");
      running(run, &[Negotiating, Esp, Tls, Negotiating, Esp], 1);
      let answers = run.device.answers.iter().map(|answer| answer.received);
      let over_tls: Vec<Duration> = answers.filter(|at| (lost[0]..run.once(REKEY)).contains(at)).collect();
      assert!(over_tls.len() > 230, "{run}");
      assert!(
        over_tls.windows(2).all(|pair| pair[1] - pair[0] < millis(1_010)),
        "{run}"
      );
    });
  }
}

/// ESP that does not come up asks for no keys, be it the first ones or those
/// of the rekey for a loss: there is no storm of rekeys.
#[test]
fn esp_that_never_comes_up_brings_no_rekey() {
  for (from, transports, rekeys) in [
    (At::START, &[Negotiating, Tls][..], 0),
    (
      At::Config(1, secs(100)),
      &[Negotiating, Esp, Negotiating, Tls, Negotiating, Tls],
      1,
    ),
  ] {
    let mut scenario = long_session(8, RekeyPolicy::default());
    scenario.gateway = scenario.gateway.fault(Fault::EspIgnored { from });
    for scenario in both(scenario) {
      let run = run(&Plan::new(scenario), 1);
      assert_eq!(
        (run.end.as_ref(), run.carriers().as_slice()),
        (None, transports),
        "{run}"
      );
      assert_eq!(run.logged(PREPARING).len(), rekeys, "{run}");
      assert_eq!(
        (times(&run, LOST).len(), run.reconnects.len()),
        (rekeys, rekeys),
        "{run}"
      );
      assert_eq!(run.logged(HIP_DONE).len(), 7, "{run}");
    }
  }
}

/// A path that refuses ESP 20 s after each configuration. Two rekeys do not
/// help, and there is no third one before the gateway closes the tunnel after
/// four hours. The reconnect brings ESP back, and it goes the same way.
#[test]
fn esp_that_is_refused_soon_after_each_rekey_is_left_to_the_next_reconnect() {
  let mut scenario = long_session(8, RekeyPolicy::default());
  scenario.gateway = scenario.gateway.fault(Fault::CloseTunnel { at: At::secs(4 * 3600) });
  for scenario in both(scenario) {
    let after = secs(20);
    let plan = Plan {
      udp_closed_again: Some((At::EachConfig { from: 1, after }, None)),
      ..Plan::new(scenario)
    };
    let run = run(&plan, 1);
    running(&run, &[Negotiating, Esp, Tls].repeat(6), 5);
    assert_eq!((times(&run, LOST).len(), run.logged(REKEY).len()), (4, 4), "{run}");
    let over_tls = [8, 17].map(|third: usize| run.transports[third].0);
    assert_eq!(run.logged(IN_VAIN), over_tls, "{run}");
    assert_eq!(run.logged(UNTIL_LOGIN), [], "{run}");
  }
}

/// ESP carries it to the end, through each hour's HIP check and each rekey
/// (#85).
#[test]
fn a_session_of_seven_hours_stays_on_esp() {
  let scenario = long_session(7, RekeyPolicy::Gateway);
  for seed in 1..=3 {
    let run = run(&Plan::new(scenario.clone()), seed);
    running(&run, &[Negotiating, Esp].repeat(3), 2);
    beside_the_tunnel(&run);
    each_after(&run.logged(PREPARING), &configured(&run), secs(10_740), &run);
    // One each hour, but where a rekey was sooner.
    assert_eq!(run.logged(HIP_DONE).len(), 5, "{run}");
    assert_eq!(run.measures.lost_outside_window, 0, "{run}");
    assert!(run.measures.lost <= 2, "{run}");
    assert!(run.measures.longest_gap_rtt.unwrap() < millis(1_010), "{run}");
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
  }
}

/// The fallback starts at `at`, with the tunnel GET on a new connection in
/// that step.
#[track_caller]
fn falls_back(run: &Run, at: Duration) {
  assert_eq!(run.once(FALLBACK), at, "{run}");
  let conn = run.connects.iter().position(|(connect, _)| *connect == at);
  assert_eq!(
    run.measures.requests_per_connection[conn.unwrap()],
    [RequestKind::TunnelGet],
    "{run}"
  );
}

#[test]
fn total_silence() {
  row("total_silence", |run| {
    running(run, &[Negotiating, Esp, Tls], 0);
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    falls_back(run, dead);
    let asked = run.logged("Send ESP probes for DPD");
    assert_eq!(
      asked[asked.len() - 4..],
      [3, 2, 1, 0].map(|left| dead - NANO - secs(left)),
      "{run}"
    );
  });

  // With a configuration over 60 s old the probes get 5 s more.
  let mut scenario = only("total_silence");
  let from = secs(70);
  scenario.duration = secs(100);
  scenario.window = Some((At::Config(1, from), None));
  scenario.gateway.faults = vec![Fault::EspLoss {
    from: At::Config(1, from),
    rate: 1.0,
    bad_spi: None,
  }];
  at_every_seed(&Plan::new(scenario), |run| {
    running(run, &[Negotiating, Esp, Negotiating, Tls], 0);
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    falls_back(run, dead + secs(5));
    let again: Vec<Duration> = (0..=5).map(|second| dead + secs(second)).collect();
    if run.has_nlb() {
      assert_eq!(run.logged(RESTORING), [dead], "{run}");
      assert_eq!(run.asked_nlb()[1..], again[2..3], "the gateway answers this: {run}");
    } else {
      assert_eq!(run.probes(dead), again, "a new attempt and its repeats: {run}");
    }
    assert_eq!(run.sockets.len(), 2, "{run}");
  });
}

#[test]
fn outage_18_s() {
  row("outage_18_s", |run| {
    // The tunnel GET never got its answer.
    running(run, &[Negotiating, Esp, Negotiating, Esp], 1);
    assert_eq!(run.measures.switches, 0, "{run}");
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    assert_eq!(run.once(FALLBACK), dead, "{run}");
    assert_eq!(run.connects[1].0, dead, "{run}");
    // The tunnel GET meets the outage and gives up after 10 s, and so may the
    // first try; the next one finds the gateway back.
    between(run.connects[2].0, dead + secs(10), SCRIPT, run);
    let (at, next) = match run.logged("sleep 10s, remaining timeout 300s")[..] {
      [] => (dead + secs(10), 2),
      [slept] => (slept + secs(10), 3),
      _ => panic!("{run}"),
    };
    assert_eq!(run.connects.len(), next + 2, "{run}");
    between(run.connects[next].0, at, SCRIPT, run);
    // Its first SYN after the outage gets through.
    let (up, _) = run.transports[3];
    between(up, run.connects[next].0, secs(3) + SETUP, run);
    assert_eq!(run.measures.gateway_load.getconfigs, 2, "{run}");
  });
}

/// ESP carries the tunnel to the end, with all of the row's faults.
#[track_caller]
fn stays_on_esp(run: &Run) {
  running(run, &[Negotiating, Esp], 0);
  for line in [LOSSY, ESP_DEAD, FALLBACK] {
    assert_eq!(run.logged(line), [], "{run}");
  }
  let load = run.measures.gateway_load;
  assert_eq!((load.connections, load.getconfigs), (2, 1), "{run}");
  assert_eq!(run.sockets.len(), 1, "{run}");
}

#[test]
fn loss_25_percent() {
  row("loss_25_percent", |run| {
    stays_on_esp(run);
    assert!(run.measures.lost > 40, "{run}");
    assert!(run.measures.gateway_esp_drops.lost > 40, "{run}");
  });
}

#[test]
fn one_way_traffic() {
  row("one_way_traffic", |run| {
    stays_on_esp(run);
    run.once("Few ESP packets came in, but the gateway answered 5 of 5 probes");
    assert!(run.measures.longest_gap_rtt.unwrap() > secs(29), "{run}");
  });
}

#[test]
fn upload_with_few_answers() {
  row("upload_with_few_answers", |run| {
    stays_on_esp(run);
    let probes = run.probes(secs(5)).len();
    assert!(probes >= 7, "the health asked: {run}");
    assert!(run.measures.longest_gap_rtt.unwrap() < millis(450), "{run}");
  });
}

#[test]
fn udp_port_unreachable() {
  row("udp_port_unreachable", |run| {
    running(run, &[Negotiating, Esp, Tls], 0);
    let error = run.once("ESP receive error: Connection refused");
    between(error, run.records.esp_up.unwrap() + secs(10), millis(120), run);
    falls_back(run, error);
    let failed = run
      .lines
      .iter()
      .any(|(_, line)| line.text.starts_with("ESP carried the tunnel"));
    assert!(!failed, "the health counts no failure: {run}");
    assert_eq!(run.esp.receive_errors, 1, "{run}");
    assert_eq!(run.sockets.len(), 1, "{run}");
  });
}

/// The rest of the row, which has no rekey: the first one after a closed port
/// brings ESP back.
#[test]
fn esp_is_back_at_the_rekey_after_a_closed_port() {
  let mut scenario = only("outage_right_after_a_rekey");
  scenario.window = Some((At::secs(10), Some(At::secs(12))));
  scenario.gateway.faults.clear();
  let plan = Plan {
    udp_closed_again: Some((At::secs(10), Some(At::secs(12)))),
    ..Plan::new(scenario)
  };
  at_every_seed(&plan, |run| {
    let rekeys = run.logged(REKEY).len();
    let transports = [&[Negotiating, Esp, Tls][..], &[Negotiating, Esp].repeat(rekeys)].concat();
    running(run, &transports, rekeys);
    let error = run.once("ESP receive error: Connection refused");
    between(error, secs(10), millis(120), run);
    each_after(&run.logged(PREPARING), &configured(run), secs(18), run);
    let (back, _) = run.transports[4];
    between(back, run.logged(REKEY)[0], ROUND, run);
    assert_eq!(run.logged(UNTIL_LOGIN), [], "{run}");
    assert!(run.measures.lost <= rekeys + 3, "{run}");
  });
}

/// Not a row: the gateway's UDP port opens a moment after the first probes.
/// Nothing else wakes the core before the device is up.
#[test]
fn a_udp_port_that_opens_late_still_gives_esp() {
  let closed_for = |millis_closed| Plan {
    udp_closed: millis(millis_closed),
    ..Plan::new(only("hip_report_needed"))
  };
  for (closed, errors) in [(500, 1), (2_500, 3)] {
    at_every_seed(&closed_for(closed), |run| {
      running_after(run, &[Negotiating, Esp], secs(errors));
      let failed = run.logged("ESP receive error: Connection refused");
      assert_eq!(failed.len() as u64, errors, "{run}");
      // The errors of the other probes of the burst may come in too, and end
      // the wait for the next step.
      let first = run.sockets[0];
      assert!(
        (first + secs(1)..=failed[0] + secs(1)).contains(&run.sockets[1]),
        "{run}"
      );
      let next: Vec<Duration> = failed[1..].iter().map(|at| *at + secs(1)).collect();
      assert_eq!(run.sockets[2..], next, "{run}");
      if run.has_nlb() {
        assert_eq!(run.asked_nlb(), run.sockets, "{run}");
      } else {
        let probes = [&[first; 3], &run.sockets[1..]].concat();
        assert_eq!(run.probes(Duration::ZERO)[..probes.len()], probes, "{run}");
      }
      assert_eq!(run.logged(FALLBACK), [], "{run}");
      assert_eq!(run.esp.receive_errors, errors, "{run}");
    });
  }
  // One that opens too late: four more probes, and TLS in time.
  at_every_seed(&closed_for(6_000), |run| {
    running_after(run, &[Negotiating, Tls], secs(5));
    assert_eq!(run.sockets.len(), 5, "{run}");
    let burst = run.logged("Send ESP probes")[0];
    assert_eq!(run.once(FALLBACK), burst + secs(5), "{run}");
  });
}

#[test]
fn pause_on_esp() {
  let mut scenarios = matrix::scenarios("pause_on_esp");
  assert_eq!(scenarios.len(), 2);
  let quiet = Plan::new(scenarios.pop().unwrap());
  let busy = Plan::new(scenarios.pop().unwrap());
  let pause = secs(20);
  let paused = |run: &Run| {
    assert_eq!(run.reconnects, [pause], "before the gateway answers: {run}");
    assert_eq!(run.once(RESUMED), pause, "{run}");
    assert_eq!(run.measures.gateway_load.getconfigs, 1, "{run}");
    assert_eq!(run.sockets[1..], [pause], "{run}");
    let sent = run.esp_out.iter().filter(|(at, len)| *at == pause && *len == run.probe);
    assert_eq!(sent.count(), 1, "{run}");
  };

  at_every_seed(&busy, |run| {
    running(run, &[Negotiating, Esp, Negotiating, Esp], 1);
    paused(run);
    between(run.transports[3].0, pause, millis(10), run);
    assert_eq!(run.logged(FALLBACK), [], "{run}");
    assert_eq!(run.measures.gateway_load.connections, 2, "{run}");
    assert!(run.measures.longest_gap_rtt.unwrap() < millis(250), "{run}");
  });
  at_every_seed(&quiet, |run| {
    running(run, &[Negotiating, Esp, Negotiating, Tls], 1);
    paused(run);
    falls_back(run, pause);
    between(run.measures.time_to_tls.unwrap(), secs(3), SETUP, run);
  });
}

/// When an answer to a probe first showed that the gateway gives any on a
/// tunnel that is up.
fn answers_probes(run: &Run) -> Option<Duration> {
  let up = run.logged(ESP_UP);
  let answers = run.esp_in.iter().filter(|(_, len)| *len == run.probe);
  answers
    .map(|(at, _)| *at)
    .find(|at| up.iter().rfind(|up| *up <= at).is_some_and(|up| *at > *up + secs(5)))
}

/// The probes of the health check: all but those of dead peer detection and
/// those that bring ESP up.
fn health_probes(run: &Run) -> Vec<Duration> {
  let asked = run.probes(Duration::ZERO);
  let keepalives = [ACTIVATED, RESTORING].map(|line| run.logged(line)).concat();
  let bring_up = [run.logged("Send ESP probes"), keepalives].concat();
  let mut asked: Vec<Duration> = asked.into_iter().filter(|at| !bring_up.contains(at)).collect();
  for at in run.logged("Send ESP probes for DPD") {
    asked.remove(asked.iter().position(|probe| *probe == at).unwrap());
  }
  asked
}

/// When the rule of design §3.8 calls for a verdict, from what the run shows:
/// a probe is due, six are lost since the first packet or the one that ended a
/// silence, the gateway was heard within 5 s, and it answers probes.
fn verdicts_due(run: &Run) -> Vec<Duration> {
  let Some(answers_probes) = answers_probes(run) else {
    return Vec::new();
  };
  let asked = health_probes(run);
  let rekeys = run.logged(REKEY);
  let episodes = asked.chunk_by(|probe, next| *next == *probe + secs(1));
  let due = episodes.filter_map(|episode| {
    let last_probe = *episode.last().unwrap();
    // A rekey ends the episode, and the keys it was about. One that a verdict
    // starts comes at the same time as that.
    let end = Some(last_probe + secs(1));
    let end = end.filter(|end| !rekeys.iter().any(|rekey| (last_probe..*end).contains(rekey)));
    let (mut heard, mut silence) = (false, false);
    let (mut probes, mut answers) = (0, 0);
    let mut last = run.last_heard(episode[0]);
    let mut packets = run.esp_in.iter().filter(|(at, _)| *at > episode[0]).peekable();
    for due in episode.iter().copied().chain(end) {
      while let Some((at, len)) = packets.next_if(|(at, _)| *at < due) {
        let silent = *at >= last + secs(5);
        last = *at;
        if !heard || (silent && !silence) {
          silence |= silent;
          heard = true;
          (probes, answers) = (0, 0);
        } else if *len == run.probe {
          answers += 1;
        }
      }
      let lost = heard && due < last + secs(5) && probes >= answers + 6;
      if lost && answers < 5 && answers_probes < due {
        return Some(due);
      }
      probes += 1;
    }
    None
  });
  due.filter(|due| *due < run.device.until).collect()
}

/// ESP makes way for TLS at a verdict.
#[track_caller]
fn leaves_esp_at_a_verdict(run: &Run) {
  let lossy = run.once(LOSSY);
  falls_back(run, lossy);
  assert_eq!(verdicts_due(run), [lossy], "{run}");
  six_probes_lost(run, lossy);
}

/// The verdict at `lossy` has exactly the probes of design §3.8 before it: one
/// a second, until six of them are lost.
#[track_caller]
fn six_probes_lost(run: &Run, lossy: Duration) {
  let mut lines = run.lines.iter().filter(|(at, _)| *at == lossy);
  let counts = lines.find(|(_, line)| line.text.starts_with("Since few packets came in: "));
  let (_, counts) = counts.unwrap_or_else(|| panic!("{run}"));
  let counts: Vec<u64> = counts.text.split(' ').filter_map(|word| word.parse().ok()).collect();
  let (answered, probes) = (counts[0], counts[1]);
  assert_eq!(probes - answered, 6, "{run}");

  let asked = health_probes(run);
  let before = asked.iter().rev().skip_while(|at| **at >= lossy).copied();
  let before: Vec<Duration> = before.take(probes.try_into().unwrap()).collect();
  let every_second: Vec<Duration> = (1..=probes).map(|back| lossy - secs(back)).collect();
  assert_eq!(before, every_second, "{run}");
}

/// How often the runs of a loss row ended with a verdict, with a dead peer
/// and on ESP.
#[derive(Debug, Default)]
struct Ends {
  verdicts: Cell<u32>,
  dead: Cell<u32>,
  stayed: Cell<u32>,
  /// The verdicts during the script of a rekey, which end nothing.
  rekeyed: Cell<u32>,
}

fn count(cell: &Cell<u32>) {
  cell.set(cell.get() + 1);
}

/// A run with a loss that starts after its first rekey. A verdict comes when
/// it is due and only then, and means TLS until the next login; a dead peer
/// means TLS until the next rekey. During the script of a prepared rekey a
/// verdict starts that rekey instead, and its keys get their chance.
fn loss_after_a_rekey(run: &Run, ends: &Ends) {
  assert_eq!(run.end, None, "{run}");
  let mut preparing = run.logged(PREPARING);
  let lossy = run.logged(LOSSY);
  // ESP that fails beside the preparation stops it, and it is due again once
  // TLS is up.
  let stopped = |pair: &[Duration]| lossy.iter().any(|at| pair[0] <= *at && *at < pair[1]);
  let again = preparing
    .windows(2)
    .position(|pair| stopped(pair) && pair[1] < pair[0] + secs(1));
  if let Some(first) = again {
    preparing.remove(first + 1);
  }
  each_after(&preparing, &configured(run), secs(18), run);
  let rekeys = run.logged(REKEY);
  // The third one is due as the run ends.
  assert!((2..=3).contains(&rekeys.len()), "{run}");
  assert!(run.measures.gateway_esp_drops.lost > 10, "{run}");
  assert_eq!(verdicts_due(run), lossy, "{run}");
  let (rekeyed, lossy): (Vec<_>, Vec<_>) = lossy.into_iter().partition(|at| rekeys.contains(at));
  for at in &rekeyed {
    count(&ends.rekeyed);
    six_probes_lost(run, *at);
  }
  if let [lossy] = lossy[..] {
    count(&ends.verdicts);
    assert!(lossy > rekeys[0] + secs(6), "{run}");
    falls_back(run, lossy);
    six_probes_lost(run, lossy);
    assert!(run.once(UNTIL_LOGIN) > lossy, "{run}");
    assert_eq!(run.carriers().last(), Some(&Tls), "{run}");
    assert_eq!(run.measures.switches, 1, "{run}");
    if lossy < rekeys[1] {
      let requests = &run.measures.requests_per_connection;
      assert!(requests.iter().any(|requests| *requests == REKEY_REQUESTS), "{run}");
    }
  } else {
    assert_eq!(lossy, [], "{run}");
    assert_eq!(run.logged(UNTIL_LOGIN), [], "{run}");
    let dead = run.logged(ESP_DEAD);
    count(if dead.is_empty() { &ends.stayed } else { &ends.dead });
    for at in &dead {
      assert_eq!(*at, run.last_heard(*at) + secs(6) + NANO, "{run}");
      assert!(run.logged(FALLBACK).contains(at), "{run}");
    }
    if dead.is_empty() {
      assert!(!run.carriers().contains(&Tls), "{run}");
    }
    // Every rekey gives ESP its chance.
    let up = run.logged(ESP_UP);
    for rekey in &rekeys[..2] {
      let script = if rekeyed.contains(rekey) {
        SCRIPT
      } else {
        Duration::ZERO
      };
      let back = *rekey..*rekey + script + ROUND;
      assert!(up.iter().any(|up| back.contains(up)), "{run}");
    }
  }
}

#[test]
fn loss_60_percent() {
  let [before, after] = [Ends::default(), Ends::default()];
  row("loss_60_percent", |run| {
    if run.name == "loss_60_percent_after_a_rekey" {
      return loss_after_a_rekey(run, &after);
    }
    if run.logged(LOSSY).is_empty() {
      count(&before.stayed);
      stays_on_esp(run);
      assert_eq!(verdicts_due(run), [], "{run}");
    } else {
      count(&before.verdicts);
      running(run, &[Negotiating, Esp, Tls], 0);
      leaves_esp_at_a_verdict(run);
      assert_eq!(run.logged(UNTIL_LOGIN), [], "no rekey went before: {run}");
    }
  });
  for ends in [&before, &after] {
    assert!(
      ends.verdicts.get() > 30 && ends.stayed.get() > 30,
      "{before:?} {after:?}"
    );
  }
  assert!(after.rekeyed.get() > 0, "{after:?}");
}

#[test]
fn loss_90_percent() {
  let ends = Ends::default();
  row("loss_90_percent", |run| loss_after_a_rekey(run, &ends));
  assert!(ends.verdicts.get() > 50 && ends.stayed.get() > 0, "{ends:?}");
  assert!(ends.rekeyed.get() > 0, "{ends:?}");
}

#[test]
fn loss_95_percent() {
  let ends = Ends::default();
  row("loss_95_percent", |run| {
    if !run.logged(LOSSY).is_empty() {
      count(&ends.verdicts);
      running(run, &[Negotiating, Esp, Tls], 0);
      leaves_esp_at_a_verdict(run);
    } else if let [at] = run.logged(ESP_DEAD)[..] {
      count(&ends.dead);
      running(run, &[Negotiating, Esp, Tls], 0);
      assert_eq!(at, run.last_heard(at) + secs(6) + NANO, "{run}");
      falls_back(run, at);
      assert_eq!(verdicts_due(run), [], "{run}");
    } else {
      count(&ends.stayed);
      stays_on_esp(run);
      // The gateway answered no probe, or the run ended too soon after that.
      assert_eq!(verdicts_due(run), [], "{run}");
    }
  });
  assert!(ends.verdicts.get() > 50 && ends.dead.get() > 0, "{ends:?}");
}

#[test]
fn loss_answered_with_an_unknown_spi() {
  let [stayed, left] = [const { Cell::new(0) }; 2];
  row("loss_answered_with_an_unknown_spi", |run| {
    if run.logged(LOSSY).is_empty() {
      stayed.set(stayed.get() + 1);
      stays_on_esp(run);
      assert_eq!(verdicts_due(run), [], "{run}");
      let strays = run.records.departures.iter().filter(|packet| packet.spi == Some(0xbad));
      let strays = u64::try_from(strays.count()).unwrap();
      // The run may end with the last one on its way.
      assert!((strays - 1..=strays).contains(&run.esp.unknown_spi), "{run}");
      assert!(strays > 350, "{run}");
    } else {
      left.set(left.get() + 1);
      running(run, &[Negotiating, Esp, Tls], 0);
      leaves_esp_at_a_verdict(run);
    }
    let keys = run.lines.iter().find(|(_, line)| line.text.starts_with("ESP keys "));
    let (_, keys) = keys.unwrap_or_else(|| panic!("{run}"));
    let shown = format!("dropped {} with an unknown SPI (last 0x00000bad)", run.esp.unknown_spi);
    assert!(keys.text.contains(&shown), "{run}");
  });
  assert!(stayed.get() > 0 && left.get() > 0, "{stayed:?} {left:?}");
}

/// Not a row: a gateway that sends before the device is up, as to a client
/// whose connections outlived its last tunnel. All of it reaches the device,
/// also what the core leaves in the socket.
#[test]
fn packets_from_before_the_device_is_up_reach_it() {
  let over_tls: (_, &[Transport]) = (only_tls("hip_report_needed"), &[Tls]);
  let over_esp: (_, &[Transport]) = (only("hip_report_needed"), &[Negotiating, Esp]);
  for (scenario, transports) in [over_tls, over_esp] {
    for (packets, over) in [(1, 0), (200, 0), (30, 300)] {
      let plan = Plan {
        greeting: Greeting {
          packets,
          over: millis(over),
        },
        ..Plan::new(scenario.clone())
      };
      at_every_seed(&plan, |run| {
        running(run, transports, 0);
        greeted(run, packets, 1);
        assert_eq!(run.left_in_the_socket > 0, packets == 200, "{run}");
      });
    }
  }
}

/// Not a row: the same, from a gateway that closes the tunnel around the time
/// the device is up.
#[test]
fn packets_from_before_a_tunnel_closed_reach_the_device() {
  let mut scenario = only_tls("hip_report_needed");
  // The tunnel starts within 320 ms, and the device is up after 0 to 300 ms.
  let at = At::Config(1, millis(350));
  scenario.gateway.faults.push(Fault::CloseTunnel { at });
  for packets in [1, 200] {
    let plan = Plan {
      greeting: Greeting {
        packets,
        ..Greeting::default()
      },
      ..Plan::new(scenario.clone())
    };
    let closed_before = Cell::new(0);
    at_every_seed(&plan, |run| {
      running(run, &[Tls], 1);
      greeted(run, packets, 2);
      let up = run.ups[0];
      let closed = run.records.configs[0].at + millis(350);
      closed_before.set(closed_before.get() + u64::from(closed < up));
    });
    assert!((1..SEEDS * 2).contains(&closed_before.get()), "{closed_before:?}");
  }
}

/// The device got every packet of the greetings of `tunnels` tunnels, in
/// order, and none before it was up.
#[track_caller]
fn greeted(run: &Run, packets: u16, tunnels: usize) {
  let numbers: Vec<u16> = run.greeted.iter().map(|(_, number)| *number).collect();
  assert_eq!(numbers, (0..packets).collect::<Vec<_>>().repeat(tunnels), "{run}");
  assert!(run.greeted[0].0 >= run.ups[0], "{run}");
}

/// Not a row: a disconnect at any moment of a session with a dead peer, a
/// reconnect loop and a return ends within the logout's 5 s and the script
/// that runs.
#[test]
fn a_disconnect_at_any_moment_ends_the_session_in_time() {
  for scenario in ["outage_on_tls", "outage_18_s"].map(only).into_iter().flat_map(both) {
    let runs = disconnects_at_any_moment(&scenario);
    let never_up = |run: &&Run| run.end.as_ref().unwrap().0.never_up;
    let logout_failed = |run: &&Run| !run.logged("Logout failed.").is_empty();
    assert!(runs.iter().any(|run| never_up(&run)));
    assert!(runs.iter().any(|run| logout_failed(&run)));
    assert!(runs.iter().any(|run| !never_up(&run) && !logout_failed(&run)));
  }
}

/// Rekeys and HIP checks beside the tunnel for most of the time, at a gateway
/// that is slow with each first answer.
fn always_busy() -> Vec<Scenario> {
  let mut on_esp = only("rekey_beside_esp_with_a_slow_gateway");
  on_esp.gateway = on_esp.gateway.config(|config| config.rekey_every(secs(5)));
  on_esp.gateway.faults.push(Fault::HipReportNeeded);
  on_esp.client.hip_interval = Some(2);
  let mut on_tls = on_esp.clone();
  on_tls.gateway.esp = None;
  [on_esp, on_tls].into_iter().flat_map(both).collect()
}

/// Whether work was under way beside the tunnel at `at`.
fn busy_at(run: &Run, at: Duration) -> bool {
  let ends = [HIP_DONE, HIP_AGAIN, REKEY].map(|line| run.logged(line)).concat();
  let last = |times: &[Duration]| times.iter().copied().filter(|time| *time < at).max();
  last(&run.beside) > last(&ends)
}

#[test]
fn a_disconnect_at_any_moment_of_the_work_beside_the_tunnel() {
  for base in always_busy() {
    let runs = disconnects_at_any_moment(&base);
    let busy = runs.iter().filter(|run| busy_at(run, run.device.until));
    assert!(busy.count() > 200);
  }
}

fn disconnects_at_any_moment(base: &Scenario) -> Vec<Run> {
  let disconnect = |seed: u64| {
    let at = millis(1 + seed * 100);
    let mut scenario = base.clone();
    scenario.duration = secs(60);
    scenario.actions = vec![(at, ClientAction::Disconnect)];
    // A disconnect during a rekey leaves the pings that wait for it.
    let rekey = at.saturating_sub(WRAPPER + ROUND);
    let from = base.window.map_or(rekey, |_| at.min(secs(10)));
    scenario.window = Some((At::Start(from), None));
    let run = run(&Plan::new(scenario), seed);
    assert_eq!(run.connect_end(), Some(ConnectEnd::Cancelled), "{run}");
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
    assert_eq!(run.measures.lost_outside_window, 0, "{run}");
    beside_the_tunnel(&run);
    if run.has_nlb() {
      has_the_vip(&run);
    }
    between(run.ended(), at, secs(5), &run);
    let up = run.ran().contains(&ScriptReason::Connect);
    assert_eq!(run.ran().last() == Some(&ScriptReason::Disconnect), up, "{run}");
    if up {
      // At once, or after the script that runs.
      between(run.scripts.last().unwrap().0, at, SCRIPT, &run);
    }
    run
  };
  (1..=400).map(disconnect).collect()
}

/// Not a row: whatever the times of pauses and of the faults, the session
/// runs on and loses nothing but what the faults cost.
#[test]
fn pauses_at_any_moment_leave_the_session_running() {
  let on_esp = matrix::scenarios("pause_on_esp").remove(0);
  let bases = [only("pause_during_the_reconnect_loop"), on_esp, only("outage_18_s")];
  for base in bases.into_iter().flat_map(both) {
    pauses_at_any_moment(&base, |_, _| {});
  }
}

/// What a pause stops is done after it.
#[test]
fn pauses_at_any_moment_of_the_work_beside_the_tunnel() {
  for base in always_busy() {
    let busy = Cell::new(0);
    pauses_at_any_moment(&base, |run, pauses| {
      for at in pauses {
        busy.set(busy.get() + u32::from(busy_at(run, *at)));
        assert!(run.logged(REKEY).iter().any(|rekey| rekey > at), "{run}");
        assert!(run.beside.iter().any(|begun| begun > at), "{run}");
      }
    });
    assert!(busy.get() > 150, "{busy:?}");
  }
}

fn pauses_at_any_moment(base: &Scenario, check: impl Fn(&Run, &[Duration])) {
  for seed in 1..=SEEDS {
    let mut scenario = base.clone();
    scenario.duration = secs(60);
    let pauses = [7_919, 104_729, 15_485_863].map(|prime| millis(3_000 + seed * prime % 30_000));
    scenario.actions = pauses.map(|at| (at, ClientAction::Pause)).to_vec();
    if base.name == "outage_18_s" {
      // A pause right after the tunnel's return cuts off what had waited.
      scenario.window = Some((At::secs(10), Some(At::secs(36))));
    }
    let run = run(&Plan::new(scenario), seed);
    assert_eq!(run.end, None, "{run}");
    assert_eq!(run.records.violations, [] as [String; 0], "{run}");
    assert_eq!(run.measures.lost_outside_window, 0, "{run}");
    beside_the_tunnel(&run);
    for at in pauses {
      assert!(run.reconnects.contains(&at), "{run}");
    }
    // The run may end during a rekey.
    let last = run.device.answers.last().unwrap();
    assert!(last.received > millis(59_900) - WRAPPER, "{run}");
    check(&run, &pauses);
  }
}

mod harness {
  //! The harness notices what it is there for.

  use super::*;

  #[test]
  fn a_run_repeats_itself_and_seeds_differ() {
    let plan = Plan::new(only("outage_on_tls"));
    let shown = |seed| run(&plan, seed).to_string();
    assert_eq!(shown(3), shown(3));
    assert_ne!(shown(3), shown(4));
  }

  #[test]
  fn a_lost_packet_shows() {
    for scenario in [only_tls("hip_report_needed"), only("hip_report_needed")] {
      let plan = Plan {
        sabotage: Sabotage::LosePackets(100),
        ..Plan::new(scenario)
      };
      let run = run(&plan, 1);
      assert!(run.measures.lost_outside_window > 0, "{run}");
      assert_eq!(run.records.violations, [] as [String; 0]);
    }
  }

  /// A client that does its HIP check inline, so that the tunnel waits for it.
  #[test]
  fn a_tunnel_that_waits_for_the_work_beside_it_shows() {
    let mut on_esp = only("rekey_beside_tls");
    on_esp.gateway.esp = only("hip_check_beside_esp").gateway.esp;
    for scenario in [
      only("hip_check_beside_esp"),
      only("hip_check_beside_tls"),
      only("rekey_beside_tls"),
      on_esp,
    ] {
      let plan = Plan {
        sabotage: Sabotage::HoldTunnel,
        ..Plan::new(scenario)
      };
      let run = run(&plan, 1);
      assert!(run.measures.longest_gap_rtt.unwrap() > secs(5), "{run}");
    }
  }

  #[test]
  #[should_panic(expected = "a packet for a device that is not up")]
  fn a_packet_for_a_device_that_is_not_up_shows() {
    let plan = Plan {
      greeting: Greeting {
        packets: 1,
        ..Greeting::default()
      },
      sabotage: Sabotage::DeviceUpLate,
      ..Plan::new(only_tls("hip_report_needed"))
    };
    run(&plan, 1);
  }

  #[test]
  fn two_frames_in_one_record_show() {
    let plan = Plan {
      sabotage: Sabotage::JoinRecords,
      ..Plan::new(only_tls("hip_report_needed"))
    };
    let run = run(&plan, 1);
    assert!(
      run.records.violations.iter().any(|text| text.contains("with 2 frames")),
      "{run}"
    );
  }
}
