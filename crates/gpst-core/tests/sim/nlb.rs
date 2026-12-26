//! The rows of a gateway behind a load balancer (§3.18). Every other row runs
//! there too, by [`runs`].

use gp_testgw::nlb::{PRIVATE_GATEWAY, VIP6};

use super::*;

const GETCONFIG_ADDRESS: &str = "10.0.0.2";
const DNS: Option<&str> = Some("10.107.0.53 10.107.0.54");
const ESTABLISHED: &str = "NLB tunnel-control established: vip=10.107.0.108 inner_gw=10.107.0.1";
const UNANSWERED: &str = "NLB tunnel-control failed: no valid response after 3 requests";
const RESTORED: &str = "NLB tunnel restored by ESP keepalive; tunnel-control exchange not required";
const HS_KEY_NEEDED: &str = "NLB requires a 256-bit hs-key for the tunnel-control exchange";

/// What the connect script set up: the addresses, the DNS servers and the
/// access routes.
#[track_caller]
fn set_up_with(run: &Run, ip: &str, ipv6: Option<&str>, dns: Option<&str>, routes: &[&str]) {
  assert_eq!(run.variable("INTERNAL_IP4_ADDRESS"), Some(ip), "{run}");
  assert_eq!(run.variable("INTERNAL_IP6_ADDRESS"), ipv6, "{run}");
  assert_eq!(run.variable("INTERNAL_IP4_DNS"), dns, "{run}");
  assert_eq!(run.access_routes(), routes, "{run}");
}

/// One request a second from the first probes of the only configuration on,
/// and what the gateway did with each.
#[track_caller]
fn asks(run: &Run, answered: &[bool]) {
  let first = run.logged("Send ESP probes")[0];
  let at: Vec<Duration> = (0..answered.len()).map(|nth| first + secs(nth as u64)).collect();
  assert_eq!(run.asked_nlb(), at, "{run}");
  let heard: Vec<bool> = run.control_requests(1).iter().map(|(_, answered)| *answered).collect();
  assert_eq!(heard, answered, "{run}");
}

/// Never over ESP, so never a control request either.
#[track_caller]
fn asks_nothing(run: &Run) {
  assert!(run.asked_nlb().is_empty(), "{run}");
  assert!(run.records.control_requests.is_empty(), "{run}");
}

/// How many tunnel GETs the gateway answered with a `110 ` line.
fn lines_with_addresses(run: &Run) -> usize {
  run.records.connections.iter().filter(|conn| conn.nlb_line).count()
}

/// No request was answered: TLS 5 s after the first one.
#[track_caller]
fn unanswered(run: &Run) {
  running_after(run, &[Negotiating, Tls], secs(5));
  asks(run, &[false; 3]);
  assert_eq!(run.once(UNANSWERED), run.asked_nlb()[2] + secs(1), "{run}");
  let reason = run.once("NLB tunnel control did not complete after 3 request(s)");
  assert_eq!(reason, run.asked_nlb()[0] + secs(5), "{run}");
  assert_eq!(run.once(FALLBACK), reason, "{run}");
  assert_eq!(run.measures.requests_per_connection[0], SETUP_REQUESTS, "{run}");
  let get = &run.records.connections[0].requests[2].http.target;
  assert!(get.contains("&install=yes&"), "{get}: {run}");
  assert_eq!(run.measures.lost, 0, "{run}");
}

#[test]
fn nlb_on_esp() {
  row("nlb_on_esp", |run| {
    running(run, &[Negotiating, Esp], 0);
    unnoticed(run);
    asks(run, &[true]);
    let established = run.once(ESTABLISHED);
    assert_eq!(run.probes(Duration::ZERO)[..3], [established; 3], "{run}");
    // A default route covers the private gateway.
    let routes: &[&str] = match run.name.as_str() {
      "nlb_on_esp" => &["10.1.0.0/16", "10.107.0.0/24", "10.107.0.1/32"],
      _ => &[],
    };
    set_up_with(run, VIP, None, DNS, routes);
    assert_eq!(run.connects.len(), 2, "the logout has the second one: {run}");
  });
}

#[test]
fn nlb_answer_lost_twice() {
  row("nlb_answer_lost_twice", |run| {
    running_after(run, &[Negotiating, Esp], secs(2));
    unnoticed(run);
    asks(run, &[false, false, true]);
    set_up_with(run, VIP, None, DNS, &[]);
  });
}

#[test]
fn nlb_without_an_answer() {
  row("nlb_without_an_answer", |run| {
    unanswered(run);
    assert_eq!(lines_with_addresses(run), 1, "{run}");
    set_up_with(run, VIP, None, None, &[]);
  });
}

#[test]
fn nlb_plain_start_tunnel() {
  row("nlb_plain_start_tunnel", |run| {
    unanswered(run);
    assert_eq!(lines_with_addresses(run), 0, "{run}");
    run.once("NLB SSL tunnel response: START_TUNNEL len=12");
    set_up_with(run, GETCONFIG_ADDRESS, None, None, &[]);
  });
}

#[test]
fn nlb_on_tls() {
  row("nlb_on_tls", |run| {
    running(run, &[Tls], 0);
    unnoticed(run);
    asks_nothing(run);
    assert_eq!(lines_with_addresses(run), 1, "{run}");
    assert_eq!(run.measures.requests_per_connection[0], SETUP_REQUESTS, "{run}");
    set_up_with(run, VIP, None, None, &[]);
  });
}

#[test]
fn nlb_on_tls_ipv6() {
  row("nlb_on_tls_ipv6", |run| {
    running(run, &[Tls], 0);
    unnoticed(run);
    asks_nothing(run);
    assert_eq!(lines_with_addresses(run), 1, "{run}");
    set_up_with(run, VIP, Some(VIP6), None, &[]);
  });
}

/// Every configuration has an exchange of its own, which takes the rekey one
/// more round trip.
#[test]
fn nlb_rekey() {
  row("nlb_rekey", |run| {
    running(run, &[Negotiating, Esp].repeat(3), 2);
    hardly_noticed(run);
    each_after(&run.logged(PREPARING), &configured(run), secs(15), run);
    assert_eq!(run.records.configs.len(), 3, "{run}");
    for config in 1..=3 {
      assert!(matches!(run.control_requests(config)[..], [(_, true)]), "{run}");
    }
    assert_eq!(run.logged(ESTABLISHED).len(), 3, "{run}");
    for (rekey, established) in run.logged(REKEY).iter().zip(&run.logged(ESTABLISHED)[1..]) {
      between(*established, *rekey, ROUND + SCRIPT, run);
    }
    set_up_with(run, VIP, None, DNS, &[]);
  });
}

#[test]
fn nlb_outage_18_s() {
  row("nlb_outage_18_s", |run| {
    running(run, &[Negotiating, Esp, Negotiating, Esp], 1);
    let dead = run.once(ESP_DEAD);
    assert_eq!(dead, run.last_heard(dead) + secs(6) + NANO, "{run}");
    let closed = run.once("NLB UDP socket closed; restoration will try ESP before tunnel control");
    assert_eq!(closed, dead, "{run}");
    let reason = run.once("NLB tunnel restoration did not receive a valid ESP response");
    assert_eq!((reason, run.once(FALLBACK)), (dead, dead), "{run}");
    assert_eq!(run.logged(RESTORING), [], "the attempt is over 5 s old: {run}");
    // The outage outlasts the fallback too.
    assert_eq!(lines_with_addresses(run), 0, "{run}");
    assert_eq!(run.records.configs.len(), 2, "{run}");
    for config in 1..=2 {
      assert!(matches!(run.control_requests(config)[..], [(_, true)]), "{run}");
    }
    let (up, _) = run.transports[3];
    between(up, run.logged(ESTABLISHED)[1], ROUND, run);
  });
}

#[test]
fn nlb_pause() {
  row("nlb_pause", |run| {
    let pause = secs(20);
    running(run, &[Negotiating, Esp, Negotiating, Esp], 1);
    assert_eq!(run.once(RESUMED), pause, "{run}");
    assert_eq!(run.once(RESTORING), pause, "{run}");
    assert_eq!(run.sockets[1..], [pause], "{run}");
    let sent = run.probes(pause).iter().filter(|at| **at == pause).count();
    assert_eq!(sent, 1, "{run}");
    between(run.once(RESTORED), pause, millis(10), run);
    assert_eq!(run.once(RESTORED), run.transports[3].0, "{run}");
    asks(run, &[true]);
    assert_eq!(run.measures.gateway_load.getconfigs, 1, "{run}");
    // The answers of 20 ms may meet a closed socket.
    assert!(run.measures.lost <= 1, "{run}");
    assert!(run.measures.longest_gap_rtt.unwrap() < STEADY * 2 + ROUND, "{run}");
  });
}

/// The line gives the client its address, and asks nothing of the next
/// configuration (design §3.18, N2).
#[test]
fn nlb_110_line_without_elements() {
  row("nlb_110_line_without_elements", |run| {
    running(run, &[Tls], 1);
    asks_nothing(run);
    assert_eq!(lines_with_addresses(run), 2, "before and after the close: {run}");
    assert_eq!(run.measures.requests_per_connection[1], SETUP_REQUESTS, "{run}");
    assert_eq!(run.connects.len(), 3, "back at the first try: {run}");
    assert_eq!(run.logged(HS_KEY_NEEDED), [], "{run}");
    set_up_with(run, VIP, None, None, &[]);
  });
}

/// No exchange without a key of 256 bits, and TLS from the start (design §3.18,
/// N3).
#[test]
fn nlb_incomplete() {
  row("nlb_incomplete", |run| {
    running(run, &[Tls], 0);
    unnoticed(run);
    asks_nothing(run);
    run.once(HS_KEY_NEEDED);
    assert_eq!(run.measures.requests_per_connection[0], SETUP_REQUESTS, "{run}");
    set_up_with(run, VIP, None, None, &[]);
  });
}

/// Over TLS at a reconnect, and over ESP at a rekey (design §3.18, N5).
#[test]
fn nlb_first_address_repeated() {
  row("nlb_first_address_repeated", |run| {
    let dns = if run.name == "nlb_first_address_repeated" {
      running(run, &[Tls], 1);
      assert_eq!(run.connects.len(), 3, "back at the first try: {run}");
      None
    } else {
      running(run, &[Negotiating, Esp].repeat(2), 1);
      hardly_noticed(run);
      DNS
    };
    set_up_with(run, VIP, None, dns, &[]);
    let different = |line: &str| line.contains("different Legacy IP");
    assert!(!run.lines.iter().any(|(_, line)| different(&line.text)), "{run}");
  });
}

/// Not a row: the gateway hears nothing of a pause. The keepalive goes
/// unanswered for 2 s, and the exchange that follows brings ESP back.
#[test]
fn a_keepalive_lost_after_a_pause_gives_a_new_exchange() {
  let pause = secs(20);
  let mut scenario = only("nlb_pause");
  let outage = [pause, secs(21)].map(At::Start);
  scenario.gateway.faults.push(Fault::Outage {
    from: outage[0],
    until: outage[1],
  });
  scenario.window = Some((outage[0], Some(At::Start(secs(22) + ROUND))));
  at_every_seed(&Plan::new(scenario), |run| {
    running(run, &[Negotiating, Esp, Negotiating, Esp], 1);
    assert_eq!(run.once(RESTORING), pause, "{run}");
    let again = run.once("NLB restoration keepalive timed out; restarting tunnel control");
    assert_eq!(again, pause + secs(2), "{run}");
    assert_eq!(run.asked_nlb()[1..], [again], "{run}");
    assert_eq!(run.logged(RESTORED), [], "{run}");
    between(run.transports[3].0, again, ROUND, run);
    let load = run.measures.gateway_load;
    assert_eq!((load.connections, load.getconfigs), (2, 1), "{run}");
  });
}

/// Not a row: the gateway's port is closed as the keepalive comes, and opens
/// again before the next one.
#[test]
fn a_keepalive_refused_after_a_pause_goes_out_again() {
  let pause = secs(20);
  let plan = Plan {
    udp_closed_again: Some((At::Start(pause), Some(At::Start(pause + millis(500))))),
    ..Plan::new(only("nlb_pause"))
  };
  at_every_seed(&plan, |run| {
    assert_eq!(run.end, None, "{run}");
    assert_eq!(run.carriers(), [Negotiating, Esp, Negotiating, Esp], "{run}");
    let refused = *run.logged("ESP receive error: Connection refused").last().unwrap();
    between(refused, pause, ROUND, run);
    let restoring = run.logged(RESTORING);
    assert_eq!(restoring.len(), 2, "{run}");
    between(restoring[1], pause + secs(1), ROUND, run);
    between(run.once(RESTORED), restoring[1], ROUND, run);
    assert_eq!(run.asked_nlb().len(), 1, "{run}");
  });
}

/// Every family of the client gets its route where the family has any.
#[test]
fn a_split_tunnel_has_a_route_to_the_private_gateway_over_tls_too() {
  let mut scenario = only("nlb_on_tls_ipv6");
  scenario.gateway = scenario.gateway.config(|mut config| {
    config.access_routes = vec!["10.1.0.0/16".to_owned()];
    config
  });
  at_every_seed(&Plan::new(scenario), |run| {
    let private = format!("{PRIVATE_GATEWAY}/32");
    set_up_with(run, VIP, Some(VIP6), None, &["10.1.0.0/16", &private]);
  });
}
