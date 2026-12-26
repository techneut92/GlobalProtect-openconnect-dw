//! The connections through a proxy (design §3.19). [`FIRST`] is its address.

use tunnel_types::{ConnectEnd, Proxy, ProxyLogin};

use super::{esp::getconfig_with_keys, *};
use crate::{HipConfig, IpFamily};

const ESP_IS_OFF: &str = "A proxy is set, so ESP is off and the tunnel runs over TLS";
const REFUSED: &str = "The proxy proxy.example.com:3128 refused the user name or password";
const NEGOTIATION: &str = "SSL negotiation with gw.example.com";

fn through(url: &str) -> CoreConfig {
  let login = ProxyLogin::new("jdoe", "amber".to_owned());
  CoreConfig {
    proxy: Some(Proxy::parse(url).unwrap().with_login(login).unwrap()),
    ..config()
  }
}

fn through_a_proxy() -> CoreConfig {
  through("http://proxy.example.com:3128")
}

fn refused() -> ConnError {
  ConnError::Proxy("refused the user name or password".into())
}

/// A try of a reconnect has begun.
fn lost(config: CoreConfig) -> Rig {
  let (mut rig, conn) = Rig::up(config);
  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  rig
}

/// The helpers hold each lookup and connection to the proxy's host and
/// address, and the gateway's name for TLS.
#[test]
fn every_connection_goes_through_the_proxy_and_esp_is_off() {
  let hip = Some(HipConfig {
    interval: Duration::from_secs(100),
  });
  let mut rig = Rig::started(
    CoreConfig {
      dpd: Some(100_000),
      hip,
      ..through_a_proxy()
    },
    &[SECOND, FIRST],
  );
  assert_eq!(rig.texts()[0], ESP_IS_OFF);
  rig.refuse(SECOND);
  let conn = rig.open(FIRST);
  rig.configure(conn, &getconfig_with_keys(1));
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  let script = rig.next();
  let Action::RunScript { task, env, .. } = script else {
    panic!("{script:?}");
  };
  let gateway = Some("192.0.2.10".to_owned());
  assert!(env.contains(&("VPNGATEWAY".into(), gateway.clone())), "{env:?}");
  rig.script_done(task);
  assert_eq!(rig.next(), Action::CreateTun);
  rig.input(Input::TunUp { name: DEVICE.into() });
  rig.runs(ScriptReason::Connect);
  rig.quiet();
  assert_eq!(rig.transports(), [Transport::Tls]);
  let reported = rig.events.iter().find_map(|event| match event {
    Event::Settings(settings) => Some(settings.gateway_ip.clone()),
    _ => None,
  });
  assert_eq!(reported, Some(gateway));

  rig.secs(101);
  let beside = rig.connect_with(FIRST, &VerifyPolicy::KnownKey(KEY));
  rig.connected(beside, FIRST);
  rig.request(beside, "/ssl-vpn/hipreportcheck.esp");
  assert_eq!(rig.core.tunnel_conn(), Some(conn), "the tunnel goes on");
  rig.answer(beside, NO_HIP);
  while !rig.actions.is_empty() {
    assert_eq!(rig.next(), Action::Close { conn: beside });
  }

  rig.closed_by_gateway(conn);
  rig.closes(conn);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.configure(conn, &getconfig_with_keys(2));
  rig.request(conn, "/ssl-tunnel-connect.sslvpn");
  rig.data(conn, "START_TUNNEL");
  rig.runs(ScriptReason::Reconnect);
  rig.input(Input::Cancel);
  rig.closes(conn);
  rig.serve_logout(true);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
  assert_eq!(rig.count(ESP_IS_OFF), 1);
  assert_eq!(rig.count("Connected to 192.0.2.10:443"), 1);
}

#[test]
fn without_a_proxy_no_line_speaks_of_one() {
  let (rig, _) = Rig::up(config());
  assert!(!rig.texts().iter().any(|text| text.to_lowercase().contains("proxy")));
}

/// Such a proxy sends the tunnel's own connection to somewhere outside.
#[test]
fn a_proxy_on_this_machine_is_warned_about_when_the_tunnel_takes_all_traffic() {
  let warned = |url: &str, address: &str, configuration: &str| {
    let config = CoreConfig {
      ipv6: true,
      ..through(url)
    };
    let mut rig = Rig::started(config, &[address]);
    let conn = rig.open(address);
    rig.configure(conn, configuration);
    rig.request(conn, "/ssl-tunnel-connect.sslvpn");
    rig.data(conn, "START_TUNNEL");
    rig.runs(ScriptReason::PreInit);
    rig
      .texts()
      .into_iter()
      .filter(|line| line.contains("is on this machine"))
      .map(str::to_owned)
      .collect::<Vec<_>>()
  };
  let line = |address: &str, family: &str| {
    format!(
      "The proxy {address} is on this machine and the tunnel takes all {family} traffic. The server that the proxy \
       connects to needs a route of its own outside the tunnel, or the tunnel stops"
    )
  };
  let split = getconfig("10.0.0.2");
  let routes = "<member>10.99.0.0/16</member>";
  let with = |members: &str| split.replace(routes, members);
  let both = |members: &str| {
    let addresses = "<ip-address-v6>fd00::2</ip-address-v6></response>";
    with(members).replace("</response>", addresses)
  };
  let (local, url) = ("127.0.0.1:3128", "http://127.0.0.1:3128");
  for (configuration, family) in [
    (split.clone(), None),
    (with(""), Some("IPv4")),
    (
      with("<member>10.99.0.0/16</member><member>0.0.0.0/0</member>"),
      Some("IPv4"),
    ),
    (
      with("<member>0.0.0.0/1</member><member>128.0.0.0/128.0.0.0</member>"),
      Some("IPv4"),
    ),
    (with("<member>0/0</member>"), Some("IPv4")),
    (with("<member>10.0.0.0/8</member><member>192.0.0.0/2</member>"), None),
    (both(""), Some("IPv4 and IPv6")),
    (both(routes), Some("IPv6")),
    (both(&format!("{routes}<member>fd00:1::/32</member>")), None),
    (both(&format!("{routes}<member>::/0</member>")), Some("IPv6")),
  ] {
    let expected = family.map(|family| line(local, family));
    assert_eq!(
      warned(url, local, &configuration),
      Vec::from_iter(expected),
      "{configuration}"
    );
  }
  for (url, address) in [
    ("socks5://[::1]:1080", "[::1]:1080"),
    ("http://relay.example.com:3128", "127.0.0.9:3128"),
    // This machine's own address on every connection of the rig.
    ("http://192.0.2.77:3128", "192.0.2.77:3128"),
    ("http://relay.example.com:3128", "192.0.2.77:3128"),
    ("http://relay.example.com:3128", "[::ffff:192.0.2.77]:3128"),
  ] {
    let named = url.split_once("//").unwrap().1;
    assert_eq!(warned(url, address, &with("")), [line(named, "IPv4")]);
    assert_eq!(warned(url, address, &split), [""; 0]);
  }
  assert_eq!(warned("http://proxy.example.com:3128", FIRST, &with("")), [""; 0]);
}

/// It is compared with the address of the connection, which is the proxy's.
#[test]
fn the_address_that_the_gateway_gives_for_itself_is_not_compared() {
  for (config, compared) in [(config(), 1), (through_a_proxy(), 0)] {
    let mut rig = Rig::started(config, &[FIRST]);
    let conn = rig.open(FIRST);
    let itself = "<connected-gw-ip>198.51.100.1</connected-gw-ip></response>";
    rig.configure(conn, &getconfig("10.0.0.2").replace("</response>", itself));
    let differs = "Config XML <connected-gw-ip> address (198.51.100.1) differs";
    let lines = rig.texts().into_iter().filter(|line| line.starts_with(differs));
    assert_eq!(lines.count(), compared);
  }
}

#[test]
fn the_proxys_addresses_come_in_the_order_of_the_family() {
  let list = ["192.0.2.10:3128", "[2001:db8::1]:3128"];
  let config = CoreConfig {
    ip_family: IpFamily::V6,
    ..through_a_proxy()
  };
  let mut rig = Rig::started(config, &list);
  rig.refuse(list[1]);
  rig.refuse(list[0]);
  rig.failed_first(Failure::OutOfReach);
  assert!(rig.logged("Attempting to connect to proxy [2001:db8::1]:3128"));
  assert!(rig.logged("Failed to connect to host proxy.example.com"));
}

#[test]
fn tls_starts_after_the_proxys_handshake() {
  for (url, line) in [
    (
      "http://proxy.example.com:3128",
      "Requesting HTTP proxy connection to gw.example.com:443",
    ),
    (
      "socks5://proxy.example.com:1080",
      "Requesting SOCKS proxy connection to gw.example.com:443",
    ),
  ] {
    let mut rig = Rig::started(through(url), &[FIRST]);
    let conn = rig.connect(FIRST);
    assert!(!rig.logged(line));
    rig.input(Input::TcpConnected { conn });
    assert!(rig.logged(line) && !rig.logged(NEGOTIATION));
    rig.input(Input::ProxyConnected { conn });
    rig.input(Input::ProxyConnected { conn });
    assert_eq!(rig.count(NEGOTIATION), 1);
    rig.quiet();
  }
}

#[test]
fn a_refusal_ends_the_first_setup_and_tries_no_other_address() {
  let mut rig = Rig::started(through_a_proxy(), &[FIRST, SECOND]);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, refused());
  rig.quiet();
  rig.failed_first(Failure::OutOfReach);
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Exited(-5));
  assert_eq!(rig.last_error(), Some(REFUSED));
  assert!(rig.logged("Failed to open HTTPS connection to gw.example.com"));
  assert!(!rig.logged(NEGOTIATION));
  assert_eq!(rig.elapsed(), 0.0);
}

#[test]
fn a_reconnect_tries_again_after_a_refusal() {
  let mut rig = lost(through_a_proxy());
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.fail(conn, refused());
  rig.quiet();
  assert_eq!(rig.last_error(), Some(REFUSED));
  rig.secs(10);
  rig.runs(ScriptReason::AttemptReconnect);
  let conn = rig.open(FIRST);
  rig.serve_setup(conn);
  rig.runs(ScriptReason::Reconnect);
  assert!(rig.is_running());
}

/// Neither the tunnel nor the session suffers from a check that the proxy
/// refuses.
#[test]
fn a_refusal_beside_the_tunnel_leaves_it_alone() {
  let hip = Some(HipConfig {
    interval: Duration::from_secs(100),
  });
  let (mut rig, conn) = Rig::up(CoreConfig {
    dpd: Some(100_000),
    hip,
    ..through_a_proxy()
  });
  rig.secs(101);
  let beside = rig.connect_with(FIRST, &VerifyPolicy::KnownKey(KEY));
  rig.input(Input::TcpConnected { conn: beside });
  rig.fail(beside, refused());
  rig.quiet();
  assert!(rig.logged(REFUSED));
  assert_eq!(rig.core.tunnel_conn(), Some(conn));
}

#[test]
fn a_proxy_that_is_gone_is_named() {
  let mut rig = lost(through_a_proxy());
  rig.refuse(FIRST);
  assert!(rig.logged("Failed to reconnect to proxy proxy.example.com: Connection refused"));
  rig.quiet();
}

#[test]
fn a_handshake_has_the_time_of_its_exchange() {
  let line =
    |seconds| format!("The proxy proxy.example.com:3128 did not answer the request for the gateway within {seconds} s");
  let mut rig = Rig::started(through_a_proxy(), &[FIRST, SECOND]);
  let conn = rig.connect(FIRST);
  rig.secs(9);
  rig.input(Input::TcpConnected { conn });
  rig.pass(Duration::from_millis(20_999));
  rig.quiet();
  rig.pass(Duration::from_millis(1));
  rig.closes(conn);
  rig.failed_first(Failure::OutOfReach);
  assert_eq!(rig.last_error(), Some(line(30).as_str()));

  // Once the proxy connected, it is the gateway that is slow.
  let mut rig = Rig::started(through_a_proxy(), &[FIRST]);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.input(Input::ProxyConnected { conn });
  rig.secs(30);
  rig.closes(conn);
  let slow = "The gateway did not answer the configuration request within 30 s";
  assert_eq!(rig.last_error(), Some(slow));

  let (mut rig, conn) = Rig::up(through_a_proxy());
  rig.input(Input::Cancel);
  rig.closes(conn);
  rig.runs(ScriptReason::Disconnect);
  let logout = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn: logout });
  rig.secs(5);
  rig.closes(logout);
  assert!(rig.logged(&line(5)) && rig.logged("Logout failed."));
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
}

#[test]
fn a_disconnect_ends_the_handshake_at_once() {
  let mut rig = Rig::started(through_a_proxy(), &[FIRST]);
  let conn = rig.connect(FIRST);
  rig.input(Input::TcpConnected { conn });
  rig.secs(2);
  rig.input(Input::Cancel);
  rig.closes(conn);
  rig.quiet();
  assert_eq!(rig.ended().connect_end(), ConnectEnd::Cancelled);
  assert_eq!(rig.elapsed(), 2.0);
}

/// The proxy is asked for the other host, at the address that it has still.
#[test]
fn a_redirect_moves_the_session_but_not_the_proxy() {
  let mut rig = lost(through_a_proxy());
  let conn = rig.open(FIRST);
  rig.request(conn, "/ssl-vpn/getconfig.esp");
  let headers = "Location: https://other.example.com:8443/x\r\n";
  rig.data(conn, response("302 Found", headers, ""));
  rig.closes(conn);
  rig.secs(10);
  rig.runs(ScriptReason::AttemptReconnect);
  let action = rig.next();
  let Action::Connect {
    addr,
    server_name,
    port,
    proxy,
    ..
  } = action
  else {
    panic!("{action:?}");
  };
  assert_eq!(addr, FIRST.parse().unwrap());
  assert_eq!((server_name.as_str(), port), ("other.example.com", 8443));
  assert_eq!(proxy, through_a_proxy().proxy);
}
