//! The whole service over its pipe: the real sign-in, the real engine and
//! gp-testgw on loopback. Only the adapter is not there: one end of a pair of
//! sockets stands for it. The network is a fake, or the one for tests, which
//! refuses these gateways before it makes a call.

use std::net::{SocketAddr, UdpSocket};
use std::path::Path;

use gp_protocol::{AuthCredential, ConnectedInfo, Failure, Secret, TunnelTransport};
use gp_testgw::device::{self, Device};
use gp_testgw::scenario::DeviceKnobs;
use gp_testgw::{At, ConfigTemplate, Fault, Gateway, RequestKind, Setup};
use gpapi::utils::cng::FakeCard;
use gpst::{Network as Tun, ScriptReason, ScriptStatus, Spec, TestHooks};

use super::*;
use crate::attempt::fake::on_a_card;
use crate::auth_flow::GatewayAuth;
use crate::native;
use crate::network::TunnelNetwork;
use crate::network::fake::FakeNetwork;
use crate::vpn_task::engine_tests::demanding;
use crate::vpn_task::{Resumer, System, VpnTunnel};

struct Computer {
  resumer: Resumer,
  adapters: Arc<Mutex<Vec<Adapter>>>,
}

/// The other end of what a tunnel has for an adapter.
struct Adapter {
  program: Device,
  own: SocketAddr,
  tunnel: SocketAddr,
}

/// The service with `network`. A program pings through each tunnel.
fn service(network: TunnelNetwork) -> Front<Computer> {
  let adapters = Arc::<Mutex<Vec<Adapter>>>::default();
  let made = Arc::clone(&adapters);
  let inject = move |spec: &mut Spec| {
    let (tun, device) = device::pair().unwrap();
    let (own, tunnel) = (device.local_addr().unwrap(), tun.local_addr().unwrap());
    let knobs = DeviceKnobs {
      interval: Duration::from_millis(20),
      ..DeviceKnobs::default()
    };
    locked(&made).push(Adapter {
      program: Device::start(device, Instant::now(), &knobs).unwrap(),
      own,
      tunnel,
    });
    let Tun::Device { script, .. } = &spec.network else {
      unreachable!();
    };
    spec.network = Tun::Injected {
      fd: tun.into(),
      script: Some(Arc::clone(script)),
    };
    TestHooks::default()
  };
  let engine = native::Builder::new(network.clone()).injected(Box::new(inject));
  let tunnel = VpnTunnel::with(Arc::new(engine), Arc::new(System { network }));
  let computer = Computer {
    resumer: tunnel.resumer(),
    adapters,
  };
  let auth = GatewayAuth {
    settings: fake::no_settings(),
  };
  front_of(computer, Machine::new(auth, tunnel))
}

fn faked(network: &Arc<FakeNetwork>) -> Front<Computer> {
  service(TunnelNetwork::fake(Arc::clone(network) as _, || None))
}

/// The app has looked at the gateway, which takes one look only, and then any
/// number of sign-ins.
async fn app_for<R>(front: &Front<R>, gateway: &Gateway) -> App {
  app_asking(front, &sign_in(gateway)).await
}

async fn app_asking<R>(front: &Front<R>, request: &Value) -> App {
  let mut app = front.app(me()).await;
  let prompt = look(&mut app, &request["target"]).await;
  assert_eq!(prompt["prompt"]["kind"], "password", "{prompt}");
  app
}

/// What the service says of a look at `target`.
async fn look(app: &mut App, target: &Value) -> Value {
  let deadline = Instant::now() + WAIT;
  loop {
    let reply = app.call(Method::Probe, json!({ "target": target })).await;
    // The tests of this program run side by side, and share what one service has
    // room for. The last look of another user can still be ending, too.
    let full = match &reply {
      Ok(reply) => {
        let detail = reply["failure"]["detail"].as_str();
        detail.is_some_and(|detail| detail.starts_with("Too many probes"))
      }
      Err(refusal) => refusal.code == ErrorCode::Busy,
    };
    if !full || Instant::now() >= deadline {
      return reply.unwrap();
    }
    sleep(Duration::from_millis(5)).await;
  }
}

fn sign_in(gateway: &Gateway) -> Value {
  let mut request = fake::request();
  request.target.server = format!("127.0.0.1:{}", gateway.port());
  request.target.as_gateway = true;
  request.target.client_certificate = None;
  request.target.ignore_tls_errors = true;
  request.credential = AuthCredential::Password {
    username: "jdoe".into(),
    password: Secret::new("the password of a test"),
  };
  serde_json::to_value(request).unwrap()
}

fn info(state: ServiceState) -> ConnectedInfo {
  match state.state {
    VpnState::Connected { info } => *info,
    other => panic!("{other:?}"),
  }
}

/// Why the attempt that the app starts now fails.
async fn failure(app: &mut App, gateway: &Gateway) -> Failure {
  failure_of(app, sign_in(gateway)).await
}

async fn failure_of(app: &mut App, request: Value) -> Failure {
  app.call(Method::ConnectAuth, request).await.unwrap();
  match reason(&app.until("disconnected").await) {
    DisconnectReason::Failed { failure } => failure.clone(),
    other => panic!("{other:?}"),
  }
}

/// Waits until an answer to a ping came out of the tunnel after `bytes`, and
/// returns how many came by then.
async fn traffic(app: &mut App, bytes: u64) -> u64 {
  let deadline = Instant::now() + WAIT;
  loop {
    let counters = app.call(Method::Statistics, Value::Null).await.unwrap();
    let received = counters["rxBytes"].as_u64().unwrap();
    if received > bytes && counters["txBytes"].as_u64() > Some(0) {
      return received;
    }
    assert!(Instant::now() < deadline, "no traffic: {counters}");
    sleep(Duration::from_millis(5)).await;
  }
}

#[test]
fn each_tunnel_gets_the_network_and_gives_it_back() {
  block_on(async {
    let network = Arc::<FakeNetwork>::default();
    let front = faked(&network);
    let gateway = Gateway::start(Setup::default().sign_in());
    let mut app = app_for(&front, &gateway).await;
    // Over ESP the engine asks for no network after a wake-up, so what the
    // service does itself is all that repairs the way to the gateway.
    for (attempt, transport, again) in [
      (1, TunnelTransport::Esp, &["repair"][..]),
      (
        2,
        TunnelTransport::Tls,
        &["repair", "attempt-reconnect", "reconnect"][..],
      ),
    ] {
      let mut request = sign_in(&gateway);
      request["tunnel"]["noDtls"] = json!(transport != TunnelTransport::Esp);
      let started = app.call(Method::ConnectAuth, request).await;
      assert_eq!(started.unwrap(), json!(attempt));
      let mut up = info(app.until("connected").await);
      assert_eq!(network.take(), ["pre-init", "connect"]);
      while up.transport != transport {
        up = info(app.until("connected").await);
      }
      assert_eq!(up.tunnel.ipv4.unwrap().address, "10.0.0.2");
      assert_eq!(up.tunnel.gateway_ip, "127.0.0.1");
      let received = traffic(&mut app, 0).await;

      front.rig.resumer.resume().await;
      app.until("reconnecting").await;
      app.until("connected").await;
      wait_until("no reconnect", || network.asked().len() >= again.len()).await;
      traffic(&mut app, received).await;
      assert_eq!(network.take(), again);

      app.call(Method::Disconnect, Value::Null).await.unwrap();
      assert_eq!(reason(&app.until("disconnected").await), &DisconnectReason::User);
      let after = network.take();
      assert_eq!(after.iter().filter(|asked| *asked == "disconnect").count(), 1);
      assert!(after.iter().any(|asked| asked == "revert DNS"), "{after:?}");
      assert_eq!(gateway.records().count(RequestKind::Logout), attempt);
      assert_eq!(app.call(Method::Statistics, Value::Null).await.unwrap(), Value::Null);
    }

    // What the last one could not take back, a wake-up without a tunnel does.
    network.take();
    front.rig.resumer.resume().await;
    assert_eq!(network.take(), ["repair"]);
  });
}

/// After a sleep the session with the adapter can be dead. The engine ends then,
/// with a logout, and the service tries it with another adapter and the same
/// cookie. gp-testgw takes that one. A gateway that does not ends the attempt, and
/// the user signs in again.
#[test]
fn a_wake_up_without_the_adapter_makes_another_one() {
  block_on(async {
    let network = Arc::<FakeNetwork>::default();
    let front = faked(&network);
    let gateway = Gateway::start(Setup::default().sign_in());
    let mut app = app_for(&front, &gateway).await;
    app.call(Method::ConnectAuth, sign_in(&gateway)).await.unwrap();
    app.until("connected").await;
    traffic(&mut app, 0).await;
    network.take();
    // The look at the gateway and the sign-in.
    let before = gateway.records().count(RequestKind::Other);

    let adapters = &front.rig.adapters;
    let Adapter { program, own, tunnel } = locked(adapters).pop().unwrap();
    drop(program);
    front.rig.resumer.resume().await;
    // The tunnel finds out when an answer to a ping does not arrive any more.
    let found = async {
      while locked(adapters).is_empty() {
        if let Ok(socket) = UdpSocket::bind(own)
          && socket.connect(tunnel).is_ok()
        {
          for number in 0..20 {
            let _ = socket.send(&device::ping(number).packet());
          }
        }
        sleep(Duration::from_millis(20)).await;
      }
    };
    timeout(WAIT, found).await.expect("no other adapter");
    let first = |name: &str| network.asked().iter().position(|asked| asked == name);
    wait_until("no other tunnel", || first("connect").is_some()).await;
    assert!(first("disconnect").is_some(), "{:?}", network.asked());
    assert!(first("disconnect") < first("pre-init"), "{:?}", network.asked());
    let answers = || locked(adapters)[0].program.log().answers.len();
    wait_until("no traffic", || answers() > 0).await;
    assert_eq!(gateway.records().count(RequestKind::Other), before);
    assert_eq!(gateway.records().count(RequestKind::Logout), 1);
    app.call(Method::Disconnect, Value::Null).await.unwrap();
  });
}

#[test]
fn a_connection_that_the_gateway_ends_comes_back_with_the_routes_repaired() {
  block_on(async {
    let network = Arc::<FakeNetwork>::default();
    let front = faked(&network);
    let cut = Fault::CloseTunnel {
      at: At::Config(1, Duration::from_secs(1)),
    };
    let gateway = Gateway::start(Setup::tls_only().fault(cut).sign_in());
    let mut app = app_for(&front, &gateway).await;
    app.call(Method::ConnectAuth, sign_in(&gateway)).await.unwrap();
    app.until("connected").await;
    let received = traffic(&mut app, 0).await;
    let all = ["pre-init", "connect", "attempt-reconnect", "reconnect"];
    wait_until("no reconnect", || network.asked().len() >= all.len()).await;
    assert_eq!(network.take(), all);
    traffic(&mut app, received).await;
    app.call(Method::Disconnect, Value::Null).await.unwrap();
  });
}

/// [`sign_in`] with the certificate of `card`, whose key has the name `container`.
fn with_card(gateway: &Gateway, card: &FakeCard, container: &str) -> Value {
  let mut request = sign_in(gateway);
  request["target"]["clientCertificate"] = serde_json::to_value(on_a_card(card, container)).unwrap();
  request
}

/// Each connection to this gateway needs a signature of the card: the look at it,
/// the login, the tunnel, its next one after a wake-up and the logout.
#[test]
fn a_smart_card_signs_from_the_first_look_to_the_logout() {
  for (name, card) in [
    ("the-card-with-ecdsa", FakeCard::new()),
    ("the-card-with-rsa", FakeCard::with_rsa()),
  ] {
    block_on(async {
      let network = Arc::<FakeNetwork>::default();
      let front = faked(&network);
      let gateway = demanding(Setup::tls_only().sign_in());
      let request = with_card(&gateway, &card, name);
      let mut app = app_asking(&front, &request).await;
      app.call(Method::ConnectAuth, request).await.unwrap();
      app.until("connected").await;
      let received = traffic(&mut app, 0).await;
      let signed = card.card().signed_for.len();
      assert!(signed >= 3, "{name}: {signed}");

      front.rig.resumer.resume().await;
      app.until("reconnecting").await;
      app.until("connected").await;
      traffic(&mut app, received).await;
      assert!(card.card().signed_for.len() > signed, "{name}");

      app.call(Method::Disconnect, Value::Null).await.unwrap();
      assert_eq!(reason(&app.until("disconnected").await), &DisconnectReason::User);
      assert_eq!(gateway.records().count(RequestKind::Logout), 1);
      let card = card.card();
      assert_eq!((card.wrong_tries, card.most_at_once), (0, 1), "{name}");
    });
  }
}

#[test]
fn a_card_that_refuses_the_pin_gets_it_once_and_one_that_is_gone_never() {
  block_on(async {
    let front = faked(&Arc::default());
    let gateway = demanding(Setup::tls_only().sign_in());
    let card = FakeCard::new();
    card.card().pin = "another-pin".into();
    let mut app = front.app(me()).await;
    let request = with_card(&gateway, &card, "the-card-with-another-pin");
    let failure = failure_of(&mut app, request).await;
    assert_eq!(failure.kind, FailureKind::PinIncorrect, "{}", failure.detail);
    let tries = |card: &FakeCard| {
      let card = card.card();
      (card.pins_given, card.wrong_tries)
    };
    assert_eq!(tries(&card), (1, 1));

    let card = FakeCard::new();
    card.pull();
    let request = with_card(&gateway, &card, "the-card-that-is-gone");
    let failure = failure_of(&mut app, request).await;
    assert_eq!(failure.kind, FailureKind::TokenRemoved, "{}", failure.detail);
    assert_eq!(tries(&card), (0, 0));
  });
}

/// Windows keeps a PIN for a process, and each look and each connection has one of
/// its own. So the card counts each wrong PIN, and a changed one works at once.
#[test]
fn no_look_goes_by_the_pin_of_an_earlier_one() {
  block_on(async {
    let front = faked(&Arc::default());
    // Each answers one look. A refused PIN ends one before the gateway is asked.
    let gateways = [(); 4].map(|()| demanding(Setup::tls_only().sign_in()));
    let card = FakeCard::new();
    let with_pin = |gateway: &Gateway, pin: &str| {
      let mut request = with_card(gateway, &card, "the-card-whose-pin-changes");
      request["target"]["clientCertificate"]["pin"] = pin.into();
      request["target"].take()
    };
    let mut app = app_asking(&front, &json!({ "target": with_pin(&gateways[0], FakeCard::PIN) })).await;
    let mut other = front.app(another()).await;
    for (app, gateway, wrong) in [
      (&mut app, &gateways[1], "guess-1"),
      (&mut other, &gateways[2], "guess-2"),
    ] {
      let answer = look(app, &with_pin(gateway, wrong)).await;
      assert_eq!(answer["failure"]["kind"]["code"], "pinIncorrect", "{answer}");
      let answer = look(app, &with_pin(gateway, FakeCard::PIN)).await;
      assert_eq!(answer["prompt"]["kind"], "password", "{answer}");
    }
    assert_eq!(card.card().wrong_tries, 2);

    card.card().pin = "a-new-pin".into();
    let answer = look(&mut app, &with_pin(&gateways[3], "a-new-pin")).await;
    assert_eq!(answer["prompt"]["kind"], "password", "{answer}");
    assert_eq!(card.card().wrong_tries, 2);
  });
}

/// The app shows the kind. The rest is for its log, and has to say what is
/// wrong with this machine.
#[test]
fn a_network_that_cannot_be_set_up_says_why_and_the_next_one_can() {
  let reason_of_windows = "the address of IPv4: an adapter has it already";
  block_on(async {
    let network = Arc::<FakeNetwork>::default();
    let front = faked(&network);
    let gateway = Gateway::start(Setup::default().sign_in());
    let mut app = app_for(&front, &gateway).await;
    for (at, name, asked) in [
      (ScriptReason::PreInit, "pre-init", &["pre-init"][..]),
      (
        ScriptReason::Connect,
        "connect",
        &["pre-init", "connect", "disconnect"][..],
      ),
    ] {
      let refused = ScriptStatus::NotStarted(reason_of_windows.into());
      *locked(&network.fails) = Some((at, refused));
      let failure = failure(&mut app, &gateway).await;
      assert_eq!(failure.kind, FailureKind::TunnelFailed);
      let detail = format!("The network cannot be set up ({name}): {reason_of_windows}");
      assert_eq!(failure.detail, detail);
      assert_eq!(failure.server, Some(format!("127.0.0.1:{}", gateway.port())));
      let mut done = network.take();
      done.retain(|asked| asked != "revert DNS");
      assert_eq!(done, asked);
    }
    locked(&network.fails).take();
    app.call(Method::ConnectAuth, sign_in(&gateway)).await.unwrap();
    app.until("connected").await;
    app.call(Method::Disconnect, Value::Null).await.unwrap();
  });
}

#[test]
fn a_machine_that_can_have_no_tunnel_now_asks_the_gateway_nothing() {
  const WHY: &str = "Another VPN is up on the adapter Office (Example Tunnel). Disconnect it first";
  block_on(async {
    let network = Arc::<FakeNetwork>::default();
    let front = service(TunnelNetwork::fake(Arc::clone(&network) as _, || Some(WHY.into())));
    let gateway = Gateway::start(Setup::default().sign_in());
    let mut app = front.app(me()).await;
    let failure = failure(&mut app, &gateway).await;
    assert_eq!(
      (failure.kind, failure.detail.as_str()),
      (FailureKind::TunnelFailed, WHY)
    );
    assert!(gateway.records().connections.is_empty());
    assert!(network.asked().is_empty(), "{:?}", network.asked());
  });
}

/// It is the real network of a service for tests. Each of these is refused
/// before the first call that would change something.
#[test]
fn the_network_for_tests_takes_no_other_address_and_no_default_route() {
  let state = tempfile::tempdir().unwrap();
  block_on(async {
    let front = service(TunnelNetwork::for_tests(state.path()).unwrap());
    for (what, config) in [
      (
        "the address 10.0.0.2/32",
        ConfigTemplate {
          ip_address: Some("10.0.0.2".into()),
          ..ConfigTemplate::on_an_adapter()
        },
      ),
      (
        "the default route of IPv4",
        ConfigTemplate {
          access_routes: Vec::new(),
          ..ConfigTemplate::on_an_adapter()
        },
      ),
      (
        "the DNS servers",
        ConfigTemplate {
          dns: vec!["198.18.255.1".into()],
          ..ConfigTemplate::on_an_adapter()
        },
      ),
      (
        "the route 198.0.0.0/8",
        ConfigTemplate {
          access_routes: vec!["198.0.0.0/8".into()],
          ..ConfigTemplate::on_an_adapter()
        },
      ),
    ] {
      let gateway = Gateway::start(Setup::default().config(|_| config).sign_in());
      let mut app = app_for(&front, &gateway).await;
      let failure = failure(&mut app, &gateway).await;
      assert_eq!(failure.kind, FailureKind::TunnelFailed);
      let refused = format!("The network cannot be set up (pre-init): this run is not allowed to set {what} (");
      assert!(failure.detail.starts_with(&refused), "{what}: {}", failure.detail);
    }
  });
}

/// So it does not matter who can write in the folder that an option names.
#[test]
fn the_network_for_tests_deletes_no_route_that_its_folder_names() {
  let state = tempfile::tempdir().unwrap();
  let journal: &Path = &state.path().join("routes.journal");
  // On an interface that no machine has.
  let route = "gpst-windows routes 1\n+ 192.0.2.10/32 192.0.2.1 1\n";
  std::fs::write(journal, route).unwrap();
  let network = TunnelNetwork::for_tests(state.path()).unwrap();
  assert!(!network.repair(), "it says that a route is still there");
  drop(network);
  assert_eq!(std::fs::read_to_string(journal).unwrap(), route, "it was deleted");
}
