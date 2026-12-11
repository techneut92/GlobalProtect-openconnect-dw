//! R9: a v5 and a v6 client of the gpservice binary on one private bus
//! share its attempts, and the v5 client never receives JSON its types
//! cannot decode. The portal is a closed local port, so every sign-in
//! fails at prelogin and no tunnel starts.

mod common;

use std::time::Duration;

use common::{PrivateBus, Service, V5, V6, call, runtime};
use futures::StreamExt;
use gp_protocol::v5;
use gp_protocol::{
  AuthCredential, ClientOs, ClientProfile, ConnectAuthRequest, DisconnectReason, FailureKind, GatewayMode,
  IpPreference, Secret, ServiceState, SsoMode, Target, TunnelOptions, VpnState,
};

fn closed_port() -> String {
  let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
  format!("127.0.0.1:{}", listener.local_addr().unwrap().port())
}

fn v6_request(server: &str) -> String {
  serde_json::to_string(&ConnectAuthRequest {
    target: Target {
      server: server.to_string(),
      as_gateway: false,
      client_certificate: None,
      ignore_tls_errors: false,
      profile: ClientProfile {
        os: ClientOs::Linux,
        os_version: None,
        user_agent: None,
        client_version: None,
      },
      sso: SsoMode::Embedded,
    },
    credential: AuthCredential::Password {
      username: "alice".to_string(),
      password: Secret::new("pw"),
    },
    gateway: GatewayMode::Ask,
    remember_sign_in: false,
    tunnel: TunnelOptions {
      mtu: 0,
      reconnect_timeout_secs: 0,
      force_dpd_secs: 0,
      disable_ipv6: false,
      no_dtls: false,
      no_xmlpost: false,
      local_hostname: None,
      vpnc_script: None,
      dns_domains: vec![],
      hip: false,
      gateway_ip: IpPreference::Auto,
      auto_extend_session: false,
    },
  })
  .unwrap()
}

fn v5_request(server: &str) -> String {
  let gateway = v5::Gateway::new(server.to_string(), server.to_string());
  let info = v5::ConnectInfo::new(server.to_string(), gateway, vec![]);
  serde_json::to_string(&v5::ConnectAuthRequest {
    server: server.to_string(),
    credential: v5::AuthCredential::Password {
      username: "alice".to_string(),
      password: "pw".to_string(),
    },
    as_gateway: false,
    certificate: None,
    sslkey: None,
    key_password: None,
    ignore_tls_errors: false,
    os: None,
    os_version: None,
    user_agent: None,
    args: v5::ConnectRequest::new(info, String::new()).args().clone(),
  })
  .unwrap()
}

async fn signals(conn: &zbus::Connection, interface: &str, member: &str) -> zbus::MessageStream {
  let rule = zbus::MatchRule::builder()
    .msg_type(zbus::message::Type::Signal)
    .interface(interface)
    .member(member)
    .build()
    .unwrap();
  zbus::MessageStream::for_match_rule(rule, conn, None).await.unwrap()
}

/// The signal bodies up to and including the first `until` accepts.
async fn receive(stream: &mut zbus::MessageStream, service: &Service, until: impl Fn(&str) -> bool) -> Vec<String> {
  let mut seen = Vec::new();
  let wait = async {
    while let Some(Ok(message)) = stream.next().await {
      let body: String = message.body().deserialize().unwrap();
      let done = until(&body);
      seen.push(body);
      if done {
        return;
      }
    }
  };
  if tokio::time::timeout(Duration::from_secs(30), wait).await.is_err() {
    panic!("no such signal; received {seen:?}: {}", service.log());
  }
  seen
}

fn v5_decodes(json: &str) -> v5::VpnState {
  let state: v5::VpnState = serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
  for v6_only in ["\"kind\"", "promptId", "\"attempt\"", "\"failure\""] {
    assert!(!json.contains(v6_only), "{json}");
  }
  state
}

fn failed(state: &ServiceState) -> Option<FailureKind> {
  match &state.state {
    VpnState::Disconnected {
      reason: DisconnectReason::Failed { failure },
    } => Some(failure.kind.clone()),
    _ => None,
  }
}

#[test]
fn r9_v5_and_v6_clients_share_the_attempts_of_the_binary() {
  runtime().block_on(async {
    let bus = PrivateBus::start();
    let service = Service::start(&bus, true).await;
    let gui5 = bus.connect().await;
    let gui6 = bus.connect().await;
    let mut v5_stream = signals(&gui5, V5, "VpnStateChanged").await;
    let mut v6_stream = signals(&gui6, V6, "StateChanged").await;
    call(&gui5, V5, "Status", &()).await.unwrap();
    call(&gui6, V6, "State", &()).await.unwrap();
    let portal = closed_port();

    let reply = call(&gui6, V6, "ConnectAuth", &(v6_request(&portal),)).await.unwrap();
    assert_eq!(reply.body().deserialize::<u64>().unwrap(), 1);
    let v6_first = receive(&mut v6_stream, &service, |json| json.contains("\"disconnected\"")).await;
    let v5_first = receive(&mut v5_stream, &service, |json| json.starts_with("{\"disconnected\"")).await;

    call(&gui5, V5, "ConnectAuth", &(v5_request(&portal),)).await.unwrap();
    let v6_second = receive(&mut v6_stream, &service, |json| json.contains("\"disconnected\"")).await;
    let v5_second = receive(&mut v5_stream, &service, |json| json.starts_with("{\"disconnected\"")).await;

    for (seen, attempt) in [(&v6_first, 1), (&v6_second, 2)] {
      let states: Vec<ServiceState> = seen
        .iter()
        .map(|json| serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}")))
        .collect();
      assert!(states.iter().all(|state| state.attempt == attempt), "{seen:?}");
      assert!(
        matches!(
          states.first().map(|state| &state.state),
          Some(VpnState::Authenticating { .. })
        ),
        "{seen:?}"
      );
      assert_eq!(failed(states.last().unwrap()), Some(FailureKind::Network), "{seen:?}");
    }
    for seen in [&v5_first, &v5_second] {
      let states: Vec<v5::VpnState> = seen.iter().map(|json| v5_decodes(json)).collect();
      assert!(matches!(states.first(), Some(v5::VpnState::Connecting(_))), "{seen:?}");
      assert!(
        matches!(
          states.last(),
          Some(v5::VpnState::Disconnected(v5::DisconnectReason::User))
        ),
        "{seen:?}"
      );
      assert!(seen.windows(2).all(|pair| pair[0] != pair[1]), "{seen:?}");
    }
    let status: String = call(&gui5, V5, "Status", &())
      .await
      .unwrap()
      .body()
      .deserialize()
      .unwrap();
    assert_eq!(status, *v5_second.last().unwrap());
  });
}
