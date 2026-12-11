//! The protocol 5 edge (design 3.9 and 3.10): every request of gp-protocol's
//! frozen v5 samples adapts to a valid protocol 6 request, or is refused as
//! the design says, and every protocol 6 state projects to JSON that a
//! protocol 5 client decodes.

use std::io::Write;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use gp_protocol::v5;
use gp_protocol::{
  AuthCredential, AuthPromptKind, AuthStep, ClientCertificate, ClientOs, ConnectAuthRequest, ConnectedInfo,
  DisconnectReason, Extension, Failure, FailureKind, Gateway, GatewayMode, GatewayTry, IpPreference, ServiceState,
  SessionInfo, SessionWarning, SignInUse, SkipReason, SkippedGateway, SsoMode, TunnelAddress, TunnelConfiguration,
  TunnelTransport, VpnState,
};
use gpservice::compat_v5::{self, Unadaptable};
use gpservice::{Credential, Vetted};

const CALLER: u32 = 4242;
const CERTIFICATE: &[u8] = b"CERTIFICATE";
const KEY: &[u8] = b"KEY";

/// The requests of gp-protocol's `tests/wire_v5.snapshot` and
/// `tests/wire_v5_variants.snapshot`, by section name.
fn samples() -> Vec<(String, v5::WsRequest)> {
  include_str!("../testdata/v5_requests.snapshot")
    .split("\n## ")
    .skip(1)
    .map(|section| {
      let (name, body) = section.split_once('\n').expect("section name");
      let request = serde_json::from_str(body).unwrap_or_else(|e| panic!("{name}: {e}"));
      (name.to_string(), request)
    })
    .collect()
}

/// What the checks hand the adapter for a certificate or key: a PKCS#11 URI
/// as it is, a file as a copy of its contents.
fn credential(path: &str, contents: &[u8]) -> Credential {
  if path.starts_with("pkcs11:") {
    return Credential::Pkcs11(path.to_string());
  }
  let mut file = tempfile::tempfile().unwrap();
  file.write_all(contents).unwrap();
  Credential::File(Arc::new(OwnedFd::from(file)))
}

fn vetted(request: &v5::ConnectAuthRequest) -> Vetted {
  Vetted {
    certificate: request.certificate.as_deref().map(|path| credential(path, CERTIFICATE)),
    sslkey: request.sslkey.as_deref().map(|path| credential(path, KEY)),
    vpnc_script: request.args.vpnc_script(),
    csd_wrapper: request.args.csd_wrapper(),
    uid: CALLER,
    ignore_tls_errors: request.ignore_tls_errors,
  }
}

/// `v6` is the protocol 6 form of `v5` that design 3.9 gives.
fn adapted(name: &str, v5: &v5::ConnectAuthRequest, v6: &ConnectAuthRequest) {
  let json = serde_json::to_string(v6).unwrap();
  let decoded: ConnectAuthRequest = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{name}: {json}: {e}"));
  assert_eq!(&decoded, v6, "{name}");

  let target = &v6.target;
  assert_eq!(target.server, v5.server, "{name}");
  assert_eq!(target.as_gateway, v5.as_gateway, "{name}");
  assert_eq!(target.ignore_tls_errors, v5.ignore_tls_errors, "{name}");
  let os = match v5.os {
    Some(v5::ClientOs::Windows) => ClientOs::Windows,
    Some(v5::ClientOs::Mac) => ClientOs::Mac,
    Some(v5::ClientOs::Linux) | None => ClientOs::Linux,
  };
  assert_eq!(target.profile.os, os, "{name}");
  assert_eq!(target.profile.os_version, v5.os_version, "{name}");
  assert_eq!(target.profile.user_agent, v5.user_agent, "{name}");
  assert_eq!(target.profile.client_version, v5.args.client_version(), "{name}");
  assert_eq!(target.sso, SsoMode::Embedded, "{name}");

  match (&v5.credential, &v6.credential) {
    (
      v5::AuthCredential::Password { username, password },
      AuthCredential::Password {
        username: adapted,
        password: secret,
      },
    ) => assert_eq!((adapted, secret.expose()), (username, password.as_str()), "{name}"),
    (
      v5::AuthCredential::Saml {
        username,
        prelogin_cookie,
        portal_userauthcookie,
      },
      AuthCredential::Saml {
        username: adapted,
        prelogin_cookie: prelogin,
        portal_userauthcookie: portal,
        token,
      },
    ) => {
      assert_eq!(adapted, username, "{name}");
      assert_eq!(
        prelogin.as_ref().map(|cookie| cookie.expose()),
        prelogin_cookie.as_deref()
      );
      assert_eq!(
        portal.as_ref().map(|cookie| cookie.expose()),
        portal_userauthcookie.as_deref()
      );
      assert!(token.is_none(), "{name}");
    }
    other => panic!("{name}: {other:?}"),
  }
  match (v5.certificate.as_deref(), &target.client_certificate) {
    (None, None) => {}
    (Some(uri), Some(ClientCertificate::Pkcs11 { uri: adapted, pin })) => {
      assert_eq!(adapted, uri.split_once('?').map_or(uri, |(path, _)| path), "{name}");
      assert!(pin.is_none() || uri.contains("pin-value="), "{name}");
    }
    (
      Some(_),
      Some(ClientCertificate::File {
        certificate,
        key,
        key_password,
      }),
    ) => {
      assert_eq!(certificate.expose(), CERTIFICATE, "{name}");
      assert_eq!(key.as_ref().map(|key| key.expose()), v5.sslkey.as_ref().map(|_| KEY));
      assert_eq!(
        key_password.as_ref().map(|password| password.expose()),
        v5.key_password.as_deref()
      );
    }
    other => panic!("{name}: {other:?}"),
  }
  assert_eq!(v6.gateway, GatewayMode::Ask, "{name}");
  assert!(!v6.remember_sign_in, "{name}");

  let (tunnel, args) = (&v6.tunnel, &v5.args);
  assert_eq!(tunnel.mtu, args.mtu(), "{name}");
  assert_eq!(tunnel.reconnect_timeout_secs, args.reconnect_timeout(), "{name}");
  assert_eq!(tunnel.force_dpd_secs, args.force_dpd(), "{name}");
  assert_eq!(tunnel.disable_ipv6, args.disable_ipv6(), "{name}");
  assert_eq!(tunnel.no_dtls, args.no_dtls(), "{name}");
  assert_eq!(tunnel.no_xmlpost, args.no_xmlpost(), "{name}");
  assert_eq!(tunnel.local_hostname, args.local_hostname(), "{name}");
  assert_eq!(tunnel.vpnc_script, args.vpnc_script(), "{name}");
  assert_eq!(tunnel.dns_domains, args.dns_domains(), "{name}");
  assert_eq!(tunnel.hip, args.hip(), "{name}");
  assert_eq!(tunnel.gateway_ip, IpPreference::Auto, "{name}");
  assert!(!tunnel.auto_extend_session, "{name}");
}

/// Every v5 `ConnectAuth` adapts, but the certificate-only one, which is
/// refused as in 1.6.0; every cookie `Connect` keeps its gateways for the
/// attempt it starts. `Probe` runs as protocol 5, and `Disconnect` and
/// `UpdateLogLevel` carry nothing to adapt.
#[test]
fn every_request_of_the_v5_samples_adapts() {
  let (mut sign_ins, mut refused, mut connects) = (0, 0, 0);
  for (name, request) in samples() {
    match request {
      v5::WsRequest::ConnectAuth(request) => match compat_v5::request(&request, &vetted(&request)) {
        Ok((v6, flags)) => {
          assert!(flags.v5, "{name}");
          adapted(&name, &request, &v6);
          sign_ins += 1;
        }
        Err(Unadaptable::CertOnly) if matches!(request.credential, v5::AuthCredential::CertOnly) => refused += 1,
        Err(err) => panic!("{name}: {err}"),
      },
      v5::WsRequest::Connect(request) => {
        let info = request.info();
        let shown = |gateway: &v5::Gateway| (gateway.name.clone(), gateway.address.clone());
        let projected = |gateway: Gateway| (gateway.name, gateway.address);
        assert_eq!(projected(compat_v5::gateway(info.gateway())), shown(info.gateway()));
        for gateway in info.gateways() {
          assert_eq!(projected(compat_v5::gateway(gateway)), shown(gateway), "{name}");
        }
        connects += 1;
      }
      v5::WsRequest::Probe(_) | v5::WsRequest::Disconnect(_) | v5::WsRequest::UpdateLogLevel(_) => {}
    }
  }
  assert_eq!((sign_ins, refused, connects), (3, 1, 2));
}

fn wire(n: u32) -> Gateway {
  Gateway {
    name: format!("GW {n}"),
    address: format!("gw{n}.example.com"),
  }
}

fn session(extension: Extension) -> SessionInfo {
  SessionInfo {
    expires_at: Some(1_700_043_200),
    lifetime_warning: Some(SessionWarning {
      prior_secs: 1_800,
      message: "Your session expires in 30 minutes".to_string(),
    }),
    inactivity_warning: None,
    admin_logout_message: Some("bye".to_string()),
    can_extend: true,
    extension,
  }
}

fn connected_info(session: Option<SessionInfo>) -> ConnectedInfo {
  ConnectedInfo {
    portal: "vpn.example.com".to_string(),
    gateway: wire(2),
    gateways: vec![wire(1), wire(2)],
    established_at: 1_700_000_000_000,
    session,
    tunnel: TunnelConfiguration {
      interface: "tun0".to_string(),
      ipv4: Some(TunnelAddress {
        address: "10.0.0.2".to_string(),
        prefix_length: 32,
      }),
      ipv6: Some(TunnelAddress {
        address: "fd00::2".to_string(),
        prefix_length: 128,
      }),
      gateway_ip: "192.0.2.1".to_string(),
      dns: vec!["10.0.0.53".to_string()],
      search_domains: vec![],
      split_dns: vec![],
      included_routes: vec![],
      excluded_routes: vec![],
      mtu: 1400,
      truncated: false,
    },
    transport: TunnelTransport::Esp,
    skipped: vec![SkippedGateway {
      gateway: wire(1),
      reason: SkipReason::Unreachable,
    }],
    sign_in: SignInUse::Interactive,
  }
}

/// One state of every kind and variant.
fn every_state() -> Vec<VpnState> {
  let failure = Failure {
    kind: FailureKind::Network,
    detail: "unreachable".to_string(),
    server: Some("vpn.example.com".to_string()),
  };
  let reasons = [
    DisconnectReason::Idle,
    DisconnectReason::User,
    DisconnectReason::ExternalRequest,
    DisconnectReason::ControllerLost,
    DisconnectReason::Failed {
      failure: failure.clone(),
    },
    DisconnectReason::Dropped {
      retries: 3,
      failure: Some(failure.clone()),
    },
    DisconnectReason::SessionEnded { message: None },
    DisconnectReason::SmartCardRemoved,
  ];
  let mut states: Vec<VpnState> = reasons
    .into_iter()
    .map(|reason| VpnState::Disconnected { reason })
    .collect();
  states.extend([
    VpnState::Authenticating {
      portal: "vpn.example.com".to_string(),
      step: AuthStep::Prelogin,
      gateway: None,
      trying: None,
    },
    VpnState::Authenticating {
      portal: "vpn.example.com".to_string(),
      step: AuthStep::GatewayLogin,
      gateway: Some(wire(1)),
      trying: Some(GatewayTry { index: 1, total: 2 }),
    },
    VpnState::MfaChallenge {
      prompt_id: 1,
      portal: "vpn.example.com".to_string(),
      gateway: None,
      message: "Enter the code".to_string(),
    },
    VpnState::GatewaySelect {
      prompt_id: 2,
      portal: "vpn.example.com".to_string(),
      preferred: wire(2).address,
      gateways: vec![wire(1), wire(2)],
    },
    VpnState::GatewaySelect {
      prompt_id: 3,
      portal: "vpn.example.com".to_string(),
      preferred: "elsewhere.example.com".to_string(),
      gateways: vec![],
    },
    VpnState::AuthRequired {
      prompt_id: 4,
      portal: "vpn.example.com".to_string(),
      gateway: wire(1),
      prompt_kind: AuthPromptKind::Saml,
      rejected: true,
    },
    VpnState::Connecting {
      portal: "vpn.example.com".to_string(),
      gateway: wire(2),
      trying: None,
    },
    VpnState::Connected {
      info: Box::new(connected_info(None)),
    },
    VpnState::Reconnecting {
      info: Box::new(connected_info(Some(session(Extension::None)))),
      retry: 2,
      gives_up_at: 1_700_000_600,
    },
    VpnState::Disconnecting { cancelling: false },
    VpnState::Disconnecting { cancelling: true },
  ]);
  for extension in [
    Extension::None,
    Extension::InProgress,
    Extension::Extended { at: 1_700_000_100 },
    Extension::Failed {
      at: 1_700_000_100,
      failure,
    },
  ] {
    states.push(VpnState::Connected {
      info: Box::new(connected_info(Some(session(extension)))),
    });
  }
  states
}

#[test]
fn every_state_projects_to_json_a_v5_client_decodes() {
  for state in every_state() {
    let projected = compat_v5::state(&ServiceState { attempt: 7, state });
    let json = serde_json::to_string(&projected).unwrap();
    let decoded: v5::VpnState = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{json}: {e}"));
    assert_eq!(serde_json::to_string(&decoded).unwrap(), json);
  }
}
