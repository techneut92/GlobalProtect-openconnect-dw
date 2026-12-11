//! The wire protocol 5 edge (design 3.9): v5 requests as v6 ones, the one
//! state as the v5 state GUI 1.6.1 shows, and gpapi's domain types to and
//! from `gp_protocol::v5`.

use std::os::fd::{AsRawFd, OwnedFd};

use gp_protocol::v5;
use gp_protocol::{
  AuthCredential, ClientCertificate, ClientOs as WireOs, ClientProfile, ConnectAuthRequest, ConnectedInfo,
  DisconnectReason, FileField, Gateway as WireGateway, GatewayMode, IpPreference, Secret, SecretBytes, ServiceState,
  SsoMode, Target, TunnelOptions, VpnState,
};
use gpapi::gp_params::ClientOs;

use crate::attempt::AttemptFlags;
use crate::guard::{Credential, Vetted};
use crate::vpn_task::TunnelSpec;

/// What openconnect starts from for a v5 `Connect`: the caller's cookie and
/// the settings of its request, with programs, credentials, the CSD uid and
/// the TLS policy from `vetted` only. Its cookie comes from a sign-in
/// elsewhere, so no host ID goes with it.
pub(crate) fn tunnel_spec(request: &v5::ConnectRequest, vetted: Vetted) -> TunnelSpec {
  let args = request.args();
  let mut spec = TunnelSpec::new(request.gateway().server(), Secret::new(args.cookie()), vetted);
  spec.user_agent = args.user_agent();
  spec.os = args.openconnect_os();
  spec.os_version = args.os_version();
  spec.client_version = args.client_version();
  spec.key_password = args.key_password().map(Secret::new);
  spec.hip = args.hip();
  spec.reconnect_timeout = args.reconnect_timeout();
  spec.mtu = args.mtu();
  spec.disable_ipv6 = args.disable_ipv6();
  spec.no_dtls = args.no_dtls();
  spec.local_hostname = args.local_hostname();
  spec.dpd_interval = args.force_dpd();
  spec.no_xmlpost = args.no_xmlpost();
  spec.dns_domains = args.dns_domains();
  spec
}

pub(crate) fn client_os(os: &v5::ClientOs) -> ClientOs {
  match os {
    v5::ClientOs::Linux => ClientOs::Linux,
    v5::ClientOs::Windows => ClientOs::Windows,
    v5::ClientOs::Mac => ClientOs::Mac,
  }
}

/// A v5 gateway as the state shows it.
pub fn gateway(gateway: &v5::Gateway) -> WireGateway {
  WireGateway {
    name: gateway.name.clone(),
    address: gateway.address.clone(),
  }
}

fn v5_gateway(gateway: &WireGateway) -> v5::Gateway {
  v5::Gateway::new(gateway.name.clone(), gateway.address.clone())
}

/// A v5 request with no v6 form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unadaptable {
  #[error("A certificate-only sign-in is not supported. Probe the server and sign in with what it asks for")]
  CertOnly,
  /// A certificate or key file larger than a v6 request carries.
  #[error(
    "The client {} file {path:?} is larger than {} KiB, the most this backend accepts",
    file_name(.field),
    SecretBytes::MAX_LEN / 1024
  )]
  TooLarge { field: FileField, path: String },
}

fn file_name(field: &FileField) -> &'static str {
  match field {
    FileField::Certificate => "certificate",
    FileField::Key => "key",
  }
}

/// The v5 `ConnectAuth` as a v6 request, from the request and its checked
/// credentials: file contents instead of paths, the PIN out of the URI, the
/// gateway asked for, nothing remembered. A certificate-only sign-in, which
/// no released GUI sends, and a certificate or key file over 64 KiB are
/// refused.
pub fn request(
  request: &v5::ConnectAuthRequest,
  vetted: &Vetted,
) -> Result<(ConnectAuthRequest, AttemptFlags), Unadaptable> {
  let credential = match &request.credential {
    v5::AuthCredential::Password { username, password } => AuthCredential::Password {
      username: username.clone(),
      password: Secret::new(password.as_str()),
    },
    v5::AuthCredential::Saml {
      username,
      prelogin_cookie,
      portal_userauthcookie,
    } => AuthCredential::Saml {
      username: username.clone(),
      prelogin_cookie: prelogin_cookie.as_deref().map(Secret::new),
      portal_userauthcookie: portal_userauthcookie.as_deref().map(Secret::new),
      token: None,
    },
    v5::AuthCredential::CertOnly => return Err(Unadaptable::CertOnly),
  };
  let args = &request.args;
  let converted = ConnectAuthRequest {
    target: Target {
      server: request.server.clone(),
      as_gateway: request.as_gateway,
      client_certificate: client_certificate(vetted, request)?,
      ignore_tls_errors: vetted.ignore_tls_errors,
      profile: ClientProfile {
        os: match request.os {
          Some(v5::ClientOs::Windows) => WireOs::Windows,
          Some(v5::ClientOs::Mac) => WireOs::Mac,
          Some(v5::ClientOs::Linux) | None => WireOs::Linux,
        },
        os_version: request.os_version.clone(),
        user_agent: request.user_agent.clone(),
        client_version: args.client_version(),
      },
      sso: SsoMode::Embedded,
    },
    credential,
    gateway: GatewayMode::Ask,
    remember_sign_in: false,
    tunnel: TunnelOptions {
      mtu: args.mtu(),
      reconnect_timeout_secs: args.reconnect_timeout(),
      force_dpd_secs: args.force_dpd(),
      disable_ipv6: args.disable_ipv6(),
      no_dtls: args.no_dtls(),
      no_xmlpost: args.no_xmlpost(),
      local_hostname: args.local_hostname(),
      vpnc_script: vetted.vpnc_script.clone(),
      dns_domains: args.dns_domains(),
      hip: args.hip(),
      gateway_ip: IpPreference::Auto,
      auto_extend_session: false,
    },
  };
  Ok((converted, AttemptFlags { v5: true }))
}

fn client_certificate(
  vetted: &Vetted,
  request: &v5::ConnectAuthRequest,
) -> Result<Option<ClientCertificate>, Unadaptable> {
  let too_large = |field, path: &Option<String>| Unadaptable::TooLarge {
    field,
    path: path.clone().unwrap_or_default(),
  };
  match (&vetted.certificate, &vetted.sslkey) {
    (None, _) => Ok(None),
    (Some(Credential::Pkcs11(uri)), _) => {
      let (uri, pin) = split_pin(uri);
      Ok(Some(ClientCertificate::Pkcs11 { uri, pin }))
    }
    (Some(Credential::File(certificate)), key) => {
      let key = match key {
        Some(Credential::File(key)) => Some(contents(key).ok_or_else(|| too_large(FileField::Key, &request.sslkey))?),
        _ => None,
      };
      Ok(Some(ClientCertificate::File {
        certificate: contents(certificate).ok_or_else(|| too_large(FileField::Certificate, &request.certificate))?,
        key,
        key_password: request.key_password.as_deref().map(Secret::new),
      }))
    }
  }
}

/// A `pkcs11:` URI without its `pin-value`, and the PIN it carried.
pub(crate) fn split_pin(uri: &str) -> (String, Option<Secret>) {
  let Some((path, query)) = uri.split_once('?') else {
    return (uri.to_string(), None);
  };
  let mut pin = None;
  let rest: Vec<&str> = query
    .split('&')
    .filter(|attribute| match attribute.strip_prefix("pin-value=") {
      Some(value) => {
        pin = Some(Secret::new(
          urlencoding::decode(value).map_or_else(|_| value.to_string(), |value| value.into_owned()),
        ));
        false
      }
      None => true,
    })
    .collect();
  let uri = if rest.is_empty() {
    path.to_string()
  } else {
    format!("{path}?{}", rest.join("&"))
  };
  (uri, pin)
}

/// The checked copy of a caller file, if it fits a v6 request.
fn contents(fd: &OwnedFd) -> Option<SecretBytes> {
  let mut bytes = vec![0u8; SecretBytes::MAX_LEN + 1];
  let mut total = 0;
  while total < bytes.len() {
    // SAFETY: reads into the unfilled rest of a buffer of the length passed.
    let read = unsafe {
      libc::pread(
        fd.as_raw_fd(),
        bytes[total..].as_mut_ptr().cast(),
        bytes.len() - total,
        total as libc::off_t,
      )
    };
    match usize::try_from(read) {
      Ok(0) => break,
      Ok(read) => total += read,
      Err(_) if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
      Err(_) => return None,
    }
  }
  bytes.truncate(total);
  SecretBytes::new(bytes).ok()
}

/// The state as GUI 1.6.1 reads it. Pure: the same state always gives the
/// same v5 state, so it is sent again only when it changed.
pub fn state(state: &ServiceState) -> v5::VpnState {
  match &state.state {
    VpnState::Disconnected {
      reason: DisconnectReason::SmartCardRemoved,
    } => v5::VpnState::Disconnected(v5::DisconnectReason::SmartCardUnavailable),
    VpnState::Disconnected { .. } => v5::VpnState::Disconnected(v5::DisconnectReason::User),
    VpnState::Authenticating { portal, gateway, .. } => connecting(portal, gateway.as_ref()),
    VpnState::AuthRequired { portal, gateway, .. } | VpnState::Connecting { portal, gateway, .. } => {
      connecting(portal, Some(gateway))
    }
    VpnState::MfaChallenge { message, .. } => {
      v5::VpnState::MfaChallenge(Box::new(v5::MfaChallengeInfo::new(message.clone())))
    }
    VpnState::GatewaySelect {
      portal,
      preferred,
      gateways,
      ..
    } => {
      let pick = gateways
        .iter()
        .find(|gateway| gateway.address == *preferred)
        .map_or_else(|| v5::Gateway::new(preferred.clone(), preferred.clone()), v5_gateway);
      v5::VpnState::GatewaySelect(Box::new(v5::ConnectInfo::new(
        portal.clone(),
        pick,
        gateways.iter().map(v5_gateway).collect(),
      )))
    }
    VpnState::Connected { info } => v5::VpnState::Connected(connected(info)),
    VpnState::Reconnecting { info, .. } => v5::VpnState::Reconnecting(connected(info)),
    VpnState::Disconnecting { .. } => v5::VpnState::Disconnecting,
  }
}

fn connecting(portal: &str, gateway: Option<&WireGateway>) -> v5::VpnState {
  let gateway = gateway.map_or_else(|| v5::Gateway::new(String::new(), String::new()), v5_gateway);
  v5::VpnState::Connecting(Box::new(v5::ConnectInfo::new(portal.to_string(), gateway, Vec::new())))
}

fn connected(info: &ConnectedInfo) -> Box<v5::ConnectedInfo> {
  let connect_info = v5::ConnectInfo::new(
    info.portal.clone(),
    v5_gateway(&info.gateway),
    info.gateways.iter().map(v5_gateway).collect(),
  );
  let established = u32::try_from(info.established_at / 1000).unwrap_or(u32::MAX);
  let session = info.session.as_ref().map(|session| {
    let expires = session.expires_at.map(|at| u32::try_from(at).unwrap_or(u32::MAX));
    let lifetime = expires.map(|expires| expires.saturating_sub(established));
    let warning = |warning: &gp_protocol::SessionWarning| v5::SessionWarning {
      prior_secs: warning.prior_secs,
      message: warning.message.clone(),
    };
    v5::SessionInfo {
      lifetime_secs: lifetime,
      user_expires: expires,
      expires_in_human: lifetime.map(v5::format_duration_secs),
      lifetime_warning: session.lifetime_warning.as_ref().map(warning),
      inactivity_warning: session.inactivity_warning.as_ref().map(warning),
      admin_logout_message: session.admin_logout_message.clone(),
      allow_extend_session: session.can_extend,
    }
  });
  let tunnel = &info.tunnel;
  Box::new(v5::ConnectedInfo::new(connect_info, session).with_tunnel(
    Some(tunnel.interface.clone()).filter(|name| !name.is_empty()),
    tunnel.ipv4.as_ref().map(|address| address.address.clone()),
    tunnel.ipv6.as_ref().map(|address| address.address.clone()),
  ))
}

#[cfg(test)]
pub(crate) mod tests {
  use std::io::Write;
  use std::sync::Arc;

  use gp_protocol::{
    AuthStep, Extension, SessionInfo, SessionWarning, SignInUse, SkipReason, SkippedGateway, TunnelAddress,
    TunnelConfiguration, TunnelTransport,
  };

  use super::*;
  use crate::guard::Caller;

  #[test]
  fn client_os_keeps_its_portal_and_openconnect_names() {
    for os in [v5::ClientOs::Linux, v5::ClientOs::Windows, v5::ClientOs::Mac] {
      let domain = client_os(&os);
      assert_eq!(domain.as_str(), os.as_str());
      assert_eq!(domain.to_openconnect_os(), os.to_openconnect_os());
    }
  }

  pub(crate) fn wire(n: u32) -> WireGateway {
    WireGateway {
      name: format!("GW {n}"),
      address: format!("gw{n}.example.com"),
    }
  }

  pub(crate) fn connected_info(session: Option<SessionInfo>) -> ConnectedInfo {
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

  pub(crate) fn session() -> SessionInfo {
    SessionInfo {
      expires_at: Some(1_700_043_200),
      lifetime_warning: Some(SessionWarning {
        prior_secs: 1_800,
        message: "Your session expires in 30 minutes".to_string(),
      }),
      inactivity_warning: None,
      admin_logout_message: Some("bye".to_string()),
      can_extend: true,
      extension: Extension::InProgress,
    }
  }

  fn projected(state: VpnState) -> serde_json::Value {
    serde_json::to_value(super::state(&ServiceState { attempt: 1, state })).unwrap()
  }

  #[test]
  fn the_projection_follows_the_design_table() {
    assert_eq!(
      projected(VpnState::Disconnected {
        reason: DisconnectReason::SmartCardRemoved
      }),
      serde_json::json!({"disconnected": "smartCardUnavailable"})
    );
    assert_eq!(
      projected(VpnState::Disconnected {
        reason: DisconnectReason::ControllerLost
      }),
      serde_json::json!({"disconnected": "user"})
    );
    assert_eq!(
      projected(VpnState::Authenticating {
        portal: "p".into(),
        step: AuthStep::Prelogin,
        gateway: None,
        trying: None
      }),
      serde_json::json!({"connecting": {"portal": "p", "gateway": {"name": "", "address": "", "priority": 0, "priorityRules": []}, "gateways": []}})
    );
    let select = projected(VpnState::GatewaySelect {
      prompt_id: 9,
      portal: "p".into(),
      preferred: wire(2).address,
      gateways: vec![wire(1), wire(2)],
    });
    assert_eq!(select["gatewaySelect"]["gateway"]["name"], "GW 2");
    assert_eq!(select["gatewaySelect"]["gateways"][0]["priority"], 0);
    assert_eq!(
      projected(VpnState::Disconnecting { cancelling: true }),
      serde_json::json!("disconnecting")
    );

    let connected = projected(VpnState::Connected {
      info: Box::new(connected_info(Some(session()))),
    });
    let info = &connected["connected"];
    assert_eq!(info["info"]["gateway"]["address"], "gw2.example.com");
    assert_eq!(info["tunIface"], "tun0");
    assert_eq!(info["ipv4"], "10.0.0.2");
    assert_eq!(info["ipv6"], "fd00::2");
    let session = &info["sessionInfo"];
    assert_eq!(session["lifetimeSecs"], 43_200);
    assert_eq!(session["userExpires"], 1_700_043_200);
    assert_eq!(session["expiresInHuman"], "12h");
    assert_eq!(session["lifetimeWarning"]["prior_secs"], 1_800);
    assert_eq!(session["allowExtendSession"], true);
  }

  #[test]
  fn the_pin_moves_out_of_the_uri() {
    let (uri, pin) = split_pin("pkcs11:token=PIV;id=%01?pin-value=S3cr3t-PIN-4711");
    assert_eq!(uri, "pkcs11:token=PIV;id=%01");
    assert_eq!(pin.unwrap().expose(), "S3cr3t-PIN-4711");
    let (uri, pin) = split_pin("pkcs11:id=%01?module-name=x&pin-value=a%26b");
    assert_eq!(uri, "pkcs11:id=%01?module-name=x");
    assert_eq!(pin.unwrap().expose(), "a&b");
    assert_eq!(split_pin("pkcs11:id=%01"), ("pkcs11:id=%01".to_string(), None));
  }

  fn args() -> v5::ConnectArgs {
    let gateway = v5::Gateway::new("gw".into(), "vpn.example.com".into());
    let info = v5::ConnectInfo::new("vpn.example.com".into(), gateway, vec![]);
    v5::ConnectRequest::new(info, String::new())
      .with_mtu(1300)
      .with_reconnect_timeout(120)
      .with_no_dtls(true)
      .with_hip(true)
      .with_client_version("6.3.0")
      .with_dns_domains(vec!["corp.example.com".into()])
      .args()
      .clone()
  }

  pub(crate) fn v5_request(credential: v5::AuthCredential) -> v5::ConnectAuthRequest {
    v5::ConnectAuthRequest {
      server: "vpn.example.com".into(),
      credential,
      as_gateway: false,
      certificate: None,
      sslkey: None,
      key_password: None,
      ignore_tls_errors: true,
      os: Some(v5::ClientOs::Mac),
      os_version: Some("14".into()),
      user_agent: None,
      args: args(),
    }
  }

  fn vetted(certificate: Option<Credential>, sslkey: Option<Credential>) -> Vetted {
    Vetted {
      certificate,
      sslkey,
      vpnc_script: Some("/usr/libexec/vpnc-script".into()),
      csd_wrapper: None,
      uid: Caller { uid: 4242 }.uid,
      ignore_tls_errors: true,
    }
  }

  fn file(bytes: &[u8]) -> Credential {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(bytes).unwrap();
    Credential::File(Arc::new(OwnedFd::from(file)))
  }

  #[test]
  fn every_v5_request_adapts() {
    let credentials = [
      v5::AuthCredential::Password {
        username: "alice".into(),
        password: "hunter2-pw".into(),
      },
      v5::AuthCredential::Saml {
        username: "alice".into(),
        prelogin_cookie: Some("cookie-ABCDEF".into()),
        portal_userauthcookie: None,
      },
    ];
    let certificates = [
      (None, None),
      (
        Some(Credential::Pkcs11("pkcs11:id=%01?pin-value=S3cr3t-PIN-4711".into())),
        None,
      ),
      (Some(file(b"CERT")), Some(file(b"KEY"))),
      (Some(file(b"BUNDLE")), None),
    ];
    for credential in credentials {
      for (certificate, key) in certificates.clone() {
        let request = v5_request(credential.clone());
        let (converted, flags) = super::request(&request, &vetted(certificate.clone(), key.clone())).unwrap();
        assert!(flags.v5);
        assert_eq!(converted.target.server, "vpn.example.com");
        assert!(!converted.target.as_gateway);
        assert!(converted.target.ignore_tls_errors);
        assert_eq!(converted.target.profile.os, WireOs::Mac);
        assert_eq!(converted.target.profile.client_version.as_deref(), Some("6.3.0"));
        assert_eq!(converted.target.sso, SsoMode::Embedded);
        assert_eq!(converted.gateway, GatewayMode::Ask);
        assert!(!converted.remember_sign_in);
        assert_eq!(converted.tunnel.mtu, 1300);
        assert_eq!(converted.tunnel.reconnect_timeout_secs, 120);
        assert!(converted.tunnel.no_dtls && converted.tunnel.hip);
        assert_eq!(converted.tunnel.dns_domains, ["corp.example.com"]);
        assert_eq!(
          converted.tunnel.vpnc_script.as_deref(),
          Some("/usr/libexec/vpnc-script")
        );
        match (&certificate, &converted.target.client_certificate) {
          (None, None) => {}
          (Some(Credential::Pkcs11(_)), Some(ClientCertificate::Pkcs11 { uri, pin })) => {
            assert_eq!(uri, "pkcs11:id=%01");
            assert_eq!(pin.as_ref().unwrap().expose(), "S3cr3t-PIN-4711");
          }
          (
            Some(Credential::File(_)),
            Some(ClientCertificate::File {
              certificate, key: k, ..
            }),
          ) => {
            assert!(certificate.expose() == b"CERT" || certificate.expose() == b"BUNDLE");
            assert_eq!(k.is_some(), key.is_some());
          }
          other => panic!("{other:?}"),
        }
        let json = serde_json::to_string(&converted).unwrap();
        let _: ConnectAuthRequest = serde_json::from_str(&json).unwrap();
      }
    }
    let cert_only = v5_request(v5::AuthCredential::CertOnly);
    assert_eq!(
      super::request(&cert_only, &vetted(None, None)).unwrap_err(),
      Unadaptable::CertOnly
    );
  }

  /// GP Client 1.6.1 sends certificate and key files, which protocol 6
  /// carries up to 64 KiB: a larger one is refused with an error that names
  /// the file and the limit.
  #[test]
  fn a_file_too_large_for_a_v6_request_is_refused_by_name() {
    let large = || file(&vec![b'x'; SecretBytes::MAX_LEN + 1]);
    let at_limit = || file(&vec![b'x'; SecretBytes::MAX_LEN]);
    let mut request = v5_request(v5::AuthCredential::Password {
      username: "alice".into(),
      password: "pw".into(),
    });
    request.certificate = Some("/home/alice/cert.pem".into());
    request.sslkey = Some("/home/alice/key.pem".into());
    let refused = super::request(&request, &vetted(Some(large()), Some(at_limit()))).unwrap_err();
    assert_eq!(
      refused,
      Unadaptable::TooLarge {
        field: FileField::Certificate,
        path: "/home/alice/cert.pem".into()
      }
    );
    assert_eq!(
      refused.to_string(),
      "The client certificate file \"/home/alice/cert.pem\" is larger than 64 KiB, the most this backend accepts"
    );
    let refused = super::request(&request, &vetted(Some(at_limit()), Some(large()))).unwrap_err();
    assert_eq!(
      refused.to_string(),
      "The client key file \"/home/alice/key.pem\" is larger than 64 KiB, the most this backend accepts"
    );
    assert!(super::request(&request, &vetted(Some(at_limit()), Some(at_limit()))).is_ok());
  }

  /// The v5 `Connect`: openconnect starts from the request's cookie and
  /// settings, with the checked programs and credentials only.
  #[test]
  fn a_connect_runs_on_its_request_and_the_checked_programs() {
    let gateway = v5::Gateway::new("gw".into(), "gw.example.com:4443".into());
    let info = v5::ConnectInfo::new("vpn.example.com".into(), gateway, vec![]);
    let request = v5::ConnectRequest::new(info, "authcookie=x".into())
      .with_vpnc_script("/tmp/script".to_string())
      .with_csd_wrapper("/tmp/wrapper".to_string())
      .with_csd_uid(0)
      .with_certificate("/etc/shadow".to_string())
      .with_user_agent("PAN GlobalProtect".to_string())
      .with_os(v5::ClientOs::Windows)
      .with_os_version("Microsoft Windows 10 Pro, 64-bit".to_string())
      .with_client_version("6.3.0")
      .with_key_password("hunter2-pw".to_string())
      .with_mtu(1300)
      .with_reconnect_timeout(120)
      .with_no_dtls(true)
      .with_force_dpd(30)
      .with_dns_domains(vec!["corp.example.com".to_string()]);
    let checked = Vetted {
      vpnc_script: Some("/bin/sh".to_string()),
      ignore_tls_errors: false,
      ..vetted(None, None)
    };
    let spec = tunnel_spec(&request, checked);
    assert_eq!(spec.gateway, "gw.example.com:4443");
    assert_eq!(spec.cookie.expose(), "authcookie=x");
    assert_eq!(spec.vetted.vpnc_script.as_deref(), Some("/bin/sh"));
    assert_eq!(spec.vetted.csd_wrapper, None);
    assert_eq!(spec.vetted.certificate_arg(), None);
    assert_eq!(spec.vetted.uid, 4242);
    assert!(!spec.vetted.ignore_tls_errors);
    assert_eq!(spec.user_agent.as_deref(), Some("PAN GlobalProtect"));
    assert_eq!(spec.os.as_deref(), Some("win"));
    assert_eq!(spec.os_version.as_deref(), Some("Microsoft Windows 10 Pro, 64-bit"));
    assert_eq!(spec.client_version.as_deref(), Some("6.3.0"));
    assert_eq!(spec.key_password.as_ref().map(Secret::expose), Some("hunter2-pw"));
    assert_eq!((spec.mtu, spec.reconnect_timeout, spec.dpd_interval), (1300, 120, 30));
    assert!(spec.no_dtls && !spec.disable_ipv6 && !spec.hip && !spec.no_xmlpost);
    assert_eq!(spec.dns_domains, ["corp.example.com"]);
    assert_eq!(spec.gateway_ip_family, 0);
    assert_eq!(spec.host_id, None, "the cookie comes from a sign-in elsewhere");
    assert_eq!(spec.peer_cert_pin, None);
    assert_eq!(spec.portal, Default::default(), "the service does not extend it");
    assert!(!format!("{spec:?}").contains("hunter2"), "{spec:?}");
  }
}
