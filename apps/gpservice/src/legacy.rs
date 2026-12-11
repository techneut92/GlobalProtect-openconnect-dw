//! What the v5 `Connect` brings, and the v5 request an issued gateway
//! session would have come with.

use gp_protocol::v5;
use gp_protocol::{ClientOs, Failure, FailureKind};

use crate::attempt::{AttemptInput, Request, Signed};
use crate::auth_flow::GatewaySession;
use crate::compat_v5;
use crate::failure;
use crate::guard::Vetted;

/// What a v5 `Connect` runs on: the caller's gateway cookie and the checked
/// request.
pub(crate) enum LegacyInput {
  Cookie(Box<v5::ConnectRequest>, Vetted),
}

/// The v5 request and checked inputs the 1.6.1 tunnel starts `signed` with.
fn tunnel_request(
  input: &AttemptInput,
  signed: &Signed<GatewaySession>,
) -> Result<(v5::ConnectRequest, Vetted), Failure> {
  if let Some(LegacyInput::Cookie(request, vetted)) = &input.legacy {
    return Ok(((**request).clone(), vetted.clone()));
  }
  let session = &signed.session;
  let (Request::SignIn(request), Some(client)) = (&input.request, session.client()) else {
    return Err(failure::of(
      FailureKind::Internal,
      "the attempt has no tunnel request",
      None,
    ));
  };
  let info = compat_v5::connect_info(input.portal().to_string(), &signed.gateway, &signed.gateways);
  let options = &request.tunnel;
  let mut args = v5::ConnectRequest::new(info, session.cookie().to_string())
    .with_user_agent(client.user_agent().to_string())
    .with_os(match request.target.profile.os {
      ClientOs::Linux => v5::ClientOs::Linux,
      ClientOs::Windows => v5::ClientOs::Windows,
      ClientOs::Mac => v5::ClientOs::Mac,
    })
    .with_os_version(client.os_version().map(str::to_owned))
    .with_client_version(client.client_version())
    .with_key_password(
      client
        .identity()
        .and_then(|identity| identity.key_password())
        .map(str::to_owned),
    )
    .with_mtu(options.mtu)
    .with_force_dpd(options.force_dpd_secs)
    .with_disable_ipv6(options.disable_ipv6)
    .with_no_dtls(options.no_dtls)
    .with_no_xmlpost(options.no_xmlpost)
    .with_hip(options.hip)
    .with_dns_domains(options.dns_domains.clone())
    .with_local_hostname(options.local_hostname.clone());
  if options.reconnect_timeout_secs > 0 {
    args = args.with_reconnect_timeout(options.reconnect_timeout_secs);
  }
  let vetted = Vetted {
    certificate: client.identity().map(|identity| identity.credential()),
    sslkey: client.identity().and_then(|identity| identity.key_credential()),
    vpnc_script: options.vpnc_script.clone(),
    csd_wrapper: None,
    uid: input.caller.uid,
    ignore_tls_errors: request.target.ignore_tls_errors,
  };
  Ok((vetted.apply(args), vetted))
}

#[cfg(test)]
mod tests {
  use gp_protocol::{ClientCertificate, Gateway, IpPreference, Secret, SecretBytes, SignInUse, TunnelOptions};

  use super::*;
  use crate::attempt::{AttemptFlags, fake};
  use crate::guard::Caller;

  const CALLER: u32 = 4242;
  /// What the request carries after `guard::vet_sign_in`: a trusted script
  /// at its canonical path.
  const SCRIPT: &str = "/usr/libexec/gpclient/vpnc-script";

  fn issued(certificate: ClientCertificate, tunnel: TunnelOptions) -> (AttemptInput, Signed<GatewaySession>) {
    let mut request = fake::request();
    request.target.client_certificate = Some(certificate);
    request.target.profile.os_version = Some("Fedora 44".to_string());
    request.tunnel = tunnel;
    let caller = Caller { uid: CALLER };
    let gateway = Gateway {
      name: "GW 1".to_string(),
      address: "gw1.example.com".to_string(),
    };
    let signed = Signed {
      session: GatewaySession::of_request(&request, caller, &gateway.address, "GW-COOKIE"),
      gateways: vec![gateway.clone()],
      gateway,
      trying: None,
      skipped: Vec::new(),
      sign_in: SignInUse::Interactive,
      issued: None,
    };
    let input = AttemptInput {
      request: Request::SignIn(Box::new(request)),
      flags: AttemptFlags::default(),
      caller,
      legacy: None,
    };
    (input, signed)
  }

  #[test]
  fn a_sign_in_runs_its_tunnel_as_the_caller_with_its_checked_options() {
    let tunnel = TunnelOptions {
      mtu: 1300,
      reconnect_timeout_secs: 120,
      force_dpd_secs: 30,
      disable_ipv6: true,
      no_dtls: true,
      no_xmlpost: true,
      local_hostname: Some("laptop".to_string()),
      vpnc_script: Some(SCRIPT.to_string()),
      dns_domains: vec!["corp.example.com".to_string()],
      hip: true,
      gateway_ip: IpPreference::Auto,
      auto_extend_session: false,
    };
    let certificate = ClientCertificate::Pkcs11 {
      uri: "pkcs11:token=PIV;id=%01".to_string(),
      pin: Some(Secret::new("4711&x")),
    };
    let (input, signed) = issued(certificate, tunnel);
    let (request, vetted) = tunnel_request(&input, &signed).unwrap();
    let args = request.args();

    assert_eq!(request.gateway().server(), "gw1.example.com");
    assert_eq!(args.cookie(), "GW-COOKIE");
    assert_eq!((args.csd_uid(), vetted.uid), (CALLER, CALLER));
    assert_eq!(args.csd_wrapper(), None);
    assert_eq!(args.vpnc_script().as_deref(), Some(SCRIPT));
    assert_eq!(
      args.certificate().as_deref(),
      Some("pkcs11:token=PIV;id=%01?pin-value=4711%26x")
    );
    assert_eq!(args.sslkey(), None);
    assert_eq!(args.mtu(), 1300);
    assert!(args.no_dtls());
    assert_eq!(args.reconnect_timeout(), 120);
    assert!(args.hip());
    assert_eq!(args.dns_domains(), ["corp.example.com"]);
    assert!(args.disable_ipv6() && args.no_xmlpost());
    assert_eq!(args.force_dpd(), 30);
    assert_eq!(args.local_hostname().as_deref(), Some("laptop"));
    assert_eq!(args.os_version().as_deref(), Some("Fedora 44"));
    assert_eq!(
      args.client_version().as_deref(),
      Some(gpapi::gp_params::ClientOs::Linux.default_client_version())
    );
    assert!(!vetted.ignore_tls_errors);
    assert!(!format!("{vetted:?}").contains("4711"), "{vetted:?}");
  }

  #[test]
  fn a_certificate_file_reaches_openconnect_as_a_sealed_memfd() {
    let certificate = ClientCertificate::File {
      certificate: SecretBytes::new(b"CERTIFICATE".to_vec()).unwrap(),
      key: Some(SecretBytes::new(b"KEY".to_vec()).unwrap()),
      key_password: Some(Secret::new("hunter2-pw")),
    };
    let (input, signed) = issued(certificate, fake::request().tunnel);
    let (request, _) = tunnel_request(&input, &signed).unwrap();
    let args = request.args();

    let certificate = args.certificate().unwrap();
    assert!(certificate.starts_with("/proc/self/fd/"), "{certificate}");
    let target = std::fs::read_link(&certificate).unwrap();
    assert!(
      target.to_string_lossy().starts_with("/memfd:gp-client-cert"),
      "{}",
      target.display()
    );
    assert_eq!(std::fs::read(&certificate).unwrap(), b"CERTIFICATE");
    assert_eq!(std::fs::read(args.sslkey().unwrap()).unwrap(), b"KEY");
    assert_eq!(args.key_password().as_deref(), Some("hunter2-pw"));
    assert_eq!(args.vpnc_script(), None, "openconnect's default script");
    assert_eq!(args.reconnect_timeout(), 300, "the 1.6.1 default without one");
  }
}
