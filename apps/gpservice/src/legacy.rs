//! The 1.6.1 tunnel behind the [`Tunnel`] trait, until the tunnel of 1.7.0
//! replaces it: an issued gateway session runs as the v5 `ConnectRequest`
//! and checked inputs it would have come with.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use futures::future::BoxFuture;
use gp_protocol::v5;
use gp_protocol::{
  ClientOs, Extension, Failure, FailureKind, SessionInfo, SessionWarning, TunnelAddress, TunnelConfiguration,
  TunnelStatistics, TunnelTransport,
};
use log::info;
use tokio::sync::{mpsc, watch};

use crate::attempt::{Attempt, AttemptInput, Request, Signed, Tunnel, TunnelEnd, TunnelEvent, TunnelRun, TunnelUp};
use crate::auth_flow::GatewaySession;
use crate::backoff::Budget;
use crate::compat_v5;
use crate::failure;
use crate::guard::Vetted;
use crate::vpn_task::VpnTaskContext;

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

/// The 1.6.1 tunnel: one connection context for the process, which the
/// sleep monitor also drives, and the state it reports.
pub(crate) struct LegacyTunnel {
  context: Arc<VpnTaskContext>,
  states: watch::Receiver<v5::VpnState>,
}

impl LegacyTunnel {
  pub(crate) fn new() -> (Self, Arc<VpnTaskContext>) {
    let (states_tx, states) = watch::channel(v5::VpnState::disconnected());
    let context = Arc::new(VpnTaskContext::new(states_tx));
    let tunnel = Self {
      context: Arc::clone(&context),
      states,
    };
    (tunnel, context)
  }
}

impl Tunnel<GatewaySession> for LegacyTunnel {
  fn start<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
    signed: &'a Signed<GatewaySession>,
    events: mpsc::UnboundedSender<TunnelEvent>,
  ) -> BoxFuture<'a, Result<Arc<dyn TunnelRun>, Failure>> {
    Box::pin(async move {
      let server = signed.gateway.address.clone();
      let mut states = self.states.clone();
      states.mark_unchanged();
      let (request, vetted) = tunnel_request(input, signed)?;
      self.context.connect(request, vetted).await;
      if matches!(*states.borrow(), v5::VpnState::Disconnected(_)) {
        return Err(failure::of(
          FailureKind::TunnelFailed,
          "openconnect could not start the tunnel",
          Some(&server),
        ));
      }
      let run = Arc::new(LegacyRun {
        context: Arc::clone(&self.context),
        stopping: AtomicBool::new(false),
        interface: Mutex::new(None),
      });
      info!("Attempt {}: openconnect started for {server}", attempt.id());
      tokio::spawn(forward(states, events, Arc::clone(&run), server));
      Ok(run as Arc<dyn TunnelRun>)
    })
  }

  /// The connection thread runs, also past the attempt when its teardown
  /// outlasts the stop limit, as 1.6.1 counted it.
  fn busy(&self) -> bool {
    self.context.busy()
  }
}

struct LegacyRun {
  context: Arc<VpnTaskContext>,
  stopping: AtomicBool,
  interface: Mutex<Option<String>>,
}

impl TunnelRun for LegacyRun {
  fn stop(&self) -> BoxFuture<'static, ()> {
    self.stopping.store(true, Ordering::SeqCst);
    let context = Arc::clone(&self.context);
    Box::pin(async move {
      context.disconnect().await;
    })
  }

  fn statistics(&self) -> Option<TunnelStatistics> {
    let interface = self.interface.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
    let valid = !interface.starts_with('.')
      && interface
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
      return None;
    }
    let read = |name: &str| -> Option<u64> {
      std::fs::read_to_string(format!("/sys/class/net/{interface}/statistics/{name}"))
        .ok()?
        .trim()
        .parse()
        .ok()
    };
    Some(TunnelStatistics {
      rx_bytes: read("rx_bytes")?,
      tx_bytes: read("tx_bytes")?,
      rx_packets: read("rx_packets")?,
      tx_packets: read("tx_packets")?,
      age_ms: 0,
    })
  }
}

fn now_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |since| since.as_secs())
}

/// The tunnel's v5 states as tunnel events, until it ends or is stopped.
async fn forward(
  mut states: watch::Receiver<v5::VpnState>,
  events: mpsc::UnboundedSender<TunnelEvent>,
  run: Arc<LegacyRun>,
  server: String,
) {
  let mut up_once = false;
  let mut retries = 0;
  let mut budget: Option<Budget> = None;
  loop {
    let state = states.borrow_and_update().clone();
    let event = match state {
      v5::VpnState::Connected(info) => {
        up_once = true;
        retries = 0;
        budget = None;
        *run.interface.lock().unwrap_or_else(|e| e.into_inner()) = info.tun_iface().map(str::to_owned);
        Some(TunnelEvent::Up(Box::new(tunnel_up(&info))))
      }
      v5::VpnState::Reconnecting(_) if up_once => {
        retries += 1;
        let budget = *budget.get_or_insert_with(|| Budget::starting(now_secs()));
        Some(TunnelEvent::Reconnecting {
          retry: retries,
          gives_up_at: budget.gives_up_at(),
        })
      }
      v5::VpnState::Disconnected(_) if run.stopping.load(Ordering::SeqCst) => return,
      v5::VpnState::Disconnected(reason) => {
        let end = match reason {
          v5::DisconnectReason::SmartCardUnavailable => TunnelEnd::SmartCardRemoved,
          v5::DisconnectReason::User if up_once => TunnelEnd::Dropped { retries, failure: None },
          v5::DisconnectReason::User => TunnelEnd::Failed(failure::of(
            FailureKind::TunnelFailed,
            "openconnect ended before the tunnel came up",
            Some(&server),
          )),
        };
        let _ = events.send(TunnelEvent::Ended(end));
        return;
      }
      _ => None,
    };
    if let Some(event) = event
      && events.send(event).is_err()
    {
      return;
    }
    if states.changed().await.is_err() {
      return;
    }
  }
}

fn tunnel_up(info: &v5::ConnectedInfo) -> TunnelUp {
  let address = |text: &str, full: u8| match text.split_once('/') {
    Some((address, prefix)) => TunnelAddress {
      address: address.to_string(),
      prefix_length: prefix.parse().unwrap_or(full),
    },
    None => TunnelAddress {
      address: text.to_string(),
      prefix_length: full,
    },
  };
  TunnelUp {
    tunnel: TunnelConfiguration {
      interface: info.tun_iface().unwrap_or_default().to_string(),
      ipv4: info.ipv4().map(|text| address(text, 32)),
      ipv6: info.ipv6().map(|text| address(text, 128)),
      gateway_ip: String::new(),
      dns: Vec::new(),
      search_domains: Vec::new(),
      split_dns: Vec::new(),
      included_routes: Vec::new(),
      excluded_routes: Vec::new(),
      mtu: 0,
      truncated: false,
    },
    transport: TunnelTransport::Negotiating,
    session: info.session_info().map(|session| {
      let warning = |warning: &v5::SessionWarning| SessionWarning {
        prior_secs: warning.prior_secs,
        message: warning.message.clone(),
      };
      SessionInfo {
        expires_at: session
          .user_expires
          .map(u64::from)
          .or_else(|| session.lifetime_secs.map(|lifetime| now_secs() + u64::from(lifetime))),
        lifetime_warning: session.lifetime_warning.as_ref().map(warning),
        inactivity_warning: session.inactivity_warning.as_ref().map(warning),
        admin_logout_message: session.admin_logout_message.clone(),
        can_extend: false,
        extension: Extension::None,
      }
    }),
  }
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

  #[test]
  fn v5_tunnel_facts_become_a_tunnel_configuration() {
    let gateway = v5::Gateway::new("gw".into(), "gw.example.com".into());
    let info = v5::ConnectInfo::new("vpn.example.com".into(), gateway, vec![]);
    let session = v5::SessionInfo {
      user_expires: Some(1_700_043_200),
      lifetime_secs: Some(43_200),
      allow_extend_session: true,
      ..Default::default()
    };
    let connected = v5::ConnectedInfo::new(info, Some(session)).with_tunnel(
      Some("tun0".into()),
      Some("10.0.0.2".into()),
      Some("fd00::2/64".into()),
    );
    let up = tunnel_up(&connected);
    assert_eq!(up.tunnel.interface, "tun0");
    assert_eq!(up.tunnel.ipv4.as_ref().unwrap().prefix_length, 32);
    let ipv6 = up.tunnel.ipv6.unwrap();
    assert_eq!((ipv6.address.as_str(), ipv6.prefix_length), ("fd00::2", 64));
    let session = up.session.unwrap();
    assert_eq!(session.expires_at, Some(1_700_043_200));
    assert!(!session.can_extend, "this backend cannot extend");
  }
}
