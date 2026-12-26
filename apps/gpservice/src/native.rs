//! The native engine as a [`Link`] (design 4.1): what a [`TunnelSpec`] is for
//! gpst, and a [`Tunnel`] behind gpservice's trait.

use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use std::{net::IpAddr, path::PathBuf};

use gpapi::gp_params;
use gpapi::utils::pkcs11::{Pkcs11Component, TokenError, TokenErrorKind, pkcs11_attribute_names};
use gpst::{ClientCert, ClientOs, HipWrapper, IpFamily, Network, Spec, Tunnel};
#[cfg(unix)]
use gpst::{csd_wrapper, vpnc_script};
use tunnel_types::{Configuration, ConnectEnd, PeerCertRejection, Statistics, Transport};

#[cfg(unix)]
use crate::guard::Vetted;
use crate::guard::{self, Credential};
#[cfg(windows)]
use crate::network::TunnelNetwork;
use crate::vpn_task::{Link, LinkBuilder, OnConnected, TunnelSpec, scoped_dns_domains};

impl Link for Tunnel {
  fn connect(&self, on_connected: OnConnected) -> ConnectEnd {
    Tunnel::connect(self, on_connected)
  }

  fn set_on_reconnected(&self, callback: Box<dyn Fn() + Send + Sync>) {
    Tunnel::set_on_reconnected(self, callback);
  }

  fn set_on_transport_changed(&self, callback: Box<dyn Fn(Transport) + Send + Sync>) {
    Tunnel::set_on_transport_changed(self, callback);
  }

  #[cfg(unix)]
  fn set_on_device_gone(&self, callback: Box<dyn Fn(ConnectEnd) + Send + Sync>) {
    Tunnel::set_on_device_gone(self, callback);
  }

  fn disconnect(&self) {
    Tunnel::disconnect(self);
  }

  fn pause(&self) {
    Tunnel::pause(self);
  }

  fn configuration(&self) -> Option<Configuration> {
    Tunnel::configuration(self)
  }

  #[cfg(unix)]
  fn addresses(&self) -> Vec<IpAddr> {
    Tunnel::addresses(self)
  }

  fn transport(&self) -> Option<Transport> {
    Tunnel::transport(self)
  }

  fn statistics(&self) -> Option<Statistics> {
    Tunnel::statistics(self)
  }

  fn last_error_line(&self) -> Option<String> {
    Tunnel::last_error_line(self)
  }

  fn peer_cert_rejection(&self) -> Option<PeerCertRejection> {
    Tunnel::peer_cert_rejection(self)
  }

  fn unsupported(&self) -> Option<String> {
    Tunnel::unsupported(self)
  }

  fn refused_pin(&self) -> Option<TokenErrorKind> {
    Tunnel::refused_pin(self)
  }

  fn refuse_pin(&self, error: &TokenError) {
    Tunnel::refuse_pin(self, error);
  }
}

/// Builds the tunnels of the native engine.
#[cfg_attr(unix, derive(Default))]
pub(crate) struct Builder {
  /// Chosen as the service starts, never by a request.
  #[cfg(windows)]
  network: TunnelNetwork,
  /// Gives each tunnel of a test its hooks, and one end of a socketpair for
  /// its tun device. Without it a test gets no tunnel.
  #[cfg(test)]
  inject: Option<Inject>,
}

#[cfg(test)]
pub(crate) type Inject = Box<dyn Fn(&mut Spec) -> gpst::TestHooks + Send + Sync>;

impl Builder {
  #[cfg(windows)]
  pub(crate) fn new(network: TunnelNetwork) -> Self {
    Self {
      network,
      #[cfg(test)]
      inject: None,
    }
  }

  #[cfg(test)]
  pub(crate) fn injected(mut self, inject: Inject) -> Self {
    self.inject = Some(inject);
    self
  }
}

impl LinkBuilder for Builder {
  fn build(&self, spec: &TunnelSpec) -> Result<Arc<dyn Link>, String> {
    let spec = gpst_spec(
      spec,
      #[cfg(windows)]
      &self.network,
    )?;
    #[cfg(test)]
    let tunnel = {
      let mut spec = spec;
      let inject = self.inject.as_ref().ok_or("A test asked for a real tunnel")?;
      let hooks = inject(&mut spec);
      Tunnel::with_test_hooks(spec, hooks)
    };
    #[cfg(not(test))]
    let tunnel = Tunnel::new(spec);
    Ok(Arc::new(tunnel.map_err(|err| err.to_string())?))
  }
}

/// `spec` for gpst (design 4.3), or why no tunnel can start with it. What it
/// leaves open has the default of [`Spec::new`].
pub(crate) fn gpst_spec(spec: &TunnelSpec, #[cfg(windows)] network: &TunnelNetwork) -> Result<Spec, String> {
  let vetted = &spec.vetted;
  #[cfg(unix)]
  let (interface, script) = (None, script(vetted)?);
  #[cfg(windows)]
  let (interface, script) = (Some(network.adapter().to_owned()), network.setup());
  let network = Network::Device {
    interface,
    script,
    dns_domains: scoped_dns_domains(&spec.dns_domains),
  };
  Ok(Spec {
    user_agent: spec.user_agent.clone().unwrap_or_default(),
    client_os: client_os(spec.os),
    os_version: spec.os_version.clone(),
    client_version: spec.client_version.clone(),
    host_id: spec.host_id.clone(),
    client_cert: client_cert(spec)?,
    ignore_tls_errors: vetted.ignore_tls_errors,
    peer_cert_pin: spec.peer_cert_pin.clone(),
    hip: hip(spec)?,
    reconnect_timeout: Duration::from_secs(spec.reconnect_timeout.into()),
    mtu: spec.mtu,
    disable_ipv6: spec.disable_ipv6,
    no_esp: spec.no_dtls,
    dpd: spec.dpd_interval,
    ip_family: ip_family(spec.gateway_ip_family)?,
    rekey: spec.rekey,
    proxy: spec.proxy.as_ref().map(|chosen| chosen.proxy.clone()),
    ..Spec::new(&spec.gateway, spec.cookie.expose(), network)
  })
}

fn client_os(os: gp_params::ClientOs) -> ClientOs {
  match os {
    gp_params::ClientOs::Linux => ClientOs::Linux,
    gp_params::ClientOs::Windows => ClientOs::Windows,
    gp_params::ClientOs::Mac => ClientOs::Mac,
  }
}

fn ip_family(family: u8) -> Result<IpFamily, String> {
  match family {
    0 => Ok(IpFamily::System),
    4 => Ok(IpFamily::V4),
    6 => Ok(IpFamily::V6),
    _ => Err(format!("The gateway IP family is {family}, not 0, 4 or 6")),
  }
}

#[cfg(unix)]
fn hip(spec: &TunnelSpec) -> Result<Option<HipWrapper>, String> {
  if !spec.hip {
    return Ok(None);
  }
  let vetted = &spec.vetted;
  Ok(Some(HipWrapper {
    program: wrapper(vetted)?,
    uid: vetted.uid,
  }))
}

#[cfg(unix)]
fn script(vetted: &Vetted) -> Result<PathBuf, String> {
  let script = vpnc_script(vetted.vpnc_script.as_deref()).map_err(|err| err.to_string())?;
  Ok(script.into())
}

#[cfg(unix)]
fn wrapper(vetted: &Vetted) -> Result<PathBuf, String> {
  let wrapper = csd_wrapper(vetted.csd_wrapper.as_deref()).map_err(|err| err.to_string())?;
  Ok(wrapper.into())
}

/// The report comes from this process. A program for it is not run on Windows.
#[cfg(windows)]
fn hip(spec: &TunnelSpec) -> Result<Option<HipWrapper>, String> {
  let report: HipWrapper = Arc::new(|options: &[String]| {
    let report = hip_report::report_for(options).map_err(|err| err.to_string())?;
    Ok(report.into_bytes())
  });
  Ok(spec.hip.then_some(report))
}

/// The certificate with its key, both on a token or both from files. Without
/// a certificate a key counts for nothing.
fn client_cert(spec: &TunnelSpec) -> Result<Option<ClientCert>, String> {
  let vetted = &spec.vetted;
  let password = || spec.key_password.as_ref().map(|password| password.expose().to_string());
  let cert = match (&vetted.certificate, &vetted.sslkey) {
    (None, _) => return Ok(None),
    (Some(Credential::Pkcs11(uri)), key @ (None | Some(Credential::Pkcs11(_)))) => {
      let key_uri = match key {
        Some(Credential::Pkcs11(uri)) => Some(uri.clone()),
        _ => None,
      };
      // The PIN of a URI goes first. An empty one is none, and would only cost
      // the card a try.
      let in_uri = [Some(uri), key_uri.as_ref()]
        .into_iter()
        .flatten()
        .any(|uri| has_pin(uri));
      ClientCert::Pkcs11 {
        pin: password().filter(|pin| !in_uri && !pin.is_empty()),
        uri: uri.clone(),
        key_uri,
        uid: vetted.uid,
      }
    }
    #[cfg(windows)]
    (Some(Credential::Card(card)), None) => ClientCert::Card(card.clone()),
    (Some(Credential::File(cert)), key @ (None | Some(Credential::File(_)))) => {
      let read = |what: &str, file| {
        guard::contents(file).map_err(|err| format!("The client {what} cannot be read from its copy: {err}"))
      };
      ClientCert::File {
        cert: read("certificate", cert)?,
        key: match key {
          Some(Credential::File(key)) => Some(read("key", key)?),
          _ => None,
        },
        password: password(),
      }
    }
    _ => return Err("The client certificate and its key are not both on a token or both in files".to_string()),
  };
  Ok(Some(cert))
}

fn has_pin(uri: &str) -> bool {
  pkcs11_attribute_names(uri)
    .iter()
    .any(|(component, name)| *component == Pkcs11Component::Query && name == "pin-value")
}
