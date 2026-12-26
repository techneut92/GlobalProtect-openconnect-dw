use std::{net::IpAddr, time::Instant};

/// Which path the tunnel's packets take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
  /// ESP is being set up. Packets wait in a short queue meanwhile, and take
  /// the TLS channel if ESP does not come up.
  Negotiating,
  /// Packets take ESP over UDP.
  Esp,
  /// Packets take the TLS channel: ESP is off, or failed.
  Tls,
}

/// An address on the tunnel interface, as `ip addr` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAddress {
  pub address: String,
  pub prefix_length: u8,
}

/// The tunnel's settings, as the vpnc-script applied what the gateway gave at
/// the tunnel's setup. Copied within a budget: what does not fit is left out,
/// routes first, and `truncated` is set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Configuration {
  pub interface: String,
  /// Always a /32: the gateway's IPv4 netmask becomes a route instead.
  pub ipv4: Option<InterfaceAddress>,
  pub ipv6: Option<InterfaceAddress>,
  /// The gateway address the tunnel connected to.
  pub gateway_ip: Option<String>,
  pub mtu: Option<u32>,
  pub dns: Vec<String>,
  pub search_domains: Vec<String>,
  pub split_dns: Vec<String>,
  /// The network of the gateway's IPv4 netmask, when it is wider than a
  /// host, then the gateway's split-tunnel routes. Each is listed once, in
  /// CIDR notation as the vpnc-script gets it: an IPv4 network with its host
  /// bits cleared, an IPv6 address as the gateway gave it, and none whose
  /// address or mask is not valid. The default route of a tunnel without
  /// split-tunnel routes is not listed.
  pub included_routes: Vec<String>,
  /// The routes kept out of the tunnel, in the same form.
  pub excluded_routes: Vec<String>,
  pub truncated: bool,
}

impl Configuration {
  /// The addresses of the interface, without what is none.
  pub fn addresses(&self) -> Vec<IpAddr> {
    let addresses = [&self.ipv4, &self.ipv6].into_iter().flatten();
    addresses.filter_map(|address| address.address.parse().ok()).collect()
  }
}

/// The tunnel's traffic counters since it came up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statistics {
  pub rx_bytes: u64,
  pub tx_bytes: u64,
  pub rx_packets: u64,
  pub tx_packets: u64,
  pub sampled_at: Instant,
}

/// Why a server certificate was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateProblem {
  /// No trusted authority signed it.
  Untrusted,
  Expired,
  NotYetValid,
  /// It is for another host.
  HostnameMismatch,
  /// It is revoked, uses an insecure algorithm or has a bad signature.
  Invalid,
}

/// A server certificate the tunnel refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCertRejection {
  /// `pin-sha256:<base64>` of its public key; empty when it is not known.
  pub pin: String,
  /// What failed, in the words of [`problem`](Self::problem), such as
  /// `certificate expired`.
  pub reason: String,
}

impl PeerCertRejection {
  pub fn problem(&self) -> CertificateProblem {
    match self.reason.as_str() {
      "signer not found" => CertificateProblem::Untrusted,
      "certificate expired" => CertificateProblem::Expired,
      "certificate not yet activated" => CertificateProblem::NotYetValid,
      "certificate does not match hostname" => CertificateProblem::HostnameMismatch,
      _ => CertificateProblem::Invalid,
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn problem(reason: &str) -> CertificateProblem {
    PeerCertRejection {
      pin: String::new(),
      reason: reason.to_string(),
    }
    .problem()
  }

  #[test]
  fn the_addresses_are_those_that_can_be_read() {
    let addresses = |ipv4: Option<&str>, ipv6: Option<&str>| {
      let address = |text: Option<&str>| {
        text.map(|text| InterfaceAddress {
          address: text.to_string(),
          prefix_length: 32,
        })
      };
      let configuration = Configuration {
        ipv4: address(ipv4),
        ipv6: address(ipv6),
        ..Configuration::default()
      };
      let addresses = configuration.addresses().into_iter();
      addresses.map(|address| address.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(addresses(Some("10.0.0.2"), Some("fd00::2")), ["10.0.0.2", "fd00::2"]);
    for nothing in [None, Some(""), Some("10.0.0"), Some("10.0.0.2/32"), Some("(null)")] {
      assert_eq!(addresses(nothing, Some("fd00::2")), ["fd00::2"], "{nothing:?}");
      assert!(addresses(nothing, nothing).is_empty(), "{nothing:?}");
    }
  }

  #[test]
  fn certificate_problems_are_named_from_the_reasons() {
    for (reason, expected) in [
      ("signer not found", CertificateProblem::Untrusted),
      ("certificate expired", CertificateProblem::Expired),
      ("certificate not yet activated", CertificateProblem::NotYetValid),
      (
        "certificate does not match hostname",
        CertificateProblem::HostnameMismatch,
      ),
    ] {
      assert_eq!(problem(reason), expected, "{reason}");
    }
  }

  #[test]
  fn any_other_reason_is_an_invalid_certificate() {
    for reason in [
      "certificate revoked",
      "insecure algorithm",
      "signature verification failed",
      "",
    ] {
      assert_eq!(problem(reason), CertificateProblem::Invalid, "{reason}");
    }
  }
}
