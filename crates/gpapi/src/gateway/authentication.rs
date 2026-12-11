use std::fmt;

use anyhow::ensure;
use openssl::{sha::sha256, x509::X509};

use crate::{error::NonTunnelGateway, utils::base64};

const MAX_COOKIE_BYTES: usize = 64 * 1024;
const TUNNEL: &str = "tunnel";

/// What a gateway login issued: the cookie openconnect connects with, the
/// kind of session (argument 12 of the answer) and the certificate the
/// gateway presented to the login.
#[derive(Clone)]
pub struct GatewayAuthentication {
  cookie: String,
  connection_type: String,
  peer_certificate: Option<Vec<u8>>,
}

impl GatewayAuthentication {
  pub(crate) fn new(
    cookie: String,
    connection_type: String,
    peer_certificate: Option<Vec<u8>>,
  ) -> anyhow::Result<Self> {
    ensure!(
      !cookie.is_empty() && cookie.len() <= MAX_COOKIE_BYTES,
      "Gateway authentication cookie is missing or too large"
    );
    let fields = url::form_urlencoded::parse(cookie.as_bytes()).collect::<Vec<_>>();
    for key in ["authcookie", "user"] {
      let mut values = fields.iter().filter(|(name, _)| name == key).map(|(_, value)| value);
      ensure!(
        values.next().is_some_and(|value| !value.is_empty()) && values.next().is_none(),
        "Gateway authentication requires one nonempty {key}"
      );
    }
    let connection_type = connection_type.trim().to_string();
    ensure!(
      !connection_type.is_empty() && connection_type != "(null)" && connection_type != "-1",
      "Gateway connection type is missing"
    );

    Ok(Self {
      cookie,
      connection_type,
      peer_certificate,
    })
  }

  /// A tunnel session with `cookie`, over a login that saw the DER
  /// `peer_certificate`, as a gateway login issues it.
  #[cfg(feature = "test-support")]
  pub fn tunnel_for_test(cookie: &str, peer_certificate: Option<Vec<u8>>) -> anyhow::Result<Self> {
    Self::new(cookie.to_string(), TUNNEL.to_string(), peer_certificate)
  }

  pub fn cookie(&self) -> &str {
    &self.cookie
  }

  pub fn into_cookie(self) -> String {
    self.cookie
  }

  pub fn connection_type(&self) -> &str {
    &self.connection_type
  }

  /// Whether the gateway offers a tunnel; any other session, such as an
  /// internal gateway's, gives openconnect nothing to connect to.
  pub fn is_tunnel(&self) -> bool {
    self.connection_type == TUNNEL
  }

  pub fn require_tunnel(&self) -> Result<(), NonTunnelGateway> {
    if self.is_tunnel() {
      return Ok(());
    }
    Err(NonTunnelGateway {
      connection_type: self.connection_type.clone(),
    })
  }

  /// The DER certificate the gateway presented to the login.
  pub fn peer_certificate(&self) -> Option<&[u8]> {
    self.peer_certificate.as_deref()
  }

  /// The `pin-sha256:` of that certificate's public key, which lets the tunnel
  /// accept the same certificate the login verified.
  pub fn peer_cert_pin(&self) -> Option<String> {
    peer_cert_pin(self.peer_certificate.as_deref()?).ok()
  }
}

impl fmt::Debug for GatewayAuthentication {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("GatewayAuthentication")
      .field("cookie_len", &self.cookie.len())
      .field("connection_type", &self.connection_type)
      .field("peer_certificate", &self.peer_certificate.is_some())
      .finish()
  }
}

/// openconnect's pin of a DER certificate: base64 of the SHA-256 of its
/// SubjectPublicKeyInfo.
pub fn peer_cert_pin(der: &[u8]) -> anyhow::Result<String> {
  let spki = X509::from_der(der)?.public_key()?.public_key_to_der()?;
  Ok(format!("pin-sha256:{}", base64::encode(&sha256(&spki))))
}

#[cfg(test)]
mod tests {
  use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509Builder, X509NameBuilder},
  };

  use super::*;

  const COOKIE: &str = "authcookie=AUTHCOOKIE&portal=vpn.example.com&user=alice&computer=host";

  #[test]
  fn a_tunnel_login_needs_one_cookie_and_one_user() {
    let auth = GatewayAuthentication::new(COOKIE.into(), "tunnel".into(), None).unwrap();
    assert!(auth.is_tunnel());
    assert!(auth.require_tunnel().is_ok());
    assert_eq!(auth.cookie(), COOKIE);

    for cookie in [
      "",
      "portal=vpn.example.com&user=alice",
      "authcookie=&user=alice",
      "authcookie=A&user=",
      "authcookie=A&authcookie=B&user=alice",
      "authcookie=A&user=alice&user=bob",
    ] {
      assert!(
        GatewayAuthentication::new(cookie.into(), "tunnel".into(), None).is_err(),
        "{cookie}"
      );
    }
    let huge = format!("{COOKIE}&domain={}", "a".repeat(MAX_COOKIE_BYTES));
    assert!(GatewayAuthentication::new(huge, "tunnel".into(), None).is_err());
  }

  #[test]
  fn a_missing_connection_type_is_invalid_and_any_other_is_no_tunnel() {
    for mode in ["", " ", "(null)", "-1"] {
      assert!(
        GatewayAuthentication::new(COOKIE.into(), mode.into(), None).is_err(),
        "{mode:?}"
      );
    }

    let auth = GatewayAuthentication::new(COOKIE.into(), "internal".into(), None).unwrap();
    assert!(!auth.is_tunnel());
    assert_eq!(
      auth.require_tunnel().unwrap_err(),
      NonTunnelGateway {
        connection_type: "internal".into()
      }
    );
  }

  #[test]
  fn debug_never_shows_the_cookie() {
    let auth = GatewayAuthentication::new(COOKIE.into(), "tunnel".into(), None).unwrap();
    let text = format!("{auth:?}");
    assert!(!text.contains("AUTHCOOKIE") && !text.contains("alice"), "{text}");
  }

  fn certificate() -> (Vec<u8>, Vec<u8>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "gateway").unwrap();
    let name = name.build();
    let mut cert = X509Builder::new().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    (cert.build().to_der().unwrap(), key.public_key_to_der().unwrap())
  }

  #[test]
  fn the_pin_is_the_sha256_of_the_public_key() {
    let (der, spki) = certificate();
    let auth = GatewayAuthentication::new(COOKIE.into(), "tunnel".into(), Some(der)).unwrap();
    let pin = auth.peer_cert_pin().unwrap();

    assert_eq!(pin, format!("pin-sha256:{}", base64::encode(&sha256(&spki))));
    let hash = pin.strip_prefix("pin-sha256:").unwrap();
    assert_eq!(hash.len(), 44);
    assert!(hash.ends_with('='));

    let without = GatewayAuthentication::new(COOKIE.into(), "tunnel".into(), None).unwrap();
    assert_eq!(without.peer_cert_pin(), None);
    assert!(peer_cert_pin(b"not a certificate").is_err());
  }
}
