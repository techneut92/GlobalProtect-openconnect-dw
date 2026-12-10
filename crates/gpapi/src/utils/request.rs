use std::{fmt, fs};

use anyhow::bail;
use log::warn;
use openssl::pkey::PKey;
use pem::parse_many;
use reqwest::Identity;

#[derive(Debug, thiserror::Error)]
pub enum RequestIdentityError {
  #[error("Failed to find the private key")]
  NoKey,
  #[error("No passphrase provided")]
  NoPassphrase(&'static str),
  #[error("Failed to decrypt private key")]
  DecryptError(&'static str),
}

/// A client certificate and its key as bytes, as a caller hands them over
/// when the backend cannot open the caller's files. `Debug` shows sizes only.
#[derive(Clone)]
pub struct ClientCertificateData {
  certificate: Vec<u8>,
  key: Option<Vec<u8>>,
}

impl ClientCertificateData {
  pub fn new(certificate: Vec<u8>, key: Option<Vec<u8>>) -> Self {
    Self { certificate, key }
  }

  pub fn certificate(&self) -> &[u8] {
    &self.certificate
  }

  pub fn key(&self) -> Option<&[u8]> {
    self.key.as_deref()
  }
}

impl fmt::Debug for ClientCertificateData {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientCertificateData")
      .field("certificate_len", &self.certificate.len())
      .field("key_len", &self.key.as_ref().map(Vec::len))
      .finish()
  }
}

/// Create an identity object from a certificate and key
/// The file is expected to be the PKCS#8 PEM or PKCS#12 format
/// When using a PKCS#12 file, the key is NOT required, but a passphrase is required
pub fn create_identity(cert: &str, key: Option<&str>, passphrase: Option<&str>) -> anyhow::Result<Identity> {
  // PKCS#11 (smart-card / YubiKey PIV) client certs cannot be expressed as a
  // reqwest native-tls Identity (no key material to read). The openconnect tunnel
  // side accepts `pkcs11:` URIs natively, but the portal/gateway *prelogin* runs
  // through reqwest+native-tls here.
  // TODO(pkcs11): present the pkcs11 client cert for prelogin via a rustls
  // ClientConfig with a cryptoki-backed signing key, wired in through
  // `reqwest::ClientBuilder::tls_backend_preconfigured` in gp_params.rs.
  if cert.starts_with("pkcs11:") {
    anyhow::bail!(
      "PKCS#11 client certificates are not yet supported for the portal/gateway prelogin \
       (only the openconnect tunnel accepts pkcs11 URIs). See TODO(pkcs11) in gpapi/src/utils/request.rs."
    );
  }

  let cert_data = fs::read(cert).map_err(|err| anyhow::anyhow!("Failed to read certificate file: {}", err))?;
  let key_data = key
    .map(|key| fs::read(key).map_err(|err| anyhow::anyhow!("Failed to read key file: {}", err)))
    .transpose()?;

  create_identity_from_bytes(&cert_data, key_data.as_deref(), passphrase)
}

/// The same identity from bytes: a PEM certificate with its key in the same
/// bytes or in `key`, or a PKCS#12 archive. Decided by content, not by name.
pub fn create_identity_from_bytes(
  cert: &[u8],
  key: Option<&[u8]>,
  passphrase: Option<&str>,
) -> anyhow::Result<Identity> {
  if is_pem(cert) {
    create_identity_from_pem(cert, key, passphrase)
  } else {
    create_identity_from_pkcs12(cert, passphrase)
  }
}

fn is_pem(data: &[u8]) -> bool {
  data.windows(11).any(|window| window == b"-----BEGIN ")
}

fn create_identity_from_pem(cert_pem: &[u8], key: Option<&[u8]>, passphrase: Option<&str>) -> anyhow::Result<Identity> {
  // Use the certificate as the key if no key is provided
  let key_pem_file = key.unwrap_or(cert_pem);

  // Find the private key in the pem file
  let key_pem = parse_many(key_pem_file)?
    .into_iter()
    .find(|pem| pem.tag().ends_with("PRIVATE KEY"))
    .ok_or(RequestIdentityError::NoKey)?;

  // The key pem could be encrypted, so we need to decrypt it
  let decrypted_key_pem = if key_pem.tag().ends_with("ENCRYPTED PRIVATE KEY") {
    let passphrase = passphrase.ok_or_else(|| {
      warn!("Key is encrypted but no passphrase provided");
      RequestIdentityError::NoPassphrase("PEM")
    })?;
    let pem_content = pem::encode(&key_pem);
    let key = PKey::private_key_from_pem_passphrase(pem_content.as_bytes(), passphrase.as_bytes()).map_err(|err| {
      warn!("Failed to decrypt key: {}", err);
      RequestIdentityError::DecryptError("PEM")
    })?;

    key.private_key_to_pem_pkcs8()?
  } else {
    pem::encode(&key_pem).into()
  };

  let identity = Identity::from_pkcs8_pem(cert_pem, &decrypted_key_pem)?;
  Ok(identity)
}

fn create_identity_from_pkcs12(pkcs12: &[u8], passphrase: Option<&str>) -> anyhow::Result<Identity> {
  let Some(passphrase) = passphrase else {
    bail!(RequestIdentityError::NoPassphrase("PKCS#12"));
  };

  let identity = Identity::from_pkcs12_der(pkcs12, passphrase)?;
  Ok(identity)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn pkcs12_der(password: &str) -> Vec<u8> {
    use openssl::{asn1::Asn1Time, hash::MessageDigest, pkcs12::Pkcs12, rsa::Rsa, x509::X509, x509::X509Name};

    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "client").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();

    let mut builder = Pkcs12::builder();
    builder.name("client").pkey(&key).cert(&cert);
    builder.build2(password).unwrap().to_der().unwrap()
  }

  #[test]
  fn create_identity_detects_pkcs12_without_an_extension() {
    let file = tempfile::NamedTempFile::new().unwrap();
    fs::write(file.path(), pkcs12_der("secret")).unwrap();
    let path = file.path().to_str().unwrap();

    assert!(create_identity(path, None, Some("secret")).is_ok());
    let err = create_identity(path, None, None).unwrap_err();
    assert!(err.to_string().contains("No passphrase provided"));
  }

  #[test]
  fn identity_from_bytes_matches_identity_from_files() {
    let pem = fs::read("tests/files/badssl.com-client.pem").unwrap();
    assert!(create_identity_from_bytes(&pem, None, Some("badssl.com")).is_ok());
    let err = create_identity_from_bytes(&pem, None, None).unwrap_err();
    assert!(err.to_string().contains("No passphrase provided"));

    let pkcs12 = pkcs12_der("secret");
    assert!(create_identity_from_bytes(&pkcs12, None, Some("secret")).is_ok());
    assert!(create_identity_from_bytes(&pkcs12, None, Some("wrong")).is_err());
  }

  #[test]
  fn identity_from_bytes_takes_a_separate_key() {
    let pem = String::from_utf8(fs::read("tests/files/badssl.com-client.pem").unwrap()).unwrap();
    let cert_end = pem.find("-----END CERTIFICATE-----").unwrap() + "-----END CERTIFICATE-----".len();
    let key_start = pem.find("-----BEGIN ENCRYPTED PRIVATE KEY-----").unwrap();
    let (cert, key) = (
      &pem[pem.find("-----BEGIN CERTIFICATE-----").unwrap()..cert_end],
      &pem[key_start..],
    );

    assert!(create_identity_from_bytes(cert.as_bytes(), Some(key.as_bytes()), Some("badssl.com")).is_ok());
    let err = create_identity_from_bytes(cert.as_bytes(), None, Some("badssl.com")).unwrap_err();
    assert!(err.to_string().contains("Failed to find the private key"));
  }

  #[test]
  fn certificate_data_debug_shows_sizes_only() {
    let data = ClientCertificateData::new(b"hunter2-pw".to_vec(), Some(b"cookie-ABCDEF".to_vec()));
    let text = format!("{data:?}");
    assert!(!text.contains("hunter2") && !text.contains("cookie-ABCDEF"), "{text}");
    assert!(text.contains("10"), "{text}");
  }

  #[test]
  fn create_identity_from_pem_requires_passphrase() {
    let cert = "tests/files/badssl.com-client.pem";
    let identity = create_identity(cert, None, None);

    assert!(identity.is_err());
    assert!(identity.unwrap_err().to_string().contains("No passphrase provided"));
  }

  #[test]
  fn create_identity_from_pem_with_passphrase() {
    let cert = "tests/files/badssl.com-client.pem";
    let passphrase = "badssl.com";

    let identity = create_identity(cert, None, Some(passphrase));

    assert!(identity.is_ok());
  }

  #[test]
  fn create_identity_from_pem_unencrypted_key() {
    let cert = "tests/files/badssl.com-client-unencrypted.pem";
    let identity = create_identity(cert, None, None);
    println!("{:?}", identity);

    assert!(identity.is_ok());
  }

  #[test]
  fn create_identity_from_pem_cert_and_encrypted_key() {
    let cert = "tests/files/badssl.com-client.pem";
    let key = "tests/files/badssl.com-client.pem";
    let passphrase = "badssl.com";

    let identity = create_identity(cert, Some(key), Some(passphrase));

    assert!(identity.is_ok());
  }

  #[test]
  fn create_identity_from_pem_cert_and_encrypted_key_no_passphrase() {
    let cert = "tests/files/badssl.com-client.pem";
    let key = "tests/files/badssl.com-client.pem";

    let identity = create_identity(cert, Some(key), None);

    assert!(identity.is_err());
    assert!(identity.unwrap_err().to_string().contains("No passphrase provided"));
  }

  #[test]
  fn create_identity_from_pem_cert_and_unencrypted_key() {
    let cert = "tests/files/badssl.com-client.pem";
    let key = "tests/files/badssl.com-client-unencrypted.pem";

    let identity = create_identity(cert, Some(key), None);

    assert!(identity.is_ok());
  }
}
