use std::{error::Error, ffi::c_int, fmt, iter};

use log::warn;
use openssl::{error::ErrorStack, x509::X509VerifyResult};

use super::PortalError;
use crate::utils::pkcs11::TokenError;

/// Why the server's certificate was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateReason {
  Untrusted,
  Expired,
  NotYetValid,
  HostnameMismatch,
  Invalid,
}

/// What failed in the TLS handshake with a portal or gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerTlsErrorKind {
  ServerCertificate(CertificateReason),
  TlsHandshake,
  /// The server asked for a client certificate and none is configured.
  ClientCertificateRequired,
  /// The server did not accept the configured client certificate.
  ClientCertificateRejected,
}

/// A request to `server` (host, and port when not 443) that failed in its TLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTlsError {
  pub server: String,
  pub kind: ServerTlsErrorKind,
}

impl fmt::Display for ServerTlsError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let message = match self.kind {
      ServerTlsErrorKind::ServerCertificate(reason) => match reason {
        CertificateReason::Untrusted => "The server's certificate was issued by an untrusted authority",
        CertificateReason::Expired => "The server's certificate has expired",
        CertificateReason::NotYetValid => "The server's certificate is not valid yet",
        CertificateReason::HostnameMismatch => "The server's certificate does not match its hostname",
        CertificateReason::Invalid => "The server's certificate could not be verified",
      },
      ServerTlsErrorKind::TlsHandshake => "A secure connection to the server could not be established",
      ServerTlsErrorKind::ClientCertificateRequired => "The server requires a client certificate",
      ServerTlsErrorKind::ClientCertificateRejected => "The server did not accept the client certificate",
    };
    write!(f, "{message}: {}", self.server)
  }
}

impl Error for ServerTlsError {}

impl ServerTlsErrorKind {
  /// The TLS failure behind `error`, if it is one.
  pub fn from_error(error: &anyhow::Error) -> Option<Self> {
    error
      .downcast_ref::<ServerTlsError>()
      .map(|tls| tls.kind)
      .or_else(|| {
        error
          .downcast_ref::<PortalError>()
          .and_then(PortalError::tls_error_kind)
      })
      .or_else(|| sources(error.as_ref()).find_map(Self::of))
  }

  fn of(source: &(dyn Error + 'static)) -> Option<Self> {
    source.downcast_ref::<ServerTlsError>().map(|tls| tls.kind).or_else(|| {
      source
        .downcast_ref::<PortalError>()
        .and_then(PortalError::tls_error_kind)
    })
  }
}

impl TokenError {
  /// The smart-card failure behind `error`, if it is one.
  pub fn from_error(error: &anyhow::Error) -> Option<&TokenError> {
    error
      .downcast_ref::<TokenError>()
      .or_else(|| sources(error.as_ref()).find_map(|source| source.downcast_ref::<TokenError>()))
  }
}

/// The error of a request to `server` that got no answer: the network error,
/// under the smart-card or TLS failure behind it when there is one.
pub(crate) fn request_error(server: &str, error: reqwest::Error, has_client_identity: bool) -> anyhow::Error {
  warn!("Network error: {error:?}");
  let cause = cause(&error, has_client_identity);
  let error = anyhow::Error::new(PortalError::NetworkError(error));
  match cause {
    Some(Cause::Token(token)) => error.context(token),
    Some(Cause::Tls(kind)) => error.context(ServerTlsError {
      server: server.to_string(),
      kind,
    }),
    None => error,
  }
}

/// Whether `error` comes from a server without secure renegotiation, which
/// OpenSSL 3 refuses by default.
pub fn is_legacy_renegotiation(error: &anyhow::Error) -> bool {
  sources(error.as_ref())
    .filter_map(|source| source.downcast_ref::<ErrorStack>())
    .any(|stack| ssl_reasons(stack).any(|reason| reason == SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED))
}

#[derive(Debug, PartialEq)]
enum Cause {
  Token(TokenError),
  Tls(ServerTlsErrorKind),
}

fn cause(error: &(dyn Error + 'static), has_client_identity: bool) -> Option<Cause> {
  match sources(error).find_map(|source| source.downcast_ref::<TokenError>()) {
    Some(token) => Some(Cause::Token(token.clone())),
    None => classify(error, has_client_identity).map(Cause::Tls),
  }
}

/// `error` and its sources, through the errors that I/O errors and rustls
/// wrap, which their own `source` skips.
fn sources<'a>(error: &'a (dyn Error + 'static)) -> impl Iterator<Item = &'a (dyn Error + 'static)> {
  iter::successors(Some(error), |&error| {
    if let Some(io) = error.downcast_ref::<std::io::Error>()
      && let Some(inner) = io.get_ref()
    {
      return Some(inner as &(dyn Error + 'static));
    }
    if let Some(rustls::Error::Other(other)) = error.downcast_ref::<rustls::Error>() {
      return Some(other.0.as_ref() as &(dyn Error + 'static));
    }
    error.source()
  })
}

const ERR_LIB_SSL: c_int = 20;
const SSL_R_CERTIFICATE_VERIFY_FAILED: c_int = 134;
const SSL_R_PROTOCOL_IS_SHUTDOWN: c_int = 207;
const SSL_R_UNEXPECTED_EOF_WHILE_READING: c_int = 294;
const SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED: c_int = 338;
/// The reasons OpenSSL gives for a connection that ended, in the handshake or
/// after it, rather than for a handshake that failed.
const CONNECTION_REASONS: [c_int; 2] = [SSL_R_PROTOCOL_IS_SHUTDOWN, SSL_R_UNEXPECTED_EOF_WHILE_READING];
/// OpenSSL reports an alert from the peer as this plus the alert number.
const SSL_AD_REASON_OFFSET: c_int = 1000;

const CERTIFICATE_REQUIRED: u8 = 116;
/// handshake_failure, bad_certificate, unsupported_certificate,
/// certificate_revoked, certificate_expired, certificate_unknown, unknown_ca.
const CLIENT_CERTIFICATE_ALERTS: [u8; 7] = [40, 42, 43, 44, 45, 46, 48];

/// The `X509_V_ERR_*` results of OpenSSL's certificate verification that
/// have a reason of their own.
const VERIFY_REASONS: [(c_int, CertificateReason); 10] = [
  (2, CertificateReason::Untrusted),
  (9, CertificateReason::NotYetValid),
  (10, CertificateReason::Expired),
  (18, CertificateReason::Untrusted),
  (19, CertificateReason::Untrusted),
  (20, CertificateReason::Untrusted),
  (21, CertificateReason::Untrusted),
  (27, CertificateReason::Untrusted),
  (62, CertificateReason::HostnameMismatch),
  (64, CertificateReason::HostnameMismatch),
];

/// What failed in the TLS handshake behind `error`, from the rustls or the
/// OpenSSL (native-tls) error in its chain; nothing when the smart card failed.
pub(super) fn classify(error: &(dyn Error + 'static), has_client_identity: bool) -> Option<ServerTlsErrorKind> {
  let mut reasons = Vec::new();
  for source in sources(error) {
    if let Some(tls) = source.downcast_ref::<rustls::Error>() {
      return match tls {
        rustls::Error::Other(other) if other.0.is::<TokenError>() => None,
        tls => Some(rustls_kind(tls, has_client_identity)),
      };
    }
    if let Some(stack) = source.downcast_ref::<ErrorStack>() {
      reasons.extend(ssl_reasons(stack));
    }
  }
  let verified = || sources(error).find_map(|source| verify_reason(&source.to_string()));
  openssl_kind(&reasons, verified, has_client_identity)
}

fn rustls_kind(error: &rustls::Error, has_client_identity: bool) -> ServerTlsErrorKind {
  use rustls::CertificateError as E;
  match error {
    rustls::Error::InvalidCertificate(certificate) => ServerTlsErrorKind::ServerCertificate(match certificate {
      E::Expired | E::ExpiredContext { .. } => CertificateReason::Expired,
      E::NotValidYet | E::NotValidYetContext { .. } => CertificateReason::NotYetValid,
      E::NotValidForName | E::NotValidForNameContext { .. } => CertificateReason::HostnameMismatch,
      E::UnknownIssuer => CertificateReason::Untrusted,
      _ => CertificateReason::Invalid,
    }),
    rustls::Error::AlertReceived(alert) => alert_kind(u8::from(*alert), has_client_identity),
    _ => ServerTlsErrorKind::TlsHandshake,
  }
}

fn ssl_reasons(stack: &ErrorStack) -> impl Iterator<Item = c_int> + '_ {
  stack
    .errors()
    .iter()
    .filter(|error| error.library_code() == ERR_LIB_SSL)
    .map(|error| error.reason_code())
}

/// The kind of a failure that OpenSSL reported with these SSL reason codes;
/// `verified` gives the reason a server certificate was refused. Nothing
/// when the connection only ended, which is a network error.
fn openssl_kind(
  reasons: &[c_int],
  verified: impl FnOnce() -> Option<CertificateReason>,
  has_client_identity: bool,
) -> Option<ServerTlsErrorKind> {
  if reasons.contains(&SSL_R_CERTIFICATE_VERIFY_FAILED) {
    let reason = verified().unwrap_or(CertificateReason::Invalid);
    return Some(ServerTlsErrorKind::ServerCertificate(reason));
  }
  match reasons
    .iter()
    .find_map(|reason| u8::try_from(reason - SSL_AD_REASON_OFFSET).ok())
  {
    Some(alert) => Some(alert_kind(alert, has_client_identity)),
    None => reasons
      .iter()
      .any(|reason| !CONNECTION_REASONS.contains(reason))
      .then_some(ServerTlsErrorKind::TlsHandshake),
  }
}

fn alert_kind(alert: u8, has_client_identity: bool) -> ServerTlsErrorKind {
  match alert {
    CERTIFICATE_REQUIRED if !has_client_identity => ServerTlsErrorKind::ClientCertificateRequired,
    CERTIFICATE_REQUIRED => ServerTlsErrorKind::ClientCertificateRejected,
    alert if has_client_identity && CLIENT_CERTIFICATE_ALERTS.contains(&alert) => {
      ServerTlsErrorKind::ClientCertificateRejected
    }
    _ => ServerTlsErrorKind::TlsHandshake,
  }
}

/// The reason in a native-tls error message, which ends with OpenSSL's text
/// for the verification result in brackets.
fn verify_reason(message: &str) -> Option<CertificateReason> {
  VERIFY_REASONS.iter().find_map(|&(code, reason)| {
    // SAFETY: `code` is an X509_V_ERR value that OpenSSL defines.
    let result = unsafe { X509VerifyResult::from_raw(code) };
    message
      .ends_with(&format!(" ({})", result.error_string()))
      .then_some(reason)
  })
}

#[cfg(test)]
mod tests {
  use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
  };

  use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    ssl::{HandshakeError, SslAcceptor, SslMethod, SslVerifyMode, SslVersion},
    x509::{
      X509, X509NameBuilder,
      extension::{BasicConstraints, SubjectAlternativeName},
    },
  };

  use super::*;
  use crate::utils::pkcs11::TokenErrorKind;

  const DAY: i64 = 86_400;

  struct Issued {
    key: PKey<Private>,
    cert: X509,
  }

  /// A certificate for `name`, valid from `from` to `to` days from now,
  /// issued by `issuer`, or self-signed.
  fn issue(name: &str, (from, to): (i64, i64), issuer: Option<&Issued>, ca: bool) -> Issued {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(rand_serial()).unwrap().to_asn1_integer().unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&subject).unwrap();
    cert
      .set_issuer_name(issuer.map_or(&subject, |issuer| issuer.cert.subject_name()))
      .unwrap();
    cert.set_pubkey(&key).unwrap();
    cert
      .set_not_before(&Asn1Time::from_unix(now + from * DAY).unwrap())
      .unwrap();
    cert
      .set_not_after(&Asn1Time::from_unix(now + to * DAY).unwrap())
      .unwrap();
    if ca {
      cert
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    } else {
      let san = SubjectAlternativeName::new()
        .dns(name)
        .build(&cert.x509v3_context(issuer.map(|issuer| issuer.cert.as_ref()), None))
        .unwrap();
      cert.append_extension(san).unwrap();
    }
    cert
      .sign(issuer.map_or(&key, |issuer| &issuer.key), MessageDigest::sha256())
      .unwrap();
    Issued {
      key,
      cert: cert.build(),
    }
  }

  fn rand_serial() -> u32 {
    let mut bytes = [0; 4];
    openssl::rand::rand_bytes(&mut bytes).unwrap();
    u32::from_be_bytes(bytes) >> 1
  }

  /// A TLS server for one connection with `server`'s certificate; it
  /// answers one request, or reads what the client sends after a failed
  /// handshake, so the client gets the alert and not a reset.
  fn serve(server: &Issued, configure: impl FnOnce(&mut openssl::ssl::SslAcceptorBuilder)) -> SocketAddr {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&server.key).unwrap();
    acceptor.set_certificate(&server.cert).unwrap();
    configure(&mut acceptor);
    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
      let (stream, _) = listener.accept().unwrap();
      stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
      let mut buffer = [0; 4096];
      match acceptor.accept(stream) {
        Ok(mut tls) => {
          let _ = tls.read(&mut buffer);
          let _ = tls.write_all(prelogin_response().as_bytes());
          let _ = tls.shutdown();
          while matches!(tls.read(&mut buffer), Ok(1..)) {}
        }
        Err(HandshakeError::Failure(mut failed)) => while matches!(failed.get_mut().read(&mut buffer), Ok(1..)) {},
        Err(_) => {}
      }
    });
    address
  }

  /// A server that closes the connection without a close_notify: after the
  /// ClientHello, or after a TLS handshake with `server`'s certificate and
  /// the request.
  fn serve_and_drop(server: Option<&Issued>) -> SocketAddr {
    let acceptor = server.map(|server| {
      let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
      acceptor.set_private_key(&server.key).unwrap();
      acceptor.set_certificate(&server.cert).unwrap();
      acceptor.build()
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
      let (mut stream, _) = listener.accept().unwrap();
      stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
      match acceptor {
        Some(acceptor) => {
          if let Ok(mut tls) = acceptor.accept(stream) {
            let _ = tls.read(&mut [0; 4096]);
          }
        }
        None => {
          let _ = stream.read(&mut [0; 4096]);
        }
      }
    });
    address
  }

  /// A server that answers the ClientHello with a TLS 1.2 ServerHello
  /// without the renegotiation_info extension, as a server without secure
  /// renegotiation does.
  fn serve_legacy_renegotiation() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
      let (mut stream, _) = listener.accept().unwrap();
      stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
      let _ = stream.read(&mut [0; 4096]);
      // TLS 1.2, a random, no session ID, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
      // no compression and no extensions.
      let mut hello = vec![0x03, 0x03];
      hello.extend([0x5a; 32]);
      hello.extend([0x00, 0xc0, 0x2f, 0x00]);
      let mut handshake = vec![0x02, 0x00, 0x00, hello.len() as u8];
      handshake.extend(hello);
      let mut record = vec![0x16, 0x03, 0x03, 0x00, handshake.len() as u8];
      record.extend(handshake);
      let _ = stream.write_all(&record);
      let _ = stream.read(&mut [0; 4096]);
    });
    address
  }

  fn prelogin_response() -> String {
    let body = "<prelogin-response><status>Success</status><saml-auth-method>REDIRECT</saml-auth-method>\
      <saml-request>aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20v</saml-request></prelogin-response>";
    format!(
      "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
      body.len()
    )
  }

  /// What a client that trusts `ca` gets from `https://vpn.test` at `address`.
  async fn request(address: SocketAddr, ca: &Issued, identity: Option<&Issued>) -> reqwest::Error {
    let ca = reqwest::Certificate::from_pem(&ca.cert.to_pem().unwrap()).unwrap();
    let mut client = reqwest::Client::builder()
      .no_proxy()
      .timeout(Duration::from_secs(10))
      .add_root_certificate(ca)
      .resolve("vpn.test", address);
    if let Some(identity) = identity {
      let identity = reqwest::Identity::from_pkcs8_pem(
        &identity.cert.to_pem().unwrap(),
        &identity.key.private_key_to_pem_pkcs8().unwrap(),
      )
      .unwrap();
      client = client.identity(identity);
    }
    let url = format!("https://vpn.test:{}/", address.port());
    client.build().unwrap().get(url).send().await.unwrap_err()
  }

  fn ca() -> Issued {
    issue("Test CA", (-1, 30), None, true)
  }

  async fn server_certificate(server: impl FnOnce(&Issued) -> Issued) -> Option<ServerTlsErrorKind> {
    let ca = ca();
    let address = serve(&server(&ca), |_| {});
    classify(&request(address, &ca, None).await, false)
  }

  #[tokio::test]
  async fn a_server_certificate_is_refused_for_its_reason() {
    use CertificateReason::*;
    let refused = |reason| Some(ServerTlsErrorKind::ServerCertificate(reason));
    assert_eq!(
      server_certificate(|ca| issue("vpn.test", (-2, -1), Some(ca), false)).await,
      refused(Expired)
    );
    assert_eq!(
      server_certificate(|ca| issue("vpn.test", (1, 2), Some(ca), false)).await,
      refused(NotYetValid)
    );
    assert_eq!(
      server_certificate(|ca| issue("other.test", (-1, 1), Some(ca), false)).await,
      refused(HostnameMismatch)
    );
    assert_eq!(
      server_certificate(|_| issue("vpn.test", (-1, 1), None, false)).await,
      refused(Untrusted)
    );
    let unknown_ca = issue("Other CA", (-1, 30), None, true);
    assert_eq!(
      server_certificate(|_| issue("vpn.test", (-1, 1), Some(&unknown_ca), false)).await,
      refused(Untrusted)
    );
  }

  #[tokio::test]
  async fn a_server_that_requires_a_client_certificate_is_told_apart_from_one_that_refuses_it() {
    let ca = ca();
    let server = issue("vpn.test", (-1, 1), Some(&ca), false);
    let requiring = |version| {
      serve(&server, move |acceptor| {
        acceptor.set_min_proto_version(Some(version)).unwrap();
        acceptor.set_max_proto_version(Some(version)).unwrap();
        acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
      })
    };

    let required = request(requiring(SslVersion::TLS1_3), &ca, None).await;
    assert_eq!(
      classify(&required, false),
      Some(ServerTlsErrorKind::ClientCertificateRequired),
      "{required:?}"
    );

    let identity = issue("client", (-1, 1), None, false);
    for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
      let rejected = request(requiring(version), &ca, Some(&identity)).await;
      assert_eq!(
        classify(&rejected, true),
        Some(ServerTlsErrorKind::ClientCertificateRejected),
        "{version:?}: {rejected:?}"
      );
    }
  }

  #[tokio::test]
  async fn a_server_without_tls_fails_the_handshake_and_a_closed_port_is_not_tls() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
      let (mut stream, _) = listener.accept().unwrap();
      let _ = stream.write_all(prelogin_response().as_bytes());
      let _ = stream.read(&mut [0; 4096]);
    });
    let plain = request(address, &ca(), None).await;
    assert_eq!(
      classify(&plain, false),
      Some(ServerTlsErrorKind::TlsHandshake),
      "{plain:?}"
    );

    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let refused = request(closed, &ca(), None).await;
    assert_eq!(classify(&refused, false), None, "{refused:?}");
  }

  #[tokio::test]
  async fn a_connection_that_ends_is_not_a_tls_failure() {
    let ca = ca();
    let server = issue("vpn.test", (-1, 1), Some(&ca), false);
    for server in [None, Some(&server)] {
      let ended = request(serve_and_drop(server), &ca, None).await;
      assert_eq!(classify(&ended, false), None, "{ended:?}");
    }
  }

  #[tokio::test]
  async fn a_server_without_secure_renegotiation_is_told_apart() {
    let refused = request(serve_legacy_renegotiation(), &ca(), None).await;
    let error = request_error("vpn.test", refused, false);
    assert!(is_legacy_renegotiation(&error), "{error:?}");
    assert_eq!(
      ServerTlsErrorKind::from_error(&error),
      Some(ServerTlsErrorKind::TlsHandshake)
    );
  }

  #[tokio::test]
  async fn prelogin_reports_the_refused_certificate_with_the_server_and_its_bypass_works() {
    use crate::{gp_params::GpParams, portal::prelogin};
    let server = issue("localhost", (-1, 1), None, false);
    let address = serve(&server, |_| {});
    let portal = format!("localhost:{}", address.port());
    let error = prelogin(&portal, &GpParams::builder().build()).await.unwrap_err();
    let tls = error
      .downcast_ref::<ServerTlsError>()
      .unwrap_or_else(|| panic!("unclassified: {error:?}"));
    assert_eq!(
      (tls.server.as_str(), tls.kind),
      (
        portal.as_str(),
        ServerTlsErrorKind::ServerCertificate(CertificateReason::Untrusted)
      )
    );
    assert_eq!(ServerTlsErrorKind::from_error(&error), Some(tls.kind));
    assert!(error.downcast_ref::<PortalError>().is_some());
    assert!(!error.to_string().contains("prelogin.esp"), "{error}");

    let address = serve(&server, |_| {});
    let portal = format!("localhost:{}", address.port());
    let bypass = GpParams::builder().ignore_tls_errors(true).build();
    assert!(prelogin(&portal, &bypass).await.is_ok());
  }

  #[test]
  fn openssl_reasons_classify_by_verification_and_alert() {
    use ServerTlsErrorKind::*;
    let kind = |reasons: &[c_int], has_identity| openssl_kind(reasons, || None, has_identity);
    assert_eq!(kind(&[134], false), Some(ServerCertificate(CertificateReason::Invalid)));
    assert_eq!(
      openssl_kind(&[134], || Some(CertificateReason::Expired), true),
      Some(ServerCertificate(CertificateReason::Expired))
    );
    assert_eq!(kind(&[1116], false), Some(ClientCertificateRequired));
    assert_eq!(kind(&[1116], true), Some(ClientCertificateRejected));
    for alert in CLIENT_CERTIFICATE_ALERTS {
      let reason = SSL_AD_REASON_OFFSET + c_int::from(alert);
      assert_eq!(kind(&[reason], true), Some(ClientCertificateRejected), "{alert}");
      assert_eq!(kind(&[reason], false), Some(TlsHandshake), "{alert}");
    }
    assert_eq!(kind(&[1070], true), Some(TlsHandshake));
    assert_eq!(
      kind(&[SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED], false),
      Some(TlsHandshake)
    );
    assert_eq!(kind(&[], true), None);
    for reason in CONNECTION_REASONS {
      assert_eq!(kind(&[reason], true), None, "{reason}");
      assert_eq!(kind(&[reason, 267], false), Some(TlsHandshake), "{reason}");
    }
  }

  #[test]
  fn verify_results_name_the_reason_openssl_gave() {
    let message = |code| {
      // SAFETY: the codes are X509_V_ERR values that OpenSSL defines.
      let result = unsafe { X509VerifyResult::from_raw(code) };
      format!(
        "error:0A000086:SSL routines::certificate verify failed ({})",
        result.error_string()
      )
    };
    for (code, reason) in VERIFY_REASONS {
      assert_eq!(verify_reason(&message(code)), Some(reason), "{code}");
    }
    assert_eq!(verify_reason(&message(23)), None, "revoked");
    assert_eq!(verify_reason("certificate verify failed"), None);
  }

  #[test]
  fn rustls_errors_classify_like_openssl_ones() {
    use ServerTlsErrorKind::*;
    use rustls::{AlertDescription, CertificateError};
    let wrapped = |error: rustls::Error| std::io::Error::other(std::io::Error::other(error));
    for (certificate, reason) in [
      (CertificateError::Expired, CertificateReason::Expired),
      (CertificateError::NotValidYet, CertificateReason::NotYetValid),
      (CertificateError::NotValidForName, CertificateReason::HostnameMismatch),
      (CertificateError::UnknownIssuer, CertificateReason::Untrusted),
      (CertificateError::BadSignature, CertificateReason::Invalid),
    ] {
      let error = wrapped(rustls::Error::InvalidCertificate(certificate));
      assert_eq!(classify(&error, true), Some(ServerCertificate(reason)));
    }
    let alert = |alert, has_identity| classify(&wrapped(rustls::Error::AlertReceived(alert)), has_identity);
    assert_eq!(
      alert(AlertDescription::CertificateRequired, false),
      Some(ClientCertificateRequired)
    );
    assert_eq!(
      alert(AlertDescription::UnknownCA, true),
      Some(ClientCertificateRejected)
    );
    assert_eq!(alert(AlertDescription::UnknownCA, false), Some(TlsHandshake));
    assert_eq!(alert(AlertDescription::DecodeError, true), Some(TlsHandshake));
    assert_eq!(
      classify(&std::io::Error::other("certificate verify failed"), true),
      None
    );
  }

  #[test]
  fn a_smart_card_failure_in_the_handshake_is_a_token_error() {
    let token = TokenError::from(cryptoki::error::Error::Pkcs11(
      cryptoki::error::RvError::DeviceRemoved,
      cryptoki::context::Function::Sign,
    ));
    assert_eq!(token.kind, TokenErrorKind::TokenRemoved);
    let signing = rustls::Error::Other(rustls::OtherError(std::sync::Arc::new(token.clone())));
    let error = std::io::Error::other(signing);
    assert_eq!(classify(&error, true), None);
    assert_eq!(cause(&error, true), Some(Cause::Token(token)));
  }

  #[test]
  fn a_token_error_is_found_where_it_is_reported() {
    let token = || TokenError::new(TokenErrorKind::PinIncorrect, "C_Login returned PinIncorrect");
    let signing = || std::io::Error::other(rustls::Error::Other(rustls::OtherError(std::sync::Arc::new(token()))));
    for error in [
      anyhow::Error::new(token()),
      anyhow::Error::new(token()).context("gateway login failed"),
      anyhow::Error::new(PortalError::TlsError)
        .context(token())
        .context("prelogin failed"),
      anyhow::Error::new(signing()),
    ] {
      assert_eq!(TokenError::from_error(&error), Some(&token()), "{error:?}");
    }
    let tls = anyhow::Error::new(PortalError::TlsError).context("prelogin failed");
    assert_eq!(TokenError::from_error(&tls), None);
  }

  #[test]
  fn typed_failures_are_found_under_context() {
    let tls = anyhow::Error::new(ServerTlsError {
      server: "vpn.example.com".to_string(),
      kind: ServerTlsErrorKind::ClientCertificateRequired,
    })
    .context("prelogin failed")
    .context("connect failed");
    assert_eq!(
      ServerTlsErrorKind::from_error(&tls),
      Some(ServerTlsErrorKind::ClientCertificateRequired)
    );
    assert_eq!(
      tls.root_cause().to_string(),
      "The server requires a client certificate: vpn.example.com"
    );

    let refused = anyhow::anyhow!("the tunnel refused the certificate").context(PortalError::TlsError);
    assert_eq!(
      ServerTlsErrorKind::from_error(&refused),
      Some(ServerTlsErrorKind::ServerCertificate(CertificateReason::Invalid))
    );
    assert_eq!(ServerTlsErrorKind::from_error(&anyhow::anyhow!("other")), None);
    assert!(!is_legacy_renegotiation(&refused));
  }
}
