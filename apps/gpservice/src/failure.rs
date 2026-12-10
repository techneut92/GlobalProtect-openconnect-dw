//! One classifier from an error chain to the typed [`Failure`] the state and
//! the replies carry (design 4.1), and the redaction of its `detail`.

use std::error::Error as StdError;
use std::io;

use gp_protocol::{CertificateReason, Failure, FailureKind};
#[cfg(test)]
use gpapi::error::ServerTlsError;
use gpapi::error::{
  AuthDataParseError, CertificateReason as TlsReason, NonTunnelGateway, PortalError, ProtocolError, ServerTlsErrorKind,
  TokenError, TokenErrorKind,
};
use gpapi::utils::GpError;

/// The longest `detail` sent, in characters.
const MAX_DETAIL: usize = 512;

/// The parameters whose values never leave the service: the portal and
/// gateway cookies, the SAML and CAS results, passwords and PINs.
const SECRET_PARAMETERS: &[&str] = &[
  "authcookie",
  "portal-userauthcookie",
  "portal-prelogonuserauthcookie",
  "prelogin-cookie",
  "token",
  "passwd",
  "password",
  "pin-value",
  "inputStr",
];

/// `error` as a [`Failure`] about `server`.
pub(crate) fn failure(error: &anyhow::Error, server: Option<&str>) -> Failure {
  Failure {
    kind: classify(error),
    detail: detail(&format!("{error:#}")),
    server: server.map(str::to_owned),
  }
}

/// A failure of `kind` with a `detail` written by the service.
pub(crate) fn of(kind: FailureKind, detail: &str, server: Option<&str>) -> Failure {
  Failure {
    kind,
    detail: self::detail(detail),
    server: server.map(str::to_owned),
  }
}

/// What failed, from the most specific error in the chain: a smart card, the
/// TLS handshake, the network, then what the portal or gateway answered.
pub(crate) fn classify(error: &anyhow::Error) -> FailureKind {
  if let Some(token) = TokenError::from_error(error) {
    return token_kind(token.kind);
  }
  if let Some(tls) = ServerTlsErrorKind::from_error(error) {
    return tls_kind(tls);
  }
  let chain: Vec<&(dyn StdError + 'static)> = error.chain().collect();
  if chain.iter().any(|source| network(*source)) {
    return FailureKind::Network;
  }
  if let Some(kind) = chain.iter().find_map(|source| answered(*source)) {
    return kind;
  }
  chain
    .iter()
    .find_map(|source| said(&source.to_string()))
    .unwrap_or(FailureKind::Internal)
}

/// What gpapi's plain-text errors say.
fn said(text: &str) -> Option<FailureKind> {
  const PROTOCOL: &[&str] = &[
    "Prelogin error",
    "Prelogin response does not contain",
    "Got empty gateway login response",
    "Failed to parse",
    "Failed to decode",
    "Failed to read",
  ];
  if text.starts_with("Gateway login error") {
    Some(FailureKind::GatewayRejected)
  } else if text.starts_with("Portal config error") {
    Some(FailureKind::PortalRejected)
  } else if PROTOCOL.iter().any(|prefix| text.starts_with(prefix)) {
    Some(FailureKind::Protocol)
  } else {
    None
  }
}

fn token_kind(kind: TokenErrorKind) -> FailureKind {
  match kind {
    TokenErrorKind::PinIncorrect => FailureKind::PinIncorrect,
    TokenErrorKind::PinLocked => FailureKind::PinLocked,
    TokenErrorKind::PinRejected => FailureKind::PinRejected,
    TokenErrorKind::TokenRemoved => FailureKind::TokenRemoved,
    TokenErrorKind::TokenError => FailureKind::TokenError,
  }
}

fn tls_kind(kind: ServerTlsErrorKind) -> FailureKind {
  match kind {
    ServerTlsErrorKind::ServerCertificate(reason) => FailureKind::ServerCertificate {
      reason: match reason {
        TlsReason::Untrusted => CertificateReason::Untrusted,
        TlsReason::Expired => CertificateReason::Expired,
        TlsReason::NotYetValid => CertificateReason::NotYetValid,
        TlsReason::HostnameMismatch => CertificateReason::HostnameMismatch,
        TlsReason::Invalid => CertificateReason::Invalid,
      },
    },
    ServerTlsErrorKind::TlsHandshake => FailureKind::TlsHandshake,
    ServerTlsErrorKind::ClientCertificateRequired => FailureKind::ClientCertificateRequired,
    ServerTlsErrorKind::ClientCertificateRejected => FailureKind::ClientCertificateRejected,
  }
}

/// A request that got no answer: no route, no name, refused, reset or timed out.
fn network(source: &(dyn StdError + 'static)) -> bool {
  if let Some(PortalError::NetworkError(error)) = source.downcast_ref::<PortalError>() {
    return error.is_connect() || error.is_timeout() || error.is_request() || error.is_body();
  }
  source.downcast_ref::<io::Error>().is_some_and(|error| {
    matches!(
      error.kind(),
      io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected
        | io::ErrorKind::TimedOut
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::NetworkDown
        | io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::UnexpectedEof
    )
  })
}

/// What an answer of the portal or gateway that the service could not use says.
fn answered(source: &(dyn StdError + 'static)) -> Option<FailureKind> {
  if let Some(error) = source.downcast_ref::<GpError>() {
    return Some(match error.status.as_u16() {
      401 | 403 | 512 => FailureKind::PortalRejected,
      _ => FailureKind::Protocol,
    });
  }
  if source.is::<ProtocolError>() {
    return Some(FailureKind::Protocol);
  }
  if source.is::<NonTunnelGateway>() {
    return Some(FailureKind::NonTunnelGateway);
  }
  if let Some(AuthDataParseError::AuthenticationFailed(status)) = source.downcast_ref() {
    return Some(FailureKind::SamlRejected { status: detail(status) });
  }
  match source.downcast_ref::<PortalError>()? {
    PortalError::PreloginError(_) | PortalError::ConfigError(_) => Some(FailureKind::Protocol),
    PortalError::TlsError => Some(FailureKind::ServerCertificate {
      reason: CertificateReason::Invalid,
    }),
    PortalError::NetworkError(_) => Some(FailureKind::Network),
  }
}

/// `text` without secrets and control characters, at most [`MAX_DETAIL`]
/// characters.
pub(crate) fn detail(text: &str) -> String {
  let mut out = redact(text)
    .chars()
    .map(|c| if c.is_control() { ' ' } else { c })
    .collect::<String>();
  if out.chars().count() > MAX_DETAIL {
    out = out.chars().take(MAX_DETAIL - 3).collect::<String>() + "...";
  }
  out
}

/// `text` with the value of every [`SECRET_PARAMETERS`] entry masked, in a
/// query (`name=value`, `name='value'`) as in XML or JSON (`"name":"value"`,
/// `<name>value<`). A quoted value is masked up to its closing quote.
fn redact(text: &str) -> String {
  let mut out = text.to_string();
  for name in SECRET_PARAMETERS {
    for (open, ends, quoted) in [
      (format!("{name}='"), &['\''][..], true),
      (format!("{name}=\""), &['"'][..], true),
      (format!("{name}="), &['&', '"', '\'', ';', '<', ','][..], false),
      (format!("\"{name}\":\""), &['"'][..], true),
      (format!("<{name}>"), &['<'][..], true),
    ] {
      out = mask_after(&out, &open, ends, quoted);
    }
  }
  out
}

fn mask_after(text: &str, open: &str, ends: &[char], quoted: bool) -> String {
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(at) = rest.find(open) {
    let value = at + open.len();
    out.push_str(&rest[..value]);
    let tail = &rest[value..];
    let len = tail
      .find(|c: char| ends.contains(&c) || (!quoted && c.is_whitespace()))
      .unwrap_or(tail.len());
    if len > 0 {
      out.push_str("[redacted]");
    }
    rest = &tail[len..];
  }
  out.push_str(rest);
  out
}

#[cfg(test)]
mod tests {
  use anyhow::anyhow;

  use super::*;

  fn tls(kind: ServerTlsErrorKind) -> anyhow::Error {
    anyhow::Error::new(ServerTlsError {
      server: "vpn.example.com".to_string(),
      kind,
    })
  }

  #[test]
  fn classify_table() {
    let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
    let table: Vec<(anyhow::Error, FailureKind)> = vec![
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::PinIncorrect, "C_Login")).context("prelogin"),
        FailureKind::PinIncorrect,
      ),
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::PinLocked, "C_Login")),
        FailureKind::PinLocked,
      ),
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::PinRejected, "C_Login")),
        FailureKind::PinRejected,
      ),
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::TokenRemoved, "C_Sign")),
        FailureKind::TokenRemoved,
      ),
      (
        anyhow::Error::new(TokenError::new(TokenErrorKind::TokenError, "C_Sign")),
        FailureKind::TokenError,
      ),
      (
        tls(ServerTlsErrorKind::ServerCertificate(TlsReason::Expired)).context("gateway login failed"),
        FailureKind::ServerCertificate {
          reason: CertificateReason::Expired,
        },
      ),
      (
        tls(ServerTlsErrorKind::ServerCertificate(TlsReason::HostnameMismatch)),
        FailureKind::ServerCertificate {
          reason: CertificateReason::HostnameMismatch,
        },
      ),
      (tls(ServerTlsErrorKind::TlsHandshake), FailureKind::TlsHandshake),
      (
        tls(ServerTlsErrorKind::ClientCertificateRequired),
        FailureKind::ClientCertificateRequired,
      ),
      (
        tls(ServerTlsErrorKind::ClientCertificateRejected),
        FailureKind::ClientCertificateRejected,
      ),
      (
        anyhow::Error::new(PortalError::TlsError),
        FailureKind::ServerCertificate {
          reason: CertificateReason::Invalid,
        },
      ),
      (anyhow::Error::new(refused).context("prelogin"), FailureKind::Network),
      (
        anyhow::Error::new(io::Error::from(io::ErrorKind::TimedOut)),
        FailureKind::Network,
      ),
      (
        anyhow::Error::new(PortalError::PreloginError("Prelogin endpoint not found".into())),
        FailureKind::Protocol,
      ),
      (
        anyhow::Error::new(PortalError::ConfigError("Empty portal config response".into())),
        FailureKind::Protocol,
      ),
      (
        anyhow!("Gateway login error: Authentication failure").context("gateway login failed"),
        FailureKind::GatewayRejected,
      ),
      (
        anyhow!("Portal config error: Invalid username or password"),
        FailureKind::PortalRejected,
      ),
      (anyhow!("Got empty gateway login response"), FailureKind::Protocol),
      (
        anyhow!("Failed to decode gateway login argument 3: invalid"),
        FailureKind::Protocol,
      ),
      (
        anyhow::Error::new(ProtocolError::InvalidGatewayLogin).context("gateway login failed"),
        FailureKind::Protocol,
      ),
      (
        anyhow::Error::new(ProtocolError::UnsupportedSamlBinding("ARTIFACT".into())),
        FailureKind::Protocol,
      ),
      (
        anyhow::Error::new(NonTunnelGateway {
          connection_type: "internal".into(),
        }),
        FailureKind::NonTunnelGateway,
      ),
      (
        anyhow::Error::new(AuthDataParseError::AuthenticationFailed("-1".into())),
        FailureKind::SamlRejected { status: "-1".into() },
      ),
      (anyhow!("something else"), FailureKind::Internal),
    ];
    for (error, kind) in table {
      assert_eq!(classify(&error), kind, "{error:#}");
    }
  }

  #[test]
  fn a_smart_card_failure_wins_over_the_tls_error_around_it() {
    let error = anyhow::Error::new(TokenError::new(TokenErrorKind::PinIncorrect, "C_Login")).context(ServerTlsError {
      server: "vpn.example.com".to_string(),
      kind: ServerTlsErrorKind::TlsHandshake,
    });
    assert_eq!(classify(&error), FailureKind::PinIncorrect);
  }

  #[test]
  fn details_hold_no_secret() {
    let canaries = ["cookie-ABCDEF", "hunter2-pw", "S3cr3t-PIN-4711"];
    let texts = [
      "login failed: authcookie=cookie-ABCDEF&portal=vpn",
      "portal-userauthcookie=cookie-ABCDEF portal-prelogonuserauthcookie=cookie-ABCDEF;",
      "{\"passwd\":\"hunter2-pw\",\"user\":\"u\"}",
      "<prelogin-cookie>cookie-ABCDEF</prelogin-cookie> token=cookie-ABCDEF",
      "pkcs11:id=%01?pin-value=S3cr3t-PIN-4711 refused",
      "password='hunter2-pw' inputStr=cookie-ABCDEF",
      "passwd=\"hunter2-pw S3cr3t-PIN-4711\" refused",
      "{\"password\":\"hunter2-pw S3cr3t-PIN-4711\"}",
    ];
    for text in texts {
      let detail = detail(text);
      for canary in canaries {
        assert!(!detail.contains(canary), "{detail}");
      }
      assert!(detail.contains("[redacted]"), "{detail}");
    }
    assert_eq!(
      detail("portal=vpn.example.com user=alice"),
      "portal=vpn.example.com user=alice"
    );
  }

  #[test]
  fn details_stay_on_one_line_and_short() {
    assert_eq!(detail("a\nb\tc"), "a b c");
    let long = "x".repeat(4 * MAX_DETAIL);
    let cut = detail(&long);
    assert_eq!(cut.chars().count(), MAX_DETAIL);
    assert!(cut.ends_with("..."));
  }

  #[test]
  fn a_failure_keeps_the_chain_redacted() {
    let error = anyhow!("Gateway login error: authcookie=cookie-ABCDEF").context("gateway login failed");
    let failure = failure(&error, Some("gw.example.com"));
    assert_eq!(failure.kind, FailureKind::GatewayRejected);
    assert_eq!(failure.server.as_deref(), Some("gw.example.com"));
    assert!(failure.detail.starts_with("gateway login failed: Gateway login error"));
    assert!(!failure.detail.contains("cookie-ABCDEF"), "{}", failure.detail);
  }
}
