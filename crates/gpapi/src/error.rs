use thiserror::Error;

mod server_tls;
pub(crate) use server_tls::request_error;
pub use server_tls::{CertificateReason, ServerTlsError, ServerTlsErrorKind, is_legacy_renegotiation};

pub use crate::utils::pkcs11::{TokenError, TokenErrorKind};

#[derive(Error, Debug)]
pub enum PortalError {
  #[error("Prelogin error: {0}")]
  PreloginError(String),

  #[error("Portal config error: {0}")]
  ConfigError(String),

  #[error(transparent)]
  NetworkError(#[from] reqwest::Error),

  /// A server certificate the embedded sign-in window or the tunnel refused.
  #[error("TLS error")]
  TlsError,
}

impl PortalError {
  fn tls_error_kind(&self) -> Option<ServerTlsErrorKind> {
    match self {
      Self::NetworkError(error) => server_tls::classify(error, false),
      Self::TlsError => Some(ServerTlsErrorKind::ServerCertificate(CertificateReason::Invalid)),
      _ => None,
    }
  }
}

#[derive(Error, Debug)]
pub enum AuthDataParseError {
  #[error("No auth data found")]
  NotFound,
  /// The identity provider refused the sign-in: `saml-auth-status` other than 1.
  #[error("Authentication failed (SAML status: {0})")]
  AuthenticationFailed(String),
  #[error(transparent)]
  Invalid(#[from] anyhow::Error),
}

impl AuthDataParseError {
  pub fn is_invalid(&self) -> bool {
    matches!(
      self,
      AuthDataParseError::Invalid(_) | AuthDataParseError::AuthenticationFailed(_)
    )
  }
}

/// The server answered with something the protocol does not allow, so asking
/// again, or with other credentials, would end the same way.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum ProtocolError {
  #[error("Unsupported SAML binding: {0}")]
  UnsupportedSamlBinding(String),
  #[error("Gateway login returned an invalid session configuration")]
  InvalidGatewayLogin,
}

/// A gateway that signed the user in but offers no tunnel, such as an internal
/// gateway reached from the office network. The session it issued is still
/// open until the caller logs it out.
#[derive(Error, Debug, PartialEq, Eq)]
#[error("The gateway offers no tunnel (connection type {connection_type})")]
pub struct NonTunnelGateway {
  pub connection_type: String,
}
