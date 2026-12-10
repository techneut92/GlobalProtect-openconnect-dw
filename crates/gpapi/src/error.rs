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
  #[error(transparent)]
  Invalid(#[from] anyhow::Error),
}

impl AuthDataParseError {
  pub fn is_invalid(&self) -> bool {
    matches!(self, AuthDataParseError::Invalid(_))
  }
}
