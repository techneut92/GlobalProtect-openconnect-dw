use std::time::Duration;

/// How long the engine waits for the gateway to answer the logout that ends a
/// session. The tunnel goes down beside it, and the attempt ends after both, so a
/// caller that waits for the end needs a longer limit.
pub const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnSessionInfo {
  pub lifetime_secs: Option<u32>,
  pub user_expires: Option<u32>,
  pub lifetime_warning: Option<VpnSessionWarning>,
  /// Tunnel interface name (e.g. `tun0`), set once the tun device is up.
  pub tun_iface: Option<String>,
  pub ipv4: Option<String>,
  pub ipv6: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnSessionWarning {
  pub prior_secs: u32,
  pub message: String,
}

/// How an attempt of a tunnel ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectEnd {
  /// The server certificate failed verification, so the tunnel never came up.
  PeerCertRejected,
  /// A disconnect came before the attempt ended, other than on a refused
  /// certificate.
  Cancelled,
  /// Any other end: 1 when the local setup failed, else a negative errno, such
  /// as `-EPIPE` when the gateway ended the session or `-EPERM` when it no
  /// longer accepts the cookie. A pause that ends the attempt ends it here too,
  /// often with `-EINTR`.
  Exited(i32),
}

impl ConnectEnd {
  /// The gateway no longer accepts the session's cookie: only signing in
  /// again brings the tunnel back.
  pub fn session_ended(self) -> bool {
    self == Self::Exited(-libc::EPERM)
  }

  /// This machine could not run the tunnel, whatever the gateway does.
  pub fn local_setup_failed(self) -> bool {
    self == Self::Exited(1)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn only_a_refused_cookie_ends_the_session() {
    assert!(ConnectEnd::Exited(-libc::EPERM).session_ended());
    assert!(!ConnectEnd::Exited(-libc::EPIPE).session_ended());
    assert!(!ConnectEnd::Cancelled.session_ended());
  }

  #[test]
  fn an_errno_is_no_failure_of_the_local_setup() {
    assert!(ConnectEnd::Exited(1).local_setup_failed());
    assert!(!ConnectEnd::Exited(-1).local_setup_failed());
    assert!(!ConnectEnd::PeerCertRejected.local_setup_failed());
  }
}
