//! The session times `Connected` shows and the extension login (design 3.4,
//! 3.7; upstream-client 3.17): the portal's `allow-extend-session`, a
//! 10-minute lifetime warning when the gateway sends none, and the gateway
//! login with `extend-lifetime=true` on the credential the session was
//! issued for, kept in memory for it.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use gp_protocol::{Failure, FailureKind, SessionInfo, SessionWarning};
use gpapi::credential::Credential;
use gpapi::gateway::{GatewayLogin, gateway_login_with_extend_lifetime};
use gpapi::gp_params::GpParams;
use log::{info, warn};

use crate::failure;

/// The lifetime warning when the gateway sends none (design 3.4).
pub(crate) const DEFAULT_WARNING_SECS: u32 = 600;

pub(crate) struct SessionRuntime {
  can_extend: bool,
  /// The credential and parameters of the login that issued the session.
  extension: Option<(Credential, GpParams)>,
  issued_at: u64,
  last: Mutex<Last>,
}

#[derive(Default)]
struct Last {
  info: Option<SessionInfo>,
  /// The session's whole lifetime, from its first expiry.
  lifetime: Option<u64>,
}

impl SessionRuntime {
  /// `extension` is kept only when the portal allows extending.
  pub(crate) fn new(can_extend: bool, extension: Option<(Credential, GpParams)>) -> Self {
    Self {
      can_extend,
      extension: extension.filter(|_| can_extend),
      issued_at: now_secs(),
      last: Mutex::default(),
    }
  }

  /// A session the service does not extend.
  pub(crate) fn fixed() -> Self {
    Self::new(false, None)
  }

  /// The portal allows extending the session.
  pub(crate) fn can_extend(&self) -> bool {
    self.can_extend
  }

  /// The session as the tunnel reported it, as `Connected` shows it.
  pub(crate) fn up(&self, reported: Option<SessionInfo>) -> Option<SessionInfo> {
    let info = compose(reported?, self.can_extend);
    let mut last = self.last.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if last.lifetime.is_none() {
      last.lifetime = info.expires_at.map(|at| at.saturating_sub(self.issued_at));
    }
    last.info = Some(info.clone());
    Some(info)
  }

  /// The extension login on `gateway`; the new expiry is a whole lifetime
  /// from now.
  pub(crate) async fn extend(&self, gateway: &str) -> Result<SessionInfo, Failure> {
    let Some((credential, params)) = &self.extension else {
      return Err(failure::of(
        FailureKind::Internal,
        "No credential is kept to extend this session",
        Some(gateway),
      ));
    };
    info!("Extending the session on {gateway}");
    match gateway_login_with_extend_lifetime(gateway, credential, params).await {
      Ok(GatewayLogin::Authenticated(_)) => {
        let at = now_secs();
        let mut last = self.last.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let lifetime = last.lifetime;
        let info = last.info.as_mut().ok_or_else(|| {
          failure::of(
            FailureKind::Internal,
            "The session was extended before the tunnel reported it",
            Some(gateway),
          )
        })?;
        if let Some(lifetime) = lifetime {
          info.expires_at = Some(at + lifetime);
        }
        info!("Extended the session on {gateway}");
        Ok(info.clone())
      }
      Ok(GatewayLogin::Mfa(..)) => Err(failure::of(
        FailureKind::GatewayRejected,
        "The gateway asks for an MFA response to extend the session",
        Some(gateway),
      )),
      Err(err) => {
        warn!("Extending the session on {gateway} failed: {err:#}");
        Err(failure::failure(&err, Some(gateway)))
      }
    }
  }
}

/// `reported` with the portal's `allow-extend-session` and, when the expiry
/// is known and the gateway sent no lifetime warning, the default one.
pub(crate) fn compose(mut reported: SessionInfo, can_extend: bool) -> SessionInfo {
  reported.can_extend = can_extend;
  if reported.expires_at.is_some() && reported.lifetime_warning.is_none() {
    reported.lifetime_warning = Some(SessionWarning {
      prior_secs: DEFAULT_WARNING_SECS,
      message: String::new(),
    });
  }
  reported
}

pub(crate) fn now_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
  use gp_protocol::Extension;

  use super::*;

  fn reported(expires_at: Option<u64>, warning: Option<SessionWarning>) -> SessionInfo {
    SessionInfo {
      expires_at,
      lifetime_warning: warning,
      inactivity_warning: None,
      admin_logout_message: None,
      can_extend: false,
      extension: Extension::None,
    }
  }

  #[test]
  fn a_known_expiry_gets_the_ten_minute_warning_unless_the_gateway_sends_one() {
    let info = compose(reported(Some(1_000), None), true);
    assert!(info.can_extend);
    assert_eq!(
      info.lifetime_warning,
      Some(SessionWarning {
        prior_secs: 600,
        message: String::new()
      })
    );
    let own = SessionWarning {
      prior_secs: 300,
      message: "Your session ends soon".into(),
    };
    assert_eq!(
      compose(reported(Some(1_000), Some(own.clone())), false).lifetime_warning,
      Some(own)
    );
    assert_eq!(compose(reported(None, None), false).lifetime_warning, None);
  }

  #[test]
  fn the_first_report_sets_the_lifetime_and_no_extension_without_a_portal_allowing_it() {
    let runtime = SessionRuntime::fixed();
    assert!(runtime.up(None).is_none());
    let at = now_secs() + 3_600;
    let info = runtime.up(Some(reported(Some(at), None))).unwrap();
    assert!(!info.can_extend);
    assert_eq!(info.expires_at, Some(at));
    let lifetime = runtime.last.lock().unwrap().lifetime.unwrap();
    assert!((3_599..=3_601).contains(&lifetime), "{lifetime}");
    let refused = futures::executor::block_on(runtime.extend("gw.example.com")).unwrap_err();
    assert_eq!(refused.kind, FailureKind::Internal);
  }
}
