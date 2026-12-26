//! The tunnel of a connect.

use std::sync::Arc;

use gpapi::error::{TokenError, TokenErrorKind};
use tunnel_types::{ConnectEnd, VpnSessionInfo};

pub(crate) struct Tunnel(Arc<gpst::Tunnel>);

impl Tunnel {
  pub(crate) fn new(spec: gpst::Spec) -> anyhow::Result<Self> {
    let tunnel = Arc::new(gpst::Tunnel::new(spec)?);
    let gone = Arc::downgrade(&tunnel);
    // No tunnel follows this one.
    tunnel.set_on_device_gone(move |_| {
      if let Some(tunnel) = gone.upgrade() {
        gpst::close_connections(&tunnel.addresses());
      }
    });
    Ok(Self(tunnel))
  }

  /// Runs the tunnel until it ends, and calls `on_connected` once it is up.
  pub(crate) fn connect(&self, on_connected: impl FnOnce(VpnSessionInfo) + Send + Sync + 'static) -> ConnectEnd {
    // The engine starts a runtime of its own, which a thread of gpclient's
    // runtime must not.
    std::thread::scope(|scope| {
      let end = scope.spawn(|| self.0.connect(on_connected)).join();
      end.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
  }

  pub(crate) fn disconnect(&self) {
    self.0.disconnect();
  }

  /// The line about a gateway that the engine cannot serve, when that ended
  /// the tunnel.
  pub(crate) fn cannot_serve(&self) -> Option<String> {
    let reason = self.0.unsupported()?;
    Some(self.last_error_line().unwrap_or(reason))
  }

  /// What went wrong last.
  pub(crate) fn last_error_line(&self) -> Option<String> {
    self.0.last_error_line()
  }

  /// Whether the engine has logged the session out as the tunnel ended. It
  /// does so at every end once the first setup succeeded.
  pub(crate) fn logged_out(&self) -> bool {
    self.0.transport().is_some()
  }

  /// How the smart card refused the PIN, once the tunnel knows.
  pub(crate) fn refused_pin(&self) -> Option<TokenErrorKind> {
    self.0.refused_pin()
  }

  /// Tells the tunnel when `error` is a refused PIN, so that it does not give
  /// the card that PIN again.
  pub(crate) fn note_refused_pin(&self, error: &anyhow::Error) {
    if let Some(error) = TokenError::from_error(error) {
      self.0.refuse_pin(error);
    }
  }
}
