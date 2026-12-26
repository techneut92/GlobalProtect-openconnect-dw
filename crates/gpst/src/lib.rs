//! The native GlobalProtect tunnel: the driver that gives `gpst-core` its
//! sockets, threads, processes and clock.
#![cfg(any(target_os = "linux", windows))]

mod clock;
mod conn;
mod driver;
#[cfg_attr(windows, path = "windows/hip.rs")]
mod hip;
mod hooks;
mod identity;
#[cfg(unix)]
mod netlink;
#[cfg(unix)]
mod programs;
mod proxy;
#[cfg_attr(windows, path = "windows/script.rs")]
mod script;
mod shared;
mod spec;
#[cfg(unix)]
mod stale;
mod tls;
#[cfg_attr(windows, path = "windows/tun.rs")]
mod tun;
mod udp;
#[cfg(unix)]
mod uplink;
mod verify;
#[cfg(windows)]
#[path = "windows/winsock.rs"]
mod winsock;

#[cfg(unix)]
use std::net::IpAddr;
use std::{fmt, sync::Arc, time::Duration, time::Instant};

#[cfg(feature = "testing")]
pub use gpst_core::Limits;
#[cfg(windows)]
pub use gpst_core::core::{ScriptReason, ScriptStatus};
pub use gpst_core::{ClientOs, IpFamily, core::EspCounts as EspCounters};
#[cfg(feature = "testing")]
pub use hooks::TestHooks;
#[cfg(unix)]
pub use programs::{csd_wrapper, find_csd_wrapper, find_vpnc_script, vpnc_script};
#[cfg(windows)]
pub use script::{Env, Setup};
pub use spec::{ClientCert, HipWrapper, Network, Spec, SpecError};
#[cfg(unix)]
pub use stale::close_connections;
pub use tunnel_types::{
  Configuration, ConnectEnd, PeerCertRejection, Proxy, ProxyLogin, RekeyPolicy, Statistics, Transport, VpnSessionInfo,
};

use driver::{Driver, OnConnected};
use gpapi::utils::pkcs11::{TokenError, TokenErrorKind};
use gpst_core::{Failure, Line};
use identity::{NoIdentity, Refused, Source};
use log::{debug, info, warn};
use rustls::pki_types::CertificateDer;
use shared::{Command, Shared};
use spec::Checked;
#[cfg(unix)]
use spec::Target;
use tls::Tls;
use tokio::{sync::mpsc::UnboundedReceiver, task::spawn_blocking};

/// How long the end waits for a signature or a lookup that cannot be
/// stopped. After that its thread ends by itself.
const BLOCKED: Duration = Duration::from_millis(500);

/// A tunnel to one gateway. Every method but [`connect`](Self::connect)
/// returns at once, and may be called from any thread and any callback.
pub struct Tunnel {
  checked: Checked,
  identity: Option<Arc<Source>>,
  roots: Arc<[CertificateDer<'static>]>,
  hooks: hooks::TestHooks,
  /// Kept beyond an attempt: a card locks after a few wrong PINs.
  refused: Refused,
  shared: Shared,
}

impl fmt::Debug for Tunnel {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Tunnel")
      .field("host", &self.checked.core.host)
      .finish_non_exhaustive()
  }
}

impl Tunnel {
  pub fn new(spec: Spec) -> Result<Tunnel, SpecError> {
    Tunnel::build(spec, hooks::TestHooks::default())
  }

  #[cfg(feature = "testing")]
  pub fn with_test_hooks(spec: Spec, hooks: TestHooks) -> Result<Tunnel, SpecError> {
    Tunnel::build(spec, TestHooks { testing: true, ..hooks })
  }

  fn build(spec: Spec, mut hooks: hooks::TestHooks) -> Result<Tunnel, SpecError> {
    let mut checked = Checked::new(spec)?;
    if let Some(limits) = hooks.limits {
      checked.core.limits = limits;
    }
    let mut identity = checked.identity.take();
    if let Some(resolver) = hooks.client_cert.take() {
      hooks.open_token = Some(Arc::new(move || Ok(Arc::clone(&resolver))));
    }
    if let Some(open) = hooks.open_token.take() {
      let present = Arc::new(|| true);
      identity = Some(Source::Token { open, present });
    }
    if let (Some(replaced), Some(Source::Token { present, .. })) = (&hooks.token_present, &mut identity) {
      *present = Arc::clone(replaced);
    }
    let roots = hooks.roots.take().unwrap_or_else(system_roots);
    Ok(Tunnel {
      checked,
      identity: identity.map(Arc::new),
      roots: roots.into(),
      hooks,
      refused: Refused::default(),
      shared: Shared::default(),
    })
  }

  /// Runs one attempt until it ends, on this thread, which must not belong to
  /// an async runtime. One attempt at a time. The callbacks run on this
  /// thread as well.
  pub fn connect(&self, on_connected: impl FnOnce(VpnSessionInfo) + Send + Sync + 'static) -> ConnectEnd {
    let Some(_running) = self.shared.begin() else {
      warn!(target: "gpst", "An attempt runs already on this tunnel");
      return ended(&Failure::Local);
    };
    let Some(commands) = self.shared.commands() else {
      return ConnectEnd::Cancelled;
    };
    for setting in &self.checked.settings {
      driver::log(&self.shared, &Line::info(setting.as_str()));
    }
    let thread = std::thread::current();
    let runtime = tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .thread_name(format!("{}-blocking", thread.name().unwrap_or("gpst")))
      .build();
    let runtime = match runtime {
      Ok(runtime) => runtime,
      Err(error) => {
        return self.fail(
          Line::error(format!("The tunnel engine cannot start: {error}")),
          &Failure::Local,
        );
      }
    };
    let end = runtime.block_on(self.attempt(commands, Box::new(on_connected)));
    runtime.shutdown_timeout(BLOCKED);
    end
  }

  async fn attempt(&self, mut commands: UnboundedReceiver<Command>, on_connected: OnConnected) -> ConnectEnd {
    let (identity, roots) = (self.identity.clone(), Arc::clone(&self.roots));
    let refused = Arc::clone(&self.refused);
    let settings = spawn_blocking(move || tls_settings(identity.as_deref(), &roots, &refused));
    let opened = tokio::select! {
      opened = settings => opened.unwrap_or_else(|error| Err(NoIdentity::Failed(error.to_string()))),
      command = commands.recv() => return match command {
        Some(Command::Pause) => self.fail(Line::paused_first(), &Failure::Interrupted),
        Some(Command::Cancel) | None => ConnectEnd::Cancelled,
      },
    };
    let tls = match opened {
      Ok((tls, lines)) => {
        for line in lines {
          driver::log(&self.shared, &line);
        }
        tls
      }
      Err(error) => return self.no_identity(error),
    };
    let driver = Driver::new(
      self.checked.core.clone(),
      tls,
      &self.checked.target,
      self.checked.hip.clone(),
      &self.hooks,
      &self.shared,
      on_connected,
    );
    driver.run(commands).await.connect_end()
  }

  /// Ends an attempt that cannot begin, without any connection.
  fn no_identity(&self, error: NoIdentity) -> ConnectEnd {
    let (failure, text) = match error {
      NoIdentity::Unsupported(reason) => {
        let line = Line::cannot_serve(&reason);
        self.shared.set_unsupported(reason.clone());
        return self.fail(line, &Failure::NotSupported(reason));
      }
      NoIdentity::Gone(text) => (Failure::TokenGone, text),
      NoIdentity::PinRefused(pin) => (Failure::PinRefused, pin.text),
      NoIdentity::Failed(text) => (Failure::Invalid, text),
    };
    self.fail(Line::error(format!("Loading certificate failed: {text}")), &failure)
  }

  fn fail(&self, line: Line, failure: &Failure) -> ConnectEnd {
    driver::log(&self.shared, &line);
    ended(failure)
  }

  /// Called each time the tunnel came back after its connection was lost, a
  /// rekey or a [`pause`](Self::pause).
  pub fn set_on_reconnected(&self, on_reconnected: impl Fn() + Send + Sync + 'static) {
    self.shared.set_on_reconnected(Arc::new(on_reconnected));
  }

  /// Called with the new transport each time it changes, first before the
  /// tunnel is up.
  pub fn set_on_transport_changed(&self, on_transport_changed: impl Fn(Transport) + Send + Sync + 'static) {
    self.shared.set_on_transport_changed(Arc::new(on_transport_changed));
  }

  /// Called once the disconnect script is done and the device is gone, with
  /// the end that [`connect`](Self::connect) will give, or `Cancelled` if a
  /// disconnect still comes. The logout can go on after that, and on Windows
  /// the adapter stays until then, without a use.
  pub fn set_on_device_gone(&self, on_device_gone: impl Fn(ConnectEnd) + Send + Sync + 'static) {
    self.shared.set_on_device_gone(Arc::new(on_device_gone));
  }

  /// Ends the attempt, with a logout once the tunnel was set up, and every
  /// later one at its start. Each ends as [`ConnectEnd::Cancelled`], unless a
  /// refused certificate ended it first.
  pub fn disconnect(&self) {
    self.shared.cancel();
  }

  /// Sets the tunnel up again at once with the same cookie, as after a sleep.
  /// During the first setup it ends the attempt instead. After a
  /// [`disconnect`](Self::disconnect) it is dropped, so that it cannot
  /// interrupt the logout.
  pub fn pause(&self) {
    self.shared.pause();
  }

  /// The settings the vpnc-script applied. A reconnect keeps them.
  pub fn configuration(&self) -> Option<Configuration> {
    self.shared.configuration()
  }

  /// The addresses that the interface of the attempt that runs has, or those
  /// that the interface of the last one had. A program in its place keeps them
  /// to itself.
  #[cfg(unix)]
  pub fn addresses(&self) -> Vec<IpAddr> {
    if let Target::Program(_) = self.checked.target {
      return Vec::new();
    }
    let configuration = self.configuration();
    configuration.map_or_else(Vec::new, |configuration| configuration.addresses())
  }

  pub fn transport(&self) -> Option<Transport> {
    self.shared.transport()
  }

  /// The tunnel's traffic, or None when no attempt runs.
  pub fn statistics(&self) -> Option<Statistics> {
    let counters = self.shared.counters();
    self.shared.is_running().then(|| Statistics {
      rx_bytes: counters.rx_bytes,
      tx_bytes: counters.tx_bytes,
      rx_packets: counters.rx_packets,
      tx_packets: counters.tx_packets,
      sampled_at: Instant::now(),
    })
  }

  /// What went wrong last in the attempt that runs, or in the last one.
  pub fn last_error_line(&self) -> Option<String> {
    self.shared.last_error()
  }

  /// The certificate of the gateway, when the attempt ended for it.
  pub fn peer_cert_rejection(&self) -> Option<PeerCertRejection> {
    self.shared.rejection()
  }

  /// What the engine cannot serve, when the attempt ended for it. No other
  /// attempt ends in another way.
  pub fn unsupported(&self) -> Option<String> {
    self.shared.unsupported()
  }

  /// How the token refused the PIN, once it has: every attempt of this tunnel
  /// that needs the token then ends for it. A new tunnel would give the token
  /// the same PIN again, and a card locks after a few wrong ones.
  pub fn refused_pin(&self) -> Option<TokenErrorKind> {
    self.refused.refused().map(|pin| pin.kind)
  }

  /// Says that the token refused the PIN when something else gave it, such as
  /// a login beside the tunnel. From now on the tunnel does not ask the token
  /// either, and [`refused_pin`](Self::refused_pin) tells it.
  pub fn refuse_pin(&self, error: &TokenError) {
    self.refused.refuse_from(error);
  }

  /// The datagrams of ESP, of the attempt that runs or of the last one.
  pub fn esp_counters(&self) -> EspCounters {
    self.shared.counters().esp
  }
}

fn ended(failure: &Failure) -> ConnectEnd {
  ConnectEnd::Exited(failure.errno())
}

/// The certificates the system trusts. The tunnel trusts no other.
fn system_roots() -> Vec<CertificateDer<'static>> {
  let found = rustls_native_certs::load_native_certs();
  if !found.errors.is_empty() {
    debug!(target: "gpst", "Some of the system's certificates did not load: {:?}", found.errors);
  }
  if found.certs.is_empty() {
    info!(target: "gpst", "The system trusts no certificate authority");
  }
  found.certs
}

fn tls_settings(
  identity: Option<&Source>,
  roots: &[CertificateDer<'static>],
  refused: &Refused,
) -> Result<(Tls, Vec<Line>), NoIdentity> {
  let (identity, lines) = match identity {
    Some(source) => {
      let (identity, lines) = source.open(refused)?;
      (Some(identity), lines)
    }
    None => (None, Vec::new()),
  };
  Ok((Tls::new(identity, roots).map_err(NoIdentity::Failed)?, lines))
}
