//! What the getters of a [`Tunnel`](crate::Tunnel) read, and the way of a
//! stop or a pause to the driver. No lock is held while a callback runs.

use std::sync::{
  Arc, Mutex, MutexGuard, PoisonError,
  atomic::{AtomicBool, Ordering},
};

use gpapi::utils::redact::redact_pkcs11_pin;
use gpst_core::core::Counters;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
#[cfg(unix)]
use tunnel_types::ConnectEnd;
use tunnel_types::{Configuration, PeerCertRejection, Transport};

/// The most bytes of the last error line kept.
const LAST_ERROR_MAX: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
  Cancel,
  Pause,
}

type Reconnected = Arc<dyn Fn() + Send + Sync>;
type TransportChanged = Arc<dyn Fn(Transport) + Send + Sync>;
#[cfg(unix)]
type DeviceGone = Arc<dyn Fn(ConnectEnd) + Send + Sync>;

#[derive(Default)]
pub struct Shared {
  running: AtomicBool,
  commands: Mutex<Commands>,
  attempt: Mutex<Attempt>,
  counters: Mutex<Counters>,
  on_reconnected: Mutex<Option<Reconnected>>,
  on_transport: Mutex<Option<TransportChanged>>,
  #[cfg(unix)]
  on_device_gone: Mutex<Option<DeviceGone>>,
}

#[derive(Default)]
struct Commands {
  /// A stop holds for every later attempt too.
  cancelled: bool,
  driver: Option<UnboundedSender<Command>>,
}

/// What an attempt leaves behind, until the next one starts.
#[derive(Default)]
struct Attempt {
  configuration: Option<Configuration>,
  transport: Option<Transport>,
  last_error: Option<String>,
  rejection: Option<PeerCertRejection>,
  unsupported: Option<String>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
  mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The one attempt that runs. Dropped, there is none.
pub struct Running<'a>(&'a Shared);

impl Drop for Running<'_> {
  fn drop(&mut self) {
    lock(&self.0.commands).driver = None;
    self.0.running.store(false, Ordering::Release);
  }
}

impl Shared {
  /// Begins an attempt, unless one runs.
  pub fn begin(&self) -> Option<Running<'_>> {
    if self.running.swap(true, Ordering::AcqRel) {
      return None;
    }
    *lock(&self.attempt) = Attempt::default();
    *lock(&self.counters) = Counters::default();
    Some(Running(self))
  }

  /// The commands from now on, or None after a stop.
  pub fn commands(&self) -> Option<UnboundedReceiver<Command>> {
    let (sender, receiver) = unbounded_channel();
    let mut commands = lock(&self.commands);
    if commands.cancelled {
      return None;
    }
    commands.driver = Some(sender);
    Some(receiver)
  }

  pub fn cancel(&self) {
    let mut commands = lock(&self.commands);
    if !commands.cancelled {
      commands.cancelled = true;
      commands.send(Command::Cancel);
    }
  }

  /// Dropped when no attempt runs, and after a stop, whose logout it must
  /// not interrupt.
  pub fn pause(&self) {
    let commands = lock(&self.commands);
    if !commands.cancelled {
      commands.send(Command::Pause);
    }
  }

  pub fn set_on_reconnected(&self, callback: Reconnected) {
    *lock(&self.on_reconnected) = Some(callback);
  }

  pub fn set_on_transport_changed(&self, callback: TransportChanged) {
    *lock(&self.on_transport) = Some(callback);
  }

  #[cfg(unix)]
  pub fn set_on_device_gone(&self, callback: DeviceGone) {
    *lock(&self.on_device_gone) = Some(callback);
  }

  #[cfg(unix)]
  pub fn device_gone(&self, end: ConnectEnd) {
    let callback = lock(&self.on_device_gone).clone();
    if let Some(callback) = callback {
      callback(end);
    }
  }

  pub fn reconnected(&self) {
    let callback = lock(&self.on_reconnected).clone();
    if let Some(callback) = callback {
      callback();
    }
  }

  pub fn transport_changed(&self, transport: Transport) {
    lock(&self.attempt).transport = Some(transport);
    let callback = lock(&self.on_transport).clone();
    if let Some(callback) = callback {
      callback(transport);
    }
  }

  pub fn set_configuration(&self, configuration: Configuration) {
    lock(&self.attempt).configuration = Some(configuration);
  }

  pub fn set_counters(&self, counters: Counters) {
    *lock(&self.counters) = counters;
  }

  pub fn set_last_error(&self, line: &str) {
    let mut line = redact_pkcs11_pin(line);
    line.truncate(line.floor_char_boundary(LAST_ERROR_MAX));
    lock(&self.attempt).last_error = Some(line);
  }

  pub fn set_rejection(&self, rejection: PeerCertRejection) {
    lock(&self.attempt).rejection = Some(rejection);
  }

  pub fn set_unsupported(&self, reason: String) {
    lock(&self.attempt).unsupported = Some(reason);
  }

  pub fn configuration(&self) -> Option<Configuration> {
    lock(&self.attempt).configuration.clone()
  }

  pub fn transport(&self) -> Option<Transport> {
    lock(&self.attempt).transport
  }

  pub fn last_error(&self) -> Option<String> {
    lock(&self.attempt).last_error.clone()
  }

  pub fn rejection(&self) -> Option<PeerCertRejection> {
    lock(&self.attempt).rejection.clone()
  }

  pub fn unsupported(&self) -> Option<String> {
    lock(&self.attempt).unsupported.clone()
  }

  /// Of the attempt that runs, or of the last one.
  pub fn counters(&self) -> Counters {
    *lock(&self.counters)
  }

  pub fn is_running(&self) -> bool {
    self.running.load(Ordering::Acquire)
  }
}

impl Commands {
  fn send(&self, command: Command) {
    if let Some(driver) = &self.driver {
      let _ = driver.send(command);
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_stop_holds_and_drops_every_later_pause() {
    let shared = Shared::default();
    shared.pause();
    let running = shared.begin().unwrap();
    let mut commands = shared.commands().unwrap();
    shared.pause();
    shared.pause();
    shared.cancel();
    shared.pause();
    shared.cancel();
    let sent: Vec<Command> = std::iter::from_fn(|| commands.try_recv().ok()).collect();
    assert_eq!(sent, [Command::Pause, Command::Pause, Command::Cancel]);
    drop(running);

    let _running = shared.begin().unwrap();
    assert!(shared.commands().is_none(), "the stop is latched");
  }

  #[test]
  fn one_attempt_runs_at_a_time_and_a_new_one_starts_afresh() {
    let shared = Shared::default();
    let running = shared.begin().unwrap();
    assert!(shared.begin().is_none() && shared.is_running());
    shared.set_unsupported("TLS 1.0".into());
    shared.set_last_error("Failed");
    shared.transport_changed(Transport::Tls);
    drop(running);
    assert!(!shared.is_running());
    assert_eq!(shared.unsupported().as_deref(), Some("TLS 1.0"));
    assert_eq!(shared.transport(), Some(Transport::Tls));

    let _running = shared.begin().unwrap();
    assert_eq!(shared.unsupported(), None);
    assert_eq!((shared.last_error(), shared.transport()), (None, None));
  }

  #[test]
  fn the_last_error_line_is_cut_and_has_no_pin() {
    let shared = Shared::default();
    shared.set_last_error("pkcs11:id=%01?pin-value=123456 failed");
    assert_eq!(
      shared.last_error().as_deref(),
      Some("pkcs11:id=%01?pin-value=[**********] failed")
    );
    shared.set_last_error(&"\u{20ac}".repeat(400));
    assert_eq!(shared.last_error(), Some("\u{20ac}".repeat(341)));
  }

  #[test]
  fn a_callback_may_replace_itself_and_read_the_state() {
    let shared = Arc::new(Shared::default());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (inner, log) = (Arc::downgrade(&shared), Arc::clone(&seen));
    shared.set_on_transport_changed(Arc::new(move |transport| {
      let shared = inner.upgrade().unwrap();
      shared.set_on_transport_changed(Arc::new(|_| ()));
      log.lock().unwrap().push((transport, shared.transport()));
    }));
    shared.transport_changed(Transport::Esp);
    shared.transport_changed(Transport::Tls);
    assert_eq!(*seen.lock().unwrap(), [(Transport::Esp, Some(Transport::Esp))]);
  }
}
