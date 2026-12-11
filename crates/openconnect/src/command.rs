use std::{
  os::fd::RawFd,
  sync::{Mutex, MutexGuard},
};

use log::warn;

use crate::ffi::{self, Command};

/// The command pipe of a [`Vpn`](crate::Vpn)'s running attempt, and the cancel
/// latched for all of its attempts.
#[derive(Default)]
pub(crate) struct CommandPipe {
  state: Mutex<PipeState>,
}

#[derive(Default)]
struct PipeState {
  fd: Option<RawFd>,
  cancelled: bool,
  /// The running attempt has its cancel: one more would abort its logout.
  cancel_sent: bool,
}

impl CommandPipe {
  fn lock(&self) -> MutexGuard<'_, PipeState> {
    self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// Attach the pipe of an attempt that is starting. Returns true, and attaches
  /// nothing, when a cancel came first.
  pub(crate) fn attach(&self, fd: RawFd) -> bool {
    let mut state = self.lock();
    if state.cancelled {
      return true;
    }
    state.fd = Some(fd);
    state.cancel_sent = false;
    false
  }

  /// Detach the attempt's pipe before it is closed: once this returns, no
  /// command is written to it.
  pub(crate) fn detach(&self) {
    self.lock().fd = None;
  }

  /// Cancel the running attempt, once, and every later one.
  pub(crate) fn cancel(&self) {
    let mut state = self.lock();
    state.cancelled = true;
    if let Some(fd) = state.fd
      && !state.cancel_sent
    {
      state.cancel_sent = write(fd, Command::Cancel);
    }
  }

  pub(crate) fn cancelled(&self) -> bool {
    self.lock().cancelled
  }

  /// Send `command` to the running attempt; false when none is running. Once
  /// it is cancelled only statistics reach it: a pause would abort the logout
  /// the cancel starts.
  pub(crate) fn send(&self, command: Command) -> bool {
    let state = self.lock();
    match state.fd {
      Some(_) if state.cancelled && command != Command::Statistics => false,
      Some(fd) => write(fd, command),
      None => false,
    }
  }
}

fn write(fd: RawFd, command: Command) -> bool {
  match ffi::write_command(fd, command) {
    Ok(()) => true,
    Err(err) => {
      warn!("Cannot send {command:?} to openconnect: {err}");
      false
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::io::{ErrorKind, Read};
  use std::os::fd::AsRawFd;
  use std::os::unix::net::UnixStream;

  fn pipe() -> (CommandPipe, UnixStream, UnixStream) {
    let (writer, reader) = UnixStream::pair().unwrap();
    reader.set_nonblocking(true).unwrap();
    (CommandPipe::default(), writer, reader)
  }

  fn received(reader: &mut UnixStream) -> Vec<u8> {
    let mut buf = [0u8; 16];
    match reader.read(&mut buf) {
      Ok(n) => buf[..n].to_vec(),
      Err(err) if err.kind() == ErrorKind::WouldBlock => Vec::new(),
      Err(err) => panic!("{err}"),
    }
  }

  #[test]
  fn a_cancel_before_the_pipe_attaches_ends_the_attempt_as_it_starts() {
    let (pipe, writer, mut reader) = pipe();
    pipe.cancel();
    assert!(pipe.attach(writer.as_raw_fd()));
    assert!(!pipe.send(Command::Statistics));
    assert!(received(&mut reader).is_empty());
  }

  #[test]
  fn the_cancel_stays_latched_for_later_attempts() {
    let (pipe, writer, mut reader) = pipe();
    assert!(!pipe.attach(writer.as_raw_fd()));
    pipe.cancel();
    assert_eq!(received(&mut reader), b"x");
    pipe.detach();
    assert!(pipe.cancelled());
    assert!(pipe.attach(writer.as_raw_fd()));
  }

  #[test]
  fn pause_and_statistics_reach_only_a_running_attempt() {
    let (pipe, writer, mut reader) = pipe();
    assert!(!pipe.send(Command::Pause));
    assert!(!pipe.attach(writer.as_raw_fd()));
    assert!(pipe.send(Command::Pause));
    assert!(pipe.send(Command::Statistics));
    assert_eq!(received(&mut reader), b"ps");
    pipe.detach();
    assert!(!pipe.send(Command::Pause));
    assert!(!pipe.cancelled(), "a pause is no cancel");
    assert!(!pipe.attach(writer.as_raw_fd()), "a pause is not latched");
  }

  /// A second cancel waiting in the pipe would abort the logout the first one
  /// starts, whether openconnect has read the first one yet or not.
  #[test]
  fn an_attempt_gets_one_cancel() {
    let (pipe, writer, mut reader) = pipe();
    assert!(!pipe.attach(writer.as_raw_fd()));
    pipe.cancel();
    pipe.cancel();
    assert_eq!(received(&mut reader), b"x");
    pipe.cancel();
    assert!(received(&mut reader).is_empty());
  }

  /// openconnect takes a pause that waits behind the cancel as a cancel of
  /// the logout's own waits.
  #[test]
  fn a_cancelled_attempt_gets_statistics_requests_but_no_pause() {
    let (pipe, writer, mut reader) = pipe();
    assert!(!pipe.attach(writer.as_raw_fd()));
    pipe.cancel();
    assert!(!pipe.send(Command::Pause));
    assert!(pipe.send(Command::Statistics));
    assert_eq!(received(&mut reader), b"xs");
  }
}
