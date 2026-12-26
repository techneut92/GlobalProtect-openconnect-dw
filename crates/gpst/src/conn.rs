//! One connection to the gateway: TCP, the handshakes with a proxy and with the
//! gateway, and then the bytes both ways. It is a task of its own, so that
//! neither a slow gateway nor a slow signature holds up the tunnel (design
//! §2.3).

use std::{
  io,
  net::SocketAddr,
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
  },
};

use gpst_core::{
  ConnId, Input, Packet, VerifyPolicy,
  codec::proxy::Refusal,
  core::{ConnError, NetError},
};
use log::debug;
use tokio::{
  io::Interest,
  net::{TcpSocket, TcpStream},
  sync::{
    Notify,
    mpsc::{self, UnboundedReceiver, UnboundedSender, unbounded_channel},
    watch,
  },
  task::{AbortHandle, spawn_blocking},
};
use tunnel_types::Proxy;
#[cfg(unix)]
use {
  gpst_core::esp::PathInfo,
  socket2::SockRef,
  std::{num::NonZeroU32, os::fd::AsRawFd as _},
};

#[cfg(windows)]
use crate::winsock::path_info;
use crate::{
  proxy,
  tls::{Done, Handshake, Over, Tls, TlsSession},
};

/// The most bytes read from the socket at a time.
const READ: usize = 32 * 1024;
/// How much may wait for the socket before the tun is read no further, and
/// before no further packet is sealed (design §2.7, rule 6).
pub const UNWRITTEN_MAX: usize = 64 * 1024;

/// Where a connection leads, and over what.
#[derive(Debug, Clone, Copy)]
pub struct Way {
  /// The proxy's, with one.
  pub addr: SocketAddr,
  /// The one that it stays on, whatever becomes of the routes.
  #[cfg(unix)]
  pub interface: Option<NonZeroU32>,
}

pub struct Target {
  pub conn: ConnId,
  pub way: Way,
  pub server_name: String,
  /// The gateway's, for the proxy.
  pub port: u16,
  pub proxy: Option<Proxy>,
  pub user_agent: Arc<str>,
  pub verify: VerifyPolicy,
}

/// The driver's end of a connection. Dropped, the connection closes.
pub struct Connection {
  task: AbortHandle,
  packets: UnboundedSender<Packet>,
  reads: watch::Sender<bool>,
  unwritten: Arc<Unwritten>,
}

impl Drop for Connection {
  fn drop(&mut self) {
    self.task.abort();
  }
}

/// How many bytes wait for the socket.
#[derive(Default)]
struct Unwritten {
  /// Not sealed yet.
  queued: AtomicUsize,
  sealed: AtomicUsize,
  /// The driver waits for room.
  waited_for: AtomicBool,
}

impl Unwritten {
  fn full(&self) -> bool {
    self.queued.load(Ordering::Relaxed) + self.sealed.load(Ordering::Relaxed) >= UNWRITTEN_MAX
  }
}

impl Connection {
  /// Connects to `target`. What comes of it goes to `results`; `room` tells
  /// that a full connection has room again.
  pub fn open(tls: Arc<Tls>, target: Target, results: mpsc::Sender<Input>, room: Arc<Notify>) -> Connection {
    let (packets, queue) = unbounded_channel();
    let (reads, may_read) = watch::channel(true);
    let unwritten = Arc::new(Unwritten::default());
    let pump = Pump {
      conn: target.conn,
      results,
      queue,
      may_read,
      unwritten: Arc::clone(&unwritten),
      room,
    };
    Connection {
      task: tokio::spawn(pump.run(tls, target)).abort_handle(),
      packets,
      reads,
      unwritten,
    }
  }

  pub fn send(&self, packet: Packet) {
    self.unwritten.queued.fetch_add(packet.len(), Ordering::Relaxed);
    // A connection that is over has said so.
    let _ = self.packets.send(packet);
  }

  /// Whether the gateway takes no more for now. `room` tells when it does.
  pub fn is_full(&self) -> bool {
    let full = self.unwritten.full();
    self.unwritten.waited_for.store(full, Ordering::Relaxed);
    full
  }

  /// Lets the connection read, or not.
  pub fn set_reads(&self, reads: bool) {
    self
      .reads
      .send_if_modified(|now| std::mem::replace(now, reads) != reads);
  }
}

struct Pump {
  conn: ConnId,
  results: mpsc::Sender<Input>,
  queue: UnboundedReceiver<Packet>,
  may_read: watch::Receiver<bool>,
  unwritten: Arc<Unwritten>,
  room: Arc<Notify>,
}

impl Pump {
  async fn run(mut self, tls: Arc<Tls>, target: Target) {
    let conn = self.conn;
    let error = match self.connected(&tls, target).await {
      Ok(error) => Input::TlsClosed { conn, error },
      Err(error) => Input::ConnectFailed { conn, error },
    };
    self.tell(error).await;
  }

  async fn tell(&self, input: Input) {
    // Without a driver nobody asks.
    let _ = self.results.send(input).await;
  }

  /// Opens the connection and moves its bytes until it is over.
  async fn connected(&mut self, tls: &Tls, target: Target) -> Result<Option<NetError>, ConnError> {
    let Target {
      conn,
      way,
      server_name,
      port,
      proxy,
      user_agent,
      verify,
    } = target;
    let mut stream = connect(way).await.map_err(|error| {
      debug!(target: "gpst", "Connecting to {} failed: {error}", way.addr);
      tcp_error(&error)
    })?;
    self.tell(Input::TcpConnected { conn }).await;
    let mut early = Vec::new();
    if let Some(proxy) = &proxy {
      let request = proxy::Request {
        proxy,
        host: &server_name,
        port,
        user_agent: &user_agent,
      };
      let opened = proxy::open(stream, way, request).await;
      (stream, early) = opened.map_err(|Refusal(reason)| ConnError::Proxy(reason))?;
      self.tell(Input::ProxyConnected { conn }).await;
    }
    let (done, early) = shake_hands(&stream, tls.handshake(&server_name, verify)?, early).await?;
    let local = stream.local_addr().map_err(|error| ConnError::Tls(error.to_string()))?;
    self
      .tell(Input::Connected {
        conn,
        local,
        peer: way.addr,
        spki: done.spki,
        path: path_info(&stream),
        accepted: done.accepted,
      })
      .await;
    if !early.is_empty() {
      self
        .tell(Input::TlsData {
          conn,
          data: early.into(),
        })
        .await;
    }
    Ok(self.pump(&stream, done.session).await)
  }

  /// Moves bytes both ways, until the gateway closes the connection or it
  /// fails.
  async fn pump(&mut self, stream: &TcpStream, mut session: TlsSession) -> Option<NetError> {
    let mut buffer = vec![0; READ];
    let mut out = Outgoing::default();
    loop {
      let moved = self.write(stream, &mut session, &mut out);
      self.report(&out);
      if let Err(error) = moved {
        // What the gateway said before it closed the connection still counts.
        while let Ok(read @ 1..) = stream.try_read(&mut buffer) {
          if let Err(over) = self.receive(&mut session, &buffer[..read]).await {
            return ended(over);
          }
        }
        return Some(NetError(error));
      }
      let reads = *self.may_read.borrow_and_update();
      let interest = match (reads, out.is_empty()) {
        (true, true) => Some(Interest::READABLE),
        (true, false) => Some(Interest::READABLE | Interest::WRITABLE),
        (false, false) => Some(Interest::WRITABLE),
        (false, true) => None,
      };
      tokio::select! {
        packet = self.queue.recv(), if !out.full() && out.waiting.is_none() => match packet {
          Some(packet) => out.waiting = Some((packet, 0)),
          None => return None,
        },
        ready = ready(stream, interest) => {
          if !reads || !(ready.is_readable() || ready.is_read_closed()) {
            continue;
          }
          match stream.try_read(&mut buffer) {
            Ok(0) => return None,
            Ok(read) => {
              let over = self.receive(&mut session, &buffer[..read]).await;
              session.take_output(&mut out.bytes);
              if let Err(over) = over {
                // An alert, or the answer to a close.
                let _ = out.write(stream);
                return ended(over);
              }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Some(NetError(error.to_string())),
          }
        }
        changed = self.may_read.changed() => {
          if changed.is_err() {
            return None;
          }
        }
      }
    }
  }

  /// Seals and writes, until the socket or the packets are at their end.
  fn write(&mut self, stream: &TcpStream, session: &mut TlsSession, out: &mut Outgoing) -> Result<(), String> {
    loop {
      self.seal(session, out)?;
      let full = out.full();
      out.write(stream)?;
      if !full || out.full() {
        return Ok(());
      }
    }
  }

  async fn receive(&self, session: &mut TlsSession, bytes: &[u8]) -> Result<(), Over> {
    let mut plain = Vec::new();
    let result = session.receive(bytes, &mut plain);
    if !plain.is_empty() {
      self
        .tell(Input::TlsData {
          conn: self.conn,
          data: plain.into(),
        })
        .await;
    }
    result
  }

  /// Seals the packets that wait, each as a record of its own, as far as
  /// there is room.
  fn seal(&mut self, session: &mut TlsSession, out: &mut Outgoing) -> Result<(), String> {
    while !out.full() {
      if out.waiting.is_none() {
        out.waiting = self.queue.try_recv().ok().map(|packet| (packet, 0));
      }
      let Some((packet, sealed)) = &mut out.waiting else {
        break;
      };
      let taken = session.send(packet.data().get(*sealed..).unwrap_or_default())?;
      session.take_output(&mut out.bytes);
      self.unwritten.queued.fetch_sub(taken, Ordering::Relaxed);
      *sealed += taken;
      if *sealed >= packet.len() {
        out.waiting = None;
      } else if taken == 0 {
        break;
      }
    }
    Ok(())
  }

  fn report(&self, out: &Outgoing) {
    let unwritten = &self.unwritten;
    unwritten.sealed.store(out.len(), Ordering::Relaxed);
    if !unwritten.full() && unwritten.waited_for.swap(false, Ordering::Relaxed) {
      self.room.notify_one();
    }
  }
}

fn ended(over: Over) -> Option<NetError> {
  match over {
    Over::Closed => None,
    Over::Failed(error) => Some(NetError(error)),
  }
}

/// What goes to the socket.
#[derive(Default)]
struct Outgoing {
  bytes: Vec<u8>,
  written: usize,
  /// The packet to seal next, and how much of it is.
  waiting: Option<(Packet, usize)>,
}

impl Outgoing {
  fn len(&self) -> usize {
    self.bytes.len() - self.written
  }

  fn is_empty(&self) -> bool {
    self.len() == 0
  }

  fn full(&self) -> bool {
    self.len() >= UNWRITTEN_MAX
  }

  /// Writes what the socket takes.
  fn write(&mut self, stream: &TcpStream) -> Result<(), String> {
    while !self.is_empty() {
      match stream.try_write(&self.bytes[self.written..]) {
        Ok(written) => self.written += written,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
        Err(error) => return Err(error.to_string()),
      }
    }
    // Moves at most as much as was written since the last time.
    if self.is_empty() || self.written >= UNWRITTEN_MAX {
      self.bytes.drain(..self.written);
      self.written = 0;
    }
    Ok(())
  }
}

async fn ready(stream: &TcpStream, interest: Option<Interest>) -> tokio::io::Ready {
  match interest {
    // An error shows at the read or the write that follows.
    Some(interest) => stream.ready(interest).await.unwrap_or(tokio::io::Ready::ALL),
    None => std::future::pending().await,
  }
}

pub async fn connect(way: Way) -> io::Result<TcpStream> {
  let socket = match way.addr {
    SocketAddr::V4(_) => TcpSocket::new_v4()?,
    SocketAddr::V6(_) => TcpSocket::new_v6()?,
  };
  // Every packet goes at once.
  socket.set_nodelay(true)?;
  #[cfg(unix)]
  if let Some(interface) = way.interface
    && let Err(error) = SockRef::from(&socket).bind_device_by_index_v4(Some(interface))
  {
    debug!(target: "gpst", "A connection does not stay on its interface: {error}");
  }
  socket.connect(way.addr).await
}

pub fn tcp_error(error: &io::Error) -> ConnError {
  match error.kind() {
    io::ErrorKind::ConnectionRefused => ConnError::Refused,
    io::ErrorKind::TimedOut => ConnError::TimedOut,
    io::ErrorKind::ConnectionReset => ConnError::Reset,
    _ => ConnError::Unreachable,
  }
}

/// Runs the handshake, each step on a thread for blocking work, since a
/// signature can wait for a token or a touch on it. Dropped, the step that
/// runs ends by itself. `received` came already.
async fn shake_hands(
  stream: &TcpStream,
  mut handshake: Handshake,
  mut received: Vec<u8>,
) -> Result<(Done, Vec<u8>), ConnError> {
  loop {
    let step = spawn_blocking(move || {
      let (mut out, mut plain) = (Vec::new(), Vec::new());
      let result = handshake.step(&received, &mut out, &mut plain);
      (handshake, result, out, plain)
    });
    let (stepped, result, out, plain) = step.await.map_err(|error| ConnError::Tls(error.to_string()))?;
    handshake = stepped;
    let done = result.inspect_err(|_| {
      // The alert, if the socket takes it.
      let _ = stream.try_write(&out);
    })?;
    write_all(stream, &out)
      .await
      .map_err(|error| handshake.lost(error.to_string()))?;
    if done {
      return Ok((handshake.finish(), plain));
    }
    received = match read(stream).await {
      Ok(received) if received.is_empty() => {
        return Err(handshake.lost("the gateway closed the connection during the handshake".into()));
      }
      Ok(received) => received,
      Err(error) => return Err(handshake.lost(error.to_string())),
    };
  }
}

pub async fn write_all(stream: &TcpStream, mut bytes: &[u8]) -> io::Result<()> {
  while !bytes.is_empty() {
    stream.writable().await?;
    match stream.try_write(bytes) {
      Ok(written) => bytes = &bytes[written..],
      Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
      Err(error) => return Err(error),
    }
  }
  Ok(())
}

pub async fn read(stream: &TcpStream) -> io::Result<Vec<u8>> {
  let mut bytes = vec![0; READ];
  loop {
    stream.readable().await?;
    match stream.try_read(&mut bytes) {
      Ok(read) => {
        bytes.truncate(read);
        return Ok(bytes);
      }
      Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
      Err(error) => return Err(error),
    }
  }
}

/// What the kernel knows of the path.
#[cfg(unix)]
fn path_info(stream: &TcpStream) -> PathInfo {
  if let Some(info) = tcp_option::<libc::tcp_info>(stream, libc::TCP_INFO) {
    let mss = info.tcpi_rcv_mss.max(info.tcpi_snd_mss).max(info.tcpi_advmss);
    return PathInfo {
      path_mtu: Some(info.tcpi_pmtu),
      mss: Some(mss),
    };
  }
  PathInfo {
    path_mtu: None,
    mss: tcp_option::<libc::c_int>(stream, libc::TCP_MAXSEG).and_then(|mss| u32::try_from(mss).ok()),
  }
}

/// A TCP option of numbers alone, for which zeros are valid.
#[cfg(unix)]
fn tcp_option<T: Copy>(stream: &TcpStream, option: libc::c_int) -> Option<T> {
  // SAFETY: both callers ask for a plain C struct or number, and the kernel
  // writes at most `len` bytes into it.
  unsafe {
    let mut value: T = std::mem::zeroed();
    let mut len = libc::socklen_t::try_from(size_of::<T>()).ok()?;
    let result = libc::getsockopt(
      stream.as_raw_fd(),
      libc::IPPROTO_TCP,
      option,
      (&raw mut value).cast(),
      &raw mut len,
    );
    (result == 0).then_some(value)
  }
}
