//! What the driver tells the core, and what the core asks of the driver
//! (design §2.6).

use std::{
  fmt,
  net::{IpAddr, SocketAddr},
};

use tunnel_types::{Configuration, ConnectEnd, Proxy, Transport, VpnSessionInfo};

use crate::{
  Bytes, ConnId, Failure, Line, Packet, TaskId, UdpGen, VerifyPolicy,
  esp::PathInfo,
  verify::{Acceptance, Rejection},
};

/// What happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
  /// Begin the attempt; the wall clock, in seconds since the epoch.
  Start {
    unix: u64,
  },
  Cancel,
  Pause,
  /// Time passed.
  Tick,
  Resolved {
    task: TaskId,
    addrs: Vec<SocketAddr>,
  },
  ResolveFailed {
    task: TaskId,
  },
  /// TCP is up. The proxy's handshake starts now, or without one that of TLS.
  TcpConnected {
    conn: ConnId,
  },
  /// The proxy connected to the gateway, so the TLS handshake starts now.
  ProxyConnected {
    conn: ConnId,
  },
  Connected {
    conn: ConnId,
    local: SocketAddr,
    /// The proxy's address, with one.
    peer: SocketAddr,
    /// The SHA-256 of the certificate's SubjectPublicKeyInfo.
    spki: [u8; 32],
    path: PathInfo,
    accepted: Acceptance,
  },
  ConnectFailed {
    conn: ConnId,
    error: ConnError,
  },
  TlsData {
    conn: ConnId,
    data: Bytes,
  },
  /// The gateway closed the connection, with or without a close_notify, or
  /// with `error` reading or writing it failed.
  TlsClosed {
    conn: ConnId,
    error: Option<NetError>,
  },
  /// The socket is there, right after its [`Action::OpenUdp`].
  UdpOpened {
    socket: UdpGen,
  },
  /// It could not be opened, and gets no further action.
  UdpOpenFailed {
    socket: UdpGen,
    error: NetError,
  },
  Udp {
    socket: UdpGen,
    datagram: Packet,
  },
  /// Reading the socket failed, also with the error of an ICMP message.
  UdpError {
    socket: UdpGen,
    error: NetError,
  },
  /// The last [`Action::SendUdp`] did not leave this machine. It comes before
  /// the driver takes the next action.
  UdpSendFailed {
    socket: UdpGen,
    error: NetError,
  },
  /// A packet from the tun.
  Tun(Packet),
  TunUp {
    name: String,
  },
  /// The device could not be created, or is gone.
  TunFailed {
    error: String,
  },
  /// The program in the place of the device ended.
  TunProgramExited,
  ScriptDone {
    task: TaskId,
    status: ScriptStatus,
  },
  HipDone {
    task: TaskId,
    result: Result<Bytes, HipError>,
  },
}

/// A socket error, in the system's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetError(pub String);

impl fmt::Display for NetError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

/// Why a connection did not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnError {
  Refused,
  Unreachable,
  TimedOut,
  Reset,
  /// Any other failure of the handshake.
  Tls(String),
  CertRejected(Rejection),
  /// The gateway and the engine have nothing in common to speak (design
  /// §4.7).
  Unsupported(String),
  /// The signer failed, and the token that holds the key is absent.
  TokenGone,
  /// The token refused the PIN, or can have done so, in its words. A card locks
  /// after a few tries, so nothing tries again by itself (design §3.12).
  PinRefused(String),
  /// The proxy does not lead to the gateway: what the line says of it, behind
  /// its address (design §3.19).
  Proxy(String),
}

impl ConnError {
  /// Whether TCP failed, before any handshake.
  pub(super) fn tcp(&self) -> bool {
    matches!(
      self,
      ConnError::Refused | ConnError::Unreachable | ConnError::TimedOut | ConnError::Reset
    )
  }
}

impl fmt::Display for ConnError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      ConnError::Refused => "Connection refused",
      ConnError::Unreachable => "No route to host",
      ConnError::TimedOut => "Connection timed out",
      ConnError::Reset => "Connection reset by peer",
      ConnError::Tls(error)
      | ConnError::Unsupported(error)
      | ConnError::PinRefused(error)
      | ConnError::Proxy(error) => error,
      ConnError::CertRejected(rejection) => &rejection.reason,
      ConnError::TokenGone => "the smart card is gone",
    })
  }
}

/// How a run of the vpnc-script ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptStatus {
  Exited(i32),
  /// A signal ended it.
  Killed(i32),
  /// It did not start.
  NotStarted(String),
}

/// How a run of the HIP wrapper failed. The core has the time limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HipError {
  /// It wrote more than `Limits::hip_output`.
  TooBig,
  Exited(i32),
  Killed(i32),
  NotStarted(String),
}

/// Why the vpnc-script runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptReason {
  PreInit,
  Connect,
  AttemptReconnect,
  Reconnect,
  Disconnect,
}

impl ScriptReason {
  /// The value of `reason` in the script's environment.
  pub fn name(self) -> &'static str {
    match self {
      ScriptReason::PreInit => "pre-init",
      ScriptReason::Connect => "connect",
      ScriptReason::AttemptReconnect => "attempt-reconnect",
      ScriptReason::Reconnect => "reconnect",
      ScriptReason::Disconnect => "disconnect",
    }
  }
}

/// What the driver is to do, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
  Resolve {
    task: TaskId,
    host: String,
    port: u16,
  },
  Connect {
    conn: ConnId,
    /// The proxy's address, with one.
    addr: SocketAddr,
    /// The gateway, by its name or its address without brackets, and its port.
    server_name: String,
    port: u16,
    proxy: Option<Proxy>,
    verify: VerifyPolicy,
    /// Stay on the way that it has now, for the logout: the disconnect script
    /// takes the route to the gateway away meanwhile.
    keeps_way: bool,
  },
  /// One TLS record, or as few as its size allows.
  SendTls {
    conn: ConnId,
    data: Packet,
  },
  /// Let go of a connection, whatever its state. Each connection gets one.
  Close {
    conn: ConnId,
  },
  /// Open a socket to `remote`, bound to `local` if that works.
  OpenUdp {
    socket: UdpGen,
    local: Option<IpAddr>,
    remote: SocketAddr,
    /// For `SO_SNDBUF`.
    send_buffer: usize,
  },
  SendUdp {
    socket: UdpGen,
    datagram: Packet,
  },
  /// Each socket that opened gets one.
  CloseUdp {
    socket: UdpGen,
  },
  CreateTun,
  /// Let go of the device: the disconnect script is done. The attempt can still
  /// wait for its logout, and ends like this unless a cancel comes first.
  CloseTun(ConnectEnd),
  WriteTun(Packet),
  RunScript {
    task: TaskId,
    reason: ScriptReason,
    /// Every name to set, or with None to remove.
    env: Vec<(String, Option<String>)>,
  },
  RunHip {
    task: TaskId,
    args: Vec<String>,
    /// `APP_VERSION` for the wrapper.
    app_version: String,
  },
  /// Kill a HIP wrapper, or drop a lookup.
  Abandon {
    task: TaskId,
  },
  Log(Line),
  Event(Event),
  End(End),
}

/// What gpservice hears of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
  Transport(Transport),
  /// The settings the tun comes up with, once it exists.
  Settings(Configuration),
  /// The tun is configured.
  TunnelUp(VpnSessionInfo),
  /// A reconnect succeeded, or a pause ended.
  Reconnected,
}

/// How the attempt ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct End {
  pub failure: Option<Failure>,
  /// A cancel came before the end.
  pub cancelled: bool,
  /// No setup succeeded, so nothing was logged out.
  pub never_up: bool,
  /// What the engine cannot serve (design §4.7).
  pub unsupported: Option<String>,
  /// The gateway's certificate, when its refusal failed the first setup.
  pub rejected: Option<Rejection>,
}

impl End {
  /// The end as gpservice reads it (design §3.15).
  pub fn connect_end(&self) -> ConnectEnd {
    if self.never_up && self.rejected.is_some() {
      return ConnectEnd::PeerCertRejected;
    }
    if self.cancelled {
      return ConnectEnd::Cancelled;
    }
    let failure = self.failure.as_ref().unwrap_or(&Failure::Interrupted);
    ConnectEnd::Exited(failure.errno())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn an_end_has_the_code_of_its_failure() {
    let failed = |failure| End {
      failure: Some(failure),
      ..End::default()
    };
    assert_eq!(failed(Failure::OutOfReach).connect_end(), ConnectEnd::Exited(-5));
    assert!(failed(Failure::Refused).connect_end().session_ended());
    assert_eq!(failed(Failure::Local).connect_end(), ConnectEnd::Exited(1));

    let cancelled = End {
      cancelled: true,
      ..failed(Failure::Refused)
    };
    assert_eq!(cancelled.connect_end(), ConnectEnd::Cancelled);

    let rejected = End {
      never_up: true,
      rejected: Some(Rejection {
        pin: "pin-sha256:x".into(),
        reason: "certificate expired".into(),
      }),
      ..cancelled
    };
    assert_eq!(rejected.connect_end(), ConnectEnd::PeerCertRejected);
    let later = End {
      never_up: false,
      ..rejected
    };
    assert_eq!(later.connect_end(), ConnectEnd::Cancelled);
  }

  #[test]
  fn neither_an_input_nor_an_action_shows_its_bytes() {
    let secret = b"authcookie=secret";
    let shown = [
      format!(
        "{:?}",
        Input::TlsData {
          conn: ConnId(1),
          data: secret.to_vec().into()
        }
      ),
      format!("{:?}", Input::Tun(Packet::new(secret))),
      format!(
        "{:?}",
        Input::HipDone {
          task: TaskId(1),
          result: Ok(secret.to_vec().into())
        }
      ),
      format!(
        "{:?}",
        Action::SendTls {
          conn: ConnId(1),
          data: Packet::new(secret)
        }
      ),
      format!("{:?}", Action::WriteTun(Packet::new(secret))),
      format!(
        "{:?}",
        Input::Udp {
          socket: UdpGen(1),
          datagram: Packet::new(secret)
        }
      ),
      format!(
        "{:?}",
        Action::SendUdp {
          socket: UdpGen(1),
          datagram: Packet::new(secret)
        }
      ),
    ];
    for text in shown {
      assert!(!text.contains("secret") && !text.contains("115, 101"), "{text}");
    }
  }
}
