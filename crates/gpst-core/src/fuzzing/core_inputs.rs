//! `core_inputs`: the core under inputs a decoder makes of arbitrary bytes.

use std::{collections::VecDeque, net::SocketAddr, sync::LazyLock, time::Duration};

use tunnel_types::{Proxy, ProxyLogin, RekeyPolicy, Transport};

use super::{CountingRng, control_response, test_keys};
use crate::{
  Action, Bytes, ConnId, Cookie, Core, CoreConfig, End, Event, Failure, HipConfig, Input, Packet, TaskId, Time, UdpGen,
  codec::{gpst, nlb},
  core::{ConnError, HipError, NetError, ScriptReason, ScriptStatus},
  esp::{Inbound, Outbound, PathInfo, Suite},
  reset,
  verify::{Acceptance, Rejection},
};

const SECRET: &str = "5ec3e7c00c1e";

const CONFIG: &str = "<response status=\"success\"><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>\
                      <ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask>\
                      <lifetime>86400</lifetime></response>";
/// The same with the keys of [`test_keys`].
const ESP_CONFIG: &str = "<response status=\"success\"><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>\
  <ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask><lifetime>86400</lifetime>\
  <gw-address>10.0.0.1</gw-address><ipsec><udp-port>4501</udp-port><enc-algo>aes-128-cbc</enc-algo>\
  <hmac-algo>sha1</hmac-algo><c2s-spi>0x11111111</c2s-spi><s2c-spi>0x22222222</s2c-spi>\
  <ekey-c2s><bits>128</bits><val>000102030405060708090a0b0c0d0e0f</val></ekey-c2s>\
  <ekey-s2c><bits>128</bits><val>000102030405060708090a0b0c0d0e0f</val></ekey-s2c>\
  <akey-c2s><bits>160</bits><val>404142434445464748494a4b4c4d4e4f50515253</val></akey-c2s>\
  <akey-s2c><bits>160</bits><val>404142434445464748494a4b4c4d4e4f50515253</val></akey-s2c></ipsec></response>";
/// What a gateway behind a load balancer adds to either: the key of
/// [`control_response`], and two texts that no line may show.
static NLB_CONFIGS: LazyLock<[String; 2]> = LazyLock::new(|| {
  let key: String = super::HS_KEY.iter().map(|byte| format!("{byte:02x}")).collect();
  let elements = format!(
    "<hs-key><bits>256</bits><val>{key}</val></hs-key><enc-hs-key>{SECRET}</enc-hs-key>\
     <tunnel-opaque><val>{SECRET}</val></tunnel-opaque></response>"
  );
  [CONFIG, ESP_CONFIG].map(|config| config.replace("</response>", &elements))
});
/// What it gives the client, over ESP and over TLS.
const TUNNEL_INFO: &str = "<ip-address>10.107.0.108</ip-address><in-tunnel-gw-ip>10.107.0.1</in-tunnel-gw-ip>";
const NLB_LINE: &[u8] = b"110 10.107.0.108   10.107.0.1     START_TUNNEL";
const SUITE: Suite = Suite::Aes128CbcSha1;
const NO_HIP: &str = "<response><hip-report-needed>no</hip-report-needed></response>";
const HIP: &str = "<response><hip-report-needed>yes</hip-report-needed></response>";
const DONE: &str = "<response status=\"success\"/>";
/// The packet of a gateway that sends one with its `START_TUNNEL`.
const EARLY: [u8; 40] = [0x46; 40];
const OVER_ESP: [u8; 40] = [0x47; 40];
/// A TCP packet with an ACK, from an address that the device does not have.
const EARLIER: [u8; 40] = [
  0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 7, 10, 99, 0, 9, 0x9c, 0x40, 1, 0xbb, 0, 0, 3, 232, 0, 0, 7,
  208, 0x50, 0x10, 1, 0, 0, 0, 0, 0,
];

/// Answers that are not the one a request asks for.
const OTHERS: [(&str, &str, &str); 9] = [
  ("401 Unauthorized", "", ""),
  ("403 Forbidden", "", ""),
  ("512 Custom", "", ""),
  ("302 Found", "Location: https://other.example.com/x\r\n", ""),
  ("200 OK", "Connection: close\r\n", ""),
  ("200 OK", "", HIP),
  ("200 OK", "", "errors getting SSL/VPN config"),
  (
    "200 OK",
    "",
    "<response status=\"error\"><error>Portal name not found</error></response>",
  ),
  ("200 OK", "Set-Cookie: a=b\r\n", "<response"),
];

/// What a run reached, to see that the inputs get somewhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Reached {
  pub tunnel_up: bool,
  pub reconnected: bool,
  pub hip_report: bool,
  pub cancelled: bool,
  pub refused: bool,
  pub failed_first: bool,
  pub early_packet: bool,
  pub esp_up: bool,
  pub esp_data: bool,
  pub fallback: bool,
  pub receive_error: bool,
  /// A HIP check beside the tunnel.
  pub checked: bool,
  pub check_failed: bool,
  pub rekeyed: bool,
  pub rekeyed_after_loss: bool,
  /// Behind a load balancer.
  pub nlb_up: bool,
  pub nlb_restored: bool,
  pub nlb_failed: bool,
  pub nlb_line: bool,
  /// The end of a connection from before the tunnel.
  pub ended_earlier: bool,
}

/// The gateway's associations of the last configuration.
struct Peer {
  outbound: Outbound,
  inbound: Inbound,
}

impl Peer {
  fn new() -> Peer {
    let keys = test_keys(SUITE);
    Peer {
      outbound: Outbound::new(SUITE, 0x2222_2222, &keys, &mut CountingRng(2)).unwrap(),
      inbound: Inbound::new(SUITE, 0x1111_1111, &keys).unwrap(),
    }
  }

  fn seal(&mut self, packet: &[u8], next_header: u8) -> Packet {
    let packet = Packet::new(packet);
    let sealed = self
      .outbound
      .seal(packet, Some(next_header), &mut CountingRng(3), &mut Vec::new());
    sealed.unwrap()
  }
}

/// What the driver owes the core.
enum Owed {
  Addresses(TaskId),
  Connection(ConnId),
  Answer(ConnId, &'static str),
  Script(TaskId),
  Report(TaskId),
  /// The answer to a probe.
  Probe(Vec<u8>),
  /// The response to a control request.
  Response,
}

struct Run<'a> {
  bytes: &'a [u8],
  core: Core,
  now: Time,
  owed: VecDeque<Owed>,
  last_conn: ConnId,
  last_task: TaskId,
  /// The answer to each getconfig.
  configuration: &'static str,
  nlb: bool,
  proxied: bool,
  peer: Peer,
  socket: Option<UdpGen>,
  last_socket: UdpGen,
  no_socket: bool,
  no_sending: bool,
  no_device: bool,
  /// The connect script, and whether it is done.
  connect: Option<TaskId>,
  device_up: bool,
  /// Whether the device gave the packet that the core handles.
  from_device: bool,
  /// Whether a packet comes with each `START_TUNNEL`.
  greets: bool,
  end: Option<End>,
  reached: Reached,
}

fn response((status, headers, body): (&str, &str, &str)) -> Bytes {
  let length = body.len();
  Bytes(format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {length}\r\n\r\n{body}").into_bytes())
}

/// The answer of the gateway to a probe; None for any other packet.
fn probe_answer(packet: &[u8]) -> Option<Vec<u8>> {
  let mut reply = packet.to_vec();
  if reply.get(20) != Some(&8) {
    return None;
  }
  reply[12..20].rotate_left(4);
  reply[20] = 0;
  Some(reply)
}

/// The right answer to a request, by its first line.
fn answer_to(request: &[u8], configuration: &'static str) -> &'static str {
  let has = |needle: &str| request.starts_with(format!("POST /ssl-vpn/{needle}").as_bytes());
  if has("getconfig") {
    configuration
  } else if has("hipreportcheck") {
    NO_HIP
  } else if request.starts_with(b"POST ") {
    DONE
  } else {
    ""
  }
}

impl Run<'_> {
  fn byte(&mut self) -> u8 {
    match self.bytes.split_first() {
      Some((first, rest)) => {
        self.bytes = rest;
        *first
      }
      None => 0,
    }
  }

  fn some(&mut self) -> Vec<u8> {
    let len = usize::from(self.byte() % 64).min(self.bytes.len());
    let (taken, rest) = self.bytes.split_at(len);
    self.bytes = rest;
    taken.to_vec()
  }

  fn tell(&mut self, input: Input) {
    if let Input::ScriptDone { task, .. } = &input {
      self.device_up |= self.connect == Some(*task);
    }
    self.from_device = matches!(input, Input::Tun(_));
    self.core.handle(self.now, input);
    self.check();
    while let Some(action) = self.core.poll_action() {
      assert_eq!(self.end, None, "{action:?} after the end");
      self.act(action);
    }
  }

  fn check(&self) {
    if let Err(violation) = self.core.check_invariants() {
      panic!("{violation}");
    }
  }

  fn act(&mut self, action: Action) {
    match action {
      Action::Resolve { task, .. } => {
        self.last_task = task;
        self.owed.push_back(Owed::Addresses(task));
      }
      Action::Connect { conn, .. } => {
        self.last_conn = conn;
        self.owed.push_back(Owed::Connection(conn));
      }
      Action::SendTls { conn, data } => {
        if data.data().starts_with(b"POST ") || data.data().starts_with(b"GET ") {
          let answer = answer_to(data.data(), self.configuration);
          self.owed.push_back(Owed::Answer(conn, answer));
        }
      }
      Action::Close { conn } => self
        .owed
        .retain(|owed| !matches!(owed, Owed::Connection(of) | Owed::Answer(of, _) if *of == conn)),
      Action::OpenUdp { socket, .. } => {
        assert_eq!(self.socket, None, "a second socket");
        self.last_socket = socket;
        let input = if std::mem::take(&mut self.no_socket) {
          let error = NetError("no socket".into());
          Input::UdpOpenFailed { socket, error }
        } else {
          self.socket = Some(socket);
          Input::UdpOpened { socket }
        };
        self.core.handle(self.now, input);
        self.check();
      }
      Action::SendUdp { socket, datagram } => {
        assert_eq!(self.socket, Some(socket));
        let answer = if datagram.data().starts_with(nlb::REQUEST) {
          assert!(self.nlb, "a control request without NLB");
          assert!(datagram.len() <= 2048);
          Some(Owed::Response)
        } else {
          // The gateway takes each sequence number once.
          let opened = self.peer.inbound.open(datagram).unwrap();
          probe_answer(opened.packet.data()).map(|reply| {
            assert_eq!(reply.len(), if self.nlb { 84 } else { 44 }, "a probe");
            Owed::Probe(reply)
          })
        };
        if self.no_sending {
          let error = NetError("no route".into());
          self.core.handle(self.now, Input::UdpSendFailed { socket, error });
          self.check();
        } else {
          self.owed.extend(answer);
        }
      }
      Action::CloseUdp { socket } => {
        assert_eq!(self.socket.take(), Some(socket));
        self
          .owed
          .retain(|owed| !matches!(owed, Owed::Probe(_) | Owed::Response));
      }
      Action::CreateTun => {
        let input = if std::mem::take(&mut self.no_device) {
          Input::TunFailed {
            error: "no device".into(),
          }
        } else {
          Input::TunUp { name: "tun0".into() }
        };
        self.core.handle(self.now, input);
        self.check();
      }
      Action::CloseTun(_) => assert!(std::mem::take(&mut self.device_up), "a device that is not up goes"),
      Action::WriteTun(packet) => {
        assert!(!packet.is_empty());
        assert!(self.device_up, "a packet for a device that is not up");
        if self.from_device {
          assert_eq!(reset::answer(packet.data()), None, "an answer to an answer");
          self.reached.ended_earlier = true;
          return;
        }
        self.reached.early_packet |= packet.data() == EARLY;
        self.reached.esp_data |= packet.data() == OVER_ESP;
      }
      Action::RunScript { task, reason, .. } => {
        self.last_task = task;
        if reason == ScriptReason::Connect {
          self.connect = Some(task);
        }
        self.owed.push_back(Owed::Script(task));
      }
      Action::RunHip { task, args, .. } => {
        self.last_task = task;
        assert!(!args.iter().any(|arg| arg.contains(SECRET)), "{args:?}");
        self.owed.push_back(Owed::Report(task));
      }
      Action::Abandon { task } => self
        .owed
        .retain(|owed| !matches!(owed, Owed::Addresses(of) | Owed::Report(of) if *of == task)),
      Action::Log(line) => {
        assert!(!line.text.contains(SECRET), "{line:?}");
        assert!(!line.text.contains(|c: char| c.is_control() && c != '\t'), "{line:?}");
        self.reached.hip_report |= line.text == "HIP report submitted successfully.";
        self.reached.fallback |= line.text == "Failed to connect ESP tunnel; using HTTPS instead.";
        self.reached.receive_error |= line.text.starts_with("ESP receive error");
        self.reached.checked |= line.text == "GlobalProtect HIP check done";
        self.reached.check_failed |= line.text.starts_with("GlobalProtect HIP check failed");
        self.reached.rekeyed |= line.text == "GlobalProtect rekey due";
        self.reached.rekeyed_after_loss |= line.text.contains("(ESP was lost)");
        self.reached.nlb_up |= line.text.starts_with("NLB tunnel-control established");
        self.reached.nlb_restored |= line.text.starts_with("NLB tunnel restored");
        self.reached.nlb_failed |= line.text.starts_with("NLB tunnel-control failed");
        self.reached.nlb_line |= line.text.starts_with("NLB SSL tunnel response: vip=10.107.0.108");
      }
      Action::Event(Event::TunnelUp(_)) => self.reached.tunnel_up = true,
      Action::Event(Event::Reconnected) => self.reached.reconnected = true,
      Action::Event(Event::Transport(transport)) => self.reached.esp_up |= transport == Transport::Esp,
      Action::Event(Event::Settings(_)) => {}
      Action::End(end) => {
        self.reached.cancelled |= end.cancelled;
        self.reached.refused |= end.failure == Some(Failure::Refused);
        self.reached.failed_first |= end.never_up && !end.cancelled;
        assert!(!(end.never_up && self.reached.tunnel_up));
        assert!(end.failure.is_some() || end.cancelled, "an end without a reason");
        self.end = Some(end);
      }
    }
  }

  fn connected(&mut self, conn: ConnId) {
    self.tell(Input::TcpConnected { conn });
    if self.proxied {
      self.tell(Input::ProxyConnected { conn });
    }
    self.tell(Input::Connected {
      conn,
      local: SocketAddr::from(([192, 0, 2, 7], 50_000)),
      peer: SocketAddr::from(([192, 0, 2, 1], 443)),
      spki: [0; 32],
      path: PathInfo::default(),
      accepted: Acceptance::WebPki,
    });
  }

  /// Does what the core asked for first, as it should be done.
  fn serve(&mut self) {
    match self.owed.pop_front() {
      Some(Owed::Addresses(task)) => self.tell(Input::Resolved {
        task,
        addrs: (1..=2).map(|last| SocketAddr::from(([192, 0, 2, last], 443))).collect(),
      }),
      Some(Owed::Connection(conn)) => self.connected(conn),
      Some(Owed::Answer(conn, "")) => {
        let mut data = if self.nlb { NLB_LINE } else { b"START_TUNNEL" }.to_vec();
        if self.greets {
          data.extend_from_slice(gpst::encode(Packet::new(&EARLY)).data());
        }
        self.tell(Input::TlsData {
          conn,
          data: Bytes(data),
        });
      }
      Some(Owed::Answer(conn, body)) => {
        if body.contains("<ipsec>") {
          self.peer = Peer::new();
        }
        let data = response(("200 OK", "", body));
        self.tell(Input::TlsData { conn, data });
      }
      Some(Owed::Script(task)) => self.tell(Input::ScriptDone {
        task,
        status: ScriptStatus::Exited(0),
      }),
      Some(Owed::Report(task)) => self.tell(Input::HipDone {
        task,
        result: Ok(Bytes(b"<hip-report/>".to_vec())),
      }),
      Some(Owed::Probe(reply)) => {
        let datagram = self.peer.seal(&reply, 4);
        self.datagram(datagram);
      }
      Some(Owed::Response) => self.response(TUNNEL_INFO.as_bytes()),
      None => {
        if let Some(conn) = self.core.tunnel_conn() {
          let data = Bytes(gpst::encode(Packet::new(&[0x45; 40])).to_vec());
          self.tell(Input::TlsData { conn, data });
        } else {
          let datagram = self.peer.seal(&OVER_ESP, 4);
          self.datagram(datagram);
        }
      }
    }
  }

  /// An authentic control response with `info` as its tunnel info.
  fn response(&mut self, info: &[u8]) {
    let document = [b"<response status=\"success\">", info, b"</response>"].concat();
    if let Some(datagram) = control_response(&document) {
      self.datagram(Packet::new(&datagram));
    }
  }

  /// A datagram comes on the last socket, open or not.
  fn datagram(&mut self, datagram: Packet) {
    let socket = self.last_socket;
    self.tell(Input::Udp { socket, datagram });
  }

  /// A connection or a task: the last one, or one before it.
  fn conn(&mut self) -> ConnId {
    let back = u32::from(self.byte() % 3);
    ConnId(self.last_conn.0.wrapping_sub(back))
  }

  fn task(&mut self) -> TaskId {
    let back = u32::from(self.byte() % 3);
    TaskId(self.last_task.0.wrapping_sub(back))
  }

  /// A control response that is not the one asked for.
  fn control_response(&mut self, kind: u8, text: &[u8]) {
    let datagram = match kind % 4 {
      0 => return self.response(&[TUNNEL_INFO.as_bytes(), text].concat()),
      1 => control_response(text),
      2 => control_response(TUNNEL_INFO.as_bytes()).map(|mut datagram| {
        datagram[40] ^= 1;
        datagram
      }),
      _ => Some([&[0; 16], text].concat()),
    };
    if let Some(datagram) = datagram {
      self.datagram(Packet::new(&datagram));
    }
  }

  fn step(&mut self) {
    let step = self.byte();
    match step % 24 {
      0..=6 => self.serve(),
      7 => {
        if let Some(deadline) = self.core.poll_deadline() {
          self.now = deadline;
        }
        self.tell(Input::Tick);
      }
      8 => {
        let quarters = u64::from(self.byte());
        self.now = self.now.after(Duration::from_millis(quarters * 250));
        self.tell(Input::Tick);
      }
      9 => {
        let (conn, data) = (self.conn(), Bytes(self.some()));
        self.tell(Input::TlsData { conn, data });
      }
      10 => {
        let (conn, which) = (self.conn(), usize::from(self.byte()));
        let data = response(OTHERS[which % OTHERS.len()]);
        self.tell(Input::TlsData { conn, data });
      }
      11 => {
        let conn = self.conn();
        let error = self.byte().is_multiple_of(2).then(|| NetError("reset".into()));
        self.tell(Input::TlsClosed { conn, error });
      }
      12 => {
        let conn = self.conn();
        let error = match self.byte() % 10 {
          0 => ConnError::Refused,
          1 => ConnError::Unreachable,
          2 => ConnError::TimedOut,
          3 => ConnError::Reset,
          4 => ConnError::Tls("alert\r\nforged".into()),
          5 => ConnError::Unsupported("nothing in common".into()),
          6 => ConnError::TokenGone,
          7 => ConnError::PinRefused("Incorrect PIN".into()),
          9 => ConnError::Proxy("refused the user name or password".into()),
          _ => ConnError::CertRejected(Rejection {
            pin: "pin-sha256:x".into(),
            reason: "signer not found".into(),
          }),
        };
        self.tell(Input::ConnectFailed { conn, error });
      }
      13 => self.tell(Input::Pause),
      14 => {
        let count = self.byte();
        let mut packet = vec![0x45; 60];
        if count & 128 != 0 {
          // From before the tunnel, with arbitrary bytes somewhere in it.
          packet = EARLIER.to_vec();
          let at = usize::from(self.byte()) % packet.len();
          let bytes = self.some();
          let end = packet.len().min(at + bytes.len());
          packet.splice(at..end, bytes);
        }
        for _ in 0..=count % 40 {
          self.tell(Input::Tun(Packet::new(&packet)));
        }
      }
      15 => {
        let task = self.task();
        let status = match self.byte() % 4 {
          0 => ScriptStatus::Exited(1),
          1 => ScriptStatus::Killed(9),
          2 => ScriptStatus::NotStarted("no script".into()),
          _ => ScriptStatus::Exited(0),
        };
        self.tell(Input::ScriptDone { task, status });
      }
      16 => {
        let task = self.task();
        let result = match self.byte() % 5 {
          0 => Err(HipError::TooBig),
          1 => Err(HipError::Exited(1)),
          2 => Err(HipError::Killed(9)),
          3 => Err(HipError::NotStarted("no wrapper".into())),
          _ => Ok(Bytes(self.some())),
        };
        self.tell(Input::HipDone { task, result });
      }
      17 => {
        let conn = self.conn();
        self.connected(conn);
      }
      18 => match self.byte() % 5 {
        0 => self.no_device = true,
        1 => self.tell(Input::TunFailed { error: "gone".into() }),
        2 => self.tell(Input::TunUp { name: "tun1".into() }),
        3 => self.tell(Input::TunProgramExited),
        _ => {
          let task = self.task();
          self.tell(Input::ResolveFailed { task });
        }
      },
      19 => {
        if self.byte() < 32 {
          self.tell(Input::Cancel);
        }
      }
      20 => {
        let back = u32::from(self.byte() % 3);
        let socket = UdpGen(self.last_socket.0.wrapping_sub(back));
        let error = NetError("refused".into());
        self.tell(Input::UdpError { socket, error });
      }
      21 => {
        // One that is not authentic, whole or known, or an authentic one with
        // an arbitrary inner packet, once or twice.
        let (kind, inner) = (self.byte(), self.some());
        if self.nlb && kind & 32 != 0 {
          return self.control_response(kind, &inner);
        }
        let next_header = [4, 41, 5, 99][usize::from(kind >> 6)];
        let mut datagram = self.peer.seal(&inner, next_header).to_vec();
        match kind % 5 {
          0 => datagram[20] ^= 1,
          1 => datagram.truncate(inner.len()),
          2 => datagram[0] ^= 1,
          3 => self.datagram(Packet::new(&datagram)),
          _ => {}
        }
        self.datagram(Packet::new(&datagram));
      }
      22 => match self.byte() % 3 {
        0 => self.no_socket = true,
        1 => self.no_sending = true,
        _ => self.no_sending = false,
      },
      _ => {
        for _ in 0..=self.byte() % 40 {
          let datagram = self.peer.seal(&OVER_ESP, 4);
          self.datagram(datagram);
        }
      }
    }
  }
}

/// One attempt, `proxied` or not.
pub(super) fn run(data: &[u8], proxied: bool) -> Reached {
  let Some((flags, bytes)) = data.split_first() else {
    return Reached::default();
  };
  let config = CoreConfig {
    hip: (flags & 1 == 0).then(|| HipConfig {
      interval: Duration::from_secs(if flags & 64 == 0 { 3600 } else { 30 }),
    }),
    rekey: if flags & 32 == 0 {
      RekeyPolicy::OnLoss
    } else {
      RekeyPolicy::Interval(Duration::from_secs(60))
    },
    reconnect_timeout: Duration::from_secs(if flags & 2 == 0 { 300 } else { 0 }),
    dpd: (flags & 4 == 0).then_some(3),
    proxy: proxied.then(|| {
      let proxy = Proxy::parse("http://proxy.example.com:3128").unwrap();
      proxy.with_login(ProxyLogin::new("jdoe", SECRET.to_owned())).unwrap()
    }),
    ..CoreConfig::new(
      "gw.example.com",
      Cookie::new(format!("authcookie={SECRET}&portal=p&user=u")),
    )
  };
  let mut run = Run {
    bytes,
    core: Core::new(config, Box::new(CountingRng(1))),
    now: Time::from_secs(100),
    owed: VecDeque::new(),
    last_conn: ConnId(0),
    last_task: TaskId(0),
    configuration: match (flags & 16 != 0, flags & 128 != 0) {
      (false, false) => CONFIG,
      (true, false) => ESP_CONFIG,
      (esp, true) => &NLB_CONFIGS[usize::from(esp)],
    },
    nlb: flags & 128 != 0,
    proxied,
    peer: Peer::new(),
    socket: None,
    last_socket: UdpGen(0),
    no_socket: false,
    no_sending: false,
    no_device: false,
    connect: None,
    device_up: false,
    from_device: false,
    greets: flags & 8 != 0,
    end: None,
    reached: Reached::default(),
  };
  run.tell(Input::Start { unix: 1_800_000_000 });
  while !run.bytes.is_empty() {
    run.step();
  }
  // Whatever came before, a cancel and a driver that does its work end it.
  run.tell(Input::Cancel);
  for _ in 0..20 {
    run.serve();
  }
  assert!(run.end.is_some(), "a cancel did not end the attempt");
  assert_eq!(run.core.poll_deadline(), None);
  run.reached
}

/// `core_inputs`: a decoder turns bytes into inputs, right and wrong ones, and
/// time steps. The invariants hold after each step, `End` is the last action,
/// no line carries the cookie or the proxy's password, the gateway takes every
/// datagram, and a cancel ends every attempt. The last byte says whether there
/// is a proxy, as the first one has no room for it.
pub fn core_inputs(data: &[u8]) {
  run(data, data.last().is_some_and(|byte| byte % 2 == 1));
}
