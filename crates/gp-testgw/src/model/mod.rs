//! The gateway as a sans-IO state machine. A shell feeds it what came in on
//! its connections and its UDP socket, with the time, and carries out what it
//! asks for. The real shell runs it on loopback sockets; a virtual-time shell
//! can run it against a core without any I/O.

use std::{
  collections::VecDeque,
  mem,
  net::{IpAddr, SocketAddr},
  time::Duration,
};

use crate::{
  esp::{EspCodec, OpenError, OpensslEsp, ReplayWindow, Sa, Suite},
  frame::{self, Frame, FrameDecoder},
  http::{self, HttpRequest},
  icmp::Echo,
  nlb::{self, Expected, Families, Line, ResponseFault},
  records::{
    Arrival, Carrier, ConfigRecord, Connection, ControlRequest, Departure, NlbSecrets, Records, Request, RequestKind,
  },
  rng::{Rng, keyed},
  scenario::{Answer, At, Fault, Location, NlbElement, Setup},
  tcp,
};

/// The most plaintext a TLS record carries: a request longer than that comes
/// in several, even in strict mode.
const MAX_RECORD: usize = 16 * 1024;

/// What a listener does with a SYN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerState {
  /// It takes connections.
  Open,
  /// Its backlog is full, so a SYN goes unanswered.
  Full,
  /// Nothing listens, so a SYN gets a reset.
  Refusing,
}

/// What a shell tells the model. Connections are numbered from 0 in the
/// order the shell accepted them, over both listeners.
#[derive(Debug)]
pub enum Input<'a> {
  Accepted {
    conn: usize,
    listener: usize,
  },
  /// The header of the ClientHello came on a connection that was told to
  /// hold its handshake.
  ClientHello {
    conn: usize,
  },
  /// The TLS handshake is done.
  Handshake {
    conn: usize,
  },
  /// What one read of the connection gave: one TLS record in the real shell.
  Bytes {
    conn: usize,
    data: &'a [u8],
  },
  /// The client closed the connection, or it failed.
  Closed {
    conn: usize,
  },
  /// The gateway refused a renegotiation; whether the client then closed
  /// the connection within 1 s.
  Renegotiation {
    conn: usize,
    client_closed: bool,
  },
  Datagram {
    from: SocketAddr,
    data: &'a [u8],
  },
  /// Time passed.
  Tick,
}

/// What the model asks a shell to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
  /// Run the TLS handshake of a new connection.
  StartTls {
    conn: usize,
  },
  /// Read the header of the ClientHello, report it, and answer nothing.
  HoldHandshake {
    conn: usize,
  },
  /// Write `data` in one TLS record.
  Send {
    conn: usize,
    data: Vec<u8>,
  },
  Close {
    conn: usize,
  },
  /// Read nothing more from the connection.
  StopReading {
    conn: usize,
  },
  Datagram {
    to: SocketAddr,
    data: Vec<u8>,
  },
  /// Close the UDP socket.
  CloseUdp,
  Listener {
    listener: usize,
    state: ListenerState,
  },
}

/// The ports the configurations and the redirects name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addresses {
  pub port: u16,
  pub udp_port: u16,
  pub second_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
  Handshake,
  Http,
  Tunnel,
  Closed,
}

#[derive(Debug)]
struct Conn {
  phase: Phase,
  buffer: Vec<u8>,
  /// Whether the bytes in `buffer` came in whole records, as a request
  /// longer than one record does.
  split_ok: bool,
  decoder: FrameDecoder,
  /// Outputs that wait for their time: behind a first-answer delay, or an
  /// outage.
  held: VecDeque<(Duration, Output)>,
  awaiting_first_answer: bool,
  not_read: bool,
}

#[derive(Debug, Clone)]
struct Keys {
  c2s: Sa,
  s2c: Sa,
  /// The client's sequence numbers under `c2s`.
  c2s_window: ReplayWindow,
  s2c_seq: u32,
  answered_probes: u32,
}

/// What the control side of the UDP socket knows of the latest
/// configuration, when that has all NLB elements.
struct Control {
  hs_key: Vec<u8>,
  enc_hs_key: String,
  tunnel_opaque: String,
  requests: u32,
  /// The client's addresses until a response reaches it: a request can have
  /// left before that.
  before: (Option<String>, Option<String>),
}

/// An input that came during an outage and waits for its end.
#[derive(Debug)]
enum Frozen {
  Bytes(usize, Vec<u8>),
  Closed(usize),
}

pub struct GatewayModel {
  setup: Setup,
  addresses: Addresses,
  rng: Rng,
  codec: Box<dyn EspCodec>,
  now: Duration,
  conns: Vec<Conn>,
  keys: Option<Keys>,
  previous: Option<Keys>,
  out: VecDeque<Output>,
  records: Records,
  listeners: [ListenerState; 2],
  udp_open: bool,
  /// How often each fault applied, by its index.
  used: Vec<u32>,
  frozen: Vec<Frozen>,
  in_outage: bool,
  /// The path of the tunnel GET, as the latest configuration that named one
  /// gave it.
  tunnel_path: Option<String>,
  /// The `user` and `authcookie` fields of the latest getconfig, which a
  /// tunnel GET repeats.
  cookie_fields: String,
  /// The client's addresses in the tunnel, as the gateway gave them last.
  ip: Option<String>,
  ipv6: Option<String>,
  control: Option<Control>,
}

impl GatewayModel {
  pub fn new(setup: Setup, addresses: Addresses) -> GatewayModel {
    GatewayModel::with_codec(setup, addresses, Box::new(OpensslEsp))
  }

  /// A model that seals and opens ESP with `codec` instead of its own.
  pub fn with_codec(setup: Setup, addresses: Addresses, codec: Box<dyn EspCodec>) -> GatewayModel {
    let mut model = GatewayModel {
      rng: Rng::new(setup.seed),
      used: vec![0; setup.faults.len()],
      setup,
      addresses,
      codec,
      now: Duration::ZERO,
      conns: Vec::new(),
      keys: None,
      previous: None,
      out: VecDeque::new(),
      records: Records::default(),
      listeners: [ListenerState::Open; 2],
      udp_open: true,
      frozen: Vec::new(),
      in_outage: false,
      tunnel_path: None,
      cookie_fields: String::new(),
      ip: None,
      ipv6: None,
      control: None,
    };
    model.on_time();
    model
  }

  pub fn setup(&self) -> &Setup {
    &self.setup
  }

  pub fn records(&self) -> &Records {
    &self.records
  }

  /// The latest time the model was given.
  pub fn now(&self) -> Duration {
    self.now
  }

  /// The client's outbound and inbound SA of the latest configuration.
  pub fn keys(&self) -> Option<(&Sa, &Sa)> {
    self.keys.as_ref().map(|keys| (&keys.c2s, &keys.s2c))
  }

  pub fn listener(&self, listener: usize) -> ListenerState {
    self.listeners[listener]
  }

  pub fn handle(&mut self, now: Duration, input: Input<'_>) {
    self.now = self.now.max(now);
    self.on_time();
    match input {
      Input::Accepted { conn, listener } => self.on_accepted(conn, listener),
      Input::ClientHello { conn } => {
        let connection = &mut self.records.connections[conn];
        connection.client_hello = Some(self.now);
        connection.silent = Some(self.now);
      }
      Input::Handshake { conn } => {
        self.records.connections[conn].handshake = Some(self.now);
        if self.conns[conn].phase == Phase::Handshake {
          self.conns[conn].phase = Phase::Http;
        }
      }
      Input::Bytes { conn, data } => self.on_bytes(conn, data),
      Input::Closed { conn } => self.on_closed(conn),
      Input::Renegotiation { conn, client_closed } => {
        self.records.connections[conn].renegotiation = Some(client_closed);
      }
      Input::Datagram { from, data } => self.on_datagram(from, data),
      Input::Tick => {}
    }
    self.on_time();
    if let Some(kept) = self.setup.packets_kept {
      self.records.keep_last(kept);
    }
  }

  pub fn poll_output(&mut self) -> Option<Output> {
    self.out.pop_front()
  }

  /// When the model next needs a tick: a held answer, or the start or end of
  /// a fault.
  pub fn deadline(&self) -> Option<Duration> {
    let held = self
      .conns
      .iter()
      .filter_map(|conn| conn.held.front().map(|(due, _)| *due));
    let points = self
      .setup
      .faults
      .iter()
      .flat_map(points)
      .filter_map(|at| at.time(&self.records));
    held.chain(points).filter(|time| *time > self.now).min()
  }

  fn reached(&self, at: At) -> bool {
    at.time(&self.records).is_some_and(|time| self.now >= time)
  }

  fn active(&self, from: At, until: Option<At>) -> bool {
    self.reached(from) && !until.is_some_and(|until| self.reached(until))
  }

  fn has(&self, wanted: impl Fn(&Fault) -> bool) -> bool {
    self.setup.faults.iter().any(wanted)
  }

  fn outage(&self) -> bool {
    self.setup.faults.iter().any(|fault| match fault {
      Fault::Outage { from, until } => self.active(*from, Some(*until)),
      _ => false,
    })
  }

  /// Bring the time-driven state up to `now`.
  fn on_time(&mut self) {
    let outage = self.outage();
    if self.in_outage && !outage {
      self.in_outage = false;
      for frozen in mem::take(&mut self.frozen) {
        match frozen {
          Frozen::Bytes(conn, data) => self.on_bytes(conn, &data),
          Frozen::Closed(conn) => self.on_closed(conn),
        }
      }
    }
    self.in_outage = outage;
    self.update_listeners();

    let udp_closed = self.has(|fault| matches!(fault, Fault::UdpClosed { at } if self.reached(*at)));
    if self.udp_open && udp_closed {
      self.udp_open = false;
      self.out.push_back(Output::CloseUdp);
    }
    if self.has(|fault| matches!(fault, Fault::TunnelNotRead { at } if self.reached(*at))) {
      for conn in 0..self.conns.len() {
        self.stop_reading_tunnel(conn);
      }
    }
    for index in 0..self.setup.faults.len() {
      if let Fault::CloseTunnel { at } = self.setup.faults[index]
        && self.used[index] == 0
        && self.reached(at)
      {
        self.used[index] = 1;
        for conn in 0..self.conns.len() {
          if self.conns[conn].phase == Phase::Tunnel {
            self.emit(Output::Close { conn });
          }
        }
      }
    }
    self.release();
  }

  fn update_listeners(&mut self) {
    let gone = self.has(|fault| matches!(fault, Fault::ListenerGoneAfterFirstConnection))
      && !self.records.connections.is_empty();
    let refusing = gone
      || self.has(|fault| match fault {
        Fault::NoListener => true,
        Fault::ListenerRefuses { from, until } => self.active(*from, *until),
        _ => false,
      });
    let full = self.in_outage || self.has(|fault| matches!(fault, Fault::BacklogFull));
    let main = match (refusing, full) {
      (true, _) => ListenerState::Refusing,
      (false, true) => ListenerState::Full,
      (false, false) => ListenerState::Open,
    };
    let second = if self.in_outage {
      ListenerState::Full
    } else {
      ListenerState::Open
    };
    for (listener, state) in [(0, main), (1, second)] {
      if self.listeners[listener] != state {
        self.listeners[listener] = state;
        self.out.push_back(Output::Listener { listener, state });
      }
    }
  }

  /// Send the held outputs whose time has come.
  fn release(&mut self) {
    if self.in_outage {
      return;
    }
    for conn in 0..self.conns.len() {
      while self.conns[conn].held.front().is_some_and(|(due, _)| *due <= self.now) {
        let (_, output) = self.conns[conn].held.pop_front().unwrap();
        self.emit(output);
      }
    }
  }

  fn emit(&mut self, output: Output) {
    if let Output::Close { conn } = output {
      if self.conns[conn].phase == Phase::Closed {
        return;
      }
      self.conns[conn].phase = Phase::Closed;
      self.conns[conn].held.clear();
      self.records.connections[conn].closed_by_gateway = Some(self.now);
    }
    self.out.push_back(output);
  }

  /// Send `output` on its connection, behind what waits there. The first
  /// answer on a connection waits for the first-answer delay.
  fn queue(&mut self, conn: usize, output: Output) {
    let delay = self.setup.faults.iter().find_map(|fault| match fault {
      Fault::FirstAnswerDelay { from_connection, delay } if conn >= *from_connection => Some(*delay),
      _ => None,
    });
    let now = self.now;
    let in_outage = self.in_outage;
    let state = &mut self.conns[conn];
    if state.phase == Phase::Closed {
      return;
    }
    let mut due = now;
    if mem::take(&mut state.awaiting_first_answer) {
      due += delay.unwrap_or_default();
    }
    if let Some((last, _)) = state.held.back() {
      due = due.max(*last);
    }
    if due > now || in_outage || !state.held.is_empty() {
      state.held.push_back((due, output));
    } else {
      self.emit(output);
    }
  }

  fn send(&mut self, conn: usize, data: Vec<u8>) {
    self.queue(conn, Output::Send { conn, data });
  }

  fn violation(&mut self, violation: String) {
    self.records.violations.push(violation);
  }

  fn on_accepted(&mut self, conn: usize, listener: usize) {
    assert_eq!(
      conn,
      self.conns.len(),
      "connections are numbered in the order they came"
    );
    self.records.connections.push(Connection {
      listener,
      accepted: self.now,
      ..Connection::default()
    });
    let delayed =
      self.has(|fault| matches!(fault, Fault::FirstAnswerDelay { from_connection, .. } if conn >= *from_connection));
    self.conns.push(Conn {
      phase: Phase::Handshake,
      buffer: Vec::new(),
      split_ok: true,
      decoder: FrameDecoder::default(),
      held: VecDeque::new(),
      awaiting_first_answer: delayed,
      not_read: false,
    });
    if self.has(|fault| matches!(fault, Fault::ClosedAtAccept { connections } if connections.contains(conn))) {
      self.emit(Output::Close { conn });
    } else if self.has(|fault| matches!(fault, Fault::SilentHandshake { connections } if connections.contains(conn))) {
      self.out.push_back(Output::HoldHandshake { conn });
    } else {
      self.out.push_back(Output::StartTls { conn });
    }
  }

  fn on_closed(&mut self, conn: usize) {
    if self.in_outage {
      self.frozen.push(Frozen::Closed(conn));
      return;
    }
    let connection = &mut self.records.connections[conn];
    if connection.closed_by_client.is_none() && connection.closed_by_gateway.is_none() {
      connection.closed_by_client = Some(self.now);
    }
    self.conns[conn].phase = Phase::Closed;
    self.conns[conn].held.clear();
  }

  fn on_bytes(&mut self, conn: usize, data: &[u8]) {
    if self.in_outage {
      self.frozen.push(Frozen::Bytes(conn, data.to_vec()));
      return;
    }
    match self.conns[conn].phase {
      Phase::Http => self.on_http(conn, data),
      Phase::Tunnel => self.on_tunnel(conn, data),
      Phase::Handshake | Phase::Closed => {}
    }
  }

  fn on_http(&mut self, conn: usize, data: &[u8]) {
    let state = &mut self.conns[conn];
    let continued_ok = state.buffer.is_empty() || state.split_ok;
    state.buffer.extend_from_slice(data);
    let mut index = 0;
    loop {
      let state = &mut self.conns[conn];
      match http::parse(&state.buffer) {
        Err(error) => {
          self.violation(format!("connection {conn}: {}", error.0));
          self.emit(Output::Close { conn });
          return;
        }
        Ok(None) => {
          state.split_ok = continued_ok && data.len() == MAX_RECORD;
          return;
        }
        Ok(Some((request, used))) => {
          let whole = index == 0 && continued_ok && used == state.buffer.len();
          state.buffer.drain(..used);
          state.split_ok = true;
          if self.setup.strict && !whole {
            let kind = RequestKind::of(&request);
            self.violation(format!(
              "connection {conn}: {kind:?} did not come in a TLS record of its own"
            ));
          }
          index += 1;
          self.on_request(conn, request);
          match self.conns[conn].phase {
            Phase::Http => {}
            Phase::Tunnel => {
              let rest = mem::take(&mut self.conns[conn].buffer);
              if !rest.is_empty() {
                self.on_tunnel(conn, &rest);
              }
              return;
            }
            Phase::Handshake | Phase::Closed => return,
          }
        }
      }
    }
  }

  fn on_request(&mut self, conn: usize, request: HttpRequest) {
    let kind = RequestKind::of(&request);
    if let Err(fault) = self.check_request(kind, &request) {
      self.violation(format!("connection {conn}: {fault}"));
    }
    if kind == RequestKind::Getconfig {
      self.cookie_fields = cookie_fields(&request.body);
    }
    let opening = self.records.connections[conn].requests.is_empty();
    self.records.connections[conn].requests.push(Request {
      at: self.now,
      kind,
      http: request,
    });
    let ended = self.has(|fault| matches!(fault, Fault::SessionEnded { from } if self.reached(*from)));
    let answer = match kind {
      RequestKind::Getconfig if ended => Some(Answer::Status(403)),
      RequestKind::TunnelGet if ended => Some(Answer::Status(502)),
      _ => self.answer_fault(kind, conn, opening),
    };
    match answer {
      Some(answer) => self.answer_with(conn, kind, answer),
      None => self.answer(conn, kind),
    }
  }

  /// Whether the latest configuration has NLB elements.
  fn nlb_is_on(&self) -> bool {
    let n = self.records.configs.len() as u32;
    self.setup.nlb.as_ref().is_some_and(|nlb| nlb.is_on(n))
  }

  /// What is wrong with the target of a tunnel GET, or with the addresses a
  /// request gives as the client's own. The cookie can stand anywhere in a
  /// request that is wrong, so no error repeats a value from one.
  fn check_request(&self, kind: RequestKind, request: &HttpRequest) -> Result<(), String> {
    let fields = match kind {
      RequestKind::TunnelGet => return self.check_tunnel_target(&request.target),
      RequestKind::Getconfig => ["preferred-ip", "preferred-ipv6"],
      RequestKind::HipCheck | RequestKind::HipReport => ["client-ip", "client-ipv6"],
      RequestKind::Logout | RequestKind::Other => return Ok(()),
    };
    if self.setup.nlb.is_none() || self.records.configs.is_empty() {
      return Ok(());
    }
    for (name, address) in fields.into_iter().zip([&self.ip, &self.ipv6]) {
      let value = http::form_value(&request.body, name).unwrap_or_default();
      let address = address.as_deref().unwrap_or_default();
      if value != address {
        return Err(format!("{kind:?} with another {name} than {address:?}"));
      }
    }
    Ok(())
  }

  /// The tunnel GET reads `GET <ssl-tunnel-url>?<user and authcookie>`, and
  /// with NLB `install=yes` and the client's addresses follow.
  fn check_tunnel_target(&self, target: &str) -> Result<(), String> {
    let path = self.tunnel_path.as_deref();
    let Some(query) = path
      .and_then(|path| target.strip_prefix(path))
      .and_then(|rest| rest.strip_prefix('?'))
    else {
      let asked = target.split(['?', '&', '=', '%']).next().unwrap_or_default();
      return Err(format!("a tunnel GET for {asked:?}, while the tunnel path is {path:?}"));
    };
    let behind_cookie = query.strip_prefix(&self.cookie_fields);
    let Some(rest) = behind_cookie.filter(|rest| rest.is_empty() || rest.starts_with('&')) else {
      return Err("a tunnel GET without the user and authcookie of the getconfig".into());
    };
    let mut expected = String::new();
    if self.nlb_is_on() {
      expected.push_str("&install=yes");
      for (name, address) in [("preferred-ip", &self.ip), ("preferred-ipv6", &self.ipv6)] {
        if let Some(address) = address {
          expected.push_str(&format!("&{name}={}", address.replace(':', "%3a")));
        }
      }
    }
    if rest != expected {
      let same = rest.bytes().zip(expected.bytes()).take_while(|(a, b)| a == b).count();
      return Err(format!(
        "a tunnel GET with {} bytes behind the cookie, which leave {expected:?} at byte {same}",
        rest.len()
      ));
    }
    Ok(())
  }

  fn answer_fault(&mut self, kind: RequestKind, conn: usize, opening: bool) -> Option<Answer> {
    for (index, fault) in self.setup.faults.iter().enumerate() {
      if let Fault::Answer {
        request,
        connections,
        opening_only,
        times,
        answer,
      } = fault
        && *request == kind
        && connections.contains(conn)
        && (opening || !opening_only)
        && times.is_none_or(|times| self.used[index] < times)
      {
        self.used[index] += 1;
        return Some(answer.clone());
      }
    }
    None
  }

  fn answer_with(&mut self, conn: usize, kind: RequestKind, answer: Answer) {
    match answer {
      Answer::Drop => self.queue(conn, Output::Close { conn }),
      Answer::Silent => self.records.connections[conn].silent = Some(self.now),
      Answer::Status(status) => self.send(conn, http::response(status, &[], b"")),
      Answer::Redirect(location) => {
        let location = self.location(&location);
        self.send(conn, http::response(302, &[("Location", &location)], b""));
      }
      Answer::Error(text) => {
        let body = format!("<response status=\"error\"><error>{}</error></response>", escape(&text));
        self.send(conn, http::response(200, &[], body.as_bytes()));
      }
      Answer::PreloginError(text) => {
        let body = format!(
          "<prelogin-response><status>Error</status><msg>{}</msg></prelogin-response>",
          escape(&text)
        );
        self.send(conn, http::response(200, &[], body.as_bytes()));
      }
      Answer::Body(body) => {
        if kind == RequestKind::Getconfig
          && let Some(path) = element_text(&body, "ssl-tunnel-url")
        {
          self.tunnel_path = Some(path);
        }
        self.send(conn, http::response(200, &[], body.as_bytes()));
      }
    }
  }

  fn answer(&mut self, conn: usize, kind: RequestKind) {
    let ok = |body: &str| http::response(200, &[], body.as_bytes());
    match kind {
      RequestKind::Getconfig => {
        let config = self.new_config(conn);
        self.send(conn, ok(&config));
      }
      RequestKind::HipCheck => {
        let needed = if self.has(|fault| matches!(fault, Fault::HipReportNeeded)) {
          "yes"
        } else {
          "no"
        };
        let body = format!("<response><hip-report-needed>{needed}</hip-report-needed></response>");
        self.send(conn, ok(&body));
      }
      RequestKind::HipReport | RequestKind::Logout => self.send(conn, ok("<response status=\"success\"/>")),
      RequestKind::TunnelGet => {
        self.conns[conn].phase = Phase::Tunnel;
        let line = self.setup.nlb.as_ref().and_then(|nlb| nlb.line);
        self.records.connections[conn].tunnel = Some(self.now);
        self.records.connections[conn].nlb_line = line.is_some();
        if let Some(line) = line {
          self.ip = Some(nlb::VIP.into());
          if line == Line::Both {
            self.ipv6 = Some(nlb::VIP6.into());
          }
        }
        self.send(
          conn,
          line.map_or_else(|| b"START_TUNNEL".to_vec(), |line| line.text().into_bytes()),
        );
        if self.has(|fault| matches!(fault, Fault::TunnelNotRead { at } if self.reached(*at))) {
          self.stop_reading_tunnel(conn);
        }
      }
      RequestKind::Other => self.send(conn, http::response(404, &[], b"")),
    }
  }

  fn stop_reading_tunnel(&mut self, conn: usize) {
    let state = &mut self.conns[conn];
    if state.phase == Phase::Tunnel && !state.not_read {
      state.not_read = true;
      self.out.push_back(Output::StopReading { conn });
    }
  }

  fn location(&self, location: &Location) -> String {
    match location {
      Location::Verbatim(value) => value.clone(),
      Location::ThisPort { host, path } => format!("https://{host}:{}{path}", self.addresses.port),
      Location::SecondListener { path } => {
        let port = self
          .addresses
          .second_port
          .expect("a redirect to a second listener that is not there");
        format!("https://127.0.0.1:{port}{path}")
      }
    }
  }

  /// A new configuration: new keys for both directions, which replace the
  /// previous ones at once. Returns its XML.
  fn new_config(&mut self, conn: usize) -> String {
    let n = self.records.configs.len() as u32 + 1;
    let keys = self.setup.esp.map(|suite| self.new_keys(suite));
    self.previous = mem::replace(&mut self.keys, keys);
    if let Some(path) = &self.setup.config.ssl_tunnel_url {
      self.tunnel_path = Some(path.clone());
    }
    self.records.configs.push(ConfigRecord {
      n,
      at: self.now,
      conn,
      c2s: self.keys.as_ref().map(|keys| keys.c2s.clone()),
      s2c: self.keys.as_ref().map(|keys| keys.s2c.clone()),
      nlb: None,
    });
    if n == 1 || self.setup.nlb.as_ref().is_none_or(|nlb| nlb.repeats_the_first_address) {
      self.ip = self.setup.config.ip_address.clone();
      self.ipv6 = self.setup.config.ip_address_v6.clone();
    }
    let nlb = self.new_nlb_elements(n);
    self.config_xml(&nlb)
  }

  /// The NLB elements of configuration `n`, with new keys and texts. The two
  /// texts have what a client must keep, white space, and what it must
  /// decode, an entity.
  fn new_nlb_elements(&mut self, n: u32) -> String {
    self.control = None;
    let Some(nlb) = self.setup.nlb.as_ref().filter(|nlb| nlb.is_on(n)) else {
      return String::new();
    };
    let control = Control {
      hs_key: self.rng.bytes(nlb.hs_key_bits / 8),
      enc_hs_key: format!(" enc & hs-key\n{n}\n"),
      tunnel_opaque: format!("opaque\t<{n}> "),
      requests: 0,
      before: (self.ip.clone(), self.ipv6.clone()),
    };
    if let Some(config) = self.records.configs.last_mut() {
      config.nlb = Some(NlbSecrets {
        hs_key: control.hs_key.clone(),
        enc_hs_key: control.enc_hs_key.clone(),
        tunnel_opaque: control.tunnel_opaque.clone(),
        tunnel_info: Vec::new(),
      });
    }
    let mut xml = format!(
      "<default-gateway>{}</default-gateway><connected-gw-ip>{}</connected-gw-ip>\
       <in-tunnel-gw-cert-chksum>{}</in-tunnel-gw-cert-chksum>",
      nlb::DEFAULT_GATEWAY,
      nlb::CONNECTED_GW_IP,
      nlb::CERT_CHECKSUM
    );
    for element in &nlb.elements {
      xml.push_str(&match element {
        NlbElement::HsKey => key("hs-key", &control.hs_key),
        NlbElement::EncHsKey => format!("<enc-hs-key>{}</enc-hs-key>", escape(&control.enc_hs_key)),
        NlbElement::TunnelOpaque => format!(
          "<tunnel-opaque><val>{}</val><valid-period>3600</valid-period></tunnel-opaque>",
          escape(&control.tunnel_opaque)
        ),
      });
    }
    let whole = NlbElement::ALL.iter().all(|element| nlb.elements.contains(element));
    self.control = (whole && nlb.hs_key_bits == 256).then_some(control);
    xml
  }

  fn new_keys(&mut self, suite: Suite) -> Keys {
    let mut taken: Vec<u32> = self
      .records
      .configs
      .iter()
      .flat_map(|config| [&config.c2s, &config.s2c])
      .flatten()
      .map(|sa| sa.spi)
      .collect();
    let mut sa = |rng: &mut Rng| {
      let spi = loop {
        let spi = (rng.next_u64() >> 32) as u32;
        if spi != 0 && !taken.contains(&spi) {
          taken.push(spi);
          break spi;
        }
      };
      Sa {
        spi,
        suite,
        enc_key: rng.bytes(suite.enc_key_len()),
        mac_key: rng.bytes(suite.mac_key_len()),
      }
    };
    let c2s = sa(&mut self.rng);
    let s2c = sa(&mut self.rng);
    Keys {
      c2s,
      s2c,
      c2s_window: ReplayWindow::default(),
      s2c_seq: 0,
      answered_probes: 0,
    }
  }

  fn config_xml(&self, nlb: &str) -> String {
    let template = &self.setup.config;
    let mut xml = String::from("<response status=\"success\">");
    let mut element = |name: &str, value: &Option<String>| {
      if let Some(value) = value {
        xml.push_str(&format!("<{name}>{}</{name}>", escape(value)));
      }
    };
    element("ssl-tunnel-url", &template.ssl_tunnel_url);
    element("ip-address", &self.ip);
    element("netmask", &template.netmask);
    element("ip-address-v6", &self.ipv6);
    element("gw-address", &template.gw_address);
    element("gw-address-v6", &template.gw_address_v6);
    element("timeout", &template.timeout);
    element("lifetime", &template.lifetime);
    element("mtu", &template.mtu);
    for (list, members) in [("dns", &template.dns), ("access-routes", &template.access_routes)] {
      if !members.is_empty() {
        xml.push_str(&format!("<{list}>"));
        for member in members {
          xml.push_str(&format!("<member>{}</member>", escape(member)));
        }
        xml.push_str(&format!("</{list}>"));
      }
    }
    xml.push_str(&template.extra);
    if let Some(keys) = &self.keys {
      let suite = keys.c2s.suite;
      xml.push_str(&format!(
        "<ipsec><udp-port>{}</udp-port><ipsec-mode>esp-tunnel</ipsec-mode><enc-algo>{}</enc-algo>",
        self.addresses.udp_port,
        suite.enc_algo()
      ));
      if let Some(hmac) = suite.hmac_algo() {
        xml.push_str(&format!("<hmac-algo>{hmac}</hmac-algo>"));
      }
      xml.push_str(&format!(
        "<c2s-spi>0x{:08x}</c2s-spi><s2c-spi>0x{:08x}</s2c-spi>",
        keys.c2s.spi, keys.s2c.spi
      ));
      if !suite.is_gcm() {
        xml.push_str(&key("akey-s2c", &keys.s2c.mac_key));
      }
      xml.push_str(&key("ekey-s2c", &keys.s2c.enc_key));
      if !suite.is_gcm() {
        xml.push_str(&key("akey-c2s", &keys.c2s.mac_key));
      }
      xml.push_str(&key("ekey-c2s", &keys.c2s.enc_key));
      xml.push_str("</ipsec>");
    }
    xml.push_str(nlb);
    xml.push_str("</response>");
    xml
  }

  fn on_tunnel(&mut self, conn: usize, data: &[u8]) {
    let state = &mut self.conns[conn];
    let continued = !state.decoder.is_empty();
    state.decoder.push(data);
    let mut frames = 0;
    loop {
      match self.conns[conn].decoder.next_frame() {
        Ok(Some(frame)) => {
          frames += 1;
          self.on_frame(conn, frame);
        }
        Ok(None) => break,
        Err(error) => {
          self.violation(format!("connection {conn}: {error:?}"));
          self.emit(Output::Close { conn });
          return;
        }
      }
    }
    if self.setup.strict && (continued || frames != 1 || !self.conns[conn].decoder.is_empty()) {
      self.violation(format!(
        "connection {conn}: a TLS record of {} bytes with {frames} frames, continued: {continued}",
        data.len()
      ));
    }
  }

  fn on_frame(&mut self, conn: usize, frame: Frame) {
    match frame {
      Frame::Keepalive(header) => {
        self.records.connections[conn].keepalives += 1;
        self.send(conn, header.to_vec());
      }
      Frame::Data { ethertype, packet } => {
        if self.setup.strict && protocol(&packet).is_none_or(|(_, expected)| expected != ethertype) {
          self.violation(format!(
            "connection {conn}: ethertype {ethertype:#06x} on {}",
            describe(&packet)
          ));
        }
        let echo = Echo::parse(&packet).filter(|echo| echo.request);
        self.records.arrivals.push(Arrival {
          at: self.now,
          carrier: Carrier::Tls,
          conn: Some(conn),
          spi: None,
          seq: None,
          probe: false,
          echo: echo.as_ref().map(|echo| (echo.id, echo.seq)),
          len: packet.len(),
        });
        if let Some(echo) = echo {
          self.records.departures.push(Departure {
            at: self.now,
            carrier: Carrier::Tls,
            spi: None,
            seq: None,
            probe: false,
            echo: Some((echo.id, echo.seq)),
          });
          let reply = frame::data(&echo.reply().packet());
          self.send(conn, reply);
        } else if let Some(answer) = tcp::answer(&packet) {
          self.send(conn, frame::data(&answer));
        }
      }
    }
  }

  /// Whether `echo` is a probe that the gateway answers. With NLB that is one
  /// from the client's address to the private gateway, and any other echo to
  /// an address of the gateway is an error.
  fn is_probe(&self, echo: &Echo) -> Result<bool, String> {
    if !self.nlb_is_on() {
      return Ok(self.is_probe_without_nlb(echo));
    }
    let (client, gateway) = match echo.destination {
      IpAddr::V4(_) => (&self.ip, nlb::PRIVATE_GATEWAY),
      IpAddr::V6(_) => (&self.ipv6, nlb::PRIVATE_GATEWAY6),
    };
    let is = |address: IpAddr, text: &str| text.parse() == Ok(address);
    if is(echo.destination, gateway)
      && client.as_deref().is_some_and(|client| is(echo.source, client))
      && echo.payload == nlb::PROBE_PAYLOAD
    {
      return Ok(true);
    }
    let config = &self.setup.config;
    let others = [
      &config.ip_address,
      &config.ip_address_v6,
      &config.gw_address,
      &config.gw_address_v6,
    ];
    let own = [
      nlb::DEFAULT_GATEWAY,
      nlb::CONNECTED_GW_IP,
      nlb::VIP,
      nlb::VIP6,
      nlb::PRIVATE_GATEWAY,
      nlb::PRIVATE_GATEWAY6,
    ];
    let mut addresses = others.into_iter().flatten().map(String::as_str).chain(own);
    if addresses.any(|address| is(echo.destination, address)) {
      return Err(format!(
        "an echo from {} to {} with {} bytes, while the client has {:?} and the gateway {gateway}",
        echo.source,
        echo.destination,
        echo.payload.len(),
        client
      ));
    }
    Ok(false)
  }

  fn is_probe_without_nlb(&self, echo: &Echo) -> bool {
    let probe_address = match echo.destination {
      IpAddr::V4(_) => &self.setup.config.gw_address,
      IpAddr::V6(_) => &self.setup.config.gw_address_v6,
    };
    echo.request
      && probe_address
        .as_deref()
        .and_then(|address| address.parse::<IpAddr>().ok())
        == Some(echo.destination)
  }

  fn on_datagram(&mut self, from: SocketAddr, data: &[u8]) {
    let ignored = self.has(|fault| matches!(fault, Fault::EspIgnored { from } if self.reached(*from)));
    if self.in_outage || ignored || !self.udp_open {
      self.records.esp.ignored += 1;
      return;
    }
    if self.setup.nlb.is_some() && data.starts_with(&nlb::NOT_ESP) {
      self.on_control_request(from, data);
      return;
    }
    let Some(keys) = &self.keys else {
      self.records.esp.unknown_spi += 1;
      return;
    };
    let spi = data.get(..4).map(|spi| u32::from_be_bytes(spi.try_into().unwrap()));
    if spi != Some(keys.c2s.spi) {
      self.records.esp.unknown_spi += 1;
      self.records.esp.last_unknown_spi = spi;
      return;
    }
    let opened = match self.codec.open(&keys.c2s, data) {
      Ok(opened) => opened,
      Err(OpenError::Forged) => {
        self.records.esp.forged += 1;
        return;
      }
      Err(OpenError::Short | OpenError::Malformed) => {
        self.records.esp.malformed += 1;
        return;
      }
    };
    let echo = Echo::parse(&opened.inner).filter(|echo| echo.request);
    let probe = match echo.as_ref().map_or(Ok(false), |echo| self.is_probe(echo)) {
      Ok(probe) => probe,
      Err(fault) => {
        self.violation(fault);
        return;
      }
    };
    let (id, seq) = echo.as_ref().map_or_else(
      || (fnv(&opened.inner), 0),
      |echo| (u64::from(echo.id), u64::from(echo.seq)),
    );
    let mut bad_spi = None;
    for fault in &self.setup.faults {
      if let Fault::EspLoss {
        from,
        rate,
        bad_spi: instead,
      } = fault
        && self.reached(*from)
        && keyed(self.setup.seed, 0, id, seq) < *rate
      {
        match instead {
          Some(instead) => bad_spi = Some(*instead),
          None => {
            self.records.esp.lost += 1;
            return;
          }
        }
      }
    }
    if let Some(keys) = &mut self.keys
      && !keys.c2s_window.accept(opened.seq)
    {
      self.records.esp.replayed += 1;
      if self.setup.strict {
        self.violation(format!(
          "ESP sequence number {} under SPI {:#010x} is repeated or too old",
          opened.seq, opened.spi
        ));
      }
      return;
    }
    if self.setup.strict && protocol(&opened.inner).is_none_or(|(expected, _)| expected != opened.next_header) {
      self.violation(format!(
        "ESP sequence number {}: next header {} on {}",
        opened.seq,
        opened.next_header,
        describe(&opened.inner)
      ));
    }
    self.records.arrivals.push(Arrival {
      at: self.now,
      carrier: Carrier::Esp,
      conn: None,
      spi: Some(opened.spi),
      seq: Some(opened.seq),
      probe,
      echo: echo.as_ref().map(|echo| (echo.id, echo.seq)),
      len: opened.inner.len(),
    });
    let Some(echo) = echo else {
      return;
    };
    if !self.answers(&echo, probe) {
      return;
    }
    if probe {
      if let Some(keys) = &mut self.keys {
        keys.answered_probes += 1;
      }
      self.records.esp_up.get_or_insert(self.now);
    }
    self.send_esp(from, &echo, probe, bad_spi);
  }

  fn on_control_request(&mut self, from: SocketAddr, data: &[u8]) {
    let (Some(control), Some(nlb)) = (&mut self.control, &self.setup.nlb) else {
      self.violation("a control request, though the configuration has not all NLB elements".into());
      return;
    };
    let expected = Expected {
      enc_hs_key: &control.enc_hs_key,
      tunnel_opaque: &control.tunnel_opaque,
      ip: self.ip.as_deref(),
      ipv6: self.ipv6.as_deref(),
    };
    let before = Expected {
      ip: control.before.0.as_deref(),
      ipv6: control.before.1.as_deref(),
      ..expected
    };
    let checked = nlb::check_request(data, &expected);
    let time = match checked.or_else(|fault| nlb::check_request(data, &before).map_err(|_| fault)) {
      Ok(time) => time,
      Err(fault) => {
        self.violation(format!("a control request with a fault: {fault}"));
        return;
      }
    };
    control.requests += 1;
    let side = nlb.control;
    let answered = side.answers_from.is_some_and(|first| control.requests >= first);
    self.records.control_requests.push(ControlRequest {
      at: self.now,
      config: self.records.configs.len() as u32,
      time,
      answered,
    });
    if !answered {
      return;
    }
    let families = Families {
      ipv4: self.ip.is_some(),
      ipv6: self.ipv6.is_some(),
    };
    let mut iv = [0; 12];
    self.rng.fill(&mut iv);
    let data = nlb::response(side.framing, side.fault, &control.hs_key, &iv, families);
    if let Some(secrets) = self.records.configs.last_mut().and_then(|config| config.nlb.as_mut()) {
      secrets.tunnel_info.push(nlb::tunnel_info(families, side.fault));
    }
    let valid = match side.fault {
      None => true,
      Some(ResponseFault::NoIpv4) => !families.ipv4,
      Some(ResponseFault::NoIpv6) => !families.ipv6,
      Some(_) => false,
    };
    if valid {
      self.ip = self.ip.take().map(|_| nlb::VIP.into());
      self.ipv6 = self.ipv6.take().map(|_| nlb::VIP6.into());
    }
    self.out.push_back(Output::Datagram { to: from, data });
  }

  /// Whether the gateway answers this echo over ESP now.
  fn answers(&self, echo: &Echo, probe: bool) -> bool {
    let answered_probes = self.keys.as_ref().map_or(0, |keys| keys.answered_probes);
    !self.setup.faults.iter().any(|fault| match fault {
      Fault::ProbesUnanswered { from, first_answered } => {
        probe && self.reached(*from) && !(*first_answered && answered_probes == 0)
      }
      Fault::DataUnanswered { from } => !probe && self.reached(*from),
      Fault::DataAnsweredOneIn { from, k } => !probe && self.reached(*from) && !echo.seq.is_multiple_of((*k).max(1)),
      _ => false,
    })
  }

  fn send_esp(&mut self, to: SocketAddr, echo: &Echo, probe: bool, bad_spi: Option<u32>) {
    let stray_every = self.setup.faults.iter().find_map(|fault| match fault {
      Fault::StraysOnOldSpi { every } => Some((*every).max(1)),
      _ => None,
    });
    let Some(keys) = &mut self.keys else {
      return;
    };
    keys.s2c_seq = keys.s2c_seq.wrapping_add(1);
    let seq = keys.s2c_seq;
    let stray = stray_every.is_some_and(|every| seq.is_multiple_of(every)) && self.previous.is_some();
    let sa = if stray {
      self.previous.as_ref().unwrap().s2c.clone()
    } else {
      keys.s2c.clone()
    };
    let iv = self.rng.bytes(sa.suite.iv_len());
    let reply = echo.reply().packet();
    let (next_header, _) = protocol(&reply).expect("an echo reply is an IP packet");
    let mut datagram = self.codec.seal(&sa, seq, &iv, &reply, next_header);
    if let Some(bad_spi) = bad_spi {
      datagram[..4].copy_from_slice(&bad_spi.to_be_bytes());
    }
    self.records.departures.push(Departure {
      at: self.now,
      carrier: Carrier::Esp,
      spi: Some(bad_spi.unwrap_or(sa.spi)),
      seq: Some(seq),
      probe,
      echo: Some((echo.id, echo.seq)),
    });
    self.out.push_back(Output::Datagram { to, data: datagram });
  }
}

/// The points of a fault on the timeline.
fn points(fault: &Fault) -> Vec<At> {
  match fault {
    Fault::Outage { from, until } => vec![*from, *until],
    Fault::ListenerRefuses { from, until } => [Some(*from), *until].into_iter().flatten().collect(),
    Fault::EspLoss { from, .. }
    | Fault::ProbesUnanswered { from, .. }
    | Fault::DataAnsweredOneIn { from, .. }
    | Fault::DataUnanswered { from }
    | Fault::EspIgnored { from }
    | Fault::SessionEnded { from } => vec![*from],
    Fault::UdpClosed { at } | Fault::TunnelNotRead { at } | Fault::CloseTunnel { at } => vec![*at],
    _ => Vec::new(),
  }
}

/// The ESP next header and the GPST ethertype of an IP packet.
fn protocol(packet: &[u8]) -> Option<(u8, u16)> {
  match packet.first()? >> 4 {
    4 => Some((4, 0x0800)),
    6 => Some((41, 0x86dd)),
    _ => None,
  }
}

fn describe(packet: &[u8]) -> String {
  match packet.first() {
    Some(byte) => format!("a packet of IP version {}", byte >> 4),
    None => "an empty packet".to_owned(),
  }
}

/// The `user` and `authcookie` fields of a getconfig, in its order.
fn cookie_fields(body: &[u8]) -> String {
  let body = String::from_utf8_lossy(body);
  let fields = body.split('&');
  let fields = fields.filter(|field| field.starts_with("user=") || field.starts_with("authcookie="));
  fields.collect::<Vec<_>>().join("&")
}

/// A key as a configuration has it.
fn key(name: &str, bytes: &[u8]) -> String {
  let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
  format!("<{name}><bits>{}</bits><val>{hex}</val></{name}>", bytes.len() * 8)
}

fn escape(text: &str) -> String {
  text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The text of the first `<name>` element of `xml`, with the predefined
/// entities decoded.
fn element_text(xml: &str, name: &str) -> Option<String> {
  let open = format!("<{name}>");
  let start = xml.find(&open)? + open.len();
  let end = start + xml[start..].find(&format!("</{name}>"))?;
  let text = &xml[start..end];
  Some(
    text
      .replace("&lt;", "<")
      .replace("&gt;", ">")
      .replace("&quot;", "\"")
      .replace("&apos;", "'")
      .replace("&amp;", "&"),
  )
}

/// A key for the loss of a packet that is no echo.
fn fnv(bytes: &[u8]) -> u64 {
  bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
    (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
  })
}

#[cfg(test)]
mod tests;
