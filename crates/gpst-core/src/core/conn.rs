//! One role's connection to the gateway and the exchange on it: opening it
//! address by address, one request and its answer under a deadline, keep-alive
//! with one retry, and redirects (design §3.4).

use std::{
  collections::VecDeque,
  net::{IpAddr, SocketAddr},
  time::Duration,
};

use tunnel_types::{Proxy, ProxyKind};
use zeroize::Zeroizing;

use super::{
  io::{Action, ConnError, NetError},
  out::Out,
};
use crate::{
  Bytes, ConnId, CoreConfig, Failure, IpFamily, Line, Packet, TaskId, Time, VerifyPolicy,
  codec::{
    http::{self, CookieJar, HttpError, MAX_COOKIE_BYTES, MAX_COOKIES, Redirect, Response, ResponseParser},
    tunnel_get::{self, AnswerDecoder, Progress, Started},
  },
  esp::PathInfo,
  settings::Applied,
  verify::{self, Acceptance, Rejection},
};

/// The gateway as its last connection showed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Gateway {
  /// The proxy's address, with one: this machine sees no other.
  pub addr: IpAddr,
  /// This machine's address on the connection.
  pub local: IpAddr,
  pub path: PathInfo,
  /// The SHA-256 of its public key, which a connection beside the tunnel
  /// must show if nothing else speaks for its certificate.
  pub spki: [u8; 32],
}

/// Where the session is, and what it keeps from one connection to the next.
#[derive(Clone)]
pub(super) struct Site {
  pub host: String,
  pub port: u16,
  /// The address that took a connection. Every later one goes there.
  pub peer: Option<SocketAddr>,
  pub jar: CookieJar,
  pub gateway: Option<Gateway>,
  /// A TLS handshake succeeded in this attempt.
  pub served: bool,
  /// Why the last connection did not open, where the end of the attempt has
  /// a place for it.
  pub unsupported: Option<String>,
  pub rejected: Option<Rejection>,
}

impl Site {
  pub fn new(host: &str, port: u16) -> Site {
    Site {
      host: host.to_owned(),
      port,
      peer: None,
      jar: CookieJar::default(),
      gateway: None,
      served: false,
      unsupported: None,
      rejected: None,
    }
  }

  /// A redirect to another host or port. The way there is still that of the
  /// proxy, with one.
  fn switch(&mut self, host: String, port: u16, by_proxy: bool) {
    self.host = host;
    self.port = port;
    self.peer.take_if(|_| !by_proxy);
    self.jar.clear();
  }

  /// The host without the brackets of an IPv6 address.
  fn bare_host(&self) -> &str {
    self
      .host
      .strip_prefix('[')
      .and_then(|host| host.strip_suffix(']'))
      .unwrap_or(&self.host)
  }

  fn authority(&self) -> String {
    if self.port == 443 {
      self.host.clone()
    } else {
      format!("{}:{}", self.host, self.port)
    }
  }
}

/// What a link works with beside its own state.
pub(super) struct Cx<'a> {
  pub now: Time,
  pub config: &'a CoreConfig,
  pub csd_token: &'a str,
  pub verify: &'a VerifyPolicy,
  pub site: &'a mut Site,
  pub out: &'a mut Out,
}

/// What is asked of the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Request {
  Getconfig,
  HipCheck,
  HipReport,
  TunnelGet,
  Logout,
}

impl Request {
  /// Its path without the slash; the tunnel GET's comes from the gateway.
  fn path(self) -> &'static str {
    match self {
      Request::Getconfig => "ssl-vpn/getconfig.esp",
      Request::HipCheck => "ssl-vpn/hipreportcheck.esp",
      Request::HipReport => "ssl-vpn/hipreport.esp",
      Request::TunnelGet => "",
      Request::Logout => "ssl-vpn/logout.esp",
    }
  }

  /// What the gateway did not answer, in the line of a deadline that passed.
  fn what(self) -> &'static str {
    match self {
      Request::Getconfig => "the configuration request",
      Request::HipCheck => "the HIP check",
      Request::HipReport => "the HIP report",
      Request::TunnelGet => "the tunnel request",
      Request::Logout => "the logout",
    }
  }
}

/// How an exchange ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Outcome {
  /// The body of a 200 answer; None for a redirect, which reads as an empty
  /// answer.
  Body(Option<Bytes>),
  /// The connection is the tunnel now.
  Tunnel(Started),
  Failed(Failure),
}

enum Payload {
  /// A form to post, which holds the cookie.
  Form(Zeroizing<Vec<u8>>),
  /// The tunnel GET, which holds it too.
  Tunnel(Zeroizing<Vec<u8>>),
}

enum Reader {
  Http(Box<ResponseParser>),
  Tunnel(AnswerDecoder),
}

impl Payload {
  fn reader(&self) -> Reader {
    match self {
      Payload::Form(_) => Reader::Http(Box::default()),
      Payload::Tunnel(_) => Reader::Tunnel(AnswerDecoder::new()),
    }
  }
}

/// One request and its answer, over as many connections as it takes.
struct Exchange {
  request: Request,
  payload: Payload,
  reader: Reader,
  limit: Duration,
  deadline: Time,
  /// The request went out on a connection that had served another one, so a
  /// failure is tried once more on a new connection.
  reused: bool,
  lookup: Option<TaskId>,
  /// The addresses still to try.
  addrs: VecDeque<SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
  /// TCP, up to this time.
  Connecting(Time),
  /// The proxy's handshake.
  Proxy,
  /// That of TLS.
  Handshake,
  Open,
}

#[derive(Debug, Clone, Copy)]
struct Conn {
  id: ConnId,
  addr: SocketAddr,
  state: State,
}

/// A connection and the exchange on it, either of which may be missing.
#[derive(Default)]
pub(super) struct Link {
  conn: Option<Conn>,
  exchange: Option<Exchange>,
}

impl Link {
  pub fn conn(&self) -> Option<ConnId> {
    self.conn.map(|conn| conn.id)
  }

  pub fn is_open(&self) -> bool {
    self.conn.is_some_and(|conn| conn.state == State::Open)
  }

  pub fn has(&self, id: ConnId) -> bool {
    self.conn() == Some(id)
  }

  pub fn lookup(&self) -> Option<TaskId> {
    self.exchange.as_ref().and_then(|exchange| exchange.lookup)
  }

  pub fn exchanging(&self) -> bool {
    self.exchange.is_some()
  }

  pub fn deadline(&self) -> Option<Time> {
    let connect = self.conn.and_then(|conn| match conn.state {
      State::Connecting(until) => Some(until),
      State::Proxy | State::Handshake | State::Open => None,
    });
    let exchange = self.exchange.as_ref().map(|exchange| exchange.deadline);
    connect.into_iter().chain(exchange).min()
  }

  /// Posts `form`, on the open connection if there is one.
  pub fn post(&mut self, cx: &mut Cx<'_>, request: Request, form: Vec<u8>, limit: Duration) {
    self.start(cx, request, Payload::Form(Zeroizing::new(form)), limit);
  }

  /// Asks for the tunnel of this configuration, on the open connection if
  /// there is one.
  pub fn tunnel(&mut self, cx: &mut Cx<'_>, applied: &Applied, limit: Duration) {
    cx.out.line(Line::debug("Connecting to HTTPS tunnel endpoint ..."));
    let addresses = applied.nlb.then(|| applied.settings.addresses());
    let request = tunnel_get::request(&applied.tunnel_path, &cx.config.cookie, addresses);
    self.start(cx, Request::TunnelGet, Payload::Tunnel(request), limit);
  }

  fn start(&mut self, cx: &mut Cx<'_>, request: Request, payload: Payload, limit: Duration) {
    self.exchange = Some(Exchange {
      request,
      reader: payload.reader(),
      payload,
      limit,
      deadline: cx.now.after(limit),
      reused: self.is_open(),
      lookup: None,
      addrs: VecDeque::new(),
    });
    self.log_post(cx);
    if self.is_open() {
      self.send(cx);
    } else {
      self.open(cx);
    }
  }

  fn log_post(&self, cx: &mut Cx<'_>) {
    if let Some(exchange) = &self.exchange
      && let Payload::Form(_) = exchange.payload
    {
      let line = format!("POST https://{}/{}", cx.site.authority(), exchange.request.path());
      cx.out.line(Line::info(line));
    }
  }

  /// Lets go of the connection, whatever its state.
  pub fn close(&mut self, out: &mut Out) {
    if let Some(conn) = self.conn.take() {
      out.push(Action::Close { conn: conn.id });
    }
  }

  /// Gives up the exchange and the connection.
  pub fn abort(&mut self, out: &mut Out) {
    if let Some(task) = self.exchange.take().and_then(|exchange| exchange.lookup) {
      out.push(Action::Abandon { task });
    }
    self.close(out);
  }

  fn fail(&mut self, cx: &mut Cx<'_>, failure: Failure) -> Option<Outcome> {
    self.abort(cx.out);
    Some(Outcome::Failed(failure))
  }

  fn send(&mut self, cx: &mut Cx<'_>) {
    let (Some(conn), Some(exchange)) = (&self.conn, &self.exchange) else {
      return;
    };
    let post;
    let data = match &exchange.payload {
      Payload::Form(form) => {
        post = Zeroizing::new(http::post(
          &cx.site.host,
          cx.site.port,
          &cx.config.user_agent,
          &cx.site.jar,
          exchange.request.path(),
          form,
        ));
        &post
      }
      Payload::Tunnel(request) => request,
    };
    cx.out.push(Action::SendTls {
      conn: conn.id,
      data: Packet::new(data),
    });
  }

  fn open(&mut self, cx: &mut Cx<'_>) {
    if let Some(peer) = cx.site.peer {
      return self.connect(cx, peer);
    }
    if let Some(exchange) = &mut self.exchange {
      let task = cx.out.task();
      exchange.lookup = Some(task);
      // With a proxy the gateway's name is only for that one to look up.
      let (host, port) = match &cx.config.proxy {
        Some(proxy) => (proxy.host(), proxy.port()),
        None => (cx.site.bare_host(), cx.site.port),
      };
      cx.out.push(Action::Resolve {
        task,
        host: host.to_owned(),
        port,
      });
    }
  }

  fn connect(&mut self, cx: &mut Cx<'_>, addr: SocketAddr) {
    let id = cx.out.conn();
    self.conn = Some(Conn {
      id,
      addr,
      state: State::Connecting(cx.now.after(cx.config.limits.connect)),
    });
    cx.out.push(Action::Connect {
      conn: id,
      addr,
      server_name: cx.site.bare_host().to_owned(),
      port: cx.site.port,
      proxy: cx.config.proxy.clone(),
      verify: cx.verify.clone(),
      keeps_way: self
        .exchange
        .as_ref()
        .is_some_and(|exchange| exchange.request == Request::Logout),
    });
  }

  /// The addresses of the gateway or its proxy, or none when the lookup
  /// failed.
  pub fn resolved(&mut self, cx: &mut Cx<'_>, addrs: Vec<SocketAddr>) -> Option<Outcome> {
    let exchange = self.exchange.as_mut()?;
    exchange.lookup = None;
    if addrs.is_empty() {
      let host = cx.config.proxy.as_ref().map_or(cx.site.bare_host(), Proxy::host);
      cx.out
        .line(Line::error(format!("getaddrinfo failed for host '{host}'")));
    }
    exchange.addrs = in_order(addrs, cx.config.ip_family);
    self.next_address(cx)
  }

  fn next_address(&mut self, cx: &mut Cx<'_>) -> Option<Outcome> {
    match self.exchange.as_mut()?.addrs.pop_front() {
      Some(addr) => {
        let what = if cx.config.proxy.is_some() { "proxy" } else { "server" };
        let line = format!("Attempting to connect to {what} {addr}");
        cx.out.line(Line::debug(line));
        self.connect(cx, addr);
        None
      }
      None => {
        let host = cx.config.proxy.as_ref().map_or(cx.site.host.as_str(), Proxy::host);
        cx.out.line(Line::error(format!("Failed to connect to host {host}")));
        self.not_opened(cx, Failure::OutOfReach, true)
      }
    }
  }

  /// Without `cause`, the line before stays the last error line. The tunnel
  /// GET has no line of its own, so that it stays there too.
  fn not_opened(&mut self, cx: &mut Cx<'_>, failure: Failure, cause: bool) -> Option<Outcome> {
    let tunnel = |exchange: &Exchange| exchange.request == Request::TunnelGet;
    if !self.exchange.as_ref().is_some_and(tunnel) {
      let line = Line::error(format!("Failed to open HTTPS connection to {}", cx.site.host));
      cx.out.line(Line { cause, ..line });
    }
    self.fail(cx, failure)
  }

  /// TCP is up, so this address is the session's from here on.
  pub fn tcp_connected(&mut self, cx: &mut Cx<'_>) {
    if let Some(conn) = &mut self.conn
      && let State::Connecting(_) = conn.state
    {
      conn.state = State::Proxy;
      if cx.site.peer.is_none() {
        cx.site.peer = Some(conn.addr);
        cx.out.line(Line::info(format!("Connected to {}", conn.addr)));
      }
      if let Some(exchange) = &mut self.exchange {
        exchange.addrs.clear();
      }
      let Some(proxy) = &cx.config.proxy else {
        return self.proxy_connected(cx);
      };
      let kind = match proxy.kind() {
        ProxyKind::Http => "HTTP",
        ProxyKind::Socks5 => "SOCKS",
      };
      let Site { host, port, .. } = &*cx.site;
      let line = format!("Requesting {kind} proxy connection to {host}:{port}");
      cx.out.line(Line::info(line));
    }
  }

  /// The way to the gateway is open, so TLS starts.
  pub fn proxy_connected(&mut self, cx: &mut Cx<'_>) {
    if let Some(conn) = &mut self.conn
      && conn.state == State::Proxy
    {
      conn.state = State::Handshake;
      cx.out
        .line(Line::info(format!("SSL negotiation with {}", cx.site.host)));
    }
  }

  /// The handshake is done: the request goes out.
  pub fn connected(&mut self, cx: &mut Cx<'_>, gateway: Gateway, accepted: &Acceptance) {
    self.tcp_connected(cx);
    self.proxy_connected(cx);
    let Some(conn) = self.conn.as_mut().filter(|conn| conn.state == State::Handshake) else {
      return;
    };
    conn.state = State::Open;
    cx.site.gateway = Some(gateway);
    cx.site.served = true;
    cx.out.lines(verify::accepted_lines(accepted));
    let line = format!("Connected to HTTPS on {}", cx.site.host);
    cx.out.line(Line::info(line));
    self.send(cx);
  }

  pub fn connect_failed(&mut self, cx: &mut Cx<'_>, error: ConnError) -> Option<Outcome> {
    let conn = self.conn?;
    match conn.state {
      State::Connecting(_) if error.tcp() => self.address_failed(cx, conn.addr, &error),
      State::Connecting(_) | State::Proxy | State::Handshake => {
        // Its address took the connection.
        self.tcp_connected(cx);
        self.handshake_failed(cx, error)
      }
      State::Open => self.closed(cx, Some(NetError(error.to_string()))),
    }
  }

  /// No address but the next one is tried: once TCP is up, the handshake runs
  /// once.
  fn address_failed(&mut self, cx: &mut Cx<'_>, addr: SocketAddr, error: &ConnError) -> Option<Outcome> {
    self.close(cx.out);
    if cx.site.peer.is_some() {
      let whom = match &cx.config.proxy {
        Some(proxy) => format!("proxy {}", proxy.host()),
        None => format!("host {}", cx.site.host),
      };
      let line = format!("Failed to reconnect to {whom}: {error}");
      cx.out.line(Line::error(line));
      return self.not_opened(cx, Failure::OutOfReach, true);
    }
    cx.out.line(Line::info(format!("Failed to connect to {addr}: {error}")));
    self.next_address(cx)
  }

  fn handshake_failed(&mut self, cx: &mut Cx<'_>, error: ConnError) -> Option<Outcome> {
    let mut failure = Failure::OutOfReach;
    // The user is to see the pin and the reason of a refusal, where there is
    // a line with them, and what became of the token (design §6.6).
    let mut told = matches!(error, ConnError::CertRejected(_)) && matches!(cx.verify, VerifyPolicy::Main { .. });
    match error {
      ConnError::CertRejected(rejection) => {
        cx.out.lines(verify::rejected_lines(cx.verify, &rejection));
        cx.site.rejected = Some(rejection);
      }
      ConnError::Unsupported(reason) if !cx.site.served => {
        cx.out.line(Line::error(format!("SSL connection failure: {reason}")));
        failure = Failure::NotSupported(reason.clone());
        cx.site.unsupported = Some(reason);
      }
      ConnError::Proxy(reason) => {
        let proxy = cx.config.proxy.as_ref().map(Proxy::address).unwrap_or_default();
        cx.out.line(Line::error(format!("The proxy {proxy} {reason}")));
        told = true;
      }
      error => {
        failure = match error {
          ConnError::TokenGone => Failure::TokenGone,
          ConnError::PinRefused(_) => Failure::PinRefused,
          _ => failure,
        };
        told = failure.blames_token();
        cx.out.line(Line::error(format!("SSL connection failure: {error}")));
      }
    }
    self.not_opened(cx, failure, !told)
  }

  /// The bytes of a read. Without an exchange nothing was asked for: the next
  /// request would take them for its answer, so the connection goes.
  pub fn data(&mut self, cx: &mut Cx<'_>, data: &[u8]) -> Option<Outcome> {
    if !self.is_open() {
      return None;
    }
    let mut lines = Vec::new();
    let Some(exchange) = &mut self.exchange else {
      self.unasked(cx, data.len());
      return None;
    };
    match &mut exchange.reader {
      Reader::Http(parser) => {
        let result = parser.feed(data, &mut lines);
        let surplus = parser.surplus().len();
        cx.out.lines(lines);
        match result {
          Ok(None) => None,
          Ok(Some(response)) => {
            if surplus > 0 {
              self.unasked(cx, surplus);
            }
            self.answered(cx, response)
          }
          Err(error) => self.no_answer(cx, &error),
        }
      }
      Reader::Tunnel(decoder) => {
        let progress = decoder.feed(data, &mut lines);
        cx.out.lines(lines);
        match progress {
          Progress::Pending => None,
          Progress::Started(started) => {
            self.exchange = None;
            Some(Outcome::Tunnel(started))
          }
          Progress::Failed(failure) => self.fail(cx, failure),
        }
      }
    }
  }

  fn unasked(&mut self, cx: &mut Cx<'_>, len: usize) {
    cx.out.line(Line::debug(format!(
      "Closing the HTTPS connection: {len} bytes came that no request asked for"
    )));
    self.close(cx.out);
  }

  /// The gateway closed the connection, or it failed with `error`.
  pub fn closed(&mut self, cx: &mut Cx<'_>, error: Option<NetError>) -> Option<Outcome> {
    if !self.is_open() {
      // The driver tells of a connection that did not open otherwise.
      return self.connect_failed(cx, ConnError::Reset);
    }
    let Some(exchange) = &mut self.exchange else {
      cx.out.line(Line::debug("HTTPS socket closed by peer; reopening"));
      self.close(cx.out);
      return None;
    };
    if let Some(error) = &error {
      let line = format!("Failed to read from TLS/DTLS socket: {error}");
      cx.out.line(Line::error(line));
    }
    let mut lines = Vec::new();
    match &mut exchange.reader {
      Reader::Http(parser) => {
        let result = match error {
          Some(_) => Err(HttpError::Lost),
          None => parser.eof(&mut lines),
        };
        cx.out.lines(lines);
        match result {
          Ok(response) => self.answered(cx, response),
          Err(error) => self.no_answer(cx, &error),
        }
      }
      Reader::Tunnel(decoder) => {
        let failure = match error {
          Some(_) => {
            lines.push(Line::error("Error fetching GET-tunnel HTTPS response."));
            Failure::OutOfReach
          }
          None => decoder.eof(&mut lines),
        };
        cx.out.lines(lines);
        self.fail(cx, failure)
      }
    }
  }

  /// The answer broke off or broke the protocol. On a connection that had
  /// served a request before, the request gets one more try on a new one.
  fn no_answer(&mut self, cx: &mut Cx<'_>, error: &HttpError) -> Option<Outcome> {
    let line = match error {
      HttpError::Malformed(line) => line.clone(),
      HttpError::Closed => "Error reading HTTP response: the connection closed".to_owned(),
      HttpError::Lost => "Error reading HTTP response: the connection broke off".to_owned(),
    };
    cx.out.line(Line::error(line));
    let exchange = self.exchange.as_mut()?;
    if !exchange.reused {
      return self.fail(cx, error.failure());
    }
    exchange.reused = false;
    exchange.reader = exchange.payload.reader();
    self.close(cx.out);
    cx.out
      .line(Line::info("Retrying failed POST request on new connection"));
    self.log_post(cx);
    self.open(cx);
    None
  }

  fn answered(&mut self, cx: &mut Cx<'_>, response: Response) -> Option<Outcome> {
    self.exchange = None;
    let jar = &mut cx.site.jar;
    let set = response.cookies.iter().map(|(name, value)| jar.set(name, value));
    let dropped = set.filter(|kept| !kept).count();
    if dropped > 0 {
      cx.out.line(Line::warning(format!(
        "Cookies of the gateway dropped: {dropped}. A session keeps at most {MAX_COOKIES}, of {} KiB in all",
        MAX_COOKIE_BYTES / 1024
      )));
    }
    if response.close {
      self.close(cx.out);
    }
    let mut lines = Vec::new();
    let answer = http::answer(&response, &cx.site.host, cx.site.port, &mut lines);
    let outcome = match answer.body {
      Ok(body) => Outcome::Body(body.map(|body| Bytes(body.to_vec()))),
      Err(failure) => Outcome::Failed(failure),
    };
    cx.out.lines(lines);
    match answer.redirect {
      Some(Redirect::SwitchHost { host, port }) => {
        self.close(cx.out);
        cx.site.switch(host, port, cx.config.proxy.is_some());
        let line = format!("The session moves to {}", cx.site.authority());
        cx.out.line(Line::debug(line));
      }
      Some(Redirect::Ignored | Redirect::Failed) | None => {}
    }
    Some(outcome)
  }

  /// Ends what ran out of time by `cx.now`.
  pub fn on_time(&mut self, cx: &mut Cx<'_>) -> Option<Outcome> {
    let exchange = self.exchange.as_ref()?;
    if cx.now >= exchange.deadline {
      let at_the_proxy = self.conn.is_some_and(|conn| conn.state == State::Proxy);
      let proxy = cx.config.proxy.as_ref().filter(|_| at_the_proxy);
      let (who, what) = match proxy {
        Some(proxy) => (format!("proxy {}", proxy.address()), "the request for the gateway"),
        None => ("gateway".to_owned(), exchange.request.what()),
      };
      let limit = exchange.limit.as_secs();
      cx.out
        .line(Line::error(format!("The {who} did not answer {what} within {limit} s")));
      return self.fail(cx, Failure::OutOfReach);
    }
    let conn = self.conn?;
    match conn.state {
      State::Connecting(until) if cx.now >= until => self.address_failed(cx, conn.addr, &ConnError::TimedOut),
      State::Connecting(_) | State::Proxy | State::Handshake | State::Open => None,
    }
  }
}

/// The addresses with those of the preferred family first, each family in
/// the resolver's order.
fn in_order(addrs: Vec<SocketAddr>, family: IpFamily) -> VecDeque<SocketAddr> {
  let (mut first, second): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|addr| match family {
    IpFamily::System => true,
    IpFamily::V4 => addr.is_ipv4(),
    IpFamily::V6 => addr.is_ipv6(),
  });
  first.extend(second);
  first.into()
}
