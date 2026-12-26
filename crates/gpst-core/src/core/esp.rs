//! The tunnel over ESP: the probes that bring it up, its packets, its dead
//! peer detection and health, and the fallback to TLS (design §3.6 to §3.8).

use std::{
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
  time::Duration,
};

use tunnel_types::cparse;

use super::{
  Core, Violation,
  conn::Outcome,
  data::Plane,
  io::{Action, NetError},
  nlb::{self, NlbControl},
  out::Cargo,
};
use crate::{
  Failure, Line, Packet, Rng, Time, UdpGen,
  esp::{
    Inbound, Outbound, Probe,
    health::Verdict,
    sa::{self, Dropped, InboundCounts, SaError, SealError},
  },
  settings::{Applied, Esp, Settings},
  timers::{Due, Keepalive},
};

/// The probes that open an attempt with new keys.
const BURST: u32 = 3;
/// A probe is repeated while the counter is at most this.
const REPEATS: u32 = 5;
const REPEAT_AFTER: Duration = Duration::from_secs(1);
/// How long the probes rest before the device is up, after reading the socket
/// failed.
const STEP_WITHOUT_DEVICE: Duration = Duration::from_secs(1);

/// What went over ESP, probes and their answers included, and what the
/// client dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EspCounts {
  /// Authentic, new datagrams of the gateway.
  pub received: u64,
  /// Datagrams that left this machine.
  pub sent: u64,
  /// The probes among them.
  pub probes: u64,
  pub answers: u64,
  pub unknown_spi: u64,
  pub forged: u64,
  pub stale: u64,
  pub malformed: u64,
  /// Datagrams that did not leave: the socket refused them or did not open.
  pub send_errors: u64,
  pub receive_errors: u64,
}

impl EspCounts {
  fn plus(self, other: EspCounts) -> EspCounts {
    EspCounts {
      received: self.received.saturating_add(other.received),
      sent: self.sent.saturating_add(other.sent),
      probes: self.probes.saturating_add(other.probes),
      answers: self.answers.saturating_add(other.answers),
      unknown_spi: self.unknown_spi.saturating_add(other.unknown_spi),
      forged: self.forged.saturating_add(other.forged),
      stale: self.stale.saturating_add(other.stale),
      malformed: self.malformed.saturating_add(other.malformed),
      send_errors: self.send_errors.saturating_add(other.send_errors),
      receive_errors: self.receive_errors.saturating_add(other.receive_errors),
    }
  }
}

fn count(counter: &mut u64) {
  *counter = counter.saturating_add(1);
}

fn uncount(counter: &mut u64) {
  *counter = counter.saturating_sub(1);
}

enum State {
  /// No probe is answered yet, or ESP failed.
  Probing,
  /// ESP carries the tunnel.
  Up(Keepalive),
}

/// The security associations of one configuration, and how far ESP is.
pub(super) struct Association {
  /// Without the keys, which are in the associations.
  pub(super) applied: Applied,
  outbound: Outbound,
  inbound: Inbound,
  pub(super) probe: Probe,
  /// The control exchange that comes before the probes with NLB.
  pub(super) nlb: Option<NlbControl>,
  remote: SocketAddr,
  /// When the configuration came.
  configured: Time,
  /// When the burst went out, or the last new attempt began; None after a
  /// pause, for a time long ago.
  attempt: Option<Time>,
  pub(super) socket: Option<UdpGen>,
  /// The next probe's sequence number.
  counter: u32,
  /// The last burst or bring-up probe, or the last data packet that left.
  pub(super) last_tx: Time,
  state: State,
  /// When reading the socket failed, until the next step: this one sends no
  /// probe.
  resting: Option<Time>,
  /// Why ESP no longer carries the tunnel.
  stopped: Option<&'static str>,
  counts: EspCounts,
}

/// What the last line of an association tells.
pub(super) struct Retired {
  spi_out: u32,
  spi_in: u32,
  last_unknown_spi: u32,
  lasted: Duration,
  why: &'static str,
  counts: EspCounts,
}

impl Retired {
  pub fn line(&self) -> Line {
    let EspCounts {
      received,
      sent,
      probes,
      answers,
      unknown_spi,
      forged,
      stale,
      malformed,
      send_errors,
      receive_errors,
    } = self.counts;
    Line::info(format!(
      "ESP keys 0x{:08x}/0x{:08x} retired after {} s ({}): in {received}, out {sent}, probes {answers}/{probes} \
       answered; dropped {unknown_spi} with an unknown SPI (last 0x{:08x}), {forged} not authentic, {stale} old or \
       repeated, {malformed} malformed; {send_errors} send errors, {receive_errors} receive errors",
      self.spi_out,
      self.spi_in,
      self.lasted.as_secs(),
      self.why,
      self.last_unknown_spi,
    ))
  }
}

/// The address the probes for `target` come from. Without one that parses it
/// is all ones for IPv4 and all zeros for IPv6.
pub(super) fn source(target: IpAddr, settings: &Settings) -> IpAddr {
  let addr = settings.addr.as_deref().unwrap_or_default().as_bytes();
  let addr6 = settings.addr6.as_deref().unwrap_or_default().as_bytes();
  match target {
    IpAddr::V4(_) => cparse::inet_aton(addr).unwrap_or(Ipv4Addr::BROADCAST).into(),
    IpAddr::V6(_) => cparse::inet_pton6(addr6).unwrap_or(Ipv6Addr::UNSPECIFIED).into(),
  }
}

impl Association {
  pub fn new(applied: &Applied, esp: &Esp, configured: Time, rng: &mut dyn Rng) -> Result<Association, SaError> {
    let (outbound, inbound) = sa::install(&esp.keys, rng)?;
    let source = source(esp.probe_target, &applied.settings);
    let probe = match esp.exchange {
      Some(_) => Probe::nlb(source, esp.probe_target),
      None => Probe::new(esp.keys.suite, source, esp.probe_target),
    };
    Ok(Association {
      applied: Applied {
        esp: None,
        ..applied.clone()
      },
      outbound,
      inbound,
      // The source is of the target's family.
      probe: probe.ok_or(SaError::Key)?,
      nlb: esp.exchange.clone().map(NlbControl::new),
      remote: esp.target,
      configured,
      attempt: Some(configured),
      socket: None,
      counter: 0,
      last_tx: configured,
      state: State::Probing,
      resting: None,
      stopped: None,
      counts: EspCounts::default(),
    })
  }

  pub fn is_up(&self) -> bool {
    matches!(self.state, State::Up(_))
  }

  /// Notes `why` it no longer carries the tunnel, if it did.
  fn note_stop(&mut self, why: &'static str) {
    if self.is_up() {
      self.stopped = Some(why);
    }
  }

  /// As if the gateway had sent something now.
  pub fn heard(&mut self, now: Time) {
    if let State::Up(timers) = &mut self.state {
      timers.received(now);
    }
  }

  /// Whether the sequence numbers are nearly used up.
  pub fn wants_rekey(&self) -> bool {
    self.outbound.wants_rekey()
  }

  /// The SPI of what goes out.
  pub fn spi(&self) -> u32 {
    self.outbound.spi()
  }

  pub fn socket(&self) -> Option<UdpGen> {
    self.socket
  }

  pub fn counts(&self) -> EspCounts {
    let InboundCounts {
      packets,
      unknown_spi,
      last_unknown_spi: _,
      forged,
      stale,
      malformed,
    } = self.inbound.counts();
    EspCounts {
      received: packets,
      unknown_spi,
      forged,
      stale,
      malformed,
      ..self.counts
    }
  }

  /// Room for so many packets of the MTU, or of 1500 bytes when that is
  /// unknown, as far as the socket option goes.
  fn send_buffer(&self, packets: usize) -> usize {
    let mtu = usize::try_from(self.applied.settings.mtu).ok().filter(|mtu| *mtu > 0);
    let most = usize::try_from(i32::MAX).unwrap_or(usize::MAX);
    mtu.unwrap_or(1500).saturating_mul(packets).min(most)
  }

  fn may_repeat(&self) -> bool {
    self.counter <= REPEATS
  }

  /// Whether `long` has passed since the attempt began.
  fn attempt_lasted(&self, long: Duration, now: Time) -> bool {
    self.attempt.is_none_or(|attempt| now >= attempt.after(long))
  }

  fn retired(&self, now: Time, why: &'static str) -> Retired {
    Retired {
      spi_out: self.outbound.spi(),
      spi_in: self.inbound.spi(),
      last_unknown_spi: self.inbound.counts().last_unknown_spi,
      lasted: now.since(self.configured),
      why: self.stopped.unwrap_or(why),
      counts: self.counts(),
    }
  }

  #[cfg(test)]
  pub fn outbound(&mut self) -> &mut Outbound {
    &mut self.outbound
  }
}

impl Core {
  /// The setup gave keys, so ESP is to carry the tunnel.
  pub(super) fn start_esp(&mut self, association: Association) {
    self.out.spi = Some(association.spi());
    self.plane = Plane::Esp(Box::new(association));
    self.setup_succeeded();
    self.out.line(Line::debug("Send ESP probes"));
    for seq in 0..BURST {
      self.probe(seq, Cargo::Probe);
    }
    if let Plane::Esp(esp) = &mut self.plane {
      esp.attempt = Some(self.now);
      esp.last_tx = self.now;
    }
  }

  /// Sends the probe `seq`, on a new socket if there is none. With NLB
  /// something else may come first.
  pub(super) fn probe(&mut self, seq: u32, cargo: Cargo) {
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    esp.counter = seq;
    if esp.socket.is_none() {
      let socket = self.out.socket();
      let local = self.site.gateway.map(|gateway| gateway.local);
      esp.socket = Some(socket);
      self.out.push(Action::OpenUdp {
        socket,
        local: local.filter(|local| local.is_ipv4() == esp.remote.is_ipv4()),
        remote: esp.remote,
        send_buffer: esp.send_buffer(self.config.limits.queue),
      });
    }
    if !self.nlb_lets_probe() {
      return;
    }
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    let packet = esp.probe.packet(seq, &mut *self.rng);
    let next_header = esp.probe.next_header();
    if !self.seal(packet, Some(next_header), cargo) {
      self.out.line(Line::debug("Failed to send ESP probe"));
    }
  }

  /// Sends the probe after the last one.
  fn next_probe(&mut self, cargo: Cargo) {
    if let Plane::Esp(esp) = &self.plane {
      self.probe(esp.counter.saturating_add(1), cargo);
    }
  }

  /// Seals `packet` for the driver; whether that worked.
  pub(super) fn seal(&mut self, packet: Packet, next_header: Option<u8>, cargo: Cargo) -> bool {
    let Plane::Esp(esp) = &mut self.plane else {
      return false;
    };
    let Some(socket) = esp.socket else {
      return false;
    };
    let mut lines = Vec::new();
    let sealed = esp.outbound.seal(packet, next_header, &mut *self.rng, &mut lines);
    self.out.lines(lines);
    match sealed {
      Ok(datagram) => {
        count(&mut esp.counts.sent);
        match cargo {
          Cargo::Data => self.health.sent(self.now),
          Cargo::Probe | Cargo::HealthProbe => count(&mut esp.counts.probes),
          Cargo::Keepalive(_) => {
            count(&mut esp.counts.probes);
            self.out.line(nlb::keepalive_line(esp.probe.target(), datagram.len()));
          }
          // It goes out as it is.
          Cargo::Request(_) => {}
        }
        self.out.send(socket, datagram, cargo);
        return true;
      }
      Err(SealError::Cipher) => self.out.line(Line::error(SealError::Cipher.to_string())),
      // The random source's line is there already, and the last sequence
      // number leads to TLS.
      Err(SealError::Rng | SealError::Exhausted) => {}
    }
    false
  }

  /// Sends what waits over ESP, up to the last sequence number.
  pub(super) fn flush_esp(&mut self) {
    while matches!(&self.plane, Plane::Esp(esp) if esp.is_up() && !esp.outbound.exhausted())
      && let Some(packet) = self.queue.pop_front()
    {
      self.seal(packet, None, Cargo::Data);
    }
    if let Plane::Esp(esp) = &mut self.plane
      && esp.outbound.exhausted()
    {
      esp.stopped = Some("sequence numbers used up");
      self.out.line(Line::info(SealError::Exhausted.to_string()));
      if !self.rekey_goes_on() {
        self.fall_back();
      }
    }
  }

  /// The datagram that the driver took last left this machine.
  pub(super) fn datagram_left(&mut self) {
    match (self.out.taken(), &mut self.plane) {
      (Some((_, Cargo::Data)), Plane::Esp(esp)) => esp.last_tx = self.now,
      (Some((_, Cargo::HealthProbe)), _) => self.health.probe_left(),
      (Some((socket, cargo @ (Cargo::Request(_) | Cargo::Keepalive(_)))), _) => self.nlb_left(socket, cargo),
      _ => {}
    }
  }

  /// It did not.
  pub(super) fn send_failed(&mut self, socket: UdpGen, error: &NetError) {
    let Some((_, cargo)) = self.out.taken().filter(|(taken, _)| *taken == socket) else {
      return;
    };
    self.not_sent(cargo);
    match cargo {
      Cargo::Data => self
        .out
        .line(Line::error(format!("Failed to send ESP packet: {error}"))),
      Cargo::Probe | Cargo::HealthProbe => self.out.line(Line::debug("Failed to send ESP probe")),
      Cargo::Request(_) | Cargo::Keepalive(_) => self.nlb_not_left(socket, cargo, error),
    }
  }

  /// Takes back what [`Core::seal`] counted. If the association ended in the
  /// step that sent the datagram, its line waits behind that, and the totals
  /// have its counts already.
  fn not_sent(&mut self, cargo: Cargo) {
    // Nothing counted it.
    if matches!(cargo, Cargo::Request(_)) {
      return;
    }
    let correct = |counts: &mut EspCounts| {
      uncount(&mut counts.sent);
      if cargo != Cargo::Data {
        uncount(&mut counts.probes);
      }
      count(&mut counts.send_errors);
    };
    if let Some(retired) = self.out.retired() {
      correct(&mut retired.counts);
      correct(&mut self.counters.esp);
    } else if let Plane::Esp(esp) = &mut self.plane {
      correct(&mut esp.counts);
    }
    if cargo == Cargo::Data {
      self.health.unsent();
    }
  }

  /// The next probe tries another socket.
  pub(super) fn udp_not_opened(&mut self, socket: UdpGen, error: &NetError) {
    let dropped = self.out.not_opened(socket);
    let current = matches!(&self.plane, Plane::Esp(esp) if esp.socket == Some(socket));
    if current || !dropped.is_empty() {
      self.out.line(Line::error(format!("Connect UDP socket: {error}")));
    }
    for cargo in dropped {
      self.not_sent(cargo);
    }
    if let Plane::Esp(esp) = &mut self.plane
      && current
    {
      esp.socket = None;
      esp.state = State::Probing;
      if let Some(nlb) = &mut esp.nlb {
        nlb.not_opened();
      }
    }
  }

  /// Reading the socket failed. No probe goes out in this step, and the health
  /// does not count it.
  pub(super) fn udp_failed(&mut self, socket: UdpGen, error: &NetError) {
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    if esp.socket != Some(socket) {
      return;
    }
    self.out.line(Line::error(format!("ESP receive error: {error}")));
    count(&mut esp.counts.receive_errors);
    esp.resting = Some(self.now);
    self.lose_esp("receive error");
  }

  /// Another step begins, so the probes go on.
  pub(super) fn end_rest(&mut self) {
    if let Plane::Esp(esp) = &mut self.plane {
      esp.resting = None;
    }
  }

  /// ESP failed: a prepared rekey goes on without it, or else its probes do.
  fn lose_esp(&mut self, why: &'static str) {
    if let Plane::Esp(esp) = &mut self.plane {
      esp.note_stop(why);
    }
    if !self.rekey_goes_on() {
      self.stop_esp(why);
    }
  }

  /// ESP goes back to its probes, with the same keys and counter, and the
  /// next one opens a new socket.
  fn stop_esp(&mut self, why: &'static str) {
    self.stop_background();
    if self.close_udp() {
      self.nlb_udp_closed();
    }
    if let Plane::Esp(esp) = &mut self.plane {
      esp.note_stop(why);
      esp.state = State::Probing;
    }
  }

  /// Whether there was a socket to close.
  fn close_udp(&mut self) -> bool {
    let Plane::Esp(esp) = &mut self.plane else {
      return false;
    };
    let socket = esp.socket.take();
    if let Some(socket) = socket {
      self.out.push(Action::CloseUdp { socket });
    }
    socket.is_some()
  }

  /// A pause leaves the keys, and the time of the attempt lies long ago; false
  /// without an association.
  pub(super) fn pause_esp(&mut self) -> bool {
    self.stop_esp("pause");
    match &mut self.plane {
      Plane::Esp(esp) => {
        esp.attempt = None;
        true
      }
      // Its tunnel GET was given up.
      Plane::Fallback(_) => {
        self.plane = Plane::Off;
        false
      }
      Plane::Off | Plane::Tls(_) => false,
    }
  }

  pub(super) fn datagram(&mut self, socket: UdpGen, datagram: Packet) {
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    // One of a socket that is closed.
    if esp.socket != Some(socket) || self.nlb_response(datagram.data()) {
      return;
    }
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    let stray = esp.nlb.as_ref().and_then(|nlb| nlb.stray(datagram.data()));
    let opened = match esp.inbound.open(datagram) {
      Ok(opened) => opened,
      Err(dropped) => {
        if let (Some(nlb), Some(line), Dropped::Short | Dropped::UnknownSpi(_)) = (&mut esp.nlb, stray, &dropped) {
          nlb.told_of_stray();
          self.out.line(line);
        }
        return self.dropped(&dropped);
      }
    };
    // Before its control exchange an NLB gateway has nothing to answer.
    let asked = esp.nlb.as_ref().is_none_or(NlbControl::answered);
    let answer = asked && esp.probe.is_answer(opened.packet.data());
    self.health.received(self.now, answer, esp.is_up());
    esp.heard(self.now);
    if answer {
      count(&mut esp.counts.answers);
      if let Some(line) = esp.nlb.as_mut().and_then(NlbControl::restored) {
        self.out.line(line);
      }
      if !esp.is_up() {
        self.esp_up();
      }
      return;
    }
    // Before the device is on its way nothing takes the packet.
    if self.scripts.brought_up() {
      self.deliver(opened.packet);
    }
  }

  fn dropped(&mut self, dropped: &Dropped) {
    self.health.dropped(dropped);
    if let Plane::Esp(esp) = &mut self.plane
      && let Some(line) = esp.inbound.report(dropped)
    {
      self.out.line(line);
    }
  }

  /// A probe is answered: ESP carries the tunnel, and the main connection
  /// goes.
  fn esp_up(&mut self) {
    if let Plane::Esp(esp) = &mut self.plane {
      // On ESP there is dead peer detection alone, and no keepalive.
      esp.state = State::Up(Keepalive::new(esp.applied.settings.dpd, Duration::ZERO, self.now));
      esp.stopped = None;
    }
    self.out.line(Line::info("ESP session established with server"));
    self.main.close(&mut self.out);
    self
      .out
      .line(Line::info("ESP tunnel connected; exiting HTTPS mainloop."));
    self.health.started(self.now);
  }

  /// When the timers of ESP are due. They stand still while nobody reads the
  /// socket.
  pub(super) fn esp_deadline(&self) -> Option<Time> {
    let Plane::Esp(esp) = &self.plane else {
      return None;
    };
    if !self.accepts_data() {
      return None;
    }
    let (first, second) = match &esp.state {
      State::Up(timers) => (timers.deadline(), self.health.deadline()),
      // An attempt falls back to TLS before a new one is due.
      State::Probing => (
        match esp.resting {
          Some(failed) => (!self.scripts.brought_up()).then(|| failed.after(STEP_WITHOUT_DEVICE)),
          None => esp.may_repeat().then(|| esp.last_tx.after(REPEAT_AFTER)),
        },
        esp.attempt.map(|attempt| attempt.after(self.config.limits.esp_wait)),
      ),
    };
    first.into_iter().chain(second).min()
  }

  /// What ESP does in each step: it watches the peer, then sends the probes
  /// that are due, then makes way for TLS.
  pub(super) fn esp_on_time(&mut self) {
    if self.accepts_data() {
      self.watch_esp();
      self.bring_up_esp();
    }
  }

  /// Dead peer detection and the health.
  fn watch_esp(&mut self) {
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    let State::Up(timers) = &mut esp.state else {
      return;
    };
    match timers.poll(self.now, true) {
      Due::DeadPeer => return self.esp_failed("ESP detected dead peer", "dead peer", false),
      Due::Dpd => {
        self.out.line(Line::debug("Send ESP probes for DPD"));
        self.next_probe(Cargo::Probe);
      }
      Due::Keepalive | Due::Nothing => {}
    }
    let mut lines = Vec::new();
    let verdict = self.health.poll(self.now, &mut lines);
    self.out.lines(lines);
    match verdict {
      Verdict::None => {}
      Verdict::Probe => self.next_probe(Cargo::HealthProbe),
      Verdict::Lossy => self.esp_failed("ESP loses most packets", "most packets lost", true),
    }
  }

  fn esp_failed(&mut self, line: &str, why: &'static str, lossy: bool) {
    let mut lines = vec![Line::error(line)];
    self.health.failed(self.now, lossy, &mut lines);
    self.out.lines(lines);
    self.lose_esp(why);
  }

  /// The three rules while no probe is answered: a repeat, else a new attempt,
  /// and the fallback.
  fn bring_up_esp(&mut self) {
    let Plane::Esp(esp) = &mut self.plane else {
      return;
    };
    if esp.is_up() {
      return;
    }
    let limits = &self.config.limits;
    let probe = if esp.resting.is_some() {
      None
    } else if esp.may_repeat() && self.now >= esp.last_tx.after(REPEAT_AFTER) {
      Some(esp.counter.saturating_add(1))
    } else if esp.attempt_lasted(limits.esp_attempt, self.now) {
      esp.attempt = Some(self.now);
      Some(1)
    } else {
      None
    };
    let lossy = self.health.lossy();
    let fallback = lossy || esp.attempt_lasted(limits.esp_wait, self.now);
    if let Some(seq) = probe {
      // Whether or not it leaves.
      esp.last_tx = self.now;
      self.out.line(Line::debug("Send ESP probes"));
      self.probe(seq, Cargo::Probe);
    }
    if fallback {
      // After a lossy verdict the exchange has not begun again, so it is not
      // why.
      if let Plane::Esp(esp) = &self.plane
        && let Some(nlb) = esp.nlb.as_ref().filter(|_| !lossy)
      {
        self.out.line(nlb.timeout());
      }
      self.fall_back();
    }
  }

  /// The tunnel goes over TLS until the next configuration, on the main
  /// connection if that is still open.
  fn fall_back(&mut self) {
    self
      .out
      .line(Line::error("Failed to connect ESP tunnel; using HTTPS instead."));
    let Some(applied) = self.leave_plane("no probe answered") else {
      return;
    };
    let limit = self.config.limits.exchange;
    let (main, mut cx) = self.main();
    main.tunnel(&mut cx, &applied, limit);
    self.plane = Plane::Fallback(Box::new(applied));
  }

  /// The gateway answered the tunnel GET of a fallback, or did not.
  pub(super) fn fallback_answered(&mut self, outcome: Outcome) {
    let Plane::Fallback(applied) = &self.plane else {
      return;
    };
    let failure = match outcome {
      Outcome::Tunnel(started) => {
        let mut applied = applied.clone();
        let first = self.tunnel_started(&mut applied, started);
        let mut lines = Vec::new();
        self.attempt.esp_off |= self.health.replaced(self.now, &mut lines);
        self.out.lines(lines);
        self.esp_replaced();
        return self.tunnel_data(&first);
      }
      Outcome::Failed(failure) => failure,
      // A tunnel GET has no body.
      Outcome::Body(_) => Failure::Invalid,
    };
    if failure == Failure::OutOfReach {
      self.start_reconnect();
    } else {
      self.quit("GPST connect failed", Some(failure));
    }
  }

  /// Nothing carries the tunnel from here on. An association ends with a line
  /// that says why, and leaves its configuration.
  pub(super) fn leave_plane(&mut self, why: &'static str) -> Option<Applied> {
    self.stop_background();
    self.close_udp();
    let Plane::Esp(esp) = std::mem::replace(&mut self.plane, Plane::Off) else {
      return None;
    };
    self.out.spi = None;
    self.out.retire(esp.retired(self.now, why));
    self.counters.esp = self.counters.esp.plus(esp.counts());
    Some(esp.applied)
  }

  /// The counts of every association so far.
  pub(super) fn esp_totals(&self) -> EspCounts {
    match &self.plane {
      Plane::Esp(esp) => self.counters.esp.plus(esp.counts()),
      _ => self.counters.esp,
    }
  }

  pub(super) fn check_esp(&self) -> Result<(), Violation> {
    let broken = |what: &str| Err(Violation(what.into()));
    let Plane::Esp(esp) = &self.plane else {
      return match self.out.spi {
        Some(_) => broken("keys without an association"),
        None => Ok(()),
      };
    };
    if self.out.spi != Some(esp.spi()) {
      return broken("datagrams go out under other keys");
    }
    if let Some(nlb) = &esp.nlb
      && esp.is_up()
      && !nlb.answered()
    {
      return broken("ESP that is up before the exchange with the NLB gateway");
    }
    if self.main.exchanging() {
      return broken("a request while ESP has keys");
    }
    if esp.is_up() && (esp.socket.is_none() || self.main.conn().is_some()) {
      return broken("ESP that is up without a socket, or beside the main connection");
    }
    Ok(())
  }
}
