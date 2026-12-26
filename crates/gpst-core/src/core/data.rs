//! The tunnel's packets: what carries them, the TLS tunnel with its timers,
//! the short queue while nothing does, and what waits for the device (design
//! §3.6). ESP is in `esp`.

use std::collections::VecDeque;

use super::{
  Core, Phase,
  esp::{Association, EspCounts},
  io::{Action, Event},
};
use crate::{
  Failure, Line, Packet, Time,
  codec::{
    gpst::{self, Frame, FrameDecoder},
    tunnel_get::Text,
  },
  reset,
  settings::{Applied, Settings},
  timers::{Due, Keepalive},
};
use tunnel_types::Transport;

/// What carries the tunnel's packets.
pub(super) enum Plane {
  /// Nothing: a setup or a reconnect is under way.
  Off,
  /// ESP, once a probe is answered.
  Esp(Box<Association>),
  /// Nothing: ESP makes way for TLS, whose tunnel GET is under way.
  Fallback(Box<Applied>),
  /// The main connection, after its `START_TUNNEL`.
  Tls(Tunnel),
}

pub(super) struct Tunnel {
  /// The rest of the line that started the tunnel, ahead of its frames.
  text: Option<Text>,
  decoder: FrameDecoder,
  pub(super) timers: Keepalive,
}

/// The memory that packets waiting for the device may take before the driver
/// stops reading the tunnel.
const MAX_HELD: usize = 64 * 1024;

const EARLIER: &str = "Ending connections from before the tunnel, which cannot go on in it";

/// What the gateway sent while the device comes up.
#[derive(Default)]
pub(super) struct Held {
  packets: VecDeque<Packet>,
  size: usize,
}

impl Held {
  pub fn is_empty(&self) -> bool {
    self.packets.is_empty()
  }

  /// With the room around the packet, which is most of a small one.
  fn push(&mut self, packet: Packet) {
    let room = Packet::HEADROOM.saturating_add(Packet::TAILROOM);
    self.size = self.size.saturating_add(packet.len()).saturating_add(room);
    self.packets.push_back(packet);
  }
}

/// The tunnel's traffic: what came from the tun and what went into it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
  pub tx_packets: u64,
  pub tx_bytes: u64,
  pub rx_packets: u64,
  pub rx_bytes: u64,
  /// Of every security association of the attempt.
  pub esp: EspCounts,
}

fn count(packets: &mut u64, bytes: &mut u64, packet: &Packet) {
  *packets = packets.saturating_add(1);
  *bytes = bytes.saturating_add(u64::try_from(packet.len()).unwrap_or(u64::MAX));
}

impl Core {
  /// `START_TUNNEL` came: the main connection is the tunnel, once `text` ends.
  pub(super) fn start_tls(&mut self, settings: &Settings, text: Option<Text>) {
    self.plane = Plane::Tls(Tunnel {
      text,
      decoder: FrameDecoder::new(),
      timers: Keepalive::new(settings.dpd, settings.keepalive, self.now),
    });
  }

  /// Reports the transport if it changed. Without an association it is TLS.
  /// The tunnel GET of a fallback reports nothing: TLS is reported once that
  /// has its answer.
  pub(super) fn report_transport(&mut self) {
    if !matches!(self.phase, Phase::Running | Phase::Reconnecting(_)) {
      return;
    }
    let transport = match &self.plane {
      Plane::Esp(esp) if esp.is_up() => Transport::Esp,
      Plane::Esp(_) => Transport::Negotiating,
      Plane::Fallback(_) => return,
      Plane::Off | Plane::Tls(_) => Transport::Tls,
    };
    if self.reported.replace(transport) != Some(transport) {
      self.out.push(Action::Event(Event::Transport(transport)));
    }
  }

  pub(super) fn tunnel_data(&mut self, data: &[u8]) {
    if let Plane::Tls(tunnel) = &mut self.plane {
      match &mut tunnel.text {
        None => tunnel.decoder.feed(data),
        Some(text) => {
          let Some(first) = text.skip(data) else {
            return;
          };
          tunnel.text = None;
          tunnel.decoder.feed(&first);
        }
      }
    }
    let mut lines = Vec::new();
    while let Plane::Tls(tunnel) = &mut self.plane {
      let frame = tunnel.decoder.next_frame(&mut lines);
      self.out.lines(std::mem::take(&mut lines));
      match frame {
        Ok(None) => return,
        Ok(Some(frame)) => {
          tunnel.timers.received(self.now);
          if let Frame::Data(packet) = frame {
            self.deliver(packet);
          }
        }
        Err(unknown) => {
          self.out.lines(unknown.lines());
          if !self.rekey_goes_on() {
            // The gateway did not refuse the session, so the end is that of a
            // connection that broke.
            self.quit("Unknown packet received", Some(Failure::OutOfReach));
          }
        }
      }
    }
  }

  /// The tunnel's connection is gone.
  pub(super) fn tunnel_lost(&mut self, why: &str) {
    self.out.line(Line::error(format!("Read error on SSL session: {why}")));
    self.start_reconnect();
  }

  pub(super) fn deliver(&mut self, packet: Packet) {
    if packet.is_empty() {
      return;
    }
    if self.scripts.is_up() {
      count(&mut self.counters.rx_packets, &mut self.counters.rx_bytes, &packet);
      self.out.push(Action::WriteTun(packet));
    } else {
      self.held.push(packet);
    }
  }

  /// The device is up now: it gets what waited for it.
  pub(super) fn release(&mut self) {
    if !self.accepts_data() {
      self.nobody_listened();
    }
    for packet in std::mem::take(&mut self.held).packets {
      self.deliver(packet);
    }
  }

  /// Nobody read what the gateway sent until now, so its silence says nothing.
  pub(super) fn nobody_listened(&mut self) {
    match &mut self.plane {
      Plane::Esp(esp) => esp.heard(self.now),
      Plane::Tls(tunnel) => tunnel.timers.received(self.now),
      Plane::Off | Plane::Fallback(_) => {}
    }
  }

  /// Whether the driver may read [`Core::tunnel_conn`] and the UDP socket.
  /// What it leaves there waits until the device is up; the other connections
  /// are always read.
  pub fn accepts_data(&self) -> bool {
    self.held.size < MAX_HELD
  }

  /// When the TLS tunnel's timers are due. They stand still while nobody
  /// reads the gateway's answers.
  pub(super) fn tunnel_deadline(&self) -> Option<Time> {
    match &self.plane {
      Plane::Tls(tunnel) if self.accepts_data() => tunnel.timers.deadline(),
      _ => None,
    }
  }

  /// A packet from the tun. The driver reads none while
  /// [`Core::accepts_tun`] is false, so nothing is lost beyond the queue. One
  /// of a TCP connection from before the tunnel is not sent but answered, once
  /// the connect script is done (design §5.5).
  pub(super) fn tun_packet(&mut self, packet: Packet) {
    if self.scripts.device().is_none() || packet.is_empty() {
      return;
    }
    if self.scripts.own.is_not_the_source_of(packet.data())
      && self.goes_on()
      && let Some(reset) = reset::answer(packet.data())
    {
      // The script can still lead the connection past the tunnel, and TCP sends
      // the packet again.
      if !self.scripts.is_up() {
        return;
      }
      if !std::mem::replace(&mut self.scripts.told_of_earlier, true) {
        self.out.line(Line::info(EARLIER));
      }
      self.out.push(Action::WriteTun(reset));
      return;
    }
    count(&mut self.counters.tx_packets, &mut self.counters.tx_bytes, &packet);
    if self.accepts_tun() {
      self.queue.push_back(packet);
    }
  }

  fn goes_on(&self) -> bool {
    matches!(self.phase, Phase::Running | Phase::Reconnecting(_))
  }

  /// Whether the driver may read the tun: the queue has room.
  pub fn accepts_tun(&self) -> bool {
    self.goes_on() && self.scripts.device().is_some() && self.queue.len() < self.config.limits.queue
  }

  /// Sends what waits, if anything carries it now.
  pub(super) fn flush(&mut self) {
    self.flush_esp();
    let (Plane::Tls(tunnel), Some(conn)) = (&mut self.plane, self.main.conn()) else {
      return;
    };
    for packet in self.queue.drain(..) {
      tunnel.timers.sent(self.now);
      self.out.push(Action::SendTls {
        conn,
        data: gpst::encode(packet),
      });
    }
  }

  /// Dead peer detection and the keepalive.
  pub(super) fn tunnel_on_time(&mut self) {
    if !self.accepts_data() {
      return;
    }
    let (Plane::Tls(tunnel), Some(conn)) = (&mut self.plane, self.main.conn()) else {
      return;
    };
    match tunnel.timers.poll(self.now, !self.queue.is_empty()) {
      Due::Nothing => {}
      Due::DeadPeer => {
        self
          .out
          .line(Line::error("GPST Dead Peer Detection detected dead peer!"));
        self.start_reconnect();
      }
      Due::Dpd | Due::Keepalive => {
        tunnel.timers.sent(self.now);
        self.out.line(Line::debug("Send GPST DPD/keepalive request"));
        self.out.push(Action::SendTls {
          conn,
          data: Packet::new(&gpst::KEEPALIVE),
        });
      }
    }
  }

  /// Whether the main connection is the tunnel.
  pub(super) fn over_tls(&self) -> bool {
    matches!(self.plane, Plane::Tls(_))
  }

  /// Whether anything carries packets.
  pub(super) fn carries(&self) -> bool {
    match &self.plane {
      Plane::Esp(esp) => esp.is_up(),
      Plane::Tls(_) => true,
      Plane::Off | Plane::Fallback(_) => false,
    }
  }
}
