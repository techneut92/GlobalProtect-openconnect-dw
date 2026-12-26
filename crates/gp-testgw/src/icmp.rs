//! ICMP echoes in IPv4 and IPv6 packets: what the device sends, the probes
//! of the engine, and the gateway's answers.

use std::net::IpAddr;

use crate::ip::{Packet, checksum};

const ICMP: u8 = 1;
const ICMPV6: u8 = 58;

/// An ICMP echo request or reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Echo {
  pub source: IpAddr,
  pub destination: IpAddr,
  pub request: bool,
  pub id: u16,
  pub seq: u16,
  pub payload: Vec<u8>,
}

impl Echo {
  /// The echo `packet` carries, if it is one.
  pub fn parse(packet: &[u8]) -> Option<Echo> {
    let packet = Packet::parse(packet)?;
    let icmp = packet.payload;
    let request = match (packet.protocol, packet.source, icmp.first()?) {
      (ICMP, IpAddr::V4(_), 8) | (ICMPV6, IpAddr::V6(_), 128) => true,
      (ICMP, IpAddr::V4(_), 0) | (ICMPV6, IpAddr::V6(_), 129) => false,
      _ => return None,
    };
    Some(Echo {
      source: packet.source,
      destination: packet.destination,
      request,
      id: u16::from_be_bytes([*icmp.get(4)?, *icmp.get(5)?]),
      seq: u16::from_be_bytes([*icmp.get(6)?, *icmp.get(7)?]),
      payload: icmp[8..].to_vec(),
    })
  }

  /// The packet: an IPv4 one with TTL 64 and DF, or an IPv6 one with hop
  /// limit 64, both with valid checksums.
  pub fn packet(&self) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + self.payload.len());
    let (protocol, kind) = match (self.source, self.request) {
      (IpAddr::V4(_), true) => (ICMP, 8),
      (IpAddr::V4(_), false) => (ICMP, 0),
      (IpAddr::V6(_), true) => (ICMPV6, 128),
      (IpAddr::V6(_), false) => (ICMPV6, 129),
    };
    icmp.extend([kind, 0, 0, 0]);
    icmp.extend(self.id.to_be_bytes());
    icmp.extend(self.seq.to_be_bytes());
    icmp.extend(&self.payload);
    let empty = Packet {
      source: self.source,
      destination: self.destination,
      protocol,
      payload: &[],
    };
    // Only ICMPv6 has the pseudo header in its checksum.
    let sum = match self.source {
      IpAddr::V4(_) => checksum(&[&icmp]),
      IpAddr::V6(_) => Packet {
        payload: &icmp,
        ..empty
      }
      .checksum(),
    };
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    Packet {
      payload: &icmp,
      ..empty
    }
    .bytes(self.seq)
  }

  /// The reply to this request: the addresses swapped, the rest kept.
  pub fn reply(&self) -> Echo {
    Echo {
      source: self.destination,
      destination: self.source,
      request: false,
      ..self.clone()
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn echo(source: &str, destination: &str) -> Echo {
    Echo {
      source: source.parse().unwrap(),
      destination: destination.parse().unwrap(),
      request: true,
      id: 0x4747,
      seq: 3,
      payload: b"monitor\0\0pan ha ".to_vec(),
    }
  }

  #[test]
  fn an_ipv4_echo_has_valid_checksums_and_reads_back() {
    let request = echo("10.0.0.2", "10.99.0.1");
    let packet = request.packet();
    assert_eq!(packet.len(), 20 + 8 + 16);
    assert_eq!(checksum(&[&packet[..20]]), 0, "IP header");
    assert_eq!(checksum(&[&packet[20..]]), 0, "ICMP");
    assert_eq!(Echo::parse(&packet), Some(request.clone()));

    let reply = Echo::parse(&request.reply().packet()).unwrap();
    assert!(!reply.request);
    assert_eq!(reply.source, request.destination);
    assert_eq!(reply.payload, request.payload);
  }

  #[test]
  fn an_ipv6_echo_has_a_valid_checksum_with_the_pseudo_header() {
    let request = echo("fd00::2", "fd00::1");
    let packet = request.packet();
    let length = ((packet.len() - 40) as u32).to_be_bytes();
    assert_eq!(
      checksum(&[&packet[8..24], &packet[24..40], &length, &[0, 0, 0, 58], &packet[40..]]),
      0
    );
    assert_eq!(Echo::parse(&packet), Some(request));
  }

  #[test]
  fn other_packets_are_no_echo() {
    assert_eq!(Echo::parse(b"E ping"), None);
    assert_eq!(Echo::parse(&[]), None);
    let mut udp = echo("10.0.0.2", "10.99.0.9").packet();
    udp[9] = 17;
    assert_eq!(Echo::parse(&udp), None);
    let mut short = echo("10.0.0.2", "10.99.0.9").packet();
    short.truncate(25);
    assert_eq!(Echo::parse(&short), None);
  }
}
