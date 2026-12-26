//! IPv4 and IPv6 packets, without options or extensions.

use std::net::IpAddr;

/// A packet, without what a test has no use for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
  pub source: IpAddr,
  pub destination: IpAddr,
  pub protocol: u8,
  pub payload: &'a [u8],
}

fn address<const N: usize>(bytes: &[u8]) -> Option<IpAddr>
where
  IpAddr: From<[u8; N]>,
{
  Some(IpAddr::from(<[u8; N]>::try_from(bytes).ok()?))
}

impl<'a> Packet<'a> {
  pub fn parse(packet: &'a [u8]) -> Option<Packet<'a>> {
    let length = |at: usize| {
      Some(usize::from(u16::from_be_bytes([
        *packet.get(at)?,
        *packet.get(at + 1)?,
      ])))
    };
    match packet.first()? >> 4 {
      4 => {
        let header = usize::from(packet[0] & 0x0f) * 4;
        if header < 20 {
          return None;
        }
        Some(Packet {
          payload: packet.get(header..length(2)?)?,
          source: address::<4>(&packet[12..16])?,
          destination: address::<4>(&packet[16..20])?,
          protocol: packet[9],
        })
      }
      6 => Some(Packet {
        payload: packet.get(40..40 + length(4)?)?,
        source: address::<16>(&packet[8..24])?,
        destination: address::<16>(&packet[24..40])?,
        protocol: packet[6],
      }),
      _ => None,
    }
  }

  /// The bytes: an IPv4 packet with TTL 64, DF and `id`, or an IPv6 one with
  /// hop limit 64.
  pub fn bytes(&self, id: u16) -> Vec<u8> {
    let mut packet;
    match (self.source, self.destination) {
      (IpAddr::V4(source), IpAddr::V4(destination)) => {
        packet = vec![0x45, 0];
        packet.extend((20 + self.payload.len() as u16).to_be_bytes());
        packet.extend(id.to_be_bytes());
        packet.extend([0x40, 0, 64, self.protocol, 0, 0]);
        packet.extend(source.octets());
        packet.extend(destination.octets());
        let sum = checksum(&[&packet]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
      }
      (IpAddr::V6(source), IpAddr::V6(destination)) => {
        packet = vec![0x60, 0, 0, 0];
        packet.extend((self.payload.len() as u16).to_be_bytes());
        packet.extend([self.protocol, 64]);
        packet.extend(source.octets());
        packet.extend(destination.octets());
      }
      _ => panic!("a packet between two address families"),
    }
    packet.extend(self.payload);
    packet
  }

  /// The checksum of the payload with the pseudo header: 0 when the payload
  /// has a valid one.
  pub fn checksum(&self) -> u16 {
    let rest = [
      &(self.payload.len() as u32).to_be_bytes(),
      &[0, 0, 0, self.protocol][..],
      self.payload,
    ];
    let [length, protocol, payload] = rest;
    match (self.source, self.destination) {
      (IpAddr::V4(source), IpAddr::V4(destination)) => {
        checksum(&[&source.octets(), &destination.octets(), length, protocol, payload])
      }
      (IpAddr::V6(source), IpAddr::V6(destination)) => {
        checksum(&[&source.octets(), &destination.octets(), length, protocol, payload])
      }
      _ => panic!("a packet between two address families"),
    }
  }
}

/// The internet checksum over the concatenation of `parts`, each of which
/// but the last has an even length.
pub fn checksum(parts: &[&[u8]]) -> u16 {
  let mut sum = 0u32;
  for part in parts {
    let (words, rest) = part.as_chunks::<2>();
    for word in words {
      sum += u32::from(u16::from_be_bytes(*word));
    }
    if let [last] = rest {
      sum += u32::from(*last) << 8;
    }
  }
  while sum > 0xffff {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  !(sum as u16)
}
