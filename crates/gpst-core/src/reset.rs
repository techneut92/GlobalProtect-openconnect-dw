//! The end of a TCP connection that the tunnel cannot carry (design §5.5): a
//! program opened it before the tunnel, so its packets have another source than
//! the device, which no gateway answers. The engine does, as an end that knows
//! no such connection (RFC 9293, 3.10.7.1).

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{
  Packet,
  esp::probe::{checksum, put, sum},
  settings::can_be_a_tunnels,
};

const TCP: u8 = 6;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// The addresses of the device, as far as they are known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Own {
  ipv4: Option<[u8; 4]>,
  ipv6: Option<[u8; 16]>,
}

impl Own {
  /// From the texts of the IPv4 and the IPv6 address. One that cannot be read
  /// is not known.
  pub fn new((ipv4, ipv6): (Option<&str>, Option<&str>)) -> Own {
    let ipv4 = ipv4.and_then(|text| text.parse::<Ipv4Addr>().ok());
    let ipv6 = ipv6.and_then(|text| text.parse::<Ipv6Addr>().ok());
    Own {
      ipv4: ipv4
        .filter(|ip| can_be_a_tunnels(&IpAddr::V4(*ip)))
        .map(|ip| ip.octets()),
      ipv6: ipv6
        .filter(|ip| can_be_a_tunnels(&IpAddr::V6(*ip)))
        .map(|ip| ip.octets()),
    }
  }

  /// Whether `packet` has another source. All that a packet of the tunnel costs
  /// is this comparison.
  pub fn is_not_the_source_of(&self, packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
      Some(4) => differs(packet.get(12..16), self.ipv4.as_ref()),
      Some(6) => differs(packet.get(8..24), self.ipv6.as_ref()),
      _ => false,
    }
  }
}

fn differs<const N: usize>(source: Option<&[u8]>, own: Option<&[u8; N]>) -> bool {
  source.zip(own).is_some_and(|(source, own)| source != own)
}

/// What a packet has of a TCP segment.
struct Segment<'a> {
  source: IpAddr,
  destination: IpAddr,
  /// The header and the data.
  tcp: &'a [u8],
  /// No further fragment has more of the data.
  whole: bool,
}

fn at<const N: usize>(bytes: &[u8], start: usize) -> Option<[u8; N]> {
  bytes.get(start..)?.first_chunk().copied()
}

fn u16_at(bytes: &[u8], start: usize) -> Option<u16> {
  at(bytes, start).map(u16::from_be_bytes)
}

impl Segment<'_> {
  /// None for what is not TCP, or is cut off.
  fn of(packet: &[u8]) -> Option<Segment<'_>> {
    let first = packet.first()?;
    match first >> 4 {
      4 if packet.get(9) == Some(&TCP) => {
        let header = usize::from(first & 0x0f).saturating_mul(4);
        let length = usize::from(u16_at(packet, 2)?);
        let fragment = u16_at(packet, 6)?;
        if header < IPV4_HEADER || fragment & 0x1fff != 0 {
          return None;
        }
        Some(Segment {
          source: at::<4>(packet, 12)?.into(),
          destination: at::<4>(packet, 16)?.into(),
          tcp: packet.get(header..length)?,
          whole: fragment & 0x2000 == 0,
        })
      }
      6 if packet.get(6) == Some(&TCP) => {
        let length = usize::from(u16_at(packet, 4)?).saturating_add(IPV6_HEADER);
        Some(Segment {
          source: at::<16>(packet, 8)?.into(),
          destination: at::<16>(packet, 24)?.into(),
          tcp: packet.get(IPV6_HEADER..length)?,
          whole: true,
        })
      }
      _ => None,
    }
  }
}

/// The reset for the TCP segment in `packet`, back to where that came from. None
/// for a reset, and for all that is no such segment or not whole.
pub fn answer(packet: &[u8]) -> Option<Packet> {
  let Segment {
    source,
    destination,
    tcp,
    whole,
  } = Segment::of(packet)?;
  let (from, to) = (at::<2>(tcp, 0)?, at::<2>(tcp, 2)?);
  let (sent, acknowledged) = (at(tcp, 4)?, at(tcp, 8)?);
  let header = usize::from(tcp.get(12)? >> 4).saturating_mul(4);
  let flags = *tcp.get(13)?;
  let data = tcp.get(header..)?;
  let has = |flag| flags & flag != 0;
  if header < TCP_HEADER || has(RST) || !can_be_a_tunnels(&source) || !can_be_a_tunnels(&destination) {
    return None;
  }
  let (sequence, acknowledgment, flags) = if has(ACK) {
    (acknowledged, [0; 4], RST)
  } else if whole {
    let length = (data.len() as u32)
      .wrapping_add(has(SYN).into())
      .wrapping_add(has(FIN).into());
    let next = u32::from_be_bytes(sent).wrapping_add(length);
    ([0; 4], next.to_be_bytes(), RST | ACK)
  } else {
    return None;
  };

  let mut reset = Vec::with_capacity(IPV6_HEADER.saturating_add(TCP_HEADER));
  let ends = match (source, destination) {
    (IpAddr::V4(source), IpAddr::V4(destination)) => {
      let ends = [destination.octets(), source.octets()].concat();
      // 40 bytes, DF, TTL 64, and the checksum below.
      reset.extend([0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, TCP, 0, 0]);
      reset.extend(&ends);
      let header = checksum(0, &reset);
      put(&mut reset, 10, header);
      ends
    }
    (IpAddr::V6(source), IpAddr::V6(destination)) => {
      let ends = [destination.octets(), source.octets()].concat();
      // 20 bytes behind this header, hop limit 64.
      reset.extend([0x60, 0, 0, 0, 0, 20, TCP, 64]);
      reset.extend(&ends);
      ends
    }
    _ => return None,
  };
  let start = reset.len();
  reset.extend([to, from].concat());
  reset.extend([sequence, acknowledgment].concat());
  // The header alone, no window, and the checksum below.
  reset.extend([0x50, flags, 0, 0, 0, 0, 0, 0]);
  let pseudo = sum(sum(0, &ends), &[0, TCP, 0, 20]);
  let tcp = checksum(pseudo, reset.get(start..)?);
  put(&mut reset, start.saturating_add(16), tcp);
  Some(Packet::new(&reset))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use super::*;

  const CARD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
  const HOST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
  const CARD6: Ipv6Addr = Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 2);
  const HOST6: Ipv6Addr = Ipv6Addr::new(0xfd02, 0, 0, 0, 0, 0, 0, 1);

  /// From port 40000 to port 443, with sequence number 1000, the number 2000
  /// for the ACK, and `data`.
  fn segment(flags: u8, data: &[u8]) -> Vec<u8> {
    let header = [0x9c, 0x40, 1, 0xbb, 0, 0, 3, 232, 0, 0, 7, 208, 0x50, flags];
    [&header[..], &[0; 6], data].concat()
  }

  fn ipv4(source: Ipv4Addr, destination: Ipv4Addr, tcp: &[u8]) -> Vec<u8> {
    let length = u16::try_from(20 + tcp.len()).unwrap().to_be_bytes();
    let header = [0x45, 0, length[0], length[1], 0, 0, 0x40, 0, 64, TCP, 0, 0];
    [&header[..], &source.octets(), &destination.octets(), tcp].concat()
  }

  fn ipv6(source: Ipv6Addr, destination: Ipv6Addr, tcp: &[u8]) -> Vec<u8> {
    let length = u16::try_from(tcp.len()).unwrap().to_be_bytes();
    let header = [0x60, 0, 0, 0, length[0], length[1], TCP, 64];
    [&header[..], &source.octets(), &destination.octets(), tcp].concat()
  }

  fn both(tcp: &[u8]) -> [Vec<u8>; 2] {
    [ipv4(CARD, HOST, tcp), ipv6(CARD6, HOST6, tcp)]
  }

  /// The sequence number, the number of the ACK and the flags of an answer.
  fn numbers(packet: &[u8]) -> (u32, u32, u8) {
    let reset = answer(packet).unwrap();
    let tcp = &reset.data()[reset.len() - TCP_HEADER..];
    (
      u32::from_be_bytes(at(tcp, 4).unwrap()),
      u32::from_be_bytes(at(tcp, 8).unwrap()),
      tcp[13],
    )
  }

  /// `packet` with `value` at `index`.
  fn with(packet: &[u8], index: usize, value: u8) -> Vec<u8> {
    let mut packet = packet.to_vec();
    packet[index] = value;
    packet
  }

  #[test]
  fn the_numbers_are_those_of_the_segment() {
    for packet in both(&segment(ACK, b"hello")) {
      assert_eq!(numbers(&packet), (2000, 0, RST));
    }
    for (flags, data, next) in [
      (SYN, &b""[..], 1001),
      (SYN, b"hello", 1006),
      (SYN | FIN, b"hello", 1007),
      (FIN, b"", 1001),
      (0, b"", 1000),
    ] {
      for mut packet in both(&segment(flags, data)) {
        assert_eq!(numbers(&packet), (0, next, RST | ACK), "{flags:#x}");
        // What is behind the packet is not of it.
        packet.extend([0; 9]);
        assert_eq!(numbers(&packet), (0, next, RST | ACK), "{flags:#x}");
      }
    }
    let mut last = segment(SYN, b"hello");
    last[4..8].fill(0xff);
    for packet in both(&last) {
      assert_eq!(numbers(&packet), (0, 5, RST | ACK));
    }
  }

  #[test]
  fn options_of_the_ipv4_header_count() {
    let plain = ipv4(CARD, HOST, &segment(SYN, b"hello"));
    let mut packet = with(&with(&plain, 0, 0x46), 3, 49);
    packet.splice(20..20, [1; 4]);
    assert_eq!(
      answer(&packet).unwrap().data(),
      answer(&plain).unwrap().data(),
      "as without them"
    );
  }

  #[test]
  fn no_answer_where_none_belongs() {
    let [data, data6] = both(&segment(ACK, b"hello"));
    let [syn, _] = both(&segment(SYN, b""));
    let [reset, reset6] = both(&segment(RST, b""));
    let [reset_ack, reset_ack6] = both(&segment(RST | ACK, b""));
    assert!(
      answer(&with(&data, 6, 0x20)).is_some(),
      "a first fragment that says all"
    );
    for (packet, what) in [
      (vec![], "nothing"),
      (reset, "a reset"),
      (reset6, "a reset"),
      (reset_ack, "a reset with an ACK"),
      (reset_ack6, "a reset with an ACK"),
      (with(&data, 9, 17), "UDP"),
      (with(&data6, 6, 17), "UDP"),
      (with(&data6, 6, 58), "ICMPv6"),
      (with(&data6, 6, 44), "a fragment of IPv6"),
      (with(&data6, 6, 0), "another header of IPv6"),
      (with(&data, 7, 1), "a later fragment"),
      (with(&syn, 6, 0x20), "a first fragment of unknown length"),
      (with(&data, 0, 0x44), "an IPv4 header that is too short"),
      (with(&data, 0, 0x4f), "an IPv4 header beyond the packet"),
      (with(&data, 0, 0x55), "another version"),
      (with(&data, 3, 46), "a packet that is cut off"),
      (with(&data6, 5, 26), "a packet that is cut off"),
      (with(&data, 32, 0x40), "a TCP header that is too short"),
      (with(&data, 32, 0xf0), "a TCP header beyond the segment"),
    ] {
      assert_eq!(answer(&packet), None, "{what}");
    }
    let tcp = segment(ACK, b"");
    for other in [
      Ipv4Addr::UNSPECIFIED,
      Ipv4Addr::LOCALHOST,
      Ipv4Addr::BROADCAST,
      Ipv4Addr::new(169, 254, 0, 2),
      Ipv4Addr::new(224, 0, 0, 251),
    ] {
      assert_eq!(answer(&ipv4(other, HOST, &tcp)), None, "from {other}");
      assert_eq!(answer(&ipv4(CARD, other, &tcp)), None, "to {other}");
    }
    for other in ["::", "::1", "fe80::2", "ff02::fb"] {
      let other = other.parse().unwrap();
      assert_eq!(answer(&ipv6(other, HOST6, &tcp)), None, "from {other}");
      assert_eq!(answer(&ipv6(CARD6, other, &tcp)), None, "to {other}");
    }
  }

  /// `packet` is a whole one with the right checksums.
  fn check(packet: &[u8]) {
    let segment = Segment::of(packet).unwrap();
    let ends = if packet[0] >> 4 == 4 {
      assert_eq!(checksum(0, &packet[..IPV4_HEADER]), 0);
      &packet[12..20]
    } else {
      &packet[8..40]
    };
    assert_eq!(segment.tcp.len(), TCP_HEADER);
    assert_eq!(checksum(sum(0, ends) + u32::from(TCP) + 20, segment.tcp), 0);
  }

  #[test]
  fn whatever_a_packet_has_the_answer_is_whole_and_has_no_answer() {
    let mut answers = 0;
    let mut looks = |packet: &[u8]| {
      if let Some(reset) = answer(packet) {
        check(reset.data());
        assert_eq!(answer(reset.data()), None);
        answers += 1;
      }
    };
    for flags in [ACK, SYN, FIN, 0] {
      for packet in both(&segment(flags, b"hello")) {
        looks(&packet);
        for length in 0..packet.len() {
          assert_eq!(answer(&packet[..length]), None, "{length} bytes of it");
        }
        for index in 0..packet.len() {
          for value in 0..=u8::MAX {
            looks(&with(&packet, index, value));
          }
        }
      }
    }
    assert!(answers > 10_000, "{answers}");
  }

  #[test]
  fn only_another_source_than_the_known_one_is_foreign() {
    let tcp = segment(ACK, b"");
    let [packet, packet6] = both(&tcp);
    let (own, own6) = (ipv4(HOST, CARD, &tcp), ipv6(HOST6, CARD6, &tcp));
    let (host, host6) = (HOST.to_string(), HOST6.to_string());
    let both = Own::new((Some(&host), Some(&host6)));
    for (packet, expected) in [(&packet, true), (&packet6, true), (&own, false), (&own6, false)] {
      assert_eq!(both.is_not_the_source_of(packet), expected);
    }
    for (short, length) in [(&packet, 15), (&packet6, 23), (&packet, 0)] {
      assert!(!both.is_not_the_source_of(&short[..length]));
    }
    assert!(!both.is_not_the_source_of(&[0x55; 60]), "no version of IP");
    // One of each family, or one that cannot be read, is not known.
    let (only, only6) = (Own::new((Some(&host), None)), Own::new((None, Some(&host6))));
    assert!(only.is_not_the_source_of(&packet) && !only.is_not_the_source_of(&packet6));
    assert!(!only6.is_not_the_source_of(&packet) && only6.is_not_the_source_of(&packet6));
    for text in ["", "0.0.0.0", "10.0.0.2/32", "10.0.0.2 10.0.0.3", "127.0.0.1", "gw"] {
      assert_eq!(Own::new((Some(text), None)), Own::default(), "{text}");
    }
    for text in ["", "::", "fd00::2/64", "fe80::2", "ff02::1"] {
      assert_eq!(Own::new((None, Some(text))), Own::default(), "{text}");
    }
  }
}
