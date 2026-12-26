//! A host behind the gateway that takes every TCP connection and sends back
//! what comes over it. It keeps nothing: each segment says what its answer
//! needs.

use crate::ip::Packet;

const TCP: u8 = 6;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
const HEADER: usize = 20;

/// The answer to the segment in `packet`, if it is one that needs an answer.
pub fn answer(packet: &[u8]) -> Option<Vec<u8>> {
  let packet = Packet::parse(packet).filter(|packet| packet.protocol == TCP)?;
  let segment = packet.payload;
  let number = |at: usize| Some(u32::from_be_bytes(segment.get(at..at + 4)?.try_into().ok()?));
  let (sent, acknowledged) = (number(4)?, number(8)?);
  let flags = *segment.get(13)?;
  let data = segment.get(usize::from(segment[12] >> 4) * 4..)?;
  let ends = flags & (SYN | FIN);
  if flags & RST != 0 || (ends == 0 && data.is_empty()) {
    return None;
  }
  let mut answer = Vec::with_capacity(HEADER + data.len());
  answer.extend(&segment[2..4]);
  answer.extend(&segment[..2]);
  // The first segment of a connection acknowledges nothing, so this side
  // starts at 0.
  answer.extend(acknowledged.to_be_bytes());
  let next = sent.wrapping_add(data.len() as u32 + u32::from(ends != 0));
  answer.extend(next.to_be_bytes());
  answer.extend([(HEADER as u8 / 4) << 4, ACK | ends]);
  answer.extend(u16::MAX.to_be_bytes());
  answer.extend([0; 4]);
  answer.extend(data);
  let empty = Packet {
    source: packet.destination,
    destination: packet.source,
    protocol: TCP,
    payload: &[],
  };
  let sum = Packet {
    payload: &answer,
    ..empty
  }
  .checksum();
  answer[16..18].copy_from_slice(&sum.to_be_bytes());
  Some(
    Packet {
      payload: &answer,
      ..empty
    }
    .bytes(0),
  )
}

#[cfg(test)]
mod tests {
  use super::*;

  fn segment(source: &str, destination: &str, numbers: [u32; 2], flags: u8, data: &[u8]) -> Vec<u8> {
    let mut segment = vec![0x9c, 0x40, 0, 80];
    segment.extend(numbers.iter().flat_map(|number| number.to_be_bytes()));
    // With an option of 4 bytes, as the segments of a system have.
    segment.extend([0x60, flags, 0xff, 0xff, 0, 0, 0, 0, 1, 1, 1, 1]);
    segment.extend(data);
    let packet = Packet {
      source: source.parse().unwrap(),
      destination: destination.parse().unwrap(),
      protocol: TCP,
      payload: &segment,
    };
    packet.bytes(1)
  }

  #[test]
  fn a_connection_opens_echoes_and_closes() {
    for (client, host) in [("10.0.0.2", "10.99.0.9"), ("fd00::2", "fd00:98::9")] {
      for (numbers, flags, data, expected) in [
        ([7, 0], SYN, &b""[..], Some(([0, 8], SYN | ACK))),
        ([8, 1], ACK, b"", None),
        ([8, 1], ACK | 0x08, b"abc", Some(([1, 11], ACK))),
        ([u32::MAX, 1], ACK, b"abc", Some(([1, 2], ACK))),
        ([11, 4], ACK | FIN, b"", Some(([4, 12], ACK | FIN))),
        ([11, 4], RST, b"", None),
      ] {
        let answer = answer(&segment(client, host, numbers, flags, data));
        assert_eq!(answer.is_some(), expected.is_some(), "{numbers:?} {flags:#x}");
        let (Some(answer), Some((numbers, flags))) = (answer, expected) else {
          continue;
        };
        let packet = Packet::parse(&answer).unwrap();
        assert_eq!(
          (packet.source, packet.destination),
          (host.parse().unwrap(), client.parse().unwrap())
        );
        assert_eq!(packet.checksum(), 0);
        let mut header = vec![0, 80, 0x9c, 0x40];
        header.extend(numbers.iter().flat_map(|number: &u32| number.to_be_bytes()));
        header.extend([0x50, flags]);
        assert_eq!(packet.payload[..14], header);
        assert_eq!(&packet.payload[HEADER..], data);
      }
    }
  }

  #[test]
  fn what_is_no_whole_segment_has_no_answer() {
    let whole = segment("10.0.0.2", "10.99.0.9", [7, 0], SYN, b"");
    assert!(answer(&whole).is_some());
    for length in 0..whole.len() {
      assert_eq!(answer(&whole[..length]), None, "{length}");
    }
    let mut udp = whole;
    udp[9] = 17;
    assert_eq!(answer(&udp), None);
  }
}
