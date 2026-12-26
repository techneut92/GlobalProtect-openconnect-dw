//! The ICMP echoes that bring GlobalProtect's ESP up and test it, and the rule
//! for their answers.

use std::net::IpAddr;

use super::suite::Suite;
use crate::{Packet, rng::Rng};

const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const ICMP_HEADER: usize = 8;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const ECHO_ID: u16 = 0x4747;

/// The payload gateways answer with CBC suites, not NUL-terminated.
pub const PAYLOAD: &[u8; 16] = b"monitor\x00\x00pan ha ";
/// The payload with GCM suites.
pub const PAYLOAD_GCM: &[u8; 48] = b"monitor\x00\x00pan ha 0123456789:;<=>? !\"#$%&'()*+,-./";

/// The payload with NLB, whatever the suite.
pub const PAYLOAD_NLB: &[u8; 56] =
  b"monitor\x00\x00pan ha 0123456789:;<=>? !\"#$%&'()*+,-./\x10\x11\x12\x13\x14\x15\x16\x17";

/// The probes of one configuration: echo requests from the client's tunnel
/// address to the gateway's probe address, `<gw-address>` or
/// `<gw-address-v6>`, or with NLB the private gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
  source: IpAddr,
  target: IpAddr,
  payload: &'static [u8],
}

impl Probe {
  /// None when the addresses are of different families.
  pub fn new(suite: Suite, source: IpAddr, target: IpAddr) -> Option<Probe> {
    Probe::with(if suite.is_gcm() { PAYLOAD_GCM } else { PAYLOAD }, source, target)
  }

  /// The same with NLB.
  pub fn nlb(source: IpAddr, target: IpAddr) -> Option<Probe> {
    Probe::with(PAYLOAD_NLB, source, target)
  }

  fn with(payload: &'static [u8], source: IpAddr, target: IpAddr) -> Option<Probe> {
    (source.is_ipv4() == target.is_ipv4()).then_some(Probe {
      source,
      target,
      payload,
    })
  }

  pub fn payload(&self) -> &'static [u8] {
    self.payload
  }

  pub fn target(&self) -> IpAddr {
    self.target
  }

  /// The ESP next header of the probes: 4 for IPv4 and 41 for IPv6.
  pub fn next_header(&self) -> u8 {
    if self.target.is_ipv4() { 4 } else { 41 }
  }

  /// The echo request with the ICMP sequence number `seq`, the probe counter
  /// cut to 16 bits. An IPv6 probe takes its id from `rng`, or 0x4747 when
  /// that fails.
  pub fn packet(&self, seq: u32, rng: &mut dyn Rng) -> Packet {
    let icmp_len = ICMP_HEADER.saturating_add(self.payload.len());
    let seq = (seq as u16).to_be_bytes();
    let mut packet = Vec::with_capacity(IPV6_HEADER.saturating_add(icmp_len));
    match (self.source, self.target) {
      (IpAddr::V4(source), IpAddr::V4(target)) => {
        let total = IPV4_HEADER.saturating_add(icmp_len) as u16;
        packet.extend_from_slice(&[0x45, 0]);
        packet.extend_from_slice(&total.to_be_bytes());
        packet.extend_from_slice(&ECHO_ID.to_be_bytes());
        // DF, TTL 64, ICMP, and the checksum below.
        packet.extend_from_slice(&[0x40, 0, 64, ICMP, 0, 0]);
        packet.extend_from_slice(&source.octets());
        packet.extend_from_slice(&target.octets());
        let header = checksum(0, &packet);
        put(&mut packet, 10, header);
        packet.extend_from_slice(&[8, 0, 0, 0]);
        packet.extend_from_slice(&ECHO_ID.to_be_bytes());
        packet.extend_from_slice(&seq);
        packet.extend_from_slice(self.payload);
        let icmp = checksum(0, packet.get(IPV4_HEADER..).unwrap_or_default());
        put(&mut packet, IPV4_HEADER.saturating_add(2), icmp);
      }
      (IpAddr::V6(source), IpAddr::V6(target)) => {
        let mut id = [0u8; 2];
        if rng.fill(&mut id).is_err() {
          id = ECHO_ID.to_be_bytes();
        }
        packet.extend_from_slice(&[0x60, 0, 0, 0]);
        packet.extend_from_slice(&(icmp_len as u16).to_be_bytes());
        packet.extend_from_slice(&[ICMPV6, 128]);
        packet.extend_from_slice(&source.octets());
        packet.extend_from_slice(&target.octets());
        packet.extend_from_slice(&[128, 0, 0, 0]);
        packet.extend_from_slice(&id);
        packet.extend_from_slice(&seq);
        packet.extend_from_slice(self.payload);
        let pseudo = sum(0, &source.octets());
        let pseudo = sum(pseudo, &target.octets());
        let pseudo = pseudo.wrapping_add(u32::from(ICMPV6)).wrapping_add(icmp_len as u32);
        let icmp = checksum(pseudo, packet.get(IPV6_HEADER..).unwrap_or_default());
        put(&mut packet, IPV6_HEADER.saturating_add(2), icmp);
      }
      _ => {}
    }
    Packet::new(&packet)
  }

  /// Whether an authentic inner `packet` answers a probe: an echo reply from
  /// the probe address that carries the payload. The id, the sequence
  /// number, the checksums and the destination are not checked, and bytes
  /// may follow the payload.
  pub fn is_answer(&self, packet: &[u8]) -> bool {
    let at = |index: usize| packet.get(index).copied();
    match self.target {
      IpAddr::V4(target) => {
        let icmp = usize::from(at(0).unwrap_or(0) & 0x0f).saturating_mul(4);
        packet.len() >= 21
          && at(0).map(|byte| byte >> 4) == Some(4)
          && at(9) == Some(ICMP)
          && packet.get(12..16) == Some(&target.octets()[..])
          && at(icmp) == Some(0)
          && self.carries_payload(packet, icmp)
      }
      IpAddr::V6(target) => {
        packet.len() >= 41
          && at(0).map(|byte| byte >> 4) == Some(6)
          && at(6) == Some(ICMPV6)
          && packet.get(8..24) == Some(&target.octets()[..])
          && at(IPV6_HEADER) == Some(129)
          && self.carries_payload(packet, IPV6_HEADER)
      }
    }
  }

  fn carries_payload(&self, packet: &[u8], icmp: usize) -> bool {
    let start = icmp.saturating_add(ICMP_HEADER);
    let end = start.saturating_add(self.payload.len());
    packet.get(start..end) == Some(self.payload)
  }
}

/// `sum` plus the 16-bit big-endian words of `data`, an even number of bytes.
pub(crate) fn sum(sum: u32, data: &[u8]) -> u32 {
  let (words, _) = data.as_chunks::<2>();
  words
    .iter()
    .fold(sum, |sum, word| sum.wrapping_add(u32::from(u16::from_be_bytes(*word))))
}

/// The internet checksum of `data` on top of `start`.
pub(crate) fn checksum(start: u32, data: &[u8]) -> u16 {
  let sum = sum(start, data);
  let sum = (sum >> 16).wrapping_add(sum & 0xffff);
  let sum = sum.wrapping_add(sum >> 16);
  !(sum as u16)
}

pub(crate) fn put(packet: &mut [u8], at: usize, value: u16) {
  if let Some(field) = packet.get_mut(at..at.saturating_add(2)) {
    field.copy_from_slice(&value.to_be_bytes());
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
  use std::net::{Ipv4Addr, Ipv6Addr};

  use super::*;
  use crate::rng::RngError;

  struct Fixed(Vec<u8>);

  impl Rng for Fixed {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
      if self.0.len() < out.len() {
        return Err(RngError);
      }
      out.copy_from_slice(&self.0.drain(..out.len()).collect::<Vec<u8>>());
      Ok(())
    }
  }

  fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
      .step_by(2)
      .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
      .collect()
  }

  fn v4() -> (IpAddr, IpAddr) {
    (
      IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
      IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
    )
  }

  fn v6() -> (IpAddr, IpAddr) {
    (
      IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
      IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    )
  }

  /// The probes in the golden vectors, sequence numbers 0 to 2.
  #[test]
  fn an_ipv4_probe_has_these_bytes() {
    let (source, target) = v4();
    let cbc = Probe::new(Suite::Aes128CbcSha1, source, target).unwrap();
    let gcm = Probe::new(Suite::Aes128Gcm8, source, target).unwrap();
    let expected = [
      (
        &cbc,
        0,
        "4500002c474740004001df240a0000020a63000108000b09474700006d6f6e69746f72000070616e20686120",
      ),
      (
        &cbc,
        2,
        "4500002c474740004001df240a0000020a63000108000b07474700026d6f6e69746f72000070616e20686120",
      ),
      (
        &gcm,
        1,
        "4500004c474740004001df040a0000020a63000108001805474700016d6f6e69746f72000070616e20686120\
         303132333435363738393a3b3c3d3e3f202122232425262728292a2b2c2d2e2f",
      ),
    ];
    for (probe, seq, wire) in expected {
      assert_eq!(probe.packet(seq, &mut Fixed(Vec::new())).data(), hex(wire), "seq {seq}");
    }
    assert_eq!(cbc.next_header(), 4);
  }

  /// The bytes come from an independent implementation of RFC 4443's checksum,
  /// not from this code.
  #[test]
  fn an_ipv6_probe_has_these_bytes() {
    let (source, target) = v6();
    let probe = Probe::new(Suite::Aes256CbcSha256, source, target).unwrap();
    let packet = probe.packet(3, &mut Fixed(vec![0xab, 0xcd]));
    assert_eq!(
      packet.data(),
      hex(
        "6000000000183a80fd000000000000000000000000000002fd000000000000000000000000000001\
         80003428abcd00036d6f6e69746f72000070616e20686120"
      )
    );
    assert_eq!(probe.next_header(), 41);
    let fallback = probe.packet(3, &mut Fixed(Vec::new()));
    assert_eq!(fallback.data()[44..46], [0x47, 0x47], "the id when the generator fails");
  }

  #[test]
  fn the_payload_follows_the_suite() {
    let (source, target) = v4();
    for suite in Suite::ALL {
      let probe = Probe::new(suite, source, target).unwrap();
      let expected = if suite.is_gcm() { 48 } else { 16 };
      assert_eq!(probe.payload().len(), expected, "{suite:?}");
      assert_eq!(probe.packet(0, &mut Fixed(Vec::new())).len(), 28 + expected);
    }
    assert_eq!(Probe::new(Suite::Aes128Gcm16, v4().0, v6().1), None);
  }

  /// gp-testgw has the payload in a constant of its own.
  #[test]
  fn with_nlb_the_payload_has_56_bytes_whatever_the_suite() {
    assert_eq!(PAYLOAD_NLB, &gp_testgw::nlb::PROBE_PAYLOAD);
    assert_eq!(PAYLOAD_NLB[..48], PAYLOAD_GCM[..]);
    for ((source, target), headers) in [(v4(), 28), (v6(), 48)] {
      let probe = Probe::nlb(source, target).unwrap();
      let packet = probe.packet(2, &mut Fixed(vec![1, 2]));
      assert_eq!(packet.data()[headers..], PAYLOAD_NLB[..]);
      let good = answer(&probe);
      assert!(probe.is_answer(&good));
      // The answer to a probe without NLB is none.
      assert!(!probe.is_answer(&good[..good.len() - 1]));
      let other = Probe::new(Suite::Aes128Gcm16, source, target).unwrap();
      assert!(!probe.is_answer(&answer(&other)));
    }
    assert_eq!(Probe::nlb(v4().0, v6().1), None);
  }

  #[test]
  fn the_sequence_number_is_the_counter_cut_to_16_bits() {
    let (source, target) = v4();
    let probe = Probe::new(Suite::Aes128CbcSha1, source, target).unwrap();
    for (counter, wire) in [(0u32, [0, 0]), (6, [0, 6]), (0x1_0005, [0, 5]), (0xffff, [0xff, 0xff])] {
      assert_eq!(probe.packet(counter, &mut Fixed(Vec::new())).data()[26..28], wire);
    }
  }

  type Damage = fn(&mut Vec<u8>);

  /// A gateway's answer to `probe`: the addresses swapped, the type a reply.
  fn answer(probe: &Probe) -> Vec<u8> {
    let mut packet = probe.packet(1, &mut Fixed(vec![1, 2])).to_vec();
    if probe.target.is_ipv4() {
      let (source, destination) = (packet[12..16].to_vec(), packet[16..20].to_vec());
      packet[12..16].copy_from_slice(&destination);
      packet[16..20].copy_from_slice(&source);
      packet[20] = 0;
    } else {
      let (source, destination) = (packet[8..24].to_vec(), packet[24..40].to_vec());
      packet[8..24].copy_from_slice(&destination);
      packet[24..40].copy_from_slice(&source);
      packet[40] = 129;
    }
    packet
  }

  #[test]
  fn each_check_of_the_answer_rule_fails_the_answer_on_its_own() {
    for suite in [Suite::Aes128CbcSha1, Suite::Aes256Gcm16] {
      let (source, target) = v4();
      let probe = Probe::new(suite, source, target).unwrap();
      let good = answer(&probe);
      assert!(probe.is_answer(&good));
      let payload = 28;
      let breaks: [(&str, Damage); 6] = [
        ("version", |p| p[0] = 0x65),
        ("protocol", |p| p[9] = 6),
        ("source", |p| p[15] ^= 1),
        ("type", |p| p[20] = 8),
        ("length", |p| p.truncate(p.len() - 1)),
        ("payload", |p| p[28] ^= 0x20),
      ];
      for (what, damage) in breaks {
        let mut packet = good.clone();
        damage(&mut packet);
        assert!(!probe.is_answer(&packet), "{suite:?}: {what}");
      }
      let mut lenient = good.clone();
      lenient[16..20].copy_from_slice(&[192, 0, 2, 9]);
      lenient[10] ^= 0xff;
      lenient[22] ^= 0xff;
      lenient[24..28].copy_from_slice(&[9, 9, 9, 9]);
      lenient.extend_from_slice(b"more");
      assert!(
        probe.is_answer(&lenient),
        "id, sequence, checksums, destination and a tail are free"
      );
      assert!(lenient.len() > payload);

      let mut options = good.clone();
      options[0] = 0x46;
      options.splice(20..20, [1, 1, 1, 1]);
      assert!(probe.is_answer(&options), "the ICMP header at 4 * IHL");

      let (source, target) = v6();
      let probe = Probe::new(suite, source, target).unwrap();
      let good = answer(&probe);
      assert!(probe.is_answer(&good));
      let breaks: [(&str, Damage); 6] = [
        ("version", |p| p[0] = 0x40),
        ("next header", |p| p[6] = 17),
        ("source", |p| p[23] ^= 1),
        ("type", |p| p[40] = 128),
        ("length", |p| p.truncate(p.len() - 1)),
        ("payload", |p| p[48] ^= 0x20),
      ];
      for (what, damage) in breaks {
        let mut packet = good.clone();
        damage(&mut packet);
        assert!(!probe.is_answer(&packet), "{suite:?}: {what}");
      }
      let mut lenient = good.clone();
      lenient[24..40].fill(7);
      lenient[42..48].fill(0xee);
      lenient.push(0);
      assert!(probe.is_answer(&lenient), "{suite:?}");
    }
  }

  #[test]
  fn short_or_empty_packets_are_no_answers() {
    let (source, target) = v4();
    let probe = Probe::new(Suite::Aes128CbcSha1, source, target).unwrap();
    let good = answer(&probe);
    for len in 0..good.len() {
      assert!(!probe.is_answer(&good[..len]), "{len} bytes");
    }
  }
}
