//! The connections that programs still have from an address of a tunnel once it
//! is gone (design §5.5). Windows ends them. Linux leaves a program waiting
//! until it gives up, so they are closed here, as `ss -K` does it.

use std::{
  io::{self, ErrorKind},
  net::IpAddr,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
    mpsc::{self, RecvTimeoutError},
  },
  thread,
  time::{Duration, Instant},
};

use log::Level;

use crate::netlink::{self, Netlink, bytes_at, split, u16_at};

/// For all of it. The kernel needs some milliseconds, unless a program holds a
/// socket: see [`within`].
const LIMIT: Duration = Duration::from_millis(500);

const LIST_SOCKETS: u16 = 20;
const CLOSE_SOCKET: u16 = 21;

const IPV4: u8 = 2;
const IPV6: u8 = 10;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// The states of a socket with another end, but for what the kernel keeps for
/// no program. Listening is none, nor is a UDP socket that is not connected.
const WITH_ANOTHER_END: u32 = 1 << 1 | 1 << 2 | 1 << 3 | 1 << 4 | 1 << 5 | 1 << 8 | 1 << 9 | 1 << 11;

/// The sockets of one kind, as the kernel lists them.
#[derive(Debug, Clone, Copy)]
struct Kind {
  family: u8,
  protocol: u8,
}

const TCP4: Kind = Kind {
  family: IPV4,
  protocol: TCP,
};
const TCP6: Kind = Kind {
  family: IPV6,
  protocol: TCP,
};
const UDP6: Kind = Kind {
  family: IPV6,
  protocol: UDP,
};

/// What names one socket to the kernel: its ports, its addresses, its interface
/// and a number that no other socket gets.
type Id = [u8; 48];

/// Closes the connections whose own address is one of `addresses`, which a
/// tunnel had, unless an interface still has that address. To be called once
/// the device of the tunnel is gone, and when no tunnel with the same address
/// follows. A program then gets an error at once, and can connect again. This
/// takes no longer than [`LIMIT`].
pub fn close_connections(addresses: &[IpAddr]) {
  let addresses = addresses.iter().map(IpAddr::to_canonical);
  let addresses: Vec<IpAddr> = addresses.filter(can_be_a_tunnels).collect();
  if addresses.is_empty() {
    return;
  }
  let until = Instant::now() + LIMIT;
  let count = Arc::new(AtomicUsize::new(0));
  let counted = Arc::clone(&count);
  let done = within(until, move || close(addresses, until, &counted));
  let closed = count.load(Ordering::Relaxed);
  let (level, rest) = match done {
    Ok(()) if closed == 0 => (Level::Debug, String::new()),
    Ok(()) => (Level::Info, String::new()),
    Err(error) => (Level::Info, format!("; others can be left: {error}")),
  };
  log::log!(target: "gpst", level, "Connections closed from an address that the tunnel no longer has: {closed}{rest}");
}

/// What `work` gives, or an error once it is `until`. To close a socket the
/// kernel waits until no program is busy with it, and one that sends is busy
/// until it has the bytes, which can come from a mapped file whose file system
/// does not answer. Nothing ends that wait, so `work` has a thread of its own,
/// which is then left to itself.
fn within(until: Instant, work: impl FnOnce() -> io::Result<()> + Send + 'static) -> io::Result<()> {
  let (sender, done) = mpsc::channel();
  let thread = thread::Builder::new().name("connections".into());
  thread.spawn(move || sender.send(work()))?;
  let left = until.saturating_duration_since(Instant::now());
  done.recv_timeout(left).unwrap_or_else(|error| match error {
    RecvTimeoutError::Timeout => Err(ErrorKind::TimedOut.into()),
    RecvTimeoutError::Disconnected => Err(io::Error::other("the thread that closes them failed")),
  })
}

/// Whether nothing but a network can have given `address` to an interface.
fn can_be_a_tunnels(address: &IpAddr) -> bool {
  let local = match address {
    IpAddr::V4(address) => address.is_link_local() || address.is_broadcast(),
    IpAddr::V6(address) => address.is_unicast_link_local(),
  };
  !(local || address.is_unspecified() || address.is_loopback() || address.is_multicast())
}

fn close(mut addresses: Vec<IpAddr>, until: Instant, closed: &AtomicUsize) -> io::Result<()> {
  // The header of the question is all zeros: every family and interface.
  let question = (libc::RTM_GETADDR, &[0; 8][..]);
  let present = netlink::list(
    libc::NETLINK_ROUTE,
    question,
    libc::RTM_NEWADDR,
    until,
    interface_address,
  )?;
  addresses.retain(|address| !present.contains(address));
  if addresses.is_empty() {
    return Ok(());
  }
  let kinds = [TCP4, TCP6, UDP6].into_iter();
  let kinds = kinds.filter(|kind| addresses.iter().any(|address| kind.hangs(address)));
  // What one kind fails for need not stop the others.
  let done: Vec<_> = kinds.map(|kind| kind.close(&addresses, until, closed)).collect();
  done.into_iter().collect()
}

impl Kind {
  /// Whether a program waits in vain on a socket of this kind with the own
  /// address `address`. A UDP socket with an IPv4 address does not: the next
  /// send fails.
  fn hangs(self, address: &IpAddr) -> bool {
    match (self.family, self.protocol) {
      (IPV4, _) => address.is_ipv4(),
      (_, UDP) => address.is_ipv6(),
      _ => true,
    }
  }

  fn close(self, addresses: &[IpAddr], until: Instant, closed: &AtomicUsize) -> io::Result<()> {
    let found = netlink::list(
      libc::NETLINK_SOCK_DIAG,
      (LIST_SOCKETS, &self.question(&[0; 48])),
      LIST_SOCKETS,
      until,
      |body, found| self.stale(body, addresses, found),
    )?;
    if found.is_empty() {
      return Ok(());
    }
    let mut kernel = Netlink::open(libc::NETLINK_SOCK_DIAG, until)?;
    for id in found {
      match kernel.order(CLOSE_SOCKET, &self.question(&id)) {
        Ok(()) => {
          closed.fetch_add(1, Ordering::Relaxed);
        }
        // It has ended by itself meanwhile.
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
        Err(error) => return Err(error),
      }
    }
    Ok(())
  }

  /// An `inet_diag_req_v2`: for the socket `id`, or with zeros for all of them.
  fn question(self, id: &Id) -> [u8; 56] {
    let mut question = [0; 56];
    question[0] = self.family;
    question[1] = self.protocol;
    question[4..8].copy_from_slice(&WITH_ANOTHER_END.to_ne_bytes());
    question[8..].copy_from_slice(id);
    question
  }

  /// Adds the socket of an `inet_diag_msg` if it has another end and one of
  /// `addresses` as its own.
  fn stale(self, body: &[u8], addresses: &[IpAddr], found: &mut Vec<Id>) -> Option<()> {
    let (family, state) = (*body.first()?, *body.get(1)?);
    let id: Id = bytes_at(body, 4)?;
    // Behind the id stand its queues, its user and its inode.
    body.get(..72)?;
    let other_port: [u8; 2] = bytes_at(&id, 2)?;
    let number: [u8; 8] = bytes_at(&id, 40)?;
    let own = match family {
      IPV4 => IpAddr::from(bytes_at::<4>(&id, 4)?),
      IPV6 => IpAddr::from(bytes_at::<16>(&id, 4)?).to_canonical(),
      _ => return None,
    };
    let states = WITH_ANOTHER_END.checked_shr(state.into()).unwrap_or_default();
    let connected = states & 1 != 0 && other_port != [0; 2];
    // With this number the kernel takes any socket with the same ports and
    // addresses, also a listening one.
    let one = number != [0xff; 8];
    if family == self.family && connected && one && self.hangs(&own) && addresses.contains(&own) {
      found.push(id);
    }
    Some(())
  }
}

/// Adds the own address in an `ifaddrmsg` with its attributes. With an address
/// for the other end, that one is `IFA_ADDRESS`.
fn interface_address(body: &[u8], found: &mut Vec<IpAddr>) -> Option<()> {
  let family = *body.first()?;
  let mut attributes = body.get(8..)?;
  let (mut own, mut either) = (None, None);
  while !attributes.is_empty() {
    let length = u16_at(attributes, 0)?;
    let attribute = split(&mut attributes, length.into())?;
    let kind = u16_at(attribute, 2)?;
    let value = attribute.get(4..)?;
    let address = || match family {
      IPV4 => Some(IpAddr::from(<[u8; 4]>::try_from(value).ok()?)),
      IPV6 => Some(IpAddr::from(<[u8; 16]>::try_from(value).ok()?)),
      _ => None,
    };
    match (kind, family) {
      (libc::IFA_LOCAL, IPV4 | IPV6) => own = Some(address()?),
      (libc::IFA_ADDRESS, IPV4 | IPV6) => either = Some(address()?),
      _ => {}
    }
  }
  found.extend(own.or(either).map(|address| address.to_canonical()));
  Some(())
}

/// None of these tests closes anything: that is for the ones of gpclient in a
/// network of their own (`apps/gpclient/tests/container.rs`).
#[cfg(test)]
mod tests {
  use super::*;

  // As the kernel wrote them, but for what follows the 72 bytes.
  const LISTENING: &str = "020a00001f9000000a00000200000000000000000000000000000000000000000000000000000000\
                           00000000cf2001000000000000000000020000000100000000000000b8fca704";
  const CONNECTED: &str = "020100009c401f900a0000020000000000000000000000000a000003000000000000000000000000\
                           00000000d12001000000000000000000000000000000000000000000b9fca704";
  const IPV4_IN_IPV6: &str = "0a0100009c411f9000000000000000000000ffff0a00000200000000000000000000ffff0a000003\
                              00000000a15001000000000000000000000000000000000000000000bafca704";
  const DATAGRAMS: &str = "0a0100009c420035fd000000000000000000000000000002fd000000000000000000000000000003\
                           00000000a25001000000000000000000000000000000000000000000bbfca704";

  fn bytes(hex: &str) -> Vec<u8> {
    let (pairs, []) = hex.as_bytes().as_chunks::<2>() else {
      panic!("half a byte");
    };
    let byte = |pair: &[u8; 2]| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap();
    pairs.iter().map(byte).collect()
  }

  fn ips(texts: &[&str]) -> Vec<IpAddr> {
    texts.iter().map(|text| text.parse().unwrap()).collect()
  }

  /// The sockets that are closed when `kind` has the entry `body`.
  fn found(kind: Kind, body: &[u8], addresses: &[&str]) -> Option<Vec<Id>> {
    let mut found = Vec::new();
    kind.stale(body, &ips(addresses), &mut found)?;
    Some(found)
  }

  #[test]
  fn what_the_kernel_holds_up_is_left_to_itself() {
    let later = || Instant::now() + Duration::from_secs(60);
    assert!(within(later(), || Ok(())).is_ok());
    let error = within(later(), || Err(io::Error::from_raw_os_error(libc::EPERM)));
    assert_eq!(error.unwrap_err().raw_os_error(), Some(libc::EPERM));

    let (let_go, held) = mpsc::channel::<()>();
    let (sender, ended) = mpsc::channel();
    let wait = move || {
      let _ = held.recv();
      sender.send(()).map_err(io::Error::other)
    };
    let error = within(Instant::now() + Duration::from_millis(20), wait).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(ended.try_recv().is_err(), "it was waited for");
    drop(let_go);
    ended.recv_timeout(Duration::from_secs(60)).expect("it goes on");
  }

  #[test]
  fn a_question_is_an_inet_diag_req_v2() {
    let id: Id = std::array::from_fn(|at| at as u8);
    let mut expected = vec![10, 17, 0, 0];
    expected.extend(0xb3e_u32.to_ne_bytes());
    expected.extend(0..48);
    assert_eq!(UDP6.question(&id)[..], expected);
    assert_eq!(TCP4.question(&id)[..4], [2, 6, 0, 0]);
    assert_eq!(TCP6.question(&id)[..4], [10, 6, 0, 0]);
  }

  #[test]
  fn a_connection_from_an_address_of_the_tunnel_is_found_with_its_whole_id() {
    for (kind, entry, own) in [
      (TCP4, CONNECTED, "10.0.0.2"),
      (TCP6, IPV4_IN_IPV6, "10.0.0.2"),
      (UDP6, DATAGRAMS, "fd00::2"),
    ] {
      let body = bytes(entry);
      let id: Id = body[4..52].try_into().unwrap();
      assert_eq!(found(kind, &body, &["192.0.2.1", own]), Some(vec![id]), "{kind:?}");
      // The other end of these has the address with a 3.
      for others in [&["10.0.0.3", "fd00::3"][..], &["10.0.0.1", "::a00:2", "fd00::"], &[]] {
        assert_eq!(found(kind, &body, others), Some(vec![]), "{kind:?} {others:?}");
      }
      for other in [TCP4, TCP6, UDP6].iter().filter(|other| other.family != kind.family) {
        assert_eq!(found(*other, &body, &[own]), Some(vec![]), "not asked for");
      }
    }
  }

  #[test]
  fn a_socket_without_another_end_is_never_found() {
    let own = &["10.0.0.2", "0.0.0.0"];
    assert_eq!(found(TCP4, &bytes(LISTENING), own), Some(vec![]));
    let connected = bytes(CONNECTED);
    let mut states = Vec::new();
    for state in 0..=u8::MAX {
      let mut body = connected.clone();
      body[1] = state;
      if found(TCP4, &body, own).unwrap().len() == 1 {
        states.push(state);
      }
    }
    // Not 6, 7, 10, 12 and 13: the wait after the end, closed, listening, and
    // two that no program has a connection with.
    assert_eq!(states, [1, 2, 3, 4, 5, 8, 9, 11]);
    for (what, range) in [("the other port", 6..8), ("every address", 8..12)] {
      let mut body = connected.clone();
      body[range].fill(0);
      assert_eq!(found(TCP4, &body, &["10.0.0.2"]), Some(vec![]), "{what}");
    }
    let mut body = connected;
    body[44..52].fill(0xff);
    assert_eq!(found(TCP4, &body, own), Some(vec![]), "the kernel would not compare it");
  }

  /// For IPv4 the next send fails.
  #[test]
  fn a_udp_socket_is_found_for_ipv6_alone() {
    let body = bytes(IPV4_IN_IPV6);
    assert_eq!(found(TCP6, &body, &["10.0.0.2"]).unwrap().len(), 1);
    assert_eq!(found(UDP6, &body, &["10.0.0.2"]), Some(vec![]));
    let asked = |address: &str| {
      let address = address.parse().unwrap();
      [TCP4, TCP6, UDP6].map(|kind| kind.hangs(&address))
    };
    assert_eq!(asked("10.0.0.2"), [true, true, false]);
    assert_eq!(asked("fd00::2"), [false, true, true]);
  }

  #[test]
  fn an_entry_that_is_cut_off_or_of_another_family_cannot_be_read() {
    let body = bytes(CONNECTED);
    assert_eq!(body.len(), 72);
    for length in 0..body.len() {
      assert_eq!(found(TCP4, &body[..length], &["10.0.0.2"]), None, "{length}");
    }
    for family in [0, 1, 16, 255] {
      let mut body = body.clone();
      body[0] = family;
      assert_eq!(found(TCP4, &body, &["10.0.0.2"]), None, "{family}");
    }
  }

  #[test]
  fn only_an_address_that_a_network_gave_counts() {
    for (address, expected) in [
      ("10.0.0.2", true),
      ("198.51.100.7", true),
      ("fd00::2", true),
      ("2001:db8::2", true),
      ("0.0.0.0", false),
      ("127.0.0.1", false),
      ("127.8.0.1", false),
      ("169.254.0.2", false),
      ("224.0.0.1", false),
      ("255.255.255.255", false),
      ("::", false),
      ("::1", false),
      ("fe80::2", false),
      ("ff02::1", false),
    ] {
      let address = address.parse().unwrap();
      assert_eq!(can_be_a_tunnels(&address), expected, "{address}");
      if let IpAddr::V4(address) = address {
        let mapped = IpAddr::V6(address.to_ipv6_mapped()).to_canonical();
        assert_eq!(can_be_a_tunnels(&mapped), expected, "{mapped}");
      }
    }
  }

  /// An `ifaddrmsg` of `family` with `attributes`.
  fn interface(family: u8, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = vec![family, 32, 0x80, 0, 1, 0, 0, 0];
    for (kind, value) in attributes {
      let length = u16::try_from(4 + value.len()).unwrap();
      body.extend(length.to_ne_bytes());
      body.extend(kind.to_ne_bytes());
      body.extend(*value);
      body.resize(body.len().next_multiple_of(4), 0);
    }
    body
  }

  fn own(body: &[u8]) -> Option<Vec<IpAddr>> {
    let mut found = Vec::new();
    interface_address(body, &mut found)?;
    Some(found)
  }

  #[test]
  fn an_interface_has_its_own_address_and_not_that_of_the_other_end() {
    const LABEL: u16 = 3;
    let label = (LABEL, &b"lo\0"[..]);
    let six = |last: u8| std::array::from_fn::<u8, 16, _>(|at| if at == 0 { 0xfd } else { last * u8::from(at == 15) });
    for (family, attributes, expected) in [
      (
        IPV4,
        vec![(1, &[10, 0, 0, 2][..]), (2, &[10, 0, 0, 2]), label],
        &["10.0.0.2"][..],
      ),
      (IPV4, vec![(1, &[10, 0, 0, 9]), (2, &[10, 0, 0, 3])], &["10.0.0.3"]),
      (IPV6, vec![(1, &six(2)), (6, &[0; 16])], &["fd00::2"]),
      (IPV6, vec![(2, &six(3)), (1, &six(9))], &["fd00::3"]),
      (IPV4, vec![label], &[]),
      (IPV4, vec![], &[]),
      // Of a phone, whose addresses have one byte.
      (35, vec![(2, &[1])], &[]),
    ] {
      assert_eq!(own(&interface(family, &attributes)), Some(ips(expected)), "{family}");
    }
  }

  #[test]
  fn an_address_that_is_cut_off_or_has_an_odd_length_cannot_be_read() {
    let whole = interface(IPV4, &[(1, &[10, 0, 0, 2]), (2, &[10, 0, 0, 2])]);
    for length in (0..whole.len()).filter(|length| ![8, 16].contains(length)) {
      assert_eq!(own(&whole[..length]), None, "{length}");
    }
    for length in [0, 3, 5, 7, 9, 200, u16::MAX] {
      let mut odd = whole.clone();
      odd[8..10].copy_from_slice(&length.to_ne_bytes());
      assert_eq!(own(&odd), None, "{length}");
    }
    assert_eq!(own(&interface(IPV6, &[(1, &[10, 0, 0, 2])])), None);
    assert_eq!(own(&interface(IPV4, &[(2, &[0; 16])])), None);
  }
}
