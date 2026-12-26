//! The interface that the logout stays on (design §3.14): the disconnect script
//! takes the route to the gateway away meanwhile, and what is left can lead
//! over another one, or into the tunnel that is going down.

use std::{
  io::{self, ErrorKind},
  net::{IpAddr, Ipv4Addr},
  num::NonZeroU32,
  time::{Duration, Instant},
};

use log::debug;

use crate::netlink::{self, attributes, bytes_at, u32_at};

/// For both questions. The kernel answers at once.
const LIMIT: Duration = Duration::from_millis(100);

const IPV4: u8 = 2;
const IPV6: u8 = 10;

/// The interface over which `to` is reached now, for a connection to be bound
/// to. None when nobody knows, and when another interface is in the same
/// network, as with a cable and Wi-Fi at once: Linux answers there for its
/// addresses on each interface, so what comes back can arrive on the other one,
/// where a bound connection does not take it. The router of that network is the
/// same one, so such a connection needs no binding.
pub fn to(to: IpAddr) -> Option<NonZeroU32> {
  find(to.to_canonical()).unwrap_or_else(|error| {
    debug!(target: "gpst", "The interface that leads to {to} is not known: {error}");
    None
  })
}

fn find(to: IpAddr) -> io::Result<Option<NonZeroU32>> {
  let until = Instant::now() + LIMIT;
  let question = (libc::RTM_GETROUTE, &question(to)[..]);
  let route = netlink::one(libc::NETLINK_ROUTE, question, libc::RTM_NEWROUTE, until, route)?;
  // IPv6 answers for an address only on the interface that has it.
  if to.is_ipv4() {
    let own = route.own.ok_or(ErrorKind::AddrNotAvailable)?;
    let question = (libc::RTM_GETADDR, &[IPV4, 0, 0, 0, 0, 0, 0, 0][..]);
    let networks = netlink::list(libc::NETLINK_ROUTE, question, libc::RTM_NEWADDR, until, network)?;
    let mut others = networks.iter().filter(|network| network.interface != route.interface);
    if others.any(|network| network.has(own)) {
      return Ok(None);
    }
  }
  Ok(NonZeroU32::new(route.interface))
}

/// An `rtmsg` that asks for the route to one address.
fn question(to: IpAddr) -> Vec<u8> {
  let (family, bits, address) = match to {
    IpAddr::V4(to) => (IPV4, 32, to.octets().to_vec()),
    IpAddr::V6(to) => (IPV6, 128, to.octets().to_vec()),
  };
  let mut question = vec![family, bits, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  // One attribute, whose length counts its header of 4 bytes.
  question.extend((4 + u16::from(bits) / 8).to_ne_bytes());
  question.extend(libc::RTA_DST.to_ne_bytes());
  question.extend(address);
  question
}

#[derive(Debug, PartialEq, Eq)]
struct Route {
  interface: u32,
  /// This machine's address on a connection that takes it.
  own: Option<Ipv4Addr>,
}

/// Reads an `rtmsg` with its attributes.
fn route(body: &[u8]) -> Option<Route> {
  let (mut interface, mut own) = (None, None);
  attributes(body.get(12..)?, |kind, value| {
    match kind {
      libc::RTA_OIF => interface = Some(u32_at(value, 0)?),
      libc::RTA_PREFSRC => own = bytes_at(value, 0).map(<[u8; 4]>::into),
      _ => {}
    }
    Some(())
  })?;
  Some(Route {
    interface: interface?,
    own,
  })
}

/// The network that an IPv4 address of an interface is in.
#[derive(Debug, PartialEq, Eq)]
struct Network {
  interface: u32,
  address: Ipv4Addr,
  prefix: u8,
}

impl Network {
  fn has(&self, address: Ipv4Addr) -> bool {
    let behind = 32_u32.saturating_sub(self.prefix.into());
    let differs = self.address.to_bits() ^ address.to_bits();
    differs.checked_shr(behind).unwrap_or_default() == 0
  }
}

/// Adds the network in an `ifaddrmsg` with its attributes.
fn network(body: &[u8], found: &mut Vec<Network>) -> Option<()> {
  let (prefix, interface) = (*body.get(1)?, u32_at(body, 4)?);
  attributes(body.get(8..)?, |kind, value| {
    if kind == libc::IFA_ADDRESS {
      found.push(Network {
        interface,
        address: bytes_at::<4>(value, 0)?.into(),
        prefix,
      });
    }
    Some(())
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  /// `header` with `attributes` behind it.
  fn body(header: &[u8], attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = header.to_vec();
    for (kind, value) in attributes {
      body.extend((4 + value.len() as u16).to_ne_bytes());
      body.extend(kind.to_ne_bytes());
      body.extend(*value);
      body.resize(body.len().next_multiple_of(4), 0);
    }
    body
  }

  #[test]
  fn a_question_is_an_rtmsg_with_the_address() {
    let to = "198.51.100.1".parse().unwrap();
    let header = [2, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(question(to), body(&header, &[(libc::RTA_DST, &[198, 51, 100, 1])]));
    let to: IpAddr = "2001:db8::1".parse().unwrap();
    let header = [10, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let IpAddr::V6(address) = to else { unreachable!() };
    assert_eq!(question(to), body(&header, &[(libc::RTA_DST, &address.octets())]));
  }

  #[test]
  fn a_route_has_its_interface_and_the_own_address() {
    let header = [2, 32, 0, 0, 254, 0, 0, 1, 0, 2, 0, 0];
    let interface = 7_u32.to_ne_bytes();
    let via: (u16, &[u8]) = (libc::RTA_GATEWAY, &[10, 1, 0, 1]);
    let own = (libc::RTA_PREFSRC, &[10, 1, 0, 2][..]);
    let read = |attributes: &[(u16, &[u8])]| route(&body(&header, attributes));
    assert_eq!(
      read(&[via, (libc::RTA_OIF, &interface), own]),
      Some(Route {
        interface: 7,
        own: Some([10, 1, 0, 2].into())
      })
    );
    assert_eq!(
      read(&[(libc::RTA_OIF, &interface)]),
      Some(Route {
        interface: 7,
        own: None
      })
    );
    assert_eq!(read(&[via, own]), None, "no interface");
    assert_eq!(read(&[(libc::RTA_OIF, &[7, 0])]), None);
    assert_eq!(route(&header[..11]), None);
    assert_eq!(
      route(&[&header[..], &[1, 0, 4, 0]].concat()),
      None,
      "a length below its header"
    );
  }

  #[test]
  fn an_address_is_in_the_network_of_an_interface() {
    let mut found = Vec::new();
    let index = 3_u32.to_ne_bytes();
    let header = [&[2, 24, 0x80, 0][..], &index].concat();
    let attributes = [
      (libc::IFA_ADDRESS, &[10, 1, 0, 3][..]),
      (libc::IFA_LOCAL, &[10, 1, 0, 3]),
      (libc::IFA_LABEL, b"eth0\0"),
    ];
    assert_eq!(network(&body(&header, &attributes), &mut found), Some(()));
    let [network] = &found[..] else { panic!("{found:?}") };
    assert_eq!((network.interface, network.prefix), (3, 24));
    for (prefix, address, expected) in [
      (24, [10, 1, 0, 2], true),
      (24, [10, 1, 1, 2], false),
      (16, [10, 1, 1, 2], true),
      (32, [10, 1, 0, 2], false),
      (32, [10, 1, 0, 3], true),
      (0, [192, 0, 2, 1], true),
      (200, [10, 1, 0, 2], false),
    ] {
      let network = Network {
        interface: 3,
        address: [10, 1, 0, 3].into(),
        prefix,
      };
      assert_eq!(network.has(address.into()), expected, "{address:?} in /{prefix}");
    }
  }

  /// Only asks, and any user may.
  #[test]
  fn this_machine_is_reached_over_its_loopback_interface() {
    let index = std::fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
    let to = to("127.0.0.1".parse().unwrap()).expect("no interface");
    assert_eq!(to.to_string(), index.trim());
  }
}
