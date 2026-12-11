use std::{
  ffi::{CStr, c_char, c_int, c_void},
  net::Ipv4Addr,
  time::Instant,
};

use super::with_vpn;
use crate::tunnel::{Configuration, InterfaceAddress, PeerCertRejection, Statistics, Transport};

/// `struct oc_split_include` of openconnect.h.
#[repr(C)]
pub(crate) struct OcSplitInclude {
  pub route: *const c_char,
  pub next: *const OcSplitInclude,
}

/// `struct oc_ip_info` of openconnect.h.
#[repr(C)]
pub(crate) struct OcIpInfo {
  pub addr: *const c_char,
  pub netmask: *const c_char,
  pub addr6: *const c_char,
  /// The IPv6 address and its prefix length, as in `2001:db8::1/64`.
  pub netmask6: *const c_char,
  pub dns: [*const c_char; 3],
  pub nbns: [*const c_char; 3],
  pub domain: *const c_char,
  pub proxy_pac: *const c_char,
  pub mtu: c_int,
  pub split_dns: *const OcSplitInclude,
  pub split_includes: *const OcSplitInclude,
  pub split_excludes: *const OcSplitInclude,
  pub gateway_addr: *const c_char,
}

/// `struct oc_stats` of openconnect.h.
#[repr(C)]
pub(crate) struct OcStats {
  pub tx_pkts: u64,
  pub tx_bytes: u64,
  pub rx_pkts: u64,
  pub rx_bytes: u64,
}

/// `OC_UDP_*` of openconnect.h.
const OC_UDP_NEGOTIATING: c_int = 1;
const OC_UDP_ESTABLISHED: c_int = 2;

fn transport_of(udp_state: c_int) -> Transport {
  match udp_state {
    OC_UDP_ESTABLISHED => Transport::Esp,
    OC_UDP_NEGOTIATING => Transport::Negotiating,
    _ => Transport::Tls,
  }
}

/// The longest text copied, in bytes.
const MAX_TEXT: usize = 1024;
/// The most entries copied of one list.
const MAX_ENTRIES: usize = 256;
/// The most text copied of one configuration, in bytes.
const MAX_TOTAL: usize = 16 * 1024;

/// What is left to copy of the gateway's settings, which the gateway sizes.
struct Budget {
  left: usize,
  truncated: bool,
}

impl Budget {
  unsafe fn text(&mut self, value: *const c_char) -> Option<String> {
    if value.is_null() {
      return None;
    }
    self.take(&unsafe { CStr::from_ptr(value) }.to_string_lossy())
  }

  fn take(&mut self, text: &str) -> Option<String> {
    if text.is_empty() {
      return None;
    }
    if text.len() > MAX_TEXT || text.len() > self.left {
      self.truncated = true;
      return None;
    }
    self.left -= text.len();
    Some(text.to_owned())
  }

  fn all<'a>(&mut self, texts: impl IntoIterator<Item = Option<&'a str>>) -> Vec<String> {
    let mut copied = Vec::new();
    for (index, text) in texts.into_iter().enumerate() {
      if index == MAX_ENTRIES {
        self.truncated = true;
        break;
      }
      copied.extend(text.and_then(|text| self.take(text)));
    }
    copied
  }

  /// `first`, then the entries of openconnect's list at `entry` as `map`
  /// gives them, each once. `map` leaves out an entry by giving None.
  unsafe fn list(
    &mut self,
    first: Option<String>,
    mut entry: *const OcSplitInclude,
    map: impl Fn(&CStr) -> Option<String>,
  ) -> Vec<String> {
    let mut listed: Vec<String> = first
      .as_deref()
      .and_then(|first| self.take(first))
      .into_iter()
      .collect();
    while let Some(include) = unsafe { entry.as_ref() } {
      if listed.len() == MAX_ENTRIES {
        self.truncated = true;
        break;
      }
      if let Some(value) = (!include.route.is_null())
        .then(|| map(unsafe { CStr::from_ptr(include.route) }))
        .flatten()
        .filter(|value| !listed.contains(value))
      {
        listed.extend(self.take(&value));
      }
      entry = include.next;
    }
    listed
  }
}

unsafe extern "C" {
  fn vpn_split_route(route: *const c_char, buf: *mut c_char, len: usize) -> c_int;
}

/// The split route as openconnect hands it to the vpnc-script: an IPv4
/// network with its host bits cleared, or an IPv6 address as given, each with
/// a prefix length. None for a route openconnect discards.
fn split_route(route: &CStr) -> Option<String> {
  // Room for the route, or the longest IPv4 one that a short address such as
  // `10` becomes, a prefix length it lacks, and the terminator.
  let mut buf = vec![0u8; route.to_bytes().len().max("255.255.255.255".len()) + 8];
  // SAFETY: vpn_split_route writes at most buf.len() bytes, NUL included.
  let ret = unsafe { vpn_split_route(route.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
  (ret == 0)
    .then(|| CStr::from_bytes_until_nul(&buf).ok())
    .flatten()
    .map(|route| route.to_string_lossy().into_owned())
}

fn text(value: &CStr) -> Option<String> {
  Some(value.to_string_lossy().into_owned())
}

unsafe fn lossy(value: *const c_char) -> Option<String> {
  (!value.is_null()).then(|| unsafe { CStr::from_ptr(value) }.to_string_lossy().into_owned())
}

/// The network the vpnc-script routes into the tunnel for the gateway's IPv4
/// netmask. None for a host netmask, whose route the address already gives,
/// nor when openconnect ignores the netmask: when it or the address does not
/// parse, or the netmask is not contiguous.
fn ipv4_network(address: &str, netmask: &str) -> Option<String> {
  let address = u32::from(address.parse::<Ipv4Addr>().ok()?);
  let netmask = u32::from(netmask.parse::<Ipv4Addr>().ok()?);
  let length = netmask.leading_ones();
  (length < 32 && length + netmask.trailing_zeros() == 32)
    .then(|| format!("{}/{length}", Ipv4Addr::from(address & netmask)))
}

fn ipv6_address(address: String, with_prefix: Option<&str>) -> InterfaceAddress {
  let prefix_length = with_prefix
    .and_then(|value| value.rsplit_once('/'))
    .and_then(|(_, length)| length.parse::<u8>().ok())
    .filter(|length| *length <= 128)
    .unwrap_or(128);
  InterfaceAddress { address, prefix_length }
}

/// Copy the settings `info` holds, which openconnect owns.
///
/// # Safety
/// `interface` and every pointer reachable from `info` are null or valid.
pub(crate) unsafe fn configuration_from(interface: *const c_char, info: &OcIpInfo) -> Configuration {
  let mut budget = Budget {
    left: MAX_TOTAL,
    truncated: false,
  };
  unsafe {
    let interface = budget.text(interface).unwrap_or_default();
    let ipv4 = budget.text(info.addr);
    let netmask = lossy(info.netmask);
    let network = ipv4
      .as_deref()
      .zip(netmask.as_deref())
      .and_then(|(address, netmask)| ipv4_network(address, netmask));
    let ipv4 = ipv4.map(|address| InterfaceAddress {
      address,
      prefix_length: 32,
    });
    let netmask6 = lossy(info.netmask6);
    let ipv6 = budget
      .text(info.addr6)
      .map(|addr| ipv6_address(addr, netmask6.as_deref()));
    let gateway_ip = budget.text(info.gateway_addr);
    let dns = info.dns.map(|server| lossy(server));
    let dns = budget.all(dns.iter().map(Option::as_deref));
    let domain = lossy(info.domain).unwrap_or_default();
    let search_domains = budget.all(domain.split_whitespace().map(Some));
    let split_dns = budget.list(None, info.split_dns, text);
    let included_routes = budget.list(network, info.split_includes, split_route);
    let excluded_routes = budget.list(None, info.split_excludes, split_route);
    Configuration {
      interface,
      ipv4,
      ipv6,
      gateway_ip,
      mtu: u32::try_from(info.mtu).ok().filter(|mtu| *mtu > 0),
      dns,
      search_domains,
      split_dns,
      included_routes,
      excluded_routes,
      truncated: budget.truncated,
    }
  }
}

/// Called from C at each observation of the tunnel; `ip_info` is null when
/// openconnect has no settings yet, which keeps the previous ones.
#[unsafe(no_mangle)]
extern "C" fn vpn_tunnel_observed(vpn: *mut c_void, interface: *const c_char, ip_info: *const OcIpInfo) {
  let Some(info) = (unsafe { ip_info.as_ref() }) else {
    return;
  };
  with_vpn(vpn, |vpn| {
    vpn
      .tunnel_state()
      .observe(unsafe { configuration_from(interface, info) })
  });
}

/// Called from C each time openconnect's UDP state changes.
#[unsafe(no_mangle)]
extern "C" fn vpn_transport_changed(vpn: *mut c_void, udp_state: c_int) {
  with_vpn(vpn, |vpn| vpn.on_transport_changed(transport_of(udp_state)));
}

/// Called from C when the tunnel refuses the server certificate.
#[unsafe(no_mangle)]
extern "C" fn vpn_peer_cert_rejected(vpn: *mut c_void, pin: *const c_char, reason: *const c_char) {
  let rejection = PeerCertRejection {
    pin: unsafe { lossy(pin) }.unwrap_or_default(),
    reason: unsafe { lossy(reason) }.unwrap_or_default(),
  };
  with_vpn(vpn, |vpn| vpn.tunnel_state().reject_peer_cert(rejection));
}

/// Called from C with the counters a statistics command asked for.
#[unsafe(no_mangle)]
extern "C" fn vpn_tunnel_statistics(vpn: *mut c_void, stats: *const OcStats) {
  let Some(stats) = (unsafe { stats.as_ref() }) else {
    return;
  };
  let statistics = Statistics {
    rx_bytes: stats.rx_bytes,
    tx_bytes: stats.tx_bytes,
    rx_packets: stats.rx_pkts,
    tx_packets: stats.tx_pkts,
    sampled_at: Instant::now(),
  };
  with_vpn(vpn, |vpn| vpn.tunnel_state().sample(statistics));
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Vpn;
  use std::ffi::CString;
  use std::os::fd::AsRawFd;
  use std::os::unix::net::UnixStream;
  use std::ptr::null;
  use std::{io::Read, thread};

  /// Owns the C strings and list entries an `OcIpInfo` points at.
  #[derive(Default)]
  struct IpInfoFixture {
    strings: Vec<CString>,
    lists: Vec<Vec<OcSplitInclude>>,
  }

  impl IpInfoFixture {
    fn text(&mut self, value: &str) -> *const c_char {
      self.strings.push(CString::new(value).unwrap());
      self.strings.last().unwrap().as_ptr()
    }

    fn list(&mut self, routes: &[&str]) -> *const OcSplitInclude {
      let mut entries: Vec<OcSplitInclude> = routes
        .iter()
        .map(|route| OcSplitInclude {
          route: self.text(route),
          next: null(),
        })
        .collect();
      for index in 1..entries.len() {
        let next: *const OcSplitInclude = &entries[index];
        entries[index - 1].next = next;
      }
      let head = entries.first().map_or(null(), |head| head as *const OcSplitInclude);
      self.lists.push(entries);
      head
    }

    fn ip_info(&mut self) -> OcIpInfo {
      OcIpInfo {
        addr: self.text("10.1.2.3"),
        netmask: self.text("255.255.240.0"),
        addr6: self.text("fd00::3"),
        netmask6: self.text("fd00::3/64"),
        dns: [self.text("10.0.0.53"), null(), self.text("10.0.1.53")],
        nbns: [null(); 3],
        domain: self.text("corp.example.com  example.com"),
        proxy_pac: null(),
        mtu: 1300,
        split_dns: self.list(&["corp.example.com"]),
        split_includes: self.list(&["10.0.0.0/8", "192.168.10.0/24"]),
        split_excludes: self.list(&["10.9.0.0/16"]),
        gateway_addr: self.text("198.51.100.7"),
      }
    }
  }

  #[test]
  fn maps_the_gateway_settings() {
    let mut fixture = IpInfoFixture::default();
    let info = fixture.ip_info();
    let configuration = unsafe { configuration_from(c"tun0".as_ptr(), &info) };
    let strings = |values: &[&str]| values.iter().map(|value| value.to_string()).collect::<Vec<_>>();
    assert_eq!(
      configuration,
      Configuration {
        interface: "tun0".to_string(),
        ipv4: Some(InterfaceAddress {
          address: "10.1.2.3".to_string(),
          prefix_length: 32
        }),
        ipv6: Some(InterfaceAddress {
          address: "fd00::3".to_string(),
          prefix_length: 64
        }),
        gateway_ip: Some("198.51.100.7".to_string()),
        mtu: Some(1300),
        dns: strings(&["10.0.0.53", "10.0.1.53"]),
        search_domains: strings(&["corp.example.com", "example.com"]),
        split_dns: strings(&["corp.example.com"]),
        included_routes: strings(&["10.1.0.0/20", "10.0.0.0/8", "192.168.10.0/24"]),
        excluded_routes: strings(&["10.9.0.0/16"]),
        truncated: false,
      }
    );
  }

  /// The packaged vpnc-script runs `ip addr add $INTERNAL_IP4_ADDRESS/32`
  /// and routes the netmask's network on its own.
  #[test]
  fn the_ipv4_address_is_a_host_and_its_netmask_a_route() {
    let script = include_str!("../../../../packaging/files/usr/libexec/gpclient/vpnc-script");
    assert!(script.contains(r#"addr add "$INTERNAL_IP4_ADDRESS/32""#));
    assert!(script.contains(r#"set_ipv4_network_route "$INTERNAL_IP4_NETADDR""#));

    assert_eq!(
      ipv4_network("10.1.2.3", "255.255.255.0").as_deref(),
      Some("10.1.2.0/24")
    );
    assert_eq!(ipv4_network("10.1.2.3", "0.0.0.0").as_deref(), Some("0.0.0.0/0"));
    for (address, netmask) in [
      ("10.1.2.3", "255.255.255.255"),
      ("10.1.2.3", "255.0.255.0"),
      ("10.1.2.3", "255.255.255"),
      ("10.1.2", "255.255.255.0"),
    ] {
      assert_eq!(ipv4_network(address, netmask), None, "{address} {netmask}");
    }

    let mut fixture = IpInfoFixture::default();
    let mut info = fixture.ip_info();
    info.split_includes = fixture.list(&["10.0.0.0/8", "10.1.0.0/20"]);
    let configuration = unsafe { configuration_from(c"tun0".as_ptr(), &info) };
    assert_eq!(configuration.ipv4.unwrap().prefix_length, 32);
    assert_eq!(
      configuration.included_routes,
      ["10.1.0.0/20", "10.0.0.0/8"],
      "listed once"
    );

    info.netmask = fixture.text("255.255.255.255");
    let configuration = unsafe { configuration_from(c"tun0".as_ptr(), &info) };
    assert_eq!(configuration.included_routes, ["10.0.0.0/8", "10.1.0.0/20"]);
  }

  /// The rules of process_split_xxclude() in openconnect's script.c.
  #[test]
  fn split_routes_are_what_the_vpnc_script_gets() {
    let route = |route: &str| split_route(&CString::new(route).unwrap());
    for (given, expected) in [
      ("10.20.0.0/16", "10.20.0.0/16"),
      ("10.20.30.40/16", "10.20.0.0/16"),
      ("172.16.5.0/255.255.255.0", "172.16.5.0/24"),
      ("172.16.5.9/255.255.240.0", "172.16.0.0/20"),
      ("172.16.5.9", "172.16.5.9/32"),
      ("0.0.0.0/0", "0.0.0.0/0"),
      ("10.1/16", "10.0.0.0/16"),
      ("10", "0.0.0.10/32"),
      ("fd00:1::/64", "fd00:1::/64"),
      ("fd00:1::5/64", "fd00:1::5/64"),
      ("fd00:1::5", "fd00:1::5/128"),
      ("fd00:1::/ffff:ffff:ffff:ffff::", "fd00:1::/64"),
    ] {
      assert_eq!(route(given).as_deref(), Some(expected), "{given}");
    }
    for discarded in [
      "",
      "not-a-route",
      "10.20.0.0/33",
      "10.20.0.0/255.0.255.0",
      "10.20.0.0/-1",
      "300.1.2.3/8",
      "fd00:1::/129",
      "fd00:1::/ffff:fe00::",
      "fd00:1::/-1",
    ] {
      assert_eq!(route(discarded), None, "{discarded}");
    }
  }

  #[test]
  fn routes_are_listed_once_as_the_vpnc_script_gets_them() {
    let mut fixture = IpInfoFixture::default();
    let mut info = fixture.ip_info();
    info.split_includes = fixture.list(&[
      "10.20.30.40/16",
      "10.1.0.0/255.255.240.0",
      "192.168.10.0/24",
      "192.168.10.7/255.255.255.0",
      "172.16.5.9",
      "bogus",
      "fd00:1::/64",
    ]);
    info.split_excludes = fixture.list(&["10.9.8.7/255.255.0.0", "10.9.0.0/16", "10.9.0.0/255.0.255.0"]);
    let configuration = unsafe { configuration_from(c"tun0".as_ptr(), &info) };
    assert_eq!(
      configuration.included_routes,
      [
        "10.1.0.0/20",
        "10.20.0.0/16",
        "192.168.10.0/24",
        "172.16.5.9/32",
        "fd00:1::/64"
      ]
    );
    assert_eq!(configuration.excluded_routes, ["10.9.0.0/16"]);
    assert_eq!(configuration.split_dns, ["corp.example.com"]);
    assert!(!configuration.truncated);
  }

  #[test]
  fn missing_settings_stay_empty() {
    let info = OcIpInfo {
      addr: null(),
      netmask: null(),
      addr6: null(),
      netmask6: null(),
      dns: [null(); 3],
      nbns: [null(); 3],
      domain: null(),
      proxy_pac: null(),
      mtu: 0,
      split_dns: null(),
      split_includes: null(),
      split_excludes: null(),
      gateway_addr: null(),
    };
    assert_eq!(unsafe { configuration_from(null(), &info) }, Configuration::default());
    assert_eq!(ipv6_address("fd00::1".to_string(), Some("fd00::1")).prefix_length, 128);
  }

  #[test]
  fn a_gateway_that_sends_too_much_gets_routes_cut_first() {
    let mut fixture = IpInfoFixture::default();
    let mut info = fixture.ip_info();
    let many: Vec<String> = (0..MAX_ENTRIES + 10)
      .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256))
      .collect();
    info.split_includes = fixture.list(&many.iter().map(String::as_str).collect::<Vec<_>>());
    let configuration = unsafe { configuration_from(c"tun0".as_ptr(), &info) };
    assert_eq!(configuration.included_routes.len(), MAX_ENTRIES);
    assert!(configuration.truncated);
    assert_eq!(configuration.dns.len(), 2);

    // openconnect passes the address of an IPv6 route on as given, so only
    // such a route can be this long.
    let mut info = fixture.ip_info();
    let wide: Vec<String> = (0..64).map(|n| format!("{n:0>1000}::")).collect();
    info.split_includes = fixture.list(&wide.iter().map(String::as_str).collect::<Vec<_>>());
    let configuration = unsafe { configuration_from(c"tun0".as_ptr(), &info) };
    assert!(configuration.truncated);
    assert_eq!(configuration.included_routes[0], "10.1.0.0/20");
    assert_eq!(configuration.included_routes.len(), 1 + 16, "whole routes only");
    assert_eq!(
      configuration.excluded_routes,
      ["10.9.0.0/16"],
      "a smaller one still fits"
    );
    assert_eq!(configuration.gateway_ip.as_deref(), Some("198.51.100.7"));

    let long = "x".repeat(MAX_TEXT + 1);
    info.split_dns = fixture.list(&[long.as_str(), "corp.example.com"]);
    let configuration = unsafe { configuration_from(c"tun0".as_ptr(), &info) };
    assert_eq!(configuration.split_dns, ["corp.example.com"]);
  }

  fn vpn() -> Vpn {
    Vpn::builder("vpn.example.com", "authcookie=x")
      .script("/bin/sh".to_string())
      .build()
      .unwrap()
  }

  fn user_data(vpn: &Vpn) -> *mut c_void {
    vpn as *const Vpn as *mut c_void
  }

  #[test]
  fn observations_reach_the_vpn() {
    let vpn = vpn();
    assert_eq!(vpn.configuration(), None);
    let mut fixture = IpInfoFixture::default();
    let info = fixture.ip_info();
    vpn_tunnel_observed(user_data(&vpn), c"tun0".as_ptr(), &info);
    let configuration = vpn.configuration().unwrap();
    assert_eq!(configuration.interface, "tun0");

    vpn_tunnel_observed(user_data(&vpn), c"tun0".as_ptr(), null());
    assert_eq!(vpn.configuration(), Some(configuration));
  }

  #[test]
  fn transport_changes_reach_the_vpn_without_a_statistics_sample() {
    let vpn = vpn();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    {
      let seen = std::sync::Arc::clone(&seen);
      vpn.set_on_transport_changed(move |transport| seen.lock().unwrap().push(transport));
    }
    assert_eq!(vpn.transport(), None);
    for udp_state in [OC_UDP_NEGOTIATING, OC_UDP_ESTABLISHED, OC_UDP_NEGOTIATING, 0] {
      vpn_transport_changed(user_data(&vpn), udp_state);
      assert_eq!(vpn.transport(), Some(transport_of(udp_state)));
    }
    assert_eq!(
      *seen.lock().unwrap(),
      [
        Transport::Negotiating,
        Transport::Esp,
        Transport::Negotiating,
        Transport::Tls
      ]
    );
  }

  #[test]
  fn a_refused_certificate_without_a_hash_is_still_recorded() {
    let vpn = vpn();
    vpn_peer_cert_rejected(user_data(&vpn), null(), c"certificate expired".as_ptr());
    let rejection = vpn.peer_cert_rejection().unwrap();
    assert_eq!(
      (rejection.pin.as_str(), rejection.reason.as_str()),
      ("", "certificate expired")
    );
  }

  #[test]
  fn statistics_come_from_the_running_attempt() {
    let vpn = vpn();
    assert_eq!(vpn.statistics(), None);
    let (writer, mut reader) = UnixStream::pair().unwrap();
    assert!(!vpn.attach_command_pipe(writer.as_raw_fd()));
    thread::scope(|scope| {
      let vpn = &vpn;
      scope.spawn(move || {
        let mut command = [0u8];
        reader.read_exact(&mut command).unwrap();
        assert_eq!(&command, b"s");
        let stats = OcStats {
          tx_pkts: 4,
          tx_bytes: 400,
          rx_pkts: 6,
          rx_bytes: 900,
        };
        vpn_tunnel_statistics(user_data(vpn), &stats);
      });
      let statistics = vpn.statistics().unwrap();
      assert_eq!(
        (
          statistics.rx_bytes,
          statistics.tx_bytes,
          statistics.rx_packets,
          statistics.tx_packets
        ),
        (900, 400, 6, 4)
      );
    });
    vpn.detach_command_pipe();
    assert_eq!(vpn.statistics(), None);
  }

  #[test]
  fn maps_the_udp_state_to_the_transport() {
    assert_eq!(transport_of(0), Transport::Tls);
    assert_eq!(transport_of(OC_UDP_NEGOTIATING), Transport::Negotiating);
    assert_eq!(transport_of(OC_UDP_ESTABLISHED), Transport::Esp);
  }
}
