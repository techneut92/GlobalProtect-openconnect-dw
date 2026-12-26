//! A getconfig document applied to the attempt: the address-change rule, the
//! MTU and its fallback, DPD and the ESP security association with its UDP
//! target (design §3.5); and what an NLB gateway gives later (§3.18).

#![deny(
  clippy::unwrap_used,
  clippy::expect_used,
  clippy::panic,
  clippy::indexing_slicing,
  clippy::arithmetic_side_effects
)]

use std::{
  net::{IpAddr, SocketAddr},
  time::Duration,
};

use tunnel_types::{
  Configuration,
  configuration::{self, IpInfo},
};

use crate::{
  Failure, Line,
  codec::{
    nlb::{Assigned, Exchange},
    xml::{GatewayConfig, STANDARD_TUNNEL_PATH},
  },
  esp::{EspKeys, PathInfo, mtu},
};

/// The settings of one configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
  pub addr: Option<String>,
  pub netmask: Option<String>,
  pub addr6: Option<String>,
  /// GlobalProtect sends none; kept for the address-change rule.
  pub netmask6: Option<String>,
  pub mtu: i32,
  pub dns: Vec<String>,
  pub nbns: [Option<String>; 3],
  /// With `;` and `,` turned into spaces.
  pub domain: Option<String>,
  pub split_includes: Vec<String>,
  pub split_excludes: Vec<String>,
  /// The CSTP options for the script, the last one first.
  pub options: Vec<(String, String)>,
  pub idle_timeout: Option<i32>,
  /// `<lifetime>`, for the end of the login.
  pub lifetime: Option<i64>,
  /// When the login ends, in seconds since the epoch.
  pub user_expires: Option<i64>,
  /// The administrator's warning before that end: seconds ahead, and text.
  pub lifetime_notify_prior: Option<i32>,
  pub lifetime_notify_message: Option<String>,
  /// `<timeout>`, the rekey interval in seconds.
  pub timeout: Option<i32>,
  pub dpd: Duration,
  pub keepalive: Duration,
}

impl Settings {
  /// `<lifetime>` in seconds, its low 32 bits.
  pub fn lifetime_secs(&self) -> Option<i32> {
    self.lifetime.map(|lifetime| lifetime as i32)
  }

  /// The client's IPv4 and IPv6 address in the tunnel.
  pub fn addresses(&self) -> (Option<&str>, Option<&str>) {
    (self.addr.as_deref(), self.addr6.as_deref())
  }

  /// Takes over what an NLB gateway gave: an address where the client has one
  /// of that family, the lists of servers, and access routes to the private
  /// gateways.
  pub fn assign(&mut self, assigned: &Assigned, lines: &mut Vec<Line>) {
    let Assigned {
      vip,
      gateway,
      vip6,
      gateway6,
      dns,
      wins,
    } = assigned;
    if let Some(dns) = dns {
      self.replace_all("DNS", dns);
      self.dns.clone_from(dns);
    }
    if let Some(wins) = wins {
      self.replace_all("WINS", wins);
      let mut servers = wins.iter().cloned();
      self.nbns = std::array::from_fn(|_| servers.next());
    }
    for (name, addr, vip) in [("ipaddr", &mut self.addr, vip), ("ipaddr6", &mut self.addr6, vip6)] {
      let (Some(addr), Some(vip)) = (addr, vip) else {
        continue;
      };
      addr.clone_from(vip);
      match self.options.iter_mut().find(|(option, _)| option == name) {
        Some((_, value)) => value.clone_from(vip),
        None => self.options.insert(0, (name.to_owned(), vip.clone())),
      }
    }
    for (gateway, prefix, v6) in [(gateway, 32, false), (gateway6, 128, true)] {
      let Some(gateway) = gateway else {
        continue;
      };
      let route = format!("{gateway}/{prefix}");
      // Where the family has no access routes its default route goes through
      // the tunnel, which an access route would take away.
      let routed = self.split_includes.iter().any(|route| route.contains(':') == v6);
      if routed && !self.split_includes.contains(&route) {
        self.options.insert(0, ("split-include".to_owned(), route.clone()));
        self.split_includes.insert(0, route);
        lines.push(Line::info(format!(
          "NLB: add an access route for NLB private ip: {gateway}."
        )));
      }
    }
  }

  /// `values` take the place of every option `name`, at the head of the list
  /// with the last one first.
  fn replace_all(&mut self, name: &str, values: &[String]) {
    self.options.retain(|(option, _)| option != name);
    for value in values {
      self.options.insert(0, (name.to_owned(), value.clone()));
    }
  }

  /// The [`Configuration`] the driver reports for these settings.
  pub fn configuration(&self, interface: &str, gateway_addr: Option<&str>) -> Configuration {
    let dns: [Option<&str>; 3] = [0, 1, 2].map(|index| self.dns.get(index).map(String::as_str));
    configuration::build(
      interface,
      &IpInfo {
        addr: self.addr.as_deref(),
        netmask: self.netmask.as_deref(),
        addr6: self.addr6.as_deref(),
        netmask6: self.netmask6.as_deref(),
        dns,
        domain: self.domain.as_deref(),
        mtu: i64::from(self.mtu),
        split_dns: &[],
        split_includes: &self.split_includes,
        split_excludes: &self.split_excludes,
        gateway_addr,
      },
    )
  }
}

/// A security association to set up, and where its packets go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Esp {
  pub keys: EspKeys,
  /// The gateway's address with the `<udp-port>`.
  pub target: SocketAddr,
  /// `<gw-address-v6>` or `<gw-address>`, the address the probes ping. With
  /// NLB it is the VIP candidate, up to the control exchange.
  pub probe_target: IpAddr,
  /// The control exchange that comes before the probes with NLB.
  pub exchange: Option<Exchange>,
}

/// What the attempt's earlier configurations leave for the next one.
#[derive(Debug, Clone, Default)]
pub struct Attempt {
  /// The settings of the last configuration applied, with what an NLB gateway
  /// gave since; None before the first.
  pub previous: Option<Settings>,
  /// The IPv4 and IPv6 address that configuration named, and those that an NLB
  /// gateway gave last.
  named: [Option<String>; 2],
  assigned: [Option<String>; 2],
  /// ESP is off for the rest of the attempt.
  pub esp_off: bool,
  /// The UDP target of the last configuration that had one.
  pub udp_target: Option<SocketAddr>,
  /// The path of the tunnel GET.
  pub tunnel_path: Option<String>,
}

impl Attempt {
  /// Whether the next document's `<ipsec>` counts, as [`Context::esp`]
  /// takes it: ESP is enabled and the first configuration brought keys.
  ///
  /// [`Context::esp`]: crate::codec::xml::Context::esp
  pub fn esp(&self, inputs: &Inputs) -> bool {
    inputs.esp && !self.esp_off
  }

  /// An NLB gateway gave the client of `settings`, the last ones applied,
  /// what `assigned` holds.
  pub fn assign(&mut self, settings: &mut Settings, assigned: &Assigned, lines: &mut Vec<Line>) {
    settings.assign(assigned, lines);
    let Assigned { vip, vip6, .. } = assigned;
    for (last, vip) in self.assigned.iter_mut().zip([vip, vip6]) {
      if vip.is_some() {
        last.clone_from(vip);
      }
    }
    self.previous = Some(settings.clone());
  }

  /// The rule for a reconnect and a rekey: each value the attempt had must
  /// come again, unchanged. An NLB gateway may name either of the addresses it
  /// gave: the last getconfig's own, or the one that came after it.
  fn same_addresses(&self, previous: &Settings, next: &Settings, lines: &mut Vec<Line>) -> Result<(), Failure> {
    let [named, named6] = &self.named;
    let [assigned, assigned6] = &self.assigned;
    let checks = [
      ("Legacy IP address", &previous.addr, &next.addr, [named, assigned]),
      ("Legacy IP netmask", &previous.netmask, &next.netmask, [&None; 2]),
      ("IPv6 address", &previous.addr6, &next.addr6, [named6, assigned6]),
      ("IPv6 netmask", &previous.netmask6, &next.netmask6, [&None; 2]),
    ];
    for (what, had, got, others) in checks {
      if let Some(had) = had
        && got.as_ref() != Some(had)
        && (got.is_none() || !others.contains(&got))
      {
        lines.push(Line::error(format!(
          "Reconnect gave different {what} ({} != {had})",
          shown(got.as_deref())
        )));
        return Err(Failure::Refused);
      }
    }
    Ok(())
  }
}

/// What the session brings to each configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inputs {
  /// The gateway's address on the main connection.
  pub peer: IpAddr,
  /// False when ESP is disabled for the connection.
  pub esp: bool,
  pub user_mtu: Option<u32>,
  pub path: PathInfo,
  /// The forced DPD interval in seconds; None or 0 when not forced.
  pub dpd: Option<u32>,
  /// DPD and keepalive when not forced.
  pub default_dpd: Duration,
}

/// A configuration that applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
  pub settings: Settings,
  /// The security association to set up; None means TLS only.
  pub esp: Option<Esp>,
  /// The path of the tunnel GET.
  pub tunnel_path: String,
  /// The gateway is NLB, going by this configuration.
  pub nlb: bool,
  /// It came with the checksum of the private gateway's certificate.
  pub cert_checksum: bool,
}

fn shown(value: Option<&str>) -> &str {
  value.unwrap_or("(null)")
}

/// Applies `config` to `attempt`.
pub fn apply(
  attempt: &mut Attempt,
  config: GatewayConfig,
  inputs: &Inputs,
  lines: &mut Vec<Line>,
) -> Result<Applied, Failure> {
  let GatewayConfig {
    addr,
    netmask,
    addr6,
    mtu,
    lifetime,
    user_expires,
    lifetime_notify_prior,
    lifetime_notify_message,
    idle_timeout,
    tunnel_path,
    timeout,
    dns,
    wins,
    domain,
    split_includes,
    split_excludes,
    mut options,
    keys,
    udp_port,
    probe_target,
    nlb: elements,
    cert_checksum,
  } = config;
  if addr.is_none() && addr6.is_none() {
    lines.push(Line::error("No IP address received. Aborting"));
    return Err(Failure::Invalid);
  }
  let dpd = match inputs.dpd {
    Some(0) | None => inputs.default_dpd,
    Some(forced) => Duration::from_secs(u64::from(forced.max(2))),
  };
  let mut settings = Settings {
    addr,
    netmask,
    addr6,
    netmask6: None,
    mtu,
    dns,
    nbns: wins,
    domain: domain.map(|domain| domain.replace([';', ','], " ")),
    split_includes,
    split_excludes,
    options: Vec::new(),
    idle_timeout,
    lifetime,
    user_expires,
    lifetime_notify_prior,
    lifetime_notify_message,
    timeout,
    dpd,
    keepalive: dpd,
  };
  // The search option shares the domain's text, so it changes with it.
  if let Some(domain) = &settings.domain
    && let Some((_, value)) = options.iter_mut().find(|(name, _)| name == "search")
  {
    value.clone_from(domain);
  }
  settings.options = options;

  let first = attempt.previous.is_none();
  if let Some(previous) = &attempt.previous {
    attempt.same_addresses(previous, &settings, lines)?;
    if settings.mtu == 0 {
      settings.mtu = previous.mtu;
    }
  }
  if settings.mtu != 0 && settings.mtu < 1280 && (settings.addr6.is_some() || settings.netmask6.is_some()) {
    lines.push(Line::error(format!(
      "IPv6 configuration received but MTU {} is too small.",
      settings.mtu
    )));
  }

  let target =
    udp_port
      .map(|port| SocketAddr::new(inputs.peer, port))
      .or(if first { None } else { attempt.udp_target });
  let enabled = attempt.esp(inputs);
  let nlb = elements.is_some();
  // Without its exchange an NLB gateway takes no ESP.
  let (vip, exchange) = match elements {
    Some(elements) => (elements.vip, elements.exchange(lines)),
    None => (None, None),
  };
  let keys = keys.filter(|_| exchange.is_some() || !nlb);
  let probe_target = probe_target.map(|target| vip.map_or(target, IpAddr::V4));
  let esp = if enabled {
    match (keys, target, probe_target) {
      (Some(keys), Some(target), Some(probe_target)) => Some(Esp {
        keys,
        target,
        probe_target,
        exchange,
      }),
      (Some(_), None, _) => {
        lines.push(Line::debug("No ESP UDP port received; the tunnel will be TLS only."));
        None
      }
      _ => None,
    }
  } else {
    None
  };
  if first && esp.is_none() {
    attempt.esp_off = true;
  }

  if settings.mtu == 0 {
    let peer_v6 = inputs.peer.is_ipv6();
    let (mtu, transport) = match &esp {
      Some(esp) => (
        mtu::esp_mtu(esp.keys.suite, peer_v6, inputs.user_mtu, inputs.path),
        "ESP tunnel".to_owned(),
      ),
      None => {
        let reason = if enabled {
          "No ESP keys received"
        } else {
          "ESP disabled"
        };
        (
          mtu::tls_mtu(peer_v6, inputs.user_mtu, inputs.path),
          format!("SSL tunnel. {reason}"),
        )
      }
    };
    settings.mtu = mtu;
    lines.push(Line::error(format!(
      "No MTU received. Calculated {mtu} for {transport}"
    )));
  }

  if let Some(path) = tunnel_path {
    attempt.tunnel_path = Some(path);
  }
  if target.is_some() {
    attempt.udp_target = target;
  }
  attempt.named = [settings.addr.clone(), settings.addr6.clone()];
  attempt.previous = Some(settings.clone());
  Ok(Applied {
    settings,
    esp,
    tunnel_path: attempt
      .tunnel_path
      .clone()
      .unwrap_or_else(|| STANDARD_TUNNEL_PATH.to_owned()),
    nlb,
    cert_checksum,
  })
}

/// Whether nothing but a network can have given `address` to an interface.
pub fn can_be_a_tunnels(address: &IpAddr) -> bool {
  let local = match address {
    IpAddr::V4(address) => address.is_link_local() || address.is_broadcast(),
    IpAddr::V6(address) => address.is_unicast_link_local(),
  };
  !(local || address.is_unspecified() || address.is_loopback() || address.is_multicast())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
  use super::*;
  use crate::{
    Level, Limits,
    codec::{
      nlb,
      xml::{Context, getconfig_answer},
    },
    esp::Suite,
  };

  const PEER: &str = "192.0.2.10";

  const ESP: &str = "<gw-address>10.99.0.1</gw-address><ipsec><udp-port>4501</udp-port>\
<enc-algo>aes-128-cbc</enc-algo><hmac-algo>sha1</hmac-algo>\
<c2s-spi>0x1a2b3c4d</c2s-spi><s2c-spi>0x5e6f7a8b</s2c-spi>\
<akey-s2c><bits>160</bits><val>1413121110090807060504030201000f0e0d0c0b</val></akey-s2c>\
<ekey-s2c><bits>128</bits><val>ffeeddccbbaa99887766554433221100</val></ekey-s2c>\
<akey-c2s><bits>160</bits><val>0102030405060708090a0b0c0d0e0f1011121314</val></akey-c2s>\
<ekey-c2s><bits>128</bits><val>00112233445566778899aabbccddeeff</val></ekey-c2s></ipsec>";

  const ADDRESS: &str = "<ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask>";

  fn inputs() -> Inputs {
    Inputs {
      peer: PEER.parse().unwrap(),
      esp: true,
      user_mtu: None,
      path: PathInfo {
        path_mtu: Some(1500),
        mss: Some(1460),
      },
      dpd: None,
      default_dpd: Limits::DEFAULT.dpd,
    }
  }

  fn document(inner: &str, inputs: &Inputs) -> GatewayConfig {
    let body = format!("<response status=\"success\">{inner}</response>");
    let context = Context {
      ipv6: true,
      esp: inputs.esp,
      peer: Some(PEER),
    };
    getconfig_answer(Some(body.as_bytes()), context, &mut Vec::new()).unwrap()
  }

  fn apply_to(attempt: &mut Attempt, inner: &str, inputs: &Inputs) -> (Result<Applied, Failure>, Vec<Line>) {
    let mut lines = Vec::new();
    let result = apply(attempt, document(inner, inputs), inputs, &mut lines);
    (result, lines)
  }

  #[test]
  fn the_sessions_end_and_its_warning_are_kept() {
    let inner = format!(
      "{ADDRESS}<lifetime>86400</lifetime><user-expires>1767225600</user-expires>\
<lifetime-notify-prior>3600</lifetime-notify-prior><lifetime-notify-message>soon</lifetime-notify-message>"
    );
    let settings = apply_to(&mut Attempt::default(), &inner, &inputs()).0.unwrap().settings;
    assert_eq!(settings.lifetime, Some(86400));
    assert_eq!(settings.user_expires, Some(1_767_225_600));
    assert_eq!(settings.lifetime_notify_prior, Some(3600));
    assert_eq!(settings.lifetime_notify_message.as_deref(), Some("soon"));
  }

  #[test]
  fn no_address_at_all_is_invalid() {
    let (result, lines) = apply_to(&mut Attempt::default(), "<mtu>1400</mtu>", &inputs());
    assert_eq!(result, Err(Failure::Invalid));
    assert_eq!(lines[0].text, "No IP address received. Aborting");
    let (result, _) = apply_to(
      &mut Attempt::default(),
      "<ip-address-v6>fd00::2</ip-address-v6>",
      &inputs(),
    );
    assert!(result.is_ok(), "an IPv6 address alone is enough");
  }

  #[test]
  fn a_changed_address_on_a_reconnect_is_refused() {
    let mut attempt = Attempt::default();
    apply_to(
      &mut attempt,
      &format!("{ADDRESS}<ip-address-v6>fd00::2</ip-address-v6><mtu>1400</mtu>"),
      &inputs(),
    )
    .0
    .unwrap();
    let cases = [
      (
        "<ip-address>10.0.0.3</ip-address><netmask>255.255.255.255</netmask><ip-address-v6>fd00::2</ip-address-v6>",
        "Reconnect gave different Legacy IP address (10.0.0.3 != 10.0.0.2)",
      ),
      (
        "<netmask>255.255.255.255</netmask><ip-address-v6>fd00::2</ip-address-v6>",
        "Reconnect gave different Legacy IP address ((null) != 10.0.0.2)",
      ),
      (
        "<ip-address>10.0.0.2</ip-address><netmask>255.255.0.0</netmask><ip-address-v6>fd00::2</ip-address-v6>",
        "Reconnect gave different Legacy IP netmask (255.255.0.0 != 255.255.255.255)",
      ),
      (ADDRESS, "Reconnect gave different IPv6 address ((null) != fd00::2)"),
    ];
    for (inner, line) in cases {
      let mut again = attempt.clone();
      let (result, lines) = apply_to(&mut again, inner, &inputs());
      assert_eq!(result, Err(Failure::Refused), "{inner}");
      assert_eq!(
        (lines.last().unwrap().text.as_str(), lines.last().unwrap().level),
        (line, Level::Error)
      );
    }
    let (result, _) = apply_to(
      &mut attempt,
      &format!(
        "{ADDRESS}<ip-address-v6>fd00::2</ip-address-v6><access-routes><member>10.9.0.0/16</member></access-routes>"
      ),
      &inputs(),
    );
    assert_eq!(
      result.unwrap().settings.split_includes,
      ["10.9.0.0/16"],
      "routes may change"
    );
  }

  #[test]
  fn a_new_address_where_there_was_none_is_accepted() {
    let mut attempt = Attempt::default();
    apply_to(
      &mut attempt,
      "<ip-address>10.0.0.2</ip-address><mtu>1400</mtu>",
      &inputs(),
    )
    .0
    .unwrap();
    let (result, _) = apply_to(
      &mut attempt,
      &format!("{ADDRESS}<ip-address-v6>fd00::2</ip-address-v6>"),
      &inputs(),
    );
    assert!(result.is_ok());
  }

  #[test]
  fn the_mtu_is_computed_when_0_for_the_transport_in_use() {
    let (applied, lines) = apply_to(
      &mut Attempt::default(),
      &format!("{ADDRESS}{ESP}<mtu>0</mtu>"),
      &inputs(),
    );
    let applied = applied.unwrap();
    assert!(applied.esp.is_some());
    assert_eq!(
      applied.settings.mtu, 1422,
      "AES-CBC with SHA-1 on a 1500-byte IPv4 path"
    );
    assert_eq!(
      lines.last().unwrap().text,
      "No MTU received. Calculated 1422 for ESP tunnel"
    );

    let (applied, lines) = apply_to(&mut Attempt::default(), ADDRESS, &inputs());
    assert_eq!(applied.unwrap().settings.mtu, 1455, "the MSS less 5");
    assert_eq!(
      lines.last().unwrap().text,
      "No MTU received. Calculated 1455 for SSL tunnel. No ESP keys received"
    );

    let off = Inputs { esp: false, ..inputs() };
    let gave_up = Attempt {
      esp_off: true,
      ..Attempt::default()
    };
    for (mut attempt, inputs) in [(Attempt::default(), off), (gave_up, inputs())] {
      let (applied, lines) = apply_to(&mut attempt, &format!("{ADDRESS}{ESP}"), &inputs);
      assert_eq!(applied.unwrap().settings.mtu, 1455, "without ESP, the TLS calculation");
      assert_eq!(
        lines.last().unwrap().text,
        "No MTU received. Calculated 1455 for SSL tunnel. ESP disabled"
      );
      assert_eq!(lines.last().unwrap().level, Level::Error);
    }

    let user = Inputs {
      user_mtu: Some(1300),
      ..inputs()
    };
    let (applied, _) = apply_to(&mut Attempt::default(), ADDRESS, &user);
    assert_eq!(applied.unwrap().settings.mtu, 1295);

    let (applied, lines) = apply_to(&mut Attempt::default(), &format!("{ADDRESS}<mtu>1400</mtu>"), &user);
    assert_eq!(applied.unwrap().settings.mtu, 1400, "a gateway MTU is used as given");
    assert!(lines.iter().all(|line| !line.text.starts_with("No MTU")));
  }

  #[test]
  fn a_later_configuration_without_an_mtu_keeps_the_first() {
    let mut attempt = Attempt::default();
    apply_to(&mut attempt, ADDRESS, &inputs()).0.unwrap();
    let path = Inputs {
      path: PathInfo::default(),
      ..inputs()
    };
    let (applied, lines) = apply_to(&mut attempt, ADDRESS, &path);
    assert_eq!(applied.unwrap().settings.mtu, 1455);
    assert!(lines.iter().all(|line| !line.text.starts_with("No MTU")));
  }

  #[test]
  fn a_small_mtu_with_ipv6_is_reported() {
    let (applied, lines) = apply_to(
      &mut Attempt::default(),
      "<ip-address-v6>fd00::2</ip-address-v6><mtu>1200</mtu>",
      &inputs(),
    );
    assert_eq!(applied.unwrap().settings.mtu, 1200);
    assert!(
      lines
        .iter()
        .any(|line| line.text == "IPv6 configuration received but MTU 1200 is too small.")
    );
  }

  #[test]
  fn dpd_is_10_unless_forced_and_a_forced_1_is_2() {
    for (forced, dpd) in [(None, 10), (Some(0), 10), (Some(1), 2), (Some(2), 2), (Some(30), 30)] {
      let with = Inputs {
        dpd: forced,
        ..inputs()
      };
      let settings = apply_to(&mut Attempt::default(), ADDRESS, &with).0.unwrap().settings;
      let dpd = Duration::from_secs(dpd);
      assert_eq!((settings.dpd, settings.keepalive), (dpd, dpd), "{forced:?}");
    }
    let default_dpd = Duration::from_millis(200);
    for (forced, dpd) in [(None, default_dpd), (Some(3), Duration::from_secs(3))] {
      let with = Inputs {
        dpd: forced,
        default_dpd,
        ..inputs()
      };
      let settings = apply_to(&mut Attempt::default(), ADDRESS, &with).0.unwrap().settings;
      assert_eq!((settings.dpd, settings.keepalive), (dpd, dpd), "{forced:?}");
    }
  }

  #[test]
  fn separators_in_the_domain_become_spaces_in_the_option_too() {
    let inner = format!(
      "{ADDRESS}<dns-suffix><member>a.example.com;b.example.com</member></dns-suffix>\
<dns-suffix><member>c.example.com,d.example.com</member></dns-suffix>"
    );
    let settings = apply_to(&mut Attempt::default(), &inner, &inputs()).0.unwrap().settings;
    assert_eq!(settings.domain.as_deref(), Some("c.example.com d.example.com"));
    let search: Vec<_> = settings
      .options
      .iter()
      .filter(|(name, _)| name == "search")
      .map(|(_, value)| value.as_str())
      .collect();
    assert_eq!(search, ["c.example.com d.example.com", "a.example.com;b.example.com"]);
  }

  #[test]
  fn esp_goes_to_the_peer_at_the_udp_port() {
    let (applied, _) = apply_to(
      &mut Attempt::default(),
      &format!("{ADDRESS}{ESP}<mtu>1400</mtu>"),
      &inputs(),
    );
    let esp = applied.unwrap().esp.unwrap();
    assert_eq!(esp.target, "192.0.2.10:4501".parse().unwrap());
    assert_eq!(esp.probe_target, "10.99.0.1".parse::<IpAddr>().unwrap());
    assert_eq!(esp.keys.suite, Suite::Aes128CbcSha1);
  }

  #[test]
  fn a_first_config_without_esp_keys_keeps_esp_off_for_the_session() {
    let mut attempt = Attempt::default();
    apply_to(&mut attempt, &format!("{ADDRESS}<mtu>1400</mtu>"), &inputs())
      .0
      .unwrap();
    assert!(attempt.esp_off);
    assert!(!attempt.esp(&inputs()), "later documents are read without <ipsec>");
    let (applied, _) = apply_to(&mut attempt, &format!("{ADDRESS}{ESP}"), &inputs());
    assert_eq!(applied.unwrap().esp, None);
  }

  #[test]
  fn a_first_config_without_udp_port_is_tls_only() {
    let esp = ESP.replace("<udp-port>4501</udp-port>", "");
    let mut attempt = Attempt::default();
    let (applied, lines) = apply_to(&mut attempt, &format!("{ADDRESS}{esp}<mtu>1400</mtu>"), &inputs());
    assert_eq!(applied.unwrap().esp, None);
    assert!(attempt.esp_off);
    assert!(
      lines
        .iter()
        .any(|line| line.level == Level::Debug && line.text.starts_with("No ESP UDP port"))
    );
  }

  #[test]
  fn a_later_configuration_without_udp_port_keeps_the_udp_target() {
    let mut attempt = Attempt::default();
    apply_to(&mut attempt, &format!("{ADDRESS}{ESP}<mtu>1400</mtu>"), &inputs())
      .0
      .unwrap();
    let esp = ESP
      .replace("<udp-port>4501</udp-port>", "")
      .replace("0x1a2b3c4d", "0x11111111");
    let (applied, _) = apply_to(&mut attempt, &format!("{ADDRESS}{esp}"), &inputs());
    let esp = applied.unwrap().esp.unwrap();
    assert_eq!(esp.target, "192.0.2.10:4501".parse().unwrap());
    assert_eq!(esp.keys.spi_out, 0x11111111, "new keys");
    let (applied, _) = apply_to(&mut attempt, ADDRESS, &inputs());
    assert_eq!(
      applied.unwrap().esp,
      None,
      "a later configuration without keys is TLS only"
    );
    let (applied, _) = apply_to(&mut attempt, &format!("{ADDRESS}{ESP}"), &inputs());
    assert!(applied.unwrap().esp.is_some(), "but ESP is not off for the attempt");
  }

  #[test]
  fn a_missing_tunnel_path_keeps_the_path_in_use() {
    let mut attempt = Attempt::default();
    let (applied, _) = apply_to(&mut attempt, &format!("{ADDRESS}<mtu>1400</mtu>"), &inputs());
    assert_eq!(applied.unwrap().tunnel_path, STANDARD_TUNNEL_PATH);
    apply_to(
      &mut attempt,
      &format!("{ADDRESS}<ssl-tunnel-url>/other</ssl-tunnel-url>"),
      &inputs(),
    )
    .0
    .unwrap();
    let (applied, _) = apply_to(&mut attempt, ADDRESS, &inputs());
    assert_eq!(applied.unwrap().tunnel_path, "/other");
  }

  #[test]
  fn the_configuration_comes_through_tunnel_types() {
    let inner = "<ip-address>10.0.0.2</ip-address><netmask>255.255.0.0</netmask><mtu>1400</mtu>\
<dns><member>10.0.0.53</member></dns><dns-suffix><member>a.example.com;b.example.com</member></dns-suffix>\
<access-routes><member>10.1.2.3/8</member></access-routes>";
    let settings = apply_to(&mut Attempt::default(), inner, &inputs()).0.unwrap().settings;
    let configuration = settings.configuration("tun0", Some(PEER));
    assert_eq!(configuration.interface, "tun0");
    assert_eq!(configuration.mtu, Some(1400));
    assert_eq!(configuration.dns, ["10.0.0.53"]);
    assert_eq!(configuration.search_domains, ["a.example.com", "b.example.com"]);
    assert_eq!(configuration.included_routes, ["10.0.0.0/16", "10.0.0.0/8"]);
    assert_eq!(configuration.gateway_ip.as_deref(), Some(PEER));
  }

  const HS_KEY: &str = "<hs-key><bits>256</bits>\
<val>404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f</val></hs-key>";
  const BLOBS: &str = "<enc-hs-key>ZW5j</enc-hs-key><tunnel-opaque><val>b3BhcXVl</val></tunnel-opaque>";
  const BOTH: &str = "<ip-address>10.0.0.2</ip-address><ip-address-v6>fd00::2</ip-address-v6><mtu>1400</mtu>";
  const VIP: &str = "10.107.0.108";
  const VIP6: &str = "fd00:107::108";

  /// What a gateway behind a load balancer gives, for both families.
  fn assigned() -> Assigned {
    let texts = |texts: [&str; 2]| Some(texts.map(str::to_owned).to_vec());
    Assigned {
      vip: Some(VIP.into()),
      gateway: Some("10.107.0.1".into()),
      vip6: Some(VIP6.into()),
      gateway6: Some("fd00:107::1".into()),
      dns: texts(["10.107.0.53", "10.107.0.54"]),
      wins: texts(["10.107.0.55", "10.107.0.56"]),
    }
  }

  /// The settings of `inner` with `assigned` on top, and the lines about it.
  fn assigned_to(attempt: &mut Attempt, inner: &str, assigned: &Assigned) -> (Settings, Vec<String>) {
    let mut settings = apply_to(attempt, inner, &inputs()).0.unwrap().settings;
    let mut lines = Vec::new();
    attempt.assign(&mut settings, assigned, &mut lines);
    assert_eq!(attempt.previous.as_ref(), Some(&settings));
    (settings, lines.into_iter().map(|line| line.text).collect())
  }

  fn values<'a>(settings: &'a Settings, name: &str) -> Vec<&'a str> {
    let options = settings.options.iter().filter(|(option, _)| option == name);
    options.map(|(_, value)| value.as_str()).collect()
  }

  #[test]
  fn an_nlb_gateway_replaces_the_addresses_and_the_servers() {
    let inner = format!(
      "{BOTH}<dns><member>10.0.0.53</member><member>10.0.0.54</member><member>10.0.0.55</member></dns>\
<wins><member>10.0.0.56</member></wins>"
    );
    let (settings, lines) = assigned_to(&mut Attempt::default(), &inner, &assigned());
    assert_eq!(settings.addresses(), (Some(VIP), Some(VIP6)));
    assert_eq!(settings.dns, ["10.107.0.53", "10.107.0.54"]);
    let nbns = settings.nbns.each_ref().map(Option::as_deref);
    assert_eq!(nbns, [Some("10.107.0.55"), Some("10.107.0.56"), None]);
    // The script reads the options as well, the last value at the head.
    assert_eq!(values(&settings, "ipaddr"), [VIP]);
    assert_eq!(values(&settings, "ipaddr6"), [VIP6]);
    assert_eq!(values(&settings, "DNS"), ["10.107.0.54", "10.107.0.53"]);
    assert_eq!(values(&settings, "WINS"), ["10.107.0.56", "10.107.0.55"]);
    assert_eq!(lines, [] as [&str; 0]);
  }

  /// Without a list the getconfig's servers stay; with an empty one there are
  /// none.
  #[test]
  fn only_a_list_that_came_replaces_the_servers() {
    let inner = format!("{BOTH}<dns><member>10.0.0.53</member></dns><wins><member>10.0.0.56</member></wins>");
    let none = Assigned {
      dns: None,
      wins: None,
      ..assigned()
    };
    let (settings, _) = assigned_to(&mut Attempt::default(), &inner, &none);
    assert_eq!(settings.dns, ["10.0.0.53"]);
    assert_eq!(values(&settings, "DNS"), ["10.0.0.53"]);
    assert_eq!(settings.nbns[0].as_deref(), Some("10.0.0.56"));
    let empty = Assigned {
      dns: Some(Vec::new()),
      wins: Some(Vec::new()),
      ..assigned()
    };
    let (settings, _) = assigned_to(&mut Attempt::default(), &inner, &empty);
    assert_eq!((settings.dns.len(), &settings.nbns), (0, &[None, None, None]));
    assert_eq!(values(&settings, "DNS"), [] as [&str; 0]);
    assert_eq!(values(&settings, "WINS"), [] as [&str; 0]);
  }

  /// A client without a family gets no address of it.
  #[test]
  fn an_nlb_gateway_gives_no_address_of_a_family_the_client_lacks() {
    for (inner, addresses) in [
      ("<ip-address>10.0.0.2</ip-address>", (Some(VIP), None)),
      ("<ip-address-v6>fd00::2</ip-address-v6>", (None, Some(VIP6))),
    ] {
      let (settings, _) = assigned_to(&mut Attempt::default(), inner, &assigned());
      assert_eq!(settings.addresses(), addresses);
      let options = (values(&settings, "ipaddr"), values(&settings, "ipaddr6"));
      assert_eq!(options.0.first().copied(), addresses.0);
      assert_eq!(options.1.first().copied(), addresses.1);
    }
  }

  /// An access route where there was none would take the default route away
  /// (design §3.18, N6).
  #[test]
  fn the_private_gateway_gets_a_route_only_beside_access_routes() {
    let line = |ip: &str| format!("NLB: add an access route for NLB private ip: {ip}.");
    let (v4, v6) = ("10.107.0.1/32", "fd00:107::1/128");
    let cases: [(&str, &[&str], &[&str]); 5] = [
      ("", &[], &[]),
      ("<member>10.1.0.0/16</member>", &[v4, "10.1.0.0/16"], &["10.107.0.1"]),
      ("<member>fd00:1::/64</member>", &[v6, "fd00:1::/64"], &["fd00:107::1"]),
      (
        "<member>10.1.0.0/16</member><member>fd00:1::/64</member>",
        &[v6, v4, "fd00:1::/64", "10.1.0.0/16"],
        &["10.107.0.1", "fd00:107::1"],
      ),
      ("<member>10.107.0.1/32</member>", &[v4], &[]),
    ];
    for (routes, includes, told) in cases {
      let inner = format!("{BOTH}<access-routes>{routes}</access-routes>");
      let (settings, lines) = assigned_to(&mut Attempt::default(), &inner, &assigned());
      let mut had: Vec<&str> = settings.split_includes.iter().map(String::as_str).collect();
      let mut wanted = includes.to_vec();
      had.sort_unstable();
      wanted.sort_unstable();
      assert_eq!(had, wanted, "{routes}");
      assert_eq!(values(&settings, "split-include"), settings.split_includes, "{routes}");
      assert_eq!(lines, told.iter().map(|ip| line(ip)).collect::<Vec<_>>(), "{routes}");
    }
  }

  /// In a `110 ` line a VIP of zeros leaves the getconfig's address, and a
  /// private gateway of zeros only gets no route (design §3.18, N8).
  #[test]
  fn zeros_in_a_110_line_count_for_nothing_else() {
    let inner =
      format!("{BOTH}<access-routes><member>10.1.0.0/16</member><member>fd00:1::/64</member></access-routes>");
    for given in 0..16 {
      let [vip, gateway, vip6, gateway6] = [1, 2, 4, 8].map(|bit| given & bit != 0);
      let text = |given: bool, addr: &'static str, zeros| if given { addr } else { zeros };
      let line = format!(
        "110 {:<15}{:<15}{:<64}{:<39}{:<39}",
        text(vip, VIP, "0.0.0.0"),
        text(gateway, "10.107.0.1", "0.0.0.0"),
        "",
        text(vip6, VIP6, "::"),
        text(gateway6, "fd00:107::1", "::"),
      );
      let assigned = nlb::line(line.as_bytes()).unwrap();
      let (settings, _) = assigned_to(&mut Attempt::default(), &inner, &assigned);
      let addresses = (text(vip, VIP, "10.0.0.2"), text(vip6, VIP6, "fd00::2"));
      assert_eq!(settings.addresses(), (Some(addresses.0), Some(addresses.1)), "{line}");
      let routes = [
        ("10.1.0.0/16", true),
        ("fd00:1::/64", true),
        ("10.107.0.1/32", gateway),
        ("fd00:107::1/128", gateway6),
      ];
      for (route, routed) in routes {
        let has = settings.split_includes.iter().any(|include| include == route);
        assert_eq!(has, routed, "{route}: {line}");
      }
      let expected = routes.iter().filter(|(_, routed)| *routed).count();
      assert_eq!(settings.split_includes.len(), expected, "{line}");
    }
  }

  /// The next getconfig names the address the gateway gave, or its own of
  /// before (design §3.18, N5).
  #[test]
  fn after_a_vip_the_next_configuration_names_either_address() {
    let mut attempt = Attempt::default();
    assigned_to(&mut attempt, BOTH, &assigned());
    let named =
      |v4: &str, v6: &str| format!("<ip-address>{v4}</ip-address><ip-address-v6>{v6}</ip-address-v6><mtu>1400</mtu>");
    for v4 in ["10.0.0.2", VIP] {
      for v6 in ["fd00::2", VIP6] {
        let mut attempt = attempt.clone();
        for _ in 0..3 {
          let (settings, _) = assigned_to(&mut attempt, &named(v4, v6), &assigned());
          assert_eq!(settings.addresses(), (Some(VIP), Some(VIP6)));
        }
      }
    }
    // Its own of before is the last one it named.
    let mut later = attempt.clone();
    assert!(apply_to(&mut later, &named(VIP, VIP6), &inputs()).0.is_ok());
    let (result, _) = apply_to(&mut later, &named("10.0.0.2", VIP6), &inputs());
    assert_eq!(result, Err(Failure::Refused));
    let refused = [
      (
        named("10.0.0.3", "fd00::2"),
        "Legacy IP address (10.0.0.3 != 10.107.0.108)",
      ),
      (named(VIP, "fd00::3"), "IPv6 address (fd00::3 != fd00:107::108)"),
      (
        format!("<ip-address>{VIP}</ip-address>"),
        "IPv6 address ((null) != fd00:107::108)",
      ),
    ];
    for (inner, line) in refused {
      let (result, lines) = apply_to(&mut attempt.clone(), &inner, &inputs());
      assert_eq!(result, Err(Failure::Refused), "{inner}");
      let last = &lines.last().unwrap().text;
      assert_eq!(last, &format!("Reconnect gave different {line}"));
    }
  }

  #[test]
  fn with_nlb_the_vip_candidate_is_the_target_until_the_exchange() {
    let inner = format!("{ADDRESS}<default-gateway>10.99.0.2</default-gateway>{ESP}");
    for (gateway, candidate) in [
      ("<gw-address>10.99.0.1</gw-address>", "10.99.0.1"),
      ("<gw-address>0.0.0.0</gw-address>", "10.99.0.2"),
    ] {
      let inner = inner.replace("<gw-address>10.99.0.1</gw-address>", gateway);
      let (applied, _) = apply_to(&mut Attempt::default(), &format!("{inner}{HS_KEY}{BLOBS}"), &inputs());
      let applied = applied.unwrap();
      assert!(applied.nlb);
      let esp = applied.esp.unwrap();
      assert!(esp.exchange.is_some());
      assert_eq!(esp.probe_target.to_string(), candidate);
      let (applied, _) = apply_to(&mut Attempt::default(), &inner, &inputs());
      let applied = applied.unwrap();
      assert!(!applied.nlb);
      assert_eq!(applied.esp.unwrap().exchange, None);
    }
  }

  /// TLS alone, for a configuration whose exchange cannot be, and only for
  /// that one (design §3.18, N1 and N3).
  #[test]
  fn incomplete_nlb_elements_leave_the_configuration_with_tls_alone() {
    let short = HS_KEY
      .replace("404142434445464748494a4b4c4d4e4f", "")
      .replace("256", "128");
    let key = "NLB requires a 256-bit hs-key for the tunnel-control exchange";
    let blobs = "NLB requires enc-hs-key and tunnel-opaque for the tunnel-control exchange";
    let cases = [
      (format!("{short}{BLOBS}"), key),
      (BLOBS.to_owned(), key),
      (HS_KEY.to_owned(), blobs),
      (format!("{HS_KEY}{}", BLOBS.replace("ZW5j", "")), blobs),
      (format!("{HS_KEY}{}", BLOBS.replace("b3BhcXVl", "")), blobs),
    ];
    for (elements, line) in cases {
      let mut attempt = Attempt::default();
      apply_to(&mut attempt, &format!("{ADDRESS}{ESP}"), &inputs()).0.unwrap();
      let (applied, lines) = apply_to(&mut attempt, &format!("{ADDRESS}{ESP}{elements}"), &inputs());
      let applied = applied.unwrap();
      assert!(applied.nlb, "{elements}");
      assert_eq!(applied.esp, None, "{elements}");
      let told: Vec<&Line> = lines.iter().filter(|told| told.text == line).collect();
      assert_eq!(told.len(), 1, "{elements}: {lines:?}");
      assert_eq!(told[0].level, Level::Error);
      let (applied, _) = apply_to(&mut attempt, &format!("{ADDRESS}{ESP}"), &inputs());
      let applied = applied.unwrap();
      assert!(!applied.nlb);
      assert!(applied.esp.is_some(), "the next configuration has none of them");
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
}
