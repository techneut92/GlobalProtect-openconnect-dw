use askama::Template;
use clap::Args;
use gpapi::{clap::args::Os, utils::host_utils};
use log::debug;
use std::collections::HashMap;
use xmltree::Element;

mod detectors;

use detectors::{BitdefenderInfo, ClamAvInfo, DefenderInfo, Products, SentinelInfo, UfwInfo};

#[derive(Template)]
#[template(path = "hip_report.xml")]
struct HipReportTemplate<'a> {
  client_version: &'a str,
  generate_time: String,
  day: String,
  month: String,
  year: String,
  user_name: &'a str,
  host_info: HostInfo<'a>,
  md5: &'a str,
}

/// Host information for HIP reporting
struct HostInfo<'a> {
  /// Common for all OSes, e.g., "Apple", "Microsoft", "Linux"
  os_vendor: &'a str,
  /// Common for all OSes, e.g., "Linux Ubuntu 20.04", "Apple Mac OS X 10.15.7", etc.
  os_version: &'a str,
  /// Only for macOS and Windows
  host_id: String,
  /// Common for all OSes
  host_name: String,
  /// Only for macOS and Windows, e.g., "10.15.7", "10.0.19044.2130"
  software_version: &'a str,
  domain: String,
  network_interfaces: Vec<NetworkInterface>,
  defender: Option<DefenderInfo>,
  clamav: Option<ClamAvInfo>,
  ufw: Option<UfwInfo>,
  sentinel: Option<SentinelInfo>,
  bitdefender: Option<BitdefenderInfo>,
}

impl<'a> HostInfo<'a> {
  fn new(
    os_vendor: &'a str,
    os_version: &'a str,
    host_id: String,
    software_version: &'a str,
    network_interfaces: Vec<NetworkInterface>,
  ) -> Self {
    Self {
      os_vendor,
      os_version,
      host_id,
      host_name: device_name(),
      software_version,
      domain: String::new(),
      network_interfaces,
      defender: None,
      clamav: None,
      ufw: None,
      sentinel: None,
      bitdefender: None,
    }
  }

  /// Get the first available IPv4 address from network interfaces
  pub fn default_ipv4(&self) -> &str {
    self
      .network_interfaces
      .first()
      .and_then(|iface| iface.ipv4.as_deref())
      .unwrap_or_default()
  }

  /// Get the first available IPv6 address from network interfaces
  pub fn default_ipv6(&self) -> &str {
    self
      .network_interfaces
      .first()
      .and_then(|iface| iface.ipv6.as_deref())
      .unwrap_or_default()
  }
}

/// Network interface information
#[derive(Clone)]
struct NetworkInterface {
  name: String,
  description: String,
  mac_address: Option<String>,
  ipv4: Option<String>,
  ipv6: Option<String>,
}

impl NetworkInterface {
  /// Create a new network interface with basic information
  fn new(name: String, description: String) -> Self {
    Self {
      name,
      description,
      mac_address: None,
      ipv4: None,
      ipv6: None,
    }
  }

  /// Set MAC address
  fn with_mac(mut self, mac: Option<String>) -> Self {
    self.mac_address = mac;
    self
  }

  /// Set IPv4 address
  fn with_ipv4(mut self, ipv4: Option<String>) -> Self {
    self.ipv4 = ipv4;
    self
  }

  /// Set IPv6 address
  fn with_ipv6(mut self, ipv6: Option<String>) -> Self {
    self.ipv6 = ipv6;
    self
  }
}

#[derive(Args)]
pub(crate) struct HipArgs {
  #[arg(long, help = "The GP client version, e.g., 6.2.4-49")]
  client_version: String,

  #[arg(long, value_enum, help = "The client OS")]
  client_os: Os,

  #[arg(long, help = "The OS version string, e.g., Apple Mac OS X 10.15.7")]
  os_version: String,

  #[arg(long, help = "The host ID the sign-in sent, which the report repeats")]
  host_id: Option<String>,

  #[arg(long, help = "The authentication cookie")]
  cookie: String,

  #[arg(long, help = "The client IPv4 address")]
  client_ip: Option<String>,

  #[arg(long, help = "The client IPv6 address")]
  client_ipv6: Option<String>,

  #[arg(long, help = "The MD5 digest to encode into the HIP report")]
  md5: String,
}

pub(crate) struct HipHandler<'a> {
  args: &'a HipArgs,
}

impl<'a> HipHandler<'a> {
  pub(crate) fn new(args: &'a HipArgs) -> Self {
    Self { args }
  }

  pub(crate) async fn handle(&self) -> anyhow::Result<()> {
    let cookie_params = self.parse_cookie();
    let report = self.generate_hip_report(&cookie_params).await?;

    debug!("Generated HIP report:\n{}", report);
    println!("{}", report);

    Ok(())
  }

  fn parse_cookie(&self) -> HashMap<String, String> {
    // Parse URL-encoded cookie string using serde_urlencoded
    serde_urlencoded::from_str(&self.args.cookie).unwrap_or_default()
  }

  /// Generate the complete HIP report XML
  async fn generate_hip_report(&self, cookie_params: &HashMap<String, String>) -> anyhow::Result<String> {
    let user_name = cookie_params.get("user").map(|s| s.as_str()).unwrap_or("");
    let collector = HostInfoCollector::new(self.args, cookie_params);
    let host_info = collector.collect().await;
    render_hip_report(self.args, user_name, host_info)
  }
}

fn render_hip_report(args: &HipArgs, user_name: &str, host_info: HostInfo<'_>) -> anyhow::Result<String> {
  let (generate_time, day, month, year) = get_current_time_components();

  let template = HipReportTemplate {
    client_version: &args.client_version,
    generate_time,
    day,
    month,
    year,
    user_name,
    host_info,
    md5: &args.md5,
  };

  let report = template.render()?;
  format_xml(&report)
}

// ============================================================================
// Host Information Collector
// ============================================================================

/// Helper struct for collecting host information
struct HostInfoCollector<'a> {
  args: &'a HipArgs,
  cookie_params: &'a HashMap<String, String>,
}

impl<'a> HostInfoCollector<'a> {
  fn new(args: &'a HipArgs, cookie_params: &'a HashMap<String, String>) -> Self {
    Self { args, cookie_params }
  }

  /// Collect host information based on the client OS
  async fn collect(&self) -> HostInfo<'a> {
    // Read from the host only where the report describes the host itself.
    let native = cfg!(target_os = "linux") && matches!(self.args.client_os, Os::Linux);
    let (domain, products) = if native {
      tokio::join!(detectors::domain(), detectors::detect())
    } else {
      (self.emulated_domain(), Products::default())
    };
    self.host_info(domain, products)
  }

  fn host_info(&self, domain: String, products: Products) -> HostInfo<'a> {
    let mut host_info = match self.args.client_os {
      Os::Linux => self.collect_linux(),
      Os::Mac => self.collect_macos(),
      Os::Windows => self.collect_windows(),
    };
    if let Some(host_id) = &self.args.host_id {
      host_info.host_id = host_id.clone();
    }
    host_info.domain = domain;
    host_info.defender = products.defender;
    host_info.clamav = products.clamav;
    host_info.ufw = products.ufw;
    host_info.sentinel = products.sentinel;
    host_info.bitdefender = products.bitdefender;
    host_info
  }

  /// The domain of a report for another OS: the sign-in's, as such a host
  /// would be joined to it.
  fn emulated_domain(&self) -> String {
    let domain = match self.args.client_os {
      Os::Linux => "",
      Os::Mac | Os::Windows => self.cookie_params.get("domain").map(String::as_str).unwrap_or_default(),
    };
    format!("{domain}.internal")
  }

  /// Collect network interface information with fallback
  fn collect_network_interface(&self) -> NetworkInterface {
    match netdev::get_default_interface() {
      Ok(iface) => NetworkInterface::new(
        iface.name.clone(),
        iface.description.unwrap_or_else(|| iface.name.clone()),
      )
      .with_mac(iface.mac_addr.map(|mac| mac.address()))
      .with_ipv4(iface.ipv4.first().map(|ip| ip.addr().to_string()))
      .with_ipv6(iface.ipv6.first().map(|ip| ip.addr().to_string())),

      Err(_) => NetworkInterface::new("unknown".to_string(), "unknown".to_string())
        .with_ipv4(self.args.client_ip.clone())
        .with_ipv6(self.args.client_ipv6.clone()),
    }
  }

  /// Collect Linux-specific host information
  fn collect_linux(&self) -> HostInfo<'a> {
    let iface = self.collect_network_interface();

    // Use the fixed interface name enp1s0f0 for Linux if it is not on Linux
    let iface = NetworkInterface {
      #[cfg(target_os = "linux")]
      name: iface.name,
      #[cfg(target_os = "linux")]
      description: iface.description,

      #[cfg(not(target_os = "linux"))]
      name: "enp1s0f0".to_string(),
      #[cfg(not(target_os = "linux"))]
      description: "enp1s0f0".to_string(),

      mac_address: iface.mac_address,
      ipv4: iface.ipv4,
      ipv6: iface.ipv6,
    };

    HostInfo::new(
      "Linux",
      &self.args.os_version,
      host_utils::derive_uuid(&[]),
      "",
      vec![iface],
    )
  }

  /// Collect macOS-specific host information
  fn collect_macos(&self) -> HostInfo<'a> {
    let iface = self.collect_network_interface();
    // macOS use the mac address as host ID
    let host_id = iface
      .mac_address
      .as_ref()
      .map(|s| s.to_string())
      .unwrap_or_else(|| "00:00:00:00:00:00".to_string());

    // Use the fixed interface name en0 for macOS if it is not on macOS
    let iface = NetworkInterface {
      #[cfg(target_os = "macos")]
      name: iface.name,
      #[cfg(target_os = "macos")]
      description: iface.description,

      #[cfg(not(target_os = "macos"))]
      name: "en0".to_string(),
      #[cfg(not(target_os = "macos"))]
      description: "en0".to_string(),

      mac_address: iface.mac_address,
      ipv4: iface.ipv4,
      ipv6: iface.ipv6,
    };

    HostInfo::new(
      "Apple",
      &self.args.os_version,
      host_id,
      host_utils::get_macos_version(),
      vec![iface],
    )
  }

  /// Collect Windows-specific host information
  fn collect_windows(&self) -> HostInfo<'a> {
    // Use the actual machine ID on Windows
    #[cfg(target_os = "windows")]
    let host_id = host_utils::get_machine_id().to_string();
    #[cfg(not(target_os = "windows"))]
    let host_id = host_utils::derive_uuid(&[]);

    let iface = self.collect_network_interface();

    // Use the fixed interface name if it is not on Windows
    let iface = NetworkInterface {
      #[cfg(target_os = "windows")]
      name: iface.name,
      #[cfg(target_os = "windows")]
      description: iface.description,

      #[cfg(not(target_os = "windows"))]
      name: derive_windows_network_name(&iface),
      #[cfg(not(target_os = "windows"))]
      description: "PANGP Virtual Ethernet Adapter Secure".to_string(),

      // mac address on windows should replace ':' with '-'
      mac_address: iface.mac_address.map(|mac| mac.replace(':', "-")),
      ipv4: iface.ipv4,
      ipv6: iface.ipv6,
    };

    // Add the local loopback interface
    let loopback_iface = NetworkInterface {
      name: derive_windows_network_name(&iface),
      description: "Software Loopback Interface 1".to_string(),
      mac_address: Some(String::new()),
      ipv4: Some("127.0.0.1".to_string()),
      ipv6: Some("::1".to_string()),
    };

    let ifaces = vec![iface, loopback_iface];

    HostInfo::new(
      "Microsoft",
      &self.args.os_version,
      host_id,
      host_utils::get_windows_version(),
      ifaces,
    )
  }
}

// ============================================================================
// Utility Functions
// ============================================================================

fn device_name() -> String {
  whoami::devicename()
    .or_else(|_| whoami::hostname())
    .unwrap_or_else(|_| "LocalHost".to_string())
}

/// Get current time components for HIP report
fn get_current_time_components() -> (String, String, String, String) {
  let now = jiff::ZonedDateTime::now();
  (
    now.strftime("%m/%d/%Y %H:%M:%S").to_string(),
    now.strftime("%d").to_string(),
    now.strftime("%m").to_string(),
    now.strftime("%Y").to_string(),
  )
}

/// Format XML string with proper indentation
fn format_xml(xml_str: &str) -> anyhow::Result<String> {
  let xml = Element::parse(xml_str.as_bytes())?;

  let config = xmltree::EmitterConfig::new().perform_indent(true);
  let mut xml_buf = Vec::new();
  xml.write_with_config(&mut xml_buf, config)?;

  Ok(String::from_utf8(xml_buf)?)
}

fn derive_windows_network_name(iface: &NetworkInterface) -> String {
  let seeds = [
    iface.mac_address.as_deref().unwrap_or("00:00:00:00:00:00"),
    iface.name.as_str(),
  ];

  format!("{{{}}}", host_utils::derive_uuid(&seeds).to_uppercase())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn args(client_os: Os, host_id: Option<&str>) -> HipArgs {
    HipArgs {
      client_version: "6.3.0-33".into(),
      client_os,
      os_version: "Linux Fedora 44".into(),
      host_id: host_id.map(str::to_string),
      cookie: "authcookie=A&user=alice&domain=corp".into(),
      client_ip: Some("192.0.2.2".into()),
      client_ipv6: None,
      md5: "0123456789abcdef".into(),
    }
  }

  fn cookie(args: &HipArgs) -> HashMap<String, String> {
    HipHandler::new(args).parse_cookie()
  }

  fn child_text(root: &Element, name: &str) -> Option<String> {
    root
      .get_child(name)
      .and_then(|e| e.get_text())
      .map(|text| text.into_owned())
  }

  /// Whether some `Prod` element carries every attribute of `wanted`.
  fn has_product(root: &Element, wanted: &[(&str, &str)]) -> bool {
    let mut stack = vec![root];
    while let Some(element) = stack.pop() {
      if element.name == "Prod"
        && wanted
          .iter()
          .all(|(name, value)| element.attributes.get(*name).is_some_and(|v| v == value))
      {
        return true;
      }
      stack.extend(element.children.iter().filter_map(|node| node.as_element()));
    }
    false
  }

  #[test]
  fn the_host_id_option_replaces_the_derived_one() {
    for os in [Os::Linux, Os::Mac, Os::Windows] {
      let args = args(os, Some("host-1"));
      let params = cookie(&args);
      let host_info = HostInfoCollector::new(&args, &params).host_info(String::new(), Products::default());
      assert_eq!(host_info.host_id, "host-1");
    }

    let args = args(Os::Linux, None);
    let params = cookie(&args);
    let host_info = HostInfoCollector::new(&args, &params).host_info(String::new(), Products::default());
    assert_eq!(host_info.host_id, host_utils::derive_uuid(&[]));
  }

  #[test]
  fn an_emulated_host_takes_the_sign_in_domain() {
    for (os, expected) in [
      (Os::Windows, "corp.internal"),
      (Os::Mac, "corp.internal"),
      (Os::Linux, ".internal"),
    ] {
      let args = args(os, None);
      let params = cookie(&args);
      assert_eq!(HostInfoCollector::new(&args, &params).emulated_domain(), expected);
    }
  }

  #[test]
  fn a_linux_report_lists_the_detected_products() {
    let args = args(Os::Linux, Some("host-1"));
    let params = cookie(&args);
    let products = Products {
      defender: None,
      clamav: Some(ClamAvInfo {
        version: "1.0.7".into(),
        definitions_version: Some("27480".into()),
        real_time_protection: true,
      }),
      ufw: Some(UfwInfo {
        version: "0.36.2".into(),
        is_enabled: false,
      }),
      sentinel: Some(SentinelInfo {
        version: "25.2.2.14".into(),
        real_time_protection: true,
      }),
      bitdefender: Some(BitdefenderInfo {
        version: "7.10.0".into(),
        engine_version: None,
        real_time_protection: None,
      }),
    };
    let host_info = HostInfoCollector::new(&args, &params).host_info("corp.example.test".into(), products);

    let report = render_hip_report(&args, "alice", host_info).unwrap();
    let root = Element::parse(report.as_bytes()).unwrap();

    assert_eq!(child_text(&root, "domain").as_deref(), Some("corp.example.test"));
    assert_eq!(child_text(&root, "host-id").as_deref(), Some("host-1"));
    for product in [
      &[("name", "Sentinel Agent"), ("version", "25.2.2.14")][..],
      &[("name", "ClamAV"), ("version", "1.0.7"), ("defver", "27480")],
      &[("name", "Bitdefender Endpoint Security Tools"), ("version", "7.10.0")],
      &[("name", "UFW"), ("version", "0.36.2")],
    ] {
      assert!(has_product(&root, product), "{product:?} missing in {report}");
    }
  }

  #[test]
  fn a_linux_report_without_products_lists_none() {
    let args = args(Os::Linux, None);
    let params = cookie(&args);
    let host_info = HostInfoCollector::new(&args, &params).host_info(String::new(), Products::default());
    let report = render_hip_report(&args, "alice", host_info).unwrap();

    let root = Element::parse(report.as_bytes()).unwrap();
    assert_eq!(child_text(&root, "domain"), None);
    assert!(!has_product(&root, &[("name", "ClamAV")]));
    assert!(!has_product(&root, &[("name", "UFW")]));
    assert!(has_product(&root, &[("name", "IPTables")]));
  }
}
