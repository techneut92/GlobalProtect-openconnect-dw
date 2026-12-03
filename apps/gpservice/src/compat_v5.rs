//! The wire protocol 5 edge: gpapi's domain types to and from `gp_protocol::v5`.

use gp_protocol::v5;
use gpapi::gateway::{Gateway, PriorityRule};
use gpapi::gp_params::ClientOs;

pub(crate) fn connect_info(portal: String, gateway: &Gateway, gateways: &[Gateway]) -> v5::ConnectInfo {
  v5::ConnectInfo::new(
    portal,
    wire_gateway(gateway),
    gateways.iter().map(wire_gateway).collect(),
  )
}

fn wire_gateway(gateway: &Gateway) -> v5::Gateway {
  let Gateway {
    name,
    address,
    priority,
    priority_rules,
  } = gateway;
  v5::Gateway {
    name: name.clone(),
    address: address.clone(),
    priority: *priority,
    priority_rules: priority_rules
      .iter()
      .map(|PriorityRule { name, priority }| v5::PriorityRule {
        name: name.clone(),
        priority: *priority,
      })
      .collect(),
  }
}

pub(crate) fn client_os(os: &v5::ClientOs) -> ClientOs {
  match os {
    v5::ClientOs::Linux => ClientOs::Linux,
    v5::ClientOs::Windows => ClientOs::Windows,
    v5::ClientOs::Mac => ClientOs::Mac,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn client_os_keeps_its_portal_and_openconnect_names() {
    for os in [v5::ClientOs::Linux, v5::ClientOs::Windows, v5::ClientOs::Mac] {
      let domain = client_os(&os);
      assert_eq!(domain.as_str(), os.as_str());
      assert_eq!(domain.to_openconnect_os(), os.to_openconnect_os());
    }
  }
}
