use anyhow::bail;
use dns_lookup::lookup_addr;
use log::{debug, info, warn};
use reqwest::{Client, StatusCode};
use serde::Serialize;
use specta::Type;
use xmltree::Element;

use crate::{
  credential::{AuthCookieCredential, Credential},
  error::{PortalError, request_error},
  gateway::{Gateway, GatewayLoginContext, GatewaySelection, parse_gateways, parse_mfa},
  gp_params::GpParams,
  utils::{normalize_server, parse_gp_response, redact::redact_xml, remove_url_scheme, xml::ElementExt},
};

#[derive(Debug, Serialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PortalConfig {
  portal: String,
  auth_cookie: AuthCookieCredential,
  config_cred: Credential,
  gateways: Vec<Gateway>,
  config_digest: Option<String>,
  /**
   * Variants:
   * - None: Internal host detection is not supported
   * - Some(false): Internal host detection is supported but the user is not connected to the internal network
   * - Some(true): Internal host detection is supported and the user is connected to the internal network
   */
  internal_host_detection: Option<bool>,
  /**
   * The version returned by the portal config, if any
   */
  version: Option<String>,
  /**
   * Whether the portal policy allows extending the gateway session.
   */
  allow_extend_session: Option<bool>,
  /// Whether the gateways come from the internal list.
  internal_gateways: bool,
  /// `<default-browser>yes`: the portal lets its gateways use the system
  /// browser for SAML.
  default_browser: bool,
  connect_method: Option<String>,
}

impl PortalConfig {
  pub fn portal(&self) -> &str {
    &self.portal
  }

  pub fn gateways(&self) -> Vec<&Gateway> {
    self.gateways.iter().collect()
  }

  pub fn auth_cookie(&self) -> &AuthCookieCredential {
    &self.auth_cookie
  }

  pub fn config_cred(&self) -> &Credential {
    &self.config_cred
  }

  pub fn internal_host_detection(&self) -> Option<bool> {
    self.internal_host_detection
  }

  pub fn version(&self) -> Option<&str> {
    self.version.as_deref()
  }

  pub fn allow_extend_session(&self) -> Option<bool> {
    self.allow_extend_session
  }

  pub fn default_browser(&self) -> bool {
    self.default_browser
  }

  pub fn connect_method(&self) -> Option<&str> {
    self.connect_method.as_deref()
  }

  /// Whether a gateway prelogin may ask for the system browser: the portal
  /// allows it, or the user asked for it.
  pub fn gateway_browser_allowed(&self, external_browser_requested: bool) -> bool {
    self.default_browser || external_browser_requested
  }

  /// The portal's cookies for a gateway login, carrying the password the user
  /// typed for the portal, in memory only, for a gateway that asks again.
  pub fn gateway_credential(&self) -> Credential {
    let auth_cookie = match self.config_cred.password() {
      Some(password) => self.auth_cookie.clone().with_password(password),
      None => self.auth_cookie.clone(),
    };
    Credential::AuthCookie(auth_cookie)
  }

  /// The portal facts a login to one of its gateways reports.
  pub fn gateway_login_context(&self, gateway: &Gateway, selection: GatewaySelection) -> GatewayLoginContext {
    GatewayLoginContext::new(gateway, self.internal_gateways, selection, self.connect_method.clone())
  }

  /// In-place sort the gateways by region
  pub fn sort_gateways(&mut self, region: &str) {
    let preferred_gateway = self.find_preferred_gateway(region);
    let preferred_gateway_index = self
      .gateways()
      .iter()
      .position(|gateway| gateway.name == preferred_gateway.name)
      .unwrap();

    // Move the preferred gateway to the front of the list
    self.gateways.swap(0, preferred_gateway_index);
  }

  /// Find a gateway by name or address
  pub fn find_gateway(&self, name_or_address: &str) -> Option<&Gateway> {
    self
      .gateways
      .iter()
      .find(|gateway| gateway.name == name_or_address || gateway.address == name_or_address)
  }

  /// Find the preferred gateway for the given region
  /// Iterates over the gateways and find the first one that
  /// has the lowest priority for the given region.
  /// If no gateway is found, returns the gateway with the lowest priority.
  pub fn find_preferred_gateway(&self, region: &str) -> &Gateway {
    let mut preferred_gateway: Option<&Gateway> = None;
    let mut lowest_region_priority = u32::MAX;

    for gateway in &self.gateways {
      for rule in &gateway.priority_rules {
        if (rule.name == region || rule.name == "Any") && rule.priority < lowest_region_priority {
          preferred_gateway = Some(gateway);
          lowest_region_priority = rule.priority;
        }
      }
    }

    // If no gateway is found, return the gateway with the lowest priority
    preferred_gateway.unwrap_or_else(|| self.gateways.iter().min_by_key(|gateway| gateway.priority).unwrap())
  }
}

/// Outcome of a portal getconfig: the config, or an interactive MFA / token
/// challenge the portal wants answered first (mirrors [`GatewayLogin`]).
///
/// [`GatewayLogin`]: crate::gateway::GatewayLogin
pub enum PortalConfigResult {
  Config(Box<PortalConfig>),
  Mfa(String, String),
}

pub async fn retrieve_config(
  portal: &str,
  cred: &Credential,
  gp_params: &GpParams,
) -> anyhow::Result<PortalConfigResult> {
  let portal = normalize_server(portal)?;
  let server = remove_url_scheme(&portal);

  let url = format!("{}/global-protect/getconfig.esp", portal);
  let client = Client::try_from(gp_params)?;

  let mut params = cred.to_params(gp_params);
  params.extend(gp_params.login_params());
  params.push(("host-id", gp_params.host_id().to_string()));
  gp_params.apply_otp(&mut params);
  params.push(("server", server.to_string()));
  params.push(("host", server.to_string()));

  info!("Retrieve the portal config, user_agent: {}", gp_params.user_agent());

  let res = client
    .post(&url)
    .form(&params)
    .send()
    .await
    .map_err(|e| request_error(&server, e, gp_params.has_client_identity()))?;

  let res_xml = parse_gp_response(res).await.or_else(|err| {
    if err.status == StatusCode::NOT_FOUND {
      bail!(PortalError::ConfigError("Config endpoint not found".to_string()));
    }

    if err.is_status_error() {
      warn!("{err}");
      bail!("Portal config error: {}", err.reason);
    }

    Err(anyhow::anyhow!(PortalError::ConfigError(err.reason)))
  })?;

  if res_xml.is_empty() {
    bail!(PortalError::ConfigError("Empty portal config response".to_string()))
  }

  // MFA detected: the portal answers a challenged getconfig with the same
  // `respStatus = "Challenge"` JS blob as the gateway login endpoint (not XML).
  if res_xml.contains("Challenge")
    && let Some((message, input_str)) = parse_mfa(&res_xml)
  {
    return Ok(PortalConfigResult::Mfa(message, input_str));
  }

  debug!("Portal config response: {}", redact_xml(res_xml.as_bytes()));
  let root = Element::parse(res_xml.as_bytes()).map_err(|e| PortalError::ConfigError(e.to_string()))?;

  let mut ihd_enabled = false;
  let mut prefer_internal = false;
  if let Some(ihd_node) = root.descendant("internal-host-detection") {
    ihd_enabled = true;
    prefer_internal = internal_host_detect(ihd_node)
  }

  let (mut gateways, internal_gateways) = parse_gateways(&root, prefer_internal).unwrap_or_else(|| {
    info!("No gateways found in portal config");
    (vec![], false)
  });

  let user_auth_cookie = root.descendant_text("portal-userauthcookie").unwrap_or_default();
  let prelogon_user_auth_cookie = root
    .descendant_text("portal-prelogonuserauthcookie")
    .unwrap_or_default();
  let config_digest = root.descendant_text("config-digest");

  if gateways.is_empty() {
    gateways.push(Gateway::new(server.to_string(), server.to_string()));
  }

  let version = root.descendant_text("version").map(|s| s.to_string());
  info!("Detected portal version: {:?}", version);
  let allow_extend_session = parse_allow_extend_session(&root);
  let default_browser = parse_yes(&root, "default-browser");
  let connect_method = root
    .descendant_text("connect-method")
    .map(|value| value.trim().to_string())
    .filter(|value| !value.is_empty());

  Ok(PortalConfigResult::Config(Box::new(PortalConfig {
    portal: server.to_string(),
    auth_cookie: AuthCookieCredential::new(cred.username(), &user_auth_cookie, &prelogon_user_auth_cookie),
    config_cred: cred.clone(),
    gateways,
    config_digest: config_digest.map(|s| s.to_string()),
    internal_host_detection: if ihd_enabled { Some(prefer_internal) } else { None },
    version,
    allow_extend_session,
    internal_gateways,
    default_browser,
    connect_method,
  })))
}

fn parse_yes(root: &Element, name: &str) -> bool {
  root
    .descendant_text(name)
    .is_some_and(|value| value.trim().eq_ignore_ascii_case("yes"))
}

fn parse_allow_extend_session(root: &Element) -> Option<bool> {
  match root.descendant_text("allow-extend-session")?.trim() {
    "yes" => Some(true),
    "no" => Some(false),
    _ => None,
  }
}

// Perform DNS lookup and compare the result with the expected hostname
fn internal_host_detect(element: &Element) -> bool {
  let ip_info = [
    (element.child_text("ip-address"), element.child_text("host")),
    (element.child_text("ipv6-address"), element.child_text("ipv6-host")),
  ];

  info!("Found internal-host-detection, performing DNS lookup");

  for (ip_address, host) in ip_info.iter() {
    if let (Some(ip_address), Some(host)) = (ip_address.as_deref(), host.as_deref())
      && !ip_address.is_empty()
      && !host.is_empty()
    {
      match ip_address.parse::<std::net::IpAddr>() {
        Ok(ip) => match lookup_addr(&ip) {
          Ok(host_lookup) if host_lookup.to_lowercase() == host.to_lowercase() => {
            return true;
          }
          Ok(host_lookup) => {
            info!(
              "rDNS lookup for {} returned {}, expected {}",
              ip_address, host_lookup, host
            );
          }
          Err(err) => warn!("rDNS lookup failed for {}: {}", ip_address, err),
        },
        Err(err) => warn!("Invalid IP address {}: {}", ip_address, err),
      }
    }
  }

  false
}

#[cfg(test)]
mod tests {
  use super::*;

  fn parse_xml(xml: &str) -> Element {
    Element::parse(xml.as_bytes()).unwrap()
  }

  #[test]
  fn parses_allow_extend_session_yes() {
    let root = parse_xml("<response><allow-extend-session>yes</allow-extend-session></response>");

    assert_eq!(parse_allow_extend_session(&root), Some(true));
  }

  #[test]
  fn parses_allow_extend_session_no() {
    let root = parse_xml("<response><allow-extend-session>no</allow-extend-session></response>");

    assert_eq!(parse_allow_extend_session(&root), Some(false));
  }

  #[test]
  fn leaves_absent_allow_extend_session_unknown() {
    let root = parse_xml("<response></response>");

    assert_eq!(parse_allow_extend_session(&root), None);
  }

  #[test]
  fn parses_default_browser_only_when_yes() {
    for (xml, expected) in [
      ("<policy><default-browser>yes</default-browser></policy>", true),
      ("<policy><default-browser> YES </default-browser></policy>", true),
      ("<policy><default-browser>no</default-browser></policy>", false),
      ("<policy></policy>", false),
    ] {
      assert_eq!(parse_yes(&parse_xml(xml), "default-browser"), expected, "{xml}");
    }
  }

  #[test]
  fn ignores_non_official_allow_extend_session_values() {
    let root = parse_xml("<response><allow-extend-session>true</allow-extend-session></response>");

    assert_eq!(parse_allow_extend_session(&root), None);
  }
}
