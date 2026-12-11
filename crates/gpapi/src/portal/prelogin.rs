use anyhow::{anyhow, bail};
use log::{debug, info, warn};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use specta::Type;
use xmltree::Element;

use crate::{
  error::{PortalError, ProtocolError, request_error},
  gp_params::GpParams,
  utils::{base64, normalize_server, parse_gp_response, redact::redact_xml, remove_url_scheme, xml::ElementExt},
};

/// Base64 of `{"cas_embedded_browser":"yes"}`, which the official clients send
/// with every prelogin that names a browser mode.
const CAS_EMBEDDED_BROWSER_DATA: &str = "eyJjYXNfZW1iZWRkZWRfYnJvd3NlciI6InllcyJ9";

/// Where the client finishes a SAML sign-in, which the prelogin announces in
/// `default-browser` so that the portal builds a matching SAML request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum PreloginBrowserMode {
  /// `default-browser=1` and no `data`, exactly as 1.6.x sent it.
  #[default]
  Legacy,
  /// A window of the client: `-10` to a portal, `0` to a gateway.
  Embedded,
  /// The system browser, finishing through `globalprotectcallback:`.
  External,
}

impl PreloginBrowserMode {
  /// The mode for a gateway prelogin: the system browser only where the
  /// portal allows it for its gateways, else the client's own window.
  pub fn for_gateway(self, gateway_browser_allowed: bool) -> Self {
    match self {
      Self::External if !gateway_browser_allowed => Self::Embedded,
      mode => mode,
    }
  }

  fn default_browser(self, gp_params: &GpParams) -> &'static str {
    match self {
      Self::Legacy => "1",
      Self::Embedded if gp_params.is_gateway() => "0",
      Self::Embedded => "-10",
      Self::External => gp_params.os().external_browser_value(),
    }
  }
}

/// Whether a SAML sign-in may run in the system browser: the server must offer
/// it, and a gateway only where the portal allows it (`<default-browser>` in
/// its config) or the user asked for the browser.
pub fn can_use_external_browser(prelogin: &SamlPrelogin, gateway_browser_allowed: bool) -> bool {
  prelogin.support_default_browser && (!prelogin.is_gateway || gateway_browser_allowed)
}

/// The SAML binding the identity provider expects the request in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SamlMethod {
  Redirect,
  Post,
}

impl SamlMethod {
  fn parse(value: &str) -> Result<Self, ProtocolError> {
    let value = value.trim();
    if value.eq_ignore_ascii_case("REDIRECT") {
      Ok(Self::Redirect)
    } else if value.eq_ignore_ascii_case("POST") {
      Ok(Self::Post)
    } else {
      Err(ProtocolError::UnsupportedSamlBinding(value.to_string()))
    }
  }
}

#[derive(Debug, Serialize, Type, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SamlPrelogin {
  region: String,
  is_gateway: bool,
  saml_request: String,
  saml_method: SamlMethod,
  support_default_browser: bool,
}

impl SamlPrelogin {
  pub fn region(&self) -> &str {
    &self.region
  }

  pub fn saml_request(&self) -> &str {
    &self.saml_request
  }

  pub fn saml_method(&self) -> SamlMethod {
    self.saml_method
  }

  pub fn support_default_browser(&self) -> bool {
    self.support_default_browser
  }
}

#[derive(Debug, Serialize, Type, Clone)]
#[serde(rename_all = "camelCase")]
pub struct StandardPrelogin {
  region: String,
  is_gateway: bool,
  auth_message: String,
  label_username: String,
  label_password: String,
}

impl StandardPrelogin {
  pub fn region(&self) -> &str {
    &self.region
  }

  pub fn auth_message(&self) -> &str {
    &self.auth_message
  }

  pub fn label_username(&self) -> &str {
    &self.label_username
  }

  pub fn label_password(&self) -> &str {
    &self.label_password
  }
}

#[derive(Debug, Serialize, Type, Clone)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Prelogin {
  Saml(SamlPrelogin),
  Standard(StandardPrelogin),
}

impl Prelogin {
  pub fn region(&self) -> &str {
    match self {
      Prelogin::Saml(saml) => saml.region(),
      Prelogin::Standard(standard) => standard.region(),
    }
  }

  pub fn is_gateway(&self) -> bool {
    match self {
      Prelogin::Saml(saml) => saml.is_gateway,
      Prelogin::Standard(standard) => standard.is_gateway,
    }
  }
}

pub async fn prelogin(portal: &str, gp_params: &GpParams) -> anyhow::Result<Prelogin> {
  let user_agent = gp_params.user_agent();
  let is_gateway = gp_params.is_gateway();
  let prelogin_type = if is_gateway { "Gateway" } else { "Portal" };

  info!("{} prelogin with user_agent: {}", prelogin_type, user_agent);

  let portal = normalize_server(portal)?;
  let path = if is_gateway { "ssl-vpn" } else { "global-protect" };
  let prelogin_url = format!("{portal}/{}/prelogin.esp", path);
  let params = prelogin_params(gp_params);

  let client = Client::try_from(gp_params)?;

  let res = client
    .post(&prelogin_url)
    .form(&params)
    .send()
    .await
    .map_err(|e| request_error(&remove_url_scheme(&portal), e, gp_params.has_client_identity()))?;

  let res_xml = parse_gp_response(res).await.or_else(|err| {
    if err.status == StatusCode::NOT_FOUND {
      bail!(PortalError::PreloginError("Prelogin endpoint not found".to_string()))
    }

    if err.is_status_error() {
      warn!("{err}");
      bail!("Prelogin error: {}", err.reason)
    }

    Err(anyhow!(PortalError::PreloginError(err.reason)))
  })?;

  debug!("Prelogin response XML: {}", redact_xml(res_xml.as_bytes()));

  let prelogin = parse_res_xml(&res_xml, is_gateway).map_err(|err| {
    if err.is::<ProtocolError>() {
      return err;
    }
    warn!("Parse response error, response: {}", redact_xml(res_xml.as_bytes()));
    PortalError::PreloginError(err.to_string()).into()
  })?;

  Ok(prelogin)
}

/// The prelogin form in the official client's order.
fn prelogin_params(gp_params: &GpParams) -> Vec<(&'static str, String)> {
  let mode = gp_params.prelogin_browser_mode();
  let mut params = vec![
    ("tmp", "tmp".to_string()),
    ("clientVer", "4100".to_string()),
    ("clientos", gp_params.client_os().to_string()),
  ];
  if let Some(os_version) = gp_params.os_version() {
    params.push(("os-version", os_version.to_string()));
  }
  params.extend([
    ("host-id", gp_params.host_id().to_string()),
    ("ipv6-support", "yes".to_string()),
    ("default-browser", mode.default_browser(gp_params).to_string()),
    ("cas-support", "yes".to_string()),
  ]);
  if mode != PreloginBrowserMode::Legacy {
    params.push(("data", CAS_EMBEDDED_BROWSER_DATA.to_string()));
  }
  params
}

fn parse_res_xml(res_xml: &str, is_gateway: bool) -> anyhow::Result<Prelogin> {
  let root = Element::parse(res_xml.as_bytes())?;

  let status = root
    .descendant_text("status")
    .ok_or_else(|| anyhow::anyhow!("Prelogin response does not contain status element"))?;
  // Check the status of the prelogin response
  if status.to_uppercase() != "SUCCESS" {
    let msg = root
      .descendant_text("msg")
      .unwrap_or_else(|| String::from("Unknown error"));
    bail!("{}", msg)
  }

  let region = root.descendant_text("region").unwrap_or_else(|| {
    info!("Prelogin response does not contain region element");
    String::from("Unknown")
  });

  let saml_method = root.descendant_text("saml-auth-method");
  let saml_request = root.descendant_text("saml-request");
  let saml_default_browser = root.descendant_text("saml-default-browser");
  // Check if the prelogin response is SAML
  if let Some(saml_method) = saml_method
    && let Some(saml_request) = saml_request
  {
    let saml_method = SamlMethod::parse(&saml_method)?;
    let saml_request = base64::decode_to_string(&saml_request)?;
    let support_default_browser = saml_default_browser.map(|s| s.to_lowercase() == "yes").unwrap_or(false);

    let saml_prelogin = SamlPrelogin {
      region,
      is_gateway,
      saml_request,
      saml_method,
      support_default_browser,
    };

    return Ok(Prelogin::Saml(saml_prelogin));
  }

  let label_username = root.descendant_text("username-label").unwrap_or_else(|| {
    info!("Username label has no value, using default");
    String::from("Username")
  });
  let label_password = root.descendant_text("password-label").unwrap_or_else(|| {
    info!("Password label has no value, using default");
    String::from("Password")
  });

  let auth_message = root
    .descendant_text("authentication-message")
    .unwrap_or_else(|| String::from("Please enter the login credentials"));
  let standard_prelogin = StandardPrelogin {
    region,
    is_gateway,
    auth_message,
    label_username,
    label_password,
  };

  Ok(Prelogin::Standard(standard_prelogin))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::gp_params::ClientOs;

  fn params(os: ClientOs, gateway: bool, mode: PreloginBrowserMode) -> Vec<(&'static str, String)> {
    let gp_params = GpParams::builder()
      .client_os(os)
      .os_version(Some("Fedora 44".to_string()))
      .host_id("host-1")
      .is_gateway(gateway)
      .prelogin_browser_mode(mode)
      .build();
    prelogin_params(&gp_params)
  }

  fn value<'a>(params: &'a [(&'static str, String)], key: &str) -> Option<&'a str> {
    params.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str())
  }

  #[test]
  fn legacy_mode_sends_the_1_6_form() {
    for gateway in [false, true] {
      let params = params(ClientOs::Linux, gateway, PreloginBrowserMode::Legacy);
      assert_eq!(
        params,
        [
          ("tmp", "tmp".to_string()),
          ("clientVer", "4100".to_string()),
          ("clientos", "Linux".to_string()),
          ("os-version", "Fedora 44".to_string()),
          ("host-id", "host-1".to_string()),
          ("ipv6-support", "yes".to_string()),
          ("default-browser", "1".to_string()),
          ("cas-support", "yes".to_string()),
        ]
      );
    }
  }

  #[test]
  fn browser_modes_name_the_browser_per_target_and_os() {
    for (os, gateway, mode, expected) in [
      (ClientOs::Linux, false, PreloginBrowserMode::Embedded, "-10"),
      (ClientOs::Linux, true, PreloginBrowserMode::Embedded, "0"),
      (ClientOs::Windows, false, PreloginBrowserMode::Embedded, "-10"),
      (ClientOs::Linux, false, PreloginBrowserMode::External, "4"),
      (ClientOs::Linux, true, PreloginBrowserMode::External, "4"),
      (ClientOs::Mac, false, PreloginBrowserMode::External, "3"),
      (ClientOs::Windows, true, PreloginBrowserMode::External, "2"),
    ] {
      let params = params(os, gateway, mode);
      assert_eq!(
        value(&params, "default-browser"),
        Some(expected),
        "{mode:?} gateway={gateway}"
      );
      assert_eq!(value(&params, "data"), Some(CAS_EMBEDDED_BROWSER_DATA));
      assert_eq!(value(&params, "cas-support"), Some("yes"));
      assert_eq!(params.last().map(|(k, _)| *k), Some("data"));
    }
  }

  #[test]
  fn os_version_is_left_out_when_unknown() {
    let gp_params = GpParams::builder().os_version(None).build();
    assert_eq!(value(&prelogin_params(&gp_params), "os-version"), None);
  }

  #[test]
  fn cas_data_is_the_embedded_browser_flag() {
    assert_eq!(
      base64::decode_to_string(CAS_EMBEDDED_BROWSER_DATA).unwrap(),
      r#"{"cas_embedded_browser":"yes"}"#
    );
  }

  #[test]
  fn gateway_uses_the_system_browser_only_where_allowed() {
    let external = PreloginBrowserMode::External;
    assert_eq!(external.for_gateway(true), PreloginBrowserMode::External);
    assert_eq!(external.for_gateway(false), PreloginBrowserMode::Embedded);
    assert_eq!(
      PreloginBrowserMode::Legacy.for_gateway(false),
      PreloginBrowserMode::Legacy
    );

    let saml = |is_gateway, support_default_browser| SamlPrelogin {
      region: String::new(),
      is_gateway,
      saml_request: String::new(),
      saml_method: SamlMethod::Redirect,
      support_default_browser,
    };
    assert!(can_use_external_browser(&saml(false, true), false));
    assert!(!can_use_external_browser(&saml(false, false), true));
    assert!(!can_use_external_browser(&saml(true, true), false));
    assert!(can_use_external_browser(&saml(true, true), true));
  }

  fn saml_response(method: &str) -> String {
    format!(
      "<prelogin-response><status>Success</status><region>NL</region><saml-auth-method>{method}</saml-auth-method>\
       <saml-request>{}</saml-request><saml-default-browser>yes</saml-default-browser></prelogin-response>",
      base64::encode(b"https://idp.example.com/sso")
    )
  }

  #[test]
  fn saml_method_is_redirect_or_post() {
    for (method, expected) in [
      ("REDIRECT", SamlMethod::Redirect),
      ("POST", SamlMethod::Post),
      ("post", SamlMethod::Post),
    ] {
      let Prelogin::Saml(saml) = parse_res_xml(&saml_response(method), false).unwrap() else {
        panic!("not a SAML prelogin");
      };
      assert_eq!(saml.saml_method(), expected);
      assert!(saml.support_default_browser());
      assert_eq!(saml.saml_request(), "https://idp.example.com/sso");
    }

    for method in ["ARTIFACT", "SOAP"] {
      let err = parse_res_xml(&saml_response(method), false).unwrap_err();
      assert_eq!(
        err.downcast_ref::<ProtocolError>(),
        Some(&ProtocolError::UnsupportedSamlBinding(method.to_string()))
      );
    }
  }

  #[test]
  fn saml_method_serializes_as_the_wire_name() {
    assert_eq!(serde_json::to_string(&SamlMethod::Redirect).unwrap(), "\"REDIRECT\"");
    assert_eq!(serde_json::to_string(&SamlMethod::Post).unwrap(), "\"POST\"");
  }

  #[test]
  fn fixtures_parse() {
    let saml = std::fs::read_to_string("tests/files/prelogin_saml.xml").unwrap();
    let Prelogin::Saml(saml) = parse_res_xml(&saml, false).unwrap() else {
      panic!("not a SAML prelogin");
    };
    assert_eq!(saml.saml_method(), SamlMethod::Redirect);
    assert_eq!(saml.region(), "CN");

    let standard = std::fs::read_to_string("tests/files/prelogin_standard.xml").unwrap();
    assert!(matches!(parse_res_xml(&standard, true).unwrap(), Prelogin::Standard(_)));
  }
}
