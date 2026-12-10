use std::{
  borrow::Cow,
  net::{IpAddr, SocketAddr, UdpSocket},
  time::Duration,
};

use anyhow::{anyhow, bail};
use log::{debug, info, warn};
use reqwest::{Client, Url, tls::TlsInfo};
use tokio::sync::oneshot;
use urlencoding::{decode, encode};
use xmltree::Element;

use crate::{
  credential::Credential,
  error::{ProtocolError, request_error},
  gp_params::GpParams,
  utils::{normalize_server, parse_gp_response, redact::redact_xml, remove_url_scheme, xml::ElementExt},
};

use super::{Gateway, GatewayAuthentication};

const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

pub enum GatewayLogin {
  Authenticated(GatewayAuthentication),
  Mfa(String, String),
}

/// How the gateway of a portal login was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewaySelection {
  /// By the client from the portal's list.
  Auto,
  /// Fixed by the user.
  Manual,
}

impl GatewaySelection {
  fn as_param(self) -> &'static str {
    match self {
      Self::Auto => "auto",
      Self::Manual => "manual",
    }
  }
}

/// The portal facts a login to one of its gateways reports, as the official
/// client does. A direct gateway or saved sign-in login has none.
#[derive(Debug, Clone)]
pub struct GatewayLoginContext {
  host: String,
  internal: bool,
  selection: GatewaySelection,
  connect_method: Option<String>,
}

impl GatewayLoginContext {
  pub fn new(gateway: &Gateway, internal: bool, selection: GatewaySelection, connect_method: Option<String>) -> Self {
    Self {
      host: gateway.server().to_string(),
      internal,
      selection,
      connect_method,
    }
  }

  pub fn host(&self) -> &str {
    &self.host
  }
}

/// Where a portal's gateway is, as its login reports it: the gateway's first
/// IPv4 address as `server` and the local address toward it as `client-ip`.
#[derive(Debug, Default, PartialEq)]
struct ResolvedGateway {
  server: Option<String>,
  client_ip: Option<String>,
}

impl ResolvedGateway {
  async fn resolve(host: &str) -> Self {
    let Some(address) = first_ipv4(host).await else {
      return Self::default();
    };
    Self {
      server: Some(address.ip().to_string()),
      client_ip: local_ipv4_toward(address),
    }
  }
}

async fn first_ipv4(host: &str) -> Option<SocketAddr> {
  let url = Url::parse(&normalize_server(host).ok()?).ok()?;
  let port = url.port_or_known_default()?;
  let host = url.host_str()?;
  tokio::net::lookup_host((host, port))
    .await
    .ok()?
    .find(SocketAddr::is_ipv4)
}

/// The source address the kernel picks toward `address`. A UDP connect sends
/// nothing.
fn local_ipv4_toward(address: SocketAddr) -> Option<String> {
  let socket = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
  socket.connect(address).ok()?;
  match socket.local_addr().ok()?.ip() {
    IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip.to_string()),
    _ => None,
  }
}

pub async fn gateway_login(
  gateway: &str,
  cred: &Credential,
  gp_params: &GpParams,
  context: Option<&GatewayLoginContext>,
) -> anyhow::Result<GatewayLogin> {
  LoginRequest::new(gateway, cred, gp_params, context, false)
    .await?
    .send_detached()
    .await
}

/// Extends the running session, which stays as it is when the caller goes
/// away.
pub async fn gateway_login_with_extend_lifetime(
  gateway: &str,
  cred: &Credential,
  gp_params: &GpParams,
) -> anyhow::Result<GatewayLogin> {
  LoginRequest::new(gateway, cred, gp_params, None, true)
    .await?
    .send()
    .await
}

/// A gateway login form, ready to send.
struct LoginRequest {
  url: String,
  gateway: String,
  client: Client,
  gp_params: GpParams,
  params: Vec<(&'static str, String)>,
}

impl LoginRequest {
  async fn new(
    gateway: &str,
    cred: &Credential,
    gp_params: &GpParams,
    context: Option<&GatewayLoginContext>,
    extend_lifetime: bool,
  ) -> anyhow::Result<Self> {
    let url = normalize_server(gateway)?;
    let gateway = remove_url_scheme(&url);
    let client = Client::try_from(gp_params)?;

    let resolved = match context {
      Some(context) => ResolvedGateway::resolve(context.host()).await,
      None => ResolvedGateway::default(),
    };
    let params = build_gateway_login_params(&gateway, cred, gp_params, context, &resolved, extend_lifetime);

    info!("Perform gateway login, user_agent: {}", gp_params.user_agent());
    if let Some(context) = context {
      info!(
        "Gateway login context: selection_type={}, internal={}, connect_method_present={}, server_resolved={}, client_ip_present={}",
        context.selection.as_param(),
        context.internal,
        context.connect_method.is_some(),
        resolved.server.is_some(),
        resolved.client_ip.is_some()
      );
    }

    Ok(Self {
      url,
      gateway,
      client,
      gp_params: gp_params.clone(),
      params,
    })
  }

  /// Sends the login from a task of its own: once the request is out, a
  /// session the gateway issues reaches the caller or, when the caller has
  /// gone, is logged out.
  async fn send_detached(self) -> anyhow::Result<GatewayLogin> {
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
      if tx.is_closed() {
        return;
      }
      let login = self.send().await;
      if let Err(Ok(GatewayLogin::Authenticated(authentication))) = tx.send(login) {
        info!("Gateway login was cancelled after the gateway issued a session, logging it out");
        self.logout_issued(authentication.cookie()).await;
      }
    });
    rx.await.map_err(|_| anyhow!("Gateway login ended without an answer"))?
  }

  async fn send(&self) -> anyhow::Result<GatewayLogin> {
    let res = self
      .client
      .post(format!("{}/ssl-vpn/login.esp", self.url))
      .form(&self.params)
      .send()
      .await
      .map_err(|e| request_error(&self.gateway, e, self.gp_params.has_client_identity()))?;

    let peer_certificate = res
      .extensions()
      .get::<TlsInfo>()
      .and_then(TlsInfo::peer_certificate)
      .map(<[u8]>::to_vec);

    let res = parse_gp_response(res).await.map_err(|err| {
      warn!("{err}");
      anyhow!("Gateway login error: {}", err.reason)
    })?;

    // It's possible to get an empty response, log the response headers for debugging
    if res.trim().is_empty() {
      info!("Empty gateway login response headers: {:?}", res);
      bail!("Got empty gateway login response");
    }

    // MFA detected
    if res.contains("Challenge") {
      let Some((message, input_str)) = parse_mfa(&res) else {
        bail!("Failed to parse MFA challenge");
      };

      return Ok(GatewayLogin::Mfa(message, input_str));
    }

    debug!("Gateway login response: {}", redact_xml(res.as_bytes()));

    let args = login_arguments(&res).map_err(|err| {
      warn!("Gateway login response is not a session: {err}");
      ProtocolError::InvalidGatewayLogin
    })?;
    let computer = self.gp_params.computer();
    match issued_authentication(&args, computer, peer_certificate) {
      Ok(authentication) => Ok(GatewayLogin::Authenticated(authentication)),
      Err(err) => {
        warn!("Gateway login returned an unusable session: {err}");
        if let Some(cookie) = cleanup_cookie(&args, computer) {
          self.logout_issued(&cookie).await;
        }
        Err(ProtocolError::InvalidGatewayLogin.into())
      }
    }
  }

  async fn logout_issued(&self, cookie: &str) {
    if let Err(err) = logout(&self.client, &self.url, cookie, &self.gp_params).await {
      warn!("Cleanup-only gateway logout failed: {err}");
    }
  }
}

/// End a session a gateway login issued. Gives up after 5 s.
pub async fn gateway_logout(gateway: &str, cookie: &str, gp_params: &GpParams) -> anyhow::Result<()> {
  let url = normalize_server(gateway)?;
  let client = Client::try_from(gp_params)?;
  logout(&client, &url, cookie, gp_params).await
}

async fn logout(client: &Client, url: &str, cookie: &str, gp_params: &GpParams) -> anyhow::Result<()> {
  let form = logout_form(cookie, gp_params);
  let request = client.post(format!("{url}/ssl-vpn/logout.esp")).form(&form).send();
  let res = tokio::time::timeout(LOGOUT_TIMEOUT, request)
    .await
    .map_err(|_| anyhow!("Gateway logout timed out"))??;
  parse_gp_response(res)
    .await
    .map_err(|err| anyhow!("Gateway logout error: {}", err.reason))?;
  Ok(())
}

fn logout_form(cookie: &str, gp_params: &GpParams) -> Vec<(String, String)> {
  let client_fields = ["computer", "clientos", "os-version"];
  let mut form: Vec<(String, String)> = url::form_urlencoded::parse(cookie.as_bytes())
    .into_owned()
    .filter(|(name, _)| !client_fields.contains(&name.as_str()))
    .collect();
  form.push(("computer".into(), gp_params.computer().into()));
  form.push(("clientos".into(), gp_params.client_os().into()));
  if let Some(os_version) = gp_params.os_version() {
    form.push(("os-version".into(), os_version.into()));
  }
  form
}

/// The gateway login form in the official client's order.
fn build_gateway_login_params(
  gateway: &str,
  cred: &Credential,
  gp_params: &GpParams,
  context: Option<&GatewayLoginContext>,
  resolved: &ResolvedGateway,
  extend_lifetime: bool,
) -> Vec<(&'static str, String)> {
  let mut params = cred.to_params(gp_params);
  params.extend(gp_params.login_params());
  gp_params.apply_otp(&mut params);

  params.push(("server", resolved.server.clone().unwrap_or_else(|| gateway.to_string())));
  params.push(("host-id", gp_params.host_id().to_string()));
  params.push(("serialno", gp_params.serialno().to_string()));
  params.push(("preferred-ip", String::new()));
  params.push(("preferred-ipv6", String::new()));
  if let Some(client_version) = gp_params.client_version() {
    params.push(("clientgpversion", client_version.to_string()));
  }

  if let Some(context) = context {
    params.push(("host", context.host.clone()));
    params.push(("gw", context.host.clone()));
    params.push(("gateway-name", context.host.clone()));
    params.push(("internal", if context.internal { "yes" } else { "no" }.to_string()));
    params.push(("selection-type", context.selection.as_param().to_string()));
    params.push(("client-ipv6", String::new()));
    if let Some(connect_method) = &context.connect_method {
      params.push(("connect-method", connect_method.clone()));
    }
    if let Some(client_ip) = &resolved.client_ip {
      params.push(("client-ip", client_ip.clone()));
    }
  }

  if extend_lifetime {
    params.push(("extend-lifetime", "true".to_string()));
  }

  params
}

fn login_arguments(res: &str) -> anyhow::Result<Vec<String>> {
  let lower = res.to_ascii_lowercase();
  anyhow::ensure!(
    !lower.contains("<!doctype") && !lower.contains("<!entity"),
    "Gateway login response declares a DTD"
  );
  let root = Element::parse(res.as_bytes())?;
  anyhow::ensure!(root.name == "jnlp", "Gateway login response is not JNLP");
  anyhow::ensure!(
    root.attr("status").is_none_or(|status| status == "success"),
    "Gateway login response rejected authentication"
  );
  let application = root
    .child("application-desc")
    .ok_or_else(|| anyhow!("Gateway login response has no application description"))?;

  Ok(
    application
      .children("argument")
      .iter()
      .map(|argument| argument.get_text().map(Cow::into_owned).unwrap_or_default())
      .collect(),
  )
}

/// The session an answer issued, checked.
fn issued_authentication(
  args: &[String],
  computer: &str,
  peer_certificate: Option<Vec<u8>>,
) -> anyhow::Result<GatewayAuthentication> {
  let cookie = build_gateway_token(args, computer)?;
  let connection_type = read_arg_value(args, 12)?.unwrap_or_default();
  GatewayAuthentication::new(cookie, connection_type, peer_certificate)
}

/// The arguments of an answer that go into the cookie: index, name and
/// whether the session needs it.
const COOKIE_ARGS: [(usize, &str, bool); 7] = [
  (1, "authcookie", true),
  (2, "persistent-cookie", false),
  (3, "portal", false),
  (4, "user", true),
  (7, "domain", false),
  (15, "preferred-ip", false),
  (18, "preferred-ipv6", false),
];

fn build_gateway_token(args: &[String], computer: &str) -> anyhow::Result<String> {
  let mut fields = Vec::new();
  for (index, key, required) in COOKIE_ARGS {
    match read_arg_value(args, index)? {
      Some(value) => fields.push((key, value)),
      None if required => bail!("Failed to read {key} from args"),
      None => {}
    }
  }
  Ok(encode_cookie(fields, computer))
}

/// The cookie of an answer that failed the checks, from the arguments that
/// still read, for a logout; none without an authcookie.
fn cleanup_cookie(args: &[String], computer: &str) -> Option<String> {
  let fields: Vec<_> = COOKIE_ARGS
    .iter()
    .filter_map(|&(index, key, _)| Some((key, read_arg_value(args, index).ok()??)))
    .collect();
  fields
    .iter()
    .any(|(key, _)| *key == "authcookie")
    .then(|| encode_cookie(fields, computer))
}

fn encode_cookie(mut fields: Vec<(&str, String)>, computer: &str) -> String {
  fields.push(("computer", computer.to_string()));
  fields
    .iter()
    .map(|(k, v)| format!("{}={}", k, encode(v)))
    .collect::<Vec<_>>()
    .join("&")
}

fn read_arg_value(args: &[String], index: usize) -> anyhow::Result<Option<String>> {
  Ok(
    args
      .get(index)
      .map(|s| normalize_arg_value(s.as_ref()))
      .transpose()
      .map_err(|err| anyhow::anyhow!("Failed to decode gateway login argument {index}: {err}"))?
      .flatten(),
  )
}

fn normalize_arg_value(value: &str) -> anyhow::Result<Option<String>> {
  let value = decode(value)?;
  if value.is_empty() || value == "(null)" || value == "-1" {
    return Ok(None);
  }
  anyhow::ensure!(
    !value.chars().any(char::is_control),
    "Gateway argument contains control characters"
  );

  Ok(Some(value.into_owned()))
}

/// Parse a `respStatus = "Challenge"` response into `(message, inputStr)`.
/// Shared with the portal config flow — the portal answers a challenged
/// getconfig with the same JS blob as the gateway login endpoint.
pub fn parse_mfa(res: &str) -> Option<(String, String)> {
  let message = res
    .lines()
    .find(|l| l.contains("respMsg"))
    .and_then(|l| l.split('"').nth(1).map(|s| s.to_string()))?;

  let input_str = res
    .lines()
    .find(|l| l.contains("inputStr"))
    .and_then(|l| l.split('"').nth(1).map(|s| s.to_string()))?;

  Some((message, input_str))
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use super::*;
  use crate::{
    credential::{AuthCookieCredential, PasswordCredential},
    test_support::{http_response, issue, serve_http, serve_http_held, serve_tls},
  };

  fn args(res: &str) -> Vec<String> {
    login_arguments(res).unwrap()
  }

  fn value<'a>(params: &'a [(&'static str, String)], key: &str) -> Option<&'a str> {
    params.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str())
  }

  fn keys(params: &[(&'static str, String)]) -> Vec<&'static str> {
    params.iter().map(|(k, _)| *k).collect()
  }

  fn password() -> Credential {
    Credential::Password(PasswordCredential::new("alice", "hunter2-pw"))
  }

  fn context(selection: GatewaySelection) -> GatewayLoginContext {
    let gateway = Gateway::new("Gateway NL".into(), "gw.example.com".into());
    GatewayLoginContext::new(&gateway, false, selection, Some("on-demand".into()))
  }

  #[test]
  fn mfa() {
    let res = r#"var respStatus = "Challenge";
var respMsg = "MFA message";
thisForm.inputStr.value = "5ef64e83000119ed";"#;

    let (message, input_str) = parse_mfa(res).unwrap();
    assert_eq!(message, "MFA message");
    assert_eq!(input_str, "5ef64e83000119ed");
  }

  #[test]
  fn direct_login_sends_the_common_fields_in_order() {
    let gp_params = GpParams::builder()
      .computer("host")
      .os_version(Some("Fedora 44".to_string()))
      .host_id("host-1")
      .build();

    let params = build_gateway_login_params(
      "vpn.example.com:4443",
      &password(),
      &gp_params,
      None,
      &ResolvedGateway::default(),
      false,
    );

    assert_eq!(
      keys(&params),
      [
        "user",
        "passwd",
        "prelogin-cookie",
        "portal-userauthcookie",
        "portal-prelogonuserauthcookie",
        "token",
        "prot",
        "jnlpReady",
        "ok",
        "direct",
        "ipv6-support",
        "clientVer",
        "clientos",
        "computer",
        "inputStr",
        "os-version",
        "server",
        "host-id",
        "serialno",
        "preferred-ip",
        "preferred-ipv6",
      ]
    );
    assert_eq!(value(&params, "server"), Some("vpn.example.com:4443"));
    assert_eq!(value(&params, "host-id"), Some("host-1"));
    assert_eq!(value(&params, "passwd"), Some("hunter2-pw"));
    assert_eq!(value(&params, "serialno"), Some(""));
    assert_eq!(value(&params, "preferred-ip"), Some(""));
    assert_eq!(value(&params, "extend-lifetime"), None);
    assert_eq!(value(&params, "clientgpversion"), None);
  }

  #[test]
  fn portal_gateway_login_reports_the_context() {
    let gp_params = GpParams::builder().client_version(Some("6.3.0-33".to_string())).build();
    let resolved = ResolvedGateway {
      server: Some("192.0.2.10".into()),
      client_ip: Some("192.0.2.2".into()),
    };

    let params = build_gateway_login_params(
      "gw.example.com",
      &password(),
      &gp_params,
      Some(&context(GatewaySelection::Manual)),
      &resolved,
      false,
    );

    assert_eq!(value(&params, "server"), Some("192.0.2.10"));
    assert_eq!(value(&params, "clientgpversion"), Some("6.3.0-33"));
    for (key, expected) in [
      ("host", "gw.example.com"),
      ("gw", "gw.example.com"),
      ("gateway-name", "gw.example.com"),
      ("internal", "no"),
      ("selection-type", "manual"),
      ("client-ipv6", ""),
      ("connect-method", "on-demand"),
      ("client-ip", "192.0.2.2"),
    ] {
      assert_eq!(value(&params, key), Some(expected), "{key}");
    }

    let gateway = Gateway::new("Gateway NL".into(), "gw.example.com".into());
    let unresolved = build_gateway_login_params(
      "gw.example.com",
      &password(),
      &gp_params,
      Some(&GatewayLoginContext::new(&gateway, true, GatewaySelection::Auto, None)),
      &ResolvedGateway::default(),
      false,
    );
    assert_eq!(value(&unresolved, "server"), Some("gw.example.com"));
    assert_eq!(value(&unresolved, "internal"), Some("yes"));
    assert_eq!(value(&unresolved, "selection-type"), Some("auto"));
    assert_eq!(value(&unresolved, "connect-method"), None);
    assert_eq!(value(&unresolved, "client-ip"), None);
  }

  #[test]
  fn an_mfa_answer_replaces_the_password() {
    let mut gp_params = GpParams::builder().build();
    gp_params.set_input_str("5ef64e83000119ed");
    gp_params.set_otp("123456");

    let params = build_gateway_login_params(
      "gw.example.com",
      &password(),
      &gp_params,
      None,
      &ResolvedGateway::default(),
      false,
    );

    assert_eq!(params.iter().filter(|(k, _)| *k == "passwd").count(), 1);
    assert_eq!(value(&params, "passwd"), Some("123456"));
    assert_eq!(value(&params, "inputStr"), Some("5ef64e83000119ed"));
  }

  #[test]
  fn a_portal_cookie_login_sends_samlpass_and_the_empty_sentinel() {
    let cred = Credential::from(&AuthCookieCredential::new("alice", "cookie-ABCDEF", ""));
    let params = build_gateway_login_params(
      "gw.example.com",
      &cred,
      &GpParams::builder().build(),
      None,
      &ResolvedGateway::default(),
      false,
    );

    assert_eq!(value(&params, "passwd"), Some("SAMLPASS"));
    assert_eq!(value(&params, "portal-userauthcookie"), Some("cookie-ABCDEF"));
    assert_eq!(value(&params, "portal-prelogonuserauthcookie"), Some("empty"));
    assert_eq!(value(&params, "token"), Some(""));
  }

  #[test]
  fn extension_gateway_login_params_extend_lifetime() {
    let params = build_gateway_login_params(
      "vpn.example.com",
      &password(),
      &GpParams::builder().build(),
      None,
      &ResolvedGateway::default(),
      true,
    );

    assert_eq!(params.last(), Some(&("extend-lifetime", "true".to_string())));
  }

  #[tokio::test]
  async fn a_portal_gateway_resolves_to_its_ipv4_address() {
    let resolved = ResolvedGateway::resolve("127.0.0.1:4443").await;
    assert_eq!(resolved.server.as_deref(), Some("127.0.0.1"));
    assert_eq!(resolved.client_ip.as_deref(), Some("127.0.0.1"));

    assert_eq!(ResolvedGateway::resolve("[::1]").await, ResolvedGateway::default());
  }

  const TUNNEL_RESPONSE: &str = r#"
<jnlp>
  <application-desc>
    <argument></argument>
    <argument>AUTHCOOKIE</argument>
    <argument>PERSISTENTCOOKIE</argument>
    <argument>vpn.example.com</argument>
    <argument>alice</argument>
    <argument>LDAP-auth</argument>
    <argument>vsys1</argument>
    <argument>%28empty_domain%29</argument>
    <argument></argument>
    <argument></argument>
    <argument></argument>
    <argument></argument>
    <argument>tunnel</argument>
    <argument>-1</argument>
    <argument>4100</argument>
    <argument>10.0.0.10</argument>
    <argument>unused-user-cookie</argument>
    <argument>unused-prelogon-cookie</argument>
    <argument>2001:db8::10</argument>
  </application-desc>
</jnlp>
"#;

  #[test]
  fn gateway_token_keeps_upstream_cookie_fields() {
    let token = build_gateway_token(&args(TUNNEL_RESPONSE), "metalklesk").unwrap();

    assert_eq!(
      token,
      "authcookie=AUTHCOOKIE&persistent-cookie=PERSISTENTCOOKIE&portal=vpn.example.com&user=alice&domain=%28empty_domain%29&preferred-ip=10.0.0.10&preferred-ipv6=2001%3Adb8%3A%3A10&computer=metalklesk"
    );
    let authentication = issued_authentication(&args(TUNNEL_RESPONSE), "metalklesk", None).unwrap();
    assert_eq!(authentication.connection_type(), "tunnel");
  }

  #[test]
  fn gateway_token_omits_empty_optional_fields() {
    let res = r#"
<jnlp>
  <application-desc>
    <argument></argument>
    <argument>AUTHCOOKIE</argument>
    <argument></argument>
    <argument>vpn.example.com</argument>
    <argument>alice</argument>
    <argument>LDAP-auth</argument>
    <argument>vsys1</argument>
    <argument>-1</argument>
    <argument></argument>
    <argument></argument>
    <argument></argument>
    <argument></argument>
    <argument>tunnel</argument>
    <argument>-1</argument>
    <argument>4100</argument>
    <argument></argument>
    <argument>unused-user-cookie</argument>
    <argument>unused-prelogon-cookie</argument>
    <argument>(null)</argument>
  </application-desc>
</jnlp>
"#;

    let token = build_gateway_token(&args(res), "metalklesk").unwrap();

    assert_eq!(
      token,
      "authcookie=AUTHCOOKIE&portal=vpn.example.com&user=alice&computer=metalklesk"
    );
  }

  #[test]
  fn a_login_answer_must_be_a_successful_jnlp_document() {
    for res in [
      "<response>no</response>",
      "<jnlp status=\"error\"><application-desc><argument/></application-desc></jnlp>",
      "<jnlp></jnlp>",
      "<!DOCTYPE jnlp [<!ENTITY x \"y\">]><jnlp><application-desc/></jnlp>",
      "not xml",
    ] {
      assert!(login_arguments(res).is_err(), "{res}");
    }

    let control = TUNNEL_RESPONSE.replace("<argument>alice</argument>", "<argument>al%0Aice</argument>");
    assert!(build_gateway_token(&args(&control), "host").is_err());

    let no_mode = TUNNEL_RESPONSE.replace("<argument>tunnel</argument>", "<argument>(null)</argument>");
    assert!(issued_authentication(&args(&no_mode), "host", None).is_err());
  }

  #[test]
  fn an_answer_that_fails_the_checks_is_logged_out_with_what_still_reads() {
    let no_user = TUNNEL_RESPONSE.replace("<argument>alice</argument>", "<argument>(null)</argument>");
    assert_eq!(
      cleanup_cookie(&args(&no_user), "host").as_deref(),
      Some(
        "authcookie=AUTHCOOKIE&persistent-cookie=PERSISTENTCOOKIE&portal=vpn.example.com&domain=%28empty_domain%29&preferred-ip=10.0.0.10&preferred-ipv6=2001%3Adb8%3A%3A10&computer=host"
      )
    );

    let bad_portal = TUNNEL_RESPONSE.replace("<argument>vpn.example.com</argument>", "<argument>%ZZ%0A</argument>");
    let cookie = cleanup_cookie(&args(&bad_portal), "host").unwrap();
    assert!(
      cookie.starts_with("authcookie=AUTHCOOKIE&persistent-cookie=PERSISTENTCOOKIE&user=alice&"),
      "{cookie}"
    );

    let no_cookie = TUNNEL_RESPONSE.replace("<argument>AUTHCOOKIE</argument>", "<argument>(null)</argument>");
    assert_eq!(cleanup_cookie(&args(&no_cookie), "host"), None);
  }

  #[test]
  fn logout_sends_the_issued_cookie_with_this_client() {
    let gp_params = GpParams::builder()
      .computer("this-host")
      .os_version(Some("Fedora 44".to_string()))
      .build();
    let form = logout_form("authcookie=A%26B&user=alice&computer=old-host&portal=vpn", &gp_params);

    assert_eq!(
      form,
      [
        ("authcookie".to_string(), "A&B".to_string()),
        ("user".to_string(), "alice".to_string()),
        ("portal".to_string(), "vpn".to_string()),
        ("computer".to_string(), "this-host".to_string()),
        ("clientos".to_string(), "Linux".to_string()),
        ("os-version".to_string(), "Fedora 44".to_string()),
      ]
    );
  }

  fn ok(body: &str) -> String {
    http_response("200 OK", body)
  }

  #[tokio::test]
  async fn a_session_without_a_connection_type_or_a_user_is_logged_out_and_refused() {
    for (from, to) in [
      ("<argument>tunnel</argument>", "<argument></argument>"),
      ("<argument>alice</argument>", "<argument>(null)</argument>"),
    ] {
      let res = TUNNEL_RESPONSE.replace(from, to);
      let (gateway, requests) = serve_http(vec![ok(&res), ok("")]);

      let err = gateway_login(&gateway, &password(), &GpParams::builder().build(), None)
        .await
        .err()
        .unwrap();

      assert_eq!(err.downcast_ref(), Some(&ProtocolError::InvalidGatewayLogin), "{to}");
      assert_eq!(requests.recv().unwrap().0, "POST /ssl-vpn/login.esp HTTP/1.1");
      let (line, body) = requests.recv().unwrap();
      assert_eq!(line, "POST /ssl-vpn/logout.esp HTTP/1.1");
      assert!(body.starts_with("authcookie=AUTHCOOKIE&"), "{body}");
    }
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_session_issued_after_the_caller_went_away_is_logged_out() {
    let (gateway, requests, release) = serve_http_held(vec![ok(TUNNEL_RESPONSE), ok("")]);
    let recv = || tokio::task::block_in_place(|| requests.recv_timeout(Duration::from_secs(10)).unwrap());

    let login =
      tokio::spawn(async move { gateway_login(&gateway, &password(), &GpParams::builder().build(), None).await });
    assert_eq!(recv().0, "POST /ssl-vpn/login.esp HTTP/1.1");
    login.abort();
    assert!(matches!(login.await, Err(err) if err.is_cancelled()));

    release.send(()).unwrap();
    release.send(()).unwrap();
    let (line, body) = recv();
    assert_eq!(line, "POST /ssl-vpn/logout.esp HTTP/1.1");
    assert!(body.starts_with("authcookie=AUTHCOOKIE&"), "{body}");
  }

  #[tokio::test]
  async fn the_session_carries_the_certificate_the_gateway_presented() {
    let server = issue("localhost", (-1, 1), None, false);
    let address = serve_tls(&server, |_| {}, ok(TUNNEL_RESPONSE));
    let gp_params = GpParams::builder().ignore_tls_errors(true).build();

    let Ok(GatewayLogin::Authenticated(auth)) =
      gateway_login(&format!("localhost:{}", address.port()), &password(), &gp_params, None).await
    else {
      panic!("no session");
    };

    let der = server.cert.to_der().unwrap();
    assert_eq!(auth.peer_certificate(), Some(der.as_slice()));
    let spki = server.key.public_key_to_der().unwrap();
    assert_eq!(
      auth.peer_cert_pin(),
      Some(format!(
        "pin-sha256:{}",
        crate::utils::base64::encode(&openssl::sha::sha256(&spki))
      ))
    );
  }

  #[tokio::test]
  async fn a_non_tunnel_session_is_returned_for_the_caller_to_end() {
    let res = TUNNEL_RESPONSE.replace("<argument>tunnel</argument>", "<argument>internal</argument>");
    let (gateway, _requests) = serve_http(vec![ok(&res)]);

    let Ok(GatewayLogin::Authenticated(auth)) =
      gateway_login(&gateway, &password(), &GpParams::builder().build(), None).await
    else {
      panic!("no session");
    };

    assert!(!auth.is_tunnel());
    assert_eq!(auth.connection_type(), "internal");
    assert_eq!(auth.peer_certificate(), None);
  }
}
