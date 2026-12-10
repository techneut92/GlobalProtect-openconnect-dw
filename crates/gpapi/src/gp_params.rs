use std::collections::HashMap;
use std::time::Duration;

use common::constants::GP_USER_AGENT;
use log::info;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use specta::Type;

use crate::utils::host_utils;
use crate::utils::request::create_identity;

/// Client OS reported to the portal/gateway and carried in connect requests.
#[derive(Debug, Serialize, Deserialize, Clone, Type, Default)]
pub enum ClientOs {
  #[cfg_attr(not(target_os = "macos"), default)]
  Linux,
  Windows,
  #[cfg_attr(target_os = "macos", default)]
  Mac,
}

impl ClientOs {
  /// The portal-side `clientos` value (a GlobalProtect protocol constant).
  pub fn as_str(&self) -> &str {
    match self {
      Self::Linux => "Linux",
      Self::Windows => "Windows",
      Self::Mac => "Mac",
    }
  }

  /// The equivalent value in openconnect's `--os` vocabulary.
  pub fn to_openconnect_os(&self) -> &str {
    match self {
      Self::Linux => "linux",
      Self::Windows => "win",
      Self::Mac => "mac-intel",
    }
  }
}

impl From<&str> for ClientOs {
  /// Parses the portal-side name; anything unrecognised falls back to Linux
  /// (the only platform the client suite actually ships on today).
  fn from(name: &str) -> Self {
    match name {
      "Windows" => Self::Windows,
      "Mac" => Self::Mac,
      _ => Self::Linux,
    }
  }
}

#[derive(Debug, Serialize, Deserialize, Type, Default, Clone)]
pub struct GpParams {
  is_gateway: bool,
  user_agent: String,
  client_os: ClientOs,
  os_version: Option<String>,
  client_version: Option<String>,
  computer: String,
  // Endpoint identifier. PAN-OS binds the portal's authentication-override cookie
  // (portal-userauthcookie) to this value; without it the portal returns an empty
  // cookie and the gateway then rejects SAML with saml-auth-status=-1.
  #[serde(default = "default_host_id")]
  host_id: String,
  ignore_tls_errors: bool,
  certificate: Option<String>,
  sslkey: Option<String>,
  key_password: Option<String>,
  /// The local user whose PKCS#11 token logins the requests may reuse; this
  /// process's user when unset.
  #[serde(skip)]
  pkcs11_user: Option<u32>,
  // Used for MFA
  input_str: Option<String>,
  otp: Option<String>,
}

/// Stable per-machine UUID (same derivation the HIP report uses)
fn default_host_id() -> String {
  host_utils::derive_uuid(&[])
}

impl GpParams {
  pub fn builder() -> GpParamsBuilder {
    GpParamsBuilder::new()
  }

  pub(crate) fn is_gateway(&self) -> bool {
    self.is_gateway
  }

  pub fn set_is_gateway(&mut self, is_gateway: bool) {
    self.is_gateway = is_gateway;
  }

  pub(crate) fn user_agent(&self) -> &str {
    &self.user_agent
  }

  pub(crate) fn computer(&self) -> &str {
    &self.computer
  }

  pub fn ignore_tls_errors(&self) -> bool {
    self.ignore_tls_errors
  }

  pub(crate) fn has_client_identity(&self) -> bool {
    self.certificate.is_some()
  }

  pub fn client_os(&self) -> &str {
    self.client_os.as_str()
  }

  pub fn os_version(&self) -> Option<&str> {
    self.os_version.as_deref()
  }

  pub fn client_version(&self) -> Option<&str> {
    self.client_version.as_deref()
  }

  pub fn set_input_str(&mut self, input_str: &str) {
    self.input_str = Some(input_str.to_string());
  }

  pub fn set_otp(&mut self, otp: &str) {
    self.otp = Some(otp.to_string());
  }

  pub(crate) fn to_params(&self) -> HashMap<&str, &str> {
    let mut params: HashMap<&str, &str> = HashMap::new();
    let client_os = self.client_os.as_str();

    // Common params
    params.insert("prot", "https:");
    params.insert("jnlpReady", "jnlpReady");
    params.insert("ok", "Login");
    params.insert("direct", "yes");
    params.insert("ipv6-support", "yes");
    params.insert("clientVer", "4100");
    params.insert("clientos", client_os);
    params.insert("computer", &self.computer);
    params.insert("host-id", &self.host_id);

    // MFA
    params.insert("inputStr", self.input_str.as_deref().unwrap_or_default());
    if let Some(otp) = &self.otp {
      params.insert("passwd", otp);
    }

    if let Some(os_version) = &self.os_version {
      params.insert("os-version", os_version);
    }

    // NOTE: Do not include clientgpversion for now
    // if let Some(client_version) = &self.client_version {
    //   params.insert("clientgpversion", client_version);
    // }

    params
  }
}

pub struct GpParamsBuilder {
  is_gateway: bool,
  user_agent: String,
  client_os: ClientOs,
  os_version: Option<String>,
  client_version: Option<String>,
  computer: String,
  host_id: String,
  ignore_tls_errors: bool,
  certificate: Option<String>,
  sslkey: Option<String>,
  key_password: Option<String>,
  pkcs11_user: Option<u32>,
}

impl GpParamsBuilder {
  pub fn new() -> Self {
    let computer = whoami::hostname().unwrap_or_else(|_| String::from("localhost"));

    Self {
      is_gateway: false,
      user_agent: GP_USER_AGENT.to_string(),
      client_os: ClientOs::Linux,
      os_version: Default::default(),
      client_version: Default::default(),
      computer,
      host_id: default_host_id(),
      ignore_tls_errors: false,
      certificate: Default::default(),
      sslkey: Default::default(),
      key_password: Default::default(),
      pkcs11_user: Default::default(),
    }
  }

  pub fn is_gateway(&mut self, is_gateway: bool) -> &mut Self {
    self.is_gateway = is_gateway;
    self
  }

  pub fn user_agent(&mut self, user_agent: &str) -> &mut Self {
    self.user_agent = user_agent.to_string();
    self
  }

  pub fn client_os(&mut self, client_os: ClientOs) -> &mut Self {
    self.client_os = client_os;
    self
  }

  pub fn os_version<T: Into<Option<String>>>(&mut self, os_version: T) -> &mut Self {
    self.os_version = os_version.into();
    self
  }

  pub fn client_version<T: Into<Option<String>>>(&mut self, client_version: T) -> &mut Self {
    self.client_version = client_version.into();
    self
  }

  pub fn computer(&mut self, computer: &str) -> &mut Self {
    self.computer = computer.to_string();
    self
  }

  pub fn host_id(&mut self, host_id: &str) -> &mut Self {
    self.host_id = host_id.to_string();
    self
  }

  pub fn ignore_tls_errors(&mut self, ignore_tls_errors: bool) -> &mut Self {
    self.ignore_tls_errors = ignore_tls_errors;
    self
  }

  pub fn certificate<T: Into<Option<String>>>(&mut self, certificate: T) -> &mut Self {
    self.certificate = certificate.into();
    self
  }

  pub fn sslkey<T: Into<Option<String>>>(&mut self, sslkey: T) -> &mut Self {
    self.sslkey = sslkey.into();
    self
  }

  pub fn key_password<T: Into<Option<String>>>(&mut self, password: T) -> &mut Self {
    self.key_password = password.into();
    self
  }

  /// Make the PKCS#11 token logins for `uid`, for a service acting for it.
  pub fn pkcs11_user(&mut self, uid: u32) -> &mut Self {
    self.pkcs11_user = Some(uid);
    self
  }

  pub fn build(&self) -> GpParams {
    GpParams {
      is_gateway: self.is_gateway,
      user_agent: self.user_agent.clone(),
      client_os: self.client_os.clone(),
      os_version: self.os_version.clone(),
      client_version: self.client_version.clone(),
      computer: self.computer.clone(),
      host_id: self.host_id.clone(),
      ignore_tls_errors: self.ignore_tls_errors,
      certificate: self.certificate.clone(),
      sslkey: self.sslkey.clone(),
      key_password: self.key_password.clone(),
      pkcs11_user: self.pkcs11_user,
      input_str: Default::default(),
      otp: Default::default(),
    }
  }
}

impl Default for GpParamsBuilder {
  fn default() -> Self {
    Self::new()
  }
}

/// How long a portal or gateway may take to accept a connection, its TLS
/// handshake included, and to answer a request in full. Generous, as a
/// gateway login can wait for a push approval on the user's phone.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

impl TryFrom<&GpParams> for Client {
  type Error = anyhow::Error;

  fn try_from(value: &GpParams) -> Result<Self, Self::Error> {
    build_client(value, CONNECT_TIMEOUT, REQUEST_TIMEOUT)
  }
}

fn build_client(value: &GpParams, connect_timeout: Duration, timeout: Duration) -> anyhow::Result<Client> {
  let mut builder = Client::builder()
    .connect_timeout(connect_timeout)
    .timeout(timeout)
    .tls_danger_accept_invalid_certs(value.ignore_tls_errors)
    .user_agent(&value.user_agent);

  if let Some(cert) = value.certificate.as_deref() {
    if crate::utils::pkcs11::is_pkcs11_uri(cert) {
      info!("Using PKCS#11 (smart-card) client certificate authentication...");
      let tls = crate::utils::pkcs11::create_pkcs11_client_config(
        cert,
        value.sslkey.as_deref(),
        value.key_password.as_deref(),
        value.pkcs11_user.unwrap_or_else(uzers::get_effective_uid),
        value.ignore_tls_errors,
      )?;
      builder = builder.tls_backend_preconfigured(tls);
    } else if crate::utils::winsign::is_winsign_uri(cert) {
      info!("Using Windows (powershell.exe) client certificate signer...");
      let tls = crate::utils::winsign::create_winsign_client_config(cert, value.ignore_tls_errors)?;
      builder = builder.tls_backend_preconfigured(tls);
    } else {
      info!("Using client certificate authentication...");
      let identity = create_identity(cert, value.sslkey.as_deref(), value.key_password.as_deref())?;
      builder = builder.identity(identity);
    }
  }

  let client = builder.build()?;
  Ok(client)
}

#[cfg(test)]
mod tests {
  use std::net::TcpListener;

  use super::*;

  /// What [`build_client`] gives a server that accepts the connection and never
  /// answers, at `url` on its port, or `None` if it waits on.
  async fn silent_server_gives(url: &str, connect_timeout: Duration, timeout: Duration) -> Option<reqwest::Error> {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = url.replace("{port}", &silent.local_addr().unwrap().port().to_string());
    let client = build_client(&GpParams::builder().build(), connect_timeout, timeout).unwrap();
    tokio::time::timeout(Duration::from_secs(10), client.get(url).send())
      .await
      .ok()
      .map(|sent| sent.unwrap_err())
  }

  #[tokio::test]
  async fn a_tls_handshake_that_gets_no_answer_times_out() {
    let limit = Duration::from_millis(200);
    let err = silent_server_gives("https://127.0.0.1:{port}/", limit, Duration::from_secs(3600)).await;
    assert!(err.as_ref().is_some_and(reqwest::Error::is_timeout), "{err:?}");
  }

  #[tokio::test]
  async fn a_request_that_gets_no_answer_times_out() {
    let limit = Duration::from_millis(200);
    let err = silent_server_gives("http://127.0.0.1:{port}/", Duration::from_secs(3600), limit).await;
    assert!(err.as_ref().is_some_and(reqwest::Error::is_timeout), "{err:?}");
  }
}
