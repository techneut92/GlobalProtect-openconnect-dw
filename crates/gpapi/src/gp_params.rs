use std::fmt;
use std::time::Duration;

use common::constants::{GP_CLIENT_VERSION_LINUX, GP_CLIENT_VERSION_MACOS, GP_CLIENT_VERSION_WINDOWS, GP_USER_AGENT};
use log::info;
use reqwest::{Client, ClientBuilder};
use serde::{Deserialize, Serialize};
use specta::Type;

use crate::portal::PreloginBrowserMode;
use crate::utils::host_utils;
use crate::utils::redact::redact_pkcs11_pin;
use crate::utils::request::{ClientCertificateData, create_identity, create_identity_from_bytes};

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

  /// The GlobalProtect version the official client of this OS reports, for
  /// when no version is configured.
  pub fn default_client_version(&self) -> &'static str {
    match self {
      Self::Linux => GP_CLIENT_VERSION_LINUX,
      Self::Windows => GP_CLIENT_VERSION_WINDOWS,
      Self::Mac => GP_CLIENT_VERSION_MACOS,
    }
  }

  /// The password a SAML or cookie login sends, as the official client of
  /// this OS does.
  pub(crate) fn saml_password(&self) -> &'static str {
    match self {
      Self::Linux => "SAMLPASS",
      Self::Windows | Self::Mac => "",
    }
  }

  /// The prelogin `default-browser` value asking for the system browser.
  pub(crate) fn external_browser_value(&self) -> &'static str {
    match self {
      Self::Linux => "4",
      Self::Mac => "3",
      Self::Windows => "2",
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

#[derive(Serialize, Deserialize, Type, Default, Clone)]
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
  /// The device serial number a gateway login reports; empty unless set.
  #[serde(default)]
  serialno: String,
  #[serde(default)]
  prelogin_browser_mode: PreloginBrowserMode,
  ignore_tls_errors: bool,
  certificate: Option<String>,
  sslkey: Option<String>,
  key_password: Option<String>,
  /// A client certificate handed over as bytes, never written to the wire.
  #[serde(skip)]
  certificate_data: Option<ClientCertificateData>,
  /// The local user whose PKCS#11 token logins the requests may reuse; this
  /// process's user when unset.
  #[serde(skip)]
  pkcs11_user: Option<u32>,
  // Used for MFA
  input_str: Option<String>,
  otp: Option<String>,
}

/// The key password, a PIN in the certificate URI and the MFA answer never
/// show.
impl fmt::Debug for GpParams {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("GpParams")
      .field("is_gateway", &self.is_gateway)
      .field("user_agent", &self.user_agent)
      .field("client_os", &self.client_os)
      .field("os_version", &self.os_version)
      .field("client_version", &self.client_version)
      .field("computer", &self.computer)
      .field("host_id", &self.host_id)
      .field("serialno", &self.serialno)
      .field("prelogin_browser_mode", &self.prelogin_browser_mode)
      .field("ignore_tls_errors", &self.ignore_tls_errors)
      .field("certificate", &self.certificate.as_deref().map(redact_pkcs11_pin))
      .field("sslkey", &self.sslkey)
      .field("key_password", &self.key_password.is_some())
      .field("certificate_data", &self.certificate_data)
      .field("pkcs11_user", &self.pkcs11_user)
      .field("input_str", &self.input_str.is_some())
      .field("otp", &self.otp.is_some())
      .finish()
  }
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
    self.certificate.is_some() || self.certificate_data.is_some()
  }

  pub fn client_os(&self) -> &str {
    self.client_os.as_str()
  }

  pub(crate) fn os(&self) -> &ClientOs {
    &self.client_os
  }

  pub(crate) fn saml_password(&self) -> &'static str {
    self.client_os.saml_password()
  }

  /// The host ID every prelogin and login sends, which a saved sign-in is
  /// bound to and the tunnel's getconfig and HIP report repeat.
  pub fn host_id(&self) -> &str {
    &self.host_id
  }

  pub(crate) fn serialno(&self) -> &str {
    &self.serialno
  }

  pub fn prelogin_browser_mode(&self) -> PreloginBrowserMode {
    self.prelogin_browser_mode
  }

  pub fn set_prelogin_browser_mode(&mut self, mode: PreloginBrowserMode) {
    self.prelogin_browser_mode = mode;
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

  /// The client fields every getconfig and gateway login form carries, in
  /// the official client's order.
  pub(crate) fn login_params(&self) -> Vec<(&'static str, String)> {
    let mut params = vec![
      ("prot", "https:".to_string()),
      ("jnlpReady", "jnlpReady".to_string()),
      ("ok", "Login".to_string()),
      ("direct", "yes".to_string()),
      ("ipv6-support", "yes".to_string()),
      ("clientVer", "4100".to_string()),
      ("clientos", self.client_os.as_str().to_string()),
      ("computer", self.computer.clone()),
      ("inputStr", self.input_str.clone().unwrap_or_default()),
    ];
    if let Some(os_version) = &self.os_version {
      params.push(("os-version", os_version.clone()));
    }
    params
  }

  /// An MFA answer goes in `passwd`, in place of the credential's.
  pub(crate) fn apply_otp(&self, params: &mut Vec<(&'static str, String)>) {
    if let Some(otp) = &self.otp {
      set_param(params, "passwd", otp);
    }
  }
}

/// Replace the value of `key` in an ordered form, or append it.
pub(crate) fn set_param(params: &mut Vec<(&'static str, String)>, key: &'static str, value: &str) {
  match params.iter_mut().find(|(name, _)| *name == key) {
    Some((_, current)) => *current = value.to_string(),
    None => params.push((key, value.to_string())),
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
  serialno: String,
  prelogin_browser_mode: PreloginBrowserMode,
  ignore_tls_errors: bool,
  certificate: Option<String>,
  sslkey: Option<String>,
  key_password: Option<String>,
  certificate_data: Option<ClientCertificateData>,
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
      serialno: Default::default(),
      prelogin_browser_mode: Default::default(),
      ignore_tls_errors: false,
      certificate: Default::default(),
      sslkey: Default::default(),
      key_password: Default::default(),
      certificate_data: Default::default(),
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

  pub fn serialno(&mut self, serialno: &str) -> &mut Self {
    self.serialno = serialno.to_string();
    self
  }

  /// The `default-browser` the prelogins ask for; [`PreloginBrowserMode::Legacy`]
  /// unless set.
  pub fn prelogin_browser_mode(&mut self, mode: PreloginBrowserMode) -> &mut Self {
    self.prelogin_browser_mode = mode;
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

  /// A client certificate and key as bytes, used instead of a `certificate`
  /// path; the key password still comes from `key_password`.
  pub fn certificate_data(&mut self, data: Option<ClientCertificateData>) -> &mut Self {
    self.certificate_data = data;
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
      serialno: self.serialno.clone(),
      prelogin_browser_mode: self.prelogin_browser_mode,
      ignore_tls_errors: self.ignore_tls_errors,
      certificate: self.certificate.clone(),
      sslkey: self.sslkey.clone(),
      key_password: self.key_password.clone(),
      certificate_data: self.certificate_data.clone(),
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

/// The settings every client shares, whatever TLS backend it gets. TLS info
/// carries the certificate a gateway login was made over.
fn client_builder(value: &GpParams, connect_timeout: Duration, timeout: Duration) -> ClientBuilder {
  Client::builder()
    .connect_timeout(connect_timeout)
    .timeout(timeout)
    .tls_danger_accept_invalid_certs(value.ignore_tls_errors)
    .tls_info(true)
    .user_agent(&value.user_agent)
}

fn build_client(value: &GpParams, connect_timeout: Duration, timeout: Duration) -> anyhow::Result<Client> {
  let mut builder = client_builder(value, connect_timeout, timeout);

  if let Some(data) = value.certificate_data.as_ref() {
    info!("Using client certificate authentication...");
    let identity = create_identity_from_bytes(data.certificate(), data.key(), value.key_password.as_deref())?;
    builder = builder.identity(identity);
  } else if let Some(cert) = value.certificate.as_deref() {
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
  use std::{net::TcpListener, sync::Arc};

  use reqwest::tls::TlsInfo;
  use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
  };

  use super::*;
  use crate::{
    test_support::{http_response, issue, serve_tls},
    utils::pkcs11::build_client_config,
  };

  #[test]
  fn debug_shows_no_key_password_pin_or_mfa_answer() {
    let mut params = GpParams::builder()
      .certificate(Some("pkcs11:id=%01?pin-value=S3cr3t-PIN-4711".to_string()))
      .key_password(Some("hunter2-pw".to_string()))
      .build();
    params.set_input_str("INPUT-SENTINEL");
    params.set_otp("123456");
    let debug = format!("{params:?}");
    for secret in ["hunter2-pw", "S3cr3t-PIN-4711", "INPUT-SENTINEL", "123456"] {
      assert!(!debug.contains(secret), "{debug}");
    }
    assert!(debug.contains("key_password: true"), "{debug}");
    assert!(debug.contains("pkcs11:id=%01?pin-value="), "{debug}");
  }

  #[test]
  fn each_client_os_reports_its_own_client_version() {
    assert_eq!(ClientOs::Linux.default_client_version(), "6.3.3-619");
    assert_eq!(ClientOs::Windows.default_client_version(), "6.3.3-650");
    assert_eq!(ClientOs::Mac.default_client_version(), "6.3.3-915");
  }

  /// The smart-card and Windows signers hand reqwest a rustls configuration
  /// of their own; the certificate the server presented must still come back.
  #[tokio::test]
  async fn a_preconfigured_rustls_client_reports_the_server_certificate() {
    let server = issue("localhost", (-1, 1), None, false);
    let address = serve_tls(&server, |_| {}, http_response("200 OK", "ok"));
    let client = issue("client", (-1, 1), None, false);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client.key.private_key_to_pkcs8().unwrap()));
    let certified = CertifiedKey::new(
      vec![CertificateDer::from(client.cert.to_der().unwrap())],
      rustls::crypto::ring::sign::any_supported_type(&key).unwrap(),
    );
    let tls = build_client_config(Arc::new(certified), true).unwrap();

    let res = client_builder(&GpParams::builder().build(), CONNECT_TIMEOUT, REQUEST_TIMEOUT)
      .tls_backend_preconfigured(tls)
      .build()
      .unwrap()
      .get(format!("https://localhost:{}/", address.port()))
      .send()
      .await
      .unwrap();

    let der = server.cert.to_der().unwrap();
    assert_eq!(
      res.extensions().get::<TlsInfo>().and_then(TlsInfo::peer_certificate),
      Some(der.as_slice())
    );
  }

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
