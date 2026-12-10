use std::fmt;

use anyhow::bail;
use serde::{Deserialize, Serialize};
use specta::Type;

use crate::{
  auth::{SamlAuthData, SamlAuthResult},
  gp_params::GpParams,
};

/// What a portal or gateway login sends for a portal cookie it did not get.
pub const EMPTY_PORTAL_COOKIE: &str = "empty";

fn secret_len(value: Option<&str>) -> usize {
  value.map_or(0, str::len)
}

#[derive(Serialize, Deserialize, Type, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PasswordCredential {
  username: String,
  password: String,
}

impl PasswordCredential {
  pub fn new(username: &str, password: &str) -> Self {
    Self {
      username: username.to_string(),
      password: password.to_string(),
    }
  }

  pub fn username(&self) -> &str {
    &self.username
  }

  pub fn password(&self) -> &str {
    &self.password
  }
}

impl fmt::Debug for PasswordCredential {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PasswordCredential")
      .field("password_len", &self.password.len())
      .finish_non_exhaustive()
  }
}

impl From<&CachedCredential> for PasswordCredential {
  fn from(value: &CachedCredential) -> Self {
    Self::new(value.username(), value.password().unwrap_or_default())
  }
}

#[derive(Serialize, Deserialize, Type, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PreloginCredential {
  username: String,
  prelogin_cookie: Option<String>,
  #[serde(default)]
  portal_userauthcookie: Option<String>,
  token: Option<String>,
}

impl PreloginCredential {
  pub fn new(
    username: &str,
    prelogin_cookie: Option<&str>,
    portal_userauthcookie: Option<&str>,
    token: Option<&str>,
  ) -> Self {
    Self {
      username: username.to_string(),
      prelogin_cookie: prelogin_cookie.map(|s| s.to_string()),
      portal_userauthcookie: portal_userauthcookie.map(|s| s.to_string()),
      token: token.map(|s| s.to_string()),
    }
  }

  pub fn username(&self) -> &str {
    &self.username
  }

  pub fn prelogin_cookie(&self) -> Option<&str> {
    self.prelogin_cookie.as_deref()
  }

  pub fn portal_userauthcookie(&self) -> Option<&str> {
    self.portal_userauthcookie.as_deref()
  }

  pub fn token(&self) -> Option<&str> {
    self.token.as_deref()
  }
}

impl fmt::Debug for PreloginCredential {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("PreloginCredential")
      .field("prelogin_cookie_len", &secret_len(self.prelogin_cookie()))
      .field("portal_userauthcookie_len", &secret_len(self.portal_userauthcookie()))
      .field("token_len", &secret_len(self.token()))
      .finish_non_exhaustive()
  }
}

impl From<SamlAuthData> for PreloginCredential {
  fn from(value: SamlAuthData) -> Self {
    Self::new(
      value.username(),
      value.prelogin_cookie(),
      value.portal_userauthcookie(),
      value.token(),
    )
  }
}

/// The portal's cookies, which sign in to a gateway without another SAML or
/// password round: right after the portal config, or later as a saved sign-in.
#[derive(Serialize, Deserialize, Type, Clone)]
#[serde(rename_all = "camelCase")]
pub struct AuthCookieCredential {
  username: String,
  user_auth_cookie: String,
  prelogon_user_auth_cookie: String,
  /// The portal password, forwarded to a gateway that asks for it again. In
  /// memory only: never serialized, so never saved with the cookies.
  #[serde(skip)]
  password: Option<String>,
}

impl AuthCookieCredential {
  pub fn new(username: &str, user_auth_cookie: &str, prelogon_user_auth_cookie: &str) -> Self {
    Self {
      username: username.to_string(),
      user_auth_cookie: user_auth_cookie.to_string(),
      prelogon_user_auth_cookie: prelogon_user_auth_cookie.to_string(),
      password: None,
    }
  }

  pub fn with_password(mut self, password: &str) -> Self {
    self.password = Some(password.to_string());
    self
  }

  pub fn username(&self) -> &str {
    &self.username
  }

  pub fn user_auth_cookie(&self) -> &str {
    &self.user_auth_cookie
  }

  pub fn prelogon_user_auth_cookie(&self) -> &str {
    &self.prelogon_user_auth_cookie
  }

  pub fn password(&self) -> Option<&str> {
    self.password.as_deref()
  }

  /// Whether a gateway can accept these cookies: at least one of them is set
  /// and is not the `empty` placeholder.
  pub fn can_authenticate_gateway(&self) -> bool {
    [&self.user_auth_cookie, &self.prelogon_user_auth_cookie]
      .iter()
      .any(|cookie| !cookie.is_empty() && cookie.as_str() != EMPTY_PORTAL_COOKIE)
  }
}

impl fmt::Debug for AuthCookieCredential {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("AuthCookieCredential")
      .field("user_auth_cookie_len", &self.user_auth_cookie.len())
      .field("prelogon_user_auth_cookie_len", &self.prelogon_user_auth_cookie.len())
      .field("password", &self.password.is_some())
      .finish_non_exhaustive()
  }
}

#[derive(Serialize, Deserialize, Type, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CachedCredential {
  username: String,
  password: Option<String>,
  auth_cookie: Option<AuthCookieCredential>,
}

impl CachedCredential {
  pub fn new(username: String, password: Option<String>, auth_cookie: Option<AuthCookieCredential>) -> Self {
    Self {
      username,
      password,
      auth_cookie,
    }
  }

  pub fn username(&self) -> &str {
    &self.username
  }

  pub fn password(&self) -> Option<&str> {
    self.password.as_deref()
  }

  pub fn auth_cookie(&self) -> Option<&AuthCookieCredential> {
    self.auth_cookie.as_ref()
  }

  pub fn set_auth_cookie(&mut self, auth_cookie: AuthCookieCredential) {
    self.auth_cookie = Some(auth_cookie);
  }

  pub fn set_username(&mut self, username: String) {
    self.username = username;
  }

  pub fn set_password(&mut self, password: Option<String>) {
    self.password = password.map(|s| s.to_string());
  }
}

impl fmt::Debug for CachedCredential {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("CachedCredential")
      .field("password", &self.password.is_some())
      .field("auth_cookie", &self.auth_cookie)
      .finish_non_exhaustive()
  }
}

impl From<PasswordCredential> for CachedCredential {
  fn from(value: PasswordCredential) -> Self {
    Self::new(value.username().to_owned(), Some(value.password().to_owned()), None)
  }
}

#[derive(Debug, Serialize, Deserialize, Type, Clone)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Credential {
  Password(PasswordCredential),
  Prelogin(PreloginCredential),
  AuthCookie(AuthCookieCredential),
  Cached(CachedCredential),
}

impl Credential {
  /// Create a credential from a globalprotectcallback:<base64 encoded string>,
  /// or globalprotectcallback:cas-as=1&un=user@xyz.com&token=very_long_string
  pub fn from_gpcallback(auth_data: &str) -> anyhow::Result<Self> {
    let auth_data = SamlAuthData::from_gpcallback(auth_data)?;

    Ok(Self::from(auth_data))
  }

  pub fn username(&self) -> &str {
    match self {
      Credential::Password(cred) => cred.username(),
      Credential::Prelogin(cred) => cred.username(),
      Credential::AuthCookie(cred) => cred.username(),
      Credential::Cached(cred) => cred.username(),
    }
  }

  /// The password the user typed, which a portal's cookie credential forwards
  /// to the gateway.
  pub fn password(&self) -> Option<&str> {
    match self {
      Credential::Password(cred) => Some(cred.password()),
      Credential::Cached(cred) => cred.password(),
      Credential::Prelogin(_) | Credential::AuthCookie(_) => None,
    }
  }

  /// The credential's part of a portal config or gateway login form, in the
  /// official client's order. A SAML or cookie login sends the client OS's
  /// SAML password (`SAMLPASS` on Linux) unless the portal password is
  /// forwarded, a missing portal cookie is sent as `empty`, and `token` is
  /// always sent.
  pub(crate) fn to_params(&self, gp_params: &GpParams) -> Vec<(&'static str, String)> {
    let saml_password = gp_params.saml_password();
    let (passwd, prelogin_cookie, portal_userauthcookie, portal_prelogonuserauthcookie, token) = match self {
      Credential::Password(cred) => (Some(cred.password()), None, None, None, None),
      Credential::Prelogin(cred) => (
        Some(saml_password),
        cred.prelogin_cookie(),
        cred.portal_userauthcookie(),
        None,
        cred.token(),
      ),
      Credential::AuthCookie(cred) => (
        Some(cred.password().unwrap_or(saml_password)),
        None,
        Some(cred.user_auth_cookie()),
        Some(cred.prelogon_user_auth_cookie()),
        None,
      ),
      Credential::Cached(cred) => (
        cred.password(),
        None,
        cred.auth_cookie().map(|c| c.user_auth_cookie()),
        cred.auth_cookie().map(|c| c.prelogon_user_auth_cookie()),
        None,
      ),
    };

    vec![
      ("user", self.username().to_string()),
      ("passwd", passwd.unwrap_or_default().to_string()),
      ("prelogin-cookie", prelogin_cookie.unwrap_or_default().to_string()),
      ("portal-userauthcookie", portal_cookie_param(portal_userauthcookie)),
      (
        "portal-prelogonuserauthcookie",
        portal_cookie_param(portal_prelogonuserauthcookie),
      ),
      ("token", token.unwrap_or_default().to_string()),
    ]
  }
}

fn portal_cookie_param(value: Option<&str>) -> String {
  match value {
    Some(value) if !value.is_empty() => value.to_string(),
    _ => EMPTY_PORTAL_COOKIE.to_string(),
  }
}

impl From<SamlAuthData> for Credential {
  fn from(value: SamlAuthData) -> Self {
    let cred = PreloginCredential::from(value);

    Self::Prelogin(cred)
  }
}

impl TryFrom<SamlAuthResult> for Credential {
  type Error = anyhow::Error;

  fn try_from(value: SamlAuthResult) -> anyhow::Result<Self> {
    match value {
      SamlAuthResult::Success(auth_data) => Ok(Self::from(auth_data)),
      SamlAuthResult::Failure(err) => bail!(err),
    }
  }
}

impl From<PasswordCredential> for Credential {
  fn from(value: PasswordCredential) -> Self {
    Self::Password(value)
  }
}

impl From<&AuthCookieCredential> for Credential {
  fn from(value: &AuthCookieCredential) -> Self {
    Self::AuthCookie(value.clone())
  }
}

impl From<&CachedCredential> for Credential {
  fn from(value: &CachedCredential) -> Self {
    Self::Cached(value.clone())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::gp_params::ClientOs;

  fn params(cred: &Credential, os: ClientOs) -> Vec<(&'static str, String)> {
    cred.to_params(&GpParams::builder().client_os(os).build())
  }

  fn value<'a>(params: &'a [(&'static str, String)], key: &str) -> Option<&'a str> {
    params.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str())
  }

  #[test]
  fn saml_login_sends_samlpass_on_linux_and_keeps_the_portal_cookie() {
    let data = SamlAuthData::new(Some("alice".into()), None, Some("cookie-ABCDEF".into())).unwrap();
    let cred = Credential::from(data);

    let linux = params(&cred, ClientOs::Linux);
    assert_eq!(
      linux.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
      [
        "user",
        "passwd",
        "prelogin-cookie",
        "portal-userauthcookie",
        "portal-prelogonuserauthcookie",
        "token"
      ]
    );
    assert_eq!(value(&linux, "user"), Some("alice"));
    assert_eq!(value(&linux, "passwd"), Some("SAMLPASS"));
    assert_eq!(value(&linux, "prelogin-cookie"), Some(""));
    assert_eq!(value(&linux, "portal-userauthcookie"), Some("cookie-ABCDEF"));
    assert_eq!(value(&linux, "portal-prelogonuserauthcookie"), Some("empty"));
    assert_eq!(value(&linux, "token"), Some(""));

    for os in [ClientOs::Windows, ClientOs::Mac] {
      assert_eq!(value(&params(&cred, os), "passwd"), Some(""));
    }
  }

  #[test]
  fn cas_login_sends_the_token() {
    let cred = Credential::from(SamlAuthData::from_token(Some("alice".into()), Some("cookie-ABCDEF".into())).unwrap());
    let params = params(&cred, ClientOs::Linux);

    assert_eq!(value(&params, "token"), Some("cookie-ABCDEF"));
    assert_eq!(value(&params, "prelogin-cookie"), Some(""));
    assert_eq!(value(&params, "portal-userauthcookie"), Some("empty"));
  }

  #[test]
  fn cookie_login_forwards_the_portal_password_only_when_set() {
    let cookie = AuthCookieCredential::new("alice", "cookie-ABCDEF", "");
    let plain = params(&Credential::from(&cookie), ClientOs::Linux);
    assert_eq!(value(&plain, "passwd"), Some("SAMLPASS"));
    assert_eq!(value(&plain, "portal-userauthcookie"), Some("cookie-ABCDEF"));
    assert_eq!(value(&plain, "portal-prelogonuserauthcookie"), Some("empty"));

    let forwarded = params(&Credential::from(&cookie.with_password("hunter2-pw")), ClientOs::Linux);
    assert_eq!(value(&forwarded, "passwd"), Some("hunter2-pw"));
  }

  #[test]
  fn password_login_sends_the_password_and_empty_cookies() {
    let cred = Credential::from(PasswordCredential::new("alice", "hunter2-pw"));
    let params = params(&cred, ClientOs::Linux);

    assert_eq!(value(&params, "passwd"), Some("hunter2-pw"));
    assert_eq!(value(&params, "portal-userauthcookie"), Some("empty"));
    assert_eq!(value(&params, "token"), Some(""));
    assert_eq!(cred.password(), Some("hunter2-pw"));
  }

  #[test]
  fn only_real_cookies_can_sign_in_to_a_gateway() {
    for (user, prelogon, usable) in [
      ("", "", false),
      ("empty", "empty", false),
      ("empty", "", false),
      ("cookie-ABCDEF", "", true),
      ("", "cookie-ABCDEF", true),
      ("empty", "cookie-ABCDEF", true),
    ] {
      assert_eq!(
        AuthCookieCredential::new("alice", user, prelogon).can_authenticate_gateway(),
        usable,
        "{user:?} {prelogon:?}"
      );
    }
  }

  #[test]
  fn the_forwarded_password_is_never_serialized() {
    let cookie = AuthCookieCredential::new("alice", "cookie-ABCDEF", "").with_password("hunter2-pw");
    let json = serde_json::to_string(&cookie).unwrap();
    assert!(!json.contains("hunter2-pw"), "{json}");

    let read: AuthCookieCredential = serde_json::from_str(&json).unwrap();
    assert_eq!(read.password(), None);
    assert_eq!(read.user_auth_cookie(), "cookie-ABCDEF");
  }

  #[test]
  fn debug_never_shows_a_secret() {
    let creds = [
      Credential::from(PasswordCredential::new("alice", "hunter2-pw")),
      Credential::from(SamlAuthData::new(Some("alice".into()), Some("cookie-ABCDEF".into()), None).unwrap()),
      Credential::from(
        &AuthCookieCredential::new("alice", "cookie-ABCDEF", "cookie-ABCDEF").with_password("hunter2-pw"),
      ),
      Credential::from(&CachedCredential::new(
        "alice".into(),
        Some("hunter2-pw".into()),
        Some(AuthCookieCredential::new("alice", "cookie-ABCDEF", "")),
      )),
    ];
    for cred in creds {
      let text = format!("{cred:?}");
      assert!(
        !text.contains("hunter2-pw") && !text.contains("cookie-ABCDEF"),
        "{text}"
      );
    }
  }
}
