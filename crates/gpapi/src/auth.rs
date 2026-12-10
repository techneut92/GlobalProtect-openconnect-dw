use std::{
  borrow::{Borrow, Cow},
  fmt,
};

use anyhow::bail;
use log::{info, warn};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::{error::AuthDataParseError, utils::base64::decode_to_string};

pub type AuthDataParseResult = anyhow::Result<SamlAuthData, AuthDataParseError>;

/// A SAML result counts only with `saml-auth-status` 1; any other status is
/// the identity provider's refusal, and a missing one means no result yet.
pub fn validate_saml_auth_status(status: Option<&str>) -> Result<(), AuthDataParseError> {
  match status {
    Some("1") => Ok(()),
    Some(status) => Err(AuthDataParseError::AuthenticationFailed(status.to_owned())),
    None => Err(AuthDataParseError::NotFound),
  }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SamlAuthData {
  #[serde(alias = "un")]
  username: String,
  prelogin_cookie: Option<String>,
  portal_userauthcookie: Option<String>,
  token: Option<String>,
}

impl fmt::Debug for SamlAuthData {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.log_summary())
  }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SamlAuthResult {
  Success(SamlAuthData),
  Failure(String),
}

impl SamlAuthResult {
  pub fn is_success(&self) -> bool {
    match self {
      SamlAuthResult::Success(_) => true,
      SamlAuthResult::Failure(_) => false,
    }
  }
}

impl SamlAuthData {
  pub fn new(
    username: Option<String>,
    prelogin_cookie: Option<String>,
    portal_userauthcookie: Option<String>,
  ) -> anyhow::Result<Self> {
    let username = username.unwrap_or_default();
    if username.is_empty() {
      bail!("Invalid username: <empty>");
    }

    let prelogin_cookie = prelogin_cookie.unwrap_or_default();
    let portal_userauthcookie = portal_userauthcookie.unwrap_or_default();

    if prelogin_cookie.len() <= 5 && portal_userauthcookie.len() <= 5 {
      bail!(
        "Invalid prelogin-cookie: {}, portal-userauthcookie: {}",
        prelogin_cookie,
        portal_userauthcookie
      );
    }

    Ok(Self {
      username,
      prelogin_cookie: Some(prelogin_cookie),
      portal_userauthcookie: Some(portal_userauthcookie),
      token: None,
    })
  }

  /// A CAS sign-in: the token is the credential, no cookie comes with it.
  pub fn from_token(username: Option<String>, token: Option<String>) -> anyhow::Result<Self> {
    let username = username.unwrap_or_default();
    if username.is_empty() {
      bail!("Invalid username: <empty>");
    }
    let Some(token) = token.filter(|token| !token.is_empty()) else {
      bail!("Invalid CAS token: <empty>");
    };

    Ok(Self {
      username,
      prelogin_cookie: None,
      portal_userauthcookie: None,
      token: Some(token),
    })
  }

  pub fn from_html(html: &str) -> AuthDataParseResult {
    let status = parse_xml_tag(html, "saml-auth-status");
    validate_saml_auth_status(status.as_deref())?;

    let username = parse_xml_tag(html, "saml-username");
    let prelogin_cookie = parse_xml_tag(html, "prelogin-cookie");
    let portal_userauthcookie = parse_xml_tag(html, "portal-userauthcookie");

    SamlAuthData::new(username, prelogin_cookie, portal_userauthcookie).map_err(AuthDataParseError::Invalid)
  }

  pub fn from_gpcallback(data: &str) -> anyhow::Result<SamlAuthData, AuthDataParseError> {
    let auth_data = data.trim_start_matches("globalprotectcallback:");
    // Further remove the leading "/" if it exists, because some versions of GP may include it
    let auth_data = auth_data.trim_start_matches('/');

    if auth_data.starts_with("cas-as") {
      info!("Got CAS auth data from globalprotectcallback");

      // Decode the auth data and use the original value if decoding fails
      let auth_data = urlencoding::decode(auth_data).unwrap_or_else(|err| {
        warn!("Failed to decode token auth data: {}", err);
        Cow::Borrowed(auth_data)
      });

      let auth_data: SamlAuthData = serde_urlencoded::from_str(auth_data.borrow()).map_err(|e| {
        warn!("Failed to parse CAS auth data ({} bytes): {}", auth_data.len(), e);
        AuthDataParseError::Invalid(anyhow::anyhow!(e))
      })?;
      info!("Parsed CAS auth data: {}", auth_data.log_summary());

      return Ok(auth_data);
    }

    let auth_data = decode_to_string(auth_data).map_err(|e| {
      warn!("Failed to decode SAML auth data ({} bytes): {}", data.len(), e);
      AuthDataParseError::Invalid(anyhow::anyhow!(e))
    })?;
    let auth_data = Self::from_html(&auth_data)?;
    info!("Parsed SAML auth data: {}", auth_data.log_summary());

    Ok(auth_data)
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

  /// What the result holds, without the user name and secrets.
  pub fn log_summary(&self) -> String {
    let len = |value: &Option<String>| value.as_deref().map_or(0, str::len);
    format!(
      "username_present={}, prelogin_cookie_len={}, portal_userauthcookie_len={}, token_len={}",
      !self.username.is_empty(),
      len(&self.prelogin_cookie),
      len(&self.portal_userauthcookie),
      len(&self.token)
    )
  }
}

fn parse_xml_tag(html: &str, tag: &str) -> Option<String> {
  let re = Regex::new(&format!("<{}>(.*)</{}>", tag, tag)).unwrap();
  re.captures(html)
    .and_then(|captures| captures.get(1))
    .map(|m| m.as_str().to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn auth_data_from_gpcallback_cas() {
    let auth_data = "globalprotectcallback:cas-as=1&un=xyz@email.com&token=very_long_string";

    let auth_data = SamlAuthData::from_gpcallback(auth_data).unwrap();

    assert_eq!(auth_data.username(), "xyz@email.com");
    assert_eq!(auth_data.token(), Some("very_long_string"));
  }

  #[test]
  fn auth_data_from_gpcallback_cas_urlencoded() {
    let auth_data = "globalprotectcallback:cas-as%3D1%26un%3Dxyz%40email.com%26token%3Dvery_long_string";

    let auth_data = SamlAuthData::from_gpcallback(auth_data).unwrap();

    assert_eq!(auth_data.username(), "xyz@email.com");
    assert_eq!(auth_data.token(), Some("very_long_string"));
  }

  #[test]
  fn auth_data_from_gpcallback_non_cas() {
    let auth_data = "PGh0bWw+PCEtLSA8c2FtbC1hdXRoLXN0YXR1cz4xPC9zYW1sLWF1dGgtc3RhdHVzPjxwcmVsb2dpbi1jb29raWU+cHJlbG9naW4tY29va2llPC9wcmVsb2dpbi1jb29raWU+PHNhbWwtdXNlcm5hbWU+eHl6QGVtYWlsLmNvbTwvc2FtbC11c2VybmFtZT48c2FtbC1zbG8+bm88L3NhbWwtc2xvPjxzYW1sLVNlc3Npb25Ob3RPbk9yQWZ0ZXI+PC9zYW1sLVNlc3Npb25Ob3RPbk9yQWZ0ZXI+IC0tPjwvaHRtbD4=";

    let auth_data = SamlAuthData::from_gpcallback(auth_data).unwrap();

    assert_eq!(auth_data.username(), "xyz@email.com");
    assert_eq!(auth_data.prelogin_cookie(), Some("prelogin-cookie"));
  }

  #[test]
  fn auth_data_from_gpcallback_with_leading_slash() {
    let html = "<saml-auth-status>1</saml-auth-status><saml-username>alice</saml-username><prelogin-cookie>cookie-ABCDEF</prelogin-cookie>";
    let data = format!(
      "globalprotectcallback:/{}",
      crate::utils::base64::encode(html.as_bytes())
    );

    let auth_data = SamlAuthData::from_gpcallback(&data).unwrap();

    assert_eq!(auth_data.username(), "alice");
    assert_eq!(auth_data.prelogin_cookie(), Some("cookie-ABCDEF"));
  }

  #[test]
  fn saml_auth_status_other_than_one_is_a_refusal() {
    assert!(validate_saml_auth_status(Some("1")).is_ok());
    assert!(matches!(
      validate_saml_auth_status(None),
      Err(AuthDataParseError::NotFound)
    ));
    for status in ["-1", "0", "2"] {
      let err = validate_saml_auth_status(Some(status)).unwrap_err();
      assert!(err.is_invalid());
      assert_eq!(
        err.to_string(),
        format!("Authentication failed (SAML status: {status})")
      );
    }

    let html = "<html><!-- <saml-auth-status>-1</saml-auth-status><saml-username>alice</saml-username> --></html>";
    let err = SamlAuthData::from_html(html).unwrap_err();
    assert!(matches!(err, AuthDataParseError::AuthenticationFailed(ref status) if status == "-1"));

    let callback = format!(
      "globalprotectcallback:{}",
      crate::utils::base64::encode(html.as_bytes())
    );
    let err = SamlAuthData::from_gpcallback(&callback).unwrap_err();
    assert!(matches!(err, AuthDataParseError::AuthenticationFailed(_)));
  }

  #[test]
  fn html_without_saml_status_has_no_auth_data() {
    assert!(matches!(
      SamlAuthData::from_html("<html><body>Signing in</body></html>"),
      Err(AuthDataParseError::NotFound)
    ));
  }

  #[test]
  fn cas_credential_needs_a_user_and_a_token() {
    let data = SamlAuthData::from_token(Some("alice".into()), Some("cookie-ABCDEF".into())).unwrap();
    assert_eq!(data.username(), "alice");
    assert_eq!(data.token(), Some("cookie-ABCDEF"));
    assert_eq!(data.prelogin_cookie(), None);

    assert!(SamlAuthData::from_token(None, Some("cookie-ABCDEF".into())).is_err());
    assert!(SamlAuthData::from_token(Some("alice".into()), Some(String::new())).is_err());
    assert!(SamlAuthData::from_token(Some("alice".into()), None).is_err());
  }

  #[test]
  fn debug_and_summary_never_show_the_secrets() {
    let data = SamlAuthData::new(
      Some("alice".into()),
      Some("cookie-ABCDEF".into()),
      Some("hunter2-pw".into()),
    )
    .unwrap();
    for text in [format!("{data:?}"), data.log_summary()] {
      assert!(!text.contains("cookie-ABCDEF"), "{text}");
      assert!(!text.contains("hunter2-pw"), "{text}");
      assert!(!text.contains("alice"), "{text}");
    }
  }
}
