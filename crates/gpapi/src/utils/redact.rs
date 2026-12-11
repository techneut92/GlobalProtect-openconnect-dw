use std::{
  borrow::Cow,
  sync::{LazyLock, RwLock},
};

use redact_engine::{Pattern, Redaction as RedactEngine};
use regex::{Captures, Regex};
use url::{Url, form_urlencoded};
use xmltree::{Element, EmitterConfig, XMLNode};

const MASK: &str = "[**********]";

/// The form and query parameters that carry a sign-in secret, an MFA answer
/// or the user name; a quoted value is masked up to its closing quote.
static SECRET_PARAM: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r#"(^|[?&\s\x22'(,])(portal-prelogonuserauthcookie|portal-userauthcookie|prelogin-cookie|authcookie|passwd|password|inputStr|token|user)=('[^']*'?|"[^"]*"?|[^&;\s\x22'<>]*)"#,
  )
  .unwrap()
});

/// The same values as XML elements, as in a login or config response.
static SECRET_ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r"(?s)(<(?:portal-prelogonuserauthcookie|portal-userauthcookie|prelogin-cookie|authcookie|passwd|password|token|user|saml-username|username)>)(<!\[CDATA\[.*?\]\]>|[^<]*)",
  )
  .unwrap()
});

/// The same values in the JSON of a SAML result or a cached cookie.
static SECRET_JSON: LazyLock<Regex> = LazyLock::new(|| {
  Regex::new(
    r#"("(?:preloginCookie|portalUserauthcookie|userAuthCookie|prelogonUserAuthCookie|passwd|password|pin|token|user|username)"\s*:\s*")([^"]*)"#,
  )
  .unwrap()
});

/// openconnect logs the whole getconfig answer at debug level after this
/// line, ESP session keys included.
const GETCONFIG_DUMP: &str = "getconfig.esp response:";

pub struct Redaction {
  redact_engine: RwLock<Option<RedactEngine>>,
}

impl Default for Redaction {
  fn default() -> Self {
    Self::new()
  }
}

impl Redaction {
  pub fn new() -> Self {
    let redact_engine = RedactEngine::custom(MASK)
      .add_pattern(Pattern {
        test: Regex::new("(((25[0-5]|(2[0-4]|1\\d|[1-9]|)\\d)\\.?\\b){4})").unwrap(),
        group: 1,
      })
      // A pkcs11: URI may carry the smart-card PIN as `pin-value=`; anything
      // that echoes such a URI (libopenconnect logs it verbatim on every
      // connect) must never write the PIN to the journal (GPS-22). The value
      // ends as in `redact_pkcs11_pin`.
      .add_pattern(Pattern {
        test: Regex::new(r"pin-value=([^&\s]+)").unwrap(),
        group: 1,
      });

    Self {
      redact_engine: RwLock::new(Some(redact_engine)),
    }
  }

  pub fn add_value(&self, text: &str) -> anyhow::Result<()> {
    let mut redact_engine = self
      .redact_engine
      .write()
      .map_err(|_| anyhow::anyhow!("Failed to acquire write lock on redact engine"))?;

    *redact_engine = Some(
      redact_engine
        .take()
        .ok_or_else(|| anyhow::anyhow!("Failed to take redact engine"))?
        .add_value(text)?,
    );

    Ok(())
  }

  pub fn add_values(&self, texts: &[&str]) -> anyhow::Result<()> {
    let mut redact_engine = self
      .redact_engine
      .write()
      .map_err(|_| anyhow::anyhow!("Failed to acquire write lock on redact engine"))?;

    *redact_engine = Some(
      redact_engine
        .take()
        .ok_or_else(|| anyhow::anyhow!("Failed to take redact engine"))?
        .add_values(texts.to_vec())?,
    );

    Ok(())
  }

  pub fn redact_str(&self, text: &str) -> String {
    let text = redact_secrets(text);
    self
      .redact_engine
      .read()
      .expect("Failed to acquire read lock on redact engine")
      .as_ref()
      .expect("Failed to get redact engine")
      .redact_str(&text)
  }
}

/// Mask the sign-in cookies, the CAS token, passwords, MFA answers, PINs and
/// the user name wherever a text carries them: as form or query parameters,
/// XML elements or JSON fields, as a `pkcs11:` URI's `pin-value`, and in
/// openconnect's dump of the getconfig answer. Positional, so a short value
/// never masks the wrong part of the line. The one redaction of the logs and
/// of the failure details gpservice sends.
pub fn redact_secrets(text: &str) -> Cow<'_, str> {
  let mut text = Cow::Borrowed(text);
  if text.contains("pin-value=") {
    text = Cow::Owned(redact_pkcs11_pin(&text));
  }
  if let Some(pos) = text.find(GETCONFIG_DUMP) {
    let (head, body) = text.split_at(pos + GETCONFIG_DUMP.len());
    text = Cow::Owned(format!("{head}\n{}", redact_xml(body.trim().as_bytes())));
  }
  for (pattern, group) in [(&*SECRET_PARAM, 3), (&*SECRET_ELEMENT, 2), (&*SECRET_JSON, 2)] {
    if pattern.is_match(&text) {
      let replaced = pattern.replace_all(&text, |caps: &Captures| mask_group(caps, group));
      text = Cow::Owned(replaced.into_owned());
    }
  }
  text
}

fn mask_group(caps: &Captures, group: usize) -> String {
  let whole = caps.get(0).expect("a match has group 0");
  let value = caps.get(group).expect("the secret group always takes part");
  let start = value.start() - whole.start();
  let end = value.end() - whole.start();
  let whole = whole.as_str();
  if value.as_str().is_empty() {
    return whole.to_string();
  }
  format!("{}{MASK}{}", &whole[..start], &whole[end..])
}

const XML_REDACTED: &str = "[redacted]";
const MAX_XML_BYTES: usize = 1024 * 1024;

/// A portal or gateway response as it may be logged: the text of every element
/// that holds a cookie, token, password, key, SAML message, challenge or user
/// name replaced, and the queries of URLs dropped. Anything that is not one
/// well-formed XML document is left out whole.
pub fn redact_xml(body: &[u8]) -> String {
  if body.len() > MAX_XML_BYTES {
    return "[XML omitted: exceeds 1 MiB]".into();
  }
  let Ok(text) = std::str::from_utf8(body) else {
    return "[XML omitted: invalid UTF-8]".into();
  };
  if text.to_ascii_lowercase().contains("<!doctype") {
    return "[XML omitted: DTD]".into();
  }
  let Ok(nodes) = Element::parse_all(body) else {
    return "[XML omitted: malformed or non-XML response]".into();
  };
  let mut roots = nodes.into_iter().filter_map(|node| match node {
    XMLNode::Element(element) => Some(element),
    _ => None,
  });
  let Some(mut root) = roots.next() else {
    return "[XML omitted: no document element]".into();
  };
  if roots.next().is_some() || root.name.eq_ignore_ascii_case("html") {
    return "[XML omitted: unsupported response document]".into();
  }
  redact_element(&mut root);
  let mut output = Vec::new();
  let config = EmitterConfig::new()
    .perform_indent(true)
    .write_document_declaration(false);
  if root.write_with_config(&mut output, config).is_err() {
    return "[XML omitted: serialization failed]".into();
  }
  String::from_utf8(output).unwrap_or_else(|_| "[XML omitted: serialization failed]".into())
}

fn sensitive_name(name: &str) -> bool {
  let name: String = name
    .chars()
    .filter(char::is_ascii_alphanumeric)
    .map(|c| c.to_ascii_lowercase())
    .collect();
  if name.ends_with("label") {
    return false;
  }
  name.contains("cookie")
    || name.contains("token")
    || name.contains("password")
    || name.contains("passphrase")
    || name.contains("secret")
    || name.starts_with("ekey")
    || name.starts_with("akey")
    || matches!(
      name.as_str(),
      "argument"
        | "samlrequest"
        | "samlresponse"
        | "samlrequestid"
        | "samlusername"
        | "assertion"
        | "encryptedassertion"
        | "authnrequest"
        | "challenge"
        | "privatekey"
        | "encryptionkey"
        | "enckey"
        | "hskey"
        | "enchskey"
        | "tunnelopaque"
        | "nonce"
        | "user"
        | "username"
        | "ccusername"
        | "credential"
    )
}

fn redact_element(element: &mut Element) {
  let named_secret = matches!(element.name.as_str(), "field" | "param" | "property" | "setting")
    && ["name", "key"]
      .iter()
      .any(|name| element.attributes.get(*name).is_some_and(|value| sensitive_name(value)));
  let secret = sensitive_name(&element.name) || named_secret;
  for (name, value) in &mut element.attributes {
    if sensitive_name(name) || (secret && !(named_secret && matches!(name.as_str(), "name" | "key"))) {
      *value = XML_REDACTED.into();
    } else {
      *value = redact_url(value);
    }
  }
  if secret {
    element.children = vec![XMLNode::Text(XML_REDACTED.into())];
    return;
  }
  element
    .children
    .retain(|node| matches!(node, XMLNode::Element(_) | XMLNode::Text(_) | XMLNode::CData(_)));
  for node in &mut element.children {
    match node {
      XMLNode::Element(child) => redact_element(child),
      XMLNode::Text(value) | XMLNode::CData(value) => *value = redact_url(value),
      _ => {}
    }
  }
}

fn redact_url(value: &str) -> String {
  let Ok(mut url) = Url::parse(value) else {
    return value.into();
  };
  if !matches!(url.scheme(), "http" | "https") {
    return value.into();
  }
  if !url.username().is_empty() {
    let _ = url.set_username(XML_REDACTED);
  }
  if url.password().is_some() {
    let _ = url.set_password(Some(XML_REDACTED));
  }
  if url.query().is_some() {
    let pairs: Vec<_> = url
      .query_pairs()
      .map(|(name, _)| (name.into_owned(), XML_REDACTED))
      .collect();
    url.query_pairs_mut().clear().extend_pairs(pairs);
  }
  if url.fragment().is_some() {
    url.set_fragment(Some(XML_REDACTED));
  }
  url.to_string()
}

/// Redact a value by replacing all but the first and last character with asterisks,
/// The length of the value to be redacted must be at least 3 characters.
/// e.g. "foo" -> "f**********o"
pub fn redact_value(text: &str) -> String {
  if text.len() < 3 {
    return text.to_string();
  }

  let mut redacted = String::new();
  redacted.push_str(&text[0..1]);
  redacted.push_str(&"*".repeat(10));
  redacted.push_str(&text[text.len() - 1..]);

  redacted
}

/// Redact the PIN carried by a `pin-value=` parameter in a `pkcs11:` URI.
///
/// For strings that leave the process outside the redacting logger — error
/// messages surfaced to the GUI over D-Bus, or binaries whose logger has no
/// `Redaction` engine (gpclient, gpauth). The parameter name is kept so it
/// stays visible that a PIN was supplied; only the secret is replaced. The
/// value runs to the next `&`, which ends a query attribute, or whitespace,
/// which ends the URI in a message: a PIN may hold `;`, `?`, quotes and
/// brackets, so whatever follows it up to there goes too.
pub fn redact_pkcs11_pin(text: &str) -> String {
  const NEEDLE: &str = "pin-value=";
  let mut out = String::with_capacity(text.len());
  let mut rest = text;
  while let Some(pos) = rest.find(NEEDLE) {
    let value_start = pos + NEEDLE.len();
    out.push_str(&rest[..value_start]);
    out.push_str("[**********]");
    let tail = &rest[value_start..];
    let value_len = tail.find(|c: char| c == '&' || c.is_whitespace()).unwrap_or(tail.len());
    rest = &tail[value_len..];
  }
  out.push_str(rest);
  out
}

pub fn redact_uri(uri: &str) -> String {
  let Ok(mut url) = Url::parse(uri) else {
    return uri.to_string();
  };

  // Could be a data: URI
  if url.cannot_be_a_base() {
    if url.scheme() == "about" {
      return uri.to_string();
    }

    if url.path().len() > 15 {
      return format!(
        "{}:{}{}",
        url.scheme(),
        &url.path()[0..10],
        redact_value(&url.path()[10..])
      );
    }

    return format!("{}:{}", url.scheme(), redact_value(url.path()));
  }

  let host = url.host_str().unwrap_or_default();
  if url.set_host(Some(&redact_value(host))).is_err() {
    let redacted_query = redact_query(url.query())
      .as_deref()
      .map(|query| format!("?{}", query))
      .unwrap_or_default();

    return format!("{}://[**********]{}{}", url.scheme(), url.path(), redacted_query);
  }

  let redacted_query = redact_query(url.query());
  url.set_query(redacted_query.as_deref());
  url.to_string()
}

fn redact_query(query: Option<&str>) -> Option<String> {
  let query = query?;

  let query_pairs = form_urlencoded::parse(query.as_bytes());
  let mut redacted_pairs = query_pairs.map(|(key, value)| (key, redact_value(&value)));

  let query = form_urlencoded::Serializer::new(String::new())
    .extend_pairs(redacted_pairs.by_ref())
    .finish();

  Some(query)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn it_should_not_redact_value() {
    let text = "fo";

    assert_eq!(redact_value(text), "fo");
  }

  #[test]
  fn it_should_redact_value() {
    let text = "foo";

    assert_eq!(redact_value(text), "f**********o");
  }

  #[test]
  fn it_should_redact_dynamic_value() {
    let redaction = Redaction::new();

    redaction.add_value("foo").unwrap();

    assert_eq!(redaction.redact_str("hello, foo, bar"), "hello, [**********], bar");
  }

  #[test]
  fn it_should_redact_dynamic_values() {
    let redaction = Redaction::new();

    redaction.add_values(&["foo", "bar"]).unwrap();

    assert_eq!(
      redaction.redact_str("hello, foo, bar"),
      "hello, [**********], [**********]"
    );
  }

  #[test]
  fn it_should_redact_pin_value_via_engine() {
    let redaction = Redaction::new();

    // The exact shape libopenconnect logs on every connect (openssl.c/gnutls.c).
    let line = "Using client certificate 'pkcs11:token=PIV;id=%03?pin-value=123456'";
    let redacted = redaction.redact_str(line);
    assert!(!redacted.contains("123456"), "PIN leaked: {redacted}");
    assert!(redacted.ends_with("pin-value=[**********]"), "{redacted}");
  }

  /// PINs a token accepts, which the URI carries unencoded.
  const PINS_WITH_DELIMITERS: &[&str] = &["12;34", "ab?cd", "x'y\"z", "a)b(c", "1%3B2"];

  #[test]
  fn pins_with_delimiters_are_redacted_whole() {
    let redaction = Redaction::new();
    for pin in PINS_WITH_DELIMITERS {
      let line = format!("Using client certificate 'pkcs11:id=%03?pin-value={pin}' (slot 1)");
      for redacted in [redaction.redact_str(&line), redact_pkcs11_pin(&line)] {
        assert_eq!(
          redacted, "Using client certificate 'pkcs11:id=%03?pin-value=[**********] (slot 1)",
          "{pin}"
        );
      }
    }
    assert_eq!(
      redact_pkcs11_pin("pkcs11:id=%03?pin-value=12;34&module-name=opensc"),
      "pkcs11:id=%03?pin-value=[**********]&module-name=opensc"
    );
  }

  #[test]
  fn it_should_redact_pkcs11_pin() {
    // Value runs to the end of the string.
    assert_eq!(
      redact_pkcs11_pin("Setting client certificate: pkcs11:id=%03?pin-value=123456"),
      "Setting client certificate: pkcs11:id=%03?pin-value=[**********]"
    );
    // Value terminated by a following query parameter.
    assert_eq!(
      redact_pkcs11_pin("pkcs11:token=PIV?pin-value=9876&module-name=opensc"),
      "pkcs11:token=PIV?pin-value=[**********]&module-name=opensc"
    );
    // Multiple occurrences.
    assert_eq!(
      redact_pkcs11_pin("a pin-value=1 b pin-value=2"),
      "a pin-value=[**********] b pin-value=[**********]"
    );
    // No PIN present: unchanged.
    assert_eq!(redact_pkcs11_pin("pkcs11:token=PIV;id=%03"), "pkcs11:token=PIV;id=%03");
    // The redacted output never contains the secret.
    let redacted = redact_pkcs11_pin("error for pkcs11:id=%03?pin-value=s3cr3t: no certificate");
    assert!(!redacted.contains("s3cr3t"));
  }

  #[test]
  fn it_should_redact_uri() {
    let uri = "https://foo.bar";
    assert_eq!(redact_uri(uri), "https://f**********r/");

    let uri = "https://foo.bar/";
    assert_eq!(redact_uri(uri), "https://f**********r/");

    let uri = "https://foo.bar/baz";
    assert_eq!(redact_uri(uri), "https://f**********r/baz");

    let uri = "https://foo.bar/baz?qux=quux";
    assert_eq!(redact_uri(uri), "https://f**********r/baz?qux=q**********x");
  }

  #[test]
  fn it_should_redact_data_uri() {
    let uri = "data:text/plain;a";
    assert_eq!(redact_uri(uri), "data:t**********a");

    let uri = "data:text/plain;base64,SGVsbG8sIFdvcmxkIQ==";
    assert_eq!(redact_uri(uri), "data:text/plain;**********=");

    let uri = "about:blank";
    assert_eq!(redact_uri(uri), "about:blank");
  }

  #[test]
  fn it_should_redact_ipv6() {
    let uri = "https://[2001:db8::1]:8080";
    assert_eq!(redact_uri(uri), "https://[**********]/");

    let uri = "https://[2001:db8::1]:8080/";
    assert_eq!(redact_uri(uri), "https://[**********]/");

    let uri = "https://[2001:db8::1]:8080/baz";
    assert_eq!(redact_uri(uri), "https://[**********]/baz");

    let uri = "https://[2001:db8::1]:8080/baz?qux=quux";
    assert_eq!(redact_uri(uri), "https://[**********]/baz?qux=q**********x");
  }

  #[test]
  fn sign_in_parameters_are_masked_where_they_stand() {
    let line = "POST body: user=al&passwd=x&prelogin-cookie=PC&portal-userauthcookie=empty&token=CAS1 \
      Cookie: authcookie=AC; portal-prelogonuserauthcookie=PP";
    assert_eq!(
      redact_secrets(line),
      "POST body: user=[**********]&passwd=[**********]&prelogin-cookie=[**********]&portal-userauthcookie=[**********]\
&token=[**********] Cookie: authcookie=[**********]; portal-prelogonuserauthcookie=[**********]"
    );

    let short = "https://gw.example.test/ssl-vpn/login.esp?user=a&clientos=a";
    assert_eq!(
      redact_secrets(short),
      "https://gw.example.test/ssl-vpn/login.esp?user=[**********]&clientos=a"
    );
  }

  #[test]
  fn passwords_mfa_answers_pins_and_quoted_values_are_masked() {
    let canaries = ["cookie-ABCDEF", "hunter2-pw", "S3cr3t-PIN-4711", "alice"];
    for line in [
      "{\"passwd\":\"hunter2-pw\",\"user\":\"alice\"}",
      "pkcs11:id=%01?pin-value=S3cr3t-PIN-4711 refused",
      "password='hunter2-pw' inputStr=cookie-ABCDEF",
      "passwd=\"hunter2-pw S3cr3t-PIN-4711\" refused",
      "{\"password\":\"hunter2-pw S3cr3t-PIN-4711\"}",
      "<password>hunter2-pw</password> user=\"alice\"",
    ] {
      let redacted = redact_secrets(line);
      for canary in canaries {
        assert!(!redacted.contains(canary), "{redacted}");
      }
      assert_eq!(redact_secrets(&redacted), redacted, "masking twice changes nothing");
    }
  }

  #[test]
  fn names_that_only_end_in_a_secret_name_are_kept() {
    for line in [
      "clientgpversion=6.3.0&user-agent=PAN",
      "Using client certificate 'pkcs11:token=PIV;id=%03'",
      "pkcs11:id=%03;token=PIV",
      "csrf_token=1&x-user=2",
      "user=",
    ] {
      assert_eq!(redact_secrets(line), line);
    }
  }

  #[test]
  fn xml_and_json_secrets_are_masked() {
    let xml = "<prelogin-response><saml-username><![CDATA[alice@corp]]></saml-username>\
      <prelogin-cookie>PC</prelogin-cookie><region>NL</region></prelogin-response>";
    assert_eq!(
      redact_secrets(xml),
      "<prelogin-response><saml-username>[**********]</saml-username>\
      <prelogin-cookie>[**********]</prelogin-cookie><region>NL</region></prelogin-response>"
    );

    let json = r#"{"username": "alice", "preloginCookie":"PC", "token":"", "server":"vpn"}"#;
    assert_eq!(
      redact_secrets(json),
      r#"{"username": "[**********]", "preloginCookie":"[**********]", "token":"", "server":"vpn"}"#
    );
  }

  #[test]
  fn the_getconfig_dump_is_redacted_as_xml() {
    let line = "GlobalProtect getconfig.esp response:\n<response><user>alice</user>\
      <ip-address>10.0.0.5</ip-address><ekey-v2>0011</ekey-v2></response>";
    let redacted = redact_secrets(line);
    assert!(redacted.starts_with("GlobalProtect getconfig.esp response:\n<response>"));
    assert!(!redacted.contains("alice") && !redacted.contains("0011"), "{redacted}");
    assert!(redacted.contains("<ip-address>10.0.0.5</ip-address>"), "{redacted}");

    let redaction = Redaction::new();
    assert!(!redaction.redact_str(line).contains("10.0.0.5"));
  }

  #[test]
  fn redact_xml_masks_secret_elements_attributes_and_url_queries() {
    let body = br#"<?xml version="1.0"?>
<policy>
  <portal-userauthcookie>PUC</portal-userauthcookie>
  <saml-request>SR</saml-request>
  <username-label>User</username-label>
  <param name="clientcert-passphrase">hunter2</param>
  <gateway url="https://u:p@gw.example.test/a?portal=1&amp;tok=2#f" token="T">GW</gateway>
  <!-- note -->
</policy>"#;
    let redacted = redact_xml(body);
    for secret in [
      "PUC", "hunter2", ">T<", "\"T\"", "u:p", "portal=1", "tok=2", "#f", "note",
    ] {
      assert!(!redacted.contains(secret), "{secret} in {redacted}");
    }
    for kept in [
      "<username-label>User</username-label>",
      "name=\"clientcert-passphrase\"",
      ">GW<",
      "portal=",
    ] {
      assert!(redacted.contains(kept), "{kept} missing in {redacted}");
    }
  }

  #[test]
  fn redact_xml_leaves_out_what_is_not_one_xml_document() {
    for (body, reason) in [
      ("<!DOCTYPE x [<!ENTITY e \"v\">]><x>&e;</x>", "DTD"),
      ("<a><b></a>", "malformed"),
      ("<html><body>Sign in</body></html>", "unsupported"),
      ("<a/><b/>", ""),
      ("plain text", ""),
    ] {
      let redacted = redact_xml(body.as_bytes());
      assert!(
        redacted.starts_with("[XML omitted: ") && redacted.contains(reason),
        "{redacted}"
      );
    }
    assert_eq!(redact_xml(b"\xff\xfe<a/>"), "[XML omitted: invalid UTF-8]");
    assert_eq!(
      redact_xml(&vec![b' '; MAX_XML_BYTES + 1]),
      "[XML omitted: exceeds 1 MiB]"
    );
  }
}
