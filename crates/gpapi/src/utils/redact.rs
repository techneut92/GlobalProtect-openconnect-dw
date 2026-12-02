use std::sync::RwLock;

use redact_engine::{Pattern, Redaction as RedactEngine};
use regex::Regex;
use url::{Url, form_urlencoded};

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
    let redact_engine = RedactEngine::custom("[**********]")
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
    self
      .redact_engine
      .read()
      .expect("Failed to acquire read lock on redact engine")
      .as_ref()
      .expect("Failed to get redact engine")
      .redact_str(text)
  }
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
}
