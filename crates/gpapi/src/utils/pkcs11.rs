//! PKCS#11 (smart-card / YubiKey PIV) client-certificate support for the
//! portal/gateway prelogin mTLS.
//!
//! reqwest's native-tls `Identity` can't carry a PKCS#11 key (the private key is
//! non-extractable). So for `pkcs11:` client certs we build a rustls
//! `ClientConfig` whose client-cert resolver signs on the token via `cryptoki`,
//! and feed it to reqwest via `ClientBuilder::use_preconfigured_tls`.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

use anyhow::{Context, Result, anyhow, bail};
use cryptoki::{
  context::{CInitializeArgs, Pkcs11},
  error::{Error as Pkcs11Error, RvError},
  mechanism::{
    Mechanism, MechanismType,
    rsa::{PkcsMgfType, PkcsPssParams},
  },
  object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle},
  session::{Session, UserType},
  slot::TokenInfo,
  types::AuthPin,
};
use log::{debug, info, warn};

use super::redact::redact_pkcs11_pin;
use rustls::{
  ClientConfig, DigitallySignedStruct, RootCertStore, SignatureAlgorithm, SignatureScheme,
  client::{
    ResolvesClientCert,
    danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
  },
  pki_types::{CertificateDer, ServerName, UnixTime},
  sign::{CertifiedKey, Signer, SigningKey},
};

/// Library directories searched for a PKCS#11 module, across common distros
/// (Fedora/openSUSE multilib, Debian/Ubuntu/Arch multiarch, Alpine, /usr/local).
const MODULE_DIRS: &[&str] = &[
  "/usr/lib64/pkcs11",
  "/usr/lib/pkcs11",
  "/usr/lib/x86_64-linux-gnu/pkcs11",
  "/usr/lib/aarch64-linux-gnu/pkcs11",
  "/usr/lib64",
  "/usr/lib",
  "/usr/lib/x86_64-linux-gnu",
  "/usr/lib/aarch64-linux-gnu",
  "/usr/local/lib",
];

/// Module filenames in preference order. Concrete token modules come first —
/// each exposes exactly one real, loginable token. p11-kit-proxy is the last
/// resort: it aggregates *every* registered token including the system trust
/// store, whose tokens can't satisfy a client-cert login and would derail slot
/// selection when the URI carries no `token=`. Overridable via `GP_PKCS11_MODULE`.
const MODULE_NAMES: &[&str] = &[
  "opensc-pkcs11.so", // PIV smart cards incl. YubiKey
  "libykcs11.so.2",   // YubiKey native PIV
  "libykcs11.so",
  "libsofthsm2.so",   // SoftHSM test tokens
  "p11-kit-proxy.so", // aggregate, last resort
];

pub fn is_pkcs11_uri(s: &str) -> bool {
  s.trim_start().starts_with("pkcs11:")
}

#[derive(Default, Debug)]
struct Pkcs11Uri {
  token: Option<String>,
  object: Option<String>,
  id: Option<Vec<u8>>,
  pin: Option<String>,
}

fn pct_decode_str(s: &str) -> String {
  String::from_utf8_lossy(&pct_decode_bytes(s)).into_owned()
}

fn pct_decode_bytes(s: &str) -> Vec<u8> {
  let hex = |b: u8| (b as char).to_digit(16);
  let bytes = s.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%'
      && i + 2 < bytes.len()
      && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
    {
      out.push((hi * 16 + lo) as u8);
      i += 3;
      continue;
    }
    out.push(bytes[i]);
    i += 1;
  }
  out
}

/// Where an attribute sits in a `pkcs11:` URI: before the first `?` or after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pkcs11Component {
  Path,
  Query,
}

/// The name of every attribute in a `pkcs11:` URI with the component it is
/// in, percent-decoded, lower-cased and without whitespace. Splits as p11-kit
/// and [`parse_pkcs11_uri`] do: the path, up to the first `?`, on `;` only,
/// and the query on `&` only, so a `;` or `?` in a query value (a PIN) and an
/// `&` in a path value are data.
pub fn pkcs11_attribute_names(uri: &str) -> Vec<(Pkcs11Component, String)> {
  let body = uri.trim_start().strip_prefix("pkcs11:").unwrap_or_default();
  let (path, query) = body.split_once('?').unwrap_or((body, ""));
  let names = |part: &str, separator, component| {
    part
      .split(separator)
      .map(|attr| attr.split_once('=').map_or(attr, |(name, _)| name))
      .map(|name| {
        pct_decode_str(name)
          .chars()
          .filter(|c| !c.is_whitespace())
          .collect::<String>()
          .to_ascii_lowercase()
      })
      .filter(|name| !name.is_empty())
      .map(move |name| (component, name))
      .collect::<Vec<_>>()
  };
  [
    names(path, ';', Pkcs11Component::Path),
    names(query, '&', Pkcs11Component::Query),
  ]
  .concat()
}

fn parse_pkcs11_uri(uri: &str) -> Result<Pkcs11Uri> {
  let body = uri
    .trim_start()
    .strip_prefix("pkcs11:")
    .ok_or_else(|| anyhow!("not a pkcs11 URI: {}", redact_pkcs11_pin(uri)))?;
  let (path_part, query_part) = match body.split_once('?') {
    Some((p, q)) => (p, Some(q)),
    None => (body, None),
  };
  let mut out = Pkcs11Uri::default();
  for kv in path_part.split(';') {
    if let Some((k, v)) = kv.split_once('=') {
      match k {
        "token" => out.token = Some(pct_decode_str(v)),
        "object" => out.object = Some(pct_decode_str(v)),
        "id" => out.id = Some(pct_decode_bytes(v)),
        _ => {}
      }
    }
  }
  if let Some(q) = query_part {
    for kv in q.split('&') {
      if let Some((k, v)) = kv.split_once('=')
        && k == "pin-value"
      {
        out.pin = Some(pct_decode_str(v));
      }
    }
  }
  Ok(out)
}

/// Locate a `name` (or any of `names`) under the known module directories.
fn find_module_file(names: &[&str]) -> Option<String> {
  for name in names {
    for dir in MODULE_DIRS {
      let p = std::path::Path::new(dir).join(name);
      if p.exists() {
        return Some(p.to_string_lossy().into_owned());
      }
    }
  }
  None
}

/// Resolve the PKCS#11 module: explicit `GP_PKCS11_MODULE` wins (an absolute
/// path is used as-is, a bare filename is resolved against the search dirs),
/// otherwise auto-detect a known module.
fn module_path() -> Result<String> {
  if let Ok(m) = std::env::var("GP_PKCS11_MODULE") {
    if m.is_empty() {
      // fall through to auto-detection
    } else if m.contains('/') {
      return Ok(m);
    } else if let Some(p) = find_module_file(&[m.as_str()]) {
      return Ok(p);
    } else {
      // Not found under the search dirs; hand the bare name to the loader so a
      // library on the linker search path still works.
      return Ok(m);
    }
  }
  find_module_file(MODULE_NAMES).ok_or_else(|| {
    anyhow!(
      "no PKCS#11 module found; install opensc (provides opensc-pkcs11.so) or set \
       GP_PKCS11_MODULE to your module path (e.g. libsofthsm2.so)"
    )
  })
}

/// Is the token addressed by `cert_uri` currently present in a reader?
///
/// Used to classify an abnormal disconnect: if a smart-card connection dropped
/// and the token is no longer there, the card was pulled (GPS-2). Best-effort —
/// any failure to load the module or read slots is reported as "not present",
/// since a token we can't see can't sustain the tunnel anyway. Never logs the
/// URI (it may carry a `pin-value=`).
pub fn token_present(cert_uri: &str) -> bool {
  if !is_pkcs11_uri(cert_uri) {
    return false;
  }
  let Ok(parsed) = parse_pkcs11_uri(cert_uri) else {
    return false;
  };
  let Ok(pkcs11) = pkcs11_context() else {
    return false;
  };
  let Ok(slots) = pkcs11.get_slots_with_token() else {
    return false;
  };
  match parsed.token.as_deref() {
    // A specific token was named: it must be present by that label.
    Some(label) => slots
      .into_iter()
      .any(|s| matches!(pkcs11.get_token_info(s), Ok(info) if info.label().trim() == label)),
    // No label in the URI: any token in any reader satisfies it.
    None => !slots.is_empty(),
  }
}

/// rustls signing key backed by a PKCS#11 private key handle.
struct Pkcs11Key {
  session: Arc<Mutex<Session>>,
  handle: ObjectHandle,
  algorithm: SignatureAlgorithm,
}

impl std::fmt::Debug for Pkcs11Key {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "Pkcs11Key({:?})", self.algorithm)
  }
}

#[derive(Debug)]
struct Pkcs11Signer {
  session: Arc<Mutex<Session>>,
  handle: ObjectHandle,
  scheme: SignatureScheme,
}

impl SigningKey for Pkcs11Key {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    let preferred = match self.algorithm {
      SignatureAlgorithm::RSA => vec![SignatureScheme::RSA_PSS_SHA256, SignatureScheme::RSA_PKCS1_SHA256],
      SignatureAlgorithm::ECDSA => vec![SignatureScheme::ECDSA_NISTP256_SHA256],
      _ => vec![],
    };
    let scheme = preferred.into_iter().find(|s| offered.contains(s))?;
    Some(Box::new(Pkcs11Signer {
      session: Arc::clone(&self.session),
      handle: self.handle,
      scheme,
    }))
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    self.algorithm
  }
}

impl Signer for Pkcs11Signer {
  fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
    let mechanism = match self.scheme {
      SignatureScheme::RSA_PKCS1_SHA256 => Mechanism::Sha256RsaPkcs,
      SignatureScheme::RSA_PSS_SHA256 => Mechanism::Sha256RsaPkcsPss(PkcsPssParams {
        hash_alg: MechanismType::SHA256,
        mgf: PkcsMgfType::MGF1_SHA256,
        s_len: 32.into(),
      }),
      SignatureScheme::ECDSA_NISTP256_SHA256 => Mechanism::EcdsaSha256,
      other => {
        return Err(rustls::Error::General(format!(
          "unsupported signature scheme {other:?}"
        )));
      }
    };
    let session = self
      .session
      .lock()
      .map_err(|_| rustls::Error::General("pkcs11 session lock poisoned".into()))?;
    session
      .sign(&mechanism, self.handle, message)
      .map_err(|e| rustls::Error::General(format!("pkcs11 sign failed: {e}")))
  }

  fn scheme(&self) -> SignatureScheme {
    self.scheme
  }
}

#[derive(Debug)]
struct StaticClientCertResolver {
  certified: Arc<CertifiedKey>,
}

impl ResolvesClientCert for StaticClientCertResolver {
  fn resolve(&self, _root_hint_subjects: &[&[u8]], _sigschemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
    Some(Arc::clone(&self.certified))
  }

  fn has_certs(&self) -> bool {
    true
  }
}

/// Server cert verifier that accepts everything (used when `ignore_tls_errors`).
#[derive(Debug)]
struct NoVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerifier {
  fn verify_server_cert(
    &self,
    _end_entity: &CertificateDer<'_>,
    _intermediates: &[CertificateDer<'_>],
    _server_name: &ServerName<'_>,
    _ocsp_response: &[u8],
    _now: UnixTime,
  ) -> Result<ServerCertVerified, rustls::Error> {
    Ok(ServerCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, rustls::Error> {
    rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.0.signature_verification_algorithms.supported_schemes()
  }
}

/// A **process-global** cryptoki context, initialised once and never finalised.
///
/// gpservice is long-lived and, since the auth handoff, runs prelogin (via
/// cryptoki) repeatedly — while the openconnect tunnel drives the *same* token
/// module via GnuTLS. `C_Initialize`/`C_Finalize` are process-global per
/// module, so a per-call cryptoki context would call `C_Finalize` on drop and
/// tear the module out from under GnuTLS (→ "the requested data were not
/// available" on the next connect). Keeping one context alive for the whole
/// process means cryptoki never finalises the module; each prelogin just opens
/// and closes its own session on it. GnuTLS's own re-init on the tunnel side is
/// then always against a live module.
fn pkcs11_context() -> Result<&'static Pkcs11> {
  static CTX: OnceLock<std::result::Result<Pkcs11, String>> = OnceLock::new();
  match CTX.get_or_init(init_pkcs11_context) {
    Ok(pkcs11) => Ok(pkcs11),
    Err(e) => bail!("{e}"),
  }
}

/// Build the process-global cryptoki context, retrying once with a fresh
/// `C_Initialize` if the module comes up seeing no token.
///
/// opensc (and most PKCS#11 modules) scan readers at `C_Initialize` and cache
/// that list. If the reader is momentarily contended at first init — GNOME's
/// gsd-smartcard, another pcscd client, or the card still settling — the module
/// initialises with an empty slot list. Because this context is then cached for
/// the whole gpservice lifetime, every later prelogin fails with
/// "no PKCS#11 token matching …" even though the card is plainly there (GPS-15).
/// Re-scanning readers needs a real `C_Finalize`+`C_Initialize`; that is only
/// safe when *we* own the init (no GnuTLS tunnel is driving the same module),
/// so we skip the re-scan when the module was already initialised by someone
/// else. This runs inside `OnceLock::get_or_init`, before the context is cached
/// and before any tunnel exists, so the finalise never tears the module out
/// from under GnuTLS.
fn init_pkcs11_context() -> std::result::Result<Pkcs11, String> {
  let (pkcs11, we_initialized) = build_pkcs11_context()?;
  // Only our own fresh init can be safely finalised and re-scanned.
  if !we_initialized {
    return Ok(pkcs11);
  }
  let empty = pkcs11.get_slots_with_token().map(|s| s.is_empty()).unwrap_or(true);
  if !empty {
    return Ok(pkcs11);
  }
  warn!("PKCS#11 module saw no token at first init (reader busy?); finalising and re-scanning");
  drop(pkcs11); // C_Finalize
  let (pkcs11, _) = build_pkcs11_context()?; // fresh C_Initialize → re-scan readers
  Ok(pkcs11)
}

/// Load and initialise the module. Returns whether *this* call performed the
/// `C_Initialize` (`true`) or found it already initialised by GnuTLS/openconnect
/// (`false`) — the caller uses that to decide whether a re-scan is safe.
fn build_pkcs11_context() -> std::result::Result<(Pkcs11, bool), String> {
  let module = module_path().map_err(|e| e.to_string())?;
  info!("Loading PKCS#11 module: {module}");
  let pkcs11 = Pkcs11::new(&module).map_err(|e| format!("failed to load PKCS#11 module: {e}"))?;
  let we_initialized = match pkcs11.initialize(CInitializeArgs::OsThreads) {
    Ok(()) => true,
    // GnuTLS/openconnect may have initialised the same module already.
    Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::CryptokiAlreadyInitialized, _)) => {
      info!("PKCS#11 module already initialised in this process; reusing it");
      false
    }
    Err(e) => return Err(format!("PKCS#11 initialize failed: {e}")),
  };
  Ok((pkcs11, we_initialized))
}

/// A token as its info names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TokenId([String; 4]);

impl TokenId {
  fn of(info: &TokenInfo) -> Self {
    Self(
      [info.manufacturer_id(), info.model(), info.serial_number(), info.label()].map(|field| field.trim().to_string()),
    )
  }
}

/// The token logins this process made, each as a digest of the user it was
/// made for and its PIN, under a key of this process. A token keeps one
/// login for the whole process, which every session shares, the tunnel's
/// GnuTLS ones included, so a login counts again only for the user and PIN
/// that made it.
struct Logins {
  key: [u8; 32],
  made: HashMap<TokenId, [u8; 32]>,
}

static LOGINS: LazyLock<Mutex<Logins>> = LazyLock::new(|| Mutex::new(Logins::new()));

impl Logins {
  fn new() -> Self {
    let mut key = [0; 32];
    openssl::rand::rand_bytes(&mut key).expect("OpenSSL's random generator failed");
    Self {
      key,
      made: HashMap::new(),
    }
  }

  fn digest(&self, user: u32, pin: &str) -> [u8; 32] {
    let mut sha = openssl::sha::Sha256::new();
    sha.update(&self.key);
    sha.update(&user.to_be_bytes());
    sha.update(pin.as_bytes());
    sha.finish()
  }
}

/// Log in to `token` for `user` with `pin` through `c_login`. A login the
/// token already has (CKR_USER_ALREADY_LOGGED_IN, e.g. the portal config
/// fetch after the prelogin) counts only if this process made it for the
/// same user with the same PIN. Logins are made one at a time, so the one
/// that made a login records it before another can find it.
fn login(
  logins: &Mutex<Logins>,
  token: &TokenId,
  user: u32,
  pin: &str,
  c_login: impl FnOnce() -> cryptoki::error::Result<()>,
) -> Result<()> {
  let mut logins = logins.lock().unwrap();
  let digest = logins.digest(user, pin);
  match c_login() {
    Ok(()) => {
      logins.made.insert(token.clone(), digest);
      Ok(())
    }
    Err(Pkcs11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {
      let ours = logins
        .made
        .get(token)
        .is_some_and(|made| openssl::memcmp::eq(made, &digest));
      if !ours {
        bail!(
          "the PKCS#11 token is already unlocked for another user or with another PIN; \
           try again once that connection or sign-in has ended"
        );
      }
      debug!("PKCS#11 token already logged in for this user and PIN; reusing that login");
      Ok(())
    }
    Err(e) => Err(e).context("PKCS#11 login failed"),
  }
}

/// Build a rustls `ClientConfig` that authenticates with a PKCS#11 client cert.
/// `cert_uri` / `key_uri` are `pkcs11:` URIs; `pin` overrides any `pin-value`.
/// The token login is made for `user` (see [`login`]).
pub fn create_pkcs11_client_config(
  cert_uri: &str,
  key_uri: Option<&str>,
  pin: Option<&str>,
  user: u32,
  ignore_tls_errors: bool,
) -> Result<ClientConfig> {
  let cert_u = parse_pkcs11_uri(cert_uri)?;
  let key_u = match key_uri {
    Some(k) => parse_pkcs11_uri(k)?,
    None => parse_pkcs11_uri(cert_uri)?,
  };
  let pin = pin
    .map(|p| p.to_string())
    .or(cert_u.pin.clone())
    .or(key_u.pin.clone())
    .ok_or_else(|| anyhow!("a PIN is required for the PKCS#11 token (pass it via --cert-pin, or the identity's PIN field in the GUI — avoid pin-value=… in the URI, it can end up in logs)"))?;

  let pkcs11 = pkcs11_context()?;

  // Pick the slot whose token label matches the URI (or the first with a token).
  let slots = pkcs11.get_slots_with_token().context("no PKCS#11 token slots")?;
  let want_token = cert_u.token.as_deref().or(key_u.token.as_deref());
  let slot = slots
    .into_iter()
    .find(|s| match (want_token, pkcs11.get_token_info(*s)) {
      (Some(label), Ok(info)) => info.label().trim() == label,
      (None, Ok(_)) => true,
      _ => false,
    })
    .ok_or_else(|| anyhow!("no PKCS#11 token matching {:?}", want_token))?;

  let token = TokenId::of(
    &pkcs11
      .get_token_info(slot)
      .context("failed to read the PKCS#11 token info")?,
  );
  let session = pkcs11.open_ro_session(slot).context("failed to open PKCS#11 session")?;
  login(&LOGINS, &token, user, &pin, || {
    session.login(UserType::User, Some(&AuthPin::new(pin.clone())))
  })?;

  // Find the client certificate and read its DER value.
  let mut cert_template = vec![Attribute::Class(ObjectClass::CERTIFICATE)];
  if let Some(id) = &cert_u.id {
    cert_template.push(Attribute::Id(id.clone()));
  }
  if let Some(obj) = &cert_u.object {
    cert_template.push(Attribute::Label(obj.as_bytes().to_vec()));
  }
  let cert_handle = *session
    .find_objects(&cert_template)
    .context("failed to search for certificate")?
    .first()
    .ok_or_else(|| anyhow!("no certificate found on token for {}", redact_pkcs11_pin(cert_uri)))?;
  let cert_der = session
    .get_attributes(cert_handle, &[AttributeType::Value])?
    .into_iter()
    .find_map(|a| match a {
      Attribute::Value(v) => Some(v),
      _ => None,
    })
    .ok_or_else(|| anyhow!("certificate object has no value"))?;

  // Find the private key + its key type.
  let mut key_template = vec![Attribute::Class(ObjectClass::PRIVATE_KEY)];
  if let Some(id) = &key_u.id {
    key_template.push(Attribute::Id(id.clone()));
  }
  if let Some(obj) = &key_u.object {
    key_template.push(Attribute::Label(obj.as_bytes().to_vec()));
  }
  let key_handle = *session
    .find_objects(&key_template)
    .context("failed to search for private key")?
    .first()
    .ok_or_else(|| anyhow!("no private key found on token"))?;
  let key_type = session
    .get_attributes(key_handle, &[AttributeType::KeyType])?
    .into_iter()
    .find_map(|a| match a {
      Attribute::KeyType(kt) => Some(kt),
      _ => None,
    })
    .ok_or_else(|| anyhow!("private key has no key type"))?;
  let algorithm = match key_type {
    KeyType::RSA => SignatureAlgorithm::RSA,
    KeyType::EC => SignatureAlgorithm::ECDSA,
    other => bail!("unsupported PKCS#11 key type: {other:?}"),
  };

  let session = Arc::new(Mutex::new(session));
  let signing_key: Arc<dyn SigningKey> = Arc::new(Pkcs11Key {
    session,
    handle: key_handle,
    algorithm,
  });
  let certified = Arc::new(CertifiedKey::new(vec![CertificateDer::from(cert_der)], signing_key));
  build_client_config(certified, ignore_tls_errors)
}

/// Build a rustls `ClientConfig` presenting `certified` as the client cert.
/// Shared by the PKCS#11 and the Windows-exec signers.
pub(crate) fn build_client_config(certified: Arc<CertifiedKey>, ignore_tls_errors: bool) -> Result<ClientConfig> {
  let resolver = Arc::new(StaticClientCertResolver { certified });

  let provider = Arc::new(rustls::crypto::ring::default_provider());
  let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
    .with_safe_default_protocol_versions()
    .context("rustls protocol versions")?;

  let config = if ignore_tls_errors {
    warn!("Ignoring TLS errors for the mTLS prelogin connection");
    builder
      .dangerous()
      .with_custom_certificate_verifier(Arc::new(NoVerifier(provider)))
      .with_client_cert_resolver(resolver)
  } else {
    let mut roots = RootCertStore::empty();
    for c in rustls_native_certs::load_native_certs().certs {
      let _ = roots.add(c);
    }
    builder
      .with_root_certificates(roots)
      .with_client_cert_resolver(resolver)
  };

  Ok(config)
}

#[cfg(test)]
mod tests {
  use cryptoki::context::Function;

  use super::*;

  fn token(serial: &str) -> TokenId {
    TokenId([
      "piv_II".to_string(),
      "PKCS#15".to_string(),
      serial.to_string(),
      "PIV".to_string(),
    ])
  }

  fn already_logged_in() -> cryptoki::error::Result<()> {
    Err(Pkcs11Error::Pkcs11(RvError::UserAlreadyLoggedIn, Function::Login))
  }

  #[test]
  fn a_login_the_token_already_has_counts_only_for_its_user_and_pin() {
    let logins = Mutex::new(Logins::new());
    let (card, other_card) = (token("01"), token("02"));
    let reuse = |token: &TokenId, user, pin| login(&logins, token, user, pin, already_logged_in);

    assert!(reuse(&card, 1000, "123456").is_err(), "a login this process never made");
    login(&logins, &card, 1000, "123456", || Ok(())).unwrap();
    assert!(reuse(&card, 1000, "123456").is_ok());
    assert!(reuse(&card, 1000, "000000").is_err(), "a wrong PIN");
    assert!(reuse(&card, 1001, "123456").is_err(), "another user");
    assert!(reuse(&other_card, 1000, "123456").is_err(), "another token");

    let refused = || Err(Pkcs11Error::Pkcs11(RvError::PinIncorrect, Function::Login));
    assert!(login(&logins, &card, 1001, "000000", refused).is_err());
    assert!(
      reuse(&card, 1000, "123456").is_ok(),
      "a failed login replaced the record"
    );
    login(&logins, &card, 1001, "123456", || Ok(())).unwrap();
    assert!(reuse(&card, 1000, "123456").is_err(), "the record kept an earlier user");
  }

  #[test]
  fn pct_decode_survives_non_ascii_after_percent() {
    assert_eq!(pct_decode_bytes("%41%a\u{e9}"), b"A%a\xc3\xa9".to_vec());
  }

  fn assert_names(uri: &str, expected: &[(Pkcs11Component, &str)]) {
    let expected: Vec<_> = expected.iter().map(|&(at, name)| (at, name.to_string())).collect();
    assert_eq!(pkcs11_attribute_names(uri), expected);
  }

  #[test]
  fn attribute_names_cover_path_and_query() {
    use Pkcs11Component::{Path, Query};
    assert_names(
      "pkcs11:manufacturer=piv_II;id=%03;type=cert?pin-value=1234&module-path=/x.so",
      &[
        (Path, "manufacturer"),
        (Path, "id"),
        (Path, "type"),
        (Query, "pin-value"),
        (Query, "module-path"),
      ],
    );
  }

  #[test]
  fn attribute_names_are_normalised() {
    use Pkcs11Component::{Path, Query};
    assert_names(
      "pkcs11:ID=%01; Type =cert?Module-Name=a& module%2dpath =b",
      &[
        (Path, "id"),
        (Path, "type"),
        (Query, "module-name"),
        (Query, "module-path"),
      ],
    );
  }

  #[test]
  fn attribute_names_split_like_p11_kit() {
    use Pkcs11Component::{Path, Query};
    for pin in ["12;34", "ab?cd", "12;module-path=/x.so", "a?pinfile=/y;type=cert"] {
      let uri = format!("pkcs11:manufacturer=piv_II;id=%03;type=cert?pin-value={pin}");
      assert_names(
        &uri,
        &[
          (Path, "manufacturer"),
          (Path, "id"),
          (Path, "type"),
          (Query, "pin-value"),
        ],
      );
      assert_eq!(parse_pkcs11_uri(&uri).unwrap().pin.as_deref(), Some(pin));
    }
    assert_names("pkcs11:token=R&D;id=%01&PinFile=/x", &[(Path, "token"), (Path, "id")]);
    assert_eq!(
      parse_pkcs11_uri("pkcs11:token=R&D;id=%01").unwrap().token.as_deref(),
      Some("R&D")
    );
  }
}
