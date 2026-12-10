//! PKCS#11 (smart-card / YubiKey PIV) client-certificate support for the
//! portal/gateway prelogin mTLS.
//!
//! reqwest's native-tls `Identity` can't carry a PKCS#11 key (the private key is
//! non-extractable). So for `pkcs11:` client certs we build a rustls
//! `ClientConfig` whose client-cert resolver signs on the token via `cryptoki`,
//! and feed it to reqwest via `ClientBuilder::use_preconfigured_tls`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use anyhow::{Context, Result, anyhow};
use cryptoki::{
  context::{CInitializeArgs, Pkcs11},
  error::{Error as Pkcs11Error, RvError},
  mechanism::{
    Mechanism, MechanismType,
    rsa::{PkcsMgfType, PkcsPssParams},
  },
  object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle},
  session::{Session, UserType},
  slot::{Slot, TokenInfo},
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

/// Why a smart-card operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenErrorKind {
  PinIncorrect,
  PinLocked,
  PinRejected,
  TokenRemoved,
  TokenError,
}

impl TokenErrorKind {
  fn of(rv: RvError) -> Self {
    match rv {
      RvError::PinIncorrect => Self::PinIncorrect,
      RvError::PinLocked => Self::PinLocked,
      RvError::PinExpired | RvError::PinLenRange | RvError::PinInvalid => Self::PinRejected,
      RvError::DeviceRemoved | RvError::TokenNotPresent => Self::TokenRemoved,
      _ => Self::TokenError,
    }
  }
}

/// A smart-card operation that failed. The detail names the PKCS#11
/// function and its return value, never a PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenError {
  pub kind: TokenErrorKind,
  detail: String,
  /// The module's state is checked again (see [`reset_after`]).
  reset: bool,
}

impl TokenError {
  pub fn new(kind: TokenErrorKind, detail: impl Into<String>) -> Self {
    Self {
      kind,
      detail: detail.into(),
      reset: false,
    }
  }

  fn resetting(self) -> Self {
    Self { reset: true, ..self }
  }
}

impl fmt::Display for TokenError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let message = match self.kind {
      TokenErrorKind::PinIncorrect => "Incorrect PIN",
      TokenErrorKind::PinLocked => "The smart card PIN is locked; unblock it with the PUK",
      TokenErrorKind::PinRejected => "The smart card rejected the PIN",
      TokenErrorKind::TokenRemoved => "The smart card was removed",
      TokenErrorKind::TokenError => "The smart card could not be read",
    };
    write!(f, "{message}: {}", self.detail)
  }
}

impl std::error::Error for TokenError {}

impl From<Pkcs11Error> for TokenError {
  fn from(error: Pkcs11Error) -> Self {
    let Pkcs11Error::Pkcs11(rv, function) = error else {
      return Self::new(TokenErrorKind::TokenError, error.to_string());
    };
    warn!("PKCS#11 C_{function:?} failed: {rv:?}");
    let error = Self::new(TokenErrorKind::of(rv), format!("C_{function:?} returned {rv:?}"));
    let device_lost = matches!(
      rv,
      RvError::DeviceError
        | RvError::DeviceRemoved
        | RvError::TokenNotPresent
        | RvError::SessionHandleInvalid
        | RvError::SessionClosed
        | RvError::CryptokiNotInitialized
    );
    if device_lost { error.resetting() } else { error }
  }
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
  module()
    .and_then(|pkcs11| token_slot(pkcs11, parsed.token.as_deref()))
    .inspect_err(reset_after)
    .is_ok()
}

/// The first slot whose token has `label`, or the first with a token when
/// no label is given.
fn token_slot(pkcs11: &Pkcs11, label: Option<&str>) -> Result<Slot, TokenError> {
  pkcs11
    .get_slots_with_token()?
    .into_iter()
    .find(
      |slot| matches!(pkcs11.get_token_info(*slot), Ok(info) if label.is_none_or(|label| info.label().trim() == label)),
    )
    .ok_or_else(|| {
      TokenError::new(
        TokenErrorKind::TokenRemoved,
        format!("no PKCS#11 token matching {label:?}"),
      )
      .resetting()
    })
}

/// rustls signing key backed by a PKCS#11 private key handle.
struct Pkcs11Key {
  session: Arc<Mutex<Session>>,
  handle: ObjectHandle,
  algorithm: SignatureAlgorithm,
}

impl fmt::Debug for Pkcs11Key {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Pkcs11Key({:?})", self.algorithm)
  }
}

struct Pkcs11Signer {
  session: Arc<Mutex<Session>>,
  handle: ObjectHandle,
  scheme: SignatureScheme,
}

impl fmt::Debug for Pkcs11Signer {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Pkcs11Signer({:?})", self.scheme)
  }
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
    session.sign(&mechanism, self.handle, message).map_err(|error| {
      let error = TokenError::from(error);
      reset_after(&error);
      rustls::Error::Other(rustls::OtherError(Arc::new(error)))
    })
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

/// The module, loaded on first use and then kept for the whole process. The
/// tunnel's GnuTLS drives the same module in this process, and `C_Finalize` is
/// process-wide: it would end the tunnel's sessions and its login too. A
/// cryptoki context finalizes the module when its last handle drops, so no
/// context is ever dropped. Every use reads the slot list afresh and opens a
/// session of its own, which finds a card that was put back.
static MODULE: Mutex<Option<&'static Pkcs11>> = Mutex::new(None);

/// The module, loaded on first use. A failure to load it is not kept, so a
/// module installed later is found.
fn module() -> Result<&'static Pkcs11, TokenError> {
  let mut module = MODULE.lock().unwrap_or_else(PoisonError::into_inner);
  if let Some(pkcs11) = *module {
    return Ok(pkcs11);
  }
  let pkcs11: &'static Pkcs11 = Box::leak(Box::new(load_module()?));
  *module = Some(pkcs11);
  Ok(pkcs11)
}

/// After a device error, a token that is gone or a failed login, bring this
/// process's view of the module up to date without finalizing it: forget the
/// logins on tokens that are no longer present, as pulling a card ends its
/// login, and when another user in this process finalized the module,
/// initialize it again on its next use through a new context.
fn reset_after(error: &TokenError) {
  if !error.reset {
    return;
  }
  let mut module = MODULE.lock().unwrap_or_else(PoisonError::into_inner);
  let Some(pkcs11) = *module else {
    return;
  };
  let present = pkcs11.get_slots_with_token().map(|slots| {
    slots
      .into_iter()
      .filter_map(|slot| pkcs11.get_token_info(slot).ok())
      .map(|info| TokenId::of(&info))
      .collect::<HashSet<_>>()
  });
  let mut logins = LOGINS.lock().unwrap_or_else(PoisonError::into_inner);
  logins.forget_absent(present.as_ref().ok());
  if let Err(Pkcs11Error::Pkcs11(RvError::CryptokiNotInitialized, _)) = present {
    info!("The PKCS#11 module was finalized; it is initialized again on its next use");
    *module = None;
  }
}

/// Load the module, and initialize it again once if it comes up seeing no
/// token.
///
/// opensc and most other modules scan the readers at `C_Initialize` and keep
/// that list. If a reader is busy at that moment (GNOME's gsd-smartcard,
/// another pcscd client, or a card still settling), the module comes up with
/// no slot, and every prelogin fails with "no PKCS#11 token matching" while
/// the card is there (GPS-15). Scanning the readers again takes `C_Finalize`
/// and `C_Initialize`. That is done only when this call initialized the
/// module and before the context is used: then no other user in this
/// process, such as the tunnel's GnuTLS, had it initialized.
fn load_module() -> Result<Pkcs11, TokenError> {
  let (pkcs11, we_initialized) = build_pkcs11_context()?;
  if !we_initialized || pkcs11.get_slots_with_token().is_ok_and(|slots| !slots.is_empty()) {
    return Ok(pkcs11);
  }
  warn!("The PKCS#11 module saw no token when it was initialized; initializing it again to scan the readers");
  drop(pkcs11);
  Ok(build_pkcs11_context()?.0)
}

/// Load and initialize the module. Returns whether this call performed the
/// `C_Initialize` (`true`), or found the module initialized already, by the
/// tunnel's GnuTLS or an earlier context (`false`).
fn build_pkcs11_context() -> Result<(Pkcs11, bool), TokenError> {
  let module = module_path().map_err(|e| TokenError::new(TokenErrorKind::TokenError, e.to_string()))?;
  info!("Loading PKCS#11 module: {module}");
  let pkcs11 = Pkcs11::new(&module).map_err(|e| {
    TokenError::new(
      TokenErrorKind::TokenError,
      format!("failed to load PKCS#11 module: {e}"),
    )
  })?;
  match pkcs11.initialize(CInitializeArgs::OsThreads) {
    Ok(()) => Ok((pkcs11, true)),
    Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {
      info!("PKCS#11 module already initialized in this process; reusing it");
      Ok((pkcs11, false))
    }
    Err(e) => {
      // Dropping it would finalize the module for another user that has it
      // initialized.
      std::mem::forget(pkcs11);
      Err(e.into())
    }
  }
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

  /// Forget the logins on tokens that are not `present`, or on every token
  /// when that is not known.
  fn forget_absent(&mut self, present: Option<&HashSet<TokenId>>) {
    self
      .made
      .retain(|token, _| present.is_some_and(|present| present.contains(token)));
  }
}

/// Log in to `token` for `user` with `pin` through `c_login`. A login the
/// token already has (CKR_USER_ALREADY_LOGGED_IN, e.g. the portal config
/// fetch after the prelogin) counts only if this process made it for the
/// same user with the same PIN. Logins are made one at a time, so the one
/// that made a login records it before another can find it. A refused login
/// is never tried again here: cards lock after a few wrong PINs.
fn login(
  logins: &Mutex<Logins>,
  token: &TokenId,
  user: u32,
  pin: &str,
  c_login: impl FnOnce() -> cryptoki::error::Result<()>,
) -> Result<(), TokenError> {
  let mut logins = logins.lock().unwrap_or_else(PoisonError::into_inner);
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
        return Err(TokenError::new(
          TokenErrorKind::TokenError,
          "the PKCS#11 token is already unlocked for another user or with another PIN; \
           try again once that connection or sign-in has ended",
        ));
      }
      debug!("PKCS#11 token already logged in for this user and PIN; reusing that login");
      Ok(())
    }
    Err(e) => Err(TokenError::from(e).resetting()),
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
    .ok_or_else(|| {
      anyhow!(
        "a PIN is required for the PKCS#11 token: pass it with gpclient's --key-password, or in the \
         identity's PIN field in GP Client. Avoid pin-value= in the URI, which can end up in logs"
      )
    })?;

  let certified = token_certified_key(&cert_u, &key_u, cert_uri, &pin, user).inspect_err(reset_after)?;
  build_client_config(certified, ignore_tls_errors)
}

/// Log in to the token and find its client certificate and private key.
fn token_certified_key(
  cert_u: &Pkcs11Uri,
  key_u: &Pkcs11Uri,
  cert_uri: &str,
  pin: &str,
  user: u32,
) -> Result<Arc<CertifiedKey>, TokenError> {
  let unusable = |detail: String| TokenError::new(TokenErrorKind::TokenError, detail);
  let pkcs11 = module()?;
  let slot = token_slot(pkcs11, cert_u.token.as_deref().or(key_u.token.as_deref()))?;
  let token = TokenId::of(&pkcs11.get_token_info(slot)?);
  let session = pkcs11.open_ro_session(slot)?;
  login(&LOGINS, &token, user, pin, || {
    session.login(UserType::User, Some(&AuthPin::new(pin.to_string())))
  })?;

  // Find the client certificate and read its DER value.
  let mut cert_template = vec![Attribute::Class(ObjectClass::CERTIFICATE)];
  if let Some(id) = &cert_u.id {
    cert_template.push(Attribute::Id(id.clone()));
  }
  if let Some(obj) = &cert_u.object {
    cert_template.push(Attribute::Label(obj.as_bytes().to_vec()));
  }
  let cert_handle = *session.find_objects(&cert_template)?.first().ok_or_else(|| {
    unusable(format!(
      "no certificate found on token for {}",
      redact_pkcs11_pin(cert_uri)
    ))
  })?;
  let cert_der = session
    .get_attributes(cert_handle, &[AttributeType::Value])?
    .into_iter()
    .find_map(|a| match a {
      Attribute::Value(v) => Some(v),
      _ => None,
    })
    .ok_or_else(|| unusable("certificate object has no value".to_string()))?;

  // Find the private key + its key type.
  let mut key_template = vec![Attribute::Class(ObjectClass::PRIVATE_KEY)];
  if let Some(id) = &key_u.id {
    key_template.push(Attribute::Id(id.clone()));
  }
  if let Some(obj) = &key_u.object {
    key_template.push(Attribute::Label(obj.as_bytes().to_vec()));
  }
  let key_handle = *session
    .find_objects(&key_template)?
    .first()
    .ok_or_else(|| unusable("no private key found on token".to_string()))?;
  let key_type = session
    .get_attributes(key_handle, &[AttributeType::KeyType])?
    .into_iter()
    .find_map(|a| match a {
      Attribute::KeyType(kt) => Some(kt),
      _ => None,
    })
    .ok_or_else(|| unusable("private key has no key type".to_string()))?;
  let algorithm = match key_type {
    KeyType::RSA => SignatureAlgorithm::RSA,
    KeyType::EC => SignatureAlgorithm::ECDSA,
    other => return Err(unusable(format!("unsupported PKCS#11 key type: {other:?}"))),
  };

  let session = Arc::new(Mutex::new(session));
  let signing_key: Arc<dyn SigningKey> = Arc::new(Pkcs11Key {
    session,
    handle: key_handle,
    algorithm,
  });
  Ok(Arc::new(CertifiedKey::new(
    vec![CertificateDer::from(cert_der)],
    signing_key,
  )))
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
  use std::{mem::ManuallyDrop, sync::MutexGuard};

  use cryptoki::context::Function;
  use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Padding,
    sign::{RsaPssSaltlen, Verifier},
  };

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
    let wrong_pin = login(&logins, &card, 1001, "000000", refused).unwrap_err();
    assert_eq!((wrong_pin.kind, wrong_pin.reset), (TokenErrorKind::PinIncorrect, true));
    assert!(
      reuse(&card, 1000, "123456").is_ok(),
      "a failed login replaced the record"
    );
    login(&logins, &card, 1001, "123456", || Ok(())).unwrap();
    let in_use = reuse(&card, 1000, "123456").unwrap_err();
    assert_eq!(
      (in_use.kind, in_use.reset),
      (TokenErrorKind::TokenError, false),
      "the record kept an earlier user"
    );
  }

  #[test]
  fn the_logins_on_a_token_that_is_gone_are_forgotten() {
    let logins = Mutex::new(Logins::new());
    let (card, pulled) = (token("01"), token("02"));
    for token in [&card, &pulled] {
      login(&logins, token, 1000, "123456", || Ok(())).unwrap();
    }
    let reused = |token| login(&logins, token, 1000, "123456", already_logged_in).is_ok();

    let present = HashSet::from([card.clone()]);
    logins.lock().unwrap().forget_absent(Some(&present));
    assert!(reused(&card), "a token that is still there keeps its login");
    assert!(!reused(&pulled));
    logins.lock().unwrap().forget_absent(None);
    assert!(!reused(&card), "no token is known to be there");
  }

  #[test]
  fn return_values_map_to_the_token_error_kinds() {
    use TokenErrorKind as K;
    for (rv, kind, reset) in [
      (RvError::PinIncorrect, K::PinIncorrect, false),
      (RvError::PinLocked, K::PinLocked, false),
      (RvError::PinExpired, K::PinRejected, false),
      (RvError::PinLenRange, K::PinRejected, false),
      (RvError::PinInvalid, K::PinRejected, false),
      (RvError::DeviceRemoved, K::TokenRemoved, true),
      (RvError::TokenNotPresent, K::TokenRemoved, true),
      (RvError::DeviceError, K::TokenError, true),
      (RvError::SessionHandleInvalid, K::TokenError, true),
      (RvError::SessionClosed, K::TokenError, true),
      (RvError::CryptokiNotInitialized, K::TokenError, true),
      (RvError::DeviceMemory, K::TokenError, false),
      (RvError::FunctionFailed, K::TokenError, false),
      (RvError::GeneralError, K::TokenError, false),
    ] {
      let error = TokenError::from(Pkcs11Error::Pkcs11(rv, Function::Login));
      assert_eq!((error.kind, error.reset), (kind, reset), "{rv:?}");
      assert!(
        error.to_string().ends_with(&format!(": C_Login returned {rv:?}")),
        "{error}"
      );
    }
    let other = TokenError::from(Pkcs11Error::NotSupported);
    assert_eq!((other.kind, other.reset), (K::TokenError, false));
  }

  /// The SoftHSM tests share the module and its free slot; one runs at a time.
  static SOFTHSM: Mutex<()> = Mutex::new(());

  fn softhsm() -> MutexGuard<'static, ()> {
    SOFTHSM.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// A context of its own on the SoftHSM module, as the tunnel's GnuTLS has.
  fn other_context() -> Pkcs11 {
    let module = std::env::var("GP_PKCS11_MODULE").expect("GP_PKCS11_MODULE names the SoftHSM module");
    Pkcs11::new(module).unwrap()
  }

  /// A new token with `pin`, made through the shared module, that holds an
  /// RSA key and its certificate as "client"; its label and the key.
  fn softhsm_token(pin: &str) -> (String, PKey<Private>) {
    use openssl::{
      asn1::Asn1Time,
      rsa::Rsa,
      x509::{X509, X509NameBuilder},
    };

    let mut serial = [0; 4];
    openssl::rand::rand_bytes(&mut serial).unwrap();
    let label = format!("gpapi-{:08x}", u32::from_be_bytes(serial));
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa.clone()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "client").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();

    let pkcs11 = module().unwrap();
    let free = pkcs11
      .get_all_slots()
      .unwrap()
      .into_iter()
      .find(|slot| !pkcs11.get_token_info(*slot).unwrap().token_initialized())
      .unwrap();
    let so_pin = AuthPin::new("so-pin".to_string());
    let pin = AuthPin::new(pin.to_string());
    pkcs11.init_token(free, &so_pin, &label).unwrap();
    let session = pkcs11
      .open_rw_session(token_slot(pkcs11, Some(&label)).unwrap())
      .unwrap();
    session.login(UserType::So, Some(&so_pin)).unwrap();
    session.init_pin(&pin).unwrap();
    session.logout().unwrap();
    session.login(UserType::User, Some(&pin)).unwrap();
    let named = || {
      [
        Attribute::Token(true),
        Attribute::Id(vec![1]),
        Attribute::Label(b"client".to_vec()),
      ]
    };
    let mut certificate = vec![
      Attribute::Class(ObjectClass::CERTIFICATE),
      Attribute::CertificateType(cryptoki::object::CertificateType::X_509),
      Attribute::Subject(name.to_der().unwrap()),
      Attribute::Value(cert.to_der().unwrap()),
    ];
    certificate.extend(named());
    session.create_object(&certificate).unwrap();
    let mut private_key = vec![
      Attribute::Class(ObjectClass::PRIVATE_KEY),
      Attribute::KeyType(KeyType::RSA),
      Attribute::Private(true),
      Attribute::Sign(true),
      Attribute::Modulus(rsa.n().to_vec()),
      Attribute::PublicExponent(rsa.e().to_vec()),
      Attribute::PrivateExponent(rsa.d().to_vec()),
      Attribute::Prime1(rsa.p().unwrap().to_vec()),
      Attribute::Prime2(rsa.q().unwrap().to_vec()),
      Attribute::Exponent1(rsa.dmp1().unwrap().to_vec()),
      Attribute::Exponent2(rsa.dmq1().unwrap().to_vec()),
      Attribute::Coefficient(rsa.iqmp().unwrap().to_vec()),
    ];
    private_key.extend(named());
    session.create_object(&private_key).unwrap();
    (label, key)
  }

  fn sign_in(label: &str, pin: &str) -> Result<ClientConfig> {
    create_pkcs11_client_config(
      &format!("pkcs11:token={label};object=client"),
      None,
      Some(pin),
      1000,
      true,
    )
  }

  fn token_error(error: &anyhow::Error) -> Option<TokenErrorKind> {
    error.downcast_ref::<TokenError>().map(|error| error.kind)
  }

  /// `config`'s key signs `message` with RSA-PSS, verified with `key`.
  fn signs(config: &ClientConfig, key: &PKey<Private>, message: &[u8]) -> bool {
    let certified = config.client_auth_cert_resolver.resolve(&[], &[]).unwrap();
    let signer = certified.key.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256]).unwrap();
    let Ok(signature) = signer.sign(message) else {
      return false;
    };
    let mut verifier = Verifier::new(MessageDigest::sha256(), key).unwrap();
    verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    verifier.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).unwrap();
    verifier.verify_oneshot(&signature, message).unwrap()
  }

  fn loaded() -> bool {
    MODULE.lock().unwrap_or_else(PoisonError::into_inner).is_some()
  }

  #[test]
  #[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
  fn a_token_key_signs_and_a_refused_pin_or_a_lost_token_keeps_the_module() {
    let _softhsm = softhsm();
    let (label, key) = softhsm_token("1234");

    let refused = sign_in(&label, "0000").unwrap_err();
    assert_eq!(token_error(&refused), Some(TokenErrorKind::PinIncorrect), "{refused:?}");
    assert!(loaded(), "a reset keeps the module");

    let config = sign_in(&label, "1234").unwrap();
    assert!(signs(&config, &key, b"handshake"));
    assert!(token_present(&format!("pkcs11:token={label}")));
    assert!(!token_present("pkcs11:token=absent"));
    assert!(loaded());
    assert!(signs(&config, &key, b"handshake"));
    drop(config);
    let config = sign_in(&label, "1234").unwrap();
    assert!(signs(&config, &key, b"handshake"), "logged in again");
  }

  #[test]
  #[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
  fn a_reset_leaves_another_user_of_the_module_working() {
    let _softhsm = softhsm();
    let (label, key) = softhsm_token("1234");
    let (other_label, _) = softhsm_token("5678");
    drop(sign_in(&label, "1234").unwrap());

    // The tunnel's GnuTLS in this process: a context, a session and a login
    // of its own. Its context is never dropped, which would finalize the
    // module.
    let tunnel = ManuallyDrop::new(other_context());
    assert!(
      matches!(
        tunnel.initialize(CInitializeArgs::OsThreads),
        Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _))
      ),
      "the module is not initialized"
    );
    let session = tunnel
      .open_ro_session(token_slot(&tunnel, Some(&label)).unwrap())
      .unwrap();
    session
      .login(UserType::User, Some(&AuthPin::new("1234".to_string())))
      .unwrap();
    let private_key = session
      .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)])
      .unwrap()[0];
    let tunnel_signs = || {
      let Ok(signature) = session.sign(&Mechanism::Sha256RsaPkcs, private_key, b"tunnel") else {
        return false;
      };
      let mut verifier = Verifier::new(MessageDigest::sha256(), &key).unwrap();
      verifier.set_rsa_padding(Padding::PKCS1).unwrap();
      verifier.verify_oneshot(&signature, b"tunnel").unwrap()
    };
    assert!(tunnel_signs());

    let refused = sign_in(&other_label, "0000").unwrap_err();
    assert_eq!(token_error(&refused), Some(TokenErrorKind::PinIncorrect), "{refused:?}");
    assert!(!token_present("pkcs11:token=absent"));
    let missing = sign_in("absent", "1234").unwrap_err();
    assert_eq!(token_error(&missing), Some(TokenErrorKind::TokenRemoved), "{missing:?}");

    assert!(tunnel_signs(), "the resets ended the other user's session or login");
    let config = sign_in(&label, "1234").unwrap();
    assert!(signs(&config, &key, b"handshake"), "the login this user made is kept");
    let other_pin = sign_in(&label, "9999").unwrap_err();
    assert_eq!(
      token_error(&other_pin),
      Some(TokenErrorKind::TokenError),
      "{other_pin:?}"
    );
    drop(config);
    assert!(tunnel_signs());
  }

  #[test]
  #[ignore = "needs SoftHSM: GP_PKCS11_MODULE set to libsofthsm2.so and SOFTHSM2_CONF to a config with a token directory"]
  fn a_module_another_user_finalized_is_initialized_again() {
    let _softhsm = softhsm();
    let (label, key) = softhsm_token("1234");

    drop(other_context());
    let failed = sign_in(&label, "1234").unwrap_err();
    assert_eq!(token_error(&failed), Some(TokenErrorKind::TokenError), "{failed:?}");
    assert!(!loaded(), "the finalized context is let go");

    let config = sign_in(&label, "1234").unwrap();
    assert!(signs(&config, &key, b"handshake"));
    assert!(loaded());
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
