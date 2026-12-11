use std::{
  cell::Cell,
  ffi::{CStr, CString, c_char},
  fmt,
  os::fd::RawFd,
  sync::{Arc, RwLock},
  time::Duration,
};

use log::info;

use crate::command::CommandPipe;
use crate::ffi::{self, Command};
use crate::tunnel::{Configuration, PeerCertRejection, Statistics, Transport, TunnelState};
use crate::vpn_utils::{check_executable, find_csd_wrapper, find_vpnc_script};

/// How long [`Vpn::statistics`] waits for a fresh sample.
const STATISTICS_WAIT: Duration = Duration::from_secs(1);

/// How long openconnect waits for the gateway to answer the logout that ends
/// a session. The attempt ends after that wait and the tunnel's teardown, so a
/// caller that waits for the end needs a longer limit.
pub const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

type OnConnectedCallback = Arc<RwLock<Option<Box<dyn FnOnce(VpnSessionInfo) + 'static + Send + Sync>>>>;
/// Unlike the connected callback this can fire many times (per internal
/// reconnect and per pause), so it is `Fn` and never taken.
type OnReconnectedCallback = Arc<RwLock<Option<Box<dyn Fn() + 'static + Send + Sync>>>>;
type OnTransportChangedCallback = Arc<RwLock<Option<Box<dyn Fn(Transport) + 'static + Send + Sync>>>>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VpnSessionInfo {
  pub lifetime_secs: Option<u32>,
  pub user_expires: Option<u32>,
  pub lifetime_warning: Option<VpnSessionWarning>,
  /// Tunnel interface name (e.g. `tun0`), set once the tun device is up.
  pub tun_iface: Option<String>,
  pub ipv4: Option<String>,
  pub ipv6: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnSessionWarning {
  pub prior_secs: u32,
  pub message: String,
}

pub(crate) fn session_info_from_raw(raw: *const ffi::VpnSessionInfoRaw) -> VpnSessionInfo {
  if raw.is_null() {
    return VpnSessionInfo::default();
  }

  let raw = unsafe { &*raw };
  let warning_message =
    unsafe { optional_c_string(raw.lifetime_warning_message) }.filter(|message| !message.is_empty());
  let user_expires = positive_i64_to_u32(raw.user_expires).or_else(|| positive_i64_to_u32(raw.auth_expiration));

  VpnSessionInfo {
    lifetime_secs: positive_i64_to_u32(raw.lifetime_secs as i64),
    user_expires,
    lifetime_warning: match (positive_i64_to_u32(raw.lifetime_warning_prior as i64), warning_message) {
      (Some(prior_secs), Some(message)) => Some(VpnSessionWarning { prior_secs, message }),
      _ => None,
    },
    tun_iface: unsafe { optional_c_string(raw.tun_name) }.filter(|s| !s.is_empty()),
    ipv4: unsafe { optional_c_string(raw.ipaddr) }.filter(|s| !s.is_empty()),
    ipv6: unsafe { optional_c_string(raw.ipaddr6) }.filter(|s| !s.is_empty()),
  }
}

unsafe fn optional_c_string(value: *const c_char) -> Option<String> {
  if value.is_null() {
    return None;
  }

  unsafe { CStr::from_ptr(value) }.to_str().ok().map(ToOwned::to_owned)
}

fn positive_i64_to_u32(value: i64) -> Option<u32> {
  u32::try_from(value).ok().filter(|value| *value > 0)
}

pub struct Vpn {
  server: CString,
  cookie: CString,

  user_agent: CString,
  os: CString,
  os_version: Option<CString>,
  client_version: Option<CString>,
  local_hostname: Option<CString>,
  host_id: Option<CString>,

  script: CString,
  interface: Option<CString>,
  script_tun: bool,

  certificate: Option<CString>,
  sslkey: Option<CString>,
  key_password: Option<CString>,
  servercert: Option<CString>,

  csd_uid: u32,
  csd_gid: u32,
  csd_wrapper: Option<CString>,

  reconnect_timeout: u32,
  mtu: u32,
  disable_ipv6: bool,
  no_dtls: bool,

  dpd_interval: u32,
  no_xmlpost: bool,
  dns_domains: Option<CString>,
  ignore_tls_errors: bool,
  gateway_ip_family: u8,

  callback: OnConnectedCallback,
  reconnected_callback: OnReconnectedCallback,
  transport_callback: OnTransportChangedCallback,
  pipe: CommandPipe,
  tunnel: TunnelState,
}

/// How [`Vpn::connect`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectEnd {
  /// The server certificate failed verification, so the tunnel never came up.
  PeerCertRejected,
  /// [`Vpn::disconnect`] came before the attempt ended, other than on a
  /// refused certificate. openconnect's code is then that of the step it
  /// interrupted, such as `-EINTR` or `-EIO`, and is only logged.
  Cancelled,
  /// Any other end: 1 when the local setup failed, else openconnect's
  /// negative errno, such as `-EPIPE` when the gateway ended the session or
  /// `-EPERM` when it no longer accepts the cookie. A [`Vpn::pause`] that
  /// ends the attempt ends it here too, often with `-EINTR`.
  Exited(i32),
}

impl ConnectEnd {
  /// The gateway no longer accepts the session's cookie: only signing in
  /// again brings the tunnel back.
  pub fn session_ended(self) -> bool {
    self == Self::Exited(-libc::EPERM)
  }
}

thread_local! {
  /// The [`Vpn`] whose connect runs on this thread.
  static CONNECTING: Cell<*const Vpn> = const { Cell::new(std::ptr::null()) };
}

/// Marks this thread as running `vpn`'s connect while it lives.
struct ConnectThread {
  previous: *const Vpn,
}

impl ConnectThread {
  fn enter(vpn: &Vpn) -> Self {
    Self {
      previous: CONNECTING.replace(vpn),
    }
  }
}

impl Drop for ConnectThread {
  fn drop(&mut self) {
    CONNECTING.set(self.previous);
  }
}

impl Vpn {
  pub fn builder(server: &str, cookie: &str) -> VpnBuilder {
    VpnBuilder::new(server, cookie)
  }

  /// Run one connect attempt until it ends; one at a time per `Vpn`. The
  /// callbacks run on this thread, and may call the getters of this `Vpn`.
  pub fn connect(&self, on_connected: impl FnOnce(VpnSessionInfo) + 'static + Send + Sync) -> ConnectEnd {
    self.callback.write().unwrap().replace(Box::new(on_connected));
    self.attempt(ffi::connect)
  }

  fn attempt(&self, run: impl FnOnce(&ffi::ConnectOptions) -> i32) -> ConnectEnd {
    self.tunnel.reset();
    let options = self.build_connect_options();
    let code = {
      let _thread = ConnectThread::enter(self);
      run(&options)
    };
    match code {
      ffi::PEER_CERT_REJECTED => ConnectEnd::PeerCertRejected,
      _ if self.pipe.cancelled() => ConnectEnd::Cancelled,
      code => ConnectEnd::Exited(code),
    }
  }

  /// Register a callback fired each time openconnect's own reconnect, after a
  /// DPD failure or a rekey, succeeded. After a [`pause`](Self::pause) it fires
  /// as the main loop resumes, before the gateway answers. A tunnel without ESP
  /// then reconnects and fires it again once that succeeded; ESP comes back
  /// through its probes, which only the transport callback reports. When the
  /// reconnect fails, the attempt ends.
  pub fn set_on_reconnected(&self, on_reconnected: impl Fn() + 'static + Send + Sync) {
    self
      .reconnected_callback
      .write()
      .unwrap()
      .replace(Box::new(on_reconnected));
  }

  /// Register a callback fired with the new transport each time it changes.
  /// The first call comes as the attempt's main loop starts, before the
  /// tunnel is up.
  pub fn set_on_transport_changed(&self, on_transport_changed: impl Fn(Transport) + 'static + Send + Sync) {
    self
      .transport_callback
      .write()
      .unwrap()
      .replace(Box::new(on_transport_changed));
  }

  pub(crate) fn on_connected(&self, pipe_fd: i32, session_info: VpnSessionInfo) {
    info!("Connected to VPN, pipe_fd: {}", pipe_fd);

    let callback = self.callback.write().unwrap().take();
    if let Some(callback) = callback {
      callback(session_info);
    }
  }

  pub(crate) fn on_reconnected(&self) {
    info!("VPN tunnel re-established");

    if let Some(callback) = self.reconnected_callback.read().unwrap().as_ref() {
      callback();
    }
  }

  pub(crate) fn on_transport_changed(&self, transport: Transport) {
    self.tunnel.set_transport(transport);
    if let Some(callback) = self.transport_callback.read().unwrap().as_ref() {
      callback(transport);
    }
  }

  /// End the running attempt with a logout, which openconnect gives up after
  /// [`LOGOUT_TIMEOUT`], and every later attempt of this `Vpn` at its start.
  /// Each ends as [`ConnectEnd::Cancelled`], unless a refused certificate
  /// ended it first.
  pub fn disconnect(&self) {
    self.pipe.cancel();
  }

  /// Force an immediate teardown-and-reconnect of the tunnel, reusing the
  /// existing cookie (no re-auth). Used on resume from sleep, where waiting
  /// for DPD to notice the dead peer takes minutes. A pause that interrupts
  /// the attempt's setup, or a reconnect that has used up its timeout, ends
  /// the attempt instead, as [`ConnectEnd::Exited`]. After a
  /// [`disconnect`](Self::disconnect) a pause is dropped, so that it cannot
  /// abort the logout.
  pub fn pause(&self) {
    self.pipe.send(Command::Pause);
  }

  /// The tunnel's settings, as of its setup. A reconnect keeps them: the
  /// vpnc-script applies addresses, routes and DNS only at the setup, so what
  /// the gateway sends on a reconnect is not what the tunnel uses.
  pub fn configuration(&self) -> Option<Configuration> {
    self.tunnel.configuration()
  }

  /// The path the tunnel's packets take now; `None` until the attempt's main
  /// loop starts.
  pub fn transport(&self) -> Option<Transport> {
    self.tunnel.transport()
  }

  /// Counters sampled from the running attempt, waiting up to 1 s for them;
  /// on timeout the previous sample. `None` when no attempt runs. Inside a
  /// callback, the previous sample without waiting.
  pub fn statistics(&self) -> Option<Statistics> {
    if std::ptr::eq(CONNECTING.get(), self) {
      return self.tunnel.last_statistics();
    }
    self
      .tunnel
      .statistics(|| self.pipe.send(Command::Statistics), STATISTICS_WAIT)
  }

  /// The latest error of the latest attempt, from openconnect or its setup,
  /// leaving out the errors openconnect logs while it closes the session, such
  /// as a failed logout.
  pub fn last_error_line(&self) -> Option<String> {
    self.tunnel.last_error_line()
  }

  /// The latest server certificate the latest attempt refused; with
  /// [`ConnectEnd::PeerCertRejected`] the one that ended it.
  pub fn peer_cert_rejection(&self) -> Option<PeerCertRejection> {
    self.tunnel.peer_cert_rejection()
  }

  pub(crate) fn attach_command_pipe(&self, fd: RawFd) -> bool {
    self.pipe.attach(fd)
  }

  pub(crate) fn detach_command_pipe(&self) {
    self.pipe.detach();
  }

  pub(crate) fn tunnel_state(&self) -> &TunnelState {
    &self.tunnel
  }

  pub(crate) fn record_error_line(&self, line: &str) {
    self.tunnel.record_error_line(line);
  }

  fn build_connect_options(&self) -> ffi::ConnectOptions {
    ffi::ConnectOptions {
      user_data: self as *const _ as *mut _,

      server: self.server.as_ptr(),
      cookie: self.cookie.as_ptr(),

      user_agent: self.user_agent.as_ptr(),
      os: self.os.as_ptr(),
      os_version: Self::option_to_ptr(&self.os_version),
      client_version: Self::option_to_ptr(&self.client_version),
      local_hostname: Self::option_to_ptr(&self.local_hostname),
      host_id: Self::option_to_ptr(&self.host_id),

      script: self.script.as_ptr(),
      interface: Self::option_to_ptr(&self.interface),
      script_tun: self.script_tun as u32,

      certificate: Self::option_to_ptr(&self.certificate),
      sslkey: Self::option_to_ptr(&self.sslkey),
      key_password: Self::option_to_ptr(&self.key_password),
      servercert: Self::option_to_ptr(&self.servercert),

      csd_uid: self.csd_uid,
      csd_gid: self.csd_gid,
      csd_wrapper: Self::option_to_ptr(&self.csd_wrapper),

      reconnect_timeout: self.reconnect_timeout,
      mtu: self.mtu,
      disable_ipv6: self.disable_ipv6 as u32,
      no_dtls: self.no_dtls as u32,
      dpd_interval: self.dpd_interval,
      no_xmlpost: self.no_xmlpost as u32,

      dns_domains: Self::option_to_ptr(&self.dns_domains),

      ignore_tls_errors: self.ignore_tls_errors as u32,

      gateway_ip_family: self.gateway_ip_family.into(),
    }
  }

  fn option_to_ptr(option: &Option<CString>) -> *const c_char {
    match option {
      Some(value) => value.as_ptr(),
      None => std::ptr::null(),
    }
  }
}

/// [`Vpn::disconnect`] for the `Vpn` whose connect runs on this thread, for its
/// callbacks; a no-op on any other thread.
pub fn request_cancel() {
  let vpn = CONNECTING.get();
  // SAFETY: set only while that Vpn's connect, which borrows it, runs here.
  if let Some(vpn) = unsafe { vpn.as_ref() } {
    vpn.disconnect();
  }
}

#[derive(Debug)]
pub struct VpnError {
  message: String,
}

impl VpnError {
  fn new(message: String) -> Self {
    Self { message }
  }
}

impl fmt::Display for VpnError {
  fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
    write!(f, "{}", self.message)
  }
}

impl std::error::Error for VpnError {}

#[derive(PartialEq, Eq)]
pub struct VpnBuilder {
  server: String,
  cookie: String,
  script: Option<String>,
  interface: Option<String>,
  script_tun: bool,

  user_agent: Option<String>,
  os: Option<String>,
  os_version: Option<String>,
  client_version: Option<String>,
  local_hostname: Option<String>,
  host_id: Option<String>,

  certificate: Option<String>,
  sslkey: Option<String>,
  key_password: Option<String>,

  hip: bool,
  csd_uid: u32,
  csd_wrapper: Option<String>,

  reconnect_timeout: u32,
  mtu: u32,
  disable_ipv6: bool,
  no_dtls: bool,

  dpd_interval: u32,
  no_xmlpost: bool,
  dns_domains: Option<String>,
  ignore_tls_errors: bool,
  gateway_ip_family: u8,
  peer_cert_pin: Option<String>,
}

impl VpnBuilder {
  fn new(server: &str, cookie: &str) -> Self {
    Self {
      server: server.to_string(),
      cookie: cookie.to_string(),
      script: None,
      interface: None,
      script_tun: false,

      user_agent: None,
      os: None,
      os_version: None,
      client_version: None,
      local_hostname: None,
      host_id: None,

      certificate: None,
      sslkey: None,
      key_password: None,

      hip: false,
      csd_uid: 0,
      csd_wrapper: None,

      reconnect_timeout: 300,
      mtu: 0,
      disable_ipv6: false,
      no_dtls: false,
      dpd_interval: 0,
      no_xmlpost: false,
      dns_domains: None,
      ignore_tls_errors: false,
      gateway_ip_family: 0,
      peer_cert_pin: None,
    }
  }

  pub fn script<T: Into<Option<String>>>(mut self, script: T) -> Self {
    self.script = script.into();
    self
  }

  pub fn interface<T: Into<Option<String>>>(mut self, interface: T) -> Self {
    self.interface = interface.into();
    self
  }

  pub fn script_tun(mut self, script_tun: bool) -> Self {
    self.script_tun = script_tun;
    self
  }

  pub fn user_agent<T: Into<Option<String>>>(mut self, user_agent: T) -> Self {
    self.user_agent = user_agent.into();
    self
  }

  pub fn os<T: Into<Option<String>>>(mut self, os: T) -> Self {
    self.os = os.into();
    self
  }

  pub fn os_version<T: Into<Option<String>>>(mut self, os_version: T) -> Self {
    self.os_version = os_version.into();
    self
  }

  pub fn client_version<T: Into<Option<String>>>(mut self, client_version: T) -> Self {
    self.client_version = client_version.into();
    self
  }

  pub fn local_hostname<T: Into<Option<String>>>(mut self, local_hostname: T) -> Self {
    self.local_hostname = local_hostname.into();
    self
  }

  /// The host ID the sign-in sent in its prelogin, which getconfig repeats.
  pub fn host_id<T: Into<Option<String>>>(mut self, host_id: T) -> Self {
    self.host_id = host_id.into();
    self
  }

  pub fn certificate<T: Into<Option<String>>>(mut self, certificate: T) -> Self {
    self.certificate = certificate.into();
    self
  }

  pub fn sslkey<T: Into<Option<String>>>(mut self, sslkey: T) -> Self {
    self.sslkey = sslkey.into();
    self
  }

  pub fn key_password<T: Into<Option<String>>>(mut self, key_password: T) -> Self {
    self.key_password = key_password.into();
    self
  }

  pub fn hip(mut self, hip: bool) -> Self {
    self.hip = hip;
    self
  }

  pub fn csd_uid(mut self, csd_uid: u32) -> Self {
    self.csd_uid = csd_uid;
    self
  }

  pub fn csd_wrapper<T: Into<Option<String>>>(mut self, csd_wrapper: T) -> Self {
    self.csd_wrapper = csd_wrapper.into();
    self
  }

  pub fn reconnect_timeout(mut self, reconnect_timeout: u32) -> Self {
    self.reconnect_timeout = reconnect_timeout;
    self
  }

  pub fn mtu(mut self, mtu: u32) -> Self {
    self.mtu = mtu;
    self
  }

  pub fn disable_ipv6(mut self, disable_ipv6: bool) -> Self {
    self.disable_ipv6 = disable_ipv6;
    self
  }

  pub fn no_dtls(mut self, no_dtls: bool) -> Self {
    self.no_dtls = no_dtls;
    self
  }

  pub fn dpd_interval(mut self, dpd_interval: u32) -> Self {
    self.dpd_interval = dpd_interval;
    self
  }

  pub fn no_xmlpost(mut self, no_xmlpost: bool) -> Self {
    self.no_xmlpost = no_xmlpost;
    self
  }

  /// Comma-separated DNS domains to scope the tunnel's resolver configuration
  /// to (the scoped-DNS opt-in); `None`/empty keeps the default behavior.
  pub fn dns_domains<T: Into<Option<String>>>(mut self, dns_domains: T) -> Self {
    self.dns_domains = dns_domains.into().filter(|d| !d.is_empty());
    self
  }

  /// Accept a tunnel server certificate that fails verification. Off by
  /// default: such a certificate is then refused.
  pub fn ignore_tls_errors(mut self, ignore_tls_errors: bool) -> Self {
    self.ignore_tls_errors = ignore_tls_errors;
    self
  }

  /// The address family tried first for the gateway: 4 or 6, or 0 for the
  /// system's order. The other family stays as the fallback.
  pub fn gateway_ip_family(mut self, gateway_ip_family: u8) -> Self {
    self.gateway_ip_family = gateway_ip_family;
    self
  }

  /// `pin-sha256:<base64>` of the public key of the gateway certificate that
  /// the sign-in verified. A tunnel certificate that fails verification is
  /// accepted when it has this key.
  pub fn peer_cert_pin(mut self, peer_cert_pin: Option<String>) -> Self {
    self.peer_cert_pin = peer_cert_pin;
    self
  }

  fn determine_script(&self) -> Result<&str, VpnError> {
    match &self.script {
      Some(script) => {
        check_executable(script).map_err(|e| VpnError::new(e.to_string()))?;
        Ok(script)
      }
      None => find_vpnc_script().ok_or_else(|| VpnError::new(String::from("Failed to find vpnc-script"))),
    }
  }

  fn determine_csd_wrapper(&self) -> Result<Option<&str>, VpnError> {
    if !self.hip {
      return Ok(None);
    }

    match &self.csd_wrapper {
      Some(csd_wrapper) if !csd_wrapper.is_empty() => {
        check_executable(csd_wrapper).map_err(|e| VpnError::new(e.to_string()))?;
        Ok(Some(csd_wrapper))
      }
      _ => {
        let s = find_csd_wrapper().ok_or_else(|| VpnError::new(String::from("Failed to find csd wrapper")))?;
        Ok(Some(s))
      }
    }
  }

  pub fn build(self) -> Result<Vpn, VpnError> {
    if ![0, 4, 6].contains(&self.gateway_ip_family) {
      return Err(VpnError::new(format!(
        "The gateway IP family is {}, not 0, 4 or 6",
        self.gateway_ip_family
      )));
    }
    if let Some(pin) = &self.peer_cert_pin {
      check_peer_cert_pin(pin)?;
    }
    let script = self.determine_script()?.to_owned();
    let csd_wrapper = self.determine_csd_wrapper()?.map(|s| s.to_owned());
    let csd_gid = match csd_wrapper {
      Some(_) => csd_group(self.csd_uid)?,
      None => 0,
    };

    let user_agent = self.user_agent.unwrap_or_default();
    let os = self.os.unwrap_or("linux".to_string());

    Ok(Vpn {
      server: c_string("server", &self.server)?,
      cookie: c_string("auth cookie", &self.cookie)?,

      user_agent: c_string("user agent", &user_agent)?,
      os: c_string("OS", &os)?,
      os_version: opt_c_string("OS version", self.os_version.as_deref())?,
      client_version: opt_c_string("client version", self.client_version.as_deref())?,
      local_hostname: opt_c_string("local hostname", self.local_hostname.as_deref())?,
      host_id: opt_c_string("host ID", self.host_id.as_deref())?,

      script: c_string("vpnc-script", &script)?,
      interface: opt_c_string("interface", self.interface.as_deref())?,
      script_tun: self.script_tun,

      certificate: opt_c_string("client certificate", self.certificate.as_deref())?,
      sslkey: opt_c_string("client key", self.sslkey.as_deref())?,
      key_password: opt_c_string("key password", self.key_password.as_deref())?,
      servercert: opt_c_string("server certificate pin", self.peer_cert_pin.as_deref())?,

      csd_uid: self.csd_uid,
      csd_gid,
      csd_wrapper: opt_c_string("CSD wrapper", csd_wrapper.as_deref())?,

      reconnect_timeout: self.reconnect_timeout,
      mtu: self.mtu,
      disable_ipv6: self.disable_ipv6,
      no_dtls: self.no_dtls,
      dpd_interval: self.dpd_interval,
      no_xmlpost: self.no_xmlpost,
      dns_domains: opt_c_string("DNS domains", self.dns_domains.as_deref())?,
      ignore_tls_errors: self.ignore_tls_errors,
      gateway_ip_family: self.gateway_ip_family,

      callback: Default::default(),
      reconnected_callback: Default::default(),
      transport_callback: Default::default(),
      pipe: CommandPipe::default(),
      tunnel: TunnelState::default(),
    })
  }
}

/// A whole SHA-256: openconnect matches a pin by its prefix, so a shorter one
/// would match more keys.
fn check_peer_cert_pin(pin: &str) -> Result<(), VpnError> {
  let hash = pin.strip_prefix("pin-sha256:").unwrap_or_default().as_bytes();
  let base64 = |c: &u8| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/';
  if let Some((b'=', digits)) = hash.split_last()
    && digits.len() == 43
    && digits.iter().all(base64)
  {
    Ok(())
  } else {
    Err(VpnError::new(String::from(
      "The server certificate pin is not pin-sha256: with the base64 of a SHA-256 hash",
    )))
  }
}

/// `value` for the C side. The error names the setting, never its value, which
/// can be a secret.
fn c_string(setting: &str, value: &str) -> Result<CString, VpnError> {
  CString::new(value).map_err(|_| VpnError::new(format!("The {setting} contains a NUL character")))
}

fn opt_c_string(setting: &str, value: Option<&str>) -> Result<Option<CString>, VpnError> {
  value.map(|value| c_string(setting, value)).transpose()
}

/// The group the HIP/CSD wrapper runs with: the primary group of `uid`.
fn csd_group(uid: u32) -> Result<u32, VpnError> {
  csd_group_of(uid, uzers::get_user_by_uid(uid).map(|user| user.primary_group_id()))
}

/// A uid without a passwd entry gets no group, and a non-root uid never runs
/// the wrapper with group root.
fn csd_group_of(uid: u32, primary_gid: Option<u32>) -> Result<u32, VpnError> {
  match primary_gid {
    None => Err(VpnError::new(format!(
      "Cannot run the HIP/CSD wrapper as uid {uid}: it has no passwd entry"
    ))),
    Some(0) if uid != 0 => Err(VpnError::new(format!(
      "Refusing to run the HIP/CSD wrapper as uid {uid} with group root"
    ))),
    Some(gid) => Ok(gid),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::ffi::{CString, c_void};

  fn builder() -> VpnBuilder {
    Vpn::builder("vpn.example.com", "authcookie=x").script("/bin/sh".to_string())
  }

  fn check_peer_cert(builder: VpnBuilder) -> i32 {
    check_peer_cert_of(&builder.build().unwrap())
  }

  fn check_peer_cert_of(vpn: &Vpn) -> i32 {
    ffi::check_peer_cert(&vpn.build_connect_options(), c"signer not found")
  }

  #[test]
  fn failed_server_certificate_is_refused_unless_tls_errors_are_ignored() {
    assert_ne!(check_peer_cert(builder()), 0);
    assert_ne!(check_peer_cert(builder().ignore_tls_errors(false)), 0);
    assert_eq!(check_peer_cert(builder().ignore_tls_errors(true)), 0);
  }

  /// The key hash of the certificate `check_peer_cert` presents: no
  /// certificate, so all zeros.
  const PRESENTED_PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  const OTHER_PIN: &str = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

  #[test]
  fn failed_server_certificate_is_accepted_when_its_key_has_the_pin() {
    let pinned = |pin: &str| builder().peer_cert_pin(Some(pin.to_string()));
    assert_eq!(check_peer_cert(pinned(PRESENTED_PIN)), 0);
    assert_ne!(check_peer_cert(pinned(OTHER_PIN)), 0);
    assert_ne!(check_peer_cert(builder().peer_cert_pin(None)), 0);
  }

  #[test]
  fn a_refused_certificate_is_described_by_its_pin_and_reason() {
    let vpn = builder().peer_cert_pin(Some(OTHER_PIN.to_string())).build().unwrap();
    assert_ne!(check_peer_cert_of(&vpn), 0);
    let rejection = vpn.peer_cert_rejection().unwrap();
    assert_eq!(rejection.pin, PRESENTED_PIN);
    assert_eq!(rejection.reason, "signer not found");
    assert_eq!(rejection.problem(), crate::CertificateProblem::Untrusted);
    let line = vpn.last_error_line().unwrap();
    assert!(
      line.contains(PRESENTED_PIN) && line.contains("signer not found"),
      "{line}"
    );

    for accepting in [
      builder().ignore_tls_errors(true),
      builder().peer_cert_pin(Some(PRESENTED_PIN.to_string())),
    ] {
      let vpn = accepting.build().unwrap();
      assert_eq!(check_peer_cert_of(&vpn), 0);
      assert_eq!(vpn.peer_cert_rejection(), None);
      assert_eq!(vpn.last_error_line(), None, "an accepted certificate is no error");
    }
  }

  #[test]
  fn a_pin_must_be_a_whole_sha256() {
    for pin in [
      "pin-sha256:AAAA",
      "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\u{e9}=",
      "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
      "",
    ] {
      assert!(builder().peer_cert_pin(Some(pin.to_string())).build().is_err(), "{pin}");
    }
    let vpn = builder()
      .peer_cert_pin(Some(PRESENTED_PIN.to_string()))
      .build()
      .unwrap();
    let servercert = unsafe { CStr::from_ptr(vpn.build_connect_options().servercert) };
    assert_eq!(servercert.to_str(), Ok(PRESENTED_PIN));
  }

  #[test]
  fn the_gateway_ip_family_is_4_6_or_the_systems_order() {
    for family in [0, 4, 6] {
      let vpn = builder().gateway_ip_family(family).build().unwrap();
      assert_eq!(vpn.build_connect_options().gateway_ip_family, u32::from(family));
    }
    for family in [1, 5, 10, 255] {
      assert!(builder().gateway_ip_family(family).build().is_err(), "{family}");
    }
  }

  #[test]
  fn the_attempt_keeps_the_errors_vpn_c_marks_and_without_pins() {
    use std::ffi::c_int;
    unsafe extern "C" {
      fn vpn_attempt_log(vpn: *mut c_void, level: c_int, message: *const c_char, keep: c_int);
    }
    let vpn = builder().build().unwrap();
    let user_data = &vpn as *const Vpn as *mut c_void;
    unsafe {
      vpn_attempt_log(
        user_data,
        0,
        c"Loading pkcs11:id=%01?pin-value=1234 failed\n".as_ptr(),
        1,
      );
      vpn_attempt_log(user_data, 1, c"Connected as 10.0.0.1\n".as_ptr(), 0);
      vpn_attempt_log(user_data, 0, c"Logout failed.\n".as_ptr(), 0);
    }
    assert_eq!(
      vpn.last_error_line().as_deref(),
      Some("Loading pkcs11:id=%01?pin-value=[**********] failed")
    );
  }

  #[test]
  fn the_host_id_reaches_openconnect() {
    let options = |builder: VpnBuilder| {
      let vpn = builder.build().unwrap();
      let host_id = vpn.build_connect_options().host_id;
      (!host_id.is_null()).then(|| unsafe { CStr::from_ptr(host_id) }.to_owned())
    };
    assert_eq!(options(builder()), None);
    assert_eq!(
      options(builder().host_id("deadbeef-0000".to_string())),
      Some(c"deadbeef-0000".to_owned())
    );
    assert_eq!(options(builder().host_id(None::<String>)), None);
  }

  #[test]
  fn only_a_refused_cookie_ends_the_session() {
    assert!(ConnectEnd::Exited(-libc::EPERM).session_ended());
    assert!(!ConnectEnd::Exited(-libc::EPIPE).session_ended());
    assert!(!ConnectEnd::Cancelled.session_ended());
  }

  #[test]
  fn request_cancel_reaches_only_the_vpn_connecting_on_this_thread() {
    let vpn = builder().build().unwrap();
    let other = builder().build().unwrap();
    request_cancel();
    {
      let _thread = ConnectThread::enter(&vpn);
      request_cancel();
    }
    assert!(vpn.attach_command_pipe(3), "the cancel is latched");
    assert!(!other.attach_command_pipe(3));
    other.detach_command_pipe();
  }

  #[test]
  fn callbacks_can_read_the_tunnel_through_a_weak_handle() {
    let vpn = Arc::new(builder().build().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(None));
    {
      let weak = Arc::downgrade(&vpn);
      let seen = Arc::clone(&seen);
      vpn.set_on_reconnected(move || {
        let vpn = weak.upgrade().unwrap();
        *seen.lock().unwrap() = Some((vpn.configuration(), vpn.transport(), vpn.statistics()));
      });
    }
    let configuration = Configuration {
      interface: "tun0".to_string(),
      ..Default::default()
    };
    vpn.tunnel_state().observe(configuration.clone());
    vpn.tunnel_state().set_transport(Transport::Tls);
    {
      let _thread = ConnectThread::enter(&vpn);
      vpn.on_reconnected();
    }
    assert_eq!(
      seen.lock().unwrap().take(),
      Some((Some(configuration), Some(Transport::Tls), None))
    );
  }

  /// A local port nothing listens on, so no gateway is contacted.
  fn unreachable_gateway() -> VpnBuilder {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
      .unwrap()
      .local_addr()
      .unwrap()
      .port();
    Vpn::builder(&format!("https://127.0.0.1:{port}/"), "authcookie=x")
      .script("/bin/sh".to_string())
      .reconnect_timeout(1)
  }

  fn spawn_connect(vpn: Arc<Vpn>) -> std::sync::mpsc::Receiver<ConnectEnd> {
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(vpn.connect(|_| panic!("connected to nothing"))));
    ended
  }

  fn connect_within(vpn: Arc<Vpn>, limit: std::time::Duration) -> ConnectEnd {
    spawn_connect(vpn).recv_timeout(limit).expect("the attempt did not end")
  }

  #[test]
  fn an_unreachable_gateway_ends_the_attempt_with_openconnects_error() {
    let vpn = Arc::new(unreachable_gateway().gateway_ip_family(4).build().unwrap());
    let end = connect_within(Arc::clone(&vpn), std::time::Duration::from_secs(30));
    assert!(matches!(end, ConnectEnd::Exited(code) if code < 0), "{end:?}");
    assert!(vpn.last_error_line().is_some());
    assert_eq!(vpn.configuration(), None);
    assert_eq!(vpn.statistics(), None, "no attempt runs");
  }

  /// A gateway that drops the tunnel's reconnect and never answers the logout
  /// that follows, as after a network loss.
  #[test]
  fn a_lost_session_keeps_its_cause_and_ends_once_the_logout_timed_out() {
    use std::os::fd::AsRawFd;
    use std::time::Instant;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
      drop(listener.accept());
      let unanswered = listener.accept();
      std::thread::sleep(Duration::from_secs(60));
      drop(unanswered);
    });
    let vpn = Arc::new(
      Vpn::builder(&format!("https://127.0.0.1:{port}/"), "authcookie=x")
        .script("/bin/sh".to_string())
        .reconnect_timeout(0)
        .build()
        .unwrap(),
    );
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
      let seen = Arc::clone(&seen);
      vpn.set_on_transport_changed(move |transport| seen.lock().unwrap().push(transport));
    }

    let (tunnel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let (done, ended) = std::sync::mpsc::channel();
    let started = Instant::now();
    let runner = Arc::clone(&vpn);
    std::thread::spawn(move || {
      let end = runner.attempt(|options| ffi::run_mainloop(options, tunnel.as_raw_fd()));
      done.send(end)
    });
    let end = ended
      .recv_timeout(Duration::from_secs(20))
      .expect("the logout was not given up");
    let elapsed = started.elapsed();

    assert!(
      matches!(end, ConnectEnd::Exited(code) if code < 0 && code != -libc::EPERM),
      "{end:?}"
    );
    assert!(
      (LOGOUT_TIMEOUT..LOGOUT_TIMEOUT + Duration::from_secs(2)).contains(&elapsed),
      "the attempt ended after {elapsed:?}"
    );
    assert_eq!(vpn.last_error_line().as_deref(), Some("Reconnect failed"));
    assert_eq!(vpn.transport(), Some(Transport::Tls));
    assert_eq!(*seen.lock().unwrap(), [Transport::Tls]);
  }

  #[test]
  fn the_logout_timeout_is_the_one_openconnect_keeps() {
    let gpst_bye = include_str!("../deps/openconnect/auth-globalprotect.c");
    let deadline = format!("https_deadline.tv_sec += {};", LOGOUT_TIMEOUT.as_secs());
    assert!(gpst_bye.contains(&deadline), "auth-globalprotect.c has no {deadline}");
  }

  /// A pause, then a disconnect, while a tunnel that is up reconnects to a
  /// gateway that drops every connection, or that never answers the TLS
  /// handshake, which GnuTLS alone would wait 40 s for.
  #[test]
  fn a_pause_is_reported_as_the_main_loop_resumes_before_the_gateway_answers() {
    use crate::test_gateway::read_client_hello;
    use std::os::fd::AsRawFd;
    use std::sync::mpsc;

    for mute in [false, true] {
      let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
      let port = listener.local_addr().unwrap().port();
      let (accepted, connections) = mpsc::channel();
      std::thread::spawn(move || {
        let mut unanswered = Vec::new();
        for stream in listener.incoming().flatten() {
          if mute {
            if !read_client_hello(&stream) {
              continue;
            }
            unanswered.push(stream);
          }
          if accepted.send(()).is_err() {
            break;
          }
        }
      });
      let vpn = Arc::new(
        Vpn::builder(&format!("https://127.0.0.1:{port}/"), "authcookie=x")
          .script("/bin/sh".to_string())
          .reconnect_timeout(60)
          .build()
          .unwrap(),
      );
      let (reconnected, reconnects) = mpsc::channel();
      vpn.set_on_reconnected(move || {
        let _ = reconnected.send(());
      });

      let (tunnel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
      let (done, ended) = mpsc::channel();
      let runner = Arc::clone(&vpn);
      std::thread::spawn(move || {
        let end = runner.attempt(|options| ffi::run_mainloop(options, tunnel.as_raw_fd()));
        done.send(end)
      });

      let gateway = if mute { "mute" } else { "dropping" };
      connections
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("{gateway}: the attempt did not reconnect"));
      vpn.pause();
      reconnects
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("{gateway}: the resume was not reported"));
      connections
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("{gateway}: the attempt did not reconnect after the resume"));
      vpn.disconnect();
      let end = ended
        .recv_timeout(LOGOUT_TIMEOUT + Duration::from_secs(2))
        .unwrap_or_else(|_| panic!("{gateway}: the attempt did not end"));

      assert_eq!(end, ConnectEnd::Cancelled, "{gateway}");
      assert!(reconnects.try_recv().is_err(), "{gateway}: reported twice");
    }
  }

  /// The vpnc-script applies the tunnel's settings at its setup only, so a
  /// reconnect keeps them, though the gateway then sends other ones.
  #[test]
  fn a_reconnect_keeps_the_settings_of_the_setup() {
    use crate::test_gateway::tunnel_gateway;
    use std::os::fd::AsRawFd;
    use std::sync::mpsc;

    let url = tunnel_gateway(
      "<response><ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask>\
       <dns><member>10.0.0.53</member></dns><access-routes><member>10.30.0.0/16</member></access-routes></response>",
    );
    let vpn = Arc::new(
      Vpn::builder(&url, "authcookie=x")
        .script("/bin/sh".to_string())
        .ignore_tls_errors(true)
        .build()
        .unwrap(),
    );
    let setup = Configuration {
      interface: "tun0".to_string(),
      included_routes: vec!["10.20.0.0/16".to_string()],
      ..Default::default()
    };
    {
      // This attempt has no setup of its own, so it takes one as its main
      // loop starts, before the reconnect.
      let weak = Arc::downgrade(&vpn);
      let setup = setup.clone();
      vpn.set_on_transport_changed(move |_| {
        let vpn = weak.upgrade().unwrap();
        if vpn.configuration().is_none() {
          vpn.tunnel_state().observe(setup.clone());
        }
      });
    }
    let (reconnected, reconnects) = mpsc::channel();
    vpn.set_on_reconnected(move || {
      let _ = reconnected.send(());
    });

    let (tunnel, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    let (done, ended) = mpsc::channel();
    let runner = Arc::clone(&vpn);
    std::thread::spawn(move || {
      let end = runner.attempt(|options| ffi::run_mainloop(options, tunnel.as_raw_fd()));
      done.send(end)
    });
    reconnects
      .recv_timeout(Duration::from_secs(10))
      .expect("the tunnel did not come back");
    assert_eq!(vpn.configuration(), Some(setup));

    vpn.disconnect();
    let end = ended
      .recv_timeout(LOGOUT_TIMEOUT + Duration::from_secs(2))
      .expect("the attempt did not end");
    assert_eq!(end, ConnectEnd::Cancelled);
  }

  /// The exit code of `child`, or `None` when it did not exit within `limit`,
  /// after which it is killed.
  fn exit_code_within(child: libc::pid_t, limit: Duration) -> Option<i32> {
    let started = std::time::Instant::now();
    let mut status = 0;
    // SAFETY: waits for, and at the limit kills, a child this test forked.
    unsafe {
      while libc::waitpid(child, &mut status, libc::WNOHANG) == 0 {
        if started.elapsed() > limit {
          libc::kill(child, libc::SIGKILL);
          libc::waitpid(child, &mut status, 0);
          return None;
        }
        std::thread::sleep(Duration::from_millis(10));
      }
    }
    libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status))
  }

  /// Another thread holds the attempt's state across the fork, as a
  /// statistics request does while it writes to the command pipe.
  #[test]
  fn a_forked_child_logs_without_the_locks_of_the_parents_threads() {
    use std::sync::mpsc;

    let vpn = Arc::new(builder().build().unwrap());
    let (locked, held) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let holder = {
      let vpn = Arc::clone(&vpn);
      std::thread::spawn(move || {
        vpn.tunnel_state().statistics(
          || {
            locked.send(()).unwrap();
            released.recv().unwrap();
            false
          },
          Duration::ZERO,
        )
      })
    };
    held.recv().unwrap();
    let child = ffi::progress_in_child(&vpn.build_connect_options());
    assert!(child > 0, "fork failed");
    let code = exit_code_within(child, Duration::from_secs(5));
    release.send(()).unwrap();
    holder.join().unwrap();

    assert_eq!(code, Some(0), "the child hung on a lock held at the fork");
  }

  #[test]
  fn a_disconnect_before_the_attempt_starts_cancels_it() {
    let vpn = Arc::new(unreachable_gateway().build().unwrap());
    vpn.disconnect();
    let end = connect_within(Arc::clone(&vpn), std::time::Duration::from_secs(30));
    assert_eq!(end, ConnectEnd::Cancelled);
    assert_eq!(vpn.last_error_line(), None, "openconnect never ran");
  }

  /// openconnect's code cannot tell them apart: a pause interrupts the same
  /// waits of the setup as a disconnect does. Either reaches the wait at once,
  /// also a TLS handshake, which GnuTLS alone would wait 40 s for.
  #[test]
  fn only_a_disconnect_ends_an_attempt_as_cancelled() {
    use crate::test_gateway::{Silence, silent_gateway};

    let disconnect: fn(&Vpn) = Vpn::disconnect;
    let pause: fn(&Vpn) = Vpn::pause;
    for (silence, command, expected) in [
      (Silence::Handshake, disconnect, ConnectEnd::Cancelled),
      (Silence::Handshake, pause, ConnectEnd::Exited(-libc::EIO)),
      (Silence::GetConfig, disconnect, ConnectEnd::Cancelled),
      (Silence::GetConfig, pause, ConnectEnd::Exited(-libc::EINTR)),
      (Silence::HipCheck, disconnect, ConnectEnd::Cancelled),
      (Silence::HipCheck, pause, ConnectEnd::Exited(-libc::EIO)),
    ] {
      let (url, waits) = silent_gateway(silence);
      let vpn = Arc::new(
        Vpn::builder(&url, "authcookie=x")
          .script("/bin/sh".to_string())
          .ignore_tls_errors(true)
          .build()
          .unwrap(),
      );
      let ended = spawn_connect(Arc::clone(&vpn));
      waits
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("{silence:?}, {expected:?}: the attempt did not reach the gateway"));
      command(&vpn);
      let end = ended
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("{silence:?}, {expected:?}: the attempt did not end"));
      assert_eq!(end, expected, "{silence:?}");
    }
  }

  #[test]
  #[ignore = "takes 40 s"]
  fn a_handshake_the_gateway_never_answers_fails_after_40_s() {
    use crate::test_gateway::{Silence, silent_gateway};
    use std::time::Instant;

    let (url, waits) = silent_gateway(Silence::Handshake);
    let vpn = Arc::new(
      Vpn::builder(&url, "authcookie=x")
        .script("/bin/sh".to_string())
        .build()
        .unwrap(),
    );
    let started = Instant::now();
    let ended = spawn_connect(vpn);
    waits.recv_timeout(Duration::from_secs(10)).expect("no handshake");
    let end = ended
      .recv_timeout(Duration::from_secs(50))
      .expect("the handshake was not given up");
    assert_eq!(end, ConnectEnd::Exited(-libc::EIO));
    let elapsed = started.elapsed();
    assert!(
      (Duration::from_secs(40)..Duration::from_secs(42)).contains(&elapsed),
      "the handshake was given up after {elapsed:?}"
    );
  }

  /// GnuTLS's system trust applies the distrust records of a p11-kit trust
  /// store; a CA file beside it, or turning it off, would not.
  #[test]
  fn tunnel_trusts_the_system_store_alone() {
    let vpn_c = include_str!("ffi/vpn.c");
    for call in ["openconnect_set_cafile", "openconnect_set_system_trust"] {
      assert!(!vpn_c.contains(call), "vpn.c calls {call}");
    }
  }

  #[test]
  fn nul_in_a_setting_fails_the_build_without_repeating_it() {
    let with_server = |server| Vpn::builder(server, "authcookie=x").script("/bin/sh".to_string());
    let with_cookie = |cookie| Vpn::builder("vpn.example.com", cookie).script("/bin/sh".to_string());
    for (setting, value, builder) in [
      ("user agent", "Mozilla", builder().user_agent("Mozilla\0".to_string())),
      (
        "key password",
        "hunter2",
        builder().key_password("hun\0ter2".to_string()),
      ),
      (
        "local hostname",
        "myhost",
        builder().local_hostname("myhost\0".to_string()),
      ),
      ("host ID", "deadbeef", builder().host_id("dead\0beef".to_string())),
      ("server", "example", with_server("vpn\0.example.com")),
      ("auth cookie", "s3cr3t", with_cookie("authcookie=s3cr3t\0")),
    ] {
      let Err(err) = builder.build() else {
        panic!("{setting} with a NUL was built");
      };
      let message = err.to_string();
      assert!(message.contains(setting), "{message}");
      assert!(!message.contains(value), "{message}");
    }
  }

  #[test]
  fn csd_wrapper_runs_with_the_users_primary_group() {
    let vpn = builder()
      .hip(true)
      .csd_wrapper("/bin/sh".to_string())
      .csd_uid(uzers::get_current_uid())
      .build()
      .unwrap();
    let options = vpn.build_connect_options();
    assert_eq!(options.csd_uid, uzers::get_current_uid());
    assert_eq!(options.csd_gid, uzers::get_current_gid());
  }

  unsafe extern "C" {
    fn openconnect_vpninfo_new(
      useragent: *const c_char,
      validate_peer_cert: *const c_void,
      write_new_config: *const c_void,
      process_auth_form: *const c_void,
      progress: *const c_void,
      privdata: *mut c_void,
    ) -> *mut c_void;
    fn openconnect_setup_csd(vpninfo: *mut c_void, uid: u32, silent: i32, wrapper: *const c_char) -> i32;
    fn openconnect_set_csd_gid(vpninfo: *mut c_void, gid: u32) -> i32;
    /// What openconnect's HIP/CSD child runs between fork and exec.
    fn set_csd_user(vpninfo: *mut c_void) -> i32;
    fn openconnect_set_loglevel(vpninfo: *mut c_void, level: i32);
    fn openconnect_set_cookie(vpninfo: *mut c_void, cookie: *const c_char) -> i32;
    fn openconnect_vpninfo_free(vpninfo: *mut c_void);
    /// Runs the HIP wrapper for `request` without contacting a gateway.
    fn openconnect_collect_gp_hip_report(
      vpninfo: *mut c_void,
      request: *const HipRequest,
      control: *const c_void,
      output: *mut c_char,
      capacity: usize,
      written: *mut usize,
    ) -> i32;
    fn openconnect_init_ssl() -> i32;
    fn openconnect_parse_url(vpninfo: *mut c_void, url: *const c_char) -> i32;
    fn openconnect_open_https(vpninfo: *mut c_void) -> i32;
    /// Renegotiates the HTTPS connection when `init` is 0.
    fn cstp_handshake(vpninfo: *mut c_void, init: u32) -> i32;
  }

  /// `struct openconnect_gp_hip_request`.
  #[repr(C)]
  struct HipRequest {
    cookie: *const c_char,
    client_ip: *const c_char,
    client_ipv6: *const c_char,
    md5: *const c_char,
    client_version: *const c_char,
    client_os: *const c_char,
    os_version: *const c_char,
    host_id: *const c_char,
    local_hostname: *const c_char,
  }

  extern "C" fn accept_any_certificate(_privdata: *mut c_void, _reason: *const c_char) -> i32 {
    0
  }

  /// A failed renegotiation leaves the socket to `openconnect_close_https()`,
  /// which also forgets `ssl_fd`. Closing it before closed it twice.
  #[test]
  fn a_refused_renegotiation_keeps_the_socket_until_the_connection_closes() {
    use crate::test_gateway::renegotiation_refusing_gateway;

    let (url, closes) = renegotiation_refusing_gateway();
    let url = CString::new(url).unwrap();
    let null = std::ptr::null();
    // SAFETY: a fresh vpninfo that logs nothing, takes the test gateway's
    // certificate and is freed after use.
    let (renegotiated, closed) = unsafe {
      let vpninfo = openconnect_vpninfo_new(
        c"test".as_ptr(),
        accept_any_certificate as *const c_void,
        null,
        null,
        null,
        std::ptr::null_mut(),
      );
      assert!(!vpninfo.is_null());
      openconnect_set_loglevel(vpninfo, -1);
      assert_eq!(openconnect_init_ssl(), 0);
      assert_eq!(openconnect_parse_url(vpninfo, url.as_ptr()), 0);
      assert_eq!(openconnect_open_https(vpninfo), 0);
      let renegotiated = cstp_handshake(vpninfo, 0);
      let closed = closes.recv_timeout(Duration::from_secs(5));
      openconnect_vpninfo_free(vpninfo);
      (renegotiated, closed)
    };
    assert_eq!(renegotiated, -libc::EIO);
    assert_eq!(closed, Ok(false), "the failed renegotiation closed the socket");
  }

  #[test]
  fn freeing_a_vpninfo_without_a_command_pipe_keeps_descriptor_0() {
    let open = || unsafe { libc::fcntl(0, libc::F_GETFD) } != -1;
    assert!(open(), "the test runs with descriptor 0 open");
    let null = std::ptr::null();
    // SAFETY: a fresh vpninfo, freed at once.
    unsafe {
      let vpninfo = openconnect_vpninfo_new(c"test".as_ptr(), null, null, null, null, std::ptr::null_mut());
      assert!(!vpninfo.is_null());
      openconnect_vpninfo_free(vpninfo);
    }
    assert!(open());
  }

  #[test]
  fn hip_wrapper_gets_no_secret_part_of_the_cookie() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let args = dir.path().join("args");
    let wrapper = dir.path().join("hipreport.sh");
    let record = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 1\n", args.display());
    std::fs::write(&wrapper, record).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();
    let wrapper = CString::new(wrapper.to_str().unwrap()).unwrap();
    let cookie = c"authcookie=s3cr3t&persistent-cookie=0123abcd&portal=portal.example.com&user=jdoe&domain=EXAMPLE&\
                   preferred-ip=10.0.0.2&computer=host";
    let request = HipRequest {
      cookie: cookie.as_ptr(),
      client_ip: c"10.0.0.2".as_ptr(),
      client_ipv6: std::ptr::null(),
      md5: c"0123456789abcdef0123456789abcdef".as_ptr(),
      client_version: c"6.3.0-33".as_ptr(),
      client_os: c"Linux".as_ptr(),
      os_version: c"Linux".as_ptr(),
      host_id: std::ptr::null(),
      local_hostname: std::ptr::null(),
    };
    let mut report = [0 as c_char; 1024];
    let mut written = 0;
    let null = std::ptr::null();
    // SAFETY: a fresh vpninfo that logs nothing (no callback, level below
    // errors), runs the wrapper as this user and is freed after use. The
    // report buffer has room for the terminator past its capacity.
    let ret = unsafe {
      let vpninfo = openconnect_vpninfo_new(c"test".as_ptr(), null, null, null, null, std::ptr::null_mut());
      assert!(!vpninfo.is_null());
      openconnect_set_loglevel(vpninfo, -1);
      assert_eq!(openconnect_set_cookie(vpninfo, cookie.as_ptr()), 0);
      assert_eq!(openconnect_setup_csd(vpninfo, libc::getuid(), 1, wrapper.as_ptr()), 0);
      openconnect_set_csd_gid(vpninfo, libc::getgid());
      let ret = openconnect_collect_gp_hip_report(
        vpninfo,
        &request,
        null,
        report.as_mut_ptr(),
        report.len() - 1,
        &mut written,
      );
      openconnect_vpninfo_free(vpninfo);
      ret
    };

    // The wrapper fails on purpose, so no report is collected.
    assert_eq!((ret, written), (-libc::EINVAL, 0));
    let args = std::fs::read_to_string(&args).expect("the wrapper did not run");
    let given = args.lines().skip_while(|arg| *arg != "--cookie").nth(1);
    let expected = "portal=portal.example.com&user=jdoe&domain=EXAMPLE&preferred-ip=10.0.0.2&computer=host";
    assert_eq!(given, Some(expected), "{args}");
    assert!(!args.contains("s3cr3t") && !args.contains("0123abcd"), "{args}");
  }

  #[test]
  #[ignore = "needs root: runs the wrapper as another user"]
  fn csd_wrapper_keeps_only_its_stdout() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    // The user who ran sudo (whose home exists), else nobody.
    let user = std::env::var("SUDO_UID")
      .ok()
      .and_then(|uid| uzers::get_user_by_uid(uid.parse().ok()?))
      .or_else(|| uzers::get_user_by_name("nobody"))
      .expect("an unprivileged user");
    let (uid, gid) = (user.uid(), user.primary_group_id());
    let null = std::ptr::null();
    // SAFETY: a fresh vpninfo, of which set_csd_user reads only the CSD user.
    let vpninfo = unsafe {
      let vpninfo = openconnect_vpninfo_new(c"test".as_ptr(), null, null, null, null, std::ptr::null_mut());
      assert!(!vpninfo.is_null());
      openconnect_setup_csd(vpninfo, uid, 1, c"/bin/sh".as_ptr());
      openconnect_set_csd_gid(vpninfo, gid);
      vpninfo as usize
    };
    let zero = std::fs::File::open("/dev/zero").unwrap();
    // SAFETY: a duplicate that, unlike std's descriptors, survives exec.
    let inherited = unsafe { libc::fcntl(zero.as_raw_fd(), libc::F_DUPFD, 100) };
    assert!(inherited >= 100);

    let report = format!(
      "id -u; id -g; id -G; readlink /proc/$$/fd/0 /proc/$$/fd/2; test -e /proc/$$/fd/{inherited} && echo open || echo closed"
    );
    let mut wrapper = Command::new("/bin/sh");
    wrapper
      .args(["-c", &report])
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit());
    // SAFETY: the same step, at the same point, as openconnect's own child.
    unsafe {
      wrapper.pre_exec(move || match set_csd_user(vpninfo as *mut c_void) {
        0 => Ok(()),
        err => Err(std::io::Error::from_raw_os_error(-err)),
      });
    }
    let output = wrapper.output().unwrap();
    // SAFETY: closes the duplicate made above.
    unsafe { libc::close(inherited) };

    let report = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{report}");
    let (uid, gid) = (uid.to_string(), gid.to_string());
    let expected = [&uid, &gid, &gid, "/dev/null", "/dev/null", "closed"];
    assert_eq!(report.lines().collect::<Vec<_>>(), expected);
  }

  #[test]
  fn csd_wrapper_needs_a_passwd_entry_and_never_gets_group_root() {
    assert!(csd_group_of(1000, None).is_err());
    assert!(csd_group_of(5, Some(0)).is_err());
    assert_eq!(csd_group_of(0, Some(0)).unwrap(), 0);
    assert_eq!(csd_group_of(1000, Some(1000)).unwrap(), 1000);

    let unknown = u32::MAX - 1;
    assert!(
      builder()
        .hip(true)
        .csd_uid(unknown)
        .csd_wrapper("/bin/sh".to_string())
        .build()
        .is_err()
    );
    assert!(builder().csd_uid(unknown).build().is_ok());
  }

  #[test]
  fn maps_session_info_from_callback_payload() {
    let message = CString::new("Session expires soon").unwrap();
    let raw = ffi::VpnSessionInfoRaw {
      auth_expiration: 0,
      lifetime_secs: 43_200,
      user_expires: 1_776_828_409,
      lifetime_warning_prior: 1_800,
      lifetime_warning_message: message.as_ptr(),
      tun_name: std::ptr::null(),
      ipaddr: std::ptr::null(),
      ipaddr6: std::ptr::null(),
    };

    let info = session_info_from_raw(&raw);

    assert_eq!(info.lifetime_secs, Some(43_200));
    assert_eq!(info.user_expires, Some(1_776_828_409));
    assert_eq!(
      info.lifetime_warning,
      Some(VpnSessionWarning {
        prior_secs: 1_800,
        message: "Session expires soon".to_string(),
      })
    );
  }

  #[test]
  fn falls_back_to_auth_expiration_when_user_expires_is_absent() {
    let raw = ffi::VpnSessionInfoRaw {
      auth_expiration: 1_776_828_409,
      lifetime_secs: 0,
      user_expires: 0,
      lifetime_warning_prior: 0,
      lifetime_warning_message: std::ptr::null(),
      tun_name: std::ptr::null(),
      ipaddr: std::ptr::null(),
      ipaddr6: std::ptr::null(),
    };

    let info = session_info_from_raw(&raw);

    assert_eq!(info.user_expires, Some(1_776_828_409));
    assert_eq!(info.lifetime_secs, None);
    assert_eq!(info.lifetime_warning, None);
  }
}
