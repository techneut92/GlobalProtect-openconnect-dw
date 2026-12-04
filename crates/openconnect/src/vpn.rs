use std::{
  ffi::{CStr, CString, c_char},
  fmt,
  sync::{Arc, RwLock},
};

use log::info;

use crate::ffi;
use crate::vpn_utils::{check_executable, find_csd_wrapper, find_vpnc_script};

type OnConnectedCallback = Arc<RwLock<Option<Box<dyn FnOnce(VpnSessionInfo) + 'static + Send + Sync>>>>;
/// Unlike the connected callback this can fire many times (once per successful
/// internal reconnect), so it is `Fn` and never taken.
type OnReconnectedCallback = Arc<RwLock<Option<Box<dyn Fn() + 'static + Send + Sync>>>>;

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

  callback: OnConnectedCallback,
  reconnected_callback: OnReconnectedCallback,
}

/// How [`Vpn::connect`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectEnd {
  /// The server certificate failed verification, so the tunnel never came up.
  PeerCertRejected,
  /// Any other end, with openconnect's return code.
  Exited(i32),
}

impl Vpn {
  pub fn builder(server: &str, cookie: &str) -> VpnBuilder {
    VpnBuilder::new(server, cookie)
  }

  pub fn connect(&self, on_connected: impl FnOnce(VpnSessionInfo) + 'static + Send + Sync) -> ConnectEnd {
    self.callback.write().unwrap().replace(Box::new(on_connected));
    let options = self.build_connect_options();

    match ffi::connect(&options) {
      ffi::PEER_CERT_REJECTED => ConnectEnd::PeerCertRejected,
      code => ConnectEnd::Exited(code),
    }
  }

  /// Register a callback fired each time openconnect re-establishes the tunnel
  /// after an internal reconnect (DPD failure, or a [`pause`](Self::pause)).
  pub fn set_on_reconnected(&self, on_reconnected: impl Fn() + 'static + Send + Sync) {
    self
      .reconnected_callback
      .write()
      .unwrap()
      .replace(Box::new(on_reconnected));
  }

  pub(crate) fn on_connected(&self, pipe_fd: i32, session_info: VpnSessionInfo) {
    info!("Connected to VPN, pipe_fd: {}", pipe_fd);

    if let Some(callback) = self.callback.write().unwrap().take() {
      callback(session_info);
    }
  }

  pub(crate) fn on_reconnected(&self) {
    info!("VPN tunnel re-established");

    if let Some(callback) = self.reconnected_callback.read().unwrap().as_ref() {
      callback();
    }
  }

  pub fn disconnect(&self) {
    ffi::disconnect();
  }

  /// Force an immediate teardown-and-reconnect of the tunnel, reusing the
  /// existing cookie (no re-auth). Used on resume from sleep, where waiting
  /// for DPD to notice the dead peer takes minutes.
  pub fn pause(&self) {
    ffi::pause();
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
    }
  }

  fn option_to_ptr(option: &Option<CString>) -> *const c_char {
    match option {
      Some(value) => value.as_ptr(),
      None => std::ptr::null(),
    }
  }
}

/// Cancel the **current** connection without a [`Vpn`] handle, by writing to the
/// live openconnect command pipe (a process global). Intended for the connected
/// callback: if the user asked to disconnect while a tunnel was being
/// re-established, that request can be lost against the previous session's
/// pipe; calling this once the new session's pipe is live cancels it cleanly.
/// A no-op unless a connection is active.
pub fn request_cancel() {
  ffi::disconnect();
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

      script: c_string("vpnc-script", &script)?,
      interface: opt_c_string("interface", self.interface.as_deref())?,
      script_tun: self.script_tun,

      certificate: opt_c_string("client certificate", self.certificate.as_deref())?,
      sslkey: opt_c_string("client key", self.sslkey.as_deref())?,
      key_password: opt_c_string("key password", self.key_password.as_deref())?,
      servercert: None,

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

      callback: Default::default(),
      reconnected_callback: Default::default(),
    })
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
    let vpn = builder.build().unwrap();
    ffi::check_peer_cert(&vpn.build_connect_options(), c"signer not found")
  }

  #[test]
  fn failed_server_certificate_is_refused_unless_tls_errors_are_ignored() {
    assert_ne!(check_peer_cert(builder()), 0);
    assert_ne!(check_peer_cert(builder().ignore_tls_errors(false)), 0);
    assert_eq!(check_peer_cert(builder().ignore_tls_errors(true)), 0);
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
    /// Runs the HIP wrapper and submits its report, unless it fails.
    fn run_hip_script(vpninfo: *mut c_void) -> i32;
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
    let null = std::ptr::null();
    // SAFETY: a fresh vpninfo that logs nothing (no callback, level below
    // errors), runs the wrapper as this user and is freed after use.
    let ret = unsafe {
      let vpninfo = openconnect_vpninfo_new(c"test".as_ptr(), null, null, null, null, std::ptr::null_mut());
      assert!(!vpninfo.is_null());
      openconnect_set_loglevel(vpninfo, -1);
      assert_eq!(openconnect_set_cookie(vpninfo, cookie.as_ptr()), 0);
      openconnect_setup_csd(vpninfo, libc::getuid(), 1, wrapper.as_ptr());
      openconnect_set_csd_gid(vpninfo, libc::getgid());
      let ret = run_hip_script(vpninfo);
      openconnect_vpninfo_free(vpninfo);
      ret
    };

    // The wrapper fails on purpose, so no report is submitted.
    assert_eq!(ret, -libc::EINVAL);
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
