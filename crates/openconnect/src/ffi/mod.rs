mod gateway;
mod tunnel;

use crate::Vpn;
use log::{debug, info, trace, warn};
use std::borrow::Cow;
use std::ffi::{CStr, c_char, c_int, c_long, c_void};
use std::io;
use std::os::fd::RawFd;

/// ConnectOptions struct for FFI, the field names and order must match the C definition.
#[repr(C)]
#[derive(Debug)]
pub(crate) struct ConnectOptions {
  pub user_data: *mut c_void,

  pub server: *const c_char,
  pub cookie: *const c_char,

  pub user_agent: *const c_char,
  pub os: *const c_char,
  pub os_version: *const c_char,
  pub client_version: *const c_char,
  pub local_hostname: *const c_char,
  pub host_id: *const c_char,

  pub script: *const c_char,
  pub interface: *const c_char,
  pub script_tun: u32,

  pub certificate: *const c_char,
  pub sslkey: *const c_char,
  pub key_password: *const c_char,
  pub servercert: *const c_char,

  pub csd_uid: u32,
  pub csd_gid: u32,
  pub csd_wrapper: *const c_char,

  pub reconnect_timeout: u32,
  pub mtu: u32,
  pub disable_ipv6: u32,
  pub no_dtls: u32,

  pub dpd_interval: u32,
  pub no_xmlpost: u32,

  pub dns_domains: *const c_char,

  pub ignore_tls_errors: u32,

  pub gateway_ip_family: u32,
}

#[repr(C)]
#[derive(Debug)]
pub(crate) struct VpnSessionInfoRaw {
  pub auth_expiration: c_long,
  pub lifetime_secs: c_int,
  pub user_expires: c_long,
  pub lifetime_warning_prior: c_int,
  pub lifetime_warning_message: *const c_char,
  pub tun_name: *const c_char,
  pub ipaddr: *const c_char,
  pub ipaddr6: *const c_char,
}

#[link(name = "vpn")]
unsafe extern "C" {
  #[link_name = "vpn_connect"]
  fn vpn_connect(
    options: *const ConnectOptions,
    callback: extern "C" fn(i32, *const VpnSessionInfoRaw, *mut c_void),
  ) -> c_int;

  fn vpn_write_cancel(fd: RawFd) -> c_int;
  fn vpn_write_pause(fd: RawFd) -> c_int;
  fn vpn_write_statistics(fd: RawFd) -> c_int;

  #[cfg(test)]
  #[link_name = "vpn_check_peer_cert"]
  fn vpn_check_peer_cert(options: *const ConnectOptions, reason: *const c_char) -> c_int;

  #[cfg(test)]
  #[link_name = "vpn_run_mainloop"]
  fn vpn_run_mainloop(options: *const ConnectOptions, tun_fd: c_int) -> c_int;

  #[cfg(test)]
  fn vpn_progress_in_child(options: *const ConnectOptions) -> libc::pid_t;
}

/// `vpn_connect` result when the server certificate failed verification
/// before the tunnel came up (`VPN_PEER_CERT_REJECTED` in vpn.h).
pub(crate) const PEER_CERT_REJECTED: i32 = 2;

pub(crate) fn connect(options: &ConnectOptions) -> i32 {
  unsafe { vpn_connect(options, on_vpn_connected) }
}

/// A command for openconnect's main loop on the attempt's command pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
  Cancel,
  Pause,
  Statistics,
}

/// Write `command` to the command pipe `fd`, which must be attached.
pub(crate) fn write_command(fd: RawFd, command: Command) -> io::Result<()> {
  // SAFETY: plain writes of one byte to a descriptor the caller keeps open.
  let error = unsafe {
    match command {
      Command::Cancel => vpn_write_cancel(fd),
      Command::Pause => vpn_write_pause(fd),
      Command::Statistics => vpn_write_statistics(fd),
    }
  };
  match error {
    0 => Ok(()),
    error => Err(io::Error::from_raw_os_error(error)),
  }
}

/// What the tunnel's certificate callback answers under `options`.
#[cfg(test)]
pub(crate) fn check_peer_cert(options: &ConnectOptions, reason: &CStr) -> i32 {
  unsafe { vpn_check_peer_cert(options, reason.as_ptr()) }
}

/// Run the main loop of an attempt whose tunnel is up on `tun_fd`, which the
/// caller keeps open, but whose connection to the gateway is gone.
#[cfg(test)]
pub(crate) fn run_mainloop(options: &ConnectOptions, tun_fd: RawFd) -> i32 {
  unsafe { vpn_run_mainloop(options, tun_fd) }
}

/// Fork a child that logs an error through the attempt's progress callback,
/// as openconnect's HIP child does before its exec; returns the child's pid.
#[cfg(test)]
pub(crate) fn progress_in_child(options: &ConnectOptions) -> libc::pid_t {
  unsafe { vpn_progress_in_child(options) }
}

/// Run `action` on the `Vpn` whose connect handed `vpn` to the C side as its
/// user data; every caller below is invoked synchronously by that connect.
pub(crate) fn with_vpn(vpn: *mut c_void, action: impl FnOnce(&Vpn)) {
  if vpn.is_null() {
    return;
  }
  action(unsafe { &*(vpn as *const Vpn) });
}

extern "C" fn on_vpn_connected(pipe_fd: i32, session_info: *const VpnSessionInfoRaw, vpn: *mut c_void) {
  with_vpn(vpn, |vpn| {
    vpn.on_connected(pipe_fd, crate::vpn::session_info_from_raw(session_info))
  });
}

// Called from C each time openconnect's TLS reconnect succeeded
// (reconnected_handler in vpn.c), and as a paused main loop resumes
// (run_mainloop).
#[unsafe(no_mangle)]
extern "C" fn vpn_on_reconnected(vpn: *mut c_void) {
  with_vpn(vpn, Vpn::on_reconnected);
}

#[unsafe(no_mangle)]
extern "C" fn vpn_attach_command_pipe(vpn: *mut c_void, fd: c_int) -> c_int {
  let mut cancelled = false;
  with_vpn(vpn, |vpn| cancelled = vpn.attach_command_pipe(fd));
  cancelled.into()
}

#[unsafe(no_mangle)]
extern "C" fn vpn_detach_command_pipe(vpn: *mut c_void) {
  with_vpn(vpn, Vpn::detach_command_pipe);
}

/// Redact the PIN carried by a `pin-value=` parameter in a `pkcs11:` URI.
///
/// Both vpn.c ("Setting client certificate: <uri>") and libopenconnect itself
/// ("Using client certificate '<uri>'", openssl.c/gnutls.c) log the URI
/// verbatim, and this crate is also used by binaries whose logger has no
/// redaction layer (gpclient). Every C-side message passes through `vpn_log`,
/// so the PIN is scrubbed at this single boundary (GPS-22). The value runs to
/// the next `&` or whitespace, as in gpapi's `redact_pkcs11_pin`: a PIN may
/// hold `;`, `?` and quotes. Returns `None` when the message carries no PIN,
/// so the hot path stays allocation-free.
fn redact_pin_value(message: &str) -> Option<String> {
  const NEEDLE: &str = "pin-value=";
  if !message.contains(NEEDLE) {
    return None;
  }
  let mut out = String::with_capacity(message.len());
  let mut rest = message;
  while let Some(pos) = rest.find(NEEDLE) {
    let value_start = pos + NEEDLE.len();
    out.push_str(&rest[..value_start]);
    out.push_str("[**********]");
    let tail = &rest[value_start..];
    let value_len = tail.find(|c: char| c == '&' || c.is_whitespace()).unwrap_or(tail.len());
    rest = &tail[value_len..];
  }
  out.push_str(rest);
  Some(out)
}

/// A C-side message as it is logged: one line, without a PIN.
fn loggable(message: &CStr) -> Cow<'_, str> {
  match message.to_string_lossy() {
    Cow::Borrowed(text) => {
      let text = text.trim_end_matches('\n');
      redact_pin_value(text).map_or(Cow::Borrowed(text), Cow::Owned)
    }
    Cow::Owned(text) => {
      let text = text.trim_end_matches('\n');
      Cow::Owned(redact_pin_value(text).unwrap_or_else(|| text.to_owned()))
    }
  }
}

// level: 0 = error, 1 = info, 2 = debug, 3 = trace
// map the error level log in openconnect to the warning level
fn write_log(level: c_int, message: &str) {
  match level {
    0 => warn!("{}", message),
    1 => info!("{}", message),
    2 => debug!("{}", message),
    3 => trace!("{}", message),
    _ => {
      warn!(
        "Unknown log level: {}, enable DEBUG log level to see more details",
        level
      );
      debug!("{}", message);
    }
  }
}

/// Logger for vpn.c's own messages.
#[unsafe(no_mangle)]
extern "C" fn vpn_log(level: c_int, message: *const c_char) {
  let message = unsafe { CStr::from_ptr(message) };
  write_log(level, &loggable(message));
}

/// Logger for the messages of one connect attempt, which also keeps the
/// error lines vpn.c marks with `keep`.
#[unsafe(no_mangle)]
extern "C" fn vpn_attempt_log(vpn: *mut c_void, level: c_int, message: *const c_char, keep: c_int) {
  let message = unsafe { CStr::from_ptr(message) };
  let message = loggable(message);
  write_log(level, &message);
  if keep != 0 {
    with_vpn(vpn, |vpn| vpn.record_error_line(&message));
  }
}

#[cfg(test)]
mod tests {
  use super::{loggable, redact_pin_value};

  #[test]
  fn redacts_libopenconnect_client_cert_line() {
    // openssl.c:692/847, gnutls.c:1682 — logged at INFO on every connect.
    let line = "Using client certificate 'pkcs11:token=PIV;id=%03?pin-value=123456'";
    let redacted = redact_pin_value(line).expect("must redact");
    assert!(!redacted.contains("123456"), "PIN leaked: {redacted}");
    assert_eq!(
      redacted,
      "Using client certificate 'pkcs11:token=PIV;id=%03?pin-value=[**********]"
    );
  }

  #[test]
  fn redacts_pins_with_delimiters_whole() {
    for pin in ["12;34", "ab?cd", "x'y\"z", "a)b(c"] {
      let line = format!("Setting client certificate: pkcs11:id=%03?pin-value={pin} (from the request)");
      assert_eq!(
        redact_pin_value(&line).expect("must redact"),
        "Setting client certificate: pkcs11:id=%03?pin-value=[**********] (from the request)",
        "{pin}"
      );
    }
  }

  #[test]
  fn redacts_vpn_c_setting_cert_line() {
    // vpn.c "Setting client certificate: <uri>" — value runs to end of string.
    let line = "Setting client certificate: pkcs11:id=%03?pin-value=987654";
    let redacted = redact_pin_value(line).expect("must redact");
    assert!(!redacted.contains("987654"), "PIN leaked: {redacted}");
    assert!(redacted.ends_with("pin-value=[**********]"));
  }

  #[test]
  fn redacts_multiple_occurrences() {
    let redacted = redact_pin_value("cert pin-value=1&x key pin-value=2").expect("must redact");
    assert_eq!(redacted, "cert pin-value=[**********]&x key pin-value=[**********]");
  }

  #[test]
  fn leaves_pinless_messages_alone() {
    assert!(redact_pin_value("Using client certificate 'pkcs11:token=PIV;id=%03'").is_none());
    assert!(redact_pin_value("Connected as 10.0.0.1, using SSL").is_none());
  }

  #[test]
  fn logged_lines_lose_the_newline_and_the_pin_and_survive_bad_utf8() {
    assert_eq!(loggable(c"Logout successful.\n"), "Logout successful.");
    assert_eq!(
      loggable(c"key pkcs11:id=%01?pin-value=1234\n"),
      "key pkcs11:id=%01?pin-value=[**********]"
    );
    assert_eq!(
      loggable(c"Gateway says \xff pin-value=99\n"),
      "Gateway says \u{fffd} pin-value=[**********]"
    );
  }
}
