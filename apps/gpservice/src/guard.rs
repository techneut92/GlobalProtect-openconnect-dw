//! Checks on the caller-supplied parts of a request, applied once at the D-Bus
//! boundary before gpservice acts on them as root: the programs it would run,
//! the files it would read, the PKCS#11 URIs it would hand to the TLS stack
//! and the texts it would pass on, which may hold no control character.
//! Caller paths are resolved and opened with the caller's own rights, a
//! caller file is read once that way into memory, and a rejection tells the
//! caller nothing that only root can see. Every consumer
//! (prelogin, gateway login, tunnel, reconnects) reads the [`Vetted`] result,
//! never the raw request fields.

use std::ffi::{CStr, CString};
use std::fmt;
use std::fs;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use gp_protocol::v5::{AuthCredential, ConnectArgs, ConnectAuthRequest, ConnectRequest, ProbeRequest};
use gp_protocol::{
  AuthCredential as WireCredential, ClientCertificate, ConnectAuthRequest as WireRequest, Failure, FailureKind,
  GatewayMode, RejectedField, Secret, Target,
};
use gpapi::utils::pkcs11::{Pkcs11Component, is_pkcs11_uri, pkcs11_attribute_names};
use gpapi::utils::redact::redact_pkcs11_pin;
#[cfg(not(any(target_arch = "x86", target_arch = "arm")))]
use libc::{SYS_setgroups as SYS_SETGROUPS, SYS_setresgid as SYS_SETRESGID, SYS_setresuid as SYS_SETRESUID};
#[cfg(any(target_arch = "x86", target_arch = "arm"))]
use libc::{SYS_setgroups32 as SYS_SETGROUPS, SYS_setresgid32 as SYS_SETRESGID, SYS_setresuid32 as SYS_SETRESUID};
use libc::{c_int, c_long};
use log::warn;

use crate::failure;

/// The only directories a caller-chosen vpnc-script or CSD wrapper may live in.
/// `/usr/libexec/gpclient` holds the scripts this project's packages install.
pub(crate) const TRUSTED_PROGRAM_DIRS: &[&str] = &[
  "/etc/vpnc",
  "/usr/share/vpnc-scripts",
  "/usr/libexec/vpnc-scripts",
  "/etc/gpservice/scripts",
  "/usr/libexec/gpclient",
];

/// The RFC 7512 attributes that pick a token or an object, the only ones a
/// `pkcs11:` URI may have before its `?`; after it only `pin-value` is
/// accepted. So the PKCS#11 stack loads only the system's registered modules
/// and reads no PIN source.
const PKCS11_PATH_ATTRIBUTES: &[&str] = &[
  "token",
  "manufacturer",
  "serial",
  "model",
  "library-manufacturer",
  "library-description",
  "library-version",
  "object",
  "type",
  "id",
  "slot-description",
  "slot-manufacturer",
  "slot-id",
];
const PKCS11_PIN_VALUE: &str = "pin-value";
/// The RFC 7512 query attributes, named in a rejection; other names are not
/// repeated, as they may be part of a misplaced PIN.
const PKCS11_QUERY_ATTRIBUTES: &[&str] = &[PKCS11_PIN_VALUE, "pin-source", "module-name", "module-path"];

/// How long a check waits for the helper that acts as the caller, which
/// resolves a path and reads a file, so one that stalls (e.g. on a FUSE
/// mount the caller serves) fails the check.
const HELPER_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest client certificate or key file accepted, in MiB.
const MAX_CREDENTIAL_MIB: usize = 1;
/// What [`copy_regular_file`] fails with for a file that is not regular;
/// none of the calls it makes return this.
const NOT_REGULAR: c_int = libc::ESPIPE;

/// The authorised D-Bus caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Caller {
  pub uid: u32,
}

impl Caller {
  /// Run `open` with the caller's own rights over the filesystem and return
  /// what it opened: directly when the caller is this process's user,
  /// otherwise in a [`helper`] process that becomes the caller, so the kernel
  /// checks every directory, group and ACL as it would for the caller. The
  /// outer error means `open` did not run as the caller.
  fn with_own_rights(self, open: impl FnOnce() -> io::Result<OwnedFd>) -> io::Result<io::Result<OwnedFd>> {
    // SAFETY: geteuid has no preconditions.
    if self.uid == unsafe { libc::geteuid() } {
      return Ok(open());
    }
    Identity::of(self.uid)
      .and_then(|mut identity| helper(HELPER_TIMEOUT, || identity.assume(), open))
      .map_err(|err| io::Error::new(err.kind(), format!("cannot act as uid {}: {err}", self.uid)))
  }
}

/// The credentials a login gives a user: its uid, primary group and groups.
struct Identity {
  uid: libc::uid_t,
  gid: libc::gid_t,
  /// Sorted, to compare with what the kernel reports.
  groups: Vec<libc::gid_t>,
  /// Room for getgroups(2) in the helper, which must not allocate.
  seen: Vec<libc::gid_t>,
}

impl Identity {
  fn new(uid: libc::uid_t, gid: libc::gid_t, mut groups: Vec<libc::gid_t>) -> Self {
    groups.sort_unstable();
    let seen = vec![0; groups.len() + 1];
    Self { uid, gid, groups, seen }
  }

  fn of(uid: u32) -> io::Result<Self> {
    let unknown = || io::Error::new(io::ErrorKind::NotFound, "no passwd entry");
    let user = uzers::get_user_by_uid(uid).ok_or_else(unknown)?;
    let gid = user.primary_group_id();
    // An id of -1 tells setres[ug]id to leave it unchanged.
    if uid == libc::uid_t::MAX || gid == libc::gid_t::MAX {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, "reserved id"));
    }
    let name = CString::new(user.name().as_bytes())?;
    Ok(Self::new(uid, gid, group_list(&name, gid, 64)?))
  }

  /// In the helper: become this identity, and fail unless every uid, gid and
  /// group took. Raw syscalls only, as the helper requires.
  fn assume(&mut self) -> io::Result<()> {
    let (uid, gid) = (self.uid as c_long, self.gid as c_long);
    // SAFETY: credential syscalls with plain ids and a group list that
    // outlives the call.
    unsafe {
      cvt(libc::syscall(SYS_SETGROUPS, self.groups.len(), self.groups.as_ptr()))?;
      cvt(libc::syscall(SYS_SETRESGID, gid, gid, gid))?;
      cvt(libc::syscall(SYS_SETRESUID, uid, uid, uid))?;
    }
    if !self.holds() {
      return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    Ok(())
  }

  /// Whether this process has exactly this identity: real, effective and
  /// saved ids, and the group list.
  fn holds(&mut self) -> bool {
    let (mut uids, mut gids) = ([0; 3], [0; 3]);
    let ([ruid, euid, suid], [rgid, egid, sgid]) = (&mut uids, &mut gids);
    // SAFETY: out-parameters, and a buffer of the length passed.
    let (ids, count) = unsafe {
      (
        libc::getresuid(ruid, euid, suid) == 0 && libc::getresgid(rgid, egid, sgid) == 0,
        libc::getgroups(self.seen.len() as c_int, self.seen.as_mut_ptr()),
      )
    };
    // The kernel orders groups by their id outside any user namespace; an
    // in-place sort does not allocate.
    let groups = usize::try_from(count).ok().and_then(|count| self.seen.get_mut(..count));
    let groups = groups.map(|groups| {
      groups.sort_unstable();
      &*groups
    });
    ids && uids == [self.uid; 3] && gids == [self.gid; 3] && groups == Some(&self.groups[..])
  }
}

/// Every group of user `name` with primary group `gid`, however many: the
/// buffer starts at `capacity` and grows to the count getgrouplist(3)
/// reports. Ids without a group entry are kept; the kernel needs only ids.
fn group_list(name: &CStr, gid: libc::gid_t, mut capacity: usize) -> io::Result<Vec<libc::gid_t>> {
  loop {
    let mut groups = vec![0; capacity];
    let mut count = c_int::try_from(capacity).map_err(|_| io::Error::other("too many groups"))?;
    // SAFETY: a NUL-terminated name and a buffer of the length passed.
    let ret = unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut count) };
    let count = usize::try_from(count).map_err(|_| io::Error::other("negative group count"))?;
    if ret >= 0 && count <= capacity {
      groups.truncate(count);
      return Ok(groups);
    }
    if count <= capacity {
      return Err(io::Error::other("cannot list the groups"));
    }
    capacity = count;
  }
}

/// `Ok` unless a syscall returned -1, then its errno.
fn cvt(ret: c_long) -> io::Result<()> {
  if ret < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(())
  }
}

/// The step a helper answers from, sent with the errno it failed with.
const OPENED: c_int = 0;
const NOT_ASSUMED: c_int = 1;
const NOT_OPENED: c_int = 2;
/// The helper's answer socket; besides stdio on /dev/null it keeps no other.
const ANSWER_FD: RawFd = 3;
// SAFETY: CMSG_SPACE only computes a size.
const CONTROL_LEN: usize = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;

/// Room for one passed descriptor, aligned for its header.
#[repr(C)]
union Control {
  bytes: [u8; CONTROL_LEN],
  _align: libc::cmsghdr,
}

/// Run `open` in a helper process and return the descriptor it opened. The
/// helper is a fork of this process that drops every descriptor but its
/// answer socket (stdio becomes /dev/null), runs `assume`, stops being
/// dumpable, runs `open` and passes the descriptor back. The service itself
/// never takes the caller's credentials. This process has other threads, so
/// all the helper runs must be async-signal-safe: raw syscalls, no
/// allocation. The outer error means `assume` failed or the helper gave no
/// answer within `timeout`. The helper is killed and reaped before this
/// returns.
fn helper(
  timeout: Duration,
  assume: impl FnOnce() -> io::Result<()>,
  open: impl FnOnce() -> io::Result<OwnedFd>,
) -> io::Result<io::Result<OwnedFd>> {
  let (ours, theirs) = UnixStream::pair()?;
  ours.set_read_timeout(Some(timeout))?;
  // SAFETY: the child runs only async-signal-safe code and leaves through
  // _exit (see `serve`).
  let pid = unsafe { libc::fork() };
  if pid < 0 {
    return Err(io::Error::last_os_error());
  }
  if pid == 0 {
    serve(theirs.as_raw_fd(), assume, open);
  }
  drop(theirs);
  let answer = receive(&ours);
  // SAFETY: `pid` is our child and stays reserved until we reap it here.
  unsafe {
    libc::kill(pid, libc::SIGKILL);
    while libc::waitpid(pid, ptr::null_mut(), 0) < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
    }
  }
  answer
}

/// The helper's side of [`helper`].
fn serve(socket: RawFd, assume: impl FnOnce() -> io::Result<()>, open: impl FnOnce() -> io::Result<OwnedFd>) -> ! {
  let errno = |err: io::Error| err.raw_os_error().unwrap_or(libc::EPERM);
  let answer = isolate(socket)
    .and_then(|()| assume())
    // A change of uid resets this to fs.suid_dumpable.
    // SAFETY: PR_SET_DUMPABLE takes one integer.
    .and_then(|()| cvt(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong) }.into()))
    .map_err(|err| (NOT_ASSUMED, errno(err)))
    .and_then(|()| open().map_err(|err| (NOT_OPENED, errno(err))));
  let (mut header, fd) = match &answer {
    Ok(fd) => ([OPENED, 0], Some(fd.as_raw_fd())),
    Err((step, errno)) => ([*step, *errno], None),
  };
  let mut iov = iovec(&mut header);
  let mut control = Control {
    bytes: [0; CONTROL_LEN],
  };
  let msg = msghdr(&mut iov, fd.map(|_| &mut control));
  // SAFETY: `msg` points at live buffers of the sizes it states, the control
  // buffer has room for one header and one descriptor, and _exit runs
  // nothing of the parent's.
  unsafe {
    if let Some(fd) = fd {
      let cmsg = libc::CMSG_FIRSTHDR(&msg);
      (*cmsg).cmsg_level = libc::SOL_SOCKET;
      (*cmsg).cmsg_type = libc::SCM_RIGHTS;
      (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
      ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast(), fd);
    }
    libc::sendmsg(ANSWER_FD, &msg, libc::MSG_NOSIGNAL);
    libc::_exit(0)
  }
}

/// In the helper: keep only `socket`, as [`ANSWER_FD`], and stdio on
/// /dev/null. Needs close_range(2) (Linux 5.9).
fn isolate(socket: RawFd) -> io::Result<()> {
  // SAFETY: descriptor syscalls in the single-threaded helper.
  unsafe {
    cvt(libc::dup2(socket, ANSWER_FD).into())?;
    cvt(libc::syscall(
      libc::SYS_close_range,
      ANSWER_FD + 1,
      libc::c_uint::MAX,
      0,
    ))?;
    let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
    cvt(null.into())?;
    for fd in 0..ANSWER_FD {
      cvt(libc::dup2(null, fd).into())?;
    }
    if null > ANSWER_FD {
      libc::close(null);
    }
  }
  Ok(())
}

/// The helper's answer, as [`helper`] returns it.
fn receive(socket: &UnixStream) -> io::Result<io::Result<OwnedFd>> {
  let mut header = [-1; 2];
  let mut iov = iovec(&mut header);
  let mut control = Control {
    bytes: [0; CONTROL_LEN],
  };
  let mut msg = msghdr(&mut iov, Some(&mut control));
  let received = loop {
    // SAFETY: `msg` points at live buffers of the sizes it states.
    let ret = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if let Ok(received) = usize::try_from(ret) {
      break received;
    }
    match io::Error::last_os_error() {
      err if err.kind() == io::ErrorKind::Interrupted => continue,
      err if err.kind() == io::ErrorKind::WouldBlock => {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time"));
      }
      err => return Err(err),
    }
  };
  // SAFETY: recvmsg filled the control buffer `msg` points at; a
  // SCM_RIGHTS header of this length carries one new descriptor.
  let fd = unsafe {
    let cmsg = libc::CMSG_FIRSTHDR(&msg);
    (!cmsg.is_null()
      && (*cmsg).cmsg_level == libc::SOL_SOCKET
      && (*cmsg).cmsg_type == libc::SCM_RIGHTS
      && (*cmsg).cmsg_len as usize == libc::CMSG_LEN(size_of::<RawFd>() as u32) as usize)
      .then(|| OwnedFd::from_raw_fd(ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast())))
  };
  match (received == size_of_val(&header), header, fd) {
    (true, [OPENED, _], Some(fd)) => Ok(Ok(fd)),
    (true, [NOT_OPENED, errno], None) => Ok(Err(io::Error::from_raw_os_error(errno))),
    (true, [NOT_ASSUMED, errno], None) => Err(io::Error::from_raw_os_error(errno)),
    _ => Err(io::Error::other("the helper ended without answering")),
  }
}

fn iovec(header: &mut [c_int; 2]) -> libc::iovec {
  libc::iovec {
    iov_base: header.as_mut_ptr().cast(),
    iov_len: size_of_val(header),
  }
}

fn msghdr(iov: &mut libc::iovec, control: Option<&mut Control>) -> libc::msghdr {
  // SAFETY: all zeroes is a valid, empty msghdr.
  let mut msg: libc::msghdr = unsafe { mem::zeroed() };
  msg.msg_iov = iov;
  msg.msg_iovlen = 1;
  if let Some(control) = control {
    msg.msg_control = ptr::from_mut(control).cast();
    msg.msg_controllen = CONTROL_LEN as _;
  }
  msg
}

/// openat2(2) of `path`, refusing /proc magic links on the way, which reach
/// a file through a process's descriptors instead of its path. A raw
/// syscall, so the helper can run it.
fn openat2(path: &CStr, flags: c_int) -> io::Result<OwnedFd> {
  // SAFETY: `open_how` is plain integers, for which zero is valid.
  let mut how: libc::open_how = unsafe { mem::zeroed() };
  how.flags = flags as u64;
  how.resolve = libc::RESOLVE_NO_MAGICLINKS;
  // SAFETY: a NUL-terminated path and an `open_how` of the size passed.
  let fd = unsafe {
    libc::syscall(
      libc::SYS_openat2,
      libc::AT_FDCWD,
      path.as_ptr(),
      &raw const how,
      size_of::<libc::open_how>(),
    )
  };
  cvt(fd)?;
  // SAFETY: openat2 returned a new descriptor that nothing else owns.
  Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn c_path(path: &Path) -> io::Result<CString> {
  Ok(CString::new(path.as_os_str().as_bytes())?)
}

/// The `/proc/self/fd` path of one of this process's descriptors.
fn fd_path(fd: &impl AsRawFd) -> String {
  format!("/proc/self/fd/{}", fd.as_raw_fd())
}

/// `text` with its control characters escaped, so it stays one line.
fn one_line(text: &str) -> String {
  text.chars().fold(String::new(), |mut out, c| {
    if c.is_control() {
      out.extend(c.escape_default());
    } else {
      out.push(c);
    }
    out
  })
}

/// What a rejection repeats of the caller's input: never a PIN, and on one
/// line.
fn echo(raw: &str) -> String {
  one_line(&redact_pkcs11_pin(raw))
}

/// A request the service refuses. Its message, which the caller gets, holds
/// only the caller's own input and the rule it broke; the fault, which can
/// name what root sees, is the error's source and goes to the service log.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Rejection {
  #[error(
    "{what} {path} is not allowed. Use an executable that only root can modify, in one of: {dirs}",
    dirs = TRUSTED_PROGRAM_DIRS.join(", ")
  )]
  Program {
    what: &'static str,
    path: String,
    #[source]
    fault: ProgramFault,
  },
  #[error(
    "{what} {path} cannot be used. Give the path of a regular file of at most {MAX_CREDENTIAL_MIB} MiB that you \
     can read, not a symbolic link"
  )]
  File {
    what: &'static str,
    path: String,
    #[source]
    fault: FileFault,
  },
  #[error(
    "{what} uses {attribute}, which is not accepted. A pkcs11: URI may only name a token and an object, \
     with pin-value as the only attribute after \"?\""
  )]
  Pkcs11Attribute {
    what: &'static str,
    attribute: Pkcs11Attribute,
  },
  #[error("The {what} contains a control character, which is not accepted")]
  ControlCharacter { what: &'static str },
}

impl Rejection {
  /// What the service log records: the message and the fault, on one line.
  /// The fault can name a file the caller chose, such as a symlink target.
  pub fn logged(&self) -> String {
    let line = match std::error::Error::source(self) {
      Some(fault) => format!("{self} ({fault})"),
      None => self.to_string(),
    };
    one_line(&line)
  }
}

/// A refused `pkcs11:` URI attribute, named only when RFC 7512 defines it.
#[derive(Debug)]
pub(crate) struct Pkcs11Attribute(Option<&'static str>);

impl Pkcs11Attribute {
  fn new(name: &str) -> Self {
    let known = PKCS11_PATH_ATTRIBUTES.iter().chain(PKCS11_QUERY_ATTRIBUTES);
    Self(known.copied().find(|known| *known == name))
  }
}

impl fmt::Display for Pkcs11Attribute {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self.0 {
      Some(name) => write!(f, "the PKCS#11 attribute \"{name}\""),
      None => f.write_str("a PKCS#11 attribute that RFC 7512 does not define"),
    }
  }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ProgramFault {
  #[error("it is not an absolute path")]
  NotAbsolute,
  #[error("{0}")]
  Unresolvable(io::Error),
  #[error("it resolves to {}, outside the allowed directories", .0.display())]
  OutsideTrustedDirs(PathBuf),
  #[error("{} is not owned by root or is writable by group or others", .0.display())]
  Unsafe(PathBuf),
  #[error("it is not an executable regular file")]
  NotExecutable,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FileFault {
  #[error("it is not an absolute path")]
  NotAbsolute,
  #[error("{0}")]
  Open(io::Error),
  #[error("it is a symbolic link, or it is reached through a /proc descriptor link")]
  Symlink,
  #[error("it is not a regular file")]
  NotRegular,
  #[error("it is larger than {MAX_CREDENTIAL_MIB} MiB")]
  TooLarge,
}

/// A client certificate or key the request may use.
#[derive(Clone)]
pub enum Credential {
  Pkcs11(String),
  /// A sealed in-memory copy of a caller file, read when it was checked.
  File(Arc<OwnedFd>),
}

/// A `pkcs11:` URI can carry the PIN; never print it.
impl fmt::Debug for Credential {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Credential::Pkcs11(uri) => f.debug_tuple("Pkcs11").field(&redact_pkcs11_pin(uri)).finish(),
      Credential::File(fd) => f.debug_tuple("File").field(fd).finish(),
    }
  }
}

impl Credential {
  /// The value handed to the prelogin and to openconnect: the URI, or the
  /// copy's `/proc/self/fd` path, so they read exactly the checked contents
  /// and never the caller's file.
  pub fn arg(&self) -> String {
    match self {
      Credential::Pkcs11(uri) => uri.clone(),
      Credential::File(fd) => fd_path(&**fd),
    }
  }
}

/// A request's caller-controlled inputs after the checks. Cloning shares the
/// pinned descriptors, which stay open while any clone (e.g. the stored
/// request a tunnel is rebuilt from) is alive.
#[derive(Debug, Clone)]
pub struct Vetted {
  pub certificate: Option<Credential>,
  pub sslkey: Option<Credential>,
  /// Canonical path; `None` keeps openconnect's default script.
  pub vpnc_script: Option<String>,
  /// Canonical path; `None` keeps the default HIP wrapper lookup.
  pub csd_wrapper: Option<String>,
  /// The caller's uid. The CSD wrapper runs as this user, with its primary
  /// group and no other groups, so never with more rights than the caller,
  /// and the PKCS#11 token logins are made for it.
  pub uid: u32,
  pub ignore_tls_errors: bool,
}

impl Vetted {
  pub(crate) fn probe(req: &ProbeRequest, caller: Caller) -> Result<Self, Rejection> {
    plain_prelogin(
      &req.server,
      req.key_password.as_deref(),
      req.os_version.as_deref(),
      req.user_agent.as_deref(),
    )?;
    let credentials = Credentials {
      certificate: req.certificate.as_deref(),
      sslkey: req.sslkey.as_deref(),
    };
    Self::new(caller, credentials, None, req.ignore_tls_errors, &Anchor::system())
  }

  /// The pre-handoff Connect carries no TLS policy, so a server certificate
  /// that fails verification is always refused. Returns the request with the
  /// vetted values in place of the caller's.
  pub(crate) fn connect(req: ConnectRequest, caller: Caller) -> Result<(ConnectRequest, Self), Rejection> {
    plain_text([("gateway address", Some(req.gateway().server()))])?;
    let args = req.args();
    let (certificate, sslkey) = (args.certificate(), args.sslkey());
    let credentials = Credentials {
      certificate: certificate.as_deref(),
      sslkey: sslkey.as_deref(),
    };
    let vetted = Self::new(caller, credentials, Some(args), false, &Anchor::system())?;
    Ok((vetted.apply(req), vetted))
  }

  pub(crate) fn connect_auth(req: &ConnectAuthRequest, caller: Caller) -> Result<Self, Rejection> {
    plain_prelogin(
      &req.server,
      req.key_password.as_deref(),
      req.os_version.as_deref(),
      req.user_agent.as_deref(),
    )?;
    plain_credential(&req.credential)?;
    let credentials = Credentials {
      certificate: req.certificate.as_deref(),
      sslkey: req.sslkey.as_deref(),
    };
    Self::new(
      caller,
      credentials,
      Some(&req.args),
      req.ignore_tls_errors,
      &Anchor::system(),
    )
  }

  fn new(
    caller: Caller,
    credentials: Credentials,
    args: Option<&ConnectArgs>,
    ignore_tls_errors: bool,
    anchor: &Anchor,
  ) -> Result<Self, Rejection> {
    if let Some(args) = args {
      plain_args(args)?;
    }
    let program = |what, value: Option<String>| {
      value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(|v| plain(what, &v).and_then(|()| trusted_program(what, &v, caller, anchor)))
        .transpose()
    };
    Ok(Self {
      certificate: credential("client certificate", credentials.certificate, caller)?,
      sslkey: credential("client key", credentials.sslkey, caller)?,
      vpnc_script: program("vpnc-script", args.and_then(ConnectArgs::vpnc_script))?,
      csd_wrapper: program("CSD wrapper", args.and_then(ConnectArgs::csd_wrapper))?,
      uid: caller.uid,
      ignore_tls_errors,
    })
  }

  /// `req` with its programs, credentials and CSD uid replaced by the vetted
  /// values, so no unchecked copy travels on.
  pub fn apply(&self, req: ConnectRequest) -> ConnectRequest {
    req
      .with_vpnc_script(self.vpnc_script.clone())
      .with_csd_wrapper(self.csd_wrapper.clone())
      .with_csd_uid(self.uid)
      .with_certificate(self.certificate_arg())
      .with_sslkey(self.sslkey_arg())
  }

  pub fn certificate_arg(&self) -> Option<String> {
    self.certificate.as_ref().map(Credential::arg)
  }

  pub fn sslkey_arg(&self) -> Option<String> {
    self.sslkey.as_ref().map(Credential::arg)
  }
}

struct Credentials<'a> {
  certificate: Option<&'a str>,
  sslkey: Option<&'a str>,
}

/// Refuse a control character in `value`: a NUL cannot reach the C code that
/// takes most request texts, and none has a use for one. The rejection names
/// the field, never its value, which can be a secret.
pub(crate) fn plain(what: &'static str, value: &str) -> Result<(), Rejection> {
  if value.chars().any(char::is_control) {
    return Err(Rejection::ControlCharacter { what });
  }
  Ok(())
}

fn plain_text<S: AsRef<str>>(fields: impl IntoIterator<Item = (&'static str, Option<S>)>) -> Result<(), Rejection> {
  fields
    .into_iter()
    .try_for_each(|(what, value)| value.map_or(Ok(()), |value| plain(what, value.as_ref())))
}

/// The prelogin context [`ProbeRequest`] and [`ConnectAuthRequest`] share.
/// Their certificate and key are checked as credentials.
fn plain_prelogin(
  server: &str,
  key_password: Option<&str>,
  os_version: Option<&str>,
  user_agent: Option<&str>,
) -> Result<(), Rejection> {
  plain("server", server)?;
  plain_text([
    ("key password", key_password),
    ("OS version", os_version),
    ("user agent", user_agent),
  ])
}

fn plain_credential(credential: &AuthCredential) -> Result<(), Rejection> {
  match credential {
    AuthCredential::Password { username, password } => {
      plain_text([("username", Some(username)), ("password", Some(password))])
    }
    AuthCredential::Saml {
      username,
      prelogin_cookie,
      portal_userauthcookie,
    } => plain_text([
      ("username", Some(username)),
      ("prelogin cookie", prelogin_cookie.as_ref()),
      ("portal user cookie", portal_userauthcookie.as_ref()),
    ]),
    AuthCredential::CertOnly => Ok(()),
  }
}

/// The tunnel options' texts; their programs and credentials are checked as
/// such, and DNS domains are filtered when the tunnel is built.
fn plain_args(args: &ConnectArgs) -> Result<(), Rejection> {
  plain("auth cookie", args.cookie())?;
  plain_text([
    ("user agent", args.user_agent()),
    ("OS version", args.os_version()),
    ("client version", args.client_version()),
    ("key password", args.key_password()),
    ("local hostname", args.local_hostname()),
  ])
}

/// Who must own a trusted program and every directory above it, and where
/// that walk starts: `/` and root in production, a temporary tree in tests.
struct Anchor {
  root: PathBuf,
  owner: u32,
}

impl Anchor {
  fn system() -> Self {
    Self {
      root: PathBuf::from("/"),
      owner: 0,
    }
  }
}

/// Resolve `raw` with the caller's rights and accept it only inside
/// [`TRUSTED_PROGRAM_DIRS`], with every component from the anchor down owned
/// by the anchor's owner and not writable by group or others. Returns the
/// canonical path.
fn trusted_program(what: &'static str, raw: &str, caller: Caller, anchor: &Anchor) -> Result<String, Rejection> {
  let check = || -> Result<PathBuf, ProgramFault> {
    let path = Path::new(raw);
    if !path.is_absolute() {
      return Err(ProgramFault::NotAbsolute);
    }
    let c_path = c_path(path).map_err(ProgramFault::Unresolvable)?;
    let canonical = caller
      .with_own_rights(|| openat2(&c_path, libc::O_PATH | libc::O_CLOEXEC))
      .and_then(|opened| opened)
      .and_then(|fd| fs::read_link(fd_path(&fd)))
      .map_err(ProgramFault::Unresolvable)?;
    let root = fs::canonicalize(&anchor.root).map_err(ProgramFault::Unresolvable)?;

    let trusted = TRUSTED_PROGRAM_DIRS
      .iter()
      .filter_map(|dir| fs::canonicalize(root.join(dir.trim_start_matches('/'))).ok())
      .any(|dir| canonical.starts_with(dir));
    if !trusted {
      return Err(ProgramFault::OutsideTrustedDirs(canonical));
    }

    for component in canonical.ancestors().filter(|p| p.starts_with(&root)) {
      let meta = fs::symlink_metadata(component).map_err(ProgramFault::Unresolvable)?;
      if meta.uid() != anchor.owner || meta.mode() & 0o022 != 0 {
        return Err(ProgramFault::Unsafe(component.to_path_buf()));
      }
    }

    let meta = fs::symlink_metadata(&canonical).map_err(ProgramFault::Unresolvable)?;
    if !meta.is_file() || meta.mode() & 0o111 == 0 {
      return Err(ProgramFault::NotExecutable);
    }
    Ok(canonical)
  };

  check()
    .map(|path| path.to_string_lossy().into_owned())
    .map_err(|fault| Rejection::Program {
      what,
      path: echo(raw),
      fault,
    })
}

fn credential(what: &'static str, raw: Option<&str>, caller: Caller) -> Result<Option<Credential>, Rejection> {
  let Some(raw) = raw.filter(|v| !v.trim().is_empty()) else {
    return Ok(None);
  };
  plain(what, raw.trim())?;

  if is_pkcs11_uri(raw) {
    let accepted = |(component, name): &(Pkcs11Component, String)| match component {
      Pkcs11Component::Path => PKCS11_PATH_ATTRIBUTES.contains(&name.as_str()),
      Pkcs11Component::Query => name == PKCS11_PIN_VALUE,
    };
    if let Some((_, name)) = pkcs11_attribute_names(raw).into_iter().find(|attr| !accepted(attr)) {
      let attribute = Pkcs11Attribute::new(&name);
      return Err(Rejection::Pkcs11Attribute { what, attribute });
    }
    return Ok(Some(Credential::Pkcs11(raw.trim().to_string())));
  }

  open_caller_file(raw, caller)
    .map(|fd| Some(Credential::File(Arc::new(fd))))
    .map_err(|fault| Rejection::File {
      what,
      path: echo(raw),
      fault,
    })
}

/// Read the caller's file with the caller's rights, so only a file the
/// caller can reach and read is ever used, into a sealed in-memory copy that
/// later reads use instead: the service never opens, stats or reads another
/// user's file itself, and the read is as bounded as the rest of the check.
/// Accepts only a regular file of at most [`MAX_CREDENTIAL_MIB`] MiB. A final
/// symlink is refused, and `O_NONBLOCK` keeps a FIFO from blocking.
fn open_caller_file(path: &str, caller: Caller) -> Result<OwnedFd, FileFault> {
  let path = Path::new(path);
  if !path.is_absolute() {
    return Err(FileFault::NotAbsolute);
  }
  let c_path = c_path(path).map_err(FileFault::Open)?;
  let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
  caller
    .with_own_rights(|| openat2(&c_path, flags).and_then(|file| copy_regular_file(&file, MAX_CREDENTIAL_MIB << 20)))
    .map_err(FileFault::Open)?
    .map_err(|err| match err.raw_os_error() {
      Some(libc::ELOOP) => FileFault::Symlink,
      Some(NOT_REGULAR) => FileFault::NotRegular,
      Some(libc::EFBIG) => FileFault::TooLarge,
      _ => FileFault::Open(err),
    })
}

/// Copy the regular file `file` into a new memfd, sealed against any
/// change, refusing another kind of file ([`NOT_REGULAR`]) and one larger
/// than `limit` bytes (`EFBIG`). Raw syscalls and a stack buffer only, so the
/// helper can run it.
fn copy_regular_file(file: &OwnedFd, limit: usize) -> io::Result<OwnedFd> {
  // SAFETY: all zeroes is a valid `stat` for fstat to fill.
  let mut stat: libc::stat = unsafe { mem::zeroed() };
  // SAFETY: an open descriptor and an out-parameter.
  cvt(unsafe { libc::fstat(file.as_raw_fd(), &mut stat) }.into())?;
  if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
    return Err(io::Error::from_raw_os_error(NOT_REGULAR));
  }
  let too_large = || io::Error::from_raw_os_error(libc::EFBIG);
  if usize::try_from(stat.st_size).ok().is_none_or(|size| size > limit) {
    return Err(too_large());
  }
  let copy = Memfd::new()?;
  let mut buf = [0u8; 16 * 1024];
  let mut total = 0;
  loop {
    // SAFETY: reads into a buffer of the length passed.
    let read = unsafe { libc::read(file.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    let read = match usize::try_from(read) {
      Ok(0) => break,
      Ok(read) => read,
      Err(_) => match io::Error::last_os_error() {
        err if err.kind() == io::ErrorKind::Interrupted => continue,
        err => return Err(err),
      },
    };
    total += read;
    if total > limit {
      return Err(too_large());
    }
    copy.write(&buf[..read])?;
  }
  copy.seal()
}

/// A new in-memory file for a client certificate or key, named so in
/// `/proc/<pid>/fd`: written, then sealed against any change. Raw syscalls
/// only, so the helper can run it.
pub(crate) struct Memfd(OwnedFd);

impl Memfd {
  pub(crate) fn new() -> io::Result<Self> {
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: a NUL-terminated name and plain flags.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, c"gp-client-cert".as_ptr(), flags) };
    cvt(fd)?;
    // SAFETY: memfd_create returned a new descriptor that nothing else owns.
    Ok(Self(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }))
  }

  pub(crate) fn write(&self, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
      // SAFETY: writes from a buffer of the length passed.
      let written = unsafe { libc::write(self.0.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
      match usize::try_from(written) {
        Ok(0) => return Err(io::Error::from_raw_os_error(libc::EIO)),
        Ok(written) => bytes = &bytes[written..],
        Err(_) => match io::Error::last_os_error() {
          err if err.kind() == io::ErrorKind::Interrupted => continue,
          err => return Err(err),
        },
      }
    }
    Ok(())
  }

  /// The file sealed against any change, read from its start.
  pub(crate) fn seal(self) -> io::Result<OwnedFd> {
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: F_ADD_SEALS takes one integer.
    cvt(unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_ADD_SEALS, seals) }.into())?;
    // SAFETY: plain arguments on an open descriptor.
    if unsafe { libc::lseek(self.0.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
      return Err(io::Error::last_os_error());
    }
    Ok(self.0)
  }
}

/// `bytes` in a new sealed in-memory file.
pub(crate) fn sealed(bytes: &[u8]) -> io::Result<OwnedFd> {
  let memfd = Memfd::new()?;
  memfd.write(bytes)?;
  memfd.seal()
}

/// Why a protocol 6 request is refused before anything runs.
#[derive(Debug)]
pub(crate) enum Refusal {
  /// The request asks for something the service does not allow: `Rejected`.
  Rejected(Failure),
  /// The request is malformed: `InvalidRequest`.
  Invalid(String),
}

impl Refusal {
  fn of(caller: Caller, rejection: Rejection) -> Self {
    warn!("rejected a request from uid {}: {}", caller.uid, rejection.logged());
    let detail = rejection.to_string();
    let field = match &rejection {
      Rejection::Program { .. } => RejectedField::VpncScript,
      Rejection::Pkcs11Attribute { .. } => RejectedField::Pkcs11Uri,
      Rejection::File { what, .. } if *what == "client key" => RejectedField::Key,
      Rejection::File { .. } => RejectedField::Certificate,
      Rejection::ControlCharacter { .. } => return Self::Invalid(detail),
    };
    refused(FailureKind::RequestRejected { field }, &detail)
  }
}

fn refused(kind: FailureKind, detail: &str) -> Refusal {
  Refusal::Rejected(failure::of(kind, detail, None))
}

/// The target of a v6 `Probe` or `ConnectAuth`: plain texts and a client
/// certificate the service can use. Certificate and key are bytes, at most
/// [`gp_protocol::SecretBytes::MAX_LEN`] each, which the request's parser
/// already enforced.
pub(crate) fn vet_target(target: &Target, caller: Caller) -> Result<(), Refusal> {
  let profile = &target.profile;
  plain("server", &target.server)
    .and_then(|()| {
      plain_text([
        ("OS version", profile.os_version.as_deref()),
        ("user agent", profile.user_agent.as_deref()),
        ("client version", profile.client_version.as_deref()),
      ])
    })
    .map_err(|rejection| Refusal::of(caller, rejection))?;
  match &target.client_certificate {
    None => Ok(()),
    Some(ClientCertificate::Pkcs11 { uri, pin }) => {
      plain("client certificate", uri)
        .and_then(|()| plain_text([("PIN", pin.as_ref().map(Secret::expose))]))
        .map_err(|rejection| Refusal::of(caller, rejection))?;
      pkcs11_object(uri)
    }
    Some(ClientCertificate::File {
      certificate,
      key,
      key_password,
    }) => {
      let empty = |field, what| {
        refused(
          FailureKind::RequestRejected { field },
          &format!("The client {what} is empty"),
        )
      };
      if certificate.expose().is_empty() {
        return Err(empty(RejectedField::Certificate, "certificate"));
      }
      if key.as_ref().is_some_and(|key| key.expose().is_empty()) {
        return Err(empty(RejectedField::Key, "key"));
      }
      plain_text([("key password", key_password.as_ref().map(Secret::expose))])
        .map_err(|rejection| Refusal::of(caller, rejection))
    }
  }
}

/// A v6 `pkcs11:` URI names a token and an object only; the PIN travels on
/// its own (design 3.6).
fn pkcs11_object(uri: &str) -> Result<(), Refusal> {
  let rejected = |detail: String| {
    refused(
      FailureKind::RequestRejected {
        field: RejectedField::Pkcs11Uri,
      },
      &detail,
    )
  };
  if !is_pkcs11_uri(uri) {
    return Err(rejected("The client certificate is not a pkcs11: URI".to_string()));
  }
  let refused_attribute = pkcs11_attribute_names(uri)
    .into_iter()
    .find(|(component, name)| *component == Pkcs11Component::Query || !PKCS11_PATH_ATTRIBUTES.contains(&name.as_str()));
  match refused_attribute {
    None => Ok(()),
    Some((_, name)) => Err(rejected(format!(
      "The client certificate uses {}, which is not accepted. A pkcs11: URI may only name a token and an \
       object; the PIN goes in its own field",
      Pkcs11Attribute::new(&name)
    ))),
  }
}

/// A v6 `ConnectAuth`, checked as [`vet_target`] does and with its
/// vpnc-script replaced by the canonical path of a trusted program.
pub(crate) fn vet_sign_in(request: &mut WireRequest, caller: Caller) -> Result<(), Refusal> {
  vet_sign_in_at(request, caller, &Anchor::system())
}

fn vet_sign_in_at(request: &mut WireRequest, caller: Caller, anchor: &Anchor) -> Result<(), Refusal> {
  vet_target(&request.target, caller)?;
  let texts = |request: &WireRequest| -> Result<(), Rejection> {
    match &request.credential {
      WireCredential::Password { username, password } => plain_text([
        ("username", Some(username.as_str())),
        ("password", Some(password.expose())),
      ])?,
      WireCredential::Saml {
        username,
        prelogin_cookie,
        portal_userauthcookie,
        token,
      } => plain_text([
        ("username", Some(username.as_str())),
        ("prelogin cookie", prelogin_cookie.as_ref().map(Secret::expose)),
        ("portal user cookie", portal_userauthcookie.as_ref().map(Secret::expose)),
        ("token", token.as_ref().map(Secret::expose)),
      ])?,
      WireCredential::SavedSignIn { sign_in } => plain_text([
        ("saved server", Some(sign_in.server.as_str())),
        ("username", Some(sign_in.username.as_str())),
        ("host ID", Some(sign_in.host_id.as_str())),
        ("last gateway", Some(sign_in.last_gateway.address.as_str())),
        ("last gateway name", Some(sign_in.last_gateway.name.as_str())),
        ("portal user cookie", Some(sign_in.user_auth_cookie.expose())),
        (
          "portal prelogon cookie",
          sign_in.prelogon_user_auth_cookie.as_ref().map(Secret::expose),
        ),
      ])?,
    }
    if let GatewayMode::Fixed { address } = &request.gateway {
      plain("gateway", address)?;
    }
    plain_text([("local hostname", request.tunnel.local_hostname.as_deref())])?;
    plain_text(
      request
        .tunnel
        .dns_domains
        .iter()
        .map(|domain| ("DNS domain", Some(domain))),
    )
  };
  texts(request).map_err(|rejection| Refusal::of(caller, rejection))?;
  let script = request
    .tunnel
    .vpnc_script
    .as_deref()
    .map(str::trim)
    .filter(|script| !script.is_empty())
    .map(|script| plain("vpnc-script", script).and_then(|()| trusted_program("vpnc-script", script, caller, anchor)))
    .transpose()
    .map_err(|rejection| Refusal::of(caller, rejection))?;
  request.tunnel.vpnc_script = script;
  Ok(())
}

/// The executables in the allowed directories that a request may name as
/// its vpnc-script, sorted.
pub(crate) fn vpnc_scripts() -> Vec<String> {
  // SAFETY: geteuid cannot fail.
  let caller = Caller {
    uid: unsafe { libc::geteuid() },
  };
  vpnc_scripts_at(caller, &Anchor::system())
}

fn vpnc_scripts_at(caller: Caller, anchor: &Anchor) -> Vec<String> {
  let mut scripts: Vec<String> = TRUSTED_PROGRAM_DIRS
    .iter()
    .filter_map(|dir| fs::read_dir(anchor.root.join(dir.trim_start_matches('/'))).ok())
    .flat_map(|entries| entries.filter_map(Result::ok))
    .map(|entry| entry.path().to_string_lossy().into_owned())
    .filter(|path| trusted_program("vpnc-script", path, caller, anchor).is_ok())
    .collect();
  scripts.sort();
  scripts.dedup();
  scripts
}

#[cfg(test)]
mod tests {
  use std::fs::File;
  use std::io::Read;
  use std::os::unix::fs::{PermissionsExt, symlink};
  use std::time::Instant;

  use gp_protocol::v5::{AuthCredential, ConnectInfo, Gateway};
  use tempfile::TempDir;

  use super::*;

  const ME: u32 = 4242;

  fn me() -> Caller {
    Caller {
      uid: unsafe { libc::geteuid() },
    }
  }

  /// Another user, for the tests that switch to them and so need root
  /// (`cargo test -- --ignored` as root). Unprivileged, the switch fails
  /// whoever the user is (see `failed_switch_runs_nothing`).
  fn nobody() -> Caller {
    Caller {
      uid: uzers::get_user_by_name("nobody").expect("a user nobody").uid(),
    }
  }

  fn denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
  }

  fn my_uid(dir: &TempDir) -> u32 {
    fs::metadata(dir.path()).unwrap().uid()
  }

  fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
  }

  /// A private tree standing in for `/`, owned by the test user.
  fn anchored_tree() -> (TempDir, Anchor) {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o755);
    let anchor = Anchor {
      root: dir.path().to_path_buf(),
      owner: my_uid(&dir),
    };
    (dir, anchor)
  }

  fn mkdirs(root: &Path, rel: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for part in rel.split('/') {
      path.push(part);
      if !path.exists() {
        fs::create_dir(&path).unwrap();
      }
      chmod(&path, 0o755);
    }
    path
  }

  fn script(root: &Path, dir: &str, name: &str, mode: u32) -> PathBuf {
    let path = mkdirs(root, dir).join(name);
    fs::write(&path, "#!/bin/sh\n").unwrap();
    chmod(&path, mode);
    path
  }

  fn canonical(path: &Path) -> String {
    fs::canonicalize(path).unwrap().to_str().unwrap().to_string()
  }

  fn program_as(caller: Caller, path: &Path, anchor: &Anchor) -> Result<String, ProgramFault> {
    match trusted_program("vpnc-script", path.to_str().unwrap(), caller, anchor) {
      Ok(path) => Ok(path),
      Err(Rejection::Program { fault, .. }) => Err(fault),
      Err(other) => panic!("unexpected rejection: {other}"),
    }
  }

  fn program(path: &Path, anchor: &Anchor) -> Result<String, ProgramFault> {
    program_as(me(), path, anchor)
  }

  #[test]
  fn program_in_trusted_dir_is_accepted_as_canonical_path() {
    let (dir, anchor) = anchored_tree();
    let path = script(dir.path(), "etc/vpnc", "custom", 0o755);
    let via_dotdot = dir.path().join("etc/vpnc/../vpnc/custom");

    assert_eq!(program(&via_dotdot, &anchor).unwrap(), canonical(&path));
  }

  #[test]
  fn program_must_be_absolute() {
    let (_dir, anchor) = anchored_tree();
    assert!(matches!(
      program(Path::new("etc/vpnc/custom"), &anchor),
      Err(ProgramFault::NotAbsolute)
    ));
  }

  #[test]
  fn program_outside_trusted_dirs_is_rejected() {
    let (dir, anchor) = anchored_tree();
    let path = script(dir.path(), "home/user", "custom", 0o755);
    assert!(matches!(
      program(&path, &anchor),
      Err(ProgramFault::OutsideTrustedDirs(_))
    ));
  }

  #[test]
  fn program_symlink_is_judged_by_its_target() {
    let (dir, anchor) = anchored_tree();
    let outside = script(dir.path(), "home/user", "evil", 0o755);
    let inside = script(dir.path(), "usr/share/vpnc-scripts", "vpnc-script", 0o755);
    let trusted_dir = mkdirs(dir.path(), "etc/vpnc");

    let escaping = trusted_dir.join("escape");
    symlink(&outside, &escaping).unwrap();
    assert!(matches!(
      program(&escaping, &anchor),
      Err(ProgramFault::OutsideTrustedDirs(_))
    ));

    let staying = trusted_dir.join("vpnc-script");
    symlink(&inside, &staying).unwrap();
    assert_eq!(program(&staying, &anchor).unwrap(), canonical(&inside));
  }

  #[test]
  fn program_writable_by_others_is_rejected() {
    let (dir, anchor) = anchored_tree();
    let path = script(dir.path(), "etc/vpnc", "custom", 0o775);
    assert!(matches!(program(&path, &anchor), Err(ProgramFault::Unsafe(p)) if p == fs::canonicalize(&path).unwrap()));
  }

  #[test]
  fn program_in_writable_dir_is_rejected() {
    let (dir, anchor) = anchored_tree();
    let path = script(dir.path(), "etc/vpnc", "custom", 0o755);
    let vpnc_dir = dir.path().join("etc/vpnc");
    chmod(&vpnc_dir, 0o777);
    assert!(
      matches!(program(&path, &anchor), Err(ProgramFault::Unsafe(p)) if p == fs::canonicalize(&vpnc_dir).unwrap())
    );
  }

  #[test]
  fn program_not_owned_by_trusted_owner_is_rejected() {
    let (dir, anchor) = anchored_tree();
    let path = script(dir.path(), "etc/vpnc", "custom", 0o755);
    let stranger = Anchor {
      owner: anchor.owner + 1,
      ..anchor
    };
    assert!(matches!(program(&path, &stranger), Err(ProgramFault::Unsafe(_))));
  }

  #[test]
  fn program_must_be_an_executable_regular_file() {
    let (dir, anchor) = anchored_tree();
    let plain = script(dir.path(), "etc/vpnc", "plain", 0o644);
    let subdir = mkdirs(dir.path(), "etc/vpnc/sub");
    assert!(matches!(program(&plain, &anchor), Err(ProgramFault::NotExecutable)));
    assert!(matches!(program(&subdir, &anchor), Err(ProgramFault::NotExecutable)));
  }

  #[test]
  fn missing_program_is_rejected() {
    let (dir, anchor) = anchored_tree();
    mkdirs(dir.path(), "etc/vpnc");
    let missing = dir.path().join("etc/vpnc/missing");
    assert!(matches!(program(&missing, &anchor), Err(ProgramFault::Unresolvable(_))));
  }

  #[test]
  #[ignore = "needs root: acts as the user nobody"]
  fn program_is_resolved_with_the_callers_rights() {
    let (dir, anchor) = anchored_tree();
    chmod(dir.path(), 0o700);
    let path = script(dir.path(), "etc/vpnc", "custom", 0o755);

    assert_eq!(program(&path, &anchor).unwrap(), canonical(&path));
    assert!(matches!(
      program_as(nobody(), &path, &anchor),
      Err(ProgramFault::Unresolvable(err)) if denied(&err)
    ));
  }

  #[test]
  fn program_rejection_names_the_allowed_dirs() {
    let message = trusted_program("vpnc-script", "relative", me(), &Anchor::system())
      .unwrap_err()
      .to_string();
    for dir in TRUSTED_PROGRAM_DIRS {
      assert!(message.contains(dir), "{dir} missing from: {message}");
    }
  }

  #[test]
  fn program_rejection_reveals_nothing_resolved() {
    let (dir, anchor) = anchored_tree();
    let target = script(dir.path(), "home/user", "secret-target", 0o755);
    let link = mkdirs(dir.path(), "etc/vpnc").join("link");
    symlink(&target, &link).unwrap();
    let raw = link.to_str().unwrap();

    let escaping = trusted_program("vpnc-script", raw, me(), &anchor).unwrap_err();
    fs::remove_file(&target).unwrap();
    let dangling = trusted_program("vpnc-script", raw, me(), &anchor).unwrap_err();

    assert!(matches!(
      &escaping,
      Rejection::Program {
        fault: ProgramFault::OutsideTrustedDirs(_),
        ..
      }
    ));
    assert!(matches!(
      &dangling,
      Rejection::Program {
        fault: ProgramFault::Unresolvable(_),
        ..
      }
    ));
    assert_eq!(escaping.to_string(), dangling.to_string());
    assert!(!escaping.to_string().contains("secret-target"));
  }

  #[test]
  fn system_anchor_rejects_a_user_writable_location() {
    let dir = tempfile::tempdir().unwrap();
    let path = script(dir.path(), "x", "custom", 0o755);
    let err = trusted_program("CSD wrapper", path.to_str().unwrap(), me(), &Anchor::system()).unwrap_err();
    assert!(matches!(
      err,
      Rejection::Program {
        fault: ProgramFault::OutsideTrustedDirs(_),
        ..
      }
    ));
  }

  #[test]
  fn rejection_never_repeats_a_pin_or_a_line_break() {
    let file = credential("client certificate", Some("?pin-value=123456"), me()).unwrap_err();
    let program = trusted_program("vpnc-script", "/x?pin-value=123456\n<0>y", me(), &Anchor::system()).unwrap_err();
    for message in [file.to_string(), program.to_string()] {
      assert!(!message.contains("123456"), "PIN in: {message}");
      assert!(!message.contains('\n'), "line break in: {message}");
    }
  }

  #[test]
  fn logged_rejection_stays_on_one_line_whatever_a_path_resolves_to() {
    let (dir, anchor) = anchored_tree();
    let forged = "a\n[2026-12-02T10:00:00Z INFO  gpservice::vpn_task] VPN disconnected\nb";
    let outside = script(dir.path(), "home/user", forged, 0o755);
    let writable = script(dir.path(), "etc/vpnc", forged, 0o777);

    for (name, target, outside_dirs) in [("outside", outside, true), ("writable", writable, false)] {
      let link = dir.path().join("home/user").join(name);
      symlink(&target, &link).unwrap();
      let raw = link.to_str().unwrap();
      assert!(plain("vpnc-script", raw).is_ok());

      let err = trusted_program("vpnc-script", raw, me(), &anchor).unwrap_err();
      let path = match (&err, outside_dirs) {
        (
          Rejection::Program {
            fault: ProgramFault::OutsideTrustedDirs(path),
            ..
          },
          true,
        )
        | (
          Rejection::Program {
            fault: ProgramFault::Unsafe(path),
            ..
          },
          false,
        ) => path,
        _ => panic!("{name}: unexpected rejection: {err:?}"),
      };
      assert!(path.to_string_lossy().contains('\n'), "{name}: {err:?}");
      let logged = err.logged();
      assert!(!logged.contains('\n'), "line break in: {logged}");
      assert!(logged.contains("VPN disconnected"), "{logged}");
    }
  }

  /// In the helper: a pipe holding `values`, for the test to read back.
  fn report<const N: usize>(values: [i64; N]) -> io::Result<OwnedFd> {
    let mut fds = [0; 2];
    // SAFETY: a new pipe, written once (far below its capacity) and closed.
    unsafe {
      cvt(libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC).into())?;
      libc::write(fds[1], values.as_ptr().cast(), size_of_val(&values));
      libc::close(fds[1]);
      Ok(OwnedFd::from_raw_fd(fds[0]))
    }
  }

  fn read_report<const N: usize>(fd: OwnedFd) -> [i64; N] {
    let mut bytes = Vec::new();
    File::from(fd).read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.len(), N * 8);
    std::array::from_fn(|i| i64::from_ne_bytes(bytes[i * 8..][..8].try_into().unwrap()))
  }

  fn no_switch() -> io::Result<()> {
    Ok(())
  }

  #[test]
  fn helper_hands_back_what_it_opened() {
    let dir = tempfile::tempdir().unwrap();
    let path = c_path(&file(&dir, "cert.pem", 0o600)).unwrap();
    let missing = c_path(&dir.path().join("missing")).unwrap();
    let flags = libc::O_RDONLY | libc::O_CLOEXEC;

    let fd = helper(HELPER_TIMEOUT, no_switch, || openat2(&path, flags))
      .unwrap()
      .unwrap();
    assert_eq!(fs::read_to_string(fd_path(&fd)).unwrap(), "cert.pem");
    let err = helper(HELPER_TIMEOUT, no_switch, || openat2(&missing, flags))
      .unwrap()
      .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
  }

  #[test]
  fn helper_keeps_none_of_the_services_descriptors() {
    let zero = File::open("/dev/zero").unwrap();
    // SAFETY: a duplicate, above anything the helper keeps, of a descriptor we own.
    let service_fd = unsafe { OwnedFd::from_raw_fd(libc::fcntl(zero.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100)) };
    let null = fs::metadata("/dev/null").unwrap().rdev() as i64;

    let fd = helper(HELPER_TIMEOUT, no_switch, || {
      let mut values = [-1; 5];
      // SAFETY: descriptor and process queries.
      unsafe {
        values[0] = libc::fcntl(service_fd.as_raw_fd(), libc::F_GETFD).into();
        for fd in 0..3 {
          let mut stat: libc::stat = mem::zeroed();
          if libc::fstat(fd, &mut stat) == 0 {
            values[1 + fd as usize] = stat.st_rdev as i64;
          }
        }
        values[4] = libc::prctl(libc::PR_GET_DUMPABLE).into();
      }
      report(values)
    })
    .unwrap()
    .unwrap();

    let [service_fd_flags, stdin, stdout, stderr, dumpable] = read_report(fd);
    assert_eq!(service_fd_flags, -1, "a service descriptor reached the helper");
    assert_eq!([stdin, stdout, stderr], [null; 3]);
    assert_eq!(dumpable, 0);
    // SAFETY: a flag query on a descriptor we own.
    assert!(unsafe { libc::fcntl(service_fd.as_raw_fd(), libc::F_GETFD) } >= 0);
  }

  #[test]
  fn failed_switch_runs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let c_marker = c_path(&marker).unwrap();
    // More groups than NGROUPS_MAX: setgroups(2) refuses them, as root too.
    let mut impossible = Identity::new(65534, 65534, vec![65534; 65_537]);

    let result = helper(
      HELPER_TIMEOUT,
      || impossible.assume(),
      || {
        let flags = libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC;
        // SAFETY: creates the marker file.
        unsafe { libc::open(c_marker.as_ptr(), flags, 0o600 as libc::c_uint) };
        Err(io::Error::from_raw_os_error(libc::EIO))
      },
    );
    assert!(result.is_err());
    assert!(!marker.exists());
  }

  #[test]
  fn helper_that_dies_or_stalls_is_an_error() {
    // SAFETY: ends the helper.
    let died = helper(HELPER_TIMEOUT, no_switch, || -> io::Result<OwnedFd> {
      unsafe { libc::_exit(0) }
    });
    assert_eq!(died.unwrap_err().kind(), io::ErrorKind::Other);

    let started = Instant::now();
    let stalled = helper(Duration::from_millis(100), no_switch, || {
      // SAFETY: stops the helper until it is killed.
      unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
      Err(io::Error::from_raw_os_error(libc::EIO))
    });
    assert_eq!(stalled.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(5));
  }

  fn own_identity() -> Identity {
    // SAFETY: a count query, then a buffer of that length.
    let groups = unsafe {
      let mut groups = vec![0; libc::getgroups(0, ptr::null_mut()) as usize];
      libc::getgroups(groups.len() as c_int, groups.as_mut_ptr());
      groups
    };
    // SAFETY: getegid has no preconditions.
    Identity::new(me().uid, unsafe { libc::getegid() }, groups)
  }

  #[test]
  fn group_list_grows_past_its_first_buffer() {
    let user = uzers::get_user_by_uid(me().uid).expect("a passwd entry for the test user");
    let name = CString::new(user.name().as_bytes()).unwrap();
    let gid = user.primary_group_id();

    let grown = group_list(&name, gid, 0).unwrap();
    assert!(grown.contains(&gid));
    assert_eq!(grown, group_list(&name, gid, 65_536).unwrap());
    assert_eq!(Identity::of(me().uid).unwrap().groups, {
      let mut sorted = grown;
      sorted.sort_unstable();
      sorted
    });
  }

  #[test]
  fn identity_check_needs_every_id_and_group() {
    let mut own = own_identity();
    assert!(own.holds());

    let (uid, gid, groups) = (own.uid, own.gid, own.groups.clone());
    let extra = [groups.clone(), vec![libc::gid_t::MAX - 1]].concat();
    let mut others = vec![
      Identity::new(uid + 1, gid, groups.clone()),
      Identity::new(uid, gid + 1, groups.clone()),
      Identity::new(uid, gid, extra),
    ];
    if let Some((_, fewer)) = groups.split_first() {
      others.push(Identity::new(uid, gid, fewer.to_vec()));
    }
    for mut other in others {
      assert!(!other.holds());
    }
  }

  #[test]
  #[ignore = "needs root: becomes the user nobody"]
  fn helper_takes_exactly_the_callers_identity() {
    let caller = nobody();
    let expected = Identity::of(caller.uid).unwrap();

    let fd = caller
      .with_own_rights(|| {
        let (mut ids, mut groups) = ([0; 6], [0; 64]);
        let [ruid, euid, suid, rgid, egid, sgid] = &mut ids;
        let mut values = [-1; 72];
        // SAFETY: out-parameters and a buffer of the length passed.
        unsafe {
          libc::getresuid(ruid, euid, suid);
          libc::getresgid(rgid, egid, sgid);
          values[6] = libc::prctl(libc::PR_GET_DUMPABLE).into();
          values[7] = libc::getgroups(groups.len() as c_int, groups.as_mut_ptr()).into();
        }
        for (value, id) in values.iter_mut().zip(ids) {
          *value = id.into();
        }
        for (value, gid) in values[8..].iter_mut().zip(groups) {
          *value = gid.into();
        }
        report(values)
      })
      .unwrap()
      .unwrap();

    let values: [i64; 72] = read_report(fd);
    let count = usize::try_from(values[7]).unwrap();
    let mut groups: Vec<_> = values[8..8 + count].iter().map(|&gid| gid as libc::gid_t).collect();
    groups.sort_unstable();
    assert_eq!(values[..3], [i64::from(caller.uid); 3]);
    assert_eq!(values[3..6], [i64::from(expected.gid); 3]);
    assert_eq!(values[6], 0, "dumpable");
    assert_eq!(groups, expected.groups);
    // SAFETY: getresuid/getresgid out-parameters.
    let service = unsafe {
      let (mut ids, mut gids) = ([1; 3], [1; 3]);
      let ([r, e, s], [rg, eg, sg]) = (&mut ids, &mut gids);
      libc::getresuid(r, e, s);
      libc::getresgid(rg, eg, sg);
      (ids, gids)
    };
    assert_eq!(service, ([0; 3], [0; 3]), "the service changed user");
  }

  fn file_in(dir: &Path, name: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, name).unwrap();
    chmod(&path, mode);
    path
  }

  fn file(dir: &TempDir, name: &str, mode: u32) -> PathBuf {
    file_in(dir.path(), name, mode)
  }

  fn pin_as(caller: Caller, path: &Path) -> Result<OwnedFd, FileFault> {
    open_caller_file(path.to_str().unwrap(), caller)
  }

  fn pin(path: &Path) -> Result<OwnedFd, FileFault> {
    pin_as(me(), path)
  }

  #[test]
  fn own_readable_file_is_pinned() {
    let dir = tempfile::tempdir().unwrap();
    let path = file(&dir, "cert.pem", 0o600);
    let fd = pin(&path).unwrap();

    let replacement = file(&dir, "other.pem", 0o600);
    fs::rename(&replacement, &path).unwrap();
    let pinned = Credential::File(Arc::new(fd));
    assert_eq!(fs::read_to_string(pinned.arg()).unwrap(), "cert.pem");
  }

  #[test]
  fn pinned_file_is_a_sealed_copy_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    let path = file(&dir, "cert.pem", 0o600);
    let copy = pin(&path).unwrap();
    let mut direct = String::new();
    File::from(copy.try_clone().unwrap())
      .read_to_string(&mut direct)
      .unwrap();
    assert_eq!(direct, "cert.pem", "the copy is not read from its start");
    let pinned = Credential::File(Arc::new(copy));

    fs::write(&path, "changed").unwrap();
    assert_eq!(fs::read_to_string(pinned.arg()).unwrap(), "cert.pem");
    let target = fs::read_link(pinned.arg()).unwrap();
    assert!(target.to_string_lossy().starts_with("/memfd:"), "{}", target.display());
    assert!(fs::write(pinned.arg(), "changed").is_err(), "the copy can be changed");
  }

  #[test]
  #[ignore = "needs root: acts as the user nobody"]
  fn helper_copies_only_a_regular_file_within_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o755);
    let path = file(&dir, "cert.pem", 0o644);

    let mut copy = String::new();
    File::from(pin_as(nobody(), &path).unwrap())
      .read_to_string(&mut copy)
      .unwrap();
    assert_eq!(copy, "cert.pem");
    assert!(matches!(pin_as(nobody(), dir.path()), Err(FileFault::NotRegular)));
    let file = File::options().write(true).open(&path).unwrap();
    file.set_len((MAX_CREDENTIAL_MIB << 20) as u64 + 1).unwrap();
    assert!(matches!(pin_as(nobody(), &path), Err(FileFault::TooLarge)));
  }

  #[test]
  fn file_larger_than_the_limit_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = file(&dir, "cert.pem", 0o600);
    let limit = (MAX_CREDENTIAL_MIB << 20) as u64;

    File::options().write(true).open(&path).unwrap().set_len(limit).unwrap();
    assert!(pin(&path).is_ok());
    File::options()
      .write(true)
      .open(&path)
      .unwrap()
      .set_len(limit + 1)
      .unwrap();
    assert!(matches!(pin(&path), Err(FileFault::TooLarge)));
  }

  #[test]
  fn file_the_caller_cannot_read_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    for (name, mode) in [("write-only.pem", 0o200), ("others-only.pem", 0o044)] {
      let path = file(&dir, name, mode);
      assert!(matches!(pin(&path), Err(FileFault::Open(_))), "{name} accepted");
    }
  }

  #[test]
  #[ignore = "needs root: acts as the user nobody"]
  fn readable_file_in_someone_elses_private_dir_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o700);
    let path = file(&dir, "cert.pem", 0o644);

    assert!(pin(&path).is_ok());
    assert!(matches!(pin_as(nobody(), &path), Err(FileFault::Open(err)) if denied(&err)));
  }

  #[test]
  fn symlinked_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let target = file(&dir, "cert.pem", 0o644);
    let link = dir.path().join("link.pem");
    symlink(&target, &link).unwrap();
    assert!(matches!(pin(&link), Err(FileFault::Symlink)));
  }

  #[test]
  fn file_reached_through_a_proc_descriptor_link_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = file(&dir, "cert.pem", 0o644);
    let open = File::open(&path).unwrap();
    let by_fd = PathBuf::from(format!("/proc/self/fd/{}", open.as_raw_fd()));
    let through_cwd = Path::new("/proc/self/cwd/Cargo.toml");

    assert!(matches!(pin(&by_fd), Err(FileFault::Symlink)));
    assert!(through_cwd.exists());
    assert!(matches!(pin(through_cwd), Err(FileFault::Symlink)));
  }

  #[test]
  fn directory_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(pin(dir.path()), Err(FileFault::NotRegular)));
  }

  #[test]
  fn fifo_is_rejected_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fifo");
    let c_path = CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) }, 0);
    assert!(matches!(pin(&path), Err(FileFault::NotRegular)));
  }

  #[test]
  fn relative_or_missing_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(pin(Path::new("cert.pem")), Err(FileFault::NotAbsolute)));
    assert!(matches!(pin(Path::new("winsign:0123")), Err(FileFault::NotAbsolute)));
    assert!(matches!(pin(&dir.path().join("missing")), Err(FileFault::Open(_))));
  }

  #[test]
  fn file_rejection_reads_the_same_whatever_the_fault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cert.pem");
    let raw = path.to_str().unwrap();
    let message = || {
      credential("client certificate", Some(raw), me())
        .unwrap_err()
        .to_string()
    };

    let missing = message();
    fs::create_dir(&path).unwrap();
    let directory = message();
    fs::remove_dir(&path).unwrap();
    symlink(file(&dir, "target.pem", 0o644), &path).unwrap();
    let link = message();

    assert_eq!(missing, directory);
    assert_eq!(missing, link);
    assert!(!missing.contains("os error"), "{missing}");
  }

  fn pkcs11(uri: &str) -> Result<Option<Credential>, Rejection> {
    credential("client certificate", Some(uri), Caller { uid: ME })
  }

  #[test]
  fn pkcs11_object_uri_is_accepted() {
    for uri in [
      "pkcs11:manufacturer=piv_II;id=%03;type=cert?pin-value=123456",
      "pkcs11:manufacturer=piv_II;id=%03;type=cert",
      "pkcs11:token=PIV%20Card;manufacturer=piv_II;serial=00;model=PKCS%2315;library-manufacturer=OpenSC;\
       library-description=OpenSC;library-version=0.26;object=Certificate;type=cert;id=%01;\
       slot-description=Reader;slot-manufacturer=Yubico;slot-id=1?pin-value=1234",
      // The GUI appends the PIN unencoded; p11-kit reads `;` and `?` there as
      // part of it, and `&` in a path value as part of that value.
      "pkcs11:manufacturer=piv_II;id=%03;type=cert?pin-value=12;34",
      "pkcs11:manufacturer=piv_II;id=%03;type=cert?pin-value=ab?cd",
      "pkcs11:manufacturer=piv_II;id=%03;type=cert?pin-value=1;module-path=/x.so",
      "pkcs11:token=R&D;id=%01;type=cert",
    ] {
      assert!(
        matches!(pkcs11(uri), Ok(Some(Credential::Pkcs11(u))) if u == uri),
        "{uri} refused"
      );
    }
  }

  #[test]
  fn pkcs11_credential_debug_hides_the_pin() {
    let credential = Credential::Pkcs11("pkcs11:id=%03?pin-value=123456".to_string());
    assert!(!format!("{credential:?}").contains("123456"));
  }

  #[test]
  fn pkcs11_attributes_other_than_token_object_and_pin_value_are_rejected() {
    for (uri, named) in [
      ("pkcs11:id=%03?module-path=/home/user/module.so", Some("module-path")),
      ("pkcs11:id=%03?module-name=module", Some("module-name")),
      ("pkcs11:module-name=module;id=%03", Some("module-name")),
      ("pkcs11:id=%03?pin-source=file:/etc/shadow", Some("pin-source")),
      (
        "pkcs11:id=%03?pin-value=123456&Module-Path=/tmp/m.so",
        Some("module-path"),
      ),
      ("pkcs11:id=%03?module%2Dpath=/tmp/m.so", Some("module-path")),
      ("pkcs11:type=cert;pinfile=/etc/shadow", None),
      ("pkcs11:type=cert?pinfile=/etc/shadow", None),
      ("pkcs11:type=cert?pin-value=123456&PinFile=/run/fifo", None),
      ("pkcs11:type=cert;x-vendor=1", None),
      ("pkcs11:id=%03;pin-value=123456", Some("pin-value")),
      ("pkcs11:id=%03?type=cert", Some("type")),
      ("pkcs11:id=%03?pin-value123456", None),
      ("pkcs11:id=%03?pin-value=12;34&module-path=/x.so", Some("module-path")),
    ] {
      let err = pkcs11(uri).unwrap_err();
      let Rejection::Pkcs11Attribute { attribute, .. } = &err else {
        panic!("{uri} accepted");
      };
      assert_eq!(attribute.0, named, "{uri}");
      assert!(!err.to_string().contains("123456"), "PIN in error: {err}");
    }
  }

  fn refused_text(result: Result<impl fmt::Debug, Rejection>) -> (&'static str, String) {
    match &result {
      Err(err @ Rejection::ControlCharacter { what }) => (*what, err.to_string()),
      other => panic!("not refused for a control character: {other:?}"),
    }
  }

  fn auth_request(credential: AuthCredential, build: impl FnOnce(&mut ConnectAuthRequest)) -> ConnectAuthRequest {
    let mut req = ConnectAuthRequest {
      server: "vpn.example.com".to_string(),
      credential,
      as_gateway: true,
      certificate: None,
      sslkey: None,
      key_password: None,
      ignore_tls_errors: false,
      os: None,
      os_version: None,
      user_agent: None,
      args: connect_request(|req| req).args().clone(),
    };
    build(&mut req);
    req
  }

  fn probe_request(build: impl FnOnce(&mut ProbeRequest)) -> ProbeRequest {
    let mut req = ProbeRequest {
      server: "vpn.example.com".to_string(),
      as_gateway: true,
      certificate: None,
      sslkey: None,
      key_password: None,
      ignore_tls_errors: false,
      os: None,
      os_version: None,
      user_agent: None,
    };
    build(&mut req);
    req
  }

  #[test]
  fn control_characters_are_refused_by_field_without_repeating_it() {
    let caller = Caller { uid: ME };
    let connect = |build: fn(ConnectRequest) -> ConnectRequest| Vetted::connect(connect_request(build), caller);
    let password = |password: &str| AuthCredential::Password {
      username: "user".to_string(),
      password: password.to_string(),
    };
    let connect_to = |address: &str, cookie: &str| {
      let gateway = Gateway::new("gw".to_string(), address.to_string());
      let info = ConnectInfo::new("vpn.example.com".to_string(), gateway.clone(), vec![gateway]);
      Vetted::connect(ConnectRequest::new(info, cookie.to_string()), caller).map(|_| ())
    };

    for (field, secret, result) in [
      (
        "user agent",
        "Mozilla",
        connect(|req| req.with_user_agent("Mozilla\0".to_string())).map(|_| ()),
      ),
      (
        "key password",
        "hunter2",
        connect(|req| req.with_key_password("hunter2\0".to_string())).map(|_| ()),
      ),
      (
        "auth cookie",
        "s3cr3t",
        connect_to("vpn.example.com", "authcookie=s3cr3t\u{1b}"),
      ),
      (
        "gateway address",
        "\0x",
        connect_to("vpn.example.com\0x", "authcookie=x"),
      ),
      (
        "local hostname",
        "myhost",
        connect(|req| req.with_local_hostname("myhost\n".to_string())).map(|_| ()),
      ),
      (
        "vpnc-script",
        "/etc/vpnc",
        connect(|req| req.with_vpnc_script("/etc/vpnc/x\ny".to_string())).map(|_| ()),
      ),
      (
        "client certificate",
        "1234",
        connect(|req| req.with_certificate("pkcs11:id=%03?pin-value=12\u{0}34".to_string())).map(|_| ()),
      ),
      (
        "password",
        "hunter",
        Vetted::connect_auth(&auth_request(password("hunter\u{7}2"), |_| ()), caller).map(|_| ()),
      ),
      (
        "server",
        "example",
        Vetted::connect_auth(
          &auth_request(AuthCredential::CertOnly, |req| req.server.push('\0')),
          caller,
        )
        .map(|_| ()),
      ),
      (
        "OS version",
        "Fedora",
        Vetted::probe(
          &probe_request(|req| req.os_version = Some("Fedora\u{85}".to_string())),
          caller,
        )
        .map(|_| ()),
      ),
      (
        "client key",
        "1234",
        Vetted::probe(
          &probe_request(|req| req.sslkey = Some("pkcs11:id=%03?pin-value=12\t34".to_string())),
          caller,
        )
        .map(|_| ()),
      ),
    ] {
      let (what, message) = refused_text(result);
      assert_eq!(what, field, "{message}");
      assert!(!message.contains(secret), "{message}");
    }
  }

  #[test]
  fn empty_inputs_keep_the_defaults() {
    let caller = Caller { uid: ME };
    let (_dir, anchor) = anchored_tree();
    let request = connect_request(|req| req.with_vpnc_script(String::new()).with_csd_wrapper("  ".to_string()));
    let vetted = Vetted::new(caller, Credentials::none(), Some(request.args()), false, &anchor).unwrap();
    assert!(vetted.vpnc_script.is_none() && vetted.csd_wrapper.is_none());
    assert!(vetted.certificate.is_none() && vetted.sslkey.is_none());
  }

  impl Credentials<'_> {
    fn none() -> Self {
      Self {
        certificate: None,
        sslkey: None,
      }
    }
  }

  fn connect_request(build: impl FnOnce(ConnectRequest) -> ConnectRequest) -> ConnectRequest {
    let gateway = Gateway::new("gw".to_string(), "vpn.example.com".to_string());
    let info = ConnectInfo::new("vpn.example.com".to_string(), gateway.clone(), vec![gateway]);
    build(ConnectRequest::new(info, "authcookie=x".to_string()))
  }

  #[test]
  fn padded_program_path_is_trimmed_before_the_check() {
    let (dir, anchor) = anchored_tree();
    let path = script(dir.path(), "etc/vpnc", "custom", 0o755);
    let padded = format!(" \t{} \n", path.display());
    let request = connect_request(|req| req.with_vpnc_script(padded.clone()).with_csd_wrapper(padded));
    let vetted = Vetted::new(me(), Credentials::none(), Some(request.args()), false, &anchor).unwrap();
    assert_eq!(vetted.vpnc_script, Some(canonical(&path)));
    assert_eq!(vetted.csd_wrapper, Some(canonical(&path)));
  }

  #[test]
  fn csd_uid_is_the_callers_whatever_the_request_says() {
    let caller = Caller { uid: ME };
    for requested in [0, 1, ME + 1] {
      let req = connect_request(|req| req.with_hip(true).with_csd_uid(requested));
      let (req, vetted) = Vetted::connect(req, caller).unwrap();
      assert_eq!(vetted.uid, ME);
      assert_eq!(req.args().csd_uid(), ME);
    }
  }

  #[test]
  fn applied_request_carries_only_vetted_values() {
    let (dir, anchor) = anchored_tree();
    let script = script(dir.path(), "etc/vpnc", "custom", 0o755);
    let cert = file_in(dir.path(), "cert.pem", 0o600);
    let raw_script = dir.path().join("etc/vpnc/../vpnc/custom");
    let hostile = connect_request(|req| {
      req
        .with_vpnc_script(raw_script.to_str().unwrap().to_string())
        .with_csd_wrapper(String::new())
        .with_csd_uid(0)
        .with_certificate(cert.to_str().unwrap().to_string())
        .with_sslkey("/etc/shadow".to_string())
    });
    let credentials = Credentials {
      certificate: Some(cert.to_str().unwrap()),
      sslkey: None,
    };
    let vetted = Vetted::new(me(), credentials, Some(hostile.args()), false, &anchor).unwrap();

    let args = vetted.apply(hostile).args().clone();
    assert_eq!(args.vpnc_script(), Some(canonical(&script)));
    assert_eq!(args.csd_wrapper(), None);
    assert_eq!(args.csd_uid(), me().uid);
    assert_eq!(args.certificate(), vetted.certificate_arg());
    assert!(args.certificate().unwrap().starts_with("/proc/self/fd/"));
    assert_eq!(args.sslkey(), None);
  }

  #[test]
  fn tls_errors_are_ignored_only_on_request() {
    let caller = Caller { uid: ME };
    let req = connect_request(|req| req);
    let (req, vetted) = Vetted::connect(req, caller).unwrap();
    assert!(!vetted.ignore_tls_errors);

    let auth = |ignore_tls_errors| ConnectAuthRequest {
      server: "vpn.example.com".to_string(),
      credential: AuthCredential::CertOnly,
      as_gateway: true,
      certificate: None,
      sslkey: None,
      key_password: None,
      ignore_tls_errors,
      os: None,
      os_version: None,
      user_agent: None,
      args: req.args().clone(),
    };
    assert!(Vetted::connect_auth(&auth(true), caller).unwrap().ignore_tls_errors);
    assert!(!Vetted::connect_auth(&auth(false), caller).unwrap().ignore_tls_errors);
  }

  #[test]
  fn connect_rejects_untrusted_programs_and_unusable_files() {
    let dir = tempfile::tempdir().unwrap();
    let script = script(dir.path(), "bin", "script", 0o755);
    let link = dir.path().join("link.pem");
    symlink(file(&dir, "key.pem", 0o600), &link).unwrap();
    let (script, link) = (script.to_str().unwrap().to_string(), link.to_str().unwrap().to_string());

    let req = connect_request(|req| req.with_vpnc_script(script.clone()));
    assert!(matches!(Vetted::connect(req, me()), Err(Rejection::Program { .. })));
    let req = connect_request(|req| req.with_csd_wrapper(script));
    assert!(matches!(Vetted::connect(req, me()), Err(Rejection::Program { .. })));
    let req = connect_request(|req| req.with_certificate(link.clone()));
    assert!(matches!(Vetted::connect(req, me()), Err(Rejection::File { .. })));
    let req = connect_request(|req| req.with_sslkey(link));
    assert!(matches!(Vetted::connect(req, me()), Err(Rejection::File { .. })));
  }

  fn wire_request(certificate: Option<ClientCertificate>, vpnc_script: Option<&str>) -> WireRequest {
    let mut request = crate::attempt::fake::request();
    request.target.client_certificate = certificate;
    request.tunnel.vpnc_script = vpnc_script.map(str::to_owned);
    request
  }

  fn rejected_kind(refusal: Refusal) -> FailureKind {
    match refusal {
      Refusal::Rejected(failure) => failure.kind,
      Refusal::Invalid(message) => panic!("invalid: {message}"),
    }
  }

  #[test]
  fn v6_refusals_name_the_field() {
    let rejected = |field| FailureKind::RequestRejected { field };
    let with_pin = ClientCertificate::Pkcs11 {
      uri: "pkcs11:id=%01?pin-value=1234".to_string(),
      pin: None,
    };
    let refused = vet_target(&wire_request(Some(with_pin), None).target, me()).unwrap_err();
    assert_eq!(rejected_kind(refused), rejected(RejectedField::Pkcs11Uri));
    let module = ClientCertificate::Pkcs11 {
      uri: "pkcs11:module-path=/tmp/evil.so;id=%01".to_string(),
      pin: None,
    };
    let mut request = wire_request(Some(module), None);
    assert_eq!(
      rejected_kind(vet_sign_in(&mut request, me()).unwrap_err()),
      rejected(RejectedField::Pkcs11Uri)
    );
    let mut request = wire_request(None, Some("/tmp/script.sh"));
    assert_eq!(
      rejected_kind(vet_sign_in(&mut request, me()).unwrap_err()),
      rejected(RejectedField::VpncScript)
    );
    let empty = ClientCertificate::File {
      certificate: gp_protocol::SecretBytes::default(),
      key: None,
      key_password: None,
    };
    let refused = vet_target(&wire_request(Some(empty), None).target, me()).unwrap_err();
    assert_eq!(rejected_kind(refused), rejected(RejectedField::Certificate));
    let mut nul = wire_request(None, None);
    nul.target.profile.user_agent = Some("x\0".to_string());
    assert!(matches!(vet_sign_in(&mut nul, me()), Err(Refusal::Invalid(_))));
    let mut fixed = wire_request(None, None);
    fixed.gateway = GatewayMode::Fixed {
      address: "gw\n.example.com".to_string(),
    };
    assert!(matches!(vet_sign_in(&mut fixed, me()), Err(Refusal::Invalid(_))));
  }

  #[test]
  fn a_v6_sign_in_keeps_a_token_uri_and_the_canonical_trusted_script() {
    let (dir, anchor) = anchored_tree();
    let script = script(dir.path(), "etc/vpnc", "vpnc-script", 0o755);
    let smart_card = ClientCertificate::Pkcs11 {
      uri: "pkcs11:token=PIV;id=%01;type=cert".to_string(),
      pin: Some(Secret::new("S3cr3t-PIN-4711")),
    };
    let padded = format!("  {}  ", script.display());
    let mut request = wire_request(Some(smart_card), Some(&padded));
    vet_sign_in_at(&mut request, me(), &anchor).unwrap();
    assert_eq!(request.tunnel.vpnc_script.as_deref(), Some(canonical(&script).as_str()));

    let mut blank = wire_request(None, Some("   "));
    vet_sign_in_at(&mut blank, me(), &anchor).unwrap();
    assert_eq!(blank.tunnel.vpnc_script, None);
  }

  #[test]
  fn listed_scripts_pass_the_checks() {
    let (dir, anchor) = anchored_tree();
    let good = script(dir.path(), "etc/vpnc", "vpnc-script", 0o755);
    let other = script(dir.path(), "usr/libexec/gpclient", "hipreport.sh", 0o755);
    script(dir.path(), "etc/vpnc", "not-executable", 0o644);
    script(dir.path(), "etc/vpnc", "group-writable", 0o775);
    script(dir.path(), "opt/elsewhere", "outside", 0o755);
    let outside = dir.path().join("opt/elsewhere/outside");
    symlink(&outside, dir.path().join("etc/vpnc/link-outside")).unwrap();
    let listed = vpnc_scripts_at(me(), &anchor);
    assert_eq!(
      listed,
      vec![
        good.to_string_lossy().into_owned(),
        other.to_string_lossy().into_owned()
      ]
    );

    let stranger = Anchor {
      owner: anchor.owner + 1,
      ..anchor
    };
    assert!(vpnc_scripts_at(me(), &stranger).is_empty());
  }
}
