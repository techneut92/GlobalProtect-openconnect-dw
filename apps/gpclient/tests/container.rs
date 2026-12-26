//! `gpclient connect` with a real tunnel interface, against gp-testgw.
//!
//! These tests make an interface, addresses and routes and end connections, so
//! each runs in a network namespace of its own and nowhere else: [`refusal`]
//! sees to it. They need root there. CI starts them so
//! (`.github/workflows/build.yaml`).
#![cfg(target_os = "linux")]

use std::{
  env,
  fs::{self, File},
  io::{self, ErrorKind, Read, Write},
  net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
  os::{
    fd::AsRawFd,
    unix::{fs::PermissionsExt, process::CommandExt},
  },
  path::{Path, PathBuf},
  process::{Child, Command, Stdio},
  ptr, slice,
  sync::mpsc::{self, Receiver, Sender},
  thread,
  time::{Duration, Instant},
};

use gp_testgw::{ConfigTemplate, Gateway, RequestKind, Setup};
use tempfile::TempDir;

#[path = "container/uplinks.rs"]
mod uplinks;

const VARIABLE: &str = "GPCLIENT_CONTAINER_TEST";
const CONNECT: &str = "connect_over_a_tunnel_interface";
const CONNECTIONS: &str = "connections_over_a_tunnel_end_with_it";
const HELD: &str = "a_connection_that_a_program_holds_does_not_hold_up_the_end";
const EARLIER: &str = "connections_from_before_a_tunnel_end_when_it_is_up";
const INTERFACE: &str = "gptest0";
const LOCK_FILE: &str = "/var/run/gpclient.lock";
const LONG: Duration = Duration::from_secs(60);

/// In the place of the vpnc-script. The packaged one also changes the DNS
/// servers, which no network namespace keeps to itself. After its routes the
/// connect does what `HOOK` says, as the packaged one runs its hooks. The
/// disconnect takes as long as there is a file `hold` beside it.
const SCRIPT: &str = r#"#!/bin/sh
set -e
if [ "$reason" = connect ]; then
  ip link set dev "$TUNDEV" up mtu "$INTERNAL_IP4_MTU"
  ip addr add "$INTERNAL_IP4_ADDRESS/32" dev "$TUNDEV"
  ip route add 10.99.0.0/16 dev "$TUNDEV"
  if [ -n "$INTERNAL_IP6_ADDRESS" ]; then
    ip addr add "$INTERNAL_IP6_ADDRESS/128" dev "$TUNDEV"
    ip route add fd00:98::/32 dev "$TUNDEV"
  fi
  eval "$HOOK"
fi
if [ "$reason" = disconnect ]; then
  : > "${0%/*}/disconnecting"
  while [ -e "${0%/*}/hold" ]; do sleep 0.1; done
fi
echo "$reason" >> "${0%/*}/log"
"#;

/// The names in `/proc/self/net/dev`.
fn interfaces(text: &str) -> impl Iterator<Item = &str> {
  let names = text.lines().filter_map(|line| line.split_once(':'));
  names.map(|(name, _)| name.trim())
}

/// Why `test` must not run here. `asked` is the value of [`VARIABLE`],
/// `own` and `first` are the network namespaces of this process and of the
/// first one of the machine, and `routes` and `devices` are
/// `/proc/self/net/route` and `/proc/self/net/dev`.
fn refusal(
  test: &str,
  asked: Option<&str>,
  own: Option<&Path>,
  first: Option<&Path>,
  routes: Option<&str>,
  devices: Option<&str>,
) -> Option<&'static str> {
  if asked != Some(test) {
    return Some("nobody asked for it by its name");
  }
  match (own, first) {
    (Some(own), Some(first)) if own != first => (),
    (Some(_), Some(_)) => return Some("this is the network of the machine"),
    _ => return Some("it is not known whose network this is"),
  }
  let (Some(routes), Some(devices)) = (routes, devices) else {
    return Some("it is not known what this network has");
  };
  // A network that never had a route does not even have the header.
  if routes.lines().nth(1).is_some() {
    return Some("this network has routes");
  }
  if !interfaces(devices).eq(["lo"]) {
    return Some("this network has more than a loopback interface");
  }
  None
}

#[test]
fn the_test_runs_only_when_asked_and_in_a_network_of_its_own() {
  let (own, first) = (Path::new("net:[4026532000]"), Path::new("net:[4026531840]"));
  let (own, first) = (Some(own), Some(first));
  let header = "Iface\tDestination\tGateway\n";
  let used = Some("Iface\tDestination\tGateway\neth0\t00000000\t0100000A\n");
  let devices = "Inter-|   Receive  |  Transmit\n face |bytes    |bytes\n";
  let lo = format!("{devices}    lo:       0       0\n");
  let more = format!("{lo}  eth0:    1500       0\n");
  let (none, lo, more) = (Some(devices), Some(lo.as_str()), Some(more.as_str()));
  // A new network has no text at all, and once it had a route the header.
  for routes in ["", header] {
    assert_eq!(
      refusal(CONNECT, Some(CONNECT), own, first, Some(routes), lo),
      None,
      "{routes:?}"
    );
  }
  let header = Some(header);
  for (asked, own, first, routes, devices) in [
    (None, own, first, header, lo),
    (Some("1"), own, first, header, lo),
    (Some(CONNECTIONS), own, first, header, lo),
    (Some(CONNECT), first, first, header, lo),
    (Some(CONNECT), None, first, header, lo),
    (Some(CONNECT), own, None, header, lo),
    (Some(CONNECT), own, first, used, lo),
    (Some(CONNECT), own, first, None, lo),
    (Some(CONNECT), own, first, header, more),
    (Some(CONNECT), own, first, Some(""), more),
    (Some(CONNECT), own, first, header, none),
    (Some(CONNECT), own, first, header, Some("")),
    (Some(CONNECT), own, first, header, None),
  ] {
    let refused = refusal(CONNECT, asked, own, first, routes, devices);
    assert!(refused.is_some(), "{asked:?} {own:?} {first:?} {routes:?} {devices:?}");
  }
  // The kernel's own text reads as the one above.
  let devices = fs::read_to_string("/proc/self/net/dev").unwrap();
  assert!(interfaces(&devices).any(|name| name == "lo"), "{devices}");
}

fn write_program(path: &Path, text: &str) {
  fs::write(path, text).unwrap();
  fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// With a program in the place of `ip`, so that nothing changes, and one in the
/// place of `sleep`, which ends the wait of the disconnect.
#[test]
fn the_script_sets_the_interface_up_at_the_connect_alone() {
  let directory = tempfile::tempdir().unwrap();
  let path = |name: &str| directory.path().join(name);
  write_program(&path("script"), SCRIPT);
  write_program(&path("ip"), "#!/bin/sh\necho \"$*\" >> \"${0%/*}/calls\"\n");
  write_program(&path("sleep"), "#!/bin/sh\n/bin/rm \"${0%/*}/hold\"\n");
  fs::write(path("hold"), "").unwrap();
  for reason in ["pre-init", "connect", "disconnect"] {
    assert!(path("hold").exists() && !path("disconnecting").exists(), "{reason}");
    let status = Command::new(path("script"))
      .env_clear()
      .env("PATH", directory.path())
      .envs([
        ("reason", reason),
        ("TUNDEV", INTERFACE),
        ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
        ("INTERNAL_IP4_MTU", "1400"),
      ])
      .status()
      .unwrap();
    assert!(status.success(), "{reason}");
  }
  assert!(!path("hold").exists() && path("disconnecting").exists());
  assert_eq!(
    fs::read_to_string(path("calls")).unwrap(),
    "link set dev gptest0 up mtu 1400\naddr add 10.0.0.2/32 dev gptest0\nroute add 10.99.0.0/16 dev gptest0\n"
  );
  assert_eq!(
    fs::read_to_string(path("log")).unwrap(),
    "pre-init\nconnect\ndisconnect\n"
  );
}

/// What `program` prints. It must succeed.
fn run(program: &str, args: &[&str]) -> String {
  let output = Command::new(program).args(args).env("LC_ALL", "C").output().unwrap();
  let text = String::from_utf8_lossy(&output.stdout).into_owned();
  assert!(
    output.status.success(),
    "{program} {args:?}: {text}{}",
    String::from_utf8_lossy(&output.stderr)
  );
  text
}

fn has_interface() -> bool {
  let devices = fs::read_to_string("/proc/self/net/dev").unwrap();
  interfaces(&devices).any(|name| name == INTERFACE)
}

fn routes() -> String {
  fs::read_to_string("/proc/self/net/route").unwrap()
}

struct Client {
  directory: TempDir,
  child: Child,
}

impl Client {
  fn start(gateway: &Gateway) -> Client {
    Client::with_hook(gateway, "")
  }

  fn with_hook(gateway: &Gateway, hook: &str) -> Client {
    let directory = tempfile::tempdir().unwrap();
    let script = directory.path().join("script");
    write_program(&script, SCRIPT);
    fs::write(directory.path().join("hold"), "").unwrap();
    let output = File::create(directory.path().join("output")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_gpclient"))
      .args(["--ignore-tls-errors", "connect", &gateway.url(), "--as-gateway"])
      .args(["--user", "jdoe", "--passwd-on-stdin"])
      .args(["--interface", INTERFACE, "--script"])
      .arg(script)
      .env("HOOK", hook)
      .process_group(0)
      .stdin(Stdio::piped())
      .stdout(output.try_clone().unwrap())
      .stderr(output)
      .spawn()
      .unwrap();
    child.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    Client { directory, child }
  }

  fn read(&self, name: &str) -> String {
    fs::read_to_string(self.directory.path().join(name)).unwrap_or_default()
  }

  /// What a Ctrl-C in a terminal does: an interrupt for the whole group.
  fn interrupt(&self) {
    let group = libc::pid_t::try_from(self.child.id()).unwrap();
    // SAFETY: the group of the client that this test has started and not
    // waited for.
    assert_eq!(unsafe { libc::kill(-group, libc::SIGINT) }, 0);
  }

  fn wait_until_up(&mut self) {
    self.wait("the connect script", |client| {
      let ended = client.child.try_wait().unwrap();
      assert_eq!(ended, None, "{}", client.read("output"));
      client.read("log").contains("connect\n").then_some(())
    });
  }

  fn wait<T>(&mut self, what: &str, mut found: impl FnMut(&mut Self) -> Option<T>) -> T {
    let deadline = Instant::now() + LONG;
    loop {
      if let Some(value) = found(self) {
        return value;
      }
      assert!(
        Instant::now() < deadline,
        "waited too long for {what}: {}",
        self.read("output")
      );
      thread::sleep(Duration::from_millis(20));
    }
  }
}

impl Drop for Client {
  /// A failed test leaves no client behind.
  fn drop(&mut self) {
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

/// Makes the loopback interface of a network that is there for `test` alone.
fn take_the_network(test: &str) {
  let namespace = |process: &str| fs::read_link(PathBuf::from(format!("/proc/{process}/ns/net"))).ok();
  let refused = refusal(
    test,
    env::var(VARIABLE).ok().as_deref(),
    namespace("self").as_deref(),
    namespace("1").as_deref(),
    fs::read_to_string("/proc/self/net/route").ok().as_deref(),
    fs::read_to_string("/proc/self/net/dev").ok().as_deref(),
  );
  if let Some(why) = refused {
    panic!("This test does not run here: {why}");
  }
  run("ip", &["link", "set", "dev", "lo", "up"]);
}

#[test]
#[ignore = "makes a tunnel interface: needs root and a network namespace of its own, as CI gives it"]
fn connect_over_a_tunnel_interface() {
  take_the_network(CONNECT);
  let without_a_tunnel = routes();
  let gateway = Gateway::start(Setup::default().sign_in());
  assert!(!has_interface());
  let mut client = Client::start(&gateway);
  client.wait_until_up();
  let address = run("ip", &["-oneline", "-4", "address", "show", "dev", INTERFACE]);
  assert!(address.contains(" 10.0.0.2/32 "), "{address}");

  // To a host behind the gateway, which answers.
  let ping = run("ping", &["-n", "-c", "5", "-i", "0.2", "-W", "10", "10.99.0.9"]);
  assert!(ping.contains(" 5 received"), "{ping}");
  let records = gateway.records();
  assert!(records.data().filter(|packet| packet.echo.is_some()).count() >= 5);
  assert_eq!(records.count(RequestKind::Logout), 0);
  let output = client.read("output");
  assert!(
    output.contains("Tunnel engine native, rekey on-loss (from the default)"),
    "{output}"
  );

  client.interrupt();
  client.wait("the disconnect script", |client| {
    client.directory.path().join("disconnecting").exists().then_some(())
  });
  // Another one stops neither the script nor what comes after it.
  client.interrupt();
  fs::remove_file(client.directory.path().join("hold")).unwrap();
  let status = client.wait("the end", |client| client.child.try_wait().unwrap());
  let output = client.read("output");
  assert!(status.success(), "{output}");
  assert_eq!(client.read("log"), "pre-init\nconnect\ndisconnect\n", "{output}");
  assert_eq!(gateway.records().count(RequestKind::Logout), 1, "{output}");
  assert!(!has_interface(), "the interface is still there");
  assert_eq!(routes(), without_a_tunnel, "a route is still there");
  assert!(!Path::new(LOCK_FILE).exists(), "the lock file is still there");
}

/// How long a program waits at most for the end of its connection.
const SOON: Duration = Duration::from_secs(1);
/// The addresses that the gateway gives.
const ADDRESS: &str = "10.0.0.2";
const ADDRESS6: &str = "fd00::2";
/// What gpclient says before the number of connections that it closed.
const CLOSED: &str = "Connections closed from an address that the tunnel no longer has: ";

/// A gateway that gives both addresses.
fn dual_stack() -> Gateway {
  let setup = Setup {
    config: ConfigTemplate::default().dual_stack(),
    esp: None,
    ..Setup::default()
  };
  Gateway::start(setup.sign_in())
}

/// The host behind the gateway that takes connections, by one of its addresses.
fn host(address: &str) -> SocketAddr {
  SocketAddr::new(address.parse().unwrap(), 80)
}

/// The other end of what is not in the tunnel: it sends back what it gets.
fn echoes(address: &str) -> SocketAddr {
  let listener = TcpListener::bind((address, 0)).unwrap();
  let address = listener.local_addr().unwrap();
  thread::spawn(move || {
    for stream in listener.incoming() {
      let mut stream = stream.unwrap();
      let mut byte = [0];
      while stream.read_exact(&mut byte).is_ok() {
        stream.write_all(&byte).unwrap();
      }
    }
  });
  address
}

/// Whether what a program sends over `stream` comes back.
fn works(stream: &mut TcpStream) -> bool {
  let mut answer = [0];
  stream
    .write_all(b"a")
    .and_then(|()| stream.read_exact(&mut answer))
    .is_ok()
}

/// A connection that works, from `own` to `to`.
fn connection(own: &str, to: SocketAddr) -> TcpStream {
  let mut stream = TcpStream::connect(to).unwrap();
  assert_eq!(stream.local_addr().unwrap().ip(), own.parse::<IpAddr>().unwrap());
  stream.set_read_timeout(Some(SOON)).unwrap();
  assert!(works(&mut stream), "{own} to {to}");
  stream
}

/// The error that ended what `got` was read from, or None when it waited in
/// vain.
fn end(got: io::Result<usize>) -> Option<ErrorKind> {
  let kind = got.expect_err("nobody sends anything").kind();
  (!matches!(kind, ErrorKind::WouldBlock | ErrorKind::TimedOut)).then_some(kind)
}

/// What follows [`CLOSED`] in each such line of `output`.
fn closed(output: &str) -> Vec<&str> {
  let lines = output.lines();
  lines.filter_map(|line| Some(line.split_once(CLOSED)?.1)).collect()
}

/// Windows ends the connections of an address that goes away, and Linux leaves
/// them to hang.
#[test]
#[ignore = "makes a tunnel interface: needs root and a network namespace of its own, as CI gives it"]
fn connections_over_a_tunnel_end_with_it() {
  const OTHER: &str = "192.0.2.5";
  take_the_network(CONNECTIONS);
  run("ip", &["address", "add", &format!("{OTHER}/32"), "dev", "lo"]);

  // At the end of the second tunnel another interface has the IPv4 address.
  for stays in [false, true] {
    let gateway = dual_stack();
    let mut client = Client::start(&gateway);
    client.wait_until_up();
    let mut others = [
      connection(OTHER, echoes(OTHER)),
      connection("127.0.0.1", echoes("127.0.0.1")),
    ];
    let listening = TcpListener::bind((ADDRESS, 0)).unwrap();
    let bound = [ADDRESS, ADDRESS6].map(|address| UdpSocket::bind((address, 0)).unwrap());
    let mut sending = connection(ADDRESS, host("10.99.0.9"));
    let mut waiting = connection(ADDRESS, host("10.99.0.9"));
    let mut in_ipv6_socket = connection(&format!("::ffff:{ADDRESS}"), host("::ffff:10.99.0.9"));
    let mut in_ipv6 = connection(ADDRESS6, host("fd00:98::9"));
    let datagrams = UdpSocket::bind("[::]:0").unwrap();
    datagrams.connect(host("fd00:98::9")).unwrap();
    assert_eq!(
      datagrams.local_addr().unwrap().ip(),
      ADDRESS6.parse::<IpAddr>().unwrap()
    );
    datagrams.set_read_timeout(Some(SOON)).unwrap();
    if stays {
      run("ip", &["address", "add", &format!("{ADDRESS}/32"), "dev", "lo"]);
    }

    fs::remove_file(client.directory.path().join("hold")).unwrap();
    client.interrupt();
    let status = client.wait("the end", |client| client.child.try_wait().unwrap());
    let output = client.read("output");
    assert!(status.success() && !has_interface(), "{output}");

    let aborted = Some(ErrorKind::ConnectionAborted);
    let expected = if stays { None } else { aborted };
    let sent = sending.write_all(b"b").and_then(|()| sending.read(&mut [0]));
    assert_eq!(end(sent), expected, "{output}");
    assert_eq!(end(waiting.read(&mut [0])), expected, "{output}");
    assert_eq!(end(in_ipv6_socket.read(&mut [0])), expected, "{output}");
    assert_eq!(end(in_ipv6.read(&mut [0])), aborted, "{output}");
    assert_eq!(end(datagrams.recv(&mut [0])), aborted, "{output}");
    assert_eq!(closed(&output), [if stays { "2" } else { "5" }], "{output}");

    for stream in &mut others {
      assert!(works(stream), "{stream:?}: {output}");
    }
    listening.set_nonblocking(true).unwrap();
    let error = listening.accept().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock, "it listens no more: {output}");
    for socket in &bound {
      socket.set_nonblocking(true).unwrap();
      let error = socket.recv(&mut [0]).unwrap_err();
      assert_eq!(error.kind(), ErrorKind::WouldBlock, "{socket:?}: {output}");
    }
  }
}

/// The length of [`SilentFile`].
const PAGE: u16 = 4096;

/// A file whose bytes never come: a read of them fails once this is dropped. It
/// is the root of a file system of its own, which a thread serves to the kernel
/// over FUSE.
struct SilentFile {
  directory: TempDir,
  /// That the file system is there, and then each read of the file.
  news: Receiver<()>,
  held: Option<Sender<()>>,
}

impl SilentFile {
  fn new() -> SilentFile {
    let directory = tempfile::tempdir().unwrap();
    let (sender, news) = mpsc::channel();
    let (held, end) = mpsc::channel();
    let file = SilentFile {
      directory,
      news,
      held: Some(held),
    };
    let path = file.path();
    File::create(&path).unwrap();
    thread::spawn(move || {
      // The kernel lets go of who reads the file when the last descriptor of
      // the file system is closed. With a table of its own for them, this
      // thread has the only one, so that also happens when the test is killed.
      // SAFETY: it only changes this thread.
      assert_eq!(unsafe { libc::unshare(libc::CLONE_FILES) }, 0);
      let kernel = File::options().read(true).write(true).open("/dev/fuse").unwrap();
      let mounted = Command::new("mount")
        .args(["--internal-only", "--types", "fuse", "--options"])
        .args(["fd=0,rootmode=100000,user_id=0,group_id=0", "silent"])
        .arg(path)
        .stdin(kernel.try_clone().unwrap())
        .status()
        .unwrap();
      assert!(mounted.success());
      serve(&kernel, &sender, &end);
    });
    file.news.recv_timeout(LONG).unwrap();
    file
  }

  fn path(&self) -> PathBuf {
    self.directory.path().join("file")
  }

  /// The bytes of the file, which the kernel reads once one of them is used.
  /// Only the kernel may use them: this process would end by it.
  fn bytes(&self) -> &'static [u8] {
    let file = File::open(self.path()).unwrap();
    // Until somebody asks how long it is, it is empty for the kernel.
    assert_eq!(file.metadata().unwrap().len(), u64::from(PAGE));
    let (kind, access) = (libc::MAP_SHARED, libc::PROT_READ);
    // SAFETY: a new mapping, in a place that the kernel chooses.
    let start = unsafe { libc::mmap(ptr::null_mut(), PAGE.into(), access, kind, file.as_raw_fd(), 0) };
    assert_ne!(start, libc::MAP_FAILED);
    // SAFETY: it has this length, stays until the process ends, and nothing
    // writes to it or to the file.
    unsafe { slice::from_raw_parts(start.cast(), PAGE.into()) }
  }
}

impl Drop for SilentFile {
  fn drop(&mut self) {
    self.held = None;
    let _ = Command::new("umount").arg("--lazy").arg(self.path()).status();
  }
}

/// Answers what the kernel asks about the file system, until it asks for the
/// bytes of the file and `held` has ended.
fn serve(mut kernel: &File, news: &Sender<()>, held: &Receiver<()>) {
  const GETATTR: u32 = 3;
  const OPEN: u32 = 14;
  const READ: u32 = 15;
  const INIT: u32 = 26;
  // Two numbers of 32 bits, as they lie in memory.
  let pair = |first: u32, second: u32| {
    let bytes = [first.to_ne_bytes(), second.to_ne_bytes()].concat();
    u64::from_ne_bytes(bytes.try_into().unwrap())
  };
  let _ = news.send(());
  let mut question = vec![0; 1 << 20];
  while kernel.read(&mut question).is_ok() {
    let body = match u32::from_ne_bytes(question[4..8].try_into().unwrap()) {
      // The version of the protocol, and no wishes.
      INIT => vec![pair(7, 31), 0, 0, 0, 0, 0, 0, 0],
      GETATTR => {
        let (size, block) = (u64::from(PAGE), pair(PAGE.into(), 0));
        // After how long this holds: the number of the file, its size, its
        // blocks, its times, its kind, and how many names it has.
        let kind = pair(0, libc::S_IFREG | 0o444);
        vec![3600, 0, 1, size, 8, 0, 0, 0, 0, kind, pair(1, 0), 0, block]
      }
      OPEN => vec![0, 0],
      READ => {
        let _ = news.send(());
        let _ = held.recv();
        return;
      }
      _ => vec![],
    };
    let error = if body.is_empty() { libc::ENOSYS } else { 0 };
    let length = u32::try_from(16 + 8 * body.len()).unwrap();
    let head = pair(length, error.wrapping_neg().cast_unsigned());
    let number = u64::from_ne_bytes(question[8..16].try_into().unwrap());
    let answer = [head, number].into_iter().chain(body);
    let answer: Vec<u8> = answer.flat_map(u64::to_ne_bytes).collect();
    // Nobody waits for some of them.
    let _ = kernel.write(&answer);
  }
}

/// The kernel closes a connection only when no program is busy with it, and one
/// that sends is until the bytes to send are there.
#[test]
#[ignore = "makes a tunnel interface: needs root and a network namespace of its own, as CI gives it"]
fn a_connection_that_a_program_holds_does_not_hold_up_the_end() {
  take_the_network(HELD);
  let gateway = dual_stack();
  let mut client = Client::start(&gateway);
  client.wait_until_up();
  // Those of IPv4 are closed first.
  let mut waiting = connection(ADDRESS, host("10.99.0.9"));
  let mut held = connection(ADDRESS6, host("fd00:98::9"));
  let file = SilentFile::new();
  let (mut sending, bytes) = (held.try_clone().unwrap(), file.bytes());
  let sent = thread::spawn(move || sending.write(bytes));
  file
    .news
    .recv_timeout(LONG)
    .expect("the kernel reads the bytes to send");

  fs::remove_file(client.directory.path().join("hold")).unwrap();
  client.interrupt();
  client.wait("what follows the closing", |client| {
    client.read("output").contains("Removing PID file").then_some(())
  });
  let output = client.read("output");
  assert_eq!(closed(&output), ["1; others can be left: timed out"], "{output}");
  let aborted = Some(ErrorKind::ConnectionAborted);
  assert_eq!(end(waiting.read(&mut [0])), aborted, "{output}");

  // The process itself stays until the kernel is done.
  drop(file);
  assert_eq!(sent.join().unwrap().unwrap_err().raw_os_error(), Some(libc::EFAULT));
  let status = client.wait("the end", |client| client.child.try_wait().unwrap());
  assert!(status.success() && !has_interface(), "{output}");
  assert_eq!(end(held.read(&mut [0])), aborted, "{output}");
}

/// The network card of this network and its addresses.
const CARD: &str = "card0";
const CARD_ADDRESS: &str = "192.0.2.2";
const CARD_ADDRESS6: &str = "fd00:97::2";

/// What programs reach through the network card.
struct Outside {
  /// Hosts at addresses that the tunnel takes over, which send back what they
  /// get. Each has one connection.
  taken: SocketAddr,
  taken6: SocketAddr,
  marked: SocketAddr,
  hooked: SocketAddr,
  /// The same, but it sends by itself, all the time.
  talks: SocketAddr,
  /// A host that the tunnel leaves alone.
  left: SocketAddr,
}

/// Gives this network a card. What it leads to is a network of a thread, whose
/// listeners stay until the test ends.
fn plug_in() -> Outside {
  let (sender, receiver) = mpsc::channel();
  let (plugged, card) = mpsc::channel();
  let outside = thread::spawn(move || {
    // SAFETY: it only changes this thread and those that it starts.
    let thread = unsafe {
      assert_eq!(libc::unshare(libc::CLONE_NEWNET), 0);
      libc::gettid()
    };
    sender.send(thread).unwrap();
    card.recv().unwrap();
    let setup = "ip link set lo up; ip link set card1 up
      ip address add 192.0.2.1/24 dev card1; ip address add fd00:97::1/64 dev card1 nodad
      ip address add 10.99.0.9/32 dev lo; ip address add 198.51.100.1/32 dev lo
      ip address add fd00:98::9/128 dev lo nodad";
    run("sh", &["-ec", setup]);
    let listener = TcpListener::bind("10.99.0.9:0").unwrap();
    let talks = listener.local_addr().unwrap();
    thread::spawn(move || {
      let (mut stream, _) = listener.accept().unwrap();
      while stream.write_all(b"a").is_ok() {
        thread::sleep(Duration::from_millis(20));
      }
    });
    Outside {
      taken: echoes("10.99.0.9"),
      taken6: echoes("fd00:98::9"),
      marked: echoes("10.99.0.9"),
      hooked: echoes("10.99.0.9"),
      talks,
      left: echoes("198.51.100.1"),
    }
  });
  let thread = receiver.recv().unwrap();
  // The answers past the tunnel come from where the tunnel leads to.
  let setup = format!(
    "ip link add {CARD} type veth peer name card1 netns {thread}
    ip address add {CARD_ADDRESS}/24 dev {CARD}; ip address add {CARD_ADDRESS6}/64 dev {CARD} nodad
    ip link set {CARD} up
    ip route add default via 192.0.2.1; ip route add default via fd00:97::1
    ip route add default via 192.0.2.1 table 100; ip rule add fwmark {MARK} table 100
    echo 2 > /proc/sys/net/ipv4/conf/{CARD}/rp_filter"
  );
  run("sh", &["-ec", &setup]);
  plugged.send(()).unwrap();
  outside.join().unwrap()
}

/// What leads a connection past the tunnel.
const MARK: libc::c_int = 7;

fn mark(stream: &TcpStream) {
  let mark = MARK;
  let length = libc::socklen_t::try_from(size_of_val(&mark)).unwrap();
  // SAFETY: it reads `length` bytes of the mark.
  let set = unsafe {
    libc::setsockopt(
      stream.as_raw_fd(),
      libc::SOL_SOCKET,
      libc::SO_MARK,
      (&raw const mark).cast(),
      length,
    )
  };
  assert_eq!(set, 0);
}

/// A connection keeps the address of the network card, which the gateway does
/// not know. Its packets go into the tunnel all the same, once that has the
/// route.
#[test]
#[ignore = "makes a tunnel interface: needs root and a network namespace of its own, as CI gives it"]
fn connections_from_before_a_tunnel_end_when_it_is_up() {
  take_the_network(EARLIER);
  let outside = plug_in();
  let mut sending = connection(CARD_ADDRESS, outside.taken);
  let mut sending6 = connection(CARD_ADDRESS6, outside.taken6);
  let mut listening = TcpStream::connect(outside.talks).unwrap();
  listening.set_read_timeout(Some(SOON)).unwrap();
  let mut others = [
    connection(CARD_ADDRESS, outside.left),
    connection(CARD_ADDRESS, outside.marked),
    connection(CARD_ADDRESS, outside.hooked),
  ];
  mark(&others[1]);

  let gateway = dual_stack();
  let hook = format!(
    "cd \"${{0%/*}}\"; : > routed; while [ ! -e lead ]; do sleep 0.02; done
    ip rule add ipproto tcp dport {} table 100",
    outside.hooked.port()
  );
  let mut client = Client::with_hook(&gateway, &hook);
  let file = |client: &Client, name: &str| client.directory.path().join(name);
  client.wait("the routes", |client| file(client, "routed").exists().then_some(()));
  // Until the hook has led it past the tunnel its packets go into that.
  let hooked = &mut others[2];
  hooked.write_all(b"a").unwrap();
  hooked.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
  assert_eq!(end(hooked.read(&mut [0])), None, "{}", client.read("output"));
  fs::write(file(&client, "lead"), "").unwrap();
  client.wait_until_up();
  hooked.set_read_timeout(Some(SOON)).unwrap();
  hooked.read_exact(&mut [0]).unwrap();
  let reset = Some(ErrorKind::ConnectionReset);
  let got = io::copy(&mut listening, &mut io::sink()).map(|_| 0);
  assert_eq!(end(got), reset, "{}", client.read("output"));
  for stream in [&mut sending, &mut sending6] {
    let got = stream.write_all(b"b").and_then(|()| stream.read(&mut [0]));
    assert_eq!(end(got), reset, "{stream:?}: {}", client.read("output"));
  }
  for stream in &mut others {
    assert!(works(stream), "{stream:?}: {}", client.read("output"));
  }
  // What a program does next.
  connection(ADDRESS, host("10.99.0.9"));
  connection(ADDRESS6, host("fd00:98::9"));

  fs::remove_file(client.directory.path().join("hold")).unwrap();
  client.interrupt();
  let status = client.wait("the end", |client| client.child.try_wait().unwrap());
  let output = client.read("output");
  assert!(status.success() && !has_interface(), "{output}");
  let line = "Ending connections from before the tunnel, which cannot go on in it";
  let told: Vec<&str> = output.lines().filter(|text| text.contains(line)).collect();
  assert!(matches!(told[..], [text] if text.ends_with(line)), "{output}");
  for stream in &mut others {
    assert!(works(stream), "{stream:?}: {output}");
  }
}
