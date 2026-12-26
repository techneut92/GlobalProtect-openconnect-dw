//! The logout goes on while the packaged vpnc-script takes the routes back
//! under it (design §3.14), on a machine that reaches the gateway through a
//! router and can have a second uplink.

use std::net::Shutdown;

use super::*;

const TEST: &str = "uplinks::a_logout_stays_on_its_way_while_the_routes_go";
const GATEWAY: &str = "198.51.100.1";
/// What each byte takes to the gateway, and back again. So the request of the
/// logout leaves long after the script has taken the gateway's route away.
const DELAY: Duration = Duration::from_millis(100);

const PACKAGED: &str = include_str!("../../../../packaging/files/usr/libexec/gpclient/vpnc-script");
/// Runs it and notes that it is done.
const SCRIPT: &str = "#!/bin/sh\n/bin/sh \"${0%/*}/packaged\" && echo \"$reason\" >> \"${0%/*}/log\"\n";

/// The packaged script without the machine's hooks and DNS, whose restore takes
/// this many seconds.
fn packaged(restore: u32) -> String {
  const MAIN: &str = "\n#### Main\n";
  assert_eq!(PACKAGED.matches(MAIN).count(), 1);
  let own = format!("\nHOOKS_DIR=/nonexistent\nMODIFYRESOLVCONF=true\nRESTORERESOLVCONF=\"sleep {restore}\"\n{MAIN}");
  PACKAGED.replace(MAIN, &own)
}

/// The network behind both uplinks, with the gateway in it.
struct Outside {
  gateway: Gateway,
  /// The namespace, by the thread that made it.
  thread: libc::pid_t,
}

impl Outside {
  fn new(setup: Setup) -> Outside {
    let (sender, made) = mpsc::channel();
    thread::spawn(move || {
      // SAFETY: it only changes this thread and those that it starts.
      assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
      run("ip", &["link", "set", "dev", "lo", "up"]);
      run("ip", &["address", "add", &format!("{GATEWAY}/32"), "dev", "lo"]);
      let gateway = Gateway::start(setup);
      let to = SocketAddr::from(([127, 0, 0, 1], gateway.port()));
      let listener = TcpListener::bind((GATEWAY, gateway.port())).unwrap();
      // SAFETY: it only asks.
      let thread = unsafe { libc::gettid() };
      sender.send(Outside { gateway, thread }).unwrap();
      for stream in listener.incoming() {
        let near = stream.unwrap();
        let far = TcpStream::connect(to).unwrap();
        let (near2, far2) = (near.try_clone().unwrap(), far.try_clone().unwrap());
        thread::spawn(move || late(near, far));
        thread::spawn(move || late(far2, near2));
      }
    });
    made.recv_timeout(LONG).unwrap()
  }

  fn ip(&self, args: &[&str]) {
    let namespace = format!("--net=/proc/{}/task/{}/ns/net", std::process::id(), self.thread);
    run("nsenter", &[&[&namespace, "ip"], args].concat());
  }

  /// Connects this machine with an interface `name`, which has `address`. Its
  /// default route has `metric`.
  fn uplink(&self, name: &str, address: &str, router: &str, metric: &str) {
    let peer = format!("{name}-peer");
    let thread = self.thread.to_string();
    run(
      "ip",
      &[
        "link", "add", name, "type", "veth", "peer", "name", &peer, "netns", &thread,
      ],
    );
    self.ip(&["link", "set", "dev", &peer, "up"]);
    run("ip", &["address", "add", address, "dev", name]);
    run("ip", &["link", "set", "dev", name, "up"]);
    run(
      "ip",
      &["route", "add", "default", "via", router, "dev", name, "metric", metric],
    );
  }
}

/// Passes on what comes, each byte [`DELAY`] later.
fn late(mut from: TcpStream, mut to: TcpStream) {
  let (sender, waiting) = mpsc::channel::<(Instant, Vec<u8>)>();
  thread::spawn(move || {
    for (at, bytes) in waiting {
      thread::sleep(at.saturating_duration_since(Instant::now()));
      if to.write_all(&bytes).is_err() {
        break;
      }
    }
    let _ = to.shutdown(Shutdown::Write);
  });
  let mut bytes = vec![0; 1 << 16];
  while let Ok(length @ 1..) = from.read(&mut bytes) {
    if sender.send((Instant::now() + DELAY, bytes[..length].to_vec())).is_err() {
      break;
    }
  }
}

impl Client {
  fn start_packaged(gateway: &Gateway, restore: u32) -> Client {
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    write_program(&path("script"), SCRIPT);
    fs::write(path("packaged"), packaged(restore)).unwrap();
    let output = File::create(path("output")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_gpclient"))
      .args(["--ignore-tls-errors", "connect"])
      .arg(format!("https://{GATEWAY}:{}", gateway.port()))
      .args(["--as-gateway", "--user", "jdoe", "--passwd-on-stdin"])
      .args(["--interface", INTERFACE, "--script"])
      .arg(path("script"))
      .process_group(0)
      .stdin(Stdio::piped())
      .stdout(output.try_clone().unwrap())
      .stderr(output)
      .spawn()
      .unwrap();
    child.stdin.take().unwrap().write_all(b"secret\n").unwrap();
    Client { directory, child }
  }
}

#[test]
#[ignore = "makes a tunnel interface: needs root and a network namespace of its own, as CI gives it"]
fn a_logout_stays_on_its_way_while_the_routes_go() {
  /// What happens once the tunnel is up.
  type Change = fn(&Outside);
  /// Nobody answers behind this one, as in a network that does not know the
  /// address of the first.
  fn elsewhere(outside: &Outside) {
    outside.uplink("second", "10.2.0.2/24", "10.2.0.1", "100");
  }
  fn another_vpn(outside: &Outside) {
    outside.uplink("second", "10.2.0.2/24", "10.2.0.1", "700");
    for half in ["0.0.0.0/1", "128.0.0.0/1"] {
      run("ip", &["route", "add", half, "via", "10.2.0.1", "dev", "second"]);
    }
  }
  /// The router has learnt that the first address is there too, as it does from
  /// a machine with Linux, and sends its answers there.
  fn same_network(outside: &Outside) {
    outside.uplink("second", "10.1.0.3/24", "10.1.0.1", "100");
    let link = run("ip", &["-oneline", "link", "show", "dev", "second"]);
    let mac = link.split_once("link/ether ").unwrap().1.split(' ').next().unwrap();
    outside.ip(&["neighbour", "add", "10.1.0.2", "lladdr", mac, "dev", "second-peer"]);
    outside.ip(&["route", "add", "10.1.0.2", "dev", "second-peer"]);
  }

  take_the_network(TEST);
  let (all, some) = (&[][..], &["10.99.0.0/16"][..]);
  let cases: [(&str, &[&str], u32, Change); 6] = [
    ("one uplink", some, 0, |_| ()),
    ("a DNS restore that hangs", all, 7, |_| ()),
    ("a better uplink in another network", some, 0, elsewhere),
    ("the same with every route in the tunnel", all, 0, elsewhere),
    ("another VPN", some, 0, another_vpn),
    ("a better uplink in the same network", some, 0, same_network),
  ];
  for (what, routes, restore, change) in cases {
    let setup = Setup {
      config: ConfigTemplate {
        access_routes: routes.iter().map(|route| route.to_string()).collect(),
        dns: vec!["10.99.0.53".into()],
        ..ConfigTemplate::default()
      },
      esp: None,
      ..Setup::default()
    };
    let outside = Outside::new(setup.sign_in());
    outside.uplink("first", "10.1.0.2/24", "10.1.0.1", "600");
    outside.ip(&["address", "add", "10.1.0.1/24", "dev", "first-peer"]);
    let mut client = Client::start_packaged(&outside.gateway, restore);
    client.wait_until_up();
    change(&outside);

    client.interrupt();
    let status = client.wait("the end", |client| client.child.try_wait().unwrap());
    let output = client.read("output");
    assert!(status.success() && !has_interface(), "{what}: {output}");
    assert_eq!(
      client.read("log"),
      "pre-init\nconnect\ndisconnect\n",
      "{what}: {output}"
    );
    assert!(output.contains("Logout successful."), "{what}: {output}");
    assert_eq!(
      outside.gateway.records().count(RequestKind::Logout),
      1,
      "{what}: {output}"
    );
    let left = run("ip", &["route", "show", "to", GATEWAY]);
    assert_eq!(left, "", "{what}: the route to the gateway is still there");
    for name in ["first", "second"] {
      if interfaces(&fs::read_to_string("/proc/self/net/dev").unwrap()).any(|there| there == name) {
        run("ip", &["link", "delete", "dev", name]);
      }
    }
  }
}
