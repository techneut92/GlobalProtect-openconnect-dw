//! A private dbus-daemon and the gpservice binary on it. Nothing here
//! touches the user's session bus or the system bus.

#![allow(dead_code, reason = "each test file uses a part")]

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub const BUS_NAME: &str = "io.github.techneut92.GPService";
pub const OBJ_PATH: &str = "/io/github/techneut92/GPService";
pub const V5: &str = "io.github.techneut92.GPService1";
pub const V6: &str = "io.github.techneut92.GPService2";

pub struct PrivateBus {
  pub dir: tempfile::TempDir,
  daemon: Child,
  pub address: String,
}

impl PrivateBus {
  pub fn start() -> Self {
    Self::with_services(&[])
  }

  /// A bus that can start each `(name, command)` on a call to `name`.
  pub fn with_services(services: &[(&str, &str)]) -> Self {
    let dir = tempfile::tempdir().unwrap();
    let services_dir = dir.path().join("services");
    std::fs::create_dir(&services_dir).unwrap();
    for (name, exec) in services {
      std::fs::write(
        services_dir.join(format!("{name}.service")),
        format!("[D-BUS Service]\nName={name}\nExec={exec}\n"),
      )
      .unwrap();
    }
    let config = dir.path().join("bus.conf");
    std::fs::write(
      &config,
      format!(
        "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \
         \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\
         <busconfig><type>session</type><listen>unix:path={}</listen>\
         <servicedir>{}</servicedir>\
         <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
         <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
        dir.path().join("bus").display(),
        services_dir.display()
      ),
    )
    .unwrap();
    let mut daemon = Command::new("dbus-daemon")
      .arg(format!("--config-file={}", config.display()))
      .args(["--nofork", "--print-address=1"])
      .env_clear()
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::null())
      .spawn()
      .expect("dbus-daemon, which runs the private bus of the D-Bus tests");
    let mut address = String::new();
    BufReader::new(daemon.stdout.take().unwrap())
      .read_line(&mut address)
      .unwrap();
    Self {
      dir,
      daemon,
      address: address.trim().to_string(),
    }
  }

  pub async fn connect(&self) -> zbus::Connection {
    zbus::connection::Builder::address(self.address.as_str())
      .build()
      .await
      .unwrap()
  }

  /// A path no bus listens on, for the bus a test must not reach.
  pub fn nowhere(&self) -> String {
    format!("unix:path={}", self.dir.path().join("no-bus").display())
  }

  /// `gpservice` with only the environment a test gives it: `bus` as the
  /// system bus, or as the session bus with `GP_DBUS_SESSION` when
  /// `session`, and no route to any other bus.
  pub fn gpservice(&self, session: bool) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gpservice"));
    command
      .env_clear()
      .env("HOME", self.dir.path())
      .env("PATH", "/usr/bin:/bin")
      .stdin(Stdio::null());
    if session {
      command
        .env("GP_DBUS_SESSION", "1")
        .env("DBUS_SESSION_BUS_ADDRESS", &self.address)
        .env("DBUS_SYSTEM_BUS_ADDRESS", self.nowhere());
    } else {
      command
        .env("DBUS_SYSTEM_BUS_ADDRESS", &self.address)
        .env("DBUS_SESSION_BUS_ADDRESS", self.nowhere());
    }
    command
  }
}

impl Drop for PrivateBus {
  fn drop(&mut self) {
    let _ = self.daemon.kill();
    let _ = self.daemon.wait();
  }
}

/// A gpservice this test started, stopped when dropped.
pub struct Service {
  child: Child,
  log: PathBuf,
}

impl Service {
  /// Start gpservice on `bus` and wait until it owns its name.
  pub async fn start(bus: &PrivateBus, session: bool) -> Self {
    let log = bus
      .dir
      .path()
      .join(format!("gpservice-{}.log", if session { "session" } else { "system" }));
    let child = bus
      .gpservice(session)
      .arg("--dbus")
      .stdout(Stdio::null())
      .stderr(File::create(&log).unwrap())
      .spawn()
      .unwrap();
    let mut service = Self { child, log };
    let conn = bus.connect().await;
    let dbus = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !dbus.name_has_owner(BUS_NAME.try_into().unwrap()).await.unwrap() {
      if let Some(status) = service.child.try_wait().unwrap() {
        panic!("gpservice exited with {status}: {}", service.log());
      }
      assert!(
        Instant::now() < deadline,
        "gpservice did not take its name: {}",
        service.log()
      );
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
    service
  }

  pub fn log(&self) -> String {
    std::fs::read_to_string(&self.log).unwrap_or_default()
  }

  /// Ends the service with a signal, as systemd does.
  pub fn terminate(&self) {
    let pid = libc::pid_t::try_from(self.child.id()).unwrap();
    // SAFETY: the service that this test has started and not waited for.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
  }

  /// Wait up to `limit` for the service to exit.
  pub async fn exited_within(&mut self, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
      if let Some(status) = self.child.try_wait().unwrap() {
        return Some(status);
      }
      if Instant::now() >= deadline {
        return None;
      }
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
  }
}

impl Drop for Service {
  fn drop(&mut self) {
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

pub async fn call<B>(conn: &zbus::Connection, interface: &str, member: &str, body: &B) -> zbus::Result<zbus::Message>
where
  B: serde::Serialize + zbus::zvariant::DynamicType,
{
  conn
    .call_method(Some(BUS_NAME), OBJ_PATH, Some(interface), member, body)
    .await
}

pub fn error_name(error: &zbus::Error) -> String {
  use zbus::DBusError as _;
  match error {
    zbus::Error::MethodError(name, ..) => name.to_string(),
    zbus::Error::FDO(error) => error.name().to_string(),
    other => panic!("not a D-Bus error reply: {other}"),
  }
}

pub fn runtime() -> tokio::runtime::Runtime {
  tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap()
}

/// What gp-protocol 1.7.0 wrote of each of its protocol 6 types, by section
/// name: a byte copy of that release's `tests/wire_v6.snapshot`. The crate
/// itself cannot be a dependency beside the current one.
pub fn written_by_1_7_0() -> Vec<(&'static str, serde_json::Value)> {
  include_str!("../../testdata/v6_1_7_0.snapshot")
    .split("\n## ")
    .skip(1)
    .map(|section| {
      let (name, body) = section.split_once('\n').expect("section name");
      (
        name,
        serde_json::from_str(body).unwrap_or_else(|e| panic!("{name}: {e}")),
      )
    })
    .collect()
}

/// The sign-in request in it.
pub fn request_of_1_7_0() -> serde_json::Value {
  let mut written = written_by_1_7_0().into_iter();
  written.find(|(name, _)| *name == "ConnectAuthRequest").unwrap().1
}

pub fn exists(path: &Path) -> bool {
  path.try_exists().unwrap()
}
