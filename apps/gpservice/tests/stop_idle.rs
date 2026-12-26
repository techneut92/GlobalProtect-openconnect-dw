//! `gpservice --stop-idle` against a service on a private session bus.

#![cfg(unix)]

mod common;

use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{BUS_NAME, OBJ_PATH, PrivateBus, Service, V5, call, exists, runtime};
use futures::StreamExt as _;
use gp_protocol::v5;
use zbus::fdo::MonitoringProxy;

/// Run `--stop-idle` against `bus` and return its exit code. What it
/// prints shows with a failing test.
async fn stop_idle(bus: &PrivateBus) -> i32 {
  let mut command = bus.gpservice(true);
  command.arg("--stop-idle");
  let output = tokio::task::spawn_blocking(move || command.output().unwrap())
    .await
    .unwrap();
  eprintln!(
    "--stop-idle: {}{}",
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr)
  );
  output.status.code().expect("--stop-idle ended by a signal")
}

#[test]
fn a_disconnected_service_is_stopped() {
  runtime().block_on(async {
    let bus = PrivateBus::start();
    let mut service = Service::start(&bus, true).await;
    assert_eq!(stop_idle(&bus).await, 0, "{}", service.log());
    let status = service.exited_within(Duration::from_secs(10)).await;
    assert!(
      status.is_some_and(|status| status.success()),
      "{status:?}: {}",
      service.log()
    );
  });
}

/// The bus would free the name when the process has gone, and the kernel can
/// hold that for longer (design 5.5).
#[test]
fn a_service_that_a_signal_ends_gives_its_name_back_itself() {
  runtime().block_on(async {
    let bus = PrivateBus::start();
    let mut service = Service::start(&bus, true).await;
    let conn = bus.connect().await;
    let released = zbus::MatchRule::builder().member("ReleaseName").build().unwrap();
    let monitor = MonitoringProxy::new(&conn).await.unwrap();
    monitor.become_monitor(&[released], 0).await.unwrap();
    // The bus also tells the monitor that it lost its own name.
    let calls = zbus::MessageStream::from(&conn).filter_map(async |message| {
      let message = message.ok()?;
      let releases = message.header().member().is_some_and(|member| member == "ReleaseName");
      releases.then_some(message)
    });
    let mut calls = std::pin::pin!(calls);

    service.terminate();
    let status = service.exited_within(Duration::from_secs(10)).await;
    assert!(
      status.is_some_and(|status| status.success()),
      "{status:?}: {}",
      service.log()
    );
    let call = tokio::time::timeout(Duration::from_secs(10), calls.next()).await;
    let call = call.expect("the service did not release its name").unwrap();
    assert_eq!(call.body().deserialize::<String>().unwrap(), BUS_NAME);
  });
}

/// A service with a tunnel up: it answers that it is in use.
struct InUse;

#[zbus::interface(name = "io.github.techneut92.GPService1")]
impl InUse {
  async fn stop_if_idle(&self) -> bool {
    false
  }

  async fn status(&self) -> String {
    "{\"connected\":{}}".to_string()
  }
}

#[test]
fn a_service_in_use_is_left_alone() {
  runtime().block_on(async {
    let bus = PrivateBus::start();
    let stub = zbus::connection::Builder::address(bus.address.as_str())
      .name(BUS_NAME)
      .serve_at(OBJ_PATH, InUse)
      .build()
      .await
      .unwrap();
    assert_eq!(stop_idle(&bus).await, 3);
    let reply = stub
      .call_method(Some(BUS_NAME), OBJ_PATH, Some(V5), "Status", &())
      .await;
    assert!(reply.is_ok(), "the service in use was stopped");
  });
}

#[test]
fn without_a_running_service_nothing_is_started() {
  runtime().block_on(async {
    let marker = tempfile::tempdir().unwrap();
    let started = marker.path().join("started");
    let exec = format!("/usr/bin/touch {}", started.display());
    let bus = PrivateBus::with_services(&[(BUS_NAME, exec.as_str())]);
    assert_eq!(stop_idle(&bus).await, 0);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!exists(&started), "--stop-idle started the service");

    let conn = bus.connect().await;
    let status = conn.call_method(Some(BUS_NAME), OBJ_PATH, Some(V5), "Status", &());
    let _ = tokio::time::timeout(Duration::from_secs(2), status).await;
    assert!(
      exists(&started),
      "the check above proves nothing: the bus cannot start the service"
    );
  });
}

/// A gpservice from before `StopIfIdle` (1.6.0 and older), which
/// `--stop-idle` asks for `Status` and stops with SIGTERM.
struct BeforeStopIfIdle {
  status: String,
}

#[zbus::interface(name = "io.github.techneut92.GPService1")]
impl BeforeStopIfIdle {
  async fn status(&self) -> String {
    self.status.clone()
  }
}

const STUB_BUS: &str = "GP_TEST_STUB_BUS";
const STUB_STATUS: &str = "GP_TEST_STUB_STATUS";

/// Not a test: [`BeforeStopIfIdle`] as a process of its own, which
/// `before_stop_if_idle` starts by running this test binary with
/// [`STUB_BUS`] and [`STUB_STATUS`] set, so `--stop-idle` signals that
/// process and not the tests. Without them it returns at once.
#[test]
fn stub_service_before_stop_if_idle() {
  let (Ok(bus), Ok(status)) = (std::env::var(STUB_BUS), std::env::var(STUB_STATUS)) else {
    return;
  };
  runtime().block_on(async move {
    let _conn = zbus::connection::Builder::address(bus.as_str())
      .name(BUS_NAME)
      .serve_at(OBJ_PATH, BeforeStopIfIdle { status })
      .build()
      .await
      .unwrap();
    std::future::pending::<()>().await;
  });
}

/// The stub process, killed when dropped unless it has ended.
struct Stub(Child);

impl Drop for Stub {
  fn drop(&mut self) {
    let _ = self.0.kill();
    let _ = self.0.wait();
  }
}

/// The stub on `bus`, answering `status`, once it owns the name.
async fn before_stop_if_idle(bus: &PrivateBus, status: &str) -> Stub {
  let mut stub = Stub(
    Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "stub_service_before_stop_if_idle", "--nocapture"])
      .env_clear()
      .env(STUB_BUS, &bus.address)
      .env(STUB_STATUS, status)
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::null())
      .spawn()
      .unwrap(),
  );
  let conn = bus.connect().await;
  let dbus = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
  let deadline = Instant::now() + Duration::from_secs(20);
  while !dbus.name_has_owner(BUS_NAME.try_into().unwrap()).await.unwrap() {
    assert!(stub.0.try_wait().unwrap().is_none(), "the stub exited");
    assert!(Instant::now() < deadline, "the stub did not take the name");
    tokio::time::sleep(Duration::from_millis(50)).await;
  }
  stub
}

/// A service before `StopIfIdle` gets SIGTERM when its status is
/// disconnected, in the protocol 5 form and the string form up to protocol
/// 4, and is left alone with a connection up.
#[test]
fn a_service_before_stop_if_idle_is_stopped_by_status_and_sigterm() {
  runtime().block_on(async {
    for (status, code, stopped) in [
      ("{\"disconnected\":\"user\"}", 0, true),
      ("\"disconnected\"", 0, true),
      ("{\"connected\":{}}", 3, false),
    ] {
      let bus = PrivateBus::start();
      let mut stub = before_stop_if_idle(&bus, status).await;
      assert_eq!(stop_idle(&bus).await, code, "{status}");
      if stopped {
        let deadline = Instant::now() + Duration::from_secs(5);
        let ended = loop {
          if let Some(ended) = stub.0.try_wait().unwrap() {
            break ended;
          }
          assert!(Instant::now() < deadline, "{status}: the stub is still running");
          tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(ended.signal(), Some(libc::SIGTERM), "{status}");
      } else {
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
          stub.0.try_wait().unwrap().is_none(),
          "{status}: the stub in use was stopped"
        );
      }
    }
  });
}

/// A v5 sign-in to a server that never answers, so the attempt stays in
/// its prelogin.
fn sign_in_to(server: &str) -> String {
  let gateway = v5::Gateway::new(server.to_string(), server.to_string());
  let info = v5::ConnectInfo::new(server.to_string(), gateway, vec![]);
  serde_json::to_string(&v5::ConnectAuthRequest {
    server: server.to_string(),
    credential: v5::AuthCredential::Password {
      username: "alice".to_string(),
      password: "pw".to_string(),
    },
    as_gateway: true,
    certificate: None,
    sslkey: None,
    key_password: None,
    ignore_tls_errors: false,
    os: None,
    os_version: None,
    user_agent: None,
    args: v5::ConnectRequest::new(info, String::new()).args().clone(),
  })
  .unwrap()
}

/// The gpservice binary with an attempt running: `--stop-idle` leaves it
/// alone and exits with 3, and stops it once the attempt has ended.
#[test]
fn a_service_with_an_attempt_is_left_alone_until_it_ends() {
  runtime().block_on(async {
    let bus = PrivateBus::start();
    let mut service = Service::start(&bus, true).await;
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let server = format!("127.0.0.1:{}", silent.local_addr().unwrap().port());
    let gui = bus.connect().await;
    call(&gui, V5, "ConnectAuth", &(sign_in_to(&server),)).await.unwrap();
    assert_eq!(stop_idle(&bus).await, 3, "{}", service.log());
    assert!(
      service.exited_within(Duration::from_millis(500)).await.is_none(),
      "the service in use stopped"
    );
    let status: String = call(&gui, V5, "Status", &())
      .await
      .unwrap()
      .body()
      .deserialize()
      .unwrap();
    assert!(status.starts_with("{\"connecting\""), "{status}");

    call(&gui, V5, "Disconnect", &()).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
      let status: String = call(&gui, V5, "Status", &())
        .await
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
      if status.starts_with("{\"disconnected\"") {
        break;
      }
      assert!(Instant::now() < deadline, "still {status}");
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(stop_idle(&bus).await, 0, "{}", service.log());
    let status = service.exited_within(Duration::from_secs(15)).await;
    assert!(
      status.is_some_and(|status| status.success()),
      "{status:?}: {}",
      service.log()
    );
    drop(silent);
  });
}
