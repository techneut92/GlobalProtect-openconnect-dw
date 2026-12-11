//! The package upgrade hook (`gpservice --stop-idle`): a running gpservice
//! keeps executing the binary it started from, so stop it while nothing uses
//! it, and D-Bus starts the installed version on the next call.

use std::time::Duration;

use serde_json::Value;
use zbus::fdo::DBusProxy;
use zbus::names::BusName;

use crate::dbus::{BUS_NAME, INTERFACE_V5 as INTERFACE, OBJ_PATH, STOP_IF_IDLE};

const TIMEOUT: Duration = Duration::from_secs(15);
const STOP_WAIT: Duration = Duration::from_secs(10);

enum Outcome {
  NotRunning,
  Stopped,
  InUse,
  UnknownState,
  StillRunning,
}

/// Prints what the user has to do when the old version keeps running, and
/// returns the exit code: 0 when none is left running, 3 when the running
/// one is in use and left alone, 1 otherwise. Packaging ignores it, so an
/// upgrade never breaks on it.
pub async fn stop_idle() -> u8 {
  let restart = "Disconnect the VPN, then run 'gpservice --stop-idle' as root or reboot to finish the update.";
  match tokio::time::timeout(TIMEOUT, stop()).await {
    Ok(Ok(Outcome::NotRunning)) => 0,
    Ok(Ok(Outcome::Stopped)) => {
      println!("Stopped the running gpservice; the next connection starts the updated version.");
      0
    }
    Ok(Ok(Outcome::InUse)) => {
      println!("gpservice keeps running the previous version while a VPN connection is up or being set up. {restart}");
      3
    }
    Ok(Ok(Outcome::UnknownState)) => {
      println!(
        "gpservice keeps running the previous version: it reported a state this version does not know. {restart}"
      );
      1
    }
    Ok(Ok(Outcome::StillRunning)) => {
      println!("The running gpservice did not stop in time. {restart}");
      1
    }
    Ok(Err(err)) => {
      println!("Could not stop the running gpservice ({err}). {restart}");
      1
    }
    Err(_) => {
      println!("The running gpservice did not answer in time. {restart}");
      1
    }
  }
}

async fn stop() -> zbus::Result<Outcome> {
  // The bus the service runs on; without one, e.g. in an image build,
  // nothing can be running.
  let conn = if std::env::var_os("GP_DBUS_SESSION").is_some() {
    zbus::Connection::session().await
  } else {
    zbus::Connection::system().await
  };
  let Ok(conn) = conn else {
    return Ok(Outcome::NotRunning);
  };
  let dbus = DBusProxy::new(&conn).await?;
  let name = BusName::try_from(BUS_NAME)?;
  if !dbus.name_has_owner(name.clone()).await? {
    return Ok(Outcome::NotRunning);
  }

  // The service decides, as only it knows about a sign-in in progress.
  let call = conn
    .call_method(Some(BUS_NAME), OBJ_PATH, Some(INTERFACE), STOP_IF_IDLE, &())
    .await;
  let stopping = match call {
    Ok(reply) => reply.body().deserialize::<bool>()?,
    Err(err) if unknown_method(&err) => return stop_by_status(&conn, &dbus, name).await,
    // A service that exits before its answer has left the bus.
    Err(err) => {
      return if dbus.name_has_owner(name).await? {
        Err(err)
      } else {
        Ok(Outcome::Stopped)
      };
    }
  };
  if !stopping {
    return Ok(Outcome::InUse);
  }
  gone(&dbus, name).await
}

/// A service from before `StopIfIdle` is stopped with SIGTERM if its status
/// reports no tunnel.
async fn stop_by_status(conn: &zbus::Connection, dbus: &DBusProxy<'_>, name: BusName<'_>) -> zbus::Result<Outcome> {
  let reply = conn
    .call_method(Some(BUS_NAME), OBJ_PATH, Some(INTERFACE), "Status", &())
    .await?;
  match reported(&reply.body().deserialize::<String>()?) {
    Reported::Idle => {}
    Reported::Busy => return Ok(Outcome::InUse),
    Reported::Unknown => return Ok(Outcome::UnknownState),
  }

  let pid = dbus.get_connection_unix_process_id(name.clone()).await?;
  let pid = libc::pid_t::try_from(pid).map_err(|_| zbus::Error::Failure(format!("invalid pid {pid}")))?;
  // SAFETY: kill(2) with a plain pid and signal number.
  if pid <= 1 || unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
    return Err(zbus::Error::Failure(format!(
      "cannot signal pid {pid}: {}",
      std::io::Error::last_os_error()
    )));
  }
  gone(dbus, name).await
}

/// Wait for the service to leave the bus.
async fn gone(dbus: &DBusProxy<'_>, name: BusName<'_>) -> zbus::Result<Outcome> {
  let deadline = tokio::time::Instant::now() + STOP_WAIT;
  while tokio::time::Instant::now() < deadline {
    if !dbus.name_has_owner(name.clone()).await? {
      return Ok(Outcome::Stopped);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
  }
  Ok(Outcome::StillRunning)
}

/// zbus turns an error reply it knows by name into [`zbus::Error::FDO`].
fn unknown_method(err: &zbus::Error) -> bool {
  match err {
    zbus::Error::FDO(err) => matches!(**err, zbus::fdo::Error::UnknownMethod(_)),
    zbus::Error::MethodError(name, ..) => name.as_str() == "org.freedesktop.DBus.Error.UnknownMethod",
    _ => false,
  }
}

#[derive(Debug, PartialEq, Eq)]
enum Reported {
  Idle,
  Busy,
  Unknown,
}

/// What a status reply says, by the name of its state, which every wire
/// protocol version sends as a string or as the single key of an object: up
/// to v4 an idle service answers `"disconnected"`, from v5 on
/// `{"disconnected": <reason>}`.
fn reported(status: &str) -> Reported {
  let state = match serde_json::from_str(status) {
    Ok(Value::String(state)) => Some(state),
    Ok(Value::Object(object)) if object.len() == 1 => object.into_iter().next().map(|(state, _)| state),
    _ => None,
  };
  match state.as_deref() {
    Some("disconnected") => Reported::Idle,
    Some(state) if !state.is_empty() => Reported::Busy,
    _ => Reported::Unknown,
  }
}

#[cfg(test)]
mod tests {
  use std::fs;
  use std::path::{Path, PathBuf};

  use gp_protocol::v5::{ConnectInfo, ConnectedInfo, DisconnectReason, Gateway, VpnState};
  use zbus::message::Message;
  use zbus::names::OwnedErrorName;

  use super::*;

  #[test]
  fn only_a_disconnected_service_is_stopped_whatever_its_protocol() {
    let gateway = Gateway::new("gw".to_string(), "vpn.example.com".to_string());
    let info = ConnectInfo::new("vpn.example.com".to_string(), gateway.clone(), vec![gateway]);
    let json = |state: VpnState| serde_json::to_string(&state).unwrap();

    assert_eq!(reported(&json(VpnState::disconnected())), Reported::Idle);
    assert_eq!(
      reported(&json(VpnState::Disconnected(DisconnectReason::SmartCardUnavailable))),
      Reported::Idle
    );
    assert_eq!(
      reported("\"disconnected\""),
      Reported::Idle,
      "wire protocol v4 and earlier"
    );

    assert_eq!(
      reported(&json(VpnState::Connecting(Box::new(info.clone())))),
      Reported::Busy
    );
    let connected = ConnectedInfo::new(info, None);
    assert_eq!(
      reported(&json(VpnState::Connected(Box::new(connected)))),
      Reported::Busy
    );
    assert_eq!(reported(&json(VpnState::Disconnecting)), Reported::Busy);
    assert_eq!(
      reported("{\"connecting\":{\"portal\":\"vpn.example.com\"}}"),
      Reported::Busy
    );

    for unknown in [
      "null",
      "",
      "{}",
      "[\"disconnected\"]",
      "{\"disconnected\":1,\"connected\":2}",
      "\"\"",
    ] {
      assert_eq!(reported(unknown), Reported::Unknown, "{unknown}");
    }
  }

  #[test]
  fn only_a_service_without_the_method_is_stopped_by_status() {
    let reply = Message::method_call(OBJ_PATH, STOP_IF_IDLE).build(&()).unwrap();
    let error = |name: &str| zbus::Error::MethodError(OwnedErrorName::try_from(name).unwrap(), None, reply.clone());
    assert!(unknown_method(&error("org.freedesktop.DBus.Error.UnknownMethod")));
    assert!(!unknown_method(&error("org.freedesktop.DBus.Error.AccessDenied")));
    assert!(!unknown_method(&zbus::Error::Failure("x".to_string())));
    let fdo = |err: zbus::fdo::Error| zbus::Error::from(err);
    assert!(unknown_method(&fdo(zbus::fdo::Error::UnknownMethod(
      "StopIfIdle".into()
    ))));
    assert!(!unknown_method(&fdo(zbus::fdo::Error::AccessDenied("no".into()))));
  }

  fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
  }

  fn repo_file(path: &str) -> String {
    fs::read_to_string(repo().join(path)).unwrap_or_else(|err| panic!("{path}: {err}"))
  }

  const RPM_SPEC: &str = "packaging/rpm/globalprotect-openconnect.spec.in";

  /// The rpm's only install script is `%posttrans`, which rpm-ostree runs
  /// without a system bus, so the rpm still layers there.
  #[test]
  fn every_package_stops_an_idle_service_after_install_and_upgrade() {
    let repo = repo();
    for hook in [
      "Makefile",
      "packaging/binary/Makefile.in",
      RPM_SPEC,
      "packaging/deb/postinst",
      "packaging/pkgbuild/gpservice.install",
      "packaging/aur/globalprotect-openconnect-dw/gp.install",
      "packaging/aur/globalprotect-openconnect-dw-git/gp.install",
      "packaging/apk/post-install",
      "packaging/apk/post-upgrade",
    ] {
      assert!(
        repo_file(hook).contains("/usr/bin/gpservice --stop-idle"),
        "{hook} does not stop the service"
      );
    }
    let scriptlets: Vec<String> = repo_file(RPM_SPEC)
      .lines()
      .filter_map(|line| {
        let section = line.split_whitespace().next()?.strip_prefix('%')?;
        let scripts = [
          "pre",
          "post",
          "preun",
          "postun",
          "pretrans",
          "posttrans",
          "preuntrans",
          "postuntrans",
        ];
        let triggers = ["trigger", "filetrigger", "transfiletrigger"];
        (scripts.contains(&section) || triggers.iter().any(|trigger| section.starts_with(trigger)))
          .then(|| section.to_string())
      })
      .collect();
    assert_eq!(scriptlets, ["posttrans"], "{RPM_SPEC} install scripts");
    for (file, wiring) in [
      ("Makefile", "packaging/deb/postinst"),
      ("Makefile", "packaging/pkgbuild/gpservice.install"),
      (
        "Makefile",
        "packaging/apk/post-install .build/apk/$(PKG_NAME).post-install",
      ),
      (
        "Makefile",
        "packaging/apk/post-upgrade .build/apk/$(PKG_NAME).post-upgrade",
      ),
      (".github/workflows/publish-ppa.yaml", "packaging/deb/postinst"),
      ("packaging/pkgbuild/PKGBUILD.in", "install=gpservice.install"),
      (
        "packaging/apk/APKBUILD.in",
        "install=\"$pkgname.post-install $pkgname.post-upgrade\"",
      ),
      (
        "packaging/aur/globalprotect-openconnect-dw/PKGBUILD",
        "install=gp.install",
      ),
      (
        "packaging/aur/globalprotect-openconnect-dw-git/PKGBUILD",
        "install=gp.install",
      ),
    ] {
      // A release tarball has no .github.
      if file.starts_with(".github/") && !repo.join(".github").exists() {
        continue;
      }
      assert!(
        repo_file(file).contains(wiring),
        "{file} does not ship its upgrade hook ({wiring})"
      );
    }
  }

  /// The OBS deb is built from files kept in OBS; the release script
  /// replaces them with the repo's, so it gets the same upgrade hook and
  /// file list as the other debs.
  #[test]
  fn the_obs_package_takes_the_install_list_and_scripts_from_the_repo() {
    let script = repo_file("scripts/obs-publish.sh");
    let synced: Vec<&str> = script
      .lines()
      .find_map(|line| line.strip_prefix("DEB_FILES=(")?.strip_suffix(')'))
      .expect("no DEB_FILES in scripts/obs-publish.sh")
      .split_whitespace()
      .collect();
    for file in ["globalprotect-openconnect-dw.install", "postinst", "postrm"] {
      assert!(synced.contains(&file), "the OBS package keeps its own {file}");
      assert!(
        repo().join("packaging/deb").join(file).is_file(),
        "no packaging/deb/{file}"
      );
    }
  }

  /// Every file under `dir`, recursively.
  fn files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
      .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
      .map(|entry| entry.unwrap().path())
      .flat_map(|path| if path.is_dir() { files(&path) } else { vec![path] })
      .collect()
  }

  /// Root runs the shipped scripts, and anyone can create files in /tmp.
  #[test]
  fn no_shipped_file_uses_tmp() {
    let shipped = files(&repo().join("packaging/files"));
    assert!(!shipped.is_empty());
    for file in shipped {
      let bytes = fs::read(&file).unwrap();
      assert!(
        !bytes.windows(b"/tmp".len()).any(|window| window == b"/tmp"),
        "{} uses /tmp",
        file.display()
      );
    }
  }

  #[test]
  fn no_package_installs_the_resume_hook() {
    for install in [
      "Makefile",
      "packaging/binary/Makefile.in",
      "packaging/deb/globalprotect-openconnect-dw.install",
      RPM_SPEC,
    ] {
      let text = repo_file(install);
      let installed = text
        .lines()
        .filter(|line| line.contains("gpclient-nm-hook"))
        .find(|line| !line.trim_start().starts_with("rm -f "));
      assert_eq!(installed, None, "{install} installs the resume hook");
    }
  }
}
