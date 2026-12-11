use std::{
  fs,
  io::{ErrorKind, Write},
  os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
  path::{Path, PathBuf},
};

use anyhow::{Context, ensure};
use log::warn;
use serde::{Deserialize, Serialize};

use crate::credential::AuthCookieCredential;

/// 2 binds the cookie to the host ID; files of 1 are ignored.
const STORE_VERSION: u32 = 2;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StoredCookie {
  pub version: u32,
  pub server: String,
  pub username: String,
  pub host_id: String,
  pub last_gateway: String,
  pub auth_cookie: AuthCookieCredential,
  pub saved_at: u64,
}

impl StoredCookie {
  pub fn new(
    server: String,
    username: String,
    host_id: String,
    last_gateway: String,
    auth_cookie: AuthCookieCredential,
  ) -> Self {
    let saved_at = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_secs())
      .unwrap_or(0);
    Self {
      version: STORE_VERSION,
      server,
      username,
      host_id,
      last_gateway,
      auth_cookie,
      saved_at,
    }
  }
}

pub fn cookie_path(custom: Option<&str>) -> PathBuf {
  if let Some(p) = custom {
    return PathBuf::from(p);
  }
  let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
  PathBuf::from(home).join(".config/gpclient/cookie.json")
}

/// The cookie saved for `server` on this host, for `requested_user` when one
/// is given.
pub fn load(path: &Path, server: &str, host_id: &str, requested_user: Option<&str>) -> Option<StoredCookie> {
  let bytes = fs::read(path).ok()?;
  if let Err(err) = private_directory(directory_of(path)) {
    warn!("{err:#}");
    return None;
  }
  let stored: StoredCookie = serde_json::from_slice(&bytes).ok()?;
  if stored.version != STORE_VERSION || stored.server != server || stored.host_id != host_id {
    return None;
  }
  if requested_user.is_some_and(|user| user != stored.auth_cookie.username()) {
    return None;
  }
  Some(stored)
}

/// Writes the cache 0600. A missing directory is created 0700; an existing
/// one is never changed, and one that is not private is refused.
pub fn save(path: &Path, stored: &StoredCookie) -> anyhow::Result<()> {
  let name = path.file_name().context("The cookie cache path names no file")?;
  let dir = directory_of(path);
  if let Some(above) = dir.parent().filter(|above| !above.as_os_str().is_empty()) {
    fs::create_dir_all(above)?;
  }
  match fs::DirBuilder::new().mode(0o700).create(dir) {
    Err(err) if err.kind() != ErrorKind::AlreadyExists => return Err(err.into()),
    _ => {}
  }
  let dir = private_directory(dir)?;

  let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
  tmp.write_all(&serde_json::to_vec(stored)?)?;
  tmp.flush()?;
  fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
  tmp.persist(dir.join(name))?;
  Ok(())
}

fn directory_of(path: &Path) -> &Path {
  match path.parent() {
    Some(dir) if !dir.as_os_str().is_empty() => dir,
    _ => Path::new("."),
  }
}

/// `dir` resolved, if it belongs to this user or root and no one else may
/// add, replace or remove files in it.
fn private_directory(dir: &Path) -> anyhow::Result<PathBuf> {
  let resolved =
    fs::canonicalize(dir).with_context(|| format!("Cannot open the cookie cache directory {}", dir.display()))?;
  let meta = fs::metadata(&resolved)?;
  let owner = meta.uid();
  ensure!(
    meta.is_dir() && (owner == uzers::get_effective_uid() || owner == 0) && meta.mode() & 0o022 == 0,
    "Refusing the cookie cache in {}: the directory must belong to you or root and be writable only by its owner",
    resolved.display()
  );
  Ok(resolved)
}

pub fn clear(path: &Path) {
  let _ = fs::remove_file(path);
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sample() -> StoredCookie {
    StoredCookie::new(
      "vpn.example.com".to_string(),
      "alice".to_string(),
      "host-1".to_string(),
      "gw1.example.com".to_string(),
      AuthCookieCredential::new("alice", "user-auth", "prelogon-auth"),
    )
  }

  #[test]
  fn roundtrip_and_mode_0600() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let s = sample();
    save(&path, &s).unwrap();

    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "cookie file must be mode 0600, got {:o}", mode);

    let loaded = load(&path, "vpn.example.com", "host-1", None).unwrap();
    assert_eq!(loaded.username, "alice");
    assert_eq!(loaded.host_id, "host-1");
    assert_eq!(loaded.last_gateway, "gw1.example.com");
    assert_eq!(loaded.auth_cookie.user_auth_cookie(), "user-auth");

    assert!(
      load(&path, "other.example.com", "host-1", None).is_none(),
      "must reject mismatched server"
    );
    clear(&path);
    assert!(!path.exists());
  }

  #[test]
  fn a_missing_directory_is_created_private() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gpclient/cookie.json");
    save(&path, &sample()).unwrap();

    let mode = fs::metadata(dir.path().join("gpclient")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "{mode:o}");
    assert!(load(&path, "vpn.example.com", "host-1", None).is_some());
  }

  #[test]
  fn a_directory_others_may_write_to_is_refused_and_left_alone() {
    for shared in [0o1777, 0o777, 0o770, 0o730] {
      let dir = tempfile::tempdir().unwrap();
      let path = dir.path().join("cookie.json");
      save(&path, &sample()).unwrap();
      fs::set_permissions(dir.path(), fs::Permissions::from_mode(shared)).unwrap();

      let err = save(&path, &sample()).unwrap_err();
      assert!(err.to_string().contains("Refusing the cookie cache"), "{err}");
      assert!(load(&path, "vpn.example.com", "host-1", None).is_none(), "{shared:o}");
      let mode = fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777;
      assert_eq!(mode, shared, "the directory was changed");
      fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
  }

  #[test]
  fn a_link_to_a_private_directory_is_followed() {
    let dir = tempfile::tempdir().unwrap();
    let private = dir.path().join("private");
    fs::DirBuilder::new().mode(0o700).create(&private).unwrap();
    std::os::unix::fs::symlink(&private, dir.path().join("link")).unwrap();
    let path = dir.path().join("link/cookie.json");

    save(&path, &sample()).unwrap();
    assert!(private.join("cookie.json").is_file());
    assert!(load(&path, "vpn.example.com", "host-1", None).is_some());
  }

  #[test]
  fn rejects_version_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let mut s = sample();
    s.version = STORE_VERSION + 1;
    save(&path, &s).unwrap();
    assert!(load(&path, "vpn.example.com", "host-1", None).is_none());
  }

  #[test]
  fn binds_the_cookie_to_the_host_and_the_requested_user() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    save(&path, &sample()).unwrap();

    assert!(load(&path, "vpn.example.com", "host-2", None).is_none());
    assert!(load(&path, "vpn.example.com", "host-1", Some("bob")).is_none());
    assert!(load(&path, "vpn.example.com", "host-1", Some("alice")).is_some());
  }

  #[test]
  fn ignores_a_version_1_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let v1 = r#"{"version":1,"server":"vpn.example.com","username":"alice","last_gateway":"gw1.example.com",
      "auth_cookie":{"username":"alice","userAuthCookie":"user-auth","prelogonUserAuthCookie":""},"saved_at":1}"#;
    fs::write(&path, v1).unwrap();

    assert!(load(&path, "vpn.example.com", "host-1", None).is_none());
  }

  #[test]
  fn never_saves_the_forwarded_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cookie.json");
    let mut stored = sample();
    stored.auth_cookie = stored.auth_cookie.with_password("hunter2-pw");
    save(&path, &stored).unwrap();

    assert!(!fs::read_to_string(&path).unwrap().contains("hunter2-pw"));
  }
}
