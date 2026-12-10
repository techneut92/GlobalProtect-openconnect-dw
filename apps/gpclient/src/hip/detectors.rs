//! The posture products a Linux HIP report lists. Read without sudo, from
//! root-owned tools in the system directories, at most 5 s per command.

use std::{
  fs,
  os::unix::fs::{MetadataExt, PermissionsExt},
  path::{Path, PathBuf},
  process::{Output, Stdio},
  time::Duration,
};

use gpapi::process::users::{get_user_by_name, running_as_root};
use log::debug;
use serde::Deserialize;
use tokio::process::Command;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const TOOL_DIRECTORIES: &[&str] = &[
  "/usr/bin",
  "/usr/sbin",
  "/bin",
  "/sbin",
  "/usr/local/bin",
  "/usr/local/sbin",
];
const UFW_CONF: &str = "/etc/ufw/ufw.conf";
const SENTINEL_DIR: &str = "/opt/sentinelone";
const BITDEFENDER_DIR: &str = "/opt/bitdefender-security-tools";
const MAX_VERSION_LEN: usize = 64;

/// Microsoft Defender (mdatp), as `mdatp health --output json` reports it.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct DefenderInfo {
  #[serde(rename = "appVersion")]
  pub(super) app_version: String,
  #[serde(rename = "engineVersion")]
  pub(super) engine_version: String,
  #[serde(rename = "definitionsVersion")]
  pub(super) definitions_version: String,
  #[serde(rename = "realTimeProtectionEnabled")]
  pub(super) real_time_protection_enabled: RealTimeProtection,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct RealTimeProtection {
  pub(super) value: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ClamAvInfo {
  pub(super) version: String,
  pub(super) definitions_version: Option<String>,
  pub(super) real_time_protection: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct UfwInfo {
  pub(super) version: String,
  pub(super) is_enabled: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct SentinelInfo {
  pub(super) version: String,
  pub(super) real_time_protection: bool,
}

/// Bitdefender Endpoint Security Tools. The engine and real-time protection
/// are known only when `bduitool` runs as root.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct BitdefenderInfo {
  pub(super) version: String,
  pub(super) engine_version: Option<String>,
  pub(super) real_time_protection: Option<bool>,
}

#[derive(Debug, Default)]
pub(super) struct Products {
  pub(super) defender: Option<DefenderInfo>,
  pub(super) clamav: Option<ClamAvInfo>,
  pub(super) ufw: Option<UfwInfo>,
  pub(super) sentinel: Option<SentinelInfo>,
  pub(super) bitdefender: Option<BitdefenderInfo>,
}

pub(super) async fn detect() -> Products {
  let (defender, clamav, ufw, sentinel, bitdefender) = tokio::join!(
    detect_defender(),
    detect_clamav(),
    detect_ufw(),
    detect_sentinel(),
    detect_bitdefender()
  );
  let products = Products {
    defender,
    clamav,
    ufw,
    sentinel,
    bitdefender,
  };
  debug!("Detected HIP products: {:?}", products);
  products
}

/// The computer's domain: its realm when joined to one, else its DNS domain.
pub(super) async fn domain() -> String {
  let realm = first_stdout_line("realm", &["list", "--name-only"]).await;
  if !realm.is_empty() {
    return realm;
  }
  first_stdout_line("dnsdomainname", &[]).await
}

async fn detect_defender() -> Option<DefenderInfo> {
  serde_json::from_str(&command_text("mdatp", &["health", "--output", "json"]).await?).ok()
}

async fn detect_clamav() -> Option<ClamAvInfo> {
  let (version, definitions_version) = parse_clamav_version(&command_text("clamscan", &["--version"]).await?)?;
  let real_time_protection = run_tool("systemctl", &["is-active", "clamav-onaccess.service"])
    .await
    .is_some_and(|output| output.status.success());
  Some(ClamAvInfo {
    version,
    definitions_version,
    real_time_protection,
  })
}

/// `ufw status` needs root; any other user reads the setting it boots with.
async fn detect_ufw() -> Option<UfwInfo> {
  let version = parse_ufw_version(&command_text("ufw", &["version"]).await?)?;
  let is_enabled = if running_as_root() {
    parse_ufw_status(&command_text("ufw", &["status"]).await?)?
  } else {
    let conf = Path::new(UFW_CONF);
    if !root_owned_path(conf) {
      return None;
    }
    parse_ufw_conf(&fs::read_to_string(conf).ok()?)?
  };
  Some(UfwInfo { version, is_enabled })
}

async fn detect_sentinel() -> Option<SentinelInfo> {
  let cli = trusted_sentinel_cli()?;
  let version = parse_sentinel_version(&path_text(&cli, &["version"]).await?)?;
  let agent_enabled = parse_enabled(&path_text(&cli, &["control", "status"]).await?, "Agent state")?;
  let real_time_protection = if agent_enabled {
    let policy = path_text(&cli, &["policy", "status"]).await?;
    parse_enabled(&policy, "On-Write:")? || parse_enabled(&policy, "On-Execute:")?
  } else {
    false
  };
  Some(SentinelInfo {
    version,
    real_time_protection,
  })
}

async fn detect_bitdefender() -> Option<BitdefenderInfo> {
  let dir = Path::new(BITDEFENDER_DIR);
  if running_as_root()
    && let Some(cli) = executable(&dir.join("bin/bduitool"))
    && let Some(info) = path_text(&cli, &["get", "ps"])
      .await
      .as_deref()
      .and_then(parse_bitdefender_status)
  {
    return Some(info);
  }

  let manifest = dir.join("etc/manifest.json").canonicalize().ok()?;
  if !manifest.is_file() || !root_owned_path(&manifest) {
    return None;
  }
  Some(BitdefenderInfo {
    version: parse_bitdefender_manifest(&fs::read_to_string(&manifest).ok()?)?,
    engine_version: None,
    real_time_protection: None,
  })
}

fn trusted_sentinel_cli() -> Option<PathBuf> {
  let agent_uid = get_user_by_name("sentinelone").ok()?.uid();
  if !trusted_dir(Path::new("/opt"), 0) {
    return None;
  }
  let link = fs::symlink_metadata(SENTINEL_DIR).ok()?;
  if link.file_type().is_symlink() && link.uid() != 0 {
    return None;
  }
  let dir = fs::canonicalize(SENTINEL_DIR).ok()?;
  if !dir.ancestors().skip(1).all(|ancestor| trusted_dir(ancestor, 0))
    || !(trusted_dir(&dir, 0) || trusted_dir(&dir, agent_uid))
    || !trusted_dir(&dir.join("bin"), 0)
  {
    return None;
  }

  let cli = dir.join("bin/sentinelctl");
  let metadata = fs::symlink_metadata(&cli).ok()?;
  let mode = metadata.permissions().mode();
  (metadata.is_file() && metadata.uid() == 0 && mode & 0o022 == 0 && mode & 0o111 != 0).then_some(cli)
}

fn trusted_dir(path: &Path, owner: u32) -> bool {
  fs::symlink_metadata(path)
    .is_ok_and(|metadata| metadata.is_dir() && metadata.uid() == owner && metadata.permissions().mode() & 0o022 == 0)
}

/// Whether `path` and every ancestor are root-owned real files or directories
/// that no one else can write, a sticky directory protecting what is below it.
fn root_owned_path(path: &Path) -> bool {
  path.ancestors().all(|part| {
    fs::symlink_metadata(part).is_ok_and(|metadata| {
      let mode = metadata.permissions().mode();
      let protected_ancestor = part != path && metadata.is_dir() && mode & 0o1000 != 0;
      metadata.uid() == 0 && (mode & 0o022 == 0 || protected_ancestor) && !metadata.file_type().is_symlink()
    })
  })
}

fn executable(path: &Path) -> Option<PathBuf> {
  let resolved = fs::canonicalize(path).ok()?;
  let metadata = fs::metadata(&resolved).ok()?;
  (metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 && root_owned_path(&resolved)).then_some(resolved)
}

fn resolve_tool(name: &str) -> Option<PathBuf> {
  TOOL_DIRECTORIES
    .iter()
    .find_map(|directory| executable(&Path::new(directory).join(name)))
}

async fn run_path(path: &Path, args: &[&str]) -> Option<Output> {
  run_path_within(path, args, COMMAND_TIMEOUT).await
}

async fn run_path_within(path: &Path, args: &[&str], timeout: Duration) -> Option<Output> {
  let mut command = Command::new(path);
  command
    .args(args)
    .env_clear()
    .env("PATH", TOOL_DIRECTORIES.join(":"))
    .env("LC_ALL", "C")
    .env("HOME", "/")
    .current_dir("/")
    .stdin(Stdio::null())
    .stderr(Stdio::null())
    .kill_on_drop(true);
  match tokio::time::timeout(timeout, command.output()).await {
    Ok(Ok(output)) => Some(output),
    Ok(Err(err)) => {
      debug!("Failed to run {}: {}", path.display(), err);
      None
    }
    Err(_) => {
      debug!("{} did not finish within {:?}", path.display(), timeout);
      None
    }
  }
}

async fn run_tool(name: &str, args: &[&str]) -> Option<Output> {
  run_path(&resolve_tool(name)?, args).await
}

fn success_text(output: Output) -> Option<String> {
  output
    .status
    .success()
    .then(|| String::from_utf8(output.stdout).ok())
    .flatten()
}

async fn command_text(name: &str, args: &[&str]) -> Option<String> {
  success_text(run_tool(name, args).await?)
}

async fn path_text(path: &Path, args: &[&str]) -> Option<String> {
  success_text(run_path(path, args).await?)
}

/// The first line a tool prints, whatever its exit status says.
async fn first_stdout_line(name: &str, args: &[&str]) -> String {
  run_tool(name, args)
    .await
    .and_then(|output| String::from_utf8(output.stdout).ok())
    .map(|text| first_line(&text))
    .unwrap_or_default()
}

fn first_line(output: &str) -> String {
  output.lines().next().unwrap_or_default().trim().to_owned()
}

fn parse_clamav_version(output: &str) -> Option<(String, Option<String>)> {
  let mut parts = output.split_whitespace();
  if parts.next()? != "ClamAV" {
    return None;
  }
  let mut version_parts = parts.next()?.split('/');
  let version = version_parts.next().filter(|version| !version.is_empty())?;
  let definitions_version = version_parts
    .next()
    .filter(|definitions| !definitions.is_empty())
    .map(str::to_string);
  Some((version.to_string(), definitions_version))
}

fn parse_ufw_version(output: &str) -> Option<String> {
  let mut parts = output.split_whitespace();
  if parts.next()? != "ufw" {
    return None;
  }
  parts.next().map(str::to_string)
}

fn parse_ufw_status(output: &str) -> Option<bool> {
  match output
    .lines()
    .find_map(|line| line.trim().strip_prefix("Status:"))?
    .trim()
  {
    "active" => Some(true),
    "inactive" => Some(false),
    _ => None,
  }
}

fn parse_ufw_conf(conf: &str) -> Option<bool> {
  let value = conf
    .lines()
    .map(str::trim)
    .filter(|line| !line.starts_with('#'))
    .find_map(|line| line.strip_prefix("ENABLED="))?
    .trim()
    .trim_matches(|c| c == '"' || c == '\'');
  match value {
    "yes" => Some(true),
    "no" => Some(false),
    _ => None,
  }
}

fn value<'a>(output: &'a str, label: &str) -> Option<&'a str> {
  output.lines().find_map(|line| {
    let line = line.trim();
    let line = line.strip_prefix("- ").unwrap_or(line);
    line.strip_prefix(label).map(str::trim)
  })
}

fn parse_sentinel_version(output: &str) -> Option<String> {
  let version = value(output, "Agent version:")?;
  let valid = !version.is_empty()
    && version.len() <= MAX_VERSION_LEN
    && version
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
  valid.then(|| version.to_string())
}

fn parse_enabled(output: &str, label: &str) -> Option<bool> {
  match value(output, label)? {
    "Enabled" => Some(true),
    "Disabled" => Some(false),
    _ => None,
  }
}

/// `bduitool get ps`, which must name all three fields.
fn parse_bitdefender_status(output: &str) -> Option<BitdefenderInfo> {
  let version = bitdefender_version(value(output, "Product version:")?)?;
  let engine_version = value(output, "Engines version:")
    .filter(|version| valid_version(version))?
    .to_string();
  let real_time_protection = match value(output, "Antimalware status:")? {
    "On" => true,
    "Off" => false,
    _ => return None,
  };
  Some(BitdefenderInfo {
    version,
    engine_version: Some(engine_version),
    real_time_protection: Some(real_time_protection),
  })
}

fn parse_bitdefender_manifest(contents: &str) -> Option<String> {
  #[derive(Deserialize)]
  struct Manifest {
    version: String,
  }
  bitdefender_version(&serde_json::from_str::<Manifest>(contents).ok()?.version)
}

/// The official client reports the first three components, such as `7.10.0`.
fn bitdefender_version(version: &str) -> Option<String> {
  valid_version(version).then(|| version.split('.').take(3).collect::<Vec<_>>().join("."))
}

fn valid_version(version: &str) -> bool {
  !version.is_empty()
    && version.len() <= MAX_VERSION_LEN
    && version.chars().all(|c| c.is_ascii_digit() || c == '.')
    && version.split('.').all(|part| !part.is_empty())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_clamav_versions() {
    assert_eq!(
      parse_clamav_version("ClamAV 1.0.7/27480/Mon Dec  7 08:32:36 2026\n"),
      Some(("1.0.7".into(), Some("27480".into())))
    );
    assert_eq!(parse_clamav_version("ClamAV 1.4.1\n"), Some(("1.4.1".into(), None)));
    assert_eq!(parse_clamav_version("clamd 1.0.7"), None);
    assert_eq!(parse_clamav_version("ClamAV /27480"), None);
  }

  #[test]
  fn parses_ufw_version_status_and_boot_setting() {
    assert_eq!(
      parse_ufw_version("ufw 0.36.2\nCopyright 2008-2023 Canonical Ltd.\n"),
      Some("0.36.2".into())
    );
    assert_eq!(parse_ufw_version("iptables v1.8.10"), None);

    assert_eq!(parse_ufw_status("Status: active\n\nTo Action From\n"), Some(true));
    assert_eq!(parse_ufw_status("Status: inactive\n"), Some(false));
    assert_eq!(
      parse_ufw_status("ERROR: You need to be root to run this script\n"),
      None
    );

    assert_eq!(parse_ufw_conf("# comment\nENABLED=yes\nLOGLEVEL=low\n"), Some(true));
    assert_eq!(parse_ufw_conf("ENABLED=\"no\"\n"), Some(false));
    assert_eq!(parse_ufw_conf("#ENABLED=yes\nLOGLEVEL=low\n"), None);
    assert_eq!(parse_ufw_conf("ENABLED=maybe\n"), None);
  }

  #[test]
  fn parses_defender_health() {
    let json = r#"{"appVersion":"101.24082.0004","engineVersion":"1.1.24080.4","definitionsVersion":"1.417.333.0",
      "realTimeProtectionEnabled":{"value":true},"healthy":true}"#;
    let info: DefenderInfo = serde_json::from_str(json).unwrap();
    assert_eq!(info.app_version, "101.24082.0004");
    assert!(info.real_time_protection_enabled.value);
  }

  #[test]
  fn parses_sentinel_agent_and_policy_status() {
    assert_eq!(
      parse_sentinel_version("Agent version: 25.2.2.14\nSentinelCTL version: 25.2.2.14\n"),
      Some("25.2.2.14".into())
    );
    assert_eq!(parse_sentinel_version("Agent version: 25.2.2.14\"/>\n"), None);
    assert_eq!(parse_enabled("Agent state      Enabled\n", "Agent state"), Some(true));
    assert_eq!(parse_enabled("Agent state      Unknown\n", "Agent state"), None);
    let policy = "On-Write: Enabled\nOn-Execute: Disabled\n";
    assert_eq!(parse_enabled(policy, "On-Write:"), Some(true));
    assert_eq!(parse_enabled(policy, "On-Execute:"), Some(false));
  }

  const BDUITOOL: &str = "\nProduct version: 7.10.0.200346\nLast product update: 2026-11-21 at 14:42:06 GMT\n\
New product update available: no\nEngines version: 7.101851\n\
Features:\n  - Antimalware status: On\n  - AntiExploit status: On\n";

  #[test]
  fn parses_bitdefender_status_and_manifest() {
    assert_eq!(
      parse_bitdefender_status(BDUITOOL),
      Some(BitdefenderInfo {
        version: "7.10.0".into(),
        engine_version: Some("7.101851".into()),
        real_time_protection: Some(true),
      })
    );
    let off = BDUITOOL.replace("Antimalware status: On", "Antimalware status: Off");
    assert_eq!(
      parse_bitdefender_status(&off).unwrap().real_time_protection,
      Some(false)
    );
    assert!(parse_bitdefender_status(&BDUITOOL.replace("Engines version: 7.101851\n", "")).is_none());
    assert!(parse_bitdefender_status(&BDUITOOL.replace("Antimalware status: On", "Antimalware status: ?")).is_none());

    assert_eq!(
      parse_bitdefender_manifest(r#"{"version":"7.10.0.200346","changeset":"e95aa9d9"}"#).as_deref(),
      Some("7.10.0")
    );
    assert_eq!(parse_bitdefender_manifest("not json"), None);
    assert_eq!(bitdefender_version("7..10"), None);
    assert_eq!(bitdefender_version("7.10.0\"/>"), None);
    assert_eq!(bitdefender_version(&"1".repeat(65)), None);
  }

  #[test]
  fn domain_is_the_first_stdout_line() {
    assert_eq!(first_line(" Corp.Example.test \r\nsecond.test\n"), "Corp.Example.test");
    assert_eq!(first_line("\nsecond.test\n"), "");
    assert_eq!(first_line(""), "");
  }

  #[test]
  fn only_root_owned_unwritable_paths_are_trusted() {
    assert!(root_owned_path(Path::new("/usr/bin")));
    let dir = tempfile::tempdir().unwrap();
    if !running_as_root() {
      assert!(!root_owned_path(dir.path()));
    }
    assert!(resolve_tool("gpclient-no-such-tool").is_none());
  }

  #[tokio::test]
  async fn a_command_that_hangs_is_given_up() {
    let sleep = resolve_tool("sleep").unwrap();
    let started = std::time::Instant::now();

    assert!(
      run_path_within(&sleep, &["30"], Duration::from_millis(200))
        .await
        .is_none()
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    let output = run_path(&resolve_tool("true").unwrap(), &[]).await.unwrap();
    assert!(output.status.success());
  }
}
