//! What GP Client 1.6.1 reads from the command line of gpservice.

use std::process::Command;

fn run(arg: &str) -> String {
  let output = Command::new(env!("CARGO_BIN_EXE_gpservice"))
    .arg(arg)
    .env_clear()
    .output()
    .unwrap();
  assert!(output.status.success(), "{arg}: {output:?}");
  String::from_utf8(output.stdout).unwrap()
}

/// GP Client 1.6.1, `src-tauri/src/system.rs`: the version it reads from
/// `gpservice --version`.
fn parse_version(text: &str) -> Option<String> {
  text
    .split_whitespace()
    .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()) && t.contains('.'))
    .map(|t| t.trim_matches(|c: char| !c.is_ascii_digit() && c != '.').to_string())
}

/// GP Client 1.6.1, `src-tauri/src/system.rs`: how it compares versions.
#[allow(clippy::manual_pattern_char_comparison, reason = "kept as GP Client 1.6.1 has it")]
fn version_parts(s: &str) -> Vec<u64> {
  s.trim_start_matches('v')
    .split(|c: char| c == '.' || c == '-')
    .map(|p| {
      p.chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0)
    })
    .collect()
}

/// GP Client 1.6.1, `src-tauri/src/system.rs`: the range it reads from
/// `gpservice --protocol`.
fn backend_protocol(text: &str) -> Option<(u32, u32)> {
  let mut nums = text.split_whitespace().filter_map(|t| t.parse::<u32>().ok());
  Some((nums.next()?, nums.next()?))
}

#[test]
fn protocol_prints_5_6() {
  let output = run("--protocol");
  assert_eq!(output, "5 6\n");
  assert_eq!(backend_protocol(&output), Some((5, 6)));
}

#[test]
fn gp_client_1_6_1_reads_1_7_0_from_the_version() {
  let output = run("--version");
  let commit = output
    .trim_end()
    .strip_prefix("gpservice 1.7.0 (")
    .and_then(|rest| rest.strip_suffix(')'))
    .unwrap_or_else(|| panic!("{output}"));
  assert!(
    commit == "unknown" || (commit.len() >= 7 && commit.chars().all(|c| c.is_ascii_hexdigit())),
    "{output}"
  );
  let version = parse_version(&output).unwrap();
  assert_eq!(version, "1.7.0");
  assert_eq!(version_parts(&version), [1, 7, 0]);
}
