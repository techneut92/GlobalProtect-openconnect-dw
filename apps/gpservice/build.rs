//! Embeds the short commit of the build in `VERSION` (design 4.1): `git
//! rev-parse` of this checkout, else the `GPSERVICE_GIT_COMMIT` variable that
//! tarball builds set, else `unknown`.

use std::path::Path;
use std::process::Command;

fn main() {
  println!("cargo:rerun-if-env-changed=GPSERVICE_GIT_COMMIT");
  let commit = git_commit()
    .or_else(|| {
      std::env::var("GPSERVICE_GIT_COMMIT")
        .ok()
        .map(|commit| commit.trim().to_string())
        .filter(|commit| !commit.is_empty())
    })
    .unwrap_or_else(|| "unknown".to_string());
  println!("cargo:rustc-env=GPSERVICE_COMMIT={commit}");
}

fn git(args: &[&str]) -> Option<String> {
  let output = Command::new("git").args(args).output().ok()?;
  let text = String::from_utf8(output.stdout).ok()?.trim().to_string();
  (output.status.success() && !text.is_empty()).then_some(text)
}

fn git_commit() -> Option<String> {
  let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
  let workspace = Path::new(&manifest).parent()?.parent()?.canonicalize().ok()?;
  let toplevel = Path::new(&git(&["-C", &manifest, "rev-parse", "--show-toplevel"])?)
    .canonicalize()
    .ok()?;
  if toplevel != workspace {
    return None;
  }
  for path in ["HEAD", "packed-refs"] {
    if let Some(file) = git(&["-C", &manifest, "rev-parse", "--git-path", path]) {
      println!("cargo:rerun-if-changed={}", Path::new(&manifest).join(file).display());
    }
  }
  if let Some(reference) = git(&["-C", &manifest, "symbolic-ref", "-q", "HEAD"])
    && let Some(file) = git(&["-C", &manifest, "rev-parse", "--git-path", &reference])
  {
    println!("cargo:rerun-if-changed={}", Path::new(&manifest).join(file).display());
  }
  let commit = git(&["-C", &manifest, "rev-parse", "--short=9", "HEAD"])?;
  commit.chars().all(|c| c.is_ascii_hexdigit()).then_some(commit)
}
