use std::process::Stdio;

use anyhow::bail;
use common::constants::GP_AUTH_BINARY;
use tokio::process::Command;

use crate::{auth::SamlAuthResult, credential::Credential};

use super::command_traits::CommandExt;

pub struct SamlAuthLauncher<'a> {
  server: &'a str,
  auth_executable: Option<&'a str>,
  gateway: bool,
  saml_request: Option<&'a str>,
  user_agent: Option<&'a str>,
  os: Option<&'a str>,
  os_version: Option<&'a str>,
  fix_openssl: bool,
  ignore_tls_errors: bool,
  browser: Option<&'a str>,
  verbose: Option<&'a str>,
}

impl<'a> SamlAuthLauncher<'a> {
  pub fn new(server: &'a str) -> Self {
    Self {
      server,
      auth_executable: None,
      gateway: false,
      saml_request: None,
      user_agent: None,
      os: None,
      os_version: None,
      fix_openssl: false,
      ignore_tls_errors: false,
      browser: None,
      verbose: None,
    }
  }

  pub fn auth_executable(mut self, auth_executable: Option<&'a str>) -> Self {
    self.auth_executable = auth_executable;
    self
  }

  pub fn gateway(mut self, gateway: bool) -> Self {
    self.gateway = gateway;
    self
  }

  pub fn saml_request(mut self, saml_request: &'a str) -> Self {
    self.saml_request = Some(saml_request);
    self
  }

  pub fn user_agent(mut self, user_agent: &'a str) -> Self {
    self.user_agent = Some(user_agent);
    self
  }

  pub fn os(mut self, os: &'a str) -> Self {
    self.os = Some(os);
    self
  }

  pub fn os_version(mut self, os_version: Option<&'a str>) -> Self {
    self.os_version = os_version;
    self
  }

  pub fn fix_openssl(mut self, fix_openssl: bool) -> Self {
    self.fix_openssl = fix_openssl;
    self
  }

  pub fn ignore_tls_errors(mut self, ignore_tls_errors: bool) -> Self {
    self.ignore_tls_errors = ignore_tls_errors;
    self
  }

  pub fn browser(mut self, browser: Option<&'a str>) -> Self {
    self.browser = browser;
    self
  }

  pub fn verbose(mut self, verbose: Option<&'a str>) -> Self {
    self.verbose = verbose;
    self
  }

  /// The arguments gpauth is started with, each one it accepts.
  pub fn args(&self) -> Vec<&'a str> {
    let mut args = vec![self.server];
    let flags = [
      ("--gateway", self.gateway),
      ("--fix-openssl", self.fix_openssl),
      ("--ignore-tls-errors", self.ignore_tls_errors),
    ];
    args.extend(flags.into_iter().filter(|(_, on)| *on).map(|(flag, _)| flag));
    let options = [
      ("--saml-request", self.saml_request),
      ("--user-agent", self.user_agent),
      ("--os", self.os),
      ("--os-version", self.os_version),
      ("--browser", self.browser),
    ];
    for (option, value) in options {
      if let Some(value) = value {
        args.extend([option, value]);
      }
    }
    args.extend(self.verbose);
    args
  }

  /// Launch the authenticator binary as the current user or SUDO_USER if available.
  pub async fn launch(self) -> anyhow::Result<Credential> {
    let program = self.auth_executable.unwrap_or(GP_AUTH_BINARY);
    let mut auth_cmd = Command::new(program);
    auth_cmd.args(self.args());

    let mut non_root_cmd = auth_cmd.into_non_root()?;
    let child = non_root_cmd.kill_on_drop(true).stdout(Stdio::piped()).spawn();

    let child = match child {
      Ok(child) => child,
      Err(err) => {
        bail!("Failed to spawn {}: {}", program, err);
      }
    };

    let output = child.wait_with_output().await?;

    let Ok(auth_result) = serde_json::from_slice::<SamlAuthResult>(&output.stdout) else {
      bail!("Failed to parse auth data")
    };

    Credential::try_from(auth_result)
  }
}
