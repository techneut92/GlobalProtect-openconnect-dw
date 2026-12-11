use auth::{BrowserAuthenticator, auth_prelogin};
use clap::Parser;
use common::constants::GP_USER_AGENT;
use gpapi::{
  auth::{SamlAuthData, SamlAuthResult},
  clap::{Args, InfoLevelVerbosity, args::Os, handle_error},
  gp_params::{ClientOs, GpParams},
  logger,
  portal::PreloginBrowserMode,
  utils::{normalize_server, openssl},
};
use log::info;
use serde_json::json;
use tempfile::NamedTempFile;

const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", compile_time::date_str!(), ")");

#[derive(Parser)]
#[command(
  version = VERSION,
  author,
  about = "The authentication component for the GlobalProtect VPN client, supports the SSO authentication method.",
  help_template = "\
{before-help}{name} {version}
{author}

{about}

{usage-heading} {usage}

{all-args}{after-help}

See 'gpauth -h' for more information.
"
)]
struct Cli {
  #[arg(help = "The portal server to authenticate")]
  server: String,

  #[arg(long, help = "Treating the server as a gateway")]
  gateway: bool,

  #[arg(long, help = "The SAML authentication request")]
  saml_request: Option<String>,

  #[arg(long, default_value = GP_USER_AGENT, help = "The user agent to use")]
  user_agent: String,

  #[arg(long, default_value = "Linux")]
  os: Os,

  #[arg(long)]
  os_version: Option<String>,

  #[arg(long, help = "Get around the OpenSSL `unsafe legacy renegotiation` error")]
  fix_openssl: bool,

  #[arg(long, help = "Ignore TLS errors")]
  ignore_tls_errors: bool,

  #[arg(
    long,
    help = "Use external browser authentication. With no value, auto-select Chrome, Firefox, then system default. Use `default` for the system default browser, or the path to the browser executable",
    default_missing_value = "auto",
    num_args=0..=1
  )]
  browser: Option<String>,

  #[command(flatten)]
  verbose: InfoLevelVerbosity,
}

impl Args for Cli {
  fn fix_openssl(&self) -> bool {
    self.fix_openssl
  }

  fn ignore_tls_errors(&self) -> bool {
    self.ignore_tls_errors
  }
}

impl Cli {
  fn prepare_env(&self) -> anyhow::Result<Option<NamedTempFile>> {
    if self.fix_openssl {
      info!("Fixing OpenSSL environment");
      let file = openssl::fix_openssl_env()?;

      return Ok(Some(file));
    }

    Ok(None)
  }

  async fn run(&self) -> anyhow::Result<()> {
    if self.ignore_tls_errors {
      info!("TLS errors will be ignored");
    }

    let openssl_conf = self.prepare_env()?;

    let server = normalize_server(&self.server)?;
    let gp_params = self.build_gp_params();

    let auth_request = match self.saml_request.as_deref() {
      Some(auth_request) => auth_request.to_string(),
      None => auth_prelogin(&server, &gp_params).await?,
    };

    // Browser-only: the embedded webview SSO lives in the GUI (gp-client, its
    // own project), so gpauth never needs webkit. Defaults to the system browser.
    let browser = self.browser.as_deref().unwrap_or("default");
    let authenticator = BrowserAuthenticator::new(&auth_request, browser);
    let auth_result = authenticator.authenticate().await;
    print_auth_result(auth_result);

    // Keep the temp OpenSSL config alive until auth completes.
    drop(openssl_conf);
    Ok(())
  }

  fn build_gp_params(&self) -> GpParams {
    GpParams::builder()
      .user_agent(&self.user_agent)
      .client_os(ClientOs::from(&self.os))
      .os_version(self.os_version.clone())
      .ignore_tls_errors(self.ignore_tls_errors)
      .is_gateway(self.gateway)
      .prelogin_browser_mode(PreloginBrowserMode::External)
      .build()
  }
}

fn init_logger(cli: &Cli) {
  logger::redacting_builder()
    .filter_level(cli.verbose.log_level_filter())
    .init();
}

pub async fn run() {
  let cli = Cli::parse();

  init_logger(&cli);
  info!("gpauth started: {}", VERSION);

  if let Err(err) = cli.run().await {
    handle_error(err, &cli);
    std::process::exit(1);
  }
}

pub fn print_auth_result(auth_result: anyhow::Result<SamlAuthData>) {
  let auth_result = match auth_result {
    Ok(auth_data) => SamlAuthResult::Success(auth_data),
    Err(err) => SamlAuthResult::Failure(format!("{}", err)),
  };

  println!("{}", json!(auth_result));
}

#[cfg(test)]
mod tests {
  use gpapi::process::auth_launcher::SamlAuthLauncher;

  use super::*;

  fn parse(launcher: &SamlAuthLauncher) -> Cli {
    let args = launcher.args();
    Cli::try_parse_from(std::iter::once("gpauth").chain(args.iter().copied()))
      .unwrap_or_else(|err| panic!("gpauth refuses {args:?}: {err}"))
  }

  #[test]
  fn gpauth_takes_every_argument_gpclient_starts_it_with() {
    let launcher = SamlAuthLauncher::new("vpn.example.com")
      .gateway(true)
      .saml_request("<html>SAML</html>")
      .user_agent("PAN GlobalProtect")
      .os("Windows")
      .os_version(Some("Microsoft Windows 11 Pro , 64-bit"))
      .fix_openssl(true)
      .ignore_tls_errors(true)
      .browser(Some("default"))
      .verbose(Some("-vv"));
    let cli = parse(&launcher);
    assert_eq!(cli.server, "vpn.example.com");
    assert!(cli.gateway && cli.fix_openssl && cli.ignore_tls_errors);
    assert_eq!(cli.saml_request.as_deref(), Some("<html>SAML</html>"));
    assert_eq!(cli.user_agent, "PAN GlobalProtect");
    assert_eq!(cli.os.as_str(), "Windows");
    assert_eq!(cli.os_version.as_deref(), Some("Microsoft Windows 11 Pro , 64-bit"));
    assert_eq!(cli.browser.as_deref(), Some("default"));

    let plain = SamlAuthLauncher::new("vpn.example.com");
    assert_eq!(plain.args(), ["vpn.example.com"]);
    let cli = parse(&plain);
    assert!(!cli.gateway && cli.browser.is_none());
  }
}
