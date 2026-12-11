use std::io::Write;
use std::sync::Arc;

use clap::Parser;
use gp_protocol::v5;
use gpapi::clap::InfoLevelVerbosity;
use gpapi::logger;
use gpapi::utils::{redact::Redaction, shutdown_signal};
use log::{info, warn};
use tokio::sync::mpsc;

use crate::attempt::Machine;
use crate::auth_flow::GatewayAuth;
use crate::vpn_task::VpnTunnel;

/// `<package version> (<short commit>)`, which `--version` and the
/// `Version` property report.
pub(crate) const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("GPSERVICE_COMMIT"), ")");

#[derive(Parser)]
#[command(version = VERSION)]
struct Cli {
  /// Accepted for the D-Bus system-service activation file. gpservice is now
  /// D-Bus-only, so this flag is implied.
  #[clap(long)]
  dbus: bool,
  /// Print the wire-protocol range this build speaks ("<min> <max>") and exit.
  /// Lets a GUI detect a backend too new for it (GPC-42) without activating the
  /// service; older backends lack the flag, which the GUI reads as "compatible".
  #[clap(long)]
  protocol: bool,
  /// Stop a running gpservice that has no VPN connection up, so the next call
  /// starts the installed version, and exit: 0 when none is left running, 3
  /// when the running one is in use and left alone, 1 on another error.
  /// Package upgrades run this.
  #[clap(long)]
  stop_idle: bool,
  #[command(flatten)]
  verbose: InfoLevelVerbosity,
}

impl Cli {
  async fn run(&mut self) -> anyhow::Result<u8> {
    if self.protocol {
      println!("{} {}", v5::PROTOCOL_MIN, gp_protocol::PROTOCOL_MAX);
      return Ok(0);
    }
    if self.stop_idle {
      return Ok(crate::upgrade::stop_idle().await);
    }
    self.init_logger();
    info!("gpservice started: {}", VERSION);
    if !self.dbus {
      info!("gpservice runs as a D-Bus system service only; the --dbus flag is implied");
    }
    // Read once, at startup: the connect path later setenv()s GP_DNS_DOMAINS on
    // the connection thread, and glibc getenv is not safe against a concurrent
    // setenv that grows the environment.
    let session = std::env::var_os("GP_DBUS_SESSION").is_some();

    let tunnel = VpnTunnel::new();
    let resumer = tunnel.resumer();
    let machine = Machine::new(GatewayAuth, tunnel);
    // Resume-from-sleep watcher on logind, which only the system bus has.
    if !session {
      tokio::spawn(crate::sleep_monitor::run(resumer));
    }

    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(4);
    let dbus_machine = machine.clone();
    let dbus_handle = tokio::spawn(async move {
      if let Err(err) = crate::dbus::run(dbus_machine, session, shutdown_tx.clone()).await {
        warn!("D-Bus service error: {err:#}");
      }
      let _ = shutdown_tx.send(()).await;
    });

    tokio::select! {
      _ = shutdown_signal() => info!("Shutdown signal received"),
      _ = shutdown_rx.recv() => info!("D-Bus service stopped"),
    }

    machine.shutdown().await;
    dbus_handle.abort();
    info!("gpservice stopped");
    Ok(0)
  }

  fn init_logger(&self) -> Arc<Redaction> {
    let redaction = Arc::new(Redaction::new());
    let redaction_clone = Arc::clone(&redaction);

    let inner_logger = env_logger::builder()
      // Set the log level to the Trace level, the logs will be filtered
      .filter_level(log::LevelFilter::Trace)
      // zbus logs the D-Bus handshake + every method dispatch at INFO, which
      // floods the service journal; cap it at Warn regardless of verbosity.
      .filter_module("zbus", log::LevelFilter::Warn)
      .format(move |buf, record| {
        let timestamp = buf.timestamp();
        writeln!(
          buf,
          "[{} {:<5} {}] {}",
          timestamp,
          record.level(),
          record.module_path().unwrap_or_default(),
          redaction_clone.redact_str(&record.args().to_string())
        )
      })
      .build();

    let level = self.verbose.log_level_filter().to_level().unwrap_or(log::Level::Info);

    logger::init_with_logger(level, inner_logger);

    redaction
  }
}

pub async fn run() -> u8 {
  let mut cli = Cli::parse();
  cli.run().await.unwrap_or_else(|err| {
    log::error!("gpservice error: {err}");
    1
  })
}
