use std::io::Write;
use std::sync::LazyLock;
#[cfg(unix)]
use std::time::Duration;
#[cfg(windows)]
use std::{env, io, panic, path::PathBuf, thread};

use clap::Parser;
#[cfg(windows)]
use clap::{Args, Subcommand};
use env_logger::Target;
#[cfg(windows)]
use gp_protocol::PROTOCOL_MIN;
#[cfg(unix)]
use gp_protocol::v5::PROTOCOL_MIN;
use gpapi::clap::InfoLevelVerbosity;
use gpapi::logger;
#[cfg(windows)]
use gpapi::utils::cng::{self, SmartCard};
use gpapi::utils::redact::Redaction;
use gpapi::utils::shutdown_signal;
use log::{Level, info, warn};
#[cfg(windows)]
use tokio::runtime::Handle;
#[cfg(unix)]
use tokio::{sync::mpsc, time};
#[cfg(unix)]
use tokio_util::sync::CancellationToken;

#[cfg(unix)]
use crate::{attempt::Machine, auth_flow::GatewayAuth, vpn_task::VpnTunnel};
#[cfg(windows)]
use crate::{
  folder,
  network::TunnelNetwork,
  pipe::{ConsoleName, Server},
  service::{self, Installation},
  vpn_task::Resumer,
};
#[cfg(unix)]
use tunnel_types::settings_file::Anchor;

/// `<version> (<short commit>)`, which `--version` and the `Version` property
/// report.
pub(crate) static VERSION: LazyLock<String> =
  LazyLock::new(|| format!("{} ({})", common::constants::VERSION, env!("GPSERVICE_COMMIT")));

/// How long the bus may take to free the name of a service that ends.
#[cfg(unix)]
const NAME_LIMIT: Duration = Duration::from_secs(1);

#[derive(Parser)]
#[command(version = VERSION.as_str())]
#[cfg_attr(windows, command(args_conflicts_with_subcommands = true))]
struct Cli {
  #[cfg(windows)]
  #[command(subcommand)]
  command: Option<Command>,
  /// Accepted for the D-Bus system-service activation file. gpservice is now
  /// D-Bus-only, so this flag is implied.
  #[cfg(unix)]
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
  #[cfg(unix)]
  #[clap(long)]
  stop_idle: bool,
  /// Run in this console, and not as a service, until Ctrl+C. Needs --pipe. For
  /// developers it reads two words there: "resume" does what a wake-up of the
  /// computer does, and "panic" ends it as an error in the program would.
  #[cfg(windows)]
  #[clap(long, requires = "pipe")]
  console: bool,
  /// The name of the named pipe that a client finds the service in the console
  /// by. It may not be the one of the installed service.
  #[cfg(windows)]
  #[clap(long, value_name = "NAME", requires = "console")]
  pipe: Option<String>,
  /// Give the tunnels of this console the whole network of the computer, as the
  /// installed service does: its default route, its routes and its DNS settings.
  /// Without this a tunnel only gets an adapter for tests, with addresses and
  /// routes in 198.18.0.0/15, and a gateway that asks for more is refused.
  #[cfg(windows)]
  #[clap(long, requires = "console")]
  real_network: bool,
  /// The folder for what a tunnel without --real-network keeps on the disk. By
  /// default it is one for this pipe in the folder for temporary files.
  #[cfg(windows)]
  #[clap(long, value_name = "FOLDER", requires = "console", conflicts_with = "real_network")]
  state: Option<PathBuf>,
  #[command(flatten)]
  verbose: InfoLevelVerbosity,
}

#[cfg(windows)]
#[derive(Subcommand, Clone, Copy)]
enum Command {
  /// Make the Windows service, or update the one that is there, start it and exit:
  /// 0 when it runs, 1 on an error, 2 when the options are wrong. Needs an
  /// administrator, and a gpservice in the folder for programs.
  Install(Which),
  /// Stop and remove the Windows service, its adapter, routes and folder, and exit:
  /// 0 when that is done, also when there was none, 1 when something is still
  /// there, 2 when the options are wrong. Needs an administrator. The same again
  /// removes the rest. A service that another program looks at, such as the window
  /// Services, goes when that lets go of it. What stays is the driver of Wintun,
  /// which other programs can use, and a folder that another user made in the place
  /// of that of the service.
  Uninstall(Which),
  /// What Windows starts.
  #[command(hide = true)]
  Service(Which),
  /// What the service starts for the calls to a smart card, for each connection.
  #[command(hide = true, name = cng::COMMAND)]
  SmartCard,
}

#[cfg(windows)]
#[derive(Args, Clone, Copy)]
struct Which {
  /// For developers: the service for tests, with names of its own for the service,
  /// the pipe, the adapter and the folder. Its tunnels get nothing outside
  /// 198.18.0.0/15.
  #[clap(long)]
  test: bool,
}

#[cfg(windows)]
impl Which {
  fn installation(self) -> &'static Installation {
    if self.test { &service::TESTS } else { &service::PRODUCT }
  }
}

impl Cli {
  async fn run(&mut self) -> anyhow::Result<u8> {
    if self.protocol {
      println!("{} {}", PROTOCOL_MIN, gp_protocol::PROTOCOL_MAX);
      return Ok(0);
    }
    #[cfg(unix)]
    if self.stop_idle {
      return Ok(crate::upgrade::stop_idle().await);
    }
    #[cfg(windows)]
    let without_a_log = match self.command {
      // It logs to its file. When Windows did not start it there is no log yet.
      Some(Command::Service(which)) => Some(service::run(which.installation()).map_err(|err| err.to_string())),
      // What goes wrong is an answer to the service, which logs that.
      Some(Command::SmartCard) => {
        // The driver of the card, which is code of others, has the rights of the service.
        folder::follow_no_links_of_users();
        let served = cng::serve(|container, leaf| SmartCard::new(container, leaf).ok());
        Some(served.map_err(|err| err.to_string()))
      }
      _ => None,
    };
    #[cfg(windows)]
    if let Some(ended) = without_a_log {
      return Ok(match ended {
        Ok(()) => 0,
        Err(err) => {
          eprintln!("gpservice error: {err}");
          1
        }
      });
    }
    let level = self.verbose.log_level_filter().to_level().unwrap_or(Level::Info);
    init_logger(level, Target::default());
    #[cfg(windows)]
    match self.command {
      Some(Command::Install(which)) => return service::install(which.installation()).map(|()| 0),
      Some(Command::Uninstall(which)) => return service::uninstall(which.installation()).map(|()| 0),
      _ => {}
    }
    info!("gpservice started: {}", *VERSION);
    self.serve().await?;
    info!("gpservice stopped");
    Ok(0)
  }

  #[cfg(windows)]
  async fn serve(&self) -> anyhow::Result<()> {
    let (true, Some(name)) = (self.console, &self.pipe) else {
      anyhow::bail!(
        "gpservice is a service, which Windows starts once \"gpservice install\" made it. To run it in this console: \
         gpservice --console --pipe NAME"
      );
    };
    let pipe = ConsoleName::new(name)?;
    let network = if self.real_network {
      warn!("The tunnels of this console change the whole network of this computer");
      TunnelNetwork::of(&service::PRODUCT)?
    } else {
      let folder = self.state.clone();
      let folder = folder.unwrap_or_else(|| env::temp_dir().join(format!("gpservice-{name}")));
      info!("The tunnels are for tests: they get nothing outside 198.18.0.0/15");
      TunnelNetwork::for_tests(&folder)?
    };
    let (machine, resumer) = service::machine(network);
    let server = Server::in_console(pipe, machine)?;
    listen(resumer);
    server.run(shutdown_signal()).await;
    Ok(())
  }

  #[cfg(unix)]
  async fn serve(&self) -> anyhow::Result<()> {
    if !self.dbus {
      info!("gpservice runs as a D-Bus system service only; the --dbus flag is implied");
    }
    // Read once, at startup: the connect path later setenv()s GP_DNS_DOMAINS on
    // the connection thread, and glibc getenv is not safe against a concurrent
    // setenv that grows the environment.
    let session = std::env::var_os("GP_DBUS_SESSION").is_some();

    let tunnel = VpnTunnel::new();
    let resumer = tunnel.resumer();
    let auth = GatewayAuth {
      settings: Anchor::system(),
    };
    let machine = Machine::new(auth, tunnel);
    // Resume-from-sleep watcher on logind, which only the system bus has.
    if !session {
      tokio::spawn(crate::sleep_monitor::run(resumer));
    }

    let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(4);
    let dbus_machine = machine.clone();
    let ended = CancellationToken::new();
    let dbus_ended = ended.clone();
    let dbus_handle = tokio::spawn(async move {
      if let Err(err) = crate::dbus::run(dbus_machine, session, dbus_ended, shutdown_tx.clone()).await {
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
    // Until the bus name is free. The kernel can hold the process for longer,
    // and with it the connection to the bus (design 5.5).
    ended.cancel();
    let _ = time::timeout(NAME_LIMIT, async { while shutdown_rx.recv().await.is_some() {} }).await;
    Ok(())
  }
}

/// Everything that is logged goes to `target`, without the secrets in it.
pub(crate) fn init_logger(level: Level, target: Target) {
  let redaction = Redaction::new();
  let inner_logger = env_logger::builder()
    .target(target)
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
        redaction.redact_str(&record.args().to_string())
      )
    })
    .build();

  logger::init_with_logger(level, inner_logger);

  // In place of the message on the error stream, which a service does not have
  // and where a secret would stay in it. A release build ends right after this.
  #[cfg(windows)]
  panic::set_hook(Box::new(|panic| log::error!("gpservice {panic}")));
}

/// Does what is typed in the console, until its input ends.
#[cfg(windows)]
fn listen(resumer: Resumer) {
  let tokio = Handle::current();
  thread::spawn(move || {
    for line in io::stdin().lines().map_while(Result::ok) {
      match line.trim() {
        "resume" => {
          let resumer = resumer.clone();
          tokio.spawn(async move { resumer.resume().await });
        }
        "panic" => panic!("on purpose, with passwd=secret&user=somebody"),
        _ => warn!("This console knows the words resume and panic"),
      }
    }
  });
}

pub async fn run() -> u8 {
  let mut cli = Cli::parse();
  cli.run().await.unwrap_or_else(|err| {
    log::error!("gpservice error: {err}");
    1
  })
}

#[cfg(all(test, windows))]
mod tests {
  use clap::CommandFactory as _;

  use super::*;

  fn read(args: &str) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(format!("gpservice {args}").split_whitespace())
  }

  /// This too only reads. What Windows starts has to be what `install` wrote.
  #[test]
  fn each_command_is_for_the_service_that_it_names() {
    for installation in [&service::PRODUCT, &service::TESTS] {
      let test = if installation.for_tests { " --test" } else { "" };
      for name in ["install", "uninstall"] {
        let (Command::Install(which) | Command::Uninstall(which)) =
          read(&format!("{name}{test}")).unwrap().command.unwrap()
        else {
          panic!("{name}");
        };
        assert_eq!(which.installation().name, installation.name);
      }
      let line = service::service_info(installation, "gpservice.exe".into()).launch_arguments;
      let line = line.join(" ".as_ref()).into_string().unwrap();
      let Some(Command::Service(which)) = read(&line).unwrap().command else {
        panic!("{line}");
      };
      assert_eq!(which.installation().name, installation.name);
    }
    for args in [
      "install --console --pipe test",
      "--test",
      "install --real-network",
      "remove",
    ] {
      assert!(read(args).is_err(), "{args}");
    }
  }

  #[test]
  fn the_command_for_a_smart_card_takes_nothing_and_no_user_is_told_of_it() {
    let read_it = read(cng::COMMAND).unwrap().command;
    assert!(matches!(read_it, Some(Command::SmartCard)));
    for more in ["--test", "1234", "--console --pipe test"] {
      assert!(read(&format!("{} {more}", cng::COMMAND)).is_err(), "{more}");
    }
    let help = Cli::command().render_long_help().to_string();
    assert!(help.contains("uninstall") && !help.contains(cng::COMMAND), "{help}");
  }

  /// It only reads the options: with the real network the program itself would
  /// change this machine.
  #[test]
  fn only_an_option_of_its_own_gives_a_console_the_real_network() {
    let console = "--console --pipe test";
    for (args, real) in [
      (console.to_string(), false),
      (format!("{console} --state folder"), false),
      (format!("{console} --real-network"), true),
    ] {
      assert_eq!(read(&args).unwrap().real_network, real, "{args}");
    }
    for args in [
      "--real-network".to_string(),
      "--state folder".to_string(),
      format!("{console} --real-network --state folder"),
      format!("{console} --real"),
    ] {
      assert!(read(&args).is_err(), "{args}");
    }
  }
}
