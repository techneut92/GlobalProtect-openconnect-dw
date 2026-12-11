//! Resume-from-sleep watcher.
//!
//! After a suspend the tunnel's peer is gone, but openconnect only finds out
//! through dead peer detection, minutes later, while the state still says
//! `Connected`. Watch logind's `PrepareForSleep` on the system bus and, on
//! resume, show `Reconnecting` and reconnect the tunnel in place at once.
//!
//! Best effort: without logind or a system bus, as in some development
//! setups, the service runs without the watcher.

use futures::StreamExt;
use log::{info, warn};

use crate::vpn_task::Resumer;

pub async fn run(resumer: Resumer) {
  if let Err(err) = watch(resumer).await {
    warn!("Sleep monitor unavailable: {}", err);
  }
}

async fn watch(resumer: Resumer) -> anyhow::Result<()> {
  let conn = zbus::Connection::system().await?;
  let proxy = zbus::Proxy::new(
    &conn,
    "org.freedesktop.login1",
    "/org/freedesktop/login1",
    "org.freedesktop.login1.Manager",
  )
  .await?;

  let mut stream = proxy.receive_signal("PrepareForSleep").await?;
  info!("Watching logind PrepareForSleep for suspend/resume");

  while let Some(signal) = stream.next().await {
    let start: bool = match signal.body().deserialize() {
      Ok(start) => start,
      Err(err) => {
        warn!("Failed to parse PrepareForSleep: {}", err);
        continue;
      }
    };

    if start {
      info!("System is going to sleep");
    } else {
      info!("System resumed from sleep");
      resumer.resume().await;
    }
  }

  Ok(())
}
