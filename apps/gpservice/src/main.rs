mod auth_flow;
mod cli;
mod compat_v5;
mod dbus_service;
mod gateway_pin;
mod guard;
mod sleep_monitor;
mod upgrade;
mod vpn_task;

#[tokio::main]
async fn main() {
  cli::run().await;
}
