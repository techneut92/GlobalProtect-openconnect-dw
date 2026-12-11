//! gpservice, the root service GP Client and `gpclient` connect through.
//! The binary runs [`run`]; [`compat_v5`] is public for the protocol 5 tests.

mod attempt;
mod auth_flow;
mod backoff;
mod cli;
mod client_identity;
pub mod compat_v5;
mod dbus;
mod failure;
mod gateway_pin;
mod gateway_sessions;
mod guard;
mod legacy;
mod session_runtime;
mod sleep_monitor;
mod upgrade;
#[allow(dead_code)] // the 1.6.1 request queue, which the attempt machine replaced; B5 rewrites the module
mod vpn_task;

pub use attempt::AttemptFlags;
pub use cli::run;
pub use guard::{Credential, Vetted};
