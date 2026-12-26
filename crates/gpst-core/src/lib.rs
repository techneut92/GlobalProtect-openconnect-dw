//! The GlobalProtect tunnel as a sans-IO state machine: no sockets, no clock
//! and no random source of its own. [`Core`] is the machine; the other
//! modules hold its codecs and the pure functions it is built from.

#![forbid(unsafe_code)]

pub mod codec;
pub mod config;
pub mod cookie;
pub mod core;
pub mod esp;
pub mod failure;
pub mod form;
#[cfg(any(test, fuzzing))]
pub mod fuzzing;
pub mod ids;
pub mod line;
pub mod packet;
pub mod reset;
pub mod rng;
pub mod script_env;
pub mod settings;
pub mod time;
pub mod timers;
pub mod verify;

pub use config::{ClientOs, CoreConfig, HipConfig, IpFamily, Limits, VerifyPolicy};
pub use cookie::Cookie;
pub use core::{Action, Core, End, Event, Input};
pub use failure::Failure;
pub use ids::{ConnId, TaskId, UdpGen};
pub use line::{Level, Line};
pub use packet::{Bytes, Packet};
pub use rng::{Rng, RngError};
pub use time::Time;
