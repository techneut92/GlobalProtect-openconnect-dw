//! A GlobalProtect gateway for tests: a sans-IO model of the gateway with
//! faults on a timeline, a shell that runs it on loopback sockets with
//! OpenSSL, a proxy in front of it, a device that pings through the client's
//! tun, and the measures of a run.

pub mod certs;
pub mod device;
pub mod esp;
pub mod frame;
pub mod http;
pub mod icmp;
mod ip;
pub mod matrix;
pub mod measures;
pub mod model;
pub mod nlb;
pub mod proxy;
pub mod records;
pub mod rng;
pub mod scenario;
pub mod shell;
mod sign_in;
mod tcp;
mod timed;

pub use certs::{CertKind, Certificates};
pub use device::{Device, DeviceLog};
pub use esp::Suite;
pub use measures::{ClientEspDrops, ClientReport, Measures};
pub use model::GatewayModel;
pub use records::{Carrier, Records, RequestKind};
pub use scenario::{Answer, At, ConfigTemplate, Conns, Fault, Location, Nlb, NlbElement, Scenario, Setup};
pub use shell::{Gateway, Parts};
