//! The handshake with a proxy, between TCP and TLS (design §3.19).

use gpst_core::codec::proxy::{Handshake, Refusal, Step, no_connection};
use log::debug;
use tokio::net::TcpStream;
use tunnel_types::Proxy;

use crate::conn::{Way, connect, read, tcp_error, write_all};

/// What a proxy is asked for.
pub struct Request<'a> {
  pub proxy: &'a Proxy,
  /// The gateway, by its name or its address without brackets.
  pub host: &'a str,
  pub port: u16,
  pub user_agent: &'a str,
}

/// Has the proxy, which took `stream` on this `way`, connect to the gateway. The
/// connection that leads there, which can be another one, and what came on it
/// behind the proxy's answer.
pub async fn open(mut stream: TcpStream, way: Way, request: Request<'_>) -> Result<(TcpStream, Vec<u8>), Refusal> {
  let Request {
    proxy,
    host,
    port,
    user_agent,
  } = request;
  let mut handshake = Handshake::new(proxy, host, port, user_agent)?;
  let mut step = handshake.connected();
  loop {
    step = match step {
      Step::Write(message) => {
        // What the proxy said before it closed the connection still counts, so
        // the read tells how it ended.
        if let Err(error) = write_all(&stream, message.bytes()).await {
          debug!(target: "gpst", "Writing to the proxy failed: {error}");
        }
        handshake.read(&[])?
      }
      Step::Read => match read(&stream).await {
        Ok(data) if data.is_empty() => handshake.closed()?,
        Ok(data) => handshake.read(&data)?,
        Err(error) => {
          debug!(target: "gpst", "Reading from the proxy failed: {error}");
          handshake.closed()?
        }
      },
      Step::Again => {
        drop(stream);
        debug!(target: "gpst", "Reconnecting to the proxy {}", proxy.address());
        stream = connect(way).await.map_err(|error| no_connection(tcp_error(&error)))?;
        handshake.connected()
      }
      Step::Open(early) => return Ok((stream, early)),
    };
  }
}
