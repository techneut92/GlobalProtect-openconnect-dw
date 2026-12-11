//! For the tests of other crates.

use std::net::TcpStream;

use openssl::pkey::PKey;
use openssl::ssl::{SslAcceptor, SslMethod, SslStream};
use openssl::x509::X509;

/// The TLS side of a local test server.
pub struct TlsServer {
  acceptor: SslAcceptor,
}

impl TlsServer {
  /// A server that presents the certificate and the key of `pem`.
  pub fn from_pem(pem: &[u8]) -> anyhow::Result<Self> {
    let certificate = X509::from_pem(pem)?;
    let key = PKey::private_key_from_pem(pem)?;
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    acceptor.set_certificate(&certificate)?;
    acceptor.set_private_key(&key)?;
    acceptor.check_private_key()?;
    Ok(Self {
      acceptor: acceptor.build(),
    })
  }

  /// `stream` once the handshake is done; `None` when it failed.
  pub fn accept(&self, stream: TcpStream) -> Option<SslStream<TcpStream>> {
    self.acceptor.accept(stream).ok()
  }
}
