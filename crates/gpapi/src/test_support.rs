//! Certificates and local servers for the tests.

use std::{
  io::{Read, Write},
  net::{SocketAddr, TcpListener},
  sync::mpsc,
  thread,
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use openssl::{
  asn1::Asn1Time,
  bn::BigNum,
  ec::{EcGroup, EcKey},
  hash::MessageDigest,
  nid::Nid,
  pkey::{PKey, Private},
  ssl::{HandshakeError, SslAcceptor, SslAcceptorBuilder, SslMethod},
  x509::{
    X509, X509NameBuilder,
    extension::{BasicConstraints, SubjectAlternativeName},
  },
};

const DAY: i64 = 86_400;

pub(crate) struct Issued {
  pub(crate) key: PKey<Private>,
  pub(crate) cert: X509,
}

/// A certificate for `name`, valid from `from` to `to` days from now,
/// issued by `issuer`, or self-signed.
pub(crate) fn issue(name: &str, (from, to): (i64, i64), issuer: Option<&Issued>, ca: bool) -> Issued {
  let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
  let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
  let mut subject = X509NameBuilder::new().unwrap();
  subject.append_entry_by_text("CN", name).unwrap();
  let subject = subject.build();
  let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
  let mut cert = X509::builder().unwrap();
  cert.set_version(2).unwrap();
  let serial = BigNum::from_u32(rand_serial()).unwrap().to_asn1_integer().unwrap();
  cert.set_serial_number(&serial).unwrap();
  cert.set_subject_name(&subject).unwrap();
  cert
    .set_issuer_name(issuer.map_or(&subject, |issuer| issuer.cert.subject_name()))
    .unwrap();
  cert.set_pubkey(&key).unwrap();
  cert
    .set_not_before(&Asn1Time::from_unix(now + from * DAY).unwrap())
    .unwrap();
  cert
    .set_not_after(&Asn1Time::from_unix(now + to * DAY).unwrap())
    .unwrap();
  if ca {
    cert
      .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
      .unwrap();
  } else {
    let san = SubjectAlternativeName::new()
      .dns(name)
      .build(&cert.x509v3_context(issuer.map(|issuer| issuer.cert.as_ref()), None))
      .unwrap();
    cert.append_extension(san).unwrap();
  }
  cert
    .sign(issuer.map_or(&key, |issuer| &issuer.key), MessageDigest::sha256())
    .unwrap();
  Issued {
    key,
    cert: cert.build(),
  }
}

fn rand_serial() -> u32 {
  let mut bytes = [0; 4];
  openssl::rand::rand_bytes(&mut bytes).unwrap();
  u32::from_be_bytes(bytes) >> 1
}

/// A whole HTTP/1.1 answer with `status` and `body`, closing the connection.
pub(crate) fn http_response(status: &str, body: &str) -> String {
  format!(
    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
    body.len()
  )
}

/// A TLS server for one connection with `server`'s certificate; it answers
/// one request with `response`, or reads what the client sends after a failed
/// handshake, so the client gets the alert and not a reset.
pub(crate) fn serve_tls(
  server: &Issued,
  configure: impl FnOnce(&mut SslAcceptorBuilder),
  response: String,
) -> SocketAddr {
  let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
  acceptor.set_private_key(&server.key).unwrap();
  acceptor.set_certificate(&server.cert).unwrap();
  configure(&mut acceptor);
  let acceptor = acceptor.build();
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let address = listener.local_addr().unwrap();
  thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buffer = [0; 4096];
    match acceptor.accept(stream) {
      Ok(mut tls) => {
        let _ = tls.read(&mut buffer);
        let _ = tls.write_all(response.as_bytes());
        let _ = tls.shutdown();
        while matches!(tls.read(&mut buffer), Ok(1..)) {}
      }
      Err(HandshakeError::Failure(mut failed)) => while matches!(failed.get_mut().read(&mut buffer), Ok(1..)) {},
      Err(_) => {}
    }
  });
  address
}

/// The request line and the body of an HTTP request, read whole.
pub(crate) fn read_request(stream: &mut impl Read) -> (String, String) {
  let mut request = Vec::new();
  let mut buf = [0; 4096];
  loop {
    let n = stream.read(&mut buf).unwrap();
    request.extend_from_slice(&buf[..n]);
    let text = String::from_utf8_lossy(&request);
    if let Some(end) = text.find("\r\n\r\n") {
      let length = text[..end]
        .lines()
        .find_map(|line| {
          line
            .to_ascii_lowercase()
            .strip_prefix("content-length:")
            .map(str::to_owned)
        })
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
      if n == 0 || request.len() >= end + 4 + length {
        let line = text.lines().next().unwrap_or_default().to_string();
        return (line, text[end + 4..].to_string());
      }
    }
    assert!(n > 0, "request ended early");
  }
}

/// A plain HTTP server on localhost that answers its connections in turn with
/// `answers`, each sent once `release` says so, and reports each request
/// before answering it.
pub(crate) fn serve_http_held(answers: Vec<String>) -> (String, mpsc::Receiver<(String, String)>, mpsc::Sender<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let address = format!("http://{}", listener.local_addr().unwrap());
  let (requests, received) = mpsc::channel();
  let (release, released) = mpsc::channel::<()>();
  thread::spawn(move || {
    for answer in answers {
      let (mut stream, _) = listener.accept().unwrap();
      requests.send(read_request(&mut stream)).unwrap();
      if released.recv().is_err() {
        return;
      }
      stream.write_all(answer.as_bytes()).unwrap();
    }
  });
  (address, received, release)
}

/// [`serve_http_held`] that answers at once.
pub(crate) fn serve_http(answers: Vec<String>) -> (String, mpsc::Receiver<(String, String)>) {
  let count = answers.len();
  let (address, requests, release) = serve_http_held(answers);
  for _ in 0..count {
    release.send(()).unwrap();
  }
  (address, requests)
}
