use std::{
  ffi::{CStr, c_char, c_int, c_uint, c_void},
  io::Read,
  net::{TcpListener, TcpStream},
  os::fd::AsRawFd,
  ptr,
  sync::mpsc,
  time::Duration,
};

/// Where a [`silent_gateway`] stops answering.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Silence {
  /// The TLS handshake is never answered, as behind a middlebox that lets
  /// TCP through and drops the rest.
  Handshake,
  /// The tunnel's configuration request is never answered.
  GetConfig,
  /// The configuration request is answered, and the HIP check the tunnel
  /// sends next on the same connection never is.
  HipCheck,
}

/// The least configuration openconnect accepts.
const CONFIG: &str = "<response><ip-address>10.0.0.2</ip-address><netmask>255.255.255.255</netmask></response>";

/// A TLS gateway on 127.0.0.1 that takes one connection and stops answering
/// it at `silence`. Returns its URL, and a receiver told once the tunnel waits
/// for the gateway there. The connection stays open until the tunnel closes
/// it, or for a minute.
pub(crate) fn silent_gateway(silence: Silence) -> (String, mpsc::Receiver<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let url = format!("https://{}/", listener.local_addr().unwrap());
  let (waiting, waits) = mpsc::channel();
  std::thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let _tls = match silence {
      Silence::Handshake => {
        assert!(read_client_hello(&stream), "no TLS handshake");
        None
      }
      Silence::GetConfig | Silence::HipCheck => {
        let tls = TlsSession::accept(&stream, None);
        tls.read_request();
        if let Silence::HipCheck = silence {
          tls.send_response(CONFIG);
          tls.read_request();
        }
        Some(tls)
      }
    };
    waiting.send(()).unwrap();
    let _ = std::io::copy(&mut &stream, &mut std::io::sink());
  });
  (url, waits)
}

/// A TLS gateway on 127.0.0.1 that brings the tunnel up over TLS on its first
/// connection, with `config` as the tunnel's settings and no HIP report
/// needed. It then holds that connection until the tunnel closes it, and
/// closes the next one, the logout's, at once. Returns its URL.
pub(crate) fn tunnel_gateway(config: &'static str) -> String {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let url = format!("https://{}/", listener.local_addr().unwrap());
  std::thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let tls = TlsSession::accept(&stream, None);
    for response in [config, "<response><hip-report-needed>no</hip-report-needed></response>"] {
      tls.read_request();
      tls.send_response(response);
    }
    tls.read_request();
    tls.send(b"START_TUNNEL");
    let _ = std::io::copy(&mut &stream, &mut std::io::sink());
    drop(listener.accept());
  });
  url
}

/// A TLS 1.2 gateway on 127.0.0.1 that takes one connection and refuses the
/// client's renegotiation with a fatal alert. Returns its URL, and a receiver
/// told whether the client closed the connection within a second of that.
pub(crate) fn renegotiation_refusing_gateway() -> (String, mpsc::Receiver<bool>) {
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let url = format!("https://{}/", listener.local_addr().unwrap());
  let (closed, closes) = mpsc::channel();
  std::thread::spawn(move || {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let tls = TlsSession::accept(&stream, Some(c"NORMAL:-VERS-ALL:+VERS-TLS1.2"));
    let mut buf = [0u8; 256];
    // SAFETY: reads into, and alerts from, a session accept set up.
    unsafe {
      let received = gnutls_record_recv(tls.session, buf.as_mut_ptr().cast(), buf.len());
      assert_eq!(received, GNUTLS_E_REHANDSHAKE, "no renegotiation");
      assert_eq!(
        gnutls_alert_send(tls.session, GNUTLS_AL_FATAL, GNUTLS_A_HANDSHAKE_FAILURE),
        0
      );
    }
    stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let eof = loop {
      match (&stream).read(&mut buf) {
        Ok(0) => break true,
        Ok(_) => continue,
        Err(_) => break false,
      }
    };
    closed.send(eof).unwrap();
    let _ = std::io::copy(&mut &stream, &mut std::io::sink());
  });
  (url, closes)
}

/// Read the header of the TLS handshake record that opens a connection,
/// after which the client waits for the server. False when the connection
/// starts otherwise, or closes first.
pub(crate) fn read_client_hello(mut stream: &TcpStream) -> bool {
  let mut header = [0u8; 5];
  stream.read_exact(&mut header).is_ok() && header[0] == 22
}

/// A GnuTLS server session with openconnect's own test certificate.
struct TlsSession {
  session: *mut c_void,
  credentials: *mut c_void,
}

impl TlsSession {
  /// Complete the TLS handshake on `stream`, which outlives the session, with
  /// the given GnuTLS priorities or the default ones.
  fn accept(stream: &TcpStream, priorities: Option<&CStr>) -> Self {
    let cert = include_bytes!("../deps/openconnect/tests/certs/server-cert.pem");
    let key = include_bytes!("../deps/openconnect/tests/certs/server-key.pem");
    let mut tls = Self {
      session: ptr::null_mut(),
      credentials: ptr::null_mut(),
    };
    // SAFETY: GnuTLS objects this session owns and frees on drop.
    unsafe {
      assert_eq!(gnutls_certificate_allocate_credentials(&mut tls.credentials), 0);
      let key_set =
        gnutls_certificate_set_x509_key_mem(tls.credentials, &Datum::of(cert), &Datum::of(key), GNUTLS_X509_FMT_PEM);
      assert_eq!(key_set, 0);
      assert_eq!(gnutls_init(&mut tls.session, GNUTLS_SERVER), 0);
      let priorities_set = match priorities {
        Some(priorities) => gnutls_priority_set_direct(tls.session, priorities.as_ptr(), ptr::null_mut()),
        None => gnutls_set_default_priority(tls.session),
      };
      assert_eq!(priorities_set, 0);
      assert_eq!(
        gnutls_credentials_set(tls.session, GNUTLS_CRD_CERTIFICATE, tls.credentials),
        0
      );
      gnutls_transport_set_int2(tls.session, stream.as_raw_fd(), stream.as_raw_fd());
      let handshake = loop {
        let ret = gnutls_handshake(tls.session);
        if ret == 0 || gnutls_error_is_fatal(ret) != 0 {
          break ret;
        }
      };
      assert_eq!(handshake, 0, "the TLS handshake failed");
    }
    tls
  }

  /// Read one request, which openconnect writes in one record.
  fn read_request(&self) {
    let mut request = [0u8; 16384];
    // SAFETY: reads into a buffer of the given size.
    let read = unsafe { gnutls_record_recv(self.session, request.as_mut_ptr().cast(), request.len()) };
    assert!(read > 0, "no request: {read}");
  }

  fn send_response(&self, body: &str) {
    self.send(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
  }

  fn send(&self, response: &[u8]) {
    // SAFETY: writes from a buffer of the given size.
    let sent = unsafe { gnutls_record_send(self.session, response.as_ptr().cast(), response.len()) };
    assert_eq!(sent, response.len() as isize);
  }
}

impl Drop for TlsSession {
  fn drop(&mut self) {
    // SAFETY: frees what accept allocated, the session first.
    unsafe {
      if !self.session.is_null() {
        gnutls_deinit(self.session);
      }
      if !self.credentials.is_null() {
        gnutls_certificate_free_credentials(self.credentials);
      }
    }
  }
}

#[repr(C)]
struct Datum {
  data: *const u8,
  size: c_uint,
}

impl Datum {
  fn of(bytes: &[u8]) -> Self {
    Self {
      data: bytes.as_ptr(),
      size: bytes.len() as c_uint,
    }
  }
}

const GNUTLS_SERVER: c_uint = 1;
const GNUTLS_CRD_CERTIFICATE: c_int = 1;
const GNUTLS_X509_FMT_PEM: c_int = 1;
const GNUTLS_AL_FATAL: c_int = 2;
const GNUTLS_A_HANDSHAKE_FAILURE: c_int = 40;
const GNUTLS_E_REHANDSHAKE: isize = -37;

unsafe extern "C" {
  fn gnutls_certificate_allocate_credentials(credentials: *mut *mut c_void) -> c_int;
  fn gnutls_certificate_set_x509_key_mem(
    credentials: *mut c_void,
    cert: *const Datum,
    key: *const Datum,
    format: c_int,
  ) -> c_int;
  fn gnutls_certificate_free_credentials(credentials: *mut c_void);
  fn gnutls_init(session: *mut *mut c_void, flags: c_uint) -> c_int;
  fn gnutls_set_default_priority(session: *mut c_void) -> c_int;
  fn gnutls_priority_set_direct(session: *mut c_void, priorities: *const c_char, err_pos: *mut *const c_char) -> c_int;
  fn gnutls_alert_send(session: *mut c_void, level: c_int, description: c_int) -> c_int;
  fn gnutls_credentials_set(session: *mut c_void, kind: c_int, credentials: *mut c_void) -> c_int;
  fn gnutls_transport_set_int2(session: *mut c_void, recv_fd: c_int, send_fd: c_int);
  fn gnutls_handshake(session: *mut c_void) -> c_int;
  fn gnutls_error_is_fatal(error: c_int) -> c_int;
  fn gnutls_record_recv(session: *mut c_void, data: *mut c_void, size: usize) -> isize;
  fn gnutls_record_send(session: *mut c_void, data: *const c_void, size: usize) -> isize;
  fn gnutls_deinit(session: *mut c_void);
}
