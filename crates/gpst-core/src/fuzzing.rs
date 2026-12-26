//! One pure entry point per fuzz target (design §8.8). cargo-fuzz calls them
//! from `fuzz/fuzz_targets/`, and fuzz-lite below runs them in every
//! `cargo test` over the committed corpus and seeded inputs.

use std::{
  collections::BTreeSet,
  net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use aes::cipher::{KeyInit, array::Array};
use aes_gcm::{AeadInOut, Aes256Gcm};
use base64::{Engine, engine::general_purpose::STANDARD};
use tunnel_types::{
  Proxy, ProxyLogin,
  configuration::{self, IpInfo, MAX_ENTRIES, MAX_TEXT, MAX_TOTAL},
  cparse,
};

use crate::{
  Cookie, Level, Limits, Packet,
  codec::{
    gpst::{self, Frame, FrameDecoder},
    http::{HttpError, MAX_BODY, Response, ResponseParser},
    nlb::{self, Assigned, Elements, Families},
    proxy::{Handshake, Refusal, Step},
    tunnel_get::{AnswerDecoder, MAX_ANSWER, Progress, START_TUNNEL, Started},
    xml::{self, Context},
  },
  cookie::filter_opts,
  esp::{
    Inbound, Outbound, PathInfo, Probe, ReplayWindow, Suite,
    keys::{DirectionKeys, Key},
    sa::{Dropped, InboundCounts, Malformed, next_header_of},
  },
  rng::{Rng, RngError},
  script_env,
  settings::{self, Attempt, Settings},
};

mod core_inputs;

pub use core_inputs::core_inputs;

/// The read sizes that split `len` bytes, from a small generator seeded by
/// `seed`: arbitrary, but the same for the same input.
fn splits(seed: u8, len: usize) -> Vec<usize> {
  let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
  let mut sizes = Vec::new();
  let mut left = len;
  while left > 0 {
    state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
    let size = 1 + (state >> 16) as usize % 17;
    let size = size.min(left);
    sizes.push(size);
    left -= size;
  }
  sizes
}

fn chunks<'a>(data: &'a [u8], sizes: &[usize]) -> Vec<&'a [u8]> {
  let mut rest = data;
  sizes
    .iter()
    .map(|size| {
      let (chunk, after) = rest.split_at(*size);
      rest = after;
      chunk
    })
    .collect()
}

fn read_response(data: &[u8], sizes: &[usize]) -> Result<(Response, Vec<u8>), HttpError> {
  let mut parser = ResponseParser::new();
  let mut lines = Vec::new();
  let mut reads = chunks(data, sizes).into_iter();
  for chunk in reads.by_ref() {
    if let Some(response) = parser.feed(chunk, &mut lines)? {
      let mut surplus = parser.surplus().to_vec();
      surplus.extend(reads.flatten());
      return Ok((response, surplus));
    }
  }
  let response = parser.eof(&mut lines)?;
  Ok((response, parser.surplus().to_vec()))
}

/// `http_response`: the first byte chooses the reads. Neither the answer nor
/// the bytes after it depend on them, its body stays within the bound, and
/// nothing taken from a header puts a control character in a later request.
pub fn http_response(data: &[u8]) {
  let Some((seed, data)) = data.split_first() else {
    return;
  };
  let whole = read_response(data, &[data.len()]);
  let split = read_response(data, &splits(*seed, data.len()));
  match (&whole, &split) {
    (Ok(whole), Ok(split)) => assert_eq!(whole, split, "the reads changed the answer"),
    (Err(whole), Err(split)) => assert_eq!(whole.failure(), split.failure(), "{whole:?} against {split:?}"),
    _ => panic!("the reads changed the outcome: {whole:?} against {split:?}"),
  }
  if let Ok((response, _)) = &whole {
    assert!(response.body.len() <= MAX_BODY);
    let cookies = response.cookies.iter().flat_map(|(name, value)| [name, value]);
    for text in cookies.chain(&response.location) {
      assert!(!text.contains(|c: char| c.is_ascii_control() && c != '\t'), "{text:?}");
    }
  }
}

#[derive(Debug, PartialEq, Eq)]
enum Decoded {
  Keepalive,
  Data(Vec<u8>),
}

fn decode_frames(data: &[u8], sizes: &[usize]) -> (Vec<Decoded>, Option<[u8; gpst::HEADER_LEN]>) {
  let mut decoder = FrameDecoder::new();
  let mut lines = Vec::new();
  let mut frames = Vec::new();
  for chunk in chunks(data, sizes) {
    decoder.feed(chunk);
    loop {
      match decoder.next_frame(&mut lines) {
        Ok(Some(Frame::Keepalive)) => frames.push(Decoded::Keepalive),
        Ok(Some(Frame::Data(packet))) => {
          assert!(packet.len() <= usize::from(u16::MAX));
          frames.push(Decoded::Data(packet.to_vec()));
        }
        Ok(None) => break,
        Err(unknown) => return (frames, Some(unknown.header)),
      }
    }
  }
  (frames, None)
}

/// `gpst_stream`: the frames of arbitrary bytes do not depend on the reads,
/// and packets cut from the input come back whole after encoding.
pub fn gpst_stream(data: &[u8]) {
  let Some((seed, data)) = data.split_first() else {
    return;
  };
  let sizes = splits(*seed, data.len());
  assert_eq!(decode_frames(data, &[data.len()]), decode_frames(data, &sizes));

  let mut packets = Vec::new();
  let mut rest = data;
  while let Some((len, after)) = rest.split_first() {
    let (packet, after) = after.split_at(usize::from(*len).min(after.len()));
    packets.push(packet.to_vec());
    rest = after;
  }
  let stream: Vec<u8> = packets
    .iter()
    .flat_map(|packet| gpst::encode(Packet::new(packet)).to_vec())
    .collect();
  let (frames, unknown) = decode_frames(&stream, &splits(*seed, stream.len()));
  assert_eq!(unknown, None);
  let packets: Vec<Decoded> = packets.into_iter().map(Decoded::Data).collect();
  assert_eq!(frames, packets);
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
  /// The bytes of the tunnel, and what a `110 ` line gave the client.
  Started(Vec<u8>, Option<Assigned>),
  Failed(crate::Failure),
  Closed(crate::Failure),
}

fn answer(data: &[u8], sizes: &[usize]) -> Answer {
  let mut decoder = AnswerDecoder::new();
  let mut lines = Vec::new();
  let mut reads = chunks(data, sizes).into_iter();
  while let Some(chunk) = reads.next() {
    let Started { first, assigned, text } = match decoder.feed(chunk, &mut lines) {
      Progress::Pending => continue,
      Progress::Started(started) => started,
      Progress::Failed(failure) => return Answer::Failed(failure),
    };
    let mut tunnel = first.0;
    if let Some(mut text) = text {
      tunnel = reads
        .find_map(|chunk| text.skip(chunk))
        .map_or(Vec::new(), |first| first.0);
    }
    tunnel.extend(reads.flatten());
    return Answer::Started(tunnel, assigned);
  }
  Answer::Closed(decoder.eof(&mut lines))
}

/// Whether each address is one, of its family and not all zeros, and each
/// server is an address.
fn are_addresses(assigned: &Assigned) -> bool {
  let Assigned {
    vip,
    gateway,
    vip6,
    gateway6,
    dns,
    wins,
  } = assigned;
  let usable = |addr: &IpAddr| !addr.is_unspecified();
  let of4 = |addr: &String| cparse::inet_pton4(addr.as_bytes()).map(IpAddr::V4);
  let of6 = |addr: &String| cparse::inet_pton6(addr.as_bytes()).map(IpAddr::V6);
  let mut servers = [dns, wins].into_iter().flatten().flatten();
  [vip, gateway]
    .into_iter()
    .flatten()
    .all(|addr| of4(addr).as_ref().is_some_and(usable))
    && [vip6, gateway6]
      .into_iter()
      .flatten()
      .all(|addr| of6(addr).as_ref().is_some_and(usable))
    && servers.all(|server| of4(server).or(of6(server)).is_some())
}

/// `tunnel_get_answer`: only `START_TUNNEL` starts the tunnel, with every
/// byte after it kept, or a `110 ` line with that word in it, up to whose end
/// text is skipped, whatever the reads.
pub fn tunnel_get_answer(data: &[u8]) {
  let Some((seed, data)) = data.split_first() else {
    return;
  };
  let whole = answer(data, &[data.len()]);
  assert_eq!(whole, answer(data, &splits(*seed, data.len())));
  match &whole {
    Answer::Started(rest, None) => {
      assert!(data.starts_with(START_TUNNEL));
      assert_eq!(rest.as_slice(), &data[START_TUNNEL.len()..]);
    }
    Answer::Started(rest, Some(assigned)) => {
      assert!(data.starts_with(b"110 ") && data.ends_with(rest));
      let line = &data[..data.len().min(MAX_ANSWER)];
      let start = line.windows(START_TUNNEL.len()).position(|word| word == START_TUNNEL);
      let behind = start.expect("the word in the line") + START_TUNNEL.len();
      assert!(!line[..behind].contains(&b'\n'));
      let skipped = data.len() - rest.len();
      assert!((behind..=MAX_ANSWER).contains(&skipped), "{skipped} bytes skipped");
      assert!(are_addresses(assigned), "{assigned:?}");
    }
    _ => assert!(!data.starts_with(START_TUNNEL)),
  }
}

/// What a proxy was sent on each connection, and how its handshake ended.
#[derive(Debug, Default, PartialEq, Eq)]
struct Handshaken {
  sent: Vec<Vec<u8>>,
  end: Option<Result<Vec<u8>, Refusal>>,
}

/// Has `proxy`, which sends `answers` on its connections and then closes each,
/// connect to `host`.
fn shake_hands(proxy: &Proxy, host: &str, answers: [&[u8]; 2], seed: Option<u8>) -> Handshaken {
  let mut result = Handshaken::default();
  let mut handshake = match Handshake::new(proxy, host, 443, "PAN GlobalProtect") {
    Ok(handshake) => handshake,
    Err(refusal) => {
      result.end = Some(Err(refusal));
      return result;
    }
  };
  let mut reads = Vec::new().into_iter();
  let mut step = Ok(Step::Again);
  loop {
    step = match step {
      Ok(Step::Again) => {
        let data = answers.get(result.sent.len()).expect("a third connection");
        let sizes = seed.map_or(vec![data.len()], |seed| splits(seed, data.len()));
        reads = chunks(data, &sizes)
          .into_iter()
          .filter(|read| !read.is_empty())
          .collect::<Vec<_>>()
          .into_iter();
        result.sent.push(Vec::new());
        Ok(handshake.connected())
      }
      Ok(Step::Write(message)) => {
        result.sent.last_mut().unwrap().extend_from_slice(message.bytes());
        handshake.read(&[])
      }
      Ok(Step::Read) => match reads.next() {
        Some(read) => handshake.read(read),
        None => handshake.closed(),
      },
      Ok(Step::Open(mut early)) => {
        early.extend(reads.flatten());
        result.end = Some(Ok(early));
        return result;
      }
      Err(refusal) => {
        result.end = Some(Err(refusal));
        return result;
      }
    };
  }
}

/// Whether `answers` can hold a 407 that asks for Basic. This look is coarser
/// than that of the handshake, which must not see one where this does not.
fn asks_for_basic(answers: &[u8]) -> bool {
  let is_407 = |line: &[u8]| match line.strip_prefix(b"HTTP/1.") {
    Some([b'0' | b'1', b' ', status @ ..]) => cparse::atoi(status) == 407,
    _ => false,
  };
  let lower = answers.to_ascii_lowercase();
  let from = |text: &[u8], start: usize| {
    let mut parts = lower[start..].windows(text.len());
    parts.position(|part| part == text).map(|at| start + at)
  };
  let header = from(b"proxy-authenticate:", 0);
  answers.split(|byte| *byte == b'\n').any(is_407) && header.is_some_and(|header| from(b"basic", header).is_some())
}

/// `proxy_answer`: the first byte seeds the reads, and the second chooses the
/// kind of the proxy and whether there is a login. Then come the length of the
/// gateway's name and the name, and in two bytes the length of what the proxy
/// sends on the first connection; the rest is for a second one. Neither what
/// goes to the proxy nor the end depends on the reads, the login goes out at
/// most once on a connection and only when it was asked for, nothing of the
/// name gets a line of its own, and no refusal repeats the proxy.
pub fn proxy_answer(data: &[u8]) {
  let [seed, choice, len, data @ ..] = data else {
    return;
  };
  let (host, data) = data.split_at(usize::from(*len).min(data.len()));
  let host = String::from_utf8_lossy(host);
  let Some((len, data)) = data.split_first_chunk() else {
    return;
  };
  let (first, second) = data.split_at(usize::from(u16::from_be_bytes(*len)).min(data.len()));

  let http = choice & 1 == 0;
  let url = if http {
    "http://proxy.test:1"
  } else {
    "socks5://proxy.test:1"
  };
  let mut proxy = Proxy::parse(url).unwrap();
  if choice & 2 != 0 {
    let login = ProxyLogin::new("fuzz-user", "fuzz-password".to_owned());
    proxy = proxy.with_login(login).unwrap();
  }
  let whole = shake_hands(&proxy, &host, [first, second], None);
  let split = shake_hands(&proxy, &host, [first, second], Some(*seed));
  assert_eq!(whole, split, "the reads changed the handshake");

  let holds = |sent: &[u8], text: &[u8]| sent.windows(text.len()).filter(|part| *part == text).count();
  // The Base64 of "fuzz-user:fuzz-password".
  let login: &[u8] = if http {
    b"ZnV6ei11c2VyOmZ1enotcGFzc3dvcmQ="
  } else {
    b"fuzz-password"
  };
  if holds(host.as_bytes(), login) > 0 {
    return;
  }
  for (conn, (sent, answers)) in whole.sent.iter().zip([first, second]).enumerate() {
    let logins = holds(sent, login);
    assert!(logins <= usize::from(proxy.login().is_some()));
    if http {
      // The first connection has to ask for it, with an answer to a request
      // without it.
      assert!(logins == 0 || asks_for_basic(first), "a login that nobody asked for");
      let request = sent.windows(4).position(|end| end == b"\r\n\r\n").unwrap();
      assert!(conn > 0 || holds(&sent[..request], login) == 0, "a login at once");
      let requests = holds(sent, b"\r\n\r\n");
      let lines = sent.iter().filter(|byte| **byte == b'\n').count();
      assert_eq!(lines, requests * 7 + logins);
      assert!(
        !sent
          .iter()
          .any(|byte| byte.is_ascii_control() && !b"\r\n".contains(byte))
      );
    } else {
      assert!(
        logins == 0 || answers.starts_with(&[5, 2]),
        "a login that nobody asked for"
      );
    }
  }
  match whole.end.unwrap() {
    Ok(early) => assert!([first, second][whole.sent.len() - 1].ends_with(&early)),
    Err(Refusal(reason)) => {
      let words = [
        "asks for ",
        "refused the user name or password",
        "did not connect to the gateway: ",
      ];
      assert!(words.iter().any(|words| reason.starts_with(words)), "{reason}");
      assert!(
        reason.len() < 120 && !reason.contains(|c: char| c.is_control()),
        "{reason}"
      );
      assert!(!reason.contains("fuzz-"), "{reason}");
    }
  }
}

/// The `hs-key` of the control exchanges here.
const HS_KEY: [u8; 32] = *b"\0\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";

/// The control response with `text` as its tunnel info, as the gateway of
/// [`HS_KEY`] seals it; None for a text no datagram holds.
fn control_response(text: &[u8]) -> Option<Vec<u8>> {
  let iv = [0xa5; 12];
  let mut sealed = text.to_vec();
  let tag = Aes256Gcm::new_from_slice(&HS_KEY)
    .unwrap()
    .encrypt_inout_detached(&Array::from(iv), b"", sealed.as_mut_slice().into())
    .unwrap();
  let field = STANDARD.encode([&tag[..], &iv, &sealed].concat());
  let len = u16::try_from(field.len()).ok()?;
  let mut datagram = [0; 16].to_vec();
  datagram.extend_from_slice(&[1, 4, 0, 22]);
  datagram.extend_from_slice(&len.to_be_bytes());
  datagram.extend_from_slice(field.as_bytes());
  Some(datagram)
}

/// `nlb_response`: the first byte chooses the client's families, and what the
/// rest is: a datagram, one behind the header of a response, the text of an
/// authentic response, or what stands in the document of one. A refusal has
/// its error line and an accepted response none, but a usable address for each
/// family the client has; the header's other form changes nothing.
pub fn nlb_response(data: &[u8]) {
  read_control_response(data);
}

/// What the response gives, once it is held to all of that.
fn read_control_response(data: &[u8]) -> Option<Assigned> {
  let (flags, data) = data.split_first()?;
  let client = Families {
    ipv4: flags & 1 == 0,
    ipv6: flags & 2 != 0,
  };
  let mut datagram = match (flags >> 2) & 3 {
    0 => Some(data.to_vec()),
    1 => Some([&[0; 16], data].concat()),
    2 => control_response(data),
    _ => control_response(&[b"<response status=\"success\">", data, b"</response>"].concat()),
  }?;
  let key = |bytes: &[u8]| Some(Key(bytes.to_vec()));
  let elements = Elements {
    hs_key: key(&HS_KEY),
    enc_hs_key: key(b"enc"),
    tunnel_opaque: key(b"opaque"),
    ..Elements::default()
  };
  let exchange = elements.exchange(&mut Vec::new()).unwrap();
  if !nlb::is_response(&datagram) {
    assert_eq!(nlb::stray(&datagram).level, Level::Error);
  }
  let mut lines = Vec::new();
  let assigned = exchange.response(&datagram, client, &mut lines);
  assert!(lines.len() < 8, "{} lines", lines.len());
  let refused = lines.iter().any(|line| line.level == Level::Error);
  let Some(assigned) = assigned else {
    assert!(refused || datagram.len() < 17, "a refusal without a reason");
    return None;
  };
  assert!(!refused, "{lines:?}");
  assert!(are_addresses(&assigned), "{assigned:?}");
  let Assigned { dns, wins, .. } = &assigned;
  assert!(dns.as_ref().is_none_or(|dns| dns.len() <= 3));
  assert!(wins.as_ref().is_none_or(|wins| wins.len() <= 2));
  let mut settings = Settings {
    addr: client.ipv4.then(|| "10.0.0.2".to_owned()),
    addr6: client.ipv6.then(|| "fd00::2".to_owned()),
    ..Settings::default()
  };
  settings.assign(&assigned, &mut lines);
  if client.ipv4 || client.ipv6 {
    let target = assigned.target(client).expect("where the probes go");
    assert_eq!(target.is_ipv4(), client.ipv4);
    assert!(Probe::nlb(source_of(&settings, target), target).is_some());
  }
  if client.ipv4 {
    assert_eq!(settings.addr, assigned.vip);
  }
  if client.ipv6 {
    assert_eq!(settings.addr6, assigned.vip6);
  }
  assert_eq!(
    (settings.addr.is_some(), settings.addr6.is_some()),
    (client.ipv4, client.ipv6)
  );
  datagram[..8].copy_from_slice(b"\x01\0\0\0CTPG");
  let other = exchange.response(&datagram, client, &mut Vec::new());
  assert_eq!(other.as_ref(), Some(&assigned));
  other
}

/// The client's address of the family of `target`.
fn source_of(settings: &Settings, target: IpAddr) -> IpAddr {
  let (v4, v6) = settings.addresses();
  let own = if target.is_ipv4() { v4 } else { v6 };
  own.expect("an address").parse().expect("a usable one")
}

/// `gateway_xml`: every gateway answer parser, the settings of a getconfig
/// that parses, and the recovery pass over a document that needs none.
pub fn gateway_xml(data: &[u8]) {
  recovery_keeps(data);
  let mut lines = Vec::new();
  let _ = xml::hip_check(Some(data), &mut lines);
  let _ = xml::any_document(Some(data), &mut lines);
  for (ipv6, esp) in [(true, true), (false, false)] {
    let context = Context {
      ipv6,
      esp,
      peer: Some("192.0.2.1"),
    };
    if let Ok(config) = xml::getconfig_answer(Some(data), context, &mut lines) {
      let inputs = settings::Inputs {
        peer: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        esp,
        user_mtu: None,
        path: PathInfo::default(),
        dpd: None,
        default_dpd: Limits::DEFAULT.dpd,
      };
      let mut attempt = Attempt::default();
      if let Ok(applied) = settings::apply(&mut attempt, config.clone(), &inputs, &mut lines) {
        let _ = applied.settings.configuration("tun0", Some("192.0.2.1"));
        let _ = settings::apply(&mut attempt, config, &inputs, &mut lines);
      }
    }
  }
}

/// The recovery pass changes nothing of a document that parses without it,
/// XML 1.1 aside: the pass reads 1.0.
fn recovery_keeps(data: &[u8]) {
  let newer = data.windows(3).any(|part| part == b"1.1");
  let Ok(given) = std::str::from_utf8(data) else { return };
  if newer || xml::declares_dtd(data) || tag_in_a_value(given) {
    return;
  }
  if let Some(root) = xml::parse_strict(data) {
    let text = xml::recovered(data).unwrap_or_else(|| panic!("no text of {given}"));
    assert_eq!(xml::parse_strict(text.as_bytes()), Some(root), "{text}");
  }
}

/// Whether an attribute's value has a `<` in it. That is no XML, but xml-rs
/// lets a `</` and a `<!` pass there.
fn tag_in_a_value(document: &str) -> bool {
  let mut rest = document;
  while let Some((_, tag)) = rest.split_once('<') {
    let hidden = [("!--", "-->"), ("![CDATA[", "]]>"), ("?", "?>")];
    if let Some((start, end)) = hidden.iter().find(|(start, _)| tag.starts_with(start)) {
      rest = tag[start.len()..].split_once(end).map_or("", |(_, after)| after);
      continue;
    }
    rest = "";
    let mut quote = None;
    for (at, next) in tag.char_indices() {
      match (quote, next) {
        (Some(open), _) if open == next => quote = None,
        (Some(_), '<') => return true,
        (None, '"' | '\'') => quote = Some(next),
        (None, '>') => {
          rest = &tag[at..];
          break;
        }
        _ => {}
      }
    }
  }
  false
}

/// `cookie`: the md5 and `filter_opts` over arbitrary cookies and names.
pub fn cookie(data: &[u8]) {
  let cookie = Cookie::new(data);
  assert_eq!(cookie.csd_token().len(), 32);
  let mut out = Vec::new();
  cookie.filter(&mut out, "user,authcookie", true);
  cookie.filter(&mut out, "preferred-ip,preferred-ipv6", false);
  if let Some(at) = data.iter().position(|byte| *byte == 0xff) {
    filter_opts(&mut out, &data[at + 1..], &data[..at], at % 2 == 0);
  }
}

/// The fields of `data`, split at 0xff, as text.
fn fields(data: &[u8]) -> Vec<String> {
  data
    .split(|byte| *byte == 0xff)
    .map(|field| String::from_utf8_lossy(field).into_owned())
    .collect()
}

/// `script_env`: arbitrary settings strings; no NUL reaches the environment,
/// and no name is in it twice.
pub fn script_env(data: &[u8]) {
  let fields = fields(data);
  let field = |index: usize| fields.get(index).cloned();
  let list = |from: usize| fields.iter().skip(from).step_by(3).cloned().collect::<Vec<_>>();
  let settings = Settings {
    addr: field(0),
    netmask: field(1),
    addr6: field(2),
    netmask6: field(3),
    mtu: (data.len() as i32).wrapping_sub(64),
    dns: fields.iter().skip(4).take(3).cloned().collect(),
    nbns: [field(5), field(6), field(7)],
    domain: field(8),
    split_includes: list(9),
    split_excludes: list(10),
    options: fields
      .iter()
      .skip(11)
      .map(|value| ("opt".to_owned(), value.clone()))
      .collect(),
    idle_timeout: data.first().map(|byte| i32::from(*byte) - 1),
    ..Settings::default()
  };
  let (gateway_ip, tundev, dns_domains) = (field(1), field(3), field(4));
  let inputs = script_env::Inputs {
    gateway_ip: gateway_ip.as_deref(),
    pid: 1,
    tundev: tundev.as_deref(),
    dns_domains: dns_domains.as_deref(),
  };
  let env = script_env::build(&settings, &inputs, &mut Vec::new());
  let mut names = BTreeSet::new();
  for (name, value) in env.vars() {
    assert!(names.insert(name), "{name} twice");
    assert!(!name.contains('\0'));
    assert!(value.as_ref().is_none_or(|value| !value.contains('\0')), "{name}");
  }
}

/// `configuration`: arbitrary settings, lists made long by repetition; the
/// budget holds.
pub fn configuration(data: &[u8]) {
  let Some((&repeat, data)) = data.split_first() else {
    return;
  };
  let fields = fields(data);
  let long = |index: usize| {
    fields
      .get(index)
      .map(|field| field.repeat(usize::from(repeat % 8).saturating_mul(150).max(1)))
  };
  let routes: Vec<String> = fields
    .iter()
    .cycle()
    .take(fields.len() * usize::from(repeat))
    .cloned()
    .collect();
  let (addr, netmask, addr6, netmask6, domain, gateway) = (long(0), long(1), long(2), long(3), long(4), long(5));
  let info = IpInfo {
    addr: addr.as_deref(),
    netmask: netmask.as_deref(),
    addr6: addr6.as_deref(),
    netmask6: netmask6.as_deref(),
    dns: [fields.get(6), fields.get(7), fields.get(8)].map(|field| field.map(String::as_str)),
    domain: domain.as_deref(),
    mtu: i64::from(repeat) * 10 - 100,
    split_dns: &routes,
    split_includes: &routes,
    split_excludes: &fields,
    gateway_addr: gateway.as_deref(),
  };
  let built = configuration::build("tun0", &info);
  let mut texts: Vec<&String> = vec![&built.interface];
  texts.extend(built.ipv4.iter().map(|address| &address.address));
  texts.extend(built.ipv6.iter().map(|address| &address.address));
  texts.extend(built.gateway_ip.iter());
  for list in [
    &built.dns,
    &built.search_domains,
    &built.split_dns,
    &built.included_routes,
    &built.excluded_routes,
  ] {
    assert!(list.len() <= MAX_ENTRIES);
    texts.extend(list.iter());
  }
  assert!(texts.iter().all(|text| text.len() <= MAX_TEXT));
  assert!(texts.iter().map(|text| text.len()).sum::<usize>() <= MAX_TOTAL);
}

/// Bytes from a counter, so that a run repeats.
pub struct CountingRng(pub u64);

impl Rng for CountingRng {
  fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
    for byte in out {
      self.0 = self
        .0
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
      *byte = (self.0 >> 56) as u8;
    }
    Ok(())
  }
}

/// Fixed test keys for `suite`.
pub fn test_keys(suite: Suite) -> DirectionKeys {
  DirectionKeys {
    enc: (0..suite.key_len()).map(|at| at as u8).collect(),
    salt: [0xca, 0xfe, 0xba, 0xbe],
    mac: (0..suite.mac_key_len()).map(|at| 0x40 + at as u8).collect(),
  }
}

const FUZZ_SPI: u32 = 0x6400_0001;

/// Opens `wire`: the sequence number, the next header and the inner packet,
/// which holds no more memory than the datagram and a packet's room.
fn open(inbound: &mut Inbound, wire: &[u8]) -> Result<(u32, u8, Vec<u8>), Dropped> {
  let opened = inbound.open(Packet::new(wire))?;
  assert!(opened.packet.capacity() <= wire.len() + Packet::HEADROOM + Packet::TAILROOM);
  Ok((opened.seq, opened.next_header, opened.packet.to_vec()))
}

/// What an authentic datagram with `payload` is to give: the length of the
/// inner packet and its next header.
fn trailer_of(suite: Suite, payload: &[u8]) -> Result<(usize, u8), Dropped> {
  let len = payload.len();
  if len == 0 {
    return Err(Dropped::Short);
  }
  if !suite.is_gcm() && !len.is_multiple_of(16) {
    return Err(Dropped::Forged);
  }
  let next_header = payload[len - 1];
  if next_header != 4 && next_header != 41 {
    return Err(Dropped::Malformed(Malformed::NextHeader { next_header, len }));
  }
  if len < 2 || len <= 2 + usize::from(payload[len - 2]) {
    return Err(Dropped::Malformed(if suite.is_gcm() {
      Malformed::Short
    } else {
      Malformed::PadLength(payload[len - 2])
    }));
  }
  let padlen = usize::from(payload[len - 2]);
  let inner = len - 2 - padlen;
  if !suite.is_gcm() && (0..padlen).any(|at| usize::from(payload[inner + at]) != at + 1) {
    return Err(Dropped::Malformed(Malformed::PadBytes));
  }
  Ok((inner, next_header))
}

/// `esp_open`: the first byte chooses the suite. The rest is a datagram, which
/// is dropped or opened without a panic; the payload of an authentic datagram,
/// trailer included, which opens only with a trailer that fits and moves the
/// window once; and a tunnel packet, which is sealed and opens to itself once,
/// while a copy with one byte flipped fails and moves neither the window nor
/// any count but `forged` or `unknown_spi`.
pub fn esp_open(data: &[u8]) {
  let Some((&choice, data)) = data.split_first() else {
    return;
  };
  let suite = Suite::ALL[usize::from(choice) % Suite::ALL.len()];
  let keys = test_keys(suite);
  let mut inbound = Inbound::new(suite, FUZZ_SPI, &keys).unwrap();
  if let Ok((_, _, packet)) = open(&mut inbound, data) {
    assert!(packet.len() < data.len());
  }

  let mut rng = CountingRng(u64::from(choice));
  let mut outbound = Outbound::new(suite, FUZZ_SPI, &keys, &mut rng).unwrap();

  let seq = u32::from(choice) + 1;
  let wire = outbound
    .seal_payload(Packet::new(data), seq, &[choice; 16][..suite.iv_len()])
    .unwrap()
    .to_vec();
  let mut inbound = Inbound::new(suite, FUZZ_SPI, &keys).unwrap();
  let expected = trailer_of(suite, data);
  assert_eq!(
    open(&mut inbound, &wire),
    expected.map(|(len, next_header)| (seq, next_header, data[..len].to_vec()))
  );
  if matches!(expected, Err(Dropped::Short | Dropped::Forged)) {
    assert_eq!(*inbound.window(), ReplayWindow::new());
  } else {
    let window = *inbound.window();
    assert_eq!(window.next(), u64::from(seq) + 1);
    assert_eq!(open(&mut inbound, &wire), Err(Dropped::Stale(seq)));
    assert_eq!(*inbound.window(), window);
  }

  let mut inbound = Inbound::new(suite, FUZZ_SPI, &keys).unwrap();
  let wire = outbound
    .seal(Packet::new(data), None, &mut rng, &mut Vec::new())
    .unwrap()
    .to_vec();

  let at = (usize::from(choice) * 31 + data.len()) % wire.len();
  let mut flipped = wire.clone();
  flipped[at] ^= 1 << (choice % 8);
  let (counts, window) = (inbound.counts(), *inbound.window());
  let mut expected = counts;
  if at < 4 {
    let spi = u32::from_be_bytes(flipped[..4].try_into().unwrap());
    assert_eq!(open(&mut inbound, &flipped), Err(Dropped::UnknownSpi(spi)));
    expected.unknown_spi += 1;
    expected.last_unknown_spi = spi;
  } else {
    assert_eq!(open(&mut inbound, &flipped), Err(Dropped::Forged), "byte {at}");
    expected.forged += 1;
  }
  assert_eq!((inbound.counts(), *inbound.window()), (expected, window));

  match open(&mut inbound, &wire) {
    Ok(opened) => assert_eq!(opened, (1, next_header_of(data), data.to_vec())),
    Err(dropped) => assert!(data.is_empty(), "{dropped:?}"),
  }
  assert_eq!(open(&mut inbound, &wire), Err(Dropped::Stale(1)));
  let InboundCounts { stale, .. } = inbound.counts();
  assert_eq!(stale, 1);
}

/// The replay window's meaning without its bitmap: a set of the numbers
/// seen, judged against the highest.
#[derive(Debug, Default)]
pub struct ReplayReference {
  seen: BTreeSet<u32>,
  highest: Option<u32>,
}

impl ReplayReference {
  pub fn accept(&mut self, seq: u32) -> bool {
    let fresh = match self.highest {
      None => true,
      Some(highest) => seq > highest || (highest - seq <= 64 && !self.seen.contains(&seq)),
    };
    if fresh {
      self.seen.insert(seq);
      self.highest = self.highest.max(Some(seq));
    }
    fresh
  }
}

/// `replay_window`: five bytes per sequence number, a mode and a value:
/// the value itself, or a step forward or back from the highest seen. The
/// window agrees with its reference on each.
pub fn replay_window(data: &[u8]) {
  let mut window = ReplayWindow::new();
  let mut reference = ReplayReference::default();
  let mut highest = 0u32;
  for [mode, value @ ..] in data.as_chunks::<5>().0 {
    let value = u32::from_be_bytes(*value);
    let seq = match mode % 3 {
      0 => value,
      1 => highest.wrapping_add(value % 130),
      _ => highest.wrapping_sub(value % 80),
    };
    let accepted = window.accept(seq);
    assert_eq!(accepted, reference.accept(seq), "{seq:#x}");
    if accepted {
      highest = highest.max(seq);
    }
  }
}

/// `probe_answer`: the first byte chooses the suite and the family, the
/// rest is an inner packet. Testing it never panics, an answer carries the
/// payload, and the gateway's reply to a probe is an answer while the probe
/// itself is not.
pub fn probe_answer(data: &[u8]) {
  let Some((&choice, data)) = data.split_first() else {
    return;
  };
  let suite = Suite::ALL[usize::from(choice) % Suite::ALL.len()];
  let (source, target) = if choice & 0x80 == 0 {
    (
      IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
      IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
    )
  } else {
    (
      IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
      IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    )
  };
  let probe = Probe::new(suite, source, target).unwrap();
  if probe.is_answer(data) {
    let payload = probe.payload();
    assert!(data.windows(payload.len()).any(|window| window == payload));
  }

  let seq = data.len() as u32;
  let request = probe.packet(seq, &mut CountingRng(seq.into())).to_vec();
  assert!(!probe.is_answer(&request));
  let mut reply = request.clone();
  let (addresses, icmp, kind) = match target {
    IpAddr::V4(_) => (12..20, 20, 0),
    IpAddr::V6(_) => (8..40, 40, 129),
  };
  let half = addresses.len() / 2;
  reply[addresses.clone()].rotate_left(half);
  reply[icmp] = kind;
  reply.extend_from_slice(data);
  assert!(probe.is_answer(&reply));
}

#[cfg(test)]
mod tests {
  use std::path::Path;

  use super::*;

  /// An in-tree splitmix64.
  struct SplitMix64(u64);

  impl SplitMix64 {
    fn next(&mut self) -> u64 {
      self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
      let mut z = self.0;
      z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
      z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
      z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
      (self.next() % bound.max(1) as u64) as usize
    }
  }

  const SEEDED: usize = 20_000;

  fn corpus(target: &str) -> Vec<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
      .join("../../fuzz/corpus")
      .join(target);
    let mut files: Vec<_> = std::fs::read_dir(&path)
      .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
      .map(|entry| entry.unwrap().path())
      .collect();
    files.sort();
    let inputs: Vec<Vec<u8>> = files.iter().map(|file| std::fs::read(file).unwrap()).collect();
    assert!(!inputs.is_empty(), "no corpus in {}", path.display());
    inputs
  }

  /// A corpus input with a few random edits.
  fn mutate(rng: &mut SplitMix64, input: &[u8], other: &[u8]) -> Vec<u8> {
    let mut data = input.to_vec();
    for _ in 0..=rng.below(4) {
      let at = rng.below(data.len() + 1);
      match rng.below(6) {
        0 if at < data.len() => data[at] ^= 1 << rng.below(8),
        1 if at < data.len() => data[at] = rng.next() as u8,
        2 => data.insert(at, rng.next() as u8),
        3 if at < data.len() => {
          data.remove(at);
        }
        4 => {
          let from = rng.below(other.len() + 1);
          let len = rng.below(other.len() - from + 1);
          data.splice(at..at, other[from..from + len].iter().copied());
        }
        _ => {
          let tokens: [&[u8]; 8] = [b"<", b">", b"</", b"&", b"\r\n", b"\0", b"/", b"\xff"];
          data.splice(at..at, tokens[rng.below(tokens.len())].iter().copied());
        }
      }
    }
    data
  }

  fn fuzz_lite(target: &str, seed: u64, run: fn(&[u8])) {
    let corpus = corpus(target);
    for input in &corpus {
      run(input);
    }
    let mut rng = SplitMix64(seed);
    for round in 0..SEEDED {
      let input = if round % 2 == 0 {
        let len = rng.below(512);
        (0..len).map(|_| rng.next() as u8).collect()
      } else {
        let input = &corpus[rng.below(corpus.len())];
        let other = &corpus[rng.below(corpus.len())];
        mutate(&mut rng, input, other)
      };
      run(&input);
    }
  }

  #[test]
  fn http_response_lite() {
    fuzz_lite("http_response", 1, http_response);
  }

  #[test]
  fn gpst_stream_lite() {
    fuzz_lite("gpst_stream", 2, gpst_stream);
  }

  #[test]
  fn tunnel_get_answer_lite() {
    fuzz_lite("tunnel_get_answer", 3, tunnel_get_answer);
  }

  #[test]
  fn proxy_answer_lite() {
    fuzz_lite("proxy_answer", 15, proxy_answer);
  }

  #[test]
  fn gateway_xml_lite() {
    fuzz_lite("gateway_xml", 4, gateway_xml);
  }

  #[test]
  fn cookie_lite() {
    fuzz_lite("cookie", 5, cookie);
  }

  #[test]
  fn script_env_lite() {
    fuzz_lite("script_env", 6, script_env);
  }

  #[test]
  fn configuration_lite() {
    fuzz_lite("configuration", 7, configuration);
  }

  #[test]
  fn esp_open_lite() {
    fuzz_lite("esp_open", 9, esp_open);
  }

  #[test]
  fn replay_window_lite() {
    fuzz_lite("replay_window", 10, replay_window);
  }

  #[test]
  fn probe_answer_lite() {
    fuzz_lite("probe_answer", 11, probe_answer);
  }

  #[test]
  fn nlb_response_lite() {
    fuzz_lite("nlb_response", 14, nlb_response);
  }

  #[test]
  fn the_nlb_corpus_has_responses_of_both_kinds() {
    let corpus = corpus("nlb_response");
    let accepted: Vec<Assigned> = corpus.iter().filter_map(|input| read_control_response(input)).collect();
    assert_eq!((corpus.len(), accepted.len()), (12, 5));
    assert!(accepted.iter().any(|assigned| assigned.wins.is_some()));
  }

  #[test]
  fn core_inputs_lite() {
    fuzz_lite("core_inputs", 13, core_inputs);
  }

  /// The corpus gets the core to each end and through what lies between.
  #[test]
  fn the_core_corpus_reaches_every_phase() {
    let reached = reached(false);
    assert!(reached.iter().all(|count| *count > 0), "{reached:?}");
  }

  /// Through a proxy it does so too, but for those of ESP.
  #[test]
  fn through_a_proxy_the_core_corpus_reaches_every_phase_without_esp() {
    let (with, without) = (reached(true), reached(false));
    let of_esp = |at: usize| [7, 8, 9, 10, 14, 15, 16, 18].contains(&at);
    for (at, count) in with.into_iter().enumerate() {
      assert_eq!(
        count == 0,
        of_esp(at),
        "phase {at}: {with:?}, without a proxy {without:?}"
      );
    }
  }

  /// How many inputs of the corpus reach each phase.
  fn reached(proxied: bool) -> [usize; 20] {
    let mut reached = [0; 20];
    for input in corpus("core_inputs") {
      let run = core_inputs::run(&input, proxied);
      let flags = [
        run.tunnel_up,
        run.reconnected,
        run.hip_report,
        run.cancelled,
        run.refused,
        run.failed_first,
        run.early_packet,
        run.esp_up,
        run.esp_data,
        run.fallback,
        run.receive_error,
        run.checked,
        run.check_failed,
        run.rekeyed,
        run.nlb_up,
        run.nlb_restored,
        run.nlb_failed,
        run.nlb_line,
        run.rekeyed_after_loss,
        run.ended_earlier,
      ];
      for (count, flag) in reached.iter_mut().zip(flags) {
        *count += usize::from(flag);
      }
    }
    reached
  }

  /// Known getconfig elements, each with a value that counts.
  const ELEMENTS: [&str; 12] = [
    "<ip-address>10.0.0.2</ip-address>",
    "<netmask>255.255.0.0</netmask>",
    "<ip-address-v6>fd00::2</ip-address-v6>",
    "<mtu>1400</mtu>",
    "<timeout>3600</timeout>",
    "<dns><member>10.0.0.53</member><member>fd00::53</member></dns>",
    "<wins><member>0.0.0.0</member></wins>",
    "<dns-suffix><member>a.example.com</member></dns-suffix>",
    "<access-routes><member>10.20.0.0/16</member><member>10.30.0.0/16</member></access-routes>",
    "<exclude-access-routes><member>10.20.5.0/24</member></exclude-access-routes>",
    "<gw-address>10.99.0.1</gw-address>",
    "<ssl-tunnel-url>/other</ssl-tunnel-url>",
  ];

  const UNKNOWN: [&str; 4] = [
    "<unknown-tag>x</unknown-tag>",
    "<valid-period>60</valid-period>",
    "<need-tunnel>yes</need-tunnel>",
    "<something><nested>y</nested></something>",
  ];

  #[test]
  fn parsing_does_not_depend_on_where_unknown_tags_sit() {
    let mut rng = SplitMix64(8);
    let context = Context {
      ipv6: true,
      esp: true,
      peer: Some("192.0.2.1"),
    };
    for _ in 0..2_000 {
      let known: Vec<&str> = (0..rng.below(8)).map(|_| ELEMENTS[rng.below(ELEMENTS.len())]).collect();
      let mut with_unknown = known.clone();
      for _ in 0..=rng.below(4) {
        let at = rng.below(with_unknown.len() + 1);
        with_unknown.insert(at, UNKNOWN[rng.below(UNKNOWN.len())]);
      }
      let document = |elements: &[&str]| format!("<response status=\"success\">{}</response>", elements.concat());
      let plain = xml::getconfig_answer(Some(document(&known).as_bytes()), context, &mut Vec::new());
      let mixed = xml::getconfig_answer(Some(document(&with_unknown).as_bytes()), context, &mut Vec::new());
      assert_eq!(plain, mixed, "{}", document(&with_unknown));
    }
  }
}
