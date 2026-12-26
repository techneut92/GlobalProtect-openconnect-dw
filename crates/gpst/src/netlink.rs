//! Questions to the kernel over netlink, and its answers. The numbers in them
//! have the byte order of the machine.

use std::{
  io::{self, ErrorKind, Read as _},
  time::Instant,
};

use socket2::{Domain, Protocol, Socket, Type};

/// The header of a message: its length, type, flags and number, and who sent
/// it.
const HEADER: usize = 16;
const NOTHING: u16 = 1;
/// The end of an answer, with 0 or an error of the system as a negative number.
const STATUS: u16 = 2;
const DONE: u16 = 3;

const REQUEST: u16 = 0x1;
const WITH_STATUS: u16 = 0x4;
const LIST: u16 = 0x300;
/// In an answer: the list changed while the kernel wrote it, and is not whole.
const INTERRUPTED: u16 = 0x10;

/// The most that the kernel writes at once for a reader with as much room.
const ROOM: usize = 32 * 1024;
/// How often a list is asked for that changes meanwhile.
const TRIES: u32 = 5;

/// A socket to one part of the kernel. The kernel has written the answer, or
/// the first part of it, when a question is sent, and the next part when one
/// is read. So nothing here waits for an answer, but to send or read takes as
/// long as what the kernel does for it.
pub struct Netlink {
  socket: Socket,
  number: u32,
  until: Instant,
  buffer: Vec<u8>,
}

impl Netlink {
  /// To the part of the kernel with the number `protocol`, for questions until
  /// `until`.
  pub fn open(protocol: libc::c_int, until: Instant) -> io::Result<Netlink> {
    let socket = Socket::new(
      Domain::from(libc::AF_NETLINK),
      Type::DGRAM,
      Some(Protocol::from(protocol)),
    )?;
    socket.set_nonblocking(true)?;
    Ok(Netlink {
      socket,
      number: 0,
      until,
      buffer: vec![0; ROOM],
    })
  }

  /// Has the kernel do something, and gives its status.
  pub fn order(&mut self, kind: u16, body: &[u8]) -> io::Result<()> {
    self.ask(kind, WITH_STATUS, body, &mut |_, _| Err(unreadable()))
  }

  /// Sends a question and gives each entry of the answer, with its type, to
  /// `entry`. After `until` it sends nothing more, and gives no answer.
  fn ask(&mut self, kind: u16, flags: u16, body: &[u8], entry: &mut Entry) -> io::Result<()> {
    self.in_time()?;
    self.number = self.number.wrapping_add(1);
    self.socket.send(&message(kind, REQUEST | flags, self.number, body)?)?;
    let mut answer = Answer::to(self.number);
    loop {
      let length = self.socket.read(&mut self.buffer)?;
      let ended = answer.read(self.buffer.get(..length).unwrap_or_default(), entry)?;
      self.in_time()?;
      if ended {
        return Ok(());
      }
    }
  }

  fn in_time(&self) -> io::Result<()> {
    if Instant::now() < self.until {
      return Ok(());
    }
    Err(ErrorKind::TimedOut.into())
  }
}

/// What reads an entry of a list: its type and its body.
type Entry<'a> = dyn FnMut(u16, &[u8]) -> io::Result<()> + 'a;

/// The list that the question `kind` asks for, whole or an error. `read` adds
/// what is wanted of one entry, all of which have the type `entries`, and gives
/// None for one that it cannot read.
pub fn list<T>(
  protocol: libc::c_int,
  (kind, body): (u16, &[u8]),
  entries: u16,
  until: Instant,
  read: impl Fn(&[u8], &mut Vec<T>) -> Option<()>,
) -> io::Result<Vec<T>> {
  let mut tries = 0;
  loop {
    tries += 1;
    let mut found = Vec::new();
    let mut entry = |kind, body: &[u8]| {
      let read = (kind == entries).then(|| read(body, &mut found)).flatten();
      read.ok_or_else(unreadable)
    };
    // A socket of its own, since one whose answer was not read to its end takes
    // no other question.
    match Netlink::open(protocol, until)?.ask(kind, LIST, body, &mut entry) {
      Ok(()) => return Ok(found),
      Err(error) if error.kind() == ErrorKind::Interrupted && tries < TRIES => {}
      Err(error) => return Err(error),
    }
  }
}

/// The one thing that the question `kind` asks for, which has the type `entry`.
/// `read` gives None when it cannot be read.
pub fn one<T>(
  protocol: libc::c_int,
  (kind, body): (u16, &[u8]),
  entry: u16,
  until: Instant,
  read: impl Fn(&[u8]) -> Option<T>,
) -> io::Result<T> {
  let mut found = None;
  Netlink::open(protocol, until)?.ask(kind, WITH_STATUS, body, &mut |kind, body| {
    found = (kind == entry).then(|| read(body)).flatten();
    found.as_ref().map(|_| ()).ok_or_else(unreadable)
  })?;
  found.ok_or_else(unreadable)
}

/// Gives the kind and the value of each attribute in `rest` to `each`. None
/// when one of them cannot be read.
pub fn attributes(mut rest: &[u8], mut each: impl FnMut(u16, &[u8]) -> Option<()>) -> Option<()> {
  while !rest.is_empty() {
    let length = u16_at(rest, 0)?;
    let attribute = split(&mut rest, length.into())?;
    each(u16_at(attribute, 2)?, attribute.get(4..)?)?;
  }
  Some(())
}

fn unreadable() -> io::Error {
  io::Error::new(ErrorKind::InvalidData, "the kernel gave an answer that cannot be read")
}

/// The `N` bytes of `bytes` from `at` on.
pub fn bytes_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
  bytes.get(at..)?.first_chunk().copied()
}

pub fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
  bytes_at(bytes, at).map(u16::from_ne_bytes)
}

pub fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
  bytes_at(bytes, at).map(u32::from_ne_bytes)
}

fn message(kind: u16, flags: u16, number: u32, body: &[u8]) -> io::Result<Vec<u8>> {
  let length = u32::try_from(HEADER.saturating_add(body.len())).map_err(io::Error::other)?;
  let mut message = Vec::with_capacity(HEADER.saturating_add(body.len()));
  message.extend(length.to_ne_bytes());
  message.extend(kind.to_ne_bytes());
  message.extend(flags.to_ne_bytes());
  message.extend(number.to_ne_bytes());
  // The kernel knows who asks.
  message.extend([0; 4]);
  message.extend(body);
  Ok(message)
}

/// Takes what stands first in `rest`, whose length `length` tells, off it.
/// Everything in netlink begins at a multiple of 4.
pub fn split<'a>(rest: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
  let first = rest.get(..length)?;
  *rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
  Some(first)
}

/// The answer to one question, as its parts come in.
struct Answer {
  number: u32,
  interrupted: bool,
}

impl Answer {
  fn to(number: u32) -> Answer {
    Answer {
      number,
      interrupted: false,
    }
  }

  /// Gives the entries of `part` to `entry`. True when the answer has ended.
  fn read(&mut self, mut part: &[u8], entry: &mut Entry) -> io::Result<bool> {
    while !part.is_empty() {
      let length = u32_at(part, 0).and_then(|length| usize::try_from(length).ok());
      let message = length.and_then(|length| split(&mut part, length));
      if self.message(message.ok_or_else(unreadable)?, entry)? {
        return Ok(true);
      }
    }
    Ok(false)
  }

  fn message(&mut self, message: &[u8], entry: &mut Entry) -> io::Result<bool> {
    let read = || {
      let (kind, flags) = (u16_at(message, 4)?, u16_at(message, 6)?);
      Some((kind, flags, u32_at(message, 8)?, message.get(HEADER..)?))
    };
    let (kind, flags, number, body) = read().ok_or_else(unreadable)?;
    if number != self.number {
      return Ok(false);
    }
    self.interrupted |= flags & INTERRUPTED != 0;
    match kind {
      NOTHING => Ok(false),
      STATUS | DONE => {
        let status = bytes_at(body, 0).map(i32::from_ne_bytes);
        match status.ok_or_else(unreadable)? {
          0 if self.interrupted => Err(ErrorKind::Interrupted.into()),
          0 => Ok(true),
          error => Err(io::Error::from_raw_os_error(error.saturating_neg())),
        }
      }
      kind => entry(kind, body).map(|()| false),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The type of an entry in these tests.
  const ENTRY: u16 = 20;
  const OURS: u32 = 7;

  fn part(messages: &[(u16, u16, u32, &[u8])]) -> Vec<u8> {
    let mut part = Vec::new();
    for (kind, flags, number, body) in messages {
      part.extend(message(*kind, *flags, *number, body).unwrap());
      part.resize(part.len().next_multiple_of(4), 0);
    }
    part
  }

  /// The entries in `parts`, and how the answer ended: None when it did not.
  fn read(parts: &[Vec<u8>]) -> (Vec<Vec<u8>>, Option<io::Result<()>>) {
    let mut found = Vec::new();
    let mut entry = |kind, body: &[u8]| {
      assert_eq!(kind, ENTRY);
      found.push(body.to_vec());
      Ok(())
    };
    let mut answer = Answer::to(OURS);
    let mut end = None;
    for part in parts {
      match answer.read(part, &mut entry) {
        Ok(false) => continue,
        Ok(true) => end = Some(Ok(())),
        Err(error) => end = Some(Err(error)),
      }
      break;
    }
    (found, end)
  }

  fn error(parts: &[Vec<u8>]) -> io::Error {
    let (_, end) = read(parts);
    end.expect("the answer has ended").expect_err("with an error")
  }

  #[test]
  fn a_message_has_a_header_of_16_bytes() {
    let mut expected = Vec::new();
    expected.extend(19u32.to_ne_bytes());
    expected.extend(22u16.to_ne_bytes());
    expected.extend(0x301u16.to_ne_bytes());
    expected.extend(7u32.to_ne_bytes());
    expected.extend([0, 0, 0, 0, 1, 2, 3]);
    assert_eq!(message(22, REQUEST | LIST, 7, &[1, 2, 3]).unwrap(), expected);
  }

  #[test]
  fn a_list_comes_in_several_parts() {
    let parts = [
      part(&[(ENTRY, 2, OURS, b"one"), (NOTHING, 0, OURS, b""), (ENTRY, 2, OURS, b"")]),
      part(&[]),
      part(&[(ENTRY, 2, OURS, b"three")]),
      part(&[(DONE, 2, OURS, &[0; 4]), (ENTRY, 2, OURS, b"after the end")]),
    ];
    let (found, end) = read(&parts);
    assert_eq!(found, [&b"one"[..], b"", b"three"]);
    assert!(matches!(end, Some(Ok(()))));
    assert!(read(&parts[..3]).1.is_none(), "it goes on");
  }

  #[test]
  fn what_answers_another_question_is_left_out() {
    let (found, end) = read(&[part(&[
      (ENTRY, INTERRUPTED, OURS - 1, b"old"),
      (STATUS, 0, OURS - 1, &(-libc::EPERM).to_ne_bytes()),
      (ENTRY, 0, OURS, b"new"),
      (STATUS, 0, OURS, &[0; 4]),
    ])]);
    assert_eq!(found, [b"new"]);
    assert!(matches!(end, Some(Ok(()))));
  }

  #[test]
  fn a_status_that_is_not_0_is_an_error_of_the_system() {
    for kind in [STATUS, DONE] {
      for code in [libc::EPERM, libc::ENOENT, libc::EOPNOTSUPP] {
        // The kernel repeats the question behind the status.
        let mut body = (-code).to_ne_bytes().to_vec();
        body.extend([0; HEADER]);
        let error = error(&[part(&[(ENTRY, 2, OURS, b"one"), (kind, 0, OURS, &body)])]);
        assert_eq!(error.raw_os_error(), Some(code));
      }
      let error = error(&[part(&[(kind, 0, OURS, &i32::MIN.to_ne_bytes())])]);
      assert_eq!(error.raw_os_error(), Some(i32::MAX));
    }
  }

  #[test]
  fn a_list_that_changed_meanwhile_is_not_whole() {
    for parts in [
      [
        part(&[(ENTRY, 2 | INTERRUPTED, OURS, b"one")]),
        part(&[(ENTRY, 2, OURS, b"two"), (DONE, 2, OURS, &[0; 4])]),
      ],
      [
        part(&[(ENTRY, 2, OURS, b"one")]),
        part(&[(DONE, 2 | INTERRUPTED, OURS, &[0; 4])]),
      ],
    ] {
      assert_eq!(error(&parts).kind(), ErrorKind::Interrupted);
    }
  }

  #[test]
  fn what_is_cut_off_or_has_an_odd_length_is_an_error() {
    let whole = part(&[(ENTRY, 2, OURS, b"entry"), (DONE, 2, OURS, &[0; 4])]);
    assert!(matches!(read(std::slice::from_ref(&whole)).1, Some(Ok(()))));
    // Between two messages nothing is missing yet.
    let first = part(&[(ENTRY, 2, OURS, b"entry")]).len();
    for length in (1..whole.len()).filter(|length| *length != first) {
      let (found, end) = read(&[whole[..length].to_vec()]);
      let whole_entry = length >= HEADER + 5;
      assert_eq!(found.len(), usize::from(whole_entry), "{length}");
      // Only the padding of the entry is missing.
      if (HEADER + 5..first).contains(&length) {
        assert!(end.is_none(), "{length}");
      } else {
        assert_eq!(end.unwrap().unwrap_err().kind(), ErrorKind::InvalidData, "{length}");
      }
    }
    for length in [0, 1, 15, u32::MAX - 2, u32::MAX] {
      let mut odd = whole.clone();
      odd[..4].copy_from_slice(&length.to_ne_bytes());
      assert_eq!(error(&[odd]).kind(), ErrorKind::InvalidData, "{length}");
    }
    let status = part(&[(DONE, 2, OURS, &[0; 3])]);
    assert_eq!(error(&[status]).kind(), ErrorKind::InvalidData);
  }

  /// Only asks, and any user may.
  #[test]
  fn the_kernel_gives_a_list_and_refuses_what_it_does_not_know() {
    let until = || Instant::now() + std::time::Duration::from_secs(20);
    let addresses = |kind, entries| {
      let question = (kind, &[0; 8][..]);
      list(libc::NETLINK_ROUTE, question, entries, until(), |body, found| {
        found.push(body.len());
        Some(())
      })
    };
    assert!(!addresses(libc::RTM_GETADDR, libc::RTM_NEWADDR).unwrap().is_empty());
    let other = addresses(libc::RTM_GETADDR, ENTRY + 1).unwrap_err();
    assert_eq!(other.kind(), ErrorKind::InvalidData);
    let mut late = Netlink::open(libc::NETLINK_ROUTE, Instant::now()).unwrap();
    let error = late.ask(libc::RTM_GETADDR, LIST, &[0; 8], &mut |_, _| Ok(()));
    assert_eq!(error.unwrap_err().kind(), ErrorKind::TimedOut);
    let unasked = late.socket.read(&mut late.buffer).unwrap_err();
    assert_eq!(unasked.kind(), ErrorKind::WouldBlock, "the question was sent");
    let mut diagnosis = Netlink::open(libc::NETLINK_SOCK_DIAG, until()).unwrap();
    for _ in 0..2 {
      let error = diagnosis.order(1000, &[0; 56]).unwrap_err();
      assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
    }
  }
}
