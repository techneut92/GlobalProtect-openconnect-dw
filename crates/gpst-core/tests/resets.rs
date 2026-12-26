//! The golden vectors of the resets in `tests/vectors/resets.txt` (design
//! §8.7): the engine ends a connection with the bytes that a kernel ends it
//! with.

mod common;

use std::path::Path;

use common::{field, hex};
use gpst_core::reset;

#[test]
fn resets_equal_those_of_a_kernel_byte_for_byte() {
  let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/resets.txt");
  let text = common::read(&path);
  let cases = common::blocks(&text);
  assert_eq!(cases.len(), 16);
  for case in cases {
    let expected = Some(field(&case, "reset")).filter(|reset| *reset != "none").map(hex);
    let reset = reset::answer(&hex(field(&case, "packet")));
    let reset = reset.map(|packet| packet.data().to_vec());
    assert_eq!(reset, expected, "{}", field(&case, "case"));
  }
}
