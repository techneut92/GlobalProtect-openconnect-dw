use std::ffi::{c_char, c_int};

use libc::addrinfo;

/// Called from C to resolve the gateway, with the address family tried first
/// (4 or 6). The other addresses stay, after it, for openconnect to fall back to.
#[unsafe(no_mangle)]
extern "C" fn vpn_resolve_gateway(
  node: *const c_char,
  service: *const c_char,
  hints: *const addrinfo,
  result: *mut *mut addrinfo,
  family: c_int,
) -> c_int {
  // SAFETY: openconnect's arguments for getaddrinfo, whose list it frees
  // with freeaddrinfo, which takes the nodes in any order.
  unsafe {
    let err = libc::getaddrinfo(node, service, hints, result);
    if err == 0 {
      *result = prefer_family(*result, address_family(family));
    }
    err
  }
}

fn address_family(family: c_int) -> c_int {
  match family {
    4 => libc::AF_INET,
    6 => libc::AF_INET6,
    _ => libc::AF_UNSPEC,
  }
}

/// Relink `list` with the addresses of `family` first, each part in its order.
///
/// # Safety
/// `list` is null or a valid getaddrinfo list.
unsafe fn prefer_family(list: *mut addrinfo, family: c_int) -> *mut addrinfo {
  let mut preferred = Vec::new();
  let mut others = Vec::new();
  let mut node = list;
  while let Some(entry) = unsafe { node.as_ref() } {
    if entry.ai_family == family {
      preferred.push(node);
    } else {
      others.push(node);
    }
    node = entry.ai_next;
  }
  preferred.append(&mut others);
  let order = preferred;
  for pair in order.windows(2) {
    unsafe { (*pair[0]).ai_next = pair[1] };
  }
  match (order.first(), order.last()) {
    (Some(&first), Some(&last)) => {
      unsafe { (*last).ai_next = std::ptr::null_mut() };
      first
    }
    _ => list,
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::ptr::{null, null_mut};

  fn node(family: c_int) -> addrinfo {
    addrinfo {
      ai_flags: 0,
      ai_family: family,
      ai_socktype: 0,
      ai_protocol: 0,
      ai_addrlen: 0,
      ai_addr: null_mut(),
      ai_canonname: null_mut(),
      ai_next: null_mut(),
    }
  }

  fn families(mut list: *mut addrinfo) -> Vec<c_int> {
    let mut families = Vec::new();
    while let Some(entry) = unsafe { list.as_ref() } {
      families.push(entry.ai_family);
      list = entry.ai_next;
    }
    families
  }

  fn reordered(order: &[c_int], family: c_int) -> Vec<c_int> {
    let mut nodes: Vec<addrinfo> = order.iter().map(|&family| node(family)).collect();
    for index in 1..nodes.len() {
      let next: *mut addrinfo = &mut nodes[index];
      nodes[index - 1].ai_next = next;
    }
    let head = nodes.first_mut().map_or(null_mut(), |head| head as *mut addrinfo);
    families(unsafe { prefer_family(head, family) })
  }

  #[test]
  fn the_preferred_family_goes_first_and_the_rest_stays() {
    let (v4, v6) = (libc::AF_INET, libc::AF_INET6);
    assert_eq!(reordered(&[v6, v4, v6, v4], v4), [v4, v4, v6, v6]);
    assert_eq!(reordered(&[v4, v6, v4], v6), [v6, v4, v4]);
    assert_eq!(reordered(&[v4, v4], v6), [v4, v4]);
    assert_eq!(reordered(&[], v6), Vec::<c_int>::new());
  }

  #[test]
  fn resolves_through_getaddrinfo() {
    let mut hints = node(libc::AF_UNSPEC);
    hints.ai_flags = libc::AI_NUMERICHOST;
    hints.ai_socktype = libc::SOCK_STREAM;
    for (host, family) in [(c"192.0.2.1", 6), (c"2001:db8::1", 4)] {
      let mut result = null_mut();
      let err = vpn_resolve_gateway(host.as_ptr(), c"443".as_ptr(), &hints, &mut result, family);
      assert_eq!(err, 0);
      assert_eq!(families(result).len(), 1, "an address of the other family is kept");
      unsafe { libc::freeaddrinfo(result) };
    }
    let mut result = null_mut();
    assert_ne!(
      vpn_resolve_gateway(c"not an address".as_ptr(), null(), &hints, &mut result, 4),
      0
    );
  }
}
