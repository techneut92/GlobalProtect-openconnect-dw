//! The reconnect policy (design 3.7): full-jitter backoff with base 2 s,
//! factor 2 and a 60 s cap, inside a 600 s wall-clock budget counted from the
//! first reconnect.

#![allow(dead_code, reason = "the reconnects of the 1.7.0 tunnel use it")]

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

pub(crate) const BASE: Duration = Duration::from_secs(2);
pub(crate) const CAP: Duration = Duration::from_secs(60);
pub(crate) const BUDGET: Duration = Duration::from_secs(600);

/// The longest wait before reconnect `retry` (1-based): 2, 4, 8 .. 60 s.
pub(crate) fn ceiling(retry: u32) -> Duration {
  let doublings = retry.saturating_sub(1).min(31);
  BASE.saturating_mul(1 << doublings).min(CAP)
}

/// The wait before reconnect `retry` for a `unit` drawn from `[0, 1)`:
/// anywhere from zero up to [`ceiling`].
pub(crate) fn delay(retry: u32, unit: f64) -> Duration {
  ceiling(retry).mul_f64(unit.clamp(0.0, 1.0))
}

/// A number drawn from `[0, 1)`, for [`delay`].
pub(crate) fn jitter() -> f64 {
  let bits = RandomState::new().build_hasher().finish() >> 11;
  bits as f64 / (1u64 << 53) as f64
}

/// The wall-clock budget of one reconnect run, in unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budget {
  gives_up_at: u64,
}

impl Budget {
  /// A budget for a run whose first reconnect starts at `now` (unix seconds).
  pub(crate) fn starting(now: u64) -> Self {
    Self {
      gives_up_at: now.saturating_add(BUDGET.as_secs()),
    }
  }

  /// When the run gives up, as `Reconnecting{givesUpAt}` reports it.
  pub(crate) fn gives_up_at(self) -> u64 {
    self.gives_up_at
  }

  /// The wait before reconnect `retry` at `now`, never past the end of the
  /// budget, or `None` once the budget is spent.
  pub(crate) fn next(self, retry: u32, now: u64, unit: f64) -> Option<Duration> {
    let left = self.gives_up_at.checked_sub(now).filter(|left| *left > 0)?;
    Some(delay(retry, unit).min(Duration::from_secs(left)))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn ceilings_double_from_two_seconds_up_to_a_minute() {
    let seconds: Vec<u64> = (1..=8).map(|retry| ceiling(retry).as_secs()).collect();
    assert_eq!(seconds, [2, 4, 8, 16, 32, 60, 60, 60]);
    assert_eq!(ceiling(0), BASE);
    assert_eq!(ceiling(u32::MAX), CAP);
  }

  #[test]
  fn delays_stay_between_zero_and_the_ceiling() {
    for retry in 1..=40 {
      assert_eq!(delay(retry, 0.0), Duration::ZERO);
      assert!(delay(retry, 0.999_999) <= ceiling(retry));
      assert_eq!(delay(retry, 7.0), ceiling(retry), "unit is clamped");
      assert_eq!(delay(retry, -1.0), Duration::ZERO, "unit is clamped");
    }
    assert_eq!(delay(3, 0.5), Duration::from_secs(4));
  }

  #[test]
  fn jitter_draws_from_the_unit_interval() {
    let draws: Vec<f64> = (0..1000).map(|_| jitter()).collect();
    assert!(draws.iter().all(|unit| (0.0..1.0).contains(unit)));
    assert!(draws.windows(2).any(|pair| pair[0] != pair[1]), "jitter never changes");
  }

  #[test]
  fn the_budget_is_six_hundred_seconds_of_wall_clock() {
    let start = 1_700_000_000;
    let budget = Budget::starting(start);
    assert_eq!(budget.gives_up_at(), start + 600);
    assert_eq!(budget.next(1, start, 1.0), Some(Duration::from_secs(2)));
    assert_eq!(budget.next(9, start + 590, 1.0), Some(Duration::from_secs(10)));
    assert_eq!(budget.next(9, start + 599, 0.5), Some(Duration::from_secs(1)));
    assert_eq!(budget.next(1, start + 600, 0.0), None);
    assert_eq!(budget.next(1, start + 7_000, 0.0), None);
    assert_eq!(Budget::starting(u64::MAX).gives_up_at(), u64::MAX);
  }

  #[test]
  fn a_run_that_always_waits_the_longest_ends_within_the_budget() {
    let start = 1_700_000_000;
    let budget = Budget::starting(start);
    let (mut now, mut retry) = (start, 1);
    while let Some(wait) = budget.next(retry, now, 1.0) {
      now += wait.as_secs();
      retry += 1;
    }
    assert_eq!(now, budget.gives_up_at());
    assert_eq!(retry, 15, "2+4+8+16+32 and then 60 s waits fill 600 s");
  }
}
