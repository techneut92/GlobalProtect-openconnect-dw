//! The timers on the core's clock: dead peer detection with the keepalive, the
//! HIP check and the rekey, and the waits between reconnect tries.

use std::time::Duration;

use tunnel_types::RekeyPolicy;

use crate::{Limits, Line, Time};

/// What [`Keepalive::poll`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
  Nothing,
  /// Nothing came for the DPD interval: ask the gateway for a sign of life.
  Dpd,
  /// Nothing came for two intervals: the gateway is gone.
  DeadPeer,
  /// Nothing went out for the keepalive interval.
  Keepalive,
}

/// Dead peer detection and the keepalive of one transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
  dpd: Duration,
  keepalive: Duration,
  last_rx: Time,
  last_tx: Time,
  last_dpd: Time,
}

/// The wait before a question is asked again: a fifth of the interval in whole
/// seconds, and at least 1 s. So a gateway that loses a few of them is not dead,
/// also when each answer takes 2 s. An interval below 1 s, which only a test
/// has, is halved.
fn again(dpd: Duration) -> Duration {
  if dpd < Duration::from_secs(1) {
    dpd / 2
  } else {
    Duration::from_secs((dpd.as_secs() / 5).max(1))
  }
}

/// The time just after `time`, for a rule that applies from later than it.
fn just_after(time: Time) -> Time {
  time.after(Duration::from_nanos(1))
}

fn secs(seconds: u32) -> Duration {
  Duration::from_secs(u64::from(seconds))
}

impl Keepalive {
  /// The timers of a transport that came up at `now`. An interval of 0
  /// turns its timer off.
  pub fn new(dpd: Duration, keepalive: Duration, now: Time) -> Keepalive {
    Keepalive {
      dpd,
      keepalive,
      last_rx: now,
      last_tx: now,
      last_dpd: Time::ZERO,
    }
  }

  pub fn received(&mut self, now: Time) {
    self.last_rx = now;
  }

  pub fn sent(&mut self, now: Time) {
    self.last_tx = now;
  }

  pub fn last_rx(&self) -> Time {
    self.last_rx
  }

  /// When the peer counts as dead, unless something comes: later than two
  /// intervals after the last packet, so not at that very time.
  fn dead(&self) -> Option<Time> {
    (!self.dpd.is_zero()).then(|| just_after(self.last_rx.after(self.dpd.saturating_mul(2))))
  }

  /// When the next question goes out: an interval after the last packet, and
  /// [`again`] after a question without an answer.
  fn question(&self) -> Option<Time> {
    (!self.dpd.is_zero()).then(|| {
      if self.last_dpd > self.last_rx {
        self.last_dpd.after(again(self.dpd))
      } else {
        self.last_rx.after(self.dpd)
      }
    })
  }

  fn keepalive(&self) -> Option<Time> {
    (!self.keepalive.is_zero()).then(|| self.last_tx.after(self.keepalive))
  }

  /// What is due at `now`. With `data_waits`, data goes out in this step
  /// anyway, so no keepalive is due. The caller tells of what it sent.
  pub fn poll(&mut self, now: Time, data_waits: bool) -> Due {
    let due = |time: Option<Time>| time.is_some_and(|time| now >= time);
    if due(self.dead()) {
      return Due::DeadPeer;
    }
    if due(self.question()) {
      self.last_dpd = now;
      return Due::Dpd;
    }
    if due(self.keepalive()) && !data_waits {
      return Due::Keepalive;
    }
    Due::Nothing
  }

  /// When [`Keepalive::poll`] next has something to do.
  pub fn deadline(&self) -> Option<Time> {
    [self.dead(), self.question(), self.keepalive()]
      .into_iter()
      .flatten()
      .min()
  }
}

/// Work that falls due each interval: the HIP check and the rekey.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Schedule {
  every: Option<Duration>,
  due: Option<Time>,
}

impl Schedule {
  /// First due an interval after `now`, or never without one.
  pub fn start(every: Option<Duration>, now: Time) -> Schedule {
    Schedule {
      every,
      due: every.map(|every| now.after(every)),
    }
  }

  pub fn due(&self) -> Option<Time> {
    self.due
  }

  /// Whether the work is due at `now`, once: the next interval starts here.
  pub fn poll(&mut self, now: Time) -> bool {
    let due = self.due.is_some_and(|due| now >= due);
    if due {
      self.due = self.every.map(|every| now.after(every));
    }
    due
  }

  /// The work failed or was stopped, so it is due again after `wait`.
  pub fn again(&mut self, now: Time, wait: Duration) {
    self.due = Some(now.after(wait));
  }
}

/// How long before the end that the gateway names a rekey is due.
const REKEY_AHEAD: u32 = 60;

/// The time from a configuration to its rekey under `policy` (design §3.11),
/// or None for no timed rekey. `timeout` and `lifetime` are what the gateway
/// gave; no interval that the engine sets itself is shorter than `floor`.
pub fn rekey_after(
  policy: RekeyPolicy,
  timeout: Option<i32>,
  lifetime: Option<i32>,
  floor: Duration,
  lines: &mut Vec<Line>,
) -> Option<Duration> {
  let (name, given) = match policy {
    RekeyPolicy::Gateway => ("timeout", timeout?),
    RekeyPolicy::Lifetime => ("lifetime", lifetime?),
    RekeyPolicy::Interval(every) => {
      if every < floor {
        lines.push(Line::warning(format!(
          "A rekey every {} s is too often; rekeying every {} s",
          every.as_secs(),
          floor.as_secs()
        )));
      }
      return Some(every.max(floor));
    }
    RekeyPolicy::OnLoss | RekeyPolicy::Off => return None,
  };
  let Some(seconds) = u32::try_from(given).ok().filter(|seconds| *seconds > 0) else {
    lines.push(Line::warning(format!(
      "The gateway's <{name}> of {given} s gives no time for a rekey"
    )));
    return None;
  };
  let every = secs(seconds.saturating_sub(REKEY_AHEAD));
  match policy {
    // The gateway's own interval, however short: the floor is for those the engine sets.
    RekeyPolicy::Gateway if seconds > REKEY_AHEAD => Some(every),
    RekeyPolicy::Gateway => {
      lines.push(Line::warning(format!(
        "The gateway's <{name}> of {given} s leaves no time for a rekey; rekeying every {} s",
        floor.as_secs()
      )));
      Some(floor)
    }
    _ => Some(every.max(floor)),
  }
}

/// The waits between the tries of one reconnect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
  budget: Duration,
  interval: Duration,
  step: Duration,
  max: Duration,
}

/// A wait before the next try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wait {
  pub interval: Duration,
  /// What was left of the budget before this wait.
  pub budget: Duration,
}

impl Backoff {
  pub fn new(budget: Duration, limits: &Limits) -> Backoff {
    Backoff {
      budget,
      interval: limits.reconnect_first,
      step: limits.reconnect_step,
      max: limits.reconnect_max,
    }
  }

  /// Whether a try that failed now was the last one.
  pub fn spent(&self) -> bool {
    self.budget.is_zero()
  }

  /// The wait after a failed try, taken from the budget. The time of the try
  /// itself is not.
  pub fn wait(&mut self) -> Wait {
    let wait = Wait {
      interval: self.interval,
      budget: self.budget,
    };
    self.budget = self.budget.saturating_sub(self.interval);
    self.interval = self.interval.saturating_add(self.step).min(self.max);
    wait
  }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
  use super::*;

  const START: Time = Time(Duration::from_secs(1000));

  fn at(millis: u64) -> Time {
    START.after(Duration::from_millis(millis))
  }

  /// Every deadline up to the dead peer, with what it brought.
  fn silence(dpd: Duration) -> Vec<(u64, Due)> {
    let mut timers = Keepalive::new(dpd, Duration::ZERO, START);
    let mut seen = Vec::new();
    loop {
      let now = timers.deadline().unwrap();
      let due = timers.poll(now, false);
      seen.push((u64::try_from(now.since(START).as_millis()).unwrap(), due));
      if due == Due::DeadPeer {
        assert_eq!(
          now.since(START),
          dpd * 2 + Duration::from_nanos(1),
          "later than two intervals"
        );
        return seen;
      }
      assert!(timers.deadline().unwrap() > now, "the timer moved on");
    }
  }

  #[test]
  fn a_silent_peer_is_asked_after_an_interval_and_then_each_fifth_in_whole_seconds() {
    assert_eq!(
      silence(secs(10)),
      [
        (10_000, Due::Dpd),
        (12_000, Due::Dpd),
        (14_000, Due::Dpd),
        (16_000, Due::Dpd),
        (18_000, Due::Dpd),
        (20_000, Due::Dpd),
        (20_000, Due::DeadPeer),
      ]
    );
    assert_eq!(
      silence(secs(3)),
      [
        (3_000, Due::Dpd),
        (4_000, Due::Dpd),
        (5_000, Due::Dpd),
        (6_000, Due::Dpd),
        (6_000, Due::DeadPeer),
      ],
      "3 / 5 is below 1"
    );
    assert_eq!(
      silence(secs(2)),
      [
        (2_000, Due::Dpd),
        (3_000, Due::Dpd),
        (4_000, Due::Dpd),
        (4_000, Due::DeadPeer),
      ]
    );
    assert_eq!(
      silence(Duration::from_millis(200)),
      [(200, Due::Dpd), (300, Due::Dpd), (400, Due::Dpd), (400, Due::DeadPeer),],
      "below 1 s, half of it"
    );
  }

  #[test]
  fn an_answer_restarts_dead_peer_detection() {
    let mut timers = Keepalive::new(secs(10), Duration::ZERO, START);
    assert_eq!(timers.poll(at(9_999), false), Due::Nothing);
    assert_eq!(timers.poll(at(10_000), false), Due::Dpd);
    timers.received(at(10_040));
    assert_eq!(timers.deadline(), Some(at(20_040)));
    assert_eq!(timers.poll(at(20_039), false), Due::Nothing);
    assert_eq!(timers.poll(at(20_040), false), Due::Dpd);
    assert_eq!(timers.poll(at(30_040), false), Due::Dpd, "not dead at two intervals");
    assert_eq!(timers.poll(at(30_041), false), Due::DeadPeer);
  }

  #[test]
  fn a_keepalive_follows_silence_on_this_side_unless_data_waits() {
    let mut timers = Keepalive::new(Duration::ZERO, secs(10), START);
    assert_eq!(timers.deadline(), Some(at(10_000)));
    assert_eq!(timers.poll(at(9_999), false), Due::Nothing);
    assert_eq!(timers.poll(at(10_000), true), Due::Nothing);
    assert_eq!(timers.poll(at(10_000), false), Due::Keepalive);
    timers.sent(at(10_000));
    assert_eq!(timers.deadline(), Some(at(20_000)));
    timers.received(at(12_000));
    assert_eq!(timers.deadline(), Some(at(20_000)), "what comes in does not count");
  }

  #[test]
  fn the_deadline_is_the_earliest_timer_and_none_without_intervals() {
    let mut timers = Keepalive::new(secs(10), secs(10), START);
    timers.sent(at(4_000));
    assert_eq!(timers.deadline(), Some(at(10_000)));
    timers.received(at(9_000));
    assert_eq!(timers.deadline(), Some(at(14_000)));
    let mut off = Keepalive::new(Duration::ZERO, Duration::ZERO, START);
    assert_eq!(off.deadline(), None);
    assert_eq!(off.poll(at(1_000_000), false), Due::Nothing);
  }

  #[test]
  fn work_falls_due_once_per_interval_from_the_time_it_was_done() {
    let mut work = Schedule::start(Some(secs(15)), START);
    assert_eq!(work.due(), Some(at(15_000)));
    assert!(!work.poll(at(14_999)));
    assert!(
      work.poll(at(15_200)),
      "at last + interval, or as soon as it is looked at"
    );
    assert!(!work.poll(at(15_200)), "once");
    assert_eq!(work.due(), Some(at(30_200)));
    work.again(at(20_000), Duration::ZERO);
    assert_eq!(work.due(), Some(at(20_000)), "stopped");
    assert!(work.poll(at(20_000)));
    work.again(at(21_000), secs(60));
    assert!(!work.poll(at(80_999)));
    assert!(work.poll(at(81_000)));
  }

  #[test]
  fn work_without_an_interval_is_never_due() {
    let mut work = Schedule::start(None, START);
    assert_eq!(work.due(), None);
    assert!(!work.poll(Time(Duration::MAX)));
  }

  /// The rekey under `policy` for a `<timeout>` and a `<lifetime>`, in
  /// seconds, and the number of warnings.
  fn rekey(policy: RekeyPolicy, timeout: Option<i32>, lifetime: Option<i32>) -> (Option<u64>, usize) {
    let mut lines = Vec::new();
    let every = rekey_after(policy, timeout, lifetime, secs(60), &mut lines);
    for line in &lines {
      assert_eq!((line.level, line.cause), (crate::Level::Error, false), "a warning");
    }
    (every.map(|every| every.as_secs()), lines.len())
  }

  #[test]
  fn the_gateway_policy_rekeys_a_minute_before_the_timeout() {
    // Text that is not a number reads as 0.
    let cases = [
      (Some(10_800), Some(10_740), 0),
      (Some(120), Some(60), 0),
      (Some(75), Some(15), 0),
      (Some(61), Some(1), 0),
      (Some(60), Some(60), 1),
      (Some(30), Some(60), 1),
      (Some(1), Some(60), 1),
      (Some(0), None, 1),
      (Some(-5), None, 1),
      (Some(i32::MIN), None, 1),
      (None, None, 0),
    ];
    for (timeout, every, warnings) in cases {
      let (got, lines) = rekey(RekeyPolicy::Gateway, timeout, Some(86_400));
      assert_eq!((got, lines), (every, warnings), "<timeout> {timeout:?}");
    }
  }

  #[test]
  fn the_lifetime_policy_rekeys_a_minute_before_the_end_but_not_below_the_floor() {
    let cases = [
      (Some(86_400), Some(86_340), 0),
      (Some(i32::MAX), Some(2_147_483_587), 0),
      (Some(121), Some(61), 0),
      (Some(120), Some(60), 0),
      (Some(61), Some(60), 0),
      (Some(60), Some(60), 0),
      (Some(30), Some(60), 0),
      (Some(1), Some(60), 0),
      (Some(0), None, 1),
      (Some(-5), None, 1),
      (None, None, 0),
    ];
    for (lifetime, every, warnings) in cases {
      let (got, lines) = rekey(RekeyPolicy::Lifetime, Some(75), lifetime);
      assert_eq!((got, lines), (every, warnings), "<lifetime> {lifetime:?}");
    }
  }

  #[test]
  fn an_interval_holds_whatever_the_gateway_says_but_not_below_the_floor() {
    for given in [Some(61), Some(0), Some(-5), None] {
      for (interval, every, warnings) in [(7200, 7200, 0), (60, 60, 0), (59, 60, 1), (0, 60, 1)] {
        let policy = RekeyPolicy::Interval(secs(interval));
        assert_eq!(rekey(policy, given, given), (Some(every), warnings), "{interval} s");
      }
      for policy in [RekeyPolicy::OnLoss, RekeyPolicy::Off] {
        assert_eq!(rekey(policy, given, given), (None, 0));
      }
    }
  }

  #[test]
  fn a_gateway_that_sends_the_time_left_gets_no_shrinking_series_of_rekeys() {
    let mut left = 3600;
    let mut rekeys = Vec::new();
    while let (Some(every), 0) = rekey(RekeyPolicy::Lifetime, None, Some(left)) {
      rekeys.push(every);
      left -= i32::try_from(every).unwrap();
    }
    assert_eq!(rekeys, [3540, 60], "one a minute before the end, one at the end");
  }

  /// The waits until the budget is spent.
  fn waits(budget: u64) -> Vec<(u64, u64)> {
    let mut backoff = Backoff::new(Duration::from_secs(budget), &Limits::DEFAULT);
    let mut waits = Vec::new();
    while !backoff.spent() {
      let wait = backoff.wait();
      waits.push((wait.interval.as_secs(), wait.budget.as_secs()));
    }
    waits
  }

  #[test]
  fn the_waits_grow_by_10_s_up_to_100_s_and_come_from_the_budget() {
    assert_eq!(waits(0), []);
    assert_eq!(waits(60), [(10, 60), (20, 50), (30, 30)]);
    assert_eq!(
      waits(300),
      [
        (10, 300),
        (20, 290),
        (30, 270),
        (40, 240),
        (50, 200),
        (60, 150),
        (70, 90),
        (80, 20)
      ]
    );
    let long = waits(1000);
    assert_eq!(long.get(9), Some(&(100, 550)));
    assert_eq!(
      long.get(10..),
      Some(&[(100, 450), (100, 350), (100, 250), (100, 150), (100, 50)][..])
    );
  }

  #[test]
  fn extreme_times_do_not_overflow() {
    let mut timers = Keepalive::new(Duration::MAX, Duration::MAX, Time(Duration::MAX));
    assert_eq!(timers.deadline(), Some(Time(Duration::MAX)));
    assert_eq!(timers.poll(Time(Duration::MAX), false), Due::DeadPeer);
    let mut backoff = Backoff::new(Duration::MAX, &Limits::DEFAULT);
    assert_eq!(backoff.wait().budget, Duration::MAX);
  }
}
