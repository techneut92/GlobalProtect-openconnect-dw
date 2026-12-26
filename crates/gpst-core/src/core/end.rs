//! The end of the attempt: a cancel, the disconnect script and the logout
//! (design §3.14).

use super::{
  Core, Phase,
  conn::{Outcome, Request},
  data::Held,
  io::{Action, End},
};
use crate::{Failure, Line, codec::xml, form};
use tunnel_types::ConnectEnd;

pub(super) struct Quit {
  /// None for a cancel.
  failure: Option<Failure>,
  logging_out: bool,
}

impl Quit {
  pub fn logging_out(&self) -> bool {
    self.logging_out
  }
}

impl Core {
  pub(super) fn cancel(&mut self) {
    if self.cancelled {
      return;
    }
    self.cancelled = true;
    match self.phase {
      Phase::Idle | Phase::FirstSetup => {
        self.stop_setup();
        self.main.abort(&mut self.out);
        self.end(End {
          never_up: true,
          ..End::default()
        });
      }
      Phase::Running | Phase::Reconnecting(_) => self.quit("Aborted by caller", None),
      Phase::Quitting(_) | Phase::Ended => {}
    }
  }

  /// Ends a session whose setup succeeded: the tunnel closes and the device
  /// goes down. Beside that the logout goes out on a connection of its own, to
  /// end the session on the gateway too: the machine does not wait for it.
  pub(super) fn quit(&mut self, reason: &str, failure: Option<Failure>) {
    if matches!(self.phase, Phase::Quitting(_) | Phase::Ended) {
      return;
    }
    self.out.quitting = true;
    self.out.line(Line::debug(format!("Ending the session: {reason}")));
    self.stop_setup();
    self.main.abort(&mut self.out);
    self.leave_plane("the end of the session");
    self.queue.clear();
    self.held = Held::default();
    self.scripts.drop_waiting();
    self.phase = Phase::Quitting(Quit {
      failure,
      logging_out: true,
    });
    self.go_on_quitting();
    let body = form::logout(&self.config.cookie);
    let limit = self.config.limits.logout;
    let (logout, mut cx) = self.logout();
    logout.post(&mut cx, Request::Logout, body, limit);
  }

  pub(super) fn logged_out(&mut self, outcome: Outcome) {
    let mut lines = Vec::new();
    let result = match outcome {
      Outcome::Body(body) => xml::any_document(body.as_deref(), &mut lines),
      Outcome::Tunnel(_) => Err(Failure::Invalid),
      Outcome::Failed(failure) => Err(failure),
    };
    lines.push(match result {
      Ok(()) => Line::info("Logout successful."),
      Err(_) => Line::error("Logout failed."),
    });
    self.out.lines(lines);
    self.logout.abort(&mut self.out);
    if let Phase::Quitting(quit) = &mut self.phase {
      quit.logging_out = false;
    }
    self.go_on_quitting();
  }

  /// After the script that ran the disconnect script, and after that and the
  /// logout the end.
  pub(super) fn go_on_quitting(&mut self) {
    if !matches!(self.phase, Phase::Quitting(_)) || self.take_down() {
      return;
    }
    if let Phase::Quitting(quit) = &mut self.phase
      && !quit.logging_out
    {
      let failure = quit.failure.take();
      self.end(End {
        failure,
        ..End::default()
      });
    }
  }

  /// How the attempt ends, if no cancel comes before that.
  pub(super) fn ends_as(&self) -> ConnectEnd {
    let failure = match &self.phase {
      Phase::Quitting(quit) => quit.failure.clone(),
      _ => None,
    };
    let end = End {
      failure,
      cancelled: self.cancelled,
      ..End::default()
    };
    end.connect_end()
  }

  /// The last action.
  pub(super) fn end(&mut self, end: End) {
    self.phase = Phase::Ended;
    self.out.push(Action::End(End {
      cancelled: self.cancelled,
      ..end
    }));
  }
}
