//! The attempt state machine (design 3.7): one attempt at a time, one
//! [`ServiceState`] that both D-Bus interfaces show, one prompt slot, and the
//! [`AuthFlow`] and [`Tunnel`] traits the sign-in and the tunnel implement.
//!
//! Every state change and every prompt goes through one lock, so a prompt is
//! answerable exactly while its state is current. A cancel takes the
//! attempt's gate, under which the runner starts the tunnel, so no tunnel
//! starts once the attempt is cancelled.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::future::BoxFuture;
use gp_protocol::{
  AuthCredential, AuthPrompt, AuthStep, ConnectAuthRequest, ConnectedInfo, DisconnectReason, Extension, Failure,
  FailureKind, Gateway, GatewayTry, PromptAnswer, SavedSignIn, Secret, ServiceState, SessionInfo, SignInUse,
  SkipReason, SkippedGateway, TunnelConfiguration, TunnelStatistics, TunnelTransport, VpnState,
};
use log::{info, warn};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::failure;
use crate::guard::Caller;
use crate::legacy::LegacyInput;
use crate::session_runtime::DEFAULT_WARNING_SECS;

/// How long the logout of a gateway session that never reached openconnect
/// may take.
pub(crate) const LOGOUT_LIMIT: Duration = Duration::from_secs(5);
/// How long the tunnel may take to stop.
pub(crate) const STOP_LIMIT: Duration = Duration::from_secs(5);
/// How long a cancelled attempt may take to end, its tunnel and logouts
/// included.
pub(crate) const TEARDOWN_LIMIT: Duration = STOP_LIMIT
  .saturating_add(LOGOUT_LIMIT)
  .saturating_add(Duration::from_secs(1));
/// `Statistics()` samples the tunnel at most this often.
const STATISTICS_EVERY: Duration = Duration::from_secs(2);
/// State changes kept for a slow reader of [`Machine::events`].
const EVENTS: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttemptFlags {
  /// Started through `GPService1`: the 1.6.x prelogin, and no
  /// `AuthRequired`, which GUI 1.6.1 cannot answer.
  pub v5: bool,
}

pub(crate) enum Request {
  SignIn(Box<ConnectAuthRequest>),
  /// The v5 `Connect`: the caller signed in to the gateway itself.
  GatewayCookie {
    portal: String,
    gateway: Gateway,
    #[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
    gateways: Vec<Gateway>,
  },
}

/// What an attempt starts from, after its interface checked it.
pub(crate) struct AttemptInput {
  pub request: Request,
  pub flags: AttemptFlags,
  #[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
  pub caller: Caller,
  /// What the 1.6.1 engine runs on, until the sign-in and the tunnel of
  /// 1.7.0 replace it.
  pub legacy: Option<LegacyInput>,
}

impl AttemptInput {
  pub(crate) fn portal(&self) -> &str {
    match &self.request {
      Request::SignIn(request) => &request.target.server,
      Request::GatewayCookie { portal, .. } => portal,
    }
  }

  fn auto_extend_session(&self) -> bool {
    matches!(&self.request, Request::SignIn(request) if request.tunnel.auto_extend_session)
  }

  fn first_step(&self) -> AuthStep {
    match &self.request {
      Request::SignIn(request) if matches!(request.credential, AuthCredential::SavedSignIn { .. }) => {
        AuthStep::SavedSignIn
      }
      Request::SignIn(_) => AuthStep::Prelogin,
      Request::GatewayCookie { .. } => AuthStep::GatewayLogin,
    }
  }
}

/// An issued gateway session and what the attempt shows of it.
pub(crate) struct Signed<S> {
  pub session: S,
  pub gateway: Gateway,
  pub gateways: Vec<Gateway>,
  pub trying: Option<GatewayTry>,
  /// The gateways this step skipped.
  pub skipped: Vec<SkippedGateway>,
  pub sign_in: SignInUse,
  /// The portal cookies of a `rememberSignIn` attempt, for `TakeIssuedSignIn`.
  pub issued: Option<SavedSignIn>,
}

pub(crate) enum TunnelEvent {
  /// The tunnel came up, or came back after openconnect's own reconnect.
  Up(Box<TunnelUp>),
  Reconnecting {
    retry: u32,
    gives_up_at: u64,
  },
  Ended(TunnelEnd),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TunnelUp {
  pub tunnel: TunnelConfiguration,
  pub transport: TunnelTransport,
  pub session: Option<SessionInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TunnelEnd {
  /// openconnect ended before the tunnel first came up.
  Failed(Failure),
  /// The tunnel was up and the reconnect budget is spent.
  Dropped {
    retries: u32,
    failure: Option<Failure>,
  },
  /// The gateway ended the session.
  SessionEnded {
    message: Option<String>,
  },
  SmartCardRemoved,
}

/// The sign-in: prelogin, portal and gateway login, up to an issued gateway
/// session.
pub(crate) trait AuthFlow: Send + Sync + 'static {
  /// What [`Tunnel::start`] runs on and [`AuthFlow::logout`] ends.
  type Session: Send + Sync + 'static;

  /// Signs in, reporting progress and asking through `attempt`. The runner
  /// drops the future when the attempt is cancelled.
  fn sign_in<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
  ) -> BoxFuture<'a, Result<Signed<Self::Session>, Failure>>;

  /// The next gateway after the tunnel to `failed` ended before it came up.
  /// `failed` must be ended before the future first waits, as the runner may
  /// drop the future. By default it is logged out and the attempt fails.
  fn fall_back<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
    failed: Signed<Self::Session>,
    failure: Failure,
  ) -> BoxFuture<'a, Result<Signed<Self::Session>, Failure>> {
    let _ = input;
    attempt.detach(self.logout(failed.session));
    Box::pin(async move { Err(failure) })
  }

  /// Logs out a session that never reached openconnect; bounded by the
  /// runner to [`LOGOUT_LIMIT`].
  fn logout(&self, session: Self::Session) -> BoxFuture<'static, ()>;

  /// The extension login for the session the tunnel runs on, after an
  /// `ExtendSession` call or at [`auto_extend_at`](Self::auto_extend_at).
  fn extend<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
    session: &'a Self::Session,
  ) -> BoxFuture<'a, Result<SessionInfo, Failure>>;

  /// When the runner extends `session` without an `ExtendSession` call, in
  /// unix seconds, while the tunnel is up; `None` for never. By default the
  /// rule of design 3.7, [`auto_extend_at`].
  fn auto_extend_at(&self, input: &AttemptInput, session: &SessionInfo) -> Option<u64> {
    auto_extend_at(input, session)
  }

  /// At each [`TunnelEvent::Up`]: the session as `Connected` shows it, from
  /// what the tunnel reported. The first call hands `session` to
  /// openconnect. By default the report as it is.
  fn up(&self, session: &Self::Session, reported: Option<SessionInfo>) -> Option<SessionInfo> {
    let _ = session;
    reported
  }
}

/// The warning time of `session` when the request asks for
/// `autoExtendSession` and the portal allows extending: its lifetime
/// warning before the expiry, else [`DEFAULT_WARNING_SECS`].
pub(crate) fn auto_extend_at(input: &AttemptInput, session: &SessionInfo) -> Option<u64> {
  if !input.auto_extend_session() || !session.can_extend {
    return None;
  }
  let prior = session
    .lifetime_warning
    .as_ref()
    .map_or(u64::from(DEFAULT_WARNING_SECS), |warning| u64::from(warning.prior_secs));
  Some(session.expires_at?.saturating_sub(prior))
}

/// The tunnel: openconnect on an issued gateway session.
pub(crate) trait Tunnel<S>: Send + Sync + 'static {
  /// Starts openconnect on `signed`; its events go to `events`, the last one
  /// [`TunnelEvent::Ended`] unless the runner stops it first.
  fn start<'a>(
    &'a self,
    attempt: &'a Attempt,
    input: &'a AttemptInput,
    signed: &'a Signed<S>,
    events: mpsc::UnboundedSender<TunnelEvent>,
  ) -> BoxFuture<'a, Result<Arc<dyn TunnelRun>, Failure>>;

  /// Whether a tunnel it started still runs, such as one whose teardown
  /// outlasted [`STOP_LIMIT`]. The service counts it as busy: it keeps other
  /// users out and does not exit.
  fn busy(&self) -> bool;
}

/// A started tunnel.
pub(crate) trait TunnelRun: Send + Sync {
  /// Ends the tunnel; bounded by the runner to [`STOP_LIMIT`].
  fn stop(&self) -> BoxFuture<'static, ()>;
  fn statistics(&self) -> Option<TunnelStatistics>;
}

/// Why a prompt got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unanswered {
  Cancelled,
  /// `AuthRequired` for a v5 attempt, which GUI 1.6.1 cannot answer.
  #[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
  NotForV5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GatewayChoice {
  Address(String),
  Auto,
}

#[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthAnswer {
  Credential(AuthCredential),
  RefreshPrelogin,
}

/// Why an answer was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnswerError {
  /// No prompt is parked, or another one is.
  Stale,
  /// The answer does not fit the prompt, or names a gateway it did not offer.
  Invalid,
}

/// The v5 answers, which name no prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum V5Answer {
  Mfa(String),
  Gateway(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Busy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtendError {
  NotConnected,
  NotAllowed,
  Busy,
}

enum Asked {
  Mfa,
  Gateway(Vec<String>),
  #[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
  Auth(AuthPrompt),
}

impl Asked {
  fn fits(&self, answer: &PromptAnswer) -> bool {
    match (self, answer) {
      (Asked::Mfa, PromptAnswer::Mfa { .. }) => true,
      (Asked::Gateway(offered), PromptAnswer::Gateway { address }) => offered.contains(address),
      (Asked::Gateway(_), PromptAnswer::GatewayAuto) => true,
      (Asked::Auth(_), PromptAnswer::Credential { credential }) => {
        matches!(
          credential,
          AuthCredential::Password { .. } | AuthCredential::Saml { .. }
        )
      }
      (Asked::Auth(_), PromptAnswer::RefreshPrelogin) => true,
      _ => false,
    }
  }
}

struct Parked {
  attempt: u64,
  id: u64,
  asked: Asked,
  answer: oneshot::Sender<PromptAnswer>,
  /// The state once answered: the sign-in step the prompt came from.
  resume: VpnState,
}

impl Parked {
  /// Hand on `answer` and leave the prompt state. Called with the slots locked.
  fn answered(self, shared: &Shared, answer: PromptAnswer) {
    let _ = self.answer.send(answer);
    shared.send(self.attempt, self.resume);
  }
}

struct Slots {
  attempts: u64,
  current: Option<Arc<Attempt>>,
  prompt: Option<Parked>,
  issued: Option<(u64, SavedSignIn)>,
  statistics: Option<(Instant, Option<TunnelStatistics>)>,
}

impl Slots {
  fn is_current(&self, attempt: u64) -> bool {
    self.current.as_ref().is_some_and(|current| current.id == attempt)
  }
}

struct Shared {
  state: watch::Sender<ServiceState>,
  /// Every state change, in order, which a watch would merge.
  events: broadcast::Sender<ServiceState>,
  slots: Mutex<Slots>,
  prompt_ids: AtomicU64,
  /// Logouts and teardowns still running after their attempt.
  pending: AtomicUsize,
  runtime: tokio::runtime::Handle,
  #[cfg(test)]
  history: Mutex<Vec<ServiceState>>,
}

impl Shared {
  fn slots(&self) -> MutexGuard<'_, Slots> {
    self.slots.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// Send `state` for `attempt` unless it is the state already sent. Called
  /// with the slots locked.
  fn send(&self, attempt: u64, state: VpnState) {
    let next = ServiceState { attempt, state };
    let sent = self.state.send_if_modified(|current| {
      if *current == next {
        return false;
      }
      *current = next.clone();
      true
    });
    if sent {
      #[cfg(test)]
      self.history.lock().unwrap().push(next.clone());
      let _ = self.events.send(next);
    }
  }

  fn finish(&self, attempt: &Attempt, reason: DisconnectReason) {
    let mut slots = self.slots();
    attempt.clear_run();
    if slots.prompt.as_ref().is_some_and(|parked| parked.attempt == attempt.id) {
      slots.prompt = None;
    }
    if slots.is_current(attempt.id) {
      info!("Attempt {} ended: {reason:?}", attempt.id);
      self.send(attempt.id, VpnState::Disconnected { reason });
      slots.current = None;
    }
  }
}

/// One attempt, as the sign-in and the tunnel see it.
pub(crate) struct Attempt {
  id: u64,
  portal: String,
  #[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
  flags: AttemptFlags,
  token: CancellationToken,
  reason: Mutex<Option<DisconnectReason>>,
  gate: tokio::sync::Mutex<()>,
  run: Mutex<Option<Arc<dyn TunnelRun>>>,
  extending: AtomicBool,
  extend: mpsc::UnboundedSender<()>,
  shared: Arc<Shared>,
}

impl Attempt {
  pub(crate) fn id(&self) -> u64 {
    self.id
  }

  #[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
  pub(crate) fn portal(&self) -> &str {
    &self.portal
  }

  /// Cancelled by a disconnect, which the runner turns into the end of the
  /// attempt; a flow can use it to end blocking work early.
  #[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
  pub(crate) fn token(&self) -> &CancellationToken {
    &self.token
  }

  pub(crate) fn authenticating(&self, step: AuthStep, gateway: Option<Gateway>, trying: Option<GatewayTry>) {
    let portal = self.portal.clone();
    self.set(VpnState::Authenticating {
      portal,
      step,
      gateway,
      trying,
    });
  }

  /// Ask for an MFA response: free text, empty allowed.
  pub(crate) async fn ask_mfa(&self, gateway: Option<Gateway>, message: String) -> Result<Secret, Unanswered> {
    let portal = self.portal.clone();
    let state = |prompt_id| VpnState::MfaChallenge {
      prompt_id,
      portal,
      gateway,
      message,
    };
    match self.ask(Asked::Mfa, state).await? {
      PromptAnswer::Mfa { response } => Ok(response),
      _ => Err(Unanswered::Cancelled),
    }
  }

  /// Ask which of `gateways` to use; `preferred` is the address the portal
  /// prefers.
  pub(crate) async fn ask_gateway(
    &self,
    preferred: String,
    gateways: Vec<Gateway>,
  ) -> Result<GatewayChoice, Unanswered> {
    let offered = gateways.iter().map(|gateway| gateway.address.clone()).collect();
    let portal = self.portal.clone();
    let state = |prompt_id| VpnState::GatewaySelect {
      prompt_id,
      portal,
      preferred,
      gateways,
    };
    match self.ask(Asked::Gateway(offered), state).await? {
      PromptAnswer::Gateway { address } => Ok(GatewayChoice::Address(address)),
      PromptAnswer::GatewayAuto => Ok(GatewayChoice::Auto),
      _ => Err(Unanswered::Cancelled),
    }
  }

  /// Ask for a gateway credential. The state names only the kind of
  /// `prompt`; the prompt itself is read with `PromptDetails`.
  #[allow(dead_code, reason = "the 1.7.0 sign-in and tunnel use it")]
  pub(crate) async fn ask_auth(
    &self,
    gateway: Gateway,
    prompt: AuthPrompt,
    rejected: bool,
  ) -> Result<AuthAnswer, Unanswered> {
    if self.flags.v5 {
      return Err(Unanswered::NotForV5);
    }
    let portal = self.portal.clone();
    let prompt_kind = prompt.kind();
    let state = |prompt_id| VpnState::AuthRequired {
      prompt_id,
      portal,
      gateway,
      prompt_kind,
      rejected,
    };
    match self.ask(Asked::Auth(prompt), state).await? {
      PromptAnswer::Credential { credential } => Ok(AuthAnswer::Credential(credential)),
      PromptAnswer::RefreshPrelogin => Ok(AuthAnswer::RefreshPrelogin),
      _ => Err(Unanswered::Cancelled),
    }
  }

  async fn ask(&self, asked: Asked, state: impl FnOnce(u64) -> VpnState) -> Result<PromptAnswer, Unanswered> {
    let (answer, answered) = oneshot::channel();
    let id = {
      let mut slots = self.shared.slots();
      if self.token.is_cancelled() || !slots.is_current(self.id) {
        return Err(Unanswered::Cancelled);
      }
      let resume = match (&asked, &self.shared.state.borrow().state) {
        (Asked::Mfa, state @ VpnState::Authenticating { .. }) => state.clone(),
        (_, VpnState::Authenticating { gateway, trying, .. }) => VpnState::Authenticating {
          portal: self.portal.clone(),
          step: AuthStep::GatewayLogin,
          gateway: gateway.clone(),
          trying: *trying,
        },
        _ => VpnState::Authenticating {
          portal: self.portal.clone(),
          step: AuthStep::GatewayLogin,
          gateway: None,
          trying: None,
        },
      };
      let id = self.shared.prompt_ids.fetch_add(1, Ordering::Relaxed) + 1;
      slots.prompt = Some(Parked {
        attempt: self.id,
        id,
        asked,
        answer,
        resume,
      });
      self.shared.send(self.id, state(id));
      id
    };
    tokio::select! {
      biased;
      () = self.token.cancelled() => {
        let mut slots = self.shared.slots();
        if slots.prompt.as_ref().is_some_and(|parked| parked.id == id) {
          slots.prompt = None;
        }
        Err(Unanswered::Cancelled)
      }
      answer = answered => answer.map_err(|_| Unanswered::Cancelled),
    }
  }

  /// Run `work`, a logout or a teardown, beside the attempt, for at most
  /// [`LOGOUT_LIMIT`]. The service does not exit while it runs.
  pub(crate) fn detach(&self, work: BoxFuture<'static, ()>) {
    let shared = Arc::clone(&self.shared);
    shared.pending.fetch_add(1, Ordering::SeqCst);
    let id = self.id;
    self.shared.runtime.spawn(async move {
      if tokio::time::timeout(LOGOUT_LIMIT, work).await.is_err() {
        warn!("A logout of attempt {id} did not finish within {LOGOUT_LIMIT:?}; given up");
      }
      shared.pending.fetch_sub(1, Ordering::SeqCst);
    });
  }

  /// Show `state` while the attempt is current; once it is cancelled, only
  /// its teardown.
  fn set(&self, state: VpnState) {
    let slots = self.shared.slots();
    if slots.is_current(self.id) && (!self.token.is_cancelled() || matches!(state, VpnState::Disconnecting { .. })) {
      self.shared.send(self.id, state);
    }
  }

  fn cancel(&self, reason: DisconnectReason) {
    self
      .reason
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      .get_or_insert(reason);
    self.token.cancel();
  }

  /// The reason of the disconnect that cancelled the attempt.
  fn ended_by(&self) -> DisconnectReason {
    self
      .reason
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      .clone()
      .unwrap_or(DisconnectReason::User)
  }

  fn set_run(&self, run: Arc<dyn TunnelRun>) {
    *self.run.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(run);
  }

  fn clear_run(&self) {
    self.run.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
  }

  fn current_run(&self) -> Option<Arc<dyn TunnelRun>> {
    self.run.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
  }

  fn keep_issued(&self, issued: Option<SavedSignIn>) {
    if let Some(issued) = issued {
      let mut slots = self.shared.slots();
      if slots.is_current(self.id) {
        slots.issued = Some((self.id, issued));
      }
    }
  }

  async fn stop(&self, run: &Arc<dyn TunnelRun>, cancelling: bool) {
    self.set(VpnState::Disconnecting { cancelling });
    if tokio::time::timeout(STOP_LIMIT, run.stop()).await.is_err() {
      warn!("The tunnel of attempt {} did not stop within {STOP_LIMIT:?}", self.id);
    }
  }
}

/// The state machine both interfaces drive.
#[derive(Clone)]
pub(crate) struct Machine {
  shared: Arc<Shared>,
  engine: Arc<dyn Engine>,
}

impl Machine {
  /// A machine on the current tokio runtime.
  pub(crate) fn new<A, T>(auth: A, tunnel: T) -> Self
  where
    A: AuthFlow,
    T: Tunnel<A::Session>,
  {
    let (state, _) = watch::channel(ServiceState {
      attempt: 0,
      state: VpnState::Disconnected {
        reason: DisconnectReason::Idle,
      },
    });
    Self {
      shared: Arc::new(Shared {
        state,
        events: broadcast::channel(EVENTS).0,
        slots: Mutex::new(Slots {
          attempts: 0,
          current: None,
          prompt: None,
          issued: None,
          statistics: None,
        }),
        prompt_ids: AtomicU64::new(0),
        pending: AtomicUsize::new(0),
        runtime: tokio::runtime::Handle::current(),
        #[cfg(test)]
        history: Mutex::new(Vec::new()),
      }),
      engine: Arc::new(Engines { auth, tunnel }),
    }
  }

  /// Every state change from now on, in order; a reader that falls behind
  /// [`EVENTS`] changes is told it lagged.
  pub(crate) fn events(&self) -> broadcast::Receiver<ServiceState> {
    self.shared.events.subscribe()
  }

  pub(crate) fn current(&self) -> ServiceState {
    self.shared.state.borrow().clone()
  }

  /// Start an attempt, unless one is active: `Busy` unless `Disconnected`.
  pub(crate) fn begin(&self, input: AttemptInput) -> Result<u64, Busy> {
    let (extend, extend_rx) = mpsc::unbounded_channel();
    let attempt = {
      let mut slots = self.shared.slots();
      if slots.current.is_some() {
        return Err(Busy);
      }
      slots.attempts += 1;
      let id = slots.attempts;
      slots.issued = None;
      slots.prompt = None;
      slots.statistics = None;
      let attempt = Arc::new(Attempt {
        id,
        portal: input.portal().to_string(),
        flags: input.flags,
        token: CancellationToken::new(),
        reason: Mutex::new(None),
        gate: tokio::sync::Mutex::new(()),
        run: Mutex::new(None),
        extending: AtomicBool::new(false),
        extend,
        shared: Arc::clone(&self.shared),
      });
      slots.current = Some(Arc::clone(&attempt));
      self.shared.send(
        id,
        VpnState::Authenticating {
          portal: attempt.portal.clone(),
          step: input.first_step(),
          gateway: None,
          trying: None,
        },
      );
      attempt
    };
    info!("Attempt {} started for {}", attempt.id, attempt.portal);
    let id = attempt.id;
    let engine = Arc::clone(&self.engine);
    let finish = Finish {
      shared: Arc::clone(&self.shared),
      attempt: Arc::clone(&attempt),
      reason: None,
    };
    self.shared.runtime.spawn(async move {
      let mut finish = finish;
      finish.reason = Some(engine.run(attempt, input, extend_rx).await);
    });
    Ok(id)
  }

  /// End the active attempt with `reason`; `false` when none is active. The
  /// attempt shows `Disconnecting` at once, and its prompt is no longer
  /// answerable.
  pub(crate) async fn disconnect(&self, reason: DisconnectReason) -> bool {
    let Some(attempt) = self.shared.slots().current.clone() else {
      return false;
    };
    let _gate = attempt.gate.lock().await;
    attempt.cancel(reason);
    let mut slots = self.shared.slots();
    if slots.is_current(attempt.id) {
      if slots.prompt.as_ref().is_some_and(|parked| parked.attempt == attempt.id) {
        slots.prompt = None;
      }
      let cancelling = match &self.shared.state.borrow().state {
        VpnState::Disconnecting { .. } => None,
        VpnState::Connected { .. } | VpnState::Reconnecting { .. } => Some(false),
        _ => Some(true),
      };
      if let Some(cancelling) = cancelling {
        self.shared.send(attempt.id, VpnState::Disconnecting { cancelling });
      }
    }
    true
  }

  /// Wait up to `limit` for a cancelled attempt to end, so a connect sent
  /// right after a disconnect starts once the teardown is done. Returns at
  /// once when no attempt runs or the one that runs is not cancelled.
  pub(crate) async fn torn_down(&self, limit: Duration) {
    let mut states = self.shared.state.subscribe();
    let deadline = tokio::time::Instant::now() + limit;
    loop {
      let tearing_down = self
        .shared
        .slots()
        .current
        .as_ref()
        .is_some_and(|current| current.token.is_cancelled());
      if !tearing_down {
        return;
      }
      if !matches!(tokio::time::timeout_at(deadline, states.changed()).await, Ok(Ok(()))) {
        return;
      }
    }
  }

  /// Answer the prompt `prompt_id`, which must be the parked one.
  pub(crate) fn answer(&self, prompt_id: u64, answer: PromptAnswer) -> Result<(), AnswerError> {
    let mut slots = self.shared.slots();
    let parked = slots.prompt.as_ref().filter(|parked| parked.id == prompt_id);
    match parked {
      None => Err(AnswerError::Stale),
      Some(parked) if !parked.asked.fits(&answer) => Err(AnswerError::Invalid),
      Some(_) => {
        if let Some(parked) = slots.prompt.take() {
          parked.answered(&self.shared, answer);
        }
        Ok(())
      }
    }
  }

  /// Answer the parked prompt of the answer's kind, as v5 does; without one
  /// the answer is dropped, as 1.6.x did.
  pub(crate) fn answer_v5(&self, answer: V5Answer) -> Result<(), AnswerError> {
    let mut slots = self.shared.slots();
    let answer = match (slots.prompt.as_ref().map(|parked| &parked.asked), answer) {
      (Some(Asked::Mfa), V5Answer::Mfa(code)) => PromptAnswer::Mfa {
        response: Secret::new(code),
      },
      (Some(Asked::Gateway(offered)), V5Answer::Gateway(address)) if offered.contains(&address) => {
        PromptAnswer::Gateway { address }
      }
      (Some(Asked::Gateway(_)), V5Answer::Gateway(_)) => return Err(AnswerError::Invalid),
      _ => return Ok(()),
    };
    if let Some(parked) = slots.prompt.take() {
      parked.answered(&self.shared, answer);
    }
    Ok(())
  }

  /// The full prompt of the current `AuthRequired`, readable while it is current.
  pub(crate) fn prompt_details(&self, prompt_id: u64) -> Result<AuthPrompt, AnswerError> {
    match &self.shared.slots().prompt {
      Some(Parked {
        id,
        asked: Asked::Auth(prompt),
        ..
      }) if *id == prompt_id => Ok(prompt.clone()),
      _ => Err(AnswerError::Stale),
    }
  }

  /// The portal cookies of `attempt`, once.
  pub(crate) fn take_issued(&self, attempt: u64) -> Option<SavedSignIn> {
    let mut slots = self.shared.slots();
    if slots.issued.as_ref().is_some_and(|(issued, _)| *issued == attempt) {
      slots.issued.take().map(|(_, sign_in)| sign_in)
    } else {
      None
    }
  }

  pub(crate) fn extend(&self) -> Result<(), ExtendError> {
    let slots = self.shared.slots();
    let attempt = slots.current.as_ref().ok_or(ExtendError::NotConnected)?;
    match &self.shared.state.borrow().state {
      VpnState::Connected { info } if info.session.as_ref().is_some_and(|session| session.can_extend) => {}
      VpnState::Connected { .. } => return Err(ExtendError::NotAllowed),
      _ => return Err(ExtendError::NotConnected),
    }
    if attempt.extending.swap(true, Ordering::SeqCst) {
      return Err(ExtendError::Busy);
    }
    attempt.extend.send(()).map_err(|_| ExtendError::NotConnected)
  }

  /// The tunnel's counters while it is up or reconnecting, sampled at most
  /// every [`STATISTICS_EVERY`].
  pub(crate) fn statistics(&self) -> Option<TunnelStatistics> {
    let run = {
      let mut slots = self.shared.slots();
      let up = matches!(
        self.shared.state.borrow().state,
        VpnState::Connected { .. } | VpnState::Reconnecting { .. }
      );
      let run = slots.current.as_ref().filter(|_| up)?.current_run()?;
      if let Some((at, sample)) = slots.statistics
        && at.elapsed() < STATISTICS_EVERY
      {
        return sample;
      }
      slots.statistics = Some((Instant::now(), None));
      run
    };
    let sample = run.statistics();
    self.shared.slots().statistics = Some((Instant::now(), sample));
    sample
  }

  /// An attempt is active.
  pub(crate) fn active(&self) -> bool {
    self.shared.slots().current.is_some()
  }

  /// An attempt is active, a logout still runs, or a tunnel that outlived
  /// its attempt still tears down.
  pub(crate) fn busy(&self) -> bool {
    self.shared.slots().current.is_some() || self.shared.pending.load(Ordering::SeqCst) > 0 || self.engine.tunnel_busy()
  }

  /// End the active attempt as the service stops, and wait a bounded time
  /// for its tunnel and logouts.
  pub(crate) async fn shutdown(&self) {
    self.disconnect(DisconnectReason::ExternalRequest).await;
    let deadline = Instant::now() + TEARDOWN_LIMIT;
    while self.busy() && Instant::now() < deadline {
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
  }

  #[cfg(test)]
  pub(crate) fn history(&self) -> Vec<ServiceState> {
    self.shared.history.lock().unwrap().clone()
  }
}

/// Ends the attempt when its runner returns, or with `internal` if the runner
/// panicked.
struct Finish {
  shared: Arc<Shared>,
  attempt: Arc<Attempt>,
  reason: Option<DisconnectReason>,
}

impl Drop for Finish {
  fn drop(&mut self) {
    let reason = self.reason.take().unwrap_or_else(|| DisconnectReason::Failed {
      failure: failure::of(FailureKind::Internal, "the attempt ended unexpectedly", None),
    });
    self.shared.finish(&self.attempt, reason);
  }
}

trait Engine: Send + Sync + 'static {
  fn run(
    self: Arc<Self>,
    attempt: Arc<Attempt>,
    input: AttemptInput,
    extend: mpsc::UnboundedReceiver<()>,
  ) -> BoxFuture<'static, DisconnectReason>;

  fn tunnel_busy(&self) -> bool;
}

struct Engines<A, T> {
  auth: A,
  tunnel: T,
}

impl<A, T> Engine for Engines<A, T>
where
  A: AuthFlow,
  T: Tunnel<A::Session>,
{
  fn run(
    self: Arc<Self>,
    attempt: Arc<Attempt>,
    input: AttemptInput,
    extend: mpsc::UnboundedReceiver<()>,
  ) -> BoxFuture<'static, DisconnectReason> {
    Box::pin(async move { run(&self.auth, &self.tunnel, &attempt, &input, extend).await })
  }

  fn tunnel_busy(&self) -> bool {
    self.tunnel.busy()
  }
}

fn now_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |since| since.as_secs())
}

fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

fn tunnel_failed(detail: &str, server: &str) -> Failure {
  failure::of(FailureKind::TunnelFailed, detail, Some(server))
}

/// How a tunnel ended before it first came up.
enum Early {
  Up(Box<TunnelUp>),
  Cancelled,
  /// Worth the next gateway in automatic mode.
  Failed(Failure),
  Ended(DisconnectReason),
}

async fn run<A, T>(
  auth: &A,
  tunnel: &T,
  attempt: &Attempt,
  input: &AttemptInput,
  extend: mpsc::UnboundedReceiver<()>,
) -> DisconnectReason
where
  A: AuthFlow,
  T: Tunnel<A::Session>,
{
  let signed = tokio::select! {
    biased;
    () = attempt.token.cancelled() => return attempt.ended_by(),
    signed = auth.sign_in(attempt, input) => signed,
  };
  let mut signed = match signed {
    Ok(signed) => signed,
    Err(_) if attempt.token.is_cancelled() => return attempt.ended_by(),
    Err(failure) => return DisconnectReason::Failed { failure },
  };
  let mut skipped = Vec::new();
  loop {
    attempt.keep_issued(signed.issued.take());
    skipped.append(&mut signed.skipped);
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let started = {
      let _gate = attempt.gate.lock().await;
      if attempt.token.is_cancelled() {
        attempt.detach(auth.logout(signed.session));
        return attempt.ended_by();
      }
      attempt.set(VpnState::Connecting {
        portal: attempt.portal.clone(),
        gateway: signed.gateway.clone(),
        trying: signed.trying,
      });
      let started = tunnel.start(attempt, input, &signed, events_tx).await;
      if let Ok(run) = &started {
        attempt.set_run(Arc::clone(run));
      }
      started
    };
    let early = match &started {
      Ok(run) => wait_up(attempt, run, &mut events, &signed.gateway.address).await,
      Err(failure) => Early::Failed(failure.clone()),
    };
    match early {
      Early::Up(up) => {
        let Ok(run) = started else {
          unreachable!("a tunnel came up without starting");
        };
        return connected(auth, attempt, input, signed, skipped, run, events, *up, extend).await;
      }
      Early::Cancelled => {
        attempt.detach(auth.logout(signed.session));
        return attempt.ended_by();
      }
      Early::Ended(reason) => {
        attempt.detach(auth.logout(signed.session));
        return reason;
      }
      Early::Failed(failure) => {
        attempt.clear_run();
        let failed = signed.gateway.clone();
        let next = tokio::select! {
          biased;
          () = attempt.token.cancelled() => return attempt.ended_by(),
          next = auth.fall_back(attempt, input, signed, failure) => next,
        };
        signed = match next {
          Ok(next) => next,
          Err(_) if attempt.token.is_cancelled() => return attempt.ended_by(),
          Err(failure) => return DisconnectReason::Failed { failure },
        };
        skipped.push(SkippedGateway {
          gateway: failed,
          reason: SkipReason::TunnelFailed,
        });
      }
    }
  }
}

async fn wait_up(
  attempt: &Attempt,
  run: &Arc<dyn TunnelRun>,
  events: &mut mpsc::UnboundedReceiver<TunnelEvent>,
  server: &str,
) -> Early {
  loop {
    tokio::select! {
      biased;
      () = attempt.token.cancelled() => {
        attempt.stop(run, true).await;
        return Early::Cancelled;
      }
      event = events.recv() => match event {
        Some(TunnelEvent::Up(up)) => return Early::Up(up),
        Some(TunnelEvent::Reconnecting { .. }) => {}
        Some(TunnelEvent::Ended(TunnelEnd::Failed(failure))) => return Early::Failed(failure),
        Some(TunnelEvent::Ended(TunnelEnd::Dropped { failure, .. })) => {
          return Early::Failed(failure.unwrap_or_else(|| tunnel_failed("the tunnel ended before it came up", server)));
        }
        Some(TunnelEvent::Ended(TunnelEnd::SessionEnded { message })) => {
          return Early::Ended(DisconnectReason::SessionEnded { message });
        }
        Some(TunnelEvent::Ended(TunnelEnd::SmartCardRemoved)) => {
          return Early::Ended(DisconnectReason::SmartCardRemoved);
        }
        None => return Early::Failed(tunnel_failed("the tunnel ended without a reason", server)),
      },
    }
  }
}

/// The attempt from its first `Connected` on. The session now belongs to
/// openconnect, which logs it out, so it is never logged out here.
#[allow(clippy::too_many_arguments)]
async fn connected<A>(
  auth: &A,
  attempt: &Attempt,
  input: &AttemptInput,
  signed: Signed<A::Session>,
  skipped: Vec<SkippedGateway>,
  run: Arc<dyn TunnelRun>,
  mut events: mpsc::UnboundedReceiver<TunnelEvent>,
  up: TunnelUp,
  mut extend: mpsc::UnboundedReceiver<()>,
) -> DisconnectReason
where
  A: AuthFlow,
{
  let Signed {
    session,
    gateway,
    gateways,
    sign_in,
    ..
  } = signed;
  let issued = attempt.shared.slots().issued.is_some();
  let mut shown = Shown {
    info: ConnectedInfo {
      portal: attempt.portal.clone(),
      gateway,
      gateways,
      established_at: now_ms(),
      session: None,
      tunnel: up.tunnel,
      transport: up.transport,
      skipped,
      sign_in: if issued { SignInUse::Issued } else { sign_in },
    },
    session: auth.up(&session, up.session),
    extension: Extension::None,
  };
  attempt.set(shown.connected());
  let mut extending: Option<BoxFuture<'_, Result<SessionInfo, Failure>>> = None;
  let mut reconnecting = false;
  // The warning time of the last extension the runner started on its own.
  let mut auto_extended: Option<u64> = None;
  loop {
    let due = shown
      .session
      .as_ref()
      .and_then(|session| auth.auto_extend_at(input, session))
      .filter(|at| auto_extended.is_none_or(|done| *at > done));
    let wait = Duration::from_secs(due.unwrap_or_default().saturating_sub(now_secs()));
    tokio::select! {
      biased;
      () = attempt.token.cancelled() => {
        attempt.stop(&run, false).await;
        return attempt.ended_by();
      }
      event = events.recv() => match event {
        Some(TunnelEvent::Up(up)) => {
          reconnecting = false;
          shown.info.tunnel = up.tunnel;
          shown.info.transport = up.transport;
          shown.session = auth.up(&session, up.session).or(shown.session.take());
          attempt.set(shown.connected());
        }
        Some(TunnelEvent::Reconnecting { retry, gives_up_at }) => {
          reconnecting = true;
          attempt.set(VpnState::Reconnecting {
            info: Box::new(shown.info()),
            retry,
            gives_up_at,
          });
        }
        Some(TunnelEvent::Ended(end)) => {
          return match end {
            TunnelEnd::Failed(failure) => DisconnectReason::Dropped { retries: 0, failure: Some(failure) },
            TunnelEnd::Dropped { retries, failure } => DisconnectReason::Dropped { retries, failure },
            TunnelEnd::SessionEnded { message } => DisconnectReason::SessionEnded { message },
            TunnelEnd::SmartCardRemoved => DisconnectReason::SmartCardRemoved,
          };
        }
        None => return DisconnectReason::Dropped { retries: 0, failure: None },
      },
      Some(()) = extend.recv(), if extending.is_none() => {
        shown.extension = Extension::InProgress;
        attempt.set(shown.connected());
        extending = Some(auth.extend(attempt, input, &session));
      }
      () = tokio::time::sleep(wait), if due.is_some() && !reconnecting && extending.is_none() => {
        auto_extended = due;
        if !attempt.extending.swap(true, Ordering::SeqCst) {
          let _ = attempt.extend.send(());
        }
      }
      extended = async { extending.as_mut().expect("checked by the guard").await }, if extending.is_some() => {
        extending = None;
        attempt.extending.store(false, Ordering::SeqCst);
        let at = now_secs();
        shown.extension = match extended {
          Ok(session) => {
            shown.session = Some(session);
            Extension::Extended { at }
          }
          Err(failure) => Extension::Failed { at, failure },
        };
        attempt.set(shown.connected());
      }
    }
  }
}

/// What `Connected` shows: the session as the tunnel reported it, with the
/// state of the last extension.
struct Shown {
  info: ConnectedInfo,
  session: Option<SessionInfo>,
  extension: Extension,
}

impl Shown {
  fn info(&self) -> ConnectedInfo {
    let mut info = self.info.clone();
    info.session = self.session.clone().map(|mut session| {
      session.extension = self.extension.clone();
      session
    });
    info
  }

  fn connected(&self) -> VpnState {
    VpnState::Connected {
      info: Box::new(self.info()),
    }
  }
}

#[cfg(test)]
pub(crate) mod fake {
  //! An [`AuthFlow`] and a [`Tunnel`] a test drives step by step.

  use std::collections::HashSet;

  use gp_protocol::{
    ClientCertificate, ClientOs, ClientProfile, GatewayMode, IpPreference, SsoMode, Target, TunnelOptions,
  };
  use tokio::sync::Mutex as AsyncMutex;

  use super::*;

  pub(crate) const SAML_SENTINEL: &str = "SAMLRequest-SENTINEL-0451";
  pub(crate) const SECRET_SENTINELS: &[&str] = &["cookie-ABCDEF", "hunter2-pw", "S3cr3t-PIN-4711"];

  /// What the fake sign-in does next.
  #[derive(Debug, Clone)]
  pub(crate) enum Step {
    Progress(AuthStep),
    Mfa(String),
    Gateway,
    /// A gateway choice: the preferred address and the offer.
    Choose(String, Vec<Gateway>),
    AuthRequired,
    Succeed,
    /// Signed in to a gateway of an offer.
    SignedIn(Gateway, Vec<Gateway>),
    Fail(FailureKind),
  }

  #[derive(Default)]
  pub(crate) struct Log {
    pub issued: Vec<u64>,
    pub logged_out: Vec<u64>,
    pub dropped: Vec<u64>,
    /// `(attempt, cancelled when started)` of every tunnel start.
    pub starts: Vec<(u64, bool)>,
    pub stops: Vec<u64>,
    pub answers: Vec<String>,
    pub extensions: u32,
    /// What each sign-in started from.
    pub inputs: Vec<Received>,
  }

  /// The caller of an attempt and what the 1.6.1 engine would run it as.
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub(crate) struct Received {
    pub caller: u32,
    /// The uid the checks bound the request to.
    pub vetted_uid: Option<u32>,
    /// The CSD uid in the request the tunnel gets.
    pub csd_uid: Option<u32>,
    pub ignore_tls_errors: Option<bool>,
  }

  impl Received {
    fn of(input: &AttemptInput) -> Self {
      match (&input.legacy, &input.request) {
        (Some(LegacyInput::Cookie(request, vetted)), _) => Self {
          caller: input.caller.uid,
          vetted_uid: Some(vetted.uid),
          csd_uid: Some(request.args().csd_uid()),
          ignore_tls_errors: Some(vetted.ignore_tls_errors),
        },
        (None, Request::SignIn(request)) => Self {
          caller: input.caller.uid,
          vetted_uid: None,
          csd_uid: None,
          ignore_tls_errors: Some(request.target.ignore_tls_errors),
        },
        (None, Request::GatewayCookie { .. }) => Self {
          caller: input.caller.uid,
          vetted_uid: None,
          csd_uid: None,
          ignore_tls_errors: None,
        },
      }
    }
  }

  pub(crate) type SharedLog = Arc<Mutex<Log>>;

  pub(crate) struct FakeSession {
    pub id: u64,
    log: SharedLog,
    ended: bool,
  }

  impl Drop for FakeSession {
    fn drop(&mut self) {
      if !self.ended {
        self.log.lock().unwrap().dropped.push(self.id);
      }
    }
  }

  pub(crate) fn gateway(n: u64) -> Gateway {
    Gateway {
      name: format!("GW {n}"),
      address: format!("gw{n}.example.com"),
    }
  }

  pub(crate) struct FakeAuth {
    steps: AsyncMutex<mpsc::UnboundedReceiver<Step>>,
    sessions: AtomicU64,
    log: SharedLog,
    /// The portal cookies a successful sign-in issues.
    pub remember: bool,
  }

  /// Sends the next steps of the fake sign-in.
  pub(crate) type Steps = mpsc::UnboundedSender<Step>;

  impl FakeAuth {
    pub(crate) fn new(log: SharedLog) -> (Self, Steps) {
      let (steps, rx) = mpsc::unbounded_channel();
      let auth = Self {
        steps: AsyncMutex::new(rx),
        sessions: AtomicU64::new(0),
        log,
        remember: false,
      };
      (auth, steps)
    }

    fn issue(&self) -> Signed<FakeSession> {
      let id = self.sessions.fetch_add(1, Ordering::SeqCst) + 1;
      self.log.lock().unwrap().issued.push(id);
      Signed {
        session: FakeSession {
          id,
          log: Arc::clone(&self.log),
          ended: false,
        },
        gateway: gateway(id),
        gateways: vec![gateway(id), gateway(id + 1000)],
        trying: None,
        skipped: Vec::new(),
        sign_in: SignInUse::Interactive,
        issued: self.remember.then(|| SavedSignIn {
          server: "vpn.example.com".to_string(),
          username: "alice".to_string(),
          host_id: "host".to_string(),
          last_gateway: gateway(id),
          user_auth_cookie: Secret::new(SECRET_SENTINELS[0]),
          prelogon_user_auth_cookie: None,
        }),
      }
    }

    async fn script(&self, attempt: &Attempt) -> Result<Signed<FakeSession>, Failure> {
      let mut steps = self.steps.lock().await;
      loop {
        let Some(step) = steps.recv().await else {
          return Err(failure::of(FailureKind::Internal, "no more steps", None));
        };
        match step {
          Step::Progress(step) => attempt.authenticating(step, Some(gateway(0)), None),
          Step::Mfa(message) => {
            if let Ok(response) = attempt.ask_mfa(None, message).await {
              self
                .log
                .lock()
                .unwrap()
                .answers
                .push(format!("mfa:{}", response.expose()));
            }
          }
          Step::Gateway | Step::Choose(..) => {
            let (preferred, offered) = match step {
              Step::Choose(preferred, offered) => (preferred, offered),
              _ => (gateway(1).address, vec![gateway(1), gateway(2)]),
            };
            match attempt.ask_gateway(preferred, offered).await {
              Ok(GatewayChoice::Address(address)) => self.log.lock().unwrap().answers.push(format!("gw:{address}")),
              Ok(GatewayChoice::Auto) => self.log.lock().unwrap().answers.push("gw:auto".to_string()),
              Err(_) => {}
            }
          }
          Step::AuthRequired => {
            let prompt = AuthPrompt::Saml {
              saml_request: SAML_SENTINEL.to_string(),
              saml_method: gp_protocol::SamlMethod::Post,
              supports_browser: true,
            };
            match attempt.ask_auth(gateway(1), prompt, false).await {
              Ok(_) => self.log.lock().unwrap().answers.push("auth".to_string()),
              Err(Unanswered::NotForV5) => {
                return Err(failure::of(FailureKind::GatewayRejected, "v5", None));
              }
              Err(Unanswered::Cancelled) => {}
            }
          }
          Step::Succeed => return Ok(self.issue()),
          Step::SignedIn(at, offered) => {
            let mut signed = self.issue();
            signed.gateway = at;
            signed.gateways = offered;
            return Ok(signed);
          }
          Step::Fail(kind) => return Err(failure::of(kind, "scripted", Some("vpn.example.com"))),
        }
      }
    }
  }

  impl AuthFlow for FakeAuth {
    type Session = FakeSession;

    fn sign_in<'a>(
      &'a self,
      attempt: &'a Attempt,
      input: &'a AttemptInput,
    ) -> BoxFuture<'a, Result<Signed<FakeSession>, Failure>> {
      self.log.lock().unwrap().inputs.push(Received::of(input));
      Box::pin(self.script(attempt))
    }

    fn logout(&self, mut session: FakeSession) -> BoxFuture<'static, ()> {
      session.ended = true;
      self.log.lock().unwrap().logged_out.push(session.id);
      Box::pin(async {})
    }

    fn extend<'a>(
      &'a self,
      _attempt: &'a Attempt,
      _input: &'a AttemptInput,
      _session: &'a FakeSession,
    ) -> BoxFuture<'a, Result<SessionInfo, Failure>> {
      self.log.lock().unwrap().extensions += 1;
      Box::pin(async { Ok(session(7_200)) })
    }
  }

  /// The expiry of every [`up`]: fixed, so that two `up` events built in
  /// different seconds still carry the same session.
  const UP_EXPIRES_AT: u64 = 4_102_444_800;

  pub(crate) fn session(expires_in: u64) -> SessionInfo {
    SessionInfo {
      expires_at: Some(now_secs() + expires_in),
      lifetime_warning: None,
      inactivity_warning: None,
      admin_logout_message: None,
      can_extend: true,
      extension: Extension::None,
    }
  }

  /// The events of the tunnel that runs now.
  pub(crate) type Events = Arc<Mutex<Option<mpsc::UnboundedSender<TunnelEvent>>>>;

  pub(crate) struct FakeTunnel {
    pub events: Events,
    log: SharedLog,
    pub refuse: Arc<AtomicBool>,
    /// How long a stop takes.
    pub stop_delay: Arc<Mutex<Duration>>,
    /// A tunnel still tearing down after its attempt ended.
    pub lingering: Arc<AtomicBool>,
  }

  impl FakeTunnel {
    pub(crate) fn new(log: SharedLog) -> Self {
      Self {
        events: Arc::default(),
        log,
        refuse: Arc::default(),
        stop_delay: Arc::default(),
        lingering: Arc::default(),
      }
    }
  }

  struct FakeRun {
    attempt: u64,
    log: SharedLog,
    events: Events,
    stop_delay: Duration,
  }

  impl TunnelRun for FakeRun {
    fn stop(&self) -> BoxFuture<'static, ()> {
      self.log.lock().unwrap().stops.push(self.attempt);
      self.events.lock().unwrap().take();
      Box::pin(tokio::time::sleep(self.stop_delay))
    }

    fn statistics(&self) -> Option<TunnelStatistics> {
      Some(TunnelStatistics {
        rx_bytes: 1,
        tx_bytes: 2,
        rx_packets: 3,
        tx_packets: 4,
        age_ms: 5,
      })
    }
  }

  impl<S: Send + Sync + 'static> Tunnel<S> for FakeTunnel {
    fn start<'a>(
      &'a self,
      attempt: &'a Attempt,
      _input: &'a AttemptInput,
      _signed: &'a Signed<S>,
      events: mpsc::UnboundedSender<TunnelEvent>,
    ) -> BoxFuture<'a, Result<Arc<dyn TunnelRun>, Failure>> {
      self
        .log
        .lock()
        .unwrap()
        .starts
        .push((attempt.id(), attempt.token().is_cancelled()));
      if self.refuse.load(Ordering::SeqCst) {
        return Box::pin(async { Err(failure::of(FailureKind::TunnelFailed, "refused", None)) });
      }
      *self.events.lock().unwrap() = Some(events);
      let run: Arc<dyn TunnelRun> = Arc::new(FakeRun {
        attempt: attempt.id(),
        log: Arc::clone(&self.log),
        events: Arc::clone(&self.events),
        stop_delay: *self.stop_delay.lock().unwrap(),
      });
      Box::pin(async move { Ok(run) })
    }

    fn busy(&self) -> bool {
      self.lingering.load(Ordering::SeqCst)
    }
  }

  pub(crate) fn up(interface: &str) -> TunnelEvent {
    TunnelEvent::Up(Box::new(TunnelUp {
      tunnel: TunnelConfiguration {
        interface: interface.to_string(),
        ipv4: None,
        ipv6: None,
        gateway_ip: "192.0.2.1".to_string(),
        dns: vec![],
        search_domains: vec![],
        split_dns: vec![],
        included_routes: vec![],
        excluded_routes: vec![],
        mtu: 1400,
        truncated: false,
      },
      transport: TunnelTransport::Esp,
      session: Some(SessionInfo {
        expires_at: Some(UP_EXPIRES_AT),
        ..session(0)
      }),
    }))
  }

  /// A v6 sign-in request whose every secret is a sentinel.
  pub(crate) fn request() -> ConnectAuthRequest {
    ConnectAuthRequest {
      target: Target {
        server: "vpn.example.com".to_string(),
        as_gateway: false,
        client_certificate: Some(ClientCertificate::Pkcs11 {
          uri: "pkcs11:id=%01".to_string(),
          pin: Some(Secret::new(SECRET_SENTINELS[2])),
        }),
        ignore_tls_errors: false,
        profile: ClientProfile {
          os: ClientOs::Linux,
          os_version: None,
          user_agent: None,
          client_version: None,
        },
        sso: SsoMode::Embedded,
      },
      credential: AuthCredential::Password {
        username: "alice".to_string(),
        password: Secret::new(SECRET_SENTINELS[1]),
      },
      gateway: GatewayMode::Ask,
      remember_sign_in: false,
      tunnel: TunnelOptions {
        mtu: 0,
        reconnect_timeout_secs: 0,
        force_dpd_secs: 0,
        disable_ipv6: false,
        no_dtls: false,
        no_xmlpost: false,
        local_hostname: None,
        vpnc_script: None,
        dns_domains: vec![],
        hip: false,
        gateway_ip: IpPreference::Auto,
        auto_extend_session: false,
      },
    }
  }

  pub(crate) fn input(v5: bool) -> AttemptInput {
    AttemptInput {
      request: Request::SignIn(Box::new(request())),
      flags: AttemptFlags { v5 },
      caller: Caller { uid: 4242 },
      legacy: None,
    }
  }

  /// A machine on the fakes, the handles a test drives it with, and its log.
  pub(crate) struct Rig {
    pub machine: Machine,
    pub steps: Steps,
    pub events: Events,
    pub refuse: Arc<AtomicBool>,
    pub stop_delay: Arc<Mutex<Duration>>,
    pub lingering: Arc<AtomicBool>,
    pub log: SharedLog,
  }

  pub(crate) fn rig(remember: bool) -> Rig {
    let log = SharedLog::default();
    let (mut auth, steps) = FakeAuth::new(Arc::clone(&log));
    auth.remember = remember;
    let tunnel = FakeTunnel::new(Arc::clone(&log));
    let events = Arc::clone(&tunnel.events);
    let refuse = Arc::clone(&tunnel.refuse);
    let stop_delay = Arc::clone(&tunnel.stop_delay);
    let lingering = Arc::clone(&tunnel.lingering);
    Rig {
      machine: Machine::new(auth, tunnel),
      steps,
      events,
      refuse,
      stop_delay,
      lingering,
      log,
    }
  }

  impl Rig {
    pub(crate) fn step(&self, step: Step) {
      let _ = self.steps.send(step);
    }

    pub(crate) fn tunnel(&self, event: TunnelEvent) -> bool {
      self
        .events
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|events| events.send(event).is_ok())
    }

    pub(crate) fn kind(&self) -> String {
      kind(&self.machine.current().state)
    }

    pub(crate) fn prompt_id(&self) -> Option<u64> {
      prompt_id(&self.machine.current().state)
    }

    /// The ids of every session neither logged out nor dropped yet.
    pub(crate) fn open_sessions(&self) -> HashSet<u64> {
      let log = self.log.lock().unwrap();
      let ended: HashSet<u64> = log.logged_out.iter().chain(&log.dropped).copied().collect();
      log.issued.iter().copied().filter(|id| !ended.contains(id)).collect()
    }
  }

  pub(crate) fn kind(state: &VpnState) -> String {
    serde_json::to_value(state).unwrap()["kind"]
      .as_str()
      .unwrap()
      .to_string()
  }

  pub(crate) fn prompt_id(state: &VpnState) -> Option<u64> {
    match state {
      VpnState::MfaChallenge { prompt_id, .. }
      | VpnState::GatewaySelect { prompt_id, .. }
      | VpnState::AuthRequired { prompt_id, .. } => Some(*prompt_id),
      _ => None,
    }
  }

  /// Let the spawned tasks run until nothing moves.
  pub(crate) async fn settle() {
    for _ in 0..50 {
      tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(2)).await;
    for _ in 0..50 {
      tokio::task::yield_now().await;
    }
  }
}

#[cfg(test)]
mod tests {
  use std::collections::{HashMap, HashSet};

  use super::fake::*;
  use super::*;

  fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
      .enable_all()
      .build()
      .unwrap()
  }

  fn kinds(machine: &Machine) -> Vec<String> {
    machine.history().iter().map(|state| kind(&state.state)).collect()
  }

  #[test]
  fn a_sign_in_runs_from_authenticating_to_connected_and_back() {
    runtime().block_on(async {
      let rig = rig(false);
      assert_eq!(rig.machine.begin(input(false)), Ok(1));
      rig.step(Step::Progress(AuthStep::PortalConfig));
      rig.step(Step::Mfa("Enter the code".into()));
      settle().await;
      let id = rig.prompt_id().unwrap();
      rig
        .machine
        .answer(
          id,
          PromptAnswer::Mfa {
            response: Secret::new(""),
          },
        )
        .unwrap();
      rig.step(Step::Gateway);
      settle().await;
      let id = rig.prompt_id().unwrap();
      rig
        .machine
        .answer(
          id,
          PromptAnswer::Gateway {
            address: gateway(2).address,
          },
        )
        .unwrap();
      rig.step(Step::Succeed);
      settle().await;
      assert_eq!(rig.kind(), "connecting");
      assert!(rig.tunnel(up("tun0")));
      settle().await;
      assert_eq!(rig.kind(), "connected");
      assert!(rig.machine.statistics().is_some());

      assert!(rig.machine.disconnect(DisconnectReason::User).await);
      settle().await;
      assert_eq!(
        rig.machine.current().state,
        VpnState::Disconnected {
          reason: DisconnectReason::User
        }
      );
      assert_eq!(
        kinds(&rig.machine),
        [
          "authenticating",
          "authenticating",
          "mfaChallenge",
          "authenticating",
          "gatewaySelect",
          "authenticating",
          "connecting",
          "connected",
          "disconnecting",
          "disconnected"
        ]
      );
      let log = rig.log.lock().unwrap();
      assert_eq!(log.answers, ["mfa:", "gw:gw2.example.com"]);
      assert_eq!(log.stops, [1]);
      assert!(log.logged_out.is_empty(), "a handed session was logged out");
      drop(log);
      assert!(!rig.machine.busy());
      assert_eq!(rig.machine.statistics(), None);
    });
  }

  #[test]
  fn a_second_connect_auth_is_busy_until_the_first_ends() {
    runtime().block_on(async {
      let rig = rig(false);
      assert_eq!(rig.machine.begin(input(false)), Ok(1));
      assert_eq!(rig.machine.begin(input(false)), Err(Busy));
      rig.step(Step::Fail(FailureKind::PortalRejected));
      settle().await;
      let state = rig.machine.current();
      assert_eq!(state.attempt, 1);
      assert!(matches!(
        state.state,
        VpnState::Disconnected {
          reason: DisconnectReason::Failed { ref failure }
        } if failure.kind == FailureKind::PortalRejected
      ));
      assert_eq!(rig.machine.begin(input(false)), Ok(2));
    });
  }

  /// R1: a disconnect during the sign-in, at a prompt or back in
  /// `Authenticating` after one was answered, ends it at once through
  /// `Disconnecting{cancelling}`, with no tunnel.
  #[test]
  fn r1_a_disconnect_during_the_sign_in_ends_it_as_user() {
    runtime().block_on(async {
      for answered in [false, true] {
        let rig = rig(false);
        rig.machine.begin(input(false)).unwrap();
        rig.step(Step::Mfa("code".into()));
        settle().await;
        assert_eq!(rig.kind(), "mfaChallenge");
        let id = rig.prompt_id().unwrap();
        if answered {
          let code = PromptAnswer::Mfa {
            response: Secret::new("1"),
          };
          rig.machine.answer(id, code).unwrap();
          rig.step(Step::Progress(AuthStep::GatewayLogin));
          settle().await;
          assert_eq!(rig.log.lock().unwrap().answers, ["mfa:1"]);
          assert!(matches!(
            rig.machine.current().state,
            VpnState::Authenticating {
              step: AuthStep::GatewayLogin,
              ..
            }
          ));
        }
        let started = Instant::now();
        assert!(rig.machine.disconnect(DisconnectReason::User).await);
        assert_eq!(
          rig.machine.current().state,
          VpnState::Disconnecting { cancelling: true },
          "answered {answered}"
        );
        settle().await;
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
          rig.machine.current().state,
          VpnState::Disconnected {
            reason: DisconnectReason::User
          }
        );
        let kinds = kinds(&rig.machine);
        assert_eq!(kinds[kinds.len() - 2..], ["disconnecting", "disconnected"]);
        assert_eq!(
          rig.machine.answer(
            id,
            PromptAnswer::Mfa {
              response: Secret::new("1")
            }
          ),
          Err(AnswerError::Stale)
        );
        rig.step(Step::Succeed);
        settle().await;
        assert!(
          rig.log.lock().unwrap().starts.is_empty(),
          "a tunnel started after the cancel"
        );
      }
    });
  }

  /// R1: a disconnect between the gateway login and the tunnel logs the
  /// issued session out, and one while connecting stops the tunnel first.
  #[test]
  fn r1_an_issued_session_never_outlives_a_cancelled_attempt() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      assert_eq!(rig.kind(), "connecting");
      rig.machine.disconnect(DisconnectReason::ExternalRequest).await;
      settle().await;
      assert_eq!(
        rig.machine.current().state,
        VpnState::Disconnected {
          reason: DisconnectReason::ExternalRequest
        }
      );
      assert!(kinds(&rig.machine).contains(&"disconnecting".to_string()));
      let history = rig.machine.history();
      assert!(
        history
          .iter()
          .any(|state| state.state == VpnState::Disconnecting { cancelling: true })
      );
      let log = rig.log.lock().unwrap();
      assert_eq!(log.stops, [1]);
      assert_eq!(log.logged_out, [1]);
    });
  }

  /// R4: an answer names its prompt; a stale or second one is refused.
  #[test]
  fn r4_stale_and_double_answers_are_refused() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Mfa("first".into()));
      settle().await;
      let first = rig.prompt_id().unwrap();
      let code = |code: &str| PromptAnswer::Mfa {
        response: Secret::new(code),
      };
      assert_eq!(rig.machine.answer(first + 1, code("1")), Err(AnswerError::Stale));
      assert_eq!(
        rig.machine.answer(first, PromptAnswer::GatewayAuto),
        Err(AnswerError::Invalid)
      );
      assert_eq!(rig.machine.answer(first, code("1")), Ok(()));
      assert_eq!(rig.machine.answer(first, code("2")), Err(AnswerError::Stale));
      rig.step(Step::Mfa("second".into()));
      settle().await;
      let second = rig.prompt_id().unwrap();
      assert_ne!(first, second, "a further challenge has a new prompt id");
      assert_eq!(rig.machine.answer(first, code("3")), Err(AnswerError::Stale));
      assert_eq!(rig.machine.answer(second, code("4")), Ok(()));
      settle().await;
      assert_eq!(rig.log.lock().unwrap().answers, ["mfa:1", "mfa:4"]);
    });
  }

  #[test]
  fn a_gateway_answer_must_name_an_offered_gateway() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Gateway);
      settle().await;
      let id = rig.prompt_id().unwrap();
      let unknown = PromptAnswer::Gateway {
        address: "evil.example.com".into(),
      };
      assert_eq!(rig.machine.answer(id, unknown), Err(AnswerError::Invalid));
      assert_eq!(
        rig.machine.answer_v5(V5Answer::Gateway("evil.example.com".into())),
        Err(AnswerError::Invalid)
      );
      assert_eq!(rig.machine.answer_v5(V5Answer::Mfa("123".into())), Ok(()), "ignored");
      assert_eq!(rig.kind(), "gatewaySelect");
      assert_eq!(rig.machine.answer_v5(V5Answer::Gateway(gateway(1).address)), Ok(()));
      settle().await;
      assert_eq!(rig.log.lock().unwrap().answers, ["gw:gw1.example.com"]);
    });
  }

  #[test]
  fn prompt_details_are_unicast_only_and_readable_while_current() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::AuthRequired);
      settle().await;
      let state = rig.machine.current();
      assert_eq!(kind(&state.state), "authRequired");
      let json = serde_json::to_string(&state).unwrap();
      assert!(!json.contains(SAML_SENTINEL), "{json}");
      let id = rig.prompt_id().unwrap();
      for _ in 0..2 {
        let details = rig.machine.prompt_details(id).unwrap();
        assert!(matches!(details, AuthPrompt::Saml { ref saml_request, .. } if saml_request == SAML_SENTINEL));
      }
      assert_eq!(rig.machine.prompt_details(id + 1), Err(AnswerError::Stale));
      let saved = PromptAnswer::Credential {
        credential: AuthCredential::SavedSignIn {
          sign_in: SavedSignIn {
            server: String::new(),
            username: String::new(),
            host_id: String::new(),
            last_gateway: gateway(1),
            user_auth_cookie: Secret::default(),
            prelogon_user_auth_cookie: None,
          },
        },
      };
      assert_eq!(rig.machine.answer(id, saved), Err(AnswerError::Invalid));
      assert_eq!(rig.machine.answer(id, PromptAnswer::RefreshPrelogin), Ok(()));
      settle().await;
      assert_eq!(rig.machine.prompt_details(id), Err(AnswerError::Stale));
    });
  }

  #[test]
  fn a_v5_attempt_never_asks_auth_required() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(true)).unwrap();
      rig.step(Step::AuthRequired);
      settle().await;
      assert!(!kinds(&rig.machine).contains(&"authRequired".to_string()));
      assert_eq!(rig.kind(), "disconnected");
    });
  }

  /// R16: `ExtendSession` only while connected and allowed, and once at a time.
  #[test]
  fn r16_extend_session_while_reconnecting_or_twice() {
    runtime().block_on(async {
      let rig = rig(false);
      assert_eq!(rig.machine.extend(), Err(ExtendError::NotConnected));
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      assert_eq!(rig.machine.extend(), Err(ExtendError::NotConnected));
      rig.tunnel(up("tun0"));
      settle().await;
      assert_eq!(rig.machine.extend(), Ok(()));
      assert_eq!(rig.machine.extend(), Err(ExtendError::Busy));
      settle().await;
      let VpnState::Connected { info } = rig.machine.current().state else {
        panic!("not connected");
      };
      assert!(matches!(info.session.unwrap().extension, Extension::Extended { .. }));
      assert!(kinds(&rig.machine).iter().filter(|kind| *kind == "connected").count() >= 3);
      rig.tunnel(TunnelEvent::Reconnecting {
        retry: 1,
        gives_up_at: 9,
      });
      settle().await;
      assert_eq!(rig.machine.extend(), Err(ExtendError::NotConnected));
      assert_eq!(rig.log.lock().unwrap().extensions, 1);
    });
  }

  #[test]
  fn extend_session_needs_the_portals_permission() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      let TunnelEvent::Up(mut up) = up("tun0") else {
        unreachable!()
      };
      up.session.as_mut().unwrap().can_extend = false;
      rig.tunnel(TunnelEvent::Up(up));
      settle().await;
      assert_eq!(rig.machine.extend(), Err(ExtendError::NotAllowed));
    });
  }

  fn up_with(session: SessionInfo) -> TunnelEvent {
    let TunnelEvent::Up(mut up) = up("tun0") else {
      unreachable!()
    };
    up.session = Some(session);
    TunnelEvent::Up(up)
  }

  fn auto_extending(auto: bool) -> AttemptInput {
    let mut input = input(false);
    let Request::SignIn(request) = &mut input.request else {
      unreachable!()
    };
    request.tunnel.auto_extend_session = auto;
    input
  }

  /// 3.7 and R16: at the warning time, 10 minutes before the expiry when the
  /// portal names none, the runner extends the session once, and only while
  /// the tunnel is up.
  #[test]
  fn r16_the_session_is_extended_at_its_warning_time_once_connected() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(auto_extending(true)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      let soon = session(u64::from(DEFAULT_WARNING_SECS) + 2);
      rig.tunnel(up_with(soon.clone()));
      settle().await;
      assert_eq!(rig.log.lock().unwrap().extensions, 0, "extended before the warning time");
      rig.tunnel(TunnelEvent::Reconnecting {
        retry: 1,
        gives_up_at: 600,
      });
      tokio::time::sleep(Duration::from_secs(3)).await;
      assert_eq!(rig.log.lock().unwrap().extensions, 0, "extended while reconnecting");
      assert_eq!(rig.machine.extend(), Err(ExtendError::NotConnected));

      rig.tunnel(up_with(soon));
      settle().await;
      assert_eq!(rig.log.lock().unwrap().extensions, 1);
      let VpnState::Connected { info } = rig.machine.current().state else {
        panic!("not connected");
      };
      assert!(matches!(info.session.unwrap().extension, Extension::Extended { .. }));
      assert!(rig.machine.history().iter().any(|state| matches!(
        &state.state,
        VpnState::Connected { info } if info.session.as_ref().is_some_and(|session| session.extension == Extension::InProgress)
      )));
      settle().await;
      assert_eq!(rig.log.lock().unwrap().extensions, 1, "extended again");
    });
  }

  #[test]
  fn the_session_is_extended_on_its_own_only_when_asked_and_allowed() {
    runtime().block_on(async {
      for (auto, can_extend, extended) in [(true, true, 1), (false, true, 0), (true, false, 0)] {
        let rig = rig(false);
        rig.machine.begin(auto_extending(auto)).unwrap();
        rig.step(Step::Succeed);
        settle().await;
        let mut due = session(30);
        due.lifetime_warning = Some(gp_protocol::SessionWarning {
          prior_secs: 60,
          message: String::new(),
        });
        due.can_extend = can_extend;
        rig.tunnel(up_with(due));
        settle().await;
        assert_eq!(
          rig.log.lock().unwrap().extensions,
          extended,
          "autoExtendSession {auto}, canExtend {can_extend}"
        );
      }
    });
  }

  /// A tunnel whose teardown outlives its attempt keeps the machine busy
  /// until it ends.
  #[test]
  fn a_tunnel_still_tearing_down_keeps_the_machine_busy() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      rig.tunnel(up("tun0"));
      settle().await;
      rig.lingering.store(true, Ordering::SeqCst);
      rig.machine.disconnect(DisconnectReason::User).await;
      settle().await;
      assert_eq!(rig.kind(), "disconnected");
      assert!(!rig.machine.active());
      assert!(rig.machine.busy());
      rig.lingering.store(false, Ordering::SeqCst);
      assert!(!rig.machine.busy());
    });
  }

  /// R17: the gateway ending the session ends the attempt without retries,
  /// and a spent budget is `dropped`.
  #[test]
  fn r17_tunnel_ends_map_to_their_reasons() {
    runtime().block_on(async {
      let ends = [
        (
          TunnelEnd::SessionEnded {
            message: Some("bye".into()),
          },
          DisconnectReason::SessionEnded {
            message: Some("bye".into()),
          },
        ),
        (
          TunnelEnd::Dropped {
            retries: 12,
            failure: None,
          },
          DisconnectReason::Dropped {
            retries: 12,
            failure: None,
          },
        ),
        (TunnelEnd::SmartCardRemoved, DisconnectReason::SmartCardRemoved),
      ];
      for (end, reason) in ends {
        let rig = rig(false);
        rig.machine.begin(input(false)).unwrap();
        rig.step(Step::Succeed);
        settle().await;
        rig.tunnel(up("tun0"));
        rig.tunnel(TunnelEvent::Reconnecting {
          retry: 1,
          gives_up_at: 600,
        });
        rig.tunnel(TunnelEvent::Ended(end));
        settle().await;
        assert_eq!(rig.machine.current().state, VpnState::Disconnected { reason });
        assert!(rig.log.lock().unwrap().logged_out.is_empty());
      }
    });
  }

  #[test]
  fn a_tunnel_that_fails_before_it_comes_up_fails_the_attempt_and_logs_out() {
    runtime().block_on(async {
      for refused in [false, true] {
        let rig = rig(false);
        rig.refuse.store(refused, Ordering::SeqCst);
        rig.machine.begin(input(false)).unwrap();
        rig.step(Step::Succeed);
        settle().await;
        rig.tunnel(TunnelEvent::Ended(TunnelEnd::Failed(failure::of(
          FailureKind::TunnelFailed,
          "exit 1",
          None,
        ))));
        settle().await;
        let reason = match rig.machine.current().state {
          VpnState::Disconnected { reason } => reason,
          state => panic!("{state:?}"),
        };
        assert!(
          matches!(reason, DisconnectReason::Failed { ref failure } if failure.kind == FailureKind::TunnelFailed)
        );
        assert_eq!(rig.log.lock().unwrap().logged_out, [1]);
      }
    });
  }

  /// R19: the issued sign-in is takeable once, after a drop too, until the
  /// next `ConnectAuth`.
  #[test]
  fn r19_take_issued_sign_in_after_a_drop() {
    runtime().block_on(async {
      let rig = rig(true);
      let attempt = rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      rig.tunnel(up("tun0"));
      settle().await;
      let VpnState::Connected { info } = rig.machine.current().state else {
        panic!("not connected");
      };
      assert_eq!(info.sign_in, SignInUse::Issued);
      rig.tunnel(TunnelEvent::Ended(TunnelEnd::Dropped {
        retries: 3,
        failure: None,
      }));
      settle().await;
      assert_eq!(rig.machine.take_issued(attempt + 1), None);
      let issued = rig.machine.take_issued(attempt).expect("taken after the drop");
      assert_eq!(issued.user_auth_cookie.expose(), SECRET_SENTINELS[0]);
      assert_eq!(rig.machine.take_issued(attempt), None, "taken twice");

      let next = rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      rig.machine.begin(input(false)).unwrap_err();
      rig.machine.disconnect(DisconnectReason::User).await;
      settle().await;
      let _ = rig.machine.take_issued(next);
      rig.machine.begin(input(false)).unwrap();
      assert_eq!(rig.machine.take_issued(next), None, "kept past the next ConnectAuth");
    });
  }

  /// R20: a refused saved sign-in fails as `savedSignInRejected`, which the
  /// GUI acts on.
  #[test]
  fn r20_a_rejected_saved_sign_in_fails_with_its_kind() {
    runtime().block_on(async {
      let rig = rig(false);
      let mut saved = input(false);
      let Request::SignIn(request) = &mut saved.request else {
        unreachable!()
      };
      request.credential = AuthCredential::SavedSignIn {
        sign_in: SavedSignIn {
          server: "vpn.example.com".into(),
          username: "alice".into(),
          host_id: "host".into(),
          last_gateway: gateway(1),
          user_auth_cookie: Secret::new(SECRET_SENTINELS[0]),
          prelogon_user_auth_cookie: None,
        },
      };
      rig.machine.begin(saved).unwrap();
      assert!(matches!(
        rig.machine.current().state,
        VpnState::Authenticating {
          step: AuthStep::SavedSignIn,
          ..
        }
      ));
      rig.step(Step::Fail(FailureKind::SavedSignInRejected));
      settle().await;
      assert!(matches!(
        rig.machine.current().state,
        VpnState::Disconnected { reason: DisconnectReason::Failed { ref failure } }
          if failure.kind == FailureKind::SavedSignInRejected
      ));
    });
  }

  #[test]
  fn connected_is_sent_again_only_when_its_info_changes() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      for interface in ["tun0", "tun0", "tun0", "tun1", "tun1"] {
        rig.tunnel(up(interface));
        settle().await;
      }
      let connected = kinds(&rig.machine)
        .into_iter()
        .filter(|kind| kind == "connected")
        .count();
      assert_eq!(connected, 2);
    });
  }

  #[test]
  fn statistics_are_sampled_at_most_every_two_seconds() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      assert_eq!(rig.machine.statistics(), None, "not up yet");
      rig.tunnel(up("tun0"));
      settle().await;
      let first = rig.machine.statistics();
      assert!(first.is_some());
      let at = rig.machine.shared.slots().statistics.unwrap().0;
      assert_eq!(rig.machine.statistics(), first);
      assert_eq!(rig.machine.shared.slots().statistics.unwrap().0, at, "sampled again");
    });
  }

  #[test]
  fn shutdown_ends_the_attempt_as_an_external_request() {
    runtime().block_on(async {
      let rig = rig(false);
      rig.machine.begin(input(false)).unwrap();
      rig.step(Step::Succeed);
      settle().await;
      rig.tunnel(up("tun0"));
      settle().await;
      rig.machine.shutdown().await;
      assert!(!rig.machine.busy());
      assert_eq!(
        rig.machine.current().state,
        VpnState::Disconnected {
          reason: DisconnectReason::ExternalRequest
        }
      );
    });
  }

  /// Invariant 2: a cancel that lands while the tunnel is being started is
  /// seen right after, so the tunnel stops at once.
  #[test]
  fn no_tunnel_starts_after_the_cancel() {
    runtime().block_on(async {
      for _ in 0..20 {
        let rig = rig(false);
        rig.machine.begin(input(false)).unwrap();
        rig.step(Step::Succeed);
        let disconnect = rig.machine.disconnect(DisconnectReason::User);
        let ((), _) = tokio::join!(settle(), disconnect);
        settle().await;
        let starts = rig.log.lock().unwrap().starts.clone();
        assert!(starts.iter().all(|(_, cancelled)| !cancelled), "{starts:?}");
        assert!(rig.open_sessions().is_empty());
      }
    });
  }

  /// A small deterministic generator for the property tests.
  struct Random(u64);

  impl Random {
    fn next(&mut self) -> u64 {
      self.0 ^= self.0 << 13;
      self.0 ^= self.0 >> 7;
      self.0 ^= self.0 << 17;
      self.0
    }

    fn below(&mut self, n: u64) -> u64 {
      self.next() % n
    }
  }

  /// R29: invariants 1 to 6 of design 3.7 over random event sequences.
  #[test]
  fn r29_invariants_hold_over_random_event_sequences() {
    for seed in 1..=120u64 {
      runtime().block_on(random_run(seed));
    }
  }

  async fn random_run(seed: u64) {
    let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let rig = rig(seed.is_multiple_of(3));
    let mut accepted: Vec<(u64, u64)> = Vec::new();
    for _ in 0..60 {
      match random.below(14) {
        0 | 1 => {
          let _ = rig.machine.begin(input(random.below(4) == 0));
        }
        2 => {
          let reason = match random.below(3) {
            0 => DisconnectReason::User,
            1 => DisconnectReason::ExternalRequest,
            _ => DisconnectReason::ControllerLost,
          };
          rig.machine.disconnect(reason).await;
        }
        3 => rig.step(Step::Mfa(format!("code {}", random.below(9)))),
        4 => rig.step(Step::Gateway),
        5 => rig.step(Step::AuthRequired),
        6 | 7 => rig.step(Step::Succeed),
        8 => rig.step(Step::Fail(FailureKind::GatewayRejected)),
        9 => {
          let current = rig.prompt_id();
          let id = match random.below(3) {
            0 => current.unwrap_or(1),
            1 => current.unwrap_or(1).saturating_sub(1),
            _ => random.below(40),
          };
          let answer = match random.below(4) {
            0 => PromptAnswer::Mfa {
              response: Secret::new("000000"),
            },
            1 => PromptAnswer::GatewayAuto,
            2 => PromptAnswer::RefreshPrelogin,
            _ => PromptAnswer::Gateway {
              address: gateway(random.below(3)).address,
            },
          };
          let attempt = rig.machine.current().attempt;
          if rig.machine.answer(id, answer).is_ok() {
            assert_eq!(
              Some(id),
              current,
              "seed {seed}: answered prompt {id} while {current:?} was current"
            );
            accepted.push((attempt, id));
          }
        }
        10 => {
          rig.tunnel(up(if random.below(2) == 0 { "tun0" } else { "tun1" }));
        }
        11 => {
          rig.tunnel(TunnelEvent::Reconnecting {
            retry: 1 + random.below(3) as u32,
            gives_up_at: 600,
          });
        }
        12 => {
          let end = match random.below(4) {
            0 => TunnelEnd::Failed(failure::of(FailureKind::TunnelFailed, "x", None)),
            1 => TunnelEnd::Dropped {
              retries: 2,
              failure: None,
            },
            2 => TunnelEnd::SessionEnded { message: None },
            _ => TunnelEnd::SmartCardRemoved,
          };
          rig.tunnel(TunnelEvent::Ended(end));
        }
        _ => {
          let _ = rig.machine.extend();
        }
      }
      settle().await;
    }
    rig.machine.disconnect(DisconnectReason::User).await;
    settle().await;
    for _ in 0..100 {
      if !rig.machine.busy() {
        break;
      }
      settle().await;
    }
    assert!(!rig.machine.busy(), "seed {seed}: still busy");
    drop(rig.steps);
    let history = rig.machine.history();

    // 1. Exactly one Disconnected per attempt, its last state.
    let mut last: HashMap<u64, &VpnState> = HashMap::new();
    let mut ended: HashMap<u64, usize> = HashMap::new();
    for state in &history {
      last.insert(state.attempt, &state.state);
      if matches!(state.state, VpnState::Disconnected { .. }) {
        *ended.entry(state.attempt).or_default() += 1;
      }
    }
    for (attempt, state) in &last {
      assert!(
        matches!(state, VpnState::Disconnected { .. }),
        "seed {seed}: attempt {attempt} ended in {state:?}"
      );
      assert_eq!(ended[attempt], 1, "seed {seed}: attempt {attempt}");
    }
    let order: Vec<u64> = history.iter().map(|state| state.attempt).collect();
    assert!(
      order.windows(2).all(|pair| pair[0] <= pair[1]),
      "seed {seed}: attempts interleave"
    );

    let log = rig.log.lock().unwrap();
    // 2. No tunnel starts after the cancel.
    assert!(log.starts.iter().all(|(_, cancelled)| !cancelled), "seed {seed}");
    // 3. Every issued session handed to openconnect (dropped after a
    //    Connected through its gateway) or logged out, never both.
    let logged_out: HashSet<u64> = log.logged_out.iter().copied().collect();
    let dropped: HashSet<u64> = log.dropped.iter().copied().collect();
    for id in &log.issued {
      assert!(
        logged_out.contains(id) != dropped.contains(id),
        "seed {seed}: session {id} logged out {} dropped {}",
        logged_out.contains(id),
        dropped.contains(id)
      );
    }
    for id in &dropped {
      let address = gateway(*id).address;
      assert!(
        history
          .iter()
          .any(|state| matches!(&state.state, VpnState::Connected { info } if info.gateway.address == address)),
        "seed {seed}: session {id} dropped without reaching Connected"
      );
    }
    drop(log);
    // 4. Accepted answers named the prompt of their attempt's current state,
    //    and each prompt took one answer.
    let mut seen = HashSet::new();
    for (attempt, id) in &accepted {
      assert!(seen.insert(*id), "seed {seed}: prompt {id} answered twice");
      assert!(
        history
          .iter()
          .any(|state| state.attempt == *attempt && prompt_id(&state.state) == Some(*id)),
        "seed {seed}: prompt {id} was never shown for attempt {attempt}"
      );
    }
    // 5. No state holds a secret or a SAML request.
    for state in &history {
      let json = serde_json::to_string(state).unwrap();
      for sentinel in SECRET_SENTINELS.iter().chain([&SAML_SENTINEL]) {
        assert!(!json.contains(sentinel), "seed {seed}: {json}");
      }
    }
    // 6. Connected is sent again only with a changed info.
    for pair in history.windows(2) {
      if let [first, second] = pair
        && matches!(second.state, VpnState::Connected { .. })
      {
        assert_ne!(first, second, "seed {seed}: Connected sent twice unchanged");
      }
    }
  }
}
