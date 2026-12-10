//! Both interfaces over the fake sign-in and tunnel: the 1.6.1 rules, the
//! errors of each member, and both on one private bus (R9).

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use gp_protocol::v5;
use gp_protocol::{
  AuthPrompt, ConnectedInfo, DisconnectReason, Extension, FailureKind, Gateway, PromptAnswer, RejectedField, Secret,
  ServiceState, SessionInfo, SessionWarning, TunnelAddress, TunnelTransport, VpnState,
};
use tokio::sync::Notify;
use zbus::message::Message;
use zbus::object_server::Interface as _;

use super::v5::Service1;
use super::v6::{Service2, V6Error};
use super::*;
use crate::attempt::fake::{self, Received, Rig, SAML_SENTINEL, Step, settle};
use crate::attempt::{TunnelEvent, TunnelUp};
use crate::auth_flow::{ProbeSlots, probe_within};
use crate::compat_v5::tests::v5_request;

const UID: u32 = 4242;
const SENDER: &str = ":1.42";
const OTHER: &str = ":1.7";

fn block_on<F: std::future::Future>(future: F) -> F::Output {
  tokio::runtime::Builder::new_multi_thread()
    .worker_threads(2)
    .enable_all()
    .build()
    .unwrap()
    .block_on(future)
}

struct Front {
  core: Arc<Core>,
  v5: Service1,
  v6: Service2,
  rig: Rig,
  uid: Arc<Mutex<Option<u32>>>,
}

impl Front {
  fn as_uid(&self, uid: Option<u32>) {
    *self.uid.lock().unwrap() = uid;
  }
}

fn front_with(uid: Option<u32>, remember: bool) -> Front {
  let rig = fake::rig(remember);
  let uid = Arc::new(Mutex::new(uid));
  let core = Core::new(rig.machine.clone(), Gate::Fixed(Arc::clone(&uid)), false);
  Front {
    v5: Service1::new(Arc::clone(&core)),
    v6: Service2::new(Arc::clone(&core)),
    core,
    rig,
    uid,
  }
}

fn front(uid: Option<u32>) -> Front {
  front_with(uid, false)
}

fn call(method: &str) -> Message {
  call_from(method, SENDER)
}

fn call_from(method: &str, sender: &str) -> Message {
  Message::method_call(OBJ_PATH, method)
    .sender(sender)
    .build(&())
    .unwrap()
}

fn v5_sign_in() -> String {
  serde_json::to_string(&v5_request(v5::AuthCredential::Password {
    username: "alice".into(),
    password: "hunter2-pw".into(),
  }))
  .unwrap()
}

fn v5_connect(build: impl FnOnce(v5::ConnectRequest) -> v5::ConnectRequest) -> String {
  let gateway = v5::Gateway::new("gw".to_string(), "vpn.example.com".to_string());
  let info = v5::ConnectInfo::new("vpn.example.com".to_string(), gateway.clone(), vec![gateway]);
  serde_json::to_string(&build(v5::ConnectRequest::new(info, "authcookie=x".to_string()))).unwrap()
}

fn v5_probe(certificate: &str) -> String {
  serde_json::to_string(&v5::ProbeRequest {
    server: "vpn.example.com".to_string(),
    as_gateway: true,
    certificate: Some(certificate.to_string()),
    sslkey: None,
    key_password: None,
    ignore_tls_errors: false,
    os: None,
    os_version: None,
    user_agent: None,
  })
  .unwrap()
}

fn v6_sign_in() -> String {
  serde_json::to_string(&fake::request()).unwrap()
}

fn v6_probe() -> String {
  serde_json::to_string(&gp_protocol::ProbeRequest {
    target: fake::request().target,
  })
  .unwrap()
}

fn is_denied<T>(result: zbus::fdo::Result<T>) -> bool {
  matches!(result, Err(zbus::fdo::Error::AccessDenied(_)))
}

fn is_in_use<T: std::fmt::Debug>(result: zbus::fdo::Result<T>) -> bool {
  matches!(&result, Err(zbus::fdo::Error::Failed(message)) if message.contains("Another user"))
}

/// Pretend no admitted call came for `quiet`.
fn quiet(activity: &Activity, quiet: Duration) {
  activity.calls().last = Instant::now() - quiet;
}

fn quiet_for(activity: &Activity) -> Option<Duration> {
  activity.calls().quiet_for()
}

fn kind(state: &ServiceState) -> String {
  fake::kind(&state.state)
}

/// An attempt of user `UID + 1`, started by [`OTHER`].
async fn others_attempt(front: &Front) {
  front.as_uid(Some(UID + 1));
  let msg = call_from("ConnectAuth", OTHER);
  front.v5.connect_auth(msg.header(), v5_sign_in()).await.unwrap();
  front.as_uid(Some(UID));
}

#[test]
fn every_gated_member_requires_authorization() {
  block_on(async {
    let front = front(None);
    let msg = call("Any");
    let v5 = &front.v5;
    assert!(is_denied(v5.connect(msg.header(), v5_connect(|req| req)).await));
    assert!(is_denied(v5.connect_auth(msg.header(), v5_sign_in()).await));
    assert!(is_denied(v5.disconnect(msg.header()).await));
    assert!(is_denied(v5.probe(msg.header(), v5_probe("/nonexistent")).await));
    assert!(is_denied(v5.submit_mfa(msg.header(), "123456".into()).await));
    assert!(is_denied(v5.select_gateway(msg.header(), "gw".into()).await));
    assert!(is_denied(v5.resend_mfa(msg.header()).await));
    assert!(is_denied(v5.status(msg.header()).await));
    assert!(is_denied(v5.stop_if_idle(msg.header()).await));

    let v6 = &front.v6;
    let denied = |result: Result<(), V6Error>| matches!(result, Err(V6Error::NotAuthorized(_)));
    assert!(denied(v6.probe(msg.header(), v6_probe()).await.map(drop)));
    assert!(denied(v6.connect_auth(msg.header(), v6_sign_in()).await.map(drop)));
    assert!(denied(v6.disconnect(msg.header()).await));
    assert!(denied(
      v6.answer(msg.header(), 1, "{\"kind\":\"gatewayAuto\"}".into()).await
    ));
    assert!(denied(v6.extend_session(msg.header()).await));
    assert!(denied(v6.take_issued_sign_in(msg.header(), 1).await.map(drop)));
    assert!(denied(v6.prompt_details(msg.header(), 1).await.map(drop)));

    assert_eq!(front.rig.machine.current().attempt, 0);
    assert!(front.core.clients().listeners.is_empty());
    assert!(front.core.clients().controller.is_none());
  });
}

#[test]
fn ungated_members_show_nothing_of_another_users_attempt() {
  block_on(async {
    let front = front(Some(UID));
    others_attempt(&front).await;
    let msg = call("State");
    let idle = serde_json::to_string(&ServiceState {
      attempt: 0,
      state: VpnState::Disconnected {
        reason: DisconnectReason::Idle,
      },
    })
    .unwrap();
    for uid in [None, Some(UID)] {
      front.as_uid(uid);
      assert_eq!(front.v6.state(msg.header()).await.unwrap(), idle);
      assert_eq!(front.v6.statistics(msg.header()).await.unwrap(), "null");
    }
    for uid in [UID + 1, 0] {
      front.as_uid(Some(uid));
      let state: ServiceState = serde_json::from_str(&front.v6.state(msg.header()).await.unwrap()).unwrap();
      assert_eq!((state.attempt, kind(&state).as_str()), (1, "authenticating"));
    }
    front.v6.vpnc_scripts().await.unwrap();
  });
}

#[test]
fn refused_calls_do_not_keep_the_service_up() {
  block_on(async {
    let front = front(None);
    quiet(&front.core.activity, IDLE_EXIT);
    let msg = call("Status");
    assert!(is_denied(front.v5.status(msg.header()).await));
    assert!(front.v6.disconnect(msg.header()).await.is_err());
    front.v6.state(msg.header()).await.unwrap();
    assert!(quiet_for(&front.core.activity).is_some_and(|quiet| quiet >= IDLE_EXIT));
  });
}

fn exits_when_idle(activity: &Activity) -> bool {
  let disconnected = ServiceState {
    attempt: 0,
    state: VpnState::Disconnected {
      reason: DisconnectReason::Idle,
    },
  };
  activity.close_if(|calls| idle(calls.idle_for(), false, &disconnected, false))
}

#[test]
fn an_undecided_check_holds_the_idle_exit_off_for_a_while() {
  block_on(async {
    let answered = Arc::new(Notify::new());
    let rig = fake::rig(false);
    let core = Core::new(
      rig.machine.clone(),
      Gate::Prompt(Arc::clone(&answered), Some(UID)),
      false,
    );
    let v5 = Service1::new(Arc::clone(&core));
    quiet(&core.activity, IDLE_EXIT);
    let msg = call("Status");
    let prompt = async {
      tokio::task::yield_now().await;
      let held = !exits_when_idle(&core.activity);
      answered.notify_one();
      held
    };
    let (status, held) = tokio::join!(v5.status(msg.header()), prompt);
    assert!(held, "the service exited during the prompt");
    assert!(status.is_ok(), "{status:?}");
    assert!(quiet_for(&core.activity).is_some_and(|quiet| quiet < IDLE_EXIT));
  });
}

#[test]
fn an_undecided_check_does_not_hold_the_idle_exit_off_for_good() {
  let activity = Activity::new();
  let checking = activity.check();
  quiet(&activity, IDLE_EXIT + PROMPT_WAIT - Duration::from_secs(1));
  assert!(!exits_when_idle(&activity));
  quiet(&activity, IDLE_EXIT + PROMPT_WAIT);
  assert!(exits_when_idle(&activity));
  drop(checking);
}

#[test]
fn admitted_calls_count_as_activity_until_they_return() {
  block_on(async {
    let front = front(Some(UID));
    quiet(&front.core.activity, IDLE_EXIT);
    let msg = call("Status");
    let (_, active) = front.core.admit(&msg.header(), Interface::V6).await.unwrap();
    assert_eq!(quiet_for(&front.core.activity), None);
    drop(active);
    assert!(quiet_for(&front.core.activity).is_some_and(|quiet| quiet < IDLE_EXIT));
  });
}

#[test]
fn closing_needs_no_call_in_flight_and_then_admits_none() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("Status");
    let (_, active) = front.core.admit(&msg.header(), Interface::V5).await.unwrap();
    assert!(!front.core.activity.close_if(|calls| calls.quiet_for().is_some()));
    drop(active);
    assert!(front.core.activity.close_if(|calls| calls.quiet_for().is_some()));
    assert!(!front.core.activity.close_if(|_| true), "closed twice");

    front.core.clients().remove(SENDER);
    let refused = front.v5.status(msg.header()).await;
    assert!(matches!(refused, Err(zbus::fdo::Error::Failed(_))), "{refused:?}");
    let refused = front.v6.connect_auth(msg.header(), v6_sign_in()).await;
    assert!(matches!(refused, Err(V6Error::Busy(_))), "{refused:?}");
    assert!(front.core.clients().listeners.is_empty());
    assert_eq!(front.rig.machine.current().attempt, 0);
  });
}

#[test]
fn stop_if_idle_is_for_root_only() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call(STOP_IF_IDLE);
    assert!(is_denied(front.v5.stop_if_idle(msg.header()).await));
    assert!(front.v5.status(msg.header()).await.is_ok(), "the service closed");
    front.as_uid(Some(0));
    assert!(front.v5.stop_if_idle(msg.header()).await.unwrap());
  });
}

#[test]
fn in_session_mode_the_services_own_user_may_stop_it() {
  block_on(async {
    let rig = fake::rig(false);
    // SAFETY: geteuid cannot fail.
    let own = unsafe { libc::geteuid() };
    let uid = Arc::new(Mutex::new(Some(own)));
    let core = Core::new(rig.machine.clone(), Gate::Fixed(Arc::clone(&uid)), true);
    let v5 = Service1::new(Arc::clone(&core));
    let msg = call(STOP_IF_IDLE);
    if own != 0 {
      *uid.lock().unwrap() = Some(own + 1);
      assert!(is_denied(v5.stop_if_idle(msg.header()).await));
      *uid.lock().unwrap() = Some(own);
    }
    assert!(v5.stop_if_idle(msg.header()).await.unwrap());
  });
}

#[test]
fn stop_if_idle_waits_for_an_attempt_and_its_teardown() {
  block_on(async {
    let front = front(Some(0));
    let msg = call(STOP_IF_IDLE);
    front.v6.connect_auth(msg.header(), v6_sign_in()).await.unwrap();
    assert!(!front.v5.stop_if_idle(msg.header()).await.unwrap());
    front.rig.step(Step::Fail(FailureKind::Network));
    settle().await;
    assert!(front.v5.stop_if_idle(msg.header()).await.unwrap());
    assert!(
      front.v5.status(msg.header()).await.is_err(),
      "the closed service took a call"
    );
  });
}

#[test]
fn state_changes_go_only_to_the_callers_of_the_owner() {
  let mut clients = Clients::default();
  clients.listen(":1.1", 1000, Interface::V5);
  clients.listen(":1.2", 1000, Interface::V6);
  clients.listen(":1.2", 1000, Interface::V5);
  clients.listen(":1.3", 1001, Interface::V6);
  let sorted = |clients: &Clients, interface| {
    let mut names = clients.recipients(interface);
    names.sort();
    names
  };

  assert!(sorted(&clients, Interface::V5).is_empty());
  clients.owner = Some(1000);
  assert_eq!(sorted(&clients, Interface::V5), [":1.1", ":1.2"]);
  assert_eq!(sorted(&clients, Interface::V6), [":1.2"]);
  clients.owner = Some(1001);
  assert!(sorted(&clients, Interface::V5).is_empty());
  assert_eq!(sorted(&clients, Interface::V6), [":1.3"]);
  clients.remove(":1.3");
  assert!(sorted(&clients, Interface::V6).is_empty());
}

#[test]
fn another_users_probe_is_refused_while_an_attempt_runs() {
  block_on(async {
    let front = front(Some(UID));
    others_attempt(&front).await;
    let msg = call("Probe");
    let smart_card = v5_probe("pkcs11:manufacturer=piv_II;id=%01;type=cert?pin-value=0");
    assert!(is_in_use(front.v5.probe(msg.header(), smart_card).await));
    let refused = front.v6.probe(msg.header(), v6_probe()).await;
    assert!(matches!(refused, Err(V6Error::Busy(ref message)) if message.contains("Another user")));
    assert!(front.core.clients().probing.is_empty());

    front.as_uid(Some(UID + 1));
    let own = front.v5.probe(msg.header(), v5_probe("/nonexistent/cert.pem")).await;
    assert!(matches!(own, Err(zbus::fdo::Error::InvalidArgs(_))), "{own:?}");
    assert!(front.core.clients().probing.is_empty());
  });
}

#[test]
fn another_users_sign_in_and_probe_wait_for_a_running_probe() {
  block_on(async {
    let front = front(Some(UID));
    let probing = front.core.start_probe(Caller { uid: UID + 1 }).unwrap();
    let msg = call("Any");
    assert!(is_in_use(front.v5.connect(msg.header(), v5_connect(|req| req)).await));
    assert!(is_in_use(front.v5.connect_auth(msg.header(), v5_sign_in()).await));
    assert!(is_in_use(front.v5.probe(msg.header(), v5_probe("/nonexistent")).await));
    assert!(matches!(
      front.v6.connect_auth(msg.header(), v6_sign_in()).await,
      Err(V6Error::Busy(_))
    ));
    assert!(
      front.core.start_probe(Caller { uid: UID + 1 }).is_some(),
      "the same user's probe"
    );
    assert_eq!(front.rig.machine.current().attempt, 0);
    assert_eq!(front.core.clients().owner, None);

    drop(probing);
    front.v5.connect(msg.header(), v5_connect(|req| req)).await.unwrap();
    assert_eq!(front.rig.machine.current().attempt, 1);
  });
}

#[test]
fn a_probe_stuck_past_its_reply_keeps_other_users_out_until_its_thread_ends() {
  static SLOTS: ProbeSlots = ProbeSlots::new(1);
  block_on(async {
    let front = front(Some(UID));
    let probing = front.core.start_probe(Caller { uid: UID + 1 }).unwrap();
    let (release, stuck) = std::sync::mpsc::channel::<()>();
    let blocked = move || async move {
      let _ = stuck.recv();
      v5::ProbeReply::Error {
        message: "released".to_string(),
        cert_needed: false,
      }
    };
    let reply = probe_within(&SLOTS, Duration::from_millis(100), "vpn.example.com", probing, blocked).await;
    assert!(
      matches!(&reply, v5::ProbeReply::Error { message, .. } if message.contains("did not finish")),
      "{reply:?}"
    );

    let msg = call("Any");
    assert!(is_in_use(front.v5.connect(msg.header(), v5_connect(|req| req)).await));
    assert!(is_in_use(front.v5.probe(msg.header(), v5_probe("/nonexistent")).await));

    drop(release);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !front.core.clients().probing.is_empty() {
      assert!(Instant::now() < deadline, "the ended probe kept other users out");
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    front.v5.connect(msg.header(), v5_connect(|req| req)).await.unwrap();
    assert_eq!(front.rig.machine.current().attempt, 1);
  });
}

#[test]
fn a_gateway_choice_with_a_control_character_is_refused() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("SelectGateway");
    front.v5.connect_auth(msg.header(), v5_sign_in()).await.unwrap();
    front.rig.step(Step::Gateway);
    settle().await;
    let forged = "gw1.example.com\n[2026-12-02T10:00:00Z INFO  gpservice::vpn_task] VPN disconnected";
    let refused = front.v5.select_gateway(msg.header(), forged.to_string()).await;
    assert!(matches!(refused, Err(zbus::fdo::Error::InvalidArgs(_))), "{refused:?}");
    let unknown = front.v5.select_gateway(msg.header(), "evil.example.com".into()).await;
    assert!(matches!(unknown, Err(zbus::fdo::Error::InvalidArgs(_))), "{unknown:?}");
    assert_eq!(kind(&front.rig.machine.current()), "gatewaySelect");
    front
      .v5
      .select_gateway(msg.header(), "gw1.example.com".into())
      .await
      .unwrap();
    settle().await;
    assert_eq!(front.rig.log.lock().unwrap().answers, ["gw:gw1.example.com"]);
  });
}

#[test]
fn only_the_owner_and_root_act_on_a_busy_attempt() {
  block_on(async {
    let front = front(Some(UID));
    others_attempt(&front).await;
    front.rig.step(Step::Mfa("code".into()));
    settle().await;
    let msg = call("Any");

    assert!(is_in_use(front.v5.disconnect(msg.header()).await));
    assert!(is_in_use(front.v5.submit_mfa(msg.header(), "123456".into()).await));
    assert!(is_in_use(front.v5.select_gateway(msg.header(), "gw".into()).await));
    assert!(is_in_use(front.v5.resend_mfa(msg.header()).await));
    assert!(matches!(
      front.v6.disconnect(msg.header()).await,
      Err(V6Error::NotController(_))
    ));
    assert_eq!(kind(&front.rig.machine.current()), "mfaChallenge");
    assert_eq!(front.core.clients().watched.as_deref(), Some(OTHER));

    for uid in [UID + 1, 0] {
      front.as_uid(Some(uid));
      front.v5.resend_mfa(msg.header()).await.unwrap();
    }
    front.v5.submit_mfa(msg.header(), "123456".into()).await.unwrap();
    settle().await;
    assert_eq!(front.rig.log.lock().unwrap().answers, ["mfa:123456"]);
    front.v5.disconnect(msg.header()).await.unwrap();
    settle().await;
    assert_eq!(
      front.rig.machine.current().state,
      VpnState::Disconnected {
        reason: DisconnectReason::ExternalRequest
      }
    );
    assert_eq!(
      front.core.clients().watched,
      None,
      "an explicit disconnect stops the watch"
    );

    front.as_uid(Some(UID));
    front.v5.disconnect(msg.header()).await.unwrap();
  });
}

#[test]
fn status_shows_an_attempt_only_to_its_user_and_root() {
  block_on(async {
    let front = front(Some(UID));
    others_attempt(&front).await;
    let msg = call("Status");
    let disconnected = serde_json::to_string(&v5::VpnState::disconnected()).unwrap();

    assert_eq!(front.v5.status(msg.header()).await.unwrap(), disconnected);
    for uid in [UID + 1, 0] {
      front.as_uid(Some(uid));
      let status = front.v5.status(msg.header()).await.unwrap();
      assert!(status.starts_with("{\"connecting\""), "{status}");
    }
    front.rig.step(Step::Fail(FailureKind::Network));
    settle().await;
    front.as_uid(Some(UID));
    assert_eq!(front.v5.status(msg.header()).await.unwrap(), disconnected);
  });
}

#[test]
fn a_connect_makes_its_user_the_owner_and_its_caller_the_controller() {
  block_on(async {
    let front = front(Some(UID));
    front.core.clients().listen(OTHER, UID + 1, Interface::V5);
    let msg = call("Connect");
    front.v5.connect(msg.header(), v5_connect(|req| req)).await.unwrap();
    let clients = front.core.clients();
    assert_eq!(clients.owner, Some(UID));
    assert_eq!(clients.controller, Some((SENDER.to_string(), 1)));
    assert_eq!(clients.recipients(Interface::V5), [SENDER]);
  });
}

#[test]
fn a_v5_connect_while_an_attempt_runs_is_passed_over() {
  block_on(async {
    let front = front(Some(UID));
    let first = call_from("ConnectAuth", OTHER);
    front.v5.connect_auth(first.header(), v5_sign_in()).await.unwrap();
    let msg = call("ConnectAuth");
    front.v5.connect_auth(msg.header(), v5_sign_in()).await.unwrap();
    front.v5.connect(msg.header(), v5_connect(|req| req)).await.unwrap();
    assert_eq!(front.rig.machine.current().attempt, 1);
    assert_eq!(front.core.clients().controller, Some((OTHER.to_string(), 1)));
  });
}

/// 1.6.1: another user's sign-in or connect is refused while an attempt
/// runs, and the attempt keeps its owner, controller and receivers.
#[test]
fn another_users_connect_is_refused_while_an_attempt_runs() {
  block_on(async {
    let front = front(Some(UID));
    others_attempt(&front).await;
    let msg = call("ConnectAuth");
    assert!(is_in_use(front.v5.connect_auth(msg.header(), v5_sign_in()).await));
    assert!(is_in_use(front.v5.connect(msg.header(), v5_connect(|req| req)).await));
    let refused = front.v6.connect_auth(msg.header(), v6_sign_in()).await;
    assert!(matches!(refused, Err(V6Error::Busy(_))), "{refused:?}");
    assert_eq!(front.rig.machine.current().attempt, 1);
    {
      let clients = front.core.clients();
      assert_eq!(clients.owner, Some(UID + 1));
      assert_eq!(clients.controller, Some((OTHER.to_string(), 1)));
      assert_eq!(clients.watched.as_deref(), Some(OTHER));
      assert_eq!(clients.recipients(Interface::V5), [OTHER]);
    }

    front.rig.step(Step::Fail(FailureKind::Network));
    settle().await;
    front.v5.connect(msg.header(), v5_connect(|req| req)).await.unwrap();
    assert_eq!(front.rig.machine.current().attempt, 2);
    let clients = front.core.clients();
    assert_eq!(clients.owner, Some(UID));
    assert_eq!(clients.controller, Some((SENDER.to_string(), 2)));
    assert_eq!(clients.recipients(Interface::V5), [SENDER]);
  });
}

/// 1.6.1: a connect runs on the checked request, bound to the caller's uid
/// whatever CSD uid it asks for.
#[test]
fn a_connect_runs_on_the_checked_request_with_the_callers_uid() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("Connect");
    let request = v5_connect(|req| req.with_hip(true).with_csd_uid(0));
    front.v5.connect(msg.header(), request).await.unwrap();
    settle().await;
    assert_eq!(front.core.clients().controller, Some((SENDER.to_string(), 1)));
    assert!(front.rig.machine.busy());
    front.v5.disconnect(msg.header()).await.unwrap();
    settle().await;

    front.v5.connect_auth(msg.header(), v5_sign_in()).await.unwrap();
    settle().await;
    let checked = Received {
      caller: UID,
      vetted_uid: Some(UID),
      csd_uid: Some(UID),
      ignore_tls_errors: Some(false),
    };
    let inputs = front.rig.log.lock().unwrap().inputs.clone();
    assert_eq!(inputs[0], checked, "Connect");
    assert_eq!(
      (inputs[1].caller, inputs[1].vetted_uid, inputs[1].ignore_tls_errors),
      (UID, Some(UID), Some(true)),
      "ConnectAuth"
    );
  });
}

/// A v5 `Connect` or `ConnectAuth` right after a `Disconnect`, as GP Client
/// 1.6.1 sends one to reconnect, starts once the tearing-down attempt has
/// ended, as 1.6.1 served it.
#[test]
fn a_v5_connect_right_after_a_disconnect_starts_once_the_teardown_ends() {
  block_on(async {
    let front = front(Some(UID));
    *front.rig.stop_delay.lock().unwrap() = Duration::from_millis(300);
    let msg = call("Connect");
    front.v5.connect_auth(msg.header(), v5_sign_in()).await.unwrap();
    for (attempt, cookie) in [(1, false), (2, true)] {
      front.rig.step(Step::Succeed);
      settle().await;
      assert!(front.rig.tunnel(fake::up("tun0")));
      settle().await;
      assert_eq!(kind(&front.rig.machine.current()), "connected");
      front.v5.disconnect(msg.header()).await.unwrap();
      assert_eq!(
        front.rig.machine.current().state,
        VpnState::Disconnecting { cancelling: false }
      );
      if cookie {
        front.v5.connect(msg.header(), v5_connect(|req| req)).await.unwrap();
      } else {
        front.v5.connect_auth(msg.header(), v5_sign_in()).await.unwrap();
      }
      let state = front.rig.machine.current();
      assert_eq!(
        (state.attempt, kind(&state).as_str()),
        (attempt + 1, "authenticating"),
        "cookie {cookie}"
      );
      assert_eq!(front.core.clients().controller, Some((SENDER.to_string(), attempt + 1)));
      let history = front.rig.machine.history();
      let ended = history.iter().position(|state| {
        state.attempt == attempt
          && state.state
            == VpnState::Disconnected {
              reason: DisconnectReason::User,
            }
      });
      let next = history.iter().position(|state| state.attempt == attempt + 1);
      assert!(ended.is_some() && ended < next, "{history:?}");
    }
    assert_eq!(front.rig.log.lock().unwrap().stops, [1, 2]);
  });
}

/// 1.6.1 counted the tunnel until its thread ended: while a teardown runs
/// past its attempt, other users stay out and the service does not stop.
#[test]
fn a_tunnel_still_tearing_down_keeps_other_users_out_and_the_service_up() {
  block_on(async {
    let front = front(Some(UID));
    others_attempt(&front).await;
    front.rig.step(Step::Succeed);
    settle().await;
    front.rig.tunnel(fake::up("tun0"));
    settle().await;
    front.rig.lingering.store(true, std::sync::atomic::Ordering::SeqCst);
    front.as_uid(Some(UID + 1));
    front
      .v5
      .disconnect(call_from("Disconnect", OTHER).header())
      .await
      .unwrap();
    settle().await;
    assert_eq!(kind(&front.rig.machine.current()), "disconnected");

    front.as_uid(Some(UID));
    let msg = call("ConnectAuth");
    assert!(is_in_use(front.v5.connect_auth(msg.header(), v5_sign_in()).await));
    assert!(is_in_use(front.v5.probe(msg.header(), v5_probe("/nonexistent")).await));
    let refused = front.v6.connect_auth(msg.header(), v6_sign_in()).await;
    assert!(
      matches!(refused, Err(V6Error::Busy(ref message)) if message.contains("Another user")),
      "{refused:?}"
    );
    front.as_uid(Some(0));
    assert!(!front.v5.stop_if_idle(call(STOP_IF_IDLE).header()).await.unwrap());
    let (state, busy) = (front.rig.machine.current(), front.rig.machine.busy());
    assert!(!idle(Some(IDLE_EXIT), false, &state, busy));

    front.rig.lingering.store(false, std::sync::atomic::Ordering::SeqCst);
    front.as_uid(Some(UID));
    front.v5.connect_auth(msg.header(), v5_sign_in()).await.unwrap();
    assert_eq!(front.rig.machine.current().attempt, 2);
    assert_eq!(front.core.clients().owner, Some(UID));
  });
}

/// GP Client 1.6.1 sends certificate and key files by path; one over the
/// 64 KiB protocol 6 carries is refused with an error naming it and the
/// limit.
#[test]
fn a_v5_certificate_file_over_64_kib_is_refused_by_name() {
  block_on(async {
    // SAFETY: geteuid cannot fail.
    let front = front(Some(unsafe { libc::geteuid() }));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cert.pem");
    std::fs::write(&path, vec![b'x'; gp_protocol::SecretBytes::MAX_LEN + 1]).unwrap();
    let mut request = v5_request(v5::AuthCredential::Password {
      username: "alice".into(),
      password: "hunter2-pw".into(),
    });
    request.certificate = Some(path.display().to_string());
    let msg = call("ConnectAuth");
    let refused = front
      .v5
      .connect_auth(msg.header(), serde_json::to_string(&request).unwrap())
      .await;
    let Err(zbus::fdo::Error::InvalidArgs(message)) = refused else {
      panic!("{refused:?}");
    };
    assert!(
      message.contains(&format!("{:?}", path.display().to_string())),
      "{message}"
    );
    assert!(message.contains("64 KiB"), "{message}");
    assert_eq!(front.rig.machine.current().attempt, 0);
  });
}

#[test]
fn v5_requests_with_a_nul_or_a_script_outside_the_allowed_directories_start_nothing() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("Connect");
    let nul = v5_connect(|req| req.with_user_agent("x\0".to_string()));
    assert!(nul.contains("\\u0000"), "{nul}");
    let result = front.v5.connect(msg.header(), nul).await;
    assert!(matches!(result, Err(zbus::fdo::Error::InvalidArgs(_))), "{result:?}");
    let script = v5_connect(|req| req.with_vpnc_script("/tmp/script.sh".to_string()));
    let Err(zbus::fdo::Error::InvalidArgs(message)) = front.v5.connect(msg.header(), script).await else {
      panic!("not rejected");
    };
    assert!(!message.contains(&UID.to_string()), "cause in the reply: {message}");
    let cert_only = v5_request(v5::AuthCredential::CertOnly);
    let result = front
      .v5
      .connect_auth(msg.header(), serde_json::to_string(&cert_only).unwrap())
      .await;
    assert!(matches!(result, Err(zbus::fdo::Error::InvalidArgs(_))), "{result:?}");
    assert_eq!(front.rig.machine.current().attempt, 0);
    assert!(front.core.clients().controller.is_none());
  });
}

#[test]
fn v6_requests_are_checked_before_an_attempt_starts() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("ConnectAuth");
    let invalid = front.v6.connect_auth(msg.header(), "{".into()).await;
    assert!(matches!(invalid, Err(V6Error::InvalidRequest(_))), "{invalid:?}");

    let mut script = fake::request();
    script.tunnel.vpnc_script = Some("/tmp/script.sh".into());
    let Err(V6Error::Rejected(failure)) = front
      .v6
      .connect_auth(msg.header(), serde_json::to_string(&script).unwrap())
      .await
    else {
      panic!("not rejected");
    };
    let failure: gp_protocol::Failure = serde_json::from_str(&failure).unwrap();
    assert_eq!(
      failure.kind,
      FailureKind::RequestRejected {
        field: RejectedField::VpncScript
      }
    );

    let mut nul = fake::request();
    nul.target.profile.user_agent = Some("x\0".into());
    let refused = front
      .v6
      .connect_auth(msg.header(), serde_json::to_string(&nul).unwrap())
      .await;
    assert!(matches!(refused, Err(V6Error::InvalidRequest(_))), "{refused:?}");
    let refused = front.v6.probe(msg.header(), "[]".into()).await;
    assert!(matches!(refused, Err(V6Error::InvalidRequest(_))), "{refused:?}");
    assert_eq!(front.rig.machine.current().attempt, 0);
  });
}

#[test]
fn v6_connect_auth_returns_the_attempt_and_is_busy_until_it_ends() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("ConnectAuth");
    assert_eq!(front.v6.connect_auth(msg.header(), v6_sign_in()).await.unwrap(), 1);
    let busy = front.v6.connect_auth(msg.header(), v6_sign_in()).await;
    assert!(matches!(busy, Err(V6Error::Busy(_))), "{busy:?}");
    front.rig.step(Step::Fail(FailureKind::PortalRejected));
    settle().await;
    assert_eq!(front.v6.connect_auth(msg.header(), v6_sign_in()).await.unwrap(), 2);
  });
}

#[test]
fn answers_come_from_the_controller_and_name_the_current_prompt() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("Answer");
    let other = call_from("Answer", OTHER);
    front.v6.connect_auth(msg.header(), v6_sign_in()).await.unwrap();
    front.rig.step(Step::Mfa("code".into()));
    settle().await;
    let id = front.rig.prompt_id().unwrap();
    let mfa = serde_json::to_string(&PromptAnswer::Mfa {
      response: Secret::new("123456"),
    })
    .unwrap();
    let auto = serde_json::to_string(&PromptAnswer::GatewayAuto).unwrap();

    let refused = front.v6.answer(other.header(), id, mfa.clone()).await;
    assert!(matches!(refused, Err(V6Error::NotController(_))), "{refused:?}");
    let refused = front.v6.answer(msg.header(), id + 1, mfa.clone()).await;
    assert!(matches!(refused, Err(V6Error::StalePrompt(_))), "{refused:?}");
    let refused = front.v6.answer(msg.header(), id, auto).await;
    assert!(matches!(refused, Err(V6Error::InvalidRequest(_))), "{refused:?}");
    let refused = front.v6.answer(msg.header(), id, "nonsense".into()).await;
    assert!(matches!(refused, Err(V6Error::InvalidRequest(_))), "{refused:?}");
    front.v6.answer(msg.header(), id, mfa.clone()).await.unwrap();
    let again = front.v6.answer(msg.header(), id, mfa).await;
    assert!(matches!(again, Err(V6Error::StalePrompt(_))), "{again:?}");
    settle().await;
    assert_eq!(front.rig.log.lock().unwrap().answers, ["mfa:123456"]);
    assert_eq!(kind(&front.rig.machine.current()), "authenticating");
  });
}

#[test]
fn disconnect_names_who_ended_the_attempt() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("Disconnect");
    let other = call_from("Disconnect", OTHER);
    for (by, reason) in [
      (&other, DisconnectReason::ExternalRequest),
      (&msg, DisconnectReason::User),
    ] {
      front.v6.connect_auth(msg.header(), v6_sign_in()).await.unwrap();
      front.v6.disconnect(by.header()).await.unwrap();
      settle().await;
      assert_eq!(front.rig.machine.current().state, VpnState::Disconnected { reason });
    }
    let sent = front.rig.machine.history().len();
    front.v6.disconnect(msg.header()).await.unwrap();
    settle().await;
    assert_eq!(
      front.rig.machine.history().len(),
      sent,
      "a disconnect with no attempt changed the state"
    );
  });
}

fn up_with(can_extend: bool) -> TunnelEvent {
  let TunnelEvent::Up(mut up) = fake::up("tun0") else {
    unreachable!()
  };
  up.session.as_mut().unwrap().can_extend = can_extend;
  TunnelEvent::Up(up)
}

#[test]
fn extend_session_is_for_the_controller_of_a_tunnel_the_portal_lets_extend() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("ExtendSession");
    let refused = front.v6.extend_session(msg.header()).await;
    assert!(matches!(refused, Err(V6Error::NotController(_))), "{refused:?}");
    front.v6.connect_auth(msg.header(), v6_sign_in()).await.unwrap();
    let refused = front.v6.extend_session(msg.header()).await;
    assert!(matches!(refused, Err(V6Error::NotConnected(_))), "{refused:?}");
    front.rig.step(Step::Succeed);
    settle().await;
    front.rig.tunnel(up_with(false));
    settle().await;
    let refused = front.v6.extend_session(msg.header()).await;
    assert!(matches!(refused, Err(V6Error::NotAllowed(_))), "{refused:?}");
    front.rig.tunnel(up_with(true));
    settle().await;
    let other = call_from("ExtendSession", OTHER);
    let refused = front.v6.extend_session(other.header()).await;
    assert!(matches!(refused, Err(V6Error::NotController(_))), "{refused:?}");
    front.v6.extend_session(msg.header()).await.unwrap();
    settle().await;
    assert_eq!(front.rig.log.lock().unwrap().extensions, 1);
  });
}

#[test]
fn the_issued_sign_in_goes_to_the_controller_once() {
  block_on(async {
    let front = front_with(Some(UID), true);
    let msg = call("TakeIssuedSignIn");
    let other = call_from("TakeIssuedSignIn", OTHER);
    let attempt = front.v6.connect_auth(msg.header(), v6_sign_in()).await.unwrap();
    front.rig.step(Step::Succeed);
    settle().await;
    front.rig.tunnel(fake::up("tun0"));
    settle().await;
    let refused = front.v6.take_issued_sign_in(other.header(), attempt).await;
    assert!(matches!(refused, Err(V6Error::NotController(_))), "{refused:?}");
    let refused = front.v6.take_issued_sign_in(msg.header(), attempt + 1).await;
    assert!(matches!(refused, Err(V6Error::NotController(_))), "{refused:?}");
    let taken = front.v6.take_issued_sign_in(msg.header(), attempt).await.unwrap();
    let sign_in: gp_protocol::SavedSignIn = serde_json::from_str(&taken).unwrap();
    assert_eq!(sign_in.user_auth_cookie.expose(), fake::SECRET_SENTINELS[0]);
    assert_eq!(
      front.v6.take_issued_sign_in(msg.header(), attempt).await.unwrap(),
      "null"
    );
  });
}

#[test]
fn prompt_details_go_to_the_controller_while_the_prompt_is_current() {
  block_on(async {
    let front = front(Some(UID));
    let msg = call("PromptDetails");
    let other = call_from("PromptDetails", OTHER);
    front.v6.connect_auth(msg.header(), v6_sign_in()).await.unwrap();
    front.rig.step(Step::AuthRequired);
    settle().await;
    let id = front.rig.prompt_id().unwrap();
    let state = front.v6.state(msg.header()).await.unwrap();
    assert!(!state.contains(SAML_SENTINEL), "{state}");
    let details = front.v6.prompt_details(msg.header(), id).await.unwrap();
    let prompt: AuthPrompt = serde_json::from_str(&details).unwrap();
    assert!(matches!(prompt, AuthPrompt::Saml { ref saml_request, .. } if saml_request == SAML_SENTINEL));
    let refused = front.v6.prompt_details(other.header(), id).await;
    assert!(matches!(refused, Err(V6Error::NotController(_))), "{refused:?}");
    let refused = front.v6.prompt_details(msg.header(), id + 1).await;
    assert!(matches!(refused, Err(V6Error::StalePrompt(_))), "{refused:?}");
  });
}

#[test]
fn idle_needs_quiet_no_controller_and_no_attempt() {
  let down = ServiceState {
    attempt: 1,
    state: VpnState::Disconnected {
      reason: DisconnectReason::User,
    },
  };
  let busy = ServiceState {
    attempt: 1,
    state: VpnState::Disconnecting { cancelling: false },
  };
  assert!(idle(Some(IDLE_EXIT), false, &down, false));
  assert!(!idle(Some(IDLE_EXIT - Duration::from_secs(1)), false, &down, false));
  assert!(!idle(None, false, &down, false));
  assert!(!idle(Some(IDLE_EXIT), true, &down, false));
  assert!(!idle(Some(IDLE_EXIT), false, &busy, false));
  assert!(!idle(Some(IDLE_EXIT), false, &down, true), "a logout is pending");
  assert!(unused(Some(Duration::ZERO), &down, false));
  assert!(!unused(None, &down, false));
  assert!(!unused(Some(Duration::ZERO), &busy, false));
  assert!(!unused(Some(Duration::ZERO), &down, true));
}

#[test]
fn the_interfaces_are_the_ones_clients_name() {
  assert_eq!(Service1::name().as_str(), INTERFACE_V5);
  assert_eq!(Service2::name().as_str(), INTERFACE_V6);
  block_on(async {
    let front = front(None);
    let mut xml = String::new();
    front.v5.introspect_to_writer(&mut xml, 0);
    assert!(xml.contains(&format!("<method name=\"{STOP_IF_IDLE}\">")), "{xml}");
    assert_eq!(front.v6.protocol_range(), (5, 6));
    assert_eq!(front.v6.version(), crate::cli::VERSION);
  });
}

/// A dbus-daemon of its own, for tests only.
pub(crate) struct PrivateBus {
  _dir: tempfile::TempDir,
  daemon: Child,
  address: String,
}

impl PrivateBus {
  pub(crate) fn start() -> Self {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("bus.conf");
    std::fs::write(
      &config,
      format!(
        "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \
         \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\
         <busconfig><type>session</type><listen>unix:path={}</listen>\
         <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
         <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
        dir.path().join("bus").display()
      ),
    )
    .unwrap();
    let mut daemon = Command::new("dbus-daemon")
      .arg(format!("--config-file={}", config.display()))
      .args(["--nofork", "--print-address=1"])
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::null())
      .spawn()
      .expect("dbus-daemon, which runs the private bus of the D-Bus tests");
    let mut address = String::new();
    BufReader::new(daemon.stdout.take().unwrap())
      .read_line(&mut address)
      .unwrap();
    Self {
      _dir: dir,
      daemon,
      address: address.trim().to_string(),
    }
  }

  pub(crate) async fn connect(&self) -> zbus::Connection {
    zbus::connection::Builder::address(self.address.as_str())
      .build()
      .await
      .unwrap()
  }
}

impl Drop for PrivateBus {
  fn drop(&mut self) {
    let _ = self.daemon.kill();
    let _ = self.daemon.wait();
  }
}

/// The service on a private bus, over the fakes.
async fn service_on(bus: &PrivateBus, rig: &Rig) -> Arc<Core> {
  let conn = bus.connect().await;
  let core = Core::new(rig.machine.clone(), Gate::Session(conn.clone()), true);
  serve(&conn, &core).await.unwrap();
  tokio::spawn(watch_controller(conn.clone(), Arc::clone(&core)));
  let broadcasting = Arc::clone(&core);
  tokio::spawn(async move { broadcast(&conn, &broadcasting).await });
  core
}

async fn signals(conn: &zbus::Connection, interface: &str, member: &str) -> zbus::MessageStream {
  let rule = zbus::MatchRule::builder()
    .msg_type(zbus::message::Type::Signal)
    .interface(interface)
    .member(member)
    .build()
    .unwrap();
  zbus::MessageStream::for_match_rule(rule, conn, None).await.unwrap()
}

async fn invoke<B>(conn: &zbus::Connection, interface: &str, member: &str, body: &B) -> zbus::Result<Message>
where
  B: serde::Serialize + zbus::zvariant::DynamicType,
{
  conn
    .call_method(Some(BUS_NAME), OBJ_PATH, Some(interface), member, body)
    .await
}

fn error_name(error: &zbus::Error) -> String {
  use zbus::DBusError as _;
  match error {
    zbus::Error::MethodError(name, ..) => name.to_string(),
    zbus::Error::FDO(error) => error.name().to_string(),
    other => panic!("{other}"),
  }
}

/// The signal bodies received until one satisfies `until`.
async fn receive(stream: &mut zbus::MessageStream, seen: &mut Vec<String>, until: impl Fn(&str) -> bool) {
  let wait = async {
    while let Some(Ok(message)) = stream.next().await {
      let body: String = message.body().deserialize().unwrap();
      let done = until(&body);
      seen.push(body);
      if done {
        return;
      }
    }
    panic!("the signal stream ended");
  };
  tokio::time::timeout(Duration::from_secs(10), wait)
    .await
    .unwrap_or_else(|_| panic!("no such signal; received {seen:?}"));
}

fn v5_kind(json: &str) -> String {
  match serde_json::from_str::<serde_json::Value>(json).unwrap() {
    serde_json::Value::String(kind) => kind,
    serde_json::Value::Object(object) => object.keys().next().unwrap().clone(),
    other => panic!("{other}"),
  }
}

/// R9: a v5 and a v6 client on one bus share one attempt; the v5 client
/// never receives JSON it cannot decode, nor a v5 state twice in a row.
#[test]
fn r9_v5_and_v6_clients_share_one_attempt() {
  block_on(async {
    let bus = PrivateBus::start();
    let rig = fake::rig(false);
    let core = service_on(&bus, &rig).await;
    let gui5 = bus.connect().await;
    let gui6 = bus.connect().await;
    let mut v5_stream = signals(&gui5, INTERFACE_V5, "VpnStateChanged").await;
    let mut v6_stream = signals(&gui6, INTERFACE_V6, "StateChanged").await;
    let (mut v5_seen, mut v6_seen) = (Vec::new(), Vec::new());
    invoke(&gui5, INTERFACE_V5, "Status", &()).await.unwrap();
    invoke(&gui6, INTERFACE_V6, "State", &()).await.unwrap();

    invoke(&gui5, INTERFACE_V5, "ConnectAuth", &(v5_sign_in(),))
      .await
      .unwrap();
    rig.step(Step::Mfa("Enter the code".into()));
    receive(&mut v5_stream, &mut v5_seen, |json| v5_kind(json) == "mfaChallenge").await;
    let once = bus.connect().await;
    invoke(&once, INTERFACE_V5, "SubmitMfa", &("123456",)).await.unwrap();
    drop(once);
    rig.step(Step::Gateway);
    receive(&mut v5_stream, &mut v5_seen, |json| v5_kind(json) == "gatewaySelect").await;
    let error = invoke(&gui6, INTERFACE_V6, "ConnectAuth", &(v6_sign_in(),))
      .await
      .unwrap_err();
    assert_eq!(error_name(&error), "io.github.techneut92.GPService2.Error.Busy");
    let error = invoke(&gui6, INTERFACE_V6, "Answer", &(1u64, "{\"kind\":\"gatewayAuto\"}"))
      .await
      .unwrap_err();
    assert_eq!(
      error_name(&error),
      "io.github.techneut92.GPService2.Error.NotController"
    );
    let once = bus.connect().await;
    invoke(&once, INTERFACE_V5, "SelectGateway", &("gw2.example.com",))
      .await
      .unwrap();
    drop(once);
    rig.step(Step::Succeed);
    receive(&mut v6_stream, &mut v6_seen, |json| json.contains("\"connecting\"")).await;
    rig.tunnel(fake::up("tun0"));
    receive(&mut v5_stream, &mut v5_seen, |json| v5_kind(json) == "connected").await;
    let statistics = invoke(&gui6, INTERFACE_V6, "Statistics", &()).await.unwrap();
    assert_ne!(statistics.body().deserialize::<String>().unwrap(), "null");
    invoke(&gui5, INTERFACE_V5, "Disconnect", &()).await.unwrap();
    receive(&mut v5_stream, &mut v5_seen, |json| v5_kind(json) == "disconnected").await;
    receive(&mut v6_stream, &mut v6_seen, |json| json.contains("\"disconnected\"")).await;
    assert_eq!(rig.log.lock().unwrap().answers, ["mfa:123456", "gw:gw2.example.com"]);

    let reply = invoke(&gui6, INTERFACE_V6, "ConnectAuth", &(v6_sign_in(),))
      .await
      .unwrap();
    let attempt: u64 = reply.body().deserialize().unwrap();
    assert_eq!(attempt, 2);
    rig.step(Step::AuthRequired);
    receive(&mut v6_stream, &mut v6_seen, |json| json.contains("authRequired")).await;
    let id = rig.prompt_id().unwrap();
    let details = invoke(&gui6, INTERFACE_V6, "PromptDetails", &(id,)).await.unwrap();
    assert!(details.body().deserialize::<String>().unwrap().contains(SAML_SENTINEL));
    let error = invoke(&gui5, INTERFACE_V6, "PromptDetails", &(id,)).await.unwrap_err();
    assert_eq!(
      error_name(&error),
      "io.github.techneut92.GPService2.Error.NotController"
    );

    drop(v6_stream);
    drop(gui6);
    receive(&mut v5_stream, &mut v5_seen, |json| v5_kind(json) == "disconnected").await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while kind(&rig.machine.current()) != "disconnected" {
      assert!(Instant::now() < deadline, "the attempt outlived its controller");
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
      rig.machine.current().state,
      VpnState::Disconnected {
        reason: DisconnectReason::ControllerLost
      }
    );

    for json in &v5_seen {
      let decoded: v5::VpnState = serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
      assert_eq!(&serde_json::to_string(&decoded).unwrap(), json);
      for v6_only in ["\"kind\"", "promptId", "\"attempt\""] {
        assert!(!json.contains(v6_only), "{json}");
      }
    }
    assert!(v5_seen.windows(2).all(|pair| pair[0] != pair[1]), "{v5_seen:?}");
    for json in &v6_seen {
      let _: ServiceState = serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
    }
    assert!(core.clients().watched.is_none());
  });
}

/// What GP Client 1.6.1 shows for a v5 state, at a fixed `now` before the
/// session expiry. `Connecting` shows nothing new: 1.6.1 shows it from the
/// click on, with prompts over it.
fn shown(json: &str) -> Option<String> {
  const NOW: u64 = 1_600_000_000;
  let state: v5::VpnState = serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"));
  let server = |gateway: &v5::Gateway| (gateway.name().to_string(), gateway.server().to_string());
  Some(match state {
    v5::VpnState::Connecting(_) => return None,
    v5::VpnState::MfaChallenge(challenge) => format!("mfa {}", challenge.message()),
    v5::VpnState::GatewaySelect(offer) => format!(
      "pick {} of {:?}",
      offer.gateway().server(),
      offer.gateways().iter().map(server).collect::<Vec<_>>()
    ),
    v5::VpnState::Connected(info) => {
      let expires_at = info.session_info().and_then(|session| {
        session
          .user_expires
          .map(u64::from)
          .filter(|&at| at > NOW)
          .or_else(|| session.lifetime_secs.map(|lifetime| NOW + u64::from(lifetime)))
      });
      format!(
        "connected {} {:?} {expires_at:?} {:?} {:?}",
        info.info().portal(),
        server(info.info().gateway()),
        info.tun_iface(),
        info.ipv4().or(info.ipv6())
      )
    }
    v5::VpnState::Reconnecting(_) => "reconnecting".to_string(),
    v5::VpnState::Disconnecting => "disconnecting".to_string(),
    v5::VpnState::Disconnected(reason) => format!("disconnected {reason:?}"),
  })
}

fn shown_all<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<String> {
  let mut shown_all: Vec<String> = lines.into_iter().filter_map(shown).collect();
  shown_all.dedup();
  shown_all
}

fn portal_gateways() -> Vec<Gateway> {
  [
    ("EU-West", "gw1.example.com"),
    ("US-East", "gw2.example.com"),
    ("Fallback", "gw3.example.com:8443"),
  ]
  .into_iter()
  .map(|(name, address)| Gateway {
    name: name.to_string(),
    address: address.to_string(),
  })
  .collect()
}

fn tunnel_up() -> TunnelEvent {
  let TunnelEvent::Up(up) = fake::up("tun0") else {
    unreachable!()
  };
  let mut tunnel = up.tunnel;
  tunnel.ipv4 = Some(TunnelAddress {
    address: "10.0.0.2".into(),
    prefix_length: 32,
  });
  tunnel.ipv6 = Some(TunnelAddress {
    address: "fd00::2".into(),
    prefix_length: 128,
  });
  TunnelEvent::Up(Box::new(TunnelUp {
    tunnel,
    transport: TunnelTransport::Esp,
    session: Some(SessionInfo {
      expires_at: Some(1_700_000_000),
      lifetime_warning: Some(SessionWarning {
        prior_secs: 1_800,
        message: "Your session expires in 30 minutes".into(),
      }),
      inactivity_warning: None,
      admin_logout_message: None,
      can_extend: true,
      extension: Extension::None,
    }),
  }))
}

/// A portal sign-in with MFA, a gateway choice, a reconnect and a
/// disconnect, as GP Client 1.6.1 drives it: it shows what it showed with
/// the 1.6.1 backend, whose signals the fixture holds.
#[test]
fn gp_client_1_6_1_shows_what_it_showed_with_the_1_6_1_backend() {
  block_on(async {
    let bus = PrivateBus::start();
    let rig = fake::rig(false);
    let _core = service_on(&bus, &rig).await;
    let gui = bus.connect().await;
    let mut stream = signals(&gui, INTERFACE_V5, "VpnStateChanged").await;
    let mut seen = Vec::new();
    let status = invoke(&gui, INTERFACE_V5, "Status", &()).await.unwrap();
    let first: String = status.body().deserialize().unwrap();

    let mut sign_in = v5_request(v5::AuthCredential::Saml {
      username: "user@example.com".into(),
      prelogin_cookie: None,
      portal_userauthcookie: Some("cookie".into()),
    });
    sign_in.ignore_tls_errors = false;
    invoke(
      &gui,
      INTERFACE_V5,
      "ConnectAuth",
      &(serde_json::to_string(&sign_in).unwrap(),),
    )
    .await
    .unwrap();
    rig.step(Step::Mfa("Enter the code from your token".into()));
    receive(&mut stream, &mut seen, |json| v5_kind(json) == "mfaChallenge").await;
    let once = bus.connect().await;
    invoke(&once, INTERFACE_V5, "SubmitMfa", &("123456",)).await.unwrap();
    drop(once);
    let gateways = portal_gateways();
    rig.step(Step::Choose(gateways[0].address.clone(), gateways.clone()));
    receive(&mut stream, &mut seen, |json| v5_kind(json) == "gatewaySelect").await;
    let once = bus.connect().await;
    invoke(&once, INTERFACE_V5, "SelectGateway", &(gateways[1].address.as_str(),))
      .await
      .unwrap();
    drop(once);
    rig.step(Step::SignedIn(gateways[1].clone(), gateways.clone()));
    receive(&mut stream, &mut seen, |json| json.contains("gw2.example.com")).await;
    for (event, kind) in [
      (tunnel_up(), "connected"),
      (
        TunnelEvent::Reconnecting {
          retry: 1,
          gives_up_at: 1_700_000_600,
        },
        "reconnecting",
      ),
      (tunnel_up(), "connected"),
    ] {
      assert!(rig.tunnel(event));
      receive(&mut stream, &mut seen, |json| v5_kind(json) == kind).await;
    }
    invoke(&gui, INTERFACE_V5, "Disconnect", &()).await.unwrap();
    receive(&mut stream, &mut seen, |json| v5_kind(json) == "disconnected").await;
    assert_eq!(rig.log.lock().unwrap().answers, ["mfa:123456", "gw:gw2.example.com"]);

    let fixture = include_str!("../../testdata/v5_connect_scenario.txt");
    let then: Vec<&str> = fixture
      .lines()
      .take(1)
      .filter_map(|line| line.strip_prefix("Status "))
      .chain(fixture.lines().filter_map(|line| line.strip_prefix("VpnStateChanged ")))
      .collect();
    let now: Vec<&str> = std::iter::once(first.as_str())
      .chain(seen.iter().map(String::as_str))
      .collect();
    assert_eq!(shown_all(now), shown_all(then));
    let last = invoke(&gui, INTERFACE_V5, "Status", &()).await.unwrap();
    assert_eq!(last.body().deserialize::<String>().unwrap(), *seen.last().unwrap());
  });
}

#[test]
fn connected_info_keeps_what_gp_client_1_6_1_reads() {
  let info: ConnectedInfo = crate::compat_v5::tests::connected_info(Some(crate::compat_v5::tests::session()));
  let json = serde_json::to_string(&crate::compat_v5::state(&ServiceState {
    attempt: 1,
    state: VpnState::Connected { info: Box::new(info) },
  }))
  .unwrap();
  assert_eq!(
    shown(&json).unwrap(),
    "connected vpn.example.com (\"GW 2\", \"gw2.example.com\") Some(1700043200) Some(\"tun0\") Some(\"10.0.0.2\")"
  );
}
