//! R1: gpservice in system mode on a private bus, whose polkit stub denies
//! every check. Every member of both interfaces has a row here; a member
//! without one fails the test.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use common::{OBJ_PATH, PrivateBus, Service, V5, V6, call, error_name, runtime};
use zbus::{OwnedVariant, Str};
use zbus_polkit::policykit1::AuthorizationResult;

const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
const NOT_AUTHORIZED: &str = "io.github.techneut92.GPService2.Error.NotAuthorized";

/// What an unauthorised caller gets from a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
  Error(&'static str),
  Reply,
  Property,
  Signal,
}

fn table() -> BTreeMap<(&'static str, &'static str), Expect> {
  use Expect::*;
  BTreeMap::from([
    ((V5, "Connect"), Error(ACCESS_DENIED)),
    ((V5, "ConnectAuth"), Error(ACCESS_DENIED)),
    ((V5, "Disconnect"), Error(ACCESS_DENIED)),
    ((V5, "Probe"), Error(ACCESS_DENIED)),
    ((V5, "ResendMfa"), Error(ACCESS_DENIED)),
    ((V5, "SelectGateway"), Error(ACCESS_DENIED)),
    ((V5, "Status"), Error(ACCESS_DENIED)),
    ((V5, "StopIfIdle"), Error(ACCESS_DENIED)),
    ((V5, "SubmitMfa"), Error(ACCESS_DENIED)),
    ((V5, "VpnStateChanged"), Signal),
    ((V6, "Answer"), Error(NOT_AUTHORIZED)),
    ((V6, "ConnectAuth"), Error(NOT_AUTHORIZED)),
    ((V6, "Disconnect"), Error(NOT_AUTHORIZED)),
    ((V6, "ExtendSession"), Error(NOT_AUTHORIZED)),
    ((V6, "Probe"), Error(NOT_AUTHORIZED)),
    ((V6, "PromptDetails"), Error(NOT_AUTHORIZED)),
    ((V6, "TakeIssuedSignIn"), Error(NOT_AUTHORIZED)),
    ((V6, "State"), Reply),
    ((V6, "Statistics"), Reply),
    ((V6, "VpncScripts"), Reply),
    ((V6, "ProtocolRange"), Property),
    ((V6, "Version"), Property),
    ((V6, "StateChanged"), Signal),
  ])
}

/// A polkit that refuses, and the actions it was asked about.
struct Polkit {
  asked: Arc<Mutex<Vec<String>>>,
}

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Polkit {
  async fn check_authorization(
    &self,
    _subject: (String, HashMap<String, OwnedVariant>),
    action_id: String,
    _details: HashMap<String, String>,
    _flags: u32,
    _cancellation_id: String,
  ) -> AuthorizationResult<'static> {
    self.asked.lock().unwrap().push(action_id);
    AuthorizationResult {
      is_authorized: false,
      is_challenge: false,
      details: HashMap::<Str<'static>, Str<'static>>::new(),
    }
  }
}

/// A member of the introspection: its kind, and the signature of its input.
#[derive(Debug)]
struct Member {
  kind: &'static str,
  input: String,
}

fn attribute(tag: &str, name: &str) -> Option<String> {
  let start = tag.find(&format!("{name}=\""))? + name.len() + 2;
  let len = tag[start..].find('"')?;
  Some(tag[start..start + len].to_string())
}

/// The members of `interface` in introspection `xml`.
fn members(xml: &str, interface: &str) -> BTreeMap<String, Member> {
  let open = format!("<interface name=\"{interface}\">");
  let start = xml.find(&open).unwrap_or_else(|| panic!("{interface} missing: {xml}")) + open.len();
  let body = &xml[start..start + xml[start..].find("</interface>").unwrap()];
  let mut members = BTreeMap::new();
  let mut current: Option<String> = None;
  for tag in body.split('<').map(str::trim).filter(|tag| !tag.is_empty()) {
    let kind = ["method", "signal", "property"]
      .into_iter()
      .find(|kind| tag.starts_with(&format!("{kind} ")));
    if let Some(kind) = kind {
      let name = attribute(tag, "name").unwrap();
      members.insert(
        name.clone(),
        Member {
          kind,
          input: String::new(),
        },
      );
      current = (kind == "method" && !tag.ends_with("/>")).then_some(name);
    } else if tag.starts_with("arg ")
      && let Some(name) = &current
      && attribute(tag, "direction").as_deref() != Some("out")
    {
      members.get_mut(name).unwrap().input += &attribute(tag, "type").unwrap();
    } else if tag.starts_with("/method") {
      current = None;
    }
  }
  members
}

/// Call `member` with harmless arguments of its input signature.
async fn invoke(conn: &zbus::Connection, interface: &str, member: &str, input: &str) -> zbus::Result<zbus::Message> {
  match input {
    "" => call(conn, interface, member, &()).await,
    "s" => call(conn, interface, member, &("{}",)).await,
    "t" => call(conn, interface, member, &(1u64,)).await,
    "ts" => call(conn, interface, member, &(1u64, "{}")).await,
    other => panic!("{interface}.{member}: no harmless arguments for the signature {other:?}"),
  }
}

#[test]
fn r1_every_member_refuses_a_caller_polkit_refuses() {
  runtime().block_on(async {
    let bus = PrivateBus::start();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let _polkit = zbus::connection::Builder::address(bus.address.as_str())
      .name("org.freedesktop.PolicyKit1")
      .serve_at(
        "/org/freedesktop/PolicyKit1/Authority",
        Polkit {
          asked: Arc::clone(&asked),
        },
      )
      .build()
      .await
      .unwrap();
    let service = Service::start(&bus, false).await;
    let client = bus.connect().await;

    let xml: String = client
      .call_method(
        Some(common::BUS_NAME),
        OBJ_PATH,
        Some("org.freedesktop.DBus.Introspectable"),
        "Introspect",
        &(),
      )
      .await
      .unwrap()
      .body()
      .deserialize()
      .unwrap();
    let table = table();
    let mut gated = 0;
    for interface in [V5, V6] {
      let found = members(&xml, interface);
      for name in found.keys() {
        assert!(
          table.contains_key(&(interface, name.as_str())),
          "{interface}.{name} has no row in the R1 table"
        );
      }
      for (&(of, name), &expect) in table.iter().filter(|((of, _), _)| *of == interface) {
        let member = found
          .get(name)
          .unwrap_or_else(|| panic!("{of}.{name} is in the table but not served"));
        match expect {
          Expect::Error(error) => {
            assert_eq!(member.kind, "method", "{of}.{name}");
            let result = invoke(&client, of, name, &member.input).await;
            let refused = result.expect_err(&format!("{of}.{name} answered an unauthorised caller"));
            assert_eq!(error_name(&refused), error, "{of}.{name}: {refused}");
            gated += 1;
          }
          Expect::Reply => {
            assert_eq!(member.kind, "method", "{of}.{name}");
            invoke(&client, of, name, &member.input)
              .await
              .unwrap_or_else(|err| panic!("{of}.{name}: {err}"));
          }
          Expect::Property => {
            assert_eq!(member.kind, "property", "{of}.{name}");
            call(&client, "org.freedesktop.DBus.Properties", "Get", &(of, name))
              .await
              .unwrap_or_else(|err| panic!("{of}.{name}: {err}"));
          }
          Expect::Signal => assert_eq!(member.kind, "signal", "{of}.{name}"),
        }
      }
    }

    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), gated, "one polkit check per gated call: {asked:?}");
    assert!(
      asked
        .iter()
        .all(|action| action == "io.github.techneut92.gpservice.manage"),
      "{asked:?}"
    );

    let state: String = call(&client, V6, "State", &())
      .await
      .unwrap()
      .body()
      .deserialize()
      .unwrap();
    let state: gp_protocol::ServiceState = serde_json::from_str(&state).unwrap();
    assert_eq!(state.attempt, 0, "a refused call started an attempt");
    drop(service);
  });
}
