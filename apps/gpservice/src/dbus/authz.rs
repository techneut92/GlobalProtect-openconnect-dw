//! The one authorization path of both interfaces: polkit action
//! [`POLKIT_ACTION`], then the caller's uid from the bus. Each interface
//! names the refusal its own way.

use std::collections::HashMap;
#[cfg(test)]
use std::sync::Arc;

use log::warn;
#[cfg(test)]
use tokio::sync::Notify;
use zbus::message::Header;
use zbus_polkit::policykit1::{AuthorityProxy, CheckAuthorizationFlags, Subject};

use crate::guard::Caller;

pub(crate) const POLKIT_ACTION: &str = "io.github.techneut92.gpservice.manage";

/// A refused caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Denied;

/// How callers are admitted, fixed at startup by the bus the service is on.
pub(crate) enum Gate {
  /// System bus: polkit authorises the caller.
  Polkit(zbus::Connection),
  /// `GP_DBUS_SESSION` development mode: no polkit on the session bus.
  Session(zbus::Connection),
  /// Tests: admit as this uid, or refuse.
  #[cfg(test)]
  Fixed(Arc<std::sync::Mutex<Option<u32>>>),
  /// Tests: admit as this uid, or refuse, once notified, like a polkit prompt.
  #[cfg(test)]
  Prompt(Arc<Notify>, Option<u32>),
}

impl Gate {
  /// Admit the caller of a gated member, identified by the Unix uid the bus
  /// reports for its connection, or refuse it.
  pub(crate) async fn admit(&self, header: &Header<'_>) -> Result<Caller, Denied> {
    #[cfg(test)]
    if let Gate::Prompt(answered, uid) = self {
      answered.notified().await;
      return uid.map(|uid| Caller { uid }).ok_or(Denied);
    }
    if let Gate::Polkit(conn) = self
      && !authorized(conn, header).await
    {
      return Err(Denied);
    }
    self.identify(header).await
  }

  /// The caller's uid, without polkit, for the ungated members that show
  /// only the caller's own connection.
  pub(crate) async fn identify(&self, header: &Header<'_>) -> Result<Caller, Denied> {
    let conn = match self {
      Gate::Polkit(conn) | Gate::Session(conn) => conn,
      #[cfg(test)]
      Gate::Fixed(uid) => return uid.lock().unwrap().map(|uid| Caller { uid }).ok_or(Denied),
      #[cfg(test)]
      Gate::Prompt(_, uid) => return uid.map(|uid| Caller { uid }).ok_or(Denied),
    };
    let sender = header.sender().ok_or(Denied)?;
    let dbus = zbus::fdo::DBusProxy::new(conn).await.map_err(|err| {
      warn!("cannot reach the bus to check the caller: {err}");
      Denied
    })?;
    let uid = dbus
      .get_connection_unix_user(sender.clone().into())
      .await
      .map_err(|err| {
        warn!("cannot determine the uid of {sender}: {err}");
        Denied
      })?;
    Ok(Caller { uid })
  }
}

async fn authorized(conn: &zbus::Connection, header: &Header<'_>) -> bool {
  let Ok(authority) = AuthorityProxy::new(conn).await else {
    return false;
  };
  let Ok(subject) = Subject::new_for_message_header(header) else {
    return false;
  };
  match authority
    .check_authorization(
      &subject,
      POLKIT_ACTION,
      &HashMap::new(),
      CheckAuthorizationFlags::ALLOW_USER_INTERACTION,
      "",
    )
    .await
  {
    Ok(result) => result.is_authorized,
    Err(err) => {
      warn!("polkit check failed: {err}");
      false
    }
  }
}
