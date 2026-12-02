//! The Linux Secret Service's `Unattended` backend (design 0013,
//! "Backends and dependencies"; PRF-7c): one item per key, made in the
//! default collection, found by two attributes, the service and the
//! item's id, through `secret-service`'s blocking API on the session bus.
//!
//! - **The connection** is the session bus main's environment names
//!   (`DBUS_SESSION_BUS_ADDRESS`, else `$XDG_RUNTIME_DIR/bus`), and a
//!   `dh-ietf1024-sha256-aes128-cbc-pkcs7` session, so the key crosses the
//!   bus encrypted. **No session bus, or no Secret Service on it** (the
//!   name has no owner, and nothing can be started for it) is
//!   `unavailable`/`no_service`, a definitive answer (design 0013, T2):
//!   it is only ever given before any call that could store an item.
//! - **Search before create** (T7): `CreateItem` with `replace` false
//!   doesn't refuse an item with the same attributes, it adds a second. So
//!   `create` first searches every collection by the two attributes, and
//!   an item already there is `backend`/`duplicate`, as the Keychain's
//!   `duplicate`. `open` takes exactly one item: two are `duplicate` too,
//!   since neither can be told for the key. `forget` removes every match.
//! - **A locked collection** asks to be unlocked: the Secret Service shows
//!   its prompt, which may wait until main's deadline (60 s for `create`
//!   and `open`, 10 s for `forget`), and a dismissed prompt is `cancelled`
//!   (0013). gnome-keyring without a prompter dismisses at once.
//! - **What else maps where:** no default collection is
//!   `unavailable`/`no_collection`; the service gone mid-call (its
//!   connection closed, no reply, a prompt left unanswered as it went) is
//!   `unavailable`/`disconnected`; an object removed under the call is
//!   `not_found`; still locked, or refused by the bus's policy, is
//!   `denied`; an item whose secret isn't 32 bytes is
//!   `invalidated`/`item_form`, as the Keychain's. Anything else is
//!   `backend`/`status` (`session` before the session opened). None of these
//!   is definitive: each may have followed a call that stored an item.
//! - **Its unsafe** stays inside `secret-service` and zbus, as D6 accepted
//!   for `landlock`. Their buffers hold copies of the key that they free
//!   unwiped: the helper exits right after, as with Core Foundation's on
//!   macOS.

use std::collections::HashMap;

use fc_keystore::{BackendError, Blob, ItemId, KeyStoreError, Policy};
use secret_service::EncryptionType;
use secret_service::blocking::{Item, SecretService};
use zeroize::Zeroizing;

use super::Answer;
use super::helper::OsStore;

/// The items' `service` attribute: every Freedom key-store item has it,
/// and the item's id as its `item` attribute. The macOS Keychain's items
/// have the same service.
pub const SERVICE: &str = "baby.freedom.keystore";
/// The attributes' names.
pub const SERVICE_ATTRIBUTE: &str = "service";
pub const ITEM_ATTRIBUTE: &str = "item";
/// What a keyring manager shows as the item's name.
const LABEL: &str = "Freedom key store";
/// The secret's content type: 32 raw bytes.
const CONTENT_TYPE: &str = "application/octet-stream";

/// The session bus's Secret Service, through `secret-service`.
pub struct SecretServiceStore;

impl OsStore for SecretServiceStore {
    /// The Secret Service keeps the item: no blob.
    fn create(&self, policy: Policy, item: ItemId, key: &[u8; 32]) -> Result<Option<Blob>, Answer> {
        unattended(policy)?;
        let service = connect()?;
        let id = item.hex();
        if !found(&service, &id)?.is_empty() {
            return Err(Answer::failed(backend("duplicate"), "duplicate"));
        }
        let collection = service
            .get_default_collection()
            .map_err(|error| match error {
                secret_service::Error::NoResult => {
                    Answer::failed(super::unavailable("no_collection"), "no_collection")
                }
                other => answer(&other),
            })?;
        if collection.is_locked().map_err(|e| answer(&e))? {
            collection.unlock().map_err(|e| answer(&e))?;
        }
        collection
            .create_item(LABEL, attributes(&id), key, false, CONTENT_TYPE)
            .map(|_| None)
            .map_err(|e| answer(&e))
    }

    /// Found by its id: the helper passes no blob here.
    fn open(
        &self,
        policy: Policy,
        item: ItemId,
        _blob: Option<&Blob>,
    ) -> Result<Zeroizing<[u8; 32]>, Answer> {
        unattended(policy)?;
        let service = connect()?;
        let id = item.hex();
        let mut found = found(&service, &id)?;
        let Some((item, locked)) = found.pop() else {
            return Err(not_found());
        };
        if !found.is_empty() {
            return Err(Answer::failed(backend("duplicate"), "duplicate"));
        }
        if locked {
            item.unlock().map_err(|e| answer(&e))?;
        }
        let secret = Zeroizing::new(item.get_secret().map_err(|e| answer(&e))?);
        // Anything but 32 bytes isn't a key this backend made.
        let mut key = Zeroizing::new([0u8; 32]);
        if secret.len() != key.len() {
            return Err(Answer::failed(KeyStoreError::Invalidated, "item_form"));
        }
        key.copy_from_slice(&secret);
        Ok(key)
    }

    /// Every item with the id removed; none is `not_found`.
    fn forget(&self, policy: Policy, item: ItemId) -> Result<(), Answer> {
        unattended(policy)?;
        let service = connect()?;
        let found = found(&service, &item.hex())?;
        if found.is_empty() {
            return Err(not_found());
        }
        for (item, locked) in found {
            if locked {
                item.unlock().map_err(|e| answer(&e))?;
            }
            item.delete().map_err(|e| answer(&e))?;
        }
        Ok(())
    }
}

/// The two attributes that find the item `id`.
fn attributes(id: &str) -> HashMap<&str, &str> {
    HashMap::from([(SERVICE_ATTRIBUTE, SERVICE), (ITEM_ATTRIBUTE, id)])
}

/// Every item with the id `id`, in any collection, and whether it is
/// locked.
fn found<'a>(service: &'a SecretService<'a>, id: &str) -> Result<Vec<(Item<'a>, bool)>, Answer> {
    let found = service
        .search_items(attributes(id))
        .map_err(|e| answer(&e))?;
    Ok(found
        .unlocked
        .into_iter()
        .map(|item| (item, false))
        .chain(found.locked.into_iter().map(|item| (item, true)))
        .collect())
}

/// The session bus's Secret Service, with an encrypted session. Nothing
/// before this can store an item, so its failures to reach one are
/// `no_service`.
fn connect() -> Result<SecretService<'static>, Answer> {
    SecretService::connect(EncryptionType::Dh).map_err(|error| {
        if no_service(&error) {
            Answer::failed(super::unavailable("no_service"), "no_service")
        } else {
            Answer::failed(backend("session"), "session")
        }
    })
}

/// Only `Unattended` here: Linux has no OS binding to the user's presence
/// (0013). The helper checks first; this is the backend's own refusal.
fn unattended(policy: Policy) -> Result<(), Answer> {
    match policy {
        Policy::Unattended => Ok(()),
        Policy::UserPresence => Err(Answer::failed(
            super::unavailable("unsupported"),
            "unsupported",
        )),
    }
}

fn backend(reason: &'static str) -> KeyStoreError {
    KeyStoreError::Backend(BackendError::new(reason))
}

fn not_found() -> Answer {
    Answer::Failed {
        error: KeyStoreError::NotFound,
        reason: None,
    }
}

/// The D-Bus error's name, for an error the bus or the service answered.
fn dbus_name(error: &secret_service::Error) -> Option<String> {
    use zbus::DBusError as _;
    match error {
        secret_service::Error::Zbus(zbus::Error::MethodError(name, _, _)) => {
            Some(name.as_str().to_owned())
        }
        secret_service::Error::Zbus(zbus::Error::FDO(fdo)) => Some(fdo.name().as_str().to_owned()),
        secret_service::Error::ZbusFdo(fdo) => Some(fdo.name().as_str().to_owned()),
        _ => None,
    }
}

/// Whether connecting failed for want of a session bus or a Secret Service
/// on it: no address, no socket, a bus that refused the connection or its
/// handshake, or a name with no owner that the bus can't start.
fn no_service(error: &secret_service::Error) -> bool {
    match error {
        secret_service::Error::Unavailable => true,
        secret_service::Error::Zbus(
            zbus::Error::Address(_)
            | zbus::Error::InputOutput(_)
            | zbus::Error::Connection(..)
            | zbus::Error::Handshake(_),
        ) => true,
        _ => dbus_name(error).is_some_and(|name| {
            matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.ServiceUnknown"
                    | "org.freedesktop.DBus.Error.NameHasNoOwner"
            ) || name.starts_with("org.freedesktop.DBus.Error.Spawn.")
        }),
    }
}

/// The answer for a failure after the session opened.
fn answer(error: &secret_service::Error) -> Answer {
    match error {
        secret_service::Error::Prompt => Answer::failed(KeyStoreError::Cancelled, "dismissed"),
        secret_service::Error::PromptDisconnected
        | secret_service::Error::Zbus(zbus::Error::InputOutput(_)) => {
            Answer::failed(super::unavailable("disconnected"), "disconnected")
        }
        secret_service::Error::Locked => Answer::failed(KeyStoreError::Denied, "locked"),
        _ => match dbus_name(error).as_deref() {
            Some(
                "org.freedesktop.Secret.Error.NoSuchObject"
                | "org.freedesktop.DBus.Error.UnknownObject"
                | "org.freedesktop.DBus.Error.UnknownMethod",
            ) => not_found(),
            Some("org.freedesktop.Secret.Error.IsLocked") => {
                Answer::failed(KeyStoreError::Denied, "locked")
            }
            Some("org.freedesktop.DBus.Error.AccessDenied") => {
                Answer::failed(KeyStoreError::Denied, "access_denied")
            }
            Some(
                "org.freedesktop.DBus.Error.NoReply"
                | "org.freedesktop.DBus.Error.Disconnected"
                | "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner",
            ) => Answer::failed(super::unavailable("disconnected"), "disconnected"),
            _ => Answer::failed(backend("status"), "status"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(answer: &Answer) -> (&'static str, Option<&str>) {
        let Answer::Failed { error, reason } = answer else {
            panic!("not a failure: {answer:?}");
        };
        (error.code(), reason.as_deref())
    }

    fn io(kind: std::io::ErrorKind) -> secret_service::Error {
        secret_service::Error::Zbus(zbus::Error::InputOutput(std::sync::Arc::new(
            std::io::Error::from(kind),
        )))
    }

    fn fdo(error: zbus::fdo::Error) -> secret_service::Error {
        secret_service::Error::ZbusFdo(error)
    }

    /// Only a session bus or Secret Service that can't be reached is
    /// `no_service`, the definitive answer; the rest of connecting's
    /// failures aren't.
    #[test]
    fn only_no_bus_or_no_service_is_no_service() {
        for error in [
            secret_service::Error::Unavailable,
            io(std::io::ErrorKind::NotFound),
            io(std::io::ErrorKind::ConnectionRefused),
            io(std::io::ErrorKind::PermissionDenied),
            secret_service::Error::Zbus(zbus::Error::Address("x".into())),
            secret_service::Error::Zbus(zbus::Error::Handshake("x".into())),
            fdo(zbus::fdo::Error::ServiceUnknown("x".into())),
            fdo(zbus::fdo::Error::NameHasNoOwner("x".into())),
            fdo(zbus::fdo::Error::SpawnExecFailed("x".into())),
            fdo(zbus::fdo::Error::SpawnServiceNotFound("x".into())),
            secret_service::Error::Zbus(zbus::Error::FDO(Box::new(
                zbus::fdo::Error::ServiceUnknown("x".into()),
            ))),
        ] {
            assert!(no_service(&error), "{error}");
        }
        for error in [
            secret_service::Error::Crypto("x"),
            secret_service::Error::Prompt,
            secret_service::Error::NoResult,
            fdo(zbus::fdo::Error::NotSupported("x".into())),
            fdo(zbus::fdo::Error::AccessDenied("x".into())),
            fdo(zbus::fdo::Error::Failed("x".into())),
            secret_service::Error::Zbus(zbus::Error::InvalidReply),
        ] {
            assert!(!no_service(&error), "{error}");
        }
    }

    /// A dismissed prompt is `cancelled` (0013); the service gone is
    /// `disconnected`, never the definitive `no_service`.
    #[test]
    fn failures_after_the_session_map_to_their_answers() {
        for (error, expected) in [
            (
                secret_service::Error::Prompt,
                ("cancelled", Some("dismissed")),
            ),
            (
                secret_service::Error::PromptDisconnected,
                ("unavailable", Some("disconnected")),
            ),
            (
                io(std::io::ErrorKind::BrokenPipe),
                ("unavailable", Some("disconnected")),
            ),
            (
                fdo(zbus::fdo::Error::NoReply("x".into())),
                ("unavailable", Some("disconnected")),
            ),
            (
                fdo(zbus::fdo::Error::ServiceUnknown("x".into())),
                ("unavailable", Some("disconnected")),
            ),
            (secret_service::Error::Locked, ("denied", Some("locked"))),
            (
                fdo(zbus::fdo::Error::AccessDenied("x".into())),
                ("denied", Some("access_denied")),
            ),
            (
                fdo(zbus::fdo::Error::UnknownObject("x".into())),
                ("not_found", None),
            ),
            (
                secret_service::Error::Crypto("x"),
                ("backend", Some("status")),
            ),
            (secret_service::Error::NoResult, ("backend", Some("status"))),
        ] {
            assert_eq!(code(&answer(&error)), expected, "{error}");
        }
    }
}
