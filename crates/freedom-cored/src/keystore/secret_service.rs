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
//!   `unavailable`/`disconnected`; an object removed under the call
//!   (`NoSuchObject`, `UnknownObject`) is `not_found`, but a method the
//!   object doesn't have (`UnknownMethod`) is `backend`/`status`: it
//!   doesn't show the item gone, and a `forget`'s `not_found` would drop
//!   the record that retries it; still locked, or refused by the bus's
//!   policy, is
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
        // A zbus error that secret-service gets through `fdo::Error`, as a
        // proxy's property read gives it (`Item::delete` reads `Locked`
        // first). zbus 5 named it `org.freedesktop.zbus.Error`. zbus 6
        // passes on the name of a D-Bus error it holds, so an item gone
        // between the search and its delete would answer `NoSuchObject`, and
        // a `forget` would count that done though another match may remain.
        // It keeps zbus 5's answer: no name, so `backend`/`status`, which a
        // `forget` retries.
        secret_service::Error::ZbusFdo(zbus::fdo::Error::ZBus(_)) => None,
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
        _ => match dbus_name(error) {
            Some(name) => named(&name),
            None => Answer::failed(backend("status"), "status"),
        },
    }
}

/// The answer for a D-Bus error the bus or the service answered after the
/// session opened, by its name. Only an object that isn't there is
/// `not_found`, which a `forget` counts as done: `UnknownMethod` (the
/// object lacks the method) proves nothing gone, so it is `backend`/
/// `status`, and a `forget` answered so keeps its record (Codex round 1 on
/// #567).
fn named(name: &str) -> Answer {
    match name {
        "org.freedesktop.Secret.Error.NoSuchObject"
        | "org.freedesktop.DBus.Error.UnknownObject" => not_found(),
        "org.freedesktop.Secret.Error.IsLocked" => Answer::failed(KeyStoreError::Denied, "locked"),
        "org.freedesktop.DBus.Error.AccessDenied" => {
            Answer::failed(KeyStoreError::Denied, "access_denied")
        }
        "org.freedesktop.DBus.Error.NoReply"
        | "org.freedesktop.DBus.Error.Disconnected"
        | "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NameHasNoOwner" => {
            Answer::failed(super::unavailable("disconnected"), "disconnected")
        }
        _ => Answer::failed(backend("status"), "status"),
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
                fdo(zbus::fdo::Error::UnknownMethod("x".into())),
                ("backend", Some("status")),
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
    /// The error replies a bus or Secret Service sends, as zbus turns them
    /// into errors for secret-service: since zbus 6 a name that
    /// `zbus::fdo::Error` defines comes as its variant (`Error::FDO`), where
    /// zbus 5 gave a `MethodError`, and any other name still comes as a
    /// `MethodError`. Each maps by its name, whichever shape it has.
    #[test]
    fn a_reply_maps_by_its_name_whichever_shape_zbus_gives_it() {
        let reply = |name: &str| {
            let serial = std::num::NonZeroU32::new(7).unwrap();
            let message = zbus::message::Message::error_for_serial(":1.42", serial, name)
                .build(&("detail",))
                .unwrap();
            secret_service::Error::Zbus(zbus::Error::from(message))
        };
        for (name, fdo, expected) in [
            (
                "org.freedesktop.DBus.Error.UnknownObject",
                true,
                ("not_found", None),
            ),
            (
                "org.freedesktop.Secret.Error.NoSuchObject",
                false,
                ("not_found", None),
            ),
            (
                "org.freedesktop.Secret.Error.IsLocked",
                false,
                ("denied", Some("locked")),
            ),
            (
                "org.freedesktop.DBus.Error.AccessDenied",
                true,
                ("denied", Some("access_denied")),
            ),
            (
                "org.freedesktop.DBus.Error.UnknownMethod",
                true,
                ("backend", Some("status")),
            ),
            (
                "org.freedesktop.DBus.Error.NoReply",
                true,
                ("unavailable", Some("disconnected")),
            ),
        ] {
            let error = reply(name);
            let as_fdo = matches!(error, secret_service::Error::Zbus(zbus::Error::FDO(_)));
            assert_eq!(as_fdo, fdo, "{name}: {error:?}");
            assert_eq!(code(&answer(&error)), expected, "{name}");
        }
        for name in [
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "org.freedesktop.DBus.Error.NameHasNoOwner",
            "org.freedesktop.DBus.Error.Spawn.ServiceNotFound",
        ] {
            assert!(no_service(&reply(name)), "{name}");
        }
        assert!(!no_service(&reply("org.freedesktop.Secret.Error.IsLocked")));
        // The same replies through a property read, as `Item::delete`'s look
        // at `Locked` gets them: the property proxy turns the call's error
        // into an `fdo::Error` (`zbus::fdo::Error::from`). A name that
        // `fdo::Error` defines becomes its variant and answers by its name.
        // Any other name stays a `zbus::Error` inside `fdo::Error::ZBus`,
        // which keeps zbus 5's answer, `backend`/`status`, so a forget whose
        // item went between its search and its delete is tried again.
        for (name, wrapped, expected, service) in [
            (
                "org.freedesktop.Secret.Error.NoSuchObject",
                true,
                ("backend", Some("status")),
                false,
            ),
            (
                "org.freedesktop.Secret.Error.IsLocked",
                true,
                ("backend", Some("status")),
                false,
            ),
            (
                "org.freedesktop.DBus.Error.UnknownObject",
                false,
                ("not_found", None),
                false,
            ),
            (
                "org.freedesktop.DBus.Error.ServiceUnknown",
                false,
                ("unavailable", Some("disconnected")),
                true,
            ),
        ] {
            let secret_service::Error::Zbus(inner) = reply(name) else {
                unreachable!()
            };
            let fdo = zbus::fdo::Error::from(inner);
            let as_zbus = matches!(fdo, zbus::fdo::Error::ZBus(zbus::Error::MethodError(..)));
            assert_eq!(as_zbus, wrapped, "{name}: {fdo:?}");
            let error = secret_service::Error::ZbusFdo(fdo);
            assert_eq!(code(&answer(&error)), expected, "{name}");
            assert_eq!(no_service(&error), service, "{name}");
        }
    }

    /// By name: an object that isn't there is `not_found`; a method the
    /// object lacks isn't, nor is any name not listed (Codex round 1 on
    /// #567).
    #[test]
    fn only_an_object_not_there_is_not_found() {
        for (name, expected) in [
            (
                "org.freedesktop.Secret.Error.NoSuchObject",
                ("not_found", None),
            ),
            (
                "org.freedesktop.DBus.Error.UnknownObject",
                ("not_found", None),
            ),
            (
                "org.freedesktop.DBus.Error.UnknownMethod",
                ("backend", Some("status")),
            ),
            (
                "org.freedesktop.DBus.Error.UnknownInterface",
                ("backend", Some("status")),
            ),
            (
                "org.freedesktop.DBus.Error.UnknownProperty",
                ("backend", Some("status")),
            ),
            (
                "org.freedesktop.Secret.Error.IsLocked",
                ("denied", Some("locked")),
            ),
            (
                "org.freedesktop.DBus.Error.AccessDenied",
                ("denied", Some("access_denied")),
            ),
            (
                "org.freedesktop.DBus.Error.NoReply",
                ("unavailable", Some("disconnected")),
            ),
            ("org.example.Error.Odd", ("backend", Some("status"))),
        ] {
            assert_eq!(code(&named(name)), expected, "{name}");
        }
    }

    /// A `forget` whose delete meets `UnknownMethod`: the helper's answer,
    /// relayed by main and taken by the core's client as a forget's, is an
    /// error, so the secrets file's drain keeps its record (it drops one
    /// only on `Ok`); one that meets `NoSuchObject` is done. As the core
    /// takes each (`client::take`).
    #[test]
    fn a_forget_met_by_unknown_method_keeps_its_record() {
        use super::super::Op;
        use super::super::client::{Taken, take};
        let item = ItemId::parse("00112233445566778899aabbccddeeff").unwrap();
        let relayed = |answer: Answer| {
            let text = answer.text();
            take(
                Op::Forget,
                item,
                false,
                None,
                Answer::parse(text.as_bytes()).unwrap(),
            )
        };
        let unknown = answer(&fdo(zbus::fdo::Error::UnknownMethod("x".into())));
        assert_eq!(relayed(unknown).err(), Some(backend("status")));
        let gone = named("org.freedesktop.Secret.Error.NoSuchObject");
        assert!(matches!(relayed(gone), Ok(Taken::Done)));
        // An item gone between the search and its delete: `Item::delete`'s
        // read of `Locked` meets `NoSuchObject` through the property proxy,
        // `fdo::Error::ZBus`. Not done: another match may remain, so the
        // record stays and the forget is tried again.
        let message = zbus::message::Message::error_for_serial(
            ":1.42",
            std::num::NonZeroU32::new(7).unwrap(),
            "org.freedesktop.Secret.Error.NoSuchObject",
        )
        .build(&("gone",))
        .unwrap();
        let vanished = answer(&secret_service::Error::ZbusFdo(zbus::fdo::Error::from(
            zbus::Error::from(message),
        )));
        assert_eq!(relayed(vanished).err(), Some(backend("status")));
    }
}
