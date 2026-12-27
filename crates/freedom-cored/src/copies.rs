//! A phone's backup copies (design 0019, "The backup copy"): made at the
//! user's wish, listed, read and deleted, over the app's [`CopyStore`].
//!
//! - **What a copy is, it says itself.** Its phrase gives its address, and a
//!   copy with a wallet's address is that wallet's. Nothing is written down
//!   about which one belongs to which.
//! - **Nothing is removed but by [`delete`],** which the user asks for by
//!   name.
//! - **The log has ids, places and reasons,** never an address.

use std::time::{SystemTime, UNIX_EPOCH};

use fc_keys::Mnemonic;
use fc_keystore::{CopyStore, ItemId, KeyStoreError, Place};
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_vault::copy::{self, WalletCopy};
use serde_json::{Value, json};

use crate::keystore::{DUPLICATE, backend};
use crate::rng::OsRng;
use crate::vault::OpError;

/// The app's store of copies.
pub type Copies = dyn CopyStore + Send + Sync;

/// The most copies one list answers.
const MAX_LISTED: usize = 64;
/// How often an id that is taken is drawn again.
const DRAWS: usize = 3;

/// A copy that was read, as an answer shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub id: ItemId,
    pub place: Place,
    pub address: String,
    pub made_at_ms: u64,
    /// Whether it was still there when it was looked for last.
    pub checked: bool,
}

impl Shown {
    fn new((id, place): (ItemId, Place), copy: &WalletCopy) -> Shown {
        Shown {
            id,
            place,
            address: copy.address.clone(),
            made_at_ms: copy.made_at_ms,
            checked: true,
        }
    }

    pub fn json(&self) -> Value {
        let mut shown = json!({
            "id": self.id.hex(), "place": self.place.name(),
            "address": self.address, "made_at_ms": self.made_at_ms,
        });
        if !self.checked {
            shown["checked"] = false.into();
        }
        shown
    }
}

/// A copy's place and id, as an error or a failed read names it.
pub fn named((id, place): (ItemId, Place)) -> Value {
    json!({ "id": id.hex(), "place": place.name() })
}

/// Why a copy wasn't made, read or deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// It couldn't be kept.
    Failed(KeyStoreError),
    /// There is none under the id.
    Missing,
    /// Why, as the list says it.
    Unreadable(&'static str),
    /// It is another wallet's by now.
    Changed,
    /// The passphrase doesn't fit.
    TooLarge,
    /// The store didn't answer, or couldn't delete.
    Store(KeyStoreError),
}

impl Error {
    pub fn body(&self) -> ErrorBody {
        let reason = |code, message, reason: &str| {
            ErrorBody::new(code, message).with_data(json!({ "reason": reason }))
        };
        match self {
            Error::Failed(error) => reason(
                ErrorCode::CopyFailed,
                "The backup copy couldn't be made",
                why(error),
            ),
            Error::Missing => ErrorBody::new(ErrorCode::CopyMissing, "The backup copy isn't there"),
            Error::Unreadable(why) => reason(
                ErrorCode::CopyUnreadable,
                "The backup copy can't be read",
                why,
            ),
            Error::Changed => ErrorBody::new(
                ErrorCode::CopyChanged,
                "The backup copy is another wallet's; nothing changed",
            ),
            Error::TooLarge => ErrorBody::new(
                ErrorCode::CopyTooLarge,
                "The passphrase is too long for a backup copy",
            ),
            Error::Store(error) => {
                crate::vault::secrets_body(crate::secrets::Error::KeyStore(*error))
            }
        }
    }
}

/// A key-store error's reason, in one word.
pub(crate) fn why(error: &KeyStoreError) -> &'static str {
    match error {
        KeyStoreError::Unavailable(why) => why.reason(),
        KeyStoreError::Backend(why) => why.reason(),
        other => other.code(),
    }
}

/// Whose wallet the phone has, for the list's `is_this_wallets`.
pub enum Ours {
    None,
    Wallet(String),
    /// There is a vault, and nothing says whose it is.
    Unknown,
}

fn read(copies: &Copies, at: (ItemId, Place)) -> Result<WalletCopy, Error> {
    let text = copies.get(at.0, at.1).map_err(|error| match error {
        KeyStoreError::NotFound => Error::Missing,
        error => Error::Unreadable(why(&error)),
    })?;
    copy::read(&at.0.hex(), &text).map_err(|error| Error::Unreadable(error.reason()))
}

/// The wallet of the copy `at`, to be made anew from it.
pub fn take(copies: &Copies, at: (ItemId, Place)) -> Result<(Mnemonic, Shown), Error> {
    let copy = read(copies, at)?;
    let shown = Shown::new(at, &copy);
    Ok((copy.mnemonic, shown))
}

/// Whether the copy of `mnemonic` that [`make`] would make fits, before
/// anything is written.
pub fn fits(address: &str, made_at_ms: u64, mnemonic: &Mnemonic) -> Result<(), OpError> {
    text(ItemId::from_bytes([0; 16]), address, made_at_ms, mnemonic).map(|_| ())
}

/// The time a copy says it was made at.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| u64::try_from(since.as_millis()).unwrap_or(0))
}

/// `shown`, unless it is gone: another device can have deleted it while
/// this one asked its user. Where the store doesn't say, it stays named, for
/// it was read once, and is said not to be checked.
pub fn unless_gone(copies: &Copies, shown: Shown) -> Option<Shown> {
    let at = (shown.id, shown.place);
    match read(copies, at) {
        Ok(copy) if copy.address == shown.address => Some(shown),
        Ok(_) | Err(Error::Missing) => {
            crate::log::warn("a wallet was made whose backup copy is gone", named(at));
            None
        }
        Err(_) => {
            crate::log::warn("a backup copy couldn't be looked at again", named(at));
            Some(Shown {
                checked: false,
                ..shown
            })
        }
    }
}

fn text(
    id: ItemId,
    address: &str,
    made_at_ms: u64,
    mnemonic: &Mnemonic,
) -> Result<zeroize::Zeroizing<Vec<u8>>, OpError> {
    copy::write(&id.hex(), address, made_at_ms, mnemonic).map_err(|error| match error {
        copy::Unwritable::TooLarge => OpError::Copy(Error::TooLarge),
        copy::Unwritable::Unreadable => OpError::Internal,
    })
}

/// The copy in `place` of the wallet `mnemonic` gives, whose address is
/// `address` (design 0019, "Making one"): the one that is there, or a new
/// one of `now`, read back. The second value is whether it is new. `may` is
/// asked once, right before one is added.
pub fn make(
    copies: &Copies,
    place: Place,
    (address, now): (&str, u64),
    mnemonic: &Mnemonic,
    may: &dyn Fn() -> Result<(), OpError>,
) -> Result<(Shown, bool), OpError> {
    let failed = |error| OpError::Copy(Error::Failed(error));
    let mut ids = copies.ids(place).map_err(failed)?;
    ids.sort_unstable();
    for at in ids.into_iter().map(|id| (id, place)) {
        if let Ok(copy) = read(copies, at)
            && copy.address == address
        {
            return Ok((Shown::new(at, &copy), false));
        }
    }
    may()?;
    for _ in 0..DRAWS {
        let id = ItemId::random(&mut OsRng).map_err(|_| OpError::Internal)?;
        let text = text(id, address, now, mnemonic)?;
        let added = copies.add(id, place, &text);
        if added == Err(backend(DUPLICATE)) {
            continue;
        }
        // What can be read back counts, whatever the add said: it may have
        // failed only after the item was there.
        let error = match copies.get(id, place) {
            Ok(kept) if *kept == *text => {
                crate::log::info("a backup copy was made", named((id, place)));
                let shown = Shown {
                    id,
                    place,
                    address: address.to_owned(),
                    made_at_ms: now,
                    checked: true,
                };
                return Ok((shown, true));
            }
            Ok(_) => backend("read_back"),
            Err(error) => added.err().unwrap_or(error),
        };
        // Named even where it wasn't found: one look can miss it.
        return Err(failed(error).leaving((id, place)));
    }
    Err(failed(backend(DUPLICATE)))
}

/// `wallet_copy.list` (design 0019, "The list"): what this device can read
/// now, in the order of place and id, from the one after `after` on. If a
/// place can't be searched there is no list, for a copy that isn't in one
/// would seem not to exist.
pub fn list(
    copies: &Copies,
    after: Option<(ItemId, Place)>,
    ours: &Ours,
    abandoned: &dyn Fn() -> bool,
) -> Result<Value, OpError> {
    let mut all = Vec::new();
    for place in Place::ALL {
        let ids = copies
            .ids(place)
            .map_err(|error| OpError::Copy(Error::Store(error)))?;
        all.extend(ids.into_iter().map(|id| (place, id)));
    }
    all.sort_unstable();
    // An item in two access groups is found in each.
    all.dedup();
    let after = after.map(|(id, place)| (place, id));
    all.retain(|at| after.is_none_or(|after| *at > after));
    let next = match all.get(MAX_LISTED) {
        Some(_) => all.get(MAX_LISTED - 1).copied(),
        None => None,
    };
    all.truncate(MAX_LISTED);

    let (mut good, mut failed) = (Vec::new(), Vec::new());
    for (place, id) in all {
        if abandoned() {
            return Err(OpError::Abandoned);
        }
        match read(copies, (id, place)) {
            Ok(copy) => {
                let mut shown = Shown::new((id, place), &copy).json();
                shown["is_this_wallets"] = match ours {
                    Ours::None => false.into(),
                    Ours::Wallet(address) => (*address == copy.address).into(),
                    Ours::Unknown => Value::Null,
                };
                good.push(shown);
            }
            // Deleted since, here or on another device.
            Err(Error::Missing) => {}
            Err(error) => {
                let mut item = named((id, place));
                if let Error::Unreadable(why) = error {
                    item["reason"] = why.into();
                }
                failed.push(item);
            }
        }
    }
    let mut answer = json!({ "copies": good, "failed": failed });
    if let Some((place, id)) = next {
        answer["next"] = named((id, place));
    }
    Ok(answer)
}

/// `wallet_copy.delete` (design 0019, "Deleting one"): the copy `at`, if it
/// is still `address`'s.
pub fn delete(
    copies: &Copies,
    at: (ItemId, Place),
    address: &str,
    may: &dyn Fn() -> Result<(), OpError>,
) -> Result<Value, OpError> {
    if read(copies, at).map_err(OpError::Copy)?.address != address {
        return Err(OpError::Copy(Error::Changed));
    }
    may()?;
    copies
        .remove(at.0, at.1)
        .map_err(|error| OpError::Copy(Error::Store(error)))?;
    crate::log::info("a backup copy was deleted", named(at));
    Ok(json!({}))
}
