//! The wallet of the iOS app before this core (design 0021, "The old
//! wallet"): looked for, taken as an import's phrase, and removed. The app
//! gives the Keychain ([`OldApp`]), and `fc_vault::old` opens what is in it.
//!
//! - **Each place by itself.** The three items of one belong together, and
//!   those of two needn't be one wallet's.
//! - **Nothing is removed but by [`delete`],** which names the wallet.
//! - **The log has places and reasons,** never an address.

use fc_keystore::{KeyStoreError, OldAppStore, OldItem, Place};
use fc_vault::old::{self, OldWallet};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::copies::{Error, why};
use crate::vault::OpError;

/// The old app's part of the Keychain.
pub type OldApp = dyn OldAppStore + Send + Sync;

/// A place, and the address of the wallet that is meant there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct At {
    pub place: Place,
    pub address: String,
}

/// Some of the three are missing. iCloud may still bring them.
const INCOMPLETE: Error = Error::Unreadable("incomplete");

type Item = Option<Zeroizing<Vec<u8>>>;

/// The three items of a place.
struct Items {
    level: Item,
    blob: Item,
    key: Item,
}

fn items(store: &OldApp, place: Place) -> Result<Items, KeyStoreError> {
    let get = |item| match store.get(item, place) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(KeyStoreError::NotFound) => Ok(None),
        Err(error) => Err(error),
    };
    Ok(Items {
        level: get(OldItem::WalletLevel)?,
        blob: get(OldItem::WalletBlob)?,
        key: get(OldItem::WalletKey)?,
    })
}

/// The wallet in `place`, or [`Error::Missing`].
fn read(store: &OldApp, place: Place) -> Result<OldWallet, Error> {
    let unreadable = |error: KeyStoreError| Error::Unreadable(why(&error));
    match items(store, place).map_err(unreadable)? {
        Items {
            level: Some(level),
            blob: Some(blob),
            key: Some(key),
        } => old::read(&level, &blob, &key).map_err(|error| Error::Unreadable(error.reason())),
        Items {
            level: None,
            blob: None,
            key,
        } if key.is_none() || is_a_rest(place) => Err(Error::Missing),
        _ => Err(INCOMPLETE),
    }
}

/// Whether the key alone is what a deletion left that was cut off. It opens
/// nothing. From iCloud the others may still come.
fn is_a_rest(place: Place) -> bool {
    place == Place::Device
}

/// `old_wallet.list`: the wallet of each place, or why it can't be read.
pub fn list(store: &OldApp) -> Value {
    let (mut wallets, mut failed) = (Vec::new(), Vec::new());
    for place in Place::ALL {
        match read(store, place) {
            Ok(wallet) => {
                wallets.push(json!({ "place": place.name(), "address": wallet.address }));
            }
            Err(Error::Missing) => {}
            Err(error) => {
                let why = match error {
                    Error::Unreadable(why) => why,
                    _ => "other",
                };
                failed.push(json!({ "place": place.name(), "reason": why }));
            }
        }
    }
    json!({ "wallets": wallets, "failed": failed })
}

/// The wallet `at`, to be made anew: read again, for another device may have
/// written its own there since the list.
pub fn take(store: &OldApp, at: &At) -> Result<fc_keys::Mnemonic, Error> {
    let wallet = read(store, at.place)?;
    if wallet.address != at.address {
        return Err(Error::Changed);
    }
    Ok(wallet.mnemonic)
}

/// Whether the old app's data is of the wallet with `address`: one of its
/// wallets has it. Where it has none that reads, the user has been asked, and
/// `they_say_so`.
pub fn is_it(store: &OldApp, address: &str, they_say_so: bool) -> Result<(), OpError> {
    let mut reads_one = false;
    for place in Place::ALL {
        match read(store, place) {
            Ok(wallet) if wallet.address == address => return Ok(()),
            Ok(_) => reads_one = true,
            Err(_) => {}
        }
    }
    match they_say_so && !reads_one {
        true => Ok(()),
        false => Err(OpError::OtherWallet),
    }
}

/// `old_wallet.delete`: the three items of the wallet `at`, the key last, so
/// that what is left says whose it is until nothing can be read any more.
/// Only those that were there go, for another device may write a wallet of its
/// own meanwhile. `may` is asked once, right before the first. None is
/// success.
pub fn delete(
    store: &OldApp,
    at: &At,
    may: &dyn Fn() -> Result<(), OpError>,
) -> Result<Value, OpError> {
    let refused = |error| OpError::Copy(Error::Store(error));
    let there = items(store, at.place).map_err(refused)?;
    match (&there.level, &there.blob, &there.key) {
        (None, None, None) => return Ok(json!({})),
        (None, None, Some(_)) if is_a_rest(at.place) => {}
        (level, Some(blob), Some(key)) => {
            let wallet = match level {
                Some(level) => old::read(level, blob, key),
                // One that was cut off before has taken it already.
                None => old::open(blob, key),
            }
            .map_err(|error| OpError::Copy(Error::Unreadable(error.reason())))?;
            if wallet.address != at.address {
                return Err(OpError::Copy(Error::Changed));
            }
        }
        _ => return Err(OpError::Copy(INCOMPLETE)),
    }
    may()?;
    for (item, is_there) in [
        (OldItem::WalletLevel, there.level.is_some()),
        (OldItem::WalletBlob, there.blob.is_some()),
        (OldItem::WalletKey, there.key.is_some()),
    ] {
        if is_there {
            store.remove(item, at.place).map_err(refused)?;
        }
    }
    crate::log::info(
        "the old app's wallet was deleted",
        json!({ "place": at.place.name() }),
    );
    Ok(json!({}))
}
