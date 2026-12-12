//! `swarm-storage-claims.json` (freedom-browser main's #1416,
//! `swarm/swarm-permissions.js`): the batch claims of the sites that
//! disconnected, `{ [origin]: { batches: { [batchId]: { relay, addedAt } } } }`,
//! as `JSON.stringify(…, null, 2)` writes them.
//!
//! A site's claims are its `swarm-permissions.json` entry's
//! `storage.batches` (the batches it added with `swarm_addBatch`). A
//! disconnect drops the entry, but the batches stay bound to the site's
//! relay, so the claims are parked here and come back, without the storage
//! grant, when the site connects again (`SwarmStore::connect`).
//!
//! The file is read as main's `loadStorageClaims` reads it: any JSON
//! object, its values as they are. Bytes that don't give one (not JSON,
//! `null`, an array, another value) are [`Corrupt`]: main moves such a
//! file aside, byte for byte, and starts empty. A file the core can't read
//! (an I/O error, past [`super::MAX_FILE_BYTES`]) isn't corrupt: it is
//! left where it is, read as no claims, and never written over
//! ([`Parked::Unreadable`]).

use super::swarm::{batches_or_top, own_entries};
use super::{
    JsString, JsValue, Refused, Unreadable, object, parse, props, remove, text_of, truthy,
};

/// The claims file's name, beside `swarm-permissions.json`.
pub const STORAGE_CLAIMS_FILE: &str = "swarm-storage-claims.json";

/// A claims file whose text gives no object: main's `loadStorageClaims`
/// moves it aside (`<name>.corrupt-<ms>`) and starts empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Corrupt;

/// The parked claims as the core holds them.
#[derive(Debug, Clone, PartialEq)]
pub enum Parked {
    /// Read (or missing, or moved aside: empty).
    Claims(StorageClaims),
    /// The file is there and can't be read: no claims, and it is never
    /// written over (main's `saveStorageClaims` refuses while its cache is
    /// empty). A park is dropped, which fails closed.
    Unreadable,
}

impl Default for Parked {
    fn default() -> Self {
        Parked::Claims(StorageClaims::default())
    }
}

impl Parked {
    /// The file's bytes as main reads them: [`Parked::Claims`], or
    /// `Err(Corrupt)` for a text that gives no object, or
    /// [`Parked::Unreadable`] past the size bound.
    pub fn read(bytes: &[u8]) -> Result<Parked, Corrupt> {
        match parse(bytes) {
            Ok(entries) => Ok(Parked::Claims(StorageClaims { entries })),
            Err(Unreadable::TooLarge) => Ok(Parked::Unreadable),
            Err(_) => Err(Corrupt),
        }
    }

    /// The claims, while they could be read.
    pub fn claims(&self) -> Option<&StorageClaims> {
        match self {
            Parked::Claims(claims) => Some(claims),
            Parked::Unreadable => None,
        }
    }
}

/// The parked claims: `{ [origin]: { batches } }`, each value as the file
/// holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct StorageClaims {
    entries: JsValue,
}

impl Default for StorageClaims {
    fn default() -> Self {
        StorageClaims { entries: object() }
    }
}

impl StorageClaims {
    /// The file's text, within the grant files' bounds.
    pub fn text(&self) -> Result<String, Refused> {
        text_of(&self.entries)
    }

    /// Whether the key has an entry, as `if (claims[key])` reads it.
    pub fn holds(&self, key: &str) -> bool {
        truthy(self.entries.get(key))
    }

    /// `claims[key]?.batches`.
    pub fn batches(&self, key: &str) -> Option<&JsValue> {
        self.entries.get(key)?.get("batches")
    }

    /// `delete claims[key]`.
    pub(super) fn take(&mut self, key: &str) {
        remove(&mut self.entries, key);
    }

    /// A disconnected key's claims parked (`revokePermission`): `claims[key]
    /// = { batches: { ...(claims[key]?.batches || {}), ...batches } }`.
    pub(super) fn park(&mut self, key: &str, batches: &JsValue) {
        let mut merged = object();
        if let Some(earlier) = self.batches(key).filter(|b| b.truthy()) {
            for (id, record) in own_entries(earlier) {
                merged.set(id, record);
            }
        }
        for (id, record) in own_entries(batches) {
            merged.set(id, record);
        }
        let mut entry = object();
        entry.set("batches", merged);
        self.entries.set(key, entry);
    }

    /// One parked claim removed (`removeStorageBatch`'s branch for a key
    /// that disconnected while the node refused its batch): the key's entry
    /// goes once it holds no batch. Whether it held it.
    pub(super) fn remove_batch(&mut self, key: &str, batch_id: &str) -> bool {
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        let Some(parked @ JsValue::Object(_)) = entry.get_mut("batches") else {
            return false;
        };
        if remove(parked, batch_id).is_none() {
            return false;
        }
        if props(parked).is_empty() {
            remove(&mut self.entries, key);
        }
        true
    }

    /// The key whose parked claims hold `batch_id` (`findStorageBatchOrigin`
    /// over this file): the first, in the file's order, whose
    /// `storage?.batches || batches` holds it. `batch_id` is 64 lowercase
    /// hex characters, so no array's or string's index matches it.
    pub fn batch_origin(&self, batch_id: &str) -> Option<&JsString> {
        props(&self.entries)
            .iter()
            .find_map(|(key, record)| batches_or_top(record)?.get(batch_id).map(|_| key))
    }
}
