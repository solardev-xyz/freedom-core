//! `swarm-permissions.json` (the reference's `swarm/swarm-permissions.js`).
//!
//! Per key: `{ origin, connectedAt, lastUsed, autoApprove: { publish, feeds,
//! signing, messaging, storage }, messaging?: { grantedAt }, act?: {
//! [publisher]: { grantedAt } }, storage?: { grantedAt?, batches: {
//! [batchId]: { relay, addedAt } } } }`, times in wall-clock milliseconds.
//! Q9's limits don't cover it: its flags keep today's rules. `act` is
//! freedom-browser main's #1187: the publishers whose ACT shares the site
//! may open without a prompt, each by its compressed key in lowercase
//! ([`act_publisher`]).
//!
//! `storage` is main's #1416 (site-funded storage): the grant, held while
//! `grantedAt` is there, and the batches the site added with
//! `swarm_addBatch`, its claims on them. The claims outlive the grant: a
//! storage revoke keeps them, and a connect brings back the ones a live
//! record held. `autoApprove.storage` is its rule, in every new entry.
//!
//! One deviation from main's (design 0012, `storage-batches-shape`): a
//! claim lives only in a `storage.batches` that is an object. Where it is
//! truthy and isn't one, the core records no claim and answers false,
//! where main's answers true and holds it, for an array, only as a named
//! property of its live cache, which the file never gets. It fails closed,
//! and only a damaged or hand-edited file has that shape.

use super::{
    Applied, Effect, JsString, JsValue, Refused, ToPrimitiveError, Unreadable, assign, number,
    object, parse_sites, props, records_by_last_used, remove, set_auto_approve, text_of, truthy,
};
use crate::js;

/// A Swarm rule ("Always allow" for one kind of request).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SwarmFlag {
    Publish,
    Feeds,
    Signing,
    Messaging,
    /// #1416's: a re-add of a batch the site added before, and a sign-in.
    Storage,
}

impl SwarmFlag {
    pub const ALL: [SwarmFlag; 5] = [
        SwarmFlag::Publish,
        SwarmFlag::Feeds,
        SwarmFlag::Signing,
        SwarmFlag::Messaging,
        SwarmFlag::Storage,
    ];

    /// Its field in `autoApprove`.
    pub fn name(self) -> &'static str {
        match self {
            SwarmFlag::Publish => "publish",
            SwarmFlag::Feeds => "feeds",
            SwarmFlag::Signing => "signing",
            SwarmFlag::Messaging => "messaging",
            SwarmFlag::Storage => "storage",
        }
    }

    /// The flag a name gives; none for another name (the reference's
    /// `VALID_AUTO_APPROVE_TYPES`, which answers `false` for one).
    pub fn from_name(name: &str) -> Option<SwarmFlag> {
        SwarmFlag::ALL.into_iter().find(|flag| flag.name() == name)
    }
}

/// An ACT publisher's key as main's `normalizeActPublisher` (#1187,
/// `act-publisher.js`) gives it: a secp256k1 public key, compressed
/// (`02`/`03`, 33 bytes) or whole (`04`, 65 bytes), in hex of either case
/// with or without a lowercase `0x`, and a point on the curve, as its
/// compressed key's 66 lowercase hex characters. `None` for anything else,
/// a hybrid key (`06`/`07`) among them.
pub fn act_publisher(text: &str) -> Option<String> {
    use k256::elliptic_curve::sec1::ToSec1Point;
    let hex = text.strip_prefix("0x").unwrap_or(text);
    let prefix = hex.get(..2)?;
    match (prefix, hex.len()) {
        ("02" | "03", 66) | ("04", 130) => {}
        _ => return None,
    }
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| {
            let pair = hex.get(at..at + 2)?;
            // `[0-9a-fA-F]` only: no sign, no space.
            if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u8::from_str_radix(pair, 16).ok()
        })
        .collect::<Option<_>>()?;
    let key = k256::PublicKey::from_sec1_bytes(&bytes).ok()?;
    let point = key.as_affine().to_sec1_point(true);
    Some(
        point
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// `{ ...value }`'s own properties, as an object spread copies them: an
/// object's, in its order; an array's items and a string's UTF-16 code
/// units under their indices; nothing from a number or a boolean.
fn own_entries(value: &JsValue) -> Vec<(JsString, JsValue)> {
    match value {
        JsValue::Object(props) => props.clone(),
        JsValue::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| (JsString::from(index.to_string()), item.clone()))
            .collect(),
        JsValue::String(text) => text
            .units()
            .enumerate()
            .map(|(index, unit)| {
                (
                    JsString::from(index.to_string()),
                    JsValue::String(JsString::from_units(&[unit])),
                )
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `object.storage?.batches` of an entry (`undefined` for a `storage`
/// that isn't an object).
fn batches_of(entry: Option<&JsValue>) -> Option<&JsValue> {
    entry.and_then(|entry| entry.get("storage"))?.get("batches")
}

/// One batch's record as `getStorageBatches` lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct StorageBatch {
    /// The record's key: the batch's 64 lowercase hex characters, as
    /// `swarm_addBatch` writes it.
    pub batch_id: JsString,
    /// `entry?.relay || null`: the record's relay, any truthy value as it
    /// is.
    pub relay: JsValue,
    /// `Number(entry?.addedAt) || 0`.
    pub added_at: f64,
}

/// The reference's `DEFAULT_AUTO_APPROVE`.
fn default_auto_approve() -> JsValue {
    let mut rules = object();
    for flag in SwarmFlag::ALL {
        rules.set(flag.name(), JsValue::Bool(false));
    }
    rules
}

/// The Swarm store.
#[derive(Debug, Clone, PartialEq)]
pub struct SwarmStore {
    entries: JsValue,
}

impl Default for SwarmStore {
    fn default() -> Self {
        SwarmStore { entries: object() }
    }
}

impl SwarmStore {
    pub fn new() -> Self {
        SwarmStore::default()
    }

    pub fn load(bytes: &[u8]) -> Result<Self, Unreadable> {
        Ok(SwarmStore {
            entries: parse_sites(bytes)?,
        })
    }

    pub fn text(&self) -> Result<String, Refused> {
        text_of(&self.entries)
    }

    /// The key's entry (`getPermission`): the site is connected.
    pub fn entry(&self, key: &str) -> Option<&JsValue> {
        self.entries.get(key)
    }

    /// Every entry, most recently used first (`getAllPermissions`), or the
    /// reference's throw.
    pub fn records(&self) -> Result<Vec<&JsValue>, ToPrimitiveError> {
        records_by_last_used(&self.entries)
    }

    /// A connect (`grantPermission`): the key's entry, new or replaced where
    /// it stands, with no rule, no messaging grant and no storage grant.
    /// The batch claims a live entry it replaces held come back, without
    /// the grant (#1416): `storage: { batches }`, as a storage revoke
    /// leaves them.
    pub fn connect(&mut self, key: &str, now_ms: u64) -> Applied<JsValue> {
        let mut entry = object();
        entry.set("origin", JsValue::string(key));
        entry.set("connectedAt", number(now_ms));
        entry.set("lastUsed", number(now_ms));
        entry.set("autoApprove", default_auto_approve());
        // `{ ...(permissions[key]?.storage?.batches || {}) }`, kept when it
        // has a key (`hasBatches`).
        let mut batches = object();
        if let Some(live) = batches_of(self.entries.get(key)).filter(|b| b.truthy()) {
            for (id, record) in own_entries(live) {
                batches.set(id, record);
            }
        }
        if !props(&batches).is_empty() {
            let mut storage = object();
            storage.set("batches", batches);
            entry.set("storage", storage);
        }
        self.entries.set(key, entry.clone());
        Applied::new(entry, Effect::Widening)
    }

    /// A disconnect (`revokePermission`): whether the key had an entry.
    pub fn revoke(&mut self, key: &str) -> Applied<bool> {
        if remove(&mut self.entries, key).is_some() {
            Applied::new(true, Effect::Narrowing)
        } else {
            Applied::new(false, Effect::Unchanged)
        }
    }

    /// A use (`updateLastUsed`). Whether the key has an entry.
    pub fn touch(&mut self, key: &str, now_ms: u64) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        assign(entry, "lastUsed", number(now_ms));
        Applied::new(true, Effect::Neutral)
    }

    /// Whether the flag is on (`getAutoApprove`: `=== true`).
    pub fn flag(&self, key: &str, flag: SwarmFlag) -> bool {
        self.entries
            .get(key)
            .and_then(|entry| entry.get("autoApprove"))
            .and_then(|rules| rules.get(flag.name()))
            == Some(&JsValue::Bool(true))
    }

    /// A flag turned on or off (`setAutoApprove`). Whether the key has an
    /// entry.
    pub fn set_flag(&mut self, key: &str, flag: SwarmFlag, enabled: bool) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        set_auto_approve(entry, default_auto_approve, flag.name(), enabled);
        let effect = if enabled {
            Effect::Widening
        } else {
            Effect::Narrowing
        };
        Applied::new(true, effect)
    }

    /// Whether the key holds the messaging grant (`hasMessagingGrant`:
    /// `!!permission.messaging`).
    pub fn has_messaging(&self, key: &str) -> bool {
        truthy(
            self.entries
                .get(key)
                .and_then(|entry| entry.get("messaging")),
        )
    }

    /// The messaging grant (`grantMessaging`), for a connected site.
    pub fn grant_messaging(&mut self, key: &str, now_ms: u64) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let mut grant = object();
        grant.set("grantedAt", number(now_ms));
        assign(entry, "messaging", grant);
        Applied::new(true, Effect::Widening)
    }

    /// Whether the key may open `publisher`'s ACT shares without a prompt
    /// (#1187's `hasActGrant`): its `act` an object holding the key's
    /// compressed form. False for anything [`act_publisher`] refuses.
    pub fn has_act(&self, key: &str, publisher: &str) -> bool {
        let Some(publisher) = act_publisher(publisher) else {
            return false;
        };
        matches!(
            self.entries.get(key).and_then(|entry| entry.get("act")),
            Some(grants @ JsValue::Object(_)) if grants.get(&publisher).is_some()
        )
    }

    /// An ACT grant for one publisher (#1187's `grantActPublisher`), for a
    /// connected site: `act[publisher] = { grantedAt }`, its `act` made an
    /// object first unless it is one (or an array, which keeps nothing
    /// JSON writes, as the reference's does). Whether it was written: not
    /// for a key [`act_publisher`] refuses, nor without a connection.
    pub fn grant_act(&mut self, key: &str, publisher: &str, now_ms: u64) -> Applied<bool> {
        let Some(publisher) = act_publisher(publisher) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        // `if (!act || typeof act !== 'object') act = {}`.
        let keeps = matches!(
            entry.get("act"),
            Some(JsValue::Object(_) | JsValue::Array(_))
        );
        if !keeps {
            assign(entry, "act", object());
        }
        if let Some(grants) = entry.get_mut("act") {
            let mut grant = object();
            grant.set("grantedAt", number(now_ms));
            // An array's named property is no JSON: a no-op here.
            grants.set(publisher, grant);
        }
        Applied::new(true, Effect::Widening)
    }

    /// An ACT grant revoked (#1187's `revokeActPublisher`): the
    /// publisher's entry out of `act`, and `act` out once it holds no key.
    /// Whether the key held it.
    pub fn revoke_act(&mut self, key: &str, publisher: &str) -> Applied<bool> {
        let Some(publisher) = act_publisher(publisher) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let Some(grants @ JsValue::Object(_)) = entry.get_mut("act") else {
            return Applied::new(false, Effect::Unchanged);
        };
        if remove(grants, &publisher).is_none() {
            return Applied::new(false, Effect::Unchanged);
        }
        if props(grants).is_empty() {
            remove(entry, "act");
        }
        Applied::new(true, Effect::Narrowing)
    }

    /// Whether the key holds the storage grant (#1416's `hasStorageGrant`:
    /// `!!permission?.storage?.grantedAt`).
    pub fn has_storage(&self, key: &str) -> bool {
        truthy(
            self.entries
                .get(key)
                .and_then(|entry| entry.get("storage"))
                .and_then(|storage| storage.get("grantedAt")),
        )
    }

    /// The storage grant (#1416's `grantStorage`), for a connected site:
    /// `storage = { grantedAt, batches }`, its batch claims kept as they
    /// are (`storage?.batches || {}`). Whether it was written.
    pub fn grant_storage(&mut self, key: &str, now_ms: u64) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let batches = batches_of(Some(entry))
            .filter(|b| b.truthy())
            .cloned()
            .unwrap_or_else(object);
        let mut storage = object();
        storage.set("grantedAt", number(now_ms));
        storage.set("batches", batches);
        assign(entry, "storage", storage);
        Applied::new(true, Effect::Widening)
    }

    /// The storage grant revoked (#1416's `revokeStorage`): `storage = {
    /// batches }`, the claims kept, and its rule turned off. Whether the
    /// key held it.
    pub fn revoke_storage(&mut self, key: &str) -> Applied<bool> {
        if !self.has_storage(key) {
            return Applied::new(false, Effect::Unchanged);
        }
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let batches = batches_of(Some(entry))
            .filter(|b| b.truthy())
            .cloned()
            .unwrap_or_else(object);
        let mut storage = object();
        storage.set("batches", batches);
        assign(entry, "storage", storage);
        if truthy(entry.get("autoApprove"))
            && let Some(rules) = entry.get_mut("autoApprove")
        {
            assign(rules, SwarmFlag::Storage.name(), JsValue::Bool(false));
        }
        Applied::new(true, Effect::Narrowing)
    }

    /// A batch the key added (#1416's `recordStorageBatch`, which only
    /// `swarm_addBatch` calls): `storage.batches[batchId] = { relay,
    /// addedAt }`, under the storage grant. `relay` is `null` for none.
    /// Whether it was written. A claim keeps every other site from the
    /// batch, so it counts as a widening: kept in memory only once written.
    ///
    /// Refused where `storage.batches` is truthy and not an object (an
    /// array, a string, a number, `true`), with nothing written
    /// (`storage-batches-shape`): no such value holds a claim the file
    /// keeps. Main's answers true there, though a string or a number takes
    /// nothing and an array only a named property its live cache holds
    /// until the next load (JSON doesn't write it). The core answers
    /// false, so `swarm_addBatch` doesn't go on with a claim it can't hold.
    /// No writer leaves that shape: only a damaged or hand-edited file.
    pub fn record_storage_batch(
        &mut self,
        key: &str,
        batch_id: &str,
        relay: Option<&str>,
        now_ms: u64,
    ) -> Applied<bool> {
        if !self.has_storage(key) {
            return Applied::new(false, Effect::Unchanged);
        }
        let Some(storage) = self
            .entries
            .get_mut(key)
            .and_then(|entry| entry.get_mut("storage"))
        else {
            return Applied::new(false, Effect::Unchanged);
        };
        // `storage.batches = storage.batches || {}`; a truthy value that
        // isn't an object is refused (`storage-batches-shape`).
        match storage.get("batches") {
            Some(JsValue::Object(_)) => {}
            batches if !truthy(batches) => assign(storage, "batches", object()),
            _ => return Applied::new(false, Effect::Unchanged),
        }
        let mut record = object();
        record.set(
            "relay",
            match relay {
                Some(relay) if !relay.is_empty() => JsValue::string(relay),
                _ => JsValue::Null,
            },
        );
        record.set("addedAt", number(now_ms));
        if let Some(batches) = storage.get_mut("batches") {
            batches.set(batch_id, record);
        }
        Applied::new(true, Effect::Widening)
    }

    /// A batch claim removed from the key's entry (#1416's
    /// `removeStorageBatch`, which only `swarm_addBatch` calls, when the
    /// node refused the batch). Whether the entry held it: only an object
    /// holds a claim, since [`Self::record_storage_batch`] records into no
    /// other (`storage-batches-shape`), where main's removes an array's
    /// named property from its live cache. The claim gone frees the batch
    /// for every other site, so it counts as a widening: kept in memory
    /// only once written.
    pub fn remove_storage_batch(&mut self, key: &str, batch_id: &str) -> Applied<bool> {
        let Some(batches @ JsValue::Object(_)) = self
            .entries
            .get_mut(key)
            .and_then(|entry| entry.get_mut("storage"))
            .and_then(|storage| storage.get_mut("batches"))
        else {
            return Applied::new(false, Effect::Unchanged);
        };
        if remove(batches, batch_id).is_none() {
            return Applied::new(false, Effect::Unchanged);
        }
        Applied::new(true, Effect::Widening)
    }

    /// The key whose entry claims `batch_id` (#1416's
    /// `findStorageBatchOrigin`, over this file): the first entry, in the
    /// file's order, whose `storage?.batches || batches` holds it, a
    /// revoked grant's included. Only an object holds one
    /// (`storage-batches-shape`): an array is never a claimant here, where
    /// main's names the site whose array its live cache gave the batch as a
    /// named property.
    pub fn storage_batch_origin(&self, batch_id: &str) -> Option<&JsString> {
        props(&self.entries).iter().find_map(|(key, entry)| {
            let batches = batches_of(Some(entry))
                .filter(|b| b.truthy())
                .or_else(|| entry.get("batches"))?;
            batches.get(batch_id).map(|_| key)
        })
    }

    /// The batches the key added, oldest first (#1416's
    /// `getStorageBatches`), kept across a storage revoke: the caller
    /// checks the grant. As main sorts them: each `addedAt` through
    /// `Number`, `0` for `NaN`, and V8's sort; an `addedAt` that can't be
    /// converted throws, as `Number` does.
    pub fn storage_batches(&self, key: &str) -> Result<Vec<StorageBatch>, ToPrimitiveError> {
        let entries = batches_of(self.entries.get(key))
            .filter(|b| b.truthy())
            .map(own_entries)
            .unwrap_or_default();
        let batches = entries
            .into_iter()
            .map(|(batch_id, entry)| {
                let relay = entry
                    .get("relay")
                    .filter(|relay| relay.truthy())
                    .cloned()
                    .unwrap_or(JsValue::Null);
                let added_at = js::to_number(entry.get("addedAt").unwrap_or(&JsValue::Undefined))?;
                Ok(StorageBatch {
                    batch_id,
                    relay,
                    added_at: if added_at.is_nan() || added_at == 0.0 {
                        0.0
                    } else {
                        added_at
                    },
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut order: Vec<usize> = (0..batches.len()).collect();
        js::sort(&mut order, |a, b| batches[a].added_at - batches[b].added_at);
        let mut sorted: Vec<Option<StorageBatch>> = batches.into_iter().map(Some).collect();
        Ok(order
            .into_iter()
            .filter_map(|index| sorted.get_mut(index).and_then(Option::take))
            .collect())
    }

    /// The messaging grant revoked (`revokeMessaging`), and its rule turned
    /// off. Whether the key held it.
    pub fn revoke_messaging(&mut self, key: &str) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        if !truthy(entry.get("messaging")) {
            return Applied::new(false, Effect::Unchanged);
        }
        remove(entry, "messaging");
        if truthy(entry.get("autoApprove"))
            && let Some(rules) = entry.get_mut("autoApprove")
        {
            assign(rules, SwarmFlag::Messaging.name(), JsValue::Bool(false));
        }
        Applied::new(true, Effect::Narrowing)
    }
}
