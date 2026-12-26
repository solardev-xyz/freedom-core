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
//! storage revoke keeps them, a disconnect parks them in
//! `swarm-storage-claims.json` ([`Parked`]), and a connect brings back the
//! parked ones and those of the live entry it replaces, without the grant.
//! `autoApprove.storage` is its rule, in every new entry.
//!
//! The store holds both files' contents, so that one change, under one
//! lock, keeps them in step; [`SwarmStore::take_claims_write`] tells the
//! writer whether the claims file is written too, and in which order.
//!
//! One deviation from main's (design 0012, `storage-batches-shape`): a
//! claim lives only in a `storage.batches` that is an object. Where it is
//! truthy and isn't one, the core records no claim and answers false,
//! where main's answers true and holds it, for an array, only as a named
//! property of its live cache, which the file never gets. It fails closed,
//! and only a damaged or hand-edited file has that shape.
//!
//! `feedsSigner` and `signingSigner` are the core's own (design 0015,
//! "The rule's signer"): the owner address of the publisher identity the
//! site's feed rule (`autoApprove.feeds`), or its signing rule
//! (`autoApprove.signing`), was turned on for, `null` for one turned on
//! while the site had no signer the core could name. A write the rule
//! approves signs only with that key ([`RuleSigner`]); a rule with none,
//! whether the field is absent (the reference never writes it, and its
//! `setAutoApprove`, [`SwarmStore::set_flag`], leaves it alone) or `null`,
//! covers nothing. Turning the rule off takes it away.

use super::claims::Parked;
use super::{
    Applied, Effect, JsString, JsValue, MAX_FILE_BYTES, MAX_KEYS, Refused, ToPrimitiveError,
    Unreadable, assign, number, object, parse_sites_within, props, records_by_last_used, remove,
    set_auto_approve, text_of, text_within, truthy,
};
use crate::js;

/// The most any narrowings can add to one site's entry in the file
/// (design 0015, Budgets): they only turn its rules off, and remove its
/// grants or its entry, so at most they fill its `autoApprove` with every
/// rule's `false` (the whole default object where it has none). A test
/// holds the largest such growth under this.
pub const ENTRY_NARROWING_ROOM: usize = 160;

/// The room `swarm-permissions.json` keeps past [`MAX_FILE_BYTES`] for
/// narrowings, every site's at most: a narrowing is never refused for size
/// (design 0015, D17), so a user can always take access away.
pub const NARROWING_ROOM: usize = MAX_KEYS * ENTRY_NARROWING_ROOM;

/// The most `swarm-permissions.json` may hold: [`MAX_FILE_BYTES`] for every
/// change but a narrowing, and [`NARROWING_ROOM`] more for those.
pub const MAX_HELD_SWARM_BYTES: usize = MAX_FILE_BYTES + NARROWING_ROOM;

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

/// The entry's field naming the signer its feed rule covers.
pub const FEEDS_SIGNER: &str = "feedsSigner";

/// The entry's field naming the signer its signing rule covers.
pub const SIGNING_SIGNER: &str = "signingSigner";

/// The field naming the signer `flag`'s rule covers: the feed rule's and
/// the signing rule's; none for another rule, which no signer binds.
pub fn signer_field(flag: SwarmFlag) -> Option<&'static str> {
    match flag {
        SwarmFlag::Feeds => Some(FEEDS_SIGNER),
        SwarmFlag::Signing => Some(SIGNING_SIGNER),
        SwarmFlag::Publish | SwarmFlag::Messaging | SwarmFlag::Storage => None,
    }
}

/// The signer a site's feed or signing rule covers (design 0015, "The
/// rule's signer"), while the rule is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSigner {
    /// No signer recorded: the field is absent (a rule written before the
    /// core recorded signers, or by a reference writer), `null` (turned on
    /// while the site had no signer the core could name), or anything but
    /// an address as the core writes it. It covers nothing: a write it
    /// would approve asks, until the user's "Always allow" records one.
    Unbound,
    /// The owner address of the identity it was turned on for: it covers a
    /// write that signs with that key, and no other.
    Owner([u8; 20]),
}

impl RuleSigner {
    /// Whether it covers a write that signs as `owner`.
    pub fn covers(self, owner: &[u8; 20]) -> bool {
        self == RuleSigner::Owner(*owner)
    }
}

/// An address as a signer field holds it: `0x` and 40 lowercase hex
/// digits.
pub fn signer_text(owner: &[u8; 20]) -> String {
    let mut text = String::with_capacity(42);
    text.push_str("0x");
    for byte in owner {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// A signer field's value read back: an address only in the form
/// [`signer_text`] writes; anything else, or none, covers nothing.
fn signer_of(value: Option<&JsValue>) -> RuleSigner {
    let Some(text) = value.and_then(JsValue::as_str) else {
        return RuleSigner::Unbound;
    };
    let Some(hex) = text.strip_prefix("0x").filter(|hex| {
        hex.len() == 40
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) else {
        return RuleSigner::Unbound;
    };
    let mut owner = [0u8; 20];
    for (at, byte) in owner.iter_mut().enumerate() {
        match hex
            .get(at * 2..at * 2 + 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        {
            Some(value) => *byte = value,
            None => return RuleSigner::Unbound,
        }
    }
    RuleSigner::Owner(owner)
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
pub(super) fn own_entries(value: &JsValue) -> Vec<(JsString, JsValue)> {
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

/// `record?.storage?.batches || record?.batches`: where
/// `findStorageBatchOrigin` looks in an entry, or a parked one; `None` when
/// both are falsy.
pub(super) fn batches_or_top(record: &JsValue) -> Option<&JsValue> {
    batches_of(Some(record))
        .filter(|b| b.truthy())
        .or_else(|| record.get("batches"))
        .filter(|b| b.truthy())
}

/// main's `hasBatches`: `!!batches && typeof batches === 'object' &&
/// Object.keys(batches).length > 0`.
fn has_batches(batches: Option<&JsValue>) -> bool {
    match batches {
        Some(JsValue::Object(props)) => !props.is_empty(),
        Some(JsValue::Array(items)) => !items.is_empty(),
        _ => false,
    }
}

/// What a change did to the parked claims, for the writer of the two files
/// (#1416's order, so a failed write leaves a claim in one file or both,
/// never neither).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimsWrite {
    /// A disconnect parked its claims: the claims file first. If that write
    /// fails the park is dropped (the claims stay as they were) and the
    /// disconnect goes on, which fails closed.
    Before,
    /// A connect took its parked claims back: the entries' file first, then
    /// the claims'. If the second write fails, the parked entry stays, in
    /// both files.
    After,
    /// A parked claim removed: the claims file alone, a widening (kept in
    /// memory only once written).
    Alone,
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

/// The room every site's later narrowings can take in the file
/// ([`entry_room`]).
fn narrowing_room(entries: &JsValue) -> usize {
    props(entries)
        .iter()
        .map(|(_, entry)| entry_room(entry))
        .sum()
}

/// The most narrowings can add to `entry`'s text in the file: its
/// `autoApprove` with every rule turned off that grows by it (the default
/// object where it has none that is truthy, as `setAutoApprove` puts it),
/// against the entry as it is. A narrowing's other changes only remove (a
/// grant, an ACT share, the entry), and a storage revoke's `{ batches }`
/// is no longer than the `{ grantedAt, batches }` it replaces. Each line of
/// an entry sits two spaces deeper in the file than in its own text.
fn entry_room(entry: &JsValue) -> usize {
    let mut most = entry.clone();
    if !truthy(entry.get("autoApprove")) {
        assign(&mut most, "autoApprove", default_auto_approve());
    } else if let Some(rules) = most.get_mut("autoApprove") {
        for flag in SwarmFlag::ALL {
            let mut off = rules.clone();
            off.set(flag.name(), JsValue::Bool(false));
            if in_file_len(&off) > in_file_len(rules) {
                *rules = off;
            }
        }
    }
    in_file_len(&most).saturating_sub(in_file_len(entry))
}

/// A value's length as the file holds it at an entry's depth: its own
/// pretty text, and two spaces for each line after the first.
fn in_file_len(value: &JsValue) -> usize {
    let text = value.stringify_pretty();
    text.len() + 2 * text.matches('\n').count()
}

/// The Swarm store: `swarm-permissions.json`'s entries, and the parked
/// claims of `swarm-storage-claims.json`.
#[derive(Debug, Clone)]
pub struct SwarmStore {
    entries: JsValue,
    parked: Parked,
    /// What the last change did to the parked claims, until the writer
    /// takes it.
    claims_write: Option<ClaimsWrite>,
    /// There may be claims nobody knows of: a phone's old app had them, and
    /// they didn't read (design 0021, "`swarm`"). In neither file.
    claims_lost: bool,
    /// On a phone: claims that go without being kept are said to be lost, for
    /// good.
    remembers_lost: bool,
    /// Some went, and the writer hasn't written that down yet.
    owes_note: bool,
}

impl Default for SwarmStore {
    fn default() -> Self {
        SwarmStore {
            entries: object(),
            parked: Parked::default(),
            claims_write: None,
            claims_lost: false,
            remembers_lost: false,
            owes_note: false,
        }
    }
}

/// Two stores are alike when their files would be: the pending claims
/// write is the writer's, not the store's.
impl PartialEq for SwarmStore {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries && self.parked == other.parked
    }
}

impl SwarmStore {
    pub fn new() -> Self {
        SwarmStore::default()
    }

    /// The entries from `swarm-permissions.json`'s bytes, with no parked
    /// claims ([`SwarmStore::set_parked`] gives them). The file may hold up
    /// to [`MAX_HELD_SWARM_BYTES`], as narrowings leave it, but only while
    /// its text as the core writes it, and the room every later narrowing
    /// can take, fit that: past it, a narrowing could be refused, so the
    /// file is read as one past the bound ([`Unreadable::TooLarge`]).
    pub fn load(bytes: &[u8]) -> Result<Self, Unreadable> {
        let entries = parse_sites_within(bytes, MAX_HELD_SWARM_BYTES)?;
        if entries.stringify_pretty().len() + narrowing_room(&entries) > MAX_HELD_SWARM_BYTES {
            return Err(Unreadable::TooLarge);
        }
        Ok(SwarmStore {
            entries,
            ..SwarmStore::default()
        })
    }

    /// The parked claims, as `swarm-storage-claims.json` gave them.
    pub fn set_parked(&mut self, parked: Parked) {
        self.parked = parked;
    }

    /// The parked claims.
    pub fn parked(&self) -> &Parked {
        &self.parked
    }

    /// There may be claims nobody knows of.
    pub fn lose_claims(&mut self) {
        self.claims_lost = true;
    }

    /// From now on [`SwarmStore::drop_claims`] is remembered.
    pub fn remember_lost(&mut self) {
        self.remembers_lost = true;
    }

    /// Claims go that nothing keeps. Where that is to be remembered, the
    /// writer owes a note of it.
    pub fn drop_claims(&mut self) {
        self.claims_lost |= self.remembers_lost;
        self.owes_note |= self.remembers_lost;
    }

    /// Whether a note that claims are lost is still to be written: before the
    /// file that may still have them is, at each try.
    pub fn owes_note(&self) -> bool {
        self.owes_note
    }

    /// The note is there for good.
    pub fn note_written(&mut self) {
        self.owes_note = false;
    }

    /// Whether a site may have added `batch_id`, and no claim says so.
    pub fn may_be_claimed(&self, batch_id: &str) -> bool {
        self.claims_lost && self.storage_batch_origin(batch_id).is_none()
    }

    /// The parked claims of `from`, put back: a claims write that failed
    /// leaves them as the file has them. Claims it has lost stay lost.
    pub fn keep_parked_of(&mut self, from: &SwarmStore) {
        self.parked = from.parked.clone();
        self.claims_lost |= from.claims_lost;
        self.remembers_lost |= from.remembers_lost;
        self.owes_note |= from.owes_note;
    }

    /// Whether the last change wrote the parked claims, and in which order;
    /// taken once.
    pub fn take_claims_write(&mut self) -> Option<ClaimsWrite> {
        self.claims_write.take()
    }

    /// The claims file's text; `None` while it can't be read.
    pub fn claims_text(&self) -> Option<Result<String, Refused>> {
        self.parked.claims().map(|claims| claims.text())
    }

    pub fn text(&self) -> Result<String, Refused> {
        text_of(&self.entries)
    }

    /// The file's text after a change that had `effect` (design 0015,
    /// D17): within [`MAX_FILE_BYTES`] for a widening; within
    /// [`MAX_HELD_SWARM_BYTES`] for a narrowing, which is never refused for
    /// size, as every store within the bounds keeps the room every
    /// narrowing can take, and for memory written again as it stands; and
    /// for a neutral change (a last use) within the first, or within the
    /// second with that room.
    pub fn text_after(&self, effect: Effect) -> Result<String, Refused> {
        match effect {
            Effect::Widening => text_of(&self.entries),
            // Memory as it stands, written again where an earlier write
            // failed: within the bounds already.
            Effect::Narrowing | Effect::Unchanged => {
                text_within(&self.entries, MAX_HELD_SWARM_BYTES)
            }
            Effect::Neutral => {
                let text = text_within(&self.entries, MAX_HELD_SWARM_BYTES)?;
                if text.len() > MAX_FILE_BYTES
                    && text.len() + narrowing_room(&self.entries) > MAX_HELD_SWARM_BYTES
                {
                    return Err(Refused::TooLarge);
                }
                Ok(text)
            }
        }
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
    /// Its batch claims come back, without the grant (#1416): `storage: {
    /// batches }`, as a storage revoke leaves them, from its parked claims
    /// and the live entry it replaces. Its parked entry then goes, written
    /// after the entries ([`ClaimsWrite::After`]).
    pub fn connect(&mut self, key: &str, now_ms: u64) -> Applied<JsValue> {
        let mut entry = object();
        entry.set("origin", JsValue::string(key));
        entry.set("connectedAt", number(now_ms));
        entry.set("lastUsed", number(now_ms));
        entry.set("autoApprove", default_auto_approve());
        // `{ ...(claims[key]?.batches || {}), ...(permissions[key]?.storage?
        // .batches || {}) }`, kept when it has a key (`hasBatches`).
        let mut batches = object();
        let parked = self
            .parked
            .claims()
            .and_then(|claims| claims.batches(key))
            .filter(|b| b.truthy());
        let live = batches_of(self.entries.get(key)).filter(|b| b.truthy());
        for source in [parked, live].into_iter().flatten() {
            for (id, record) in own_entries(source) {
                batches.set(id, record);
            }
        }
        // `if (claims[key]) { delete claims[key]; saveStorageClaims(); }`.
        if let Parked::Claims(claims) = &mut self.parked
            && claims.holds(key)
        {
            claims.take(key);
            self.claims_write = Some(ClaimsWrite::After);
        }
        if !props(&batches).is_empty() {
            let mut storage = object();
            storage.set("batches", batches);
            entry.set("storage", storage);
        }
        self.entries.set(key, entry.clone());
        Applied::new(entry, Effect::Widening)
    }

    /// A disconnect (`revokePermission`): whether the key had an entry. Its
    /// batch claims are parked first ([`ClaimsWrite::Before`]): merged into
    /// its parked entry, as `{ batches: { ...parked, ...live } }`. While the
    /// claims file can't be read they are dropped, which fails closed
    /// ([`SwarmStore::drop_claims`]).
    pub fn revoke(&mut self, key: &str) -> Applied<bool> {
        let Some(entry) = self.entries.get(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let batches = batches_of(Some(entry));
        if has_batches(batches)
            && let Some(batches) = batches.cloned()
        {
            match &mut self.parked {
                Parked::Claims(claims) => {
                    claims.park(key, &batches);
                    self.claims_write = Some(ClaimsWrite::Before);
                }
                Parked::Unreadable => self.drop_claims(),
            }
        }
        remove(&mut self.entries, key);
        Applied::new(true, Effect::Narrowing)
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
    /// entry. The feed or signing rule turned off loses its signer
    /// ([`signer_field`]); turned on here, as the reference turns it on, it
    /// keeps what it had (none for a rule that was off). The core's own
    /// writers turn those two on with [`Self::set_signed_rule`] and
    /// [`Self::manifest_rule`].
    pub fn set_flag(&mut self, key: &str, flag: SwarmFlag, enabled: bool) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        set_auto_approve(entry, default_auto_approve, flag.name(), enabled);
        if let Some(field) = signer_field(flag).filter(|_| !enabled) {
            remove(entry, field);
        }
        let effect = if enabled {
            Effect::Widening
        } else {
            Effect::Narrowing
        };
        Applied::new(true, effect)
    }

    /// The signer `flag`'s rule covers while it is on (design 0015, "The
    /// rule's signer"); `None` while it is off, or for a rule no signer
    /// binds.
    pub fn rule_signer(&self, key: &str, flag: SwarmFlag) -> Option<RuleSigner> {
        let field = signer_field(flag)?;
        if !self.flag(key, flag) {
            return None;
        }
        Some(signer_of(
            self.entries.get(key).and_then(|entry| entry.get(field)),
        ))
    }

    /// `flag`'s rule (the feed rule or the signing rule) turned on for
    /// `signer`, the owner address of the site's active identity as the
    /// core reads it, or for none (`null`, covering nothing) where the site
    /// has no signer the core can name: a user's grant. A rule already on
    /// is bound again. Whether the key has an entry; nothing for another
    /// rule.
    pub fn set_signed_rule(
        &mut self,
        key: &str,
        flag: SwarmFlag,
        signer: Option<&[u8; 20]>,
    ) -> Applied<bool> {
        let Some(field) = signer_field(flag) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        set_auto_approve(entry, default_auto_approve, flag.name(), true);
        let value = match signer {
            Some(owner) => JsValue::string(signer_text(owner)),
            None => JsValue::Null,
        };
        assign(entry, field, value);
        Applied::new(true, Effect::Widening)
    }

    /// `flag`'s rule turned on as a manifest's projection: a rule already
    /// on keeps the signer it has, the user's own binding (one the user
    /// turned on since the decision planned its enable included); one that
    /// was off is bound to `signer`, the signer the decision gives the site,
    /// or covers nothing (`null`) where it named none. Whether the key has
    /// an entry.
    pub fn manifest_rule(
        &mut self,
        key: &str,
        flag: SwarmFlag,
        signer: Option<&[u8; 20]>,
    ) -> Applied<bool> {
        if self.flag(key, flag) {
            return self.set_flag(key, flag, true);
        }
        self.set_signed_rule(key, flag, signer)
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

    /// A batch claim removed (#1416's `removeStorageBatch`, which only
    /// `swarm_addBatch` calls, when the node refused the batch): from the
    /// key's entry, else from its parked claims (it disconnected while the
    /// node answered; [`ClaimsWrite::Alone`]). Whether either held it: only
    /// an object holds a claim, since [`Self::record_storage_batch`] records
    /// into no other (`storage-batches-shape`), where main's removes an
    /// array's named property from its live cache. The claim gone frees the
    /// batch for every other site, so it counts as a widening: kept in
    /// memory only once written.
    pub fn remove_storage_batch(&mut self, key: &str, batch_id: &str) -> Applied<bool> {
        if let Some(batches @ JsValue::Object(_)) = self
            .entries
            .get_mut(key)
            .and_then(|entry| entry.get_mut("storage"))
            .and_then(|storage| storage.get_mut("batches"))
            && remove(batches, batch_id).is_some()
        {
            return Applied::new(true, Effect::Widening);
        }
        if let Parked::Claims(claims) = &mut self.parked
            && claims.remove_batch(key, batch_id)
        {
            self.claims_write = Some(ClaimsWrite::Alone);
            return Applied::new(true, Effect::Widening);
        }
        Applied::new(false, Effect::Unchanged)
    }

    /// The key that claims `batch_id` (#1416's `findStorageBatchOrigin`):
    /// the first entry, in the file's order, whose `storage?.batches ||
    /// batches` holds it, a revoked grant's included; then the first parked
    /// entry. `batch_id` is 64 lowercase hex characters, so no array's or
    /// string's index matches it. Only an object holds one
    /// (`storage-batches-shape`): an array is never a claimant here, where
    /// main's names the site whose array its live cache gave the batch as a
    /// named property.
    pub fn storage_batch_origin(&self, batch_id: &str) -> Option<&JsString> {
        props(&self.entries)
            .iter()
            .find_map(|(key, entry)| batches_or_top(entry)?.get(batch_id).map(|_| key))
            .or_else(|| {
                self.parked
                    .claims()
                    .and_then(|claims| claims.batch_origin(batch_id))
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

#[cfg(test)]
mod narrowing_room_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A store of one site, `entry`'s text as its entry, whatever its size.
    fn store_of(entry: &str) -> SwarmStore {
        SwarmStore {
            entries: parse_sites_within(
                format!(r#"{{"https://a.example":{entry}}}"#).as_bytes(),
                usize::MAX,
            )
            .unwrap(),
            ..SwarmStore::default()
        }
    }

    const KEY: &str = "https://a.example";

    /// Every narrowing of the site, one after another.
    fn narrow_all(store: &mut SwarmStore) {
        for flag in SwarmFlag::ALL {
            store.set_flag(KEY, flag, false);
        }
        store.revoke_messaging(KEY);
        store.revoke_storage(KEY);
    }

    /// Design 0015, D17 (Codex's second review of #704): the room an entry
    /// keeps covers whatever narrowings make of it, for the shapes that
    /// grow most (no rules at all, a falsy `autoApprove`, an empty one,
    /// one-character values), and stays under [`ENTRY_NARROWING_ROOM`];
    /// each narrowing's growth comes out of the room, so the text and the
    /// room together never grow.
    #[test]
    fn the_narrowing_room_covers_every_entry_s_narrowings() {
        let entries = [
            r#"{"origin":"https://a.example","connectedAt":1,"lastUsed":1}"#,
            r#"{"origin":"https://a.example","autoApprove":0}"#,
            r#"{"origin":"https://a.example","autoApprove":{}}"#,
            r#"{"autoApprove":{"publish":1,"feeds":0,"signing":true}}"#,
            r#"{"autoApprove":{"publish":true},"messaging":1,"storage":{"grantedAt":1}}"#,
            r#"{"autoApprove":{"publish":"on"},"messaging":{"grantedAt":1}}"#,
            r#"{"autoApprove":{"feeds":true},"feedsSigner":"0x2222222222222222222222222222222222222222"}"#,
            r#"{"autoApprove":0,"feedsSigner":null}"#,
        ];
        for entry in entries {
            let mut store = store_of(entry);
            let room = narrowing_room(&store.entries);
            assert!(room <= ENTRY_NARROWING_ROOM, "{entry}: {room}");
            let before = store.text_after(Effect::Narrowing).unwrap().len();
            let mut steps = store.clone();
            for flag in SwarmFlag::ALL {
                steps.set_flag(KEY, flag, false);
                let text = steps.text_after(Effect::Narrowing).unwrap().len();
                assert!(text <= before + room, "{entry}");
                assert!(
                    text + narrowing_room(&steps.entries) <= before + room,
                    "{entry}: the text and the room never grow"
                );
            }
            narrow_all(&mut store);
            let after = store.text_after(Effect::Narrowing).unwrap().len();
            assert!(
                after <= before + room,
                "{entry}: {before} + {room} < {after}"
            );
        }
    }

    /// A store whose text is `MAX_FILE_BYTES - short` bytes, its rules on.
    fn padded(short: usize) -> SwarmStore {
        let entry = |pad: usize| {
            format!(
                r#"{{"origin":"https://a.example","autoApprove":{{"publish":true,"feeds":true,"signing":true,"messaging":true,"storage":true}},"pad":"{}"}}"#,
                "x".repeat(pad)
            )
        };
        let probe = store_of(&entry(0)).text().unwrap().len();
        let store = store_of(&entry(MAX_FILE_BYTES - short - probe));
        assert_eq!(store.text().unwrap().len(), MAX_FILE_BYTES - short);
        store
    }

    /// Codex's second review of #704, finding 7: a file of exactly
    /// `MAX_FILE_BYTES`, a rule on. Turning it off adds a byte, which used
    /// to be refused, leaving the rule on; a narrowing is written now, and
    /// the file it leaves loads again. A widening at the bound is still
    /// refused.
    #[test]
    fn a_rule_off_at_the_bound_is_written() {
        let mut store = padded(0);
        let changed = store.set_flag(KEY, SwarmFlag::Publish, false);
        assert_eq!(changed.effect, Effect::Narrowing);
        let text = store.text_after(Effect::Narrowing).unwrap();
        assert_eq!(text.len(), MAX_FILE_BYTES + 1);
        assert!(store.text_after(Effect::Widening).is_err());
        let loaded = SwarmStore::load(text.as_bytes()).unwrap();
        assert!(!loaded.flag(KEY, SwarmFlag::Publish));
        assert!(loaded.flag(KEY, SwarmFlag::Signing));
        // Every other rule off, one by one, each written and loaded again.
        let mut store = loaded;
        for flag in SwarmFlag::ALL {
            store.set_flag(KEY, flag, false);
            let text = store.text_after(Effect::Narrowing).unwrap();
            assert!(SwarmStore::load(text.as_bytes()).is_ok(), "{flag:?}");
        }
    }

    /// A file past `MAX_FILE_BYTES` loads while its text and its room fit
    /// `MAX_HELD_SWARM_BYTES`, and is read as one past the bound when they
    /// don't; one past that bound never loads.
    #[test]
    fn a_file_past_the_bound_loads_while_its_room_fits() {
        let entry = |pad: usize| {
            format!(
                r#"{{"autoApprove":{{"publish":false}},"pad":"{}"}}"#,
                "x".repeat(pad)
            )
        };
        let probe = store_of(&entry(0));
        let room = narrowing_room(&probe.entries);
        assert!(room > 0);
        let base = probe.text().unwrap().len();
        let fits = store_of(&entry(MAX_HELD_SWARM_BYTES - room - base))
            .text_after(Effect::Narrowing)
            .unwrap();
        assert_eq!(fits.len() + room, MAX_HELD_SWARM_BYTES);
        assert!(SwarmStore::load(fits.as_bytes()).is_ok());
        let over = store_of(&entry(MAX_HELD_SWARM_BYTES - room - base + 1))
            .text_after(Effect::Narrowing)
            .unwrap();
        assert!(matches!(
            SwarmStore::load(over.as_bytes()),
            Err(Unreadable::TooLarge)
        ));
        let past = vec![b' '; MAX_HELD_SWARM_BYTES + 1];
        assert!(matches!(SwarmStore::load(&past), Err(Unreadable::TooLarge)));
    }
}

#[cfg(test)]
mod signer_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const KEY: &str = "https://a.example";
    const A: [u8; 20] = [0xaa; 20];
    const B: [u8; 20] = [0xbb; 20];

    fn connected() -> SwarmStore {
        let mut store = SwarmStore::new();
        store.connect(KEY, 1);
        store
    }

    /// Design 0015, "The rule's signer": a rule the core turns on names its
    /// signer, and covers only that key; one turned on with none covers
    /// nothing; off, it has none, and its signer goes with it. The feed rule
    /// and the signing rule each have their own.
    #[test]
    fn each_rule_covers_only_its_signer() {
        for (flag, field) in [
            (SwarmFlag::Feeds, FEEDS_SIGNER),
            (SwarmFlag::Signing, SIGNING_SIGNER),
        ] {
            let mut store = connected();
            assert_eq!(store.rule_signer(KEY, flag), None);
            let on = store.set_signed_rule(KEY, flag, Some(&A));
            assert_eq!((on.value, on.effect), (true, Effect::Widening));
            assert_eq!(store.rule_signer(KEY, flag), Some(RuleSigner::Owner(A)));
            assert!(store.rule_signer(KEY, flag).unwrap().covers(&A));
            assert!(!store.rule_signer(KEY, flag).unwrap().covers(&B));
            let text = store.text().unwrap();
            assert!(text.contains(&format!(
                r#""{field}": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#
            )));
            let loaded = SwarmStore::load(text.as_bytes()).unwrap();
            assert_eq!(loaded.rule_signer(KEY, flag), Some(RuleSigner::Owner(A)));
            // The other rule is off, and names no signer.
            let other = if flag == SwarmFlag::Feeds {
                SwarmFlag::Signing
            } else {
                SwarmFlag::Feeds
            };
            assert_eq!(store.rule_signer(KEY, other), None);
            let off = store.set_flag(KEY, flag, false);
            assert_eq!(off.effect, Effect::Narrowing);
            assert_eq!(store.rule_signer(KEY, flag), None);
            assert!(!store.text().unwrap().contains(field));
            store.set_signed_rule(KEY, flag, None);
            assert_eq!(store.rule_signer(KEY, flag), Some(RuleSigner::Unbound));
            assert!(!store.rule_signer(KEY, flag).unwrap().covers(&A));
            // Granted again for another signer: bound again.
            store.set_signed_rule(KEY, flag, Some(&B));
            assert_eq!(store.rule_signer(KEY, flag), Some(RuleSigner::Owner(B)));
            assert!(
                !store
                    .set_signed_rule("https://b.example", flag, Some(&A))
                    .value
            );
        }
        // No signer binds another rule.
        let mut store = connected();
        assert!(
            !store
                .set_signed_rule(KEY, SwarmFlag::Publish, Some(&A))
                .value
        );
        store.set_flag(KEY, SwarmFlag::Publish, true);
        assert_eq!(store.rule_signer(KEY, SwarmFlag::Publish), None);
    }

    /// The reference's `setAutoApprove` writes no signer: a rule it turned
    /// on has none, and covers nothing; turned on again, it keeps a signer
    /// already there.
    #[test]
    fn a_rule_the_reference_turned_on_covers_nothing() {
        let mut store = connected();
        store.set_flag(KEY, SwarmFlag::Feeds, true);
        assert_eq!(
            store.rule_signer(KEY, SwarmFlag::Feeds),
            Some(RuleSigner::Unbound)
        );
        assert!(!store.text().unwrap().contains(FEEDS_SIGNER));
        store.set_signed_rule(KEY, SwarmFlag::Feeds, Some(&A));
        store.set_flag(KEY, SwarmFlag::Feeds, true);
        assert_eq!(
            store.rule_signer(KEY, SwarmFlag::Feeds),
            Some(RuleSigner::Owner(A))
        );
    }

    /// A manifest's enable keeps the signer of a rule already on, the
    /// user's own (one turned on after the decision planned its enable
    /// included), and binds one that was off to the decision's signer, or
    /// to none.
    #[test]
    fn a_manifests_enable_keeps_a_rule_already_on() {
        let flag = SwarmFlag::Feeds;
        let mut store = connected();
        store.manifest_rule(KEY, flag, Some(&A));
        assert_eq!(store.rule_signer(KEY, flag), Some(RuleSigner::Owner(A)));
        store.set_flag(KEY, flag, false);
        store.manifest_rule(KEY, flag, None);
        assert_eq!(store.rule_signer(KEY, flag), Some(RuleSigner::Unbound));
        // The user's null stays: the decision's signer doesn't replace it.
        store.manifest_rule(KEY, flag, Some(&A));
        assert_eq!(store.rule_signer(KEY, flag), Some(RuleSigner::Unbound));
        store.set_signed_rule(KEY, flag, Some(&B));
        store.manifest_rule(KEY, flag, Some(&A));
        assert_eq!(store.rule_signer(KEY, flag), Some(RuleSigner::Owner(B)));
    }

    /// Only an address as the core writes it names a signer: any other
    /// value, or none, covers nothing.
    #[test]
    fn a_signer_the_core_did_not_write_covers_nothing() {
        for value in [
            None,
            Some("null"),
            Some("1"),
            Some("true"),
            Some(r#""""#),
            Some(r#""0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA""#),
            Some(r#""aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#),
            Some(r#""0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#),
            Some(r#""0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaag""#),
            Some(r#"{"owner":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#),
        ] {
            let field = value
                .map(|v| format!(r#","feedsSigner":{v},"signingSigner":{v}"#))
                .unwrap_or_default();
            let file = format!(
                r#"{{"{KEY}":{{"origin":"{KEY}","autoApprove":{{"feeds":true,"signing":true}}{field}}}}}"#
            );
            let store = SwarmStore::load(file.as_bytes()).unwrap();
            for flag in [SwarmFlag::Feeds, SwarmFlag::Signing] {
                assert_eq!(
                    store.rule_signer(KEY, flag),
                    Some(RuleSigner::Unbound),
                    "{value:?}"
                );
            }
        }
    }
}
