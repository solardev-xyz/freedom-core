//! A pending SafeTx's entry in `safe-pending.json` (design 0016, "Owner
//! signatures" and "The pending store"; SAFE-2's S3): written as the
//! reference's `startSafeSend` writes it, and read back, checked, before
//! anything signs or executes it. The store itself, its file, its bound
//! and its set-aside of an unreadable file, is PRF-5f's
//! ([`crate::safe_pending`]); this is the codec of one entry.
//!
//! - **Written** ([`written`]): `{ chainId, safeAddress, safeTxData,
//!   safeTxHash, typedData, threshold, display, signatures, createdAt }`,
//!   in that order, as `safe-transactions.js` builds it and
//!   `vectors/safe.json`'s flows record it: the fields and the typed data
//!   as fc-safe writes them (`SafeTx::fields`, `SafeTx::typed_data`), the
//!   hash in lowercase hex, `display` the caller's opaque value as JS keeps
//!   it (left out when none was given, as `JSON.stringify` leaves out an
//!   undefined one), and each signature `{ signer, data }`, the owner's
//!   address checksummed and the 65 bytes in lowercase hex, in the order
//!   the owners signed.
//! - **Read** ([`read`]), for the record's Safe: an object on chain 100,
//!   for the record's address, whose `safeTxData` reads back as one of
//!   Freedom's SafeTxs (`SafeTx::from_fields`) and whose `safeTxHash` is
//!   that SafeTx's hash for the Safe. An entry that isn't is
//!   [`SetAside`]: nothing signs or executes it, and the board leaves it
//!   out. Its `typedData` isn't read: nothing signs from it, since every
//!   signature is over the hash of the fields.
//! - **Its signatures** are each checked as fc-safe checks an owner's
//!   (`OwnerSignature::check`): 65 bytes, `v` 27 or 28, a low `s`,
//!   recovered over the SafeTx's hash to the signer it names, one of the
//!   record's owners (deviation `owner-signatures`). Any other is refused,
//!   and a second from one owner is dropped: neither counts, and the entry
//!   stays.
//! - **The core's proposal mark** ([`PROPOSAL`], design 0016, "Owner
//!   signatures"; S6): `safe.propose` marks the entry it writes with
//!   `coreProposal: { chainId, safeAddress, safeTxHash }`, the Safe's chain
//!   and checksummed address and the SafeTx's hash it recomputed, after
//!   `createdAt` ([`mark`]). Only the core writes it: main's
//!   `safe_pending.set` drops any the caller gives, and keeps the one the
//!   index's entry already carries only while the new entry is for the
//!   same Safe and recomputes to the same SafeTx ([`from_main`]). An entry
//!   [`read`] reads is [`Entry::proposed`] when its mark is exactly the one
//!   the core writes for the record's Safe and the recomputed hash, and
//!   `safe.sign_owner` signs no other. The reference's readers ignore the
//!   member, and its writers keep it (`{ ...current, signatures }`).
//! - **Who proposed it** (design 0025, "A Safe's executor"): `safe.propose`
//!   marks the entry it writes with its source, `coreSource` ([`SOURCE`],
//!   [`mark_source`]): `"wallet"` for the wallet's own proposal, `{ site }`
//!   with the page's key for a page's, after its proposal mark. Main's
//!   `safe_pending.set` can't set it, and keeps the index's entry's only
//!   with its proposal mark. A site the entry names by the reference's
//!   `display.site` is kept through main's writes of the same SafeTx too.
//!   [`Entry::source`] is the wallet only for an entry the core proposed
//!   as the wallet's, with no site named; a site where either mark names
//!   one; and unrecorded for any other, an entry proposed before the mark.
//!   A site's SafeTx goes only with the site's look (DSK-5b), and
//!   [`Entry::site`] names the site's key, the core's mark first.
//! - **Taken from its site** (design 0025, DSK-5b: `send.withdraw_origin`,
//!   after a site's guard refused its execution): the core rewrites the
//!   entry of the same SafeTx without `display.site`, and marks it
//!   `coreSource: { withdrawn }` with the site it had ([`withdrawn`]). The
//!   entry is then the wallet's own where the core proposed it (its
//!   proposal mark exact), and still unrecorded where it didn't: an older
//!   entry is proposed again from the wallet either way. Main can't set
//!   the mark, as it can't set any [`SOURCE`].

use fc_evm::{checksum_address, parse_address, parse_bytes, to_hex};
use fc_json::JsValue;
use fc_protocol::error::ErrorBody;
use fc_safe::constants::CHAIN_ID;
use fc_safe::{OwnerSignature, SafeTx, Signatures};

/// The member that holds the core's proposal mark.
pub const PROPOSAL: &str = "coreProposal";

/// The member that holds who proposed the entry's SafeTx: `"wallet"`, or
/// `{ site }` with the page's key.
pub const SOURCE: &str = "coreSource";

/// What [`SOURCE`] holds for the wallet's own proposal.
const WALLET: &str = "wallet";

/// The member of a [`SOURCE`] object that holds the site a SafeTx was
/// taken from ([`withdrawn`]).
const WITHDRAWN: &str = "withdrawn";

/// Why an entry is set aside: nothing signs or executes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetAside {
    /// Not an object, or `signatures` isn't an array.
    Shape,
    /// `chainId` isn't Gnosis's.
    Chain,
    /// `safeAddress` isn't the record's.
    Safe,
    /// `safeTxData` isn't one of Freedom's SafeTxs (fc-safe's refusal).
    Fields,
    /// `safeTxHash` isn't the hash of its fields for the record's Safe.
    Hash,
}

impl SetAside {
    /// Its name in the log.
    pub fn reason(self) -> &'static str {
        match self {
            SetAside::Shape => "shape",
            SetAside::Chain => "chain",
            SetAside::Safe => "safe",
            SetAside::Fields => "fields",
            SetAside::Hash => "hash",
        }
    }
}

/// An entry read back for the record's Safe.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The SafeTx and its hash, which `safe.execute` executes (S4) and S6
    /// has a Ledger owner sign.
    pub tx: SafeTx,
    pub hash: [u8; 32],
    /// The signatures that count: checked, one per owner.
    pub signatures: Signatures,
    /// How many were refused or dropped.
    pub refused: usize,
    pub superseded: bool,
    /// It carries the core's mark for the record's Safe and this SafeTx:
    /// `safe.propose` wrote it ([`PROPOSAL`]).
    pub proposed: bool,
    /// Who proposed it, as the entry records it ([`SOURCE`]).
    pub source: fc_approval::Source,
    /// A site's: the site's key, where the entry names it as text, the
    /// core's [`SOURCE`] first, then the reference's `display.site`.
    pub site: Option<String>,
}

/// An entry as `safe-pending.json` holds it, read for the Safe at `safe`
/// whose record's owners are `owners`.
pub fn read(entry: &JsValue, safe: &[u8; 20], owners: &[[u8; 20]]) -> Result<Entry, SetAside> {
    let JsValue::Object(_) = entry else {
        return Err(SetAside::Shape);
    };
    let signed = entry
        .get("signatures")
        .and_then(JsValue::as_array)
        .ok_or(SetAside::Shape)?;
    if !on_gnosis(entry) {
        return Err(SetAside::Chain);
    }
    if safe_of(entry) != Some(*safe) {
        return Err(SetAside::Safe);
    }
    let (tx, hash) = tx_of(entry, safe)?;
    let mut signatures = Signatures::new();
    let mut refused = 0;
    for signature in signed {
        let checked = signature
            .get("signer")
            .and_then(JsValue::as_str)
            .and_then(|text| parse_address(text).ok())
            .zip(
                signature
                    .get("data")
                    .and_then(JsValue::as_str)
                    .and_then(|text| parse_bytes(text, "data").ok()),
            )
            .and_then(|(signer, data)| OwnerSignature::check(&hash, &data, &signer, owners).ok());
        match checked {
            Some(checked) if signatures.add(checked) => {}
            _ => refused += 1,
        }
    }
    Ok(Entry {
        tx,
        hash,
        signatures,
        refused,
        superseded: entry.get("superseded").is_some_and(JsValue::truthy),
        proposed: entry.get(PROPOSAL) == Some(&proposal(safe, &hash)),
        source: source_of(entry, safe, &hash),
        site: site_of(entry),
    })
}

/// Who proposed `entry`'s SafeTx `hash` of the Safe at `safe`: a site where
/// the core's [`SOURCE`] or the reference's `display.site` names one; the
/// wallet where the core marked its own proposal of it; unrecorded
/// otherwise.
///
/// A SafeTx the core took from its site ([`withdrawn`]) names none: it is
/// the wallet's where the core proposed it.
fn source_of(entry: &JsValue, safe: &[u8; 20], hash: &[u8; 32]) -> fc_approval::Source {
    let marked = entry.get(SOURCE);
    let taken = marked.is_some_and(is_withdrawn);
    let site = marked.is_some_and(|source| matches!(source, JsValue::Object(_))) && !taken;
    if site || displayed_site(entry).is_some() {
        return fc_approval::Source::Site;
    }
    let proposed = entry.get(PROPOSAL) == Some(&proposal(safe, hash));
    let wallet = taken || marked.and_then(JsValue::as_str) == Some(WALLET);
    match wallet && proposed {
        true => fc_approval::Source::Wallet,
        false => fc_approval::Source::Unrecorded,
    }
}

/// A [`SOURCE`] that records a site it was taken from, and no other member.
fn is_withdrawn(source: &JsValue) -> bool {
    matches!(source, JsValue::Object(props) if props.len() == 1 && props[0].0 == WITHDRAWN)
}

/// The site's key `entry` names as text: the core's [`SOURCE`]'s `site`,
/// else the reference's `display.site` where it is a non-empty string.
/// None for an entry taken from its site ([`withdrawn`]) that names none
/// since, and for a site named in another form.
fn site_of(entry: &JsValue) -> Option<String> {
    let text = |value: Option<&JsValue>| {
        value
            .and_then(JsValue::as_str)
            .filter(|site| !site.is_empty())
            .map(str::to_owned)
    };
    let marked = entry.get(SOURCE).filter(|source| !is_withdrawn(source));
    text(marked.and_then(|source| source.get("site"))).or_else(|| text(displayed_site(entry)))
}

/// The entry of the same SafeTx taken from its site (design 0025, DSK-5b;
/// `core-sends.js` `withdrawSite`): `entry` without `display.site`, and
/// [`SOURCE`] set to `{ withdrawn }`, the site it named (the core's mark
/// first, then `display.site`, as it was). None where `entry` names no
/// site: nothing to take.
pub fn withdrawn(entry: &JsValue) -> Option<JsValue> {
    let marked = entry.get(SOURCE).filter(|source| !is_withdrawn(source));
    let marked_site = marked
        .filter(|source| matches!(source, JsValue::Object(_)))
        .map(|source| source.get("site").cloned().unwrap_or(JsValue::Null));
    let site = marked_site.or_else(|| displayed_site(entry).cloned())?;
    let mut entry = entry.clone();
    if let Some(JsValue::Object(display)) = entry.get_mut("display") {
        display.retain(|(key, _)| *key != "site");
    }
    entry.set(SOURCE, JsValue::Object(vec![(WITHDRAWN.into(), site)]));
    Some(entry)
}

/// The site the reference's `display.site` names: any value but `null`
/// (`core-sends.js` `siteOf`).
fn displayed_site(entry: &JsValue) -> Option<&JsValue> {
    let site = entry
        .get("display")
        .and_then(|display| display.get("site"))?;
    (!matches!(site, JsValue::Null | JsValue::Undefined)).then_some(site)
}

/// `chainId` is Gnosis's.
fn on_gnosis(entry: &JsValue) -> bool {
    matches!(entry.get("chainId"), Some(JsValue::Number(n)) if *n == CHAIN_ID as f64)
}

/// The Safe `safeAddress` names.
fn safe_of(entry: &JsValue) -> Option<[u8; 20]> {
    entry
        .get("safeAddress")
        .and_then(JsValue::as_str)
        .and_then(|text| parse_address(text).ok())
}

/// The SafeTx `safeTxData` holds, one of Freedom's, and its hash for the
/// Safe at `safe`, which `safeTxHash` must name.
fn tx_of(entry: &JsValue, safe: &[u8; 20]) -> Result<(SafeTx, [u8; 32]), SetAside> {
    let fields = entry
        .get("safeTxData")
        .and_then(|fields| serde_json::from_str::<serde_json::Value>(&fields.stringify()).ok())
        .ok_or(SetAside::Fields)?;
    let tx = SafeTx::from_fields(&fields).map_err(|_| SetAside::Fields)?;
    let hash = tx.hash(safe).map_err(|_| SetAside::Fields)?;
    let named = entry
        .get("safeTxHash")
        .and_then(JsValue::as_str)
        .and_then(|text| parse_bytes(text, "safeTxHash").ok());
    if named.as_deref() != Some(hash.as_slice()) {
        return Err(SetAside::Hash);
    }
    Ok((tx, hash))
}

/// What an entry is for, with no record to read it against: the Safe its
/// `safeAddress` names on Gnosis, and the hash its fields recompute to for
/// that Safe, which its `safeTxHash` names. None for an entry that isn't
/// one of Freedom's SafeTxs on Gnosis.
fn identity(entry: &JsValue) -> Option<([u8; 20], [u8; 32])> {
    if !matches!(entry, JsValue::Object(_)) || !on_gnosis(entry) {
        return None;
    }
    let safe = safe_of(entry)?;
    let (_, hash) = tx_of(entry, &safe).ok()?;
    Some((safe, hash))
}

/// The core's proposal mark for the SafeTx `hash` of the Safe at `safe` on
/// Gnosis: the only value [`read`] takes as one.
pub fn proposal(safe: &[u8; 20], hash: &[u8; 32]) -> JsValue {
    JsValue::Object(vec![
        ("chainId".into(), JsValue::Number(CHAIN_ID as f64)),
        (
            "safeAddress".into(),
            JsValue::string(checksum_address(safe).as_str()),
        ),
        ("safeTxHash".into(), JsValue::string(to_hex(hash).as_str())),
    ])
}

/// Whether `entry` carries the core's proposal mark for what it is: the
/// Safe its `safeAddress` names on Gnosis and the SafeTx its fields
/// recompute to (the board's `proposed` under SAFE-3's field, design 0016,
/// C1).
pub fn is_proposed(entry: &JsValue) -> bool {
    identity(entry).is_some_and(|(safe, hash)| entry.get(PROPOSAL) == Some(&proposal(&safe, &hash)))
}

/// `safe.propose`'s entry marked as the core's, for the SafeTx `hash` of
/// the Safe at `safe`: [`PROPOSAL`] set, after the reference's members.
pub fn mark(entry: &mut JsValue, safe: &[u8; 20], hash: &[u8; 32]) {
    entry.set(PROPOSAL, proposal(safe, hash));
}

/// `safe.propose`'s entry marked with its source, after its proposal
/// mark ([`SOURCE`]): a page's, with the page's key `site`, or the
/// wallet's own.
pub fn mark_source(entry: &mut JsValue, site: Option<&str>) {
    let source = match site {
        Some(site) => JsValue::Object(vec![("site".into(), JsValue::string(site))]),
        None => JsValue::string(WALLET),
    };
    entry.set(SOURCE, source);
}

/// The entry main's `safe_pending.set` writes, `entry` as given but the
/// mark: any [`PROPOSAL`] member it carries is dropped, and `current`'s
/// (the index's entry as it stands) is kept, after the others, only when
/// `current` carries the core's mark for what it is, and `entry` is for
/// the same Safe on Gnosis and recomputes to the same SafeTx. So main can
/// add signatures, `display` or `superseded` to a proposed entry and keep
/// its mark, but never mark one: a SafeTx or a Safe changed, or a mark
/// copied from another entry, leaves it unmarked. [`SOURCE`] goes the same
/// way, after the mark. And a site `current` names by `display.site` stays
/// in the same SafeTx's entry, whatever `display` main sends: no write of
/// main's takes a SafeTx from its site (design 0025, "A Safe's executor").
pub fn from_main(mut entry: JsValue, current: Option<&JsValue>) -> JsValue {
    if let JsValue::Object(props) = &mut entry {
        props.retain(|(key, _)| *key != PROPOSAL && *key != SOURCE);
    }
    let same = current.and_then(|current| {
        let of = identity(current)?;
        (identity(&entry) == Some(of)).then_some(current)
    });
    if let Some(site) = same.and_then(displayed_site) {
        let mut display = entry
            .get("display")
            .filter(|display| matches!(display, JsValue::Object(_)))
            .cloned()
            .unwrap_or_else(|| JsValue::Object(Vec::new()));
        display.set("site", site.clone());
        entry.set("display", display);
    }
    let kept = current.and_then(|current| {
        let (safe, hash) = identity(current)?;
        let mark = proposal(&safe, &hash);
        (current.get(PROPOSAL) == Some(&mark) && identity(&entry) == Some((safe, hash)))
            .then_some(mark)
    });
    if let Some(mark) = kept {
        entry.set(PROPOSAL, mark);
        if let Some(source) = current.and_then(|current| current.get(SOURCE)) {
            entry.set(SOURCE, source.clone());
        }
    }
    entry
}

/// What [`written`] writes.
pub struct New<'a> {
    pub safe: &'a [u8; 20],
    pub tx: &'a SafeTx,
    pub hash: &'a [u8; 32],
    pub threshold: usize,
    pub display: Option<&'a JsValue>,
    /// In the order the owners signed.
    pub signatures: &'a [OwnerSignature],
    /// `Date.now()`, the wall clock's milliseconds.
    pub created_at_ms: u64,
}

/// The entry `startSafeSend` writes, with the vault owners' signatures as
/// `collectFreeSignatures` then adds them.
pub fn written(new: &New<'_>) -> Result<JsValue, ErrorBody> {
    let js = |value: serde_json::Value| {
        fc_json::parse(&value.to_string()).map_err(|_| crate::vault::internal())
    };
    let signatures = new
        .signatures
        .iter()
        .map(|signature| {
            JsValue::Object(vec![
                (
                    "signer".into(),
                    JsValue::string(checksum_address(signature.owner()).as_str()),
                ),
                (
                    "data".into(),
                    JsValue::string(to_hex(signature.signature()).as_str()),
                ),
            ])
        })
        .collect();
    let mut entry = vec![
        (
            "chainId".into(),
            JsValue::Number(fc_safe::constants::CHAIN_ID as f64),
        ),
        (
            "safeAddress".into(),
            JsValue::string(checksum_address(new.safe).as_str()),
        ),
        ("safeTxData".into(), js(new.tx.fields())?),
        (
            "safeTxHash".into(),
            JsValue::string(to_hex(new.hash).as_str()),
        ),
        ("typedData".into(), js(new.tx.typed_data(new.safe))?),
        ("threshold".into(), JsValue::Number(new.threshold as f64)),
    ];
    if let Some(display) = new.display {
        entry.push(("display".into(), display.clone()));
    }
    entry.push(("signatures".into(), JsValue::Array(signatures)));
    entry.push((
        "createdAt".into(),
        JsValue::Number(new.created_at_ms as f64),
    ));
    Ok(JsValue::Object(entry))
}

#[cfg(test)]
mod tests;
