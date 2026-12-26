//! What the app before this core let websites do (design 0021, "The
//! stores"): `dapp`, `swarm`, `manifests` and `radicle`. Each is built with
//! the store's own changes, so its file is one the core could have written.
//!
//! No rule comes over ("Always allow"), and a site whose row is left asks
//! again. A storage claim is different: it guards a batch the user has paid
//! for, so none is left.

use std::path::Path;

use fc_approval::stores::{
    DappStore, MAX_FILE_BYTES, MAX_KEYS, Parked, RadicleStore, STORAGE_CLAIMS_FILE, StoreKind,
    SwarmStore,
};
use fc_json::{JsString, JsValue};
use fc_protocol::error::ErrorBody;
use fc_store::file::{Read, read_file, set_aside_names};
use fc_store::fsx::{self, Done};
use fc_swarm_provider::stores::manifests;
use fc_swarm_provider::stores::origin::permission_key;
use fc_wallet_state::vault_meta::{MnemonicAccount, VaultMeta, is_hidden};
use fc_wallet_state::{address_bytes, value_address_bytes};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;

use super::{histories, write};
use crate::accounts::account_index;
use crate::grants::LOST_CLAIMS_FILE;
use crate::secrets::io_kind;
use crate::swarm::stores::MANIFESTS_HOOKS;
use crate::vault::{OpError, invalid_parameters};

/// A row that isn't taken, and why.
#[derive(Debug, PartialEq)]
pub struct Left {
    pub row: usize,
    pub reason: &'static str,
}

/// It isn't what the store's rows are.
pub(super) const FORM: &str = "form";
/// No page has this origin.
pub(super) const ORIGIN: &str = "origin";
/// It is none of the wallet's accounts.
const ACCOUNT: &str = "account";
/// It is a hidden account.
const HIDDEN: &str = "hidden";
/// There are more sites than a file holds, and this one was used before them.
const LIMIT: &str = "limit";

/// The latest time a file can hold.
const MAX_MS: u64 = (1 << 53) - 1;

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(try_from = "u64")]
pub(super) struct Ms(pub u64);

impl TryFrom<u64> for Ms {
    type Error = &'static str;
    fn try_from(ms: u64) -> Result<Ms, Self::Error> {
        (ms <= MAX_MS).then_some(Ms(ms)).ok_or("not a time")
    }
}

pub(super) trait OfASite: DeserializeOwned {
    fn origin(&self) -> &str;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connection {
    origin: String,
    account: String,
    chain_id: u64,
    granted_at_ms: Ms,
    last_used_at_ms: Ms,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    origin: String,
    connected_at_ms: Ms,
    last_used_at_ms: Ms,
}

/// A row of `swarm`.
#[derive(Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
enum SwarmRow {
    Site(Box<RawValue>),
    Claim(Claim),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmSite {
    origin: String,
    connected_at_ms: Ms,
    last_used_at_ms: Ms,
    messaging_at_ms: Option<Ms>,
    storage_at_ms: Option<Ms>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    batch: String,
    origin: String,
    relay: Option<String>,
    added_at_ms: Ms,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    origin: String,
    record: Box<RawValue>,
}

macro_rules! of_a_site {
    ($($row:ty),*) => {
        $(impl OfASite for $row {
            fn origin(&self) -> &str {
                &self.origin
            }
        })*
    };
}
of_a_site!(Connection, Site, SwarmSite, Manifest);

/// The rows of one kind that can be taken, each with its number.
pub(super) struct Sorted<T> {
    pub rows: Vec<(usize, T)>,
    pub left: Vec<Left>,
}

impl<T: OfASite> Sorted<T> {
    /// Two for one site are the app's mistake.
    pub fn new<'a>(rows: impl Iterator<Item = (usize, &'a RawValue)>) -> Result<Self, ErrorBody> {
        let mut sorted = Sorted {
            rows: Vec::new(),
            left: Vec::new(),
        };
        let mut origins = std::collections::HashSet::new();
        for (at, row) in rows {
            let Ok(row) = serde_json::from_str::<T>(row.get()) else {
                sorted.leave(at, FORM);
                continue;
            };
            if !origins.insert(row.origin().to_owned()) {
                return Err(invalid_parameters());
            }
            match permission_key(row.origin()).as_deref() == Some(row.origin()) {
                true => sorted.rows.push((at, row)),
                false => sorted.leave(at, ORIGIN),
            }
        }
        Ok(sorted)
    }

    fn leave(&mut self, row: usize, reason: &'static str) {
        self.left.push(Left { row, reason });
    }
}

pub(super) fn numbered(rows: &[Box<RawValue>]) -> impl Iterator<Item = (usize, &RawValue)> {
    rows.iter().map(|row| &**row).enumerate()
}

/// The connections of sites to the wallet.
pub struct Dapp(Sorted<Connection>);

impl Dapp {
    pub fn new(rows: &[Box<RawValue>]) -> Result<Dapp, ErrorBody> {
        Sorted::new(numbered(rows)).map(Dapp)
    }

    /// With the numbers that the wallet of `meta` has for the accounts.
    pub fn of(self, meta: &VaultMeta) -> Built {
        let records = meta.records();
        let account_of = |address: &str| {
            let address = address_bytes(address)?;
            records.iter().find_map(|record| {
                let index = MnemonicAccount::of(record)?.index;
                let record = meta.record(index)?;
                let is_it = record.get("address").and_then(value_address_bytes) == Some(address);
                is_it.then_some((account_index(index)?, is_hidden(&record)))
            })
        };
        let mut store = DappStore::new();
        let mut taken = 0;
        let Sorted { rows, mut left } = self.0;
        for (row, site) in rows {
            let reason = match account_of(&site.account) {
                _ if !(1..=fc_approval::MAX_CHAIN_ID).contains(&site.chain_id) => FORM,
                None => ACCOUNT,
                Some((_, true)) => HIDDEN,
                Some((account, false)) => {
                    let granted = site.granted_at_ms.0;
                    store.connect(&site.origin, account, site.chain_id, granted);
                    store.touch(&site.origin, None, site.last_used_at_ms.0);
                    taken += 1;
                    continue;
                }
            };
            left.push(Left { row, reason });
        }
        Built::new(What::Dapp(store), taken, left)
    }
}

/// A store as it is written.
pub struct Built {
    what: What,
    pub taken: usize,
    pub left: Vec<Left>,
}

enum What {
    Dapp(DappStore),
    Swarm(SwarmStore),
    /// The file.
    Manifests(String),
    Radicle(RadicleStore),
}

/// The most the origins of a store may have together: with what else it says of
/// 4,096 sites, that fits into its file.
const MAX_ORIGIN_BYTES: usize = 1024 * 1024;

impl Built {
    fn new(what: What, taken: usize, mut left: Vec<Left>) -> Built {
        left.sort_by_key(|left| left.row);
        Built { what, taken, left }
    }

    /// The sites with their grants, and the claims. A claim stays with a
    /// site that isn't connected, and with an origin no page has: it only
    /// keeps the others from the batch.
    ///
    /// With `claims_lost` the rows have none. So it is, too, where there are
    /// more than a file holds, and the answer says it.
    pub fn swarm(rows: &[Box<RawValue>], claims_lost: bool) -> Result<(Built, bool), ErrorBody> {
        let mut sites = Vec::new();
        let mut claims = Vec::new();
        let mut batches = std::collections::HashSet::new();
        for (at, row) in numbered(rows) {
            match serde_json::from_str(row.get()).map_err(|_| invalid_parameters())? {
                SwarmRow::Site(site) => sites.push((at, site)),
                SwarmRow::Claim(claim) => {
                    let is_new = batches.insert(claim.batch.clone());
                    if claims_lost || !is_batch(&claim.batch) || !is_new {
                        return Err(invalid_parameters());
                    }
                    claims.push(claim);
                }
            }
        }
        let sites = sites.iter().map(|(at, site)| (*at, &**site));
        let mut sites = Sorted::<SwarmSite>::new(sites)?;
        // Nobody can go on without this store, so its size can't be a reason
        // to refuse it.
        let last_used = |site: &SwarmSite| std::cmp::Reverse(site.last_used_at_ms.0);
        sites.rows.sort_by_key(|(_, site)| last_used(site));
        let mut room = MAX_ORIGIN_BYTES;
        let fitting = sites.rows.iter().take(MAX_KEYS).take_while(|(_, site)| {
            let fits = room.checked_sub(site.origin.len());
            room = fits.unwrap_or(0);
            fits.is_some()
        });
        let fitting = fitting.count();
        for (at, _) in sites.rows.split_off(fitting) {
            sites.leave(at, LIMIT);
        }
        sites.rows.sort_by_key(|(at, _)| *at);
        let Sorted { rows: sites, left } = sites;
        let mut store = SwarmStore::new();
        for (_, site) in &sites {
            store.connect(&site.origin, site.connected_at_ms.0);
            store.touch(&site.origin, site.last_used_at_ms.0);
            if let Some(at) = site.messaging_at_ms {
                store.grant_messaging(&site.origin, at.0);
            }
            if let Some(at) = site.storage_at_ms {
                store.grant_storage(&site.origin, at.0);
            }
        }
        let without_claims = store.clone();
        for claim in &claims {
            let (origin, at) = (&claim.origin, claim.added_at_ms.0);
            // What isn't there is only lent for the record. A grant at 0 is
            // none.
            let is_connected = store.entry(origin).is_some();
            let has_storage = store.has_storage(origin);
            if !is_connected {
                store.connect(origin, at);
            }
            if !has_storage {
                store.grant_storage(origin, at.max(1));
            }
            let made = store.record_storage_batch(origin, &claim.batch, claim.relay.as_deref(), at);
            if !made.value {
                return Err(invalid_parameters());
            }
            if !has_storage {
                store.revoke_storage(origin);
            }
            if !is_connected {
                store.revoke(origin);
            }
        }
        // Both files are written as a whole.
        store.take_claims_write();
        // As above: their number can't be a reason either.
        let fits = store.text().is_ok() && store.claims_text().is_some_and(|text| text.is_ok());
        let (store, claims, claims_lost) = match fits {
            true => (store, claims.len(), claims_lost),
            false => (without_claims, 0, true),
        };
        let taken = sites.len() + claims;
        Ok((Built::new(What::Swarm(store), taken, left), claims_lost))
    }

    pub fn manifests(rows: &[Box<RawValue>]) -> Result<Built, ErrorBody> {
        let Sorted { rows, mut left } = Sorted::<Manifest>::new(numbered(rows))?;
        let mut records: Vec<(JsString, JsValue)> = Vec::new();
        for (row, site) in rows {
            let record = fc_json::parse(site.record.get()).ok();
            match record.and_then(manifests::from_old_app) {
                Some(record) => records.push((site.origin.as_str().into(), record)),
                None => left.push(Left { row, reason: FORM }),
            }
        }
        let taken = records.len();
        let file = manifests::file_of(records).ok_or_else(invalid_parameters)?;
        Ok(Built::new(What::Manifests(file), taken, left))
    }

    /// Whether a site may sign as the user's Radicle identity is a rule: it
    /// answers every signature from then on.
    pub fn radicle(rows: &[Box<RawValue>]) -> Result<Built, ErrorBody> {
        let Sorted { rows, left } = Sorted::<Site>::new(numbered(rows))?;
        let mut store = RadicleStore::new();
        for (_, site) in &rows {
            store.connect(&site.origin, site.connected_at_ms.0);
            // Within a minute it changes nothing.
            let _ = store.touch(&site.origin, site.last_used_at_ms.0);
        }
        Ok(Built::new(What::Radicle(store), rows.len(), left))
    }

    /// Writes it whole into `root`, and reads it back. `may` is asked once,
    /// right before.
    pub fn write(&self, root: &Path, may: &dyn Fn() -> Result<(), OpError>) -> Result<(), OpError> {
        let too_large = |_| OpError::Invalid("More than the file holds");
        let changed = OpError::Storage("changed");
        let is_there = match &self.what {
            What::Dapp(store) => {
                let text = store.text().map_err(too_large)?;
                may()?;
                write(&root.join(DAPP.file_name()), &text, DAPP.name())?;
                dapp(root).as_ref() == Some(store)
            }
            What::Swarm(store) => {
                let text = store.text().map_err(too_large)?;
                let claims = store.claims_text().ok_or(OpError::Internal)?;
                let claims = claims.map_err(too_large)?;
                may()?;
                write(&root.join(STORAGE_CLAIMS_FILE), &claims, "swarm_claims")?;
                write(&root.join(SWARM.file_name()), &text, SWARM.name())?;
                swarm(root).as_ref() == Some(store)
            }
            What::Manifests(text) => {
                may()?;
                write(&root.join(manifests::FILE_NAME), text, MANIFESTS_HOOKS)?;
                bytes(root, manifests::FILE_NAME, manifests::MAX_FILE_BYTES).as_deref()
                    == Some(text.as_bytes())
            }
            What::Radicle(store) => {
                let text = store.text().map_err(too_large)?;
                may()?;
                write(&root.join(RADICLE.file_name()), &text, RADICLE.name())?;
                radicle(root).as_ref() == Some(store)
            }
        };
        is_there.then_some(()).ok_or(changed)
    }
}

const DAPP: StoreKind = StoreKind::Dapp;
const SWARM: StoreKind = StoreKind::Swarm;
const RADICLE: StoreKind = StoreKind::Radicle;

/// All that is written here.
pub fn files() -> [&'static str; 5] {
    [
        DAPP.file_name(),
        SWARM.file_name(),
        STORAGE_CLAIMS_FILE,
        manifests::FILE_NAME,
        RADICLE.file_name(),
    ]
}

/// Whether a file that claims may have been in was set aside, by any start
/// ([`crate::grants::Grants::configure`]), or some were lost since. A copy that
/// nobody can list may be there.
pub(super) fn lost_claims(root: &Path) -> bool {
    let is_aside = |entry: std::fs::DirEntry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let is_time = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        name == LOST_CLAIMS_FILE
            || set_aside_names(SWARM.file_name()).any(|aside| aside == name)
            || name
                .strip_prefix(STORAGE_CLAIMS_FILE)
                .and_then(|rest| rest.strip_prefix(".corrupt-"))
                .is_some_and(is_time)
    };
    match std::fs::read_dir(root) {
        Ok(mut entries) => entries.any(|entry| entry.map_or(true, is_aside)),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// As the store has them: 64 lowercase hex characters.
pub(super) fn is_batch(text: &str) -> bool {
    let is_hex = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    text.len() == 64 && text.bytes().all(is_hex)
}

fn bytes(root: &Path, name: &str, bound: usize) -> Option<Vec<u8>> {
    match read_file(&root.join(name), bound) {
        Read::Bytes(bytes) => Some(bytes),
        _ => None,
    }
}

/// The files where they can be read. What can't be stays where it is.
pub fn dapp(root: &Path) -> Option<DappStore> {
    DappStore::load(&bytes(root, DAPP.file_name(), MAX_FILE_BYTES)?).ok()
}

/// Removes what was written for a `store` that isn't taken after all.
pub fn remove(root: &Path, store: &str) -> Result<(), OpError> {
    let name = match store {
        super::DAPP => DAPP.file_name(),
        super::MANIFESTS => manifests::FILE_NAME,
        super::RADICLE => RADICLE.file_name(),
        super::FEEDS => fc_swarm_provider::stores::feeds::FILE_NAME,
        super::PUBLISHED => return histories::remove(root, &histories::PUBLISHED),
        super::PAYMENTS => return histories::remove(root, &histories::PAYMENTS),
        _ => return Ok(()),
    };
    remove_file(&root.join(name))
}

pub(super) fn remove_file(path: &Path) -> Result<(), OpError> {
    match fsx::remove(path, || true) {
        Ok(Some(Done::NotDurable)) => Err(OpError::Storage("not_durable")),
        Ok(_) => Ok(()),
        Err(error) => Err(OpError::Storage(io_kind(&error))),
    }
}

pub fn radicle(root: &Path) -> Option<RadicleStore> {
    RadicleStore::load(&bytes(root, RADICLE.file_name(), MAX_FILE_BYTES)?).ok()
}

pub fn swarm(root: &Path) -> Option<SwarmStore> {
    let mut store = SwarmStore::load(&bytes(root, SWARM.file_name(), MAX_FILE_BYTES)?).ok()?;
    let claims = Parked::read(&bytes(root, STORAGE_CLAIMS_FILE, MAX_FILE_BYTES)?).ok()?;
    claims.claims()?;
    store.set_parked(claims);
    Some(store)
}

pub fn manifests_read(root: &Path) -> bool {
    bytes(root, manifests::FILE_NAME, manifests::MAX_FILE_BYTES)
        .is_some_and(|bytes| manifests::reads(&bytes))
}
