//! How much of what the app before this core kept is taken over (design 0021,
//! "What has been taken"): `old-app.json`, beside the vault.
//!
//! - **Until it says `done`** the engine loads none of the stores that the old
//!   app's rows go to, and refuses each method that isn't
//!   [`early`](fc_protocol::methods::Method::early). So nothing in memory has
//!   to follow a file that is written under it.
//! - **Only a hello writes `done`** ([`starts`]), once it has read what was
//!   taken, or found that there is nothing to take.
//! - **It is for good.** What a write left behind is on the disk before
//!   anything goes by it.
//! - **The first hello writes the file.** So one that is missing beside a
//!   vault or a store was lost, and says nothing against them. In a running
//!   engine nothing goes on without it ([`Progress::here`]).
//! - **Each store is written whole** ([`take`]), read back, and only then said
//!   to be taken. So a crash in between means that it is asked for again, and
//!   comes to the same.

mod accounts;
mod feeds;
mod histories;
mod sites;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_store::file::{self, Read};
use fc_store::fsx::{self, Done};
use fc_vault::state::VaultState;
use fc_wallet_state::vault_meta::VaultMeta;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;

use crate::old_wallet::OldApp;
use crate::secrets::io_kind;
use crate::testhooks::GrantWrite;
use crate::vault::{OpError, invalid_parameters, vault_digest};
use accounts::Accounts;
use feeds::Feeds;
use histories::History;
use sites::{Built, Dapp};

const FILE_NAME: &str = "old-app.json";
/// How many of a store's rows an answer names that weren't taken. Of more, the
/// app only hears that there are some.
const MAX_LEFT: usize = 4_096;
/// What each store answered is in it.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const VERSION: u32 = 1;
/// It is there, and isn't one of ours.
const FORM: OpError = OpError::Storage("form");

/// The stores that are taken, by the names the app gives them.
const STORES: &[&str] = &[
    ACCOUNTS, DAPP, SWARM, MANIFESTS, RADICLE, FEEDS, PUBLISHED, PAYMENTS,
];
const ACCOUNTS: &str = "accounts";
const DAPP: &str = "dapp";
const SWARM: &str = "swarm";
const MANIFESTS: &str = "manifests";
const RADICLE: &str = "radicle";
const FEEDS: &str = "feeds";
const PUBLISHED: &str = "published";
const PAYMENTS: &str = "payments";
/// Those that mean one wallet's accounts, and are nothing without it.
const OF_THE_WALLET: &[&str] = &[ACCOUNTS, DAPP, FEEDS];
/// Those the user can't go on without: a storage claim that isn't taken gives
/// a batch the user has paid for to any site that asks.
const NEEDED: &[&str] = &[SWARM];

/// Where the files are.
#[derive(Debug, Clone, Default)]
pub struct Place {
    /// The vault's directory, with `old-app.json` and the accounts.
    pub vault: PathBuf,
    /// The Freedom root, with what sites may do.
    pub root: PathBuf,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Not all is taken.
    #[default]
    Open,
    /// All is, and the next engine reads it. As a hello's answer: the disk
    /// was in the way, and the app opens the next engine again.
    Taken,
    Done,
}

/// `old-app.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Progress {
    version: u32,
    state: State,
    /// The address of the wallet whose rows are taken; `None` where the user
    /// goes on without one, and before the first store.
    wallet: Option<String>,
    /// What each store that is taken answered.
    taken: BTreeMap<String, Value>,
    /// The stores the user goes on without.
    without: Vec<String>,
    /// The user has left the old app's Radicle identity for the wallet's.
    #[serde(default)]
    radicle_left: bool,
    /// Which site added which batch couldn't be read.
    #[serde(default)]
    claims_lost: bool,
}

impl Default for Progress {
    fn default() -> Progress {
        Progress {
            version: VERSION,
            state: State::Open,
            wallet: None,
            taken: BTreeMap::new(),
            without: Vec::new(),
            radicle_left: false,
            claims_lost: false,
        }
    }
}

/// The answer of what has to wait for the old app's data.
pub fn pending() -> ErrorBody {
    let message = "What the old app kept isn't all taken over yet";
    ErrorBody::new(ErrorCode::OldAppPending, message)
}

/// The rows of the store that is being sent. A request can't be longer than a
/// frame, so they come in several.
#[derive(Default)]
pub struct Rows {
    store: String,
    rows: Vec<Box<RawValue>>,
    bytes: usize,
    /// Said by any of the requests, and so of the whole.
    same_phrase: bool,
    claims_lost: bool,
}

/// The most they may have together.
const MAX_ROW_BYTES: usize = 32 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TakeParams {
    store: String,
    /// The number of the first one here. The first of all starts anew.
    from: usize,
    rows: Vec<Box<RawValue>>,
    last: bool,
    /// `accounts`: the user says that the wallet is the one of the list.
    #[serde(default)]
    same_phrase: bool,
    /// `swarm`: the claims don't read, and the rows have none.
    claims: Option<Claims>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Claims {
    Unknown,
}

impl Rows {
    /// Adds a request's, and gives the store with its last ones. A refusal
    /// drops them all, and the app begins again.
    pub fn add(&mut self, params: Option<&str>) -> Result<Option<Take>, ErrorBody> {
        let mut so_far = std::mem::take(self);
        let params: TakeParams =
            serde_json::from_str(params.unwrap_or("{}")).map_err(|_| invalid_parameters())?;
        if params.from == 0 {
            so_far = Rows {
                store: params.store,
                ..Rows::default()
            };
        } else if (&so_far.store, so_far.rows.len()) != (&params.store, params.from) {
            return Err(invalid_parameters());
        }
        so_far.bytes += params.rows.iter().map(|row| row.get().len()).sum::<usize>();
        if so_far.bytes > MAX_ROW_BYTES {
            return Err(ErrorBody::new(ErrorCode::TooLarge, "Too many rows"));
        }
        so_far.rows.extend(params.rows);
        so_far.same_phrase |= params.same_phrase;
        so_far.claims_lost |= params.claims.is_some();
        if params.last {
            return Take::new(&so_far).map(Some);
        }
        *self = so_far;
        Ok(None)
    }
}

/// A store, all of its rows here.
pub enum Take {
    Accounts(Accounts),
    Dapp(Dapp),
    Swarm { built: Built, claims_lost: bool },
    Manifests(Built),
    Radicle(Built),
    Feeds(Feeds),
    Published(History),
    Payments(History),
}

impl Take {
    fn new(sent: &Rows) -> Result<Take, ErrorBody> {
        let (rows, store) = (&sent.rows, sent.store.as_str());
        let (same_phrase, claims_lost) = (sent.same_phrase, sent.claims_lost);
        if (same_phrase && store != ACCOUNTS) || (claims_lost && store != SWARM) {
            return Err(invalid_parameters());
        }
        match store {
            ACCOUNTS => Accounts::new(rows, same_phrase).map(Take::Accounts),
            DAPP => Dapp::new(rows).map(Take::Dapp),
            SWARM => {
                let (built, claims_lost) = Built::swarm(rows, claims_lost)?;
                Ok(Take::Swarm { built, claims_lost })
            }
            MANIFESTS => Built::manifests(rows).map(Take::Manifests),
            RADICLE => Built::radicle(rows).map(Take::Radicle),
            FEEDS => Feeds::new(rows).map(Take::Feeds),
            PUBLISHED => Ok(Take::Published(History::published(rows))),
            PAYMENTS => Ok(Take::Payments(History::payments(rows))),
            _ => Err(invalid_parameters()),
        }
    }

    fn store(&self) -> &'static str {
        match self {
            Take::Accounts(_) => ACCOUNTS,
            Take::Dapp(_) => DAPP,
            Take::Swarm { .. } => SWARM,
            Take::Manifests(_) => MANIFESTS,
            Take::Radicle(_) => RADICLE,
            Take::Feeds(_) => FEEDS,
            Take::Published(_) => PUBLISHED,
            Take::Payments(_) => PAYMENTS,
        }
    }

    /// Adds what only the open wallet knows. The loop holds that.
    pub fn open(&mut self, state: &VaultState) -> Result<(), ErrorBody> {
        match self {
            Take::Accounts(accounts) => accounts.open(state),
            Take::Feeds(feeds) => feeds.open(state),
            _ => Ok(()),
        }
    }
}

/// Writes one of the stores' files whole.
fn write(path: &Path, text: &str, hooks: &'static str) -> Result<(), OpError> {
    match file::write_file(path, text.as_bytes(), &GrantWrite(hooks)) {
        Ok(Done::Durable) => Ok(()),
        Ok(Done::NotDurable) => Err(OpError::Storage("not_durable")),
        Err(error) => Err(OpError::Storage(io_kind(&error))),
    }
}

impl Progress {
    /// The file, or `None` where there is none.
    fn read(dir: &Path) -> Result<Option<Progress>, OpError> {
        let bytes = match file::read_file(&dir.join(FILE_NAME), MAX_BYTES) {
            Read::Missing => return Ok(None),
            Read::Bytes(bytes) => bytes,
            Read::Unreadable => return Err(FORM),
            Read::Failed(kind) => return Err(OpError::Storage(io_kind(&kind.into()))),
        };
        serde_json::from_slice::<Progress>(&bytes)
            .ok()
            .filter(Progress::is_ours)
            .map(Some)
            .ok_or(FORM)
    }

    /// The file, which this engine's hello has written or read. Made anew here
    /// it would say that nothing was ever taken.
    fn here(dir: &Path) -> Result<Progress, OpError> {
        Progress::read(dir)?.ok_or(OpError::Storage("missing"))
    }

    /// Whether it says what this core writes.
    fn is_ours(&self) -> bool {
        let is_store = |name: &String| STORES.contains(&name.as_str());
        let is_answer = |answer: &Value| answer["taken"].is_u64() && answer["left"].is_array();
        let mut taken = self.taken.iter();
        let mut without = self.without.iter();
        self.version == VERSION
            && match &self.wallet {
                Some(address) => fc_evm::parse_address(address).is_ok(),
                None => !OF_THE_WALLET
                    .iter()
                    .any(|name| self.taken.contains_key(*name)),
            }
            && taken.all(|(name, answer)| is_store(name) && is_answer(answer))
            && without.all(|name| {
                is_store(name) && !NEEDED.contains(&name.as_str()) && !self.taken.contains_key(name)
            })
    }

    fn write(&self, dir: &Path) -> Result<(), OpError> {
        let text = serde_json::to_string(self).map_err(|_| OpError::Internal)?;
        write(&dir.join(FILE_NAME), &text, "old_app")
    }

    /// `claims_lost`: a file with them doesn't read any more. The app keeps
    /// the old files of a store that has something left, so that says it too.
    fn answer(&self, claims_lost: bool) -> Value {
        let mut taken = self.taken.clone();
        if claims_lost
            && let Some(left) = taken
                .get_mut(SWARM)
                .and_then(|answer| answer["left"].as_array_mut())
            && left.iter().all(|left| left["reason"] != CLAIMS)
        {
            left.push(without_claims());
        }
        serde_json::json!({
            "state": self.state, "wallet": self.wallet,
            "taken": taken, "without": self.without,
        })
    }
}

/// The reason why the claims are left.
const CLAIMS: &str = "claims";

fn without_claims() -> Value {
    serde_json::json!({ "row": null, "reason": CLAIMS })
}

/// What a hello goes by where there is no file, or none of ours. A vault or a
/// store is this core's then, and it goes on with them: taken over once more,
/// they would be written over by what the old app still has, which is nothing.
/// The file that was lost may have said that claims were.
fn anew(place: &Place, old_app: bool) -> Progress {
    let is_there = |path: PathBuf| match path.symlink_metadata() {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    };
    let has_its_own = !matches!(vault_digest(&place.vault), Ok(None))
        || sites::files()
            .into_iter()
            .chain([
                feeds::FILE_NAME,
                histories::PUBLISHED.file,
                histories::PAYMENTS.file,
            ])
            .any(|name| is_there(place.root.join(name)));
    let state = match old_app && !has_its_own {
        true => State::Open,
        false => State::Taken,
    };
    Progress {
        state,
        claims_lost: has_its_own,
        ..Progress::default()
    }
}

/// What a hello goes by: the stores are loaded only at [`State::Done`].
/// `old_app`: the app says that there is something of the one before.
pub fn starts(place: &Place, old_app: bool) -> State {
    let dir = &*place.vault;
    if let Err(error) = fsx::remove_temps(dir, FILE_NAME) {
        crate::log::warn(
            "cannot remove old-app.json's temp files",
            serde_json::json!({ "kind": io_kind(&error) }),
        );
    }
    let mut is_there = true;
    let mut progress = match Progress::read(dir) {
        Ok(Some(progress)) => progress,
        Ok(None) => {
            is_there = false;
            anew(place, old_app)
        }
        Err(FORM) => {
            crate::log::error("old-app.json isn't one: made anew", serde_json::json!({}));
            is_there = false;
            Progress {
                // It may have said so.
                claims_lost: true,
                ..anew(place, old_app)
            }
        }
        Err(error) => {
            crate::log::error(
                "cannot read old-app.json",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
            return State::Taken;
        }
    };
    let next = match progress.state {
        State::Open | State::Done => progress.state,
        State::Taken => {
            let there = progress.taken.len();
            let wallet = progress.wallet.as_deref();
            progress
                .taken
                .retain(|store, answer| reads(place, store, answer, wallet));
            match progress.taken.len() == there {
                true => State::Done,
                // The user is asked again what to go on without.
                false => {
                    progress.without.clear();
                    State::Open
                }
            }
        }
    };
    let on_the_disk = match is_there && progress.state == next {
        true if next == State::Open => return State::Open,
        true => fsx::sync_dir(dir).map_err(|error| OpError::Storage(io_kind(&error))),
        false => {
            progress.state = next;
            progress.write(dir)
        }
    };
    if on_the_disk.is_err() {
        crate::log::error(
            "cannot write what of the old app's data is taken; the next start tries again",
            serde_json::json!({}),
        );
        return State::Taken;
    }
    next
}

/// Whether what was written for `store` reads, by the reader [`take`] used,
/// and is still beside the vault of `wallet` if it is nothing without it.
/// `answer` is what was said then.
fn reads(place: &Place, store: &str, answer: &Value, wallet: Option<&str>) -> bool {
    let has_its_wallet = || {
        let meta = accounts::read(&place.vault);
        meta.is_some_and(|meta| wallet.is_some() && meta.user_wallet() == wallet)
    };
    let root = &*place.root;
    let reads = match store {
        // An unlock makes the records anew where they are gone, with the main
        // account only.
        ACCOUNTS => {
            accounts::read(&place.vault).is_some_and(|meta| answer["taken"] == meta.records().len())
        }
        DAPP => sites::dapp(root).is_some(),
        SWARM => sites::swarm(root).is_some(),
        MANIFESTS => sites::manifests_read(root),
        RADICLE => sites::radicle(root).is_some(),
        FEEDS => feeds::read(root).is_some(),
        PUBLISHED => histories::reads(root, &histories::PUBLISHED),
        PAYMENTS => histories::reads(root, &histories::PAYMENTS),
        _ => false,
    } && (!OF_THE_WALLET.contains(&store) || has_its_wallet());
    if !reads {
        crate::log::error(
            "a store that was taken from the old app doesn't read: it is open again",
            serde_json::json!({ "store": store }),
        );
    }
    reads
}

/// `old_app.status`: the file. `claims_unread`: this engine couldn't read one
/// that the claims are in.
pub fn status(place: &Place, claims_unread: bool) -> Result<Value, OpError> {
    let lost = claims_unread || sites::lost_claims(&place.root);
    Ok(Progress::here(&place.vault)?.answer(lost))
}

/// `old_app.take`, with every row here: what was written of the store, or, if
/// it was taken before, what was said then. `may` is asked once, right before
/// the first write. The job has done what a crash left of the vault's records.
pub fn take(
    place: &Place,
    old: &OldApp,
    store: Take,
    may: &dyn Fn() -> Result<(), OpError>,
) -> Result<Value, OpError> {
    let (dir, name) = (&*place.vault, store.store());
    let mut progress = Progress::here(dir)?;
    if let Some(answer) = progress.taken.get(name) {
        // One before may have failed at the flush.
        fsx::sync_dir(dir).map_err(|error| OpError::Storage(io_kind(&error)))?;
        return Ok(answer.clone());
    }
    if progress.state != State::Open {
        return Err(OpError::Invalid("The user went on without this store"));
    }
    let wallet = wallet(dir);
    let its = |wallet: Result<(VaultMeta, String), OpError>| {
        let (meta, address) = wallet?;
        match &progress.wallet {
            Some(before) if *before != address => Err(OpError::OtherWallet),
            _ => Ok((meta, address)),
        }
    };
    let writes = |built: Built| {
        built.write(&place.root, may)?;
        Ok((built.taken, built.left))
    };
    let mut claims_lost = progress.claims_lost;
    let (wallet, (taken, left)) = match store {
        Take::Accounts(accounts) => {
            let (meta, address) = its(wallet)?;
            accounts.take(dir, meta, old, may)?;
            (Some(address), (accounts.len(), Vec::new()))
        }
        Take::Dapp(dapp) => {
            let (meta, address) = its(wallet)?;
            (Some(address), writes(dapp.of(&meta))?)
        }
        Take::Swarm {
            built,
            claims_lost: lost,
        } => {
            claims_lost = lost;
            (its(wallet).ok().map(|its| its.1), writes(built)?)
        }
        Take::Manifests(built) | Take::Radicle(built) => {
            (its(wallet).ok().map(|its| its.1), writes(built)?)
        }
        Take::Feeds(rows) => {
            let (_, address) = its(wallet)?;
            let (store, taken, left) = rows.build()?;
            feeds::take(&place.root, &store, may)?;
            (Some(address), (taken, left))
        }
        Take::Published(history) | Take::Payments(history) => {
            history.take(&place.root, may)?;
            let taken = history.len();
            (its(wallet).ok().map(|its| its.1), (taken, history.left))
        }
    };
    let mut reasons = BTreeMap::<_, usize>::new();
    for left in &left {
        *reasons.entry(left.reason).or_default() += 1;
    }
    crate::log::info(
        "a store of the old app was taken",
        serde_json::json!({ "store": name, "taken": taken, "left": reasons }),
    );
    let mut left: Vec<Value> = left
        .iter()
        .map(|left| serde_json::json!({ "row": left.row, "reason": left.reason }))
        .collect();
    if left.len() > MAX_LEFT {
        left.truncate(MAX_LEFT);
        left.push(serde_json::json!({ "row": null, "reason": "more" }));
    }
    if name == SWARM && claims_lost {
        left.push(without_claims());
    }
    let answer = serde_json::json!({ "taken": taken, "left": left });
    progress.wallet = progress.wallet.or(wallet);
    progress.claims_lost = claims_lost;
    progress.taken.insert(name.to_owned(), answer.clone());
    progress.write(dir)?;
    Ok(answer)
}

/// The vault's metadata, and the address of its wallet.
fn wallet(dir: &Path) -> Result<(VaultMeta, String), OpError> {
    let vault = vault_digest(dir)?.ok_or(OpError::NoVault)?;
    let meta = crate::accounts::meta_of(dir, &vault)
        .map_err(|error| OpError::Records(io_kind(&error)))?
        .ok_or(OpError::Records("other_vault"))?;
    let address = meta.user_wallet().ok_or(OpError::NoRecord)?.to_owned();
    Ok((meta, address))
}

/// Whether there may be claims nobody knows of. Only the file can say that
/// there are none, and only as long as none of the core's own is set aside.
pub fn claims_lost(place: &Place) -> bool {
    let has_all = Progress::here(&place.vault).is_ok_and(|progress| !progress.claims_lost);
    !has_all || sites::lost_claims(&place.root)
}

/// Whether the vault may be deleted: not while rows of the old app's wait
/// beside it, or those of one wallet could end up with another.
pub fn vault_may_go(dir: &Path) -> Result<(), OpError> {
    let progress = Progress::here(dir)?;
    match progress.wallet.is_some() && progress.state != State::Done {
        true => Err(OpError::OldAppPending),
        false => Ok(()),
    }
}

/// Whether the user has left the old app's Radicle identity.
pub fn radicle_left(dir: &Path) -> Result<bool, OpError> {
    Ok(Progress::here(dir)?.radicle_left)
}

/// Writes that down.
pub fn leave_radicle(dir: &Path) -> Result<(), OpError> {
    let progress = Progress::here(dir)?;
    Progress {
        radicle_left: true,
        ..progress
    }
    .write(dir)
}

/// `old_app.finish`: each store is taken, or one of those the user goes on
/// `without`. The next engine loads them. Again, it changes nothing.
pub fn finish(place: &Place, without: Vec<String>) -> Result<Value, OpError> {
    finish_of(STORES, place, without)
}

fn finish_of(stores: &[&str], place: &Place, without: Vec<String>) -> Result<Value, OpError> {
    let dir = &*place.vault;
    let mut progress = Progress::here(dir)?;
    if progress.state != State::Open {
        // One before may have failed at the flush.
        fsx::sync_dir(dir).map_err(|error| OpError::Storage(io_kind(&error)))?;
        return status(place, false);
    }
    let is_store = |name: &String| stores.contains(&name.as_str());
    let is_left = |name: &&str| without.iter().filter(|left| *left == name).count() == 1;
    let settled = stores
        .iter()
        .all(|name| progress.taken.contains_key(*name) != is_left(name));
    let needed = |name: &String| NEEDED.contains(&name.as_str());
    if !settled || !without.iter().all(is_store) || without.iter().any(needed) {
        return Err(OpError::Invalid(
            "Each store is taken, or one the user goes on without",
        ));
    }
    // One whose rows were written, and then not said to be taken, would come
    // back with the next engine, beside whichever wallet is there then.
    for name in &without {
        sites::remove(&place.root, name)?;
    }
    progress.state = State::Taken;
    progress.without = without;
    progress.write(dir)?;
    Ok(progress.answer(sites::lost_claims(&place.root)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &[&str] = &["accounts", "swarm"];
    const ADDRESS: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";

    /// Nothing is concluded from a file that says what this core never
    /// writes.
    #[test]
    fn a_file_says_what_we_write_or_nothing() {
        let good = serde_json::json!({
            "version": 1, "state": "taken", "wallet": ADDRESS,
            "taken": {
                "accounts": { "taken": 1, "left": [] },
                "swarm": { "taken": 0, "left": [{ "row": 2, "reason": "form" }] },
            },
            "without": ["dapp"],
        });
        let read = |member: &str, value: Value| {
            let dir = tempfile::tempdir().unwrap();
            let mut file = good.clone();
            file[member] = value;
            std::fs::write(dir.path().join(FILE_NAME), file.to_string()).unwrap();
            Progress::read(dir.path()).map(|progress| progress.is_some())
        };
        let swarm = |answer: Value| serde_json::json!({ "swarm": answer });
        let fine = swarm(serde_json::json!({ "taken": 0, "left": [] }));
        assert!(read("version", 1.into()).unwrap());
        assert!(read("taken", fine).unwrap());
        for (member, value) in [
            ("wallet", "invalid".into()),
            // Accounts are somebody's.
            ("wallet", Value::Null),
            ("taken", swarm(false.into())),
            (
                "taken",
                swarm(serde_json::json!({ "taken": true, "left": [] })),
            ),
            ("taken", swarm(serde_json::json!({ "taken": 1 }))),
            (
                "taken",
                serde_json::json!({ "others": good["taken"]["swarm"] }),
            ),
            ("without", serde_json::json!(["accounts"])),
            ("without", serde_json::json!(["swarm"])),
            ("without", serde_json::json!(["others"])),
        ] {
            let answer = read(member, value.clone());
            assert!(
                matches!(answer, Err(OpError::Storage("form"))),
                "{member}: {value}"
            );
        }
    }

    fn taken(dir: &Path, stores: &[&str]) {
        let answer = serde_json::json!({ "taken": 1, "left": [] });
        let answer = |name: &&str| ((*name).to_owned(), answer.clone());
        let progress = Progress {
            wallet: Some(ADDRESS.to_owned()),
            taken: stores.iter().map(answer).collect(),
            ..Progress::default()
        };
        progress.write(dir).unwrap();
    }

    /// All in one directory.
    fn place(dir: &Path) -> Place {
        Place {
            vault: dir.to_owned(),
            root: dir.to_owned(),
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// None is forgotten, none is both, and claims can't be left out.
    #[test]
    fn each_store_is_taken_or_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        for (there, without, is_all) in [
            (&["accounts", "swarm"][..], &[][..], true),
            (&["swarm"], &["accounts"], true),
            (&["swarm"], &["accounts", "accounts"], false),
            (&["swarm"], &[], false),
            (&["accounts"], &[], false),
            (&["accounts"], &["swarm"], false),
            (&["accounts", "swarm"], &["accounts"], false),
            (&["accounts", "swarm"], &["others"], false),
            (&[], &["accounts", "swarm"], false),
        ] {
            taken(dir, there);
            let before = status(&place(dir), false).unwrap();
            let finished = finish_of(TWO, &place(dir), names(without));
            assert_eq!(finished.is_ok(), is_all, "{there:?} {without:?}");
            let after = status(&place(dir), false).unwrap();
            assert_eq!(after["state"], if is_all { "taken" } else { "open" });
            assert_eq!(after["taken"], before["taken"]);
            // A second one changes nothing, whatever it says.
            if let Ok(first) = finished {
                assert_eq!(first, after);
                let again = finish_of(TWO, &place(dir), names(&["x"]));
                assert_eq!(again.unwrap(), after);
            }
        }
    }

    /// What the file says decides. The first start writes it, by what the app
    /// says. It says `done` for good.
    #[test]
    fn a_start_goes_by_the_file() {
        let new = || tempfile::tempdir().unwrap();
        let file = |dir: &Path| std::fs::read(dir.join(FILE_NAME)).ok();

        let dir = new();
        for says in [true, false] {
            assert_eq!(starts(&place(dir.path()), says), State::Open);
            assert_eq!(status(&place(dir.path()), false).unwrap()["state"], "open");
        }

        let dir = new();
        assert_eq!(starts(&place(dir.path()), false), State::Done);
        let done = file(dir.path());
        assert!(done.is_some());
        assert_eq!(starts(&place(dir.path()), true), State::Done);
        assert_eq!(file(dir.path()), done);

        let dir = new();
        assert_eq!(starts(&place(dir.path()), true), State::Open);
        std::fs::write(dir.path().join("identity-vault.json"), "{}").unwrap();
        assert_eq!(starts(&place(dir.path()), false), State::Open);
        finish_of(&[ACCOUNTS], &place(dir.path()), names(&[ACCOUNTS])).unwrap();
        assert_eq!(status(&place(dir.path()), false).unwrap()["state"], "taken");
        assert_eq!(starts(&place(dir.path()), true), State::Done);
    }

    /// Whoever has a vault or a store without the file, or with one that isn't
    /// ours, goes on with them. Otherwise it is as at the first start.
    #[test]
    fn a_file_that_is_lost_costs_nothing() {
        let texts = [
            None,
            Some(""),
            Some("{}"),
            Some(r#"{"version":2,"state":"open"}"#),
            Some("[1]"),
        ];
        let stores = sites::files().into_iter().chain([
            feeds::FILE_NAME,
            histories::PUBLISHED.file,
            histories::PAYMENTS.file,
            "identity-vault.json",
        ]);
        for text in texts {
            let of = |store: Option<&str>, says: bool| {
                let dir = tempfile::tempdir().unwrap();
                if let Some(text) = text {
                    std::fs::write(dir.path().join(FILE_NAME), text).unwrap();
                }
                if let Some(store) = store {
                    std::fs::write(dir.path().join(store), "kept").unwrap();
                }
                let state = starts(&place(dir.path()), says);
                let said = serde_json::to_value(state).unwrap();
                assert_eq!(
                    status(&place(dir.path()), false).unwrap()["state"],
                    said,
                    "{text:?}"
                );
                if let Some(store) = store {
                    let there = std::fs::read(dir.path().join(store)).unwrap();
                    assert_eq!(there, b"kept", "{store}");
                }
                state
            };
            assert_eq!(of(None, true), State::Open, "{text:?}");
            assert_eq!(of(None, false), State::Done, "{text:?}");
            for store in stores.clone() {
                assert_eq!(of(Some(store), true), State::Done, "{text:?} {store}");
            }
        }
    }

    fn sends(rows: &mut Rows, from: usize, sent: &[u32], last: bool) -> Result<bool, ErrorCode> {
        let account = |index: &u32| serde_json::json!({ "index": index, "name": "", "hidden": false, "active": *index == 0 });
        let accounts: Vec<Value> = sent.iter().map(account).collect();
        let params = serde_json::json!({
            "store": ACCOUNTS, "from": from, "rows": accounts, "last": last,
        });
        let store = rows.add(Some(&params.to_string()));
        store
            .map(|store| store.is_some())
            .map_err(|error| error.code)
    }

    /// The rows of a store come in their order, and what doesn't fit drops
    /// what is there: the app begins again with the first.
    #[test]
    fn rows_come_in_order() {
        let wrong = Err(ErrorCode::InvalidArgument);
        let mut rows = Rows::default();
        assert_eq!(sends(&mut rows, 0, &[0, 1], true), Ok(true));
        assert_eq!(sends(&mut rows, 2, &[2], true), wrong);
        assert_eq!(sends(&mut rows, 0, &[0, 1], false), Ok(false));
        assert_eq!(sends(&mut rows, 2, &[2], false), Ok(false));
        assert_eq!(sends(&mut rows, 3, &[], false), Ok(false));
        assert_eq!(sends(&mut rows, 3, &[3], true), Ok(true));
        assert_eq!(rows.rows.len(), 0);
        for from in [1, 3] {
            assert_eq!(sends(&mut rows, 0, &[0, 1], false), Ok(false));
            assert_eq!(sends(&mut rows, from, &[2], false), wrong);
            assert_eq!(sends(&mut rows, 2, &[2], false), wrong);
        }
        // Another one's in between.
        assert_eq!(sends(&mut rows, 0, &[0, 1], false), Ok(false));
        let other = r#"{"store":"swarm","from":2,"rows":[],"last":false}"#;
        assert!(rows.add(Some(other)).is_err());
        assert_eq!(sends(&mut rows, 2, &[2], true), wrong);
        // Beginning again drops the ones before.
        assert_eq!(sends(&mut rows, 0, &[0, 1], false), Ok(false));
        assert_eq!(sends(&mut rows, 0, &[0], false), Ok(false));
        assert_eq!(sends(&mut rows, 1, &[1], true), Ok(true));
        for params in [
            "{}",
            r#"{"store":"others","from":0,"rows":[],"last":true}"#,
            r#"{"store":"accounts","from":0,"rows":[{}],"last":true}"#,
            r#"{"store":"accounts","from":0,"rows":[],"last":true,"more":1}"#,
        ] {
            assert!(rows.add(Some(params)).is_err(), "{params}");
        }
        rows.bytes = MAX_ROW_BYTES;
        rows.store = ACCOUNTS.to_owned();
        assert_eq!(sends(&mut rows, 0, &[0], false), Ok(false));
        rows.bytes = MAX_ROW_BYTES;
        assert_eq!(sends(&mut rows, 1, &[1], false), Err(ErrorCode::TooLarge));
        assert_eq!(rows.bytes, 0);
    }
}
