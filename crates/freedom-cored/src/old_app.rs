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
//! - **Each store is written whole** ([`take`]), read back, and only then said
//!   to be taken. So a crash in between means that it is asked for again, and
//!   comes to the same.

mod accounts;

use std::collections::BTreeMap;
use std::path::Path;

use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_store::file::{self, Read};
use fc_store::fsx::{self, Done};
use fc_vault::state::VaultState;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;

use crate::old_wallet::OldApp;
use crate::secrets::io_kind;
use crate::vault::{OpError, invalid_parameters, vault_digest};
use accounts::Accounts;

const FILE_NAME: &str = "old-app.json";
/// What each store answered is in it.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const VERSION: u32 = 1;
/// It is there, and isn't one of ours.
const FORM: OpError = OpError::Storage("form");

/// The stores that are taken, by the names the app gives them. Each of the
/// design's steps adds its own.
const STORES: &[&str] = &[ACCOUNTS];
const ACCOUNTS: &str = "accounts";
/// Those the user can't go on without: a storage claim that isn't taken gives
/// a batch the user has paid for to any site that asks.
const NEEDED: &[&str] = &["swarm"];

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
    #[serde(default)]
    same_phrase: bool,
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
        if params.last {
            return Take::new(&so_far, params.same_phrase).map(Some);
        }
        *self = so_far;
        Ok(None)
    }
}

/// A store, all of its rows here.
pub enum Take {
    Accounts(Accounts),
}

impl Take {
    fn new(sent: &Rows, same_phrase: bool) -> Result<Take, ErrorBody> {
        match sent.store.as_str() {
            ACCOUNTS => Accounts::new(&sent.rows, same_phrase).map(Take::Accounts),
            _ => Err(invalid_parameters()),
        }
    }

    fn store(&self) -> &'static str {
        match self {
            Take::Accounts(_) => ACCOUNTS,
        }
    }

    /// Adds what only the open wallet knows. The loop holds that.
    pub fn open(&mut self, state: &VaultState) -> Result<(), ErrorBody> {
        match self {
            Take::Accounts(accounts) => accounts.open(state),
        }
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
            .filter(|progress| progress.version == VERSION)
            .map(Some)
            .ok_or(FORM)
    }

    fn write(&self, dir: &Path) -> Result<(), OpError> {
        let text = serde_json::to_vec(self).map_err(|_| OpError::Internal)?;
        let hooks = crate::testhooks::GrantWrite("old_app");
        match file::write_file(&dir.join(FILE_NAME), &text, &hooks) {
            Ok(Done::Durable) => Ok(()),
            Ok(Done::NotDurable) => Err(OpError::Storage("not_durable")),
            Err(error) => Err(OpError::Storage(io_kind(&error))),
        }
    }

    fn answer(&self) -> Value {
        serde_json::json!({
            "state": self.state, "wallet": self.wallet,
            "taken": self.taken, "without": self.without,
        })
    }
}

/// What a hello goes by, in the vault's directory `dir`: the stores are
/// loaded only at [`State::Done`]. `old_app`: the app says that there is
/// something of the one before.
pub fn starts(dir: &Path, old_app: bool) -> State {
    if let Err(error) = fsx::remove_temps(dir, FILE_NAME) {
        crate::log::warn(
            "cannot remove old-app.json's temp files",
            serde_json::json!({ "kind": io_kind(&error) }),
        );
    }
    let mut progress = match Progress::read(dir) {
        Ok(Some(progress)) => progress,
        // A vault without the file isn't a new install's.
        Ok(None) if old_app || !matches!(vault_digest(dir), Ok(None)) => {
            return State::Open;
        }
        Ok(None) => Progress {
            state: State::Taken,
            ..Progress::default()
        },
        Err(error) => {
            crate::log::error(
                "old-app.json doesn't read, and is left as it is",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
            return match error {
                FORM => State::Open,
                _ => State::Taken,
            };
        }
    };
    let next = match progress.state {
        State::Open | State::Done => progress.state,
        State::Taken => {
            let there = progress.taken.len();
            progress.taken.retain(|store, _| reads(dir, store));
            match progress.taken.len() == there {
                true => State::Done,
                false => State::Open,
            }
        }
    };
    let on_the_disk = match progress.state == next {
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

/// Whether what was written for `store` reads, by the reader [`take`] used.
fn reads(dir: &Path, store: &str) -> bool {
    let reads = match store {
        ACCOUNTS => accounts::read(dir).is_some(),
        _ => false,
    };
    if !reads {
        crate::log::error(
            "a store that was taken from the old app doesn't read: it is open again",
            serde_json::json!({ "store": store }),
        );
    }
    reads
}

/// `old_app.status`: the file.
pub fn status(dir: &Path) -> Result<Value, OpError> {
    Ok(Progress::read(dir)?.unwrap_or_default().answer())
}

/// `old_app.take`, with every row here: what was written of the store, or, if
/// it was taken before, what was said then. `may` is asked once, right before
/// the first write. The job has done what a crash left of the vault's records.
pub fn take(
    dir: &Path,
    old: &OldApp,
    store: &Take,
    may: &dyn Fn() -> Result<(), OpError>,
) -> Result<Value, OpError> {
    let mut progress = Progress::read(dir)?.unwrap_or_default();
    if let Some(answer) = progress.taken.get(store.store()) {
        // One before may have failed at the flush.
        fsx::sync_dir(dir).map_err(|error| OpError::Storage(io_kind(&error)))?;
        return Ok(answer.clone());
    }
    if progress.state != State::Open {
        return Err(OpError::Invalid("The user went on without this store"));
    }
    let vault = vault_digest(dir)?.ok_or(OpError::NoVault)?;
    let meta = crate::accounts::meta_of(dir, &vault)
        .map_err(|error| OpError::Records(io_kind(&error)))?
        .ok_or(OpError::Records("other_vault"))?;
    let wallet = meta.user_wallet().ok_or(OpError::NoRecord)?.to_owned();
    if progress.wallet.as_ref().is_some_and(|w| *w != wallet) {
        return Err(OpError::OtherWallet);
    }
    let taken = match store {
        Take::Accounts(accounts) => {
            accounts.take(dir, meta, old, may)?;
            accounts.len()
        }
    };
    let answer = serde_json::json!({ "taken": taken, "left": [] });
    crate::log::info(
        "a store of the old app was taken",
        serde_json::json!({ "store": store.store(), "taken": taken }),
    );
    progress.wallet = Some(wallet);
    progress
        .taken
        .insert(store.store().to_owned(), answer.clone());
    progress.write(dir)?;
    Ok(answer)
}

/// Whether the vault may be deleted: not while rows of the old app's wait
/// beside it, or those of one wallet could end up with another.
pub fn vault_may_go(dir: &Path) -> Result<(), OpError> {
    match Progress::read(dir)? {
        Some(progress) if progress.wallet.is_some() && progress.state != State::Done => {
            Err(OpError::OldAppPending)
        }
        _ => Ok(()),
    }
}

/// Whether the user has left the old app's Radicle identity.
pub fn radicle_left(dir: &Path) -> Result<bool, OpError> {
    Ok(Progress::read(dir)?.is_some_and(|progress| progress.radicle_left))
}

/// Writes that down.
pub fn leave_radicle(dir: &Path) -> Result<(), OpError> {
    let progress = Progress::read(dir)?.unwrap_or_default();
    Progress {
        radicle_left: true,
        ..progress
    }
    .write(dir)
}

/// `old_app.finish`: each store is taken, or one of those the user goes on
/// `without`. The next engine loads them. Again, it changes nothing.
pub fn finish(dir: &Path, without: Vec<String>) -> Result<Value, OpError> {
    finish_of(STORES, dir, without)
}

fn finish_of(stores: &[&str], dir: &Path, without: Vec<String>) -> Result<Value, OpError> {
    let mut progress = Progress::read(dir)?.unwrap_or_default();
    if progress.state != State::Open {
        // One before may have failed at the flush.
        fsx::sync_dir(dir).map_err(|error| OpError::Storage(io_kind(&error)))?;
        return Ok(progress.answer());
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
    progress.state = State::Taken;
    progress.without = without;
    progress.write(dir)?;
    Ok(progress.answer())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &[&str] = &["accounts", "swarm"];

    fn taken(dir: &Path, stores: &[&str]) {
        let answer = |name: &&str| ((*name).to_owned(), serde_json::json!({ "taken": 1 }));
        let progress = Progress {
            taken: stores.iter().map(answer).collect(),
            ..Progress::default()
        };
        progress.write(dir).unwrap();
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
            let before = status(dir).unwrap();
            let finished = finish_of(TWO, dir, names(without));
            assert_eq!(finished.is_ok(), is_all, "{there:?} {without:?}");
            let after = status(dir).unwrap();
            assert_eq!(after["state"], if is_all { "taken" } else { "open" });
            assert_eq!(after["taken"], before["taken"]);
            // A second one changes nothing, whatever it says.
            if let Ok(first) = finished {
                assert_eq!(first, after);
                assert_eq!(finish_of(TWO, dir, names(&["x"])).unwrap(), after);
            }
        }
    }

    /// What the file says decides, and where there is none, the app and the
    /// vault do. It says `done` for good.
    #[test]
    fn a_start_goes_by_the_file() {
        let new = || tempfile::tempdir().unwrap();
        let file = |dir: &Path| std::fs::read(dir.join(FILE_NAME)).ok();

        let dir = new();
        assert_eq!(starts(dir.path(), true), State::Open);
        assert_eq!(file(dir.path()), None);
        assert_eq!(starts(dir.path(), false), State::Done);
        let done = file(dir.path());
        assert!(done.is_some());
        assert_eq!(starts(dir.path(), true), State::Done);
        assert_eq!(file(dir.path()), done);

        let dir = new();
        std::fs::write(dir.path().join("identity-vault.json"), "{}").unwrap();
        assert_eq!(starts(dir.path(), false), State::Open);
        assert_eq!(status(dir.path()).unwrap()["state"], "open");
        finish(dir.path(), names(STORES)).unwrap();
        assert_eq!(status(dir.path()).unwrap()["state"], "taken");
        assert_eq!(starts(dir.path(), true), State::Done);

        for text in ["", "{}", r#"{"version":2,"state":"done"}"#, "[1]"] {
            let dir = new();
            std::fs::write(dir.path().join(FILE_NAME), text).unwrap();
            assert_eq!(starts(dir.path(), false), State::Open, "{text}");
            for refused in [status(dir.path()), finish(dir.path(), Vec::new())] {
                assert!(matches!(refused, Err(OpError::Storage("form"))), "{text}");
            }
            assert_eq!(file(dir.path()).as_deref(), Some(text.as_bytes()));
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
