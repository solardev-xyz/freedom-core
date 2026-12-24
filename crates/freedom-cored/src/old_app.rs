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

use std::collections::BTreeMap;
use std::path::Path;

use fc_store::file::{self, Read};
use fc_store::fsx::{self, Done};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::secrets::io_kind;
use crate::vault::OpError;

const FILE_NAME: &str = "old-app.json";
/// What each store answered is in it.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const VERSION: u32 = 1;
/// It is there, and isn't one of ours.
const FORM: OpError = OpError::Storage("form");

/// The stores that are taken, by the names the app gives them. Each of the
/// design's steps adds its own.
const STORES: &[&str] = &[];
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
    let progress = match Progress::read(dir) {
        Ok(Some(progress)) => progress,
        // A vault without the file isn't a new install's.
        Ok(None) if old_app || !matches!(crate::vault::vault_digest(dir), Ok(None)) => {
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
    let on_the_disk = match progress.state {
        State::Open => return State::Open,
        State::Taken => Progress {
            state: State::Done,
            ..progress
        }
        .write(dir),
        State::Done => fsx::sync_dir(dir).map_err(|error| OpError::Storage(io_kind(&error))),
    };
    if on_the_disk.is_err() {
        crate::log::error(
            "cannot write that all of the old app's data is taken; the next start tries again",
            serde_json::json!({}),
        );
        return State::Taken;
    }
    State::Done
}

/// `old_app.status`: the file.
pub fn status(dir: &Path) -> Result<Value, OpError> {
    Ok(Progress::read(dir)?.unwrap_or_default().answer())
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
        finish(dir.path(), Vec::new()).unwrap();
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
}
