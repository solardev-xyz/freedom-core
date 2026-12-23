//! `swarm-feed-revokes/` beside `swarm-permissions.json` (design 0015,
//! D17): the sites whose feed grant a user's disconnect owes a revoke, each
//! in a file of its own, so every debt written reads back within one
//! file's bound however many there are.
//!
//! The feed grant lives in `swarm-feeds.json`, which the loop doesn't
//! write, so a user's disconnect leaves it on until the swarm thread's take-
//! back revokes it. So:
//!
//! - **Recorded first.** The loop records the debt from the entry its
//!   disconnect removes, under the Swarm store's lock, and writes it
//!   durably before the disconnect's own write ([`OwedRevokes::owe`]). A
//!   debt whose write fails is still owed in memory, written again on a
//!   timer, and the disconnect's caller told its persistence is incomplete.
//! - **The authority for feed access.** While a site owes a revoke, it has
//!   no feed access, whatever the feed store's bit says
//!   ([`OwedRevokes::withheld`]), at every reader the swarm thread serves
//!   (the upload's guard, a feed's reads and writes, a signature's ask).
//!   While the list can't be read in full, no site has any.
//! - **Paid on evidence.** The swarm thread takes a site out once its feed
//!   grant is off in a feed store it owns, loaded or written durably
//!   ([`OwedRevokes::pay`]); as it starts, and after, it makes every revoke
//!   still owed. A file whose removal fails stays as a stale debt, removed
//!   again on a timer and before the site's feed access is granted again
//!   ([`OwedRevokes::pay_one`]), so it never takes back a later grant.
//!
//! Only the core's own disconnects owe, and only while it writes both the
//! Swarm grants and the feed store: a split hello leaves the debts on disk
//! untouched, and records none.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use fc_store::file::{Read, read_file, set_aside, write_file};
use fc_store::fsx::{self, Done};
use fc_swarm_provider::stores::feeds::Withheld;
use sha2::{Digest, Sha256};

use crate::testhooks::GrantWrite;

/// The directory's name at the Freedom root.
pub const OWED_REVOKES_DIR: &str = "swarm-feed-revokes";

/// The test hooks' name for a debt's write.
pub const OWED_HOOKS: &str = "swarm_owed";

/// One debt's file, at most: a site's key (no longer than the permission
/// file that held its entry) and its envelope.
const MAX_DEBT_BYTES: usize = fc_approval::stores::MAX_HELD_SWARM_BYTES + 1024;

/// The debts, shared by the event loop and the swarm thread
/// ([module docs](self)).
#[derive(Debug, Clone, Default)]
pub struct OwedRevokes(Arc<Mutex<Owed>>);

#[derive(Debug, Default)]
struct Owed {
    /// The directory, once the core writes the feed store.
    dir: Option<PathBuf>,
    /// The loop records debts: the core writes the Swarm grants too.
    records: bool,
    /// The directory was read in full.
    known: bool,
    /// The sites owed a revoke, and whether each one's file is on disk
    /// durably.
    sites: BTreeMap<String, bool>,
    /// Sites paid whose file couldn't be removed.
    stale: BTreeSet<String>,
    /// A test's failures: a debt's write, its flush, a removal.
    #[cfg(test)]
    fails: (bool, bool, bool),
}

/// A debt's file as written: `{"version":1,"site":…}`.
#[derive(serde::Serialize, serde::Deserialize)]
struct Debt {
    version: u32,
    site: String,
}

impl OwedRevokes {
    /// The debts under `root`, read as the swarm thread takes the feed store
    /// over (`swarm_stores` moved); `records`: the loop records new ones
    /// (the Swarm grants moved too).
    pub fn load(&self, root: &Path, records: bool) {
        let mut owed = self.lock();
        owed.dir = Some(root.join(OWED_REVOKES_DIR));
        owed.records = records;
        owed.read();
    }

    /// Site `key`'s disconnect, by the user, owes its feed grant a revoke:
    /// recorded, and written durably. Under the Swarm store's lock, before
    /// the disconnect is written. Whether the debt is on disk (true too
    /// when the core records none).
    pub fn owe(&self, key: &str) -> bool {
        let mut owed = self.lock();
        if !owed.records {
            return true;
        }
        owed.stale.remove(key);
        let durable = owed.write(key);
        owed.sites.insert(key.to_owned(), durable);
        durable
    }

    /// Site `key` owes a revoke the feed store couldn't take (its bound):
    /// as [`OwedRevokes::owe`], for the swarm thread, which writes the feed
    /// store. Whether the debt is on disk.
    pub fn owe_feed(&self, key: &str) -> bool {
        let mut owed = self.lock();
        if owed.dir.is_none() {
            return false;
        }
        owed.stale.remove(key);
        let durable = owed.write(key);
        owed.sites.insert(key.to_owned(), durable);
        durable
    }

    /// What the feed store's readers withhold now.
    pub fn withheld(&self) -> Withheld {
        let owed = self.lock();
        Withheld {
            all: owed.dir.is_some() && !owed.known,
            sites: owed.sites.keys().cloned().collect(),
        }
    }

    /// The sites owed a revoke.
    pub fn owed(&self) -> Vec<String> {
        self.lock().sites.keys().cloned().collect()
    }

    /// The sites in `paid` owe nothing any more: their feed grant is off in
    /// a feed store on disk. A file that can't be removed stays, stale.
    pub fn pay(&self, paid: &[String]) {
        let mut owed = self.lock();
        for site in paid {
            if owed.sites.remove(site).is_none() {
                continue;
            }
            if !owed.remove(site) {
                owed.stale.insert(site.clone());
            }
        }
    }

    /// Whether site `key` owes a revoke, or holds a paid one's record still
    /// (stale): its feed access is granted again only once neither is
    /// left ([`OwedRevokes::pay_one`]).
    pub fn owes(&self, key: &str) -> bool {
        let owed = self.lock();
        owed.sites.contains_key(key) || owed.stale.contains(key)
    }

    /// Site `key`'s debt paid, before its feed access is granted again: its
    /// feed grant is off in a feed store on disk the thread knows. Its
    /// record removed, owed or stale: whether none is left.
    pub fn pay_one(&self, key: &str) -> bool {
        let mut owed = self.lock();
        if !owed.sites.contains_key(key) && !owed.stale.contains(key) {
            return true;
        }
        if owed.remove(key) {
            owed.sites.remove(key);
            owed.stale.remove(key);
            return true;
        }
        false
    }

    /// Whether anything waits to be written, removed or read again.
    pub fn pending(&self) -> bool {
        let owed = self.lock();
        owed.dir.is_some()
            && (!owed.known || !owed.stale.is_empty() || owed.sites.values().any(|d| !*d))
    }

    /// What waits written, removed or read again: whether anything still
    /// does.
    pub fn retry(&self) -> bool {
        let mut owed = self.lock();
        if owed.dir.is_none() {
            return false;
        }
        if !owed.known {
            owed.read();
        }
        let unwritten: Vec<String> = owed
            .sites
            .iter()
            .filter(|(_, durable)| !**durable)
            .map(|(site, _)| site.clone())
            .collect();
        for site in unwritten {
            let durable = owed.write(&site);
            owed.sites.insert(site, durable);
        }
        let stale: Vec<String> = owed.stale.iter().cloned().collect();
        for site in stale {
            if owed.remove(&site) {
                owed.stale.remove(&site);
            }
        }
        !owed.known || !owed.stale.is_empty() || owed.sites.values().any(|d| !*d)
    }

    /// A test's failures from now on: each debt's write fails (`write`),
    /// or lands with its flush failing (`flush`), and each removal fails
    /// (`remove`).
    #[cfg(test)]
    pub fn fail(&self, write: bool, flush: bool, remove: bool) {
        self.lock().fails = (write, flush, remove);
    }

    /// A poisoned lock still holds whole debts: each is set in one step.
    fn lock(&self) -> MutexGuard<'_, Owed> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A site's debt's file name: its key's SHA-256, in hex.
fn file_name(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let mut name = String::with_capacity(70);
    for byte in digest {
        name.push_str(&format!("{byte:02x}"));
    }
    name.push_str(".json");
    name
}

impl Owed {
    /// The directory read: each debt's file, a temp file a crash left
    /// removed, a file that doesn't parse set aside. One the OS fails to
    /// read leaves the list not known, read again later.
    fn read(&mut self) {
        let Some(dir) = self.dir.clone() else {
            return;
        };
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.known = true;
                return;
            }
            Err(e) => {
                crate::log::warn(
                    "the owed feed revokes can't be listed: no site has feed access until they are",
                    serde_json::json!({ "kind": e.kind().to_string() }),
                );
                self.known = false;
                return;
            }
        };
        let mut known = true;
        for entry in entries {
            let Ok(entry) = entry else {
                known = false;
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') && name.ends_with(".tmp") {
                let _ = std::fs::remove_file(entry.path());
                continue;
            }
            if !name.ends_with(".json") || name.len() != 69 {
                continue;
            }
            match read_file(&entry.path(), MAX_DEBT_BYTES) {
                Read::Missing => {}
                Read::Failed(kind) => {
                    crate::log::warn(
                        "an owed feed revoke can't be read: no site has feed access until it is",
                        serde_json::json!({ "kind": kind.to_string() }),
                    );
                    known = false;
                }
                Read::Bytes(bytes) => match serde_json::from_slice::<Debt>(&bytes) {
                    Ok(debt) if debt.version == 1 && file_name(&debt.site) == name => {
                        // A paid debt whose removal failed is stale, not owed.
                        if !self.stale.contains(&debt.site) {
                            self.sites.insert(debt.site, true);
                        }
                    }
                    _ => aside(&dir, &name),
                },
                Read::Unreadable => aside(&dir, &name),
            }
        }
        self.known = known;
    }

    /// Site `key`'s debt written durably: whether it is.
    fn write(&self, key: &str) -> bool {
        let Some(dir) = self.dir.as_ref() else {
            return false;
        };
        let text = match serde_json::to_string(&Debt {
            version: 1,
            site: key.to_owned(),
        }) {
            Ok(text) => text,
            Err(_) => return false,
        };
        let made = match std::fs::create_dir(dir) {
            Ok(()) => fsx::flushed(dir.parent().map_or(Ok(()), fsx::sync_dir)) == Done::Durable,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => true,
            Err(_) => false,
        };
        #[cfg(test)]
        let (made, flushes) = (made && !self.fails.0, !self.fails.1);
        #[cfg(not(test))]
        let flushes = true;
        let written =
            made && matches!(
                write_file(
                    &dir.join(file_name(key)),
                    text.as_bytes(),
                    &GrantWrite(OWED_HOOKS)
                ),
                Ok(Done::Durable)
            ) && flushes;
        if !written {
            crate::log::error(
                "an owed feed revoke could not be written durably: written again later",
                serde_json::json!({}),
            );
        }
        written
    }

    /// Site `key`'s debt's file removed durably: whether it is gone.
    fn remove(&self, key: &str) -> bool {
        let Some(dir) = self.dir.as_ref() else {
            return true;
        };
        #[cfg(test)]
        if self.fails.2 {
            return false;
        }
        let removed = matches!(
            fsx::remove(&dir.join(file_name(key)), || true),
            Ok(Some(Done::Durable))
        );
        if !removed {
            crate::log::error(
                "a paid feed revoke's file could not be removed: removed again later",
                serde_json::json!({}),
            );
        }
        removed
    }
}

/// A debt's file that doesn't parse, renamed aside as the permission files'
/// are: its debt lost, which is logged.
fn aside(dir: &Path, name: &str) {
    let renamed = set_aside(dir, name);
    crate::log::warn(
        "an owed feed revoke doesn't parse: renamed aside",
        serde_json::json!({ "renamed": renamed.is_ok() }),
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The debts under `root`, as the next start reads them.
    fn read(root: &Path) -> OwedRevokes {
        let owed = OwedRevokes::default();
        owed.load(root, true);
        owed
    }

    /// Codex's second review of #704, finding 5: every debt written reads
    /// back at the next start, however many there are and however long
    /// their keys, each in a file of its own within one file's bound: a
    /// small one, 1,500 sites with 1 KiB keys (well past the 1 MiB the one
    /// file held, which set them all aside), and one with a key as long as
    /// the permission file holds.
    #[test]
    fn every_debt_written_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let owed = read(dir.path());
        assert!(owed.owe("https://small.example"));
        let long = format!("https://{}.example", "l".repeat(1024));
        let mut sites: Vec<String> = (0..1500)
            .map(|n| format!("{long}/{n}"))
            .chain(["https://small.example".to_owned()])
            .collect();
        for site in &sites {
            assert!(owed.owe(site));
        }
        let longest = format!(
            "https://{}.example",
            "x".repeat(fc_approval::stores::MAX_FILE_BYTES - 64)
        );
        assert!(owed.owe(&longest));
        sites.push(longest);
        sites.sort();
        let again = read(dir.path());
        assert_eq!(again.owed(), sites);
        assert!(!again.pending() && !again.withheld().all);
    }

    /// A debt whose write fails, or lands with its flush failing, is owed
    /// in memory, its site withheld, but not on disk: the caller hears it,
    /// a repeat of the same site doesn't skip it, and the retry writes it
    /// once writes work. A paid debt whose removal fails is stale: not owed
    /// (the site's feed access isn't withheld), but its file stays, which
    /// the retry removes, or the site's next grant first
    /// ([`OwedRevokes::pay_one`]), refused while it can't.
    #[test]
    fn a_debt_that_isnt_durable_is_written_or_removed_again() {
        let dir = tempfile::tempdir().unwrap();
        let owed = read(dir.path());
        for (write, flush) in [(true, false), (false, true)] {
            let site = format!("https://{write}.example");
            owed.fail(write, flush, false);
            assert!(!owed.owe(&site), "not on disk");
            assert!(!owed.owe(&site), "a repeat isn't skipped");
            assert!(owed.withheld().sites.contains(&site));
            assert!(owed.pending());
            if write {
                assert!(read(dir.path()).owed().is_empty());
            }
            assert!(owed.retry(), "still failing");
            owed.fail(false, false, false);
            assert!(!owed.retry(), "written");
            assert!(read(dir.path()).owed().contains(&site));
        }
        let site = "https://true.example".to_owned();
        owed.fail(false, false, true);
        owed.pay(std::slice::from_ref(&site));
        assert!(!owed.withheld().sites.contains(&site), "not owed");
        assert!(owed.owes(&site), "stale");
        assert!(owed.pending());
        assert!(!owed.pay_one(&site), "a grant waits for its removal");
        assert!(read(dir.path()).owed().contains(&site), "its file stays");
        owed.fail(false, false, false);
        assert!(owed.pay_one(&site));
        assert!(!owed.owes(&site));
        assert!(!read(dir.path()).owed().contains(&site));
    }

    /// Codex's second review of #704, finding 4: a debt the OS fails to
    /// read isn't an empty list: it stays where it is, and until it is read
    /// every site's feed access is withheld; the retry reads it once it
    /// can. A debt's file that doesn't parse is set aside, as the
    /// permission files' are; a temp file a crash left is removed.
    #[cfg(unix)]
    #[test]
    fn a_debt_that_cant_be_read_withholds_every_site_until_it_is() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        assert!(read(dir.path()).owe("https://a.example"));
        let debts = dir.path().join(OWED_REVOKES_DIR);
        let file = debts.join(file_name("https://a.example"));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::write(debts.join(file_name("https://b.example")), b"{").unwrap();
        std::fs::write(debts.join(".tmp-of-a-crash.tmp"), b"").unwrap();
        let owed = read(dir.path());
        assert!(owed.withheld().all, "every site withheld");
        assert!(owed.pending());
        assert!(file.exists(), "left where it is");
        assert!(!debts.join(".tmp-of-a-crash.tmp").exists());
        assert!(
            debts
                .join(format!("{}.unreadable", file_name("https://b.example")))
                .exists()
        );
        assert!(owed.retry());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!owed.retry(), "read");
        let withheld = owed.withheld();
        assert!(!withheld.all);
        assert_eq!(withheld.sites, ["https://a.example".to_owned()].into());
    }
}
