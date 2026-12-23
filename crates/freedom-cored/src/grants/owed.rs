//! `swarm-feed-revokes/` beside `swarm-permissions.json` (design 0015,
//! D17): the sites whose feed grant a user's disconnect owes a revoke, each
//! in a file of its own named by its key's SHA-256
//! ([`fc_swarm_provider::stores::feeds::site_digest`]), so every debt
//! written reads back within one file's bound however many there are, and
//! even one that doesn't parse still names its site.
//!
//! The feed grant lives in `swarm-feeds.json`, which the loop doesn't
//! write, so a user's disconnect leaves it on until the swarm thread
//! revokes it. So:
//!
//! - **Recorded first.** The loop records the debt from the entry its
//!   disconnect removes, under the Swarm store's lock, with the ledger's
//!   number then, and writes it durably before the disconnect's own write
//!   ([`OwedRevokes::owe`]). A debt whose write fails is still owed in
//!   memory, written again on a timer, and the disconnect's caller told its
//!   persistence is incomplete.
//! - **The authority for feed access.** While a site owes a revoke, it has
//!   no feed access, whatever the feed store's bit says
//!   ([`OwedRevokes::withheld`]), at every reader the swarm thread serves.
//!   While the debts can't be listed or read in full, no site has any, and
//!   no feed access is granted.
//! - **Paid on evidence.** The swarm thread makes each revoke owed, and
//!   takes the debt out once the grant is off in a feed store it owns and
//!   knows to be the file's, written durably ([`OwedRevokes::pay`]); a debt
//!   whose record doesn't parse is matched by its file's name against the
//!   feed store's keys, and paid the same way (none matching in a known
//!   store: none is left to revoke). A record whose removal fails stays
//!   stale, removed again on a timer and before the site's feed access is
//!   granted again ([`OwedRevokes::pay_one`]), so it never takes back a
//!   later grant; a removal is durable only once the directory is flushed.
//! - **A later grant pays it, an older decision doesn't.** A user's own
//!   feed grant pays the site's debt first; a manifest decision's pays only
//!   a debt recorded before the decision came, so an older decision never
//!   cancels a later disconnect.
//!
//! The loop records debts while it writes the Swarm grants, whoever writes
//! the feed store; only the feed store's owner, the swarm thread once
//! `swarm_stores` has moved, pays them, so a start that moved the grants
//! alone leaves them on disk for the next that moves the feed store.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use fc_store::file::{Read, read_file, write_file};
use fc_store::fsx::{self, Done};
use fc_swarm_provider::stores::feeds::{Withheld, site_digest};

use crate::testhooks::GrantWrite;

/// The directory's name at the Freedom root.
pub const OWED_REVOKES_DIR: &str = "swarm-feed-revokes";

/// The test hooks' name for a debt's write.
pub const OWED_HOOKS: &str = "swarm_owed";

/// One debt's file, at most: a site's key (no longer than the permission
/// file that held its entry) and its envelope.
const MAX_DEBT_BYTES: usize = fc_approval::stores::MAX_HELD_SWARM_BYTES + 1024;

/// What paying a site's debt came to ([`OwedRevokes::pay_one`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paid {
    /// None is owed or left.
    Yes,
    /// Recorded at or after `before`: a later disconnect.
    Later,
    /// Not now: its record can't be removed, or the debts aren't known.
    No,
}

/// The debts, shared by the event loop and the swarm thread
/// ([module docs](self)).
#[derive(Debug, Clone, Default)]
pub struct OwedRevokes(Arc<Mutex<Owed>>);

#[derive(Debug, Default)]
struct Owed {
    /// The directory, once the core writes the grants or the feed store.
    dir: Option<PathBuf>,
    /// The loop records debts: it writes the Swarm grants.
    records: bool,
    /// The swarm thread pays them: it writes the feed store.
    owner: bool,
    /// The directory was listed and read in full.
    known: bool,
    /// The debts owed, by their file's name (the digest).
    debts: BTreeMap<String, Debt>,
    /// Debts paid whose record isn't durably gone, by digest: `true` once
    /// unlinked, its directory flush still owed.
    stale: BTreeMap<String, bool>,
    /// The digests owed, shared with every copy of the mask; `None` once
    /// the debts change, built again when next asked for.
    mask: Option<Arc<std::collections::BTreeSet<String>>>,
    /// The directory's name is flushed in its parent: once, after it was
    /// made, by this process or before; a flush that failed is tried again
    /// at the next write.
    dir_flushed: bool,
    /// A test's failures: a debt's write, its flush, a removal, a
    /// removal's directory flush, the directory's own flush in its parent.
    #[cfg(test)]
    fails: (bool, bool, bool, bool, bool),
}

/// The most debts one turn of the swarm thread's handles (written, removed,
/// revoked or paid), so a backlog of them never stalls another site's
/// request; the rest go on at the next turn.
pub const MAX_OWED_A_TURN: usize = 256;

#[derive(Debug, Clone)]
struct Debt {
    /// Its site; `None` for a record that doesn't parse, matched by its
    /// digest.
    site: Option<String>,
    /// Its record is on disk, flushed.
    durable: bool,
    /// The ledger's number when it was recorded (0: read at the start).
    seq: u64,
}

/// A debt as the thread pays it ([`OwedRevokes::owed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owing {
    pub digest: String,
    /// Its site, where its record names it.
    pub site: Option<String>,
}

/// A debt's file as written: `{"version":1,"site":…}`.
#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    version: u32,
    site: String,
}

impl OwedRevokes {
    /// The debts under `root`, read: `records`, the loop records new ones
    /// (the Swarm grants moved); `owner`, the swarm thread pays them (the
    /// feed store moved). Each call adds to what the hello moved.
    pub fn load(&self, root: &Path, records: bool, owner: bool) {
        let mut owed = self.lock();
        owed.dir = Some(root.join(OWED_REVOKES_DIR));
        owed.records |= records;
        owed.owner |= owner;
        owed.read();
    }

    /// Site `key`'s disconnect, by the user, owes its feed grant a revoke:
    /// recorded with the ledger's number `seq`, and written durably. Under
    /// the Swarm store's lock, before the disconnect is written. Whether
    /// the debt is on disk (true too when the core records none).
    pub fn owe(&self, key: &str, seq: u64) -> bool {
        let mut owed = self.lock();
        if !owed.records {
            return true;
        }
        owed.record(key, seq)
    }

    /// Site `key` owes a revoke the feed store couldn't make, or couldn't
    /// confirm (its bound, a load that left the file in place): as
    /// [`OwedRevokes::owe`], for the swarm thread, which writes the feed
    /// store. Whether the debt is on disk.
    pub fn owe_feed(&self, key: &str, seq: u64) -> bool {
        let mut owed = self.lock();
        if owed.dir.is_none() {
            return false;
        }
        owed.record(key, seq)
    }

    /// What the feed store's readers withhold now: every site owing a
    /// revoke, by digest, and every site while the debts aren't known.
    pub fn withheld(&self) -> Withheld {
        let mut owed = self.lock();
        let all = owed.dir.is_some() && !owed.known;
        let digests = match &owed.mask {
            Some(mask) => Arc::clone(mask),
            None => {
                let mask = Arc::new(owed.debts.keys().cloned().collect());
                owed.mask = Some(Arc::clone(&mask));
                mask
            }
        };
        Withheld { all, digests }
    }

    /// The debts owed.
    #[cfg(test)]
    pub fn owed(&self) -> Vec<Owing> {
        self.owed_page(None, usize::MAX).0
    }

    /// At most `limit` debts owed, in their digests' order, after the one
    /// named `after` (from the first for `None`), and whether more follow:
    /// a turn's share, the next turn going on from the last.
    pub fn owed_page(&self, after: Option<&str>, limit: usize) -> (Vec<Owing>, bool) {
        use std::ops::Bound;
        let owed = self.lock();
        let from = after.map_or(Bound::Unbounded, |after| Bound::Excluded(after.to_owned()));
        let mut debts = owed.debts.range((from, Bound::Unbounded));
        let page: Vec<Owing> = debts
            .by_ref()
            .take(limit)
            .map(|(digest, debt)| Owing {
                digest: digest.clone(),
                site: debt.site.clone(),
            })
            .collect();
        (page, debts.next().is_some())
    }

    /// Whether the debts are known: listed in full (none where there is no
    /// directory to hold them).
    pub fn known(&self) -> bool {
        let owed = self.lock();
        owed.dir.is_none() || owed.known
    }

    /// Whether the swarm thread pays the debts: it writes the feed store.
    pub fn owner(&self) -> bool {
        self.lock().owner
    }

    /// The debts in `paid` (digests) owe nothing any more: no grant they
    /// name is on in a feed store on disk. A record whose removal fails
    /// stays, stale.
    pub fn pay(&self, paid: &[String]) {
        let mut owed = self.lock();
        for digest in paid {
            if owed.debts.remove(digest).is_none() {
                continue;
            }
            owed.mask = None;
            owed.stale.insert(digest.clone(), false);
            if owed.remove(digest) {
                owed.stale.remove(digest);
            }
        }
    }

    /// Whether site `key` owes a revoke, holds a paid one's record still
    /// (stale), or might (the debts aren't known): its feed access is
    /// granted again only once none is left ([`OwedRevokes::pay_one`]).
    pub fn owes(&self, key: &str) -> bool {
        let owed = self.lock();
        let digest = site_digest(key);
        (owed.dir.is_some() && !owed.known)
            || owed.debts.contains_key(&digest)
            || owed.stale.contains_key(&digest)
    }

    /// Site `key`'s debt paid before its feed access is granted again, its
    /// grant off in a feed store on disk the thread knows: by a user's own
    /// grant (`before`: `None`), whatever the debt; by a manifest decision
    /// that came at `before`, only a debt recorded before it. Its record
    /// removed, owed or stale.
    pub fn pay_one(&self, key: &str, before: Option<u64>) -> Paid {
        let mut owed = self.lock();
        if owed.dir.is_some() && !owed.known {
            return Paid::No;
        }
        let digest = site_digest(key);
        if let (Some(debt), Some(before)) = (owed.debts.get(&digest), before)
            && debt.seq >= before
        {
            return Paid::Later;
        }
        if !owed.debts.contains_key(&digest) && !owed.stale.contains_key(&digest) {
            return Paid::Yes;
        }
        owed.stale.entry(digest.clone()).or_insert(false);
        if owed.remove(&digest) {
            owed.debts.remove(&digest);
            owed.mask = None;
            owed.stale.remove(&digest);
            return Paid::Yes;
        }
        Paid::No
    }

    /// Whether anything waits to be written, removed or read again.
    pub fn pending(&self) -> bool {
        let owed = self.lock();
        owed.waits()
    }

    /// What waits written, removed or read again, a turn's share of each:
    /// whether anything still does.
    pub fn retry(&self) -> bool {
        let mut owed = self.lock();
        if owed.dir.is_none() {
            return false;
        }
        let unwritten: Vec<(String, Debt)> = owed
            .debts
            .iter()
            .filter(|(_, debt)| !debt.durable && debt.site.is_some())
            .take(MAX_OWED_A_TURN)
            .map(|(digest, debt)| (digest.clone(), debt.clone()))
            .collect();
        for (digest, debt) in unwritten {
            let durable = debt.site.as_deref().is_some_and(|site| owed.write(site));
            if let Some(slot) = owed.debts.get_mut(&digest) {
                slot.durable = durable;
            }
        }
        let stale: Vec<String> = owed.stale.keys().take(MAX_OWED_A_TURN).cloned().collect();
        for digest in stale {
            if owed.remove(&digest) {
                owed.stale.remove(&digest);
            }
        }
        if !owed.known {
            owed.read();
        }
        owed.waits()
    }

    /// A test's failures from now on: each debt's write fails (`write`),
    /// or lands with its flush failing (`flush`), and each removal fails
    /// (`remove`).
    #[cfg(test)]
    pub fn fail(&self, write: bool, flush: bool, remove: bool) {
        self.lock().fails = (write, flush, remove, false, false);
    }

    /// A test's failure from now on: the directory's own flush in its
    /// parent, after it is made.
    #[cfg(test)]
    pub fn fail_dir_flush(&self, fails: bool) {
        self.lock().fails.4 = fails;
    }

    /// A test's failure from now on: each removal unlinks its file, and
    /// its directory flush fails.
    #[cfg(test)]
    pub fn fail_removal_flush(&self, fails: bool) {
        self.lock().fails.3 = fails;
    }

    /// A poisoned lock still holds whole debts: each is set in one step.
    fn lock(&self) -> MutexGuard<'_, Owed> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A site's debt's file name: its key's digest.
fn file_name(digest: &str) -> String {
    format!("{digest}.json")
}

impl Owed {
    fn waits(&self) -> bool {
        self.dir.is_some()
            && (!self.known || !self.stale.is_empty() || self.debts.values().any(|d| !d.durable))
    }

    /// Site `key`'s debt, at `seq`: in memory, and written durably.
    fn record(&mut self, key: &str, seq: u64) -> bool {
        let digest = site_digest(key);
        self.stale.remove(&digest);
        let durable = self.write(key);
        self.mask = None;
        self.debts.insert(
            digest,
            Debt {
                site: Some(key.to_owned()),
                durable,
                seq,
            },
        );
        durable
    }

    /// The directory read: each debt's file, a temp file a crash left
    /// removed. A record that doesn't parse (or of another version, or
    /// past the bound) is kept where it is and owed by its name. One the OS
    /// fails to read, or a listing that fails, leaves the debts not known,
    /// read again later. What memory holds already stays as it is (a debt
    /// written but not flushed, a stale one).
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
            let Some(digest) = name
                .strip_suffix(".json")
                .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_owned)
            else {
                continue;
            };
            // A name in another case than the core writes (renamed by hand)
            // takes the canonical one, which its removal unlinks: one that
            // can't be renamed leaves the debts not known.
            let canonical = digest.to_ascii_lowercase();
            if canonical != digest
                && std::fs::rename(entry.path(), dir.join(file_name(&canonical))).is_err()
            {
                known = false;
                continue;
            }
            let digest = canonical;
            let path = dir.join(file_name(&digest));
            if self.debts.contains_key(&digest) || self.stale.contains_key(&digest) {
                continue;
            }
            let site = match read_file(&path, MAX_DEBT_BYTES) {
                Read::Missing => continue,
                // Listed, its name the key's digest: owed by that name, as
                // one that doesn't parse, so only the sites it can name are
                // withheld (Codex's fourth review of #704).
                Read::Failed(kind) => {
                    crate::log::warn(
                        "an owed feed revoke can't be read: owed by its name",
                        serde_json::json!({ "kind": kind.to_string() }),
                    );
                    None
                }
                Read::Bytes(bytes) => match serde_json::from_slice::<Record>(&bytes) {
                    Ok(record) if record.version == 1 && site_digest(&record.site) == digest => {
                        Some(record.site)
                    }
                    _ => None,
                },
                Read::Unreadable => None,
            };
            if site.is_none() {
                crate::log::warn(
                    "an owed feed revoke doesn't parse: owed by its name, kept until paid",
                    serde_json::json!({}),
                );
            }
            self.debts.insert(
                digest,
                Debt {
                    site,
                    durable: true,
                    seq: 0,
                },
            );
            // The mask names it from the next copy on (Codex's fifth
            // review of #704: a read's debts were missing from it).
            self.mask = None;
        }
        self.known = known;
    }

    /// Site `key`'s debt written durably: whether it is.
    fn write(&mut self, key: &str) -> bool {
        let Some(dir) = self.dir.as_ref() else {
            return false;
        };
        let text = match serde_json::to_string(&Record {
            version: 1,
            site: key.to_owned(),
        }) {
            Ok(text) => text,
            Err(_) => return false,
        };
        let created = match std::fs::create_dir(dir) {
            Ok(()) => true,
            Err(e) => e.kind() == std::io::ErrorKind::AlreadyExists,
        };
        // Its name flushed in its parent once it is made, whoever made it:
        // a flush that failed leaves the debt unwritten, and is tried again
        // even though the directory now exists (Codex's fourth review).
        if created && !self.dir_flushed {
            let flushed = fsx::flushed(dir.parent().map_or(Ok(()), fsx::sync_dir)) == Done::Durable;
            #[cfg(test)]
            let flushed = flushed && !self.fails.4;
            self.dir_flushed = flushed;
        }
        let made = created && self.dir_flushed;
        #[cfg(test)]
        let (made, flushes) = (made && !self.fails.0, !self.fails.1);
        #[cfg(not(test))]
        let flushes = true;
        let path = dir.join(file_name(&site_digest(key)));
        let written =
            made && matches!(
                write_file(&path, text.as_bytes(), &GrantWrite(OWED_HOOKS)),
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

    /// The debt named `digest`'s file removed durably: whether it is gone,
    /// its directory flushed (a removal that unlinked but whose flush
    /// failed is flushed again, though the file is gone already).
    fn remove(&mut self, digest: &str) -> bool {
        let Some(dir) = self.dir.clone() else {
            return true;
        };
        #[cfg(test)]
        if self.fails.2 {
            return false;
        }
        let unlinked = match std::fs::remove_file(dir.join(file_name(digest))) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if unlinked {
            self.stale.insert(digest.to_owned(), true);
        }
        #[cfg(test)]
        let flushes = !self.fails.3;
        #[cfg(not(test))]
        let flushes = true;
        let removed = unlinked && flushes && fsx::flushed(fsx::sync_dir(&dir)) == Done::Durable;
        if !removed {
            crate::log::error(
                "a paid feed revoke's record could not be removed durably: removed again later",
                serde_json::json!({}),
            );
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The debts under `root`, as the next start reads them, the feed
    /// store's owner's.
    fn read(root: &Path) -> OwedRevokes {
        let owed = OwedRevokes::default();
        owed.load(root, true, true);
        owed
    }

    /// The sites owed, each named.
    fn sites(owed: &OwedRevokes) -> Vec<String> {
        let mut sites: Vec<String> = owed.owed().into_iter().filter_map(|d| d.site).collect();
        sites.sort();
        sites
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
        assert!(owed.owe("https://small.example", 1));
        let long = format!("https://{}.example", "l".repeat(1024));
        let mut all: Vec<String> = (0..1500)
            .map(|n| format!("{long}/{n}"))
            .chain(["https://small.example".to_owned()])
            .collect();
        for site in &all {
            assert!(owed.owe(site, 1));
        }
        let longest = format!(
            "https://{}.example",
            "x".repeat(fc_approval::stores::MAX_FILE_BYTES - 64)
        );
        assert!(owed.owe(&longest, 1));
        all.push(longest);
        all.sort();
        let again = read(dir.path());
        assert_eq!(sites(&again), all);
        assert!(!again.pending() && !again.withheld().all);
    }

    /// A debt whose write fails, or lands with its flush failing, is owed
    /// in memory, its site withheld, but not on disk: the caller hears it,
    /// a repeat of the same site doesn't skip it, and the retry writes it
    /// once writes work, though its own file already shows in a reread of
    /// a list not known (Codex's third review: a reread made an unflushed
    /// debt look durable). A paid debt whose removal fails is stale: not
    /// withheld, but its file stays, which the retry removes, or the
    /// site's next grant first, refused while it can't.
    #[test]
    fn a_debt_that_isnt_durable_is_written_or_removed_again() {
        let dir = tempfile::tempdir().unwrap();
        let owed = read(dir.path());
        for (write, flush) in [(true, false), (false, true)] {
            let site = format!("https://{write}.example");
            owed.fail(write, flush, false);
            assert!(!owed.owe(&site, 1), "not on disk");
            assert!(!owed.owe(&site, 1), "a repeat isn't skipped");
            assert!(owed.withheld().digests.contains(&site_digest(&site)));
            assert!(owed.pending());
            if write {
                assert!(sites(&read(dir.path())).is_empty());
            }
            owed.lock().known = false;
            assert!(owed.retry(), "still failing");
            owed.fail(false, false, false);
            assert!(!owed.retry(), "written");
            assert!(sites(&read(dir.path())).contains(&site));
        }
        let site = "https://true.example".to_owned();
        owed.fail(false, false, true);
        owed.pay(&[site_digest(&site)]);
        assert!(
            !owed.withheld().digests.contains(&site_digest(&site)),
            "not owed"
        );
        assert!(owed.owes(&site), "stale");
        assert!(owed.pending());
        assert_eq!(
            owed.pay_one(&site, None),
            Paid::No,
            "a grant waits for its removal"
        );
        assert!(sites(&read(dir.path())).contains(&site), "its file stays");
        owed.fail(false, false, false);
        assert_eq!(owed.pay_one(&site, None), Paid::Yes);
        assert!(!owed.owes(&site));
        assert!(!sites(&read(dir.path())).contains(&site));
    }

    /// Codex's third review, durability: a removal that unlinked its file
    /// but whose directory flush failed isn't durable; the site stays
    /// stale, its grant waits, and the retry flushes the directory, though
    /// the file is gone already.
    #[test]
    fn a_removal_whose_flush_failed_is_flushed_again() {
        let dir = tempfile::tempdir().unwrap();
        let owed = read(dir.path());
        let site = "https://a.example";
        assert!(owed.owe(site, 1));
        owed.fail_removal_flush(true);
        owed.pay(&[site_digest(site)]);
        assert!(sites(&read(dir.path())).is_empty(), "unlinked");
        assert!(owed.owes(site), "its removal not durable");
        assert_eq!(owed.pay_one(site, None), Paid::No);
        assert!(owed.retry());
        owed.fail_removal_flush(false);
        assert!(!owed.retry(), "flushed");
        assert!(!owed.owes(site));
    }

    /// A decision's grant pays only a debt recorded before it came; a
    /// user's own pays any; nothing is paid while the debts aren't known.
    #[test]
    fn a_debt_is_paid_only_by_a_grant_that_comes_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let owed = read(dir.path());
        assert!(owed.owe("https://a.example", 5));
        assert_eq!(owed.pay_one("https://a.example", Some(5)), Paid::Later);
        assert_eq!(owed.pay_one("https://a.example", Some(3)), Paid::Later);
        assert_eq!(owed.pay_one("https://a.example", Some(6)), Paid::Yes);
        assert!(owed.owe("https://b.example", 9));
        assert_eq!(owed.pay_one("https://b.example", None), Paid::Yes);
        owed.lock().known = false;
        assert_eq!(owed.pay_one("https://c.example", None), Paid::No);
        assert!(owed.owes("https://c.example"), "might owe");
    }

    /// Codex's fourth review of #704, durability: the debts' directory
    /// made, its flush in its parent failing, leaves the debt unwritten;
    /// the next write, though the directory now exists, flushes its parent
    /// again, and only once that succeeds is the debt written.
    #[test]
    fn a_directory_whose_flush_failed_is_flushed_again() {
        let dir = tempfile::tempdir().unwrap();
        let owed = read(dir.path());
        owed.fail_dir_flush(true);
        assert!(
            !owed.owe("https://a.example", 1),
            "its directory not flushed"
        );
        assert!(dir.path().join(OWED_REVOKES_DIR).exists(), "made");
        assert!(owed.pending());
        assert!(owed.retry(), "still not flushed");
        owed.fail_dir_flush(false);
        assert!(!owed.retry(), "flushed, written");
        assert_eq!(sites(&read(dir.path())), ["https://a.example".to_owned()]);
    }

    /// Codex's second review of #704, finding 4, and its fourth, finding
    /// 5: debts the OS fails to list aren't an empty list: until they are
    /// listed every site's feed access is withheld, and the retry lists
    /// them once it can. A debt listed whose record the OS fails to read
    /// is owed by its name, the key's digest, as one whose record doesn't
    /// parse (Codex's third review, finding 5): only the sites it can name
    /// are withheld, and it is kept where it is. A name in another case
    /// than the core writes takes the canonical one; a temp file a crash
    /// left is removed.
    #[cfg(unix)]
    #[test]
    fn debts_that_cant_be_listed_withhold_every_site_and_one_unread_its_own() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        assert!(read(dir.path()).owe("https://a.example", 1));
        let debts = dir.path().join(OWED_REVOKES_DIR);
        let file = debts.join(file_name(&site_digest("https://a.example")));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        let malformed = debts.join(file_name(&site_digest("https://b.example")));
        std::fs::write(&malformed, b"{").unwrap();
        let upper = site_digest("https://c.example").to_ascii_uppercase();
        std::fs::write(debts.join(format!("{upper}.json")), b"{").unwrap();
        std::fs::write(debts.join(".tmp-of-a-crash.tmp"), b"").unwrap();
        // Listed, A's record unread: owed by its name.
        let owed = read(dir.path());
        assert!(owed.known());
        let withheld = owed.withheld();
        assert!(!withheld.all, "only the sites the debts name");
        assert_eq!(
            withheld.digests.len(),
            3,
            "A's, B's and C's, by their names"
        );
        for site in [
            "https://a.example",
            "https://b.example",
            "https://c.example",
        ] {
            assert!(withheld.digests.contains(&site_digest(site)), "{site}");
        }
        assert!(!withheld.digests.contains(&site_digest("https://d.example")));
        assert!(file.exists(), "left where it is");
        assert!(malformed.exists(), "kept, owed by its name");
        assert!(
            debts
                .join(file_name(&site_digest("https://c.example")))
                .exists(),
            "renamed to its canonical name"
        );
        assert!(!debts.join(".tmp-of-a-crash.tmp").exists());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Not listed: every site withheld, until they are.
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        let owed = read(dir.path());
        assert!(!owed.known());
        assert!(owed.withheld().all, "every site withheld");
        assert!(owed.pending());
        assert!(owed.retry());
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!owed.retry(), "listed");
        assert!(owed.known());
        let withheld = owed.withheld();
        assert!(!withheld.all);
        // Each debt listed is in the mask before any payment (Codex's
        // fifth review of #704).
        for site in [
            "https://a.example",
            "https://b.example",
            "https://c.example",
        ] {
            assert!(withheld.digests.contains(&site_digest(site)), "{site}");
        }
        assert_eq!(sites(&owed), ["https://a.example".to_owned()]);
    }
}
