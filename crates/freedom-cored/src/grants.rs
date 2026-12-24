//! The four permission files on disk (design 0012, "The files (Q10)"):
//! `dapp-permissions.json`, `swarm-permissions.json`,
//! `radicle-permissions.json` and `x402-permissions.json` in the profile's
//! `userData`, which `core.hello` names as `grant_root`. Their codecs and
//! every decision are `fc-approval`'s; this module reads and writes the
//! bytes.
//!
//! - **One writer per file.** A file not in `core.hello`'s `grant_moved` is
//!   main's: the core reads it at each check, as main last renamed it into
//!   place, and changes nothing in it: no write, rename or removal, its
//!   temp files included. A write method answers `not_moved`.
//! - **A moved file** is the core's: read once at the hello, kept in
//!   memory, and written by 0001's single-file write (a temp file of mode
//!   `0600`, its fsync, the rename, the directory's flush). The core's own
//!   temp files left by a crash are removed at the hello, and a file that
//!   can't be read is renamed aside once (`<name>.unreadable`), the store
//!   starting empty.
//! - **A read the OS fails** (no permission, another program's hold on the
//!   file, a disk error) says nothing about what the file holds, which may
//!   be whole: it is tried again for a moment (`read_file_patiently`), and
//!   if it still fails, the file is left as it is, never renamed or written
//!   over, and the store is unread ([`Grants::unread`]). An unread store
//!   grants nothing (it reads as empty, so every check asks, or refuses),
//!   and every write to it, the swarm thread's included, is refused as a
//!   failed write that changed nothing (`storage`). Before each write the
//!   event loop reads the file again, without waiting
//!   ([`Grants::reread`]): once it reads, it is the store, as at a
//!   hello.
//! - **Reading** follows 0001's rules: a regular file the user owns, never
//!   through a symlink, and at most 4 MiB. Anything else, like a file that
//!   doesn't parse, is an unreadable file, read as an empty store; a missing
//!   file is an empty store.
//! - **A failed write** leaves the file as it was. A widening isn't applied
//!   in memory either; a narrowing (or a neutral change: a last use, a
//!   chain) is, and is reported as not saved. A failed directory flush
//!   after the rename is reported as `durable: false`, the change in place.
//!
//! Every write runs inline on the event loop, as the approval methods do,
//! so two writes to one store never overlap.
//!
//! **The Swarm grants are shared** (design 0015, SWM-4's D2): the swarm
//! thread's method machines read a site's connection, messaging grant and
//! rules synchronously, between two answers, so the Swarm store sits
//! behind a handle ([`Grants::swarm_handle`]) that the event loop and the
//! swarm thread both lock, each for a short section: the thread for one
//! step of a request, the loop to read the store. Both write it: the loop
//! main's approvals, the swarm thread a permission manifest's projections
//! (`swarm.manifest`). Each write holds the lock from the copy it changes
//! to the change put in place, its file written between ([`write_swarm`]),
//! so the two writers' changes are serialised and neither loses the
//! other's.
//!
//! **The parked claims** (`swarm-storage-claims.json`, freedom-browser
//! main's #1416) move with `swarm`: a disconnected site's batch claims,
//! which the Swarm store holds beside its entries, so one change under the
//! one lock keeps both files in step. A disconnect writes the claims file
//! before `swarm-permissions.json`, a connect after it, so a failed write
//! leaves a claim in one file or both, never neither ([`ClaimsWrite`]). A
//! change that writes both files is `durable: false` when either file's
//! directory flush failed, in either order. As
//! main's `loadStorageClaims` has it, a claims file whose text gives no
//! object is moved aside as `<name>.corrupt-<ms>` and the claims start
//! empty; one that can't be read is left where it is, read as no claims,
//! read again before each change, and never written over. Whether the file is behind memory (a narrowing whose write
//! failed) is shared too ([`SwarmFile`]): the swarm thread's write of a
//! change that leaves the store as it is still writes a file that is
//! behind, so the file holds memory's store before a manifest transaction
//! that changed it goes on (D17: the user's revoke whose write failed,
//! which the detach's disconnect finds already made). So are the loop's
//! connects ([`LoopConnects`]): the swarm thread runs a user's change's
//! detach after the loop has answered the change, and maybe a page's
//! connect after it, which the detach leaves (D17).

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use fc_approval::stores::{
    Applied, CapStore, ClaimsWrite, DappStore, Effect, MAX_FILE_BYTES, Parked, RadicleStore,
    Refused, STORAGE_CLAIMS_FILE, StoreKind, SwarmStore, Unreadable,
};

use fc_store::file::{Read, read_file, read_file_patiently, set_aside, write_file};
use fc_store::fsx::{self, Done};

use crate::testhooks::GrantWrite;
use fc_protocol::error::{ErrorBody, ErrorCode};

/// A store kept in one of the four files.
pub trait StoreFile: Clone + Default {
    const KIND: StoreKind;
    /// The store as its file's bytes give it (`wall_s`: x402's caps expire
    /// on the wall clock as they load).
    fn from_bytes(bytes: &[u8], wall_s: u64) -> Result<Self, Unreadable>;
    fn file_text(&self) -> Result<String, Refused>;
    /// The file's text after a change from `before`, `narrowing` as the
    /// change classed itself: as [`StoreFile::file_text`] by default; the
    /// Swarm file's keeps room for its rules' take-backs past the bound
    /// (design 0015, Budgets).
    fn file_text_after(&self, before: &Self, narrowing: bool) -> Result<String, Refused> {
        let _ = (before, narrowing);
        self.file_text()
    }
    /// The store in memory: borrowed, or a copy taken under the shared
    /// Swarm store's lock.
    fn slot(grants: &Grants) -> Cow<'_, Self>;
    /// Runs `f` on the store in memory, nothing else changing it
    /// meanwhile: the shared Swarm store's lock held throughout (D2).
    fn locked<R>(grants: &mut Grants, f: impl FnOnce(&mut Self) -> R) -> R;
    /// The second file a change wrote in memory (the Swarm store's parked
    /// claims): when it is written, and its text (`None` while it can't be
    /// read, when nothing changes it).
    fn claims_write(_next: &mut Self) -> Option<(ClaimsWrite, Result<String, Refused>)> {
        None
    }
    /// A claims write that failed: the copy's parked claims put back as
    /// `slot` has them.
    fn keep_claims(_next: &mut Self, _slot: &Self) {}
    /// Before a change: parked claims that couldn't be read, read again
    /// (main's `loadStorageClaims` tries at each use).
    fn refresh_claims(_slot: &mut Self, _dir: &Path) {}
    /// A store just loaded from its file in `dir`, as the hello takes it:
    /// the Swarm store's parked claims read beside it.
    fn loaded(_store: &mut Self, _dir: &Path) {}
}

impl StoreFile for DappStore {
    const KIND: StoreKind = StoreKind::Dapp;
    fn from_bytes(bytes: &[u8], _wall_s: u64) -> Result<Self, Unreadable> {
        DappStore::load(bytes)
    }
    fn file_text(&self) -> Result<String, Refused> {
        self.text()
    }
    fn slot(grants: &Grants) -> Cow<'_, Self> {
        Cow::Borrowed(&grants.dapp)
    }
    fn locked<R>(grants: &mut Grants, f: impl FnOnce(&mut Self) -> R) -> R {
        f(&mut grants.dapp)
    }
}

impl StoreFile for SwarmStore {
    const KIND: StoreKind = StoreKind::Swarm;
    fn from_bytes(bytes: &[u8], _wall_s: u64) -> Result<Self, Unreadable> {
        SwarmStore::load(bytes)
    }
    fn file_text(&self) -> Result<String, Refused> {
        self.text()
    }
    fn file_text_after(&self, before: &Self, narrowing: bool) -> Result<String, Refused> {
        self.text_after(before, narrowing)
    }
    fn slot(grants: &Grants) -> Cow<'_, Self> {
        Cow::Owned(grants.swarm().clone())
    }
    fn locked<R>(grants: &mut Grants, f: impl FnOnce(&mut Self) -> R) -> R {
        f(&mut grants.swarm())
    }
    fn claims_write(next: &mut Self) -> Option<(ClaimsWrite, Result<String, Refused>)> {
        let when = next.take_claims_write()?;
        Some((when, next.claims_text()?))
    }
    fn keep_claims(next: &mut Self, slot: &Self) {
        next.keep_parked_of(slot);
    }
    fn refresh_claims(slot: &mut Self, dir: &Path) {
        if *slot.parked() == Parked::Unreadable {
            slot.set_parked(load_parked(dir));
        }
    }
    fn loaded(store: &mut Self, dir: &Path) {
        if let Err(e) = fsx::remove_temps(dir, STORAGE_CLAIMS_FILE) {
            crate::log::warn(
                "cannot remove the storage claims file's temp files",
                serde_json::json!({ "kind": e.kind().to_string() }),
            );
        }
        store.set_parked(load_parked(dir));
    }
}

/// What one read of a moved file found, before anything is changed for it.
enum Found<S> {
    Missing,
    Store(S),
    /// Not a regular file the user owns, past the bound, or not a store:
    /// renamed aside once its turn comes.
    Damaged,
    /// The OS failed the read: the file may be whole.
    Failed(std::io::ErrorKind),
}

/// `S`'s moved file at `path`, read by `read` once, nothing changed.
fn found<S: StoreFile>(path: &Path, wall_s: u64, read: fn(&Path, usize) -> Read) -> Found<S> {
    match read(path, MAX_FILE_BYTES) {
        Read::Missing => Found::Missing,
        Read::Bytes(bytes) => match S::from_bytes(&bytes, wall_s) {
            Ok(store) => Found::Store(store),
            Err(_) => Found::Damaged,
        },
        Read::Unreadable => Found::Damaged,
        Read::Failed(kind) => Found::Failed(kind),
    }
}

/// What a read found, taken: its store; the empty store for a missing file,
/// and for a damaged one, renamed aside once in `root`; [`Unread`] where
/// the OS failed the read, the file left as it is.
fn taken<S: StoreFile>(root: &Path, found: Found<S>) -> Result<S, Unread> {
    match found {
        Found::Missing => Ok(S::default()),
        Found::Store(store) => Ok(store),
        Found::Failed(_) => Err(Unread),
        Found::Damaged => {
            // Renamed aside once, and every site asks again
            // (`file-unreadable`).
            let renamed = set_aside(root, S::KIND.file_name());
            crate::log::warn(
                "a permission file can't be read: renamed aside, the store starts empty",
                serde_json::json!({ "store": S::KIND.name(), "renamed": renamed.is_ok() }),
            );
            Ok(S::default())
        }
    }
}

/// `S`'s leftover temp files in `root`, removed.
fn remove_temps<S: StoreFile>(root: &Path) {
    if let Err(e) = fsx::remove_temps(root, S::KIND.file_name()) {
        crate::log::warn(
            "cannot remove a permission file's temp files",
            serde_json::json!({ "store": S::KIND.name(), "kind": e.kind().to_string() }),
        );
    }
}

/// `S`'s moved file at `path` in `root`, read by `read`, as [`taken`]
/// takes it. At the hello (`first`) its leftover temp files are removed
/// first, and a read the OS fails is logged; a read again where that
/// failed removes them only once the file reads, and logs nothing more
/// while it still fails, so a hold that lasts costs each request one read.
fn load_file<S: StoreFile>(
    root: &Path,
    path: &Path,
    wall_s: u64,
    read: fn(&Path, usize) -> Read,
    first: bool,
) -> Result<S, Unread> {
    if first {
        remove_temps::<S>(root);
    }
    let found = found::<S>(path, wall_s, read);
    if let Found::Failed(kind) = &found {
        // The file may be whole: left where it is, and never written over
        // while its store is unread.
        if first {
            crate::log::error(
                "a permission file can't be read: left as it is, its store grants nothing and isn't written",
                serde_json::json!({ "store": S::KIND.name(), "kind": kind.to_string() }),
            );
        }
    } else if !first {
        remove_temps::<S>(root);
    }
    taken(root, found)
}

/// The wall clock in seconds (a test build's, where it sets one): x402's
/// caps expire on it as a reread loads them.
pub fn wall_s() -> u64 {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    crate::testhooks::wall_clock(ms) / 1000
}

/// `swarm-storage-claims.json` as main's `loadStorageClaims` reads it:
/// missing, empty claims; a text that gives no object, moved aside as
/// `<name>.corrupt-<ms>`, byte for byte, and empty claims (or, where that
/// rename fails, the file left and unreadable); a file that can't be read
/// (an I/O error, not a regular file the user owns, past the bound), left
/// where it is and unreadable.
fn load_parked(dir: &Path) -> Parked {
    taken_parked(dir, parked_found(dir, read_file, true))
}

/// What one read of the claims file found, nothing changed for it.
enum ParkedFound {
    Read(Parked),
    /// A text that gives no object: moved aside once its turn comes.
    Malformed,
}

/// The claims file in `dir`, read by `read`, nothing changed: a file that
/// can't be read logged only if `log` (a read again of one that couldn't
/// be is quiet).
fn parked_found(dir: &Path, read: fn(&Path, usize) -> Read, log: bool) -> ParkedFound {
    let path = dir.join(STORAGE_CLAIMS_FILE);
    let bytes = match read(&path, MAX_FILE_BYTES) {
        Read::Missing => return ParkedFound::Read(Parked::default()),
        Read::Bytes(bytes) => bytes,
        Read::Unreadable | Read::Failed(_) => {
            if log {
                crate::log::warn(
                    "the storage claims file can't be read: left in place, read as none",
                    serde_json::json!({}),
                );
            }
            return ParkedFound::Read(Parked::Unreadable);
        }
    };
    match Parked::read(&bytes) {
        Ok(parked) => ParkedFound::Read(parked),
        Err(_) => ParkedFound::Malformed,
    }
}

/// What a read of the claims file found, taken: a malformed file moved
/// aside. Only a reader whose read is put in place takes it, under the
/// store's lock, so a reader that lost can't move a file written since.
fn taken_parked(dir: &Path, found: ParkedFound) -> Parked {
    if let ParkedFound::Read(parked) = found {
        return parked;
    }
    let path = dir.join(STORAGE_CLAIMS_FILE);
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let aside = dir.join(format!(
        "{STORAGE_CLAIMS_FILE}.corrupt-{}",
        crate::testhooks::wall_clock(ms)
    ));
    let moved = std::fs::rename(&path, &aside).and_then(|()| fsx::sync_dir(dir));
    crate::log::warn(
        "the storage claims file doesn't parse: moved aside, the claims start empty",
        serde_json::json!({ "moved": moved.is_ok() }),
    );
    match moved {
        // Renamed: the flush is best effort, as the rename stands.
        Ok(()) => Parked::default(),
        Err(_) if !path.exists() => Parked::default(),
        Err(_) => Parked::Unreadable,
    }
}

impl StoreFile for RadicleStore {
    const KIND: StoreKind = StoreKind::Radicle;
    fn from_bytes(bytes: &[u8], _wall_s: u64) -> Result<Self, Unreadable> {
        RadicleStore::load(bytes)
    }
    fn file_text(&self) -> Result<String, Refused> {
        self.text()
    }
    fn slot(grants: &Grants) -> Cow<'_, Self> {
        Cow::Borrowed(&grants.radicle)
    }
    fn locked<R>(grants: &mut Grants, f: impl FnOnce(&mut Self) -> R) -> R {
        f(&mut grants.radicle)
    }
}

impl StoreFile for CapStore {
    const KIND: StoreKind = StoreKind::X402;
    fn from_bytes(bytes: &[u8], wall_s: u64) -> Result<Self, Unreadable> {
        CapStore::load(bytes, wall_s)
    }
    fn file_text(&self) -> Result<String, Refused> {
        self.text()
    }
    fn slot(grants: &Grants) -> Cow<'_, Self> {
        Cow::Borrowed(&grants.x402)
    }
    fn locked<R>(grants: &mut Grants, f: impl FnOnce(&mut Self) -> R) -> R {
        f(&mut grants.x402)
    }
}

/// A moved file the OS failed to read: it may be whole, and is left as it
/// is ([`Grants::unread`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unread;

/// Why a write changed nothing on disk.
#[derive(Debug)]
pub enum WriteFailure {
    /// The file hasn't moved: main writes it (`not_moved`).
    NotMoved,
    /// The change would pass a bound (`invalid_argument`); the store is
    /// unchanged.
    Bounds(Refused),
    /// The temp file's write, its fsync or the rename failed: the file is
    /// as it was. `applied`: the change is active in memory all the same
    /// (a narrowing), and the store's next write carries it.
    Io { applied: bool },
}

/// A change made.
#[derive(Debug)]
pub struct Written<T> {
    pub value: T,
    pub effect: Effect,
    /// `false` when the directory flush after the rename failed: the change
    /// is in place, and may not survive power loss.
    pub durable: bool,
}

impl SwarmFile {
    /// Whether the file is behind memory: a narrowing whose write failed,
    /// and no write since.
    pub fn behind(&self) -> bool {
        self.behind.load(Ordering::SeqCst)
    }
}

/// `swarm-permissions.json` once the core writes it, for the swarm
/// thread's writes ([`write_swarm`], D2): its path, and whether it is
/// behind memory (a narrowing applied in memory whose write failed, and no
/// write since), which the event loop's writes and the swarm thread's share,
/// each reading and setting it under the Swarm store's lock; the event
/// loop's connects, which a detach reads there too ([`LoopConnects`]); and
/// the Swarm stores' readability, which the swarm thread sets and the loop
/// reads ([`StoresUnread`]).
#[derive(Debug, Clone)]
pub struct SwarmFile {
    pub path: PathBuf,
    behind: Arc<AtomicBool>,
    /// The OS failed the file's read ([`Grants::unread`]): nothing writes
    /// it until the event loop reads it again.
    unread: Arc<AtomicBool>,
    pub connects: LoopConnects,
    pub stores_unread: StoresUnread,
}

/// The event loop's connects in the shared Swarm store (design 0015, D17):
/// per site, the number of the loop's last connect. The loop numbers each
/// connect (a page's, or main's under `shell`) and sets it as the connect
/// is put in place, and the swarm thread reads it in a detach's grant
/// writes, each under the Swarm store's lock, so neither sees the other's
/// change half made.
///
/// The reference's detach runs inside the user's change, under the site's
/// lock, so nothing the user does after the change comes before its
/// detach. The core's runs on the swarm thread once the loop has answered
/// the change, and once the site's earlier `swarm.manifest` ops have
/// answered: by then the loop may have written a page's connect that came
/// after the change, which the detach's disconnect would take back. So a
/// user's change carries the number of the loop's last connect when it
/// stood ([`Grants::swarm_connected`]), and its detach leaves alone a site
/// the loop connected after it ([`LoopConnects::after`]).
///
/// A site's number goes with its entry, whichever writer removes it (the
/// loop's revoke, a projection's or a detach's disconnect on the swarm
/// thread), under the same lock: a number guards only a connection the
/// loop made that still stands, so they are no more than the store's
/// entries. Once the entry is gone, a detach that runs later finds nothing
/// of the loop's to leave.
///
/// The same holds for what a user changes inside an entry: the loop numbers
/// each user's change it reports (its own sequence number, after every
/// change and connect before it), and keeps, per site and per projection
/// (the connection, the messaging and the storage grant, each rule), the
/// number of the last one and whether it gave or took ([`Grants::write_swarm_numbered`],
/// set as the write stands, under the store's lock: published at once, not
/// when its report reaches the swarm thread). A take-back made for a user's
/// change numbered `since` (a revoke's detach, as it runs, after an older
/// op, as its report arrives) leaves what the user gave after it
/// ([`LoopConnects::wrote_after`]); a manifest journal's replay is read
/// against the journal's own position, never against the change that
/// happens to replay it: it leaves what the user gave, and gives nothing
/// the user took, after that position ([`LoopConnects::took_after`]).
/// These numbers go with the entry too, but for one: a loop's disconnect
/// forgets the site's numbers with its entry, then numbers the disconnect
/// itself (the connection taken, as the write stands), which stays, so a
/// journal replayed later doesn't connect the site again nor give it
/// anything. So the edits hold at most one number per projection for each
/// site the user changed in this run, and one, the connection's, for a site
/// since disconnected by the loop, until the permission store is loaded
/// again ([`LoopConnects::clear`]) or the process ends: a run that connects
/// and disconnects many sites keeps one small entry for each, as many as
/// the user's own disconnects.
#[derive(Debug, Clone, Default)]
pub struct LoopConnects(Arc<Mutex<Numbers>>);

/// [`LoopConnects`]' numbers: per site, the last connect; per site and
/// projection key, the last user's change of it, and whether it gave; the
/// last number put in place.
#[derive(Debug, Default)]
struct Numbers {
    connects: HashMap<String, u64>,
    edits: HashMap<(String, String), (u64, bool)>,
    latest: u64,
    /// The site whose manifest journal stands on disk, or is about to be
    /// saved ([`LoopConnects::journal_stands`]).
    journal: Option<String>,
}

impl LoopConnects {
    /// Whether the event loop connected site `key` after its connect
    /// numbered `since`. Read under the Swarm store's lock.
    pub fn after(&self, key: &str, since: u64) -> bool {
        self.lock()
            .connects
            .get(key)
            .is_some_and(|number| *number > since)
    }

    /// Whether the user's last change of site `key`'s `projection` (its
    /// key, `connection`, `messagingGrant`, `autoApprove.<rule>`) came after
    /// `since` and gave it. Read under the Swarm store's lock.
    pub fn wrote_after(&self, key: &str, projection: &str, since: u64) -> bool {
        self.last(key, projection)
            .is_some_and(|(number, gave)| gave && number > since)
    }

    /// Whether the user's last change of site `key`'s `projection` came
    /// after `since` and took it away. Read under the Swarm store's lock.
    pub fn took_after(&self, key: &str, projection: &str, since: u64) -> bool {
        self.last(key, projection)
            .is_some_and(|(number, gave)| !gave && number > since)
    }

    /// The number the loop last put in place: a manifest transaction's
    /// position, read under the Swarm store's lock as its journal is saved.
    pub fn latest(&self) -> u64 {
        self.lock().latest
    }

    /// A manifest transaction of site `key` is about to save its journal:
    /// published under the Swarm store's lock before the journal can be on
    /// disk, so the loop acknowledges no user's change of the site that the
    /// journal could undo after a restart ([`LoopConnects::journal_stands`]).
    pub fn open_journal(&self, key: &str) {
        self.lock().journal = Some(key.to_owned());
    }

    /// The journal standing on disk, as the swarm thread last found the
    /// manifest store: its site, or none. Set under the Swarm store's lock.
    pub fn set_journal(&self, key: Option<&str>) {
        self.lock().journal = key.map(str::to_owned);
    }

    /// Whether a manifest journal of site `key` stands on disk, or is being
    /// saved: a user's change of the site is then refused, as a restart
    /// would replay the journal over it, whatever its number; a narrowing
    /// still takes the access away (design 0015, D17). Read under the
    /// Swarm store's lock.
    pub fn journal_stands(&self, key: &str) -> bool {
        self.lock().journal.as_deref() == Some(key)
    }

    /// Site `key`'s entry has gone: its numbers go too. Under the Swarm
    /// store's lock.
    pub fn forget(&self, key: &str) {
        let mut numbers = self.lock();
        numbers.connects.remove(key);
        numbers.edits.retain(|(site, _), _| site != key);
    }

    fn last(&self, key: &str, projection: &str) -> Option<(u64, bool)> {
        self.lock()
            .edits
            .get(&(key.to_owned(), projection.to_owned()))
            .copied()
    }

    /// Every number goes: a store just loaded holds none of the loop's
    /// connects or gifts. Under the Swarm store's lock.
    fn clear(&self) {
        let mut numbers = self.lock();
        numbers.connects.clear();
        numbers.edits.clear();
    }

    /// How many user's changes' numbers are kept ([`LoopConnects`]).
    #[cfg(test)]
    pub fn edits_len(&self) -> usize {
        self.lock().edits.len()
    }

    /// How many connect numbers are kept.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().connects.len()
    }

    /// Site `key`'s connect, numbered `number`, put in place. Set under the
    /// Swarm store's lock.
    fn connected(&self, key: &str, number: u64) {
        let mut numbers = self.lock();
        numbers.connects.insert(key.to_owned(), number);
        numbers.latest = numbers.latest.max(number);
    }

    /// A user's change numbered `number` of site `key`'s `projection` put
    /// in place, which gave it or took it. Set under the Swarm store's
    /// lock.
    fn edited(&self, key: &str, projection: &str, number: u64, gave: bool) {
        let mut numbers = self.lock();
        numbers
            .edits
            .insert((key.to_owned(), projection.to_owned()), (number, gave));
        numbers.latest = numbers.latest.max(number);
    }

    /// A number put in place that changed nothing numbered.
    fn passed(&self, number: u64) {
        let mut numbers = self.lock();
        numbers.latest = numbers.latest.max(number);
    }

    /// A poisoned lock still holds whole numbers: each is set in one
    /// insertion.
    fn lock(&self) -> MutexGuard<'_, Numbers> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The `storage` reply's `data.store` while `swarm-feeds.json` can't be read.
pub const FEEDS_STORE: &str = "swarm_feeds";

/// The `storage` reply's `data.store` while `swarm-manifest-grants.json`
/// can't be read.
pub const MANIFESTS_STORE: &str = "swarm_manifests";

/// Its message.
pub const MANIFESTS_UNREAD: &str = "The Swarm manifest store could not be read";

/// The message while the swarm thread hasn't yet said whether the Swarm
/// stores read ([`StoresUnread::set_pending`]).
pub const STORES_PENDING: &str = "The Swarm stores aren't read yet";

/// The Swarm stores' readability, as the swarm thread last found it, which
/// the event loop reads before it writes a user's Swarm permission change
/// (design 0015): while the feed store or the manifest store can't be read,
/// or the thread hasn't yet said whether they do, the change's detach
/// couldn't be known to run, so the change is refused (`storage`, the store
/// named) rather than written with a detach owed. The stores are pending
/// from the thread's start until its first load says how they read; the
/// feed store is then unread until a read again succeeds; the manifest
/// store also after a failed write unloads it and its next load fails, a
/// change written before that then meeting it at its detach (D17's queue).
#[derive(Debug, Clone, Default)]
pub struct StoresUnread {
    pending: Arc<AtomicBool>,
    feeds: Arc<AtomicBool>,
    manifests: Arc<AtomicBool>,
}

impl StoresUnread {
    /// The swarm thread that loads the stores starts: until its first
    /// load says how they read ([`StoresUnread::published`]), they are
    /// pending.
    pub fn set_pending(&self) {
        self.pending.store(true, Ordering::SeqCst);
    }

    /// The thread's load has said how the stores read.
    pub fn published(&self) {
        self.pending.store(false, Ordering::SeqCst);
    }

    /// Whether the thread hasn't yet said how the stores read.
    pub fn pending(&self) -> bool {
        self.pending.load(Ordering::SeqCst)
    }

    /// Whether the feed store can't be read.
    pub fn feeds(&self) -> bool {
        self.feeds.load(Ordering::SeqCst)
    }

    /// Whether the manifest store can't be read.
    pub fn manifests(&self) -> bool {
        self.manifests.load(Ordering::SeqCst)
    }

    /// The feed store's readability, as a read of it found it.
    pub fn set_feeds(&self, unread: bool) {
        self.feeds.store(unread, Ordering::SeqCst);
    }

    /// The manifest store's, as a load of it found it.
    pub fn set_manifests(&self, unread: bool) {
        self.manifests.store(unread, Ordering::SeqCst);
    }

    /// `Ok` where both read, else the `storage` refusal naming the first
    /// that doesn't.
    pub fn ready(&self) -> Result<(), ErrorBody> {
        let refused = |message: &str, store: &str| {
            ErrorBody::new(ErrorCode::Storage, message)
                .with_data(serde_json::json!({ "store": store }))
        };
        if self.pending() {
            return Err(refused(STORES_PENDING, FEEDS_STORE));
        }
        if self.feeds() {
            return Err(refused(crate::swarm::stores::FEEDS_UNREAD, FEEDS_STORE));
        }
        if self.manifests() {
            return Err(refused(MANIFESTS_UNREAD, MANIFESTS_STORE));
        }
        Ok(())
    }
}

/// The four stores and where they live.
#[derive(Default)]
pub struct Grants {
    root: Option<PathBuf>,
    moved: Vec<StoreKind>,
    /// The stores other than the Swarm one whose file is behind memory: a
    /// narrowing applied in memory whose write failed, and no write of
    /// that store since.
    behind: Vec<StoreKind>,
    dapp: DappStore,
    /// Shared with the swarm thread (D2).
    swarm: Arc<Mutex<SwarmStore>>,
    /// The Swarm store's file is behind memory, shared with the swarm
    /// thread ([`SwarmFile`]).
    swarm_behind: Arc<AtomicBool>,
    /// The moved stores other than the Swarm one whose file the OS failed
    /// to read ([`Grants::unread`]).
    unread: Vec<StoreKind>,
    /// The Swarm store's, shared with the swarm thread ([`SwarmFile`]).
    swarm_unread: Arc<AtomicBool>,
    /// The number of the loop's last Swarm connect (D17).
    swarm_connected: u64,
    /// Shared with the swarm thread ([`SwarmFile`]).
    swarm_connects: LoopConnects,
    /// Shared with the swarm thread ([`SwarmFile`]).
    swarm_stores_unread: StoresUnread,
    /// The last numbered Swarm write or connect was refused: a manifest
    /// journal of its site stood ([`LoopConnects::journal_stands`]).
    swarm_refused: bool,
    radicle: RadicleStore,
    x402: CapStore,
}

impl Grants {
    pub fn new() -> Self {
        Grants::default()
    }

    /// The Swarm store's handle, which the swarm thread reads its grants
    /// through (design 0015's D2): the same store the loop's approvals
    /// read and write once `swarm` is in `grant_moved`, its file loaded
    /// into it at the hello.
    pub fn swarm_handle(&self) -> Arc<Mutex<SwarmStore>> {
        Arc::clone(&self.swarm)
    }

    /// `swarm-permissions.json` once the core writes it (`swarm` in
    /// `grant_moved`), for the swarm thread's writes ([`write_swarm`]).
    pub fn swarm_file(&self) -> Option<SwarmFile> {
        if !self.moved(StoreKind::Swarm) {
            return None;
        }
        Some(SwarmFile {
            path: self.path(StoreKind::Swarm)?,
            behind: Arc::clone(&self.swarm_behind),
            unread: Arc::clone(&self.swarm_unread),
            connects: self.swarm_connects.clone(),
            stores_unread: self.swarm_stores_unread.clone(),
        })
    }

    /// The loop's last sequence number (a connect's, or a user's change's):
    /// right after a user's change, its own, which it carries to its detach
    /// (D17, [`LoopConnects`]).
    pub fn swarm_connected(&self) -> u64 {
        self.swarm_connected
    }

    /// The loop's numbered Swarm connects, for its revoke to forget a site's
    /// number as it removes the site's entry, under the store's lock.
    pub fn swarm_connects(&self) -> &LoopConnects {
        &self.swarm_connects
    }

    /// `Ok` while the Swarm stores a user's Swarm permission change needs
    /// read; the `storage` refusal naming the one that doesn't otherwise
    /// ([`StoresUnread`]).
    pub fn swarm_stores_ready(&self) -> Result<(), ErrorBody> {
        self.swarm_stores_unread.ready()
    }

    /// Whether the swarm thread hasn't yet said how the Swarm stores read:
    /// nor, then, whether a manifest journal stands
    /// ([`LoopConnects::journal_stands`]).
    pub fn swarm_stores_pending(&self) -> bool {
        self.swarm_stores_unread.pending()
    }

    /// The Swarm stores' readability flags, shared with the swarm thread.
    #[cfg(test)]
    pub fn swarm_stores_unread(&self) -> &StoresUnread {
        &self.swarm_stores_unread
    }

    /// The shared Swarm store, locked. A poisoned lock still holds a whole
    /// store: every change is put in place in one assignment.
    fn swarm(&self) -> MutexGuard<'_, SwarmStore> {
        self.swarm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The hello's `grant_root` and `grant_moved`: each moved file's leftover
    /// temp files removed and the file loaded, renamed aside if it is
    /// damaged, and left as it is, its store unread, if the OS fails its
    /// read ([module docs](self)). Files that haven't moved are left as
    /// they are.
    pub fn configure(&mut self, root: PathBuf, moved: Vec<StoreKind>, wall_s: u64) {
        self.root = Some(root);
        self.moved = moved;
        if self.moved(StoreKind::Dapp) {
            self.load::<DappStore>(wall_s, read_file_patiently, true);
        }
        if self.moved(StoreKind::Swarm) {
            self.load::<SwarmStore>(wall_s, read_file_patiently, true);
        }
        if self.moved(StoreKind::Radicle) {
            self.load::<RadicleStore>(wall_s, read_file_patiently, true);
        }
        if self.moved(StoreKind::X402) {
            self.load::<CapStore>(wall_s, read_file_patiently, true);
        }
    }

    /// Whether `kind`'s moved file couldn't be read: the OS failed its read
    /// at the hello and at every try since. Its store grants nothing, and
    /// nothing writes the file ([module docs](self)).
    pub fn unread(&self, kind: StoreKind) -> bool {
        if kind == StoreKind::Swarm {
            self.swarm_unread.load(Ordering::SeqCst)
        } else {
            self.unread.contains(&kind)
        }
    }

    /// `S`'s file, unread, read again without waiting: whether it reads
    /// now, its store then in place as a hello would load it (or the
    /// hello's answer for a file now missing or damaged). Nothing while it
    /// isn't unread.
    pub fn reread<S: StoreFile>(&mut self, wall_s: u64) -> bool {
        self.reread_with::<S>(wall_s, read_file)
    }

    /// [`Grants::reread`], the file read by `read`. The Swarm store's
    /// retry is the swarm thread's too ([`recover_swarm`]).
    fn reread_with<S: StoreFile>(&mut self, wall_s: u64, read: fn(&Path, usize) -> Read) -> bool {
        if S::KIND == StoreKind::Swarm {
            // Before the move the store is main's file, read at each check.
            let (true, Some(path)) = (self.moved(StoreKind::Swarm), self.path(StoreKind::Swarm))
            else {
                return false;
            };
            let recovered = recover_swarm(
                &self.swarm,
                &path,
                &self.swarm_unread,
                &self.swarm_connects,
                read,
                read_file,
            );
            return recovered == Recovery::Loaded;
        }
        if !self.unread(S::KIND) || !self.load::<S>(wall_s, read, false) {
            return false;
        }
        crate::log::info(
            "a permission file reads again: its store is loaded",
            serde_json::json!({ "store": S::KIND.name() }),
        );
        true
    }

    /// `S`'s moved file read by `read` and its store put in place, or, where
    /// the OS fails the read, the empty store marked unread: whether it
    /// read. `first`: the hello's ([`load_file`]).
    fn load<S: StoreFile>(
        &mut self,
        wall_s: u64,
        read: fn(&Path, usize) -> Read,
        first: bool,
    ) -> bool {
        let loaded = self.load_moved::<S>(wall_s, read, first);
        let read = loaded.is_ok();
        let mut store = loaded.unwrap_or_default();
        if read && let Some(root) = self.root.as_ref() {
            S::loaded(&mut store, root);
        }
        // The swarm thread writes the shared store too: it is unread before
        // the empty store stands in for it, and read only once the file's
        // store is in place, so the thread never writes the stand-in.
        if S::KIND == StoreKind::Swarm && !read {
            self.swarm_unread.store(true, Ordering::SeqCst);
        }
        S::locked(self, |slot| *slot = store);
        if S::KIND == StoreKind::Swarm {
            // None of the loop's connects or gifts stands in a store just
            // loaded.
            self.swarm_connects.clear();
            if read {
                self.swarm_unread.store(false, Ordering::SeqCst);
            }
        } else {
            self.unread.retain(|kind| *kind != S::KIND);
            if !read {
                self.unread.push(S::KIND);
            }
        }
        read
    }

    /// Whether the core writes `kind`'s file (it is in `grant_moved`).
    pub fn moved(&self, kind: StoreKind) -> bool {
        self.moved.contains(&kind)
    }

    fn path(&self, kind: StoreKind) -> Option<PathBuf> {
        self.root.as_ref().map(|root| root.join(kind.file_name()))
    }

    /// `S`'s moved file read by `read`: its store; the empty store for a
    /// missing file, and for a damaged one, renamed aside once; [`Unread`]
    /// where the OS fails the read, the file left as it is.
    fn load_moved<S: StoreFile>(
        &self,
        wall_s: u64,
        read: fn(&Path, usize) -> Read,
        first: bool,
    ) -> Result<S, Unread> {
        let (Some(root), Some(path)) = (self.root.as_ref(), self.path(S::KIND)) else {
            return Ok(S::default());
        };
        load_file(root, &path, wall_s, read, first)
    }

    /// The store a listing answers: as [`Grants::view`], from one read of
    /// a file main still writes, or [`Unread`] where that read failed, or
    /// where a moved store is unread ([`Grants::unread`]). A listing says
    /// so rather than answer nothing granted; a check reads nothing
    /// granted, as [`Grants::view`] answers.
    pub fn listed<S: StoreFile>(&self, wall_s: u64) -> Result<Cow<'_, S>, Unread> {
        self.listed_with(wall_s, read_file)
    }

    /// [`Grants::listed`], main's file read by `read`.
    fn listed_with<S: StoreFile>(
        &self,
        wall_s: u64,
        read: fn(&Path, usize) -> Read,
    ) -> Result<Cow<'_, S>, Unread> {
        if self.moved(S::KIND) {
            if self.unread(S::KIND) {
                return Err(Unread);
            }
            return Ok(S::slot(self));
        }
        let Some(path) = self.path(S::KIND) else {
            return Ok(Cow::Owned(S::default()));
        };
        let store = match read(&path, MAX_FILE_BYTES) {
            Read::Bytes(bytes) => S::from_bytes(&bytes, wall_s).unwrap_or_default(),
            Read::Missing | Read::Unreadable => S::default(),
            Read::Failed(_) => return Err(Unread),
        };
        Ok(Cow::Owned(store))
    }

    /// The store as it stands: the core's own once moved, otherwise the
    /// file main last renamed into place, read now (missing or unreadable:
    /// empty, and left where it is). A check that reads it so grants
    /// nothing, and the core never writes main's file: a failed read
    /// leaves every decision to ask or refuse, and a listing says so
    /// ([`Grants::listed`]).
    pub fn view<S: StoreFile>(&self, wall_s: u64) -> Cow<'_, S> {
        if self.moved(S::KIND) {
            return S::slot(self);
        }
        let Some(path) = self.path(S::KIND) else {
            return Cow::Owned(S::default());
        };
        let store = match read_file(&path, MAX_FILE_BYTES) {
            Read::Bytes(bytes) => S::from_bytes(&bytes, wall_s).unwrap_or_default(),
            Read::Missing | Read::Unreadable | Read::Failed(_) => S::default(),
        };
        Cow::Owned(store)
    }

    /// Changes a moved store and writes its file. A change that leaves the
    /// store as it was writes nothing. See [`WriteFailure`] for what a
    /// failure leaves.
    pub fn write<S: StoreFile, T>(
        &mut self,
        change: impl FnOnce(&mut S) -> Applied<T>,
    ) -> Result<Written<T>, WriteFailure> {
        self.write_change(change, false, || {})
    }

    /// Site `key`'s connect in the Swarm store, which the event loop writes
    /// (a page's, or main's under `shell`): as [`Grants::write`], and once
    /// it is in place, numbered under the store's lock, so a user's change
    /// that came before it and whose detach the swarm thread hasn't run
    /// leaves it (D17, [`LoopConnects`]). A connect is a widening: one
    /// whose write fails isn't in place, and is numbered nowhere; nor is
    /// one made while a manifest journal of the site stands, which
    /// [`Grants::take_swarm_refused`] then tells
    /// ([`LoopConnects::journal_stands`]).
    pub fn connect_swarm(
        &mut self,
        key: &str,
        now_ms: u64,
    ) -> Result<Written<fc_json::JsValue>, WriteFailure> {
        let refused = std::cell::Cell::new(false);
        let refused = &refused;
        self.swarm_connected += 1;
        let number = self.swarm_connected;
        let connects = self.swarm_connects.clone();
        let written = self.write_change(
            |store: &mut SwarmStore| {
                // A journal of the site standing: nothing connected
                // ([`LoopConnects::journal_stands`]).
                if connects.journal_stands(key) {
                    refused.set(true);
                    return Applied {
                        value: fc_json::JsValue::Null,
                        effect: Effect::Unchanged,
                    };
                }
                store.connect(key, now_ms)
            },
            false,
            || {
                if refused.get() {
                    connects.passed(number);
                } else {
                    connects.connected(key, number);
                }
            },
        );
        self.swarm_refused = refused.get();
        written
    }

    /// Whether the last numbered Swarm write or connect was refused while
    /// a manifest journal of its site stood ([`LoopConnects::journal_stands`]):
    /// a narrowing was still put in place, anything else wasn't.
    pub fn take_swarm_refused(&mut self) -> bool {
        std::mem::take(&mut self.swarm_refused)
    }

    /// A user's change of site `key`'s Swarm grant that the loop reports
    /// (D17): as [`Grants::write`], numbered after every change and connect
    /// before it ([`Grants::swarm_connected`] is then its number). Where it
    /// gave something (a widening, once in place), `projection` (its key)
    /// is numbered the user's under the store's lock, so a take-back made
    /// for a change before it leaves it ([`LoopConnects::wrote_after`]).
    ///
    /// While a manifest journal of the site stands
    /// ([`LoopConnects::journal_stands`]), the write is refused, which
    /// [`Grants::take_swarm_refused`] then tells: a narrowing is still put
    /// in place and written, so the access goes, and anything else is left
    /// out, nothing changed.
    pub fn write_swarm_numbered<T>(
        &mut self,
        key: &str,
        projection: &str,
        rule_too: Option<&str>,
        change: impl FnOnce(&mut SwarmStore) -> Applied<T>,
    ) -> Result<Written<T>, WriteFailure> {
        let refused = std::cell::Cell::new(false);
        let refused = &refused;
        self.swarm_connected += 1;
        let number = self.swarm_connected;
        let connects = self.swarm_connects.clone();
        let effect = std::cell::Cell::new(Effect::Unchanged);
        let written = self.write_change(
            |store: &mut SwarmStore| {
                if connects.journal_stands(key) {
                    refused.set(true);
                    let mut probe = store.clone();
                    let applied = change(&mut probe);
                    if applied.effect == Effect::Narrowing {
                        *store = probe;
                        effect.set(applied.effect);
                        return applied;
                    }
                    return Applied {
                        value: applied.value,
                        effect: Effect::Unchanged,
                    };
                }
                let applied = change(store);
                effect.set(applied.effect);
                applied
            },
            false,
            || match effect.get() {
                Effect::Widening => connects.edited(key, projection, number, true),
                // A grant's revoke takes its rule with it: both numbered.
                Effect::Narrowing => {
                    connects.edited(key, projection, number, false);
                    if let Some(rule) = rule_too {
                        connects.edited(key, rule, number, false);
                    }
                }
                _ => connects.passed(number),
            },
        );
        self.swarm_refused = refused.get();
        written
    }

    /// As [`Grants::write`], except that a change that leaves the store as
    /// it is still writes the file when a narrowing's failed write left the
    /// file behind memory. `accounts.remove` needs the file itself not to
    /// name the account (design 0013, `accounts-remove-forget-first`): a
    /// removed index is handed out again, and the file is what a restart
    /// loads.
    pub fn write_through<S: StoreFile, T>(
        &mut self,
        change: impl FnOnce(&mut S) -> Applied<T>,
    ) -> Result<Written<T>, WriteFailure> {
        self.write_change(change, true, || {})
    }

    /// The write itself; `in_place` runs under the store's lock once the
    /// change stands in memory: written, one that changed nothing, or a
    /// narrowing whose write failed.
    fn write_change<S: StoreFile, T>(
        &mut self,
        change: impl FnOnce(&mut S) -> Applied<T>,
        through: bool,
        in_place: impl FnOnce(),
    ) -> Result<Written<T>, WriteFailure> {
        if !self.moved(S::KIND) {
            return Err(WriteFailure::NotMoved);
        }
        let Some(path) = self.path(S::KIND) else {
            return Err(WriteFailure::NotMoved);
        };
        // A file the OS failed to read is never written over: the change
        // isn't made, in memory either.
        if self.unread(S::KIND) {
            return Err(WriteFailure::Io { applied: false });
        }
        // The Swarm store's file state is shared with the swarm thread, and
        // read and set under the store's lock (D2).
        let shared = (S::KIND == StoreKind::Swarm).then(|| Arc::clone(&self.swarm_behind));
        let own = self.behind.contains(&S::KIND);
        // The copy, its file and the change put in place under one lock,
        // so another writer of the shared Swarm store waits (D2).
        let (result, file) = S::locked(self, |slot| {
            if let Some(dir) = path.parent() {
                S::refresh_claims(slot, dir);
            }
            let behind = shared
                .as_ref()
                .map_or(own, |behind| behind.load(Ordering::SeqCst));
            let (result, file) = write_slot(slot, &path, change, through && behind);
            if let Some(behind) = &shared {
                file.mark(behind);
            }
            if result.is_ok() || matches!(file, File::Behind) {
                in_place();
            }
            (result, file)
        });
        if shared.is_none() {
            match file {
                File::Current => self.behind.retain(|kind| *kind != S::KIND),
                File::Behind if !own => self.behind.push(S::KIND),
                File::Behind | File::Unchanged => {}
            }
        }
        result
    }
}

/// Where a write left the file against memory.
enum File {
    /// Written: the file holds memory's store.
    Current,
    /// Its write failed with the change applied in memory (a narrowing).
    Behind,
    /// Not written, and memory as it was.
    Unchanged,
}

impl File {
    /// The shared Swarm store's file state after the write.
    fn mark(&self, behind: &AtomicBool) {
        match self {
            File::Current => behind.store(false, Ordering::SeqCst),
            File::Behind => behind.store(true, Ordering::SeqCst),
            File::Unchanged => {}
        }
    }
}

/// `change` on a copy of `slot`, the copy's text written to `path`, and the
/// copy put in `slot`'s place once written; a narrowing (or a neutral
/// change) whose write fails is put in place all the same, a widening
/// isn't. `behind`: write even a change that leaves the store as it is
/// ([`Grants::write_through`]).
fn write_slot<S: StoreFile, T>(
    slot: &mut S,
    path: &Path,
    change: impl FnOnce(&mut S) -> Applied<T>,
    behind: bool,
) -> (Result<Written<T>, WriteFailure>, File) {
    let mut next = slot.clone();
    let applied = change(&mut next);
    let claims = S::claims_write(&mut next);
    let claims_path = path.with_file_name(STORAGE_CLAIMS_FILE);
    let write_claims = |text: &Result<String, Refused>| match text {
        Ok(text) => write_file(&claims_path, text.as_bytes(), &GrantWrite("swarm_claims"))
            .map_err(|e| e.kind().to_string()),
        Err(refused) => Err(refused.to_string()),
    };
    let claims_failed = |kind: String| {
        crate::log::error(
            "the storage claims file's write failed",
            serde_json::json!({ "kind": kind }),
        );
    };
    // Whether the claims file's write, where this change made one, was
    // flushed: a change that writes both files is durable only if both are.
    // The other file's later flush isn't counted on to carry this one's
    // rename (on Windows it flushes that file alone), and a flush that
    // failed isn't tried again.
    let mut claims_done = Done::Durable;
    match &claims {
        // A parked claim removed: the claims file alone, a widening.
        Some((ClaimsWrite::Alone, text)) => {
            return match write_claims(text) {
                Ok(done) => {
                    *slot = next;
                    let written = Written {
                        value: applied.value,
                        effect: applied.effect,
                        durable: done == Done::Durable,
                    };
                    (Ok(written), File::Unchanged)
                }
                Err(kind) => {
                    claims_failed(kind);
                    (Err(WriteFailure::Io { applied: false }), File::Unchanged)
                }
            };
        }
        // A disconnect's park, before the entry goes: dropped if it can't
        // be written, and the disconnect goes on.
        Some((ClaimsWrite::Before, text)) => match write_claims(text) {
            Ok(done) => claims_done = done,
            Err(kind) => {
                claims_failed(kind);
                S::keep_claims(&mut next, slot);
            }
        },
        Some((ClaimsWrite::After, _)) | None => {}
    }
    if applied.effect == Effect::Unchanged && !behind {
        let written = Written {
            value: applied.value,
            effect: applied.effect,
            durable: claims_done == Done::Durable,
        };
        return (Ok(written), File::Unchanged);
    }
    let text = match next.file_text_after(slot, applied.effect == Effect::Narrowing) {
        Ok(text) => text,
        Err(refused) => return (Err(WriteFailure::Bounds(refused)), File::Unchanged),
    };
    match write_file(path, text.as_bytes(), &GrantWrite(S::KIND.name())) {
        Ok(done) => {
            // A connect's parked entry goes once its entry is written; if
            // that fails, it stays, in both files.
            if let Some((ClaimsWrite::After, text)) = &claims {
                match write_claims(text) {
                    Ok(done) => claims_done = done,
                    Err(kind) => {
                        claims_failed(kind);
                        S::keep_claims(&mut next, slot);
                    }
                }
            }
            *slot = next;
            let written = Written {
                value: applied.value,
                effect: applied.effect,
                durable: done == Done::Durable && claims_done == Done::Durable,
            };
            (Ok(written), File::Current)
        }
        Err(e) => {
            let applied = applied.effect != Effect::Widening;
            crate::log::error(
                "a permission file's write failed",
                serde_json::json!({
                    "store": S::KIND.name(),
                    "kind": e.kind().to_string(),
                    "applied": applied,
                }),
            );
            let file = if applied {
                *slot = next;
                File::Behind
            } else {
                File::Unchanged
            };
            (Err(WriteFailure::Io { applied }), file)
        }
    }
}

/// The swarm thread's write of the shared Swarm store (design 0015's D2:
/// a permission manifest's projection): as the loop's
/// ([`Grants::write`]), `change` on a copy, `swarm-permissions.json`
/// written, and the copy put in place, all under the store's lock, so the
/// loop's writes and the thread's are serialised. A narrowing whose write
/// fails is in place all the same, as the loop's is, and either writer's
/// next write carries it. While the file is behind memory, a change that
/// leaves the store as it is writes it all the same
/// ([`Grants::write_through`]'s rule), so the file holds memory's store
/// before the projection's transaction goes on: a revoke the loop made in
/// memory alone is on disk before a detach commits the record's removal
/// (D17).
pub fn write_swarm<T>(
    handle: &Mutex<SwarmStore>,
    file: &SwarmFile,
    change: impl FnOnce(&mut SwarmStore) -> Applied<T>,
) -> Result<Written<T>, WriteFailure> {
    let mut store = handle
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Read under the store's lock, which the loop's reread holds as it
    // puts the file's store in place.
    if file.unread.load(Ordering::SeqCst) {
        return Err(WriteFailure::Io { applied: false });
    }
    if let Some(dir) = file.path.parent() {
        SwarmStore::refresh_claims(&mut store, dir);
    }
    let behind = file.behind.load(Ordering::SeqCst);
    let (result, written) = write_slot(&mut *store, &file.path, change, behind);
    written.mark(&file.behind);
    result
}

/// The swarm thread's read again of `swarm-permissions.json` where the OS
/// failed its read ([`Grants::unread`]), without waiting: whether the
/// store is the file's now ([`recover_swarm`], the loop's retry too).
pub fn reread_swarm(handle: &Mutex<SwarmStore>, file: &SwarmFile) -> bool {
    recover_swarm(
        handle,
        &file.path,
        &file.unread,
        &file.connects,
        read_file,
        read_file,
    ) != Recovery::Unread
}

/// How a retry of `swarm-permissions.json` went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recovery {
    /// The store was the file's already: nothing was read.
    Current,
    /// The file read, and its store is in place.
    Loaded,
    /// The OS failed the read again: the store and its flag are as they
    /// stood.
    Unread,
}

/// The one retry of `swarm-permissions.json` where the OS failed its read
/// ([`Grants::unread`]), or of its parked claims' file
/// (`swarm-storage-claims.json`), the event loop's ([`Grants::reread`])
/// and the swarm thread's ([`reread_swarm`]) alike. The files are read
/// outside the store's lock, so neither thread waits on the other's slow
/// read; what was read is put in place under it, and only while the store
/// is still unread. Nothing writes either file while it is (every write
/// refuses an unread store, and parked claims that can't be read are never
/// written), so a read made while it is unread is the file's as it still
/// stands: a retry that finds the other's has loaded the file puts nothing
/// in place, and one whose read fails changes nothing, so neither puts the
/// empty stand-in back over a store just loaded, nor an older read over a
/// change made since. The temp files' removal and a damaged file's rename
/// aside happen under the lock, once the file read, as they would undo a
/// write the other thread made after its retry.
fn recover_swarm(
    handle: &Mutex<SwarmStore>,
    path: &Path,
    unread: &AtomicBool,
    connects: &LoopConnects,
    read: fn(&Path, usize) -> Read,
    claims_read: fn(&Path, usize) -> Read,
) -> Recovery {
    let lock = || {
        handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let Some(root) = path.parent() else {
        return Recovery::Unread;
    };
    if !unread.load(Ordering::SeqCst) {
        // Parked claims whose file couldn't be read are read again too,
        // so a lookup of a parked batch's site (`swarm.stamps`'s
        // `fundedBy`) finds it once the file reads, with no change first.
        if *lock().parked() == Parked::Unreadable {
            let found = parked_found(root, claims_read, false);
            if !matches!(found, ParkedFound::Read(Parked::Unreadable)) {
                let mut store = lock();
                // Only the retry whose read goes in place moves a malformed
                // file aside: one that lost could move a file written since.
                if *store.parked() == Parked::Unreadable {
                    store.set_parked(taken_parked(root, found));
                }
            }
        }
        return Recovery::Current;
    }
    let found = found::<SwarmStore>(path, 0, read);
    if matches!(found, Found::Failed(_)) {
        return Recovery::Unread;
    }
    let parked = parked_found(root, claims_read, true);
    let mut store = lock();
    // The other thread's retry put the file's store in place meanwhile.
    if !unread.load(Ordering::SeqCst) {
        return Recovery::Current;
    }
    remove_temps::<SwarmStore>(root);
    if let Err(e) = fsx::remove_temps(root, STORAGE_CLAIMS_FILE) {
        crate::log::warn(
            "cannot remove the storage claims file's temp files",
            serde_json::json!({ "kind": e.kind().to_string() }),
        );
    }
    let Ok(mut loaded) = taken::<SwarmStore>(root, found) else {
        return Recovery::Unread;
    };
    loaded.set_parked(taken_parked(root, parked));
    *store = loaded;
    // None of the loop's connects or gifts stands in a store just loaded.
    connects.clear();
    unread.store(false, Ordering::SeqCst);
    crate::log::info(
        "a permission file reads again: its store is loaded",
        serde_json::json!({ "store": StoreKind::Swarm.name() }),
    );
    Recovery::Loaded
}

/// The swarm thread's write of `swarm-permissions.json` where it is behind
/// memory (D2, D17): the store as it stands written under its lock, so the
/// file holds what memory does before the manifest store saves
/// ([`crate::swarm::engine::GrantsWriter::settle`]). Nothing while the
/// file is current.
pub fn settle_swarm(handle: &Mutex<SwarmStore>, file: &SwarmFile) -> Result<(), WriteFailure> {
    let mut store = handle
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Unread, the store in memory isn't the file's: a manifest store's save
    // that settles first fails, so nothing is committed against it.
    if file.unread.load(Ordering::SeqCst) {
        return Err(WriteFailure::Io { applied: false });
    }
    if !file.behind.load(Ordering::SeqCst) {
        return Ok(());
    }
    let unchanged = |_: &mut SwarmStore| Applied {
        value: (),
        effect: Effect::Unchanged,
    };
    let (result, written) = write_slot(&mut *store, &file.path, unchanged, true);
    written.mark(&file.behind);
    result.map(drop)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const SITE: &str = "https://app.example";

    fn swarm_grants(dir: &Path) -> Grants {
        let mut grants = Grants::new();
        grants.configure(dir.to_path_buf(), vec![StoreKind::Swarm], 0);
        grants
    }

    fn claimed(grants: &mut Grants, batch: &str) {
        grants
            .write::<SwarmStore, _>(|s| s.connect(SITE, 1))
            .unwrap();
        grants
            .write::<SwarmStore, _>(|s| s.grant_storage(SITE, 2))
            .unwrap();
        grants
            .write::<SwarmStore, _>(|s| s.record_storage_batch(SITE, batch, None, 3))
            .unwrap();
    }

    thread_local! {
        static READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// The file's first read answers it; every later one fails, as an
    /// antivirus's hold taken between two reads would.
    fn once_then_held(path: &Path, bound: usize) -> Read {
        let reads = READS.with(|reads| {
            reads.set(reads.get() + 1);
            reads.get()
        });
        if reads == 1 {
            read_file(path, bound)
        } else {
            Read::Failed(std::io::ErrorKind::PermissionDenied)
        }
    }

    /// A listing of a file main still writes is built from one read: a
    /// read that answers lists the records even where the next read
    /// fails, and a failed read is [`Unread`], never an empty store.
    #[test]
    fn a_listing_of_main_s_file_reads_it_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut grants = swarm_grants(dir.path());
        grants
            .write::<SwarmStore, _>(|s| s.connect(SITE, 1))
            .unwrap();
        let mut main_s = Grants::new();
        main_s.configure(dir.path().to_path_buf(), Vec::new(), 0);
        READS.with(|reads| reads.set(0));
        let listed = main_s.listed_with::<SwarmStore>(0, once_then_held).unwrap();
        assert!(listed.entry(SITE).is_some());
        assert_eq!(READS.with(std::cell::Cell::get), 1);
        assert_eq!(
            main_s.listed_with::<SwarmStore>(0, once_then_held).err(),
            Some(Unread)
        );
    }

    /// The pause a retry's read takes, once: it says it has read, and goes
    /// on when the test says so. Set on the thread that reads, so tests
    /// running at once each have their own.
    type Pause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
    thread_local! {
        static PAUSE: std::cell::RefCell<Option<Pause>> = const { std::cell::RefCell::new(None) };
    }

    fn paused(read: Read) -> Read {
        let pause = PAUSE.with(|pause| pause.borrow_mut().take());
        if let Some((has_read, go)) = pause {
            has_read.send(()).unwrap();
            go.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        }
        read
    }

    /// The loop's retry reads the file, and pauses.
    fn paused_read(path: &Path, bound: usize) -> Read {
        paused(read_file(path, bound))
    }

    /// The loop's retry fails, just before the file reads, and pauses.
    fn paused_failure(_path: &Path, _bound: usize) -> Read {
        paused(Read::Failed(std::io::ErrorKind::PermissionDenied))
    }

    /// The loop's retry of an unread Swarm store, paused by `loop_read`,
    /// and the swarm thread's retry and disconnect of `SITE` meanwhile: the
    /// disconnect stands, the store is the file's, and an unrelated
    /// connect after them keeps every entry the file held, in memory and
    /// after a restart.
    fn overlapping_retries(loop_read: fn(&Path, usize) -> Read) {
        const OTHER: &str = "https://other.example";
        const THIRD: &str = "https://third.example";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swarm-permissions.json");
        let mut seeded = swarm_grants(dir.path());
        for (site, at) in [(SITE, 1), (OTHER, 2)] {
            seeded
                .write::<SwarmStore, _>(|s| s.connect(site, at))
                .unwrap();
        }
        let Some(held) = crate::unreadable::Unreadable::make(&path) else {
            return;
        };
        let mut grants = swarm_grants(dir.path());
        assert!(grants.unread(StoreKind::Swarm));
        drop(held);
        let (file, handle) = (grants.swarm_file().unwrap(), grants.swarm_handle());
        let (has_read, read) = std::sync::mpsc::channel();
        let (go, went) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let looped = scope.spawn(|| {
                PAUSE.with(|pause| *pause.borrow_mut() = Some((has_read, went)));
                grants.reread_with::<SwarmStore>(0, loop_read)
            });
            read.recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            let (done, finished) = std::sync::mpsc::channel();
            let thread = scope.spawn(move || {
                let readable = reread_swarm(&handle, &file);
                let revoked = write_swarm(&handle, &file, |s| s.revoke(SITE));
                let _ = done.send(());
                (readable, revoked.is_ok())
            });
            // The loop's retry reads outside the store's lock, so the
            // thread's retry and disconnect finish while it is paused.
            finished
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            go.send(()).unwrap();
            looped.join().unwrap();
            assert_eq!(thread.join().unwrap(), (true, true));
        });
        grants
            .write::<SwarmStore, _>(|s| s.connect(THIRD, 3))
            .unwrap();
        let entries = |grants: &Grants| {
            let store = grants.view::<SwarmStore>(0);
            [SITE, OTHER, THIRD].map(|site| store.entry(site).is_some())
        };
        assert!(!grants.unread(StoreKind::Swarm));
        assert_eq!(entries(&grants), [false, true, true]);
        assert_eq!(entries(&swarm_grants(dir.path())), [false, true, true]);
    }

    /// A retry of an unread store while the OS still fails the read costs
    /// that read alone: the leftover temp files are removed at the hello
    /// and once the file reads, not at each failed retry; the store and
    /// its flag stay as they stood.
    #[test]
    fn a_failed_retry_removes_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("swarm-permissions.json");
        let mut seeded = swarm_grants(dir.path());
        seeded
            .write::<SwarmStore, _>(|s| s.connect(SITE, 1))
            .unwrap();
        let Some(held) = crate::unreadable::Unreadable::make(&path) else {
            return;
        };
        let mut grants = swarm_grants(dir.path());
        assert!(grants.unread(StoreKind::Swarm));
        let temp = dir.path().join(".swarm-permissions.json.1.1.tmp");
        std::fs::write(&temp, b"left").unwrap();
        let file = grants.swarm_file().unwrap();
        assert!(!reread_swarm(&grants.swarm_handle(), &file));
        assert!(!grants.reread::<SwarmStore>(0));
        assert!(temp.exists(), "a failed retry left the temp file alone");
        drop(held);
        assert!(grants.reread::<SwarmStore>(0));
        assert!(!temp.exists(), "removed once the file read");
        assert!(grants.view::<SwarmStore>(0).entry(SITE).is_some());
    }

    /// The loop's retry reads the claims file, and pauses.
    fn paused_claims(path: &Path, bound: usize) -> Read {
        paused(read_file(path, bound))
    }

    /// Parked claims whose file couldn't be read at the hello, malformed
    /// once it reads, and two retries that read it: the swarm thread's,
    /// which wins, moves it aside and starts the claims empty, and a
    /// disconnect then parks a site's claim, writing the file anew. The
    /// loop's, which read the malformed text before that and lost, moves
    /// nothing: the new file stays, and a restart reads the site's claim.
    #[test]
    fn a_losing_claims_retry_moves_nothing_aside() {
        let dir = tempfile::tempdir().unwrap();
        let claims = dir.path().join(STORAGE_CLAIMS_FILE);
        let batch = "3c".repeat(32);
        let mut seeded = swarm_grants(dir.path());
        claimed(&mut seeded, &batch);
        std::fs::write(&claims, b"not json").unwrap();
        let Some(held) = crate::unreadable::Unreadable::make(&claims) else {
            return;
        };
        let mut grants = swarm_grants(dir.path());
        drop(held);
        assert_eq!(
            *grants.swarm_handle().lock().unwrap().parked(),
            Parked::Unreadable
        );
        let (file, handle) = (grants.swarm_file().unwrap(), grants.swarm_handle());
        let (has_read, read) = std::sync::mpsc::channel();
        let (go, went) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let (file, handle) = (&file, &handle);
            let looped = scope.spawn(move || {
                PAUSE.with(|pause| *pause.borrow_mut() = Some((has_read, went)));
                recover_swarm(
                    handle,
                    &file.path,
                    &file.unread,
                    &file.connects,
                    read_file,
                    paused_claims,
                )
            });
            read.recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
            assert!(reread_swarm(handle, file));
            write_swarm(handle, file, |s| s.revoke(SITE)).unwrap();
            go.send(()).unwrap();
            assert_eq!(looped.join().unwrap(), Recovery::Current);
        });
        let parked = std::fs::read_to_string(&claims).unwrap();
        assert!(parked.contains(&batch), "{parked}");
        let origin = |grants: &Grants| {
            grants
                .view::<SwarmStore>(0)
                .storage_batch_origin(&batch)
                .map(|key| key.as_str().to_owned())
        };
        assert_eq!(origin(&grants).as_deref(), Some(SITE));
        grants = swarm_grants(dir.path());
        assert_eq!(origin(&grants).as_deref(), Some(SITE), "after a restart");
    }

    /// The loop's and the swarm thread's retries of an unread Swarm store
    /// overlap, both reading the file (D2): one retry, under the store's
    /// lock, puts the file's store in place, and the thread's disconnect
    /// that follows it isn't undone by the loop's older read.
    #[test]
    fn two_retries_that_read_keep_the_disconnect_made_between_them() {
        overlapping_retries(paused_read);
    }

    /// The loop's retry fails just before the file reads, and the swarm
    /// thread's reads: the failure leaves the store and its flag as they
    /// stand, never the empty stand-in marked readable over the file's
    /// store, nor that store marked unread.
    #[test]
    fn a_failed_retry_leaves_the_store_another_retry_loaded() {
        overlapping_retries(paused_failure);
    }

    /// #1416's parked claims: a disconnect parks a site's claims in
    /// `swarm-storage-claims.json` before its entry goes; a new start reads
    /// them; a connect brings them back into its entry and drops the parked
    /// entry; a parked claim is removed from the claims file alone.
    #[test]
    fn a_disconnect_parks_the_claims_and_a_connect_brings_them_back() {
        let dir = tempfile::tempdir().unwrap();
        let claims = dir.path().join(STORAGE_CLAIMS_FILE);
        let permissions = dir.path().join("swarm-permissions.json");
        let batch = "1a".repeat(32);
        let other = "2b".repeat(32);
        let mut grants = swarm_grants(dir.path());
        claimed(&mut grants, &batch);
        grants
            .write::<SwarmStore, _>(|s| s.record_storage_batch(SITE, &other, None, 4))
            .unwrap();
        assert!(!claims.exists());
        grants.write::<SwarmStore, _>(|s| s.revoke(SITE)).unwrap();
        let parked = std::fs::read_to_string(&claims).unwrap();
        assert!(
            parked.contains(&batch) && parked.contains(&other),
            "{parked}"
        );
        assert!(
            !std::fs::read_to_string(&permissions)
                .unwrap()
                .contains(SITE)
        );
        // A new start reads both files; the claim is still the site's.
        let mut grants = swarm_grants(dir.path());
        let origin = |grants: &Grants, batch: &str| {
            grants
                .view::<SwarmStore>(0)
                .storage_batch_origin(batch)
                .map(|key| key.as_str().to_owned())
        };
        assert_eq!(origin(&grants, &batch).as_deref(), Some(SITE));
        // The node refused one while the site was away: the claims file
        // alone.
        let before = std::fs::read_to_string(&permissions).unwrap();
        let removed = grants
            .write::<SwarmStore, _>(|s| s.remove_storage_batch(SITE, &other))
            .unwrap();
        assert!(removed.value);
        assert_eq!(std::fs::read_to_string(&permissions).unwrap(), before);
        assert!(!std::fs::read_to_string(&claims).unwrap().contains(&other));
        // Back: the claim in the entry, without the grant, and the parked
        // entry gone.
        grants
            .write::<SwarmStore, _>(|s| s.connect(SITE, 5))
            .unwrap();
        assert_eq!(std::fs::read_to_string(&claims).unwrap(), "{}");
        let entry = std::fs::read_to_string(&permissions).unwrap();
        assert!(
            entry.contains(&batch) && !entry.contains("grantedAt"),
            "{entry}"
        );
        assert_eq!(origin(&grants, &batch).as_deref(), Some(SITE));
    }

    /// main's `loadStorageClaims`: a claims file whose text gives no object
    /// is moved aside, byte for byte, as `<name>.corrupt-<ms>`, and the
    /// claims start empty; one that can't be read (here, a directory at its
    /// name) is left where it is, read as no claims, never written over (a
    /// park is dropped, and the disconnect goes on), and read again before
    /// the next change.
    #[test]
    fn a_claims_file_that_does_not_parse_is_moved_aside_and_an_unreadable_one_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let claims = dir.path().join(STORAGE_CLAIMS_FILE);
        std::fs::write(&claims, b"{\"https://other.example\": {\"batches\": {").unwrap();
        let _ = swarm_grants(dir.path());
        assert!(!claims.exists());
        let aside: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.starts_with("swarm-storage-claims.json.corrupt-"))
            .collect();
        assert_eq!(aside.len(), 1, "{aside:?}");
        assert_eq!(
            std::fs::read(dir.path().join(&aside[0])).unwrap(),
            b"{\"https://other.example\": {\"batches\": {"
        );

        let dir = tempfile::tempdir().unwrap();
        let claims = dir.path().join(STORAGE_CLAIMS_FILE);
        std::fs::create_dir(&claims).unwrap();
        let batch = "1a".repeat(32);
        let mut grants = swarm_grants(dir.path());
        assert_eq!(*grants.view::<SwarmStore>(0).parked(), Parked::Unreadable);
        claimed(&mut grants, &batch);
        grants.write::<SwarmStore, _>(|s| s.revoke(SITE)).unwrap();
        assert!(claims.is_dir());
        assert!(grants.view::<SwarmStore>(0).entry(SITE).is_none());
        assert!(
            grants
                .view::<SwarmStore>(0)
                .storage_batch_origin(&batch)
                .is_none()
        );
        // Readable again: read before the next change.
        std::fs::remove_dir(&claims).unwrap();
        std::fs::write(&claims, b"{}").unwrap();
        claimed(&mut grants, &batch);
        grants.write::<SwarmStore, _>(|s| s.revoke(SITE)).unwrap();
        assert!(std::fs::read_to_string(&claims).unwrap().contains(&batch));
    }

    /// D2: the loop's write of the shared Swarm store and the swarm
    /// thread's each hold the store's lock from the copy they change to the
    /// change put in place, the file written between: a thread's write
    /// that comes while the loop's runs waits for it, and neither change
    /// is lost (a copy taken, the lock let go and the copy put back would
    /// drop the thread's).
    #[test]
    fn the_loop_and_the_thread_write_the_swarm_store_in_turn() {
        let dir = tempfile::tempdir().unwrap();
        let mut grants = Grants::new();
        grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        let handle = grants.swarm_handle();
        let path = grants.swarm_file().unwrap();
        let mut thread = None;
        grants
            .write::<SwarmStore, _>(|store| {
                // The lock is held while the change is made.
                assert!(handle.try_lock().is_err());
                let (handle, path) = (Arc::clone(&handle), path.clone());
                thread = Some(std::thread::spawn(move || {
                    write_swarm(&handle, &path, |store| {
                        store.connect("https://b.example", 2)
                    })
                    .unwrap()
                    .effect
                }));
                // The thread's write waits for this one.
                std::thread::sleep(std::time::Duration::from_millis(100));
                store.connect("https://a.example", 1)
            })
            .unwrap();
        assert_eq!(thread.unwrap().join().unwrap(), Effect::Widening);
        let file = SwarmStore::load(&std::fs::read(&path.path).unwrap()).unwrap();
        for store in [&*handle.lock().unwrap(), &file] {
            assert!(store.entry("https://a.example").is_some());
            assert!(store.entry("https://b.example").is_some());
        }
        // The thread's write holds the lock as it changes the store too.
        write_swarm(&handle, &path, |store| {
            assert!(handle.try_lock().is_err());
            store.revoke("https://a.example")
        })
        .unwrap();
        let file = SwarmStore::load(&std::fs::read(&path.path).unwrap()).unwrap();
        assert!(file.entry("https://a.example").is_none());
        assert!(
            grants
                .view::<SwarmStore>(0)
                .entry("https://a.example")
                .is_none()
        );
        // Not moved: no path for the thread, and the loop writes nothing.
        let mut unmoved = Grants::new();
        unmoved.configure(dir.path().to_path_buf(), Vec::new(), 0);
        assert!(unmoved.swarm_file().is_none());
    }

    /// D2 and D17: a narrowing whose write failed leaves the file behind
    /// memory, and the swarm thread's next write carries it, even one whose
    /// change leaves the store as it is (a detach's disconnect of a site
    /// the loop's revoke already took out of memory); the file is then
    /// current for both writers.
    #[test]
    fn the_thread_writes_a_file_the_loop_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let mut grants = Grants::new();
        grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        let handle = grants.swarm_handle();
        let file = grants.swarm_file().unwrap();
        let site = "https://a.example";
        grants
            .write::<SwarmStore, _>(|store| store.connect(site, 1))
            .unwrap();
        let on_disk = |file: &SwarmFile| {
            SwarmStore::load(&std::fs::read(&file.path).unwrap())
                .unwrap()
                .entry(site)
                .is_some()
        };
        // The revoke's rename fails: a directory stands where the file goes.
        let saved = std::fs::read(&file.path).unwrap();
        std::fs::remove_file(&file.path).unwrap();
        std::fs::create_dir(&file.path).unwrap();
        std::fs::write(file.path.join("in-the-way"), b"").unwrap();
        let failed = grants.write::<SwarmStore, _>(|store| store.revoke(site));
        assert!(matches!(failed, Err(WriteFailure::Io { applied: true })));
        std::fs::remove_dir_all(&file.path).unwrap();
        std::fs::write(&file.path, saved).unwrap();
        assert!(on_disk(&file), "the file is behind memory");
        assert!(handle.lock().unwrap().entry(site).is_none());
        // The thread's revoke changes nothing in memory, and writes the file.
        let written = write_swarm(&handle, &file, |store| store.revoke(site)).unwrap();
        assert_eq!(written.effect, Effect::Unchanged);
        assert!(!on_disk(&file));
        // Current again: an unchanged write writes nothing.
        std::fs::remove_file(&file.path).unwrap();
        write_swarm(&handle, &file, |store| store.revoke(site)).unwrap();
        assert!(!file.path.exists());
    }

    /// D17: the loop's connects are numbered as they are put in place, and
    /// the swarm thread reads the numbers through the file it writes; a
    /// connect whose write fails isn't in place and is numbered nowhere; a
    /// site's number goes with its entry, and a store loaded again keeps
    /// none.
    #[test]
    fn the_loops_connects_are_numbered_as_they_stand() {
        let dir = tempfile::tempdir().unwrap();
        let mut grants = Grants::new();
        grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        let file = grants.swarm_file().unwrap();
        let connects = &file.connects;
        let (a, b, c) = (
            "https://a.example",
            "https://b.example",
            "https://c.example",
        );
        assert_eq!(grants.swarm_connected(), 0);
        grants.connect_swarm(a, 1).unwrap();
        let since = grants.swarm_connected();
        assert!(connects.after(a, 0));
        assert!(!connects.after(a, since));
        grants.connect_swarm(b, 2).unwrap();
        assert!(connects.after(b, since));
        assert!(!connects.after(a, since));
        // The rename fails: a directory stands where the file goes.
        std::fs::remove_file(&file.path).unwrap();
        std::fs::create_dir(&file.path).unwrap();
        std::fs::write(file.path.join("in-the-way"), b"").unwrap();
        assert!(matches!(
            grants.connect_swarm(c, 3),
            Err(WriteFailure::Io { applied: false })
        ));
        assert!(grants.view::<SwarmStore>(0).entry(c).is_none());
        assert!(!connects.after(c, 0));
        connects.forget(a);
        assert!(!connects.after(a, 0));
        assert!(connects.after(b, since));
        assert_eq!(connects.len(), 1);
        std::fs::remove_dir_all(&file.path).unwrap();
        grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        assert_eq!(connects.len(), 0);
    }

    /// The sixteenth look: a user's change the loop reports is numbered
    /// after everything before it, and one that gives a grant or a rule is
    /// numbered the user's for that projection once it stands; a narrowing
    /// gives nothing, and the numbers go with the entry.
    #[test]
    fn a_users_gift_is_numbered_as_it_stands() {
        let dir = tempfile::tempdir().unwrap();
        let mut grants = Grants::new();
        grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        let file = grants.swarm_file().unwrap();
        let connects = &file.connects;
        let a = "https://a.example";
        let (messaging, rule) = ("messagingGrant", "autoApprove.messaging");
        grants.connect_swarm(a, 1).unwrap();
        let before = grants.swarm_connected();
        grants
            .write_swarm_numbered(a, messaging, None, |store| store.grant_messaging(a, 2))
            .unwrap();
        let given = grants.swarm_connected();
        assert!(given > before);
        assert!(connects.wrote_after(a, messaging, before));
        assert!(!connects.wrote_after(a, messaging, given));
        assert!(!connects.wrote_after(a, rule, before));
        // A narrowing is numbered and takes, the grant's rule with it.
        grants
            .write_swarm_numbered(a, messaging, Some(rule), |store| store.revoke_messaging(a))
            .unwrap();
        let revoked = grants.swarm_connected();
        assert!(revoked > given);
        assert!(!connects.wrote_after(a, messaging, given));
        assert!(connects.took_after(a, messaging, given));
        assert!(connects.took_after(a, rule, given));
        assert!(!connects.took_after(a, messaging, revoked));
        assert_eq!(connects.latest(), revoked);
        grants
            .write_swarm_numbered(a, rule, None, |store| {
                store.set_flag(a, fc_approval::stores::SwarmFlag::Messaging, true)
            })
            .unwrap();
        assert!(connects.wrote_after(a, rule, revoked));
        // The entry goes, and its numbers with it.
        connects.forget(a);
        assert!(!connects.wrote_after(a, rule, revoked));
    }

    /// Distinct sites connected, given a rule, and disconnected by the loop,
    /// one after another (the nineteenth look's nit): each disconnect leaves
    /// one number, the connection's, and nothing else of the site; a site
    /// connected again and disconnected again still holds one; the connect
    /// numbers go with the entries; a load of the store clears them all.
    #[test]
    fn a_loop_disconnect_leaves_one_number_per_site() {
        let dir = tempfile::tempdir().unwrap();
        let mut grants = Grants::new();
        grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        let file = grants.swarm_file().unwrap();
        let connects = file.connects.clone();
        let rule = "autoApprove.publish";
        let churn = |grants: &mut Grants, site: &str| {
            grants.connect_swarm(site, 1).unwrap();
            grants
                .write_swarm_numbered(site, rule, None, |store| {
                    store.set_flag(site, fc_approval::stores::SwarmFlag::Publish, true)
                })
                .unwrap();
            let forgets = connects.clone();
            grants
                .write_swarm_numbered(site, "connection", None, |store| {
                    let applied = store.revoke(site);
                    if applied.value {
                        forgets.forget(site);
                    }
                    applied
                })
                .unwrap();
        };
        let sites: Vec<String> = (0..200)
            .map(|n| format!("https://site-{n}.example"))
            .collect();
        for site in &sites {
            churn(&mut grants, site);
        }
        assert_eq!(
            connects.len(),
            0,
            "the connect numbers went with the entries"
        );
        assert_eq!(connects.edits_len(), sites.len(), "one number per site");
        for site in &sites {
            assert!(connects.took_after(site, "connection", 0));
            assert!(!connects.wrote_after(site, rule, 0));
        }
        churn(&mut grants, &sites[0]);
        assert_eq!(
            connects.edits_len(),
            sites.len(),
            "still one for a site churned again"
        );
        grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        assert_eq!(connects.edits_len(), 0, "a load clears them");
    }

    /// The files in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// A read the OS fails (no permission, another program's hold) says
    /// nothing about the file, which may be whole: at the hello, tried
    /// again for a moment, it is left as it is and its store is unread,
    /// granting nothing; the loop's writes and the swarm thread's are
    /// refused, nothing renamed or written; a reread while it fails changes
    /// nothing; once it reads, the store is the file's, and writes go on.
    #[test]
    fn a_permission_file_the_os_wont_read_is_left_as_it_is() {
        const OTHER: &str = "https://other.example";
        let dir = tempfile::tempdir().unwrap();
        let swarm = dir.path().join("swarm-permissions.json");
        let dapp = dir.path().join("dapp-permissions.json");
        let moved = vec![StoreKind::Dapp, StoreKind::Swarm];
        let mut grants = Grants::new();
        grants.configure(dir.path().to_path_buf(), moved.clone(), 0);
        grants
            .write::<SwarmStore, _>(|s| s.connect(SITE, 1))
            .unwrap();
        grants
            .write::<DappStore, _>(|s| s.connect(SITE, 0, 1, 1))
            .unwrap();
        let texts = [&swarm, &dapp].map(|path| std::fs::read(path).unwrap());
        let before = names(dir.path());
        let held = [&swarm, &dapp].map(|path| crate::unreadable::Unreadable::make(path));
        let [Some(swarm_held), Some(dapp_held)] = held else {
            return;
        };

        let mut grants = Grants::new();
        grants.configure(dir.path().to_path_buf(), moved, 0);
        for kind in [StoreKind::Swarm, StoreKind::Dapp] {
            assert!(grants.unread(kind), "{kind:?}");
        }
        assert!(grants.view::<SwarmStore>(0).entry(SITE).is_none());
        assert!(grants.view::<DappStore>(0).entry(SITE).is_none());
        let refused = |failure| matches!(failure, Err(WriteFailure::Io { applied: false }));
        assert!(refused(
            grants.write::<SwarmStore, _>(|s| s.connect(OTHER, 2))
        ));
        assert!(refused(
            grants.write::<DappStore, _>(|s| s.connect(OTHER, 0, 1, 2))
        ));
        let file = grants.swarm_file().unwrap();
        let handle = grants.swarm_handle();
        assert!(refused(write_swarm(&handle, &file, |s| s.connect(OTHER, 2))));
        assert!(!grants.reread::<SwarmStore>(0));
        assert!(!grants.reread::<DappStore>(0));
        assert!(grants.view::<SwarmStore>(0).entry(OTHER).is_none());

        drop((swarm_held, dapp_held));
        assert_eq!(names(dir.path()), before);
        for (path, text) in [&swarm, &dapp].into_iter().zip(&texts) {
            assert_eq!(&std::fs::read(path).unwrap(), text, "{path:?}");
        }
        assert!(grants.reread::<SwarmStore>(0));
        assert!(grants.reread::<DappStore>(0));
        assert!(!grants.reread::<DappStore>(0));
        for kind in [StoreKind::Swarm, StoreKind::Dapp] {
            assert!(!grants.unread(kind), "{kind:?}");
        }
        assert!(grants.view::<SwarmStore>(0).entry(SITE).is_some());
        assert!(grants.view::<DappStore>(0).entry(SITE).is_some());
        write_swarm(&handle, &file, |s| s.connect(OTHER, 2)).unwrap();
        grants
            .write::<DappStore, _>(|s| s.connect(OTHER, 0, 1, 2))
            .unwrap();
        let swarm_text = std::fs::read_to_string(&swarm).unwrap();
        assert!(swarm_text.contains(SITE) && swarm_text.contains(OTHER));
    }
}
