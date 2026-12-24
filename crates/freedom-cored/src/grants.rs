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
//! connect after it, which the detach leaves (D17); the ledger of the
//! user's changes, each numbered, against which a manifest decision's
//! enables are checked, and of the sites that take no widening change
//! while their journal or an identity change waits ([`SiteLedger`], D17);
//! and the sites whose feed grant a user's disconnect still owes a revoke
//! ([`OwedRevokes`], D17).

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use fc_approval::stores::{
    Applied, CapStore, ClaimsWrite, DappStore, Effect, MAX_FILE_BYTES, Parked, RadicleStore,
    Refused, STORAGE_CLAIMS_FILE, StoreKind, SwarmStore, Unreadable,
};

use crate::testhooks::GrantWrite;
use fc_store::file::{Read, read_file, set_aside, write_file};
use fc_store::fsx::{self, Done};

mod ledger;
mod owed;

pub use ledger::{Admit, Narrowing, SiteLedger, Unsettled};
#[cfg(test)]
pub use owed::OWED_REVOKES_DIR;
pub use owed::{MAX_OWED_A_TURN, OwedRevokes, Owing, Paid};

/// A store kept in one of the four files.
pub trait StoreFile: Clone + Default {
    const KIND: StoreKind;
    /// The most its file may hold, read.
    const READ_BOUND: usize = MAX_FILE_BYTES;
    /// The store as its file's bytes give it (`wall_s`: x402's caps expire
    /// on the wall clock as they load).
    fn from_bytes(bytes: &[u8], wall_s: u64) -> Result<Self, Unreadable>;
    fn file_text(&self) -> Result<String, Refused>;
    /// The file's text after a change that had `effect`: within the bound
    /// for every change but the Swarm store's narrowings, which keep room
    /// past it (design 0015, D17).
    fn file_text_after(&self, _effect: Effect) -> Result<String, Refused> {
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
    const READ_BOUND: usize = fc_approval::stores::MAX_HELD_SWARM_BYTES;
    fn from_bytes(bytes: &[u8], _wall_s: u64) -> Result<Self, Unreadable> {
        SwarmStore::load(bytes)
    }
    fn file_text(&self) -> Result<String, Refused> {
        self.text()
    }
    fn file_text_after(&self, effect: Effect) -> Result<String, Refused> {
        self.text_after(effect)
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
}

/// `swarm-storage-claims.json` as main's `loadStorageClaims` reads it:
/// missing, empty claims; a text that gives no object, moved aside as
/// `<name>.corrupt-<ms>`, byte for byte, and empty claims (or, where that
/// rename fails, the file left and unreadable); a file that can't be read
/// (an I/O error, not a regular file the user owns, past the bound), left
/// where it is and unreadable.
fn load_parked(dir: &Path) -> Parked {
    let path = dir.join(STORAGE_CLAIMS_FILE);
    let bytes = match read_file(&path, MAX_FILE_BYTES) {
        Read::Missing => return Parked::default(),
        Read::Bytes(bytes) => bytes,
        Read::Unreadable | Read::Failed(_) => {
            crate::log::warn(
                "the storage claims file can't be read: left in place, read as none",
                serde_json::json!({}),
            );
            return Parked::Unreadable;
        }
    };
    if let Ok(parked) = Parked::read(&bytes) {
        return parked;
    }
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
    /// A widening of an unsettled Swarm site (D17, [`SiteLedger`]): its
    /// manifest journal, or a change of its feed identity, waits. Refused,
    /// nothing changed, to try again once that ends.
    Unsettled(Unsettled),
    /// The Swarm store isn't known to be its file's (a load that couldn't
    /// read the file left it in place), and the file still can't be read:
    /// a write of the whole store would put a partial one over it (D17,
    /// Codex's fifth review of #704). Refused, nothing changed.
    Unread,
}

/// How a change of a site's Swarm grants reaches (D17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// It turns something on (an ACT share too): refused while the site is
    /// unsettled. The user's widening of a projection (one the loop
    /// reports) is numbered in the ledger as it stands (Codex's eighth
    /// review of #704).
    Widens(Option<fc_swarm_provider::stores::manifests::Projection>),
    /// It only takes access away, as it says: never refused, and numbered
    /// in the ledger as it stands.
    Narrows(Narrowing),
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

    /// Whether the store is what the file holds (D17): it loaded, there
    /// was none, or it has been written durably since; not a load that
    /// left a file it couldn't read in place, which may still grant what
    /// memory doesn't. A manifest's projections wait until it is.
    pub fn known(&self) -> bool {
        self.known.load(Ordering::SeqCst)
    }
}

/// `swarm-permissions.json` once the core writes it, for the swarm
/// thread's writes ([`write_swarm`], D2): its path, and whether it is
/// behind memory (a narrowing applied in memory whose write failed, and no
/// write since), which the event loop's writes and the swarm thread's share,
/// each reading and setting it under the Swarm store's lock; and the event
/// loop's connects, which a detach reads there too ([`LoopConnects`]).
#[derive(Debug, Clone)]
pub struct SwarmFile {
    pub path: PathBuf,
    behind: Arc<AtomicBool>,
    known: Arc<AtomicBool>,
    /// The store changed since it loaded (written, or a narrowing left in
    /// place): a read of the file again would undo that.
    touched: Arc<AtomicBool>,
    pub connects: LoopConnects,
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
/// user's change carries the ledger's number when it stood
/// ([`Grants::swarm_connected`]), each connect is numbered there too
/// ([`SiteLedger::note`]), and the detach leaves alone a site the loop
/// connected after it ([`LoopConnects::after`]).
///
/// A site's number goes with its entry, whichever writer removes it (the
/// loop's revoke, a projection's or a detach's disconnect on the swarm
/// thread), under the same lock: a number guards only a connection the
/// loop made that still stands, so they are no more than the store's
/// entries. Once the entry is gone, a detach that runs later finds nothing
/// of the loop's to leave.
#[derive(Debug, Clone, Default)]
pub struct LoopConnects(Arc<Mutex<HashMap<String, u64>>>);

impl LoopConnects {
    /// Whether the event loop connected site `key` after its connect
    /// numbered `since`. Read under the Swarm store's lock.
    pub fn after(&self, key: &str, since: u64) -> bool {
        self.lock().get(key).is_some_and(|number| *number > since)
    }

    /// Site `key`'s entry has gone: its number goes too. Under the Swarm
    /// store's lock.
    pub fn forget(&self, key: &str) {
        self.lock().remove(key);
    }

    /// How many numbers are kept.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Site `key`'s connect, numbered `number`, put in place. Set under the
    /// Swarm store's lock.
    fn connected(&self, key: &str, number: u64) {
        self.lock().insert(key.to_owned(), number);
    }

    /// A poisoned lock still holds whole numbers: each is set in one
    /// insertion.
    fn lock(&self) -> MutexGuard<'_, HashMap<String, u64>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
    /// The Swarm store is what its file holds, shared with the swarm
    /// thread ([`SwarmFile::known`]).
    swarm_known: Arc<AtomicBool>,
    /// The Swarm store changed since it loaded ([`SwarmFile`]).
    swarm_touched: Arc<AtomicBool>,
    /// A write of the loop's left the Swarm file behind since this was
    /// last taken ([`Grants::take_swarm_behind`]).
    swarm_left_behind: bool,
    /// Shared with the swarm thread ([`SwarmFile`]).
    swarm_connects: LoopConnects,
    /// Shared with the swarm thread ([`SwarmFile`]).
    swarm_ledger: SiteLedger,
    /// Shared with the swarm thread ([`SwarmFile`]).
    swarm_owed: OwedRevokes,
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
            known: Arc::clone(&self.swarm_known),
            touched: Arc::clone(&self.swarm_touched),
            connects: self.swarm_connects.clone(),
        })
    }

    /// Whether a write of the loop's left the Swarm file behind memory (a
    /// narrowing whose write failed, or landed unflushed) since this was
    /// last asked: the swarm thread, which writes it again, hears of it
    /// though no detach follows (D17, Codex's fourth review of #704).
    pub fn take_swarm_behind(&mut self) -> bool {
        std::mem::take(&mut self.swarm_left_behind)
    }

    /// The ledger's last number, which a user's change carries to its
    /// detach (D17, [`LoopConnects`]).
    pub fn swarm_connected(&self) -> u64 {
        self.swarm_ledger.seq()
    }

    /// The hello named `swarm_stores` in `store_moved`: the swarm thread
    /// writes the feed store, so it pays the debts a user's disconnect
    /// owes, which the loop records while it writes the Swarm grants,
    /// whoever writes the feed store (D17, [`OwedRevokes`]).
    pub fn configure_feed_owner(&mut self) {
        if let Some(root) = self.root.clone() {
            let records = self.moved(StoreKind::Swarm);
            self.swarm_owed.load(&root, records, true);
        }
    }

    /// The loop's numbered Swarm connects.
    #[cfg(test)]
    pub fn swarm_connects(&self) -> &LoopConnects {
        &self.swarm_connects
    }

    /// The sites a user's disconnect owes a feed-grant revoke (D17,
    /// [`OwedRevokes`]).
    #[cfg(test)]
    pub fn swarm_owed(&self) -> &OwedRevokes {
        &self.swarm_owed
    }

    /// What the swarm thread shares with the loop whether or not the Swarm
    /// grants have moved (D17): the ledger, and the owed revokes.
    pub fn swarm_shared(&self) -> (SiteLedger, OwedRevokes) {
        (self.swarm_ledger.clone(), self.swarm_owed.clone())
    }

    /// The shared Swarm store, locked. A poisoned lock still holds a whole
    /// store: every change is put in place in one assignment.
    fn swarm(&self) -> MutexGuard<'_, SwarmStore> {
        self.swarm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The hello's `grant_root` and `grant_moved`: each moved file's leftover
    /// temp files removed and the file loaded, renamed aside if it can't be
    /// read. Files that haven't moved are left as they are.
    pub fn configure(&mut self, root: PathBuf, moved: Vec<StoreKind>, wall_s: u64) {
        self.root = Some(root);
        self.moved = moved;
        if self.moved(StoreKind::Dapp) {
            self.dapp = self.load_moved::<DappStore>(wall_s);
        }
        if self.moved(StoreKind::Swarm) {
            let (mut store, known) = self.load_known::<SwarmStore>(wall_s);
            self.swarm_known.store(known, Ordering::SeqCst);
            self.swarm_touched.store(false, Ordering::SeqCst);
            if let Some(root) = self.root.as_ref() {
                if let Err(e) = fsx::remove_temps(root, STORAGE_CLAIMS_FILE) {
                    crate::log::warn(
                        "cannot remove the storage claims file's temp files",
                        serde_json::json!({ "kind": e.kind().to_string() }),
                    );
                }
                store.set_parked(load_parked(root));
            }
            let mut swarm = self.swarm();
            *swarm = store;
            // None of the loop's connects stands in a store just loaded.
            self.swarm_connects.lock().clear();
            drop(swarm);
            // The loop records the debts its disconnects owe (D17).
            if let Some(root) = self.root.clone() {
                self.swarm_owed.load(&root, true, false);
            }
        }
        if self.moved(StoreKind::Radicle) {
            self.radicle = self.load_moved::<RadicleStore>(wall_s);
        }
        if self.moved(StoreKind::X402) {
            self.x402 = self.load_moved::<CapStore>(wall_s);
        }
    }

    /// Whether the core writes `kind`'s file (it is in `grant_moved`).
    pub fn moved(&self, kind: StoreKind) -> bool {
        self.moved.contains(&kind)
    }

    fn path(&self, kind: StoreKind) -> Option<PathBuf> {
        self.root.as_ref().map(|root| root.join(kind.file_name()))
    }

    fn load_moved<S: StoreFile>(&self, wall_s: u64) -> S {
        self.load_known::<S>(wall_s).0
    }

    /// [`Grants::load_moved`], and whether the store is what the file holds:
    /// it loaded, there was none, or the file it can't use is renamed aside
    /// (not where that rename failed, the file left in place).
    fn load_known<S: StoreFile>(&self, wall_s: u64) -> (S, bool) {
        let (Some(root), Some(path)) = (self.root.as_ref(), self.path(S::KIND)) else {
            return (S::default(), true);
        };
        load_known_at(root, &path, wall_s)
    }

    /// The store as it stands: the core's own once moved, otherwise the
    /// file main last renamed into place, read now (missing or unreadable:
    /// empty, and left where it is).
    pub fn view<S: StoreFile>(&self, wall_s: u64) -> Cow<'_, S> {
        if self.moved(S::KIND) {
            return S::slot(self);
        }
        let Some(path) = self.path(S::KIND) else {
            return Cow::Owned(S::default());
        };
        let store = match read_file(&path, S::READ_BOUND) {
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
        self.write_change(change, false, || None, |_| {})
    }

    /// Site `key`'s connect in the Swarm store, which the event loop writes
    /// (a page's, or main's under `shell`): as [`Grants::write_swarm`], and
    /// once it is in place, numbered under the store's lock, so a user's
    /// change that came before it and whose detach the swarm thread hasn't
    /// run leaves it (D17, [`LoopConnects`]). A connect is a widening: one
    /// whose write fails isn't in place, and is numbered nowhere; one for a
    /// site whose manifest journal waits is refused.
    pub fn connect_swarm(
        &mut self,
        key: &str,
        now_ms: u64,
    ) -> Result<Written<fc_json::JsValue>, WriteFailure> {
        let connects = self.swarm_connects.clone();
        let ledger = self.swarm_ledger.clone();
        self.write_change(
            |store: &mut SwarmStore| store.connect(key, now_ms),
            false,
            || ledger.unsettled(key),
            |_| {
                let number = ledger.note(key, Narrowing::Entry, false);
                connects.connected(key, number);
            },
        )
    }

    /// A change of site `key`'s Swarm grants on the loop that `reach`es as
    /// it says (D17, [`SiteLedger`]): as [`Grants::write`], but a widening
    /// is refused ([`WriteFailure::Unsettled`]) while the site is
    /// unsettled, and a narrowing that stands in memory is numbered in the
    /// ledger (`detaches`: the loop reports it, so its detach follows), a
    /// disconnect's taking the site's connect number with its entry, each
    /// under the store's lock.
    pub fn write_swarm<T>(
        &mut self,
        key: &str,
        reach: Reach,
        detaches: bool,
        change: impl FnOnce(&mut SwarmStore) -> Applied<T>,
    ) -> Result<Written<T>, WriteFailure> {
        let ledger = self.swarm_ledger.clone();
        let connects = self.swarm_connects.clone();
        self.write_change(
            change,
            false,
            || match reach {
                Reach::Widens(_) => ledger.unsettled(key),
                Reach::Narrows(_) => None,
            },
            |effect| match (reach, effect) {
                (Reach::Narrows(narrowing), Effect::Narrowing) => {
                    ledger.note(key, narrowing, detaches);
                    if narrowing == Narrowing::All {
                        connects.forget(key);
                    }
                }
                (Reach::Widens(Some(projection)), Effect::Widening) => {
                    ledger.widen(key, projection);
                }
                _ => {}
            },
        )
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
        self.write_change(change, true, || None, |_| {})
    }

    /// The write itself; `refused`, asked under the store's lock first,
    /// refuses it ([`WriteFailure::Unsettled`]); `in_place` runs under the
    /// lock once the change stands in memory (written, one that changed
    /// nothing, or a narrowing whose write failed), with its effect.
    fn write_change<S: StoreFile, T>(
        &mut self,
        change: impl FnOnce(&mut S) -> Applied<T>,
        through: bool,
        refused: impl FnOnce() -> Option<Unsettled>,
        in_place: impl FnOnce(Effect),
    ) -> Result<Written<T>, WriteFailure> {
        if !self.moved(S::KIND) {
            return Err(WriteFailure::NotMoved);
        }
        let Some(path) = self.path(S::KIND) else {
            return Err(WriteFailure::NotMoved);
        };
        // The Swarm store's file state is shared with the swarm thread, and
        // read and set under the store's lock (D2).
        let shared = (S::KIND == StoreKind::Swarm).then(|| Arc::clone(&self.swarm_behind));
        let known = (S::KIND == StoreKind::Swarm).then(|| Arc::clone(&self.swarm_known));
        let touched = (S::KIND == StoreKind::Swarm).then(|| Arc::clone(&self.swarm_touched));
        let own = self.behind.contains(&S::KIND);
        // The copy, its file and the change put in place under one lock,
        // so another writer of the shared Swarm store waits (D2).
        let (result, file) = S::locked(self, |slot| {
            if let Some(unsettled) = refused() {
                return (Err(WriteFailure::Unsettled(unsettled)), File::Unchanged);
            }
            // A Swarm store not known to be the file's is read again first,
            // under this lock, and a change built on it refused while it
            // can't be: the whole store is written.
            if let (Some(known), Some(touched)) = (&known, &touched)
                && !known_now(slot, &path, known, touched)
            {
                return (Err(WriteFailure::Unread), File::Unchanged);
            }
            if let Some(dir) = path.parent() {
                S::refresh_claims(slot, dir);
            }
            let behind = shared
                .as_ref()
                .map_or(own, |behind| behind.load(Ordering::SeqCst));
            let mut effect = Effect::Unchanged;
            let (result, file) = write_slot(
                slot,
                &path,
                |next: &mut S| {
                    let applied = change(next);
                    effect = applied.effect;
                    applied
                },
                through && behind,
            );
            let file = if shared.is_some() {
                file.swarm(&result)
            } else {
                file
            };
            if let Some(behind) = &shared {
                file.mark(behind);
            }
            if let Some(touched) = &touched {
                file.touch(touched);
            }
            if let (Some(known), File::Current, Ok(written)) = (&known, &file, &result)
                && written.durable
            {
                known.store(true, Ordering::SeqCst);
            }
            if result.is_ok() || matches!(file, File::Behind) {
                in_place(effect);
            }
            (result, file)
        });
        if shared.is_some() && matches!(file, File::Behind) {
            self.swarm_left_behind = true;
        }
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
    /// The Swarm store's file after a write: one that landed but whose
    /// directory flush failed is still behind, so the swarm thread writes
    /// it again until a flush succeeds and the manifest store saves only
    /// then (D17): a narrowing a power loss could undo is never taken as
    /// written.
    fn swarm<T>(self, result: &Result<Written<T>, WriteFailure>) -> File {
        match (self, result) {
            (File::Current, Ok(written)) if !written.durable => File::Behind,
            (file, _) => file,
        }
    }

    /// The Swarm store changed since it loaded, if the write changed it.
    fn touch(&self, touched: &AtomicBool) {
        if !matches!(self, File::Unchanged) {
            touched.store(true, Ordering::SeqCst);
        }
    }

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
    let text = match next.file_text_after(applied.effect) {
        Ok(text) => text,
        Err(refused) => return (Err(WriteFailure::Bounds(refused)), File::Unchanged),
    };
    match write_file(path, text.as_bytes(), &GrantWrite(S::KIND.name())) {
        Ok(done) => {
            let done = flushed(done);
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
    // As the loop's writes: not over a file the store isn't known to hold.
    if !known_now(&mut *store, &file.path, &file.known, &file.touched) {
        return Err(WriteFailure::Unread);
    }
    if let Some(dir) = file.path.parent() {
        SwarmStore::refresh_claims(&mut store, dir);
    }
    let behind = file.behind.load(Ordering::SeqCst);
    let (result, written) = write_slot(&mut *store, &file.path, change, behind);
    let written = written.swarm(&result);
    written.mark(&file.behind);
    written.touch(&file.touched);
    if let (File::Current, Ok(done)) = (&written, &result)
        && done.durable
    {
        file.known.store(true, Ordering::SeqCst);
    }
    result
}

/// Whether the store in `slot` is what its file at `path` holds, read again
/// in place where it isn't known to be and nothing has changed it since
/// (a store changed since is what the file holds once it is written).
fn known_now<S: StoreFile>(
    slot: &mut S,
    path: &Path,
    known: &AtomicBool,
    touched: &AtomicBool,
) -> bool {
    if known.load(Ordering::SeqCst) || touched.load(Ordering::SeqCst) {
        return true;
    }
    let Some(root) = path.parent() else {
        return false;
    };
    let (loaded, now_known) = load_known_at::<S>(root, path, 0);
    if !now_known {
        return false;
    }
    *slot = loaded;
    if let Some(dir) = path.parent() {
        S::refresh_claims(slot, dir);
    }
    known.store(true, Ordering::SeqCst);
    true
}

/// A permission file's store at `path` under `root`, and whether it is
/// what the file holds: it loaded, there was none, or the file it can't use
/// is renamed aside (not where that rename failed, the file left in
/// place).
fn load_known_at<S: StoreFile>(root: &Path, path: &Path, wall_s: u64) -> (S, bool) {
    if let Err(e) = fsx::remove_temps(root, S::KIND.file_name()) {
        crate::log::warn(
            "cannot remove a permission file's temp files",
            serde_json::json!({ "store": S::KIND.name(), "kind": e.kind().to_string() }),
        );
    }
    let loaded = match read_file(path, S::READ_BOUND) {
        Read::Missing => return (S::default(), true),
        Read::Bytes(bytes) => S::from_bytes(&bytes, wall_s).ok(),
        Read::Unreadable | Read::Failed(_) => None,
    };
    if let Some(store) = loaded {
        return (store, true);
    }
    // Renamed aside once, and every site asks again (`file-unreadable`).
    let renamed = set_aside(root, S::KIND.file_name());
    crate::log::warn(
        "a permission file can't be read: renamed aside, the store starts empty",
        serde_json::json!({ "store": S::KIND.name(), "renamed": renamed.is_ok() }),
    );
    (S::default(), renamed.is_ok())
}

/// `swarm-permissions.json` read again while the Swarm store isn't known
/// to be the file's (a load that couldn't read the file left it in place)
/// and hasn't changed since (D17, Codex's fourth review of #704): the store
/// read in place, under its lock, so the swarm thread infers nothing from a
/// store that holds less than the file. Nothing is copied: a file still
/// unreadable is renamed aside, as at the start. Whether the store is the
/// file's now.
pub fn reload_swarm(handle: &Mutex<SwarmStore>, file: &SwarmFile) -> bool {
    let mut store = handle
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Changed since it loaded: its settlement's durable write makes it
    // known, and a read would undo the change.
    if file.touched.load(Ordering::SeqCst) && !file.known.load(Ordering::SeqCst) {
        return false;
    }
    known_now(&mut *store, &file.path, &file.known, &file.touched)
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
    if !file.behind.load(Ordering::SeqCst) {
        return Ok(());
    }
    let unchanged = |_: &mut SwarmStore| Applied {
        value: (),
        effect: Effect::Unchanged,
    };
    let (result, written) = write_slot(&mut *store, &file.path, unchanged, true);
    let written = written.swarm(&result);
    written.mark(&file.behind);
    written.touch(&file.touched);
    if let (File::Current, Ok(done)) = (&written, &result)
        && done.durable
    {
        file.known.store(true, Ordering::SeqCst);
    }
    match (result, written) {
        // Written, its flush failed: not settled.
        (Ok(_), File::Behind) => Err(WriteFailure::Io { applied: true }),
        (result, _) => result.map(drop),
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: every permission file write's directory flush fails.
    pub(crate) static FLUSH_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A permission file write's outcome (tests: as [`FLUSH_FAILS`] makes it).
fn flushed(done: Done) -> Done {
    #[cfg(test)]
    if FLUSH_FAILS.with(std::cell::Cell::get) {
        return Done::NotDurable;
    }
    done
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Codex's third review, durability: a Swarm write that lands but whose
    /// directory flush fails leaves the file behind, so the swarm thread's
    /// settlement writes it again, and fails, keeping the manifest store's
    /// saves waiting, until a flush succeeds.
    #[test]
    fn a_swarm_write_whose_flush_fails_is_written_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut grants = Grants::new();
        grants.configure(dir.path().to_owned(), vec![StoreKind::Swarm], 0);
        grants.connect_swarm("https://a.example", 1).unwrap();
        let file = grants.swarm_file().unwrap();
        let handle = grants.swarm_handle();
        FLUSH_FAILS.set(true);
        let written = grants
            .write_swarm(
                "https://a.example",
                Reach::Narrows(Narrowing::All),
                true,
                |s| s.revoke("https://a.example"),
            )
            .unwrap();
        assert!(!written.durable);
        assert!(file.behind(), "behind until flushed");
        assert!(settle_swarm(&handle, &file).is_err(), "still not flushed");
        assert!(file.behind());
        FLUSH_FAILS.set(false);
        settle_swarm(&handle, &file).unwrap();
        assert!(!file.behind());
    }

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
        // The ledger starts at 1: a debt read from disk is numbered 0.
        assert_eq!(grants.swarm_connected(), 1);
        grants.connect_swarm(a, 1).unwrap();
        let since = grants.swarm_connected();
        assert!(connects.after(a, 1));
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

    /// D17 (Codex's second review of #704, finding 7): a
    /// `swarm-permissions.json` of exactly 4 MiB, its publish rule on. The
    /// loop's rule off adds a byte, and is written now (it used to be
    /// refused, leaving the rule on); the next start reads the file it
    /// leaves. A widening at the bound is still refused, and changes
    /// nothing.
    #[test]
    fn a_rule_off_at_the_permission_files_bound_is_written() {
        use fc_approval::stores::SwarmFlag;
        let dir = tempfile::tempdir().unwrap();
        let file = |pad: usize| {
            format!(
                r#"{{"{SITE}":{{"origin":"{SITE}","autoApprove":{{"publish":true,"feeds":true,"signing":true,"messaging":true,"storage":true}},"pad":"{}"}}}}"#,
                "x".repeat(pad)
            )
        };
        let probe = SwarmStore::load(file(0).as_bytes())
            .unwrap()
            .text()
            .unwrap()
            .len();
        let text = SwarmStore::load(file(MAX_FILE_BYTES - probe).as_bytes())
            .unwrap()
            .text()
            .unwrap();
        assert_eq!(text.len(), MAX_FILE_BYTES);
        std::fs::write(dir.path().join("swarm-permissions.json"), &text).unwrap();
        let mut grants = swarm_grants(dir.path());
        let off = Reach::Narrows(Narrowing::Of(&[]));
        grants
            .write_swarm(SITE, off, true, |store| {
                store.set_flag(SITE, SwarmFlag::Publish, false)
            })
            .unwrap();
        let written = std::fs::read(dir.path().join("swarm-permissions.json")).unwrap();
        assert_eq!(written.len(), MAX_FILE_BYTES + 1);
        let again = swarm_grants(dir.path());
        let store = again.view::<SwarmStore>(0);
        assert!(
            !store.flag(SITE, SwarmFlag::Publish),
            "the next start reads it off"
        );
        assert!(store.flag(SITE, SwarmFlag::Signing));
        let refused = grants.write_swarm(SITE, Reach::Widens(None), false, |store| {
            store.grant_messaging(SITE, 1)
        });
        assert!(
            matches!(refused, Err(WriteFailure::Bounds(_))),
            "{refused:?}"
        );
        assert!(!grants.view::<SwarmStore>(0).has_messaging(SITE));
    }
}
