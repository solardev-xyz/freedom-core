//! The profile's secrets file on disk, and quick unlock over it (design
//! 0013, "The trait", "Forgetting an item" and "The re-wrap"; PRF-1c).
//!
//! - **The file** is `secrets.json` in the identity directory, beside the
//!   vault, in fc-keystore's text. It is read as 0001 reads the vault (judged
//!   on the open handle, never through a symlink, bounded), and replaced as
//!   0001 replaces it (a temp file of mode 0600, flushed, renamed, the
//!   directory flushed). The staged file must read back as exactly the file
//!   meant before it is renamed into place.
//! - **One writer at a time:** each change reads the file, applies one of
//!   fc-keystore's changes, and writes the result, under one lock. The
//!   vault worker's jobs (enroll, disable, a vault delete) and the drain
//!   share it. A file that doesn't read, or doesn't parse, is never
//!   written over: nothing it names is acted on.
//! - **A vault delete** ([`Secrets::delete_vault`]) with quick unlock's
//!   entry is one journaled operation over the vault and this file
//!   ([`crate::delete_journal`]): a crash leaves the vault, the entry and
//!   its key in use, or none of them and the key in `forget`. A file that
//!   can't be read, or a write that fails, refuses the delete with the vault
//!   intact. Every read of the file first finishes a delete whose journal
//!   committed.
//! - **Quick unlock** is the entry `quick-unlock`: the vault password,
//!   bound to the vault file's SHA-256 (`vault_fingerprint`), under the
//!   `UserPresence` key where the device offers it and `Unattended`
//!   otherwise. An entry bound to another digest is quick unlock off.
//! - **The re-wrap** ([`Secrets::stage`]): `vault.create` and `vault.import`
//!   with `quick_unlock: true`, and `vault.change_password` on a vault with
//!   quick unlock, write the new vault's credential, bound to the new
//!   vault's digest, before the vault commits: as `quick-unlock`, or as
//!   `quick-unlock.next` while `quick-unlock` still holds the credential of
//!   the vault being replaced. The vault's rename is the commit point. After
//!   it, one write leaves only `quick-unlock`, bound to the new vault
//!   ([`Staged::committed`]); a failure before it takes the new entry off
//!   again ([`Staged::rolled_back`]). The credential for a vault is
//!   whichever of the two names is bound to its digest, so at every point
//!   the vault on disk has its own (design 0013, "The re-wrap").
//! - **At start** ([`Secrets::startup`]), before `core.hello` is answered
//!   and before any job runs: temp files a killed write left are removed;
//!   each `pending` item moves into `forget`, since its `create` never
//!   committed; `forget` records of a backend this OS doesn't have are
//!   dropped, since their items aren't here; and each quick-unlock entry
//!   (either name) naming no vault (none there, or another vault's digest)
//!   is removed, its key moving into `forget` if nothing else is under it.
//!   One write, if anything changed. Nothing here asks the key store.
//! - **The drain** ([`Secrets::drain`]) asks the key store to forget each
//!   `forget` record, and drops the record once the answer is done (`ok`,
//!   or `not_found`, which the key store counts as done). It runs on its own
//!   thread, after the hello and after each write that moves an item into
//!   `forget`, and inline before a `create` that needs room. A failed
//!   `forget` keeps its record, for the next start or that `create`.
//!   Nothing retries on a timer.
//! - **No key store at runtime** (design 0013, T2): which backend this OS
//!   has is static ([`crate::keystore::native`]), but whether one answers
//!   is each call's answer. A call answered with a definitive `unavailable`
//!   ([`crate::keystore::definitive`]: `no_service`, `no_executor`,
//!   `unsupported`) for a policy the store offers is remembered for the
//!   rest of the start: from then on the key store offers nothing
//!   ([`Secrets::capabilities`]) and is asked nothing. Each secret takes its
//!   no-key-store path, the caller's to follow in the same request (RPC
//!   keys: `rpc-api-keys.json`; quick unlock: `key_store_unavailable`), and
//!   the drain makes no call, not even a pass already under way.
//!   - **From a `create`,** nothing is in the OS, so its `pending` item is
//!     dropped at once, with no `forget` record, in one more write.
//!   - **From an `open`** of a key an earlier start committed (the
//!     coordinator's call on PRF-7b's review, PRF-7c), nothing is deleted:
//!     its entries stay in the file for a start that has the key store
//!     again. RPC keys then answer what `rpc-api-keys.json` holds, and
//!     name the providers held only here as unavailable.
//!   - **From a `forget`,** the record stays, for the next start.
//!
//!   Every key-store call goes through one lock, `calls`, held until its
//!   answer is recorded: a call either ran before that, or sees the start
//!   remember it ([`Secrets::call`]). A `create` past its deadline
//!   (`timeout`) keeps the forget path above: its helper may have stored
//!   the item. The start's dropping of foreign records reads the store's
//!   own, static capabilities, never what the start remembers.
//! - **A dead key** (design 0013, "A dead key"): an `open` of a committed
//!   key answered `not_found` (its item gone: a profile copied to another
//!   machine, a keyring reset) or `invalidated` (DPAPI refuses the blob) is
//!   nothing the start remembers, and deletes nothing by itself. Each
//!   secret's own write replaces it: quick unlock's
//!   ([`Secrets::write_entry`]) when only its entries are under it, and a
//!   change to the entries outside quick unlock's
//!   ([`Secrets::change_entries`]) when only entries it may drop are. Each
//!   leaves another secret's entries under the dead key to that secret's
//!   own path: one key per policy means a new key can't keep them.
//!   [`Secrets::open_entries`] answers an entry that doesn't open under a
//!   key that did (`entry_refused`) beside the rest: one changed entry
//!   doesn't make its key dead.
//!
//!   In an app (design 0020, "A shared key that is gone") the RPC API keys
//!   and the nodes' keys go with it, whoever replaces it, once it is surely
//!   gone ([`Secrets::surely_gone`]). A credential never does.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

use fc_keystore::{
    Backend, Binding, Capabilities, EntryName, ItemId, KeyStore, KeyStoreError, Label,
    MAX_FILE_BYTES, MAX_SECRET_BYTES, OpenError, Policy, Put, Reason, Refused, Sealed, Secret,
    SecretsFile, UnavailableReason, WrapKey,
};
use fc_store::fsx::{self, Done};

use crate::gate::{Held, holding};
use crate::rng::OsRng;

pub mod bee;
pub mod nodes;

/// The secrets file inside the identity directory.
pub const SECRETS_FILE: &str = "secrets.json";
/// Quick unlock's entry.
pub const QUICK_UNLOCK: &str = "quick-unlock";
/// Where a re-wrap writes the next vault's credential while `quick-unlock`
/// still holds the credential of the vault it replaces (design 0013, "The
/// re-wrap").
pub const QUICK_UNLOCK_NEXT: &str = "quick-unlock.next";
/// The binding member that holds the vault file's SHA-256.
pub const FINGERPRINT: &str = "vault_fingerprint";

/// Why a secrets operation failed. Nothing committed changed, except where
/// a write's own commit is the one that failed after its rename (which
/// [`fsx::replace`] reports as done, not as an error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The file can't be read (a storage error's kind), or doesn't parse
    /// (`malformed`): it isn't written over.
    Unreadable(&'static str),
    /// A write failed before its rename: the file is as it was.
    Write(&'static str),
    /// A vault delete without quick unlock's entry: the vault's own unlink
    /// failed (a storage error's kind), and nothing changed.
    VaultStorage(&'static str),
    /// The key store refused or didn't answer.
    KeyStore(KeyStoreError),
    /// A `create` would name a fifth item, even after the `forget` list was
    /// tried again (0013, "The bounds").
    ForgetBacklog,
    /// No `quick-unlock` entry for this vault.
    NotEnabled,
    /// The vault's key is there, where it had to be gone (design 0019).
    KeyPresent,
    /// A password quick unlock can't hold: over fc-keystore's 1 KiB.
    TooLong,
    /// The entry doesn't open under its key (changed, or another key's).
    EntryRefused,
    /// The job was abandoned (cancelled, revoked, out of time) before its
    /// commit.
    Abandoned,
    Internal,
}

/// What the event loop knows of the file, for `quick_unlock.status`: kept
/// by every write, so the loop never reads storage.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct View {
    /// Each quick-unlock entry's policy, and the vault digest it is bound
    /// to: `quick-unlock`'s, then `quick-unlock.next`'s.
    pub quick_unlock: Vec<(Policy, String)>,
    /// The file didn't read or parse at its last read.
    pub unreadable: bool,
    /// The file holds `forget` records.
    pub records: bool,
}

/// What a job hands a change that has a commit point: whether it was
/// abandoned, and the claim of its commit (the vault's `JobControl`), asked
/// once, right before the one write that commits.
pub struct Gate<'a> {
    pub abandoned: &'a dyn Fn() -> bool,
    pub claim: &'a dyn Fn() -> bool,
}

/// See the module documentation.
pub struct Secrets {
    dir: PathBuf,
    /// Whether this is an app's (design 0020).
    app: bool,
    store: Arc<dyn KeyStore + Send + Sync>,
    /// What the store said it can do, asked once, so that no later thread,
    /// the event loop's least of all, waits for it.
    offered: Capabilities,
    /// Held across each read-change-write, never across a `forget`.
    file: Mutex<()>,
    view: Mutex<View>,
    /// Wakes the drain thread, once it runs.
    drain: Mutex<Option<SyncSender<()>>>,
    /// The definitive `unavailable` a `create` was answered this start, if
    /// one was (design 0013, T2): no key store for the rest of it.
    gone: OnceLock<UnavailableReason>,
    /// Held across each key-store call and, for a `create`, until `gone`
    /// records its answer ([`Secrets::call`]). Taken after the file's lock,
    /// never before it.
    calls: Mutex<()>,
}

/// Quick unlock's two names: `quick-unlock`, then `quick-unlock.next`.
fn names() -> Result<[EntryName; 2], Error> {
    match (
        EntryName::new(QUICK_UNLOCK),
        EntryName::new(QUICK_UNLOCK_NEXT),
    ) {
        (Some(main), Some(next)) => Ok([main, next]),
        _ => Err(Error::Internal),
    }
}

/// Every name whose entry is bound to a vault: quick unlock's, and an
/// app's nodes'. It goes when that vault does.
fn bound_names() -> Result<[EntryName; 4], Error> {
    let [main, next] = names()?;
    let [swarm, radicle] = nodes::names()?;
    Ok([main, next, swarm, radicle])
}

/// The quick-unlock entry bound to the vault file with digest
/// `fingerprint`: `quick-unlock` if it is, else `quick-unlock.next` if it
/// is.
fn credential(file: &SecretsFile, fingerprint: &str) -> Option<EntryName> {
    names().ok()?.into_iter().find(|name| {
        file.binding(name)
            .is_some_and(|binding| binding.get(FINGERPRINT) == Some(fingerprint))
    })
}

/// How a quick-unlock entry is written ([`Secrets::write_entry`]): its
/// name, binding and secret, the entries the write that puts it also takes
/// off, the policy whose key has to be gone, if one has, and the step names
/// of its `pending` write and of the write that puts it.
struct Writing<'a> {
    name: EntryName,
    binding: Binding,
    secret: &'a [u8],
    drop: Vec<EntryName>,
    lost: Option<Policy>,
    steps: [&'static str; 2],
}

pub(crate) fn io_kind(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => "permission",
        std::io::ErrorKind::StorageFull => "no_space",
        _ => "other",
    }
}

fn refused(refused: Refused) -> Error {
    match refused {
        Refused::ForgetBacklog => Error::ForgetBacklog,
        Refused::SecretSize => Error::TooLong,
        Refused::EntryRefused => Error::EntryRefused,
        _ => Error::Internal,
    }
}

/// Whether `error` is a dead key's: an `open` of a committed key answered
/// `not_found` (its item gone) or `invalidated` (it no longer opens), as
/// opposed to a key store that didn't answer this time.
pub fn dead_key(error: &Error) -> bool {
    matches!(
        error,
        Error::KeyStore(KeyStoreError::NotFound | KeyStoreError::Invalidated)
    )
}

/// `file` without each entry under `policy`'s key: once the last leaves,
/// the key's committed item moves into `forget` (dropped for DPAPI), and a
/// `pending` item stays.
fn without_entries_under(file: &SecretsFile, policy: Policy) -> Result<SecretsFile, Error> {
    without(file, &under(file, policy))
}

/// The names of the entries under `policy`'s key.
fn under(file: &SecretsFile, policy: Policy) -> Vec<EntryName> {
    file.entry_names()
        .filter(|name| file.entry_key(name) == Some(policy))
        .cloned()
        .collect()
}

impl Secrets {
    pub fn new(dir: PathBuf, store: Arc<dyn KeyStore + Send + Sync>) -> Arc<Secrets> {
        Secrets::over(dir, store, false)
    }

    /// An app's.
    pub fn of_app(dir: PathBuf, store: Arc<dyn KeyStore + Send + Sync>) -> Arc<Secrets> {
        Secrets::over(dir, store, true)
    }

    fn over(dir: PathBuf, store: Arc<dyn KeyStore + Send + Sync>, app: bool) -> Arc<Secrets> {
        Arc::new(Secrets {
            dir,
            app,
            offered: store.capabilities(),
            store,
            file: Mutex::new(()),
            view: Mutex::new(View::default()),
            drain: Mutex::new(None),
            gone: OnceLock::new(),
            calls: Mutex::new(()),
        })
    }

    /// What the device offers, as the key store says: nothing once a
    /// `create` this start was answered with a definitive `unavailable`
    /// ([`Secrets::unavailable`]).
    pub fn capabilities(&self) -> Capabilities {
        if self.gone.get().is_some() {
            return Capabilities::NONE;
        }
        self.offered
    }

    /// The definitive `unavailable` a `create` was answered this start, if
    /// one was: the key store is asked nothing more until the next start.
    pub fn unavailable(&self) -> Option<UnavailableReason> {
        self.gone.get().copied()
    }

    /// The error a call gets once the start remembers no key store.
    fn gone_error(&self) -> Option<Error> {
        self.unavailable()
            .map(|why| Error::KeyStore(KeyStoreError::Unavailable(why)))
    }

    /// One key-store call, unless the start remembers no key store. Under
    /// `calls`, which a `create` holds until its answer is recorded
    /// ([`Secrets::create_key`]): so a call either ran before a definitive
    /// `unavailable` was recorded, or sees it and makes none. Checking
    /// `gone` alone, before the call, would leave a gap: a drain's `forget`
    /// queued behind a `create` (main runs one helper at a time) would go
    /// out right after that `create`'s answer.
    ///
    /// A definitive `unavailable` it is answered for `policy` is remembered
    /// ([`Secrets::remember`]) before the lock is let go.
    fn call<T>(
        &self,
        policy: Policy,
        call: impl FnOnce(&dyn KeyStore) -> Result<T, KeyStoreError>,
    ) -> Result<T, Error> {
        let _ordered = self.calls.lock().map_err(|_| Error::Internal)?;
        if let Some(gone) = self.gone_error() {
            return Err(gone);
        }
        call(&*self.store).map_err(|error| {
            self.remember(policy, &error);
            Error::KeyStore(error)
        })
    }

    /// Remembers a definitive `unavailable` (design 0013, T2) answered to a
    /// call under `policy`, for the rest of the start, when the store
    /// offers that policy. A policy it doesn't offer is refused before any
    /// request (`unsupported`), which says nothing of the key store; and
    /// only the first reason is kept. With `calls` held.
    fn remember(&self, policy: Policy, error: &KeyStoreError) {
        if let Some(why) = crate::keystore::definitive(error)
            && self.offered.offers(policy)
            && self.gone.set(why).is_ok()
        {
            crate::log::warn(
                "no key store answers; each secret stays where it is until the next start",
                serde_json::json!({ "reason": why.reason() }),
            );
        }
    }

    /// The key store's `open`, unless the start remembers it gone. Nothing
    /// is deleted when it fails, a definitive `unavailable` included.
    fn open_key(&self, sealed: &Sealed, reason: Option<Reason>) -> Result<WrapKey, Error> {
        self.call(sealed.policy(), |store| store.open(sealed, reason))
    }

    /// The key store's `create` of `item`, `pending`'s pending item under
    /// `policy` (written already), checked to be the key asked for. A
    /// definitive `unavailable` (design 0013, T2) drops that `pending` item
    /// at once, with no `forget` record, and is remembered for the rest of
    /// the start; the caller then takes the secret's no-key-store path. So
    /// does an id the OS has an item under already (`duplicate`): that item
    /// isn't this `create`'s, and a `forget` would remove it. Any
    /// other failure leaves the `pending` item for the next start's settle.
    /// With the file's lock held. The call and the recording of its answer
    /// are one step under `calls` ([`Secrets::call`]).
    fn create_key(
        &self,
        pending: &SecretsFile,
        (policy, backend): (Policy, Backend),
        item: ItemId,
        step: &str,
    ) -> Result<(WrapKey, Sealed), Error> {
        let error = {
            let _ordered = self.calls.lock().map_err(|_| Error::Internal)?;
            if let Some(gone) = self.gone_error() {
                return Err(gone);
            }
            let error = match self.store.create(policy, &Label::new(item)) {
                Ok((key, sealed)) => {
                    if sealed.item() != item
                        || sealed.policy() != policy
                        || sealed.backend() != backend
                    {
                        return Err(Error::Internal);
                    }
                    return Ok((key, sealed));
                }
                Err(error) => error,
            };
            self.remember(policy, &error);
            error
        };
        if crate::keystore::made_nothing(&error) {
            let next = pending.drop_pending(policy, item);
            if next != *pending
                && let Err(dropped) = self.write(&next, &format!("{step}-dropped"), &|| true)
            {
                // The next start's settle moves it into `forget` instead.
                crate::log::warn(
                    "could not drop a pending key-store item no create made",
                    serde_json::json!({ "error": format!("{dropped:?}") }),
                );
            }
        }
        Err(Error::KeyStore(error))
    }

    /// The file as last read or written.
    pub fn view(&self) -> View {
        self.view
            .lock()
            .map(|view| view.clone())
            .unwrap_or_default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, ()>, Error> {
        self.file.lock().map_err(|_| Error::Internal)
    }

    fn set_view(&self, view: View) {
        if let Ok(mut current) = self.view.lock() {
            *current = view;
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(SECRETS_FILE)
    }

    /// The file as it stands: empty if there is none. A vault delete whose
    /// journal committed is finished first ([`crate::delete_journal`]):
    /// while it can't be, the file is neither read nor written.
    ///
    /// So is a vault write whose metadata journal committed
    /// ([`crate::vault_meta_journal`]): when it finishes one made with
    /// `quick_unlock`, the start rule runs for the vault it installed, so
    /// only that vault's credential stays (design 0013, "The vault and its
    /// metadata, one write", step 6). A finish here has neither the password
    /// nor the key, so a credential staged as `quick-unlock.next` stays
    /// under that name.
    fn load(&self) -> Result<SecretsFile, Error> {
        self.read_settled(self.settle_journals().map_err(|e| io_kind(&e)))
    }

    /// Both vault journals, the delete's first: while it can't finish, the
    /// metadata journal isn't touched (design 0013, "The delete's journal
    /// stays separate").
    fn settle_journals(&self) -> std::io::Result<crate::vault_meta_journal::Settled> {
        if crate::delete_journal::settle(&self.dir)? == crate::delete_journal::Settled::Finished {
            // The delete moved its key into `forget`: the drain forgets it
            // now, not at the next start (its wake may have found the
            // journal pending).
            self.poke();
        }
        crate::vault_meta_journal::settle(&self.dir)
    }

    /// [`Secrets::load`] after the journals settled (`Err`: one stays, with
    /// its storage error's kind).
    fn read_settled(
        &self,
        settled: Result<crate::vault_meta_journal::Settled, &'static str>,
    ) -> Result<SecretsFile, Error> {
        let loaded = settled.map_err(Error::Unreadable).and_then(|settled| {
            let file = read(&self.path())?;
            Ok(match settled {
                crate::vault_meta_journal::Settled::Finished {
                    quick_unlock: true,
                    vault,
                } => self.keep_only(file, Some(&vault)),
                _ => file,
            })
        });
        match &loaded {
            // A read that failed while a journal was pending says so until
            // the next read: the view follows the file as last read.
            Ok(file) => self.set_view(view_of(file)),
            Err(_) => self.set_view(View {
                unreadable: true,
                ..View::default()
            }),
        }
        loaded
    }

    /// The start rule for one vault, or none, while the engine runs: a
    /// phone's `vault.refresh`, once it knows what is on the disk (design
    /// 0019). A file that doesn't read stays as it is.
    pub fn refresh(&self, vault: Option<&str>) {
        if let Ok(_held) = self.lock()
            && let Ok(file) = self.load()
        {
            self.keep_only(file, vault);
        }
    }

    /// The start rule for one vault: each entry bound to another vault's
    /// digest leaves, in one write. A failed write is logged, and
    /// the file as it was is kept: the next start removes them.
    fn keep_only(&self, file: SecretsFile, vault: Option<&str>) -> SecretsFile {
        let Ok(names) = bound_names() else {
            return file;
        };
        let mut next = file.clone();
        for name in names {
            if next
                .binding(&name)
                .is_some_and(|binding| binding.get(FINGERPRINT) != vault)
                && let Ok(without) = next.remove(&name)
            {
                next = without;
            }
        }
        if next == file {
            return file;
        }
        match self.write(&next, "journal-finish", &|| true) {
            Ok(()) => {
                if !next.forget_list().is_empty() {
                    self.poke();
                }
                next
            }
            Err(error) => {
                crate::log::warn(
                    "could not remove the replaced vault's entries; the next start does",
                    serde_json::json!({ "error": format!("{error:?}") }),
                );
                file
            }
        }
    }

    /// Recovery under the file's lock ([`crate::vault_meta_journal::recover`]):
    /// a vault delete's journal, then a vault write's, finished, and the
    /// replaced vault's entry removed. `Err`: a journal stays. A secrets file
    /// that doesn't read once both are done isn't this call's failure: the
    /// file's own operations answer it.
    pub fn recover(&self) -> std::io::Result<()> {
        let _held = self
            .lock()
            .map_err(|_| std::io::Error::other("the secrets file's lock"))?;
        match self.settle_journals() {
            Ok(settled) => {
                let _ = self.read_settled(Ok(settled));
                Ok(())
            }
            Err(e) => {
                let _ = self.read_settled(Err(io_kind(&e)));
                Err(e)
            }
        }
    }

    /// Writes `next` durably, if `commit` allows its rename, and keeps the
    /// view. `step` names the crash hooks before and after it.
    fn write(
        &self,
        next: &SecretsFile,
        step: &str,
        commit: &dyn Fn() -> bool,
    ) -> Result<(), Error> {
        self.write_done(next, step, commit).map(|_| ())
    }

    /// The write that names a `pending` item, before its `create`. Unless it
    /// is durable, no item is made: after a power cut nothing would name it.
    /// The record itself stays, for the next `create` or start to settle.
    fn write_pending(&self, pending: &SecretsFile, step: &str) -> Result<(), Error> {
        match self.write_done(pending, step, &|| true)? {
            Done::Durable => Ok(()),
            Done::NotDurable => Err(Error::Write("other")),
        }
    }

    /// [`Secrets::write`], saying whether the change is durable: `NotDurable`
    /// when the directory flush after its rename failed (in place, logged).
    fn write_done(
        &self,
        next: &SecretsFile,
        step: &str,
        commit: &dyn Fn() -> bool,
    ) -> Result<Done, Error> {
        crate::testhooks::secrets_step(&format!("before-{step}"));
        if crate::testhooks::secrets_fails(step) {
            // As if the OS had failed the write before its rename.
            return Err(Error::Write("other"));
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| Error::Write(io_kind(&e)))?;
        let text = next.text();
        let written = fsx::replace(
            &self.path(),
            text.as_bytes(),
            |staged| {
                let bytes = fsx::read_at_most(staged, MAX_FILE_BYTES as u64)
                    .map_err(|e| e.to_string())?
                    .ok_or("the staged secrets file grew")?;
                match SecretsFile::parse(&bytes) {
                    Ok(read) if read == *next => Ok(()),
                    _ => Err("the staged secrets file doesn't read back".into()),
                }
            },
            commit,
            &crate::testhooks::SecretsWrite(step),
        );
        match written {
            Ok(done) => {
                if done == Done::NotDurable {
                    crate::log::warn(
                        "the secrets file's directory flush failed",
                        serde_json::json!({}),
                    );
                }
                self.set_view(view_of(next));
                crate::testhooks::secrets_step(&format!("after-{step}"));
                Ok(done)
            }
            Err(fsx::WriteError::Abandoned) => Err(Error::Abandoned),
            Err(fsx::WriteError::Io(e)) => Err(Error::Write(io_kind(&e))),
            Err(fsx::WriteError::Check(reason)) => {
                crate::log::error(
                    "the staged secrets file failed its check",
                    serde_json::json!({ "reason": reason }),
                );
                Err(Error::Internal)
            }
        }
    }

    /// At start, before `core.hello` is answered and before any job runs
    /// (see the module documentation). `vault` is the vault file's digest as
    /// the startup snapshot read it: the entry naming no vault is removed
    /// only on a definite answer.
    ///
    /// While a metadata journal's recovery can't finish, the snapshot can't
    /// read the vault, so `vault` is no answer and the entry bound to the
    /// journal's vault stays (design 0013, "Recovery").
    pub fn startup(&self, vault: Result<Option<&str>, ()>) {
        let Ok(_held) = self.lock() else {
            return;
        };
        match fsx::remove_temps(&self.dir, SECRETS_FILE) {
            Ok(0) => {}
            Ok(count) => crate::log::info(
                "removed temp files a killed secrets write left",
                serde_json::json!({ "count": count }),
            ),
            Err(e) => crate::log::warn(
                "could not remove temp files a killed secrets write left",
                serde_json::json!({ "error": e.kind().to_string() }),
            ),
        }
        let file = match self.load() {
            Ok(file) => file,
            Err(error) => {
                crate::log::error(
                    "the secrets file can't be read; nothing it names is touched",
                    serde_json::json!({ "error": format!("{error:?}") }),
                );
                return;
            }
        };
        let mut next = file.settle();
        // With no key store at all, nothing says which records are foreign:
        // each stays for a start that has one.
        if let Some(native) = self.offered.backend {
            next = next.drop_foreign(Some(native));
        }
        // Either of quick unlock's names: a re-wrap killed before its vault's
        // rename leaves the new vault's entry naming no vault, and one killed
        // after it the old vault's (design 0013, "The re-wrap").
        if let Ok(fingerprint) = vault
            && let Ok(names) = bound_names()
        {
            for name in names {
                if next
                    .binding(&name)
                    .is_some_and(|binding| binding.get(FINGERPRINT) != fingerprint)
                    && let Ok(without) = next.remove(&name)
                {
                    crate::log::info(
                        "removed an entry that names no vault",
                        serde_json::json!({ "entry": name.as_str() }),
                    );
                    next = without;
                }
            }
        }
        if next == file {
            self.set_view(view_of(&file));
            return;
        }
        if let Err(error) = self.write(&next, "startup", &|| true) {
            crate::log::error(
                "could not settle the secrets file",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
            self.set_view(view_of(&file));
        }
    }

    /// Starts the drain's thread, and drains once if the file holds
    /// records. After `core.hello`'s reply: main runs `shell.keystore` from
    /// then on. The drain writes the secrets file, so the thread keeps `gate`
    /// until it ends.
    pub fn start_drain(self: &Arc<Self>, gate: Held) -> std::io::Result<()> {
        if self.drain.lock().is_ok_and(|drain| drain.is_some()) {
            self.poke();
            return Ok(());
        }
        let (wake, woken) = mpsc::sync_channel::<()>(1);
        let secrets: Weak<Secrets> = Arc::downgrade(self);
        std::thread::Builder::new()
            .name("secrets".into())
            .spawn(holding(gate, move || {
                while woken.recv().is_ok() {
                    let Some(secrets) = secrets.upgrade() else {
                        return;
                    };
                    secrets.drain();
                }
            }))?;
        if let Ok(mut drain) = self.drain.lock() {
            *drain = Some(wake);
        }
        if self.view().records {
            self.poke();
        }
        Ok(())
    }

    /// Wakes the drain, if it runs. A wake already waiting covers this one.
    fn poke(&self) {
        if let Ok(drain) = self.drain.lock()
            && let Some(wake) = drain.as_ref()
        {
            let _ = wake.try_send(());
        }
    }

    /// One pass over the `forget` list: each record forgotten through the
    /// key store, without the file's lock, and dropped under it once done.
    /// None where there is no key store, or once the start remembers none,
    /// and a pass under way stops at its next record ([`Secrets::call`]):
    /// the records stay for a start that has one.
    pub fn drain(&self) {
        if self.offered.backend.is_none() || self.gone.get().is_some() {
            return;
        }
        let records = match self.lock().and_then(|_held| self.load()) {
            Ok(file) => file.forget_list(),
            Err(_) => return,
        };
        for sealed in records {
            match self.call(sealed.policy(), |store| store.forget(&sealed)) {
                Ok(()) => {
                    let dropped = self.lock().and_then(|_held| {
                        let file = self.load()?;
                        let next = file.forgotten(sealed.item());
                        if next == file {
                            return Ok(());
                        }
                        self.write(&next, "forgotten", &|| true)
                    });
                    if let Err(error) = dropped {
                        crate::log::warn(
                            "could not drop a forgotten key-store record",
                            serde_json::json!({ "error": format!("{error:?}") }),
                        );
                    }
                }
                // No key store this start: the rest stay too, unasked.
                Err(_) if self.gone.get().is_some() => return,
                Err(error) => crate::log::warn(
                    "a key-store forget failed; its record stays",
                    serde_json::json!({ "error": match error {
                        Error::KeyStore(error) => error.code(),
                        _ => "internal",
                    } }),
                ),
            }
        }
    }

    /// [`Secrets::drain`] with the file's lock held, before a `create` that
    /// needs room: `file` is the file as it stands, and the result is the
    /// file as it then stands.
    fn drain_held(&self, mut file: SecretsFile) -> Result<SecretsFile, Error> {
        for sealed in file.forget_list() {
            if self
                .call(sealed.policy(), |store| store.forget(&sealed))
                .is_ok()
            {
                let next = file.forgotten(sealed.item());
                self.write(&next, "forgotten", &|| true)?;
                file = next;
            }
        }
        Ok(file)
    }

    /// The policy quick unlock's entries go under, and the backend its keys
    /// are made in: the one `asked` for, or `UserPresence` where the device
    /// offers it, `Unattended` otherwise.
    fn policy(&self, asked: Option<Policy>) -> Result<(Policy, Backend), Error> {
        if let Some(gone) = self.gone_error() {
            return Err(gone);
        }
        let caps = self.offered;
        let policy = asked
            .into_iter()
            .chain([Policy::UserPresence, Policy::Unattended])
            .find(|policy| caps.offers(*policy) && asked.is_none_or(|asked| asked == *policy))
            .ok_or_else(|| Error::KeyStore(crate::keystore::unavailable("unsupported")))?;
        Ok((policy, caps.backend.ok_or(Error::Internal)?))
    }

    /// Writes a quick-unlock entry under `policy`'s key, with the file's
    /// lock held. `file` is the file as it stands.
    ///
    /// - Under the policy's committed key, if it opens: one write, the
    ///   entry put (replaced) under it.
    /// - Otherwise a new key: the `pending` write, `create`, then the commit
    ///   that makes the key the policy's and writes the entry under it. A
    ///   committed key whose item is gone (`not_found`, `invalidated`) is
    ///   replaced so: the quick-unlock entries under it, which can't be
    ///   re-wrapped, leave in the `pending` write, which moves the key into
    ///   `forget`.
    /// - The first write takes off an entry of the same name under the
    ///   other policy's key; the write that puts the entry also takes off
    ///   `writing.drop`, after the put, so that a key it shares stays.
    ///
    /// Only the last write is claimed through `gate`. The result is the
    /// file as written, with the key the entry is under.
    fn write_entry(
        &self,
        mut file: SecretsFile,
        writing: &Writing<'_>,
        (policy, backend): (Policy, Backend),
        gate: &Gate<'_>,
    ) -> Result<(SecretsFile, WrapKey), Error> {
        let [main, next_name] = names()?;
        let put = || Put {
            name: writing.name.clone(),
            binding: writing.binding.clone(),
            secret: writing.secret,
        };
        // What the first write takes off: an entry of the same name under
        // the other policy's key, which `put` can't replace; once the key
        // is known dead, every quick-unlock entry under it too, and in an
        // app what goes with it.
        let base = |file: &SecretsFile, dead: bool| -> Result<SecretsFile, Error> {
            let mut out = file.clone();
            for name in [&main, &next_name] {
                let Some(key) = out.entry_key(name) else {
                    continue;
                };
                if (*name == writing.name && key != policy) || (dead && key == policy) {
                    out = out.remove(name).map_err(refused)?;
                }
            }
            if dead {
                for name in under(&out, policy) {
                    if self.goes_with_a_key(&name, None) {
                        out = out.remove(&name).map_err(refused)?;
                    }
                }
            }
            Ok(out)
        };
        // `writing.drop` leaves in the write that puts the entry, after it,
        // so that a key it shares stays.
        let finish = |file: SecretsFile| -> Result<SecretsFile, Error> {
            let mut out = file;
            for name in &writing.drop {
                if out.entry_key(name).is_some() {
                    out = out.remove(name).map_err(refused)?;
                }
            }
            Ok(out)
        };
        let mut dead = false;
        let mut start = base(&file, dead)?;
        if let Some(sealed) = start.key(policy) {
            match self.open_key(&sealed, Some(Reason::QuickUnlock)) {
                Ok(_) if writing.lost == Some(policy) => return Err(Error::KeyPresent),
                Ok(key) => {
                    let next = finish(
                        start
                            .put(policy, &key, put(), &mut OsRng)
                            .map_err(refused)?,
                    )?;
                    if (gate.abandoned)() {
                        return Err(Error::Abandoned);
                    }
                    self.write(&next, writing.steps[1], gate.claim)?;
                    if !next.forget_list().is_empty() {
                        self.poke();
                    }
                    return Ok((next, key));
                }
                Err(Error::KeyStore(
                    error @ (KeyStoreError::NotFound | KeyStoreError::Invalidated),
                )) => {
                    if under(&start, policy)
                        .iter()
                        .any(|name| self.goes_with_a_key(name, None))
                    {
                        file = self.surely_gone(file, &sealed, error, gate.abandoned)?;
                    }
                    dead = true;
                    start = base(&file, dead)?;
                    // Other secrets still under the dead key can't be
                    // re-wrapped; quick unlock doesn't take them down.
                    if start.key(policy).is_some() {
                        return Err(Error::KeyStore(error));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        let item = ItemId::random(&mut OsRng).map_err(|_| Error::Internal)?;
        let pending = match start.begin_create(policy, backend, item) {
            Ok(pending) => pending,
            Err(Refused::ForgetBacklog) => {
                // The `forget` list is tried again first (0013, "The
                // bounds").
                let drained = self.drain_held(file)?;
                base(&drained, dead)?
                    .begin_create(policy, backend, item)
                    .map_err(refused)?
            }
            Err(other) => return Err(refused(other)),
        };
        if (gate.abandoned)() {
            return Err(Error::Abandoned);
        }
        self.write_pending(&pending, writing.steps[0])?;
        if !pending.forget_list().is_empty() {
            self.poke();
        }
        let (key, sealed) = self.create_key(&pending, (policy, backend), item, writing.steps[0])?;
        let next = finish(
            pending
                .commit(&sealed, &key, None, Some(put()), &mut OsRng)
                .map_err(refused)?,
        )?;
        self.write(&next, writing.steps[1], gate.claim)?;
        if !next.forget_list().is_empty() {
            self.poke();
        }
        Ok((next, key))
    }

    /// `quick_unlock.enroll`: writes `password` as the `quick-unlock`
    /// entry, bound to `fingerprint`, once the caller has checked it against
    /// the vault with that digest ([`Secrets::write_entry`]: under the
    /// policy's key if it opens, a new key otherwise). A `quick-unlock.next`
    /// leaves in the write that puts the entry: it is this vault's
    /// credential, which the entry replaces, or names no vault. Only the
    /// last write is the commit, claimed through `gate`.
    pub fn enroll(&self, password: &[u8], fingerprint: &str, gate: &Gate<'_>) -> Result<(), Error> {
        if !(1..=MAX_SECRET_BYTES).contains(&password.len()) {
            return Err(Error::TooLong);
        }
        let policy = self.policy(None)?;
        let [main, next] = names()?;
        let binding = Binding::new([(FINGERPRINT, fingerprint)]).ok_or(Error::Internal)?;
        let _held = self.lock()?;
        let file = self.load()?;
        self.write_entry(
            file,
            &Writing {
                name: main,
                binding,
                secret: password,
                drop: vec![next],
                lost: None,
                steps: ["pending", "commit"],
            },
            policy,
            gate,
        )?;
        Ok(())
    }

    /// A re-wrap's first half (design 0013, "The re-wrap"): the new vault's
    /// credential, `password` bound to `after` (the digest of the vault file
    /// about to be written), written before that vault commits. `before` is
    /// the digest of the vault file it replaces, if there is one.
    ///
    /// - **Where:** as `quick-unlock`, unless `quick-unlock` holds the
    ///   credential for `before`; then as `quick-unlock.next`, so the vault
    ///   on disk keeps its own until the new one's rename. The other name, if
    ///   it isn't that credential, names no vault, and leaves in the write
    ///   that puts the new entry.
    /// - **How:** as enroll writes ([`Secrets::write_entry`]), with the step
    ///   names `stage-pending` and `stage`. None of these writes is the
    ///   commit: the vault's rename is, so each is refused once the job is
    ///   `abandoned`.
    /// - **When:** `required` (create and import with `quick_unlock: true`)
    ///   always; otherwise (a password change) only when there is a
    ///   credential for `before`: `Ok(None)` then means the vault is written
    ///   alone, and the file is unchanged.
    /// - **Under** the policy `asked` for (a phone's app names it, design
    ///   0019), or else the one enroll takes. A phone writes a vault again
    ///   only when its key is gone, so one that opens after all is
    ///   [`Error::KeyPresent`].
    ///
    /// The result holds the file's lock until [`Staged::committed`] or
    /// [`Staged::rolled_back`]. A file that doesn't read, a key-store
    /// refusal, or a write that fails refuses the operation before its
    /// vault is written; a `pending` item it leaves is settled at the next
    /// start, as enroll's.
    pub fn stage<'a>(
        &'a self,
        password: &[u8],
        before: Option<&str>,
        after: &str,
        required: bool,
        asked: Option<Policy>,
        abandoned: &dyn Fn() -> bool,
    ) -> Result<Option<Staged<'a>>, Error> {
        let [main, next] = names()?;
        let held = self.lock()?;
        let file = self.load()?;
        let current = before.and_then(|digest| credential(&file, digest));
        if !required && current.is_none() {
            return Ok(None);
        }
        if !(1..=MAX_SECRET_BYTES).contains(&password.len()) {
            return Err(Error::TooLong);
        }
        let policy = self.policy(asked)?;
        if before == Some(after) {
            // A vault written again has a fresh salt and nonce: never the
            // digest it replaces.
            return Err(Error::Internal);
        }
        let name = if current.as_ref() == Some(&main) {
            next.clone()
        } else {
            main.clone()
        };
        let drop = [main, next]
            .into_iter()
            .filter(|other| *other != name && Some(other) != current.as_ref())
            .collect();
        let binding = Binding::new([(FINGERPRINT, after)]).ok_or(Error::Internal)?;
        let lost = asked
            .and(current.as_ref())
            .and_then(|name| file.entry_key(name));
        let not_abandoned = || !abandoned();
        let (file, key) = self.write_entry(
            file,
            &Writing {
                name: name.clone(),
                binding: binding.clone(),
                secret: password,
                drop,
                lost,
                steps: ["stage-pending", "stage"],
            },
            policy,
            &Gate {
                abandoned,
                claim: &not_abandoned,
            },
        )?;
        Ok(Some(Staged {
            secrets: self,
            _held: held,
            file,
            name,
            binding,
            key,
            policy: policy.0,
        }))
    }

    /// The password quick unlock holds for the vault with digest
    /// `fingerprint` (in whichever of its two names is bound to it), opened
    /// under its key with `reason`. Nothing is changed or deleted on a
    /// failure.
    pub fn password(&self, fingerprint: &str, reason: Reason) -> Result<Secret, Error> {
        let file = {
            let _held = self.lock()?;
            self.load()?
        };
        let name = credential(&file, fingerprint).ok_or(Error::NotEnabled)?;
        let binding = file.binding(&name).ok_or(Error::NotEnabled)?.clone();
        let policy = file.entry_key(&name).ok_or(Error::NotEnabled)?;
        let sealed = file.key(policy).ok_or(Error::NotEnabled)?;
        let key = self.open_key(&sealed, Some(reason))?;
        file.open(&name, &binding, &key)
            .map_err(|error| match error {
                OpenError::NoEntry | OpenError::OtherBinding => Error::NotEnabled,
                OpenError::Refused => Error::EntryRefused,
            })
    }

    /// The policy the credential of the vault with digest `fingerprint` is
    /// under.
    pub fn policy_of(&self, fingerprint: &str) -> Result<Policy, Error> {
        let _held = self.lock()?;
        let file = self.load()?;
        credential(&file, fingerprint)
            .and_then(|name| file.entry_key(&name))
            .ok_or(Error::NotEnabled)
    }

    /// `Ok` if the credential of the vault with digest `fingerprint` is gone
    /// (design 0019, "A vault whose key is gone"): there is none, or the key
    /// store has no item for it, before and after it kept one made here and
    /// gave it back. Where the key is there ([`Error::KeyPresent`]), the
    /// system may ask the user for it. Nothing that was there changes,
    /// whatever the answer.
    pub fn is_gone(&self, fingerprint: &str, abandoned: &dyn Fn() -> bool) -> Result<(), Error> {
        let missing = || match self.password(fingerprint, Reason::QuickUnlock) {
            Ok(_) => Err(Error::KeyPresent),
            Err(Error::NotEnabled | Error::KeyStore(KeyStoreError::NotFound)) => Ok(()),
            Err(error) => Err(error),
        };
        missing()?;
        {
            let _held = self.lock()?;
            self.keeps_keys(self.load()?, abandoned)?;
        }
        missing()
    }

    /// [`Secrets::is_gone`]'s look at a shared key, whose first `open`
    /// answered `error`, in a write that holds the file's lock: `file` as it
    /// stands after it, or why the key isn't gone.
    fn surely_gone(
        &self,
        file: SecretsFile,
        sealed: &Sealed,
        error: KeyStoreError,
        abandoned: &dyn Fn() -> bool,
    ) -> Result<SecretsFile, Error> {
        if error != KeyStoreError::NotFound {
            return Err(Error::KeyStore(error));
        }
        let file = self.keeps_keys(file, abandoned)?;
        match self.open_key(sealed, None) {
            Err(Error::KeyStore(KeyStoreError::NotFound)) => Ok(file),
            // The next try finds it.
            Ok(_) => Err(Error::KeyStore(crate::keystore::unavailable("unreliable"))),
            Err(error) => Err(error),
        }
    }

    /// Whether the entry `name` may go with a dead key: one of a writer's
    /// `own`, and in an app the RPC API keys, which the user has, and the
    /// nodes', which follow from the phrase.
    fn goes_with_a_key(&self, name: &EntryName, own: Option<&str>) -> bool {
        let starts = |prefix: &str| name.as_str().starts_with(prefix);
        own.is_some_and(starts)
            || self.app && (starts(crate::rpc_keys::PREFIX) || starts(nodes::PREFIX))
    }

    /// `Ok` if the key store gives back what it is given: an item of our
    /// own, made, read and removed. `file` is what stands, with its lock
    /// held, and the answer what stands then: its entries are the same.
    fn keeps_keys(
        &self,
        file: SecretsFile,
        abandoned: &dyn Fn() -> bool,
    ) -> Result<SecretsFile, Error> {
        let (policy, backend) = self.policy(Some(Policy::Unattended))?;
        let item = ItemId::random(&mut OsRng).map_err(|_| Error::Internal)?;
        let pending = match file.begin_create(policy, backend, item) {
            Err(Refused::ForgetBacklog) => {
                self.drain_held(file)?.begin_create(policy, backend, item)
            }
            begun => begun,
        }
        .map_err(refused)?;
        if abandoned() {
            return Err(Error::Abandoned);
        }
        self.write_pending(&pending, "probe-pending")?;
        let (key, sealed) = self.create_key(&pending, (policy, backend), item, "probe")?;
        let read = self.open_key(&sealed, None);
        // One that stays is still `pending`, and the next start removes it.
        self.call(policy, |store| store.forget(&sealed))?;
        let file = pending.drop_pending(policy, item);
        self.write(&file, "probe", &|| true)?;
        match read {
            Ok(read) if read.expose() == key.expose() => Ok(file),
            // What it says is gone may be there.
            Ok(_) | Err(Error::KeyStore(KeyStoreError::NotFound)) => {
                Err(Error::KeyStore(crate::keystore::unavailable("unreliable")))
            }
            Err(error) => Err(error),
        }
    }

    /// `quick_unlock.disable`: the entry removed (both names), and its key
    /// moved into `forget` if nothing else is under it, in one write,
    /// claimed through `gate`. No entry: nothing to do.
    pub fn disable(&self, gate: &Gate<'_>) -> Result<(), Error> {
        let _held = self.lock()?;
        let file = self.load()?;
        let next = without(&file, &names()?)?;
        if next == file {
            return Ok(());
        }
        if (gate.abandoned)() {
            return Err(Error::Abandoned);
        }
        self.write(&next, "remove", gate.claim)?;
        self.poke();
        Ok(())
    }

    /// `vault.delete`, once the password opened the vault file, whose
    /// digest is `vault` (design 0013, "Forgetting an item"). `claim` is the
    /// vault's commit claim.
    ///
    /// - **With quick unlock's entry** (under either name): the entries'
    ///   removal (their key moved into `forget` if nothing else is under
    ///   it) and the vault's are one journaled operation
    ///   ([`crate::delete_journal`]), committed by the journal's write. Then
    ///   the drain forgets the key.
    /// - **Without it:** the file doesn't change, and the vault is removed
    ///   as 0001 removes it, committed at the unlink.
    ///
    /// A file that can't be read (missing is empty, and has no entry), or
    /// a staged write or journal write that fails, refuses the delete: the
    /// vault, the entry and its key stay as they were, so nothing the file
    /// names is ever left unnamed.
    pub fn delete_vault(&self, vault: &str, claim: &dyn Fn() -> bool) -> Result<Done, Error> {
        let _held = self.lock()?;
        let file = self.load()?;
        // Quick unlock's entry under either name (design 0013, "The
        // re-wrap"), and an app's nodes' keys: all leave with the vault.
        let next = without(&file, &bound_names()?)?;
        if next == file {
            return match fsx::remove(&self.dir.join(crate::vault::VAULT_FILE), claim) {
                Ok(Some(done)) => Ok(done),
                Ok(None) => Err(Error::Abandoned),
                Err(e) => Err(Error::VaultStorage(io_kind(&e))),
            };
        }
        let text = next.text();
        let check = |bytes: &[u8]| SecretsFile::parse(bytes).is_ok_and(|read| read == next);
        match crate::delete_journal::delete(&self.dir, text.as_bytes(), vault, &check, claim) {
            Ok(done) => {
                self.set_view(view_of(&next));
                self.poke();
                Ok(done)
            }
            Err(crate::delete_journal::Error::Abandoned) => Err(Error::Abandoned),
            Err(crate::delete_journal::Error::Io(e)) => Err(Error::Write(io_kind(&e))),
            Err(crate::delete_journal::Error::Check) => {
                crate::log::error(
                    "the staged secrets file of a vault delete failed its check",
                    serde_json::json!({}),
                );
                Err(Error::Internal)
            }
        }
    }
}

/// A re-wrap's credential, written before its vault commits
/// ([`Secrets::stage`]). It holds the secrets file's lock, the file as
/// written, and the key the entry is under, until the vault's write ends:
/// then [`Staged::committed`] or [`Staged::rolled_back`].
pub struct Staged<'a> {
    secrets: &'a Secrets,
    _held: MutexGuard<'a, ()>,
    file: SecretsFile,
    name: EntryName,
    binding: Binding,
    key: WrapKey,
    policy: Policy,
}

impl Staged<'_> {
    /// Whether the credential gives `password` back, its key fetched from
    /// the key store as an unlock will fetch it: under `UserPresence` the
    /// system asks the user (design 0019, "Making a wallet"). Nothing
    /// changes either way.
    pub fn opens(&self, password: &[u8]) -> Result<(), Error> {
        let sealed = self.file.key(self.policy).ok_or(Error::Internal)?;
        let key = self.secrets.open_key(&sealed, Some(Reason::QuickUnlock))?;
        match self.file.open(&self.name, &self.binding, &key) {
            Ok(held) if held.expose() == password => Ok(()),
            _ => Err(Error::EntryRefused),
        }
    }

    /// The vault committed: one write leaves only `quick-unlock`, the new
    /// vault's credential. Staged as `quick-unlock.next`, the entry is
    /// sealed again under `quick-unlock` with the key this holds, so no
    /// key-store call follows the commit; staged as `quick-unlock`, the old
    /// vault's `quick-unlock.next` leaves. A failure is logged, not
    /// answered: the commit has happened, and the entry staged is the new
    /// vault's credential under either name until the next start removes
    /// the other.
    pub fn committed(self, password: &[u8]) {
        let folded = (|| -> Result<SecretsFile, Error> {
            let [main, next] = names()?;
            let mut out = self.file.clone();
            if self.name == next {
                if out.entry_key(&main).is_some() {
                    out = out.remove(&main).map_err(refused)?;
                }
                out = out
                    .put(
                        self.policy,
                        &self.key,
                        Put {
                            name: main,
                            binding: self.binding.clone(),
                            secret: password,
                        },
                        &mut OsRng,
                    )
                    .map_err(refused)?;
                out = out.remove(&next).map_err(refused)?;
            } else if out.entry_key(&next).is_some() {
                out = out.remove(&next).map_err(refused)?;
            }
            Ok(out)
        })();
        let written = folded.and_then(|out| {
            if out != self.file {
                self.secrets.write(&out, "fold", &|| true)?;
                if !out.forget_list().is_empty() {
                    self.secrets.poke();
                }
            }
            Ok(())
        });
        if let Err(error) = written {
            crate::log::warn(
                "could not fold a re-wrapped quick-unlock entry; the next start settles it",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
        }
    }

    /// The vault didn't commit: the entry staged leaves again, its key into
    /// `forget` if nothing else is under it. A failure is logged: the entry
    /// names no vault, and the next start removes it.
    pub fn rolled_back(self) {
        let written = (|| -> Result<(), Error> {
            if self.file.entry_key(&self.name).is_none() {
                return Ok(());
            }
            let out = self.file.remove(&self.name).map_err(refused)?;
            self.secrets.write(&out, "rollback", &|| true)?;
            if !out.forget_list().is_empty() {
                self.secrets.poke();
            }
            Ok(())
        })();
        if let Err(error) = written {
            crate::log::warn(
                "could not take back a re-wrap's quick-unlock entry; the next start removes it",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
        }
    }
}

/// A change to entries outside quick unlock's (design 0013, "RPC API
/// keys"): what [`Secrets::change_entries`] puts, under the `Unattended`
/// key, and takes off.
#[derive(Default)]
pub struct Change {
    pub put: Vec<(EntryName, Binding, zeroize::Zeroizing<Vec<u8>>)>,
    pub remove: Vec<EntryName>,
}

impl Change {
    pub fn is_empty(&self) -> bool {
        self.put.is_empty() && self.remove.is_empty()
    }
}

/// What [`Secrets::open_entries`] answers.
#[derive(Default)]
pub struct Opened {
    /// Each entry that opened, with its secret.
    pub opened: Vec<(EntryName, Secret)>,
    /// Each entry that didn't open under a key that did (`entry_refused`).
    pub refused: Vec<EntryName>,
}

impl Secrets {
    /// The entries' names whose name starts with `prefix`, from the file as
    /// it stands. No key is opened and the key store isn't asked.
    pub fn entry_names(&self, prefix: &str) -> Result<Vec<EntryName>, Error> {
        let file = {
            let _held = self.lock()?;
            self.load()?
        };
        Ok(file
            .entry_names()
            .filter(|name| name.as_str().starts_with(prefix))
            .cloned()
            .collect())
    }

    /// Each entry whose name starts with `prefix`, bound to `{}`, opened
    /// under its key (no reason: these are `Unattended`). An entry that
    /// doesn't open under a key that did (`entry_refused`: changed, or
    /// sealed under another key) is named in [`Opened::refused`] beside the
    /// rest, and nothing is deleted; a key that doesn't open fails the
    /// call.
    pub fn open_entries(&self, prefix: &str) -> Result<Opened, Error> {
        let file = {
            let _held = self.lock()?;
            self.load()?
        };
        let mut keys: Vec<(Policy, WrapKey)> = Vec::new();
        let mut out = Opened::default();
        for name in file
            .entry_names()
            .filter(|n| n.as_str().starts_with(prefix))
        {
            let policy = file.entry_key(name).ok_or(Error::Internal)?;
            if !keys.iter().any(|(p, _)| *p == policy) {
                let sealed = file.key(policy).ok_or(Error::Internal)?;
                let key = self.open_key(&sealed, None)?;
                keys.push((policy, key));
            }
            let key = keys
                .iter()
                .find(|(p, _)| *p == policy)
                .map(|(_, k)| k)
                .ok_or(Error::Internal)?;
            match file.open(name, &Binding::empty(), key) {
                Ok(secret) => out.opened.push((name.clone(), secret)),
                Err(_) => out.refused.push(name.clone()),
            }
        }
        Ok(out)
    }

    /// One change to entries outside quick unlock's, planned by `plan` from
    /// the file as it stands, under the file's lock: each put under the
    /// `Unattended` key (replacing an entry of the name), each
    /// removal after the puts. Under the committed key if it opens, in one
    /// write named `step`; otherwise a new key (the `pending` write
    /// `<step>-pending`, `create`, then the commit, which carries every put).
    /// A plan with nothing to do writes nothing, and one with no put opens
    /// no key.
    ///
    /// **A dead committed key** (`not_found`, `invalidated`; design 0013, "A
    /// dead key") is replaced so only when `replace_dead` names a prefix
    /// that every entry under it has (the caller's own, which can't be
    /// recovered), or in an app where every entry goes with it
    /// ([`Secrets::goes_with_a_key`]): the `pending` write keeps the dead key
    /// and its entries,
    /// and the commit drops them, moving the dead key into `forget`
    /// (dropped for DPAPI) in the same write as the new key and the puts. So
    /// a crash leaves the old state with the dead key, or the new one.
    /// Otherwise (no `replace_dead`, or another secret's entry under it,
    /// which only that secret's own path takes down) the dead key's error is
    /// answered, with nothing written. Where it may replace one, `plan` is
    /// run twice: over the file, and over the file as the replace leaves it,
    /// which is the plan taken once the key is known dead. So a bound counts
    /// only the entries that survive the replace, and a plan with no put
    /// whose replace has one (a set refused at the bound) opens the key, to
    /// tell a dead key from a live one; with a live key it is answered as
    /// before, with nothing written.
    ///
    /// The write that carries the change is the commit, claimed through
    /// `gate` (as enroll's); the `pending` write before a new key isn't, and
    /// is refused once the job is abandoned. The result is the plan's, and
    /// whether the change is durable (`Durable` when nothing was written).
    pub fn change_entries<T>(
        &self,
        step: &str,
        gate: &Gate<'_>,
        replace_dead: Option<&str>,
        plan: impl Fn(&SecretsFile) -> Result<(Change, T), Error>,
    ) -> Result<(T, Done), Error> {
        let policy = Policy::Unattended;
        let caps = self.capabilities();
        let _held = self.lock()?;
        let mut file = self.load()?;
        let live = plan(&file)?;
        // The plan over the file as a dead key's replace leaves it (every
        // entry under the key gone), when this change may replace one: every
        // entry under the committed key is the caller's. Its bound counts
        // only the entries that survive the replace.
        let replaced = match replace_dead {
            Some(prefix)
                if file.key(policy).is_some()
                    && under(&file, policy)
                        .iter()
                        .all(|name| self.goes_with_a_key(name, Some(prefix))) =>
            {
                Some(plan(&without_entries_under(&file, policy)?)?)
            }
            _ => None,
        };
        // The committed key is opened when a put needs it: the plan's own,
        // or, where the plan has none (a set refused at the bound), the
        // replace's, since only the `open` tells a dead key from a live one.
        let needs_key = !live.0.put.is_empty()
            || replaced
                .as_ref()
                .is_some_and(|(change, _)| !change.put.is_empty());
        // The committed key, opened; `None`: a new key is made, over no
        // committed key or a dead one this change replaces.
        let mut dead = false;
        let opened = match file.key(policy) {
            Some(sealed) if needs_key => match self.open_key(&sealed, None) {
                Ok(key) => Some(key),
                Err(Error::KeyStore(
                    error @ (KeyStoreError::NotFound | KeyStoreError::Invalidated),
                )) if replaced.is_some() => {
                    if self.app {
                        file = self.surely_gone(file, &sealed, error, gate.abandoned)?;
                    }
                    crate::log::warn(
                        "the Unattended key is dead: a new key replaces it, and the entries under it go",
                        serde_json::json!({
                            "error": error.code(),
                            "entries": under(&file, policy)
                                .iter()
                                .map(EntryName::as_str)
                                .collect::<Vec<_>>(),
                            "step": step,
                        }),
                    );
                    dead = true;
                    None
                }
                Err(error) => return Err(error),
            },
            _ => None,
        };
        let (change, planned) = match replaced {
            Some(replaced) if dead => replaced,
            _ => live,
        };
        if change.is_empty() {
            return Ok((planned, Done::Durable));
        }
        // An entry of a put's name under the other key leaves first: `put`
        // can't replace it.
        let mut base = file.clone();
        for (name, ..) in &change.put {
            if base.entry_key(name).is_some_and(|key| key != policy) {
                base = base.remove(name).map_err(refused)?;
            }
        }
        let puts = |mut next: SecretsFile, key: &WrapKey, from: usize| {
            for (name, binding, secret) in &change.put[from..] {
                let put = Put {
                    name: name.clone(),
                    binding: binding.clone(),
                    secret,
                };
                next = next.put(policy, key, put, &mut OsRng).map_err(refused)?;
            }
            Ok::<_, Error>(next)
        };
        let put = match opened {
            _ if change.put.is_empty() => base,
            Some(key) => puts(base, &key, 0)?,
            None => {
                if !caps.offers(policy) {
                    return Err(self
                        .gone_error()
                        .unwrap_or(Error::KeyStore(crate::keystore::unavailable("unsupported"))));
                }
                let backend = caps.backend.ok_or(Error::Internal)?;
                let item = ItemId::random(&mut OsRng).map_err(|_| Error::Internal)?;
                let pending = match base.begin_create(policy, backend, item) {
                    Ok(pending) => pending,
                    Err(Refused::ForgetBacklog) => self
                        .drain_held(base.clone())?
                        .begin_create(policy, backend, item)
                        .map_err(refused)?,
                    Err(other) => return Err(refused(other)),
                };
                if (gate.abandoned)() {
                    return Err(Error::Abandoned);
                }
                let pending_step = format!("{step}-pending");
                self.write_pending(&pending, &pending_step)?;
                if !pending.forget_list().is_empty() {
                    self.poke();
                }
                let (key, sealed) =
                    self.create_key(&pending, (policy, backend), item, &pending_step)?;
                let (name, binding, secret) = &change.put[0];
                let first = Put {
                    name: name.clone(),
                    binding: binding.clone(),
                    secret,
                };
                // A dead key's entries (none under no committed key) leave
                // in the commit, and the dead key with them, into
                // `forget`: they can't be re-wrapped.
                let committed = without_entries_under(&pending, policy)?
                    .commit(&sealed, &key, None, Some(first), &mut OsRng)
                    .map_err(refused)?;
                puts(committed, &key, 1)?
            }
        };
        let mut next = put;
        for name in &change.remove {
            if next.entry_key(name).is_some() {
                next = next.remove(name).map_err(refused)?;
            }
        }
        if (gate.abandoned)() {
            return Err(Error::Abandoned);
        }
        let done = self.write_done(&next, step, gate.claim)?;
        if !next.forget_list().is_empty() {
            self.poke();
        }
        Ok((planned, done))
    }
}

/// `file` without the entries `names`, each key left with nothing under it
/// moved into `forget`.
fn without(file: &SecretsFile, names: &[EntryName]) -> Result<SecretsFile, Error> {
    let mut out = file.clone();
    for name in names {
        if out.entry_key(name).is_some() {
            out = out.remove(name).map_err(refused)?;
        }
    }
    Ok(out)
}

/// Whether the secrets file in `dir` holds quick unlock's entry, under
/// either name, bound to the vault with digest `vault`: what a metadata
/// journal with `quick_unlock` needs before it installs that vault. Read
/// without the file's lock (a reader sees one whole file or the other); a
/// file that doesn't read is an error, never "no entry".
pub fn has_credential(dir: &Path, vault: &str) -> std::io::Result<bool> {
    let file = read(&dir.join(SECRETS_FILE))
        .map_err(|e| std::io::Error::other(format!("the secrets file: {e:?}")))?;
    Ok(credential(&file, vault).is_some())
}

/// Reads the file at `path`: empty if there is none.
fn read(path: &Path) -> Result<SecretsFile, Error> {
    let file = match fsx::open_regular(path, false) {
        Ok(fsx::Regular::Missing) => return Ok(SecretsFile::new()),
        Ok(fsx::Regular::Other) => return Err(Error::Unreadable("not_regular")),
        Ok(fsx::Regular::File(file)) => file,
        Err(e) => return Err(Error::Unreadable(io_kind(&e))),
    };
    let bytes = fsx::read_at_most(&file, MAX_FILE_BYTES as u64)
        .map_err(|e| Error::Unreadable(io_kind(&e)))?
        .ok_or(Error::Unreadable("malformed"))?;
    SecretsFile::parse(&bytes).map_err(|_| Error::Unreadable("malformed"))
}

fn view_of(file: &SecretsFile) -> View {
    let quick_unlock = names()
        .map(|names| {
            names
                .iter()
                .filter_map(|name| {
                    let policy = file.entry_key(name)?;
                    let bound = file.binding(name)?.get(FINGERPRINT)?.to_owned();
                    Some((policy, bound))
                })
                .collect()
        })
        .unwrap_or_default();
    View {
        quick_unlock,
        unreadable: false,
        records: !file.forget_list().is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// A key store in memory, for the file's own logic: never in the binary.
    /// `create` answers `fails` when it is set.
    struct Fake {
        caps: Capabilities,
        fails: Mutex<Option<KeyStoreError>>,
        items: Mutex<BTreeMap<ItemId, [u8; 32]>>,
        calls: Mutex<Vec<&'static str>>,
        /// Holds the next `forget` (inside the call): it says it entered,
        /// then waits for the word to go on.
        forget_gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
        /// The same for the next `create`, held before it answers.
        create_gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
        /// What `open` answers, when it is set.
        open_fails: Mutex<Option<KeyStoreError>>,
        /// What `forget` answers, when it is set.
        forget_fails: Mutex<Option<KeyStoreError>>,
    }

    impl Fake {
        fn new(fails: Option<KeyStoreError>) -> Arc<Fake> {
            Self::offering(false, fails)
        }

        /// With `user_presence` too, as a backend that offers both.
        fn offering(user_presence: bool, fails: Option<KeyStoreError>) -> Arc<Fake> {
            Arc::new(Fake {
                caps: Capabilities {
                    backend: Some(Backend::SecretService),
                    unattended: true,
                    user_presence,
                },
                fails: Mutex::new(fails),
                items: Mutex::default(),
                calls: Mutex::default(),
                forget_gate: Mutex::default(),
                create_gate: Mutex::default(),
                open_fails: Mutex::default(),
                forget_fails: Mutex::default(),
            })
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl KeyStore for Fake {
        fn capabilities(&self) -> Capabilities {
            self.caps
        }

        fn create(
            &self,
            policy: Policy,
            label: &Label,
        ) -> Result<(WrapKey, Sealed), KeyStoreError> {
            self.calls.lock().unwrap().push("create");
            let gate = self.create_gate.lock().unwrap().take();
            if let Some((entered, go)) = gate {
                entered.send(()).unwrap();
                go.recv().unwrap();
            }
            if let Some(error) = *self.fails.lock().unwrap() {
                return Err(error);
            }
            let mut key = [0u8; 32];
            getrandom::fill(&mut key).unwrap();
            self.items.lock().unwrap().insert(label.item(), key);
            let sealed = Sealed::new(Backend::SecretService, policy, label.item(), None).unwrap();
            Ok((WrapKey::take(&mut key), sealed))
        }

        fn open(&self, sealed: &Sealed, _: Option<Reason>) -> Result<WrapKey, KeyStoreError> {
            self.calls.lock().unwrap().push("open");
            if let Some(error) = *self.open_fails.lock().unwrap() {
                return Err(error);
            }
            let mut key = *self
                .items
                .lock()
                .unwrap()
                .get(&sealed.item())
                .ok_or(KeyStoreError::NotFound)?;
            Ok(WrapKey::take(&mut key))
        }

        fn forget(&self, sealed: &Sealed) -> Result<(), KeyStoreError> {
            self.calls.lock().unwrap().push("forget");
            let gate = self.forget_gate.lock().unwrap().take();
            if let Some((entered, go)) = gate {
                entered.send(()).unwrap();
                go.recv().unwrap();
            }
            if let Some(error) = *self.forget_fails.lock().unwrap() {
                return Err(error);
            }
            self.items.lock().unwrap().remove(&sealed.item());
            Ok(())
        }
    }

    const OPEN: Gate<'static> = Gate {
        abandoned: &|| false,
        claim: &|| true,
    };

    fn entry(n: usize) -> EntryName {
        EntryName::new(&format!("rpc-api-key.p{n}")).unwrap()
    }

    /// One entry put, as an RPC-key set plans it.
    fn set(secrets: &Secrets, n: usize) -> Result<(), Error> {
        secrets
            .change_entries("rpc-set", &OPEN, Some("rpc-api-key."), |_| {
                let mut change = Change::default();
                change.put.push((
                    entry(n),
                    Binding::empty(),
                    zeroize::Zeroizing::new(b"key".to_vec()),
                ));
                Ok((change, ()))
            })
            .map(|_| ())
    }

    fn on_disk(dir: &Path) -> SecretsFile {
        read(&dir.join(SECRETS_FILE)).unwrap()
    }

    /// A file with one `forget` record of this OS's backend, as a start
    /// whose create timed out leaves it once settled.
    fn with_a_record(dir: &Path) -> SecretsFile {
        let file = SecretsFile::new()
            .begin_create(
                Policy::Unattended,
                Backend::SecretService,
                ItemId::from_bytes([7; 16]),
            )
            .unwrap()
            .settle();
        std::fs::write(dir.join(SECRETS_FILE), file.text()).unwrap();
        file
    }

    /// Design 0013, T2: a definitive `unavailable` from `create` drops its
    /// `pending` item at once with no `forget` record, is remembered for
    /// the rest of the start (the key store then offers nothing and is
    /// asked nothing, the drain included), and ten sets leave no backlog.
    #[test]
    fn a_definitive_unavailable_drops_its_pending_item_and_is_remembered() {
        for reason in ["no_service", "no_executor", "unsupported"] {
            let dir = tempfile::tempdir().unwrap();
            let before = with_a_record(dir.path());
            let unavailable = KeyStoreError::Unavailable(UnavailableReason::new(reason));
            let store = Fake::new(Some(unavailable));
            let secrets = Secrets::new(dir.path().to_owned(), store.clone());
            assert!(secrets.capabilities().offers(Policy::Unattended));
            assert_eq!(
                set(&secrets, 0),
                Err(Error::KeyStore(unavailable)),
                "{reason}"
            );
            // No pending item, no new record: the file as it was.
            assert_eq!(on_disk(dir.path()), before, "{reason}");
            assert_eq!(secrets.capabilities(), Capabilities::NONE);
            assert_eq!(secrets.unavailable(), Some(UnavailableReason::new(reason)));
            // Nothing more is asked this start, and nothing piles up.
            for n in 1..10 {
                assert_eq!(set(&secrets, n), Err(Error::KeyStore(unavailable)));
            }
            assert_eq!(
                secrets.enroll(b"password", "aa", &OPEN),
                Err(Error::KeyStore(unavailable))
            );
            secrets.drain();
            assert_eq!(store.calls(), ["create"], "{reason}");
            assert_eq!(on_disk(dir.path()), before, "{reason}");
            assert_eq!(on_disk(dir.path()).forget_list().len(), 1);
            // The next start asks again.
            let next = Secrets::new(dir.path().to_owned(), store.clone());
            *store.fails.lock().unwrap() = None;
            assert_eq!(set(&next, 0), Ok(()));
            assert_eq!(store.calls(), ["create", "create"]);
            assert!(next.capabilities().offers(Policy::Unattended));
        }
    }

    /// Design 0018: an app may open its profile without a key store. That
    /// says nothing of what is in the OS, so a `create` that was cut off
    /// and every record stay for a start that has one.
    #[test]
    fn a_start_with_no_key_store_drops_no_record() {
        let dir = tempfile::tempdir().unwrap();
        let cut_off = ItemId::from_bytes([8; 16]);
        let file = with_a_record(dir.path())
            .begin_create(Policy::Unattended, Backend::SecretService, cut_off)
            .unwrap();
        std::fs::write(dir.path().join(SECRETS_FILE), file.text()).unwrap();
        let mut none = Fake::new(None);
        Arc::get_mut(&mut none).unwrap().caps = Capabilities::NONE;
        let secrets = Secrets::new(dir.path().to_owned(), none);
        secrets.startup(Ok(None));
        secrets.drain();
        assert_eq!(on_disk(dir.path()), file.settle());
        assert_eq!(on_disk(dir.path()).forget_list().len(), 2);

        let store = Fake::new(None);
        let secrets = Secrets::new(dir.path().to_owned(), store.clone());
        secrets.startup(Ok(None));
        secrets.drain();
        assert_eq!(store.calls(), ["forget", "forget"]);
        assert!(on_disk(dir.path()).forget_list().is_empty());
    }

    /// The item under an id that is taken isn't the `create`'s: no record
    /// has a drain remove it.
    #[test]
    fn an_id_that_is_taken_leaves_its_item_alone() {
        let dir = tempfile::tempdir().unwrap();
        let before = with_a_record(dir.path());
        let taken = KeyStoreError::Backend(fc_keystore::BackendError::new("duplicate"));
        let store = Fake::new(Some(taken));
        let secrets = Secrets::new(dir.path().to_owned(), store.clone());
        assert_eq!(set(&secrets, 0), Err(Error::KeyStore(taken)));
        assert_eq!(on_disk(dir.path()), before);
        // It says nothing of the key store, which the next one asks again,
        // under another id.
        *store.fails.lock().unwrap() = None;
        assert_eq!(set(&secrets, 0), Ok(()));
        assert_eq!(store.calls(), ["create", "create"]);
    }

    /// A drain pass under way when a `create` records a definitive
    /// `unavailable` makes no further call (Codex's round 1 on #564): the
    /// drain forgets its first record, is held between records (its drop
    /// write waits on the file's lock), a `create` meets no Secret Service
    /// meanwhile, and the pass then stops at its second record, unasked.
    #[test]
    fn a_drain_under_way_stops_once_a_create_finds_no_key_store() {
        let dir = tempfile::tempdir().unwrap();
        let records = SecretsFile::new()
            .begin_create(
                Policy::Unattended,
                Backend::SecretService,
                ItemId::from_bytes([7; 16]),
            )
            .unwrap()
            .begin_create(
                Policy::Unattended,
                Backend::SecretService,
                ItemId::from_bytes([8; 16]),
            )
            .unwrap()
            .settle();
        assert_eq!(records.forget_list().len(), 2);
        std::fs::write(dir.path().join(SECRETS_FILE), records.text()).unwrap();
        let store = Fake::new(None);
        let (entered_tx, entered) = mpsc::channel();
        let (go, go_rx) = mpsc::channel();
        *store.forget_gate.lock().unwrap() = Some((entered_tx, go_rx));
        let secrets = Secrets::new(dir.path().to_owned(), store.clone());
        let draining = {
            let secrets = Arc::clone(&secrets);
            std::thread::spawn(move || secrets.drain())
        };
        // The first record's forget is under way: hold the file's lock,
        // so once it returns the pass waits between records.
        entered.recv().unwrap();
        let held = secrets.lock().unwrap();
        go.send(()).unwrap();
        // A create meets no Secret Service meanwhile (the file's lock held,
        // as every create runs).
        let no_service = KeyStoreError::Unavailable(UnavailableReason::new("no_service"));
        *store.fails.lock().unwrap() = Some(no_service);
        let item = ItemId::from_bytes([9; 16]);
        let pending = records
            .begin_create(Policy::Unattended, Backend::SecretService, item)
            .unwrap();
        secrets
            .write(&pending, "rpc-set-pending", &|| true)
            .unwrap();
        let created = secrets.create_key(
            &pending,
            (Policy::Unattended, Backend::SecretService),
            item,
            "rpc-set-pending",
        );
        assert_eq!(created.err(), Some(Error::KeyStore(no_service)));
        drop(held);
        draining.join().unwrap();
        // One forget, the create, and nothing after it.
        assert_eq!(store.calls(), ["forget", "create"]);
        let file = on_disk(dir.path());
        assert_eq!(
            file.forget_list(),
            [Sealed::new(
                Backend::SecretService,
                Policy::Unattended,
                ItemId::from_bytes([8; 16]),
                None
            )
            .unwrap()]
        );
        assert_eq!(file.pending(Policy::Unattended), None);
        // A later pass asks nothing either.
        secrets.drain();
        assert_eq!(store.calls(), ["forget", "create"]);
    }

    /// A call that waits while a `create` is under way makes none once that
    /// `create` finds no key store: the `create` holds `calls` until its
    /// answer is recorded, so a drain's `forget` can't go out between the
    /// answer and the record. (Checked by the outcome: the drain, started
    /// while the `create` is held, has had time to reach its call.)
    #[test]
    fn a_call_waiting_on_a_create_makes_none_once_it_finds_no_key_store() {
        let dir = tempfile::tempdir().unwrap();
        let records = with_a_record(dir.path());
        let no_service = KeyStoreError::Unavailable(UnavailableReason::new("no_service"));
        let store = Fake::new(Some(no_service));
        let (entered_tx, entered) = mpsc::channel();
        let (go, go_rx) = mpsc::channel();
        *store.create_gate.lock().unwrap() = Some((entered_tx, go_rx));
        let secrets = Secrets::new(dir.path().to_owned(), store.clone());
        let item = ItemId::from_bytes([9; 16]);
        let pending = records
            .begin_create(Policy::Unattended, Backend::SecretService, item)
            .unwrap();
        secrets
            .write(&pending, "rpc-set-pending", &|| true)
            .unwrap();
        let creating = {
            let secrets = Arc::clone(&secrets);
            std::thread::spawn(move || {
                secrets
                    .create_key(
                        &pending,
                        (Policy::Unattended, Backend::SecretService),
                        item,
                        "rpc-set-pending",
                    )
                    .err()
            })
        };
        entered.recv().unwrap();
        let draining = {
            let secrets = Arc::clone(&secrets);
            std::thread::spawn(move || secrets.drain())
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        go.send(()).unwrap();
        assert_eq!(creating.join().unwrap(), Some(Error::KeyStore(no_service)));
        draining.join().unwrap();
        assert_eq!(store.calls(), ["create"]);
        assert_eq!(on_disk(dir.path()), records);
    }

    /// Any other failure keeps today's path: the `pending` item stays for
    /// the next start's settle, nothing is remembered, and the next create
    /// asks again, moving the earlier pending item into `forget`.
    #[test]
    fn a_timeout_or_any_other_failure_keeps_the_forget_path() {
        for error in [
            KeyStoreError::Unavailable(UnavailableReason::new("timeout")),
            KeyStoreError::Unavailable(UnavailableReason::new("closed")),
            KeyStoreError::Unavailable(UnavailableReason::new("helper")),
            KeyStoreError::Unavailable(UnavailableReason::new("no_authority")),
            KeyStoreError::Cancelled,
            KeyStoreError::Denied,
            KeyStoreError::Backend(fc_keystore::BackendError::new("status")),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = Fake::new(Some(error));
            let secrets = Secrets::new(dir.path().to_owned(), store.clone());
            assert_eq!(set(&secrets, 0), Err(Error::KeyStore(error)));
            let first = on_disk(dir.path());
            assert!(first.pending(Policy::Unattended).is_some(), "{error:?}");
            assert!(first.forget_list().is_empty());
            assert!(secrets.capabilities().offers(Policy::Unattended));
            assert_eq!(secrets.unavailable(), None);
            assert_eq!(set(&secrets, 0), Err(Error::KeyStore(error)));
            assert_eq!(store.calls(), ["create", "create"], "{error:?}");
            let second = on_disk(dir.path());
            assert!(second.pending(Policy::Unattended).is_some());
            assert_eq!(second.forget_list().len(), 1, "{error:?}");
        }
    }

    /// Once remembered, a key already committed isn't opened either: a
    /// backend offering both policies, whose `UserPresence` create met no
    /// key store, leaves the `Unattended` entries unopened this start.
    #[test]
    fn once_remembered_no_key_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let store = Fake::offering(true, None);
        let secrets = Secrets::new(dir.path().to_owned(), store.clone());
        assert_eq!(set(&secrets, 0), Ok(()));
        assert_eq!(
            secrets.open_entries("rpc-api-key.").unwrap().opened.len(),
            1
        );
        let no_service = KeyStoreError::Unavailable(UnavailableReason::new("no_service"));
        *store.fails.lock().unwrap() = Some(no_service);
        assert_eq!(
            secrets.enroll(b"password", "aa", &OPEN),
            Err(Error::KeyStore(no_service))
        );
        assert_eq!(store.calls(), ["create", "open", "create"]);
        assert_eq!(
            secrets.open_entries("rpc-api-key.").err(),
            Some(Error::KeyStore(no_service))
        );
        assert_eq!(set(&secrets, 1), Err(Error::KeyStore(no_service)));
        assert_eq!(store.calls(), ["create", "open", "create"]);
        // The committed key and its entry are as they were.
        assert_eq!(on_disk(dir.path()).entry_names().count(), 1);
        assert!(on_disk(dir.path()).key(Policy::Unattended).is_some());
        assert_eq!(on_disk(dir.path()).pending(Policy::UserPresence), None);
    }

    /// Quick unlock's create meets it the same way: refused with the reason,
    /// its pending item gone, and the start remembers it.
    #[test]
    fn quick_unlock_meets_no_key_store_the_same_way() {
        let dir = tempfile::tempdir().unwrap();
        let no_service = KeyStoreError::Unavailable(UnavailableReason::new("no_service"));
        let store = Fake::new(Some(no_service));
        let secrets = Secrets::new(dir.path().to_owned(), store.clone());
        assert_eq!(
            secrets.enroll(b"password", "aa", &OPEN),
            Err(Error::KeyStore(no_service))
        );
        assert_eq!(on_disk(dir.path()), SecretsFile::new());
        assert_eq!(secrets.capabilities(), Capabilities::NONE);
        assert_eq!(
            secrets
                .stage(b"password", None, "bb", true, None, &|| false)
                .err(),
            Some(Error::KeyStore(no_service))
        );
        assert_eq!(store.calls(), ["create"]);
    }
    /// The coordinator's call on PRF-7b's review (PRF-7c): a later start
    /// whose `open` of the committed key is answered with a definitive
    /// `unavailable` remembers it, as for a `create`: nothing more is
    /// asked, the drain included, and nothing is deleted. A `timeout`
    /// isn't remembered; nor is `unsupported` for a policy the store
    /// doesn't offer, which is the core's own refusal before any request.
    #[test]
    fn a_definitive_unavailable_from_an_open_is_remembered_and_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let earlier = Secrets::new(dir.path().to_path_buf(), Fake::new(None));
        set(&earlier, 1).unwrap();
        // A record for the drain, beside the committed key.
        let file = on_disk(dir.path());
        let with_record = file
            .begin_create(
                Policy::UserPresence,
                Backend::SecretService,
                ItemId::from_bytes([9; 16]),
            )
            .unwrap()
            .settle();
        std::fs::write(dir.path().join(SECRETS_FILE), with_record.text()).unwrap();
        let before = std::fs::read(dir.path().join(SECRETS_FILE)).unwrap();
        let no_service = crate::keystore::unavailable("no_service");
        let fake = Fake::new(None);
        *fake.open_fails.lock().unwrap() = Some(no_service);
        let later = Secrets::new(dir.path().to_path_buf(), fake.clone());
        assert_eq!(
            later.open_entries("rpc-api-key.").err(),
            Some(Error::KeyStore(no_service))
        );
        assert_eq!(
            later.unavailable().map(|why| why.reason()),
            Some("no_service")
        );
        assert_eq!(later.capabilities(), Capabilities::NONE);
        assert_eq!(
            later.open_entries("rpc-api-key.").err(),
            Some(Error::KeyStore(no_service))
        );
        later.drain();
        assert_eq!(set(&later, 2), Err(Error::KeyStore(no_service)));
        assert_eq!(fake.calls(), ["open"]);
        assert_eq!(
            std::fs::read(dir.path().join(SECRETS_FILE)).unwrap(),
            before
        );
        // A timeout: asked again, nothing remembered.
        let fake = Fake::new(None);
        let timeout = crate::keystore::unavailable("timeout");
        *fake.open_fails.lock().unwrap() = Some(timeout);
        let later = Secrets::new(dir.path().to_path_buf(), fake.clone());
        for _ in 0..2 {
            assert_eq!(
                later.open_entries("rpc-api-key.").err(),
                Some(Error::KeyStore(timeout))
            );
        }
        assert_eq!(later.unavailable(), None);
        assert_eq!(fake.calls(), ["open", "open"]);
        // `unsupported` for a policy the store doesn't offer: not
        // remembered; for one it offers, remembered.
        let later = Secrets::new(dir.path().to_path_buf(), Fake::new(None));
        let unsupported = crate::keystore::unavailable("unsupported");
        later.remember(Policy::UserPresence, &unsupported);
        assert_eq!(later.unavailable(), None);
        later.remember(Policy::Unattended, &unsupported);
        assert_eq!(
            later.unavailable().map(|why| why.reason()),
            Some("unsupported")
        );
        assert_eq!(
            std::fs::read(dir.path().join(SECRETS_FILE)).unwrap(),
            before
        );
    }
    /// A `forget` answered `backend`/`status` (what the Secret Service
    /// backend answers a delete met by `UnknownMethod`, Codex round 1 on
    /// #567) keeps its record, for the next drain; one that succeeds drops
    /// it.
    #[test]
    fn a_forget_answered_backend_keeps_its_record() {
        let dir = tempfile::tempdir().unwrap();
        let file = with_a_record(dir.path());
        let fake = Fake::new(None);
        *fake.forget_fails.lock().unwrap() = Some(KeyStoreError::Backend(
            fc_keystore::BackendError::new("status"),
        ));
        let secrets = Secrets::new(dir.path().to_path_buf(), fake.clone());
        secrets.drain();
        assert_eq!(fake.calls(), ["forget"]);
        assert_eq!(on_disk(dir.path()), file);
        assert_eq!(on_disk(dir.path()).forget_list().len(), 1);
        assert_eq!(secrets.unavailable(), None);
        *fake.forget_fails.lock().unwrap() = None;
        secrets.drain();
        assert!(on_disk(dir.path()).forget_list().is_empty());
    }
}
