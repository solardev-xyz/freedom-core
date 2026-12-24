//! `swarm-manifest-grants.json` (the reference's
//! `swarm/permission-manifests.js`): each site's permission-manifest
//! decisions, the grants a manifest manages for it, and its receipts.
//!
//! `{ version: 1, records: { [key]: { managed, acknowledged, detached?,
//! observed, app, revision, receipts? } }, pending? }`. `managed` names, for
//! each projection a manifest turned on (the connection, the identity, the
//! feed grant, the messaging grant, an auto-approve flag), the capabilities
//! that own it; `pending` is a change's journal.
//!
//! Every change is the reference's transaction ([`World`]): the journal
//! written first (`pending`), then each projection applied to the Swarm
//! grants (0012) or the feed store, then the record committed and the
//! journal cleared. A journal left by a crash or a failed step is replayed
//! before the next change ([`ManifestStore::recover_pending`]). Each write
//! copies the file as it stands to `.bak` first ([`Save::backup`]), unless
//! the store was read from that backup.
//!
//! The manifest itself is main's to fetch ([`ManifestStore::check`] answers
//! [`CheckStep::Fetch`] where the reference fetches, with the address), and
//! the core's to read: at most [`MAX_MANIFEST_BYTES`], UTF-8, JSON, and
//! `validateManifest`'s schema. A site declares it in one of two files
//! (main's #1160, [`ManifestFile`]): `swarm-manifest.json` first, then
//! `freedom-manifest.json` while the lookup goes on, each fetched in turn
//! ([`ManifestStore::check_fetched`] answers the next file's fetch). The
//! consent tokens and the unresolved backoff live in memory, as the
//! reference's do.
//!
//! What differs from the reference:
//! - The bound (design 0015, Budgets): a transaction whose committed text
//!   would pass [`MAX_FILE_BYTES`] is refused (`store_full`) before its
//!   journal is saved, and the store reads its file again, as after a
//!   failed write. Its journal alone may take the file past the bound, up
//!   to [`MAX_JOURNAL_FILE_BYTES`], so a transaction that removes (a
//!   disconnect's) always has room for its journal on a store at the
//!   bound; such a file is read only while it holds that journal.
//! - A file the reference reads but can't use is read as one that doesn't
//!   parse (the backup, else [`Unreadable`]: deviation `store-shapes`,
//!   `manifest-load-record-shape` and `manifest-load-string-revision`),
//!   and no reference writer makes one: past [`MAX_FILE_BYTES`]; one
//!   whose store, as the core writes it (its journal, if any, committed),
//!   passes [`MAX_FILE_BYTES`], which no transaction could commit (a
//!   compact file another writer made, say, or a journal the core didn't
//!   write); not an object; `records` not an object of records; a record whose
//!   `managed` isn't an object of arrays under known projections, whose
//!   `acknowledged` isn't an object under known capabilities, whose
//!   `detached` isn't an object, whose `revision` isn't a number or whose
//!   `receipts` isn't an array (the reference throws on these, or
//!   concatenates a string revision); a journal that isn't `{ origin,
//!   record, operations }` of a string, a record or `null`, and known
//!   projections with boolean `enabled`.

use fc_json::{JsString, JsValue};
use sha2::{Digest, Sha256};

use super::feeds::FeedStore;
use super::origin::normalize_origin;
use super::{
    Thrown, UNDEFINED, get, get_mut, is_plain_object, object, parse_file, props, remove, spread,
    text, time, truthy,
};

/// The file's name at the Freedom root.
pub const FILE_NAME: &str = "swarm-manifest-grants.json";

/// Its backup's name, beside it.
pub const BACKUP_NAME: &str = "swarm-manifest-grants.json.bak";

/// The most the file may hold, in bytes (design 0015, Budgets: 1 MiB).
pub const MAX_FILE_BYTES: usize = 1024 * 1024;

/// The most the file may hold while it holds a pending journal: the
/// committed store within its bound ([`committed_bound`]), and the
/// journal's copy of a record and its operations beside it.
pub const MAX_JOURNAL_FILE_BYTES: usize = 3 * MAX_FILE_BYTES;

/// The most a record's removals can add to it over its life (letting go of
/// each projection names it in `detached`, a capability's decision becomes
/// `individual`), past its key's length (design 0015, D17).
pub const RECORD_REMOVAL_ROOM: usize = 512;

/// The room the removals of `doc`'s records can take ([`RECORD_REMOVAL_ROOM`]).
fn removal_room(doc: &JsValue) -> usize {
    doc.get("records")
        .map(props)
        .unwrap_or_default()
        .iter()
        .map(|(key, _)| RECORD_REMOVAL_ROOM + key.len())
        .sum()
}

/// The most `doc`'s committed text may take, as the core writes it and
/// reads it alike: [`MAX_FILE_BYTES`], and past it the room its records'
/// removals can take, so letting go of what a record manages (a user's
/// change's detach) is never refused for the store's size, though a store
/// written before that room was kept stands at [`MAX_FILE_BYTES`]; never
/// past twice [`MAX_FILE_BYTES`]. Only a removal is admitted past
/// [`MAX_FILE_BYTES`] ([`Room`]).
fn committed_bound(doc: &JsValue) -> usize {
    (MAX_FILE_BYTES + removal_room(doc)).min(2 * MAX_FILE_BYTES)
}

/// Which bound a transaction's committed store keeps
/// ([`ManifestStore::run_transaction`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    /// It only lets go of what a record manages (a user's change's detach,
    /// a switch to the user's own grants): within [`committed_bound`], or
    /// no longer than the store.
    Removal,
    /// Anything else: within [`MAX_FILE_BYTES`], or no longer than the
    /// store.
    Ordinary,
}

/// The most a manifest may hold, in bytes (`MAX_BYTES`, 8 KiB).
pub const MAX_MANIFEST_BYTES: usize = 8 * 1024;

/// `TOKEN_TTL_MS`.
const TOKEN_TTL_MS: u64 = 5 * 60 * 1000;
/// `MAX_PAGE_TOKENS`.
pub const MAX_PAGE_TOKENS: usize = 64;
/// `MAX_RECEIPTS`.
const MAX_RECEIPTS: usize = 20;
/// The decided in-process consents kept for a replay.
const MAX_COMPLETED: usize = 100;
/// `UNRESOLVED_BACKOFF_MS`.
const UNRESOLVED_BACKOFF_MS: [u64; 4] = [2_000, 10_000, 30_000, 60_000];

/// A file a site declares its manifest in (`MANIFEST_FILES`, main's
/// #1160), read in this order: the first valid one wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestFile {
    /// `swarm-manifest.json`, the name the Swarm provider SWIP uses.
    Swarm,
    /// `freedom-manifest.json`, Freedom's original name.
    Freedom,
}

impl ManifestFile {
    /// The file read first.
    pub const FIRST: ManifestFile = ManifestFile::Swarm;

    /// Its path at the site's root.
    pub fn path(self) -> &'static str {
        match self {
            ManifestFile::Swarm => "swarm-manifest.json",
            ManifestFile::Freedom => "freedom-manifest.json",
        }
    }

    /// The schema its manifest must name: each file has its own.
    fn schema(self) -> &'static str {
        match self {
            ManifestFile::Swarm => "swarm-manifest/1",
            ManifestFile::Freedom => "freedom-manifest/1",
        }
    }

    /// The file read after it, while the lookup goes on.
    pub fn next(self) -> Option<ManifestFile> {
        match self {
            ManifestFile::Swarm => Some(ManifestFile::Freedom),
            ManifestFile::Freedom => None,
        }
    }
}

/// A manifest's capability (`CAPABILITY_KEYS`, in that order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    Publish,
    Feeds,
    Signing,
    Messaging,
    /// #1416's storage tier: the storage grant and its rule.
    Storage,
}

impl Capability {
    pub const ALL: [Capability; 5] = [
        Capability::Publish,
        Capability::Feeds,
        Capability::Signing,
        Capability::Messaging,
        Capability::Storage,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Capability::Publish => "publish",
            Capability::Feeds => "feeds",
            Capability::Signing => "signing",
            Capability::Messaging => "messaging",
            Capability::Storage => "storage",
        }
    }

    pub fn from_key(key: &str) -> Option<Capability> {
        Capability::ALL.into_iter().find(|c| c.key() == key)
    }

    /// `CAPABILITY_META[key].label`.
    fn label(self) -> &'static str {
        match self {
            Capability::Publish => "Publish content",
            Capability::Feeds => "Manage feeds",
            Capability::Signing => "Sign Swarm content",
            Capability::Messaging => "Send and receive messages",
            Capability::Storage => "Provide storage",
        }
    }

    /// `CAPABILITY_META[key].detail`.
    fn detail(self) -> &'static str {
        match self {
            Capability::Publish => "Use your postage stamps and bandwidth.",
            Capability::Feeds => "Create and update app feeds without repeated approval.",
            Capability::Signing => {
                "Use an app-scoped publisher identity and this site’s encryption key."
            }
            Capability::Messaging => "Use PSS and GSOC messaging.",
            Capability::Storage => {
                "Learn your node’s wallet address, add storage it paid for, and sign you in with that address."
            }
        }
    }

    /// `PROJECTIONS[key]`.
    fn projections(self) -> &'static [Projection] {
        match self {
            Capability::Publish => &[
                Projection::Connection,
                Projection::AutoApprove(Capability::Publish),
            ],
            Capability::Feeds => &[
                Projection::Connection,
                Projection::Identity,
                Projection::FeedGrant,
                Projection::AutoApprove(Capability::Feeds),
            ],
            Capability::Signing => &[
                Projection::Connection,
                Projection::Identity,
                Projection::FeedGrant,
                Projection::AutoApprove(Capability::Signing),
            ],
            Capability::Messaging => &[
                Projection::Connection,
                Projection::MessagingGrant,
                Projection::AutoApprove(Capability::Messaging),
            ],
            Capability::Storage => &[
                Projection::Connection,
                Projection::StorageGrant,
                Projection::AutoApprove(Capability::Storage),
            ],
        }
    }

    /// Feeds and signing need a publisher identity.
    fn needs_identity(self) -> bool {
        matches!(self, Capability::Feeds | Capability::Signing)
    }
}

/// A grant a manifest can manage for a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Projection {
    /// The Swarm connection (0012's `swarm-permissions.json`).
    Connection,
    /// The site's publisher identity (the feed store).
    Identity,
    /// The feed grant (the feed store).
    FeedGrant,
    /// The messaging grant (0012).
    MessagingGrant,
    /// The storage grant (0012, "A page's storage grant"): `grantedAt`;
    /// the batch claims aren't a projection.
    StorageGrant,
    /// An auto-approve flag (0012).
    AutoApprove(Capability),
}

impl Projection {
    pub fn key(self) -> &'static str {
        match self {
            Projection::Connection => "connection",
            Projection::Identity => "identity",
            Projection::FeedGrant => "feedGrant",
            Projection::MessagingGrant => "messagingGrant",
            Projection::StorageGrant => "storageGrant",
            Projection::AutoApprove(Capability::Publish) => "autoApprove.publish",
            Projection::AutoApprove(Capability::Feeds) => "autoApprove.feeds",
            Projection::AutoApprove(Capability::Signing) => "autoApprove.signing",
            Projection::AutoApprove(Capability::Messaging) => "autoApprove.messaging",
            Projection::AutoApprove(Capability::Storage) => "autoApprove.storage",
        }
    }

    pub fn from_key(key: &str) -> Option<Projection> {
        Projection::all().find(|p| p.key() == key)
    }

    /// Every projection a record can manage: each one `from_key` reads.
    pub fn all() -> impl Iterator<Item = Projection> {
        [
            Projection::Connection,
            Projection::Identity,
            Projection::FeedGrant,
            Projection::MessagingGrant,
            Projection::StorageGrant,
        ]
        .into_iter()
        .chain(Capability::ALL.map(Projection::AutoApprove))
    }

    /// `IDENTITY_PROJECTIONS`: the ones that mean something only with a
    /// usable publisher identity.
    fn needs_identity(self) -> bool {
        matches!(
            self,
            Projection::Identity
                | Projection::FeedGrant
                | Projection::AutoApprove(Capability::Feeds | Capability::Signing)
        )
    }
}

/// A projection turned on or off: one step of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Operation {
    pub projection: Projection,
    pub enabled: bool,
}

impl Operation {
    fn json(self) -> JsValue {
        let mut out = object();
        out.set("projection", text(self.projection.key()));
        out.set("enabled", JsValue::Bool(self.enabled));
        out
    }
}

/// What applying an [`Operation`] changes, read against the grants and the
/// feed store as they stand (`applyProjectionValue`, with
/// `swarm-permissions.js`'s and `feed-store.js`'s own checks). Each is
/// main's own change (`shell`, naming the key: design 0012, "The model"),
/// and changes nothing it doesn't name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// `grantPermission(key, { source: 'manifest' })`: a connection, for a
    /// site without one.
    Connect,
    /// `revokePermission`: the connection, which the site has, removed.
    Disconnect,
    /// `setAutoApprove(key, capability, enabled)`, for a connected site.
    Flag {
        capability: Capability,
        enabled: bool,
    },
    /// `grantMessaging`, for a connected site, or `revokeMessaging`, for a
    /// site that holds it.
    Messaging(bool),
    /// `grantStorage`, for a connected site (its batch claims kept), or
    /// `revokeStorage`, for a site that holds the grant (its rule off too,
    /// its batch claims kept).
    Storage(bool),
    /// `grantFeedAccess` or `revokeFeedAccess` with `source: 'manifest'`
    /// ([`FeedStore::grant_feed_access`]).
    FeedGrant(bool),
    /// `createAppScopedIdentity(key, { activate: true, source: 'manifest'
    /// })`, for a site without an identity.
    CreateIdentity,
}

/// What a manifest change reads outside its file: the Swarm grants (0012)
/// and the feed store.
pub trait Reads {
    /// `permissions.getPermission(key)`: the site is connected.
    fn connected(&self, key: &JsString) -> bool;
    /// `permissions.hasMessagingGrant(key)`.
    fn messaging(&self, key: &JsString) -> bool;
    /// `permissions.hasStorageGrant(key)`.
    fn storage(&self, key: &JsString) -> bool;
    /// `permissions.getAutoApprove(key, capability)`.
    fn auto_approve(&self, key: &JsString, capability: Capability) -> bool;
    /// The feed store, as it stands.
    fn feeds(&self) -> &FeedStore;
    /// Whether the journal of `origin` is held for that site's own
    /// replay: a user's narrowing of it waits to replay the journal and
    /// take the narrowing again after it, so no other change replays it
    /// first (which would give back, until that narrowing runs, what the
    /// user took away). No by default.
    fn replay_held(&self, origin: &JsString) -> bool {
        let _ = origin;
        false
    }
}

/// What a change throws whose replay of another site's journal is held for
/// that site's own ([`Reads::replay_held`]): nothing made, the journal kept.
pub const REPLAY_HELD: &str = "A Swarm permission change is being settled; try again";

/// Where a manifest change's effects go: the store's file, and each
/// projection's grant. The daemon writes the file with 0001's durable write
/// and applies each effect to 0012's Swarm grants or the feed store (and
/// writes that).
pub trait World: Reads {
    type Error;
    /// Applies one projection's effect, as `applyProjectionValue` does.
    fn apply(&mut self, key: &JsString, effect: Effect) -> Result<(), ManifestError<Self::Error>>;
    /// Writes the store's file (`saveStore`).
    fn save(&mut self, save: &Save) -> Result<(), Self::Error>;
    /// Whether the other stores could take what `operations` make for site
    /// `key`, in order, each change within its store's bound on the way:
    /// tried on a copy, nothing made. A transaction asks before it saves its
    /// journal, so no journal is saved that could never be replayed. Yes by
    /// default.
    fn preflight(
        &self,
        key: &JsString,
        operations: &[Operation],
    ) -> Result<(), ManifestError<Self::Error>> {
        let _ = (key, operations);
        Ok(())
    }
    /// Whether `error` is the feed store's bound: at a replay, an identity
    /// that can't fit is one the site can't have, as an unavailable one.
    /// No by default.
    fn is_feeds_full(error: &Self::Error) -> bool {
        let _ = error;
        false
    }
    /// Whether `error` is the permission file's bound: refused before
    /// anything changed, and refused again however often it is tried. At a
    /// replay, an enable it refuses is one the site can't have, which the
    /// record lets go of. No by default.
    fn is_grants_full(error: &Self::Error) -> bool {
        let _ = error;
        false
    }
    /// A transaction of `origin` is about to save its journal: the world
    /// publishes it as standing before it can be on disk (a user's change
    /// of the site a journal on disk could undo after a restart isn't
    /// acknowledged), and answers the journal's position, which its
    /// first application and every replay read against. None by default.
    fn opening(&mut self, origin: &JsString) -> Option<u64> {
        let _ = origin;
        None
    }
    /// Whether the user's own changes supersede `operation` of `origin`'s
    /// journal, read against the position as it stands (a replay's, or
    /// the transaction's own): such an operation is never saved in a
    /// journal, nor replayed, and the record lets go of its projection as
    /// the user's change's detach would. No by default.
    fn superseded(&self, origin: &JsString, operation: Operation) -> bool {
        let _ = (origin, operation);
        false
    }
    /// The journal standing on disk now, as a transaction that opened one
    /// ([`World::opening`]) found before saving it (none: the store's
    /// pending one was settled first). Nothing by default.
    fn standing(&mut self, origin: Option<&JsString>) {
        let _ = origin;
    }
    /// A journal's replay starts (its origin, and its position where this
    /// run saved it) or ends (`None`): what it writes is read against that
    /// position, not against the change that happens to replay it. Nothing
    /// by default.
    fn replaying(&mut self, replay: Option<(JsString, Option<u64>)>) {
        let _ = replay;
    }
}

/// One write of the store's file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Save {
    /// The file's text.
    pub text: String,
    /// Copy the file as it stands, if there is one, to [`BACKUP_NAME`]
    /// first: always, unless the store was read from that backup and
    /// hasn't been written since.
    pub backup: bool,
}

/// Why a manifest operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError<E> {
    /// The reference's own refusal.
    #[error(transparent)]
    Thrown(Thrown),
    /// A write would pass the store's bound (`store_full`).
    #[error("the store's file would pass its bound")]
    Full,
    /// The store isn't loaded: none was yet, or its last write failed
    /// (the reference's `storeCache = null`). The daemon loads it again
    /// ([`ManifestStore::load`]) from the file.
    #[error("the manifest store is not loaded")]
    NotLoaded,
    /// The world's own failure: a write, or a grant change.
    #[error("the manifest store's world failed")]
    World(E),
}

impl<E> From<Thrown> for ManifestError<E> {
    fn from(thrown: Thrown) -> Self {
        ManifestError::Thrown(thrown)
    }
}

/// Why the store isn't loaded: every operation fails until it can be, and
/// nothing writes the file meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// Neither the file nor its backup reads as a store (the reference
    /// throws the file's parse error).
    #[error("swarm-manifest-grants.json and its backup are unreadable")]
    Damaged,
    /// The OS failed the file's read (no permission, another program's
    /// hold, a disk error): the file may be whole, so its backup isn't read
    /// in its place, and the next operation reads the file again. Or the
    /// file doesn't read as a store and the OS failed the read of the
    /// backup it then needs, which may be whole too.
    #[error("swarm-manifest-grants.json could not be read")]
    Failed,
}

/// What reading `swarm-manifest-grants.json`, or its backup, gave: the
/// daemon's read, which [`ManifestStore::load`] takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileRead {
    /// There is none: for the file, the empty store, its backup unread; for
    /// the backup, no backup.
    Missing,
    /// Its bytes. A file the daemon reads but can't use (past its bound,
    /// not a regular file the user owns) is read as one that doesn't parse:
    /// empty bytes, so its backup is read (and a backup so read is none
    /// that reads as a store).
    Bytes(Vec<u8>),
    /// The OS failed the read: [`Unreadable::Failed`]. The file's backup
    /// isn't read in its place; a backup the file needed isn't taken for
    /// missing or damaged.
    Failed,
}

impl FileRead {
    /// A file's bytes as found: `None` is missing.
    pub fn found(bytes: Option<Vec<u8>>) -> FileRead {
        bytes.map_or(FileRead::Missing, FileRead::Bytes)
    }
}

/// Whose consent a check issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// Main's own, for a page's request (`checkPageManifest`): single-use,
    /// never shared or replayed, at most [`MAX_PAGE_TOKENS`] waiting.
    Page,
    /// An in-process caller's: shared between identical checks, and a
    /// decided one replayed.
    InProcess,
}

/// What [`ManifestStore::check`] answers.
#[derive(Debug, Clone, PartialEq)]
pub enum CheckStep {
    /// The check's answer.
    Done(JsValue),
    /// Fetch the manifest file at `fetch.url` (`bzz://<host>/<path>`, a
    /// [`ManifestFile`]'s path), then hand the answer to
    /// [`ManifestStore::check_fetched`].
    Fetch(ManifestFetch),
}

/// A check waiting on its manifest: what it read before the fetch, and
/// where its lookup stands.
#[derive(Debug, Clone, PartialEq)]
pub struct ManifestFetch {
    pub url: String,
    /// The file `url` names.
    file: ManifestFile,
    /// `bzz://<host>/`, where each file is.
    base: String,
    /// Whether a file read before this one was invalid: then the check's
    /// outcome, if none is valid, is `invalid` (`discover`'s `outcome`).
    invalid: bool,
    key: JsString,
    committed_url: String,
    eager: bool,
    owner: Owner,
    failures: u32,
}

/// The fetch's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetched<'a> {
    /// No answer: the fetch threw, or the body stalled or broke (a
    /// transport failure).
    Failed,
    /// The node's answer: its status and its body, of which at most
    /// [`MAX_MANIFEST_BYTES`] + 1 bytes are needed.
    Answered { status: u16, body: &'a [u8] },
}

/// Where a file's answer leaves the lookup.
enum Lookup {
    /// The next file's fetch.
    Next(ManifestFetch),
    /// `discover`'s answer.
    Done(Discovered),
}

impl ManifestFetch {
    /// The next file's fetch, where this file's answer leaves the lookup
    /// open: it is missing or invalid, and a file is left (`discover`'s
    /// loop). `None` where the answer decides the check, which
    /// [`ManifestStore::check_fetched`] then concludes.
    pub fn next(&self, fetched: Fetched<'_>) -> Option<ManifestFetch> {
        match self.read(fetched) {
            Lookup::Next(next) => Some(next),
            Lookup::Done(_) => None,
        }
    }

    /// `discover`'s loop at this file: a valid manifest or a failed fetch
    /// ends it; a missing or invalid file goes on to the next. With none
    /// left, the first file that wasn't missing decides: `invalid` if any
    /// was, else `absent`.
    fn read(&self, fetched: Fetched<'_>) -> Lookup {
        let missing = match discover(fetched, self.file.schema()) {
            done @ (Discovered::Found(_) | Discovered::Unresolved) => return Lookup::Done(done),
            missing => missing,
        };
        let invalid = self.invalid || matches!(missing, Discovered::Invalid);
        match self.file.next() {
            Some(file) => Lookup::Next(ManifestFetch {
                url: format!("{}{}", self.base, file.path()),
                file,
                invalid,
                ..self.clone()
            }),
            None if invalid => Lookup::Done(Discovered::Invalid),
            None => Lookup::Done(Discovered::Absent),
        }
    }
}

/// What `discover` found.
enum Discovered {
    Unsupported,
    Unresolved,
    Absent,
    Invalid,
    Found(Found),
}

struct Found {
    manifest: Manifest,
    raw_hash: String,
    fingerprint: String,
}

/// A manifest as `validateManifest` returns it.
#[derive(Debug, Clone, PartialEq)]
struct Manifest {
    name: JsString,
    description: JsString,
    /// In `CAPABILITY_KEYS` order, each with its reason.
    capabilities: Vec<(Capability, JsString)>,
}

impl Manifest {
    fn why(&self, capability: Capability) -> JsValue {
        self.capabilities
            .iter()
            .find(|(c, _)| *c == capability)
            .map_or(JsValue::Undefined, |(_, why)| JsValue::String(why.clone()))
    }

    /// `manifest.capabilities`: `{ [key]: { why } }`.
    fn capabilities_json(&self) -> JsValue {
        let mut out = object();
        for (capability, why) in &self.capabilities {
            let mut row = object();
            row.set("why", JsValue::String(why.clone()));
            out.set(capability.key(), row);
        }
        out
    }
}

/// A consent waiting on its decision.
#[derive(Debug, Clone, PartialEq)]
struct Pending {
    origin: JsString,
    manifest: Manifest,
    fingerprint: String,
    raw_hash: String,
    base_revision: f64,
    first_contact: bool,
    changed: Vec<Capability>,
    expires_at: u64,
}

impl Pending {
    /// `sameConsent`.
    fn same(&self, other: &Pending) -> bool {
        self.origin == other.origin
            && self.fingerprint == other.fingerprint
            && self.base_revision == other.base_revision
            && self.changed == other.changed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Backoff {
    failures: u32,
    retry_at: u64,
}

/// The manifest store, and the consents and backoff the reference keeps in
/// memory.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ManifestStore {
    /// The file's object (`storeCache`); `None` until loaded, and after a
    /// failed write.
    doc: Option<JsValue>,
    loaded_from_backup: bool,
    /// The last load found a read the OS failed ([`Unreadable::Failed`]).
    read_failed: bool,
    /// The committed store's text as the last load or save left it, in
    /// bytes: a write no longer than it is never refused for size.
    text_len: usize,
    tokens: Vec<(String, Pending)>,
    completed: Vec<(String, JsValue)>,
    page_tokens: Vec<(String, Pending)>,
    backoff: Vec<(JsString, Backoff)>,
    /// The journal this store last saved and the world's position then
    /// ([`World::opening`]): its replay, while that journal is still the
    /// pending one (a failed commit, a reload of the same file), is read
    /// against that position. Memory alone: a journal another run saved
    /// has none, and the world reads it as older than every change of its
    /// own.
    journal_position: Option<(JsValue, u64)>,
}

fn empty_doc() -> JsValue {
    let mut doc = object();
    doc.set("version", JsValue::Number(1.0));
    doc.set("records", object());
    doc
}

/// `{ ...emptyStore(), ...JSON.parse(text) }`, within the bound and the
/// shape the core reads: past [`MAX_FILE_BYTES`] only while it holds a
/// pending journal, and never past [`MAX_JOURNAL_FILE_BYTES`]; and a
/// store the core can commit ([`committable`]).
fn read_doc(bytes: &[u8]) -> Option<JsValue> {
    if bytes.len() > MAX_JOURNAL_FILE_BYTES {
        return None;
    }
    let parsed = parse_file(bytes)?;
    if !is_plain_object(&parsed) {
        return None;
    }
    let mut doc = empty_doc();
    super::spread_into(&mut doc, &parsed);
    let journal = doc.get("pending").is_some_and(JsValue::truthy);
    (readable(&doc) && (journal || bytes.len() <= committed_bound(&doc)) && committable(&doc))
        .then_some(doc)
}

/// Whether `doc`, a readable store, is one the core can write: as it
/// writes it (pretty, as `saveStore` does), its pending journal committed
/// where it holds one, within its bound ([`committed_bound`]). The bound counts the
/// text the core writes, not the file's: a compact file within it can pass
/// it once written, and a journal another writer made can commit a store
/// past it. Either could never be written again, its journal never
/// replayed, so every op would fail on it; it is read as a file that
/// doesn't parse instead, the backup read (the store before the journal's
/// transaction, where it holds one: that transaction's effects on the
/// grants stand as far as they were made, its record not).
fn committable(doc: &JsValue) -> bool {
    committed_of(doc)
        .is_some_and(|committed| committed.stringify_pretty().len() <= committed_bound(&committed))
}

/// The length of `doc`'s committed text, as the core writes it.
fn committed_len(doc: &JsValue) -> usize {
    committed_of(doc).map_or(0, |committed| committed.stringify_pretty().len())
}

/// `doc` with its pending journal committed, where it holds one: none
/// where the journal can't be.
fn committed_of(doc: &JsValue) -> Option<JsValue> {
    let mut committed = doc.clone();
    if let Some(pending) = doc.get("pending").filter(|p| p.truthy()) {
        let (Some(JsValue::String(origin)), Some(records)) =
            (pending.get("origin"), committed.get_mut("records"))
        else {
            return None;
        };
        match pending.get("record") {
            None | Some(JsValue::Null) => {
                remove(records, origin);
            }
            Some(record) => records.set(origin.clone(), record.clone()),
        }
        remove(&mut committed, &JsString::from("pending"));
    }
    Some(committed)
}

/// The shape the core reads (module docs).
fn readable(doc: &JsValue) -> bool {
    let records_ok = match doc.get("records") {
        Some(JsValue::Object(records)) => records.iter().all(|(_, r)| readable_record(r)),
        _ => false,
    };
    let pending_ok = match doc.get("pending") {
        None => true,
        Some(pending) if !pending.truthy() => true,
        Some(pending @ JsValue::Object(_)) => {
            matches!(pending.get("origin"), Some(JsValue::String(_)))
                && match pending.get("record") {
                    None | Some(JsValue::Null) => true,
                    Some(record) => readable_record(record),
                }
                && match pending.get("operations") {
                    Some(JsValue::Array(ops)) => ops.iter().all(|op| read_operation(op).is_some()),
                    _ => false,
                }
        }
        Some(_) => false,
    };
    records_ok && pending_ok
}

fn readable_record(record: &JsValue) -> bool {
    if !is_plain_object(record) {
        return false;
    }
    let managed_ok = match record.get("managed") {
        None => true,
        Some(m) if !m.truthy() => true,
        Some(JsValue::Object(m)) => m.iter().all(|(projection, owners)| {
            Projection::from_key(projection.as_str()).is_some()
                && projection.is_well_formed()
                && matches!(owners, JsValue::Array(_))
        }),
        Some(_) => false,
    };
    let acknowledged_ok = match record.get("acknowledged") {
        Some(JsValue::Object(a)) => a
            .iter()
            .all(|(c, _)| c.is_well_formed() && Capability::from_key(c.as_str()).is_some()),
        _ => false,
    };
    let detached_ok = match record.get("detached") {
        None => true,
        Some(d) => !d.truthy() || is_plain_object(d),
    };
    let revision_ok = matches!(
        record.get("revision"),
        None | Some(JsValue::Null | JsValue::Number(_))
    );
    let receipts_ok = match record.get("receipts") {
        None => true,
        Some(r) => !r.truthy() || matches!(r, JsValue::Array(_)),
    };
    managed_ok && acknowledged_ok && detached_ok && revision_ok && receipts_ok
}

fn read_operation(op: &JsValue) -> Option<Operation> {
    let projection = match op.get("projection") {
        Some(JsValue::String(p)) if p.is_well_formed() => Projection::from_key(p.as_str())?,
        _ => return None,
    };
    let Some(JsValue::Bool(enabled)) = op.get("enabled") else {
        return None;
    };
    Some(Operation {
        projection,
        enabled: *enabled,
    })
}

/// `record.revision || 0`, a number (the shape holds it to one).
fn revision_of(record: Option<&JsValue>) -> f64 {
    match record.and_then(|r| r.get("revision")) {
        Some(JsValue::Number(n)) if *n != 0.0 && !n.is_nan() => *n,
        _ => 0.0,
    }
}

impl ManifestStore {
    /// No store loaded yet, and no consent or backoff.
    pub fn new() -> Self {
        ManifestStore::default()
    }

    /// Whether the store is loaded.
    pub fn is_loaded(&self) -> bool {
        self.doc.is_some()
    }

    /// The OS failed a read of the file outside a load (the one a save
    /// copies to `.bak` first), after which the store is unloaded: it is
    /// unread, as after a load whose read failed, until a load reads it.
    pub fn mark_read_failed(&mut self) {
        if self.doc.is_none() {
            self.read_failed = true;
        }
    }

    /// Whether the last load failed because the OS failed the file's read
    /// (the file may be whole: [`Unreadable::Failed`]), not because neither
    /// it nor its backup reads as a store.
    pub fn read_failed(&self) -> bool {
        self.read_failed
    }

    /// Whether the loaded store holds a pending journal
    /// ([`ManifestStore::recover_pending`] replays it).
    pub fn pending_journal(&self) -> bool {
        self.doc
            .as_ref()
            .and_then(|doc| doc.get("pending"))
            .is_some_and(JsValue::truthy)
    }

    /// The site whose change the pending journal is, in a loaded store.
    pub fn pending_origin(&self) -> Option<&JsString> {
        match self.doc.as_ref()?.get("pending")?.get("origin")? {
            JsValue::String(origin) => Some(origin),
            _ => None,
        }
    }

    /// `loadStore()`: the file (missing: an empty store, its backup unread),
    /// or where it doesn't read as a store its backup, which `backup` reads.
    /// A read the OS failed loads nothing and reads no backup: the file may
    /// be whole, and a store loaded from an older backup would be saved
    /// over it ([`Unreadable::Failed`]). A backup the file needs whose read
    /// the OS fails loads nothing either: it may hold the store, a pending
    /// journal included, so the store is unread, not damaged
    /// ([`Unreadable::Failed`]); a missing backup, or one that doesn't read
    /// as a store, is [`Unreadable::Damaged`].
    pub fn load(
        &mut self,
        file: &FileRead,
        backup: impl FnOnce() -> FileRead,
    ) -> Result<(), Unreadable> {
        self.read_failed = false;
        let bytes = match file {
            FileRead::Missing => {
                self.doc = Some(empty_doc());
                self.text_len = 0;
                return Ok(());
            }
            FileRead::Failed => {
                self.read_failed = true;
                return Err(Unreadable::Failed);
            }
            FileRead::Bytes(bytes) => bytes,
        };
        if let Some(doc) = read_doc(bytes) {
            self.text_len = committed_len(&doc);
            self.doc = Some(doc);
            return Ok(());
        }
        let bytes = match backup() {
            FileRead::Bytes(bytes) => bytes,
            FileRead::Missing => return Err(Unreadable::Damaged),
            FileRead::Failed => {
                self.read_failed = true;
                return Err(Unreadable::Failed);
            }
        };
        match read_doc(&bytes) {
            Some(doc) => {
                self.text_len = committed_len(&doc);
                self.doc = Some(doc);
                self.loaded_from_backup = true;
                Ok(())
            }
            None => Err(Unreadable::Damaged),
        }
    }

    fn doc<E>(&self) -> Result<&JsValue, ManifestError<E>> {
        self.doc.as_ref().ok_or(ManifestError::NotLoaded)
    }

    fn doc_mut<E>(&mut self) -> Result<&mut JsValue, ManifestError<E>> {
        self.doc.as_mut().ok_or(ManifestError::NotLoaded)
    }

    /// `state.records[key]`, where truthy.
    fn record<E>(&self, key: &JsString) -> Result<Option<&JsValue>, ManifestError<E>> {
        Ok(self
            .doc()?
            .get("records")
            .and_then(|records| get(records, key))
            .filter(|record| record.truthy()))
    }

    fn records_mut<E>(&mut self) -> Result<&mut JsValue, ManifestError<E>> {
        self.doc_mut()?
            .get_mut("records")
            .ok_or(ManifestError::NotLoaded)
    }

    /// `saveStore()`: the file's text, the backup copy first unless read
    /// from it. A write that fails, or that would pass the bound, leaves
    /// the store unloaded.
    fn save<W: World>(&mut self, world: &mut W) -> Result<(), ManifestError<W::Error>> {
        self.save_within(world, MAX_FILE_BYTES.max(self.text_len))
    }

    /// [`ManifestStore::save`] of a transaction's commit that only lets go
    /// of what a record manages, or of a replayed journal's (which may be
    /// one): within the store's own bound ([`committed_bound`]).
    fn save_committed<W: World>(&mut self, world: &mut W) -> Result<(), ManifestError<W::Error>> {
        let bound = committed_bound(self.doc()?).max(self.text_len);
        self.save_within(world, bound)
    }

    /// [`ManifestStore::save`] within `bound`.
    fn save_within<W: World>(
        &mut self,
        world: &mut W,
        bound: usize,
    ) -> Result<(), ManifestError<W::Error>> {
        let text = self.doc()?.stringify_pretty();
        if text.len() > bound {
            self.doc = None;
            return Err(ManifestError::Full);
        }
        let save = Save {
            text,
            backup: !self.loaded_from_backup,
        };
        let pending = self.doc()?.get("pending").is_some_and(JsValue::truthy);
        let len = save.text.len();
        if let Err(e) = world.save(&save) {
            self.doc = None;
            return Err(ManifestError::World(e));
        }
        if !pending {
            self.text_len = len;
        }
        self.loaded_from_backup = false;
        Ok(())
    }

    /// `runTransaction(origin, record, operations)`. A journal still
    /// waiting is replayed first, never replaced: the store holds one, and
    /// its effects are owed to the change that wrote it (every operation
    /// replays it before it decides, so this finds none). One whose
    /// committed store would pass its bound ([`Room`]) is refused before
    /// its journal is saved, nothing made ([`ManifestError::Full`]): it
    /// never could be committed. Its journal may take the file past the
    /// bound ([`MAX_JOURNAL_FILE_BYTES`]).
    fn run_transaction<W: World>(
        &mut self,
        world: &mut W,
        origin: &JsString,
        record: Option<JsValue>,
        operations: &[Operation],
        room: Room,
    ) -> Result<(), ManifestError<W::Error>> {
        self.recover_pending(world)?;
        // Published before it can be on disk, and its position read; what
        // the user's changes supersede is never journaled.
        let position = world.opening(origin);
        let mut record = record;
        let operations = without_superseded(world, origin, &mut record, operations.to_vec());
        // The store as the file holds it: a caller may have changed the
        // live record already (a detach lets go of a projection first).
        let before = self.text_len;
        let mut committed = self.clone();
        committed.commit::<W::Error>(origin, record.clone())?;
        let committed_doc = committed.doc()?;
        let len = committed_doc.stringify_pretty().len();
        let bound = match room {
            Room::Removal => committed_bound(committed_doc),
            Room::Ordinary => MAX_FILE_BYTES,
        };
        if len > bound && len > before {
            self.doc = None;
            world.standing(None);
            return Err(ManifestError::Full);
        }
        // Nor one whose operations the other stores couldn't take (an
        // identity past the feed store's bound): its journal could never be
        // replayed, and every later change would settle it first. The live
        // document goes as for the bound above: a caller may have changed
        // it already (a prune's owners removed), and none of that stands;
        // the next op reads the file again.
        if let Err(refused) = world.preflight(origin, &operations) {
            self.doc = None;
            world.standing(None);
            return Err(refused);
        }
        let mut pending = object();
        pending.set("origin", JsValue::String(origin.clone()));
        pending.set("record", record.clone().unwrap_or(JsValue::Null));
        pending.set(
            "operations",
            JsValue::Array(operations.iter().map(|op| op.json()).collect()),
        );
        self.doc_mut()?.set("pending", pending.clone());
        // Kept before the save: a save that fails may still be on disk.
        self.journal_position = position.map(|position| (pending, position));
        self.save_within(world, MAX_JOURNAL_FILE_BYTES)?;
        for operation in operations {
            apply_operation(world, origin, operation)?;
        }
        self.commit(origin, record)?;
        match room {
            Room::Removal => self.save_committed(world),
            Room::Ordinary => self.save(world),
        }
    }

    /// The record in place of the journal: set, or removed for `None`.
    fn commit<E>(
        &mut self,
        origin: &JsString,
        record: Option<JsValue>,
    ) -> Result<(), ManifestError<E>> {
        let records = self.records_mut()?;
        match record {
            Some(record) => records.set(origin.clone(), record),
            None => {
                remove(records, origin);
            }
        }
        remove(self.doc_mut()?, &JsString::from("pending"));
        Ok(())
    }

    /// `recoverPending()`: a journal left by a crash or a failed step,
    /// replayed (`replayPending`). The core reads the Swarm grants itself,
    /// so they are always loaded (the reference waits until main has read
    /// them).
    pub fn recover_pending<W: World>(
        &mut self,
        world: &mut W,
    ) -> Result<(), ManifestError<W::Error>> {
        let Some(pending) = self.doc()?.get("pending").filter(|p| p.truthy()).cloned() else {
            return Ok(());
        };
        let origin = match pending.get("origin") {
            Some(JsValue::String(origin)) => origin.clone(),
            _ => return Ok(()),
        };
        // The site's own narrowing replays it first, then takes the
        // narrowing again: no other change gives back what it took away.
        if world.replay_held(&origin) {
            return Err(ManifestError::Thrown(Thrown::error(REPLAY_HELD)));
        }
        let mut record = pending
            .get("record")
            .filter(|record| record.truthy())
            .cloned();
        let mut operations: Vec<Operation> = pending
            .get("operations")
            .and_then(JsValue::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(read_operation)
            .collect();
        // `withoutUnavailableIdentity`.
        if world.feeds().has_unavailable_identity(&origin) {
            if let Some(managed) = record.as_mut().and_then(|r| r.get_mut("managed")) {
                for projection in all_projections().filter(|p| p.needs_identity()) {
                    remove(managed, &JsString::from(projection.key()));
                }
            }
            operations.retain(|op| !(op.enabled && op.projection.needs_identity()));
        }
        // An identity the feed store can't take (its bound) is one the site
        // can't have: as for an unavailable identity, the record lets go of
        // what needs one and the rest is replayed, so the journal commits and
        // nothing replays it later over a user's change.
        //
        // Likewise an enable the permission file's bound refuses (its
        // sites, or its bytes, used up since the journal was admitted): the
        // record lets go of it, and of everything after a connection it
        // couldn't make, which nothing is granted without; the rest is
        // replayed. A bound refuses while the file stays as it is, however
        // often it is tried, unlike an I/O failure, which leaves the journal
        // for a retry; so another site's change that settles this journal
        // first (a feed revoke) is never held behind it. An off always has
        // room: the permission file is written compact where it must be.
        let position = self
            .journal_position
            .as_ref()
            .filter(|(journal, _)| *journal == pending)
            .map(|(_, position)| *position);
        world.replaying(Some((origin.clone(), position)));
        let replayed =
            self.replay_rewritten(world, &origin, &pending, position, record, operations);
        world.replaying(None);
        let record = replayed?;
        self.commit(&origin, record)?;
        self.save_committed(world)
    }

    /// A pending journal's replay: what the user's changes supersede since
    /// its position dropped first, the record letting go of it, and the
    /// journal without it saved before anything is replayed, so a restart
    /// can't make it either; then the rest replayed. The record to commit.
    fn replay_rewritten<W: World>(
        &mut self,
        world: &mut W,
        origin: &JsString,
        pending: &JsValue,
        position: Option<u64>,
        mut record: Option<JsValue>,
        operations: Vec<Operation>,
    ) -> Result<Option<JsValue>, ManifestError<W::Error>> {
        let all = operations.len();
        let operations = without_superseded(world, origin, &mut record, operations);
        if operations.len() != all {
            let mut rewritten = pending.clone();
            rewritten.set("record", record.clone().unwrap_or(JsValue::Null));
            rewritten.set(
                "operations",
                JsValue::Array(operations.iter().map(|op| op.json()).collect()),
            );
            self.doc_mut()?.set("pending", rewritten.clone());
            if let Some(position) = position {
                self.journal_position = Some((rewritten, position));
            }
            self.save_within(world, MAX_JOURNAL_FILE_BYTES)?;
        }
        replay_operations(world, origin, &mut record, operations)?;
        Ok(record)
    }

    /// The origin of the journal the store holds, where it is loaded:
    /// `Some(None)` where it holds none, `None` where it isn't loaded.
    pub fn standing_origin(&self) -> Option<Option<JsString>> {
        let doc = self.doc.as_ref()?;
        Some(
            doc.get("pending")
                .filter(|pending| pending.truthy())
                .and_then(|pending| match pending.get("origin") {
                    Some(JsValue::String(origin)) => Some(origin.clone()),
                    _ => None,
                }),
        )
    }

    // --- check ---------------------------------------------------------------

    /// `checkManifest({ origin, committedUrl, eager })` up to its fetch:
    /// the answer where the reference answers without one (no record and
    /// not eager, or within the unresolved backoff, or a committed URL that
    /// isn't `bzz:`), or the first file's address to fetch.
    pub fn check<W: World>(
        &mut self,
        key: &JsString,
        committed_url: &str,
        eager: bool,
        owner: Owner,
        world: &mut W,
        now_ms: u64,
    ) -> Result<CheckStep, ManifestError<W::Error>> {
        self.recover_pending(world)?;
        let existing = self.record(key)?;
        if existing.is_none() && !eager {
            return Ok(CheckStep::Done(kind("legacy")));
        }
        let existing = existing.is_some();
        let backoff = self.backoff.iter().find(|(k, _)| k == key).map(|(_, b)| *b);
        if let Some(backoff) = backoff.filter(|b| now_ms < b.retry_at) {
            let mut out = if existing {
                kind("unresolved")
            } else {
                let mut out = kind("legacy");
                out.set("reason", text("unresolved-backoff"));
                out
            };
            out.set("retryAt", time(backoff.retry_at));
            return Ok(CheckStep::Done(out));
        }
        let fetch = ManifestFetch {
            url: String::new(),
            file: ManifestFile::FIRST,
            base: String::new(),
            invalid: false,
            key: key.clone(),
            committed_url: committed_url.to_owned(),
            eager,
            owner,
            failures: backoff.map_or(0, |b| b.failures),
        };
        match manifest_base(committed_url) {
            Some(base) => Ok(CheckStep::Fetch(ManifestFetch {
                url: format!("{base}{}", fetch.file.path()),
                base,
                ..fetch
            })),
            None => self
                .conclude(fetch, Discovered::Unsupported, world, now_ms, &mut || {
                    [0; 24]
                })
                .map(CheckStep::Done),
        }
    }

    /// The rest of the check, once a manifest file was fetched: the next
    /// file's fetch while the lookup goes on ([`ManifestFetch::next`]), or
    /// the answer, `legacy` (pruning the site's record if the manifest is
    /// gone or invalid), `unresolved`, `ready`, or a consent with its
    /// token, which `random` makes (24 bytes, `crypto.randomBytes(24)`).
    ///
    /// The answer is decided against the store as it stands now, not as it
    /// stood before the fetch: a journal left meanwhile (another site's
    /// change whose write failed) is replayed first, and the site's record
    /// read again, with whatever changed it meanwhile (a user's change that
    /// detached a projection, a revision moved on). A record gone meanwhile
    /// answers as a check of a site with none.
    pub fn check_fetched<W: World>(
        &mut self,
        fetch: ManifestFetch,
        fetched: Fetched<'_>,
        world: &mut W,
        now_ms: u64,
        mut random: impl FnMut() -> [u8; 24],
    ) -> Result<CheckStep, ManifestError<W::Error>> {
        match fetch.read(fetched) {
            Lookup::Next(next) => Ok(CheckStep::Fetch(next)),
            Lookup::Done(found) => self
                .conclude(fetch, found, world, now_ms, &mut random)
                .map(CheckStep::Done),
        }
    }

    fn conclude<W: World>(
        &mut self,
        fetch: ManifestFetch,
        found: Discovered,
        world: &mut W,
        now_ms: u64,
        random: &mut dyn FnMut() -> [u8; 24],
    ) -> Result<JsValue, ManifestError<W::Error>> {
        let key = &fetch.key;
        self.recover_pending(world)?;
        let existing = self.record(key)?.cloned();
        if existing.is_none() && !fetch.eager {
            return Ok(kind("legacy"));
        }
        let first_contact = existing.is_none() && !world.connected(key);
        if matches!(found, Discovered::Unresolved) {
            let failures = fetch.failures.saturating_add(1);
            let step = usize::try_from(failures - 1)
                .unwrap_or(usize::MAX)
                .min(UNRESOLVED_BACKOFF_MS.len() - 1);
            let retry_at = now_ms.saturating_add(UNRESOLVED_BACKOFF_MS[step]);
            let entry = Backoff { failures, retry_at };
            match self.backoff.iter_mut().find(|(k, _)| k == key) {
                Some((_, b)) => *b = entry,
                None => self.backoff.push((key.clone(), entry)),
            }
            let mut out = if existing.is_some() {
                kind("unresolved")
            } else {
                let mut out = kind("legacy");
                out.set("reason", text("unresolved"));
                out
            };
            out.set("retryAt", time(retry_at));
            return Ok(out);
        }
        self.backoff.retain(|(k, _)| k != key);
        if normalize_origin(&fetch.committed_url) != key.as_str() || !key.is_well_formed() {
            return Ok(kind("legacy"));
        }
        let found = match found {
            Discovered::Found(found) => found,
            other => {
                let reason = match other {
                    Discovered::Unsupported => "unsupported",
                    Discovered::Absent => "absent",
                    _ => "invalid",
                };
                if existing.is_some() {
                    self.prune_record(world, key)?;
                }
                let mut out = kind("legacy");
                out.set("pruned", JsValue::Bool(existing.is_some()));
                out.set("reason", text(reason));
                return Ok(out);
            }
        };
        self.conclude_found(
            &fetch,
            existing,
            first_contact,
            found,
            world,
            now_ms,
            random,
        )
    }

    /// The check's decision on a valid manifest, against `existing`, the
    /// site's record as it stands.
    #[expect(clippy::too_many_arguments, reason = "the check's state, as read")]
    fn conclude_found<W: World>(
        &mut self,
        fetch: &ManifestFetch,
        existing: Option<JsValue>,
        first_contact: bool,
        found: Found,
        world: &mut W,
        now_ms: u64,
        random: &mut dyn FnMut() -> [u8; 24],
    ) -> Result<JsValue, ManifestError<W::Error>> {
        let key = fetch.key.clone();
        let manifest = found.manifest;
        let next: Vec<Capability> = manifest.capabilities.iter().map(|(c, _)| *c).collect();
        let acknowledged = existing
            .as_ref()
            .and_then(|e| e.get("acknowledged"))
            .filter(|a| a.truthy())
            .cloned()
            .unwrap_or_else(object);
        let removed: Vec<Capability> = props(&acknowledged)
            .iter()
            .filter_map(|(c, _)| Capability::from_key(c.as_str()))
            .filter(|c| !next.contains(c))
            .collect();
        let additions: Vec<Capability> = next
            .iter()
            .copied()
            .filter(|c| !truthy(acknowledged.get(c.key())))
            .collect();
        let mut record = existing.clone().unwrap_or_else(new_record);
        let removal_operations = remove_owners(&mut record, &removed);
        if let Some(acknowledged) = record.get_mut("acknowledged") {
            for capability in &removed {
                remove(acknowledged, &JsString::from(capability.key()));
            }
        }
        let mut observed = object();
        observed.set("fingerprint", text(&found.fingerprint));
        observed.set("rawHash", text(&found.raw_hash));
        observed.set("capabilities", manifest.capabilities_json());
        observed.set("checkedAt", time(now_ms));
        record.set("observed", observed);
        let mut app = object();
        app.set("name", JsValue::String(manifest.name.clone()));
        app.set("description", JsValue::String(manifest.description.clone()));
        record.set("app", app);
        let satisfied: Vec<Capability> = additions
            .iter()
            .copied()
            .filter(|c| {
                c.projections()
                    .iter()
                    .all(|p| current_value(&*world, &key, *p))
            })
            .collect();
        for capability in &satisfied {
            let mut decision = object();
            decision.set("decision", text("individual"));
            decision.set("source", text("existing-grant"));
            decision.set("decidedAt", time(now_ms));
            if let Some(acknowledged) = record.get_mut("acknowledged") {
                acknowledged.set(capability.key(), decision);
            }
        }
        let changed: Vec<Capability> = additions
            .iter()
            .copied()
            .filter(|c| !satisfied.contains(c))
            .collect();
        let mut revision = revision_of(existing.as_ref());
        if !removal_operations.is_empty() || !removed.is_empty() || !satisfied.is_empty() {
            revision += 1.0;
            record.set("revision", JsValue::Number(revision));
            self.run_transaction(
                world,
                &key,
                Some(record),
                &removal_operations,
                Room::Ordinary,
            )?;
        } else {
            record.set("revision", JsValue::Number(revision));
            self.records_mut()?.set(key.clone(), record);
            self.save(world)?;
        }
        if changed.is_empty() {
            return Ok(kind("ready"));
        }
        let pending = Pending {
            origin: key.clone(),
            manifest,
            fingerprint: found.fingerprint,
            raw_hash: found.raw_hash,
            base_revision: revision,
            first_contact,
            changed,
            expires_at: now_ms.saturating_add(TOKEN_TTL_MS),
        };
        let model = consent_model(
            &*world,
            &key,
            existing.is_some(),
            &pending.manifest,
            &pending.changed,
            &removed,
        );
        let token = match fetch.owner {
            Owner::Page => {
                self.sweep_page_tokens(now_ms);
                while self.page_tokens.len() >= MAX_PAGE_TOKENS {
                    self.page_tokens.remove(0);
                }
                let token = base64url(&random());
                self.page_tokens.push((token.clone(), pending));
                token
            }
            Owner::InProcess => match self.outstanding_token(&pending, now_ms) {
                Some(index) => {
                    let (token, waiting) = &mut self.tokens[index];
                    waiting.expires_at = pending.expires_at;
                    token.clone()
                }
                None => {
                    let token = base64url(&random());
                    self.tokens.push((token.clone(), pending));
                    token
                }
            },
        };
        let mut out = kind("consent");
        out.set("token", text(&token));
        out.set("model", model);
        Ok(out)
    }

    /// `outstandingToken(candidate)`: the first waiting consent the same as
    /// `candidate`, expired ones dropped on the way.
    fn outstanding_token(&mut self, candidate: &Pending, now_ms: u64) -> Option<usize> {
        self.tokens
            .retain(|(_, pending)| pending.expires_at >= now_ms);
        self.tokens
            .iter()
            .position(|(_, pending)| pending.same(candidate))
    }

    /// `sweepPageTokens()`.
    fn sweep_page_tokens(&mut self, now_ms: u64) {
        self.page_tokens
            .retain(|(_, pending)| pending.expires_at >= now_ms);
    }

    /// `releasePageManifest(token)`: a page's consent spent, however its
    /// request ended.
    pub fn release_page_token(&mut self, token: &str) {
        self.page_tokens.retain(|(t, _)| t != token);
    }

    /// Whether `token` is a page consent waiting for `key`
    /// (`decidePageManifest`'s first check: otherwise `Manifest consent
    /// expired`). The consent read is the one [`ManifestStore::decide`]
    /// takes, the first with that token, so a decide whose `key` isn't its
    /// consent's site is refused even where two consents' tokens were the
    /// same: it would decide the other site under this one's key, out of
    /// that site's turn.
    pub fn page_token_is_for(&mut self, token: &str, key: &JsString, now_ms: u64) -> bool {
        self.sweep_page_tokens(now_ms);
        self.page_tokens
            .iter()
            .find(|(t, _)| t == token)
            .is_some_and(|(_, pending)| pending.origin == *key)
    }

    /// `pruneRecord(origin)`: every capability's projections let go of, and
    /// the record removed.
    fn prune_record<W: World>(
        &mut self,
        world: &mut W,
        key: &JsString,
    ) -> Result<(), ManifestError<W::Error>> {
        let Some(record) = get_mut(self.records_mut()?, key).filter(|record| record.truthy())
        else {
            return Ok(());
        };
        // The live record changes, so the journal shows it so.
        let operations = remove_owners(record, &Capability::ALL);
        self.run_transaction(world, key, None, &operations, Room::Ordinary)
    }

    // --- decide ----------------------------------------------------------------

    /// `decideManifest(token, outcome, { owner })`: `allow` lets the
    /// manifest manage the changed capabilities' projections, `individual`
    /// keeps each to its own prompt (and connects the site), `deny` changes
    /// nothing but drops a first contact's record.
    pub fn decide<W: World>(
        &mut self,
        token: &str,
        outcome: &str,
        owner: Owner,
        world: &mut W,
        now_ms: u64,
    ) -> Result<JsValue, ManifestError<W::Error>> {
        self.recover_pending(world)?;
        let for_page = owner == Owner::Page;
        if for_page {
            self.sweep_page_tokens(now_ms);
        } else if let Some((_, result)) = self.completed.iter().find(|(t, _)| t == token) {
            return Ok(result.clone());
        }
        let pool = if for_page {
            &mut self.page_tokens
        } else {
            &mut self.tokens
        };
        let at = pool.iter().position(|(t, _)| t == token);
        let Some(pending) = at
            .map(|at| pool[at].1.clone())
            .filter(|pending| pending.expires_at >= now_ms)
        else {
            pool.retain(|(t, _)| t != token);
            return Err(Thrown::error("Manifest consent expired").into());
        };
        let outcome = match outcome {
            "allow" => Outcome::Allow,
            "individual" => Outcome::Individual,
            "deny" => Outcome::Deny,
            _ => return Err(Thrown::error("Invalid manifest decision").into()),
        };
        let current = self.record(&pending.origin)?;
        let fingerprint = current
            .and_then(|r| r.get("observed"))
            .and_then(|o| o.get("fingerprint"));
        let fresh = matches!(fingerprint, Some(JsValue::String(f)) if f == pending.fingerprint.as_str())
            && revision_of(current) == pending.base_revision;
        if !fresh {
            self.pool_mut(owner).retain(|(t, _)| t != token);
            return Err(Thrown::error("Manifest consent is stale").into());
        }
        let mut record = current.cloned().unwrap_or_else(new_record);
        let origin = pending.origin.clone();
        let mut operations = Vec::new();
        if outcome != Outcome::Deny {
            if outcome == Outcome::Individual {
                detach_connection(&mut record);
                if !world.connected(&origin) {
                    operations.push(Operation {
                        projection: Projection::Connection,
                        enabled: true,
                    });
                }
            }
            if outcome == Outcome::Allow && pending.changed.iter().any(|c| c.needs_identity()) {
                world.feeds().assert_feed_grantable(&origin)?;
            }
            for capability in &pending.changed {
                let mut decision = object();
                decision.set(
                    "decision",
                    text(if outcome == Outcome::Allow {
                        "managed"
                    } else {
                        "individual"
                    }),
                );
                decision.set("source", text("sheet"));
                decision.set("whyShown", pending.manifest.why(*capability));
                decision.set("decidedAt", time(now_ms));
                if let Some(acknowledged) = record.get_mut("acknowledged") {
                    acknowledged.set(capability.key(), decision);
                }
                if outcome == Outcome::Allow {
                    operations.extend(add_managed_capability(
                        &*world,
                        &origin,
                        &mut record,
                        *capability,
                    ));
                } else {
                    operations.extend(remove_owners(&mut record, &[*capability]));
                }
            }
            if !truthy(record.get("receipts")) {
                record.set("receipts", JsValue::Array(Vec::new()));
            }
            let receipt = receipt(&pending, outcome, now_ms);
            if let Some(JsValue::Array(receipts)) = record.get_mut("receipts") {
                receipts.push(receipt);
                let excess = receipts.len().saturating_sub(MAX_RECEIPTS);
                receipts.drain(..excess);
            }
            record.set("revision", JsValue::Number(pending.base_revision + 1.0));
            self.run_transaction(world, &origin, Some(record), &operations, Room::Ordinary)?;
        } else if pending.first_contact {
            self.run_transaction(world, &origin, None, &[], Room::Ordinary)?;
        }
        let mut result = object();
        result.set("allowed", JsValue::Bool(outcome != Outcome::Deny));
        result.set("mode", text(outcome.key()));
        self.pool_mut(owner).retain(|(t, _)| t != token);
        if !for_page {
            self.completed.push((token.to_owned(), result.clone()));
            if self.completed.len() > MAX_COMPLETED {
                self.completed.remove(0);
            }
        }
        Ok(result)
    }

    fn pool_mut(&mut self, owner: Owner) -> &mut Vec<(String, Pending)> {
        match owner {
            Owner::Page => &mut self.page_tokens,
            Owner::InProcess => &mut self.tokens,
        }
    }

    // --- the chrome's -------------------------------------------------------------

    /// `useIndividual(key, capability)`: a managed capability handed back
    /// to its own prompts. `false` where the site never acknowledged it.
    pub fn use_individual<W: World>(
        &mut self,
        key: &JsString,
        capability: &JsValue,
        world: &mut W,
        now_ms: u64,
    ) -> Result<bool, ManifestError<W::Error>> {
        self.recover_pending(world)?;
        let capability = match capability {
            JsValue::String(c) if c.is_well_formed() => Capability::from_key(c.as_str()),
            _ => None,
        }
        .ok_or_else(|| Thrown::error("Unknown capability"))?;
        let Some(mut record) = self.record(key)?.cloned() else {
            return Ok(false);
        };
        let acknowledged = record
            .get("acknowledged")
            .and_then(|a| a.get(capability.key()))
            .filter(|a| a.truthy())
            .cloned();
        let Some(acknowledged) = acknowledged else {
            return Ok(false);
        };
        detach_connection(&mut record);
        let operations = remove_owners(&mut record, &[capability]);
        let mut decision = spread(&acknowledged);
        decision.set("decision", text("individual"));
        decision.set("decidedAt", time(now_ms));
        if let Some(acknowledged) = record.get_mut("acknowledged") {
            acknowledged.set(capability.key(), decision);
        }
        let revision = revision_of(Some(&record)) + 1.0;
        record.set("revision", JsValue::Number(revision));
        self.run_transaction(world, key, Some(record), &operations, Room::Removal)?;
        Ok(true)
    }

    /// `disconnect(key)`: the record removed, and the feed grant and the
    /// connection revoked.
    pub fn disconnect<W: World>(
        &mut self,
        key: &JsString,
        world: &mut W,
    ) -> Result<bool, ManifestError<W::Error>> {
        self.recover_pending(world)?;
        self.run_transaction(
            world,
            key,
            None,
            &[
                Operation {
                    projection: Projection::FeedGrant,
                    enabled: false,
                },
                Operation {
                    projection: Projection::Connection,
                    enabled: false,
                },
            ],
            Room::Ordinary,
        )?;
        Ok(true)
    }

    /// `getRecord(key)`: a copy of the site's record, or `null`.
    pub fn get_record<W: World>(
        &mut self,
        key: &JsString,
        world: &mut W,
    ) -> Result<JsValue, ManifestError<W::Error>> {
        self.recover_pending(world)?;
        Ok(self.record(key)?.cloned().unwrap_or(JsValue::Null))
    }

    /// `detachManaged(key, projection)`: the user changed a projection a
    /// manifest manages (the feed store's and the Swarm grants' reports):
    /// the record lets go of it and won't take it back. A connection
    /// changed by hand disconnects.
    pub fn detach_managed<W: World>(
        &mut self,
        key: &JsString,
        projection: Projection,
        world: &mut W,
    ) -> Result<(), ManifestError<W::Error>> {
        if projection == Projection::Connection {
            return self.disconnect(key, world).map(drop);
        }
        self.recover_pending(world)?;
        let Some(record) = get_mut(self.records_mut()?, key).filter(|record| record.truthy())
        else {
            return Ok(());
        };
        // The live record changes before its journal, as the reference's.
        if !truthy(record.get("detached")) {
            record.set("detached", object());
        }
        if let Some(detached) = record.get_mut("detached") {
            detached.set(projection.key(), JsValue::Bool(true));
        }
        if truthy(record.get("managed"))
            && let Some(managed) = record.get_mut("managed")
        {
            remove(managed, &JsString::from(projection.key()));
        }
        let revision = revision_of(Some(record)) + 1.0;
        record.set("revision", JsValue::Number(revision));
        let record = record.clone();
        self.run_transaction(world, key, Some(record), &[], Room::Removal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Allow,
    Individual,
    Deny,
}

impl Outcome {
    fn key(self) -> &'static str {
        match self {
            Outcome::Allow => "allow",
            Outcome::Individual => "individual",
            Outcome::Deny => "deny",
        }
    }
}

fn kind(kind: &str) -> JsValue {
    let mut out = object();
    out.set("kind", text(kind));
    out
}

/// `{ managed: {}, acknowledged: {} }`.
fn new_record() -> JsValue {
    let mut record = object();
    record.set("managed", object());
    record.set("acknowledged", object());
    record
}

fn all_projections() -> impl Iterator<Item = Projection> {
    Projection::all()
}

/// `record.detached ||= {}; record.detached.connection = true; delete
/// record.managed?.connection`.
fn detach_connection(record: &mut JsValue) {
    if !truthy(record.get("detached")) {
        record.set("detached", object());
    }
    if let Some(detached) = record.get_mut("detached") {
        detached.set("connection", JsValue::Bool(true));
    }
    if let Some(managed) = record.get_mut("managed") {
        remove(managed, &JsString::from("connection"));
    }
}

/// `record.managed ||= {}`.
fn managed_mut(record: &mut JsValue) -> Option<&mut JsValue> {
    if !truthy(record.get("managed")) {
        record.set("managed", object());
    }
    record.get_mut("managed")
}

/// `removeOwners(record, capabilities)`: each projection's owners less
/// `capabilities`; a projection left with none goes, and is turned off
/// (the identity stays), the connection last.
fn remove_owners(record: &mut JsValue, capabilities: &[Capability]) -> Vec<Operation> {
    let mut operations = Vec::new();
    let Some(managed) = managed_mut(record) else {
        return operations;
    };
    let entries: Vec<(JsString, JsValue)> = props(managed).to_vec();
    for (projection, owners) in entries {
        let remaining: Vec<JsValue> = owners
            .as_array()
            .unwrap_or(&[])
            .iter()
            .filter(|owner| {
                !capabilities
                    .iter()
                    .any(|c| matches!(owner, JsValue::String(o) if o == c.key()))
            })
            .cloned()
            .collect();
        if remaining.is_empty() {
            match Projection::from_key(projection.as_str()) {
                Some(Projection::Identity) | None => {}
                Some(p) => operations.push(Operation {
                    projection: p,
                    enabled: false,
                }),
            }
            remove(managed, &projection);
        } else {
            managed.set(projection, JsValue::Array(remaining));
        }
    }
    // A stable sort, the connection last.
    let (mut rest, connection): (Vec<Operation>, Vec<Operation>) = operations
        .into_iter()
        .partition(|op| op.projection != Projection::Connection);
    rest.extend(connection);
    rest
}

/// `addManagedCapability(origin, record, capability)`: the capability among
/// each of its projections' owners; a projection not on yet (and not
/// detached) owned by it alone, and turned on.
fn add_managed_capability(
    reads: &impl Reads,
    key: &JsString,
    record: &mut JsValue,
    capability: Capability,
) -> Vec<Operation> {
    let mut operations = Vec::new();
    let detached = record.get("detached").cloned();
    let Some(managed) = managed_mut(record) else {
        return operations;
    };
    for projection in capability.projections() {
        if detached
            .as_ref()
            .is_some_and(|d| truthy(d.get(projection.key())))
        {
            continue;
        }
        let owners = managed
            .get(projection.key())
            .filter(|o| o.truthy())
            .and_then(JsValue::as_array)
            .map(<[JsValue]>::to_vec)
            .unwrap_or_default();
        if !owners.is_empty() {
            if !owners
                .iter()
                .any(|o| matches!(o, JsValue::String(s) if s == capability.key()))
            {
                let mut next = owners;
                next.push(text(capability.key()));
                managed.set(projection.key(), JsValue::Array(next));
            }
            continue;
        }
        if !current_value(reads, key, *projection) {
            managed.set(
                projection.key(),
                JsValue::Array(vec![text(capability.key())]),
            );
            operations.push(Operation {
                projection: *projection,
                enabled: true,
            });
        }
    }
    operations
}

/// `currentProjectionValue(origin, projection)`.
fn current_value(reads: &impl Reads, key: &JsString, projection: Projection) -> bool {
    match projection {
        Projection::Connection => reads.connected(key),
        Projection::FeedGrant => reads.feeds().has_feed_grant(key),
        Projection::Identity => reads.feeds().has_identity_mode(key),
        Projection::MessagingGrant => reads.messaging(key),
        Projection::StorageGrant => reads.storage(key),
        Projection::AutoApprove(capability) => reads.auto_approve(key, capability),
    }
}

/// `operations` less those the user's own changes supersede
/// ([`World::superseded`]), whose projections `record` lets go of as the
/// user's change's detach would (`detachManaged`): marked detached, no
/// longer managed.
fn without_superseded<W: World>(
    world: &W,
    origin: &JsString,
    record: &mut Option<JsValue>,
    operations: Vec<Operation>,
) -> Vec<Operation> {
    let (dropped, kept): (Vec<Operation>, Vec<Operation>) = operations
        .into_iter()
        .partition(|operation| world.superseded(origin, *operation));
    if let Some(record) = record.as_mut() {
        for operation in dropped {
            let key = JsString::from(operation.projection.key());
            if !truthy(record.get("detached")) {
                record.set("detached", object());
            }
            if let Some(detached) = record.get_mut("detached") {
                detached.set(key.clone(), JsValue::Bool(true));
            }
            if truthy(record.get("managed"))
                && let Some(managed) = record.get_mut("managed")
            {
                remove(managed, &key);
            }
        }
    }
    kept
}

/// A journal's operations replayed in order ([`ManifestStore::recover_pending`]),
/// what can never be made let go of from `record`.
fn replay_operations<W: World>(
    world: &mut W,
    origin: &JsString,
    record: &mut Option<JsValue>,
    operations: Vec<Operation>,
) -> Result<(), ManifestError<W::Error>> {
    let mut without_identity = false;
    let mut without_connection = false;
    let let_go = |record: &mut Option<JsValue>,
                  projections: &mut dyn Iterator<Item = Projection>| {
        if let Some(managed) = record.as_mut().and_then(|r| r.get_mut("managed")) {
            for projection in projections {
                remove(managed, &JsString::from(projection.key()));
            }
        }
    };
    for operation in operations {
        let needs_identity = operation.enabled && operation.projection.needs_identity();
        if (without_identity && needs_identity) || (without_connection && operation.enabled) {
            continue;
        }
        match apply_operation(world, origin, operation) {
            Err(ManifestError::World(error)) if needs_identity && W::is_feeds_full(&error) => {
                without_identity = true;
                let_go(
                    record,
                    &mut all_projections().filter(|p| p.needs_identity()),
                );
            }
            Err(ManifestError::World(error)) if operation.enabled && W::is_grants_full(&error) => {
                if operation.projection == Projection::Connection {
                    without_connection = true;
                    let_go(record, &mut all_projections());
                } else {
                    let_go(record, &mut std::iter::once(operation.projection));
                }
            }
            other => other?,
        }
    }
    Ok(())
}

/// What takes `projection` back from site `key`, where it still grants:
/// the effect of a manifest's own `enabled: false` for it
/// ([`effect_of`]), none where it grants nothing now. The identity has
/// none: `enabled: false` makes nothing of it.
pub fn take_back(reads: &impl Reads, key: &JsString, projection: Projection) -> Option<Effect> {
    if !current_value(reads, key, projection) {
        return None;
    }
    effect_of(
        reads,
        key,
        Operation {
            projection,
            enabled: false,
        },
    )
}

/// `applyProjectionValue(origin, projection, enabled)`: the effect, if any,
/// read against the state now.
pub fn effect_of(reads: &impl Reads, key: &JsString, operation: Operation) -> Option<Effect> {
    let enabled = operation.enabled;
    match operation.projection {
        Projection::Connection => match (enabled, reads.connected(key)) {
            (true, false) => Some(Effect::Connect),
            (false, true) => Some(Effect::Disconnect),
            _ => None,
        },
        Projection::FeedGrant => Some(Effect::FeedGrant(enabled)),
        Projection::Identity => {
            (enabled && !reads.feeds().has_identity_mode(key)).then_some(Effect::CreateIdentity)
        }
        Projection::MessagingGrant => {
            let applies = if enabled {
                reads.connected(key)
            } else {
                reads.messaging(key)
            };
            applies.then_some(Effect::Messaging(enabled))
        }
        Projection::StorageGrant => {
            let applies = if enabled {
                reads.connected(key)
            } else {
                reads.storage(key)
            };
            applies.then_some(Effect::Storage(enabled))
        }
        Projection::AutoApprove(capability) => reads.connected(key).then_some(Effect::Flag {
            capability,
            enabled,
        }),
    }
}

fn apply_operation<W: World>(
    world: &mut W,
    key: &JsString,
    operation: Operation,
) -> Result<(), ManifestError<W::Error>> {
    match effect_of(&*world, key, operation) {
        Some(effect) => world.apply(key, effect),
        None => Ok(()),
    }
}

/// `buildConsentModel(origin, record, manifest, changed, removed)`.
fn consent_model(
    reads: &impl Reads,
    key: &JsString,
    is_update: bool,
    manifest: &Manifest,
    changed: &[Capability],
    removed: &[Capability],
) -> JsValue {
    let mut out = object();
    out.set("origin", JsValue::String(key.clone()));
    out.set("name", JsValue::String(manifest.name.clone()));
    out.set("description", JsValue::String(manifest.description.clone()));
    out.set(
        "changed",
        JsValue::Array(
            changed
                .iter()
                .map(|c| {
                    let mut row = object();
                    row.set("key", text(c.key()));
                    row.set("label", text(c.label()));
                    row.set("detail", text(c.detail()));
                    row.set("why", manifest.why(*c));
                    row
                })
                .collect(),
        ),
    );
    out.set(
        "removed",
        JsValue::Array(
            removed
                .iter()
                .map(|c| {
                    let mut row = object();
                    row.set("key", text(c.key()));
                    row.set("label", text(c.label()));
                    row
                })
                .collect(),
        ),
    );
    let identity = changed.iter().any(|c| c.needs_identity());
    let has_identity = reads.feeds().has_identity_mode(key);
    out.set("createsIdentity", JsValue::Bool(identity && !has_identity));
    out.set("preservedIdentity", JsValue::Bool(identity && has_identity));
    out.set("isUpdate", JsValue::Bool(is_update));
    out
}

/// A decision's receipt.
fn receipt(pending: &Pending, outcome: Outcome, now_ms: u64) -> JsValue {
    let mut receipt = object();
    receipt.set("decidedAt", time(now_ms));
    receipt.set(
        "outcome",
        text(if outcome == Outcome::Allow {
            "managed"
        } else {
            "individual"
        }),
    );
    receipt.set("originShown", JsValue::String(pending.origin.clone()));
    receipt.set(
        "manifestNameShown",
        JsValue::String(pending.manifest.name.clone()),
    );
    receipt.set(
        "manifestDescriptionShown",
        JsValue::String(pending.manifest.description.clone()),
    );
    receipt.set(
        "rows",
        JsValue::Array(
            pending
                .changed
                .iter()
                .map(|c| {
                    let mut row = object();
                    row.set("capability", text(c.key()));
                    row.set("browserLabelVersion", JsValue::Number(1.0));
                    row.set("whyShown", pending.manifest.why(*c));
                    row
                })
                .collect(),
        ),
    );
    receipt.set("rawHash", text(&pending.raw_hash));
    receipt
}

// --- the manifest ---------------------------------------------------------------

/// `bzz://${url.host}/`, where each [`ManifestFile`] is, for a committed
/// URL that the WHATWG parser reads as `bzz:`; `None` for any other
/// (`unsupported`). Nothing of the URL's path is kept.
fn manifest_base(committed_url: &str) -> Option<String> {
    let url = url::Url::parse(committed_url).ok()?;
    if url.scheme() != "bzz" {
        return None;
    }
    let host = url.host_str().unwrap_or("");
    let host = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    Some(format!("bzz://{host}/"))
}

/// `discoverFile`'s verdict on a file's fetch, its manifest held to
/// `schema`.
fn discover(fetched: Fetched<'_>, schema: &str) -> Discovered {
    let (status, body) = match fetched {
        Fetched::Failed => return Discovered::Unresolved,
        Fetched::Answered { status, body } => (status, body),
    };
    if status == 404 {
        return Discovered::Absent;
    }
    if !(200..=299).contains(&status) {
        return if (400..500).contains(&status) {
            Discovered::Invalid
        } else {
            Discovered::Unresolved
        };
    }
    match read_manifest(body, schema) {
        Some(found) => Discovered::Found(found),
        None => Discovered::Invalid,
    }
}

/// `readLimitedJson` and `validateManifest(value, schema)` over the body.
fn read_manifest(body: &[u8], schema: &str) -> Option<Found> {
    if body.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    // `new TextDecoder('utf-8', { fatal: true })`: a byte-order mark
    // dropped, any bad sequence refused.
    let text = std::str::from_utf8(crate::js::strip_bom(body)).ok()?;
    let value = fc_json::parse(text).ok()?;
    let manifest = validate_manifest(&value, schema).ok()?;
    let raw_hash = hex(&Sha256::digest(body));
    let fingerprint = fingerprint(&manifest);
    Some(Found {
        manifest,
        raw_hash,
        fingerprint,
    })
}

/// `fingerprint(manifest)`: SHA-256 of `JSON.stringify({ schema,
/// capabilities: keys sorted })`, the reasons left out. The schema is
/// [`FINGERPRINT_SCHEMA`] for either file's.
fn fingerprint(manifest: &Manifest) -> String {
    let mut keys: Vec<&str> = manifest.capabilities.iter().map(|(c, _)| c.key()).collect();
    // Every key is ASCII: JavaScript's default sort is byte order here.
    keys.sort_unstable();
    let mut value = object();
    value.set("schema", text(FINGERPRINT_SCHEMA));
    value.set(
        "capabilities",
        JsValue::Array(keys.into_iter().map(text).collect()),
    );
    hex(&Sha256::digest(value.stringify().as_bytes()))
}

/// The schema a manifest fingerprints as, from either file
/// (`FINGERPRINT_SCHEMA_ALIASES[manifest.schema] || manifest.schema`): both
/// are the same v1 format, so a record written before #1160, or from the
/// other file, still matches, and a sheet shown from one file is still
/// decided after the site moves to the other.
const FINGERPRINT_SCHEMA: &str = "freedom-manifest/1";

/// `validateManifest(value, schema)`, with its refusal's text.
fn validate_manifest(value: &JsValue, schema: &str) -> Result<Manifest, String> {
    exact_keys(
        value,
        &["schema", "name", "description", "capabilities"],
        "manifest",
    )?;
    if !matches!(value.get("schema"), Some(JsValue::String(s)) if s == schema) {
        return Err("unsupported manifest schema".into());
    }
    let name = safe_text(value.get("name"), 32)
        .filter(|name| !crate::js::trim(name).is_empty())
        .ok_or("invalid manifest name")?;
    let description = match value.get("description") {
        None => JsString::from(""),
        Some(d) => safe_text(Some(d), 160).ok_or("invalid manifest description")?,
    };
    let capabilities = value.get("capabilities").unwrap_or(&UNDEFINED);
    exact_keys(capabilities, &["swarm"], "capabilities")?;
    let swarm = capabilities.get("swarm").unwrap_or(&UNDEFINED);
    let keys = Capability::ALL.map(Capability::key);
    exact_keys(swarm, &keys, "capabilities.swarm")?;
    if props(swarm).is_empty() {
        return Err("capabilities.swarm must not be empty".into());
    }
    let mut rows = Vec::new();
    for capability in Capability::ALL {
        let Some(row) = swarm.get(capability.key()) else {
            continue;
        };
        exact_keys(row, &["why"], &format!("capability {}", capability.key()))?;
        let why = safe_text(row.get("why"), 140)
            .filter(|why| !crate::js::trim(why).is_empty())
            .ok_or_else(|| format!("invalid reason for {}", capability.key()))?;
        rows.push((capability, why));
    }
    Ok(Manifest {
        name,
        // `value.description || ''`.
        description,
        capabilities: rows,
    })
}

/// `assertExactKeys(value, allowed, label)`.
fn exact_keys(value: &JsValue, allowed: &[&str], label: &str) -> Result<(), String> {
    let JsValue::Object(props) = value else {
        return Err(format!("{label} must be an object"));
    };
    for (key, _) in props {
        if !allowed.iter().any(|a| key == *a) {
            return Err(format!("{label} contains unknown field: {}", key.as_str()));
        }
    }
    Ok(())
}

/// The text, unless `hasUnsafeText(value, max)`: not a string, more than
/// `max` code points (a lone surrogate is one), or a C0 or C1 control, a
/// bidirectional override or isolate, or a line or paragraph separator.
fn safe_text(value: Option<&JsValue>, max: usize) -> Option<JsString> {
    let Some(JsValue::String(s)) = value else {
        return None;
    };
    let mut count = 0usize;
    for decoded in char::decode_utf16(s.units()) {
        count += 1;
        let code = match decoded {
            Ok(c) => u32::from(c),
            Err(lone) => u32::from(lone.unpaired_surrogate()),
        };
        let unsafe_char = code <= 0x1f
            || (0x7f..=0x9f).contains(&code)
            || (0x202a..=0x202e).contains(&code)
            || code == 0x2028
            || code == 0x2029
            || (0x2066..=0x2069).contains(&code);
        if unsafe_char {
            return None;
        }
    }
    (count <= max).then(|| s.clone())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// `Buffer.toString('base64url')`: no padding.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_is_node_s() {
        // Node: Buffer.from([0xfb, 0xff, 0xfe, 1]).toString('base64url')
        assert_eq!(base64url(&[0xfb, 0xff, 0xfe, 1]), "-__-AQ");
        assert_eq!(base64url(&[0; 24]).len(), 32);
        assert_eq!(base64url(b"Ma"), "TWE");
    }

    #[test]
    fn manifests_as_validate_manifest_reads_them() {
        let ok =
            |text: &str| validate_manifest(&fc_json::parse(text).unwrap(), "freedom-manifest/1");
        let base = "{\"schema\":\"freedom-manifest/1\",\"name\":\"N\",\"capabilities\":{\"swarm\":{\"publish\":{\"why\":\"w\"}}}}";
        let manifest = ok(base).unwrap();
        assert_eq!(manifest.description, "");
        assert!(ok("[]").is_err());
        assert!(
            ok(
                "{\"schema\":\"freedom-manifest/1\",\"name\":\"N\",\"capabilities\":{\"swarm\":{}}}"
            )
            .is_err()
        );
        assert!(ok("{\"schema\":\"freedom-manifest/1\",\"name\":\" \",\"capabilities\":{\"swarm\":{\"publish\":{\"why\":\"w\"}}}}").is_err());
        assert!(ok("{\"schema\":\"freedom-manifest/1\",\"name\":\"N\",\"x\":1,\"capabilities\":{\"swarm\":{\"publish\":{\"why\":\"w\"}}}}").is_err());
        assert!(ok("{\"schema\":\"freedom-manifest/1\",\"name\":\"N\\u202e\",\"capabilities\":{\"swarm\":{\"publish\":{\"why\":\"w\"}}}}").is_err());
        // 32 code points, a lone surrogate one of them, is the most.
        let name = format!("{}\\ud800", "n".repeat(31));
        assert!(ok(&base.replace("\"N\"", &format!("\"{name}\""))).is_ok());
        let name = format!("{}\\ud800", "n".repeat(32));
        assert!(ok(&base.replace("\"N\"", &format!("\"{name}\""))).is_err());
        // A byte-order mark is dropped; bad UTF-8 refused.
        let mut bom = b"\xef\xbb\xbf".to_vec();
        bom.extend_from_slice(base.as_bytes());
        assert!(read_manifest(&bom, "freedom-manifest/1").is_some());
        assert!(read_manifest(&[b'"', 0xff, b'"'], "freedom-manifest/1").is_none());
        // Each file has its own schema (#1160).
        assert_eq!(
            ok(&base.replace("freedom-manifest/1", "swarm-manifest/1")).unwrap_err(),
            "unsupported manifest schema"
        );
        let swarm = base.replace("freedom-manifest/1", "swarm-manifest/1");
        assert!(validate_manifest(&fc_json::parse(&swarm).unwrap(), "swarm-manifest/1").is_ok());
        assert!(read_manifest(base.as_bytes(), "swarm-manifest/1").is_none());
    }

    #[test]
    fn manifest_bases_as_new_url_reads_them() {
        assert_eq!(
            manifest_base("bzz://abc/index.html").as_deref(),
            Some("bzz://abc/")
        );
        assert_eq!(
            manifest_base("BZZ://Host:8080/x").as_deref(),
            Some("bzz://Host:8080/")
        );
        // Nothing of the path is kept: no file but the two at the root.
        assert_eq!(
            manifest_base("bzz://abc/../../etc/passwd?q#f").as_deref(),
            Some("bzz://abc/")
        );
        assert_eq!(
            manifest_base("bzz://abc/%2e%2e/x").as_deref(),
            Some("bzz://abc/")
        );
        assert_eq!(manifest_base("https://abc/"), None);
        assert_eq!(manifest_base("not a url"), None);
    }

    /// Each projection and each capability numbered, by a match with no
    /// wildcard: a variant added to either won't compile here until it is
    /// numbered, and then `every_projection_is_in_all` fails until
    /// `Projection::all()` (and so a disconnect's take-back, D17) and
    /// `Capability::ALL` name it.
    fn number(projection: Projection) -> usize {
        let capability = |capability: Capability| match capability {
            Capability::Publish => 0,
            Capability::Feeds => 1,
            Capability::Signing => 2,
            Capability::Messaging => 3,
            Capability::Storage => 4,
        };
        match projection {
            Projection::Connection => 0,
            Projection::Identity => 1,
            Projection::FeedGrant => 2,
            Projection::MessagingGrant => 3,
            Projection::StorageGrant => 4,
            Projection::AutoApprove(c) => 5 + capability(c),
        }
    }

    /// The numbers [`number`] gives: 5 projections and 5 rules.
    const PROJECTIONS: usize = 10;

    /// `Projection::all()` names every projection once, and `from_key`
    /// reads each back from its key: what a disconnect's take-back (D17)
    /// goes over can't miss one a manifest can manage, the storage grant
    /// and its rule among them.
    #[test]
    fn every_projection_is_in_all() {
        let mut seen = [0usize; PROJECTIONS];
        for projection in Projection::all() {
            seen[number(projection)] += 1;
            assert_eq!(
                Projection::from_key(projection.key()),
                Some(projection),
                "{projection:?}"
            );
        }
        assert_eq!(seen, [1; PROJECTIONS], "each projection once");
        let mut rules = [0usize; 5];
        for capability in Capability::ALL {
            rules[number(Projection::AutoApprove(capability)) - 5] += 1;
        }
        assert_eq!(rules, [1; 5], "each capability once");
        assert!(Projection::all().any(|p| p == Projection::StorageGrant));
        assert!(Projection::all().any(|p| p == Projection::AutoApprove(Capability::Storage)));
    }

    #[test]
    fn both_files_fingerprint_as_the_original_schema() {
        let caps = "{\"swarm\":{\"publish\":{\"why\":\"w\"},\"feeds\":{\"why\":\"f\"}}}";
        let text = |schema: &str| {
            format!("{{\"schema\":\"{schema}\",\"name\":\"N\",\"capabilities\":{caps}}}")
        };
        let new = read_manifest(text("swarm-manifest/1").as_bytes(), "swarm-manifest/1").unwrap();
        let old =
            read_manifest(text("freedom-manifest/1").as_bytes(), "freedom-manifest/1").unwrap();
        // Node: sha256(JSON.stringify({ schema: 'freedom-manifest/1',
        // capabilities: ['feeds', 'publish'] })).
        let before = hex(&Sha256::digest(
            b"{\"schema\":\"freedom-manifest/1\",\"capabilities\":[\"feeds\",\"publish\"]}",
        ));
        assert_eq!(new.fingerprint, before);
        assert_eq!(old.fingerprint, before);
        assert_ne!(new.raw_hash, old.raw_hash, "the bytes' hash is each file's");
    }

    #[test]
    fn remove_owners_turns_the_connection_off_last() {
        let mut record = fc_json::parse(
            "{\"managed\":{\"connection\":[\"publish\"],\"autoApprove.publish\":[\"publish\"],\"identity\":[\"feeds\"],\"feedGrant\":[\"feeds\",\"signing\"]},\"acknowledged\":{}}",
        )
        .unwrap();
        let ops = remove_owners(&mut record, &[Capability::Publish, Capability::Feeds]);
        let keys: Vec<(&str, bool)> = ops
            .iter()
            .map(|op| (op.projection.key(), op.enabled))
            .collect();
        assert_eq!(
            keys,
            [("autoApprove.publish", false), ("connection", false)]
        );
        assert_eq!(
            record.get("managed").unwrap().stringify(),
            "{\"feedGrant\":[\"signing\"]}"
        );
    }

    use super::super::feeds::Source;
    use std::collections::BTreeMap;

    const NOW: u64 = 1_767_225_600_123;
    const SITE: &str = "bzz://5a5a";
    const URL: &str = "bzz://5a5a/index.html";

    fn manifest(capabilities: &[&str]) -> String {
        let rows: Vec<String> = capabilities
            .iter()
            .map(|c| format!("\"{c}\":{{\"why\":\"To {c}\"}}"))
            .collect();
        format!(
            "{{\"schema\":\"freedom-manifest/1\",\"name\":\"N\",\"capabilities\":{{\"swarm\":{{{}}}}}}}",
            rows.join(",")
        )
    }

    /// A world: the grants as flags, the feed store, the files, and a
    /// write that can be made to fail.
    #[derive(Default)]
    struct TestWorld {
        connected: BTreeMap<String, (bool, Vec<Capability>)>,
        storage: Vec<String>,
        feeds: FeedStore,
        files: BTreeMap<&'static str, String>,
        saves: Vec<Save>,
        fail_saves: bool,
        effects: Vec<Effect>,
        /// The other stores couldn't take a transaction's operations.
        refuse_preflight: bool,
    }

    impl Reads for TestWorld {
        fn connected(&self, key: &JsString) -> bool {
            self.connected.contains_key(key.as_str())
        }
        fn messaging(&self, key: &JsString) -> bool {
            self.connected.get(key.as_str()).is_some_and(|g| g.0)
        }
        fn storage(&self, key: &JsString) -> bool {
            self.storage.iter().any(|k| k == key.as_str())
        }
        fn auto_approve(&self, key: &JsString, capability: Capability) -> bool {
            self.connected
                .get(key.as_str())
                .is_some_and(|g| g.1.contains(&capability))
        }
        fn feeds(&self) -> &FeedStore {
            &self.feeds
        }
    }

    impl World for TestWorld {
        type Error = &'static str;
        fn preflight(
            &self,
            _key: &JsString,
            _operations: &[Operation],
        ) -> Result<(), ManifestError<&'static str>> {
            if self.refuse_preflight {
                return Err(ManifestError::World("full"));
            }
            Ok(())
        }
        fn apply(
            &mut self,
            key: &JsString,
            effect: Effect,
        ) -> Result<(), ManifestError<&'static str>> {
            self.effects.push(effect);
            let k = key.as_str().to_owned();
            match effect {
                Effect::Connect => {
                    self.connected.insert(k, (false, Vec::new()));
                }
                Effect::Disconnect => {
                    self.connected.remove(&k);
                }
                Effect::Flag {
                    capability,
                    enabled,
                } => {
                    let grant = self.connected.entry(k).or_default();
                    grant.1.retain(|c| *c != capability);
                    if enabled {
                        grant.1.push(capability);
                    }
                }
                Effect::Messaging(on) => self.connected.entry(k).or_default().0 = on,
                Effect::Storage(on) => {
                    self.storage.retain(|s| *s != k);
                    if on {
                        self.storage.push(k);
                    }
                }
                Effect::FeedGrant(on) => {
                    let changed = if on {
                        self.feeds.grant_feed_access(key, Source::Manifest)
                    } else {
                        self.feeds.revoke_feed_access(key, Source::Manifest)
                    };
                    changed.map_err(|e| match e {
                        super::super::StoreError::Thrown(t) => ManifestError::Thrown(t),
                        super::super::StoreError::Full => ManifestError::Full,
                    })?;
                }
                Effect::CreateIdentity => {
                    let mut options = object();
                    options.set("activate", JsValue::Bool(true));
                    self.feeds
                        .create_app_scoped_identity(key, &options, Source::Manifest, NOW)
                        .map_err(|_| ManifestError::World("identity"))?;
                }
            }
            Ok(())
        }
        fn save(&mut self, save: &Save) -> Result<(), &'static str> {
            if self.fail_saves {
                return Err("disk full");
            }
            if save.backup
                && let Some(current) = self.files.get(FILE_NAME).cloned()
            {
                self.files.insert(BACKUP_NAME, current);
            }
            self.files.insert(FILE_NAME, save.text.clone());
            self.saves.push(save.clone());
            Ok(())
        }
    }

    fn loaded(world: &TestWorld) -> ManifestStore {
        let mut store = ManifestStore::new();
        let file = match world.files.get(FILE_NAME) {
            Some(text) => FileRead::Bytes(text.clone().into_bytes()),
            None => FileRead::Missing,
        };
        let backup = world.files.get(BACKUP_NAME).cloned();
        store
            .load(&file, || FileRead::found(backup.map(String::into_bytes)))
            .unwrap();
        store
    }

    fn site() -> JsString {
        JsString::from(SITE)
    }

    /// A check to its consent: the token.
    fn consent(
        store: &mut ManifestStore,
        world: &mut TestWorld,
        caps: &[&str],
        owner: Owner,
        seed: u8,
    ) -> String {
        let CheckStep::Fetch(fetch) = store.check(&site(), URL, true, owner, world, NOW).unwrap()
        else {
            panic!("a fetch");
        };
        // No swarm-manifest.json: freedom-manifest.json is read.
        let missing = Fetched::Answered {
            status: 404,
            body: b"Not Found",
        };
        let CheckStep::Fetch(fetch) = store
            .check_fetched(fetch, missing, world, NOW, || panic!("no token yet"))
            .unwrap()
        else {
            panic!("the next file's fetch");
        };
        let body = manifest(caps);
        let CheckStep::Done(answer) = store
            .check_fetched(
                fetch,
                Fetched::Answered {
                    status: 200,
                    body: body.as_bytes(),
                },
                world,
                NOW,
                || [seed; 24],
            )
            .unwrap()
        else {
            panic!("an answer");
        };
        assert_eq!(
            answer.get("kind").and_then(JsValue::as_str),
            Some("consent")
        );
        answer
            .get("token")
            .and_then(JsValue::as_str)
            .unwrap()
            .to_owned()
    }

    /// `discover`'s loop over the two files (#1160), one answer at a time.
    #[test]
    fn the_lookup_reads_swarm_manifest_json_first() {
        let mut world = TestWorld::default();
        let mut store = loaded(&world);
        let CheckStep::Fetch(first) = store
            .check(&site(), URL, true, Owner::Page, &mut world, NOW)
            .unwrap()
        else {
            panic!("a fetch");
        };
        assert_eq!(first.url, "bzz://5a5a/swarm-manifest.json");
        assert_eq!(first.file, ManifestFile::Swarm);
        fn answered(status: u16, body: &[u8]) -> Fetched<'_> {
            Fetched::Answered { status, body }
        }
        let valid = manifest(&["publish"]).replace("freedom-manifest/1", "swarm-manifest/1");
        // Valid, or a failed fetch: the lookup ends at the first file.
        assert_eq!(first.next(answered(200, valid.as_bytes())), None);
        assert_eq!(first.next(answered(503, b"")), None);
        assert_eq!(first.next(Fetched::Failed), None);
        // Missing or invalid (the old schema, an error document, a 4xx):
        // freedom-manifest.json is next.
        let old_schema = manifest(&["publish"]);
        for fetched in [
            answered(404, b"Not Found"),
            answered(200, old_schema.as_bytes()),
            answered(200, b"<!doctype html>"),
            answered(403, b""),
        ] {
            let next = first.next(fetched).unwrap();
            assert_eq!(next.url, "bzz://5a5a/freedom-manifest.json");
            assert_eq!(next.file, ManifestFile::Freedom);
            // The last file: nothing after it.
            assert_eq!(next.next(answered(404, b"")), None);
        }
        // Neither valid: the first file that isn't missing decides.
        fn reason(
            store: &mut ManifestStore,
            world: &mut TestWorld,
            new: Fetched<'_>,
            old: Fetched<'_>,
        ) -> Option<String> {
            let CheckStep::Fetch(first) = store
                .check(&site(), URL, true, Owner::Page, world, NOW)
                .unwrap()
            else {
                panic!("a fetch");
            };
            let CheckStep::Fetch(second) = store
                .check_fetched(first, new, world, NOW, || panic!("no token"))
                .unwrap()
            else {
                panic!("the next file's fetch");
            };
            let CheckStep::Done(answer) = store
                .check_fetched(second, old, world, NOW, || panic!("no token"))
                .unwrap()
            else {
                panic!("an answer");
            };
            answer
                .get("reason")
                .and_then(JsValue::as_str)
                .map(str::to_owned)
        }
        let (store, world) = (&mut store, &mut world);
        let missing = answered(404, b"");
        assert_eq!(
            reason(store, world, answered(403, b""), missing).as_deref(),
            Some("invalid")
        );
        assert_eq!(
            reason(store, world, missing, answered(200, b"{")).as_deref(),
            Some("invalid")
        );
        assert_eq!(
            reason(store, world, missing, missing).as_deref(),
            Some("absent")
        );
        // The old file with the new schema is invalid.
        assert_eq!(
            reason(store, world, missing, answered(200, valid.as_bytes())).as_deref(),
            Some("invalid")
        );
    }

    #[test]
    fn a_store_read_from_its_backup_keeps_it_at_the_first_write() {
        let mut world = TestWorld::default();
        world.files.insert(FILE_NAME, "{".to_owned());
        world
            .files
            .insert(BACKUP_NAME, "{\"version\":1,\"records\":{}}".to_owned());
        let mut store = loaded(&world);
        store.disconnect(&site(), &mut world).unwrap();
        let backups: Vec<bool> = world.saves.iter().map(|s| s.backup).collect();
        assert_eq!(backups, [false, true]);
    }

    #[test]
    fn consents_coalesce_in_process_and_never_for_a_page() {
        let mut world = TestWorld::default();
        let mut store = loaded(&world);
        let first = consent(&mut store, &mut world, &["publish"], Owner::InProcess, 1);
        let second = consent(&mut store, &mut world, &["publish"], Owner::InProcess, 2);
        assert_eq!(first, second, "the same state shares one consent");
        let decided = store
            .decide(&first, "deny", Owner::InProcess, &mut world, NOW)
            .unwrap();
        // A decided in-process consent is replayed.
        assert_eq!(
            store
                .decide(&first, "allow", Owner::InProcess, &mut world, NOW)
                .unwrap(),
            decided
        );
        // A page's consent is its own, and spent once decided.
        let a = consent(&mut store, &mut world, &["publish"], Owner::Page, 3);
        let b = consent(&mut store, &mut world, &["publish"], Owner::Page, 4);
        assert_ne!(a, b);
        assert!(store.page_token_is_for(&a, &site(), NOW));
        assert!(!store.page_token_is_for(&a, &JsString::from("bzz://other"), NOW));
        store.release_page_token(&a);
        assert!(!store.page_token_is_for(&a, &site(), NOW));
        let err = store
            .decide(&a, "deny", Owner::Page, &mut world, NOW)
            .unwrap_err();
        assert_eq!(
            err,
            ManifestError::Thrown(Thrown::error("Manifest consent expired"))
        );
        // Past its time, too.
        let err = store
            .decide(&b, "deny", Owner::Page, &mut world, NOW + TOKEN_TTL_MS + 1)
            .unwrap_err();
        assert_eq!(
            err,
            ManifestError::Thrown(Thrown::error("Manifest consent expired"))
        );
    }

    #[test]
    fn page_consents_are_bounded() {
        let mut world = TestWorld::default();
        let mut store = loaded(&world);
        let first = consent(&mut store, &mut world, &["publish"], Owner::Page, 0);
        for seed in 1..=MAX_PAGE_TOKENS as u8 {
            consent(&mut store, &mut world, &["publish"], Owner::Page, seed);
        }
        assert_eq!(store.page_tokens.len(), MAX_PAGE_TOKENS);
        assert!(
            !store.page_token_is_for(&first, &site(), NOW),
            "the oldest went"
        );
    }

    #[test]
    fn unresolved_checks_back_off() {
        let mut world = TestWorld::default();
        let mut store = loaded(&world);
        let mut now = NOW;
        let mut retries = Vec::new();
        for _ in 0..5 {
            let CheckStep::Fetch(fetch) = store
                .check(&site(), URL, true, Owner::Page, &mut world, now)
                .unwrap()
            else {
                panic!("a fetch");
            };
            // A failed fetch of the first file ends the lookup.
            let CheckStep::Done(answer) = store
                .check_fetched(fetch, Fetched::Failed, &mut world, now, || [0; 24])
                .unwrap()
            else {
                panic!("an answer");
            };
            let JsValue::Number(retry) = answer.get("retryAt").cloned().unwrap() else {
                panic!()
            };
            retries.push(retry as u64 - now);
            // Within the backoff: no fetch.
            let within = store
                .check(&site(), URL, true, Owner::Page, &mut world, now + 1)
                .unwrap();
            assert!(matches!(within, CheckStep::Done(_)));
            now = retry as u64;
        }
        assert_eq!(retries, [2_000, 10_000, 30_000, 60_000, 60_000]);
        assert!(world.saves.is_empty(), "nothing written");
    }

    /// Eleventh look, the transaction's own guard: a transaction for
    /// another site on a store holding a journal replays that journal
    /// first, its effects made and its record committed, and never writes
    /// its own over it.
    #[test]
    fn a_transaction_replays_a_waiting_journal_before_its_own() {
        let mut world = TestWorld::default();
        world.files.insert(
            FILE_NAME,
            format!(
                "{{\"version\":1,\"records\":{{\"bzz://6b6b\":{{\"acknowledged\":{{}},\"revision\":1}}}},\"pending\":{{\"origin\":\"{SITE}\",\"record\":{{\"managed\":{{\"connection\":[\"publish\"]}},\"acknowledged\":{{}},\"revision\":2}},\"operations\":[{{\"projection\":\"connection\",\"enabled\":true}}]}}}}"
            ),
        );
        let mut store = loaded(&world);
        assert!(store.pending_journal());
        let other = JsString::from("bzz://6b6b");
        store
            .run_transaction(&mut world, &other, None, &[], Room::Ordinary)
            .unwrap();
        assert_eq!(world.effects, [Effect::Connect], "the journal's, first");
        assert!(!store.pending_journal());
        let record = store.record::<()>(&site()).unwrap().cloned().unwrap();
        assert_eq!(record.get("revision"), Some(&JsValue::Number(2.0)));
        assert!(store.record::<()>(&other).unwrap().is_none(), "its own");
        assert!(!world.files[FILE_NAME].contains("pending"));
    }

    #[test]
    fn a_journal_is_replayed_without_an_unavailable_identity_s_grants() {
        let mut world = TestWorld::default();
        let eth = "{\"version\":2,\"nextPublisherKeyIndex\":0,\"origins\":{\"bzz://5a5a\":{\"activeIdentityId\":\"e\",\"identities\":{\"e\":{\"id\":\"e\",\"mode\":\"ethereum-wallet\"}}}}}";
        world.feeds = FeedStore::load(Some(eth.as_bytes()), NOW, |_| false).store;
        world.files.insert(
            FILE_NAME,
            "{\"version\":1,\"records\":{},\"pending\":{\"origin\":\"bzz://5a5a\",\"record\":{\"managed\":{\"connection\":[\"feeds\"],\"feedGrant\":[\"feeds\"]},\"acknowledged\":{}},\"operations\":[{\"projection\":\"connection\",\"enabled\":true},{\"projection\":\"feedGrant\",\"enabled\":true}]}}".to_owned(),
        );
        let mut store = loaded(&world);
        let record = store.get_record(&site(), &mut world).unwrap();
        assert_eq!(world.effects, [Effect::Connect]);
        assert_eq!(
            record.get("managed").unwrap().stringify(),
            "{\"connection\":[\"feeds\"]}"
        );
        assert!(!world.files[FILE_NAME].contains("pending"));
    }

    #[test]
    fn a_failed_write_unloads_the_store() {
        let mut world = TestWorld::default();
        let mut store = loaded(&world);
        world.fail_saves = true;
        let err = store.disconnect(&site(), &mut world).unwrap_err();
        assert_eq!(err, ManifestError::World("disk full"));
        assert!(!store.is_loaded());
        assert_eq!(
            store.get_record(&site(), &mut world),
            Err(ManifestError::NotLoaded)
        );
    }

    /// A store at its bound: a transaction whose committed store would
    /// pass it (a decision's new record) is refused before its journal is
    /// saved, nothing made; one that removes (a disconnect) has room for
    /// its journal past the bound, commits within it, and the file holding
    /// that journal still reads.
    #[test]
    fn a_store_at_the_bound_refuses_growth_and_takes_a_disconnect() {
        let mut world = TestWorld::default();
        let mut big = String::from("{\"version\":1,\"records\":{},\"pad\":\"");
        big.push_str(&"x".repeat(MAX_FILE_BYTES - 64));
        big.push_str("\"}");
        world.files.insert(FILE_NAME, big);
        let mut store = loaded(&world);
        assert_eq!(store.disconnect(&site(), &mut world), Ok(true));
        assert_eq!(world.saves.len(), 2, "the journal, then the commit");
        assert!(world.saves[0].text.len() > MAX_FILE_BYTES);
        assert!(world.saves[0].text.len() <= MAX_JOURNAL_FILE_BYTES);
        assert!(world.saves[1].text.len() <= MAX_FILE_BYTES);
        assert!(
            read_doc(world.saves[0].text.as_bytes()).is_some(),
            "with its journal"
        );
        let unjournaled = world.saves[0].text.replace("\"pending\"", "\"pendinG\"");
        assert!(
            read_doc(unjournaled.as_bytes()).is_none(),
            "past the bound, no journal"
        );
        // A record the store's bound can't hold is refused before any save:
        // the check's first write past it.
        let saves = world.saves.len();
        let mut store = loaded(&world);
        let CheckStep::Fetch(fetch) = store
            .check(&site(), URL, true, Owner::InProcess, &mut world, NOW)
            .unwrap()
        else {
            panic!("a fetch");
        };
        let missing = Fetched::Answered {
            status: 404,
            body: b"",
        };
        let CheckStep::Fetch(fetch) = store
            .check_fetched(fetch, missing, &mut world, NOW, || panic!("no token yet"))
            .unwrap()
        else {
            panic!("the next file's fetch");
        };
        let body = manifest(&["publish"]);
        let answered = Fetched::Answered {
            status: 200,
            body: body.as_bytes(),
        };
        let refused = store.check_fetched(fetch, answered, &mut world, NOW, || [1; 24]);
        assert_eq!(refused.unwrap_err(), ManifestError::Full);
        assert_eq!(world.saves.len(), saves, "nothing saved");
    }

    /// Sixth look: the committed-size check alone. A decision on a site's
    /// existing record (the one its check saved) on a store a few bytes
    /// under the bound: the record it commits takes the store past it, so
    /// it is refused before its journal is saved, which would fit
    /// (`MAX_JOURNAL_FILE_BYTES`): no save, no effect, the store left to
    /// read its file again. The same decision on the store without the
    /// padding is made.
    #[test]
    fn a_decision_that_grows_a_record_past_the_bound_is_refused_before_its_journal() {
        let decide_on = |pad: Option<usize>| {
            let mut world = TestWorld::default();
            let mut store = loaded(&world);
            let token = consent(&mut store, &mut world, &["publish"], Owner::InProcess, 1);
            let record = store.record::<()>(&site()).unwrap().cloned();
            assert!(record.is_some(), "the check saved the site's record");
            if let Some(under) = pad {
                let doc = store.doc_mut::<()>().unwrap();
                doc.set("pad", JsValue::String(JsString::from("")));
                let bare = doc.stringify_pretty().len();
                let fill = MAX_FILE_BYTES - under - bare;
                doc.set("pad", JsValue::String(JsString::from("x".repeat(fill))));
                assert_eq!(doc.stringify_pretty().len(), MAX_FILE_BYTES - under);
            }
            let saves = world.saves.len();
            let decided = store.decide(&token, "allow", Owner::InProcess, &mut world, NOW);
            (
                decided.map(drop),
                world.saves.len() - saves,
                world.effects,
                store,
            )
        };
        let (decided, saves, effects, _) = decide_on(None);
        assert_eq!(decided, Ok(()));
        assert_eq!(saves, 2, "the journal, then the commit");
        assert!(!effects.is_empty(), "the publish rule, made");
        let (decided, saves, effects, store) = decide_on(Some(16));
        assert_eq!(decided, Err(ManifestError::Full));
        assert_eq!(saves, 0, "no journal saved");
        assert!(effects.is_empty(), "nothing made");
        assert!(!store.is_loaded(), "the file read again at the next op");
    }

    /// Sixth look: the bound counts the store as the core writes it. A
    /// compact file within the bound that passes it once written, and a
    /// journal another writer made whose commit would pass it, are read as
    /// files that don't parse: the backup, else unreadable. The journal's
    /// excess sits wholly in its valid replacement record, the store beside
    /// it small (seventh look), so measuring without the journal, or
    /// dropping it, would let it pass. A journal past the bound whose commit
    /// fits reads.
    #[test]
    fn a_store_the_core_could_not_write_reads_as_damaged() {
        // 200,000 zeros: two bytes each compact, seven written.
        let zeros = vec!["0"; 200_000].join(",");
        let compact = format!(r#"{{"version":1,"records":{{}},"pad":[{zeros}]}}"#);
        assert!(compact.len() <= MAX_FILE_BYTES);
        let doc = parse_file(compact.as_bytes()).unwrap();
        assert!(doc.stringify_pretty().len() > MAX_FILE_BYTES);
        assert!(read_doc(compact.as_bytes()).is_none());
        let journal = format!(
            r#"{{"version":1,"records":{{}},"pending":{{"origin":"{SITE}","record":{{"acknowledged":{{}},"revision":1,"receipts":[{zeros}]}},"operations":[]}}}}"#
        );
        assert!(journal.len() <= MAX_FILE_BYTES);
        let small = r#"{"version":1,"records":{}}"#;
        assert!(read_doc(small.as_bytes()).is_some(), "the store beside it");
        assert!(read_doc(journal.as_bytes()).is_none());
        // The backup, read in its place.
        let mut world = TestWorld::default();
        world.files.insert(FILE_NAME, journal);
        world
            .files
            .insert(BACKUP_NAME, r#"{"version":1,"records":{}}"#.to_owned());
        let store = loaded(&world);
        assert!(store.is_loaded());
        assert!(store.loaded_from_backup);
        // No backup: unreadable.
        world.files.remove(BACKUP_NAME);
        let file = FileRead::Bytes(world.files[FILE_NAME].clone().into_bytes());
        assert_eq!(
            ManifestStore::new().load(&file, || FileRead::Missing),
            Err(Unreadable::Damaged)
        );
        // Past the bound by its journal alone, its commit within it: read.
        let mut fits = String::from(r#"{"version":1,"records":{},"pad":""#);
        fits.push_str(&"x".repeat(MAX_FILE_BYTES - 4096));
        fits.push_str(&format!(
            r#"","pending":{{"origin":"{SITE}","record":null,"operations":[],"note":"{}"}}}}"#,
            "y".repeat(8192)
        ));
        assert!(fits.len() > MAX_FILE_BYTES);
        assert!(read_doc(fits.as_bytes()).is_some());
    }

    #[test]
    fn a_user_change_detaches_the_manifest_s_claim() {
        let mut world = TestWorld::default();
        let mut store = loaded(&world);
        let token = consent(
            &mut store,
            &mut world,
            &["publish", "feeds"],
            Owner::InProcess,
            1,
        );
        store
            .decide(&token, "allow", Owner::InProcess, &mut world, NOW)
            .unwrap();
        assert!(world.feeds.has_feed_grant(&site()));
        store
            .detach_managed(&site(), Projection::FeedGrant, &mut world)
            .unwrap();
        let record = store.get_record(&site(), &mut world).unwrap();
        assert_eq!(
            record.get("detached").unwrap().stringify(),
            "{\"feedGrant\":true}"
        );
        assert!(record.get("managed").unwrap().get("feedGrant").is_none());
        assert_eq!(record.get("revision"), Some(&JsValue::Number(2.0)));
        // The connection changed by hand disconnects.
        store
            .detach_managed(&site(), Projection::Connection, &mut world)
            .unwrap();
        assert_eq!(
            store.get_record(&site(), &mut world).unwrap(),
            JsValue::Null
        );
        assert!(!world.connected(&site()));
    }

    #[test]
    fn unreadable_shapes_fall_back_to_the_backup() {
        let good = b"{\"version\":1,\"records\":{}}".to_vec();
        for bad in [
            "[]",
            "{\"records\":[]}",
            "{\"records\":{\"k\":5}}",
            "{\"records\":{\"k\":{\"acknowledged\":{\"x\":{}}}}}",
            "{\"records\":{\"k\":{\"acknowledged\":{},\"revision\":\"1\"}}}",
            "{\"records\":{\"k\":{\"acknowledged\":{},\"managed\":{\"connection\":\"x\"}}}}",
            "{\"records\":{},\"pending\":{\"origin\":\"k\",\"record\":null,\"operations\":[{\"projection\":\"nope\",\"enabled\":true}]}}",
        ] {
            let bad = FileRead::Bytes(bad.as_bytes().to_vec());
            let mut store = ManifestStore::new();
            store.load(&bad, || FileRead::Bytes(good.clone())).unwrap();
            assert!(store.loaded_from_backup, "{bad:?}");
            let mut store = ManifestStore::new();
            assert_eq!(
                store.load(&bad, || FileRead::Missing),
                Err(Unreadable::Damaged),
                "{bad:?}"
            );
            let mut store = ManifestStore::new();
            assert_eq!(
                store.load(&bad, || FileRead::Bytes(b"{".to_vec())),
                Err(Unreadable::Damaged),
                "{bad:?}"
            );
            assert!(!store.read_failed());
            // The backup it needs, whose read the OS fails: unread, not
            // damaged, as the backup may hold the store.
            let mut store = ManifestStore::new();
            assert_eq!(
                store.load(&bad, || FileRead::Failed),
                Err(Unreadable::Failed),
                "{bad:?}"
            );
            assert!(store.read_failed() && !store.is_loaded());
        }
        // Missing: empty, the backup unread.
        let mut store = ManifestStore::new();
        store
            .load(&FileRead::Missing, || panic!("read the backup"))
            .unwrap();
        assert_eq!(store.doc, Some(empty_doc()));
        // A read the OS failed: nothing loaded, the backup unread, so no
        // older store is saved over a file that may be whole.
        let mut store = ManifestStore::new();
        assert_eq!(
            store.load(&FileRead::Failed, || panic!("read the backup")),
            Err(Unreadable::Failed)
        );
        assert!(!store.is_loaded());
    }

    /// A prune refused before its journal is saved (the other stores
    /// couldn't take its operations) leaves nothing of its edit: the live
    /// document, whose record's owners it had removed, goes, and the record
    /// read again still owns its grants; once the operations fit, the prune
    /// runs them, the grants taken back.
    #[test]
    fn a_refused_prune_keeps_the_records_owners() {
        let record = r#"{"managed":{"connection":["publish"],"autoApprove.publish":["publish"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;
        let mut world = TestWorld::default();
        world.files.insert(
            FILE_NAME,
            format!(r#"{{"version":1,"records":{{"{}":{record}}}}}"#, site()),
        );
        world.connected.insert(
            site().as_str().to_owned(),
            (false, vec![Capability::Publish]),
        );
        world.refuse_preflight = true;
        // Refused, and refused again (another absent check), while the other
        // stores can't take it: each time nothing saved, and a get (the
        // document read again where the refusal let it go, as the ops read
        // it) finds the record still owning its grants.
        let mut store = loaded(&world);
        for _ in 0..2 {
            assert_eq!(
                store.prune_record(&mut world, &site()),
                Err(ManifestError::World("full"))
            );
            assert!(world.saves.is_empty(), "no journal saved");
            assert!(world.effects.is_empty(), "no grant changed");
            // As the ops read it: again from the file only where it's gone.
            if !store.is_loaded() {
                store = loaded(&world);
            }
            let got = store.get_record(&site(), &mut world).unwrap();
            let managed = got.get("managed").cloned().unwrap_or(JsValue::Null);
            for projection in ["connection", "autoApprove.publish"] {
                assert_eq!(
                    managed.get(projection).map(JsValue::stringify).as_deref(),
                    Some(r#"["publish"]"#),
                    "{projection} still owned: {}",
                    got.stringify()
                );
            }
        }
        // Room again: the prune takes its grants back, and the record goes,
        // in a fresh load too.
        world.refuse_preflight = false;
        store.prune_record(&mut world, &site()).unwrap();
        // The rule taken back, then the connection.
        let flag_off = Effect::Flag {
            capability: Capability::Publish,
            enabled: false,
        };
        let at = |effect: &Effect| world.effects.iter().position(|e| e == effect);
        assert!(
            matches!((at(&flag_off), at(&Effect::Disconnect)), (Some(off), Some(gone)) if off < gone),
            "{:?}",
            world.effects
        );
        assert!(
            !world.connected.contains_key(site().as_str()),
            "the grants taken back"
        );
        let mut fresh = loaded(&world);
        assert_eq!(
            fresh.get_record(&site(), &mut world).unwrap(),
            JsValue::Null,
            "the record gone"
        );
    }
}
