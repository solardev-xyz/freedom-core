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
//! before the next change ([`ManifestStore::recover_pending`]), and never
//! replaced by another. Its removals are always made; an enable the world
//! leaves undone ([`World::skipped`]: in the daemon, one a user's later
//! narrowing of the projection came after, one of a journal this process
//! didn't save, or one its store can't take, design 0015's D17) is
//! skipped, and the record let go of it where nothing else will. Each write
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
//! - The bound (design 0015, Budgets): a write whose text would pass
//!   [`MAX_FILE_BYTES`] is refused (`store_full`), and the store reads its
//!   file again, as after a failed write.
//! - A file the reference reads but can't use is read as one that doesn't
//!   parse (the backup, else [`Unreadable`]: deviation `store-shapes`,
//!   `manifest-load-record-shape` and `manifest-load-string-revision`),
//!   and no reference writer makes one: past [`MAX_FILE_BYTES`];
//!   not an object; `records` not an object of records; a record whose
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
    Thrown, UNDEFINED, get, is_plain_object, object, parse_file, props, remove, spread, text, time,
    truthy,
};

/// The file's name at the Freedom root.
pub const FILE_NAME: &str = "swarm-manifest-grants.json";

/// Its backup's name, beside it.
pub const BACKUP_NAME: &str = "swarm-manifest-grants.json.bak";

/// The most the file may hold, in bytes (design 0015, Budgets: 1 MiB).
pub const MAX_FILE_BYTES: usize = 1024 * 1024;

/// The most the file may hold (design 0015, D17): a journal, its record
/// copied beside the store it is replayed into, which a removal's fits
/// whatever the store's size, as the store a change other than a removal
/// leaves keeps within [`MAX_FILE_BYTES`] the room every record's removals
/// can take ([`RECORD_REMOVAL_ROOM`]), and a removal takes it past that by
/// at most [`MAX_RELEASE_ROOM`], plus room for the journal's envelope.
pub const MAX_HELD_BYTES: usize = 2 * (MAX_FILE_BYTES + MAX_RELEASE_ROOM) + 64 * 1024;

/// Half of the room past [`MAX_FILE_BYTES`] the file may hold for a store
/// written before the removals' room was kept ([`MAX_RELEASE_BOUND`]).
pub const MAX_RELEASE_ROOM: usize = 256 * 1024;

/// The most a store, its records' remaining releases and the journal copy
/// of its largest record may take (design 0015, Budgets; the twentieth and
/// twenty-first reviews of #701, A4, A4.1): [`MAX_HELD_BYTES`] less the
/// room a journal's envelope takes. Every committed store the core writes
/// or reads keeps them within it ([`admissible`]). A release (letting go
/// of what a record manages), its journal included, fits in any store
/// within the ordinary budget ([`MAX_FILE_BYTES`]): there the text, its
/// largest record's copy and every record's need take at most about twice
/// the budget. Past that budget (a store an older writer left), this bound
/// is all a release has, and one exactly at it can be refused before any
/// save (design 0015, known limits): a revision or a timestamp that gains
/// digits, or a release of the largest record whose journal copy grows
/// past what its need counts.
pub const MAX_RELEASE_BOUND: usize = MAX_HELD_BYTES - JOURNAL_ENVELOPE;

/// A journal's envelope past the record it copies: its origin, operations
/// and keys, and that record's need at the journal's indentation.
const JOURNAL_ENVELOPE: usize = 4 * 1024;

/// What a record's first release adds past what it lets go of: its
/// `detached` object named, at the file's indentation.
const DETACHED_ROOM: usize = 48;

/// What letting go of a capability's decision adds: `managed` made
/// `individual`.
const INDIVIDUAL_ROOM: usize = 3;

/// A revision's digit a record's releases can add.
const REVISION_ROOM: usize = 2;

/// The most a record's removals can add to it over its life (letting go of
/// each projection names it in `detached`, a capability's decision becomes
/// `individual`), past its key's length: the room a change other than a
/// removal keeps for each record within [`MAX_FILE_BYTES`] (design 0015,
/// D17), as the permission file does for narrowings.
pub const RECORD_REMOVAL_ROOM: usize = 512;

/// Which bound a change's write keeps ([`ManifestStore::run_transaction`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    /// It lets go of what a record manages or takes away (a disconnect, a
    /// prune, the release of an owner, a switch to the user's own grants):
    /// never refused for the file's size in a store within
    /// [`MAX_FILE_BYTES`]; past it (a store an older writer left), only
    /// while its result stays [`admissible`], which a release in a store
    /// exactly at [`MAX_RELEASE_BOUND`] can fail to (design 0015, known
    /// limits). A detach of a projection a record doesn't manage releases
    /// nothing, and isn't one.
    Removal,
    /// Anything else: its result keeps the removals' room within
    /// [`MAX_FILE_BYTES`], unless it is no longer than the file, and is
    /// [`admissible`] all the same.
    Ordinary,
}

/// Whether `doc`'s text, `len` bytes, keeps its bound ([`Room`]):
/// [`admissible`] whatever the change, and for a change other than a
/// removal, no longer than the file's text (`before`) or within
/// [`MAX_FILE_BYTES`] with every record's removals' room kept there.
fn fits_text(len: usize, doc: &JsValue, before: usize, room: Room) -> bool {
    // Every committed shape is admissible, a change no longer than the
    // file included (the twenty-first review of #701, A4.2): one that adds
    // an owner at the same length takes the room a release needs.
    admissible(len, doc)
        && (len <= before
            || match room {
                Room::Removal => true,
                Room::Ordinary => len + removal_room(doc) <= MAX_FILE_BYTES,
            })
}

/// Whether a committed store, `len` bytes, keeps room for every release it
/// can take: its text, every record's [`release_need`] and the journal a
/// release of its largest record copies (that record beside the store)
/// within [`MAX_RELEASE_BOUND`] (the twentieth and twenty-first reviews of
/// #701, A4, A4.1).
fn admissible(len: usize, doc: &JsValue) -> bool {
    len + release_room(doc) + largest_journal_copy(doc) <= MAX_RELEASE_BOUND
}

/// The most a journal's copy of one of `doc`'s records takes: its text as
/// the core writes it, indented two levels deeper inside the journal.
fn largest_journal_copy(doc: &JsValue) -> usize {
    doc.get("records")
        .map(props)
        .unwrap_or_default()
        .iter()
        .map(|(key, record)| {
            let text = record.stringify_pretty();
            key.len() + text.len() + 4 * (text.matches('\n').count() + 1)
        })
        .max()
        .unwrap_or(0)
}

/// What `record`'s remaining releases can add to it, past what they let
/// go of: nothing for a record that manages nothing; else its `detached`
/// object where it has none yet, each capability's decision still
/// `managed` made `individual`, and a revision's digit. Letting go of a
/// projection names it in `detached` for its entry in `managed`, which
/// takes more, so a release adds no more than the need it settles.
fn release_need(record: &JsValue) -> usize {
    let owns = record
        .get("managed")
        .map(props)
        .unwrap_or_default()
        .iter()
        .any(|(_, owners)| owners.as_array().is_some_and(|o| !o.is_empty()));
    if !owns {
        return 0;
    }
    let detached = if truthy(record.get("detached")) {
        0
    } else {
        DETACHED_ROOM
    };
    let managed_decisions = record
        .get("acknowledged")
        .map(props)
        .unwrap_or_default()
        .iter()
        .filter(|(_, decision)| crate::stores::is_str(decision.get("decision"), "managed"))
        .count();
    detached + INDIVIDUAL_ROOM * managed_decisions + REVISION_ROOM
}

/// The room every record's remaining releases need ([`release_need`]).
fn release_room(doc: &JsValue) -> usize {
    doc.get("records")
        .map(props)
        .unwrap_or_default()
        .iter()
        .map(|(_, record)| release_need(record))
        .sum()
}

/// The room the removals of `doc`'s records can take ([`Room`]).
fn removal_room(doc: &JsValue) -> usize {
    doc.get("records")
        .map(props)
        .unwrap_or_default()
        .iter()
        .map(|(key, _)| RECORD_REMOVAL_ROOM + key.len())
        .sum()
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
    /// Whether the Swarm grants hold it (0012's store), not the feed store.
    pub fn in_grants(self) -> bool {
        matches!(
            self,
            Projection::Connection
                | Projection::AutoApprove(_)
                | Projection::MessagingGrant
                | Projection::StorageGrant
        )
    }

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
    /// Whether the feed store is known to be what its file holds (design
    /// 0015, D17): while it isn't, what its file holds of a site isn't
    /// known either. `true` by default.
    fn feeds_known(&self) -> bool {
        true
    }
    /// Whether site `key` owes a revoke of its feed grant (design 0015,
    /// D17): its grant on the file is going, not the user's to keep; or
    /// whether that can't be told (the debts not listed), so a grant on
    /// there may be the user's own or the one a disconnect still takes
    /// back. [`FeedDebt::No`] by default.
    fn feed_debt(&self, _key: &JsString) -> FeedDebt {
        FeedDebt::No
    }
}

/// Whether a site owes a revoke of its feed grant ([`Reads::feed_debt`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedDebt {
    /// It owes none.
    No,
    /// It owes one: its grant on the file is going.
    Owed,
    /// The debts can't be listed: it might (Codex's sixth review of #704).
    Unknown,
}

/// An enable the world leaves undone ([`World::skipped`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// A user's narrowing of the projection came after the decision: in
    /// the reference's order it comes last, and its detach lets the record
    /// go of the projection, so the record keeps it.
    Later,
    /// It isn't made (its store can't take it, the decision's order isn't
    /// known, its site waits): the record lets go of it, and the
    /// capabilities that own it, so a later check asks again.
    Undone,
}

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
    /// The store's journal: decided, read, gone or cut to its narrowings
    /// ([`Journal`]). The daemon refuses the site's widening changes while
    /// one waits (design 0015, D17). Nothing by default.
    fn journal(&mut self, _journal: Journal<'_>) {}
    /// Whether `error`, an effect's, stops the change's enables: the
    /// world's store passing its bound, or an enable refused for a reason
    /// the caller can act on. An enable that meets it is skipped, and so is
    /// every later enable of the change, its removals all made, and the
    /// caller hears it. `false` by default.
    fn full(_error: &Self::Error) -> bool {
        false
    }
    /// Whether `error`, an enable's, leaves it undone and why: the change
    /// goes on. `None` by default: the reference makes every enable.
    fn skipped(_error: &Self::Error) -> Option<Skip> {
        None
    }
    /// Whether a connection the change would take away was made after it
    /// came (design 0015, D17): its journal names no `connection: false`,
    /// so neither the change nor a replay of its journal after a crash
    /// takes away a connection the user made since (the loop takes no
    /// connect of the site once the journal waits). `false` by default.
    fn reconnected(&self, _key: &JsString) -> bool {
        false
    }
    /// Whether the user widened site `key`'s `projection` after the change
    /// came (design 0015, D17): its journal names no removal of it, so
    /// neither the change nor a replay of its journal takes away what the
    /// user turned on since (Codex's eighth review of #704). `false` by
    /// default.
    fn rewidened(&self, _key: &JsString, _projection: Projection) -> bool {
        false
    }
    /// Whether a waiting journal may be replayed: the daemon replays one
    /// only while it writes every store its projections change (design
    /// 0015, D17). `true` by default.
    fn can_replay(&self) -> bool {
        true
    }
}

/// Where the store's journal stands ([`World::journal`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Journal<'a> {
    /// Decided now for the site, and saved next.
    Decided(&'a JsString),
    /// Read from the file for the site.
    Read(&'a JsString),
    /// About to be replayed for the site; `own`: this process saved it
    /// (the daemon turns nothing on for one it didn't, design 0015, D17).
    Replay { origin: &'a JsString, own: bool },
    /// None: committed and saved, or the file read holds none.
    None,
    /// The site's change, made with an enable its store can't take: that
    /// one and every later enable dropped, its removals made.
    Dropped(&'a JsString),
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
    /// The text holds a journal, whose operations are made once it is
    /// saved: a save of it that lands but may not survive power loss (its
    /// directory flush failed) fails, so no operation is made on a journal
    /// a power loss could take away with the manifest's ownership of what
    /// it made (D17).
    pub journal: bool,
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
    /// A journal waits for the store its projections change to be the
    /// world's ([`World::can_replay`]): it stays, and nothing else goes on.
    #[error("the manifest journal waits for its projections' store")]
    Waits,
    /// A change of the Swarm grants while the world doesn't write them or
    /// doesn't know them to be their file's ([`World::can_replay`], design
    /// 0015, D17): refused before its journal, as what the grants hold
    /// can't be told from what they don't.
    #[error("the Swarm grants aren't known to be their file's")]
    Unread,
    /// An allow that would turn a feed projection on while what the feed
    /// store holds of the site can't be told (design 0015, D17; Codex's
    /// sixth review of #704): the store not known to be its file's, or the
    /// site's grant on there while the debts can't be listed (it may be
    /// the user's own, or one a disconnect still takes back). Refused
    /// before its journal, owning and acknowledging nothing: tried again
    /// once the store or the debts are read.
    #[error("the feed store or its debts can't be read yet")]
    FeedsUnknown(UnknownFeeds),
    /// The world's own failure: a write, or a grant change.
    #[error("the manifest store's world failed")]
    World(E),
}

/// What a decision can't tell ([`ManifestError::FeedsUnknown`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownFeeds {
    /// The feed store isn't known to be its file's.
    Store,
    /// The site's grant is on there, and the debts can't be listed.
    Debts,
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

/// A check waiting on its manifest: what it was asked, and where its
/// lookup stands. The site's record isn't kept: the store may change while
/// the fetch is out (another site's journal, a user's change that detaches
/// a projection), so the check reads the record again once it has its
/// manifest ([`ManifestStore::check_fetched`]).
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
    tokens: Vec<(String, Pending)>,
    completed: Vec<(String, JsValue)>,
    page_tokens: Vec<(String, Pending)>,
    backoff: Vec<(JsString, Backoff)>,
    /// The journal this process saved last, while it may still wait: a
    /// journal read again is replayed whole only if it is this one
    /// ([`ManifestStore::recover_pending`]).
    decided: Option<JsValue>,
    /// The length of the file's text as the core writes it: as read, or as
    /// last saved ([`Room`]).
    text_len: usize,
}

fn empty_doc() -> JsValue {
    let mut doc = object();
    doc.set("version", JsValue::Number(1.0));
    doc.set("records", object());
    doc
}

/// `{ ...emptyStore(), ...JSON.parse(text) }`, within the bound and the
/// shape the core reads.
fn read_doc(bytes: &[u8]) -> Option<JsValue> {
    if bytes.len() > MAX_HELD_BYTES {
        return None;
    }
    let parsed = parse_file(bytes)?;
    if !is_plain_object(&parsed) {
        return None;
    }
    let mut doc = empty_doc();
    super::spread_into(&mut doc, &parsed);
    // A store with no journal keeps its text and its records' releases
    // within their bound, as every write keeps them ([`Room::Removal`]):
    // one past it (only a writer without that room makes one) could refuse
    // a release, so it is read as one past its bound.
    // With a journal, the store its replay commits (the twenty-first review
    // of #701): a journal whose commit couldn't keep that room is read as
    // past its bound too.
    if !readable(&doc) {
        return None;
    }
    let committed = committed_shape(&doc);
    admissible(committed.stringify_pretty().len(), &committed).then_some(doc)
}

/// `doc` as its pending journal's replay commits it: the journal's record
/// in place of its site's (`null`: removed), the journal gone.
fn committed_shape(doc: &JsValue) -> JsValue {
    let mut committed = doc.clone();
    let pending = doc.get("pending").filter(|p| p.truthy()).cloned();
    remove(&mut committed, &JsString::from("pending"));
    if let Some(pending) = pending
        && let Some(JsValue::String(origin)) = pending.get("origin")
        && let Some(records) = committed.get_mut("records")
    {
        match pending.get("record").filter(|r| r.truthy()) {
            Some(record) => records.set(origin.clone(), record.clone()),
            None => {
                remove(records, origin);
            }
        }
    }
    committed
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

/// A site's record from the app before this core on a phone, as the core
/// keeps one (design 0021, "`manifests`"). No rule comes over, so none is a
/// manifest's either; and that app kept a capability's reason as it is, not
/// in a `why`. `None` for one the core couldn't read.
pub fn from_old_app(mut record: JsValue) -> Option<JsValue> {
    if !readable_record(&record) {
        return None;
    }
    if let Some(managed) = record.get_mut("managed") {
        for capability in Capability::ALL {
            let rule = Projection::AutoApprove(capability);
            remove(managed, &JsString::from(rule.key()));
        }
    }
    let reasons = record
        .get_mut("observed")
        .and_then(|observed| observed.get_mut("capabilities"));
    if let Some(JsValue::Object(reasons)) = reasons {
        for (_, reason) in reasons {
            if matches!(reason, JsValue::String(_)) {
                let mut row = object();
                row.set("why", std::mem::replace(reason, JsValue::Null));
                *reason = row;
            }
        }
    }
    Some(record)
}

/// The file with these `records`, or `None` if it would pass the bound of a
/// change that isn't a removal: every one of them can still be let go of.
pub fn file_of(records: Vec<(JsString, JsValue)>) -> Option<String> {
    let mut doc = empty_doc();
    doc.set("records", JsValue::Object(records));
    let text = doc.stringify_pretty();
    let fits = fits_text(text.len(), &doc, 0, Room::Ordinary) && reads(text.as_bytes());
    fits.then_some(text)
}

/// Whether [`ManifestStore::load`] reads the file, without its backup.
pub fn reads(bytes: &[u8]) -> bool {
    read_doc(bytes).is_some()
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
                self.loaded(empty_doc());
                return Ok(());
            }
            FileRead::Failed => {
                self.read_failed = true;
                return Err(Unreadable::Failed);
            }
            FileRead::Bytes(bytes) => bytes,
        };
        if let Some(doc) = read_doc(bytes) {
            self.loaded(doc);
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
                self.loaded(doc);
                self.loaded_from_backup = true;
                Ok(())
            }
            None => Err(Unreadable::Damaged),
        }
    }

    /// Whether the loaded store holds a pending journal
    /// ([`ManifestStore::recover_pending`] replays it).
    pub fn pending_journal(&self) -> bool {
        self.journal_origin().is_some()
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

    /// `doc` the store, its text's length as the core writes it kept.
    fn loaded(&mut self, doc: JsValue) {
        self.text_len = doc.stringify_pretty().len();
        self.doc = Some(doc);
    }

    /// Whether the store would keep its bound with site `origin`'s record
    /// `record` committed (`None`: removed), the journal gone ([`Room`]).
    fn fits<E>(
        &self,
        origin: &JsString,
        record: Option<&JsValue>,
        room: Room,
    ) -> Result<bool, ManifestError<E>> {
        let mut doc = self.doc()?.clone();
        remove(&mut doc, &JsString::from("pending"));
        if let Some(records) = doc.get_mut("records") {
            match record {
                Some(record) => records.set(origin.clone(), record.clone()),
                None => {
                    remove(records, origin);
                }
            }
        }
        Ok(fits_text(
            doc.stringify_pretty().len(),
            &doc,
            self.text_len,
            room,
        ))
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
        let doc = self.doc()?;
        let len = doc.stringify_pretty().len();
        if !fits_text(len, doc, self.text_len, Room::Ordinary) {
            self.doc = None;
            return Err(ManifestError::Full);
        }
        self.save_within(world, MAX_HELD_BYTES)
    }

    /// [`ManifestStore::save`] within `bound`: [`MAX_HELD_BYTES`] for a
    /// change that only takes away.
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
            journal: self.journal_origin().is_some(),
        };
        let len = save.text.len();
        if let Err(e) = world.save(&save) {
            self.doc = None;
            return Err(ManifestError::World(e));
        }
        self.loaded_from_backup = false;
        self.text_len = len;
        Ok(())
    }

    /// `runTransaction(origin, record, operations)`. A journal still
    /// waiting is replayed first, never replaced: the store holds one, and
    /// its effects are owed to the change that wrote it (every operation
    /// replays it before it decides, so this finds none).
    fn run_transaction<W: World>(
        &mut self,
        world: &mut W,
        origin: &JsString,
        record: Option<JsValue>,
        operations: &[Operation],
        room: Room,
        live: Option<JsValue>,
    ) -> Result<(), ManifestError<W::Error>> {
        self.recover_pending(world)?;
        // A change of the Swarm grants only where the world knows them:
        // one that can't tell what they hold infers nothing from them, and
        // commits no removal it couldn't make (D17).
        if !world.can_replay() && operations.iter().any(|op| op.projection.in_grants()) {
            return Err(ManifestError::Unread);
        }
        // Its result within its bound before anything is made of it: a
        // removal uses the room every other change keeps for it.
        if !self.fits(origin, record.as_ref(), room)? {
            return Err(ManifestError::Full);
        }
        // The site's journal published first (the loop takes no connect of
        // it from now on), then the connections the loop made since the
        // change came read under it: one made since stays, in the journal
        // as in the change, so neither this change nor a replay of its
        // journal after a crash takes it away (D17).
        world.journal(Journal::Decided(origin));
        let reconnected = world.reconnected(origin);
        let kept: Vec<Operation> = operations
            .iter()
            .copied()
            .filter(|op| {
                op.enabled
                    || !((op.projection == Projection::Connection && reconnected)
                        || world.rewidened(origin, op.projection))
            })
            .collect();
        let operations = &kept[..];
        // The live record as the journal shows it, only once nothing
        // refuses the change: a refusal leaves the store as it was.
        if let Some(live) = live {
            self.records_mut()?.set(origin.clone(), live);
        }
        let mut pending = object();
        pending.set("origin", JsValue::String(origin.clone()));
        pending.set("record", record.clone().unwrap_or(JsValue::Null));
        pending.set(
            "operations",
            JsValue::Array(operations.iter().map(|op| op.json()).collect()),
        );
        self.doc_mut()?.set("pending", pending.clone());
        // The journal, its record copied, within the most the file holds.
        let bound = MAX_HELD_BYTES;
        // Only a journal that reached the file is this process's: one whose
        // save failed leaves the file as it was, with none waiting (this
        // replayed any first), though its `.bak` may hold an older one.
        self.decided = None;
        if let Err(error) = self.save_within(world, bound) {
            world.journal(Journal::None);
            return Err(error);
        }
        self.decided = Some(pending);
        let mut record = record;
        let full = apply_operations(world, origin, operations, &mut record, false)?;
        self.commit(origin, record)?;
        self.save_within(world, bound)?;
        self.decided = None;
        if full.is_some() {
            world.journal(Journal::Dropped(origin));
        }
        world.journal(Journal::None);
        // Made but for what its store couldn't take, which the caller hears.
        match full {
            Some(error) => Err(ManifestError::World(error)),
            None => Ok(()),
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
    /// them). The world hears whether this process saved it
    /// ([`Journal::Replay`]), and leaves undone the enables it won't make
    /// ([`World::skipped`], [`World::full`]); every removal is made.
    pub fn recover_pending<W: World>(
        &mut self,
        world: &mut W,
    ) -> Result<(), ManifestError<W::Error>> {
        let Some(pending) = self.doc()?.get("pending").filter(|p| p.truthy()).cloned() else {
            return Ok(());
        };
        // D17: only the store that owns its projections replays it, so a
        // removal it can't make (the Swarm grants main still writes) is
        // never committed away.
        if !world.can_replay() {
            return Err(ManifestError::Waits);
        }
        let origin = match pending.get("origin") {
            Some(JsValue::String(origin)) => origin.clone(),
            _ => return Ok(()),
        };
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
        // What an enable left undone owns is told by what the feed store
        // holds: while that can't be told, the replay waits, its site's
        // widenings refused meanwhile (Codex's sixth review of #704).
        if uninstalled_unknown(&*world, &origin, &operations) {
            return Err(ManifestError::Waits);
        }
        // D17: a journal this process didn't save (one from a run that
        // crashed, or an older one a failed save left on file) can't know
        // what came after it, so the daemon turns nothing on for it.
        let own = self.decided.as_ref() == Some(&pending);
        world.journal(Journal::Replay {
            origin: &origin,
            own,
        });
        let full = apply_operations(world, &origin, &operations, &mut record, true)?;
        self.commit(&origin, record)?;
        self.save_within(world, MAX_HELD_BYTES)?;
        self.decided = None;
        if full.is_some() {
            world.journal(Journal::Dropped(&origin));
        }
        world.journal(Journal::None);
        Ok(())
    }

    /// The site the store's journal is for, once loaded: `None` when it
    /// holds none.
    pub fn journal_origin(&self) -> Option<&JsString> {
        match self
            .doc
            .as_ref()?
            .get("pending")
            .filter(|p| p.truthy())?
            .get("origin")
        {
            Some(JsValue::String(origin)) => Some(origin),
            _ => None,
        }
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
        // A capability the manifest no longer asks for goes, acknowledged or
        // only owning what an earlier change made (D17: an enable left
        // undone lets go of its acknowledgement, not of what is on).
        let mut removed: Vec<Capability> = props(&acknowledged)
            .iter()
            .filter_map(|(c, _)| Capability::from_key(c.as_str()))
            .filter(|c| !next.contains(c))
            .collect();
        for owner in owners_of(existing.as_ref()) {
            if !next.contains(&owner) && !removed.contains(&owner) {
                removed.push(owner);
            }
        }
        let mut record = existing.clone().unwrap_or_else(new_record);
        let removal_operations = remove_owners(&mut record, &removed);
        // A capability acknowledged only because its grants were on loses
        // that acknowledgement when this change takes one of them away
        // ([`forget_existing_grants`]): the check asks for it again.
        let stale = forget_existing_grants(&mut record, &removal_operations);
        let additions: Vec<Capability> = next
            .iter()
            .copied()
            .filter(|c| !truthy(acknowledged.get(c.key())) || stale.contains(c))
            .collect();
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
        // Satisfied by what stays on once this change's own removals are
        // made: a grant the last owner's removal takes away satisfies
        // nothing (Codex's eighth review of #704).
        let satisfied: Vec<Capability> = additions
            .iter()
            .copied()
            .filter(|c| {
                c.projections().iter().all(|p| {
                    current_value(&*world, &key, *p)
                        && !removal_operations
                            .iter()
                            .any(|op| !op.enabled && op.projection == *p)
                })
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
                None,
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
        let Some(mut live) = self.record(key)?.filter(|record| record.truthy()).cloned() else {
            return Ok(());
        };
        // The live record changes, so the journal shows it so: once
        // nothing refuses the change.
        let operations = remove_owners(&mut live, &Capability::ALL);
        self.run_transaction(world, key, None, &operations, Room::Removal, Some(live))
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
                    let more = add_managed_capability(
                        &*world,
                        &origin,
                        &mut record,
                        *capability,
                        &operations,
                    )
                    .map_err(ManifestError::FeedsUnknown)?;
                    operations.extend(more);
                } else {
                    operations.extend(remove_owners(&mut record, &[*capability]));
                }
            }
            forget_existing_grants(&mut record, &operations);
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
            self.run_transaction(
                world,
                &origin,
                Some(record),
                &operations,
                Room::Ordinary,
                None,
            )?;
        } else if pending.first_contact {
            self.run_transaction(world, &origin, None, &[], Room::Removal, None)?;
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
        // A capability the record still owns projections of, though no
        // longer acknowledged (an allow whose later enables were skipped,
        // design 0015, D17, a record the reference never makes): switched
        // as an acknowledged one is, so what it made can be released.
        if acknowledged.is_none() && !owners_of(Some(&record)).contains(&capability) {
            return Ok(false);
        }
        detach_connection(&mut record);
        let operations = remove_owners(&mut record, &[capability]);
        forget_existing_grants(&mut record, &operations);
        let mut decision = acknowledged.as_ref().map_or_else(object, spread);
        decision.set("decision", text("individual"));
        decision.set("decidedAt", time(now_ms));
        if let Some(acknowledged) = record.get_mut("acknowledged") {
            acknowledged.set(capability.key(), decision);
        }
        let revision = revision_of(Some(&record)) + 1.0;
        record.set("revision", JsValue::Number(revision));
        self.run_transaction(world, key, Some(record), &operations, Room::Removal, None)?;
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
            Room::Removal,
            None,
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
    /// the record lets go of it and won't take it back.
    ///
    /// A connection the user revoked disconnects as `disconnect(key)` does,
    /// the record removed and the feed grant revoked, but leaves the
    /// connection to the user's own revoke, which went first (D17): the
    /// journal names no `connection: false`, so neither the transaction nor
    /// a replay of its journal (after a crash between its save and its
    /// commit, when no order of the event loop's survives) takes back a
    /// connection the user made after the revoke. A connection a manifest
    /// made again in between is the daemon's take-back's, made before the
    /// transaction runs.
    pub fn detach_managed<W: World>(
        &mut self,
        key: &JsString,
        projection: Projection,
        world: &mut W,
    ) -> Result<(), ManifestError<W::Error>> {
        if projection == Projection::Connection {
            let revoke = Operation {
                projection: Projection::FeedGrant,
                enabled: false,
            };
            return self.run_transaction(world, key, None, &[revoke], Room::Removal, None);
        }
        self.recover_pending(world)?;
        let Some(mut record) = self.record(key)?.filter(|record| record.truthy()).cloned() else {
            return Ok(());
        };
        let record = &mut record;
        // A projection the record manages: its owners let go of, a release,
        // which fits unless the result exceeds the release bound
        // ([`Room::Removal`]). One it doesn't manage
        // releases nothing: it is only named in `detached` (a later
        // decision leaves it to the user, as the reference's), a change
        // that keeps the room every record's releases need, and where that
        // room is gone it writes nothing, rather than spend it (the
        // twentieth review of #701, A4).
        let owned = record
            .get("managed")
            .and_then(|managed| managed.get(projection.key()))
            .and_then(JsValue::as_array)
            .is_some_and(|owners| !owners.is_empty());
        // The live record changes before its journal, as the reference's,
        // once nothing refuses the change.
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
        let room = if owned { Room::Removal } else { Room::Ordinary };
        match self.run_transaction(world, key, Some(record.clone()), &[], room, Some(record)) {
            Err(ManifestError::Full) if !owned => Ok(()),
            other => other,
        }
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

/// The capabilities that own a projection in `record`'s `managed`.
fn owners_of(record: Option<&JsValue>) -> Vec<Capability> {
    let mut owners = Vec::new();
    let managed = record.and_then(|r| r.get("managed"));
    for (_, list) in props(managed.unwrap_or(&UNDEFINED)) {
        for owner in list.as_array().unwrap_or(&[]) {
            if let JsValue::String(owner) = owner
                && let Some(capability) = Capability::from_key(owner.as_str())
                && !owners.contains(&capability)
            {
                owners.push(capability);
            }
        }
    }
    owners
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

/// Each capability acknowledged only because its grants were on
/// (`existing-grant`) whose grant `operations` take away (the last owner of
/// a shared grant leaving: a check's removal, an individual choice, "Ask
/// each time") loses that acknowledgement, so a later check asks for it
/// again rather than answer ready with the grant gone (Codex's ninth and
/// eleventh reviews of #704); the ones it forgot. A choice the user made on
/// a sheet stays.
fn forget_existing_grants(record: &mut JsValue, operations: &[Operation]) -> Vec<Capability> {
    let Some(acknowledged) = record.get_mut("acknowledged") else {
        return Vec::new();
    };
    let forgotten: Vec<Capability> = props(acknowledged)
        .iter()
        .filter(|(_, decision)| {
            matches!(decision.get("source"), Some(JsValue::String(s)) if s == "existing-grant")
        })
        .filter_map(|(c, _)| Capability::from_key(c.as_str()))
        .filter(|c| {
            c.projections().iter().any(|p| {
                operations
                    .iter()
                    .any(|op| !op.enabled && op.projection == *p)
            })
        })
        .collect();
    for capability in &forgotten {
        remove(acknowledged, &JsString::from(capability.key()));
    }
    forgotten
}

/// `addManagedCapability(origin, record, capability)`: the capability among
/// each of its projections' owners; a projection not on yet (and not
/// detached) owned by it alone, and turned on. What the feed store holds
/// of the site, where it can't be told, refuses the decision
/// ([`planned_made`]). `planned`: what this decision plans already, for
/// the capabilities it added before this one.
fn add_managed_capability(
    reads: &impl Reads,
    key: &JsString,
    record: &mut JsValue,
    capability: Capability,
    planned: &[Operation],
) -> Result<Vec<Operation>, UnknownFeeds> {
    let mut operations = Vec::new();
    let detached = record.get("detached").cloned();
    let Some(managed) = managed_mut(record) else {
        return Ok(operations);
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
            // Owned by an earlier change, what it made may be gone since
            // (its detach lost to a crash, its revoke owed and paid, a
            // page's replacement connect): reconciled with what the store
            // holds, so a capability allowed now never counts on a
            // projection that isn't made. One missing is planned once, for
            // the decision (not again where it plans it already); one that
            // can't be told refuses it (Codex's seventh review of #704).
            let planned_now = planned
                .iter()
                .chain(&operations)
                .any(|op| op.enabled && op.projection == *projection);
            if !planned_now && !planned_made(reads, key, *projection)? {
                operations.push(Operation {
                    projection: *projection,
                    enabled: true,
                });
            }
            continue;
        }
        // What the store holds, whatever a debt withholds for now: a grant
        // on there is the user's own, and stays so; one the manifest plans
        // is one it makes (and so knows it made, at a replay).
        if !planned_made(reads, key, *projection)? {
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
    Ok(operations)
}

/// `currentProjectionValue(origin, projection)`.
fn current_value(reads: &impl Reads, key: &JsString, projection: Projection) -> bool {
    match projection {
        Projection::Connection => reads.connected(key),
        // In effect: a grant a debt withholds is off (design 0015, D17), so
        // no decision counts on it ([`take_back`] reads the file's).
        Projection::FeedGrant => reads.feeds().has_feed_grant(key),
        Projection::Identity => reads.feeds().has_identity_mode(key),
        Projection::MessagingGrant => reads.messaging(key),
        Projection::StorageGrant => reads.storage(key),
        Projection::AutoApprove(capability) => reads.auto_approve(key, capability),
    }
}

/// Whether `projection` is made for site `key` in its store, as a decision
/// plans: the feed grant's bit as the file holds it, unless the site owes
/// its revoke (a grant withheld only for now, by another site's debt, is
/// the user's own, so the manifest neither makes nor owns it), every other
/// projection as it is in effect. Where that can't be told (Codex's sixth
/// review of #704), the decision is refused before its journal names an
/// owner: either feed projection while the feed store isn't known to be
/// the file's (a grant or identity on there would be the user's own), and
/// the feed grant on there while the debts can't be listed (the user's
/// own, or the one the site's disconnect still takes back).
fn planned_made(
    reads: &impl Reads,
    key: &JsString,
    projection: Projection,
) -> Result<bool, UnknownFeeds> {
    match projection {
        Projection::FeedGrant | Projection::Identity if !reads.feeds_known() => {
            Err(UnknownFeeds::Store)
        }
        Projection::FeedGrant if !reads.feeds().feed_granted_on_file(key) => Ok(false),
        Projection::FeedGrant => match reads.feed_debt(key) {
            FeedDebt::No => Ok(true),
            FeedDebt::Owed => Ok(false),
            FeedDebt::Unknown => Err(UnknownFeeds::Debts),
        },
        other => Ok(current_value(reads, key, other)),
    }
}

/// Whether a replay can't tell what the feed store holds of the site for
/// one of its journal's enables ([`installed`]): either feed projection
/// while the feed store isn't known to be the file's, and the feed grant
/// on there while the debts can't be listed. The replay waits until it
/// can (Codex's sixth review of #704).
fn uninstalled_unknown(reads: &impl Reads, key: &JsString, operations: &[Operation]) -> bool {
    operations
        .iter()
        .filter(|op| op.enabled)
        .any(|op| match op.projection {
            Projection::FeedGrant | Projection::Identity if !reads.feeds_known() => true,
            Projection::FeedGrant => {
                reads.feeds().feed_granted_on_file(key) && reads.feed_debt(key) == FeedDebt::Unknown
            }
            _ => false,
        })
}

/// Whether `projection` is made for site `key` in its store, whatever a
/// debt withholds for now: the feed grant's bit as the file holds it,
/// unless the site still owes its revoke (that bit is the one the debt
/// takes back, which an earlier run never paid, so never made). Ownership
/// follows what is made, not what a mask lets the site use (design 0015,
/// D17). A replay reads it only once it can be told
/// ([`uninstalled_unknown`]).
fn installed(reads: &impl Reads, key: &JsString, projection: Projection) -> bool {
    match projection {
        Projection::FeedGrant => {
            reads.feeds().feed_granted_on_file(key) && reads.feed_debt(key) == FeedDebt::No
        }
        other => current_value(reads, key, other),
    }
}

/// What takes `projection` back from site `key`, where it still grants:
/// the effect of a manifest's own `enabled: false` for it
/// ([`effect_of`]), none where it grants nothing now. The identity has
/// none: `enabled: false` makes nothing of it.
pub fn take_back(reads: &impl Reads, key: &JsString, projection: Projection) -> Option<Effect> {
    // What the file holds: a take-back revokes a feed grant a debt
    // withholds too.
    let on = match projection {
        Projection::FeedGrant => reads.feeds().feed_granted_on_file(key),
        other => current_value(reads, key, other),
    };
    if !on {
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

/// A change's operations, applied in their order: every removal made, and
/// an enable the world leaves undone skipped, the record (`record`, the
/// one the change commits) let go of it unless a later narrowing will
/// ([`Skip`]). An enable its store can't take ([`World::full`]) skips every
/// later enable too, and is answered: the error.
fn apply_operations<W: World>(
    world: &mut W,
    key: &JsString,
    operations: &[Operation],
    record: &mut Option<JsValue>,
    replay: bool,
) -> Result<Option<W::Error>, ManifestError<W::Error>> {
    let mut full = None;
    // A connection left undone leaves nothing of the change in effect.
    let mut void = false;
    // An enable left undone whose projection is on already was made by an
    // earlier run of the same change (a journal replayed after a crash):
    // the manifest keeps owning what it made, so a later removal still
    // takes it back. One that is off the record lets go of. What is made is
    // what the stores hold: a feed grant another site's debt withholds for
    // now is made all the same (a mask never changes who owns a grant),
    // and the bit of a debt the site still owes never was. A replay runs
    // only once that can be told ([`uninstalled_unknown`]).
    // At a change's first run, an enable left undone never ran, so the
    // record lets go of it whatever the store holds (a grant on there is
    // the user's own: the decision planned none for it).
    let undone = |world: &W, record: &mut Option<JsValue>, projection: Projection| {
        if !replay || !installed(world, key, projection) {
            let_go(record, projection);
        }
    };
    for operation in operations {
        if operation.enabled && (full.is_some() || void) {
            undone(&*world, record, operation.projection);
            continue;
        }
        match apply_operation(world, key, *operation) {
            Ok(()) => {}
            Err(ManifestError::World(error)) if operation.enabled && W::full(&error) => {
                undone(&*world, record, operation.projection);
                void |= operation.projection == Projection::Connection;
                full = Some(error);
            }
            Err(ManifestError::World(error)) if operation.enabled => match W::skipped(&error) {
                Some(Skip::Later) => {}
                Some(Skip::Undone) => {
                    undone(&*world, record, operation.projection);
                    void |= operation.projection == Projection::Connection && !world.connected(key);
                }
                None => return Err(ManifestError::World(error)),
            },
            Err(error) => return Err(error),
        }
    }
    if void && !world.connected(key) {
        ask_again(record);
    }
    Ok(full)
}

/// A change whose connection was left undone (a first contact's, an
/// individual decision's) has nothing in effect: the record asks for
/// every capability again, its connection no longer the user's own.
fn ask_again(record: &mut Option<JsValue>) {
    let Some(record) = record.as_mut() else {
        return;
    };
    record.set("acknowledged", object());
    if let Some(detached) = record.get_mut("detached") {
        remove(detached, &JsString::from("connection"));
    }
}

/// The record lets go of `projection`, an enable left undone: no longer
/// managed, and the capabilities that owned it no longer acknowledged, so
/// a later check asks for them again rather than answer the manifest
/// ready with the grant off.
fn let_go(record: &mut Option<JsValue>, projection: Projection) {
    let Some(record) = record.as_mut() else {
        return;
    };
    let key = JsString::from(projection.key());
    let owners: Vec<JsString> = record
        .get("managed")
        .and_then(|managed| get(managed, &key))
        .and_then(JsValue::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|owner| match owner {
            JsValue::String(owner) => Some(owner.clone()),
            _ => None,
        })
        .collect();
    if let Some(managed) = managed_mut(record) {
        remove(managed, &key);
    }
    if let Some(acknowledged) = record.get_mut("acknowledged") {
        for owner in owners {
            remove(acknowledged, &owner);
        }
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

    /// What the old app of a phone wrote: a rule its manifest had turned on
    /// isn't the manifest's any more, the rest is, and reads as the core's.
    #[test]
    fn a_record_of_the_old_app_comes_over_without_its_rules() {
        let old = r#"{"acknowledged":{"publish":{"decidedAt":1767225600123.456,"decision":"managed","source":"sheet","whyShown":"Posts"}},"app":{"description":"","name":"App"},"detached":{"autoApprove.feeds":true},"managed":{"autoApprove.publish":["publish"],"connection":["publish"],"messagingGrant":["messaging"]},"observed":{"capabilities":{"publish":"Posts"},"checkedAt":1767225600123.456,"fingerprint":"ab","rawHash":"cd"},"receipts":[],"revision":2}"#;
        let record = from_old_app(fc_json::parse(old).unwrap()).unwrap();
        let expected = old
            .replace(r#""autoApprove.publish":["publish"],"#, "")
            .replace(r#"{"publish":"Posts"}"#, r#"{"publish":{"why":"Posts"}}"#);
        assert_eq!(record.stringify(), expected);
        // Once more changes nothing.
        assert_eq!(from_old_app(record.clone()), Some(record.clone()));
        let text = super::file_of(vec![(SITE.into(), record.clone())]).unwrap();
        assert!(reads(text.as_bytes()));
        let mut store = ManifestStore::new();
        store
            .load(&FileRead::Bytes(text.into_bytes()), || FileRead::Missing)
            .unwrap();
        assert_eq!(store.record::<()>(&SITE.into()).unwrap(), Some(&record));

        for wrong in [
            "1",
            "{}",
            r#"{"acknowledged":{"other":{}}}"#,
            r#"{"acknowledged":{},"managed":{"other":[]}}"#,
            r#"{"acknowledged":{},"revision":"1"}"#,
        ] {
            assert_eq!(
                from_old_app(fc_json::parse(wrong).unwrap()),
                None,
                "{wrong}"
            );
        }
        let of_length = |length| {
            let mut record = new_record();
            record.set("app", JsValue::string("a".repeat(length)));
            super::file_of(vec![(SITE.into(), record)])
        };
        let mut doc = empty_doc();
        let around = of_length(0).unwrap().len();
        doc.set(
            "records",
            JsValue::Object(vec![(SITE.into(), new_record())]),
        );
        let most = MAX_FILE_BYTES - removal_room(&doc) - around;
        assert!(of_length(most).is_some());
        assert_eq!(of_length(most + 1), None);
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
        let file = world.files.get(FILE_NAME).cloned();
        let backup = world.files.get(BACKUP_NAME).cloned();
        store
            .load(&FileRead::found(file.map(String::into_bytes)), || {
                FileRead::found(backup.map(String::into_bytes))
            })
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

    /// D17: the world hears a journal is about to be replayed, and whether
    /// this process saved it (`Journal::Replay`). One that leaves the
    /// enables of a journal it didn't save undone (as the daemon does,
    /// `Skip::Undone`) gets its removals alone made, and the record the
    /// replay commits lets go of each enable it skipped, and of the
    /// capability that owned it, so a later check asks for it again.
    #[test]
    fn a_journal_whose_enables_the_world_skips_lets_go_of_them() {
        struct Skipping {
            world: TestWorld,
            replays: Vec<bool>,
        }
        impl Reads for Skipping {
            fn connected(&self, key: &JsString) -> bool {
                self.world.connected(key)
            }
            fn messaging(&self, key: &JsString) -> bool {
                self.world.messaging(key)
            }
            fn storage(&self, key: &JsString) -> bool {
                self.world.storage(key)
            }
            fn auto_approve(&self, key: &JsString, capability: Capability) -> bool {
                self.world.auto_approve(key, capability)
            }
            fn feeds(&self) -> &FeedStore {
                self.world.feeds()
            }
        }
        impl World for Skipping {
            type Error = &'static str;
            fn apply(
                &mut self,
                key: &JsString,
                effect: Effect,
            ) -> Result<(), ManifestError<&'static str>> {
                let enables = matches!(
                    effect,
                    Effect::Connect
                        | Effect::Flag { enabled: true, .. }
                        | Effect::Messaging(true)
                        | Effect::Storage(true)
                        | Effect::FeedGrant(true)
                        | Effect::CreateIdentity
                );
                if enables && self.replays.last() == Some(&false) {
                    return Err(ManifestError::World("skipped"));
                }
                self.world.apply(key, effect)
            }
            fn save(&mut self, save: &Save) -> Result<(), &'static str> {
                self.world.save(save)
            }
            fn journal(&mut self, journal: Journal<'_>) {
                if let Journal::Replay { own, .. } = journal {
                    self.replays.push(own);
                }
            }
            fn skipped(error: &&'static str) -> Option<Skip> {
                (*error == "skipped").then_some(Skip::Undone)
            }
        }
        let mut world = Skipping {
            world: TestWorld::default(),
            replays: Vec::new(),
        };
        world
            .world
            .connected
            .insert(SITE.to_owned(), (true, vec![Capability::Publish]));
        world.world.files.insert(
            FILE_NAME,
            format!(
                r#"{{"version":1,"records":{{}},"pending":{{"origin":"{SITE}","record":{{"managed":{{"autoApprove.messaging":["messaging"]}},"acknowledged":{{"messaging":{{"decision":"managed","source":"sheet","decidedAt":1}},"publish":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"revision":2}},"operations":[{{"projection":"autoApprove.messaging","enabled":true}},{{"projection":"messagingGrant","enabled":false}},{{"projection":"autoApprove.publish","enabled":false}}]}}}}"#
            ),
        );
        let mut store = loaded(&world.world);
        let record = store.get_record(&site(), &mut world).unwrap();
        assert_eq!(world.replays, [false], "read from the file");
        assert_eq!(
            world.world.effects,
            [
                Effect::Messaging(false),
                Effect::Flag {
                    capability: Capability::Publish,
                    enabled: false
                }
            ],
            "the rule turned on isn't"
        );
        assert_eq!(record.get("revision"), Some(&JsValue::Number(2.0)));
        assert_eq!(record.get("managed").unwrap().stringify(), "{}");
        let acknowledged = record.get("acknowledged").unwrap();
        assert!(acknowledged.get("messaging").is_none(), "asked for again");
        assert!(acknowledged.get("publish").is_some());
        assert!(!world.world.files[FILE_NAME].contains("pending"));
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

    /// A file at its bound refuses a change that turns anything on (a
    /// check's record, its observed manifest), and leaves the store
    /// unloaded; one that only takes away (a disconnect) uses the room past
    /// it (Codex's third review of #704: a full file refused the user's
    /// disconnect), its journal and its commit both written.
    #[test]
    fn a_write_past_the_bound_is_refused_unless_it_only_takes_away() {
        let mut world = TestWorld::default();
        let mut big = String::from("{\"version\":1,\"records\":{},\"pad\":\"");
        big.push_str(&"x".repeat(MAX_FILE_BYTES - 64));
        big.push_str("\"}");
        world.files.insert(FILE_NAME, big.clone());
        let mut store = loaded(&world);
        assert_eq!(store.disconnect(&site(), &mut world), Ok(true));
        assert_eq!(world.saves.len(), 2, "its journal, then its commit");
        assert!(world.saves[0].text.len() > MAX_FILE_BYTES);
        assert!(store.is_loaded());
        world.files.insert(FILE_NAME, big);
        let mut store = loaded(&world);
        let CheckStep::Fetch(fetch) = store
            .check(&site(), URL, true, Owner::Page, &mut world, NOW)
            .unwrap()
        else {
            panic!("a fetch");
        };
        let missing = Fetched::Answered {
            status: 404,
            body: b"Not Found",
        };
        let CheckStep::Fetch(fetch) = store
            .check_fetched(fetch, missing, &mut world, NOW, || [7; 24])
            .unwrap()
        else {
            panic!("the next file's fetch");
        };
        let body = manifest(&["publish"]);
        let err = store
            .check_fetched(
                fetch,
                Fetched::Answered {
                    status: 200,
                    body: body.as_bytes(),
                },
                &mut world,
                NOW,
                || [7; 24],
            )
            .unwrap_err();
        assert_eq!(err, ManifestError::Full);
        assert!(!store.is_loaded());
    }

    /// A check of `caps` for the site, to its end: its answer, or its
    /// error.
    fn check_to_end(
        store: &mut ManifestStore,
        world: &mut TestWorld,
        caps: &[&str],
    ) -> Result<JsValue, ManifestError<&'static str>> {
        let CheckStep::Fetch(fetch) = store.check(&site(), URL, true, Owner::Page, world, NOW)?
        else {
            panic!("a fetch");
        };
        let missing = Fetched::Answered {
            status: 404,
            body: b"Not Found",
        };
        let CheckStep::Fetch(fetch) =
            store.check_fetched(fetch, missing, world, NOW, || [9; 24])?
        else {
            panic!("the next file's fetch");
        };
        let body = manifest(caps);
        match store.check_fetched(
            fetch,
            Fetched::Answered {
                status: 200,
                body: body.as_bytes(),
            },
            world,
            NOW,
            || [9; 24],
        )? {
            CheckStep::Done(answer) => Ok(answer),
            CheckStep::Fetch(_) => panic!("an answer"),
        }
    }

    /// The store's file: `records` (key, record) and a pad of `pad` bytes.
    fn file_of(records: &[(&str, JsValue)], pad: usize) -> String {
        let mut doc = empty_doc();
        for (key, record) in records {
            doc.get_mut("records")
                .unwrap()
                .set(JsString::from(*key), record.clone());
        }
        doc.set("pad", JsValue::String(JsString::from("x".repeat(pad))));
        doc.stringify_pretty()
    }

    /// A file of `records` padded so its text and its removals' room are
    /// `MAX_FILE_BYTES - slack`: the most a change other than a removal
    /// leaves, but for `slack`.
    fn file_at_the_room(records: &[(&str, JsValue)], slack: usize) -> String {
        let probe = file_of(records, 0);
        let doc = read_doc(probe.as_bytes()).unwrap();
        let used = probe.len() + removal_room(&doc);
        let text = file_of(records, MAX_FILE_BYTES - slack - used);
        let doc = read_doc(text.as_bytes()).unwrap();
        assert_eq!(text.len() + removal_room(&doc), MAX_FILE_BYTES - slack);
        text
    }

    /// Codex's fourth review of #704, removal room: a check whose site
    /// already has the grants a manifest asks for (its record acknowledging
    /// them as the user's own, with no projection to make) is no removal:
    /// in a store near its bound it keeps every record's removals' room, so
    /// it is refused, `store_full`, and the same check again is refused the
    /// same way, rather than answer ready once and fill the room.
    #[test]
    fn an_existing_grants_check_keeps_the_removals_room() {
        let mut world = TestWorld::default();
        world
            .connected
            .insert(SITE.to_owned(), (false, vec![Capability::Publish]));
        let other = fc_json::parse(r#"{"managed":{},"acknowledged":{},"revision":1}"#).unwrap();
        world.files.insert(
            FILE_NAME,
            file_at_the_room(&[("https://other.example", other)], 200),
        );
        for attempt in 0..2 {
            let mut store = loaded(&world);
            let err = check_to_end(&mut store, &mut world, &["publish"]).unwrap_err();
            assert_eq!(err, ManifestError::Full, "attempt {attempt}");
            assert!(world.saves.is_empty(), "nothing written");
        }
        // With room, the same check answers ready, its record written.
        world.files.insert(FILE_NAME, file_of(&[], 0));
        let mut store = loaded(&world);
        let answer = check_to_end(&mut store, &mut world, &["publish"]).unwrap();
        assert_eq!(answer.get("kind").and_then(JsValue::as_str), Some("ready"));
    }

    /// Codex's fourth review of #704, removal room: the largest store a
    /// change other than a removal leaves, its biggest record the site's,
    /// takes the site's detach (its journal copying the record, which grows
    /// by its `detached` entry) and a disconnect; and a file of 2 MiB takes
    /// a disconnect too.
    #[test]
    fn a_removal_fits_the_largest_store_left() {
        let big = format!(
            r#"{{"managed":{{"autoApprove.publish":["publish"]}},"acknowledged":{{"publish":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"revision":1,"app":{{"name":"N","description":"{}"}}}}"#,
            "d".repeat(MAX_FILE_BYTES / 2)
        );
        let record = fc_json::parse(&big).unwrap();
        let mut world = TestWorld::default();
        world
            .connected
            .insert(SITE.to_owned(), (false, vec![Capability::Publish]));
        world
            .files
            .insert(FILE_NAME, file_at_the_room(&[(SITE, record.clone())], 0));
        let mut store = loaded(&world);
        store
            .detach_managed(
                &site(),
                Projection::AutoApprove(Capability::Publish),
                &mut world,
            )
            .unwrap();
        assert_eq!(world.saves.len(), 2, "its journal, then its commit");
        assert!(world.saves[0].text.len() > MAX_FILE_BYTES);
        assert_eq!(store.disconnect(&site(), &mut world), Ok(true));
        let mut world = TestWorld::default();
        // A primary of 2 MiB exactly: the journal's envelope fits past it.
        let held = file_of(&[(SITE, record.clone())], 0);
        let text = file_of(&[(SITE, record)], 2 * MAX_FILE_BYTES - held.len());
        assert_eq!(text.len(), 2 * MAX_FILE_BYTES);
        world.files.insert(FILE_NAME, text);
        let mut store = loaded(&world);
        assert_eq!(store.disconnect(&site(), &mut world), Ok(true));
    }

    /// Codex's fourth review of #704, durability: a save that holds a
    /// journal says so, which the daemon fails unless it is flushed, and
    /// the commit that replaces it doesn't.
    #[test]
    fn a_journals_save_is_marked_and_its_commit_not() {
        let mut world = TestWorld::default();
        let mut store = loaded(&world);
        let token = consent(&mut store, &mut world, &["publish"], Owner::InProcess, 1);
        let saves = world.saves.len();
        store
            .decide(&token, "allow", Owner::InProcess, &mut world, NOW)
            .unwrap();
        let journals: Vec<bool> = world.saves[saves..]
            .iter()
            .map(|save| save.journal)
            .collect();
        assert_eq!(journals, [true, false]);
    }

    /// The twentieth review of #701, A4: five successive detaches of
    /// projections a small `existing-grant` record doesn't manage (the
    /// user's Publish off, messaging granted and its rule on, storage
    /// granted and its rule on) release nothing. On a store written before
    /// the removals' room was kept, its text and that room past 1 MiB, they
    /// write nothing, where they once spent the room a real release needs:
    /// the target's release of its managed rule still fits and lets it go.
    /// With the room there, they name `detached` as the reference does.
    #[test]
    fn detaches_of_what_a_record_doesnt_manage_never_spend_a_releases_room() {
        let other = JsString::from(
            "bzz://6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f",
        );
        let existing = r#"{"managed":{},"acknowledged":{"publish":{"decision":"existing-grant","source":"sheet","decidedAt":1}},"revision":1}"#;
        let target = r#"{"managed":{"autoApprove.publish":["publish"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;
        let five = [
            Projection::AutoApprove(Capability::Publish),
            Projection::MessagingGrant,
            Projection::AutoApprove(Capability::Messaging),
            Projection::StorageGrant,
            Projection::AutoApprove(Capability::Storage),
        ];
        let store_text = |pad: usize| {
            let text = format!(
                r#"{{"version":1,"records":{{"{other}":{existing},"{}":{target}}},"pad":"{}"}}"#,
                site(),
                "x".repeat(pad)
            );
            fc_json::parse(&text).unwrap().stringify_pretty()
        };
        // With room: each names `detached`, as the reference does.
        let mut world = TestWorld::default();
        world.files.insert(FILE_NAME, store_text(0));
        let mut store = loaded(&world);
        for projection in five {
            store
                .detach_managed(&other, projection, &mut world)
                .unwrap();
        }
        let record = store.get_record(&other, &mut world).unwrap();
        assert_eq!(
            props(record.get("detached").unwrap()).len(),
            5,
            "named with room"
        );
        let grown = store_text(0).len();
        let after_five = world.saves.last().unwrap().text.len();
        // Without it: a legacy store whose text, with the five detaches the
        // old allowance took, would leave the target's release no room.
        let removal: usize = [other.len(), site().len()]
            .iter()
            .map(|k| RECORD_REMOVAL_ROOM + k)
            .sum();
        let start = MAX_FILE_BYTES + removal - (after_five - grown);
        let pad = start - store_text(0).len();
        let mut world = TestWorld::default();
        world.files.insert(FILE_NAME, store_text(pad));
        assert_eq!(world.files[FILE_NAME].len(), start);
        let mut store = loaded(&world);
        for projection in five {
            store
                .detach_managed(&other, projection, &mut world)
                .unwrap();
            assert!(world.saves.is_empty(), "{projection:?}: nothing written");
        }
        assert!(
            store
                .get_record(&other, &mut world)
                .unwrap()
                .get("detached")
                .is_none(),
            "nothing named"
        );
        store
            .detach_managed(
                &site(),
                Projection::AutoApprove(Capability::Publish),
                &mut world,
            )
            .unwrap();
        let record = store.get_record(&site(), &mut world).unwrap();
        assert!(
            record
                .get("managed")
                .unwrap()
                .get("autoApprove.publish")
                .is_none(),
            "the target's owner let go of"
        );
        assert!(world.saves.last().unwrap().text.len() > MAX_FILE_BYTES);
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
        // The connection changed by hand disconnects: the record goes and
        // the feed grant with it, but the connection is the user's own
        // revoke's, which comes first, so the journal names none: a replay
        // of it can't take back a connection the user made since.
        world.effects.clear();
        let saves = world.saves.len();
        store
            .detach_managed(&site(), Projection::Connection, &mut world)
            .unwrap();
        assert_eq!(world.effects, [Effect::FeedGrant(false)]);
        let journal = fc_json::parse(&world.saves[saves].text).unwrap();
        assert_eq!(
            journal
                .get("pending")
                .and_then(|p| p.get("operations"))
                .map(JsValue::stringify)
                .as_deref(),
            Some(r#"[{"projection":"feedGrant","enabled":false}]"#)
        );
        assert_eq!(
            store.get_record(&site(), &mut world).unwrap(),
            JsValue::Null
        );
        assert!(!world.feeds.has_feed_grant(&site()));
        assert!(world.connected(&site()));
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
            let mut store = ManifestStore::new();
            store
                .load(&FileRead::Bytes(bad.as_bytes().to_vec()), || {
                    FileRead::found(Some(good.clone()))
                })
                .unwrap();
            assert!(store.loaded_from_backup, "{bad}");
            let mut store = ManifestStore::new();
            assert_eq!(
                store.load(&FileRead::Bytes(bad.as_bytes().to_vec()), || {
                    FileRead::Missing
                }),
                Err(Unreadable::Damaged),
                "{bad}"
            );
        }
        // Missing: empty, the backup unread.
        let mut store = ManifestStore::new();
        store
            .load(&FileRead::Missing, || panic!("read the backup"))
            .unwrap();
        assert_eq!(store.doc, Some(empty_doc()));
    }

    // --- #701's tests, carried into #704's design ---

    /// Sixth look: the committed-size check alone. A decision on a site's
    /// existing record (the one its check saved) on a store a few bytes
    /// under the bound: the record it commits takes the store past it, so
    /// it is refused before its journal is saved, which would fit
    /// (`MAX_HELD_BYTES`): no save, no effect, the store left to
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
        // #704 checks the fit on a copy: the live store stays as it was
        // (#701 unloaded it, read again at the next op).
        assert!(store.is_loaded(), "the live store left as it was");
    }

    /// A prune whose journal can't be saved leaves nothing of its edit: the
    /// live document, whose record's owners it had removed, goes, and the
    /// record read again still owns its grants; once saves go through, the
    /// prune runs, the grants taken back. (#701 refused the prune before its
    /// journal where the other stores couldn't take its operations; on
    /// #704's base a removal always fits them, so the refusal is a failed
    /// save here.)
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
        world.fail_saves = true;
        // Refused, and refused again (another absent check), while saves
        // fail: each time nothing saved, and a get (the document read again
        // where the refusal let it go, as the ops read it) finds the record
        // still owning its grants.
        let mut store = loaded(&world);
        for _ in 0..2 {
            assert_eq!(
                store.prune_record(&mut world, &site()),
                Err(ManifestError::World("disk full"))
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
        // Saves again: the prune takes its grants back, and the record goes,
        // in a fresh load too.
        world.fail_saves = false;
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
        assert!(world.saves[0].text.len() <= MAX_HELD_BYTES);
        assert!(world.saves[1].text.len() <= MAX_FILE_BYTES);
        assert!(
            read_doc(world.saves[0].text.as_bytes()).is_some(),
            "with its journal"
        );
        let unjournaled = world.saves[0].text.replace("\"pending\"", "\"pendinG\"");
        // Past the bound with no journal: read too, as #704 writes a store
        // no longer than it is (#701 read it as one that doesn't parse).
        assert!(
            read_doc(unjournaled.as_bytes()).is_some(),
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

    /// Sixth look, as #704's store reads it: a compact file within the
    /// bound that passes it once written, and a journal another writer made
    /// whose commit would pass it, read (#701 read them as damaged: they
    /// could never be written again); #704 writes such a store as long as a
    /// change leaves it no longer than it is, so neither is stuck. A
    /// journal past the bound whose commit fits reads too.
    /// The twenty-first review of #701, A4.2: a change no longer than the
    /// file is still held to the release bound. At the bound, a decision
    /// that adds an owner at the same length (a shorter receipt for the
    /// owner's entry) is refused, both for a record gaining its first owner
    /// and for a managed record adding a decision; the same change one byte
    /// below the bound's need fits.
    #[test]
    fn an_equal_length_change_adding_an_owner_keeps_the_release_bound() {
        let unowned = r#"{"managed":{},"acknowledged":{"publish":{"decision":"existing-grant","source":"sheet","decidedAt":1}},"revision":1}"#;
        let owned = r#"{"managed":{"autoApprove.publish":["publish"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;
        let two = r#"{"managed":{"autoApprove.publish":["publish"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1},"feeds":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;
        let doc = |record: &str, pad: usize| {
            fc_json::parse(&format!(
                r#"{{"version":1,"records":{{"{SITE}":{record}}},"pad":"{}"}}"#,
                "x".repeat(pad)
            ))
            .unwrap()
        };
        let measure = |d: &JsValue| d.stringify_pretty().len();
        for (before, after) in [(unowned, owned), (owned, two)] {
            // `before` exactly at the bound.
            let base = doc(before, 0);
            let pad = MAX_RELEASE_BOUND
                - measure(&base)
                - release_room(&base)
                - largest_journal_copy(&base);
            let at = doc(before, pad);
            assert!(admissible(measure(&at), &at), "{before}: at the bound");
            // `after` at the same length: its pad shorter by the record's growth.
            let grown = measure(&doc(after, 0)) - measure(&base);
            let same = doc(after, pad - grown);
            assert_eq!(measure(&same), measure(&at), "the same length");
            assert!(release_room(&same) > release_room(&at), "it needs more");
            assert!(
                !fits_text(measure(&same), &same, measure(&at), Room::Ordinary),
                "{after}: refused at the same length"
            );
            // With the room its need takes, it fits.
            let extra = release_room(&same) - release_room(&at)
                + largest_journal_copy(&same).saturating_sub(largest_journal_copy(&at));
            let room = doc(after, pad - grown - extra);
            assert!(
                fits_text(measure(&room), &room, measure(&at), Room::Ordinary),
                "{after}: fits with room"
            );
        }
    }

    /// The twenty-first review of #701, A4.2, end to end: a record of
    /// twenty receipts, its oldest padded so a decision's twenty-first
    /// receipt (the oldest dropped) keeps the store's length while adding
    /// an owner (an ownerless record's first) or a decision (a managed
    /// record's second). At the release bound the decision is refused,
    /// nothing of it saved and the primary reloading as it was, with the
    /// oldest receipt varied by a byte either way. With room for what it
    /// adds, it is made and keeps the bound; the store reloads from its
    /// primary alone after it, its release and its prune.
    #[test]
    fn a_twenty_first_receipt_adding_an_owner_keeps_the_release_bound() {
        let receipt = |pad: usize| {
            format!(
                r#"{{"decidedAt":1,"outcome":"managed","originShown":"{SITE}","manifestNameShown":"N","manifestDescriptionShown":"{}","rows":[],"rawHash":"h"}}"#,
                "y".repeat(pad)
            )
        };
        let record = |owned: bool, oldest: usize| {
            let receipts: Vec<String> = (0..MAX_RECEIPTS)
                .map(|i| receipt(if i == 0 { oldest } else { 0 }))
                .collect();
            let (managed, acknowledged) = if owned {
                (
                    r#"{"autoApprove.publish":["publish"]}"#,
                    r#"{"publish":{"decision":"managed","source":"sheet","decidedAt":1}}"#,
                )
            } else {
                ("{}", "{}")
            };
            fc_json::parse(&format!(
                r#"{{"managed":{managed},"acknowledged":{acknowledged},"revision":1,"receipts":[{}]}}"#,
                receipts.join(",")
            ))
            .unwrap()
        };
        let sum = |text: &str| {
            let doc = fc_json::parse(text).unwrap();
            text.len() + release_room(&doc) + largest_journal_copy(&doc)
        };
        let world_of = |file: String, owned: bool| {
            let mut world = TestWorld::default();
            if owned {
                world
                    .connected
                    .insert(SITE.to_owned(), (false, vec![Capability::Publish]));
            }
            world.files.insert(FILE_NAME, file);
            world
        };
        // `record` as a check leaves it (its `observed` and `app`), so the
        // check before a decision rewrites the same bytes.
        let checked = |owned: bool, oldest: usize| {
            let mut world = world_of(file_of(&[(SITE, record(owned, oldest))], 0), owned);
            let mut store = loaded(&world);
            let caps: &[&str] = if owned {
                &["publish", "messaging"]
            } else {
                &["publish"]
            };
            consent(&mut store, &mut world, caps, Owner::InProcess, 1);
            fc_json::parse(&world.files[FILE_NAME])
                .unwrap()
                .get("records")
                .and_then(|records| records.get(SITE))
                .cloned()
                .unwrap()
        };
        // The manifest's allow on a store of `file`: its answer, the world
        // after and the store.
        let decide = |file: String, owned: bool| {
            let mut world = world_of(file, owned);
            let mut store = loaded(&world);
            assert!(store.is_loaded());
            let caps: &[&str] = if owned {
                &["publish", "messaging"]
            } else {
                &["publish"]
            };
            let token = consent(&mut store, &mut world, caps, Owner::InProcess, 1);
            let answer = store
                .decide(&token, "allow", Owner::InProcess, &mut world, NOW)
                .err();
            (answer, world, store)
        };
        // Reloaded from the primary alone, as it was saved.
        let reloads = |world: &TestWorld| {
            let primary = world.files[FILE_NAME].clone();
            assert!(sum(&primary) <= MAX_RELEASE_BOUND, "within the bound");
            let mut alone = TestWorld::default();
            alone.files.insert(FILE_NAME, primary);
            assert!(loaded(&alone).is_loaded(), "its primary reads");
        };
        for owned in [false, true] {
            // Where there's room: what the decision adds to the text.
            let small = file_of(&[(SITE, checked(owned, 0))], 0);
            let (answer, world, _) = decide(small.clone(), owned);
            assert_eq!(answer, None);
            let grown = world.files[FILE_NAME].len() - small.len();
            // The oldest receipt longer by that: the same length, and more
            // to release.
            let same = file_of(&[(SITE, checked(owned, grown))], 0);
            let (answer, world, _) = decide(same.clone(), owned);
            assert_eq!(answer, None);
            assert_eq!(world.files[FILE_NAME].len(), same.len(), "the same length");
            let added = sum(&world.files[FILE_NAME]) - sum(&same);
            assert!(added > 0, "it adds to what a release needs");
            // At the bound: refused, a byte either way too.
            for oldest in [grown - 1, grown, grown + 1] {
                let base = file_of(&[(SITE, checked(owned, oldest))], 0);
                let at = file_of(
                    &[(SITE, checked(owned, oldest))],
                    MAX_RELEASE_BOUND - sum(&base),
                );
                assert_eq!(sum(&at), MAX_RELEASE_BOUND);
                let (answer, world, _) = decide(at.clone(), owned);
                assert_eq!(
                    answer,
                    Some(ManifestError::Full),
                    "owned {owned}, oldest {oldest}"
                );
                assert_eq!(world.files[FILE_NAME], at, "nothing of it saved");
                reloads(&world);
            }
            // With room for what it adds: made, at the bound.
            let room = file_of(
                &[(SITE, checked(owned, grown))],
                MAX_RELEASE_BOUND - sum(&same) - added,
            );
            let (answer, mut world, mut store) = decide(room, owned);
            assert_eq!(answer, None, "owned {owned}: made with room");
            assert_eq!(sum(&world.files[FILE_NAME]), MAX_RELEASE_BOUND);
            reloads(&world);
            store
                .detach_managed(
                    &site(),
                    Projection::AutoApprove(Capability::Publish),
                    &mut world,
                )
                .unwrap();
            assert!(
                world
                    .saves
                    .iter()
                    .all(|save| save.text.len() <= MAX_HELD_BYTES)
            );
            reloads(&world);
            assert_eq!(store.disconnect(&site(), &mut world), Ok(true));
            reloads(&world);
        }
    }

    /// The twenty-first review of #701, load and replay: a journal that
    /// fits the file's raw bound but whose commit couldn't keep the room
    /// its releases need is read as past its bound, as a store with no
    /// journal is; one just within it is read.
    #[test]
    fn a_journal_whose_commit_lacks_release_room_is_past_its_bound() {
        let owned = r#"{"managed":{"autoApprove.publish":["publish"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;
        let file = |pad: usize| {
            format!(
                r#"{{"version":1,"records":{{}},"pad":"{}","pending":{{"origin":"{SITE}","record":{owned},"operations":[]}}}}"#,
                "x".repeat(pad)
            )
        };
        let committed = |pad: usize| committed_shape(&fc_json::parse(&file(pad)).unwrap());
        let base = committed(0);
        let at = MAX_RELEASE_BOUND
            - base.stringify_pretty().len()
            - release_room(&base)
            - largest_journal_copy(&base);
        assert!(file(at + 1).len() <= MAX_HELD_BYTES, "within the raw bound");
        assert!(read_doc(file(at).as_bytes()).is_some(), "its commit fits");
        assert!(
            read_doc(file(at + 1).as_bytes()).is_none(),
            "its commit doesn't"
        );
        // Read again: the same (no backup of it taken for the store).
        assert!(read_doc(file(at + 1).as_bytes()).is_none());
    }

    /// The twenty-first review of #701, A4.1: the room a release keeps
    /// covers the journal's copy of the largest record. A store whose
    /// large record's journal wouldn't fit beside it is read as past its
    /// bound; one within it takes that record's release, its journal saved
    /// within the file's bound.
    #[test]
    fn a_large_records_release_journal_fits() {
        let record = |receipts: usize| {
            format!(
                r#"{{"managed":{{"autoApprove.publish":["publish"]}},"acknowledged":{{"publish":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"revision":1,"receipts":[{}]}}"#,
                vec!["0"; receipts].join(",")
            )
        };
        let text = |receipts: usize, pad: usize| {
            fc_json::parse(&format!(
                r#"{{"version":1,"records":{{"{SITE}":{}}},"pad":"{}"}}"#,
                record(receipts),
                "x".repeat(pad)
            ))
            .unwrap()
            .stringify_pretty()
        };
        let receipts = 60_000;
        let base = fc_json::parse(&text(receipts, 0)).unwrap();
        let copy = largest_journal_copy(&base);
        assert!(copy > 64 * 1024, "a record past the old headroom");
        let at = MAX_RELEASE_BOUND - text(receipts, 0).len() - release_room(&base) - copy;
        // Past the bound by its journal's copy: read as past its bound.
        assert!(read_doc(text(receipts, at + 1).as_bytes()).is_none());
        // Within it: the release saves its journal within the file's bound.
        let mut world = TestWorld::default();
        world.files.insert(FILE_NAME, text(receipts, at));
        let mut store = loaded(&world);
        assert!(store.is_loaded());
        store
            .detach_managed(
                &site(),
                Projection::AutoApprove(Capability::Publish),
                &mut world,
            )
            .unwrap();
        assert!(
            world
                .saves
                .iter()
                .all(|save| save.text.len() <= MAX_HELD_BYTES)
        );
        let record = store.get_record(&site(), &mut world).unwrap();
        assert!(
            record
                .get("managed")
                .unwrap()
                .get("autoApprove.publish")
                .is_none()
        );
    }

    /// The twentieth review of #701, A4's invariant: letting go of each
    /// owner of a record that manages the connection, Publish, Messaging and
    /// storage, in turn, never adds more than the need it settles: the
    /// text and every record's remaining need never grow, so a store read
    /// within its bound takes every release.
    #[test]
    fn a_release_adds_no_more_than_the_need_it_settles() {
        let record = r#"{"managed":{"connection":["publish","messaging"],"autoApprove.publish":["publish"],"messagingGrant":["messaging"],"autoApprove.messaging":["messaging"],"storageGrant":["storage"],"autoApprove.storage":["storage"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1},"messaging":{"decision":"managed","source":"sheet","decidedAt":1},"storage":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":9}"#;
        let mut world = TestWorld::default();
        world.files.insert(
            FILE_NAME,
            format!(r#"{{"version":1,"records":{{"{SITE}":{record}}}}}"#),
        );
        let mut store = loaded(&world);
        let measure = |text: &str| {
            let doc = fc_json::parse(text).unwrap();
            doc.stringify_pretty().len() + release_room(&doc)
        };
        let mut before = measure(&world.files[FILE_NAME]);
        for projection in [
            Projection::AutoApprove(Capability::Publish),
            Projection::MessagingGrant,
            Projection::AutoApprove(Capability::Messaging),
            Projection::StorageGrant,
            Projection::AutoApprove(Capability::Storage),
        ] {
            store
                .detach_managed(&site(), projection, &mut world)
                .unwrap();
            let after = measure(&world.saves.last().unwrap().text);
            assert!(after <= before, "{projection:?}: {after} > {before}");
            before = after;
        }
    }

    /// The twentieth review of #701, A4, at load: a store with no journal
    /// is read while its text and its records' releases fit their bound
    /// ([`MAX_RELEASE_BOUND`]), so every release it can take fits; one a
    /// byte past it (only a writer without the removals' room makes one)
    /// is read as one past its bound. A record that manages nothing needs
    /// no room.
    #[test]
    fn a_store_is_read_only_with_room_for_its_releases() {
        let target = r#"{"managed":{"autoApprove.publish":["publish"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;
        let text = |pad: usize| {
            fc_json::parse(&format!(
                r#"{{"version":1,"records":{{"{SITE}":{target}}},"pad":"{}"}}"#,
                "x".repeat(pad)
            ))
            .unwrap()
            .stringify_pretty()
        };
        let need = release_need(&fc_json::parse(target).unwrap());
        assert_eq!(need, DETACHED_ROOM + INDIVIDUAL_ROOM + REVISION_ROOM);
        let copy = largest_journal_copy(&fc_json::parse(&text(0)).unwrap());
        let at = MAX_RELEASE_BOUND - need - copy - text(0).len();
        assert!(read_doc(text(at).as_bytes()).is_some(), "at the bound");
        assert!(
            read_doc(text(at + 1).as_bytes()).is_none(),
            "a byte past it"
        );
        let unowned = r#"{"managed":{},"acknowledged":{},"revision":1}"#;
        assert_eq!(release_need(&fc_json::parse(unowned).unwrap()), 0);
    }

    #[test]
    fn a_store_past_the_bound_as_the_core_writes_it_reads() {
        // 200,000 zeros: two bytes each compact, seven written.
        let zeros = vec!["0"; 200_000].join(",");
        let compact = format!(r#"{{"version":1,"records":{{}},"pad":[{zeros}]}}"#);
        assert!(compact.len() <= MAX_FILE_BYTES);
        let doc = parse_file(compact.as_bytes()).unwrap();
        assert!(doc.stringify_pretty().len() > MAX_FILE_BYTES);
        assert!(read_doc(compact.as_bytes()).is_some());
        // A record its own release's journal can still copy (the
        // twenty-first review of #701: one past that is read as past its
        // bound, `a_journal_whose_commit_lacks_release_room_is_past_its_bound`).
        let receipts = vec!["0"; 50_000].join(",");
        let journal = format!(
            r#"{{"version":1,"records":{{}},"pending":{{"origin":"{SITE}","record":{{"acknowledged":{{}},"revision":1,"receipts":[{receipts}]}},"operations":[]}}}}"#
        );
        assert!(journal.len() <= MAX_FILE_BYTES);
        let small = r#"{"version":1,"records":{}}"#;
        assert!(read_doc(small.as_bytes()).is_some(), "the store beside it");
        assert!(read_doc(journal.as_bytes()).is_some());
        // The file itself, not its backup.
        let mut world = TestWorld::default();
        world.files.insert(FILE_NAME, journal);
        let store = loaded(&world);
        assert!(store.is_loaded());
        assert!(!store.loaded_from_backup);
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
        assert!(store.journal_origin().is_some());
        let other = JsString::from("bzz://6b6b");
        store
            .run_transaction(&mut world, &other, None, &[], Room::Ordinary, None)
            .unwrap();
        assert_eq!(world.effects, [Effect::Connect], "the journal's, first");
        assert!(store.journal_origin().is_none());
        let record = store.record::<()>(&site()).unwrap().cloned().unwrap();
        assert_eq!(record.get("revision"), Some(&JsValue::Number(2.0)));
        assert!(store.record::<()>(&other).unwrap().is_none(), "its own");
        assert!(!world.files[FILE_NAME].contains("pending"));
    }
}
