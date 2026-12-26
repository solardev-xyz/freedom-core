//! `swarm-feeds.json` (the reference's `swarm/feed-store.js`): each site's
//! publisher identities, its feed grant and its feeds.
//!
//! `{ version: 2, nextPublisherKeyIndex, origins: { [key]: {
//! activeIdentityId, identities, feedGranted, grantedAt, feeds } } }`. An
//! identity is `bee-wallet` (the node's wallet key, which every site
//! shares), `app-scoped:site:<n>` (the site's own publisher key number `n`,
//! which its `siteKey: { site, index }` names, so the recovery phrase
//! restores it: freedom-browser #1155), `app-scoped:<n>` (one made before
//! that, at the counter's index `n`), or a stored `ethereum-wallet` one,
//! which loads and fails on use (#89).
//!
//! [`FeedStore::load`] reads the file as `loadFeeds` does: a version 1
//! file is migrated, kept aside as `swarm-feeds.v1-backup.json` and
//! written over; a file that doesn't parse, isn't an object, or whose
//! `origins` or counter is invalid is kept aside as
//! `swarm-feeds.corrupt.json`, one of another version as
//! `swarm-feeds.unsupported.json` (each the first free name, `-1`, `-2`, …
//! before `.json`), and the store starts empty, written at the next change.
//! A version 2 file's invalid sites are dropped, as `validateV2Store` drops
//! them.
//!
//! Each change answers the text the reference writes ([`Changed::write`])
//! and the user's change a permission manifest must let go of
//! ([`Changed::detach`], `notifyManifestMutation`).
//!
//! What differs from the reference:
//! - `index-allocation` (design 0015, F-8): a new publisher index is the
//!   larger of `nextPublisherKeyIndex` and one past every app-scoped index
//!   stored, so a counter at or below a held index never hands it out
//!   again. The preview, and the check of `createAppScopedIdentityAt`, use
//!   the same next index.
//! - The bound (design 0015, Budgets): a change whose text would pass
//!   [`MAX_FILE_BYTES`] is refused (`store_full`), except a feed grant's
//!   revoke, which is never refused for size: it may take the file up to
//!   [`MAX_HELD_BYTES`], the room every granted site's revoke can need, so
//!   a user can always take access away. A file past that, or one past
//!   [`MAX_FILE_BYTES`] whose revokes wouldn't fit, is kept aside as one
//!   that doesn't parse (the design says nothing of reading one; the
//!   reference reads any size). That holds for a file in the form the
//!   core and the reference write; a hand-made one in a shorter form loads
//!   as it is, and its text as written may pass the bound, so that no
//!   change, a revoke included, can be written until it is smaller. Its
//!   feed grant then doesn't outlast the site's disconnect, which every
//!   feed write's guard reads.
//! - A site whose `feeds` isn't an object of objects is rebuilt as
//!   `sanitizeV2OriginEntry` rebuilds it, even when every site is valid
//!   (the reference then keeps the file's sites as they are): the core
//!   never holds a feed map it can't read as one. No reference writer makes
//!   one (deviation `store-shapes`, `feeds-load-feed-maps-kept`).
//! - An identity kept under a key other than its own `id` is left out at
//!   load (deviation `store-shapes`), so no two of a site's identities
//!   share an id, and each feed names at most one of them. A site whose
//!   active identity is left out is dropped, as the reference drops one
//!   whose active identity is missing. No reference writer makes one.
//! - `getEthereumWalletIdentityReferences` is built once, as the typed
//!   answer, from each site's matching identities and one pass over its
//!   feeds, and refused once what it holds would pass 1 MiB (deviation
//!   `identity-references-bound`): the reference repeats a site's key in
//!   every reference, so a store well within its own bound could make an
//!   answer of any size.
//! - `getEthereumWalletIdentityReferences` orders its sites with
//!   `localeCompare`: ICU's root collation for printable ASCII, the text
//!   permission keys are written in, and UTF-16 code-unit order for a key
//!   with anything else (design 0015, SWM-4's D8; deviation `collation`,
//!   [`crate::js::locale_compare`]).

use fc_json::{JsString, JsValue};

use super::manifests::Projection;
use super::{
    StoreError, Thrown, UNDEFINED, file_text, get, get_mut, is_plain_object, is_str, key_count,
    object, or_falsy, or_nullish, parse_file, property_key, props, spread, strict_equals, template,
    text, time, truthy,
};
use crate::site_keys::SiteKey;
use crate::value::Value;

/// The file's name at the Freedom root.
pub const FILE_NAME: &str = "swarm-feeds.json";

/// The most a change other than a feed grant's revoke may leave the file
/// holding, in bytes (design 0015, Budgets: 16 MiB).
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// The room kept past [`MAX_FILE_BYTES`] for feed grants' revokes. A
/// revoke turns a site's `feedGranted` to `false`, as many as 4 bytes more
/// than the value it replaces (`1`, or `0`), or the property itself where
/// the entry has none ([`ABSENT_GRANT_BYTES`]), and is never refused for
/// size. A store the core or the reference writes within
/// [`MAX_FILE_BYTES`] holds a boolean in every entry, and can't hold
/// enough sites for their revokes to need more: each takes an entry of
/// more than 64 bytes (a test holds this to the smallest entry the store
/// keeps).
pub const REVOKE_ROOM: usize = 1024 * 1024;

/// The most a revoke adds to an entry that has no `feedGranted`: the
/// property, its indent, and the comma before it.
const ABSENT_GRANT_BYTES: usize = 32;

/// The most the file may hold: [`MAX_FILE_BYTES`] and [`REVOKE_ROOM`].
pub const MAX_HELD_BYTES: usize = MAX_FILE_BYTES + REVOKE_ROOM;

/// `CURRENT_VERSION`.
const CURRENT_VERSION: f64 = 2.0;

/// `MAX_IDENTITY_LABEL_BYTES`.
const MAX_IDENTITY_LABEL_BYTES: usize = 80;

/// The Bee wallet identity's mode and id (`BEE_WALLET_IDENTITY_ID`).
pub const BEE_WALLET: &str = "bee-wallet";
/// An app-scoped identity's mode.
pub const APP_SCOPED: &str = "app-scoped";
/// `SITE_KEY_IDENTITY_ID_PREFIX`: a site's own identity's id, before its
/// number.
const SITE_IDENTITY: &str = "app-scoped:site:";
/// The removed mode (#89), which loads and fails on use.
pub const ETHEREUM_WALLET: &str = "ethereum-wallet";

/// `ETHEREUM_WALLET_UNAVAILABLE`.
pub const ETHEREUM_WALLET_UNAVAILABLE: &str =
    "Ethereum wallet publisher identities aren't available. Choose another publisher identity.";

/// `createAppScopedIdentityAt`'s refusal code, when another identity took
/// the index the prompt showed.
pub const IDENTITY_TAKEN: &str = "identity_taken";

/// A site's signers ([`FeedStore::signers`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteSigners {
    pub key: JsString,
    /// The key its feed writes sign with now, if any can.
    pub active: Option<crate::machine::SignKey>,
    /// The key it signs with once a manifest has given it an identity.
    pub manifest: Option<crate::machine::SignKey>,
}

/// The key a site with no entry in the feed store signs with once a
/// manifest has given it an identity: its own first key, as
/// `createAppScopedIdentity` makes it ([`FeedStore::manifest_signer`]).
pub fn site_signer(key: &str) -> crate::machine::SignKey {
    crate::machine::SignKey::SitePublisher(SiteKey::publisher(key, 0.0))
}

/// Who makes a change: the user (the chrome, a page's prompt) or a
/// permission manifest's projection, whose changes report nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    User,
    Manifest,
}

/// A change's answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Changed<T> {
    pub value: T,
    /// The file's text after the change, where the reference saves.
    pub write: Option<String>,
    /// The projection a permission manifest owns that the user just
    /// changed (`notifyManifestMutation`): its record lets go of it
    /// ([`super::manifests::ManifestStore::detach_managed`]).
    pub detach: Option<Projection>,
}

/// A write the load asks for, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadWrite {
    /// `fs.copyFileSync(file, name)`: the file as it was read, kept aside
    /// under `name` in the same directory.
    Backup { name: String },
    /// The migrated store's text, written over the file. Where that write
    /// fails, the reference keeps the file aside again as one that doesn't
    /// load (`swarm-feeds.corrupt.json`, [`backup_name`]) and starts empty
    /// ([`FeedStore::empty`]). The daemon leaves the file as it is and the
    /// store unread instead, the copies it made taken away again, so no
    /// later write puts an empty store over the v1 file.
    Write(String),
}

/// What [`FeedStore::load`] read, and the writes it asks for.
#[derive(Debug, Clone, PartialEq)]
pub struct Loaded {
    pub store: FeedStore,
    pub writes: Vec<LoadWrite>,
    /// A v1 file whose migration's text passes the bound: the reference
    /// keeps it aside twice and starts empty (`writes`, `store`). The
    /// daemon leaves it as it is, the store unread, as the file is whole
    /// and no store the core can write holds it.
    pub unrepresentable: bool,
}

/// Where the reference asks the identity core (identity-manager.js) for the
/// owners an identity list shows.
pub trait Owners {
    /// `getBeeWalletAddress()`: the Bee wallet's address, or `None` while
    /// the vault is locked.
    fn bee_wallet(&mut self) -> Result<Option<String>, Thrown>;
    /// `getPublisherAddress(index)`'s derivation, for a non-negative
    /// integer `index`: the publisher key's address, or `None` while the
    /// vault is locked.
    fn publisher(&mut self, index: f64) -> Result<Option<String>, Thrown>;
    /// `getSitePublisherKey(site, index)`'s address, or `None` while the
    /// vault is locked.
    fn site_publisher(&mut self, key: SiteKey) -> Result<Option<String>, Thrown>;
    /// `getDerivedWallets()`: the user's accounts, each `{ index, name,
    /// address, … }`.
    fn wallets(&mut self) -> Result<Vec<JsValue>, Thrown>;
}

/// The feed store, as the reference's cache holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct FeedStore {
    root: JsValue,
    /// The sites whose feed access is withheld, whatever their entry says
    /// ([`FeedStore::withhold`]); not part of the file.
    withheld: Withheld,
}

/// The sites whose feed access the daemon withholds (design 0015, D17: a
/// revoke a user's disconnect still owes them, by their key's digest
/// ([`site_digest`]), or every site while those debts can't be read).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Withheld {
    pub all: bool,
    /// Shared, so each copy of the mask a step takes costs nothing.
    pub digests: std::sync::Arc<std::collections::BTreeSet<String>>,
}

impl Withheld {
    fn holds(&self, key: &JsString) -> bool {
        self.all || (!self.digests.is_empty() && self.digests.contains(&site_digest(key.as_str())))
    }
}

/// A site key's digest, which names the debt it owes (design 0015, D17):
/// its UTF-8 bytes' SHA-256, in lowercase hex.
pub fn site_digest(key: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(key.as_bytes());
    let mut text = String::with_capacity(64);
    for byte in digest {
        text.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        text.push(char::from(b"0123456789abcdef"[usize::from(byte & 0xf)]));
    }
    text
}

impl Default for FeedStore {
    fn default() -> Self {
        FeedStore::empty()
    }
}

/// The file's backup name: `swarm-feeds.<suffix>[-<n>].json`, the first
/// that `taken` doesn't name (`getBackupPath`).
pub fn backup_name(suffix: &str, taken: impl Fn(&str) -> bool) -> String {
    let mut index = 0usize;
    loop {
        let extra = if index == 0 {
            String::new()
        } else {
            format!("-{index}")
        };
        let candidate = format!("swarm-feeds.{suffix}{extra}.json");
        if !taken(&candidate) {
            return candidate;
        }
        index += 1;
    }
}

/// Why a file isn't loaded: the suffix of the name it is kept aside under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unloadable {
    Corrupt,
    Unsupported,
}

impl Unloadable {
    fn suffix(self) -> &'static str {
        match self {
            Unloadable::Corrupt => "corrupt",
            Unloadable::Unsupported => "unsupported",
        }
    }
}

enum Parsed {
    V1(JsValue),
    V2(JsValue),
}

impl FeedStore {
    /// The store over a file's root, nothing withheld.
    fn of(root: JsValue) -> Self {
        FeedStore {
            root,
            withheld: Withheld::default(),
        }
    }

    /// The sites whose feed access is withheld from now on: they read as
    /// having no feed grant ([`FeedStore::has_feed_grant`], the identity
    /// states), whatever their entry says, which the file keeps
    /// ([`FeedStore::feed_granted_on_file`]).
    pub fn withhold(&mut self, withheld: Withheld) {
        self.withheld = withheld;
    }

    /// The sites withheld now.
    pub fn withheld(&self) -> &Withheld {
        &self.withheld
    }

    /// `createEmptyStore()`.
    pub fn empty() -> Self {
        let mut root = object();
        root.set("version", JsValue::Number(CURRENT_VERSION));
        root.set("nextPublisherKeyIndex", JsValue::Number(0.0));
        root.set("origins", object());
        FeedStore::of(root)
    }

    /// `loadFeeds()` over the file's bytes (`None` when there is no file).
    /// `taken` says whether a name is already used in the file's directory,
    /// for the backups' names.
    pub fn load(file: Option<&[u8]>, now_ms: u64, taken: impl Fn(&str) -> bool) -> Loaded {
        let Some(bytes) = file else {
            return Loaded {
                store: FeedStore::empty(),
                writes: Vec::new(),
                unrepresentable: false,
            };
        };
        let backup = |suffix: &str| LoadWrite::Backup {
            name: backup_name(suffix, &taken),
        };
        match parse_store(bytes, now_ms) {
            Ok(Parsed::V2(root)) => Loaded {
                store: FeedStore::of(root),
                writes: Vec::new(),
                unrepresentable: false,
            },
            Ok(Parsed::V1(root)) => match file_text(&root, MAX_FILE_BYTES) {
                Ok(text) => Loaded {
                    store: FeedStore::of(root),
                    writes: vec![backup("v1-backup"), LoadWrite::Write(text)],
                    unrepresentable: false,
                },
                // `saveFeeds` threw inside the load: kept aside again, as
                // one that doesn't load.
                Err(_) => Loaded {
                    store: FeedStore::empty(),
                    writes: vec![backup("v1-backup"), backup(Unloadable::Corrupt.suffix())],
                    unrepresentable: true,
                },
            },
            Err(why) => Loaded {
                store: FeedStore::empty(),
                writes: vec![backup(why.suffix())],
                unrepresentable: false,
            },
        }
    }

    /// The store's text, as `saveFeeds` writes it: within
    /// [`MAX_HELD_BYTES`], as every store loaded or changed is.
    pub fn text(&self) -> Result<String, StoreError> {
        file_text(&self.root, MAX_HELD_BYTES)
    }

    fn origins(&self) -> &JsValue {
        self.root.get("origins").unwrap_or(&UNDEFINED)
    }

    fn entry(&self, key: &JsString) -> Option<&JsValue> {
        get(self.origins(), key).filter(|entry| entry.truthy())
    }

    // --- reads ---------------------------------------------------------------

    /// `getOriginEntry(key)`: a copy of the site's entry with its active
    /// identity's `identityMode`, `publisherKeyIndex`, `siteKey` and
    /// `walletIndex`.
    pub fn origin_entry(&self, key: &JsString) -> Option<JsValue> {
        self.entry(key).map(decorate)
    }

    /// `getFeed(key, name)`: a copy of the feed's entry.
    pub fn feed(&self, key: &JsString, name: &JsString) -> Option<JsValue> {
        let feed = self
            .entry(key)
            .and_then(|entry| entry.get("feeds"))
            .and_then(|feeds| get(feeds, name))?;
        feed.truthy().then(|| spread(feed))
    }

    /// `getAllFeeds(key)`: a copy of each feed, by name.
    pub fn all_feeds(&self, key: &JsString) -> JsValue {
        copy_map(self.entry(key).and_then(|entry| entry.get("feeds")))
    }

    /// `getAllOriginEntries()`: each site with an active identity, the
    /// latest grant first.
    pub fn all_origin_entries(&self) -> Result<Vec<JsValue>, Thrown> {
        let mut entries: Vec<JsValue> = props(self.origins())
            .iter()
            .filter(|(_, entry)| truthy(entry.get("activeIdentityId")))
            .map(|(origin, entry)| {
                let active = active_identity(entry);
                let mut out = object();
                out.set("origin", JsValue::String(origin.clone()));
                out.set(
                    "identityMode",
                    or_falsy(field(active, "mode"), JsValue::Null),
                );
                out.set(
                    "publisherKeyIndex",
                    or_nullish(field(active, "publisherKeyIndex"), JsValue::Null),
                );
                out.set(
                    "walletIndex",
                    or_nullish(field(active, "walletIndex"), JsValue::Null),
                );
                out.set(
                    "activeIdentityId",
                    entry
                        .get("activeIdentityId")
                        .cloned()
                        .unwrap_or(JsValue::Undefined),
                );
                out.set("identityCount", count_of(entry.get("identities")));
                out.set(
                    "feedGranted",
                    JsValue::Bool(!self.withheld.holds(origin) && truthy(entry.get("feedGranted"))),
                );
                out.set("grantedAt", or_falsy(entry.get("grantedAt"), JsValue::Null));
                out.set("feedCount", count_of(entry.get("feeds")));
                out
            })
            .collect();
        sort_by_number(&mut entries, "grantedAt", true)?;
        Ok(entries)
    }

    /// `getOriginIdentityState(key)`: the site's identities, oldest first.
    pub fn origin_identity_state(&self, key: &JsString) -> Result<Option<JsValue>, Thrown> {
        let Some(entry) = self.origin_entry(key) else {
            return Ok(None);
        };
        let mut identities: Vec<JsValue> = entry
            .get("identities")
            .filter(|identities| identities.truthy())
            .map(|identities| props(identities).iter().map(|(_, v)| v.clone()).collect())
            .unwrap_or_default();
        sort_by_number(&mut identities, "createdAt", false)?;
        let mut state = object();
        state.set("origin", JsValue::String(key.clone()));
        for name in [
            "activeIdentityId",
            "identityMode",
            "publisherKeyIndex",
            "siteKey",
            "walletIndex",
        ] {
            state.set(name, entry.get(name).cloned().unwrap_or(JsValue::Undefined));
        }
        state.set("identities", JsValue::Array(identities));
        state.set("feedGranted", JsValue::Bool(self.has_feed_grant(key)));
        state.set("grantedAt", or_falsy(entry.get("grantedAt"), JsValue::Null));
        state.set("feedCount", count_of(entry.get("feeds")));
        Ok(Some(state))
    }

    /// `getOriginIdentityStateWithOwners(key)`: each identity with its
    /// owner, whether it is stored and whether another site shares it, the
    /// Bee wallet always among them. The owners come from `owners`, asked
    /// in the reference's order, so the first that fails is its error.
    pub fn origin_identity_state_with_owners(
        &self,
        key: &JsString,
        owners: &mut impl Owners,
    ) -> Result<JsValue, Thrown> {
        let mut state = match self.origin_identity_state(key)? {
            Some(state) => state,
            None => {
                let mut state = object();
                state.set("origin", JsValue::String(key.clone()));
                for name in [
                    "activeIdentityId",
                    "identityMode",
                    "publisherKeyIndex",
                    "siteKey",
                    "walletIndex",
                ] {
                    state.set(name, JsValue::Null);
                }
                state.set("identities", JsValue::Array(Vec::new()));
                state.set("feedGranted", JsValue::Bool(false));
                state.set("grantedAt", JsValue::Null);
                state.set("feedCount", JsValue::Number(0.0));
                state
            }
        };
        let listed = state
            .get("identities")
            .and_then(JsValue::as_array)
            .map(<[JsValue]>::to_vec)
            .unwrap_or_default();
        let mut identities = Vec::with_capacity(listed.len() + 1);
        let mut has_bee_wallet = false;
        for identity in &listed {
            identities.push(enrich_identity_owner(identity, true, owners)?);
            if is_str(identity.get("id"), BEE_WALLET) {
                has_bee_wallet = true;
            }
        }
        if !has_bee_wallet {
            let bee = create_identity(
                &text(BEE_WALLET),
                &JsValue::Null,
                JsValue::Number(0.0),
                &JsValue::Null,
            )?;
            identities.push(enrich_identity_owner(&bee, false, owners)?);
        }
        let identities = identities
            .into_iter()
            .map(|mut identity| {
                let shared = self.is_identity_shared_with_other_origins(key, &identity);
                identity.set("shared", JsValue::Bool(shared));
                identity
            })
            .collect();
        state.set("identities", JsValue::Array(identities));
        Ok(state)
    }

    /// `previewAppScopedIdentity(key, options)`: the identity a create
    /// would make now, the site's next own one, with its owner.
    pub fn preview_app_scoped_identity(
        &self,
        key: &JsString,
        options: &JsValue,
        now_ms: u64,
        owners: &mut impl Owners,
    ) -> Result<JsValue, Thrown> {
        let label = option(options, "label")?.unwrap_or(&UNDEFINED);
        let entry = get(self.origins(), key);
        let identity = create_site_identity(key, entry, time(now_ms), label)?;
        let mut out = enrich_identity_owner(&identity, false, owners)?;
        out.set("preview", JsValue::Bool(true));
        out.set("shared", JsValue::Bool(false));
        out.set("origin", JsValue::String(key.clone()));
        Ok(out)
    }

    /// The next publisher index an allocation takes: the larger of
    /// `nextPublisherKeyIndex` and one past every app-scoped index stored
    /// (deviation `index-allocation`).
    pub fn next_publisher_key_index(&self) -> f64 {
        next_index(&self.root)
    }

    /// `isIdentitySharedWithOtherOrigins(key, identity)` (SW-1): anything
    /// but an app-scoped identity with a numeric index or a site's key is
    /// shared, and so is one whose key another site's app-scoped identity
    /// holds: the key it signs with, the index's before the site's.
    pub fn is_identity_shared_with_other_origins(
        &self,
        key: &JsString,
        identity: &JsValue,
    ) -> bool {
        let mode = or_falsy(
            identity.get("mode"),
            or_falsy(identity.get("identityMode"), JsValue::Null),
        );
        if !is_str(Some(&mode), APP_SCOPED) {
            return true;
        }
        let holds: Box<dyn Fn(&JsValue) -> bool + '_> =
            match (identity.get("publisherKeyIndex"), stored_site_key(identity)) {
                (Some(index @ JsValue::Number(_)), _) => Box::new(move |other| {
                    other
                        .get("publisherKeyIndex")
                        .is_some_and(|other| strict_equals(other, index))
                }),
                (_, Some((site, index))) => Box::new(move |other| {
                    let own = other.get("siteKey");
                    !matches!(other.get("publisherKeyIndex"), Some(JsValue::Number(_)))
                        && is_str(own.and_then(|key| key.get("site")), site.as_str())
                        && own.and_then(|key| key.get("index")) == Some(&JsValue::Number(index))
                }),
                _ => return true,
            };
        props(self.origins())
            .iter()
            .filter(|(other, entry)| {
                other != key && is_plain_object(field_or_undefined(entry, "identities"))
            })
            .flat_map(|(_, entry)| props(field_or_undefined(entry, "identities")))
            .any(|(_, other)| is_str(other.get("mode"), APP_SCOPED) && holds(other))
    }

    /// `hasIdentityMode(key)`: the site has an active identity.
    pub fn has_identity_mode(&self, key: &JsString) -> bool {
        self.entry(key).is_some_and(|entry| {
            truthy(entry.get("activeIdentityId")) && active_identity(entry).is_some()
        })
    }

    /// `hasFeedGrant(key)`, false while its feed access is withheld
    /// ([`FeedStore::withhold`]).
    pub fn has_feed_grant(&self, key: &JsString) -> bool {
        !self.withheld.holds(key) && self.feed_granted_on_file(key)
    }

    /// Every site key the store holds an entry for, each with an active
    /// identity or not.
    pub fn site_keys(&self) -> Vec<JsString> {
        props(self.origins())
            .iter()
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Whether the site's entry holds its feed grant, withheld or not: what
    /// a revoke takes back.
    pub fn feed_granted_on_file(&self, key: &JsString) -> bool {
        self.entry(key)
            .is_some_and(|entry| truthy(entry.get("feedGranted")))
    }

    /// `hasUnavailableIdentity(key)`: the active identity is a stored
    /// `ethereum-wallet` one (#89).
    pub fn has_unavailable_identity(&self, key: &JsString) -> bool {
        is_str(
            field(get(self.origins(), key).and_then(active_identity), "mode"),
            ETHEREUM_WALLET,
        )
    }

    /// `assertFeedGrantable(key)`.
    pub fn assert_feed_grantable(&self, key: &JsString) -> Result<(), Thrown> {
        if self.has_unavailable_identity(key) {
            return Err(Thrown::error(ETHEREUM_WALLET_UNAVAILABLE));
        }
        Ok(())
    }

    /// swarm-provider-ipc.js's `getActiveOriginIdentity(getOriginEntry(key))`:
    /// the decorated entry's active identity (a copy), or, without one, the
    /// entry's own `identityMode` as an identity.
    pub fn active_origin_identity(&self, key: &JsString) -> Option<JsValue> {
        active_of_decorated(self.origin_entry(key).as_ref())
    }

    /// The key a feed write of site `key` signs with under its active
    /// identity ([`Self::active_origin_identity`], `resolveSwarmSigner`'s
    /// reference): `None` for a site with no active identity, or one whose
    /// identity can't sign (a stored `ethereum-wallet` one, an unknown
    /// mode, an index that isn't one). The signer a feed rule binds to
    /// (design 0015, "The rule's signer").
    pub fn active_signer(&self, key: &JsString) -> Option<crate::machine::SignKey> {
        let identity = self.active_origin_identity(key)?;
        crate::methods::writes::signer_key(Some(&identity)).ok()
    }

    /// The key site `key` signs with once a manifest's feeds or signing
    /// projection has given it an identity: its active one's
    /// ([`Self::active_signer`]) where it has one (`hasIdentityMode`), else
    /// the site's next own key, which `createAppScopedIdentity` makes and
    /// activates (design 0015, "The rule's signer").
    pub fn manifest_signer(&self, key: &JsString) -> Option<crate::machine::SignKey> {
        if self.has_identity_mode(key) {
            return self.active_signer(key);
        }
        let index = next_site_number(get(self.origins(), key));
        Some(crate::machine::SignKey::SitePublisher(SiteKey::publisher(
            key.as_str(),
            index,
        )))
    }

    /// Every site with an entry, the key its feed writes sign with under
    /// its active identity ([`Self::active_signer`]), and the key it signs
    /// with once a manifest has given it an identity
    /// ([`Self::manifest_signer`]). A site with no entry has neither of the
    /// first, and its own first key ([`site_signer`]) for the second.
    pub fn signers(&self) -> Vec<SiteSigners> {
        self.site_keys()
            .into_iter()
            .map(|key| SiteSigners {
                active: self.active_signer(&key),
                manifest: self.manifest_signer(&key),
                key,
            })
            .collect()
    }

    /// swarm-provider-ipc.js's `getFeedIdentity(getOriginEntry(key), feed)`:
    /// the identity a feed was created under, while the site still has it,
    /// else the active one.
    pub fn feed_identity(&self, key: &JsString, feed: &JsValue) -> Option<JsValue> {
        let entry = self.origin_entry(key);
        if let Some(id) = feed.get("identityId").filter(|id| id.truthy())
            && let Ok(id) = property_key(id)
            && let Some(identity) = entry
                .as_ref()
                .and_then(|entry| entry.get("identities"))
                .and_then(|identities| get(identities, &id))
                .filter(|identity| identity.truthy())
        {
            return Some(identity.clone());
        }
        active_of_decorated(entry.as_ref())
    }

    /// `getEthereumWalletIdentityReferences(walletIndex)`: each site's
    /// stored `ethereum-wallet` identity on that account (#89) that is
    /// active or names a feed, as `{ origin, identityId, active, feedNames,
    /// feedCount }`, the active ones first, then by site in `localeCompare`'s
    /// order (deviation `collation` outside printable ASCII). The account
    /// removal's references (`accounts.remove`'s `swarm_references`).
    ///
    /// The answer is built once, as the typed value the op answers with,
    /// and bounded (deviation `identity-references-bound`; the reference
    /// builds any size, a site's key once per matching identity): each
    /// site's matching identities are found first, then its feeds are taken
    /// in one pass, keeping only those that name one of them. Everything
    /// the work holds (the matches and their lookup, each identity's feed
    /// names, a sort's scratch, the references, their order and the answer)
    /// is charged at its allocation, as [`fc_json::allocation`] lays it out,
    /// before it is made: past [`MAX_REFERENCES_HELD`] it is refused,
    /// [`REFERENCES_TOO_LARGE`]. No store Freedom writes comes near it.
    pub fn ethereum_wallet_identity_references(
        &self,
        wallet_index: &JsValue,
    ) -> Result<Value, Thrown> {
        self.references_held(wallet_index).0
    }

    /// [`FeedStore::ethereum_wallet_identity_references`], and what it
    /// held: at its peak, and at its end (the answer's own, or the
    /// refusal's text, made only once the work has all been let go of).
    fn references_held(&self, wallet_index: &JsValue) -> (Result<Value, Thrown>, Held) {
        let mut held = Held::default();
        match wallet_index {
            JsValue::Number(n) if crate::js::is_integer(*n) && *n >= 0.0 => {}
            _ => {
                let thrown = Thrown::error("Wallet index must be a non-negative integer");
                return (Err(thrown), held);
            }
        }
        match self.references_within(wallet_index, &mut held) {
            Ok(answer) => (Ok(answer), held),
            Err(TooLarge) => {
                // Everything the work held is freed as it returns; only
                // then is the refusal's text made.
                held.now = 0;
                let thrown = Thrown::error(REFERENCES_TOO_LARGE);
                held.now = fc_json::allocation(thrown.message.capacity());
                held.peak = held.peak.max(held.now);
                (Err(thrown), held)
            }
        }
    }

    /// The references, or [`TooLarge`] (which allocates nothing) at the
    /// first charge past the bound.
    fn references_within(
        &self,
        wallet_index: &JsValue,
        held: &mut Held,
    ) -> Result<Value, TooLarge> {
        let mut references: Vec<(&JsString, bool, Option<Value>)> = Vec::new();
        for (origin, entry) in props(self.origins()) {
            let identities = field_or_undefined(entry, "identities");
            if !is_plain_object(identities) {
                continue;
            }
            // The site's identities on the account, in their order.
            let mut matched: Vec<&JsValue> = Vec::new();
            for (_, identity) in props(identities) {
                if is_str(identity.get("mode"), ETHEREUM_WALLET)
                    && strict_equals(
                        identity.get("walletIndex").unwrap_or(&UNDEFINED),
                        wallet_index,
                    )
                {
                    push_held(held, &mut matched, identity)?;
                }
            }
            if matched.is_empty() {
                continue;
            }
            // `feed?.identityId === identity.id`: every id the store keeps
            // is a string, its key's (the loader's rule), so a feed names
            // an identity by a string, and at most one of the site's.
            held.charge(vec_held::<(&JsString, usize)>(matched.len()))?;
            let mut lookup: Vec<(&JsString, usize)> = Vec::with_capacity(matched.len());
            for (at, identity) in matched.iter().enumerate() {
                if let Some(JsValue::String(id)) = identity.get("id") {
                    lookup.push((id, at));
                }
            }
            lookup.sort_unstable_by(|a, b| a.0.cmp(b.0));
            held.charge(vec_held::<Vec<&JsString>>(matched.len()))?;
            let mut names: Vec<Vec<&JsString>> = Vec::with_capacity(matched.len());
            names.resize_with(matched.len(), Vec::new);
            let feeds = entry.get("feeds").filter(|feeds| is_plain_object(feeds));
            for (name, feed) in feeds.map(props).unwrap_or(&[]) {
                let Some(JsValue::String(id)) = feed.get("identityId") else {
                    continue;
                };
                if let Ok(found) = lookup.binary_search_by(|(key, _)| (*key).cmp(id)) {
                    push_held(held, &mut names[lookup[found].1], name)?;
                }
            }
            for (identity, mut feed_names) in
                matched.iter().zip(names.iter_mut().map(std::mem::take))
            {
                let id = identity.get("id").unwrap_or(&UNDEFINED);
                let active = strict_equals(entry.get("activeIdentityId").unwrap_or(&UNDEFINED), id);
                let names_held = vec_held::<&JsString>(feed_names.capacity());
                if active || !feed_names.is_empty() {
                    // `.sort()`: by UTF-16 code unit, the names being
                    // strings.
                    sort_held(held, &mut feed_names, |a, b| ordering_sign(a.cmp(b)))?;
                    held.charge(reference_held(origin, id, &feed_names))?;
                    let reference = reference_value(origin, id, active, &feed_names);
                    push_held(held, &mut references, (origin, active, Some(reference)))?;
                }
                drop(feed_names);
                held.release(names_held);
            }
            held.release(vec_held::<Vec<&JsString>>(names.capacity()));
            held.release(vec_held::<(&JsString, usize)>(lookup.capacity()));
            held.release(vec_held::<&JsValue>(matched.capacity()));
        }
        held.charge(vec_held::<usize>(references.len()))?;
        let mut order: Vec<usize> = (0..references.len()).collect();
        sort_held(held, &mut order, |a, b| {
            let (a, b) = (&references[a], &references[b]);
            if a.1 != b.1 {
                return if a.1 { -1.0 } else { 1.0 };
            }
            ordering_sign(crate::js::locale_compare(a.0, b.0))
        })?;
        held.charge(vec_held::<Option<Value>>(order.len()))?;
        let answer: Vec<Option<Value>> = order.iter().map(|&at| references[at].2.take()).collect();
        held.release(vec_held::<usize>(order.capacity()));
        held.release(vec_held::<(&JsString, bool, Option<Value>)>(
            references.capacity(),
        ));
        Ok(Value::Array(answer))
    }

    // --- changes -------------------------------------------------------------

    /// Runs `change` on a copy of the store, and keeps the copy only once
    /// its text is within [`MAX_FILE_BYTES`].
    fn change<T>(
        &mut self,
        change: impl FnOnce(&mut JsValue) -> Result<T, Thrown>,
    ) -> Result<(T, String), StoreError> {
        self.change_within(MAX_FILE_BYTES, change)
    }

    /// [`FeedStore::change`] within `bound`, and leaving every revoke its
    /// room within [`MAX_HELD_BYTES`] ([`revoke_room`]), so the file it
    /// writes loads again and takes each revoke of its sites.
    fn change_within<T>(
        &mut self,
        bound: usize,
        change: impl FnOnce(&mut JsValue) -> Result<T, Thrown>,
    ) -> Result<(T, String), StoreError> {
        let mut next = self.root.clone();
        let value = change(&mut next)?;
        let text = file_text(&next, bound)?;
        if text.len() + revoke_room(&next) > MAX_HELD_BYTES {
            return Err(StoreError::Full);
        }
        self.root = next;
        Ok((value, text))
    }

    /// `setOriginEntry(key, data)`: the site's active identity set to a new
    /// one of `data.identityMode` (an app-scoped one at
    /// `data.publisherKeyIndex`, or the site's next own), its feed grant to
    /// `data.feedGranted` if given.
    pub fn set_origin_entry(
        &mut self,
        key: &JsString,
        data: &JsValue,
        now_ms: u64,
    ) -> Result<Changed<JsValue>, StoreError> {
        let mode = prop(data, "identityMode")?.unwrap_or(&UNDEFINED);
        let app_scoped = assert_available_mode(mode)? == Mode::AppScoped;
        let (value, text) = self.change(|root| {
            let existing = get(origins_of(root), key)
                .filter(|entry| entry.truthy())
                .cloned()
                .unwrap_or_else(object);
            let index = or_nullish(prop(data, "publisherKeyIndex")?, JsValue::Null);
            // A new app-scoped identity is the site's own (#1155); an
            // explicit index names one made before it.
            let own = app_scoped && index == JsValue::Null;
            if app_scoped && !own {
                update_next_index(root, &index);
            }
            let granted_at = or_falsy(existing.get("grantedAt"), time(now_ms));
            let identity = if own {
                create_site_identity(key, Some(&existing), granted_at.clone(), &JsValue::Null)?
            } else {
                create_identity(mode, &index, granted_at.clone(), &JsValue::Null)?
            };
            let id = identity_id(&identity)?;
            let mut identities = spread(&or_falsy(existing.get("identities"), object()));
            identities.set(id.clone(), identity);
            let feed_granted = or_nullish(
                prop(data, "feedGranted")?,
                or_nullish(existing.get("feedGranted"), JsValue::Bool(false)),
            );
            let mut entry = spread(&existing);
            entry.set("activeIdentityId", JsValue::String(id));
            entry.set("identities", identities);
            entry.set("feedGranted", feed_granted);
            entry.set("grantedAt", granted_at);
            entry.set("feeds", or_falsy(existing.get("feeds"), object()));
            let decorated = decorate(&entry);
            origins_mut(root)?.set(key.clone(), entry);
            Ok(decorated)
        })?;
        Ok(Changed {
            value,
            write: Some(text),
            detach: None,
        })
    }

    /// `allocatePublisherKeyIndex()`: the next index, taken.
    pub fn allocate_publisher_key_index(&mut self) -> Result<Changed<f64>, StoreError> {
        let (value, text) = self.change(|root| Ok(allocate(root)))?;
        Ok(Changed {
            value,
            write: Some(text),
            detach: None,
        })
    }

    /// `createAppScopedIdentity(key, options)`: the site's next own
    /// app-scoped identity, active unless `options.activate` is `false` and
    /// the site has an active one; labelled `options.label`.
    pub fn create_app_scoped_identity(
        &mut self,
        key: &JsString,
        options: &JsValue,
        source: Source,
        now_ms: u64,
    ) -> Result<Changed<JsValue>, StoreError> {
        let label = option(options, "label")?
            .cloned()
            .unwrap_or(JsValue::Undefined);
        let activate = option(options, "activate")?.cloned();
        let ((value, previous, active), text) = self.change(|root| {
            let mut entry = take_entry(root, key, now_ms);
            let previous = entry.get("activeIdentityId").cloned();
            let identity = create_site_identity(key, Some(&entry), time(now_ms), &label)?;
            let id = identity_id(&identity)?;
            let mut identities = spread(&or_falsy(entry.get("identities"), object()));
            identities.set(id.clone(), identity);
            entry.set("identities", identities);
            if activate != Some(JsValue::Bool(false)) || !truthy(entry.get("activeIdentityId")) {
                entry.set("activeIdentityId", JsValue::String(id.clone()));
                touch_identity(&mut entry, &id, now_ms);
            }
            finish_entry(&mut entry, now_ms);
            let active = entry.get("activeIdentityId").cloned();
            let decorated = decorate(&entry);
            origins_mut(root)?.set(key.clone(), entry);
            Ok((decorated, previous, active))
        })?;
        Ok(Changed {
            value,
            write: Some(text),
            detach: identity_change(previous, active, source),
        })
    }

    /// `createAppScopedIdentityAt(key, index, options)`: as
    /// [`FeedStore::create_app_scoped_identity`], only if `index` is still
    /// the site's next identity number (the key a feed prompt previewed);
    /// otherwise refused, `identity_taken`, with nothing written.
    pub fn create_app_scoped_identity_at(
        &mut self,
        key: &JsString,
        index: &JsValue,
        options: &JsValue,
        source: Source,
        now_ms: u64,
    ) -> Result<Changed<JsValue>, StoreError> {
        let next = next_site_number(get(self.origins(), key));
        if !strict_equals(&JsValue::Number(next), index) {
            return Err(Thrown::coded(
                "The publisher identity this prompt showed was taken by another one",
                IDENTITY_TAKEN,
            )
            .into());
        }
        self.create_app_scoped_identity(key, options, source, now_ms)
    }

    /// `ensureAntWalletIdentity(key, options)`: the site's Bee wallet
    /// identity, made if missing, active if `options.activate` is `true` or
    /// the site has no active one.
    pub fn ensure_ant_wallet_identity(
        &mut self,
        key: &JsString,
        options: &JsValue,
        source: Source,
        now_ms: u64,
    ) -> Result<Changed<JsValue>, StoreError> {
        let bee = JsString::from(BEE_WALLET);
        let ((value, previous, active), text) = self.change(|root| {
            let mut entry = take_entry(root, key, now_ms);
            let previous = entry.get("activeIdentityId").cloned();
            let existing = entry
                .get("identities")
                .and_then(|identities| get(identities, &bee))
                .filter(|identity| identity.truthy())
                .cloned();
            let identity = match existing {
                Some(identity) => identity,
                None => {
                    let label = option(options, "label")?.unwrap_or(&UNDEFINED);
                    create_identity(&text(BEE_WALLET), &JsValue::Null, time(now_ms), label)?
                }
            };
            let id_value = identity.get("id").cloned().unwrap_or(JsValue::Undefined);
            let id = property_key(&id_value)?;
            let mut identities = spread(&or_falsy(entry.get("identities"), object()));
            identities.set(id.clone(), identity);
            entry.set("identities", identities);
            let activate = option(options, "activate")?;
            if activate == Some(&JsValue::Bool(true)) || !truthy(entry.get("activeIdentityId")) {
                entry.set("activeIdentityId", id_value);
                touch_identity(&mut entry, &id, now_ms);
            }
            finish_entry(&mut entry, now_ms);
            let active = entry.get("activeIdentityId").cloned();
            let decorated = decorate(&entry);
            origins_mut(root)?.set(key.clone(), entry);
            Ok((decorated, previous, active))
        })?;
        Ok(Changed {
            value,
            write: Some(text),
            detach: identity_change(previous, active, source),
        })
    }

    /// `activateIdentity(key, identityId)`: one of the site's identities
    /// made active; never a stored `ethereum-wallet` one.
    pub fn activate_identity(
        &mut self,
        key: &JsString,
        identity_id: &JsValue,
        source: Source,
        now_ms: u64,
    ) -> Result<Changed<JsValue>, StoreError> {
        let Some(entry) = self.entry(key) else {
            return Err(Thrown::error(format!("No origin entry for {}", key.as_str())).into());
        };
        let id = property_key(identity_id)?;
        let identity = entry
            .get("identities")
            .and_then(|identities| get(identities, &id))
            .filter(|identity| identity.truthy());
        let Some(identity) = identity else {
            return Err(Thrown::error(format!(
                "Publisher identity not found: {}",
                template(identity_id)?
            ))
            .into());
        };
        if is_str(identity.get("mode"), ETHEREUM_WALLET) {
            return Err(Thrown::error(ETHEREUM_WALLET_UNAVAILABLE).into());
        }
        let ((value, previous, active), text) = self.change(|root| {
            let entry = get_mut(origins_mut(root)?, key).ok_or_else(missing_entry)?;
            let previous = entry.get("activeIdentityId").cloned();
            entry.set("activeIdentityId", identity_id.clone());
            touch_identity(entry, &id, now_ms);
            let active = entry.get("activeIdentityId").cloned();
            Ok((decorate(entry), previous, active))
        })?;
        Ok(Changed {
            value,
            write: Some(text),
            detach: identity_change(previous, active, source),
        })
    }

    /// `setFeed(key, name, data)`: the feed's topic, owner and manifest
    /// reference; its identity, creation and last update kept if it exists.
    pub fn set_feed(
        &mut self,
        key: &JsString,
        name: &JsString,
        data: &JsValue,
        now_ms: u64,
    ) -> Result<Changed<JsValue>, StoreError> {
        if self.entry(key).is_none() {
            return Err(Thrown::error(format!(
                "No origin entry for {}. Call setOriginEntry first.",
                key.as_str()
            ))
            .into());
        }
        let read =
            |field: &str| prop(data, field).map(|v| v.cloned().unwrap_or(JsValue::Undefined));
        let (topic, owner, manifest_reference) =
            (read("topic")?, read("owner")?, read("manifestReference")?);
        let identity_id = prop(data, "identityId")?.cloned();
        let (value, text) = self.change(|root| {
            let entry = get_mut(origins_mut(root)?, key).ok_or_else(missing_entry)?;
            if !truthy(entry.get("feeds")) {
                entry.set("feeds", object());
            }
            let active = entry.get("activeIdentityId").cloned();
            let feeds = entry.get_mut("feeds").ok_or_else(missing_entry)?;
            let existing = get(feeds, name).cloned().unwrap_or(JsValue::Undefined);
            let mut feed = object();
            feed.set("topic", topic);
            feed.set("owner", owner);
            feed.set("manifestReference", manifest_reference);
            feed.set(
                "identityId",
                or_falsy(
                    existing.get("identityId"),
                    or_falsy(
                        identity_id.as_ref(),
                        or_falsy(active.as_ref(), JsValue::Null),
                    ),
                ),
            );
            feed.set(
                "createdAt",
                or_falsy(existing.get("createdAt"), time(now_ms)),
            );
            feed.set(
                "lastUpdated",
                or_falsy(existing.get("lastUpdated"), JsValue::Null),
            );
            feed.set(
                "lastReference",
                or_falsy(existing.get("lastReference"), JsValue::Null),
            );
            let copy = spread(&feed);
            feeds.set(name.clone(), feed);
            Ok(copy)
        })?;
        Ok(Changed {
            value,
            write: Some(text),
            detach: None,
        })
    }

    /// `updateFeedReference(key, name, reference)`: the feed's last
    /// reference and update time.
    pub fn update_feed_reference(
        &mut self,
        key: &JsString,
        name: &JsString,
        reference: &JsValue,
        now_ms: u64,
    ) -> Result<Changed<()>, StoreError> {
        if self.feed(key, name).is_none() {
            return Err(Thrown::error(format!(
                "Feed {} not found for {}",
                name.as_str(),
                key.as_str()
            ))
            .into());
        }
        let ((), text) = self.change(|root| {
            let feed = get_mut(origins_mut(root)?, key)
                .and_then(|entry| entry.get_mut("feeds"))
                .and_then(|feeds| get_mut(feeds, name))
                .ok_or_else(missing_entry)?;
            feed.set("lastReference", reference.clone());
            feed.set("lastUpdated", time(now_ms));
            Ok(())
        })?;
        Ok(Changed {
            value: (),
            write: Some(text),
            detach: None,
        })
    }

    /// `grantFeedAccess(key)`: nothing for a site without an entry; refused
    /// while its active identity is a stored `ethereum-wallet` one.
    pub fn grant_feed_access(
        &mut self,
        key: &JsString,
        source: Source,
    ) -> Result<Changed<()>, StoreError> {
        self.set_feed_granted(key, true, source)
    }

    /// `revokeFeedAccess(key)`: nothing for a site without an entry; its
    /// identities and feeds kept.
    pub fn revoke_feed_access(
        &mut self,
        key: &JsString,
        source: Source,
    ) -> Result<Changed<()>, StoreError> {
        self.set_feed_granted(key, false, source)
    }

    /// Each of `keys`' feed grant revoked at once, on one copy, its text
    /// written once (design 0015, D17: the revokes a thread owes, a turn's
    /// share): the text, or `None` where none had its grant on. `Full` if
    /// the copy can't take them all (a hand-made file in a shorter form),
    /// the store unchanged: they are then made one by one.
    pub fn revoke_all(&mut self, keys: &[JsString]) -> Result<Option<String>, StoreError> {
        let on: Vec<&JsString> = keys
            .iter()
            .filter(|key| self.feed_granted_on_file(key))
            .collect();
        if on.is_empty() {
            return Ok(None);
        }
        let ((), text) = self.change_within(MAX_HELD_BYTES, |root| {
            let origins = origins_mut(root)?;
            for key in on {
                if let Some(entry) = get_mut(origins, key) {
                    entry.set("feedGranted", JsValue::Bool(false));
                }
            }
            Ok(())
        })?;
        Ok(Some(text))
    }

    fn set_feed_granted(
        &mut self,
        key: &JsString,
        granted: bool,
        source: Source,
    ) -> Result<Changed<()>, StoreError> {
        if self.entry(key).is_none() {
            return Ok(Changed {
                value: (),
                write: None,
                detach: None,
            });
        }
        if granted {
            self.assert_feed_grantable(key)?;
        }
        // A revoke is never refused for size: the room it takes past
        // `MAX_FILE_BYTES` was kept for it (`REVOKE_ROOM`), in every store
        // the core holds in the form it writes. Only a hand-made one in a
        // shorter form can lack it: there a revoke of a grant that isn't on
        // makes nothing, and one of a grant that is is refused rather than
        // write a file that won't load.
        let bound = if granted {
            MAX_FILE_BYTES
        } else {
            MAX_HELD_BYTES
        };
        let made = self.change_within(bound, |root| {
            let entry = get_mut(origins_mut(root)?, key).ok_or_else(missing_entry)?;
            entry.set("feedGranted", JsValue::Bool(granted));
            Ok(())
        });
        let ((), text) = match made {
            Err(StoreError::Full) if !granted && !self.feed_granted_on_file(key) => {
                return Ok(Changed {
                    value: (),
                    write: None,
                    detach: (source == Source::User).then_some(Projection::FeedGrant),
                });
            }
            made => made?,
        };
        Ok(Changed {
            value: (),
            write: Some(text),
            detach: (source == Source::User).then_some(Projection::FeedGrant),
        })
    }
}

// --- the app before the core ---------------------------------------------------------

/// A site of the app before this core on a phone, with the key it signs its
/// feeds with (design 0021, "`feeds`").
#[derive(Debug)]
pub struct OldSite {
    /// Its permission key. Each has one entry.
    pub key: String,
    pub identity: OldIdentity,
    /// When it was given that key.
    pub granted_at: u64,
    /// Whether it may write feeds now. One that has a key and isn't allowed to
    /// was, once.
    pub feed_granted: bool,
    pub feeds: Vec<OldFeed>,
}

/// The key the old app signs a site's feeds with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldIdentity {
    /// The node's.
    Node,
    /// The site's own, by its number.
    Site(u32),
    /// The one at the counter's index, from before a site had its own.
    Counter(u32),
}

/// One of a site's feeds, with a name that no other has.
#[derive(Debug)]
pub struct OldFeed {
    pub name: String,
    /// 64 lowercase hex characters.
    pub topic: String,
    /// With its checksum.
    pub owner: String,
    pub manifest_reference: String,
    pub created_at: u64,
    pub last_updated: Option<u64>,
    pub last_reference: Option<String>,
}

impl OldIdentity {
    /// The identity with this id in the file.
    pub fn of(id: &str) -> Option<OldIdentity> {
        let number = |text: &str| {
            let number: u32 = text.parse().ok()?;
            // What a hardened step of a path can be, in its one spelling.
            (number < 1 << 31 && number.to_string() == text).then_some(number)
        };
        if id == BEE_WALLET {
            return Some(OldIdentity::Node);
        }
        match id.strip_prefix(SITE_IDENTITY) {
            Some(index) => number(index).map(OldIdentity::Site),
            None => {
                let index = id.strip_prefix(APP_SCOPED)?.strip_prefix(':')?;
                number(index).map(OldIdentity::Counter)
            }
        }
    }
}

impl FeedStore {
    /// A store with these sites, as the core would have come to it. `next` is
    /// the counter's next index.
    pub fn from_old_app(sites: Vec<OldSite>, next: u32) -> Result<FeedStore, StoreError> {
        let mut origins = Vec::with_capacity(sites.len());
        for site in sites {
            let key = JsString::from(site.key);
            let at = time(site.granted_at);
            let unnamed = JsValue::Null;
            let identity = match site.identity {
                OldIdentity::Node => {
                    create_identity(&text(BEE_WALLET), &JsValue::Null, at.clone(), &unnamed)?
                }
                OldIdentity::Site(index) => {
                    site_identity(&key, None, f64::from(index), at.clone(), &unnamed)?
                }
                OldIdentity::Counter(index) => {
                    let index = JsValue::Number(f64::from(index));
                    create_identity(&text(APP_SCOPED), &index, at.clone(), &unnamed)?
                }
            };
            let id = identity_id(&identity)?;
            let mut feeds = Vec::with_capacity(site.feeds.len());
            for old in site.feeds {
                let mut feed = object();
                feed.set("topic", text(&old.topic));
                feed.set("owner", text(&old.owner));
                feed.set("manifestReference", text(&old.manifest_reference));
                feed.set("identityId", JsValue::String(id.clone()));
                feed.set("createdAt", time(old.created_at));
                feed.set("lastUpdated", old.last_updated.map_or(JsValue::Null, time));
                let last = old.last_reference.as_deref();
                feed.set("lastReference", last.map_or(JsValue::Null, text));
                feeds.push((JsString::from(old.name), feed));
            }
            let mut identities = object();
            identities.set(id.clone(), identity);
            let mut entry = object();
            entry.set("activeIdentityId", JsValue::String(id));
            entry.set("identities", identities);
            entry.set("feedGranted", JsValue::Bool(site.feed_granted));
            entry.set("grantedAt", at);
            entry.set("feeds", JsValue::Object(feeds));
            origins.push((key, entry));
        }
        let mut store = FeedStore::empty();
        store
            .root
            .set("nextPublisherKeyIndex", JsValue::Number(f64::from(next)));
        store.root.set("origins", JsValue::Object(origins));
        // Read as a start reads it: its keys are in JavaScript's order then.
        FeedStore::reads(file_text(&store.root, MAX_FILE_BYTES)?.as_bytes())
            .ok_or_else(|| Thrown::error("Not a feed store").into())
    }

    /// The store of a file that loads without anything set aside or changed.
    pub fn reads(file: &[u8]) -> Option<FeedStore> {
        let loaded = FeedStore::load(Some(file), 0, |_| false);
        loaded.writes.is_empty().then_some(loaded.store)
    }
}

/// The most [`FeedStore::ethereum_wallet_identity_references`] holds while
/// it works, in [`fc_json::allocation`]'s bytes (deviation
/// `identity-references-bound`).
pub const MAX_REFERENCES_HELD: usize = 1024 * 1024;

/// What a references answer past [`MAX_REFERENCES_HELD`] throws; a page
/// would read it as -32603.
pub const REFERENCES_TOO_LARGE: &str = "Swarm identity references are too large";

/// The bytes a references answer holds, charged before each allocation is
/// made and let go of once it is freed; the most it reached.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Held {
    now: usize,
    peak: usize,
}

/// A charge past [`MAX_REFERENCES_HELD`]: no allocation, so nothing is made
/// on top of the work at its bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TooLarge;

impl Held {
    /// `bytes` more, refused past [`MAX_REFERENCES_HELD`].
    fn charge(&mut self, bytes: usize) -> Result<(), TooLarge> {
        let next = self.now.saturating_add(bytes);
        if next > MAX_REFERENCES_HELD {
            return Err(TooLarge);
        }
        self.now = next;
        self.peak = self.peak.max(next);
        Ok(())
    }

    fn release(&mut self, bytes: usize) {
        self.now = self.now.saturating_sub(bytes);
    }
}

/// What a vector's buffer of `capacity` items holds.
fn vec_held<T>(capacity: usize) -> usize {
    fc_json::allocation(capacity.saturating_mul(std::mem::size_of::<T>()))
}

/// What a string holds: its text, and its lone surrogates' list.
fn string_held(text: &JsString) -> usize {
    text.allocations().iter().fold(0usize, |held, &size| {
        held.saturating_add(fc_json::allocation(size))
    })
}

/// `item` pushed onto `items`: where the buffer is full, the larger one is
/// charged before it is made (while the old one still lives), and the old
/// one let go of once it is freed.
fn push_held<T>(held: &mut Held, items: &mut Vec<T>, item: T) -> Result<(), TooLarge> {
    if items.len() == items.capacity() {
        let old = vec_held::<T>(items.capacity());
        let wanted = items.capacity().saturating_mul(2).max(4);
        held.charge(vec_held::<T>(wanted))?;
        items.reserve_exact(wanted - items.len());
        // A buffer larger than asked for is charged too.
        let made = vec_held::<T>(items.capacity());
        if made > vec_held::<T>(wanted) {
            held.charge(made - vec_held::<T>(wanted))?;
        }
        held.release(old);
    }
    items.push(item);
    Ok(())
}

/// The most V8's sort port holds beside its items: its pending runs (fewer
/// than 64 for any length a `usize` counts, two words each).
const SORT_RUNS_HELD: usize = 64 * 16;

/// [`crate::js::sort`], its scratch charged while it runs: a merge's copy
/// of at most every item, and the pending runs.
fn sort_held<T: Copy>(
    held: &mut Held,
    items: &mut [T],
    compare: impl FnMut(T, T) -> f64,
) -> Result<(), TooLarge> {
    let scratch = vec_held::<T>(items.len()).saturating_add(fc_json::allocation(SORT_RUNS_HELD));
    held.charge(scratch)?;
    crate::js::sort(items, compare);
    held.release(scratch);
    Ok(())
}

/// The members of a reference, in its order.
const REFERENCE_KEYS: [&str; 5] = ["origin", "identityId", "active", "feedNames", "feedCount"];

/// What one reference holds once made ([`reference_value`]): its object's
/// buffer and keys, its site key, its id, and its feed names' array and
/// strings.
fn reference_held(origin: &JsString, id: &JsValue, feed_names: &[&JsString]) -> usize {
    let keys = REFERENCE_KEYS.iter().fold(0usize, |held, key| {
        held.saturating_add(fc_json::allocation(key.len()))
    });
    let id = match id {
        JsValue::String(id) => string_held(id),
        _ => 0,
    };
    feed_names.iter().fold(
        vec_held::<(JsString, Value)>(REFERENCE_KEYS.len())
            .saturating_add(keys)
            .saturating_add(string_held(origin))
            .saturating_add(id)
            .saturating_add(vec_held::<Option<Value>>(feed_names.len())),
        |held, name| held.saturating_add(string_held(name)),
    )
}

/// `{ origin, identityId, active, feedNames, feedCount }`.
fn reference_value(
    origin: &JsString,
    id: &JsValue,
    active: bool,
    feed_names: &[&JsString],
) -> Value {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of a file's keys, far below 2^53"
    )]
    let count = feed_names.len() as f64;
    let [origin_key, id_key, active_key, names_key, count_key] = REFERENCE_KEYS;
    Value::Object(vec![
        (JsString::from(origin_key), Value::String(origin.clone())),
        (JsString::from(id_key), Value::from_js(id)),
        (JsString::from(active_key), Value::Bool(active)),
        (
            JsString::from(names_key),
            Value::Array(
                feed_names
                    .iter()
                    .map(|name| Some(Value::String((*name).clone())))
                    .collect(),
            ),
        ),
        (JsString::from(count_key), Value::Number(count)),
    ])
}

/// A comparator's number for an ordering.
fn ordering_sign(ordering: std::cmp::Ordering) -> f64 {
    match ordering {
        std::cmp::Ordering::Less => -1.0,
        std::cmp::Ordering::Equal => 0.0,
        std::cmp::Ordering::Greater => 1.0,
    }
}

/// `getActiveOriginIdentity(originEntry)` over a decorated entry.
fn active_of_decorated(entry: Option<&JsValue>) -> Option<JsValue> {
    let entry = entry?;
    if let Some(active) = entry.get("activeIdentityId").filter(|a| a.truthy())
        && let Ok(id) = property_key(active)
        && let Some(identity) = entry
            .get("identities")
            .and_then(|identities| get(identities, &id))
            .filter(|identity| identity.truthy())
    {
        return Some(identity.clone());
    }
    let mode = entry.get("identityMode").filter(|m| m.truthy())?;
    let mut identity = object();
    identity.set("id", or_falsy(entry.get("activeIdentityId"), JsValue::Null));
    identity.set("mode", mode.clone());
    identity.set(
        "publisherKeyIndex",
        or_nullish(entry.get("publisherKeyIndex"), JsValue::Null),
    );
    identity.set("siteKey", or_nullish(entry.get("siteKey"), JsValue::Null));
    Some(identity)
}

/// swarm-signer.js's `getIdentityMode(identity)`: `identity?.mode ||
/// identity?.identityMode || null`.
pub fn identity_mode(identity: Option<&JsValue>) -> JsValue {
    or_falsy(
        field(identity, "mode"),
        or_falsy(field(identity, "identityMode"), JsValue::Null),
    )
}

/// A change to the feed store: each of the store's operations that writes,
/// as the swarm thread routes every change through SW-1's keeper
/// ([`crate::machine::keeper`]), whoever asks for it (a method machine, the
/// chrome's `swarm.identities`, a permission manifest's projection).
#[derive(Debug, Clone, PartialEq)]
pub enum FeedChange {
    /// [`FeedStore::set_origin_entry`].
    SetOriginEntry { key: JsString, data: JsValue },
    /// [`FeedStore::allocate_publisher_key_index`].
    AllocatePublisherKeyIndex,
    /// [`FeedStore::create_app_scoped_identity`].
    CreateAppScopedIdentity {
        key: JsString,
        options: JsValue,
        source: Source,
    },
    /// [`FeedStore::create_app_scoped_identity_at`].
    CreateAppScopedIdentityAt {
        key: JsString,
        index: JsValue,
        options: JsValue,
        source: Source,
    },
    /// [`FeedStore::ensure_ant_wallet_identity`].
    EnsureAntWalletIdentity {
        key: JsString,
        options: JsValue,
        source: Source,
    },
    /// [`FeedStore::activate_identity`].
    ActivateIdentity {
        key: JsString,
        identity_id: JsValue,
        source: Source,
    },
    /// [`FeedStore::set_feed`].
    SetFeed {
        key: JsString,
        name: JsString,
        data: JsValue,
    },
    /// [`FeedStore::update_feed_reference`].
    UpdateFeedReference {
        key: JsString,
        name: JsString,
        reference: JsValue,
    },
    /// [`FeedStore::grant_feed_access`].
    GrantFeedAccess { key: JsString, source: Source },
    /// [`FeedStore::revoke_feed_access`].
    RevokeFeedAccess { key: JsString, source: Source },
}

impl FeedChange {
    /// Whether it is a user's change (`source: 'user'`), which a manifest
    /// record may let go of after it: one a hold deferred is checked again
    /// before it is made (design 0015).
    pub fn users(&self) -> bool {
        matches!(
            self,
            FeedChange::CreateAppScopedIdentity {
                source: Source::User,
                ..
            } | FeedChange::CreateAppScopedIdentityAt {
                source: Source::User,
                ..
            } | FeedChange::EnsureAntWalletIdentity {
                source: Source::User,
                ..
            } | FeedChange::ActivateIdentity {
                source: Source::User,
                ..
            } | FeedChange::GrantFeedAccess {
                source: Source::User,
                ..
            } | FeedChange::RevokeFeedAccess {
                source: Source::User,
                ..
            }
        )
    }

    /// The site whose entry it changes; `None` for an allocation, which
    /// changes only the counter.
    pub fn key(&self) -> Option<&JsString> {
        match self {
            FeedChange::SetOriginEntry { key, .. }
            | FeedChange::CreateAppScopedIdentity { key, .. }
            | FeedChange::CreateAppScopedIdentityAt { key, .. }
            | FeedChange::EnsureAntWalletIdentity { key, .. }
            | FeedChange::ActivateIdentity { key, .. }
            | FeedChange::SetFeed { key, .. }
            | FeedChange::UpdateFeedReference { key, .. }
            | FeedChange::GrantFeedAccess { key, .. }
            | FeedChange::RevokeFeedAccess { key, .. } => Some(key),
            FeedChange::AllocatePublisherKeyIndex => None,
        }
    }

    /// The change, made on `store` at `now_ms`: its answer as a JSON value
    /// (`undefined` for one that answers nothing), the text to write and
    /// what a manifest lets go of. A refused change leaves `store` as it was.
    pub fn apply(
        &self,
        store: &mut FeedStore,
        now_ms: u64,
    ) -> Result<Changed<JsValue>, StoreError> {
        let unit = |changed: Changed<()>| Changed {
            value: JsValue::Undefined,
            write: changed.write,
            detach: changed.detach,
        };
        match self {
            FeedChange::SetOriginEntry { key, data } => store.set_origin_entry(key, data, now_ms),
            FeedChange::AllocatePublisherKeyIndex => {
                let changed = store.allocate_publisher_key_index()?;
                Ok(Changed {
                    value: JsValue::Number(changed.value),
                    write: changed.write,
                    detach: changed.detach,
                })
            }
            FeedChange::CreateAppScopedIdentity {
                key,
                options,
                source,
            } => store.create_app_scoped_identity(key, options, *source, now_ms),
            FeedChange::CreateAppScopedIdentityAt {
                key,
                index,
                options,
                source,
            } => store.create_app_scoped_identity_at(key, index, options, *source, now_ms),
            FeedChange::EnsureAntWalletIdentity {
                key,
                options,
                source,
            } => store.ensure_ant_wallet_identity(key, options, *source, now_ms),
            FeedChange::ActivateIdentity {
                key,
                identity_id,
                source,
            } => store.activate_identity(key, identity_id, *source, now_ms),
            FeedChange::SetFeed { key, name, data } => store.set_feed(key, name, data, now_ms),
            FeedChange::UpdateFeedReference {
                key,
                name,
                reference,
            } => store
                .update_feed_reference(key, name, reference, now_ms)
                .map(unit),
            FeedChange::GrantFeedAccess { key, source } => {
                store.grant_feed_access(key, *source).map(unit)
            }
            FeedChange::RevokeFeedAccess { key, source } => {
                store.revoke_feed_access(key, *source).map(unit)
            }
        }
    }
}

/// Unreachable: the store has `origins`, and the entry was found before
/// the change copied the store.
fn missing_entry() -> Thrown {
    Thrown::error("the feed store changed under a change")
}

// --- the file's shape ----------------------------------------------------------

/// `loadFeedsFromFile`: the store, a version 1 one migrated, or why the
/// file is kept aside.
fn parse_store(bytes: &[u8], now_ms: u64) -> Result<Parsed, Unloadable> {
    if bytes.len() > MAX_HELD_BYTES {
        return Err(Unloadable::Corrupt);
    }
    let parsed = parse_file(bytes).ok_or(Unloadable::Corrupt)?;
    if !is_plain_object(&parsed) {
        return Err(Unloadable::Corrupt);
    }
    match parsed.get("version") {
        Some(JsValue::Number(v)) if *v == 1.0 => migrate_v1(&parsed, now_ms).map(Parsed::V1),
        Some(JsValue::Number(v)) if *v == CURRENT_VERSION => {
            let root = validate_v2(parsed)?;
            // A file past `MAX_FILE_BYTES`, which only revokes make: its
            // text as the core writes it, and the room each site's revoke
            // can still take, within the bound, so every revoke of it is
            // written. Within `MAX_FILE_BYTES` the room fits a file in the
            // core's form.
            if bytes.len() > MAX_FILE_BYTES
                && root.stringify_pretty().len() + revoke_room(&root) > MAX_HELD_BYTES
            {
                return Err(Unloadable::Corrupt);
            }
            Ok(Parsed::V2(root))
        }
        _ => Err(Unloadable::Unsupported),
    }
}

/// The room every site's revoke can take: `false`'s 5 bytes past the
/// `feedGranted` each replaces, measured short (its compact text), or the
/// whole property where an entry has none. Every revoke of a store whose
/// text and this room fit [`MAX_HELD_BYTES`] fits it, and so does the room
/// after it, as its own takes what it adds.
fn revoke_room(root: &JsValue) -> usize {
    props(root.get("origins").unwrap_or(&UNDEFINED))
        .iter()
        .map(|(_, entry)| match entry.get("feedGranted") {
            Some(granted) => "false".len().saturating_sub(granted.stringify().len()),
            None => ABSENT_GRANT_BYTES,
        })
        .sum()
}

/// `migrateV1Store`.
fn migrate_v1(store: &JsValue, now_ms: u64) -> Result<JsValue, Unloadable> {
    let origins = store.get("origins").unwrap_or(&UNDEFINED);
    if !is_plain_object(origins) {
        return Err(Unloadable::Corrupt);
    }
    let counter = match store.get("nextPublisherKeyIndex") {
        Some(JsValue::Number(n)) if crate::js::is_integer(*n) && *n >= 0.0 => *n,
        _ => 0.0,
    };
    let mut migrated = object();
    migrated.set("version", JsValue::Number(CURRENT_VERSION));
    migrated.set("nextPublisherKeyIndex", JsValue::Number(counter));
    migrated.set("origins", object());
    // The file's keys are unique and in JavaScript's order already: the
    // sites kept are collected in it, not set one by one (a set searches
    // the keys before it, so a store of many sites would load in
    // quadratic time).
    let mut kept = Vec::new();
    for (origin, entry) in props(origins) {
        // An invalid site is skipped.
        let Ok(entry) = migrate_v1_entry(entry, now_ms) else {
            continue;
        };
        let active = active_identity(&entry)
            .filter(|active| is_str(active.get("mode"), APP_SCOPED))
            .and_then(|active| active.get("publisherKeyIndex"))
            .cloned();
        kept.push((origin.clone(), entry));
        if let Some(index) = active {
            update_next_index(&mut migrated, &index);
        }
    }
    migrated.set("origins", JsValue::Object(kept));
    Ok(migrated)
}

/// `migrateV1OriginEntry`.
fn migrate_v1_entry(entry: &JsValue, now_ms: u64) -> Result<JsValue, Thrown> {
    let mode = entry.get("identityMode").unwrap_or(&UNDEFINED);
    if !is_plain_object(entry)
        || !(is_str(Some(mode), BEE_WALLET) || is_str(Some(mode), APP_SCOPED))
    {
        return Err(Thrown::error("Invalid v1 origin entry"));
    }
    let granted_at = or_falsy(entry.get("grantedAt"), time(now_ms));
    let index = if is_str(Some(mode), APP_SCOPED) {
        entry
            .get("publisherKeyIndex")
            .cloned()
            .unwrap_or(JsValue::Undefined)
    } else {
        JsValue::Null
    };
    let identity = create_identity(mode, &index, granted_at.clone(), &JsValue::Null)?;
    let id = identity_id(&identity)?;
    let feeds_in = entry.get("feeds");
    if feeds_in.is_some_and(|feeds| !matches!(feeds, JsValue::Undefined) && !is_plain_object(feeds))
    {
        return Err(Thrown::error("Invalid v1 feed map"));
    }
    let mut feeds = Vec::new();
    for (name, feed) in props(&or_falsy(feeds_in, object())) {
        if !is_plain_object(feed) {
            return Err(Thrown::error("Invalid v1 feed entry"));
        }
        let mut copy = spread(feed);
        copy.set(
            "identityId",
            or_falsy(feed.get("identityId"), JsValue::String(id.clone())),
        );
        feeds.push((name.clone(), copy));
    }
    let feeds = JsValue::Object(feeds);
    let mut identities = object();
    identities.set(id.clone(), identity);
    let mut out = object();
    out.set("activeIdentityId", JsValue::String(id));
    out.set(
        "feedGranted",
        JsValue::Bool(truthy(entry.get("feedGranted"))),
    );
    out.set("grantedAt", granted_at);
    out.set("identities", identities);
    out.set("feeds", feeds);
    Ok(out)
}

/// `validateV2Store`, and the core's rebuilds (deviation `store-shapes`): a
/// site's feed map that isn't an object of objects, and its identities
/// kept under a key other than their own `id`, which are left out.
fn validate_v2(mut store: JsValue) -> Result<JsValue, Unloadable> {
    if !is_plain_object(store.get("origins").unwrap_or(&UNDEFINED)) {
        return Err(Unloadable::Corrupt);
    }
    match store.get("nextPublisherKeyIndex") {
        Some(JsValue::Number(n)) if crate::js::is_integer(*n) && *n >= 0.0 => {}
        _ => return Err(Unloadable::Corrupt),
    }
    let entries = props(store.get("origins").unwrap_or(&UNDEFINED));
    let sanitized: Vec<Option<Sanitized>> = entries
        .iter()
        .map(|(_, entry)| sanitize_v2_entry(entry))
        .collect();
    // The reference replaces `origins` only when a site was dropped.
    let changed = sanitized.iter().any(Option::is_none);
    let unreadable = |entry: &JsValue| !feeds_readable(entry.get("feeds"));
    let rebuild = entries.iter().zip(&sanitized).any(|((_, entry), clean)| {
        clean
            .as_ref()
            .is_some_and(|clean| unreadable(entry) || clean.identities.is_some())
    });
    if changed || rebuild {
        // The file's keys, unique and in order: collected, not set one by
        // one (quadratic in the sites).
        let origins = entries
            .iter()
            .zip(sanitized)
            .filter_map(|((origin, entry), clean)| {
                let clean = clean?;
                Some(if changed || unreadable(entry) {
                    (origin.clone(), clean.entry)
                } else if let Some(identities) = clean.identities {
                    // Only the identities left out: the rest as it was.
                    let mut kept = entry.clone();
                    kept.set("identities", identities);
                    (origin.clone(), kept)
                } else {
                    (origin.clone(), entry.clone())
                })
            })
            .collect();
        store.set("origins", JsValue::Object(origins));
    }
    Ok(store)
}

/// A feed map the core holds as it is: absent, or an object of objects.
fn feeds_readable(feeds: Option<&JsValue>) -> bool {
    match feeds {
        None => true,
        Some(JsValue::Object(props)) => props.iter().all(|(_, feed)| is_plain_object(feed)),
        Some(_) => false,
    }
}

/// A site's entry as `sanitizeV2OriginEntry` returns it, and its
/// identities where the core left one out.
struct Sanitized {
    entry: JsValue,
    identities: Option<JsValue>,
}

/// The site's identities each kept under its own `id` (a string equal to
/// its key), where one isn't: `None` when every one is. So no two of a
/// site's identities share an id, and a feed names at most one of them
/// (deviation `store-shapes`). No reference writer keeps an identity under
/// another key.
fn own_identities(entry: &JsValue) -> Option<JsValue> {
    let identities = props(field_or_undefined(entry, "identities"));
    let own = |(key, identity): &(JsString, JsValue)| matches!(identity.get("id"), Some(JsValue::String(id)) if id == key);
    if identities.iter().all(own) {
        return None;
    }
    Some(JsValue::Object(
        identities.iter().filter(|p| own(p)).cloned().collect(),
    ))
}

/// `sanitizeV2OriginEntry`: `None` for a site it throws on (dropped). The
/// active identity is looked up among the identities the core keeps, so
/// one left out reads as the reference's missing active identity.
fn sanitize_v2_entry(entry: &JsValue) -> Option<Sanitized> {
    if !is_plain_object(entry)
        || !truthy(entry.get("activeIdentityId"))
        || !is_plain_object(field_or_undefined(entry, "identities"))
    {
        return None;
    }
    let identities = own_identities(entry);
    let mut checked = spread(entry);
    if let Some(identities) = &identities {
        checked.set("identities", identities.clone());
    }
    let active = active_identity(&checked)?;
    let mode = active.get("mode");
    if !(is_str(mode, BEE_WALLET) || is_str(mode, APP_SCOPED) || is_str(mode, ETHEREUM_WALLET)) {
        return None;
    }
    // The map's keys are already distinct (`JSON.parse` keeps one of
    // each), so the kept feeds are collected in their order, not set one
    // by one (each set looks the key up).
    let feeds = match entry.get("feeds") {
        Some(map) if !matches!(map, JsValue::Undefined) && !is_plain_object(map) => object(),
        map => JsValue::Object(
            props(map.unwrap_or(&UNDEFINED))
                .iter()
                .filter(|(_, feed)| is_plain_object(feed))
                .cloned()
                .collect(),
        ),
    };
    checked.set("feeds", feeds);
    Some(Sanitized {
        entry: checked,
        identities,
    })
}

// --- identities ------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    BeeWallet,
    AppScoped,
}

/// `assertAvailableMode(mode)`: a mode a new identity can have.
fn assert_available_mode(mode: &JsValue) -> Result<Mode, Thrown> {
    if is_str(Some(mode), ETHEREUM_WALLET) {
        return Err(Thrown::error(ETHEREUM_WALLET_UNAVAILABLE));
    }
    if is_str(Some(mode), BEE_WALLET) {
        return Ok(Mode::BeeWallet);
    }
    if is_str(Some(mode), APP_SCOPED) {
        return Ok(Mode::AppScoped);
    }
    Err(Thrown::error(format!(
        "Invalid identity mode: {}",
        template(mode)?
    )))
}

/// `createIdentity(mode, index, createdAt, label)`.
fn create_identity(
    mode: &JsValue,
    index: &JsValue,
    created_at: JsValue,
    label: &JsValue,
) -> Result<JsValue, Thrown> {
    let mode = assert_available_mode(mode)?;
    let (id, fallback) = match mode {
        Mode::BeeWallet => (BEE_WALLET.to_owned(), "Bee wallet identity".to_owned()),
        Mode::AppScoped => {
            let JsValue::Number(n) = index else {
                return Err(index_refused());
            };
            if !crate::js::is_integer(*n) || *n < 0.0 {
                return Err(index_refused());
            }
            (
                format!("{APP_SCOPED}:{}", fc_json::number_to_string(*n)),
                format!(
                    "App-scoped identity {}",
                    fc_json::number_to_string(*n + 1.0)
                ),
            )
        }
    };
    let label = normalize_label(label, &fallback)?;
    let mut identity = object();
    identity.set("id", text(&id));
    identity.set(
        "mode",
        text(match mode {
            Mode::BeeWallet => BEE_WALLET,
            Mode::AppScoped => APP_SCOPED,
        }),
    );
    identity.set(
        "publisherKeyIndex",
        match mode {
            Mode::AppScoped => index.clone(),
            Mode::BeeWallet => JsValue::Null,
        },
    );
    identity.set("walletIndex", JsValue::Null);
    identity.set("label", label);
    identity.set("createdAt", created_at);
    identity.set("lastUsedAt", JsValue::Null);
    Ok(identity)
}

/// `createSiteKeyIdentity(site, nextSiteKeyIndex(entry), createdAt, label,
/// entry)`: the next of the site's own identities (#1155). The site is kept
/// with it, so its key never depends on how a later version forms the
/// permission key.
fn create_site_identity(
    site: &JsString,
    entry: Option<&JsValue>,
    created_at: JsValue,
    label: &JsValue,
) -> Result<JsValue, Thrown> {
    site_identity(site, entry, next_site_number(entry), created_at, label)
}

/// The site's own identity number `index`.
fn site_identity(
    site: &JsString,
    entry: Option<&JsValue>,
    index: f64,
    created_at: JsValue,
    label: &JsValue,
) -> Result<JsValue, Thrown> {
    let label = normalize_label(label, &site_label(entry, index))?;
    let mut key = object();
    key.set("site", JsValue::String(site.clone()));
    key.set("index", JsValue::Number(index));
    let mut identity = object();
    identity.set(
        "id",
        text(&format!(
            "{SITE_IDENTITY}{}",
            fc_json::number_to_string(index)
        )),
    );
    identity.set("mode", text(APP_SCOPED));
    identity.set("publisherKeyIndex", JsValue::Null);
    identity.set("siteKey", key);
    identity.set("walletIndex", JsValue::Null);
    identity.set("label", label);
    identity.set("createdAt", created_at);
    identity.set("lastUsedAt", JsValue::Null);
    Ok(identity)
}

/// `defaultSiteKeyLabel(entry, index)`: the site's identity numbers start
/// again at 1, which one at the counter's index may already be labelled.
fn site_label(entry: Option<&JsValue>, index: f64) -> String {
    let identities = entry.and_then(|entry| entry.get("identities"));
    let mut number = index + 1.0;
    loop {
        let label = format!("App-scoped identity {}", fc_json::number_to_string(number));
        let taken = props(identities.unwrap_or(&UNDEFINED))
            .iter()
            .any(|(_, identity)| is_str(identity.get("label"), &label));
        if !taken {
            return label;
        }
        number += 1.0;
    }
}

/// `nextSiteKeyIndex(entry)`: one past the highest number among the site's
/// own identities. A site on a device restored from the phrase starts again
/// at 0, and gets its first key back.
fn next_site_number(entry: Option<&JsValue>) -> f64 {
    props(
        entry
            .and_then(|entry| entry.get("identities"))
            .unwrap_or(&UNDEFINED),
    )
    .iter()
    .filter_map(|(_, identity)| stored_site_key(identity))
    .fold(0.0, |next, (_, index)| f64::max(next, index + 1.0))
}

/// `isSiteKey(identity.siteKey)`: its site and its number.
fn stored_site_key(identity: &JsValue) -> Option<(&JsString, f64)> {
    let key = identity.get("siteKey").filter(|key| is_plain_object(key))?;
    match (key.get("site"), key.get("index")) {
        (Some(JsValue::String(site)), Some(JsValue::Number(index)))
            if !site.is_empty() && crate::js::is_integer(*index) && *index >= 0.0 =>
        {
            Some((site, *index))
        }
        _ => None,
    }
}

/// The vault's key for an identity of the site's own.
pub(crate) fn site_key(identity: &JsValue) -> Option<SiteKey> {
    stored_site_key(identity).map(|(site, index)| SiteKey::publisher(site.as_str(), index))
}

fn index_refused() -> Thrown {
    Thrown::error("App-scoped identity requires a non-negative publisher key index")
}

/// `normalizeIdentityLabel(label, fallback)`: trimmed, at most 80 UTF-8
/// bytes (a lone surrogate is U+FFFD's three).
fn normalize_label(label: &JsValue, fallback: &str) -> Result<JsValue, Thrown> {
    let label = match label {
        JsValue::Undefined | JsValue::Null => return Ok(text(fallback)),
        JsValue::String(s) => s,
        _ => return Err(Thrown::error("Publisher identity label must be a string")),
    };
    let trimmed = crate::js::trim(label);
    if trimmed.is_empty() {
        return Ok(text(fallback));
    }
    if trimmed.as_str().len() > MAX_IDENTITY_LABEL_BYTES {
        return Err(Thrown::error(format!(
            "Publisher identity label must be {MAX_IDENTITY_LABEL_BYTES} bytes or less"
        )));
    }
    Ok(JsValue::String(trimmed))
}

/// A new identity's id, as a key.
fn identity_id(identity: &JsValue) -> Result<JsString, Thrown> {
    property_key(identity.get("id").unwrap_or(&UNDEFINED))
}

/// `enrichIdentityOwner(identity, { stored })`.
fn enrich_identity_owner(
    identity: &JsValue,
    stored: bool,
    owners: &mut impl Owners,
) -> Result<JsValue, Thrown> {
    let mode = identity.get("mode");
    let mut out = spread(identity);
    if is_str(mode, BEE_WALLET) {
        let owner = owners
            .bee_wallet()?
            .filter(|owner| !owner.is_empty())
            .ok_or_else(|| {
                Thrown::error("Vault must be unlocked to inspect publisher identities")
            })?;
        out.set("owner", text(&owner));
        out.set("stored", JsValue::Bool(stored));
    } else if is_str(mode, APP_SCOPED) {
        // `getAppScopedKey(identity)`.
        let owner = match (identity.get("publisherKeyIndex"), site_key(identity)) {
            (Some(JsValue::Number(index)), _) => {
                // identity-manager.js's `getPublisherAddress`.
                if *index < 0.0 || !crate::js::is_integer(*index) {
                    return Err(Thrown::error("Origin index must be a non-negative integer"));
                }
                owners.publisher(*index)?
            }
            (_, Some(key)) => owners.site_publisher(key)?,
            _ => {
                return Err(Thrown::error(
                    "App-scoped identity is missing a publisher key index",
                ));
            }
        }
        .ok_or_else(|| Thrown::error("Vault must be unlocked to derive publisher keys"))?;
        out.set("owner", text(&owner));
        out.set("stored", JsValue::Bool(stored));
    } else if is_str(mode, ETHEREUM_WALLET) {
        let wallets = owners.wallets()?;
        let wallet_index = identity.get("walletIndex").unwrap_or(&UNDEFINED);
        let wallet = wallets
            .iter()
            .find(|wallet| strict_equals(wallet.get("index").unwrap_or(&UNDEFINED), wallet_index));
        out.set(
            "label",
            or_falsy(
                field(wallet, "name"),
                or_falsy(identity.get("label"), text("Ethereum wallet")),
            ),
        );
        out.set("owner", or_falsy(field(wallet, "address"), JsValue::Null));
        out.set("stored", JsValue::Bool(stored));
        out.set("unavailable", JsValue::Bool(true));
    } else {
        out.set("owner", JsValue::Null);
        out.set("stored", JsValue::Bool(stored));
    }
    Ok(out)
}

/// `getActiveIdentityFromEntry(entry)`: `entry.identities[entry.
/// activeIdentityId] || null`.
fn active_identity(entry: &JsValue) -> Option<&JsValue> {
    let active = entry.get("activeIdentityId")?;
    let identities = entry.get("identities")?;
    if !active.truthy() || !is_plain_object(identities) {
        return None;
    }
    get(identities, &property_key(active).ok()?).filter(|identity| identity.truthy())
}

/// `decorateOriginEntry(entry)`.
fn decorate(entry: &JsValue) -> JsValue {
    let active = active_identity(entry);
    let mut out = spread(entry);
    out.set("identities", copy_map(entry.get("identities")));
    out.set("feeds", copy_map(entry.get("feeds")));
    out.set(
        "identityMode",
        or_falsy(field(active, "mode"), JsValue::Null),
    );
    out.set(
        "publisherKeyIndex",
        or_nullish(field(active, "publisherKeyIndex"), JsValue::Null),
    );
    out.set(
        "siteKey",
        or_nullish(field(active, "siteKey"), JsValue::Null),
    );
    out.set(
        "walletIndex",
        or_nullish(field(active, "walletIndex"), JsValue::Null),
    );
    out
}

/// A copy of a map the store holds, each value spread (`{ ...value }`), as
/// `decorateOriginEntry` and `getAllFeeds` copy `identities` and `feeds`;
/// `{}` for anything but an object. The store's objects have each key once,
/// in JavaScript's order (as `JSON.parse` and each change leave them), so
/// the copy keeps them as they are, in one pass: setting each key in turn
/// would search the keys before it, which at about 100,000 feeds a site
/// (within the file's bound) is quadratic on every feed write's identity
/// lookup.
fn copy_map(map: Option<&JsValue>) -> JsValue {
    match map {
        Some(JsValue::Object(props)) => JsValue::Object(
            props
                .iter()
                .map(|(key, value)| (key.clone(), spread(value)))
                .collect(),
        ),
        _ => object(),
    }
}

/// `value?.[name]`, an own property of an object.
fn field<'v>(value: Option<&'v JsValue>, name: &str) -> Option<&'v JsValue> {
    value.and_then(|value| value.get(name))
}

fn field_or_undefined<'v>(value: &'v JsValue, name: &str) -> &'v JsValue {
    value.get(name).unwrap_or(&UNDEFINED)
}

/// `value ? Object.keys(value).length : 0`.
fn count_of(value: Option<&JsValue>) -> JsValue {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of a file's keys, far below 2^53"
    )]
    let count = value.filter(|v| v.truthy()).map_or(0, key_count) as f64;
    JsValue::Number(count)
}

/// `items.sort((a, b) => (a[field] || 0) - (b[field] || 0))`, or with `a`
/// and `b` swapped (`descending`): V8's sort, each value through
/// `ToNumber`, which throws (with two items to compare) as JavaScript's
/// subtraction does.
fn sort_by_number(items: &mut [JsValue], name: &str, descending: bool) -> Result<(), Thrown> {
    if items.len() < 2 {
        return Ok(());
    }
    let keys = items
        .iter()
        .map(|item| crate::js::to_number(&or_falsy(item.get(name), JsValue::Number(0.0))))
        .collect::<Result<Vec<f64>, _>>()?;
    let mut order: Vec<usize> = (0..items.len()).collect();
    if descending {
        crate::js::sort(&mut order, |a, b| keys[b] - keys[a]);
    } else {
        crate::js::sort(&mut order, |a, b| keys[a] - keys[b]);
    }
    let sorted: Vec<JsValue> = order.iter().map(|&i| items[i].clone()).collect();
    for (slot, item) in items.iter_mut().zip(sorted) {
        *slot = item;
    }
    Ok(())
}

// --- the counter -------------------------------------------------------------------

fn origins_of(root: &JsValue) -> &JsValue {
    root.get("origins").unwrap_or(&UNDEFINED)
}

/// The store's `origins`, to change: an object, which the load checked and
/// nothing replaces.
fn origins_mut(root: &mut JsValue) -> Result<&mut JsValue, Thrown> {
    root.get_mut("origins").ok_or_else(missing_entry)
}

/// The next index (deviation `index-allocation`): the larger of the counter
/// and one past every app-scoped identity's non-negative integer index.
fn next_index(root: &JsValue) -> f64 {
    let counter = match root.get("nextPublisherKeyIndex") {
        Some(JsValue::Number(n)) => *n,
        _ => 0.0,
    };
    props(origins_of(root))
        .iter()
        .flat_map(|(_, entry)| props(field_or_undefined(entry, "identities")))
        .filter(|(_, identity)| is_str(identity.get("mode"), APP_SCOPED))
        .filter_map(|(_, identity)| match identity.get("publisherKeyIndex") {
            Some(JsValue::Number(n)) if crate::js::is_integer(*n) && *n >= 0.0 => Some(*n + 1.0),
            _ => None,
        })
        .fold(counter, f64::max)
}

/// `allocatePublisherKeyIndexInStore`: the next index, and the counter
/// past it.
fn allocate(root: &mut JsValue) -> f64 {
    let index = next_index(root);
    root.set("nextPublisherKeyIndex", JsValue::Number(index + 1.0));
    index
}

/// `updateNextPublisherKeyIndex(store, index)`: the counter moved past a
/// numeric index.
fn update_next_index(root: &mut JsValue, index: &JsValue) {
    let JsValue::Number(index) = index else {
        return;
    };
    let counter = match root.get("nextPublisherKeyIndex") {
        Some(JsValue::Number(n)) => *n,
        _ => return,
    };
    if counter <= *index {
        root.set("nextPublisherKeyIndex", JsValue::Number(index + 1.0));
    }
}

// --- entries -------------------------------------------------------------------------

/// `store.origins[key] || createOriginShell()`: the site's entry, taken out
/// to change (it goes back with `origins[key] = entry`, in its place).
fn take_entry(root: &JsValue, key: &JsString, now_ms: u64) -> JsValue {
    match get(origins_of(root), key) {
        Some(entry) if entry.truthy() => entry.clone(),
        _ => {
            let mut shell = object();
            shell.set("activeIdentityId", JsValue::Null);
            shell.set("feedGranted", JsValue::Bool(false));
            shell.set("grantedAt", time(now_ms));
            shell.set("identities", object());
            shell.set("feeds", object());
            shell
        }
    }
}

/// `entry.feeds ||= {}`, `entry.grantedAt ||= now`, `entry.feedGranted =
/// !!entry.feedGranted`.
fn finish_entry(entry: &mut JsValue, now_ms: u64) {
    let feeds = or_falsy(entry.get("feeds"), object());
    entry.set("feeds", feeds);
    let granted_at = or_falsy(entry.get("grantedAt"), time(now_ms));
    entry.set("grantedAt", granted_at);
    let granted = truthy(entry.get("feedGranted"));
    entry.set("feedGranted", JsValue::Bool(granted));
}

/// `entry.identities[id].lastUsedAt = now`: on an object; an assignment to
/// another value's property changes nothing JSON keeps.
fn touch_identity(entry: &mut JsValue, id: &JsString, now_ms: u64) {
    if let Some(identity) = entry
        .get_mut("identities")
        .and_then(|identities| get_mut(identities, id))
    {
        identity.set("lastUsedAt", time(now_ms));
    }
}

/// `notifyIdentityChange`: a user's change of the active identity.
fn identity_change(
    previous: Option<JsValue>,
    active: Option<JsValue>,
    source: Source,
) -> Option<Projection> {
    if source == Source::Manifest {
        return None;
    }
    let previous = previous.unwrap_or(JsValue::Undefined);
    let active = active.unwrap_or(JsValue::Undefined);
    (!strict_equals(&previous, &active)).then_some(Projection::Identity)
}

/// `value[name]` for a parameter without a default: `null` and `undefined`
/// throw as JavaScript's property read does.
fn prop<'v>(value: &'v JsValue, name: &str) -> Result<Option<&'v JsValue>, Thrown> {
    match value {
        JsValue::Undefined => Err(Thrown::type_error(format!(
            "Cannot read properties of undefined (reading '{name}')"
        ))),
        other => option(other, name),
    }
}

/// `options[name]`, where `options` defaults to `{}`: `undefined` reads as
/// the default, `null` throws as JavaScript's property read does.
fn option<'v>(options: &'v JsValue, name: &str) -> Result<Option<&'v JsValue>, Thrown> {
    match options {
        JsValue::Undefined => Ok(None),
        JsValue::Null => Err(Thrown::type_error(format!(
            "Cannot read properties of null (reading '{name}')"
        ))),
        other => Ok(other.get(name)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_767_225_600_123;

    fn js(text: &str) -> JsValue {
        fc_json::parse(text).unwrap()
    }

    fn key(s: &str) -> JsString {
        JsString::from(s)
    }

    struct Locked;
    impl Owners for Locked {
        fn bee_wallet(&mut self) -> Result<Option<String>, Thrown> {
            Ok(None)
        }
        fn publisher(&mut self, _: f64) -> Result<Option<String>, Thrown> {
            Ok(None)
        }
        fn site_publisher(&mut self, _: SiteKey) -> Result<Option<String>, Thrown> {
            Ok(None)
        }
        fn wallets(&mut self) -> Result<Vec<JsValue>, Thrown> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn backup_names_take_the_first_free_one() {
        assert_eq!(
            backup_name("corrupt", |_| false),
            "swarm-feeds.corrupt.json"
        );
        let taken = ["swarm-feeds.corrupt.json", "swarm-feeds.corrupt-1.json"];
        assert_eq!(
            backup_name("corrupt", |n| taken.contains(&n)),
            "swarm-feeds.corrupt-2.json"
        );
    }

    #[test]
    fn a_refused_change_changes_nothing() {
        let mut store = FeedStore::empty();
        let label = js(&format!("{{\"label\":\"{}\"}}", "x".repeat(81)));
        let err = store
            .create_app_scoped_identity(&key("https://a.example"), &label, Source::User, NOW)
            .unwrap_err();
        assert!(matches!(err, StoreError::Thrown(_)));
        // The reference's cache keeps the taken index; the core's doesn't.
        assert_eq!(store.next_publisher_key_index(), 0.0);
        assert_eq!(store, FeedStore::empty());
    }

    #[test]
    fn a_change_past_the_bound_is_refused() {
        let mut store = FeedStore::empty();
        let name = JsString::from("blog");
        store
            .ensure_ant_wallet_identity(&key("k"), &UNDEFINED, Source::User, NOW)
            .unwrap();
        let before = store.clone();
        let big = JsValue::string("x".repeat(MAX_FILE_BYTES));
        let mut data = object();
        data.set("topic", big);
        assert_eq!(
            store.set_feed(&key("k"), &name, &data, NOW),
            Err(StoreError::Full)
        );
        assert_eq!(store, before);
    }

    const A: &str = "https://a.example";
    const B: &str = "https://b.example";

    /// Two sites granted, each with a Bee identity; B with a feed updated
    /// once (a 64-digit reference, a 13-digit time); A's feed `pad` filling
    /// the store so the reference's text is `margin` bytes below the bound.
    fn two_granted_at(margin: usize) -> FeedStore {
        let origin = r#"{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}},"feedGranted":true,"grantedAt":1,"feeds":{}}"#;
        let mut feeds = store(&format!(r#"{{"{A}":{origin},"{B}":{origin}}}"#));
        let mut blog = object();
        blog.set("topic", JsValue::string("blog".to_owned()));
        feeds.set_feed(&key(B), &key("blog"), &blog, NOW).unwrap();
        feeds
            .update_feed_reference(&key(B), &key("blog"), &JsValue::string("a".repeat(64)), NOW)
            .unwrap();
        let mut pad = object();
        pad.set("topic", JsValue::string(String::new()));
        feeds.set_feed(&key(A), &key("pad"), &pad, NOW).unwrap();
        let base = feeds.text().unwrap().len();
        pad.set(
            "topic",
            JsValue::string("x".repeat(MAX_FILE_BYTES - margin - base)),
        );
        feeds.set_feed(&key(A), &key("pad"), &pad, NOW).unwrap();
        assert_eq!(feeds.text().unwrap().len(), MAX_FILE_BYTES - margin);
        feeds
    }

    /// The fifteenth look's capacity case, as #704's store takes it: the
    /// store exactly at the bound. A's revoke is written a byte past it, in
    /// the reference's text, into the room kept for revokes; B's update of
    /// the same length is refused there (#701 wrote it compact), as is a
    /// growing one, nothing changed; B's revoke goes two bytes past. The
    /// file loads again, and a grant past the bound is refused.
    #[test]
    fn a_store_at_the_bound_takes_its_revokes_past_it() {
        let mut feeds = two_granted_at(0);
        let revoked = feeds
            .revoke_feed_access(&key(A), Source::User)
            .unwrap()
            .write
            .unwrap();
        assert!(revoked.contains('\n'));
        assert_eq!(revoked.len(), MAX_FILE_BYTES + 1);
        let before = feeds.clone();
        let same = JsValue::string("b".repeat(64));
        assert!(matches!(
            feeds.update_feed_reference(&key(B), &key("blog"), &same, NOW + 1_000),
            Err(StoreError::Full)
        ));
        let longer = JsValue::string("c".repeat(65));
        assert!(matches!(
            feeds.update_feed_reference(&key(B), &key("blog"), &longer, NOW),
            Err(StoreError::Full)
        ));
        assert!(feeds == before, "nothing changed");
        let both = feeds
            .revoke_feed_access(&key(B), Source::User)
            .unwrap()
            .write
            .unwrap();
        assert_eq!(both.len(), MAX_FILE_BYTES + 2);
        let mut feeds = FeedStore::load(Some(both.as_bytes()), NOW, |_| false).store;
        assert!(!feeds.has_feed_grant(&key(A)) && !feeds.has_feed_grant(&key(B)));
        assert!(matches!(
            feeds.grant_feed_access(&key(A), Source::User),
            Err(StoreError::Full)
        ));
    }

    /// After both revokes at the bound (two bytes past), a shorter update
    /// is refused while the store stands past the bound (#701 wrote it
    /// compact until the reference's text fit again).
    #[test]
    fn a_change_past_the_bound_waits_for_the_store_to_fit() {
        let mut feeds = two_granted_at(0);
        for site in [A, B] {
            feeds.revoke_feed_access(&key(site), Source::User).unwrap();
        }
        let shorter = JsValue::string("b".repeat(63));
        assert!(matches!(
            feeds.update_feed_reference(&key(B), &key("blog"), &shorter, NOW),
            Err(StoreError::Full)
        ));
    }

    /// The input boundary no writer of the core's reaches, as #704's store
    /// takes it: a store another writer packed compact to the bound
    /// exactly, its one feed grant on, loads, its text as the core writes it
    /// past the bound by whitespace alone, within the room kept for revokes:
    /// that grant's revoke is written (#701 refused it), and a change of
    /// the same length is refused, as past the bound.
    #[test]
    fn a_store_packed_to_the_bound_takes_its_revoke() {
        let mut feeds = two_granted_at(MAX_FILE_BYTES / 2);
        feeds.revoke_feed_access(&key(B), Source::User).unwrap();
        let mut pad = object();
        pad.set("topic", JsValue::string(String::new()));
        feeds.set_feed(&key(A), &key("pad"), &pad, NOW).unwrap();
        let base = feeds.root.stringify().len();
        pad.set("topic", JsValue::string("x".repeat(MAX_FILE_BYTES - base)));
        let mut root = feeds.root.clone();
        let entry = get_mut(origins_mut(&mut root).unwrap(), &key(A)).unwrap();
        let feed = entry
            .get_mut("feeds")
            .and_then(|feeds| get_mut(feeds, &key("pad")))
            .unwrap();
        feed.set("topic", pad.get("topic").unwrap().clone());
        let packed = root.stringify();
        assert_eq!(packed.len(), MAX_FILE_BYTES);
        let mut feeds = FeedStore::load(Some(packed.as_bytes()), NOW, |_| false).store;
        assert!(feeds.has_feed_grant(&key(A)));
        let revoked = feeds
            .revoke_feed_access(&key(A), Source::User)
            .unwrap()
            .write
            .unwrap();
        assert!(!feeds.has_feed_grant(&key(A)));
        let reloaded = FeedStore::load(Some(revoked.as_bytes()), NOW, |_| false).store;
        assert!(
            !reloaded.has_feed_grant(&key(A)),
            "the file holds the revoke"
        );
        let before = feeds.clone();
        let same = JsValue::string("b".repeat(64));
        assert!(matches!(
            feeds.update_feed_reference(&key(B), &key("blog"), &same, NOW),
            Err(StoreError::Full)
        ));
        assert!(feeds == before, "nothing changed");
    }

    #[test]
    fn identity_changes_report_to_the_manifest_store() {
        let mut store = FeedStore::empty();
        let k = key("https://a.example");
        let made = store
            .create_app_scoped_identity(&k, &UNDEFINED, Source::User, NOW)
            .unwrap();
        assert_eq!(made.detach, Some(Projection::Identity));
        // Not active: nothing changed that a manifest owns.
        let inactive = store
            .ensure_ant_wallet_identity(&k, &UNDEFINED, Source::User, NOW)
            .unwrap();
        assert_eq!(inactive.detach, None);
        let switched = store
            .activate_identity(&k, &text(BEE_WALLET), Source::User, NOW)
            .unwrap();
        assert_eq!(switched.detach, Some(Projection::Identity));
        let by_manifest = store
            .create_app_scoped_identity(&k, &UNDEFINED, Source::Manifest, NOW)
            .unwrap();
        assert_eq!(by_manifest.detach, None);
        let granted = store.grant_feed_access(&k, Source::User).unwrap();
        assert_eq!(granted.detach, Some(Projection::FeedGrant));
        let none = store
            .grant_feed_access(&key("other"), Source::User)
            .unwrap();
        assert_eq!((none.write, none.detach), (None, None));
    }

    #[test]
    fn allocation_never_repeats_a_held_index() {
        let text = "{\"version\":2,\"nextPublisherKeyIndex\":1,\"origins\":{\"a\":{\"activeIdentityId\":\"app-scoped:5\",\"identities\":{\"app-scoped:5\":{\"id\":\"app-scoped:5\",\"mode\":\"app-scoped\",\"publisherKeyIndex\":5},\"x\":{\"mode\":\"app-scoped\",\"publisherKeyIndex\":9.5},\"y\":{\"mode\":\"bee-wallet\",\"publisherKeyIndex\":40}}}}}";
        let mut store = FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store;
        assert_eq!(store.next_publisher_key_index(), 6.0);
        assert_eq!(store.allocate_publisher_key_index().unwrap().value, 6.0);
        assert_eq!(store.next_publisher_key_index(), 7.0);
    }

    /// A store from its sites' JSON.
    fn store(origins: &str) -> FeedStore {
        let text = format!(r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{origins}}}"#);
        FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store
    }

    fn member<'v>(value: &'v JsValue, path: &[&str]) -> &'v JsValue {
        path.iter().fold(value, |value, name| {
            get(value, &key(name)).unwrap_or(&UNDEFINED)
        })
    }

    // feed-store.test.js at freedom-browser #1164.
    #[test]
    fn a_new_app_scoped_identity_is_the_sites_own() {
        let mut feeds = store("{}");
        let explicit = js(r#"{"identityMode":"app-scoped","publisherKeyIndex":0}"#);
        feeds
            .set_origin_entry(&key("myapp.eth"), &explicit, NOW)
            .unwrap();
        // The prompt's preview names the key the site gets next, and asks
        // the vault for it.
        let preview = feeds.preview_app_scoped_identity(
            &key("myapp.eth"),
            &UNDEFINED,
            NOW,
            &mut OneSite("myapp.eth", 0.0),
        );
        let preview = preview.unwrap();
        for (name, want) in [
            ("id", "app-scoped:site:0"),
            ("owner", "0xSite"),
            ("label", "App-scoped identity 2"),
        ] {
            assert_eq!(preview.get(name).and_then(JsValue::as_str), Some(want));
        }
        assert_eq!(preview.get("shared"), Some(&JsValue::Bool(false)));
        // The identity made before stays, and the counter doesn't move.
        let made = feeds
            .create_app_scoped_identity_at(
                &key("myapp.eth"),
                &JsValue::Number(0.0),
                &UNDEFINED,
                Source::User,
                NOW,
            )
            .unwrap()
            .value;
        assert_eq!(
            member(&made, &["identities", "app-scoped:site:0"]).stringify(),
            format!(
                r#"{{"id":"app-scoped:site:0","mode":"app-scoped","publisherKeyIndex":null,"siteKey":{{"site":"myapp.eth","index":0}},"walletIndex":null,"label":"App-scoped identity 2","createdAt":{NOW},"lastUsedAt":{NOW}}}"#
            )
        );
        assert_eq!(
            member(&made, &["identities", "app-scoped:0", "publisherKeyIndex"]),
            &JsValue::Number(0.0)
        );
        assert_eq!(
            made.get("activeIdentityId").and_then(JsValue::as_str),
            Some("app-scoped:site:0")
        );
        assert_eq!(
            member(&made, &["siteKey"]).stringify(),
            r#"{"site":"myapp.eth","index":0}"#
        );
        assert_eq!(feeds.next_publisher_key_index(), 1.0);
        // The key the prompt showed is taken now.
        let taken = feeds.create_app_scoped_identity_at(
            &key("myapp.eth"),
            &JsValue::Number(0.0),
            &UNDEFINED,
            Source::User,
            NOW,
        );
        assert!(matches!(
            taken,
            Err(StoreError::Thrown(Thrown {
                code: Some(IDENTITY_TAKEN),
                ..
            }))
        ));
        // The site's numbers go on; another site's start at 0.
        for (site, id, label) in [
            ("myapp.eth", "app-scoped:site:1", "App-scoped identity 3"),
            ("other.eth", "app-scoped:site:0", "App-scoped identity 1"),
        ] {
            let data = js(r#"{"identityMode":"app-scoped"}"#);
            let made = feeds
                .set_origin_entry(&key(site), &data, NOW)
                .unwrap()
                .value;
            let identity = member(&made, &["identities", id]);
            assert_eq!(identity.get("label").and_then(JsValue::as_str), Some(label));
            assert_eq!(
                member(identity, &["siteKey", "site"]).as_str(),
                Some(site),
                "{id}"
            );
        }
        assert_eq!(feeds.next_publisher_key_index(), 1.0);
    }

    #[test]
    fn a_sites_own_key_is_shared_only_with_a_site_that_holds_it() {
        let own = r#"{"id":"app-scoped:site:0","mode":"app-scoped","publisherKeyIndex":null,"siteKey":{"site":"a","index":0}}"#;
        let site = |identity: &str| {
            let id = js(identity);
            let id = id.get("id").and_then(JsValue::as_str).unwrap().to_owned();
            format!(r#"{{"activeIdentityId":"{id}","identities":{{"{id}":{identity}}}}}"#)
        };
        let shared = |other: &str| {
            let feeds = store(&format!(r#"{{"a":{},"b":{}}}"#, site(own), site(other)));
            feeds.is_identity_shared_with_other_origins(&key("a"), &js(own))
        };
        // Its own number under its own site, or another's number: another
        // key.
        assert!(!shared(&own.replace(r#""site":"a""#, r#""site":"b""#)));
        assert!(!shared(&own.replace(r#""index":0"#, r#""index":1"#)));
        // The same key, in a store edited by hand.
        assert!(shared(own));
        // A record with both fields signs with the counter's key.
        let mixed = own.replace(r#""publisherKeyIndex":null"#, r#""publisherKeyIndex":7"#);
        assert!(!shared(&mixed));
        let feeds = store(&format!(r#"{{"a":{},"b":{}}}"#, site(&mixed), site(&mixed)));
        assert!(feeds.is_identity_shared_with_other_origins(&key("a"), &js(&mixed)));
        // A site key that names no site, or no whole number, is no key.
        for broken in [
            r#""siteKey":{"site":"","index":0}"#,
            r#""siteKey":{"site":"a","index":0.5}"#,
            r#""siteKey":{"site":"a","index":-1}"#,
            r#""siteKey":{"site":"a"}"#,
            r#""siteKey":null"#,
        ] {
            let identity = own.replace(r#""siteKey":{"site":"a","index":0}"#, broken);
            assert!(
                feeds.is_identity_shared_with_other_origins(&key("a"), &js(&identity)),
                "{broken}"
            );
            assert_eq!(
                enrich_identity_owner(&js(&identity), true, &mut Locked)
                    .unwrap_err()
                    .message,
                "App-scoped identity is missing a publisher key index",
                "{broken}"
            );
        }
    }

    /// A vault asked for one site's own key alone.
    struct OneSite(&'static str, f64);

    impl Owners for OneSite {
        fn bee_wallet(&mut self) -> Result<Option<String>, Thrown> {
            panic!("the Bee wallet's owner")
        }
        fn publisher(&mut self, _: f64) -> Result<Option<String>, Thrown> {
            panic!("a counter's owner")
        }
        fn site_publisher(&mut self, key: SiteKey) -> Result<Option<String>, Thrown> {
            assert_eq!(key, SiteKey::publisher(self.0, self.1));
            Ok(Some("0xSite".to_owned()))
        }
        fn wallets(&mut self) -> Result<Vec<JsValue>, Thrown> {
            panic!("the accounts")
        }
    }

    #[test]
    fn a_feed_map_the_core_cant_hold_is_rebuilt() {
        let text = "{\"version\":2,\"nextPublisherKeyIndex\":0,\"origins\":{\"a\":{\"activeIdentityId\":\"bee-wallet\",\"identities\":{\"bee-wallet\":{\"id\":\"bee-wallet\",\"mode\":\"bee-wallet\"}},\"feeds\":[{\"topic\":\"t\"}]},\"b\":{\"activeIdentityId\":\"bee-wallet\",\"identities\":{\"bee-wallet\":{\"id\":\"bee-wallet\",\"mode\":\"bee-wallet\"}}}}}";
        let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
        assert!(loaded.writes.is_empty());
        let saved = loaded.store.text().unwrap();
        let root = js(&saved);
        // `a`'s array is rebuilt as an object; `b`, valid without feeds,
        // stays as it was.
        assert_eq!(
            root.get("origins")
                .and_then(|o| o.get("a"))
                .and_then(|a| a.get("feeds")),
            Some(&object())
        );
        assert!(
            root.get("origins")
                .and_then(|o| o.get("b"))
                .and_then(|b| b.get("feeds"))
                .is_none()
        );
    }

    /// An identity kept under another key than its own `id` is left out at
    /// load (deviation `store-shapes`): 10,000 such identities of one id,
    /// with 10,000 feeds of that id, load as one identity, and the
    /// references answer each feed once, not 10^8 names.
    #[test]
    fn identities_under_another_key_are_left_out() {
        let n = 10_000;
        let mut identities =
            String::from(r#""x":{"id":"x","mode":"ethereum-wallet","walletIndex":0}"#);
        let mut feeds = String::new();
        for i in 0..n {
            identities.push_str(&format!(
                r#","k{i}":{{"id":"x","mode":"ethereum-wallet","walletIndex":0}}"#
            ));
            if i > 0 {
                feeds.push(',');
            }
            feeds.push_str(&format!(r#""f{i}":{{"identityId":"x"}}"#));
        }
        let text = format!(
            r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"a":{{"activeIdentityId":"x","identities":{{{identities}}},"feeds":{{{feeds}}}}},"b":{{"activeIdentityId":"app-scoped:0","identities":{{"app-scoped:0":{{"id":"app-scoped:1","mode":"app-scoped","publisherKeyIndex":0}}}}}},"c":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet"}},"n":null,"m":{{"mode":"app-scoped","publisherKeyIndex":3}}}},"grantedAt":1}}}}}}"#
        );
        assert!(text.len() < 1024 * 1024);
        let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
        assert!(loaded.writes.is_empty());
        let store = loaded.store;
        let origins = store.root.get("origins").unwrap();
        // `a` keeps the identity under its own id; `b`, whose active one
        // is under another key, is dropped as one missing its active
        // identity, so every site is the sanitizer's (`feeds` added).
        assert_eq!(
            props(origins)
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            ["a", "c"]
        );
        let a = origins.get("a").unwrap();
        assert_eq!(key_count(a.get("identities").unwrap()), 1);
        assert_eq!(
            origins.get("c").unwrap().stringify(),
            r#"{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet"}},"grantedAt":1,"feeds":{}}"#
        );
        // With no site dropped, only the identities change.
        let only = r#"{"version":2,"nextPublisherKeyIndex":0,"origins":{"c":{"activeIdentityId":"bee-wallet","identities":{"n":null,"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet"},"m":{"id":"n","mode":"app-scoped","publisherKeyIndex":3}},"grantedAt":1}}}"#;
        let kept = FeedStore::load(Some(only.as_bytes()), NOW, |_| false).store;
        assert_eq!(
            kept.text().unwrap(),
            js(r#"{"version":2,"nextPublisherKeyIndex":0,"origins":{"c":{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet"}},"grantedAt":1}}}"#)
                .stringify_pretty()
        );
        // The counter past index 3 isn't held: the identity is gone.
        assert_eq!(kept.next_publisher_key_index(), 0.0);
        let references = store
            .ethereum_wallet_identity_references(&JsValue::Number(0.0))
            .unwrap();
        let references = items(&references);
        assert_eq!(references.len(), 1);
        assert_eq!(references[0].get("feedCount"), &Value::Number(f64::from(n)));
        // And the store answers the same once written and read again.
        let again = FeedStore::load(Some(store.text().unwrap().as_bytes()), NOW, |_| false);
        assert!(again.writes.is_empty());
        assert_eq!(again.store, store);
    }

    /// An array answer's items.
    fn items(value: &Value) -> Vec<&Value> {
        match value {
            Value::Array(items) => items.iter().flatten().collect(),
            other => panic!("not an array: {other:?}"),
        }
    }

    /// A store's text: a site whose identities are each under their own
    /// id, `n` of them on wallet 0 (the first `with_feed` naming one feed
    /// each), a key of `key_len` bytes, and `other_feeds` feeds naming
    /// `other` (its Bee wallet, or ids no identity has).
    fn many_identities_text(
        key_len: usize,
        n: usize,
        with_feed: usize,
        other_feeds: usize,
        other: impl Fn(usize) -> String,
    ) -> String {
        let key = "k".repeat(key_len);
        let mut identities =
            String::from(r#""bee-wallet":{"id":"bee-wallet","mode":"bee-wallet"}"#);
        let mut feeds = Vec::new();
        for i in 0..n {
            identities.push_str(&format!(
                r#","ethereum-wallet:{i}":{{"id":"ethereum-wallet:{i}","mode":"ethereum-wallet","walletIndex":0}}"#
            ));
            if i < with_feed {
                feeds.push(format!(r#""f{i}":{{"identityId":"ethereum-wallet:{i}"}}"#));
            }
        }
        for i in 0..other_feeds {
            feeds.push(format!(r#""b{i}":{{"identityId":"{}"}}"#, other(i)));
        }
        format!(
            r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{key}":{{"activeIdentityId":"bee-wallet","identities":{{{identities}}},"feeds":{{{}}}}}}}}}"#,
            feeds.join(",")
        )
    }

    fn many_identities(
        key_len: usize,
        n: usize,
        with_feed: usize,
        other_feeds: usize,
    ) -> FeedStore {
        let text = many_identities_text(key_len, n, with_feed, other_feeds, |_| {
            "bee-wallet".to_owned()
        });
        let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
        assert!(loaded.writes.is_empty());
        loaded.store
    }

    fn wallet_zero() -> JsValue {
        JsValue::Number(0.0)
    }

    /// The references past 1 MiB held are refused (deviation
    /// `identity-references-bound`), and the work holds no more than the
    /// bound on the way: Codex's shape (a 100,000-byte key, 5,000
    /// identities of wallet 0 each naming a feed, under 800 KB of store,
    /// which would repeat the key 5,000 times); 10,000 short ones (1 MB of
    /// JSON, but 8 MB held as a structured value); one identity whose feed
    /// names alone pass the bound.
    #[test]
    fn references_past_the_bound_are_refused() {
        let codex = many_identities(100_000, 5_000, 5_000, 0);
        assert!(codex.root.stringify().len() < 800_000);
        let short = many_identities(1, 10_000, 10_000, 0);
        let feeds: Vec<String> = (0..2_000)
            .map(|i| {
                format!(
                    r#""{}{i}":{{"identityId":"ethereum-wallet:0"}}"#,
                    "n".repeat(600)
                )
            })
            .collect();
        let text = format!(
            r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"k":{{"activeIdentityId":"ethereum-wallet:0","identities":{{"ethereum-wallet:0":{{"id":"ethereum-wallet:0","mode":"ethereum-wallet","walletIndex":0}}}},"feeds":{{{}}}}}}}}}"#,
            feeds.join(",")
        );
        let named = FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store;
        // Codex's edge: a first site whose key brings the work to exactly
        // the bound, and a second whose reference is one byte too many.
        let site = |key: &str| {
            format!(
                r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet"}},"ethereum-wallet:0":{{"id":"ethereum-wallet:0","mode":"ethereum-wallet","walletIndex":0}}}},"feeds":{{"f":{{"identityId":"ethereum-wallet:0"}}}}}}"#
            )
        };
        let text = format!(
            r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{},{}}}}}"#,
            site(&"k".repeat(1_047_548)),
            site("z")
        );
        let edge = FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store;
        let mut peaks = Vec::new();
        for store in [codex, short, named, edge] {
            let (answer, held) = store.references_held(&wallet_zero());
            assert_eq!(answer, Err(Thrown::error(REFERENCES_TOO_LARGE)));
            // Refused at the bound, or before a reference past it is
            // made; the refusal's text made only once the work is freed.
            assert!(held.peak <= MAX_REFERENCES_HELD, "{held:?}");
            assert_eq!(
                held.now,
                fc_json::allocation(REFERENCES_TOO_LARGE.len()),
                "{held:?}"
            );
            peaks.push(held.peak);
        }
        assert_eq!(peaks[3], MAX_REFERENCES_HELD, "the edge reaches the bound");
    }

    /// What the answer holds is what was counted: once made, the count is
    /// exactly the answer's own held size (everything else let go of), and
    /// it never passed the bound on the way. No slack: every allocation is
    /// charged from its real capacity before it is made, and the sort's
    /// run stack at its bound.
    #[test]
    fn references_hold_what_they_count() {
        for store in [
            many_identities(100_000, 7, 7, 0),
            many_identities(1, 1_000, 1_000, 0),
            many_identities(10, 3_000, 400, 1_000),
        ] {
            let (answer, held) = store.references_held(&wallet_zero());
            let answer = answer.unwrap();
            assert_eq!(held.now, answer.held(), "{held:?}");
            assert!(held.peak <= MAX_REFERENCES_HELD, "{held:?}");
        }
        let store = many_identities(1, 1_000, 1_000, 0);
        let (answer, _) = store.references_held(&wallet_zero());
        let answer = answer.unwrap();
        assert_eq!(items(&answer).len(), 1_000);
        assert_eq!(
            items(&answer)[0].stringify().as_deref(),
            Some(
                r#"{"origin":"k","identityId":"ethereum-wallet:0","active":false,"feedNames":["f0"],"feedCount":1}"#
            )
        );
    }

    /// One identity on the account, and 100,000 feeds naming ids no
    /// identity has: none of them is indexed or kept, so the work holds a
    /// few hundred bytes.
    #[test]
    fn unrelated_feeds_take_nothing() {
        let text = many_identities_text(1, 1, 1, 100_000, |i| format!("u{i}"));
        let store = FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store;
        let (answer, held) = store.references_held(&wallet_zero());
        assert_eq!(items(&answer.unwrap()).len(), 1);
        assert!(held.peak < 4096, "{held:?}");
    }

    /// A long feed map loads, and the references are answered, in work
    /// linear in the store: 200,000 feeds and 10,000 identities on the
    /// account, loaded and read on a thread that must finish within 60 s.
    /// Building the sanitized feed map one key at a time (a lookup each),
    /// or scanning every feed for each identity (2 x 10^9 comparisons),
    /// doesn't.
    #[test]
    fn a_long_feed_map_loads_and_answers_in_one_pass() {
        let text = many_identities_text(1, 10_000, 100, 200_000, |_| "bee-wallet".to_owned());
        assert!(text.len() < MAX_FILE_BYTES);
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
            let _ = done.send(loaded.store.references_held(&wallet_zero()));
        });
        let (references, held) = answer
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("loaded and answered within 60 s");
        // The identities without a feed are neither active nor named.
        assert_eq!(items(&references.unwrap()).len(), 100);
        assert!(held.peak <= MAX_REFERENCES_HELD, "{held:?}");
    }

    /// A pretty store of exactly `MAX_FILE_BYTES`, `https://a.example`
    /// holding its feed grant (`true`) and a feed padded to the bound.
    fn store_at_the_bound() -> FeedStore {
        let store_of = |filler: usize| {
            let text = format!(
                r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"https://a.example":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{"big":{{"topic":"{}"}}}}}}}}}}"#,
                "x".repeat(filler)
            );
            FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store
        };
        let probe = store_of(0).text().unwrap().len();
        let store = store_of(MAX_FILE_BYTES - probe);
        assert_eq!(store.text().unwrap().len(), MAX_FILE_BYTES);
        store
    }

    /// A feed grant's revoke is never refused for size: at the bound, its
    /// `false` takes the byte past it that was kept for it, and the file
    /// it writes loads again. Any other change still keeps the bound.
    #[test]
    fn a_revoke_at_the_bound_is_never_refused() {
        let mut store = store_at_the_bound();
        let site = key("https://a.example");
        let changed = store
            .revoke_feed_access(&site, Source::User)
            .expect("a revoke at the bound is written");
        let text = changed.write.unwrap();
        assert_eq!(text.len(), MAX_FILE_BYTES + 1);
        assert!(!store.has_feed_grant(&site));
        let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
        assert!(loaded.writes.is_empty(), "loaded, not kept aside");
        assert!(loaded.store == store);
        assert!(store.text().unwrap() == text);
        // Any other change keeps the bound: a new feed is refused.
        let more = FeedChange::SetFeed {
            key: site,
            name: key("more"),
            data: js(r#"{"topic":"t"}"#),
        };
        assert!(matches!(more.apply(&mut store, NOW), Err(StoreError::Full)));
    }

    /// `REVOKE_ROOM` covers every revoke of a store within the bound: the
    /// smallest granted entry the store keeps (its `feedGranted` the
    /// shortest truthy value, `1`, whose revoke takes 4 bytes more) leaves
    /// room for all of theirs. A file whose revokes wouldn't fit past it is
    /// kept aside.
    #[test]
    fn the_revoke_room_covers_every_store_within_the_bound() {
        let entry = r#"{"activeIdentityId":"x","identities":{"x":{"id":"x","mode":"bee-wallet"}},"feedGranted":1}"#;
        let store_of = |origins: String| {
            let text =
                format!(r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{origins}}}}}"#);
            FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store
        };
        let one = store_of(format!("\"\":{entry}"));
        let two = store_of(format!("\"\":{entry},\"a\":{entry}"));
        assert!(one.has_feed_grant(&key("")) && two.has_feed_grant(&key("a")));
        assert_eq!(revoke_room(&one.root), 4);
        // Each entry past the first, its one-byte key left out.
        let per_entry = two.text().unwrap().len() - one.text().unwrap().len() - 1;
        assert!(per_entry > 64, "{per_entry}");
        assert!(4 * (MAX_FILE_BYTES / per_entry + 1) <= REVOKE_ROOM);
        // Past `MAX_FILE_BYTES`, its `feedGranted` `1`: it loads while its
        // revoke's 4 bytes fit within `MAX_HELD_BYTES`, and is kept aside
        // past that.
        let padded = |room: usize| {
            let mut root = store_at_the_bound().root;
            let mut text = String::new();
            for pad in [0, 1] {
                if let Some(entry) = root
                    .get_mut("origins")
                    .and_then(|origins| origins.get_mut("https://a.example"))
                {
                    entry.set("feedGranted", JsValue::Number(1.0));
                    let fill = if pad == 0 {
                        0
                    } else {
                        MAX_HELD_BYTES - room - text.len()
                    };
                    entry.set("pad", JsValue::string("y".repeat(fill)));
                }
                text = root.stringify_pretty();
            }
            assert_eq!(text.len(), MAX_HELD_BYTES - room);
            FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store
        };
        assert!(padded(4).has_feed_grant(&key("https://a.example")));
        assert!(padded(3) == FeedStore::empty(), "its revoke wouldn't fit");
        // A falsy value's revoke takes room too: `0`'s `false` is 4 bytes
        // more.
        let mut root = store_at_the_bound().root;
        let mut text = String::new();
        for pad in [0, 1] {
            if let Some(entry) = root
                .get_mut("origins")
                .and_then(|origins| origins.get_mut("https://a.example"))
            {
                entry.set("feedGranted", JsValue::Number(0.0));
                let fill = if pad == 0 {
                    0
                } else {
                    MAX_HELD_BYTES - 3 - text.len()
                };
                entry.set("pad", JsValue::string("y".repeat(fill)));
            }
            text = root.stringify_pretty();
        }
        let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
        assert!(
            loaded.store == FeedStore::empty(),
            "its revoke wouldn't fit"
        );
    }

    /// Codex's finding 6, a store the core holds: at the bound, sites with
    /// `feedGranted` `0`, none, and `true`. Each revoke is made, and the
    /// file each writes loads again: the room a revoke takes was kept for
    /// it, for a falsy or missing value too.
    #[test]
    fn each_revoke_of_a_held_store_is_made_and_loads_again() {
        let mut store = store_at_the_bound();
        let mut root = store.root.clone();
        let entry = r#"{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}},"grantedAt":1,"feeds":{}}"#;
        let origins = root.get_mut("origins").unwrap();
        let mut zero = js(entry);
        zero.set("feedGranted", JsValue::Number(0.0));
        origins.set("https://zero.example", zero);
        origins.set("https://none.example", js(entry));
        store = FeedStore::load(Some(root.stringify().as_bytes()), NOW, |_| false).store;
        assert!(store.text().unwrap().len() > MAX_FILE_BYTES);
        for site in [
            "https://zero.example",
            "https://none.example",
            "https://a.example",
        ] {
            let changed = store
                .revoke_feed_access(&key(site), Source::User)
                .unwrap_or_else(|e| panic!("{site}: {e:?}"));
            let text = changed.write.unwrap();
            assert!(text.len() <= MAX_HELD_BYTES, "{site}");
            let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
            assert!(loaded.writes.is_empty(), "{site}: loaded, not kept aside");
            assert!(loaded.store == store, "{site}");
        }
    }

    /// Codex's finding 6, a hand-made store in a shorter form than the
    /// core's: a compact file within the bound, whose text in the core's
    /// form is a byte short of `MAX_HELD_BYTES` with two grants on. Its
    /// revokes can't all fit, so a revoke of a grant that is on is refused
    /// rather than write a file the next start would set aside, and one of
    /// a grant that isn't makes nothing.
    #[test]
    fn a_compact_store_takes_no_revoke_whose_file_wont_load() {
        use std::fmt::Write as _;
        let entry = |key: &str, granted: bool, feeds: &str| {
            format!(
                r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}}}},"feedGranted":{granted},"grantedAt":1,"feeds":{{{feeds}}}}}"#
            )
        };
        let text_of = |pad: usize| {
            let mut feeds = String::new();
            for i in 0..250_000 {
                let comma = if i == 0 { "" } else { "," };
                write!(feeds, r#"{comma}"f{i}":{{"t":1}}"#).unwrap();
            }
            write!(feeds, r#","pad":{{"t":"{}"}}"#, "x".repeat(pad)).unwrap();
            format!(
                r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{},{},{}}}}}"#,
                entry("https://a.example", true, &feeds),
                entry("https://b.example", true, ""),
                entry("https://c.example", false, ""),
            )
        };
        let load = |text: &str| FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store;
        let probe = load(&text_of(0)).text().unwrap().len();
        let text = text_of(MAX_HELD_BYTES - 1 - probe);
        assert!(text.len() <= MAX_FILE_BYTES, "compact within the bound");
        let mut store = load(&text);
        assert_eq!(store.text().unwrap().len(), MAX_HELD_BYTES - 1);
        let before = store.clone();
        assert!(matches!(
            store.revoke_feed_access(&key("https://a.example"), Source::User),
            Err(StoreError::Full)
        ));
        assert!(store == before, "nothing made");
        let off = store
            .revoke_feed_access(&key("https://c.example"), Source::User)
            .unwrap();
        assert!(off.write.is_none(), "nothing to revoke, nothing written");
        assert!(store == before);
    }

    #[test]
    fn a_file_past_the_bound_is_kept_aside() {
        let mut bytes = b"{}".to_vec();
        bytes.resize(MAX_HELD_BYTES + 1, b' ');
        let loaded = FeedStore::load(Some(&bytes), NOW, |_| false);
        assert_eq!(loaded.store, FeedStore::empty());
        assert_eq!(
            loaded.writes,
            [LoadWrite::Backup {
                name: "swarm-feeds.corrupt.json".to_owned()
            }]
        );
    }

    #[test]
    fn options_read_as_javascript_reads_them() {
        let mut store = FeedStore::empty();
        let err = store
            .create_app_scoped_identity(&key("k"), &JsValue::Null, Source::User, NOW)
            .unwrap_err();
        assert_eq!(
            err,
            StoreError::Thrown(Thrown::type_error(
                "Cannot read properties of null (reading 'label')"
            ))
        );
        let err = store
            .create_app_scoped_identity(&key("k"), &js("{\"label\":5}"), Source::User, NOW)
            .unwrap_err();
        assert_eq!(
            err,
            StoreError::Thrown(Thrown::error("Publisher identity label must be a string"))
        );
        // A lone surrogate counts as U+FFFD's three bytes.
        let label = format!("{{\"label\":\"{}\"}}", "\\ud800".repeat(27));
        assert!(
            store
                .create_app_scoped_identity(&key("k"), &js(&label), Source::User, NOW)
                .is_err()
        );
        let label = format!("{{\"label\":\"{}\"}}", "\\ud800".repeat(26));
        assert!(
            store
                .create_app_scoped_identity(&key("k"), &js(&label), Source::User, NOW)
                .is_ok()
        );
    }

    /// About 100,000 feeds for one site, and as many sites, within the
    /// file's bound: the load (`validateV2Store`'s sanitizer, its rebuild
    /// of `origins`, a v1 migration), `getOriginEntry` (every feed write's
    /// identity lookup), `getAllFeeds` and a feed write each take linear
    /// time. Copying a map by setting each key in turn searched the keys
    /// before it: minutes at this size, where each step here takes well
    /// under a second in a release build and a few in a debug one.
    #[test]
    fn a_hundred_thousand_feeds_take_linear_time() {
        use std::fmt::Write as _;
        use std::time::{Duration, Instant};

        const N: usize = 100_000;
        // Generous for a debug build on a shared host; the quadratic copies
        // took minutes.
        let bound = Duration::from_secs(if cfg!(debug_assertions) { 30 } else { 5 });
        let timed = |what: &str, started: Instant| {
            let took = started.elapsed();
            assert!(took < bound, "{what} took {took:?}");
        };
        let site = key("https://a.example");
        let mut text = String::from(
            r#"{"version":2,"nextPublisherKeyIndex":0,"origins":{"https://a.example":{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}},"feedGranted":true,"grantedAt":1,"feeds":{"#,
        );
        for i in 0..N {
            let comma = if i == 0 { "" } else { "," };
            write!(text, r#"{comma}"f{i}":{{"topic":"t"}}"#).unwrap();
        }
        text.push_str("}}}}");
        assert!(text.len() < MAX_FILE_BYTES);
        let started = Instant::now();
        let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
        timed("the load", started);
        assert!(loaded.writes.is_empty());
        let mut store = loaded.store;

        let started = Instant::now();
        let entry = store.origin_entry(&site).unwrap();
        timed("getOriginEntry", started);
        assert_eq!(key_count(entry.get("feeds").unwrap()), N);
        let started = Instant::now();
        assert!(store.active_origin_identity(&site).is_some());
        timed("the active identity", started);
        let started = Instant::now();
        let feeds = store.all_feeds(&site);
        timed("getAllFeeds", started);
        assert_eq!(key_count(&feeds), N);
        assert_eq!(
            props(&feeds).last().map(|(name, _)| name.as_str()),
            Some("f99999")
        );

        // A feed write: the store's copy, the change and its text.
        let started = Instant::now();
        let change = FeedChange::UpdateFeedReference {
            key: site.clone(),
            name: key("f5"),
            reference: js("\"ab\""),
        };
        let changed = change.apply(&mut store, NOW).unwrap();
        timed("a feed write", started);
        assert!(changed.write.is_some_and(|t| t.len() <= MAX_FILE_BYTES));

        // As many sites, one of them invalid: the sanitizer drops it and
        // rebuilds `origins`.
        let mut text = String::from(r#"{"version":2,"nextPublisherKeyIndex":0,"origins":{"bad":1"#);
        for i in 0..N {
            write!(
                text,
                r#","s{i}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet"}}}}}}"#
            )
            .unwrap();
        }
        text.push_str("}}");
        assert!(text.len() < MAX_FILE_BYTES);
        let started = Instant::now();
        let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
        timed("a load that drops a site", started);
        assert_eq!(key_count(loaded.store.origins()), N);

        // A v1 file of as many feeds, migrated.
        let mut text = String::from(
            r#"{"version":1,"origins":{"https://a.example":{"identityMode":"bee-wallet","feeds":{"#,
        );
        for i in 0..N {
            let comma = if i == 0 { "" } else { "," };
            write!(text, r#"{comma}"f{i}":{{}}"#).unwrap();
        }
        text.push_str("}}}}");
        let started = Instant::now();
        let loaded = FeedStore::load(Some(text.as_bytes()), NOW, |_| false);
        timed("a v1 migration", started);
        assert_eq!(key_count(&loaded.store.all_feeds(&site)), N);
    }
}
