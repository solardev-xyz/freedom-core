//! SW-1's hold on the feed store (design 0015, "SW-1 in the core"): the
//! swarm thread's one copy of `swarm-feeds.json`, through which every
//! change goes, whoever asks for it (a method machine's
//! [`super::StoreWrite::Feeds`], the chrome's `swarm.identities`, a
//! permission manifest's projection).
//!
//! **The hold.** A raw SOC's machine runs SW-1 again, with the feed-grant
//! check, in the step that hands the signature to the vault, and asks for
//! the signature with [`super::SignSoc::hold`] naming the site's key. From
//! that ask until the vault answers, or the request ends (its cancel or
//! deadline), the thread holds the key here ([`Keeper::hold`],
//! [`Keeper::release`]). While a hold stands, the keeper defers exactly the
//! changes that could make the signed identity shared:
//! - another site's identity taking the held publisher index: a set with an
//!   explicit index ([`FeedChange::SetOriginEntry`], which the store's API
//!   keeps for parity and no method calls today);
//! - a change of the site's active identity: an activate, a set of the
//!   site's own entry, or a create or ensure that activates.
//!
//! A revoke of the site's feed grant is never deferred: it changes no
//! identity or index, so SW-1's answer about sharing still holds, and the
//! upload's guard, which reads the grant again, refuses the SOC the hold
//! covers, as it refuses one signed just before a revoke. Every other
//! change goes on. Deferred changes apply once no hold blocks them, each
//! site's in their order; one whose write fails fails for its own caller,
//! and the store stays as it was. A site has at most one deferred change
//! of a user's: its next is refused while one waits ([`Keeper::waits`],
//! design 0015, D17), so none is reordered.
//!
//! **Allocation never repeats an index** (deviation `index-allocation`,
//! [`super::super::stores::feeds`]): a new publisher index is past every
//! stored one, so an allocation can't hand out a held index and is never
//! deferred.
//!
//! **Writes are durable before memory changes** (0013): a change is made on
//! a copy, the copy's text written with the caller's durable write, and the
//! copy kept only once the write succeeded. The write is synchronous on the
//! swarm thread (0001's `fsx::replace`), so no machine step ever sees a
//! change that isn't on disk, and none lands between a re-check and its
//! hold. Two exceptions: a narrowing made sure of ([`Keeper::apply_through`])
//! stands in memory even when its write fails, the file behind until a
//! write succeeds; and a write whose directory flush failed is in place but
//! may not survive power loss, so it is written again until one is durable
//! ([`Keeper::durable`]).

use std::collections::VecDeque;

use fc_json::{JsString, JsValue};

use crate::stores::StoreError;
use crate::stores::feeds::{APP_SCOPED, FeedChange, FeedStore};
use crate::stores::manifests::Projection;

/// What a caller reads for a change past the feed store's bound (design
/// 0015, Budgets: `store_full`); a page reads it as -32603.
pub const STORE_FULL_MESSAGE: &str = "Swarm feed store is full";

/// A hold's handle, the swarm thread's (one per signature it waits for).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HoldId(pub u64);

/// A change's caller, the swarm thread's handle for whom to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticket(pub u64);

/// A change made.
#[derive(Debug, Clone, PartialEq)]
pub struct ChangeAnswer {
    /// The store operation's answer.
    pub value: JsValue,
    /// What a permission manifest lets go of (`notifyManifestMutation`).
    pub detach: Option<Projection>,
}

/// Why a change wasn't made. Either way the store is as it was.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChangeError {
    /// The store refused it.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Its durable write failed, with the write's text.
    #[error("the feed store's write failed: {0}")]
    Write(JsString),
    /// The store isn't known to be what its file holds (a load that left
    /// the file in place): a change other than a revoke would write the
    /// whole store over a file holding more (design 0015, D17).
    #[error("{FEEDS_UNKNOWN}")]
    Unknown,
}

/// What a feed-store change answers while the store isn't known to be the
/// file's ([`ChangeError::Unknown`]).
pub const FEEDS_UNKNOWN: &str = "The Swarm feed store can't be read yet; try again";

impl ChangeError {
    /// The text a caller reads: the reference's own refusal,
    /// [`STORE_FULL_MESSAGE`] past the store's bound (design 0015, Budgets:
    /// `store_full`), or the write's.
    pub fn message(&self) -> JsString {
        match self {
            ChangeError::Store(StoreError::Thrown(thrown)) => {
                JsString::from(thrown.message.as_str())
            }
            ChangeError::Store(StoreError::Full) => JsString::from(STORE_FULL_MESSAGE),
            ChangeError::Write(text) => text.clone(),
            ChangeError::Unknown => JsString::from(FEEDS_UNKNOWN),
        }
    }
}

/// What became of a change handed to [`Keeper::change`].
#[derive(Debug, Clone, PartialEq)]
pub enum Ran {
    /// Made, or refused, now.
    Applied(Result<ChangeAnswer, ChangeError>),
    /// Waiting for a hold to end: its answer comes from [`Keeper::release`].
    Deferred,
}

/// A held key: the site, and the app-scoped index its active identity had
/// when the hold began.
#[derive(Debug, Clone, PartialEq)]
struct Hold {
    id: HoldId,
    key: JsString,
    index: Option<JsValue>,
}

/// The feed store and SW-1's holds.
#[derive(Debug, Clone, PartialEq)]
pub struct Keeper {
    store: FeedStore,
    holds: Vec<Hold>,
    deferred: VecDeque<(Ticket, FeedChange)>,
    /// The file is behind memory: a narrowing made sure of whose write
    /// failed stands in memory alone ([`Keeper::apply_through`]), until a
    /// write succeeds.
    behind: bool,
    /// The file's last write was flushed (or none was made).
    durable: bool,
    /// The store is known to be what the file holds: it loaded, or there
    /// was none, or the keeper has written it durably since.
    known: bool,
    /// How many times the file has been written: a change of it may have
    /// made room for a revoke the store refused before.
    generation: u64,
    /// The store held now, by a number no other store any keeper held
    /// has had ([`Keeper::version`]).
    version: u64,
}

/// The versions keepers give their stores, each once.
static VERSIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn next_version() -> u64 {
    VERSIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

impl Keeper {
    pub fn new(store: FeedStore) -> Keeper {
        Keeper::with_evidence(store, true)
    }

    /// The store as it loaded; `known`: it is what the file holds (it
    /// parsed, or there was none), not a load that left the file where it
    /// is (a read whose rename aside failed, a migration whose write
    /// failed).
    pub fn with_evidence(store: FeedStore, known: bool) -> Keeper {
        Keeper {
            store,
            holds: Vec::new(),
            deferred: VecDeque::new(),
            behind: false,
            durable: true,
            known,
            generation: 0,
            version: next_version(),
        }
    }

    /// The store's version: a number that changes whenever the store does
    /// (a change made, a narrowing that stands, a read again), and that no
    /// other store, of this keeper or another, has had. What the swarm
    /// thread publishes of the store for the event loop (the sites'
    /// signers, design 0015's "The feed rule's signer") is made again only
    /// once it changes.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// How many times the file has been written ([`Keeper::generation`]).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The store read again from the file, now known to be what it holds,
    /// in place of one that wasn't (a load that left the file in place):
    /// its holds and deferred changes kept. Nothing while the store is
    /// known already.
    pub fn reloaded(&mut self, store: FeedStore, durable: bool) {
        if self.known {
            return;
        }
        let withheld = self.store.withheld().clone();
        self.store = store;
        self.version = next_version();
        self.store.withhold(withheld);
        self.known = true;
        self.behind = false;
        self.durable = durable;
        self.generation += 1;
    }

    /// The file holds the store, but a power loss could take it back (a
    /// load's migration whose directory flush failed): written again, and
    /// flushed, before anything counts on it ([`Keeper::settle`]).
    pub fn unflushed(&mut self) {
        self.durable = false;
    }

    /// Whether the store is what the file holds ([`Keeper::with_evidence`]):
    /// only then does a grant it reads off say the file holds it off.
    pub fn known(&self) -> bool {
        self.known
    }

    /// Whether the file's last write was flushed: until one is, it may not
    /// survive power loss.
    pub fn durable(&self) -> bool {
        self.durable
    }

    /// The sites whose feed access is withheld from now on
    /// ([`FeedStore::withhold`]).
    pub fn withhold(&mut self, withheld: crate::stores::feeds::Withheld) {
        self.store.withhold(withheld);
    }

    /// The sites a deferred change waits for, each once.
    pub fn waiting_sites(&self) -> Vec<String> {
        let mut sites: Vec<String> = self
            .deferred
            .iter()
            .filter_map(|(_, change)| change.key())
            .map(|key| key.as_str().to_owned())
            .collect();
        sites.sort();
        sites.dedup();
        sites
    }

    /// A write's outcome taken in: the file holds memory's store, flushed
    /// or not.
    fn written(&mut self, durable: bool) {
        self.behind = false;
        self.durable = durable;
        self.known |= durable;
        self.generation += 1;
    }

    /// The store as it stands: what every request reads.
    pub fn store(&self) -> &FeedStore {
        &self.store
    }

    /// Holds standing.
    pub fn holds(&self) -> usize {
        self.holds.len()
    }

    /// Changes waiting for a hold to end.
    pub fn deferred(&self) -> usize {
        self.deferred.len()
    }

    /// Whether a standing hold defers `change`.
    pub fn defers(&self, change: &FeedChange) -> bool {
        self.holds
            .iter()
            .any(|hold| blocks(hold, change, &self.store))
    }

    /// Whether a change for site `key` waits for a hold: the site is
    /// unsettled, and takes no other change of a user's until it is made
    /// (design 0015, D17).
    pub fn waits(&self, key: &JsString) -> bool {
        self.deferred
            .iter()
            .any(|(_, change)| change.key() == Some(key))
    }

    /// Makes `change` now unless a hold would defer it (`None`): a change
    /// no caller waits for, as a manifest's projections are.
    pub fn apply_now(
        &mut self,
        change: &FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<bool, JsString>,
    ) -> Option<Result<ChangeAnswer, ChangeError>> {
        if self.defers(change) {
            return None;
        }
        Some(self.apply(change, now_ms, write))
    }

    /// Makes `change` now, or defers it while a hold could see it. `write`
    /// is the durable write of the store's text.
    pub fn change(
        &mut self,
        ticket: Ticket,
        change: FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<bool, JsString>,
    ) -> Ran {
        if self.defers(&change) {
            self.deferred.push_back((ticket, change));
            return Ran::Deferred;
        }
        Ran::Applied(self.apply(&change, now_ms, write))
    }

    /// Whether a deferred change is a user's ([`FeedChange::users`]).
    pub fn defers_users(&self) -> bool {
        self.deferred.iter().any(|(_, change)| change.users())
    }

    /// The tickets of the deferred users' changes, in their order.
    pub fn deferred_users(&self) -> Vec<Ticket> {
        self.deferred
            .iter()
            .filter(|(_, change)| change.users())
            .map(|(ticket, _)| *ticket)
            .collect()
    }

    /// Every deferred user's change, taken back, its caller's ticket kept:
    /// one a hold's end would make while a store it needs can't be read
    /// (design 0015), whether or not its caller is still there.
    pub fn take_deferred_users(&mut self) -> Vec<Ticket> {
        let mut taken = Vec::new();
        self.deferred.retain(|(ticket, change)| {
            let users = change.users();
            if users {
                taken.push(*ticket);
            }
            !users
        });
        taken
    }

    /// Hold `id` ends, nothing deferred made yet ([`Keeper::release`] makes
    /// what no other hold blocks): what comes before that sees the hold
    /// gone.
    pub fn end_hold(&mut self, id: HoldId) {
        self.holds.retain(|hold| hold.id != id);
    }

    /// The deferred change under `ticket`, taken back: its wait for a hold
    /// has run out (design 0015, "SW-1 in the core"), and nothing of it is
    /// made. `None` once it has applied.
    pub fn take_deferred(&mut self, ticket: Ticket) -> Option<FeedChange> {
        let at = self.deferred.iter().position(|(t, _)| *t == ticket)?;
        self.deferred.remove(at).map(|(_, change)| change)
    }

    /// `change`, a narrowing (a revoke of the feed grant), made sure of
    /// (design 0015, D17): unlike any other change, one whose write fails
    /// stands in memory all the same, so nothing reads the grant it took
    /// away, and the file is behind until a write succeeds
    /// ([`Keeper::settle`]); the write's error is answered.
    pub fn apply_through(
        &mut self,
        change: &FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<bool, JsString>,
    ) -> Result<ChangeAnswer, ChangeError> {
        let mut next = self.store.clone();
        let changed = change.apply(&mut next, now_ms)?;
        let written = match &changed.write {
            Some(text) => write(text).map(Some).map_err(ChangeError::Write),
            None => Ok(None),
        };
        self.store = next;
        self.version = next_version();
        match written {
            Ok(durable) => {
                if let Some(durable) = durable {
                    self.written(durable);
                }
                Ok(ChangeAnswer {
                    value: changed.value,
                    detach: changed.detach,
                })
            }
            Err(error) => {
                self.behind = true;
                Err(error)
            }
        }
    }

    /// `changes`, narrowings (revokes of feed grants) made sure of together
    /// (design 0015, D17): each made on one copy, the copy written once,
    /// and kept even if the write fails, as [`Keeper::apply_through`]'s.
    /// The changes the store refuses (its bound, its own refusal) are left
    /// out, and returned.
    pub fn apply_all_through(
        &mut self,
        changes: &[FeedChange],
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<bool, JsString>,
    ) -> Vec<FeedChange> {
        let mut next = self.store.clone();
        let mut refused = Vec::new();
        let mut text = None;
        // Revokes alone go in one change of one copy; where that copy can't
        // take them all, each is made in turn, and those refused left out.
        let keys: Option<Vec<JsString>> = changes
            .iter()
            .map(|change| match change {
                FeedChange::RevokeFeedAccess { key, .. } => Some(key.clone()),
                _ => None,
            })
            .collect();
        match keys.map(|keys| next.revoke_all(&keys)) {
            Some(Ok(written)) => text = written,
            _ => {
                for change in changes {
                    match change.apply(&mut next, now_ms) {
                        Ok(changed) => text = changed.write.or(text),
                        Err(_) => refused.push(change.clone()),
                    }
                }
            }
        }
        self.store = next;
        self.version = next_version();
        if let Some(text) = text {
            match write(&text) {
                Ok(durable) => self.written(durable),
                Err(_) => self.behind = true,
            }
        }
        refused
    }

    /// The file written as memory holds it, where a narrowing's failed
    /// write left it behind, or a write's flush failed; nothing while it is
    /// current and flushed. A write in place whose flush fails again is no
    /// error: the file holds memory's store.
    pub fn settle(
        &mut self,
        write: &mut impl FnMut(&str) -> Result<bool, JsString>,
    ) -> Result<(), ChangeError> {
        if !self.behind && self.durable {
            return Ok(());
        }
        let text = self.store.text().map_err(ChangeError::Store)?;
        let durable = write(&text).map_err(ChangeError::Write)?;
        self.written(durable);
        Ok(())
    }

    /// Whether the file is behind memory ([`Keeper::apply_through`]).
    pub fn behind(&self) -> bool {
        self.behind
    }

    /// Whether a write is owed: the file behind memory, or not flushed.
    pub fn unsettled(&self) -> bool {
        self.behind || !self.durable
    }

    /// Starts a hold on `key`, for the signature the thread now waits for.
    pub fn hold(&mut self, id: HoldId, key: JsString) {
        let index = self
            .store
            .active_origin_identity(&key)
            .filter(|identity| crate::stores::is_str(identity.get("mode"), APP_SCOPED))
            .and_then(|identity| match identity.get("publisherKeyIndex") {
                Some(index @ JsValue::Number(_)) => Some(index.clone()),
                _ => None,
            });
        self.holds.push(Hold { id, key, index });
    }

    /// Ends hold `id` (the vault answered, or the request ended), then makes
    /// the deferred changes no hold blocks any more, each site's in their
    /// order: one a hold still blocks keeps its place, with its site's after
    /// it, and another site's changes go on past it. Answers each change
    /// made, for its caller.
    pub fn release(
        &mut self,
        id: HoldId,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<bool, JsString>,
    ) -> Vec<(Ticket, Result<ChangeAnswer, ChangeError>)> {
        self.holds.retain(|hold| hold.id != id);
        let mut answers = Vec::new();
        let mut kept = VecDeque::new();
        let mut waiting: Vec<JsString> = Vec::new();
        while let Some((ticket, change)) = self.deferred.pop_front() {
            let behind = change.key().is_some_and(|key| waiting.contains(key));
            if behind || self.defers(&change) {
                if let Some(key) = change.key() {
                    waiting.push(key.clone());
                }
                kept.push_back((ticket, change));
                continue;
            }
            answers.push((ticket, self.apply(&change, now_ms, write)));
        }
        self.deferred = kept;
        answers
    }

    /// The change on a copy, written, then kept.
    fn apply(
        &mut self,
        change: &FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<bool, JsString>,
    ) -> Result<ChangeAnswer, ChangeError> {
        // Not over a file it isn't known to hold: a revoke only (which
        // finds nothing it doesn't hold, and is owed by its caller).
        if !self.known && !matches!(change, FeedChange::RevokeFeedAccess { .. }) {
            return Err(ChangeError::Unknown);
        }
        let mut next = self.store.clone();
        let changed = change.apply(&mut next, now_ms)?;
        if let Some(text) = &changed.write {
            let durable = write(text).map_err(ChangeError::Write)?;
            // The whole store written: whatever was behind is on disk.
            self.written(durable);
        }
        self.store = next;
        self.version = next_version();
        Ok(ChangeAnswer {
            value: changed.value,
            detach: changed.detach,
        })
    }
}

/// Whether `hold` defers `change`: the identity changes that could make
/// the signed identity shared, and nothing else.
fn blocks(hold: &Hold, change: &FeedChange, store: &FeedStore) -> bool {
    let own = |key: &JsString| *key == hold.key;
    // `options.activate`, as the store reads it.
    let activate = |options: &JsValue| options.get("activate").cloned();
    match change {
        // The site's own entry set: its active identity is replaced.
        FeedChange::SetOriginEntry { key, .. } if own(key) => true,
        // Another site's identity at the held index: a set with an
        // explicit, app-scoped index equal to it.
        FeedChange::SetOriginEntry { data, .. } => hold.index.as_ref().is_some_and(|held| {
            crate::stores::is_str(data.get("identityMode"), APP_SCOPED)
                && data
                    .get("publisherKeyIndex")
                    .is_some_and(|index| crate::stores::strict_equals(index, held))
        }),
        FeedChange::ActivateIdentity { key, .. } => own(key),
        // A create activates unless `activate` is false and the site has an
        // active identity (a held site always has one).
        FeedChange::CreateAppScopedIdentity { key, options, .. }
        | FeedChange::CreateAppScopedIdentityAt { key, options, .. } => {
            own(key)
                && (activate(options) != Some(JsValue::Bool(false))
                    || !store.has_identity_mode(key))
        }
        // An ensure activates only with `activate: true`, or for a site
        // without an active identity.
        FeedChange::EnsureAntWalletIdentity { key, options, .. } => {
            own(key)
                && (activate(options) == Some(JsValue::Bool(true)) || !store.has_identity_mode(key))
        }
        // A revoke narrows the grant the re-check read: the upload's guard
        // refuses the SOC (module docs).
        FeedChange::RevokeFeedAccess { .. }
        | FeedChange::AllocatePublisherKeyIndex
        | FeedChange::GrantFeedAccess { .. }
        | FeedChange::SetFeed { .. }
        | FeedChange::UpdateFeedReference { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::stores::feeds::Source;

    const NOW: u64 = 1_767_225_600_123;

    fn store(text: &str) -> FeedStore {
        FeedStore::load(Some(text.as_bytes()), NOW, |_| false).store
    }

    fn key(s: &str) -> JsString {
        JsString::from(s)
    }

    /// Site `a` at app-scoped index 0, with its feed grant; the counter at
    /// 0, behind the held index (F-8).
    fn held_world() -> Keeper {
        Keeper::new(store(
            r#"{"version":2,"nextPublisherKeyIndex":0,"origins":{"a":{"activeIdentityId":"app-scoped:0","identities":{"app-scoped:0":{"id":"app-scoped:0","mode":"app-scoped","publisherKeyIndex":0},"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}},"feedGranted":true,"grantedAt":1,"feeds":{}},"b":{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}},"feedGranted":true,"grantedAt":1,"feeds":{}}}}"#,
        ))
    }

    fn ok(_: &str) -> Result<bool, JsString> {
        Ok(true)
    }

    fn js(text: &str) -> JsValue {
        fc_json::parse(text).unwrap()
    }

    #[test]
    fn a_hold_defers_only_the_listed_changes() {
        let mut k = held_world();
        k.hold(HoldId(1), key("a"));
        let a = key("a");
        let b = key("b");
        let deferred = [
            FeedChange::SetOriginEntry {
                key: b.clone(),
                data: js(r#"{"identityMode":"app-scoped","publisherKeyIndex":0}"#),
            },
            FeedChange::SetOriginEntry {
                key: a.clone(),
                data: js(r#"{"identityMode":"bee-wallet"}"#),
            },
            FeedChange::ActivateIdentity {
                key: a.clone(),
                identity_id: js(r#""bee-wallet""#),
                source: Source::User,
            },
            FeedChange::CreateAppScopedIdentity {
                key: a.clone(),
                options: JsValue::Undefined,
                source: Source::User,
            },
            FeedChange::EnsureAntWalletIdentity {
                key: a.clone(),
                options: js(r#"{"activate":true}"#),
                source: Source::User,
            },
        ];
        for change in &deferred {
            assert!(k.defers(change), "{change:?}");
        }
        let goes_on = [
            // Another index, or an allocated one.
            FeedChange::SetOriginEntry {
                key: b.clone(),
                data: js(r#"{"identityMode":"app-scoped","publisherKeyIndex":1}"#),
            },
            FeedChange::SetOriginEntry {
                key: b.clone(),
                data: js(r#"{"identityMode":"app-scoped"}"#),
            },
            FeedChange::AllocatePublisherKeyIndex,
            FeedChange::CreateAppScopedIdentity {
                key: b.clone(),
                options: JsValue::Undefined,
                source: Source::User,
            },
            // Not activating, or another site's.
            FeedChange::CreateAppScopedIdentity {
                key: a.clone(),
                options: js(r#"{"activate":false}"#),
                source: Source::User,
            },
            FeedChange::EnsureAntWalletIdentity {
                key: a.clone(),
                options: JsValue::Undefined,
                source: Source::User,
            },
            FeedChange::ActivateIdentity {
                key: b.clone(),
                identity_id: js(r#""bee-wallet""#),
                source: Source::User,
            },
            FeedChange::RevokeFeedAccess {
                key: b.clone(),
                source: Source::User,
            },
            // The held site's revoke: the upload's guard refuses the SOC.
            FeedChange::RevokeFeedAccess {
                key: a.clone(),
                source: Source::User,
            },
            FeedChange::GrantFeedAccess {
                key: a.clone(),
                source: Source::User,
            },
            FeedChange::SetFeed {
                key: a.clone(),
                name: key("blog"),
                data: js(r#"{"topic":"t"}"#),
            },
        ];
        for change in &goes_on {
            assert!(!k.defers(change), "{change:?}");
        }
    }

    #[test]
    fn deferred_changes_apply_in_order_once_no_hold_blocks_them() {
        let mut k = held_world();
        k.hold(HoldId(1), key("a"));
        k.hold(HoldId(2), key("a"));
        let activate = FeedChange::ActivateIdentity {
            key: key("a"),
            identity_id: js(r#""bee-wallet""#),
            source: Source::User,
        };
        let take_index = FeedChange::SetOriginEntry {
            key: key("b"),
            data: js(r#"{"identityMode":"app-scoped","publisherKeyIndex":0}"#),
        };
        assert_eq!(k.change(Ticket(1), activate, NOW, &mut ok), Ran::Deferred);
        assert_eq!(k.change(Ticket(2), take_index, NOW, &mut ok), Ran::Deferred);
        assert!(k.waits(&key("a")) && k.waits(&key("b")));
        // Another change goes on meanwhile.
        let grant_b = FeedChange::GrantFeedAccess {
            key: key("b"),
            source: Source::User,
        };
        assert!(matches!(
            k.change(Ticket(3), grant_b, NOW, &mut ok),
            Ran::Applied(Ok(_))
        ));
        // One hold ends; the other still blocks both.
        assert!(k.release(HoldId(1), NOW, &mut ok).is_empty());
        let answers = k.release(HoldId(2), NOW, &mut ok);
        let tickets: Vec<Ticket> = answers.iter().map(|(t, _)| *t).collect();
        assert_eq!(tickets, [Ticket(1), Ticket(2)]);
        assert_eq!(
            k.store()
                .active_origin_identity(&key("a"))
                .and_then(|i| i.get("id").cloned()),
            Some(js(r#""bee-wallet""#))
        );
        assert_eq!((k.holds(), k.deferred()), (0, 0));
        assert!(!k.waits(&key("a")));
    }

    /// Codex's deferred revoke undoing a later grant: a revoke of a held
    /// site's feed grant isn't deferred (the upload's guard refuses the SOC
    /// the hold covers), so a grant after it is made after it, and the
    /// hold's end makes nothing more.
    #[test]
    fn a_revoke_goes_on_through_a_hold_and_a_later_grant_stands() {
        let mut k = held_world();
        k.hold(HoldId(1), key("a"));
        let revoke = FeedChange::RevokeFeedAccess {
            key: key("a"),
            source: Source::User,
        };
        assert!(matches!(
            k.change(Ticket(1), revoke, NOW, &mut ok),
            Ran::Applied(Ok(_))
        ));
        assert!(!k.store().has_feed_grant(&key("a")));
        let grant = FeedChange::GrantFeedAccess {
            key: key("a"),
            source: Source::User,
        };
        assert!(matches!(
            k.change(Ticket(2), grant, NOW, &mut ok),
            Ran::Applied(Ok(_))
        ));
        assert!(k.release(HoldId(1), NOW, &mut ok).is_empty());
        assert!(
            k.store().has_feed_grant(&key("a")),
            "the later grant stands"
        );
    }

    /// A hold's end makes each site's deferred changes no hold blocks any
    /// more, past another site's change a hold still blocks; a site's
    /// changes keep their order behind one still blocked.
    #[test]
    fn a_release_goes_past_another_sites_blocked_change() {
        let mut k = held_world();
        k.hold(HoldId(1), key("a"));
        k.hold(HoldId(2), key("b"));
        let activate = |site: &str| FeedChange::ActivateIdentity {
            key: key(site),
            identity_id: js(r#""bee-wallet""#),
            source: Source::User,
        };
        assert_eq!(
            k.change(Ticket(1), activate("a"), NOW, &mut ok),
            Ran::Deferred
        );
        assert_eq!(
            k.change(Ticket(2), activate("b"), NOW, &mut ok),
            Ran::Deferred
        );
        let answers = k.release(HoldId(2), NOW, &mut ok);
        let tickets: Vec<Ticket> = answers.iter().map(|(t, _)| *t).collect();
        assert_eq!(tickets, [Ticket(2)], "b's goes past a's, still held");
        assert!(k.waits(&key("a")) && !k.waits(&key("b")));
        let answers = k.release(HoldId(1), NOW, &mut ok);
        assert_eq!(answers.len(), 1);
        assert_eq!(k.deferred(), 0);
    }

    /// A narrowing made sure of stands in memory even when its write fails,
    /// so nothing reads the grant it took away; the file is behind until
    /// `settle` (or any later change) writes the store.
    #[test]
    fn a_narrowing_made_sure_of_stands_in_memory_and_settles() {
        let mut k = held_world();
        let mut fail = |_: &str| Err(JsString::from("disk full"));
        let revoke = FeedChange::RevokeFeedAccess {
            key: key("a"),
            source: Source::Manifest,
        };
        let Err(err) = k.apply_through(&revoke, NOW, &mut fail) else {
            panic!("a failed write")
        };
        assert_eq!(err.message(), "disk full");
        assert!(!k.store().has_feed_grant(&key("a")));
        assert!(k.behind());
        assert!(k.settle(&mut fail).is_err());
        assert!(k.behind());
        let mut written = Vec::new();
        k.settle(&mut |text: &str| {
            written.push(text.to_owned());
            Ok(true)
        })
        .unwrap();
        assert!(!k.behind());
        assert_eq!(written.len(), 1);
        assert!(
            written[0].contains(r#""feedGranted": false"#),
            "{}",
            written[0]
        );
        // Current: nothing to write.
        k.settle(&mut |_: &str| panic!("nothing to write")).unwrap();
    }

    #[test]
    fn a_failed_write_changes_nothing() {
        let mut k = held_world();
        let before = k.store().clone();
        let mut fail = |_: &str| Err(JsString::from("disk full"));
        let revoke = FeedChange::RevokeFeedAccess {
            key: key("a"),
            source: Source::User,
        };
        let Ran::Applied(Err(err)) = k.change(Ticket(1), revoke, NOW, &mut fail) else {
            panic!("a failed write")
        };
        assert_eq!(err.message(), "disk full");
        assert_eq!(*k.store(), before);
        // A refused change writes nothing.
        let mut wrote = false;
        let refused = FeedChange::ActivateIdentity {
            key: key("a"),
            identity_id: js(r#""nope""#),
            source: Source::User,
        };
        let Ran::Applied(Err(err)) = k.change(Ticket(2), refused, NOW, &mut |_: &str| {
            wrote = true;
            Ok(true)
        }) else {
            panic!("refused")
        };
        assert_eq!(err.message(), "Publisher identity not found: nope");
        assert!(!wrote);
        assert_eq!(*k.store(), before);
    }

    #[test]
    fn a_full_store_reads_as_full() {
        assert_eq!(
            ChangeError::Store(StoreError::Full).message(),
            "Swarm feed store is full"
        );
    }
}
