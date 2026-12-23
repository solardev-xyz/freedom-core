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
//! changes the design lists, those that could change the re-check's answer:
//! - another site's identity taking the held publisher index: a set with an
//!   explicit index ([`FeedChange::SetOriginEntry`], which the store's API
//!   keeps for parity and no method calls today);
//! - a change of the site's active identity: an activate, a set of the
//!   site's own entry, or a create or ensure that activates;
//! - a revoke of the site's feed grant.
//!
//! Every other change goes on, unless a change for its site already waits:
//! each site's changes are made in the order they came, whatever their
//! kind, so a feed grant that comes after a deferred revoke waits behind it
//! rather than be undone by it. Deferred changes apply in their order once
//! no hold blocks them; one whose write fails fails for its own caller, and
//! the store stays as it was. A narrowing made through a hold (its wait ran
//! out, or it makes a user's disconnect sure) is made at once, and made
//! again, for no caller, after any change for its site that waits ahead of
//! it, so that one doesn't undo it.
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
//! hold.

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

/// The ticket of a change no caller waits for: a manifest's change made at
/// once, or a narrowing made again after a change for its site that waited
/// ahead of it.
pub const NO_CALLER: Ticket = Ticket(u64::MAX);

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
}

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
    /// The file is behind memory: a narrowing made through a hold whose
    /// write failed stands in memory alone ([`Keeper::apply_through`]),
    /// until a write succeeds.
    behind: bool,
}

impl Keeper {
    pub fn new(store: FeedStore) -> Keeper {
        Keeper {
            store,
            holds: Vec::new(),
            deferred: VecDeque::new(),
            behind: false,
        }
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

    /// Whether `change` would wait: a standing hold defers it, or a change
    /// for its site already waits, which it may not pass.
    pub fn defers(&self, change: &FeedChange) -> bool {
        self.blocked(change) || change.key().is_some_and(|key| self.waiting(key))
    }

    /// Whether a standing hold blocks `change`.
    fn blocked(&self, change: &FeedChange) -> bool {
        self.holds
            .iter()
            .any(|hold| blocks(hold, change, &self.store))
    }

    /// Whether a change for site `key` waits.
    fn waiting(&self, key: &JsString) -> bool {
        self.deferred
            .iter()
            .any(|(_, change)| change.key() == Some(key))
    }

    /// Makes `change` now, or defers it while a hold could see it or a
    /// change for its site waits. `write` is the durable write of the
    /// store's text.
    pub fn change(
        &mut self,
        ticket: Ticket,
        change: FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Ran {
        if self.defers(&change) {
            self.deferred.push_back((ticket, change));
            return Ran::Deferred;
        }
        Ran::Applied(self.apply(&change, now_ms, write))
    }

    /// The deferred change under `ticket`, taken back: its wait for a hold
    /// has run out (design 0015, "SW-1 in the core"), and nothing of it is
    /// made. `None` once it has applied. The changes behind it may go now
    /// ([`Keeper::drain`]).
    pub fn take_deferred(&mut self, ticket: Ticket) -> Option<FeedChange> {
        let at = self.deferred.iter().position(|(t, _)| *t == ticket)?;
        self.deferred.remove(at).map(|(_, change)| change)
    }

    /// The deferred change under `ticket`, a narrowing whose wait for a
    /// hold has run out, made now through every hold
    /// ([`Keeper::apply_through`]). Where a change for its site waits ahead
    /// of it, it is made again in its place, for no caller, so that change
    /// doesn't undo it; the changes for its site behind it stay behind it.
    /// `None` once it has applied. The changes behind it may go now
    /// ([`Keeper::drain`]).
    pub fn take_through(
        &mut self,
        ticket: Ticket,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Option<Result<ChangeAnswer, ChangeError>> {
        let at = self.deferred.iter().position(|(t, _)| *t == ticket)?;
        let (_, change) = self.deferred.remove(at)?;
        let ahead = change.key().is_some_and(|key| {
            self.deferred
                .iter()
                .take(at)
                .any(|(_, waiting)| waiting.key() == Some(key))
        });
        if ahead {
            self.deferred.insert(at, (NO_CALLER, change.clone()));
        }
        Some(self.through(&change, now_ms, write))
    }

    /// `change`, a narrowing (a revoke of the feed grant), made now,
    /// whatever hold stands: it makes a user's disconnect sure (design
    /// 0015, D17), or a chrome's disconnect whose wait for a hold has run
    /// out. The signature the hold covers was authorized before it, and may
    /// finish; the upload's guard then reads the grant as it stands and
    /// refuses the upload, as it refuses one signed just before a revoke.
    /// Unlike any other change, a narrowing whose write fails stands in
    /// memory all the same, so nothing reads the grant it took away, and
    /// the file is behind until a write succeeds ([`Keeper::settle`]); the
    /// write's error is answered. It comes after every change already
    /// handed over: where a change for its site waits, it is made again
    /// after the last of them, for no caller (once: the same narrowing made
    /// again already last for its site isn't queued twice).
    pub fn apply_through(
        &mut self,
        change: &FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Result<ChangeAnswer, ChangeError> {
        if let Some(key) = change.key() {
            let last = self
                .deferred
                .iter()
                .rev()
                .find(|(_, waiting)| waiting.key() == Some(key));
            if last.is_some_and(|last| *last != (NO_CALLER, change.clone())) {
                self.deferred.push_back((NO_CALLER, change.clone()));
            }
        }
        self.through(change, now_ms, write)
    }

    /// `change` made now through every hold, standing in memory even if
    /// its write fails.
    fn through(
        &mut self,
        change: &FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Result<ChangeAnswer, ChangeError> {
        let mut next = self.store.clone();
        let changed = change.apply(&mut next, now_ms)?;
        let written = match &changed.write {
            Some(text) => write(text).map_err(ChangeError::Write),
            None => Ok(()),
        };
        self.store = next;
        match written {
            Ok(()) => {
                if changed.write.is_some() {
                    self.behind = false;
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

    /// The file written as memory holds it, where a narrowing's failed
    /// write left it behind; nothing while it is current.
    pub fn settle(
        &mut self,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Result<(), ChangeError> {
        if !self.behind {
            return Ok(());
        }
        let text = self.store.text().map_err(ChangeError::Store)?;
        write(&text).map_err(ChangeError::Write)?;
        self.behind = false;
        Ok(())
    }

    /// Whether the file is behind memory ([`Keeper::apply_through`]).
    pub fn behind(&self) -> bool {
        self.behind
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
    /// the deferred changes no other hold blocks ([`Keeper::drain`]).
    pub fn release(
        &mut self,
        id: HoldId,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Vec<(Ticket, Result<ChangeAnswer, ChangeError>)> {
        self.holds.retain(|hold| hold.id != id);
        self.drain(now_ms, write)
    }

    /// Makes the deferred changes no hold blocks, in their order: the first
    /// one still blocked keeps its place and those after it. Answers each
    /// change made, for its caller ([`NO_CALLER`] for a narrowing made
    /// again).
    pub fn drain(
        &mut self,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Vec<(Ticket, Result<ChangeAnswer, ChangeError>)> {
        let mut answers = Vec::new();
        while let Some((_, front)) = self.deferred.front() {
            // The front waits behind no change for its site.
            if self.blocked(front) {
                break;
            }
            let Some((ticket, change)) = self.deferred.pop_front() else {
                break;
            };
            answers.push((ticket, self.apply(&change, now_ms, write)));
        }
        answers
    }

    /// The change on a copy, written, then kept.
    fn apply(
        &mut self,
        change: &FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Result<ChangeAnswer, ChangeError> {
        let mut next = self.store.clone();
        let changed = change.apply(&mut next, now_ms)?;
        if let Some(text) = &changed.write {
            write(text).map_err(ChangeError::Write)?;
            // The whole store written: whatever was behind is on disk.
            self.behind = false;
        }
        self.store = next;
        Ok(ChangeAnswer {
            value: changed.value,
            detach: changed.detach,
        })
    }
}

/// Whether `hold` defers `change`: the design's three kinds, and nothing
/// else.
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
        FeedChange::RevokeFeedAccess { key, .. } => own(key),
        FeedChange::AllocatePublisherKeyIndex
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

    fn ok(_: &str) -> Result<(), JsString> {
        Ok(())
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
            FeedChange::RevokeFeedAccess {
                key: a.clone(),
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
        let revoke = FeedChange::RevokeFeedAccess {
            key: key("a"),
            source: Source::User,
        };
        let activate = FeedChange::ActivateIdentity {
            key: key("a"),
            identity_id: js(r#""bee-wallet""#),
            source: Source::User,
        };
        assert_eq!(k.change(Ticket(1), revoke, NOW, &mut ok), Ran::Deferred);
        assert_eq!(k.change(Ticket(2), activate, NOW, &mut ok), Ran::Deferred);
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
        assert!(k.store().has_feed_grant(&key("a")));
        let answers = k.release(HoldId(2), NOW, &mut ok);
        let tickets: Vec<Ticket> = answers.iter().map(|(t, _)| *t).collect();
        assert_eq!(tickets, [Ticket(1), Ticket(2)]);
        assert!(!k.store().has_feed_grant(&key("a")));
        assert_eq!(
            k.store()
                .active_origin_identity(&key("a"))
                .and_then(|i| i.get("id").cloned()),
            Some(js(r#""bee-wallet""#))
        );
        assert_eq!((k.holds(), k.deferred()), (0, 0));
    }

    /// Each site's changes are made in their order: a feed grant that comes
    /// after a revoke the hold deferred waits behind it, though no hold
    /// defers a grant, so the revoke can't undo it when the hold ends.
    /// Another site's change goes on.
    #[test]
    fn a_change_waits_behind_its_sites_deferred_change() {
        let mut k = held_world();
        k.hold(HoldId(1), key("a"));
        let revoke = FeedChange::RevokeFeedAccess {
            key: key("a"),
            source: Source::User,
        };
        let grant = FeedChange::GrantFeedAccess {
            key: key("a"),
            source: Source::User,
        };
        assert!(!k.defers(&grant), "no hold defers a grant");
        assert_eq!(k.change(Ticket(1), revoke, NOW, &mut ok), Ran::Deferred);
        assert!(k.defers(&grant), "it may not pass the revoke");
        assert_eq!(k.change(Ticket(2), grant, NOW, &mut ok), Ran::Deferred);
        let revoke_b = FeedChange::RevokeFeedAccess {
            key: key("b"),
            source: Source::User,
        };
        assert!(matches!(
            k.change(Ticket(3), revoke_b, NOW, &mut ok),
            Ran::Applied(Ok(_))
        ));
        assert!(k.store().has_feed_grant(&key("a")));
        let answers = k.release(HoldId(1), NOW, &mut ok);
        let tickets: Vec<Ticket> = answers.iter().map(|(t, _)| *t).collect();
        assert_eq!(tickets, [Ticket(1), Ticket(2)]);
        assert!(
            k.store().has_feed_grant(&key("a")),
            "the later grant stands"
        );
        assert_eq!((k.holds(), k.deferred()), (0, 0));
    }

    /// A deferred revoke whose wait ran out is made through the hold; the
    /// grant that came after it still comes after it, and goes at once, as
    /// no hold blocks it. A narrowing made through the hold while a change
    /// for its site waits ahead of it is made again after that change, for
    /// no caller, so the older change can't undo it.
    #[test]
    fn a_narrowing_made_through_a_hold_keeps_its_place_among_its_sites_changes() {
        let mut k = held_world();
        k.hold(HoldId(1), key("a"));
        let revoke = |source| FeedChange::RevokeFeedAccess {
            key: key("a"),
            source,
        };
        let grant = FeedChange::GrantFeedAccess {
            key: key("a"),
            source: Source::User,
        };
        assert_eq!(
            k.change(Ticket(1), revoke(Source::User), NOW, &mut ok),
            Ran::Deferred
        );
        assert_eq!(
            k.change(Ticket(2), grant.clone(), NOW, &mut ok),
            Ran::Deferred
        );
        assert!(matches!(
            k.take_through(Ticket(1), NOW, &mut ok),
            Some(Ok(_))
        ));
        assert!(!k.store().has_feed_grant(&key("a")));
        let answers = k.drain(NOW, &mut ok);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].0, Ticket(2));
        assert!(
            k.store().has_feed_grant(&key("a")),
            "the later grant stands"
        );
        assert_eq!(k.deferred(), 0);
        // The grant waits behind an activation the hold defers; a narrowing
        // made through the hold now (a disconnect made sure of) comes after
        // both.
        let activate = FeedChange::ActivateIdentity {
            key: key("a"),
            identity_id: js(r#""bee-wallet""#),
            source: Source::User,
        };
        assert_eq!(k.change(Ticket(3), activate, NOW, &mut ok), Ran::Deferred);
        assert_eq!(k.change(Ticket(4), grant, NOW, &mut ok), Ran::Deferred);
        assert!(
            k.apply_through(&revoke(Source::Manifest), NOW, &mut ok)
                .is_ok()
        );
        assert!(
            k.apply_through(&revoke(Source::Manifest), NOW, &mut ok)
                .is_ok()
        );
        assert!(!k.store().has_feed_grant(&key("a")));
        assert_eq!(k.deferred(), 3, "made again once, after the grant");
        let answers = k.release(HoldId(1), NOW, &mut ok);
        let tickets: Vec<Ticket> = answers.iter().map(|(t, _)| *t).collect();
        assert_eq!(tickets, [Ticket(3), Ticket(4), NO_CALLER]);
        assert!(!k.store().has_feed_grant(&key("a")), "the narrowing last");
    }

    /// A narrowing made through a hold stands in memory even when its write
    /// fails, so nothing reads the grant it took away; the file is behind
    /// until `settle` (or any later change) writes the store.
    #[test]
    fn a_narrowing_through_a_hold_stands_in_memory_and_settles() {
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
            Ok(())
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
            Ok(())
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
