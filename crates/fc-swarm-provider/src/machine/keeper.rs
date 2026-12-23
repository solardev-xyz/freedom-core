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
//! Every other change goes on. Deferred changes apply in their order once
//! no hold blocks them; one whose write fails fails for its own caller, and
//! the store stays as it was.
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
use crate::stores::feeds::{APP_SCOPED, FeedChange, FeedStore, Source};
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
    /// The site whose feed grant it set, and to what (a grant's or a
    /// revoke's, whatever it was before): a write in the sites' order
    /// (design 0015, D17), which its caller stamps as it is made
    /// ([`crate::ops::stamp_feed_grant`]).
    pub feed_grant: Option<(JsString, bool)>,
    /// Its place in the sites' write order, once stamped; 0 before.
    pub at: u64,
}

/// The feed grant `change` sets, if it sets one.
fn feed_grant_of(change: &FeedChange) -> Option<(JsString, bool)> {
    match change {
        FeedChange::GrantFeedAccess { key, .. } => Some((key.clone(), true)),
        FeedChange::RevokeFeedAccess { key, .. } => Some((key.clone(), false)),
        _ => None,
    }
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

    /// Whether a standing hold defers `change`.
    pub fn defers(&self, change: &FeedChange) -> bool {
        self.holds
            .iter()
            .any(|hold| blocks(hold, change, &self.store))
    }

    /// Makes `change` now, or defers it while a hold could see it. `write`
    /// is the durable write of the store's text.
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
    /// has run out (design 0015, "SW-1 in the core"). `None` once it has
    /// applied.
    pub fn take_deferred(&mut self, ticket: Ticket) -> Option<FeedChange> {
        let at = self.deferred.iter().position(|(t, _)| *t == ticket)?;
        self.deferred.remove(at).map(|(_, change)| change)
    }

    /// `change`, a narrowing (a revoke of the feed grant), made now,
    /// whatever hold stands: its wait for a hold has run out, or it makes a
    /// user's disconnect sure (design 0015, D17). The signature the hold
    /// covers was authorized before it, and may finish; the upload's guard
    /// then reads the grant as it stands and refuses the upload, as it
    /// refuses one signed just before a revoke. Unlike any other change, a
    /// narrowing whose write fails stands in memory all the same, so
    /// nothing reads the grant it took away, and the file is behind until a
    /// write succeeds ([`Keeper::settle`]); the write's error is answered.
    pub fn apply_through(
        &mut self,
        change: &FeedChange,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Result<ChangeAnswer, ChangeError> {
        let mut next = self.store.clone();
        let changed = match change.apply(&mut next, now_ms) {
            Ok(changed) => changed,
            // A store at its bound: one size policy for every path
            // ([`Keeper::narrow_past_bound`]).
            Err(StoreError::Full) => return self.narrow_past_bound(change, write),
            Err(error) => return Err(ChangeError::Store(error)),
        };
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
                    feed_grant: feed_grant_of(change),
                    at: 0,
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
        // What only a narrowing leaves behind: written as it writes.
        let text = self.store.narrowing_text().map_err(ChangeError::Store)?;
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
    /// the deferred changes no other hold blocks, in their order: the first
    /// one still blocked keeps its place and those after it. Answers each
    /// change made, for its caller.
    pub fn release(
        &mut self,
        id: HoldId,
        now_ms: u64,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Vec<(Ticket, Result<ChangeAnswer, ChangeError>)> {
        self.holds.retain(|hold| hold.id != id);
        let mut answers = Vec::new();
        while let Some((_, front)) = self.deferred.front() {
            if self.defers(front) {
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
        let changed = match change.apply(&mut next, now_ms) {
            Ok(changed) => changed,
            Err(StoreError::Full) => return self.narrow_past_bound(change, write),
            Err(error) => return Err(ChangeError::Store(error)),
        };
        if let Some(text) = &changed.write {
            write(text).map_err(ChangeError::Write)?;
            // The whole store written: whatever was behind is on disk.
            self.behind = false;
        }
        self.store = next;
        Ok(ChangeAnswer {
            value: changed.value,
            detach: changed.detach,
            feed_grant: feed_grant_of(change),
            at: 0,
        })
    }

    /// A feed revoke whose text passes the store's bound (a store at it,
    /// whose `false` is a byte longer than its `true`), on every path alike
    /// (made now, deferred and released, through a hold, a journal's
    /// replay): made in memory and written without the text's spacing
    /// ([`FeedStore::narrowing_text`]), so a restart can't give the grant
    /// back. One already off is made again by writing nothing, unless a
    /// narrowing's failed write left the file behind: a replayed revoke
    /// never grows the file, and never fails on its size. Any other change
    /// past the bound is refused ([`StoreError::Full`]), as the reference
    /// refuses it. Where even the compact text passes the bound, or its
    /// write fails, the revoke stands in memory, the file behind.
    fn narrow_past_bound(
        &mut self,
        change: &FeedChange,
        write: &mut impl FnMut(&str) -> Result<(), JsString>,
    ) -> Result<ChangeAnswer, ChangeError> {
        let FeedChange::RevokeFeedAccess { source, .. } = change else {
            return Err(ChangeError::Store(StoreError::Full));
        };
        let took = self.store.narrow_past_bound(change);
        if took || self.behind {
            let text = match self.store.narrowing_text() {
                Ok(text) => text,
                Err(error) => {
                    self.behind = true;
                    return Err(ChangeError::Store(error));
                }
            };
            if let Err(error) = write(&text) {
                self.behind = true;
                return Err(ChangeError::Write(error));
            }
            self.behind = false;
        }
        Ok(ChangeAnswer {
            value: JsValue::Undefined,
            detach: (*source == Source::User).then_some(Projection::FeedGrant),
            feed_grant: feed_grant_of(change),
            at: 0,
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

    /// A store whose text is exactly the bound, site `a`'s feed grant
    /// given: its revoke's text (`false` for `true`) is a byte past it.
    fn full_world() -> Keeper {
        let text = |label: usize| {
            format!(
                r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"a":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"label":"{}"}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#,
                "x".repeat(label)
            )
        };
        let short = store(&text(1)).text().unwrap().len();
        let full = store(&text(1 + crate::stores::feeds::MAX_FILE_BYTES - short));
        assert_eq!(
            full.text().unwrap().len(),
            crate::stores::feeds::MAX_FILE_BYTES
        );
        assert!(full.has_feed_grant(&key("a")));
        Keeper::new(full)
    }

    /// A narrowing whose text passes the store's bound (the store exactly
    /// at it, `false` a byte longer than `true`) is made in memory and
    /// written without the text's spacing, within the bound: on disk, so a
    /// store loaded from it again reads the grant gone. A widening past the
    /// bound makes nothing.
    #[test]
    fn a_narrowing_past_the_bound_is_written_compact() {
        let mut k = full_world();
        let mut written = Vec::new();
        let revoke = FeedChange::RevokeFeedAccess {
            key: key("a"),
            source: Source::Manifest,
        };
        let answer = k.apply_through(&revoke, NOW, &mut |text: &str| {
            written.push(text.to_owned());
            Ok(())
        });
        assert!(answer.is_ok(), "{answer:?}");
        assert!(!k.store().has_feed_grant(&key("a")));
        assert!(!k.behind());
        assert_eq!(written.len(), 1);
        assert!(written[0].len() <= crate::stores::feeds::MAX_FILE_BYTES);
        // The off state as every reader reads a missing grant.
        assert!(
            !written[0].contains("feedGranted"),
            "{}",
            &written[0][..200]
        );
        assert!(!store(&written[0]).has_feed_grant(&key("a")));
        // A write that fails leaves it in memory, the file behind.
        let mut k = full_world();
        let mut fail = |_: &str| Err(JsString::from("disk full"));
        assert!(k.apply_through(&revoke, NOW, &mut fail).is_err());
        assert!(!k.store().has_feed_grant(&key("a")));
        assert!(k.behind());
        let mut settled = Vec::new();
        k.settle(&mut |text: &str| {
            settled.push(text.len());
            Ok(())
        })
        .unwrap();
        assert!(!k.behind());
        assert!(settled[0] <= crate::stores::feeds::MAX_FILE_BYTES);
        let grant = FeedChange::GrantFeedAccess {
            key: key("a"),
            source: Source::User,
        };
        assert!(!k.store().clone().narrow_past_bound(&grant));
    }

    /// A store whose file is already compact and exactly at the bound (the
    /// loader reads it): a revoke, made at once or through a hold, still
    /// fits, the grant's `feedGranted` removed, the off state every reader
    /// gives a missing one; the identity and its label stay, and the file
    /// read again has the grant off.
    #[test]
    fn a_compact_store_at_the_bound_takes_a_revoke() {
        let max = crate::stores::feeds::MAX_FILE_BYTES;
        let text = |label: usize| {
            format!(
                r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"a":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"label":"{}"}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#,
                "x".repeat(label)
            )
        };
        let compact = text(1 + max - text(1).len());
        assert_eq!(compact.len(), max);
        for (how, through) in [("at once", false), ("through a hold", true)] {
            let mut k = Keeper::new(store(&compact));
            assert!(k.store().has_feed_grant(&key("a")), "{how}");
            let revoke = FeedChange::RevokeFeedAccess {
                key: key("a"),
                source: Source::User,
            };
            let mut written = Vec::new();
            let mut write = |text: &str| {
                written.push(text.to_owned());
                Ok(())
            };
            let answer = if through {
                k.apply_through(&revoke, NOW, &mut write)
            } else {
                match k.change(Ticket(1), revoke, NOW, &mut write) {
                    Ran::Applied(answer) => answer,
                    Ran::Deferred => panic!("deferred"),
                }
            };
            assert!(answer.is_ok(), "{how}: {answer:?}");
            assert!(!k.behind(), "{how}");
            assert_eq!(written.len(), 1, "{how}");
            assert!(written[0].len() < max, "{how}");
            let again = store(&written[0]);
            assert!(!again.has_feed_grant(&key("a")), "{how}");
            assert!(
                written[0].contains(&"x".repeat(1000)),
                "{how}: the label kept"
            );
            assert_eq!(
                again
                    .active_origin_identity(&key("a"))
                    .and_then(|i| i.get("id").cloned()),
                Some(js(r#""bee-wallet""#)),
                "{how}"
            );
        }
    }

    /// A user's feed revoke made at once, not through a hold, on a store at
    /// the bound: written compact, as through a hold, and answered with
    /// its detach. A journal's replay then turning the grant off again
    /// (the store's text now a byte past the bound, as `saveFeeds` spells
    /// it) is made by writing nothing, and never fails on its size.
    #[test]
    fn a_revoke_past_the_bound_goes_through_every_path() {
        let mut k = full_world();
        let mut written = Vec::new();
        let revoke = |source| FeedChange::RevokeFeedAccess {
            key: key("a"),
            source,
        };
        let ran = k.change(Ticket(1), revoke(Source::User), NOW, &mut |text: &str| {
            written.push(text.len());
            Ok(())
        });
        let Ran::Applied(Ok(answer)) = ran else {
            panic!("made: {ran:?}")
        };
        assert_eq!(answer.detach, Some(Projection::FeedGrant));
        assert!(!k.store().has_feed_grant(&key("a")));
        assert_eq!(written.len(), 1);
        assert!(written[0] <= crate::stores::feeds::MAX_FILE_BYTES);
        let ran = k.change(
            Ticket(2),
            revoke(Source::Manifest),
            NOW,
            &mut |text: &str| {
                written.push(text.len());
                Ok(())
            },
        );
        assert!(matches!(ran, Ran::Applied(Ok(_))), "{ran:?}");
        assert_eq!(written.len(), 1, "nothing more written");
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
