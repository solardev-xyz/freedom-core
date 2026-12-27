//! `swarm.identities` (design 0015, "Methods main calls"; SWM-4's D7 and
//! D8): the publisher identities and feed grants of `swarm-feeds.json`, as
//! the chrome and main reach them today.
//!
//! **The chrome's ops** (and main's, which proxies them), one per IPC
//! handler of `feed-store.js`'s `registerFeedStoreIpc`, named by its
//! channel, each answering what the handler answers:
//!
//! | op | params | answer |
//! |---|---|---|
//! | `get-all-origins` | | `getAllOriginEntries()` |
//! | `has-feed-identity` | `origin` | `hasIdentityMode(origin)` |
//! | `get-identity-mode` | `origin` | `getOriginEntry(origin)?.identityMode \|\| null` |
//! | `get-origin-identities` | `origin` | `getOriginIdentityStateWithOwners(origin)` |
//! | `create-app-scoped-identity` | `origin`, `options?` | `createAppScopedIdentity(origin, { ...options, source: 'user' })`, then the state with owners |
//! | `ensure-ant-wallet-identity` | `origin`, `options?` | `ensureAntWalletIdentity(origin, { ...options, source: 'user' })`, then the state with owners |
//! | `activate-feed-identity` | `origin`, `identity_id?` | `activateIdentity(origin, identityId)`, then the state with owners |
//! | `set-feed-identity` | | refused, as for every site since PRQ-7d |
//! | `revoke-feed-access` | `origin` | `revokeFeedAccess(origin)`, then `true` |
//!
//! **Main's own ops** (D7; shell only), named by the function main calls,
//! each answering what it returns: page-swarm.js's feed prompt
//! (`getOriginIdentityStateWithOwners`, `previewAppScopedIdentity`,
//! `createAppScopedIdentityAt`, `ensureAntWalletIdentity`,
//! `activateIdentity`, `grantFeedAccess`, each change with `source:
//! 'user'`), the two reads that prompt also makes (`hasFeedGrant`,
//! `assertFeedGrantable`), and `getEthereumWalletIdentityReferences` for
//! `accounts.remove`'s references (D8's order):
//!
//! | op | params |
//! |---|---|
//! | `getOriginIdentityStateWithOwners` | `key` |
//! | `previewAppScopedIdentity` | `key`, `options?` |
//! | `createAppScopedIdentityAt` | `key`, `index?`, `options?` (main's: `{ activate: true }`) |
//! | `ensureAntWalletIdentity` | `key`, `options?` (main's: `{ activate: true }`) |
//! | `activateIdentity` | `key`, `identity_id?` |
//! | `grantFeedAccess` | `key` |
//! | `hasFeedGrant` | `key` |
//! | `assertFeedGrantable` | `key` |
//! | `getEthereumWalletIdentityReferences` | `wallet_index?` |
//! | `getFeedSigningIdentity` | `key`, `name` |
//!
//! `getFeedSigningIdentity` is the core's own (design 0015, "The approved
//! owner"; no reference function): the identity a write of feed `name`
//! signs with, as `updateFeed` and `writeFeedEntry` resolve it (the
//! identity the feed was made under while the site still has it, else the
//! active one), `{ identityId, owner, storedOwner }`; `null` for no such
//! feed. `owner`
//! is the key's address, checksummed as the identity reads give owners,
//! or `null` where the identity can't sign: no identity, a mode that can't
//! (`ethereum-wallet`), no key it names, or a vault that is locked or
//! can't derive the key. Main names a fixed feed's publisher from it, not
//! from `listFeeds`' stored owner, which can name another key: then the
//! write is refused (`feed_owner_changed`), so main needn't ask for it.
//! `storedOwner` is that owner in the same form, `null` where the record
//! names nobody.
//!
//! `origin` and `key` are a site's permission key, a string, taken as main
//! gives it (the stores don't normalize it again). Every other member is
//! the JavaScript value the reference reads, `undefined` when absent.
//!
//! **Owners** come from the vault: every owner an identity list needs is
//! asked at once ([`super::Need::Owner`], [`super::Need::Accounts`]), and
//! the answer is read from the store as it stands when the last one
//! arrives, in the reference's order, so the first owner that fails is its
//! error (a locked vault gives the reference's text for each mode). An
//! owner a change made meanwhile needs is asked then.
//!
//! **Changes** go through SW-1's keeper as [`FeedChange`]s: one the hold
//! defers waits for the hold's end ([`super::Waiting::Change`]). A user's
//! change of the active identity or of the feed grant lets go of what a
//! permission manifest managed (`notifyManifestMutation`, the reference's
//! `detachManagedLater`), once the change is made. While the site is
//! unsettled (design 0015, D17: a change of it waits for a hold, or its
//! manifest journal waits), a change that isn't a revoke is refused rather
//! than ordered after what waits; a revoke is never refused.

use fc_json::{JsString, JsValue};

use super::{
    Ask, AskId, Cx, Event, Members, Need, Outcome, Refused, Step, Stores, Waiting, change_thrown,
    invalid,
};
use crate::machine::SignKey;
use crate::machine::keeper::{ChangeAnswer, ChangeError, Ran};
use crate::site_keys::SiteKey;
use crate::stores::feeds::{FeedChange, FeedStore, Owners, Source};
use crate::stores::manifests::{Projection, Skip};
use crate::stores::{StoreError, Thrown, spread};
use crate::value::Value;

/// What a user's change of a site's feed identity or grant reads while
/// another change of the site waits for a signature (design 0015, D17):
/// it is refused, to try again once that one is made.
pub const SITE_WAITS: &str =
    "Another change of this site's Swarm feed access waits for a signature; try again";

/// What it reads while the site's manifest journal waits to be written and
/// can't be yet (design 0015, D17).
pub const JOURNAL_WAITS: &str =
    "This site's last Swarm permission change waits to be written; try again";

/// `FEED_GRANT_REFUSED`: the chrome's feed grant, refused for every site.
pub const FEED_GRANT_REFUSED: &str = "Swarm feed access is granted only from its own prompt";

/// A `swarm.identities` op.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    // The chrome's.
    GetAllOrigins,
    HasFeedIdentity {
        origin: JsString,
    },
    GetIdentityMode {
        origin: JsString,
    },
    GetOriginIdentities {
        origin: JsString,
    },
    CreateAppScopedIdentity {
        origin: JsString,
        options: JsValue,
    },
    EnsureAntWalletIdentity {
        origin: JsString,
        options: JsValue,
    },
    ActivateFeedIdentity {
        origin: JsString,
        identity_id: JsValue,
    },
    SetFeedIdentity,
    RevokeFeedAccess {
        origin: JsString,
    },
    // Main's own.
    StateWithOwners {
        key: JsString,
    },
    Preview {
        key: JsString,
        options: JsValue,
    },
    CreateAt {
        key: JsString,
        index: JsValue,
        options: JsValue,
    },
    Ensure {
        key: JsString,
        options: JsValue,
    },
    Activate {
        key: JsString,
        identity_id: JsValue,
    },
    GrantFeedAccess {
        key: JsString,
    },
    HasFeedGrant {
        key: JsString,
    },
    AssertFeedGrantable {
        key: JsString,
    },
    EthereumWalletReferences {
        wallet_index: JsValue,
    },
    FeedSigningIdentity {
        key: JsString,
        name: JsString,
    },
}

/// Main's own ops' names, forbidden to the chrome on their name alone
/// ([`super::Call::parse`]).
pub(crate) const MAIN_OPS: [&str; 10] = [
    "getOriginIdentityStateWithOwners",
    "previewAppScopedIdentity",
    "createAppScopedIdentityAt",
    "ensureAntWalletIdentity",
    "activateIdentity",
    "grantFeedAccess",
    "hasFeedGrant",
    "assertFeedGrantable",
    "getEthereumWalletIdentityReferences",
    "getFeedSigningIdentity",
];

impl Op {
    /// Whether it only reads (freedom-core #697): the lookups, the
    /// previews, the owners' state and the grant checks. Every other op
    /// may write the feed store.
    pub fn reads(&self) -> bool {
        match self {
            Op::GetAllOrigins
            | Op::HasFeedIdentity { .. }
            | Op::GetIdentityMode { .. }
            | Op::GetOriginIdentities { .. }
            | Op::StateWithOwners { .. }
            | Op::Preview { .. }
            | Op::HasFeedGrant { .. }
            | Op::AssertFeedGrantable { .. }
            | Op::EthereumWalletReferences { .. }
            | Op::FeedSigningIdentity { .. } => true,
            Op::CreateAppScopedIdentity { .. }
            | Op::EnsureAntWalletIdentity { .. }
            | Op::ActivateFeedIdentity { .. }
            | Op::SetFeedIdentity
            | Op::RevokeFeedAccess { .. }
            | Op::CreateAt { .. }
            | Op::Ensure { .. }
            | Op::Activate { .. }
            | Op::GrantFeedAccess { .. } => false,
        }
    }

    pub(crate) fn parse(op: String, m: Members) -> Result<Op, Refused> {
        let only = |allowed: &[&str]| m.only(&op, allowed);
        Ok(match op.as_str() {
            "get-all-origins" => {
                only(&[])?;
                Op::GetAllOrigins
            }
            "has-feed-identity" => {
                only(&["origin"])?;
                Op::HasFeedIdentity {
                    origin: m.string("origin")?,
                }
            }
            "get-identity-mode" => {
                only(&["origin"])?;
                Op::GetIdentityMode {
                    origin: m.string("origin")?,
                }
            }
            "get-origin-identities" => {
                only(&["origin"])?;
                Op::GetOriginIdentities {
                    origin: m.string("origin")?,
                }
            }
            "create-app-scoped-identity" => {
                only(&["origin", "options"])?;
                Op::CreateAppScopedIdentity {
                    origin: m.string("origin")?,
                    options: m.js("options")?,
                }
            }
            "ensure-ant-wallet-identity" => {
                only(&["origin", "options"])?;
                Op::EnsureAntWalletIdentity {
                    origin: m.string("origin")?,
                    options: m.js("options")?,
                }
            }
            "activate-feed-identity" => {
                only(&["origin", "identity_id"])?;
                Op::ActivateFeedIdentity {
                    origin: m.string("origin")?,
                    identity_id: m.js("identity_id")?,
                }
            }
            "set-feed-identity" => {
                only(&[])?;
                Op::SetFeedIdentity
            }
            "revoke-feed-access" => {
                only(&["origin"])?;
                Op::RevokeFeedAccess {
                    origin: m.string("origin")?,
                }
            }
            "getOriginIdentityStateWithOwners" => {
                only(&["key"])?;
                Op::StateWithOwners {
                    key: m.string("key")?,
                }
            }
            "previewAppScopedIdentity" => {
                only(&["key", "options"])?;
                Op::Preview {
                    key: m.string("key")?,
                    options: m.js("options")?,
                }
            }
            "createAppScopedIdentityAt" => {
                only(&["key", "index", "options"])?;
                Op::CreateAt {
                    key: m.string("key")?,
                    index: m.js("index")?,
                    options: m.js("options")?,
                }
            }
            "ensureAntWalletIdentity" => {
                only(&["key", "options"])?;
                Op::Ensure {
                    key: m.string("key")?,
                    options: m.js("options")?,
                }
            }
            "activateIdentity" => {
                only(&["key", "identity_id"])?;
                Op::Activate {
                    key: m.string("key")?,
                    identity_id: m.js("identity_id")?,
                }
            }
            "grantFeedAccess" => {
                only(&["key"])?;
                Op::GrantFeedAccess {
                    key: m.string("key")?,
                }
            }
            "hasFeedGrant" => {
                only(&["key"])?;
                Op::HasFeedGrant {
                    key: m.string("key")?,
                }
            }
            "assertFeedGrantable" => {
                only(&["key"])?;
                Op::AssertFeedGrantable {
                    key: m.string("key")?,
                }
            }
            "getEthereumWalletIdentityReferences" => {
                only(&["wallet_index"])?;
                Op::EthereumWalletReferences {
                    wallet_index: m.js("wallet_index")?,
                }
            }
            "getFeedSigningIdentity" => {
                only(&["key", "name"])?;
                Op::FeedSigningIdentity {
                    key: m.string("key")?,
                    name: m.string("name")?,
                }
            }
            other => return Err(invalid(format!("swarm.identities has no op {other}"))),
        })
    }

    /// Whether it reads owners from the vault, and so takes a place in the
    /// swarm thread's admission (design 0015, Budgets).
    pub fn reads_owners(&self) -> bool {
        matches!(
            self,
            Op::GetOriginIdentities { .. }
                | Op::CreateAppScopedIdentity { .. }
                | Op::EnsureAntWalletIdentity { .. }
                | Op::ActivateFeedIdentity { .. }
                | Op::StateWithOwners { .. }
                | Op::Preview { .. }
                | Op::FeedSigningIdentity { .. }
        )
    }

    /// The site it changes or reads.
    fn key(&self) -> Option<&JsString> {
        match self {
            Op::GetAllOrigins | Op::SetFeedIdentity | Op::EthereumWalletReferences { .. } => None,
            Op::HasFeedIdentity { origin }
            | Op::GetIdentityMode { origin }
            | Op::GetOriginIdentities { origin }
            | Op::CreateAppScopedIdentity { origin, .. }
            | Op::EnsureAntWalletIdentity { origin, .. }
            | Op::ActivateFeedIdentity { origin, .. }
            | Op::RevokeFeedAccess { origin } => Some(origin),
            Op::StateWithOwners { key }
            | Op::Preview { key, .. }
            | Op::CreateAt { key, .. }
            | Op::Ensure { key, .. }
            | Op::Activate { key, .. }
            | Op::GrantFeedAccess { key }
            | Op::HasFeedGrant { key }
            | Op::AssertFeedGrantable { key }
            | Op::FeedSigningIdentity { key, .. } => Some(key),
        }
    }

    /// Whether it makes a change of the feed store (the user's): the ops
    /// [`Op::change`] builds one for.
    pub(crate) fn changes(&self) -> bool {
        matches!(
            self,
            Op::CreateAppScopedIdentity { .. }
                | Op::EnsureAntWalletIdentity { .. }
                | Op::ActivateFeedIdentity { .. }
                | Op::RevokeFeedAccess { .. }
                | Op::CreateAt { .. }
                | Op::Ensure { .. }
                | Op::Activate { .. }
                | Op::GrantFeedAccess { .. }
        )
    }

    /// The change it makes, if it makes one ([`Op::changes`]).
    fn change(&self) -> Option<FeedChange> {
        let user = Source::User;
        Some(match self {
            // The handlers' `{ ...options, source: 'user' }`.
            Op::CreateAppScopedIdentity { origin, options } => {
                FeedChange::CreateAppScopedIdentity {
                    key: origin.clone(),
                    options: spread(options),
                    source: user,
                }
            }
            Op::EnsureAntWalletIdentity { origin, options } => {
                FeedChange::EnsureAntWalletIdentity {
                    key: origin.clone(),
                    options: spread(options),
                    source: user,
                }
            }
            Op::ActivateFeedIdentity {
                origin,
                identity_id,
            } => FeedChange::ActivateIdentity {
                key: origin.clone(),
                identity_id: identity_id.clone(),
                source: user,
            },
            Op::RevokeFeedAccess { origin } => FeedChange::RevokeFeedAccess {
                key: origin.clone(),
                source: user,
            },
            Op::CreateAt {
                key,
                index,
                options,
            } => FeedChange::CreateAppScopedIdentityAt {
                key: key.clone(),
                index: index.clone(),
                options: options.clone(),
                source: user,
            },
            Op::Ensure { key, options } => FeedChange::EnsureAntWalletIdentity {
                key: key.clone(),
                options: options.clone(),
                source: user,
            },
            Op::Activate { key, identity_id } => FeedChange::ActivateIdentity {
                key: key.clone(),
                identity_id: identity_id.clone(),
                source: user,
            },
            Op::GrantFeedAccess { key } => FeedChange::GrantFeedAccess {
                key: key.clone(),
                source: user,
            },
            _ => return None,
        })
    }

    /// The answer that needs owners, read from `store` with `owners`.
    fn read_with_owners(
        &self,
        store: &FeedStore,
        now_ms: u64,
        owners: &mut impl Owners,
    ) -> Result<JsValue, Thrown> {
        match self {
            Op::Preview { key, options } => {
                store.preview_app_scoped_identity(key, options, now_ms, owners)
            }
            Op::FeedSigningIdentity { key, name } => {
                Ok(feed_signing_identity(store, key, name, owners))
            }
            _ => match self.key() {
                Some(key) => store.origin_identity_state_with_owners(key, owners),
                None => Err(Thrown::error("Internal error")),
            },
        }
    }

    /// The answer read from the store alone. The references come as the
    /// typed value the op answers with, made once within their bound.
    fn read(&self, store: &FeedStore) -> Option<Result<Value, Thrown>> {
        if let Op::EthereumWalletReferences { wallet_index } = self {
            return Some(store.ethereum_wallet_identity_references(wallet_index));
        }
        let read = match self {
            Op::GetAllOrigins => store.all_origin_entries().map(JsValue::Array),
            Op::HasFeedIdentity { origin } => Ok(JsValue::Bool(store.has_identity_mode(origin))),
            Op::GetIdentityMode { origin } => Ok(store
                .origin_entry(origin)
                .and_then(|entry| entry.get("identityMode").filter(|m| m.truthy()).cloned())
                .unwrap_or(JsValue::Null)),
            Op::SetFeedIdentity => Err(Thrown::error(FEED_GRANT_REFUSED)),
            Op::HasFeedGrant { key } => Ok(JsValue::Bool(store.has_feed_grant(key))),
            Op::AssertFeedGrantable { key } => store
                .assert_feed_grantable(key)
                .map(|()| JsValue::Undefined),
            _ => return None,
        };
        Some(read.map(|value| Value::from_js(&value)))
    }
}

/// An owner the vault answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerKey {
    Key(SignKey),
    Accounts,
}

impl OwnerKey {
    fn need(self) -> Need {
        match self {
            OwnerKey::Key(key) => Need::Owner(key),
            OwnerKey::Accounts => Need::Accounts,
        }
    }

    /// The vault's key for publisher index `index` (a non-negative
    /// integer: the store refuses any other before it asks). One past
    /// BIP-32's hardened range is the vault's to refuse; one past u32
    /// reaches it as `u32::MAX`, refused the same way.
    fn publisher(index: f64) -> OwnerKey {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a non-negative integer, saturated"
        )]
        let index = index as u64;
        OwnerKey::Key(SignKey::Publisher(u32::try_from(index).unwrap_or(u32::MAX)))
    }
}

/// The vault's answer for an owner.
#[derive(Debug, Clone, PartialEq)]
enum OwnerAnswer {
    Owner(Result<Option<[u8; 20]>, JsString>),
    Accounts(Result<Vec<JsValue>, JsString>),
}

/// A running `swarm.identities` op.
#[derive(Debug, Clone)]
pub(crate) struct Run {
    op: Op,
    phase: Phase,
}

#[derive(Debug, Clone)]
enum Phase {
    Start,
    /// Its change waits for SW-1's hold.
    Change,
    /// The owners asked and answered so far.
    Owners {
        asked: Vec<(AskId, OwnerKey)>,
        answers: Vec<(OwnerKey, OwnerAnswer)>,
    },
}

impl Run {
    pub(crate) fn new(op: Op) -> Run {
        Run {
            op,
            phase: Phase::Start,
        }
    }

    /// Whether it makes a user's change of the feed store.
    pub(crate) fn changes(&self) -> bool {
        self.op.changes()
    }

    /// Whether it only takes access away: the chrome's `revoke-feed-access`.
    pub(crate) fn narrows(&self) -> bool {
        matches!(self.op, Op::RevokeFeedAccess { .. })
    }

    pub(crate) fn start(&mut self, cx: &mut Cx<'_>, stores: &mut Stores<'_>) -> Step {
        if !matches!(self.phase, Phase::Start) {
            return Step::Ended;
        }
        if let Some(answer) = self.op.read(stores.keeper.store()) {
            return Step::Done(match answer {
                Ok(value) => Outcome::Result(value),
                Err(thrown) => Outcome::Thrown(thrown),
            });
        }
        if let Some(change) = self.op.change() {
            // Checked immediately before its write: a store it needs unread
            // by now refuses it (design 0015).
            if let Err(unready) = super::detach_ready(stores) {
                return Step::Done(Outcome::Refused(unready));
            }
            if let Some(refused) = unsettled(&change, stores) {
                return Step::Done(Outcome::Thrown(refused));
            }
            if let FeedChange::GrantFeedAccess { key, .. } = &change {
                // D17: checked against the user's narrowings of the site's
                // feed access numbered after the request came (a disconnect,
                // a revoke): one that came later wins, as in the reference's
                // order it takes the grant away after it. With no such
                // order known (the narrowings overflowed), tried again.
                match stores.grants.admits(key, Projection::FeedGrant) {
                    None => {}
                    Some(Skip::Later) => return done(Ok(JsValue::Undefined)),
                    Some(Skip::Undone) => {
                        return Step::Done(Outcome::Thrown(Thrown::coded(
                            super::CHANGED_WAITS,
                            "busy",
                        )));
                    }
                }
                // A feed grant only once a revoke the site owes, recorded
                // before the request came, is made.
                if super::settle_debt(stores.keeper, stores.grants, stores.io, key, stores.now_ms)
                    .is_err()
                {
                    return Step::Done(Outcome::Thrown(Thrown::coded(
                        super::DEBT_WAITS,
                        "storage",
                    )));
                }
            }
            let io = &mut *stores.io;
            let mut write = |text: &str| io.write_feeds(text);
            return match stores
                .keeper
                .change(cx.ticket, change, stores.now_ms, &mut write)
            {
                Ran::Applied(answer) => self.changed_now(cx, answer, stores),
                Ran::Deferred => {
                    self.phase = Phase::Change;
                    Step::Wait(Waiting::Change)
                }
            };
        }
        self.owners(cx, stores)
    }

    pub(crate) fn changed(
        &mut self,
        cx: &mut Cx<'_>,
        answer: Result<ChangeAnswer, ChangeError>,
        stores: &mut Stores<'_>,
    ) -> Step {
        if !matches!(self.phase, Phase::Change) {
            return Step::Ended;
        }
        self.changed_now(cx, answer, stores)
    }

    /// Its change made, or refused.
    fn changed_now(
        &mut self,
        cx: &mut Cx<'_>,
        answer: Result<ChangeAnswer, ChangeError>,
        stores: &mut Stores<'_>,
    ) -> Step {
        let answer = match answer {
            Ok(answer) => answer,
            // A revoke its store can't take (a hand-made file in a shorter
            // form), or whose write fails: owed durably instead, the site's
            // feed access withheld until it is made (D17), so the user can
            // always take it away and it stands though the write didn't.
            Err(ChangeError::Store(StoreError::Full) | ChangeError::Write(_))
                if self.narrows()
                    && self.op.key().is_some_and(|key| stores.grants.owe_feed(key)) =>
            {
                ChangeAnswer {
                    value: JsValue::Undefined,
                    detach: Some(crate::stores::manifests::Projection::FeedGrant),
                }
            }
            Err(error) => return Step::Done(Outcome::Thrown(change_thrown(error))),
        };
        // Main's direct feed grant, made: numbered with the op, so an older
        // take-back (a disconnect's detach waiting behind a check) leaves
        // it (Codex's eighth review of #704).
        if let (Op::GrantFeedAccess { .. }, Some(key)) = (&self.op, self.op.key()) {
            stores
                .grants
                .widened(key, crate::stores::manifests::Projection::FeedGrant);
        }
        // The user's revoke, numbered as it stands, before the detach
        // replays a journal decided before it (design 0015, D17). While the
        // feed store isn't known to be the file's (a load that left the
        // file in place), a revoke that found no grant in memory is owed
        // all the same, so the file's grant goes once it is known.
        if let (true, Some(key)) = (self.narrows(), self.op.key()) {
            stores.grants.narrowing(key);
            if !stores.keeper.known() && !stores.grants.owe_feed(key) {
                return Step::Done(Outcome::Thrown(change_thrown(ChangeError::Write(
                    JsString::from(super::DEBT_WAITS),
                ))));
            }
        }
        if let (Some(projection), Some(key)) = (answer.detach, self.op.key()) {
            super::manifest::detach(stores, key, projection);
        }
        match &self.op {
            Op::CreateAppScopedIdentity { .. }
            | Op::EnsureAntWalletIdentity { .. }
            | Op::ActivateFeedIdentity { .. } => self.owners(cx, stores),
            Op::RevokeFeedAccess { .. } => done(Ok(JsValue::Bool(true))),
            _ => done(Ok(answer.value)),
        }
    }

    pub(crate) fn answer(
        &mut self,
        cx: &mut Cx<'_>,
        ask: AskId,
        event: Event,
        stores: &mut Stores<'_>,
    ) -> Step {
        let Phase::Owners { asked, answers } = &mut self.phase else {
            return Step::Ended;
        };
        let Some(at) = asked.iter().position(|(id, _)| *id == ask) else {
            return Step::Wait(Waiting::Answers);
        };
        let (_, key) = asked.remove(at);
        let answer = match (key, event) {
            (OwnerKey::Key(_), Event::Owner(owner)) => OwnerAnswer::Owner(owner),
            (OwnerKey::Accounts, Event::Accounts(accounts)) => OwnerAnswer::Accounts(accounts),
            // An answer of another kind: the swarm thread's mistake.
            _ => return done(Err(Thrown::error("Internal error"))),
        };
        answers.push((key, answer));
        if !asked.is_empty() {
            return Step::Wait(Waiting::Answers);
        }
        self.owners(cx, stores)
    }

    /// The answer from the owners answered so far, or the owners still
    /// needed, asked.
    fn owners(&mut self, cx: &mut Cx<'_>, stores: &mut Stores<'_>) -> Step {
        if !matches!(self.phase, Phase::Owners { .. }) {
            self.phase = Phase::Owners {
                asked: Vec::new(),
                answers: Vec::new(),
            };
        }
        let Phase::Owners { asked, answers } = &mut self.phase else {
            return Step::Ended;
        };
        let store = stores.keeper.store();
        let mut served = Served {
            answers,
            missing: Vec::new(),
        };
        let answer = self.op.read_with_owners(store, stores.now_ms, &mut served);
        if served.missing.is_empty() {
            return done(answer);
        }
        // Every owner the list needs, so they go together: the first that
        // was missing, then the rest in the reference's order.
        let mut needed = served.missing;
        let mut all = Recorded::default();
        let _ = self.op.read_with_owners(store, stores.now_ms, &mut all);
        for key in all.keys {
            if !needed.contains(&key) {
                needed.push(key);
            }
        }
        needed.retain(|key| {
            !answers.iter().any(|(k, _)| k == key) && !asked.iter().any(|(_, k)| k == key)
        });
        if needed.is_empty() {
            return Step::Wait(Waiting::Answers);
        }
        let asks: Vec<Ask> = needed
            .into_iter()
            .map(|key| {
                let ask = cx.ask(key.need());
                asked.push((ask.id, key));
                ask
            })
            .collect();
        Step::Asks(asks)
    }
}

/// `getFeedSigningIdentity`'s answer ([`Op::FeedSigningIdentity`]): the
/// identity a write of feed `name` of site `key` signs with, as the feed
/// write resolves it (`feed_identity`, then `resolveSwarmSigner`'s key),
/// that key's owner, and the owner its record names, which has to be the same
/// for the write to go on; `null` for no such feed. An identity that can't
/// sign, or an owner the vault doesn't give, reads `owner: null` (the
/// owners the vault fails, and those not asked yet, alike: an owner not
/// asked yet is asked, and the answer read again).
fn feed_signing_identity(
    store: &FeedStore,
    key: &JsString,
    name: &JsString,
    owners: &mut impl Owners,
) -> JsValue {
    let Some(feed) = store.feed(key, name) else {
        return JsValue::Null;
    };
    let identity = store.feed_identity(key, &feed);
    let identity_id = identity
        .as_ref()
        .and_then(|identity| identity.get("id"))
        .filter(|id| id.truthy())
        .cloned()
        .unwrap_or(JsValue::Null);
    let owner = match crate::methods::writes::signer_key(identity.as_ref()) {
        Ok(SignKey::BeeWallet) => owners.bee_wallet(),
        Ok(SignKey::Publisher(index)) => owners.publisher(f64::from(index)),
        Ok(SignKey::SitePublisher(site)) => owners.site_publisher(site),
        Err(_) => Ok(None),
    };
    let owner = owner.ok().flatten().map_or(JsValue::Null, |owner| {
        JsValue::String(JsString::from(owner))
    });
    let stored = crate::methods::feed_write::recorded_owner(&feed).map_or(JsValue::Null, |owner| {
        JsValue::String(JsString::from(fc_evm::checksum_address(&owner)))
    });
    let mut answer = JsValue::Object(Vec::new());
    answer.set("identityId", identity_id);
    answer.set("owner", owner);
    answer.set("storedOwner", stored);
    answer
}

fn done(answer: Result<JsValue, Thrown>) -> Step {
    Step::Done(match answer {
        Ok(value) => Outcome::Result(Value::from_js(&value)),
        Err(thrown) => Outcome::Thrown(thrown),
    })
}

/// What a read throws where an owner isn't answered yet; the read's answer
/// is then dropped.
fn unanswered() -> Thrown {
    Thrown::error("an owner isn't answered yet")
}

/// Owners from the vault's answers, noting the first one missing.
struct Served<'a> {
    answers: &'a [(OwnerKey, OwnerAnswer)],
    missing: Vec<OwnerKey>,
}

impl Served<'_> {
    fn find(&self, key: OwnerKey) -> Option<&OwnerAnswer> {
        self.answers.iter().find(|(k, _)| *k == key).map(|(_, a)| a)
    }

    fn owner(&mut self, key: OwnerKey) -> Result<Option<String>, Thrown> {
        match self.find(key) {
            Some(OwnerAnswer::Owner(Ok(owner))) => Ok(owner.as_ref().map(fc_evm::checksum_address)),
            Some(OwnerAnswer::Owner(Err(text))) => Err(Thrown::error(text.as_str())),
            _ => {
                self.missing.push(key);
                Err(unanswered())
            }
        }
    }
}

impl Owners for Served<'_> {
    fn bee_wallet(&mut self) -> Result<Option<String>, Thrown> {
        self.owner(OwnerKey::Key(SignKey::BeeWallet))
    }

    fn publisher(&mut self, index: f64) -> Result<Option<String>, Thrown> {
        self.owner(OwnerKey::publisher(index))
    }

    fn site_publisher(&mut self, key: SiteKey) -> Result<Option<String>, Thrown> {
        self.owner(OwnerKey::Key(SignKey::SitePublisher(key)))
    }

    fn wallets(&mut self) -> Result<Vec<JsValue>, Thrown> {
        match self.find(OwnerKey::Accounts) {
            Some(OwnerAnswer::Accounts(Ok(accounts))) => Ok(accounts.clone()),
            Some(OwnerAnswer::Accounts(Err(text))) => Err(Thrown::error(text.as_str())),
            _ => {
                self.missing.push(OwnerKey::Accounts);
                Err(unanswered())
            }
        }
    }
}

/// Every owner a read asks for, each answered as unlocked, in order.
#[derive(Default)]
struct Recorded {
    keys: Vec<OwnerKey>,
}

impl Recorded {
    fn note(&mut self, key: OwnerKey) {
        if !self.keys.contains(&key) {
            self.keys.push(key);
        }
    }
}

impl Owners for Recorded {
    fn bee_wallet(&mut self) -> Result<Option<String>, Thrown> {
        self.note(OwnerKey::Key(SignKey::BeeWallet));
        Ok(Some(fc_evm::checksum_address(&[0; 20])))
    }

    fn publisher(&mut self, index: f64) -> Result<Option<String>, Thrown> {
        self.note(OwnerKey::publisher(index));
        Ok(Some(fc_evm::checksum_address(&[0; 20])))
    }

    fn site_publisher(&mut self, key: SiteKey) -> Result<Option<String>, Thrown> {
        self.note(OwnerKey::Key(SignKey::SitePublisher(key)));
        Ok(Some(fc_evm::checksum_address(&[0; 20])))
    }

    fn wallets(&mut self) -> Result<Vec<JsValue>, Thrown> {
        self.note(OwnerKey::Accounts);
        Ok(Vec::new())
    }
}

/// Why a user's `change` of a site's feed identity or grant is refused,
/// if it is (design 0015, D17): another change of the site waits for a
/// signature (`busy`), or its manifest journal waits and can't be replayed
/// now (`storage`; it is replayed first when it can). A revoke only takes
/// access away, and is never refused.
fn unsettled(change: &FeedChange, stores: &mut Stores<'_>) -> Option<Thrown> {
    if matches!(change, FeedChange::RevokeFeedAccess { .. }) {
        return None;
    }
    let key = change.key()?.clone();
    if stores.keeper.waits(&key) {
        return Some(Thrown::coded(SITE_WAITS, "busy"));
    }
    if stores.grants.unsettled(&key)
        && !(super::manifest::recover(stores) && !stores.grants.unsettled(&key))
    {
        return Some(Thrown::coded(JOURNAL_WAITS, "storage"));
    }
    // Its detach, inline, replays any waiting journal first: while one
    // can't be (another site's, the grants still main's), the change is
    // refused before it is made, rather than made with its detach lost
    // (Codex's eighth review of #704).
    if !super::manifest::recover(stores) {
        return Some(Thrown::coded(JOURNAL_WAITS, "storage"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Eighth look: [`Op::changes`] names exactly the ops [`Op::change`]
    /// builds a feed-store change for, eight of them. The match lists every
    /// variant without a wildcard, so a new one fails to compile until it is
    /// classified here and in the list.
    #[test]
    fn the_changes_predicate_matches_the_change_builder() {
        let key = JsString::from("https://a.example");
        let object = JsValue::Object(Vec::new());
        let all = [
            Op::GetAllOrigins,
            Op::HasFeedIdentity {
                origin: key.clone(),
            },
            Op::GetIdentityMode {
                origin: key.clone(),
            },
            Op::GetOriginIdentities {
                origin: key.clone(),
            },
            Op::CreateAppScopedIdentity {
                origin: key.clone(),
                options: object.clone(),
            },
            Op::EnsureAntWalletIdentity {
                origin: key.clone(),
                options: object.clone(),
            },
            Op::ActivateFeedIdentity {
                origin: key.clone(),
                identity_id: JsValue::String(JsString::from("bee-wallet")),
            },
            Op::SetFeedIdentity,
            Op::RevokeFeedAccess {
                origin: key.clone(),
            },
            Op::StateWithOwners { key: key.clone() },
            Op::Preview {
                key: key.clone(),
                options: object.clone(),
            },
            Op::CreateAt {
                key: key.clone(),
                index: JsValue::Number(0.0),
                options: object.clone(),
            },
            Op::Ensure {
                key: key.clone(),
                options: object.clone(),
            },
            Op::Activate {
                key: key.clone(),
                identity_id: JsValue::String(JsString::from("bee-wallet")),
            },
            Op::GrantFeedAccess { key: key.clone() },
            Op::HasFeedGrant { key: key.clone() },
            Op::AssertFeedGrantable { key: key.clone() },
            Op::EthereumWalletReferences {
                wallet_index: JsValue::Number(0.0),
            },
            Op::FeedSigningIdentity {
                key: key.clone(),
                name: JsString::from("blog"),
            },
        ];
        for op in &all {
            match op {
                Op::GetAllOrigins
                | Op::HasFeedIdentity { .. }
                | Op::GetIdentityMode { .. }
                | Op::GetOriginIdentities { .. }
                | Op::CreateAppScopedIdentity { .. }
                | Op::EnsureAntWalletIdentity { .. }
                | Op::ActivateFeedIdentity { .. }
                | Op::SetFeedIdentity
                | Op::RevokeFeedAccess { .. }
                | Op::StateWithOwners { .. }
                | Op::Preview { .. }
                | Op::CreateAt { .. }
                | Op::Ensure { .. }
                | Op::Activate { .. }
                | Op::GrantFeedAccess { .. }
                | Op::HasFeedGrant { .. }
                | Op::AssertFeedGrantable { .. }
                | Op::EthereumWalletReferences { .. }
                | Op::FeedSigningIdentity { .. } => {}
            }
            assert_eq!(op.changes(), op.change().is_some(), "{op:?}");
            // The keeper's classifier agrees on each change built.
            if let Some(change) = op.change() {
                assert!(change.users(), "{op:?}");
            }
        }
        assert_eq!(all.iter().filter(|op| op.changes()).count(), 8);
    }
}
