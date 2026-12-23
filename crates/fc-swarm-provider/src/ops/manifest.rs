//! `swarm.manifest` (design 0015, "Methods main calls"; SWM-4's D6):
//! `permission-manifests.js`'s page path, which main runs for a page's
//! request, and the chrome's three IPC handlers, which main proxies.
//!
//! | op | params | answer |
//! |---|---|---|
//! | `check` | `key`, `url`, `eager?` | `checkPageManifest({ key, url, eager })`: `legacy`, `unresolved`, `ready`, or a consent with its token and model |
//! | `decide` | `key`, `token`, `outcome`, `live` | `decidePageManifest(key, token, outcome, guard)`: `{ allowed, mode }`, or `{ refused: true }` |
//! | `release` | `token` | `releasePageManifest(token)`: `undefined` |
//! | `get` | `origin` | `getRecord(origin)` (`swarm:manifest-get`) |
//! | `use-individual` | `origin`, `capability?` | `useIndividual(origin, capability)` (`swarm:manifest-use-individual`) |
//! | `disconnect` | `origin` | `disconnect(origin)` (`swarm:manifest-disconnect`) |
//!
//! The design's table names `check`, `decide`, `list` and `revoke`; the
//! reference has no list or revoke, so the ops are its own functions: the
//! three its page path calls and the three its IPC handlers do.
//!
//! - **`check`** runs the legacy and backoff checks, then asks main for the
//!   manifest at the committed URL's `bzz:` address (D6's
//!   `shell.swarm_manifest`, [`super::Need::Manifest`]), and decides from
//!   the bytes main fetched. A site has two files for it (main's #1160):
//!   `swarm-manifest.json` is asked first, and `freedom-manifest.json`
//!   after it, one ask at a time, only where the first is missing or
//!   invalid. Its consent is main's own (`owner: 'page'`):
//!   single-use, never shared, at most 64 waiting. The window checks the
//!   reference makes first (`manifestFetchContext`, `stillAsking`) are
//!   main's, before it calls.
//! - **`decide`**: the token must be a page consent waiting for `key`
//!   (else `Manifest consent expired`); then `live`, main's answer to the
//!   reference's guard (the name still binds and the document still holds
//!   its key: `recheck()` and `holds()`), which main reads just before it
//!   calls, as the reference reads it just before its decision: `false`
//!   spends the consent and answers `{ refused: true }` with nothing
//!   written. Both come before the store is read, so they answer as the
//!   reference's do even while the file and its `.bak` can't be read.
//!
//! **SW-1's hold.** A transaction that would revoke a held site's feed
//! grant (a disconnect, a capability handed back, a manifest gone, or a
//! journal replayed) waits, whole, until no hold defers that revoke: the op
//! is tried first on a copy of the store, its effects recorded and none
//! made, and runs only once none would be deferred. With no hold standing,
//! nothing is tried.

use fc_json::{JsString, JsValue};

use super::{
    Cx, Event, Fetch, Grants, Io, Members, Need, Outcome, Refused, STORE_FULL, Step, Stores,
    Waiting, invalid,
};
use crate::machine::keeper::{ChangeError, Keeper, Ran, STORE_FULL_MESSAGE, Ticket};
use crate::stores::feeds::{FeedChange, FeedStore, Source};
use crate::stores::manifests::{
    self, CheckStep, Effect, Fetched, ManifestError, ManifestFetch, ManifestStore, Owner,
    Projection, Unreadable,
};
use crate::stores::{StoreError, Thrown};
use crate::value::Value;

/// What a write past the manifest store's bound throws (design 0015,
/// Budgets: `store_full`).
pub const MANIFESTS_FULL_MESSAGE: &str = "Swarm manifest store is full";

/// A `swarm.manifest` op.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    Check {
        key: JsString,
        url: JsString,
        eager: bool,
    },
    Decide {
        key: JsString,
        token: JsString,
        outcome: JsString,
        live: bool,
    },
    Release {
        token: JsString,
    },
    Get {
        origin: JsString,
    },
    UseIndividual {
        origin: JsString,
        capability: JsValue,
    },
    Disconnect {
        origin: JsString,
    },
}

impl Op {
    /// Whether it only reads (freedom-core #697): `get`. A check may
    /// project a manifest's grants; the rest write the manifest store.
    pub fn reads(&self) -> bool {
        match self {
            Op::Get { .. } => true,
            Op::Check { .. }
            | Op::Decide { .. }
            | Op::Release { .. }
            | Op::UseIndividual { .. }
            | Op::Disconnect { .. } => false,
        }
    }

    pub(crate) fn parse(op: String, m: Members) -> Result<Op, Refused> {
        let only = |allowed: &[&str]| m.only(&op, allowed);
        Ok(match op.as_str() {
            "check" => {
                only(&["key", "url", "eager"])?;
                Op::Check {
                    key: m.string("key")?,
                    url: m.string("url")?,
                    eager: m.boolean("eager", Some(false))?,
                }
            }
            "decide" => {
                only(&["key", "token", "outcome", "live"])?;
                Op::Decide {
                    key: m.string("key")?,
                    token: m.string("token")?,
                    outcome: m.string("outcome")?,
                    live: m.boolean("live", None)?,
                }
            }
            "release" => {
                only(&["token"])?;
                Op::Release {
                    token: m.string("token")?,
                }
            }
            "get" => {
                only(&["origin"])?;
                Op::Get {
                    origin: m.string("origin")?,
                }
            }
            "use-individual" => {
                only(&["origin", "capability"])?;
                Op::UseIndividual {
                    origin: m.string("origin")?,
                    capability: m.js("capability")?,
                }
            }
            "disconnect" => {
                only(&["origin"])?;
                Op::Disconnect {
                    origin: m.string("origin")?,
                }
            }
            other => return Err(invalid(format!("swarm.manifest has no op {other}"))),
        })
    }
}

/// A running `swarm.manifest` op.
#[derive(Debug, Clone)]
pub(crate) struct Run {
    op: Op,
    phase: Phase,
}

#[derive(Debug, Clone)]
enum Phase {
    Start,
    /// Its checks passed: it runs once no hold defers its transaction.
    Ready,
    /// A check waits for main's fetch of one of the manifest's files.
    Fetching {
        ask: super::AskId,
        fetch: ManifestFetch,
    },
    /// A check has its manifest, and runs once no hold defers what it
    /// decides.
    Fetched {
        fetch: ManifestFetch,
        fetched: Fetch,
    },
}

/// What an op made before any fetch.
enum Made {
    Value(JsValue),
    Fetch(ManifestFetch),
}

impl Run {
    pub(crate) fn new(op: Op) -> Run {
        Run {
            op,
            phase: Phase::Start,
        }
    }

    /// The site whose record the op reads or changes; `None` for
    /// `release`, which reads none.
    pub(crate) fn key(&self) -> Option<&JsString> {
        match &self.op {
            Op::Check { key, .. } | Op::Decide { key, .. } => Some(key),
            Op::Get { origin } | Op::UseIndividual { origin, .. } | Op::Disconnect { origin } => {
                Some(origin)
            }
            Op::Release { .. } => None,
        }
    }

    pub(crate) fn start(&mut self, cx: &mut Cx<'_>, stores: &mut Stores<'_>) -> Step {
        if !matches!(self.phase, Phase::Start) {
            return Step::Ended;
        }
        if let Op::Release { token } = &self.op {
            stores.manifests.release_page_token(token.as_str());
            return done(Ok(JsValue::Undefined));
        }
        // `decidePageManifest`'s checks come before any read of the store:
        // the consents live in memory, as the reference's do.
        if let Op::Decide {
            key, token, live, ..
        } = &self.op
        {
            if !stores
                .manifests
                .page_token_is_for(token.as_str(), key, stores.now_ms)
            {
                return done(Err(Thrown::error("Manifest consent expired")));
            }
            if !live {
                stores.manifests.release_page_token(token.as_str());
                let mut refused = JsValue::Object(Vec::new());
                refused.set("refused", JsValue::Bool(true));
                return done(Ok(refused));
            }
        }
        self.phase = Phase::Ready;
        self.ready(cx, stores)
    }

    pub(crate) fn answer(
        &mut self,
        cx: &mut Cx<'_>,
        ask: super::AskId,
        event: Event,
        stores: &mut Stores<'_>,
    ) -> Step {
        let Phase::Fetching { ask: asked, fetch } = &self.phase else {
            return Step::Ended;
        };
        if *asked != ask {
            return Step::Wait(Waiting::Answers);
        }
        let Event::Manifest(fetched) = event else {
            // An answer of another kind: the swarm thread's mistake.
            return done(Err(Thrown::error("Internal error")));
        };
        // The lookup goes on to the next file (#1160): asked as the first
        // was. Nothing is decided yet, so no hold defers it, and no token's
        // randomness is drawn.
        if let Some(next) = fetch.next(fetched_of(&fetched)) {
            let ask = cx.ask(Need::Manifest {
                url: next.url.clone(),
            });
            self.phase = Phase::Fetching {
                ask: ask.id,
                fetch: next,
            };
            return Step::Asks(vec![ask]);
        }
        self.phase = Phase::Fetched {
            fetch: fetch.clone(),
            fetched,
        };
        self.concluded(stores)
    }

    pub(crate) fn retry(&mut self, cx: &mut Cx<'_>, stores: &mut Stores<'_>) -> Step {
        match self.phase {
            Phase::Ready => self.ready(cx, stores),
            Phase::Fetched { .. } => self.concluded(stores),
            Phase::Fetching { .. } => Step::Wait(Waiting::Answers),
            Phase::Start => Step::Ended,
        }
    }

    /// Whether it is the chrome's `disconnect`, which only takes access
    /// away.
    pub(crate) fn disconnects(&self) -> bool {
        matches!(self.op, Op::Disconnect { .. })
    }

    /// A `disconnect` waiting for SW-1's hold, made now through it
    /// ([`super::Op::through_hold`]). Nothing else is.
    pub(crate) fn through_hold(&mut self, stores: &mut Stores<'_>) -> Step {
        if !matches!(self.phase, Phase::Ready) || !self.disconnects() {
            return Step::Ended;
        }
        if let Err(thrown) = ensure_loaded(stores) {
            return Step::Done(Outcome::Thrown(thrown));
        }
        let now_ms = stores.now_ms;
        let (store, mut world) = split(stores);
        world.through_hold = true;
        match made(&self.op, store, &mut world, now_ms) {
            Ok(Made::Value(value)) => done(Ok(value)),
            Ok(Made::Fetch(_)) => done(Err(Thrown::error("Internal error"))),
            Err(error) => done(Err(thrown(error))),
        }
    }

    /// The op, once no hold defers it.
    fn ready(&mut self, cx: &mut Cx<'_>, stores: &mut Stores<'_>) -> Step {
        if let Err(thrown) = ensure_loaded(stores) {
            return Step::Done(Outcome::Thrown(thrown));
        }
        let op = &self.op;
        let now_ms = stores.now_ms;
        if held(stores, |store, probe| {
            let _ = made(op, store, probe, now_ms);
        }) {
            return Step::Wait(Waiting::Hold);
        }
        let (store, mut world) = split(stores);
        match made(op, store, &mut world, now_ms) {
            Ok(Made::Value(value)) => done(Ok(value)),
            Ok(Made::Fetch(fetch)) => {
                let ask = cx.ask(Need::Manifest {
                    url: fetch.url.clone(),
                });
                self.phase = Phase::Fetching { ask: ask.id, fetch };
                Step::Asks(vec![ask])
            }
            Err(error) => done(Err(thrown(error))),
        }
    }

    /// A check's decision on the manifest main fetched, once no hold
    /// defers it.
    fn concluded(&mut self, stores: &mut Stores<'_>) -> Step {
        let Phase::Fetched { fetch, fetched } = &self.phase else {
            return Step::Ended;
        };
        if let Err(thrown) = ensure_loaded(stores) {
            return Step::Done(Outcome::Thrown(thrown));
        }
        let now_ms = stores.now_ms;
        if held(stores, |store, probe| {
            let _ = store.check_fetched(fetch.clone(), fetched_of(fetched), probe, now_ms, || {
                [0; 24]
            });
        }) {
            return Step::Wait(Waiting::Hold);
        }
        let Some(random) = stores.io.random() else {
            return done(Err(Thrown::error("Internal error")));
        };
        let (store, mut world) = split(stores);
        match store.check_fetched(
            fetch.clone(),
            fetched_of(fetched),
            &mut world,
            now_ms,
            || random,
        ) {
            Ok(CheckStep::Done(value)) => done(Ok(value)),
            // Never: `answer` asked for the next file where the lookup
            // went on, and this answer is the one that ends it.
            Ok(CheckStep::Fetch(_)) => done(Err(Thrown::error("Internal error"))),
            Err(error) => done(Err(thrown(error))),
        }
    }
}

/// The op on `store`, through `world`, up to a check's fetch.
fn made<W: manifests::World<Error = WorldError>>(
    op: &Op,
    store: &mut ManifestStore,
    world: &mut W,
    now_ms: u64,
) -> Result<Made, ManifestError<WorldError>> {
    let value = match op {
        Op::Check { key, url, eager } => {
            return match store.check(key, url.as_str(), *eager, Owner::Page, world, now_ms)? {
                CheckStep::Done(value) => Ok(Made::Value(value)),
                CheckStep::Fetch(fetch) => Ok(Made::Fetch(fetch)),
            };
        }
        Op::Decide { token, outcome, .. } => {
            store.decide(token.as_str(), outcome.as_str(), Owner::Page, world, now_ms)?
        }
        Op::Get { origin } => store.get_record(origin, world)?,
        Op::UseIndividual { origin, capability } => {
            JsValue::Bool(store.use_individual(origin, capability, world, now_ms)?)
        }
        Op::Disconnect { origin } => JsValue::Bool(store.disconnect(origin, world)?),
        Op::Release { token } => {
            store.release_page_token(token.as_str());
            JsValue::Undefined
        }
    };
    Ok(Made::Value(value))
}

fn fetched_of(fetch: &Fetch) -> Fetched<'_> {
    match fetch {
        Fetch::Failed => Fetched::Failed,
        Fetch::Answered { status, body } => Fetched::Answered {
            status: *status,
            body,
        },
    }
}

fn done(answer: Result<JsValue, Thrown>) -> Step {
    Step::Done(match answer {
        Ok(value) => Outcome::Result(Value::from_js(&value)),
        Err(thrown) => Outcome::Thrown(thrown),
    })
}

/// The store loaded, as `loadStore()` loads it at each operation while
/// nothing is: the file, or where it doesn't read as a store its `.bak`
/// copy; a read the OS failed loads nothing ([`Unreadable::Failed`]).
fn ensure_loaded(stores: &mut Stores<'_>) -> Result<(), Thrown> {
    if stores.manifests.is_loaded() {
        return Ok(());
    }
    let file = stores.io.read_manifests();
    let io = &mut *stores.io;
    stores
        .manifests
        .load(&file, || io.read_manifests_backup())
        .map_err(|unreadable| Thrown::error(unreadable.to_string()))
}

/// The user changed a projection a manifest manages (the feed store's
/// report, `detachManagedLater`): the record lets go of it. Like the
/// reference's, it doesn't fail its caller: a store that can't be read or
/// written keeps its record. Whether its transaction ran.
/// The detach of the user's change of `projection` made at `at` in the
/// sites' write order: its transaction is decided there, so a later write
/// of a projection it names (a reconnect, a grant given back) stands
/// (design 0015, D17). What it did: [`super::Detached::Refused`] where it
/// never can run in this process (the grants aren't the core's, or its
/// record's change could never be committed within the store's bound).
pub(crate) fn detach(
    stores: &mut Stores<'_>,
    key: &JsString,
    projection: Projection,
    at: u64,
) -> super::Detached {
    // Nothing runs against the grants' stand-in before they are the
    // core's ([`super::Grants::ready`]), and they won't be in this hello.
    if !stores.grants.ready() {
        return super::Detached::Refused;
    }
    if ensure_loaded(stores).is_err() {
        return super::Detached::Failed;
    }
    let (store, mut world) = split(stores);
    world.at = Some(at);
    match store.detach_managed(key, projection, &mut world) {
        Ok(()) => super::Detached::Done,
        // Refused before its journal was saved: no try will fit.
        Err(ManifestError::Full) => super::Detached::Refused,
        Err(_) => super::Detached::Failed,
    }
}

/// A pending journal replayed and committed ([`super::recover`]):
/// whether it stands, or there was none.
pub(crate) fn recover(stores: &mut Stores<'_>) -> bool {
    recover_after(stores, None)
}

/// [`recover`] ahead of the user's narrowing of site `key`'s `projection`
/// (a feed revoke's, at its admission): the journal, older than it, gives
/// none of it back even where its commit then fails, so a refused revoke
/// leaves the grant as it was rather than turned on.
pub(crate) fn recover_narrowed(
    stores: &mut Stores<'_>,
    key: &JsString,
    projection: Projection,
) -> bool {
    recover_after(stores, Some((key.clone(), projection)))
}

fn recover_after(stores: &mut Stores<'_>, narrowing: Option<(JsString, Projection)>) -> bool {
    ensure_loaded(stores).is_ok() && {
        // A journal waits until the grants its projections write are the
        // core's: replayed against the stand-in, a disconnect would find
        // nothing to remove and still commit.
        if stores.manifests.pending_journal() && !stores.grants.ready() {
            return false;
        }
        let (store, mut world) = split(stores);
        world.hold_back = narrowing;
        store.recover_pending(&mut world).is_ok()
    }
}

/// The user's narrowing that a detach of `projection` makes sure of
/// ([`super::close`]), made again wherever it still grants: each
/// projection it takes back ([`Projection::taken_back`]: its own, a
/// messaging or storage revoke's rule with it, every projection for a
/// disconnect, the feed grant first), as a manifest's own `enabled: false`
/// takes it back, so all but a connection the caller keeps goes.
pub(crate) fn close(stores: &mut Stores<'_>, key: &JsString, projection: Projection, at: u64) {
    let (_, mut world) = split(stores);
    world.through_hold = true;
    for projection in projection.taken_back() {
        // Only where it still grants, and no later write of it stands (a
        // grant given back since): one that finds nothing writes nothing.
        // One whose write fails stands in memory all the same, its file
        // left behind for the caller's settlement.
        if manifests::Reads::superseded(&world, key, projection, at) {
            continue;
        }
        if let Some(effect) = manifests::take_back(&world, key, projection) {
            let _ = manifests::World::apply(&mut world, key, effect, at);
        }
    }
}

/// Whether SW-1's hold would defer a feed-store change [`detach`] makes
/// (a disconnect's revoke of a held site's feed grant, or a journal it
/// replays): tried on a copy, nothing made. A store that can't be read
/// defers nothing (the detach then changes nothing either).
pub(crate) fn detach_held(
    stores: &mut Stores<'_>,
    key: &JsString,
    projection: Projection,
    at: u64,
) -> bool {
    if ensure_loaded(stores).is_err() {
        return false;
    }
    held(stores, |store, probe| {
        probe.at = at;
        let _ = store.detach_managed(key, projection, probe);
    })
}

/// What a manifest change's world fails with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorldError {
    /// A write's text: the file's, a grant's or the feed store's.
    Write(JsString),
    /// The feed store would pass its bound.
    FeedsFull,
    /// SW-1's hold defers the feed-store change: never made, since the op
    /// waited for no hold to defer it.
    Held,
}

/// A manifest error as the caller reads it.
fn thrown(error: ManifestError<WorldError>) -> Thrown {
    match error {
        ManifestError::Thrown(thrown) => thrown,
        ManifestError::Full => Thrown::coded(MANIFESTS_FULL_MESSAGE, STORE_FULL),
        ManifestError::NotLoaded => Thrown::error(Unreadable::Damaged.to_string()),
        ManifestError::World(WorldError::Write(text)) => Thrown::error(text.as_str()),
        ManifestError::World(WorldError::FeedsFull) => {
            Thrown::coded(STORE_FULL_MESSAGE, STORE_FULL)
        }
        ManifestError::World(WorldError::Held) => Thrown::error("Internal error"),
    }
}

/// A projection's feed-store change, if it is one: the manifest's own
/// (`source: 'manifest'`), which reports nothing back.
fn feed_change(key: &JsString, effect: Effect) -> Option<FeedChange> {
    let key = key.clone();
    let source = Source::Manifest;
    match effect {
        Effect::FeedGrant(true) => Some(FeedChange::GrantFeedAccess { key, source }),
        Effect::FeedGrant(false) => Some(FeedChange::RevokeFeedAccess { key, source }),
        Effect::CreateIdentity => {
            let mut options = JsValue::Object(Vec::new());
            options.set("activate", JsValue::Bool(true));
            Some(FeedChange::CreateAppScopedIdentity {
                key,
                options,
                source,
            })
        }
        Effect::Connect
        | Effect::Disconnect
        | Effect::Flag { .. }
        | Effect::Messaging(_)
        | Effect::Storage(_) => None,
    }
}

/// The manifest store, and its world over the swarm thread's other stores.
fn split<'s>(stores: &'s mut Stores<'_>) -> (&'s mut ManifestStore, World<'s>) {
    (
        &mut *stores.manifests,
        World {
            now_ms: stores.now_ms,
            keeper: &mut *stores.keeper,
            grants: &mut *stores.grants,
            io: &mut *stores.io,
            through_hold: false,
            hold_back: None,
            at: stores.at,
        },
    )
}

/// A manifest change's world: the Swarm grants, and the feed store through
/// SW-1's keeper, each written as it changes.
struct World<'s> {
    now_ms: u64,
    keeper: &'s mut Keeper,
    grants: &'s mut dyn Grants,
    io: &'s mut dyn Io,
    /// A narrowing's feed-store change is made through SW-1's hold rather
    /// than deferred: its wait has run out, or it fails a detach closed.
    through_hold: bool,
    /// The user's narrowing about to be made (a feed revoke's, at its
    /// admission, [`recover_narrowed`]): a journal replayed first gives
    /// none of it back, as if it came after.
    hold_back: Option<(JsString, Projection)>,
    /// A detach's place in the sites' write order, its user's change's:
    /// its transaction is decided there ([`detach`]).
    at: Option<u64>,
}

impl manifests::Reads for World<'_> {
    fn connected(&self, key: &JsString) -> bool {
        self.grants.connected(key)
    }

    fn messaging(&self, key: &JsString) -> bool {
        self.grants.messaging(key)
    }

    fn storage(&self, key: &JsString) -> bool {
        self.grants.storage(key)
    }

    fn auto_approve(&self, key: &JsString, capability: manifests::Capability) -> bool {
        self.grants.auto_approve(key, capability)
    }

    fn feeds(&self) -> &FeedStore {
        self.keeper.store()
    }

    fn superseded(&self, key: &JsString, projection: Projection, at: u64) -> bool {
        self.hold_back
            .as_ref()
            .is_some_and(|(held_key, held)| held_key == key && held.takes_back(projection))
            || self.grants.superseded(key, projection, at)
    }
}

impl manifests::World for World<'_> {
    type Error = WorldError;

    fn apply(
        &mut self,
        key: &JsString,
        effect: Effect,
        at: u64,
    ) -> Result<(), ManifestError<WorldError>> {
        let Some(change) = feed_change(key, effect) else {
            return self
                .grants
                .apply(key, effect, at)
                .map_err(|text| ManifestError::World(WorldError::Write(text)));
        };
        // The feed grant written later than this effect was decided (a
        // user's revoke, or grant, since): it stands, checked as it
        // applies, on this thread, which alone writes the feed store.
        let feed_grant = match effect {
            Effect::FeedGrant(enabled) => Some(enabled),
            _ => None,
        };
        if feed_grant.is_some()
            && manifests::Reads::superseded(self, key, Projection::FeedGrant, at)
        {
            return Ok(());
        }
        let stamp = |grants: &mut dyn Grants| {
            if let Some(enabled) = feed_grant {
                grants.stamp(key, Projection::FeedGrant, at, enabled);
            }
        };
        if self.through_hold && matches!(change, FeedChange::RevokeFeedAccess { .. }) {
            let io = &mut *self.io;
            let mut write = |text: &str| io.write_feeds(text);
            let made = self.keeper.apply_through(&change, self.now_ms, &mut write);
            // A narrowing through the hold stands in memory even where its
            // write fails.
            if !matches!(made, Err(ChangeError::Store(_))) {
                stamp(&mut *self.grants);
            }
            return match made {
                Ok(_) => Ok(()),
                Err(ChangeError::Store(StoreError::Thrown(thrown))) => {
                    Err(ManifestError::Thrown(thrown))
                }
                Err(ChangeError::Store(StoreError::Full)) => {
                    Err(ManifestError::World(WorldError::FeedsFull))
                }
                Err(ChangeError::Write(text)) => Err(ManifestError::World(WorldError::Write(text))),
            };
        }
        if self.keeper.defers(&change) {
            return Err(ManifestError::World(WorldError::Held));
        }
        let io = &mut *self.io;
        let mut write = |text: &str| io.write_feeds(text);
        // Not deferred, so made now: the ticket names no caller.
        let ran = self
            .keeper
            .change(Ticket(u64::MAX), change, self.now_ms, &mut write);
        if matches!(ran, Ran::Applied(Ok(_))) {
            stamp(&mut *self.grants);
        }
        match ran {
            Ran::Applied(Ok(_)) => Ok(()),
            Ran::Applied(Err(ChangeError::Store(StoreError::Thrown(thrown)))) => {
                Err(ManifestError::Thrown(thrown))
            }
            Ran::Applied(Err(ChangeError::Store(StoreError::Full))) => {
                Err(ManifestError::World(WorldError::FeedsFull))
            }
            Ran::Applied(Err(ChangeError::Write(text))) => {
                Err(ManifestError::World(WorldError::Write(text)))
            }
            Ran::Deferred => Err(ManifestError::World(WorldError::Held)),
        }
    }

    fn at(&mut self) -> u64 {
        match self.at {
            Some(at) => at,
            None => self.grants.tick(),
        }
    }

    /// The grants' file and the feed store's first, where a narrowing's
    /// failed write left them behind memory ([`Grants::settle`],
    /// [`Keeper::settle`]): the manifest store never commits a change while
    /// a file still holds a grant memory no longer does.
    fn save(&mut self, save: &manifests::Save) -> Result<(), WorldError> {
        self.grants.settle().map_err(WorldError::Write)?;
        let io = &mut *self.io;
        self.keeper
            .settle(&mut |text: &str| io.write_feeds(text))
            .map_err(|error| WorldError::Write(JsString::from(error.to_string())))?;
        self.io.save_manifests(save).map_err(WorldError::Write)
    }
}

/// Whether SW-1's hold would defer a feed-store change `run` makes: `run`
/// on a copy of the manifest store, through a world that records the
/// changes and makes none. Nothing is tried while no hold stands.
fn held(stores: &Stores<'_>, run: impl FnOnce(&mut ManifestStore, &mut Probe<'_>)) -> bool {
    if stores.keeper.holds() == 0 {
        return false;
    }
    let mut copy = stores.manifests.clone();
    let mut probe = Probe {
        keeper: &*stores.keeper,
        grants: &*stores.grants,
        held: false,
        // The op's place, or a new one's: later than every write so far.
        at: stores.at.unwrap_or(u64::MAX),
    };
    run(&mut copy, &mut probe);
    probe.held
}

/// The world of a try: the stores as they stand, read; each effect noted
/// and none made; the first feed-store change the hold defers stops it.
struct Probe<'s> {
    keeper: &'s Keeper,
    grants: &'s dyn Grants,
    held: bool,
    /// The try's place in the sites' write order: a detach's.
    at: u64,
}

impl manifests::Reads for Probe<'_> {
    fn connected(&self, key: &JsString) -> bool {
        self.grants.connected(key)
    }

    fn messaging(&self, key: &JsString) -> bool {
        self.grants.messaging(key)
    }

    fn storage(&self, key: &JsString) -> bool {
        self.grants.storage(key)
    }

    fn auto_approve(&self, key: &JsString, capability: manifests::Capability) -> bool {
        self.grants.auto_approve(key, capability)
    }

    fn feeds(&self) -> &FeedStore {
        self.keeper.store()
    }

    fn superseded(&self, key: &JsString, projection: Projection, at: u64) -> bool {
        self.grants.superseded(key, projection, at)
    }
}

impl manifests::World for Probe<'_> {
    type Error = WorldError;

    fn apply(
        &mut self,
        key: &JsString,
        effect: Effect,
        at: u64,
    ) -> Result<(), ManifestError<WorldError>> {
        // One a later write supersedes is left, and makes nothing.
        if matches!(effect, Effect::FeedGrant(_))
            && self.grants.superseded(key, Projection::FeedGrant, at)
        {
            return Ok(());
        }
        if feed_change(key, effect).is_some_and(|change| self.keeper.defers(&change)) {
            self.held = true;
            return Err(ManifestError::World(WorldError::Held));
        }
        Ok(())
    }

    fn save(&mut self, _: &manifests::Save) -> Result<(), WorldError> {
        Ok(())
    }

    fn at(&mut self) -> u64 {
        self.at
    }
}
