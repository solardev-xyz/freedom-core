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
    self, CheckStep, Effect, Fetched, ManifestError, ManifestFetch, ManifestStore, Operation,
    Owner, Projection, Unreadable,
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
    /// Whether it is a user's change of a site's Swarm permissions through
    /// the manifest store, which reads the store first: the chrome's
    /// `disconnect` and `use-individual` (Ask each time), and a `decide`
    /// that is live and whose consent `live_token` says still stands. A
    /// `check`, `get`, `release`, a decide that isn't live, and one whose
    /// consent is gone aren't: they keep their own answers (the consent
    /// checks read no file).
    pub fn user_change(&self, live_token: impl FnOnce(&JsString, &JsString) -> bool) -> bool {
        match self {
            Op::Disconnect { .. } | Op::UseIndividual { .. } => true,
            Op::Decide {
                key, token, live, ..
            } => *live && live_token(token, key),
            Op::Check { .. } | Op::Release { .. } | Op::Get { .. } => false,
        }
    }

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
            // A decide that waited: its consent is checked again first,
            // reading no file, as at its start.
            Phase::Ready if self.consent_gone(stores.manifests, stores.now_ms) => {
                done(Err(Thrown::error("Manifest consent expired")))
            }
            Phase::Ready => self.ready(cx, stores),
            Phase::Fetched { .. } => self.concluded(stores),
            Phase::Fetching { .. } => Step::Wait(Waiting::Answers),
            Phase::Start => Step::Ended,
        }
    }

    /// Whether it is a `decide` whose consent is gone (expired, released,
    /// or for another site): it answers "Manifest consent expired", reading
    /// no file.
    pub(crate) fn consent_gone(&self, manifests: &mut ManifestStore, now_ms: u64) -> bool {
        match &self.op {
            Op::Decide { key, token, .. } => {
                !manifests.page_token_is_for(token.as_str(), key, now_ms)
            }
            _ => false,
        }
    }

    /// Its answer where the store can't be loaded: a user's change refused
    /// while the OS fails the read ([`super::Outcome::Refused`]); else the
    /// load's failure, thrown.
    fn unloaded(&self, stores: &Stores<'_>, thrown: Thrown) -> Step {
        if self.changes_grants() && stores.manifests.read_failed() {
            return Step::Done(Outcome::Refused(super::Unready::Unread));
        }
        Step::Done(Outcome::Thrown(thrown))
    }

    /// Whether it is the chrome's `disconnect` or `use-individual`, or a
    /// live `decide`: a user's change of the site's permissions. (A decide
    /// whose consent is gone ends at its start, reading no file.)
    pub(crate) fn changes_grants(&self) -> bool {
        match &self.op {
            Op::Disconnect { .. } | Op::UseIndividual { .. } => true,
            Op::Decide { live, .. } => *live,
            Op::Check { .. } | Op::Release { .. } | Op::Get { .. } => false,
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
            return self.unloaded(stores, thrown);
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

    /// The op, once no hold defers it: a user's change refused, its store
    /// named, where the OS fails the store's read as it would be made (on
    /// its first start, a retry after a hold, or another start after it
    /// waited); a read throws the failure, as on main.
    fn ready(&mut self, cx: &mut Cx<'_>, stores: &mut Stores<'_>) -> Step {
        if let Err(thrown) = ensure_loaded(stores) {
            return self.unloaded(stores, thrown);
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
/// nothing is: the file, or where it isn't readable its `.bak` copy.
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

/// How an older journal fared before a user's feed change ([`settle`]).
pub(crate) enum Settled {
    /// None pending, or replayed and committed; or the store proven
    /// damaged (neither file reads as a store), as on main; or its replay
    /// waits for the grants to move, which the caller refuses.
    Done,
    /// SW-1's hold would defer a feed-store change of its replay.
    Held,
    /// The OS failed a read the replay needed (the store's load, or the
    /// read of the file its commit copies to `.bak`): the change is
    /// refused, the store unread.
    Unread,
    /// Its replay or commit failed otherwise: the change isn't made.
    Failed(Thrown),
}

/// A pending manifest journal, replayed and committed before a user's
/// change of the feed store ([`Settled`]).
pub(crate) fn settle(stores: &mut Stores<'_>) -> Settled {
    if ensure_loaded(stores).is_err() {
        return match stores.manifests.read_failed() {
            true => Settled::Unread,
            false => Settled::Done,
        };
    }
    if !stores.manifests.pending_journal() || !stores.grants.ready() {
        return Settled::Done;
    }
    if held(stores, |store, probe| {
        let _ = store.recover_pending(probe);
    }) {
        return Settled::Held;
    }
    let (store, mut world) = split(stores);
    match store.recover_pending(&mut world) {
        Ok(()) => Settled::Done,
        Err(_) if stores.io.manifests_unread() => {
            stores.manifests.mark_read_failed();
            Settled::Unread
        }
        Err(error) => Settled::Failed(thrown(error)),
    }
}

/// [`super::detach_ready`].
pub(crate) fn detach_ready(stores: &mut Stores<'_>) -> Result<(), super::Unready> {
    // A file the OS fails to read may be whole: nothing goes on without
    // it. One that, with its backup, doesn't read as a store is damaged,
    // as on main: a change goes on, and its detach fails.
    if ensure_loaded(stores).is_err() {
        return match stores.manifests.read_failed() {
            true => Err(super::Unready::Unread),
            false => Ok(()),
        };
    }
    if stores.manifests.pending_journal() && !stores.grants.ready() {
        return Err(super::Unready::Grants);
    }
    Ok(())
}

/// The user changed a projection a manifest manages (the feed store's
/// report, `detachManagedLater`): the record lets go of it. Like the
/// reference's, it doesn't fail its caller: a store that can't be read or
/// written keeps its record. Whether its transaction ran.
pub(crate) fn detach(
    stores: &mut Stores<'_>,
    key: &JsString,
    projection: Projection,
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
    ensure_loaded(stores).is_ok() && {
        // A journal waits until the grants its projections write are the
        // core's: replayed against the stand-in, a disconnect would find
        // nothing to remove and still commit.
        if stores.manifests.pending_journal() && !stores.grants.ready() {
            return false;
        }
        let (store, mut world) = split(stores);
        store.recover_pending(&mut world).is_ok()
    }
}

/// The user's narrowing that a detach of `projection` makes sure of
/// ([`super::close`]), made again wherever it still grants: the
/// projection taken back as a manifest's own `enabled: false` takes it
/// back. A disconnect takes back every projection a manifest can manage
/// (the feed grant first), so all but a connection the caller keeps goes.
pub(crate) fn close(stores: &mut Stores<'_>, key: &JsString, projection: Projection) {
    let (_, mut world) = split(stores);
    world.through_hold = true;
    let projections: Vec<Projection> = if projection == Projection::Connection {
        std::iter::once(Projection::FeedGrant)
            .chain(Projection::all().filter(|p| *p != Projection::FeedGrant))
            .collect()
    } else {
        vec![projection]
    };
    for projection in projections {
        // Only where it still grants: one that finds nothing writes
        // nothing. One whose write fails stands in memory all the same,
        // its file left behind for the caller's settlement; none is
        // refused for room (a feed revoke is written compact at the feed
        // store's bound), so none is dropped with the grant still on.
        if let Some(effect) = manifests::take_back(&world, key, projection) {
            let _ = manifests::World::apply(&mut world, key, effect);
        }
    }
}

/// Whether site `key`'s `projection` still grants in memory, as a take-back
/// of it would find it ([`close`]): one that didn't change memory (its
/// write refused for room, say) is told apart from one standing in memory
/// whose file awaits settlement.
pub(crate) fn still_grants(
    stores: &mut Stores<'_>,
    key: &JsString,
    projection: Projection,
) -> bool {
    let (_, world) = split(stores);
    manifests::take_back(&world, key, projection).is_some()
}

/// [`close`] of the messaging or the storage grant alone: taken back where
/// it still grants, its automatic-approval rule left as it stands, where
/// the user's revoke no longer owes the rule (the user gave it back since).
/// Any other projection as [`close`] takes it.
pub(crate) fn close_alone(stores: &mut Stores<'_>, key: &JsString, projection: Projection) {
    let capability = match projection {
        Projection::MessagingGrant => manifests::Capability::Messaging,
        Projection::StorageGrant => manifests::Capability::Storage,
        _ => return close(stores, key, projection),
    };
    let (_, world) = split(stores);
    if manifests::take_back(&world, key, projection).is_some() {
        let _ = world.grants.revoke_alone(key, capability);
    }
}

/// Whether SW-1's hold would defer a feed-store change [`detach`] makes
/// (a disconnect's revoke of a held site's feed grant, or a journal it
/// replays): tried on a copy, nothing made. A store that can't be read
/// defers nothing (the detach then changes nothing either).
pub(crate) fn detach_held(stores: &mut Stores<'_>, key: &JsString, projection: Projection) -> bool {
    if ensure_loaded(stores).is_err() {
        return false;
    }
    held(stores, |store, probe| {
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
    /// The permission file would pass its bound ([`super::GRANTS_FULL`]):
    /// nothing changed, in memory too, and no retry gets past it.
    GrantsFull,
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
        ManifestError::World(WorldError::GrantsFull) => {
            Thrown::coded(super::GRANTS_FULL, STORE_FULL)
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

    fn replay_held(&self, origin: &JsString) -> bool {
        self.grants.replay_held(origin)
    }
}

/// The world's reads, the feed store's from a copy a preflight changes.
struct OnCopy<'a, 's> {
    world: &'a World<'s>,
    feeds: &'a FeedStore,
    /// The grants' copy, where the world gives one ([`Grants::dry_run`]).
    grants: Option<&'a dyn Grants>,
}

impl manifests::Reads for OnCopy<'_, '_> {
    fn connected(&self, key: &JsString) -> bool {
        match self.grants {
            Some(grants) => grants.connected(key),
            None => manifests::Reads::connected(self.world, key),
        }
    }

    fn messaging(&self, key: &JsString) -> bool {
        match self.grants {
            Some(grants) => grants.messaging(key),
            None => manifests::Reads::messaging(self.world, key),
        }
    }

    fn storage(&self, key: &JsString) -> bool {
        match self.grants {
            Some(grants) => grants.storage(key),
            None => manifests::Reads::storage(self.world, key),
        }
    }

    fn auto_approve(&self, key: &JsString, capability: manifests::Capability) -> bool {
        match self.grants {
            Some(grants) => grants.auto_approve(key, capability),
            None => manifests::Reads::auto_approve(self.world, key, capability),
        }
    }

    fn feeds(&self) -> &FeedStore {
        self.feeds
    }
}

impl manifests::World for World<'_> {
    type Error = WorldError;

    /// The changes `operations` make, in order, on copies of the feed store
    /// and of the grants, each read from the copies as it stands after the
    /// ones before: one that would pass its store's bound (each
    /// intermediate text checked: the feed store's 16 MiB, the permission
    /// file's 4 MiB and 4,096 sites) refuses the transaction, `store_full`,
    /// before its journal is saved, so no journal is saved that a replay
    /// could never make.
    fn preflight(
        &self,
        key: &JsString,
        operations: &[manifests::Operation],
    ) -> Result<(), ManifestError<WorldError>> {
        let mut feeds = self.keeper.store().clone();
        let mut grants = self.grants.dry_run();
        for operation in operations {
            let effect = manifests::effect_of(
                &OnCopy {
                    world: self,
                    feeds: &feeds,
                    grants: grants.as_deref(),
                },
                key,
                *operation,
            );
            let Some(effect) = effect else {
                continue;
            };
            match feed_change(key, effect) {
                Some(change) => {
                    if let Err(StoreError::Full) = change.apply(&mut feeds, self.now_ms) {
                        return Err(ManifestError::World(WorldError::FeedsFull));
                    }
                }
                None => {
                    if let Some(copy) = grants.as_mut()
                        && let Err(text) = copy.apply(key, effect)
                        && text.as_str() == super::GRANTS_FULL
                    {
                        return Err(ManifestError::World(WorldError::GrantsFull));
                    }
                }
            }
        }
        Ok(())
    }

    fn is_feeds_full(error: &WorldError) -> bool {
        matches!(error, WorldError::FeedsFull)
    }

    fn is_grants_full(error: &WorldError) -> bool {
        matches!(error, WorldError::GrantsFull)
    }

    fn opening(&mut self, origin: &JsString) -> Option<u64> {
        self.grants.opening(origin)
    }

    fn superseded(&self, origin: &JsString, operation: Operation) -> bool {
        self.grants.superseded(origin, operation)
    }

    fn standing(&mut self, origin: Option<&JsString>) {
        self.grants.standing(origin);
    }

    fn replaying(&mut self, replay: Option<(JsString, Option<u64>)>) {
        self.grants.replaying(replay);
    }

    fn apply(&mut self, key: &JsString, effect: Effect) -> Result<(), ManifestError<WorldError>> {
        let Some(change) = feed_change(key, effect) else {
            return self.grants.apply(key, effect).map_err(|text| {
                ManifestError::World(if text.as_str() == super::GRANTS_FULL {
                    WorldError::GrantsFull
                } else {
                    WorldError::Write(text)
                })
            });
        };
        if self.through_hold && matches!(change, FeedChange::RevokeFeedAccess { .. }) {
            let io = &mut *self.io;
            let mut write = |text: &str| io.write_feeds(text);
            return match self.keeper.apply_through(&change, self.now_ms, &mut write) {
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
        match self
            .keeper
            .change(Ticket(u64::MAX), change, self.now_ms, &mut write)
        {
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

    fn replay_held(&self, origin: &JsString) -> bool {
        self.grants.replay_held(origin)
    }
}

impl manifests::World for Probe<'_> {
    type Error = WorldError;

    fn apply(&mut self, key: &JsString, effect: Effect) -> Result<(), ManifestError<WorldError>> {
        if feed_change(key, effect).is_some_and(|change| self.keeper.defers(&change)) {
            self.held = true;
            return Err(ManifestError::World(WorldError::Held));
        }
        Ok(())
    }

    fn save(&mut self, _: &manifests::Save) -> Result<(), WorldError> {
        Ok(())
    }
}
