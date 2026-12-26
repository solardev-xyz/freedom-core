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
//! **SW-1's hold** defers no change a manifest makes: its feed grant's
//! revoke goes on through a hold, and the identity it may create is for a
//! site with none, which no signature holds. A `decide` or `use-individual`
//! for a site a change of whose feed identity waits for a hold is refused
//! `busy` (design 0015, D17: the site takes no widening meanwhile).
//!
//! **A decision's enables** go as the daemon lets them (design 0015, D17):
//! one a user's later narrowing came after, or of a journal this process
//! didn't save, is left undone ([`Grants::admits`], [`Grants::apply`]),
//! and a feed grant of a site that owes a disconnect's revoke is made only
//! once that revoke is ([`super::settle_debt`]). A feed revoke its store
//! can't take is owed durably instead ([`Grants::owe_feed`]), so a removal
//! never fails for size.

use fc_json::{JsString, JsValue};

use super::{
    Cx, Event, Fetch, GrantRefusal, Grants, Io, Members, Need, Outcome, Refused, STORE_FULL, Step,
    Stores, Waiting, invalid,
};
use crate::machine::SignKey;
use crate::machine::keeper::{ChangeError, Keeper, STORE_FULL_MESSAGE};
use crate::stores::feeds::{FeedChange, FeedStore, Source};
use crate::stores::manifests::{
    self, CheckStep, Effect, Fetched, Journal, ManifestError, ManifestFetch, ManifestStore, Owner,
    Projection, Skip, Unreadable,
};
use crate::stores::{StoreError, Thrown};
use crate::value::Value;

/// What a write past the manifest store's bound throws (design 0015,
/// Budgets: `store_full`).
pub const MANIFESTS_FULL_MESSAGE: &str = "Swarm manifest store is full";

/// What a manifest change answers while the feed store's last write isn't
/// flushed (design 0015, D17).
pub const FEEDS_UNFLUSHED: &str = "The Swarm feed store's last write isn't on disk yet; try again";

/// What a manifest change of the Swarm grants answers while they can't be
/// read (design 0015, D17).
pub const GRANTS_UNREAD: &str = "The Swarm permissions can't be read yet; try again";

/// What an enable the Swarm grants' file can't take throws (its bound:
/// `store_full`).
pub const GRANTS_FULL_MESSAGE: &str = "Swarm permission store is full";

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
    /// A decision's signer, as the event loop read it before the decision
    /// (design 0015, "The rule's signer"): the feed or signing rule it turns on
    /// covers it, if the site still signs with that key once the decision
    /// has given it its identity.
    signer: Option<Signer>,
}

/// The key a site signs with once a decision has given it its identity
/// ([`FeedStore::manifest_signer`]), and its owner, as the event loop,
/// which holds the vault, read them as it took the decision from main
/// (design 0015, "The rule's signer").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecideSigner {
    pub key: SignKey,
    pub owner: [u8; 20],
}

/// A decision's signer, for its site.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Signer {
    site: JsString,
    key: SignKey,
    owner: [u8; 20],
}

#[derive(Debug, Clone)]
enum Phase {
    Start,
    /// A check waits for main's fetch of one of the manifest's files.
    Fetching {
        ask: super::AskId,
        fetch: ManifestFetch,
    },
    /// Answered, or past the point of asking.
    Done,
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
            signer: None,
        }
    }

    /// A decision's signer ([`DecideSigner`]), for its own site; nothing
    /// for another op.
    pub(crate) fn sign_with(&mut self, signer: DecideSigner) {
        if let Op::Decide { key, .. } = &self.op {
            self.signer = Some(Signer {
                site: key.clone(),
                key: signer.key,
                owner: signer.owner,
            });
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
        // D17: a site a change of whose feed identity waits for a hold
        // takes no decision that may widen it until that change ends.
        if let Op::Decide { key, .. } | Op::UseIndividual { origin: key, .. } = &self.op
            && stores.keeper.waits(key)
        {
            return done(Err(Thrown::coded(super::identities::SITE_WAITS, "busy")));
        }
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
        let Phase::Fetching { fetch, .. } = std::mem::replace(&mut self.phase, Phase::Done) else {
            return Step::Ended;
        };
        concluded(fetch, &fetched, stores)
    }

    /// Whether it is a check, which reads its manifest from main.
    pub(crate) fn checks(&self) -> bool {
        matches!(self.op, Op::Check { .. })
    }

    /// Whether it is a decision on a consent.
    pub(crate) fn is_decide(&self) -> bool {
        matches!(self.op, Op::Decide { .. })
    }

    /// Whether it is a decision that may turn grants on.
    pub(crate) fn decides(&self) -> bool {
        matches!(
            self.op,
            Op::Check { .. } | Op::Decide { .. } | Op::UseIndividual { .. }
        )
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

    /// The op, its checks passed.
    fn ready(&mut self, cx: &mut Cx<'_>, stores: &mut Stores<'_>) -> Step {
        self.phase = Phase::Done;
        // The user's disconnect takes the site's access back first, in the
        // grants and the feed store, so it stands whatever happens to the
        // manifest store's transaction (it can't be read, or its file is
        // full): the record left behind grants nothing (D17).
        if let Op::Disconnect { origin } = &self.op {
            // Its feed grant's revoke owed first, as the event loop's
            // disconnect owes it: a crash between the connection's removal
            // and the feed store's write still makes it.
            // A grant main gave after the disconnect came, run before it
            // (it waited behind the site's earlier manifest op), is the
            // user's later one: neither owed nor taken back (Codex's eighth
            // review of #704).
            let later = stores.grants.rewidened(origin, Projection::FeedGrant);
            if !later
                && (stores.keeper.store().feed_granted_on_file(origin) || !stores.keeper.known())
            {
                stores.grants.owe_feed(origin);
            }
            stores.grants.disconnecting(origin);
            close(stores, origin, Projection::Connection);
        }
        // A user's change refused, its store named, where the OS fails the
        // store's read as it would be made; a read throws the failure, as
        // on main (design 0015).
        if let Err(thrown) = ensure_loaded(stores) {
            return self.unloaded(stores, thrown);
        }
        let op = &self.op;
        let now_ms = stores.now_ms;
        let (store, mut world) = split(stores);
        world.signer = self.signer.as_ref().map(|signer| (signer, false));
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
}

/// A check's decision on the manifest main fetched.
fn concluded(fetch: ManifestFetch, fetched: &Fetch, stores: &mut Stores<'_>) -> Step {
    if let Err(thrown) = ensure_loaded(stores) {
        return Step::Done(Outcome::Thrown(thrown));
    }
    let now_ms = stores.now_ms;
    let Some(random) = stores.io.random() else {
        return done(Err(Thrown::error("Internal error")));
    };
    let (store, mut world) = split(stores);
    match store.check_fetched(fetch, fetched_of(fetched), &mut world, now_ms, || random) {
        Ok(CheckStep::Done(value)) => done(Ok(value)),
        // Never: `answer` asked for the next file where the lookup went
        // on, and this answer is the one that ends it.
        Ok(CheckStep::Fetch(_)) => done(Err(Thrown::error("Internal error"))),
        Err(error) => done(Err(thrown(error))),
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
/// nothing is: the file, or where it isn't readable its `.bak` copy. The
/// grants are told of the journal it holds, or that it holds none (D17).
fn ensure_loaded(stores: &mut Stores<'_>) -> Result<(), Thrown> {
    if stores.manifests.is_loaded() {
        return Ok(());
    }
    let file = stores.io.read_manifests();
    let io = &mut *stores.io;
    stores
        .manifests
        .load(&file, || io.read_manifests_backup())
        .map_err(|unreadable| Thrown::error(unreadable.to_string()))?;
    stores
        .grants
        .journal(match stores.manifests.journal_origin() {
            Some(origin) => Journal::Read(origin),
            None => Journal::None,
        });
    Ok(())
}

/// How an older journal fared before a user's feed change a hold deferred
/// ([`settle`]).
pub(crate) enum Settled {
    /// None pending, or replayed and committed; or the store proven
    /// damaged (neither file reads as a store), as on main; or its replay
    /// waits for the grants to be the core's.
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
/// change of the feed store that a hold deferred ([`Settled`]).
pub(crate) fn settle(stores: &mut Stores<'_>) -> Settled {
    if ensure_loaded(stores).is_err() {
        return match stores.manifests.read_failed() {
            true => Settled::Unread,
            false => Settled::Done,
        };
    }
    if stores.manifests.journal_origin().is_none() || !stores.grants.can_replay() {
        return Settled::Done;
    }
    let (store, mut world) = split(stores);
    match store.recover_pending(&mut world) {
        Ok(()) => Settled::Done,
        Err(ManifestError::World(WorldError::Held)) => Settled::Held,
        Err(_) if stores.io.manifests_unread() => {
            stores.manifests.mark_read_failed();
            Settled::Unread
        }
        Err(error) => Settled::Failed(thrown(error)),
    }
}

/// [`super::detach_ready`]: a file the OS fails to read may be whole, so
/// nothing goes on without it; one that, with its backup, doesn't read as a
/// store is damaged, as on main: a change goes on, and its detach fails.
pub(crate) fn detach_ready(stores: &mut Stores<'_>) -> Result<(), super::Unready> {
    if ensure_loaded(stores).is_err() && stores.manifests.read_failed() {
        return Err(super::Unready::Unread);
    }
    Ok(())
}

/// The user changed a projection a manifest manages (the feed store's
/// report, `detachManagedLater`): the record lets go of it. Like the
/// reference's, it doesn't fail its caller: a store that can't be read or
/// written keeps its record. Whether its transaction ran.
pub(crate) fn detach(stores: &mut Stores<'_>, key: &JsString, projection: Projection) -> bool {
    ensure_loaded(stores).is_ok() && {
        let (store, mut world) = split(stores);
        store.detach_managed(key, projection, &mut world).is_ok()
    }
}

/// A pending journal replayed and committed ([`super::recover`]):
/// whether it stands, or there was none. One the thread can't replay (it
/// doesn't write the Swarm grants) stands ([`ManifestError::Waits`]).
pub(crate) fn recover(stores: &mut Stores<'_>) -> bool {
    ensure_loaded(stores).is_ok() && {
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
    world.stands = true;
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
        // its file left behind for the caller's settlement.
        if let Some(effect) = manifests::take_back(&world, key, projection) {
            let _ = manifests::World::apply(&mut world, key, effect);
        }
    }
}

/// What a manifest change's world fails with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorldError {
    /// A write's text: the file's, a grant's or the feed store's.
    Write(JsString),
    /// The feed store would pass its bound.
    FeedsFull,
    /// The Swarm grants' file would pass its bound.
    GrantsFull,
    /// An enable left undone (D17, [`Skip`]).
    Skipped(Skip),
    /// An enable refused for a reason its caller can act on, `storage`
    /// with the text (D17): a revoke its site owes that can't be made
    /// first, or a feed store not known to be the file's. As past a bound,
    /// it and every later enable of the change are skipped, its removals
    /// made, and the caller hears it.
    Refused(&'static str),
    /// SW-1's hold would defer the feed-store change, which no manifest's
    /// can be (module docs): never made.
    Held,
}

/// A manifest error as the caller reads it.
fn thrown(error: ManifestError<WorldError>) -> Thrown {
    match error {
        ManifestError::Thrown(thrown) => thrown,
        ManifestError::Full => Thrown::coded(MANIFESTS_FULL_MESSAGE, STORE_FULL),
        ManifestError::NotLoaded => Thrown::error(Unreadable::Damaged.to_string()),
        ManifestError::Waits => Thrown::coded(super::identities::JOURNAL_WAITS, "storage"),
        ManifestError::Unread => Thrown::coded(GRANTS_UNREAD, "storage"),
        ManifestError::FeedsUnknown(manifests::UnknownFeeds::Store) => {
            Thrown::coded(crate::machine::keeper::FEEDS_UNKNOWN, "storage")
        }
        ManifestError::FeedsUnknown(manifests::UnknownFeeds::Debts) => {
            Thrown::coded(super::DEBT_WAITS, "storage")
        }
        ManifestError::World(WorldError::Write(text)) => Thrown::error(text.as_str()),
        ManifestError::World(WorldError::FeedsFull) => {
            Thrown::coded(STORE_FULL_MESSAGE, STORE_FULL)
        }
        ManifestError::World(WorldError::GrantsFull) => {
            Thrown::coded(GRANTS_FULL_MESSAGE, STORE_FULL)
        }
        ManifestError::World(WorldError::Refused(text)) => Thrown::coded(text, "storage"),
        ManifestError::World(WorldError::Skipped(_) | WorldError::Held) => {
            Thrown::error("Internal error")
        }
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
            stands: false,
            signer: None,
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
    /// A narrowing made sure of ([`close`]): its feed-store revoke stands
    /// in memory even if its write fails ([`Keeper::apply_through`]).
    stands: bool,
    /// The running decision's signer ([`Run`]'s), and whether the effects
    /// applied now are its own decision's: from the journal it decides
    /// until that journal ends. A journal it replays first (another
    /// decision's, the site's own earlier one included) makes nothing of
    /// it ([`manifests::World::journal`]).
    signer: Option<(&'s Signer, bool)>,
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

    fn feeds_known(&self) -> bool {
        self.keeper.known()
    }

    fn feed_debt(&self, key: &JsString) -> manifests::FeedDebt {
        match self.grants.owes(key) {
            super::Owes::No => manifests::FeedDebt::No,
            super::Owes::Yes => manifests::FeedDebt::Owed,
            super::Owes::Unknown => manifests::FeedDebt::Unknown,
        }
    }
}

impl manifests::World for World<'_> {
    type Error = WorldError;

    fn apply(&mut self, key: &JsString, effect: Effect) -> Result<(), ManifestError<WorldError>> {
        // The feed rule and the signing rule cover the signer the event
        // loop named for the decision, only in its own decision's journal,
        // and only while the site signs with that key now that the decision
        // has given it its identity (design 0015, "The rule's signer"): a
        // decision that made no identity, or another, binds it to none of
        // them.
        if let Effect::Flag {
            capability: capability @ (manifests::Capability::Feeds | manifests::Capability::Signing),
            enabled: true,
        } = effect
        {
            let signer = self
                .signer
                .filter(|(signer, own)| {
                    *own && signer.site == *key
                        && self.keeper.store().active_signer(key) == Some(signer.key)
                })
                .map(|(signer, _)| signer.owner);
            return self
                .grants
                .signed_rule(key, capability, signer)
                .map_err(|refusal| {
                    ManifestError::World(match refusal {
                        GrantRefusal::Write(text) => WorldError::Write(text),
                        GrantRefusal::Full => WorldError::GrantsFull,
                        GrantRefusal::Skipped(skip) => WorldError::Skipped(skip),
                    })
                });
        }
        let Some(change) = feed_change(key, effect) else {
            return self.grants.apply(key, effect).map_err(|refusal| {
                ManifestError::World(match refusal {
                    GrantRefusal::Write(text) => WorldError::Write(text),
                    GrantRefusal::Full => WorldError::GrantsFull,
                    GrantRefusal::Skipped(skip) => WorldError::Skipped(skip),
                })
            });
        };
        // D17: an enable the feed store makes, as the decision's order lets
        // it; a feed grant only once a revoke the site owes is made.
        let enables = match effect {
            Effect::FeedGrant(true) => Some(Projection::FeedGrant),
            Effect::CreateIdentity => Some(Projection::Identity),
            _ => None,
        };
        if let Some(projection) = enables
            && let Some(skip) = self.grants.admits(key, projection)
        {
            return Err(ManifestError::World(WorldError::Skipped(skip)));
        }
        // A debt the site owes is paid first, only if recorded before the
        // decision came: a disconnect after it wins, and its detach
        // follows. One that can't be paid now (or the debts can't be
        // listed) refuses the grant and every later enable, the change
        // committing (it never keeps the journal waiting) and its caller
        // told.
        if effect == Effect::FeedGrant(true) {
            match super::settle_debt(self.keeper, self.grants, self.io, key, self.now_ms) {
                Ok(()) => {}
                Err(super::Paid::Later) => {
                    return Err(ManifestError::World(WorldError::Skipped(Skip::Later)));
                }
                Err(_) => {
                    return Err(ManifestError::World(WorldError::Refused(super::DEBT_WAITS)));
                }
            }
        }
        let revoke = matches!(change, FeedChange::RevokeFeedAccess { .. });
        // A take-back or a removal of a feed grant the user gave after the
        // change came leaves it (Codex's eighth review of #704).
        if revoke && self.grants.rewidened(key, Projection::FeedGrant) {
            return Ok(());
        }
        let io = &mut *self.io;
        let mut write = |text: &str| io.write_feeds(text);
        let made = if self.stands && revoke {
            Some(self.keeper.apply_through(&change, self.now_ms, &mut write))
        } else {
            self.keeper.apply_now(&change, self.now_ms, &mut write)
        };
        match made {
            None => Err(ManifestError::World(WorldError::Held)),
            // While the feed store isn't known to be the file's, a revoke
            // that found no grant in memory is owed all the same (D17).
            Some(Ok(_)) if revoke && !self.keeper.known() => {
                if self.grants.owe_feed(key) {
                    Ok(())
                } else {
                    Err(ManifestError::World(WorldError::Write(JsString::from(
                        super::DEBT_WAITS,
                    ))))
                }
            }
            Some(Ok(_)) => Ok(()),
            // A revoke its store can't take (a hand-made file in a shorter
            // form): owed durably instead, the site's feed access withheld
            // until it is made, so a removal never fails for size.
            Some(Err(ChangeError::Store(StoreError::Full)))
                if revoke && self.grants.owe_feed(key) =>
            {
                Ok(())
            }
            Some(Err(ChangeError::Store(StoreError::Thrown(thrown)))) => {
                Err(ManifestError::Thrown(thrown))
            }
            Some(Err(ChangeError::Store(StoreError::Full))) => {
                Err(ManifestError::World(WorldError::FeedsFull))
            }
            Some(Err(ChangeError::Write(text))) => {
                Err(ManifestError::World(WorldError::Write(text)))
            }
            Some(Err(ChangeError::Unknown)) => Err(ManifestError::World(WorldError::Refused(
                crate::machine::keeper::FEEDS_UNKNOWN,
            ))),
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
        // Written but not flushed is not on disk (Codex's fourth review of
        // #704): the save waits for a flush, as `super::settle` does.
        if self.keeper.unsettled() {
            return Err(WorldError::Write(JsString::from(FEEDS_UNFLUSHED)));
        }
        self.io.save_manifests(save).map_err(WorldError::Write)
    }

    fn journal(&mut self, journal: Journal<'_>) {
        // The decision's own journal: its effects take its signer until the
        // journal ends; a replay's never do.
        if let Some((signer, own)) = self.signer.as_mut() {
            *own = matches!(journal, Journal::Decided(origin) if *origin == signer.site);
        }
        self.grants.journal(journal);
    }

    fn full(error: &WorldError) -> bool {
        matches!(
            error,
            WorldError::FeedsFull | WorldError::GrantsFull | WorldError::Refused(_)
        )
    }

    fn skipped(error: &WorldError) -> Option<Skip> {
        match error {
            WorldError::Skipped(skip) => Some(*skip),
            _ => None,
        }
    }

    fn can_replay(&self) -> bool {
        self.grants.can_replay()
    }

    fn reconnected(&self, key: &JsString) -> bool {
        self.grants.reconnected(key)
    }

    fn rewidened(&self, key: &JsString, projection: Projection) -> bool {
        self.grants.rewidened(key, projection)
    }
}
