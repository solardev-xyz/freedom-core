//! `rad.start` and the node's life (design 0008, "Start, stop and
//! reconciliation", "Crashes and restarts" and "Network policy").
//!
//! **`rad.start`** runs on a thread of its own, once, after `rad.reconcile`
//! has succeeded, and answers within 30 s ([`START_DEADLINE`]): past it,
//! `deadline`, and the process ends, as for any failed start step. In order:
//! 1. **the configured targets,** `config.json`'s `preferredSeeds` and
//!    `connect` peers, which the dial gate exempts by exact address. A home
//!    with no `config.json` yet has none: libradicle writes heartwood's
//!    defaults, which name no seed and no peer. The seed book's shipped
//!    seeds are public names, which the policy passes anyway ([`dial`]).
//!    One that doesn't load fails the start in libradicle, with libradicle's
//!    message;
//! 2. **NAT64 discovery,** in `direct` mode, its lease held for the node's
//!    life, so that the gate learns the network's prefixes as freedom-ipfsd's
//!    does. In `socks5` mode the proxy's exit makes every connection, and the
//!    local network's prefixes don't apply;
//! 3. **the routing** ([`dial::routing`]): the service's dial gate, with the
//!    proxy and the onion route of `--network`;
//! 4. **the repository gate,** every repository in the quarantine record
//!    closed as quarantined, for its kind, before the node can fetch,
//!    announce or serve it ("The repository gate");
//! 5. **`keys/radicle` checked again** (0008, "The switch"): anything there
//!    is `key_file_present`;
//! 6. **`Embedded::start_with_key`,** with the key `rad.identity` delivered,
//!    which the start takes: the service keeps no copy of it. The node
//!    listens nowhere, has no control socket, and its default seeding policy
//!    is `block`, whatever `config.json` says ("Seeding and serving"). Its
//!    inventory mode is the `inventory` param's ([`Inventory`]), passed
//!    every time, so `config.json`'s `node.inventory` never decides it.
//!    libradicle's failure is `start_failed`, with its message.
//!
//! The reply is `{ did, nid, alias, inventory }`: the profile's alias, which
//! the `alias` param sets only on a home that has none yet, and the
//! inventory mode the node was started with.
//!
//! **Re-signed repositories are announced by the node itself:** heartwood's
//! start queues a refs announcement for each seeded repository whose signed
//! refs changed while the node was stopped, so those `rad.reconcile`
//! re-signed are among them.
//!
//! **The node's watch** ([`WATCH_INTERVAL`]): a thread asks
//! `Embedded::node_alive` once a second. A node thread that ends while the
//! node should run ends the process: `node_down`, exit 70, a crash, which
//! main restarts. heartwood's own panics are caught by nothing, so this is
//! how the service learns of them. It only tries the node's lock, never
//! waiting for it under the phase's lock: while work holds the node
//! exclusively, it asks again at the next interval.
//!
//! **The watch also counts the node's peers** for `rad.stats`
//! ([`crate::stats`]), which is answered on the reader thread and so can't
//! ask heartwood itself: heartwood answers its sessions only through its
//! reactor, and may take any time to. Each interval, once the node is found
//! alive, the watch holds the node shared, trying its lock as above, and
//! asks `Embedded::connected_peers_within`, waiting up to [`LOOK_WITHIN`]
//! for the node's reactor (#340); the count is published for `rad.stats`
//! ([`Node::view`]), kept when the look is skipped, and unknown after one
//! that failed or wasn't answered in time. While a call waits on the
//! reactor past its bound, the look asks nothing and the count is unknown:
//! a reactor that doesn't answer gets at most one call from the watch. A
//! clone's call past its clone's budget doesn't count ([`wedged`]): a
//! clone's fetch is answered only once heartwood's fetch ends, behind
//! another of the same peer's or still running, which says nothing of the
//! reactor, and the look's own call finds a reactor that doesn't answer. The
//! look is marked under the phase's lock, then made
//! outside it, so the phase's lock is never held while heartwood answers,
//! and the stop, which takes the node out of the phase under that lock,
//! waits for a look already under way before it asks the node to stop
//! ([`Node::stop`]).
//!
//! **The pools open with the node** ([`crate::pools`]): just before
//! `rad.start`'s reply, so main's first request after it is admitted.
//!
//! **Pooled work reaches the node through its lock** ([`Node::handle`]):
//! 0008's shared lock on the node ("Pools and budgets"). Work takes it
//! shared, as reads (`seeders` among them), the COB writes,
//! `rad.remove_repo` and the online repair's units ([`crate::repair`]) do:
//! libradicle's calls for them take `&self`. `rad.unseed` takes it
//! exclusively, as libradicle's `unseed_repo` takes `&mut self`, and so
//! does the stop, to ask the node to stop. Work gets the node only while it
//! runs, and lets go of it as its work returns.
//!
//! **The calls that wait on the node's reactor wait within a bound**
//! (#340, #363), each with the request's deadline left, taken once the
//! call holds the node (the watch's look, with [`LOOK_WITHIN`]): a call
//! that waited for the node past its deadline, behind an exclusive holder,
//! asks nothing, and lets go of the node at once ([`ByDeadline::Past`]).
//! Each is:
//! - `rad.read`'s `status` and `node_info`, and the watch's look: libradicle's
//!   `connected_peers_within` (`sessions`);
//! - `rad.read`'s `seeders`, `repo_meta` and `repos_meta`:
//!   `seeders_within` (`seeds_for`);
//! - `rad.write`'s COB writes: their `_within` forms, whose announcement
//!   waits (`announce_refs_for`);
//! - `rad.unseed`: `unseed_repo_within` (`unseed`);
//! - `rad.remove_repo`: `remove_quarantined_within`, whose unseed waits
//!   (`unseed`);
//! - `rad.clone`: libradicle's clone, each of whose steps waits within what
//!   is left of the clone's budget, not the node's lock, which the clone
//!   doesn't hold ([`crate::network`]): its seed (`seed`), `seeds_for`,
//!   `sessions` and each fetch (`fetch`). They have a cap of their own,
//!   `CLONE_WAIT_LIMIT` (16), past which a clone's step isn't sent
//!   (`CloneBusy`), so clones never take the other calls' places.
//!
//! heartwood's handle waits for its reactor with no bound, so a reactor that
//! never answered held the call, and the node's lock with it, for good, and
//! so every `rad.unseed` and the stop behind it. Now the call returns at its
//! bound, `NodeDeadline`, and lets go of the node; libradicle goes on
//! waiting for the answer on a thread of its own, and lists the call
//! ([`waiting`]). While `NODE_WAIT_LIMIT` calls wait, a call isn't sent
//! (`NodeBusy`). A read answers either `deadline`. `rad.unseed` and
//! `rad.remove_repo` answer a `NodeDeadline` `outcome_unknown`, as the
//! unseed was sent, and a `NodeBusy` `deadline`, as nothing was
//! ([`crate::writes`], [`crate::quarantine`]). A COB write answers every
//! error of its announcement `outcome_unknown`, never `deadline`: the change
//! is committed before it's announced. The service also lists its own calls
//! while they wait within their bounds ([`NodeCalls`]): the stop names
//! those when work holds the node exclusively, or waits to, so that
//! libradicle's list can't be read.
//!
//! **A thread holds the node at most once** ([`Held`]). std's lock makes a
//! new shared hold wait behind an exclusive one that waits, on every
//! platform (Linux's and Windows' futex lock, and the queue lock
//! elsewhere). So work that took the node again while it held it would
//! wait behind `rad.unseed` waiting for its first hold: neither would ever
//! go on, nor the reads behind them, and the stop's drain wouldn't
//! complete (#338). Each step of a read takes the node and lets go of it
//! before the next. A build with the test hooks panics where a thread
//! takes the node while it holds it, before it waits for the lock
//! ([`testhooks::Holding`]), so the tests find such a step without a
//! writer to meet it.
//!
//! **The stop** ([`Node::stop`], at the connection's end), within 3 s
//! ([`SHUTDOWN_WITHIN`]), inside the connection's 5 s exit:
//! 1. the pools are fenced and drained (0008: "the service fences new work,
//!    answers waiting requests `stopped`"): queued requests are answered
//!    `stopped`, running ones cancelled, and their threads waited for;
//! 2. the node is asked to stop, and waited for in the time left. A
//!    complete drain leaves no work holding the node, so the stop takes its
//!    lock at once, once the watch's look at its peers, if one is under
//!    way, has let go of it, which it waits for in that time. Work still
//!    running past the drain may hold it, or a look past that time: the
//!    stop never waits for it, and asks nothing ([`unasked`]). The node then
//!    stops as that work lets go of it, or with the process.
//!
//! A stop that doesn't prove the node stopped cleanly (`Unproven`: an
//! incomplete drain, or a node that didn't stop in time) logs the calls
//! still waiting on its reactor with its error ([`waiting`]): a wedged
//! reactor's calls are named, with how long each has waited, whether its
//! caller stopped waiting at its bound (#340), and whether a clone made it
//! (`clone`). A clone's `fetch` listed is one heartwood still holds, queued
//! or running, so storage may still change (#612).
//!
//! **How the node ended is one decision,** whichever of the watch and the
//! stop comes first:
//! - **Both decide under the phase's lock.** The watch marks a node whose
//!   thread has ended `Down`; the stop takes the node out of the phase.
//! - **libradicle records who asked the node to stop.** Every stop call of
//!   its `Embedded` records its request, and `Embedded::shutdown_within`'s
//!   `Shutdown` says, from the same check that sends its own:
//!   `Asked::ThisCall` if it was the first to ask, while the node's thread
//!   ran; `Asked::Earlier` if a stop call had asked before; `Asked::Never`
//!   if the thread had ended before any asked. The service makes its stop
//!   calls only through [`Running::ask_stop`], holding the node
//!   exclusively, and only where no other thread can ask it: under the
//!   phase's lock, or once the stop has taken the node out of the phase.
//!   Work holds the node only shared, and never asks it. Dropping a node
//!   asks too, but only one the phase never held, or after the stop: its
//!   last holder drops it, the stop or, past an incomplete drain, the work
//!   that still held it. So a stop that finds
//!   `Asked::ThisCall` is the first to ask the node, and the only one.
//! - **heartwood's run ends `Ok` only once it was asked to stop** (its
//!   `Runtime::run` at the pinned commit). Its reactor ends on its
//!   controller's `Shutdown`, on a fatal error of heartwood's service, which
//!   the run returns, or on a panic, which is an error too. libradicle asks
//!   through that controller only from its own stop calls. The node has no
//!   control socket, and libradicle sends its signal channel nothing.
//!
//! So a node that ended, or began to stop, behind the stop is `node_down`,
//! exit 70, with the marker kept, whichever thread finds it. The watch finds
//! a thread that has ended. The stop finds `Asked::Earlier` or
//! `Asked::Never`, or a thread that ended with an error
//! (`ThreadEnd::Failed`), which is how a node that ended by itself always
//! ends. libradicle reports the thread's end apart from the home, so a name
//! lookup that still holds the home past the deadline doesn't hide it.
//! - **Whoever finds the node down claims exit 70 itself.** The watch fails
//!   the connection only after it has published `Down` and let go of the
//!   lock, so a stop that takes a `Down` node fails it too: otherwise a
//!   watch held up between the two would let the stop's teardown end 0.
//!   `Connection::fail` is idempotent, and 70, once set, stays.
//!
//! **The dirty marker is cleared only after a proven clean stop**
//! ("Reconciliation"): `rad.shutdown` ended the connection; the pools'
//! drain was complete before the node's stop, so every pool thread ended,
//! and no write is queued or running; every write of this run that passed
//! its mutation start without a proven outcome has had its repository
//! repaired or quarantined online since ([`Pools::uncertain`],
//! [`crate::repair`]); and the stop's `Shutdown` is
//! `Asked::ThisCall`, `ThreadEnd::Stopped` and `HomeLock::Released`, within
//! the time the drain left. So the node stopped because this stop asked
//! it, it let go of its home, and heartwood's workers have finished their
//! fetches. A node down behind the stop is `node_down` whatever the drain;
//! otherwise an incomplete drain leaves the stop unproven. Anything else
//! leaves the marker, and the next start runs the full repair.
//!
//! **A clone cut off this run** ([`crate::network`]) doesn't keep the
//! marker after a proven clean stop: its repository alone is uncertain
//! ([`Pools::cut_off`]). The steps libradicle let go of went on in
//! heartwood, and have ended by now, but a fetch heartwood ended early can
//! have left that repository partial: heartwood writes a fetch's refs one
//! at a time, and installs a first clone before its identity's head, its
//! canonical refs and its COB cache rows. So the stop records those
//! repositories, durably, in `node/dirty-repositories`
//! ([`marker::add_repositories`]), and only then removes the marker; the
//! next start repairs them alone ([`crate::reconcile`]). A record that
//! can't be written keeps the marker.

use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
    TryLockError,
};
use std::time::{Duration, Instant};

use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_service::conn::{Connection, End};
use fc_service::network::NetworkPolicy;
use fc_service::{Exit, log};
use freedom_ipfs_addr::Nat64State;
use radicle::node::config::{ConnectAddress, DefaultSeedingPolicy, InventoryMode};
use radicle::node::gate::{self, RepoGate, RepoState};
use radicle::prelude::RepoId;
use radicle::storage::git::reconcile::quarantine::{self, Quarantine};
use serde::Deserialize;
use serde_json::json;

use crate::pools::Pools;
use crate::{dial, identity, marker, nat64, stats, testhooks};

/// `rad.start`'s bound (0008, "Bounds").
pub const START_DEADLINE: Duration = Duration::from_secs(30);

/// How long the stop takes, the pools' drain and then the node's: inside
/// the connection's 5 s exit, with room for the marker's removal and the
/// final replies.
pub const SHUTDOWN_WITHIN: Duration = Duration::from_secs(3);

/// How often the node's watch asks whether the node thread runs.
pub const WATCH_INTERVAL: Duration = Duration::from_secs(1);

/// How long the watch's look at the node's peers waits for its reactor
/// (see the module's doc): one interval, inside the stop's time, which
/// waits for a look under way.
pub const LOOK_WITHIN: Duration = WATCH_INTERVAL;

/// The node's default seeding policy, over `config.json`'s: a repository is
/// seeded only by an explicit policy (0008, "Seeding and serving").
/// libradicle's listings read the same (`crate::reads`' identity cap
/// reads it as they do).
pub const SEEDING: DefaultSeedingPolicy = DefaultSeedingPolicy::Block;

/// The quarantine record's page, as the start reads it.
const PAGE: usize = 64;

/// The node under its lock (see the module's doc).
type Shared = Arc<RwLock<libradicle::Embedded>>;

/// A running node, and what runs with it.
struct Running {
    embedded: Shared,
    /// The service's calls waiting on the node's reactor within their
    /// bounds ([`NodeCalls`]).
    calls: NodeCalls,
    /// The host's half of the node's repository gate: quarantine's removal
    /// opens a repository it removed through it, and the online repair
    /// closes and opens them, through [`Handle`].
    repositories: RepoGate,
    /// NAT64 discovery, running while its lease is held: `direct` mode's,
    /// for the node's life (`rad.stats` reports it).
    nat64: Option<(nat64::Discovery, nat64::Lease)>,
}

impl Running {
    /// The node, shared. A poisoned lock still holds a whole node: the
    /// stop never panics holding it, and `rad.unseed`'s call that unwinds
    /// leaves the node as any call does.
    fn node(&self) -> RwLockReadGuard<'_, libradicle::Embedded> {
        self.embedded.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks the node to stop, and waits up to `within` for it
    /// (`Embedded::shutdown_within`): the one place the service asks.
    /// libradicle records the request, and the outcome says who asked
    /// first (see the module's doc). `None`, with nothing asked, while work
    /// holds the node: the lock is only tried, never waited for.
    fn ask_stop(&mut self, within: Duration) -> Option<libradicle::Shutdown> {
        match self.embedded.try_write() {
            Ok(mut node) => Some(node.shutdown_within(within)),
            Err(TryLockError::Poisoned(poisoned)) => {
                Some(poisoned.into_inner().shutdown_within(within))
            }
            Err(TryLockError::WouldBlock) => None,
        }
    }

    /// Whether the node's thread still runs, if no one holds the node
    /// exclusively: `None` otherwise. Never waits.
    fn alive(&self) -> Option<bool> {
        match self.embedded.try_read() {
            Ok(node) => Some(node.node_alive()),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner().node_alive()),
            Err(TryLockError::WouldBlock) => None,
        }
    }
}

/// The running node, as pooled work reaches it ([`Node::handle`]).
#[derive(Clone)]
pub struct Handle {
    embedded: Shared,
    calls: NodeCalls,
    /// The host's half of the node's repository gate.
    pub repositories: RepoGate,
}

impl Handle {
    /// The node, shared (see the module's doc): never while this thread
    /// holds it.
    pub fn node(&self) -> Held<RwLockReadGuard<'_, libradicle::Embedded>> {
        let holding = testhooks::Holding::take();
        Held {
            guard: self.embedded.read().unwrap_or_else(PoisonError::into_inner),
            _holding: holding,
        }
    }

    /// The node, exclusively: once every other holder has let go of it,
    /// and never while this thread holds it. A panic holding it poisons
    /// the lock; the node stays whole, as any call that unwinds leaves it.
    pub fn node_mut(&self) -> Held<RwLockWriteGuard<'_, libradicle::Embedded>> {
        let holding = testhooks::Holding::take();
        Held {
            guard: self
                .embedded
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            _holding: holding,
        }
    }

    /// The node's connected peers, holding it shared, its reactor waited
    /// for until `deadline` (see the module's doc): `NodeDeadline` at it,
    /// and `NodeBusy`, with nothing sent, while too many calls wait. The
    /// time left is taken once the node is held: a call that waited for the
    /// node past `deadline`, behind an exclusive holder, asks nothing
    /// ([`ByDeadline::Past`]).
    pub fn connected_peers_by(&self, deadline: Instant) -> Result<usize, ByDeadline> {
        let node = self.node();
        let within = left(deadline)?;
        let _call = self.calls.enter("sessions");
        Ok(node.connected_peers_within(within)?)
    }

    /// The number of nodes known to seed `rid`, holding the node shared,
    /// its reactor waited for until `deadline`, as
    /// [`Handle::connected_peers_by`].
    pub fn seeders_by(
        &self,
        rid: radicle::prelude::RepoId,
        deadline: Instant,
    ) -> Result<usize, ByDeadline> {
        let node = self.node();
        let within = left(deadline)?;
        let _call = self.calls.enter("seeds_for");
        Ok(node.seeders_within(rid, within)?)
    }

    /// Lists `call` among the service's calls waiting on the node's reactor
    /// until the returned place drops: for a call made on the node this
    /// thread holds (`rad.unseed`'s, `rad.remove_repo`'s and the COB
    /// writes', see the module's doc).
    pub fn waiting_call(&self, call: &'static str) -> NodeCall {
        self.calls.enter(call)
    }
}

/// Why a call through [`Handle`] that waits on the node's reactor by a
/// deadline has no answer.
#[derive(Debug)]
pub enum ByDeadline {
    /// libradicle's error: `NodeDeadline` and `NodeBusy` among them.
    Node(libradicle::Error),
    /// The deadline passed while the call waited for the node: nothing was
    /// asked.
    Past,
}

impl From<libradicle::Error> for ByDeadline {
    /// Out of memory ends the process first ([`crate::oom`]).
    fn from(error: libradicle::Error) -> Self {
        crate::oom::check(&error);
        ByDeadline::Node(error)
    }
}

/// The time left until `deadline`, taken with the node held: none,
/// [`ByDeadline::Past`], at or past it.
fn left(deadline: Instant) -> Result<Duration, ByDeadline> {
    let within = deadline.saturating_duration_since(Instant::now());
    if within.is_zero() {
        return Err(ByDeadline::Past);
    }
    Ok(within)
}

/// The service's calls waiting on the node's reactor, each within its
/// bound, by name (see the module's doc): listed from just before
/// libradicle's call until it returns, whatever it returns. libradicle's
/// own list (`Embedded::waiting_on_node`) also holds the calls whose callers
/// stopped waiting at their bounds, but it can be read only through the
/// node's lock.
#[derive(Clone, Default)]
pub struct NodeCalls(Arc<Mutex<Calls>>);

#[derive(Default)]
struct Calls {
    next: u64,
    waiting: Vec<(u64, &'static str, Instant)>,
}

/// A call's place in [`NodeCalls`], given up as it drops.
pub struct NodeCall {
    calls: NodeCalls,
    id: u64,
}

impl Drop for NodeCall {
    fn drop(&mut self) {
        self.calls.lock().waiting.retain(|(id, ..)| *id != self.id);
    }
}

impl NodeCalls {
    fn lock(&self) -> MutexGuard<'_, Calls> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enter(&self, call: &'static str) -> NodeCall {
        let id = {
            let mut calls = self.lock();
            calls.next += 1;
            let id = calls.next;
            calls.waiting.push((id, call, Instant::now()));
            id
        };
        NodeCall {
            calls: self.clone(),
            id,
        }
    }

    /// The calls listed, oldest first, with how long each has waited.
    fn waiting(&self) -> Vec<(&'static str, Duration)> {
        self.lock()
            .waiting
            .iter()
            .map(|(_, call, since)| (*call, since.elapsed()))
            .collect()
    }
}

/// The node as work holds it through [`Handle`], shared or exclusively:
/// its lock's guard, and the thread's one hold (see the module's doc).
pub struct Held<G> {
    guard: G,
    _holding: testhooks::Holding,
}

impl<G: Deref> Deref for Held<G> {
    type Target = G::Target;

    fn deref(&self) -> &G::Target {
        &self.guard
    }
}

impl<G: DerefMut> DerefMut for Held<G> {
    fn deref_mut(&mut self) -> &mut G::Target {
        &mut self.guard
    }
}

/// Where the node stands.
enum Phase {
    /// No `rad.start` yet.
    Waiting,
    /// `rad.start` is running.
    Starting,
    /// The node runs.
    Running(Running),
    /// The node thread ended while the node should run: the process is
    /// ending (`node_down`).
    Down(Running),
    /// The start failed or passed its deadline, or the connection ended:
    /// nothing starts again in this process.
    Over,
}

/// What `rad.start` needs.
pub struct Start {
    pub home: PathBuf,
    pub alias: String,
    pub inventory: Inventory,
    pub network: NetworkPolicy,
    pub key: libradicle::HostKey,
}

/// `rad.start`'s `inventory` (0008, "Seeding and serving"): whether the node
/// announces the repositories it seeds. The service's own names, so that
/// what `rad.start` takes is exactly these two, whatever heartwood's
/// `InventoryMode` comes to name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Inventory {
    /// As Radicle works, and the default: the node's signed inventory lists
    /// the repositories it seeds, its subscription filter names them, and
    /// it announces the refs it fetches.
    #[default]
    Announce,
    /// "Don't announce what I seed", the user's setting: heartwood's
    /// `InventoryMode::None`, with libradicle's `relay: never`. The node
    /// sends an empty signed inventory, so peers drop the routes an earlier
    /// one gave them; a subscription filter that matches every repository;
    /// no refs announcement after a fetch; and no other node's
    /// announcement. It still announces the refs of its own writes, which
    /// name the repository written to, and serves a repository it seeds to
    /// a peer that asks for it by its RID.
    None,
}

impl Inventory {
    /// The name `rad.start` takes, and its reply echoes.
    pub fn name(self) -> &'static str {
        match self {
            Self::Announce => "announce",
            Self::None => "none",
        }
    }

    /// heartwood's mode, which the start hands libradicle.
    fn mode(self) -> InventoryMode {
        match self {
            Self::Announce => InventoryMode::Announce,
            Self::None => InventoryMode::None,
        }
    }
}

/// The node, from `rad.start` to the stop.
pub struct Node {
    phase: Mutex<Phase>,
    /// Notified when the phase changes: the start's deadline and the node's
    /// watch wait on it.
    changed: Condvar,
    /// The pools, opened as the node runs and drained before it stops.
    pools: Arc<Pools>,
    /// The node's connected peers, as the watch last counted them
    /// ([`NO_COUNT`] until it has, and after a count that failed).
    peers: AtomicU64,
    /// Whether the watch is looking at the node's peers, holding it shared
    /// (see the module's doc).
    looking: Mutex<bool>,
    /// Notified as a look ends.
    looked: Condvar,
}

/// [`Node::peers`] with no count.
const NO_COUNT: u64 = u64::MAX;

/// What the stop logs when it couldn't ask the node: work still held it
/// past the drain.
const WORK_HELD: &str = "work was still running";

/// The same, after a complete drain: the watch's look at the peers still
/// held it.
const LOOK_HELD: &str = "the node's watch was still counting its peers";

impl Node {
    pub fn new(pools: Arc<Pools>) -> Self {
        Self {
            phase: Mutex::new(Phase::Waiting),
            changed: Condvar::new(),
            pools,
            peers: AtomicU64::new(NO_COUNT),
            looking: Mutex::new(false),
            looked: Condvar::new(),
        }
    }

    fn lock_looking(&self) -> MutexGuard<'_, bool> {
        self.looking.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// What `rad.stats` reports of the node ([`crate::stats`]): its phase;
    /// while one runs, whether its thread still runs, the lock only tried,
    /// never waited for; the watch's last count of its peers; and NAT64
    /// discovery's stats, while its lease is held, each list read to its
    /// bound. The phase's lock, which nothing holds while it waits, is held
    /// only for the phase, the tried liveness and a handle on discovery;
    /// discovery is read after it is let go of.
    pub fn view(&self) -> stats::NodeView {
        let (name, alive, discovery) = {
            let phase = self.lock();
            let (name, running) = match &*phase {
                Phase::Waiting => (stats::Phase::Waiting, None),
                Phase::Starting => (stats::Phase::Starting, None),
                Phase::Running(running) => (stats::Phase::Running, Some(running)),
                Phase::Down(running) => (stats::Phase::Down, Some(running)),
                Phase::Over => (stats::Phase::Stopped, None),
            };
            let discovery = running
                .and_then(|running| running.nat64.as_ref())
                .map(|(discovery, _)| discovery.clone());
            (name, running.and_then(Running::alive), discovery)
        };
        stats::NodeView {
            phase: name,
            alive,
            peers: self.peers(),
            nat64: discovery
                .map(|discovery| discovery.stats(stats::NAT64_PREFIXES, stats::NAT64_FAILURES)),
        }
    }

    /// The watch's last count of the node's peers.
    fn peers(&self) -> Option<usize> {
        let peers = self.peers.load(Ordering::Acquire);
        (peers != NO_COUNT).then(|| usize::try_from(peers).unwrap_or(usize::MAX))
    }

    /// The watch's look at the node's peers (see the module's doc), which
    /// the watch marked under the phase's lock, and makes without it: the
    /// count published, then the look's end. The node is let go of before
    /// that end, so a stop that waited for it is never left a holder of the
    /// node but its own.
    fn look(&self, embedded: Shared, calls: &NodeCalls) {
        let looked = count(&embedded, calls);
        drop(embedded);
        let counted = counted(self.peers(), looked);
        // A count can't reach `NO_COUNT`: no node holds 2^64 - 1 sessions.
        let stored = counted.map_or(NO_COUNT, |peers| {
            u64::try_from(peers).map_or(NO_COUNT - 1, |peers| peers.min(NO_COUNT - 1))
        });
        self.peers.store(stored, Ordering::Release);
        *self.lock_looking() = false;
        self.looked.notify_all();
    }

    /// Waits until no look at the peers holds the node, at most until
    /// `deadline`: whether none does.
    fn looks_ended(&self, deadline: Instant) -> bool {
        let mut looking = self.lock_looking();
        while *looking {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            looking = match self.looked.wait_timeout(looking, left) {
                Ok((looking, _)) => looking,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        true
    }

    fn lock(&self) -> MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The running node, for pooled work: `None` unless it runs. The work
    /// holds it until it returns, never longer (see the module's doc).
    pub fn handle(&self) -> Option<Handle> {
        match &*self.lock() {
            Phase::Running(running) => Some(Handle {
                embedded: running.embedded.clone(),
                calls: running.calls.clone(),
                repositories: running.repositories.clone(),
            }),
            Phase::Waiting | Phase::Starting | Phase::Down(_) | Phase::Over => None,
        }
    }

    /// Admits `rad.start`, once: `false` for a second.
    pub fn admit(&self) -> bool {
        let mut phase = self.lock();
        if !matches!(*phase, Phase::Waiting) {
            return false;
        }
        *phase = Phase::Starting;
        true
    }

    /// Runs the admitted start of request `id` on a thread of its own, and
    /// its deadline on another; whichever settles first answers.
    pub fn start(self: &Arc<Self>, conn: &Connection, id: u64, start: Start) {
        let deadline = Instant::now() + testhooks::start_deadline(START_DEADLINE);
        let timer = {
            let (node, conn) = (self.clone(), conn.clone());
            std::thread::Builder::new()
                .name("start-deadline".into())
                .spawn(move || node.expire(&conn, id, deadline))
        };
        let inventory = start.inventory;
        let worker = timer.is_ok().then(|| {
            let (node, conn) = (self.clone(), conn.clone());
            std::thread::Builder::new()
                .name("start".into())
                .spawn(move || {
                    let outcome = fc_service::panic::with_kind(
                        fc_service::panic::TaskKind::named("start"),
                        || run(start),
                    );
                    match outcome {
                        Ok(running) => node.started(&conn, id, running, inventory),
                        Err(error) => node.failed(&conn, id, &error),
                    }
                })
        });
        if !matches!(worker, Some(Ok(_))) {
            self.failed(
                conn,
                id,
                &ErrorBody::new(ErrorCode::Internal, "Internal error"),
            );
        }
    }

    /// The start's deadline: `deadline` unless it settled first.
    fn expire(&self, conn: &Connection, id: u64, deadline: Instant) {
        let mut phase = self.lock();
        while matches!(*phase, Phase::Starting) {
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                *phase = Phase::Over;
                drop(phase);
                self.changed.notify_all();
                return crate::service::fail_start(
                    conn,
                    id,
                    &ErrorBody::new(
                        ErrorCode::Deadline,
                        "the node didn't start within its deadline",
                    ),
                );
            };
            phase = match self.changed.wait_timeout(phase, left) {
                Ok((phase, _)) => phase,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    /// The start failed: its answer, then the process ends, unless the
    /// deadline answered first.
    fn failed(&self, conn: &Connection, id: u64, error: &ErrorBody) {
        {
            let mut phase = self.lock();
            if !matches!(*phase, Phase::Starting) {
                return;
            }
            *phase = Phase::Over;
        }
        self.changed.notify_all();
        crate::service::fail_start(conn, id, error);
    }

    /// The node runs, started with `inventory`: the reply, and its watch.
    /// Past the deadline, or once the connection has ended, it is stopped
    /// instead.
    fn started(
        self: &Arc<Self>,
        conn: &Connection,
        id: u64,
        mut running: Running,
        inventory: Inventory,
    ) {
        let mut phase = self.lock();
        if !matches!(*phase, Phase::Starting) {
            drop(phase);
            // Dropping it stops the node; nothing was answered.
            drop(running);
            return;
        }
        let watch = {
            let (node, conn) = (self.clone(), conn.clone());
            std::thread::Builder::new()
                .name("node-watch".into())
                .spawn(move || node.watch(&conn))
        };
        if watch.is_err() {
            *phase = Phase::Over;
            drop(phase);
            self.changed.notify_all();
            drop(running);
            return crate::service::fail_start(
                conn,
                id,
                &ErrorBody::new(ErrorCode::Internal, "Internal error"),
            );
        }
        let identity = running.node().identity();
        log::info("the node runs", json!({ "nid": identity.nid }));
        // `RUNNING`: before the reply, so that main's next request is admitted.
        self.pools.open();
        let _ = conn.reply(
            id,
            &json!({
                "did": identity.did,
                "nid": identity.nid,
                "alias": identity.alias,
                "inventory": inventory.name(),
            }),
        );
        if testhooks::stop_node() {
            // No time to wait: the node is asked, and its thread ends after.
            let _ = running.ask_stop(Duration::ZERO);
        }
        *phase = Phase::Running(running);
        drop(phase);
        self.changed.notify_all();
    }

    /// The node's watch: ends the process if the node thread ends while
    /// the node should run.
    fn watch(&self, conn: &Connection) {
        let mut phase = self.lock();
        loop {
            match &*phase {
                // Never waited for under the phase's lock: work holding the
                // node exclusively (`rad.unseed`) is waited out, and asked
                // again at the next interval. Then the peers are counted,
                // outside that lock, the look marked under it first (see
                // the module's doc).
                Phase::Running(running) if running.alive() != Some(false) => {
                    let embedded = running.embedded.clone();
                    let calls = running.calls.clone();
                    *self.lock_looking() = true;
                    drop(phase);
                    self.look(embedded, &calls);
                    phase = self.lock();
                }
                Phase::Running(_) => {
                    if let Phase::Running(running) = std::mem::replace(&mut *phase, Phase::Over) {
                        *phase = Phase::Down(running);
                    }
                    drop(phase);
                    self.changed.notify_all();
                    // Between publishing `Down` and claiming the exit: a
                    // stop may take the node here (see the module's doc).
                    testhooks::at_node_down();
                    return node_down(conn);
                }
                // Still starting, or over.
                Phase::Waiting | Phase::Starting => {}
                Phase::Down(_) | Phase::Over => return,
            }
            phase = match self.changed.wait_timeout(phase, WATCH_INTERVAL) {
                Ok((phase, _)) => phase,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    /// The connection ended with `end`: drains the pools, stops the node,
    /// if one runs, and clears the dirty marker in `home` after a proven
    /// clean stop. A node that ended, or began to stop, behind it is
    /// `node_down` (see the module's doc). Nothing starts after this.
    pub fn stop(&self, conn: &Connection, home: &Path, end: End) {
        let deadline = Instant::now() + testhooks::shutdown_within(SHUTDOWN_WITHIN);
        let drained = self.pools.stop(deadline);
        if !drained {
            log::error("work was still running past the pools' drain", json!({}));
        }
        // The node is taken under the phase's lock, where the watch marks it
        // down: whichever comes first decides.
        let previous = std::mem::replace(&mut *self.lock(), Phase::Over);
        self.changed.notify_all();
        let (mut running, watched) = match previous {
            Phase::Running(running) => (running, false),
            // The watch found its thread ended. It may not have claimed the
            // exit yet: this stop claims it too, below.
            Phase::Down(running) => (running, true),
            Phase::Waiting | Phase::Starting | Phase::Over => return,
        };
        // The watch's look at the peers, if one is under way, holds the node
        // shared: waited for in the time left, so that the node is asked
        // with nothing holding it (see the module's doc).
        let _ = self.looks_ended(deadline);
        // Nothing else can reach the node now, but work still running past
        // the drain may hold it: the outcome says whether this stop was the
        // first to ask it. In the time the drain left, if any: asked all the
        // same.
        let stopped = running.ask_stop(deadline.saturating_duration_since(Instant::now()));
        let decided = match &stopped {
            Some(stopped) => ending(watched, drained, stopped, end),
            None => unasked(
                watched,
                running.alive(),
                if drained { LOOK_HELD } else { WORK_HELD },
            ),
        };
        let Running {
            embedded,
            calls,
            repositories,
            nat64,
        } = running;
        drop(nat64);
        drop(repositories);
        match decided {
            Ending::Clean if self.pools.uncertain() => log::info(
                "the node stopped cleanly, but a write's outcome is unknown and its repository isn't repaired; the dirty marker stays",
                json!({}),
            ),
            Ending::Clean if !record_cut_off(home, &self.pools.cut_off()) => {}
            Ending::Clean => match marker::remove(home) {
                Ok(()) => log::info(
                    "the node stopped cleanly; the dirty marker is cleared",
                    json!({}),
                ),
                Err(e) => log::error(
                    "the node stopped cleanly, but the dirty marker wasn't cleared",
                    json!({ "error": e.to_string() }),
                ),
            },
            Ending::Stopped => log::info(
                "the node stopped; the dirty marker stays",
                json!({ "end": end.name() }),
            ),
            // The watch logs `node_down`; the exit is claimed here as well,
            // whether or not the watch has claimed it yet.
            Ending::Down if watched => {
                log::info(
                    "the node was down; the dirty marker stays",
                    json!({ "end": end.name() }),
                );
                conn.fail(Exit::Internal);
            }
            Ending::Down => node_down(conn),
            Ending::Unproven(why) => log::error(
                "the node didn't stop cleanly; the dirty marker stays",
                json!({ "error": why, "waiting_on_node": waiting(&embedded, &calls) }),
            ),
        }
        // A node that didn't stop in time is waited for once more as it
        // drops, within the connection's 5 s exit: here, or as the work that
        // still held it lets go of it.
        drop(embedded);
    }
}

/// After a proven clean stop, records the repositories that clones cut off
/// this run left (`cut_off`) for the next start's repair, durably, before
/// the marker goes (see the module's doc): whether it may go. A record
/// that can't be written, or would name more than
/// [`marker::MAX_REPOSITORIES`], keeps the marker, and the next start
/// repairs every repository.
fn record_cut_off(home: &Path, cut_off: &BTreeSet<RepoId>) -> bool {
    if cut_off.is_empty() {
        return true;
    }
    let rids: Vec<String> = cut_off.iter().map(RepoId::to_string).collect();
    match marker::add_repositories(home, cut_off) {
        Ok(()) => {
            log::info(
                "the node stopped cleanly; the repositories of clones cut off are recorded for the next start to repair",
                json!({ "rids": rids }),
            );
            true
        }
        Err(e) => {
            log::error(
                "the node stopped cleanly, but the repositories of clones cut off weren't recorded; the dirty marker stays",
                json!({ "repositories": rids.len(), "error": e.to_string() }),
            );
            false
        }
    }
}

/// The node thread ended while the node should run, or the node began to
/// stop behind the service: the process ends with 70, a crash, and the
/// marker stays. The connection's end then stops the pools, which answer
/// what is in flight: `stopped`, or `outcome_unknown` past a write's start.
fn node_down(conn: &Connection) {
    log::error("the node thread ended", json!({ "reason": "node_down" }));
    conn.fail(Exit::Internal);
}

/// How a stop left the node.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    /// After a complete drain, `rad.shutdown`'s stop was the first to ask
    /// a running node, and it stopped and let go of its home in time: the
    /// marker is cleared.
    Clean,
    /// The same, but the connection ended otherwise: the marker stays.
    Stopped,
    /// The node ended, or began to stop, behind the stop, or its thread
    /// ended with an error: `node_down`.
    Down,
    /// Work was still running past the drain, or this stop asked the node
    /// but it didn't stop, or let go of its home, in time, or its home's
    /// lock failed, and why: the marker stays.
    Unproven(&'static str),
}

/// How the stop left the node, from `stopped`, its call's outcome;
/// `watched`: the watch found the node down first; and `drained`: the
/// pools' drain was complete. heartwood's run ends `Ok` only once it was
/// asked, so a node thread that ended by itself is `ThreadEnd::Failed`,
/// before this request or after it, as is one that panicked; libradicle
/// reports it whatever the home. A node down behind the stop is `Down`
/// whatever the drain; otherwise work still running leaves nothing proven.
fn ending(watched: bool, drained: bool, stopped: &libradicle::Shutdown, end: End) -> Ending {
    use libradicle::{Asked, HomeLock, ThreadEnd};
    match (stopped.asked, &stopped.thread, &stopped.home) {
        _ if watched => Ending::Down,
        // Whatever the home and whoever asked: a held home doesn't hide it.
        (_, ThreadEnd::Failed(_), _) => Ending::Down,
        (Asked::Earlier | Asked::Never, _, _) => Ending::Down,
        // Only after the `Down` arms: an incomplete drain hides no crash.
        _ if !drained => Ending::Unproven("work was still running"),
        (Asked::ThisCall, ThreadEnd::Running, _) => Ending::Unproven("it didn't stop in time"),
        (Asked::ThisCall, ThreadEnd::Stopped, HomeLock::Held) => {
            Ending::Unproven("it didn't let go of its home in time")
        }
        // Without the error: it can name a path.
        (Asked::ThisCall, ThreadEnd::Stopped, HomeLock::Unknown(_)) => {
            Ending::Unproven("its home's lock failed")
        }
        (Asked::ThisCall, ThreadEnd::Stopped, HomeLock::Released) if end == End::Shutdown => {
            Ending::Clean
        }
        (Asked::ThisCall, ThreadEnd::Stopped, HomeLock::Released) => Ending::Stopped,
    }
}

/// How a stop that couldn't ask the node left it: work still running past
/// the drain held the node, so the drain was incomplete, or after a
/// complete drain the watch's look at its peers did, past the stop's time;
/// `why` says which. `watched`: the watch found the node down first;
/// `alive`: whether its thread still ran, if the stop could tell. Nothing
/// asked the node, and heartwood's run ends only once asked, so a thread
/// that ended is `Down`; otherwise nothing is proven.
fn unasked(watched: bool, alive: Option<bool>, why: &'static str) -> Ending {
    if watched || alive == Some(false) {
        Ending::Down
    } else {
        Ending::Unproven(why)
    }
}

/// The node's connected peers, holding it shared, its reactor waited for
/// up to [`LOOK_WITHIN`]: `None`, asking nothing, while work holds it
/// exclusively, as the lock is only tried. While a call waits on the
/// reactor past its bound, nothing is asked either, and the count is
/// unknown: libradicle's `NodeBusy`, as for a call it doesn't send (see the
/// module's doc).
fn count(embedded: &Shared, calls: &NodeCalls) -> Option<Result<usize, libradicle::Error>> {
    let node = match embedded.try_read() {
        Ok(node) => node,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return None,
    };
    testhooks::hold_look();
    if let Some(waiting) = wedged(&node.waiting_on_node()) {
        return Some(Err(libradicle::Error::NodeBusy {
            call: "sessions",
            waiting,
        }));
    }
    let _call = calls.enter("sessions");
    Some(node.connected_peers_within(LOOK_WITHIN))
}

/// Whether the node's reactor may not be answering, from the calls
/// `waiting` on it (see the module's doc): with one past its bound that
/// isn't a clone's, `Some` with how many of them aren't a clone's, as
/// libradicle counts them against `NODE_WAIT_LIMIT`. A clone's call past
/// its clone's budget is no sign of it.
fn wedged(waiting: &[libradicle::NodeWait]) -> Option<usize> {
    let others = || waiting.iter().filter(|wait| !wait.clone);
    others().any(|wait| wait.overdue).then(|| others().count())
}

/// A call waiting on the node's reactor, as the stop's log names it: its
/// name, how long it has waited, whether its caller stopped waiting
/// (`overdue`) and whether a clone made it (`clone`).
fn named(call: &str, waited: Duration, overdue: bool, clone: bool) -> serde_json::Value {
    let waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX);
    json!({ "call": call, "waited_ms": waited_ms, "overdue": overdue, "clone": clone })
}

/// The calls waiting on the node's reactor, for the stop's log (see the
/// module's doc): libradicle's list (`Embedded::waiting_on_node`), the
/// node's lock only tried, with those whose callers stopped waiting at
/// their bounds or, a clone's, at its cancel (`overdue`), and the clones'
/// steps among them (`clone`); or, while work holds the node exclusively,
/// or waits to, the service's own calls still waiting within their bounds
/// ([`NodeCalls`]), none of them a clone's. `listed` says which.
fn waiting(embedded: &Shared, calls: &NodeCalls) -> serde_json::Value {
    let node = match embedded.try_read() {
        Ok(node) => Some(node),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    };
    match node {
        Some(node) => {
            let listed: Vec<_> = node
                .waiting_on_node()
                .iter()
                .map(|wait| named(wait.call, wait.waited, wait.overdue, wait.clone))
                .collect();
            json!({ "listed": "node", "calls": listed })
        }
        None => {
            let listed: Vec<_> = calls
                .waiting()
                .into_iter()
                .map(|(call, waited)| named(call, waited, false, false))
                .collect();
            json!({ "listed": "service", "calls": listed })
        }
    }
}

/// The peers' count after a look, from the one before it, `previous`: kept
/// when the look was skipped, unknown after one that failed.
fn counted(
    previous: Option<usize>,
    looked: Option<Result<usize, libradicle::Error>>,
) -> Option<usize> {
    match looked {
        None => previous,
        Some(Ok(peers)) => Some(peers),
        // Out of memory ends the process ([`crate::oom`]).
        Some(Err(e)) => {
            crate::oom::check(&e);
            None
        }
    }
}

fn start_failed(message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::StartFailed, message)
}

/// The start itself, steps 1 to 6 of the module's doc.
fn run(start: Start) -> Result<Running, ErrorBody> {
    let Start {
        home,
        alias,
        inventory,
        network,
        key,
    } = start;
    let configured = configured(&home);
    let (state, nat64) = match network {
        NetworkPolicy::Direct => {
            let discovery = nat64::Discovery::new(
                testhooks::nat64_source().unwrap_or_else(nat64::Discovery::os_source),
                nat64::Timing::DESIGN,
            );
            let lease = discovery.lease();
            (discovery.state(), Some((discovery, lease)))
        }
        NetworkPolicy::Socks5 { .. } => (dial::Nat64::fixed(Nat64State::NONE), None),
    };
    let routing = dial::routing(&network, &configured, state)
        .map_err(|e| ErrorBody::new(ErrorCode::Internal, e.to_string()))?;
    let routing = testhooks::routing(routing);
    let repositories = repository_gate(&home)?;
    if identity::key_file_present(&home) {
        return Err(ErrorBody::new(
            ErrorCode::KeyFilePresent,
            "keys/radicle exists",
        ));
    }
    let embedded = libradicle::Embedded::start_with_key(
        libradicle::Options {
            home,
            alias,
            listen: vec![],
            control_socket: false,
            routing: Some(routing),
            seeding_policy: Some(SEEDING),
            // Always `Some`: `config.json`'s `node.inventory` never decides.
            inventory: Some(inventory.mode()),
            isolated: false,
            repositories: Some(repositories.clone()),
        },
        key,
    )
    .map_err(|e| {
        // Out of memory ends the process, never `start_failed`.
        crate::oom::check(&e);
        start_failed(e.to_string())
    })?;
    Ok(Running {
        embedded: Arc::new(RwLock::new(embedded)),
        calls: NodeCalls::default(),
        repositories,
        nat64,
    })
}

/// `config.json`'s configured targets: its `preferredSeeds` and its
/// `connect` peers. None when it doesn't load: see the module's doc.
fn configured(home: &Path) -> Vec<ConnectAddress> {
    match radicle::profile::Config::load(&home.join("config.json")) {
        Ok(config) => config
            .preferred_seeds
            .into_iter()
            .chain(config.node.connect)
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// The node's repository gate, with every quarantined repository closed
/// for its kind.
fn repository_gate(home: &Path) -> Result<RepoGate, ErrorBody> {
    let path = home.join("node").join(quarantine::QUARANTINE_DB_FILE);
    let failed = |e: quarantine::Error| {
        crate::oom::check_heartwood(&e);
        start_failed(format!(
            "the quarantine record: {}",
            crate::reconcile::record_error(&e)
        ))
    };
    let record = Quarantine::open(&path).map_err(failed)?;
    let repositories = RepoGate::new();
    for page in 0.. {
        let records = record.page(page, PAGE).map_err(failed)?;
        for entry in &records {
            let kind = match entry.kind {
                quarantine::Kind::Cache => gate::Quarantine::Cache,
                quarantine::Kind::Namespace => gate::Quarantine::Namespace,
            };
            // No node runs yet, so no pass is held, and the close is
            // immediate; either way the repository stays closed.
            let _ = repositories.close(entry.rid, RepoState::Quarantined(kind), Duration::ZERO);
        }
        if records.len() < PAGE {
            break;
        }
    }
    Ok(repositories)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use radicle::storage::git::reconcile::quarantine::Kind;

    fn rid(byte: u8) -> radicle::prelude::RepoId {
        radicle::prelude::RepoId::from(radicle::git::Oid::from_sha1([byte; 20]))
    }

    #[test]
    fn the_gate_closes_every_quarantined_repository_for_its_kind() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join("node")).unwrap();
        let path = home
            .path()
            .join("node")
            .join(quarantine::QUARANTINE_DB_FILE);
        let mut record = Quarantine::open(&path).unwrap();
        // More than a page, so that every page is read.
        for byte in 0..(PAGE as u8 + 3) {
            let kind = if byte % 2 == 0 {
                Kind::Cache
            } else {
                Kind::Namespace
            };
            record
                // Any time: the gate reads the kind alone.
                .quarantine(rid(byte), kind, "cache", None, "", Default::default())
                .unwrap();
        }
        drop(record);
        let gate = repository_gate(home.path()).unwrap();
        for byte in 0..(PAGE as u8 + 3) {
            let kind = if byte % 2 == 0 {
                gate::Quarantine::Cache
            } else {
                gate::Quarantine::Namespace
            };
            assert_eq!(gate.state(&rid(byte)), RepoState::Quarantined(kind));
        }
        assert!(gate.state(&rid(200)).is_open());
    }

    /// A stop clears the marker only for a node it alone asked, stopped and
    /// let go of its home in time, at `rad.shutdown`, after a complete
    /// drain. A node found down, asked before, ended before any asked, or
    /// whose thread failed is `node_down`, whatever its home, the stop's end
    /// and the drain; any other stop after an incomplete drain is unproven.
    /// Every `Asked` x `ThreadEnd` x `HomeLock` x end row is checked with
    /// both drain states, watched and not.
    #[test]
    fn only_the_stop_that_alone_asked_a_live_node_after_a_drain_is_clean() {
        use libradicle::{Asked, HomeLock, Shutdown, ThreadEnd};
        let stop = |asked, thread, home| Shutdown {
            asked,
            thread,
            home,
            within: Duration::ZERO,
        };
        let failed = || ThreadEnd::Failed("ended".into());
        let unknown = || HomeLock::Unknown(std::io::Error::other("lock"));
        let homes = || [HomeLock::Released, HomeLock::Held, unknown()];
        let threads = || [ThreadEnd::Running, ThreadEnd::Stopped, failed()];
        let ends = [End::Shutdown, End::Eof];
        let running = "work was still running";

        let clean = || stop(Asked::ThisCall, ThreadEnd::Stopped, HomeLock::Released);
        assert_eq!(ending(false, true, &clean(), End::Shutdown), Ending::Clean);
        assert_eq!(ending(false, true, &clean(), End::Eof), Ending::Stopped);
        for end in ends {
            // Work still running past the drain: nothing is proven.
            assert_eq!(
                ending(false, false, &clean(), end),
                Ending::Unproven(running)
            );
            for home in homes() {
                let late = stop(Asked::ThisCall, ThreadEnd::Running, home);
                assert_eq!(
                    ending(false, true, &late, end),
                    Ending::Unproven("it didn't stop in time")
                );
                assert_eq!(ending(false, false, &late, end), Ending::Unproven(running));
            }
            let held = stop(Asked::ThisCall, ThreadEnd::Stopped, HomeLock::Held);
            assert_eq!(
                ending(false, true, &held, end),
                Ending::Unproven("it didn't let go of its home in time")
            );
            assert_eq!(ending(false, false, &held, end), Ending::Unproven(running));
            let lock = stop(Asked::ThisCall, ThreadEnd::Stopped, unknown());
            assert_eq!(
                ending(false, true, &lock, end),
                Ending::Unproven("its home's lock failed")
            );
            assert_eq!(ending(false, false, &lock, end), Ending::Unproven(running));
            // A thread that failed while a name lookup held the home past
            // the deadline, after this stop asked or before any did, whether
            // or not the drain was complete.
            for asked in [Asked::ThisCall, Asked::Never] {
                for drained in [true, false] {
                    assert_eq!(
                        ending(false, drained, &stop(asked, failed(), HomeLock::Held), end),
                        Ending::Down,
                        "{asked:?} drained {drained}"
                    );
                }
            }
        }
        // Every row, both drain states, watched and not: a failed thread,
        // a node another stop asked or none did, and every node the watch
        // found down, are `Down` before the drain counts; the rest above.
        let mut rows = 0;
        for asked in [Asked::ThisCall, Asked::Earlier, Asked::Never] {
            for thread in threads() {
                let behind = asked != Asked::ThisCall || matches!(thread, ThreadEnd::Failed(_));
                for home in homes() {
                    let stopped = stop(asked, thread.clone(), home);
                    for end in ends {
                        for drained in [true, false] {
                            if behind {
                                assert_eq!(
                                    ending(false, drained, &stopped, end),
                                    Ending::Down,
                                    "{stopped:?} drained {drained}"
                                );
                            } else if !drained {
                                assert_eq!(
                                    ending(false, drained, &stopped, end),
                                    Ending::Unproven(running),
                                    "{stopped:?}"
                                );
                            } else {
                                assert!(
                                    !matches!(ending(false, drained, &stopped, end), Ending::Down),
                                    "{stopped:?}"
                                );
                            }
                            assert_eq!(
                                ending(true, drained, &stopped, end),
                                Ending::Down,
                                "{stopped:?} drained {drained}"
                            );
                            rows += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(rows, 3 * 3 * 3 * 2 * 2);
    }

    /// A stop that couldn't ask the node, because work still held it past
    /// the drain: a node the watch found down, or whose thread ended though
    /// nothing asked, is `node_down`; otherwise nothing is proven.
    #[test]
    fn a_stop_that_couldnt_ask_the_node_proves_nothing_and_hides_no_crash() {
        let running = "work was still running";
        assert_eq!(
            unasked(false, Some(true), WORK_HELD),
            Ending::Unproven(running)
        );
        assert_eq!(unasked(false, None, WORK_HELD), Ending::Unproven(running));
        assert_eq!(
            unasked(false, Some(true), LOOK_HELD),
            Ending::Unproven(LOOK_HELD)
        );
        assert_eq!(unasked(false, Some(false), WORK_HELD), Ending::Down);
        for alive in [Some(true), Some(false), None] {
            for why in [WORK_HELD, LOOK_HELD] {
                assert_eq!(unasked(true, alive, why), Ending::Down, "{alive:?}");
            }
        }
    }

    /// The service's own list of its calls waiting on the reactor: each
    /// listed while its place is held, oldest first, and gone as it drops,
    /// whatever the order.
    #[test]
    fn a_call_is_listed_while_it_waits_on_the_node() {
        let calls = NodeCalls::default();
        let read = calls.enter("sessions");
        let unseed = calls.enter("unseed");
        let names = |calls: &NodeCalls| -> Vec<&str> {
            calls.waiting().into_iter().map(|(call, _)| call).collect()
        };
        assert_eq!(names(&calls), ["sessions", "unseed"]);
        drop(read);
        assert_eq!(names(&calls), ["unseed"]);
        let again = calls.enter("sessions");
        assert_eq!(names(&calls), ["unseed", "sessions"]);
        drop(unseed);
        drop(again);
        assert!(calls.waiting().is_empty());
    }

    fn wait(call: &'static str, overdue: bool, clone: bool) -> libradicle::NodeWait {
        libradicle::NodeWait {
            call,
            waited: Duration::from_secs(1),
            overdue,
            clone,
        }
    }

    /// The watch's look asks nothing while a call other than a clone's
    /// waits on the reactor past its bound, and counts those calls alone. A
    /// clone's fetch past its clone's budget, or its seed past it, says
    /// nothing of the reactor: the look asks.
    #[test]
    fn a_clones_call_past_its_budget_doesnt_stop_the_look() {
        assert_eq!(wedged(&[]), None);
        let clones = [wait("fetch", true, true), wait("seed", true, true)];
        assert_eq!(wedged(&clones), None);
        let within = [wait("sessions", false, false), wait("fetch", true, true)];
        assert_eq!(wedged(&within), None);
        let past = [
            wait("fetch", true, true),
            wait("unseed", true, false),
            wait("fetch", false, true),
            wait("seeds_for", false, false),
        ];
        assert_eq!(wedged(&past), Some(2));
    }

    /// Each call the stop's log names: its name, how long it has waited,
    /// whether its caller stopped waiting for it, and whether a clone made
    /// it.
    #[test]
    fn the_stops_log_says_which_calls_are_a_clones() {
        assert_eq!(
            named("fetch", Duration::from_millis(1500), true, true),
            json!({ "call": "fetch", "waited_ms": 1500, "overdue": true, "clone": true })
        );
        assert_eq!(
            named("sessions", Duration::from_millis(7), false, false),
            json!({ "call": "sessions", "waited_ms": 7, "overdue": false, "clone": false })
        );
    }

    /// The peers' count (`rad.stats`): a look's count replaces the last,
    /// a skipped look keeps it, and a failed one leaves it unknown.
    #[test]
    fn a_look_counts_skips_or_forgets_the_peers() {
        assert_eq!(counted(None, Some(Ok(3))), Some(3));
        assert_eq!(counted(Some(3), Some(Ok(0))), Some(0));
        assert_eq!(counted(Some(3), None), Some(3));
        assert_eq!(counted(None, None), None);
        assert_eq!(
            counted(Some(3), Some(Err(libradicle::Error::Cancelled))),
            None
        );
    }

    /// `rad.stats`'s view of a running node, with no watch: the liveness it
    /// gives is `Running::alive`'s, tried on the node itself (alive, then
    /// not once the node is stopped to completion while its phase still
    /// says it runs, the second the watch would take to see it); and NAT64
    /// discovery's lists, read to their bounds however many resolvers fail
    /// (10,000 that can't be asked). A node reaching no one: isolated, its
    /// gate held to loopback by the test hooks, so only with them.
    #[cfg(feature = "testhooks")]
    #[test]
    fn the_view_tries_the_running_nodes_thread_and_bounds_nat64() {
        use fc_nat64::resolvers::Learned;
        let home = tempfile::tempdir().unwrap();
        let mut seed = [7u8; 32];
        let key = libradicle::HostKey::from_bytes(&mut seed).unwrap();
        let routing = testhooks::routing(
            dial::routing(
                &NetworkPolicy::Direct,
                &[],
                dial::Nat64::fixed(Nat64State::NONE),
            )
            .unwrap(),
        );
        let embedded = libradicle::Embedded::start_with_key(
            libradicle::Options {
                home: home.path().to_path_buf(),
                alias: "view".into(),
                listen: vec![],
                control_socket: false,
                routing: Some(routing),
                seeding_policy: Some(SEEDING),
                inventory: Some(InventoryMode::Announce),
                isolated: true,
                repositories: None,
            },
            key,
        )
        .unwrap();
        let listed: Vec<Learned> = (0..10_000)
            .map(|n| Learned::Unaskable(format!("fe80::{n:x}")))
            .collect();
        let discovery =
            nat64::Discovery::new(Arc::new(move || listed.clone()), nat64::Timing::DESIGN);
        let lease = discovery.lease();
        let until = Instant::now() + Duration::from_secs(10);
        while discovery.stats(0, 0)["state"] != "unknown" {
            assert!(Instant::now() < until, "discovery never settled");
            std::thread::sleep(Duration::from_millis(10));
        }
        let node = Node::new(Arc::new(Pools::start().unwrap()));
        *node.lock() = Phase::Running(Running {
            embedded: Arc::new(RwLock::new(embedded)),
            calls: NodeCalls::default(),
            repositories: RepoGate::new(),
            nat64: Some((discovery, lease)),
        });

        let view = node.view();
        assert_eq!(view.phase, stats::Phase::Running);
        assert_eq!(view.alive, Some(true));
        let mut first = vec!["unaskable"; 8];
        first.extend(vec!["over_limit"; 8]);
        assert_eq!(
            view.nat64,
            Some(serde_json::json!({ "state": "unknown", "prefixes": [], "failures": first }))
        );

        // Stopped to completion, its phase left as it was.
        if let Phase::Running(running) = &mut *node.lock() {
            let stopped = running.ask_stop(Duration::from_secs(30)).unwrap();
            assert_eq!(stopped.thread, libradicle::ThreadEnd::Stopped);
        }
        let view = node.view();
        assert_eq!(view.phase, stats::Phase::Running);
        assert_eq!(view.alive, Some(false));
        *node.lock() = Phase::Over;
    }

    /// `rad.stats`'s view of a node that doesn't run: its phase, and
    /// nothing of a node; the stop waits for a look under way, within its
    /// time.
    #[test]
    fn the_view_names_the_phase_and_the_stop_waits_for_a_look() {
        let node = Arc::new(Node::new(Arc::new(Pools::start().unwrap())));
        let view = node.view();
        assert_eq!(view.phase, stats::Phase::Waiting);
        assert_eq!((view.alive, view.peers, view.nat64), (None, None, None));
        assert!(node.admit());
        assert_eq!(node.view().phase, stats::Phase::Starting);
        *node.lock() = Phase::Over;
        assert_eq!(node.view().phase, stats::Phase::Stopped);

        // No look under way: at once, whatever the deadline.
        assert!(node.looks_ended(Instant::now()));
        // One that outlives the deadline.
        *node.lock_looking() = true;
        let asked = Instant::now();
        assert!(!node.looks_ended(asked + Duration::from_millis(100)));
        assert!(asked.elapsed() >= Duration::from_millis(100));
        // One that ends within it: waited for.
        let ending = {
            let node = node.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                *node.lock_looking() = false;
                node.looked.notify_all();
            })
        };
        assert!(node.looks_ended(Instant::now() + Duration::from_secs(10)));
        ending.join().unwrap();
    }

    #[test]
    fn configured_targets_are_config_jsons_seeds_and_peers() {
        let home = tempfile::tempdir().unwrap();
        assert!(configured(home.path()).is_empty(), "no config.json yet");
        std::fs::write(
            home.path().join("config.json"),
            r#"{"preferredSeeds":["z6MkrLMMsiPWUcNPHcRajuMi9mDfYckSoJyPwwnknocNYPm7@seed.lan:8776"],"node":{"alias":"x","connect":["z6Mkmqogy2qEM2ummccUthFEaaHvyYmYBYh3dbe9W4ebScxo@192.168.1.2:8776"]}}"#,
        )
        .unwrap();
        let hosts: Vec<String> = configured(home.path())
            .iter()
            .map(|c| c.addr.to_string())
            .collect();
        assert_eq!(hosts, ["seed.lan:8776", "192.168.1.2:8776"]);
    }

    /// The start hands libradicle heartwood's mode of the same name.
    #[test]
    fn each_inventory_is_heartwoods_mode_of_its_name() {
        assert_eq!(Inventory::default(), Inventory::Announce);
        assert_eq!(Inventory::Announce.mode(), InventoryMode::Announce);
        assert_eq!(Inventory::None.mode(), InventoryMode::None);
    }
}
