//! NAT64 discovery (design 0007, "Network-specific NAT64 prefixes"; 0008,
//! "The address policy"): what brings the address table to `direct` mode,
//! for the service processes that have one. It came from freedom-ipfsd and
//! is shared so that freedom-radicled learns the prefixes the same way.
//!
//! An IPv6-only network can translate through a network-specific prefix of
//! its own (RFC 6052), whose addresses look like ordinary global unicast and
//! may reach private IPv4 addresses. So the service learns the prefixes as
//! RFC 7050 describes, and upstream's gate fails closed for IPv6 while it
//! doesn't know them. freedom-ipfs's gate holds the state and the RFC 6052
//! arithmetic (`Nat64State`, `Nat64Prefix`); discovery is the services',
//! here:
//!
//! - **Which resolvers:** the ones each interface learned, per OS, with the
//!   adapters that list them where the OS says ([`resolvers`]). The
//!   service's other resolvers (hickory's, the DoH endpoint) needn't see
//!   the access network's DNS64.
//! - **The query:** AAAA for `ipv4only.arpa` to each, over plain DNS, and
//!   nothing else ([`query`]). Its answers are parsed, never dialed.
//! - **The state** ([`Nat64State`]), published to the host ([`Host`]),
//!   which hands it to what reads it (freedom-ipfsd: every `direct`
//!   instance's gate):
//!   - **pending** until the first round settles: every IPv6 target but an
//!     IPv4-mapped one waits for it;
//!   - **known** once every resolver answered, or timed out while another
//!     resolver of each adapter that lists it answered: the union of the
//!     prefixes learned (none, when no resolver advertises one, or the OS
//!     lists none);
//!   - **unknown** while any resolver failed, or can't be asked;
//!   - **incomplete** past [`Nat64State::MAX_PREFIXES`] distinct prefixes,
//!     until the process restarts.
//!
//!   Learned prefixes are kept for the process's life: a refresh adds
//!   prefixes and never removes one, and a failed refresh keeps them all.
//! - **Refresh:** when the answers' TTL expires, and at least once a minute
//!   ([`Timing::ceiling`]), both counted from the round's start, so a
//!   network change leaves about a minute when a new network's prefix is
//!   unknown, and no answer is kept past its TTL; each round reads the
//!   resolvers again. After a failure, with backoff from 5 s to a minute.
//! - **At most [`MAX_RESOLVERS`] resolvers a round, the first the OS lists,**
//!   asked at once, so a round ends within one query's sends (two of 2 s):
//!   one listed past them isn't asked, and counts as a failure
//!   (`over_limit`), so the state can't be known.
//! - **A timeout beside an answer on its adapter doesn't count** (#615): an
//!   adapter's resolvers serve one access network, whose DNS64 is the one
//!   that matters (RFC 8880 §7.1), so once one of them answers, another's
//!   timeout doesn't make the state unknown. An address an adapter keeps
//!   after the network renumbered its IPv6 prefix (an RDNSS entry, kept
//!   for its lifetime) stays silent beside the new one. Only a timeout is
//!   excused: a refusal, a malformed answer or any other failure counts,
//!   and so does a timeout while any adapter that lists the resolver had
//!   no answer (all of its resolvers silent), or where the OS doesn't say
//!   which adapter lists it: the resolver is then a group of its own.
//! - **A failure ends a known state at once:** the first one a round
//!   establishes publishes **pending**, before the others' answers, and the
//!   round's end publishes unknown, with every prefix it learned. Pending
//!   keeps every IPv6 target but an IPv4-mapped one waiting, the fixed forms
//!   included: an unknown published early would judge them by the prefixes
//!   learned so far, while an answer still out could teach one that covers
//!   a fixed form. A timeout is established as a failure once an adapter
//!   that lists its resolver has finished without an answer (at once, for
//!   a resolver no adapter lists).
//! - **A resolver silent again doesn't publish pending by itself** (#615):
//!   when a resolver's timeout counted in the last round published, its
//!   timeout this round publishes nothing early, so a persistently silent
//!   server doesn't hold IPv6 dials every round. That round ended unknown, so no
//!   known state is left for it to end: the state stays as it was until
//!   the round's end, which publishes as always. Any other failure in the
//!   round, a timeout from a resolver that answered or was excused last
//!   round included, publishes pending as before.
//! - **The result belongs to the process,** not to an instance. It runs
//!   only while a `direct` instance holds a [`Lease`]: a `socks5` instance
//!   learns nothing (the exit makes every connection), and a process with
//!   none sends no query: a round under way when the last lease goes sends
//!   nothing more, not even a resend, and isn't published. Resumed after a
//!   pause, the state is pending again, since the network may have changed
//!   meanwhile.

pub mod query;
pub mod resolvers;

use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use fc_service::log;
use freedom_ipfs_addr::{Nat64Prefix, Nat64State};
use serde_json::json;

use self::query::Failure;
use self::resolvers::{Adapter, Learned, Listed};

/// Where the resolvers come from, with the adapters that list them: the OS
/// ([`resolvers::learned`]), or a test's.
pub type Source = Arc<dyn Fn() -> Vec<Listed> + Send + Sync>;

/// Where a state goes when it's published: called once per change, in
/// order, under discovery's lock, so it must not call back into discovery.
pub type Publish = Arc<dyn Fn(&Nat64State) + Send + Sync>;

/// What the host process gives discovery.
pub struct Host {
    /// The rounds' thread's name.
    pub thread: &'static str,
    /// Where each new state goes.
    pub publish: Publish,
}

/// Discovery's timings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// How long one send of the query waits for its reply.
    pub attempt: Duration,
    /// Sends of the query to one resolver, per round.
    pub attempts: u32,
    /// The shortest wait before a refresh, whatever the answers' TTL.
    pub floor: Duration,
    /// The longest: a refresh at least this often.
    pub ceiling: Duration,
    /// The first wait after a failed round, doubled after each one that
    /// follows, up to [`Timing::ceiling`].
    pub backoff: Duration,
}

impl Timing {
    /// The design's: a refresh at least once a minute, backoff from 5 s to
    /// a minute. Each resolver gets two sends of 2 s each.
    pub const DESIGN: Timing = Timing {
        attempt: Duration::from_secs(2),
        attempts: 2,
        floor: Duration::from_secs(5),
        ceiling: Duration::from_secs(60),
        backoff: Duration::from_secs(5),
    };
}

/// The most resolvers asked in a round, all at once, each from a thread of
/// its own: a round lasts one query's sends, at most.
pub const MAX_RESOLVERS: usize = 8;

/// The process's discovery: the state every `direct` instance's gate reads.
#[derive(Clone)]
pub struct Discovery {
    shared: Arc<Shared>,
}

struct Shared {
    /// The state and its round's failures as published, under one lock, so
    /// a read never pairs one publication's state with another's failures
    /// (#303).
    published: Mutex<Published>,
    /// The host's: where each new state goes.
    publish: Publish,
    /// The rounds' thread's name.
    thread: &'static str,
    /// Held across a publication and its log line, so both stay in order
    /// between publishers. Readers never take it, so they never wait for
    /// the line, which names every resolver's failure.
    publishing: Mutex<()>,
    source: Source,
    timing: Timing,
    control: Mutex<Control>,
    wake: Condvar,
    /// Run between a send's check and the send, under the lock: tests.
    #[cfg(test)]
    before_send: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Run as a publication's log line is about to be written, its locks
    /// let go: tests.
    #[cfg(test)]
    before_log: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// What a publication installs, together.
struct Published {
    /// The state.
    state: Nat64State,
    /// Why the last round's resolvers failed, each a fixed name: none since
    /// a resume until a round publishes.
    failures: Vec<&'static str>,
}

#[derive(Default)]
struct Control {
    /// `direct` instances holding a [`Lease`].
    leases: usize,
    /// The rounds' thread has been started.
    started: bool,
    /// Bumped by each resume after a pause: a round begun before it
    /// doesn't publish.
    generation: u64,
}

/// A `direct` instance's hold on discovery: it runs while one is held.
pub struct Lease {
    shared: Arc<Shared>,
}

impl Discovery {
    /// Discovery over `source`'s resolvers, pending until a lease starts it.
    /// The host hears every state after `Pending`, the one it starts in.
    pub fn new(source: Source, timing: Timing, host: Host) -> Discovery {
        Discovery {
            shared: Arc::new(Shared {
                published: Mutex::new(Published {
                    state: Nat64State::Pending,
                    failures: Vec::new(),
                }),
                publish: host.publish,
                thread: host.thread,
                publishing: Mutex::new(()),
                source,
                timing,
                control: Mutex::new(Control::default()),
                wake: Condvar::new(),
                #[cfg(test)]
                before_send: Mutex::new(None),
                #[cfg(test)]
                before_log: Mutex::new(None),
            }),
        }
    }

    /// The OS's resolvers ([`resolvers::learned`]), read as `client`: the
    /// name macOS's dynamic store session carries.
    pub fn os_source(client: &'static str) -> Source {
        Arc::new(move || resolvers::learned(client))
    }

    /// The state now, as last published.
    pub fn state(&self) -> Nat64State {
        self.shared.current()
    }

    /// What a service's stats report of it (freedom-ipfsd's `ipfs.stats`):
    /// the state's name, the prefixes
    /// learned (`addr/len`), and why the last round's resolvers failed,
    /// each a fixed name (never an address).
    pub fn stats(&self) -> serde_json::Value {
        self.stats_bounded(usize::MAX, usize::MAX)
    }

    /// [`Discovery::stats`] with at most `prefixes` prefixes and the first
    /// `failures` failures (freedom-radicled's `rad.stats`): one
    /// publication's state and failures, read together under one lock, each
    /// list cut as it is read, so the work and the copy are bounded however
    /// many resolvers the OS lists.
    pub fn stats_bounded(&self, prefixes: usize, failures: usize) -> serde_json::Value {
        let (name, prefixes, failures) = {
            let published = self
                .shared
                .published
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let listed: Vec<String> = published
                .state
                .prefixes()
                .iter()
                .take(prefixes)
                .map(|prefix| prefix.cidr().to_string())
                .collect();
            let why: Vec<&'static str> =
                published.failures.iter().take(failures).copied().collect();
            (state_name(&published.state), listed, why)
        };
        json!({ "state": name, "prefixes": prefixes, "failures": failures })
    }

    /// Holds discovery running until the lease is dropped. The first lease
    /// starts it, and one after a pause resumes it, pending again.
    pub fn lease(&self) -> Lease {
        let mut control = self.shared.lock();
        control.leases += 1;
        if control.leases == 1 {
            if control.started {
                control.generation += 1;
                self.shared.publish(Nat64State::Pending, &[]);
            } else {
                control.started = true;
                let shared = self.shared.clone();
                let spawned = std::thread::Builder::new()
                    .name(self.shared.thread.into())
                    .spawn(move || shared.run());
                if spawned.is_err() {
                    // Pending stays: IPv6 targets wait, then are refused.
                    log::error("NAT64 discovery can't start its thread", json!({}));
                }
            }
            self.shared.wake.notify_all();
        }
        Lease {
            shared: self.shared.clone(),
        }
    }
}

impl Drop for Lease {
    /// The last one pauses discovery: the rounds' thread sends nothing
    /// more until a lease resumes it.
    fn drop(&mut self) {
        let mut control = self.shared.lock();
        control.leases = control.leases.saturating_sub(1);
    }
}

/// A resolver that failed, as logs name it, and why: a fixed name.
pub type Failed = (String, &'static str);

/// What a round learned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Round {
    pub state: Nat64State,
    /// The resolvers whose failure counted, or that couldn't be asked, and
    /// why. A timeout excused by an answer on its adapter isn't one.
    pub failures: Vec<Failed>,
    /// The smallest TTL the answers gave.
    pub ttl: Option<Duration>,
    /// The resolvers whose timeout counted: the next round's `silent`.
    pub silent: Vec<SocketAddr>,
}

impl Shared {
    #[cfg(test)]
    fn before_log(&self) {
        let hook = self
            .before_log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    fn before_send(&self) {
        let hook = self
            .before_send
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn lock(&self) -> MutexGuard<'_, Control> {
        self.control
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn current(&self) -> Nat64State {
        self.published
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .state
            .clone()
    }

    /// Publishes `state` and its round's failures, and logs a change.
    ///
    /// The published lock is held only to swap in what is already built:
    /// the failure list, one name per OS resolver, is copied before, and the
    /// log line, which carries all of it, is written after. A bounded read
    /// (`stats_bounded`) never waits behind work the size of the OS's list
    /// (#292 review, round 2), and sees the state and failures of one
    /// publication (#303).
    fn publish(&self, state: Nat64State, failures: &[Failed]) {
        let _order = self
            .publishing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let why: Vec<&'static str> = failures.iter().map(|(_, why)| *why).collect();
        // Copied before the lock, moved in under it: the guard holds only
        // the swap (#292 review, round 3).
        let installed = why.clone();
        let (name, prefixes) = (state_name(&state), state.prefixes().len());
        let earlier = {
            let mut published = self
                .published
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let earlier = std::mem::replace(&mut published.failures, installed);
            if published.state == state {
                // The failures change alone: no new state, and no line.
                drop(published);
                drop(earlier);
                return;
            }
            // Under the lock: `state()`, the stats and the host see each
            // change together, and in order.
            published.state = state;
            (self.publish)(&published.state);
            earlier
        };
        drop(earlier);
        #[cfg(test)]
        self.before_log();
        log::info(
            "NAT64 discovery",
            json!({ "state": name, "prefixes": prefixes, "failures": why }),
        );
    }

    /// The rounds, for the process's life: each while a lease is held,
    /// then a wait for the next refresh, a resume or a pause.
    fn run(self: Arc<Self>) {
        let mut kept: Vec<Nat64Prefix> = Vec::new();
        // The resolvers whose timeout counted in the last round published.
        let mut silent: Vec<SocketAddr> = Vec::new();
        let mut backoff = None;
        loop {
            let generation = {
                let mut control = self.lock();
                while control.leases == 0 {
                    control = self
                        .wake
                        .wait(control)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
                control.generation
            };
            // A round sends while its lease holds: once the last one goes,
            // or a resume begins another generation, it sends nothing more.
            let gate = LeaseGate {
                shared: &self,
                generation,
            };
            // The first failure ends a known state at once: pending until
            // the round's end (see the module's comment).
            let failed = |failures: &[Failed]| {
                let control = self.lock();
                if control.leases > 0 && control.generation == generation {
                    self.publish(Nat64State::Pending, failures);
                }
            };
            let started = Instant::now();
            let round = round(
                &(self.source)(),
                &mut kept,
                &silent,
                &self.timing,
                &gate,
                &failed,
            );
            let mut control = self.lock();
            if control.leases == 0 || control.generation != generation {
                // Abandoned: paused, or resumed meanwhile. Nothing is
                // published, the backoff and the silent resolvers stay as
                // they were, and the loop waits for a lease, or starts the
                // resumed round at once.
                continue;
            }
            self.publish(round.state.clone(), &round.failures);
            silent.clone_from(&round.silent);
            // From the round's start: the answers' TTLs began then, at the
            // latest, and the ceiling bounds start to start.
            let delay = next_delay(&round, &mut backoff, &self.timing);
            let deadline = started + delay;
            // Until the refresh, or a resume after a pause, which starts a
            // round at once. Paused, the next round waits for a lease above.
            loop {
                if control.generation != generation {
                    break;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                control = self
                    .wake
                    .wait_timeout(control, left)
                    .map(|(control, _)| control)
                    .unwrap_or_else(|poisoned| poisoned.into_inner().0);
            }
        }
    }
}

/// One round: the first [`MAX_RESOLVERS`] resolvers `listed` names, asked
/// at once, each from a thread of its own, their answers added to `kept`,
/// the prefixes learned so far. A resolver listed past them isn't asked, and
/// counts as a failure (`over_limit`), as one that can't be asked does.
///
/// - **A timeout counts unless each adapter that lists its resolver has
///   one that answered** ([`Outcomes`]); a resolver no adapter lists is a
///   group of its own. Every other failure counts.
/// - **Each send goes through `gate`:** once it says no, the round sends
///   nothing more, and its caller doesn't publish it.
/// - **The first failure is reported at once** (`failed`, with the failures
///   so far), not when the round ends, so a known state never outlasts an
///   established failure. A timeout from one of `silent`, the resolvers
///   whose timeout counted in the last round, isn't reported by itself: it
///   only joins the failures a later one reports.
pub fn round(
    listed: &[Listed],
    kept: &mut Vec<Nat64Prefix>,
    silent: &[SocketAddr],
    timing: &Timing,
    gate: &dyn query::Gate,
    failed: &dyn Fn(&[Failed]),
) -> Round {
    let mut failures: Vec<Failed> = Vec::new();
    let mut asked: Vec<(SocketAddr, &[Adapter])> = Vec::new();
    for (index, item) in listed.iter().enumerate() {
        let resolver = &item.resolver;
        match resolver {
            _ if index >= MAX_RESOLVERS => failures.push((describe(resolver), "over_limit")),
            Learned::Ask(addr) => asked.push((*addr, &item.adapters)),
            Learned::Unaskable(text) => failures.push((text.clone(), "unaskable")),
            Learned::Unreadable => failures.push((describe(resolver), "unreadable")),
        }
    }
    let mut reported = false;
    // `fresh`: the failures hold one that isn't a silent resolver's timeout.
    let mut report = |failures: &[Failed], fresh: bool| {
        if !reported && fresh {
            reported = true;
            failed(failures);
        }
    };
    report(&failures, !failures.is_empty());
    let mut outcomes = Outcomes::new(&asked);
    let mut ttl: Option<Duration> = None;
    std::thread::scope(|scope| {
        let (sent, answers) = std::sync::mpsc::channel();
        let asking: Vec<_> = asked
            .iter()
            .enumerate()
            .map(|(index, (addr, _))| {
                let (addr, sent) = (*addr, sent.clone());
                scope.spawn(move || {
                    let answer =
                        query::ask(addr, query_id(), timing.attempt, timing.attempts, gate);
                    let _ = sent.send((index, answer));
                })
            })
            .collect();
        drop(sent);
        // As each answers: until every thread has ended.
        for (index, answer) in answers {
            let mut fresh = false;
            match answer {
                Ok(answer) => {
                    outcomes.hear(index, Heard::Answered);
                    for prefix in answer.prefixes {
                        // Kept up to one past the bound: enough to stay
                        // incomplete.
                        if !kept.contains(&prefix) && kept.len() <= Nat64State::MAX_PREFIXES {
                            kept.push(prefix);
                        }
                    }
                    if let Some(answer_ttl) = answer.ttl {
                        ttl = Some(ttl.map_or(answer_ttl, |ttl| ttl.min(answer_ttl)));
                    }
                }
                Err(Failure::Timeout) => outcomes.hear(index, Heard::TimedOut),
                Err(failure) => {
                    outcomes.hear(index, Heard::Failed);
                    failures.push((asked[index].0.to_string(), failure.as_str()));
                    fresh = true;
                }
            }
            // Timeouts that now count: an adapter that lists theirs has
            // finished without an answer.
            fresh |= outcomes.settle(false, silent, &mut failures);
            report(&failures, fresh);
        }
        // A thread that ended without an answer failed: it can only have
        // panicked, which its join contains.
        for asking in asking {
            let _ = asking.join();
        }
        if outcomes.unheard() > 0 {
            failures.push(("a resolver's query".to_string(), Failure::Socket.as_str()));
        }
    });
    // Every resolver has finished: each timeout counts or is excused.
    outcomes.settle(true, silent, &mut failures);
    let state = if failures.is_empty() {
        Nat64State::known(kept.iter().copied())
    } else {
        Nat64State::unknown(kept.iter().copied())
    };
    Round {
        state,
        failures,
        ttl,
        silent: outcomes.silent(),
    }
}

/// What one resolver a round asked gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    /// An answer, with or without a prefix.
    Answered,
    /// No reply within its sends.
    TimedOut,
    /// Any other failure: it counts whatever its adapters' resolvers gave.
    Failed,
}

/// What the resolvers a round asked have given so far, and which of their
/// timeouts count (#615). A resolver's timeout:
/// - **is excused** once each adapter that lists it has a resolver that
///   answered: an adapter's resolvers serve one access network;
/// - **counts** once an adapter that lists it has finished without an
///   answer (every resolver it lists silent or failed), or at once when no
///   adapter is known to list it;
/// - **isn't settled** before either.
///
/// An adapter's resolvers that weren't asked (past the bound, unaskable)
/// neither answer nor wait.
struct Outcomes<'a> {
    asked: &'a [(SocketAddr, &'a [Adapter])],
    heard: Vec<Option<Heard>>,
    /// Each timeout already added to the failures.
    counted: Vec<bool>,
}

impl<'a> Outcomes<'a> {
    fn new(asked: &'a [(SocketAddr, &'a [Adapter])]) -> Self {
        Outcomes {
            asked,
            heard: vec![None; asked.len()],
            counted: vec![false; asked.len()],
        }
    }

    fn hear(&mut self, index: usize, heard: Heard) {
        if let Some(slot) = self.heard.get_mut(index) {
            *slot = Some(heard);
        }
    }

    /// The resolvers asked that haven't been heard from.
    fn unheard(&self) -> usize {
        self.heard.iter().filter(|heard| heard.is_none()).count()
    }

    /// Whether resolver `index`'s timeout counts: `None` while that isn't
    /// settled. With `ended`, every resolver has finished, so every
    /// adapter has.
    fn counts(&self, index: usize, ended: bool) -> Option<bool> {
        let adapters = self.asked.get(index)?.1;
        if adapters.is_empty() {
            return Some(true);
        }
        let mut unsettled = false;
        for adapter in adapters {
            let mut members = self
                .asked
                .iter()
                .zip(&self.heard)
                .filter(|((_, listing), _)| listing.contains(adapter))
                .map(|(_, heard)| *heard);
            if members.clone().any(|heard| heard == Some(Heard::Answered)) {
                continue;
            }
            if ended || members.all(|heard| heard.is_some()) {
                return Some(true);
            }
            unsettled = true;
        }
        if unsettled { None } else { Some(false) }
    }

    /// Adds each timeout that now counts to `failures`, once, in the order
    /// asked: whether one of them is fresh, from a resolver not in `silent`.
    fn settle(&mut self, ended: bool, silent: &[SocketAddr], failures: &mut Vec<Failed>) -> bool {
        let mut fresh = false;
        for index in 0..self.asked.len() {
            if self.heard[index] != Some(Heard::TimedOut) || self.counted[index] {
                continue;
            }
            if self.counts(index, ended) == Some(true) {
                self.counted[index] = true;
                let addr = self.asked[index].0;
                failures.push((addr.to_string(), Failure::Timeout.as_str()));
                fresh |= !silent.contains(&addr);
            }
        }
        fresh
    }

    /// The resolvers whose timeout counted.
    fn silent(&self) -> Vec<SocketAddr> {
        self.asked
            .iter()
            .zip(&self.counted)
            .filter(|(_, counted)| **counted)
            .map(|((addr, _), _)| *addr)
            .collect()
    }
}

/// A round's sends, allowed while a lease of its generation is held. The
/// check and the send are one step, under the lock [`Lease`]'s drop takes,
/// so once the last lease's drop has returned, no send it didn't cover can
/// follow; the send itself doesn't block ([`query::ask`]).
struct LeaseGate<'a> {
    shared: &'a Shared,
    generation: u64,
}

impl query::Gate for LeaseGate<'_> {
    fn run(&self, send: &dyn Fn() -> std::io::Result<usize>) -> Option<std::io::Result<usize>> {
        let control = self.shared.lock();
        if control.leases == 0 || control.generation != self.generation {
            return None;
        }
        #[cfg(test)]
        self.shared.before_send();
        let sent = send();
        drop(control);
        Some(sent)
    }
}

/// A resolver as logs name it.
fn describe(resolver: &Learned) -> String {
    match resolver {
        Learned::Ask(addr) => addr.to_string(),
        Learned::Unaskable(text) => text.clone(),
        Learned::Unreadable => "a resolver file".to_string(),
    }
}

/// How long to wait after `round`: its TTL within the floor and the
/// ceiling, or after a failure the backoff, which `backoff` carries from
/// one failed round to the next.
pub fn next_delay(round: &Round, backoff: &mut Option<Duration>, timing: &Timing) -> Duration {
    if round.failures.is_empty() {
        *backoff = None;
        round
            .ttl
            .unwrap_or(timing.ceiling)
            .clamp(timing.floor, timing.ceiling)
    } else {
        let delay = backoff.map_or(timing.backoff, |last| (last * 2).min(timing.ceiling));
        *backoff = Some(delay);
        delay
    }
}

/// A state's name, as logs and stats give it.
pub fn state_name(state: &Nat64State) -> &'static str {
    match state {
        Nat64State::Pending => "pending",
        Nat64State::Known(_) => "known",
        Nat64State::Unknown(_) => "unknown",
        Nat64State::Incomplete(_) => "incomplete",
    }
}

/// A query ID: unpredictable from outside the process (std's randomly
/// keyed hasher, over the time and a count).
fn query_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNT.fetch_add(1, Ordering::Relaxed));
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default(),
    );
    (hasher.finish() & 0xffff) as u16
}

#[cfg(test)]
mod tests {
    use super::query::tests::{reply_to, resolver};
    use super::*;
    use hickory_proto::op::ResponseCode;
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::Receiver;

    /// A host that publishes nowhere.
    fn host() -> Host {
        Host {
            thread: "nat64-test",
            publish: Arc::new(|_| {}),
        }
    }

    /// A host that records what discovery publishes.
    fn recording() -> (Host, Arc<Mutex<Vec<Nat64State>>>) {
        let published = Arc::new(Mutex::new(Vec::new()));
        let seen = published.clone();
        let host = Host {
            thread: "nat64-test",
            publish: Arc::new(move |state: &Nat64State| seen.lock().unwrap().push(state.clone())),
        };
        (host, published)
    }

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    fn prefix(text: &str, len: u8) -> Nat64Prefix {
        Nat64Prefix::new(v6(text), len).unwrap()
    }

    /// An `ipv4only.arpa` answer under `prefix`, a /96: 192.0.0.170 last.
    fn under(prefix: &str) -> Ipv6Addr {
        let mut segments = v6(prefix).segments();
        segments[6] = 0xc000;
        segments[7] = 0x00aa;
        Ipv6Addr::from(segments)
    }

    const FAST: Timing = Timing {
        attempt: Duration::from_millis(150),
        attempts: 1,
        floor: Duration::from_millis(50),
        ceiling: Duration::from_millis(200),
        backoff: Duration::from_millis(50),
    };

    /// A resolver whose answer `answers` holds, changeable: the prefixes
    /// its AAAA records embed at /96, or `None` to answer SERVFAIL.
    fn dns64(answers: Arc<Mutex<Option<Vec<&'static str>>>>) -> (SocketAddr, Receiver<Vec<u8>>) {
        resolver(move |query| {
            let answer = answers.lock().unwrap().clone();
            vec![match answer {
                Some(prefixes) => {
                    let records: Vec<(Ipv6Addr, u32)> =
                        prefixes.iter().map(|prefix| (under(prefix), 30)).collect();
                    reply_to(query, ResponseCode::NoError, &records, None, |_| {})
                }
                None => reply_to(query, ResponseCode::ServFail, &[], None, |_| {}),
            }]
        })
    }

    /// A resolver no adapter is known to list: a group of its own.
    fn ask(addr: SocketAddr) -> Listed {
        Learned::Ask(addr).into()
    }

    #[test]
    fn a_round_is_the_union_of_every_answer() {
        // Two interfaces: one's resolver advertises a prefix, the other's
        // answers NODATA, as a VPN beside the physical link.
        let (one, _) = dns64(Arc::new(Mutex::new(Some(vec!["2a00:1:2:3::"]))));
        let (other, _) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let mut kept = Vec::new();
        let union = round(
            &[ask(one), ask(other)],
            &mut kept,
            &[],
            &FAST,
            &query::Open,
            &|_| {},
        );
        assert_eq!(
            union.state,
            Nat64State::Known(vec![prefix("2a00:1:2:3::", 96)])
        );
        assert!(union.failures.is_empty());
        assert_eq!(union.ttl, Some(Duration::from_secs(30)));
    }

    #[test]
    fn a_rounds_ttl_is_its_answers_smallest() {
        let records = |ttl: u32| {
            move |query: &[u8]| {
                vec![reply_to(
                    query,
                    ResponseCode::NoError,
                    &[(under("2a00:1:2:3::"), ttl)],
                    None,
                    |_| {},
                )]
            }
        };
        let (long, _) = resolver(records(300));
        let (short, _) = resolver(records(40));
        let mut kept = Vec::new();
        let both = round(
            &[ask(long), ask(short)],
            &mut kept,
            &[],
            &FAST,
            &query::Open,
            &|_| {},
        );
        assert_eq!(both.ttl, Some(Duration::from_secs(40)));
    }

    #[test]
    fn one_resolver_failing_leaves_the_state_unknown() {
        let (answers, _) = dns64(Arc::new(Mutex::new(Some(vec!["2a00:1:2:3::"]))));
        let (failing, _) = dns64(Arc::new(Mutex::new(None)));
        let mut kept = Vec::new();
        let failed = round(
            &[ask(answers), ask(failing)],
            &mut kept,
            &[],
            &FAST,
            &query::Open,
            &|_| {},
        );
        assert_eq!(
            failed.state,
            Nat64State::Unknown(vec![prefix("2a00:1:2:3::", 96)])
        );
        assert_eq!(failed.failures, vec![(failing.to_string(), "rcode")]);
        // So does one that can't be asked.
        let mut kept = Vec::new();
        let unaskable = round(
            &[
                ask(answers),
                Learned::Unaskable("fe80::1%wlan9".into()).into(),
            ],
            &mut kept,
            &[],
            &FAST,
            &query::Open,
            &|_| {},
        );
        assert_eq!(
            unaskable.state,
            Nat64State::Unknown(vec![prefix("2a00:1:2:3::", 96)])
        );
        assert_eq!(
            unaskable.failures,
            vec![("fe80::1%wlan9".to_string(), "unaskable")]
        );
        // And so does a resolver file that can't be read: what it lists is
        // unknown, never none (design 0010: a file replaced while confined).
        let mut kept = Vec::new();
        let unreadable = round(
            &[ask(answers), Learned::Unreadable.into()],
            &mut kept,
            &[],
            &FAST,
            &query::Open,
            &|_| {},
        );
        assert_eq!(
            unreadable.state,
            Nat64State::Unknown(vec![prefix("2a00:1:2:3::", 96)])
        );
        assert_eq!(
            unreadable.failures,
            vec![("a resolver file".to_string(), "unreadable")]
        );
        let alone = round(
            &[Learned::Unreadable.into()],
            &mut Vec::new(),
            &[],
            &FAST,
            &query::Open,
            &|_| {},
        );
        assert_eq!(alone.state, Nat64State::Unknown(Vec::new()));
    }

    #[test]
    fn no_resolver_listed_is_known_and_empty() {
        let mut kept = Vec::new();
        let none = round(&[], &mut kept, &[], &FAST, &query::Open, &|_| {});
        assert_eq!(none.state, Nat64State::NONE);
        assert_eq!(none.ttl, None);
    }

    #[test]
    fn learned_prefixes_are_kept_and_past_sixteen_the_state_is_incomplete() {
        let answers = Arc::new(Mutex::new(Some(vec!["2a00:1:2:3::"])));
        let (addr, _) = dns64(answers.clone());
        let mut kept = Vec::new();
        round(&[ask(addr)], &mut kept, &[], &FAST, &query::Open, &|_| {});
        // A refresh that drops the prefix doesn't forget it.
        *answers.lock().unwrap() = Some(vec![]);
        assert_eq!(
            round(&[ask(addr)], &mut kept, &[], &FAST, &query::Open, &|_| {}).state,
            Nat64State::Known(vec![prefix("2a00:1:2:3::", 96)])
        );
        // A failed refresh keeps it too.
        *answers.lock().unwrap() = None;
        assert_eq!(
            round(&[ask(addr)], &mut kept, &[], &FAST, &query::Open, &|_| {}).state,
            Nat64State::Unknown(vec![prefix("2a00:1:2:3::", 96)])
        );
        // Seventeen distinct prefixes: incomplete, for good.
        let seventeen: Vec<&'static str> = vec![
            "2a00:1:1::",
            "2a00:1:2::",
            "2a00:1:3::",
            "2a00:1:4::",
            "2a00:1:5::",
            "2a00:1:6::",
            "2a00:1:7::",
            "2a00:1:8::",
            "2a00:1:9::",
            "2a00:1:a::",
            "2a00:1:b::",
            "2a00:1:c::",
            "2a00:1:d::",
            "2a00:1:e::",
            "2a00:1:f::",
            "2a00:1:10::",
            "2a00:1:11::",
        ];
        *answers.lock().unwrap() = Some(seventeen);
        let state = round(&[ask(addr)], &mut kept, &[], &FAST, &query::Open, &|_| {}).state;
        assert!(
            matches!(state, Nat64State::Incomplete(ref kept) if kept.len() == 16),
            "{state:?}"
        );
        *answers.lock().unwrap() = Some(vec![]);
        assert!(matches!(
            round(&[ask(addr)], &mut kept, &[], &FAST, &query::Open, &|_| {}).state,
            Nat64State::Incomplete(_)
        ));
        assert_eq!(kept.len(), Nat64State::MAX_PREFIXES + 1);
    }

    #[test]
    fn refresh_follows_the_ttl_within_bounds_and_backs_off_after_failure() {
        let known = |ttl: Option<u64>| Round {
            state: Nat64State::NONE,
            failures: vec![],
            ttl: ttl.map(Duration::from_secs),
            silent: vec![],
        };
        let failed = Round {
            state: Nat64State::unknown([]),
            failures: vec![("192.0.2.1:53".into(), "timeout")],
            ttl: None,
            silent: vec!["192.0.2.1:53".parse().unwrap()],
        };
        let mut backoff = None;
        let timing = Timing::DESIGN;
        assert_eq!(
            next_delay(&known(Some(30)), &mut backoff, &timing),
            Duration::from_secs(30)
        );
        assert_eq!(
            next_delay(&known(Some(3600)), &mut backoff, &timing),
            Duration::from_secs(60)
        );
        assert_eq!(
            next_delay(&known(Some(0)), &mut backoff, &timing),
            Duration::from_secs(5)
        );
        assert_eq!(
            next_delay(&known(None), &mut backoff, &timing),
            Duration::from_secs(60)
        );
        let backoffs: Vec<u64> = (0..6)
            .map(|_| next_delay(&failed, &mut backoff, &timing).as_secs())
            .collect();
        assert_eq!(backoffs, vec![5, 10, 20, 40, 60, 60]);
        // A success resets it.
        next_delay(&known(Some(30)), &mut backoff, &timing);
        assert_eq!(
            next_delay(&failed, &mut backoff, &timing),
            Duration::from_secs(5)
        );
    }

    fn wait_for(discovery: &Discovery, wanted: impl Fn(&Nat64State) -> bool) -> Nat64State {
        wait_within(discovery, Duration::from_secs(5), wanted)
    }

    /// The state once `wanted` holds, or as it is after `within`.
    fn wait_within(
        discovery: &Discovery,
        within: Duration,
        wanted: impl Fn(&Nat64State) -> bool,
    ) -> Nat64State {
        let deadline = Instant::now() + within;
        loop {
            let state = discovery.state();
            if wanted(&state) || Instant::now() > deadline {
                return state;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn pending_until_a_lease_then_published_and_refreshed() {
        let answers = Arc::new(Mutex::new(Some(vec!["2a00:1:2:3::"])));
        let (addr, queries) = dns64(answers.clone());
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        let target = Arc::new(Mutex::new(addr));
        let listed = target.clone();
        let (host, published) = recording();
        let discovery = Discovery::new(
            Arc::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                vec![ask(*listed.lock().unwrap())]
            }),
            FAST,
            host,
        );
        // Nothing runs, and nothing is sent, without a lease.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(discovery.state(), Nat64State::Pending);
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        assert!(queries.try_recv().is_err());
        assert!(published.lock().unwrap().is_empty());

        let lease = discovery.lease();
        assert_eq!(
            wait_for(&discovery, |state| *state != Nat64State::Pending),
            Nat64State::Known(vec![prefix("2a00:1:2:3::", 96)])
        );
        // The host heard it, as `state()` reads it.
        assert_eq!(published.lock().unwrap().last(), Some(&discovery.state()));
        // Refreshed: a failing resolver turns it unknown, with the prefix.
        *answers.lock().unwrap() = None;
        assert_eq!(
            wait_for(&discovery, |state| matches!(state, Nat64State::Unknown(_))),
            Nat64State::Unknown(vec![prefix("2a00:1:2:3::", 96)])
        );
        // And back.
        *answers.lock().unwrap() = Some(vec!["2a00:5::"]);
        assert_eq!(
            wait_for(&discovery, |state| matches!(state, Nat64State::Known(_))),
            Nat64State::Known(vec![prefix("2a00:1:2:3::", 96), prefix("2a00:5::", 96)])
        );

        // Paused: no lease, no query, and no round: the list isn't read.
        drop(lease);
        std::thread::sleep(Duration::from_millis(300));
        while queries.try_recv().is_ok() {}
        let read = asked.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(500));
        assert!(queries.try_recv().is_err(), "a query while paused");
        assert_eq!(asked.load(Ordering::SeqCst), read, "a round while paused");

        // Resumed: pending at once. Its first round asks a resolver that
        // never answers, so it is still pending when read; then known again.
        let (silent, _) = resolver(|_| vec![]);
        *target.lock().unwrap() = silent;
        let _lease = discovery.lease();
        assert_eq!(discovery.state(), Nat64State::Pending);
        *target.lock().unwrap() = addr;
        assert!(matches!(
            wait_for(&discovery, |state| matches!(state, Nat64State::Known(_))),
            Nat64State::Known(_)
        ));
    }

    /// However many resolvers the OS lists, a bounded read copies only the
    /// first failures: 10,000 listed that can't be asked fail 10,000 times
    /// (8 asked, the rest past the round's 8), and `stats_bounded` gives the
    /// first 16, in order.
    #[test]
    fn bounded_stats_copy_only_the_first_failures() {
        let listed: Vec<Listed> = (0..10_000)
            .map(|n| Learned::Unaskable(format!("fe80::{n:x}")).into())
            .collect();
        // One round, then none for a minute: no later round's pending
        // state comes between the reads.
        let once = Timing {
            floor: Duration::from_secs(60),
            ceiling: Duration::from_secs(60),
            backoff: Duration::from_secs(60),
            ..FAST
        };
        let discovery = Discovery::new(Arc::new(move || listed.clone()), once, host());
        let _lease = discovery.lease();
        let deadline = Instant::now() + Duration::from_secs(10);
        while discovery.state() != Nat64State::unknown([]) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(discovery.state(), Nat64State::unknown([]));
        assert_eq!(
            discovery.stats()["failures"].as_array().unwrap().len(),
            10_000
        );
        let mut first = vec!["unaskable"; MAX_RESOLVERS];
        first.extend(vec!["over_limit"; 16 - MAX_RESOLVERS]);
        assert_eq!(
            discovery.stats_bounded(16, 16),
            json!({ "state": "unknown", "prefixes": [], "failures": first })
        );
        assert_eq!(discovery.stats_bounded(16, 0)["failures"], json!([]));
    }

    /// A bounded read doesn't wait for a publication's log line, which names
    /// every resolver's failure (#292 review, round 2): with the round's
    /// line held, `stats_bounded` answers the new state at once.
    #[test]
    fn a_bounded_read_doesnt_wait_for_the_log_line() {
        let listed: Vec<Listed> = (0..10_000)
            .map(|n| Learned::Unaskable(format!("fe80::{n:x}")).into())
            .collect();
        let once = Timing {
            floor: Duration::from_secs(60),
            ceiling: Duration::from_secs(60),
            backoff: Duration::from_secs(60),
            ..FAST
        };
        let discovery = Discovery::new(Arc::new(move || listed.clone()), once, host());
        // Every wait is bounded, so any failure ends the test rather than
        // hanging it (#292 review, round 3).
        let (reached, held) = std::sync::mpsc::channel::<()>();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Mutex::new(released);
        // Only a change logs: the first is the round's end.
        let logs = Arc::new(AtomicUsize::new(0));
        *discovery.shared.before_log.lock().unwrap() = Some(Arc::new(move || {
            if logs.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = reached.send(());
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
            }
        }));
        let _lease = discovery.lease();
        held.recv_timeout(Duration::from_secs(10))
            .expect("the round's line never came");
        let read = std::thread::scope(|scope| {
            let (sent, read) = std::sync::mpsc::channel();
            let discovery = &discovery;
            scope.spawn(move || {
                let _ = sent.send(discovery.stats_bounded(16, 16));
            });
            let answer = read.recv_timeout(Duration::from_secs(5));
            // Let the line go either way, so a reader stuck behind it ends.
            let _ = release.send(());
            answer
        });
        let read = read.expect("stats_bounded waited for the log line");
        assert_eq!(read["state"], "unknown");
        assert_eq!(read["failures"].as_array().unwrap().len(), 16);
    }

    #[test]
    fn stats_give_the_state_its_prefixes_and_why_resolvers_failed() {
        let answers = Arc::new(Mutex::new(Some(vec!["2001:db8:64::"])));
        let (addr, _) = dns64(answers.clone());
        let listed = Arc::new(Mutex::new(vec![ask(addr)]));
        let source = listed.clone();
        let discovery = Discovery::new(
            Arc::new(move || source.lock().unwrap().clone()),
            FAST,
            host(),
        );
        assert_eq!(
            discovery.stats(),
            json!({ "state": "pending", "prefixes": [], "failures": [] })
        );
        let lease = discovery.lease();
        wait_for(&discovery, |state| matches!(state, Nat64State::Known(_)));
        assert_eq!(
            discovery.stats(),
            json!({ "state": "known", "prefixes": ["2001:db8:64::/96"], "failures": [] })
        );
        // Bounded: the prefixes cut as they are read.
        assert_eq!(discovery.stats_bounded(1, 0), discovery.stats());
        assert_eq!(
            discovery.stats_bounded(0, 16),
            json!({ "state": "known", "prefixes": [], "failures": [] })
        );
        // Unknown, then unknown for another reason: the reasons follow the
        // last round, though the state doesn't change.
        *answers.lock().unwrap() = None;
        wait_for(&discovery, |state| matches!(state, Nat64State::Unknown(_)));
        let failed = |discovery: &Discovery| discovery.stats()["failures"].clone();
        let deadline = Instant::now() + Duration::from_secs(5);
        while failed(&discovery) != json!(["rcode"]) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(failed(&discovery), json!(["rcode"]));
        *listed.lock().unwrap() = vec![Learned::Unaskable("fe80::1".into()).into()];
        // The round's first failure publishes pending, with that failure, and
        // its end publishes unknown with the round's prefixes: wait for the
        // end, not only for the failure (a race the macOS runner found).
        let expected = json!({ "state": "unknown", "prefixes": ["2001:db8:64::/96"], "failures": ["unaskable"] });
        let deadline = Instant::now() + Duration::from_secs(5);
        while discovery.stats() != expected && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(discovery.stats(), expected);
        // Paused, then resumed: pending, with no failure of its own yet. The
        // resumed round asks a resolver that never answers, so it is still
        // pending when read.
        let (silent, _) = resolver(|_| vec![]);
        *listed.lock().unwrap() = vec![ask(silent)];
        drop(lease);
        let _lease = discovery.lease();
        assert_eq!(
            discovery.stats(),
            json!({ "state": "pending", "prefixes": [], "failures": [] })
        );
    }

    #[test]
    fn every_query_is_ipv4only_arpa_aaaa_and_only_to_the_resolvers_learned() {
        let (one, one_queries) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let (two, two_queries) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let mut kept = Vec::new();
        round(
            &[ask(one), ask(two), ask(one)],
            &mut kept,
            &[],
            &FAST,
            &query::Open,
            &|_| {},
        );
        for queries in [one_queries, two_queries] {
            let sent: Vec<Vec<u8>> = queries.try_iter().collect();
            assert!(!sent.is_empty());
            for query in sent {
                let message = hickory_proto::op::Message::from_vec(&query).unwrap();
                assert_eq!(message.queries.len(), 1);
                assert_eq!(message.queries[0].name().to_ascii(), query::NAME);
                assert_eq!(
                    message.queries[0].query_type(),
                    hickory_proto::rr::RecordType::AAAA
                );
            }
        }
    }

    /// A resolver that takes queries and never answers: each one it gets
    /// is reported.
    fn silent() -> (SocketAddr, Receiver<Vec<u8>>) {
        resolver(|_| vec![])
    }

    /// A one-round timing: a refresh only after `ceiling`.
    fn slow(attempt: Duration, attempts: u32) -> Timing {
        Timing {
            attempt,
            attempts,
            ceiling: Duration::from_secs(30),
            floor: Duration::from_secs(30),
            ..FAST
        }
    }

    #[test]
    fn a_pause_stops_the_round_under_way_and_it_is_not_published() {
        // A full round of resolvers that never answer, each sent to twice.
        let silent: Vec<(SocketAddr, Receiver<Vec<u8>>)> =
            (0..MAX_RESOLVERS).map(|_| silent()).collect();
        let learned: Vec<Listed> = silent.iter().map(|(addr, _)| ask(*addr)).collect();
        let discovery = Discovery::new(
            Arc::new(move || learned.clone()),
            slow(Duration::from_millis(300), 2),
            host(),
        );
        let lease = discovery.lease();
        for (_, queries) in &silent {
            queries.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        drop(lease);
        // Past both sends: no resend, and nothing published.
        std::thread::sleep(Duration::from_millis(900));
        for (_, queries) in &silent {
            assert!(queries.try_recv().is_err(), "a resend after the pause");
        }
        assert_eq!(discovery.state(), Nat64State::Pending);
        assert_eq!(discovery.stats()["failures"], json!([]));
    }

    #[test]
    fn the_last_leases_drop_waits_for_the_send_it_allowed_and_nothing_follows() {
        // Both reviews' round 2 probes, for a gate that holds the lock
        // through the send: between a send's check and the send, under the
        // lock, the hook waits 200 ms, for the first send and for the
        // resend. The last lease's drop, called then, returns only once
        // that send is done, and nothing follows it.
        for (delayed, sent_before) in [(1, 1), (2, 2)] {
            let (addr, queries) = silent();
            let discovery = Discovery::new(
                Arc::new(move || vec![ask(addr)]),
                slow(Duration::from_millis(300), 3),
                host(),
            );
            let checked = Arc::new(std::sync::Barrier::new(2));
            let hook_checked = checked.clone();
            let sends = Arc::new(AtomicUsize::new(0));
            *discovery.shared.before_send.lock().unwrap() = Some(Arc::new(move || {
                if sends.fetch_add(1, Ordering::SeqCst) + 1 == delayed {
                    hook_checked.wait();
                    std::thread::sleep(Duration::from_millis(200));
                }
            }));
            let lease = discovery.lease();
            // That send has passed its check, and hasn't sent.
            checked.wait();
            let dropping = Instant::now();
            drop(lease);
            let waited = dropping.elapsed();
            assert!(
                waited >= Duration::from_millis(150),
                "send {delayed}: {waited:?}"
            );
            // The sends it allowed, and nothing after.
            for _ in 0..sent_before {
                queries.recv_timeout(Duration::from_secs(1)).unwrap();
            }
            assert!(
                queries.recv_timeout(Duration::from_millis(700)).is_err(),
                "send {delayed}: a send after the last lease's drop"
            );
        }
    }

    #[test]
    fn a_pause_stops_resolvers_not_yet_asked() {
        // The adversarial review's probe: a ninth resolver, past the first
        // round's resolvers, is never asked after a pause (nor before it:
        // it is past the bound).
        let first: Vec<(SocketAddr, Receiver<Vec<u8>>)> =
            (0..MAX_RESOLVERS).map(|_| silent()).collect();
        let (ninth, ninth_queries) = silent();
        let mut learned: Vec<Listed> = first.iter().map(|(addr, _)| ask(*addr)).collect();
        learned.push(ask(ninth));
        let discovery = Discovery::new(
            Arc::new(move || learned.clone()),
            slow(Duration::from_millis(150), 1),
            host(),
        );
        let lease = discovery.lease();
        for (_, queries) in &first {
            queries.recv_timeout(Duration::from_secs(1)).unwrap();
        }
        drop(lease);
        assert!(
            ninth_queries
                .recv_timeout(Duration::from_millis(400))
                .is_err(),
            "the paused discovery sent to a resolver it hadn't asked"
        );
    }

    #[test]
    fn the_refresh_counts_from_the_rounds_start() {
        // A full round, one resolver answering 400 ms late; every answer's
        // TTL is past the 500 ms ceiling. Counted from the round's start,
        // rounds start about 500 ms apart; from its end, about 900 ms.
        let answer = |query: &[u8]| {
            vec![reply_to(
                query,
                ResponseCode::NoError,
                &[(under("2001:db8:64::"), 300)],
                None,
                |_| {},
            )]
        };
        let starts = Arc::new(Mutex::new(Vec::<Instant>::new()));
        let seen = starts.clone();
        let (first, _) = resolver(move |query| {
            seen.lock().unwrap().push(Instant::now());
            answer(query)
        });
        let mut learned = vec![ask(first)];
        for _ in 2..MAX_RESOLVERS {
            learned.push(ask(resolver(answer).0));
        }
        learned.push(ask(resolver(move |query| {
            std::thread::sleep(Duration::from_millis(400));
            answer(query)
        })
        .0));
        let timing = Timing {
            attempt: Duration::from_secs(3),
            attempts: 1,
            floor: Duration::from_millis(50),
            ceiling: Duration::from_millis(500),
            backoff: Duration::from_millis(50),
        };
        let discovery = Discovery::new(Arc::new(move || learned.clone()), timing, host());
        let _lease = discovery.lease();
        let deadline = Instant::now() + Duration::from_secs(10);
        while starts.lock().unwrap().len() < 4 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let starts = starts.lock().unwrap().clone();
        assert!(starts.len() >= 4, "{}", starts.len());
        assert_eq!(
            discovery.state(),
            Nat64State::Known(vec![prefix("2001:db8:64::", 96)])
        );
        for pair in starts.windows(2) {
            let interval = pair[1] - pair[0];
            assert!(interval < Duration::from_millis(750), "{interval:?}");
        }
    }

    #[test]
    fn past_eight_resolvers_the_rest_are_not_asked_and_the_state_is_unknown() {
        // The bound decided for a round: the first eight the OS lists.
        assert_eq!(MAX_RESOLVERS, 8);
        let answering = Arc::new(Mutex::new(Some(vec!["2001:db8:64::"])));
        let resolvers: Vec<(SocketAddr, Receiver<Vec<u8>>)> = (0..=MAX_RESOLVERS)
            .map(|_| dns64(answering.clone()))
            .collect();
        let learned: Vec<Listed> = resolvers.iter().map(|(addr, _)| ask(*addr)).collect();
        let mut kept = Vec::new();
        let round = round(&learned, &mut kept, &[], &FAST, &query::Open, &|_| {});
        assert_eq!(
            round.state,
            Nat64State::Unknown(vec![prefix("2001:db8:64::", 96)])
        );
        assert_eq!(
            round.failures,
            vec![(resolvers[MAX_RESOLVERS].0.to_string(), "over_limit")]
        );
        for (_, queries) in &resolvers[..MAX_RESOLVERS] {
            assert!(queries.try_recv().is_ok());
        }
        assert!(
            resolvers[MAX_RESOLVERS].1.try_recv().is_err(),
            "the ninth was asked"
        );
    }

    /// A state discovery published, as its log line is about to be written:
    /// the state, what `stats()` read then, and when.
    #[derive(Debug, Clone)]
    struct Published {
        state: Nat64State,
        stats: serde_json::Value,
        at: Instant,
    }

    /// Every state `discovery` publishes from now on, in order. Each entry
    /// is read under the publication's order lock, so its failures are the
    /// ones published with it. A test reads a state from this log, however
    /// briefly it lasted, rather than polling for it while it lasts (#298).
    fn transitions(discovery: &Discovery) -> Arc<Mutex<Vec<Published>>> {
        let log = Arc::new(Mutex::new(Vec::new()));
        let written = log.clone();
        let shared = Arc::downgrade(&discovery.shared);
        *discovery.shared.before_log.lock().unwrap() = Some(Arc::new(move || {
            if let Some(shared) = shared.upgrade() {
                let discovery = Discovery { shared };
                written.lock().unwrap().push(Published {
                    state: discovery.state(),
                    stats: discovery.stats(),
                    at: Instant::now(),
                });
            }
        }));
        log
    }

    /// The log once `wanted` holds of it, or as it is after 5 s.
    fn wait_log(
        log: &Mutex<Vec<Published>>,
        wanted: impl Fn(&[Published]) -> bool,
    ) -> Vec<Published> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let published = log.lock().unwrap().clone();
            if wanted(&published) || Instant::now() > deadline {
                return published;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn states(log: &[Published]) -> Vec<Nat64State> {
        log.iter()
            .map(|published| published.state.clone())
            .collect()
    }

    /// Discovery that knows no prefix from one answering resolver, then
    /// refreshes against `then`, every 30 ms, or `backoff` after a failed
    /// round's start. The known state can last as little as 30 ms, which a
    /// stalled runner's poll misses (#298): the tests read it from
    /// [`transitions`]' log.
    fn known_then(then: Vec<Listed>, attempt: Duration, backoff: Duration) -> Discovery {
        let (good, _) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        Discovery::new(
            Arc::new(move || {
                if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                    vec![ask(good)]
                } else {
                    then.clone()
                }
            }),
            Timing {
                attempt,
                attempts: 1,
                floor: Duration::from_millis(30),
                ceiling: Duration::from_millis(30),
                backoff,
            },
            host(),
        )
    }

    #[test]
    fn a_known_state_ends_at_the_first_failure_not_the_rounds_end() {
        // The adversarial review's probe, in one round: a resolver that
        // fails at once, beside one that never answers within its 2 s.
        let (failing, _) = dns64(Arc::new(Mutex::new(None)));
        let (quiet, quiet_queries) = silent();
        let discovery = known_then(
            vec![ask(failing), ask(quiet)],
            Duration::from_secs(2),
            Duration::from_secs(4),
        );
        let published = transitions(&discovery);
        let _lease = discovery.lease();
        // The refresh is under way: the quiet one has its query, and won't
        // time out for 2 s.
        quiet_queries.recv_timeout(Duration::from_secs(5)).unwrap();
        let asked = Instant::now();
        let log = wait_log(&published, |log| {
            log.iter()
                .any(|published| matches!(published.state, Nat64State::Unknown(_)))
        });
        let states = states(&log);
        assert!(states.len() >= 3, "{states:?}");
        // Known, from the first round.
        assert_eq!(states[0], Nat64State::NONE);
        // The failure is established already: pending, well before the
        // quiet one's 2 s are up.
        assert_eq!(states[1], Nat64State::Pending);
        assert!(
            log[1].at < asked + Duration::from_millis(800),
            "pending {:?} after the quiet one's query",
            log[1].at.saturating_duration_since(asked)
        );
        let target: std::net::IpAddr = "2a00:1:2:3::7f00:1".parse().unwrap();
        assert!(freedom_ipfs_addr::check_address(target, &states[1]).is_err());
        // Pending, with the failure it is pending for.
        assert_eq!(log[1].stats["state"], "pending");
        assert_eq!(log[1].stats["failures"], json!(["rcode"]));
        // The round's end: unknown.
        assert!(matches!(states[2], Nat64State::Unknown(_)), "{states:?}");
        assert!(freedom_ipfs_addr::check_address(target, &states[2]).is_err());
    }

    #[test]
    fn an_early_failure_admits_no_fixed_form_before_the_rounds_other_answers() {
        // The adversarial review's round 2 probe. Known without a prefix;
        // on the refresh, one resolver fails at once while another is held
        // before it advertises a /96 under 6to4. Read as 6to4,
        // `2002:808:808::7f00:1` is 8.8.8.8; under that /96, 127.0.0.1.
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let released = release.clone();
        let (learning, learning_queries) = resolver(move |query| {
            let (lock, wake) = &*released;
            let ready = lock.lock().unwrap();
            let _ready = wake.wait_while(ready, |ready| !*ready).unwrap();
            vec![reply_to(
                query,
                ResponseCode::NoError,
                &[(v6("2002:808:808::c000:aa"), 30)],
                None,
                |_| {},
            )]
        });
        let (failing, _) = dns64(Arc::new(Mutex::new(None)));
        let discovery = known_then(
            vec![ask(learning), ask(failing)],
            Duration::from_secs(2),
            Duration::from_secs(4),
        );
        let published = transitions(&discovery);
        let _lease = discovery.lease();
        learning_queries
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let target: std::net::IpAddr = "2002:808:808::7f00:1".parse().unwrap();
        // While the learning answer is out, every state published so far:
        // known, from the first round, then pending, which admits no IPv6
        // target but an IPv4-mapped one.
        let early = states(&wait_log(&published, |log| log.len() >= 2));
        assert_eq!(early, vec![Nat64State::NONE, Nat64State::Pending]);
        assert!(freedom_ipfs_addr::check_address(target, &early[1]).is_err());
        let mapped: std::net::IpAddr = "::ffff:8.8.8.8".parse().unwrap();
        assert!(freedom_ipfs_addr::check_address(mapped, &early[1]).is_ok());
        // Released: the round's end, unknown with the /96, refuses it, and
        // nothing came between.
        let (lock, wake) = &*release;
        *lock.lock().unwrap() = true;
        wake.notify_all();
        let log = states(&wait_log(&published, |log| {
            log.iter().any(|published| {
                matches!(&published.state, Nat64State::Unknown(prefixes) if !prefixes.is_empty())
            })
        }));
        let end = Nat64State::unknown([prefix("2002:808:808::", 96)]);
        assert_eq!(
            log,
            vec![Nat64State::NONE, Nat64State::Pending, end.clone()]
        );
        assert!(freedom_ipfs_addr::check_address(target, &end).is_err());
    }

    #[test]
    fn a_resolver_past_the_bound_ends_a_known_state_when_the_round_begins() {
        let first: Vec<(SocketAddr, Receiver<Vec<u8>>)> =
            (0..MAX_RESOLVERS).map(|_| silent()).collect();
        let mut then: Vec<Listed> = first.iter().map(|(addr, _)| ask(*addr)).collect();
        then.push(ask(silent().0));
        let discovery = known_then(then, Duration::from_secs(2), Duration::from_secs(4));
        let published = transitions(&discovery);
        let _lease = discovery.lease();
        // The refresh is under way: its first resolver has its query.
        first[0].1.recv_timeout(Duration::from_secs(5)).unwrap();
        let asked = Instant::now();
        let log = wait_log(&published, |log| log.len() >= 2);
        let states = states(&log);
        assert!(states.len() >= 2, "{states:?}");
        // Known, from the first round; then, well before any of the round's
        // 2 s timeouts, pending, with the failure it is pending for.
        assert_eq!(states[..2], [Nat64State::NONE, Nat64State::Pending]);
        assert!(
            log[1].at < asked + Duration::from_millis(800),
            "pending {:?} after the round's first query",
            log[1].at.saturating_duration_since(asked)
        );
        assert_eq!(log[1].stats["failures"], json!(["over_limit"]));
    }

    /// A read sees one publication's state and failures together (#303):
    /// with publications alternating between two pairs, no read pairs one's
    /// state with the other's failures.
    #[test]
    fn a_read_pairs_one_publications_state_and_failures() {
        let discovery = Discovery::new(Arc::new(Vec::new), FAST, host());
        let unknown = vec![(String::from("a"), "unaskable")];
        let pending = vec![(String::from("b"), "rcode"), (String::from("c"), "rcode")];
        let stop = std::sync::atomic::AtomicBool::new(false);
        let reads = std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut reads = 0u32;
                while !stop.load(Ordering::SeqCst) {
                    let stats = discovery.stats();
                    let pair = (
                        stats["state"].as_str().unwrap().to_owned(),
                        stats["failures"].as_array().unwrap().len(),
                    );
                    match (pair.0.as_str(), pair.1) {
                        // The start's, then the two publications'.
                        ("pending", 0) | ("unknown", 1) | ("pending", 2) => {}
                        _ => panic!("a torn read: {stats}"),
                    }
                    reads += 1;
                }
                reads
            });
            for _ in 0..2_000 {
                discovery.shared.publish(Nat64State::unknown([]), &unknown);
                discovery.shared.publish(Nat64State::Pending, &pending);
            }
            stop.store(true, Ordering::SeqCst);
            reader.join().unwrap()
        });
        assert!(reads > 0);
    }

    /// `addr`, as the adapter `adapter` lists it.
    fn on(adapter: &str, addr: SocketAddr) -> Listed {
        Listed::on(Adapter(adapter.into()), Learned::Ask(addr))
    }

    /// `addr`, as each of `adapters` lists it.
    fn on_each(adapters: &[&str], addr: SocketAddr) -> Listed {
        Listed {
            resolver: Learned::Ask(addr),
            adapters: adapters
                .iter()
                .map(|name| Adapter((*name).into()))
                .collect(),
        }
    }

    /// A round over `listed`, after one whose silent resolvers were
    /// `silent`, and every report of its failures as they came.
    fn round_after(listed: &[Listed], silent: &[SocketAddr]) -> (Round, Vec<Vec<Failed>>) {
        let reports = Mutex::new(Vec::new());
        let round = round(
            listed,
            &mut Vec::new(),
            silent,
            &FAST,
            &query::Open,
            &|failures| reports.lock().unwrap().push(failures.to_vec()),
        );
        (round, reports.into_inner().unwrap())
    }

    /// #615's adapter: the router's address on the old prefix, kept after
    /// a renumbering, times out beside the router's other addresses, which
    /// answer. Another adapter's resolver answers too. Wherever the silent
    /// one is listed, the state is known, and nothing is reported.
    #[test]
    fn a_timeout_beside_an_answer_on_its_adapter_doesnt_count() {
        let (new, _) = dns64(Arc::new(Mutex::new(Some(vec!["2a00:1:2:3::"]))));
        let (router, _) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let (other, _) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let (stale, stale_queries) = silent();
        let known = Nat64State::Known(vec![prefix("2a00:1:2:3::", 96)]);
        for listed in [
            vec![on("wifi", stale), on("wifi", new), on("wifi", router)],
            vec![on("wifi", new), on("vpn", other), on("wifi", stale)],
            vec![on("wifi", stale), on("wifi", new)],
        ] {
            let (round, reports) = round_after(&listed, &[]);
            assert_eq!(round.state, known, "{listed:?}");
            assert_eq!(round.failures, vec![], "{listed:?}");
            assert_eq!(round.silent, vec![], "{listed:?}");
            assert_eq!(reports, Vec::<Vec<Failed>>::new(), "{listed:?}");
            // Asked, and silent.
            assert!(stale_queries.try_recv().is_ok());
        }
        // Listed by two adapters, each with an answer: excused by both.
        let (round, _) = round_after(
            &[
                on_each(&["wifi", "ethernet"], stale),
                on("wifi", new),
                on("ethernet", router),
            ],
            &[],
        );
        assert_eq!(round.state, known);
    }

    /// An adapter whose resolvers all time out leaves the state unknown,
    /// beside another adapter's answer, and so does a silent resolver no
    /// adapter is known to list (Linux's), or one listed by an adapter with
    /// no answer as well as by one with an answer.
    #[test]
    fn an_adapter_whose_resolvers_all_time_out_is_unknown() {
        let (answering, _) = dns64(Arc::new(Mutex::new(Some(vec!["2a00:1:2:3::"]))));
        let (one, _) = silent();
        let (two, _) = silent();
        let unknown = Nat64State::Unknown(vec![prefix("2a00:1:2:3::", 96)]);
        let timeouts = |silent: &[SocketAddr]| -> Vec<Failed> {
            silent
                .iter()
                .map(|addr| (addr.to_string(), "timeout"))
                .collect()
        };
        let (round, reports) = round_after(
            &[on("vpn", one), on("wifi", answering), on("vpn", two)],
            &[],
        );
        assert_eq!(round.state, unknown);
        assert_eq!(round.failures, timeouts(&[one, two]));
        assert_eq!(round.silent, vec![one, two]);
        // Reported once, when the adapter's first timeout was established.
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert!(!reports[0].is_empty());

        // No adapter known: a group of its own.
        let (round, reports) = round_after(&[on("wifi", answering), ask(one)], &[]);
        assert_eq!(round.state, unknown);
        assert_eq!(round.failures, timeouts(&[one]));
        assert_eq!(round.silent, vec![one]);
        assert_eq!(reports, vec![timeouts(&[one])]);

        // Listed by the answering adapter and by one with no answer.
        let (round, _) = round_after(
            &[on("wifi", answering), on_each(&["wifi", "vpn"], one)],
            &[],
        );
        assert_eq!(round.state, unknown);
        assert_eq!(round.failures, timeouts(&[one]));
    }

    /// Only a timeout is excused: a refusal, a malformed answer, a resolver
    /// that can't be asked, beside an answer on their adapter, still leave
    /// the state unknown, and are reported at once.
    #[test]
    fn a_refusal_beside_an_answer_on_its_adapter_still_counts() {
        let (answering, _) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let (servfail, _) = dns64(Arc::new(Mutex::new(None)));
        let (refused, _) =
            resolver(|query| vec![reply_to(query, ResponseCode::Refused, &[], None, |_| {})]);
        // A reply to another question.
        let (malformed, _) = resolver(|query| {
            vec![reply_to(
                query,
                ResponseCode::NoError,
                &[],
                None,
                |message| {
                    message.queries.clear();
                },
            )]
        });
        for (failing, why) in [
            (servfail, "rcode"),
            (refused, "rcode"),
            (malformed, "malformed"),
        ] {
            let (round, reports) = round_after(&[on("wifi", answering), on("wifi", failing)], &[]);
            let failed = vec![(failing.to_string(), why)];
            assert_eq!(round.state, Nat64State::unknown([]), "{why}");
            assert_eq!(round.failures, failed, "{why}");
            assert_eq!(round.silent, vec![], "{why}");
            assert_eq!(reports, vec![failed.clone()], "{why}");
            // Silent last round makes no difference to another failure.
            let (_, reports) =
                round_after(&[on("wifi", answering), on("wifi", failing)], &[failing]);
            assert_eq!(reports, vec![failed], "{why}");
        }
        let unaskable = Listed::on(Adapter("wifi".into()), Learned::Unaskable("fe80::1".into()));
        let (round, _) = round_after(&[on("wifi", answering), unaskable], &[]);
        assert_eq!(round.failures, vec![("fe80::1".to_string(), "unaskable")]);
    }

    /// A timeout is settled only once its adapter's other resolvers are:
    /// an answer that comes after it excuses it, and a failure, or a
    /// resolver never heard from, makes it count.
    #[test]
    fn a_timeout_waits_for_its_adapters_other_resolvers() {
        let (one, two): (SocketAddr, SocketAddr) = (
            "192.0.2.1:53".parse().unwrap(),
            "192.0.2.2:53".parse().unwrap(),
        );
        let wifi = [Adapter("wifi".into())];
        let asked = [(one, &wifi[..]), (two, &wifi[..])];
        let timed_out = || {
            let mut outcomes = Outcomes::new(&asked);
            outcomes.hear(0, Heard::TimedOut);
            outcomes
        };
        let mut failures = Vec::new();

        let mut answered = timed_out();
        assert_eq!(answered.counts(0, false), None);
        assert!(!answered.settle(false, &[], &mut failures));
        assert_eq!(failures, vec![]);
        answered.hear(1, Heard::Answered);
        assert_eq!(answered.counts(0, false), Some(false));
        assert!(!answered.settle(true, &[], &mut failures));
        assert_eq!(failures, vec![]);
        assert_eq!(answered.silent(), vec![]);

        let mut failed = timed_out();
        failed.hear(1, Heard::Failed);
        assert_eq!(failed.counts(0, false), Some(true));
        assert!(failed.settle(false, &[], &mut failures));
        // Once.
        assert!(!failed.settle(true, &[], &mut failures));
        assert_eq!(failures, vec![(one.to_string(), "timeout")]);
        assert_eq!(failed.silent(), vec![one]);

        // Never heard from (its thread panicked): counts at the end.
        let mut unheard = timed_out();
        assert_eq!(unheard.counts(0, true), Some(true));
        failures.clear();
        // Silent last round: it counts, and isn't fresh.
        assert!(!unheard.settle(true, &[one], &mut failures));
        assert_eq!(failures, vec![(one.to_string(), "timeout")]);
    }

    /// How a [`scripted`] resolver answers a query.
    const ANSWER: usize = 0;
    const SILENT: usize = 1;
    const SERVFAIL: usize = 2;

    /// A resolver that answers its queries in turn as `script` says, and
    /// every one past it as its last entry: [`ANSWER`] with no prefix,
    /// [`SILENT`] not at all, [`SERVFAIL`] with a refusal. Discovery
    /// sends it one query a round ([`FAST`]), so the script is per round.
    fn scripted(script: Vec<usize>) -> (SocketAddr, Receiver<Vec<u8>>) {
        let count = AtomicUsize::new(0);
        resolver(move |query| {
            let turn = count.fetch_add(1, Ordering::SeqCst);
            match script.get(turn).or(script.last()) {
                Some(&ANSWER) => vec![reply_to(query, ResponseCode::NoError, &[], None, |_| {})],
                Some(&SERVFAIL) => {
                    vec![reply_to(query, ResponseCode::ServFail, &[], None, |_| {})]
                }
                _ => vec![],
            }
        })
    }

    /// Waits for `rounds` more queries to the resolver `queries` reports:
    /// one a round, so every round before the last of them has published.
    fn rounds(queries: &Receiver<Vec<u8>>, rounds: usize) {
        for _ in 0..rounds {
            queries.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }

    /// A silent resolver on an adapter of its own: the first round's
    /// timeout ends the state unknown, and the rounds after publish no
    /// pending for it. A refusal from it does, and so does its timeout in
    /// the round after that.
    #[test]
    fn a_resolver_silent_again_publishes_no_pending() {
        let script = vec![SILENT, SILENT, SILENT, SILENT, SERVFAIL, SILENT];
        let (quiet, queries) = scripted(script);
        let (answering, _) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let (host, published) = recording();
        let discovery = Discovery::new(
            Arc::new(move || vec![on("wifi", answering), on("vpn", quiet)]),
            FAST,
            host,
        );
        let _lease = discovery.lease();
        let unknown = Nat64State::unknown([]);
        let pending = Nat64State::Pending;
        // Four rounds silent.
        rounds(&queries, 5);
        assert_eq!(*published.lock().unwrap(), vec![unknown.clone()]);
        assert_eq!(discovery.stats()["failures"], json!(["timeout"]));
        // The fifth refuses: pending at once.
        rounds(&queries, 1);
        assert_eq!(
            *published.lock().unwrap(),
            vec![unknown.clone(), pending.clone(), unknown.clone()]
        );
        // The sixth is silent after a round it refused in: pending once
        // more, then no more.
        rounds(&queries, 4);
        assert_eq!(
            *published.lock().unwrap(),
            vec![
                unknown.clone(),
                pending.clone(),
                unknown.clone(),
                pending,
                unknown
            ]
        );
    }

    /// A resolver that answered, then goes silent: its first timeout ends
    /// the known state at once, pending, and the rounds after publish no
    /// pending for it. Beside another resolver silent from the start, the
    /// same: its first timeout is pending over the unknown state.
    #[test]
    fn a_resolver_that_answered_then_goes_silent_still_publishes_pending() {
        for stale_beside in [false, true] {
            let (quiet, queries) = scripted(vec![ANSWER, ANSWER, ANSWER, SILENT]);
            let (stale, _) = silent();
            let (host, published) = recording();
            let discovery = Discovery::new(
                Arc::new(move || {
                    let mut listed = vec![on("wifi", quiet)];
                    if stale_beside {
                        listed.push(on("vpn", stale));
                    }
                    listed
                }),
                FAST,
                host,
            );
            let _lease = discovery.lease();
            let before = if stale_beside {
                Nat64State::unknown([])
            } else {
                Nat64State::NONE
            };
            // Three rounds answered.
            rounds(&queries, 4);
            assert_eq!(*published.lock().unwrap(), vec![before.clone()]);
            // Then silent, for four.
            rounds(&queries, 4);
            assert_eq!(
                *published.lock().unwrap(),
                vec![before, Nat64State::Pending, Nat64State::unknown([])],
                "stale beside: {stale_beside}"
            );
        }
    }

    /// A timeout excused last round, by an answer on its adapter, wasn't
    /// counted: once the adapter lists it alone, its timeout ends the known
    /// state at once, pending, as any first failure does.
    #[test]
    fn a_timeout_excused_last_round_still_ends_a_known_state_at_once() {
        let (quiet, queries) = silent();
        let (answering, _) = dns64(Arc::new(Mutex::new(Some(vec![]))));
        let alone = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let listed = alone.clone();
        let (host, published) = recording();
        let discovery = Discovery::new(
            Arc::new(move || {
                if listed.load(Ordering::SeqCst) {
                    vec![on("wifi", quiet)]
                } else {
                    vec![on("wifi", answering), on("wifi", quiet)]
                }
            }),
            FAST,
            host,
        );
        let _lease = discovery.lease();
        rounds(&queries, 3);
        assert_eq!(*published.lock().unwrap(), vec![Nat64State::NONE]);
        alone.store(true, Ordering::SeqCst);
        rounds(&queries, 5);
        assert_eq!(
            *published.lock().unwrap(),
            vec![
                Nat64State::NONE,
                Nat64State::Pending,
                Nat64State::unknown([])
            ]
        );
    }

    #[test]
    fn query_ids_vary() {
        let ids: std::collections::HashSet<u16> = (0..64).map(|_| query_id()).collect();
        assert!(ids.len() > 48, "{}", ids.len());
    }
}
