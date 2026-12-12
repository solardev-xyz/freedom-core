//! A site's Swarm grant writes in order with the user's disconnects that
//! wait to detach (design 0015, D17).
//!
//! Main's reference runs a user's change's detach inside the change, under
//! the site's origin lock (`revokePermission` calls `detachManaged` before
//! it returns), so whatever the user does after the change comes after its
//! detach. The core detaches on the swarm thread, once the event loop has
//! answered the change ([`crate::swarm::engine::Engine::grant_changed`]).
//! A page's connect that came right after the chrome's disconnect was then
//! written before the disconnect's detach, whose own disconnect took it
//! back, or after a crash its journal's replay did.
//!
//! - **A connect waits** while a user's disconnect of its site waits to
//!   detach: its request is held here, unanswered, and handled once the
//!   swarm thread has told the loop that the detach ran
//!   ([`crate::serve::Event::SwarmDetached`]). The detach's journal is
//!   committed by then, so no replay can take the connect back.
//! - **At the start every connect waits** until the swarm thread has
//!   replayed the journal a crash left
//!   ([`crate::serve::Event::SwarmRecovered`]), as the reference replays it
//!   before it takes any change: a disconnect's journal can't take back a
//!   connect made after the restart.
//! - **Every later write of the site waits** behind a held one, in order,
//!   so a disconnect that comes after a held connect comes after it too.
//!   Otherwise a write goes at once: no narrowing waits while nothing of its
//!   site does, and while a connect waits the site has no connection to
//!   keep (its disconnect took it out).
//! - **Bounds:** a write waits at most [`HOLD_MS`]. `approval.grant` and
//!   `approval.revoke` are immediate methods, which main's hang watchdog
//!   gives 15 s before it kills the core and everything in flight with
//!   it; the reference's origin lock waits as long as it takes. A
//!   widening past its bound that still can't go (a connect) is answered
//!   `busy` and written nowhere. A narrowing never fails for waiting: it
//!   only ever waits behind a connect, so it goes as soon as that connect
//!   runs or ends `busy`, every write ahead of it having come earlier with
//!   the same bound. One that goes while a disconnect of its site can still
//!   be made is made again once none can ([`SwarmWrites::again`]), so what
//!   came before it and ends after it (the start's replay, a manifest op
//!   the detach waited for) can't undo it. At most [`MAX_HELD`] widenings
//!   wait, past which one is `busy` at once; a narrowing is always held.
//!   Main's cancel ends a held write `cancelled`.

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use fc_protocol::message::{CallerKind, Context};
use fc_swarm_provider::stores::manifests::Projection;
use serde_json::Value;

use super::SwarmChange;

/// The Swarm grant writes that wait at most, every site's together.
pub const MAX_HELD: usize = 64;

/// How long a held write, or a site's store op that waits for a detach on
/// the swarm thread, waits at most (design 0015, D17): well inside main's
/// 15 s hang watchdog for an immediate method.
pub const HOLD_MS: u64 = 10_000;

/// A held write: the request as main sent it, and when it is answered
/// `busy` if it can't go by then.
#[derive(Debug)]
pub struct Held {
    pub id: u64,
    pub method: String,
    pub params: Value,
    pub context: Context,
    pub deadline: Instant,
}

/// What [`SwarmWrites::admit`] does with a request.
#[derive(Debug)]
pub enum Admit {
    /// It goes now, with its params.
    Now(Value),
    /// It waits, held.
    Held,
    /// A widening that would wait, with [`MAX_HELD`] waiting already.
    Busy,
}

/// A held write, with what it is.
#[derive(Debug)]
struct Queued {
    /// A connect: it waits for its site's disconnects.
    connect: bool,
    /// An `approval.revoke`: it only takes access away.
    narrows: bool,
    write: Held,
}

/// The order of the sites' Swarm grant writes against their detaches.
#[derive(Debug, Default)]
pub struct SwarmWrites {
    /// Per site, the user's changes sent to the swarm thread whose detach
    /// hasn't run, in order: whether each is a disconnect.
    detaching: HashMap<String, VecDeque<bool>>,
    /// Per site, the writes held, in order.
    held: HashMap<String, VecDeque<Queued>>,
    /// The widenings among them: no more than [`MAX_HELD`].
    widenings: usize,
    /// Per site, the narrowings that went while a disconnect of the site
    /// could still be made, in order: made again once none can.
    again: HashMap<String, Vec<Held>>,
    /// The swarm thread hasn't yet replayed the journal the last run left.
    starting: bool,
}

impl SwarmWrites {
    /// The swarm thread starts: every connect waits until it has replayed
    /// the journal the last run left.
    pub fn starting(&mut self) {
        self.starting = true;
    }

    /// It has: the sites whose writes wait, or whose narrowings are to be
    /// made again, to let them go.
    pub fn recovered(&mut self) -> Vec<String> {
        self.starting = false;
        let mut sites: Vec<String> = self.held.keys().cloned().collect();
        sites.extend(
            self.again
                .keys()
                .filter(|site| !self.held.contains_key(*site))
                .cloned(),
        );
        sites
    }

    /// A user's change sent to the swarm thread to detach. Its site's
    /// changes detach in the order they were sent.
    pub fn sent(&mut self, change: &SwarmChange) {
        self.detaching
            .entry(change.key.clone())
            .or_default()
            .push_back(change.projection == Projection::Connection);
    }

    /// The oldest of `site`'s changes has detached.
    pub fn detached(&mut self, site: &str) {
        if let Some(changes) = self.detaching.get_mut(site) {
            changes.pop_front();
            if changes.is_empty() {
                self.detaching.remove(site);
            }
        }
    }

    /// Request `id`: it goes now, unless it is a Swarm grant write that has
    /// to wait, which is held until `deadline` at most. A narrowing is
    /// always held when it has to wait: it never answers `busy`.
    pub fn admit(
        &mut self,
        id: u64,
        method: &str,
        params: Value,
        context: &Context,
        deadline: Instant,
    ) -> Admit {
        let Some(kind) = write_of(method, &params, context) else {
            return Admit::Now(params);
        };
        let behind = self
            .held
            .get(&kind.site)
            .is_some_and(|held| !held.is_empty());
        if !behind && !(kind.connect && self.disconnecting(&kind.site)) {
            return Admit::Now(params);
        }
        if !kind.narrows {
            if self.widenings >= MAX_HELD {
                return Admit::Busy;
            }
            self.widenings += 1;
        }
        let write = Held {
            id,
            method: method.to_owned(),
            params,
            context: context.clone(),
            deadline,
        };
        self.held.entry(kind.site).or_default().push_back(Queued {
            connect: kind.connect,
            narrows: kind.narrows,
            write,
        });
        Admit::Held
    }

    /// `site`'s next held write, if it can go now, and whether it is to be
    /// made again ([`Self::again`]): a narrowing that goes while a
    /// disconnect of its site can still be made (the connect ahead of it
    /// ran out of time), which something that came before it and ends after
    /// it could undo.
    pub fn next(&mut self, site: &str) -> Option<(Held, bool)> {
        let disconnecting = self.disconnecting(site);
        let held = self.held.get_mut(site)?;
        if held.front().is_some_and(|q| q.connect && disconnecting) {
            return None;
        }
        let next = held.pop_front()?;
        if held.is_empty() {
            self.held.remove(site);
        }
        if !next.narrows {
            self.widenings -= 1;
        }
        Some((next.write, next.narrows && disconnecting))
    }

    /// A narrowing that went early, to be made again once no disconnect of
    /// `site` can be made.
    pub fn again(&mut self, site: &str, write: Held) {
        self.again.entry(site.to_owned()).or_default().push(write);
    }

    /// `site`'s narrowings to make again, once no disconnect of the site
    /// can be made: ahead of its writes still held, which came after them.
    pub fn take_again(&mut self, site: &str) -> Vec<Held> {
        if self.disconnecting(site) {
            return Vec::new();
        }
        self.again.remove(site).unwrap_or_default()
    }

    /// The sites whose first held write is due at `now`.
    pub fn due(&self, now: Instant) -> Vec<String> {
        self.held
            .iter()
            .filter(|(_, held)| held.front().is_some_and(|q| q.write.deadline <= now))
            .map(|(site, _)| site.clone())
            .collect()
    }

    /// `site`'s first held write, taken out if it is due at `now`: one that
    /// could go has gone ([`Self::next`]), so it is a connect still waiting
    /// for a disconnect, answered `busy`. A narrowing always goes first.
    pub fn expire(&mut self, site: &str, now: Instant) -> Option<u64> {
        let held = self.held.get_mut(site)?;
        if !held
            .front()
            .is_some_and(|q| !q.narrows && q.write.deadline <= now)
        {
            return None;
        }
        let expired = held.pop_front()?;
        if held.is_empty() {
            self.held.remove(site);
        }
        self.widenings -= 1;
        Some(expired.write.id)
    }

    /// When the first held write is due. A site's are due in the order
    /// they came.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.held
            .values()
            .filter_map(|held| held.front().map(|q| q.write.deadline))
            .min()
    }

    /// Main's cancel of request `id`: its site, if it was held there (the
    /// writes behind it may go now).
    pub fn cancel(&mut self, id: u64) -> Option<String> {
        let (site, held) = self
            .held
            .iter_mut()
            .find(|(_, held)| held.iter().any(|q| q.write.id == id))?;
        let at = held.iter().position(|q| q.write.id == id)?;
        let cancelled = held.remove(at)?;
        let site = site.clone();
        if held.is_empty() {
            self.held.remove(&site);
        }
        if !cancelled.narrows {
            self.widenings -= 1;
        }
        Some(site)
    }

    /// Whether a disconnect of `site` may still be made: a user's waits to
    /// detach, or the thread hasn't replayed a journal the last run left.
    fn disconnecting(&self, site: &str) -> bool {
        self.starting
            || self
                .detaching
                .get(site)
                .is_some_and(|changes| changes.contains(&true))
    }
}

/// A Swarm grant write's site, and what it is.
struct WriteKind {
    site: String,
    connect: bool,
    narrows: bool,
}

/// The site a Swarm grant write changes, and what it is: an
/// `approval.grant` (a page's own site, main's named `key`), a widening,
/// a connect among them; or an `approval.revoke` (its `key`), a
/// narrowing. `None` for anything else, and for params that don't say,
/// which the method refuses.
fn write_of(method: &str, params: &Value, context: &Context) -> Option<WriteKind> {
    if params.get("store").and_then(Value::as_str) != Some("swarm") {
        return None;
    }
    match method {
        "approval.grant" => {
            let change = params.get("change")?;
            let connect = change.get("op").and_then(Value::as_str) == Some("connect");
            let site = match (context.caller, &context.page) {
                (CallerKind::Page, Some(page)) => page.origin.clone(),
                _ => change.get("key")?.as_str()?.to_owned(),
            };
            Some(WriteKind {
                site,
                connect,
                narrows: false,
            })
        }
        "approval.revoke" => Some(WriteKind {
            site: params.get("key")?.as_str()?.to_owned(),
            connect: false,
            narrows: true,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use fc_protocol::message::PageContext;
    use fc_swarm_provider::stores::manifests::Capability;
    use serde_json::json;

    use super::*;

    const SITE: &str = "https://app.example";

    fn page() -> Context {
        Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: SITE.into(),
                top_origin: SITE.into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        }
    }

    fn connect() -> Value {
        json!({ "store": "swarm", "change": { "op": "connect" } })
    }

    fn revoke(what: Value) -> Value {
        json!({ "store": "swarm", "key": SITE, "what": what })
    }

    fn change(projection: Projection) -> SwarmChange {
        SwarmChange {
            key: SITE.to_owned(),
            projection,
        }
    }

    /// A deadline none of the tests reaches.
    fn far() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }

    fn held(writes: &mut SwarmWrites, id: u64, method: &str, params: Value, context: &Context) {
        held_until(writes, id, method, params, context, far());
    }

    fn held_until(
        writes: &mut SwarmWrites,
        id: u64,
        method: &str,
        params: Value,
        context: &Context,
        deadline: Instant,
    ) {
        assert!(matches!(
            writes.admit(id, method, params, context, deadline),
            Admit::Held
        ));
    }

    fn now(writes: &mut SwarmWrites, method: &str, params: Value, context: &Context) {
        assert!(matches!(
            writes.admit(9, method, params, context, far()),
            Admit::Now(_)
        ));
    }

    /// D17: a connect waits for its site's disconnect to detach, and the
    /// site's writes after it wait behind it, in order; a rule's detach
    /// holds nothing back, nor does another site's, and a narrowing goes
    /// at once while nothing of its site waits.
    #[test]
    fn a_connect_waits_for_its_sites_disconnect_and_the_writes_after_it_wait_behind() {
        let mut writes = SwarmWrites::default();
        let chrome = Context::chrome();
        writes.sent(&change(Projection::AutoApprove(Capability::Publish)));
        now(&mut writes, "approval.grant", connect(), &page());
        writes.sent(&change(Projection::Connection));
        now(
            &mut writes,
            "approval.revoke",
            revoke(json!("grant")),
            &chrome,
        );
        let other = json!({ "store": "swarm", "key": "https://b.example", "what": "grant" });
        now(&mut writes, "approval.revoke", other, &chrome);
        held(&mut writes, 1, "approval.grant", connect(), &page());
        let flag = json!({ "store": "swarm", "change": { "op": "flag", "flag": "feeds" } });
        held(&mut writes, 2, "approval.grant", flag, &page());
        held(
            &mut writes,
            3,
            "approval.revoke",
            revoke(json!("grant")),
            &chrome,
        );
        // Not a Swarm write: never held.
        let dapp = json!({ "store": "dapp", "key": SITE, "what": "grant" });
        now(&mut writes, "approval.revoke", dapp, &chrome);
        // The rule's detach: the disconnect still waits.
        writes.detached(SITE);
        assert!(writes.next(SITE).is_none());
        // The disconnect's: the three go, in order.
        writes.detached(SITE);
        let ids: Vec<u64> = std::iter::from_fn(|| writes.next(SITE).map(|(w, _)| w.id)).collect();
        assert_eq!(ids, [1, 2, 3]);
        assert_eq!(writes.widenings, 0);
        now(&mut writes, "approval.grant", connect(), &page());
    }

    /// A held write still waiting at its deadline is taken out, to be
    /// answered `busy`; the writes behind it go on, in order: one that can
    /// go goes, and a connect waits on, to its own deadline.
    #[test]
    fn a_write_past_its_bound_is_taken_out_and_the_ones_behind_go_on() {
        let mut writes = SwarmWrites::default();
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        writes.sent(&change(Projection::Connection));
        held_until(
            &mut writes,
            1,
            "approval.grant",
            connect(),
            &page(),
            at(HOLD_MS),
        );
        let messaging = revoke(json!("messaging"));
        held_until(
            &mut writes,
            2,
            "approval.revoke",
            messaging,
            &Context::chrome(),
            at(HOLD_MS + 1),
        );
        held_until(
            &mut writes,
            3,
            "approval.grant",
            connect(),
            &page(),
            at(HOLD_MS + 2),
        );
        assert_eq!(writes.next_deadline(), Some(at(HOLD_MS)));
        assert!(writes.due(at(HOLD_MS - 1)).is_empty());
        assert_eq!(writes.expire(SITE, at(HOLD_MS - 1)), None);
        assert_eq!(writes.due(at(HOLD_MS)), [SITE]);
        assert_eq!(writes.expire(SITE, at(HOLD_MS)), Some(1));
        assert_eq!(writes.next(SITE).unwrap().0.id, 2);
        assert!(writes.next(SITE).is_none());
        assert_eq!(writes.expire(SITE, at(HOLD_MS)), None);
        assert_eq!(writes.next_deadline(), Some(at(HOLD_MS + 2)));
        writes.detached(SITE);
        assert_eq!(writes.next(SITE).unwrap().0.id, 3);
        assert_eq!(writes.widenings, 0);
        assert_eq!(writes.next_deadline(), None);
    }

    /// At the start, every connect waits for the journal's replay; nothing
    /// else does. A replay that takes longer than the bound (a large
    /// journal, a slow disk) leaves a connect held to its deadline, no
    /// longer.
    #[test]
    fn at_the_start_connects_wait_for_the_journals_replay() {
        let mut writes = SwarmWrites::default();
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        writes.starting();
        held(&mut writes, 1, "approval.grant", connect(), &page());
        now(
            &mut writes,
            "approval.revoke",
            json!({ "store": "swarm", "key": "https://b.example", "what": "grant" }),
            &Context::chrome(),
        );
        assert!(writes.next(SITE).is_none());
        assert_eq!(writes.recovered(), [SITE]);
        assert_eq!(writes.next(SITE).unwrap().0.id, 1);
        now(&mut writes, "approval.grant", connect(), &page());
        writes.starting();
        held_until(
            &mut writes,
            2,
            "approval.grant",
            connect(),
            &page(),
            at(HOLD_MS),
        );
        assert_eq!(writes.due(at(HOLD_MS)), [SITE]);
        assert_eq!(writes.expire(SITE, at(HOLD_MS)), Some(2));
        assert_eq!(writes.widenings, 0);
    }

    /// A held connect stops the drain where a disconnect sent meanwhile
    /// waits to detach (one a held revoke made as it ran); main's cancel
    /// takes a held write out and lets the ones behind it go; past
    /// [`MAX_HELD`], `busy`; nothing is kept once the writes and the
    /// detaches are done.
    #[test]
    fn a_drain_stops_at_a_connect_behind_a_new_disconnect_and_a_cancel_lets_the_rest_go() {
        let mut writes = SwarmWrites::default();
        let chrome = Context::chrome();
        writes.sent(&change(Projection::Connection));
        held(&mut writes, 1, "approval.grant", connect(), &page());
        held(
            &mut writes,
            2,
            "approval.revoke",
            revoke(json!("grant")),
            &chrome,
        );
        held(&mut writes, 3, "approval.grant", connect(), &page());
        writes.detached(SITE);
        assert_eq!(writes.next(SITE).unwrap().0.id, 1);
        assert_eq!(writes.next(SITE).unwrap().0.id, 2);
        // The revoke ran and sent its own disconnect: the connect waits.
        writes.sent(&change(Projection::Connection));
        assert!(writes.next(SITE).is_none());
        held(
            &mut writes,
            4,
            "approval.revoke",
            revoke(json!("messaging")),
            &chrome,
        );
        assert_eq!(writes.cancel(3).as_deref(), Some(SITE));
        assert_eq!(writes.cancel(3), None);
        assert_eq!(writes.next(SITE).unwrap().0.id, 4);
        assert!(writes.next(SITE).is_none());
        writes.detached(SITE);
        assert!(writes.held.is_empty() && writes.detaching.is_empty());
        assert_eq!(writes.widenings, 0);
        // The bound.
        writes.sent(&change(Projection::Connection));
        for id in 0..MAX_HELD as u64 {
            held(&mut writes, id, "approval.grant", connect(), &page());
        }
        assert!(matches!(
            writes.admit(99, "approval.grant", connect(), &page(), far()),
            Admit::Busy
        ));
    }

    /// D17: a narrowing never answers `busy`. Past [`MAX_HELD`] widenings
    /// it is held all the same; at its deadline it has gone already (the
    /// connect ahead of it ran out first). One that goes while a disconnect
    /// of its site can still be made is made again once none can, ahead of
    /// the writes still held, which came after it.
    #[test]
    fn a_narrowing_never_answers_busy_and_is_made_again_in_its_place() {
        let mut writes = SwarmWrites::default();
        let chrome = Context::chrome();
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        writes.sent(&change(Projection::Connection));
        held_until(
            &mut writes,
            1,
            "approval.grant",
            connect(),
            &page(),
            at(HOLD_MS),
        );
        for id in 2..=MAX_HELD as u64 {
            held(&mut writes, id, "approval.grant", connect(), &page());
        }
        assert!(matches!(
            writes.admit(98, "approval.grant", connect(), &page(), far()),
            Admit::Busy
        ));
        let gone = revoke(json!("grant"));
        held_until(
            &mut writes,
            99,
            "approval.revoke",
            gone,
            &chrome,
            at(HOLD_MS),
        );
        // Cancel the connects but the first: the revoke is right behind it.
        for id in 2..=MAX_HELD as u64 {
            assert_eq!(writes.cancel(id).as_deref(), Some(SITE));
        }
        held_until(
            &mut writes,
            100,
            "approval.grant",
            connect(),
            &page(),
            at(HOLD_MS + 5),
        );
        assert_eq!(writes.expire(SITE, at(HOLD_MS)), Some(1));
        let (revoked, again) = writes.next(SITE).unwrap();
        assert_eq!((revoked.id, again), (99, true));
        assert_eq!(
            writes.expire(SITE, at(HOLD_MS)),
            None,
            "the connect's own bound"
        );
        writes.again(SITE, revoked);
        assert!(
            writes.take_again(SITE).is_empty(),
            "the disconnect still waits"
        );
        writes.detached(SITE);
        let made_again: Vec<u64> = writes.take_again(SITE).iter().map(|w| w.id).collect();
        assert_eq!(made_again, [99]);
        assert_eq!(writes.next(SITE).unwrap().0.id, 100);
        assert!(writes.again.is_empty() && writes.held.is_empty());
        assert_eq!(writes.widenings, 0);
        // At the start, the replay's end lets a narrowing made early go
        // again.
        writes.starting();
        held(&mut writes, 101, "approval.grant", connect(), &page());
        held(
            &mut writes,
            102,
            "approval.revoke",
            revoke(json!("grant")),
            &chrome,
        );
        assert_eq!(writes.cancel(101).as_deref(), Some(SITE));
        let (early, again) = writes.next(SITE).unwrap();
        assert!(again);
        writes.again(SITE, early);
        assert_eq!(writes.recovered(), [SITE]);
        assert_eq!(writes.take_again(SITE).len(), 1);
    }
}
