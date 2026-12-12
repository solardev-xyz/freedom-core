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
//! - **Bounds:** at most [`MAX_HELD`] writes wait, past which one is
//!   `busy`. Each waits for its site's detaches, which wait only for the
//!   site's earlier store ops and SW-1's hold, each with its own bound
//!   (D13), and none of which waits for a held write or for main. Main's
//!   cancel ends a held write `cancelled`.

use std::collections::{HashMap, VecDeque};

use fc_protocol::message::{CallerKind, Context};
use fc_swarm_provider::stores::manifests::Projection;
use serde_json::Value;

use super::SwarmChange;

/// The Swarm grant writes that wait at most, every site's together.
pub const MAX_HELD: usize = 64;

/// A held write: the request as main sent it.
#[derive(Debug)]
pub struct Held {
    pub id: u64,
    pub method: String,
    pub params: Value,
    pub context: Context,
}

/// What [`SwarmWrites::admit`] does with a request.
#[derive(Debug)]
pub enum Admit {
    /// It goes now, with its params.
    Now(Value),
    /// It waits, held.
    Held,
    /// It would wait, and [`MAX_HELD`] wait already.
    Busy,
}

/// The order of the sites' Swarm grant writes against their detaches.
#[derive(Debug, Default)]
pub struct SwarmWrites {
    /// Per site, the user's changes sent to the swarm thread whose detach
    /// hasn't run, in order: whether each is a disconnect.
    detaching: HashMap<String, VecDeque<bool>>,
    /// Per site, the writes held, in order: whether each is a connect.
    held: HashMap<String, VecDeque<(bool, Held)>>,
    count: usize,
    /// The swarm thread hasn't yet replayed the journal the last run left.
    starting: bool,
}

impl SwarmWrites {
    /// The swarm thread starts: every connect waits until it has replayed
    /// the journal the last run left.
    pub fn starting(&mut self) {
        self.starting = true;
    }

    /// It has: the sites whose writes wait, to let them go.
    pub fn recovered(&mut self) -> Vec<String> {
        self.starting = false;
        self.held.keys().cloned().collect()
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
    /// to wait, which is held.
    pub fn admit(&mut self, id: u64, method: &str, params: Value, context: &Context) -> Admit {
        let Some((site, connect)) = write_of(method, &params, context) else {
            return Admit::Now(params);
        };
        let behind = self.held.get(&site).is_some_and(|held| !held.is_empty());
        if !behind && !(connect && self.disconnecting(&site)) {
            return Admit::Now(params);
        }
        if self.count >= MAX_HELD {
            return Admit::Busy;
        }
        self.count += 1;
        let held = Held {
            id,
            method: method.to_owned(),
            params,
            context: context.clone(),
        };
        self.held
            .entry(site)
            .or_default()
            .push_back((connect, held));
        Admit::Held
    }

    /// `site`'s next held write, if it can go now.
    pub fn next(&mut self, site: &str) -> Option<Held> {
        let waiting = self.disconnecting(site);
        let held = self.held.get_mut(site)?;
        if held.front().is_some_and(|(connect, _)| *connect && waiting) {
            return None;
        }
        let (_, next) = held.pop_front()?;
        if held.is_empty() {
            self.held.remove(site);
        }
        self.count -= 1;
        Some(next)
    }

    /// Main's cancel of request `id`: its site, if it was held there (the
    /// writes behind it may go now).
    pub fn cancel(&mut self, id: u64) -> Option<String> {
        let (site, held) = self
            .held
            .iter_mut()
            .find(|(_, held)| held.iter().any(|(_, write)| write.id == id))?;
        held.retain(|(_, write)| write.id != id);
        let site = site.clone();
        if held.is_empty() {
            self.held.remove(&site);
        }
        self.count -= 1;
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

/// The site a Swarm grant write changes, and whether it is a connect: an
/// `approval.grant` (a page's own site, main's named `key`) or an
/// `approval.revoke` (its `key`) of the Swarm store. `None` for anything
/// else, and for params that don't say, which the method refuses.
fn write_of(method: &str, params: &Value, context: &Context) -> Option<(String, bool)> {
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
            Some((site, connect))
        }
        "approval.revoke" => Some((params.get("key")?.as_str()?.to_owned(), false)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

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

    fn held(writes: &mut SwarmWrites, id: u64, method: &str, params: Value, context: &Context) {
        assert!(matches!(
            writes.admit(id, method, params, context),
            Admit::Held
        ));
    }

    fn now(writes: &mut SwarmWrites, method: &str, params: Value, context: &Context) {
        assert!(matches!(
            writes.admit(9, method, params, context),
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
        let ids: Vec<u64> = std::iter::from_fn(|| writes.next(SITE).map(|w| w.id)).collect();
        assert_eq!(ids, [1, 2, 3]);
        assert_eq!(writes.count, 0);
        now(&mut writes, "approval.grant", connect(), &page());
    }

    /// At the start, every connect waits for the journal's replay; nothing
    /// else does.
    #[test]
    fn at_the_start_connects_wait_for_the_journals_replay() {
        let mut writes = SwarmWrites::default();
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
        assert_eq!(writes.next(SITE).unwrap().id, 1);
        now(&mut writes, "approval.grant", connect(), &page());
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
        assert_eq!(writes.next(SITE).unwrap().id, 1);
        assert_eq!(writes.next(SITE).unwrap().id, 2);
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
        assert_eq!(writes.next(SITE).unwrap().id, 4);
        assert!(writes.next(SITE).is_none());
        writes.detached(SITE);
        assert!(writes.held.is_empty() && writes.detaching.is_empty());
        assert_eq!(writes.count, 0);
        // The bound.
        writes.sent(&change(Projection::Connection));
        for id in 0..MAX_HELD as u64 {
            held(&mut writes, id, "approval.grant", connect(), &page());
        }
        assert!(matches!(
            writes.admit(99, "approval.grant", connect(), &page()),
            Admit::Busy
        ));
    }
}
