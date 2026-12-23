//! The engine's store ops (design 0015, "Methods main calls"; SWM-4's D2,
//! D3, D6, D7 and D13): `swarm.identities`, `swarm.history` and
//! `swarm.manifest`, each request one of fc-swarm-provider's
//! [`ops::Op`]s, run against the swarm thread's stores.
//!
//! - **At the door:** the three need the Swarm stores moved (`not_moved`,
//!   `data.store: "swarm_stores"`, D3) and `swarm-feeds.json` read
//!   (`storage` while the OS fails its read, tried again at each op:
//!   [`Engine::stores_ready`]), and `swarm.manifest`, whose
//!   projections write the Swarm grants, needs those moved too
//!   (`data.store: "swarm"`, D2). The params are read strictly
//!   (`invalid_argument`); an op only main makes, from the chrome, is
//!   `forbidden` (D7).
//! - **Admission** ("Budgets"): the ops that ask main or the vault
//!   ([`ops::Call::gated`]: `swarm.manifest`'s `check`, and the identity
//!   ops that read owners) take a place among the 64 running and the 256
//!   waiting, past which they are the protocol error `busy`, and reserve
//!   the request's base before they start. The others take no place: they
//!   run at once, in the thread's order.
//! - **The stores** are the thread's own, synchronous: the feed store
//!   through SW-1's keeper, the manifest store with its files
//!   ([`Io::save_manifests`]), the history's statements
//!   ([`Io::history_rows`], [`Io::history_run`], and for `add`'s insert
//!   [`Io::history_insert`]), and the Swarm grants
//!   through the shared handle and its writer ([`GrantsWriter`], D2). A
//!   projection that widened or narrowed a site's grant sends
//!   `approval.changed` after the op's answer ([`Io::changed`]).
//! - **Asks:** a key's owner and the user's accounts from the vault
//!   ([`VaultAsk::Owner`], [`VaultAsk::Accounts`]); each of a check's
//!   manifest files from main (at most two, one at a time: #1160), D6's
//!   `shell.swarm_manifest { for, url }`, its reply's room reserved first,
//!   bounded 60 s in all (D13): past it the core cancels it and the check
//!   reads it as `{ failed }`.
//! - **SW-1's hold:** a change the keeper defers is answered to the op
//!   when the hold ends ([`Asker::Op`]); an op that waits for a hold's end
//!   (a manifest transaction that would revoke a held site's feed grant)
//!   is tried again at each.
//! - **D13**, for these requests with no total deadline: a wait for a
//!   place, its base or a fetch's charge ends `busy` after 60 s.
//! - **Cancel:** main's cancel ends the op `cancelled`; a fetch out is
//!   cancelled at main and keeps its charge until main's answer; a change
//!   already handed to the keeper is still made, its answer dropped.
//! - **A user's Swarm grant change** (D17), which the event loop writes
//!   and then tells the thread ([`Engine::grant_changed`]), detaches the
//!   projection from the site's manifest record as the reference's
//!   `detachManagedLater` does (`ops::detach`): nothing is answered, and
//!   only a disconnect that narrowed a grant sends `approval.changed`.
//!   It keeps its place among the site's `swarm.manifest` ops, as the
//!   reference's per-site lock and its store's one queue of changes order
//!   them: it waits for the site's ops that came before it (a check whose
//!   fetch is out holds the record it read, and its decision would put the
//!   projection back), and the site's ops that come after it wait for it
//!   ([`OpPhase::Blocked`]). While SW-1's hold would defer a feed-store
//!   change it makes (a disconnect's revoke of a held site's feed grant),
//!   it waits for the hold's end, as a manifest op does. Its writes are
//!   decided at the change's place in the sites' write order, so a later
//!   write (a page's connect that came next, a grant given back) stands,
//!   as the reference's detach, run inside the change, comes before it
//!   ([`crate::grants::SiteOrder`]). Each op takes its place as it comes.

use super::*;
use fc_swarm_provider::ops::{Caller, Fetch, Op, Refused, Step, Waiting};
use std::collections::{BTreeSet, HashMap, HashSet};

/// How long a store op waits at most for SW-1's hold (design 0015, "SW-1
/// in the core"): well inside main's 15 s hang watchdog for the immediate
/// `swarm.identities` and `swarm.manifest`.
pub const HOLD_WAIT_MS: Ms = 10_000;
use fc_swarm_provider::stores::manifests::{Effect as Projected, Projection};

/// `shell.swarm_manifest`'s body at most: the manifest's 8 KiB and a byte,
/// so the check sees one past its bound (`permission-manifests.js:20`).
pub const MANIFEST_MOST: usize = 8 * 1024 + 1;

/// `b64(MANIFEST_MOST)`.
const MANIFEST_B64: usize = MANIFEST_MOST.div_ceil(3) * 4;

/// A manifest fetch's room in the swarm thread's memory: its reply as it is
/// reassembled (`b64(m) + 16 KiB`), the base64 text and the decoded bytes.
pub const MANIFEST_CHARGE: usize = MANIFEST_MOST + 2 * MANIFEST_B64 + ENVELOPE;

/// What the engine hands an op back.
#[derive(Debug)]
pub(super) enum OpInput {
    /// Its change, which SW-1's hold deferred, made or refused.
    Changed(Result<ChangeAnswer, ChangeError>),
    /// A hold ended: an op waiting for one tries again.
    Retry,
}

/// A store op the engine holds, until it has answered and nothing of it is
/// open.
pub(super) struct OpSlot {
    op: Op,
    /// It takes a place in the admission gate.
    gated: bool,
    phase: OpPhase,
    arrived: Ms,
    /// A gated op's whole life, from its coming: its D13 waits
    /// ([`ops::Call::waits`]), within main's watchdog for it, whatever else
    /// it waits for (a detach of its site, SW-1's hold).
    budget: Option<Ms>,
    /// When it began to wait for SW-1's hold ([`Waiting::Change`],
    /// [`Waiting::Hold`]).
    held: Option<Ms>,
    placed: bool,
    pub(super) base: usize,
    pub(super) answered: bool,
    pub(super) written: bool,
    /// The history row it inserted, for its answer's hint (#697).
    inserted: Option<i64>,
    asks: BTreeMap<AskId, OpAsk>,
    waiting: Option<Waiting>,
    /// The sites whose Swarm grant a projection widened or narrowed, for
    /// `approval.changed` after the answer.
    changed: Vec<JsString>,
    /// Its place in the sites' write order, taken as it came (D17,
    /// [`crate::grants::SiteOrder`]): its writes are decided there, so a
    /// user's change made while it waited stands.
    at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpPhase {
    /// Waiting for a place.
    Waiting,
    /// Placed, waiting for its base.
    Base,
    Running,
    /// Placed and given its base, waiting for a user's grant change of its
    /// site that came before it to detach (D17).
    Blocked,
    /// Answered.
    Ended,
}

/// A user's change of a site's Swarm grant, waiting to detach (D17).
#[derive(Debug, Clone)]
pub(super) struct Detach {
    /// Its place among the store ops (their tickets' order).
    seq: u64,
    key: JsString,
    projection: Projection,
    /// The latest change's place in the sites' write order
    /// ([`crate::grants::SiteOrder`]): its transaction is decided there.
    at: u64,
    /// The earliest place among the changes folded in: no stamp after it
    /// may go while it waits.
    first_at: u64,
    /// The latest change that took access away, folded in, if any: taken
    /// back first, on disk before the transaction runs, and again after
    /// it ([`ops::close`]), each as decided at its place, so a later write
    /// (a grant given back) stands. A later widening folded in keeps it.
    close_at: Option<u64>,
    /// Its take-back isn't on disk yet: it waits for the thread's
    /// settlement ([`Engine::settle_files`]).
    pub(super) settling: bool,
    /// The manifest store couldn't be read, or its journal replayed, for
    /// it: it waits for the thread's next try ([`Engine::reread`]).
    unread: bool,
    /// Its transaction failed once already: logged then, not at each try.
    failed: bool,
}

impl Detach {
    /// Whether it takes access back.
    fn narrowed(&self) -> bool {
        self.close_at.is_some()
    }
}

/// The users' changes waiting to detach, in order, found by site and
/// projection, and by site, without a search: a burst of changes costs each
/// its own share.
#[derive(Debug, Default)]
pub(super) struct DetachQueue {
    by_seq: BTreeMap<u64, Detach>,
    index: HashMap<(JsString, Projection), u64>,
    by_site: HashMap<JsString, BTreeSet<u64>>,
}

impl DetachQueue {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_seq.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.by_seq.is_empty()
    }

    fn values(&self) -> impl Iterator<Item = &Detach> {
        self.by_seq.values()
    }

    fn seqs(&self) -> Vec<u64> {
        self.by_seq.keys().copied().collect()
    }

    fn get(&self, seq: u64) -> Option<&Detach> {
        self.by_seq.get(&seq)
    }

    fn get_mut(&mut self, seq: u64) -> Option<&mut Detach> {
        self.by_seq.get_mut(&seq)
    }

    /// The waiting change of site `key`'s `projection`, if one waits.
    fn find(&mut self, key: &JsString, projection: Projection) -> Option<&mut Detach> {
        let seq = *self.index.get(&(key.clone(), projection))?;
        self.by_seq.get_mut(&seq)
    }

    fn push(&mut self, detach: Detach) {
        self.index
            .insert((detach.key.clone(), detach.projection), detach.seq);
        self.by_site
            .entry(detach.key.clone())
            .or_default()
            .insert(detach.seq);
        self.by_seq.insert(detach.seq, detach);
    }

    fn remove(&mut self, seq: u64) -> Option<Detach> {
        let detach = self.by_seq.remove(&seq)?;
        self.index.remove(&(detach.key.clone(), detach.projection));
        if let Some(seqs) = self.by_site.get_mut(&detach.key) {
            seqs.remove(&seq);
            if seqs.is_empty() {
                self.by_site.remove(&detach.key);
            }
        }
        Some(detach)
    }

    /// Whether one waits for the thread's settlement of a file.
    pub(super) fn any_settling(&self) -> bool {
        self.by_seq.values().any(|detach| detach.settling)
    }

    /// Whether a change of site `key` that came before `ticket` waits.
    fn before(&self, key: &JsString, ticket: u64) -> bool {
        self.by_site
            .get(key)
            .and_then(|seqs| seqs.first())
            .is_some_and(|first| *first < ticket)
    }

    /// The earliest place in the sites' write order a waiting detach is
    /// decided at, or takes back at.
    pub(super) fn oldest(&self) -> Option<u64> {
        self.by_seq.values().map(|detach| detach.first_at).min()
    }
}

/// The detaches the swarm thread works on in one turn, at most: one site's
/// transaction and its narrowing's writes each.
pub(super) const DETACH_STEPS: usize = 16;

/// How long the thread waits before it writes again a file a failed write
/// left behind memory: 1 s, doubling, at most a minute. It keeps trying
/// while the core runs; memory holds the narrowing meanwhile.
pub(super) fn settle_after(tries: u32) -> Ms {
    (1_000u64 << tries.saturating_sub(1).min(6)).min(60_000)
}

struct OpAsk {
    need: ops::Need,
    stage: OpStage,
    /// What it holds of the pool.
    held: usize,
    /// A fetch's bound in all, once sent.
    due: Option<Ms>,
    /// The op holds it no more (its bound, or the op's end): main's answer
    /// is dropped when it comes.
    closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpStage {
    /// Asked of the vault under this tag.
    Vault(u64),
    /// Waiting for its charge since then.
    Memory(Ms),
    /// Waiting for the gate.
    Outbox,
    /// Sent to main as the core's request.
    Sent(u64),
}

impl Engine {
    /// Store op request `id` of `method` (`swarm.identities`,
    /// `swarm.history` or `swarm.manifest`) from `caller`, its params as
    /// main sent them ([module docs](self)).
    pub fn op(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        method: &'static str,
        params: Option<&str>,
        caller: Caller,
    ) -> Result<(), Fault> {
        self.deadlines(io, now)?;
        if method == ops::MANIFEST && !self.grants_moved {
            io.answer(id, grants_not_moved());
            return Ok(());
        }
        // The stores read, the Swarm grants among them: a manifest op plans
        // or replays a transaction against those, and any op's detach can
        // replay one ([`Engine::stores_ready`]).
        if let Err(answer) = self.stores_ready(io) {
            io.answer(id, answer);
            return Ok(());
        }
        let call = match params.and_then(|text| fc_json::parse(text).ok()) {
            Some(value) => ops::Call::parse(method, &value, caller),
            None => Err(Refused::Invalid("params must be a JSON object".to_owned())),
        };
        let call = match call {
            Ok(call) => {
                if call.reads() {
                    io.reads(id);
                }
                call
            }
            Err(Refused::Invalid(why)) => {
                io.answer(
                    id,
                    Answer::Error(ErrorBody::new(
                        ErrorCode::InvalidArgument,
                        bounded_text(&why),
                    )),
                );
                return Ok(());
            }
            Err(Refused::Forbidden(name)) => {
                io.answer(
                    id,
                    Answer::Error(ErrorBody::new(
                        ErrorCode::Forbidden,
                        format!("{name} is main's own op"),
                    )),
                );
                return Ok(());
            }
        };
        let gated = call.gated();
        let waits = Ms::from(call.waits());
        if gated
            && self.running >= self.bounds.running
            && self.admission.len() >= self.bounds.waiting
        {
            io.answer(id, protocol_busy());
            return Ok(());
        }
        self.next_ticket += 1;
        let ticket = Ticket(self.next_ticket);
        self.ops.insert(
            id,
            OpSlot {
                op: Op::new(call, ticket),
                gated,
                phase: OpPhase::Waiting,
                arrived: now,
                budget: (waits > 0)
                    .then(|| now.saturating_add(waits.saturating_mul(self.bounds.wait_ms))),
                held: None,
                placed: false,
                base: 0,
                answered: false,
                written: false,
                inserted: None,
                asks: BTreeMap::new(),
                waiting: None,
                changed: Vec::new(),
                at: self.shared.order.tick(),
            },
        );
        if gated {
            self.admission.push_back(id);
        } else {
            self.op_start(io, now, id)?;
        }
        self.drive(io, now)
    }

    /// A gated op's place: it reserves its base, then starts.
    pub(super) fn op_admitted(&mut self, io: &mut impl Io, now: Ms, id: u64) -> Result<(), Fault> {
        let Some(op) = self.ops.get_mut(&id) else {
            return Ok(());
        };
        if op.phase != OpPhase::Waiting {
            return Ok(());
        }
        op.placed = true;
        self.running += 1;
        if self.memory.reserve(Waiter::Base(id), REQUEST_CHARGE) {
            op.base = REQUEST_CHARGE;
            self.op_start(io, now, id)
        } else {
            op.phase = OpPhase::Base;
            Ok(())
        }
    }

    /// Runs the op as far as it goes, once no user's grant change of its
    /// site that came before it waits to detach (D17).
    pub(super) fn op_start(&mut self, io: &mut impl Io, now: Ms, id: u64) -> Result<(), Fault> {
        let blocked = self
            .ops
            .get(&id)
            .is_some_and(|op| self.detach_before(op.op.manifest_key(), op.op.ticket().0));
        if blocked {
            if let Some(op) = self.ops.get_mut(&id).filter(|op| {
                matches!(
                    op.phase,
                    OpPhase::Waiting | OpPhase::Base | OpPhase::Blocked
                )
            }) {
                op.phase = OpPhase::Blocked;
            }
            return Ok(());
        }
        self.op_run(io, now, id)
    }

    /// Runs the op as far as it goes, whatever waits before it.
    fn op_run(&mut self, io: &mut impl Io, now: Ms, id: u64) -> Result<(), Fault> {
        let Engine { ops, shared, .. } = self;
        let Some(op) = ops.get_mut(&id) else {
            return Ok(());
        };
        if !matches!(
            op.phase,
            OpPhase::Waiting | OpPhase::Base | OpPhase::Blocked
        ) {
            return Ok(());
        }
        op.phase = OpPhase::Running;
        let OpSlot {
            op,
            changed,
            inserted,
            at,
            ..
        } = op;
        let step = with_stores(shared, io, changed, inserted, Some(*at), |stores| {
            op.start(stores)
        });
        self.op_step(io, now, id, step);
        Ok(())
    }

    /// What the engine handed the op back.
    pub(super) fn op_input(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        input: OpInput,
    ) -> Result<(), Fault> {
        let Engine { ops, shared, .. } = self;
        let Some(op) = ops.get_mut(&id) else {
            return Ok(());
        };
        if op.phase != OpPhase::Running {
            return Ok(());
        }
        let OpSlot {
            op,
            changed,
            inserted,
            at,
            ..
        } = op;
        let step = with_stores(
            shared,
            io,
            changed,
            inserted,
            Some(*at),
            |stores| match input {
                OpInput::Changed(answer) => op.changed(answer, stores),
                OpInput::Retry => op.retry(stores),
            },
        );
        self.op_step(io, now, id, step);
        Ok(())
    }

    /// Every op waiting for a hold's end tries again.
    pub(super) fn retry_ops(&mut self) {
        let waiting: Vec<u64> = self
            .ops
            .iter()
            .filter(|(_, op)| op.phase == OpPhase::Running && op.waiting == Some(Waiting::Hold))
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            self.op_ready.push_back((id, OpInput::Retry));
        }
    }

    /// The op's next step: its asks sent, its wait noted, or its answer.
    fn op_step(&mut self, io: &mut impl Io, now: Ms, id: u64, step: Step) {
        // A feed revoke the step made: its detach queued, as a loop's
        // narrowing's is.
        for (key, projection, at) in std::mem::take(&mut self.shared.queued) {
            self.queue_detach(key, projection, at, true);
        }
        match step {
            Step::Asks(asks) => {
                if let Some(op) = self.ops.get_mut(&id) {
                    op.waiting = Some(Waiting::Answers);
                    op.held = None;
                }
                for ask in asks {
                    self.op_ask(io, now, id, ask);
                }
            }
            Step::Wait(waiting) => {
                let Some(op) = self.ops.get_mut(&id) else {
                    return;
                };
                op.waiting = Some(waiting);
                if matches!(waiting, Waiting::Change | Waiting::Hold) {
                    op.held.get_or_insert(now);
                } else {
                    op.held = None;
                }
                if waiting == Waiting::Change {
                    self.tickets.insert(op.op.ticket(), Asker::Op(id));
                }
            }
            Step::Done(outcome) => {
                let answer = match outcome {
                    ops::Outcome::Result(value) => Answer::Result(wire::result_typed(&value)),
                    ops::Outcome::Thrown(thrown) => {
                        Answer::Result(wire::thrown_typed(&thrown_value(&thrown)))
                    }
                    ops::Outcome::Cancelled => cancelled(),
                };
                self.op_end(io, id, answer);
            }
            Step::Ended => {}
        }
    }

    /// One of the op's asks: the vault's, or main's fetch once its charge
    /// is reserved.
    fn op_ask(&mut self, io: &mut impl Io, now: Ms, id: u64, ask: ops::Ask) {
        let Some(op) = self.ops.get_mut(&id) else {
            return;
        };
        let stage = match &ask.need {
            ops::Need::Owner(key) => {
                self.next_vault += 1;
                io.vault(self.next_vault, VaultAsk::Owner(*key));
                self.vaults.insert(self.next_vault, (id, ask.id));
                OpStage::Vault(self.next_vault)
            }
            ops::Need::Accounts => {
                self.next_vault += 1;
                io.vault(self.next_vault, VaultAsk::Accounts);
                self.vaults.insert(self.next_vault, (id, ask.id));
                OpStage::Vault(self.next_vault)
            }
            ops::Need::Manifest { .. } => {
                if self
                    .memory
                    .reserve(Waiter::Ask(id, ask.id), MANIFEST_CHARGE)
                {
                    self.outbox.push_back((id, ask.id));
                    OpStage::Outbox
                } else {
                    OpStage::Memory(now)
                }
            }
        };
        let held = if stage == OpStage::Outbox {
            MANIFEST_CHARGE
        } else {
            0
        };
        op.asks.insert(
            ask.id,
            OpAsk {
                need: ask.need,
                stage,
                held,
                due: None,
                closed: false,
            },
        );
    }

    /// A fetch's charge is reserved: it waits for the gate.
    pub(super) fn op_charged(&mut self, id: u64, ask_id: AskId) {
        let Some(ask) = self
            .ops
            .get_mut(&id)
            .and_then(|op| op.asks.get_mut(&ask_id))
            .filter(|ask| matches!(ask.stage, OpStage::Memory(_)))
        else {
            return;
        };
        ask.held = MANIFEST_CHARGE;
        ask.stage = OpStage::Outbox;
        self.outbox.push_back((id, ask_id));
    }

    /// Sends the op's fetch, `shell.swarm_manifest { for, url }` (D6), if
    /// the gate takes it.
    pub(super) fn op_send(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        ask_id: AskId,
    ) -> Result<bool, Fault> {
        let bound = self.bounds.wait_ms;
        let Some(ask) = self
            .ops
            .get_mut(&id)
            .and_then(|op| op.asks.get_mut(&ask_id))
            .filter(|ask| ask.stage == OpStage::Outbox)
        else {
            return Ok(true);
        };
        let ops::Need::Manifest { url } = &ask.need else {
            return Ok(true);
        };
        let outgoing = Outgoing {
            method: "shell.swarm_manifest",
            params: wire::manifest_params(id, url),
            reply_bound: MANIFEST_B64 + ENVELOPE,
            opens: None,
        };
        match io.send(outgoing) {
            Sent::Id(core) => {
                ask.stage = OpStage::Sent(core);
                ask.due = Some(now.saturating_add(bound));
                self.sent.insert(core, (id, ask_id));
            }
            Sent::Wait => {
                self.outbox.push_front((id, ask_id));
                self.blocked = true;
                return Ok(false);
            }
            // Over one frame, or the core is exiting: the fetch failed, as
            // one main couldn't make.
            Sent::Refused => {
                let held = ask.held;
                if let Some(op) = self.ops.get_mut(&id) {
                    op.asks.remove(&ask_id);
                }
                self.release(held);
                self.op_answered(io, now, id, ask_id, ops::Event::Manifest(Fetch::Failed));
            }
        }
        Ok(true)
    }

    /// Main's terminal answer to the op's fetch, sent as the core's request
    /// whose `sent` record was `(id, ask_id)`.
    pub(super) fn op_response(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        ask_id: AskId,
        outcome: Result<&str, &str>,
    ) -> Result<(), Fault> {
        let Some(ask) = self.ops.get_mut(&id).and_then(|op| op.asks.remove(&ask_id)) else {
            return Err(Fault("swarm_unsolicited"));
        };
        let fetched = match outcome {
            Ok(text) => Some(wire::manifest_reply(text).ok_or(Fault("swarm_reply"))?),
            Err(text) => match wire::refusal(text) {
                Some(Refusal::Cancelled) if ask.closed => None,
                _ => return Err(Fault("swarm_reply")),
            },
        };
        // Its reply consumed: its charge goes.
        self.release(ask.held);
        if let Some(fetched) = fetched.filter(|_| !ask.closed) {
            self.op_answered(io, now, id, ask_id, ops::Event::Manifest(fetched));
        }
        self.op_retire(id);
        Ok(())
    }

    /// The vault's answer to the op's ask under its tag.
    pub(super) fn op_vaulted(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        ask_id: AskId,
        answer: VaultAnswer,
    ) -> Result<(), Fault> {
        let asked = self.ops.get_mut(&id).and_then(|op| op.asks.remove(&ask_id));
        if asked.is_none() {
            return Ok(());
        }
        let event = match answer {
            VaultAnswer::Event(Event::Owner(owner)) => ops::Event::Owner(owner),
            VaultAnswer::Accounts(accounts) => ops::Event::Accounts(accounts),
            // Never: the vault answers an owner's ask with an owner.
            VaultAnswer::Event(_) => ops::Event::Owner(Err(JsString::from("Internal error"))),
        };
        self.op_answered(io, now, id, ask_id, event);
        self.op_retire(id);
        Ok(())
    }

    /// Hands the op an answer to its ask.
    fn op_answered(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        ask_id: AskId,
        event: ops::Event,
    ) {
        let Engine { ops, shared, .. } = self;
        let Some(op) = ops.get_mut(&id) else {
            return;
        };
        if op.phase != OpPhase::Running {
            return;
        }
        let OpSlot {
            op,
            changed,
            inserted,
            at,
            ..
        } = op;
        let step = with_stores(shared, io, changed, inserted, Some(*at), |stores| {
            op.answer(ask_id, event, stores)
        });
        self.op_step(io, now, id, step);
    }

    /// Main cancelled op `id`, or a bound ended it: it answers `answer`.
    pub(super) fn op_cancel(&mut self, io: &mut impl Io, id: u64, answer: Answer) {
        let Some(op) = self.ops.get_mut(&id) else {
            return;
        };
        if op.answered {
            return;
        }
        // The op ends: what comes for it later is dropped.
        let _ = op.op.cancel();
        let (phase, base) = (op.phase, op.base);
        if matches!(phase, OpPhase::Waiting | OpPhase::Base) {
            self.admission.retain(|waiting| *waiting != id);
        }
        if phase == OpPhase::Base && base == 0 {
            let granted = self.memory.withdraw(Waiter::Base(id));
            self.grant(granted);
        }
        self.op_end(io, id, answer);
    }

    /// The op answers: its place goes, its asks are let go of (a fetch out
    /// is cancelled at main, keeping its charge until main's answer), the
    /// grants it changed are told after its answer, and it goes once
    /// nothing of it is open.
    fn op_end(&mut self, io: &mut impl Io, id: u64, answer: Answer) {
        let Some(op) = self.ops.get_mut(&id) else {
            return;
        };
        if op.answered {
            return;
        }
        op.answered = true;
        op.phase = OpPhase::Ended;
        // A detach may have waited for it (D17).
        self.detach_due |= !self.detaches.is_empty();
        if let Some(rowid) = op.inserted {
            io.inserted(id, rowid);
        }
        io.answer(id, answer);
        for key in std::mem::take(&mut op.changed) {
            io.changed(key.as_str());
        }
        if op.placed {
            op.placed = false;
            self.running = self.running.saturating_sub(1);
        }
        self.tickets.retain(|_, asker| *asker != Asker::Op(id));
        let mut released = 0;
        let mut withdrawn = Vec::new();
        op.asks.retain(|ask_id, ask| match ask.stage {
            OpStage::Sent(core) => {
                if !ask.closed {
                    ask.closed = true;
                    ask.due = None;
                    io.cancel(core);
                }
                true
            }
            OpStage::Vault(tag) => {
                self.vaults.remove(&tag);
                false
            }
            OpStage::Memory(_) => {
                withdrawn.push(*ask_id);
                false
            }
            OpStage::Outbox => {
                released += ask.held;
                false
            }
        });
        for ask_id in withdrawn {
            let granted = self.memory.withdraw(Waiter::Ask(id, ask_id));
            self.grant(granted);
        }
        self.release(released);
        self.op_retire(id);
    }

    /// An op that has answered and holds no ask goes, and its base once its
    /// answer has been written.
    fn op_retire(&mut self, id: u64) {
        let Some(op) = self.ops.get(&id) else {
            return;
        };
        if !op.answered || !op.asks.is_empty() {
            return;
        }
        let Some(op) = self.ops.remove(&id) else {
            return;
        };
        if op.base == 0 {
            return;
        }
        if op.written {
            self.release(op.base);
        } else {
            self.unwritten.insert(id, op.base);
        }
    }

    /// D13's waits: an op waiting for a place, its base or a fetch's charge
    /// for the wait's bound ends `busy`. Whether one ended.
    pub(super) fn op_deadlines(&mut self, io: &mut impl Io, now: Ms) -> Result<bool, Fault> {
        let wait = self.bounds.wait_ms;
        let due: Vec<(u64, OpPhase, bool)> = self
            .ops
            .iter()
            .filter(|(_, op)| !op.answered && op.due(wait).is_some_and(|due| due <= now))
            .map(|(id, op)| {
                let held = matches!(op.waiting, Some(Waiting::Change | Waiting::Hold))
                    && op.phase == OpPhase::Running;
                (*id, op.phase, held)
            })
            .collect();
        for (id, phase, held) in &due {
            if *phase == OpPhase::Blocked {
                self.op_blocked_out(io, now, *id)?;
            } else if *held {
                self.op_held_out(io, now, *id)?;
            } else {
                self.op_cancel(io, *id, protocol_busy());
            }
        }
        Ok(!due.is_empty())
    }

    /// Op `id`, an immediate method's (`swarm.manifest`'s `get`,
    /// `decide`, `use-individual` or `disconnect`), has waited for a
    /// detach of its site past [`HOLD_WAIT_MS`] (D17), within main's 15 s
    /// hang watchdog. The chrome's `disconnect` only takes access away: it
    /// runs now, through SW-1's hold if one stands. Nothing that came before
    /// it can give that access back: the detach only narrows, the site's
    /// earlier immediate ops have had their own bound, and an earlier check
    /// only removes (it may write back the record it read, which then
    /// grants nothing). Anything else ends `busy`, having made nothing.
    fn op_blocked_out(&mut self, io: &mut impl Io, now: Ms, id: u64) -> Result<(), Fault> {
        if !self.ops.get(&id).is_some_and(|op| op.op.narrows()) {
            self.op_cancel(io, id, protocol_busy());
            return Ok(());
        }
        self.op_run(io, now, id)?;
        if self
            .ops
            .get(&id)
            .is_some_and(|op| !op.answered && op.waiting == Some(Waiting::Hold))
        {
            self.op_held_out(io, now, id)?;
        }
        Ok(())
    }

    /// Op `id`'s wait for SW-1's hold has run out ([`HOLD_WAIT_MS`]):
    /// `swarm.identities` and `swarm.manifest` are immediate methods, which
    /// main's hang watchdog gives 15 s before it kills the core. A
    /// narrowing (the chrome's `revoke-feed-access`, its manifest
    /// `disconnect`) is made now through the hold and answered: the
    /// signature the hold covers was authorized before it and may finish,
    /// and the upload's guard then refuses the upload, as it refuses one
    /// signed just before a revoke. Anything else ends `busy`, its deferred
    /// change taken back, so nothing of it is made.
    fn op_held_out(&mut self, io: &mut impl Io, now: Ms, id: u64) -> Result<(), Fault> {
        let Some(op) = self.ops.get(&id) else {
            return Ok(());
        };
        let (narrows, waiting, ticket) = (op.op.narrows(), op.waiting, op.op.ticket());
        match waiting {
            Some(Waiting::Change) => {
                self.tickets.remove(&ticket);
                let change = self.shared.keeper.take_deferred(ticket);
                if let Some(change) = change.filter(|_| narrows) {
                    let wall = io.wall_ms();
                    let mut durable = |text: &str| io.write_feeds(text);
                    let mut made = self
                        .shared
                        .keeper
                        .apply_through(&change, wall, &mut durable);
                    // Its place in the sites' write order, taken as it is
                    // made (D17).
                    let at = self.ops.get(&id).map(|op| op.at);
                    if let Ok(answer) = &mut made {
                        with_stores(
                            &mut self.shared,
                            io,
                            &mut Vec::new(),
                            &mut None,
                            at,
                            |stores| {
                                ops::stamp_feed_grant(stores, answer);
                            },
                        );
                    }
                    return self.op_input(io, now, id, OpInput::Changed(made));
                }
                self.op_cancel(io, id, protocol_busy());
            }
            Some(Waiting::Hold) if narrows => {
                let Engine { ops, shared, .. } = self;
                let Some(op) = ops.get_mut(&id) else {
                    return Ok(());
                };
                let OpSlot {
                    op,
                    changed,
                    inserted,
                    at,
                    ..
                } = op;
                let step = with_stores(shared, io, changed, inserted, Some(*at), |stores| {
                    op.through_hold(stores)
                });
                self.op_step(io, now, id, step);
            }
            _ => self.op_cancel(io, id, protocol_busy()),
        }
        Ok(())
    }

    /// The ops' fetches past their bound in all (D13): cancelled at main,
    /// read by the check as `{ failed }`.
    pub(super) fn op_tick(&mut self, io: &mut impl Io, now: Ms) -> Result<(), Fault> {
        let expired: Vec<(u64, AskId, u64)> = self
            .ops
            .iter()
            .flat_map(|(id, op)| {
                op.asks
                    .iter()
                    .filter_map(move |(ask_id, ask)| match ask.stage {
                        OpStage::Sent(core) if ask.due.is_some_and(|due| due <= now) => {
                            Some((*id, *ask_id, core))
                        }
                        _ => None,
                    })
            })
            .collect();
        for (id, ask_id, core) in expired {
            if let Some(ask) = self
                .ops
                .get_mut(&id)
                .and_then(|op| op.asks.get_mut(&ask_id))
            {
                ask.due = None;
                ask.closed = true;
            }
            io.cancel(core);
            crate::log::info("swarm manifest fetch past its bound", serde_json::json!({}));
            self.op_answered(io, now, id, ask_id, ops::Event::Manifest(Fetch::Failed));
        }
        Ok(())
    }

    /// When the next of the ops' bounds falls due.
    pub(super) fn op_next_due(&self) -> Option<Ms> {
        let wait = self.bounds.wait_ms;
        self.ops
            .values()
            .filter_map(|op| {
                let fetches = op.asks.values().filter_map(|ask| ask.due).min();
                let waits = op.due(wait).filter(|_| !op.answered);
                fetches.into_iter().chain(waits).min()
            })
            .min()
    }
}

impl Engine {
    /// The take-backs of the users' narrowings whose detaches wait (D17),
    /// to make on a feed store just read again before anything reads it: a
    /// revoked connection's feed grant, say, which the file still holds,
    /// goes before a request could see it. A pending manifest journal is
    /// replayed first, as each detach's own try replays it before its
    /// take-back, its effects giving way to every later write
    /// ([`crate::grants::SiteOrder`]); one that can't be replayed now is
    /// replayed later the same way. Each detach still runs its
    /// transaction in turn, taking it back again.
    pub(super) fn queue_take_backs(&mut self) {
        self.take_backs = self
            .detaches
            .values()
            .filter(|detach| detach.narrowed())
            .map(|detach| detach.seq)
            .collect();
        self.replay_first = !self.take_backs.is_empty();
    }

    /// Whether take-backs on a feed store just read again are still to
    /// make.
    pub(super) fn take_backs_pending(&self) -> bool {
        self.replay_first || !self.take_backs.is_empty()
    }

    /// A share of those take-backs, out of the event's allowance
    /// ([`DETACH_STEPS`], the journal's replay counting as one), so a burst
    /// of narrowings doesn't make one event of the thread write the feed
    /// store as many times; the thread comes back to the rest at its next
    /// turn. Each is made as its detach stands now: one a later change
    /// turned into a widening isn't.
    pub(super) fn take_back_some(&mut self, io: &mut impl Io) {
        if self.replay_first && self.steps_left > 0 {
            self.replay_first = false;
            self.steps_left -= 1;
            let mut changed = Vec::new();
            with_stores(
                &mut self.shared,
                io,
                &mut changed,
                &mut None,
                None,
                ops::recover,
            );
            for key in changed {
                io.changed(key.as_str());
            }
        }
        while self.steps_left > 0 && !self.replay_first {
            let Some(seq) = self.take_backs.pop_front() else {
                break;
            };
            let Some((detach, close_at)) = self
                .detaches
                .get(seq)
                .and_then(|d| d.close_at.map(|at| (d.clone(), at)))
            else {
                continue;
            };
            self.steps_left -= 1;
            let mut changed = Vec::new();
            with_stores(
                &mut self.shared,
                io,
                &mut changed,
                &mut None,
                None,
                |stores| ops::close(stores, &detach.key, detach.projection, close_at),
            );
            for key in changed {
                io.changed(key.as_str());
            }
        }
        if self.take_backs_pending() {
            self.detach_backlog = true;
        }
        self.detach_due |= !self.detaches.is_empty();
    }

    /// Whether the Swarm grants in memory are the file's
    /// ([`GrantsWriter::readable`], which reads an unread file again).
    /// Looked at once per event: a request that needs them several times
    /// (its admission, then the stores) reads the file once.
    pub(super) fn grants_readable(&mut self) -> bool {
        if let Some(known) = self.grants_known {
            return known;
        }
        let Shared {
            grants,
            grants_writer,
            ..
        } = &mut self.shared;
        let readable = grants_writer
            .as_mut()
            .is_none_or(|writer| writer.readable(grants));
        self.grants_known = Some(readable);
        readable
    }

    /// D17: the event loop wrote a user's change of site `key`'s Swarm
    /// grant (a revoke, a rule, the messaging grant) at `at` in the sites'
    /// write order, and the manifest store detaches `projection` from the
    /// site's record once the site's `swarm.manifest` ops that came before
    /// it have answered and SW-1's hold defers nothing it makes ([module
    /// docs](self)), its transaction decided at `at`: a later write (a
    /// page's reconnect, a grant given back) stands, as the reference's
    /// detach, run inside the user's change, comes before it. Nothing is
    /// answered. Before the stores move, main holds the manifest store,
    /// and the change is dropped: nothing would ever run it.
    pub fn grant_changed(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        key: &str,
        projection: Projection,
        at: u64,
        narrowed: bool,
    ) -> Result<(), Fault> {
        self.deadlines(io, now)?;
        self.shared.order.received(at);
        if self.shared.stores_moved {
            self.queue_detach(JsString::from(key), projection, at, narrowed);
        }
        self.drive(io, now)
    }

    /// A user's change of site `key`'s `projection` at `at` to detach: one
    /// pending detach per site and projection, a later change of the same
    /// projection folded into it, the latest change's place kept for its
    /// transaction, and the latest narrowing's for its take-back (a later
    /// widening doesn't drop it: the take-back gives way to it as it runs),
    /// so repeated changes while it waits can't grow the queue.
    pub(super) fn queue_detach(
        &mut self,
        key: JsString,
        projection: Projection,
        at: u64,
        narrowed: bool,
    ) {
        if let Some(pending) = self.detaches.find(&key, projection) {
            pending.at = pending.at.max(at);
            pending.first_at = pending.first_at.min(at);
            if narrowed {
                pending.close_at = Some(pending.close_at.map_or(at, |close| close.max(at)));
            }
            pending.settling = false;
            pending.unread = false;
        } else {
            self.next_ticket += 1;
            self.detaches.push(Detach {
                seq: self.next_ticket,
                key,
                projection,
                at,
                first_at: at,
                close_at: narrowed.then_some(at),
                settling: false,
                unread: false,
                failed: false,
            });
        }
        self.detach_due = true;
    }

    /// The stamps of the sites' write order no outstanding effect can be
    /// decided before: those at or before the oldest place a pending
    /// journal (a store not loaded may hold one, older than every write), a
    /// waiting detach, an op not yet answered or a change the loop sent
    /// still decides at, every one where none does ([`crate::grants::SiteOrder::prune`]).
    pub(super) fn prune_order(&self) {
        // A store not loaded may hold a journal read from the file: older
        // than every write. One main holds (the stores not moved) holds
        // none of the core's.
        let journal = if !self.shared.stores_moved {
            None
        } else if self.shared.manifests.is_loaded() {
            self.shared.manifests.pending_at()
        } else {
            Some(0)
        };
        let op = self
            .ops
            .values()
            .filter(|op| !op.answered)
            .map(|op| op.at)
            .min();
        let oldest = [journal, self.detaches.oldest(), op]
            .into_iter()
            .flatten()
            .min();
        self.shared.order.prune(oldest);
    }

    /// Whether a `swarm.manifest` op of site `key` that came before `seq`
    /// hasn't answered.
    fn manifest_op_before(&self, key: &JsString, seq: u64) -> bool {
        self.ops
            .values()
            .any(|op| !op.answered && op.op.ticket().0 < seq && op.op.manifest_key() == Some(key))
    }

    /// Whether a user's grant change of site `key` that came before
    /// `ticket` waits to detach.
    fn detach_before(&self, key: Option<&JsString>, ticket: u64) -> bool {
        key.is_some_and(|key| self.detaches.before(key, ticket))
    }

    /// Each waiting detach that can go now, in order (each site's in its
    /// own order); then the ops that waited for one start, in theirs.
    /// Whether anything moved.
    pub(super) fn pump_detaches(&mut self, io: &mut impl Io, now: Ms) -> Result<bool, Fault> {
        let mut moved = false;
        let mut waiting: HashSet<JsString> = HashSet::new();
        self.detach_backlog = false;
        // A feed store just read again has its take-backs made first, a
        // share of the event's allowance ([`Engine::take_back_some`]).
        if self.take_backs_pending() {
            self.take_back_some(io);
            if self.take_backs_pending() {
                return Ok(false);
            }
        }
        for seq in self.detaches.seqs() {
            let Some(detach) = self.detaches.get(seq).cloned() else {
                continue;
            };
            if waiting.contains(&detach.key)
                || self.manifest_op_before(&detach.key, detach.seq)
                || (detach.settling && self.settle_due.is_some())
                || (detach.unread && self.reread.is_some())
            {
                waiting.insert(detach.key);
                continue;
            }
            // A bounded share of the work per event of the thread: once the
            // event's allowance is spent, what can go waits for the next
            // turn, which the thread takes at once, after its mailbox
            // ([`Engine::next_due`]). A detach SW-1's hold defers does no
            // work, and counts for nothing.
            if self.steps_left == 0 {
                self.detach_backlog = true;
                break;
            }
            let mut changed = Vec::new();
            // While `swarm-feeds.json` can't be read, nothing reaches the
            // feed store: the detach waits as for an unread manifest store,
            // tried again on the same schedule. A read again here makes
            // its take-backs out of the same allowance, which is looked at
            // again after it: the detach waits for the next turn once that
            // is spent.
            let ready = self.stores_ready(io).is_ok();
            if self.steps_left == 0 {
                self.detach_backlog = true;
                break;
            }
            let step = if ready {
                with_stores(
                    &mut self.shared,
                    io,
                    &mut changed,
                    &mut None,
                    None,
                    |stores| detach_step(stores, &detach),
                )
            } else {
                DetachStep::Unread
            };
            // A narrowing that took a grant (one an older decision gave
            // again) tells main, as a projection does; it stands in memory
            // whether written or not.
            for key in changed {
                io.changed(key.as_str());
            }
            let failed = match step {
                DetachStep::Held => {
                    // SW-1's hold defers its feed-store change: tried again
                    // at the hold's end.
                    waiting.insert(detach.key);
                    continue;
                }
                DetachStep::Unread => true,
                DetachStep::Unsettled => {
                    // The take-back isn't on disk: the record stays, and the
                    // detach waits for the thread's settlement, which brings
                    // it back once the files are written.
                    self.steps_left = self.steps_left.saturating_sub(1);
                    self.reread_tries = 0;
                    crate::log::warn(
                        "a user's Swarm narrowing could not be written: its detach waits for it",
                        serde_json::json!({ "projection": detach.projection.key() }),
                    );
                    if let Some(entry) = self.detaches.get_mut(seq) {
                        entry.settling = true;
                        entry.unread = false;
                    }
                    if self.settle_due.is_none() {
                        self.settle_due = Some((now.saturating_add(settle_after(1)), 1));
                    }
                    waiting.insert(detach.key);
                    continue;
                }
                // Its transaction failed (the manifest store can't be read,
                // or a write failed, its own journal maybe saved): what it
                // covers isn't settled, so it waits and is tried again, and
                // its narrowings stay noted, numbers and all.
                DetachStep::Ran(ops::Detached::Failed) => {
                    if !detach.failed {
                        crate::log::warn(
                            "a user's Swarm grant change could not detach: tried again",
                            serde_json::json!({ "projection": detach.projection.key() }),
                        );
                    }
                    if let Some(entry) = self.detaches.get_mut(seq) {
                        entry.failed = true;
                    }
                    true
                }
                // No try ever will in this process (the grants aren't the
                // core's, or its record's change could never fit the
                // manifest store's bound): it goes, its take-back made, the
                // record left as it was (design 0015).
                DetachStep::Ran(ops::Detached::Refused) => {
                    crate::log::warn(
                        "a user's Swarm grant change can't detach from its manifest record in this run: the change stands, the record is left",
                        serde_json::json!({ "projection": detach.projection.key() }),
                    );
                    false
                }
                DetachStep::Ran(_) => false,
            };
            self.steps_left = self.steps_left.saturating_sub(1);
            if failed {
                // Tried again after 1 s, doubling to a minute (D17).
                if let Some(entry) = self.detaches.get_mut(seq) {
                    entry.unread = true;
                }
                if self.reread.is_none() {
                    self.reread_tries = self.reread_tries.saturating_add(1);
                    let wait = settle_after(self.reread_tries);
                    crate::log::warn(
                        "the Swarm manifest or feed store can't be read, or the journal replayed: a user's narrowing is taken back where it can be, and its detach waits",
                        serde_json::json!({ "projection": detach.projection.key(), "retry_ms": wait }),
                    );
                    self.reread = Some(now.saturating_add(wait));
                }
                waiting.insert(detach.key);
                continue;
            }
            if detach.narrowed() {
                self.reread_tries = 0;
            }
            self.detaches.remove(seq);
            moved = true;
        }
        let mut blocked: Vec<(u64, u64)> = self
            .ops
            .iter()
            .filter(|(_, op)| op.phase == OpPhase::Blocked)
            .map(|(id, op)| (op.op.ticket().0, *id))
            .collect();
        blocked.sort_unstable();
        for (ticket, id) in blocked {
            let key = self
                .ops
                .get(&id)
                .and_then(|op| op.op.manifest_key().cloned());
            if self.detach_before(key.as_ref(), ticket) {
                continue;
            }
            moved = true;
            self.op_start(io, now, id)?;
        }
        Ok(moved)
    }
}

impl OpSlot {
    /// Its place in the sites' write order.
    pub(super) fn at(&self) -> u64 {
        self.at
    }

    /// When a wait of its ends `busy` (D13): 60 s after it came while it
    /// waits for a place or its base, or after a fetch began to wait for
    /// its charge.
    fn due(&self, wait: Ms) -> Option<Ms> {
        let budget = self.budget.filter(|_| self.phase != OpPhase::Ended);
        let own = match self.phase {
            OpPhase::Waiting | OpPhase::Base if self.gated => {
                Some(self.arrived.saturating_add(wait))
            }
            OpPhase::Running => self
                .asks
                .values()
                .filter_map(|ask| match ask.stage {
                    OpStage::Memory(since) => Some(since.saturating_add(wait)),
                    _ => None,
                })
                .chain(self.held_due())
                .min(),
            OpPhase::Blocked if !self.gated => Some(self.arrived.saturating_add(HOLD_WAIT_MS)),
            _ => None,
        };
        own.into_iter().chain(budget).min()
    }

    /// When its wait for SW-1's hold runs out: [`HOLD_WAIT_MS`] after it
    /// began, or for an op that takes no place (an immediate method's,
    /// with main's 15 s), after it came, so its wait for a detach and its
    /// wait for the hold share the one bound. A gated op's longer budget
    /// (main's 75 s and 315 s) covers its admission and fetches first.
    fn held_due(&self) -> Option<Ms> {
        self.held
            .filter(|_| matches!(self.waiting, Some(Waiting::Change | Waiting::Hold)))
            .map(|since| if self.gated { since } else { self.arrived })
            .map(|since| since.saturating_add(HOLD_WAIT_MS))
    }
}

/// `not_moved` for `swarm.manifest` while main writes the Swarm grants
/// (D2): its projections write them.
fn grants_not_moved() -> Answer {
    Answer::Error(
        ErrorBody::new(
            ErrorCode::NotMoved,
            "main still writes the Swarm grants (they aren't in grant_moved)",
        )
        .with_data(serde_json::json!({ "store": "swarm" })),
    )
}

/// What a store op threw, in today's shape: `{ name, message, code? }`.
fn thrown_value(thrown: &fc_swarm_provider::stores::Thrown) -> Value {
    let mut members = vec![
        (JsString::from("name"), Value::str(thrown.name.as_str())),
        (JsString::from("message"), Value::str(&thrown.message)),
    ];
    if let Some(code) = thrown.code {
        members.push((JsString::from("code"), Value::str(code)));
    }
    Value::Object(members)
}

/// Runs `f` with the swarm thread's stores, at the wall clock; the sites
/// whose Swarm grant a projection widened or narrowed are noted in
/// `changed`, and a history row inserted in `inserted`.
pub(super) fn with_stores<R>(
    shared: &mut Shared,
    io: &mut impl Io,
    changed: &mut Vec<JsString>,
    inserted: &mut Option<i64>,
    at: Option<u64>,
    f: impl FnOnce(&mut ops::Stores<'_>) -> R,
) -> R {
    let now_ms = io.wall_ms();
    let mut grants = GrantsWorld {
        grants: &shared.grants,
        writer: shared.grants_writer.as_deref_mut(),
        changed,
        now_ms,
        order: &shared.order,
        queued: &mut shared.queued,
    };
    let mut files = OpIo { io, inserted };
    let mut stores = ops::Stores {
        now_ms,
        at,
        keeper: &mut shared.keeper,
        manifests: &mut shared.manifests,
        grants: &mut grants,
        io: &mut files,
    };
    f(&mut stores)
}

/// Where one try of a detach got to.
enum DetachStep {
    /// SW-1's hold would defer a feed-store change it makes: nothing made.
    Held,
    /// Its take-back is made in memory but isn't on disk: no transaction.
    Unsettled,
    /// The manifest store can't be read, or its pending journal replayed:
    /// the take-back is made, and no transaction runs.
    Unread,
    /// Its transaction ran, or failed.
    Ran(ops::Detached),
}

/// One try of `detach` (D17). A narrowing is taken back first, even while
/// SW-1's hold keeps the transaction waiting, and only
/// once that is on disk does the transaction run that lets the record go,
/// so a crash between the two leaves the record on disk beside grants
/// already narrowed, and a crash after leaves nothing to take back. Each
/// step is decided at the change's place in the sites' write order: a
/// disconnect takes back everything but what was written after it (a
/// page's reconnect, a grant given back since), whatever the manifest
/// store says. A pending journal is replayed and committed before the
/// take-back; its effects give way to every later write. After the
/// transaction the narrowing is made again, for a journal the transaction
/// replayed after all.
fn detach_step(stores: &mut ops::Stores<'_>, detach: &Detach) -> DetachStep {
    let (key, projection, at) = (&detach.key, detach.projection, detach.at);
    if ops::detach_held(stores, key, projection, at) {
        // SW-1's hold defers the transaction (its feed-store change, or a
        // journal it replays) to the hold's end; the narrowing doesn't
        // wait. It is taken back now, the feed grant through the hold as a
        // narrowing whose wait has run out is, so nothing a page does
        // meanwhile reads it; it is made again after the hold.
        if let Some(close_at) = detach.close_at {
            ops::close(stores, key, projection, close_at);
        }
        return DetachStep::Held;
    }
    if let Some(close_at) = detach.close_at {
        let replayed = ops::recover(stores);
        ops::close(stores, key, projection, close_at);
        if !replayed {
            return DetachStep::Unread;
        }
        if !ops::settle(stores) {
            return DetachStep::Unsettled;
        }
    }
    let detached = ops::detach(stores, key, projection, at);
    if detached == ops::Detached::Held {
        return DetachStep::Held;
    }
    if let Some(close_at) = detach.close_at {
        ops::close(stores, key, projection, close_at);
    }
    DetachStep::Ran(detached)
}

/// The files a failed write left behind memory, written as memory holds
/// them ([`ops::settle`]): whether both are now.
pub(super) fn settle_with(
    shared: &mut Shared,
    io: &mut impl Io,
    changed: &mut Vec<JsString>,
) -> bool {
    with_stores(shared, io, changed, &mut None, None, ops::settle)
}

/// The Swarm grants as a manifest's projections read and write them (D2).
struct GrantsWorld<'a> {
    grants: &'a Mutex<SwarmStore>,
    writer: Option<&'a mut (dyn GrantsWriter + 'static)>,
    changed: &'a mut Vec<JsString>,
    now_ms: u64,
    /// The sites' write order ([`Shared::order`]).
    order: &'a crate::grants::SiteOrder,
    /// The users' feed narrowings an op made, for the engine to queue the
    /// detaches of ([`Shared::queued`]).
    queued: &'a mut Vec<(JsString, Projection, u64)>,
}

/// The projection a grant effect writes, and to what.
fn written(effect: Projected) -> Option<(Projection, bool)> {
    match effect {
        Projected::Connect => Some((Projection::Connection, true)),
        Projected::Disconnect => Some((Projection::Connection, false)),
        Projected::Flag {
            capability,
            enabled,
        } => Some((Projection::AutoApprove(capability), enabled)),
        Projected::Messaging(enabled) => Some((Projection::MessagingGrant, enabled)),
        Projected::Storage(enabled) => Some((Projection::StorageGrant, enabled)),
        Projected::FeedGrant(_) | Projected::CreateIdentity => None,
    }
}

impl GrantsWorld<'_> {
    fn store(&self) -> MutexGuard<'_, SwarmStore> {
        self.grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl ops::Grants for GrantsWorld<'_> {
    fn connected(&self, key: &JsString) -> bool {
        self.store().entry(key.as_str()).is_some()
    }

    fn tick(&mut self) -> u64 {
        self.order.tick()
    }

    fn superseded(&self, key: &JsString, projection: Projection, at: u64) -> bool {
        self.order.superseded(key.as_str(), projection, at)
    }

    fn stamp(&mut self, key: &JsString, projection: Projection, at: u64, enabled: bool) {
        self.order.stamp(key.as_str(), projection, at, enabled);
    }

    /// The grants are the core's once they have moved: there is a writer.
    fn ready(&self) -> bool {
        self.writer.is_some()
    }

    /// A user's feed revoke at `at`: its detach queued, tried until it has
    /// run (D17). None while the grants aren't the core's: no detach could
    /// run against them, so none waits, and the caller's own try goes.
    fn queue_detach(&mut self, key: &JsString, projection: Projection, at: u64) -> bool {
        if self.writer.is_none() {
            return false;
        }
        self.queued.push((key.clone(), projection, at));
        true
    }

    fn messaging(&self, key: &JsString) -> bool {
        self.store().has_messaging(key.as_str())
    }

    fn storage(&self, key: &JsString) -> bool {
        self.store().has_storage(key.as_str())
    }

    fn auto_approve(
        &self,
        key: &JsString,
        capability: fc_swarm_provider::stores::manifests::Capability,
    ) -> bool {
        self.store().flag(key.as_str(), flag_of(capability))
    }

    /// `swarm-permissions.js`'s change with `source: 'manifest'`, written
    /// as main's own (design 0012): a connection for a site without one,
    /// a disconnect, a rule, the messaging grant, the storage grant (its
    /// batch claims kept either way). Decided at `at` in the sites' write
    /// order (D17): under the store's lock, with the change, one a later
    /// write of its projection supersedes is left, and a disconnect leaves
    /// a connection the user gave anything since (a page's reconnect, a
    /// grant on it); one made takes its place there.
    fn apply(&mut self, key: &JsString, effect: Projected, at: u64) -> Result<(), JsString> {
        let Some(writer) = self.writer.as_deref_mut() else {
            // The door lets no manifest op in before the grants move.
            return Err(JsString::from("Internal error"));
        };
        let site = key.as_str();
        let now = self.now_ms;
        let order = self.order;
        let mut change = |store: &mut SwarmStore| -> Applied<()> {
            let unchanged = Applied {
                value: (),
                effect: GrantEffect::Unchanged,
            };
            let Some((projection, enabled)) = written(effect) else {
                return unchanged;
            };
            if order.superseded(site, projection, at) {
                return unchanged;
            }
            if matches!(effect, Projected::Disconnect)
                && order.enabled_after(
                    site,
                    crate::grants::written_by(Projection::Connection, false)
                        .into_iter()
                        .map(|(p, _)| p),
                    at,
                )
            {
                return unchanged;
            }
            let made = match effect {
                Projected::Connect if store.entry(site).is_some() => GrantEffect::Unchanged,
                Projected::Connect => store.connect(site, now).effect,
                Projected::Disconnect => store.revoke(site).effect,
                Projected::Flag {
                    capability,
                    enabled,
                } => store.set_flag(site, flag_of(capability), enabled).effect,
                Projected::Messaging(true) => store.grant_messaging(site, now).effect,
                Projected::Messaging(false) => store.revoke_messaging(site).effect,
                Projected::Storage(true) => store.grant_storage(site, now).effect,
                Projected::Storage(false) => store.revoke_storage(site).effect,
                // The feed store's, which the op makes through the keeper.
                Projected::FeedGrant(_) | Projected::CreateIdentity => GrantEffect::Unchanged,
            };
            // What it wrote takes its place: a revoke's every projection it
            // turns off with it.
            for (written, value) in crate::grants::written_by(projection, enabled) {
                if written != Projection::FeedGrant {
                    order.stamp(site, written, at, value);
                }
            }
            Applied {
                value: (),
                effect: made,
            }
        };
        let written = writer.write(self.grants, &mut change);
        if matches!(
            written.effect,
            GrantEffect::Widening | GrantEffect::Narrowing
        ) {
            self.changed.push(key.clone());
        }
        match written.error {
            Some(text) => Err(text),
            None => Ok(()),
        }
    }

    fn settle(&mut self) -> Result<(), JsString> {
        match self
            .writer
            .as_deref_mut()
            .and_then(|w| w.settle(self.grants))
        {
            Some(text) => Err(text),
            None => Ok(()),
        }
    }
}

fn flag_of(capability: fc_swarm_provider::stores::manifests::Capability) -> SwarmFlag {
    use fc_swarm_provider::stores::manifests::Capability as C;
    match capability {
        C::Publish => SwarmFlag::Publish,
        C::Feeds => SwarmFlag::Feeds,
        C::Signing => SwarmFlag::Signing,
        C::Messaging => SwarmFlag::Messaging,
        C::Storage => SwarmFlag::Storage,
    }
}

/// The stores' files and the history's database, through the engine's Io;
/// the row an insert made kept in `inserted`.
struct OpIo<'a, I: Io> {
    io: &'a mut I,
    inserted: &'a mut Option<i64>,
}

impl<I: Io> ops::Io for OpIo<'_, I> {
    fn write_feeds(&mut self, text: &str) -> Result<(), JsString> {
        self.io.write_feeds(text)
    }

    fn read_manifests(&mut self) -> fc_swarm_provider::stores::manifests::FileRead {
        self.io.read_manifests()
    }

    fn read_manifests_backup(&mut self) -> Option<Vec<u8>> {
        self.io.read_manifests_backup()
    }

    fn save_manifests(&mut self, save: &Save) -> Result<(), JsString> {
        self.io.save_manifests(save)
    }

    fn random(&mut self) -> Option<[u8; 24]> {
        self.io.random()
    }

    fn query(&mut self, statement: &Statement) -> Result<Vec<Row>, JsString> {
        self.io.history_rows(statement)
    }

    fn run(&mut self, statement: &Statement) -> Result<usize, JsString> {
        self.io.history_run(statement)
    }

    fn insert(&mut self, statement: &Statement) -> Result<i64, JsString> {
        let rowid = self.io.history_insert(statement)?;
        *self.inserted = Some(rowid);
        Ok(rowid)
    }
}

impl std::fmt::Debug for OpSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpSlot")
            .field("phase", &self.phase)
            .field("asks", &self.asks.len())
            .finish_non_exhaustive()
    }
}
