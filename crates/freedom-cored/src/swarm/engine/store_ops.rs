//! The engine's store ops (design 0015, "Methods main calls"; SWM-4's D2,
//! D3, D6, D7 and D13): `swarm.identities`, `swarm.history` and
//! `swarm.manifest`, each request one of fc-swarm-provider's
//! [`ops::Op`]s, run against the swarm thread's stores.
//!
//! - **At the door:** the three need the Swarm stores moved (`not_moved`,
//!   `data.store: "swarm_stores"`, D3), and `swarm.manifest`, whose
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
//!   it waits for the hold's end, as a manifest op does. Its grant writes
//!   leave alone a site the loop connected after the change (a page's
//!   connect that came next), as the reference's detach, run inside the
//!   change, comes before it ([`crate::grants::LoopConnects`]).

use super::*;
use crate::swarm::stores::SaveFailed;
use fc_swarm_provider::ops::{Caller, Fetch, Op, Refused, Step, Waiting};

/// How long a store op waits at most for SW-1's hold (design 0015, "SW-1
/// in the core"): well inside main's 15 s hang watchdog for the immediate
/// `swarm.identities` and `swarm.manifest`.
pub const HOLD_WAIT_MS: Ms = 10_000;
use fc_swarm_provider::stores::manifests::{
    Capability, Effect as Projected, Operation, Projection,
};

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
    /// The user's change's own sequence number (the event loop's): a site
    /// the loop connected after it, and what a user's change after it gave,
    /// are left alone.
    since: u64,
    /// The user's change took access away: taken back first, on disk
    /// before the transaction runs, and again after it ([`ops::close`]).
    narrowed: bool,
    /// Its take-back isn't on disk yet: it waits for the thread's
    /// settlement ([`Engine::settle_files`]).
    pub(super) settling: bool,
    /// The manifest store couldn't be read, or its journal replayed, for
    /// it: it waits for the thread's next try ([`Engine::reread`]).
    unread: bool,
    /// The journal it would replay first is held for another site's
    /// narrowing: it isn't tried again, and takes none of a turn's share,
    /// until the queue moves (that narrowing's detach replays the journal)
    /// or the held sites change.
    parked: bool,
    /// A narrowing of the messaging or the storage grant: the user's revoke
    /// took the grant's automatic-approval rule with it, and that is owed
    /// apart from the grant ([`Detach::owed`]): from the revoke on, until
    /// the user gives the rule back; giving the grant back alone leaves it
    /// owed, and a later revoke owes it again.
    rule_owed: bool,
}

/// The rule a narrowing of `projection` takes with it: the messaging
/// grant's and the storage grant's auto-approve rule ([`ops::close`]).
fn rule_of(projection: Projection) -> Option<Projection> {
    match projection {
        Projection::MessagingGrant => Some(Projection::AutoApprove(Capability::Messaging)),
        Projection::StorageGrant => Some(Projection::AutoApprove(Capability::Storage)),
        _ => None,
    }
}

impl Detach {
    /// What its take-back makes again, each on its own: its projection
    /// while it's a narrowing; the rule a narrowing of a grant took with
    /// it, while that is owed.
    fn owed(&self) -> Vec<Projection> {
        let grant = self.narrowed.then_some(self.projection);
        let rule = rule_of(self.projection).filter(|_| self.rule_owed);
        grant.into_iter().chain(rule).collect()
    }

    /// Whether its take-back still makes anything again.
    fn owes(&self) -> bool {
        !self.owed().is_empty()
    }
}

#[cfg(test)]
impl Detach {
    /// Its site.
    pub(super) fn site(&self) -> &JsString {
        &self.key
    }

    /// The grant it detaches.
    pub(super) fn projection(&self) -> Projection {
        self.projection
    }

    /// Whether the user's change took access away.
    pub(super) fn narrowed(&self) -> bool {
        self.narrowed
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
        // A user's feed change the manifest store detaches from the site's
        // record: while that can't run (the store unread, read again
        // first; a pending journal of grants that aren't the core's), it is
        // refused (design 0015), nothing made and no detach owed.
        if call.as_ref().is_ok_and(ops::Call::detaches)
            && let Err(answer) = self.detach_ready(io)
        {
            io.answer(id, answer);
            return Ok(());
        }
        // A user's change through the manifest store (a Disconnect, Ask each
        // time, a live decide) reads the store first: while that read fails,
        // read again first, it is refused before it could wait behind
        // anything (a detach of the site's that waits for the same read),
        // nothing made. A read, a release and a decide whose consent is
        // gone keep their own answers.
        let wall = io.wall_ms();
        if call
            .as_ref()
            .is_ok_and(|call| call.changes_manifests(&mut self.shared.manifests, wall))
            && !self.manifests_readable(io)
        {
            io.answer(id, super::manifests_unread());
            return Ok(());
        }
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
        // A decide whose consent is gone answers so at once, waiting for no
        // detach and reading no file.
        let wall = io.wall_ms();
        let Engine { ops, shared, .. } = &mut *self;
        if ops
            .get(&id)
            .is_some_and(|op| op.op.consent_gone(&mut shared.manifests, wall))
        {
            return self.op_run(io, now, id);
        }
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
        let Some(op) = self.ops.get(&id) else {
            return Ok(());
        };
        if !matches!(
            op.phase,
            OpPhase::Waiting | OpPhase::Base | OpPhase::Blocked
        ) {
            return Ok(());
        }
        // A user's change checks its stores immediately before its write,
        // in the op itself, on this start and each retry after it
        // ([`ops::Outcome::Refused`]); a decide's consent is checked first.
        let Engine { ops, shared, .. } = self;
        let Some(op) = ops.get_mut(&id) else {
            return Ok(());
        };
        op.phase = OpPhase::Running;
        let OpSlot {
            op,
            changed,
            inserted,
            ..
        } = op;
        let before = changed.len();
        let step = with_stores(shared, io, changed, inserted, None, |stores| {
            op.start(stores)
        });
        self.close_written(io, id, before);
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
            ..
        } = op;
        let before = changed.len();
        let step = with_stores(shared, io, changed, inserted, None, |stores| match input {
            OpInput::Changed(answer) => op.changed(answer, stores),
            OpInput::Retry => op.retry(stores),
        });
        self.close_written(io, id, before);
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
                    ops::Outcome::Refused(unready) => refusal(unready),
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
            ..
        } = op;
        let before = changed.len();
        let step = with_stores(shared, io, changed, inserted, None, |stores| {
            op.answer(ask_id, event, stores)
        });
        self.close_written(io, id, before);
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
    /// only removes (it decides against the record as it stands once its
    /// fetch returns, a journal left meanwhile replayed first, so nothing
    /// it writes grants what was taken). Anything else ends `busy`, having
    /// made nothing.
    fn op_blocked_out(&mut self, io: &mut impl Io, now: Ms, id: u64) -> Result<(), Fault> {
        // A decide whose consent ran out while it waited answers so.
        let wall = io.wall_ms();
        let Engine { ops, shared, .. } = &mut *self;
        if ops
            .get(&id)
            .is_some_and(|op| op.op.consent_gone(&mut shared.manifests, wall))
        {
            return self.op_run(io, now, id);
        }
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
        let manifest = op.op.manifest_key().is_some();
        match waiting {
            Some(Waiting::Change) => {
                self.tickets.remove(&ticket);
                let change = self.shared.keeper.take_deferred(ticket);
                // Made now, through the hold, it is checked as it would be
                // made: refused, not made, while its detach can't run or an
                // older journal can't be settled first (design 0015).
                if change.is_some()
                    && narrows
                    && let Err(answer) = self.settle_deferred(io, Some(id))
                {
                    self.op_cancel(io, id, answer);
                    return Ok(());
                }
                if let Some(change) = change.filter(|_| narrows) {
                    let wall = io.wall_ms();
                    let mut durable = |text: &str| io.write_feeds(text);
                    let made = self
                        .shared
                        .keeper
                        .apply_through(&change, wall, &mut durable);
                    return self.op_input(io, now, id, OpInput::Changed(made));
                }
                self.op_cancel(io, id, protocol_busy());
            }
            // A manifest `disconnect` is made through the hold; a feed
            // revoke still waiting for its older journal ends `busy` below,
            // nothing made.
            Some(Waiting::Hold) if narrows && manifest => {
                let Engine { ops, shared, .. } = self;
                let Some(op) = ops.get_mut(&id) else {
                    return Ok(());
                };
                let OpSlot {
                    op,
                    changed,
                    inserted,
                    ..
                } = op;
                let before = changed.len();
                let step = with_stores(shared, io, changed, inserted, None, |stores| {
                    op.through_hold(stores)
                });
                self.close_written(io, id, before);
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

    /// Whether the manifest store's file reads, read again first where the
    /// store isn't loaded: loaded, or damaged (which doesn't hold a change,
    /// as on main), but not a read the OS failed.
    pub(super) fn manifests_readable(&mut self, io: &mut impl Io) -> bool {
        self.detach_unready(io) != Err(ops::Unready::Unread)
    }

    /// Before a hold's end makes the changes it deferred (the hold already
    /// gone): the user's feed changes among them are checked as they would
    /// be made, whether or not their callers are still there (a cancelled
    /// op's change stays in the keeper). Their stores read, and an older
    /// journal a load found since they were deferred replayed and committed
    /// first ([`ops::settle_deferred`]); else each is taken back, not made,
    /// and a caller still there refused (design 0015).
    pub(super) fn refuse_deferred(&mut self, io: &mut impl Io) {
        if !self.shared.keeper.defers_users() {
            return;
        }
        // The grant changes a replay makes are told after the first live
        // caller's answer, once, or at once where none waits.
        let owner = self
            .shared
            .keeper
            .deferred_users()
            .into_iter()
            .find_map(|ticket| match self.tickets.get(&ticket) {
                Some(Asker::Op(id)) => Some(*id),
                _ => None,
            });
        let Err(refused) = self.settle_deferred(io, owner) else {
            return;
        };
        for ticket in self.shared.keeper.take_deferred_users() {
            match self.tickets.remove(&ticket) {
                Some(Asker::Op(id)) => self.op_cancel(io, id, refused.clone()),
                #[cfg(feature = "testhooks")]
                Some(Asker::Test(id)) => io.answer(id, refused.clone()),
                // Its caller is gone (cancelled): nothing to answer.
                _ => {}
            }
        }
    }

    /// [`ops::settle_deferred`] on the stores, its refusal as answered: the
    /// store named, a failed replay's error, or `busy` while a hold still
    /// defers the replay. The Swarm grants a replay changes (another site's
    /// connection, say), whether it then commits or fails, are told once,
    /// after `owner`'s answer where it is still to come, else at once
    /// (design 0015, D2).
    /// A journal standing on disk replayed and committed now, where it can
    /// be ([`Engine::reread_stores`]): a user's change of its site the loop
    /// refused meanwhile goes through at its next try. Its grant changes
    /// are told at once.
    pub(super) fn settle_pending(&mut self, io: &mut impl Io) -> Result<(), Answer> {
        self.settle_deferred(io, None)
    }

    fn settle_deferred(&mut self, io: &mut impl Io, owner: Option<u64>) -> Result<(), Answer> {
        let mut changed = Vec::new();
        let settled = with_stores(
            &mut self.shared,
            io,
            &mut changed,
            &mut None,
            None,
            ops::settle_deferred,
        );
        // The writes a site's one notice covers, for the tests' count.
        let collapsed = self.tell_changed(io, owner, changed);
        #[cfg(test)]
        self.collapsed.extend(collapsed);
        #[cfg(not(test))]
        drop(collapsed);
        settled.map_err(|refused| match refused {
            Some(ops::Outcome::Refused(unready)) => refusal(unready),
            Some(ops::Outcome::Thrown(thrown)) => {
                Answer::Result(wire::thrown_typed(&thrown_value(&thrown)))
            }
            Some(ops::Outcome::Result(_) | ops::Outcome::Cancelled) | None => protocol_busy(),
        })
    }

    /// The user's narrowings queued after the detach at `at`, of its site,
    /// taken back again, each with its own number of the loop's last
    /// connect (D17): a journal of the site that detach replayed (its own,
    /// which it may replay though held) gives back what they took, and they
    /// may not run in this turn (the detach waits for a retry, or the
    /// turn's share is done), so memory would grant it until they do. Each
    /// is made again as its own detach will make it.
    fn close_later(&mut self, io: &mut impl Io, at: usize, changed: &mut Vec<JsString>) {
        let Some(key) = self.detaches.get(at).map(|detach| detach.key.clone()) else {
            return;
        };
        let later: Vec<Detach> = self
            .detaches
            .iter()
            .skip(at + 1)
            .filter(|detach| detach.owes() && detach.key == key)
            .cloned()
            .collect();
        self.close_each(io, later, changed);
    }

    /// After op `id` wrote the Swarm grants of a site (its changed sites
    /// past `before`), the user's narrowings queued for that site taken
    /// back again, each with its own number of the loop's last connect
    /// (D17). An op of a site runs while one of the site's narrowings is
    /// queued only where it came first (a later one waits for the detach),
    /// as a decide that waited behind an earlier detach, or a check whose
    /// fetch was out: what it gives back the narrowing's detach would take
    /// again, but memory would grant it until then. Each take-back that
    /// changes the grants is told after the op's answer, one notice per
    /// write, as the op's own writes are.
    fn close_written(&mut self, io: &mut impl Io, id: u64, before: usize) {
        let written: Vec<JsString> = self
            .ops
            .get(&id)
            .and_then(|op| op.changed.get(before..))
            .map(<[JsString]>::to_vec)
            .unwrap_or_default();
        if written.is_empty() {
            return;
        }
        let queued: Vec<Detach> = self
            .detaches
            .iter()
            .filter(|detach| detach.owes() && written.contains(&detach.key))
            .cloned()
            .collect();
        let mut closed = Vec::new();
        self.close_each(io, queued, &mut closed);
        match self.ops.get_mut(&id).filter(|op| !op.answered) {
            Some(op) => op.changed.extend(closed),
            None => {
                for key in closed {
                    io.changed(key.as_str());
                }
            }
        }
    }

    /// Each of `detaches`' narrowings made again on the stores, with its
    /// own number of the loop's last connect (D17), as its detach makes it
    /// ([`ops::close`]).
    fn close_each(&mut self, io: &mut impl Io, detaches: Vec<Detach>, changed: &mut Vec<JsString>) {
        for detach in detaches {
            let owed = detach.owed();
            with_stores(
                &mut self.shared,
                io,
                changed,
                &mut None,
                Some((detach.since, &detach.key)),
                |stores| close_owed(stores, &detach.key, &owed),
            );
        }
    }

    /// The sites with a user's narrowing queued, whatever it waits for (its
    /// recovery's retry, an earlier op of its site, SW-1's hold, the files'
    /// settlement): it replays their journal itself and takes the narrowing
    /// again after it, so no other change replays that journal meanwhile
    /// ([`Shared::held_replays`]).
    fn hold_replays(&mut self) {
        self.shared.held_replays = self
            .detaches
            .iter()
            .filter(|detach| detach.owes())
            .map(|detach| detach.key.clone())
            .collect();
        self.note_owed();
    }

    /// What the queued narrowings take back, per site ([`Shared::owed`]).
    fn note_owed(&mut self) {
        self.shared.owed = self
            .detaches
            .iter()
            .flat_map(|detach| {
                detach
                    .owed()
                    .into_iter()
                    .map(|projection| (detach.key.clone(), projection))
            })
            .collect();
    }

    /// The Swarm grants a change outside any op's own run made, one
    /// `approval.changed` per site whichever way (its keys collapsed first):
    /// added to op `owner`'s, told after its answer, where that is still to
    /// come; else told now. The writes so left without a notice of their
    /// own, by site.
    fn tell_changed(
        &mut self,
        io: &mut impl Io,
        owner: Option<u64>,
        mut changed: Vec<JsString>,
    ) -> Vec<JsString> {
        let mut seen = Vec::new();
        let mut collapsed = Vec::new();
        changed.retain(|key| {
            let fresh = !seen.contains(key);
            if fresh {
                seen.push(key.clone());
            } else {
                collapsed.push(key.clone());
            }
            fresh
        });
        if changed.is_empty() {
            return collapsed;
        }
        match owner
            .and_then(|id| self.ops.get_mut(&id))
            .filter(|op| !op.answered)
        {
            Some(op) => {
                for key in changed {
                    if op.changed.contains(&key) {
                        collapsed.push(key);
                    } else {
                        op.changed.push(key);
                    }
                }
            }
            None => {
                for key in changed {
                    io.changed(key.as_str());
                }
            }
        }
        collapsed
    }

    /// Whether a user's change the manifest store detaches could have it
    /// run now ([`ops::detach_ready`]), the store read again first where
    /// it is unread: the refusal otherwise, the manifest store named, or
    /// the grants where a pending journal writes them before they move.
    fn detach_ready(&mut self, io: &mut impl Io) -> Result<(), Answer> {
        match self.detach_unready(io) {
            Ok(()) => Ok(()),
            Err(ops::Unready::Unread) => Err(super::manifests_unread()),
            Err(ops::Unready::Grants) => Err(grants_not_moved()),
        }
    }

    /// [`ops::detach_ready`] on the stores.
    fn detach_unready(&mut self, io: &mut impl Io) -> Result<(), ops::Unready> {
        with_stores(
            &mut self.shared,
            io,
            &mut Vec::new(),
            &mut None,
            None,
            ops::detach_ready,
        )
    }

    /// D17: the event loop wrote a user's change of site `key`'s Swarm
    /// grant (a revoke, a rule, the messaging grant), and the manifest
    /// store detaches `projection` from the site's record once the site's
    /// `swarm.manifest` ops that came before it have answered and SW-1's
    /// hold defers nothing it makes ([module docs](self)). Its grant
    /// writes leave alone a site the loop connected after its connect
    /// numbered `since`, as the reference's detach, run inside the user's
    /// change, comes before that connect. Nothing is answered. Before the
    /// stores move, main holds the manifest store.
    pub fn grant_changed(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        key: &str,
        projection: Projection,
        since: u64,
        narrowed: bool,
    ) -> Result<(), Fault> {
        self.deadlines(io, now)?;
        if self.shared.stores_moved {
            let key = JsString::from(key);
            // One pending detach per site and projection: a later change of
            // the same projection is folded into its latest, the latest change's
            // number and direction kept, so repeated changes while it waits
            // can't grow the queue. Not past an op of the site that came
            // after that detach (a decide waiting behind it): folded, the
            // later change would run before the op, which then could give
            // back what it took; it waits behind the op instead.
            let after = self
                .detaches
                .iter()
                .rposition(|d| d.key == key && d.projection == projection);
            let foldable = after.filter(|at| {
                let seq = self.detaches[*at].seq;
                !self.ops.values().any(|op| {
                    !op.answered && op.op.ticket().0 > seq && op.op.manifest_key() == Some(&key)
                })
            });
            // A grant supersedes the take-backs of what it gives back in the
            // site's earlier narrowings (the user gave it again), folded or
            // queued behind an op: each keeps its place and its record work.
            // The two a revoke of the messaging or the storage grant owes go
            // apart: the grant given back clears the grant's alone, the rule
            // given back the rule's alone, in whichever order they come.
            if !narrowed {
                for earlier in self.detaches.iter_mut().filter(|d| d.key == key) {
                    if earlier.projection == projection {
                        earlier.narrowed = false;
                    }
                    if rule_of(earlier.projection) == Some(projection) {
                        earlier.rule_owed = false;
                    }
                }
            }
            // A revoke of a grant owes its rule too, from the revoke on.
            let rule_owed = narrowed && rule_of(projection).is_some();
            if let Some(pending) = foldable.and_then(|at| self.detaches.get_mut(at)) {
                pending.since = since;
                pending.narrowed = narrowed;
                if narrowed {
                    pending.rule_owed = rule_owed;
                }
                pending.settling = false;
                pending.unread = false;
            } else {
                self.next_ticket += 1;
                self.detaches.push_back(Detach {
                    seq: self.next_ticket,
                    key: key.clone(),
                    projection,
                    since,
                    narrowed,
                    settling: false,
                    unread: false,
                    parked: false,
                    rule_owed,
                });
            }
            // A narrowing made again at once where memory grants it: a
            // replay the worker ran before the report came (of a journal
            // nothing held then) gave it back, and its detach may wait. With
            // its own number of the loop's last connect (D17).
            if narrowed && self.stores_ready(io).is_ok() {
                let mut changed = Vec::new();
                let owed: Vec<Projection> = std::iter::once(projection)
                    .chain(rule_of(projection))
                    .collect();
                with_stores(
                    &mut self.shared,
                    io,
                    &mut changed,
                    &mut None,
                    Some((since, &key)),
                    |stores| close_owed(stores, &key, &owed),
                );
                for key in changed {
                    io.changed(key.as_str());
                }
            }
            self.detach_due = true;
        }
        self.hold_replays();
        self.drive(io, now)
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
        key.is_some_and(|key| {
            self.detaches
                .iter()
                .any(|detach| detach.seq < ticket && detach.key == *key)
        })
    }

    /// Each waiting detach that can go now, in order (each site's in its
    /// own order); then the ops that waited for one start, in theirs.
    /// Whether anything moved.
    pub(super) fn pump_detaches(&mut self, io: &mut impl Io, now: Ms) -> Result<bool, Fault> {
        let mut moved = false;
        let mut steps = 0;
        self.detach_backlog = false;
        // A detach that found the journal it would replay first held for
        // another site's narrowing waits for that narrowing, not for a
        // retry's time: once a pass moved anything (that narrowing's detach
        // replays the journal), the queue is gone through again in this
        // turn, each site's detaches still in their order.
        loop {
            // The held sites as the queue stands at this pass. What waits
            // for a journal waits only while its site still holds it.
            self.hold_replays();
            let still_held = self
                .shared
                .manifests
                .pending_origin()
                .is_some_and(|origin| self.shared.held_replays.contains(origin));
            if !still_held {
                for detach in &mut self.detaches {
                    detach.parked = false;
                }
            }
            let journal = self.shared.manifests.pending_journal();
            let held = self.shared.held_replays.clone();
            let mut waiting: Vec<JsString> = Vec::new();
            let mut at = 0;
            let mut held_journal = false;
            let mut progressed = false;
            while let Some(detach) = self.detaches.get(at).cloned() {
                if waiting.contains(&detach.key)
                    || detach.parked
                    || self.manifest_op_before(&detach.key, detach.seq)
                    || (detach.settling && self.settle_due.is_some())
                    || (detach.unread && self.reread.is_some())
                {
                    held_journal |= detach.parked;
                    waiting.push(detach.key);
                    at += 1;
                    continue;
                }
                // A bounded share of the work per turn of the thread: once it is
                // done, what can go waits for the next turn, which the thread
                // takes at once, after its mailbox ([`Engine::next_due`]). A
                // detach SW-1's hold defers does no work, and counts for nothing.
                if steps == DETACH_STEPS {
                    self.detach_backlog = true;
                    break;
                }
                let mut changed = Vec::new();
                // While the Swarm grants or `swarm-feeds.json` can't be read,
                // read again first, nothing reaches them: the detach waits as
                // for an unread manifest store, tried again on the same
                // schedule. The event loop refuses a user's change while a
                // store is unread (design 0015); this is a store that became
                // unread after the change stood.
                let step = if self.stores_ready(io).is_ok() {
                    // Whether this detach found the journal held: its own
                    // refusal, not a change's, which the drive loop reads.
                    let refused = self.shared.replay_refused.replace(false);
                    let connects = self.shared.connects.clone();
                    let step = with_stores(
                        &mut self.shared,
                        io,
                        &mut changed,
                        &mut None,
                        Some((detach.since, &detach.key)),
                        |stores| detach_step(stores, &detach, &connects),
                    );
                    let held = self.shared.replay_refused.replace(refused);
                    self.close_later(io, at, &mut changed);
                    if held { DetachStep::HeldJournal } else { step }
                } else {
                    DetachStep::Unread
                };
                // A narrowing that took a grant (one an older decision gave
                // again) tells main, as a projection does; it stands in memory
                // whether written or not.
                for key in changed {
                    io.changed(key.as_str());
                }
                let detached = match step {
                    DetachStep::Held => {
                        // SW-1's hold defers its feed-store change: tried again
                        // at the hold's end.
                        waiting.push(detach.key);
                        at += 1;
                        continue;
                    }
                    DetachStep::HeldJournal => {
                        // Another site's narrowing holds the journal this
                        // detach would replay first (design 0015): no
                        // failure of the files, so no retry's time, and the
                        // detach isn't dropped. It keeps its place, a
                        // narrowing its take-back, and its site waits; it
                        // goes once that narrowing has moved.
                        steps += 1;
                        if let Some(entry) = self.detaches.get_mut(at) {
                            entry.unread = false;
                            entry.parked = true;
                        }
                        held_journal = true;
                        waiting.push(detach.key);
                        at += 1;
                        continue;
                    }
                    DetachStep::Unread => {
                        // The manifest store can't be read, or its journal
                        // replayed: the take-back stands, and the detach waits,
                        // tried again after 1 s, doubling to a minute (D17).
                        steps += 1;
                        if let Some(entry) = self.detaches.get_mut(at) {
                            entry.unread = true;
                        }
                        if self.reread.is_none() {
                            self.reread_tries = self.reread_tries.saturating_add(1);
                            let wait = settle_after(self.reread_tries);
                            crate::log::warn(
                                "the Swarm manifest store can't be read or its journal replayed: a user's narrowing is taken back, and its detach waits",
                                serde_json::json!({ "projection": detach.projection.key(), "retry_ms": wait }),
                            );
                            self.reread = Some(now.saturating_add(wait));
                        }
                        waiting.push(detach.key);
                        at += 1;
                        continue;
                    }
                    step @ (DetachStep::Unsettled | DetachStep::Unclosed) => {
                        // The take-back isn't on disk (or, unclosed, not in
                        // memory either): the record stays, and the detach
                        // waits for the thread's settlement, which brings it
                        // back once the files are written.
                        steps += 1;
                        self.reread_tries = 0;
                        crate::log::warn(
                            if matches!(step, DetachStep::Unclosed) {
                                "a user's Swarm narrowing could not be made again: its detach waits for it"
                            } else {
                                "a user's Swarm narrowing could not be written: its detach waits for it"
                            },
                            serde_json::json!({ "projection": detach.projection.key() }),
                        );
                        if let Some(entry) = self.detaches.get_mut(at) {
                            entry.settling = true;
                            entry.unread = false;
                        }
                        if self.settle_due.is_none() {
                            self.settle_due = Some((now.saturating_add(settle_after(1)), 1));
                        }
                        waiting.push(detach.key);
                        at += 1;
                        continue;
                    }
                    DetachStep::Ran(detached) => detached,
                };
                steps += 1;
                if detach.narrowed {
                    self.reread_tries = 0;
                }
                if detached == ops::Detached::Refused {
                    crate::log::warn(
                        "a user's Swarm grant change can't detach from its manifest record in this run: the change stands, the record is left",
                        serde_json::json!({ "projection": detach.projection.key() }),
                    );
                }
                if detached == ops::Detached::Failed {
                    // The manifest store can't be read or written: the record
                    // stays as it was, and grants nothing, the take-back on
                    // disk before it.
                    crate::log::warn(
                        "a user's Swarm grant change could not detach",
                        serde_json::json!({ "projection": detach.projection.key() }),
                    );
                }
                self.detaches.remove(at);
                self.note_owed();
                progressed = true;
            }
            moved |= progressed;
            let cleared = journal && !self.shared.manifests.pending_journal();
            self.hold_replays();
            let moved_on = progressed || cleared || self.shared.held_replays != held;
            if held_journal && moved_on {
                // What waited for the journal is tried again: in this
                // turn, where its share isn't done; else the next.
                for detach in &mut self.detaches {
                    detach.parked = false;
                }
                if !self.detach_backlog {
                    continue;
                }
            }
            break;
        }
        self.hold_replays();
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
/// `changed`, and a history row inserted in `inserted`. `detach`: a user's
/// change's detach, with the number of the loop's last connect when the
/// change stood (D17).
fn with_stores<R>(
    shared: &mut Shared,
    io: &mut impl Io,
    changed: &mut Vec<JsString>,
    inserted: &mut Option<i64>,
    detach: Option<(u64, &JsString)>,
    f: impl FnOnce(&mut ops::Stores<'_>) -> R,
) -> R {
    let now_ms = io.wall_ms();
    let mut grants = GrantsWorld {
        grants: &shared.grants,
        writer: shared.grants_writer.as_deref_mut(),
        changed,
        now_ms,
        connects: &shared.connects,
        detach: detach.map(|(since, _)| since),
        own: detach.map(|(_, key)| key.clone()),
        held: &shared.held_replays,
        refused: &shared.replay_refused,
        owed: &shared.owed,
        replay: None,
    };
    let mut files = OpIo {
        io,
        inserted,
        manifests_read: false,
        manifests_unread: false,
        status: shared.stores_unread.clone(),
    };
    let mut stores = ops::Stores {
        now_ms,
        keeper: &mut shared.keeper,
        manifests: &mut shared.manifests,
        grants: &mut grants,
        io: &mut files,
    };
    let made = f(&mut stores);
    // A save whose read of the file it copies the OS failed: the store,
    // unloaded, is unread, as after a failed load.
    if files.manifests_unread {
        shared.manifests.mark_read_failed();
    }
    shared.publish_journal();
    // A load tried, or that save: whether the OS failed the manifest
    // store's read, for the event loop's check before a user's change
    // ([`Shared::stores_unread`]).
    if files.manifests_read || files.manifests_unread {
        shared
            .stores_unread
            .set_manifests(shared.manifests.read_failed());
    }
    made
}

/// Where one try of a detach got to.
enum DetachStep {
    /// SW-1's hold would defer a feed-store change it makes: nothing made.
    Held,
    /// Its take-back is made in memory but isn't on disk: no transaction.
    Unsettled,
    /// A take-back it owes didn't change memory (its write refused for
    /// room): it stays queued, tried again on the settlement's schedule,
    /// as nothing on disk took it back either.
    Unclosed,
    /// The manifest store can't be read, or its pending journal replayed:
    /// the take-back is made, and no transaction runs.
    Unread,
    /// The pending journal it would replay first is held for another
    /// site's narrowing ([`Shared::held_replays`]): a narrowing's take-back
    /// is made, and no transaction runs. Set by the caller, from the
    /// refusal's bit.
    HeldJournal,
    /// Its transaction ran, or failed.
    Ran(ops::Detached),
}

/// One try of `detach` (D17). A narrowing is taken back first, even while
/// SW-1's hold keeps the transaction waiting, and only
/// once that is on disk does the transaction run that lets the record go,
/// so a crash between the two leaves the record on disk beside grants
/// already narrowed, and a crash after leaves nothing to take back. A
/// disconnect takes back everything but a connection the loop made after
/// the user's change, whatever the manifest store says. A pending journal
/// is replayed and committed before the take-back, so nothing it replays
/// lands after it; while it can't be, the take-back stands and the detach
/// waits, as a journal replayed later could give back what it took. After
/// the transaction the narrowing is made again, for a journal the
/// transaction replayed after all.
fn detach_step(
    stores: &mut ops::Stores<'_>,
    detach: &Detach,
    connects: &crate::grants::LoopConnects,
) -> DetachStep {
    if ops::detach_held(stores, &detach.key, detach.projection) {
        // SW-1's hold defers the transaction (its feed-store change, or a
        // journal it replays) to the hold's end; the narrowing doesn't
        // wait. It is taken back now, the feed grant through the hold as a
        // narrowing whose wait has run out is, so nothing a page does
        // meanwhile reads it; it is made again after the hold.
        close_owed(stores, &detach.key, &detach.owed());
        return DetachStep::Held;
    }
    if detach.owes() {
        let replayed = ops::recover(stores);
        close_owed(stores, &detach.key, &detach.owed());
        if !replayed {
            return DetachStep::Unread;
        }
        if !ops::settle(stores) {
            return DetachStep::Unsettled;
        }
        if !closed(stores, detach, connects) {
            return DetachStep::Unclosed;
        }
    }
    let detached = ops::detach(stores, &detach.key, detach.projection);
    if detached == ops::Detached::Held {
        return DetachStep::Held;
    }
    close_owed(stores, &detach.key, &detach.owed());
    if !closed(stores, detach, connects) {
        return DetachStep::Unclosed;
    }
    DetachStep::Ran(detached)
}

/// Whether every take-back `detach` owes stands in memory: what it takes
/// is off, or a user's change after it gave it again (a connection the
/// loop made since, a grant or rule a user gave since). One whose write was
/// refused for room didn't change memory, and is told apart from one whose
/// file awaits settlement: its detach isn't done.
fn closed(
    stores: &mut ops::Stores<'_>,
    detach: &Detach,
    connects: &crate::grants::LoopConnects,
) -> bool {
    let site = detach.key.as_str();
    detach.owed().into_iter().all(|projection| {
        let given = match projection {
            Projection::Connection => connects.after(site, detach.since),
            _ => connects.wrote_after(site, projection.key(), detach.since),
        };
        given || !ops::still_grants(stores, &detach.key, projection)
    })
}

/// A detach's take-backs (`owed`), each made again where it still grants
/// ([`ops::close`]): a grant whose rule is owed too takes the rule with it,
/// in one write; a grant owed alone goes alone ([`ops::close_alone`]), its
/// rule as the user left it; a rule owed alone goes by itself, whether or
/// not the grant is there.
fn close_owed(stores: &mut ops::Stores<'_>, key: &JsString, owed: &[Projection]) {
    for projection in owed {
        if rule_of(*projection).is_some_and(|rule| !owed.contains(&rule)) {
            ops::close_alone(stores, key, *projection);
        } else {
            ops::close(stores, key, *projection);
        }
    }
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
    /// The loop's numbered connects (D17): a disconnect here forgets the
    /// site's number with its entry.
    connects: &'a crate::grants::LoopConnects,
    /// In a user's change's detach (D17): the number of the loop's last
    /// connect when the change stood.
    detach: Option<u64>,
    /// In a user's change's detach: its site, whose own journal it may
    /// replay though it is held ([`Shared::held_replays`]).
    own: Option<JsString>,
    /// The sites whose journal is held for their narrowing's replay.
    held: &'a [JsString],
    /// Set where a change found such a journal ([`Shared::replay_refused`]).
    refused: &'a std::cell::Cell<bool>,
    /// What queued narrowings take back, per site ([`Shared::owed`]):
    /// nothing written here gives it.
    owed: &'a [(JsString, Projection)],
    /// A journal's replay under way: its origin, and its position where
    /// this run saved it ([`ops::Grants::replaying`]).
    replay: Option<(JsString, Option<u64>)>,
}

impl GrantsWorld<'_> {
    fn store(&self) -> MutexGuard<'_, SwarmStore> {
        self.grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What a write is read against: a replayed journal's own position
    /// (where this run saved it; a journal this run didn't save, read from
    /// the file, predates every change of the run: zero), never the change
    /// that happens to replay it; else the detach's own change.
    fn since(&self) -> Option<u64> {
        match &self.replay {
            Some((_, position)) => Some(position.unwrap_or(0)),
            None => self.detach,
        }
    }
}

impl ops::Grants for GrantsWorld<'_> {
    fn connected(&self, key: &JsString) -> bool {
        self.store().entry(key.as_str()).is_some()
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
    /// batch claims kept either way).
    fn apply(&mut self, key: &JsString, effect: Projected) -> Result<(), JsString> {
        self.make(key, Made::Projected(effect))
    }

    /// The grant taken away alone, written as [`ops::Grants::apply`]'s.
    fn revoke_alone(&mut self, key: &JsString, capability: Capability) -> Result<(), JsString> {
        self.make(key, Made::GrantAlone(capability))
    }

    /// The journal published as standing under the store's lock, before it
    /// can be on disk ([`crate::grants::LoopConnects::journal_stands`]),
    /// and its position: a detach's own transaction's is its change's own
    /// number, as its first application reads against, so a retry reads
    /// the same; any other's the loop's last number put in place.
    fn opening(&mut self, origin: &JsString) -> Option<u64> {
        let _held = self.store();
        self.connects.open_journal(origin.as_str());
        Some(self.detach.unwrap_or_else(|| self.connects.latest()))
    }

    /// Whether the user's changes supersede `operation` of `origin`'s
    /// journal as [`GrantsWorld::make`] would leave it: an enable of what a
    /// change after the position took (or a queued narrowing owes), or of
    /// anything on a site connected after it; an off of what a change
    /// after it gave; a disconnect of a site connected after it. Read under
    /// the store's lock. The feed store's own are the keeper's.
    fn superseded(&self, origin: &JsString, operation: Operation) -> bool {
        let site = origin.as_str();
        let since = self.since();
        let _held = self.store();
        let connects = self.connects;
        let after = since.is_some_and(|since| connects.after(site, since));
        let newer = |projection: Projection| {
            since.is_some_and(|since| connects.wrote_after(site, projection.key(), since))
        };
        let owes = |projection: Projection| {
            since.is_some_and(|since| {
                connects.took_after(site, projection.key(), since)
                    || connects.took_after(site, Projection::Connection.key(), since)
            }) || self.owed.iter().any(|(owing, owed)| {
                owing.as_str() == site && (*owed == projection || *owed == Projection::Connection)
            })
        };
        match (operation.projection, operation.enabled) {
            (Projection::FeedGrant | Projection::Identity, _) => false,
            (Projection::Connection, false) => after,
            (projection, true) => after || owes(projection),
            (projection, false) => newer(projection),
        }
    }

    /// The journal standing on disk, published under the store's lock.
    fn standing(&mut self, origin: Option<&JsString>) {
        let _held = self.store();
        self.connects.set_journal(origin.map(JsString::as_str));
    }

    fn replaying(&mut self, replay: Option<(JsString, Option<u64>)>) {
        self.replay = replay;
    }

    /// A copy of the grants as they stand, for a transaction's preflight.
    fn dry_run(&self) -> Option<Box<dyn ops::Grants>> {
        Some(Box::new(GrantsCopy {
            store: self.store().clone(),
            now_ms: self.now_ms,
        }))
    }

    /// The grants are the core's once they have moved: there is a writer.
    fn ready(&self) -> bool {
        self.writer.is_some()
    }

    /// Held where a user's narrowing of `origin` waits to replay its
    /// journal itself, unless this is that narrowing's own detach; noted,
    /// so the narrowing goes at once.
    fn replay_held(&self, origin: &JsString) -> bool {
        if self.own.as_ref() == Some(origin) || !self.held.contains(origin) {
            return false;
        }
        self.refused.set(true);
        true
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

/// A copy of the Swarm grants for a manifest transaction's preflight
/// ([`ops::Grants::dry_run`]): each change is made on the copy alone, and
/// refused ([`ops::GRANTS_FULL`]) where the permission file's bound would
/// refuse its write, as the thread's writer would.
struct GrantsCopy {
    store: SwarmStore,
    now_ms: u64,
}

impl GrantsCopy {
    /// `change` made on a copy of the copy, kept where its file would fit
    /// as the writer would write it (a narrowing compact past the bound).
    fn make(
        &mut self,
        change: impl FnOnce(&mut SwarmStore) -> GrantEffect,
    ) -> Result<(), JsString> {
        use crate::grants::StoreFile;
        let mut next = self.store.clone();
        let effect = change(&mut next);
        if next
            .file_text_after(&self.store, effect == GrantEffect::Narrowing)
            .is_err()
        {
            return Err(JsString::from(ops::GRANTS_FULL));
        }
        self.store = next;
        Ok(())
    }
}

impl ops::Grants for GrantsCopy {
    fn connected(&self, key: &JsString) -> bool {
        self.store.entry(key.as_str()).is_some()
    }

    fn messaging(&self, key: &JsString) -> bool {
        self.store.has_messaging(key.as_str())
    }

    fn storage(&self, key: &JsString) -> bool {
        self.store.has_storage(key.as_str())
    }

    fn auto_approve(&self, key: &JsString, capability: Capability) -> bool {
        self.store.flag(key.as_str(), flag_of(capability))
    }

    fn apply(&mut self, key: &JsString, effect: Projected) -> Result<(), JsString> {
        let site = key.as_str();
        let now = self.now_ms;
        self.make(|store| match effect {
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
            Projected::FeedGrant(_) | Projected::CreateIdentity => GrantEffect::Unchanged,
        })
    }

    fn revoke_alone(&mut self, key: &JsString, capability: Capability) -> Result<(), JsString> {
        let site = key.as_str();
        self.make(|store| match capability {
            Capability::Messaging => store.revoke_messaging_alone(site).effect,
            Capability::Storage => store.revoke_storage_alone(site).effect,
            _ => GrantEffect::Unchanged,
        })
    }
}

/// What a write of the Swarm grants for a manifest makes: a projection's
/// effect, or a grant taken back alone ([`ops::Grants::revoke_alone`]).
#[derive(Clone, Copy)]
enum Made {
    Projected(Projected),
    GrantAlone(Capability),
}

impl GrantsWorld<'_> {
    /// `made`, written as main's own change through the thread's writer,
    /// under D17's rule for a site the loop connected since.
    fn make(&mut self, key: &JsString, made: Made) -> Result<(), JsString> {
        let detach = self.since();
        let Some(writer) = self.writer.as_deref_mut() else {
            // The door lets no manifest op in before the grants move.
            return Err(JsString::from("Internal error"));
        };
        let site = key.as_str();
        let now = self.now_ms;
        let (connects, owed) = (self.connects, self.owed);
        // A write made for a user's change (a detach's take-back) or for an
        // older journal leaves what a user's change numbered after it gave,
        // and gives nothing a user's change after it took, read under the
        // store's lock as the loop sets them, though their reports haven't
        // come (D17, [`crate::grants::LoopConnects`]).
        let newer = |projection: Projection| {
            detach.is_some_and(|since| connects.wrote_after(site, projection.key(), since))
        };
        let taken = |projection: Projection| {
            detach.is_some_and(|since| {
                connects.took_after(site, projection.key(), since)
                    || connects.took_after(site, Projection::Connection.key(), since)
            })
        };
        // Nothing gives what a queued narrowing of the site still takes
        // back (a replay's enable, an older op's): there is then no
        // take-back left to make, nor one to fail for room.
        let owes = |projection: Projection| {
            taken(projection)
                || owed.iter().any(|(owing, owed)| {
                    owing.as_str() == site
                        && (*owed == projection || *owed == Projection::Connection)
                })
        };
        let unchanged = GrantEffect::Unchanged;
        let project = |store: &mut SwarmStore| -> GrantEffect {
            let effect = match made {
                Made::Projected(effect) => effect,
                Made::GrantAlone(Capability::Messaging) => {
                    if newer(Projection::MessagingGrant) {
                        return unchanged;
                    }
                    return store.revoke_messaging_alone(site).effect;
                }
                Made::GrantAlone(Capability::Storage) => {
                    if newer(Projection::StorageGrant) {
                        return unchanged;
                    }
                    return store.revoke_storage_alone(site).effect;
                }
                Made::GrantAlone(_) => return unchanged,
            };
            match effect {
                Projected::Connect if store.entry(site).is_some() => GrantEffect::Unchanged,
                Projected::Connect if owes(Projection::Connection) => unchanged,
                Projected::Connect => store.connect(site, now).effect,
                Projected::Flag {
                    capability,
                    enabled: true,
                } if owes(Projection::AutoApprove(capability)) => unchanged,
                Projected::Flag {
                    capability,
                    enabled: false,
                } if newer(Projection::AutoApprove(capability)) => unchanged,
                Projected::Messaging(true) if owes(Projection::MessagingGrant) => unchanged,
                Projected::Storage(true) if owes(Projection::StorageGrant) => unchanged,
                // The grant taken back, unless the user gave it since; its
                // rule with it, unless the user gave that since.
                Projected::Messaging(false) if newer(Projection::MessagingGrant) => unchanged,
                Projected::Messaging(false)
                    if newer(Projection::AutoApprove(Capability::Messaging)) =>
                {
                    store.revoke_messaging_alone(site).effect
                }
                Projected::Storage(false) if newer(Projection::StorageGrant) => unchanged,
                Projected::Storage(false)
                    if newer(Projection::AutoApprove(Capability::Storage)) =>
                {
                    store.revoke_storage_alone(site).effect
                }
                // The site's number goes with its entry.
                Projected::Disconnect => {
                    let applied = store.revoke(site);
                    if applied.value {
                        connects.forget(site);
                    }
                    applied.effect
                }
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
            }
        };
        let mut change = |store: &mut SwarmStore| -> Applied<()> {
            // D17: the reference's detach runs inside the user's change, so
            // a site the loop connected after it (a page's connect that
            // came next) keeps that connection, and nothing is widened on
            // it. Read under the store's lock, as the loop sets it. Any
            // other narrowing still goes: the loop's connect turns nothing
            // on but the connection, so in the reference's order (the
            // change, then the connect) what a manifest op that came
            // before the change projected since is gone (#689).
            if detach.is_some_and(|since| connects.after(site, since)) {
                if matches!(made, Made::Projected(Projected::Disconnect)) {
                    return Applied {
                        value: (),
                        effect: GrantEffect::Unchanged,
                    };
                }
                // Only a narrowing, as the store itself classes the change.
                let mut next = store.clone();
                let made = project(&mut next);
                if made != GrantEffect::Narrowing {
                    return Applied {
                        value: (),
                        effect: GrantEffect::Unchanged,
                    };
                }
                *store = next;
                return Applied {
                    value: (),
                    effect: made,
                };
            }
            Applied {
                value: (),
                effect: project(store),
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
    /// A load of the manifest store read its file.
    manifests_read: bool,
    /// A save of the manifest store failed as the OS failed the read of the
    /// file it copies first ([`SaveFailed::CopyUnread`]).
    manifests_unread: bool,
    /// The event loop's view of the Swarm stores, set the moment the OS
    /// fails a read of the manifest store's (the file, the backup it needs,
    /// or the file a save copies), before the op does any more work: a
    /// user's change the loop takes meanwhile is refused. The final
    /// classification, after the op, clears it again where a later read
    /// in the same op succeeded.
    status: crate::grants::StoresUnread,
}

impl<I: Io> ops::Io for OpIo<'_, I> {
    fn write_feeds(&mut self, text: &str) -> Result<(), JsString> {
        self.io.write_feeds(text)
    }

    fn read_manifests(&mut self) -> fc_swarm_provider::stores::manifests::FileRead {
        self.manifests_read = true;
        let read = self.io.read_manifests();
        if read == fc_swarm_provider::stores::manifests::FileRead::Failed {
            self.status.set_manifests(true);
        }
        read
    }

    fn read_manifests_backup(&mut self) -> fc_swarm_provider::stores::manifests::FileRead {
        let read = self.io.read_manifests_backup();
        if read == fc_swarm_provider::stores::manifests::FileRead::Failed {
            self.status.set_manifests(true);
        }
        read
    }

    fn save_manifests(&mut self, save: &Save) -> Result<(), JsString> {
        match self.io.save_manifests(save) {
            Ok(()) => Ok(()),
            Err(SaveFailed::CopyUnread) => {
                self.manifests_unread = true;
                self.status.set_manifests(true);
                Err(JsString::from(super::super::stores::MANIFESTS_COPY_UNREAD))
            }
            Err(SaveFailed::Write(text)) => Err(text),
        }
    }

    fn manifests_unread(&mut self) -> bool {
        self.manifests_unread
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

/// A user's change refused as it would be made ([`ops::Outcome::Refused`]):
/// `storage` naming the manifest store, or `not_moved` for grants that
/// aren't the core's yet.
fn refusal(unready: ops::Unready) -> Answer {
    match unready {
        ops::Unready::Unread => super::manifests_unread(),
        ops::Unready::Grants => grants_not_moved(),
    }
}
