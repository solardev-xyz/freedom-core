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
//! - **SW-1's hold:** a change the keeper defers (an identity change) is
//!   answered to the op when the hold ends ([`Asker::Op`]). No manifest
//!   transaction waits for one: no hold defers a revoke of the feed grant.
//! - **D13**, for these requests with no total deadline: a wait for a
//!   place, its base or a fetch's charge ends `busy` after 60 s.
//! - **Cancel:** main's cancel ends the op `cancelled`; a fetch out is
//!   cancelled at main and keeps its charge until main's answer; a change
//!   already handed to the keeper is still made, its answer dropped.
//! - **An unsettled site** (D17): while a change of a site's feed identity
//!   waits for a hold, or its manifest journal waits to be replayed, the
//!   site takes no change of a user's that widens (the loop's, a manifest
//!   decision's and `swarm.identities`'): it is refused, to try again,
//!   rather than queued, so none is reordered. A narrowing is never
//!   refused. The thread replays a waiting journal before such a change of
//!   its own, and 1 s after it is left, doubling to a minute while it
//!   fails ([`Engine::replay_journal`]), once it writes the Swarm grants.
//! - **A decision's enables** (D17): a manifest op that may turn grants on
//!   is numbered in the ledger as it comes ([`OpSlot::admitted`]), and each
//!   enable it makes, or its journal's replay makes, is checked under the
//!   grants' lock, in the step that writes it, against the user's
//!   narrowings of that projection numbered since: one that came later
//!   wins ([`crate::grants::SiteLedger::admits`]).
//! - **A user's Swarm grant change** (D17), which the event loop writes
//!   and then tells the thread ([`Engine::grant_changed`]), detaches the
//!   projection from the site's manifest record as the reference's
//!   `detachManagedLater` does (`ops::detach`): nothing is answered, and
//!   only a disconnect that narrowed a grant sends `approval.changed`.
//!   It keeps its place among the site's `swarm.manifest` ops, as the
//!   reference's per-site lock and its store's one queue of changes order
//!   them: it waits for the site's ops that came before it (a check whose
//!   fetch is out may still decide on the site's record), and the site's
//!   ops that come after it wait for it ([`OpPhase::Blocked`]). Its grant writes leave alone the site's
//!   connection the loop made after the change (a page's connect that came
//!   next), as the reference's detach, run inside the change, comes before
//!   it ([`crate::grants::LoopConnects`]).

use super::*;
use crate::swarm::stores::SaveFailed;
use fc_swarm_provider::ops::{Caller, Fetch, Op, Refused, Step, Waiting};

/// How long a store op waits at most for SW-1's hold (design 0015, "SW-1
/// in the core"): well inside main's 15 s hang watchdog for the immediate
/// `swarm.identities` and `swarm.manifest`.
pub const HOLD_WAIT_MS: Ms = 10_000;
use crate::grants::{Admit, Narrowing, Unsettled};
use fc_swarm_provider::ops::GrantRefusal;
use fc_swarm_provider::stores::manifests::{Effect as Projected, Projection, Skip};

/// `shell.swarm_manifest`'s body at most: the manifest's 8 KiB and a byte,
/// so the check sees one past its bound (`permission-manifests.js:20`).
pub const MANIFEST_MOST: usize = 8 * 1024 + 1;

/// `b64(MANIFEST_MOST)`.
const MANIFEST_B64: usize = MANIFEST_MOST.div_ceil(3) * 4;

/// A manifest fetch's room in the swarm thread's memory: its reply as it is
/// reassembled (`b64(m) + 16 KiB`), the base64 text and the decoded bytes.
pub const MANIFEST_CHARGE: usize = MANIFEST_MOST + 2 * MANIFEST_B64 + ENVELOPE;

/// What the engine hands an op back: its change, which SW-1's hold
/// deferred, made or refused.
pub(super) type OpInput = Result<ChangeAnswer, ChangeError>;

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
    /// When it began to wait for SW-1's hold ([`Waiting::Change`]).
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
    /// A decision's number in the ledger as it came (D17): every enable it
    /// makes is checked against the user's narrowings numbered after it.
    admitted: Option<u64>,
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
    /// The number of the event loop's last Swarm connect when the change
    /// stood: the site's connection the loop made after it is left alone.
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
}

#[cfg(test)]
impl Detach {
    /// Its site.
    pub(super) fn site(&self) -> &JsString {
        &self.key
    }

    /// The projection it detaches.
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
    /// main sent them ([module docs](self)), numbered in the ledger now
    /// (the tests'; the thread's are numbered as the event loop accepts
    /// them, [`Engine::op_signed`]).
    #[cfg(test)]
    pub fn op(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        method: &'static str,
        params: Option<&str>,
        caller: Caller,
    ) -> Result<(), Fault> {
        let admitted = super::super::thread::admission(&self.shared.ledger, method);
        self.op_numbered(io, now, id, method, params, caller, admitted)
    }

    /// [`Engine::op`], a manifest request numbered in the ledger as the
    /// event loop accepted it (`admitted`, D17), with no signer.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn op_numbered(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        method: &'static str,
        params: Option<&str>,
        caller: Caller,
        admitted: Option<u64>,
    ) -> Result<(), Fault> {
        self.op_signed(io, now, id, method, params, caller, admitted, None)
    }

    /// Store op request `id`, a manifest request numbered in the ledger as
    /// the event loop accepted it (`admitted`, D17): it keeps the number
    /// until it has run, and one refused before it runs gives it back. A
    /// manifest decision carries the signer the event loop read for it
    /// (design 0015, "The rule's signer"): the feed or signing rule it turns on
    /// covers that signer. Without one, the rule it turns on covers nothing
    /// (one already on keeps its own).
    #[allow(clippy::too_many_arguments)]
    pub fn op_signed(
        &mut self,
        io: &mut impl Io,
        now: Ms,
        id: u64,
        method: &'static str,
        params: Option<&str>,
        caller: Caller,
        admitted: Option<u64>,
        signer: Option<fc_swarm_provider::ops::manifest::DecideSigner>,
    ) -> Result<(), Fault> {
        // Given back wherever the request ends before it runs.
        let ledger = self.shared.ledger.clone();
        let give_back = || {
            if let Some(admitted) = admitted {
                ledger.release(admitted);
            }
        };
        self.deadlines(io, now)?;
        if method == ops::MANIFEST && !self.grants_moved {
            give_back();
            io.answer(id, grants_not_moved());
            return Ok(());
        }
        // The stores read, the Swarm grants among them: a manifest op plans
        // or replays a transaction against those, and any op's detach can
        // replay one ([`Engine::stores_ready`]).
        if let Err(answer) = self.stores_ready(io) {
            give_back();
            io.answer(id, answer);
            return Ok(());
        }
        let call = match params.and_then(|text| fc_json::parse(text).ok()) {
            Some(value) => ops::Call::parse(method, &value, caller),
            None => Err(Refused::Invalid("params must be a JSON object".to_owned())),
        };
        // A user's feed change the manifest store detaches from the site's
        // record: while the store's read fails (read again first), it is
        // refused (design 0015), nothing made and no detach owed.
        if call.as_ref().is_ok_and(ops::Call::detaches)
            && let Err(answer) = self.detach_ready(io)
        {
            give_back();
            io.answer(id, answer);
            return Ok(());
        }
        // A user's change through the manifest store (a Disconnect, Ask each
        // time, a live decide) reads the store first: while that read fails,
        // read again first, it is refused before it could wait behind
        // anything, nothing made. A read, a release and a decide whose
        // consent is gone keep their own answers.
        let wall = io.wall_ms();
        if call
            .as_ref()
            .is_ok_and(|call| call.changes_manifests(&mut self.shared.manifests, wall))
            && !self.manifests_readable(io)
        {
            give_back();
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
                give_back();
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
                give_back();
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
            give_back();
            io.answer(id, protocol_busy());
            return Ok(());
        }
        self.next_ticket += 1;
        let ticket = Ticket(self.next_ticket);
        let mut op = Op::new(call, ticket);
        if let Some(signer) = signer {
            op.sign_with(signer);
        }
        // A manifest op keeps its number while it runs: a decision's
        // enables, and any op's disconnect of a connection the loop made
        // after it came, are checked against it.
        let admitted = if op.decides() || admitted.is_some() {
            Some(admitted.unwrap_or_else(|| self.shared.ledger.admit()))
        } else {
            None
        };
        self.ops.insert(
            id,
            OpSlot {
                op,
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
                admitted,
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
        // A decide whose consent is gone answers so at once, waiting for
        // nothing and reading no file.
        let wall = io.wall_ms();
        let Engine { ops, shared, .. } = &mut *self;
        if ops
            .get(&id)
            .is_some_and(|op| op.op.consent_gone(&mut shared.manifests, wall))
        {
            return self.op_run(io, now, id);
        }
        let blocked = self.ops.get(&id).is_some_and(|op| {
            self.detach_before(op.op.manifest_key(), op.op.ticket().0) || self.check_before(id)
        });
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
            admitted,
            ..
        } = op;
        let admitted = admitted.unwrap_or_else(|| shared.ledger.seq());
        let step = with_stores(shared, io, changed, inserted, admitted, None, |stores| {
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
            admitted,
            ..
        } = op;
        let admitted = admitted.unwrap_or_else(|| shared.ledger.seq());
        let step = with_stores(shared, io, changed, inserted, admitted, None, |stores| {
            op.changed(input, stores)
        });
        self.op_step(io, now, id, step);
        Ok(())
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
                if waiting == Waiting::Change {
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
            admitted,
            ..
        } = op;
        let admitted = admitted.unwrap_or_else(|| shared.ledger.seq());
        let step = with_stores(shared, io, changed, inserted, admitted, None, |stores| {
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
        let blocked = self.ops.values().any(|op| op.phase == OpPhase::Blocked);
        let Some(op) = self.ops.get_mut(&id) else {
            return;
        };
        if op.answered {
            return;
        }
        op.answered = true;
        op.phase = OpPhase::Ended;
        // A detach may have waited for it (D17), or a decision (a check's).
        self.detach_due |= !self.detaches.is_empty() || blocked;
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
        if let Some(admitted) = op.admitted {
            self.shared.ledger.release(admitted);
        }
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
                let held = op.waiting == Some(Waiting::Change) && op.phase == OpPhase::Running;
                (*id, op.phase, held)
            })
            .collect();
        for (id, phase, held) in &due {
            if *phase == OpPhase::Blocked {
                self.op_blocked_out(io, now, *id)?;
            } else if *held {
                self.op_held_out(io, *id);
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
    /// runs now. Nothing that came before it can give that access back: the
    /// detach only narrows, the site's earlier immediate ops have had their
    /// own bound, and an earlier check only removes (it may write back the
    /// record it read, which then grants nothing). Anything else ends
    /// `busy`, having made nothing.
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
        self.op_run(io, now, id)
    }

    /// Op `id`'s wait for SW-1's hold has run out ([`HOLD_WAIT_MS`]):
    /// `swarm.identities` is an immediate method, which main's hang
    /// watchdog gives 15 s before it kills the core. Its deferred change
    /// (an identity change: no hold defers a revoke) is taken back, so
    /// nothing of it is made, and it ends `busy`; one already made at
    /// another op's bound in this same turn has its answer on its way.
    fn op_held_out(&mut self, io: &mut impl Io, id: u64) {
        let Some(op) = self.ops.get(&id) else {
            return;
        };
        let ticket = op.op.ticket();
        if self.shared.keeper.take_deferred(ticket).is_some() {
            self.tickets.remove(&ticket);
            self.op_cancel(io, id, protocol_busy());
        }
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
    /// D17: the event loop wrote a user's change of site `key`'s Swarm
    /// grant (a revoke, a rule, the messaging grant), and the manifest
    /// store detaches `projection` from the site's record once the site's
    /// `swarm.manifest` ops that came before it have answered ([module
    /// docs](self)). Its grant writes leave alone a site the loop connected
    /// after `since`, the ledger's number when the change stood, as the
    /// reference's detach, run inside the user's change, comes before that
    /// connect. Nothing is answered. Before the stores move, main holds the
    /// manifest store.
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
            // A revoked connection only takes access away: its detach takes
            // back what a manifest made again since (its transaction leaves
            // the connection to the user's own revoke).
            let narrowed = narrowed || projection == Projection::Connection;
            // One pending detach per site and projection: a later change of
            // the same projection is folded into it, the latest change's
            // number and direction kept, so repeated changes while it waits
            // can't grow the queue.
            if let Some(pending) = self
                .detaches
                .iter_mut()
                .find(|d| d.key == key && d.projection == projection)
            {
                pending.since = since;
                pending.narrowed = narrowed;
                pending.settling = false;
                pending.unread = false;
            } else {
                self.next_ticket += 1;
                self.detaches.push_back(Detach {
                    seq: self.next_ticket,
                    key,
                    projection,
                    since,
                    narrowed,
                    settling: false,
                    unread: false,
                });
            }
            self.detach_due = true;
        }
        self.drive(io, now)
    }

    /// Whether a `swarm.manifest` op of site `key` that came before `seq`
    /// hasn't answered.
    fn manifest_op_before(&self, key: &JsString, seq: u64) -> bool {
        self.ops
            .values()
            .any(|op| !op.answered && op.op.ticket().0 < seq && op.op.manifest_key() == Some(key))
    }

    /// Whether op `id` is a decision on a consent and a check of its site
    /// that came before it hasn't answered: the decision waits for it, as
    /// the reference's origin lock puts the check first, so a consent that
    /// check makes stale is refused rather than allowed and undone by the
    /// check's reply (Codex's ninth review of #704). Within the decision's
    /// own wait bound.
    fn check_before(&self, id: u64) -> bool {
        let Some(op) = self.ops.get(&id).filter(|op| op.op.is_decide()) else {
            return false;
        };
        let (key, ticket) = (op.op.manifest_key(), op.op.ticket().0);
        self.ops.iter().any(|(other, slot)| {
            *other != id
                && !slot.answered
                && slot.op.checks()
                && slot.op.ticket().0 < ticket
                && slot.op.manifest_key() == key
        })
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
        let mut waiting: Vec<JsString> = Vec::new();
        let mut at = 0;
        let mut steps = 0;
        self.detach_backlog = false;
        while let Some(detach) = self.detaches.get(at).cloned() {
            if waiting.contains(&detach.key)
                || self.manifest_op_before(&detach.key, detach.seq)
                || (detach.settling && self.settle_due.is_some())
                || (detach.unread && self.reread.is_some())
            {
                waiting.push(detach.key);
                at += 1;
                continue;
            }
            // A bounded share of the work per turn of the thread: once it is
            // done, what can go waits for the next turn, which the thread
            // takes at once, after its mailbox ([`Engine::next_due`]).
            if steps == DETACH_STEPS {
                self.detach_backlog = true;
                break;
            }
            let mut changed = Vec::new();
            let now_seq = self.shared.ledger.seq();
            let step = with_stores(
                &mut self.shared,
                io,
                &mut changed,
                &mut None,
                now_seq,
                Some((&detach.key, detach.since)),
                |stores| detach_step(stores, &detach),
            );
            // A narrowing that took a grant (one an older decision gave
            // again) tells main, as a projection does; it stands in memory
            // whether written or not.
            for key in changed {
                io.changed(key.as_str());
            }
            let detached = match step {
                DetachStep::Unread | DetachStep::Waits => {
                    // The manifest store can't be read, or its journal
                    // replayed: a narrowing's take-back stands, and the
                    // detach waits (a widening's too, which takes nothing
                    // back), tried again after 1 s, doubling to a minute,
                    // the site's later ops behind it (D17).
                    steps += 1;
                    if let Some(entry) = self.detaches.get_mut(at) {
                        entry.unread = true;
                    }
                    if self.reread.is_none() {
                        self.reread_tries = self.reread_tries.saturating_add(1);
                        let wait = settle_after(self.reread_tries);
                        crate::log::warn(
                            "the Swarm manifest store can't be read or its journal replayed: a user's change's detach waits (a narrowing taken back meanwhile)",
                            serde_json::json!({ "projection": detach.projection.key(), "narrowed": detach.narrowed, "retry_ms": wait }),
                        );
                        self.reread = Some(now.saturating_add(wait));
                    }
                    waiting.push(detach.key);
                    at += 1;
                    continue;
                }
                DetachStep::Unsettled => {
                    // The take-back isn't on disk: the record stays, and the
                    // detach waits for the thread's settlement, which brings
                    // it back once the files are written.
                    steps += 1;
                    self.reread_tries = 0;
                    crate::log::warn(
                        "a user's Swarm narrowing could not be written: its detach waits for it",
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
            self.reread_tries = 0;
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
            if self.detach_before(key.as_ref(), ticket) || self.check_before(id) {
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
            .filter(|_| self.waiting == Some(Waiting::Change))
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
/// `changed`, and a history row inserted in `inserted`. `admitted`: the
/// ledger's number the running decision came at (D17). `detach`: a user's
/// change's detach, its site and the ledger's number when the change stood
/// (D17). The feed access the owed revokes withhold, and the sites whose
/// identity change waits, are made current before and after, under the
/// grants' lock.
fn with_stores<R>(
    shared: &mut Shared,
    io: &mut impl Io,
    changed: &mut Vec<JsString>,
    inserted: &mut Option<i64>,
    admitted: u64,
    detach: Option<(&JsString, u64)>,
    f: impl FnOnce(&mut ops::Stores<'_>) -> R,
) -> R {
    shared.reload_feeds(io);
    shared.reload_grants(io);
    shared.sync();
    let now_ms = io.wall_ms();
    let mut grants = GrantsWorld {
        grants: &shared.grants,
        writer: shared.grants_writer.as_deref_mut(),
        changed,
        now_ms,
        connects: &shared.connects,
        ledger: &shared.ledger,
        owed: &shared.owed,
        detach,
        admitted,
        decided: Some(admitted),
        #[cfg(test)]
        before_publish: &mut shared.before_publish,
        #[cfg(test)]
        before_owes: std::cell::Cell::new(shared.before_owes.take()),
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
    #[cfg(test)]
    {
        shared.before_owes = grants.before_owes.take();
    }
    // A save whose read of the file it copies the OS failed: the store,
    // unloaded, is unread, as after a failed load.
    if files.manifests_unread {
        shared.manifests.mark_read_failed();
    }
    // A load tried, or that save: whether the OS failed the manifest
    // store's read, for the event loop's check before a user's change
    // ([`Shared::stores_unread`]).
    if files.manifests_read || files.manifests_unread {
        shared
            .stores_unread
            .set_manifests(shared.manifests.read_failed());
    }
    shared.sync();
    made
}

/// Where one try of a detach got to.
enum DetachStep {
    /// Its take-back is made in memory but isn't on disk: no transaction.
    Unsettled,
    /// The manifest store can't be read, or its pending journal replayed:
    /// the take-back is made, and no transaction runs.
    Unread,
    /// A widening's detach, which takes nothing back, stopped before it
    /// starts by the same: it waits, tried again as [`DetachStep::Unread`]
    /// is (Codex's seventh review of #704: dropped, the record kept owning
    /// a rule the user turned on).
    Waits,
    /// Its transaction ran, or failed.
    Ran(ops::Detached),
}

/// One try of `detach` (D17). A narrowing is taken back first, and only
/// once that is on disk does the transaction run that lets the record go,
/// so a crash between the two leaves the record on disk beside grants
/// already narrowed, and a crash after leaves nothing to take back. A
/// disconnect takes back everything but the site's connection the loop
/// made after the user's change, whatever the manifest store says. A
/// pending journal is replayed and committed before the take-back, so
/// nothing it replays lands after it; while it can't be, the take-back
/// stands and the detach waits, as a journal replayed later could give back
/// what it took. After the transaction the narrowing is made again, for a
/// journal the transaction replayed after all.
fn detach_step(stores: &mut ops::Stores<'_>, detach: &Detach) -> DetachStep {
    if detach.narrowed {
        let replayed = ops::recover(stores);
        ops::close(stores, &detach.key, detach.projection);
        if !replayed {
            return DetachStep::Unread;
        }
        if !ops::settle(stores) {
            return DetachStep::Unsettled;
        }
    } else if !ops::recover(stores) {
        return DetachStep::Waits;
    }
    let detached = ops::detach(stores, &detach.key, detach.projection);
    if detach.narrowed {
        ops::close(stores, &detach.key, detach.projection);
    }
    DetachStep::Ran(detached)
}

/// The waiting manifest journal replayed ([`Engine::replay_journal`],
/// D17).
pub(super) fn replay_with(shared: &mut Shared, io: &mut impl Io, changed: &mut Vec<JsString>) {
    let now = shared.ledger.seq();
    with_stores(shared, io, changed, &mut None, now, None, |stores| {
        ops::recover(stores);
    });
}

/// The files a failed write left behind memory, written as memory holds
/// them ([`ops::settle`]): whether both are now.
pub(super) fn settle_with(
    shared: &mut Shared,
    io: &mut impl Io,
    changed: &mut Vec<JsString>,
) -> bool {
    let now = shared.ledger.seq();
    with_stores(shared, io, changed, &mut None, now, None, ops::settle)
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
    /// The ledger of the user's changes (D17).
    ledger: &'a crate::grants::SiteLedger,
    /// The owed revokes of the user's disconnects (D17).
    owed: &'a crate::grants::OwedRevokes,
    /// In a user's change's detach (D17): its site, and the ledger's
    /// number when the change stood.
    detach: Option<(&'a JsString, u64)>,
    /// The ledger's number the running decision came at (D17).
    admitted: u64,
    /// The number the decision whose enables are made now came at: the
    /// running one's, or a journal's being replayed (`None`: one this
    /// process didn't save, whose order isn't known).
    decided: Option<u64>,
    #[cfg(test)]
    before_publish: &'a mut Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    before_owes: std::cell::Cell<Option<Box<dyn FnOnce() + Send>>>,
}

impl GrantsWorld<'_> {
    fn store(&self) -> MutexGuard<'_, SwarmStore> {
        self.grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the user widened site `site`'s `projection` after the
    /// running change (its detach's change, or its decision): the caller
    /// holds the store's lock.
    fn rewidened_now(&self, site: &str, projection: Projection) -> bool {
        let at = widening_bar(self.detach, self.decided, self.admitted, site);
        self.ledger.widened_after(site, projection, at)
    }
}

/// The number after which the user's widening of `site` outlives what the
/// running change takes away: in its own detach (not a journal it
/// replays), the detach's change; else the decision's (any, for a journal
/// whose order isn't known).
fn widening_bar(
    detach: Option<(&JsString, u64)>,
    decided: Option<u64>,
    admitted: u64,
    site: &str,
) -> u64 {
    match (detach, decided) {
        (Some((own, since)), Some(decided)) if own.as_str() == site && decided == admitted => since,
        (_, decided) => decided.unwrap_or(0),
    }
}

/// The projection a grant effect takes away, if it takes one away (the
/// connection's is the loop's connects' to keep).
fn narrowed(effect: Projected) -> Option<Projection> {
    match effect {
        Projected::Flag {
            capability,
            enabled: false,
        } => Some(Projection::AutoApprove(capability)),
        Projected::Messaging(false) => Some(Projection::MessagingGrant),
        Projected::Storage(false) => Some(Projection::StorageGrant),
        _ => None,
    }
}

/// The projection a grant effect turns on, if it turns one on.
fn enabled(effect: Projected) -> Option<Projection> {
    match effect {
        Projected::Connect => Some(Projection::Connection),
        Projected::Flag {
            capability,
            enabled: true,
        } => Some(Projection::AutoApprove(capability)),
        Projected::Messaging(true) => Some(Projection::MessagingGrant),
        Projected::Storage(true) => Some(Projection::StorageGrant),
        Projected::FeedGrant(true) => Some(Projection::FeedGrant),
        Projected::CreateIdentity => Some(Projection::Identity),
        Projected::Disconnect
        | Projected::Flag { enabled: false, .. }
        | Projected::Messaging(false)
        | Projected::Storage(false)
        | Projected::FeedGrant(false) => None,
    }
}

impl GrantsWorld<'_> {
    /// [`ops::Grants::apply`]; `signed`, for the feed rule or the signing
    /// rule turned on, the signer it covers ([`ops::Grants::signed_rule`]).
    fn apply_with(
        &mut self,
        key: &JsString,
        effect: Projected,
        signed: Option<Option<[u8; 20]>>,
    ) -> Result<(), GrantRefusal> {
        let Some(writer) = self.writer.as_deref_mut() else {
            // The door lets no manifest op in before the grants move.
            return Err(GrantRefusal::Write(JsString::from("Internal error")));
        };
        // A store that may not be what its file holds (a load that left the
        // file in place) can't tell whether a removal is needed: the change
        // waits until a durable write of it makes it known (D17).
        if !writer.known() {
            return Err(GrantRefusal::Write(JsString::from(
                "The Swarm grants could not be read",
            )));
        }
        let site = key.as_str();
        let now = self.now_ms;
        let (connects, detach, ledger, decided, admitted) = (
            self.connects,
            self.detach,
            self.ledger,
            self.decided,
            self.admitted,
        );
        let project = |store: &mut SwarmStore| -> GrantEffect {
            match effect {
                Projected::Connect if store.entry(site).is_some() => GrantEffect::Unchanged,
                Projected::Connect => store.connect(site, now).effect,
                // The site's number goes with its entry: a narrowing, which
                // stands once made, its write failed or not, and which the
                // file keeps room for (D17).
                Projected::Disconnect => {
                    let applied = store.revoke(site);
                    if applied.value {
                        connects.forget(site);
                    }
                    applied.effect
                }
                // The feed rule or the signing rule bound to its signer,
                // one already on keeping its own, the user's (design 0015,
                // "The rule's signer").
                Projected::Flag {
                    capability,
                    enabled: true,
                } if signed.is_some() => {
                    store
                        .manifest_rule(site, flag_of(capability), signed.flatten().as_ref())
                        .effect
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
        let mut skipped = None;
        let mut change = |store: &mut SwarmStore| -> Applied<()> {
            let unchanged = Applied {
                value: (),
                effect: GrantEffect::Unchanged,
            };
            if let Some(projection) = enabled(effect) {
                match ledger.admits(site, projection, decided) {
                    Admit::Yes => {}
                    Admit::Later => {
                        skipped = Some(Skip::Later);
                        return unchanged;
                    }
                    Admit::Not => {
                        skipped = Some(Skip::Undone);
                        return unchanged;
                    }
                }
            }
            // A take-back or a removal of what the user turned on after the
            // change came (its detach's change, or its decision) leaves it:
            // in the reference's order the user's widening comes last
            // (Codex's eighth review of #704). Read under the store's lock,
            // as the loop numbers it.
            if let Some(projection) = narrowed(effect) {
                let at = widening_bar(detach, decided, admitted, site);
                if ledger.widened_after(site, projection, at) {
                    return unchanged;
                }
            }
            // D17: the reference's detach runs inside the user's change, so
            // the site's connection the loop made after it (a page's
            // connect that came next) stands, and nothing is widened on it.
            // Read under the store's lock, as the loop sets it, and only for
            // the detach's own site: a journal of another site's it replays
            // is that site's. Any other narrowing still goes: the loop's
            // connect turns nothing on but the connection, so in the
            // reference's order (the change, then the connect) what a
            // manifest op that came before the change projected since is
            // gone (#689). So too a decision's disconnect (a returning
            // check's prune) of a connection the loop made after the
            // decision came: in the reference's order it comes after.
            let fresh = detach
                .is_some_and(|(own, since)| own.as_str() == site && connects.after(site, since))
                || (matches!(effect, Projected::Disconnect)
                    && connects.after(site, decided.unwrap_or(0)));
            if fresh && matches!(effect, Projected::Disconnect) {
                return unchanged;
            }
            let mut next = store.clone();
            let made = project(&mut next);
            // Only a narrowing on a later connection, as the store itself
            // classes the change.
            if fresh && made != GrantEffect::Narrowing {
                return unchanged;
            }
            *store = next;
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
        if let Some(skip) = skipped {
            return Err(GrantRefusal::Skipped(skip));
        }
        match written.error {
            Some(_) if written.full => Err(GrantRefusal::Full),
            Some(text) => Err(GrantRefusal::Write(text)),
            None => Ok(()),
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
    /// batch claims kept either way). An enable is checked against the
    /// ledger in the same step as its write, under the store's lock
    /// (D17): left undone where a user's narrowing of it came after the
    /// decision, the decision's order isn't known, or the site waits.
    fn apply(&mut self, key: &JsString, effect: Projected) -> Result<(), GrantRefusal> {
        self.apply_with(key, effect, None)
    }

    /// The feed rule or the signing rule turned on as [`Self::apply`]
    /// turns a rule on: one already on keeps its signer, the user's; one
    /// that was off is bound to `signer` where the op named it, and covers
    /// nothing otherwise (design 0015, "The rule's signer").
    fn signed_rule(
        &mut self,
        key: &JsString,
        capability: fc_swarm_provider::stores::manifests::Capability,
        signer: Option<[u8; 20]>,
    ) -> Result<(), GrantRefusal> {
        let effect = Projected::Flag {
            capability,
            enabled: true,
        };
        self.apply_with(key, effect, Some(signer))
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

    fn admits(&self, key: &JsString, projection: Projection) -> Option<Skip> {
        let _locked = self.store();
        match self.ledger.admits(key.as_str(), projection, self.decided) {
            Admit::Yes => None,
            Admit::Later => Some(Skip::Later),
            Admit::Not => Some(Skip::Undone),
        }
    }

    fn narrowing(&mut self, key: &JsString) {
        let _locked = self.store();
        // The op detaches it at once, as the change stands, numbered as the
        // loop accepted its request.
        self.ledger.note_at(
            key.as_str(),
            Narrowing::Of(&[Projection::FeedGrant]),
            true,
            self.admitted,
        );
    }

    fn unsettled(&self, key: &JsString) -> bool {
        let _locked = self.store();
        self.ledger.unsettled(key.as_str()) == Some(Unsettled::Journal)
    }

    /// Only while the thread writes the Swarm grants (D2) and knows them
    /// to be the file's: a journal's replay before then would commit away
    /// projections it couldn't make.
    fn can_replay(&self) -> bool {
        self.writer.as_deref().is_some_and(|writer| writer.known())
    }

    fn reconnected(&self, key: &JsString) -> bool {
        let _locked = self.store();
        self.decided
            .is_some_and(|decided| self.connects.after(key.as_str(), decided))
    }

    fn owes(&self, key: &JsString) -> ops::Owes {
        #[cfg(test)]
        if let Some(hook) = self.before_owes.take() {
            hook();
        }
        if !self.owed.known() {
            ops::Owes::Unknown
        } else if self.owed.owes(key.as_str()) {
            ops::Owes::Yes
        } else {
            ops::Owes::No
        }
    }

    /// A user's own grant (its number the ledger's now) pays any debt; a
    /// decision's only one recorded before it came; a journal's whose
    /// order isn't known none.
    fn pay(&mut self, key: &JsString) -> ops::Paid {
        let Some(decided) = self.decided else {
            return ops::Paid::No;
        };
        match self.owed.pay_one(key.as_str(), Some(decided)) {
            crate::grants::Paid::Yes => ops::Paid::Yes,
            crate::grants::Paid::Later => ops::Paid::Later,
            crate::grants::Paid::No => ops::Paid::No,
        }
    }

    /// After the detach's own change (in a detach of its site), or after
    /// the running decision came (a journal's whose order isn't known: any
    /// this process made).
    fn rewidened(&self, key: &JsString, projection: Projection) -> bool {
        let _locked = self.store();
        self.rewidened_now(key.as_str(), projection)
    }

    fn widened(&mut self, key: &JsString, projection: Projection) {
        let _locked = self.store();
        self.ledger
            .widen_at(key.as_str(), projection, self.admitted);
    }

    /// Owed at the op's own number, as its narrowing is.
    fn owe_feed(&mut self, key: &JsString) -> bool {
        self.owed.owe_feed(key.as_str(), self.admitted)
    }

    /// Its own transaction lets the record go, as a detach would.
    fn disconnecting(&mut self, key: &JsString) {
        let _locked = self.store();
        self.ledger
            .note_at(key.as_str(), Narrowing::All, true, self.admitted);
    }

    fn journal(&mut self, journal: fc_swarm_provider::stores::manifests::Journal<'_>) {
        use fc_swarm_provider::stores::manifests::Journal;
        #[cfg(test)]
        if matches!(journal, Journal::Decided(_))
            && let Some(hook) = self.before_publish.take()
        {
            hook();
        }
        let locked = self
            .grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A journal's replay runs in its decision's order; once a journal
        // ends (committed, or its save failed), what the op makes is in
        // its own again (found by the D17 exploration, seed 5040: an
        // identity change replayed another change's journal, then made
        // its own grant in that journal's later order).
        let decided = match journal {
            Journal::Decided(_) | Journal::None => Some(Some(self.admitted)),
            Journal::Replay { origin, own } => {
                Some(own.then(|| self.ledger.decided(origin.as_str())).flatten())
            }
            Journal::Read(_) | Journal::Dropped(_) => None,
        };
        self.ledger.journal(journal, self.admitted);
        drop(locked);
        if let Some(decided) = decided {
            self.decided = decided;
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
    fn write_feeds(&mut self, text: &str) -> Result<bool, JsString> {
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

/// A user's change refused as it would be made ([`ops::Outcome::Refused`]):
/// `storage` naming the manifest store.
fn refusal(unready: ops::Unready) -> Answer {
    match unready {
        ops::Unready::Unread => super::manifests_unread(),
    }
}

impl Engine {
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
    fn settle_deferred(&mut self, io: &mut impl Io, owner: Option<u64>) -> Result<(), Answer> {
        let mut changed = Vec::new();
        let settled = with_stores(
            &mut self.shared,
            io,
            &mut changed,
            &mut None,
            0,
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

    /// Whether the Swarm grants in memory are the file's (D17,
    /// [`GrantsWriter::known`]), read again first where they aren't and
    /// haven't changed since ([`GrantsWriter::reload`]).
    pub(super) fn grants_readable(&mut self, wall_ms: u64) -> bool {
        let Shared {
            grants,
            grants_writer,
            ..
        } = &mut self.shared;
        grants_writer.as_mut().is_none_or(|writer| {
            let known = writer.known() || writer.reload(grants, wall_ms);
            writer.refresh_claims(grants);
            known
        })
    }

    /// Whether the manifest store's file reads, read again first where the
    /// store isn't loaded: loaded, or damaged (which doesn't hold a change,
    /// as on main), but not a read the OS failed.
    pub(super) fn manifests_readable(&mut self, io: &mut impl Io) -> bool {
        self.detach_unready(io) != Err(ops::Unready::Unread)
    }

    /// Whether a user's change the manifest store detaches could have it
    /// run now ([`ops::detach_ready`]), the store read again first where
    /// it is unread: the refusal otherwise, the manifest store named.
    fn detach_ready(&mut self, io: &mut impl Io) -> Result<(), Answer> {
        self.detach_unready(io).map_err(refusal)
    }

    /// [`ops::detach_ready`] on the stores.
    fn detach_unready(&mut self, io: &mut impl Io) -> Result<(), ops::Unready> {
        with_stores(
            &mut self.shared,
            io,
            &mut Vec::new(),
            &mut None,
            0,
            None,
            ops::detach_ready,
        )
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
