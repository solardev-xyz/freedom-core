//! Following the payments that went out (design 0022, "Following a payment";
//! SND-5), while the app is in front, and on desktop all the time (design
//! 0025, "Following a payment").
//!
//! - **Until it is final:** fc-sends' [`Tracker`] reads each held payment's
//!   label. It gets the journal from here ([`Records`]), and the chain's
//!   answers.
//! - **Its receipt** is what the user waits for. It is read every 2 seconds
//!   for a minute after each handoff, and later in a sweep over the history's
//!   pending rows ([`Receipts`]). It marks the row and nothing else: only the
//!   tracker ends a payment.
//! - **A row without an intent** that names its sender and nonce was
//!   written before the journal. On desktop the sweep marks it `dropped` once
//!   another transaction has taken its nonce, as `payment-history.js`
//!   `repollPendingOnce` does (design 0025, "Following a payment"): seen so
//!   twice, 2 minutes apart, with a read that finds it pending in between
//!   starting over. The rows of intents stay `pending` until the tracker ends
//!   their payment.
//! - **`send.changed {}`** follows every step that changed the held payments
//!   or the history, once.
//! - **While the app is away** nothing is read that wasn't yet. What fell due
//!   starts as it comes back.

use std::collections::VecDeque;

use fc_chain::machine::{ReadOptions, SOURCES};
use fc_evm::{parse_address, parse_bytes, to_hex};
use fc_json::JsValue;
use fc_protocol::message::Context;
use fc_sends::labels::{Answer, Bracket, End, Hash, Subject};
use fc_sends::nonce::pending_count;
use fc_sends::receipt::{self, Mined};
use fc_sends::tracker::{self, AFTER_START_MS, Ask, FAST_MS, Now, Records, SLOW_MS, Tracker};
use serde_json::{Value, json};

use super::history::{Row, Sighting, unjournaled_of};
use super::{Hold, READ_MS, Reader, Sends, object_of};
use crate::payments_store::Sweep;
use crate::vault::{Out, Vault, event_payload};

const RECEIPT: &str = "eth_getTransactionReceipt";
const COUNT: &str = "eth_getTransactionCount";

/// `waitForTransaction`'s: a minute, with 2 seconds after each answer.
const WATCH_MS: u64 = 60_000;
const WATCH_EVERY_MS: u64 = 2_000;

/// As long as a pending row is younger, the sweeps come fast.
const YOUNG_MS: u64 = 3_600_000;

/// A pending row older than this is looked for once in each run.
const OLD_MS: u64 = 86_400_000;

/// A row without an intent seen dropped is marked so when it is seen again
/// this long after (`DROPPED_CONFIRM_MS`): long enough for a lagging node to
/// catch up.
const DROPPED_CONFIRM_MS: u64 = 120_000;

/// The soonest a sweep comes to confirm a sighting (`scheduleDroppedConfirm`).
const CONFIRM_FLOOR_MS: u64 = 1_000;

/// The sources that can't answer that a transaction has no receipt
/// (`transaction-service.js` `SOURCES_WITHOUT_NULL_RECEIPTS`): Myotis serves
/// none, and Colibri can't prove an absent transaction.
const WITHOUT_NULL_RECEIPTS: [&str; 2] = ["myotis", "colibri"];

/// What a step wrote, for those that follow the payments.
#[derive(Default)]
pub struct Notes {
    /// The payments it wrote a line of, but for the tracker's own.
    pub wrote: Vec<String>,
    /// The rows of what went out.
    pub out: Vec<Row>,
    /// The held payments or the history look different.
    pub changed: bool,
}

/// A row whose receipt is read until then.
struct Watched {
    row: Row,
    until: u64,
    /// None while a read is out.
    next: Option<u64>,
}

/// Whose receipts are read, and when. Every time is by the vault's clock.
#[derive(Default)]
pub struct Receipts {
    watched: Vec<Watched>,
    /// When the next sweep is due.
    due: Option<u64>,
    /// What the running sweep has left, one read at a time. None between
    /// sweeps.
    left: Option<VecDeque<Row>>,
    /// Whether that waits for a read.
    reading: bool,
    /// A sweep of this run has looked for the old rows.
    swept: bool,
    /// The running sweep saw a row without an intent dropped: the least wait
    /// until one can be confirmed.
    confirm: Option<u64>,
    /// The next sweep confirms a sighting, and looks at every pending row
    /// whatever its age, as the reference's sweep does (design 0025): an old
    /// row seen dropped doesn't wait for the next start.
    whole: bool,
}

/// What a sweep reads of a row without an intent whose receipt isn't there
/// (`transaction-service.js` `nonceTakenByAnotherTransaction`).
pub(super) enum Taken {
    /// The sender's `latest` nonce, from a source that answers a missing
    /// receipt with null.
    Count,
    /// The receipt again, from the source that answered the nonce.
    Again(String),
}

impl Receipts {
    /// When the next read is due. A sweep that falls due while one is running
    /// waits for its end, and must not wake the loop until then.
    fn next(&self) -> Option<u64> {
        self.watched
            .iter()
            .filter_map(|watched| watched.next)
            .chain(self.due.filter(|_| self.left.is_none()))
            .min()
    }

    /// A sweep `wait` from now, unless one is due sooner.
    fn sweep_in(&mut self, now: u64, wait: u64) {
        let at = now.saturating_add(wait);
        self.due = Some(self.due.map_or(at, |due| due.min(at)));
    }

    /// `row` just went out.
    fn watch(&mut self, row: Row, now: u64) {
        self.watched.retain(|watched| watched.row != row);
        self.watched.push(Watched {
            row,
            until: now.saturating_add(WATCH_MS),
            next: Some(now),
        });
        self.sweep_in(now, FAST_MS);
    }

    /// The watched rows to read now.
    fn take_due(&mut self, now: u64) -> Vec<Row> {
        let due = self
            .watched
            .iter_mut()
            .filter(|watched| watched.next.is_some_and(|next| next <= now));
        due.map(|watched| {
            watched.next = None;
            watched.row.clone()
        })
        .collect()
    }

    /// A sighting of the running sweep can be confirmed in `wait`.
    fn confirm_in(&mut self, wait: u64) {
        let wait = wait.max(CONFIRM_FLOOR_MS);
        self.confirm = Some(self.confirm.map_or(wait, |least| least.min(wait)));
    }

    /// A read of the watched `row` is over.
    fn looked(&mut self, row: &Row, mined: bool, now: u64) {
        self.watched
            .retain(|watched| watched.row != *row || !mined && now < watched.until);
        if let Some(watched) = self.watched.iter_mut().find(|watched| watched.row == *row) {
            watched.next = Some(now.saturating_add(WATCH_EVERY_MS));
        }
    }
}

impl Sends {
    /// At an app's hello, once its journal and its history are the core's, or
    /// at a desktop's that took `sends` (design 0025): the first look comes a
    /// little later.
    pub fn begin(&mut self, vault: &mut Vault) {
        let hold = vault.sends();
        let now = hold.now();
        *hold.tracker = Tracker::new(now);
        self.receipts.sweep_in(now.steady, AFTER_START_MS);
    }

    /// When something of this is due, by the vault's clock: now where a
    /// phone's or x402's row was written outside a step (design 0025).
    pub(super) fn follow_due(&self, vault: &Vault) -> Option<u64> {
        let noted = vault.history_noted().then(|| vault.approval_ms());
        let next = [vault.tracker_due(), self.receipts.next(), noted];
        wakes(vault.in_front(), self.put_off, next)
    }

    /// After each step: what it wrote is followed, what is due starts, and the
    /// app hears of what changed.
    pub(super) fn follow(&mut self, hold: &mut Hold<'_>, outs: &mut Vec<Out>) {
        let now = hold.now();
        for intent in std::mem::take(&mut hold.notes.wrote) {
            hold.tracked(|tracker, records| tracker.changed(&intent, now, records));
        }
        // A phone's row that is `pending` now is followed as one that went
        // out (design 0025, "Following a payment"), and a row written
        // outside a step is told of.
        let noted = std::mem::take(hold.noted);
        for row in noted.pending {
            let row = Row {
                id: row.id,
                chain_id: row.chain_id,
                hash: row.hash,
                created_at: row.created_at,
                unjournaled: None,
            };
            hold.notes.out.push(row);
        }
        hold.notes.changed |= noted.changed;
        for row in std::mem::take(&mut hold.notes.out) {
            self.receipts.watch(row, now.steady);
        }
        self.put_off = !hold.front;
        if hold.front {
            self.sweep(hold, now, outs);
            for row in self.receipts.take_due(now.steady) {
                self.look_for(row, Reader::Watched, outs);
            }
            if hold.tracker.due().is_some_and(|due| due <= now.steady) {
                hold.tracked(|tracker, records| tracker.tick(now, records));
            }
            for ask in hold.tracker.asks() {
                let (method, params) = (ask.read.method(), ask.read.params());
                let options = ReadOptions {
                    include_trust: true,
                    background: true,
                    ..ReadOptions::default()
                };
                let chain_id = ask.chain_id;
                let whose = Reader::Label(ask);
                outs.push(self.ask(whose, chain_id, method, params, options, READ_MS));
            }
        }
        let shown = hold.tracker.take_changed();
        if std::mem::take(&mut hold.notes.changed) || shown {
            outs.push(Out::Send(event_payload("send.changed", &json!({}))));
        }
    }

    /// Starts the sweep that is due, or goes on with the running one.
    fn sweep(&mut self, hold: &mut Hold<'_>, now: Now, outs: &mut Vec<Out>) {
        if self.receipts.left.is_none() && self.receipts.due.is_some_and(|due| due <= now.steady) {
            self.receipts.due = None;
            hold.check_rows(&self.broadcasting());
            let whole = std::mem::take(&mut self.receipts.whole);
            let since = match self.receipts.swept && !whole {
                true => now.wall.saturating_sub(OLD_MS),
                false => 0,
            };
            self.receipts.left = Some(hold.pending_rows(since).into());
        }
        if self.receipts.reading {
            return;
        }
        let Some(left) = &mut self.receipts.left else {
            return;
        };
        if let Some(row) = left.pop_front() {
            self.receipts.reading = true;
            self.look_for(row, Reader::Swept, outs);
            return;
        }
        self.receipts.left = None;
        self.receipts.swept = true;
        if let Some(wait) = self.receipts.confirm.take() {
            self.receipts.whole = true;
            self.receipts.sweep_in(now.steady, wait);
        }
        let pending = hold.pending_rows(now.wall.saturating_sub(OLD_MS));
        let young = now.wall.saturating_sub(YOUNG_MS);
        if pending.iter().any(|row| row.created_at > young) {
            self.receipts.sweep_in(now.steady, FAST_MS);
        } else if !pending.is_empty() || hold.holds_any() {
            self.receipts.sweep_in(now.steady, SLOW_MS);
        }
    }

    fn look_for(&mut self, row: Row, whose: fn(Row) -> Reader, outs: &mut Vec<Out>) {
        let (chain_id, params) = (row.chain_id, json!([row.hash]).to_string());
        let whose = whose(row);
        // Colibri proves a receipt, and can't say that there is none. A sweep
        // is mostly about those (`getTransactionStatus`).
        let without = match whose {
            Reader::Swept(_) => vec!["colibri".to_owned()],
            _ => Vec::new(),
        };
        let options = ReadOptions {
            background: true,
            exclude_sources: without,
            ..ReadOptions::default()
        };
        outs.push(self.ask(whose, chain_id, RECEIPT, params, options, READ_MS));
    }

    /// The chain's whole response to one of these reads.
    pub(super) fn heard(&mut self, whose: Reader, payload: &[u8], vault: &mut Vault) -> Vec<Out> {
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        let now = hold.now();
        let response = std::str::from_utf8(payload)
            .ok()
            .and_then(|text| fc_json::parse(text).ok());
        let reply = response
            .as_ref()
            .and_then(|response| response.get("result"));
        let mined = |row: &Row| {
            let receipt = reply?.get("result")?;
            let is_its = receipt::is_of(receipt, &row.hash);
            is_its.then(|| receipt::mined(receipt)).flatten()
        };
        match whose {
            Reader::Request(_) => {}
            Reader::Label(Ask { id, read, .. }) => {
                let answer = reply.map_or(Answer::Unusable, |reply| read.answer(reply));
                hold.tracked(|tracker, records| tracker.answered(id, answer, now, records));
            }
            Reader::Watched(row) => {
                let mined = mined(&row);
                self.receipts.looked(&row, mined.is_some(), now.steady);
                hold.mark(&row, mined);
            }
            Reader::Swept(row) => {
                self.receipts.reading = false;
                let mined = mined(&row);
                let missing = reply.is_some_and(no_receipt);
                hold.mark(&row, mined);
                if missing {
                    self.missing(&mut hold, row, &mut outs);
                }
            }
            Reader::Taken(row, taken) => {
                self.receipts.reading = false;
                self.taken(&mut hold, row, taken, reply, &mut outs);
            }
        }
        self.follow(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }
}

impl Sends {
    /// `row`'s receipt isn't there. One without an intent, on desktop, may
    /// never be mined: its sender's nonce is read, if it has one.
    fn missing(&mut self, hold: &mut Hold<'_>, row: Row, outs: &mut Vec<Out>) {
        let Some(unjournaled) = &row.unjournaled else {
            return;
        };
        let Some((from, _)) = &unjournaled.sent else {
            // Nothing says it can't be mined any more: it is pending.
            return self.sighted(hold, &row, false);
        };
        let params = json!([from, "latest"]).to_string();
        self.look_further(
            row,
            Taken::Count,
            COUNT,
            params,
            without_null_receipts(),
            outs,
        );
    }

    /// What the read `taken` of `row` answered, `reply` (none where it
    /// failed, which decides nothing). The transaction was dropped if the
    /// sender's nonce is past the row's and the source that said so still has
    /// no receipt for it (`nonceTakenByAnotherTransaction`): one source's
    /// view of the chain, since a source whose head is ahead could count this
    /// very transaction while another has no receipt for it yet.
    fn taken(
        &mut self,
        hold: &mut Hold<'_>,
        row: Row,
        taken: Taken,
        reply: Option<&JsValue>,
        outs: &mut Vec<Out>,
    ) {
        let Some(reply) = reply else {
            return;
        };
        let source = reply.get("source").and_then(JsValue::as_str);
        let dropped = match taken {
            Taken::Count => {
                let sent = row.unjournaled.as_ref().and_then(|row| row.sent.as_ref());
                // A count that is no quantity decides nothing, as a nonce's
                // (deviation `pending-quantity`).
                let count = reply.get("result").and_then(JsValue::as_str);
                let (Some((_, nonce)), Some(count)) = (sent, count.and_then(pending_count)) else {
                    return;
                };
                match source {
                    Some(source) if count > *nonce => {
                        let (params, exclude) = (json!([row.hash]).to_string(), all_but(source));
                        let again = Taken::Again(source.to_owned());
                        return self.look_further(row, again, RECEIPT, params, exclude, outs);
                    }
                    _ => false,
                }
            }
            // Another source's answer decides nothing final, nor does one that
            // says nothing of the receipt.
            Taken::Again(asked) if source == Some(asked.as_str()) => match reply.get("result") {
                Some(receipt) if receipt.truthy() => false,
                _ if no_receipt(reply) => true,
                _ => return,
            },
            Taken::Again(_) => false,
        };
        self.sighted(hold, &row, dropped);
    }

    /// The read `taken` of `row`, which the sweep waits for.
    fn look_further(
        &mut self,
        row: Row,
        taken: Taken,
        method: &'static str,
        params: String,
        exclude_sources: Vec<String>,
        outs: &mut Vec<Out>,
    ) {
        self.receipts.reading = true;
        let options = ReadOptions {
            background: true,
            exclude_sources,
            ..ReadOptions::default()
        };
        let chain_id = row.chain_id;
        let whose = Reader::Taken(row, taken);
        outs.push(self.ask(whose, chain_id, method, params, options, READ_MS));
    }

    /// A row without an intent was seen dropped, or pending.
    fn sighted(&mut self, hold: &mut Hold<'_>, row: &Row, dropped: bool) {
        if let Some(wait) = hold.sighted(row, dropped) {
            self.receipts.confirm_in(wait);
        }
    }
}

/// Whether a receipt read's `reply` says there is none: its `result` is
/// `null`. The reference's `!receipt` also takes a reply without one, or a
/// falsy one, for none (deviation `receipt-null`, design 0025): it says
/// nothing of the chain, and twice over it would mark a row `dropped` for
/// good.
fn no_receipt(reply: &JsValue) -> bool {
    matches!(reply.get("result"), Some(JsValue::Null))
}

/// `transaction-service.js` `sourcesWithoutReceipts`: those that can't say
/// that there is no receipt, and any that serves none.
fn without_null_receipts() -> Vec<String> {
    let serves_none = SOURCES
        .iter()
        .filter(|source| !fc_chain::source_serves_method(source, RECEIPT));
    let sources = WITHOUT_NULL_RECEIPTS.iter().chain(serves_none);
    sources.map(|source| (*source).to_owned()).collect()
}

/// Every source the router knows but `source` (`allSourcesBut`).
fn all_but(source: &str) -> Vec<String> {
    let others = SOURCES.iter().filter(|other| **other != source);
    others.map(|other| (*other).to_owned()).collect()
}

/// What a sweep does with a row without an intent once its reads have said
/// whether its transaction was dropped (`repollPendingOnce`).
#[derive(Debug, PartialEq)]
enum Sighted {
    /// Seen again at least 2 minutes after the first sighting: `dropped`.
    Dropped,
    /// Its first sighting, written now, or again where it is later than now
    /// (the clock was set back), to be confirmed after the wait.
    Seen(u64),
    /// Seen before, to be confirmed after the wait.
    Waits(u64),
    /// A read found it pending: its sighting goes.
    Cleared,
    /// Pending, and never seen dropped.
    Nothing,
}

/// [`Sighted`], for a row whose sighting is `seen`, at `now` by the wall
/// clock, as the reference reads `Date.now()` and `txDroppedSeenAt`.
#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Date.now(), and a wait within DROPPED_CONFIRM_MS"
)]
fn sighted(seen: Sighting, dropped: bool, now: u64) -> Sighted {
    let (now, confirm) = (now as f64, DROPPED_CONFIRM_MS as f64);
    match (dropped, seen) {
        (false, Sighting::None) => Sighted::Nothing,
        (false, _) => Sighted::Cleared,
        (true, Sighting::At(at)) if now - at >= confirm => Sighted::Dropped,
        (true, Sighting::At(at)) if at <= now => {
            Sighted::Waits((confirm - (now - at)).ceil() as u64)
        }
        (true, _) => Sighted::Seen(DROPPED_CONFIRM_MS),
    }
}

impl Hold<'_> {
    pub fn now(&self) -> Now {
        Now {
            steady: self.clocks.vault_ms,
            wall: self.clocks.wall_ms,
        }
    }

    /// A step of the tracker's, for which this has the records.
    fn tracked(&mut self, step: impl FnOnce(&mut Tracker, &mut Self)) {
        let mut tracker = std::mem::take(self.tracker);
        step(&mut tracker, self);
        *self.tracker = tracker;
    }

    fn holds_any(&mut self) -> bool {
        self.intents
            .own_state(self.clocks.wall_ms)
            .is_ok_and(|(intents, _)| !intents.held_page(None, 1, 0).intents.is_empty())
    }

    /// Marks `row` as its receipt says, if it still waits for one.
    fn mark(&mut self, row: &Row, mined: Option<Mined>) {
        let Some(mined) = mined else {
            return;
        };
        let found = self.read_history("payments.get_by_id", &json!({ "id": row.id }));
        if found.is_none_or(|found| found["payment"]["status"] != "pending") {
            return;
        }
        let status = if mined.succeeded {
            "confirmed"
        } else {
            "failed"
        };
        let patch = json!({
            "status": status, "txHash": row.hash,
            "gasUsed": mined.gas_used, "gasPrice": mined.gas_price,
        });
        self.update_history(&json!(row.id), &patch);
    }

    /// Writes what the sweep made of `row`, a row without an intent, seen
    /// `dropped` or pending. The wait until its sighting can be confirmed.
    /// Each write is of a row still pending and still as the sweep read it
    /// (the same chain, transaction, sender, nonce and sighting, and no
    /// intent), read and written in one transaction: a receipt or a row main
    /// wrote meanwhile stands, and the next sweep reads it afresh.
    fn sighted(&mut self, row: &Row, dropped: bool) -> Option<u64> {
        let seen = row.unjournaled.as_ref()?.seen;
        let now = self.clocks.wall_ms;
        match sighted(seen, dropped, now) {
            Sighted::Dropped => {
                if self.sighting(row, Sweep::Dropped)? {
                    self.notes.changed = true;
                    crate::log::info(
                        "a payment can't be mined: another transaction took its nonce",
                        json!({ "chain_id": row.chain_id }),
                    );
                }
                None
            }
            // A sighting that isn't written is confirmed by no sweep, as the
            // reference's write that throws.
            Sighted::Seen(wait) => self.sighting(row, Sweep::SeenAt(now))?.then_some(wait),
            Sighted::Waits(wait) => Some(wait),
            Sighted::Cleared => {
                self.sighting(row, Sweep::Unseen);
                None
            }
            Sighted::Nothing => None,
        }
    }

    /// `write` of `row`, as the sweep read it. A sighting is the sweep's own
    /// bookkeeping, which no page shows and of which nothing is told
    /// (`setDroppedSeenAt`). Whether it wrote; None where the history failed.
    fn sighting(&mut self, row: &Row, write: Sweep) -> Option<bool> {
        #[expect(clippy::cast_precision_loss, reason = "a chain id, as a JS number")]
        let chain_id = row.chain_id as f64;
        let still = |record: &JsValue| {
            let text = |name| record.get(name).and_then(JsValue::as_str);
            record.get("chainId") == Some(&JsValue::Number(chain_id))
                && text("txHash") == Some(row.hash.as_str())
                && record.get("metadata").and_then(unjournaled_of) == row.unjournaled
        };
        match self
            .payments
            .sighting(row.id, write, still, self.clocks.wall_ms)
        {
            Ok(written) => Some(written),
            Err(error) => {
                crate::log::error(
                    "the payment history couldn't be read or written",
                    json!({ "method": "a sighting", "code": error.code }),
                );
                None
            }
        }
    }

    /// Ends the held payment `intent` by hand (0005's retirement), on the
    /// evidence of block `block`, which the app showed. On desktop main
    /// presents the user's `intent-close` token, which binds the payment and
    /// every hash it has, in order (design 0025; `intent-ipc.js`
    /// `closeBinding`), as the journal has them: spent first, as the
    /// reference spends it before it reads the evidence.
    pub fn close(
        &mut self,
        context: &Context,
        intent: &str,
        block: u64,
        token: Option<&str>,
    ) -> Result<(), super::ErrorBody> {
        let record = self.record(intent)?;
        let payment = self.get(intent).ok_or_else(super::not_offered)?;
        if let Some(token) = token {
            let payload = super::every_hash(&record, &payment);
            let (kind, clocks) = (fc_approval::Kind::IntentClose, self.clocks);
            self.approvals
                .spend_intent(context.caller, token, kind, &payload, clocks)?;
        }
        let evidence = self.tracker.close_evidence(&payment, self.now());
        if evidence.map(|used| used.block) != Some(block) {
            return Err(super::not_offered());
        }
        let args = object_of(vec![
            ("intentId", JsValue::string(intent)),
            ("block", JsValue::Number(block as f64)),
            ("hashes", hashes(&payment)),
        ]);
        let row = self.row_to_end(&record);
        self.write("intents.retire", args)?;
        self.displays.remove(intent);
        crate::log::info(
            "a payment was closed by hand",
            json!({ "chain_id": record.chain_id, "block": block }),
        );
        if let Some(row) = row {
            self.end_row(&row, "closed", None, Some(block));
        }
        Ok(())
    }
}

/// The journal, as the tracker reads and ends the payments in it.
impl Records for Hold<'_> {
    fn held(&mut self) -> Option<Vec<tracker::Payment>> {
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms).ok()?;
        Some(intents.held().iter().filter_map(followed).collect())
    }

    fn get(&mut self, id: &str) -> Option<tracker::Payment> {
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms).ok()?;
        let view = intents.get(id)?;
        let held = view.get("state").and_then(JsValue::as_str) == Some("held");
        followed(&view).filter(|_| held)
    }

    fn settle(&mut self, payment: &tracker::Payment, end: End, block: u64) {
        let (label, hash) = match end {
            End::Paid(hash) => ("paid", Some(to_hex(&hash))),
            End::Failed(hash) => ("failed", Some(to_hex(&hash))),
            End::Taken => ("taken", None),
        };
        let Ok(record) = self.record(&payment.id) else {
            return;
        };
        let args = object_of(vec![
            ("intentId", JsValue::string(payment.id.as_str())),
            ("label", JsValue::string(label)),
            (
                "hash",
                hash.as_deref().map_or(JsValue::Null, JsValue::string),
            ),
            ("block", JsValue::Number(block as f64)),
            ("hashes", hashes(payment)),
        ]);
        let about = json!({ "chain_id": payment.chain_id, "label": label, "block": block });
        let row = self.row_to_end(&record);
        let wall_ms = self.clocks.wall_ms;
        if let Err(error) = self.intents.own_write("intents.settle", args, wall_ms) {
            // It may have been replaced meanwhile: the next pass reads it again.
            crate::log::warn(
                "a payment's end couldn't be written",
                with_code(about, &error),
            );
            return;
        }
        crate::log::info("a payment is final", about);
        self.displays.remove(&payment.id);
        if let Some(row) = row {
            self.end_row(&row, label, hash.as_deref(), Some(block));
        }
    }

    fn keep(&mut self, id: &str, bracket: Option<Bracket>, unread_since: Option<u64>) {
        let bracket = bracket.map(|bracket| {
            object_of(vec![
                ("number", JsValue::Number(bracket.number as f64)),
                ("hash", JsValue::string(to_hex(&bracket.hash))),
            ])
        });
        let args = object_of(vec![
            ("intentId", JsValue::string(id)),
            ("bracket", bracket.unwrap_or(JsValue::Null)),
            (
                "unreadSince",
                unread_since.map_or(JsValue::Null, |since| JsValue::Number(since as f64)),
            ),
        ]);
        let wall_ms = self.clocks.wall_ms;
        if let Err(error) = self.intents.own_write("intents.track", args, wall_ms) {
            crate::log::warn(
                "what was read of a payment couldn't be kept",
                with_code(json!({}), &error),
            );
        }
    }
}

/// When the loop is to wake for what is due `next`. While the app is away
/// nothing starts, so what is due must not wake it either. As it comes back,
/// what a read brought meanwhile goes on at once.
fn wakes(in_front: bool, put_off: bool, next: [Option<u64>; 3]) -> Option<u64> {
    match (in_front, put_off) {
        (false, _) => None,
        (true, true) => Some(0),
        (true, false) => next.into_iter().flatten().min(),
    }
}

fn with_code(mut about: Value, error: &super::ErrorBody) -> Value {
    about["code"] = match &error.data {
        Some(data) if data["code"].is_string() => data["code"].clone(),
        _ => json!(error.code),
    };
    about
}

fn hashes(payment: &tracker::Payment) -> JsValue {
    let hashes = payment.of.hashes.iter();
    JsValue::Array(hashes.map(|hash| JsValue::string(to_hex(hash))).collect())
}

/// A held payment, from the journal's view of it.
fn followed(view: &JsValue) -> Option<tracker::Payment> {
    let number = |value: &JsValue| match value {
        JsValue::Number(number) if *number >= 0.0 => Some(*number as u64),
        _ => None,
    };
    let hash = |value: &JsValue| -> Option<Hash> {
        let bytes = parse_bytes(value.get("hash")?.as_str()?, "hash").ok()?;
        bytes.try_into().ok()
    };
    let handoffs = view.get("handoffs")?.as_array()?;
    Some(tracker::Payment {
        id: view.get("intentId")?.as_str()?.to_owned(),
        chain_id: number(view.get("chainId")?)?,
        of: Subject {
            sender: parse_address(view.get("sender")?.as_str()?).ok()?,
            nonce: number(view.get("nonce")?)?,
            hashes: view
                .get("hashes")?
                .as_array()?
                .iter()
                .map(hash)
                .collect::<Option<_>>()?,
        },
        handed_over_at: handoffs
            .iter()
            .filter_map(|handoff| number(handoff.get("at")?))
            .max(),
        possibly_sent: view.get("possiblySent")?.truthy(),
        updated_at: number(view.get("updatedAt")?)?,
        bracket: view.get("bracket").and_then(|bracket| {
            Some(Bracket {
                number: number(bracket.get("number")?)?,
                hash: hash(bracket)?,
            })
        }),
        unread_since: view.get("unreadSince").and_then(number),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_wakes_an_app_that_is_away() {
        assert_eq!(wakes(false, false, [Some(1), Some(2), None]), None);
        assert_eq!(wakes(false, true, [Some(1), None, None]), None);
        assert_eq!(wakes(true, true, [None, Some(9), None]), Some(0));
        assert_eq!(wakes(true, false, [Some(3), Some(2), None]), Some(2));
        assert_eq!(wakes(true, false, [Some(3), Some(2), Some(1)]), Some(1));
        assert_eq!(wakes(true, false, [None, None, None]), None);
    }

    /// A sweep of many rows over slow nodes takes longer than the time to the
    /// next one.
    #[test]
    fn a_sweep_that_is_due_waits_for_the_running_one() {
        let row = Row {
            id: 1,
            chain_id: 100,
            hash: "0x01".to_owned(),
            created_at: 0,
            unjournaled: None,
        };
        let mut receipts = Receipts::default();
        receipts.sweep_in(0, 5);
        assert_eq!(receipts.next(), Some(5));
        receipts.left = Some(VecDeque::new());
        assert_eq!(receipts.next(), None);
        receipts.watch(row, 7);
        assert_eq!(receipts.next(), Some(7));
        assert_eq!(receipts.take_due(7).len(), 1);
        assert_eq!(receipts.next(), None);
        receipts.left = None;
        assert_eq!(receipts.next(), Some(5));
    }

    /// `repollPendingOnce`'s bookkeeping of a row without an intent.
    #[test]
    fn a_sighting_is_confirmed_two_minutes_on() {
        const NOW: u64 = 1_790_000_150_000;
        let at = |ago: f64| Sighting::At(NOW as f64 - ago);
        // Pending: a sighting goes, and nothing is written without one.
        assert_eq!(sighted(Sighting::None, false, NOW), Sighted::Nothing);
        assert_eq!(sighted(at(1.0), false, NOW), Sighted::Cleared);
        assert_eq!(sighted(Sighting::Other, false, NOW), Sighted::Cleared);
        // Dropped: seen now, confirmed 2 minutes on.
        assert_eq!(sighted(Sighting::None, true, NOW), Sighted::Seen(120_000));
        assert_eq!(sighted(Sighting::Other, true, NOW), Sighted::Seen(120_000));
        assert_eq!(sighted(at(120_000.0), true, NOW), Sighted::Dropped);
        assert_eq!(sighted(at(600_000.0), true, NOW), Sighted::Dropped);
        assert_eq!(sighted(at(60_000.0), true, NOW), Sighted::Waits(60_000));
        assert_eq!(sighted(at(119_999.5), true, NOW), Sighted::Waits(1));
        assert_eq!(sighted(at(0.0), true, NOW), Sighted::Waits(120_000));
        // Later than now: the clock was set back, so it is seen again now.
        assert_eq!(sighted(at(-1.0), true, NOW), Sighted::Seen(120_000));
    }

    /// The sources a sweep's reads of a row without an intent leave out are
    /// those `transaction-service.js` leaves out, as `sends-desktop.json`
    /// recorded them: Colibri for the receipt, those that can't answer a
    /// missing receipt for the nonce, and all but the nonce's source for the
    /// receipt again.
    #[test]
    fn the_sources_are_the_references() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/sends-desktop.json"
        );
        let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut seen = 0;
        for scenario in file["sweeps"].as_array().unwrap() {
            for pass in scenario["passes"].as_array().unwrap() {
                let mut counted = false;
                for read in pass["reads"].as_array().unwrap() {
                    let expected = match (read["method"].as_str().unwrap(), counted) {
                        (COUNT, _) => without_null_receipts(),
                        (RECEIPT, true) => all_but(read["source"].as_str().unwrap()),
                        (RECEIPT, false) => vec!["colibri".to_owned()],
                        (other, _) => panic!("{other}"),
                    };
                    assert_eq!(read["exclude"], json!(expected), "{read}");
                    counted = read["method"] == COUNT;
                    seen += 1;
                }
            }
        }
        assert!(seen > 0);
    }
}
