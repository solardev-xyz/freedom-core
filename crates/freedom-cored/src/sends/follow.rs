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
//! - **`send.changed {}`** follows every step that changed the held payments
//!   or the history, once.
//! - **While the app is away** nothing is read that wasn't yet. What fell due
//!   starts as it comes back.

use std::collections::VecDeque;

use fc_chain::machine::ReadOptions;
use fc_evm::{parse_address, parse_bytes, to_hex};
use fc_json::JsValue;
use fc_protocol::message::Context;
use fc_sends::labels::{Answer, Bracket, End, Hash, Subject};
use fc_sends::receipt::{self, Mined};
use fc_sends::tracker::{self, AFTER_START_MS, Ask, FAST_MS, Now, Records, SLOW_MS, Tracker};
use serde_json::{Value, json};

use super::history::Row;
use super::{Hold, READ_MS, Reader, Sends, object_of};
use crate::vault::{Out, Vault, event_payload};

const RECEIPT: &str = "eth_getTransactionReceipt";

/// `waitForTransaction`'s: a minute, with 2 seconds after each answer.
const WATCH_MS: u64 = 60_000;
const WATCH_EVERY_MS: u64 = 2_000;

/// As long as a pending row is younger, the sweeps come fast.
const YOUNG_MS: u64 = 3_600_000;

/// A pending row older than this is looked for once in each run.
const OLD_MS: u64 = 86_400_000;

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

    /// When something of this is due, by the vault's clock.
    pub(super) fn follow_due(&self, vault: &Vault) -> Option<u64> {
        let next = [vault.tracker_due(), self.receipts.next()];
        wakes(vault.in_front(), self.put_off, next)
    }

    /// After each step: what it wrote is followed, what is due starts, and the
    /// app hears of what changed.
    pub(super) fn follow(&mut self, hold: &mut Hold<'_>, outs: &mut Vec<Out>) {
        let now = hold.now();
        for intent in std::mem::take(&mut hold.notes.wrote) {
            hold.tracked(|tracker, records| tracker.changed(&intent, now, records));
        }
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
            let since = match self.receipts.swept {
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
                hold.mark(&row, mined);
            }
        }
        self.follow(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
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
            let hashes: Vec<String> = payment.of.hashes.iter().map(|hash| to_hex(hash)).collect();
            let payload = json!({
                "intent_id": intent,
                "chain_id": record.chain_id.to_string(),
                "sender": record.sender,
                "nonce": record.nonce.to_string(),
                "hashes": hashes,
            });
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
fn wakes(in_front: bool, put_off: bool, next: [Option<u64>; 2]) -> Option<u64> {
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
        assert_eq!(wakes(false, false, [Some(1), Some(2)]), None);
        assert_eq!(wakes(false, true, [Some(1), None]), None);
        assert_eq!(wakes(true, true, [None, Some(9)]), Some(0));
        assert_eq!(wakes(true, false, [Some(3), Some(2)]), Some(2));
        assert_eq!(wakes(true, false, [None, None]), None);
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
}
