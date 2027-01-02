//! A payment's row in the history (design 0022; `tx-recorder.js`): one for
//! each payment, whichever of its transactions went out. A row that can't be
//! written is logged and left out: the payment itself has gone out.
//!
//! What a row says the payment is comes from the journal alone, by its
//! operation (design 0025, "The row"): a send's from its bytes, a Safe's
//! execution's from the call they carry and its key, a deployment's from
//! its key. So a row written at a later start says the same as one written
//! as the payment went out. Only main's display members, which a desktop's
//! `send.start` brings, go with the first write alone.

use std::collections::BTreeSet;

use fc_evm::{U256, checksum_address, parse_address};
use fc_json::JsValue;
use fc_sends::paid::{Paid, executed};
use fc_sends::tracker::UNCONFIRMED_AFTER_MS;
use fc_sends::waiting::{Attention, Seen};
use serde_json::{Value, json};

use super::held::{Look, Payment, Record};
use super::{Hold, Sent};

/// How the app shows what is paid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub symbol: String,
    pub decimals: u8,
}

/// A row that has no receipt yet, and the transaction it names.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub id: i64,
    pub chain_id: u64,
    pub hash: String,
    pub created_at: u64,
    /// On desktop, what a pending row without an intent says of its
    /// transaction.
    pub unjournaled: Option<Unjournaled>,
}

/// A pending row without an intent, on desktop (design 0025, "Following a
/// payment"): what `payment-history.js` `repollPendingOnce` reads of its
/// metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct Unjournaled {
    /// `txFrom` and `txNonce`, where it has both (`sentFields`): the row was
    /// written before the journal (`tx-recorder.js` `withSentFields`).
    pub sent: Option<(String, u64)>,
    pub seen: Sighting,
}

/// A row's `txDroppedSeenAt`: when a sweep first saw its transaction
/// dropped.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Sighting {
    /// It has none.
    None,
    /// The wall clock's time, a finite number.
    At(f64),
    /// One that is no finite number.
    Other,
}

impl Hold<'_> {
    /// Writes `sent`'s row, or the hash and the outcome to the one it has.
    /// The row's id. It can have one from an earlier broadcast, and from the
    /// tracker, which may have read the payment's end during this one.
    pub fn write_history(&mut self, sent: &Sent, outcome: &str) -> Option<i64> {
        let record = &sent.record;
        let row = self.row_of(&record.intent);
        // What the chain has said of it stays.
        let waits = row.as_ref().is_none_or(|row| row["status"] == "pending");
        let mut metadata = match &row {
            Some(row) => row["metadata"].clone(),
            None => json!({ "intentId": record.intent }),
        };
        if waits {
            metadata["outcome"] = json!(outcome);
        }
        if let Some(Asset { symbol, decimals }) = &sent.asset {
            metadata["symbol"] = json!(symbol);
            metadata["decimals"] = json!(decimals);
        }
        let row = match row {
            Some(row) => {
                let hash = waits.then_some(&sent.hash);
                let patch = json!({ "txHash": hash, "metadata": metadata });
                self.update_history(&row["id"], &patch)
            }
            None => self.first_row(record, &sent.hash, metadata, None),
        }?;
        let id = row["id"].as_i64()?;
        if waits {
            self.notes.out.push(Row {
                id,
                chain_id: record.chain_id,
                hash: sent.hash.clone(),
                created_at: row["createdAt"].as_u64().unwrap_or_default(),
                unjournaled: None,
            });
        }
        Some(id)
    }

    /// The row of `record`'s payment, which is about to end. One without a row
    /// gets it now, so that none that happened is missing: once it has ended
    /// the journal doesn't say any more what it paid.
    pub fn row_to_end(&mut self, record: &Record) -> Option<Value> {
        self.row_of(&record.intent)
            .or_else(|| self.add_row(record, &json!({ "intentId": record.intent })))
    }

    /// How the payment of `row` ended (`recordSettlement`): `label` at the
    /// finalized block `block`, by the transaction `hash` where one of its own
    /// was mined.
    pub fn end_row(&mut self, row: &Value, label: &str, hash: Option<&str>, block: Option<u64>) {
        let status = match label {
            "paid" => "confirmed",
            "closed" => "unconfirmed",
            // `failed` and `taken`.
            label => label,
        };
        let mut metadata = row["metadata"].clone();
        metadata["finality"] = json!({ "label": label, "block": block });
        let patch = json!({ "status": status, "txHash": hash, "metadata": metadata });
        self.update_history(&row["id"], &patch);
    }

    /// Brings the history in line with the journal: iOS can end the app
    /// between the two. `broadcasting` get their rows as that ends.
    pub fn check_rows(&mut self, broadcasting: &[String]) {
        self.forget_ended_displays();
        let Some(rows) = self.rows_of_payments(None) else {
            return;
        };
        for row in &rows {
            self.check_row(row);
        }
        self.add_missing_rows(&rows, broadcasting);
    }

    /// Writes how the payment of `row` ended, if the journal knows and the row
    /// doesn't. A receipt that no verified look has found on the final chain
    /// for a day is taken back: its block is gone, and the payment waits again.
    fn check_row(&mut self, row: &Value) {
        let Some(intent) = intent_of(row) else {
            return;
        };
        let Ok((intents, _)) = self.intents.own_state(self.clocks.wall_ms) else {
            return;
        };
        let Some(view) = intents.summary(intent) else {
            return;
        };
        let block = |of: &JsValue| match of.get("block") {
            Some(JsValue::Number(block)) => Some(*block as u64),
            _ => None,
        };
        let text = |of: &JsValue, name| of.get(name).and_then(JsValue::as_str).map(str::to_owned);
        match view.get("state").and_then(JsValue::as_str) {
            Some("settled") => {
                let Some(end) = view.get("settlement") else {
                    return;
                };
                if let Some(label) = text(end, "label") {
                    self.end_row(row, &label, text(end, "hash").as_deref(), block(end));
                }
            }
            Some("retired") => {
                let block = view.get("retirement").and_then(block);
                self.end_row(row, "closed", None, block);
            }
            Some("held") if has_receipt(row) => {
                let gone = self.tracker.seen(intent) == Some(Seen::Absent);
                let since = row["confirmedAt"].as_u64().unwrap_or_default();
                if gone && self.clocks.wall_ms.saturating_sub(since) >= UNCONFIRMED_AFTER_MS {
                    self.update_history(&row["id"], &json!({ "status": "pending" }));
                }
            }
            _ => {}
        }
    }

    /// Gives every held payment that may be out a row, if none of `rows` is
    /// its: a payment that isn't in the history is paid again.
    fn add_missing_rows(&mut self, rows: &[Value], broadcasting: &[String]) {
        let held = match self.intents.own_state(self.clocks.wall_ms) {
            Ok((intents, _)) => intents.held(),
            Err(_) => return,
        };
        if held.is_empty() {
            return;
        }
        let known: BTreeSet<&str> = rows.iter().filter_map(intent_of).collect();
        let look = Look {
            broadcasting,
            receipts: BTreeSet::new(),
        };
        for view in held {
            let Some(record) = Record::of(&view, None) else {
                continue;
            };
            if known.contains(record.intent.as_str()) {
                continue;
            }
            let outcome = match self.stands(&look, &record).map(|stands| stands.0.attention) {
                Ok(Attention::Sent) => "sent",
                Ok(Attention::Uncertain | Attention::Pending | Attention::Absent) => "uncertain",
                _ => continue,
            };
            let metadata = json!({ "intentId": record.intent, "outcome": outcome });
            self.add_row(&record, &metadata);
        }
    }

    /// The payments whose receipt the history has, and that aren't final.
    pub fn receipts(&mut self) -> BTreeSet<String> {
        let rows = self.rows_of_payments(None);
        // As the reference shows them (`receiptsByIntent`).
        let mined = rows.iter().flatten().filter(|row| has_receipt(row));
        mined.filter_map(intent_of).map(str::to_owned).collect()
    }

    /// The rows created after `since` that wait for a receipt, oldest first.
    /// On desktop one whose hash is empty is left out, as `repollPendingOnce`
    /// leaves out a falsy one.
    pub fn pending_rows(&mut self, since: u64) -> Vec<Row> {
        let answer = self.read_history("payments.pending", &json!({}));
        let rows = answer
            .as_ref()
            .and_then(|answer| answer["payments"].as_array());
        let desktop = self.desktop;
        let row = |row: &Value| {
            Some(Row {
                id: row["id"].as_i64()?,
                chain_id: row["chain_id"].as_u64()?,
                hash: row["tx_hash"]
                    .as_str()
                    .filter(|hash| !desktop || !hash.is_empty())?
                    .to_owned(),
                created_at: row["created_at"].as_u64().unwrap_or_default(),
                unjournaled: desktop.then(|| unjournaled(&row["metadata"])).flatten(),
            })
        };
        let rows = rows.into_iter().flatten().filter_map(row);
        rows.filter(|row| row.created_at >= since).collect()
    }

    /// The row of the payment `intent`, however old it is.
    fn row_of(&mut self, intent: &str) -> Option<Value> {
        self.rows_of_payments(Some(intent))?.into_iter().next()
    }

    /// The rows that name the payment `intent`, or without one those that name
    /// any and don't say how it ended. The newest first.
    fn rows_of_payments(&mut self, intent: Option<&str>) -> Option<Vec<Value>> {
        match self.payments.of_intents(intent, self.clocks.wall_ms) {
            Ok(rows) => Some(rows),
            Err(error) => {
                unread("payments.of_intents", &error);
                None
            }
        }
    }

    /// A row for `record`'s payment as it was made, whose end isn't known.
    fn add_row(&mut self, record: &Record, metadata: &Value) -> Option<Value> {
        let made = Some(record.created_at);
        self.first_row(record, &record.hash, metadata.clone(), made)
    }

    /// The first row of `record`'s payment, naming `hash`, with `metadata`
    /// and main's display members (design 0025, "The row"), which go with
    /// it once it is written: whichever step writes it first, and whether or
    /// not an earlier try failed. `created_at` is when the payment was made,
    /// where that was before now.
    fn first_row(
        &mut self,
        record: &Record,
        hash: &str,
        mut metadata: Value,
        created_at: Option<u64>,
    ) -> Option<Value> {
        for (name, value) in self.displays.get(&record.intent).into_iter().flatten() {
            if metadata.get(name).is_none() {
                metadata[name] = value.clone();
            }
        }
        let mut entry = entry(record, hash, &metadata);
        if let Some(created_at) = created_at {
            entry["createdAt"] = json!(created_at);
        }
        let row = self.append_history(entry)?;
        self.displays.remove(&record.intent);
        Some(row)
    }

    /// Forgets the display members of payments that ended without a row: no
    /// row is written for them any more.
    fn forget_ended_displays(&mut self) {
        let Ok((intents, _)) = self.intents.own_state(self.clocks.wall_ms) else {
            return;
        };
        let held = |intent: &String| {
            let view = intents.summary(intent);
            view.is_some_and(|view| view.get("state").and_then(JsValue::as_str) == Some("held"))
        };
        self.displays.retain(|intent, _| held(intent));
    }

    fn append_history(&mut self, entry: Value) -> Option<Value> {
        self.written("payments.append", &json!({ "entry": entry }))
    }

    pub fn update_history(&mut self, id: &Value, patch: &Value) -> Option<Value> {
        self.written("payments.update", &json!({ "id": id, "patch": patch }))
    }

    /// A write, and the row it answers.
    fn written(&mut self, method: &str, params: &Value) -> Option<Value> {
        let mut answer = self.read_history(method, params)?;
        self.notes.changed = true;
        Some(answer["payment"].take())
    }

    pub fn read_history(&mut self, method: &str, params: &Value) -> Option<Value> {
        let room = fc_protocol::frame::MAX_PAYLOAD;
        let params = params.to_string();
        match self
            .payments
            .gated_request(method, Some(&params), self.clocks.wall_ms, room)
        {
            Ok(answer) => serde_json::from_str(answer.get()).ok(),
            Err(error) => {
                unread(method, &error);
                None
            }
        }
    }
}

fn unread(method: &str, error: &super::ErrorBody) {
    crate::log::error(
        "the payment history couldn't be read or written",
        json!({ "method": method, "code": error.code }),
    );
}

/// What a sweep reads of a pending row's `metadata`, its text, as
/// `rowMetadata` parses it: the fields of a send written before the journal
/// (`sentFields`: a `txFrom` text and a `txNonce` that is a safe integer, not
/// below 0) and a sighting. None for a row of an intent, whose payment stays
/// `pending` until the tracker ends it (design 0022), and for one that has
/// neither.
fn unjournaled(metadata: &Value) -> Option<Unjournaled> {
    let text = metadata.as_str().filter(|text| !text.is_empty())?;
    unjournaled_of(&fc_json::parse(text).ok()?)
}

/// [`unjournaled`], of metadata parsed: a record's, as the store reads it
/// back in a write's own transaction.
pub fn unjournaled_of(metadata: &JsValue) -> Option<Unjournaled> {
    const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
    if crate::payments::names_intent(Some(metadata)) {
        return None;
    }
    let from = metadata.get("txFrom").and_then(JsValue::as_str);
    let nonce = match metadata.get("txNonce") {
        Some(JsValue::Number(nonce))
            if nonce.fract() == 0.0 && (0.0..=MAX_SAFE_INTEGER).contains(nonce) =>
        {
            Some(*nonce as u64)
        }
        _ => None,
    };
    let seen = match metadata.get("txDroppedSeenAt") {
        None => Sighting::None,
        Some(JsValue::Number(at)) if at.is_finite() => Sighting::At(*at),
        Some(_) => Sighting::Other,
    };
    let sent = from
        .zip(nonce)
        .map(|(from, nonce)| (from.to_owned(), nonce));
    (sent.is_some() || seen != Sighting::None).then_some(Unjournaled { sent, seen })
}

fn has_receipt(row: &Value) -> bool {
    row["status"] == "confirmed" || row["status"] == "failed"
}

fn intent_of(row: &Value) -> Option<&str> {
    row["metadata"]["intentId"].as_str()
}

/// `record`'s row, naming `hash`, with `metadata` and the core's own members
/// for its operation.
fn entry(record: &Record, hash: &str, metadata: &Value) -> Value {
    let row = Derived::of(record);
    let mut metadata = metadata.clone();
    for (name, value) in row.metadata {
        metadata[name] = json!(value);
    }
    json!({
        "kind": row.kind,
        "chainId": record.chain_id,
        "txHash": hash,
        "fromAddress": row.from.as_ref().map(checksum_address),
        "toAddress": row.to.as_ref().map(checksum_address),
        "asset": row.asset.as_ref().map(checksum_address),
        "amount": row.amount.to_decimal(),
        "origin": record.origin,
        "metadata": metadata,
    })
}

/// The operation a journal's key names (design 0025, "The row").
#[derive(Debug, PartialEq, Eq)]
enum Operation {
    /// A send: no key, or one of no Safe's.
    Send,
    /// A Safe's execution, `safe-exec:<chain>:<safeTxHash>`: the hash, where
    /// the key has one of its payment's chain.
    Execution(Option<String>),
    /// A Safe's deployment, `safe-deploy:<chain>:<address>`: the Safe, where
    /// the key has one of its payment's chain.
    Deployment(Option<[u8; 20]>),
}

impl Operation {
    /// As `safe/core-sends.js` `execIntentKey` and `safe/core-accounts.js`
    /// `deployIntentKey` write the keys: the chain in decimal, the hash and
    /// the address in lowercase.
    fn of(record: &Record) -> Operation {
        let Some(key) = record.key.as_deref() else {
            return Operation::Send;
        };
        let chain_id = record.chain_id;
        if let Some(rest) = key.strip_prefix("safe-exec:") {
            let hash = named(rest, chain_id).filter(|name| lower_hex(name, 64));
            return Operation::Execution(hash.map(str::to_owned));
        }
        if let Some(rest) = key.strip_prefix("safe-deploy:") {
            let safe = named(rest, chain_id).filter(|name| lower_hex(name, 40));
            return Operation::Deployment(safe.and_then(|safe| parse_address(safe).ok()));
        }
        Operation::Send
    }
}

/// The Safe a deployment's key names, read as [`Operation::of`] reads it:
/// none for a payment of another operation, or a key in another form or of
/// another chain.
pub(super) fn deployed(record: &Record) -> Option<[u8; 20]> {
    match Operation::of(record) {
        Operation::Deployment(safe) => safe,
        _ => None,
    }
}

/// What a key's `<chain>:<name>` names, where the chain is `chain_id`.
fn named(rest: &str, chain_id: u64) -> Option<&str> {
    let (chain, name) = rest.split_once(':')?;
    (chain == chain_id.to_string()).then_some(name)
}

/// Whether `name` is `0x` and `digits` lowercase hex digits.
fn lower_hex(name: &str, digits: usize) -> bool {
    name.strip_prefix("0x").is_some_and(|hex| {
        hex.len() == digits && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// What a payment's row says it is: only what is read from the journal, each
/// address of 20 bytes, the amount below 2^256.
struct Derived {
    kind: String,
    from: Option<[u8; 20]>,
    to: Option<[u8; 20]>,
    asset: Option<[u8; 20]>,
    amount: U256,
    /// The core's own members of the row's metadata, for a Safe's payment.
    metadata: Vec<(&'static str, String)>,
}

impl Derived {
    /// By the payment's operation, from its latest transaction's bytes and
    /// its journal's key and sender:
    /// - a send pays what its bytes pay, from its sender;
    /// - a Safe's execution pays what the call it carries pays, from the
    ///   Safe, which its transaction calls;
    /// - a Safe's deployment pays nothing, from its executor, to the Safe.
    fn of(record: &Record) -> Derived {
        let payment = record.payment().ok();
        let sender = parse_address(&record.sender).ok();
        let checksummed = |address: &[u8; 20]| checksum_address(address);
        match Operation::of(record) {
            Operation::Send => {
                let paid = payment.and_then(Payment::paid);
                let value = payment.map(|payment| payment.value);
                let mut row = Derived::paying(record.kind.clone(), sender, paid);
                // A new contract's value.
                row.amount = paid.map(|paid| paid.amount).or(value).unwrap_or_default();
                row
            }
            Operation::Execution(hash) => {
                let safe = payment.and_then(|payment| payment.to);
                let paid = payment.and_then(|payment| executed(&payment.data));
                let mut row = Derived::paying("safe-send".to_owned(), safe, paid);
                row.metadata = [
                    ("safeAddress", safe.as_ref().map(checksummed)),
                    ("safeTxHash", hash),
                    ("executor", sender.as_ref().map(checksummed)),
                ]
                .into_iter()
                .filter_map(|(name, value)| Some((name, value?)))
                .collect();
                row
            }
            Operation::Deployment(safe) => Derived {
                kind: "safe-deploy".to_owned(),
                from: sender,
                to: safe,
                asset: None,
                amount: U256::ZERO,
                metadata: [
                    ("safeAddress", safe.as_ref().map(checksummed)),
                    ("executor", sender.as_ref().map(checksummed)),
                ]
                .into_iter()
                .filter_map(|(name, value)| Some((name, value?)))
                .collect(),
            },
        }
    }

    /// A row of `kind` from `from`, paying what `paid` says, or nothing known.
    fn paying(kind: String, from: Option<[u8; 20]>, paid: Option<Paid>) -> Derived {
        Derived {
            kind,
            from,
            to: paid.map(|paid| paid.to),
            asset: paid.and_then(|paid| paid.token),
            amount: paid.map(|paid| paid.amount).unwrap_or_default(),
            metadata: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: &str = "0x9858effd232b4033e47d90003d41ec34ecaeda94";
    const SAFE: [u8; 20] = [0x5a; 20];
    const SHOP: [u8; 20] = [0xab; 20];
    const TOKEN: [u8; 20] = [0xcd; 20];
    const HASH: &str = "0x5f00b8a529a515f5873c2681143cdc725b238042cdfba5a2a4cac70cc41b2d31";

    /// A held payment as the journal's view has it: its context `context`,
    /// its latest transaction to `to` with `value` and `data`.
    fn record(context: Value, to: Option<[u8; 20]>, value: u64, data: &[u8]) -> Record {
        let view = json!({
            "intentId": "payment-0", "chainId": 100, "sender": SENDER, "nonce": 7,
            "hash": HASH, "createdAt": 1, "handoffCount": 1, "context": context,
            "fields": {
                "to": to.map(|to| fc_evm::to_hex(&to)), "value": value.to_string(),
                "gasLimit": "90000", "maxFeePerGas": "30", "maxPriorityFeePerGas": "2",
                "data": fc_evm::to_hex(data),
            },
        });
        Record::of(&fc_json::parse(&view.to_string()).unwrap(), None).unwrap()
    }

    fn transfer(to: &[u8; 20], amount: u64) -> Vec<u8> {
        let mut data = vec![0xa9, 0x05, 0x9c, 0xbb];
        data.extend([0; 12]);
        data.extend(to);
        data.extend(U256::from_u64(amount).to_be_bytes());
        data
    }

    fn execution(to: &[u8; 20], value: u64, data: &[u8]) -> Vec<u8> {
        fc_safe::exec_call(to, &U256::from_u64(value), data, &[0x11; 65])
    }

    /// The row's members but its metadata, and its metadata.
    fn row_of(record: &Record) -> (Value, Value) {
        let mut row = entry(record, HASH, &json!({ "intentId": "payment-0" }));
        let metadata = row.as_object_mut().unwrap().remove("metadata").unwrap();
        (row, metadata)
    }

    fn checksummed(address: &[u8; 20]) -> Value {
        json!(checksum_address(address))
    }

    /// What a sweep reads of a pending row's metadata on desktop, as
    /// `rowMetadata` and `sentFields` read it.
    #[test]
    fn a_row_without_an_intent_names_its_sender_and_nonce() {
        let read = |metadata: Value| unjournaled(&metadata);
        let sent = |nonce| Some((SENDER.to_owned(), nonce));
        let of = |text: &str| read(json!(text));
        let from = format!(r#""txFrom":"{SENDER}""#);
        assert_eq!(
            of(&format!("{{{from},\"txNonce\":7}}")),
            Some(Unjournaled {
                sent: sent(7),
                seen: Sighting::None
            })
        );
        // JSON's numbers: 7.0 is 7, and -0 is 0.
        for (nonce, expected) in [
            ("7.0", 7),
            ("-0", 0),
            ("9007199254740991", 9_007_199_254_740_991),
        ] {
            let text = format!("{{{from},\"txNonce\":{nonce}}}");
            assert_eq!(of(&text).unwrap().sent, sent(expected), "{nonce}");
        }
        // No safe integer of at least 0, or no sender: no send to look at.
        for nonce in ["-1", "7.5", "9007199254740992", "1e400", "\"7\"", "null"] {
            let text = format!("{{{from},\"txNonce\":{nonce}}}");
            assert_eq!(of(&text), None, "{nonce}");
            let text = format!("{{{from},\"txNonce\":{nonce},\"txDroppedSeenAt\":5}}");
            let seen = Some(Unjournaled {
                sent: None,
                seen: Sighting::At(5.0),
            });
            assert_eq!(of(&text), seen, "{nonce}");
        }
        assert_eq!(of(r#"{"txFrom":7,"txNonce":7}"#), None);
        assert_eq!(of(r#"{"txNonce":7}"#), None);
        // A sighting: a finite number, or anything else that is there.
        let seen = |text: &str| {
            of(&format!(
                "{{{from},\"txNonce\":7,\"txDroppedSeenAt\":{text}}}"
            ))
            .unwrap()
            .seen
        };
        assert_eq!(seen("1790000030000"), Sighting::At(1_790_000_030_000.0));
        assert_eq!(seen("-2.5"), Sighting::At(-2.5));
        for other in ["null", "\"1790000030000\"", "1e400", "{}"] {
            assert_eq!(seen(other), Sighting::Other, "{other}");
        }
        // The last of a duplicate, as `JSON.parse` keeps it.
        assert_eq!(seen("1,\"txDroppedSeenAt\":2"), Sighting::At(2.0));
        // A row of an intent stays pending until its payment ends; metadata
        // that isn't a JSON object has nothing to look at.
        let intent = format!("{{\"intentId\":\"payment-0\",{from},\"txNonce\":7}}");
        assert_eq!(of(&intent), None);
        let unnamed = format!("{{\"intentId\":null,{from},\"txNonce\":7}}");
        assert_eq!(of(&unnamed).unwrap().sent, sent(7));
        for text in ["", "no JSON", "[7]", "7", "null"] {
            assert_eq!(of(text), None, "{text}");
        }
        assert_eq!(read(json!(7)), None);
        assert_eq!(read(Value::Null), None);
    }

    #[test]
    fn a_send_pays_what_its_bytes_pay() {
        let context = json!({ "kind": "dapp-send", "origin": "https://shop.example" });
        let (row, metadata) = row_of(&record(context.clone(), Some(SHOP), 5, &[]));
        assert_eq!(
            row,
            json!({
                "kind": "dapp-send", "chainId": 100, "txHash": HASH,
                "fromAddress": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
                "toAddress": checksummed(&SHOP), "asset": null, "amount": "5",
                "origin": "https://shop.example",
            })
        );
        assert_eq!(metadata, json!({ "intentId": "payment-0" }));
        let (row, _) = row_of(&record(context, Some(TOKEN), 0, &transfer(&SHOP, 7)));
        assert_eq!(
            (&row["toAddress"], &row["asset"], &row["amount"]),
            (&checksummed(&SHOP), &checksummed(&TOKEN), &json!("7"))
        );
        // A key of no Safe's names a send, of the journal's kind.
        let keyed = json!({ "kind": "wallet-send", "key": "order-1" });
        let (row, metadata) = row_of(&record(keyed, None, 9, &[0x60]));
        assert_eq!(
            (&row["kind"], &row["toAddress"], &row["amount"]),
            (&json!("wallet-send"), &Value::Null, &json!("9"))
        );
        assert_eq!(metadata, json!({ "intentId": "payment-0" }));
    }

    #[test]
    fn an_execution_pays_what_its_call_pays_from_the_safe() {
        let safe_tx_hash = format!("0x{}", "e1".repeat(32));
        let key = format!("safe-exec:100:{safe_tx_hash}");
        let context = json!({ "kind": "safe-send", "key": key, "origin": "https://dapp.example" });
        let call = execution(&TOKEN, 0, &transfer(&SHOP, 1_500_000));
        let (row, metadata) = row_of(&record(context.clone(), Some(SAFE), 0, &call));
        assert_eq!(
            row,
            json!({
                "kind": "safe-send", "chainId": 100, "txHash": HASH,
                "fromAddress": checksummed(&SAFE), "toAddress": checksummed(&SHOP),
                "asset": checksummed(&TOKEN), "amount": "1500000",
                "origin": "https://dapp.example",
            })
        );
        assert_eq!(
            metadata,
            json!({
                "intentId": "payment-0", "safeAddress": checksummed(&SAFE),
                "safeTxHash": safe_tx_hash,
                "executor": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
            })
        );
        let coins = execution(&SHOP, 42, &[]);
        let (row, _) = row_of(&record(context.clone(), Some(SAFE), 0, &coins));
        assert_eq!(
            (&row["toAddress"], &row["asset"], &row["amount"]),
            (&checksummed(&SHOP), &Value::Null, &json!("42"))
        );
        // Calldata that carries no call says nothing of what is paid: no
        // `execTransaction`, one cut short after four words `(to, 5, 96, 0)`,
        // and one whose `data` argument is among its head's words.
        let mut short = fc_safe::EXEC_TRANSACTION_SELECTOR.to_vec();
        short.extend([0; 12]);
        short.extend(SHOP);
        for word in [5, 96, 0] {
            short.extend(U256::from_u64(word).to_be_bytes());
        }
        let mut overlapping = execution(&SHOP, 5, &[]);
        overlapping[4 + 64..4 + 96].copy_from_slice(&U256::from_u64(96).to_be_bytes());
        for (case, data) in [
            ("a transfer", transfer(&SHOP, 1)),
            ("cut short", short),
            ("overlapping", overlapping),
        ] {
            let (row, metadata) = row_of(&record(context.clone(), Some(SAFE), 0, &data));
            assert_eq!(
                (&row["toAddress"], &row["asset"], &row["amount"]),
                (&Value::Null, &Value::Null, &json!("0")),
                "{case}"
            );
            assert_eq!(row["fromAddress"], checksummed(&SAFE), "{case}");
            assert_eq!(metadata["safeTxHash"], json!(safe_tx_hash), "{case}");
        }
        // A key that isn't as main writes it, or of another chain, names no
        // hash.
        for key in [
            format!("safe-exec:1:{safe_tx_hash}"),
            format!("safe-exec:0100:{safe_tx_hash}"),
            format!("safe-exec:100:{}", safe_tx_hash.to_uppercase()),
            format!("safe-exec:100:{}", &safe_tx_hash[..64]),
            "safe-exec:100".to_owned(),
        ] {
            let context = json!({ "kind": "safe-send", "key": key });
            let (row, metadata) = row_of(&record(context, Some(SAFE), 0, &coins));
            assert_eq!(row["kind"], "safe-send", "{key}");
            assert_eq!(row["fromAddress"], checksummed(&SAFE), "{key}");
            assert_eq!(metadata.get("safeTxHash"), None, "{key}");
        }
    }

    #[test]
    fn a_deployment_pays_nothing_to_the_safe() {
        let key = format!("safe-deploy:100:{}", fc_evm::to_hex(&SAFE));
        let context = json!({ "kind": "safe-deploy", "key": key });
        let factory = [0xfa; 20];
        let (row, metadata) = row_of(&record(context, Some(factory), 0, &[0x16, 0x88]));
        assert_eq!(
            row,
            json!({
                "kind": "safe-deploy", "chainId": 100, "txHash": HASH,
                "fromAddress": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
                "toAddress": checksummed(&SAFE), "asset": null, "amount": "0",
                "origin": null,
            })
        );
        assert_eq!(
            metadata,
            json!({
                "intentId": "payment-0", "safeAddress": checksummed(&SAFE),
                "executor": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
            })
        );
        for key in [
            format!("safe-deploy:100:{}", checksum_address(&SAFE)),
            format!("safe-deploy:5:{}", fc_evm::to_hex(&SAFE)),
            "safe-deploy:100:0x5a".to_owned(),
        ] {
            let context = json!({ "kind": "safe-deploy", "key": key });
            let (row, metadata) = row_of(&record(context, Some(factory), 0, &[]));
            assert_eq!(
                (&row["kind"], &row["toAddress"], &row["amount"]),
                (&json!("safe-deploy"), &Value::Null, &json!("0")),
                "{key}"
            );
            assert_eq!(metadata.get("safeAddress"), None, "{key}");
        }
    }
}
