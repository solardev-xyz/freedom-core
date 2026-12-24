//! A payment's row in the history (design 0022; `tx-recorder.js`): one for
//! each payment, whichever of its transactions went out. A row that can't be
//! written is logged and left out: the payment itself has gone out.

use std::collections::BTreeSet;

use fc_evm::{checksum_address, parse_address};
use fc_json::JsValue;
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: i64,
    pub chain_id: u64,
    pub hash: String,
    pub created_at: u64,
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
            None => self.append_history(entry(record, &sent.hash, &metadata)),
        }?;
        let id = row["id"].as_i64()?;
        if waits {
            self.notes.out.push(Row {
                id,
                chain_id: record.chain_id,
                hash: sent.hash.clone(),
                created_at: row["createdAt"].as_u64().unwrap_or_default(),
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
    pub fn pending_rows(&mut self, since: u64) -> Vec<Row> {
        let answer = self.read_history("payments.pending", &json!({}));
        let rows = answer
            .as_ref()
            .and_then(|answer| answer["payments"].as_array());
        let row = |row: &Value| {
            Some(Row {
                id: row["id"].as_i64()?,
                chain_id: row["chain_id"].as_u64()?,
                hash: row["tx_hash"].as_str()?.to_owned(),
                created_at: row["created_at"].as_u64().unwrap_or_default(),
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
        let mut entry = entry(record, &record.hash, metadata);
        entry["createdAt"] = json!(record.created_at);
        self.append_history(entry)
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
            .request(method, Some(&params), self.clocks.wall_ms, room)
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

fn has_receipt(row: &Value) -> bool {
    row["status"] == "confirmed" || row["status"] == "failed"
}

fn intent_of(row: &Value) -> Option<&str> {
    row["metadata"]["intentId"].as_str()
}

fn entry(record: &Record, hash: &str, metadata: &Value) -> Value {
    let payment = record.payment().ok();
    let paid = payment.and_then(Payment::paid);
    let value = payment.map(|payment| payment.value);
    json!({
        "kind": record.kind,
        "chainId": record.chain_id,
        "txHash": hash,
        "fromAddress": parse_address(&record.sender).ok().map(|from| checksum_address(&from)),
        "toAddress": paid.map(|paid| checksum_address(&paid.to)),
        "asset": paid.and_then(|paid| paid.token).map(|token| checksum_address(&token)),
        "amount": paid.map(|paid| paid.amount).or(value).map_or("0".to_owned(), |a| a.to_decimal()),
        "origin": record.origin,
        "metadata": metadata,
    })
}
