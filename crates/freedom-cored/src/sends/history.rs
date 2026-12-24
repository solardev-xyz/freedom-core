//! A payment's row in the history (design 0022; `tx-recorder.js`): one for
//! each payment, whichever of its transactions went out. A row that can't be
//! written is logged and left out: the payment itself has gone out.

use std::collections::BTreeSet;

use fc_evm::{checksum_address, parse_address};
use fc_sends::waiting::Attention;
use serde_json::{Value, json};

use super::held::{Look, Payment, Record};
use super::{Hold, Sent};

/// How far back a payment's row is looked for (`ROW_LOOKBACK`).
const LOOK_BACK: u32 = 500;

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
    /// The row's id.
    pub fn write_history(&mut self, sent: &Sent, outcome: &str) -> Option<i64> {
        let record = &sent.record;
        let row = if sent.earlier {
            self.row_of(record, Some(&record.kind))
        } else {
            None
        };
        let row = match row {
            Some(row) => {
                let mut metadata = row["metadata"].clone();
                metadata["outcome"] = json!(outcome);
                let patch = json!({ "txHash": sent.hash, "metadata": metadata });
                self.update_history(&row["id"], &patch)
            }
            None => {
                let mut metadata = json!({ "intentId": record.intent, "outcome": outcome });
                if let Some(Asset { symbol, decimals }) = &sent.asset {
                    metadata["symbol"] = json!(symbol);
                    metadata["decimals"] = json!(decimals);
                }
                self.append_history(entry(record, &sent.hash, &metadata))
            }
        }?;
        let id = row["id"].as_i64()?;
        self.notes.out.push(Row {
            id,
            chain_id: record.chain_id,
            hash: sent.hash.clone(),
            created_at: row["createdAt"].as_u64().unwrap_or_default(),
        });
        Some(id)
    }

    /// How `record`'s payment ended, in its row (`recordSettlement`): `label`
    /// at the finalized block `block`, by the transaction `hash` where one of
    /// its own was mined. A payment without a row gets one now, so that none
    /// that happened is missing.
    pub fn write_settlement(
        &mut self,
        record: &Record,
        label: &str,
        hash: Option<&str>,
        block: u64,
    ) {
        let status = match label {
            "paid" => "confirmed",
            "closed" => "unconfirmed",
            // `failed` and `taken`.
            label => label,
        };
        let row = self
            .row_of(record, None)
            .or_else(|| self.add_row(record, &json!({ "intentId": record.intent })));
        let Some(row) = row else {
            return;
        };
        let mut metadata = row["metadata"].clone();
        metadata["intentId"] = json!(record.intent);
        metadata["finality"] = json!({ "label": label, "block": block });
        let patch = json!({ "status": status, "txHash": hash, "metadata": metadata });
        self.update_history(&row["id"], &patch);
    }

    /// Gives every held payment that may be out a row, if it has none: iOS can
    /// end the app before one is written, and a payment that isn't in the
    /// history is paid again. `broadcasting` get theirs as that ends.
    pub fn add_missing_rows(&mut self, broadcasting: &[String]) {
        let held = match self.intents.own_state(self.clocks.wall_ms) {
            Ok((intents, _)) => intents.held(),
            Err(_) => return,
        };
        if held.is_empty() {
            return;
        }
        let Some(recent) = self.recent(&json!({ "limit": LOOK_BACK })) else {
            return;
        };
        let known: BTreeSet<&str> = recent.iter().filter_map(intent_of).collect();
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

    /// The payments whose receipt the history has.
    pub fn receipts(&mut self) -> BTreeSet<String> {
        let recent = self.recent(&json!({ "limit": LOOK_BACK }));
        // As the reference shows them (`receiptsByIntent`).
        let mined = |row: &&Value| row["status"] == "confirmed" || row["status"] == "failed";
        let mined = recent.iter().flatten().filter(mined);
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

    /// The row that names `record`'s payment, of `kind` where that is known.
    fn row_of(&mut self, record: &Record, kind: Option<&str>) -> Option<Value> {
        let mut filters = json!({ "chainId": record.chain_id, "limit": LOOK_BACK });
        if let Some(kind) = kind {
            filters["kind"] = json!(kind);
        }
        self.recent(&filters)?
            .into_iter()
            .find(|row| intent_of(row) == Some(&record.intent))
    }

    /// A row for `record`'s payment as it was made, whose end isn't known.
    fn add_row(&mut self, record: &Record, metadata: &Value) -> Option<Value> {
        let mut entry = entry(record, &record.hash, metadata);
        entry["createdAt"] = json!(record.created_at);
        self.append_history(entry)
    }

    fn recent(&mut self, filters: &Value) -> Option<Vec<Value>> {
        let mut recent =
            self.read_history("payments.get_recent", &json!({ "filters": filters }))?;
        match recent["payments"].take() {
            Value::Array(rows) => Some(rows),
            _ => None,
        }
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
                crate::log::error(
                    "the payment history couldn't be read or written",
                    json!({ "method": method, "code": error.code }),
                );
                None
            }
        }
    }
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
