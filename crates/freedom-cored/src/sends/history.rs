//! A payment's row in the history (design 0022; `tx-recorder.js`): one for
//! each payment, whichever of its transactions went out. A row that can't be
//! written is logged and left out: the payment itself has gone out.

use fc_evm::{checksum_address, parse_address};
use serde_json::{Value, json};

use super::{Hold, Sent};

/// How far back a resend looks for its payment's row (`ROW_LOOKBACK`).
const LOOK_BACK: u32 = 500;

/// How the app shows what is paid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub symbol: String,
    pub decimals: u8,
}

impl Hold<'_> {
    /// Writes `sent`'s row, or the hash and the outcome to the one it has.
    /// The row's id.
    pub fn write_history(&mut self, sent: &Sent, outcome: &str) -> Option<i64> {
        let row = match self.row(sent) {
            Some(row) => {
                let mut metadata = row["metadata"].clone();
                metadata["outcome"] = json!(outcome);
                self.history(
                    "payments.update",
                    &json!({
                        "id": row["id"],
                        "patch": { "txHash": sent.hash, "metadata": metadata },
                    }),
                )
            }
            None => self.history("payments.append", &json!({ "entry": entry(sent, outcome) })),
        };
        row.and_then(|row| row["payment"]["id"].as_i64())
    }

    /// The row an earlier handoff of `sent`'s payment wrote.
    fn row(&mut self, sent: &Sent) -> Option<Value> {
        if !sent.earlier {
            return None;
        }
        let filters = json!({
            "chainId": sent.record.chain_id, "kind": sent.record.kind, "limit": LOOK_BACK,
        });
        let mut recent = self.history("payments.get_recent", &json!({ "filters": filters }))?;
        recent["payments"]
            .as_array_mut()?
            .iter_mut()
            .find(|row| row["metadata"]["intentId"] == sent.record.intent.as_str())
            .map(Value::take)
    }

    fn history(&mut self, method: &str, params: &Value) -> Option<Value> {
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

fn entry(sent: &Sent, outcome: &str) -> Value {
    let record = &sent.record;
    let payment = record.payment().ok();
    let paid = payment.and_then(super::held::Payment::paid);
    let value = payment.map(|payment| payment.value);
    let mut metadata = json!({ "intentId": record.intent, "outcome": outcome });
    if let Some(Asset { symbol, decimals }) = &sent.asset {
        metadata["symbol"] = json!(symbol);
        metadata["decimals"] = json!(decimals);
    }
    json!({
        "kind": record.kind,
        "chainId": record.chain_id,
        "txHash": sent.hash,
        "fromAddress": parse_address(&record.sender).ok().map(|from| checksum_address(&from)),
        "toAddress": paid.map(|paid| checksum_address(&paid.to)),
        "asset": paid.and_then(|paid| paid.token).map(|token| checksum_address(&token)),
        "amount": paid.map(|paid| paid.amount).or(value).map_or("0".to_owned(), |a| a.to_decimal()),
        "origin": record.origin,
        "metadata": metadata,
    })
}
