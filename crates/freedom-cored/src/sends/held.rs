//! The held payments, as the app sees them (design 0022, "Held payments"),
//! read from the journal.

use fc_evm::{U256, checksum_address, parse_address, parse_bytes, parse_unsigned, to_hex};
use fc_json::JsValue;
use fc_protocol::error::ErrorBody;
use fc_sends::fees::Fees;
use fc_sends::paid::{Paid, paid};
use fc_sends::waiting::{self, Held, May, Standing};
use fc_wallet_state::intents::{HeldKey, Intents};
use serde_json::{Value, json};

use super::{Account, Hold, invalid, not_offered, object, text};
use crate::accounts::SignerKind;

/// `send.list`'s page, when the request names no `limit`, and the most it may
/// name.
const PAGE: usize = 50;
const MAX_PAGE: usize = 100;

/// What a page holds at most, in bytes of the journal's own summaries, which
/// these are smaller than.
const PAGE_BYTES: usize = 512 * 1024;

/// What of a payment's data says what it pays: a `transfer`'s call.
const TRANSFER_BYTES: usize = 68;

/// A held payment, as the journal has it: its latest transaction.
pub struct Record {
    pub intent: String,
    pub chain_id: u64,
    /// In lowercase.
    pub sender: String,
    pub nonce: u64,
    /// The account it was signed for.
    pub index: Option<u32>,
    pub kind: String,
    pub origin: Option<String>,
    /// How often it was handed over.
    pub handoffs: u64,
    payment: Option<Payment>,
}

/// What a transaction does, but for its account and its nonce.
#[derive(Clone)]
pub struct Payment {
    pub to: Option<[u8; 20]>,
    pub value: U256,
    pub data: Vec<u8>,
    gas_limit: String,
    pub fees: Fees,
}

impl Payment {
    /// `fields`, as the journal's views have them, and `data`.
    fn of(fields: &JsValue, data: &str) -> Option<Payment> {
        let text = |name| fields.get(name).and_then(JsValue::as_str);
        let amount = |name| parse_unsigned(text(name)?);
        Some(Payment {
            to: text("to").and_then(|to| parse_address(to).ok()),
            value: amount("value")?,
            data: parse_bytes(data, "data").ok()?,
            gas_limit: text("gasLimit")?.to_owned(),
            fees: match amount("gasPrice") {
                Some(gas_price) => Fees::Legacy { gas_price },
                None => Fees::Dynamic {
                    max_fee: amount("maxFeePerGas")?,
                    tip: amount("maxPriorityFeePerGas")?,
                },
            },
        })
    }

    /// What it pays, and to whom. None for a new contract.
    pub fn paid(&self) -> Option<Paid> {
        self.to.map(|to| paid(&to, &self.value, &self.data))
    }
}

impl Record {
    /// A view of the journal's: `get`'s, or a summary with the payment's
    /// `data` beside it.
    fn of(view: &JsValue, data: Option<&str>) -> Option<Record> {
        let member = |name| view.get(name);
        let number = |value: Option<&JsValue>| match value {
            Some(JsValue::Number(n)) if *n >= 0.0 => Some(*n as u64),
            _ => None,
        };
        let context = member("context");
        let of_context = |name| context.and_then(|context| context.get(name));
        let fields = member("fields");
        let data = data.or_else(|| fields?.get("data")?.as_str());
        Some(Record {
            intent: member("intentId")?.as_str()?.to_owned(),
            chain_id: number(member("chainId"))?,
            sender: member("sender")?.as_str()?.to_owned(),
            nonce: number(member("nonce"))?,
            index: number(of_context("walletIndex")).and_then(|index| u32::try_from(index).ok()),
            kind: of_context("kind")
                .and_then(JsValue::as_str)
                .unwrap_or("wallet-send")
                .to_owned(),
            origin: of_context("origin")
                .and_then(JsValue::as_str)
                .map(str::to_owned),
            handoffs: number(member("handoffCount"))?,
            payment: fields
                .zip(data)
                .and_then(|(fields, data)| Payment::of(fields, data)),
        })
    }

    pub fn account(&self) -> Account {
        (self.chain_id, self.sender.clone())
    }

    /// Its transaction's payment. The journal keeps none of one it can't
    /// read, which only another program could have written.
    pub fn payment(&self) -> Result<&Payment, ErrorBody> {
        self.payment.as_ref().ok_or_else(not_offered)
    }

    /// `sign.transaction`'s `tx` for `payment` at its own nonce, with `fees`.
    pub fn transaction(&self, payment: &Payment, fees: &Fees) -> Value {
        let mut tx = fees_json(fees);
        tx["type"] = json!(match fees {
            Fees::Legacy { .. } => 0,
            Fees::Dynamic { .. } => 2,
        });
        tx["chain_id"] = json!(self.chain_id.to_string());
        tx["nonce"] = json!(self.nonce.to_string());
        tx["gas_limit"] = json!(payment.gas_limit);
        tx["to"] = json!(payment.to.map(|to| to_hex(&to)));
        tx["value"] = json!(payment.value.to_decimal());
        tx["data"] = json!(to_hex(&payment.data));
        tx
    }
}

/// Fees as the methods take and answer them: `sign.transaction`'s members.
pub fn fees_json(fees: &Fees) -> Value {
    match fees {
        Fees::Legacy { gas_price } => json!({ "gas_price": gas_price.to_decimal() }),
        Fees::Dynamic { max_fee, tip } => json!({
            "max_fee_per_gas": max_fee.to_decimal(),
            "max_priority_fee_per_gas": tip.to_decimal(),
        }),
    }
}

pub fn parse_fees(value: &Value) -> Result<Fees, ErrorBody> {
    let quantity = |fields: &serde_json::Map<String, Value>, name| {
        parse_unsigned(text(fields, name)?)
            .ok_or_else(|| invalid(format!("fees.{name}: not a quantity")))
    };
    if value.get("gas_price").is_some() {
        let fields = object(value, &["gas_price"], &[])?;
        let gas_price = quantity(fields, "gas_price")?;
        return Ok(Fees::Legacy { gas_price });
    }
    let fields = object(value, &["max_fee_per_gas", "max_priority_fee_per_gas"], &[])?;
    Ok(Fees::Dynamic {
        max_fee: quantity(fields, "max_fee_per_gas")?,
        tip: quantity(fields, "max_priority_fee_per_gas")?,
    })
}

/// Today's fees, from the chain thread's answer to a quote. None if there is
/// no quote: a replacement can do without.
pub fn quoted(payload: &[u8]) -> Option<Fees> {
    let quote = crate::eip1193::read_outcome(payload, false).ok()?;
    let amount = |name| parse_unsigned(quote.get(name)?.as_str()?);
    match quote.get("type")?.as_str()? {
        "legacy" => Some(Fees::Legacy {
            gas_price: amount("gasPrice")?,
        }),
        _ => Some(Fees::Dynamic {
            max_fee: amount("maxFeePerGas")?,
            tip: amount("maxPriorityFeePerGas")?,
        }),
    }
}

impl Hold<'_> {
    /// The held payment `intent`, or the journal's refusal for one it doesn't
    /// have or hold.
    pub fn record(&mut self, intent: &str) -> Result<Record, ErrorBody> {
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms)?;
        let refused =
            |code: &str, message: &str| Err(invalid(message).with_data(json!({ "code": code })));
        let Some(view) = intents.get(intent) else {
            return refused("INTENT_UNKNOWN", "Unknown payment");
        };
        if view.get("state").and_then(JsValue::as_str) != Some("held") {
            return refused("INTENT_NOT_HELD", "This payment no longer waits");
        }
        Record::of(&view, None).ok_or_else(crate::vault::internal)
    }

    /// Whether the user may do what `which` names with `intent` now.
    pub fn offered(
        &mut self,
        intent: &str,
        broadcasting: &[String],
        which: impl Fn(&May) -> bool,
    ) -> Result<(), ErrorBody> {
        let record = self.record(intent)?;
        let signable = self.signable(&record);
        let (intents, run) = self.intents.own_state(self.clocks.wall_ms)?;
        let run = run.to_string();
        let standing = intents
            .summary(intent)
            .map(|summary| standing(intents, &run, &record, &summary, broadcasting, signable));
        match standing {
            Some(standing) if which(&standing.may) => Ok(()),
            _ => Err(not_offered()),
        }
    }

    /// Whether the wallet still has the account that signed `record`: an
    /// address it can't derive while it is locked is taken to be the same.
    fn signable(&self, record: &Record) -> bool {
        let signer = record.index.and_then(|index| {
            let records = self.approvals.account_records()?;
            records.signer(Some(self.state), index).ok()
        });
        signer.is_some_and(|signer| {
            signer.kind == SignerKind::Vault
                && signer
                    .address
                    .is_none_or(|address| to_hex(&address) == record.sender)
        })
    }
}

/// Where `record` stands. `summary` is the journal's own of it.
fn standing(
    intents: &Intents,
    run: &str,
    record: &Record,
    summary: &JsValue,
    broadcasting: &[String],
    signable: bool,
) -> Standing {
    let last = summary
        .get("lastHandoff")
        .filter(|last| !matches!(last, JsValue::Null))
        .map(|last| last.get("outcome").filter(|o| o.get("outcome").is_some()));
    let class = last
        .flatten()
        .and_then(|outcome| outcome.get("reasonClass"))
        .and_then(JsValue::as_str);
    let last = last.map(|outcome| waiting::Handoff {
        outcome: match outcome
            .and_then(|o| o.get("outcome"))
            .and_then(JsValue::as_str)
        {
            Some("sent") => Some(waiting::Outcome::Sent),
            Some("rejected") => Some(waiting::Outcome::Rejected),
            Some("not_sent") => Some(waiting::Outcome::NotSent),
            Some(_) => Some(waiting::Outcome::Uncertain),
            // Its broadcast is out; or it has ended and that couldn't be
            // written, so the payment may be out.
            None if broadcasting.contains(&record.intent) => None,
            None => Some(waiting::Outcome::Uncertain),
        },
        class,
    });
    waiting::standing(&Held {
        last,
        handoffs: record.handoffs,
        possibly_sent: summary.get("possiblySent").is_some_and(JsValue::truthy),
        earlier_out: intents.may_be_out(&record.intent, 1),
        seen: None,
        receipt: false,
        unconfirmed: None,
        voidable: intents.void_refusal(&record.intent, run) == Some(None),
        signable,
    })
}

/// `send.list { limit?, cursor? }`: a page of the held payments, by chain,
/// account and nonce, each with where it stands.
pub fn list(
    hold: &mut Hold<'_>,
    params: &Value,
    broadcasting: &[String],
) -> Result<Value, ErrorBody> {
    let fields = object(params, &[], &["limit", "cursor"])?;
    let limit = match fields.get("limit") {
        None => PAGE,
        Some(limit) => limit
            .as_u64()
            .and_then(|limit| usize::try_from(limit).ok())
            .filter(|limit| (1..=MAX_PAGE).contains(limit))
            .ok_or_else(|| invalid("limit: expected 1 to 100"))?,
    };
    let after = match fields.get("cursor") {
        None | Some(Value::Null) => None,
        Some(_) => {
            let cursor = HeldKey::parse(text(fields, "cursor")?);
            Some(cursor.ok_or_else(|| invalid("cursor: not one of a page's"))?)
        }
    };
    let wall_ms = hold.clocks.wall_ms;
    let (intents, run) = hold.intents.own_state(wall_ms)?;
    let run = run.to_string();
    let page = intents.held_page(after.as_ref(), limit, PAGE_BYTES);
    let next = page.next.map(|key| key.cursor());
    let mut records = Vec::with_capacity(page.intents.len());
    for summary in page.intents {
        let intent = summary
            .get("intentId")
            .and_then(JsValue::as_str)
            .unwrap_or_default();
        let data = intents
            .fields_page(intent, 0, TRANSFER_BYTES)
            .map(|page| page.data);
        let record = Record::of(&summary, data.as_deref());
        records.push((record.ok_or_else(crate::vault::internal)?, summary));
    }
    let signable: Vec<bool> = records
        .iter()
        .map(|(record, _)| hold.signable(record))
        .collect();
    let (intents, _) = hold.intents.own_state(wall_ms)?;
    let payments: Vec<Value> = records
        .iter()
        .zip(signable)
        .map(|((record, summary), signable)| {
            let standing = standing(intents, &run, record, summary, broadcasting, signable);
            shown(record, summary, &standing)
        })
        .collect();
    Ok(json!({ "payments": payments, "next": next }))
}

fn shown(record: &Record, summary: &JsValue, standing: &Standing) -> Value {
    let time = |name| match summary.get(name) {
        Some(JsValue::Number(at)) => json!(*at as u64),
        _ => Value::Null,
    };
    let paid = record.payment.as_ref().and_then(Payment::paid);
    let May {
        again,
        replace,
        discard,
        close,
    } = standing.may;
    let may: Vec<&str> = [
        ("again", again),
        ("replace", replace),
        ("discard", discard),
        ("close", close),
    ]
    .into_iter()
    .filter_map(|(name, may)| may.then_some(name))
    .collect();
    json!({
        "intent_id": record.intent,
        "chain_id": record.chain_id,
        "sender": parse_address(&record.sender).map_or(Value::Null, |a| json!(checksum_address(&a))),
        "account": record.index,
        "nonce": record.nonce,
        "hash": summary.get("hash").and_then(JsValue::as_str),
        "kind": record.kind,
        "origin": record.origin,
        "asset": paid.and_then(|paid| paid.token).map(|token| checksum_address(&token)),
        "to": paid.map(|paid| checksum_address(&paid.to)),
        "amount": record.payment.as_ref().map(|payment| {
            payment.paid().map_or(payment.value, |paid| paid.amount).to_decimal()
        }),
        "fees": record.payment.as_ref().map(|payment| fees_json(&payment.fees)),
        "created_at_ms": time("createdAt"),
        "updated_at_ms": time("updatedAt"),
        "attention": standing.attention.as_str(),
        "mined": standing.mined,
        "may": may,
        "gap": standing.gap,
    })
}

/// `approval.issue`'s params in an app, where the confirmation is an
/// `intent-replace`: `payload: { intent_id, fees }` becomes the payment as the
/// journal has it, at its nonce and with these fees, for the account that
/// signed it. Any other kind's are the app's own.
pub fn replacement(hold: &mut Hold<'_>, mut params: Value) -> Result<Value, ErrorBody> {
    if params["kind"] != "intent-replace" {
        return Ok(params);
    }
    let asked = object(&params, &["kind", "payload"], &["fee_ack"])?;
    let payload = object(&asked["payload"], &["intent_id", "fees"], &[])?;
    let record = hold.record(text(payload, "intent_id")?)?;
    let fees = parse_fees(&payload["fees"])?;
    let index = record.index.ok_or_else(not_offered)?;
    let tx = record.transaction(record.payment()?, &fees);
    params["account"] = json!(index);
    params["payload"] = json!({
        "intent_id": record.intent, "sender": record.sender, "tx": tx,
    });
    Ok(params)
}
