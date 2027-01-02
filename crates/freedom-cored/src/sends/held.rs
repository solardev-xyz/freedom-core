//! The held payments, as the app sees them (design 0022, "Held payments"),
//! read from the journal, with what the tracker and the history know of them.
//!
//! On desktop (design 0025, "Held payments on desktop"; DSK-5a) the account
//! that signs a payment again is the one main finds today
//! (`intent-ipc.js` `replacementAccountOf`): the account that signs for its
//! sender, its recorded index preferred, and none for a Safe's deployment.
//! `send.list` carries main's members beside 0022's: a refused try's
//! `reason_class` (the try that says where it stands, 0022's
//! `earlier-refusal`), the journal key's kind (`key_kind`) and the Safe it
//! is of (`safe`).

use std::collections::BTreeSet;

use fc_evm::{U256, checksum_address, parse_address, parse_bytes, parse_unsigned, to_hex};
use fc_json::JsValue;
use fc_protocol::error::ErrorBody;
use fc_sends::fees::Fees;
use fc_sends::paid::{Paid, paid};
use fc_sends::tracker::Records;
use fc_sends::waiting::{self, Held, May, Standing, Unconfirmed};
use fc_wallet_state::intents::HeldKey;
use serde_json::{Value, json};

use super::{Account, Hold, executor, invalid, not_offered, object, text};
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
    /// Its latest transaction's.
    pub hash: String,
    pub created_at: u64,
    /// The account it was signed for.
    pub index: Option<u32>,
    pub kind: String,
    pub origin: Option<String>,
    /// The journal's key, which names a Safe's execution or deployment
    /// (design 0025, "The row").
    pub key: Option<String>,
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
    pub fn of(view: &JsValue, data: Option<&str>) -> Option<Record> {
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
            hash: member("hash")?.as_str()?.to_owned(),
            created_at: number(member("createdAt"))?,
            index: number(of_context("walletIndex")).and_then(|index| u32::try_from(index).ok()),
            kind: of_context("kind")
                .and_then(JsValue::as_str)
                .unwrap_or("wallet-send")
                .to_owned(),
            origin: of_context("origin")
                .and_then(JsValue::as_str)
                .map(str::to_owned),
            key: of_context("key")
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

/// What the held payments are looked at with.
pub struct Look<'a> {
    /// Those whose broadcast is out.
    pub broadcasting: &'a [String],
    /// Those the history has a receipt of.
    pub receipts: BTreeSet<String>,
}

/// A payment that couldn't be confirmed for a day.
pub struct CouldntConfirm {
    since: u64,
    /// The finalized block where its nonce was seen used, if it was.
    block: Option<u64>,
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
        self.offered_as(&record, signable, broadcasting, which)
    }

    /// [`Hold::offered`], as if an account of the wallet signed `intent`
    /// again: a Safe's deployment, whose speed-up its executor signs under
    /// a new `safe.deploy`'s token (design 0025, "A Safe's executor").
    pub fn offered_signed(
        &mut self,
        intent: &str,
        broadcasting: &[String],
        which: impl Fn(&May) -> bool,
    ) -> Result<(), ErrorBody> {
        let record = self.record(intent)?;
        self.offered_as(&record, true, broadcasting, which)
    }

    fn offered_as(
        &mut self,
        record: &Record,
        signable: bool,
        broadcasting: &[String],
        which: impl Fn(&May) -> bool,
    ) -> Result<(), ErrorBody> {
        let look = self.look(broadcasting);
        let (standing, _) = self.stands_as(&look, record, signable)?;
        if which(&standing.may) {
            Ok(())
        } else {
            Err(not_offered())
        }
    }

    /// Whether a payment the site `origin` asked for waits: held, and no
    /// receipt has shown it mined. Then no rule of the site's answers the next
    /// one (D12). Records that can't be read count as one.
    pub fn waits_for(&mut self, origin: &str) -> bool {
        let held = match self.intents.own_state(self.clocks.wall_ms) {
            Ok((intents, _)) => intents.held_from(origin),
            Err(_) => return true,
        };
        if held.is_empty() {
            return false;
        }
        let look = self.look(&[]);
        held.iter().any(|summary| {
            Record::of(summary, None)
                .and_then(|record| self.stands(&look, &record).ok())
                .is_none_or(|(standing, _)| !standing.mined)
        })
    }

    fn look<'a>(&mut self, broadcasting: &'a [String]) -> Look<'a> {
        Look {
            broadcasting,
            receipts: self.receipts(),
        }
    }

    /// Where `record` stands, and since when it can't be confirmed.
    pub fn stands(
        &mut self,
        look: &Look<'_>,
        record: &Record,
    ) -> Result<(Standing, Option<CouldntConfirm>), ErrorBody> {
        let signable = self.signable(record);
        self.stands_as(look, record, signable)
    }

    /// [`Hold::stands`], `signable` saying whether an account of the wallet
    /// signs it again.
    fn stands_as(
        &mut self,
        look: &Look<'_>,
        record: &Record,
        signable: bool,
    ) -> Result<(Standing, Option<CouldntConfirm>), ErrorBody> {
        let intent = record.intent.as_str();
        let (intents, run) = self.intents.own_state(self.clocks.wall_ms)?;
        let run = run.to_string();
        let summary = intents.summary(intent).ok_or_else(crate::vault::internal)?;
        let earlier_out = intents.earlier_may_be_out(intent);
        // 0005's conditions for a void, on desktop too (design 0025, Q32):
        // each start of the core is a run.
        let voidable = intents.void_refusal(intent, &run) == Some(None);
        let couldnt_confirm = match summary.get("unreadSince") {
            Some(JsValue::Number(_)) => self.couldnt_confirm(intent),
            _ => None,
        };
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms)?;
        let ends = intents.handoff_ends(intent).into_iter();
        let handoffs: Vec<waiting::Handoff> = ends
            .map(|end| waiting::Handoff {
                outcome: match end.map(|(outcome, _)| outcome) {
                    Some("sent") => Some(waiting::Outcome::Sent),
                    Some("rejected") => Some(waiting::Outcome::Rejected),
                    Some("not_sent") => Some(waiting::Outcome::NotSent),
                    Some(_) => Some(waiting::Outcome::Uncertain),
                    // Its broadcast is out; or it has ended and that couldn't
                    // be written, so the payment may be out.
                    None if look.broadcasting.contains(&record.intent) => None,
                    None => Some(waiting::Outcome::Uncertain),
                },
                class: end.and_then(|(_, class)| class),
            })
            .collect();
        let last = waiting::telling(&handoffs);
        let standing = waiting::standing(&Held {
            last,
            handoffs: record.handoffs,
            possibly_sent: summary.get("possiblySent").is_some_and(JsValue::truthy),
            earlier_out,
            seen: self.tracker.seen(intent),
            receipt: look.receipts.contains(intent),
            unconfirmed: couldnt_confirm.as_ref().map(|unconfirmed| Unconfirmed {
                closable: unconfirmed.block.is_some(),
            }),
            voidable,
            signable,
        });
        Ok((standing, couldnt_confirm))
    }

    /// Since when the held payment `intent` can't be confirmed, if that is a
    /// day or more.
    fn couldnt_confirm(&mut self, intent: &str) -> Option<CouldntConfirm> {
        let (payment, now) = (self.get(intent)?, self.now());
        self.tracker.unconfirmed(&payment, now)?;
        Some(CouldntConfirm {
            since: payment.unread_since?,
            block: self
                .tracker
                .close_evidence(&payment, now)
                .map(|used| used.block),
        })
    }

    /// Whether the wallet has an account that signs `record` again: on
    /// desktop the one [`Hold::signer_of`] finds, a vault account or a
    /// Ledger (design 0025, "A Ledger's send"); in an app the vault account
    /// that signed it, where an address it can't derive while it is locked
    /// is taken to be the same.
    fn signable(&mut self, record: &Record) -> bool {
        if self.desktop {
            return self.signer_of(record).is_some();
        }
        let signer = record.index.and_then(|index| {
            let records = self.approvals.account_records()?;
            records.signer(Some(self.state), index).ok()
        });
        signer.is_some_and(|signer| {
            let signs = match signer.kind {
                SignerKind::Vault => true,
                SignerKind::Ledger => self.desktop,
                SignerKind::Phone | SignerKind::Safe => false,
            };
            signs
                && signer
                    .address
                    .is_none_or(|address| to_hex(&address) == record.sender)
        })
    }

    /// The vault account that signs `record` again: on desktop the one
    /// [`Hold::signer_of`] finds, if it is the vault's; in an app the one
    /// that signed it.
    pub fn signer_index(&mut self, record: &Record) -> Option<u32> {
        if !self.desktop {
            return record.index;
        }
        let (index, kind) = self.signer_of(record)?;
        (kind == SignerKind::Vault).then_some(index)
    }

    /// The account that signs a held payment again on desktop, as main finds
    /// it today (`intent-ipc.js` `replacementAccountOf`; design 0025, "Held
    /// payments on desktop"): the account the core resolves for its sender,
    /// its recorded index preferred (`accounts.resolve { address,
    /// prefer_index }`), which finds one for the older payments main
    /// journaled without an index (the agent's, a domain step's, a Safe
    /// execution's) and for an account added again at another index. A vault
    /// account or a Ledger; none for a phone or a Safe, where the core can't
    /// name one, and for a Safe's deployment, whose speed-up is its
    /// activation's.
    pub fn signer_of(&mut self, record: &Record) -> Option<(u32, SignerKind)> {
        if executor::key_kind(record.key.as_deref()) == Some("safe-deploy") {
            return None;
        }
        let asked = (record.sender.clone(), record.index);
        if let Some(found) = self.resolved.get(&asked) {
            return *found;
        }
        let found = parse_address(&record.sender).ok().and_then(|sender| {
            let records = self.approvals.account_records()?;
            let (index, kind) = records.resolve_signer(self.state, &sender, record.index)?;
            matches!(kind, SignerKind::Vault | SignerKind::Ledger).then_some((index, kind))
        });
        self.resolved.insert(asked, found);
        found
    }

    /// The Safe a held payment is of (design 0025, "Held payments on
    /// desktop"), where one record holds it: a deployment's, the Safe its
    /// key names; an execution's, the Safe its transaction calls.
    fn safe_of(&self, record: &Record) -> Option<u32> {
        let safe = match executor::key_kind(record.key.as_deref())? {
            "safe-deploy" => super::history::deployed(record)?,
            _ => record.payment.as_ref()?.to?,
        };
        self.approvals.account_records()?.safe_at(&safe)
    }

    /// The reason class of `intent`'s last try, where a node refused it: the
    /// try that says where it stands ([`waiting::telling`]).
    fn refused_class(&mut self, intent: &str) -> Option<String> {
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms).ok()?;
        let ends = intents.handoff_ends(intent);
        let handoffs: Vec<waiting::Handoff> = ends
            .iter()
            .map(|end| waiting::Handoff {
                outcome: end.map(|(outcome, _)| match outcome {
                    "sent" => waiting::Outcome::Sent,
                    "rejected" => waiting::Outcome::Rejected,
                    "not_sent" => waiting::Outcome::NotSent,
                    _ => waiting::Outcome::Uncertain,
                }),
                class: end.and_then(|(_, class)| class),
            })
            .collect();
        let last = waiting::telling(&handoffs)?;
        let refused = last.outcome == Some(waiting::Outcome::Rejected);
        refused.then(|| last.class.map(str::to_owned)).flatten()
    }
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
    let (intents, _) = hold.intents.own_state(hold.clocks.wall_ms)?;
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
    let look = hold.look(broadcasting);
    let mut payments = Vec::with_capacity(records.len());
    for (record, summary) in &records {
        let (standing, couldnt_confirm) = hold.stands(&look, record)?;
        let mut payment = shown(record, summary, &standing, couldnt_confirm.as_ref());
        if hold.desktop {
            let signer = hold.signer_of(record).map(|(index, _)| index);
            payment["account"] = json!(signer);
            payment["reason_class"] = json!(hold.refused_class(&record.intent));
            payment["key_kind"] = json!(executor::key_kind(record.key.as_deref()));
            payment["safe"] = json!(hold.safe_of(record));
        }
        payments.push(payment);
    }
    Ok(json!({ "payments": payments, "next": next }))
}

fn shown(
    record: &Record,
    summary: &JsValue,
    standing: &Standing,
    couldnt_confirm: Option<&CouldntConfirm>,
) -> Value {
    let updated_at = match summary.get("updatedAt") {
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
        "hash": record.hash,
        "kind": record.kind,
        "origin": record.origin,
        "asset": paid.and_then(|paid| paid.token).map(|token| checksum_address(&token)),
        "to": paid.map(|paid| checksum_address(&paid.to)),
        "amount": record.payment.as_ref().map(|payment| {
            payment.paid().map_or(payment.value, |paid| paid.amount).to_decimal()
        }),
        "fees": record.payment.as_ref().map(|payment| fees_json(&payment.fees)),
        "created_at_ms": record.created_at,
        "updated_at_ms": updated_at,
        "attention": standing.attention.as_str(),
        "mined": standing.mined,
        "may": may,
        "gap": standing.gap,
        "couldnt_confirm": couldnt_confirm.map(|unconfirmed| json!({
            "since_ms": unconfirmed.since, "block": unconfirmed.block,
        })),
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
