//! A Safe's executor on desktop (design 0025, "A Safe's executor"; DSK-5a).
//!
//! - **The key is the core's.** Each `executor-send` token a Safe step mints
//!   binds the step's intent key (`safe-exec:<chain>:<safeTxHash>` from
//!   `safe.execute`, `safe-deploy:<chain>:<address>` from `safe.deploy`). A
//!   `send.start` that presents it journals its payment under that key, of
//!   the key's kind (`safe-send`, `safe-deploy`). No key comes from main.
//! - **Always a new payment.** One held under the key is refused
//!   `INTENT_HELD`, naming it and its latest transaction, and nothing is
//!   signed: it goes again only from its own prompt or board. One of another
//!   chain, sender or kind is `INTENT_KEY_MISMATCH`, as the reference
//!   refuses it (`sendUnderKey`). The key is looked at as the request
//!   arrives, where `sendUnderKey` looks under the key's lock, and again at
//!   the account's turn and in the step of the commit: a settlement only
//!   frees a key, so nothing that settles while it waits lets it through.
//! - **A site's SafeTx goes only with the site's look** (DSK-5b). The
//!   token of an execution says who proposed its SafeTx, as its entry
//!   records it, and the site's key for a site's. A site's `send.start`
//!   takes `look: true` and that site as `row.origin`, or is refused
//!   (`SAFE_SITE_LOOK`); the wallet's own takes neither; one proposed before
//!   the entry recorded its source is proposed again from the wallet
//!   (`SAFE_PROPOSE_AGAIN`).
//! - **A held execution's retry from its board** (DSK-5b): `send.again {
//!   intent_id, hash, safe_step: { safe, safe_tx_hash } }`, the only resend
//!   without a token ([`Retry`]). Under both turns, and again in the step
//!   of main's `go`, the payment must still be held at the latest hash main
//!   read and offered `again`, journaled under the SafeTx's key, of kind
//!   `safe-send`, on the Safe's chain and from the executor the core picks
//!   for it now, and the Safe's pending SafeTx in the core's own
//!   `safe-pending.json` still that one ([`Hold::board_checked`]).
//! - **Taken from its site** (DSK-5b): `send.withdraw_origin { intent_id }`
//!   or `{ safe_step }`, after a site's guard said no, takes the origin of
//!   the execution held under the SafeTx's key from the journal, then the
//!   site from the pending SafeTx's entry ([`withdraw_origin`]), in the
//!   order `withdrawSite` takes them: the next execution is the wallet's.
//! - **A deployment's speed-up** is `send.replace { intent_id, tx, token }`,
//!   a new `safe.deploy`'s send under its token, signed at the held
//!   deployment's nonce: the deployment still held under the token's key
//!   and of its kind, the same payment (`to`, `value`, `data`) on the same
//!   chain, and each fee at least 10% above its latest transaction's, as
//!   the journal holds them at the account's turn (`replaceIntentWith`).
//!   The journal's `intent-replace` can't re-sign a deployment: no account
//!   is found to sign one ([`Hold::signer_of`]).

use fc_evm::{Transaction, parse_bytes, to_hex};
use fc_json::JsValue;
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_protocol::message::Context;
use fc_sends::failure::Reason;
use fc_sends::fees::{self, Fees};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::held::Record;
use super::{
    Account, Handed, Hold, MainsRow, Refusal, at_nonce, invalid, not_offered, object, object_of,
    text,
};
use crate::accounts::SignerKind;
use fc_approval::{Keyed, Source};

/// A Safe's execution's key, and its deployment's.
const EXECUTION: &str = "safe-exec:";
const DEPLOYMENT: &str = "safe-deploy:";

/// The journal's kind of a Safe step's payment, by its key: none for a key
/// of no Safe's.
pub fn kind_of(key: &str) -> Option<&'static str> {
    if key.starts_with(EXECUTION) {
        Some("safe-send")
    } else if key.starts_with(DEPLOYMENT) {
        Some("safe-deploy")
    } else {
        None
    }
}

/// The kind of a journal's key, as `send.list` names it: a Safe's execution
/// or its deployment, or none.
pub fn key_kind(key: Option<&str>) -> Option<&'static str> {
    let key = key?;
    if key.starts_with(EXECUTION) {
        Some("safe-exec")
    } else if key.starts_with(DEPLOYMENT) {
        Some("safe-deploy")
    } else {
        None
    }
}

/// Whether a Safe step's `send.start` is taken now, and what its `row` may
/// say: main's display members, and for a site's SafeTx its site. Its kind
/// is its key's. A site's SafeTx goes only with the site's look (DSK-5b):
/// `look: true` and `row.origin` the site its entry names, the journal's
/// origin from then on (`SAFE_SITE_LOOK` without the look). The wallet's
/// own names no site and asks no look. One whose entry doesn't say who
/// proposed it is proposed again from the wallet (`SAFE_PROPOSE_AGAIN`).
pub fn admits(key: &Keyed, row: &MainsRow, look: bool) -> Result<(), ErrorBody> {
    match key.source {
        Source::Wallet if look || row.origin.is_some() => {
            return Err(invalid(
                "row.origin, look: the wallet's own transaction names no site",
            ));
        }
        Source::Wallet => {}
        Source::Site if !look => {
            return Err(invalid(
                "This transaction is a site's: it goes only with the site's check. \
                 Nothing was sent.",
            )
            .with_data(json!({ "code": "SAFE_SITE_LOOK" })));
        }
        Source::Site => {
            let named = key.site.as_deref();
            if named.is_none() || row.origin.as_deref() != named {
                return Err(invalid(
                    "row.origin: not the site that proposed this transaction",
                ));
            }
        }
        Source::Unrecorded => {
            return Err(invalid(
                "This transaction was proposed before the wallet recorded who proposed it. \
                 Discard it and propose it again from the wallet. Nothing was sent.",
            )
            .with_data(json!({ "code": "SAFE_PROPOSE_AGAIN" })));
        }
    }
    if row.kind.is_some() {
        return Err(invalid("row.kind: a Safe's payment has its key's kind"));
    }
    Ok(())
}

fn key_mismatch() -> ErrorBody {
    invalid(
        "This payment's records belong to another account, network or kind of payment. \
         Nothing was sent.",
    )
    .with_data(json!({ "code": "INTENT_KEY_MISMATCH" }))
}

fn replacement_mismatch() -> ErrorBody {
    invalid("This replacement doesn't pay what the waiting payment pays. Nothing was sent.")
        .with_data(json!({ "code": "INTENT_REPLACEMENT_MISMATCH" }))
}

impl Hold<'_> {
    /// Whether a new payment of `account` may go under the Safe step's
    /// `key`: none is held under it. One is refused `INTENT_HELD`, with its
    /// id and its latest transaction's hash, whichever way it went, as
    /// `sendUnderKey`'s `freshOnly` refuses it; one of another chain,
    /// sender or kind is `INTENT_KEY_MISMATCH`. Read from the journal's
    /// bounded summary, however often the payment was replaced.
    pub(super) fn fresh_under(&mut self, key: &str, account: &Account) -> Result<(), ErrorBody> {
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms)?;
        let Some(held) = intents.held_by_key(key) else {
            return Ok(());
        };
        let text = |name| held.get(name).and_then(JsValue::as_str);
        let chain = match held.get("chainId") {
            Some(JsValue::Number(chain)) => Some(*chain),
            _ => None,
        };
        let context = held.get("context");
        let kind = context.and_then(|context| context.get("kind"));
        let same = chain == Some(account.0 as f64)
            && text("sender").is_some_and(|sender| sender.eq_ignore_ascii_case(&account.1))
            && kind.and_then(JsValue::as_str) == kind_of(key);
        if !same {
            return Err(key_mismatch());
        }
        crate::log::info(
            "a Safe's payment is already held under its key, so nothing is sent",
            json!({ "chain_id": account.0 }),
        );
        Err(invalid(
            "Another send of this payment is waiting. Nothing was sent: send that one again instead.",
        )
        .with_data(json!({
            "code": "INTENT_HELD", "intent_id": text("intentId"), "hash": text("hash"),
        })))
    }
}

/// A Safe deployment's speed-up, as it waits for its account's turn.
pub struct SpeedUp {
    intent: String,
    account: Account,
    /// `sign.transaction`'s `tx`, without a nonce: `safe.deploy`'s send.
    tx: Map<String, Value>,
    token: Zeroizing<String>,
    /// The intent key the token binds.
    key: String,
}

impl SpeedUp {
    /// `send.replace { intent_id, tx, token }`'s params, checked before the
    /// turn: the token an outstanding `executor-send` a Safe step minted,
    /// the payment held, and `tx` one `sign.transaction` takes.
    pub fn of(params: &Value, hold: &mut Hold<'_>) -> Result<SpeedUp, ErrorBody> {
        let fields = object(params, &["intent_id", "tx", "token"], &[])?;
        let token = Zeroizing::new(text(fields, "token")?.to_owned());
        let key = hold.approvals.executor_key_of(&token)?.key;
        let record = hold.record(text(fields, "intent_id")?)?;
        let tx = fields["tx"]
            .as_object()
            .ok_or_else(|| invalid("tx: expected an object"))?;
        if tx.contains_key("nonce") {
            return Err(invalid("tx.nonce: the payment's own"));
        }
        Transaction::from_json(&at_nonce(tx, 0)).map_err(|error| invalid(error.to_string()))?;
        hold.unlocked()?;
        Ok(SpeedUp {
            intent: record.intent.clone(),
            account: record.account(),
            tx: tx.clone(),
            token,
            key,
        })
    }

    pub fn account(&self) -> Account {
        self.account.clone()
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// At the account's turn, as the journal has the deployment now: the
    /// speed-up signed at its nonce under the token, written down as its
    /// replacement and handed over. Only a deployment's, still held under
    /// the token's key and offered a replacement as `send.list` would offer
    /// one if an account signed it (a fee refusal, or one that may be
    /// stuck); the same payment; each fee 10% above its latest; the
    /// executor the token binds its sender.
    pub fn run(
        &self,
        context: &Context,
        hold: &mut Hold<'_>,
        broadcasting: &[String],
    ) -> Result<Handed, Refusal> {
        if kind_of(&self.key) != Some("safe-deploy") {
            return Err(not_offered().into());
        }
        // Burnt while it waited (a newer `safe.deploy` burns the Safe's
        // older token): refused as its spend would refuse it.
        hold.approvals.executor_key_of(&self.token)?;
        let record = hold.record(&self.intent)?;
        let held = {
            let (intents, _) = hold.intents.own_state(hold.clocks.wall_ms)?;
            intents.held_by_key(&self.key)
        };
        let named = held.as_ref().and_then(|held| held.get("intentId"));
        if record.key.as_deref() != Some(self.key.as_str())
            || record.kind != "safe-deploy"
            || named.and_then(JsValue::as_str) != Some(record.intent.as_str())
        {
            return Err(key_mismatch().into());
        }
        hold.offered_signed(&self.intent, broadcasting, |may| may.replace)?;
        let payment = record.payment()?;
        let tx = at_nonce(&self.tx, record.nonce);
        let parsed = Transaction::from_json(&tx).map_err(|error| invalid(error.to_string()))?;
        let same = parsed.chain_id().to_u64() == Some(record.chain_id)
            && parsed.to() == payment.to.as_ref()
            && *parsed.value() == payment.value
            && parsed.data() == payment.data.as_slice();
        if !same {
            return Err(replacement_mismatch().into());
        }
        let offered = match (parsed.gas_price(), parsed.eip1559_fees()) {
            (Some(gas_price), _) => Fees::Legacy {
                gas_price: *gas_price,
            },
            (None, Some((max_fee, tip))) => Fees::Dynamic {
                max_fee: *max_fee,
                tip: *tip,
            },
            (None, None) => return Err(hold.held_unsent(Reason::Fees, &self.intent)),
        };
        if fees::check(&payment.fees, &offered).is_err() {
            return Err(hold.held_unsent(Reason::Fees, &self.intent));
        }
        // The executor the token was minted for pays from the deployment's
        // own sender, or nothing is signed.
        let authorization = json!({ "token": *self.token, "kind": "executor-send" });
        let signer = hold.approvals.token_signer(Some(&authorization));
        let sender = fc_evm::parse_address(&record.sender).ok();
        let index = sender
            .filter(|sender| signer.as_ref() == Some(sender))
            .and_then(|sender| {
                let records = hold.approvals.account_records()?;
                records.resolve_signer(hold.state, &sender, record.index)
            })
            .filter(|(_, kind)| *kind == SignerKind::Vault)
            .map(|(index, _)| index)
            .ok_or_else(key_mismatch)?;
        hold.resign(context, &record, index, tx, &authorization)
    }
}

/// A held execution sent again from its board (design 0025, "A Safe's
/// executor"; DSK-5b): `send.again { intent_id, hash, safe_step: { safe,
/// safe_tx_hash } }`, without a token. `hash` is its latest transaction's
/// as main read it, which is what goes out.
pub struct Retry {
    intent: String,
    hash: String,
    /// The Safe's wallet index.
    safe: u64,
    safe_tx_hash: [u8; 32],
    /// The site the journal named as the request arrived, whose turn it
    /// took: the same one, or none, at each check (a withdrawal meanwhile
    /// refuses it, for a fresh attempt).
    origin: Option<String>,
}

impl Retry {
    /// `send.again`'s params with `safe_step`, as the request arrives: the
    /// payment held, and journaled as an execution of the SafeTx it names
    /// (`INTENT_KEY_MISMATCH` otherwise). The rest is checked under the
    /// turns ([`Hold::board_checked`]).
    pub fn of(params: &Value, hold: &mut Hold<'_>) -> Result<(Record, Retry), ErrorBody> {
        let fields = object(params, &["intent_id", "hash", "safe_step"], &[])?;
        // The pending Safe transactions are the core's to read, as
        // `safe.execute` needs them.
        hold.safe_pending.check_moved()?;
        let (safe, safe_tx_hash) = safe_step(&fields["safe_step"])?;
        let hash = text(fields, "hash")?.to_owned();
        let record = hold.record(text(fields, "intent_id")?)?;
        let retry = Retry {
            intent: record.intent.clone(),
            hash,
            safe,
            safe_tx_hash,
            origin: record.origin.clone(),
        };
        retry.names(&record)?;
        Ok((record, retry))
    }

    pub fn intent(&self) -> &str {
        &self.intent
    }

    /// Whether `record` is journaled as this SafeTx's execution: under its
    /// key on the payment's own chain (`execIntentKey`), of kind
    /// `safe-send`.
    fn names(&self, record: &Record) -> Result<(), ErrorBody> {
        let key = execution_key(record.chain_id, &self.safe_tx_hash);
        if record.key.as_deref() != Some(key.as_str()) || record.kind != "safe-send" {
            return Err(key_mismatch());
        }
        Ok(())
    }
}

/// The key a SafeTx's execution is journaled under on `chain_id`, as main
/// writes it (`core-sends.js` `execIntentKey`).
fn execution_key(chain_id: u64, hash: &[u8; 32]) -> String {
    format!("{EXECUTION}{chain_id}:{}", to_hex(hash))
}

/// `safe_step: { safe, safe_tx_hash }`: a Safe's wallet index, and a
/// SafeTx's hash.
fn safe_step(value: &Value) -> Result<(u64, [u8; 32]), ErrorBody> {
    let step = object(value, &["safe", "safe_tx_hash"], &[])?;
    let safe = step["safe"]
        .as_u64()
        .filter(|index| *index <= fc_wallet_state::safe_pending::MAX_INDEX)
        .ok_or_else(|| invalid("safe_step.safe: expected a Safe's wallet index"))?;
    let hash = step["safe_tx_hash"]
        .as_str()
        .and_then(|hash| parse_bytes(hash, "safe_tx_hash").ok())
        .and_then(|hash| <[u8; 32]>::try_from(hash.as_slice()).ok())
        .ok_or_else(|| invalid("safe_step.safe_tx_hash: expected a SafeTx's hash"))?;
    Ok((safe, hash))
}

impl Hold<'_> {
    /// A held execution's retry from its board, as the journal, the
    /// records and the pending Safe transactions stand now (design 0025,
    /// "A Safe's executor"): still held, its latest transaction `hash`
    /// (`SEND_NOT_OFFERED` otherwise, as a token's resend of an earlier
    /// one hears), offered `again`; journaled as the SafeTx's execution, of
    /// kind `safe-send`; the Safe's pending SafeTx in the core's own
    /// `safe-pending.json` still that one (`SAFE_DISCARDED`); and on the
    /// Safe's chain, from the executor the core picks for it now, as
    /// `sendUnderKey` checks a held payment under a key
    /// (`INTENT_KEY_MISMATCH`), the Safe's own execution. The journal's
    /// origin must be the one the request arrived with, whose site's turn
    /// it took (`SEND_NOT_OFFERED` otherwise: a withdrawal meanwhile asks
    /// for a fresh attempt), and the SafeTx not superseded. The journal and
    /// the pending entry must agree on whether it is a site's: a withdrawal
    /// begun and not finished (the journal's origin taken and the entry's
    /// site not, or the reverse) is `SAFE_SITE_WITHDRAWING`, until
    /// `send.withdraw_origin` takes the rest. Made under both turns, and
    /// again in the step of main's `go`, since a withdrawal, a discard, a
    /// supersession or a change of owners needs no account's turn.
    pub(super) fn board_checked(
        &mut self,
        retry: &Retry,
        broadcasting: &[String],
    ) -> Result<Record, ErrorBody> {
        let record = self.record(&retry.intent)?;
        if !record.hash.eq_ignore_ascii_case(&retry.hash) {
            return Err(not_offered());
        }
        if record.origin != retry.origin {
            return Err(not_offered());
        }
        self.offered(&retry.intent, broadcasting, |may| may.again)?;
        retry.names(&record)?;
        let records = self
            .approvals
            .account_records()
            .ok_or_else(crate::vault::internal)?;
        let board = crate::safe::methods::board(
            records,
            self.safe_pending,
            retry.safe,
            &retry.safe_tx_hash,
        )?;
        let executor = to_hex(&board.executor);
        if record.chain_id != board.chain_id
            || !record.sender.eq_ignore_ascii_case(&executor)
            || record.payment()?.to != Some(board.safe)
        {
            return Err(key_mismatch());
        }
        if record.origin.is_some() != board.site {
            return Err(crate::safe::methods::withdrawing());
        }
        Ok(record)
    }
}

/// `send.withdraw_origin { intent_id }` or `{ safe_step: { safe,
/// safe_tx_hash } }` (design 0025, "A Safe's executor"; DSK-5b): a site's
/// SafeTx taken back from its site, once the site's guard refused its
/// execution, as `core-sends.js` `withdrawSite` takes it. Everything is
/// checked before anything is written: the Safe resolves at its index, and
/// the execution held under the SafeTx's key, if one is, is journaled as
/// that SafeTx's and pays that Safe (`INTENT_KEY_MISMATCH` otherwise). Then
/// first the held execution's origin, from the journal
/// (`intents.withdraw_origin`, the file rewritten and synced), so a new
/// retry of it asks no look; then the site of the pending SafeTx's entry,
/// where the Safe's pending SafeTx is that one, so its next execution is
/// the wallet's. `{ intent_id }` names a held execution; `{ safe_step }` a
/// SafeTx, executed for the first time or held. `{ origin, site }`: whether
/// each was taken. A write that fails is the store's error, with what was
/// written before it kept: the next try takes the rest.
pub fn withdraw_origin(hold: &mut Hold<'_>, params: &Value) -> Result<Value, ErrorBody> {
    if !hold.desktop {
        return Err(ErrorBody::new(ErrorCode::UnknownMethod, "Unknown method"));
    }
    hold.moved()?;
    // Both stores are the core's to write, or nothing is written.
    hold.safe_pending.check_moved()?;
    let fields = object(params, &[], &["intent_id", "safe_step"])?;
    let (held, safe, hash) = match (fields.get("intent_id"), fields.get("safe_step")) {
        (Some(_), None) => {
            let record = hold.record(text(fields, "intent_id")?)?;
            let hash = executed(&record).ok_or_else(key_mismatch)?;
            let to = record.payment()?.to.ok_or_else(key_mismatch)?;
            let records = hold.approvals.account_records();
            let safe = records
                .and_then(|records| records.safe_at(&to))
                .map(u64::from)
                .ok_or_else(key_mismatch)?;
            (Some(record), safe, hash)
        }
        (None, Some(step)) => {
            let (safe, hash) = safe_step(step)?;
            let key = execution_key(fc_safe::constants::CHAIN_ID, &hash);
            let (intents, _) = hold.intents.own_state(hold.clocks.wall_ms)?;
            let intent = intents
                .held_by_key(&key)
                .as_ref()
                .and_then(|held| held.get("intentId"))
                .and_then(JsValue::as_str)
                .map(str::to_owned);
            let record = intent.map(|intent| hold.record(&intent)).transpose()?;
            (record, safe, hash)
        }
        _ => return Err(invalid("expected intent_id or safe_step")),
    };
    // Nothing is written unless every part of it can be.
    let records = hold
        .approvals
        .account_records()
        .ok_or_else(crate::vault::internal)?;
    let address = crate::safe::methods::safe_address(records, safe)?;
    if let Some(record) = &held
        && (record.chain_id != fc_safe::constants::CHAIN_ID
            || executed(record) != Some(hash)
            || record.payment()?.to != Some(address))
    {
        return Err(key_mismatch());
    }
    let origin = match held {
        Some(record) => {
            let args = object_of(vec![("intentId", JsValue::string(record.intent.as_str()))]);
            let answer = hold.write("intents.withdraw_origin", args)?;
            answer.get("withdrawn") == Some(&JsValue::Bool(true))
        }
        None => false,
    };
    let records = hold
        .approvals
        .account_records()
        .ok_or_else(crate::vault::internal)?;
    let site = crate::safe::methods::withdraw_site(records, hold.safe_pending, safe, &hash)?;
    crate::log::info(
        "a site's Safe transaction taken from its site",
        json!({ "origin": origin, "site": site }),
    );
    Ok(json!({ "origin": origin, "site": site }))
}

/// The SafeTx a held payment's key names it the execution of, on its own
/// chain: none for a key of another form.
fn executed(record: &Record) -> Option<[u8; 32]> {
    let key = record.key.as_deref()?;
    let rest = key.strip_prefix(EXECUTION)?;
    let (chain, hash) = rest.split_once(':')?;
    if chain != record.chain_id.to_string() || record.kind != "safe-send" {
        return None;
    }
    let hash = parse_bytes(hash, "safeTxHash").ok()?;
    let hash = <[u8; 32]>::try_from(hash.as_slice()).ok()?;
    (execution_key(record.chain_id, &hash) == key).then_some(hash)
}
