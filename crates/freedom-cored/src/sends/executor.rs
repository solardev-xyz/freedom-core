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
//! - **Only the wallet's own SafeTx, until DSK-5b.** The token of an
//!   execution says who proposed its SafeTx, as its entry records it. A
//!   site's goes only with the site's look (DSK-5b); one proposed before
//!   the entry recorded its source is proposed again from the wallet.
//! - **A deployment's speed-up** is `send.replace { intent_id, tx, token }`,
//!   a new `safe.deploy`'s send under its token, signed at the held
//!   deployment's nonce: the deployment still held under the token's key
//!   and of its kind, the same payment (`to`, `value`, `data`) on the same
//!   chain, and each fee at least 10% above its latest transaction's, as
//!   the journal holds them at the account's turn (`replaceIntentWith`).
//!   The journal's `intent-replace` can't re-sign a deployment: no account
//!   is found to sign one ([`Hold::signer_of`]).

use fc_evm::Transaction;
use fc_json::JsValue;
use fc_protocol::error::ErrorBody;
use fc_protocol::message::Context;
use fc_sends::failure::Reason;
use fc_sends::fees::{self, Fees};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::{
    Account, Handed, Hold, MainsRow, Refusal, at_nonce, invalid, not_offered, object, text,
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
/// say: main's display members alone. Its kind is its key's. A site's
/// SafeTx goes only with the site's look (`look`, `shell.send_look`),
/// which this core doesn't take yet (DSK-5b): so only a SafeTx the wallet
/// proposed is paid here (`SAFE_SITE_LOOK` for a site's,
/// `SAFE_PROPOSE_AGAIN` for one whose entry doesn't say who proposed it),
/// and no row names an origin.
pub fn admits(key: &Keyed, row: &MainsRow) -> Result<(), ErrorBody> {
    match key.source {
        Source::Wallet => {}
        Source::Site => {
            return Err(invalid(
                "This transaction is a site's, and the wallet doesn't send a site's Safe \
                 transaction yet. Nothing was sent.",
            )
            .with_data(json!({ "code": "SAFE_SITE_LOOK" })));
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
    if row.origin.is_some() {
        return Err(invalid("row.origin: a Safe's payment names no site here"));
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
