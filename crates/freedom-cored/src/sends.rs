//! Sending a payment in an app (design 0022, "Sending payments in the
//! core"; SND-3): the turns, the nonce, the signature, the journal, the
//! handoff, the broadcast and the history, all on the event loop. fc-sends
//! has the rules; this drives them, as [`crate::eip1193::Connects`] drives a
//! page's request.
//!
//! - **An account's turn:** one send, replacement, resend or discarding at a
//!   time for each chain and address, the others behind it in order, for two
//!   minutes by the vault's clock, which counts sleep. It ends once the
//!   payment is handed over, or the request has ended.
//! - **One step:** once the account's `pending` count is here, the signature,
//!   the commit and the handoff follow with nothing awaited between
//!   ([`Hold::pay`]). A write that fails ends the send there, and nothing goes
//!   out.
//! - **The broadcast** is the chain thread's, under this module's own tag
//!   ([`SENDS_TAG`]). Its outcome goes to the journal, and the payment to the
//!   history, before the request is answered.
//! - **A cancel** ends a request until its payment is signed, and does nothing
//!   after. A presented token is burnt however the request ends.
//! - Nothing here logs an address, a hash or a node's text.

mod held;
mod history;

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use fc_evm::Transaction;
use fc_json::JsValue;
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_protocol::message::Context;
use fc_sends::failure::Reason;
use fc_sends::fees::Fees;
use fc_sends::{failure, fees, nonce};
use fc_vault::state::VaultState;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::approvals::{Approvals, Clocks};
use crate::phone::ChainRead;
use crate::signing;
use crate::vault::{Out, SUSPEND_CHECK, Vault};
use held::Record;
pub use held::replacement;
use history::Asset;

pub const METHODS: &[&str] = &[
    "send.start",
    "send.again",
    "send.replace",
    "send.discard",
    "send.fees",
    "send.list",
];

/// The bit that marks a send's own chain reads' tags: below a page send's
/// ([`crate::eip1193::SEND_TAG`]), a Safe's and the Swarm thread's, and never
/// with one of them.
pub const SENDS_TAG: u64 = 1 << 60;

/// The most sends under way at once; past it `busy` (design 0022, Bounds).
const MAX_UNDER_WAY: usize = 64;

/// The most that wait for an account's turn; past it `send_waiting`.
const MAX_WAITING: usize = 8;

/// How long one waits for its turn: as long as a token lives.
const TURN_MS: u64 = 120_000;

/// The nonce's read, and a replacement's fee quote.
const READ_MS: u64 = 30_000;

/// A broadcast's deadline, its reconciliation included.
const BROADCAST_MS: u64 = 60_000;

/// The longest symbol the history takes.
const MAX_SYMBOL: usize = 64;

pub fn handles(method: &str) -> bool {
    METHODS.contains(&method)
}

/// What the event loop's vault gives a send, for one step.
pub struct Hold<'a> {
    pub state: &'a VaultState,
    pub approvals: &'a mut Approvals,
    pub intents: &'a mut crate::intents::IntentStore,
    pub payments: &'a mut crate::payments_store::Store,
    pub clocks: Clocks,
}

/// Whose turn it is about: a chain and an address, in lowercase.
type Account = (u64, String);

/// See the module documentation.
#[derive(Default)]
pub struct Sends {
    /// The requests under way, by their id.
    open: BTreeMap<u64, Open>,
    /// Each account's requests: the first has the turn.
    turns: BTreeMap<Account, VecDeque<u64>>,
    /// The chain reads out, by tag: whose they are.
    reads: BTreeMap<u64, u64>,
    next_tag: u64,
}

struct Open {
    context: Context,
    step: Step,
}

enum Step {
    /// Behind others of its account, until this time by the vault's clock.
    Turn {
        account: Account,
        until: u64,
        work: Work,
    },
    /// It has the turn, and the account's count is being read.
    Count { account: Account, start: Start },
    /// Today's fees are being read, for a replacement of what pays these.
    Fees(Fees),
    /// Handed over: its broadcast is out.
    Broadcast(Sent),
}

/// What waits for an account's turn.
enum Work {
    Start(Start),
    Again {
        intent: String,
        hash: Option<String>,
    },
    Replace {
        intent: String,
        fees: Fees,
        token: Zeroizing<String>,
    },
    Discard {
        intent: String,
    },
}

impl Work {
    fn token(&self) -> Option<&str> {
        match self {
            Work::Start(start) => Some(&start.token),
            Work::Replace { token, .. } => Some(token),
            Work::Again { .. } | Work::Discard { .. } => None,
        }
    }
}

/// A new payment, as it was approved: everything but its nonce.
struct Start {
    index: u32,
    expect: Value,
    /// `sign.transaction`'s `tx`, without a nonce.
    tx: Map<String, Value>,
    token: Zeroizing<String>,
    asset: Option<Asset>,
}

/// A payment handed over, whose broadcast is out.
pub struct Sent {
    record: Record,
    handoff: String,
    /// The hash of the bytes that went out.
    hash: String,
    asset: Option<Asset>,
    /// It has gone out before, or an earlier version of it has, so the
    /// history may have its row.
    earlier: bool,
}

/// What [`Hold::hand_over`] gives: what goes to the broadcaster.
struct Handed {
    sent: Sent,
    raw: String,
}

impl Sends {
    pub fn new() -> Self {
        Sends::default()
    }

    /// A `send.*` request of `context`'s caller.
    pub fn request(
        &mut self,
        id: u64,
        method: &str,
        raw: Option<&str>,
        context: &Context,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        let Ok(params) = fc_evm::parse_json(raw.unwrap_or("{}")) else {
            return vec![refuse(id, &invalid("Invalid parameters"))];
        };
        let result = match method {
            "send.list" => held::list(&mut hold, &params, &self.broadcasting())
                .map(|page| outs.push(reply(id, &page))),
            "send.fees" => self.fees(id, context, &params, &mut hold, &mut outs),
            _ => self.queue(id, method, context, &params, &mut hold, &mut outs),
        };
        if let Err(error) = result {
            if let Some(token) = params.get("token").and_then(Value::as_str) {
                hold.approvals.burn(token);
            }
            outs.push(refuse(id, &error));
        }
        vault.after_send(&mut outs);
        outs
    }

    /// `send.fees { intent_id }`: what a replacement has to pay, once today's
    /// quote is here.
    fn fees(
        &mut self,
        id: u64,
        context: &Context,
        params: &Value,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) -> Result<(), ErrorBody> {
        let fields = object(params, &["intent_id"], &[])?;
        let record = hold.record(text(fields, "intent_id")?)?;
        let (chain_id, old) = (record.chain_id, record.payment()?.fees);
        self.room()?;
        let read = self.read(
            id,
            chain_id,
            crate::chain::INTERNAL_FEE_QUOTE,
            String::new(),
            READ_MS,
        );
        self.open.insert(
            id,
            Open {
                context: context.clone(),
                step: Step::Fees(old),
            },
        );
        outs.push(read);
        Ok(())
    }

    /// The methods that take the account's turn: checked, then behind the
    /// others of the account.
    fn queue(
        &mut self,
        id: u64,
        method: &str,
        context: &Context,
        params: &Value,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) -> Result<(), ErrorBody> {
        hold.moved()?;
        let (account, work) = match method {
            "send.start" => {
                let (account, start) = start(params, hold)?;
                (account, Work::Start(start))
            }
            "send.again" => {
                let fields = object(params, &["intent_id"], &["hash"])?;
                let record = hold.record(text(fields, "intent_id")?)?;
                let hash = match fields.get("hash") {
                    None => None,
                    Some(_) => Some(text(fields, "hash")?.to_owned()),
                };
                let intent = record.intent.clone();
                (record.account(), Work::Again { intent, hash })
            }
            "send.replace" => {
                let fields = object(params, &["intent_id", "fees", "token"], &[])?;
                let record = hold.record(text(fields, "intent_id")?)?;
                let fees = held::parse_fees(&fields["fees"])?;
                let token = Zeroizing::new(text(fields, "token")?.to_owned());
                let intent = record.intent.clone();
                hold.unlocked()?;
                (
                    record.account(),
                    Work::Replace {
                        intent,
                        fees,
                        token,
                    },
                )
            }
            "send.discard" => {
                let fields = object(params, &["intent_id"], &[])?;
                let record = hold.record(text(fields, "intent_id")?)?;
                let intent = record.intent.clone();
                (record.account(), Work::Discard { intent })
            }
            _ => return Err(ErrorBody::new(ErrorCode::UnknownMethod, "Unknown method")),
        };
        self.room()?;
        let behind = self.turns.get(&account).map_or(0, VecDeque::len);
        if behind > MAX_WAITING {
            return Err(waiting());
        }
        self.open.insert(
            id,
            Open {
                context: context.clone(),
                step: Step::Turn {
                    account: account.clone(),
                    until: hold.clocks.vault_ms.saturating_add(TURN_MS),
                    work,
                },
            },
        );
        self.turns.entry(account.clone()).or_default().push_back(id);
        self.run(&account, hold, outs);
        Ok(())
    }

    fn room(&self) -> Result<(), ErrorBody> {
        if self.open.len() >= MAX_UNDER_WAY {
            return Err(ErrorBody::new(
                ErrorCode::Busy,
                "Too many payments are being sent",
            ));
        }
        Ok(())
    }

    /// Gives the account's turn to its first request, until one keeps it.
    /// None of them has waited too long: the loop ends those ([`Sends::tick`])
    /// before anything it does.
    fn run(&mut self, account: &Account, hold: &mut Hold<'_>, outs: &mut Vec<Out>) {
        loop {
            let first = self.turns.get(account).and_then(VecDeque::front).copied();
            let Some(id) = first else {
                self.turns.remove(account);
                return;
            };
            let Some(Open { context, step }) = self.open.remove(&id) else {
                // A request that has ended left its queue as it ended.
                self.leave(account, id);
                continue;
            };
            let Step::Turn { work, .. } = step else {
                // It has the turn, and reads the count.
                self.open.insert(id, Open { context, step });
                return;
            };
            if let Work::Start(start) = work {
                let params = json!([account.1, "pending"]).to_string();
                let method = "eth_getTransactionCount";
                outs.push(self.read(id, account.0, method, params, READ_MS));
                let account = account.clone();
                let step = Step::Count { account, start };
                self.open.insert(id, Open { context, step });
                return;
            }
            let done = self.act(&context, &work, hold);
            if let Some(token) = work.token() {
                hold.approvals.burn(token);
            }
            self.leave(account, id);
            self.acted(id, context, done, outs);
        }
    }

    /// What `work`, but a new payment, does at its turn. What it hands over,
    /// if it does.
    fn act(
        &self,
        context: &Context,
        work: &Work,
        hold: &mut Hold<'_>,
    ) -> Result<Option<Handed>, ErrorBody> {
        let broadcasting = self.broadcasting();
        match work {
            Work::Again { intent, hash } => {
                hold.offered(intent, &broadcasting, |may| may.again)?;
                hold.hand_over(intent, hash.as_deref(), None).map(Some)
            }
            Work::Replace {
                intent,
                fees,
                token,
            } => {
                hold.offered(intent, &broadcasting, |may| may.replace)?;
                hold.replace(context, intent, fees, token).map(Some)
            }
            Work::Discard { intent } => {
                hold.offered(intent, &broadcasting, |may| may.discard)?;
                hold.discard(intent).map(|()| None)
            }
            Work::Start(_) => Err(crate::vault::internal()),
        }
    }

    /// Request `id`, its turn over: its broadcast starts, or it is answered.
    fn acted(
        &mut self,
        id: u64,
        context: Context,
        done: Result<Option<Handed>, ErrorBody>,
        outs: &mut Vec<Out>,
    ) {
        match done {
            Ok(Some(Handed { sent, raw })) => {
                let chain_id = sent.record.chain_id;
                let method = crate::chain::INTERNAL_BROADCAST;
                outs.push(self.read(id, chain_id, method, raw, BROADCAST_MS));
                let step = Step::Broadcast(sent);
                self.open.insert(id, Open { context, step });
            }
            Ok(None) => outs.push(reply(id, &json!({}))),
            Err(error) => outs.push(refuse(id, &error)),
        }
    }

    /// The payments whose broadcast is out.
    fn broadcasting(&self) -> Vec<String> {
        self.open
            .values()
            .filter_map(|open| match &open.step {
                Step::Broadcast(sent) => Some(sent.record.intent.clone()),
                _ => None,
            })
            .collect()
    }

    fn leave(&mut self, account: &Account, id: u64) {
        if let Some(turn) = self.turns.get_mut(account) {
            turn.retain(|other| *other != id);
            if turn.is_empty() {
                self.turns.remove(account);
            }
        }
    }

    fn read(
        &mut self,
        id: u64,
        chain_id: u64,
        method: &'static str,
        params: String,
        deadline_ms: u64,
    ) -> Out {
        let tag = SENDS_TAG | self.next_tag;
        self.next_tag = (self.next_tag + 1) & (SENDS_TAG - 1);
        self.reads.insert(tag, id);
        Out::ChainRead(ChainRead {
            tag,
            chain_id,
            method,
            params,
            deadline_ms,
        })
    }

    /// The chain thread answered one of these reads: `payload`, its whole
    /// response. One whose request has ended is dropped.
    pub fn chain_read_done(&mut self, tag: u64, payload: &[u8], vault: &mut Vault) -> Vec<Out> {
        let Some(id) = self.reads.remove(&tag) else {
            return Vec::new();
        };
        let Some(Open { context, step }) = self.open.remove(&id) else {
            return Vec::new();
        };
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        match step {
            Step::Count { account, start } => {
                let done = hold.pay(&context, &account, &start, payload).map(Some);
                hold.approvals.burn(&start.token);
                self.leave(&account, id);
                self.acted(id, context, done, &mut outs);
                self.run(&account, &mut hold, &mut outs);
            }
            Step::Fees(old) => {
                let today = held::quoted(payload);
                outs.push(match fees::offer(&old, today.as_ref()) {
                    Some(offer) => reply(id, &json!({ "fees": held::fees_json(&offer) })),
                    None => refuse(id, &unsent(Reason::Fees)),
                });
            }
            Step::Broadcast(sent) => outs.push(hold.ended(id, &sent, payload)),
            step @ Step::Turn { .. } => {
                self.open.insert(id, Open { context, step });
            }
        }
        vault.after_send(&mut outs);
        outs
    }

    /// A cancel of request `id`: it ends if nothing of it is signed yet, and
    /// goes on otherwise.
    pub fn cancel(&mut self, id: u64, vault: &mut Vault) -> Vec<Out> {
        let error = ErrorBody::new(ErrorCode::Cancelled, "Cancelled");
        match self.open.get(&id).map(|open| &open.step) {
            None | Some(Step::Broadcast(_)) => Vec::new(),
            Some(_) => self.end(id, &error, vault),
        }
    }

    /// Ends request `id`, of which nothing is signed, with `error`.
    fn end(&mut self, id: u64, error: &ErrorBody, vault: &mut Vault) -> Vec<Out> {
        let mut outs = Vec::new();
        let Some(open) = self.open.remove(&id) else {
            return outs;
        };
        let mut hold = vault.sends();
        outs.push(refuse(id, error));
        let (token, account) = match &open.step {
            Step::Turn { account, work, .. } => (work.token(), Some(account)),
            Step::Count { account, start } => (Some(start.token.as_str()), Some(account)),
            Step::Fees(_) | Step::Broadcast(_) => (None, None),
        };
        if let Some(token) = token {
            hold.approvals.burn(token);
        }
        if let Some(account) = account {
            self.leave(account, id);
            self.run(account, &mut hold, &mut outs);
        }
        vault.after_send(&mut outs);
        outs
    }

    /// When the first of those that wait for a turn has waited long enough.
    pub fn next_wakeup(&self, vault: &Vault) -> Option<Instant> {
        let now = vault.approval_ms();
        self.waiting()
            .map(|(_, until)| until)
            .min()
            .map(|until| Duration::from_millis(until.saturating_sub(now)))
            // The vault's clock counts sleep, and the loop's wait may not.
            .map(|left| Instant::now() + left.min(SUSPEND_CHECK))
    }

    /// Ends those that have waited for their turn long enough.
    pub fn tick(&mut self, vault: &mut Vault) -> Vec<Out> {
        let now = vault.approval_ms();
        let due: Vec<u64> = self
            .waiting()
            .filter(|(_, until)| *until <= now)
            .map(|(id, _)| id)
            .collect();
        let mut outs = Vec::new();
        for id in due {
            outs.extend(self.end(id, &waiting(), vault));
        }
        outs
    }

    fn waiting(&self) -> impl Iterator<Item = (u64, u64)> {
        self.open.iter().filter_map(|(id, open)| match open.step {
            Step::Turn { until, .. } => Some((*id, until)),
            _ => None,
        })
    }
}

/// `send.start`'s params, and the account that pays. The nonce is the core's
/// to give; everything else is checked now, so a request that can't be signed
/// never takes a turn.
fn start(params: &Value, hold: &Hold<'_>) -> Result<(Account, Start), ErrorBody> {
    let fields = object(params, &["account", "expect", "tx", "token"], &["asset"])?;
    let index = fields["account"]
        .as_u64()
        .and_then(|index| u32::try_from(index).ok())
        .filter(|index| *index <= fc_approval::MAX_ACCOUNT)
        .ok_or_else(|| invalid("account: expected an account's index"))?;
    let sender = crate::accounts::Expect::parse(&fields["expect"])?.address;
    let tx = fields["tx"]
        .as_object()
        .ok_or_else(|| invalid("tx: expected an object"))?;
    if tx.contains_key("nonce") {
        return Err(invalid("tx.nonce: the core gives it"));
    }
    let parsed =
        Transaction::from_json(&at_nonce(tx, 0)).map_err(|error| invalid(error.to_string()))?;
    let chain_id = parsed
        .chain_id()
        .to_u64()
        .filter(|chain_id| *chain_id <= fc_approval::MAX_CHAIN_ID)
        .ok_or_else(|| invalid("tx.chain_id: too large"))?;
    let start = Start {
        index,
        expect: fields["expect"].clone(),
        tx: tx.clone(),
        token: Zeroizing::new(text(fields, "token")?.to_owned()),
        asset: fields.get("asset").map(asset).transpose()?,
    };
    hold.unlocked()?;
    Ok(((chain_id, fc_evm::to_hex(&sender)), start))
}

fn asset(value: &Value) -> Result<Asset, ErrorBody> {
    let fields = object(value, &["symbol", "decimals"], &[])?;
    let symbol = text(fields, "symbol")?;
    if symbol.len() > MAX_SYMBOL {
        return Err(invalid("asset.symbol: too long"));
    }
    let decimals = fields["decimals"]
        .as_u64()
        .and_then(|decimals| u8::try_from(decimals).ok())
        .ok_or_else(|| invalid("asset.decimals: expected 0 to 255"))?;
    Ok(Asset {
        symbol: symbol.to_owned(),
        decimals,
    })
}

fn at_nonce(tx: &Map<String, Value>, nonce: u64) -> Value {
    let mut tx = tx.clone();
    tx.insert("nonce".to_owned(), json!(nonce.to_string()));
    Value::Object(tx)
}

/// What a signature gives.
#[derive(serde::Deserialize)]
struct Signed {
    raw: String,
    hash: String,
}

impl Hold<'_> {
    /// `not_moved` until the hello hands the app's journal and its history to
    /// the core: neither is ever written by two.
    fn moved(&mut self) -> Result<(), ErrorBody> {
        self.intents.own_state(self.clocks.wall_ms)?;
        self.payments.moved()
    }

    fn unlocked(&self) -> Result<(), ErrorBody> {
        if self.state.is_unlocked() {
            Ok(())
        } else {
            Err(crate::vault::locked())
        }
    }

    /// A new payment's one step (design 0022, "One send, step by step", 5):
    /// its nonce from `payload`, the count's answer; signed, written down and
    /// handed over.
    fn pay(
        &mut self,
        context: &Context,
        account: &Account,
        start: &Start,
        payload: &[u8],
    ) -> Result<Handed, ErrorBody> {
        let (chain_id, sender) = account;
        let answer = crate::eip1193::read_outcome(payload, true).ok();
        let pending = answer
            .as_ref()
            .and_then(JsValue::as_str)
            .and_then(nonce::pending_count)
            .ok_or_else(|| {
                crate::log::warn(
                    "an account's count couldn't be read, so its payment isn't sent",
                    json!({ "chain_id": chain_id }),
                );
                unsent(Reason::Provider)
            })?;
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms)?;
        let held = intents.held_nonces(*chain_id as f64, sender);
        let nonce = nonce::next(pending, held.into_iter().map(|nonce| nonce as u64))
            .ok_or_else(|| unsent(Reason::Nonce))?;
        let authorization = json!({ "token": *start.token, "kind": "wallet-send" });
        let signed = self.sign(
            context,
            start.index,
            at_nonce(&start.tx, nonce),
            &authorization,
            &start.expect,
        )?;
        let args = object_of(vec![
            ("chainId", JsValue::Number(*chain_id as f64)),
            ("sender", JsValue::string(sender.as_str())),
            ("nonce", JsValue::Number(nonce as f64)),
            ("hash", JsValue::string(signed.hash)),
            ("raw", JsValue::string(signed.raw)),
            ("via", JsValue::string("original")),
            (
                "context",
                object_of(vec![
                    ("kind", JsValue::string("wallet-send")),
                    ("walletIndex", JsValue::Number(f64::from(start.index))),
                ]),
            ),
        ]);
        let intent = self.commit(args, None)?;
        self.hand_over(&intent, None, start.asset.clone())
    }

    /// The same payment at the same nonce, with higher fees: signed under the
    /// `intent-replace` token, written down and handed over.
    fn replace(
        &mut self,
        context: &Context,
        intent: &str,
        fees: &Fees,
        token: &str,
    ) -> Result<Handed, ErrorBody> {
        let record = self.record(intent)?;
        let payment = record.payment()?;
        if fees::check(&payment.fees, fees).is_err() {
            return Err(self.held_unsent(Reason::Fees, intent));
        }
        let index = record.index.ok_or_else(not_offered)?;
        let authorization = json!({ "token": token, "intent": { "id": intent } });
        let expect = json!({ "address": record.sender, "kind": "vault" });
        let signed = self.sign(
            context,
            index,
            record.transaction(payment, fees),
            &authorization,
            &expect,
        )?;
        let args = object_of(vec![
            ("intentId", JsValue::string(intent)),
            ("chainId", JsValue::Number(record.chain_id as f64)),
            ("sender", JsValue::string(record.sender.as_str())),
            ("nonce", JsValue::Number(record.nonce as f64)),
            ("hash", JsValue::string(signed.hash)),
            ("raw", JsValue::string(signed.raw)),
            ("via", JsValue::string("replacement")),
        ]);
        self.commit(args, Some(intent))?;
        self.hand_over(intent, None, None)
    }

    fn sign(
        &mut self,
        context: &Context,
        index: u32,
        tx: Value,
        authorization: &Value,
        expect: &Value,
    ) -> Result<Signed, ErrorBody> {
        let params = json!({
            "key": { "kind": "account", "index": index },
            "tx": tx, "authorization": authorization, "expect": expect,
        });
        let params = Zeroizing::new(params.to_string());
        let mut checks = signing::Checks {
            approvals: self.approvals,
            context,
            clocks: self.clocks,
        };
        let signed = signing::handle(self.state, &mut checks, "sign.transaction", Some(&params))?;
        serde_json::from_str(signed.get()).map_err(|_| crate::vault::internal())
    }

    /// Writes a signed payment down. Its id, or why it isn't sent: `intent`
    /// is the held one it belongs to, if there is one.
    fn commit(&mut self, args: JsValue, intent: Option<&str>) -> Result<String, ErrorBody> {
        self.intents
            .own_write("intents.commit", args, self.clocks.wall_ms)
            .map_err(|error| match intent {
                Some(intent) => self.held_unsent(unwritten(&error), intent),
                None => unsent(unwritten(&error)),
            })?
            .get("intent")
            .and_then(|view| view.get("intentId"))
            .and_then(JsValue::as_str)
            .map(str::to_owned)
            .ok_or_else(crate::vault::internal)
    }

    /// Writes down that a held payment goes out, by its latest transaction or
    /// the one `hash` names, and gives what goes to the broadcaster.
    fn hand_over(
        &mut self,
        intent: &str,
        hash: Option<&str>,
        asset: Option<Asset>,
    ) -> Result<Handed, ErrorBody> {
        let record = self.record(intent)?;
        let mut args = vec![("intentId", JsValue::string(intent))];
        args.extend(hash.map(|hash| ("hash", JsValue::string(hash))));
        let answer = self
            .intents
            .own_write("intents.handoff", object_of(args), self.clocks.wall_ms)
            .map_err(|error| self.held_unsent(unwritten(&error), intent))?;
        let member = |name| {
            answer
                .get("handoff")
                .and_then(|handoff| handoff.get(name))
                .and_then(JsValue::as_str)
                .map(str::to_owned)
                .ok_or_else(crate::vault::internal)
        };
        let (handoff, hash, raw) = (member("handoffId")?, member("hash")?, member("raw")?);
        let earlier = record.handoffs > 0;
        Ok(Handed {
            sent: Sent {
                record,
                handoff,
                hash,
                asset,
                earlier,
            },
            raw,
        })
    }

    /// `send_failed` for the held payment `intent`, which wasn't handed over
    /// now.
    fn held_unsent(&mut self, reason: Reason, intent: &str) -> ErrorBody {
        self.failed("not_sent", reason, intent, 0)
    }

    /// `send_failed` for the held payment `intent`: `tried` of its handoffs
    /// ended so now, and one before them may be out all the same.
    fn failed(&mut self, outcome: &str, reason: Reason, intent: &str, tried: usize) -> ErrorBody {
        let earlier_out = self
            .intents
            .own_state(self.clocks.wall_ms)
            .is_ok_and(|(intents, _)| intents.may_be_out(intent, tried));
        send_failed(json!({
            "outcome": outcome, "reason": reason.as_str(),
            "intent_id": intent, "earlier_out": earlier_out,
        }))
    }

    /// 0005's void: a payment that never left the phone is given up.
    fn discard(&mut self, intent: &str) -> Result<(), ErrorBody> {
        let args = object_of(vec![("intentId", JsValue::string(intent))]);
        self.intents
            .own_write("intents.void", args, self.clocks.wall_ms)?;
        Ok(())
    }

    /// A broadcast ended with `payload`, its whole response: the outcome goes
    /// to the journal, the payment to the history, and the request is
    /// answered.
    fn ended(&mut self, id: u64, sent: &Sent, payload: &[u8]) -> Out {
        let Broadcast {
            outcome,
            source,
            class,
            reason,
        } = broadcast(payload, &sent.hash);
        let intent = sent.record.intent.as_str();
        let text = |text: Option<&str>| text.map_or(JsValue::Null, JsValue::string);
        let args = object_of(vec![
            ("intentId", JsValue::string(intent)),
            ("handoffId", JsValue::string(sent.handoff.as_str())),
            ("outcome", JsValue::string(outcome)),
            ("source", text(source.as_deref())),
            ("reasonClass", text(class)),
        ]);
        if let Err(error) = self
            .intents
            .own_write("intents.outcome", args, self.clocks.wall_ms)
        {
            // The handoff stays open: possibly sent, which is the safe
            // reading.
            crate::log::error(
                "a payment's outcome couldn't be written",
                json!({ "outcome": outcome, "code": error.code }),
            );
        }
        crate::log::info(
            "a payment's broadcast ended",
            json!({ "chain_id": sent.record.chain_id, "outcome": outcome, "source": source, "class": class }),
        );
        if matches!(outcome, "rejected" | "not_sent") {
            return refuse(id, &self.failed(outcome, reason, intent, 1));
        }
        let payment = self.write_history(sent, outcome);
        reply(
            id,
            &json!({
                "outcome": outcome, "hash": sent.hash, "nonce": sent.record.nonce,
                "intent_id": intent, "payment_id": payment,
            }),
        )
    }
}

/// How a broadcast ended.
struct Broadcast {
    outcome: &'static str,
    source: Option<String>,
    /// A refusal's class, for the journal.
    class: Option<&'static str>,
    /// Why, where nothing went out or every node refused it.
    reason: Reason,
}

/// How the broadcast of the bytes whose hash is `hash` ended (`broadcastIntent`):
/// `sent` only if the answer names these very bytes, `rejected` or `not_sent`
/// only if the failure says so, and `uncertain` otherwise.
fn broadcast(payload: &[u8], hash: &str) -> Broadcast {
    let short = |source: &Value| {
        let source = source.as_str().filter(|text| !text.is_empty())?;
        (source.len() <= 64).then(|| source.to_owned())
    };
    let mut ended = Broadcast {
        outcome: "uncertain",
        source: None,
        class: None,
        reason: Reason::Other,
    };
    let Ok(response) = serde_json::from_slice::<Value>(payload) else {
        return ended;
    };
    if let Some(result) = response.get("result") {
        let named = result["hash"]
            .as_str()
            .is_some_and(|named| named.eq_ignore_ascii_case(hash));
        if named && result["outcome"] == "sent" {
            ended.outcome = "sent";
        }
        ended.source = short(&result["source"]);
        return ended;
    }
    let error = &response["error"];
    let data = &error["data"];
    match data["outcome"].as_str() {
        Some("rejected") => {
            ended.outcome = "rejected";
            let code = data["props"].get("code").map(Value::to_string);
            let message: Vec<u16> = data["message"]
                .as_str()
                .unwrap_or_default()
                .encode_utf16()
                .collect();
            if let Some(refusal) = fc_chain::broadcast_refusal(code.as_deref(), &message) {
                ended.class = Some(failure::class(refusal));
                ended.reason = refusal.into();
            }
        }
        Some("not_sent") => {
            ended.outcome = "not_sent";
            ended.reason = if error["code"] == "too_large" {
                Reason::TooLarge
            } else {
                Reason::Provider
            };
        }
        _ => {}
    }
    ended
}

/// `send_failed` (design 0022, Answers) for a payment that ended before it was
/// written down: nothing is held.
fn unsent(reason: Reason) -> ErrorBody {
    send_failed(json!({ "outcome": "not_sent", "reason": reason.as_str() }))
}

fn send_failed(data: Value) -> ErrorBody {
    ErrorBody::new(ErrorCode::SendFailed, "The payment wasn't sent").with_data(data)
}

/// Why the journal didn't take a line, so that nothing goes out.
fn unwritten(error: &ErrorBody) -> Reason {
    let code = error
        .data
        .as_ref()
        .and_then(|data| data["code"].as_str())
        .unwrap_or_default();
    crate::log::warn(
        "a payment couldn't be written down, so it isn't sent",
        json!({ "code": code }),
    );
    match code {
        "INTENT_ACCOUNT_LIMIT"
        | "INTENT_STORE_LIMIT"
        | "INTENT_STORE_FULL"
        | "INTENT_REPLACEMENT_LIMIT"
        | "INTENT_HANDOFF_LIMIT" => Reason::Full,
        "INTENT_TOO_LARGE" => Reason::TooLarge,
        _ if error.code == ErrorCode::Storage => Reason::Storage,
        _ => Reason::Other,
    }
}

fn waiting() -> ErrorBody {
    ErrorBody::new(
        ErrorCode::SendWaiting,
        "Another payment of this account is being sent",
    )
}

/// A held payment's method that `may` doesn't name now.
fn not_offered() -> ErrorBody {
    invalid("This can't be done with the payment now")
        .with_data(json!({ "code": "SEND_NOT_OFFERED" }))
}

fn invalid(message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::InvalidArgument, message)
}

fn object<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>, ErrorBody> {
    crate::approvals::object(value, required, optional)
}

fn text<'a>(fields: &'a Map<String, Value>, name: &str) -> Result<&'a str, ErrorBody> {
    fields
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("{name}: expected a string")))
}

fn object_of(members: Vec<(&str, JsValue)>) -> JsValue {
    JsValue::Object(
        members
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect(),
    )
}

fn reply(id: u64, result: &Value) -> Out {
    crate::vault::json_result(id, result)
        .map_or_else(|| refuse(id, &crate::vault::internal()), Out::Send)
}

fn refuse(id: u64, error: &ErrorBody) -> Out {
    Out::Send(crate::vault::error_payload(id, error))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sent` needs the broadcaster's word for these very bytes, whatever the
    /// chain thread made of it.
    #[test]
    fn only_these_bytes_are_sent() {
        let hash = format!("0x{}", "ab".repeat(32));
        let other = format!("0x{}", "cd".repeat(32));
        for (result, outcome) in [
            (json!({ "hash": hash, "outcome": "sent" }), "sent"),
            (
                json!({ "hash": hash.to_uppercase().replace("0X", "0x"), "outcome": "sent" }),
                "sent",
            ),
            (json!({ "hash": other, "outcome": "sent" }), "uncertain"),
            (json!({ "hash": hash, "outcome": "uncertain" }), "uncertain"),
            (json!({ "outcome": "sent" }), "uncertain"),
            (json!(null), "uncertain"),
        ] {
            let payload = json!({ "result": result }).to_string();
            assert_eq!(
                broadcast(payload.as_bytes(), &hash).outcome,
                outcome,
                "{payload}"
            );
        }
        assert_eq!(broadcast(b"", &hash).outcome, "uncertain");
    }
}
