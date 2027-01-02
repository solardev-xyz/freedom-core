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
//! - **What went out is followed** (SND-5) until its block is final, with its
//!   receipt and the history on the way ([`follow`]).
//! - **A page's payment** (SND-4) comes from its own request
//!   ([`crate::eip1193`]), once nothing is left to ask. Between the count and
//!   the signature that request looks at the page one last time, and every
//!   answer goes back through it ([`page`]).
//! - **On desktop** (design 0025, DSK-1), once main's hello took `sends`:
//!   the same, with main in the app's place, and three differences. What
//!   acts is main's own, and a resend or a closing spends the user's token
//!   that main presents (`intent-resend`, `intent-close`), bound to the
//!   payment as the core's journal has it (Q33): a resend is of its latest
//!   transaction only, as the reference's. A payment is never given up:
//!   `send.discard` isn't served, nor offered (Q32). And `send.start` takes
//!   main's `row` (DSK-3): the journal's kind and origin, and display members
//!   for the history row's first write. Everything else of the row is the
//!   core's, from the journal ([`history`]). A page's payment from a vault
//!   account comes here too (DSK-2), and main hears the history row's id
//!   beside its hash.
//! - **A Safe's executor on desktop** (design 0025, DSK-5a): a `send.start`
//!   presenting the `executor-send` token a Safe step minted is always a new
//!   payment, journaled under the step's intent key, which the token binds
//!   and no caller names; one held under the key is refused
//!   (`INTENT_HELD`), nothing signed. A deployment's speed-up is its own
//!   replacement, under a new `safe.deploy`'s token ([`executor`]). The
//!   account that signs a payment again is found as main finds it today
//!   (`replacementAccountOf`), and `send.list` carries main's members
//!   ([`held`]).
//! - Nothing here logs an address, a hash or a node's text.

mod executor;
mod follow;
mod held;
mod history;
mod page;

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use fc_chain::machine::ReadOptions;
use fc_eip1193::Answer;
use fc_evm::Transaction;
use fc_json::JsValue;
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_protocol::message::Context;
use fc_sends::failure::Reason;
use fc_sends::fees::Fees;
use fc_sends::tracker::{Ask, Tracker};
use fc_sends::{failure, fees, nonce};
use fc_vault::state::VaultState;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::approvals::{Approvals, Clocks};
use crate::phone::ChainRead;
use crate::signing;
use crate::vault::{Out, SUSPEND_CHECK, Vault};
pub use follow::Notes;
use follow::Receipts;
use held::Record;
pub use held::replacement;
use history::{Asset, Row};
pub use page::{FromPage, Page, Payment, ToPage};

pub const METHODS: &[&str] = &[
    "send.start",
    "send.again",
    "send.replace",
    "send.discard",
    "send.close",
    "send.fees",
    "send.list",
];

/// The bit that marks a send's own chain reads' tags: below a page send's
/// ([`crate::eip1193::SEND_TAG`]), a Safe's and the Swarm thread's, and never
/// with one of them.
pub const SENDS_TAG: u64 = 1 << 60;

/// The most sends under way at once; past it `busy` (design 0022, Bounds).
const MAX_UNDER_WAY: usize = 64;

/// The most that wait for an account's turn, or a site's; past it
/// `send_waiting`.
pub const MAX_WAITING: usize = 8;

/// How long one waits for its turn: as long as a token lives.
const TURN_MS: u64 = 120_000;

/// The nonce's read and a page's last look, together; and a replacement's fee
/// quote.
const READ_MS: u64 = 30_000;

/// A broadcast's deadline, its reconciliation included.
const BROADCAST_MS: u64 = 60_000;

/// The longest symbol the history takes.
const MAX_SYMBOL: usize = 64;

/// The kinds main may name in a desktop's `send.start` (design 0025, "Methods
/// and protocol"): a Safe's come from their keys.
const ROW_KINDS: [&str; 2] = ["wallet-send", "dapp-send"];

/// The longest origin a desktop's `send.start` names, in UTF-16 units, as the
/// journal counts it.
const MAX_ORIGIN: usize = 2048;

/// The most that main's display members take in a history row, as JSON.
const MAX_METADATA: usize = 4096;

/// The members of a row's metadata that are the core's to write, or the
/// phone's path's: main's display members may not set them. `symbol` and
/// `decimals` come from `asset`.
const OWN_MEMBERS: [&str; 9] = [
    "intentId",
    "outcome",
    "finality",
    "phoneCheck",
    "safeAddress",
    "safeTxHash",
    "executor",
    "symbol",
    "decimals",
];

pub fn handles(method: &str) -> bool {
    METHODS.contains(&method)
}

/// What the event loop's vault gives a send, for one step.
pub struct Hold<'a> {
    pub state: &'a VaultState,
    pub approvals: &'a mut Approvals,
    pub intents: &'a mut crate::intents::IntentStore,
    pub payments: &'a mut crate::payments_store::Store,
    pub tracker: &'a mut Tracker,
    pub clocks: Clocks,
    /// The app is in front; a desktop always is.
    pub front: bool,
    /// Desktop's core, under design 0025's switch: a resend and a closing
    /// take main's token, and nothing is given up.
    pub desktop: bool,
    /// Main's display members of each held payment that has no row yet, by
    /// its id (design 0025, "The row"): the first write of its row takes
    /// them, whichever step makes it, and they go with it, or with the
    /// payment's end. At most as many as the journal holds.
    pub displays: &'a mut BTreeMap<String, Map<String, Value>>,
    /// The accounts [`Hold::signer_of`] found for a sender and its recorded
    /// index in this step: the records and the vault don't change within
    /// one, and each look derives every vault account's address.
    pub resolved: BTreeMap<(String, Option<u32>), Option<Signer>>,
    pub notes: Notes,
}

/// The account that signs a held payment again: its index and kind.
pub type Signer = (u32, crate::accounts::SignerKind);

/// Whose turn it is about: a chain and an address, in lowercase.
type Account = (u64, String);

/// See the module documentation.
#[derive(Default)]
pub struct Sends {
    /// The requests under way, by their id.
    open: BTreeMap<u64, Open>,
    /// Each account's requests: the first has the turn.
    turns: BTreeMap<Account, VecDeque<u64>>,
    /// The chain reads out, by tag.
    reads: BTreeMap<u64, Reader>,
    next_tag: u64,
    /// The receipts that are read.
    receipts: Receipts,
    /// Something of [`follow`]'s waits for the app to come back.
    put_off: bool,
}

/// Whose a chain read is.
enum Reader {
    /// The request with this id.
    Request(u64),
    /// The tracker's.
    Label(Ask),
    /// The receipt of a payment that just went out.
    Watched(Row),
    /// The receipt of a pending row of the history.
    Swept(Row),
    /// What a sweep reads further of a row without an intent, on desktop.
    Taken(Row, follow::Taken),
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
    /// It has the turn, and the account's count is being read, since then.
    Count {
        account: Account,
        start: Start,
        since: Instant,
    },
    /// A page's: the account's count is this, and the page is being looked at.
    Look {
        account: Account,
        start: Start,
        pending: u64,
    },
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
        /// Desktop's: the `intent-resend` token main presents.
        token: Option<Zeroizing<String>>,
    },
    Replace {
        intent: String,
        fees: Fees,
        token: Zeroizing<String>,
    },
    /// Desktop's: a Safe deployment's speed-up, a new `safe.deploy`'s send
    /// signed at the held deployment's nonce under its token (design 0025,
    /// "A Safe's executor").
    SpeedUp(executor::SpeedUp),
    Discard {
        intent: String,
    },
    Close {
        intent: String,
        /// Where the app was told that its nonce is used.
        block: u64,
        /// Desktop's: the `intent-close` token main presents.
        token: Option<Zeroizing<String>>,
    },
}

impl Work {
    fn token(&self) -> Option<&str> {
        match self {
            Work::Start(start) => start.token(),
            Work::Replace { token, .. } => Some(token),
            Work::SpeedUp(speed_up) => Some(speed_up.token()),
            Work::Again { token, .. } | Work::Close { token, .. } => {
                token.as_deref().map(String::as_str)
            }
            Work::Discard { .. } => None,
        }
    }
}

/// A new payment, as it was approved: everything but its nonce.
pub struct Start {
    index: u32,
    expect: Value,
    /// `sign.transaction`'s `tx`, without a nonce.
    tx: Map<String, Value>,
    yes: Yes,
    asset: Option<Asset>,
    /// What main says of a desktop's payment; an app's and a page's say
    /// nothing.
    row: Box<MainsRow>,
}

/// A desktop's `send.start`'s `row` (design 0025, "The row"): the journal's
/// kind and origin, where 0022's aren't meant, and main's display members of
/// the history row (the agent's `source` and `assetSymbol`, a domain step's
/// `domainOperationId`, `domain` and `domainStep`), which go with its first
/// write alone. The journal keeps no more, so a row written at a later start
/// has none of them.
#[derive(Default)]
struct MainsRow {
    kind: Option<&'static str>,
    origin: Option<String>,
    metadata: Map<String, Value>,
}

/// What lets a new payment be signed.
enum Yes {
    /// The wallet's own: its `wallet-send` token.
    Wallet(Zeroizing<String>),
    /// A Safe step's executor on desktop (design 0025, "A Safe's
    /// executor"): the `executor-send` token `safe.execute` or
    /// `safe.deploy` minted, and the step's intent key, which the token
    /// binds.
    Executor {
        token: Zeroizing<String>,
        key: String,
    },
    /// A page's: the user's yes, good until then by the vault's clock.
    Page { approved: Approved, until: u64 },
    /// A page's, which its site's rule answers.
    Rule,
}

/// A yes to a page's payment: its token is made and spent as it is signed, as
/// a page's signature's is.
struct Approved {
    /// The prompt it was given on.
    handle: String,
    /// What a `dapp-send` token binds.
    payload: String,
}

impl Start {
    fn token(&self) -> Option<&str> {
        match &self.yes {
            Yes::Wallet(token) | Yes::Executor { token, .. } => Some(token),
            Yes::Page { .. } | Yes::Rule => None,
        }
    }

    /// The intent key a Safe step's payment is journaled under.
    fn key(&self) -> Option<&str> {
        match &self.yes {
            Yes::Executor { key, .. } => Some(key),
            _ => None,
        }
    }
}

/// A payment handed over, whose broadcast is out.
pub struct Sent {
    record: Record,
    handoff: String,
    /// The hash of the bytes that went out.
    hash: String,
    asset: Option<Asset>,
    /// The site whose rule answered it.
    ruled: Option<String>,
}

/// What [`Hold::hand_over`] gives: what goes to the broadcaster.
struct Handed {
    sent: Sent,
    raw: String,
}

/// Why a payment isn't sent.
struct Refusal {
    /// What the app is told.
    error: Box<ErrorBody>,
    /// What a page hears, in the reference's words.
    text: String,
}

/// More than two minutes have gone since the user's yes.
fn expired() -> Refusal {
    ErrorBody::new(ErrorCode::NotAuthorized, "confirmation expired").into()
}

impl From<ErrorBody> for Refusal {
    fn from(error: ErrorBody) -> Self {
        let text = if error.code == ErrorCode::NotAuthorized {
            format!("Signing was not confirmed: {}", error.message)
        } else {
            failure::page_text(&error.message, false)
        };
        Refusal {
            error: Box::new(error),
            text,
        }
    }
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
        // A token is burnt at its first presentation, however the request
        // ends: every one at the top of the params, as they came, whether or
        // not they parse, and whichever of them a parser keeps.
        let Presented { tokens, named } = presented(raw.unwrap_or_default());
        let result = match fc_evm::parse_json(raw.unwrap_or("{}")) {
            Err(_) => Err(invalid("Invalid parameters")),
            // Whatever either is: a parser keeps one, and the other was
            // presented all the same.
            Ok(_) if named > 1 => Err(invalid("token: given more than once")),
            Ok(params) => match method {
                "send.list" => held::list(&mut hold, &params, &self.broadcasting())
                    .map(|page| outs.push(reply(id, &page))),
                "send.fees" => self.fees(id, context, &params, &mut hold, &mut outs),
                _ => self.queue(id, method, context, &params, &mut hold, &mut outs),
            },
        };
        if let Err(error) = result {
            for token in &tokens {
                hold.approvals.burn(token);
            }
            outs.push(refuse(id, &error));
        }
        self.follow(&mut hold, &mut outs);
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
                // A Safe step's key is looked at as the request arrives,
                // before any turn or read, as `sendUnderKey` looks under the
                // key's lock before the account's: a settlement meanwhile
                // frees no key it found held (design 0025).
                if let Some(key) = start.key() {
                    hold.fresh_under(key, &account)?;
                }
                (account, Work::Start(start))
            }
            "send.again" => {
                let fields = object(params, &hold.token_named(&["intent_id"]), &["hash"])?;
                let record = hold.record(text(fields, "intent_id")?)?;
                let hash = match fields.get("hash") {
                    None => None,
                    Some(_) => Some(text(fields, "hash")?.to_owned()),
                };
                let token = token_of(fields)?;
                let intent = record.intent.clone();
                (
                    record.account(),
                    Work::Again {
                        intent,
                        hash,
                        token,
                    },
                )
            }
            // A Safe deployment's speed-up names its transaction, a new
            // `safe.deploy`'s (design 0025, "A Safe's executor").
            "send.replace" if hold.desktop && params.get("tx").is_some() => {
                let speed_up = executor::SpeedUp::of(params, hold)?;
                (speed_up.account(), Work::SpeedUp(speed_up))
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
            // Never a desktop's (Q32): its table doesn't serve it.
            "send.discard" if !hold.desktop => {
                let fields = object(params, &["intent_id"], &[])?;
                let record = hold.record(text(fields, "intent_id")?)?;
                let intent = record.intent.clone();
                (record.account(), Work::Discard { intent })
            }
            "send.close" => {
                let named = hold.token_named(&["intent_id", "block"]);
                let fields = object(params, &named, &[])?;
                let record = hold.record(text(fields, "intent_id")?)?;
                let block = fields["block"]
                    .as_u64()
                    .ok_or_else(|| invalid("block: expected a block's number"))?;
                let token = token_of(fields)?;
                let intent = record.intent.clone();
                (
                    record.account(),
                    Work::Close {
                        intent,
                        block,
                        token,
                    },
                )
            }
            _ => return Err(ErrorBody::new(ErrorCode::UnknownMethod, "Unknown method")),
        };
        let until = hold.clocks.vault_ms.saturating_add(TURN_MS);
        self.enter(id, context, account, until, work, hold, outs)
            .map_err(|refusal| *refusal.error)
    }

    /// Puts `work` behind the others of its account.
    #[allow(clippy::too_many_arguments)]
    fn enter(
        &mut self,
        id: u64,
        context: &Context,
        account: Account,
        until: u64,
        work: Work,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) -> Result<(), Refusal> {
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
                    until,
                    work,
                },
            },
        );
        self.turns.entry(account.clone()).or_default().push_back(id);
        self.run(&account, hold, outs);
        Ok(())
    }

    /// What a page's request says of its payment.
    pub fn page(&mut self, message: FromPage, vault: &mut Vault) -> Vec<Out> {
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        match message {
            FromPage::Pay(page) => {
                let Page {
                    id,
                    context,
                    account,
                    until,
                    start,
                } = *page;
                let work = Work::Start(start);
                if let Err(refusal) =
                    self.enter(id, &context, account, until, work, &mut hold, &mut outs)
                {
                    outs.push(answer(id, &context, Err(refusal), hold.desktop));
                }
            }
            FromPage::Sign(id) => match self.open.remove(&id) {
                Some(Open {
                    context,
                    step:
                        Step::Look {
                            account,
                            start,
                            pending,
                        },
                }) => self.pays(
                    id,
                    context,
                    &account,
                    &start,
                    Ok(pending),
                    &mut hold,
                    &mut outs,
                ),
                _ => outs.push(refuse(id, &crate::vault::internal())),
            },
            FromPage::Ended(id) => {
                if let Some(open) = self.open.remove(&id) {
                    self.over(id, &open.step, &mut hold, &mut outs);
                }
            }
        }
        self.follow(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }

    /// The one step of request `id`'s new payment, with the account's count,
    /// and then the account's next.
    #[allow(clippy::too_many_arguments)]
    fn pays(
        &mut self,
        id: u64,
        context: Context,
        account: &Account,
        start: &Start,
        pending: Result<u64, Refusal>,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) {
        let done = pending.and_then(|pending| hold.pay(&context, account, start, pending));
        if let Some(token) = start.token() {
            hold.approvals.burn(token);
        }
        self.leave(account, id);
        self.acted(id, context, done.map(Some), hold.desktop, outs);
        self.run(account, hold, outs);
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
                // And again at its turn, before its count: a payment
                // another request committed under the key meanwhile refuses
                // it, whatever the count would say.
                let fresh = start.key().map(|key| hold.fresh_under(key, account));
                if let Some(Err(error)) = fresh {
                    if let Some(token) = start.token() {
                        hold.approvals.burn(token);
                    }
                    self.leave(account, id);
                    self.acted(id, context, Err(error.into()), hold.desktop, outs);
                    continue;
                }
                let params = json!([account.1, "pending"]).to_string();
                let method = "eth_getTransactionCount";
                outs.push(self.read(id, account.0, method, params, READ_MS));
                let step = Step::Count {
                    account: account.clone(),
                    start,
                    since: Instant::now(),
                };
                self.open.insert(id, Open { context, step });
                return;
            }
            let done = self.act(&context, &work, hold);
            if let Some(token) = work.token() {
                hold.approvals.burn(token);
            }
            self.leave(account, id);
            self.acted(id, context, done, hold.desktop, outs);
        }
    }

    /// What `work`, but a new payment, does at its turn. What it hands over,
    /// if it does.
    fn act(
        &self,
        context: &Context,
        work: &Work,
        hold: &mut Hold<'_>,
    ) -> Result<Option<Handed>, Refusal> {
        let broadcasting = self.broadcasting();
        match work {
            Work::Again {
                intent,
                hash,
                token,
            } => {
                hold.offered(intent, &broadcasting, |may| may.again)?;
                if let Some(token) = token {
                    hold.resend_spent(context, intent, hash.as_deref(), token)?;
                }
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
            Work::SpeedUp(speed_up) => speed_up.run(context, hold, &broadcasting).map(Some),
            Work::Discard { intent } => {
                hold.offered(intent, &broadcasting, |may| may.discard)?;
                hold.discard(intent)?;
                Ok(None)
            }
            Work::Close {
                intent,
                block,
                token,
            } => {
                hold.offered(intent, &broadcasting, |may| may.close)?;
                hold.close(
                    context,
                    intent,
                    *block,
                    token.as_deref().map(String::as_str),
                )?;
                Ok(None)
            }
            Work::Start(_) => Err(crate::vault::internal().into()),
        }
    }

    /// Request `id`, its turn over: its broadcast starts, or it is answered.
    fn acted(
        &mut self,
        id: u64,
        context: Context,
        done: Result<Option<Handed>, Refusal>,
        desktop: bool,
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
            Ok(None) => outs.push(answer(id, &context, Ok(json!({})), desktop)),
            Err(refusal) => outs.push(answer(id, &context, Err(refusal), desktop)),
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
        let (whose, options) = (Reader::Request(id), ReadOptions::default());
        self.ask(whose, chain_id, method, params, options, deadline_ms)
    }

    fn ask(
        &mut self,
        whose: Reader,
        chain_id: u64,
        method: &'static str,
        params: String,
        options: ReadOptions,
        deadline_ms: u64,
    ) -> Out {
        let tag = SENDS_TAG | self.next_tag;
        self.next_tag = (self.next_tag + 1) & (SENDS_TAG - 1);
        self.reads.insert(tag, whose);
        Out::ChainRead(ChainRead {
            tag,
            chain_id,
            method,
            params,
            options,
            deadline_ms,
        })
    }

    /// The chain thread answered one of these reads: `payload`, its whole
    /// response. One whose request has ended is dropped.
    pub fn chain_read_done(&mut self, tag: u64, payload: &[u8], vault: &mut Vault) -> Vec<Out> {
        let id = match self.reads.remove(&tag) {
            Some(Reader::Request(id)) => id,
            Some(whose) => return self.heard(whose, payload, vault),
            None => return Vec::new(),
        };
        let Some(Open { context, step }) = self.open.remove(&id) else {
            return Vec::new();
        };
        let mut outs = Vec::new();
        let mut used = None;
        let mut hold = vault.sends();
        match step {
            Step::Count {
                account,
                start,
                since,
            } => match counted(account.0, payload) {
                Ok(pending) if context.page.is_some() => {
                    let spent = u64::try_from(since.elapsed().as_millis()).unwrap_or(READ_MS);
                    let left_ms = crate::testhooks::send_look_ms(READ_MS).saturating_sub(spent);
                    outs.push(Out::Page(ToPage::Look { id, left_ms }));
                    let step = Step::Look {
                        account,
                        start,
                        pending,
                    };
                    self.open.insert(id, Open { context, step });
                }
                count => self.pays(id, context, &account, &start, count, &mut hold, &mut outs),
            },
            Step::Fees(old) => {
                let today = held::quoted(payload);
                outs.push(match fees::offer(&old, today.as_ref()) {
                    Some(offer) => reply(id, &json!({ "fees": held::fees_json(&offer) })),
                    None => refuse(id, &unsent(Reason::Fees).error),
                });
            }
            Step::Broadcast(sent) => {
                let ended = hold.ended(&sent, payload);
                // A rule's payment marks the site's last use, once it may be
                // out.
                used = sent.ruled.filter(|_| ended.is_ok());
                outs.push(answer(id, &context, ended, hold.desktop));
            }
            step @ (Step::Turn { .. } | Step::Look { .. }) => {
                self.open.insert(id, Open { context, step });
            }
        }
        self.follow(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        if let Some(site) = used {
            outs.extend(vault.eip1193_touch(&site, None));
        }
        outs
    }

    /// Whether request `id` is still open here.
    pub fn has(&self, id: u64) -> bool {
        self.open.contains_key(&id)
    }

    /// A cancel of request `id`: it ends if nothing of it is signed yet, and
    /// goes on otherwise. A page's is its own request's to end.
    pub fn cancel(&mut self, id: u64, vault: &mut Vault) -> Vec<Out> {
        match self.open.get(&id) {
            Some(open) if open.context.page.is_none() => match open.step {
                Step::Broadcast(_) => Vec::new(),
                _ => {
                    let error = ErrorBody::new(ErrorCode::Cancelled, "Cancelled");
                    self.end(id, error.into(), vault)
                }
            },
            _ => Vec::new(),
        }
    }

    /// Ends request `id`, of which nothing is signed, with `refusal`.
    fn end(&mut self, id: u64, refusal: Refusal, vault: &mut Vault) -> Vec<Out> {
        let Some(open) = self.open.remove(&id) else {
            return Vec::new();
        };
        let mut hold = vault.sends();
        let mut outs = vec![answer(id, &open.context, Err(refusal), hold.desktop)];
        self.over(id, &open.step, &mut hold, &mut outs);
        self.follow(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }

    /// Request `id` ended at `step`, with nothing of it signed: its token is
    /// burnt, and its turn passed on.
    fn over(&mut self, id: u64, step: &Step, hold: &mut Hold<'_>, outs: &mut Vec<Out>) {
        let (token, account) = match step {
            Step::Turn { account, work, .. } => (work.token(), Some(account)),
            Step::Count { account, start, .. } | Step::Look { account, start, .. } => {
                (start.token(), Some(account))
            }
            Step::Fees(_) | Step::Broadcast(_) => (None, None),
        };
        if let Some(token) = token {
            hold.approvals.burn(token);
        }
        if let Some(account) = account {
            self.leave(account, id);
            self.run(account, hold, outs);
        }
    }

    /// When the first of those that wait for a turn has waited long enough, or
    /// a payment is looked at again.
    pub fn next_wakeup(&self, vault: &Vault) -> Option<Instant> {
        let now = vault.approval_ms();
        let left = |until: u64| Duration::from_millis(until.saturating_sub(now));
        let turn = self.waiting().map(|(_, until)| until).min();
        // The vault's clock counts sleep, and the loop's wait may not.
        let turn = turn.map(|until| left(until).min(SUSPEND_CHECK));
        // This one needn't be so exact: `host.lifecycle` wakes the loop.
        let look = self.follow_due(vault).map(left);
        [turn, look]
            .into_iter()
            .flatten()
            .min()
            .map(|left| Instant::now() + left)
    }

    /// Ends those that have waited for their turn long enough, and looks at
    /// the payments that are due.
    pub fn tick(&mut self, vault: &mut Vault) -> Vec<Out> {
        let now = vault.approval_ms();
        let due: Vec<u64> = self
            .waiting()
            .filter(|(_, until)| *until <= now)
            .map(|(id, _)| id)
            .collect();
        let mut outs = Vec::new();
        for id in due {
            outs.extend(self.end(id, waiting(), vault));
        }
        if self.follow_due(vault).is_some_and(|due| due <= now) {
            let mut hold = vault.sends();
            self.follow(&mut hold, &mut outs);
            vault.after_send(&mut outs);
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
    // An app's payment has 0022's kind and no origin: `row` is a desktop's.
    let optional: &[&str] = match hold.desktop {
        true => &["asset", "row"],
        false => &["asset"],
    };
    let fields = object(params, &["account", "expect", "tx", "token"], optional)?;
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
    let token = Zeroizing::new(text(fields, "token")?.to_owned());
    let row = fields
        .get("row")
        .map(mains_row)
        .transpose()?
        .unwrap_or_default();
    // A Safe step's `executor-send`, on desktop: its payment goes under the
    // step's key, which its token binds (design 0025, "A Safe's executor").
    let key = hold
        .desktop
        .then(|| hold.approvals.executor_key(&token))
        .flatten();
    let yes = match key {
        Some(key) => {
            executor::admits(&key, &row)?;
            Yes::Executor {
                token,
                key: key.key,
            }
        }
        None => Yes::Wallet(token),
    };
    let start = Start {
        index,
        expect: fields["expect"].clone(),
        tx: tx.clone(),
        yes,
        asset: fields.get("asset").map(asset).transpose()?,
        row: Box::new(row),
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

/// A desktop's `row { kind?, origin?, metadata? }`, within its bounds. Each
/// member given is checked, and none is taken for another: a kind that isn't
/// one of [`ROW_KINDS`], an origin that is empty or past [`MAX_ORIGIN`], and
/// metadata that is no object, sets one of [`OWN_MEMBERS`] or is past
/// [`MAX_METADATA`] are refused. The core can't tell a site's key from any
/// other text, as with every key main attests (fc-approval's stores).
fn mains_row(value: &Value) -> Result<MainsRow, ErrorBody> {
    let fields = object(value, &[], &["kind", "origin", "metadata"])?;
    let kind = match fields.get("kind") {
        None => None,
        Some(kind) => Some(
            ROW_KINDS
                .into_iter()
                .find(|known| kind == known)
                .ok_or_else(|| invalid("row.kind: expected wallet-send or dapp-send"))?,
        ),
    };
    let origin = match fields.get("origin") {
        None => None,
        Some(origin) => {
            let fits =
                |origin: &&str| !origin.is_empty() && origin.encode_utf16().count() <= MAX_ORIGIN;
            let origin = origin.as_str().filter(fits).ok_or_else(|| {
                invalid("row.origin: expected a site's key or freedom-agent, of at most 2048 characters")
            })?;
            Some(origin.to_owned())
        }
    };
    let metadata = match fields.get("metadata") {
        None => Map::new(),
        Some(metadata) => {
            let members = metadata
                .as_object()
                .ok_or_else(|| invalid("row.metadata: expected an object"))?;
            if let Some(own) = members
                .keys()
                .find(|name| OWN_MEMBERS.contains(&name.as_str()))
            {
                return Err(invalid(format!(
                    "row.metadata: {} is the core's to write",
                    fc_evm::shortened(own)
                )));
            }
            // As the history keeps it: `JSON.stringify`'s text, whose
            // numbers are JavaScript's (`1e20` is 21 digits).
            let stored = fc_json::parse(&metadata.to_string()).map(|value| value.stringify().len());
            if stored.map_or(true, |stored| stored > MAX_METADATA) {
                return Err(invalid("row.metadata: larger than 4 KiB"));
            }
            members.clone()
        }
    };
    Ok(MainsRow {
        kind,
        origin,
        metadata,
    })
}

/// The `token` members at the top of a request's params.
#[derive(Default)]
struct Presented {
    /// Each whose value is a string, whichever of them a parser would keep.
    tokens: Vec<Zeroizing<String>>,
    /// How many are named `token`, whatever their values.
    named: usize,
}

/// The `token` members at the top of a request's params, `raw`, read without
/// parsing anything else: params that don't parse whole (nested deeper than
/// they may be, say) still presented their token. A name is read as JSON
/// reads it, escapes and all.
fn presented(raw: &str) -> Presented {
    let bytes = raw.as_bytes();
    let mut found = Presented::default();
    let mut at = spaces(bytes, 0);
    if bytes.get(at) != Some(&b'{') {
        return found;
    }
    at += 1;
    loop {
        at = spaces(bytes, at);
        let Some(end) = string_end(bytes, at) else {
            return found;
        };
        let name = raw
            .get(at..end)
            .and_then(|name| serde_json::from_str::<String>(name).ok());
        at = spaces(bytes, end);
        if bytes.get(at) != Some(&b':') {
            return found;
        }
        at = spaces(bytes, at + 1);
        let Some(end) = value_end(bytes, at) else {
            return found;
        };
        if name.as_deref() == Some("token") {
            found.named += 1;
            let token = raw
                .get(at..end)
                .and_then(|token| serde_json::from_str::<String>(token).ok());
            found.tokens.extend(token.map(Zeroizing::new));
        }
        at = spaces(bytes, end);
        if bytes.get(at) != Some(&b',') {
            return found;
        }
        at += 1;
    }
}

/// Past the JSON whitespace at `at`.
fn spaces(bytes: &[u8], mut at: usize) -> usize {
    while bytes
        .get(at)
        .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        at += 1;
    }
    at
}

/// Past the JSON string that starts at `at`, if one does and ends.
fn string_end(bytes: &[u8], at: usize) -> Option<usize> {
    if bytes.get(at) != Some(&b'"') {
        return None;
    }
    let mut at = at + 1;
    loop {
        match bytes.get(at)? {
            b'\\' => at += 2,
            b'"' => return Some(at + 1),
            _ => at += 1,
        }
    }
}

/// Past the JSON value that starts at `at`, counting its depth rather than
/// descending into it: at the `,` or `}` after a number or a literal, past a
/// string, an array or an object.
fn value_end(bytes: &[u8], mut at: usize) -> Option<usize> {
    let mut depth = 0usize;
    loop {
        match bytes.get(at)? {
            b'"' => {
                at = string_end(bytes, at)?;
                if depth == 0 {
                    return Some(at);
                }
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth == 0 => return Some(at),
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            b',' if depth == 0 => return Some(at),
            _ => {}
        }
        at += 1;
    }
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
    /// What became of a ticked "Always allow".
    #[serde(default)]
    rule: Value,
}

/// The account's `pending` count, from its read's whole response.
fn counted(chain_id: u64, payload: &[u8]) -> Result<u64, Refusal> {
    let answer = crate::eip1193::read_outcome(payload, true);
    let count = answer.as_ref().ok().and_then(JsValue::as_str);
    if let Some(count) = count.and_then(nonce::pending_count) {
        return Ok(count);
    }
    crate::log::warn(
        "an account's count couldn't be read, so its payment isn't sent",
        json!({ "chain_id": chain_id }),
    );
    let mut refusal = unsent(Reason::Provider);
    refusal.text = match answer {
        // The node's answer, though it is no count.
        Ok(_) => failure::page_text("", true),
        Err(_) => heard(payload),
    };
    Err(refusal)
}

/// What a page hears of a chain call that failed with `payload`, its whole
/// response.
fn heard(payload: &[u8]) -> String {
    let message = crate::eip1193::read_outcome(payload, true).err();
    failure::page_text(&message.unwrap_or_default(), false)
}

impl Hold<'_> {
    /// Writes a line of the journal, which those that follow the payment hear
    /// of.
    fn write(&mut self, method: &str, args: JsValue) -> Result<JsValue, ErrorBody> {
        let of = args.get("intentId").and_then(JsValue::as_str);
        let of = of.map(str::to_owned);
        let wall_ms = self.clocks.wall_ms;
        let answer = self.intents.own_write(method, args, wall_ms)?;
        self.notes.wrote.extend(of);
        self.notes.changed = true;
        Ok(answer)
    }

    /// `not_moved` until the hello hands the app's journal and its history to
    /// the core: neither is ever written by two.
    pub fn moved(&mut self) -> Result<(), ErrorBody> {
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

    /// A request's `required` members, and on desktop its `token` too (design
    /// 0025, Q33): a resend or a closing there is main's, with the user's
    /// token it asked for, as today.
    fn token_named<'a>(&self, required: &[&'a str]) -> Vec<&'a str> {
        let mut named = required.to_vec();
        if self.desktop {
            named.push("token");
        }
        named
    }

    /// Spends main's `intent-resend` token on the held payment `intent` as the
    /// journal has it now, under the account's turn, with its latest
    /// transaction, the one that goes out (`intent-ipc.js` `resendBinding`,
    /// which binds the latest it reads and resends it). A desktop resends no
    /// earlier transaction: a `hash` that names another isn't offered. So a
    /// token given before a replacement, or for anything else, is refused,
    /// and nothing goes out.
    fn resend_spent(
        &mut self,
        context: &Context,
        intent: &str,
        hash: Option<&str>,
        token: &str,
    ) -> Result<(), ErrorBody> {
        let record = self.record(intent)?;
        if hash.is_some_and(|hash| !hash.eq_ignore_ascii_case(&record.hash)) {
            return Err(not_offered());
        }
        let payload = json!({
            "intent_id": record.intent,
            "chain_id": record.chain_id.to_string(),
            "sender": record.sender,
            "nonce": record.nonce.to_string(),
            "hash": record.hash,
        });
        let kind = fc_approval::Kind::IntentResend;
        let clocks = self.clocks;
        self.approvals
            .spend_intent(context.caller, token, kind, &payload, clocks)
    }

    /// A new payment's one step (design 0022, "One send, step by step", 5):
    /// its nonce, from the account's count `pending`; signed, written down and
    /// handed over.
    fn pay(
        &mut self,
        context: &Context,
        account: &Account,
        start: &Start,
        pending: u64,
    ) -> Result<Handed, Refusal> {
        let (chain_id, sender) = account;
        // Always a new payment: one held under a Safe step's key is sent
        // again only from its own prompt or board (design 0025). Looked at
        // once more in the step of the commit.
        if let Some(key) = start.key() {
            self.fresh_under(key, account)?;
        }
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms)?;
        let held = intents.held_nonces(*chain_id as f64, sender);
        let nonce = nonce::next(pending, held.into_iter().map(|nonce| nonce as u64))
            .ok_or_else(|| unsent(Reason::Nonce))?;
        let authorization = self.authorization(context, start)?;
        let signed = self.sign(
            context,
            start.index,
            at_nonce(&start.tx, nonce),
            &authorization,
            &start.expect,
        )?;
        if signed.rule["added"] == false {
            let reason = &signed.rule["reason"];
            crate::log::warn(
                "\"Always allow\" couldn't be saved",
                json!({ "reason": reason }),
            );
        }
        let site = context.page.as_ref().map(|page| page.origin.as_str());
        // A page's is its site's, and a Safe step's its key's. A desktop's
        // wallet send names its own, or has 0022's.
        let kind = match (site, start.key()) {
            (Some(_), _) => "dapp-send",
            (None, Some(key)) => executor::kind_of(key).ok_or_else(crate::vault::internal)?,
            (None, None) => start.row.kind.unwrap_or("wallet-send"),
        };
        let origin = site.or(start.row.origin.as_deref());
        let mut from = vec![
            ("kind", JsValue::string(kind)),
            ("walletIndex", JsValue::Number(f64::from(start.index))),
        ];
        from.extend(origin.map(|origin| ("origin", JsValue::string(origin))));
        from.extend(start.key().map(|key| ("key", JsValue::string(key))));
        let args = object_of(vec![
            ("chainId", JsValue::Number(*chain_id as f64)),
            ("sender", JsValue::string(sender.as_str())),
            ("nonce", JsValue::Number(nonce as f64)),
            ("hash", JsValue::string(signed.hash)),
            ("raw", JsValue::string(signed.raw)),
            ("via", JsValue::string("original")),
            ("context", object_of(from)),
        ]);
        let intent = self.commit(args, None)?;
        // Kept for its row's first write, whenever that comes: after this
        // broadcast, a later one's, a sweep or its end.
        let room = self.displays.len() < fc_wallet_state::intents::LIMITS.held;
        if !start.row.metadata.is_empty() && room {
            self.displays
                .insert(intent.clone(), start.row.metadata.clone());
        }
        let mut handed = self.hand_over(&intent, None, start.asset.clone())?;
        if let (Yes::Rule, Some(site)) = (&start.yes, site) {
            handed.sent.ruled = Some(site.to_owned());
        }
        Ok(handed)
    }

    /// `sign.transaction`'s `authorization` for `start`.
    fn authorization(&mut self, context: &Context, start: &Start) -> Result<Value, Refusal> {
        let (approved, until) = match &start.yes {
            Yes::Wallet(token) => return Ok(json!({ "token": **token, "kind": "wallet-send" })),
            Yes::Executor { token, .. } => {
                return Ok(json!({ "token": **token, "kind": "executor-send" }));
            }
            // Its turn is the payment's own.
            Yes::Rule => return Ok(json!({ "standing": { "paused": false } })),
            Yes::Page { approved, until } => (approved, *until),
        };
        // The phone may have slept since the yes.
        if until <= self.clocks.vault_ms {
            return Err(expired());
        }
        let page = context.page.as_ref().ok_or_else(crate::vault::internal)?;
        let payload =
            fc_evm::parse_json(&approved.payload).map_err(|_| crate::vault::internal())?;
        let signer = crate::accounts::Expect::parse(&start.expect)?.address;
        let token = self.approvals.page_token(
            page,
            &approved.handle,
            fc_approval::Kind::DappSend,
            start.index,
            &payload,
            Some(signer),
            self.clocks,
        )?;
        Ok(json!({ "token": *token, "kind": "dapp-send", "handle": approved.handle }))
    }

    /// The same payment at the same nonce, with higher fees: signed under the
    /// `intent-replace` token, written down and handed over. On desktop its
    /// account is the one that signs for its sender now, as main finds it
    /// ([`Hold::signer_of`]); in an app, the one that signed it.
    fn replace(
        &mut self,
        context: &Context,
        intent: &str,
        fees: &Fees,
        token: &str,
    ) -> Result<Handed, Refusal> {
        let record = self.record(intent)?;
        let payment = record.payment()?;
        if fees::check(&payment.fees, fees).is_err() {
            return Err(self.held_unsent(Reason::Fees, intent));
        }
        let index = self.signer_index(&record).ok_or_else(not_offered)?;
        let authorization = json!({ "token": token, "intent": { "id": intent } });
        let tx = record.transaction(payment, fees);
        self.resign(context, &record, index, tx, &authorization)
    }

    /// `tx`, a replacement of the held payment `record` at its nonce,
    /// signed by account `index` of its sender under `authorization`,
    /// written down and handed over.
    fn resign(
        &mut self,
        context: &Context,
        record: &Record,
        index: u32,
        tx: Value,
        authorization: &Value,
    ) -> Result<Handed, Refusal> {
        let intent = record.intent.as_str();
        let expect = json!({ "address": record.sender, "kind": "vault" });
        let signed = self.sign(context, index, tx, authorization, &expect)?;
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
    fn commit(&mut self, args: JsValue, intent: Option<&str>) -> Result<String, Refusal> {
        let committed = self.write("intents.commit", args).map_err(|error| {
            let reason = unwritten(&error);
            let refusal = match intent {
                Some(intent) => self.held_unsent(reason, intent),
                None => unsent(reason),
            };
            refusal.saying(&error)
        })?;
        let intent = committed
            .get("intent")
            .and_then(|view| view.get("intentId"));
        let intent = intent.and_then(JsValue::as_str).map(str::to_owned);
        let intent = intent.ok_or_else(crate::vault::internal)?;
        self.notes.wrote.push(intent.clone());
        crate::testhooks::send_committed();
        Ok(intent)
    }

    /// Writes down that a held payment goes out, by its latest transaction or
    /// the one `hash` names, and gives what goes to the broadcaster.
    fn hand_over(
        &mut self,
        intent: &str,
        hash: Option<&str>,
        asset: Option<Asset>,
    ) -> Result<Handed, Refusal> {
        let record = self.record(intent)?;
        let mut args = vec![("intentId", JsValue::string(intent))];
        args.extend(hash.map(|hash| ("hash", JsValue::string(hash))));
        let answer = self
            .write("intents.handoff", object_of(args))
            .map_err(|error| self.held_unsent(unwritten(&error), intent).saying(&error))?;
        let member = |name| {
            answer
                .get("handoff")
                .and_then(|handoff| handoff.get(name))
                .and_then(JsValue::as_str)
                .map(str::to_owned)
                .ok_or_else(crate::vault::internal)
        };
        let (handoff, hash, raw) = (member("handoffId")?, member("hash")?, member("raw")?);
        Ok(Handed {
            sent: Sent {
                record,
                handoff,
                hash,
                asset,
                ruled: None,
            },
            raw,
        })
    }

    /// `send_failed` for the held payment `intent`, which wasn't handed over
    /// now.
    fn held_unsent(&mut self, reason: Reason, intent: &str) -> Refusal {
        self.failed("not_sent", reason, intent, 0)
    }

    /// `send_failed` for the held payment `intent`: `tried` of its handoffs
    /// ended so now, and one before them may be out all the same.
    fn failed(&mut self, outcome: &str, reason: Reason, intent: &str, tried: usize) -> Refusal {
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
        self.write("intents.void", args)?;
        self.displays.remove(intent);
        Ok(())
    }

    /// A broadcast ended with `payload`, its whole response: the outcome goes
    /// to the journal, and the payment to the history. What the request is
    /// answered.
    fn ended(&mut self, sent: &Sent, payload: &[u8]) -> Result<Value, Refusal> {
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
        if let Err(error) = self.write("intents.outcome", args) {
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
            let mut refusal = self.failed(outcome, reason, intent, 1);
            refusal.text = heard(payload);
            return Err(refusal);
        }
        let payment = self.write_history(sent, outcome);
        Ok(json!({
            "outcome": outcome, "hash": sent.hash, "nonce": sent.record.nonce,
            "intent_id": intent, "payment_id": payment,
        }))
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
fn unsent(reason: Reason) -> Refusal {
    send_failed(json!({ "outcome": "not_sent", "reason": reason.as_str() }))
}

fn send_failed(data: Value) -> Refusal {
    Refusal {
        error: Box::new(
            ErrorBody::new(ErrorCode::SendFailed, "The payment wasn't sent").with_data(data),
        ),
        text: "Transaction failed".to_owned(),
    }
}

impl Refusal {
    /// The same, a page hearing what the journal said: its refusals are the
    /// reference's, and reach a page as they are.
    fn saying(mut self, error: &ErrorBody) -> Self {
        self.text.clone_from(&error.message);
        self
    }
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

fn waiting() -> Refusal {
    Refusal {
        error: Box::new(ErrorBody::new(
            ErrorCode::SendWaiting,
            "Another payment of this account is being sent",
        )),
        text: "Another transaction from this account is waiting for approval.".to_owned(),
    }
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

/// A request's `token`, where it names one.
fn token_of(fields: &Map<String, Value>) -> Result<Option<Zeroizing<String>>, ErrorBody> {
    match fields.get("token") {
        None => Ok(None),
        Some(_) => Ok(Some(Zeroizing::new(text(fields, "token")?.to_owned()))),
    }
}

fn object_of(members: Vec<(&str, JsValue)>) -> JsValue {
    JsValue::Object(
        members
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect(),
    )
}

/// The end of request `id`: a page's goes through its own request, and is a
/// hash or the reference's words. On desktop (design 0025, "The page's") main
/// hears the history row's id beside the hash, `null` where the row couldn't
/// be written, and relays the hash alone: the page's answer never waits on
/// the history.
fn answer(id: u64, context: &Context, result: Result<Value, Refusal>, desktop: bool) -> Out {
    if context.page.is_none() {
        return match result {
            Ok(result) => reply(id, &result),
            Err(refusal) => refuse(id, &refusal.error),
        };
    }
    let answer = match result {
        Ok(result) => {
            let hash = result["hash"].as_str().unwrap_or_default();
            match desktop {
                true => Answer::sent_to_main(hash, result["payment_id"].as_i64()),
                false => Answer::sent(hash),
            }
        }
        Err(refusal) => Answer::unsent(&refusal.text),
    };
    Out::Page(ToPage::Answer { id, answer })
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

    /// The tokens at the top of params that may not parse whole, and none
    /// deeper; whatever the params hold, nothing panics.
    #[test]
    fn a_presented_token_is_found_without_parsing() {
        let deep = format!("{}\"x\"{}", "[".repeat(300), "]".repeat(300));
        let mut cases = vec![
            (r#"{"token":"a","account":0}"#.to_owned(), vec!["a"], 1),
            (
                format!(r#"{{"row":{{"metadata":{deep}}},"token":"b"}}"#),
                vec!["b"],
                1,
            ),
            (
                format!(r#"{{ "token" : "c" , "row" : {deep} }}"#),
                vec!["c"],
                1,
            ),
            (r#"{"token":"d!"}"#.to_owned(), vec!["d!"], 1),
            (
                r#"{"row":{"note":"}\"],{","token":"x"},"token":"e"}"#.to_owned(),
                vec!["e"],
                1,
            ),
            (r#"{"token":"f","token":"g"}"#.to_owned(), vec!["f", "g"], 2),
            (r#"{"token":5,"tx":{}}"#.to_owned(), vec![], 1),
            (r#"{"token":"h","row":[[["#.to_owned(), vec!["h"], 1),
            (r#"{"token":"i"#.to_owned(), vec![], 0),
            (r#"{"token""#.to_owned(), vec![], 0),
            (r#"["token","j"]"#.to_owned(), vec![], 0),
            (String::new(), vec![], 0),
            ("\\".to_owned(), vec![], 0),
        ];
        // A name is a name whatever its value, in either order.
        for other in ["null", "true", "7", "[\"k\"]", "{\"token\":\"k\"}"] {
            cases.push((format!(r#"{{"token":{other},"token":"k"}}"#), vec!["k"], 2));
            cases.push((format!(r#"{{"token":"k","token":{other}}}"#), vec!["k"], 2));
        }
        for (raw, tokens, named) in cases {
            let found = presented(&raw);
            let strings: Vec<String> = found.tokens.iter().map(|token| token.to_string()).collect();
            assert_eq!(strings, tokens, "{raw}");
            assert_eq!(found.named, named, "{raw}");
        }
    }

    /// Nor does any failure say that nothing went out, but the one that does.
    #[test]
    fn only_a_failure_that_says_so_sent_nothing() {
        let hash = format!("0x{}", "ab".repeat(32));
        let data = |outcome: &str| json!({ "outcome": outcome, "message": "no" });
        for (error, outcome) in [
            (json!({ "code": "x", "data": data("not_sent") }), "not_sent"),
            (json!({ "code": "x", "data": data("rejected") }), "rejected"),
            (
                json!({ "code": "x", "data": data("uncertain") }),
                "uncertain",
            ),
            (json!({ "code": "x", "data": data("lost") }), "uncertain"),
            (json!({ "code": "deadline", "data": {} }), "uncertain"),
            (json!({ "code": "too_large" }), "uncertain"),
            (
                json!({ "code": "cancelled", "message": "not_sent" }),
                "uncertain",
            ),
            (json!(null), "uncertain"),
        ] {
            let payload = json!({ "error": error }).to_string();
            let ended = broadcast(payload.as_bytes(), &hash).outcome;
            assert_eq!(ended, outcome, "{payload}");
        }
    }
}
