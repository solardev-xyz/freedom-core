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
//!   the same, with main in the app's place, and two differences. What acts
//!   is main's own, and a resend, a closing or a discarding spends the
//!   user's token that main presents (`intent-resend`, `intent-close`,
//!   `intent-discard`), bound to the payment as the core's journal has it
//!   (Q33, Q32), under the account's turn once `may` offers the action: a
//!   resend is of its latest transaction only, as the reference's, and a
//!   payment is given up under 0005's conditions for a void, as in an app
//!   (DSK-6b). And `send.start` takes main's `row` (DSK-3): the journal's
//!   kind and origin, and display members for the history row's first
//!   write. Everything else of the row is the core's, from the journal
//!   ([`history`]). A page's payment from a vault account comes here too
//!   (DSK-2), and main hears the history row's id beside its hash.
//! - **A Safe's executor on desktop** (design 0025, DSK-5a): a `send.start`
//!   presenting the `executor-send` token a Safe step minted is always a new
//!   payment, journaled under the step's intent key, which the token binds
//!   and no caller names; one held under the key is refused
//!   (`INTENT_HELD`), nothing signed. A deployment's speed-up is its own
//!   replacement, under a new `safe.deploy`'s token ([`executor`]). The
//!   account that signs a payment again is found as main finds it today
//!   (`replacementAccountOf`), and `send.list` carries main's members
//!   ([`held`]).
//! - **A Ledger's payment on desktop** (design 0025, "A Ledger's send";
//!   DSK-4): `send.start` with `expect.kind: "ledger"`, and `send.replace`
//!   of a payment a Ledger account signed. The account's turn and the nonce
//!   as for a vault key; then main prepares the device's stream from what
//!   it pinned (`shell.ledger_prepare { for, tx }`, the one byte it takes
//!   from the core the nonce), within what is left of the count's 30 s;
//!   then the signature is prepared with the key the core's own record
//!   gives, its authorization spent, and goes to the device lane, the turn
//!   held all the while. In the step of the device's checked signature the
//!   commit and the handoff. Until then a cancel ends it with nothing
//!   written, and the next send gets the same nonce.
//! - **A site's SafeTx on desktop** (design 0025, DSK-5b): its execution
//!   takes the site's turn, which the page requests keep
//!   ([`crate::eip1193::Connects::visit`]), before the account's, and asks
//!   main to run the site's guard under both (`shell.send_look { request
//!   }` → `{ go }`): a first execution's (`send.start` with `look` and the
//!   site as `row.origin`) before its signature, within the 30 s of its
//!   count; a held one's from its board (`send.again { intent_id, hash,
//!   safe_step }`, the one resend without a token) within 30 s of both
//!   turns, for the site the journal names, which every check is made
//!   against once more in the step of main's `go`. A guard that says no
//!   ends it `not_authorized` (`site_withdrawn`), nothing signed or handed
//!   over; a late or unreadable answer ends it unsent. `send.withdraw_origin`
//!   takes a site's SafeTx from its site ([`executor`]).
//! - **The core's requests to main** go through one gate: a Ledger's
//!   `shell.ledger_prepare` and a site's `shell.send_look`, each the step
//!   of its request ([`Step::Prepare`], [`Step::Guard`]), in one queue and
//!   one map of what is out ([`Sends::answered`]).
//! - Nothing here logs an address, a hash or a node's text.

mod executor;
mod follow;
mod held;
mod history;
mod page;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use fc_chain::machine::ReadOptions;
use fc_eip1193::Answer;
use fc_evm::Transaction;
use fc_json::JsValue;
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_protocol::message::Context;
use fc_sends::failure::Reason;
use fc_sends::fees::Fees;
use fc_sends::tracker::{Ask, Records as _, Tracker};
use fc_sends::{failure, fees, nonce};
use fc_vault::state::VaultState;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::accounts::SignerKind;
use crate::approvals::{Approvals, Clocks};
use crate::ledger::reply::{self as ledger_reply, Fault, Prepared};
use crate::phone::ChainRead;
use crate::requests::{self, Dispatch, Owner, Requests};
use crate::signing;
use crate::transport::{self, Allowance};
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
    "send.withdraw_origin",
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

/// The members of a row's metadata that are the core's to write: main's
/// display members may not set them. `symbol` and `decimals` come from
/// `asset`; `txFrom`, `txNonce` and `txDroppedSeenAt` are what the `dropped`
/// sweep reads of a send from before the journal (`history::unjournaled_of`),
/// so a row that carried them could be marked `dropped` (design 0025,
/// "Methods and protocol").
const OWN_MEMBERS: [&str; 12] = [
    "intentId",
    "outcome",
    "finality",
    "phoneCheck",
    "safeAddress",
    "safeTxHash",
    "executor",
    "symbol",
    "decimals",
    "txFrom",
    "txNonce",
    "txDroppedSeenAt",
];

/// The core's request to main for a Ledger's stream (design 0025, "A
/// Ledger's send", 3).
pub const PREPARE: &str = "shell.ledger_prepare";

/// The core's request to main for a site's guard (design 0025, "A Safe's
/// executor"; DSK-5b).
pub const LOOK: &str = "shell.send_look";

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
    /// Desktop's core, under design 0025's switch: a resend, a closing and
    /// a discarding take main's token.
    pub desktop: bool,
    /// Main's display members of each held payment that has no row yet, by
    /// its id (design 0025, "The row"): the first write of its row takes
    /// them, whichever step makes it, and they go with it, or with the
    /// payment's end. At most as many as the journal holds.
    pub displays: &'a mut BTreeMap<String, Map<String, Value>>,
    /// The pending Safe transactions, which a held execution's retry from
    /// its board is checked against (design 0025, DSK-5b), and whose entry
    /// `send.withdraw_origin` takes from its site.
    pub safe_pending: &'a crate::safe_pending::SafePending,
    /// The accounts [`Hold::signer_of`] found for a sender and its recorded
    /// index in this step: the records and the vault don't change within
    /// one, and each look derives every vault account's address.
    pub resolved: BTreeMap<(String, Option<u32>), Option<Signer>>,
    pub notes: Notes,
    /// What the core's own writes of a phone's and x402's rows left for the
    /// payments to follow (design 0025, Q35): the next step that follows
    /// takes it.
    pub noted: &'a mut crate::payments_store::Noted,
}

/// The account that signs a held payment again: its index and kind.
pub type Signer = (u32, crate::accounts::SignerKind);

/// Whose turn it is about: a chain and an address, in lowercase.
type Account = (u64, String);

/// See the module documentation.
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
    /// Where the core's requests to main go: `shell.ledger_prepare` and
    /// `shell.send_look`.
    main: Main,
    /// Each request out at main: the request it is for (none once that has
    /// ended and the core cancelled it, until main's answer comes, as every
    /// request's does, 0001), and which of the two it is, so that its
    /// answer is read by its own rule.
    asked: BTreeMap<u64, (Option<u64>, ToMain)>,
    /// The requests whose request to main waits for room, in order: a
    /// [`Step::Prepare`]'s or a [`Step::Guard`]'s.
    queued: VecDeque<u64>,
    /// When each request's presented token dies, by the vault's clock: until
    /// its authorization is spent, the request ends then, whatever it waits
    /// for (design 0025, "Clocks").
    expiries: BTreeMap<u64, u64>,
    /// The requests that wait for a site's turn or have it, at the page
    /// requests' ([`SiteTurn`]).
    sited: BTreeSet<u64>,
    /// Those of them that have left it since the page requests last heard.
    left: Vec<u64>,
    /// The request entering its account's queue now: one that finds the
    /// turn free reads `may` before its token's life ([`Sends::run`]).
    entering: Option<u64>,
}

/// Which of the core's requests to main one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToMain {
    /// `shell.ledger_prepare`, whose reply is read strictly: one in no
    /// form of its own ends the connection.
    Prepare,
    /// `shell.send_look`, whose reply its send reads for itself: one it
    /// can't read ends the send unsent.
    Look,
}

/// A site's turn for a `send.*` request of main's, the execution of a
/// site's SafeTx (design 0025, "A Safe's executor"; DSK-5b), between the
/// payments and the page requests, which keep each site's turn
/// ([`crate::eip1193::Connects::visit`]). Each is answered in the same step
/// of the loop.
pub enum SiteTurn {
    /// To the page requests: request `id` waits for `site`'s turn.
    Take { id: u64, site: String },
    /// To the page requests: request `id` has left it.
    Leave(u64),
    /// To the payments: request `id` has the site's turn.
    Given(u64),
    /// To the payments: too many wait for the site's turn.
    Busy(u64),
}

/// The gate the core's requests to main go through, and the payments' share
/// of the writer.
struct Main {
    requests: Arc<Requests>,
    out: Sender<transport::Out>,
    allowance: Arc<Allowance>,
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
    /// A site's SafeTx's execution (design 0025, DSK-5b): behind others of
    /// its site, until this time by the vault's clock; then its account's.
    Site {
        account: Account,
        until: u64,
        work: Work,
    },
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
        /// The end of the 30 s from the count's request, which a Ledger's
        /// preparation has too (design 0025, "Clocks").
        until: Instant,
    },
    /// Today's fees are being read, for a replacement of what pays these.
    Fees(Fees),
    /// A Ledger's (design 0025, "A Ledger's send", 3): main is asked to
    /// prepare the device's stream, until `until`; `asked`, its request,
    /// once it is out.
    Prepare {
        account: Account,
        ledger: Ledger,
        until: Instant,
        asked: Option<u64>,
    },
    /// A Ledger's, 4 and 5: its signature on the device lane, its
    /// authorization spent.
    Signing { account: Account, ledger: Ledger },
    /// A site's SafeTx's execution (design 0025, DSK-5b), both turns its:
    /// main is asked to run the site's guard until `until`; `asked`, its
    /// request, once it is out.
    Guard {
        account: Account,
        guarded: Guarded,
        until: Instant,
        asked: Option<u64>,
    },
    /// A page's Ledger send, 7 (design 0025, "A Ledger's send"): its
    /// signature checked, and the page looked at again, with 30 s of its
    /// own. Nothing is written until the look's answer; the signed bytes
    /// are in memory alone.
    Signed {
        account: Account,
        ledger: Ledger,
        signed: Signed,
    },
    /// Handed over: its broadcast is out.
    Broadcast(Sent),
}

/// What waits for a site's guard.
enum Guarded {
    /// A first execution, at the account's count.
    Start { start: Box<Start>, pending: u64 },
    /// A held execution, sent again from its board.
    Retry(executor::Retry),
}

impl Guarded {
    fn token(&self) -> Option<&str> {
        match self {
            Guarded::Start { start, .. } => start.token(),
            Guarded::Retry(_) => None,
        }
    }
}

/// A Ledger's signature under way (design 0025, "A Ledger's send").
struct Ledger {
    /// `sign.transaction`'s `tx`, its nonce in it: what main prepares, and
    /// what the device signs.
    tx: Value,
    /// The Ledger record's index: the key is the core's own record's.
    index: u32,
    expect: Value,
    signs: Signs,
}

/// What a Ledger signs.
enum Signs {
    /// A new payment, at `nonce`.
    Start { start: Box<Start>, nonce: u64 },
    /// The held payment `intent` again, at higher fees, under its
    /// `intent-replace` token.
    Replace {
        intent: String,
        token: Zeroizing<String>,
    },
}

impl Ledger {
    fn token(&self) -> Option<&str> {
        match &self.signs {
            Signs::Start { start, .. } => start.token(),
            Signs::Replace { token, .. } => Some(token),
        }
    }
}

/// What a request does at its account's turn.
enum Acted {
    /// It hands this over, and its broadcast starts.
    Handed(Box<Handed>),
    /// It is done: nothing goes out.
    Done,
    /// A Ledger signs it: the turn is kept until the device has.
    Device(Ledger),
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
    /// Desktop's: a held execution sent again from its board, without a
    /// token (design 0025, "A Safe's executor"; DSK-5b).
    Retry(executor::Retry),
    Discard {
        intent: String,
        /// Desktop's: the `intent-discard` token main presents (Q32).
        token: Option<Zeroizing<String>>,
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
            Work::Again { token, .. } | Work::Discard { token, .. } | Work::Close { token, .. } => {
                token.as_deref().map(String::as_str)
            }
            Work::Retry(_) => None,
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
    /// A Ledger account's (design 0025, "A Ledger's send"): signed on the
    /// device, with the key the core's own record gives.
    ledger: bool,
    /// A site's SafeTx's first execution on desktop (design 0025, DSK-5b):
    /// it takes the site's turn, `row.origin`, and main runs the site's
    /// guard before the signature.
    look: bool,
}

/// A desktop's `send.start`'s `row` (design 0025, "The row"): the journal's
/// kind and origin, where 0022's aren't meant, and main's display members of
/// the history row (the agent's `source` and `assetSymbol`, a domain step's
/// `domainOperationId`, `domain` and `domainStep`), which go with its first
/// write alone. The journal keeps no more, so a row written at a later start
/// has none of them.
#[derive(Default)]
pub(crate) struct MainsRow {
    pub kind: Option<&'static str>,
    pub origin: Option<String>,
    pub metadata: Map<String, Value>,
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
        } else if let Some(code) = ledger_code(&error) {
            ledger_text(code).to_owned()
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
    /// `requests` and `out` are the gate and the writer the core's requests
    /// to main go through; `wake` is called when a `shell.ledger_prepare`
    /// or a `shell.send_look` that waited for room may go ([`Sends::pump`]).
    pub fn new(
        requests: Arc<Requests>,
        out: Sender<transport::Out>,
        wake: impl Fn() + Send + Clone + 'static,
    ) -> Self {
        let allowance = Allowance::new(MAX_UNDER_WAY, 4 << 20);
        allowance.on_room(wake.clone());
        requests.on_room(Owner::Sends, wake);
        Sends {
            open: BTreeMap::new(),
            turns: BTreeMap::new(),
            reads: BTreeMap::new(),
            next_tag: 0,
            receipts: Receipts::default(),
            put_off: false,
            main: Main {
                requests,
                out,
                allowance,
            },
            asked: BTreeMap::new(),
            queued: VecDeque::new(),
            expiries: BTreeMap::new(),
            sited: BTreeSet::new(),
            left: Vec::new(),
            entering: None,
        }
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
                // Answered at once (design 0025, DSK-5b).
                "send.withdraw_origin" => executor::withdraw_origin(&mut hold, &params)
                    .map(|answer| outs.push(reply(id, &answer))),
                _ => self.queue(id, method, context, &params, &mut hold, &mut outs),
            },
        };
        if let Err(error) = result {
            for token in &tokens {
                hold.approvals.burn(token);
            }
            outs.push(refuse(id, &error));
        }
        self.after(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }

    /// After each step: the page requests hear which requests left a
    /// site's turn, and [`follow`]'s work.
    fn after(&mut self, hold: &mut Hold<'_>, outs: &mut Vec<Out>) {
        for id in std::mem::take(&mut self.left) {
            outs.push(Out::SiteTurn(SiteTurn::Leave(id)));
        }
        self.follow(hold, outs);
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
        let (account, site, work) = match method {
            "send.start" => {
                let (account, start) = start(params, hold)?;
                // A Safe step's key is looked at as the request arrives,
                // before any turn or read, as `sendUnderKey` looks under the
                // key's lock before the account's: a settlement meanwhile
                // frees no key it found held (design 0025).
                if let Some(key) = start.key() {
                    hold.fresh_under(key, &account)?;
                }
                // A site's SafeTx takes its site's turn first (DSK-5b).
                let site = start.row.origin.clone().filter(|_| start.look);
                (account, site, Work::Start(start))
            }
            // A held execution sent again from its board, without a token
            // (design 0025, "A Safe's executor"; DSK-5b): under the site's
            // turn the journal names now, then the account's.
            "send.again" if hold.desktop && params.get("safe_step").is_some() => {
                let (record, retry) = executor::Retry::of(params, hold)?;
                (record.account(), record.origin, Work::Retry(retry))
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
                    None,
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
                (speed_up.account(), None, Work::SpeedUp(speed_up))
            }
            "send.replace" => {
                let fields = object(params, &["intent_id", "fees", "token"], &[])?;
                let record = hold.record(text(fields, "intent_id")?)?;
                let fees = held::parse_fees(&fields["fees"])?;
                let token = Zeroizing::new(text(fields, "token")?.to_owned());
                let intent = record.intent.clone();
                // A Ledger signs without the vault (design 0016, L4).
                if hold.ledger_signer(&record).is_none() {
                    hold.unlocked()?;
                }
                (
                    record.account(),
                    None,
                    Work::Replace {
                        intent,
                        fees,
                        token,
                    },
                )
            }
            // On desktop with the user's `intent-discard` (design 0025, Q32).
            "send.discard" => {
                let fields = object(params, &hold.token_named(&["intent_id"]), &[])?;
                let record = hold.record(text(fields, "intent_id")?)?;
                let token = token_of(fields)?;
                let intent = record.intent.clone();
                (record.account(), None, Work::Discard { intent, token })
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
                    None,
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
        match site {
            Some(site) => self.visit(id, context, (account, site), until, work, hold, outs),
            None => self
                .enter(id, context, account, until, work, hold, outs)
                .map_err(|refusal| *refusal.error),
        }
    }

    /// Puts request `id`, a site's SafeTx's execution (design 0025,
    /// DSK-5b), behind the others of its site, whose turn the page requests
    /// keep; then, once it has it ([`Sends::site_given`]), behind the
    /// others of its account. Its token's clock runs from now, as it does
    /// behind the account's others ("Clocks").
    #[allow(clippy::too_many_arguments)]
    fn visit(
        &mut self,
        id: u64,
        context: &Context,
        (account, site): (Account, String),
        until: u64,
        work: Work,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) -> Result<(), ErrorBody> {
        self.room()?;
        let expiry = work
            .token()
            .and_then(|token| hold.approvals.token_expiry(token));
        if let Some(at) = expiry {
            self.expiries.insert(id, at);
        }
        let step = Step::Site {
            account,
            until,
            work,
        };
        let context = context.clone();
        self.open.insert(id, Open { context, step });
        self.sited.insert(id);
        outs.push(Out::SiteTurn(SiteTurn::Take { id, site }));
        Ok(())
    }

    /// Whether request `id` has its site's turn now (`given`), or too many
    /// wait for it. One that has ended meanwhile has left it.
    pub fn site_given(&mut self, id: u64, given: bool, vault: &mut Vault) -> Vec<Out> {
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        match self.open.remove(&id) {
            Some(Open {
                context,
                step:
                    Step::Site {
                        account,
                        until,
                        work,
                    },
            }) => {
                let token = work.token().map(|token| Zeroizing::new(token.to_owned()));
                let entered = match given {
                    true => self.enter(id, &context, account, until, work, &mut hold, &mut outs),
                    false => Err(site_waiting()),
                };
                if let Err(refusal) = entered {
                    if let Some(token) = &token {
                        hold.approvals.burn(token);
                    }
                    self.expiries.remove(&id);
                    self.unsite(id);
                    outs.push(answer(id, &context, Err(refusal), hold.desktop));
                }
            }
            Some(open) => {
                self.open.insert(id, open);
            }
            None => {}
        }
        self.after(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }

    /// Request `id` leaves its site's turn, if it waited for one or had it.
    fn unsite(&mut self, id: u64) {
        if self.sited.remove(&id) {
            self.left.push(id);
        }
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
        let expiry = work
            .token()
            .and_then(|token| hold.approvals.token_expiry(token));
        if let Some(at) = expiry {
            self.expiries.insert(id, at);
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
        self.entering = Some(id);
        self.run(&account, hold, outs);
        self.entering = None;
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
                // A Ledger's first look passed (design 0025, "A Ledger's
                // send", 2): its nonce, and main's preparation, within what
                // is left of the count's 30 s.
                Some(Open {
                    context,
                    step:
                        Step::Look {
                            account,
                            start,
                            pending,
                            until,
                        },
                }) if start.ledger => {
                    let (hold, outs) = (&mut hold, &mut outs);
                    self.ledger_start(id, context, account, start, pending, until, hold, outs);
                }
                Some(Open {
                    context,
                    step:
                        Step::Look {
                            account,
                            start,
                            pending,
                            ..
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
                // Its look after the device passed, 8: the commit and the
                // handoff in this step.
                Some(Open {
                    context,
                    step:
                        Step::Signed {
                            account,
                            ledger,
                            signed,
                        },
                }) => {
                    let broadcasting = self.broadcasting();
                    let done =
                        hold.signed_on_device(&context, &account, &ledger, signed, &broadcasting);
                    if let Some(token) = ledger.token() {
                        hold.approvals.burn(token);
                    }
                    self.leave(&account, id);
                    self.acted(id, context, done.map(Some), hold.desktop, &mut outs);
                    self.run(&account, &mut hold, &mut outs);
                }
                _ => outs.push(refuse(id, &crate::vault::internal())),
            },
            FromPage::Ended(id) => {
                if let Some(open) = self.open.remove(&id) {
                    // A page's Ledger operation ends in this step: the lane
                    // cancels it, and its end finds nothing here.
                    if matches!(open.step, Step::Signing { .. }) {
                        outs.push(Out::CancelDevice(id));
                    }
                    self.over(id, &open.step, &mut hold, &mut outs);
                }
            }
        }
        self.after(&mut hold, &mut outs);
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
            // Its token died while it waited (design 0025, "Clocks"): it
            // ends as the spend would refuse it, and asks nothing, whoever
            // passed the turn on and whenever. But a resend, a closing and a
            // discard that find the turn free as they come read `may`
            // first, whatever the token (Q33, Q32): the spend of main's
            // token, which comes after it, refuses a dead one.
            let reads_may_first = self.entering == Some(id)
                && matches!(
                    work,
                    Work::Again { .. } | Work::Close { .. } | Work::Discard { .. }
                );
            if !reads_may_first
                && self
                    .expiries
                    .get(&id)
                    .is_some_and(|at| *at <= hold.clocks.vault_ms)
            {
                if let Some(token) = work.token() {
                    hold.approvals.burn(token);
                }
                self.leave(account, id);
                let expired = crate::approvals::token_expired().into();
                outs.push(answer(id, &context, Err(expired), hold.desktop));
                continue;
            }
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
            // A held execution from its board (design 0025, DSK-5b): checked
            // under both turns; where the journal names a site, main runs
            // its guard within 30 s of them, the turns kept meanwhile.
            if let Work::Retry(retry) = work {
                // The look's 30 s count from here, the checks among them.
                let window = crate::testhooks::send_look_ms(READ_MS);
                let until = Instant::now() + Duration::from_millis(window);
                let broadcasting = self.broadcasting();
                match hold.board_checked(&retry, &broadcasting) {
                    Ok(record) if record.origin.is_some() => {
                        let guarded = Guarded::Retry(retry);
                        self.guard(id, context, account.clone(), guarded, until, hold, outs);
                        return;
                    }
                    checked => {
                        let done = checked
                            .map_err(Refusal::from)
                            .and_then(|record| {
                                hold.hand_over(&record.intent, Some(&record.hash), None)
                            })
                            .map(Some);
                        self.leave(account, id);
                        self.acted(id, context, done, hold.desktop, outs);
                        continue;
                    }
                }
            }
            let done = match self.act(&context, &work, hold) {
                // A Ledger signs it (design 0025, "A Ledger's send"): the
                // turn stays the request's, and the token goes with the
                // signature, which spends it.
                Ok(Acted::Device(ledger)) => {
                    let window = crate::testhooks::send_look_ms(READ_MS);
                    let until = Instant::now() + Duration::from_millis(window);
                    self.prepare(id, context, account.clone(), ledger, until, hold, outs);
                    return;
                }
                done => done.and_then(Acted::handed),
            };
            if let Some(token) = work.token() {
                hold.approvals.burn(token);
            }
            self.leave(account, id);
            self.acted(id, context, done, hold.desktop, outs);
        }
    }

    /// What `work`, but a new payment, does at its turn: what it hands over,
    /// if it does, or the signature a Ledger makes for it.
    fn act(&self, context: &Context, work: &Work, hold: &mut Hold<'_>) -> Result<Acted, Refusal> {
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
                hold.hand_over(intent, hash.as_deref(), None)
                    .map(|handed| Acted::Handed(Box::new(handed)))
            }
            Work::Replace {
                intent,
                fees,
                token,
            } => {
                hold.offered(intent, &broadcasting, |may| may.replace)?;
                hold.replace(context, intent, fees, token)
            }
            Work::SpeedUp(speed_up) => speed_up
                .run(context, hold, &broadcasting)
                .map(|handed| Acted::Handed(Box::new(handed))),
            // At its turn ([`Sends::run`]).
            Work::Retry(_) => Err(crate::vault::internal().into()),
            // `may` first: a payment a try may have sent since, or a node
            // refused, isn't offered, whatever the token (design 0025, Q32).
            Work::Discard { intent, token } => {
                hold.offered(intent, &broadcasting, |may| may.discard)?;
                if let Some(token) = token {
                    hold.discard_spent(context, intent, token)?;
                }
                hold.discard(intent)?;
                Ok(Acted::Done)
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
                Ok(Acted::Done)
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

    /// Request `id` leaves its account's turn, and its site's if it has
    /// one: it has handed its payment over, or it has ended.
    fn leave(&mut self, account: &Account, id: u64) {
        if let Some(turn) = self.turns.get_mut(account) {
            turn.retain(|other| *other != id);
            if turn.is_empty() {
                self.turns.remove(account);
            }
        }
        self.unsite(id);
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
                // A site's SafeTx's first execution (design 0025, DSK-5b):
                // main runs the site's guard within what is left of the
                // count's 30 s.
                Ok(pending) if start.look => {
                    let window = crate::testhooks::send_look_ms(READ_MS);
                    let until = since + Duration::from_millis(window);
                    let guarded = Guarded::Start {
                        start: Box::new(start),
                        pending,
                    };
                    self.guard(id, context, account, guarded, until, &mut hold, &mut outs);
                }
                Ok(pending) if context.page.is_some() => {
                    let spent = u64::try_from(since.elapsed().as_millis()).unwrap_or(READ_MS);
                    let window = crate::testhooks::send_look_ms(READ_MS);
                    let left_ms = window.saturating_sub(spent);
                    outs.push(Out::Page(ToPage::Look { id, left_ms }));
                    let step = Step::Look {
                        account,
                        start,
                        pending,
                        until: since + Duration::from_millis(window),
                    };
                    self.open.insert(id, Open { context, step });
                }
                // A Ledger's: main prepares the device's stream within what
                // is left of the count's 30 s (design 0025, "Clocks").
                Ok(pending) if start.ledger => {
                    let window = crate::testhooks::send_look_ms(READ_MS);
                    let until = since + Duration::from_millis(window);
                    let (hold, outs) = (&mut hold, &mut outs);
                    self.ledger_start(id, context, account, start, pending, until, hold, outs);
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
            step @ (Step::Site { .. }
            | Step::Turn { .. }
            | Step::Look { .. }
            | Step::Prepare { .. }
            | Step::Signing { .. }
            | Step::Guard { .. }
            | Step::Signed { .. }) => {
                self.open.insert(id, Open { context, step });
            }
        }
        self.after(&mut hold, &mut outs);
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
    /// goes on otherwise. A page's is its own request's to end. One on the
    /// device lane is the lane's to end: the event loop cancels it there
    /// first, and its end comes back through [`Sends::device_ended`].
    pub fn cancel(&mut self, id: u64, vault: &mut Vault) -> Vec<Out> {
        match self.open.get(&id) {
            Some(open) if open.context.page.is_none() => match open.step {
                Step::Broadcast(_) | Step::Signing { .. } => Vec::new(),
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
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        self.end_with(id, refusal, &mut hold, &mut outs);
        self.after(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }

    fn end_with(&mut self, id: u64, refusal: Refusal, hold: &mut Hold<'_>, outs: &mut Vec<Out>) {
        let Some(open) = self.open.remove(&id) else {
            return;
        };
        outs.push(answer(id, &open.context, Err(refusal), hold.desktop));
        self.over(id, &open.step, hold, outs);
    }

    /// Request `id` ended at `step`, with nothing of it signed: its token is
    /// burnt, its request to main cancelled, and its turns passed on.
    fn over(&mut self, id: u64, step: &Step, hold: &mut Hold<'_>, outs: &mut Vec<Out>) {
        let (token, account) = match step {
            Step::Site { work, .. } => {
                self.unsite(id);
                (work.token(), None)
            }
            Step::Turn { account, work, .. } => (work.token(), Some(account)),
            Step::Count { account, start, .. } | Step::Look { account, start, .. } => {
                (start.token(), Some(account))
            }
            Step::Prepare {
                account,
                ledger,
                asked,
                ..
            } => {
                self.queued.retain(|queued| *queued != id);
                if let Some(core) = asked {
                    self.unask(*core, outs);
                }
                (ledger.token(), Some(account))
            }
            Step::Signing { account, ledger }
            | Step::Signed {
                account, ledger, ..
            } => (ledger.token(), Some(account)),
            Step::Guard {
                account,
                guarded,
                asked,
                ..
            } => {
                self.queued.retain(|queued| *queued != id);
                if let Some(core) = asked {
                    self.unask(*core, outs);
                }
                (guarded.token(), Some(account))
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
        let turn = self.waiting().map(|(_, until)| until);
        let turn = turn.chain(self.unspent().map(|(_, at)| at)).min();
        // The vault's clock counts sleep, and the loop's wait may not.
        let turn = turn.map(|until| left(until).min(SUSPEND_CHECK));
        // This one needn't be so exact: `host.lifecycle` wakes the loop.
        let look = self.follow_due(vault).map(left);
        let turn_or_look = [turn, look]
            .into_iter()
            .flatten()
            .min()
            .map(|left| Instant::now() + left);
        [turn_or_look, self.asking().map(|(_, until)| until).min()]
            .into_iter()
            .flatten()
            .min()
    }

    /// Ends those that have waited for their turn long enough, and looks at
    /// the payments that are due.
    pub fn tick(&mut self, vault: &mut Vault) -> Vec<Out> {
        let now = vault.approval_ms();
        let mut outs = Vec::new();
        let open = &self.open;
        self.expiries
            .retain(|id, _| open.get(id).is_some_and(unspent));
        // Those that waited for their turn too long first, before anything
        // here passes a turn on: 0022's `send_waiting`, or `expired` where
        // the token died before the turn's two minutes.
        let due: Vec<(u64, bool)> = self
            .waiting()
            .filter(|(_, until)| *until <= now)
            .map(|(id, until)| (id, self.expiries.get(&id).is_some_and(|at| *at < until)))
            .collect();
        for (id, died) in due {
            let at_site = matches!(
                self.open.get(&id).map(|open| &open.step),
                Some(Step::Site { .. })
            );
            let refusal = match (died, at_site) {
                (true, _) => crate::approvals::token_expired().into(),
                (false, true) => site_waiting(),
                (false, false) => waiting(),
            };
            outs.extend(self.end(id, refusal, vault));
        }
        // Then a token that died before its authorization was spent: the
        // request ends then, before anything is signed or written (design
        // 0025, "Clocks").
        let dead: Vec<u64> = self
            .unspent()
            .filter(|(_, at)| *at <= now)
            .map(|(id, _)| id)
            .collect();
        for id in dead {
            let expired = crate::approvals::token_expired().into();
            outs.extend(self.end(id, expired, vault));
        }
        // A Ledger's preparation, or a site's guard, main didn't answer in
        // time: its request is cancelled, and nothing is signed or handed
        // over (design 0025, "Methods and protocol").
        let late: Vec<u64> = self
            .asking()
            .filter(|(_, until)| *until <= Instant::now())
            .map(|(id, _)| id)
            .collect();
        for id in late {
            let mut hold = vault.sends();
            let refusal = self.unanswered(id, &mut hold);
            drop(hold);
            outs.extend(self.end(id, refusal, vault));
        }
        if self.follow_due(vault).is_some_and(|due| due <= now) {
            let mut hold = vault.sends();
            self.after(&mut hold, &mut outs);
            vault.after_send(&mut outs);
        }
        outs
    }

    fn waiting(&self) -> impl Iterator<Item = (u64, u64)> {
        self.open.iter().filter_map(|(id, open)| match open.step {
            Step::Site { until, .. } | Step::Turn { until, .. } => Some((*id, until)),
            _ => None,
        })
    }

    /// The requests whose presented token isn't spent yet, and when it dies.
    fn unspent(&self) -> impl Iterator<Item = (u64, u64)> {
        self.expiries
            .iter()
            .filter(|(id, _)| self.open.get(id).is_some_and(unspent))
            .map(|(id, at)| (*id, *at))
    }

    /// The sends whose request to main is asked for, and until when: a
    /// Ledger's preparation, or a site's guard.
    fn asking(&self) -> impl Iterator<Item = (u64, Instant)> {
        self.open.iter().filter_map(|(id, open)| match open.step {
            Step::Prepare { until, .. } | Step::Guard { until, .. } => Some((*id, until)),
            _ => None,
        })
    }

    /// What request `id`, whose request to main wasn't answered in time or
    /// couldn't go, is answered, nothing signed or handed over: a Ledger's
    /// `unprepared`; a site's guard's `send_failed`, not sent (with the
    /// held payment's id for a retry).
    fn unanswered(&self, id: u64, hold: &mut Hold<'_>) -> Refusal {
        match self.open.get(&id).map(|open| &open.step) {
            Some(Step::Guard { guarded, .. }) => {
                crate::log::warn(
                    "a site's guard didn't answer in a form the core reads, so nothing is sent",
                    json!({}),
                );
                match guarded {
                    Guarded::Retry(retry) => hold.held_unsent(Reason::Other, retry.intent()),
                    Guarded::Start { .. } => unsent(Reason::Other),
                }
            }
            _ => unprepared(),
        }
    }

    /// A Ledger's new payment at its account's count `pending` (design 0025,
    /// "A Ledger's send", 1 to 3): its nonce, then main is asked to prepare
    /// the device's stream, by `until`.
    #[allow(clippy::too_many_arguments)]
    fn ledger_start(
        &mut self,
        id: u64,
        context: Context,
        account: Account,
        start: Start,
        pending: u64,
        until: Instant,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) {
        // A Safe step's key, as a vault key's one step looks at it: the
        // executor is a vault account (0016), so a Ledger's send never has
        // one to find.
        let fresh = start.key().map(|key| hold.fresh_under(key, &account));
        let nonce = match fresh.transpose().map_err(Refusal::from) {
            Ok(_) => hold.nonce(&account, pending),
            Err(refusal) => Err(refusal),
        };
        let nonce = match nonce {
            Ok(nonce) => nonce,
            Err(refusal) => {
                return self.pays(id, context, &account, &start, Err(refusal), hold, outs);
            }
        };
        let ledger = Ledger {
            tx: at_nonce(&start.tx, nonce),
            index: start.index,
            expect: start.expect.clone(),
            signs: Signs::Start {
                start: Box::new(start),
                nonce,
            },
        };
        self.prepare(id, context, account, ledger, until, hold, outs);
    }

    /// Asks main to prepare request `id`'s device stream (design 0025, "A
    /// Ledger's send", 3): `shell.ledger_prepare { for, tx }`, `tx` the
    /// transaction with its nonce, by `until`. The account's turn stays the
    /// request's.
    #[allow(clippy::too_many_arguments)]
    fn prepare(
        &mut self,
        id: u64,
        context: Context,
        account: Account,
        ledger: Ledger,
        until: Instant,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) {
        let step = Step::Prepare {
            account,
            ledger,
            until,
            asked: None,
        };
        self.open.insert(id, Open { context, step });
        self.queued.push_back(id);
        self.send_asks(hold, outs);
    }

    /// Room came back at main or in the writer: the core's requests to main
    /// that waited for it go, in order.
    pub fn pump(&mut self, vault: &mut Vault) -> Vec<Out> {
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        self.send_asks(&mut hold, &mut outs);
        self.after(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }

    /// The queued requests' requests to main, in order: a Ledger's
    /// `shell.ledger_prepare { for, tx }`, with its reply's bound, and a
    /// site's `shell.send_look { request }`.
    fn send_asks(&mut self, hold: &mut Hold<'_>, outs: &mut Vec<Out>) {
        let mut kept = VecDeque::new();
        while let Some(id) = self.queued.pop_front() {
            let (kind, method, params, until, expect) = match self.open.get(&id).map(|o| &o.step) {
                Some(Step::Prepare {
                    ledger,
                    until,
                    asked: None,
                    ..
                }) => (
                    ToMain::Prepare,
                    PREPARE,
                    format!(r#"{{"for":{id},"tx":{}}}"#, ledger.tx),
                    *until,
                    requests::Expect {
                        reply_bound: Some(ledger_reply::REPLY_BOUND),
                        streams: false,
                    },
                ),
                Some(Step::Guard {
                    until, asked: None, ..
                }) => (
                    ToMain::Look,
                    LOOK,
                    format!(r#"{{"request":{id}}}"#),
                    *until,
                    requests::Expect::default(),
                ),
                _ => continue,
            };
            let main = &self.main;
            let sent = main.requests.send_with(
                Owner::Sends,
                &main.allowance,
                &main.out,
                || requests::request_frame(method, params.as_bytes(), None),
                || match Instant::now() < until {
                    true => requests::Start::Anytime,
                    false => requests::Start::Late,
                },
                expect,
            );
            match sent {
                Dispatch::Sent(core) => {
                    self.asked.insert(core, (Some(id), kind));
                    if let Some(Step::Prepare { asked, .. } | Step::Guard { asked, .. }) =
                        self.open.get_mut(&id).map(|open| &mut open.step)
                    {
                        *asked = Some(core);
                    }
                }
                Dispatch::Full | Dispatch::NoRoom => {
                    kept.push_back(id);
                    kept.extend(self.queued.drain(..));
                    break;
                }
                // Over one frame, past its time, or the core exiting: nothing
                // of it is signed or handed over.
                Dispatch::TooLarge | Dispatch::Late | Dispatch::Closed | Dispatch::WriterGone => {
                    let refusal = self.unanswered(id, hold);
                    self.end_with(id, refusal, hold, outs);
                }
            }
        }
        self.queued = kept;
    }

    /// The core's request to main `core` is no longer wanted: it is
    /// cancelled at main, whose answer is read by its own rule when it
    /// comes, and dropped.
    fn unask(&mut self, core: u64, outs: &mut Vec<Out>) {
        if let Some((request, _)) = self.asked.get_mut(&core) {
            *request = None;
        }
        self.main.requests.cancelled(core, Instant::now());
        let cancel = format!(r#"{{"type":"cancel","id":{core}}}"#);
        outs.push(Out::Send(Zeroizing::new(cancel.into_bytes())));
    }

    /// Main answered the core's request `core`: `outcome`, the text of its
    /// result or its error. A site's look's answer goes to its send, which
    /// reads it for itself ([`Sends::looked`]); a Ledger's preparation's is
    /// read strictly ([`Sends::prepared`]), and one in no form of its own
    /// is a protocol error.
    pub fn answered(
        &mut self,
        core: u64,
        outcome: Result<&str, &str>,
        vault: &mut Vault,
    ) -> Result<Vec<Out>, Fault> {
        match self.asked.get(&core) {
            Some((_, ToMain::Look)) => Ok(self.looked(core, outcome, vault)),
            _ => self.prepared(core, outcome, vault),
        }
    }

    /// Main answered the core's `shell.ledger_prepare` `core`: `outcome`, the
    /// text of its result or its error. Admitted, the signature is prepared
    /// and goes to the device lane; refused, the send ends with nothing
    /// signed. A reply that isn't one of its forms is a protocol error,
    /// whoever it is for, and so is `cancelled` for one the core didn't
    /// cancel.
    fn prepared(
        &mut self,
        core: u64,
        outcome: Result<&str, &str>,
        vault: &mut Vault,
    ) -> Result<Vec<Out>, Fault> {
        let read = ledger_reply::read_prepared(outcome)?;
        let Some((Some(id), _)) = self.asked.remove(&core) else {
            // Its request has ended, and the core cancelled it.
            return Ok(Vec::new());
        };
        if read == Prepared::Cancelled {
            return Err(Fault::Error);
        }
        let Some(Open {
            step: Step::Prepare { asked, .. },
            ..
        }) = self.open.get_mut(&id)
        else {
            return Ok(Vec::new());
        };
        *asked = None;
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        match read {
            Prepared::Admitted => {
                if let Some(Open {
                    context,
                    step:
                        Step::Prepare {
                            account, ledger, ..
                        },
                }) = self.open.remove(&id)
                {
                    self.sign_on_device(id, context, account, ledger, &mut hold, &mut outs);
                }
            }
            Prepared::Refused(rule) => {
                crate::log::warn(
                    "main refused a Ledger payment's preparation, so nothing is signed",
                    json!({ "rule": rule.as_str() }),
                );
                self.end_with(id, unprepared(), &mut hold, &mut outs);
            }
            // Refused above.
            Prepared::Cancelled => {}
        }
        self.after(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        Ok(outs)
    }

    /// Request `id`'s stream is prepared at main (design 0025, "A Ledger's
    /// send", 4): the signature is prepared with the key the core's own
    /// record gives, its authorization spent, and its operation goes to the
    /// device lane, the account's turn held. Nothing is written.
    fn sign_on_device(
        &mut self,
        id: u64,
        context: Context,
        account: Account,
        ledger: Ledger,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) {
        match hold.prepare_ledger(&context, &ledger) {
            Ok(device) => {
                outs.push(Out::SendLedger(id, Box::new(device)));
                let step = Step::Signing { account, ledger };
                self.open.insert(id, Open { context, step });
            }
            Err(refusal) => {
                if let Some(token) = ledger.token() {
                    hold.approvals.burn(token);
                }
                self.leave(&account, id);
                outs.push(answer(id, &context, Err(refusal), hold.desktop));
                self.run(&account, hold, outs);
            }
        }
    }

    /// Request `id`'s Ledger operation ended (design 0025, "A Ledger's
    /// send", 5 to 8): a checked signature is finished, written down and
    /// handed over in this step, and its broadcast starts. Anything else, a
    /// cancel, a failure on the device or the lane's own end, ends the
    /// request with nothing written: the turn passes on, and the next send
    /// gets the same nonce.
    pub fn device_ended(
        &mut self,
        id: u64,
        pending: signing::Pending,
        ended: Result<fc_ledger::Signed, ErrorBody>,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let mut outs = Vec::new();
        let Some(Open {
            context,
            step: Step::Signing { account, ledger },
        }) = self.open.remove(&id)
        else {
            // A request on the lane ends only here.
            return outs;
        };
        let broadcasting = self.broadcasting();
        let mut hold = vault.sends();
        let checked = ended.map_err(Refusal::from).and_then(|signed| {
            crate::testhooks::send_signed();
            // A page's "Always allow" is written here, as the signature
            // passes its checks (`Approvals::device_signed`).
            let clocks = hold.clocks;
            let result = signing::finish(&mut *hold.approvals, clocks, pending, signed)?;
            serde_json::from_str::<Signed>(result.get())
                .map_err(|_| crate::vault::internal().into())
        });
        // A page's is looked at again first, with 30 s of its own (design
        // 0025, "A Ledger's send", 7), the account's turn still held.
        let checked = match (checked, &context.page) {
            (Ok(signed), Some(_)) => {
                let left_ms = crate::testhooks::send_look_ms(READ_MS);
                outs.push(Out::Page(ToPage::Look { id, left_ms }));
                let step = Step::Signed {
                    account,
                    ledger,
                    signed,
                };
                self.open.insert(id, Open { context, step });
                self.follow(&mut hold, &mut outs);
                vault.after_send(&mut outs);
                return outs;
            }
            (checked, _) => checked,
        };
        let done = checked.and_then(|signed| {
            hold.signed_on_device(&context, &account, &ledger, signed, &broadcasting)
        });
        if let Some(token) = ledger.token() {
            hold.approvals.burn(token);
        }
        self.leave(&account, id);
        self.acted(id, context, done.map(Some), hold.desktop, &mut outs);
        self.run(&account, &mut hold, &mut outs);
        self.after(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }

    /// Asks main to run the site's guard for request `id` (design 0025, "A
    /// Safe's executor"; DSK-5b): `shell.send_look { request }`, by
    /// `until`. Both turns stay the request's.
    #[allow(clippy::too_many_arguments)]
    fn guard(
        &mut self,
        id: u64,
        context: Context,
        account: Account,
        guarded: Guarded,
        until: Instant,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) {
        let step = Step::Guard {
            account,
            guarded,
            until,
            asked: None,
        };
        self.open.insert(id, Open { context, step });
        self.queued.push_back(id);
        self.send_asks(hold, outs);
    }

    /// Main answered the core's `shell.send_look` `core` (design 0025, "A
    /// Safe's executor"; DSK-5b): `outcome`, the text of its result or its
    /// error. `{ go: true }`: a first execution is signed, written down and
    /// handed over in this step, a held one handed over once every check of
    /// its retry holds again; `{ go: false }`, the site's guard said no or
    /// main has none: `not_authorized` with `data.reason:
    /// "site_withdrawn"`; anything else ends it unsent. Nothing is signed or
    /// handed over but on `go: true`. An answer for a request that has
    /// ended is dropped.
    fn looked(&mut self, core: u64, outcome: Result<&str, &str>, vault: &mut Vault) -> Vec<Out> {
        let Some((Some(id), _)) = self.asked.remove(&core) else {
            return Vec::new();
        };
        let go = outcome
            .ok()
            .and_then(|text| serde_json::from_str::<Look>(text).ok())
            .map(|look| look.go);
        let mut outs = Vec::new();
        let mut hold = vault.sends();
        let refusal = match go {
            Some(true) => None,
            Some(false) => Some(site_withdrawn()),
            None => Some(self.unanswered(id, &mut hold)),
        };
        match self.open.remove(&id) {
            Some(Open {
                context,
                step:
                    Step::Guard {
                        account,
                        guarded,
                        until,
                        ..
                    },
            }) => match refusal {
                None => self.guarded(id, context, &account, guarded, &mut hold, &mut outs),
                // Answered: nothing of it to cancel at main.
                Some(refusal) => {
                    let step = Step::Guard {
                        account,
                        guarded,
                        until,
                        asked: None,
                    };
                    self.open.insert(id, Open { context, step });
                    self.end_with(id, refusal, &mut hold, &mut outs);
                }
            },
            Some(open) => {
                self.open.insert(id, open);
            }
            None => {}
        }
        self.after(&mut hold, &mut outs);
        vault.after_send(&mut outs);
        outs
    }

    /// Request `id`'s site's guard said go: in this step, a first execution
    /// signed, written down and handed over (its key looked at once more,
    /// as at every commit); a held one handed over once every check of its
    /// retry holds again, since a withdrawal, a discard, a supersession or
    /// a change of owners needs no account's turn (design 0025, "A Safe's
    /// executor"). Then the account's next has its turn.
    fn guarded(
        &mut self,
        id: u64,
        context: Context,
        account: &Account,
        guarded: Guarded,
        hold: &mut Hold<'_>,
        outs: &mut Vec<Out>,
    ) {
        match guarded {
            Guarded::Start { start, pending } => {
                self.pays(id, context, account, &start, Ok(pending), hold, outs);
            }
            Guarded::Retry(retry) => {
                let broadcasting = self.broadcasting();
                let done = hold
                    .board_checked(&retry, &broadcasting)
                    .map_err(Refusal::from)
                    .and_then(|record| hold.hand_over(&record.intent, Some(&record.hash), None))
                    .map(Some);
                self.leave(account, id);
                self.acted(id, context, done, hold.desktop, outs);
                self.run(account, hold, outs);
            }
        }
    }
}

impl Acted {
    /// What goes to the broadcaster, if anything. A Ledger's signature is
    /// made before this.
    fn handed(self) -> Result<Option<Handed>, Refusal> {
        match self {
            Acted::Handed(handed) => Ok(Some(*handed)),
            Acted::Done => Ok(None),
            Acted::Device(_) => Err(crate::vault::internal().into()),
        }
    }
}

/// Whether `open`'s presented token is still to be spent: while it waits for
/// its turn, its count or main's preparation. A vault key's is spent in the
/// step of its count, a Ledger's as its signature is prepared.
fn unspent(open: &Open) -> bool {
    matches!(
        open.step,
        Step::Site { .. }
            | Step::Turn { .. }
            | Step::Count { .. }
            | Step::Prepare { .. }
            | Step::Guard {
                guarded: Guarded::Start { .. },
                ..
            }
    )
}

/// A Ledger's failure's code, `device_failed`'s `data.ledger`.
fn ledger_code(error: &ErrorBody) -> Option<&str> {
    let data = error
        .data
        .as_ref()
        .filter(|_| error.code == ErrorCode::DeviceFailed);
    data.and_then(|data| data["ledger"].as_str())
}

/// What a page hears of a Ledger's failure: the reference's text for its
/// code (`ledger/errors.js`, `MESSAGES`), which `page-core-sends.js`
/// `failure` relays. Its `LEDGER_USER_REJECTED` is 4001 instead.
fn ledger_text(code: &str) -> &'static str {
    match code {
        "LEDGER_DEVICE_NOT_FOUND" => "No Ledger device found. Connect it via USB and unlock it.",
        "LEDGER_DEVICE_LOCKED" => "Ledger is locked. Unlock it with your PIN.",
        "LEDGER_ETH_APP_NOT_OPEN" => "Open the Ethereum app on your Ledger.",
        "LEDGER_USER_REJECTED" => "Request rejected on the Ledger device.",
        "LEDGER_DISCONNECTED" => "Ledger was disconnected. Reconnect it and try again.",
        "LEDGER_BUSY" => "Ledger is busy with another request. Finish or dismiss it on the device.",
        "LEDGER_WRONG_DEVICE" => {
            "This Ledger does not hold the selected account. Connect the device this account was added from."
        }
        "LEDGER_BLIND_SIGNING_REQUIRED" => {
            "Ledger cannot display this contract call. Enable \"Blind signing\" (called \"Contract data\" on older app versions) in the Ethereum app settings, then try again."
        }
        "LEDGER_BAD_SIGNATURE" => {
            "The Ledger returned a signature that doesn't match this request. Nothing was sent."
        }
        "LEDGER_ACCOUNT_UNCHECKED" => {
            "This Ledger account hasn't been checked on its Ledger yet. Connect that Ledger and open Connect Hardware Wallet, then try again."
        }
        "LEDGER_UNRESPONSIVE" => "The Ledger stopped answering. Reconnect it and try again.",
        "LEDGER_TIMEOUT" => {
            "The Ledger wasn't confirmed in 5 minutes. If it still shows the request, reject it there."
        }
        "LEDGER_TOO_LARGE" => "This request is too large for a Ledger to sign. Nothing was sent.",
        "LEDGER_TYPE_NOT_CANONICAL" => {
            "This request writes a type in a form a Ledger can't sign. Nothing was sent."
        }
        _ => "Ledger error. Reconnect the device and try again.",
    }
}

/// `device_failed` with `LEDGER_UNKNOWN` (design 0025, "Methods"): main
/// refused a Ledger's preparation, or didn't answer it in time, so nothing is
/// signed. The same code as main's refusal of an APDU.
fn unprepared() -> Refusal {
    crate::ledger::methods::device_failed(fc_ledger::LedgerCode::Unknown).into()
}

/// `send.start`'s params, and the account that pays. The nonce is the core's
/// to give; everything else is checked now, so a request that can't be signed
/// never takes a turn.
fn start(params: &Value, hold: &Hold<'_>) -> Result<(Account, Start), ErrorBody> {
    // An app's payment has 0022's kind and no origin: `row` is a desktop's,
    // and so is `look`, a site's SafeTx's (design 0025, DSK-5b).
    let optional: &[&str] = match hold.desktop {
        true => &["asset", "row", "look"],
        false => &["asset"],
    };
    let fields = object(params, &["account", "expect", "tx", "token"], optional)?;
    let index = fields["account"]
        .as_u64()
        .and_then(|index| u32::try_from(index).ok())
        .filter(|index| *index <= fc_approval::MAX_ACCOUNT)
        .ok_or_else(|| invalid("account: expected an account's index"))?;
    let expect = crate::accounts::Expect::parse(&fields["expect"])?;
    let sender = expect.address;
    // A Ledger's on desktop (design 0025, DSK-4). An app has no device, and
    // its `expect` is a vault account's, which signing checks.
    let ledger = hold.desktop && expect.kind == SignerKind::Ledger;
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
    let look = match fields.get("look") {
        None => false,
        Some(look) => look
            .as_bool()
            .ok_or_else(|| invalid("look: expected true or false"))?,
    };
    // A Safe step's `executor-send`, on desktop: its payment goes under the
    // step's key, which its token binds (design 0025, "A Safe's executor").
    let key = hold
        .desktop
        .then(|| hold.approvals.executor_key(&token))
        .flatten();
    let yes = match key {
        Some(key) => {
            executor::admits(&key, &row, look)?;
            Yes::Executor {
                token,
                key: key.key,
            }
        }
        None if look => {
            return Err(invalid(
                "look: only a Safe step's execution of a site's transaction asks it",
            ));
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
        ledger,
        look,
    };
    // A Ledger signs without the vault (design 0016, L4).
    if !ledger {
        hold.unlocked()?;
    }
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
/// other text, as with every key main attests (fc-approval's stores). A
/// phone's job takes the same (design 0025, "A phone's row").
pub(crate) fn mains_row(value: &Value) -> Result<MainsRow, ErrorBody> {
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

/// Main's answer to `shell.send_look`: an object whose one member is a
/// boolean `go`, read whole. Another member, `go` twice (which a `Value`
/// would collapse to its last, as a derived struct takes an array), or `go`
/// of another type is no answer.
struct Look {
    go: bool,
}

impl<'de> serde::Deserialize<'de> for Look {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Members;
        impl<'de> serde::de::Visitor<'de> for Members {
            type Value = Look;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object whose one member is a boolean go")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Look, A::Error> {
                let mut go = None;
                while let Some(name) = map.next_key::<String>()? {
                    if name != "go" || go.is_some() {
                        return Err(serde::de::Error::custom("not one boolean go"));
                    }
                    go = Some(map.next_value::<bool>()?);
                }
                go.map(|go| Look { go })
                    .ok_or_else(|| serde::de::Error::custom("no go"))
            }
        }
        deserializer.deserialize_map(Members)
    }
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
    /// 0025, Q33, Q32): a resend, a closing or a discarding there is main's,
    /// with the user's token it asked for.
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

    /// Spends main's `intent-discard` token on the held payment `intent` as
    /// the journal has it now, under the account's turn (design 0025, Q32):
    /// bound as an `intent-close` is, to the payment and every hash it has,
    /// in order. A token given for other hashes, or for another payment, is
    /// refused, and nothing is voided.
    fn discard_spent(
        &mut self,
        context: &Context,
        intent: &str,
        token: &str,
    ) -> Result<(), ErrorBody> {
        let record = self.record(intent)?;
        let payment = self.get(intent).ok_or_else(not_offered)?;
        let payload = every_hash(&record, &payment);
        let kind = fc_approval::Kind::IntentDiscard;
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
        // Always a new payment: one held under a Safe step's key is sent
        // again only from its own prompt or board (design 0025). Looked at
        // once more in the step of the commit.
        if let Some(key) = start.key() {
            self.fresh_under(key, account)?;
        }
        let nonce = self.nonce(account, pending)?;
        let authorization = self.authorization(context, start)?;
        let signed = self.sign(
            context,
            start.index,
            at_nonce(&start.tx, nonce),
            &authorization,
            &start.expect,
        )?;
        self.committed(context, account, start, nonce, signed)
    }

    /// A new payment's nonce, from the account's count `pending` and the
    /// nonces the journal holds for it.
    fn nonce(&mut self, account: &Account, pending: u64) -> Result<u64, Refusal> {
        let (chain_id, sender) = account;
        let (intents, _) = self.intents.own_state(self.clocks.wall_ms)?;
        let held = intents.held_nonces(*chain_id as f64, sender);
        nonce::next(pending, held.into_iter().map(|nonce| nonce as u64))
            .ok_or_else(|| unsent(Reason::Nonce))
    }

    /// A new payment's signature at `nonce`, written down and handed over in
    /// this step.
    fn committed(
        &mut self,
        context: &Context,
        account: &Account,
        start: &Start,
        nonce: u64,
        signed: Signed,
    ) -> Result<Handed, Refusal> {
        let (chain_id, sender) = account;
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
    /// ([`Hold::signer_of`]), and a Ledger's goes to the device first
    /// (design 0025, "A Ledger's send"); in an app, the one that signed it.
    fn replace(
        &mut self,
        context: &Context,
        intent: &str,
        fees: &Fees,
        token: &str,
    ) -> Result<Acted, Refusal> {
        let record = self.record(intent)?;
        let payment = record.payment()?;
        if fees::check(&payment.fees, fees).is_err() {
            return Err(self.held_unsent(Reason::Fees, intent));
        }
        if let Some(index) = self.ledger_signer(&record) {
            let tx = record.transaction(payment, fees);
            return Ok(Acted::Device(Ledger {
                tx,
                index,
                expect: json!({ "address": record.sender, "kind": "ledger" }),
                signs: Signs::Replace {
                    intent: intent.to_owned(),
                    token: Zeroizing::new(token.to_owned()),
                },
            }));
        }
        let index = self.signer_index(&record).ok_or_else(not_offered)?;
        let authorization = json!({ "token": token, "intent": { "id": intent } });
        let tx = record.transaction(payment, fees);
        self.resign(context, &record, index, tx, &authorization)
            .map(|handed| Acted::Handed(Box::new(handed)))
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
        self.replaced(intent, record, signed)
    }

    /// A replacement of the held payment `intent`, as the journal has it in
    /// `record`, signed: written down and handed over in this step.
    fn replaced(
        &mut self,
        intent: &str,
        record: &Record,
        signed: Signed,
    ) -> Result<Handed, Refusal> {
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

    /// The Ledger account that signs `record` again, where one does: on
    /// desktop, where the account main finds for its sender
    /// ([`Hold::signer_of`]) is a Ledger's (design 0025, "A Ledger's send").
    fn ledger_signer(&mut self, record: &Record) -> Option<u32> {
        if !self.desktop {
            return None;
        }
        let (index, kind) = self.signer_of(record)?;
        (kind == SignerKind::Ledger).then_some(index)
    }

    /// A Ledger's signature, prepared (design 0025, "A Ledger's send", 4):
    /// `sign.transaction` with the key the core's own record gives, `{
    /// kind: "ledger", index, path, address }`, its public work done, the
    /// expected signer checked and its authorization spent. The operation
    /// for the device lane, or why nothing is signed.
    fn prepare_ledger(
        &mut self,
        context: &Context,
        ledger: &Ledger,
    ) -> Result<signing::Device, Refusal> {
        // A record that no longer names this Ledger is signing's to refuse,
        // with its expected signer's answer.
        let key = match self.approvals.ledger_account(ledger.index) {
            Ok(record) => json!({
                "kind": "ledger", "index": ledger.index,
                "path": record.path.to_string(),
                "address": fc_evm::checksum_address(&record.address),
            }),
            Err(_) => json!({ "kind": "ledger", "index": ledger.index }),
        };
        let authorization = match &ledger.signs {
            Signs::Start { start, .. } => self.authorization(context, start)?,
            Signs::Replace { intent, token } => {
                json!({ "token": **token, "intent": { "id": intent } })
            }
        };
        let params = json!({
            "key": key, "tx": ledger.tx, "authorization": authorization, "expect": ledger.expect,
        });
        let params = Zeroizing::new(params.to_string());
        let mut checks = signing::Checks {
            approvals: self.approvals,
            context,
            clocks: self.clocks,
        };
        match signing::prepare(self.state, &mut checks, "sign.transaction", Some(&params)) {
            signing::Prepared::Device(device) => Ok(*device),
            signing::Prepared::Now(Err(error)) => Err(error.into()),
            // A Ledger key is never signed in this turn.
            signing::Prepared::Now(Ok(_)) => Err(crate::vault::internal().into()),
        }
    }

    /// A Ledger's checked signature (design 0025, "A Ledger's send", 8):
    /// written down and handed over in this step. A replacement is checked
    /// again first, since the chain may have said more of its payment while
    /// the device signed: nothing of the account's own changed, its turn
    /// held.
    fn signed_on_device(
        &mut self,
        context: &Context,
        account: &Account,
        ledger: &Ledger,
        signed: Signed,
        broadcasting: &[String],
    ) -> Result<Handed, Refusal> {
        match &ledger.signs {
            Signs::Start { start, nonce } => {
                self.committed(context, account, start, *nonce, signed)
            }
            Signs::Replace { intent, .. } => {
                // A payment that has ended meanwhile, its receipt final, is
                // one `may` offers nothing any more.
                self.offered(intent, broadcasting, |may| may.replace)
                    .map_err(ended_not_offered)?;
                let record = self.record(intent)?;
                self.replaced(intent, &record, signed)
            }
        }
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
        self.failed("not_sent", reason, intent, false)
    }

    /// `send_failed` for the held payment `intent`, where one of its handoffs
    /// may be out all the same: one before its last, which ended so now
    /// where it was `tried` now, or else any.
    fn failed(&mut self, outcome: &str, reason: Reason, intent: &str, tried: bool) -> Refusal {
        let earlier_out = self
            .intents
            .own_state(self.clocks.wall_ms)
            .is_ok_and(|(intents, _)| match tried {
                true => intents.earlier_may_be_out(intent),
                false => intents.any_may_be_out(intent),
            });
        send_failed(json!({
            "outcome": outcome, "reason": reason.as_str(),
            "intent_id": intent, "earlier_out": earlier_out,
        }))
    }

    /// 0005's void: a payment that never left the phone, or desktop's core
    /// (design 0025, Q32), is given up. The journal checks 0005's conditions
    /// once more, and syncs before the answer.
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
            let mut refusal = self.failed(outcome, reason, intent, true);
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

/// Too many wait for a site's turn, or one waited for it too long (design
/// 0025, DSK-5b).
fn site_waiting() -> Refusal {
    Refusal {
        error: Box::new(ErrorBody::new(
            ErrorCode::SendWaiting,
            "Another payment for this site is being sent",
        )),
        text: "Another payment for this site is waiting for approval. Try again once it is done."
            .to_owned(),
    }
}

/// A site's guard said no, or main has none for it (design 0025, "A Safe's
/// executor"): nothing was signed or handed over. Main tells it apart from
/// an expired token's `expired`, and takes the SafeTx from its site
/// (`send.withdraw_origin`).
fn site_withdrawn() -> Refusal {
    ErrorBody::new(
        ErrorCode::NotAuthorized,
        "The site that asked for this transaction no longer holds it. Nothing was sent.",
    )
    .with_data(json!({ "reason": "site_withdrawn" }))
    .into()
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

/// `SEND_NOT_OFFERED` for a payment the journal no longer holds
/// (`INTENT_NOT_HELD`: it has ended), where `may` was read before; the
/// journal's other refusals as they are.
fn ended_not_offered(error: ErrorBody) -> ErrorBody {
    let code = error.data.as_ref().and_then(|data| data["code"].as_str());
    match code {
        Some("INTENT_NOT_HELD") => not_offered(),
        _ => error,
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

/// What an `intent-close` or an `intent-discard` binds (design 0025): the
/// held payment `record` and every hash it has, `payment`'s, in the
/// journal's order (`intent-ipc.js` `closeBinding`).
fn every_hash(record: &Record, payment: &fc_sends::tracker::Payment) -> Value {
    let hashes: Vec<String> = payment
        .of
        .hashes
        .iter()
        .map(|hash| fc_evm::to_hex(hash))
        .collect();
    json!({
        "intent_id": record.intent,
        "chain_id": record.chain_id.to_string(),
        "sender": record.sender,
        "nonce": record.nonce.to_string(),
        "hashes": hashes,
    })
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
    // A page's request main cancelled, whose Ledger operation the lane
    // ended: 0001's `cancelled`, as its own request answers a cancel.
    if let Err(refusal) = &result
        && refusal.error.code == ErrorCode::Cancelled
    {
        return Out::Page(ToPage::Cancelled { id });
    }
    // The user's no on the device is 4001, as the reference answers it.
    if let Err(refusal) = &result
        && ledger_code(&refusal.error) == Some("LEDGER_USER_REJECTED")
    {
        let answer = Answer::rejected();
        return Out::Page(ToPage::Answer { id, answer });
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

    /// Main's answer to a site's guard is an object whose one member is a
    /// boolean `go`: `go` twice, in either order, another member, or
    /// another type is no answer (Codex's review of #798, A4).
    #[test]
    fn a_look_is_read_whole() {
        let read = |text: &str| serde_json::from_str::<Look>(text).ok().map(|look| look.go);
        assert_eq!(read(r#"{"go":true}"#), Some(true));
        assert_eq!(read(r#"{ "go" : false }"#), Some(false));
        for text in [
            r#"{"go":false,"go":true}"#,
            r#"{"go":true,"go":false}"#,
            r#"{"go":true,"go":true}"#,
            r#"{"go":true,"more":1}"#,
            r#"{"go":"yes"}"#,
            r#"{"go":1}"#,
            r#"{"go":null}"#,
            r#"{}"#,
            r#"[true]"#,
            r#"true"#,
            r#"{"go":true"#,
            r#"{"go":true,"g\u006f":false}"#,
        ] {
            assert_eq!(read(text), None, "{text}");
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
