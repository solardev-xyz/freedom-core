//! A page's connect, chain switch and signature in the daemon (design 0012,
//! "fc-eip1193 and approval.request"; APR-5c, APR-5d-1): the core's own
//! requests to main for them, `approval.request`, `approval.recheck` and
//! `eip1193.select_chain`, and main's answers.
//!
//! - **`approval.request { request, prompt, page, kind, view, choices }`**
//!   asks main to open a prompt on the record of page request `request`
//!   (its 0001 id). `prompt` is 16 bytes from the OS's RNG, never reused
//!   ([`fc_eip1193::Prompts`]). Main's answer is checked there: another
//!   prompt's id, a handle an earlier answer named, or anything but one of
//!   the three forms fails the request (`not_authorized`, `mismatch`), with
//!   nothing written.
//! - **A signature** (APR-5d-1) is asked as `eth.sign`. On main's approve,
//!   checked as above and against the key's grant again, the core mints the
//!   page-kind token itself for the request's document and that answer's
//!   handle, and spends it at once on the signature
//!   ([`Vault::eip1193_sign`]): the token never leaves the core, and serves
//!   that request alone.
//! - **A signature the site's rule answers** (APR-5d-2) asks main to
//!   unlock the vault first while it is locked (`vault.unlock`, an
//!   `approval.request` like any prompt), then main's recheck just before
//!   the effect: custody, the rule gone or the document gone refuses it with
//!   nothing signed, and a rule past its rate by then asks the user
//!   instead. Then it signs under `{ standing }`, which the core decides
//!   again with its own grant and counts in Q9's rate, and marks the key's
//!   last use.
//! - **A device's account** (a Ledger, a phone or a Safe, until 0016): on
//!   main's approve the core mints the token, and the answer returns it to
//!   main, `{ device }`, for the device to sign through main. A device's
//!   send (APR-5e-2) is prepared and asked as a vault account's (a phone's
//!   fee unchecked, a Safe's unquoted), and its `{ device }` carries a
//!   `dapp-send` (a Safe's `safe-send`).
//! - **A Safe's send under SAFE-3's field** (design 0016, C1: main's hello
//!   declared `safe3`): before its prompt, `safe.prepare`'s checks and its
//!   eight reads, each verified, the nonce last, on the request's own clock
//!   ([`crate::safe::methods::page`]), and the SafeTx built at that nonce.
//!   The prompt's view shows it whole with its hash, and an approve's `{
//!   device }` carries design 0016's `safe-send`, `{ safe, chain_id,
//!   safe_tx, safe_tx_hash }`, for the request's page and that answer's
//!   handle, which main presents to `safe.propose` under `page`. A refusal
//!   of the checks or the reads (`not_deployed`, `safe_changed`,
//!   `safe_unverified`, a call to the Safe itself …) answers the page
//!   `-32603` with the core's text, and no prompt opens. Without the field
//!   a Safe's send goes to its prompt unread, as before.
//! - **A send the site's rule answers** (APR-5e-2) asks main to unlock the
//!   vault first while it is locked, then is quoted by the core's own chain
//!   machine and judged by the fee check: a read failing answers its
//!   failure, a fee needing the user goes to the prompt. Main's recheck
//!   then refuses it for custody, the rule gone or the document gone, and
//!   a rule past its rate or a fee needing the user by then is asked
//!   instead. Otherwise `{ send }` under the rule: main takes the site's
//!   turn (D12), adds the nonce and signs it under `{ standing }`, which
//!   the core decides again and counts.
//! - **`approval.recheck { request, page }`** asks main, just before a
//!   connected key's last use is marked, a switch's chain is written or a
//!   rule's signature is made, whether the document still holds its key,
//!   and whether the agent holds its tab. For a name-keyed document it is
//!   asked again after the name lookup that follows it (APR-5f).
//! - **`eip1193.select_chain { request, page, chain_id }`** (APR-5c-2,
//!   *inferred*) asks main, once a chain switch's grant has its chain, to
//!   select the chain for the window of page request `request` and send
//!   `chainChanged` as the reference does (main holds the windows and the
//!   documents). Main answers `{}` once it has; anything else fails the
//!   request (`mismatch`), the grant's chain already written. The page's
//!   answer, `null`, goes only after it, as the reference sends the events
//!   before its answer.
//! - **The clock** (`fc_eip1193::Budget`): 120 s from the loop's receipt,
//!   stopped while the request's `approval.request` is open. Past it, a
//!   request still waiting (for main's recheck, or for room to ask) answers
//!   `-32603` with the core's text, and the core cancels its own request to
//!   main (*inferred*). A prompt open has no deadline (0011).
//! - **Room:** main holds at most 256 of the core's requests, every
//!   thread's together, and a prompt can stay open for as long as the user
//!   takes. So at most [`MAX_OPEN_PROMPTS`] `approval.request`s are open at
//!   once (*inferred*), and the rest wait their turn, their clocks running.
//! - **A cancel** of the page request answers 0001's `cancelled` and
//!   cancels the core's request to main. A cancelled prompt leaves a
//!   tombstone until main's terminal answer (0001: exactly one per
//!   request): the answer is checked, so a handle it names is seen, and
//!   nothing else comes of it. Each tombstone holds one of main's 256
//!   slots for the core's requests until then ([`requests::MAX_OUTSTANDING`]),
//!   so there are never more than that.
//! - **Names over IPNS** (APR-5f): for a document whose key is a DNS name
//!   served over IPNS (`PageContext.transport_key`), each of the
//!   reference's name checks of a name-revalidated method is a lookup on
//!   the core's own naming ([`NameCheck`], on the naming thread), within
//!   the request's clock. A name that no longer serves the IPNS key ends
//!   the document's binding ([`fc_eip1193::names`]): the request answers as
//!   a keyless document's would, with nothing written or signed, and so do
//!   the document's later name-revalidated requests. After main's recheck
//!   the core checks the name once more, before the effect (a connected
//!   key's account and last use, a switch's chain, a rule's signature):
//!   the reference has no wait there, so the name could move during it
//!   (*inferred*). A binding another request ended meanwhile refuses then
//!   with nothing resolved, as the reference reads `holdsKey`. Once that
//!   lookup has answered, main is asked to recheck once more, and the
//!   effect follows its answer at once ([`Last`]): custody and the
//!   document are read after the last lookup, as the reference reads them
//!   in one run after its last `nameHolds`. The name could move during
//!   that last recheck, main's own answer with nothing awaited, which is
//!   the window the reference has between its last `nameHolds` and its
//!   effect.
//! - **A send's names** (APR-5f-2), at the reference's checks: once its
//!   form has passed, twice before its grant is read, once more after the
//!   rule's choice, before its quote or unlock; before the prompt a rule's
//!   send falls back to; after an approve (and the fee check at it),
//!   before the grant is read again and the token minted, a device's and a
//!   Safe's included; and for a rule's send after main's recheck, followed
//!   by main's last recheck. The reference's checks after the site's turn
//!   (D12), after the signature and before the last use or "Always allow"
//!   are written are main's, which holds those steps (APB-4c).
//! - **A payment in an app** (design 0022, "Pages"): the core sends it
//!   itself, and answers with its hash. Once nothing is left to ask, it waits
//!   behind the site's others ([`Connects::sites`]), and then goes to
//!   [`crate::sends`], which gives it the account's turn and its nonce. That
//!   asks for the last look ([`ToPage::Look`]): main's recheck, the name, and
//!   main's recheck once more, each as above. The payment is signed in the
//!   same step of the loop as the answer that lets it ([`FromPage::Sign`]),
//!   and from then on nothing here ends it. A payment that a rule answers has
//!   the site's turn from the moment the rule is chosen, and no rule answers
//!   while another has it.
//! - **A vault account's payment on desktop** (design 0025, DSK-2), once
//!   main's hello took `sends`: the same, with main in the app's place.
//!   `world.paused` isn't read, since the site's turn and its held payments
//!   are the core's to know. Main hears `{ result, payment_id }`, the row's
//!   id for the Agent's receipt or `null`, and relays the hash alone. The
//!   payment is signed only in the step of main's last recheck answered
//!   `live`, so main's protection, which begins at the first approve it
//!   relays or the first recheck it answers so, always comes first. A
//!   phone's send and a Safe's still answer `{ device }`. Only a payment
//!   the core sends reads the journal, once its signer is known: a journal
//!   the OS won't read refuses a vault account's send then, or a Ledger's,
//!   and no other device's.
//! - **A Ledger account's payment on desktop** (design 0025, "A Ledger's
//!   send"; DSK-4): its prepare is marked the core's (`send_ledger`), so its
//!   approve is a `send::Judged::Send` of a Ledger's (`Prepared::ledger`)
//!   and goes to the payments as a vault's does, no longer as `{ device }`.
//!   It reads the journal first, as a vault's does: only a phone's and a
//!   Safe's send skip it. Its look comes before the device, and the
//!   `FromPage::Sign` of that look's last answer starts main's preparation;
//!   the request then stays here, its clock stopped, while main prepares
//!   the stream and the device signs, so that its cancel, its document's
//!   end or its deadline still reaches the payments, which end the device's
//!   operation in that step. After the checked signature it is looked at
//!   again, with 30 s of its own, and the second `FromPage::Sign`, in the
//!   step of that look's last answer, commits and hands over the signature
//!   the device made. Main's cancel while the device signs answers 0001's
//!   `cancelled`; the user's no on the device is 4001, and another failure
//!   the reference's text for its code.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fc_eip1193::connect::{self, Ask, Connected, Decided, Grant};
use fc_eip1193::names::{self, Binding, Document, Ended};
use fc_eip1193::{
    Answer, Budget, Connect, Crossed, Decision, PromptId, Prompts, Recheck, Request, Step, Switch,
    remote, send, sign,
};
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_protocol::message::{self, PageContext};
use std::borrow::Cow;
use zeroize::Zeroizing;

use crate::requests::{self, Dispatch, Owner, Requests, Start};
use crate::safe::evidence::{Evidence, Progress, SAFE_TAG, Tags};
use crate::safe::methods::page::PageSafe;
use crate::sends::{self, FromPage, Payment, SiteTurn, ToPage};
use crate::transport::{self, Allowance};
use crate::vault::{Out, SUSPEND_CHECK, Vault};

/// The most `approval.request`s open at main at once (*inferred*): room
/// is left for the naming, chain and dweb threads' requests.
pub const MAX_OPEN_PROMPTS: usize = 64;

/// The bit that marks a page send's own chain reads' tags (design 0012,
/// APR-5e-1): the event loop routes their replies here, and a phone
/// payment's elsewhere (`phone.rs` counts its tags up from 1).
pub const SEND_TAG: u64 = 1 << 63;

/// The fee evidence's own deadline (`fee-check.js`'s
/// `EVIDENCE_DEADLINE_MS`), within what is left of the request's time.
const EVIDENCE_DEADLINE_MS: u64 = 15_000;

/// What a page hears when its site's turn didn't come (`turnBusyError`).
const SITE_BUSY: &str =
    "Another payment for this site is waiting for approval. Try again once it is done.";

/// The page's answer when its time ran out outside its prompt.
const DEADLINE: &str = r#"{"error":{"code":-32603,"message":"The request's deadline passed"}}"#;

/// A page request's name check (APR-5f), for the naming thread: the name
/// of `binding` resolved within `deadline_ms`, and the verdict sent back
/// under `tag`, the page request's id.
pub struct NameCheck {
    pub tag: u64,
    pub binding: Binding,
    pub deadline_ms: u64,
}

/// The documents whose name binding has ended (APR-5f), one record for
/// every method family (design 0015's D1): a name check that fails, a
/// page's EIP-1193 one or its Swarm one, ends the document's binding for
/// both, and a later lookup that holds doesn't revive it. The event loop's
/// page requests and the swarm thread each hold a handle, and lock it for
/// one look or one write.
#[derive(Clone, Default)]
pub struct Bindings(Arc<Mutex<Ended>>);

impl Bindings {
    fn ended(&self) -> std::sync::MutexGuard<'_, Ended> {
        // A poisoned lock still holds a whole record: each change is one
        // insertion.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `document`'s binding has ended.
    pub fn has(&self, document: &Document) -> bool {
        self.ended().has(document)
    }

    /// `document`'s binding ends.
    pub fn end(&self, document: &Document) {
        self.ended().end(document);
    }
}

/// The naming thread's verdict on a [`NameCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The name serves the document's IPNS key.
    Holds,
    /// It serves other content, or the resolution failed before the
    /// lookup's deadline.
    Fails,
    /// The lookup's deadline, the request's time left, passed first: by
    /// naming's clock, a thread's own, which can read it up to a
    /// millisecond before this one does.
    Deadline,
}

/// See the module documentation.
pub struct Connects {
    prompts: Prompts,
    requests: Arc<Requests>,
    out: Sender<transport::Out>,
    allowance: Arc<Allowance>,
    /// Where the budgets' milliseconds count from.
    base: Instant,
    /// The page requests waiting, by their 0001 id.
    open: BTreeMap<u64, Open>,
    /// The core's requests to main: what each serves.
    asked: BTreeMap<u64, Asked>,
    /// Page requests whose request to main waits for room, in order.
    queued: VecDeque<u64>,
    /// `approval.request`s open at main.
    prompting: usize,
    /// The documents whose name binding has ended (APR-5f), shared with
    /// the swarm thread (design 0015's D1).
    ended: Bindings,
    /// A send's chain reads, by tag: its page request, which read, and
    /// whether its deadline is all the request's time left, so that its
    /// timeout is the request's deadline.
    reads: BTreeMap<u64, (u64, Part, bool)>,
    /// The next chain read's tag, below [`SAFE_TAG`]: a Safe send's reads
    /// (design 0016, C1) are [`SAFE_TAG`]'s, from `safe_tags`, each with
    /// [`SEND_TAG`] added, so the two never meet.
    next_tag: u64,
    /// A Safe send's reads' tags under SAFE-3's field (design 0016, C1).
    safe_tags: Tags,
    /// Whose turn it is to pay for each site, in an app or on desktop under
    /// design 0025's switch (D12): the first of its requests has it, and the
    /// others wait. A request of main's that executes a site's SafeTx
    /// ([`Connects::visit`]) waits among them.
    sites: BTreeMap<String, VecDeque<u64>>,
    /// Main's `send.*` requests that wait for a site's turn or have it
    /// (design 0025, "A Safe's executor"; DSK-5b), by their 0001 id, and
    /// whether the payments were told that it came.
    visitors: BTreeMap<u64, bool>,
    /// The page requests whose payment [`crate::sends`] has.
    paying: BTreeSet<u64>,
}

/// Which of a send's chain reads a tag names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// `eth_estimateGas`.
    Estimate,
    /// The fee quote.
    Quote,
    /// New fee evidence, for the fee check.
    Reference,
    /// One of a Safe's setup reads under SAFE-3's field (design 0016, C1).
    Safe,
}

/// A send waiting on its chain reads: each `None` until it replies, then
/// its result (its failure's message for a failure).
struct Quoting {
    send: Sending,
    estimate: Option<Result<fc_json::JsValue, String>>,
    quote: Option<Result<fc_json::JsValue, String>>,
    /// Waiting on new fee evidence.
    reference: bool,
}

/// A send past its checks: asked of the user, or answered by the site's
/// rule (APR-5e-2).
enum Sending {
    Prompt(send::Prepare),
    Rule(send::Rule),
}

impl Sending {
    fn prepare(&self) -> &send::Prepare {
        match self {
            Sending::Prompt(prepare) => prepare,
            Sending::Rule(rule) => rule.prepare(),
        }
    }
}

impl Quoting {
    fn of(send: Sending) -> Quoting {
        Quoting {
            send,
            estimate: None,
            quote: None,
            reference: false,
        }
    }
}

/// A Safe's send under SAFE-3's field (design 0016, C1), past
/// `safe.prepare`'s checks, waiting on its reads before its prompt.
struct SafeReads {
    prepare: send::Prepare,
    safe: PageSafe,
    evidence: Evidence,
}

/// A page's payment the core sends, with nothing left to ask (design 0022;
/// on desktop design 0025).
struct Paying {
    payment: Payment,
    /// A Ledger's, past its first look (design 0025, "A Ledger's send"): the
    /// device signs it, and the page is looked at again after.
    looked: bool,
    /// What [`crate::sends`] gets once the site's turn has come; `None` from
    /// then on.
    page: Option<Box<sends::Page>>,
    /// What was left of the request's time: the wait isn't the page's.
    left: u64,
}

struct Open {
    held: Held,
    step: Pending,
    /// The core's request to main, once sent.
    asked: Option<u64>,
}

/// What a page request holds through its steps.
struct Held {
    key: String,
    /// The request's `PageContext`, as JSON.
    page: String,
    /// The request's `PageContext`, which a signature's token binds.
    context: PageContext,
    budget: Budget,
    /// When the user approved its payment, by the vault's clock, which counts
    /// sleep.
    approved_at: Option<u64>,
    /// The document's name binding (APR-5f), when its key is a DNS name
    /// over IPNS: each of the request's name checks resolves it.
    binding: Option<Binding>,
    /// What the request answers once its document no longer holds the
    /// name: a keyless document's answer.
    keyless: Answer,
}

impl Held {
    fn document(&self) -> Document {
        let context = &self.context;
        Document::new(
            &context.origin,
            context.transport_key.as_deref().unwrap_or(""),
            context.frame,
            context.navigation,
        )
    }
}

/// What one of the core's requests to main serves.
enum Asked {
    /// A page request, by its 0001 id.
    Request(u64),
    /// A prompt whose page request ended first: main's answer is only
    /// checked.
    Ended(PromptId),
}

enum Pending {
    Recheck(Connected),
    Prompt {
        ask: Asking,
        id: PromptId,
    },
    /// A chain switch, waiting on main's recheck.
    Switch(Switch),
    /// A chain switch whose grant has its chain, waiting on main's
    /// selection.
    Select(Switch),
    /// A signature the site's rule answers, waiting on main's recheck
    /// (APR-5d-2).
    Rule(sign::Ask),
    /// A send waiting on the core's own chain reads (APR-5e-1): its
    /// estimate, its fee quote and, when the chain's evidence is stale, new
    /// evidence. No request to main is open for it.
    Quote(Quoting),
    /// An approved send waiting on new fee evidence for the check at its
    /// approval (APR-5e-1).
    Judge(send::Judge),
    /// A Safe's send under SAFE-3's field waiting on `safe.prepare`'s reads
    /// (design 0016, C1). No request to main is open for it.
    Safe(Box<SafeReads>),
    /// A send the site's rule answers, quoted and within the fee check,
    /// waiting on main's recheck (APR-5e-2).
    SendRule(send::Rule),
    /// A payment in an app, waiting for the site's turn, or for the account's
    /// and its nonce (design 0022). No request to main is open for it.
    Pay(Box<Paying>),
    /// That payment, its turn come, waiting on main's recheck.
    Look(Box<Paying>),
    /// The page's name being resolved by the core's naming (APR-5f): what
    /// follows once it still serves the document's IPNS key.
    Name(Then),
    /// Main's recheck once more, after the name lookup that followed its
    /// first (APR-5f): the effect follows its answer at once, with nothing
    /// awaited between.
    Last(Last),
}

/// An effect whose decision reads main's recheck, waiting on main's last
/// recheck after a name lookup (APR-5f). The reference reads custody and
/// `holdsKey` in the same run as its effect, after its last `nameHolds`;
/// the core asks main for them again once its lookup has answered, and
/// acts on that answer at once.
enum Last {
    /// A connected key: its account answered and its last use marked.
    Touch(Connected),
    /// A chain switch: the grant's chain written, then main's selection.
    Chain(Switch),
    /// A rule's signature, judged again with that recheck's custody.
    Rule(Box<sign::Ask>),
    /// A rule's send (APR-5f-2), judged again with that recheck's custody
    /// and the fee check now, then `{ send }` under the rule.
    SendRule(Box<send::Rule>),
    /// A payment in an app, its turn come (design 0022): signed.
    Pay(Box<Paying>),
}

/// What follows one of the reference's name checks once it passes
/// (APR-5f). A request without a name binding goes straight on.
enum Then {
    /// The checks before the grant is first read, `left` of them still to
    /// come, then the request's start.
    Start { request: Box<Request>, left: u8 },
    /// `eth_accounts`' last check: its answer, which reveals the account.
    Answer(Answer),
    /// A connected key: main's recheck.
    Recheck(Connected),
    /// A connected key past main's recheck: its account answered and its
    /// last use marked, after main's last recheck when a lookup came
    /// between ([`Last`]).
    Touch(Connected),
    /// A connect approved: the grant written.
    Grant(Grant),
    /// A chain switch past its checks: main's recheck.
    Switch(Switch),
    /// A chain switch past main's recheck: the grant's chain written, then
    /// main's selection, after main's last recheck when a lookup came
    /// between ([`Last`]).
    Chain(Switch),
    /// A signature, what is signed prepared: its prompt, or its rule's
    /// path.
    Prepared(sign::Ask),
    /// A signature's prompt approved: the grant and the account checked
    /// again, then the token minted and spent.
    Approved(sign::Ask, Decision),
    /// A rule's signature, the vault unlocked: main's recheck.
    Rule(sign::Ask),
    /// A rule's signature past main's recheck: signed under `{ standing }`
    /// with the custody main's recheck gave, or, when a lookup came between,
    /// judged again on main's last recheck ([`Last`]) and signed with its
    /// custody.
    Ruled {
        ask: sign::Ask,
        approved: sign::Approved,
        agent: bool,
    },
    /// A signature made: its answer, and what is written with it.
    Signed {
        answer: Answer,
        always_allow: Option<u32>,
        touch: bool,
    },
    /// A send whose form passed (APR-5f-2): the checks before the grant is
    /// first read, `left` of them still to come, then its grant, account
    /// and Safe's chain, and the rule's choice.
    Send { send: Box<send::Send>, left: u8 },
    /// A send past those and the rule's choice: the vault's unlock for a
    /// rule's while it is locked, its quote, or a Safe's prompt.
    Sending(Sending),
    /// A rule's send whose fee the check doesn't let through: its prompt.
    Asked(Box<send::Ask>),
    /// An approved send whose fee the check at approval let through: the
    /// grant read again, then the token minted.
    Confirmed(Box<send::Judge>),
    /// A Safe's approved send: the grant read again, then its token.
    Safe(Box<send::SafeSend>),
    /// A rule's send past main's recheck: main's last recheck ([`Last`]).
    SendRuled(Box<send::Rule>),
    /// A payment in an app past main's recheck: main's last ([`Last`]).
    Looked(Box<Paying>),
}

/// What a prompt asks.
enum Asking {
    /// A connect's `eth.connect`.
    Connect(Ask),
    /// A signature's `eth.sign` (APR-5d-1).
    Sign(sign::Ask),
    /// A rule's signature asking for the vault's unlock (APR-5d-2).
    Unlock(sign::Ask),
    /// A send's `eth.send` (APR-5e-1).
    Send(send::Ask),
    /// A rule's send asking for the vault's unlock (APR-5e-2).
    SendUnlock(send::Rule),
}

impl Asking {
    fn kind(&self) -> &'static str {
        match self {
            Asking::Connect(ask) => ask.kind(),
            Asking::Sign(ask) => ask.kind(),
            Asking::Unlock(ask) => ask.unlock_kind(),
            Asking::Send(ask) => ask.kind(),
            Asking::SendUnlock(rule) => rule.unlock_kind(),
        }
    }

    fn view(&self) -> Cow<'_, str> {
        match self {
            Asking::Connect(ask) => Cow::Borrowed(ask.view()),
            Asking::Sign(ask) => Cow::Borrowed(ask.view()),
            Asking::Unlock(ask) => Cow::Owned(ask.unlock_view()),
            Asking::Send(ask) => Cow::Borrowed(ask.view()),
            Asking::SendUnlock(rule) => Cow::Owned(rule.unlock_view()),
        }
    }

    fn choices(&self) -> &str {
        match self {
            Asking::Connect(ask) => ask.choices(),
            Asking::Sign(ask) => ask.choices(),
            Asking::Unlock(ask) => ask.unlock_choices(),
            Asking::Send(ask) => ask.choices(),
            Asking::SendUnlock(rule) => rule.unlock_choices(),
        }
    }
}

impl Connects {
    /// `wake` is called when a request that waited for room may go.
    pub fn new(
        requests: Arc<Requests>,
        out: Sender<transport::Out>,
        wake: impl Fn() + Send + Clone + 'static,
    ) -> Connects {
        let allowance = Allowance::new(MAX_OPEN_PROMPTS, 4 << 20);
        allowance.on_room(wake.clone());
        requests.on_room(Owner::Eip1193, wake);
        Connects {
            prompts: Prompts::new(),
            requests,
            out,
            allowance,
            base: Instant::now(),
            open: BTreeMap::new(),
            asked: BTreeMap::new(),
            queued: VecDeque::new(),
            prompting: 0,
            ended: Bindings::default(),
            reads: BTreeMap::new(),
            next_tag: 1,
            safe_tags: Tags::default(),
            sites: BTreeMap::new(),
            visitors: BTreeMap::new(),
            paying: BTreeSet::new(),
        }
    }

    /// Main's `send.*` request `id`, the execution of a site's SafeTx
    /// (design 0025, "A Safe's executor"; DSK-5b), waits for `site`'s turn
    /// behind the site's others, as its page's payments do (D12; the
    /// reference's `takeSiteTurn`): the payments hear when it comes
    /// ([`SiteTurn::Given`]), or that too many wait ([`SiteTurn::Busy`]).
    pub fn visit(&mut self, id: u64, site: &str) -> Vec<Out> {
        let turn = self.sites.entry(site.to_owned()).or_default();
        if turn.len() > sends::MAX_WAITING {
            return vec![Out::SiteTurn(SiteTurn::Busy(id))];
        }
        turn.push_back(id);
        self.visitors.insert(id, false);
        self.pump()
    }

    /// Main's `send.*` request `id` leaves its site's turn: its payment is
    /// handed over, or it has ended. The site's next has it.
    pub fn leave_site(&mut self, id: u64) -> Vec<Out> {
        if self.visitors.remove(&id).is_none() {
            return Vec::new();
        }
        self.pump()
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Page request `id`, a name-revalidated method of a document whose
    /// key is a DNS name over IPNS (APR-5f): `left` name checks before its
    /// start, which reads the key's grant, as the reference checks before
    /// and after the agent's route.
    #[allow(clippy::too_many_arguments)]
    pub fn named(
        &mut self,
        id: u64,
        request: Request,
        page: &PageContext,
        binding: Binding,
        left: u8,
        received: Instant,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let keyless = names::keyless(&request.method);
        let Some(held) = self.held(page, Some(binding), keyless, received) else {
            return vec![error(id, internal())];
        };
        let then = Then::Start {
            request: Box::new(request),
            left,
        };
        self.go(id, held, Pending::Name(then), vault)
    }

    /// Page request `id`'s connect, chain switch or signature (APR-5c,
    /// APR-5d), from fc-eip1193's start: `not_moved` before the dApp store
    /// moves (*inferred*), then main's recheck, its prompt, or the
    /// signature's grant, account, view and rule. For a name-keyed
    /// document, the name is checked at each of the reference's points
    /// (APR-5f).
    pub fn run(
        &mut self,
        id: u64,
        method: &str,
        step: Step,
        page: &PageContext,
        received: Instant,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let binding = Binding::of(&page.origin, page.transport_key.as_deref());
        let Some(held) = self.held(page, binding, names::keyless(method), received) else {
            return vec![error(id, internal())];
        };
        let mut outs = self.step(id, held, step, vault);
        outs.extend(self.pump());
        outs
    }

    fn held(
        &self,
        page: &PageContext,
        binding: Option<Binding>,
        keyless: Answer,
        received: Instant,
    ) -> Option<Held> {
        let text = serde_json::to_string(page).ok()?;
        let waited = u64::try_from(received.elapsed().as_millis()).unwrap_or(u64::MAX);
        let overall = crate::testhooks::eip1193_overall(fc_eip1193::OVERALL_MS);
        Some(Held {
            key: page.origin.clone(),
            page: text,
            context: page.clone(),
            budget: Budget::with_left(self.now_ms(), overall.saturating_sub(waited)),
            approved_at: None,
            binding,
            keyless,
        })
    }

    /// What the request's start gives.
    fn step(&mut self, id: u64, held: Held, step: Step, vault: &mut Vault) -> Vec<Out> {
        match step {
            // `eth_accounts`: the account goes only after one more check.
            Step::Answer(answer) if held.binding.is_some() && names::reveals_account(&answer) => {
                self.go(id, held, Pending::Name(Then::Answer(answer)), vault)
            }
            Step::Answer(answer) => vec![reply(id, &answer)],
            // A read and a send are served.rs's own.
            Step::Read(_) | Step::Send(_) => vec![error(id, internal())],
            Step::Connect(_) | Step::Switch(_) | Step::Sign(_) if !vault.dapp_moved() => {
                vec![not_moved(id)]
            }
            Step::Connect(Connect::Connected(connected)) => {
                self.go(id, held, Pending::Name(Then::Recheck(connected)), vault)
            }
            Step::Connect(Connect::Ask(ask)) => self.prompt(id, held, Asking::Connect(ask), vault),
            Step::Switch(switch) => self.go(id, held, Pending::Name(Then::Switch(switch)), vault),
            // The grant, the account, what is signed and the rule, judged
            // with the core's own grant; the core's view of typed data is
            // `typed_data.hash`'s, as the reference asked the core for it.
            Step::Sign(sign) => {
                let agent = held.context.agent;
                let asked = sign.ask(
                    agent,
                    |key| vault.dapp_entry(key),
                    |index| vault.eip1193_signs(index),
                    |query| vault.eip1193_rule(&held.key, agent, query),
                    crate::signing::page_typed_data_view,
                );
                match asked {
                    Err(answer) => vec![reply(id, &answer)],
                    // What the prompt would show of the account, before it
                    // is asked (design 0013, "The expected signer").
                    Ok(ask) => {
                        match vault.eip1193_unshown(ask.index(), ask.shown(), !ask.ruled()) {
                            Some(answer) => vec![reply(id, &answer)],
                            None => self.go(id, held, Pending::Name(Then::Prepared(ask)), vault),
                        }
                    }
                }
            }
        }
    }

    /// The request asks main `ask`, under a new prompt id: never a
    /// signature's or a send's that shows no address ([`unshown`]).
    fn prompt(&mut self, id: u64, held: Held, ask: Asking, vault: &mut Vault) -> Vec<Out> {
        // A payment a rule answered until now: the site's others needn't wait
        // for the user.
        if matches!(ask, Asking::Send(_))
            && let Some(turn) = self.sites.get_mut(&held.key)
        {
            turn.retain(|other| *other != id);
        }
        if let Some(answer) = unshown(&ask, vault) {
            return vec![reply(id, &answer)];
        }
        match self.issue() {
            Some(prompt) => self.go(id, held, Pending::Prompt { ask, id: prompt }, vault),
            None => vec![error(id, internal())],
        }
    }

    /// The request's next step: a name check goes to the naming thread
    /// (or, without a binding, on at once), any other request to main
    /// waits for room.
    fn go(&mut self, id: u64, held: Held, step: Pending, vault: &mut Vault) -> Vec<Out> {
        let Pending::Name(then) = step else {
            self.open.insert(
                id,
                Open {
                    held,
                    step,
                    asked: None,
                },
            );
            self.queued.push_back(id);
            return self.pump();
        };
        let Some(binding) = held.binding.clone() else {
            return self.proceed(id, held, then, vault);
        };
        // A transport key that isn't `ipns://<key>`, or a binding that has
        // ended: the check fails, with nothing resolved.
        if !binding.resolvable() || self.ended.has(&held.document()) {
            return vec![reply(id, &held.keyless)];
        }
        let left = held.budget.left(self.now_ms());
        if left == 0 {
            return vec![raw_reply(id, DEADLINE)];
        }
        self.open.insert(
            id,
            Open {
                held,
                step: Pending::Name(then),
                asked: None,
            },
        );
        vec![Out::NameCheck(NameCheck {
            tag: id,
            binding,
            deadline_ms: crate::testhooks::eip1193_check_ms(left),
        })]
    }

    /// The naming thread's verdict on page request `tag`'s name check
    /// (APR-5f). A name that no longer serves the document's IPNS key, or
    /// a resolution that failed, ends the binding, as `recheckName` does:
    /// the request answers as a keyless document's would, and so does each
    /// later name-revalidated request of the document. A verdict for a
    /// request that ended is dropped.
    pub fn name_checked(&mut self, tag: u64, verdict: Verdict, vault: &mut Vault) -> Vec<Out> {
        if !matches!(
            self.open.get(&tag),
            Some(Open {
                step: Pending::Name(_),
                ..
            })
        ) {
            return Vec::new();
        }
        let Some(Open {
            held,
            step: Pending::Name(then),
            ..
        }) = self.open.remove(&tag)
        else {
            return Vec::new();
        };
        // A verdict at the request's deadline, the lookup's own timeout
        // included, is the deadline's: it ends no binding. The lookup's
        // timeout is naming's to tell: its clock and this one count
        // milliseconds from different instants, so this one can still show
        // a millisecond left when the lookup's deadline has passed.
        if verdict == Verdict::Deadline || held.budget.left(self.now_ms()) == 0 {
            let mut outs = vec![raw_reply(tag, DEADLINE)];
            outs.extend(self.pump());
            return outs;
        }
        let document = held.document();
        let holds = verdict == Verdict::Holds;
        if !holds {
            self.ended.end(&document);
        }
        // Another check of the same document may have ended its binding
        // while this one's answer waited.
        let mut outs = if holds && !self.ended.has(&document) {
            self.proceed(tag, held, then, vault)
        } else {
            vec![reply(tag, &held.keyless)]
        };
        outs.extend(self.pump());
        outs
    }

    /// What follows a name check that passed.
    fn proceed(&mut self, id: u64, held: Held, then: Then, vault: &mut Vault) -> Vec<Out> {
        match then {
            Then::Start { request, left } if left > 1 => {
                let then = Then::Start {
                    request,
                    left: left - 1,
                };
                self.go(id, held, Pending::Name(then), vault)
            }
            Then::Start { mut request, .. } => {
                if fc_eip1193::reads_wallets(&request.method) {
                    own_wallets(&mut request.world, vault);
                }
                let step =
                    fc_eip1193::start(&request, Some(&held.key), |key| vault.dapp_entry(key));
                self.step(id, held, step, vault)
            }
            Then::Answer(answer) => vec![reply(id, &answer)],
            Then::Recheck(connected) => self.go(id, held, Pending::Recheck(connected), vault),
            // Past main's recheck and the name check after it. A lookup ran
            // (the document has a binding): main is asked once more, and
            // the effect follows its answer at once. None ran: nothing has
            // been awaited since main's recheck, which answered `live`.
            Then::Touch(connected) if held.binding.is_some() => {
                self.go(id, held, Pending::Last(Last::Touch(connected)), vault)
            }
            Then::Touch(connected) => touch(id, &held, connected.answer(true), vault),
            Then::Grant(grant) => {
                let (written, events) =
                    vault.eip1193_connect(&held.key, grant.account, grant.chain_id);
                let mut outs = vec![reply(id, &grant.answer(written))];
                outs.extend(events);
                outs
            }
            Then::Switch(switch) => self.go(id, held, Pending::Switch(switch), vault),
            Then::Chain(switch) if held.binding.is_some() => {
                self.go(id, held, Pending::Last(Last::Chain(switch)), vault)
            }
            Then::Chain(switch) => self.chain(id, held, switch, vault),
            Then::Prepared(ask) if !ask.ruled() => self.prompt(id, held, Asking::Sign(ask), vault),
            // The site's rule answers it (APR-5d-2): the vault's unlock
            // first while it is locked, then the name again and main's
            // recheck.
            Then::Prepared(ask) if !vault.unlocked() => {
                self.prompt(id, held, Asking::Unlock(ask), vault)
            }
            Then::Prepared(ask) => self.go(id, held, Pending::Name(Then::Rule(ask)), vault),
            Then::Approved(ask, decision) => self.decided(id, held, &ask, decision, vault),
            // The vault unlocked: the account read again where the list
            // showed no address, before main's recheck and any prompt the
            // rule falls back to (design 0013, "The expected signer").
            Then::Rule(mut ask) => match shown_again(&mut ask, vault) {
                Some(answer) => vec![reply(id, &answer)],
                None => self.go(id, held, Pending::Rule(ask), vault),
            },
            Then::Ruled { ask, .. } if held.binding.is_some() => {
                self.go(id, held, Pending::Last(Last::Rule(Box::new(ask))), vault)
            }
            Then::Ruled {
                approved, agent, ..
            } => self.rule_sign(id, held, &approved, agent, vault),
            Then::Signed {
                answer,
                always_allow,
                touch,
            } => {
                let mut outs = vec![reply(id, &answer)];
                // "Always allow": Q9's limited rule, once signed.
                if let Some(account) = always_allow {
                    outs.extend(vault.eip1193_allow_signing(&held.key, account));
                }
                if touch {
                    outs.extend(vault.eip1193_touch(&held.key, None));
                }
                outs
            }
            Then::Send { send, left } if left > 1 => {
                let then = Then::Send {
                    send,
                    left: left - 1,
                };
                self.go(id, held, Pending::Name(then), vault)
            }
            // The grant, the account and the Safe's chain, read once the
            // name holds; then the site's rule, chosen before the quote with
            // the core's own grant, and the name once more.
            Then::Send { mut send, .. } => {
                // The core's own wallet list, read now (G20b).
                if let Some((wallets, active)) = vault.own_wallets() {
                    send.replace_wallets(wallets, active);
                }
                let prepared = send.prepare(
                    held.context.agent,
                    |key| vault.dapp_entry(key),
                    |index| vault.eip1193_signs(index),
                );
                // On desktop under design 0025's switch the core sends a
                // Ledger's payment itself too (DSK-4): its approve goes to the
                // payments, not back to main as `{ device }`.
                let prepared = prepared.map(|mut prepare| {
                    if vault.desktop_sends() {
                        prepare.send_ledger();
                    }
                    prepare
                });
                match prepared {
                    Err(answer) => vec![reply(id, &answer)],
                    // On desktop under design 0025's switch, a payment the
                    // core sends itself, a vault account's or a Ledger's,
                    // needs its journal, read once the signer is known and
                    // before its rule or its prompt, as an app's is read
                    // first. A phone's or a Safe's send never waits on it.
                    Ok(prepare)
                        if vault.desktop_sends()
                            && matches!(prepare.device(), None | Some(sign::Device::Ledger))
                            && let Err(refused) = vault.sends().moved() =>
                    {
                        vec![error(id, refused)]
                    }
                    Ok(mut prepare) => {
                        // D12's pause is the core's where it sends the payment
                        // itself: the site's turn and its held payments, read
                        // once the signer is known, for a vault account's send
                        // alone, since no rule answers a device's. A phone's or
                        // a Safe's send never opens the journal; a Ledger's read
                        // it above. A journal that can't be read counts as a
                        // held payment.
                        if vault.sends_itself() && prepare.device().is_none() {
                            let busy = self.sites.contains_key(&held.key);
                            prepare.replace_paused(busy || vault.sends().waits_for(&held.key));
                        }
                        let agent = held.context.agent;
                        let chosen = prepare.rule_query(agent).is_some_and(|query| {
                            vault.eip1193_send_rule(agent, &query) == send::RuleNow::Covered
                        });
                        let (shown, prepare_index) = (prepare.shown(), prepare.index());
                        let sending = match chosen.then(|| prepare.clone().ruled()).flatten() {
                            Some(rule) => {
                                if vault.sends_itself() {
                                    self.sites.insert(held.key.clone(), VecDeque::from([id]));
                                }
                                Sending::Rule(rule)
                            }
                            None => Sending::Prompt(prepare),
                        };
                        // What the prompt would show of the account, before
                        // it is quoted or asked (design 0013, "The expected
                        // signer").
                        let prompted = matches!(sending, Sending::Prompt(_));
                        match vault.eip1193_unshown(prepare_index, shown, prompted) {
                            Some(answer) => vec![reply(id, &answer)],
                            None => self.go(id, held, Pending::Name(Then::Sending(sending)), vault),
                        }
                    }
                }
            }
            Then::Sending(sending) => self.sending(id, held, sending, vault),
            Then::Asked(ask) => self.prompt(id, held, Asking::Send(*ask), vault),
            Then::Confirmed(judge) => match judge.confirmed(|key| vault.dapp_entry(key)) {
                send::Judged::Send(prepared) if vault.sends_itself() => {
                    self.pay(id, held, Payment::Approved(prepared), vault)
                }
                judged => minted(id, &held.context, judged, vault),
            },
            Then::Safe(safe) => {
                let judged = safe.judged(|key| vault.dapp_entry(key));
                minted(id, &held.context, judged, vault)
            }
            Then::SendRuled(rule) => self.go(id, held, Pending::Last(Last::SendRule(rule)), vault),
            Then::Looked(paying) => self.go(id, held, Pending::Last(Last::Pay(paying)), vault),
        }
    }

    /// Page request `id`'s payment, with nothing left to ask, where the core
    /// sends it ([`Vault::sends_itself`]; design 0022): behind the site's
    /// others, and then the account's ([`crate::sends`]).
    fn pay(&mut self, id: u64, mut held: Held, payment: Payment, vault: &mut Vault) -> Vec<Out> {
        let page = match sends::Page::of(id, &held.context, &payment, held.approved_at, vault) {
            Ok(page) => page,
            Err(answer) => return vec![reply(id, &answer)],
        };
        let turn = self.sites.entry(held.key.clone()).or_default();
        if !turn.contains(&id) {
            if turn.len() > sends::MAX_WAITING {
                return vec![reply(id, &Answer::unsent(SITE_BUSY))];
            }
            turn.push_back(id);
        }
        let now = self.now_ms();
        let left = held.budget.left(now);
        held.budget.prompt_opened(now);
        let paying = Paying {
            payment,
            looked: false,
            page: Some(Box::new(page)),
            left,
        };
        self.open.insert(
            id,
            Open {
                held,
                step: Pending::Pay(Box::new(paying)),
                asked: None,
            },
        );
        self.pump()
    }

    /// What [`crate::sends`] says of a page's payment it has: its turn has
    /// come, for the last look, or its answer.
    pub fn payment(&mut self, message: ToPage) -> Vec<Out> {
        match message {
            ToPage::Look { id, left_ms } => {
                let now = self.now_ms();
                let Some(mut open) = self.open.remove(&id) else {
                    return Vec::new();
                };
                if let Pending::Pay(paying) = open.step {
                    open.step = Pending::Look(paying);
                    open.held.budget = Budget::with_left(now, left_ms);
                    self.queued.push_back(id);
                }
                self.open.insert(id, open);
                self.pump()
            }
            ToPage::Answer { id, answer } => {
                self.open.remove(&id);
                self.paying.remove(&id);
                let mut outs = vec![reply(id, &answer)];
                outs.extend(self.pump());
                outs
            }
            ToPage::Cancelled { id } => {
                self.open.remove(&id);
                self.paying.remove(&id);
                let mut outs = vec![error(id, ErrorBody::new(ErrorCode::Cancelled, "Cancelled"))];
                outs.extend(self.pump());
                outs
            }
        }
    }

    /// Main's recheck of a page whose payment's turn has come: refused, asked
    /// after all, or on to the name and main's last recheck; past that (`last`),
    /// signed.
    fn looked(
        &mut self,
        id: u64,
        mut held: Held,
        paying: Box<Paying>,
        recheck: &Recheck,
        last: bool,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let refused = match &paying.payment {
            Payment::Approved(prepared) => {
                let grant = vault.dapp_entry(&held.key);
                prepared.looked(recheck, grant.as_ref())
            }
            Payment::Ruled(rule) => match send_rechecked((**rule).clone(), recheck, vault) {
                send::RuleRechecked::Answer(answer) => Some(answer),
                send::RuleRechecked::Send(_) => None,
                send::RuleRechecked::Ask(ask) => {
                    held.budget = Budget::with_left(self.now_ms(), paying.left);
                    self.paying.remove(&id);
                    let mut outs = vec![Out::Payment(FromPage::Ended(id))];
                    outs.extend(self.prompt(id, held, Asking::Send(*ask), vault));
                    return outs;
                }
            },
        };
        if let Some(answer) = refused {
            return vec![reply(id, &answer)];
        }
        if !last && held.binding.is_some() {
            return self.go(id, held, Pending::Name(Then::Looked(paying)), vault);
        }
        // A Ledger's first look (design 0025, "A Ledger's send", 2): the
        // device signs next, and the request stays here until its look
        // after, so that its cancel, its document's end or its deadline
        // still reaches the payments. The device's wait isn't the page's.
        let ledger = matches!(&paying.payment, Payment::Approved(prepared) if prepared.ledger());
        if ledger && !paying.looked {
            let mut paying = paying;
            paying.looked = true;
            held.budget.prompt_opened(self.now_ms());
            let step = Pending::Pay(paying);
            self.open.insert(
                id,
                Open {
                    held,
                    step,
                    asked: None,
                },
            );
            return vec![Out::Payment(FromPage::Sign(id))];
        }
        self.paying.remove(&id);
        vec![Out::Payment(FromPage::Sign(id))]
    }

    /// Passes each site's turn on, and says which payments have ended here.
    fn turns(&mut self) -> Vec<Out> {
        let mut outs = Vec::new();
        let open = &self.open;
        self.paying.retain(|id| {
            let there = open.contains_key(id);
            if !there {
                outs.push(Out::Payment(FromPage::Ended(*id)));
            }
            there
        });
        let mut first = Vec::new();
        let visitors = &self.visitors;
        self.sites.retain(|_, turn| {
            turn.retain(|id| open.contains_key(id) || visitors.contains_key(id));
            first.extend(turn.front());
            !turn.is_empty()
        });
        for id in first {
            // Main's request, whose payments hear it once.
            if let Some(told) = self.visitors.get_mut(&id) {
                if !*told {
                    *told = true;
                    outs.push(Out::SiteTurn(SiteTurn::Given(id)));
                }
                continue;
            }
            if let Some(Open {
                step: Pending::Pay(paying),
                ..
            }) = self.open.get_mut(&id)
                && let Some(page) = paying.page.take()
            {
                self.paying.insert(id);
                outs.push(Out::Payment(FromPage::Pay(page)));
            }
        }
        outs
    }

    /// Main's last recheck of an effect (APR-5f), `recheck.live` already
    /// false for a binding ended meanwhile: decided on it, and acted on at
    /// once.
    fn last(
        &mut self,
        id: u64,
        held: Held,
        last: Last,
        recheck: &Recheck,
        vault: &mut Vault,
    ) -> Vec<Out> {
        match last {
            Last::Touch(connected) => touch(id, &held, connected.answer(recheck.live), vault),
            Last::Chain(switch) => match switch.rechecked(recheck.live) {
                Some(answer) => vec![reply(id, &answer)],
                None => self.chain(id, held, switch, vault),
            },
            Last::Rule(ask) => match rule_rechecked(&ask, &held, recheck, vault) {
                sign::Rechecked::Answer(answer) => vec![reply(id, &answer)],
                sign::Rechecked::Sign(approved) => {
                    self.rule_sign(id, held, &approved, recheck.agent, vault)
                }
                // Past its rate by now: the user is asked.
                sign::Rechecked::Prompt => self.prompt(id, held, Asking::Sign(*ask), vault),
            },
            Last::SendRule(rule) => match send_rechecked(*rule, recheck, vault) {
                send::RuleRechecked::Answer(answer) | send::RuleRechecked::Send(answer) => {
                    vec![reply(id, &answer)]
                }
                // Past its rate, or its fee needing the user, by now: asked.
                send::RuleRechecked::Ask(ask) => self.prompt(id, held, Asking::Send(*ask), vault),
            },
            Last::Pay(paying) => self.looked(id, held, paying, recheck, true, vault),
        }
    }

    /// A chain switch's effect: the grant takes the chain, then main
    /// selects it.
    fn chain(&mut self, id: u64, held: Held, switch: Switch, vault: &mut Vault) -> Vec<Out> {
        let mut outs = vault.eip1193_touch(&held.key, Some(switch.chain_id()));
        outs.extend(self.go(id, held, Pending::Select(switch), vault));
        outs
    }

    /// A rule's signature, signed under `{ standing }` with the custody of
    /// main's recheck just before it; then the name again (APR-5f), before
    /// it goes back with the key's last use.
    fn rule_sign(
        &mut self,
        id: u64,
        held: Held,
        approved: &sign::Approved,
        agent: bool,
        vault: &mut Vault,
    ) -> Vec<Out> {
        // A rule's signature has no token; one with a handle was approved.
        let signs = if approved.handle().is_some() {
            vault.eip1193_approver(approved.account(), approved.shown(), None)
        } else {
            vault.eip1193_signer(approved.account(), approved.shown())
        };
        if let Some(gone) = gone(id, signs) {
            return gone;
        }
        let mut page = held.context.clone();
        page.agent = Some(agent);
        let signed = vault.eip1193_sign(&page, approved);
        let answer = approved.answer(
            signed
                .as_deref()
                .map_err(|(locked, message)| (*locked, message.as_str())),
        );
        if signed.is_err() {
            return vec![reply(id, &answer)];
        }
        let then = Then::Signed {
            answer,
            always_allow: None,
            touch: true,
        };
        self.go(id, held, Pending::Name(then), vault)
    }

    /// Page request `id`'s send (APR-5e), its form passed: for a name-keyed
    /// document the name's checks before the grant is read (APR-5f-2), then
    /// the grant, the account and the Safe's chain, the site's rule chosen
    /// (APR-5e-2), and the name once more before [`Connects::sending`].
    pub fn send(
        &mut self,
        id: u64,
        send: send::Send,
        page: &PageContext,
        received: Instant,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let binding = Binding::of(&page.origin, page.transport_key.as_deref());
        let keyless = names::keyless("eth_sendTransaction");
        let Some(held) = self.held(page, binding, keyless, received) else {
            return vec![error(id, internal())];
        };
        let then = Then::Send {
            send: Box::new(send),
            left: names::SEND_FIRST,
        };
        let mut outs = self.go(id, held, Pending::Name(then), vault);
        outs.extend(self.pump());
        outs
    }

    /// Page request `id`'s send, past its checks (APR-5e-1): the core's
    /// own estimate and fee quote, and new fee evidence when the chain's is
    /// stale. A Safe's goes to its prompt unquoted, and one the site's rule
    /// answers (APR-5e-2) asks main for the vault's unlock first while it
    /// is locked.
    fn sending(&mut self, id: u64, held: Held, sending: Sending, vault: &mut Vault) -> Vec<Out> {
        let locked = !vault.unlocked();
        match sending {
            Sending::Rule(rule) if locked => self.prompt(id, held, Asking::SendUnlock(rule), vault),
            Sending::Rule(rule) => self.rule_quote(id, held, rule, vault),
            // A Safe's under SAFE-3's field (design 0016, C1): its SafeTx
            // built first.
            Sending::Prompt(prepare) if !prepare.quotes() && vault.safe3() => {
                self.safe_reads(id, held, prepare, vault)
            }
            Sending::Prompt(prepare) if !prepare.quotes() => {
                self.prompt(id, held, Asking::Send(prepare.ask(None, None)), vault)
            }
            sending => {
                self.open.insert(
                    id,
                    Open {
                        held,
                        step: Pending::Quote(Quoting::of(sending)),
                        asked: None,
                    },
                );
                self.reads_for(id, vault)
            }
        }
    }

    /// A rule's send, the vault unlocked: the account read again where the
    /// list showed no address (design 0013, "The expected signer"), then
    /// its quote, whose estimate is from that address.
    fn rule_quote(
        &mut self,
        id: u64,
        held: Held,
        mut rule: send::Rule,
        vault: &mut Vault,
    ) -> Vec<Out> {
        if let Some(answer) = rule_shown_again(&mut rule, vault) {
            return vec![reply(id, &answer)];
        }
        self.open.insert(
            id,
            Open {
                held,
                step: Pending::Quote(Quoting::of(Sending::Rule(rule))),
                asked: None,
            },
        );
        self.reads_for(id, vault)
    }

    /// Page request `id`'s Safe send under SAFE-3's field (design 0016,
    /// C1): `safe.prepare`'s checks before any read, then its eight reads,
    /// each with the request's time left. A refusal answers the page
    /// `-32603` with the core's text, before any prompt.
    fn safe_reads(
        &mut self,
        id: u64,
        held: Held,
        prepare: send::Prepare,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let checked = match prepare.safe_call() {
            // The Safe at the grant's index, still the one the list showed
            // after the name's check that came between (design 0013, "The
            // expected signer").
            Some(Ok((index, _)))
                if !vault.eip1193_approver(index, prepare.shown(), Some(sign::Device::Safe)) =>
            {
                Err(fc_eip1193::Answer::account_gone())
            }
            Some(Ok((index, call))) => vault
                .eip1193_safe_check(index, &call)
                .map_err(|body| send::Prepared::refused(&body.message)),
            Some(Err(answer)) => Err(answer),
            None => return vec![error(id, internal())],
        };
        let safe = match checked {
            Ok(safe) => safe,
            Err(answer) => return vec![reply(id, &answer)],
        };
        // The Safe the prompt will show, still the one at the grant's index
        // after the name's check that came between (design 0013, "The
        // expected signer"): another's SafeTx is never built for it.
        if prepare.shown() != sign::Shown::Address(safe.address()) {
            return vec![reply(id, &fc_eip1193::Answer::account_gone())];
        }
        let left = held.budget.left(self.now_ms());
        let (evidence, first) = safe.start(left, &mut self.safe_tags);
        let reads = SafeReads {
            prepare,
            safe,
            evidence,
        };
        self.open.insert(
            id,
            Open {
                held,
                step: Pending::Safe(Box::new(reads)),
                asked: None,
            },
        );
        self.safe_chain_reads(id, first)
    }

    /// A Safe send's reads (design 0016, C1), for the chain thread: each
    /// tag marked [`SEND_TAG`] too, so the event loop routes its reply
    /// here. Their deadline is the request's time left when the check
    /// began, so a failure past due is the request's deadline.
    fn safe_chain_reads(&mut self, id: u64, reads: Vec<crate::phone::ChainRead>) -> Vec<Out> {
        reads
            .into_iter()
            .map(|mut read| {
                read.tag |= SEND_TAG;
                self.reads.insert(read.tag, (id, Part::Safe, true));
                Out::ChainRead(read)
            })
            .collect()
    }

    /// One of page request `id`'s Safe reads answered (design 0016, C1):
    /// the check's next reads, or with its outcome, the SafeTx built at the
    /// verified nonce and the prompt; or `safe.prepare`'s refusal, answered
    /// `-32603` with the core's text.
    fn safe_answered(
        &mut self,
        id: u64,
        tag: u64,
        payload: &[u8],
        past_due: bool,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let Some(Open {
            step: Pending::Safe(reads),
            ..
        }) = self.open.get_mut(&id)
        else {
            return Vec::new();
        };
        let progress =
            reads
                .evidence
                .answered(tag & !SEND_TAG, payload, past_due, &mut self.safe_tags);
        let outcome = match progress {
            Progress::Waiting => return Vec::new(),
            Progress::Reads(more) => return self.safe_chain_reads(id, more),
            Progress::Done(outcome) => outcome,
        };
        let Some(Open {
            held,
            step: Pending::Safe(reads),
            ..
        }) = self.open.remove(&id)
        else {
            return vec![error(id, internal())];
        };
        let SafeReads { prepare, safe, .. } = *reads;
        let built = match safe.built(outcome) {
            Ok(built) => built,
            Err(body) => return vec![reply(id, &send::Prepared::refused(&body.message))],
        };
        match prepare.built(&built.safe_tx, &built.safe_tx_hash, &built.payload) {
            Some(prepare) => self.prompt(id, held, Asking::Send(prepare.ask(None, None)), vault),
            None => vec![error(id, internal())],
        }
    }

    /// The chain reads of page request `id`'s send, now waiting on them.
    fn reads_for(&mut self, id: u64, vault: &mut Vault) -> Vec<Out> {
        let now = self.now_ms();
        let Some(Open {
            held,
            step: Pending::Quote(quoting),
            ..
        }) = self.open.get_mut(&id)
        else {
            return Vec::new();
        };
        let prepare = quoting.send.prepare();
        let (chain_id, params) = (prepare.chain_id(), prepare.estimate_params());
        let left = held.budget.left(now);
        // A phone's fee isn't checked, so it needs no evidence.
        let stale = prepare.checks_fee() && !vault.eip1193_fee_fresh(chain_id);
        quoting.reference = stale;
        let mut outs = vec![
            self.chain_read(
                id,
                Part::Estimate,
                chain_id,
                "eth_estimateGas",
                params,
                left,
            ),
            self.chain_read(
                id,
                Part::Quote,
                chain_id,
                crate::chain::INTERNAL_FEE_QUOTE,
                String::new(),
                left,
            ),
        ];
        if stale {
            outs.push(self.evidence_read(id, chain_id, left, vault));
        }
        outs
    }

    /// One of a send's chain reads, for the chain thread, with `left` of
    /// its request's time. The estimate and the quote have all of it, and
    /// fee evidence its own deadline within it. A read with all of it times
    /// out at the request's deadline, which the chain thread's clock tells
    /// ([`Connects::chain_read_done`]).
    fn chain_read(
        &mut self,
        id: u64,
        part: Part,
        chain_id: u64,
        method: &'static str,
        params: String,
        left: u64,
    ) -> Out {
        let tag = SEND_TAG | self.next_tag;
        self.next_tag = (self.next_tag + 1) & (SAFE_TAG - 1);
        let deadline_ms = match part {
            Part::Reference => EVIDENCE_DEADLINE_MS.min(left),
            Part::Estimate | Part::Quote | Part::Safe => left,
        };
        let whole = deadline_ms == left;
        self.reads.insert(tag, (id, part, whole));
        let deadline_ms = if whole {
            crate::testhooks::eip1193_read_ms(left)
        } else {
            deadline_ms
        };
        Out::ChainRead(crate::phone::ChainRead {
            tag,
            chain_id,
            method,
            params,
            options: fc_chain::machine::ReadOptions::default(),
            deadline_ms,
        })
    }

    /// New fee evidence for `chain_id`, with `left` of the request's time:
    /// its reply becomes the approvals' evidence, as a `chain.fee_reference`
    /// main asked for does.
    fn evidence_read(&mut self, id: u64, chain_id: u64, left: u64, vault: &mut Vault) -> Out {
        let read = self.chain_read(
            id,
            Part::Reference,
            chain_id,
            crate::chain::INTERNAL_FEE_REFERENCE,
            String::new(),
            left,
        );
        if let Out::ChainRead(read) = &read {
            vault.fee_asked(read.tag, Some(&format!(r#"{{"chain_id":{chain_id}}}"#)));
        }
        read
    }

    /// The chain thread answered one of a send's reads (`payload`, its
    /// whole response; `past_due`, whether it failed at or after its
    /// deadline by the chain thread's clock). Fee evidence is the
    /// approvals' whatever became of its request.
    ///
    /// A read with all the request's time left that failed past due is the
    /// request's deadline, whatever this clock shows: the request answers
    /// the deadline, with no prompt. This clock counts milliseconds from
    /// another instant than the chain thread's, so it can still show a
    /// millisecond left when the read's deadline has passed.
    pub fn chain_read_done(
        &mut self,
        tag: u64,
        payload: &[u8],
        past_due: bool,
        vault: &mut Vault,
    ) -> Vec<Out> {
        let Some((id, part, whole)) = self.reads.remove(&tag) else {
            return Vec::new();
        };
        if part == Part::Reference {
            vault.fee_answered(tag, payload);
        }
        let Some(open) = self.open.get_mut(&id) else {
            return Vec::new();
        };
        let waits = matches!(
            (&open.step, part),
            (Pending::Quote(_), _)
                | (Pending::Judge(_), Part::Reference)
                | (Pending::Safe(_), Part::Safe)
        );
        if waits && whole && past_due {
            self.open.remove(&id);
            let mut outs = vec![raw_reply(id, DEADLINE)];
            outs.extend(self.pump());
            return outs;
        }
        let mut outs = match (&mut open.step, part) {
            (Pending::Quote(quoting), _) => {
                match part {
                    Part::Estimate => quoting.estimate = Some(read_outcome(payload, true)),
                    Part::Quote => quoting.quote = Some(read_outcome(payload, false)),
                    Part::Reference => quoting.reference = false,
                    // A Safe's reads are never a quote's.
                    Part::Safe => return Vec::new(),
                }
                let (Some(_), Some(_), false) =
                    (&quoting.estimate, &quoting.quote, quoting.reference)
                else {
                    return Vec::new();
                };
                self.quoted(id, vault)
            }
            (Pending::Judge(_), Part::Reference) => self.judge_for(id, vault),
            (Pending::Safe(_), Part::Safe) => self.safe_answered(id, tag, payload, past_due, vault),
            _ => Vec::new(),
        };
        outs.extend(self.pump());
        outs
    }

    /// Page request `id`'s send, its reads all answered: its prompt, with
    /// the quote (none when a read failed) and the fee check's verdict (none
    /// for a phone's); or for a send the site's rule answers (APR-5e-2), a
    /// failed read's failure, the prompt when the fee check doesn't let it
    /// through, or main's recheck.
    fn quoted(&mut self, id: u64, vault: &mut Vault) -> Vec<Out> {
        let Some(Open { held, step, .. }) = self.open.remove(&id) else {
            return Vec::new();
        };
        let Pending::Quote(Quoting {
            send,
            estimate: Some(estimate),
            quote: Some(quote),
            ..
        }) = step
        else {
            return vec![error(id, internal())];
        };
        match send {
            Sending::Prompt(prepare) => {
                let quoted = prepare.quote(read(&estimate), read(&quote)).ok();
                let verdict = quoted
                    .as_ref()
                    .filter(|_| prepare.checks_fee())
                    .map(|quoted| vault.eip1193_fee_check(&quoted.tx(&prepare), None).0);
                let ask = prepare.ask(quoted, verdict.as_deref());
                self.prompt(id, held, Asking::Send(ask), vault)
            }
            Sending::Rule(rule) => {
                let quoted = rule.prepare().quote(read(&estimate), read(&quote));
                match rule.judged(quoted, |tx| vault.eip1193_fee_check(tx, None).0) {
                    send::Ruled::Answer(answer) => vec![reply(id, &answer)],
                    // The rule doesn't answer it after all: the name again,
                    // as the reference checks it before the prompt it falls
                    // back to (APR-5f-2).
                    send::Ruled::Ask(ask) => {
                        self.go(id, held, Pending::Name(Then::Asked(ask)), vault)
                    }
                    send::Ruled::Recheck(rule) if vault.sends_itself() => {
                        self.pay(id, held, Payment::Ruled(rule), vault)
                    }
                    send::Ruled::Recheck(rule) => {
                        self.go(id, held, Pending::SendRule(*rule), vault)
                    }
                }
            }
        }
    }

    /// Page request `id`, open, asks main `asking` next: never a send's
    /// that shows no address ([`unshown`]).
    fn prompt_for(&mut self, id: u64, asking: Asking, vault: &Vault) -> Vec<Out> {
        if let Some(answer) = unshown(&asking, vault) {
            self.open.remove(&id);
            return vec![reply(id, &answer)];
        }
        let Some(prompt) = self.issue() else {
            self.open.remove(&id);
            return vec![error(id, internal())];
        };
        let Some(open) = self.open.get_mut(&id) else {
            self.prompts.forget(&prompt);
            return Vec::new();
        };
        open.step = Pending::Prompt {
            ask: asking,
            id: prompt,
        };
        open.asked = None;
        self.queued.push_back(id);
        self.pump()
    }

    /// Page request `id`'s approved send, open with its [`Pending::Judge`]:
    /// the fee check at its approval on the chain's evidence now, then the
    /// grant, then the token minted for that answer's page and handle.
    fn judge_for(&mut self, id: u64, vault: &mut Vault) -> Vec<Out> {
        let Some(Open {
            step: Pending::Judge(judge),
            ..
        }) = self.open.get(&id)
        else {
            return Vec::new();
        };
        let judge = judge.clone();
        // A phone's fee isn't checked: it picks its own.
        let (verdict, again) = if judge.checks_fee() {
            vault.eip1193_fee_check(&judge.tx(), Some(judge.acknowledged()))
        } else {
            (String::new(), false)
        };
        if again {
            let judged = judge.judged(&verdict, again, |key| vault.dapp_entry(key));
            return self.send_judged(id, judged, vault);
        }
        // Within the check: the name again for a name-keyed document
        // (APR-5f-2), where the reference checks it in its send's guard,
        // then the grant and the token.
        let Some(open) = self.open.remove(&id) else {
            return Vec::new();
        };
        let then = Then::Confirmed(Box::new(judge));
        self.go(id, open.held, Pending::Name(then), vault)
    }

    /// What page request `id`'s approved send comes to: refused, asked
    /// again, or its token minted for the request's document and that
    /// answer's handle, from the minter's wiping buffer straight into the
    /// reply's: `{ send }`, or a device's `{ device }` (APR-5e-2).
    fn send_judged(&mut self, id: u64, judged: send::Judged, vault: &mut Vault) -> Vec<Out> {
        if let send::Judged::Ask(ask) = judged {
            return self.prompt_for(id, Asking::Send(*ask), vault);
        }
        match self.open.remove(&id) {
            Some(open) => minted(id, &open.held.context, judged, vault),
            None => Vec::new(),
        }
    }

    /// A signature's prompt decided: the key must still expose the account
    /// shown, then the token is minted for this answer and spent on the
    /// signature, whose answer waits for the name's last check.
    fn decided(
        &mut self,
        id: u64,
        held: Held,
        ask: &sign::Ask,
        decision: Decision,
        vault: &mut Vault,
    ) -> Vec<Out> {
        match ask.decide(decision, |key| vault.dapp_entry(key)) {
            Ok(sign::Decided::Answer(answer)) => vec![reply(id, &answer)],
            Ok(sign::Decided::Sign(approved)) => {
                let signs = vault.eip1193_approver(approved.account(), approved.shown(), None);
                if let Some(gone) = gone(id, signs) {
                    return gone;
                }
                let signed = vault.eip1193_sign(&held.context, &approved);
                let answer = approved.answer(
                    signed
                        .as_deref()
                        .map_err(|(locked, message)| (*locked, message.as_str())),
                );
                if signed.is_err() {
                    return vec![reply(id, &answer)];
                }
                let then = Then::Signed {
                    answer,
                    always_allow: approved.always_allow().then(|| approved.account()),
                    touch: false,
                };
                self.go(id, held, Pending::Name(then), vault)
            }
            // A device's account: the token goes back to main with the
            // approved request, from the minter's wiping buffer straight
            // into the reply's.
            Ok(sign::Decided::Device(approved)) => {
                let device = Some(approved.device());
                let signs = vault.eip1193_approver(approved.account(), approved.shown(), device);
                if let Some(gone) = gone(id, signs) {
                    return gone;
                }
                match vault.eip1193_device(&held.context, &approved) {
                    Ok(token) => match approved.answer(&token) {
                        Ok(answer) => vec![device_reply(id, &answer)],
                        Err(answer) => vec![reply(id, &answer)],
                    },
                    Err(message) => vec![reply(id, &sign::DeviceApproval::refused(&message))],
                }
            }
            Err(Crossed) => vec![error(id, crossed())],
        }
    }

    /// A new prompt id from the OS's RNG, drawn again should it name one
    /// issued before.
    fn issue(&mut self) -> Option<PromptId> {
        use rand_core::TryRng as _;
        for _ in 0..4 {
            let mut bytes = [0u8; 16];
            crate::rng::OsRng.try_fill_bytes(&mut bytes).ok()?;
            if let Some(id) = self.prompts.issue(bytes) {
                return Some(id);
            }
        }
        None
    }

    /// The ended-binding record, for the swarm thread (design 0015's D1).
    pub fn bindings(&self) -> Bindings {
        self.ended.clone()
    }

    /// Sends what waits for room, in order, while there is room, and passes
    /// each site's turn on.
    pub fn pump(&mut self) -> Vec<Out> {
        let mut outs = Vec::new();
        let mut kept = VecDeque::new();
        while let Some(id) = self.queued.pop_front() {
            let Some(open) = self.open.get(&id) else {
                continue;
            };
            let prompt = matches!(open.step, Pending::Prompt { .. });
            if prompt && self.prompting >= MAX_OPEN_PROMPTS {
                kept.push_back(id);
                continue;
            }
            let page = &open.held.page;
            let (method, params) = match &open.step {
                // A send's own reads go to the chain thread, never here.
                Pending::Quote(_) | Pending::Judge(_) | Pending::Safe(_) => continue,
                // Nor a payment's turn.
                Pending::Pay(_) => continue,
                Pending::Look(_)
                | Pending::Recheck(_)
                | Pending::Switch(_)
                | Pending::Rule(_)
                | Pending::SendRule(_)
                | Pending::Last(_) => (
                    "approval.recheck",
                    format!(r#"{{"request":{id},"page":{page}}}"#),
                ),
                Pending::Select(switch) => (
                    "eip1193.select_chain",
                    format!(
                        r#"{{"request":{id},"page":{page},"chain_id":{}}}"#,
                        switch.chain_id()
                    ),
                ),
                Pending::Prompt { ask, id: prompt } => (
                    "approval.request",
                    format!(
                        r#"{{"request":{id},"prompt":"{}","page":{page},"kind":"{}","view":{},"choices":{}}}"#,
                        prompt.hex(),
                        ask.kind(),
                        ask.view(),
                        ask.choices()
                    ),
                ),
                // A name check is the naming thread's, never queued here.
                Pending::Name(_) => continue,
            };
            let sent = self.requests.send(
                Owner::Eip1193,
                &self.allowance,
                &self.out,
                || requests::request_frame(method, params.as_bytes(), None),
                || Start::Anytime,
            );
            match sent {
                Dispatch::Sent(core) => {
                    let now = self.now_ms();
                    self.asked.insert(core, Asked::Request(id));
                    if let Some(open) = self.open.get_mut(&id) {
                        open.asked = Some(core);
                        if prompt {
                            open.held.budget.prompt_opened(now);
                            self.prompting += 1;
                        }
                    }
                }
                Dispatch::Full | Dispatch::NoRoom => {
                    kept.push_back(id);
                    kept.extend(self.queued.drain(..));
                    break;
                }
                Dispatch::TooLarge | Dispatch::Late => {
                    self.drop_unsent(id);
                    outs.push(error(
                        id,
                        ErrorBody::new(ErrorCode::TooLarge, "the prompt is over one frame"),
                    ));
                }
                // The core is exiting: nothing more goes.
                Dispatch::Closed | Dispatch::WriterGone => {
                    self.drop_unsent(id);
                }
            }
        }
        self.queued = kept;
        let (live, handles) = self.prompts.retained();
        let ended = self
            .asked
            .values()
            .filter(|asked| matches!(asked, Asked::Ended(_)))
            .count();
        crate::testhooks::eip1193_retained(live, handles, ended);
        outs.extend(self.turns());
        outs
    }

    /// Page request `id`, never sent, is dropped: its prompt id retired.
    fn drop_unsent(&mut self, id: u64) {
        if let Some(Open {
            step: Pending::Prompt { id: prompt, .. },
            ..
        }) = self.open.remove(&id)
        {
            self.prompts.forget(&prompt);
        }
    }

    /// Main answered the core's request `core`: `outcome` spans its result
    /// or its error in `message`. One for a request already ended
    /// (cancelled, or past its time) is dropped.
    pub fn answered(
        &mut self,
        core: u64,
        outcome: Result<Range<usize>, Range<usize>>,
        message: &[u8],
        vault: &mut Vault,
    ) -> Vec<Out> {
        let text = outcome
            .ok()
            .and_then(|span| message.get(span))
            .and_then(|bytes| std::str::from_utf8(bytes).ok());
        let id = match self.asked.remove(&core) {
            Some(Asked::Request(id)) => id,
            // Its page request ended: the answer spends its handle, and
            // decides nothing.
            Some(Asked::Ended(prompt)) => {
                match text {
                    Some(text) => {
                        let _ = self.prompts.accept(&prompt, text);
                    }
                    None => self.prompts.forget(&prompt),
                }
                return self.pump();
            }
            None => return Vec::new(),
        };
        let Some(Open { mut held, step, .. }) = self.open.remove(&id) else {
            return Vec::new();
        };
        let mut outs = match step {
            // No request to main is open for these.
            Pending::Quote(_) | Pending::Judge(_) | Pending::Safe(_) | Pending::Pay(_) => {
                vec![error(id, internal())]
            }
            Pending::Look(paying) => match text.ok_or(Crossed).and_then(Recheck::parse) {
                Ok(mut recheck) => {
                    // A desktop's request comes from no tab, so there is none
                    // for the Agent to have lost (design 0023).
                    recheck.agent |= held.key == remote::KEY;
                    self.looked(id, held, paying, &recheck, false, vault)
                }
                Err(Crossed) => vec![error(id, crossed())],
            },
            Pending::Recheck(connected) => match text.ok_or(Crossed).and_then(Recheck::parse) {
                Ok(recheck) => {
                    let rechecked = connected.answer(recheck.live);
                    // The account goes, and its last use is marked, only
                    // once the name still serves the key after main's
                    // recheck (APR-5f): a binding another request ended
                    // meanwhile refuses with nothing resolved, as
                    // `holdsKey` does, and otherwise the core resolves the
                    // name again, since the reference has no wait there,
                    // and then asks main once more ([`Last`]).
                    if rechecked.touch {
                        let then = Then::Touch(connected);
                        self.go(id, held, Pending::Name(then), vault)
                    } else {
                        vec![reply(id, &rechecked.answer)]
                    }
                }
                Err(Crossed) => vec![error(id, crossed())],
            },
            // A switch: the document gone answers 4100 with nothing
            // changed; otherwise the name again (APR-5f) and main's last
            // recheck, then the grant takes the chain and main selects it.
            Pending::Switch(switch) => match text.ok_or(Crossed).and_then(Recheck::parse) {
                Ok(recheck) => match switch.rechecked(recheck.live) {
                    Some(answer) => vec![reply(id, &answer)],
                    None => self.go(id, held, Pending::Name(Then::Chain(switch)), vault),
                },
                Err(Crossed) => vec![error(id, crossed())],
            },
            Pending::Select(switch) => match text.ok_or(Crossed).and_then(Switch::selected) {
                Ok(()) => vec![reply(id, &switch.answer())],
                Err(Crossed) => vec![error(id, crossed())],
            },
            // A rule's signature, just before its effect: custody, the rule
            // judged again with the core's own grant and main's custody,
            // the document, then the name again (APR-5f) and, after its
            // lookup, all of these once more on main's last recheck.
            Pending::Rule(ask) => match text.ok_or(Crossed).and_then(Recheck::parse) {
                Ok(recheck) => match rule_rechecked(&ask, &held, &recheck, vault) {
                    sign::Rechecked::Answer(answer) => vec![reply(id, &answer)],
                    sign::Rechecked::Sign(approved) => {
                        let then = Then::Ruled {
                            ask,
                            approved,
                            agent: recheck.agent,
                        };
                        self.go(id, held, Pending::Name(then), vault)
                    }
                    // Past its rate by now: the user is asked.
                    sign::Rechecked::Prompt => self.prompt(id, held, Asking::Sign(ask), vault),
                },
                Err(Crossed) => vec![error(id, crossed())],
            },
            // Main's last recheck, after the name lookup that followed its
            // first (APR-5f): the effect's decision read again and acted on
            // at once, with nothing awaited after it, as the reference
            // reads custody and `holdsKey` in one run after its last
            // `nameHolds`. The document holds its key while main finds it
            // live and no other request has ended its binding meanwhile.
            Pending::Last(last) => match text.ok_or(Crossed).and_then(Recheck::parse) {
                Ok(recheck) => {
                    let recheck = Recheck {
                        live: recheck.live && !self.ended.has(&held.document()),
                        agent: recheck.agent,
                    };
                    self.last(id, held, last, &recheck, vault)
                }
                Err(Crossed) => vec![error(id, crossed())],
            },
            // A rule's send, just before its effect: custody, the rule
            // judged again with the core's own grant, main's custody and
            // the prepared transaction's fee, and the document.
            // Answered by the rule, a name-keyed document's send resolves
            // the name again (APR-5f-2), and main's last recheck follows.
            Pending::SendRule(rule) => match text.ok_or(Crossed).and_then(Recheck::parse) {
                Ok(recheck) => match send_rechecked(rule.clone(), &recheck, vault) {
                    send::RuleRechecked::Answer(answer) => vec![reply(id, &answer)],
                    // Past its rate, or its fee needing the user, by now:
                    // the user is asked.
                    send::RuleRechecked::Ask(ask) => {
                        self.prompt(id, held, Asking::Send(*ask), vault)
                    }
                    send::RuleRechecked::Send(_) if held.binding.is_some() => {
                        let then = Then::SendRuled(Box::new(rule));
                        self.go(id, held, Pending::Name(then), vault)
                    }
                    send::RuleRechecked::Send(answer) => vec![reply(id, &answer)],
                },
                Err(Crossed) => vec![error(id, crossed())],
            },
            Pending::Prompt { ask, id: prompt } => {
                self.prompting = self.prompting.saturating_sub(1);
                held.budget.prompt_closed(self.now_ms());
                // Main's error is terminal too: the prompt is retired.
                let mut decided = match text {
                    Some(text) => self.prompts.accept(&prompt, text),
                    None => {
                        self.prompts.forget(&prompt);
                        Err(Crossed)
                    }
                };
                // An approve's world as the core holds it (G20b): its own
                // wallet list, read now, in place of main's.
                if let Ok(Decision::Approve { world, .. }) = &mut decided {
                    own_wallets(world, vault);
                }
                match ask {
                    // A connect approved: the name again, then the grant.
                    Asking::Connect(ask) => match decided.and_then(|decision| ask.decide(decision))
                    {
                        Ok(Decided::Answer(answer)) => vec![reply(id, &answer)],
                        Ok(Decided::Grant(grant)) => {
                            self.go(id, held, Pending::Name(Then::Grant(grant)), vault)
                        }
                        Err(Crossed) => vec![error(id, crossed())],
                    },
                    // A signature approved: the name again, then the grant
                    // and the account, the token and the signature.
                    Asking::Sign(ask) => {
                        match decided.and_then(|d| ask.approves(&d).map(|approves| (d, approves))) {
                            Ok((decision, true)) => {
                                let then = Then::Approved(ask, decision);
                                self.go(id, held, Pending::Name(then), vault)
                            }
                            Ok((decision, false)) => self.decided(id, held, &ask, decision, vault),
                            Err(Crossed) => vec![error(id, crossed())],
                        }
                    }
                    // A send (APR-5e-1): rejected or closed answers 4001;
                    // approved with no fee quoted, the quote again; approved
                    // with one, the fee check at approval on the chain's
                    // evidence, new evidence first when it is stale.
                    Asking::Send(ask) => match decided.and_then(|decision| ask.decide(decision)) {
                        Ok(send::Decided::Answer(answer)) => vec![reply(id, &answer)],
                        Ok(send::Decided::Requote(prepare)) => {
                            let step = Pending::Quote(Quoting::of(Sending::Prompt(prepare)));
                            self.open.insert(
                                id,
                                Open {
                                    held,
                                    step,
                                    asked: None,
                                },
                            );
                            self.reads_for(id, vault)
                        }
                        // A Safe's (APR-5e-2): the name again (APR-5f-2), as
                        // the reference's `safeSend` checks it first, then
                        // the grant and its token.
                        Ok(send::Decided::Safe(safe)) => {
                            let then = Then::Safe(Box::new(safe));
                            self.go(id, held, Pending::Name(then), vault)
                        }
                        Ok(send::Decided::Judge(judge)) => {
                            held.approved_at = Some(vault.approval_ms());
                            let chain_id = judge.chain_id();
                            let checks = judge.checks_fee();
                            let left = held.budget.left(self.now_ms());
                            self.open.insert(
                                id,
                                Open {
                                    held,
                                    step: Pending::Judge(judge),
                                    asked: None,
                                },
                            );
                            if !checks || vault.eip1193_fee_fresh(chain_id) {
                                self.judge_for(id, vault)
                            } else {
                                vec![self.evidence_read(id, chain_id, left, vault)]
                            }
                        }
                        Err(Crossed) => vec![error(id, crossed())],
                    },
                    // The unlock a rule's send asked for: then its quote.
                    Asking::SendUnlock(rule) => {
                        match decided.and_then(|decision| rule.unlocked(decision)) {
                            Ok(Some(answer)) => vec![reply(id, &answer)],
                            Ok(None) => self.rule_quote(id, held, rule, vault),
                            Err(Crossed) => vec![error(id, crossed())],
                        }
                    }
                    // The unlock a rule's signature asked for: the name
                    // again, then main's recheck.
                    Asking::Unlock(ask) => {
                        match decided.and_then(|decision| ask.unlocked(decision)) {
                            Ok(Some(answer)) => vec![reply(id, &answer)],
                            Ok(None) => self.go(id, held, Pending::Name(Then::Rule(ask)), vault),
                            Err(Crossed) => vec![error(id, crossed())],
                        }
                    }
                }
            }
            // Main never answers a name check; the core asked it nothing.
            Pending::Name(then) => {
                self.open.insert(
                    id,
                    Open {
                        held,
                        step: Pending::Name(then),
                        asked: None,
                    },
                );
                Vec::new()
            }
        };
        outs.extend(self.pump());
        outs
    }

    /// Whether request `id` is still open here.
    pub fn has(&self, id: u64) -> bool {
        self.open.contains_key(&id)
    }

    /// Main cancelled page request `id`.
    pub fn cancel(&mut self, id: u64) -> Vec<Out> {
        if !self.open.contains_key(&id) {
            return Vec::new();
        }
        let mut outs = self.end(id);
        outs.push(error(id, ErrorBody::new(ErrorCode::Cancelled, "Cancelled")));
        outs.extend(self.pump());
        outs
    }

    /// Ends page request `id` without main's answer: its request to main,
    /// if sent, is cancelled, and a prompt's leaves its tombstone. A name
    /// check's lookup is cancelled, and its verdict never comes.
    fn end(&mut self, id: u64) -> Vec<Out> {
        self.queued.retain(|queued| *queued != id);
        let Some(open) = self.open.get(&id) else {
            return Vec::new();
        };
        if matches!(open.step, Pending::Name(_)) {
            self.open.remove(&id);
            return vec![Out::NameCancel(id)];
        }
        let Some(core) = open.asked else {
            self.drop_unsent(id);
            return Vec::new();
        };
        let Some(open) = self.open.remove(&id) else {
            return Vec::new();
        };
        match open.step {
            Pending::Prompt { id: prompt, .. } => {
                self.asked.insert(core, Asked::Ended(prompt));
                self.prompting = self.prompting.saturating_sub(1);
            }
            Pending::Recheck(_)
            | Pending::Switch(_)
            | Pending::Select(_)
            | Pending::Rule(_)
            | Pending::SendRule(_)
            | Pending::Pay(_)
            | Pending::Look(_)
            | Pending::Quote(_)
            | Pending::Judge(_)
            | Pending::Safe(_)
            | Pending::Name(_)
            | Pending::Last(_) => {
                self.asked.remove(&core);
            }
        }
        let cancel = format!(r#"{{"type":"cancel","id":{core}}}"#);
        vec![Out::Send(Zeroizing::new(cancel.into_bytes()))]
    }

    /// Whether `open`'s clock runs. Its budget alone says so: the budget
    /// stops while the request's prompt is open.
    fn running(open: &Open) -> bool {
        !open.held.budget.stopped()
    }

    /// When the next request's time runs out.
    pub fn next_wakeup(&self, vault: &Vault) -> Option<Instant> {
        let now = self.now_ms();
        let running = self
            .open
            .values()
            .filter(|open| Self::running(open))
            .map(|open| Duration::from_millis(open.held.budget.left(now)));
        // The vault's clock counts sleep, and the loop's wait may not.
        let waited = vault.approval_ms();
        let waiting = self
            .waiting()
            .map(|(_, until)| Duration::from_millis(until.saturating_sub(waited)))
            .map(|left| left.min(SUSPEND_CHECK));
        running
            .chain(waiting)
            .min()
            .map(|left| Instant::now() + left)
    }

    /// Those that wait for their site's turn, and until when by the vault's
    /// clock.
    fn waiting(&self) -> impl Iterator<Item = (u64, u64)> {
        self.open.iter().filter_map(|(id, open)| match &open.step {
            Pending::Pay(paying) => paying.page.as_ref().map(|page| (*id, page.until)),
            _ => None,
        })
    }

    /// Ends each request whose time has run out.
    pub fn tick(&mut self, vault: &Vault) -> Vec<Out> {
        let now = self.now_ms();
        let waited = vault.approval_ms();
        let due = |(id, open): (&u64, &Open)| {
            (Self::running(open) && open.held.budget.left(now) == 0).then_some((*id, None))
        };
        let mut due: Vec<(u64, Option<Answer>)> = self.open.iter().filter_map(due).collect();
        due.extend(
            self.waiting()
                .filter(|(_, until)| *until <= waited)
                .map(|(id, _)| (id, Some(Answer::unsent(SITE_BUSY)))),
        );
        if due.is_empty() {
            return Vec::new();
        }
        let mut outs = Vec::new();
        for (id, answer) in due {
            outs.extend(self.end(id));
            outs.push(match answer {
                Some(answer) => reply(id, &answer),
                None => raw_reply(id, DEADLINE),
            });
        }
        outs.extend(self.pump());
        outs
    }
}

/// A connected key's answer once main has rechecked it: its account, with
/// its last use marked, or `4100` with nothing marked.
fn touch(id: u64, held: &Held, rechecked: connect::Rechecked, vault: &mut Vault) -> Vec<Out> {
    let mut outs = vec![reply(id, &rechecked.answer)];
    if rechecked.touch {
        outs.extend(vault.eip1193_touch(&held.key, None));
    }
    outs
}

/// A page's effect once the core no longer signs or pays as its account
/// (`signs` false: [`Vault::eip1193_signer`] for a rule's,
/// [`Vault::eip1193_approver`] for an approve's; G20b; design 0013, "The
/// expected signer"): the answer a grant whose account is gone gets, with
/// nothing signed or minted.
fn gone(id: u64, signs: bool) -> Option<Vec<Out>> {
    (!signs).then(|| vec![reply(id, &fc_eip1193::Answer::account_gone())])
}

/// A prompt for a signature or a send that would show no address for its
/// account, once `vault_meta` is moved (design 0013, "The expected
/// signer"): not asked, but answered as at the request's start
/// ([`Vault::eip1193_unshown`]). A rule's request that falls back to its
/// prompt after the unlock shows the account read again then
/// ([`shown_again`], [`rule_shown_again`]).
fn unshown(asking: &Asking, vault: &Vault) -> Option<fc_eip1193::Answer> {
    match asking {
        Asking::Sign(ask) => vault.eip1193_unshown(ask.index(), ask.shown(), true),
        Asking::Send(ask) => vault.eip1193_unshown(ask.index(), ask.shown(), true),
        Asking::Connect(_) | Asking::Unlock(_) | Asking::SendUnlock(_) => None,
    }
}

/// A rule's signature, the vault unlocked, read again from the core's own
/// list where the list showed no address when it was asked (a vault
/// account with none stored, the vault locked; design 0013, "The expected
/// signer"): the prompt the rule may fall back to shows the key's address,
/// and the effect expects it. Read again or shown before, the address must
/// be the one the vault confirms now ([`Vault::eip1193_confirmed`]): the
/// locked vault's answer while its key isn't derived, the account gone for
/// anything else. None to go on. Before the move main's word stands.
fn shown_again(ask: &mut sign::Ask, vault: &Vault) -> Option<fc_eip1193::Answer> {
    if ask.shown() == sign::Shown::None {
        let (wallets, _) = vault.own_wallets()?;
        if !ask.show(&wallets) {
            return Some(fc_eip1193::Answer::account_gone());
        }
    }
    vault.eip1193_confirmed(ask.index(), ask.shown())
}

/// [`shown_again`] for a rule's send, before its quote: its estimate's
/// `from` is the account's address then, which the vault confirms first,
/// so nothing is read from an address the core doesn't sign as.
fn rule_shown_again(rule: &mut send::Rule, vault: &Vault) -> Option<fc_eip1193::Answer> {
    if rule.prepare().shown() == sign::Shown::None {
        let (wallets, _) = vault.own_wallets()?;
        if !rule.show(&wallets) {
            return Some(fc_eip1193::Answer::account_gone());
        }
    }
    vault.eip1193_confirmed(rule.prepare().index(), rule.prepare().shown())
}

/// A rule's signature on main's recheck, in the reference's order:
/// custody, the rule judged again with the core's own grant and that
/// custody, the document.
fn rule_rechecked(
    ask: &sign::Ask,
    held: &Held,
    recheck: &Recheck,
    vault: &mut Vault,
) -> sign::Rechecked {
    let now = ask.query().map_or(sign::RuleNow::NotCovered, |query| {
        vault.eip1193_rule(&held.key, Some(recheck.agent), &query)
    });
    ask.rechecked(recheck, now)
}

/// A rule's send on main's recheck, in the reference's order: custody, the
/// rule judged again with the core's own grant, that custody and the
/// prepared transaction's fee, the document. Its `{ send }` carries no
/// token: the vault confirms the sender first, and once `vault_meta` is
/// moved the answer carries it as `expect`, which main passes on with its
/// signature under `{ standing }` (design 0013, "The expected signer").
fn send_rechecked(rule: send::Rule, recheck: &Recheck, vault: &Vault) -> send::RuleRechecked {
    let (account, shown) = (rule.account(), rule.prepare().shown());
    // The account it pays from, still the one the core's list showed
    // (G20b; design 0013, "The expected signer"), before anything else.
    if !vault.eip1193_signer(account, shown) {
        return send::RuleRechecked::Answer(fc_eip1193::Answer::account_gone());
    }
    let now = rule.query().map_or(send::RuleNow::NotCovered, |query| {
        vault.eip1193_send_rule(Some(recheck.agent), &query)
    });
    let verdict = rule
        .tx()
        .map(|tx| vault.eip1193_fee_check(&tx, None).0)
        .unwrap_or_default();
    let rechecked = rule.rechecked(recheck, now, &verdict, vault.eip1193_expect(shown));
    if matches!(rechecked, send::RuleRechecked::Send(_))
        && let Some(answer) = vault.eip1193_confirmed(Some(account), shown)
    {
        return send::RuleRechecked::Answer(answer);
    }
    rechecked
}

/// Once `vault_meta` is moved, `world`'s wallet list and active index are
/// the core's own, read now from the records' snapshot and the vault state
/// it belongs to, in place of main's, with no record at an index two
/// records name (G20b; [`Vault::own_wallets`]). Before the move main's
/// stand.
pub fn own_wallets(world: &mut fc_eip1193::World, vault: &Vault) {
    if let Some((wallets, active)) = vault.own_wallets() {
        world.replace_wallets(wallets, active);
    }
}

/// `not_moved` for a page request that would write the dApp store before
/// it moves.
pub fn not_moved(id: u64) -> Out {
    error(
        id,
        ErrorBody::new(
            ErrorCode::NotMoved,
            "main still writes this permission file (it isn't in grant_moved)",
        )
        .with_data(serde_json::json!({ "store": "dapp" })),
    )
}

/// A send's chain read's outcome, as `quote` takes it.
fn read(outcome: &Result<fc_json::JsValue, String>) -> Result<&fc_json::JsValue, &str> {
    outcome.as_ref().map_err(String::as_str)
}

/// An approved send's token minted for `context`'s document and that
/// answer's handle, from the minter's wiping buffer straight into the
/// reply's: `{ send }`, or a device's `{ device }` (APR-5e-2). Refused or
/// asked again, the answer alone.
fn minted(id: u64, context: &PageContext, judged: send::Judged, vault: &mut Vault) -> Vec<Out> {
    match judged {
        send::Judged::Answer(answer) => vec![reply(id, &answer)],
        send::Judged::Ask(_) => vec![error(id, internal())],

        send::Judged::Send(prepared)
            if !vault.eip1193_approver(prepared.account(), prepared.shown(), None) =>
        {
            vec![reply(id, &fc_eip1193::Answer::account_gone())]
        }
        send::Judged::Device(approved)
            if !vault.eip1193_approver(
                approved.account(),
                approved.shown(),
                Some(approved.device()),
            ) =>
        {
            vec![reply(id, &fc_eip1193::Answer::account_gone())]
        }
        send::Judged::Send(prepared) => match vault.eip1193_send_token(context, &prepared) {
            Ok(token) => match prepared.answer(&token) {
                Ok(answer) => vec![send_reply(id, &answer)],
                Err(answer) => vec![reply(id, &answer)],
            },
            Err(message) => vec![reply(id, &send::Prepared::refused(&message))],
        },
        send::Judged::Device(approved) => match vault.eip1193_device(context, &approved) {
            Ok(token) => match approved.answer(&token) {
                Ok(answer) => vec![device_reply(id, &answer)],
                Err(answer) => vec![reply(id, &answer)],
            },
            Err(message) => vec![reply(id, &send::Prepared::refused(&message))],
        },
    }
}

/// A send's chain read's outcome, from its whole response: the node's
/// result for a read (`nested`; `undefined` for none), the call's own for
/// the fee quote; or the failure's message, as main's chain driver throws
/// it: a thrown error's own, or one of 0001's codes' text (*inferred*).
pub(crate) fn read_outcome(payload: &[u8], nested: bool) -> Result<fc_json::JsValue, String> {
    let response: serde_json::Value =
        serde_json::from_slice(payload).map_err(|_| String::from("Internal error"))?;
    if let Some(error) = response.get("error") {
        let thrown = (error["code"] == "chain_error")
            .then(|| error.pointer("/data/message"))
            .flatten();
        let message = thrown.or_else(|| error.get("message"));
        return Err(message
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned());
    }
    let mut result = response.get("result").ok_or_else(String::new)?;
    if nested {
        match result.get("result") {
            Some(inner) => result = inner,
            None => return Ok(fc_json::JsValue::Undefined),
        }
    }
    fc_json::parse(&result.to_string()).map_err(|_| String::new())
}

fn reply(id: u64, answer: &Answer) -> Out {
    raw_reply(id, answer.as_str())
}

/// `eip1193.request`'s result: the answer's JSON as it stands.
fn raw_reply(id: u64, answer: &str) -> Out {
    let head = transport::response_head(id) + r#""result":"#;
    let mut payload = Zeroizing::new(Vec::with_capacity(head.len() + answer.len() + 1));
    payload.extend_from_slice(head.as_bytes());
    payload.extend_from_slice(answer.as_bytes());
    payload.push(b'}');
    Out::Send(payload)
}

/// A `{ device }` answer's reply: one wiping buffer sized for the whole
/// reply before anything is written, so that the token, written from the
/// minter's buffer, leaves no copy behind in a grown one (as
/// `approval.issue`'s reply).
fn device_reply(id: u64, answer: &sign::DeviceAnswer<'_>) -> Out {
    let head = transport::response_head(id) + r#""result":"#;
    let size = head.len() + answer.len() + 1;
    let mut payload = Zeroizing::new(Vec::with_capacity(size));
    payload.extend_from_slice(head.as_bytes());
    answer.write_into(&mut payload);
    payload.push(b'}');
    debug_assert_eq!(payload.capacity(), size, "no reallocation");
    Out::Send(payload)
}

/// A `{ send }` answer's reply, written as [`device_reply`] writes a
/// `{ device }` answer's: one wiping buffer sized for the whole reply
/// first, so the token leaves no copy behind in a grown one.
fn send_reply(id: u64, answer: &send::SendAnswer<'_>) -> Out {
    let head = transport::response_head(id) + r#""result":"#;
    let size = head.len() + answer.len() + 1;
    let mut payload = Zeroizing::new(Vec::with_capacity(size));
    payload.extend_from_slice(head.as_bytes());
    answer.write_into(&mut payload);
    payload.push(b'}');
    debug_assert_eq!(payload.capacity(), size, "no reallocation");
    Out::Send(payload)
}

fn error(id: u64, body: ErrorBody) -> Out {
    let mut payload = Zeroizing::new(Vec::with_capacity(256));
    if message::write_error(&mut *payload, id, &body).is_err() {
        payload.clear();
    }
    Out::Send(payload)
}

fn internal() -> ErrorBody {
    ErrorBody::new(ErrorCode::Internal, "Internal error")
}

/// An answer that isn't main's decision on the request's prompt, or a
/// recheck that isn't one: the request fails, nothing written.
fn crossed() -> ErrorBody {
    ErrorBody::new(
        ErrorCode::NotAuthorized,
        "main's answer isn't the decision on this request's prompt",
    )
    .with_data(serde_json::json!({ "reason": "mismatch" }))
}
