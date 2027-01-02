//! Design 0012's approvals in the daemon (APR-3a): approval tokens and Safe
//! approvals over the wire, and the authorization `sign.*` checks, which a
//! page's and the chrome's signatures need (APR-4a), and a Safe's under
//! every caller (APR-4b); a page's SOC needs its Swarm grant (APR-4c). The
//! decisions are
//! `fc-approval`'s; this module wires them to
//! the callers, the vault's clock, the wall clock, the OS's RNG and the fee
//! evidence the core served.
//!
//! - `approval.issue { kind, account, payload, handle?, fee_ack?, phone? }`
//!   mints a token: a page kind only under `page`, with its `PageContext`
//!   and 0011's handle; a wallet kind only under `shell`. `chrome` mints
//!   none (APS-3, APS-5). A send is judged by the fee check first
//!   (`wallet-send`, `dapp-send`, `intent-replace`, `executor-send`), but a
//!   phone account's (`phone: true` on a `wallet-send` or `dapp-send`),
//!   which picks its own fees. Once `vault_meta` is moved, `phone` must
//!   agree with the account's record in `vault-meta.json` (G20).
//! - `approval.discard { token }` burns one: a presented token is burnt
//!   whatever the outcome, a malformed request's included.
//! - `approval.spend { token, kind, account, payload, handle? }` spends one
//!   under the caller kind that minted it; a `safe-send`'s or
//!   `safe-message`'s gives a Safe approval, and a `dapp-send`'s with
//!   "Always allow" ticked, under `page`, a finalize receipt (#373): a
//!   device send, which the core doesn't sign. `{ standing, … }` (a Safe
//!   message a rule answers) reads the dApp grants, which APR-3b brings:
//!   until then no rule answers it.
//! - `approval.remember { receipt }` (#373), from the page the receipt was
//!   given to, once the device signed and main recorded the send: it takes
//!   the receipt and writes the rule its token's "Always allow" asked for,
//!   as `sign.transaction` writes a vault send's (`token-remember`).
//! - **SAFE-3's field** (design 0016, C1: main's `core.hello` declares
//!   `safe3`, its Safe on the core): `approval.issue` mints no
//!   `executor-send`, which the core mints itself at `safe.execute` and
//!   `safe.deploy`, and no `safe-send` of APR-4's form; `approval.spend`
//!   spends none of APR-4's form, and gives no Safe approval for a
//!   `safe-message` either (C2): its token is burnt and refused
//!   (`mismatch`), and the `{ standing }` form is `forbidden`, since
//!   `safe.message_start` spends both itself; and `sign.transaction` under `shell`
//!   signs a transaction to the pinned Safe proxy factory, a Safe's
//!   deployment, only with its `executor-send` token
//!   ([`Approvals::deployment_check`]). Without the field each is as
//!   before, so main's own Safe path keeps working.
//! - `approval.end { safe }` ends a Safe approval, and answers `{}` whatever
//!   it was. Every method here runs inline on the event loop, as `sign.*`
//!   does, so a signature that presented the approval has finished before
//!   the end is read.
//! - `sign.*`'s `authorization`: `{ token, handle? }`, `{ safe }`, or `{
//!   standing }`, checked after the request's public work and before the
//!   key is derived to sign (the expected signer's check before it may
//!   derive a vault key for its address alone, and drop it; design 0013). `sign.transaction`'s token names the kind it expects,
//!   `{ token, kind, handle? }` (`wallet-send`, `executor-send` or
//!   `dapp-send`), or an `intent-replace`'s intent, `{ token, intent: { id }
//!   }`: a token of another kind, or one naming neither, is a `mismatch`,
//!   and burnt. **One is required** (Q8, APR-4a): a page's signature
//!   needs a page-kind token for its `PageContext` and the request, a
//!   standing rule or a Safe approval; the chrome's needs a wallet-kind
//!   token, which it presents as any token. Anything else is refused with
//!   `not_authorized` before a key is derived to sign. Main's own
//!   signature, under `shell`, signs on main's word without one, and has
//!   one checked when it comes. **A Safe's signature** (APR-4b), typed data declaring a
//!   `SafeTx` or a `SafeMessage` or a transaction calling
//!   `execTransaction`, needs under any caller a token that binds it or a
//!   Safe approval of the caller's own kind: a page's under `page` with its
//!   origin, frame and navigation, a wallet's under `shell`. Main's word
//!   and a standing rule sign none (`approval.check` says so), and an
//!   `executor-send`'s signature ends the approval whose SafeTx it
//!   executes, as the approval's own executor signature does.
//! - A page's SOC (design 0012, "A page's SOC"): the core's Swarm machine
//!   makes it inside `swarm.request`, and the vault checks the page's Swarm
//!   grant again before it signs ([`Approvals::swarm_soc_covered`], design
//!   0015's D15). `swarm.sign_soc` and its `{ swarm, soc }` went at SWM-9
//!   (design 0002's amendment).
//!
//! - The grant stores (APR-3b; [`crate::grants`] holds the files):
//!   `approval.check { request, chain_id?, paused? }` asks a site's
//!   standing rule for advice (its `account_kind` the account's record's
//!   once `vault_meta` is moved, G20); `{ standing }` on `sign.*`, and on
//!   `approval.spend` for a Safe message, decides with it
//!   (`fc_approval::standing`). Today's rules answer until `dapp` is in
//!   `grant_moved`, Q9's limited ones from then. `approval.grants` reads a
//!   store; `approval.grant`, `approval.revoke`, `approval.touch` and
//!   `approval.forget_account` write one, and answer `not_moved` until its
//!   file has moved. Each change sends one `approval.changed { store, key
//!   }`.
//! - `approval.radicle_write { key }` (#372): a page's Radicle COB write,
//!   judged with the core's own Radicle grant for its key and counted in
//!   R-6 when the rule answers it (`Standing::authorize_radicle`). It
//!   answers `not_moved` until `radicle` is in `grant_moved`, as main's
//!   limiter counts until then. A revoked Radicle grant forgets the key's
//!   bucket, as `radicle_disconnect` does in the reference.
//!
//! Tokens, Safe approvals and receipts are kept in memory and never logged.

use std::collections::VecDeque;
use std::sync::OnceLock;

use fc_approval::fee::{EVIDENCE_MAX_AGE_MS, Evidence, Fees, Verdict, at_approval};
use fc_approval::phone::WaitingRule;
use fc_approval::receipt::{
    Document, ProposedRule, RECEIPT_TTL_MS, Receipt, ReceiptRefusal, Receipts,
};
use fc_approval::safe::{
    Approved, ExecutorCheck, Holder, OwnerCheck, SafeApprovals, SafeRefusal, SafeSigned,
};
use fc_approval::standing::{
    AccountKind, DappAsk, DappRequest, Decision, RadicleAsk, RadicleRequest, Rules, Send,
    Signed as RuleSigned, SocAsk, Standing, StorageSignIn, page_sign_in, page_soc,
};
use fc_approval::stores::{
    Applied, CapStore, DappStore, Effect, JsValue, RadicleFlag, RadicleStore, RuleSigner,
    StoreKind, SwarmFlag, SwarmStore, signer_field,
};
use fc_approval::{Handle, Kind, Limits, Minter, Page, Presented, Refusal, Request, Tokens};
use fc_evm::{Transaction, TypedDataView, U256};
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_protocol::message::{self, CallerKind, Context, PageContext};
use fc_swarm_provider::stores::manifests::{Capability, Projection};
use serde::Serialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::accounts::{Account, VaultKey};
use crate::grants::{
    Grants, Narrowing, Reach, SiteSigner, StoreFile, Unsettled, WriteFailure, Written,
};
use crate::rng::OsRng;
use fc_swarm_provider::machine::SignKey;
use fc_swarm_provider::ops::identities::{JOURNAL_WAITS, SITE_WAITS};

// x402's payments (X402-1): `x402.authorize` and `x402.settle`.
pub mod x402;

/// The methods this module serves.
pub const METHODS: [&str; 12] = [
    "approval.issue",
    "approval.discard",
    "approval.spend",
    "approval.end",
    "approval.check",
    "approval.grant",
    "approval.revoke",
    "approval.touch",
    "approval.radicle_write",
    "approval.grants",
    "approval.forget_account",
    "approval.remember",
];

/// How many chains' fee evidence is kept (the reference's `MAX_CHAINS`).
const MAX_FEE_CHAINS: usize = 32;

/// How many `chain.fee_reference` requests are remembered until their
/// reply: more than main has outstanding at once.
const MAX_FEE_ASKED: usize = 64;

/// The two clocks a check reads.
#[derive(Debug, Clone, Copy)]
pub struct Clocks {
    /// The vault's clock (`clock.rs`): token lives, the evidence's age.
    pub vault_ms: u64,
    /// Wall-clock milliseconds: the evidence's header.
    pub wall_ms: u64,
}

/// The approvals the core holds.
pub struct Approvals {
    tokens: Tokens,
    safes: SafeApprovals,
    /// A device send's finalize receipts (#373).
    receipts: Receipts,
    fees: FeeEvidence,
    /// The four permission files.
    grants: Grants,
    /// Q9's and R-6's buckets, in memory.
    standing: Standing,
    /// `approval.changed` events to send after the reply that made them.
    events: Vec<Zeroizing<Vec<u8>>>,
    /// The dApp revokes and deleted accounts since the loop last asked: a
    /// phone payment's waiting rule for one goes (design 0012, "A phone
    /// payment's rule").
    narrowed: Vec<Narrowed>,
    /// The user's changes of a site's Swarm grant since the loop last
    /// asked, for the swarm thread's manifest store (design 0015, D17).
    swarm_changes: Vec<SwarmChange>,
    /// A user's Swarm permission change was refused while a Swarm store
    /// couldn't be read: the swarm thread reads it again (design 0015).
    swarm_reread: bool,
    /// x402's cap generations and reservations (X402-1).
    x402: x402::X402State,
    /// The loop's snapshot of `vault-meta.json`'s records once `vault_meta`
    /// is moved (G20): the checks read an account's kind and address there.
    /// None before, when main owns the file and its word on them stands.
    records: Option<crate::accounts::Records>,
    /// SAFE-3's field (design 0016, C1): main's hello declared `safe3`.
    safe3: bool,
    /// Design 0025's switch (DSK-6b): a desktop core took main's `sends`,
    /// so `intent-discard` is a kind it knows. Elsewhere it is none, as
    /// before the kind came: an app's discard takes no token.
    discards: bool,
    /// On a phone: there is no wallet, so no site is connected to one.
    no_wallet: bool,
}

impl std::fmt::Debug for Approvals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Approvals")
            .field("tokens", &self.tokens)
            .field("safes", &self.safes)
            .field("receipts", &self.receipts)
            .finish_non_exhaustive()
    }
}

/// The newest `chain.fee_reference` reply the core served for each chain,
/// read as the fee check's evidence, with the vault-clock time it was asked
/// for (design 0012, "The fee check").
///
/// Which is newest is the order the requests were asked in, by a sequence
/// this core counts, never their vault-clock times: two asked in the same
/// millisecond are still ordered. The time is only the evidence's age.
#[derive(Default)]
struct FeeEvidence {
    /// The next ask's sequence.
    next: u64,
    /// Requests not yet answered, oldest first.
    asked: VecDeque<Asked>,
    /// Chain → the evidence and its ask's sequence, oldest first.
    chains: VecDeque<(u64, u64, Evidence)>,
}

/// A `chain.fee_reference` request not yet answered.
struct Asked {
    /// Main's request ID.
    id: u64,
    chain_id: u64,
    /// When it was asked, on the vault's clock.
    vault_ms: u64,
    /// Its place in the order of asks.
    sequence: u64,
}

impl FeeEvidence {
    fn asked(&mut self, id: u64, chain_id: u64, vault_ms: u64) {
        self.asked.retain(|asked| asked.id != id);
        while self.asked.len() >= MAX_FEE_ASKED {
            self.asked.pop_front();
        }
        let sequence = self.next;
        self.next = self.next.saturating_add(1);
        self.asked.push_back(Asked {
            id,
            chain_id,
            vault_ms,
            sequence,
        });
    }

    fn answered(&mut self, id: u64, result: &Value) {
        let Some(index) = self.asked.iter().position(|asked| asked.id == id) else {
            return;
        };
        let Some(asked) = self.asked.remove(index) else {
            return;
        };
        // A request asked before the evidence's, answered late, doesn't
        // replace it.
        if let Some(index) = self
            .chains
            .iter()
            .position(|(chain, _, _)| *chain == asked.chain_id)
        {
            if self.chains[index].1 > asked.sequence {
                return;
            }
            self.chains.remove(index);
        }
        while self.chains.len() >= MAX_FEE_CHAINS {
            self.chains.pop_front();
        }
        self.chains.push_back((
            asked.chain_id,
            asked.sequence,
            Evidence::read(result, asked.vault_ms),
        ));
    }

    fn get(&self, chain_id: u64) -> Option<&Evidence> {
        self.chains
            .iter()
            .find(|(chain, _, _)| *chain == chain_id)
            .map(|(_, _, evidence)| evidence)
    }
}

fn invalid(message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::InvalidArgument, message.into())
}

fn forbidden(message: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::Forbidden, message)
}

/// `not_authorized`, with `data.reason` (design 0012, API).
fn not_authorized(reason: &str, message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::NotAuthorized, message.into()).with_data(json!({ "reason": reason }))
}

/// A token that died before its spend, as the spend refuses it: `not_authorized`
/// with `data.reason: "expired"`.
pub(crate) fn token_expired() -> ErrorBody {
    refusal(Refusal::Expired)
}

fn refusal(refusal: Refusal) -> ErrorBody {
    let reason = match &refusal {
        Refusal::NoToken => "no_token",
        Refusal::UnknownToken => "unknown_token",
        Refusal::Expired => "expired",
        // A request that doesn't parse for the token's kind can't be the
        // one confirmed.
        Refusal::Mismatch | Refusal::Invalid(_) => "mismatch",
    };
    not_authorized(reason, refusal.to_string())
}

fn safe_refusal(refusal: SafeRefusal) -> ErrorBody {
    let reason = match refusal {
        SafeRefusal::Unknown => "unknown_token",
        SafeRefusal::Mismatch => "mismatch",
        SafeRefusal::FeeCheck => "fee_check",
    };
    not_authorized(reason, refusal.to_string())
}

/// A receipt that writes nothing (#373), in the approval errors' reasons.
fn receipt_refusal(refusal: ReceiptRefusal) -> ErrorBody {
    let reason = match refusal {
        ReceiptRefusal::Unknown => "unknown_token",
        ReceiptRefusal::Expired => "expired",
        ReceiptRefusal::Mismatch => "mismatch",
    };
    not_authorized(reason, refusal.to_string())
}

fn approval_error(error: fc_approval::Error) -> ErrorBody {
    match error {
        fc_approval::Error::Randomness => crate::vault::internal(),
        other => invalid(other.to_string()),
    }
}

/// The params object, with exactly the given members.
pub(crate) fn object<'a>(
    params: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>, ErrorBody> {
    let object = params
        .as_object()
        .ok_or_else(|| invalid("Invalid parameters"))?;
    if let Some(unknown) = object
        .keys()
        .find(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(invalid(format!(
            "unknown field {}",
            fc_evm::shortened(unknown)
        )));
    }
    if let Some(missing) = required.iter().find(|key| !object.contains_key(**key)) {
        return Err(invalid(format!("missing field {missing}")));
    }
    Ok(object)
}

fn string<'a>(object: &'a Map<String, Value>, field: &str) -> Result<&'a str, ErrorBody> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("{field}: expected a string")))
}

/// The `PageContext` a `page` caller must send (0011): every page request
/// here needs it, with an origin. An empty one is a document with no key
/// (design 0012, APR-5b), which `eip1193.request` alone takes: here it
/// would be one key that every keyless document shares, for its grants,
/// its standing rules and its tokens, so it is refused.
pub fn page_context(context: &Context) -> Result<Option<&PageContext>, ErrorBody> {
    match (context.caller, &context.page) {
        (CallerKind::Page, Some(page)) if page.origin.is_empty() => {
            Err(invalid("a page request needs its page's origin"))
        }
        (CallerKind::Page, Some(page)) => Ok(Some(page)),
        (CallerKind::Page, None) => Err(invalid("a page request needs its page context")),
        _ => Ok(None),
    }
}

/// A signature that comes without an `authorization` (design 0012, Q8;
/// APR-4a requires one): main's own, under `shell`, signs on main's word,
/// but for a Safe's (APR-4b, APR-4d) and a 32-byte message (APR-4d); a
/// page's needs a token or a rule the core checks, and the chrome's a
/// wallet-kind token, so both are refused before a key is derived to
/// sign (an `expect` is checked before, against a key derived for its
/// address alone).
pub fn without_authorization(context: &Context, signed: &Signed<'_>) -> Result<(), ErrorBody> {
    match context.caller {
        CallerKind::Shell if signed.is_safes() => Err(safe_needs_approval()),
        CallerKind::Shell if signed.is_hash_sized() => Err(hash_needs_page()),
        CallerKind::Shell => Ok(()),
        CallerKind::Page => Err(not_authorized(
            "no_token",
            "a page's signature needs its token or a standing rule",
        )),
        CallerKind::Chrome => Err(chrome_needs_token()),
    }
}

/// The selector of `createProxyWithNonce(address,bytes,uint256)`, the
/// Safe deployment `safe.deploy` prepares (design 0016, "Built and hashed
/// in the core").
fn create_proxy_with_nonce() -> [u8; 4] {
    let hash = fc_evm::keccak256(b"createProxyWithNonce(address,bytes,uint256)");
    [hash[0], hash[1], hash[2], hash[3]]
}

/// A Safe's deployment under SAFE-3's field (design 0016, C1): `shell`'s
/// transaction to the pinned proxy factory with no `executor-send` token.
fn deployment_needs_token(tx: &Transaction) -> ErrorBody {
    let selector = tx.data().get(..4);
    let what = if selector == Some(&create_proxy_with_nonce()[..]) {
        "a Safe's deployment (createProxyWithNonce to the pinned factory)"
    } else {
        "a transaction to the pinned Safe proxy factory"
    };
    not_authorized(
        "no_token",
        format!(
            "{what} signs only with the executor-send token safe.deploy minted for it (SAFE-3)"
        ),
    )
}

fn chrome_needs_token() -> ErrorBody {
    not_authorized(
        "no_token",
        "the chrome's signature needs a wallet-kind token",
    )
}

/// A Safe's signature without its authorization (APR-4b): under any
/// caller, it needs a token that binds it or a Safe approval of the
/// caller's own kind. The core can't tell a page's SafeTx from the
/// wallet's own, so main's word doesn't sign one.
fn safe_needs_approval() -> ErrorBody {
    not_authorized(
        "no_token",
        "a Safe's signature needs its Safe approval or a token that binds it",
    )
}

/// A 32-byte message under `shell` (APR-4d): the form of a Safe owner's
/// eth_sign approval of a SafeTx's or SafeMessage's hash. No authorization
/// admits one there, as the one token kind spent on a message under `shell`
/// binds a sign-in message (ERC-4361), which is longer, and no Safe
/// approval names a hash: it signs only for a page, under its
/// `sign-message` token.
fn hash_needs_page() -> ErrorBody {
    not_authorized(
        "no_token",
        "a 32-byte message signs only for a page, under its sign-message token",
    )
}

fn minter(caller: CallerKind) -> Minter {
    match caller {
        CallerKind::Page => Minter::Page,
        CallerKind::Chrome => Minter::Chrome,
        CallerKind::Shell => Minter::Shell,
    }
}

/// Who presents a Safe approval: a page with its document, main itself, or
/// `chrome`, which presents none (design 0012: a page's under `page`, a
/// wallet's under `shell`).
fn presenter(context: &Context) -> Result<Option<Holder>, ErrorBody> {
    Ok(match (context.caller, page_context(context)?) {
        (CallerKind::Page, Some(page)) => Some(Holder::Page {
            origin: page.origin.clone(),
            frame: page.frame,
            navigation: page.navigation,
        }),
        (CallerKind::Shell, _) => Some(Holder::Wallet),
        _ => None,
    })
}

/// The page a page caller's token binds: its `PageContext` and the
/// handle. A handle under another caller, or none under `page`, is `Err`.
fn token_page(context: &Context, handle: Option<&Value>) -> Result<Option<Page>, HandleError> {
    match (page_context(context).map_err(HandleError::Body)?, handle) {
        (Some(page), Some(Value::String(handle))) => Ok(Some(Page {
            origin: page.origin.clone(),
            frame: page.frame,
            navigation: page.navigation,
            handle: Handle::parse(handle).map_err(|_| HandleError::Handle)?,
        })),
        (Some(_), _) => Err(HandleError::Handle),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(HandleError::Handle),
    }
}

enum HandleError {
    Body(ErrorBody),
    /// A page caller without a valid handle, or another caller with one.
    Handle,
}

/// The longest typed-data view a token binds: what `sign.typed_data` would
/// reply with, and what `approval.issue`'s own reply carries in one frame
/// at the largest request ID, whichever is shorter. A view past it gets no
/// token (fc-approval refuses it as `view-size`), so no reply here is ever
/// too large to frame.
fn limits() -> Limits {
    Limits {
        max_view_len: crate::signing::max_view_len().min(max_issued_view_len()),
    }
}

/// The longest view `approval.issue`'s reply holds in one frame, at the
/// largest ID, with a typed-data token's hash and its full life.
fn max_issued_view_len() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let Ok(view) = serde_json::value::RawValue::from_string("0".to_owned()) else {
            return 0;
        };
        let token = "0".repeat(64);
        let reply = IssuedReply {
            expires_in_ms: fc_approval::TOKEN_TTL_MS,
            hash: Some(fc_evm::to_hex(&[0; 32])),
            view: Some(&view),
            fee_check: None,
            token: &token,
        };
        let mut out = Vec::new();
        if message::write_result(&mut out, message::MAX_ID, &reply).is_err() {
            return 0;
        }
        // Everything but the view has a fixed length.
        fc_protocol::frame::MAX_PAYLOAD.saturating_sub(out.len().saturating_sub(1))
    })
}

/// The verdict as the screen reads it.
fn verdict_json(verdict: &Verdict) -> Value {
    json!({
        "max_cost": verdict.max_cost,
        "comparable": verdict.comparable,
        "ratio": verdict.ratio,
        "above": verdict.above,
        "one_endpoint": verdict.one_endpoint,
        "basis": verdict.basis.map(|basis| basis.name()),
        "auto_approve": verdict.auto_approve,
    })
}

/// A send's transaction as the token binds it: its nonce, when absent, as
/// any (`fc-approval`'s bind reads it the same way).
fn send_tx(payload: &Value) -> Option<Transaction> {
    let tx = payload.get("tx")?.as_object()?;
    if tx.contains_key("nonce") {
        return Transaction::from_json(&Value::Object(tx.clone())).ok();
    }
    let mut with_nonce = tx.clone();
    with_nonce.insert("nonce".into(), Value::String("0".into()));
    Transaction::from_json(&Value::Object(with_nonce)).ok()
}

/// `approval.issue`'s result. The token goes last, into a buffer sized for
/// the whole reply, so that it is never left behind in a grown buffer's
/// old allocation.
#[derive(Serialize)]
struct IssuedReply<'a> {
    expires_in_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    view: Option<&'a serde_json::value::RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fee_check: Option<Value>,
    token: &'a str,
}

/// `approval.spend`'s result; a Safe approval's id, or a receipt, goes
/// last, as a token does.
#[derive(Serialize)]
struct SpentReply<'a> {
    bound: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    safe: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<&'a str>,
}

fn secret_reply<R: Serialize>(
    id: u64,
    result: &R,
    size: usize,
) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
    let mut payload = Zeroizing::new(Vec::with_capacity(size.saturating_add(1024)));
    message::write_result(&mut *payload, id, result).map_err(|_| crate::vault::internal())?;
    Ok(payload)
}

fn json_reply<R: Serialize>(id: u64, result: &R) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
    secret_reply(id, result, 0)
}

/// The token a request presents, kept to be burnt however the request
/// ends: a token is burnt at its first presentation, whatever the outcome
/// (design 0012, "Tokens"), a malformed request's included.
pub fn presented_token(params: &Value, nested: bool) -> Option<Zeroizing<String>> {
    let holder = if nested {
        params.get("authorization")?
    } else {
        params
    };
    holder
        .get("token")
        .and_then(Value::as_str)
        .map(|token| Zeroizing::new(token.to_owned()))
}

/// The receipt `approval.remember` presents, kept to be taken however the
/// request ends.
fn presented_receipt(params: &Value) -> Option<Zeroizing<String>> {
    params
        .get("receipt")
        .and_then(Value::as_str)
        .map(|receipt| Zeroizing::new(receipt.to_owned()))
}

/// What `sign.*` signs, for its authorization: its public work done.
pub enum Signed<'a> {
    Transaction {
        account: u32,
        /// `sign.transaction`'s `tx`, as sent.
        tx_json: &'a Value,
        tx: &'a Transaction,
    },
    Message {
        account: u32,
        /// `sign.message`'s `message`, as sent.
        message: &'a Value,
        /// Its bytes, as parsed: what is signed.
        bytes: &'a [u8],
    },
    TypedData {
        account: u32,
        /// `sign.typed_data`'s params.
        fields: &'a Map<String, Value>,
        /// Its EIP-712 hash, equal to `expected_hash`.
        hash: &'a [u8; 32],
        /// The core's view of it, which a standing rule reads for warnings.
        view: &'a TypedDataView,
    },
}

impl Signed<'_> {
    /// Whether it is a Safe's signature (design 0012, "A page's Safe and
    /// Swarm signatures"): typed data declaring a `SafeTx` or a
    /// `SafeMessage`, or a transaction calling `execTransaction` (APR-4b),
    /// `approveHash` or a module's `execTransactionFromModule` (APR-4d).
    /// Under any caller, one signs only with a token that binds it or a
    /// Safe approval of the caller's own kind: never on main's word, and
    /// never by a standing rule.
    pub fn is_safes(&self) -> bool {
        match self {
            Signed::Transaction { tx, .. } => fc_approval::safe::is_safe_call(tx.data()),
            Signed::Message { .. } => false,
            Signed::TypedData { fields, .. } => {
                fc_approval::safe::is_safe_typed_data(&fields["typed_data"])
            }
        }
    }

    /// Whether it is a message of exactly 32 bytes (APR-4d), which main's
    /// word doesn't sign under `shell`. Under `page`, its `sign-message`
    /// token signs it, and no standing rule answers it (#89).
    pub fn is_hash_sized(&self) -> bool {
        matches!(self, Signed::Message { bytes, .. } if fc_approval::safe::is_hash_sized(bytes))
    }
}

/// What a checked authorization does once its signature is made.
#[derive(Debug)]
pub enum After {
    Nothing,
    /// The first owner's signature fixes the Safe approval's SafeTx or
    /// SafeMessage.
    Owner(OwnerCheck),
    /// The executor's signature ends the Safe approval: its own, or the one
    /// whose SafeTx an `executor-send` executes.
    Executor(ExecutorCheck),
    /// A `dapp-send` with "Always allow" ticked: once signed, the rule for
    /// the call is written for the token's page, if the dApp file has
    /// moved and that page's grant exposes the account (`token-remember`).
    Remember(Remember),
}

/// What a flagged `dapp-send` asks to remember: at `sign.transaction`, or
/// from a device send's receipt at `approval.remember`.
#[derive(Debug)]
pub struct Remember {
    key: String,
    account: u32,
    rule: ProposedRule,
}

impl Remember {
    /// A phone payment's waiting rule, held in memory until its payment is
    /// verified.
    pub fn waiting(self) -> WaitingRule {
        WaitingRule {
            key: self.key,
            account: self.account,
            rule: self.rule,
        }
    }

    /// A waiting rule taken at its payment's verification, to write.
    pub fn verified(waiting: WaitingRule) -> Self {
        Remember {
            key: waiting.key,
            account: waiting.account,
            rule: waiting.rule,
        }
    }
}

/// A narrowing a phone payment's waiting rules follow: any dApp revoke for
/// the key, whatever its outcome, and a deleted account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Narrowed {
    Key(String),
    Account(u32),
}

/// A user's change of site `key`'s Swarm grant (design 0015, D17): the
/// projection a permission manifest may manage, which the swarm thread,
/// the manifest store's owner, detaches from the site's record. It is
/// `swarm-permissions.js`'s `notifyManifestMutation` for a change whose
/// `source` is the user's (a page's own, the chrome's narrowing): a
/// revoke (`connection`), a rule turned on or off (`autoApprove.<rule>`),
/// the messaging grant given or revoked (`messagingGrant`), each for a
/// site that had its entry (the messaging revoke: its grant) and once the
/// change stands. A connect reports nothing, and neither does main's own
/// write (`shell`: a manifest's projection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmChange {
    pub key: String,
    pub projection: Projection,
    /// The change's own sequence number, after every Swarm change and
    /// connect the loop made before it: its detach leaves alone a site the
    /// loop connected after it, and what a user's change after it gave, as
    /// the reference's, run inside the change, comes before them (D17,
    /// [`crate::grants::LoopConnects`]).
    pub since: u64,
    /// The change took access away (a revoke, a rule turned off, the
    /// messaging grant revoked): its detach makes it again on the grants,
    /// whatever a manifest decision that came before it and ran after it
    /// projected (D17).
    pub narrowed: bool,
}

/// A Swarm rule's projection (`autoApprove.<rule>`): every rule is one a
/// manifest can manage, the storage rule through #1416's `storage`
/// capability.
fn rule_projection(flag: SwarmFlag) -> Option<Projection> {
    Some(Projection::AutoApprove(match flag {
        SwarmFlag::Publish => Capability::Publish,
        SwarmFlag::Feeds => Capability::Feeds,
        SwarmFlag::Signing => Capability::Signing,
        SwarmFlag::Messaging => Capability::Messaging,
        SwarmFlag::Storage => Capability::Storage,
    }))
}

/// What turning a rule off takes away, for the ledger (D17).
fn rule_narrowing(flag: SwarmFlag) -> Narrowing {
    Narrowing::Of(match flag {
        SwarmFlag::Publish => &[Projection::AutoApprove(Capability::Publish)],
        SwarmFlag::Feeds => &[Projection::AutoApprove(Capability::Feeds)],
        SwarmFlag::Signing => &[Projection::AutoApprove(Capability::Signing)],
        SwarmFlag::Messaging => &[Projection::AutoApprove(Capability::Messaging)],
        SwarmFlag::Storage => &[Projection::AutoApprove(Capability::Storage)],
    })
}

impl Approvals {
    pub fn new() -> Self {
        Approvals {
            tokens: Tokens::new(limits()),
            safes: SafeApprovals::new(),
            receipts: Receipts::with_ttl(crate::testhooks::receipt_ttl_ms(RECEIPT_TTL_MS)),
            fees: FeeEvidence::default(),
            grants: Grants::new(),
            standing: Standing::new(),
            events: Vec::new(),
            narrowed: Vec::new(),
            swarm_changes: Vec::new(),
            swarm_reread: false,
            x402: x402::X402State::default(),
            records: None,
            safe3: false,
            discards: false,
            no_wallet: false,
        }
    }

    /// Whether this module serves `method`.
    pub fn handles(method: &str) -> bool {
        METHODS.contains(&method)
    }

    /// Main asked for `chain.fee_reference` (`params` as sent): its reply
    /// becomes the chain's evidence, asked for now on the vault's clock.
    pub fn fee_asked(&mut self, id: u64, params: Option<&str>, vault_ms: u64) {
        let chain_id = params
            .and_then(|params| serde_json::from_str::<Value>(params).ok())
            .and_then(|params| params.get("chain_id").and_then(Value::as_u64));
        if let Some(chain_id) = chain_id {
            self.fees.asked(id, chain_id, vault_ms);
        }
    }

    /// The core served `chain.fee_reference`'s reply to `id` (its whole
    /// response payload). An error reply carries no evidence.
    pub fn fee_answered(&mut self, id: u64, payload: &[u8]) {
        let Ok(response) = serde_json::from_slice::<Value>(payload) else {
            return;
        };
        if let Some(result) = response.get("result") {
            self.fees.answered(id, result);
        }
    }

    /// [`Self::request_with`] with no vault (tests): every key's owner
    /// reads as locked.
    #[cfg(test)]
    pub fn request(
        &mut self,
        id: u64,
        method: &str,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        self.request_with(id, method, params, context, clocks, &NoOwners)
    }

    /// Handles one of [`METHODS`], `params` parsed as `sign.*` parses
    /// them (`JSON.parse`'s numbers, #87), and returns its reply. `owners`
    /// is the vault, which names the owner of the key a feed or signing rule
    /// covers
    /// (design 0015, "The rule's signer").
    pub fn request_with(
        &mut self,
        id: u64,
        method: &str,
        params: &Value,
        context: &Context,
        clocks: Clocks,
        owners: &dyn SignerOwners,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        match method {
            "approval.issue" => self.issue(id, params, context, clocks),
            "approval.discard" => {
                // Burnt at its presentation, whatever the outcome: a
                // malformed request's, or one refused for its context.
                let presented = presented_token(params, false);
                let reply = page_context(context)
                    .and_then(|_| object(params, &["token"], &[]))
                    .and_then(|fields| string(fields, "token"))
                    .and_then(|_| json_reply(id, &json!({})));
                if let Some(token) = presented {
                    self.tokens.discard(&token);
                }
                reply
            }
            "approval.spend" => {
                let presented = presented_token(params, false);
                let reply = self.spend(id, params, context, clocks);
                if let Some(token) = presented {
                    self.tokens.discard(&token);
                }
                reply
            }
            "approval.end" => {
                page_context(context)?;
                let fields = object(params, &["safe"], &[])?;
                self.safes.end(string(fields, "safe")?);
                json_reply(id, &json!({}))
            }
            "approval.check" => self.check(id, params, context, clocks),
            "approval.grant" => self.grant(id, params, context, clocks, owners),
            "approval.revoke" => self.revoke(id, params, context),
            "approval.touch" => self.touch(id, params, context, clocks),
            "approval.radicle_write" => self.radicle_write(id, params, context, clocks),
            "approval.grants" => self.records(id, params, clocks, owners),
            "approval.forget_account" => self.forget_account(id, params),
            "approval.remember" => {
                // A moved dApp file the OS still fails to read can't take
                // the rule: a page's presentation is answered so before its
                // receipt is taken, which stays for the page to present
                // again once the file reads.
                self.reread::<DappStore>();
                if context.caller == CallerKind::Page
                    && self.grants.moved(StoreKind::Dapp)
                    && self.grants.unread(StoreKind::Dapp)
                {
                    return json_reply(
                        id,
                        &json!({ "rule": { "added": false, "reason": "not_saved" } }),
                    );
                }
                // Taken at its presentation, whatever the outcome: a
                // malformed request's too.
                let presented = presented_receipt(params);
                let reply = self.remember_receipt(id, params, context, clocks);
                if let Some(receipt) = presented {
                    self.receipts.discard(&receipt);
                }
                reply
            }
            _ => Err(invalid("unknown method")),
        }
    }

    fn issue(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(
            params,
            &["kind", "payload"],
            &["account", "handle", "fee_ack", "phone"],
        )?;
        let kind = self
            .kind_named(string(fields, "kind")?)
            .ok_or_else(|| invalid("unknown confirmation kind"))?;
        // Design 0012, "Tokens": page kinds only under `page`, wallet kinds
        // only under `shell`.
        if !minter(context.caller).mints(kind) {
            return Err(forbidden("this caller can't confirm this kind"));
        }
        // SAFE-3's field (design 0016, C1): the core mints the executor's
        // token itself, with the send `safe.execute` or `safe.deploy`
        // prepared, and APR-4's `safe-send` is gone: neither is issued.
        if self.safe3 {
            if kind == Kind::ExecutorSend {
                return Err(forbidden(
                    "under SAFE-3 the core mints executor-send itself, at safe.execute and safe.deploy",
                ));
            }
            if kind == Kind::SafeSend && !fc_approval::is_built_safe_send(&fields["payload"]) {
                return Err(forbidden(
                    "under SAFE-3 a safe-send binds the SafeTx safe.prepare built: { safe, chain_id, safe_tx, safe_tx_hash }",
                ));
            }
        }
        let page = match token_page(context, fields.get("handle")) {
            Ok(page) => page,
            Err(HandleError::Body(body)) => return Err(body),
            Err(HandleError::Handle) if context.caller == CallerKind::Page => {
                return Err(invalid("A page confirmation needs its handle"));
            }
            Err(HandleError::Handle) => return Err(invalid("handle: only a page's")),
        };
        let fee_ack = match fields.get("fee_ack") {
            None => false,
            Some(Value::Bool(ack)) => *ack,
            Some(_) => return Err(invalid("fee_ack: expected a boolean")),
        };
        // A phone account's send. The field is a send's only: present on
        // another kind, whatever its value, it is refused.
        let phone = match fields.get("phone") {
            None => false,
            Some(_) if !matches!(kind, Kind::WalletSend | Kind::DappSend) => {
                return Err(invalid("phone: only a wallet-send's or a dapp-send's"));
            }
            Some(Value::Bool(phone)) => *phone,
            Some(_) => return Err(invalid("phone: expected a boolean")),
        };
        // Whose kind it is (G20): main's word while main owns
        // `vault-meta.json`; once `vault_meta` is moved, the core's own
        // record, and a `phone` that disagrees with it either way is
        // refused before the fee check. An account that isn't an index is
        // the binding's refusal, below.
        if matches!(kind, Kind::WalletSend | Kind::DappSend)
            && let Ok(index) = account(fields.get("account"), "account")
            && let Some(recorded) = self.recorded(index)?
            && phone != matches!(recorded, Account::Phone(_))
        {
            return Err(invalid(if phone {
                "phone: the account isn't a phone's (vault-meta.json)"
            } else {
                "phone: the account is a phone's (vault-meta.json)"
            }));
        }
        let payload = &fields["payload"];
        // The fee check at minting (design 0012, "The fee check"), as
        // `wallet:confirm-signing` runs it: never for a phone account,
        // which picks its own fees. A request that doesn't parse is refused
        // by the binding below.
        let mut fee_check = None;
        if !phone
            && matches!(
                kind,
                Kind::WalletSend | Kind::DappSend | Kind::IntentReplace | Kind::ExecutorSend
            )
            && let Some(tx) = send_tx(payload)
        {
            let evidence = tx
                .chain_id()
                .to_u64()
                .and_then(|chain_id| self.fees.get(chain_id));
            let (verdict, ask_again) = at_approval(
                &Fees::of(&tx),
                evidence,
                clocks.wall_ms,
                clocks.vault_ms,
                fee_ack,
            );
            if ask_again {
                return Err(ErrorBody::new(
                    ErrorCode::NotAuthorized,
                    "The fee is above the check's threshold: confirm it again",
                )
                .with_data(json!({ "reason": "fee_check", "fee_check": verdict_json(&verdict) })));
            }
            fee_check = Some(verdict_json(&verdict));
        }
        let request = Request {
            kind,
            account: fields.get("account"),
            payload,
            page: page.as_ref(),
        };
        let issued = self
            .tokens
            .issue_as(
                minter(context.caller),
                &request,
                clocks.vault_ms,
                &mut OsRng,
            )
            .map_err(approval_error)?;
        let token = issued.token.to_text();
        let view = match &issued.typed_data {
            Some(typed) => Some(
                serde_json::value::RawValue::from_string(typed.view.clone())
                    .map_err(|_| crate::vault::internal())?,
            ),
            None => None,
        };
        let size = view.as_ref().map_or(0, |view| view.get().len());
        let reply = secret_reply(
            id,
            &IssuedReply {
                expires_in_ms: issued.expires_at_ms.saturating_sub(clocks.vault_ms),
                hash: issued
                    .typed_data
                    .as_ref()
                    .map(|typed| fc_evm::to_hex(&typed.hash)),
                view: view.as_deref(),
                fee_check,
                token: &token,
            },
            size,
        );
        // Never a reply too large to frame (the limit above keeps every
        // view under it): its token isn't left outstanding.
        match reply {
            Ok(payload) if payload.len() <= fc_protocol::frame::MAX_PAYLOAD => Ok(payload),
            _ => {
                self.tokens.discard(&token);
                Err(crate::vault::internal())
            }
        }
    }

    fn spend(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        if params.get("standing").is_some() {
            // No Safe approval under SAFE-3's field (design 0016, C2):
            // `safe.message_start` checks the site's rule itself.
            if self.safe3 {
                return Err(forbidden(
                    "under SAFE-3 a Safe message's standing rule is safe.message_start's",
                ));
            }
            return self.spend_standing(id, params, context, clocks);
        }
        let fields = object(
            params,
            &["token", "kind", "payload"],
            &["account", "handle"],
        )?;
        let token = string(fields, "token")?;
        let kind = self
            .kind_named(string(fields, "kind")?)
            .ok_or_else(|| invalid("unknown confirmation kind"))?;
        // An x402 payment is spent by the payment's own signature
        // (X402-1), never here.
        if kind == Kind::X402Payment {
            return Err(refusal(Refusal::Mismatch));
        }
        // An `intent-discard` is spent only by desktop's `send.discard`
        // (design 0025, Q32): presented here, it is burnt.
        if kind == Kind::IntentDiscard {
            self.tokens.discard(token);
            return Err(refusal(Refusal::Mismatch));
        }
        // Design 0016's `safe-send`, the SafeTx the core built, is spent
        // only by `safe.propose` (D6): presented here, it is burnt.
        if kind == Kind::SafeSend && fc_approval::is_built_safe_send(&fields["payload"]) {
            self.tokens.discard(token);
            return Err(refusal(Refusal::Mismatch));
        }
        // APR-4's `safe-send` gives no Safe approval under SAFE-3's field
        // (design 0016, C1): the core signs the owners' signatures over the
        // SafeTx it built, and main builds none.
        if self.safe3 && kind == Kind::SafeSend {
            self.tokens.discard(token);
            return Err(refusal(Refusal::Mismatch));
        }
        // Nor does a `safe-message`'s (C2): `safe.message_start` spends it,
        // so a phone signs a Safe's SafeTx or SafeMessage only through the
        // Safe's own steps, and no `{ safe }` reaches `phone.job` or
        // `sign.typed_data`.
        if self.safe3 && kind == Kind::SafeMessage {
            self.tokens.discard(token);
            return Err(refusal(Refusal::Mismatch));
        }
        let page = match token_page(context, fields.get("handle")) {
            Ok(page) => page,
            Err(HandleError::Body(body)) => return Err(body),
            Err(HandleError::Handle) => return Err(refusal(Refusal::Mismatch)),
        };
        let payload = &fields["payload"];
        let request = Request {
            kind,
            account: fields.get("account"),
            payload,
            page: page.as_ref(),
        };
        let spent = self
            .tokens
            .spend_as(minter(context.caller), token, &request, clocks.vault_ms)
            .map_err(refusal)?;
        // A flagged `dapp-send` spent here is a device's (a Ledger, a
        // phone), which the core doesn't sign: its rule waits for the
        // receipt main presents once the device signed and the send is
        // recorded (#373). The rule is the one `sign.transaction` would
        // write for the token's transaction.
        if let Some(page) = &page
            && spent.kind == Kind::DappSend
            && spent.remember
        {
            let receipt = Receipt {
                document: Document {
                    origin: page.origin.clone(),
                    frame: page.frame,
                    navigation: page.navigation,
                },
                account: account(fields.get("account"), "account")?,
                rule: send_tx(payload)
                    .map(|tx| ProposedRule::of(&tx))
                    .unwrap_or_default(),
            };
            let receipt = self
                .receipts
                .record(receipt, clocks.vault_ms, &mut OsRng)
                .map_err(approval_error)?
                .to_text();
            return secret_reply(
                id,
                &SpentReply {
                    bound: true,
                    safe: None,
                    receipt: Some(&receipt),
                },
                0,
            );
        }
        let approved = match kind {
            Kind::SafeSend => Some(Approved::send(payload).map_err(approval_error)?),
            Kind::SafeMessage => Some(Approved::message(payload).map_err(approval_error)?),
            _ => None,
        };
        let Some(approved) = approved else {
            return json_reply(
                id,
                &SpentReply {
                    bound: true,
                    safe: None,
                    receipt: None,
                },
            );
        };
        let holder = match page {
            Some(page) => Holder::Page {
                origin: page.origin,
                frame: page.frame,
                navigation: page.navigation,
            },
            None => Holder::Wallet,
        };
        let safe = self
            .safes
            .record(holder, approved, &mut OsRng)
            .map_err(approval_error)?
            .to_text();
        secret_reply(
            id,
            &SpentReply {
                bound: true,
                safe: Some(&safe),
                receipt: None,
            },
            0,
        )
    }

    /// `safe.propose`'s `authorization` (design 0016, D6): `{ token,
    /// handle? }`, a `safe-send` token minted for design 0016's form,
    /// `payload` (`{ safe, chain_id, safe_tx, safe_tx_hash }`, the SafeTx
    /// the core built), for the Safe at wallet index `account`, spent by
    /// the caller kind that minted it: a site's under `page` for its page
    /// and handle, the wallet's under `shell`. It gives no Safe approval:
    /// the core signs the owners' signatures itself. The token is burnt
    /// whatever the outcome.
    pub fn spend_safe_tx(
        &mut self,
        context: &Context,
        authorization: &Value,
        account: u64,
        payload: &Value,
        clocks: Clocks,
    ) -> Result<(), ErrorBody> {
        let fields = object(authorization, &["token"], &["handle"])?;
        let token = string(fields, "token")?;
        let page = match token_page(context, fields.get("handle")) {
            Ok(page) => page,
            Err(HandleError::Body(body)) => return Err(body),
            Err(HandleError::Handle) => return Err(refusal(Refusal::Mismatch)),
        };
        let account = json!(account);
        let request = Request {
            kind: Kind::SafeSend,
            account: Some(&account),
            payload,
            page: page.as_ref(),
        };
        self.tokens
            .spend_as(minter(context.caller), token, &request, clocks.vault_ms)
            .map(|_| ())
            .map_err(refusal)
    }

    /// Checks `sign.*`'s `authorization` for what it signs, before the key
    /// is derived to sign (design 0012, API): only the expected signer's
    /// check comes before it, which may derive a vault key for its address
    /// alone and drop it (design 0013, "The expected signer"). The token it presents is burnt
    /// whatever the outcome; [`Approvals::burn`] burns one a request
    /// presented and never got this far with.
    pub fn authorize(
        &mut self,
        context: &Context,
        authorization: &Value,
        signed: Signed<'_>,
        clocks: Clocks,
    ) -> Result<After, ErrorBody> {
        self.authorize_for(context, authorization, signed, clocks, AccountKind::Vault)
            .map(|(after, _)| after)
    }

    /// [`Approvals::authorize`], for an account of `account_kind`: a
    /// phone's job is checked as `sign.*` checks a vault account's
    /// signature, but a standing rule judges its send as a phone's, whose
    /// fee the phone picks (design 0012, "Phone jobs"). Returns what the
    /// authorization was, for a phone payment's record: the token's kind,
    /// `standing` or `safe`.
    pub fn authorize_for(
        &mut self,
        context: &Context,
        authorization: &Value,
        signed: Signed<'_>,
        clocks: Clocks,
        account_kind: AccountKind,
    ) -> Result<(After, &'static str), ErrorBody> {
        let form = authorization
            .as_object()
            .ok_or_else(|| invalid("authorization: expected an object"))?;
        if form.contains_key("token") {
            // Only `sign.transaction` names a kind: its token may be any of
            // four, while each other method spends one kind alone.
            let optional: &[&str] = match signed {
                Signed::Transaction { .. } => &["handle", "intent", "kind"],
                _ => &["handle", "intent"],
            };
            let fields = object(authorization, &["token"], optional)?;
            self.authorize_token(context, fields, signed, clocks)
        } else if form.contains_key("safe") {
            self.authorize_safe(context, authorization, signed, clocks)
                .map(|after| (after, "safe"))
        } else if form.contains_key("standing") {
            self.authorize_standing(context, authorization, signed, clocks, account_kind)
                .map(|after| (after, "standing"))
        } else {
            Err(invalid(
                "authorization: expected a token, a Safe approval or a standing rule",
            ))
        }
    }

    fn authorize_safe(
        &mut self,
        context: &Context,
        authorization: &Value,
        signed: Signed<'_>,
        clocks: Clocks,
    ) -> Result<After, ErrorBody> {
        let fields = object(authorization, &["safe"], &[])?;
        let id = string(fields, "safe")?;
        let presenter = presenter(context)?;
        match signed {
            Signed::TypedData { fields, hash, .. } => self
                .safes
                .check_owner(id, presenter.as_ref(), &fields["typed_data"], hash)
                .map(After::Owner)
                .map_err(safe_refusal),
            Signed::Transaction { tx, .. } => {
                let evidence = tx
                    .chain_id()
                    .to_u64()
                    .and_then(|chain_id| self.fees.get(chain_id));
                self.safes
                    .check_executor(
                        id,
                        presenter.as_ref(),
                        tx,
                        evidence,
                        clocks.wall_ms,
                        clocks.vault_ms,
                    )
                    .map(After::Executor)
                    .map_err(safe_refusal)
            }
            // A Safe's owners sign typed data, never a message.
            Signed::Message { .. } => Err(safe_refusal(SafeRefusal::Mismatch)),
        }
    }

    fn authorize_standing(
        &mut self,
        context: &Context,
        authorization: &Value,
        signed: Signed<'_>,
        clocks: Clocks,
        account_kind: AccountKind,
    ) -> Result<After, ErrorBody> {
        let fields = object(authorization, &["standing"], &[])?;
        let standing = object(&fields["standing"], &[], &["paused"])?;
        let paused = optional_bool(standing, "paused")?;
        // A Safe's signature needs its approval or a token (APR-4b): a
        // Safe message a rule answers gets its approval from
        // `approval.spend { standing }`, and signs with it.
        if signed.is_safes() {
            return Err(not_authorized(
                "no_rule",
                "no standing rule answers a Safe's signature",
            ));
        }
        let Some(page) = page_context(context)? else {
            return Err(not_authorized(
                "no_rule",
                "a standing rule answers only a page",
            ));
        };
        let (account, request) = match signed {
            Signed::Message { account, bytes, .. } => {
                (account, DappRequest::Signature(RuleSigned::Message(bytes)))
            }
            Signed::TypedData { account, view, .. } => {
                (account, DappRequest::Signature(RuleSigned::TypedData(view)))
            }
            Signed::Transaction { account, tx, .. } => {
                let evidence = tx
                    .chain_id()
                    .to_u64()
                    .and_then(|chain_id| self.fees.get(chain_id));
                // The core signs with the vault's own key; a phone's
                // job names its own kind.
                let send = Send::of(tx, account_kind, paused, evidence);
                (account, DappRequest::Transaction(send))
            }
        };
        let ask = DappAsk {
            key: &page.origin,
            agent: page.agent,
            account,
            request,
        };
        let rules = self.rules();
        let store = self.grants.view::<DappStore>(clocks.wall_ms / 1000);
        match self
            .standing
            .authorize_dapp_under(rules, &store, &ask, rule_clocks(clocks))
        {
            Decision::Covered => Ok(After::Nothing),
            Decision::NotCovered(reason) => Err(not_authorized(
                reason.name(),
                "no standing rule covers this request",
            )),
        }
    }

    /// A token's authorization, and the kind it was spent as.
    fn authorize_token(
        &mut self,
        context: &Context,
        fields: &Map<String, Value>,
        signed: Signed<'_>,
        clocks: Clocks,
    ) -> Result<(After, &'static str), ErrorBody> {
        let token = string(fields, "token")?;
        let handle = fields.get("handle");
        let intent = match fields.get("intent") {
            None => None,
            Some(intent) => Some(intent_id(intent)?),
        };
        let named = match fields.get("kind") {
            None => None,
            Some(kind) => Some(self.named_kind(kind)?),
        };
        let presented = match (named, intent) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "authorization: a token names its kind or its intent, not both",
                ));
            }
            (Some(kind), None) => Presented::Kind(kind),
            (None, Some(_)) => Presented::Intent,
            (None, None) => Presented::Unnamed,
        };
        // An intent names only an `intent-replace`, which `sign.transaction`
        // spends.
        if intent.is_some() && !matches!(signed, Signed::Transaction { .. }) {
            return Err(refusal(Refusal::Mismatch));
        }
        let page = match token_page(context, handle) {
            Ok(page) => page,
            Err(HandleError::Body(body)) => return Err(body),
            Err(HandleError::Handle) => return Err(refusal(Refusal::Mismatch)),
        };
        let page = page.as_ref();
        let under_page = page.is_some();
        let minter = minter(context.caller);
        match signed {
            Signed::Transaction {
                account,
                tx_json,
                tx,
            } => {
                let account_value = json!(account);
                let payload = json!({ "tx": tx_json });
                // An `intent-replace` binds the account that signs it again,
                // the intent's id, and the transaction at the intent's
                // nonce, with the payment it keeps and its new fees (design
                // 0012, Tokens, as amended by APR-3b). Its sender is main's
                // word at minting, read from the token; `sign.transaction`
                // has already compared the signing key's address with it
                // ([`Approvals::token_signer`]), before this spend.
                let replace = intent.map(|id| {
                    json!({
                        "intent_id": id,
                        "sender": self.tokens.intent_sender(token).unwrap_or(""),
                        "tx": tx_json,
                    })
                });
                // A page's send is a `dapp-send`; the wallet's own is a
                // `wallet-send` or an `executor-send`, each named as the
                // kind it was minted as, or an `intent-replace` with its
                // intent named. Any other is a `mismatch`, the token burnt.
                let spent = self
                    .tokens
                    .spend_with(minter, token, clocks.vault_ms, |kind| {
                        if !presented.spends_transaction(kind, under_page) {
                            return None;
                        }
                        Some(match (&replace, kind) {
                            (Some(replace), Kind::IntentReplace) => Request {
                                kind,
                                account: Some(&account_value),
                                payload: replace,
                                page,
                            },
                            _ => Request {
                                kind,
                                account: Some(&account_value),
                                payload: &payload,
                                page,
                            },
                        })
                    })
                    .map_err(refusal)?;
                let after = match page {
                    Some(page) if spent.kind == Kind::DappSend && spent.remember => {
                        After::Remember(Remember {
                            key: page.origin.clone(),
                            account,
                            rule: ProposedRule::of(tx),
                        })
                    }
                    // The executor's signature, when the fee check stopped
                    // its approval and the user confirmed the fee: it ends
                    // the approval whose SafeTx it executes, as the
                    // approval's own would (design 0012, "The executor").
                    _ if spent.kind == Kind::ExecutorSend => self
                        .safes
                        .executing(tx)
                        .map_or(After::Nothing, After::Executor),
                    _ => After::Nothing,
                };
                Ok((after, spent.kind.name()))
            }
            Signed::Message {
                account, message, ..
            } => {
                let account = json!(account);
                let payload = json!({ "message": message });
                self.tokens
                    .spend_with(minter, token, clocks.vault_ms, |kind| {
                        // A page's message, or main's sign-in to a site.
                        let spends = match kind {
                            Kind::SignMessage => under_page,
                            Kind::SignIn => !under_page,
                            _ => false,
                        };
                        spends.then_some(Request {
                            kind,
                            account: Some(&account),
                            payload: &payload,
                            page,
                        })
                    })
                    .map(|spent| (After::Nothing, spent.kind.name()))
                    .map_err(refusal)
            }
            Signed::TypedData {
                account,
                fields,
                hash,
                ..
            } => {
                let account = json!(account);
                let mut payload = Map::new();
                for name in ["typed_data", "primary_type", "chain_id"] {
                    if let Some(value) = fields.get(name) {
                        payload.insert(name.to_owned(), value.clone());
                    }
                }
                let payload = Value::Object(payload);
                let spent = self
                    .tokens
                    .spend_with(minter, token, clocks.vault_ms, |kind| {
                        (kind == Kind::SignTypedData && under_page).then_some(Request {
                            kind,
                            account: Some(&account),
                            payload: &payload,
                            page,
                        })
                    })
                    .map_err(refusal)?;
                // The confirmed hash is the one signed (`expected_hash`).
                match spent.typed_data {
                    Some(typed) if typed.hash == *hash => {
                        Ok((After::Nothing, Kind::SignTypedData.name()))
                    }
                    _ => Err(refusal(Refusal::Mismatch)),
                }
            }
        }
    }

    /// A checked authorization's signature was made. For a flagged
    /// `dapp-send`, what became of its rule, for the reply.
    pub fn signed(&mut self, after: After, clocks: Clocks) -> Option<Value> {
        match after {
            After::Nothing => None,
            After::Owner(check) => {
                self.safes.owner_signed(check);
                None
            }
            After::Executor(check) => {
                self.safes.executor_signed(check);
                None
            }
            After::Remember(remember) => Some(self.remember(remember, clocks)),
        }
    }

    /// A Ledger's signature came back, checked, after its authorization
    /// was (design 0016, "Approvals: enforced"): [`Approvals::signed`],
    /// but a Safe approval is checked again first, since the device took
    /// time the vault's one turn doesn't. An owner's signature is used only
    /// while its approval is open and its SafeTx fixed to none or this one
    /// (which it then fixes); the executor's only while its approval is
    /// open (which it then ends). Otherwise the signature isn't used:
    /// `not_authorized`, `unknown_token` (the approval ended since) or
    /// `mismatch` (another owner fixed another SafeTx since).
    pub fn device_signed(
        &mut self,
        after: After,
        clocks: Clocks,
    ) -> Result<Option<Value>, ErrorBody> {
        match after {
            After::Owner(check) => self
                .safes
                .owner_signed_later(check)
                .map(|()| None)
                .map_err(safe_refusal),
            After::Executor(check) => self
                .safes
                .executor_signed_later(check)
                .map(|()| None)
                .map_err(safe_refusal),
            after => Ok(self.signed(after, clocks)),
        }
    }

    /// Burns a presented token: for a request that ended before its
    /// authorization was checked. A spent token is already gone.
    pub fn burn(&mut self, token: &str) {
        self.tokens.discard(token);
    }

    /// Spends a token of a kind that binds no account (`intent-resend`,
    /// `intent-close`, `intent-discard`) on `payload`, as `approval.spend`
    /// would for a request of `caller`'s: desktop's `send.again`,
    /// `send.close` and `send.discard` (design 0025, Q33, Q32), whose
    /// payload the core builds from its own journal. Burnt whatever the
    /// answer.
    pub fn spend_intent(
        &mut self,
        caller: CallerKind,
        token: &str,
        kind: Kind,
        payload: &Value,
        clocks: Clocks,
    ) -> Result<(), ErrorBody> {
        let request = Request {
            kind,
            account: None,
            payload,
            page: None,
        };
        self.tokens
            .spend_as(minter(caller), token, &request, clocks.vault_ms)
            .map(drop)
            .map_err(refusal)
    }

    /// Design 0015's D15: a page's SOC that the swarm thread hands the
    /// vault, checked again (`page_soc`) over the Swarm grants as they
    /// stand, though the machine already checked: the site connected, with
    /// its feed grant. The caller names the page's key and the site's feed
    /// grant, which the core's own feed store holds from SWM-4. The reason
    /// it isn't covered, if it isn't.
    pub fn swarm_soc_covered(&self, ask: &SocAsk<'_>, clocks: Clocks) -> Result<(), &'static str> {
        let store = self.grants.view::<SwarmStore>(clocks.wall_ms / 1000);
        match page_soc(&store, ask) {
            Decision::Covered => Ok(()),
            Decision::NotCovered(reason) => Err(reason.name()),
        }
    }

    /// A page's storage sign-in, which the swarm thread hands the vault
    /// (design 0002's amendment "The Bee wallet's storage sign-in"): its
    /// floor over the Swarm grants as they stand ([`page_sign_in`]), or
    /// why it isn't covered.
    pub fn swarm_sign_in_covered(
        &self,
        ask: &StorageSignIn<'_>,
        clocks: Clocks,
    ) -> Result<(), &'static str> {
        let store = self.grants.view::<SwarmStore>(clocks.wall_ms / 1000);
        match page_sign_in(&store, ask) {
            Decision::Covered => Ok(()),
            Decision::NotCovered(reason) => Err(reason.name()),
        }
    }
}

/// An authorization's intent, `{ id }`: the id an `intent-replace` binds.
fn intent_id(intent: &Value) -> Result<&str, ErrorBody> {
    let fields = object(intent, &["id"], &[]).map_err(|_| invalid("intent: expected { id }"))?;
    string(fields, "id")
}

fn optional_bool(object: &Map<String, Value>, field: &str) -> Result<Option<bool>, ErrorBody> {
    match object.get(field) {
        None => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(invalid(format!("{field}: expected a boolean"))),
    }
}

/// A chain id as the rules take it: an integer from 1 to `MAX_CHAIN_ID`.
fn chain_id(value: &Value, field: &str) -> Result<u64, ErrorBody> {
    value
        .as_u64()
        .filter(|chain_id| (1..=fc_approval::MAX_CHAIN_ID).contains(chain_id))
        .ok_or_else(|| invalid(format!("{field}: expected a chain id")))
}

fn optional_chain_id(object: &Map<String, Value>, field: &str) -> Result<Option<u64>, ErrorBody> {
    object
        .get(field)
        .map(|value| chain_id(value, field))
        .transpose()
}

/// An account index, as a token's: an integer from 0 to 2^31 - 1.
fn account(value: Option<&Value>, field: &str) -> Result<u32, ErrorBody> {
    value
        .and_then(Value::as_u64)
        .filter(|index| *index <= u64::from(fc_approval::MAX_ACCOUNT))
        .and_then(|index| u32::try_from(index).ok())
        .ok_or_else(|| invalid(format!("{field}: expected an account index")))
}

/// A standing rule's answer, as `approval.check` and
/// `approval.radicle_write` give it: `{ covered, reason? }`.
fn covered(decision: Decision) -> Value {
    match decision.reason() {
        None => json!({ "covered": true }),
        Some(reason) => json!({ "covered": false, "reason": reason.name() }),
    }
}

fn rule_clocks(clocks: Clocks) -> fc_approval::standing::Clocks {
    fc_approval::standing::Clocks {
        wall_ms: clocks.wall_ms,
        vault_ms: clocks.vault_ms,
    }
}

fn store_kind(object: &Map<String, Value>) -> Result<StoreKind, ErrorBody> {
    StoreKind::from_name(string(object, "store")?)
        .ok_or_else(|| invalid("store: expected dapp, swarm, radicle or x402"))
}

/// A cap's key in its origin's object from `{ chain_id, asset }`, the asset
/// in any case (`x402-asset-case`): `approval.revoke`'s and `x402.update`'s.
fn cap_asset_key(value: &Value) -> Result<String, ErrorBody> {
    let cap = object(value, &["chain_id", "asset"], &[])?;
    let chain = cap["chain_id"]
        .as_u64()
        .ok_or_else(|| invalid("chain_id: expected a number"))?;
    Ok(fc_approval::x402::asset_key(
        chain as f64,
        string(cap, "asset")?,
    ))
}

/// `not_moved`, with `data.store` (design 0012, API).
fn not_moved(kind: StoreKind) -> ErrorBody {
    ErrorBody::new(
        ErrorCode::NotMoved,
        "main still writes this permission file (it isn't in grant_moved)",
    )
    .with_data(json!({ "store": kind.name() }))
}

fn write_error(kind: StoreKind, failure: WriteFailure) -> ErrorBody {
    match failure {
        WriteFailure::NotMoved => not_moved(kind),
        WriteFailure::Bounds(refused) => invalid(refused.to_string()),
        // A narrowing stays active in memory, and isn't saved.
        WriteFailure::Io { applied } => ErrorBody::new(
            ErrorCode::Storage,
            "The permission file could not be written",
        )
        .with_data(json!({ "store": kind.name(), "applied": applied })),
        WriteFailure::Unsettled(Unsettled::Journal) => {
            ErrorBody::new(ErrorCode::Busy, JOURNAL_WAITS)
                .with_data(json!({ "store": kind.name(), "reason": "manifest_journal" }))
        }
        WriteFailure::Unsettled(Unsettled::Waits) => ErrorBody::new(ErrorCode::Busy, SITE_WAITS)
            .with_data(json!({ "store": kind.name(), "reason": "feed_identity" })),
        // The file can't be read: nothing written over it (D17).
        WriteFailure::Unread => ErrorBody::new(
            ErrorCode::Storage,
            "The permission file can't be read yet; try again",
        )
        .with_data(json!({ "store": kind.name(), "reason": "unread" })),
    }
}

/// A JS value as JSON for a reply, in its own key order.
fn js_json(value: &JsValue) -> Result<Box<serde_json::value::RawValue>, ErrorBody> {
    serde_json::value::RawValue::from_string(value.stringify())
        .map_err(|_| crate::vault::internal())
}

/// The key a page's grant write changes: its own (`PageContext.origin`);
/// main names the site for a Swarm manifest's projection.
/// An ACT grant's publisher (#1187): a string `act_publisher` reads as a
/// point on secp256k1, else `invalid_params`, where main's own store
/// answered `false` (0012, "A page's ACT grants").
fn act_publisher_of<'a>(fields: &'a Map<String, Value>, name: &str) -> Result<&'a str, ErrorBody> {
    let text = string(fields, name)?;
    match fc_approval::stores::act_publisher(text) {
        Some(_) => Ok(text),
        None => Err(invalid(format!(
            "{name}: expected a secp256k1 public key, compressed or whole"
        ))),
    }
}

fn grant_key(context: &Context, change: &Map<String, Value>) -> Result<String, ErrorBody> {
    match (context.caller, page_context(context)?) {
        (CallerKind::Page, Some(page)) => {
            if change.contains_key("key") {
                return Err(invalid("change: a page changes its own grant"));
            }
            Ok(page.origin.clone())
        }
        _ => string(change, "key").map(str::to_owned),
    }
}

/// The vault's owner of a chunk key, for the signer a feed or signing rule
/// covers
/// (design 0015, "The rule's signer"): `None` while it is locked.
pub trait SignerOwners {
    fn owner(&self, key: SignKey) -> Result<Option<[u8; 20]>, ErrorBody>;
}

/// No vault to ask: every key's owner reads as locked.
#[cfg(test)]
pub struct NoOwners;

#[cfg(test)]
impl SignerOwners for NoOwners {
    fn owner(&self, _key: SignKey) -> Result<Option<[u8; 20]>, ErrorBody> {
        Ok(None)
    }
}

/// The signer a feed or signing rule the loop turns on covers (design
/// 0015, "The rule's signer"): none recorded where main writes the feed
/// store, as a reference writer's; else the owner of the site's active
/// identity's key, or none where it has no identity that can sign. Read
/// with the key it was read for, which the write checks again under the
/// store's lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleBind {
    NotMoved,
    To(SiteSigner, Option<[u8; 20]>),
}

/// What turning the feed or signing rule on answers while the vault is
/// locked and the site has a signer: the rule binds to its owner, which
/// only the unlocked vault names.
pub const RULE_SIGNER_LOCKED: &str =
    "Unlock the vault to turn this rule on: it covers the publisher identity's key";

/// The reads' field saying whether `flag`'s rule covers the site's signer
/// now (not stored).
fn matches_field(flag: SwarmFlag) -> &'static str {
    match flag {
        SwarmFlag::Signing => "signingSignerMatches",
        _ => "feedsSignerMatches",
    }
}

impl Approvals {
    /// The key's entry in the dApp store (`getPermission`), as its file
    /// holds it: the core's once moved, otherwise main's file as it stands
    /// (design 0012, APR-5b: `eth_accounts`).
    pub fn dapp_entry(&self, key: &str, wall_ms: u64) -> Option<fc_json::JsValue> {
        self.grants
            .view::<DappStore>(wall_ms / 1000)
            .entry(key)
            .cloned()
    }

    /// Whether the dApp store has moved: a page's connect writes it
    /// (design 0012, APR-5c).
    pub fn dapp_moved(&self) -> bool {
        self.grants.moved(StoreKind::Dapp)
    }

    /// On a phone: whether there is a wallet a site can be connected to.
    pub fn set_wallet(&mut self, is_there: bool) {
        self.no_wallet = !is_there;
    }

    /// Claims of a phone's old app are lost (design 0021, "`swarm`").
    pub fn lose_swarm_claims(&mut self) {
        self.grants.lose_swarm_claims();
    }

    /// [`Grants::remember_lost_claims`].
    pub fn remember_lost_claims(&mut self) {
        self.grants.remember_lost_claims();
    }

    /// [`Grants::claims_unread`].
    pub fn swarm_claims_unread(&self) -> bool {
        self.grants.claims_unread()
    }

    /// The Swarm grants' shared handle and, once `swarm` is in
    /// `grant_moved`, `swarm-permissions.json` (design 0015's D2), for the
    /// swarm thread, which writes a permission manifest's projections there
    /// ([`crate::grants::write_swarm`]).
    pub fn swarm_grants(
        &self,
    ) -> (
        std::sync::Arc<std::sync::Mutex<SwarmStore>>,
        Option<crate::grants::SwarmFile>,
    ) {
        (self.grants.swarm_handle(), self.grants.swarm_file())
    }

    /// The ledger and the owed revokes the swarm thread shares (D17).
    pub fn swarm_shared(&self) -> (crate::grants::SiteLedger, crate::grants::OwedRevokes) {
        self.grants.swarm_shared()
    }

    /// The swarm thread writes the feed store (D17).
    pub fn configure_feed_owner(&mut self) {
        self.grants.configure_feed_owner();
    }

    /// A page's approved connect (APR-5c): the key's grant, from the
    /// answer's choices. Whether it was written; on success one
    /// `approval.changed`.
    pub fn page_connect(&mut self, key: &str, account: u32, chain_id: u64, wall_ms: u64) -> bool {
        if self.no_wallet {
            return false;
        }
        self.write::<DappStore, _>(key, |store| store.connect(key, account, chain_id, wall_ms))
            .is_ok()
    }

    /// A connected key's connect, or a chain switch (APR-5c): its grant's
    /// last use, and a switch's chain (`updateLastUsed(key, chainId)`),
    /// when the key has a grant. Neutral, with no event. A failed write
    /// leaves it active in memory, and the request is answered all the
    /// same, as the reference's `savePermissions` logs and goes on.
    pub fn page_touch(&mut self, key: &str, chain_id: Option<u64>, wall_ms: u64) {
        let _ = self.write::<DappStore, _>(key, |store| store.touch(key, chain_id, wall_ms));
    }

    /// Whether the site's standing rule answers a page's signature now, as
    /// the core judges it with its own grant (design 0012, APR-5d-2):
    /// custody, the grant exposing `account`, the rule (Q9's limited one
    /// once the dApp store has moved), what it never answers, and the rate,
    /// counting nothing. `sign.*` under `{ standing }` decides again, and
    /// counts. A Safe's typed data is never a rule's (APR-4b), so the
    /// rule isn't chosen for it: the page is asked (APR-4d). Whether it is
    /// a Safe's comes with the query, from the request's own `types`, every
    /// type declared (`TypedView::safes`), as `sign.*` (`Signed::is_safes`)
    /// and `approval.check` judge it: a type the named primary type doesn't
    /// reach, which the view leaves out, counts too.
    pub fn page_rule(
        &self,
        key: &str,
        agent: Option<bool>,
        query: &fc_eip1193::sign::RuleQuery<'_>,
        clocks: Clocks,
    ) -> fc_eip1193::sign::RuleNow {
        use fc_eip1193::sign::{RuleNow, Signed as Page};
        let viewed;
        let signed = match query.signed {
            Page::Message(bytes) => RuleSigned::Message(bytes),
            Page::TypedData { safes: true, .. } => {
                return RuleNow::NotCovered;
            }
            Page::TypedData { hash, view, .. } => {
                let Some(hash) = fc_evm::parse_bytes(hash, "hash")
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                else {
                    return RuleNow::NotCovered;
                };
                viewed = TypedDataView {
                    hash,
                    view: view.to_owned(),
                };
                RuleSigned::TypedData(&viewed)
            }
        };
        let ask = DappAsk {
            key,
            agent,
            account: query.account,
            request: DappRequest::Signature(signed),
        };
        let store = self.grants.view::<DappStore>(clocks.wall_ms / 1000);
        match self
            .standing
            .check_dapp_under(self.rules(), &store, &ask, rule_clocks(clocks))
        {
            Decision::Covered => RuleNow::Covered,
            Decision::NotCovered(fc_approval::standing::Reason::RateLimited) => {
                RuleNow::RateLimited
            }
            Decision::NotCovered(_) => RuleNow::NotCovered,
        }
    }

    /// Whether the site's transaction rule answers a page's send now, as the
    /// core judges it with its own grant (design 0012, APR-5e-2), counting
    /// nothing: custody (`agent`), the grant exposing the account, a rule
    /// for `to`, the selector and the chain with room for `value` (Q9's
    /// limited rule once the dApp store has moved), D12's pause, and the
    /// rate. Before the quote (`query.tx` none) the fee is left to the
    /// check; once quoted, the prepared transaction's fee is judged on the
    /// chain's evidence too. Past its rate or its fee, `Asked`.
    /// `sign.transaction` under `{ standing }` decides again, and counts.
    /// A Safe's call is never a rule's (APR-4b, APR-4d), so the rule isn't
    /// chosen for it: the page is asked.
    pub fn page_send_rule(
        &self,
        agent: Option<bool>,
        query: &fc_eip1193::send::RuleQuery<'_>,
        clocks: Clocks,
    ) -> fc_eip1193::send::RuleNow {
        use fc_approval::standing::Reason;
        use fc_eip1193::send::RuleNow;
        let quoted = query.tx.is_some();
        // Before the quote, the page's fields in a transaction whose fee
        // nothing reads.
        let tx = match &query.tx {
            Some(tx) => serde_json::from_str::<Value>(tx).ok(),
            None => Some(json!({
                "type": 0, "chain_id": query.chain_id.to_string(), "gas_limit": "21000",
                "gas_price": "1", "to": query.to, "value": query.value, "data": query.data,
            })),
        };
        let Some(tx) = tx
            .and_then(|tx| send_tx(&json!({ "tx": tx })))
            .filter(|tx| !fc_approval::safe::is_safe_call(tx.data()))
        else {
            return RuleNow::NotCovered;
        };
        let evidence = self.fees.get(query.chain_id);
        let mut send = Send::of(&tx, AccountKind::Vault, query.paused, evidence);
        if !quoted {
            send.fees = Fees::default();
            send.evidence = None;
        }
        let ask = DappAsk {
            key: query.key,
            agent,
            account: query.account,
            request: DappRequest::Transaction(send),
        };
        let store = self.grants.view::<DappStore>(clocks.wall_ms / 1000);
        let (rules, clocks) = (self.rules(), rule_clocks(clocks));
        let decision = if quoted {
            self.standing.check_dapp_under(rules, &store, &ask, clocks)
        } else {
            self.standing.choose_send_under(rules, &store, &ask, clocks)
        };
        match decision {
            Decision::Covered => RuleNow::Covered,
            Decision::NotCovered(Reason::RateLimited | Reason::FeeCheck) => RuleNow::Asked,
            Decision::NotCovered(_) => RuleNow::NotCovered,
        }
    }

    /// "Always allow" ticked on a page's signature the core signed (design
    /// 0012, APR-5d-2): Q9's limited signing rule for `key`, today's flag
    /// cleared in the same write, while the key's grant still exposes
    /// `account`, as the reference writes it only then. A failed write is
    /// ignored: the signature stands. On success one `approval.changed`.
    pub fn page_allow_signing(
        &mut self,
        key: &str,
        account: u32,
        wall_ms: u64,
    ) -> Result<(), &'static str> {
        // Read again first: an unread file's stand-in exposes nothing, and
        // the write that follows would be refused.
        self.reread::<DappStore>();
        if self.grants.moved(StoreKind::Dapp) && self.grants.unread(StoreKind::Dapp) {
            return Err("not_saved");
        }
        if !self
            .grants
            .view::<DappStore>(wall_ms / 1000)
            .exposes(key, account)
        {
            return Err("not_exposed");
        }
        self.write::<DappStore, _>(key, |store| store.allow_signing(key, wall_ms))
            .map(drop)
            .map_err(|_| "not_saved")
    }

    /// The page-kind token for a signature the user approved on the core's
    /// own prompt (design 0012, APR-5d-1): minted here, as `approval.issue`
    /// would mint it under `page`, for `page`'s document and the `handle`
    /// main's answer named, binding `account` and `payload` in the core's
    /// form. Only the caller that holds the answer spends it, on that
    /// request's signature, at once: it never leaves the core. `signer`,
    /// the address the core's prompt showed for the account, is bound to
    /// the token: whatever spends it signs or pays as that address, or is
    /// refused `signer_changed` (design 0013, "The expected signer").
    #[allow(clippy::too_many_arguments)]
    pub fn page_token(
        &mut self,
        page: &PageContext,
        handle: &str,
        kind: Kind,
        account: u32,
        payload: &Value,
        signer: Option<[u8; 20]>,
        clocks: Clocks,
    ) -> Result<Zeroizing<String>, ErrorBody> {
        let page = Page {
            origin: page.origin.clone(),
            frame: page.frame,
            navigation: page.navigation,
            handle: Handle::parse(handle).map_err(approval_error)?,
        };
        let account = json!(account);
        let request = Request {
            kind,
            account: Some(&account),
            payload,
            page: Some(&page),
        };
        let issued = self
            .tokens
            .issue_as(Minter::Page, &request, clocks.vault_ms, &mut OsRng)
            .map_err(approval_error)?;
        if let Some(signer) = signer {
            self.tokens.bind_signer(&issued.token, signer);
        }
        Ok(issued.token.to_text())
    }

    /// An `executor-send` token the core mints itself for the executor's
    /// send it prepared (design 0016, "The executor"; SAFE-2's S4): `tx`
    /// in `sign.transaction`'s form without its nonce, for the account at
    /// wallet index `account`, a wallet kind minted as `shell`'s, so that
    /// main's `sign.transaction` spends it as `{ token, kind:
    /// "executor-send" }`, its nonce unbound and every other field
    /// compared. The core's own fee check came first. `signer`, the
    /// executor's address its fee and balance were quoted for, is bound to
    /// the token: `sign.transaction` signs it only with a key of that
    /// address, so no other key pays (design 0016, "The executor"). `key`,
    /// the Safe step's intent key (`safe-exec:<chain>:<safeTxHash>` or
    /// `safe-deploy:<chain>:<address>`) and who asked for it, is bound to it
    /// too: a desktop's `send.start` journals the payment it
    /// pays under that key, which no caller names (design 0025, "A Safe's
    /// executor").
    pub fn executor_token(
        &mut self,
        account: u64,
        tx: &Value,
        signer: [u8; 20],
        key: fc_approval::Keyed,
        clocks: Clocks,
    ) -> Result<Zeroizing<String>, ErrorBody> {
        let account = json!(account);
        let payload = json!({ "tx": tx });
        let request = Request {
            kind: Kind::ExecutorSend,
            account: Some(&account),
            payload: &payload,
            page: None,
        };
        let issued = self
            .tokens
            .issue_as(Minter::Shell, &request, clocks.vault_ms, &mut OsRng)
            .map_err(approval_error)?;
        self.tokens.bind_signer(&issued.token, signer);
        self.tokens.bind_key(&issued.token, key);
        Ok(issued.token.to_text())
    }

    /// The intent key an outstanding `executor-send` token binds
    /// ([`Approvals::executor_token`]), read without spending it: `None`
    /// for a token of another kind, one the core minted no key for, or one
    /// that isn't outstanding. The spend that follows compares everything
    /// else.
    pub fn executor_key(&self, token: &str) -> Option<fc_approval::Keyed> {
        match self.tokens.keyed(token)? {
            (Kind::ExecutorSend, Some(key)) => Some(key.clone()),
            _ => None,
        }
    }

    /// [`Approvals::executor_key`] for a request that takes nothing but an
    /// `executor-send` a Safe step minted (a deployment's speed-up, design
    /// 0025): one not outstanding is refused as a spend would refuse it
    /// (`no_token`, `unknown_token`), and one of another kind, or minted
    /// with no key, `mismatch`. Nothing is spent: the caller burns it.
    pub fn executor_key_of(&self, token: &str) -> Result<fc_approval::Keyed, ErrorBody> {
        if token.is_empty() {
            return Err(refusal(Refusal::NoToken));
        }
        match self.tokens.keyed(token) {
            None => Err(refusal(Refusal::UnknownToken)),
            Some((Kind::ExecutorSend, Some(key))) => Ok(key.clone()),
            Some(_) => Err(refusal(Refusal::Mismatch)),
        }
    }

    /// When the outstanding token `token` dies, on the vault's clock, if it
    /// is outstanding (design 0025, "Clocks"). Nothing is spent.
    pub(crate) fn token_expiry(&self, token: &str) -> Option<u64> {
        self.tokens.expires_at(token)
    }

    /// The signer a presented token expects, read without spending it
    /// (design 0013, "The expected signer"): the address a token the core
    /// minted binds (the account its prompt showed, an executor's quoted
    /// address), or an `intent-replace`'s sender, the account whose
    /// transaction it replaces. None without a token, or for one that binds
    /// neither.
    pub(crate) fn token_signer(&self, authorization: Option<&Value>) -> Option<[u8; 20]> {
        let token = authorization?.get("token")?.as_str()?;
        self.tokens.signer(token).or_else(|| {
            self.tokens
                .intent_sender(token)
                .and_then(fc_wallet_state::address_bytes)
        })
    }

    /// Whether the chain's fee evidence was asked for at most
    /// [`EVIDENCE_MAX_AGE_MS`] ago on the vault's clock: a page's send asks
    /// for new evidence otherwise, as the reference's `evidenceFor` does
    /// (design 0012, APR-5e-1).
    pub fn fee_fresh(&self, chain_id: u64, vault_ms: u64) -> bool {
        self.fees.get(chain_id).is_some_and(|evidence| {
            vault_ms.saturating_sub(evidence.requested_at_ms) <= EVIDENCE_MAX_AGE_MS
        })
    }

    /// The fee check on a page's prepared send (`tx`, `sign.transaction`'s
    /// form without its nonce), against the chain's evidence now (design
    /// 0012, APR-5e-1): before its prompt (`acknowledged` none, the
    /// reference's `checkFees`), or at its approval (`atApproval`, with
    /// whether the user confirmed the fee again). The verdict as the
    /// reference names it, `askAgain` added at approval, and whether to ask
    /// again. A transaction that doesn't parse is judged with no fees.
    pub fn page_fee_check(
        &self,
        tx: &str,
        acknowledged: Option<bool>,
        clocks: Clocks,
    ) -> (String, bool) {
        let tx = serde_json::from_str::<Value>(tx)
            .ok()
            .and_then(|tx| send_tx(&json!({ "tx": tx })));
        let fees = tx.as_ref().map(Fees::of).unwrap_or_default();
        let evidence = tx
            .as_ref()
            .and_then(|tx| tx.chain_id().to_u64())
            .and_then(|chain_id| self.fees.get(chain_id));
        let (verdict, ask_again) = at_approval(
            &fees,
            evidence,
            clocks.wall_ms,
            clocks.vault_ms,
            acknowledged == Some(true),
        );
        let mut view = serde_json::Map::new();
        view.insert("maxCost".into(), json!(verdict.max_cost));
        view.insert("comparable".into(), json!(verdict.comparable));
        view.insert("ratio".into(), json!(verdict.ratio));
        view.insert("above".into(), json!(verdict.above));
        view.insert("oneEndpoint".into(), json!(verdict.one_endpoint));
        view.insert(
            "basis".into(),
            json!(verdict.basis.map(|basis| basis.name())),
        );
        view.insert("autoApprove".into(), json!(verdict.auto_approve));
        if acknowledged.is_some() {
            view.insert("askAgain".into(), json!(ask_again));
        }
        let ask_again = acknowledged.is_some() && ask_again;
        (Value::Object(view).to_string(), ask_again)
    }

    /// The hello's `grant_root` and `grant_moved` (design 0012, "The
    /// files").
    pub fn configure_grants(
        &mut self,
        root: std::path::PathBuf,
        moved: Vec<StoreKind>,
        wall_ms: u64,
    ) {
        self.grants.configure(root, moved, wall_ms / 1000);
        if self.grants.moved(StoreKind::X402) {
            let caps = self.grants.view::<CapStore>(wall_ms / 1000).into_owned();
            self.x402.loaded(&caps);
        }
    }

    /// The loop's snapshot of the account records (G20): taken where the
    /// files and the vault state the checks run against change together
    /// ([`crate::accounts::Records`]); none until `vault_meta` is moved.
    pub fn set_records(&mut self, records: Option<crate::accounts::Records>) {
        self.records = records;
    }

    /// SAFE-3's field (design 0016, C1), as main's hello declared it.
    pub fn set_safe3(&mut self, safe3: bool) {
        self.safe3 = safe3;
    }

    /// Whether a desktop core took design 0025's switch (DSK-6b), whose
    /// `send.discard` spends an `intent-discard`.
    pub fn set_discards(&mut self, discards: bool) {
        self.discards = discards;
    }

    /// The token kind `name` names, as this core knows them: `intent-discard`
    /// only under design 0025's switch ([`Approvals::set_discards`]), so an
    /// app and a desktop without it answer it as any name they don't know.
    fn kind_named(&self, name: &str) -> Option<Kind> {
        Kind::from_name(name).filter(|kind| *kind != Kind::IntentDiscard || self.discards)
    }

    /// `sign.transaction`'s `authorization.kind`: one of the token kinds'
    /// names. Whether it names one `sign.transaction` spends, and the
    /// token's, is [`Presented::spends_transaction`]'s to say.
    fn named_kind(&self, kind: &Value) -> Result<Kind, ErrorBody> {
        kind.as_str()
            .and_then(|name| self.kind_named(name))
            .ok_or_else(|| invalid("authorization.kind: expected a token kind"))
    }

    /// Whether main's hello declared SAFE-3's field (design 0016, C1).
    pub fn safe3(&self) -> bool {
        self.safe3
    }

    /// SAFE-3's field (design 0016, C1): `sign.transaction` under `shell`
    /// signs a transaction to the pinned Safe proxy factory (a Safe's
    /// deployment, `createProxyWithNonce`, which `safe.deploy` prepares)
    /// only with `{ token, kind: "executor-send" }`, the token `safe.deploy`
    /// minted for it, which [`Approvals::authorize`] then spends with its
    /// binding. Main's word, another kind, an intent, a Safe approval or a
    /// standing rule is `not_authorized` (`no_token`) before a key is
    /// touched. Every call to the factory is covered, not only
    /// `createProxyWithNonce` (conservative: the core's token binds only
    /// that one, and Freedom sends the factory nothing else). Without the
    /// field, or under another caller, nothing changes here: main's word
    /// still signs one under `shell`, as SAFE-2's S4 has it, and a page's
    /// or the chrome's signature already needs its token.
    pub fn deployment_check(
        &self,
        context: &Context,
        authorization: Option<&Value>,
        signed: &Signed<'_>,
    ) -> Result<(), ErrorBody> {
        let Signed::Transaction { tx, .. } = signed else {
            return Ok(());
        };
        if !self.safe3
            || context.caller != CallerKind::Shell
            || tx.to() != Some(&fc_safe::constants::PROXY_FACTORY)
        {
            return Ok(());
        }
        let executor = authorization
            .and_then(Value::as_object)
            .is_some_and(|form| {
                form.contains_key("token")
                    && !form.contains_key("intent")
                    && form.get("kind").and_then(Value::as_str) == Some(Kind::ExecutorSend.name())
            });
        if executor {
            Ok(())
        } else {
            Err(deployment_needs_token(tx))
        }
    }

    /// Account `index` as the core's own records give it once `vault_meta`
    /// is moved; none before, when main's word on it stands (G20).
    pub(crate) fn recorded(&self, index: u32) -> Result<Option<Account>, ErrorBody> {
        self.records
            .as_ref()
            .map(|records| records.account(index))
            .transpose()
    }

    /// The key the vault signs for account `index` with (G20b): once
    /// `vault_meta` is moved, only for one the core's own records give it
    /// ([`crate::accounts::vault_key`]); before, the one at the index,
    /// whatever main asks, as main routes a device's account to its device.
    pub(crate) fn vault_key(&self, index: u32) -> Result<VaultKey, ErrorBody> {
        match &self.records {
            Some(records) => records.vault_key(index),
            None => Ok(VaultKey::Index(index)),
        }
    }

    /// The record a Ledger key signs with (design 0016, D9): only once
    /// `vault_meta` is moved, `not_moved` before; then account `index`'s
    /// Ledger record ([`crate::accounts::ledger_account`]).
    pub(crate) fn ledger_account(&self, index: u32) -> Result<fc_ledger::Account, ErrorBody> {
        match &self.records {
            Some(records) => records.ledger_account(index),
            None => Err(crate::accounts::not_moved()),
        }
    }

    /// The core's own records once `vault_meta` is moved; none before.
    pub(crate) fn account_records(&self) -> Option<&crate::accounts::Records> {
        self.records.as_ref()
    }

    /// The `approval.changed` events the last request made, to send after
    /// its reply.
    pub fn take_events(&mut self) -> Vec<Zeroizing<Vec<u8>>> {
        std::mem::take(&mut self.events)
    }

    /// The narrowings since the last call.
    pub fn take_narrowed(&mut self) -> Vec<Narrowed> {
        std::mem::take(&mut self.narrowed)
    }

    /// The user's Swarm grant changes since the last call (D17), in order.
    pub fn take_swarm_changes(&mut self) -> Vec<SwarmChange> {
        std::mem::take(&mut self.swarm_changes)
    }

    /// Whether a write left the Swarm file behind ([`Grants::take_swarm_behind`]).
    pub fn take_swarm_behind(&mut self) -> bool {
        self.grants.take_swarm_behind()
    }

    /// Whether a Swarm permission change was refused since the last call
    /// while a Swarm store couldn't be read ([`Self::swarm_stores_ready`]).
    pub fn take_swarm_reread(&mut self) -> bool {
        std::mem::take(&mut self.swarm_reread)
    }

    /// `Ok` while the Swarm stores a user's Swarm permission change needs
    /// read (design 0015): the feed store, whose change a detach makes,
    /// and the manifest store, whose record it lets go of. Otherwise the
    /// change is refused, `storage` with the store named, nothing written
    /// and no detach owed, and the swarm thread reads the store again, so
    /// a try once it reads goes through.
    fn swarm_stores_ready(&mut self) -> Result<(), ErrorBody> {
        let ready = self.grants.swarm_stores_ready();
        self.swarm_reread |= ready.is_err();
        ready
    }

    /// Which dApp rules answer: today's until the file moves.
    fn rules(&self) -> Rules {
        if self.grants.moved(StoreKind::Dapp) {
            Rules::Limited
        } else {
            Rules::Today
        }
    }

    fn changed(&mut self, kind: StoreKind, key: &str) {
        let mut payload = Zeroizing::new(Vec::new());
        if message::write_event(
            &mut *payload,
            "approval.changed",
            &json!({ "store": kind.name(), "key": key }),
        )
        .is_ok()
        {
            self.events.push(payload);
        }
    }

    /// Each moved store whose file the OS failed to read, read again
    /// without waiting ([`Self::reread`]): at each request, before anything
    /// reads a store, so the end of another program's hold alone brings a
    /// store's grants back to the checks that read them (a standing rule's,
    /// `approval.radicle_write`, a page's `eth_accounts`), with no write or
    /// listing first. While a file still can't be read, its store grants
    /// nothing: a check asks or refuses, as for no grant, which is the
    /// availability an unread file costs, never a grant read from it; and
    /// nothing writes it.
    pub fn recover_grants(&mut self) {
        self.reread::<DappStore>();
        self.reread::<SwarmStore>();
        self.reread::<RadicleStore>();
        self.reread::<CapStore>();
    }

    /// A moved store whose file the OS failed to read, read again before a
    /// write to it, without waiting ([`Grants::reread`]); x402's caps it
    /// gives are the loop's from then on, as at the hello.
    fn reread<S: StoreFile>(&mut self) {
        let wall_s = crate::grants::wall_s();
        if self.grants.reread::<S>(wall_s) && S::KIND == StoreKind::X402 {
            let caps = self.grants.view::<CapStore>(wall_s).into_owned();
            self.x402.loaded(&caps);
        }
    }

    /// Writes a moved store; one `approval.changed` for `key` when a
    /// widening or narrowing took effect, saved or not (a neutral change,
    /// a last use or a chain, sends none, whether its write failed or not).
    fn write<S: StoreFile, T>(
        &mut self,
        key: &str,
        change: impl FnOnce(&mut S) -> Applied<T>,
    ) -> Result<Written<T>, ErrorBody> {
        self.write_then(key, change, |_| {})
    }

    /// As [`Self::write`], and `then` runs once the change is active in
    /// memory: written, or a narrowing (or neutral change) whose write
    /// failed, which stands all the same.
    fn write_then<S: StoreFile, T>(
        &mut self,
        key: &str,
        change: impl FnOnce(&mut S) -> Applied<T>,
        then: impl FnOnce(&mut Self),
    ) -> Result<Written<T>, ErrorBody> {
        self.reread::<S>();
        let mut effect = Effect::Unchanged;
        let result = self.grants.write::<S, T>(|store| {
            let applied = change(store);
            effect = applied.effect;
            applied
        });
        self.after_write(S::KIND, key, effect, result, then)
    }

    /// A write's outcome, `effect` being what its change reported: one
    /// `approval.changed` for `key` when a widening or narrowing took
    /// effect, saved or not, and `then` once the change is active in
    /// memory.
    fn after_write<T>(
        &mut self,
        kind: StoreKind,
        key: &str,
        effect: Effect,
        result: Result<Written<T>, WriteFailure>,
        then: impl FnOnce(&mut Self),
    ) -> Result<Written<T>, ErrorBody> {
        let grants = |effect: Effect| matches!(effect, Effect::Widening | Effect::Narrowing);
        match result {
            Ok(written) => {
                if grants(written.effect) {
                    self.changed(kind, key);
                }
                then(self);
                Ok(written)
            }
            Err(failure) => {
                if matches!(failure, WriteFailure::Io { applied: true }) {
                    // The effect the change reported, as the write's own
                    // result isn't returned on a failure.
                    if grants(effect) {
                        self.changed(kind, key);
                    }
                    then(self);
                }
                Err(write_error(kind, failure))
            }
        }
    }

    /// A Swarm grant write whose change answers whether it found what it
    /// changes (the site's entry; the messaging revoke, its grant). With
    /// `report`, a user's change (D17): once it stands, written or a
    /// narrowing whose write failed, a change that found its entry is
    /// reported to the swarm thread as `projection`, as
    /// `swarm-permissions.js` notifies after the grant store's write
    /// resolved. A widening whose write failed reports nothing: the
    /// reference's write rejected. Whoever made it, a change that widens
    /// (`reach`) is refused while the site's manifest journal waits, and
    /// one that narrows is noted for that journal ([`Grants::write_swarm`]).
    fn write_swarm(
        &mut self,
        key: &str,
        report: Option<Projection>,
        reach: Reach,
        change: impl FnOnce(&mut SwarmStore) -> Applied<bool>,
    ) -> Result<Written<bool>, ErrorBody> {
        // A user's change the manifest store detaches (D17): while a Swarm
        // store its detach needs can't be read, it is refused (design
        // 0015), nothing written and no detach owed.
        if report.is_some() {
            self.swarm_stores_ready()?;
        }
        let found = std::cell::Cell::new(false);
        let mut effect = Effect::Unchanged;
        let result = self
            .grants
            .write_swarm(key, reach, report.is_some(), |store| {
                let applied = change(store);
                found.set(applied.value);
                effect = applied.effect;
                applied
            });
        let narrowed = effect == Effect::Narrowing;
        self.after_write(StoreKind::Swarm, key, effect, result, |this| {
            if let Some(projection) = report.filter(|_| found.get()) {
                this.swarm_changes.push(SwarmChange {
                    key: key.to_owned(),
                    projection,
                    since: this.grants.swarm_connected(),
                    narrowed,
                });
            }
        })
    }

    /// Site `key`'s connect in the Swarm store, written as [`Self::write`]
    /// writes, and numbered the loop's, so the detach of a user's change
    /// that came before it leaves it (D17, [`Grants::connect_swarm`]). A
    /// connect is a widening: one whose write failed isn't in memory, and
    /// tells nothing.
    fn connect_swarm(&mut self, key: &str, now: u64) -> Result<Written<JsValue>, ErrorBody> {
        let written = self
            .grants
            .connect_swarm(key, now)
            .map_err(|failure| write_error(StoreKind::Swarm, failure))?;
        if matches!(written.effect, Effect::Widening | Effect::Narrowing) {
            self.changed(StoreKind::Swarm, key);
        }
        Ok(written)
    }

    /// The signer `flag`'s rule (the feed rule, the signing rule) turned on
    /// for site `key` covers ([`RuleBind`]): none while the feed store
    /// can't be read or hasn't been published (a user's change is refused
    /// then before it gets here, `storage`, as every user's Swarm change
    /// is: [`Self::swarm_stores_ready`]); refused, nothing written, while
    /// the vault that names the owner of the site's key is locked
    /// (`vault_locked`).
    fn rule_bind(
        &mut self,
        key: &str,
        flag: SwarmFlag,
        owners: &dyn SignerOwners,
    ) -> Result<RuleBind, ErrorBody> {
        let (ledger, _) = self.grants.swarm_shared();
        let read = ledger.signer(key);
        match read {
            SiteSigner::NotMoved => Ok(RuleBind::NotMoved),
            SiteSigner::Unknown | SiteSigner::None => Ok(RuleBind::To(read, None)),
            SiteSigner::Key(signer) => match owners.owner(signer)? {
                Some(owner) => Ok(RuleBind::To(read, Some(owner))),
                None => Err(ErrorBody::new(ErrorCode::VaultLocked, RULE_SIGNER_LOCKED)
                    .with_data(json!({ "reason": "rule_signer_locked", "rule": flag.name() }))),
            },
        }
    }

    /// Whether site `key`'s `flag` rule covers the key its writes sign with
    /// now (design 0015, "The rule's signer"), left out only where telling
    /// needs what the core can't read now: `false` for a rule on with no
    /// signer recorded (absent or `null`), or for a site with no signer;
    /// for a rule on for an owner, whether the site's active key derives
    /// it, unless the feed store isn't the core's or can't be read, or the
    /// vault is locked; nothing for a rule that's off.
    fn rule_match(
        &self,
        store: &SwarmStore,
        key: &str,
        flag: SwarmFlag,
        owners: &dyn SignerOwners,
    ) -> Option<bool> {
        let owner = match store.rule_signer(key, flag)? {
            RuleSigner::Unbound => return Some(false),
            RuleSigner::Owner(owner) => owner,
        };
        let (ledger, _) = self.grants.swarm_shared();
        match ledger.signer(key) {
            SiteSigner::Key(signer) => owners.owner(signer).ok().flatten().map(|now| now == owner),
            SiteSigner::None => Some(false),
            SiteSigner::NotMoved | SiteSigner::Unknown => None,
        }
    }

    /// A Swarm entry as read, with `feedsSignerMatches` and
    /// `signingSignerMatches` where the core can tell whether each rule
    /// covers the site's signer now ([`Self::rule_match`]). Not part of the
    /// file.
    fn with_rule_matches(
        &self,
        store: &SwarmStore,
        key: &str,
        entry: &JsValue,
        owners: &dyn SignerOwners,
    ) -> JsValue {
        let mut entry = entry.clone();
        for flag in [SwarmFlag::Feeds, SwarmFlag::Signing] {
            if let Some(matches) = self.rule_match(store, key, flag, owners) {
                entry.set(matches_field(flag), JsValue::Bool(matches));
            }
        }
        entry
    }

    /// `approval.check { request, chain_id?, paused? }`: whether a site's
    /// standing rule would answer, counting nothing (advice: `sign.*`
    /// decides again).
    fn check(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["request"], &["chain_id", "paused"])?;
        let page = page_context(context)?
            .ok_or_else(|| forbidden("a standing rule answers only a page"))?;
        let chain = optional_chain_id(fields, "chain_id")?;
        let paused = optional_bool(fields, "paused")?;
        let request = object(
            &fields["request"],
            &["kind", "account", "account_kind"],
            &["message", "typed_data", "primary_type", "tx"],
        )?;
        let account = account(request.get("account"), "account")?;
        let kind = match string(request, "account_kind")? {
            "vault" => AccountKind::Vault,
            "ledger" => AccountKind::Ledger,
            "phone" => AccountKind::Phone,
            "safe" => AccountKind::Safe,
            _ => {
                return Err(invalid(
                    "account_kind: expected vault, ledger, phone or safe",
                ));
            }
        };
        // Main's word while main owns `vault-meta.json`; once `vault_meta`
        // is moved, the core's own record must give the same kind (G20).
        if let Some(recorded) = self.recorded(account)?
            && recorded.kind() != Some(kind)
        {
            return Err(invalid(
                "account_kind: not the account's kind (vault-meta.json)",
            ));
        }
        let bytes;
        let view;
        let tx;
        // A Safe's signature, which no rule answers (APR-4b, APR-4d).
        let mut safes = false;
        let rule_request = match string(request, "kind")? {
            "message" => {
                bytes = fc_evm::parse_bytes(string(request, "message")?, "message")
                    .map_err(|e| invalid(e.to_string()))?;
                DappRequest::Signature(RuleSigned::Message(&bytes))
            }
            "typed_data" => {
                let typed = object(
                    request
                        .get("typed_data")
                        .ok_or_else(|| invalid("missing field typed_data"))?,
                    &["domain", "types", "message"],
                    &[],
                )?;
                view = fc_evm::typed_data_view(
                    &typed["domain"],
                    &typed["types"],
                    &typed["message"],
                    &fc_evm::ViewRequest {
                        primary_type: request.get("primary_type"),
                        chain_id: chain.map(U256::from_u64),
                        max_len: crate::signing::max_view_len(),
                    },
                )
                .map_err(|e| invalid(e.to_string()))?;
                safes = fc_approval::safe::is_safe_typed_data(&request["typed_data"]);
                DappRequest::Signature(RuleSigned::TypedData(&view))
            }
            "transaction" => {
                let payload = json!({
                    "tx": request.get("tx").ok_or_else(|| invalid("missing field tx"))?,
                });
                tx = send_tx(&payload).ok_or_else(|| invalid("tx: not a transaction"))?;
                // The chain the page names is the transaction's.
                if chain.is_some_and(|chain| tx.chain_id().to_u64() != Some(chain)) {
                    return Err(invalid("chain_id: not the transaction's"));
                }
                let evidence = tx
                    .chain_id()
                    .to_u64()
                    .and_then(|chain_id| self.fees.get(chain_id));
                safes = fc_approval::safe::is_safe_call(tx.data());
                DappRequest::Transaction(Send::of(&tx, kind, paused, evidence))
            }
            _ => return Err(invalid("kind: expected message, typed_data or transaction")),
        };
        let ask = DappAsk {
            key: &page.origin,
            agent: page.agent,
            account,
            request: rule_request,
        };
        let store = self.grants.view::<DappStore>(clocks.wall_ms / 1000);
        let mut decision =
            self.standing
                .check_dapp_under(self.rules(), &store, &ask, rule_clocks(clocks));
        // A Safe's signature is never a rule's (APR-4b): `sign.*` refuses
        // `{ standing }` for it, so the page's prompt answers it. A Safe
        // account's own message is the exception: a rule answers it through
        // `approval.spend { standing }`, which gives its Safe approval.
        if safes && kind != AccountKind::Safe && decision.is_covered() {
            decision = Decision::NotCovered(fc_approval::standing::Reason::NoRule);
        }
        json_reply(id, &covered(decision))
    }

    /// `approval.radicle_write { key }` (#372): whether a page's Radicle COB
    /// write goes without a prompt, decided with the core's own Radicle
    /// grant for its key: connected, outside custody, with the signing grant
    /// and its rule, and within R-6. Only a write the rule answers is
    /// counted; over the limit, the write is asked, not refused. A decision,
    /// not advice: `freedom-radicled` makes the write, and main forwards it
    /// only when this answers `covered`.
    fn radicle_write(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["key"], &[])?;
        let page = page_context(context)?
            .ok_or_else(|| forbidden("a standing rule answers only a page"))?;
        if string(fields, "key")? != page.origin {
            return Err(forbidden("a page asks only for its own key"));
        }
        // R-6 moves with the file (APB-3): until then main's limiter counts.
        if !self.grants.moved(StoreKind::Radicle) {
            return Err(not_moved(StoreKind::Radicle));
        }
        let ask = RadicleAsk {
            key: &page.origin,
            agent: page.agent,
            request: RadicleRequest::CobWrite,
        };
        let store = self.grants.view::<RadicleStore>(clocks.wall_ms / 1000);
        let decision = self
            .standing
            .authorize_radicle(&store, &ask, clocks.vault_ms);
        json_reply(id, &covered(decision))
    }

    /// `approval.spend { standing: { paused? }, kind, account, payload }`: a
    /// Safe message a site's signing rule answers, for the Safe's grant; it
    /// gives a Safe approval held by the page. Typed data is judged on the
    /// payload's chain, the Safe's.
    fn spend_standing(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["standing", "kind", "payload", "account"], &[])?;
        let page = match (context.caller, page_context(context)?) {
            (CallerKind::Page, Some(page)) => page.clone(),
            _ => return Err(forbidden("a standing rule answers only a page")),
        };
        let standing = object(&fields["standing"], &[], &["paused"])?;
        optional_bool(standing, "paused")?;
        if Kind::from_name(string(fields, "kind")?) != Some(Kind::SafeMessage) {
            return Err(invalid(
                "a standing rule gives a Safe approval only for a Safe message",
            ));
        }
        let account = account(fields.get("account"), "account")?;
        let approved = self.standing_message(&page, account, &fields["payload"], clocks)?;
        let holder = Holder::Page {
            origin: page.origin,
            frame: page.frame,
            navigation: page.navigation,
        };
        let safe = self
            .safes
            .record(holder, approved, &mut OsRng)
            .map_err(approval_error)?
            .to_text();
        secret_reply(
            id,
            &SpentReply {
                bound: true,
                safe: Some(&safe),
                receipt: None,
            },
            0,
        )
    }

    /// The site's standing rule for a Safe message (design 0012, "The
    /// rules"), for the page `page` and the Safe at wallet index `account`:
    /// `payload` is the `safe-message` payload, `{ safe, chain_id, method,
    /// params }`. The rule is decided by the core's own grant and counted
    /// in Q9's rate; `not_authorized` with the rule's reason when none
    /// covers it. `approval.spend { standing }`'s and `safe.message_start`'s
    /// (design 0016, SAFE-2's S5).
    fn standing_message(
        &mut self,
        page: &PageContext,
        account: u32,
        payload: &Value,
        clocks: Clocks,
    ) -> Result<Approved, ErrorBody> {
        let signed = fc_approval::safe::standing_signed(payload, limits().max_view_len)
            .map_err(approval_error)?;
        let approved = Approved::message(payload).map_err(approval_error)?;
        let request = match &signed {
            SafeSigned::Message(bytes) => DappRequest::Signature(RuleSigned::Message(bytes)),
            SafeSigned::TypedData(view) => DappRequest::Signature(RuleSigned::TypedData(view)),
        };
        let ask = DappAsk {
            key: &page.origin,
            agent: page.agent,
            account,
            request,
        };
        let rules = self.rules();
        let store = self.grants.view::<DappStore>(clocks.wall_ms / 1000);
        if let Some(reason) = self
            .standing
            .authorize_dapp_under(rules, &store, &ask, rule_clocks(clocks))
            .reason()
        {
            return Err(not_authorized(
                reason.name(),
                "no standing rule covers this request",
            ));
        }
        Ok(approved)
    }

    /// `safe.message_start`'s `authorization` (design 0016, "Messages" and
    /// "Approvals: enforced"; SAFE-2's S5), for the Safe at wallet index
    /// `account` and the `safe-message` payload `payload` (`{ safe,
    /// chain_id, method, params }`, the Safe's address and chain from its
    /// record and the page's request): `{ token, handle }`, a
    /// `safe-message` token minted for that request, spent under `page`
    /// for the page and the handle it was minted for; or `{ standing: {
    /// paused? } }`, the site's rule, checked and counted as `approval.spend
    /// { standing }` checks it. Either is a page's alone. It gives no Safe
    /// approval: the core signs the owners' signatures itself. A token is
    /// burnt whatever the outcome.
    pub fn spend_safe_message(
        &mut self,
        context: &Context,
        authorization: &Value,
        account: u64,
        payload: &Value,
        clocks: Clocks,
    ) -> Result<(), ErrorBody> {
        let page = match (context.caller, page_context(context)?) {
            (CallerKind::Page, Some(page)) => page.clone(),
            _ => return Err(forbidden("a Safe message is a page's")),
        };
        let index = json!(account);
        if authorization.get("standing").is_some() {
            let fields = object(authorization, &["standing"], &[])?;
            let standing = object(&fields["standing"], &[], &["paused"])?;
            optional_bool(standing, "paused")?;
            let account = self::account(Some(&index), "safe")?;
            return self
                .standing_message(&page, account, payload, clocks)
                .map(|_| ());
        }
        let fields = object(authorization, &["token"], &["handle"])?;
        let token = string(fields, "token")?;
        let page = match token_page(context, fields.get("handle")) {
            Ok(page) => page,
            Err(HandleError::Body(body)) => return Err(body),
            Err(HandleError::Handle) => return Err(refusal(Refusal::Mismatch)),
        };
        let request = Request {
            kind: Kind::SafeMessage,
            account: Some(&index),
            payload,
            page: page.as_ref(),
        };
        self.tokens
            .spend_as(minter(context.caller), token, &request, clocks.vault_ms)
            .map(|_| ())
            .map_err(refusal)
    }

    /// `approval.grant { store, change }`: a decision main relays (design
    /// 0012, "The model"). A page writes its own grant in the Swarm and
    /// Radicle stores; main (`shell`) writes a Swarm manifest's projection,
    /// which is never an ACT grant nor the storage grant or its rule: those
    /// are a page's alone, from main's own prompts (0012, "A page's ACT
    /// grants", "A page's storage grant").
    /// Never a transaction rule, and never an x402 cap. From APR-7 a page
    /// writes nothing in the dApp store here: its connects, signing flags
    /// and rules come only from approve answers to the core's own prompts
    /// (`eip1193.request`), so each dApp change is refused under `page`,
    /// before the store's move is looked at. Only a test build's hook
    /// admits them again (`testhooks::mains_word`), for the tests of the
    /// store's writes.
    fn grant(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
        owners: &dyn SignerOwners,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["store", "change"], &[])?;
        let kind = store_kind(fields)?;
        let allowed = match (context.caller, kind) {
            (_, StoreKind::X402) => false,
            (CallerKind::Page, StoreKind::Dapp) if !crate::testhooks::mains_word() => {
                return Err(forbidden(
                    "a dApp grant comes only from the core's own prompt",
                ));
            }
            (CallerKind::Page, _) => true,
            (CallerKind::Shell, StoreKind::Swarm) => true,
            _ => false,
        };
        if !allowed {
            return Err(forbidden("this caller can't write this store's grants"));
        }
        let change = fields["change"]
            .as_object()
            .ok_or_else(|| invalid("change: expected an object"))?;
        let op = string(change, "op")?;
        // No manifest projects an ACT grant: only the user's "Always allow"
        // on main's ACT prompt, for the page's own key (freedom-browser
        // #1187).
        if kind == StoreKind::Swarm && op == "act" && context.caller != CallerKind::Page {
            return Err(forbidden(
                "an ACT grant comes only from its own prompt, for the page",
            ));
        }
        // The storage grant and its rule (freedom-browser #1416): only the
        // user's decision on main's storage prompts, for the page's own
        // key. A manifest's storage projection is the core's own write.
        if kind == StoreKind::Swarm
            && context.caller != CallerKind::Page
            && (op == "storage"
                || (op == "flag" && change.get("flag").and_then(Value::as_str) == Some("storage")))
        {
            return Err(forbidden(
                "the storage grant and its rule come only from their own prompts, for the page",
            ));
        }
        if kind == StoreKind::Dapp && op == "transaction" {
            return Err(forbidden(
                "a transaction rule comes only with a confirmed send",
            ));
        }
        if !self.grants.moved(kind) {
            return Err(not_moved(kind));
        }
        let key = grant_key(context, change)?;
        let keyed: &[&str] = if context.caller == CallerKind::Page {
            &[]
        } else {
            &["key"]
        };
        let with = |extra: &[&'static str]| -> Vec<&'static str> {
            let mut names = vec!["op"];
            names.extend_from_slice(extra);
            names
        };
        let now = clocks.wall_ms;
        // A page's change is the user's (`source: 'user'`); main's, under
        // `shell`, a manifest's projection.
        let user = context.caller == CallerKind::Page;
        let (wrote, durable) = match (kind, op) {
            (StoreKind::Dapp, "connect") => {
                object(&fields["change"], &with(&["account", "chain_id"]), keyed)?;
                let account = account(change.get("account"), "account")?;
                let chain = chain_id(&change["chain_id"], "chain_id")?;
                let written = self.write::<DappStore, _>(&key, |store| {
                    store.connect(&key, account, chain, now)
                })?;
                (true, written.durable)
            }
            (StoreKind::Dapp, "account") => {
                object(&fields["change"], &with(&["account"]), keyed)?;
                let account = account(change.get("account"), "account")?;
                let written = self
                    .write::<DappStore, _>(&key, |store| store.set_account(&key, account, now))?;
                (written.value, written.durable)
            }
            (StoreKind::Dapp, "signing") => {
                object(&fields["change"], &with(&[]), keyed)?;
                let written =
                    self.write::<DappStore, _>(&key, |store| store.allow_signing(&key, now))?;
                (written.value, written.durable)
            }
            (StoreKind::Swarm, "connect") => {
                object(&fields["change"], &with(&[]), keyed)?;
                let written = self.connect_swarm(&key, now)?;
                (true, written.durable)
            }
            // A page's is the user's own decision (D17: it detaches what a
            // manifest managed of it); main's is a manifest's projection.
            (StoreKind::Swarm, "flag") => {
                object(&fields["change"], &with(&["flag"]), keyed)?;
                let flag = SwarmFlag::from_name(string(change, "flag")?)
                    .ok_or_else(|| invalid("flag: unknown"))?;
                let report = user.then(|| rule_projection(flag)).flatten();
                // The feed rule and the signing rule cover the signer they
                // are turned on for (design 0015, "The rule's signer"),
                // bound again whatever they named before: read before the
                // write, and again under its lock, where a signer changed
                // meanwhile binds it to none.
                let bind = match signer_field(flag) {
                    Some(_) => Some(self.rule_bind(&key, flag, owners)?),
                    None => None,
                };
                let (ledger, _) = self.grants.swarm_shared();
                let written =
                    self.write_swarm(&key, report, Reach::Widens(report), |store| match bind {
                        None | Some(RuleBind::NotMoved) => store.set_flag(&key, flag, true),
                        Some(RuleBind::To(read, owner)) => {
                            let owner = owner.filter(|_| ledger.signer(&key) == read);
                            store.set_signed_rule(&key, flag, owner.as_ref())
                        }
                    })?;
                (written.value, written.durable)
            }
            (StoreKind::Swarm, "messaging") => {
                object(&fields["change"], &with(&[]), keyed)?;
                let report = user.then_some(Projection::MessagingGrant);
                let written = self.write_swarm(&key, report, Reach::Widens(report), |store| {
                    store.grant_messaging(&key, now)
                })?;
                (written.value, written.durable)
            }
            // One publisher's ACT shares (#1187), named in any spelling
            // main's `normalizeActPublisher` takes and held compressed. No
            // manifest manages it, so it reports no projection.
            (StoreKind::Swarm, "act") => {
                object(&fields["change"], &with(&["publisher"]), keyed)?;
                let publisher = act_publisher_of(change, "publisher")?;
                let written = self.write_swarm(&key, None, Reach::Widens(None), |store| {
                    store.grant_act(&key, publisher, now)
                })?;
                (written.value, written.durable)
            }
            // The storage tier (#1416), for a connected site: its batch
            // claims stay as they are. Only a page's reaches here (above),
            // the user's decision, which detaches the manifest's
            // `storageGrant` (D17).
            (StoreKind::Swarm, "storage") => {
                object(&fields["change"], &with(&[]), keyed)?;
                let report = user.then_some(Projection::StorageGrant);
                let written = self.write_swarm(&key, report, Reach::Widens(report), |store| {
                    store.grant_storage(&key, now)
                })?;
                (written.value, written.durable)
            }
            (StoreKind::Radicle, "connect") => {
                object(&fields["change"], &with(&[]), keyed)?;
                let written = self.write::<RadicleStore, _>(&key, |store| {
                    let applied = store.connect(&key, now);
                    Applied {
                        value: true,
                        effect: applied.effect,
                    }
                })?;
                (written.value, written.durable)
            }
            (StoreKind::Radicle, "flag") => {
                object(&fields["change"], &with(&["flag"]), keyed)?;
                let flag = RadicleFlag::from_name(string(change, "flag")?)
                    .ok_or_else(|| invalid("flag: unknown"))?;
                let written =
                    self.write::<RadicleStore, _>(&key, |store| store.set_flag(&key, flag, true))?;
                (written.value, written.durable)
            }
            (StoreKind::Radicle, "signing") => {
                object(&fields["change"], &with(&[]), keyed)?;
                let written =
                    self.write::<RadicleStore, _>(&key, |store| store.grant_signing(&key))?;
                (written.value, written.durable)
            }
            _ => return Err(invalid("change: unknown op for this store")),
        };
        let grant = if wrote {
            self.entry(kind, &key, clocks, owners)?
        } else {
            None
        };
        let mut reply = json!({ "grant": grant });
        if !durable {
            reply["durable"] = json!(false);
        }
        json_reply(id, &reply)
    }

    /// A key's entry in a store, as the file holds it; a Swarm entry with
    /// whether each of its feed and signing rules covers the site's signer
    /// now, where the core can tell ([`Self::with_rule_matches`]).
    fn entry(
        &self,
        kind: StoreKind,
        key: &str,
        clocks: Clocks,
        owners: &dyn SignerOwners,
    ) -> Result<Option<Box<serde_json::value::RawValue>>, ErrorBody> {
        let wall_s = clocks.wall_ms / 1000;
        let entry = match kind {
            StoreKind::Dapp => self.grants.view::<DappStore>(wall_s).entry(key).cloned(),
            StoreKind::Swarm => {
                let store = self.grants.view::<SwarmStore>(wall_s);
                store
                    .entry(key)
                    .map(|entry| self.with_rule_matches(&store, key, entry, owners))
            }
            StoreKind::Radicle => self.grants.view::<RadicleStore>(wall_s).entry(key).cloned(),
            StoreKind::X402 => None,
        };
        entry.as_ref().map(js_json).transpose()
    }

    /// `approval.revoke { store, key, what }`: a narrowing, open to the
    /// chrome as well (0011). A page revokes only its own grant.
    fn revoke(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["store", "key", "what"], &[])?;
        let kind = store_kind(fields)?;
        let key = string(fields, "key")?.to_owned();
        if let Some(page) = page_context(context)?
            && page.origin != key
        {
            return Err(forbidden("a page revokes only its own grant"));
        }
        // A phone payment's waiting rule for the key goes with any dApp
        // revoke, whatever its outcome: it is held in memory, and nothing
        // can fail.
        if kind == StoreKind::Dapp {
            self.narrowed.push(Narrowed::Key(key.clone()));
        }
        if !self.grants.moved(kind) {
            return Err(not_moved(kind));
        }
        let what = &fields["what"];
        let flag = what.get("flag").and_then(Value::as_str);
        let user = context.caller != CallerKind::Shell;
        // A device send's receipts for the key go with any dApp revoke that
        // stands, saved or not (#373): a narrowing after the spend wins over
        // the decision before it.
        let forget = |this: &mut Self| this.receipts.forget_key(&key);
        let written = match (kind, what.as_str()) {
            // The buckets go once the revoke stands, saved or not: a grant
            // made again starts full.
            (StoreKind::Dapp, Some("grant")) => self.write_then::<DappStore, _>(
                &key,
                |store| store.revoke(&key),
                |this| {
                    this.standing.forget_dapp(&key);
                    forget(this);
                },
            )?,
            (StoreKind::Dapp, Some("signing")) => {
                self.write_then::<DappStore, _>(&key, |store| store.signing_off(&key), forget)?
            }
            (StoreKind::Dapp, None) if what.get("transaction").is_some() => {
                object(what, &["transaction"], &[])?;
                let call = object(&what["transaction"], &["to", "selector", "chain_id"], &[])?;
                let to = fc_evm::parse_address(string(call, "to")?)
                    .map_err(|_| invalid("to: expected an address"))?;
                let selector: [u8; 4] = fc_evm::parse_bytes(string(call, "selector")?, "selector")
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or_else(|| invalid("selector: expected 4 bytes"))?;
                let chain = chain_id(&call["chain_id"], "chain_id")?;
                self.write_then::<DappStore, _>(
                    &key,
                    |store| store.remove_transaction_rule(&key, &to, &selector, chain),
                    forget,
                )?
            }
            // The chrome's and a page's are the user's (D17); main's, under
            // `shell`, a manifest's projection.
            (StoreKind::Swarm, Some("grant")) => {
                let report = user.then_some(Projection::Connection);
                // The user's disconnect owes the site's feed grant a revoke,
                // which lives in another file: recorded from the entry it
                // removes, under the store's lock, and on disk before the
                // disconnect is, so a crash between them still makes it,
                // and the site has no feed access until it is made (D17,
                // [`crate::grants::OwedRevokes`]). The site's number goes
                // with its entry ([`crate::grants::LoopConnects`]).
                let (ledger, owed) = self.grants.swarm_shared();
                let recorded = std::cell::Cell::new(true);
                let written =
                    self.write_swarm(&key, report, Reach::Narrows(Narrowing::All), |store| {
                        let applied = store.revoke(&key);
                        if applied.value && report.is_some() {
                            // The ledger's number before the disconnect's
                            // own: a decision that came before it can't
                            // pay it.
                            recorded.set(owed.owe(&key, ledger.seq()));
                        }
                        applied
                    })?;
                // Made, and its record not on disk: the caller hears its
                // persistence is incomplete.
                if !recorded.get() {
                    return Err(ErrorBody::new(
                        ErrorCode::Storage,
                        "The permission file could not be written",
                    )
                    .with_data(json!({
                        "store": kind.name(),
                        "applied": true,
                        "reason": "feed_revoke_owed",
                    })));
                }
                written
            }
            (StoreKind::Swarm, Some("messaging")) => {
                let report = user.then_some(Projection::MessagingGrant);
                self.write_swarm(
                    &key,
                    report,
                    Reach::Narrows(Narrowing::Of(&[
                        Projection::MessagingGrant,
                        Projection::AutoApprove(Capability::Messaging),
                    ])),
                    |store| store.revoke_messaging(&key),
                )?
            }
            // The storage grant and its rule; the batch claims stay (#1416).
            // The chrome's and a page's are the user's (D17), as for
            // messaging: `storageGrant` alone, as main's `revokeStorage`
            // reports it.
            (StoreKind::Swarm, Some("storage")) => {
                let report = user.then_some(Projection::StorageGrant);
                self.write_swarm(
                    &key,
                    report,
                    Reach::Narrows(Narrowing::Of(&[
                        Projection::StorageGrant,
                        Projection::AutoApprove(Capability::Storage),
                    ])),
                    |store| store.revoke_storage(&key),
                )?
            }
            (StoreKind::Swarm, None) if what.get("act").is_some() => {
                let what = object(what, &["act"], &[])?;
                let publisher = act_publisher_of(what, "act")?;
                self.write_swarm(&key, None, Reach::Narrows(Narrowing::None), |store| {
                    store.revoke_act(&key, publisher)
                })?
            }
            (StoreKind::Swarm, None) if flag.is_some() => {
                object(what, &["flag"], &[])?;
                let flag = SwarmFlag::from_name(flag.unwrap_or(""))
                    .ok_or_else(|| invalid("flag: unknown"))?;
                let report = user.then(|| rule_projection(flag)).flatten();
                self.write_swarm(
                    &key,
                    report,
                    Reach::Narrows(rule_narrowing(flag)),
                    |store| store.set_flag(&key, flag, false),
                )?
            }
            (StoreKind::Radicle, Some("grant")) => self.write_then::<RadicleStore, _>(
                &key,
                |store| store.revoke(&key),
                |this| {
                    this.standing.forget_radicle(&key);
                },
            )?,
            (StoreKind::Radicle, None) if flag.is_some() => {
                object(what, &["flag"], &[])?;
                let flag = RadicleFlag::from_name(flag.unwrap_or(""))
                    .ok_or_else(|| invalid("flag: unknown"))?;
                self.write::<RadicleStore, _>(&key, |store| store.set_flag(&key, flag, false))?
            }
            // Every cap of the origin (X402-1), or one: `{ cap: { chain_id,
            // asset } }`, the asset in any case (`x402-asset-case`). Its
            // generation goes once the revoke stands, so a charge taken
            // from it is never given back to a cap granted again.
            (StoreKind::X402, Some("grant")) => self.write_then::<CapStore, _>(
                &key,
                |store| store.revoke_all(&key),
                |this| this.x402.revoked(&key, None),
            )?,
            (StoreKind::X402, None) if what.get("cap").is_some() => {
                object(what, &["cap"], &[])?;
                let asset_key = cap_asset_key(&what["cap"])?;
                self.write_then::<CapStore, _>(
                    &key,
                    |store| store.revoke(&key, &asset_key),
                    |this| this.x402.revoked(&key, Some(&asset_key)),
                )?
            }
            _ => return Err(invalid("what: unknown for this store")),
        };
        let mut reply = json!({ "revoked": written.value });
        if !written.durable {
            reply["durable"] = json!(false);
        }
        json_reply(id, &reply)
    }

    /// `approval.touch { store, chain_id? }`: a page's last use, and a
    /// dApp's chain. Neither widens nor narrows: no `approval.changed`.
    fn touch(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["store"], &["chain_id"])?;
        let kind = store_kind(fields)?;
        let key = page_context(context)?
            .ok_or_else(|| forbidden("only a page marks its own use"))?
            .origin
            .clone();
        let chain = optional_chain_id(fields, "chain_id")?;
        if chain.is_some() && kind != StoreKind::Dapp {
            return Err(invalid("chain_id: only a dApp grant has a chain"));
        }
        if kind == StoreKind::X402 {
            return Err(invalid("store: x402 caps have no last use"));
        }
        if !self.grants.moved(kind) {
            return Err(not_moved(kind));
        }
        let now = clocks.wall_ms;
        let written = match kind {
            StoreKind::Dapp => {
                self.write::<DappStore, _>(&key, |store| store.touch(&key, chain, now))?
            }
            StoreKind::Swarm => {
                self.write::<SwarmStore, _>(&key, |store| store.touch(&key, now))?
            }
            _ => {
                // The reference throws on a `lastUsed` it can't convert:
                // nothing changes.
                let mut thrown = false;
                let written = self.write::<RadicleStore, _>(&key, |store| {
                    store.touch(&key, now).unwrap_or_else(|_| {
                        thrown = true;
                        Applied {
                            value: false,
                            effect: Effect::Unchanged,
                        }
                    })
                })?;
                if thrown {
                    return Err(invalid("lastUsed can't be read as a number"));
                }
                written
            }
        };
        let mut reply = json!({});
        if !written.durable {
            reply["durable"] = json!(false);
        }
        json_reply(id, &reply)
    }

    /// `approval.grants { store, key? }`: the store's records in today's
    /// shapes, most recently used first (`getAllPermissions`), or the key's
    /// alone.
    fn records(
        &mut self,
        id: u64,
        params: &Value,
        clocks: Clocks,
        owners: &dyn SignerOwners,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["store"], &["key"])?;
        let kind = store_kind(fields)?;
        let key = match fields.get("key") {
            None => None,
            Some(_) => Some(string(fields, "key")?),
        };
        let wall_s = clocks.wall_ms / 1000;
        // A listing of a file the OS failed to read would read as nothing
        // granted: `storage`, the moved store's file read again first, and
        // main's read once, the listing built from that read.
        let unread = |_| {
            ErrorBody::new(ErrorCode::Storage, "The permission file could not be read")
                .with_data(json!({ "store": kind.name() }))
        };
        let thrown = |_| invalid("a record can't be read as the reference reads it");
        let records: Vec<JsValue> = match kind {
            StoreKind::Dapp => {
                self.reread::<DappStore>();
                let store = self.grants.listed::<DappStore>(wall_s).map_err(unread)?;
                site_records(&*store, key).map_err(thrown)?
            }
            StoreKind::Swarm => {
                self.reread::<SwarmStore>();
                let store = self.grants.listed::<SwarmStore>(wall_s).map_err(unread)?;
                let entries: Vec<&JsValue> = match key {
                    Some(key) => store.entry(key).into_iter().collect(),
                    None => store.records().map_err(thrown)?,
                };
                entries
                    .into_iter()
                    .map(|entry| match key.or_else(|| keyed(&store, entry)) {
                        Some(key) => self.with_rule_matches(&store, key, entry, owners),
                        None => entry.clone(),
                    })
                    .collect()
            }
            StoreKind::Radicle => {
                self.reread::<RadicleStore>();
                let store = self.grants.listed::<RadicleStore>(wall_s).map_err(unread)?;
                site_records(&*store, key).map_err(thrown)?
            }
            StoreKind::X402 => {
                self.reread::<CapStore>();
                let store = self.grants.listed::<CapStore>(wall_s).map_err(unread)?;
                cap_records(&store, key, wall_s)
            }
        };
        let records = records.iter().map(js_json).collect::<Result<Vec<_>, _>>()?;
        json_reply(id, &json!({ "records": records }))
    }

    /// `approval.forget_account { wallet_index }`: an account deleted;
    /// every dApp grant that exposes it is revoked (main's own write).
    fn forget_account(&mut self, id: u64, params: &Value) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["wallet_index"], &[])?;
        let account = account(fields.get("wallet_index"), "wallet_index")?;
        let (keys, durable) = self.forget(Some(account))?;
        let mut reply = json!({ "keys": keys });
        if !durable {
            reply["durable"] = json!(false);
        }
        json_reply(id, &reply)
    }

    /// `accounts.remove`'s step before its record goes (design 0013,
    /// "`vault-meta.json`", `accounts-remove-forget-first`): the account's
    /// dApp grants forgotten, as `approval.forget_account` forgets them.
    /// Whether the write is durable; an error means the file may still
    /// name the account, and the removal is refused. Its events go after
    /// the removal's reply ([`Approvals::take_events`]).
    pub fn forget_removed_account(&mut self, account: u32) -> Result<bool, ErrorBody> {
        self.forget(Some(account)).map(|(_, durable)| durable)
    }

    /// The wallet is gone, and every site's connection to it (design 0021,
    /// "`dapp`").
    pub fn forget_connections(&mut self) -> Result<(), ErrorBody> {
        self.forget(None).map(drop)
    }

    /// Ends every open Safe approval for `safe`: its account is being
    /// removed (design 0013, `accounts.remove`). How many it ended.
    pub fn end_safe_approvals(&mut self, safe: &[u8; 20]) -> usize {
        self.safes.end_safe(safe)
    }

    /// Ends every open `safe-send` approval for `safe`, its messages' left:
    /// its pending SafeTx is discarded (design 0016, `safe.discard`). How
    /// many it ended.
    pub fn end_safe_sends(&mut self, safe: &[u8; 20]) -> usize {
        self.safes.end_sends(safe)
    }

    /// The account's dApp grants revoked, or with `None` every account's: the
    /// keys revoked, and whether the
    /// write is durable. A file a failed narrowing left behind memory is
    /// written even when memory names none of the account's grants
    /// ([`Grants::write_through`]), so a retry after a failed write reaches
    /// the disk.
    fn forget(&mut self, account: Option<u32>) -> Result<(Vec<String>, bool), ErrorBody> {
        // A phone payment's waiting rule for the account goes, and one for
        // each key that exposed it, whatever the write does.
        self.narrowed.extend(account.map(Narrowed::Account));
        if !self.grants.moved(StoreKind::Dapp) {
            return Err(not_moved(StoreKind::Dapp));
        }
        self.reread::<DappStore>();
        // The keys it revokes, known before the write: a narrowing whose
        // write fails stands in memory, and its events go all the same.
        let exposing: Vec<String> = {
            let store = self.grants.view::<DappStore>(0);
            store
                .keys()
                .filter(|key| account.is_none_or(|account| store.exposes(key, account)))
                .map(str::to_owned)
                .collect()
        };
        self.narrowed
            .extend(exposing.iter().cloned().map(Narrowed::Key));
        let result = self
            .grants
            .write_through::<DappStore, _>(|store| match account {
                Some(account) => store.forget_account(account),
                None => store.forget_all(),
            });
        let (keys, durable, error) = match result {
            Ok(written) => (written.value, written.durable, None),
            Err(failure @ WriteFailure::Io { applied: true }) => {
                (exposing, true, Some(write_error(StoreKind::Dapp, failure)))
            }
            Err(failure) => return Err(write_error(StoreKind::Dapp, failure)),
        };
        // A device send's receipts for the account, and for each key
        // revoked, go with it (#373).
        if let Some(account) = account {
            self.receipts.forget_account(account);
        }
        for key in &keys {
            self.standing.forget_dapp(key);
            self.receipts.forget_key(key);
            self.changed(StoreKind::Dapp, key);
        }
        if let Some(error) = error {
            return Err(error);
        }
        Ok((keys, durable))
    }

    /// `approval.remember { receipt }` (#373): a device send's "Always
    /// allow", once the device signed and main recorded the send. Only the
    /// document the receipt was given to presents it; it is taken whatever
    /// the outcome. The rule is then written as `sign.transaction` writes a
    /// vault send's, and the reply says what became of it, `{ rule }`.
    fn remember_receipt(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let fields = object(params, &["receipt"], &[])?;
        let receipt = string(fields, "receipt")?;
        let page = match (context.caller, page_context(context)?) {
            (CallerKind::Page, Some(page)) => page,
            _ => return Err(forbidden("a receipt is presented only by its page")),
        };
        let presenter = Document {
            origin: page.origin.clone(),
            frame: page.frame,
            navigation: page.navigation,
        };
        let taken = self
            .receipts
            .take(receipt, &presenter, clocks.vault_ms)
            .map_err(receipt_refusal)?;
        let rule = self.remember(
            Remember {
                key: taken.document.origin,
                account: taken.account,
                rule: taken.rule,
            },
            clocks,
        );
        json_reply(id, &json!({ "rule": rule }))
    }

    /// The rule a flagged `dapp-send` asked for, written once it signed
    /// (design 0012, "The model"), or once a device send's receipt came
    /// back: only when the dApp file has moved, the page's grant exposes
    /// the account, and the call has a selector.
    fn remember(&mut self, remember: Remember, clocks: Clocks) -> Value {
        let refused = |reason: &str| json!({ "added": false, "reason": reason });
        if !self.grants.moved(StoreKind::Dapp) {
            return refused("not_moved");
        }
        let key = remember.key;
        // Read again first, the device's receipt taken: an unread file's
        // stand-in exposes nothing, which isn't the file's answer. Still
        // unread, the rule can't be saved.
        self.reread::<DappStore>();
        if self.grants.unread(StoreKind::Dapp) {
            return refused("not_saved");
        }
        if !self
            .grants
            .view::<DappStore>(clocks.wall_ms / 1000)
            .exposes(&key, remember.account)
        {
            return refused("not_exposed");
        }
        let rule = remember.rule;
        let (Some(to), Some(selector), Some(chain)) = (
            rule.to,
            rule.selector,
            rule.chain_id
                .filter(|chain| (1..=fc_approval::MAX_CHAIN_ID).contains(chain)),
        ) else {
            return refused("no_rule");
        };
        let value = rule.value;
        let now = clocks.wall_ms;
        match self.write::<DappStore, _>(&key, |store| {
            store.allow_transaction(&key, &to, &selector, chain, &value, now)
        }) {
            Ok(written) if written.value && written.durable => json!({ "added": true }),
            Ok(written) if written.value => json!({ "added": true, "durable": false }),
            Ok(_) => refused("not_exposed"),
            Err(error) if error.code == ErrorCode::InvalidArgument => refused("bounds"),
            Err(_) => refused("not_saved"),
        }
    }
}

/// A site store's records, most recently used first, or the key's alone.
trait SiteRecords {
    fn site_entry(&self, key: &str) -> Option<&JsValue>;
    fn site_records(&self) -> Result<Vec<&JsValue>, fc_approval::stores::ToPrimitiveError>;
}

impl SiteRecords for DappStore {
    fn site_entry(&self, key: &str) -> Option<&JsValue> {
        self.entry(key)
    }
    fn site_records(&self) -> Result<Vec<&JsValue>, fc_approval::stores::ToPrimitiveError> {
        self.records()
    }
}

impl SiteRecords for SwarmStore {
    fn site_entry(&self, key: &str) -> Option<&JsValue> {
        self.entry(key)
    }
    fn site_records(&self) -> Result<Vec<&JsValue>, fc_approval::stores::ToPrimitiveError> {
        self.records()
    }
}

impl SiteRecords for RadicleStore {
    fn site_entry(&self, key: &str) -> Option<&JsValue> {
        self.entry(key)
    }
    fn site_records(&self) -> Result<Vec<&JsValue>, fc_approval::stores::ToPrimitiveError> {
        self.records()
    }
}

/// The key a Swarm record listed is under: its `origin`, where that names
/// this very entry (a reference writer writes it so); none for one that
/// doesn't.
fn keyed<'a>(store: &SwarmStore, entry: &'a JsValue) -> Option<&'a str> {
    let origin = entry.get("origin")?.as_str()?;
    store
        .entry(origin)
        .filter(|own| std::ptr::eq(*own, entry))
        .map(|_| origin)
}

fn site_records<S: SiteRecords>(
    store: &S,
    key: Option<&str>,
) -> Result<Vec<JsValue>, fc_approval::stores::ToPrimitiveError> {
    Ok(match key {
        Some(key) => store.site_entry(key).cloned().into_iter().collect(),
        None => store.site_records()?.into_iter().cloned().collect(),
    })
}

/// x402's records as `getAllPermissions` gives them: `{ origin, chainId,
/// asset, ...record }` for each live cap.
fn cap_records(store: &CapStore, key: Option<&str>, wall_s: u64) -> Vec<JsValue> {
    // At now, so a cap that expired since it loaded is dropped.
    let live = store.live(wall_s);
    live.caps()
        .filter(|(origin, _, _)| key.is_none_or(|key| key == *origin))
        .map(|(origin, asset_key, record)| {
            let mut parts = asset_key.split(':');
            let chain = parts.next().unwrap_or("");
            let asset = parts.next();
            let mut out = JsValue::Object(Vec::new());
            out.set("origin", JsValue::string(origin));
            out.set("chainId", js_number(chain));
            out.set("asset", asset.map_or(JsValue::Null, JsValue::string));
            if let JsValue::Object(props) = record {
                for (name, value) in props {
                    out.set(name.clone(), value.clone());
                }
            }
            out
        })
        .collect()
}

/// `Number(text)` for a cap key's chain, as JSON keeps it: the decimal the
/// reference writes, or `null` (NaN) for anything else.
fn js_number(text: &str) -> JsValue {
    if text.is_empty() {
        return JsValue::Number(0.0);
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return JsValue::Null;
    }
    text.parse::<f64>().map_or(JsValue::Null, JsValue::Number)
}

#[cfg(test)]
mod safe3_tests;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    const CLOCKS: Clocks = Clocks {
        vault_ms: 10_000,
        wall_ms: 1_700_000_000_000,
    };

    fn reply(payload: &[u8]) -> Value {
        serde_json::from_slice(payload).unwrap()
    }

    fn shell() -> Context {
        Context::shell()
    }

    fn send() -> Value {
        json!({ "tx": {
            "type": 2,
            "chain_id": "100",
            "gas_limit": "21000",
            "to": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            "value": "1",
            "data": "0x",
            "max_fee_per_gas": "7000000000",
            "max_priority_fee_per_gas": "1000000000",
        } })
    }

    fn quote(per_gas: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": "response",
            "id": 5,
            "result": {
                "header": null,
                "lowest_priority": null,
                "quote": { "source": "direct", "type": "eip1559", "maxFeePerGas": per_gas, "answered": 2 },
                "generation": 0,
            },
        }))
        .unwrap()
    }

    /// The fee check at minting judges a send against the newest
    /// `chain.fee_reference` reply the core served for its chain: above
    /// three times it, no token without `fee_ack`.
    #[test]
    fn a_send_above_the_threshold_needs_fee_ack() {
        let mut approvals = Approvals::new();
        let issue = |approvals: &mut Approvals, ack: Option<bool>| {
            let mut params = json!({ "kind": "wallet-send", "account": 0, "payload": send() });
            if let Some(ack) = ack {
                params["fee_ack"] = json!(ack);
            }
            approvals.request(1, "approval.issue", &params, &shell(), CLOCKS)
        };
        // No evidence: nothing to compare with, so a token.
        let minted = reply(&issue(&mut approvals, None).unwrap());
        assert_eq!(minted["result"]["fee_check"]["comparable"], false);
        assert_eq!(minted["result"]["expires_in_ms"], 120_000);
        assert_eq!(minted["result"]["token"].as_str().unwrap().len(), 64);
        // A reply for another request, and one for chain 1, change nothing.
        approvals.fee_asked(4, Some(r#"{"chain_id":100,"deadline_ms":15000}"#), 9_000);
        approvals.fee_answered(5, &quote("2000000000"));
        approvals.fee_asked(5, Some(r#"{"chain_id":1,"deadline_ms":15000}"#), 9_000);
        approvals.fee_answered(5, &quote("2000000000"));
        assert!(issue(&mut approvals, None).is_ok());
        approvals.fee_asked(6, Some(r#"{"chain_id":100,"deadline_ms":15000}"#), 9_000);
        let mut answer = quote("2000000000");
        answer = String::from_utf8(answer)
            .unwrap()
            .replace(r#""id":5"#, r#""id":6"#)
            .into_bytes();
        approvals.fee_answered(6, &answer);
        let refused = issue(&mut approvals, None).unwrap_err();
        assert_eq!(refused.code, ErrorCode::NotAuthorized);
        let data = refused.data.unwrap();
        assert_eq!(data["reason"], "fee_check");
        assert_eq!(data["fee_check"]["above"], true);
        assert_eq!(data["fee_check"]["ratio"], "3.5");
        assert!(issue(&mut approvals, Some(false)).is_err());
        let acknowledged = reply(&issue(&mut approvals, Some(true)).unwrap());
        assert_eq!(acknowledged["result"]["fee_check"]["above"], true);
        // Sixty seconds after it was asked, the quote is too old to judge.
        let later = Clocks {
            vault_ms: 9_000 + 60_001,
            ..CLOCKS
        };
        let params = json!({ "kind": "wallet-send", "account": 0, "payload": send() });
        let stale = approvals.request(1, "approval.issue", &params, &shell(), later);
        assert!(stale.is_ok());
    }

    /// A token's view fits `approval.issue`'s reply, which is longer than
    /// `sign.typed_data`'s: the binding takes the shorter limit.
    #[test]
    fn an_issued_view_fits_one_frame() {
        let issued = max_issued_view_len();
        assert!(issued > 0);
        assert!(issued < crate::signing::max_view_len());
        assert_eq!(limits().max_view_len, issued);
    }

    #[test]
    fn evidence_answered_late_keeps_the_newer() {
        let mut fees = FeeEvidence::default();
        fees.asked(1, 100, 1_000);
        fees.asked(2, 100, 2_000);
        let result = |per_gas: &str| reply(&quote(per_gas))["result"].clone();
        fees.answered(2, &result("3"));
        fees.answered(1, &result("4"));
        assert_eq!(fees.get(100).unwrap().requested_at_ms, 2_000);
        // Two asked in one millisecond: the later ask is the newer, and the
        // earlier one, answered late with a higher quote, doesn't replace
        // it.
        fees.asked(3, 100, 2_500);
        fees.asked(4, 100, 2_500);
        fees.answered(4, &result("3"));
        fees.answered(3, &result("9"));
        assert_eq!(*fees.get(100).unwrap(), Evidence::read(&result("3"), 2_500));
        // Answered in order, the later ask replaces the earlier.
        fees.asked(5, 100, 2_600);
        fees.asked(6, 100, 2_600);
        fees.answered(5, &result("7"));
        assert_eq!(*fees.get(100).unwrap(), Evidence::read(&result("7"), 2_600));
        fees.answered(6, &result("5"));
        assert_eq!(*fees.get(100).unwrap(), Evidence::read(&result("5"), 2_600));
        // The same ID asked again is a new ask: its old place is gone.
        fees.asked(7, 100, 2_700);
        fees.asked(8, 100, 2_700);
        fees.asked(7, 100, 2_700);
        fees.answered(8, &result("2"));
        fees.answered(7, &result("6"));
        assert_eq!(*fees.get(100).unwrap(), Evidence::read(&result("6"), 2_700));
        // At most 32 chains: the oldest goes.
        for chain in 0..MAX_FEE_CHAINS as u64 {
            fees.asked(chain + 10, chain + 1_000, 3_000);
            fees.answered(chain + 10, &result("1"));
        }
        assert!(fees.get(100).is_none());
        assert!(fees.get(1_000).is_some());
        for id in 0..MAX_FEE_ASKED as u64 + 5 {
            fees.asked(id + 10, 1, 0);
        }
        assert_eq!(fees.asked.len(), MAX_FEE_ASKED);
    }

    /// A phone account picks its own fees: `phone: true` on a
    /// `wallet-send` or `dapp-send` mints without the fee check, while the
    /// same send without it needs `fee_ack`. No other kind takes it.
    #[test]
    fn a_phone_send_skips_the_fee_check() {
        let mut approvals = Approvals::new();
        approvals.fee_asked(6, Some(r#"{"chain_id":100,"deadline_ms":15000}"#), 9_000);
        let answer = String::from_utf8(quote("2000000000"))
            .unwrap()
            .replace(r#""id":5"#, r#""id":6"#);
        approvals.fee_answered(6, answer.as_bytes());
        let wallet = json!({ "kind": "wallet-send", "account": 0, "payload": send() });
        let refused = approvals
            .request(1, "approval.issue", &wallet, &shell(), CLOCKS)
            .unwrap_err();
        assert_eq!(refused.data.unwrap()["reason"], "fee_check");
        let mut not_phone = wallet.clone();
        not_phone["phone"] = json!(false);
        let refused = approvals
            .request(1, "approval.issue", &not_phone, &shell(), CLOCKS)
            .unwrap_err();
        assert_eq!(refused.data.unwrap()["reason"], "fee_check");
        let mut phone = wallet.clone();
        phone["phone"] = json!(true);
        let minted = reply(
            &approvals
                .request(1, "approval.issue", &phone, &shell(), CLOCKS)
                .unwrap(),
        );
        assert_eq!(minted["result"]["token"].as_str().unwrap().len(), 64);
        assert!(minted["result"].get("fee_check").is_none());
        // A page's send for a phone account.
        let site = Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: "https://app.example".into(),
                top_origin: "https://app.example".into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        };
        let mut dapp = json!({ "kind": "dapp-send", "account": 0, "payload": send(), "handle": "a1".repeat(32) });
        let refused = approvals
            .request(1, "approval.issue", &dapp, &site, CLOCKS)
            .unwrap_err();
        assert_eq!(refused.data.unwrap()["reason"], "fee_check");
        dapp["phone"] = json!(true);
        let minted = reply(
            &approvals
                .request(1, "approval.issue", &dapp, &site, CLOCKS)
                .unwrap(),
        );
        assert!(minted["result"].get("fee_check").is_none());
        // Not a boolean, or on another kind.
        let mut text = phone.clone();
        text["phone"] = json!("yes");
        let executor =
            json!({ "kind": "executor-send", "account": 0, "payload": send(), "phone": true });
        let executor_false =
            json!({ "kind": "executor-send", "account": 0, "payload": send(), "phone": false });
        for params in [text, executor, executor_false] {
            let refused = approvals
                .request(1, "approval.issue", &params, &shell(), CLOCKS)
                .unwrap_err();
            assert_eq!(refused.code, ErrorCode::InvalidArgument, "{params}");
        }
    }

    /// `approval.discard` burns a presented token whatever the outcome: a
    /// malformed request's, and a page's refused for its missing
    /// `PageContext`. `approval.end` under `page` needs one too.
    #[test]
    fn a_discard_burns_its_token_whatever_the_outcome() {
        let mut approvals = Approvals::new();
        let mint = |approvals: &mut Approvals| {
            let params = json!({ "kind": "wallet-send", "account": 0, "payload": send() });
            let minted = reply(
                &approvals
                    .request(1, "approval.issue", &params, &shell(), CLOCKS)
                    .unwrap(),
            );
            minted["result"]["token"].as_str().unwrap().to_owned()
        };
        let bare_page = Context {
            caller: CallerKind::Page,
            page: None,
        };
        for (extra, context) in [(Some(json!(1)), shell()), (None, bare_page.clone())] {
            let token = mint(&mut approvals);
            let mut params = json!({ "token": token });
            if let Some(extra) = extra {
                params["extra"] = extra;
            }
            let refused = approvals
                .request(1, "approval.discard", &params, &context, CLOCKS)
                .unwrap_err();
            assert_eq!(refused.code, ErrorCode::InvalidArgument);
            let spend =
                json!({ "token": token, "kind": "wallet-send", "account": 0, "payload": send() });
            let refused = approvals
                .request(1, "approval.spend", &spend, &shell(), CLOCKS)
                .unwrap_err();
            assert_eq!(refused.data.unwrap()["reason"], "unknown_token");
        }
        assert!(
            approvals
                .request(
                    1,
                    "approval.end",
                    &json!({ "safe": "00".repeat(16) }),
                    &bare_page,
                    CLOCKS
                )
                .is_err()
        );
        assert!(
            approvals
                .request(
                    1,
                    "approval.end",
                    &json!({ "safe": "00".repeat(16) }),
                    &shell(),
                    CLOCKS
                )
                .is_ok()
        );
    }

    /// A phone without a wallet: a page's connect writes nothing.
    #[test]
    fn no_site_connects_to_a_wallet_that_is_not_there() {
        let dir = tempfile::tempdir().unwrap();
        let mut approvals = Approvals::new();
        let root = dir.path().to_path_buf();
        approvals.configure_grants(root, vec![StoreKind::Dapp], CLOCKS.wall_ms);
        for there in [false, true] {
            approvals.set_wallet(there);
            assert_eq!(approvals.page_connect("a.eth", 0, 100, 1), there);
            assert_eq!(approvals.dapp_entry("a.eth", 1).is_some(), there);
        }
        approvals.forget_connections().unwrap();
        assert_eq!(approvals.dapp_entry("a.eth", 1), None);
    }

    /// freedom-browser #1187's ACT grants (0012, "A page's ACT grants"):
    /// written only under `page`, for its own key, never by main (`shell`)
    /// nor the chrome; any spelling of the key names one grant, held
    /// compressed; a key off the curve is refused before anything is
    /// written; the chrome and the page narrow; a disconnect drops them;
    /// none reports a manifest projection.
    #[test]
    fn an_act_grant_is_a_pages_own_from_its_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Swarm],
            CLOCKS.wall_ms,
        );
        let site = "https://app.example";
        let page = |origin: &str| Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: origin.into(),
                top_origin: origin.into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        };
        const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        const G_Y: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
        let compressed = format!("02{G_X}");
        let grant = |change: Value| json!({ "store": "swarm", "change": change });
        let act = |publisher: &str| grant(json!({ "op": "act", "publisher": publisher }));
        let revoke = |key: &str, publisher: &str| json!({ "store": "swarm", "key": key, "what": { "act": publisher } });
        let mut run = |method: &str, params: Value, context: &Context| {
            approvals
                .request(1, method, &params, context, CLOCKS)
                .map(|reply| serde_json::from_slice::<Value>(&reply).unwrap()["result"].take())
        };
        // Not connected: nothing written.
        assert_eq!(
            run("approval.grant", act(&compressed), &page(site)).unwrap(),
            json!({ "grant": null })
        );
        run(
            "approval.grant",
            grant(json!({ "op": "connect" })),
            &page(site),
        )
        .unwrap();
        // The whole key, in capitals with `0x`: held compressed, lowercase.
        let whole = format!("0x04{G_X}{G_Y}")
            .to_uppercase()
            .replacen("0X", "0x", 1);
        let reply = run("approval.grant", act(&whole), &page(site)).unwrap();
        assert_eq!(
            reply["grant"]["act"],
            json!({ compressed.clone(): { "grantedAt": CLOCKS.wall_ms } })
        );
        // Main never writes one, for any key; nor does the chrome.
        let mut keyed = act(&compressed);
        keyed["change"]["key"] = json!(site);
        for caller in [shell(), Context::chrome()] {
            let error = run("approval.grant", keyed.clone(), &caller).unwrap_err();
            assert_eq!(error.code, ErrorCode::Forbidden);
        }
        // A page names no key but its own.
        assert_eq!(
            run("approval.grant", keyed.clone(), &page(site))
                .unwrap_err()
                .code,
            ErrorCode::InvalidArgument
        );
        // Not a key: refused, nothing written. A hybrid key, x past the
        // field, a point off the curve, no publisher, a number.
        for publisher in [
            json!(format!("06{G_X}{G_Y}")),
            json!(format!("02{}", "ff".repeat(32))),
            json!(format!("04{G_X}{}9", &G_Y[..63])),
            json!(G_X),
            json!(12345),
        ] {
            let change = grant(json!({ "op": "act", "publisher": publisher }));
            let error = run("approval.grant", change, &page(site)).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidArgument, "{publisher}");
        }
        let error = run("approval.grant", grant(json!({ "op": "act" })), &page(site)).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        // Another page revokes only its own; the chrome narrows any.
        let other = "https://other.example";
        assert_eq!(
            run("approval.revoke", revoke(site, &compressed), &page(other))
                .unwrap_err()
                .code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            run(
                "approval.revoke",
                revoke(site, "not a key"),
                &Context::chrome()
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidArgument
        );
        run(
            "approval.revoke",
            revoke(site, &compressed),
            &Context::chrome(),
        )
        .unwrap();
        // No manifest manages an ACT grant: none of these reports a change.
        assert!(approvals.take_swarm_changes().is_empty());
        let store = approvals.grants.view::<SwarmStore>(CLOCKS.wall_ms / 1000);
        let entry = store.entry(site).unwrap();
        // The last one gone, `act` goes too.
        assert!(entry.get("act").is_none(), "{entry:?}");
        // A disconnect drops them all.
        approvals
            .request(1, "approval.grant", &act(&compressed), &page(site), CLOCKS)
            .unwrap();
        approvals
            .request(
                1,
                "approval.revoke",
                &json!({ "store": "swarm", "key": site, "what": "grant" }),
                &Context::chrome(),
                CLOCKS,
            )
            .unwrap();
        approvals
            .request(
                1,
                "approval.grant",
                &grant(json!({ "op": "connect" })),
                &page(site),
                CLOCKS,
            )
            .unwrap();
        let store = approvals.grants.view::<SwarmStore>(CLOCKS.wall_ms / 1000);
        assert!(!store.has_act(site, &compressed));
    }

    /// freedom-browser #1416's storage grant (0012, "A page's storage
    /// grant"): the grant and its rule written only under `page`, for its
    /// own key, never by main (`shell`) nor the chrome; the chrome and the
    /// page narrow it, the batch claims kept; a connect over the live entry
    /// brings the claims back without the grant. Each user's change that
    /// found its entry reports its manifest projection (D17): `storageGrant`
    /// for the grant and its revoke, `autoApprove.storage` for the rule.
    #[test]
    fn the_storage_grant_is_a_pages_own_from_its_prompts() {
        let dir = tempfile::tempdir().unwrap();
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Swarm],
            CLOCKS.wall_ms,
        );
        let site = "https://app.example";
        let other = "https://other.example";
        let page = |origin: &str| Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: origin.into(),
                top_origin: origin.into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        };
        let grant = |change: Value| json!({ "store": "swarm", "change": change });
        let storage = || grant(json!({ "op": "storage" }));
        let rule = || grant(json!({ "op": "flag", "flag": "storage" }));
        let revoke = |key: &str, what: Value| json!({ "store": "swarm", "key": key, "what": what });
        fn call(
            approvals: &mut Approvals,
            method: &str,
            params: Value,
            context: &Context,
        ) -> Result<Value, ErrorBody> {
            approvals
                .request(1, method, &params, context, CLOCKS)
                .map(|reply| serde_json::from_slice::<Value>(&reply).unwrap()["result"].take())
        }
        // Not connected: nothing written.
        assert_eq!(
            call(&mut approvals, "approval.grant", storage(), &page(site)).unwrap(),
            json!({ "grant": null })
        );
        // A connect writes the rule, off.
        let reply = call(
            &mut approvals,
            "approval.grant",
            grant(json!({ "op": "connect" })),
            &page(site),
        )
        .unwrap();
        assert_eq!(reply["grant"]["autoApprove"]["storage"], json!(false));
        assert!(reply["grant"].get("storage").is_none());
        let reply = call(&mut approvals, "approval.grant", storage(), &page(site)).unwrap();
        assert_eq!(
            reply["grant"]["storage"],
            json!({ "grantedAt": CLOCKS.wall_ms, "batches": {} })
        );
        let reply = call(&mut approvals, "approval.grant", rule(), &page(site)).unwrap();
        assert_eq!(reply["grant"]["autoApprove"]["storage"], json!(true));
        // Main never writes either, for any key; nor does the chrome. Main
        // still writes another rule (a manifest's projection).
        for change in [storage(), rule()] {
            let mut keyed = change;
            keyed["change"]["key"] = json!(site);
            for caller in [shell(), Context::chrome()] {
                let error =
                    call(&mut approvals, "approval.grant", keyed.clone(), &caller).unwrap_err();
                assert_eq!(error.code, ErrorCode::Forbidden, "{keyed}");
            }
            // A page names no key but its own.
            assert_eq!(
                call(&mut approvals, "approval.grant", keyed.clone(), &page(site))
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidArgument
            );
        }
        let mut projection = grant(json!({ "op": "flag", "flag": "publish" }));
        projection["change"]["key"] = json!(site);
        call(&mut approvals, "approval.grant", projection, &shell()).unwrap();
        // The swarm thread's claim (swarm_addBatch's record), as the store
        // writes it.
        let batch = "1a".repeat(32);
        approvals
            .grants
            .write::<SwarmStore, _>(|store| {
                store.record_storage_batch(
                    site,
                    &batch,
                    Some("wss://relay.example"),
                    CLOCKS.wall_ms,
                )
            })
            .unwrap();
        // Another page revokes only its own; the chrome narrows any: the
        // grant and the rule go, the claim stays.
        assert_eq!(
            call(
                &mut approvals,
                "approval.revoke",
                revoke(site, json!("storage")),
                &page(other)
            )
            .unwrap_err()
            .code,
            ErrorCode::Forbidden
        );
        call(
            &mut approvals,
            "approval.revoke",
            revoke(site, json!("storage")),
            &Context::chrome(),
        )
        .unwrap();
        {
            let store = approvals.grants.view::<SwarmStore>(CLOCKS.wall_ms / 1000);
            assert!(!store.has_storage(site));
            assert!(!store.flag(site, SwarmFlag::Storage));
            assert!(store.flag(site, SwarmFlag::Publish));
            assert_eq!(
                store.storage_batch_origin(&batch).map(|key| key.as_str()),
                Some(site)
            );
        }
        // A page turns its own rule off, and grants again: the claim is
        // listed again.
        call(&mut approvals, "approval.grant", storage(), &page(site)).unwrap();
        call(&mut approvals, "approval.grant", rule(), &page(site)).unwrap();
        call(
            &mut approvals,
            "approval.revoke",
            revoke(site, json!({ "flag": "storage" })),
            &page(site),
        )
        .unwrap();
        {
            let store = approvals.grants.view::<SwarmStore>(CLOCKS.wall_ms / 1000);
            assert!(store.has_storage(site));
            assert!(!store.flag(site, SwarmFlag::Storage));
            assert_eq!(store.storage_batches(site).unwrap().len(), 1);
        }
        // A connect over the live entry: the claim back, the grant not.
        let reply = call(
            &mut approvals,
            "approval.grant",
            grant(json!({ "op": "connect" })),
            &page(site),
        )
        .unwrap();
        assert_eq!(
            reply["grant"]["storage"],
            json!({ "batches": { batch.clone(): { "relay": "wss://relay.example", "addedAt": CLOCKS.wall_ms } } })
        );
        // The user's changes that found their entry, in order: not the
        // grant before the connect, nor another page's refused revoke, nor
        // main's `publish` projection. Each carries the ledger's number
        // when it stood (D17's `since`): the user's widenings are numbered
        // too (Codex's eighth review of #704), as are the chrome's revoke
        // and the page's rule off; those two took access away (`narrowed`,
        // as the store classes the write), the grants didn't.
        let reported = |(projection, since, narrowed)| SwarmChange {
            key: site.to_owned(),
            projection,
            since,
            narrowed,
        };
        let grant = Projection::StorageGrant;
        let rule = Projection::AutoApprove(Capability::Storage);
        assert_eq!(
            approvals.take_swarm_changes(),
            [
                (grant, 3, false),
                (rule, 4, false),
                (grant, 5, true),
                (grant, 6, false),
                (rule, 7, false),
                (rule, 8, true)
            ]
            .into_iter()
            .map(reported)
            .collect::<Vec<_>>()
        );
    }

    /// Design 0015: while the swarm thread finds the feed store or the
    /// manifest store unread, a user's Swarm permission change that a
    /// detach would follow (a revoke, a page's rule) is refused, `storage`
    /// with the store named: nothing is written, nothing reported, and the
    /// swarm thread is asked to read the store again. What no detach
    /// follows goes on: a page's connect, main's own projections. Once the
    /// store reads, the same change is made and reported.
    #[test]
    fn a_users_swarm_change_waits_for_the_swarm_stores() {
        let dir = tempfile::tempdir().unwrap();
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Swarm],
            CLOCKS.wall_ms,
        );
        let site = "https://app.example";
        let page = Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: site.into(),
                top_origin: site.into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        };
        let grant = |change: Value| json!({ "store": "swarm", "change": change });
        let revoke = |what: Value| json!({ "store": "swarm", "key": site, "what": what });
        let connect = grant(json!({ "op": "connect" }));
        approvals
            .request(1, "approval.grant", &connect, &page, CLOCKS)
            .unwrap();
        let flags = approvals.grants.swarm_stores_unread().clone();
        for (unread, store) in [("feeds", "swarm_feeds"), ("manifests", "swarm_manifests")] {
            flags.set_feeds(unread == "feeds");
            flags.set_manifests(unread == "manifests");
            for (params, context, method) in [
                (revoke(json!("grant")), Context::chrome(), "approval.revoke"),
                (
                    grant(json!({ "op": "flag", "flag": "publish" })),
                    page.clone(),
                    "approval.grant",
                ),
            ] {
                let error = approvals
                    .request(1, method, &params, &context, CLOCKS)
                    .unwrap_err();
                assert_eq!(error.code, ErrorCode::Storage, "{unread}");
                assert_eq!(error.data, Some(json!({ "store": store })), "{unread}");
                assert!(approvals.take_swarm_changes().is_empty());
                assert!(approvals.take_swarm_reread(), "{unread}");
                assert!(!approvals.take_swarm_reread());
            }
            let store = approvals.grants.view::<SwarmStore>(0);
            assert!(store.entry(site).is_some(), "{unread}");
            assert!(!store.flag(site, SwarmFlag::Publish), "{unread}");
            drop(store);
            // No detach follows a page's connect or main's projection.
            approvals
                .request(1, "approval.grant", &connect, &page, CLOCKS)
                .unwrap();
            let keyed = json!({ "store": "swarm", "change": { "op": "flag", "flag": "signing", "key": site } });
            approvals
                .request(1, "approval.grant", &keyed, &shell(), CLOCKS)
                .unwrap();
            assert!(!approvals.take_swarm_reread());
        }
        flags.set_manifests(false);
        approvals
            .request(
                1,
                "approval.revoke",
                &revoke(json!("grant")),
                &Context::chrome(),
                CLOCKS,
            )
            .unwrap();
        assert_eq!(
            approvals.take_swarm_changes(),
            [SwarmChange {
                key: site.to_owned(),
                projection: Projection::Connection,
                // Its own number in #704's ledger (which starts at 1),
                // after the page's three connects, two made while a store
                // was unread.
                since: 5,
                narrowed: true,
            }]
        );
        assert!(approvals.grants.view::<SwarmStore>(0).entry(site).is_none());
    }

    /// Seventh look: a page's messaging and storage grants, each alone,
    /// while the swarm thread finds the manifest store unread, are refused
    /// (`storage`, `swarm_manifests`) with `swarm-permissions.json`'s bytes
    /// unchanged; and before the thread's first load has said how the
    /// stores read, a revoke is refused too (the stores pending). Once
    /// published and read, the grant is made and reported.
    #[test]
    fn swarm_grants_wait_for_the_stores_and_their_first_load() {
        let dir = tempfile::tempdir().unwrap();
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Swarm],
            CLOCKS.wall_ms,
        );
        let site = "https://app.example";
        let page = Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: site.into(),
                top_origin: site.into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        };
        let grant = |op: &str| json!({ "store": "swarm", "change": { "op": op } });
        approvals
            .request(1, "approval.grant", &grant("connect"), &page, CLOCKS)
            .unwrap();
        let file = dir.path().join("swarm-permissions.json");
        let bytes = std::fs::read(&file).unwrap();
        let flags = approvals.grants.swarm_stores_unread().clone();
        flags.set_manifests(true);
        for op in ["messaging", "storage"] {
            let error = approvals
                .request(1, "approval.grant", &grant(op), &page, CLOCKS)
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::Storage, "{op}");
            assert_eq!(
                error.data,
                Some(json!({ "store": "swarm_manifests" })),
                "{op}"
            );
            assert_eq!(std::fs::read(&file).unwrap(), bytes, "{op}");
            assert!(approvals.take_swarm_changes().is_empty());
            assert!(approvals.take_swarm_reread());
        }
        flags.set_manifests(false);
        flags.set_pending();
        let revoke = json!({ "store": "swarm", "key": site, "what": "grant" });
        let error = approvals
            .request(1, "approval.revoke", &revoke, &Context::chrome(), CLOCKS)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Storage);
        assert_eq!(error.message, crate::grants::STORES_PENDING);
        assert_eq!(error.data, Some(json!({ "store": "swarm_feeds" })));
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
        flags.published();
        approvals
            .request(1, "approval.grant", &grant("messaging"), &page, CLOCKS)
            .unwrap();
        assert_eq!(
            approvals.take_swarm_changes(),
            [SwarmChange {
                key: site.to_owned(),
                projection: Projection::MessagingGrant,
                // Its own number in #704's ledger (which starts at 1),
                // after the page's connect.
                since: 3,
                narrowed: false,
            }]
        );
        assert_ne!(std::fs::read(&file).unwrap(), bytes);
    }

    /// D17: the Swarm grant writes that report a user's change to the swarm
    /// thread, as `swarm-permissions.js` notifies `onManifestMutation`: a
    /// page's rule and messaging grant, the chrome's (or a page's) revoke,
    /// rule off and messaging revoke, each for a site that had its entry
    /// (the messaging revoke, its grant). A connect, main's own writes
    /// (`shell`: a manifest's projection) and a change that found nothing
    /// report nothing. Each carries the ledger's number when it stood: the
    /// user's changes are numbered there as they stand, every narrowing
    /// and connect, main's too (D17), and its detach looks past a connect
    /// numbered after it. Each says whether it took access away.
    #[test]
    fn a_users_swarm_grant_change_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Swarm],
            CLOCKS.wall_ms,
        );
        let site = "https://app.example";
        let page = Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: site.into(),
                top_origin: site.into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        };
        let mut run = |method: &str, params: Value, context: &Context| {
            approvals
                .request(1, method, &params, context, CLOCKS)
                .unwrap();
            approvals.take_swarm_changes()
        };
        let change = |projection, since, narrowed| {
            vec![SwarmChange {
                key: site.to_owned(),
                projection,
                since,
                narrowed,
            }]
        };
        let grant = |change: Value| json!({ "store": "swarm", "change": change });
        let revoke = |what: Value| json!({ "store": "swarm", "key": site, "what": what });
        let publish = Projection::AutoApprove(Capability::Publish);
        // Nothing to change yet: a revoke and a page's rule find no entry.
        assert!(
            run(
                "approval.revoke",
                revoke(json!("grant")),
                &Context::chrome()
            )
            .is_empty()
        );
        assert!(
            run(
                "approval.grant",
                grant(json!({ "op": "flag", "flag": "publish" })),
                &page
            )
            .is_empty()
        );
        // A page's connect reports nothing; its rule and messaging grant do.
        // Each user's change is numbered in turn, whether or not it found
        // its entry (D17's `since`, its own number), after the connects.
        assert!(run("approval.grant", grant(json!({ "op": "connect" })), &page).is_empty());
        assert_eq!(
            run(
                "approval.grant",
                grant(json!({ "op": "flag", "flag": "publish" })),
                &page
            ),
            change(publish, 3, false)
        );
        assert_eq!(
            run("approval.grant", grant(json!({ "op": "messaging" })), &page),
            change(Projection::MessagingGrant, 4, false)
        );
        // Main's own writes are a manifest's projections.
        let keyed = |mut change: Value| {
            change["key"] = json!(site);
            grant(change)
        };
        assert!(
            run(
                "approval.grant",
                keyed(json!({ "op": "flag", "flag": "signing" })),
                &shell()
            )
            .is_empty()
        );
        assert!(
            run(
                "approval.revoke",
                revoke(json!({ "flag": "signing" })),
                &shell()
            )
            .is_empty()
        );
        // The chrome's narrowings, numbered after main's rule off (2).
        assert_eq!(
            run(
                "approval.revoke",
                revoke(json!({ "flag": "publish" })),
                &Context::chrome()
            ),
            change(publish, 6, true)
        );
        assert_eq!(
            run(
                "approval.revoke",
                revoke(json!("messaging")),
                &Context::chrome()
            ),
            change(Projection::MessagingGrant, 7, true)
        );
        // The messaging grant gone, its revoke finds nothing.
        assert!(
            run(
                "approval.revoke",
                revoke(json!("messaging")),
                &Context::chrome()
            )
            .is_empty()
        );
        assert_eq!(
            run("approval.revoke", revoke(json!("grant")), &page),
            change(Projection::Connection, 8, true)
        );
        // Main's revoke of a connection is a manifest's projection.
        run("approval.grant", grant(json!({ "op": "connect" })), &page);
        assert!(run("approval.revoke", revoke(json!("grant")), &shell()).is_empty());
        run("approval.grant", grant(json!({ "op": "connect" })), &page);
        // A write that fails: a directory stands where the file is renamed
        // to. A widening isn't made and reports nothing (the reference's
        // write rejected); a narrowing stands in memory, unsaved, and
        // reports (main's write resolved with a warning).
        let file = dir.path().join("swarm-permissions.json");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        std::fs::write(file.join("in-the-way"), b"").unwrap();
        let failing =
            |approvals: &mut Approvals, method: &str, params: Value, context: &Context| {
                let error = approvals
                    .request(1, method, &params, context, CLOCKS)
                    .unwrap_err();
                assert_eq!(error.code, ErrorCode::Storage, "{method}");
                (
                    error.data.unwrap()["applied"].clone(),
                    approvals.take_swarm_changes(),
                )
            };
        let flag = json!({ "store": "swarm", "change": { "op": "flag", "flag": "feeds" } });
        assert_eq!(
            failing(&mut approvals, "approval.grant", flag, &page),
            (json!(false), Vec::new())
        );
        let gone = json!({ "store": "swarm", "key": site, "what": "grant" });
        assert_eq!(
            failing(&mut approvals, "approval.revoke", gone, &Context::chrome()),
            (json!(true), change(Projection::Connection, 12, true))
        );
        // Each revoke took the site's number with its entry, the one whose
        // write failed too: it stands in memory.
        assert_eq!(approvals.grants.swarm_connects().len(), 0);
    }

    /// A device send's receipt presented while the moved dApp file is
    /// unread: the rule can't be saved (`not_saved`), and the receipt isn't
    /// taken, so the page presents it again once the file reads, and its
    /// rule is written then.
    #[test]
    fn a_receipt_presented_while_the_dapp_file_is_unread_stays() {
        let site = "https://app.example";
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("dapp-permissions.json");
        let mut seeded = Approvals::new();
        seeded.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Dapp],
            CLOCKS.wall_ms,
        );
        assert!(seeded.page_connect(site, 0, 100, CLOCKS.wall_ms));
        let Some(held) = crate::unreadable::Unreadable::make(&file) else {
            return;
        };
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Dapp],
            CLOCKS.wall_ms,
        );
        assert!(approvals.grants.unread(StoreKind::Dapp));
        let document = Document {
            origin: site.to_owned(),
            frame: 1,
            navigation: 1,
        };
        let id = approvals
            .receipts
            .record(
                Receipt {
                    document,
                    account: 0,
                    rule: ProposedRule {
                        to: Some([0x22; 20]),
                        selector: Some([0x09, 0x5e, 0xa7, 0xb3]),
                        chain_id: Some(100),
                        value: U256::from_u64(3),
                    },
                },
                CLOCKS.vault_ms,
                &mut OsRng,
            )
            .unwrap();
        let page = Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: site.into(),
                top_origin: site.into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        };
        let params = json!({ "receipt": id.to_text().as_str() });
        let present = |approvals: &mut Approvals| {
            reply(
                &approvals
                    .request(1, "approval.remember", &params, &page, CLOCKS)
                    .unwrap(),
            )["result"]
                .clone()
        };
        assert_eq!(
            present(&mut approvals),
            json!({ "rule": { "added": false, "reason": "not_saved" } })
        );
        assert_eq!(approvals.receipts.len(), 1, "the receipt stays");
        drop(held);
        assert_eq!(
            present(&mut approvals),
            json!({ "rule": { "added": true } })
        );
        assert!(approvals.receipts.is_empty());
    }

    /// "Always allow" on a page's signature while the moved dApp file is
    /// unread isn't saved, and says so; once the file reads, it is.
    #[test]
    fn always_allow_while_the_dapp_file_is_unread_says_not_saved() {
        let site = "https://app.example";
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("dapp-permissions.json");
        let mut seeded = Approvals::new();
        seeded.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Dapp],
            CLOCKS.wall_ms,
        );
        assert!(seeded.page_connect(site, 0, 100, CLOCKS.wall_ms));
        let Some(held) = crate::unreadable::Unreadable::make(&file) else {
            return;
        };
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Dapp],
            CLOCKS.wall_ms,
        );
        assert_eq!(
            approvals.page_allow_signing(site, 0, CLOCKS.wall_ms),
            Err("not_saved")
        );
        drop(held);
        assert_eq!(
            approvals.page_allow_signing(site, 0, CLOCKS.wall_ms),
            Ok(())
        );
        assert_eq!(
            approvals.page_allow_signing(site, 1, CLOCKS.wall_ms),
            Err("not_exposed")
        );
    }
}
