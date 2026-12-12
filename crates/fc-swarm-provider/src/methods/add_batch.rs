//! `swarm_addBatch`'s description before its prompt (freedom-browser main's
//! #1416: storage-service.js's `describeAddBatch`, as main's
//! `swarm:describe-storage-batch` handler gives it; the core's
//! `swarm.describe`, design 0015's amendment "an add's description").
//!
//! In main's order:
//! 1. **The storage grant**, else 4100 `storage_not_granted`, as main's
//!    handler refuses it: whether a batch is the node's says which address
//!    the node wallet is, which is what the grant gates.
//! 2. **The site's turn** among its adds and their descriptions: one at a
//!    time per site (deviation `storage-describe-serial`).
//! 3. **The params:** only `batchId` and `relay` (`unsupported_option`), a
//!    batch ID of 64 hex digits with or without `0x` (`invalid_batch_id`),
//!    and a relay WHATWG's URL reads as `wss://…/chunks/stream`, or `ws:`
//!    on a loopback host, with no query, fragment or user info
//!    (`invalid_relay`); its `href` is what the add binds.
//! 4. **The owner:** the vault's Bee wallet, as Ant's `/addresses` reports
//!    it (`getStorageOwner`).
//! 5. **The batch on chain:** Gnosis's PostageStamp `batches(id)`, then
//!    `remainingBalance(id)` and `lastPrice()`, each one of the core's own
//!    chain reads ([`crate::machine::Need::Chain`]): a zero owner is
//!    `batch_not_found`, another owner `not_batch_owner`, no balance
//!    `batch_expired`. The expiry is the balance over today's price, in
//!    blocks of 5 s; `verified` only when all three reads were. A read
//!    that fails gives the router's text; return data ethers refuses gives
//!    one fixed text (deviation `chain-reply-text`).
//! 6. **The claim check** (`checkBatchClaim`): a batch this site claims is
//!    a re-add (`addedBefore`); another site's claim, live or parked, is
//!    `batch_in_use`. Otherwise Ant's `/health` must report its wallet scan
//!    done (or, with no scan reported, a version that doesn't rediscover
//!    unreported batches), and a batch its raw `/stamps` lists is the
//!    node's: `batch_in_use`.
//!
//! The description goes to main, never to the page: main's add prompt
//! shows it, and a refusal is the page's error.

use fc_json::{JsString, JsValue};

use crate::ReplyError;
use crate::json::{Reader, Token};
use crate::machine::node::Failed;
use crate::machine::{
    AskId, ChainAnswer, Cx, EthCall, Event, Failure, NodeCall, Outcome, SignKey, Step, World, done,
    fail,
};
use crate::methods::storage::{self, unavailable};
use crate::stores::history::iso_string;
use crate::value::Value;

/// Gnosis's chain ID.
pub const GNOSIS_CHAIN_ID: u64 = 100;

/// storage-service.js's `POSTAGE_STAMP`.
pub const POSTAGE_STAMP: [u8; 20] = [
    0x45, 0xa1, 0x50, 0x23, 0x82, 0x54, 0x1c, 0xd6, 0x10, 0xcc, 0x90, 0x68, 0xe8, 0x87, 0x27, 0x42,
    0x6b, 0x69, 0x62, 0x93,
];

/// Seconds per Gnosis block, as main counts a batch's time left.
const BLOCK_SECONDS: u64 = 5;

/// The text for return data ethers refuses to decode (deviation
/// `chain-reply-text`): main shows ethers' own error, which names the data
/// and ethers' version.
pub const UNDECODED_TEXT: &str = "the reply could not be decoded";

const BATCH_IN_USE_MESSAGE: &str = "The node already holds this batch";
const REDISCOVERY_MESSAGE: &str =
    "The node is still finding the storage its wallet owns; try again in a few minutes";

/// `invalid(reason, message)`: -32602 with its reason.
fn invalid(reason: &str, message: &str) -> Failure {
    Failure::invalid_params(message, reason)
}

/// The function selectors main's `Interface` encodes.
const BATCHES: [u8; 4] = [0xc8, 0x1e, 0x25, 0xab];
const REMAINING_BALANCE: [u8; 4] = [0xd7, 0x1b, 0xa7, 0xc4];
const LAST_PRICE: [u8; 4] = [0x05, 0x3f, 0x14, 0xda];

fn eth_call(selector: [u8; 4], id: Option<&[u8; 32]>) -> EthCall {
    let mut data = selector.to_vec();
    if let Some(id) = id {
        data.extend_from_slice(id);
    }
    EthCall {
        chain_id: GNOSIS_CHAIN_ID,
        to: POSTAGE_STAMP,
        data,
    }
}

// --- the params --------------------------------------------------------------

/// What `describeAddBatch` takes from the page's params.
#[derive(Debug, Clone, PartialEq)]
pub struct AddParams {
    /// The batch, 32 bytes.
    pub batch: [u8; 32],
    /// The relay's `href`, or none.
    pub relay: Option<String>,
}

/// The params' own keys as `Object.keys(params || {})` gives them, as far
/// as the check reads them: an object's, or the first index of a string or
/// an array (which is never `batchId` or `relay`).
fn own_keys(params: &Value) -> Vec<JsString> {
    if !params.truthy() {
        return Vec::new();
    }
    match params {
        Value::Object(members) => members.iter().map(|(k, _)| k.clone()).collect(),
        Value::String(_) => vec![JsString::from("0")],
        Value::Array(items) if !items.is_empty() => vec![JsString::from("0")],
        // A Buffer's or a Uint8Array's indices, `{ type, data }`'s `type`
        // first.
        other => other.first_key().into_iter().collect(),
    }
}

/// `describeAddBatch`'s checks of the params, in its order.
pub fn add_params(params: &Value) -> Result<AddParams, Failure> {
    for key in own_keys(params) {
        if key != "batchId" && key != "relay" {
            let message = crate::js::concat(&[
                &JsString::from("unknown parameter \""),
                &key,
                &JsString::from("\""),
            ]);
            return Err(Failure::invalid_params_with(
                message,
                "unsupported_option",
                vec![("option", Value::String(key))],
            ));
        }
    }
    let batch = normalize_batch_id(params.get("batchId"))
        .ok_or_else(|| invalid("invalid_batch_id", "batchId must be 64 hex characters"))?;
    let relay = validate_relay(params.get("relay"))?;
    Ok(AddParams { batch, relay })
}

/// `normalizeBatchId`: a string `/^(0x)?[0-9a-fA-F]{64}$/`, its bytes.
fn normalize_batch_id(value: &Value) -> Option<[u8; 32]> {
    let text = value.as_js_string()?;
    if !text.is_well_formed() {
        return None;
    }
    let text = text.as_str();
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    crate::chunks::unhex::<32>(digits)
}

/// `isLoopbackHost(hostname)` (siwe-auth/challenge.js).
fn is_loopback_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost") || host == "127.0.0.1" || host == "[::1]"
}

/// `validateRelay(relay)`: none, or a relay WHATWG's URL reads as an
/// endpoint the storage extension takes, its `href`.
pub fn validate_relay(relay: &Value) -> Result<Option<String>, Failure> {
    if relay.is_nullish() {
        return Ok(None);
    }
    let Some(text) = relay.as_js_string() else {
        return Err(invalid("invalid_relay", "relay must be a string"));
    };
    // `new URL(relay)` reads the string as a USVString: each lone
    // surrogate is U+FFFD, as `as_str` holds it.
    let Ok(url) = url::Url::parse(text.as_str()) else {
        return Err(invalid("invalid_relay", "relay is not a URL"));
    };
    let loopback = url.host_str().is_some_and(is_loopback_host);
    if url.scheme() != "wss" && !(url.scheme() == "ws" && loopback) {
        return Err(invalid("invalid_relay", "relay must be a wss:// URL"));
    }
    if !url.path().ends_with("/chunks/stream")
        || url.query().is_some_and(|q| !q.is_empty())
        || url.fragment().is_some_and(|f| !f.is_empty())
        || !url.username().is_empty()
        || url.password().is_some_and(|p| !p.is_empty())
    {
        return Err(invalid(
            "invalid_relay",
            "relay must be a …/chunks/stream endpoint",
        ));
    }
    Ok(Some(url.as_str().to_owned()))
}

/// `new URL(href).host`: the host and a port that isn't the default.
fn relay_host(href: &str) -> Option<String> {
    let url = url::Url::parse(href).ok()?;
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

// --- the chain's answers -------------------------------------------------------

/// `batches(id)` as ethers decodes it: `(address owner, uint8 depth, uint8
/// bucketDepth, bool immutableFlag, …)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OnChain {
    owner: [u8; 20],
    depth: u8,
    bucket_depth: u8,
    immutable: bool,
}

/// The return data's 32-byte words, as ethers reads them: a whole number
/// of words, at least `need`; extra words are ignored.
fn words(data: &[u8], need: usize) -> Option<Vec<&[u8]>> {
    if data.is_empty() || !data.len().is_multiple_of(32) || data.len() / 32 < need {
        return None;
    }
    Some(data.chunks(32).collect())
}

fn decode_batches(data: &[u8]) -> Option<OnChain> {
    let w = words(data, 6)?;
    let (owner_word, depth, bucket, flag) = (w[0], w[1], w[2], w[3]);
    // An address word with any of its top 12 bytes set: ethers refuses it.
    if owner_word[..12].iter().any(|b| *b != 0) {
        return None;
    }
    let mut owner = [0u8; 20];
    owner.copy_from_slice(&owner_word[12..]);
    Some(OnChain {
        owner,
        // A uint8 is the word masked to its low byte.
        depth: depth[31],
        bucket_depth: bucket[31],
        // A bool is the whole word read as a number: true unless zero.
        immutable: flag.iter().any(|b| *b != 0),
    })
}

/// A uint256, as four 64-bit limbs, least significant first.
type U256 = [u64; 4];

fn decode_u256(data: &[u8]) -> Option<U256> {
    let w = words(data, 1)?;
    let mut out = [0u64; 4];
    for (i, limb) in out.iter_mut().enumerate() {
        let at = 32 - 8 * (i + 1);
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&w[0][at..at + 8]);
        *limb = u64::from_be_bytes(bytes);
    }
    Some(out)
}

/// `lastPrice()`'s uint64: the word masked to its low 8 bytes.
fn decode_price(data: &[u8]) -> Option<u64> {
    decode_u256(data).map(|limbs| limbs[0])
}

/// `Number((remaining / price) * 5n)`: the time left in seconds, as the
/// nearest double, ties to even.
fn ttl_seconds(remaining: &U256, price: u64) -> f64 {
    if price == 0 {
        return 0.0;
    }
    // Long division by the price, most significant limb first.
    let mut quotient = [0u64; 4];
    let mut rest: u128 = 0;
    for i in (0..4).rev() {
        let current = (rest << 64) | u128::from(remaining[i]);
        let q = current / u128::from(price);
        rest = current % u128::from(price);
        // `current < price << 64`, so the quotient fits a limb.
        quotient[i] = u64::try_from(q).unwrap_or(u64::MAX);
    }
    // Times the block's seconds, into a fifth limb.
    let mut product = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let p = u128::from(quotient[i]) * u128::from(BLOCK_SECONDS) + carry;
        product[i] = p as u64;
        carry = p >> 64;
    }
    product[4] = carry as u64;
    nearest_f64(&product)
}

/// A non-negative integer of five 64-bit limbs as the nearest double,
/// ties to even (ECMAScript's `Number` of a BigInt).
fn nearest_f64(limbs: &[u64; 5]) -> f64 {
    let Some(top) = limbs.iter().rposition(|l| *l != 0) else {
        return 0.0;
    };
    let bits = 64 * top + (64 - limbs[top].leading_zeros() as usize);
    if bits <= 64 {
        return limbs[0] as f64;
    }
    // The 64 bits below and at the most significant one, and whether any
    // bit below them is set.
    let shift = bits - 64;
    let bit = |n: usize| (limbs[n / 64] >> (n % 64)) & 1;
    let mut head: u64 = 0;
    for n in (shift..bits).rev() {
        head = (head << 1) | bit(n);
    }
    let sticky = (0..shift).any(|n| bit(n) == 1);
    // Round the 64-bit head to 53 bits, ties to even, the sticky bit
    // breaking a tie upward.
    let dropped = head & 0x7ff;
    let mut mantissa = head >> 11;
    let half = 0x400;
    if dropped > half || (dropped == half && (sticky || mantissa & 1 == 1)) {
        mantissa += 1;
    }
    let exponent = i32::try_from(shift + 11).unwrap_or(i32::MAX);
    (mantissa as f64) * 2f64.powi(exponent)
}

// --- Ant's answers -------------------------------------------------------------

/// What main's `antRequest` keeps of `/health`: `data.message`, the chain
/// bridge's capability redacted from it ([`storage::ant_message`]),
/// `data.walletScan` (whether an object that isn't an array, and its
/// `state` where a string) and `data.version` where a string.
#[derive(Debug, Default)]
struct Health {
    message: Option<JsString>,
    /// `parseWalletScan(walletScan)`: `None` for no scan; else its state.
    scan: Option<Option<JsString>>,
    version: Option<JsString>,
}

fn read_health(body: &[u8]) -> Health {
    let mut health = health_members(crate::js::strip_bom(body)).unwrap_or_default();
    health.message = health.message.map(|text| storage::ant_message(&text));
    health
}

fn health_members(text: &[u8]) -> Result<Health, ReplyError> {
    let mut out = Health::default();
    if text.is_empty() {
        return Ok(out);
    }
    let mut r = Reader::new(text);
    let root = r.token()?;
    if root != Token::Object {
        r.skip(root)?;
        r.finish()?;
        return Ok(out);
    }
    while let Some(key) = r.next_key()? {
        let token = r.token()?;
        // A repeated key: the last value is the one `JSON.parse` keeps.
        if key.is("message") || key.is("version") {
            let value = match token {
                Token::String(raw) => Some(raw.decode()),
                other => {
                    r.skip(other)?;
                    None
                }
            };
            if key.is("message") {
                out.message = value;
            } else {
                out.version = value;
            }
        } else if key.is("walletScan") {
            out.scan = match token {
                Token::Object => {
                    let mut state = None;
                    while let Some(inner) = r.next_key()? {
                        let token = r.token()?;
                        if inner.is("state") {
                            state = match token {
                                Token::String(raw) => Some(raw.decode()),
                                other => {
                                    r.skip(other)?;
                                    None
                                }
                            };
                        } else {
                            r.skip(token)?;
                        }
                    }
                    Some(state)
                }
                other => {
                    r.skip(other)?;
                    None
                }
            };
        } else {
            r.skip(token)?;
        }
    }
    r.finish()?;
    Ok(out)
}

/// `scan ? !isWalletScanFinished(scan) : mayRediscoverUnreported(version)`:
/// whether the node may still be finding the batches its wallet owns.
fn still_scanning(health: &Health) -> bool {
    match &health.scan {
        Some(state) => !state
            .as_ref()
            .is_some_and(|s| *s == "done" || *s == "confirming"),
        None => health.version.as_ref().is_some_and(may_rediscover),
    }
}

/// ant-wallet-scan.js's `mayRediscoverUnreported(version)`: an antd whose
/// version names no release, or 0.5.58.
fn may_rediscover(version: &JsString) -> bool {
    let trimmed = crate::js::trim(version);
    let text = trimmed.as_str();
    let Some(rest) = text.strip_prefix("antd/") else {
        return false;
    };
    let rest = rest.strip_prefix('v').unwrap_or(rest);
    // `(\S*)`: up to the first whitespace (a lone surrogate isn't any).
    let word: String = rest
        .chars()
        .take_while(|c| !crate::js::is_js_whitespace(*c))
        .collect();
    // `/^(\d+)\.(\d+)\.(\d+)/`.
    let mut parts = word.splitn(3, '.');
    let number = |part: Option<&str>, whole: bool| -> Option<String> {
        let part = part?;
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() || (whole && digits.len() != part.len()) {
            return None;
        }
        Some(digits)
    };
    let (major, minor, patch) = (
        number(parts.next(), true),
        number(parts.next(), true),
        number(parts.next(), false),
    );
    match (major, minor, patch) {
        (Some(major), Some(minor), Some(patch)) => major == "0" && minor == "5" && patch == "58",
        _ => true,
    }
}

/// Whether Ant's raw `/stamps` (main's `antRequest`, `JSON.parse` of the
/// text) lists `batch`: `Some(true)` or `Some(false)`, `None` when the
/// answer has no `stamps` list, or the text `String()` throws for a batch
/// ID before a match.
enum Listing {
    Holds(bool),
    NoList,
    Throws(JsString),
}

fn read_listing(body: &[u8], batch: &str) -> Listing {
    let text = crate::js::strip_bom(body);
    listing(text, batch).unwrap_or(Listing::NoList)
}

fn listing(text: &[u8], batch: &str) -> Result<Listing, ReplyError> {
    if text.is_empty() {
        return Ok(Listing::NoList);
    }
    let mut r = Reader::new(text);
    let root = r.token()?;
    if root != Token::Object {
        r.skip(root)?;
        r.finish()?;
        return Ok(Listing::NoList);
    }
    let mut out = Listing::NoList;
    while let Some(key) = r.next_key()? {
        let token = r.token()?;
        if !key.is("stamps") {
            r.skip(token)?;
            continue;
        }
        // A repeated key: the last value is the one `JSON.parse` keeps.
        if token != Token::Array {
            r.skip(token)?;
            out = Listing::NoList;
            continue;
        }
        let mut found: Option<Listing> = None;
        while r.next_element()? {
            let element = r.token()?;
            if element != Token::Object {
                // `s?.batchID` of a value that isn't an object: undefined.
                r.skip(element)?;
                continue;
            }
            let mut id: Option<Result<JsString, JsString>> = None;
            while let Some(member) = r.next_key()? {
                if !member.is("batchID") {
                    r.skip_value()?;
                    continue;
                }
                let start = r.position();
                let value = r.token()?;
                id = Some(match value {
                    Token::String(raw) => Ok(raw.decode()),
                    Token::Number(n) => Ok(JsString::from(fc_json::number_to_string(n))),
                    Token::Bool(b) => Ok(JsString::from(if b { "true" } else { "false" })),
                    // `value ?? ''`.
                    Token::Null => Ok(JsString::from("")),
                    container => {
                        r.skip(container)?;
                        let end = r.position();
                        let raw = text.get(start..end).unwrap_or_default();
                        let parsed = std::str::from_utf8(raw)
                            .ok()
                            .and_then(|t| fc_json::parse(t.trim()).ok())
                            .unwrap_or(JsValue::Undefined);
                        parsed
                            .js_string()
                            .map(JsString::from)
                            .map_err(|_| JsString::from("Cannot convert object to primitive value"))
                    }
                });
            }
            if found.is_some() {
                continue;
            }
            match id {
                Some(Ok(id)) if stamp_key(&id) == batch => found = Some(Listing::Holds(true)),
                Some(Err(text)) => found = Some(Listing::Throws(text)),
                _ => {}
            }
        }
        out = found.unwrap_or(Listing::Holds(false));
    }
    r.finish()?;
    Ok(out)
}

/// `stampKey(value)`: trimmed, without `0x`, lowercased.
fn stamp_key(id: &JsString) -> String {
    let trimmed = crate::js::trim(id);
    let text = trimmed.as_str();
    let bare = match text.as_bytes() {
        [b'0', b'x' | b'X', ..] => &text[2..],
        _ => text,
    };
    bare.to_lowercase()
}

// --- the machine ---------------------------------------------------------------

/// What the description has read so far.
struct Read {
    params: AddParams,
    owner: [u8; 20],
}

/// The chain's three answers, as they come.
struct Chain {
    batch: OnChain,
    verified: bool,
    remaining: Option<Result<ChainAnswer, JsString>>,
}

enum Stage {
    Turn(AskId),
    Vault(AskId, AddParams),
    Addresses(AskId, AddParams, [u8; 20]),
    Batch(AskId, Read),
    Remaining(AskId, Read, Chain),
    Price(AskId, Read, Chain),
    Health(AskId, Description),
    Listing(AskId, Description),
    Gone,
}

/// The description main's prompt shows.
struct Description {
    batch: [u8; 32],
    owner: [u8; 20],
    on_chain: OnChain,
    expires: Option<String>,
    relay: Option<String>,
    verified: bool,
    added_before: bool,
}

impl Description {
    fn value(&self) -> Value {
        let relay_host = self.relay.as_deref().and_then(relay_host);
        Value::object([
            ("batchId", Value::str(&crate::chunks::hex(&self.batch))),
            ("owner", Value::str(&fc_evm::checksum_address(&self.owner))),
            ("depth", Value::int(u64::from(self.on_chain.depth))),
            (
                "bucketDepth",
                Value::int(u64::from(self.on_chain.bucket_depth)),
            ),
            ("immutable", Value::Bool(self.on_chain.immutable)),
            (
                "capacityBytes",
                Value::Number(
                    storage::usable_bytes_for_depth(f64::from(self.on_chain.depth)).unwrap_or(0.0),
                ),
            ),
            (
                "expiresAt",
                self.expires.as_deref().map_or(Value::Null, Value::str),
            ),
            (
                "relay",
                self.relay.as_deref().map_or(Value::Null, Value::str),
            ),
            (
                "relayHost",
                relay_host.as_deref().map_or(Value::Null, Value::str),
            ),
            ("verified", Value::Bool(self.verified)),
            ("addedBefore", Value::Bool(self.added_before)),
        ])
    }
}

/// `swarm.describe` of a `swarm_addBatch`.
pub(crate) struct Describe {
    params: Value,
    stage: Stage,
}

/// `Could not read the batch from Gnosis: …`, 4900 `node-not-ready`.
fn gnosis(text: &str) -> Failure {
    unavailable(
        "node-not-ready",
        format!("Could not read the batch from Gnosis: {text}"),
    )
}

/// A chain read's answer: its data, or the step's failure (the router's
/// text).
fn chain_answer(event: Event) -> Result<Result<ChainAnswer, JsString>, Failure> {
    match event {
        Event::Chain(answer) => Ok(answer),
        _ => Err(Failure::internal_error()),
    }
}

impl Describe {
    pub(crate) fn start<W: World>(cx: &mut Cx<'_, W>, params: &Value) -> Result<Self, Outcome> {
        if !cx.world.storage(cx.origin) {
            return Err(Failure {
                code: crate::machine::page::UNAUTHORIZED,
                message: JsString::from("The origin has no storage grant"),
                data: Some(Value::object([(
                    "reason",
                    Value::str("storage_not_granted"),
                )])),
            }
            .into());
        }
        Ok(Describe {
            params: params.clone(),
            stage: Stage::Turn(cx.storage_turn()),
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        match std::mem::replace(&mut self.stage, Stage::Gone) {
            Stage::Turn(asked) if asked == id => {
                if event != Event::Locked {
                    return fail(Failure::internal_error());
                }
                match add_params(&self.params) {
                    Ok(params) => {
                        self.stage = Stage::Vault(cx.owner(SignKey::BeeWallet), params);
                        Step::Wait
                    }
                    Err(failure) => fail(failure),
                }
            }
            Stage::Vault(asked, params) if asked == id => match event {
                Event::Owner(Ok(Some(owner))) => {
                    self.stage = Stage::Addresses(cx.whole(NodeCall::addresses()), params, owner);
                    Step::Wait
                }
                Event::Owner(Ok(None)) => fail(storage::vault_locked()),
                Event::Owner(Err(text)) => fail(Failure::internal(text)),
                _ => fail(Failure::internal_error()),
            },
            Stage::Addresses(asked, params, owner) if asked == id => {
                match storage::node_owner(&owner, event) {
                    Ok(Ok(_)) => {
                        let call = eth_call(BATCHES, Some(&params.batch));
                        self.stage = Stage::Batch(cx.chain(call), Read { params, owner });
                        Step::Wait
                    }
                    Ok(Err(failure)) | Err(failure) => fail(failure),
                }
            }
            Stage::Batch(asked, read) if asked == id => {
                let answer = match chain_answer(event) {
                    Ok(Ok(answer)) => answer,
                    Ok(Err(text)) => return fail(gnosis(text.as_str())),
                    Err(failure) => return fail(failure),
                };
                let Some(batch) = decode_batches(&answer.result) else {
                    return fail(gnosis(UNDECODED_TEXT));
                };
                if batch.owner == [0; 20] {
                    return fail(invalid("batch_not_found", "No such batch on chain"));
                }
                let call = eth_call(REMAINING_BALANCE, Some(&read.params.batch));
                let chain = Chain {
                    batch,
                    verified: answer.verified,
                    remaining: None,
                };
                self.stage = Stage::Remaining(cx.chain(call), read, chain);
                Step::Wait
            }
            Stage::Remaining(asked, read, mut chain) if asked == id => {
                // Both reads go at once in the reference: the price's goes
                // whatever the balance's answer.
                match chain_answer(event) {
                    Ok(answer) => chain.remaining = Some(answer),
                    Err(failure) => return fail(failure),
                }
                self.stage = Stage::Price(cx.chain(eth_call(LAST_PRICE, None)), read, chain);
                Step::Wait
            }
            Stage::Price(asked, read, chain) if asked == id => {
                let price = match chain_answer(event) {
                    Ok(answer) => answer,
                    Err(failure) => return fail(failure),
                };
                // `Promise.all`: the first failure in order is the one
                // thrown.
                let remaining = match chain.remaining {
                    Some(Ok(answer)) => answer,
                    Some(Err(text)) => return fail(gnosis(text.as_str())),
                    None => return fail(Failure::internal_error()),
                };
                let price = match price {
                    Ok(answer) => answer,
                    Err(text) => return fail(gnosis(text.as_str())),
                };
                let (Some(balance), Some(cost)) =
                    (decode_u256(&remaining.result), decode_price(&price.result))
                else {
                    return fail(gnosis(UNDECODED_TEXT));
                };
                let ttl = ttl_seconds(&balance, cost);
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "the clock's milliseconds are within 2^53, as Date.now() is"
                )]
                let now = cx.world.now() as f64;
                let expires = if ttl > 0.0 {
                    // `new Date(…).toISOString()`, which throws past what a
                    // Date holds.
                    match iso_string(now + ttl * 1000.0) {
                        Some(at) => Some(at),
                        None => return fail(gnosis("Invalid time value")),
                    }
                } else {
                    None
                };
                let verified = chain.verified && remaining.verified && price.verified;
                let funded = balance.iter().any(|limb| *limb != 0);
                if chain.batch.owner != read.owner {
                    return fail(invalid(
                        "not_batch_owner",
                        "The batch is owned by another address",
                    ));
                }
                if !funded {
                    return fail(invalid("batch_expired", "The batch's balance has run out"));
                }
                let mut description = Description {
                    batch: read.params.batch,
                    owner: read.owner,
                    on_chain: chain.batch,
                    expires,
                    relay: read.params.relay,
                    verified,
                    added_before: false,
                };
                // `checkBatchClaim`: the site's own claim, another's.
                let key = crate::chunks::hex(&description.batch);
                if let Some(claimant) = cx.world.storage_batch_origin(&key) {
                    if claimant != *cx.origin {
                        return fail(invalid("batch_in_use", BATCH_IN_USE_MESSAGE));
                    }
                    description.added_before = true;
                    return done(description.value());
                }
                self.stage = Stage::Health(cx.whole(NodeCall::health()), description);
                Step::Wait
            }
            Stage::Health(asked, description) if asked == id => {
                let reply = match event {
                    Event::Reply(reply) => reply,
                    Event::Failed(failed) => return fail(ant_failed(failed)),
                    _ => return fail(Failure::internal_error()),
                };
                let health = read_health(&reply.body);
                if !reply.ok() {
                    let message = match health.message {
                        Some(text) if !text.is_empty() => text,
                        _ => JsString::from("The node is not ready"),
                    };
                    return fail(unavailable("node-not-ready", message));
                }
                if still_scanning(&health) {
                    return fail(unavailable("node-not-ready", REDISCOVERY_MESSAGE));
                }
                self.stage = Stage::Listing(cx.whole(NodeCall::stamps()), description);
                Step::Wait
            }
            Stage::Listing(asked, description) if asked == id => {
                let reply = match event {
                    Event::Reply(reply) => reply,
                    Event::Failed(failed) => return fail(ant_failed(failed)),
                    _ => return fail(Failure::internal_error()),
                };
                let unread = || unavailable("node-not-ready", "Could not read the node's batches");
                if !reply.ok() {
                    return fail(unread());
                }
                match read_listing(&reply.body, &crate::chunks::hex(&description.batch)) {
                    Listing::NoList => fail(unread()),
                    Listing::Holds(true) => fail(invalid("batch_in_use", BATCH_IN_USE_MESSAGE)),
                    Listing::Holds(false) => done(description.value()),
                    // `String()` threw: the handler's own failure.
                    Listing::Throws(text) => fail(Failure::internal(text)),
                }
            }
            _ => fail(Failure::internal_error()),
        }
    }
}

/// A read of Ant's that got no answer, as `checkBatchClaim` reads it:
/// `node-stopped` unless main gave up on it (`timedOut`).
fn ant_failed(failed: Failed) -> Failure {
    match failed {
        Failed::Busy => Failure::busy(),
        Failed::Aborted | Failed::TooLarge => {
            unavailable("node-not-ready", "The node is not ready")
        }
        _ => unavailable("node-stopped", "The node is not running"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    /// `/health`'s message as main's `antRequest` hands it on (#992): the
    /// chain bridge's capability redacted, the rest of the answer read as
    /// it came.
    #[test]
    fn healths_message_has_the_chain_bridges_capability_redacted() {
        let hex = "c0ffee".repeat(10) + "c0de";
        let body = format!(
            r#"{{"message":"error sending request for url (http://127.0.0.1:1/ant-chain/{hex})","version":"antd/0.5.81"}}"#
        );
        let health = read_health(body.as_bytes());
        assert_eq!(
            health.message,
            Some(JsString::from(
                "error sending request for url (http://127.0.0.1:1/ant-chain/[redacted])"
            ))
        );
        assert_eq!(health.version, Some(JsString::from("antd/0.5.81")));
        assert_eq!(
            read_health(br#"{"message":"starting"}"#).message,
            Some(JsString::from("starting"))
        );
    }

    #[test]
    fn the_selectors_are_the_abis() {
        let selector = |signature: &str| {
            let hash = fc_evm::keccak256(signature.as_bytes());
            [hash[0], hash[1], hash[2], hash[3]]
        };
        assert_eq!(selector("batches(bytes32)"), BATCHES);
        assert_eq!(selector("remainingBalance(bytes32)"), REMAINING_BALANCE);
        assert_eq!(selector("lastPrice()"), LAST_PRICE);
    }

    #[test]
    fn the_time_left_is_the_nearest_double() {
        let limbs = |low: u64| [low, 0, 0, 0];
        assert_eq!(ttl_seconds(&limbs(24_000 * 3 + 7), 24_000), 15.0);
        assert_eq!(ttl_seconds(&limbs(100), 0), 0.0);
        // 2^256 − 1 over 1, times 5: past 2^258.
        let max = [u64::MAX; 4];
        let expected = 5.0 * 2f64.powi(256);
        assert_eq!(ttl_seconds(&max, 1), expected);
        // 2^53 + 1 rounds to even (2^53); 2^53 + 3 rounds up.
        let five = |n: u64| nearest_f64(&[n, 0, 0, 0, 0]);
        assert_eq!(five((1 << 53) + 1), 9_007_199_254_740_992.0);
        assert_eq!(five((1 << 53) + 3), 9_007_199_254_740_996.0);
        // A tie the bits below break upward: 2^64 + 2^11 + 1 is nearer
        // 2^64 + 2^12 than 2^64.
        let wide = nearest_f64(&[(1 << 11) + 1, 1, 0, 0, 0]);
        assert_eq!(wide, 2f64.powi(64) + 2f64.powi(12));
        // An exact tie goes to the even mantissa: 2^64 + 2^11.
        assert_eq!(nearest_f64(&[1 << 11, 1, 0, 0, 0]), 2f64.powi(64));
    }

    #[test]
    fn ants_version_rules_as_main_reads_it() {
        let v = |text: &str| may_rediscover(&JsString::from(text));
        assert!(v("antd/0.5.58"));
        assert!(v("antd/v0.5.58-rc1"));
        assert!(v(" antd/dev "));
        assert!(v("antd/"));
        assert!(!v("antd/0.5.57"));
        assert!(!v("antd/0.5.580"));
        assert!(!v("bee/0.5.58"));
        assert!(!v("antd/v1.0.0"));
    }
}
