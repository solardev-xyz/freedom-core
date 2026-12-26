//! The ENS machine (design 0004, The ENS machine): the anchor, quorum legs
//! and waves, the method order and the record drivers, as `ens-resolver.js`
//! runs them. Each async function here mirrors the reference function it
//! names.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use super::exec::{Either, Ms, Rt, race};
use super::js;
use super::pool::{Endpoint, Pool};
use super::random::Random;
use super::rpc::{self, BlockRef, Method, RpcError, Transport};
use crate::abi::{Kind, Value};
use crate::jsjson::JsValue;
use crate::ur::{self, NameSystem};

mod anchor;
mod leg;
mod quorum;
mod records;
mod verified;

pub(crate) use anchor::*;
pub(crate) use leg::*;
pub(crate) use quorum::*;
pub(crate) use records::*;
pub(crate) use verified::*;

/// What the machine asks main to do.
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    /// One ethers `FetchRequest.send()` of `body`, run by main.
    Rpc {
        endpoint: Endpoint,
        body: String,
    },
    Gateway {
        url: String,
        body: Option<String>,
    },
    Prefetch {
        uri: String,
    },
    /// A verifier operation in main (design 0004, Verified operations).
    Verified(VerifiedOp),
    /// GET (or POST with `body`) of `endpoint`'s URL + `path`.
    Tezos {
        endpoint: Endpoint,
        post: bool,
        path: String,
        body: Option<String>,
    },
}

/// A verifier operation.
#[derive(Debug, Clone, PartialEq)]
pub enum VerifiedOp {
    /// `myotisManager.ethCall` at `latest`, then the optimistic block: a
    /// result, or the revert it proves.
    MyotisCall { to: [u8; 20], data: Vec<u8> },
}

/// A verifier operation's outcome, without text.
#[derive(Debug, Clone, PartialEq)]
pub enum Verified {
    Result(JsValue),
    Revert(Vec<u8>),
    Failure(String),
}

/// Main's answers.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// The exchange's final HTTP answer (main ran its redirects and
    /// 429 back-off).
    Rpc {
        status: u16,
        body: Vec<u8>,
    },
    Gateway {
        status: u16,
        body: Vec<u8>,
    },
    Failed(Transport),
    Verified(Verified),
    Tezos {
        status: u16,
        body: Vec<u8>,
    },
    Done,
}

/// The configuration snapshot (design 0004, Configuration).
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub rpc: Vec<Endpoint>,
    /// The provider each RPC endpoint reaches, as main tells them apart
    /// (`endpoint-identity.js`; freedom-browser #1094, #1097): a quorum
    /// counts each provider once, at its first available endpoint, and the
    /// single-source path still fails over from one to the next. An
    /// endpoint missing here is a provider of its own.
    pub providers: std::collections::BTreeMap<Endpoint, u32>,
    pub direct: Option<Direct>,
    pub order: Vec<String>,
    pub prefer_verified: bool,
    /// `network.quorum`, raw: the reference coerces it where it reads it.
    pub quorum: JsValue,
    pub myotis_enabled: bool,
    /// How long Myotis may take in one lookup, over all the reads it makes;
    /// `None`: as long as the lookup may.
    pub myotis_timeout_ms: Option<Ms>,
    /// The Colibri prover, and whether proofs are zk. Naming asks Colibri
    /// nothing (main's #1076); main still sends it, and a change still
    /// starts a new ENS generation.
    pub prover: Option<(Endpoint, bool)>,
    /// Tezos RPC endpoints, in order.
    pub tezos: Vec<Endpoint>,
    pub bounds: crate::session::bounds::Bounds,
}

impl Config {
    /// The configuration with each RPC and Tezos endpoint reference once,
    /// in its first place. The reference dedupes its URLs
    /// (`getEffectiveRpcEndpoints`, the Tezos list) and main gives one
    /// reference per URL, so a repeat never comes from main. Kept anyway, a
    /// repeated endpoint would count twice in a quorum, as legs and anchor
    /// heads, and could agree with itself (#90's rule, for naming).
    pub(crate) fn with_distinct_endpoints(mut self) -> Self {
        let mut seen = std::collections::HashSet::new();
        self.rpc.retain(|endpoint| seen.insert(endpoint.clone()));
        let mut seen = std::collections::HashSet::new();
        self.tezos.retain(|endpoint| seen.insert(endpoint.clone()));
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Direct {
    pub endpoint: Endpoint,
    pub user_configured: bool,
}

/// A thrown resolution, with today's message.
#[derive(Debug, Clone, PartialEq)]
pub struct Thrown {
    pub message: String,
    /// `MYOTIS_LIFECYCLE_CHANGED`: rethrown by the method order.
    pub lifecycle: bool,
    /// A protocol error instead of a thrown resolution: `busy` (admission)
    /// or `deadline` (design 0004, Admission).
    pub code: Option<&'static str>,
    /// A quorum on the way here couldn't agree on a block: its endpoints
    /// gave different hashes for it.
    pub block_disagreement: Option<BlockDisagreement>,
}

/// The endpoints' hashes for the anchor's block, where they gave different
/// ones and none reached the threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockDisagreement {
    /// The most endpoints that gave one hash.
    pub largest: usize,
    /// The endpoints that gave a hash for that block.
    pub answered: usize,
    /// How many had to give the same.
    pub needed: usize,
}

impl Thrown {
    /// A protocol error (`busy`, `deadline`).
    pub fn protocol(code: &'static str) -> Self {
        Self {
            message: code.into(),
            lifecycle: false,
            code: Some(code),
            block_disagreement: None,
        }
    }

    /// `resolution_failed: result too large` (deviation `reply-size`).
    pub fn too_large() -> Self {
        Self::new("result too large")
    }

    /// Deviation `memory-budgets`: the session spent its budget.
    pub fn budget() -> Self {
        Self::new("budget")
    }

    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            lifecycle: false,
            code: None,
            block_disagreement: None,
        }
    }

    /// This error, after `earlier` ones of the method order: it is what the
    /// lookup throws, but a disagreement stays known.
    fn after(mut self, earlier: Option<Self>) -> Self {
        self.block_disagreement = self
            .block_disagreement
            .or(earlier.and_then(|e| e.block_disagreement));
        self
    }

    fn lifecycle(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            lifecycle: true,
            code: None,
            block_disagreement: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Anchor {
    tag: String,
    number: i64,
    hash: String,
    expires: f64,
}

/// A cache in JavaScript `Map` order: an update keeps its key's place.
#[derive(Debug, Default)]
pub(crate) struct Cache {
    entries: Vec<(String, JsValue, f64)>,
    /// What the entries take, serialized (deviation `cache-bytes`).
    bytes: usize,
}

/// An entry's size for the byte budget.
fn entry_bytes(key: &str, value: &JsValue) -> usize {
    key.len() + value.stringify().len()
}

pub(crate) const MAX_CACHE_ENTRIES: usize = 500;

impl Cache {
    pub(crate) fn get(&self, key: &str, now: Ms) -> Option<&JsValue> {
        #[allow(clippy::cast_precision_loss)]
        let now = now as f64;
        self.entries
            .iter()
            .find(|(k, _, expires)| k == key && now < *expires)
            .map(|(_, v, _)| v)
    }

    pub(crate) fn set(
        &mut self,
        key: &str,
        value: JsValue,
        expires: f64,
        now: Ms,
        cache_bytes: usize,
    ) {
        let size = entry_bytes(key, &value);
        match self.entries.iter_mut().find(|(k, _, _)| k == key) {
            Some(entry) => {
                self.bytes = self.bytes - entry_bytes(&entry.0, &entry.1) + size;
                entry.1 = value;
                entry.2 = expires;
            }
            None => {
                self.bytes += size;
                self.entries.push((key.to_owned(), value, expires));
            }
        }
        // `capCache`: expired entries first, then the oldest. The byte
        // budget evicts the same way.
        let over = |c: &Self| c.entries.len() > MAX_CACHE_ENTRIES || c.bytes > cache_bytes;
        if over(self) {
            #[allow(clippy::cast_precision_loss)]
            let now = now as f64;
            let mut i = 0;
            while over(self) && i < self.entries.len() {
                if self.entries[i].2 <= now {
                    let (k, v, _) = self.entries.remove(i);
                    self.bytes -= entry_bytes(&k, &v);
                } else {
                    i += 1;
                }
            }
            while over(self) && !self.entries.is_empty() {
                let (k, v, _) = self.entries.remove(0);
                self.bytes -= entry_bytes(&k, &v);
            }
        }
    }

    pub(crate) fn delete(&mut self, key: &str) -> bool {
        let Some(i) = self.entries.iter().position(|(k, _, _)| k == key) else {
            return false;
        };
        let (k, v, _) = self.entries.remove(i);
        self.bytes -= entry_bytes(&k, &v);
        true
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }
}

pub(crate) struct State {
    pub config: Config,
    pub pool: Pool,
    pub anchor: Option<Anchor>,
    pub content: Cache,
    pub address: Cache,
    pub reverse: Cache,
    pub lifecycle: u64,
    pub myotis_ready: bool,
    pub myotis_epoch: u64,
}

/// Everything a session's futures share.
pub struct Ctx {
    pub(crate) rt: Rt<Request, Answer>,
    pub(crate) state: RefCell<State>,
    pub(crate) random: RefCell<Box<dyn Random>>,
    /// The Tezos machine's caches.
    pub(crate) tezos: super::tezos::TezosState,
    /// Wall-clock milliseconds at monotonic zero (Tezos expiry reads the
    /// wall clock).
    pub(crate) wall_offset: std::cell::Cell<f64>,
    /// What sessions hold (deviation `memory-budgets`).
    pub(crate) budget: RefCell<crate::session::budget::Budget>,
    /// The session the machine is polling (0 for none): what a future
    /// charges goes to it.
    pub(crate) session: std::cell::Cell<u64>,
    /// How long Myotis has taken so far, by session (`myotis_timeout_ms`).
    pub(crate) myotis_spent: RefCell<std::collections::BTreeMap<u64, Ms>>,
}

impl Ctx {
    /// The configured bounds (design 0004, Bounds).
    pub(crate) fn bounds(&self) -> crate::session::bounds::Bounds {
        self.state.borrow().config.bounds
    }

    pub fn new(now: Ms, config: Config, random: Box<dyn Random>) -> Self {
        Self {
            rt: Rt::new(now),
            state: RefCell::new(State {
                config,
                pool: Pool::default(),
                anchor: None,
                content: Cache::default(),
                address: Cache::default(),
                reverse: Cache::default(),
                myotis_ready: false,
                myotis_epoch: 1,
                lifecycle: 0,
            }),
            random: RefCell::new(random),
            tezos: super::tezos::TezosState::default(),
            wall_offset: std::cell::Cell::new(0.0),
            budget: RefCell::new(crate::session::budget::Budget::default()),
            session: std::cell::Cell::new(0),
            myotis_spent: RefCell::default(),
        }
    }

    /// Charges `bytes` to the session being polled: false once it is over
    /// its budget (outside a session, always true).
    pub(crate) fn charge(&self, bytes: usize) -> bool {
        let session = self.session.get();
        if session == 0 {
            return true;
        }
        let bounds = self.bounds();
        let mut budget = self.budget.borrow_mut();
        budget.charge(session, bytes, &bounds) && !budget.over(session)
    }

    /// Whether the session being polled has spent its budget: it ends at
    /// the poll's end, and caches nothing.
    pub(crate) fn over_budget(&self) -> bool {
        let session = self.session.get();
        session != 0 && self.budget.borrow().over(session)
    }

    pub(crate) fn now(&self) -> Ms {
        self.rt.now()
    }

    /// `Date.now()`.
    pub(crate) fn wall_now(&self) -> f64 {
        self.now_f() + self.wall_offset.get()
    }

    #[allow(clippy::cast_precision_loss)]
    pub(crate) fn now_f(&self) -> f64 {
        self.rt.now() as f64
    }

    fn quorum(&self, key: &str) -> Option<JsValue> {
        self.state.borrow().config.quorum.get(key).cloned()
    }

    /// `getAvailableProviders()`.
    fn available(&self) -> Vec<Endpoint> {
        let now = self.now();
        let mut state = self.state.borrow_mut();
        let effective = state.config.rpc.clone();
        let mut random = self.random.borrow_mut();
        state.pool.available(&effective, random.as_mut(), now)
    }

    /// The available endpoints as quorum members (main's
    /// `getQuorumProviders`, #1097): each provider once, at its first
    /// available endpoint. Every count and selection the anchor and the
    /// waves make goes through this.
    fn quorum_available(&self) -> Vec<Endpoint> {
        self.distinct_providers(self.available())
    }

    /// `endpoints` with each provider once, at its first place.
    fn distinct_providers(&self, endpoints: Vec<Endpoint>) -> Vec<Endpoint> {
        let mut seen = Vec::new();
        endpoints
            .into_iter()
            .filter(|endpoint| match self.provider_of(endpoint) {
                None => true,
                Some(provider) if seen.contains(&provider) => false,
                Some(provider) => {
                    seen.push(provider);
                    true
                }
            })
            .collect()
    }

    /// The provider main names for `endpoint`, if any.
    fn provider_of(&self, endpoint: &str) -> Option<u32> {
        self.state.borrow().config.providers.get(endpoint).copied()
    }

    fn mark_failure(&self, endpoint: &str) {
        let now = self.now();
        self.state.borrow_mut().pool.mark_failure(endpoint, now);
    }

    fn mark_success(&self, endpoint: &str) {
        self.state.borrow_mut().pool.mark_success(endpoint);
    }

    fn timeout_ms(&self) -> f64 {
        js::or(js::to_number(self.quorum("timeoutMs").as_ref()), 5000.0)
    }

    fn anchor_tag(&self) -> String {
        match self.quorum("anchor") {
            Some(value) if value.truthy() => value.js_string().unwrap_or_else(|_| "latest".into()),
            _ => "latest".into(),
        }
    }
}

/// An ethers `JsonRpcProvider` made for one probe or leg: its own request
/// ids, from 1.
pub(crate) struct Provider {
    endpoint: Endpoint,
    next_id: u64,
}

impl Provider {
    fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_owned(),
            next_id: 1,
        }
    }

    /// One request: one exchange with ethers' `FetchRequest` policy, run
    /// by main (design 0004, Transport). Its back-off draws from main's own
    /// random stream (deviation `random-streams`).
    async fn send(&mut self, ctx: &Ctx, method: &Method) -> Result<JsValue, RpcError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request::Rpc {
            endpoint: self.endpoint.clone(),
            body: rpc::body(id, method),
        };
        match ctx.rt.request(request).await {
            // Deviation `response-caps`: main caps answers; the core checks.
            Answer::Rpc { body, .. } if !ctx.bounds().answer_fits(body.len()) => {
                Err(RpcError::Transport(Transport::TooLarge))
            }
            Answer::Rpc { status, body } => rpc::answer(id, method, status, &body),
            Answer::Failed(transport) => Err(RpcError::Transport(transport)),
            _ => Err(RpcError::Transport(Transport::Network)),
        }
    }
}

/// `withTimeout(promise, ms)`: `Err(())` when the deadline wins.
pub(crate) async fn with_timeout<T>(
    ctx: &Ctx,
    ms: f64,
    future: impl Future<Output = T>,
) -> Result<T, ()> {
    match race(future, ctx.rt.sleep(js::delay_ms(ms))).await {
        Either::Left(value) => Ok(value),
        Either::Right(()) => Err(()),
    }
}

pub(crate) fn s(text: &str) -> JsValue {
    JsValue::string(text)
}

pub(crate) fn refs(endpoints: &[Endpoint]) -> JsValue {
    JsValue::Array(
        endpoints
            .iter()
            .map(|e| JsValue::Object(vec![("ref".into(), s(e))]))
            .collect(),
    )
}

#[allow(clippy::cast_precision_loss)]
pub(crate) fn number(n: i64) -> JsValue {
    JsValue::Number(n as f64)
}

pub(crate) fn obj(fields: Vec<(&str, JsValue)>) -> JsValue {
    JsValue::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

/// TTLs by trust level (`ttlForResult`).
pub(crate) fn ttl_for(result: &JsValue) -> f64 {
    if result.get("reason") == Some(&s("UNVERIFIED")) {
        return 60_000.0;
    }
    match result
        .get("trust")
        .and_then(|t| t.get("level"))
        .and_then(JsValue::as_str)
    {
        Some("verified" | "user-configured") => 900_000.0,
        Some("unverified") => 60_000.0,
        Some("conflict") => 10_000.0,
        _ => 900_000.0,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Store {
    Content,
    Address,
    Reverse,
}

/// `cacheAndLog`.
pub(crate) fn cache(ctx: &Ctx, store: Store, key: &str, result: JsValue) -> JsValue {
    // Deviation `reply-size`: a result too large to reply with is never
    // cached; the machine replies `result too large`.
    if !ctx.bounds().reply_fits(result.stringify().len()) || ctx.over_budget() {
        return result;
    }
    let expires = ctx.now_f() + ttl_for(&result);
    let now = ctx.now();
    let cache_bytes = ctx.bounds().cache_bytes;
    let mut state = ctx.state.borrow_mut();
    let cache = match store {
        Store::Content => &mut state.content,
        Store::Address => &mut state.address,
        Store::Reverse => &mut state.reverse,
    };
    cache.set(key, result.clone(), expires, now, cache_bytes);
    result
}

/// `chainCacheKey`.
pub(crate) fn chain_key(name: &str, chain_id: u64) -> String {
    if chain_id == 1 {
        name.to_owned()
    } else {
        format!("{chain_id}:{name}")
    }
}

/// `prefetchOnFirstData`: the URI a first answer would prefetch.
pub(crate) fn prefetch_uri(resolved: &[u8]) -> Option<String> {
    let inner = match crate::abi::decode(&[Kind::Bytes], resolved)
        .ok()?
        .into_iter()
        .next()?
    {
        Ok(Value::Bytes(bytes)) => bytes,
        _ => return None,
    };
    if inner.is_empty() {
        return None;
    }
    crate::parse_contenthash(&inner).map(|c| c.uri())
}

/// `fastNormalize`: lowercase ASCII hosts pass; anything else goes
/// through ENSIP-15. Either way a name over [`crate::MAX_NAME_BYTES`] is
/// refused before any I/O (design 0003, Input size; #74): the ASCII path
/// skipped that check, and a long name's calls outgrew the frame.
pub(crate) fn fast_normalize(trimmed: &str) -> Result<String, Thrown> {
    if trimmed.len() > crate::MAX_NAME_BYTES {
        return Err(Thrown::new(
            crate::Error::NameTooLong(crate::MAX_NAME_BYTES).to_string(),
        ));
    }
    let lowered = trimmed.to_lowercase();
    if !lowered.is_empty()
        && lowered
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Ok(lowered);
    }
    crate::normalize_ens(trimmed).map_err(|e| Thrown::new(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_and_malformed_errors_are_provider_failures() {
        let call = Method::Call {
            to: [0; 20],
            data: Vec::new(),
            block: "latest".into(),
        };
        let classify = |body: &[u8]| match rpc::answer(1, &call, 200, body) {
            Err(error) => CallError::Rpc(error).provider_failure(),
            Ok(_) => unreachable!(),
        };
        // Rule 4: an error member that isn't an object.
        assert!(classify(br#"{"id":1,"error":"oops"}"#));
        // Rule 5 before revert data: −32603 with data.
        assert!(classify(
            br#"{"id":1,"error":{"code":-32603,"message":"execution reverted","data":"0x12345678"}}"#
        ));
        // Rule 5a: a revert with extracted data.
        assert!(!classify(
            br#"{"id":1,"error":{"code":3,"message":"execution reverted","data":"0x12345678"}}"#
        ));
    }

    #[test]
    fn status_digits_in_a_node_message_are_not_provider_failures() {
        let call = Method::Call {
            to: [0; 20],
            data: Vec::new(),
            block: "latest".into(),
        };
        let classify =
            |status: u16, body: &str| match rpc::answer(1, &call, status, body.as_bytes()) {
                Err(error) => CallError::Rpc(error).provider_failure(),
                Ok(_) => unreachable!(),
            };
        let node = |message: &str| {
            format!(
                r#"{{"id":1,"error":{{"code":-32000,"message":{}}}}}"#,
                serde_json::Value::from(message)
            )
        };
        // freedom-browser#656's rows (46b3d891), as the node's own message
        // carries them: calldata with 429 or a 5xx inside it, a figure
        // that contains one, and the bare digits. None is a status; rule 8.
        for status in ["429", "502", "503", "504"] {
            let calldata = format!("0x9061b923{}{status}0{}", "00".repeat(4), "ab".repeat(8));
            for message in [
                format!("invalid opcode: INVALID at pc=0, input {calldata}"),
                format!("out of gas: gas required exceeds allowance ({status}0000)"),
                format!("upstream answered {status}"),
            ] {
                assert!(!classify(200, &node(&message)), "{message}");
            }
            // The status itself still is one: rule 3.
            assert!(classify(status.parse().unwrap(), &node(status)));
        }
        // A JSON-RPC code 429 is one of #656's codes: rule 7.
        assert!(classify(
            200,
            r#"{"id":1,"error":{"code":429,"message":"slow down"}}"#
        ));
        // #656's patterns and the reference's own still match.
        for message in [
            "header not found",
            "Too Many Requests",
            "no response",
            "timeout",
        ] {
            assert!(classify(200, &node(message)), "{message}");
        }
    }

    #[test]
    fn rate_limit_takes_any_one_character_between_its_words() {
        let call = Method::Call {
            to: [0; 20],
            data: Vec::new(),
            block: "latest".into(),
        };
        let classify = |body: &str| match rpc::answer(1, &call, 200, body.as_bytes()) {
            Err(error) => CallError::Rpc(error).provider_failure(),
            Ok(_) => unreachable!(),
        };
        let node = |code: i32, message: &str, data: Option<&str>| {
            let mut error = serde_json::json!({ "code": code, "message": message });
            if let Some(data) = data {
                error["data"] = data.into();
            }
            serde_json::json!({ "id": 1, "error": error }).to_string()
        };
        // #656's `/rate.?limit/i`: at most one character, any but a line
        // terminator, under a code #656 doesn't list (rule 7).
        let tab = char::from(9u8);
        let matched = [
            "rate_limit: 429".to_owned(),
            format!("rate{tab}limit"),
            "rate:limit".to_owned(),
            "RATE LIMIT".to_owned(),
            "ratelimit".to_owned(),
            "rate-limit".to_owned(),
            "Rate\u{e9}limit".to_owned(),
        ];
        for message in &matched {
            assert!(classify(&node(-32000, message, None)), "{message:?}");
            // Revert evidence comes first: a revert's code or data, or a
            // message that says it reverted, is never a provider failure.
            assert!(!classify(&node(3, message, None)), "{message:?}");
            assert!(
                !classify(&node(-32000, message, Some("0x08c379a0"))),
                "{message:?}"
            );
            let reverted = format!("execution reverted: {message}");
            assert!(!classify(&node(-32000, &reverted, None)), "{reverted:?}");
        }
        let newline = char::from(10u8);
        let not_matched = [
            "rate__limit".to_owned(),
            format!("rate{newline}limit"),
            "rate\u{2028}limit".to_owned(),
            // An astral character is two UTF-16 code units.
            "rate\u{1f600}limit".to_owned(),
            "rated".to_owned(),
        ];
        for message in &not_matched {
            assert!(!classify(&node(-32000, message, None)), "{message:?}");
        }
    }

    #[test]
    fn a_refused_block_pin_is_a_provider_failure() {
        let call = Method::Call {
            to: [0; 20],
            data: Vec::new(),
            block: format!("0x{}", "86".repeat(32)),
        };
        let classify = |body: &str| match rpc::answer(1, &call, 200, body.as_bytes()) {
            Err(error) => CallError::Rpc(error).provider_failure(),
            Ok(_) => unreachable!(),
        };
        let node = |code: i32, message: &str, data: Option<&str>| {
            let mut error = serde_json::json!({ "code": code, "message": message });
            if let Some(data) = data {
                error["data"] = data.into();
            }
            serde_json::json!({ "id": 1, "error": error }).to_string()
        };
        // cloudflare-eth.com's answers to a block-hash-pinned eth_call,
        // captured on 2026-12-17 (freedom-browser#1543): the hash tag, and
        // the EIP-1898 object.
        let hash_tag = "invalid argument 0: hex string without 0x prefix";
        let block_hash =
            "block 862109d350b0a15b1ada6420dc414a271e8af62e8ce00935e756ed30dafb77a1 not found";
        for message in [
            hash_tag,
            block_hash,
            "Block 0x862109D350B0A15B not found",
            "block 0 not found",
            "HEX STRING WITHOUT 0X PREFIX",
        ] {
            assert!(classify(&node(-32000, message, None)), "{message:?}");
            // Revert evidence still comes first.
            assert!(!classify(&node(3, message, None)), "{message:?}");
            assert!(
                !classify(&node(-32000, message, Some("0x08c379a0"))),
                "{message:?}"
            );
            let reverted = format!("execution reverted: {message}");
            assert!(!classify(&node(-32000, &reverted, None)), "{reverted:?}");
        }
        // JSON-RPC's invalid-params, by code alone.
        assert!(classify(&node(-32602, "invalid params", None)));
        assert!(!classify(&node(3, "invalid params", None)));
        // The hex run needs a digit and ends at the first non-digit.
        for message in [
            "block 0x not found",
            "block 0xg1 not found",
            "block  1 not found",
            "block 1not found",
            "block 1 notfound",
            "blockhash 1 not found here",
            "unblock nothing",
            "hex string with 0x prefix",
            "invalid params",
        ] {
            assert!(!classify(&node(-32000, message, None)), "{message:?}");
        }
    }

    /// The reference's `isRevertData` takes `0x` in either case, and its
    /// text checks read `String(rpcError.message || '')` (Codex, #693).
    #[test]
    fn revert_evidence_and_the_message_read_as_the_reference_reads_them() {
        let call = Method::Call {
            to: [0; 20],
            data: Vec::new(),
            block: format!("0x{}", "86".repeat(32)),
        };
        let classify = |error: serde_json::Value| {
            let body = serde_json::json!({ "id": 1, "error": error }).to_string();
            match rpc::answer(1, &call, 200, body.as_bytes()) {
                Err(error) => CallError::Rpc(error).provider_failure(),
                Ok(_) => unreachable!(),
            }
        };
        let refusals = [
            (-32602, "invalid params"),
            (-32000, "invalid argument 0: hex string without 0x prefix"),
            (-32000, "block 862109d350b0a15b not found"),
        ];
        // Revert data beats the refusal, whatever the case of its `0x`.
        for (code, message) in refusals {
            assert!(classify(
                serde_json::json!({ "code": code, "message": message })
            ));
            for data in [
                "0x08c379a0",
                "0X08c379a0",
                "0X08C379A0",
                "Reverted 0x08c379a0",
                "Reverted 0X08c379a0",
                "0X",
            ] {
                let error = serde_json::json!({ "code": code, "message": message, "data": data });
                assert!(!classify(error), "{code} {message:?} {data:?}");
            }
            // Not revert data: odd length, no prefix, a non-hex digit.
            for data in ["0X08c379a", "08c379a0", "0X08c379ag", "reverted 0X08c379a0"] {
                let error = serde_json::json!({ "code": code, "message": message, "data": data });
                assert!(classify(error), "{code} {message:?} {data:?}");
            }
        }
        // A message that isn't a string, as `String` reads it.
        let message = |message: serde_json::Value| {
            classify(serde_json::json!({ "code": -32000, "message": message }))
        };
        assert!(message(serde_json::json!(["block a not found"])));
        assert!(message(serde_json::json!([["header not found"], null])));
        assert!(message(serde_json::json!(["hex string without 0x prefix"])));
        assert!(!message(serde_json::json!([
            "execution reverted",
            "block a not found"
        ])));
        assert!(!message(serde_json::json!({ "text": "block a not found" })));
        assert!(!message(serde_json::json!(0)));
        assert!(!message(serde_json::json!(false)));
        assert!(!message(serde_json::json!(null)));
        // A message `String` can't convert is a failure, in either
        // direction. The reference's classifier throws: a forward leg casts
        // no vote, a reverse one votes NO_CONTENTHASH (deviation
        // `classification`).
        assert!(message(
            serde_json::json!({ "toString": "block a not found" })
        ));
        assert!(message(serde_json::json!([{ "toString": 1 }])));
        // Revert evidence comes before the message is converted.
        let unconvertible = serde_json::json!({ "toString": 1 });
        assert!(!classify(
            serde_json::json!({ "code": 3, "message": unconvertible })
        ));
        assert!(!classify(
            serde_json::json!({ "code": -32000, "message": unconvertible, "data": "0X08c379a0" })
        ));
    }

    #[test]
    fn caches_keep_map_order_and_evict_expired_first() {
        let mut cache = Cache::default();
        cache.set("a", JsValue::Null, 10.0, 0, usize::MAX);
        cache.set("b", JsValue::Null, 100.0, 0, usize::MAX);
        cache.set("a", JsValue::Bool(true), 100.0, 0, usize::MAX);
        assert_eq!(
            cache
                .entries
                .iter()
                .map(|(k, _, _)| k.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        assert!(cache.get("a", 99).is_some());
        assert!(cache.get("a", 100).is_none());
    }

    /// An answer that rests on several reads carries the lowest level among
    /// them: the last read's trust on a tie, else the first lowest.
    #[test]
    fn an_answer_carries_its_weakest_reads_trust() {
        let trust =
            |level: &str, tag: f64| obj(vec![("level", s(level)), ("tag", JsValue::Number(tag))]);
        let tag = |value: JsValue| value.get("tag").cloned();
        let verified = |t| trust("verified", t);
        let configured = |t| trust("user-configured", t);
        let unverified = |t| trust("unverified", t);
        let cases = [
            (vec![verified(0.0)], 0.0),
            (vec![verified(0.0), verified(1.0), verified(2.0)], 2.0),
            (vec![unverified(0.0), verified(1.0), verified(2.0)], 0.0),
            (vec![verified(0.0), unverified(1.0), unverified(2.0)], 2.0),
            (vec![unverified(0.0), unverified(1.0), verified(2.0)], 0.0),
            (vec![configured(0.0), verified(1.0)], 0.0),
            (vec![configured(0.0), unverified(1.0), verified(2.0)], 1.0),
            (vec![verified(0.0), configured(1.0)], 1.0),
            (vec![trust("conflict", 0.0), verified(1.0)], 0.0),
        ];
        for (trusts, expected) in cases {
            assert_eq!(
                tag(weakest_trust(&trusts)),
                Some(JsValue::Number(expected)),
                "{trusts:?}"
            );
        }
        assert_eq!(weakest_trust(&[]), JsValue::Null);
    }

    #[test]
    fn checksums_are_eip55() {
        let address: [u8; 20] = [0xab; 20];
        assert_eq!(
            checksum(&address),
            "0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB"
        );
    }
}
