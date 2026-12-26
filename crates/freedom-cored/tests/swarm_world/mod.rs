//! The test as main for design 0015's `swarm.request` (SWM-4): the real
//! binary at protocol 2, the Swarm grants moved, and a scripted main that
//! answers the swarm thread's requests from a case of `vectors/swarm.json`
//! through fc-swarm-provider's own case harness ([`logic`]): its world (the
//! grants, custody, the name), its fake node under main's rules, its
//! readiness and its session.
//!
//! One core plays every case (D11): `test.swarm_world` sets the swarm
//! thread's world between them (its read budgets, tags' owners and stores
//! afresh, its `Date.now()`, the grants, `swarm-feeds.json`), and answers
//! what the thread holds, so each step ends with no charge held and no
//! request left. The Swarm stores have moved (`swarm_stores`, D3) unless a
//! test says otherwise; the vault is the core's own, imported with the
//! test mnemonic where a test signs ([`Main::import_vault`]).
//!
//! **Main streams** a part from the step's `parts` within the core's
//! credit as it comes, and reads a call's `swarm.body` as the core sends
//! it, crediting each frame as the node would take it, then answers the
//! call with the node's reply to the whole body.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use base64::Engine as _;
use fc_json::JsString;
use fc_json::index::Value as V;
use fc_swarm_provider::machine::{
    Abort, Body, Event, Failed, Failure, FeedRef, Form, NodeCall, Outcome, ReadyCheck,
    Subscription, SubscriptionKind, TreeRef,
};
use fc_swarm_provider::value::Value as Typed;
use serde_json::{Value, json};

use crate::common::{
    Core, KIND_ABORT, KIND_DATA, KIND_END, KIND_STREAM_CREDIT, Wire, dirs, spawn_env, stream_frame,
};

#[path = "../../../fc-swarm-provider/tests/common/mod.rs"]
pub mod logic;

use logic::write_node::{WorldChange, WriteNode};
use logic::{Logged, Node, TestWorld};

/// The test mnemonic, whose keys sign the vectors' SOCs (keys.json's
/// `abandon-12`).
pub const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// The vault's password.
pub const PASSWORD: &str = "testpass1";

/// A name-keyed document's name: a DNS name served over IPNS.
pub const NAME: &str = "docs.example.org";
/// The IPNS key the name serves.
pub const IPNS_KEY: &str = "k51qzi5uqu5dlvj2baxnqndepeb86cbk3ng7n3i46uzyxzyqj2xjonzllnv0v8";
/// `IPNS_KEY`'s contenthash, as ENS stores it.
const IPNS_CONTENTHASH: &str =
    "e5010172002408011220e4680b2f8c8d21090e6aa327f1bb342ab8e7d9238f1e35831a54d6a8f5c91124";
/// Another IPNS key's contenthash: the name moved.
const OTHER_CONTENTHASH: &str =
    "e5010172002408011220000000000000000000000000000000000000000000000000000000000000beef";

/// What main's node answers for one name check.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Name {
    /// The name serves the document's IPNS key.
    Serves,
    /// The name moved to another IPNS key.
    Moved,
    /// The node fails the call.
    Fails,
}

/// Main's naming node, for a name-keyed document's checks (design 0012,
/// APR-5f; 0015's D1): naming reads Direct from `n1`, uncached, so each
/// check is one `eth_call`, answered as scripted.
pub struct Naming {
    pub names: VecDeque<Name>,
    /// The `eth_call`s the core made.
    pub checks: usize,
    recorded: BTreeMap<String, String>,
}

impl Naming {
    pub fn new() -> Naming {
        Naming {
            names: VecDeque::new(),
            checks: 0,
            recorded: crate::common::naming_recorded(),
        }
    }
}

/// The `resolve` answer, ABI-encoded `(bytes, address)`, for `contenthash`.
fn resolve_body(contenthash: &str) -> String {
    let bytes = contenthash.len() / 2;
    let padded = bytes.div_ceil(32) * 32;
    let word = |n: usize| format!("{n:064x}");
    let inner = format!(
        "{}{}{contenthash}{}",
        word(32),
        word(bytes),
        "00".repeat(padded - bytes)
    );
    let result = format!(
        "0x{}{}{}{inner}",
        word(0x40),
        format_args!("{:0>64}", "2".repeat(40)),
        word(inner.len() / 2)
    );
    json!({ "jsonrpc": "2.0", "id": 1, "result": result }).to_string()
}

/// A name-keyed document's `PageContext`: `navigation` numbers it.
pub fn named_page(navigation: u64) -> Value {
    json!({
        "origin": NAME, "top_origin": NAME, "frame": 1, "navigation": navigation,
        "agent": false, "transport_key": format!("ipns://{IPNS_KEY}"),
    })
}

/// The id main gives every subscription it opens: the reference's.
pub const SUBSCRIPTION_ID: &str = "59820d1a24fddf7bceaad40b518018f0";

const FORMS: [Form; 17] = [
    Form::Chunk,
    Form::Bytes,
    Form::FeedHead,
    Form::Tag,
    Form::Addresses,
    Form::Stamps,
    Form::Stamp,
    Form::BzzFile,
    Form::BzzTar,
    Form::BytesUp,
    Form::ChunkUp,
    Form::SocUp,
    Form::FeedManifest,
    Form::PssSend,
    Form::ActBytes,
    Form::ActBzz,
    // Ant's own (D2): an add's description.
    Form::Health,
];

/// A stream's window (design 0007): 128 KiB.
pub const WINDOW: u64 = 128 * 1024;

/// The core, its temporary directories, and main's next request ID.
pub struct Main {
    pub core: Core,
    next: u64,
    _dir: tempfile::TempDir,
    /// Messages read while main waited for a stream's credit, for the next
    /// read.
    pub backlog: VecDeque<Value>,
    /// The credit the core gave each of its requests' streams main sends.
    pub credit: BTreeMap<u64, u64>,
    /// Main's `swarm.body` requests the core streams, by ID.
    pub bodies: BTreeMap<u64, BodyIn>,
    /// Bodies whose end came, for main to answer their calls.
    pub ended: VecDeque<BodyIn>,
    /// Bodies the core aborted (a part's read failing), their calls left
    /// to the core's cancel.
    pub aborted: VecDeque<BodyIn>,
    /// Parts main streams, by the core's request ID: the bytes and how
    /// many went.
    pub parts_out: BTreeMap<u64, (Vec<u8>, usize)>,
    /// Calls main hasn't answered yet (a streamed body's), by ID.
    pub open_calls: BTreeMap<u64, NodeCall>,
    /// Main's own requests sent while it played a step, whose answers it
    /// expects, and the answers that came.
    pub expected: BTreeSet<u64>,
    pub answers: BTreeMap<u64, Value>,
    last_request: u64,
    /// Main's requests go as `swarm.describe` (#1416's description of an
    /// add before its prompt), not `swarm.request`.
    pub describe: bool,
    /// A request's answer may be a read refused `too_large` (#697): only a
    /// test that asks for one sets it.
    pub too_large_read: bool,
}

/// A body the core streams for one of its calls.
#[derive(Debug, Default)]
pub struct BodyIn {
    /// The core's call it is the body of.
    pub call: u64,
    /// The length its head gave.
    pub head: Option<u64>,
    pub bytes: Vec<u8>,
}

/// A core whose Swarm grants and stores have moved, with the test methods.
pub fn main() -> Main {
    main_with(&["swarm"], &[])
}

/// A core whose hello moves `grant_moved` and the Swarm stores, with the
/// test methods and `env`'s hooks.
pub fn main_with(grant_moved: &[&'static str], env: &[(&str, &str)]) -> Main {
    main_stores(grant_moved, &["swarm_stores"], env)
}

/// A core whose hello moves `grant_moved` and `store_moved`, with the test
/// methods and `env`'s hooks.
pub fn main_stores(
    grant_moved: &[&'static str],
    store_moved: &[&'static str],
    env: &[(&str, &str)],
) -> Main {
    let (dir, data, locks) = dirs();
    main_in(dir, data, locks, grant_moved, store_moved, env)
}

/// [`main_with`], its hello offering streams alone: a main that takes no
/// fragments, so an answer past one frame can't go (#697).
pub fn main_stream_only(grant_moved: &[&'static str]) -> Main {
    let (dir, data, locks) = dirs();
    main_hello(dir, data, locks, grant_moved, &["swarm_stores"], &[], false)
}

/// [`main_stores`] in directories a test made (a restart reuses them).
pub fn main_in(
    dir: tempfile::TempDir,
    data: std::path::PathBuf,
    locks: std::path::PathBuf,
    grant_moved: &[&'static str],
    store_moved: &[&'static str],
    env: &[(&str, &str)],
) -> Main {
    main_hello(dir, data, locks, grant_moved, store_moved, env, true)
}

fn main_hello(
    dir: tempfile::TempDir,
    data: std::path::PathBuf,
    locks: std::path::PathBuf,
    grant_moved: &[&'static str],
    store_moved: &[&'static str],
    env: &[(&str, &str)],
    fragments: bool,
) -> Main {
    let mut envs = vec![("FREEDOM_CORED_TEST_METHODS", "1")];
    envs.extend_from_slice(env);
    let mut core = spawn_env("serve", &data, &locks, &[], &envs);
    core.grant_moved = grant_moved.to_vec();
    core.store_moved = store_moved.to_vec();
    // Fragments, as main offers them: a read's answer can pass a frame.
    let hello = if fragments {
        core.hello_fragments()
    } else {
        core.hello()
    };
    assert!(hello["result"].is_object(), "{hello}");
    let capabilities = hello["result"]["capabilities"].as_array().unwrap();
    assert!(capabilities.iter().any(|c| c == "swarm.request"));
    assert!(capabilities.iter().any(|c| c == "swarm.body"));
    Main {
        core,
        next: 1000,
        _dir: dir,
        backlog: VecDeque::new(),
        credit: BTreeMap::new(),
        bodies: BTreeMap::new(),
        ended: VecDeque::new(),
        aborted: VecDeque::new(),
        parts_out: BTreeMap::new(),
        open_calls: BTreeMap::new(),
        expected: BTreeSet::new(),
        answers: BTreeMap::new(),
        last_request: 0,
        describe: false,
        too_large_read: false,
    }
}

impl Main {
    /// The core's data directory (its vault, `vault-meta.json`).
    pub fn data_dir(&self) -> std::path::PathBuf {
        self._dir.path().join("identity")
    }

    /// The core killed, as a crash leaves it, and another started in the
    /// same directories with `env`'s hooks: its grants and stores moved.
    pub fn restart(self, env: &[(&str, &str)]) -> Main {
        let Main { core, _dir, .. } = self;
        let (grant_moved, store_moved) = (core.grant_moved.clone(), core.store_moved.clone());
        drop(core);
        let data = _dir.path().join("identity");
        let locks = _dir.path().join("locks");
        main_in(_dir, data, locks, &grant_moved, &store_moved, env)
    }
}

/// A page's `PageContext` for key `key`.
pub fn page(key: &str) -> Value {
    json!({ "origin": key, "top_origin": key, "frame": 1, "navigation": 1 })
}

/// What a step did: its answer, main's answers to the thread, and what
/// the thread held after it.
#[derive(Debug)]
pub struct Played {
    pub outcome: Outcome,
    pub ready: Vec<(ReadyCheck, usize)>,
    pub calls: Vec<Logged>,
    pub opened: Vec<Subscription>,
    pub closed: Vec<String>,
    pub rechecks: usize,
    /// The thread's cancels of its own requests.
    pub cancels: usize,
    /// Each streamed body, by its call's index in `calls`.
    pub bodies: BTreeMap<usize, Vec<u8>>,
    /// The parts the core asked for, in order.
    pub parts: Vec<u32>,
    /// `POST /soc` calls the node took.
    pub soc_posts: usize,
    /// The response's protocol error, where it was one: `cancelled` (also
    /// the outcome), or, where [`Main::too_large_read`] allows it, a read
    /// refused `too_large` (the outcome then `Cancelled` in its place).
    pub error: Option<Value>,
}

impl Played {
    pub fn ran(&self) -> logic::Ran {
        logic::Ran {
            outcome: self.outcome.clone(),
            ready: self.ready.clone(),
            calls: self.calls.clone(),
            cancels_after_outcome: self.cancels,
            most_open: usize::from(!self.calls.is_empty()),
        }
    }
}

/// The chain thread's Gnosis endpoints in a test that reads the chain
/// (chain 100): a quorum of three, the first also Direct's.
pub const CHAIN_ENDPOINTS: [&str; 3] = ["g1", "g2", "g3"];

/// Gnosis (chain 100) for `chain.configure`, reading through `read`
/// (`quorum`: the three agreeing is verified; `direct`: `g1`, unverified).
pub fn gnosis(read: &[&str]) -> Value {
    json!({
        "chain_id": 100,
        "display_name": "Gnosis",
        "read_order": read,
        "broadcast_order": ["direct"],
        "quorum": { "k": 3, "m": 2, "timeout_ms": 60_000 },
        "rpc": CHAIN_ENDPOINTS
            .iter()
            .map(|e| json!({ "endpoint": e, "user_configured": false }))
            .collect::<Vec<_>>(),
        "prover": null,
        "myotis": false,
    })
}

/// Main's RPC for the chain thread's Gnosis reads (`shell.rpc` to
/// [`CHAIN_ENDPOINTS`]): an `eth_call`'s result by its data, another
/// method's by its name. Shared with a test's `idle`, which answers what
/// it held.
#[derive(Debug, Default)]
pub struct ChainScript {
    pub calls: BTreeMap<String, String>,
    pub methods: BTreeMap<String, String>,
    /// The `eth_call` data whose requests main holds, unanswered.
    pub hold: Option<String>,
    /// Those held, as they came.
    pub held: Vec<Value>,
    /// Each request as it came: its endpoint, and its `eth_call` data or
    /// its method.
    pub asked: Vec<(String, String)>,
}

impl ChainScript {
    /// Main's answer to the chain thread's `shell.rpc` `message`, or `None`
    /// for one it holds.
    fn serve(&mut self, message: &Value) -> Option<Value> {
        let params = &message["params"];
        let endpoint = params["endpoint"].as_str().unwrap().to_owned();
        let body: Value = serde_json::from_str(params["body"].as_str().unwrap()).unwrap();
        let method = body["method"].as_str().unwrap();
        let (what, result) = if method == "eth_call" {
            let data = body["params"][0]["data"].as_str().unwrap().to_owned();
            if self.hold.as_deref() == Some(data.as_str()) {
                self.asked.push((endpoint, data));
                self.held.push(message.clone());
                return None;
            }
            let result = self
                .calls
                .get(&data)
                .unwrap_or_else(|| panic!("an unscripted call: {message}"))
                .clone();
            (data, result)
        } else {
            let result = self
                .methods
                .get(method)
                .unwrap_or_else(|| panic!("an unscripted read: {message}"))
                .clone();
            (method.to_owned(), result)
        };
        self.asked.push((endpoint, what));
        Some(rpc_reply(message, &result))
    }
}

/// Main's answer to a `shell.rpc` `message`: the endpoint's JSON-RPC
/// `result`, under the request's own `id`.
pub fn rpc_reply(message: &Value, result: &str) -> Value {
    let body: Value = serde_json::from_str(message["params"]["body"].as_str().unwrap()).unwrap();
    let answer = json!({ "jsonrpc": "2.0", "id": body["id"], "result": result });
    json!({
        "status": 200,
        "body": base64::engine::general_purpose::STANDARD.encode(answer.to_string()),
    })
}

/// Main's side of a case: the world it reads, the node it reaches, its
/// readiness and its subscribe check.
pub struct Script {
    pub world: TestWorld,
    pub node: Node,
    pub readiness: Result<(), JsString>,
    pub subscribe_check: Option<Result<(), JsString>>,
    /// Whether the node has Ant's PSS mailbox, as main answers
    /// `getCapabilities` and as a subscription opens (`logic::mailbox`).
    pub mailbox: (bool, bool),
    /// The id main gives the subscription it opens (`SUBSCRIPTION_ID`, or
    /// the reference's for the step).
    pub subscription_id: String,
    /// The key the step's request came under, for a node rule's world
    /// change.
    pub key: JsString,
    /// Main's naming node, for a name-keyed document.
    pub naming: Option<Naming>,
    /// The step's parts, which main streams.
    pub parts: BTreeMap<u32, Vec<u8>>,
    /// The feed and SOC writes' node, when the case plays one: it answers
    /// every call in `node`'s place.
    pub write_node: Option<WriteNode>,
    /// Main's RPC for the chain thread's Gnosis reads, when the case plays
    /// them through the chain thread: shared with the test, which answers
    /// what it holds.
    pub chain: Option<Rc<RefCell<ChainScript>>>,
}

impl Main {
    pub fn id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    /// `test.swarm_world { … }`: sent, its answer awaited (answering
    /// whatever the thread asks meanwhile is the caller's): `{ memory,
    /// requests, streams }`.
    pub fn world(&mut self, params: Value) -> Value {
        let id = self.id();
        self.core.send(&json!({
            "type": "request", "id": id, "method": "test.swarm_world", "params": params,
            "context": { "caller": "shell" },
        }));
        let response = self.recv();
        assert!(
            response["type"] == "response" && response["id"] == id,
            "{response}"
        );
        assert!(response["result"].is_object(), "{response}");
        response["result"].clone()
    }

    /// The next whole message: one read while main waited for credit
    /// first, then the next off the pipe, a fragmented one reassembled
    /// (main's bulk credit returned once read), the core's credit for a
    /// stream main sends noted on the way, a body the core streams read and
    /// credited, events skipped.
    pub fn recv(&mut self) -> Value {
        if let Some(message) = self.backlog.pop_front() {
            return message;
        }
        loop {
            let wire = self.core.recv_wire();
            if let Some(message) = self.take(wire) {
                return message;
            }
        }
    }

    /// The next message, or `None` once something main handles itself came
    /// (credit, a body's frame), so a caller streaming a part can go on.
    pub fn next_message(&mut self) -> Option<Value> {
        if let Some(message) = self.backlog.pop_front() {
            return Some(message);
        }
        let wire = self.core.recv_wire();
        self.take(wire)
    }

    /// One item off the pipe: a message for the caller, or `None` for what
    /// main handles itself.
    fn take(&mut self, wire: Wire) -> Option<Value> {
        match wire {
            Wire::Message(message) => {
                // The vault's and the grants' events: main's own, kept for
                // a test to read.
                if message["type"] == "event" {
                    self.core.events.push(message);
                    return None;
                }
                // A body's head (`{ bytes }`), or its one answer in its
                // place.
                if message["type"] == "response"
                    && let Some(id) = message["id"].as_u64()
                    && let Some(body) = self.bodies.get_mut(&id)
                {
                    match message["result"]["bytes"].as_u64() {
                        Some(bytes) => body.head = Some(bytes),
                        None => {
                            self.bodies.remove(&id);
                        }
                    }
                    return None;
                }
                Some(message)
            }
            Wire::Begin { bytes, .. } => {
                let mut payload = Vec::with_capacity(bytes);
                loop {
                    match self.core.recv_wire() {
                        Wire::Fragment(part) => payload.extend_from_slice(&part),
                        Wire::Last(part) => {
                            payload.extend_from_slice(&part);
                            break;
                        }
                        other => panic!("inside a fragmented message: {other:?}"),
                    }
                }
                assert_eq!(payload.len(), bytes);
                self.core.send_credit();
                Some(serde_json::from_slice(&payload).unwrap())
            }
            Wire::Stream {
                kind: KIND_STREAM_CREDIT,
                id,
                rest,
            } => {
                let n = u32::from_be_bytes(rest[..4].try_into().unwrap());
                *self.credit.entry(id).or_default() += u64::from(n);
                None
            }
            Wire::Stream { kind, id, rest } if self.bodies.contains_key(&id) => {
                match kind {
                    // The node takes each frame as it comes: main credits it.
                    KIND_DATA => {
                        let body = self.bodies.get_mut(&id).unwrap();
                        assert!(body.head.is_some(), "a body's data before its head");
                        body.bytes.extend_from_slice(&rest);
                        let len = u32::try_from(rest.len()).unwrap();
                        self.core.send_raw(&stream_frame(
                            KIND_STREAM_CREDIT,
                            id,
                            &len.to_be_bytes(),
                        ));
                    }
                    KIND_END => {
                        let body = self.bodies.remove(&id).unwrap();
                        self.ended.push_back(body);
                    }
                    KIND_ABORT => {
                        if let Some(body) = self.bodies.remove(&id) {
                            self.aborted.push_back(body);
                        }
                    }
                    other => panic!("a body frame of kind {other}"),
                }
                None
            }
            Wire::Credit => None,
            other => panic!("an unexpected frame: {other:?}"),
        }
    }

    /// Each part's next bytes, as far as the core's credit allows, and its
    /// end once all went.
    pub fn pump_parts(&mut self) {
        let ids: Vec<u64> = self.parts_out.keys().copied().collect();
        for id in ids {
            loop {
                let credit = self.credit.get(&id).copied().unwrap_or(0);
                let (data, sent) = self.parts_out.get_mut(&id).unwrap();
                if *sent == data.len() {
                    self.core.send_raw(&stream_frame(KIND_END, id, b""));
                    self.parts_out.remove(&id);
                    break;
                }
                let room = (WINDOW + credit).saturating_sub(*sent as u64) as usize;
                if room == 0 {
                    break;
                }
                let n = room.min(64 * 1024).min(data.len() - *sent);
                let frame = stream_frame(KIND_DATA, id, &data[*sent..*sent + n]);
                *sent += n;
                self.core.send_raw(&frame);
            }
        }
    }

    /// `vault.import` of the test mnemonic: the vault unlocked with the
    /// vectors' keys.
    pub fn import_vault(&mut self) {
        use base64::engine::general_purpose::STANDARD;
        let id = self.id();
        let imported = self.core.call(
            id,
            "vault.import",
            json!({ "password_b64": STANDARD.encode(PASSWORD), "mnemonic_b64": STANDARD.encode(ABANDON) }),
        );
        assert!(imported["result"].is_object(), "{imported}");
    }

    /// The vault locked, or unlocked with its password.
    pub fn set_vault(&mut self, unlocked: bool) {
        use base64::engine::general_purpose::STANDARD;
        let id = self.id();
        let reply = if unlocked {
            self.core.call_shell(
                id,
                "vault.unlock",
                json!({ "password_b64": STANDARD.encode(PASSWORD) }),
            )
        } else {
            self.core.call_shell(id, "vault.lock", json!({}))
        };
        assert!(reply["result"].is_object(), "{reply}");
    }

    /// `test.swarm_feed_change { change }` (D11): its answer, `{ value }`
    /// or `{ error }`, once made (not for one a hold defers: see
    /// [`Main::send_feed_change`]).
    pub fn feed_change(&mut self, change: Value) -> Value {
        let id = self.send_feed_change(change);
        let response = self.core.response(id);
        assert!(response["result"].is_object(), "{response}");
        response["result"].clone()
    }

    /// `test.swarm_feed_change`, sent: its ID.
    pub fn send_feed_change(&mut self, change: Value) -> u64 {
        let id = self.id();
        self.core.send(&json!({
            "type": "request", "id": id, "method": "test.swarm_feed_change", "params": change,
            "context": { "caller": "shell" },
        }));
        id
    }

    /// Main streams `events` (data, then a terminal) as the body of the
    /// core's request `call`, within the credit the core gives it; a cancel
    /// of `call` read while main waits for credit ends the stream
    /// `cancelled`. Messages read meanwhile wait in the backlog.
    pub fn stream(&mut self, call: u64, events: &[Event]) {
        let mut sent = 0u64;
        for event in events {
            match event {
                Event::Data(bytes) => {
                    let len = bytes.len() as u64;
                    while sent + len > WINDOW + self.credit.get(&call).copied().unwrap_or(0) {
                        if self.wait_credit(call) {
                            self.abort(call, "cancelled");
                            return;
                        }
                    }
                    self.core.send_raw(&stream_frame(KIND_DATA, call, bytes));
                    sent += len;
                }
                Event::End => self.core.send_raw(&stream_frame(KIND_END, call, b"")),
                Event::Abort(abort) => self.abort(
                    call,
                    match abort {
                        Abort::Cancelled => "cancelled",
                        Abort::Stalled => "stalled",
                        Abort::BodyStreamError => "body_stream_error",
                        Abort::TooLarge => "too_large",
                        Abort::Unreadable(_) => panic!("a node body's abort"),
                    },
                ),
                other => panic!("not a stream's event: {other:?}"),
            }
        }
    }

    /// Reads until the core credits `call`'s stream: true if it cancels
    /// `call` first.
    fn wait_credit(&mut self, call: u64) -> bool {
        let before = self.credit.get(&call).copied().unwrap_or(0);
        loop {
            let wire = self.core.recv_wire();
            if let Some(message) = self.take(wire) {
                let cancelled = message["type"] == "cancel" && message["id"] == call;
                self.backlog.push_back(message);
                if cancelled {
                    return true;
                }
            }
            if self.credit.get(&call).copied().unwrap_or(0) > before {
                return false;
            }
        }
    }

    /// An abort frame for stream `id`.
    pub fn abort(&mut self, id: u64, code: &str) {
        let json = json!({ "code": code, "message": "aborted" }).to_string();
        self.core
            .send_raw(&stream_frame(KIND_ABORT, id, json.as_bytes()));
    }

    /// The last `swarm.request` main sent.
    pub fn last_request(&self) -> u64 {
        self.last_request
    }

    /// Sends `swarm.request` from `page` with `params` (the wire's JSON):
    /// its ID.
    pub fn request(&mut self, page: &Value, params: &str) -> u64 {
        let id = self.id();
        self.last_request = id;
        let method = if self.describe {
            "swarm.describe"
        } else {
            "swarm.request"
        };
        let frame = format!(
            r#"{{"type":"request","id":{id},"method":"{method}","params":{params},"context":{{"caller":"page","page":{page}}}}}"#
        );
        self.core
            .send_raw(&crate::common::raw_frame(0x01, frame.as_bytes()));
        id
    }

    /// Naming reads Direct from `n1` (APR-5f's test setup).
    pub fn configure_naming(&mut self) {
        let id = self.id();
        let configured = self.core.call(
            id,
            "naming.configure",
            json!({
                "reset": "none",
                "rpc": [{ "endpoint": "n1" }],
                "direct": { "endpoint": "n1", "user_configured": true },
                "prover": null,
                "policy": { "order": ["direct"], "prefer_verified": false },
                "quorum": { "k": 3, "m": 2, "timeout_ms": 5000, "anchor": "latest", "anchor_ttl_ms": 30000 },
                "myotis_enabled": false,
                "tezos": ["t1", "t2", "t3"],
            }),
        );
        assert!(configured["result"].is_object(), "{configured}");
    }

    /// Main's answer to naming's `shell.rpc`: a name check's `eth_call` as
    /// scripted, naming's other reads as the naming replay recorded them.
    pub fn serve_rpc(&mut self, naming: &mut Naming, message: &Value) {
        let params = &message["params"];
        assert_eq!(params["endpoint"], "n1", "{message}");
        let body: Value = serde_json::from_str(params["body"].as_str().unwrap()).unwrap();
        let text = match body["method"].as_str().unwrap() {
            "eth_call" => {
                naming.checks += 1;
                match naming
                    .names
                    .pop_front()
                    .unwrap_or_else(|| panic!("an unscripted name check: {message}"))
                {
                    Name::Serves => resolve_body(IPNS_CONTENTHASH),
                    Name::Moved => resolve_body(OTHER_CONTENTHASH),
                    Name::Fails => json!({ "jsonrpc": "2.0", "id": 1,
                        "error": { "code": -32000, "message": "header not found" } })
                    .to_string(),
                }
            }
            method => naming.recorded[method].clone(),
        };
        let mut answer: Value = serde_json::from_str(&text).unwrap();
        answer["id"] = body["id"].clone();
        let result = json!({
            "status": 200,
            "body": base64::engine::general_purpose::STANDARD.encode(answer.to_string()),
        });
        self.answer(message["id"].as_u64().unwrap(), result);
    }

    /// Main's answer to the core's request `id`.
    pub fn answer(&mut self, id: u64, result: Value) {
        self.core
            .send(&json!({ "type": "response", "id": id, "result": result }));
    }

    /// Main's error answer to the core's request `id`.
    pub fn refuse(&mut self, id: u64, error: Value) {
        self.core
            .send(&json!({ "type": "response", "id": id, "error": error }));
    }

    /// Plays one step: sends `swarm.request` and answers the thread's
    /// requests from `script` until its answer, then asks the thread what
    /// it holds, answering what it still asks meanwhile.
    pub fn play(&mut self, script: &mut Script, page: &Value, params: &str) -> Played {
        self.play_with(script, page, params, &mut |_| None)
    }

    /// [`Main::play`], calling `idle` whenever nothing has come from the
    /// core for 20 ms: it may send something of its own, and name a request
    /// whose answer main then expects ([`Main::answers`]).
    pub fn play_with(
        &mut self,
        script: &mut Script,
        page: &Value,
        params: &str,
        idle: &mut dyn FnMut(&mut Main) -> Option<u64>,
    ) -> Played {
        let request = self.request(page, params);
        let mut played = Played {
            outcome: Outcome::Cancelled,
            ready: Vec::new(),
            calls: Vec::new(),
            opened: Vec::new(),
            closed: Vec::new(),
            rechecks: 0,
            cancels: 0,
            bodies: BTreeMap::new(),
            parts: Vec::new(),
            soc_posts: 0,
            error: None,
        };
        let mut probe = None;
        let mut pushes = BTreeSet::new();
        let held = loop {
            self.pump_parts();
            while let Some(body) = self.ended.pop_front() {
                self.body_ended(script, body, &mut played, &mut pushes);
            }
            let message = match self.backlog.pop_front() {
                Some(message) => Some(message),
                None => match self
                    .core
                    .recv_wire_within(std::time::Duration::from_millis(20))
                {
                    Some(wire) => self.take(wire),
                    None => {
                        if let Some(id) = idle(self) {
                            self.expected.insert(id);
                        }
                        continue;
                    }
                },
            };
            let Some(message) = message else {
                continue;
            };
            match message["type"].as_str().unwrap() {
                "request" => self.serve(script, request, &message, &mut played, &mut pushes),
                "cancel" => {
                    played.cancels += 1;
                    // A call main hasn't answered, or a part it streams:
                    // ended `cancelled`.
                    let id = message["id"].as_u64().unwrap();
                    if self.open_calls.remove(&id).is_some() {
                        self.bodies.retain(|_, body| body.call != id);
                        self.refuse(id, json!({ "code": "cancelled", "message": "Cancelled" }));
                    }
                    if self.parts_out.remove(&id).is_some() {
                        self.abort(id, "cancelled");
                    }
                }
                "response" => {
                    let id = message["id"].as_u64().unwrap();
                    if id == request {
                        assert!(probe.is_none(), "one answer");
                        played.error = message.get("error").cloned();
                        // A read refused past one frame, only where the
                        // test asked for it: every other protocol error
                        // must be `cancelled` ([`outcome`]).
                        played.outcome =
                            if self.too_large_read && message["error"]["code"] == "too_large" {
                                Outcome::Cancelled
                            } else {
                                outcome(&message)
                            };
                        // What the thread holds once it has handled
                        // everything before this.
                        let world = self.id();
                        self.core.send(&json!({
                            "type": "request", "id": world, "method": "test.swarm_world",
                            "params": {}, "context": { "caller": "shell" },
                        }));
                        probe = Some(world);
                    } else if Some(id) == probe {
                        assert!(pushes.is_empty(), "the world pushed before it");
                        break message["result"].clone();
                    } else if self.expected.remove(&id) {
                        self.answers.insert(id, message);
                    } else {
                        assert!(pushes.remove(&id), "an answer to nothing: {message}");
                    }
                }
                other => panic!("{other}: {message}"),
            }
        };
        // A request's base goes once the writer has written its answer,
        // which the writer's thread tells the swarm thread as it lets the
        // frame go: it can trail main's reading of the answer by a moment.
        let mut held = held;
        for _ in 0..200 {
            if held["memory"] == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            held = self.world(json!({}));
        }
        assert_eq!(held["memory"], 0, "no charge held after the step");
        assert_eq!(held["requests"], 0, "no request left after the step");
        assert_eq!(held["streams"], 0, "no stream left after the step");
        assert!(self.open_calls.is_empty(), "every call answered");
        assert!(self.parts_out.is_empty() && self.bodies.is_empty());
        played.soc_posts = played
            .calls
            .iter()
            .filter(|c| c.call.form == Form::SocUp)
            .count();
        played
    }

    /// A streamed body whose end came: main answers its call with the
    /// node's reply to the whole body, unless the call was cancelled.
    fn body_ended(
        &mut self,
        script: &mut Script,
        body: BodyIn,
        played: &mut Played,
        pushes: &mut BTreeSet<u64>,
    ) {
        let Some(call) = self.open_calls.remove(&body.call) else {
            return;
        };
        if let Some(Body::Stream { bytes }) = call.body {
            assert_eq!(body.bytes.len() as u64, bytes, "the body is its length");
            assert_eq!(body.head, Some(bytes), "the body's head");
        }
        let spec = self.node_reply(script, &call, &body.bytes, pushes);
        let (abort_page, events) = logic::forward(&spec, &call);
        if abort_page {
            panic!("a page that gives up at a streamed upload");
        }
        let reply = match &events[0] {
            Event::Reply(reply) if reply.ok() => Some(reply.body.clone()),
            _ => None,
        };
        assert_eq!(events.len(), 1, "an upload's one answer");
        played.bodies.insert(played.calls.len(), body.bytes);
        played.calls.push(Logged {
            call,
            charge: 0,
            body: reply,
        });
        self.answer(body.call, reply_json(&events[0]));
    }

    /// The node's reply to `call` with its request body: the feed writes'
    /// node where the case plays one, else the reads' and uploads'; a rule
    /// that changes the world as its request arrives changes the script's
    /// and sends the grants to the core first.
    fn node_reply(
        &mut self,
        script: &mut Script,
        call: &NodeCall,
        body: &[u8],
        pushes: &mut BTreeSet<u64>,
    ) -> logic::ReplySpec {
        let mut changes: Vec<(String, String)> = Vec::new();
        let spec = match script.write_node.as_mut() {
            Some(node) => {
                let (spec, change) = node.reply(call, body);
                match change {
                    None => {}
                    Some(WorldChange::Custody) => changes.push(("custody".into(), "true".into())),
                    Some(WorldChange::RuleOff(c)) => changes.push(("rule_off".into(), c)),
                    Some(WorldChange::NameMoved) => changes.push(("name".into(), "moved".into())),
                }
                spec
            }
            None => {
                if let Some(rule) = script.node.matching(call.method(), &call.path) {
                    changes.extend(rule.world.clone());
                }
                if call.method() == "POST" {
                    script.node.upload(call.method(), &call.path, body)
                } else if matches!(call.form, Form::ActBytes | Form::ActBzz)
                    && script.node.matching(call.method(), &call.path).is_none()
                {
                    // An ACT share, as the node opens it (#1187).
                    script.node.act_reply(call)
                } else {
                    script.node.reply(call.method(), &call.path)
                }
            }
        };
        if !changes.is_empty() {
            for (what, value) in changes {
                let key = script.key.clone();
                script.world.apply(&key, &what, &value);
            }
            let world = self.id();
            self.core.send(&json!({
                "type": "request", "id": world, "method": "test.swarm_world",
                "params": { "grants": grants_json(&script.world) },
                "context": { "caller": "shell" },
            }));
            pushes.insert(world);
        }
        spec
    }

    /// Main's answer to one of the thread's requests, from the script.
    fn serve(
        &mut self,
        script: &mut Script,
        request: u64,
        message: &Value,
        played: &mut Played,
        pushes: &mut BTreeSet<u64>,
    ) {
        let id = message["id"].as_u64().unwrap();
        let params = &message["params"];
        assert_eq!(message["context"]["caller"], "shell");
        match message["method"].as_str().unwrap() {
            // The chain thread's read of Gnosis (a description's).
            "shell.rpc"
                if params["endpoint"]
                    .as_str()
                    .is_some_and(|e| CHAIN_ENDPOINTS.contains(&e)) =>
            {
                let chain = script.chain.clone().expect("a case that reads the chain");
                let answer = chain.borrow_mut().serve(message);
                if let Some(answer) = answer {
                    self.answer(id, answer);
                }
            }
            "shell.rpc" => {
                let mut naming = script.naming.take().expect("a name-keyed document");
                self.serve_rpc(&mut naming, message);
                script.naming = Some(naming);
            }
            // Main prefetches an agreed answer on its own timer.
            "shell.prefetch" => {}
            "shell.swarm_ready" => {
                assert_eq!(params["for"], request);
                let check = match params["check"].as_str().unwrap() {
                    "publish" => ReadyCheck::Publish,
                    "reachable" => ReadyCheck::Reachable,
                    "subscribe" => ReadyCheck::Subscribe,
                    "capabilities" => ReadyCheck::Capabilities,
                    other => panic!("check {other}"),
                };
                played.ready.push((check, played.calls.len()));
                let answer = match check {
                    ReadyCheck::Publish | ReadyCheck::Capabilities => script.readiness.clone(),
                    ReadyCheck::Reachable => script.node.reachable(),
                    ReadyCheck::Subscribe => match &script.subscribe_check {
                        Some(Err(reason)) => Err(reason.clone()),
                        _ => script.node.reachable(),
                    },
                };
                let mut answer = match answer {
                    Ok(()) => json!({ "ok": true }),
                    Err(reason) => json!({ "ok": false, "reason": reason.as_str() }),
                };
                if check == ReadyCheck::Capabilities {
                    answer["pss_history"] = json!(script.mailbox.0);
                }
                self.answer(id, answer);
            }
            "shell.swarm_api" => {
                assert_eq!(params["for"], request);
                let call = node_call(params);
                if script.node.stopped {
                    self.answer(id, json!({ "failed": "stopped" }));
                    played.calls.push(Logged {
                        call,
                        charge: 0,
                        body: None,
                    });
                    return;
                }
                // A streamed body: main asks for it, reads it as it comes,
                // and answers the call at its end.
                if let Some(Body::Stream { .. }) = call.body {
                    let body = self.id();
                    self.core.send(&json!({
                        "type": "request", "id": body, "method": "swarm.body",
                        "params": { "for": id }, "context": { "caller": "shell" },
                    }));
                    self.bodies.insert(
                        body,
                        BodyIn {
                            call: id,
                            ..BodyIn::default()
                        },
                    );
                    self.open_calls.insert(id, call);
                    return;
                }
                let body = match &call.body {
                    Some(Body::Base64(bytes)) => bytes.clone(),
                    None => Vec::new(),
                    other => panic!("a whole call's body: {other:?}"),
                };
                // A node rule's change to the world as its request arrives:
                // the grants go to the core before main's answer.
                let spec = self.node_reply(script, &call, &body, pushes);
                let (abort_page, events) = logic::forward(&spec, &call);
                if abort_page {
                    // The page gives up as the request reaches the node.
                    self.core.send(&json!({ "type": "cancel", "id": request }));
                }
                let body = match &events[0] {
                    Event::Reply(reply) if reply.ok() => Some(reply.body.clone()),
                    _ => None,
                };
                played.calls.push(Logged {
                    call,
                    charge: 0,
                    body,
                });
                match &events[0] {
                    // A streamed reply: its head, then its bytes within the
                    // core's credit (design 0015, Streams).
                    Event::Head(head) => {
                        self.answer(
                            id,
                            json!({
                                "status": head.status,
                                "status_text": head.status_text,
                                "headers": head.headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
                            }),
                        );
                        self.stream(id, &events[1..]);
                    }
                    whole => {
                        assert_eq!(events.len(), 1, "a whole call's one answer");
                        self.answer(id, reply_json(whole));
                    }
                }
            }
            "shell.swarm_part" => {
                assert_eq!(params["for"], request);
                let part = u32::try_from(params["part"].as_u64().unwrap()).unwrap();
                played.parts.push(part);
                let data = script
                    .parts
                    .get(&part)
                    .unwrap_or_else(|| panic!("part {part} isn't the step's"))
                    .clone();
                self.answer(id, json!({ "bytes": data.len() }));
                self.parts_out.insert(id, (data, 0));
            }
            "approval.recheck" => {
                assert_eq!(params["request"], request);
                played.rechecks += 1;
                self.answer(
                    id,
                    json!({ "live": script.world.key_holds, "agent": script.world.custody }),
                );
            }
            "shell.swarm_subscribe" => {
                assert_eq!(params["for"], request);
                let kind = match params["kind"].as_str().unwrap() {
                    "gsoc" => SubscriptionKind::Gsoc,
                    "pss" => SubscriptionKind::Pss,
                    other => panic!("{other}"),
                };
                let key = logic::unhex(params["key"].as_str().unwrap());
                let history = params["history"].as_bool().unwrap();
                if history && !script.mailbox.1 {
                    let refused = logic::no_mailbox();
                    self.answer(
                        id,
                        json!({ "failed": {
                            "reason": refused.reason.unwrap().as_str(),
                            "message": refused.message.as_str(),
                        } }),
                    );
                    return;
                }
                played.opened.push(Subscription {
                    kind,
                    key: key.try_into().unwrap(),
                    history,
                });
                self.answer(id, json!({ "id": script.subscription_id }));
            }
            "shell.swarm_unsubscribe" => {
                played
                    .closed
                    .push(params["id"].as_str().unwrap().to_owned());
                self.answer(id, json!({}));
            }
            other => panic!("the thread asked {other}"),
        }
    }
}

/// The node's answer to a call, and the body main sent it.
pub type NodeFn<'a> = Box<dyn FnMut(&NodeCall, &[u8]) -> Event + 'a>;

/// Main's answer to `shell.swarm_manifest { url }`, if it gives one.
pub type ManifestFn<'a> = Box<dyn FnMut(&str) -> Option<Value> + 'a>;

/// Main's side of one of its own Swarm methods (SWM-4 PR 9): the node it
/// reaches, the parts it streams, the manifests it fetches, and what the
/// thread asked of it.
pub struct OwnMain<'a> {
    /// The node's answer to a call and the body it received.
    pub node: NodeFn<'a>,
    pub parts: BTreeMap<u32, Vec<u8>>,
    /// Main ends this part with this error code's abort after its first
    /// frame (a picked file's read failing).
    pub abort_part: Option<(u32, &'static str)>,
    /// Main's answer to `shell.swarm_manifest { url }`: `None` leaves it
    /// unanswered until the core cancels it.
    pub manifest: ManifestFn<'a>,
    pub calls: Vec<(NodeCall, Vec<u8>)>,
    pub fetches: Vec<String>,
    pub parts_asked: Vec<u32>,
    pub cancels: usize,
}

impl<'a> OwnMain<'a> {
    pub fn new(node: impl FnMut(&NodeCall, &[u8]) -> Event + 'a) -> OwnMain<'a> {
        OwnMain {
            node: Box::new(node),
            parts: BTreeMap::new(),
            abort_part: None,
            manifest: Box::new(|url| panic!("an unexpected fetch of {url}")),
            calls: Vec::new(),
            fetches: Vec::new(),
            parts_asked: Vec::new(),
            cancels: 0,
        }
    }
}

impl Main {
    /// One of main's own Swarm methods (or the chrome's) sent from
    /// `caller`: its ID.
    pub fn own_request(&mut self, method: &str, params: &Value, caller: &str) -> u64 {
        let id = self.id();
        self.core.send(&json!({
            "type": "request", "id": id, "method": method, "params": params,
            "context": { "caller": caller },
        }));
        id
    }

    /// Plays one of main's own methods: sends it and answers the thread's
    /// requests from `own` until its answer, then waits until the thread
    /// holds nothing (no charge, no request, no stream).
    pub fn play_own(
        &mut self,
        own: &mut OwnMain<'_>,
        method: &str,
        params: &Value,
        caller: &str,
    ) -> Value {
        let request = self.own_request(method, params, caller);
        let answer = self.serve_own(own, request);
        self.settled();
        answer
    }

    /// Waits until the thread holds no charge, request or stream (a base
    /// goes once the writer has written its answer, which can trail main's
    /// reading of it by a moment).
    pub fn settled(&mut self) {
        let mut held = self.world(json!({}));
        for _ in 0..400 {
            if held["memory"] == 0 && held["requests"] == 0 && held["streams"] == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
            held = self.world(json!({}));
        }
        assert_eq!(held["memory"], 0, "no charge held after the step");
        assert_eq!(held["requests"], 0, "no request left after the step");
        assert_eq!(held["streams"], 0, "no stream left after the step");
    }

    /// Answers the thread's requests for main's request `request` from
    /// `own` until its answer, which it returns.
    pub fn serve_own(&mut self, own: &mut OwnMain<'_>, request: u64) -> Value {
        let mut aborted = BTreeSet::new();
        loop {
            self.pump_own_parts(own, &mut aborted);
            while let Some(body) = self.ended.pop_front() {
                let Some(call) = self.open_calls.remove(&body.call) else {
                    continue;
                };
                let event = (own.node)(&call, &body.bytes);
                own.calls.push((call, body.bytes));
                self.answer(body.call, reply_json(&event));
            }
            self.aborted.clear();
            let message = match self.backlog.pop_front() {
                Some(message) => Some(message),
                None => match self
                    .core
                    .recv_wire_within(std::time::Duration::from_millis(20))
                {
                    Some(wire) => self.take(wire),
                    None => continue,
                },
            };
            let Some(message) = message else {
                continue;
            };
            match message["type"].as_str().unwrap() {
                "response" if message["id"] == request => return message,
                "request" => {
                    let id = message["id"].as_u64().unwrap();
                    let params = &message["params"];
                    assert_eq!(message["context"]["caller"], "shell");
                    match message["method"].as_str().unwrap() {
                        "shell.swarm_api" => {
                            assert_eq!(params["for"], request);
                            let call = node_call(params);
                            if let Some(Body::Stream { .. }) = call.body {
                                let body = self.id();
                                self.core.send(&json!({
                                    "type": "request", "id": body, "method": "swarm.body",
                                    "params": { "for": id }, "context": { "caller": "shell" },
                                }));
                                self.bodies.insert(
                                    body,
                                    BodyIn {
                                        call: id,
                                        ..BodyIn::default()
                                    },
                                );
                                self.open_calls.insert(id, call);
                                continue;
                            }
                            let body = match &call.body {
                                Some(Body::Base64(bytes)) => bytes.clone(),
                                _ => Vec::new(),
                            };
                            let event = (own.node)(&call, &body);
                            own.calls.push((call, body));
                            self.answer(id, reply_json(&event));
                        }
                        "shell.swarm_part" => {
                            assert_eq!(params["for"], request);
                            let part = u32::try_from(params["part"].as_u64().unwrap()).unwrap();
                            own.parts_asked.push(part);
                            let data = own.parts[&part].clone();
                            self.answer(id, json!({ "bytes": data.len() }));
                            self.parts_out.insert(id, (data, 0));
                            if own.abort_part.is_some_and(|(k, _)| k == part) {
                                aborted.insert(id);
                            }
                        }
                        "shell.swarm_manifest" => {
                            assert_eq!(params["for"], request);
                            let url = params["url"].as_str().unwrap().to_owned();
                            own.fetches.push(url.clone());
                            match (own.manifest)(&url) {
                                Some(answer) => self.answer(id, answer),
                                None => {
                                    self.open_calls.insert(id, node_call_placeholder());
                                }
                            }
                        }
                        other => panic!("the thread asked {other}: {message}"),
                    }
                }
                "cancel" => {
                    own.cancels += 1;
                    let id = message["id"].as_u64().unwrap();
                    // A call main hasn't answered (one whose body streams,
                    // or a fetch it holds) ends `cancelled`, made all the
                    // same; its body, if it streams one, still gets its
                    // terminal from the core, after this (the duplex's
                    // frames follow the control frames).
                    if let Some(call) = self.open_calls.remove(&id) {
                        if let Some(body) = self.bodies.values().find(|b| b.call == id) {
                            own.calls.push((call, body.bytes.clone()));
                        }
                        self.refuse(id, json!({ "code": "cancelled", "message": "Cancelled" }));
                    }
                    if self.parts_out.remove(&id).is_some() {
                        self.abort(id, "cancelled");
                    }
                }
                other => panic!("{other}: {message}"),
            }
        }
    }

    /// Each part's next bytes within the core's credit; a part main fails
    /// ends after its first frame (an empty one after its head) with its
    /// error code's abort.
    fn pump_own_parts(&mut self, own: &OwnMain<'_>, aborted: &mut BTreeSet<u64>) {
        let failing: Vec<u64> = self
            .parts_out
            .iter()
            .filter(|(id, (data, sent))| aborted.contains(id) && (*sent > 0 || data.is_empty()))
            .map(|(id, _)| *id)
            .collect();
        for id in failing {
            self.parts_out.remove(&id);
            aborted.remove(&id);
            let code = own.abort_part.map_or("EIO", |(_, code)| code);
            let json =
                json!({ "code": "body_stream_error", "message": "unreadable", "error_code": code })
                    .to_string();
            self.core
                .send_raw(&stream_frame(KIND_ABORT, id, json.as_bytes()));
        }
        self.pump_parts();
    }
}

/// A call main holds without answering (a fetch it leaves until the
/// core's cancel).
fn node_call_placeholder() -> NodeCall {
    NodeCall {
        form: Form::Stamps,
        path: String::new(),
        query: Vec::new(),
        headers: Vec::new(),
        body: None,
        max_bytes: 0,
        feed: None,
        tree: None,
    }
}

/// `swarm.request`'s answer, as the page reads it: `{ result_typed }` and
/// `{ error_typed }` read back into fc-swarm-provider's values; 0001's
/// `cancelled` is the request's cancel.
pub fn outcome(message: &Value) -> Outcome {
    if let Some(error) = message.get("error") {
        assert_eq!(error["code"], "cancelled", "{message}");
        return Outcome::Cancelled;
    }
    let result = &message["result"];
    let read = |v: &Value| {
        Typed::from_typed(&fc_json::parse(&v.to_string()).unwrap()).unwrap_or_else(|e| {
            panic!("{e}: {v}");
        })
    };
    if let Some(value) = result.get("result_typed") {
        return Outcome::Result(read(value));
    }
    let failure = read(&result["error_typed"]);
    let Typed::Object(members) = failure else {
        panic!("{result}")
    };
    let mut code = None;
    let mut text = None;
    let mut data = None;
    for (key, value) in members {
        match (key.as_str(), value) {
            ("code", Typed::Number(n)) => code = Some(n as i32),
            ("message", Typed::String(s)) => text = Some(s),
            ("data", value) => data = Some(value),
            other => panic!("{other:?}"),
        }
    }
    Outcome::Error(Failure {
        code: code.unwrap(),
        message: text.unwrap(),
        data,
    })
}

/// The core's `shell.swarm_api` params, read back into the call.
pub fn node_call(params: &Value) -> NodeCall {
    let form = *FORMS
        .iter()
        .find(|f| params["form"] == f.as_str())
        .unwrap_or_else(|| panic!("{params}"));
    assert_eq!(params["method"], form.method());
    assert_eq!(params["stream"], form.streams());
    let pairs = |v: &Value| -> Vec<(String, String)> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|pair| {
                (
                    pair[0].as_str().unwrap().to_owned(),
                    pair[1].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let body = params.get("body").map(|body| match body.get("base64") {
        Some(text) => Body::Base64(
            base64::engine::general_purpose::STANDARD
                .decode(text.as_str().unwrap())
                .unwrap(),
        ),
        None => Body::Stream {
            bytes: body["stream"].as_u64().unwrap(),
        },
    });
    NodeCall {
        form,
        path: params["path"].as_str().unwrap().to_owned(),
        query: pairs(&params["query"]),
        headers: pairs(&params["headers"]),
        body,
        max_bytes: params["max_bytes"].as_u64().unwrap() as usize,
        feed: params.get("feed").map(|feed| FeedRef {
            owner: logic::unhex(feed["owner"].as_str().unwrap())
                .try_into()
                .unwrap(),
            index: feed["index"].as_u64().unwrap(),
        }),
        tree: params.get("tree").map(|tree| TreeRef {
            length: tree["length"].as_u64().unwrap(),
            depth: tree["depth"].as_u64().unwrap() as u8,
        }),
    }
}

/// Main's answer for a node's whole reply, or its failure before one.
pub fn reply_json(event: &Event) -> Value {
    match event {
        Event::Reply(reply) => json!({
            "status": reply.status,
            "status_text": reply.status_text,
            "headers": reply.headers.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
            "body_base64": base64::engine::general_purpose::STANDARD.encode(&reply.body),
        }),
        Event::Failed(failed) => json!({
            "failed": match failed {
                Failed::Unreachable => "unreachable",
                Failed::Error => "error",
                Failed::Aborted => "aborted",
                Failed::TooLarge => "too_large",
                Failed::Busy => "busy",
                Failed::Stopped => "stopped",
            }
        }),
        other => panic!("not a whole call's answer: {other:?}"),
    }
}

/// The signer each feed or signing rule on in `grants` covers, recorded as
/// a user's grant through the core records it (design 0015, "The rule's
/// signer"): the owner of the site's active identity's key in `feeds`, from
/// keys.json's test keys (the vault's mnemonic). The vectors run the
/// reference's rules, which cover whatever signer the site has; the core's
/// cover the signer they were turned on for, which these are. A site with
/// no identity that can sign keeps the rule with none.
pub fn with_signers(
    mut grants: Value,
    feeds: &fc_swarm_provider::stores::feeds::FeedStore,
) -> Value {
    use fc_swarm_provider::machine::SignKey;
    let text = logic::text_of("keys.json");
    let index = fc_json::index::Index::new(&text).unwrap();
    let keys = logic::keys(&index);
    let Some(entries) = grants.as_object_mut() else {
        return grants;
    };
    for (key, entry) in entries.iter_mut() {
        let owner = feeds
            .active_signer(&JsString::from(key.as_str()))
            .map(|sign| {
                let signing = match sign {
                    SignKey::BeeWallet => &keys.bee,
                    SignKey::Publisher(index) => &keys.publishers[&u64::from(index)],
                    SignKey::SitePublisher(site) => keys.site(site),
                };
                fc_approval::stores::signer_text(&fc_evm::address_of(signing))
            });
        for (flag, field) in [("feeds", "feedsSigner"), ("signing", "signingSigner")] {
            if entry["autoApprove"][flag] == true {
                entry[field] = owner.clone().map_or(Value::Null, Value::String);
            }
        }
    }
    grants
}

/// `swarm-permissions.json` for the world's grants, rules and messaging
/// grants, each rule's signer recorded ([`with_signers`]).
pub fn grants_json(world: &TestWorld) -> Value {
    with_signers(grants_json_bare(world), &world.feeds)
}

/// [`grants_json`] as the reference writes it, with no signer.
fn grants_json_bare(world: &TestWorld) -> Value {
    let mut grants = serde_json::Map::new();
    for key in &world.grants {
        let rule = |flag: &str| world.rules.iter().any(|(k, f)| k == key && *f == flag);
        let mut entry = json!({
            "origin": key.as_str(), "connectedAt": 1, "lastUsed": 1,
            "autoApprove": {
                "publish": rule("publish"), "feeds": rule("feeds"),
                "signing": rule("signing"), "messaging": rule("messaging"),
                "storage": rule("storage"),
            },
        });
        if world.messaging.contains(key) {
            entry["messaging"] = json!({ "grantedAt": 1 });
        }
        // Its ACT grants (#1187), each publisher's compressed key.
        let act: serde_json::Map<String, Value> = world
            .act
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, publisher)| (publisher.clone(), json!({ "grantedAt": 1 })))
            .collect();
        if !act.is_empty() {
            entry["act"] = Value::Object(act);
        }
        // Its storage grant and its batch claims (#1416), the claims in
        // their order, oldest first, as `addedAt`s that keep it.
        let claims = world.claims.get(key).map(Vec::as_slice).unwrap_or_default();
        if world.storage.contains(key) || !claims.is_empty() {
            let batches: serde_json::Map<String, Value> = claims
                .iter()
                .zip(1u64..)
                .map(|(claim, at)| {
                    let relay = serde_json::from_str::<Value>(
                        &claim.relay.stringify().unwrap_or_else(|| "null".to_owned()),
                    )
                    .unwrap();
                    (
                        claim.batch_id.as_str().to_owned(),
                        json!({ "relay": relay, "addedAt": at }),
                    )
                })
                .collect();
            entry["storage"] = if world.storage.contains(key) {
                json!({ "grantedAt": 1, "batches": batches })
            } else {
                json!({ "batches": batches })
            };
        }
        grants.insert(key.as_str().to_owned(), entry);
    }
    Value::Object(grants)
}

/// A typed value of the vectors as main sends it: the vectors' own forms
/// (`string_json`, `string_repeat`) expanded into `{ string }`.
pub fn wire_typed(v: V<'_, '_>) -> String {
    let (tag, content) = v.members().next().unwrap();
    match logic::string(tag).as_str() {
        "string_json" => format!(r#"{{"string":{}}}"#, logic::string(content)),
        "string_repeat" => {
            let unit = logic::string(content);
            let text = unit.repeat(logic::number(logic::get(v, "count")) as usize);
            format!(r#"{{"string":{}}}"#, serde_json::to_string(&text).unwrap())
        }
        "array" => {
            let items: Vec<String> = content
                .children()
                .map(|item| {
                    if item.get("hole").is_some() {
                        r#"{"hole":true}"#.to_owned()
                    } else {
                        wire_typed(item)
                    }
                })
                .collect();
            format!(r#"{{"array":[{}]}}"#, items.join(","))
        }
        "object" => {
            let pairs: Vec<String> = content
                .children()
                .map(|pair| {
                    let mut it = pair.children();
                    let (key, value) = (it.next().unwrap(), it.next().unwrap());
                    format!("[{},{}]", key.raw(), wire_typed(value))
                })
                .collect();
            format!(r#"{{"object":[{}]}}"#, pairs.join(","))
        }
        _ => v.raw().to_owned(),
    }
}

/// Whether a typed value carries a part main streams (SWM-4 PR 6).
pub fn has_part(v: V<'_, '_>) -> bool {
    v.raw().contains("\"part\":")
}
