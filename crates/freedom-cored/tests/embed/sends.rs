//! A payment sent by the engine itself (design 0022, SND-3): the real engine
//! in this process, with the test playing the app and the chain's node. And
//! again by desktop's core, under main's hello that takes `sends` (design
//! 0025, DSK-1), with the test playing main ([`again_on_desktop`]).

use fc_evm::{SignedTx, decode_signed, parse_bytes};

use super::*;

/// The wallet's second account, of ABANDON_MNEMONIC.
pub const SECOND: &str = "0x78839F6054d7ed13918bAe0473BA31b1Ca9D7265";
pub const SHOP: &str = "0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB";
pub const TOKEN: &str = "0xCdCDCdCdcdcdcdCdcDcDCdcDcDCdCdcdCdcDCDcD";
pub const GWEI: u64 = 1_000_000_000;
/// The endpoint names are looked up over.
pub const NAMES: &str = "n1";

/// The app and its chain's node.
pub struct Payer {
    pub shell: Shell,
    /// `eth_getTransactionCount`'s answer.
    pub count: Value,
    /// What the node answers the next broadcasts, the last one from then on.
    pub broadcasts: VecDeque<Value>,
    /// Methods whose requests wait in `held`, unanswered.
    pub hold: Vec<&'static str>,
    pub held: Vec<Value>,
    /// The node's gas price, its tip (a legacy chain's has none), and its
    /// answer to an estimate.
    pub gas_price: u64,
    pub tip: Option<u64>,
    pub estimate: Value,
    /// What else the engine asks the app for, and the name lookups' calls, in
    /// a test that answers them.
    pub asks: Option<VecDeque<Value>>,
    /// What the node was asked: the method, and the first parameter.
    pub seen: Vec<(String, Value)>,
    /// The engine's events.
    pub events: Vec<String>,
    /// The engine's cancels of its requests to the app, which no test but a
    /// Ledger's answers.
    pub cancels: Vec<Value>,
    /// What Colibri was asked. It always fails.
    pub colibri: Vec<String>,
    /// What the node says of blocks and receipts. None: it has none.
    #[cfg(feature = "testhooks")]
    pub chain: Option<chain::Chain>,
    /// What the node answers the reads no other member does, where it
    /// answers them: a Safe's, say. The method and its params, and the
    /// result.
    pub reads: Option<Reads>,
    pub done: BTreeMap<u64, Value>,
}

/// A node's answers to reads ([`Payer::reads`]).
pub type Reads = Box<dyn Fn(&str, &Value) -> Option<Value>>;

/// The node took it: it answers its hash.
pub fn accepts() -> Value {
    json!("accepts")
}

/// The node's own error.
pub fn refuses(code: i64, message: &str) -> Value {
    json!({ "error": { "code": code, "message": message } })
}

/// The request never left the phone.
pub fn unsent() -> Value {
    json!({ "not_sent": true })
}

pub fn chains() -> Value {
    let chain = |id: u64| {
        json!({
            "chain_id": id, "display_name": id.to_string(),
            "read_order": ["direct"], "broadcast_order": ["direct"],
            "quorum": { "k": 3, "m": 2, "timeout_ms": 5000 },
            "rpc": [{ "endpoint": format!("e{id}"), "user_configured": false }],
            "prover": null, "myotis": false,
        })
    };
    json!({ "chains": [chain(1), chain(100)] })
}

impl Payer {
    /// An open wallet with nothing sent yet.
    pub fn new(root: &Path) -> Payer {
        let mut payer = Payer::over(root);
        let made = payer.shell.chrome("vault.import", import());
        assert!(made["result"].is_object(), "{made}");
        payer.opens();
        payer
    }

    /// An engine on what is at `root`.
    pub fn over(root: &Path) -> Payer {
        Payer::over_with(root, &[], false)
    }

    /// [`Payer::over`], its hello handing over the stores `more` too, and
    /// declaring SAFE-3's `safe3` where `safe3` is true.
    pub fn over_with(root: &Path, more: &[&'static str], safe3: bool) -> Payer {
        let mut shell = Shell::over(root, KEYS.stores());
        shell.moved = vec!["intents", "payments"];
        shell.moved.extend(more);
        shell.grants = vec!["dapp"];
        shell.safe3 = safe3;
        shell.hello();
        let set = shell.call("shell", "chain.configure", chains());
        assert!(set["result"].is_object(), "{set}");
        Payer {
            shell,
            count: json!("0x7"),
            broadcasts: VecDeque::from([accepts()]),
            hold: Vec::new(),
            held: Vec::new(),
            gas_price: 40 * GWEI,
            tip: Some(2 * GWEI),
            estimate: json!({ "result": "0xc350" }),
            asks: None,
            seen: Vec::new(),
            events: Vec::new(),
            cancels: Vec::new(),
            colibri: Vec::new(),
            #[cfg(feature = "testhooks")]
            chain: None,
            reads: None,
            done: BTreeMap::new(),
        }
    }

    pub fn opens(&mut self) {
        let opened = self.shell.opens();
        assert!(opened["result"].is_object(), "{opened}");
    }

    /// Plays the node until request `id` is answered.
    pub fn answer(&mut self, id: u64) -> Value {
        loop {
            if let Some(answer) = self.done.remove(&id) {
                return answer;
            }
            self.turn();
        }
    }

    /// Takes one message of the engine's.
    pub fn turn(&mut self) {
        let call = self.shell.calls.recv_timeout(READ_TIMEOUT);
        let call = call.unwrap_or_else(|_| panic!("nothing came after {:?}", self.asks));
        match call {
            Call::Frame(0x01, payload) => {
                let message: Value = serde_json::from_slice(&payload).unwrap();
                match message["type"].as_str() {
                    Some("response") => {
                        let id = message["id"].as_u64().unwrap();
                        self.done.insert(id, message);
                    }
                    Some("request") if message["method"] == "shell.rpc" => self.asked(message),
                    // Its own timer's, and answered by nobody.
                    Some("request") if message["method"] == "shell.prefetch" => {}
                    Some("request") if message["method"] == "shell.verified" => {
                        let method = message["params"]["method"].as_str().unwrap();
                        self.colibri.push(method.to_owned());
                        self.shell.send(&json!({
                            "type": "response", "id": message["id"],
                            "error": { "code": "network", "message": "no prover" },
                        }));
                    }
                    Some("request") => match &mut self.asks {
                        Some(asks) => asks.push_back(message),
                        None => panic!("{message}"),
                    },
                    // The core's cancel of one of its requests to main.
                    Some("cancel") => self.cancels.push(message),
                    Some("event") => {
                        self.events
                            .push(message["event"].as_str().unwrap().to_owned());
                    }
                    _ => {}
                }
            }
            Call::Frame(..) => {}
            Call::Ended(end) => panic!("ended: {end:?}"),
        }
    }

    fn asked(&mut self, request: Value) {
        let method = method_of(&request);
        if request["params"]["endpoint"] == NAMES {
            match common::naming_recorded().get(&method) {
                // The name's own record is the test's to give.
                Some(text) if method != "eth_call" => {
                    let answer: Value = serde_json::from_str(text).unwrap();
                    self.node(&request, &answer);
                }
                _ => self.asks.as_mut().unwrap().push_back(request),
            }
            return;
        }
        self.seen
            .push((method.clone(), params_of(&request)[0].clone()));
        if self.hold.contains(&method.as_str()) {
            self.held.push(request);
        } else {
            self.answers(&request);
        }
    }

    /// The node's answer to `request`.
    fn answers(&mut self, request: &Value) {
        #[cfg(feature = "testhooks")]
        if let Some(answer) = self.of_the_chain(request) {
            return self.node(request, &answer);
        }
        let read = self.reads.as_ref().and_then(|reads| {
            let params = params_of(request);
            reads(&method_of(request), &params)
        });
        if let Some(result) = read {
            return self.node(request, &json!({ "result": result }));
        }
        let answer = match method_of(request).as_str() {
            "eth_getTransactionCount" => json!({ "result": self.count }),
            "eth_sendRawTransaction" => {
                let next = match self.broadcasts.len() {
                    1 => self.broadcasts[0].clone(),
                    _ => self.broadcasts.pop_front().unwrap(),
                };
                if next == accepts() {
                    let raw = params_of(request)[0].as_str().unwrap().to_owned();
                    json!({ "result": hash_of(&raw) })
                } else {
                    next
                }
            }
            "eth_gasPrice" if self.gas_price > 0 => {
                json!({ "result": format!("{:#x}", self.gas_price) })
            }
            "eth_maxPriorityFeePerGas" if self.tip.is_some() => {
                json!({ "result": format!("{:#x}", self.tip.unwrap()) })
            }
            "eth_gasPrice" | "eth_maxPriorityFeePerGas" | "eth_getBlockByNumber" => {
                refuses(-32601, "the method does not exist")
            }
            "eth_estimateGas" => self.estimate.clone(),
            // What a broadcast is looked for by.
            "eth_getTransactionByHash" | "eth_getTransactionReceipt" => json!({ "result": null }),
            other => panic!("{other}"),
        };
        self.node(request, &answer);
    }

    #[cfg(feature = "testhooks")]
    fn of_the_chain(&self, request: &Value) -> Option<Value> {
        let (method, params) = (method_of(request), params_of(request));
        let reads = match method.as_str() {
            "eth_getTransactionCount" => params[1].is_object(),
            method => method.starts_with("eth_getBlock") || method == "eth_getTransactionReceipt",
        };
        let chain = self.chain.as_ref().filter(|_| reads)?;
        Some(match chain.result(&method, &params, 0) {
            Some(result) => json!({ "result": result }),
            None => refuses(-32000, "the node failed"),
        })
    }

    /// `answer`, as the node's to `request`.
    pub fn node(&mut self, request: &Value, answer: &Value) {
        let result = if answer.get("not_sent").is_some() {
            answer.clone()
        } else {
            let mut text = answer.clone();
            text["jsonrpc"] = json!("2.0");
            text["id"] = body_of(request)["id"].clone();
            json!({ "status": 200, "body": b64(&text.to_string()) })
        };
        self.reply(request, &result);
    }

    /// The app's answer to `request`.
    pub fn reply(&mut self, request: &Value, result: &Value) {
        self.shell
            .send(&json!({ "type": "response", "id": request["id"], "result": result }));
    }

    /// Holds the node's answers to `method` until [`Payer::lets_go`].
    pub fn holds(&mut self, method: &'static str) {
        self.hold.push(method);
    }

    /// Waits until `count` requests are held.
    pub fn holding(&mut self, count: usize) {
        while self.held.len() < count {
            self.turn();
        }
    }

    pub fn lets_go(&mut self) {
        self.hold.clear();
        for request in std::mem::take(&mut self.held) {
            self.answers(&request);
        }
    }

    pub fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.begin(method, params);
        self.answer(id)
    }

    /// Begins the app's `method`, or main's. On desktop a resend, a closing
    /// and a discarding present the user's token, as main asks for it
    /// (design 0025, Q33, Q32), unless the test gives one.
    pub fn begin(&mut self, method: &str, params: Value) -> u64 {
        let params = self.mains_token(method, params);
        self.shell.begin("shell", method, params)
    }

    /// `params`, with the token desktop's main presents for a resend, a
    /// closing or a discarding (`intent-ipc.js` `resendBinding`,
    /// `closeBinding`, and design 0025's `intent-discard`, bound as a
    /// closing): minted for the payment as the journal has it, with its
    /// latest hash, the one a desktop resends, or every hash it has. For one
    /// the journal doesn't have main mints none (`heldView`): the test
    /// presents one that names nothing, and hears the core's refusal.
    pub fn mains_token(&mut self, method: &str, mut params: Value) -> Value {
        let kind = match method {
            "send.again" => "intent-resend",
            "send.close" => "intent-close",
            "send.discard" => "intent-discard",
            _ => return params,
        };
        if !desktop() || params.get("token").is_some() {
            return params;
        }
        let got = self.call("intents.get", json!({ "intent_id": params["intent_id"] }));
        let view = &got["result"]["intent"];
        if !view.is_object() {
            params["token"] = json!("none");
            return params;
        }
        let mut payload = json!({
            "intent_id": view["intentId"], "chain_id": view["chainId"].to_string(),
            "sender": view["sender"], "nonce": view["nonce"].to_string(),
        });
        match kind {
            "intent-resend" => payload["hash"] = view["hash"].clone(),
            _ => {
                let hashes = view["hashes"].as_array().unwrap().iter();
                payload["hashes"] = hashes.map(|of| of["hash"].clone()).collect();
            }
        }
        params["token"] = json!(self.issues(json!({ "kind": kind, "payload": payload })));
        params
    }

    /// The user's yes to `tx` from account `index`: a token.
    pub fn confirms(&mut self, index: u32, tx: &Value) -> String {
        self.issues(
            json!({ "kind": "wallet-send", "account": index, "payload": { "tx": tx }, "fee_ack": true }),
        )
    }

    pub fn issues(&mut self, params: Value) -> String {
        let params = self.mains_form(params);
        let issued = self.call("approval.issue", params);
        let token = issued["result"]["token"].as_str();
        token.unwrap_or_else(|| panic!("{issued}")).to_owned()
    }

    /// An `intent-replace` as desktop's main asks for it: the payment as the
    /// journal has it, at its nonce and with the new fees, for the account
    /// that signed it (`intent-ipc.js` `replaceBinding`). An app names only
    /// the payment and the fees, and the core reads the rest.
    fn mains_form(&mut self, mut params: Value) -> Value {
        let asked = &params["payload"];
        if !desktop() || params["kind"] != "intent-replace" || asked.get("fees").is_none() {
            return params;
        }
        let fees = asked["fees"].clone();
        let got = self.call("intents.get", json!({ "intent_id": asked["intent_id"] }));
        let (view, fields) = (&got["result"]["intent"], &got["result"]["intent"]["fields"]);
        let mut tx = fees.clone();
        tx["type"] = json!(if fees.get("gas_price").is_some() {
            0
        } else {
            2
        });
        tx["chain_id"] = json!(view["chainId"].to_string());
        tx["nonce"] = json!(view["nonce"].to_string());
        tx["gas_limit"] = fields["gasLimit"].clone();
        for member in ["to", "value", "data"] {
            tx[member] = fields[member].clone();
        }
        params["account"] = view["context"]["walletIndex"].clone();
        params["payload"] =
            json!({ "intent_id": view["intentId"], "sender": view["sender"], "tx": tx });
        params
    }

    /// Starts sending `tx`, approved, from the wallet's account `index`.
    pub fn starts(&mut self, index: u32, tx: &Value) -> u64 {
        let token = self.confirms(index, tx);
        self.starts_with(index, tx, &token)
    }

    fn starts_with(&mut self, index: u32, tx: &Value, token: &str) -> u64 {
        let address = [WALLET, SECOND][index as usize];
        let params = json!({
            "account": index, "expect": { "address": address, "kind": "vault" },
            "tx": tx, "token": token, "asset": { "symbol": "xDAI", "decimals": 18 },
        });
        self.shell.begin("shell", "send.start", params)
    }

    pub fn sends(&mut self, tx: &Value) -> Value {
        let id = self.starts(0, tx);
        self.answer(id)
    }

    pub fn held_payments(&mut self) -> Vec<Value> {
        let list = self.call("send.list", json!({}));
        assert_eq!(list["result"]["next"], Value::Null, "{list}");
        list["result"]["payments"].as_array().unwrap().clone()
    }

    pub fn history(&mut self) -> Vec<Value> {
        let recent = self.call("payments.get_recent", json!({}));
        recent["result"]["payments"].as_array().unwrap().clone()
    }

    /// The raw transactions the node was given.
    pub fn sent(&self) -> Vec<String> {
        let sent = self
            .seen
            .iter()
            .filter(|(m, _)| m == "eth_sendRawTransaction");
        sent.map(|(_, raw)| raw.as_str().unwrap().to_owned())
            .collect()
    }

    /// The journal's lines, by their type.
    pub fn journal(&self) -> Vec<Value> {
        journal(&self.shell.root)
    }

    pub fn kinds(&self) -> Vec<String> {
        let lines = self.journal();
        lines
            .iter()
            .map(|line| line["type"].as_str().unwrap().to_owned())
            .collect()
    }
}

static KEYS: LazyLock<Arc<Memory>> = LazyLock::new(Arc::default);

/// The key store of the phone these tests are on.
pub fn keys() -> &'static Arc<Memory> {
    &KEYS
}

pub fn journal(root: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(root.join("userData/wallet-intents.jsonl"));
    let text = text.unwrap_or_default();
    let line = |line| serde_json::from_str::<Value>(line).unwrap()["record"].take();
    text.lines().map(line).collect()
}

fn body_of(request: &Value) -> Value {
    serde_json::from_str(request["params"]["body"].as_str().unwrap()).unwrap()
}

pub fn method_of(request: &Value) -> String {
    body_of(request)["method"].as_str().unwrap().to_owned()
}

pub fn params_of(request: &Value) -> Value {
    body_of(request)["params"].clone()
}

pub fn decoded(raw: &str) -> SignedTx {
    decode_signed(&parse_bytes(raw, "raw").unwrap()).unwrap()
}

pub fn sender_of(tx: &SignedTx) -> String {
    fc_evm::checksum_address(&tx.signer().unwrap())
}

pub fn hash_of(raw: &str) -> String {
    fc_evm::to_hex(&fc_evm::keccak256(&parse_bytes(raw, "raw").unwrap()))
}

/// A payment of `value` to the shop.
pub fn coins(value: u64) -> Value {
    json!({
        "type": 2, "chain_id": "100", "gas_limit": "21000", "to": SHOP,
        "value": value.to_string(), "data": "0x",
        "max_fee_per_gas": (30 * GWEI).to_string(),
        "max_priority_fee_per_gas": (2 * GWEI).to_string(),
    })
}

/// The names of `value`'s members, and of theirs, as the journal has them:
/// `chainId` is `chain_id`.
pub fn snake(value: &Value) -> Value {
    let Some(members) = value.as_object() else {
        return value.clone();
    };
    let name = |name: &str| {
        name.chars().fold(String::new(), |mut name, c| {
            if c.is_ascii_uppercase() {
                name.push('_');
            }
            name.push(c.to_ascii_lowercase());
            name
        })
    };
    members
        .iter()
        .map(|(key, value)| (name(key), snake(value)))
        .collect()
}

/// `value` with every address in lowercase, as the reference writes some of
/// them as they were given.
fn lower(value: &Value) -> Value {
    match value {
        Value::String(text) if text.len() == 42 => json!(text.to_lowercase()),
        other => other.clone(),
    }
}

/// `of`'s members, but for those named.
fn without(mut of: Value, names: &[&str]) -> Value {
    for name in names {
        of.as_object_mut().unwrap().remove(*name);
    }
    of
}

/// A payment's id, and its signed transactions' hashes.
type Paid = (Value, Vec<Value>);

/// `vectors/sends.json`'s `runs` that end a payment, or those that don't.
pub fn runs(that_end: bool) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sends.json");
    let mut vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut runs = std::mem::take(vectors["runs"].as_array_mut().unwrap());
    runs.retain(|run| {
        let steps = run["steps"].as_array().unwrap();
        steps.iter().any(|step| step["do"] == "ends") == that_end
    });
    runs
}

/// Whole payments of the reference, by the same account over the same chain.
/// The engine sends the same bytes, writes the same lines and rows, and says
/// the same.
#[test]
fn the_references_payments_go_the_same_way() {
    let _alone = alone();
    let runs = runs(false);
    assert_eq!(runs.len(), 20);
    for run in runs {
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.replays(&run);
        assert_eq!(payer.shell.close(), End::Closed);
    }
}

impl Payer {
    /// Does `run`'s steps until one ends a payment, and gives that. `intents`
    /// are the payments' ids and signed hashes, by the reference's numbers.
    pub fn replays(&mut self, run: &Value) -> Option<(Value, Vec<Paid>)> {
        let id = run["id"].as_str().unwrap();
        let payer = self;
        let mut intents: Vec<Paid> = Vec::new();
        for (at, step) in run["steps"].as_array().unwrap().iter().enumerate() {
            let place = format!("{id}, step {at}");
            if step["do"] == "ends" {
                return Some((step.clone(), intents));
            }
            payer.broadcasts = VecDeque::from([match &step["node"] {
                Value::String(what) if what == "unsent" => unsent(),
                other => other.clone(),
            }]);
            let before = (payer.journal().len(), payer.sent().len());
            let paid = step["payment"]
                .as_u64()
                .map(|at| intents[at as usize].clone());
            let answer = match step["do"].as_str().unwrap() {
                "start" => {
                    payer.count = step["count"].clone();
                    let mut tx = snake(&step["tx"]);
                    let price = tx.get("gas_price").is_some();
                    tx["type"] = json!(if price { 0 } else { 2 });
                    tx["chain_id"] = json!("100");
                    if tx.get("data").is_none() {
                        tx["data"] = json!("0x");
                    }
                    payer.sends(&tx)
                }
                "again" => {
                    let (intent, hashes) = paid.unwrap();
                    let mut params = json!({ "intent_id": intent });
                    if let Some(of) = step["of"].as_u64() {
                        params["hash"] = hashes[of as usize].clone();
                    }
                    // A desktop resends only the latest transaction, as the
                    // reference's Payments waiting does (design 0025, Q33):
                    // an earlier one isn't offered, and nothing is written
                    // or sent.
                    if desktop()
                        && params
                            .get("hash")
                            .is_some_and(|of| hashes.last() != Some(of))
                    {
                        let refused = payer.call("send.again", params);
                        let code = &refused["error"]["data"]["code"];
                        assert_eq!(code, "SEND_NOT_OFFERED", "{place}: {refused}");
                        assert_eq!(payer.journal().len(), before.0, "{place}");
                        assert_eq!(payer.sent().len(), before.1, "{place}");
                        continue;
                    }
                    payer.call("send.again", params)
                }
                _ => {
                    let (intent, _) = paid.unwrap();
                    let fees = snake(&step["fees"]);
                    let token = payer.issues(json!({
                        "kind": "intent-replace", "fee_ack": true,
                        "payload": { "intent_id": intent, "fees": fees },
                    }));
                    let params = json!({ "intent_id": intent, "fees": fees, "token": token });
                    payer.call("send.replace", params)
                }
            };
            assert_eq!(json!(payer.sent()[before.1..]), step["sent"], "{place}");
            let lines = payer.journal().split_off(before.0);
            let theirs = step["journal"].as_array().unwrap();
            assert_eq!(lines.len(), theirs.len(), "{place}: {answer}");
            for (line, theirs) in lines.iter().zip(theirs) {
                let (kind, theirs) = theirs.as_object().unwrap().iter().next().unwrap();
                if kind == "commit" && theirs["via"] == "original" {
                    intents.push((line["intent_id"].clone(), Vec::new()));
                }
                let of = theirs["intentId"]
                    .as_str()
                    .map_or(intents.len() - 1, |payment| {
                        payment.strip_prefix("payment-").unwrap().parse().unwrap()
                    });
                if kind == "commit" {
                    intents[of].1.push(line["hash"].clone());
                }
                assert_eq!(line["intent_id"], intents[of].0, "{place}");
                // The ids are each its own. A commit's line has the bytes'
                // fields too, and an outcome's the hash.
                let more = match kind.as_str() {
                    "commit" => "fields",
                    "outcome" => "hash",
                    _ => "",
                };
                let own = ["type", "run", "at", "intent_id", "handoff_id", more];
                let mut theirs = without(snake(theirs), &["intent_id", "handoff_id"]);
                if kind == "commit" {
                    theirs["sender"] = lower(&theirs["sender"]);
                }
                assert_eq!(line["type"], json!(kind), "{place}");
                assert_eq!(without(line.clone(), &own), theirs, "{place}");
            }
            payer.has_rows(&step["history"], &intents, &place);
            let theirs = &step["answer"];
            if theirs["hash"].is_string() {
                let ours = &answer["result"];
                for (name, member) in [
                    ("outcome", "outcome"),
                    ("hash", "hash"),
                    ("nonce", "nonce"),
                    ("paymentId", "payment_id"),
                ] {
                    assert_eq!(ours[member], theirs[name], "{place}: {answer}");
                }
            } else {
                // The reference has no outcome where nothing was signed.
                let outcome = theirs["outcome"].as_str().unwrap_or("not_sent");
                assert_eq!(reason(&answer)[0], outcome, "{place}");
                if theirs["code"] == "INTENT_FEE_TOO_LOW" {
                    assert_eq!(reason(&answer)[1], "fees");
                }
            }
        }
        None
    }

    /// The history is the reference's.
    pub fn has_rows(&mut self, theirs: &Value, intents: &[Paid], place: &str) {
        let mut rows = self.history();
        rows.reverse();
        let theirs = theirs.as_array().unwrap();
        assert_eq!(rows.len(), theirs.len(), "{place}");
        for (row, theirs) in rows.iter().zip(theirs) {
            for (name, value) in theirs.as_object().unwrap() {
                if name != "metadata" {
                    assert_eq!(lower(&row[name]), lower(value), "{place}: {name}");
                }
            }
            let mut metadata = theirs["metadata"].clone();
            let of = metadata["intentId"].as_str().unwrap();
            let of: usize = of.strip_prefix("payment-").unwrap().parse().unwrap();
            metadata["intentId"] = intents[of].0.clone();
            // The core's own, from the app: what the token is called.
            let ours = without(row["metadata"].clone(), &["symbol", "decimals"]);
            assert_eq!(ours, metadata, "{place}");
        }
    }
}

#[test]
fn a_payment_goes_out_and_is_kept() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    let sent = payer.sends(&coins(5));
    let raw = payer.sent();
    let [raw] = raw.as_slice() else {
        panic!("{raw:?}")
    };
    let tx = decoded(raw);
    assert_eq!((tx.nonce(), sender_of(&tx)), (7, WALLET.to_owned()));
    let result = &sent["result"];
    let lines = payer.journal();
    assert_eq!(
        *result,
        json!({
            "outcome": "sent", "hash": hash_of(raw), "nonce": 7,
            "intent_id": lines[0]["intent_id"], "payment_id": 1,
        }),
        "{sent}"
    );
    assert_eq!(payer.kinds(), ["commit", "handoff", "outcome"]);
    assert_eq!(lines[0]["raw"], json!(raw));
    assert_eq!(lines[2]["outcome"], "sent");
    let row = &payer.history()[0];
    assert_eq!(
        (
            &row["txHash"],
            &row["fromAddress"],
            &row["toAddress"],
            &row["amount"],
            &row["status"]
        ),
        (
            &json!(hash_of(raw)),
            &json!(WALLET),
            &json!(SHOP),
            &json!("5"),
            &json!("pending")
        )
    );
    let list = payer.held_payments();
    assert_eq!(list[0]["attention"], "sent", "{list:?}");
    assert_eq!(payer.shell.close(), End::Closed);
}

fn reason(answer: &Value) -> Value {
    assert_eq!(code(answer), "send_failed", "{answer}");
    let data = &answer["error"]["data"];
    json!([data["outcome"], data["reason"]])
}

/// Refused, unknown, or never gone: each is told as what it is, and only what
/// may be out has a row in the history.
#[test]
fn every_ending_is_told_as_what_it_is() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    for (answer, told, attention, may) in [
        (
            refuses(-32000, "insufficient funds for gas * price + value"),
            json!(["rejected", "insufficient_funds"]),
            "refused",
            vec!["again"],
        ),
        (
            refuses(-32000, "transaction underpriced"),
            json!(["rejected", "fees"]),
            "refused",
            vec!["again", "replace"],
        ),
        (
            unsent(),
            json!(["not_sent", "provider"]),
            "not-sent",
            vec!["again", "discard"],
        ),
        (
            refuses(-32603, "Internal error"),
            json!("uncertain"),
            "uncertain",
            vec!["again", "replace"],
        ),
        (
            json!({ "result": format!("0x{}", "00".repeat(32)) }),
            json!("uncertain"),
            "uncertain",
            vec!["again", "replace"],
        ),
    ] {
        payer.broadcasts = VecDeque::from([answer.clone()]);
        let rows = payer.history().len();
        let sent = payer.sends(&coins(5));
        let held = payer.held_payments();
        let last = held.last().unwrap();
        if told == json!("uncertain") {
            assert_eq!(sent["result"]["outcome"], told, "{sent}");
            assert_eq!(sent["result"]["hash"], last["hash"]);
            assert_eq!(payer.history().len(), rows + 1);
        } else {
            assert_eq!(reason(&sent), told, "{answer}");
            let data = &sent["error"]["data"];
            assert_eq!(
                (&data["intent_id"], &data["earlier_out"]),
                (&last["intent_id"], &json!(false))
            );
            assert_eq!(payer.history().len(), rows);
        }
        assert_eq!(
            (&last["attention"], &last["may"]),
            (&json!(attention), &json!(may)),
            "{answer}"
        );
    }
    // Each took the nonce above the last one's.
    let held = payer.held_payments();
    let nonces: Vec<&Value> = held.iter().map(|payment| &payment["nonce"]).collect();
    assert_eq!(nonces, [7, 8, 9, 10, 11]);
    // One that a later payment waits behind can't be given up.
    assert_eq!(held[2]["may"], json!(["again"]), "{held:?}");
    let refused = payer.call("send.discard", json!({ "intent_id": held[2]["intent_id"] }));
    assert_eq!(
        refused["error"]["data"]["code"], "SEND_NOT_OFFERED",
        "{refused}"
    );
    assert_eq!(held[4]["may"], json!(["again", "replace"]));
    // Without a network now, the two that a node refused have left the phone
    // before, and what each was refused for still says what helps.
    for (place, may) in [(0, json!(["again"])), (1, json!(["again", "replace"]))] {
        payer.broadcasts = VecDeque::from([unsent()]);
        let rows = payer.history().len();
        let again = json!({ "intent_id": held[place]["intent_id"] });
        let again = payer.call("send.again", again);
        assert_eq!(reason(&again), json!(["not_sent", "provider"]));
        let now = &payer.held_payments()[place];
        assert_eq!(
            (&now["attention"], &now["may"]),
            (&json!("refused"), &may),
            "{now}"
        );
        assert_eq!(payer.history().len(), rows);
    }
    assert_eq!(payer.shell.close(), End::Closed);
}

/// The second payment of an account is signed only once the first is written
/// down and on its way, and another account's doesn't wait.
#[test]
fn an_account_sends_in_order() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    payer.shell.chrome("accounts.add_mnemonic", json!({}));
    payer.holds("eth_getTransactionCount");
    let ids = [
        payer.starts(0, &coins(1)),
        payer.starts(0, &coins(2)),
        payer.starts(1, &coins(3)),
        payer.starts(0, &coins(4)),
    ];
    payer.holding(2);
    let asked: Vec<&Value> = payer.seen.iter().map(|(_, first)| first).collect();
    assert_eq!(
        asked,
        [&json!(WALLET.to_lowercase()), &json!(SECOND.to_lowercase())]
    );
    payer.lets_go();
    payer.count = json!("0x8");
    let nonces = ids.map(|id| {
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        sent["result"]["nonce"].as_u64().unwrap()
    });
    // The third of the account gets one above those held, whatever the node
    // says of them.
    assert_eq!(nonces, [7, 8, 7, 9]);
    let values: Vec<String> = payer
        .sent()
        .iter()
        .map(|raw| decoded(raw).value().to_decimal())
        .collect();
    let of_first: Vec<&String> = values.iter().filter(|value| *value != "3").collect();
    assert_eq!(of_first, ["1", "2", "4"]);
    assert_eq!(payer.shell.close(), End::Closed);
}

/// Without a count there is no nonce, so nothing is signed, and the next
/// payment gets the one this would have had.
#[test]
fn a_payment_without_a_count_isnt_sent() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    for count in ["0x", "7", "latest", "0x20000000000000"] {
        payer.count = json!(count);
        let sent = payer.sends(&coins(1));
        assert_eq!(reason(&sent), json!(["not_sent", "provider"]), "{count}");
        assert_eq!(sent["error"]["data"].get("intent_id"), None);
    }
    payer.count = json!(null);
    assert_eq!(
        reason(&payer.sends(&coins(1))),
        json!(["not_sent", "provider"])
    );
    let token = payer.confirms(0, &coins(1));
    let id = payer.starts_with(0, &coins(1), &token);
    assert_eq!(reason(&payer.answer(id)), json!(["not_sent", "provider"]));
    payer.count = json!("0x7");
    // Its yes went with it.
    let id = payer.starts_with(0, &coins(1), &token);
    assert_eq!(code(&payer.answer(id)), "not_authorized");
    assert!(payer.journal().is_empty() && payer.sent().is_empty());
    let sent = payer.sends(&coins(1));
    assert_eq!(sent["result"]["nonce"], 7, "{sent}");
    assert_eq!(payer.shell.close(), End::Closed);
}

/// The same bytes again, in the same row of the history, and never while they
/// are on their way.
#[test]
fn a_held_payment_goes_out_again() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    payer.broadcasts = VecDeque::from([unsent(), refuses(-32603, "busy"), accepts()]);
    let first = payer.sends(&coins(5));
    let intent = first["error"]["data"]["intent_id"].clone();
    // No open wallet is needed: nothing is signed.
    payer.shell.chrome("vault.lock", json!({}));
    let again = payer.call("send.again", json!({ "intent_id": intent }));
    assert_eq!(again["result"]["outcome"], "uncertain", "{again}");
    payer.holds("eth_sendRawTransaction");
    // The app's chrome, or main: what acts is main's on desktop.
    let id = match desktop() {
        false => payer
            .shell
            .begin("chrome", "send.again", json!({ "intent_id": intent })),
        true => payer.begin("send.again", json!({ "intent_id": intent })),
    };
    payer.holding(1);
    let held = payer.held_payments();
    assert_eq!(held[0]["attention"], "sending");
    assert_eq!(held[0]["may"], json!([]));
    let meanwhile = payer.call("send.again", json!({ "intent_id": intent }));
    assert_eq!(
        meanwhile["error"]["data"]["code"], "SEND_NOT_OFFERED",
        "{meanwhile}"
    );
    payer.lets_go();
    let last = payer.answer(id);
    assert_eq!(last["result"]["outcome"], "sent", "{last}");
    assert_eq!(last["result"]["payment_id"], again["result"]["payment_id"]);
    assert_eq!(payer.history().len(), 1);
    let sent = payer.sent();
    assert!(
        sent.len() == 3 && sent.iter().all(|raw| *raw == sent[0]),
        "{sent:?}"
    );
    let history = payer.history();
    assert_eq!(history.len(), 1, "{history:?}");
    assert_eq!(
        history[0]["metadata"],
        json!({ "intentId": intent, "outcome": "sent" })
    );
    // Refused after it may have gone out: likely because it has.
    payer.broadcasts = VecDeque::from([refuses(-32000, "nonce too low")]);
    let late = payer.call("send.again", json!({ "intent_id": intent }));
    assert_eq!(reason(&late), json!(["rejected", "nonce"]));
    assert_eq!(late["error"]["data"]["earlier_out"], true, "{late}");
    assert_eq!(payer.held_payments()[0]["attention"], "uncertain");
    assert_eq!(payer.history(), history);
    // A later payment has a row of its own, and keeps it.
    payer.opens();
    payer.broadcasts = VecDeque::from([accepts()]);
    let later = payer.sends(&coins(6));
    let again = payer.call("send.again", json!({ "intent_id": intent }));
    assert_eq!(again["result"]["payment_id"], last["result"]["payment_id"]);
    let rows = payer.history();
    assert_eq!(
        [&rows[0]["txHash"], &rows[1]["txHash"]],
        [&later["result"]["hash"], &last["result"]["hash"]]
    );
    // Not one of the journal's.
    let unknown = payer.call("send.again", json!({ "intent_id": "an-unknown-payment" }));
    assert_eq!(
        unknown["error"]["data"]["code"], "INTENT_UNKNOWN",
        "{unknown}"
    );
    assert_eq!(payer.shell.close(), End::Closed);
}

/// The same payment at the same nonce, for more: the core has the payment,
/// and the app names only the fees.
#[test]
fn a_replacement_pays_more_for_the_same() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    payer.broadcasts = VecDeque::from([refuses(-32000, "transaction underpriced"), accepts()]);
    let first = payer.sends(&coins(5));
    let intent = first["error"]["data"]["intent_id"].clone();
    let offer = payer.call("send.fees", json!({ "intent_id": intent }));
    let offered = &offer["result"]["fees"];
    // Today's: twice the base fee of 38 gwei, and the tip.
    let raised = json!({
        "max_fee_per_gas": (78 * GWEI).to_string(),
        "max_priority_fee_per_gas": (22 * GWEI / 10).to_string(),
    });
    assert_eq!(*offered, raised, "{offer}");
    let issue = |fees: &Value| {
        json!({
            "kind": "intent-replace", "fee_ack": true,
            "payload": { "intent_id": intent, "fees": fees },
        })
    };
    // It is under way once more, so it can't be replaced now, and this yes is
    // spent. Refused each time: none of them is out.
    payer.broadcasts = VecDeque::from([refuses(-32000, "transaction underpriced"), accepts()]);
    let token = payer.issues(issue(&raised));
    let params = json!({ "intent_id": intent, "fees": raised, "token": token });
    payer.holds("eth_sendRawTransaction");
    let again = json!({ "intent_id": intent });
    let again = payer.begin("send.again", again);
    payer.holding(1);
    let early = payer.call("send.replace", params.clone());
    assert_eq!(
        early["error"]["data"]["code"], "SEND_NOT_OFFERED",
        "{early}"
    );
    payer.lets_go();
    let again = payer.answer(again);
    assert_eq!(reason(&again), json!(["rejected", "fees"]));
    assert_eq!(again["error"]["data"]["earlier_out"], false, "{again}");
    let late = payer.call("send.replace", params);
    assert_eq!(code(&late), "not_authorized", "{late}");
    let low = json!({ "max_fee_per_gas": "30000000000", "max_priority_fee_per_gas": "2200000000" });
    let token = payer.issues(issue(&low));
    let params = json!({ "intent_id": intent, "fees": low, "token": token });
    assert_eq!(
        reason(&payer.call("send.replace", params)),
        json!(["not_sent", "fees"])
    );
    // The token covers the fees that were shown, and no others.
    let token = payer.issues(issue(&raised));
    let mut more = raised.clone();
    more["max_fee_per_gas"] = json!((90 * GWEI).to_string());
    let params = json!({ "intent_id": intent, "fees": more, "token": token });
    let other = payer.call("send.replace", params);
    assert_eq!(code(&other), "not_authorized", "{other}");
    // Nor does one for a payment of the wallet's.
    let token = payer.confirms(0, &coins(5));
    let params = json!({ "intent_id": intent, "fees": raised, "token": token });
    let other = payer.call("send.replace", params);
    assert_eq!(code(&other), "not_authorized", "{other}");
    assert_eq!(payer.kinds().len(), 5);
    // Nor one from before the wallet was locked, wherever the lock found it.
    let token = payer.issues(issue(&raised));
    let params = json!({ "intent_id": intent, "fees": raised, "token": token });
    payer.holds("eth_getTransactionCount");
    let first = payer.starts(0, &coins(1));
    payer.holding(1);
    let waits = payer.shell.begin("shell", "send.replace", params.clone());
    payer.shell.begin("chrome", "vault.lock", json!({}));
    payer.lets_go();
    for id in [first, waits] {
        assert_eq!(code(&payer.answer(id)), "vault_locked");
    }
    payer.opens();
    let late = payer.call("send.replace", params);
    assert_eq!(code(&late), "not_authorized", "{late}");
    let token = payer.issues(issue(&raised));
    let params = json!({ "intent_id": intent, "fees": raised, "token": token });
    let replaced = payer.call("send.replace", params);
    assert_eq!(replaced["result"]["outcome"], "sent", "{replaced}");
    let sent = payer.sent();
    let [old, new] = [decoded(&sent[0]), decoded(&sent[2])];
    assert_eq!(
        (old.nonce(), old.to(), old.value()),
        (new.nonce(), new.to(), new.value())
    );
    assert_eq!(sender_of(&new), WALLET);
    assert_eq!(
        new.eip1559_fees().unwrap().0.to_decimal(),
        (78 * GWEI).to_string()
    );
    let held = payer.held_payments();
    assert_eq!((held.len(), &held[0]["fees"]), (1, &raised));
    assert_eq!(held[0]["hash"], replaced["result"]["hash"]);
    assert_eq!(payer.history()[0]["txHash"], replaced["result"]["hash"]);
    // It is out: another replacement isn't offered.
    let token = payer.issues(issue(&more));
    let params = json!({ "intent_id": intent, "fees": more, "token": token });
    let over = payer.call("send.replace", params);
    assert_eq!(over["error"]["data"]["code"], "SEND_NOT_OFFERED", "{over}");
    assert_eq!(payer.shell.close(), End::Closed);
}

/// A payment that never left can be given up, and its nonce is free again.
#[test]
fn a_payment_that_never_left_can_be_given_up() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    payer.broadcasts = VecDeque::from([unsent(), accepts()]);
    let first = payer.sends(&coins(5));
    let intent = first["error"]["data"]["intent_id"].clone();
    let given_up = payer.call("send.discard", json!({ "intent_id": intent }));
    assert_eq!(given_up["result"], json!({}), "{given_up}");
    assert!(payer.held_payments().is_empty());
    let twice = payer.call("send.discard", json!({ "intent_id": intent }));
    assert_eq!(twice["error"]["data"]["code"], "INTENT_NOT_HELD", "{twice}");
    let next = payer.sends(&coins(6));
    assert_eq!(next["result"]["nonce"], 7, "{next}");
    let intent = next["result"]["intent_id"].clone();
    let refused = payer.call("send.discard", json!({ "intent_id": intent }));
    assert_eq!(
        refused["error"]["data"]["code"], "SEND_NOT_OFFERED",
        "{refused}"
    );
    assert_eq!(payer.shell.close(), End::Closed);
}

/// A discard compacts the journal, as the reference's void does, and
/// compaction folds this run's finished tries into each payment's summary,
/// where a refused one counts as out. What the others show stays as it was
/// all the same: how each try of this run ended and why a node refused it,
/// so no replacement is offered that wasn't, and a try that never leaves
/// says no earlier one may be out (Codex's review of #801, A1).
#[test]
fn a_discard_keeps_how_the_others_ended() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    for answer in [
        refuses(-32000, "insufficient funds for gas * price + value"),
        accepts(),
        refuses(-32000, "transaction underpriced"),
        unsent(),
    ] {
        payer.broadcasts = VecDeque::from([answer]);
        payer.sends(&coins(5));
    }
    let shown = |held: &[Value]| -> Vec<Value> {
        let members = ["intent_id", "attention", "may", "gap", "reason_class"];
        let shown = |payment: &Value| json!(members.map(|name| payment.get(name)));
        held.iter().map(shown).collect()
    };
    let before = payer.held_payments();
    let told: Vec<(&Value, &Value)> = before
        .iter()
        .map(|payment| (&payment["attention"], &payment["may"]))
        .collect();
    assert_eq!(
        json!(told),
        json!([
            ["refused", ["again"]],
            ["sent", ["again"]],
            ["refused", ["again", "replace"]],
            ["not-sent", ["again", "discard"]],
        ])
    );
    let last = json!({ "intent_id": before[3]["intent_id"] });
    let given_up = payer.call("send.discard", last);
    assert_eq!(given_up["result"], json!({}), "{given_up}");
    // Compacted: the tries of this run are folded into the summaries.
    let kinds = payer.kinds();
    assert!(!kinds.iter().any(|kind| kind == "outcome"), "{kinds:?}");
    let after = payer.held_payments();
    assert_eq!(shown(&after), shown(&before[..3]));
    // A replacement the refusal didn't offer still isn't, and nothing goes.
    let refused = &before[0]["intent_id"];
    let raised = json!({
        "max_fee_per_gas": (78 * GWEI).to_string(),
        "max_priority_fee_per_gas": (22 * GWEI / 10).to_string(),
    });
    let token = payer.issues(json!({
        "kind": "intent-replace", "fee_ack": true,
        "payload": { "intent_id": refused, "fees": raised },
    }));
    let sent = payer.sent().len();
    let params = json!({ "intent_id": refused, "fees": raised, "token": token });
    let replaced = payer.call("send.replace", params);
    assert_eq!(
        replaced["error"]["data"]["code"], "SEND_NOT_OFFERED",
        "{replaced}"
    );
    assert_eq!(payer.sent().len(), sent);
    // A try that never leaves: no earlier one may be out, and the payment
    // stays refused, for the same reason.
    payer.broadcasts = VecDeque::from([unsent()]);
    let again = payer.call("send.again", json!({ "intent_id": refused }));
    assert_eq!(reason(&again), json!(["not_sent", "provider"]));
    assert_eq!(again["error"]["data"]["earlier_out"], false, "{again}");
    let now = payer.held_payments();
    assert_eq!(shown(&now[..1]), shown(&before[..1]));
    assert_eq!(payer.shell.close(), End::Closed);
}

/// A cancel ends a payment that waits or that has no nonce yet, with its
/// token, and does nothing to one that is on its way.
#[test]
fn a_cancel_ends_what_isnt_signed() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    let cancel = |payer: &Payer, id: u64| payer.shell.send(&json!({ "type": "cancel", "id": id }));
    payer.holds("eth_getTransactionCount");
    let [one, two] = [1, 2].map(|value| (payer.confirms(0, &coins(value)), coins(value)));
    let first = payer.starts_with(0, &one.1, &one.0);
    let second = payer.starts_with(0, &two.1, &two.0);
    let third = payer.starts(0, &coins(3));
    payer.holding(1);
    cancel(&payer, second);
    assert_eq!(code(&payer.answer(second)), "cancelled");
    cancel(&payer, first);
    assert_eq!(code(&payer.answer(first)), "cancelled");
    // The turn goes to the next one, and the answer to the first is dropped.
    payer.holding(2);
    payer.lets_go();
    payer.holds("eth_sendRawTransaction");
    payer.holding(1);
    cancel(&payer, third);
    payer.lets_go();
    let sent = payer.answer(third);
    assert_eq!(
        (&sent["result"]["outcome"], &sent["result"]["nonce"]),
        (&json!("sent"), &json!(7)),
        "{sent}"
    );
    for (token, tx) in [one, two] {
        let id = payer.starts_with(0, &tx, &token);
        assert_eq!(code(&payer.answer(id)), "not_authorized");
    }
    assert_eq!(payer.sent().len(), 1);
    assert_eq!(payer.shell.close(), End::Closed);
}

/// As many as the design says wait for an account's turn, and are under way.
#[test]
fn there_is_an_end_to_what_waits() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    payer.holds("eth_getTransactionCount");
    let mut ids: Vec<u64> = (1..=9)
        .map(|value| payer.starts(0, &coins(value)))
        .collect();
    let tenth = payer.starts(0, &coins(10));
    assert_eq!(code(&payer.answer(tenth)), "send_waiting");
    payer.lets_go();
    for id in ids.drain(..) {
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
    }
    payer.holds("eth_gasPrice");
    let intent = payer.held_payments()[0]["intent_id"].clone();
    let fees = json!({ "intent_id": intent });
    let ids = [(); 64].map(|()| payer.shell.begin("chrome", "send.fees", fees.clone()));
    for (method, params) in [("send.fees", &fees), ("send.again", &fees)] {
        let more = payer.call(method, params.clone());
        assert_eq!(code(&more), "busy", "{more}");
    }
    payer.lets_go();
    for id in ids {
        let offer = payer.answer(id);
        assert!(offer["result"]["fees"].is_object(), "{offer}");
    }
    assert_eq!(payer.call("send.again", fees)["result"]["outcome"], "sent");
    assert_eq!(payer.shell.close(), End::Closed);
}

/// A wallet that is locked, or locks before the signature, sends nothing.
#[test]
fn a_locked_wallet_sends_nothing() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    payer.holds("eth_getTransactionCount");
    let id = payer.starts(0, &coins(1));
    payer.holding(1);
    payer.shell.send(&json!({
        "type": "request", "id": 1_000, "method": "vault.lock", "params": {},
        "context": { "caller": "chrome" },
    }));
    payer.answer(1_000);
    payer.shell.id = 1_000;
    payer.lets_go();
    assert_eq!(code(&payer.answer(id)), "vault_locked");
    let token = payer.confirms(0, &coins(1));
    let counted = payer.seen.len();
    let id = payer.starts_with(0, &coins(1), &token);
    assert_eq!(code(&payer.answer(id)), "vault_locked");
    assert_eq!(payer.seen.len(), counted);
    // Its token went with it.
    payer.opens();
    let id = payer.starts_with(0, &coins(1), &token);
    assert_eq!(code(&payer.answer(id)), "not_authorized");
    assert!(payer.journal().is_empty() && payer.sent().is_empty());
    assert_eq!(payer.shell.close(), End::Closed);
}

/// A yes covers the payment, the account and the kind it was given for.
#[test]
fn a_yes_covers_what_was_shown() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    payer.shell.chrome("accounts.add_mnemonic", json!({}));
    let token = payer.confirms(0, &coins(5));
    let id = payer.starts_with(0, &coins(6), &token);
    assert_eq!(code(&payer.answer(id)), "not_authorized");
    let token = payer.confirms(0, &coins(5));
    let id = payer.starts_with(1, &coins(5), &token);
    assert_eq!(code(&payer.answer(id)), "not_authorized");
    // Another account than the one the app showed.
    let token = payer.confirms(1, &coins(5));
    let params = |token: &str, address: &str, tx: &Value| {
        json!({
            "account": 1, "expect": { "address": address, "kind": "vault" },
            "tx": tx, "token": token,
        })
    };
    let other = payer.call("send.start", params(&token, WALLET, &coins(5)));
    assert_eq!(code(&other), "signer_changed", "{other}");
    // The nonce is the core's, and what can't be signed takes no turn.
    let mut with_nonce = coins(5);
    with_nonce["nonce"] = json!("7");
    let mut unknown = coins(5);
    unknown["gas"] = json!("1");
    for tx in [with_nonce, unknown, json!([])] {
        let token = payer.confirms(1, &coins(5));
        let refused = payer.call("send.start", params(&token, SECOND, &tx));
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
    }
    assert!(payer.journal().is_empty() && payer.sent().is_empty());
    // The browser's own page can't ask for a payment with a new signature.
    for method in ["send.start", "send.replace"] {
        let refused = payer.shell.chrome(method, json!({}));
        assert_eq!(code(&refused), "forbidden", "{method}");
    }
    // And nothing else signs one, or writes what the core writes. Desktop's
    // main still reads the journal, and writes the rows that aren't of
    // payments the core sends (design 0025, Q35): `desktop_sends` has those.
    let unserved: &[&str] = match desktop() {
        false => &[
            "sign.transaction",
            "intents.commit",
            "intents.held",
            "payments.append",
            "payments.pending",
        ],
        true => &["sign.transaction", "intents.commit"],
    };
    for method in unserved {
        let refused = payer.shell.call("shell", method, json!({}));
        assert_eq!(code(&refused), "unknown_method", "{method}");
    }
    assert_eq!(payer.shell.close(), End::Closed);
}

/// Two minutes by the vault's clock, which goes on while the phone sleeps.
#[cfg(feature = "testhooks")]
#[test]
fn a_turn_is_waited_for_two_minutes() {
    let _alone = alone();
    let (root, ..) = dirs();
    let clock = root.path().join("clock");
    set_clock(&clock, 1_000_000);
    let env = [("FREEDOM_CORED_TEST_APPROVAL_CLOCK", clock.as_os_str())];
    if !in_child("sends::a_turn_is_waited_for_two_minutes", &env) {
        return;
    }
    let clock = std::env::var("FREEDOM_CORED_TEST_APPROVAL_CLOCK").unwrap();
    let mut payer = Payer::new(root.path());
    payer.holds("eth_getTransactionCount");
    let first = payer.starts(0, &coins(1));
    let second = payer.starts(0, &coins(2));
    payer.holding(1);
    // Answered after the second waits.
    payer.held_payments();
    set_clock(&clock, 1_119_999);
    payer.held_payments();
    assert!(payer.done.is_empty(), "{:?}", payer.done);
    set_clock(&clock, 1_120_000);
    assert_eq!(code(&payer.answer(second)), "send_waiting");
    // The first has its turn, but its yes is as old.
    payer.lets_go();
    assert_eq!(code(&payer.answer(first)), "not_authorized");
    // The answer the first waits for may be what wakes the engine: the second
    // is as late then, and isn't given the turn.
    payer.holds("eth_getTransactionCount");
    let ids = [1, 2].map(|value| payer.starts(0, &coins(value)));
    payer.holding(1);
    payer.held_payments();
    let counted = payer.seen.len();
    set_clock(&clock, 1_240_000);
    payer.lets_go();
    assert_eq!(code(&payer.answer(ids[0])), "not_authorized");
    assert_eq!(code(&payer.answer(ids[1])), "send_waiting");
    assert_eq!(payer.seen.len(), counted);
    assert!(payer.journal().is_empty());
    assert_eq!(payer.shell.close(), End::Closed);
}

/// Nothing goes out that isn't written down.
#[cfg(feature = "testhooks")]
#[test]
fn what_cant_be_written_down_isnt_sent() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    const LIMITS: &str = "FREEDOM_CORED_TEST_INTENT_LIMITS";
    let _alone = alone();
    let (root, ..) = dirs();
    let (fails, limits) = (root.path().join("fails"), root.path().join("limits"));
    let env = [(FAIL, fails.as_os_str()), (LIMITS, limits.as_os_str())];
    if !in_child("sends::what_cant_be_written_down_isnt_sent", &env) {
        return;
    }
    let (fails, limits) = (std::env::var(FAIL).unwrap(), std::env::var(LIMITS).unwrap());
    std::fs::write(&limits, r#"{ "heldPerAccount": 3 }"#).unwrap();
    let mut payer = Payer::new(root.path());
    for step in ["write", "fsync"] {
        std::fs::write(&fails, format!("intents:{step}")).unwrap();
        let sent = payer.sends(&coins(1));
        assert_eq!(reason(&sent), json!(["not_sent", "storage"]), "{step}");
        assert_eq!(sent["error"]["data"].get("intent_id"), None);
        assert!(
            payer.sent().is_empty() && payer.held_payments().is_empty(),
            "{step}"
        );
    }
    // The payment is written down, but not that it goes out.
    std::fs::write(&fails, "intents:write-second").unwrap();
    let sent = payer.sends(&coins(1));
    assert_eq!(reason(&sent), json!(["not_sent", "storage"]));
    std::fs::write(&fails, "").unwrap();
    let held = payer.held_payments();
    assert_eq!(held[0]["intent_id"], sent["error"]["data"]["intent_id"]);
    assert_eq!(
        (&held[0]["attention"], &held[0]["may"]),
        (&json!("not-sent"), &json!(["again", "discard"]))
    );
    assert!(payer.sent().is_empty());
    assert_eq!(sent["error"]["data"]["earlier_out"], false);
    let first = json!({ "intent_id": held[0]["intent_id"] });
    // Refused, though that can't be written: it isn't out, and none was.
    payer.holds("eth_sendRawTransaction");
    let low = || refuses(-32000, "nonce too low");
    payer.broadcasts = VecDeque::from([low(), low(), accepts()]);
    let refused = payer.begin("send.again", first.clone());
    payer.holding(1);
    std::fs::write(&fails, "intents:write").unwrap();
    payer.lets_go();
    let refused = payer.answer(refused);
    assert_eq!(reason(&refused), json!(["rejected", "nonce"]));
    assert_eq!(refused["error"]["data"]["earlier_out"], false, "{refused}");
    std::fs::write(&fails, "").unwrap();
    // By the records, that try may be out: nothing says how it ended.
    let again = payer.call("send.again", first.clone());
    assert_eq!(reason(&again), json!(["rejected", "nonce"]));
    assert_eq!(again["error"]["data"]["earlier_out"], true, "{again}");
    let again = payer.call("send.again", first.clone());
    assert_eq!(again["result"]["nonce"], 7, "{again}");
    // This try stays here, and the one before it is out.
    std::fs::write(&fails, "intents:write").unwrap();
    let again = payer.call("send.again", first);
    assert_eq!(reason(&again), json!(["not_sent", "storage"]));
    assert_eq!(again["error"]["data"]["earlier_out"], true, "{again}");
    std::fs::write(&fails, "").unwrap();
    // How it ended can't be written: it may be out, and its row says so.
    payer.holds("eth_sendRawTransaction");
    let id = payer.starts(0, &coins(2));
    payer.holding(1);
    std::fs::write(&fails, "intents:write").unwrap();
    payer.lets_go();
    let sent = payer.answer(id);
    assert_eq!(
        (&sent["result"]["outcome"], &sent["result"]["payment_id"]),
        (&json!("sent"), &json!(2)),
        "{sent}"
    );
    let held = payer.held_payments();
    assert_eq!(
        (&held[1]["attention"], &held[1]["may"]),
        (&json!("uncertain"), &json!(["again", "replace"]))
    );
    std::fs::write(&fails, "").unwrap();
    // Nor can its row: the payment is out all the same.
    let history = root.path().join("userData/payment-history.sqlite");
    let history = rusqlite::Connection::open(history).unwrap();
    history.execute("DROP TABLE payments", []).unwrap();
    let sent = payer.sends(&coins(3));
    assert_eq!(
        (&sent["result"]["outcome"], &sent["result"]["payment_id"]),
        (&json!("sent"), &Value::Null),
        "{sent}"
    );
    // Three wait: there is no room for a fourth.
    let count = payer.sent().len();
    assert_eq!(reason(&payer.sends(&coins(4))), json!(["not_sent", "full"]));
    assert_eq!(payer.sent().len(), count);
    assert_eq!(payer.shell.close(), End::Closed);
}

/// iOS can end the app after any line of the journal. The next start finds
/// the payment as it was, and never gives its nonce to another.
#[test]
fn an_app_that_ends_loses_no_payment() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    let first = payer.sends(&coins(5));
    assert_eq!(first["result"]["outcome"], "sent", "{first}");
    let raw = payer.sent().remove(0);
    assert_eq!(payer.shell.close(), End::Closed);
    let file = root.path().join("userData/wallet-intents.jsonl");
    let whole = std::fs::read_to_string(&file).unwrap();
    let lines: Vec<&str> = whole.lines().collect();
    assert_eq!(lines.len(), 3);
    for (kept, attention, may, next) in [
        (0, None, json!(null), 7),
        (1, Some("not-sent"), json!(["again"]), 8),
        (2, Some("pending"), json!(["again", "replace"]), 8),
        (3, Some("pending"), json!(["again", "replace"]), 8),
    ] {
        // And half of the next line, as a write that was cut short leaves it.
        let cut = lines.get(kept).map_or("", |line| &line[..line.len() / 2]);
        let text: String = lines[..kept]
            .iter()
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&file, text + cut).unwrap();
        let mut payer = Payer::over(root.path());
        payer.opens();
        let held = payer.held_payments();
        assert_eq!(held.len(), usize::from(attention.is_some()), "{kept}");
        if let Some(attention) = attention {
            assert_eq!(
                (&held[0]["attention"], &held[0]["may"]),
                (&json!(attention), &may),
                "{kept}"
            );
            payer.broadcasts = VecDeque::from([refuses(-32000, "nonce too low"), accepts()]);
            let first = json!({ "intent_id": held[0]["intent_id"] });
            // What the last run handed over may be out.
            let refused = payer.call("send.again", first.clone());
            assert_eq!(reason(&refused), json!(["rejected", "nonce"]));
            assert_eq!(refused["error"]["data"]["earlier_out"], kept > 1, "{kept}");
            let again = payer.call("send.again", first);
            assert_eq!(again["result"]["outcome"], "sent", "{again}");
            // The bytes that were signed then.
            assert_eq!(payer.sent(), [raw.clone(), raw.clone()], "{kept}");
        }
        let sent = payer.sends(&coins(6));
        assert_eq!(sent["result"]["nonce"], next, "{kept}: {sent}");
        assert_eq!(payer.shell.close(), End::Closed);
    }
}

/// What a token's `transfer` pays is its call's, not the transaction's.
#[test]
fn a_token_is_paid_by_its_contract() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    let mut transfer = coins(0);
    transfer["to"] = json!(TOKEN);
    let recipient = SHOP[2..].to_lowercase();
    transfer["data"] = json!(format!(
        "0xa9059cbb{:0>24}{recipient}{:064x}",
        "", 1_500_000
    ));
    let sent = payer.sends(&transfer);
    assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
    let row = &payer.history()[0];
    assert_eq!(
        [
            &row["asset"],
            &row["toAddress"],
            &row["amount"],
            &row["kind"]
        ],
        [
            &json!(TOKEN),
            &json!(SHOP),
            &json!("1500000"),
            &json!("wallet-send")
        ]
    );
    let shown = &row["metadata"];
    assert_eq!(
        (&shown["symbol"], &shown["decimals"]),
        (&json!("xDAI"), &json!(18))
    );
    let held = &payer.held_payments()[0];
    assert_eq!(
        [&held["asset"], &held["to"], &held["amount"]],
        [&json!(TOKEN), &json!(SHOP), &json!("1500000")]
    );
    // Another call of the contract's is no payment to someone else.
    let mut approve = transfer.clone();
    approve["data"] = json!(format!("0x095ea7b3{:0>24}{recipient}{:064x}", "", 1));
    payer.sends(&approve);
    let row = &payer.history()[0];
    assert_eq!(
        [&row["asset"], &row["toAddress"], &row["amount"]],
        [&Value::Null, &json!(TOKEN), &json!("0")]
    );
    // Nor has a new contract anyone who is paid.
    let mut deploy = coins(3);
    deploy["to"] = Value::Null;
    deploy["data"] = json!("0x6000");
    let sent = payer.sends(&deploy);
    assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
    let held = payer.held_payments();
    assert_eq!(
        (&held[2]["to"], &held[2]["amount"]),
        (&Value::Null, &json!("3"))
    );
    let row = &payer.history()[0];
    assert_eq!(
        (&row["toAddress"], &row["amount"]),
        (&Value::Null, &json!("3"))
    );
    assert_eq!(payer.shell.close(), End::Closed);
}

/// The list comes in pages, by chain, account and nonce, and says which
/// payments the account's next ones would wait behind.
#[test]
fn the_held_payments_come_in_order() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    payer.shell.chrome("accounts.add_mnemonic", json!({}));
    let mut mainnet = coins(1);
    mainnet["chain_id"] = json!("1");
    payer.count = json!("0x3");
    for (index, tx) in [(0, coins(1)), (1, coins(2)), (0, mainnet), (0, coins(3))] {
        let id = payer.starts(index, &tx);
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
    }
    payer.count = json!("0x6");
    payer.broadcasts = VecDeque::from([unsent()]);
    payer.sends(&coins(4));
    let all = payer.held_payments();
    let place = |held: &Value| {
        let of = |name: &str| held[name].as_u64().unwrap();
        (of("chain_id"), of("account"), of("nonce"))
    };
    // By address: the second account's comes first.
    let places: Vec<_> = all.iter().map(place).collect();
    assert_eq!(
        places,
        [
            (1, 0, 3),
            (100, 1, 3),
            (100, 0, 3),
            (100, 0, 4),
            (100, 0, 6)
        ]
    );
    assert_eq!(all[1]["sender"], SECOND);
    let gaps: Vec<&Value> = all.iter().map(|held| &held["gap"]).collect();
    assert_eq!(gaps, [false, false, false, false, true]);
    let mut paged = Vec::new();
    let mut cursor = Value::Null;
    for size in [2, 2, 1] {
        let page = payer.call("send.list", json!({ "limit": 2, "cursor": cursor }));
        let some = page["result"]["payments"].as_array().unwrap();
        assert_eq!(some.len(), size, "{page}");
        paged.extend(some.iter().cloned());
        cursor = page["result"]["next"].clone();
    }
    assert_eq!((cursor, paged), (Value::Null, all));
    for wrong in [
        json!({ "limit": 0 }),
        json!({ "limit": 101 }),
        json!({ "cursor": "x" }),
        json!({ "a": 1 }),
    ] {
        assert_eq!(code(&payer.call("send.list", wrong)), "invalid_argument");
    }
    assert_eq!(payer.shell.close(), End::Closed);
}

/// Of a replaced payment, either transaction may be sent again; only one of
/// them can be mined. A payment with a gas price is replaced by one.
#[test]
fn either_transaction_goes_out_again() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    let busy = refuses(-32603, "busy");
    payer.broadcasts = VecDeque::from([busy]);
    let mut legacy = coins(5);
    let fields = legacy.as_object_mut().unwrap();
    fields.remove("max_fee_per_gas");
    fields.remove("max_priority_fee_per_gas");
    fields.insert("gas_price".to_owned(), json!((10 * GWEI).to_string()));
    fields.insert("type".to_owned(), json!(0));
    let first = payer.sends(&legacy);
    let intent = first["result"]["intent_id"].clone();
    let offer = payer.call("send.fees", json!({ "intent_id": intent }));
    let fees = offer["result"]["fees"].clone();
    // Today's quote is for the other kind: its highest is what it pays.
    assert_eq!(fees.as_object().unwrap().len(), 1, "{offer}");
    let token = payer.issues(json!({
        "kind": "intent-replace", "fee_ack": true,
        "payload": { "intent_id": intent, "fees": fees },
    }));
    let params = json!({ "intent_id": intent, "fees": fees, "token": token });
    let second = payer.call("send.replace", params.clone());
    assert_eq!(second["result"]["outcome"], "uncertain", "{second}");
    // Those fees are what it pays now.
    assert_eq!(
        reason(&payer.call("send.replace", params)),
        json!(["not_sent", "fees"])
    );
    let older = json!({ "intent_id": intent, "hash": first["result"]["hash"] });
    let again = payer.call("send.again", older);
    // A desktop resends only the latest (design 0025, Q33).
    match desktop() {
        false => assert_eq!(again["result"]["hash"], first["result"]["hash"], "{again}"),
        true => assert_eq!(
            again["error"]["data"]["code"], "SEND_NOT_OFFERED",
            "{again}"
        ),
    }
    let latest = payer.call("send.again", json!({ "intent_id": intent }));
    assert_eq!(
        latest["result"]["hash"], second["result"]["hash"],
        "{latest}"
    );
    let sent = payer.sent();
    let tries = if desktop() { 3 } else { 4 };
    assert_eq!(sent.len(), tries, "{sent:?}");
    assert_eq!(sent[tries - 1], sent[1]);
    if !desktop() {
        assert_eq!(sent[2], sent[0]);
    }
    let price = decoded(&sent[1]).gas_price().unwrap().to_decimal();
    assert_eq!(json!(price), fees["gas_price"]);
    let unknown = json!({ "intent_id": intent, "hash": format!("0x{}", "11".repeat(32)) });
    let refused = payer.call("send.again", unknown);
    assert!(refused["error"].is_object(), "{refused}");
    assert_eq!(payer.sent().len(), tries);
    assert_eq!(payer.history().len(), 1);
    assert_eq!(payer.shell.close(), End::Closed);
}

/// Neither the journal nor the history is the core's before the app says so.
#[test]
fn an_app_that_keeps_its_own_records_sends_itself() {
    let _alone = alone();
    let (root, ..) = dirs();
    for moved in [vec![], vec!["intents"], vec!["payments"]] {
        let mut shell = Shell::over(root.path(), KEYS.stores());
        shell.moved = moved;
        shell.hello();
        let made = shell.chrome("vault.import", import());
        if made["result"].is_null() {
            shell.opens();
        }
        let params = json!({
            "account": 0, "expect": { "address": WALLET, "kind": "vault" },
            "tx": coins(1), "token": "x",
        });
        let refused = shell.call("shell", "send.start", params);
        assert_eq!(code(&refused), "not_moved", "{refused}");
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Design 0022's tests of a payment again, on desktop (design 0025, DSK-1):
/// `freedom-cored serve` under main's hello that takes `sends`, with the test
/// as main. Two are an app's alone: desktop gives no payment up (Q32), and
/// its switch has tests of its own (`desktop_sends`). A desktop core takes
/// `sends` only in a build with the test hooks, until DSK-6.
#[cfg(feature = "testhooks")]
mod again_on_desktop {
    use super::super::on_desktop;

    #[test]
    fn the_references_payments_go_the_same_way() {
        on_desktop(super::the_references_payments_go_the_same_way);
    }

    #[test]
    fn a_payment_goes_out_and_is_kept() {
        on_desktop(super::a_payment_goes_out_and_is_kept);
    }

    #[test]
    fn every_ending_is_told_as_what_it_is() {
        on_desktop(super::every_ending_is_told_as_what_it_is);
    }

    #[test]
    fn an_account_sends_in_order() {
        on_desktop(super::an_account_sends_in_order);
    }

    #[test]
    fn a_payment_without_a_count_isnt_sent() {
        on_desktop(super::a_payment_without_a_count_isnt_sent);
    }

    #[test]
    fn a_payment_that_never_left_can_be_given_up() {
        on_desktop(super::a_payment_that_never_left_can_be_given_up);
    }

    #[test]
    fn a_discard_keeps_how_the_others_ended() {
        on_desktop(super::a_discard_keeps_how_the_others_ended);
    }

    #[test]
    fn a_held_payment_goes_out_again() {
        on_desktop(super::a_held_payment_goes_out_again);
    }

    #[test]
    fn a_replacement_pays_more_for_the_same() {
        on_desktop(super::a_replacement_pays_more_for_the_same);
    }

    #[test]
    fn a_cancel_ends_what_isnt_signed() {
        on_desktop(super::a_cancel_ends_what_isnt_signed);
    }

    #[test]
    fn there_is_an_end_to_what_waits() {
        on_desktop(super::there_is_an_end_to_what_waits);
    }

    #[test]
    fn a_locked_wallet_sends_nothing() {
        on_desktop(super::a_locked_wallet_sends_nothing);
    }

    #[test]
    fn a_yes_covers_what_was_shown() {
        on_desktop(super::a_yes_covers_what_was_shown);
    }

    #[test]
    fn a_turn_is_waited_for_two_minutes() {
        on_desktop(super::a_turn_is_waited_for_two_minutes);
    }

    #[test]
    fn what_cant_be_written_down_isnt_sent() {
        on_desktop(super::what_cant_be_written_down_isnt_sent);
    }

    #[test]
    fn an_app_that_ends_loses_no_payment() {
        on_desktop(super::an_app_that_ends_loses_no_payment);
    }

    #[test]
    fn a_token_is_paid_by_its_contract() {
        on_desktop(super::a_token_is_paid_by_its_contract);
    }

    #[test]
    fn the_held_payments_come_in_order() {
        on_desktop(super::the_held_payments_come_in_order);
    }

    #[test]
    fn either_transaction_goes_out_again() {
        on_desktop(super::either_transaction_goes_out_again);
    }
}
