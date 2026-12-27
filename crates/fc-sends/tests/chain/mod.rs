//! The scripted chain of vectors/sends.json's `labels` and `tracker`, as
//! vectors/generator/sends-follow.js's `Chain` answers it, and its names for
//! hashes and reads. freedom-cored's tests have a node answer from it too.

use fc_json::JsValue;
use fc_sends::labels::{Answer, Hash, Read};
use serde_json::{Map, Value, json};

pub const SENDER: &str = "0x1111111111111111111111111111111111111111";
const STRANGER: &str = "0x2222222222222222222222222222222222222222";

pub fn word(prefix: &str, height: i64) -> String {
    format!("0x{prefix}{height:062x}")
}

/// A block's hash, or a transaction's.
fn height_of(hash: &str) -> Option<i64> {
    i64::from_str_radix(&hash[4..], 16).ok()
}

/// A hash as the lists name it: a block by its height, a transaction by its
/// first byte.
pub fn named(hash: &str) -> String {
    match &hash[2..5] {
        "c00" => height_of(hash).unwrap().to_string(),
        "f10" => format!("fork {}", height_of(hash).unwrap()),
        _ => hash[2..4].to_owned(),
    }
}

pub fn hex(hash: &Hash) -> String {
    fc_evm::to_hex(hash)
}

/// A read's method and params.
fn asked(read: &Read) -> (&'static str, Value) {
    (read.method(), serde_json::from_str(&read.params()).unwrap())
}

/// A read's kind, and the height or hash it is about.
fn kind(method: &str, params: &Value) -> (&'static str, Value) {
    let kind = match (method, &params[0], &params[1]) {
        ("eth_getBlockByNumber", tag, Value::Bool(false)) if tag == "finalized" => "finalized",
        ("eth_getBlockByNumber", height, Value::Bool(false)) => {
            let digits = height.as_str().unwrap().strip_prefix("0x").unwrap();
            return ("number", json!(i64::from_str_radix(digits, 16).unwrap()));
        }
        ("eth_getBlockByHash", _, Value::Bool(false)) => "hash",
        ("eth_getBlockByHash", _, Value::Bool(true)) => "block",
        ("eth_getTransactionCount", _, at) => return ("count", at["blockHash"].clone()),
        ("eth_getTransactionReceipt", _, Value::Null) => "receipt",
        other => panic!("unscripted {other:?}"),
    };
    (kind, params[0].clone())
}

/// Reads as a text: heights asked for one after another as a range.
pub fn listed(reads: &[Read]) -> String {
    let mut parts: Vec<(&str, Value, Value)> = Vec::new();
    for read in reads {
        let (method, params) = asked(read);
        let (kind, about) = kind(method, &params);
        match parts.last_mut() {
            Some(("number", _, to))
                if kind == "number" && to.as_i64().unwrap() == about.as_i64().unwrap() + 1 =>
            {
                *to = about;
            }
            _ => parts.push((kind, about.clone(), about)),
        }
    }
    let part = |(kind, about, to): &(&str, Value, Value)| match *kind {
        "finalized" => "finalized".to_owned(),
        "number" if about == to => format!("number {about}"),
        "number" => format!("number {about}..{to}"),
        _ => format!("{kind} {}", named(about.as_str().unwrap())),
    };
    parts.iter().map(part).collect::<Vec<_>>().join(", ")
}

/// A node's view: what the scripted chain is to it.
struct View<'a> {
    /// Whose the transactions are that name nobody.
    sender: &'a str,
    head: i64,
    finalized: Option<i64>,
    /// Its fork is above this.
    at: i64,
    txs: Vec<&'a Value>,
}

impl View<'_> {
    fn hash(&self, height: i64) -> String {
        word(if height > self.at { "f1" } else { "c0" }, height)
    }

    fn height(&self, hash: &str) -> Option<i64> {
        height_of(hash).filter(|height| *height <= self.head && self.hash(*height) == hash)
    }

    fn block(&self, height: Option<i64>, whole: bool) -> Value {
        let Some(height) = height.filter(|height| *height <= self.head) else {
            return Value::Null;
        };
        let transactions = self.txs.iter().filter(|tx| tx["block"] == height);
        let transactions: Vec<Value> = transactions
            .map(|tx| {
                if whole {
                    json!({ "hash": tx["hash"], "from": self.from(tx), "nonce": quantity(&tx["nonce"]) })
                } else {
                    tx["hash"].clone()
                }
            })
            .collect();
        json!({
            "number": format!("{height:#x}"),
            "hash": self.hash(height),
            "parentHash": if height == 0 { word("00", 0) } else { self.hash(height - 1) },
            "transactions": transactions,
        })
    }

    fn from<'a>(&'a self, tx: &'a Value) -> &'a str {
        tx["from"].as_str().unwrap_or(self.sender)
    }
}

fn quantity(value: &Value) -> String {
    format!("{:#x}", value.as_u64().unwrap())
}

/// A chain's description, over what it is where that says nothing.
pub struct Chain(Map<String, Value>);

impl Chain {
    pub fn new(spec: &Value) -> Self {
        let Value::Object(mut chain) = json!({
            "sender": SENDER, "head": 120, "finalized": 100, "start": 7, "window": null, "block_ms": null,
            "txs": [], "views": {}, "routes": {}, "sources": {}, "patches": {},
        }) else {
            unreachable!()
        };
        chain.extend(spec.as_object().unwrap().clone());
        Chain(chain)
    }

    fn view(&self, kind: &str, elapsed: u64) -> View<'_> {
        let own = self.0["routes"][kind]
            .as_str()
            .map_or(&Value::Null, |name| &self.0["views"][name]);
        let grown = self.0["block_ms"]
            .as_u64()
            .map_or(0, |ms| i64::try_from(elapsed / ms).unwrap());
        let of = |member: &str| own.get(member).unwrap_or(&self.0[member]).as_i64();
        let at = own["at"].as_i64().unwrap_or(i64::MAX);
        let txs = self.0["txs"].as_array().unwrap().iter();
        View {
            sender: self.0["sender"].as_str().unwrap(),
            head: of("head").unwrap() + grown,
            finalized: of("finalized").map(|height| height + grown),
            at,
            txs: txs
                .filter(|tx| tx["block"].as_i64().unwrap() <= at)
                .chain(own["txs"].as_array().into_iter().flatten())
                .collect(),
        }
    }

    /// What a node says to `method`, `elapsed` ms from the start: its result
    /// (none is JavaScript's `undefined`), or nothing where it fails.
    pub fn result(&self, method: &str, params: &Value, elapsed: u64) -> Option<Option<Value>> {
        let (kind, about) = kind(method, params);
        let view = self.view(kind, elapsed);
        let hash = about.as_str().unwrap_or_default();
        let mut height = None;
        let mut result = match kind {
            "finalized" => view.block(view.finalized, false),
            "number" => {
                height = about.as_i64();
                view.block(height, false)
            }
            "hash" | "block" => {
                height = view.height(hash);
                view.block(height, kind == "block")
            }
            "count" => {
                assert_eq!(params[0], view.sender);
                let at = view.height(hash)?;
                height = Some(at);
                if self.0["window"]
                    .as_i64()
                    .is_some_and(|window| view.head - at > window)
                {
                    return None;
                }
                let own = view.txs.iter().filter(|tx| {
                    view.from(tx) == view.sender && tx["block"].as_i64().unwrap() <= at
                });
                let start = self.0["start"].as_u64().unwrap();
                json!(format!("{:#x}", start + own.count() as u64))
            }
            _ => view
                .txs
                .iter()
                .find(|tx| tx["hash"] == about)
                .filter(|tx| tx["block"].as_i64().unwrap() <= view.head)
                .map_or(Value::Null, |tx| {
                    json!({
                        "transactionHash": about,
                        "from": view.from(tx),
                        "blockNumber": quantity(&tx["block"]),
                        "blockHash": view.hash(tx["block"].as_i64().unwrap()),
                        "status": tx.get("status").map_or_else(|| "0x1".to_owned(), quantity),
                    })
                }),
        };
        let patch = &self.0["patches"][kind];
        let spared = patch["below"]
            .as_i64()
            .is_some_and(|below| height.unwrap_or(0) >= below);
        if patch.is_null() || spared {
            return Some(Some(result));
        }
        if patch["fails"] == true {
            return None;
        }
        if patch["missing"] == true {
            return Some(None);
        }
        if let Some(answer) = patch.get("answer") {
            result = answer.clone();
        }
        if let Value::Object(members) = &mut result {
            if let Value::Object(set) = &patch["set"] {
                members.extend(set.clone());
            }
            for member in patch["without"].as_array().into_iter().flatten() {
                members.remove(member.as_str().unwrap());
            }
            if let Some(many) = patch["many"].as_u64() {
                let one = json!({ "hash": word("dd", 1), "from": STRANGER, "nonce": "0x0" });
                let transactions = members["transactions"].as_array_mut().unwrap();
                transactions.resize(many as usize, one);
            }
            if patch["upper"] == true {
                capitals(&mut result);
            }
        }
        Some(Some(result))
    }

    /// The read's answer, from its reply's text as the chain thread writes it.
    pub fn answer(&self, sources: &Value, read: &Read, elapsed: u64) -> Answer {
        let (method, params) = asked(read);
        let Some(result) = self.result(method, &params, elapsed) else {
            return Answer::Unusable;
        };
        let (kind, _) = kind(method, &params);
        let of = &self.0["sources"];
        let source = of.get(kind).or_else(|| of.get("all"));
        let mut reply = sources[source.map_or("quorum", |name| name.as_str().unwrap())].clone();
        if let Some(result) = result {
            reply["result"] = result;
        }
        let reply: JsValue = fc_json::parse(&reply.to_string()).unwrap();
        read.answer(&reply)
    }
}

/// Every hash and address in capitals, but for their `0x`.
fn capitals(value: &mut Value) {
    match value {
        Value::String(text) if text.len() >= 42 => {
            *text = format!("0x{}", text[2..].to_uppercase());
        }
        Value::Array(items) => items.iter_mut().for_each(capitals),
        Value::Object(members) => members.values_mut().for_each(capitals),
        _ => {}
    }
}
