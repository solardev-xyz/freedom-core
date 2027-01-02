//! A Ledger account's payment through desktop's core (design 0025, "A
//! Ledger's send"; DSK-4), from the send screen: `send.start` with `expect:
//! { address, kind: "ledger" }`, and `send.replace` of a payment a Ledger
//! signed. The test plays main under the switch: the chain's node, and the
//! relay, which pins each send's transaction before its request goes, checks
//! and admits the core's one `shell.ledger_prepare` for it, and answers each
//! `shell.ledger_apdu` from a device: fc-ledger's scripted one
//! (`formats.device`), or a recording's answers.
//!
//! - **Every recorded transaction:** each `vectors/ledger.json` transaction
//!   case whose stream `vectors/ledger-grammar.json` lists as honest, sent
//!   through `send.start` at the case's nonce: the relay admits exactly the
//!   grammar's stream, the APDU the user confirms the only one with five
//!   minutes, and the bytes broadcast are the case's.
//! - **The grammar's send cases** (`vectors/ledger-grammar.json`'s
//!   `sends`): each `send.start`, `send.replace` and page's
//!   `eth_sendTransaction` case through the core at its nonce, main having
//!   pinned the case's transaction: the preparation is the case's exchange,
//!   text for text, main admits the case's stream and nothing else, and the
//!   bytes broadcast are the ones the ledger reference signed. The test's
//!   relay answers every preparation the file refuses with its rule.
//! - **LDG-3's device recordings** (`vectors/ledger-devices/`, or until the
//!   session fc-ledger's synthetic ones): each transaction the recorder
//!   played, replayed exchange by exchange through `send.start`, each APDU
//!   and its deadline the recorded ones; a device that refuses writes
//!   nothing.
//! - **The preparation:** one per request, after the count and before any
//!   APDU; refused (`parent`, `payload`) or unanswered in time, nothing is
//!   signed or written, the token is burnt and the nonce stays free; a reply
//!   that isn't one of its forms ends the connection.
//! - **A cancel** during the preparation, in the lane's queue and at each
//!   APDU writes nothing, and the next send gets the same nonce; once the
//!   device's signature is checked the commit and the handoff come in that
//!   step, and a cancel then reaches nothing.
//! - **Unplugged**, `LEDGER_DISCONNECTED`, nothing written. **The core
//!   killed** between the device's answer and the commit: nothing held at
//!   the next start, the nonce free.
//! - **The turn:** a second send of the account waits behind the device and
//!   takes the next nonce.
//! - **The key** is the core's own record's: an `expect` of another account
//!   is `signer_changed` with nothing signed.
//! - **A replacement:** `send.list` offers it for a payment a Ledger
//!   signed, and `send.replace` signs it on the device at the payment's
//!   nonce.

use std::collections::BTreeSet;

use super::device::{self, Device, Fault, Owned};
use super::sends::{GWEI, Payer, accepts, hash_of, journal, refuses};
use super::*;

/// The Ledger records of [`meta`]: abandon-12's keys at `44'/60'/0'/0/0`
/// (the account `vectors/ledger.json` signs with) and at `44'/60'/0'/3`.
const LEDGER: u32 = 1_000_000;
const LIVE_PATH: &str = "44'/60'/0'/0/0";
const LEGACY: u32 = 1_000_001;
const LEGACY_PATH: &str = "44'/60'/0'/3";

/// A Ledger record the page cases' wallet adds before [`LEGACY_PATH`]'s.
const SEED_PATH: &str = "44'/60'/2'/0/0";

const CONFIRM_MS: u64 = 300_000;
const APDU_MS: u64 = 15_000;
/// JavaScript's safe integers: the most nonce main takes.
const MAX_NONCE: u64 = (1 << 53) - 1;

fn address_at(path: &str) -> String {
    fc_evm::checksum_address(&device::account_at(path).address)
}

fn address_of(index: u32) -> String {
    match index {
        LEDGER => address_at(LIVE_PATH),
        LEGACY => address_at(LEGACY_PATH),
        _ => panic!("{index}"),
    }
}

/// `vault-meta.json`: the main account and the two Ledger records. No
/// vault: a Ledger signs without one (design 0016, L4).
fn meta() -> Value {
    let live = address_at(LIVE_PATH);
    json!({
        "addresses": { "userWallet": live },
        "derivedWallets": [
            { "index": 0, "name": "Main Wallet" },
            { "index": LEDGER, "name": "Ledger", "address": live, "type": "ledger",
                "path": LIVE_PATH, "addressCheck": "matched" },
            { "index": LEGACY, "name": "Legacy", "address": address_at(LEGACY_PATH),
                "type": "ledger", "path": LEGACY_PATH },
        ],
        "activeWalletIndex": 0,
        "nextHardwareWalletIndex": 1_000_002,
    })
}

/// The chains the recordings sign on.
fn chains() -> Value {
    let chain = |id: u64| {
        json!({
            "chain_id": id, "display_name": id.to_string(),
            "read_order": ["direct"], "broadcast_order": ["direct"],
            "quorum": { "k": 3, "m": 2, "timeout_ms": 5000 },
            "rpc": [{ "endpoint": format!("e{id}"), "user_configured": false }],
            "prover": null, "myotis": false,
        })
    };
    let ids: [u64; 5] = [1, 100, 137, 4_294_967_295, 4_294_967_296];
    json!({ "chains": ids.map(chain) })
}

/// Desktop's core over `root`, as main runs it under the switch, with
/// [`meta`]'s records and no vault; main answers what the core asks it.
fn ledger_payer(root: &Path) -> Payer {
    let identity = root.join("identity");
    std::fs::create_dir_all(&identity).unwrap();
    let meta = serde_json::to_string_pretty(&meta()).unwrap();
    std::fs::write(identity.join("vault-meta.json"), meta).unwrap();
    let mut payer = Payer::over(root);
    let set = payer.shell.call("shell", "chain.configure", chains());
    assert!(set["result"].is_object(), "{set}");
    payer.asks = Some(VecDeque::new());
    payer
}

/// A payment of `value` on chain 100, without its nonce, as the send screen
/// confirms it.
fn coins(value: u64) -> Value {
    json!({
        "type": 2, "chain_id": "100", "gas_limit": "21000",
        "to": "0x8ba1f109551bD432803012645Ac136ddd64DBA72",
        "value": value.to_string(), "data": "0x",
        "max_fee_per_gas": (30 * GWEI).to_string(),
        "max_priority_fee_per_gas": (2 * GWEI).to_string(),
    })
}

fn without_nonce(tx: &Value) -> Value {
    let mut tx = tx.clone();
    tx.as_object_mut().unwrap().remove("nonce");
    tx
}

fn with_nonce(tx: &Value, nonce: u64) -> Value {
    let mut tx = tx.clone();
    tx["nonce"] = json!(nonce.to_string());
    tx
}

/// What `sign.transaction` reads of a transaction: its unsigned bytes.
fn unsigned(tx: &Value) -> Vec<u8> {
    read(tx).unwrap()
}

/// [`unsigned`], or `None` for a transaction `sign.transaction` can't read.
fn read(tx: &Value) -> Option<Vec<u8>> {
    let tx = fc_evm::Transaction::from_json(tx).ok()?;
    Some(tx.prepare().ok()?.unsigned().to_vec())
}

/// What main pinned for a send before its request went (design 0025, "A
/// Ledger's send", 3): a new payment's transaction without its nonce, a
/// replacement's with it.
struct Pinned {
    tx: Value,
    with_nonce: bool,
}

/// One recorded exchange: the APDU, its deadline, and main's reply.
#[derive(Clone)]
struct Exchange {
    apdu: String,
    deadline_ms: u64,
    reply: Value,
}

/// Main's relay (design 0025, "A Ledger's send"; 0016, "The APDU
/// grammar").
#[derive(Default)]
struct Relay {
    pinned: BTreeMap<u64, Pinned>,
    /// The nonce each preparation main admitted took, by its request.
    prepared: BTreeMap<u64, u64>,
    /// The requests main answered a preparation of, admitted or refused.
    exchanged: BTreeSet<u64>,
    /// Every preparation's params, in order.
    preparations: Vec<Value>,
    /// Every `shell.ledger_apdu`: its request, the APDU and its deadline.
    apdus: Vec<(u64, String, u64)>,
    /// The ids of the core's requests it cancelled.
    cancels: Vec<u64>,
    /// Main refuses the preparation of these requests with a rule.
    refuse: BTreeMap<u64, &'static str>,
    /// Main holds the preparation of these requests.
    hold_prepare: BTreeSet<u64>,
    /// Main holds the APDU at this place of this request's stream.
    hold_apdu: BTreeMap<u64, usize>,
    /// What main holds unanswered.
    held: Vec<Value>,
    /// A page's request's own `to` and `data`, which its preparation must
    /// carry on chain 100: what main pins at the decision it accepts is
    /// DSK-7e's, so the relay pins the rest as the core prepares it.
    page_pins: BTreeMap<u64, Value>,
    /// The stream main admits for every request, where the test gives it.
    admits: Option<Vec<(String, u64)>>,
    /// The replies main relays, where a recording gives them.
    script: Option<Vec<Exchange>>,
    device: Device,
    /// How many APDUs of each request came.
    at: BTreeMap<u64, usize>,
}

impl Relay {
    fn new() -> Self {
        Relay::default()
    }

    /// Main's part in one of the core's messages. False when it holds it.
    fn take(&mut self, payer: &mut Payer, message: Value) -> bool {
        if message["type"] == "cancel" {
            let id = message["id"].as_u64().unwrap();
            self.cancels.push(id);
            // Main answers the cancel of a request it holds (0001).
            if let Some(at) = self.held.iter().position(|held| held["id"] == id) {
                let held = self.held.remove(at);
                let cancelled = json!({ "code": "cancelled", "message": "Cancelled" });
                respond_error(payer, &held, cancelled);
            }
            return true;
        }
        assert_eq!(message["type"], "request", "{message}");
        assert_eq!(message["context"]["caller"], "shell", "{message}");
        match message["method"].as_str().unwrap() {
            "shell.ledger_prepare" => self.prepare(payer, message),
            "shell.ledger_apdu" => self.apdu(payer, message),
            // A page's question, which the test answers.
            "approval.request" | "approval.recheck" => {
                self.held.push(message);
                false
            }
            other => panic!("{other}: {message}"),
        }
    }

    /// `shell.ledger_prepare { for, tx }`: the request open in this start,
    /// the transaction the one pinned, as `sign.transaction` reads it, and
    /// its nonce a decimal of at most 2^53 − 1, the one thing main takes.
    fn prepare(&mut self, payer: &mut Payer, message: Value) -> bool {
        let params = &message["params"];
        let keys: BTreeSet<&str> = params
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, BTreeSet::from(["for", "tx"]), "{message}");
        self.preparations.push(params.clone());
        let parent = params["for"].as_u64().unwrap();
        if let Some(page) = self.page_pins.remove(&parent) {
            let tx = &params["tx"];
            let to = tx["to"].as_str().unwrap().to_lowercase();
            assert_eq!(to, page["to"].as_str().unwrap().to_lowercase(), "{message}");
            assert_eq!(
                (&tx["data"], &tx["chain_id"]),
                (&page["data"], &json!("100"))
            );
            let pinned = Pinned {
                tx: without_nonce(tx),
                with_nonce: false,
            };
            self.pinned.insert(parent, pinned);
        }
        if self.hold_prepare.remove(&parent) {
            self.held.push(message);
            return false;
        }
        let checked = self.check(params);
        self.exchanged.insert(parent);
        let rule = self.refuse.remove(&parent).map(Err).unwrap_or(checked);
        match rule {
            Ok(nonce) => {
                self.prepared.insert(parent, nonce);
                respond(payer, &message, json!({}));
            }
            Err(rule) => {
                let refused = json!({
                    "code": "invalid_argument", "message": "Invalid argument",
                    "data": { "rule": rule },
                });
                respond_error(payer, &message, refused);
            }
        }
        true
    }

    /// Main's answer to a preparation's params (design 0025, "A Ledger's
    /// send", 3; `vectors/ledger-grammar.json`'s `sends.rules`): the nonce
    /// it takes, or the rule it refuses with. `for` must name a request
    /// main pinned and hasn't exchanged with yet; `tx`, read as
    /// `sign.transaction` reads it, is the one pinned, nonce included for a
    /// replacement; the nonce a decimal of at most 2^53 − 1.
    fn check(&self, params: &Value) -> Result<u64, &'static str> {
        let parent = params["for"].as_u64().filter(|id| *id >= 1);
        let parent = parent.ok_or("parent")?;
        let pinned = self.pinned.get(&parent).ok_or("parent")?;
        if self.exchanged.contains(&parent) {
            return Err("count");
        }
        let tx = &params["tx"];
        let nonce = tx["nonce"]
            .as_str()
            .and_then(|text| text.parse::<u64>().ok())
            .filter(|nonce| *nonce <= MAX_NONCE && tx["nonce"] == json!(nonce.to_string()))
            .ok_or("payload")?;
        let pinned = match pinned.with_nonce {
            true => pinned.tx.clone(),
            false => with_nonce(&pinned.tx, nonce),
        };
        match read(tx) {
            Some(got) if got == unsigned(&pinned) => Ok(nonce),
            _ => Err("payload"),
        }
    }

    /// `shell.ledger_apdu { for, apdu, deadline_ms }`, of a request whose
    /// stream main prepared, answered from the script or the device.
    fn apdu(&mut self, payer: &mut Payer, message: Value) -> bool {
        let params = &message["params"];
        let keys: BTreeSet<&str> = params
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, BTreeSet::from(["for", "apdu", "deadline_ms"]));
        let parent = params["for"].as_u64().unwrap();
        let apdu = params["apdu"].as_str().unwrap().to_owned();
        let deadline_ms = params["deadline_ms"].as_u64().unwrap();
        assert!(
            self.prepared.contains_key(&parent),
            "an APDU before its preparation was admitted: {message}"
        );
        let at = self.at.entry(parent).or_default();
        let index = *at;
        *at += 1;
        self.apdus.push((parent, apdu.clone(), deadline_ms));
        if let Some(admits) = &self.admits {
            let (honest, deadline) = &admits[index];
            assert_eq!((&apdu, deadline_ms), (honest, *deadline), "APDU {index}");
        }
        if self.hold_apdu.get(&parent) == Some(&index) {
            self.held.push(message);
            return false;
        }
        self.answer(payer, message, index);
        true
    }

    fn answer(&mut self, payer: &mut Payer, message: Value, index: usize) {
        let apdu = message["params"]["apdu"].as_str().unwrap();
        if let Some(script) = &self.script {
            let exchange = &script[index];
            assert_eq!(apdu, exchange.apdu, "APDU {index}");
            let deadline = &message["params"]["deadline_ms"];
            assert_eq!(deadline, &json!(exchange.deadline_ms), "APDU {index}");
            return respond(payer, &message, exchange.reply.clone());
        }
        let bytes = device::unhex(apdu);
        let owned = device::relay(index, &bytes, self.device.answer(&bytes));
        match owned {
            Owned::Answer(answer, shown) => {
                let mut result = json!({ "answer": device::hex(&answer) });
                if shown {
                    result["hash_only"] = json!("shown");
                }
                respond(payer, &message, result);
            }
            Owned::Failed(failed) => respond(payer, &message, json!({ "failed": failed.as_str() })),
            Owned::Refused => panic!("the scripted device refuses nothing"),
        }
    }

    /// Main lets go of what it held for request `parent`.
    fn release(&mut self, payer: &mut Payer, parent: u64) {
        let at = self
            .held
            .iter()
            .position(|held| held["params"]["for"] == parent)
            .unwrap();
        let message = self.held.remove(at);
        self.hold_apdu.remove(&parent);
        match message["method"].as_str().unwrap() {
            "shell.ledger_prepare" => {
                let nonce = self.check(&message["params"]).unwrap();
                self.exchanged.insert(parent);
                self.prepared.insert(parent, nonce);
                respond(payer, &message, json!({}));
            }
            _ => {
                let index = self.at[&parent] - 1;
                self.answer(payer, message, index);
            }
        }
    }

    /// The APDUs of request `parent`.
    fn stream_of(&self, parent: u64) -> Vec<String> {
        let apdus = self.apdus.iter().filter(|(of, ..)| *of == parent);
        apdus.map(|(_, apdu, _)| apdu.clone()).collect()
    }
}

fn respond(payer: &mut Payer, request: &Value, result: Value) {
    payer
        .shell
        .send(&json!({ "type": "response", "id": request["id"], "result": result }));
}

fn respond_error(payer: &mut Payer, request: &Value, error: Value) {
    payer
        .shell
        .send(&json!({ "type": "response", "id": request["id"], "error": error }));
}

/// Main's part in one of the core's messages, a cancel first, or else one
/// of the node's turns. False when main holds what came.
fn step(payer: &mut Payer, relay: &mut Relay) -> bool {
    if !payer.cancels.is_empty() {
        let cancel = payer.cancels.remove(0);
        return relay.take(payer, cancel);
    }
    match payer.asks.as_mut().unwrap().pop_front() {
        Some(message) => relay.take(payer, message),
        None => {
            payer.turn();
            true
        }
    }
}

/// Plays the node and main until request `id` is answered (`Some`), or main
/// holds one of the core's requests (`None`).
fn drive(payer: &mut Payer, relay: &mut Relay, id: u64) -> Option<Value> {
    loop {
        if let Some(answer) = payer.done.remove(&id) {
            return Some(answer);
        }
        if !step(payer, relay) {
            return None;
        }
    }
}

fn answered(payer: &mut Payer, relay: &mut Relay, id: u64) -> Value {
    drive(payer, relay, id).unwrap_or_else(|| panic!("main holds {:?}", relay.held))
}

fn held(payer: &mut Payer, relay: &mut Relay, id: u64) {
    if let Some(answer) = drive(payer, relay, id) {
        panic!("answered before main held anything: {answer}");
    }
}

/// Main's `send.start` of `tx` from Ledger account `index`, with the user's
/// yes to it, pinned at the relay as main pins it before the request goes.
fn starts(payer: &mut Payer, relay: &mut Relay, index: u32, tx: &Value) -> u64 {
    let token = payer.confirms(index, tx);
    starts_with(payer, relay, index, &address_of(index), tx, &token)
}

fn starts_with(
    payer: &mut Payer,
    relay: &mut Relay,
    index: u32,
    address: &str,
    tx: &Value,
    token: &str,
) -> u64 {
    let params = json!({
        "account": index, "expect": { "address": address, "kind": "ledger" },
        "tx": tx, "token": token,
    });
    let id = payer.shell.begin("shell", "send.start", params);
    relay.pinned.insert(
        id,
        Pinned {
            tx: tx.clone(),
            with_nonce: false,
        },
    );
    id
}

fn ledger_code(answer: &Value) -> &str {
    assert_eq!(code(answer), "device_failed", "{answer}");
    answer["error"]["data"]["ledger"].as_str().unwrap()
}

fn kinds(root: &Path) -> Vec<String> {
    let lines = journal(root);
    let kind = |line: &Value| line["type"].as_str().unwrap().to_owned();
    lines.iter().map(kind).collect()
}

/// A sent payment's answer: its outcome and nonce, and the raw transaction
/// the node got, whose hash it names.
fn sent_at(payer: &Payer, answer: &Value, nonce: u64) -> String {
    let result = &answer["result"];
    assert_eq!(result["outcome"], "sent", "{answer}");
    assert_eq!(result["nonce"], nonce, "{answer}");
    let raw = payer.sent().last().cloned().unwrap();
    assert_eq!(result["hash"], json!(hash_of(&raw)), "{answer}");
    raw
}

/// The record a case signs with: one of [`meta`]'s.
fn index_at(path: &str) -> u32 {
    match path {
        LIVE_PATH => LEDGER,
        LEGACY_PATH => LEGACY,
        other => panic!("{other}"),
    }
}

/// The honest stream of a `vectors/ledger.json` case, as the grammar lists
/// it, each APDU with its deadline: five minutes for the last piece only,
/// the one the user confirms.
fn honest(id: &str) -> Option<Vec<(String, u64)>> {
    let listed = device::grammar()["honest"].as_array().unwrap();
    let case = listed.iter().find(|honest| honest["case"] == id)?;
    Some(with_deadlines(&case["apdus"]))
}

/// A transaction's stream, each APDU with its deadline: five minutes for
/// the last piece only, the one the user confirms.
fn with_deadlines(apdus: &Value) -> Vec<(String, u64)> {
    let apdus = apdus.as_array().unwrap();
    let last = apdus.len() - 1;
    let deadline = |at: usize| if at == last { CONFIRM_MS } else { APDU_MS };
    let each = apdus.iter().enumerate();
    each.map(|(at, apdu)| (apdu.as_str().unwrap().to_owned(), deadline(at)))
        .collect()
}

/// `vectors/ledger-grammar.json`'s Ledger sends (design 0025, DSK-4): the
/// three parents, main's `shell.ledger_prepare` and its refusals.
fn sends() -> &'static Value {
    &device::grammar()["sends"]
}

/// The file's honest send cases whose parent is `parent`.
fn send_cases(parent: &str) -> Vec<&'static Value> {
    let honest = sends()["honest"].as_array().unwrap().iter();
    honest.filter(|case| case["parent"] == parent).collect()
}

/// The file's honest send case `id`.
fn send_case(id: &Value) -> &'static Value {
    let honest = sends()["honest"].as_array().unwrap();
    honest.iter().find(|case| &case["case"] == id).unwrap()
}

/// The record a send case signs with, one of [`meta`]'s: its index.
fn record_of(case: &Value) -> u32 {
    let record = &case["record"];
    let index = index_at(record["path"].as_str().unwrap());
    assert_eq!(record["index"], index, "{case}");
    assert_eq!(record["address"], address_of(index), "{case}");
    index
}

/// A send case's stream, the APDUs main admits once it has admitted the
/// exchange.
fn apdus_of(case: &Value) -> Vec<String> {
    let stream = with_deadlines(&case["apdus"]).into_iter();
    stream.map(|(apdu, _)| apdu).collect()
}

/// What main pinned for a send case's request.
fn pinned_of(case: &Value) -> Pinned {
    let with_nonce = match case["pinned"]["nonce"].as_str().unwrap() {
        "pinned" => true,
        "prepared" => false,
        other => panic!("{other}"),
    };
    Pinned {
        tx: case["pinned"]["tx"].clone(),
        with_nonce,
    }
}

/// The core's one preparation of request `id`, as it sent it: the case's
/// exchange, member for member and in its order.
fn prepared_as(relay: &Relay, id: u64, case: &Value) {
    let asked: Vec<&Value> = relay
        .preparations
        .iter()
        .filter(|params| params["for"] == id)
        .collect();
    let want = json!({ "for": id, "tx": case["prepare"]["tx"] });
    assert_eq!(asked.len(), 1, "{case}");
    assert_eq!(asked[0].to_string(), want.to_string(), "{}", case["case"]);
}

/// The grammar's `send.start` cases through the core, each at its nonce
/// (the node's count), main having pinned the case's transaction before the
/// request went: the core's preparation is the case's exchange, main admits
/// the case's stream and nothing else, and the bytes that go out are the
/// ones the ledger reference signed (the case's `reference`).
#[test]
fn the_grammars_send_starts_through_the_core() {
    on_desktop(|| {
        let _alone = alone();
        let cases = send_cases("send.start");
        assert!(cases.len() >= 7, "{}", cases.len());
        for case in cases {
            let id = case["case"].as_str().unwrap();
            let nonce: u64 = case["nonce"].as_str().unwrap().parse().unwrap();
            let (root, ..) = dirs();
            let mut payer = ledger_payer(root.path());
            payer.count = json!(format!("{nonce:#x}"));
            let mut relay = Relay::new();
            relay.admits = Some(with_deadlines(&case["apdus"]));
            let index = record_of(case);
            let request = &case["request"];
            let expect = json!({ "address": address_of(index), "kind": "ledger" });
            assert_eq!(
                (&request["account"], &request["expect"]),
                (&json!(index), &expect)
            );
            let pinned = pinned_of(case);
            assert_eq!(
                (&pinned.tx, pinned.with_nonce),
                (&request["tx"], false),
                "{id}"
            );
            let send = starts(&mut payer, &mut relay, index, &request["tx"]);
            let answer = answered(&mut payer, &mut relay, send);
            let raw = sent_at(&payer, &answer, nonce);
            assert_eq!(json!(raw), case["reference"]["result"]["raw"], "{id}");
            prepared_as(&relay, send, case);
            assert_eq!(relay.stream_of(send), apdus_of(case), "{id}");
            assert_eq!(kinds(root.path()), ["commit", "handoff", "outcome"], "{id}");
            assert_eq!(payer.shell.close(), End::Closed);
        }
    });
}

/// The grammar's `send.replace` cases through the core: the held payment
/// sent and refused by the node, then its replacement with the case's fees
/// under an `intent-replace` token, main having pinned the case's
/// transaction, nonce included. The core's preparation is the case's
/// exchange (the payment as its journal holds it, with the new fees), main
/// admits the case's stream, and the bytes that go out are the ledger
/// reference's.
#[test]
fn the_grammars_replacements_through_the_core() {
    on_desktop(|| {
        let _alone = alone();
        let cases = send_cases("send.replace");
        assert!(cases.len() >= 2, "{}", cases.len());
        for case in cases {
            let id = case["case"].as_str().unwrap();
            let held = &case["held"]["tx"];
            assert_eq!(case["nonce"], held["nonce"], "{id}");
            let nonce: u64 = held["nonce"].as_str().unwrap().parse().unwrap();
            let (root, ..) = dirs();
            let mut payer = ledger_payer(root.path());
            payer.count = json!(format!("{nonce:#x}"));
            let mut relay = Relay::new();
            let index = record_of(case);
            payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
            let send = starts(&mut payer, &mut relay, index, &without_nonce(held));
            let first = answered(&mut payer, &mut relay, send);
            let intent = first["result"]["intent_id"].clone();
            assert!(intent.is_string(), "{id}: {first}");
            let fees = &case["request"]["fees"];
            let token = payer.issues(json!({
                "kind": "intent-replace", "fee_ack": true,
                "payload": { "intent_id": intent, "fees": fees },
            }));
            payer.broadcasts = VecDeque::from([accepts()]);
            relay.admits = Some(with_deadlines(&case["apdus"]));
            let params = json!({ "intent_id": intent, "fees": fees, "token": token });
            let replace = payer.shell.begin("shell", "send.replace", params);
            let pinned = pinned_of(case);
            assert!(pinned.with_nonce, "{id}");
            relay.pinned.insert(replace, pinned);
            let answer = answered(&mut payer, &mut relay, replace);
            let raw = sent_at(&payer, &answer, nonce);
            assert_eq!(json!(raw), case["reference"]["result"]["raw"], "{id}");
            assert_eq!(answer["result"]["intent_id"], intent, "{id}");
            prepared_as(&relay, replace, case);
            assert_eq!(relay.stream_of(replace), apdus_of(case), "{id}");
            assert_eq!(payer.shell.close(), End::Closed);
        }
    });
}

/// The grammar's page cases through the core: the site asks from the
/// Ledger account at [`LEGACY_PATH`], the wallet's second Ledger record (so
/// its index is the case's), and the user says yes to the prompt the world
/// quotes (the node's estimate of 50,000 gas, and 40 gwei and a 2 gwei tip:
/// the case's approved 60,000 gas and 78 and 2 gwei). The prompt shows the
/// case's record, chain, fees and the page's own transaction, and main pins
/// the case's transaction at that approve. The core's preparation is the
/// case's exchange, main admits the case's stream, and the page's hash names
/// the bytes the ledger reference signed.
#[test]
fn the_grammars_page_sends_through_the_core() {
    on_desktop(|| {
        let _alone = alone();
        let cases = send_cases("eip1193.request");
        assert!(cases.len() >= 2, "{}", cases.len());
        for case in cases {
            let id = case["case"].as_str().unwrap();
            assert_eq!(case["record"]["path"], LEGACY_PATH, "{id}");
            let nonce: u64 = case["nonce"].as_str().unwrap().parse().unwrap();
            let (root, ..) = dirs();
            // Another Ledger record first: the account's index is its own.
            let paths = [SEED_PATH, LEGACY_PATH];
            let (mut web, index) = ledger_web_at(root.path(), &paths);
            assert_eq!(case["record"]["index"], index, "{id}");
            assert_eq!(case["record"]["address"], address_at(LEGACY_PATH), "{id}");
            web.payer.count = json!(format!("{nonce:#x}"));
            let mut relay = Relay::new();
            relay.admits = Some(with_deadlines(&case["apdus"]));
            let request = &case["request"];
            assert_eq!(request["method"], "eth_sendTransaction", "{id}");
            let asked = web.asks(SITE, &request["params"][0]);
            let prompt = web.prompted();
            // What the prompt shows is what main pins at the approve.
            let (view, approved) = (&prompt["params"]["view"], &case["approved"]);
            let pinned = pinned_of(case);
            let shown = json!({
                "index": view["account"]["index"], "address": view["account"]["address"],
                "chain_id": view["chain"]["id"].to_string(),
                "gas_limit": view["fee"]["gasLimit"],
                "max_fee_per_gas": view["fee"]["maxFeePerGas"],
                "max_priority_fee_per_gas": view["fee"]["maxPriorityFeePerGas"],
                "to": view["tx"]["to"], "value": view["tx"]["value"], "data": view["tx"]["data"],
            });
            let want = json!({
                "index": case["record"]["index"], "address": case["record"]["address"],
                "chain_id": approved["chain_id"], "gas_limit": approved["gas_limit"],
                "max_fee_per_gas": approved["max_fee_per_gas"],
                "max_priority_fee_per_gas": approved["max_priority_fee_per_gas"],
                "to": pinned.tx["to"], "value": pinned.tx["value"], "data": pinned.tx["data"],
            });
            assert_eq!(shown, want, "{id}: {prompt}");
            relay.pinned.insert(asked, pinned);
            web.yes(&prompt, &json!({}));
            web.looks();
            looks_again(&mut web, &mut relay, asked, true);
            let hash = web.paid(asked);
            let raw = web.payer.sent().last().cloned().unwrap();
            assert_eq!(json!(raw), case["reference"]["result"]["raw"], "{id}");
            assert_eq!(json!(hash_of(&raw)), json!(hash), "{id}");
            prepared_as(&relay, asked, case);
            assert_eq!(relay.stream_of(asked), apdus_of(case), "{id}");
            web.ends();
        }
    });
}

/// The test's relay, which plays main in every test here, admits each
/// honest exchange of the grammar's send cases and answers each one
/// `sends.refused` lists with its rule (design 0025, DSK-4: a relay that
/// admits by `vectors/ledger-grammar.json`, answering `shell.ledger_prepare`).
#[test]
fn the_test_relay_answers_preparations_as_the_grammar() {
    const PARENT: u64 = 5;
    for case in sends()["honest"].as_array().unwrap() {
        let mut relay = Relay::new();
        relay.pinned.insert(PARENT, pinned_of(case));
        let params = json!({ "for": PARENT, "tx": case["prepare"]["tx"] });
        let nonce = relay.check(&params).map(|nonce| nonce.to_string());
        assert_eq!(
            nonce.as_deref(),
            Ok(case["nonce"].as_str().unwrap()),
            "{case}"
        );
    }
    let refused = sends()["refused"].as_array().unwrap();
    assert!(refused.len() >= 30, "{}", refused.len());
    for entry in refused {
        let mut relay = Relay::new();
        let what = &entry["what"];
        // Only the case's own parent is open and pinned: an ID main never
        // sent, one whose parent ended, and another request it sent (which
        // prepares nothing) name none.
        let target = match entry["for"]["kind"].as_str().unwrap() {
            "parent" => {
                relay
                    .pinned
                    .insert(PARENT, pinned_of(send_case(&entry["case"])));
                json!(PARENT)
            }
            "unsent" | "ended" | "other" => json!(PARENT),
            "literal" => entry["for"]["value"].clone(),
            other => panic!("{other}"),
        };
        if let Some(first) = entry.get("first") {
            let answer = relay.check(&json!({ "for": target, "tx": first["tx"] }));
            assert_eq!(
                json!(answer.err().unwrap_or("admitted")),
                first["answer"],
                "{what}"
            );
            relay.exchanged.insert(PARENT);
        }
        let rule = relay.check(&json!({ "for": target, "tx": entry["tx"] }));
        assert_eq!(json!(rule.err()), entry["rule"], "{what}");
    }
}

/// Every transaction case `vectors/ledger.json` records, whose stream the
/// grammar lists as honest, through `send.start` at the case's nonce (the
/// node's count): main admits the grammar's stream and nothing else, the
/// preparation names the case's transaction with the core's nonce, and the
/// bytes that go out are the case's. A chain past 2^53 − 1 is the core's to
/// refuse before any turn.
#[test]
fn every_recorded_transaction_through_send_start() {
    on_desktop(|| {
        let _alone = alone();
        let mut replayed = 0;
        let (wide, ..) = dirs();
        let mut refusing = ledger_payer(wide.path());
        let mut refused = Relay::new();
        for case in device::cases() {
            let id = case["id"].as_str().unwrap();
            if case["operation"] != "sign.transaction" {
                continue;
            }
            let tx = &case["request"]["tx"];
            let chain_id: u128 = tx["chain_id"].as_str().unwrap().parse().unwrap();
            if chain_id > u128::from(MAX_NONCE) {
                let (payer, relay) = (&mut refusing, &mut refused);
                let address = address_of(LEDGER);
                let send = starts_with(payer, relay, LEDGER, &address, &without_nonce(tx), "x");
                let answer = answered(payer, relay, send);
                assert_eq!(code(&answer), "invalid_argument", "{id}: {answer}");
                continue;
            }
            if case["result"]["status"] != "success" {
                continue;
            }
            let Some(stream) = honest(id) else {
                continue;
            };
            let nonce: u64 = tx["nonce"].as_str().unwrap().parse().unwrap();
            let (root, ..) = dirs();
            let mut payer = ledger_payer(root.path());
            payer.count = json!(format!("{nonce:#x}"));
            let mut relay = Relay::new();
            relay.admits = Some(stream);
            let index = index_at(case["record"]["path"].as_str().unwrap());
            assert_eq!(address_of(index), case["record"]["address"], "{id}");
            let send = starts(&mut payer, &mut relay, index, &without_nonce(tx));
            let answer = answered(&mut payer, &mut relay, send);
            let raw = sent_at(&payer, &answer, nonce);
            assert_eq!(raw, case["result"]["raw"].as_str().unwrap(), "{id}");
            assert_eq!(relay.preparations.len(), 1, "{id}");
            assert_eq!(relay.preparations[0]["for"], send, "{id}");
            let prepared = &relay.preparations[0]["tx"];
            assert_eq!(prepared["nonce"], json!(nonce.to_string()), "{id}");
            assert_eq!(unsigned(prepared), unsigned(tx), "{id}");
            assert_eq!(kinds(root.path()), ["commit", "handoff", "outcome"], "{id}");
            let commit = &journal(root.path())[0];
            assert_eq!(commit["via"], "original", "{id}");
            assert_eq!(commit["context"]["wallet_index"], index, "{id}");
            assert_eq!(payer.shell.close(), End::Closed);
            replayed += 1;
        }
        assert!(replayed >= 20, "{replayed}");
        assert!(refused.preparations.is_empty());
        assert!(journal(wide.path()).is_empty());
        assert_eq!(refusing.shell.close(), End::Closed);
    });
}

/// The recordings to replay: the user's device session where it landed,
/// else fc-ledger's synthetic ones, which are no device evidence.
fn recordings() -> Vec<Value> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    let real = base.join("../../vectors/ledger-devices");
    let synthetic = base.join("../fc-ledger/tests/data/ledger-devices-synthetic");
    let listed = |dir: &Path| -> Vec<Value> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut files: Vec<_> = entries.map(|entry| entry.unwrap().path()).collect();
        files.sort();
        files
            .iter()
            .filter(|file| file.extension().is_some_and(|ext| ext == "json"))
            .map(|file| serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap())
            .collect()
    };
    let real = listed(&real);
    if real.is_empty() {
        listed(&synthetic)
    } else {
        real
    }
}

/// LDG-3's device recordings (design 0016, LDG-3): each transaction the
/// recorder played, through `send.start` at its nonce, exchange by
/// exchange, each APDU and its deadline the recorded ones and main relaying
/// the recorded answer. Approved, the signature goes out and recovers to the
/// account; refused on the device, nothing is written and the nonce stays
/// free.
#[test]
fn the_device_recordings_through_send_start() {
    on_desktop(|| {
        let _alone = alone();
        let mut replayed = 0;
        for file in recordings() {
            let model = file["device"]["model"].as_str().unwrap().to_owned();
            for case in file["cases"].as_array().unwrap() {
                if case["operation"] != "sign.transaction" || case["stream"] != "core" {
                    continue;
                }
                let id = format!("{model} {}", case["id"].as_str().unwrap());
                let tx = &case["request"]["tx"];
                let nonce: u64 = tx["nonce"].as_str().unwrap().parse().unwrap();
                let script: Vec<Exchange> = case["exchanges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|exchange| Exchange {
                        apdu: exchange["apdu"].as_str().unwrap().to_owned(),
                        deadline_ms: exchange["deadline_ms"].as_u64().unwrap(),
                        reply: match exchange.get("answer") {
                            Some(answer) => json!({ "answer": answer }),
                            None => json!({ "failed": exchange["failed"] }),
                        },
                    })
                    .collect();
                let (root, ..) = dirs();
                let mut payer = ledger_payer(root.path());
                payer.count = json!(format!("{nonce:#x}"));
                let mut relay = Relay::new();
                relay.script = Some(script.clone());
                let index = index_at(case["record"]["path"].as_str().unwrap());
                let send = starts(&mut payer, &mut relay, index, &without_nonce(tx));
                let answer = answered(&mut payer, &mut relay, send);
                let stream = relay.stream_of(send);
                let recorded: Vec<String> = script.iter().map(|e| e.apdu.clone()).collect();
                assert_eq!(stream, recorded, "{id}");
                match case["outcome"]["status"].as_str() {
                    Some("9000") => {
                        let raw = sent_at(&payer, &answer, nonce);
                        let signer = super::sends::sender_of(&super::sends::decoded(&raw));
                        assert_eq!(json!(signer), case["signer"], "{id}");
                        assert_eq!(kinds(root.path()), ["commit", "handoff", "outcome"]);
                    }
                    Some(status) => {
                        let expected = fc_ledger::LedgerCode::for_status(
                            u16::from_str_radix(status, 16).unwrap(),
                        );
                        assert_eq!(ledger_code(&answer), expected.as_str(), "{id}");
                        assert!(journal(root.path()).is_empty(), "{id}");
                        assert!(payer.sent().is_empty(), "{id}");
                    }
                    None => panic!("{id}: {}", case["outcome"]),
                }
                assert_eq!(payer.shell.close(), End::Closed);
                replayed += 1;
            }
        }
        assert!(replayed >= 4, "{replayed}");
    });
}

/// Main refuses the preparation (`parent`, `payload`): nothing is signed or
/// written, no APDU goes, the token is burnt, and the next send gets the
/// same nonce. One preparation for each request, and none for a refusal
/// before the turn.
#[test]
fn a_refused_preparation_signs_nothing() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        for rule in ["parent", "payload"] {
            let token = payer.confirms(LEDGER, &coins(5));
            let address = address_of(LEDGER);
            let send = starts_with(&mut payer, &mut relay, LEDGER, &address, &coins(5), &token);
            relay.refuse.insert(send, rule);
            let answer = answered(&mut payer, &mut relay, send);
            assert_eq!(ledger_code(&answer), "LEDGER_UNKNOWN", "{rule}");
            assert!(relay.apdus.is_empty(), "{rule}");
            assert!(journal(root.path()).is_empty(), "{rule}");
            // Burnt.
            let again = starts_with(&mut payer, &mut relay, LEDGER, &address, &coins(5), &token);
            let again = answered(&mut payer, &mut relay, again);
            assert_eq!(code(&again), "not_authorized", "{again}");
            assert_eq!(again["error"]["data"]["reason"], "unknown_token", "{again}");
        }
        let preparations = relay.preparations.len();
        assert_eq!(preparations, 4, "{:?}", relay.preparations);
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        let answer = answered(&mut payer, &mut relay, send);
        sent_at(&payer, &answer, 7);
        assert_eq!(relay.preparations.len(), preparations + 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A preparation main doesn't answer within what is left of the count's 30
/// s (the test's window is 300 ms) ends the send with nothing signed: the
/// core cancels its request, main answers the cancel, and the nonce stays
/// free.
#[test]
fn a_late_preparation_signs_nothing() {
    const WINDOW: &str = "FREEDOM_CORED_TEST_SEND_LOOK_MS";
    on_desktop(|| {
        let _alone = alone();
        let name = "ledger_sends::a_late_preparation_signs_nothing";
        if !in_child(name, &[(WINDOW, std::ffi::OsStr::new("300"))]) {
            return;
        }
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        relay.hold_prepare.insert(send);
        held(&mut payer, &mut relay, send);
        let asked = relay.held[0]["id"].as_u64().unwrap();
        let answer = answered(&mut payer, &mut relay, send);
        assert_eq!(ledger_code(&answer), "LEDGER_UNKNOWN");
        // The core's cancel of its preparation, which main answers.
        while !relay.cancels.contains(&asked) {
            assert!(step(&mut payer, &mut relay));
        }
        assert!(relay.held.is_empty());
        assert!(relay.apdus.is_empty());
        assert!(journal(root.path()).is_empty());
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(6));
        let answer = answered(&mut payer, &mut relay, send);
        sent_at(&payer, &answer, 7);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A reply to the preparation that isn't one of its forms ends the
/// connection, as one to an APDU does (design 0016): nothing is signed.
#[test]
fn a_malformed_preparation_reply_ends_the_connection() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        relay.hold_prepare.insert(send);
        held(&mut payer, &mut relay, send);
        let asked = relay.held.remove(0);
        respond(&mut payer, &asked, json!({ "nonce": "7" }));
        assert_eq!(payer.shell.ended(), End::Closed);
        assert!(journal(root.path()).is_empty());
        // Nor does `cancelled` with data, `null` included, answer the core's
        // cancel (0016, "`shell.ledger_apdu`").
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        relay.hold_prepare.insert(send);
        held(&mut payer, &mut relay, send);
        let asked = relay.held.remove(0);
        payer.shell.send(&json!({ "type": "cancel", "id": send }));
        let answer = answered(&mut payer, &mut relay, send);
        assert_eq!(code(&answer), "cancelled", "{answer}");
        let cancelled = json!({ "code": "cancelled", "message": "Cancelled", "data": null });
        respond_error(&mut payer, &asked, cancelled);
        assert_eq!(payer.shell.ended(), End::Closed);
    });
}

/// Main's cancel of the request (the send screen's Cancel): during the
/// preparation, at each APDU of the stream, and while its operation waits
/// for the lane behind another's, the core answers `cancelled` with nothing
/// written, cancels what it asked main, and the next send gets the same
/// nonce.
#[test]
fn a_cancel_before_the_commit_writes_nothing() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        let cancel = |payer: &mut Payer, id: u64| {
            payer.shell.send(&json!({ "type": "cancel", "id": id }));
        };
        // During the preparation.
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        relay.hold_prepare.insert(send);
        held(&mut payer, &mut relay, send);
        let asked = relay.held[0]["id"].as_u64().unwrap();
        cancel(&mut payer, send);
        let answer = answered(&mut payer, &mut relay, send);
        assert_eq!(code(&answer), "cancelled", "{answer}");
        while !relay.cancels.contains(&asked) {
            assert!(step(&mut payer, &mut relay));
        }
        // At each APDU of the stream: the address check, the app's, and the
        // one piece of the transaction, which the user confirms.
        let length = 3;
        for at in 0..length {
            relay.device = Device::default();
            let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
            relay.hold_apdu.insert(send, at);
            held(&mut payer, &mut relay, send);
            let apdu = relay.held[0]["id"].as_u64().unwrap();
            cancel(&mut payer, send);
            let answer = answered(&mut payer, &mut relay, send);
            assert_eq!(code(&answer), "cancelled", "at {at}: {answer}");
            // The lane cancels the APDU out at main, which answers it.
            while !relay.cancels.contains(&apdu) {
                assert!(step(&mut payer, &mut relay));
            }
            assert_eq!(relay.prepared[&send], 7, "at {at}");
            assert!(journal(root.path()).is_empty(), "at {at}");
        }
        // In the lane's queue, behind another account's send held at the
        // APDU its user confirms.
        relay.device = Device::default();
        let first = starts(&mut payer, &mut relay, LEGACY, &coins(1));
        relay.hold_apdu.insert(first, length - 1);
        held(&mut payer, &mut relay, first);
        let queued = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        while !relay.prepared.contains_key(&queued) {
            assert!(step(&mut payer, &mut relay));
        }
        cancel(&mut payer, queued);
        let answer = answered(&mut payer, &mut relay, queued);
        assert_eq!(code(&answer), "cancelled", "{answer}");
        assert!(relay.stream_of(queued).is_empty());
        relay.release(&mut payer, first);
        let answer = answered(&mut payer, &mut relay, first);
        sent_at(&payer, &answer, 7);
        // The Ledger account's nonce was never taken.
        relay.device = Device::default();
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        let answer = answered(&mut payer, &mut relay, send);
        sent_at(&payer, &answer, 7);
        assert_eq!(relay.stream_of(send).len(), length);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Once the device's signature is checked, the commit and the handoff come
/// in that step: a cancel that comes while its broadcast is out reaches
/// nothing, and the answer is the payment's outcome.
#[test]
fn after_the_signature_a_cancel_reaches_nothing() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        payer.holds("eth_sendRawTransaction");
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        while payer.held.is_empty() {
            assert!(step(&mut payer, &mut relay));
        }
        assert_eq!(kinds(root.path()), ["commit", "handoff"]);
        payer.shell.send(&json!({ "type": "cancel", "id": send }));
        payer.lets_go();
        let answer = answered(&mut payer, &mut relay, send);
        sent_at(&payer, &answer, 7);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// The core killed between the device's checked signature and the commit
/// (held there by the test hook): nothing was written, so the next start
/// holds nothing, and the next send gets the same nonce.
#[test]
fn a_core_killed_between_the_signature_and_the_commit() {
    const SIGNED: &str = "FREEDOM_CORED_TEST_SEND_SIGNED";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let marker = root.path().join("signed");
        let name = "ledger_sends::a_core_killed_between_the_signature_and_the_commit";
        if !in_child(name, &[(SIGNED, marker.as_os_str())]) {
            return;
        }
        let marker = std::path::PathBuf::from(std::env::var_os(SIGNED).unwrap());
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        relay.hold_apdu.insert(send, 2);
        held(&mut payer, &mut relay, send);
        relay.release(&mut payer, send);
        wait_for("the signature", || marker.exists());
        let Payer { shell, .. } = payer;
        shell.killed();
        assert!(journal(root.path()).is_empty());
        let mut payer = ledger_payer(root.path());
        assert!(payer.held_payments().is_empty());
        let mut relay = Relay::new();
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(6));
        let answer = answered(&mut payer, &mut relay, send);
        sent_at(&payer, &answer, 7);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Unplugged at the APDU the user confirms: `LEDGER_DISCONNECTED`, nothing
/// written, the nonce free.
#[test]
fn unplugged_writes_nothing() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        relay.device.fault = Some((2, Fault::Disconnect));
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        let answer = answered(&mut payer, &mut relay, send);
        assert_eq!(ledger_code(&answer), "LEDGER_DISCONNECTED");
        assert!(journal(root.path()).is_empty());
        assert!(payer.sent().is_empty());
        relay.device = Device::default();
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        let answer = answered(&mut payer, &mut relay, send);
        sent_at(&payer, &answer, 7);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// The account's turn is held through the device: a second send of the
/// account gets nothing until the first is handed over, then the next
/// nonce.
#[test]
fn a_second_send_waits_behind_the_device() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        let first = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        relay.hold_apdu.insert(first, 2);
        held(&mut payer, &mut relay, first);
        let second = starts(&mut payer, &mut relay, LEDGER, &coins(6));
        // Whatever the core did with the second came before this answer.
        let list = payer.call("send.list", json!({}));
        assert_eq!(list["result"]["payments"], json!([]), "{list}");
        assert!(payer.asks.as_ref().unwrap().is_empty());
        assert_eq!(relay.preparations.len(), 1);
        relay.release(&mut payer, first);
        let answer = answered(&mut payer, &mut relay, first);
        sent_at(&payer, &answer, 7);
        let answer = answered(&mut payer, &mut relay, second);
        sent_at(&payer, &answer, 8);
        assert_eq!(relay.prepared[&second], 8);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// The key is the core's own record's: an `expect` of another account, or
/// a Ledger account's kind for one that isn't a Ledger's, is
/// `signer_changed` once main has prepared it, with nothing signed, no
/// APDU and the token burnt.
#[test]
fn the_key_is_the_cores_record() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        for (index, address) in [
            (LEDGER, address_of(LEGACY)),
            (LEGACY, address_of(LEDGER)),
            (0, address_of(LEDGER)),
        ] {
            let token = payer.confirms(index, &coins(5));
            let send = starts_with(&mut payer, &mut relay, index, &address, &coins(5), &token);
            let answer = answered(&mut payer, &mut relay, send);
            assert_eq!(code(&answer), "signer_changed", "{index}: {answer}");
            assert!(relay.apdus.is_empty());
            // Burnt: the account's own address finds it gone.
            if index != 0 {
                let address = address_of(index);
                let again = starts_with(&mut payer, &mut relay, index, &address, &coins(5), &token);
                let again = answered(&mut payer, &mut relay, again);
                assert_eq!(again["error"]["data"]["reason"], "unknown_token", "{again}");
            }
        }
        assert!(journal(root.path()).is_empty());
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A payment a Ledger signed and that waits: `send.list` offers its
/// replacement, and `send.replace` signs it on the device at the payment's
/// nonce, main having pinned the transaction its `intent-replace` token
/// binds, nonce included.
#[test]
fn a_ledger_payment_is_replaced_on_the_device() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = ledger_payer(root.path());
        let mut relay = Relay::new();
        payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
        let send = starts(&mut payer, &mut relay, LEDGER, &coins(5));
        let first = answered(&mut payer, &mut relay, send);
        let intent = first["result"]["intent_id"].clone();
        assert!(intent.is_string(), "{first}");
        let held = payer.held_payments();
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0]["account"], LEDGER);
        let may = held[0]["may"].as_array().unwrap();
        assert!(may.contains(&json!("replace")), "{held:?}");
        let fees = json!({
            "max_fee_per_gas": (40 * GWEI).to_string(),
            "max_priority_fee_per_gas": (3 * GWEI).to_string(),
        });
        let token = payer.issues(json!({
            "kind": "intent-replace", "fee_ack": true,
            "payload": { "intent_id": intent, "fees": fees },
        }));
        let mut pinned = with_nonce(&coins(5), 7);
        pinned["max_fee_per_gas"] = fees["max_fee_per_gas"].clone();
        pinned["max_priority_fee_per_gas"] = fees["max_priority_fee_per_gas"].clone();
        payer.broadcasts = VecDeque::from([accepts()]);
        let params = json!({ "intent_id": intent, "fees": fees, "token": token });
        let replace = payer.shell.begin("shell", "send.replace", params);
        relay.pinned.insert(
            replace,
            Pinned {
                tx: pinned.clone(),
                with_nonce: true,
            },
        );
        let answer = answered(&mut payer, &mut relay, replace);
        let raw = sent_at(&payer, &answer, 7);
        assert_ne!(answer["result"]["hash"], first["result"]["hash"]);
        assert_eq!(answer["result"]["intent_id"], intent);
        assert_eq!(relay.prepared[&replace], 7);
        let signed = super::sends::decoded(&raw);
        assert_eq!(super::sends::sender_of(&signed), address_of(LEDGER));
        let lines = journal(root.path());
        let vias: Vec<&Value> = lines
            .iter()
            .filter(|line| line["type"] == "commit")
            .map(|line| &line["via"])
            .collect();
        assert_eq!(vias, [&json!("original"), &json!("replacement")]);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;

/// The follow tests' wallet, whose clocks the test makes, with a vault and
/// a Ledger record at [`LEGACY_PATH`] the core adds itself (the vault's
/// own account has [`LIVE_PATH`]'s address): its index.
fn clocked(days: &mut super::follow::Days) -> u32 {
    days.payer.asks = Some(VecDeque::new());
    let params = json!({ "address": address_at(LEGACY_PATH), "path": LEGACY_PATH });
    let added = days.payer.call("accounts.add_ledger", params);
    let index = added["result"]["wallet"]["index"].as_u64();
    u32::try_from(index.unwrap_or_else(|| panic!("{added}"))).unwrap()
}

/// The chain the Ledger account's payments are on, as the follow tests'
/// is for the vault's: up to `head`, final up to `finalized`, with `txs`.
fn ledger_chain(days: &mut super::follow::Days, head: u64, finalized: u64, txs: Value) {
    let gas = json!({ "gasUsed": "0x5208", "effectiveGasPrice": "0x6fc23ac00" });
    let spec = json!({
        "head": head, "finalized": finalized, "txs": txs,
        "sender": address_at(LEGACY_PATH).to_lowercase(),
        "patches": { "receipt": { "set": gas } },
    });
    days.payer.chain = Some(super::chain::Chain::new(&spec));
}

/// The payment ends while its replacement waits for the user on the device
/// (design 0025, "A Ledger's send"): its receipt is final, the tracker
/// settles it, and in the step of the device's signature `may` no longer
/// offers the replacement. It is `SEND_NOT_OFFERED`, with nothing written
/// or sent.
#[test]
fn a_replacement_whose_payment_ends_at_the_device_sends_nothing() {
    on_desktop(|| {
        let name = "ledger_sends::a_replacement_whose_payment_ends_at_the_device_sends_nothing";
        let Some((_alone, root, mut days)) = super::follow::begin_as(name) else {
            return;
        };
        let index = clocked(&mut days);
        let address = address_at(LEGACY_PATH);
        ledger_chain(&mut days, 400, 380, json!([]));
        let mut relay = Relay::new();
        days.payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
        let token = days.payer.confirms(index, &coins(5));
        let payer = &mut days.payer;
        let send = starts_with(payer, &mut relay, index, &address, &coins(5), &token);
        let first = answered(payer, &mut relay, send);
        let (intent, hash) = (&first["result"]["intent_id"], &first["result"]["hash"]);
        assert!(intent.is_string() && hash.is_string(), "{first}");
        days.quiet();
        let fees = json!({
            "max_fee_per_gas": (40 * GWEI).to_string(),
            "max_priority_fee_per_gas": (3 * GWEI).to_string(),
        });
        let token = days.payer.issues(json!({
            "kind": "intent-replace", "fee_ack": true,
            "payload": { "intent_id": intent, "fees": fees },
        }));
        let mut pinned = with_nonce(&coins(5), 7);
        pinned["max_fee_per_gas"] = fees["max_fee_per_gas"].clone();
        pinned["max_priority_fee_per_gas"] = fees["max_priority_fee_per_gas"].clone();
        let params = json!({ "intent_id": intent, "fees": fees, "token": token });
        let replace = days.payer.shell.begin("shell", "send.replace", params);
        relay.pinned.insert(
            replace,
            Pinned {
                tx: pinned,
                with_nonce: true,
            },
        );
        relay.hold_apdu.insert(replace, 2);
        held(&mut days.payer, &mut relay, replace);
        // Mined and final while the user looks at the device.
        let paid = json!([{ "hash": hash, "nonce": 7, "block": 401 }]);
        ledger_chain(&mut days, 430, 420, paid);
        days.pass(MINUTE);
        days.until("the payment's end", |payer| {
            payer.held_payments().is_empty()
        });
        let (lines, sent) = (journal(root.path()).len(), days.payer.sent().len());
        relay.release(&mut days.payer, replace);
        let answer = answered(&mut days.payer, &mut relay, replace);
        assert_eq!(code(&answer), "invalid_argument", "{answer}");
        assert_eq!(
            answer["error"]["data"]["code"], "SEND_NOT_OFFERED",
            "{answer}"
        );
        assert_eq!(journal(root.path()).len(), lines);
        assert_eq!(days.payer.sent().len(), sent);
        let commits = journal(root.path());
        let commits = commits.iter().filter(|line| line["type"] == "commit");
        assert_eq!(commits.count(), 1);
        days.ends();
    });
}

/// A token that dies while its send waits behind a Ledger's confirmation
/// ends the wait then (design 0025, "Clocks"): `not_authorized` with
/// `expired`, before the turn's two minutes, with nothing prepared, signed
/// or written, and the nonce free.
#[test]
fn a_token_that_dies_in_the_queue_ends_the_wait() {
    on_desktop(|| {
        let name = "ledger_sends::a_token_that_dies_in_the_queue_ends_the_wait";
        let Some((_alone, root, mut days)) = super::follow::begin_as(name) else {
            return;
        };
        let index = clocked(&mut days);
        let address = address_at(LEGACY_PATH);
        let mut relay = Relay::new();
        let old = days.payer.confirms(index, &coins(6));
        days.time(90 * SECOND);
        let token = days.payer.confirms(index, &coins(5));
        let payer = &mut days.payer;
        let first = starts_with(payer, &mut relay, index, &address, &coins(5), &token);
        relay.hold_apdu.insert(first, 2);
        held(payer, &mut relay, first);
        let second = starts_with(payer, &mut relay, index, &address, &coins(6), &old);
        // Still alive a second before its end.
        days.time(29 * SECOND);
        days.wake();
        assert!(!days.payer.done.contains_key(&second));
        days.time(SECOND);
        days.wake();
        let answer = answered(&mut days.payer, &mut relay, second);
        assert_eq!(code(&answer), "not_authorized", "{answer}");
        assert_eq!(answer["error"]["data"]["reason"], "expired", "{answer}");
        assert_eq!(relay.preparations.len(), 1);
        relay.release(&mut days.payer, first);
        let answer = answered(&mut days.payer, &mut relay, first);
        sent_at(&days.payer, &answer, 7);
        let token = days.payer.confirms(index, &coins(6));
        let payer = &mut days.payer;
        let next = starts_with(payer, &mut relay, index, &address, &coins(6), &token);
        let answer = answered(payer, &mut relay, next);
        sent_at(&days.payer, &answer, 8);
        assert_eq!(
            kinds(root.path())
                .iter()
                .filter(|kind| *kind == "commit")
                .count(),
            2
        );
        days.ends();
    });
}

use super::page_sends::{NO_ADDRESS, SITE, Web, call, grant};

/// A wallet with a website connected to a Ledger record at [`LEGACY_PATH`]
/// the core adds itself, on desktop under the switch: its index.
fn ledger_web(root: &Path) -> (Web, u32) {
    ledger_web_at(root, &[LEGACY_PATH])
}

/// [`ledger_web`], with Ledger records at `paths` the core adds in turn,
/// the site connected to the last: its index.
fn ledger_web_at(root: &Path, paths: &[&str]) -> (Web, u32) {
    let mut web = Web::new(root, &json!({}));
    let mut index = None;
    for path in paths {
        let params = json!({ "address": address_at(path), "path": path });
        let added = web.payer.shell.call("shell", "accounts.add_ledger", params);
        let added = added["result"]["wallet"]["index"]
            .as_u64()
            .unwrap_or_else(|| panic!("{added}"));
        index = Some(u32::try_from(added).unwrap());
    }
    let index = index.unwrap();
    assert_eq!(web.payer.shell.close(), End::Closed);
    let mut web = Web::again(root, &json!({ SITE: grant(SITE, index, 100) }), 2);
    web.payer.opens();
    (web, index)
}

/// The site asks for `tx`, pinned at the relay, and the user says yes with
/// `choices`; then main answers the first look `live`.
fn page_asks(web: &mut Web, relay: &mut Relay, tx: &Value, choices: &Value) -> u64 {
    let id = web.asks(SITE, tx);
    relay.page_pins.insert(id, tx.clone());
    let prompt = web.prompted();
    web.yes(&prompt, choices);
    web.looks();
    id
}

/// Main's answer to the page's next look, held at the relay.
fn looks_again(web: &mut Web, relay: &mut Relay, id: u64, live: bool) {
    held(&mut web.payer, relay, id);
    let look = relay.held.pop().unwrap();
    assert_eq!(look["method"], "approval.recheck", "{look}");
    web.payer
        .reply(&look, &json!({ "live": live, "agent": false }));
}

/// A page's Ledger send on desktop (design 0025, "A Ledger's send"): the
/// user's yes, the first look, main's preparation, the device, the look
/// after it, and the commit and the handoff in the step of its answer. The
/// page hears the hash, main the row's id; the journal has the site's
/// payment from the Ledger account, and the relay saw one preparation and
/// the honest stream's three APDUs.
#[test]
fn a_pages_ledger_send_goes_through_the_core() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let (mut web, index) = ledger_web(root.path());
        let mut relay = Relay::new();
        let id = page_asks(&mut web, &mut relay, &call(1), &json!({}));
        looks_again(&mut web, &mut relay, id, true);
        let (hash, row) = web.paid_with_row(id);
        assert!(row.is_some_and(|row| row.is_some()), "{row:?}");
        let sent = web.payer.sent();
        assert_eq!(json!(hash_of(sent.last().unwrap())), json!(hash));
        let signed = super::sends::decoded(sent.last().unwrap());
        assert_eq!(super::sends::sender_of(&signed), address_at(LEGACY_PATH));
        assert_eq!(
            (relay.preparations.len(), relay.stream_of(id).len()),
            (1, 3)
        );
        let commit = &journal(root.path())[0];
        assert_eq!(commit["context"]["kind"], "dapp-send");
        assert_eq!(commit["context"]["origin"], SITE);
        assert_eq!(commit["context"]["wallet_index"], index);
        web.ends();
    });
}

/// The page's request ended while its Ledger signs (main's cancel), or
/// while it is looked at after the device: 0001's `cancelled`, the lane's
/// APDU cancelled in the same step, the signed bytes dropped, nothing
/// written; the next payment gets the same nonce.
#[test]
fn a_pages_ledger_send_is_cancelled_until_its_commit() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let (mut web, _) = ledger_web(root.path());
        let mut relay = Relay::new();
        // While the device waits for the user.
        let id = page_asks(&mut web, &mut relay, &call(1), &json!({}));
        relay.hold_apdu.insert(id, 2);
        held(&mut web.payer, &mut relay, id);
        let apdu = relay.held[0]["id"].as_u64().unwrap();
        web.cancels(id);
        let answer = answered(&mut web.payer, &mut relay, id);
        assert_eq!(code(&answer), "cancelled", "{answer}");
        while !relay.cancels.contains(&apdu) {
            assert!(step(&mut web.payer, &mut relay));
        }
        assert!(journal(root.path()).is_empty());
        // While the page is looked at after the device.
        relay.device = Device::default();
        let id = page_asks(&mut web, &mut relay, &call(1), &json!({}));
        held(&mut web.payer, &mut relay, id);
        assert_eq!(relay.held[0]["method"], "approval.recheck");
        web.cancels(id);
        let answer = answered(&mut web.payer, &mut relay, id);
        assert_eq!(code(&answer), "cancelled", "{answer}");
        assert!(journal(root.path()).is_empty());
        relay.held.clear();
        // The nonce was never taken.
        relay.device = Device::default();
        let id = page_asks(&mut web, &mut relay, &call(1), &json!({}));
        looks_again(&mut web, &mut relay, id, true);
        web.paid(id);
        let nonces: Vec<Value> = relay
            .preparations
            .iter()
            .map(|p| p["tx"]["nonce"].clone())
            .collect();
        assert_eq!(nonces, [json!("7"), json!("7"), json!("7")]);
        web.ends();
    });
}

/// The look after the device refuses it (the document no longer holds its
/// key): the page hears so, and nothing is written, but a ticked "Always
/// allow" is, as the device's signature passed its checks
/// (`Approvals::device_signed`), as the reference writes it before its
/// `afterSignature` check.
#[test]
fn a_look_after_the_device_can_refuse_it() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let (mut web, _) = ledger_web(root.path());
        let mut relay = Relay::new();
        let before = web.grants();
        let choices = json!({ "alwaysAllow": true, "feeAcknowledged": false });
        let id = page_asks(&mut web, &mut relay, &call(0), &choices);
        looks_again(&mut web, &mut relay, id, false);
        let answer = web.payer.answer(id);
        assert_eq!(answer["result"].to_string(), NO_ADDRESS, "{answer}");
        assert!(journal(root.path()).is_empty());
        assert!(web.payer.sent().is_empty());
        assert_ne!(web.grants(), before);
        web.ends();
    });
}

/// The user's no on the device is 4001, as the reference answers it; a
/// device that can't sign the call is its Ledger text. Nothing is written.
#[test]
fn a_pages_ledger_send_hears_the_devices_no() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let (mut web, _) = ledger_web(root.path());
        for (status, heard) in [
            (
                0x6985,
                r#"{"error":{"code":4001,"message":"User rejected the request"}}"#,
            ),
            (0x6a80, "Blind signing"),
        ] {
            let mut relay = Relay::new();
            relay.device.fault = Some((2, Fault::Status(status)));
            let id = page_asks(&mut web, &mut relay, &call(1), &json!({}));
            let answer = answered(&mut web.payer, &mut relay, id);
            assert!(answer["result"].to_string().contains(heard), "{answer}");
            assert!(journal(root.path()).is_empty());
        }
        web.ends();
    });
}

/// The look after the device has 30 s of its own (the test's window, 1 s):
/// past them the page hears that its deadline passed, the signed bytes are
/// dropped and nothing is written.
#[test]
fn the_look_after_the_device_has_an_end() {
    const WINDOW: &str = "FREEDOM_CORED_TEST_SEND_LOOK_MS";
    on_desktop(|| {
        let name = "ledger_sends::the_look_after_the_device_has_an_end";
        let _alone = alone();
        if !in_child(name, &[(WINDOW, std::ffi::OsStr::new("1000"))]) {
            return;
        }
        let (root, ..) = dirs();
        let (mut web, _) = ledger_web(root.path());
        let mut relay = Relay::new();
        let id = page_asks(&mut web, &mut relay, &call(1), &json!({}));
        held(&mut web.payer, &mut relay, id);
        assert_eq!(relay.held[0]["method"], "approval.recheck");
        let answer = answered(&mut web.payer, &mut relay, id);
        let text = answer["result"].to_string();
        assert!(text.contains("The request's deadline passed"), "{answer}");
        assert!(journal(root.path()).is_empty());
        relay.held.clear();
        web.ends();
    });
}
