//! A website's payment in an app (design 0022, SND-4): the engine asks, waits
//! for the payment's turns, looks at the page one last time, sends it and
//! answers with its hash.
//!
//! The same on desktop (design 0025, DSK-2), under a desktop hello that takes
//! `sends`, with the test as main ([`again_on_desktop`], [`desktop_alone`]).

use super::sends::{
    GWEI, Payer, SECOND, SHOP, TOKEN, decoded, hash_of, refuses, sender_of, unsent,
};
use super::*;

/// The decisions' vectors, from fc-eip1193's own replay.
#[path = "../../../fc-eip1193/tests/sends.rs"]
#[allow(dead_code)]
mod logic;

pub const SITE: &str = "https://app.example";
const OTHER: &str = "https://other.example";
const NOW: u64 = 1_763_000_000_000;
/// `approve(0x5555…, 1000)`.
const APPROVE: &str = "0x095ea7b3000000000000000000000000555555555555555555555555555555555555555500000000000000000000000000000000000000000000000000000000000003e8";

const NOT_CONNECTED: &str =
    r#"{"error":{"code":4100,"message":"Not connected. Call eth_requestAccounts first."}}"#;
pub const NO_ADDRESS: &str =
    r#"{"error":{"code":4100,"message":"This page has no address to connect from yet"}}"#;
#[cfg(feature = "testhooks")]
const DEADLINE: &str = r#"{"error":{"code":-32603,"message":"The request's deadline passed"}}"#;

/// `-32603` with `text`.
fn unpaid(text: &str) -> String {
    json!({ "error": { "code": -32603, "message": text } }).to_string()
}

/// A payer with websites open in the app.
pub struct Web {
    pub payer: Payer,
}

pub fn grant(site: &str, account: u32, chain: u64) -> Value {
    json!({
        "origin": site, "connectedAt": NOW, "lastUsed": NOW, "walletIndex": account,
        "chainId": chain, "autoApprove": { "signing": false, "transactions": [] },
    })
}

/// `grant`, with a rule of today for the shop's `approve` at no value.
pub fn ruled(mut grant: Value) -> Value {
    let today = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let today = u64::try_from(today.unwrap().as_millis()).unwrap();
    grant["autoApprove"]["limited"] = json!({ "signing": null, "transactions": [{
        "to": SHOP.to_lowercase(), "selector": "0x095ea7b3", "chainId": grant["chainId"], "maxValue": "0",
        "grantedAt": today,
    }] });
    grant
}

pub fn world() -> Value {
    json!({
        "enabled": true, "chain": null, "window_chain": 100, "wallets": [],
        "networks": {
            "1": { "name": "Ethereum", "available": true, "symbol": "ETH" },
            "100": { "name": "Gnosis", "available": true, "symbol": "xDAI" },
        },
    })
}

pub fn page_of(site: &str) -> Value {
    json!({
        "origin": site, "top_origin": site, "frame": 1, "navigation": 1, "agent": false,
    })
}

/// The shop's `approve` with `value`.
pub fn call(value: u64) -> Value {
    json!({ "to": SHOP, "value": format!("{value:#x}"), "data": APPROVE })
}

fn chains(endpoints: usize) -> Value {
    let chain = |id: u64, rpc: &[&str]| {
        let endpoint = |name: &&str| json!({ "endpoint": name, "user_configured": false });
        json!({
            "chain_id": id, "display_name": id.to_string(),
            "read_order": ["direct"], "broadcast_order": ["direct"],
            "quorum": { "k": 3, "m": 2, "timeout_ms": 5000 },
            "rpc": rpc.iter().map(endpoint).collect::<Vec<_>>(),
            "prover": null, "myotis": false,
        })
    };
    json!({ "chains": [
        chain(1, &["e1", "e1b"][..endpoints]), chain(100, &["e100", "e100b"][..endpoints]),
        chain(8453, &["e8453"]),
    ] })
}

impl Web {
    /// An open wallet of two accounts, and what the sites were granted.
    pub fn new(root: &Path, grants: &Value) -> Web {
        Web::over(root, grants, 2)
    }

    /// `endpoints` for each chain: a rule needs a fee that isn't one's word.
    fn over(root: &Path, grants: &Value, endpoints: usize) -> Web {
        let mut payer = Payer::new(root);
        payer.shell.chrome("accounts.add_mnemonic", json!({}));
        assert_eq!(payer.shell.close(), End::Closed);
        let mut web = Web::again(root, grants, endpoints);
        web.payer.opens();
        web
    }

    /// Another engine, on what is at `root` and `grants`.
    pub fn again(root: &Path, grants: &Value, endpoints: usize) -> Web {
        let file = root.join("userData/dapp-permissions.json");
        if grants.is_null() {
            let _ = std::fs::remove_file(file);
        } else {
            std::fs::write(file, serde_json::to_string_pretty(grants).unwrap()).unwrap();
        }
        let mut payer = Payer::over(root);
        payer.asks = Some(VecDeque::new());
        let set = payer
            .shell
            .call("shell", "chain.configure", chains(endpoints));
        assert!(set["result"].is_object(), "{set}");
        Web { payer }
    }

    pub fn requests(&mut self, page: &Value, body: &Value) -> u64 {
        let shell = &mut self.payer.shell;
        shell.id += 1;
        shell.send(&json!({
            "type": "request", "id": shell.id, "method": "eip1193.request", "params": body,
            "context": { "caller": "page", "page": page },
        }));
        shell.id
    }

    /// `page` asks for the payment `tx`.
    fn asks_as(&mut self, page: &Value, tx: &Value) -> u64 {
        let body = json!({ "method": "eth_sendTransaction", "params": [tx], "world": world() });
        self.requests(page, &body)
    }

    pub fn asks(&mut self, site: &str, tx: &Value) -> u64 {
        self.asks_as(&page_of(site), tx)
    }

    /// The next `method` of the engine's requests to the app.
    pub fn asked(&mut self, method: &str) -> Value {
        loop {
            let asks = self.payer.asks.as_mut().unwrap();
            if let Some(at) = asks.iter().position(|ask| ask["method"] == method) {
                return asks.remove(at).unwrap();
            }
            self.payer.turn();
        }
    }

    /// The engine asks the app for nothing now.
    pub fn asks_nothing(&mut self) {
        self.payer.held_payments();
        let asks = self.payer.asks.as_ref().unwrap();
        assert!(asks.is_empty(), "{asks:?}");
    }

    pub fn prompted(&mut self) -> Value {
        let prompt = self.asked("approval.request");
        assert_eq!(prompt["params"]["kind"], "eth.send", "{prompt}");
        prompt
    }

    /// The user's yes on `prompt`.
    pub fn yes(&mut self, prompt: &Value, choices: &Value) {
        let answer = json!({
            "prompt": prompt["params"]["prompt"], "handle": handle(prompt),
            "approve": true, "choices": choices, "world": world(),
        });
        self.payer.reply(prompt, &answer);
    }

    pub fn no(&mut self, prompt: &Value) {
        let answer = json!({
            "prompt": prompt["params"]["prompt"], "handle": handle(prompt),
            "approve": false, "choices": {},
        });
        self.payer.reply(prompt, &answer);
    }

    /// The next prompt, answered yes.
    fn approves(&mut self) {
        let prompt = self.prompted();
        self.yes(&prompt, &json!({}));
    }

    /// The engine's next look at a page finds it as it was.
    pub fn looks(&mut self) {
        let look = self.asked("approval.recheck");
        self.payer
            .reply(&look, &json!({ "live": true, "agent": false }));
    }

    /// The page's answer to its request `id`, as text: on desktop, what main
    /// relays of the core's ([`relayed`]).
    pub fn hears(&mut self, id: u64) -> String {
        let answer = self.payer.answer(id);
        assert!(answer["error"].is_null(), "{answer}");
        relayed(&answer["result"]).to_string()
    }

    /// The hash the page gets for request `id`.
    pub fn paid(&mut self, id: u64) -> String {
        self.paid_with_row(id).0
    }

    /// The hash the page gets for request `id`, and on desktop the row's id
    /// that main hears beside it (design 0025, "The page's"): `Some(None)`
    /// where the row couldn't be written. An app's engine gives no row's id.
    pub fn paid_with_row(&mut self, id: u64) -> (String, Option<Option<u64>>) {
        let answer = self.payer.answer(id);
        let hash = answer["result"]["result"].as_str();
        let hash = hash.unwrap_or_else(|| panic!("{answer}")).to_owned();
        relayed(&answer["result"]);
        let row = desktop().then(|| answer["result"]["payment_id"].as_u64());
        (hash, row)
    }

    /// `site` asks for `tx`, the user says yes, and it goes out. Its hash.
    fn pays(&mut self, site: &str, tx: &Value) -> String {
        let id = self.asks(site, tx);
        self.approves();
        self.looks();
        self.paid(id)
    }

    /// What was signed, each once: two endpoints get the same bytes.
    pub fn sent(&self) -> Vec<String> {
        let mut sent: Vec<String> = Vec::new();
        for raw in self.payer.sent() {
            if !sent.contains(&raw) {
                sent.push(raw);
            }
        }
        sent
    }

    fn nonces(&self) -> Vec<u64> {
        self.sent().iter().map(|raw| decoded(raw).nonce()).collect()
    }

    pub fn cancels(&self, id: u64) {
        self.payer
            .shell
            .send(&json!({ "type": "cancel", "id": id }));
    }

    /// Nothing was signed, written down or sent.
    pub fn sent_nothing(&mut self) {
        assert!(self.payer.journal().is_empty(), "{:?}", self.payer.kinds());
        assert!(self.payer.sent().is_empty());
        assert!(self.payer.history().is_empty());
    }

    pub fn grants(&self) -> Value {
        let file = self.payer.shell.root.join("userData/dapp-permissions.json");
        std::fs::read_to_string(file)
            .map_or(Value::Null, |text| serde_json::from_str(&text).unwrap())
    }

    fn revokes(&mut self, site: &str) {
        let params = json!({ "store": "dapp", "key": site, "what": "grant" });
        let revoked = self.payer.call("approval.revoke", params);
        assert!(revoked["result"].is_object(), "{revoked}");
    }

    pub fn ends(mut self) {
        self.asks_nothing();
        assert_eq!(self.payer.shell.close(), End::Closed);
    }
}

/// What main relays to the page of the core's answer `answer` to a page's
/// request (design 0025, "The page's"). On desktop a sent payment's answer
/// carries the history row's id, an integer or `null`, beside its hash, and
/// main keeps it from the page; nothing else carries one. An app's engine
/// answers the page itself, with no row's id.
fn relayed(answer: &Value) -> Value {
    let mut answer = answer.clone();
    let row = answer
        .as_object_mut()
        .and_then(|answer| answer.remove("payment_id"));
    let sent = answer["result"].is_string() && answer["error"].is_null();
    match row {
        Some(row) => {
            assert!(desktop() && sent, "{answer} {row}");
            assert!(row.is_u64() || row.is_null(), "{row}");
        }
        None => assert!(!desktop() || !sent, "{answer}"),
    }
    answer
}

pub fn handle(prompt: &Value) -> String {
    format!("{:064x}", 1_000 + prompt["id"].as_u64().unwrap())
}

#[cfg(feature = "testhooks")]
/// The reference's transaction rules, as the core has kept them since 0012.
fn q9(mut grants: Value) -> Value {
    let Some(sites) = grants.as_object_mut() else {
        return grants;
    };
    for grant in sites.values_mut() {
        let rules = &mut grant["autoApprove"];
        let mut limited = rules["transactions"].as_array().unwrap().clone();
        if !limited.is_empty() {
            for rule in &mut limited {
                rule["grantedAt"] = json!(NOW);
            }
            rules["transactions"] = json!([]);
            rules["limited"] = json!({ "signing": null, "transactions": limited });
        }
    }
    grants
}

#[cfg(feature = "testhooks")]
/// `recorded` with the core's own price, and its own words on the fee.
fn adapted(recorded: &Value, shown: &Value) -> Value {
    let mut expected = recorded.clone();
    if let Some(fee) = expected.get_mut("fee").and_then(Value::as_object_mut) {
        let gas: u128 = fee["gasLimit"].as_str().unwrap().parse().unwrap();
        let per_gas = if fee.contains_key("gasPrice") { 20 } else { 16 };
        fee["estimate"] = json!((gas * per_gas * u128::from(GWEI)).to_string());
    }
    if recorded["feeCheck"].is_object() {
        assert_eq!(shown["feeCheck"]["above"], recorded["feeCheck"]["above"]);
        expected["feeCheck"] = shown["feeCheck"].clone();
    }
    expected
}

/// 0012's vectors for a page's send, with the hash in place of `{ send }`:
/// the same prompts, the same transaction signed, and the same grants after.
/// Not among them: a Ledger's, a phone's and a Safe's, which an app hasn't
/// got, and the two of a site with another payment under way, which design
/// 0022 answers in another way ([`a_rule_waits_for_no_other_payment`]).
#[cfg(feature = "testhooks")]
#[test]
fn the_references_sends_go_the_same_way() {
    const WALL: &str = "FREEDOM_CORED_TEST_WALL_CLOCK";
    let _alone = alone();
    let (clocks, ..) = dirs();
    let wall = clocks.path().join("wall");
    std::fs::write(&wall, NOW.to_string()).unwrap();
    let env = [(WALL, wall.as_os_str())];
    if !in_child("page_sends::the_references_sends_go_the_same_way", &env) {
        return;
    }
    const LEFT_OUT: [&str; 5] = [
        "send-safe-off-gnosis",
        "send-ledger-declined",
        "send-phone-outcome-unknown",
        "send-rule-turn-busy",
        "send-rule-payment-waiting",
    ];
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/eip1193.json");
    let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let (mut requests, mut prompts, mut sent) = (0, 0, 0);
    for scenario in file["scenarios"].as_array().unwrap() {
        let name = scenario["id"].as_str().unwrap();
        let replayed = logic::PROMPTED.contains(&name) || logic::APR5E2.contains(&name);
        if !replayed || LEFT_OUT.contains(&name) {
            continue;
        }
        let (root, ..) = dirs();
        let endpoints = if name == "send-rule-fee-needs-user" {
            1
        } else {
            2
        };
        let mut web = Web::over(
            root.path(),
            &q9(scenario["grants"]["before"].clone()),
            endpoints,
        );
        if scenario["world"]["vault"] == false {
            web.payer.shell.chrome("vault.lock", json!({}));
        }
        let world = logic::world_of(&file, scenario);
        let key = scenario["world"]["documents"][0]["key"].as_str();
        for (i, recorded) in scenario["requests"].as_array().unwrap().iter().enumerate() {
            requests += 1;
            let what = format!("{name} #{i}");
            let effects = recorded["effects"].as_array().unwrap();
            let of = |kind: &str| -> Vec<&Value> {
                effects.iter().filter(|e| e["effect"] == kind).collect()
            };
            let estimates = of("chain.request");
            let quotes = of("chain.fee_quote");
            let payer = &mut web.payer;
            (payer.gas_price, payer.tip) = (16 * GWEI, Some(2 * GWEI));
            // The core's headroom and least tip make the vectors' 20 gwei.
            if quotes.iter().any(|q| q["answer"]["type"] == "legacy") {
                (payer.gas_price, payer.tip) = (15_960_000_000, None);
            }
            if quotes.first().is_some_and(|q| q.get("throws").is_some()) {
                payer.gas_price = 0;
            }
            let answers = |estimate: &Value| match estimate.get("answer") {
                Some(answer) => json!({ "result": answer["result"] }),
                None => json!({ "error": {
                    "code": estimate["throws"]["code"], "message": estimate["throws"]["message"],
                } }),
            };
            if let Some(first) = estimates.first() {
                payer.estimate = answers(first);
            }
            if name == "send-failed" {
                payer.broadcasts = VecDeque::from([refuses(
                    -32000,
                    "insufficient funds for gas * price + value",
                )]);
            }
            let before = (payer.sent().len(), payer.seen.len());
            let mut body = json!({ "method": recorded["method"], "world": world });
            let page = page_of(key.unwrap_or_default());
            let (params, whole) = logic::params_of(name, recorded);
            if !whole {
                body["params"] = recorded["params"].clone();
                let id = web.requests(&page, &body);
                let error = json!({ "code": -32602, "message": logic::OTHER_NETWORK });
                assert_eq!(web.hears(id), json!({ "error": error }).to_string());
            }
            if let Some(params) = params {
                body["params"] = params;
            }
            let id = web.requests(&page, &body);
            for prompt in of("prompt") {
                prompts += 1;
                let asked = web.asked("approval.request");
                let (shown, theirs) = (&asked["params"], &prompt["args"]);
                assert_eq!(shown["kind"], theirs["kind"], "{what}");
                let view = adapted(&theirs["view"], &shown["view"]);
                assert_eq!(shown["view"].to_string(), view.to_string(), "{what}");
                if shown["kind"] == "vault.unlock" {
                    web.payer.opens();
                }
                if name == "send-fee-asked-again"
                    && prompt["answer"]["choices"]["feeAcknowledged"] == false
                {
                    // The chain is far cheaper by the time the user agrees.
                    (web.payer.gas_price, web.payer.tip) = (2 * GWEI, Some(GWEI));
                    let reference = json!({ "chain_id": 1, "deadline_ms": 30_000 });
                    web.payer.call("chain.fee_reference", reference);
                }
                if of("world").iter().any(|e| e["change"] == "grant-revoked") {
                    web.revokes(SITE);
                }
                if web.payer.gas_price == 0 {
                    web.payer.gas_price = 16 * GWEI;
                }
                if let Some(second) = estimates.get(1) {
                    web.payer.estimate = answers(second);
                }
                let decision = &prompt["answer"];
                let id = &shown["prompt"];
                let answer = if let Some(reason) = decision.get("closed") {
                    json!({ "prompt": id, "closed": reason })
                } else if decision.get("approve").is_none() {
                    json!({ "prompt": id, "busy": true })
                } else {
                    let mut answer = json!({
                        "prompt": id, "handle": handle(&asked), "approve": decision["approve"],
                        "choices": decision["choices"],
                    });
                    if decision["approve"] == true {
                        answer["world"] = world.clone();
                    }
                    answer
                };
                web.payer.reply(&asked, &answer);
            }
            // The last look, where the reference took the site's turn and went
            // on, and its custody then.
            let agent = of("world").iter().any(|e| e["change"] == "custody-entered");
            let signs = of("send.sign");
            if !signs.is_empty() || agent {
                let look = web.asked("approval.recheck");
                web.payer
                    .reply(&look, &json!({ "live": true, "agent": agent }));
            }
            let heard = web.hears(id);
            assert!(web.payer.asks.as_ref().unwrap().is_empty(), "{what}");
            // What the core asked the node is what the reference did, the
            // value a quantity.
            let asked = web.payer.seen[before.1..].iter();
            let asked = asked.filter(|(method, _)| method == "eth_estimateGas");
            let mut asked: Vec<Value> = asked.map(|(_, call)| call.clone()).collect();
            let theirs = estimates.iter().map(|estimate| {
                let mut call = estimate["args"]["params"][0].clone();
                let value: u128 = call["value"].as_str().unwrap().parse().unwrap();
                call["value"] = json!(format!("{value:#x}"));
                call
            });
            let mut theirs: Vec<Value> = theirs.collect();
            // Asked again after a failure: of the second endpoint, and for
            // the second prompt.
            asked.dedup();
            theirs.dedup();
            assert_eq!(asked, theirs, "{what}");
            let raws = web.payer.sent().split_off(before.0);
            let mut after = q9(scenario["grants"]["after"].clone());
            let Some(signed) = signs.first() else {
                assert_eq!(heard, recorded["result"].to_string(), "{what}");
                assert!(raws.is_empty(), "{what}");
                assert_eq!(web.grants(), after, "{what}");
                continue;
            };
            sent += 1;
            let raw = &raws[0];
            assert!(raws.iter().all(|other| other == raw), "{what}");
            let theirs = logic::core_tx(&signed["args"]["tx"]);
            let tx = decoded(raw);
            assert_eq!(sender_of(&tx), WALLET, "{what}");
            assert_eq!(
                [
                    tx.chain_id().to_decimal(),
                    tx.gas_limit().to_decimal(),
                    tx.value().to_decimal(),
                    fc_evm::checksum_address(tx.to().unwrap()).to_lowercase(),
                    fc_evm::to_hex(tx.data()),
                ],
                ["chain_id", "gas_limit", "value", "to", "data"]
                    .map(|name| theirs[name].as_str().unwrap().to_lowercase()),
                "{what}"
            );
            match tx.eip1559_fees() {
                Some((most, tip)) => assert_eq!(
                    [most.to_decimal(), tip.to_decimal()],
                    ["max_fee_per_gas", "max_priority_fee_per_gas"]
                        .map(|name| theirs[name].as_str().unwrap().to_owned())
                ),
                None => assert_eq!(theirs["gas_price"], tx.gas_price().unwrap().to_decimal()),
            }
            if name == "send-failed" {
                // Scripted without the reference's wording of a failure, which
                // vectors/sends.json has.
                assert_eq!(heard, unpaid("Insufficient funds for transaction"));
                // The rule is written as the payment is signed (0012's
                // `token-remember`).
                let rules = &mut after[SITE]["autoApprove"];
                rules["limited"] = json!({ "signing": null, "transactions": [{
                    "to": theirs["to"], "selector": "0x095ea7b3", "chainId": 1,
                    "maxValue": theirs["value"], "grantedAt": NOW,
                }] });
            } else {
                assert_eq!(heard, json!({ "result": hash_of(raw) }).to_string());
            }
            assert_eq!(web.grants(), after, "{what}");
        }
        web.ends();
    }
    assert_eq!((requests, prompts, sent), (32, 20, 10));
}

/// A payment is the site's in every record: the journal's, the history's and
/// the list's. A yes marks no use of the site's connection; only a rule does.
#[test]
fn a_websites_payment_is_kept_with_its_site() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 1, 100) });
    let mut web = Web::new(root.path(), &grants);
    let recipient = SHOP[2..].to_lowercase();
    let transfer = json!({
        "to": TOKEN,
        "data": format!("0xa9059cbb{:0>24}{recipient}{:064x}", "", 1_500_000),
    });
    let hash = web.pays(SITE, &transfer);
    let sent = web.sent();
    assert_eq!(hash, hash_of(&sent[0]));
    let tx = decoded(&sent[0]);
    assert_eq!((tx.nonce(), sender_of(&tx)), (7, SECOND.to_owned()));
    assert_eq!(web.payer.kinds(), ["commit", "handoff", "outcome"]);
    let from = &web.payer.journal()[0]["context"];
    assert_eq!(
        *from,
        json!({ "kind": "dapp-send", "origin": SITE, "key": null, "wallet_index": 1 })
    );
    let row = &web.payer.history()[0];
    let shown = ["kind", "origin", "txHash", "asset", "toAddress", "amount"].map(|name| &row[name]);
    let theirs = ["dapp-send", SITE, &hash, TOKEN, SHOP, "1500000"];
    assert_eq!(json!(shown), json!(theirs), "{row}");
    let held = &web.payer.held_payments()[0];
    assert_eq!(
        json!(["origin", "kind", "attention"].map(|name| &held[name])),
        json!([SITE, "dapp-send", "sent"]),
        "{held}"
    );
    assert_eq!(web.grants(), grants);
    web.ends();
}

/// A site's second payment waits until the first is signed, and one of
/// another site's until the account is free. None of them waits for a
/// broadcast.
#[test]
fn payments_take_turns_by_site_and_by_account() {
    let _alone = alone();
    let (root, ..) = dirs();
    let third = "https://third.example";
    let grants = json!({
        SITE: grant(SITE, 0, 100), OTHER: grant(OTHER, 1, 100), third: grant(third, 0, 100),
    });
    let mut web = Web::new(root.path(), &grants);
    web.payer.holds("eth_getTransactionCount");
    web.payer.holds("eth_sendRawTransaction");
    let ids = [(SITE, 1), (SITE, 2), (OTHER, 3), (third, 4)].map(|(site, value)| {
        let id = web.asks(site, &call(value));
        web.approves();
        id
    });
    web.payer.holding(2);
    web.payer.held_payments();
    let counted = |web: &Web| -> Vec<Value> {
        let seen = web.payer.seen.iter();
        let counts = seen.filter(|(method, _)| method == "eth_getTransactionCount");
        counts.map(|(_, account)| account.clone()).collect()
    };
    let (first, second) = (WALLET.to_lowercase(), SECOND.to_lowercase());
    assert_eq!(counted(&web), [json!(first), json!(second)]);
    web.payer.lets_go();
    web.payer.holds("eth_sendRawTransaction");
    // The first of either account is looked at, and nothing is signed before.
    let looks = [(); 2].map(|()| web.asked("approval.recheck"));
    let asked: Vec<&Value> = looks.iter().map(|ask| &ask["params"]["request"]).collect();
    assert_eq!(asked, [&json!(ids[0]), &json!(ids[2])]);
    assert!(web.payer.journal().is_empty());
    assert_eq!(counted(&web).len(), 2);
    let still = json!({ "live": true, "agent": false });
    web.payer.reply(&looks[0], &still);
    // The account's next is the third site's, which came first there.
    let next = web.asked("approval.recheck");
    assert_eq!(next["params"]["request"], ids[3]);
    web.payer.reply(&next, &still);
    let last = web.asked("approval.recheck");
    assert_eq!(last["params"]["request"], ids[1]);
    web.payer.reply(&last, &still);
    web.payer.reply(&looks[1], &still);
    // Each has gone out while no broadcast has ended.
    while web.sent().len() < 4 {
        web.payer.turn();
    }
    web.payer.lets_go();
    for id in ids {
        web.paid(id);
    }
    let sent: Vec<_> = web.sent().iter().map(|raw| decoded(raw)).collect();
    let of = |tx: &fc_evm::SignedTx| (sender_of(tx) == WALLET, tx.nonce(), tx.value().to_decimal());
    let mut sent: Vec<_> = sent.iter().map(of).collect();
    sent.sort();
    let expected = [
        (false, 7, "3"),
        (true, 7, "1"),
        (true, 8, "4"),
        (true, 9, "2"),
    ];
    assert_eq!(sent, expected.map(|(a, b, c)| (a, b, c.to_owned())));
    web.ends();
}

/// The app's own payment and a page's take the same account's turns.
#[test]
fn a_page_waits_for_the_wallets_own_payment() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 0, 100) });
    let mut web = Web::new(root.path(), &grants);
    web.payer.holds("eth_getTransactionCount");
    let own = web.payer.starts(0, &super::sends::coins(5));
    web.payer.holding(1);
    let id = web.asks(SITE, &call(1));
    web.approves();
    web.asks_nothing();
    web.payer.lets_go();
    assert_eq!(web.payer.answer(own)["result"]["nonce"], 7);
    web.looks();
    web.paid(id);
    assert_eq!(web.nonces(), [7, 8]);
    web.ends();
}

/// The page may have gone, been disconnected or lost its agent while its
/// payment waited: nothing is signed, and the next payment has the turn.
#[test]
fn a_page_is_looked_at_one_last_time() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 0, 100), OTHER: grant(OTHER, 0, 100) });
    let mut web = Web::new(root.path(), &grants);
    let mut agents = page_of(SITE);
    agents["agent"] = json!(true);
    let lost = unpaid("Signing was not confirmed: the Agent no longer holds this tab");
    for (page, look, hears) in [
        (
            page_of(SITE),
            json!({ "live": false, "agent": false }),
            NO_ADDRESS,
        ),
        (
            agents.clone(),
            json!({ "live": true, "agent": false }),
            &lost,
        ),
        (
            agents.clone(),
            json!({ "live": false, "agent": true }),
            NO_ADDRESS,
        ),
    ] {
        let id = web.asks_as(&page, &call(1));
        web.approves();
        let asked = web.asked("approval.recheck");
        assert_eq!(asked["params"], json!({ "request": id, "page": page }));
        web.payer.reply(&asked, &look);
        assert_eq!(web.hears(id), hears, "{look}");
    }
    // Neither yes nor no.
    let id = web.asks(SITE, &call(1));
    web.approves();
    let asked = web.asked("approval.recheck");
    web.payer.reply(&asked, &json!({ "live": 1 }));
    assert_eq!(code(&web.payer.answer(id)), "not_authorized");
    // Disconnected, and connected to another account.
    let id = web.asks(SITE, &call(1));
    web.approves();
    let asked = web.asked("approval.recheck");
    let waits = web.asks(OTHER, &call(2));
    web.approves();
    web.revokes(SITE);
    web.payer
        .reply(&asked, &json!({ "live": true, "agent": false }));
    assert_eq!(web.hears(id), NOT_CONNECTED);
    web.sent_nothing();
    web.looks();
    web.paid(waits);
    assert_eq!(web.nonces(), [7]);
    // The agent has the tab still.
    let mut others = page_of(OTHER);
    others["agent"] = json!(true);
    let id = web.asks_as(&others, &call(3));
    web.approves();
    let asked = web.asked("approval.recheck");
    web.payer
        .reply(&asked, &json!({ "live": true, "agent": true }));
    web.paid(id);
    web.ends();
}

/// A cancel ends a page's payment wherever it waits, and does nothing once it
/// is signed.
#[test]
fn a_page_that_cancels_pays_only_what_is_signed() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 0, 100), OTHER: grant(OTHER, 0, 100) });
    let mut web = Web::new(root.path(), &grants);
    let ends = |web: &mut Web, id: u64| {
        web.cancels(id);
        assert_eq!(code(&web.payer.answer(id)), "cancelled");
    };
    web.payer.holds("eth_getTransactionCount");
    let ids = [(SITE, 1), (SITE, 2), (OTHER, 3), (SITE, 4), (OTHER, 5)].map(|(site, value)| {
        let id = web.asks(site, &call(value));
        web.approves();
        id
    });
    web.payer.holding(1);
    // Behind another of the site's, and behind another of the account's.
    ends(&mut web, ids[1]);
    ends(&mut web, ids[2]);
    // Its nonce being read: the next of the site's gets the turn.
    ends(&mut web, ids[0]);
    web.payer.holding(2);
    web.payer.lets_go();
    // The page being looked at.
    let look = web.asked("approval.recheck");
    let looked = look["params"]["request"].as_u64().unwrap();
    assert!(ids[3..].contains(&looked));
    ends(&mut web, looked);
    web.sent_nothing();
    let look = web.asked("approval.recheck");
    let left = look["params"]["request"].as_u64().unwrap();
    assert_eq!(left + looked, ids[3] + ids[4]);
    web.payer.holds("eth_sendRawTransaction");
    web.payer
        .reply(&look, &json!({ "live": true, "agent": false }));
    web.payer.holding(1);
    web.cancels(left);
    web.payer.lets_go();
    web.paid(left);
    assert_eq!(web.nonces(), [7]);
    web.ends();
}

/// As many of a site's payments wait as the design says, as many of an
/// account's, and as many are under way at all.
#[test]
fn there_is_an_end_to_the_pages_that_wait() {
    let _alone = alone();
    let (root, ..) = dirs();
    let sites: Vec<String> = (0..10).map(|n| format!("https://s{n}.example")).collect();
    let mut grants = json!({});
    for site in &sites {
        grants[site] = ruled(grant(site, 0, 100));
    }
    let mut web = Web::new(root.path(), &grants);
    web.payer.holds("eth_getTransactionCount");
    let asks = |web: &mut Web, site: &str| {
        let id = web.asks(site, &call(1));
        web.approves();
        id
    };
    // The one whose turn it is may be a rule's.
    let mut of_one = vec![web.asks(&sites[0], &call(0))];
    of_one.extend((0..8).map(|_| asks(&mut web, &sites[0])));
    let tenth = asks(&mut web, &sites[0]);
    assert_eq!(
        web.hears(tenth),
        unpaid("Another payment for this site is waiting for approval. Try again once it is done.")
    );
    // Only the first of them is the account's to count.
    let others: Vec<u64> = sites[1..9]
        .iter()
        .map(|site| asks(&mut web, site))
        .collect();
    let tenth = asks(&mut web, &sites[9]);
    assert_eq!(
        web.hears(tenth),
        unpaid("Another transaction from this account is waiting for approval.")
    );
    web.payer.lets_go();
    for _ in 0..17 {
        web.looks();
    }
    for id in of_one.into_iter().chain(others) {
        web.paid(id);
    }
    assert_eq!(web.nonces(), (7..24).collect::<Vec<_>>());
    let intent = web.payer.held_payments()[0]["intent_id"].clone();
    let fees = json!({ "intent_id": intent });
    let id = web.asks(&sites[0], &call(1));
    let prompt = web.prompted();
    web.payer.holds("eth_gasPrice");
    let under_way = [(); 64].map(|()| web.payer.shell.begin("chrome", "send.fees", fees.clone()));
    web.yes(&prompt, &json!({}));
    assert_eq!(
        web.hears(id),
        unpaid("Transaction failed: Too many payments are being sent")
    );
    web.payer.lets_go();
    for id in under_way {
        assert!(web.payer.answer(id)["result"]["fees"].is_object());
    }
    web.ends();
}

/// What a page hears of a payment that wasn't sent is the reference's text; of
/// one that may have been, its hash.
#[test]
fn a_page_hears_how_its_payment_ended() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: ruled(grant(SITE, 0, 100)) });
    let mut web = Web::new(root.path(), &grants);
    for (answer, hears) in [
        (
            refuses(-32000, "nonce too low"),
            "Transaction nonce error. Please try again.",
        ),
        (
            refuses(-32000, "transaction underpriced"),
            "Transaction failed: transaction underpriced",
        ),
    ] {
        web.payer.broadcasts = VecDeque::from([answer.clone()]);
        let rows = web.payer.history().len();
        let id = web.asks(SITE, &call(1));
        web.approves();
        web.looks();
        assert_eq!(web.hears(id), unpaid(hears), "{answer}");
        assert_eq!(web.payer.history().len(), rows);
    }
    web.payer.broadcasts = VecDeque::from([unsent()]);
    let id = web.asks(SITE, &call(1));
    web.approves();
    web.looks();
    let heard = web.hears(id);
    assert!(heard.starts_with(r#"{"error":{"code":-32603,"#), "{heard}");
    assert_eq!(web.payer.held_payments()[2]["attention"], "not-sent");
    // Nobody knows: the page gets the hash, and the history its row.
    web.payer.broadcasts = VecDeque::from([refuses(-32603, "Internal error")]);
    let hash = web.pays(SITE, &call(1));
    let row = &web.payer.history()[0];
    assert_eq!(
        (&row["txHash"], &row["metadata"]["outcome"]),
        (&json!(hash), &json!("uncertain"))
    );
    // Without a nonce nothing is signed, and nobody looks at the page.
    let lines = web.payer.journal().len();
    for (count, hears) in [
        (
            json!("0x"),
            "RPC provider temporarily unavailable. Please try again.",
        ),
        (
            json!("0x20000000000000"),
            "RPC provider temporarily unavailable. Please try again.",
        ),
    ] {
        web.payer.count = count;
        let id = web.asks(SITE, &call(1));
        web.approves();
        assert_eq!(web.hears(id), unpaid(hears));
    }
    web.payer.count = json!("0x7");
    web.payer.holds("eth_getTransactionCount");
    let id = web.asks(SITE, &call(1));
    web.approves();
    for _ in 0..2 {
        web.payer.holding(1);
        let request = web.payer.held.remove(0);
        let down = json!({ "status": 503, "body": b64("down for maintenance") });
        web.payer.reply(&request, &down);
    }
    assert_eq!(web.hears(id), unpaid("Transaction failed: HTTP 503"));
    web.payer.lets_go();
    // Nor by a wallet that has been locked.
    let id = web.asks(SITE, &call(1));
    web.approves();
    let look = web.asked("approval.recheck");
    web.payer.shell.send(&json!({
        "type": "request", "id": 9_000, "method": "vault.lock", "params": {},
        "context": { "caller": "chrome" },
    }));
    web.payer.answer(9_000);
    web.payer.shell.id = 9_000;
    web.payer
        .reply(&look, &json!({ "live": true, "agent": false }));
    let heard = web.hears(id);
    assert_eq!(heard, unpaid("Transaction failed: Vault is locked"));
    assert_eq!(web.payer.journal().len(), lines);
    web.ends();
}

/// The site's rule pays without a question, after the last look, and marks
/// the site's last use once the payment may be out.
#[test]
fn a_rule_pays_for_its_site() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: ruled(grant(SITE, 0, 100)) });
    let mut web = Web::new(root.path(), &grants);
    web.payer.broadcasts = VecDeque::from([refuses(-32000, "nonce too low")]);
    let id = web.asks(SITE, &call(0));
    web.looks();
    assert_eq!(
        web.hears(id),
        unpaid("Transaction nonce error. Please try again.")
    );
    assert_eq!(web.grants(), grants);
    // It is held, so the user is asked until it is settled.
    let id = web.asks(SITE, &call(0));
    let prompt = web.prompted();
    web.no(&prompt);
    assert!(web.hears(id).contains("4001"));
    web.ends();

    // A new wallet's journal: nothing is held.
    let (root, ..) = dirs();
    let mut web = Web::new(root.path(), &grants);
    let id = web.asks(SITE, &call(0));
    web.looks();
    let hash = web.paid(id);
    assert_eq!(web.payer.history()[0]["txHash"], hash);
    let after = web.grants();
    assert!(after[SITE]["lastUsed"].as_u64().unwrap() > NOW, "{after}");
    assert_eq!(after[SITE]["autoApprove"], grants[SITE]["autoApprove"]);
    web.ends();
}

/// D12: a rule answers for one payment of a site's at a time, and not while
/// another is held. Another site's rule doesn't mind.
#[test]
fn a_rule_waits_for_no_other_payment() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({
        SITE: ruled(grant(SITE, 0, 100)), OTHER: ruled(grant(OTHER, 1, 100)),
    });
    let mut web = Web::new(root.path(), &grants);
    // The first has the turn from the moment its rule is chosen.
    web.payer.holds("eth_estimateGas");
    let first = web.asks(SITE, &call(0));
    web.payer.holding(1);
    let second = web.asks(SITE, &call(0));
    let other = web.asks(OTHER, &call(0));
    web.payer.holding(3);
    web.payer.lets_go();
    let looks = [(); 2].map(|()| web.asked("approval.recheck"));
    let prompt = web.prompted();
    assert_eq!(prompt["params"]["request"], second, "{prompt}");
    let mut looked: Vec<u64> = looks
        .iter()
        .map(|look| look["params"]["request"].as_u64().unwrap())
        .collect();
    looked.sort_unstable();
    assert_eq!(looked, [first, other]);
    // The user's yes waits for the rule's payment.
    web.yes(&prompt, &json!({}));
    web.asks_nothing();
    for look in looks {
        web.payer
            .reply(&look, &json!({ "live": true, "agent": false }));
    }
    web.looks();
    for id in [first, second, other] {
        web.paid(id);
    }
    // Both sites have a payment that is held now, and no other has.
    for site in [SITE, OTHER] {
        let id = web.asks(site, &call(0));
        web.approves();
        web.looks();
        web.paid(id);
    }
    web.ends();
}

/// A payment whose receipt is there waits for nothing the site could undo, so
/// the site's rule goes on.
#[cfg(feature = "testhooks")]
#[test]
fn a_mined_payment_holds_no_rule_up() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: ruled(grant(SITE, 0, 100)) });
    let mut web = Web::new(root.path(), &grants);
    let txs = |txs: Value| Some(chain::Chain::new(&json!({ "head": 122, "txs": txs })));
    web.payer.chain = txs(json!([]));
    let first = web.asks(SITE, &call(0));
    web.looks();
    let hash = web.paid(first);
    let second = web.asks(SITE, &call(0));
    let prompt = web.prompted();
    web.no(&prompt);
    assert!(web.hears(second).contains("4001"));
    web.payer.chain = txs(json!([{ "hash": hash, "nonce": 7, "block": 121 }]));
    let until = Instant::now() + READ_TIMEOUT;
    while web.payer.history()[0]["status"] != "confirmed" {
        assert!(Instant::now() < until, "the receipt never came");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(web.payer.held_payments().len(), 1);
    let third = web.asks(SITE, &call(0));
    web.looks();
    web.paid(third);
    web.ends();
}

/// A rule that is gone at the last look pays nothing, and one that doesn't
/// cover today's fee asks the user, with the turn given back meanwhile.
#[test]
fn a_rule_is_read_again_at_the_last_look() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: ruled(grant(SITE, 0, 100)), OTHER: ruled(grant(OTHER, 0, 100)) });
    let mut web = Web::new(root.path(), &grants);
    web.payer.gas_price = 16 * GWEI;
    let id = web.asks(OTHER, &call(0));
    let look = web.asked("approval.recheck");
    web.revokes(OTHER);
    web.payer
        .reply(&look, &json!({ "live": true, "agent": false }));
    assert_eq!(
        web.hears(id),
        unpaid(
            "Signing was not confirmed: this request is not covered by the site's auto-approve rules"
        )
    );
    let id = web.asks(SITE, &call(0));
    let look = web.asked("approval.recheck");
    web.payer
        .reply(&look, &json!({ "live": false, "agent": false }));
    assert_eq!(web.hears(id), NO_ADDRESS);
    web.sent_nothing();
    let ruled = web.asks(SITE, &call(0));
    let look = web.asked("approval.recheck");
    let confirmed = web.asks(SITE, &call(1));
    web.approves();
    web.asks_nothing();
    // The chain has become far cheaper.
    (web.payer.gas_price, web.payer.tip) = (2 * GWEI, Some(GWEI));
    let reference = json!({ "chain_id": 100, "deadline_ms": 30_000 });
    let read = web.payer.call("chain.fee_reference", reference);
    assert!(read["result"].is_object(), "{read}");
    web.payer
        .reply(&look, &json!({ "live": true, "agent": false }));
    let prompt = web.prompted();
    assert_eq!(prompt["params"]["request"], ruled);
    assert_eq!(
        prompt["params"]["view"]["feeCheck"]["above"], true,
        "{prompt}"
    );
    // The other payment of the site's goes out while the user thinks.
    web.looks();
    web.paid(confirmed);
    web.yes(
        &prompt,
        &json!({ "alwaysAllow": false, "feeAcknowledged": true }),
    );
    web.looks();
    web.paid(ruled);
    assert_eq!(web.nonces(), [7, 8]);
    // It was the user's yes, not the rule's.
    assert_eq!(web.grants()[SITE]["lastUsed"], NOW);
    web.ends();
}

/// The two minutes since the yes, by the clock that goes on while the phone
/// sleeps: for the site's turn, for the account's, and for the signature.
#[cfg(feature = "testhooks")]
#[test]
fn a_page_waits_two_minutes_from_the_yes() {
    const CLOCK: &str = "FREEDOM_CORED_TEST_APPROVAL_CLOCK";
    let _alone = alone();
    let (root, ..) = dirs();
    let clock = root.path().join("clock");
    set_clock(&clock, 1_000_000);
    let env = [(CLOCK, clock.as_os_str())];
    if !in_child("page_sends::a_page_waits_two_minutes_from_the_yes", &env) {
        return;
    }
    let clock = std::env::var(CLOCK).unwrap();
    let grants = json!({
        SITE: grant(SITE, 0, 100), OTHER: grant(OTHER, 0, 100),
        "https://rule.example": ruled(grant("https://rule.example", 1, 100)),
    });
    let mut web = Web::new(root.path(), &grants);
    let ids = [(SITE, 1), (SITE, 2), (OTHER, 3)].map(|(site, value)| {
        let id = web.asks(site, &call(value));
        web.approves();
        id
    });
    let rule = web.asks("https://rule.example", &call(0));
    let looks = [(); 2].map(|()| web.asked("approval.recheck"));
    set_clock(&clock, 1_119_999);
    web.payer.held_payments();
    web.payer.held_payments();
    assert!(web.payer.done.is_empty(), "{:?}", web.payer.done);
    set_clock(&clock, 1_120_000);
    assert_eq!(
        web.hears(ids[1]),
        unpaid("Another payment for this site is waiting for approval. Try again once it is done.")
    );
    assert_eq!(
        web.hears(ids[2]),
        unpaid("Another transaction from this account is waiting for approval.")
    );
    for look in looks {
        web.payer
            .reply(&look, &json!({ "live": true, "agent": false }));
    }
    assert_eq!(
        web.hears(ids[0]),
        unpaid("Signing was not confirmed: confirmation expired")
    );
    // What the chain asks for was read too long ago for a rule to answer.
    let prompt = web.prompted();
    assert_eq!(prompt["params"]["request"], rule);
    web.no(&prompt);
    assert!(web.hears(rule).contains("4001"));
    // The phone slept, and nothing but the clock says so: the wallet is locked,
    // so its own timer is off.
    let ids = [1, 2].map(|value| {
        let id = web.asks(SITE, &call(value));
        web.approves();
        id
    });
    let look = web.asked("approval.recheck");
    web.payer.shell.chrome("vault.lock", json!({}));
    web.payer.held_payments();
    set_clock(&clock, 1_240_000);
    assert_eq!(
        web.hears(ids[1]),
        unpaid("Another payment for this site is waiting for approval. Try again once it is done.")
    );
    web.payer
        .reply(&look, &json!({ "live": true, "agent": false }));
    assert_eq!(
        web.hears(ids[0]),
        unpaid("Signing was not confirmed: confirmation expired")
    );
    web.sent_nothing();
    // The yes is good until the very end of its time.
    web.payer.shell.opens();
    let id = web.asks(SITE, &call(1));
    web.approves();
    let look = web.asked("approval.recheck");
    set_clock(&clock, 1_359_999);
    web.payer
        .reply(&look, &json!({ "live": true, "agent": false }));
    web.paid(id);
    web.ends();
}

/// Also while the fee is read again after the yes, before any turn.
#[cfg(feature = "testhooks")]
#[test]
fn a_yes_ages_while_the_fee_is_read_again() {
    const CLOCK: &str = "FREEDOM_CORED_TEST_APPROVAL_CLOCK";
    let _alone = alone();
    let (root, ..) = dirs();
    let clock = root.path().join("clock");
    set_clock(&clock, 1_000_000);
    let env = [(CLOCK, clock.as_os_str())];
    if !in_child("page_sends::a_yes_ages_while_the_fee_is_read_again", &env) {
        return;
    }
    let clock = std::env::var(CLOCK).unwrap();
    let grants = json!({ SITE: grant(SITE, 0, 100) });
    let mut web = Web::new(root.path(), &grants);
    let mut at = 1_000_000;
    for (slept, pays) in [(600_000, false), (120_000, false), (119_999, true)] {
        let id = web.asks(SITE, &call(1));
        let prompt = web.prompted();
        // The user reads for so long that the fee has to be read again.
        at += 150_000;
        set_clock(&clock, at);
        web.payer.held_payments();
        for read in [
            "eth_gasPrice",
            "eth_maxPriorityFeePerGas",
            "eth_getBlockByNumber",
        ] {
            web.payer.holds(read);
        }
        web.yes(&prompt, &json!({}));
        web.payer.holding(1);
        at += slept;
        set_clock(&clock, at);
        web.payer.lets_go();
        if pays {
            web.looks();
            web.paid(id);
        } else {
            let expired = unpaid("Signing was not confirmed: confirmation expired");
            assert_eq!(web.hears(id), expired, "{slept}");
            web.sent_nothing();
        }
    }
    web.ends();
}

/// The page's own time is for what comes before the turns.
#[cfg(feature = "testhooks")]
#[test]
fn a_page_that_waits_loses_no_time() {
    let _alone = alone();
    let env = [(
        "FREEDOM_CORED_TEST_EIP1193_OVERALL_MS",
        std::ffi::OsStr::new("1500"),
    )];
    if !in_child("page_sends::a_page_that_waits_loses_no_time", &env) {
        return;
    }
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 0, 100) });
    let mut web = Web::new(root.path(), &grants);
    web.payer.holds("eth_sendRawTransaction");
    let ids = [1, 2].map(|value| {
        let id = web.asks(SITE, &call(value));
        web.approves();
        id
    });
    web.looks();
    web.payer.holding(1);
    std::thread::sleep(Duration::from_secs(2));
    web.payer.lets_go();
    web.paid(ids[0]);
    web.looks();
    web.paid(ids[1]);
    web.ends();
}

/// An app that doesn't answer the last look in time.
#[cfg(feature = "testhooks")]
#[test]
fn the_last_look_has_an_end() {
    let _alone = alone();
    let env = [(
        "FREEDOM_CORED_TEST_SEND_LOOK_MS",
        std::ffi::OsStr::new("2500"),
    )];
    if !in_child("page_sends::the_last_look_has_an_end", &env) {
        return;
    }
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 0, 100) });
    let mut web = Web::new(root.path(), &grants);
    web.payer.holds("eth_getTransactionCount");
    let ids = [1, 2].map(|value| {
        let id = web.asks(SITE, &call(value));
        web.approves();
        id
    });
    // The read of the account's count has the same time.
    web.payer.holding(1);
    std::thread::sleep(Duration::from_millis(1_500));
    web.payer.lets_go();
    let late = web.asked("approval.recheck");
    let since = Instant::now();
    assert_eq!(web.hears(ids[0]), DEADLINE);
    let left = since.elapsed();
    assert!(left < Duration::from_millis(2_000), "{left:?}");
    web.payer
        .reply(&late, &json!({ "live": true, "agent": false }));
    web.looks();
    web.paid(ids[1]);
    let sent = web.sent();
    let [raw] = sent.as_slice() else {
        panic!("{sent:?}")
    };
    assert_eq!(decoded(raw).value().to_decimal(), "2");
    web.ends();
}

/// Nothing goes out that isn't written down, and the page hears the journal's
/// own words. "Always allow" that can't be saved doesn't keep a payment back.
#[cfg(feature = "testhooks")]
#[test]
fn a_pages_payment_that_cant_be_written_down_isnt_sent() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    const LIMITS: &str = "FREEDOM_CORED_TEST_INTENT_LIMITS";
    let _alone = alone();
    let (root, ..) = dirs();
    let (fails, limits) = (root.path().join("fails"), root.path().join("limits"));
    let env = [(FAIL, fails.as_os_str()), (LIMITS, limits.as_os_str())];
    if !in_child(
        "page_sends::a_pages_payment_that_cant_be_written_down_isnt_sent",
        &env,
    ) {
        return;
    }
    let (fails, limits) = (std::env::var(FAIL).unwrap(), std::env::var(LIMITS).unwrap());
    std::fs::write(&limits, r#"{ "heldPerAccount": 1 }"#).unwrap();
    let grants = json!({ SITE: grant(SITE, 0, 100) });
    let mut web = Web::new(root.path(), &grants);
    std::fs::write(&fails, "intents:write").unwrap();
    let id = web.asks(SITE, &call(1));
    web.approves();
    web.looks();
    assert_eq!(
        web.hears(id),
        unpaid("Could not save the wallet's payment record.")
    );
    web.sent_nothing();
    std::fs::write(&fails, "dapp:write").unwrap();
    let id = web.asks(SITE, &call(1));
    let prompt = web.prompted();
    web.yes(
        &prompt,
        &json!({ "alwaysAllow": true, "feeAcknowledged": false }),
    );
    web.looks();
    web.paid(id);
    assert_eq!(web.grants(), grants);
    std::fs::write(&fails, "").unwrap();
    // There is room for one.
    let id = web.asks(SITE, &call(1));
    web.approves();
    web.looks();
    let full = "This account already has 1 payments waiting to confirm. \
                Wait for some of them before sending another.";
    assert_eq!(web.hears(id), unpaid(full));
    assert_eq!(web.nonces(), [7]);
    web.ends();
}

/// A wallet that is deleted while the user is asked pays nothing: the site's
/// connection went with it.
#[test]
fn a_wallet_that_is_gone_pays_for_no_page() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 0, 100) });
    let mut web = Web::new(root.path(), &grants);
    let id = web.asks(SITE, &call(1));
    let prompt = web.prompted();
    let of = web.payer.shell.status()["fingerprint"].clone();
    let gone = web
        .payer
        .shell
        .chrome("quick_unlock.delete", json!({ "fingerprint": of }));
    assert_eq!(gone["result"], json!({}), "{gone}");
    web.yes(&prompt, &json!({}));
    let heard = web.hears(id);
    assert!(heard.contains(r#""code":4100"#), "{heard}");
    web.asks_nothing();
    assert!(web.payer.sent().is_empty());
    web.ends();
}

/// The payments of an app whose records aren't the core's yet are its own,
/// and no page's is asked for.
#[test]
fn an_app_that_keeps_its_own_records_pays_for_no_page() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 0, 100) });
    let web = Web::new(root.path(), &grants);
    web.ends();
    for moved in [vec![], vec!["intents"], vec!["payments"]] {
        let mut shell = Shell::over(root.path(), super::sends::keys().stores());
        (shell.moved, shell.grants) = (moved, vec!["dapp"]);
        shell.hello();
        shell.opens();
        shell.id += 1;
        shell.send(&json!({
            "type": "request", "id": shell.id, "method": "eip1193.request",
            "params": { "method": "eth_sendTransaction", "params": [call(1)], "world": world() },
            "context": { "caller": "page", "page": page_of(SITE) },
        }));
        let refused = shell.answer(shell.id).unwrap();
        assert_eq!(code(&refused), "not_moved", "{refused}");
        assert_eq!(shell.close(), End::Closed);
    }
}

#[cfg(feature = "testhooks")]
mod names {
    use super::super::sends::NAMES;
    use super::*;

    const NAME: &str = "docs.example.org";
    const KEY: &str = "k51qzi5uqu5dlvj2baxnqndepeb86cbk3ng7n3i46uzyxzyqj2xjonzllnv0v8";
    /// `KEY`'s contenthash, as a name has it, and another key's.
    const SERVES: &str =
        "e5010172002408011220e4680b2f8c8d21090e6aa327f1bb342ab8e7d9238f1e35831a54d6a8f5c91124";
    const MOVED: &str =
        "e5010172002408011220000000000000000000000000000000000000000000000000000000000000beef";

    /// `resolve`'s answer `(bytes, address)` with `contenthash`.
    fn resolved(contenthash: &str) -> Value {
        let word = |n: usize| format!("{n:064x}");
        let bytes = contenthash.len() / 2;
        let inner = format!("{}{}{contenthash:0<128}", word(32), word(bytes));
        json!({ "result": format!(
            "0x{}{:0>64}{}{inner}",
            word(0x40),
            "2".repeat(40),
            word(inner.len() / 2),
        ) })
    }

    impl Web {
        /// The next `method`, with every name lookup before it answered as
        /// `serves`. How many there were.
        fn asked_by_name(&mut self, method: &str, serves: &str) -> (Value, usize) {
            let mut lookups = 0;
            loop {
                let asks = self.payer.asks.as_mut().unwrap();
                match asks.pop_front() {
                    Some(ask) if ask["method"] == method => return (ask, lookups),
                    Some(ask) => {
                        assert_eq!(ask["method"], "shell.rpc", "{ask}");
                        lookups += 1;
                        self.payer.node(&ask, &resolved(serves));
                    }
                    None => self.payer.turn(),
                }
            }
        }
    }

    /// One that looks names up.
    fn named(root: &Path, grants: &Value) -> Web {
        let mut web = Web::new(root, grants);
        let configured = web.payer.shell.call(
            "shell",
            "naming.configure",
            json!({
                "reset": "none", "rpc": [{ "endpoint": NAMES }],
                "direct": { "endpoint": NAMES, "user_configured": true }, "prover": null,
                "policy": { "order": ["direct"], "prefer_verified": false },
                "quorum": { "k": 3, "m": 2, "timeout_ms": 5000, "anchor": "latest", "anchor_ttl_ms": 30_000 },
                "myotis_enabled": false, "tezos": ["t1", "t2", "t3"],
            }),
        );
        assert!(configured["result"].is_object(), "{configured}");
        web
    }

    /// A page under a name served over IPNS: the name is looked up again once the
    /// payment's turn has come, and the page looked at once more after that.
    #[test]
    pub(super) fn a_name_must_still_serve_the_page() {
        let _alone = alone();
        let env = [(
            "FREEDOM_CORED_TEST_EIP1193_NAMES_UNCACHED",
            std::ffi::OsStr::new("1"),
        )];
        if !in_child("page_sends::names::a_name_must_still_serve_the_page", &env) {
            return;
        }
        let (root, ..) = dirs();
        let grants = json!({ NAME: ruled(grant(NAME, 0, 100)), SITE: grant(SITE, 0, 100) });
        let mut web = named(root.path(), &grants);
        let there = json!({ "live": true, "agent": false });
        let gone = json!({ "live": false, "agent": false });
        let mut navigation = 0;
        let mut asks = |web: &mut Web, value: u64| {
            navigation += 1;
            let mut page = page_of(NAME);
            page["transport_key"] = json!(format!("ipns://{KEY}"));
            page["navigation"] = json!(navigation);
            let id = web.asks_as(&page, &call(value));
            if value > 0 {
                let (prompt, _) = web.asked_by_name("approval.request", SERVES);
                web.yes(&prompt, &json!({}));
            }
            let (look, _) = web.asked_by_name("approval.recheck", SERVES);
            (id, look)
        };
        // By the user's yes, and by the site's rule.
        for value in [1, 0] {
            // Moved by the time its turn has come.
            let (id, look) = asks(&mut web, value);
            web.payer.reply(&look, &there);
            let (lookup, _) = web.asked_by_name("shell.rpc", SERVES);
            web.payer.node(&lookup, &resolved(MOVED));
            assert_eq!(web.hears(id), NO_ADDRESS, "{value}");
            // Gone while the name was looked up.
            let (id, look) = asks(&mut web, value);
            web.payer.reply(&look, &there);
            let (look, lookups) = web.asked_by_name("approval.recheck", SERVES);
            assert_eq!(lookups, 1);
            web.payer.reply(&look, &gone);
            assert_eq!(web.hears(id), NO_ADDRESS, "{value}");
            // Gone before: nothing is looked up.
            let (id, look) = asks(&mut web, value);
            web.payer.reply(&look, &gone);
            assert_eq!(web.hears(id), NO_ADDRESS, "{value}");
        }
        web.sent_nothing();
        // The turns went on each time.
        web.pays(SITE, &call(1));
        for value in [0, 1] {
            let (id, look) = asks(&mut web, value);
            web.payer.reply(&look, &there);
            let (look, lookups) = web.asked_by_name("approval.recheck", SERVES);
            assert_eq!(lookups, 1);
            web.payer.reply(&look, &there);
            web.paid(id);
        }
        assert_eq!(web.nonces(), [7, 8, 9]);
        web.ends();

        // A rule that asks the user after all, as the chain has become far
        // cheaper: there is time to look the name up again after the yes.
        let (root, ..) = dirs();
        let mut web = named(root.path(), &grants);
        web.payer.gas_price = 16 * GWEI;
        let (id, look) = asks(&mut web, 0);
        (web.payer.gas_price, web.payer.tip) = (2 * GWEI, Some(GWEI));
        let reference = json!({ "chain_id": 100, "deadline_ms": 30_000 });
        web.payer.call("chain.fee_reference", reference);
        web.payer.reply(&look, &there);
        let (prompt, _) = web.asked_by_name("approval.request", SERVES);
        web.yes(
            &prompt,
            &json!({ "alwaysAllow": false, "feeAcknowledged": true }),
        );
        for _ in 0..2 {
            let (look, lookups) = web.asked_by_name("approval.recheck", SERVES);
            assert_eq!(lookups, 1);
            web.payer.reply(&look, &there);
        }
        web.paid(id);
        web.ends();
    }
}

/// Design 0022's tests of a page's payment again on desktop (design 0025,
/// DSK-2): `freedom-cored serve` under a desktop hello that takes `sends`,
/// with the test as main, which hears the history row's id beside the hash
/// and relays the hash alone ([`relayed`]). Left out, an app's alone:
/// [`a_wallet_that_is_gone_pays_for_no_page`], whose wallet goes by
/// `quick_unlock.delete`, and
/// [`an_app_that_keeps_its_own_records_pays_for_no_page`], since a desktop
/// core without both records doesn't take the switch, and a page's payment
/// stays main's ([`without_the_switch_a_page_pays_through_main`]).
#[cfg(feature = "testhooks")]
mod again_on_desktop {
    use super::super::on_desktop;

    #[test]
    fn the_references_sends_go_the_same_way() {
        on_desktop(super::the_references_sends_go_the_same_way);
    }

    #[test]
    fn a_websites_payment_is_kept_with_its_site() {
        on_desktop(super::a_websites_payment_is_kept_with_its_site);
    }

    #[test]
    fn payments_take_turns_by_site_and_by_account() {
        on_desktop(super::payments_take_turns_by_site_and_by_account);
    }

    #[test]
    fn a_page_waits_for_the_wallets_own_payment() {
        on_desktop(super::a_page_waits_for_the_wallets_own_payment);
    }

    #[test]
    fn a_page_is_looked_at_one_last_time() {
        on_desktop(super::a_page_is_looked_at_one_last_time);
    }

    #[test]
    fn a_page_that_cancels_pays_only_what_is_signed() {
        on_desktop(super::a_page_that_cancels_pays_only_what_is_signed);
    }

    #[test]
    fn there_is_an_end_to_the_pages_that_wait() {
        on_desktop(super::there_is_an_end_to_the_pages_that_wait);
    }

    #[test]
    fn a_page_hears_how_its_payment_ended() {
        on_desktop(super::a_page_hears_how_its_payment_ended);
    }

    #[test]
    fn a_rule_pays_for_its_site() {
        on_desktop(super::a_rule_pays_for_its_site);
    }

    #[test]
    fn a_rule_waits_for_no_other_payment() {
        on_desktop(super::a_rule_waits_for_no_other_payment);
    }

    #[test]
    fn a_mined_payment_holds_no_rule_up() {
        on_desktop(super::a_mined_payment_holds_no_rule_up);
    }

    #[test]
    fn a_rule_is_read_again_at_the_last_look() {
        on_desktop(super::a_rule_is_read_again_at_the_last_look);
    }

    #[test]
    fn a_page_waits_two_minutes_from_the_yes() {
        on_desktop(super::a_page_waits_two_minutes_from_the_yes);
    }

    #[test]
    fn a_yes_ages_while_the_fee_is_read_again() {
        on_desktop(super::a_yes_ages_while_the_fee_is_read_again);
    }

    #[test]
    fn a_page_that_waits_loses_no_time() {
        on_desktop(super::a_page_that_waits_loses_no_time);
    }

    #[test]
    fn the_last_look_has_an_end() {
        on_desktop(super::the_last_look_has_an_end);
    }

    #[test]
    fn a_pages_payment_that_cant_be_written_down_isnt_sent() {
        on_desktop(super::a_pages_payment_that_cant_be_written_down_isnt_sent);
    }

    #[test]
    pub(super) fn a_name_must_still_serve_the_page() {
        on_desktop(super::names::a_name_must_still_serve_the_page);
    }
}

/// Design 0025's page's payment on desktop (DSK-2), beyond design 0022's
/// tests run again there ([`again_on_desktop`]): what main hears, a lost
/// answer, D12's pause, the accounts whose send is still main's, and a main
/// that doesn't declare `sends`.
#[cfg(feature = "testhooks")]
mod desktop_alone {
    use super::super::on_desktop;
    use super::super::sends::{journal, params_of};
    use super::*;

    /// A phone of ABANDON_MNEMONIC's.
    const PHONE: &str = "0xb6716976A3ebe8D39aCEB04372f22Ff8e6802D7A";

    /// The row main hears beside each page's hash is that payment's own, for
    /// the user's yes, the Agent's sheet's in a tab the Agent holds (for the
    /// Agent's receipt), and the site's rule. Main relays the hash alone. No
    /// rule answers in a tab the Agent holds: its sheet is asked.
    #[test]
    fn main_hears_each_payments_row() {
        on_desktop(|| {
            let _alone = alone();
            let (root, ..) = dirs();
            let grants = json!({
                SITE: grant(SITE, 0, 100), OTHER: ruled(grant(OTHER, 1, 100)),
            });
            let mut web = Web::new(root.path(), &grants);
            let mut paid = Vec::new();
            // The user's yes.
            let id = web.asks(SITE, &call(1));
            web.approves();
            web.looks();
            paid.push(web.paid_with_row(id));
            // The Agent's sheet's, in a tab it holds, and still holds.
            let mut agents = page_of(SITE);
            agents["agent"] = json!(true);
            let id = web.asks_as(&agents, &call(2));
            web.approves();
            let look = web.asked("approval.recheck");
            assert_eq!(look["params"]["page"], agents, "{look}");
            web.payer
                .reply(&look, &json!({ "live": true, "agent": true }));
            paid.push(web.paid_with_row(id));
            // The site's rule.
            let id = web.asks(OTHER, &call(0));
            web.looks();
            paid.push(web.paid_with_row(id));
            // Not in a tab the Agent holds.
            let mut held = page_of(OTHER);
            held["agent"] = json!(true);
            let id = web.asks_as(&held, &call(0));
            web.approves();
            let look = web.asked("approval.recheck");
            web.payer
                .reply(&look, &json!({ "live": true, "agent": true }));
            paid.push(web.paid_with_row(id));
            let rows = web.payer.history();
            assert_eq!(rows.len(), 4, "{rows:?}");
            let mut ids = Vec::new();
            for (hash, row) in paid {
                let id = row.flatten().unwrap_or_else(|| panic!("{hash}"));
                let row = rows.iter().find(|row| row["id"] == id).unwrap();
                assert_eq!(row["txHash"], hash, "{row}");
                ids.push(id);
            }
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(ids.len(), 4);
            assert_eq!(web.sent().len(), 4);
            web.ends();
        });
    }

    /// A page's payment whose row in the history can't be written goes out
    /// all the same: main hears `null` for its row, and the page its hash.
    #[test]
    fn a_page_is_paid_though_its_row_isnt_written() {
        on_desktop(|| {
            let _alone = alone();
            let (root, ..) = dirs();
            let grants = json!({ SITE: grant(SITE, 0, 100) });
            let mut web = Web::new(root.path(), &grants);
            assert!(web.payer.history().is_empty());
            let history = root.path().join("userData/payment-history.sqlite");
            let history = rusqlite::Connection::open(history).unwrap();
            history.execute("DROP TABLE payments", []).unwrap();
            let id = web.asks(SITE, &call(1));
            web.approves();
            web.looks();
            let (hash, row) = web.paid_with_row(id);
            assert_eq!(row, Some(None));
            let sent = web.sent();
            assert_eq!(sent.len(), 1);
            assert_eq!(hash, hash_of(&sent[0]));
            let held = web.payer.held_payments();
            assert_eq!(
                (&held[0]["hash"], &held[0]["origin"]),
                (&json!(hash), &json!(SITE)),
                "{held:?}"
            );
            web.ends();
        });
    }

    /// Main loses a page's answer when the core is killed. Before main's last
    /// look is answered, though it relayed the user's yes, nothing is signed
    /// or written, and the next payment has the same nonce. Once the look is
    /// answered and a rule's payment handed over, the next start lists it as
    /// possibly sent, the site's rule answers nothing while it is held, and
    /// nothing goes out but as main asks, with the bytes signed then.
    #[test]
    fn a_rules_payment_whose_answer_is_lost() {
        on_desktop(|| {
            let _alone = alone();
            let (root, ..) = dirs();
            let grants = json!({ SITE: ruled(grant(SITE, 0, 100)) });
            // The user's yes, then the site's rule, each killed at its look.
            let mut web = Web::new(root.path(), &grants);
            for value in [1, 0] {
                let id = web.asks(SITE, &call(value));
                if value > 0 {
                    web.approves();
                }
                let look = web.asked("approval.recheck");
                assert_eq!(look["params"]["request"], id, "{look}");
                let Web { payer } = web;
                payer.shell.killed();
                assert!(journal(root.path()).is_empty(), "{value}");
                web = Web::again(root.path(), &grants, 2);
                web.payer.opens();
                assert!(web.payer.held_payments().is_empty());
            }
            // Killed while its broadcast is out.
            web.payer.holds("eth_sendRawTransaction");
            web.asks(SITE, &call(0));
            web.looks();
            web.payer.holding(1);
            let raw = params_of(&web.payer.held[0])[0]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(decoded(&raw).nonce(), 7);
            let Web { payer } = web;
            payer.shell.killed();
            let kinds: Vec<Value> = journal(root.path())
                .iter()
                .map(|line| line["type"].clone())
                .collect();
            assert_eq!(kinds, ["commit", "handoff"]);
            let mut web = Web::again(root.path(), &grants, 2);
            web.payer.opens();
            let held = web.payer.held_payments();
            assert_eq!(held.len(), 1, "{held:?}");
            let shown = ["attention", "origin", "kind", "hash", "may"].map(|name| &held[0][name]);
            assert_eq!(
                json!(shown),
                json!([
                    "pending",
                    SITE,
                    "dapp-send",
                    hash_of(&raw),
                    ["again", "replace"]
                ])
            );
            // Held, and no receipt shows it mined: the user is asked.
            let id = web.asks(SITE, &call(0));
            let prompt = web.prompted();
            web.no(&prompt);
            assert!(web.hears(id).contains("4001"));
            assert!(web.payer.sent().is_empty());
            let intent = json!({ "intent_id": held[0]["intent_id"] });
            let again = web.payer.call("send.again", intent);
            assert_eq!(again["result"]["outcome"], "sent", "{again}");
            assert_eq!(web.payer.sent(), [raw]);
            web.ends();
        });
    }

    /// D12's pause is the core's (design 0025, "The switch"): main's
    /// `world.paused` isn't read. A site's rule answers though main says
    /// paused, and while that payment is held the user is asked though main
    /// says not.
    #[test]
    fn main_says_nothing_of_the_pause() {
        on_desktop(|| {
            let _alone = alone();
            let (root, ..) = dirs();
            let grants = json!({ SITE: ruled(grant(SITE, 0, 100)) });
            let mut web = Web::new(root.path(), &grants);
            let id = asks_paused(&mut web, SITE, &call(0), true);
            web.looks();
            web.paid(id);
            let id = asks_paused(&mut web, SITE, &call(0), false);
            let prompt = web.prompted();
            web.no(&prompt);
            assert!(web.hears(id).contains("4001"));
            assert_eq!(web.sent().len(), 1);
            web.ends();
        });
    }

    /// A phone's send is the phone's: it still answers `{ device }` under
    /// the switch, and the core signs and writes nothing of it. A Ledger's
    /// is the core's from DSK-4 (`ledger_sends::a_pages_ledger_send_*`).
    #[test]
    fn a_phones_send_is_still_answered_device() {
        on_desktop(|| {
            let _alone = alone();
            let (root, ..) = dirs();
            let mut web = Web::new(root.path(), &json!({}));
            let mut index = |method: &str, params: Value| {
                let added = web.payer.shell.call("shell", method, params);
                let index = added["result"]["wallet"]["index"].as_u64();
                index.unwrap_or_else(|| panic!("{added}"))
            };
            let phone = index("accounts.add_remote", json!({ "address": PHONE }));
            assert_eq!(web.payer.shell.close(), End::Closed);
            let account = u32::try_from(phone).unwrap();
            let grants = json!({ SITE: grant(SITE, account, 100) });
            let mut web = Web::again(root.path(), &grants, 2);
            web.payer.opens();
            let id = web.asks(SITE, &call(1));
            web.approves();
            let answer = web.payer.answer(id);
            let device = &answer["result"]["device"];
            assert_eq!(
                (&device["type"], &device["kind"], &device["account"]),
                (&json!("remote"), &json!("dapp-send"), &json!(account)),
                "{answer}"
            );
            web.sent_nothing();
            web.ends();
        });
    }

    /// A journal the OS won't read stops only the payments the core sends
    /// itself, a vault account's and a Ledger's (DSK-4), before their rule
    /// or their prompt, as in an app: `storage` (`INTENT_STORE_UNAVAILABLE`),
    /// with nothing asked or signed. A phone's and a Safe's send never wait
    /// on it, and reach their `{ device }`. Once the journal reads, the
    /// vault's pays, and the Ledger's is asked of the user: no rule answers a
    /// device's send, its site's rule matching or not.
    #[test]
    fn an_unreadable_journal_stops_only_the_cores_own_sends() {
        const SAFE: &str = "0x1111111111111111111111111111111111111111";
        on_desktop(|| {
            let _alone = alone();
            let (root, ..) = dirs();
            let mut web = Web::new(root.path(), &json!({}));
            let mut index = |method: &str, params: Value| {
                let added = web.payer.shell.call("shell", method, params);
                let index = added["result"]["wallet"]["index"].as_u64();
                u32::try_from(index.unwrap_or_else(|| panic!("{added}"))).unwrap()
            };
            let phone = index("accounts.add_remote", json!({ "address": PHONE }));
            let safe = index(
                "accounts.add_safe",
                json!({ "address": SAFE, "owners": [0, 1], "threshold": 1, "salt_nonce": "0" }),
            );
            let path = "44'/60'/0'/3";
            let address = super::super::device::account_at(path).address;
            let address = fc_evm::checksum_address(&address);
            let ledger = index(
                "accounts.add_ledger",
                json!({ "address": address, "path": path }),
            );
            assert_eq!(web.payer.shell.close(), End::Closed);
            let (vault, ruled_vault) = ("https://vault.example", "https://rule.example");
            let ruled_ledger = "https://ledger.example";
            let grants = json!({
                SITE: grant(SITE, phone, 100), OTHER: grant(OTHER, safe, 100),
                vault: grant(vault, 0, 100), ruled_vault: ruled(grant(ruled_vault, 0, 100)),
                ruled_ledger: ruled(grant(ruled_ledger, ledger, 100)),
            });
            let file = root.path().join("userData/wallet-intents.jsonl");
            std::fs::write(&file, b"").unwrap();
            let Some(unreadable) = common::Unreadable::make(&file) else {
                return;
            };
            let mut web = Web::again(root.path(), &grants, 2);
            web.payer.opens();
            for (site, kind, token) in [(SITE, "remote", "dapp-send"), (OTHER, "safe", "safe-send")]
            {
                let id = web.asks(site, &call(1));
                web.approves();
                let answer = web.payer.answer(id);
                let device = &answer["result"]["device"];
                assert_eq!(
                    (&device["type"], &device["kind"]),
                    (&json!(kind), &json!(token)),
                    "{answer}"
                );
            }
            for (site, value) in [(vault, 1), (ruled_vault, 0), (ruled_ledger, 0)] {
                let id = web.asks(site, &call(value));
                let refused = web.payer.answer(id);
                assert_eq!(code(&refused), "storage", "{refused}");
                assert_eq!(
                    refused["error"]["data"]["code"], "INTENT_STORE_UNAVAILABLE",
                    "{refused}"
                );
            }
            let asks = web.payer.asks.as_ref().unwrap();
            assert!(asks.is_empty(), "{asks:?}");
            assert!(web.payer.sent().is_empty());
            drop(unreadable);
            let hash = web.pays(vault, &call(1));
            assert_eq!(web.payer.held_payments()[0]["hash"], hash);
            // The Ledger's is the user's to approve, its rule matching.
            let id = web.asks(ruled_ledger, &call(0));
            let prompt = web.prompted();
            web.no(&prompt);
            assert!(web.hears(id).contains("4001"));
            assert_eq!(web.payer.held_payments().len(), 1);
            web.ends();
        });
    }

    /// A phone's or a Safe's send never opens the journal (design 0025, "The
    /// page's"): a damaged one stays as it is, byte for byte, neither set
    /// aside nor compacted, through each device's prompt and its `{ device }`,
    /// before the first sweep. The first payment the core sends itself reads
    /// it, and sets it aside as any load does.
    #[test]
    fn a_devices_send_leaves_the_journal_alone() {
        const SAFE: &str = "0x1111111111111111111111111111111111111111";
        on_desktop(|| {
            let _alone = alone();
            let (root, ..) = dirs();
            let mut web = Web::new(root.path(), &json!({}));
            let mut index = |method: &str, params: Value| {
                let added = web.payer.shell.call("shell", method, params);
                let index = added["result"]["wallet"]["index"].as_u64();
                u32::try_from(index.unwrap_or_else(|| panic!("{added}"))).unwrap()
            };
            let phone = index("accounts.add_remote", json!({ "address": PHONE }));
            let safe = index(
                "accounts.add_safe",
                json!({ "address": SAFE, "owners": [0, 1], "threshold": 1, "salt_nonce": "0" }),
            );
            assert_eq!(web.payer.shell.close(), End::Closed);
            let vault = "https://vault.example";
            let grants = json!({
                SITE: grant(SITE, phone, 100), OTHER: grant(OTHER, safe, 100),
                vault: grant(vault, 0, 100),
            });
            let dir = root.path().join("userData");
            let file = dir.join("wallet-intents.jsonl");
            let damaged = b"this line is no record\n".to_vec();
            std::fs::write(&file, &damaged).unwrap();
            let journals = || -> Vec<String> {
                let mut names: Vec<String> = std::fs::read_dir(&dir)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                    .filter(|name| name.starts_with("wallet-intents"))
                    .collect();
                names.sort();
                names
            };
            let before = journals();
            let untouched = |what: &str| {
                assert_eq!(std::fs::read(&file).unwrap(), damaged, "{what}");
                assert_eq!(journals(), before, "{what}");
            };
            let mut web = Web::again(root.path(), &grants, 2);
            web.payer.opens();
            for (site, kind) in [(SITE, "remote"), (OTHER, "safe")] {
                let id = web.asks(site, &call(1));
                let prompt = web.prompted();
                untouched(kind);
                web.yes(&prompt, &json!({}));
                let answer = web.payer.answer(id);
                assert_eq!(answer["result"]["device"]["type"], kind, "{answer}");
                untouched(kind);
            }
            let hash = web.pays(vault, &call(1));
            assert_ne!(journals(), before);
            assert_eq!(web.payer.held_payments()[0]["hash"], hash);
            web.ends();
        });
    }

    /// The chain becomes far cheaper while the user reads: the fee is then
    /// above the check's threshold at the approve.
    fn cheaper(web: &mut Web) {
        (web.payer.gas_price, web.payer.tip) = (2 * GWEI, Some(GWEI));
        let reference = json!({ "chain_id": 100, "deadline_ms": 30_000 });
        let read = web.payer.call("chain.fee_reference", reference);
        assert!(read["result"].is_object(), "{read}");
    }

    /// What renews main's watchdog on a page's send (design 0025, "Methods
    /// and protocol"), as the core gives it. A new prompt follows only an
    /// approve that needs one again, here the fee left unconfirmed, as often
    /// as the user leaves it so; or the one prompt a rule's send falls back
    /// to. Main's `busy`, `closed` and reject, on the first prompt or the
    /// fallback, end the request with nothing more asked.
    #[test]
    fn a_prompt_comes_again_only_after_an_approve() {
        on_desktop(|| {
            let _alone = alone();
            let (root, ..) = dirs();
            let grants = json!({ SITE: grant(SITE, 0, 100), OTHER: ruled(grant(OTHER, 0, 100)) });
            let mut web = Web::new(root.path(), &grants);
            web.payer.gas_price = 16 * GWEI;
            let id = web.asks(SITE, &call(1));
            let mut prompt = web.prompted();
            cheaper(&mut web);
            let unconfirmed = json!({ "alwaysAllow": false, "feeAcknowledged": false });
            for _ in 0..3 {
                web.yes(&prompt, &unconfirmed);
                prompt = web.prompted();
                let view = &prompt["params"]["view"];
                assert_eq!(view["feeAskAgain"], true, "{prompt}");
            }
            web.yes(
                &prompt,
                &json!({ "alwaysAllow": false, "feeAcknowledged": true }),
            );
            web.looks();
            web.paid(id);
            let answered = |prompt: &Value, how: &str| match how {
                "busy" => json!({ "prompt": prompt["params"]["prompt"], "busy": true }),
                "no" => json!({
                    "prompt": prompt["params"]["prompt"], "handle": handle(prompt),
                    "approve": false, "choices": {},
                }),
                reason => json!({ "prompt": prompt["params"]["prompt"], "closed": reason }),
            };
            let busy = json!({ "error": { "code": -32002, "message": "Another wallet request is already pending" } });
            let rejected =
                json!({ "error": { "code": 4001, "message": "User rejected the request" } });
            for how in ["busy", "no", "closed", "navigated", "cancelled", "expired"] {
                let heard = if how == "busy" { &busy } else { &rejected };
                // The first prompt.
                let id = web.asks(SITE, &call(2));
                let prompt = web.prompted();
                web.payer.reply(&prompt, &answered(&prompt, how));
                assert_eq!(web.hears(id), heard.to_string(), "{how}");
                web.asks_nothing();
                // The prompt a rule's send falls back to at its last look, the
                // chain dearer again.
                (web.payer.gas_price, web.payer.tip) = (16 * GWEI, Some(2 * GWEI));
                let reference = json!({ "chain_id": 100, "deadline_ms": 30_000 });
                web.payer.call("chain.fee_reference", reference);
                let id = web.asks(OTHER, &call(0));
                let look = web.asked("approval.recheck");
                cheaper(&mut web);
                web.payer
                    .reply(&look, &json!({ "live": true, "agent": false }));
                let prompt = web.prompted();
                web.payer.reply(&prompt, &answered(&prompt, how));
                assert_eq!(web.hears(id), heard.to_string(), "{how}");
                web.asks_nothing();
            }
            assert_eq!(web.sent().len(), 1);
            web.ends();
        });
    }

    /// Main's deadline ends a prompt the core opened once the send was
    /// protected, one the user never saw (design 0025, "Who ends a send"):
    /// main writes the cancel of the page's request first, then the prompt's
    /// `closed: expired`. The core answers `cancelled`, which main tells the
    /// page as "Request timed out", and the late close ends nothing more. In
    /// the other order the core reads the close as the user's no, answers
    /// 4001, and the cancel finds nothing: one answer either way, and nothing
    /// signed.
    #[test]
    fn a_hidden_prompt_is_cancelled_before_it_is_closed() {
        on_desktop(|| {
            let _alone = alone();
            for cancel_first in [true, false] {
                let (root, ..) = dirs();
                let grants = json!({ SITE: ruled(grant(SITE, 0, 100)) });
                let mut web = Web::new(root.path(), &grants);
                web.payer.gas_price = 16 * GWEI;
                let id = web.asks(SITE, &call(0));
                let look = web.asked("approval.recheck");
                cheaper(&mut web);
                web.payer
                    .reply(&look, &json!({ "live": true, "agent": false }));
                let prompt = web.prompted();
                let expired = json!({ "prompt": prompt["params"]["prompt"], "closed": "expired" });
                if cancel_first {
                    web.cancels(id);
                    web.payer.reply(&prompt, &expired);
                    let answer = web.payer.answer(id);
                    assert_eq!(code(&answer), "cancelled", "{answer}");
                } else {
                    web.payer.reply(&prompt, &expired);
                    let heard = web.hears(id);
                    assert!(heard.contains("4001"), "{heard}");
                    web.cancels(id);
                }
                web.asks_nothing();
                assert!(!web.payer.done.contains_key(&id), "{cancel_first}");
                web.sent_nothing();
                web.ends();
            }
        });
    }
}

/// Without `sends` in main's hello, a desktop core answers a page's payment
/// as before design 0025, its records moved all the same: `{ send }` for main
/// to sign and send, and D12's pause is main's `world.paused`.
#[cfg(feature = "testhooks")]
#[test]
fn without_the_switch_a_page_pays_through_main() {
    super::on_desktop_unswitched(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let grants = json!({ SITE: grant(SITE, 0, 100), OTHER: ruled(grant(OTHER, 1, 100)) });
        let mut web = Web::new(root.path(), &grants);
        let id = web.asks(SITE, &call(1));
        web.approves();
        let answer = web.payer.answer(id);
        let send = &answer["result"]["send"];
        assert_eq!(
            (&send["kind"], &send["account"]),
            (&json!("dapp-send"), &json!(0)),
            "{answer}"
        );
        // Paused by main's word, or without it: the user is asked.
        for paused in [Some(true), None] {
            let id = match paused {
                Some(paused) => asks_paused(&mut web, OTHER, &call(0), paused),
                None => web.asks(OTHER, &call(0)),
            };
            let prompt = web.prompted();
            web.no(&prompt);
            assert!(web.hears(id).contains("4001"), "{paused:?}");
        }
        // Not paused: main's recheck, then `{ send }` under the rule.
        let id = asks_paused(&mut web, OTHER, &call(0), false);
        web.looks();
        let answer = web.payer.answer(id);
        assert_eq!(answer["result"]["send"]["standing"], true, "{answer}");
        web.sent_nothing();
        let list = web.payer.call("send.list", json!({}));
        assert_eq!(code(&list), "unknown_method", "{list}");
        let asks = web.payer.asks.as_ref().unwrap();
        assert!(asks.is_empty(), "{asks:?}");
        assert_eq!(web.payer.shell.close(), End::Closed);
    });
}

/// `site` asks for `tx` under a world whose `paused` is main's word
/// `paused` (design 0012's D12, which main read before design 0025).
#[cfg(feature = "testhooks")]
fn asks_paused(web: &mut Web, site: &str, tx: &Value, paused: bool) -> u64 {
    let mut world = world();
    world["paused"] = json!(paused);
    let body = json!({ "method": "eth_sendTransaction", "params": [tx], "world": world });
    web.requests(&page_of(site), &body)
}
