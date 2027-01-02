//! A Safe's executor on desktop (design 0025, DSK-5): the `executor-send`
//! token `safe.execute` or `safe.deploy` mints binds the step's intent key,
//! and `send.start` journals its payment under that key, always as a new
//! one; `INTENT_HELD` names a payment already held under it. A deployment's
//! speed-up is `send.replace` with a new `safe.deploy`'s token, and the
//! journal's `intent-replace` is refused for it. `send.list` carries main's
//! members, and finds the account that signs a payment again as main finds
//! it today (`replacementAccountOf`). The test plays main and Gnosis, with
//! `vectors/safe.json`'s `one-of-two` flow: a Safe of abandon-12's accounts
//! 0 and 1, 1 of 2.

// A site's SafeTx, and a held execution from its board (DSK-5b).
#[path = "safe_sends_board.rs"]
mod board;

use super::desktop_sends::{OWN, is_the_references, the_references_rows};
use super::sends::{
    GWEI, Payer, Reads, SECOND, accepts, coins, decoded, hash_of, refuses, sender_of, unsent,
};
use super::*;

/// The Safe's wallet index: the first hardware index.
const SAFE: u64 = 1_000_000;

/// `vectors/safe.json`'s `one-of-two` flow.
fn flow() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/safe.json");
    let vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let flows = vectors["flows"].as_array().unwrap();
    let flow = flows.iter().find(|flow| flow["id"] == "one-of-two");
    flow.unwrap().clone()
}

fn address(text: &Value) -> [u8; 20] {
    fc_evm::parse_address(text.as_str().unwrap()).unwrap()
}

fn word(bytes: &[u8]) -> String {
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(bytes);
    fc_evm::to_hex(&word)[2..].to_owned()
}

/// What Gnosis answers a Safe's reads, as `tests/safe3.rs` answers them:
/// the Safe of accounts 0 and 1, 1 of 2, as Freedom made it, at nonce 3,
/// its code there once `deployed`; and the executor's balance, 1 xDAI.
fn safe_reads(deployed: bool) -> Reads {
    let owners = [address(&json!(WALLET)), address(&json!(SECOND))];
    Box::new(move |method, params| {
        let data = params[0]["data"].as_str().unwrap_or("");
        let slot = params[1].as_str().unwrap_or("");
        let uint = |n: u64| word(&n.to_be_bytes());
        let words = |words: &[String]| json!(format!("0x{}", words.concat()));
        Some(match method {
            "eth_getCode" if deployed => json!("0x6080604052"),
            "eth_getCode" => json!("0x"),
            "eth_getBalance" => json!("0xde0b6b3a7640000"),
            "eth_getStorageAt" if slot == fc_evm::to_hex(&[0u8; 32]) => {
                words(&[word(&fc_safe::constants::SINGLETON)])
            }
            "eth_getStorageAt"
                if slot == fc_evm::to_hex(&fc_safe::reads::FALLBACK_HANDLER_SLOT) =>
            {
                words(&[word(&fc_safe::constants::FALLBACK_HANDLER)])
            }
            "eth_getStorageAt" => words(&[uint(0)]),
            "eth_call" if data == "0xa0e67e2b" => {
                let mut list = vec![uint(0x20), uint(owners.len() as u64)];
                list.extend(owners.iter().map(|owner| word(owner)));
                words(&list)
            }
            "eth_call" if data == "0xe75235b8" => words(&[uint(1)]),
            "eth_call" if data.starts_with("0xcc2f8452") => {
                words(&[uint(0x40), word(&fc_safe::constants::SENTINEL), uint(0)])
            }
            "eth_call" if data == "0xaffed0e0" => words(&[uint(3)]),
            _ => return None,
        })
    })
}

/// Gnosis of two endpoints in a quorum of two, so every Safe read is
/// verified, beside chain 1.
fn gnosis_of_two() -> Value {
    let chain = |id: u64, rpc: Value, read_order: Value| {
        json!({
            "chain_id": id, "display_name": id.to_string(),
            "read_order": read_order, "broadcast_order": ["direct"],
            "quorum": { "k": 2, "m": 2, "timeout_ms": 5000 },
            "rpc": rpc, "prover": null, "myotis": false,
        })
    };
    let one = json!([{ "endpoint": "e1", "user_configured": false }]);
    let two = json!([
        { "endpoint": "e100", "user_configured": false },
        { "endpoint": "e100b", "user_configured": false },
    ]);
    json!({ "chains": [
        chain(1, one, json!(["direct"])),
        chain(100, two, json!(["quorum", "direct"])),
    ] })
}

/// Desktop's core with the flow's Safe: the vault and its second account,
/// the Safe added and marked deployed where `deployed`, its pending SafeTx
/// the flow's where `pending`, and main's hello declaring `safe3`.
fn safes(root: &Path, deployed: bool, pending: bool) -> Payer {
    safes_with(root, deployed, pending.then(|| flow_entry(&flow())))
}

/// The flow's pending entry, as the wallet's own proposal has the core
/// write it: the reference's, with the core's marks, its proposal's and
/// its source's (design 0025, "A Safe's executor").
fn flow_entry(flow: &Value) -> Value {
    let mut entry = flow["steps"][0]["pending"].clone();
    entry["createdAt"] = json!(5);
    proposed_by_the_wallet(&mut entry);
    entry
}

/// `entry`, with the marks the core writes on the wallet's own proposal.
fn proposed_by_the_wallet(entry: &mut Value) {
    let safe = address(&entry["safeAddress"]);
    entry["coreProposal"] = json!({
        "chainId": 100, "safeAddress": fc_evm::checksum_address(&safe),
        "safeTxHash": entry["safeTxHash"],
    });
    entry["coreSource"] = json!("wallet");
}

/// The flow's pending entry as the reference writes it, with no mark.
fn references_entry(flow: &Value) -> Value {
    let mut entry = flow["steps"][0]["pending"].clone();
    entry["createdAt"] = json!(5);
    entry
}

/// [`safes`], with `entry` the Safe's pending entry.
fn safes_with(root: &Path, deployed: bool, entry: Option<Value>) -> Payer {
    let flow = flow();
    let grants = root.join("userData");
    std::fs::create_dir_all(&grants).unwrap();
    if let Some(entry) = entry {
        let file = json!({ SAFE.to_string(): entry });
        std::fs::write(grants.join("safe-pending.json"), file.to_string()).unwrap();
    }
    let mut payer = Payer::over_with(root, &["safe_pending"], true);
    let made = payer.shell.chrome("vault.import", import());
    assert!(made["result"].is_object(), "{made}");
    payer.opens();
    payer.starts_gnosis(&flow, deployed);
    payer
}

impl Payer {
    /// The flow's Safe, over Gnosis of two endpoints.
    fn starts_gnosis(&mut self, flow: &Value, deployed: bool) {
        let second = self.call("accounts.add_mnemonic", json!({ "name": "B" }));
        assert_eq!(
            second["result"]["wallet"]["address"],
            json!(SECOND),
            "{second}"
        );
        let added = self.call(
            "accounts.add_safe",
            json!({ "address": flow["safe"]["address"], "owners": [0, 1], "threshold": 1,
                    "salt_nonce": "0", "name": "Team Safe" }),
        );
        assert_eq!(added["result"]["wallet"]["index"], SAFE, "{added}");
        if deployed {
            let marked = self.call(
                "accounts.mark_safe_deployed",
                json!({ "index": SAFE, "chain_id": 100 }),
            );
            assert!(marked["result"].is_object(), "{marked}");
        }
        let set = self.call("chain.configure", gnosis_of_two());
        assert!(set["result"].is_object(), "{set}");
        self.reads = Some(safe_reads(deployed));
    }

    /// The Safe step's `{ send }`: `safe.execute` or `safe.deploy`, its fee
    /// confirmed where the core's check asks for it, as main's board and
    /// activation panel confirm it.
    fn prepared(&mut self, method: &str) -> Value {
        let answer = self.call(method, json!({ "safe": SAFE }));
        let answer = match answer["result"].get("fee_check") {
            Some(_) => self.call(method, json!({ "safe": SAFE, "fee_ack": true })),
            None => answer,
        };
        let send = answer["result"]["send"].clone();
        assert_eq!(send["kind"], "executor-send", "{answer}");
        send
    }

    /// `send.start` with the Safe step's `send`, as main presents it.
    fn starts_safe(&mut self, send: &Value, more: Value) -> u64 {
        let mut params = json!({
            "account": send["account"], "expect": { "address": WALLET, "kind": "vault" },
            "tx": send["tx"], "token": send["token"],
        });
        for (name, value) in more.as_object().unwrap() {
            params[name] = value.clone();
        }
        self.shell.begin("shell", "send.start", params)
    }

    fn sends_safe(&mut self, send: &Value) -> Value {
        let id = self.starts_safe(send, json!({}));
        self.answer(id)
    }

    /// The journal's last commit.
    fn last_commit(&self) -> Value {
        let lines = self.journal();
        let commit = lines
            .into_iter()
            .rev()
            .find(|line| line["type"] == "commit");
        commit.unwrap()
    }

    /// The transactions the node was given, each once: Gnosis has two
    /// endpoints.
    fn given(&self) -> Vec<String> {
        let mut given = Vec::new();
        for raw in self.sent() {
            if !given.contains(&raw) {
                given.push(raw);
            }
        }
        given
    }

    /// `send.list`'s one payment.
    fn the_held(&mut self) -> Value {
        let held = self.held_payments();
        assert_eq!(held.len(), 1, "{held:?}");
        held[0].clone()
    }
}

/// The key `safe.json`'s flow journaled its execution under
/// (`execIntentKey`), and the deployment's (`deployIntentKey`).
fn execution_key(flow: &Value) -> Value {
    flow["steps"][1]["sent"][0]["intentKey"].clone()
}

fn deployment_key(flow: &Value) -> String {
    let safe = flow["safe"]["address"].as_str().unwrap();
    format!("safe-deploy:100:{}", safe.to_lowercase())
}

/// Every member of the reference's row of a Safe's payment is in the
/// core's, and its metadata has the core's own members of the same names
/// (`vectors/sends-desktop.json`).
fn named_as_the_references(ours: &Value, id: &str) {
    let cases = the_references_rows();
    let theirs = &cases.iter().find(|case| case["id"] == id).unwrap()["row"];
    for name in theirs.as_object().unwrap().keys() {
        assert!(ours.get(name).is_some(), "{id}: {name}");
    }
    let own = |row: &Value| {
        let metadata = row["metadata"].as_object().unwrap();
        let mut names: Vec<&String> = metadata
            .keys()
            .filter(|n| OWN.contains(&n.as_str()))
            .collect();
        names.sort();
        names.into_iter().cloned().collect::<Vec<String>>()
    };
    assert_eq!(own(ours), own(theirs), "{id}");
}

/// SAFE-3's execution, end to end: `safe.execute`'s `{ send }` presented to
/// `send.start` is signed by the executor at the core's nonce, journaled
/// under the key the reference journals it under (`safe.json`'s
/// `intentKey`), of kind `safe-send`, and the bytes are the reference's
/// `execTransaction` to the Safe. Its row is the reference's
/// (`core-sends.js` `executeOnce` through `tx-recorder.js`), the Safe's
/// members from the key and the sender, and `send.list` names its key's
/// kind, its Safe and its executor.
#[test]
fn an_execution_goes_under_its_safe_txs_key() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes(root.path(), true, true);
        let send = payer.prepared("safe.execute");
        let sent = payer.sends_safe(&send);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        let intent = sent["result"]["intent_id"].clone();
        let commit = payer.last_commit();
        assert_eq!(commit["context"]["key"], execution_key(&flow));
        assert_eq!(commit["context"]["kind"], "safe-send");
        assert_eq!(commit["context"]["origin"], Value::Null);
        // The executor's index, where the reference journaled none.
        assert_eq!(commit["context"]["wallet_index"], 0);
        let recorded = &flow["steps"][1]["sent"][0];
        let raws = payer.given();
        assert_eq!(raws.len(), 1);
        let tx = decoded(&raws[0]);
        assert_eq!(sender_of(&tx), WALLET);
        assert_eq!(tx.nonce(), 7);
        assert_eq!(
            fc_evm::checksum_address(tx.to().unwrap()),
            recorded["to"].as_str().unwrap()
        );
        assert_eq!(json!(fc_evm::to_hex(tx.data())), recorded["data"]);
        let rows = payer.history();
        let ours = &rows[0];
        assert_eq!(ours["txHash"], json!(hash_of(&raws[0])));
        let safe = fc_evm::checksum_address(&address(&flow["safe"]["address"]));
        let display = &flow["steps"][0]["pending"]["display"];
        let theirs = json!({
            "kind": "safe-send", "chainId": 100, "fromAddress": safe,
            "toAddress": display["toAddress"], "asset": display["asset"],
            "amount": display["amount"], "origin": null,
        });
        let metadata = json!({
            "intentId": intent, "outcome": "sent", "safeAddress": safe,
            "safeTxHash": flow["steps"][0]["pending"]["safeTxHash"], "executor": WALLET,
        });
        is_the_references(ours, &theirs, &metadata, "execution");
        named_as_the_references(ours, "safe-execution-token");
        let held = payer.the_held();
        assert_eq!(held["kind"], "safe-send");
        assert_eq!(held["key_kind"], "safe-exec");
        assert_eq!(held["safe"], SAFE);
        assert_eq!(held["account"], 0);
        assert_eq!(held["reason_class"], Value::Null);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// SAFE-3's activation, end to end: `safe.deploy`'s `{ send }` goes under
/// the key the reference gives it (`deployIntentKey`), of kind
/// `safe-deploy`, its row the reference's (`core-accounts.js`
/// `sendDeployment`): from the executor to the Safe, nothing paid.
/// `send.list` names the Safe and no account: its speed-up is the
/// activation's.
#[test]
fn an_activation_goes_under_its_safes_key() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes(root.path(), false, false);
        let send = payer.prepared("safe.deploy");
        assert_eq!(
            send["tx"]["to"].as_str().map(str::to_lowercase),
            Some(fc_evm::to_hex(&fc_safe::constants::PROXY_FACTORY))
        );
        let sent = payer.sends_safe(&send);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        let intent = sent["result"]["intent_id"].clone();
        let commit = payer.last_commit();
        assert_eq!(commit["context"]["key"], json!(deployment_key(&flow)));
        assert_eq!(commit["context"]["kind"], "safe-deploy");
        assert_eq!(commit["context"]["wallet_index"], 0);
        let rows = payer.history();
        let safe = fc_evm::checksum_address(&address(&flow["safe"]["address"]));
        let theirs = json!({
            "kind": "safe-deploy", "chainId": 100, "fromAddress": WALLET, "toAddress": safe,
            "asset": null, "amount": "0", "origin": null,
        });
        let metadata = json!({
            "intentId": intent, "outcome": "sent", "safeAddress": safe, "executor": WALLET,
        });
        is_the_references(&rows[0], &theirs, &metadata, "activation");
        named_as_the_references(&rows[0], "safe-deployment");
        let held = payer.the_held();
        assert_eq!(held["kind"], "safe-deploy");
        assert_eq!(held["key_kind"], "safe-deploy");
        assert_eq!(held["safe"], SAFE);
        assert_eq!(held["account"], Value::Null);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A deployment held under its key (its broadcast never left) is never
/// sent again by a new activation's send: `send.start` refuses it
/// `INTENT_HELD`, naming the held payment and its latest transaction,
/// nothing signed or written, and its token burnt.
#[test]
fn a_held_activation_goes_again_only_as_itself() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = safes(root.path(), false, false);
        payer.broadcasts = VecDeque::from([unsent()]);
        let send = payer.prepared("safe.deploy");
        let first = payer.sends_safe(&send);
        assert_eq!(first["error"]["data"]["outcome"], "not_sent", "{first}");
        payer.broadcasts = VecDeque::from([accepts()]);
        let intent = first["error"]["data"]["intent_id"].clone();
        let held_hash = payer.last_commit()["hash"].clone();
        let (lines, sent) = (payer.journal().len(), payer.given().len());
        let again = payer.prepared("safe.deploy");
        let refused = payer.sends_safe(&again);
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
        let data = &refused["error"]["data"];
        assert_eq!(data["code"], "INTENT_HELD", "{refused}");
        assert_eq!(data["intent_id"], intent);
        assert_eq!(data["hash"], held_hash);
        assert_eq!(payer.journal().len(), lines);
        assert_eq!(payer.given().len(), sent);
        // Presented again, it is no Safe step's: refused, nothing signed.
        let burnt = payer.sends_safe(&again);
        assert_eq!(code(&burnt), "not_authorized", "{burnt}");
        assert_eq!(payer.journal().len(), lines);
        assert_eq!(payer.given().len(), sent);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Another window's execution committed between the board's read and this
/// one's `send.start`: a node refused it, and `send.list` says why
/// (`reason_class`). The board's next execute hears `INTENT_HELD`, whose
/// data names that payment and its latest hash, which a held execution's
/// retry from its board needs.
#[test]
fn another_windows_execution_is_named_by_the_refusal() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = safes(root.path(), true, true);
        payer.broadcasts = VecDeque::from([refuses(
            -32000,
            "insufficient funds for gas * price + value",
        )]);
        let board = payer.prepared("safe.execute");
        let other = payer.prepared("safe.execute");
        let first = payer.sends_safe(&other);
        assert_eq!(first["error"]["data"]["outcome"], "rejected", "{first}");
        let intent = first["error"]["data"]["intent_id"].clone();
        let held = payer.the_held();
        assert_eq!(held["reason_class"], "insufficient funds");
        assert_eq!(held["attention"], "refused");
        // The board's token was burnt by the newer one, as a Safe keeps one.
        let burnt = payer.sends_safe(&board);
        assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        let board = payer.prepared("safe.execute");
        let refused = payer.sends_safe(&board);
        let data = &refused["error"]["data"];
        assert_eq!(data["code"], "INTENT_HELD", "{refused}");
        assert_eq!(data["intent_id"], intent);
        assert_eq!(data["hash"], held["hash"]);
        assert_eq!(payer.given().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Two activations of one Safe at once send one deployment: the second's
/// `safe.deploy` burns the first's token, so a first that hasn't signed yet
/// signs nothing; one that has committed is held, and the second hears
/// `INTENT_HELD`.
#[test]
fn two_activations_at_once_send_one() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = safes(root.path(), false, false);
        // The first waits for its count while the second is prepared.
        payer.holds("eth_getTransactionCount");
        let first = payer.prepared("safe.deploy");
        let first = payer.starts_safe(&first, json!({}));
        payer.holding(1);
        let second = payer.prepared("safe.deploy");
        let second = payer.starts_safe(&second, json!({}));
        payer.lets_go();
        let refused = payer.answer(first);
        assert_eq!(
            refused["error"]["data"]["reason"], "unknown_token",
            "{refused}"
        );
        let sent = payer.answer(second);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        let commits = payer
            .kinds()
            .iter()
            .filter(|kind| *kind == "commit")
            .count();
        assert_eq!(commits, 1);
        assert_eq!(payer.shell.close(), End::Closed);
        // The first has committed: the second is refused, the first goes.
        let (root, ..) = dirs();
        let mut payer = safes(root.path(), false, false);
        payer.holds("eth_sendRawTransaction");
        let first = payer.prepared("safe.deploy");
        let first = payer.starts_safe(&first, json!({}));
        payer.holding(1);
        let second = payer.prepared("safe.deploy");
        let refused = payer.sends_safe(&second);
        assert_eq!(refused["error"]["data"]["code"], "INTENT_HELD", "{refused}");
        payer.lets_go();
        let sent = payer.answer(first);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(
            refused["error"]["data"]["intent_id"],
            sent["result"]["intent_id"]
        );
        assert_eq!(payer.given().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A deployment that may be stuck is sped up by its activation's own send:
/// a new `safe.deploy`'s token, signed at the held nonce and written down
/// as its replacement, once each fee is 10% above its latest; below that it
/// isn't sent (`fees`), and the journal's `intent-replace` is never offered
/// for it, nor taken.
#[test]
fn an_activation_is_sped_up_by_its_own_send() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = safes(root.path(), false, false);
        payer.broadcasts = VecDeque::from([refuses(-32603, "Internal error")]);
        let send = payer.prepared("safe.deploy");
        let first = payer.sends_safe(&send);
        assert_eq!(first["result"]["outcome"], "uncertain", "{first}");
        let intent = first["result"]["intent_id"].clone();
        let held = payer.the_held();
        assert_eq!(held["attention"], "uncertain");
        assert_eq!(held["may"], json!(["again"]), "{held}");
        assert_eq!(held["safe"], SAFE);
        // The journal's `intent-replace`, as main asks for it, isn't taken.
        let fees = json!({ "max_fee_per_gas": (90 * GWEI).to_string(),
                           "max_priority_fee_per_gas": (5 * GWEI).to_string() });
        let token = payer.issues(json!({ "kind": "intent-replace",
            "payload": { "intent_id": intent, "fees": fees } }));
        let refused = payer.call(
            "send.replace",
            json!({ "intent_id": intent, "fees": fees, "token": token }),
        );
        assert_eq!(
            refused["error"]["data"]["code"], "SEND_NOT_OFFERED",
            "{refused}"
        );
        // The activation's own send at the same fees: not 10% above.
        let same = payer.prepared("safe.deploy");
        let speed_up = |payer: &mut Payer, send: &Value| {
            payer.call(
                "send.replace",
                json!({ "intent_id": intent, "tx": send["tx"], "token": send["token"] }),
            )
        };
        let low = speed_up(&mut payer, &same);
        assert_eq!(low["error"]["code"], "send_failed", "{low}");
        assert_eq!(low["error"]["data"]["reason"], "fees");
        assert_eq!(low["error"]["data"]["intent_id"], intent);
        assert_eq!(low["error"]["data"]["earlier_out"], true);
        assert_eq!(payer.given().len(), 1);
        // At half as much again, it goes, at the held nonce.
        payer.broadcasts = VecDeque::from([accepts()]);
        payer.gas_price = 60 * GWEI;
        payer.tip = Some(3 * GWEI);
        // A newer activation's send burns the older's token: it speeds up
        // nothing.
        let older = payer.prepared("safe.deploy");
        let higher = payer.prepared("safe.deploy");
        let burnt = speed_up(&mut payer, &older);
        assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        let sped = speed_up(&mut payer, &higher);
        assert_eq!(sped["result"]["outcome"], "sent", "{sped}");
        let raws = payer.given();
        let (old, new) = (decoded(&raws[0]), decoded(&raws[1]));
        assert_eq!(new.nonce(), old.nonce());
        assert_eq!(new.data(), old.data());
        assert_eq!(new.to(), old.to());
        let commit = payer.last_commit();
        assert_eq!(commit["intent_id"], intent);
        assert_eq!(commit["via"], "replacement");
        assert_eq!(commit["hash"], json!(hash_of(&raws[1])));
        // Its token was spent.
        let spent = speed_up(&mut payer, &higher);
        assert_eq!(spent["error"]["data"]["reason"], "unknown_token", "{spent}");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// What a Safe step's token may not do: name a kind or a site in `row`;
/// speed up an execution, which its executor replaces with the journal's
/// `intent-replace`. A speed-up takes nothing but a Safe step's token. Each
/// refusal burns what was presented, and nothing is signed.
#[test]
fn a_safe_steps_token_pays_only_its_step() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = safes(root.path(), true, true);
        for row in [
            json!({ "kind": "wallet-send" }),
            json!({ "origin": "https://app.example" }),
        ] {
            let send = payer.prepared("safe.execute");
            let id = payer.starts_safe(&send, json!({ "row": row }));
            let refused = payer.answer(id);
            assert_eq!(code(&refused), "invalid_argument", "{row}: {refused}");
            let burnt = payer.sends_safe(&send);
            assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        }
        // Display members are main's to give.
        let send = payer.prepared("safe.execute");
        let id = payer.starts_safe(&send, json!({ "row": { "metadata": { "note": "rent" } } }));
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(payer.history()[0]["metadata"]["note"], "rent");
        let intent = sent["result"]["intent_id"].clone();
        // An execution's token speeds up nothing.
        let send = payer.prepared("safe.execute");
        let refused = payer.call(
            "send.replace",
            json!({ "intent_id": intent, "tx": send["tx"], "token": send["token"] }),
        );
        assert_eq!(
            refused["error"]["data"]["code"], "SEND_NOT_OFFERED",
            "{refused}"
        );
        // Nor does a wallet's token, or one that names nothing.
        let wallet = payer.confirms(0, &coins(5));
        for token in [wallet.as_str(), "none", ""] {
            let refused = payer.call(
                "send.replace",
                json!({ "intent_id": intent, "tx": coins(5), "token": token }),
            );
            assert_eq!(code(&refused), "not_authorized", "{token}: {refused}");
        }
        let burnt = payer.call(
            "send.start",
            json!({
                "account": 0, "expect": { "address": WALLET, "kind": "vault" },
                "tx": coins(5), "token": wallet,
            }),
        );
        assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        assert_eq!(payer.given().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// abandon-12's account 0's key, as `vectors/keys.json` has it.
fn wallet_key() -> k256::ecdsa::SigningKey {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/keys.json");
    let keys: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let key = keys["vectors"][0]["userWallets"][0]["privateKey"].as_str();
    let key = fc_evm::parse_bytes(key.unwrap(), "key").unwrap();
    k256::ecdsa::SigningKey::from_slice(&key).unwrap()
}

/// Today's desktop: main's own journal, under a hello without `sends`. Each
/// of `payments` is its context and the transactions it committed, the
/// first as the original and each after it as a replacement, all handed
/// over. Their ids.
fn mains_journal(root: &Path, payments: &[(Value, Vec<Value>)]) -> Vec<Value> {
    let key = wallet_key();
    let mut shell = Shell::over(root, super::sends::keys().stores());
    let hello = shell.call(
        "shell",
        "core.hello",
        json!({
            "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
            "frames": ["stream"], "grant_root": root.join("userData"),
            "grant_moved": ["dapp"],
            "store_moved": ["vault_meta", "rpc_api_keys", "intents", "payments"],
        }),
    );
    assert_eq!(hello["result"].get("sends"), None, "{hello}");
    let run = "00000000-0000-4000-8000-000000000025";
    let mut intents = Vec::new();
    for (context, txs) in payments {
        let mut intent = Value::Null;
        for tx in txs {
            let signed = fc_evm::Transaction::from_json(tx)
                .unwrap()
                .sign(&key)
                .unwrap();
            let chain = tx["chain_id"]
                .as_str()
                .map_or(100, |id| id.parse::<u64>().unwrap());
            let mut commit = json!({
                "run": run, "chain_id": chain, "sender": WALLET,
                "nonce": tx["nonce"].as_str().unwrap().parse::<u64>().unwrap(),
                "hash": fc_evm::to_hex(&signed.hash), "raw": fc_evm::to_hex(&signed.raw),
            });
            match &intent {
                Value::Null => {
                    commit["via"] = json!("original");
                    commit["context"] = context.clone();
                }
                id => {
                    commit["via"] = json!("replacement");
                    commit["intent_id"] = id.clone();
                }
            }
            let committed = shell.call("shell", "intents.commit", commit);
            // Past one frame, the answer names it for a read again (#697).
            let named = match committed["result"].get("reread") {
                Some(reread) => &reread["intentId"],
                None => &committed["result"]["intent"]["intentId"],
            };
            intent = named.clone();
            assert!(intent.is_string(), "{committed}");
            let handoff = shell.call(
                "shell",
                "intents.handoff",
                json!({ "run": run, "intent_id": intent }),
            );
            assert!(handoff["result"].is_object(), "{handoff}");
        }
        intents.push(intent);
    }
    assert_eq!(shell.close(), End::Closed);
    intents
}

/// `tx` at `nonce`, paying `max_fee` and `tip` in gwei.
fn at(tx: &Value, nonce: u64, max_fee: u64, tip: u64) -> Value {
    let mut tx = tx.clone();
    tx["nonce"] = json!(nonce.to_string());
    tx["max_fee_per_gas"] = json!((max_fee * GWEI).to_string());
    tx["max_priority_fee_per_gas"] = json!((tip * GWEI).to_string());
    tx
}

/// An agent's transfer main journaled with no recorded index, as
/// `tx-recorder.js` journals every payment but the send screen's, is
/// offered its replacement by the account the core resolves for its sender
/// (`replacementAccountOf`), and replaced by it. Before DSK-5 the core
/// offered none.
#[test]
fn an_older_payment_is_replaced_by_the_account_the_core_resolves() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let context =
            json!({ "kind": "wallet-send", "origin": "freedom-agent", "walletIndex": null });
        let intents = mains_journal(root.path(), &[(context, vec![at(&coins(5), 7, 30, 2)])]);
        let mut payer = Payer::new(root.path());
        let held = payer.the_held();
        assert_eq!(held["intent_id"], intents[0]);
        assert_eq!(held["account"], 0, "{held}");
        assert_eq!(held["attention"], "pending", "{held}");
        assert_eq!(held["may"], json!(["again", "replace"]), "{held}");
        assert_eq!(held["key_kind"], Value::Null);
        assert_eq!(held["safe"], Value::Null);
        let fees = json!({ "max_fee_per_gas": (40 * GWEI).to_string(),
                           "max_priority_fee_per_gas": (3 * GWEI).to_string() });
        let got = payer.call("intents.get", json!({ "intent_id": intents[0] }));
        let fields = &got["result"]["intent"]["fields"];
        let mut tx = fees.clone();
        tx["type"] = json!(2);
        tx["chain_id"] = json!("100");
        tx["nonce"] = json!("7");
        tx["gas_limit"] = fields["gasLimit"].clone();
        for member in ["to", "value", "data"] {
            tx[member] = fields[member].clone();
        }
        // Main asks for the account `replacementAccountOf` found.
        let token = payer.issues(json!({ "kind": "intent-replace", "account": 0,
            "payload": { "intent_id": intents[0], "sender": WALLET.to_lowercase(), "tx": tx } }));
        let replaced = payer.call(
            "send.replace",
            json!({ "intent_id": intents[0], "fees": fees, "token": token }),
        );
        assert_eq!(replaced["result"]["outcome"], "sent", "{replaced}");
        let raws = payer.given();
        let tx = decoded(raws.last().unwrap());
        assert_eq!(sender_of(&tx), WALLET);
        assert_eq!(tx.nonce(), 7);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A held execution replaced so often that its whole view is past one frame
/// (`intents.get` can't answer it): a SafeTx whose call carries the most a
/// SafeTx may, 64 KiB, sent and replaced six times. `send.list` and main's bounded read
/// (`intents.held_page`) find it by its summary, with its key and latest
/// hash, and the board's next execute hears them in `INTENT_HELD`.
#[test]
fn a_held_execution_past_one_frame_is_found_by_its_summary() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let safe = address(&flow["safe"]["address"]);
        let to = address(&flow["tx"]["to"]);
        // The SafeTx at the Safe's nonce, with account 0's signature.
        let safe_tx = fc_safe::SafeTx::new(
            to,
            fc_evm::U256::from_u64(0),
            vec![0x5a; fc_safe::MAX_DATA],
            3,
        )
        .unwrap();
        let hash = safe_tx.hash(&safe).unwrap();
        let signature = fc_evm::sign_digest(&wallet_key(), &hash).unwrap();
        let mut entry = json!({
            "chainId": 100, "safeAddress": fc_evm::checksum_address(&safe),
            "safeTxData": safe_tx.fields(), "safeTxHash": fc_evm::to_hex(&hash), "threshold": 1,
            "signatures": [{ "signer": WALLET, "data": fc_evm::to_hex(&signature) }],
            "createdAt": 5,
        });
        proposed_by_the_wallet(&mut entry);
        let grants = root.path().join("userData");
        std::fs::create_dir_all(&grants).unwrap();
        std::fs::write(
            grants.join("safe-pending.json"),
            json!({ SAFE.to_string(): entry }).to_string(),
        )
        .unwrap();
        let mut payer = Payer::over_with(root.path(), &["safe_pending"], true);
        let made = payer.shell.chrome("vault.import", import());
        assert!(made["result"].is_object(), "{made}");
        payer.opens();
        payer.starts_gnosis(&flow, true);
        // Sent, its outcome lost: it may be stuck, and is replaced six times.
        payer.broadcasts = VecDeque::from([refuses(-32603, "Internal error")]);
        let send = payer.prepared("safe.execute");
        let first = payer.sends_safe(&send);
        assert_eq!(first["result"]["outcome"], "uncertain", "{first}");
        let intent = first["result"]["intent_id"].clone();
        let mut latest = first["result"]["hash"].clone();
        for (max_fee, tip) in [(90, 5), (120, 7), (160, 9), (210, 12), (280, 16), (370, 21)] {
            let fees = json!({ "max_fee_per_gas": (max_fee * GWEI).to_string(),
                               "max_priority_fee_per_gas": (tip * GWEI).to_string() });
            let mut tx = fees.clone();
            tx["type"] = json!(2);
            tx["nonce"] = json!("7");
            for member in ["chain_id", "gas_limit", "to", "value", "data"] {
                tx[member] = send["tx"][member].clone();
            }
            let token = payer.issues(json!({ "kind": "intent-replace", "account": 0,
                "payload": { "intent_id": intent, "sender": WALLET.to_lowercase(), "tx": tx },
                "fee_ack": true }));
            let replaced = payer.call(
                "send.replace",
                json!({ "intent_id": intent, "fees": fees, "token": token }),
            );
            assert_eq!(replaced["result"]["outcome"], "uncertain", "{replaced}");
            latest = replaced["result"]["hash"].clone();
        }
        let whole = payer.call("intents.get", json!({ "intent_id": intent }));
        assert_eq!(code(&whole), "too_large", "{whole}");
        let key = json!(format!("safe-exec:100:{}", fc_evm::to_hex(&hash)));
        let held = payer.the_held();
        assert_eq!(held["intent_id"], intent);
        assert_eq!(held["hash"], latest);
        assert_eq!(held["key_kind"], "safe-exec");
        assert_eq!(held["safe"], SAFE);
        assert_eq!(held["account"], 0);
        let page = payer.call("intents.held_page", json!({}));
        let summary = &page["result"]["intents"][0];
        assert_eq!(summary["intentId"], intent);
        assert_eq!(summary["hash"], latest);
        assert_eq!(summary["context"]["key"], key);
        let given = payer.given().len();
        let board = payer.prepared("safe.execute");
        let refused = payer.sends_safe(&board);
        let data = &refused["error"]["data"];
        assert_eq!(data["code"], "INTENT_HELD", "{refused}");
        assert_eq!(data["intent_id"], intent);
        assert_eq!(data["hash"], latest);
        assert_eq!(payer.given().len(), given);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A Safe step's key is looked at as `send.start` arrives, before its turn
/// and its count, as `sendUnderKey` looks under the key's lock: a payment
/// held under it refuses the start then, while the account's turn is
/// another's and a count would fail, so nothing that settles meanwhile
/// lets it through (Codex's review of #794, A1).
#[test]
fn a_held_key_refuses_a_start_as_it_arrives() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = safes(root.path(), false, false);
        let first = payer.prepared("safe.deploy");
        let first = payer.sends_safe(&first);
        assert_eq!(first["result"]["outcome"], "sent", "{first}");
        let intent = first["result"]["intent_id"].clone();
        let again = payer.prepared("safe.deploy");
        // The executor's own send holds the account's turn, its count
        // unanswered; the next count would fail.
        payer.holds("eth_getTransactionCount");
        let wallet = payer.starts(0, &coins(5));
        payer.holding(1);
        payer.count = json!("not a count");
        // Answered while the turn is still the wallet's: it never had one,
        // so it read no count.
        let refused = payer.sends_safe(&again);
        let data = &refused["error"]["data"];
        assert_eq!(data["code"], "INTENT_HELD", "{refused}");
        assert_eq!(data["intent_id"], intent);
        assert!(!payer.done.contains_key(&wallet));
        payer.count = json!("0x8");
        payer.lets_go();
        let sent = payer.answer(wallet);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        let commits = payer
            .kinds()
            .iter()
            .filter(|kind| *kind == "commit")
            .count();
        assert_eq!(commits, 2);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Without the site's look (DSK-5b) a desktop `send.start` pays only a
/// SafeTx the wallet proposed, as its entry records it:
/// - a site's, whether the reference's board names its site
///   (`display.site`) or the core marked a page's proposal (`coreSource`),
///   is `SAFE_SITE_LOOK`;
/// - one whose entry doesn't say who proposed it, the reference's or the
///   core's from before the mark (a page's proposal then wrote no
///   `display` either), is `SAFE_PROPOSE_AGAIN`.
///
/// Each is refused whatever its row says, the token burnt, nothing signed
/// (Codex's review of #794, A2, B1).
#[test]
fn only_the_wallets_own_safe_tx_is_paid() {
    on_desktop(|| {
        let _alone = alone();
        let flow = flow();
        let mut displayed = flow_entry(&flow);
        displayed["display"]["site"] = json!("https://app.example");
        let mut marked = flow_entry(&flow);
        marked["coreSource"] = json!({ "site": "https://app.example" });
        let mut before = flow_entry(&flow);
        before.as_object_mut().unwrap().shift_remove("coreSource");
        before.as_object_mut().unwrap().shift_remove("display");
        for (what, entry, refusal) in [
            ("display.site", displayed, "SAFE_SITE_LOOK"),
            ("a page's", marked, "SAFE_SITE_LOOK"),
            (
                "the reference's",
                references_entry(&flow),
                "SAFE_PROPOSE_AGAIN",
            ),
            ("the core's before the mark", before, "SAFE_PROPOSE_AGAIN"),
        ] {
            let (root, ..) = dirs();
            let mut payer = safes_with(root.path(), true, Some(entry));
            let send = payer.prepared("safe.execute");
            let refused = payer.sends_safe(&send);
            assert_eq!(code(&refused), "invalid_argument", "{what}: {refused}");
            assert_eq!(refused["error"]["data"]["code"], refusal, "{what}");
            let burnt = payer.sends_safe(&send);
            assert_eq!(code(&burnt), "not_authorized", "{what}: {burnt}");
            assert!(payer.journal().is_empty(), "{what}");
            assert!(payer.given().is_empty(), "{what}");
            assert_eq!(payer.shell.close(), End::Closed);
        }
    });
}

/// Main's `safe_pending.set` of the same SafeTx takes it from no site: an
/// entry whose `display.site` names one stays a site's when main writes it
/// again without it, and a page's proposal keeps its mark through main's
/// signature more (Codex's review of #794, B2).
#[test]
fn mains_write_keeps_a_safe_tx_its_sites() {
    on_desktop(|| {
        let _alone = alone();
        let flow = flow();
        let mut displayed = flow_entry(&flow);
        displayed["display"]["site"] = json!("https://app.example");
        let mut marked = flow_entry(&flow);
        marked["coreSource"] = json!({ "site": "https://app.example" });
        for (what, entry) in [("display.site", displayed), ("a page's", marked)] {
            let (root, ..) = dirs();
            let mut payer = safes_with(root.path(), true, Some(entry.clone()));
            let mut again = flow_entry(&flow);
            again.as_object_mut().unwrap().shift_remove("coreSource");
            again.as_object_mut().unwrap().shift_remove("coreProposal");
            let set = payer.call("safe_pending.set", json!({ "index": SAFE, "entry": again }));
            assert!(set["result"].is_object(), "{what}: {set}");
            let send = payer.prepared("safe.execute");
            let refused = payer.sends_safe(&send);
            assert_eq!(
                refused["error"]["data"]["code"], "SAFE_SITE_LOOK",
                "{what}: {refused}"
            );
            assert!(payer.given().is_empty(), "{what}");
            assert_eq!(payer.shell.close(), End::Closed);
        }
    });
}

/// A deployment main journaled under its key but labeled another kind is
/// no deployment of the Safe's: a new activation's start and its speed-up
/// are both `INTENT_KEY_MISMATCH`, nothing signed (Codex's review of #794,
/// A3).
#[test]
fn a_key_of_another_kind_is_no_deployment() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let context =
            json!({ "kind": "wallet-send", "key": deployment_key(&flow), "walletIndex": null });
        let mut tx = coins(0);
        tx["to"] = json!(fc_evm::to_hex(&fc_safe::constants::PROXY_FACTORY));
        tx["data"] = json!("0x1688f0b9");
        tx["gas_limit"] = json!("300000");
        let intents = mains_journal(root.path(), &[(context, vec![at(&tx, 7, 30, 2)])]);
        let mut payer = safes(root.path(), false, false);
        let send = payer.prepared("safe.deploy");
        let refused = payer.sends_safe(&send);
        assert_eq!(
            refused["error"]["data"]["code"], "INTENT_KEY_MISMATCH",
            "{refused}"
        );
        payer.gas_price = 60 * GWEI;
        payer.tip = Some(3 * GWEI);
        let send = payer.prepared("safe.deploy");
        let refused = payer.call(
            "send.replace",
            json!({ "intent_id": intents[0], "tx": send["tx"], "token": send["token"] }),
        );
        assert_eq!(
            refused["error"]["data"]["code"], "INTENT_KEY_MISMATCH",
            "{refused}"
        );
        assert!(payer.given().is_empty());
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// `reason_class` is the refusal of the try that says where the payment
/// stands (0022's `earlier-refusal`): a try that never left says nothing
/// of the node's answer before it, so after an underpriced refusal and a
/// resend that wasn't sent the class stays the refusal's, and the payment
/// stays refused (Codex's review of #794, A4).
#[test]
fn a_refusals_class_outlives_a_try_that_never_left() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([refuses(-32000, "transaction underpriced")]);
        let refused = payer.sends(&coins(5));
        assert_eq!(refused["error"]["data"]["outcome"], "rejected", "{refused}");
        let intent = refused["error"]["data"]["intent_id"].clone();
        let held = payer.the_held();
        assert_eq!(held["reason_class"], "transaction underpriced");
        payer.broadcasts = VecDeque::from([unsent()]);
        let again = payer.call("send.again", json!({ "intent_id": intent }));
        assert_eq!(again["error"]["data"]["outcome"], "not_sent", "{again}");
        let held = payer.the_held();
        assert_eq!(held["reason_class"], "transaction underpriced", "{held}");
        assert_eq!(held["attention"], "refused");
        assert_eq!(held["may"], json!(["again", "replace"]));
        let ends: Vec<Value> = payer
            .journal()
            .into_iter()
            .filter(|line| line["type"] == "outcome")
            .map(|line| line["reason_class"].clone())
            .collect();
        assert_eq!(ends, [json!("transaction underpriced"), Value::Null]);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A Safe's execution and its deployment that never left are given up as
/// any payment is (design 0025, Q32; DSK-6b), with the user's
/// `intent-discard`: the void frees the executor's nonce and the intent's
/// key, and nothing else. The SafeTx stays on its board, and its next
/// execution is a first one under the same key; the deployment is asked
/// again, and sent as a new one.
#[test]
fn a_safes_payment_that_never_left_is_given_up_as_any() {
    on_desktop(|| {
        let _alone = alone();
        let flow = flow();
        for (method, key) in [
            ("safe.execute", execution_key(&flow)),
            ("safe.deploy", json!(deployment_key(&flow))),
        ] {
            let (root, ..) = dirs();
            let execution = method == "safe.execute";
            let mut payer = safes(root.path(), execution, execution);
            payer.broadcasts = VecDeque::from([unsent()]);
            let send = payer.prepared(method);
            let first = payer.sends_safe(&send);
            assert_eq!(first["error"]["data"]["outcome"], "not_sent", "{first}");
            let intent = first["error"]["data"]["intent_id"].clone();
            let held = payer.the_held();
            assert_eq!(held["may"], json!(["again", "discard"]), "{method}: {held}");
            // The harness presents the token main asks for.
            let given_up = payer.call("send.discard", json!({ "intent_id": intent }));
            assert_eq!(given_up["result"], json!({}), "{method}: {given_up}");
            assert!(payer.held_payments().is_empty(), "{method}");
            // The execution's SafeTx is still the board's: `safe.execute`
            // prepares it again, under the same key.
            payer.broadcasts = VecDeque::from([accepts()]);
            let send = payer.prepared(method);
            let sent = payer.sends_safe(&send);
            assert_eq!(sent["result"]["outcome"], "sent", "{method}: {sent}");
            assert_ne!(sent["result"]["intent_id"], intent, "{method}");
            assert_eq!(sent["result"]["nonce"], 7, "{method}");
            assert_eq!(payer.last_commit()["context"]["key"], key, "{method}");
            assert_eq!(payer.shell.close(), End::Closed);
        }
    });
}
