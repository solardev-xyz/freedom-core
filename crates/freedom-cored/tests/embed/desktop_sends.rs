//! Design 0025's switch (DSK-1): what `sends` in main's hello changes of a
//! desktop core, and what it refuses main from then on. 0022's own tests run
//! on desktop beside the app's (`sends::again_on_desktop`,
//! `follow::again_on_desktop`). And a desktop payment's history row
//! (DSK-3): `send.start`'s `row` from main, the rest the core's, against the
//! rows main's `tx-recorder.js` writes today (`vectors/sends-desktop.json`).

use super::sends::{
    GWEI, Payer, accepts, coins, hash_of, journal, keys, params_of, refuses, unsent,
};
use super::*;

/// 0022's methods but `send.discard`, which a desktop never serves (Q32),
/// and desktop's own `send.withdraw_origin` (DSK-5b).
const SENDS: [&str; 7] = [
    "send.start",
    "send.again",
    "send.replace",
    "send.close",
    "send.fees",
    "send.list",
    "send.withdraw_origin",
];

/// What the core does itself once it sends the payments: the journal's
/// writes, and a transaction's signature (Q37).
const WITHDRAWN: [&str; 10] = [
    "intents.commit",
    "intents.handoff",
    "intents.outcome",
    "intents.settle",
    "intents.void",
    "intents.retire",
    "intents.track",
    "intents.withdraw_origin",
    "intents.compact",
    "sign.transaction",
];

fn offers(hello: &Value, name: &str) -> bool {
    let all = hello["result"]["capabilities"].as_array().unwrap();
    all.iter().any(|offered| offered == name)
}

/// A desktop core takes `sends` only where main's hello asks for it and hands
/// it both the journal and the history; without the echo nothing changes,
/// and with it the hello lists what it serves.
#[test]
fn the_switch_needs_mains_word_and_both_records() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        for (asks, moved, takes) in [
            (false, vec!["intents", "payments"], false),
            (true, vec![], false),
            (true, vec!["intents"], false),
            (true, vec!["payments"], false),
            (true, vec!["intents", "payments"], true),
        ] {
            let mut shell = Shell::over(root.path(), keys().stores());
            let mut stores = vec!["vault_meta", "rpc_api_keys"];
            stores.extend(&moved);
            let mut hello = json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["stream"], "grant_root": root.path().join("userData"),
                "grant_moved": ["dapp"], "store_moved": stores,
            });
            if asks {
                hello["sends"] = json!(true);
            }
            let id = shell.begin("shell", "core.hello", hello);
            let hello = shell.answer(id).unwrap();
            let place = format!("{asks} {moved:?}");
            assert_eq!(
                hello["result"].get("sends"),
                takes.then_some(&json!(true)),
                "{place}: {hello}"
            );
            for method in SENDS {
                assert_eq!(offers(&hello, method), takes, "{place}: {method}");
            }
            assert!(!offers(&hello, "send.discard"), "{place}");
            for method in WITHDRAWN {
                assert_eq!(offers(&hello, method), !takes, "{place}: {method}");
            }
            let made = shell.chrome("vault.import", import());
            if made["result"].is_null() {
                shell.opens();
            }
            // Served with it, unknown without, as before the switch.
            let list = shell.call("chrome", "send.list", json!({}));
            match takes {
                true => assert_eq!(list["result"]["payments"], json!([]), "{list}"),
                false => assert_eq!(code(&list), "unknown_method", "{place}: {list}"),
            }
            let commit = shell.call("shell", "intents.commit", json!({}));
            assert_eq!(
                code(&commit) == "unknown_method",
                takes,
                "{place}: {commit}"
            );
            assert_eq!(shell.close(), End::Closed);
        }
    });
}

/// Under the switch the core refuses main what it now does itself: the
/// journal's writes, a transaction's signature, and the rows of the payments
/// it sends (Q35). What acts is main's alone; a resend and a closing spend
/// the user's token, bound to the payment as the journal has it (Q33); and
/// nothing is given up (Q32).
#[test]
fn what_the_switch_refuses_main() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        for method in WITHDRAWN {
            for caller in ["shell", "chrome"] {
                let refused = payer.shell.call(caller, method, json!({}));
                assert_eq!(code(&refused), "unknown_method", "{caller} {method}");
            }
        }
        for method in [
            "send.start",
            "send.again",
            "send.replace",
            "send.close",
            "send.withdraw_origin",
        ] {
            let refused = payer.shell.call("chrome", method, json!({}));
            assert_eq!(code(&refused), "forbidden", "{method}");
        }
        let discard = payer.shell.call("shell", "send.discard", json!({}));
        assert_eq!(code(&discard), "unknown_method", "{discard}");
        // A payment held, which never left.
        payer.broadcasts = VecDeque::from([unsent()]);
        let first = payer.sends(&coins(5));
        let intent = first["error"]["data"]["intent_id"].clone();
        let held = payer.held_payments();
        assert_eq!(held[0]["may"], json!(["again"]), "{held:?}");
        // A resend and a closing take the user's token.
        for (method, params) in [
            ("send.again", json!({ "intent_id": intent })),
            ("send.close", json!({ "intent_id": intent, "block": 1 })),
        ] {
            let refused = payer.shell.call("shell", method, params);
            assert_eq!(code(&refused), "invalid_argument", "{method}: {refused}");
        }
        // An empty one is given, not missing: the resend is offered, and its
        // token refused.
        let empty = payer.shell.call(
            "shell",
            "send.again",
            json!({ "intent_id": intent, "token": "" }),
        );
        assert_eq!(code(&empty), "not_authorized", "{empty}");
        assert_eq!(empty["error"]["data"]["reason"], "no_token", "{empty}");
        // One for anything else is spent, and refused: nothing goes out.
        let resend = |payer: &mut Payer, hash: &Value, nonce: &str| {
            let payload = json!({
                "intent_id": intent, "chain_id": "100", "sender": WALLET, "nonce": nonce,
                "hash": hash,
            });
            payer.issues(json!({ "kind": "intent-resend", "payload": payload }))
        };
        let hash = held[0]["hash"].clone();
        let other = json!(format!("0x{}", "11".repeat(32)));
        let tokens = [
            payer.confirms(0, &coins(5)),
            resend(&mut payer, &other, "7"),
            resend(&mut payer, &hash, "8"),
        ];
        let tried = payer.sent().len();
        for token in tokens {
            let params = json!({ "intent_id": intent, "token": token });
            let refused = payer.call("send.again", params.clone());
            assert_eq!(code(&refused), "not_authorized", "{refused}");
            let burnt = payer.call("send.again", params);
            assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        }
        assert_eq!(payer.sent().len(), tried);
        // The user's, once.
        let token = resend(&mut payer, &hash, "7");
        let params = json!({ "intent_id": intent, "token": token });
        payer.broadcasts = VecDeque::from([accepts()]);
        let again = payer.call("send.again", params.clone());
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        let twice = payer.call("send.again", params);
        assert_eq!(code(&twice), "not_authorized", "{twice}");
        // Main writes no row of a payment the core sends.
        let rows = payer.history();
        let id = rows[0]["id"].clone();
        assert_eq!(rows[0]["metadata"]["intentId"], intent);
        for (method, params) in [
            (
                "payments.append",
                json!({ "entry": {
                    "kind": "wallet-send", "chainId": 100, "amount": "1",
                    "metadata": { "intentId": intent },
                } }),
            ),
            (
                "payments.update",
                json!({ "id": id, "patch": { "status": "failed" } }),
            ),
            (
                "payments.mark_confirmed",
                json!({ "id": id, "receipt": { "gasUsed": "1" } }),
            ),
            (
                "payments.mark_failed",
                json!({ "id": id, "info": { "reason": "no" } }),
            ),
            ("payments.mark_dropped", json!({ "id": id })),
            (
                "payments.set_dropped_seen",
                json!({ "id": id, "seen_at": 1 }),
            ),
        ] {
            let refused = payer.call(method, params);
            assert_eq!(code(&refused), "forbidden", "{method}: {refused}");
        }
        assert_eq!(payer.history(), rows);
        // An x402 row, or a phone's, names no intent, and stays main's.
        let entry = json!({ "kind": "x402", "chainId": 100, "amount": "1", "metadata": {} });
        let x402 = payer.call("payments.append", json!({ "entry": entry }));
        let x402 = x402["result"]["payment"]["id"].clone();
        let patch = json!({ "status": "settled" });
        let settled = payer.call("payments.update", json!({ "id": x402, "patch": patch }));
        assert_eq!(
            settled["result"]["payment"]["status"], "settled",
            "{settled}"
        );
        let patch = json!({ "metadata": { "intentId": intent } });
        let named = payer.call("payments.update", json!({ "id": x402, "patch": patch }));
        assert_eq!(code(&named), "forbidden", "{named}");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Main's watchdog, or the OS, can kill desktop's core anywhere in a send.
/// Its next start finds what the journal has: nothing before the commit,
/// and after the handoff a payment that may be out, which goes out again
/// with the bytes signed then, and whose nonce nothing else gets.
#[test]
fn a_core_killed_in_a_send_loses_no_payment() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.holds("eth_getTransactionCount");
        payer.starts(0, &coins(5));
        payer.holding(1);
        let Payer { shell, .. } = payer;
        shell.killed();
        assert!(journal(root.path()).is_empty());
        let mut payer = Payer::over(root.path());
        payer.opens();
        assert!(payer.held_payments().is_empty());
        payer.holds("eth_sendRawTransaction");
        payer.starts(0, &coins(6));
        payer.holding(1);
        let raw = params_of(&payer.held[0])[0].clone();
        let Payer { shell, .. } = payer;
        shell.killed();
        let kinds: Vec<Value> = journal(root.path())
            .iter()
            .map(|line| line["type"].clone())
            .collect();
        assert_eq!(kinds, ["commit", "handoff"]);
        let mut payer = Payer::over(root.path());
        payer.opens();
        let held = payer.held_payments();
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(
            (&held[0]["attention"], &held[0]["nonce"], &held[0]["may"]),
            (&json!("pending"), &json!(7), &json!(["again", "replace"]))
        );
        let again = payer.call("send.again", json!({ "intent_id": held[0]["intent_id"] }));
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        assert_eq!(payer.sent(), [raw.as_str().unwrap()]);
        let next = payer.sends(&coins(7));
        assert_eq!(next["result"]["nonce"], 8, "{next}");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Killed between the two writes of step 5 (design 0022): the payment is
/// committed and synced, and never handed over. The next start lists it as
/// never sent, its nonce stays taken, and the bytes signed then are what goes
/// out when it is sent again.
#[test]
fn a_core_killed_between_the_commit_and_the_handoff() {
    const COMMITTED: &str = "FREEDOM_CORED_TEST_SEND_COMMITTED";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let marker = root.path().join("committed");
        let env = [(COMMITTED, marker.as_os_str())];
        let name = "desktop_sends::a_core_killed_between_the_commit_and_the_handoff";
        if !in_child(name, &env) {
            return;
        }
        let marker = std::path::PathBuf::from(std::env::var_os(COMMITTED).unwrap());
        let mut payer = Payer::new(root.path());
        payer.holds("eth_getTransactionCount");
        payer.starts(0, &coins(5));
        payer.holding(1);
        payer.lets_go();
        wait_for("the commit", || marker.exists());
        let lines = journal(root.path());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["type"], "commit");
        let raw = lines[0]["raw"].as_str().unwrap().to_owned();
        let Payer { shell, .. } = payer;
        shell.killed();
        assert_eq!(journal(root.path()).len(), 1);
        let mut payer = Payer::over(root.path());
        payer.opens();
        let held = payer.held_payments();
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(
            (&held[0]["attention"], &held[0]["nonce"], &held[0]["may"]),
            (&json!("not-sent"), &json!(7), &json!(["again"]))
        );
        assert_eq!(held[0]["hash"], json!(hash_of(&raw)));
        let next = payer.sends(&coins(6));
        assert_eq!(next["result"]["nonce"], 8, "{next}");
        let again = payer.call("send.again", json!({ "intent_id": held[0]["intent_id"] }));
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        let sent = payer.sent();
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[1], raw);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A desktop resends a payment's latest transaction, with the user's yes to
/// it (design 0025, Q33), as the reference's Payments waiting does: a yes
/// given before a replacement, or to another payment, sends nothing, nor
/// does one given twice, and no earlier transaction goes out again.
#[test]
fn a_resend_is_of_the_latest_transaction_the_user_saw() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        let busy = || refuses(-32603, "busy");
        payer.broadcasts = VecDeque::from([busy()]);
        let first = payer.sends(&coins(5));
        let intent = first["result"]["intent_id"].clone();
        payer.broadcasts = VecDeque::from([busy()]);
        let other = payer.sends(&coins(6))["result"]["intent_id"].clone();
        let resend = |payer: &mut Payer, intent: &Value, nonce: u64, hash: &Value| {
            let payload = json!({
                "intent_id": intent, "chain_id": "100", "sender": WALLET,
                "nonce": nonce.to_string(), "hash": hash,
            });
            payer.issues(json!({ "kind": "intent-resend", "payload": payload }))
        };
        let held = payer.held_payments();
        let (seen, others) = (held[0]["hash"].clone(), held[1]["hash"].clone());
        let before = resend(&mut payer, &intent, 7, &seen);
        // Replaced between the prompt and the turn.
        let fees = json!({
            "max_fee_per_gas": (78 * GWEI).to_string(),
            "max_priority_fee_per_gas": (3 * GWEI).to_string(),
        });
        let token = payer.issues(json!({
            "kind": "intent-replace", "fee_ack": true,
            "payload": { "intent_id": intent, "fees": fees },
        }));
        payer.broadcasts = VecDeque::from([busy()]);
        let params = json!({ "intent_id": intent, "fees": fees, "token": token });
        let replaced = payer.call("send.replace", params);
        let latest = replaced["result"]["hash"].clone();
        assert!(latest.is_string() && latest != seen, "{replaced}");
        let tried = payer.sent().len();
        let stale = payer.call(
            "send.again",
            json!({ "intent_id": intent, "token": before }),
        );
        assert_eq!(stale["error"]["data"]["reason"], "mismatch", "{stale}");
        // An earlier transaction isn't offered, whatever the token.
        let token = resend(&mut payer, &intent, 7, &latest);
        let params = json!({ "intent_id": intent, "hash": seen, "token": token });
        let older = payer.call("send.again", params);
        assert_eq!(
            older["error"]["data"]["code"], "SEND_NOT_OFFERED",
            "{older}"
        );
        // A yes to another payment.
        let token = resend(&mut payer, &other, 8, &others);
        let wrong = payer.call("send.again", json!({ "intent_id": intent, "token": token }));
        assert_eq!(wrong["error"]["data"]["reason"], "mismatch", "{wrong}");
        assert_eq!(payer.sent().len(), tried);
        // The user's yes to the latest, once.
        let token = resend(&mut payer, &intent, 7, &latest);
        let params = json!({ "intent_id": intent, "hash": latest, "token": token });
        payer.broadcasts = VecDeque::from([accepts()]);
        let again = payer.call("send.again", params.clone());
        assert_eq!(again["result"]["hash"], latest, "{again}");
        let replay = payer.call("send.again", params);
        assert_eq!(
            replay["error"]["data"]["reason"], "unknown_token",
            "{replay}"
        );
        let sent = payer.sent();
        assert_eq!(sent.len(), tried + 1);
        assert_eq!(json!(hash_of(&sent[tried])), latest);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// `vectors/sends-desktop.json`'s rows: each of desktop's callers' payment,
/// and the history row main's `tx-recorder.js` writes for it today.
pub(super) fn the_references_rows() -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sends-desktop.json");
    let mut vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    std::mem::take(vectors["rows"].as_array_mut().unwrap())
}

/// The members of a row's metadata that the core writes itself (design
/// 0025, "The row"). The reference's others are main's display members.
pub(super) const OWN: [&str; 5] = [
    "intentId",
    "outcome",
    "safeAddress",
    "safeTxHash",
    "executor",
];

/// The Safe that the reference's executions and its deployment are of
/// (`vectors/generator/sends-desktop.js`).
pub(super) const SAFE: &str = "0x5a5A5a5a5A5a5a5a5a5A5a5A5A5a5a5A5A5A5A5A";

/// A text in lowercase, if it is an address: the core checksums every one,
/// where the reference wrote some as it was given them (design 0025, "The
/// row", the third difference).
fn lowered(value: &Value) -> Value {
    match value.as_str() {
        Some(text) if text.len() == 42 && text.starts_with("0x") => json!(text.to_lowercase()),
        _ => value.clone(),
    }
}

/// `ours` is `theirs`, a row of the reference's, in every member that says
/// what the payment is, and has `metadata`. Its hash is the one the core
/// sent, where the reference's scripted send answered another.
pub(super) fn is_the_references(ours: &Value, theirs: &Value, metadata: &Value, place: &str) {
    for name in [
        "kind",
        "chainId",
        "fromAddress",
        "toAddress",
        "asset",
        "amount",
        "origin",
    ] {
        assert_eq!(
            lowered(&ours[name]),
            lowered(&theirs[name]),
            "{place}: {name}"
        );
    }
    for name in ["fromAddress", "toAddress", "asset"] {
        if let Some(address) = ours[name].as_str() {
            let parsed = fc_evm::parse_address(address).unwrap();
            assert_eq!(
                address,
                fc_evm::checksum_address(&parsed),
                "{place}: {name}"
            );
        }
    }
    assert_eq!(&ours["metadata"], metadata, "{place}");
}

/// The reference's row's metadata as the core writes it, for the payment
/// `intent`: main's display members, or none of them where `display` is
/// false, and never `erc20Method` (the fourth difference).
pub(super) fn their_metadata(theirs: &Value, intent: &Value, display: bool) -> Value {
    let mut metadata = theirs["metadata"].as_object().unwrap().clone();
    metadata.retain(|name, _| name != "erc20Method" && (display || OWN.contains(&name.as_str())));
    metadata.insert("intentId".to_owned(), intent.clone());
    Value::Object(metadata)
}

/// What main's `send.start` says of a reference's payment (design 0025,
/// "The paths"): its journal's kind and origin, and its row's display
/// members.
pub(super) fn row_of(case: &Value) -> Value {
    let mut row = json!({ "kind": case["journal"]["kind"] });
    if case["journal"]["origin"].is_string() {
        row["origin"] = case["journal"]["origin"].clone();
    }
    let mut display = case["row"]["metadata"].as_object().unwrap().clone();
    display.retain(|name, _| !OWN.contains(&name.as_str()));
    if !display.is_empty() {
        row["metadata"] = Value::Object(display);
    }
    row
}

/// A reference's payment as `sign.transaction` takes it, without a nonce.
pub(super) fn transaction_of(case: &Value) -> Value {
    let tx = &case["tx"];
    let mut ours = coins(0);
    ours["gas_limit"] = json!("90000");
    for name in ["to", "value", "data"] {
        ours[name] = tx[name].clone();
    }
    ours
}

/// The wallet's own sends, the agent's transfer and a domain step, as main
/// asks for each from DSK-7 with its `row` (design 0025, "The paths"): the
/// core's rows are those `tx-recorder.js` writes for them today, but for the
/// design's differences ("The row"). Their journal lines carry the same kind
/// and origin.
#[test]
fn the_references_rows_are_the_cores() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        let cases = the_references_rows();
        let senders = ["wallet", "agent", "domain"];
        let cases: Vec<&Value> = cases
            .iter()
            .filter(|case| senders.contains(&case["caller"].as_str().unwrap()))
            .collect();
        assert_eq!(cases.len(), 4);
        for case in cases {
            let place = case["id"].as_str().unwrap();
            let tx = transaction_of(case);
            let token = payer.confirms(0, &tx);
            let params = json!({
                "account": 0, "expect": { "address": WALLET, "kind": "vault" },
                "tx": tx, "token": token, "row": row_of(case),
            });
            let sent = payer.call("send.start", params);
            let (intent, hash) = (&sent["result"]["intent_id"], &sent["result"]["hash"]);
            assert_eq!(sent["result"]["outcome"], "sent", "{place}: {sent}");
            let rows = payer.history();
            let ours = &rows[0];
            assert_eq!(&ours["txHash"], hash, "{place}");
            let theirs = &case["row"];
            is_the_references(ours, theirs, &their_metadata(theirs, intent, true), place);
            let commit = payer
                .journal()
                .into_iter()
                .rev()
                .find(|line| line["type"] == "commit");
            let context = &commit.unwrap()["context"];
            for name in ["kind", "origin"] {
                assert_eq!(context[name], case["journal"][name], "{place}: {name}");
            }
        }
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// `send.start`'s `row` is main's word for what the journal and the row
/// don't read from the payment itself, within bounds (design 0025,
/// "Methods and protocol"): a kind of two, an origin of at most 2048
/// characters, and display members of at most 4 KiB that may not set the
/// core's own. Anything else is refused before the account's turn, its
/// token burnt, and nothing written or sent. A key is never main's to name.
#[test]
fn each_bound_of_a_row_is_refused() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        let start = |payer: &mut Payer, row: Option<Value>, more: Option<(&str, Value)>| {
            let token = payer.confirms(0, &coins(5));
            let mut params = json!({
                "account": 0, "expect": { "address": WALLET, "kind": "vault" },
                "tx": coins(5), "token": token,
            });
            if let Some(row) = row {
                params["row"] = row;
            }
            if let Some((name, value)) = more {
                params[name] = value;
            }
            (payer.call("send.start", params.clone()), params)
        };
        let astral = "\u{1F510}".repeat(1025);
        let mut refused = vec![
            json!("wallet-send"),
            json!(null),
            json!({ "key": "safe-exec:100:0x11" }),
            json!({ "kind": "wallet-send", "intentKey": "order-1" }),
            json!({ "origin": "https://shop.example", "asset": null }),
        ];
        for kind in [
            json!("safe-send"),
            json!("safe-deploy"),
            json!("x402"),
            json!("Wallet-send"),
            json!(""),
            json!(5),
            json!(null),
        ] {
            refused.push(json!({ "kind": kind }));
        }
        for origin in [
            json!(""),
            json!(5),
            json!(null),
            json!("a".repeat(2049)),
            json!(astral),
        ] {
            refused.push(json!({ "origin": origin }));
        }
        for metadata in [json!([]), json!("source"), json!(null), json!(5)] {
            refused.push(json!({ "metadata": metadata }));
        }
        for own in [
            "intentId",
            "outcome",
            "finality",
            "phoneCheck",
            "safeAddress",
            "safeTxHash",
            "executor",
            "symbol",
            "decimals",
        ] {
            refused.push(json!({ "metadata": { "source": "agent", own: "main's" } }));
        }
        // 4097 bytes of JSON; and 4,407 as the history keeps it, where
        // `1e20` is 21 digits, though serde writes it in 4.
        refused.push(json!({ "metadata": { "note": "x".repeat(4086) } }));
        refused.push(json!({ "metadata": { "n": vec![1e20; 200] } }));
        // Nested past what params may be, which refuses them whole: the
        // token is burnt all the same.
        let mut deep = json!("x".repeat(4096));
        for _ in 0..130 {
            deep = json!([deep]);
        }
        refused.push(json!({ "metadata": { "note": deep } }));
        let mut tried = Vec::new();
        for row in refused {
            let (answer, params) = start(&mut payer, Some(row.clone()), None);
            assert_eq!(code(&answer), "invalid_argument", "{row}: {answer}");
            tried.push(params);
        }
        // Nor may `send.start` name a key, which is never main's (a Safe
        // step's token binds it), or ask for a look, until DSK-5b.
        for more in [
            ("key", json!("safe-deploy:100:0x11")),
            ("look", json!(true)),
        ] {
            let (answer, params) = start(&mut payer, None, Some(more));
            assert_eq!(code(&answer), "invalid_argument", "{answer}");
            tried.push(params);
        }
        // Each token was burnt, and nothing was written or sent.
        for params in tried {
            let mut params = params;
            params.as_object_mut().unwrap().remove("row");
            params.as_object_mut().unwrap().remove("key");
            params.as_object_mut().unwrap().remove("look");
            let burnt = payer.call("send.start", params);
            assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        }
        assert!(payer.journal().is_empty());
        assert!(payer.sent().is_empty());
        assert!(payer.history().is_empty());
        // The bounds themselves are taken: 2048 UTF-16 units, 4096 bytes.
        let origin = format!("{}{}", "\u{e9}".repeat(2046), "\u{1F510}");
        let metadata = json!({ "note": "x".repeat(4085) });
        assert_eq!(metadata.to_string().len(), 4096);
        let row = json!({ "kind": "dapp-send", "origin": origin, "metadata": metadata });
        let (sent, _) = start(&mut payer, Some(row), None);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        let commit = &payer.journal()[0];
        assert_eq!(commit["context"]["origin"], json!(origin));
        assert_eq!(commit["context"]["kind"], "dapp-send");
        let rows = payer.history();
        assert_eq!(rows[0]["origin"], json!(origin));
        assert_eq!(rows[0]["kind"], "dapp-send");
        assert_eq!(rows[0]["metadata"]["note"], metadata["note"]);
        // An empty row is 0022's payment.
        let (sent, _) = start(&mut payer, Some(json!({})), None);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        let commit = payer
            .journal()
            .into_iter()
            .rev()
            .find(|line| line["type"] == "commit");
        let context = &commit.unwrap()["context"];
        assert_eq!(
            (&context["kind"], &context["origin"]),
            (&json!("wallet-send"), &Value::Null)
        );
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// An app's payment has 0022's kind and no origin: `row` is desktop's alone,
/// and unknown to an app's `send.start`.
#[test]
fn an_apps_payment_has_no_row() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    let token = payer.confirms(0, &coins(5));
    let params = json!({
        "account": 0, "expect": { "address": WALLET, "kind": "vault" },
        "tx": coins(5), "token": token, "row": { "kind": "wallet-send" },
    });
    let refused = payer.call("send.start", params);
    assert_eq!(code(&refused), "invalid_argument", "{refused}");
    assert!(payer.journal().is_empty());
    assert_eq!(payer.shell.close(), End::Closed);
}

/// `send.start`'s params as text, with `token` at their top as `tokens`
/// give it, each a member's text (`"token":"…"`, or an escaped name), and
/// `more` members: a frame no `Value` holds. Its answer.
fn starts_as_text(payer: &mut Payer, tokens: &[String], more: &str) -> Value {
    payer.shell.id += 1;
    let id = payer.shell.id;
    let mut members = vec![
        r#""account":0"#.to_owned(),
        format!(r#""expect":{{"address":"{WALLET}","kind":"vault"}}"#),
        format!(r#""tx":{}"#, coins(5)),
    ];
    members.extend(tokens.iter().cloned());
    if !more.is_empty() {
        members.push(more.to_owned());
    }
    let params = members.join(",");
    payer.shell.send_text(&format!(
        r#"{{"type":"request","id":{id},"method":"send.start","params":{{{params}}},"context":{{"caller":"shell"}}}}"#
    ));
    payer.answer(id)
}

/// A token is burnt at its first presentation, every one that comes at the
/// top of the params, however `send.start` ends before its turn: params
/// with `token` twice (once under an escaped name) are refused whole,
/// whether or not they would pass otherwise or parse at all, and neither
/// token sends anything after. A `token` deeper in them is no token.
#[test]
fn every_token_presented_is_burnt() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        let mut deep = json!("x".repeat(4096));
        for _ in 0..130 {
            deep = json!([deep]);
        }
        let big = json!({ "metadata": { "note": "x".repeat(4086) } });
        for more in [
            String::new(),
            format!(r#""row":{big}"#),
            format!(r#""row":{{"metadata":{{"note":{deep}}}}}"#),
        ] {
            let first = payer.confirms(0, &coins(5));
            let last = payer.confirms(0, &coins(5));
            let tokens = [
                format!(r#""token":"{first}""#),
                format!(r#""token":"{last}""#),
            ];
            let refused = starts_as_text(&mut payer, &tokens, &more);
            assert_eq!(code(&refused), "invalid_argument", "{more:.40}: {refused}");
            for token in [&first, &last] {
                let params = json!({
                    "account": 0, "expect": { "address": WALLET, "kind": "vault" },
                    "tx": coins(5), "token": token,
                });
                let burnt = payer.call("send.start", params);
                assert_eq!(
                    burnt["error"]["data"]["reason"], "unknown_token",
                    "{more:.40}: {burnt}"
                );
            }
        }
        // A `token` of any other value, before the string one or after it,
        // each under the other name: refused, and the string burnt.
        for other in ["null", "true", "7", r#"["k"]"#, r#"{"token":"k"}"#] {
            for first in [true, false] {
                let token = payer.confirms(0, &coins(5));
                let names = match first {
                    true => ["token", "\\u0074oken"],
                    false => ["\\u0074oken", "token"],
                };
                let mut tokens = [
                    format!(r#""{}":{other}"#, names[0]),
                    format!(r#""{}":"{token}""#, names[1]),
                ];
                if !first {
                    tokens.reverse();
                }
                let refused = starts_as_text(&mut payer, &tokens, "");
                assert_eq!(code(&refused), "invalid_argument", "{tokens:?}: {refused}");
                let params = json!({
                    "account": 0, "expect": { "address": WALLET, "kind": "vault" },
                    "tx": coins(5), "token": token,
                });
                let burnt = payer.call("send.start", params);
                assert_eq!(
                    burnt["error"]["data"]["reason"], "unknown_token",
                    "{tokens:?}: {burnt}"
                );
            }
        }
        assert!(payer.journal().is_empty());
        assert!(payer.sent().is_empty());
        // One token, and another named so in the row's metadata: sent.
        let token = payer.confirms(0, &coins(5));
        let tokens = [format!(r#""token":"{token}""#)];
        let row = r#""row":{"metadata":{"token":"mains-note"}}"#;
        let sent = starts_as_text(&mut payer, &tokens, row);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(payer.history()[0]["metadata"]["token"], "mains-note");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Main's display members wait for the payment's first row however long
/// that takes in this start: a payment that never left has none, and its
/// resend's row has them (design 0025, "The row").
#[test]
fn a_resend_writes_mains_display_members() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let token = payer.confirms(0, &coins(5));
        let display = json!({ "source": "agent", "assetSymbol": "xDAI" });
        let params = json!({
            "account": 0, "expect": { "address": WALLET, "kind": "vault" },
            "tx": coins(5), "token": token,
            "row": { "origin": "freedom-agent", "metadata": display },
        });
        let unsent = payer.call("send.start", params);
        assert_eq!(reason_of(&unsent), ["not_sent", "provider"], "{unsent}");
        assert!(payer.history().is_empty());
        let intent = unsent["error"]["data"]["intent_id"].clone();
        payer.broadcasts = VecDeque::from([accepts()]);
        let again = payer.call("send.again", json!({ "intent_id": intent }));
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        let row = &payer.history()[0];
        assert_eq!(row["origin"], "freedom-agent");
        for name in ["source", "assetSymbol"] {
            assert_eq!(row["metadata"][name], display[name], "{row}");
        }
        assert_eq!(row["metadata"]["intentId"], intent);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

fn reason_of(answer: &Value) -> [&str; 2] {
    let data = &answer["error"]["data"];
    [
        data["outcome"].as_str().unwrap_or(""),
        data["reason"].as_str().unwrap_or(""),
    ]
}
