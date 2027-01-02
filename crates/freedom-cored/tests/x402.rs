//! Design 0012's x402 payments through the real binary (X402-1):
//! `x402.authorize` and `x402.settle`, answering `not_moved` until `x402` is
//! in `grant_moved`; a token paying exactly the tab, detection, entry,
//! account and grant it binds; a cap charged before its signature, one of
//! two concurrent charges signed, `withheld` giving it back; no cap in
//! custody or for an unattributed request, expired, or behind a clock set
//! back; one cap per seller; the asset's case; a failed charge write
//! signing nothing; and each payload signed by the account it names. For a
//! Ledger or phone account (core #392): the typed data handed out with no
//! key used, the device's signature checked against the account, a wrong
//! one refused with its charge given back; and `x402.update`, which only
//! narrows a cap.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// Account 0 of the abandon mnemonic (keys.json); account 1's differs.
const ACCOUNT_0: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
/// Ethereum's EURC, which the x402 client's default assets lacked.
const EURC: &str = "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c";
/// An asset on Base in neither the client's default assets nor the
/// wallet's token list.
const OTHER_ASSET: &str = "0x1111111111111111111111111111111111111111";
const PAY_TO: &str = "0x209693bc6afc0c5328ba36faf03c514ef312287c";
const SELLER: &str = "https://paid.example";

fn shell() -> Value {
    json!({ "caller": "shell" })
}

fn call_as(core: &mut Core, id: &mut u64, context: &Value, method: &str, params: Value) -> Value {
    *id += 1;
    core.send(&json!({
        "type": "request", "id": *id, "method": method, "params": params, "context": context,
    }));
    core.response(*id)
}

fn call(core: &mut Core, id: &mut u64, method: &str, params: Value) -> Value {
    call_as(core, id, &shell(), method, params)
}

fn result(reply: &Value) -> &Value {
    assert!(reply["result"].is_object(), "{reply}");
    &reply["result"]
}

fn refused(reply: &Value, code: &str, reason: Option<&str>) {
    assert_eq!(reply["error"]["code"], code, "{reply}");
    if let Some(reason) = reason {
        assert_eq!(reply["error"]["data"]["reason"], reason, "{reply}");
    }
}

fn start(root: &Path, moved: &[&'static str], env: &[(&str, &str)]) -> Core {
    let mut core = spawn_env(
        "serve",
        &root.join("identity"),
        &root.join("locks"),
        &[],
        env,
    );
    std::fs::create_dir_all(&core.grant_root).unwrap();
    core.grant_moved = moved.to_vec();
    assert_eq!(core.hello()["result"]["protocol"], 2);
    core
}

fn unlock(core: &mut Core, id: &mut u64) {
    let imported = call(
        core,
        id,
        "vault.import",
        json!({ "password_b64": STANDARD.encode("testpass1"), "mnemonic_b64": STANDARD.encode(ABANDON) }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    assert_eq!(core.event()["event"], "vault.unlocked");
}

fn entry(asset: &str, amount: &str) -> Value {
    json!({
        "scheme": "exact", "network": "eip155:8453", "amount": amount, "asset": asset,
        "payTo": PAY_TO, "maxTimeoutSeconds": 60, "extra": { "name": "USD Coin", "version": "2" },
    })
}

fn requirements(accepts: Vec<Value>) -> Value {
    json!({
        "x402Version": 2,
        "resource": { "url": format!("{SELLER}/article"), "description": "An article" },
        "accepts": accepts,
    })
}

fn detection(tab: u64, url: &str) -> Value {
    json!({ "tab": tab, "id": format!("d{tab}"), "url": url })
}

/// An `x402-payment` token for `account`, the detection, the entry and the
/// grant (main's, under `shell`, from APS-5).
fn token(
    core: &mut Core,
    id: &mut u64,
    account: u32,
    detection: &Value,
    index: usize,
    accept: &Value,
    grant: Option<Value>,
) -> String {
    let mut payload = json!({ "detection": detection, "accept_index": index, "accept": accept });
    if let Some(grant) = grant {
        payload["grant"] = grant;
    }
    let reply = call(
        core,
        id,
        "approval.issue",
        json!({ "kind": "x402-payment", "account": account, "payload": payload }),
    );
    result(&reply)["token"].as_str().unwrap().to_owned()
}

#[allow(clippy::too_many_arguments)]
fn pay_with_token(
    core: &mut Core,
    id: &mut u64,
    token: &str,
    account: u32,
    detection: &Value,
    requirements: &Value,
    index: usize,
    grant: Option<Value>,
) -> Value {
    let mut params = json!({
        "account": account, "detection": detection, "requirements": requirements,
        "accept_index": index, "authorization": { "token": token },
    });
    if let Some(grant) = grant {
        params["grant"] = grant;
    }
    call(core, id, "x402.authorize", params)
}

fn cap_params(detection: &Value, requirements: &Value, agent: bool, attributable: bool) -> Value {
    json!({
        "account": 0, "detection": detection, "requirements": requirements,
        "authorization": { "cap": { "agent": agent, "attributable": attributable } },
    })
}

fn pay_with_cap(core: &mut Core, id: &mut u64, detection: &Value, requirements: &Value) -> Value {
    call(
        core,
        id,
        "x402.authorize",
        cap_params(detection, requirements, false, true),
    )
}

fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hex(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("0x").unwrap();
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
        .collect()
}

/// The payload's EIP-3009 authorization, checked: signed by `from` over its
/// own fields, for the entry (its chain, asset and EIP-712 name and
/// version), with the wall clock's window.
fn check_payload(payload: &Value, from: &str, accept: &Value) {
    assert_eq!(payload["x402Version"], 2);
    assert_eq!(&payload["accepted"], accept);
    let authorization = &payload["payload"]["authorization"];
    assert_eq!(authorization["from"], from);
    assert_eq!(authorization["value"], accept["amount"]);
    assert_eq!(authorization["validAfter"], "0");
    let before: u64 = authorization["validBefore"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(before.abs_diff(now_s() + 60) <= 5, "{before}");
    let chain: u64 = accept["network"]
        .as_str()
        .unwrap()
        .strip_prefix("eip155:")
        .unwrap()
        .parse()
        .unwrap();
    let asset = accept["asset"].as_str().unwrap().to_lowercase();
    let domain = json!({
        "name": accept["extra"]["name"], "version": accept["extra"]["version"], "chainId": chain,
        "verifyingContract": fc_evm::checksum_address(&fc_evm::parse_address(&asset).unwrap()),
    });
    let types = json!({ "TransferWithAuthorization": [
        { "name": "from", "type": "address" }, { "name": "to", "type": "address" },
        { "name": "value", "type": "uint256" }, { "name": "validAfter", "type": "uint256" },
        { "name": "validBefore", "type": "uint256" }, { "name": "nonce", "type": "bytes32" },
    ] });
    let digest = fc_evm::typed_data_hash(&domain, &types, authorization).unwrap();
    let signature: [u8; 65] = hex(payload["payload"]["signature"].as_str().unwrap())
        .try_into()
        .unwrap();
    let signer = fc_evm::recover_address(&digest, &signature).unwrap();
    assert_eq!(fc_evm::checksum_address(&signer), from);
}

fn file(core: &Core) -> Option<String> {
    std::fs::read_to_string(core.grant_root.join("x402-permissions.json")).ok()
}

fn caps(core: &Core) -> Value {
    file(core).map_or(json!({}), |text| serde_json::from_str(&text).unwrap())
}

fn changed(core: &mut Core, id: &mut u64) -> Vec<Value> {
    let _ = call_as(
        core,
        id,
        &json!({ "caller": "chrome" }),
        "vault.status",
        json!({}),
    );
    std::mem::take(&mut core.events)
        .into_iter()
        .map(|event| event["data"].clone())
        .collect()
}

/// How many digests `x402.authorize` has gone to sign, from the
/// `FREEDOM_CORED_TEST_X402_SIGN_MARKER` file (none yet if it's missing).
fn signs(marker: &Path) -> usize {
    std::fs::read_to_string(marker)
        .map(|text| text.lines().filter(|line| *line == "sign").count())
        .unwrap_or(0)
}

fn key_of(asset: &str) -> String {
    format!("8453:{}", asset.to_lowercase())
}

/// Until `x402` is in `grant_moved`, both methods answer `not_moved` and
/// change nothing; the presented token is burnt all the same. Only main
/// (`shell`) reaches them.
#[test]
fn before_the_move_nothing_is_paid() {
    let root = tempfile::tempdir().unwrap();
    let mut core = start(root.path(), &["dapp", "swarm", "radicle"], &[]);
    let mut id = 10;
    unlock(&mut core, &mut id);
    let accept = entry(USDC, "10000");
    let reqs = requirements(vec![accept.clone()]);
    let tab = detection(1, &format!("{SELLER}/article"));
    let t = token(&mut core, &mut id, 0, &tab, 0, &accept, None);
    let reply = pay_with_token(&mut core, &mut id, &t, 0, &tab, &reqs, 0, None);
    refused(&reply, "not_moved", None);
    assert_eq!(reply["error"]["data"]["store"], "x402");
    refused(
        &pay_with_cap(&mut core, &mut id, &tab, &reqs),
        "not_moved",
        None,
    );
    let settle = call(
        &mut core,
        &mut id,
        "x402.settle",
        json!({ "reservation": "00", "outcome": "withheld" }),
    );
    refused(&settle, "not_moved", None);
    let revoke = call(
        &mut core,
        &mut id,
        "approval.revoke",
        json!({ "store": "x402", "key": SELLER, "what": "grant" }),
    );
    refused(&revoke, "not_moved", None);
    for caller in [shell(), json!({ "caller": "chrome" })] {
        let update = call_as(
            &mut core,
            &mut id,
            &caller,
            "x402.update",
            json!({ "key": SELLER, "cap": { "chain_id": 8453, "asset": USDC }, "cap_amount": "1" }),
        );
        refused(&update, "not_moved", None);
    }
    assert!(
        std::fs::read_dir(&core.grant_root)
            .unwrap()
            .next()
            .is_none()
    );
    assert!(changed(&mut core, &mut id).is_empty());
    // The token went with its presentation.
    let again = call(
        &mut core,
        &mut id,
        "approval.discard",
        json!({ "token": t }),
    );
    assert!(again["result"].is_object());
    for caller in [
        json!({ "caller": "chrome" }),
        json!({ "caller": "page", "page": {
        "origin": SELLER, "top_origin": SELLER, "frame": 1, "navigation": 1, "agent": false } }),
    ] {
        for method in ["x402.authorize", "x402.settle"] {
            let reply = call_as(&mut core, &mut id, &caller, method, json!({}));
            refused(&reply, "forbidden", None);
        }
    }
    let page = json!({ "caller": "page", "page": {
        "origin": SELLER, "top_origin": SELLER, "frame": 1, "navigation": 1, "agent": false } });
    refused(
        &call_as(&mut core, &mut id, &page, "x402.update", json!({})),
        "forbidden",
        None,
    );
}

/// A token pays exactly what it binds: another tab, another entry, another
/// account or another grant is a mismatch, which burns it; the grant it
/// binds is written as bound, after the signature, and the payment charged
/// to it.
#[test]
fn a_token_pays_what_it_binds() {
    let root = tempfile::tempdir().unwrap();
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    unlock(&mut core, &mut id);
    let first = entry(USDC, "10000");
    let second = json!({
        "scheme": "exact", "network": "eip155:1", "amount": "10000",
        "asset": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "payTo": PAY_TO,
        "maxTimeoutSeconds": 60, "extra": { "name": "USD Coin", "version": "2" },
    });
    let reqs = requirements(vec![first.clone(), second.clone()]);
    let tab_a = detection(1, &format!("{SELLER}/article"));
    let tab_b = detection(2, &format!("{SELLER}/article"));
    let grant = json!({ "cap_amount": "30000", "window_seconds": 3600 });
    // Tab A's token, for tab B; entry 0's, for entry 1; account 0's, for
    // account 1 (an account switch); one grant's, for another.
    let cases: [(Value, usize, u32, Option<Value>); 4] = [
        (tab_b.clone(), 0, 0, Some(grant.clone())),
        (tab_a.clone(), 1, 0, Some(grant.clone())),
        (tab_a.clone(), 0, 1, Some(grant.clone())),
        (
            tab_a.clone(),
            0,
            0,
            Some(json!({ "cap_amount": "30001", "window_seconds": 3600 })),
        ),
    ];
    for (tab, index, account, presented_grant) in cases {
        let t = token(
            &mut core,
            &mut id,
            0,
            &tab_a,
            0,
            &first,
            Some(grant.clone()),
        );
        let reply = pay_with_token(
            &mut core,
            &mut id,
            &t,
            account,
            &tab,
            &reqs,
            index,
            presented_grant,
        );
        refused(&reply, "not_authorized", Some("mismatch"));
        // Burnt by the mismatch.
        let again = pay_with_token(
            &mut core,
            &mut id,
            &t,
            0,
            &tab_a,
            &reqs,
            0,
            Some(grant.clone()),
        );
        refused(&again, "not_authorized", Some("unknown_token"));
    }
    assert_eq!(file(&core), None);
    assert!(changed(&mut core, &mut id).is_empty());
    let t = token(
        &mut core,
        &mut id,
        0,
        &tab_a,
        0,
        &first,
        Some(grant.clone()),
    );
    let reply = pay_with_token(
        &mut core,
        &mut id,
        &t,
        0,
        &tab_a,
        &reqs,
        0,
        Some(grant.clone()),
    );
    let paid = result(&reply);
    check_payload(&paid["payload"], ACCOUNT_0, &first);
    assert_eq!(paid["accept_index"], 0);
    assert_eq!(paid["charged"], true);
    assert_eq!(paid["grant"], json!({ "added": true }));
    let cap = &caps(&core)[SELLER][key_of(USDC)];
    assert_eq!(cap["capAmount"], "30000");
    assert_eq!(cap["spentAmount"], "10000");
    assert_eq!(
        cap["expiresAt"].as_u64().unwrap() - cap["createdAt"].as_u64().unwrap(),
        3600
    );
    // The grant, then the charge.
    assert_eq!(
        changed(&mut core, &mut id),
        [
            json!({ "store": "x402", "key": SELLER }),
            json!({ "store": "x402", "key": SELLER })
        ]
    );
    // Spent: once.
    let again = pay_with_token(&mut core, &mut id, &t, 0, &tab_a, &reqs, 0, Some(grant));
    refused(&again, "not_authorized", Some("unknown_token"));
    // Account 1's token signs as account 1.
    let t = token(&mut core, &mut id, 1, &tab_a, 0, &first, None);
    let reply = pay_with_token(&mut core, &mut id, &t, 1, &tab_a, &reqs, 0, None);
    let from = result(&reply)["payload"]["payload"]["authorization"]["from"].clone();
    assert_ne!(from, ACCOUNT_0);
    check_payload(&result(&reply)["payload"], from.as_str().unwrap(), &first);
}

/// The x402 client's spend controls are off (freedom-browser#1590), the
/// wallet's token list in their place (design 0012, `x402-wallet-limits`).
/// A token pays 5 USDC on Base and 0.50 EURC on Ethereum, which the
/// client's $1 limit and default assets refused after the user had
/// approved them. Under a cap with main's token list (`assets`), each pays
/// automatically too, and the core picks only a listed asset: a covered
/// entry in another is passed over, and alone pays nothing. Under a cap
/// with no list, from a browser before this, the old limits hold.
#[test]
fn the_user_s_consent_is_the_limit() {
    let root = tempfile::tempdir().unwrap();
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    unlock(&mut core, &mut id);
    let tab = detection(1, &format!("{SELLER}/article"));
    let five = entry(USDC, "5000000");
    let eurc = json!({
        "scheme": "exact", "network": "eip155:1", "amount": "500000", "asset": EURC,
        "payTo": PAY_TO, "maxTimeoutSeconds": 60, "extra": { "name": "EURC", "version": "2" },
    });
    let other = entry(OTHER_ASSET, "1");
    // Main's token list as its registry keys it: the address in lowercase
    // (one in mixed case here, compared in lowercase all the same).
    let listed = json!([format!("8453:{}", USDC.to_lowercase()), format!("1:{EURC}")]);
    let listed_cap = |reqs: &Value| {
        let mut params = cap_params(&tab, reqs, false, true);
        params["authorization"]["cap"]["assets"] = listed.clone();
        params
    };
    // The manual path: each paid by its token, granting a cap.
    for (accept, cap) in [(&five, "10000000"), (&eurc, "1000000"), (&other, "1000")] {
        let reqs = requirements(vec![accept.clone()]);
        let grant = json!({ "cap_amount": cap, "window_seconds": 3600 });
        let t = token(&mut core, &mut id, 0, &tab, 0, accept, Some(grant.clone()));
        let reply = pay_with_token(&mut core, &mut id, &t, 0, &tab, &reqs, 0, Some(grant));
        assert_eq!(result(&reply)["charged"], true, "{accept}");
        check_payload(&result(&reply)["payload"], ACCOUNT_0, accept);
    }
    let spent = |core: &Core, asset: &str, chain: u64| {
        caps(core)[SELLER][format!("{chain}:{}", asset.to_lowercase())]["spentAmount"].clone()
    };
    // The automatic path: the unlisted asset, first and covered, is passed
    // over for the 5 USDC; then the 0.50 EURC.
    let reqs = requirements(vec![other.clone(), five.clone()]);
    let reply = call(&mut core, &mut id, "x402.authorize", listed_cap(&reqs));
    assert_eq!(result(&reply)["accept_index"], 1);
    check_payload(&result(&reply)["payload"], ACCOUNT_0, &five);
    assert_eq!(spent(&core, USDC, 8453), "10000000");
    let reqs = requirements(vec![eurc.clone()]);
    let reply = call(&mut core, &mut id, "x402.authorize", listed_cap(&reqs));
    check_payload(&result(&reply)["payload"], ACCOUNT_0, &eurc);
    assert_eq!(spent(&core, EURC, 1), "1000000");
    // The unlisted asset alone, covered, pays nothing; nor do spent caps.
    for accept in [&other, &five, &eurc] {
        let reqs = requirements(vec![accept.clone()]);
        let reply = call(&mut core, &mut id, "x402.authorize", listed_cap(&reqs));
        refused(&reply, "not_authorized", Some("cap"));
    }
    assert_eq!(spent(&core, OTHER_ASSET, 8453), "1");
    // A list that isn't one is refused.
    for assets in [json!("8453:0x"), json!([8453]), json!({})] {
        let mut params = listed_cap(&requirements(vec![five.clone()]));
        params["authorization"]["cap"]["assets"] = assets;
        refused(
            &call(&mut core, &mut id, "x402.authorize", params),
            "invalid_argument",
            None,
        );
    }
    // No list: the client's old limits. The unlisted asset isn't a default
    // one; 5 USDC is past $1, and $1 isn't. Nothing is charged for a
    // refusal.
    let one = entry(USDC, "1");
    let grant = json!({ "cap_amount": "20000000", "window_seconds": 3600 });
    let t = token(&mut core, &mut id, 0, &tab, 0, &one, Some(grant.clone()));
    pay_with_token(
        &mut core,
        &mut id,
        &t,
        0,
        &tab,
        &requirements(vec![one]),
        0,
        Some(grant),
    );
    assert_eq!(spent(&core, USDC, 8453), "1");
    for (accept, refusal) in [
        (&other, "not one of the client's default assets"),
        (&five, "amount: above the client's $1 limit"),
    ] {
        let reply = pay_with_cap(
            &mut core,
            &mut id,
            &tab,
            &requirements(vec![accept.clone()]),
        );
        refused(&reply, "invalid_argument", None);
        assert_eq!(reply["error"]["message"], refusal);
    }
    assert_eq!(spent(&core, USDC, 8453), "1");
    assert_eq!(spent(&core, OTHER_ASSET, 8453), "1");
    let dollar = entry(USDC, "1000000");
    let reply = pay_with_cap(
        &mut core,
        &mut id,
        &tab,
        &requirements(vec![dollar.clone()]),
    );
    check_payload(&result(&reply)["payload"], ACCOUNT_0, &dollar);
    assert_eq!(spent(&core, USDC, 8453), "1000001");
}

/// A cap is charged before its signature: of two payments sent together
/// that it covers one of, one signs; `withheld` gives the charge back and
/// the next one signs; `sent` keeps it. One cap per seller: payments for
/// one seller's URLs, from any page, charge the cap keyed on its origin.
#[test]
fn a_cap_is_charged_as_it_signs() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("signs");
    let marker_env = marker.to_string_lossy().into_owned();
    let mut core = start(
        root.path(),
        &["x402"],
        &[("FREEDOM_CORED_TEST_X402_SIGN_MARKER", &marker_env)],
    );
    let mut id = 10;
    unlock(&mut core, &mut id);
    let accept = entry(USDC, "10000");
    let reqs = requirements(vec![accept.clone()]);
    let tab = detection(1, &format!("{SELLER}/a"));
    let grant = json!({ "cap_amount": "20000", "window_seconds": 3600 });
    let t = token(&mut core, &mut id, 0, &tab, 0, &accept, Some(grant.clone()));
    result(&pay_with_token(
        &mut core,
        &mut id,
        &t,
        0,
        &tab,
        &reqs,
        0,
        Some(grant),
    ));
    let _ = changed(&mut core, &mut id);
    // 10,000 left: two at once, from two tabs (two embedding pages) and
    // two of the seller's URLs.
    let one = detection(2, &format!("{SELLER}/b?x=1"));
    let two = detection(3, &format!("{SELLER}:443/c"));
    let (a, b) = (id + 1, id + 2);
    id += 2;
    core.send(
        &json!({ "type": "request", "id": a, "method": "x402.authorize",
        "params": cap_params(&one, &reqs, false, true), "context": shell() }),
    );
    core.send(
        &json!({ "type": "request", "id": b, "method": "x402.authorize",
        "params": cap_params(&two, &reqs, false, true), "context": shell() }),
    );
    let replies = [core.response(a), core.response(b)];
    let signed: Vec<&Value> = replies.iter().filter(|r| r["result"].is_object()).collect();
    assert_eq!(signed.len(), 1, "{replies:?}");
    // The token's payment and the one charge that stood: the other signed
    // nothing.
    assert_eq!(signs(&marker), 2);
    let other = replies.iter().find(|r| r["error"].is_object()).unwrap();
    refused(other, "not_authorized", Some("cap"));
    check_payload(&signed[0]["result"]["payload"], ACCOUNT_0, &accept);
    assert_eq!(signed[0]["result"]["charged"], true);
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["spentAmount"], "20000");
    assert_eq!(
        changed(&mut core, &mut id),
        [json!({ "store": "x402", "key": SELLER })]
    );
    // Another seller has no cap.
    let elsewhere = detection(4, "https://other.example/a");
    refused(
        &pay_with_cap(&mut core, &mut id, &elsewhere, &reqs),
        "not_authorized",
        Some("cap"),
    );
    // Withheld: given back, once.
    let reservation = signed[0]["result"]["reservation"]
        .as_str()
        .unwrap()
        .to_owned();
    let settled = call(
        &mut core,
        &mut id,
        "x402.settle",
        json!({ "reservation": reservation, "outcome": "withheld" }),
    );
    assert_eq!(result(&settled)["refunded"], true);
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["spentAmount"], "10000");
    assert_eq!(
        changed(&mut core, &mut id),
        [json!({ "store": "x402", "key": SELLER })]
    );
    let again = call(
        &mut core,
        &mut id,
        "x402.settle",
        json!({ "reservation": reservation, "outcome": "withheld" }),
    );
    refused(&again, "invalid_argument", None);
    // Sent: kept.
    let reply = pay_with_cap(&mut core, &mut id, &one, &reqs);
    let reservation = result(&reply)["reservation"].as_str().unwrap().to_owned();
    let settled = call(
        &mut core,
        &mut id,
        "x402.settle",
        json!({ "reservation": reservation, "outcome": "sent" }),
    );
    assert_eq!(result(&settled)["refunded"], false);
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["spentAmount"], "20000");
    refused(
        &pay_with_cap(&mut core, &mut id, &one, &reqs),
        "not_authorized",
        Some("cap"),
    );
    let _ = changed(&mut core, &mut id);
    // Under a cap the core picks the entry, and no grant comes with it.
    let before = file(&core);
    for (field, value) in [
        ("accept_index", json!(0)),
        ("grant", json!({ "cap_amount": "1", "window_seconds": 60 })),
    ] {
        let mut params = cap_params(&one, &reqs, false, true);
        params[field] = value;
        refused(
            &call(&mut core, &mut id, "x402.authorize", params),
            "invalid_argument",
            None,
        );
    }
    // Agent custody, and a request main can't attribute: nothing charged.
    for (agent, attributable, reason) in [(true, true, "custody"), (false, false, "no_rule")] {
        let reply = call(
            &mut core,
            &mut id,
            "x402.authorize",
            cap_params(&one, &reqs, agent, attributable),
        );
        refused(&reply, "not_authorized", Some(reason));
    }
    assert_eq!(file(&core), before);
    assert!(changed(&mut core, &mut id).is_empty());
    // Only the three payments above were signed.
    assert_eq!(signs(&marker), 3);
}

/// The asset's case: a cap granted for an entry in mixed case is the cap a
/// lowercase entry charges and a mixed-case revoke drops, its key lowercase
/// in the file. A charge given back after its cap was revoked and granted
/// again gives nothing back.
#[test]
fn the_asset_is_one_cap_in_any_case() {
    let root = tempfile::tempdir().unwrap();
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    unlock(&mut core, &mut id);
    let mixed = entry(USDC, "10000");
    let lower = entry(&USDC.to_lowercase(), "10000");
    let tab = detection(1, &format!("{SELLER}/a"));
    let grant = json!({ "cap_amount": "50000", "window_seconds": 3600 });
    let t = token(&mut core, &mut id, 0, &tab, 0, &mixed, Some(grant.clone()));
    result(&pay_with_token(
        &mut core,
        &mut id,
        &t,
        0,
        &tab,
        &requirements(vec![mixed.clone()]),
        0,
        Some(grant.clone()),
    ));
    let text = file(&core).unwrap();
    assert!(
        text.contains(&key_of(USDC)) && !text.contains(USDC),
        "{text}"
    );
    let reply = pay_with_cap(&mut core, &mut id, &tab, &requirements(vec![lower.clone()]));
    assert_eq!(result(&reply)["charged"], true);
    let reservation = result(&reply)["reservation"].as_str().unwrap().to_owned();
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["spentAmount"], "20000");
    // Revoked in mixed case, granted again: the old charge isn't the new
    // cap's to give back.
    let revoke = call(
        &mut core,
        &mut id,
        "approval.revoke",
        json!({
            "store": "x402", "key": SELLER, "what": { "cap": { "chain_id": 8453, "asset": USDC } },
        }),
    );
    assert_eq!(result(&revoke)["revoked"], true);
    assert_eq!(caps(&core), json!({}));
    let t = token(&mut core, &mut id, 0, &tab, 0, &lower, Some(grant.clone()));
    result(&pay_with_token(
        &mut core,
        &mut id,
        &t,
        0,
        &tab,
        &requirements(vec![lower]),
        0,
        Some(grant),
    ));
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["spentAmount"], "10000");
    let settled = call(
        &mut core,
        &mut id,
        "x402.settle",
        json!({ "reservation": reservation, "outcome": "withheld" }),
    );
    assert_eq!(result(&settled)["refunded"], false);
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["spentAmount"], "10000");
    // Every cap of the seller.
    let revoke = call(
        &mut core,
        &mut id,
        "approval.revoke",
        json!({ "store": "x402", "key": SELLER, "what": "grant" }),
    );
    assert_eq!(result(&revoke)["revoked"], true);
    assert_eq!(caps(&core), json!({}));
}

/// A cap expired, or behind a wall clock set back (created after now),
/// covers nothing and stays in the file; a locked vault charges nothing;
/// a charge whose write fails isn't applied, and nothing is signed (the
/// sign hook counts no signature until a charge stands).
#[test]
fn no_signature_without_a_charge_that_stands() {
    let root = tempfile::tempdir().unwrap();
    let hook = root.path().join("hook");
    let hook_env = hook.to_string_lossy().into_owned();
    let marker = root.path().join("signs");
    let marker_env = marker.to_string_lossy().into_owned();
    let now = now_s();
    let dir = root.path().join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    let record = |created: u64, expires: u64| json!({ "capAmount": "50000", "spentAmount": "0", "createdAt": created, "expiresAt": expires });
    let text = serde_json::to_string_pretty(&json!({
        SELLER: { key_of(USDC): record(now - 100, now + 3600) },
        "https://later.example": { key_of(USDC): record(now + 1000, now + 5000) },
        "https://stale.example": { key_of(USDC): record(now - 100, now + 3) },
    }))
    .unwrap();
    std::fs::write(dir.join("x402-permissions.json"), &text).unwrap();
    let mut core = start(
        root.path(),
        &["x402"],
        &[
            ("FREEDOM_CORED_TEST_GRANT_WRITE_FAIL", &hook_env),
            ("FREEDOM_CORED_TEST_X402_SIGN_MARKER", &marker_env),
        ],
    );
    let mut id = 10;
    let reqs = requirements(vec![entry(USDC, "10000")]);
    let tab = detection(1, &format!("{SELLER}/a"));
    // Locked: nothing charged.
    let reply = pay_with_cap(&mut core, &mut id, &tab, &reqs);
    refused(&reply, "vault_locked", None);
    assert_eq!(file(&core).as_deref(), Some(text.as_str()));
    assert_eq!(signs(&marker), 0);
    unlock(&mut core, &mut id);
    // Behind a clock set back: covers nothing, and stays.
    let later = detection(2, "https://later.example/a");
    refused(
        &pay_with_cap(&mut core, &mut id, &later, &reqs),
        "not_authorized",
        Some("cap"),
    );
    std::thread::sleep(std::time::Duration::from_secs(4));
    let stale = detection(3, "https://stale.example/a");
    refused(
        &pay_with_cap(&mut core, &mut id, &stale, &reqs),
        "not_authorized",
        Some("cap"),
    );
    assert_eq!(file(&core).as_deref(), Some(text.as_str()));
    assert_eq!(signs(&marker), 0);
    for step in ["write", "fsync", "rename"] {
        std::fs::write(&hook, format!("x402:{step}")).unwrap();
        let reply = pay_with_cap(&mut core, &mut id, &tab, &reqs);
        refused(&reply, "storage", None);
        assert_eq!(
            reply["error"]["data"],
            json!({ "store": "x402", "applied": false })
        );
        assert_eq!(file(&core).as_deref(), Some(text.as_str()), "{step}");
        assert_eq!(signs(&marker), 0, "{step}");
    }
    assert!(changed(&mut core, &mut id).is_empty());
    std::fs::write(&hook, "").unwrap();
    // Not applied in memory either: the whole cap is there to charge.
    for spent in ["10000", "20000", "30000", "40000", "50000"] {
        let reply = pay_with_cap(&mut core, &mut id, &tab, &reqs);
        assert_eq!(result(&reply)["charged"], true);
        assert_eq!(caps(&core)[SELLER][key_of(USDC)]["spentAmount"], spent);
    }
    // The hook sees each signature: one per charge that stood.
    assert_eq!(signs(&marker), 5);
    refused(
        &pay_with_cap(&mut core, &mut id, &tab, &reqs),
        "not_authorized",
        Some("cap"),
    );
    assert_eq!(signs(&marker), 5);
    // A flush that fails after the rename: signed, and not durable.
    let reqs = requirements(vec![entry(USDC, "1")]);
    let t = token(
        &mut core,
        &mut id,
        0,
        &tab,
        0,
        &entry(USDC, "1"),
        Some(json!({ "cap_amount": "5", "window_seconds": 60 })),
    );
    std::fs::write(&hook, "x402:flush").unwrap();
    let reply = pay_with_token(
        &mut core,
        &mut id,
        &t,
        0,
        &tab,
        &reqs,
        0,
        Some(json!({ "cap_amount": "5", "window_seconds": 60 })),
    );
    assert_eq!(result(&reply)["durable"], false);
    assert_eq!(
        result(&reply)["grant"],
        json!({ "added": true, "durable": false })
    );
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["spentAmount"], "1");
    assert_eq!(signs(&marker), 6);
}

// ---------------------------------------------------------------------------
// A device account's payment (core #392).

/// Main's index for the device account: the token binds it, and the core
/// derives no key for it.
const DEVICE_INDEX: u32 = 1_000_000;
/// The account whose key the test's device holds, and another's.
const DEVICE_KEY: u32 = 7;
const OTHER_KEY: u32 = 8;

fn key(index: u32) -> fc_keys::Secp256k1Key {
    let seed = fc_keys::Mnemonic::parse(ABANDON).unwrap().to_seed();
    fc_keys::freedom::derive_user_wallet(&seed, index).unwrap()
}

/// The device's address, checksummed.
fn device_address() -> String {
    fc_evm::checksum_address(&fc_evm::address_of(key(DEVICE_KEY).signing_key()))
}

fn device() -> Value {
    json!({ "kind": "ledger", "address": device_address() })
}

/// The device's signature over `hash`, as the account `index` makes it.
fn device_sign(index: u32, hash: &str) -> String {
    let digest: [u8; 32] = hex(hash).try_into().unwrap();
    fc_evm::to_hex(&fc_evm::sign_digest(key(index).signing_key(), &digest).unwrap())
}

fn device_cap(core: &mut Core, id: &mut u64, detection: &Value, requirements: &Value) -> Value {
    let mut params = cap_params(detection, requirements, false, true);
    params["account"] = json!(DEVICE_INDEX);
    params["device"] = device();
    call(core, id, "x402.authorize", params)
}

fn settle_signed(core: &mut Core, id: &mut u64, reservation: &str, signature: &str) -> Value {
    call(
        core,
        id,
        "x402.settle",
        json!({ "reservation": reservation, "signature": signature }),
    )
}

fn settle(core: &mut Core, id: &mut u64, reservation: &str, outcome: &str) -> Value {
    call(
        core,
        id,
        "x402.settle",
        json!({ "reservation": reservation, "outcome": outcome }),
    )
}

/// The `{ device }` reply: the typed data the client would hand the
/// signer, for the device's address and the entry, whose EIP-712 hash is
/// `hash`; no payload, no signature. Its reservation and hash.
fn handed(reply: &Value, accept: &Value) -> (String, String) {
    let paid = result(reply);
    assert!(paid.get("payload").is_none(), "{paid}");
    let typed = &paid["device"]["typed_data"];
    assert_eq!(typed["primaryType"], "TransferWithAuthorization");
    let message = &typed["message"];
    assert_eq!(message["from"], device_address());
    assert_eq!(message["value"], accept["amount"]);
    assert_eq!(typed["domain"]["chainId"], 8453);
    let hash = paid["device"]["hash"].as_str().unwrap().to_owned();
    let digest = fc_evm::typed_data_hash(&typed["domain"], &typed["types"], message).unwrap();
    assert_eq!(fc_evm::to_hex(&digest), hash);
    (paid["reservation"].as_str().unwrap().to_owned(), hash)
}

fn cap_file(root: &Path, record: Value) -> String {
    let dir = root.join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    let text = serde_json::to_string_pretty(&json!({ SELLER: { key_of(USDC): record } })).unwrap();
    std::fs::write(dir.join("x402-permissions.json"), &text).unwrap();
    text
}

fn spent(core: &Core) -> Value {
    caps(core)[SELLER][key_of(USDC)]["spentAmount"].clone()
}

/// Under a cap: the charge is taken before the typed data goes out, no key
/// is used (the vault stays locked, and the sign hook counts nothing), the
/// device's signature gives the payload with its text as it came, and a
/// wrong signer is refused with the charge given back.
#[test]
fn a_device_signs_what_the_core_hands_it() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("signs");
    let marker_env = marker.to_string_lossy().into_owned();
    let now = now_s();
    cap_file(
        root.path(),
        json!({ "capAmount": "30000", "spentAmount": "0", "createdAt": now - 100, "expiresAt": now + 3600 }),
    );
    let mut core = start(
        root.path(),
        &["x402"],
        &[("FREEDOM_CORED_TEST_X402_SIGN_MARKER", &marker_env)],
    );
    let mut id = 10;
    let accept = entry(USDC, "10000");
    let reqs = requirements(vec![accept.clone()]);
    let tab = detection(1, &format!("{SELLER}/a"));
    // Locked: a device's payment needs no key.
    let reply = device_cap(&mut core, &mut id, &tab, &reqs);
    assert_eq!(result(&reply)["charged"], true);
    assert_eq!(result(&reply)["accept_index"], 0);
    let (reservation, hash) = handed(&reply, &accept);
    assert_eq!(spent(&core), "10000");
    assert_eq!(
        changed(&mut core, &mut id),
        [json!({ "store": "x402", "key": SELLER })]
    );
    // Not sent before its signature: the reservation stays.
    refused(
        &settle(&mut core, &mut id, &reservation, "sent"),
        "invalid_argument",
        None,
    );
    let signature = device_sign(DEVICE_KEY, &hash);
    let signed = settle_signed(&mut core, &mut id, &reservation, &signature);
    let paid = result(&signed);
    assert_eq!(paid["charged"], true);
    assert_eq!(paid["payload"]["payload"]["signature"], signature);
    check_payload(&paid["payload"], &device_address(), &accept);
    assert!(changed(&mut core, &mut id).is_empty());
    // Once.
    refused(
        &settle_signed(&mut core, &mut id, &reservation, &signature),
        "invalid_argument",
        None,
    );
    assert_eq!(
        result(&settle(&mut core, &mut id, &reservation, "sent"))["refunded"],
        false
    );
    assert_eq!(spent(&core), "10000");
    // A wrong signer, and a signature that isn't one: refused, the charge
    // given back, the reservation spent.
    for (signature, reason) in [
        (device_sign(OTHER_KEY, &hash), "wrong_account"),
        ("0x1234".to_owned(), "bad_response"),
    ] {
        let reply = device_cap(&mut core, &mut id, &tab, &reqs);
        let (reservation, hash) = handed(&reply, &accept);
        assert_eq!(spent(&core), "20000");
        let wrong = if reason == "wrong_account" {
            device_sign(OTHER_KEY, &hash)
        } else {
            signature
        };
        let refusal = settle_signed(&mut core, &mut id, &reservation, &wrong);
        refused(&refusal, "not_authorized", Some(reason));
        assert_eq!(refusal["error"]["data"]["refunded"], true);
        assert_eq!(spent(&core), "10000");
        assert_eq!(
            changed(&mut core, &mut id),
            [
                json!({ "store": "x402", "key": SELLER }),
                json!({ "store": "x402", "key": SELLER })
            ]
        );
        refused(
            &settle(&mut core, &mut id, &reservation, "withheld"),
            "invalid_argument",
            None,
        );
        refused(
            &settle_signed(
                &mut core,
                &mut id,
                &reservation,
                &device_sign(DEVICE_KEY, &hash),
            ),
            "invalid_argument",
            None,
        );
    }
    // The device's text as it came: a parity byte, upper-case digits.
    for edit in [
        (|text: &str| {
            let v = u8::from_str_radix(&text[130..], 16).unwrap() - 27;
            format!("{}{v:02x}", &text[..130])
        }) as fn(&str) -> String,
        |text: &str| format!("0x{}", text[2..].to_uppercase()),
    ] {
        let reply = device_cap(&mut core, &mut id, &tab, &reqs);
        let (reservation, hash) = handed(&reply, &accept);
        let text = edit(&device_sign(DEVICE_KEY, &hash));
        let signed = settle_signed(&mut core, &mut id, &reservation, &text);
        assert_eq!(result(&signed)["payload"]["payload"]["signature"], text);
        assert_eq!(
            result(&settle(&mut core, &mut id, &reservation, "withheld"))["refunded"],
            true
        );
    }
    // Withheld before its signature: given back.
    let reply = device_cap(&mut core, &mut id, &tab, &reqs);
    let (reservation, _) = handed(&reply, &accept);
    assert_eq!(spent(&core), "20000");
    assert_eq!(
        result(&settle(&mut core, &mut id, &reservation, "withheld"))["refunded"],
        true
    );
    assert_eq!(spent(&core), "10000");
    let _ = changed(&mut core, &mut id);
    // A vault payment's reservation awaits no signature.
    unlock(&mut core, &mut id);
    let reply = pay_with_cap(&mut core, &mut id, &tab, &reqs);
    let reservation = result(&reply)["reservation"].as_str().unwrap().to_owned();
    refused(
        &settle_signed(&mut core, &mut id, &reservation, &signature),
        "invalid_argument",
        None,
    );
    assert_eq!(
        result(&settle(&mut core, &mut id, &reservation, "sent"))["refunded"],
        false
    );
    // Only the vault's payment was signed by the core.
    assert_eq!(signs(&marker), 1);
}

/// With a token: the token is checked as for the vault, and the grant it
/// binds is written, and its cap charged, only once the device's signature
/// recovers to the account; a wrong signer writes nothing.
#[test]
fn a_device_s_token_pays_after_its_signature() {
    let root = tempfile::tempdir().unwrap();
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    let accept = entry(USDC, "10000");
    let reqs = requirements(vec![accept.clone()]);
    let tab = detection(1, &format!("{SELLER}/a"));
    let grant = json!({ "cap_amount": "30000", "window_seconds": 3600 });
    let pay = |core: &mut Core, id: &mut u64, token: &str, account: u32| {
        let params = json!({
            "account": account, "device": device(), "detection": tab, "requirements": reqs,
            "accept_index": 0, "grant": grant, "authorization": { "token": token },
        });
        call(core, id, "x402.authorize", params)
    };
    // The device account's token, for another account: a mismatch.
    let t = token(
        &mut core,
        &mut id,
        DEVICE_INDEX,
        &tab,
        0,
        &accept,
        Some(grant.clone()),
    );
    refused(
        &pay(&mut core, &mut id, &t, DEVICE_INDEX + 1),
        "not_authorized",
        Some("mismatch"),
    );
    // A wrong signer: nothing written, nothing charged.
    let t = token(
        &mut core,
        &mut id,
        DEVICE_INDEX,
        &tab,
        0,
        &accept,
        Some(grant.clone()),
    );
    let reply = pay(&mut core, &mut id, &t, DEVICE_INDEX);
    assert_eq!(result(&reply)["charged"], false);
    assert!(result(&reply).get("grant").is_none());
    let (reservation, hash) = handed(&reply, &accept);
    assert_eq!(file(&core), None);
    let refusal = settle_signed(
        &mut core,
        &mut id,
        &reservation,
        &device_sign(OTHER_KEY, &hash),
    );
    refused(&refusal, "not_authorized", Some("wrong_account"));
    assert_eq!(refusal["error"]["data"]["refunded"], false);
    assert_eq!(file(&core), None);
    assert!(changed(&mut core, &mut id).is_empty());
    // Spent by its presentation.
    refused(
        &pay(&mut core, &mut id, &t, DEVICE_INDEX),
        "not_authorized",
        Some("unknown_token"),
    );
    // The device's signature: the grant, then the charge.
    let t = token(
        &mut core,
        &mut id,
        DEVICE_INDEX,
        &tab,
        0,
        &accept,
        Some(grant.clone()),
    );
    let reply = pay(&mut core, &mut id, &t, DEVICE_INDEX);
    let (reservation, hash) = handed(&reply, &accept);
    assert_eq!(file(&core), None);
    let signed = settle_signed(
        &mut core,
        &mut id,
        &reservation,
        &device_sign(DEVICE_KEY, &hash),
    );
    let paid = result(&signed);
    check_payload(&paid["payload"], &device_address(), &accept);
    assert_eq!(paid["charged"], true);
    assert_eq!(paid["grant"], json!({ "added": true }));
    let cap = &caps(&core)[SELLER][key_of(USDC)];
    assert_eq!(cap["capAmount"], "30000");
    assert_eq!(cap["spentAmount"], "10000");
    assert_eq!(
        changed(&mut core, &mut id),
        [
            json!({ "store": "x402", "key": SELLER }),
            json!({ "store": "x402", "key": SELLER })
        ]
    );
    // Withheld: the charge given back.
    assert_eq!(
        result(&settle(&mut core, &mut id, &reservation, "withheld"))["refunded"],
        true
    );
    assert_eq!(spent(&core), "0");
}

/// `device` is closed: a kind other than ledger or phone, an address that
/// isn't one, or another field, is refused before anything is charged,
/// the token burnt; a settle names an outcome or a signature, not both.
#[test]
fn a_device_s_params_are_closed() {
    let root = tempfile::tempdir().unwrap();
    let now = now_s();
    let text = cap_file(
        root.path(),
        json!({ "capAmount": "30000", "spentAmount": "0", "createdAt": now - 100, "expiresAt": now + 3600 }),
    );
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    let accept = entry(USDC, "10000");
    let reqs = requirements(vec![accept.clone()]);
    let tab = detection(1, &format!("{SELLER}/a"));
    let address = device_address();
    for bad in [
        json!({ "kind": "safe", "address": address }),
        json!({ "kind": "vault", "address": address }),
        json!({ "kind": "ledger", "address": "0x1234" }),
        json!({ "kind": "ledger", "address": address.to_lowercase().replace("0x", "0X") }),
        json!({ "kind": "phone" }),
        json!({ "kind": "phone", "address": address, "index": 1 }),
        json!("ledger"),
    ] {
        let mut params = cap_params(&tab, &reqs, false, true);
        params["account"] = json!(DEVICE_INDEX);
        params["device"] = bad.clone();
        refused(
            &call(&mut core, &mut id, "x402.authorize", params),
            "invalid_argument",
            None,
        );
        let t = token(&mut core, &mut id, DEVICE_INDEX, &tab, 0, &accept, None);
        let mut params = json!({
            "account": DEVICE_INDEX, "device": bad, "detection": tab, "requirements": reqs,
            "accept_index": 0, "authorization": { "token": t },
        });
        refused(
            &call(&mut core, &mut id, "x402.authorize", params.clone()),
            "invalid_argument",
            None,
        );
        params["device"] = device();
        refused(
            &call(&mut core, &mut id, "x402.authorize", params),
            "not_authorized",
            Some("unknown_token"),
        );
    }
    assert_eq!(file(&core).as_deref(), Some(text.as_str()));
    assert!(changed(&mut core, &mut id).is_empty());
    // A phone's kind pays as a Ledger's does.
    let mut params = cap_params(&tab, &reqs, false, true);
    params["account"] = json!(DEVICE_INDEX);
    params["device"] = json!({ "kind": "phone", "address": address.to_lowercase() });
    let reply = call(&mut core, &mut id, "x402.authorize", params);
    let (reservation, hash) = handed(&reply, &accept);
    for params in [
        json!({ "reservation": reservation }),
        json!({ "reservation": reservation, "outcome": "withheld", "signature": device_sign(DEVICE_KEY, &hash) }),
        json!({ "reservation": reservation, "signature": 5 }),
    ] {
        let reply = call(&mut core, &mut id, "x402.settle", params.clone());
        let expected = if params["signature"] == 5 {
            "not_authorized"
        } else {
            "invalid_argument"
        };
        refused(&reply, expected, None);
        if expected == "not_authorized" {
            assert_eq!(reply["error"]["data"]["reason"], "bad_response");
        }
    }
}

// ---------------------------------------------------------------------------
// A cap's narrowing (core #392).

fn update(core: &mut Core, id: &mut u64, change: Value) -> Value {
    let mut params = json!({ "key": SELLER, "cap": { "chain_id": 8453, "asset": USDC } });
    for (field, value) in change.as_object().unwrap() {
        params[field] = value.clone();
    }
    call_as(
        core,
        id,
        &json!({ "caller": "chrome" }),
        "x402.update",
        params,
    )
}

/// `x402.update` lowers a cap's amount and shortens its window, each
/// strictly; anything equal or wider is `forbidden` with nothing written,
/// and a malformed change `invalid_argument`. The asset in any case is one
/// cap; a narrowing is in force at once, keeps the cap's generation, and
/// is there after a restart.
#[test]
fn a_cap_update_only_narrows() {
    let root = tempfile::tempdir().unwrap();
    let now = now_s();
    let created = now - 100;
    let text = cap_file(
        root.path(),
        json!({ "capAmount": "50000", "spentAmount": "0", "createdAt": created, "expiresAt": created + 7200 }),
    );
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    unlock(&mut core, &mut id);
    let accept = entry(USDC, "10000");
    let reqs = requirements(vec![accept.clone()]);
    let tab = detection(1, &format!("{SELLER}/a"));
    // Equal or wider, on either field, or one of two: nothing written.
    for change in [
        json!({ "cap_amount": "50000" }),
        json!({ "cap_amount": "50001" }),
        json!({ "window_seconds": 7200 }),
        json!({ "window_seconds": 7201 }),
        json!({ "cap_amount": "40000", "window_seconds": 7200 }),
        json!({ "cap_amount": "50000", "window_seconds": 3600 }),
    ] {
        refused(
            &update(&mut core, &mut id, change.clone()),
            "forbidden",
            None,
        );
        assert_eq!(file(&core).as_deref(), Some(text.as_str()), "{change}");
    }
    // Malformed, or no such cap: nothing written.
    for change in [
        json!({}),
        json!({ "cap_amount": "040000" }),
        json!({ "cap_amount": "+1" }),
        json!({ "cap_amount": "1.0" }),
        json!({ "cap_amount": "" }),
        json!({ "cap_amount": 40000 }),
        json!({ "cap_amount": null }),
        json!({ "window_seconds": 0 }),
        json!({ "window_seconds": 60.5 }),
        json!({ "window_seconds": "60" }),
        json!({ "window_seconds": -1 }),
        json!({ "window_seconds": 9_007_199_254_740_992u64 }),
        json!({ "cap_amount": "1", "extra": true }),
        json!({ "cap_amount": "1", "cap": { "chain_id": 8453 } }),
        json!({ "cap_amount": "1", "cap": { "chain_id": 1, "asset": USDC } }),
        json!({ "cap_amount": "1", "key": "https://other.example" }),
    ] {
        refused(
            &update(&mut core, &mut id, change.clone()),
            "invalid_argument",
            None,
        );
        assert_eq!(file(&core).as_deref(), Some(text.as_str()), "{change}");
    }
    assert!(changed(&mut core, &mut id).is_empty());
    // A charge taken before the narrowing.
    let reply = pay_with_cap(&mut core, &mut id, &tab, &reqs);
    let reservation = result(&reply)["reservation"].as_str().unwrap().to_owned();
    let _ = changed(&mut core, &mut id);
    // Lower, with the asset in lower case: one cap, in place.
    let lower = update(
        &mut core,
        &mut id,
        json!({ "cap_amount": "20000", "cap": { "chain_id": 8453, "asset": USDC.to_lowercase() } }),
    );
    assert_eq!(
        result(&lower)["cap"],
        json!({ "capAmount": "20000", "spentAmount": "10000", "createdAt": created, "expiresAt": created + 7200 })
    );
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["capAmount"], "20000");
    assert_eq!(
        changed(&mut core, &mut id),
        [json!({ "store": "x402", "key": SELLER })]
    );
    // Shorter, from main.
    let shorter = call(
        &mut core,
        &mut id,
        "x402.update",
        json!({ "key": SELLER, "cap": { "chain_id": 8453, "asset": USDC }, "window_seconds": 3600 }),
    );
    assert_eq!(result(&shorter)["cap"]["expiresAt"], created + 3600);
    assert_eq!(
        changed(&mut core, &mut id),
        [json!({ "store": "x402", "key": SELLER })]
    );
    // In force: 10,000 left of 20,000, so one more payment, then none.
    assert_eq!(
        result(&pay_with_cap(&mut core, &mut id, &tab, &reqs))["charged"],
        true
    );
    refused(
        &pay_with_cap(&mut core, &mut id, &tab, &reqs),
        "not_authorized",
        Some("cap"),
    );
    // Lower than spent: allowed, and nothing more is paid.
    result(&update(
        &mut core,
        &mut id,
        json!({ "cap_amount": "0", "window_seconds": 3599 }),
    ));
    // The narrowed cap is the one charged: the charge goes back to it.
    assert_eq!(
        result(&settle(&mut core, &mut id, &reservation, "withheld"))["refunded"],
        true
    );
    assert_eq!(spent(&core), "10000");
    let stored = caps(&core)[SELLER][key_of(USDC)].clone();
    assert_eq!(
        stored,
        json!({ "capAmount": "0", "spentAmount": "10000", "createdAt": created, "expiresAt": created + 3599 })
    );
    let _ = changed(&mut core, &mut id);
    // After a restart.
    drop(core);
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    let records = call_as(
        &mut core,
        &mut id,
        &json!({ "caller": "chrome" }),
        "approval.grants",
        json!({ "store": "x402" }),
    );
    assert_eq!(result(&records)["records"][0]["capAmount"], "0");
    refused(
        &update(&mut core, &mut id, json!({ "cap_amount": "0" })),
        "forbidden",
        None,
    );
}

/// A narrowing whose write fails before the rename is in force in memory
/// and reported not saved (`storage`, `applied: true`), with its
/// `approval.changed`; after the rename, a failed flush is `durable:
/// false`. One that would take the file past its bound is refused, the
/// store unchanged.
#[test]
fn a_cap_update_s_write_follows_the_store_pattern() {
    let root = tempfile::tempdir().unwrap();
    let hook = root.path().join("hook");
    let hook_env = hook.to_string_lossy().into_owned();
    let now = now_s();
    let created = now - 100;
    // Filler origins to exactly 4 MiB, and the seller's cap with a
    // fractional createdAt: a shorter window writes a longer expiresAt.
    let mut map = serde_json::Map::new();
    map.insert(
        SELLER.into(),
        json!({ key_of(USDC): { "capAmount": "50000", "spentAmount": "0",
            "createdAt": created as f64 + 0.5, "expiresAt": created + 7200 } }),
    );
    let filler = |pad: usize| {
        json!({ "1:0xa": { "capAmount": "1", "spentAmount": "0", "createdAt": created,
            "expiresAt": now + 86_400, "note": "x".repeat(pad) } })
    };
    for n in 0..2000 {
        map.insert(format!("https://p{n}.example"), filler(1));
    }
    let size = |map: &serde_json::Map<String, Value>| {
        serde_json::to_string_pretty(&Value::Object(map.clone()))
            .unwrap()
            .len()
    };
    let per = (4 * 1024 * 1024 - size(&map)) / 2000;
    for n in 0..2000 {
        map.insert(format!("https://p{n}.example"), filler(1 + per));
    }
    let last = 1 + per + (4 * 1024 * 1024 - size(&map));
    map.insert("https://p1999.example".into(), filler(last));
    let text = serde_json::to_string_pretty(&Value::Object(map)).unwrap();
    assert_eq!(text.len(), 4 * 1024 * 1024);
    let dir = root.path().join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("x402-permissions.json"), &text).unwrap();
    let mut core = start(
        root.path(),
        &["x402"],
        &[("FREEDOM_CORED_TEST_GRANT_WRITE_FAIL", &hook_env)],
    );
    let mut id = 10;
    // Past the bound by two bytes: refused, nothing written.
    let past = update(&mut core, &mut id, json!({ "window_seconds": 3600 }));
    refused(&past, "invalid_argument", None);
    assert_eq!(file(&core).as_deref(), Some(text.as_str()));
    assert!(changed(&mut core, &mut id).is_empty());
    // A lower amount fits.
    let amounts = ["40000", "30000", "20000"];
    for (step, amount) in ["write", "fsync", "rename"].iter().zip(amounts) {
        std::fs::write(&hook, format!("x402:{step}")).unwrap();
        let reply = update(&mut core, &mut id, json!({ "cap_amount": amount }));
        refused(&reply, "storage", None);
        assert_eq!(
            reply["error"]["data"],
            json!({ "store": "x402", "applied": true })
        );
        assert_eq!(file(&core).as_deref(), Some(text.as_str()), "{step}");
        assert_eq!(
            changed(&mut core, &mut id),
            [json!({ "store": "x402", "key": SELLER })],
            "{step}"
        );
        // In force in memory: the same amount again isn't narrower.
        std::fs::write(&hook, "").unwrap();
        refused(
            &update(&mut core, &mut id, json!({ "cap_amount": amount })),
            "forbidden",
            None,
        );
    }
    std::fs::write(&hook, "x402:flush").unwrap();
    let reply = update(&mut core, &mut id, json!({ "cap_amount": "10000" }));
    assert_eq!(result(&reply)["durable"], false);
    assert_eq!(caps(&core)[SELLER][key_of(USDC)]["capAmount"], "10000");
    assert_eq!(
        changed(&mut core, &mut id),
        [json!({ "store": "x402", "key": SELLER })]
    );
}

/// A cap's payment is `sent` only while its cap stands: with the cap
/// revoked and granted again since its charge, or only revoked, `sent` is
/// refused (`cap_changed`), the reservation spent and the new cap's
/// allowance untouched. A token's payment isn't held to the cap it charged.
#[test]
fn a_cap_payment_is_sent_only_while_its_cap_stands() {
    let root = tempfile::tempdir().unwrap();
    let now = now_s();
    cap_file(
        root.path(),
        json!({ "capAmount": "30000", "spentAmount": "0", "createdAt": now - 100, "expiresAt": now + 3600 }),
    );
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    unlock(&mut core, &mut id);
    let accept = entry(USDC, "10000");
    let reqs = requirements(vec![accept.clone()]);
    let tab = detection(1, &format!("{SELLER}/a"));
    let first = pay_with_cap(&mut core, &mut id, &tab, &reqs);
    let first = result(&first)["reservation"].as_str().unwrap().to_owned();
    let revoke = call(
        &mut core,
        &mut id,
        "approval.revoke",
        json!({ "store": "x402", "key": SELLER, "what": { "cap": { "chain_id": 8453, "asset": USDC } } }),
    );
    assert_eq!(result(&revoke)["revoked"], true);
    let grant = json!({ "cap_amount": "50000", "window_seconds": 3600 });
    let t = token(&mut core, &mut id, 0, &tab, 0, &accept, Some(grant.clone()));
    let paid = pay_with_token(&mut core, &mut id, &t, 0, &tab, &reqs, 0, Some(grant));
    let by_token = result(&paid)["reservation"].as_str().unwrap().to_owned();
    assert_eq!(spent(&core), "10000");
    let before = file(&core);
    let _ = changed(&mut core, &mut id);
    let reply = settle(&mut core, &mut id, &first, "sent");
    refused(&reply, "not_authorized", Some("cap_changed"));
    assert_eq!(file(&core), before);
    assert!(changed(&mut core, &mut id).is_empty());
    refused(
        &settle(&mut core, &mut id, &first, "withheld"),
        "invalid_argument",
        None,
    );
    // Only revoked.
    let second = pay_with_cap(&mut core, &mut id, &tab, &reqs);
    let second = result(&second)["reservation"].as_str().unwrap().to_owned();
    let revoke = call(
        &mut core,
        &mut id,
        "approval.revoke",
        json!({ "store": "x402", "key": SELLER, "what": "grant" }),
    );
    assert_eq!(result(&revoke)["revoked"], true);
    refused(
        &settle(&mut core, &mut id, &second, "sent"),
        "not_authorized",
        Some("cap_changed"),
    );
    // The token's payment stands, though the cap it charged is gone.
    assert_eq!(
        result(&settle(&mut core, &mut id, &by_token, "sent"))["refunded"],
        false
    );
}

/// A payment whose reply won't fit one frame is refused before anything is
/// charged or signed (#697): before, the cap's charge was written and the
/// reply was past what the core can send.
#[test]
fn a_payment_too_large_to_answer_charges_nothing() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("signs");
    let marker_env = marker.to_string_lossy().into_owned();
    let mut core = start(
        root.path(),
        &["x402"],
        &[("FREEDOM_CORED_TEST_X402_SIGN_MARKER", &marker_env)],
    );
    let mut id = 10;
    unlock(&mut core, &mut id);
    let accept = entry(USDC, "10000");
    let reqs = requirements(vec![accept.clone()]);
    let tab = detection(1, &format!("{SELLER}/a"));
    let grant = json!({ "cap_amount": "100000", "window_seconds": 3600 });
    let t = token(&mut core, &mut id, 0, &tab, 0, &accept, Some(grant.clone()));
    result(&pay_with_token(
        &mut core,
        &mut id,
        &t,
        0,
        &tab,
        &reqs,
        0,
        Some(grant),
    ));
    let _ = changed(&mut core, &mut id);
    let (caps_before, signed_before) = (caps(&core), signs(&marker));
    // The request fits one frame; the signed payment, which carries the
    // resource back, and its reply around it don't.
    let mut big = requirements(vec![accept.clone()]);
    big["resource"]["description"] = json!("d".repeat((1 << 20) - 700));
    let params = cap_params(&detection(2, &format!("{SELLER}/b")), &big, false, true);
    let request = json!({ "type": "request", "id": 99, "method": "x402.authorize", "params": params, "context": shell() });
    assert!(serde_json::to_string(&request).unwrap().len() <= 1 << 20);
    let reply = call(&mut core, &mut id, "x402.authorize", params);
    assert_eq!(
        reply["error"]["code"],
        "invalid_argument",
        "{}",
        &reply.to_string()[..300]
    );
    assert_eq!(caps(&core), caps_before, "no charge");
    assert_eq!(signs(&marker), signed_before, "nothing signed");
    // The cap still pays a payment that fits.
    let paid = pay_with_cap(
        &mut core,
        &mut id,
        &detection(3, &format!("{SELLER}/c")),
        &reqs,
    );
    assert_eq!(result(&paid)["charged"], true, "{paid}");
}

/// A narrowing whose answer won't fit one frame (#697): the cap keeps an
/// opaque property of a frame's size, as the codec keeps what it doesn't
/// know. The narrowing is answered with its state unknown, naming the
/// cap, never `too_large`; the file read back has the new amount.
#[test]
fn a_cap_update_too_large_to_answer_is_answered_state_unknown() {
    let root = tempfile::tempdir().unwrap();
    let created = now_s() - 100;
    cap_file(
        root.path(),
        json!({ "capAmount": "50000", "spentAmount": "0", "createdAt": created,
            "expiresAt": created + 7200, "note": "n".repeat(1 << 20) }),
    );
    let mut core = start(root.path(), &["x402"], &[]);
    let mut id = 10;
    unlock(&mut core, &mut id);
    let reply = update(&mut core, &mut id, json!({ "cap_amount": "40000" }));
    assert_eq!(
        reply["result"],
        json!({ "reply_too_large": true, "state": "unknown",
            "reread": { "key": SELLER, "chain_id": 8453, "asset": USDC } }),
        "{}",
        &reply.to_string()[..reply.to_string().len().min(300)]
    );
    let cap = &caps(&core)[SELLER][key_of(USDC)];
    assert_eq!(cap["capAmount"], "40000");
    assert_eq!(cap["note"].as_str().unwrap().len(), 1 << 20);
}

/// A caps file the OS won't read at the hello (its mode `000`) isn't an
/// empty one. Released before anything else, the first payment, a token's
/// with no grant of its own, reads it again and charges the cap that
/// covers it. Still held, a token's payment goes, the cap uncharged, and
/// the reply says the caps couldn't be read (`caps_unread`), as no cap
/// found doesn't. Unix alone: on Windows a hold at the start would keep
/// `serve`'s walk from the file.
#[cfg(unix)]
#[test]
fn a_cap_held_at_the_hello_is_charged_once_it_reads() {
    for released in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let now = now_s();
        cap_file(
            root.path(),
            json!({ "capAmount": "30000", "spentAmount": "0", "createdAt": now - 100, "expiresAt": now + 3600 }),
        );
        let caps_file = root.path().join("userData").join("x402-permissions.json");
        let Some(held) = Unreadable::make(&caps_file) else {
            return;
        };
        let mut core = start(root.path(), &["x402"], &[]);
        let mut id = 10;
        let held = if released {
            drop(held);
            None
        } else {
            Some(held)
        };
        unlock(&mut core, &mut id);
        let accept = entry(USDC, "10000");
        let reqs = requirements(vec![accept.clone()]);
        let tab = detection(1, &format!("{SELLER}/a"));
        let t = token(&mut core, &mut id, 0, &tab, 0, &accept, None);
        let reply = pay_with_token(&mut core, &mut id, &t, 0, &tab, &reqs, 0, None);
        let paid = result(&reply).clone();
        if released {
            assert_eq!(paid["charged"], true, "{paid}");
            assert!(paid.get("caps_unread").is_none(), "{paid}");
            assert_eq!(spent(&core), "10000");
        } else {
            assert_eq!(paid["charged"], false, "{paid}");
            assert_eq!(paid["caps_unread"], true, "{paid}");
            assert_eq!(paid["durable"], false, "{paid}");
            drop(held);
            let text = std::fs::read_to_string(&caps_file).unwrap();
            assert!(text.contains("\"spentAmount\": \"0\""), "{text}");
        }
    }
}

/// Design 0025's rows (DSK-6c, Q35): under a desktop main that declares
/// `sends`, the core writes an x402 payment's history row, committed as it
/// takes `sent` and before the header goes, from what it built the payment
/// from; main's report of the seller's answer, which names the row, finishes
/// it; and at most 64 payments are open.
#[cfg(feature = "testhooks")]
mod rows {
    use super::*;

    const NONCE: &str = "4e4f4e43454e4f4e43454e4f4e43454e4f4e43454e4f4e43454e4f4e43454e4f";
    const HASH: &str = "0x5f00b8a529a515f5873c2681143cdc725b238042cdfba5a2a4cac70cc41b2d31";

    /// A core whose main declares `sends`, with `x402`, the journal and the
    /// history moved, its vault unlocked, and the authorization's nonce
    /// fixed; `env` more of its environment.
    fn start(root: &Path, env: &[(&str, &str)]) -> (Core, u64) {
        let mut all = vec![("FREEDOM_CORED_TEST_X402_NONCE", NONCE)];
        all.extend_from_slice(env);
        let mut core = spawn_env(
            "serve",
            &root.join("identity"),
            &root.join("locks"),
            &[],
            &all,
        );
        std::fs::create_dir_all(&core.grant_root).unwrap();
        let hello = core.call_shell(
            1,
            "core.hello",
            json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["stream"], "grant_root": core.grant_root,
                "grant_moved": ["x402"], "store_moved": ["intents", "payments"],
                "sends": true,
            }),
        );
        assert_eq!(hello["result"]["sends"], true, "{hello}");
        let mut id = 10;
        if root.join("identity").join("identity-vault.json").exists() {
            let unlocked = call(
                &mut core,
                &mut id,
                "vault.unlock",
                json!({ "password_b64": STANDARD.encode("testpass1") }),
            );
            assert!(unlocked["result"].is_object(), "{unlocked}");
            core.events.clear();
        } else {
            unlock(&mut core, &mut id);
        }
        (core, id)
    }

    /// A cap on the seller's USDC of `amount`, nothing spent.
    fn with_cap(root: &Path, amount: &str) {
        let now = now_s();
        cap_file(
            root,
            json!({ "capAmount": amount, "spentAmount": "0", "createdAt": now - 100, "expiresAt": now + 3600 }),
        );
    }

    /// The history, oldest first.
    fn history(core: &mut Core, id: &mut u64) -> Vec<Value> {
        let recent = call_as(
            core,
            id,
            &json!({ "caller": "chrome" }),
            "payments.get_recent",
            json!({ "filters": { "limit": 500 } }),
        );
        let mut rows = result(&recent)["payments"].as_array().unwrap().clone();
        rows.sort_by_key(|row| row["id"].as_i64());
        rows
    }

    fn report(core: &mut Core, id: &mut u64, row: &Value, receipt: Value) -> Value {
        call(
            core,
            id,
            "x402.settle",
            json!({ "payment_id": row, "receipt": receipt }),
        )
    }

    /// A cap's payment from tab `tab`, sent: the reply to `sent`.
    fn sent_by_cap(core: &mut Core, id: &mut u64, tab: u64, reqs: &Value) -> Value {
        let detection = detection(tab, &format!("{SELLER}/a"));
        let paid = pay_with_cap(core, id, &detection, reqs);
        let reservation = result(&paid)["reservation"].as_str().unwrap().to_owned();
        settle(core, id, &reservation, "sent")
    }

    /// What `sent` writes for the seller's USDC entry of `amount`, paid by
    /// account 0 at `url`, under the fixed nonce.
    fn row_sent(url: &str, amount: &str) -> Value {
        json!({
            "kind": "x402", "chainId": 8453, "txHash": null,
            "fromAddress": ACCOUNT_0,
            "toAddress": fc_evm::checksum_address(&fc_evm::parse_address(PAY_TO).unwrap()),
            "asset": USDC.to_lowercase(), "amount": amount, "origin": SELLER, "url": url,
            "status": "no-receipt",
            "metadata": { "authorizationNonce": format!("0x{NONCE}"), "awaitingReceipt": true },
        })
    }

    /// `row`'s members that `expected` names.
    fn named(row: &Value, expected: &Value) -> Value {
        let keys = expected.as_object().unwrap().keys();
        Value::Object(keys.map(|key| (key.clone(), row[key].clone())).collect())
    }

    /// No header without a row: `sent` commits the payment's row
    /// `no-receipt`, with its marker, before it answers, and answers its id;
    /// `x402.authorize` writes none. Main's report finishes it, once: each
    /// of its forms, as `intercept.js` decides them, and a header never
    /// attached. Each write is told of with `send.changed`.
    #[test]
    fn a_payment_sent_has_its_row_and_main_reports_the_answer() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let (mut core, mut id) = start(root.path(), &[]);
        let accept = entry(USDC, "10000");
        let reqs = requirements(vec![accept.clone()]);
        let tab = detection(1, &format!("{SELLER}/a"));
        let paid = pay_with_cap(&mut core, &mut id, &tab, &reqs);
        let reservation = result(&paid)["reservation"].as_str().unwrap().to_owned();
        assert!(history(&mut core, &mut id).is_empty());
        core.events.clear();
        let sent = settle(&mut core, &mut id, &reservation, "sent");
        assert_eq!(
            result(&sent),
            &json!({ "refunded": false, "payment_id": 1 })
        );
        let rows = history(&mut core, &mut id);
        let expected = row_sent(&format!("{SELLER}/a"), "10000");
        assert_eq!(named(&rows[0], &expected), expected);
        assert!(core.events.iter().any(|e| e["event"] == "send.changed"));
        // Settled, with its hash; a second report changes nothing.
        let settled = report(
            &mut core,
            &mut id,
            &json!(1),
            json!({ "status": "settled", "tx_hash": HASH }),
        );
        assert_eq!(result(&settled), &json!({}));
        let row = &history(&mut core, &mut id)[0];
        assert_eq!(
            (&row["status"], &row["txHash"]),
            (&json!("settled"), &json!(HASH))
        );
        assert_eq!(
            row["metadata"],
            json!({ "authorizationNonce": format!("0x{NONCE}") })
        );
        let again = report(&mut core, &mut id, &json!(1), json!({ "status": "failed" }));
        refused(&again, "invalid_argument", None);
        assert_eq!(&history(&mut core, &mut id)[0], row);
        // Each other form, on a payment of its own.
        let cases = [
            (
                json!({ "status": "failed", "tx_hash": HASH.to_uppercase().replace("0X", "0x") }),
                "failed",
                Some(HASH),
                json!({}),
            ),
            (json!({ "status": "failed" }), "failed", None, json!({})),
            (
                json!({ "status": "no-receipt" }),
                "no-receipt",
                None,
                json!({}),
            ),
            (
                json!({ "status": "no-receipt", "reason": "request reissued" }),
                "no-receipt",
                None,
                json!({ "cleanupReason": "request reissued" }),
            ),
            (
                json!({ "status": "no-receipt", "reason": "tab destroyed" }),
                "no-receipt",
                None,
                json!({ "cleanupReason": "tab destroyed" }),
            ),
            (
                json!({ "status": "no-receipt", "reason": "request failed", "request_error": "net::ERR_FAILED" }),
                "no-receipt",
                None,
                json!({ "cleanupReason": "request failed", "requestError": "net::ERR_FAILED" }),
            ),
            (
                json!({ "status": "no-receipt", "reason": "completed without response headers" }),
                "no-receipt",
                None,
                json!({ "cleanupReason": "completed without response headers" }),
            ),
            (
                json!({ "status": "unattached" }),
                "failed",
                None,
                json!({ "cleanupReason": "not attached" }),
            ),
        ];
        for (n, (receipt, status, hash, more)) in cases.into_iter().enumerate() {
            let row_id = json!(n + 2);
            let sent = sent_by_cap(&mut core, &mut id, n as u64 + 2, &reqs);
            assert_eq!(result(&sent)["payment_id"], row_id, "{receipt}");
            let reported = report(&mut core, &mut id, &row_id, receipt.clone());
            assert_eq!(result(&reported), &json!({}), "{receipt}");
            let row = &history(&mut core, &mut id)[n + 1];
            assert_eq!(row["status"], status, "{receipt}");
            assert_eq!(
                row["txHash"],
                hash.map_or(Value::Null, |hash| json!(hash)),
                "{receipt}"
            );
            let mut metadata = json!({ "authorizationNonce": format!("0x{NONCE}") });
            metadata
                .as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            assert_eq!(row["metadata"], metadata, "{receipt}");
            assert!(row["confirmedAt"].is_number(), "{receipt}");
        }
        // A token's payment, whose header main now attaches only after this
        // answer, has its row too; a withheld one none.
        let t = token(&mut core, &mut id, 0, &tab, 0, &accept, None);
        let by_token = pay_with_token(&mut core, &mut id, &t, 0, &tab, &reqs, 0, None);
        let by_token = result(&by_token)["reservation"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            result(&settle(&mut core, &mut id, &by_token, "sent"))["payment_id"],
            10
        );
        let withheld = sent_by_cap(&mut core, &mut id, 30, &reqs);
        assert_eq!(result(&withheld)["payment_id"], 11);
        let kept = pay_with_cap(&mut core, &mut id, &tab, &reqs);
        let kept = result(&kept)["reservation"].as_str().unwrap().to_owned();
        assert_eq!(
            result(&settle(&mut core, &mut id, &kept, "withheld"))["refunded"],
            true
        );
        assert_eq!(history(&mut core, &mut id).len(), 11);
        // A report names an x402 row that waits: no other.
        refused(
            &report(
                &mut core,
                &mut id,
                &json!(99),
                json!({ "status": "failed" }),
            ),
            "invalid_argument",
            None,
        );
    }

    /// A report is held to its bounds, and changes nothing otherwise.
    #[test]
    fn a_report_is_bounded() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let (mut core, mut id) = start(root.path(), &[]);
        let reqs = requirements(vec![entry(USDC, "10000")]);
        sent_by_cap(&mut core, &mut id, 1, &reqs);
        let before = history(&mut core, &mut id);
        let long = "e".repeat(257);
        for params in [
            json!({ "payment_id": 0, "receipt": { "status": "failed" } }),
            json!({ "payment_id": -1, "receipt": { "status": "failed" } }),
            json!({ "payment_id": 1.5, "receipt": { "status": "failed" } }),
            json!({ "payment_id": "1", "receipt": { "status": "failed" } }),
            json!({ "payment_id": 1 }),
            json!({ "payment_id": 1, "receipt": {} }),
            json!({ "payment_id": 1, "receipt": { "status": "pending" } }),
            json!({ "payment_id": 1, "receipt": { "status": "settled" } }),
            json!({ "payment_id": 1, "receipt": { "status": "settled", "tx_hash": &HASH[..65] } }),
            json!({ "payment_id": 1, "receipt": { "status": "settled", "tx_hash": &HASH[2..] } }),
            json!({ "payment_id": 1, "receipt": { "status": "settled", "tx_hash": HASH, "reason": "tab destroyed" } }),
            json!({ "payment_id": 1, "receipt": { "status": "no-receipt", "reason": "gone" } }),
            json!({ "payment_id": 1, "receipt": { "status": "no-receipt", "reason": "tab destroyed", "request_error": "x" } }),
            json!({ "payment_id": 1, "receipt": { "status": "no-receipt", "reason": "request failed" } }),
            json!({ "payment_id": 1, "receipt": { "status": "no-receipt", "reason": "request failed", "request_error": "" } }),
            json!({ "payment_id": 1, "receipt": { "status": "no-receipt", "reason": "request failed", "request_error": long } }),
            json!({ "payment_id": 1, "receipt": { "status": "no-receipt", "tx_hash": HASH } }),
            json!({ "payment_id": 1, "receipt": { "status": "unattached", "tx_hash": HASH } }),
            json!({ "payment_id": 1, "receipt": { "status": "failed", "more": 1 } }),
            json!({ "payment_id": 1, "receipt": { "status": "failed" }, "reservation": "00" }),
        ] {
            let refused_report = call(&mut core, &mut id, "x402.settle", params.clone());
            refused(&refused_report, "invalid_argument", None);
            assert_eq!(history(&mut core, &mut id), before, "{params}");
        }
        let error = "e".repeat(256);
        let receipt =
            json!({ "status": "no-receipt", "reason": "request failed", "request_error": error });
        assert_eq!(
            result(&report(&mut core, &mut id, &json!(1), receipt)),
            &json!({})
        );
    }

    /// `vectors/sends-desktop.json`, whose `name` member.
    fn vectors(name: &str) -> Vec<Value> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sends-desktop.json");
        let mut vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        std::mem::take(vectors[name].as_array_mut().unwrap())
    }

    /// A row's members the reference names, read under design 0025's
    /// differences: addresses checksummed, and the seller's hash in
    /// lowercase, as the core writes every hash.
    fn under_differences(row: &Value) -> Value {
        let mut row = row.clone();
        for member in ["fromAddress", "toAddress"] {
            if let Some(address) = row[member].as_str() {
                row[member] = json!(fc_evm::checksum_address(
                    &fc_evm::parse_address(address).unwrap()
                ));
            }
        }
        if let Some(hash) = row["txHash"].as_str() {
            row["txHash"] = json!(hash.to_lowercase());
        }
        row
    }

    /// Account 0's token payment of `accept` at `url`, sent: the row's id.
    fn sent_by_token(
        core: &mut Core,
        id: &mut u64,
        n: u64,
        accept: &Value,
        reqs: &Value,
        url: &str,
    ) -> Value {
        let tab = detection(n, url);
        let t = token(core, id, 0, &tab, 0, accept, None);
        let paid = pay_with_token(core, id, &t, 0, &tab, reqs, 0, None);
        let reservation = result(&paid)["reservation"].as_str().unwrap().to_owned();
        let sent = settle(core, id, &reservation, "sent");
        result(&sent)["payment_id"].clone()
    }

    /// Each case of `vectors/sends-desktop.json`'s `x402`, through the core:
    /// the payment sent, then main's report of what `intercept.js` saw (the
    /// seller's answer, or which of its four ends came first). The row is
    /// the one `appendX402PaymentRecord` hands the history, under the
    /// differences, and without the marker once reported.
    #[test]
    fn the_x402_rows_are_the_references() {
        let root = tempfile::tempdir().unwrap();
        let (mut core, mut id) = start(root.path(), &[]);
        let cases = vectors("x402");
        assert_eq!(cases.len(), 9);
        for (n, case) in cases.iter().enumerate() {
            let name = case["id"].as_str().unwrap();
            let accept = &case["accept"];
            let url = case["url"].as_str().unwrap();
            let reqs = json!({
                "x402Version": 2, "resource": { "url": url, "description": "An article" },
                "accepts": [accept],
            });
            let row = sent_by_token(&mut core, &mut id, n as u64 + 1, accept, &reqs, url);
            let end = &case["end"];
            // Main's report, as `paymentResponseLoggingHandler` and
            // `finalizeAwaitingResponse` decide it.
            let expected = &case["row"];
            let receipt = match expected["metadata"]["cleanupReason"].as_str() {
                Some(reason) => {
                    let mut receipt = json!({ "status": "no-receipt", "reason": reason });
                    if let Some(error) = end["error"].as_str() {
                        receipt["request_error"] = json!(error);
                    }
                    receipt
                }
                None => {
                    let mut receipt = json!({ "status": expected["status"] });
                    if let Some(hash) = expected["txHash"].as_str() {
                        receipt["tx_hash"] = json!(hash);
                    }
                    receipt
                }
            };
            let reported = report(&mut core, &mut id, &row, receipt);
            assert_eq!(result(&reported), &json!({}), "{name}");
            let rows = history(&mut core, &mut id);
            let written = rows.iter().find(|written| written["id"] == row).unwrap();
            let expected = under_differences(expected);
            assert_eq!(named(written, &expected), expected, "{name}");
        }
    }

    /// A V1 entry gets a row, where the reference's store refuses it
    /// (`vectors/sends-desktop.json`'s `x402V1`, specified): its network's
    /// chain, its USDC in lowercase and its `maxAmountRequired`, as the core
    /// resolved them to pay it, on Base and on Ethereum; `sent` writes it
    /// with its marker, taken off by the report.
    #[test]
    fn a_v1_payment_has_its_row() {
        let root = tempfile::tempdir().unwrap();
        let (mut core, mut id) = start(root.path(), &[]);
        for (n, case) in vectors("x402V1").iter().enumerate() {
            let name = case["id"].as_str().unwrap();
            let accept = &case["accept"];
            let reqs = json!({ "x402Version": 1, "accepts": [accept] });
            let url = case["url"].as_str().unwrap();
            let row = sent_by_token(&mut core, &mut id, n as u64 + 1, accept, &reqs, url);
            assert_eq!(row, n + 1, "{name}");
            let mut expected = under_differences(&case["row"]);
            let written = &history(&mut core, &mut id)[n];
            let mut marked = expected.clone();
            marked["metadata"]["awaitingReceipt"] = json!(true);
            assert_eq!(named(written, &marked), marked, "{name}");
            let reported = report(&mut core, &mut id, &row, json!({ "status": "no-receipt" }));
            assert_eq!(result(&reported), &json!({}), "{name}");
            let written = &history(&mut core, &mut id)[n];
            expected["status"] = json!("no-receipt");
            assert_eq!(named(written, &expected), expected, "{name}");
        }
    }

    /// The core restarted between `x402.authorize` and `sent`: `sent` is
    /// refused (main withholds the header) and no row is written. Restarted
    /// between `sent` and the report: the row stays `no-receipt` with its
    /// marker, and the report after the restart finishes it.
    #[test]
    fn a_restart_on_either_side_of_sent() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let (mut core, mut id) = start(root.path(), &[]);
        let reqs = requirements(vec![entry(USDC, "10000")]);
        let tab = detection(1, &format!("{SELLER}/a"));
        let paid = pay_with_cap(&mut core, &mut id, &tab, &reqs);
        let before_sent = result(&paid)["reservation"].as_str().unwrap().to_owned();
        assert_eq!(
            result(&sent_by_cap(&mut core, &mut id, 2, &reqs))["payment_id"],
            1
        );
        drop(core);
        let (mut core, mut id) = start(root.path(), &[]);
        refused(
            &settle(&mut core, &mut id, &before_sent, "sent"),
            "invalid_argument",
            None,
        );
        let rows = history(&mut core, &mut id);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["status"], "no-receipt");
        assert_eq!(rows[0]["metadata"]["awaitingReceipt"], true);
        let settled = report(
            &mut core,
            &mut id,
            &json!(1),
            json!({ "status": "settled", "tx_hash": HASH }),
        );
        assert_eq!(result(&settled), &json!({}));
        assert_eq!(history(&mut core, &mut id)[0]["status"], "settled");
    }

    /// The core ends after it committed the row and before its answer to
    /// `sent` reached main: main withholds the header, with no row's id to
    /// report, and the marked `no-receipt` row is there at the next start.
    #[test]
    fn a_row_committed_before_a_lost_answer_stays() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let hold = root.path().join("hold");
        std::fs::write(&hold, "x402_row").unwrap();
        let hold_env = hold.to_string_lossy().into_owned();
        let (mut core, mut id) = start(
            root.path(),
            &[("FREEDOM_CORED_TEST_GRANT_WRITE_HOLD", &hold_env)],
        );
        let reqs = requirements(vec![entry(USDC, "10000")]);
        let tab = detection(1, &format!("{SELLER}/a"));
        let paid = pay_with_cap(&mut core, &mut id, &tab, &reqs);
        let reservation = result(&paid)["reservation"].as_str().unwrap().to_owned();
        id += 1;
        core.send(&json!({
            "type": "request", "id": id, "method": "x402.settle", "context": shell(),
            "params": { "reservation": reservation, "outcome": "sent" },
        }));
        let held = root.path().join("hold.held");
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !held.exists() {
            assert!(std::time::Instant::now() < until, "sent never held");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(core);
        std::fs::write(&hold, "").unwrap();
        let (mut core, mut id) = start(root.path(), &[]);
        let rows = history(&mut core, &mut id);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["status"], "no-receipt");
        assert_eq!(rows[0]["metadata"]["awaitingReceipt"], true);
        assert_eq!(spent(&core), "10000");
    }

    /// Codex's A3 on #802: a payment whose row the largest report could
    /// leave past what the history answers of a row is refused at
    /// `x402.authorize`, before its cap is charged. One with room takes the
    /// largest reports: a request's error of 256 characters, each written as
    /// `\u0001`, and a settlement's hash.
    #[test]
    fn a_payment_whose_report_could_find_no_room_is_refused() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let (mut core, mut id) = start(root.path(), &[]);
        let reqs = requirements(vec![entry(USDC, "10000")]);
        let max = fc_protocol::frame::MAX_PAYLOAD;
        let url = |left: usize| format!("{SELLER}/{}", "a".repeat(max - left));
        let tab = detection(1, &url(1_500));
        refused(
            &pay_with_cap(&mut core, &mut id, &tab, &reqs),
            "invalid_argument",
            None,
        );
        assert_eq!(spent(&core), "0");
        assert!(history(&mut core, &mut id).is_empty());
        let control = "\u{1}".repeat(256);
        for (n, receipt) in [
            json!({ "status": "no-receipt", "reason": "request failed", "request_error": control }),
            json!({ "status": "settled", "tx_hash": HASH }),
        ]
        .into_iter()
        .enumerate()
        {
            let tab = detection(n as u64 + 2, &url(5_000));
            let paid = pay_with_cap(&mut core, &mut id, &tab, &reqs);
            let reservation = result(&paid)["reservation"].as_str().unwrap().to_owned();
            let sent = settle(&mut core, &mut id, &reservation, "sent");
            let row = result(&sent)["payment_id"].clone();
            let reported = report(&mut core, &mut id, &row, receipt);
            assert_eq!(result(&reported), &json!({}), "{n}");
        }
    }

    /// Codex's B4 on #802: where the history's next id would pass
    /// `Number.MAX_SAFE_INTEGER`, `sent` commits no row: it is refused
    /// (`storage`), the charge given back, and the history as it was.
    #[test]
    fn sent_commits_no_row_past_the_safe_ids() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let (mut core, mut id) = start(root.path(), &[]);
        let reqs = requirements(vec![entry(USDC, "10000")]);
        assert_eq!(
            result(&sent_by_cap(&mut core, &mut id, 1, &reqs))["payment_id"],
            1
        );
        let file =
            rusqlite::Connection::open(core.grant_root.join("payment-history.sqlite")).unwrap();
        file.execute(
            "UPDATE sqlite_sequence SET seq = 9007199254740991 WHERE name = 'payments'",
            [],
        )
        .unwrap();
        drop(file);
        core.events.clear();
        let refused_sent = sent_by_cap(&mut core, &mut id, 2, &reqs);
        refused(&refused_sent, "storage", None);
        assert_eq!(
            refused_sent["error"]["data"]["refunded"], true,
            "{refused_sent}"
        );
        assert_eq!(spent(&core), "10000");
        assert_eq!(history(&mut core, &mut id).len(), 1);
    }

    /// A row the history can't take refuses `sent` (`storage`): nothing is
    /// paid, the reservation is spent, and its charge goes back to its cap.
    /// Where the caps' file can't be written either, the charge stays, and
    /// `refunded` says so.
    #[test]
    fn a_row_that_cant_be_written_refuses_sent() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let fail = root.path().join("fail");
        std::fs::write(&fail, "").unwrap();
        let fail_env = fail.to_string_lossy().into_owned();
        let (mut core, mut id) = start(
            root.path(),
            &[("FREEDOM_CORED_TEST_GRANT_WRITE_FAIL", &fail_env)],
        );
        let reqs = requirements(vec![entry(USDC, "10000")]);
        assert_eq!(
            result(&sent_by_cap(&mut core, &mut id, 1, &reqs))["payment_id"],
            1
        );
        let held =
            rusqlite::Connection::open(core.grant_root.join("payment-history.sqlite")).unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        let refused_sent = sent_by_cap(&mut core, &mut id, 2, &reqs);
        refused(&refused_sent, "storage", None);
        assert_eq!(
            refused_sent["error"]["data"]["refunded"], true,
            "{refused_sent}"
        );
        assert_eq!(spent(&core), "10000");
        // Both writes failing: the charge stays.
        let tab = detection(3, &format!("{SELLER}/a"));
        let paid = pay_with_cap(&mut core, &mut id, &tab, &reqs);
        let reservation = result(&paid)["reservation"].as_str().unwrap().to_owned();
        std::fs::write(&fail, "x402:write").unwrap();
        let refused_sent = settle(&mut core, &mut id, &reservation, "sent");
        refused(&refused_sent, "storage", None);
        assert_eq!(
            refused_sent["error"]["data"]["refunded"], false,
            "{refused_sent}"
        );
        std::fs::write(&fail, "").unwrap();
        held.execute_batch("ROLLBACK").unwrap();
        assert_eq!(spent(&core), "20000");
        assert_eq!(history(&mut core, &mut id).len(), 1);
    }

    /// 64 payments open at once, and a 65th refused (`busy`) before its cap
    /// is charged; none is dropped for room. Once sent, a payment holds
    /// nothing: 64 reports held back while 64 more payments go, each
    /// finishing its row after.
    #[test]
    fn sixty_four_are_open_and_each_sent_finishes_its_row() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000");
        let (mut core, mut id) = start(root.path(), &[]);
        let reqs = requirements(vec![entry(USDC, "1")]);
        let open: Vec<String> = (0..64)
            .map(|n| {
                let tab = detection(n + 1, &format!("{SELLER}/a"));
                let paid = pay_with_cap(&mut core, &mut id, &tab, &reqs);
                result(&paid)["reservation"].as_str().unwrap().to_owned()
            })
            .collect();
        assert_eq!(spent(&core), "64");
        let tab = detection(100, &format!("{SELLER}/a"));
        refused(&pay_with_cap(&mut core, &mut id, &tab, &reqs), "busy", None);
        assert_eq!(spent(&core), "64");
        for reservation in &open {
            assert!(
                result(&settle(&mut core, &mut id, reservation, "sent"))["payment_id"].is_number()
            );
        }
        for n in 0..64 {
            let sent = sent_by_cap(&mut core, &mut id, 200 + n, &reqs);
            assert_eq!(result(&sent)["payment_id"], 65 + n);
        }
        for row in 1..=128 {
            let reported = report(
                &mut core,
                &mut id,
                &json!(row),
                json!({ "status": "no-receipt" }),
            );
            assert_eq!(result(&reported), &json!({}), "{row}");
        }
        let rows = history(&mut core, &mut id);
        assert_eq!(rows.len(), 128);
        assert!(
            rows.iter()
                .all(|row| row["metadata"].get("awaitingReceipt").is_none())
        );
    }

    /// Reads until each of `ids` is answered, events set aside: the
    /// answers by id, and when `timed` was answered, from `since`.
    fn answers(
        core: &mut Core,
        ids: &[u64],
        timed: u64,
        since: std::time::Instant,
    ) -> (std::collections::BTreeMap<u64, Value>, std::time::Duration) {
        let mut found = std::collections::BTreeMap::new();
        let mut took = std::time::Duration::ZERO;
        while ids.iter().any(|id| !found.contains_key(id)) {
            let message = core.recv();
            if message["type"] == "event" {
                core.events.push(message);
                continue;
            }
            let id = message["id"].as_u64().unwrap();
            if id == timed {
                took = since.elapsed();
            }
            found.insert(id, message);
        }
        (found, took)
    }

    /// Codex's E1 on #802: with another program holding the history, 36
    /// `sent` at once are each refused at once (`storage`) with their charge
    /// given back, but for the one that found it busy: no request waits on
    /// the loop behind another, and `vault.status` asked behind them answers
    /// well within its watchdog. 36 of the user's clearings behind them fail
    /// at once too, as busy. After a restart the cap matches the rows: none
    /// spent, none written.
    #[test]
    fn sends_at_once_under_a_held_history_hold_up_nothing() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let (mut core, mut id) = start(root.path(), &[]);
        let reqs = requirements(vec![entry(USDC, "1")]);
        let reservations: Vec<String> = (0..36)
            .map(|n| {
                let tab = detection(n + 1, &format!("{SELLER}/a"));
                let paid = pay_with_cap(&mut core, &mut id, &tab, &reqs);
                result(&paid)["reservation"].as_str().unwrap().to_owned()
            })
            .collect();
        assert!(history(&mut core, &mut id).is_empty());
        assert_eq!(spent(&core), "36");
        let held =
            rusqlite::Connection::open(core.grant_root.join("payment-history.sqlite")).unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut ids = Vec::new();
        for reservation in &reservations {
            id += 1;
            core.send(&json!({
                "type": "request", "id": id, "method": "x402.settle", "context": shell(),
                "params": { "reservation": reservation, "outcome": "sent" },
            }));
            ids.push(id);
        }
        for _ in 0..36 {
            id += 1;
            core.send(&json!({
                "type": "request", "id": id, "method": "payments.clear", "params": {},
                "context": { "caller": "chrome" },
            }));
            ids.push(id);
        }
        id += 1;
        let status = id;
        let asked = std::time::Instant::now();
        core.send(&json!({
            "type": "request", "id": status, "method": "vault.status", "params": {},
            "context": { "caller": "chrome" },
        }));
        ids.push(status);
        let (found, took) = answers(&mut core, &ids, status, asked);
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
        for sent in &ids[..36] {
            let refused_sent = &found[sent];
            refused(refused_sent, "storage", None);
            assert_eq!(
                refused_sent["error"]["data"]["refunded"], true,
                "{refused_sent}"
            );
        }
        for clear in &ids[36..72] {
            let refused_clear = &found[clear];
            refused(refused_clear, "storage", None);
            assert_eq!(
                refused_clear["error"]["data"]["kind"], "busy",
                "{refused_clear}"
            );
        }
        assert_eq!(spent(&core), "0");
        held.execute_batch("ROLLBACK").unwrap();
        drop(core);
        let (mut core, mut id) = start(root.path(), &[]);
        assert_eq!(spent(&core), "0");
        assert!(history(&mut core, &mut id).is_empty());
        assert_eq!(
            result(&sent_by_cap(&mut core, &mut id, 100, &reqs))["payment_id"],
            1
        );
        assert_eq!(spent(&core), "1");
    }

    /// Codex's E1 on #802: 36 reports at once while another program holds
    /// the history are each taken at once, `vault.status` behind them
    /// answering well within its watchdog; they finish their rows once the
    /// history is free.
    #[test]
    fn reports_at_once_under_a_held_history_land_later() {
        let root = tempfile::tempdir().unwrap();
        with_cap(root.path(), "1000000");
        let (mut core, mut id) = start(root.path(), &[]);
        let reqs = requirements(vec![entry(USDC, "1")]);
        for n in 0..36 {
            assert_eq!(
                result(&sent_by_cap(&mut core, &mut id, n + 1, &reqs))["payment_id"],
                n + 1
            );
        }
        let held =
            rusqlite::Connection::open(core.grant_root.join("payment-history.sqlite")).unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut ids = Vec::new();
        for row in 1..=36 {
            id += 1;
            core.send(&json!({
                "type": "request", "id": id, "method": "x402.settle", "context": shell(),
                "params": { "payment_id": row, "receipt": { "status": "settled", "tx_hash": HASH } },
            }));
            ids.push(id);
        }
        id += 1;
        let status = id;
        let asked = std::time::Instant::now();
        core.send(&json!({
            "type": "request", "id": status, "method": "vault.status", "params": {},
            "context": { "caller": "chrome" },
        }));
        ids.push(status);
        let (found, took) = answers(&mut core, &ids, status, asked);
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
        for report in &ids[..36] {
            assert_eq!(result(&found[report]), &json!({}), "{}", found[report]);
        }
        // A second report of a row whose report is in is refused.
        let again = report(&mut core, &mut id, &json!(1), json!({ "status": "failed" }));
        refused(&again, "invalid_argument", None);
        held.execute_batch("ROLLBACK").unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let rows = history(&mut core, &mut id);
            if rows.iter().all(|row| row["status"] == "settled") {
                assert!(
                    rows.iter()
                        .all(|row| row["metadata"].get("awaitingReceipt").is_none())
                );
                assert!(rows.iter().all(|row| row["txHash"] == HASH));
                break;
            }
            assert!(std::time::Instant::now() < until, "{rows:?}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}
