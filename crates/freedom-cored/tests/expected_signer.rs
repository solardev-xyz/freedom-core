//! The expected signer through the real binary (design 0013, "The
//! expected signer"): `expect: { address, kind }` on `sign.*`,
//! `x402.authorize` and `phone.job`, and the sender an `intent-replace`
//! binds. The core resolves the account as `accounts.resolve { index }`
//! does and compares its kind and its address, the key's for a vault
//! account and the record's for a device's, with what the caller expected;
//! any difference, or an index two records name, is `signer_changed` with
//! `data: { index }`, and nothing is signed, charged, counted or opened.
//! An expected signer that is the one found signs as before.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// `m/44'/60'/0'/0/2`'s key in the `abandon` vault.
const METAMASK: &str = "0xb6716976A3ebe8D39aCEB04372f22Ff8e6802D7A";
const SITE: &str = "https://app.example";
const SELLER: &str = "https://paid.example";
const USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PAY_TO: &str = "0x209693bc6afc0c5328ba36faf03c514ef312287c";
const TO: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const LEDGER: u32 = 1_000_000;
const PHONE: u32 = 1_000_001;
/// An index two records name.
const SHARED: u32 = 3;

fn bytes_of(index: u32) -> [u8; 20] {
    let seed = fc_keys::Mnemonic::parse(ABANDON).unwrap().to_seed();
    let key = fc_keys::freedom::derive_user_wallet(&seed, index).unwrap();
    fc_evm::address_of(key.signing_key())
}

/// The `abandon` vault's account `index` at Freedom's scheme, checksummed:
/// a device's address too.
fn address(index: u32) -> String {
    fc_evm::checksum_address(&bytes_of(index))
}

fn shell() -> Value {
    json!({ "caller": "shell" })
}

fn page() -> Value {
    json!({ "caller": "page", "page": {
        "origin": SITE, "top_origin": SITE, "frame": 1, "navigation": 1, "agent": false,
    } })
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

/// `signer_changed` for `index`, its data the index alone.
fn signer_changed(reply: &Value, index: u32) {
    assert_eq!(reply["error"]["code"], "signer_changed", "{reply}");
    assert_eq!(reply["error"]["data"], json!({ "index": index }), "{reply}");
}

fn meta_path(root: &Path) -> PathBuf {
    root.join("identity").join("vault-meta.json")
}

/// The records: the main account; account 1 storing its old address while
/// its path is another key's; two records at [`SHARED`]; a Ledger; a phone.
fn records() -> Value {
    json!([
        { "index": 0, "name": "Main", "address": address(0) },
        { "index": 1, "name": "Moved", "address": address(1), "path": "m/44'/60'/0'/0/2" },
        { "index": SHARED, "name": "First" },
        { "index": SHARED, "name": "Second", "address": address(4) },
        { "index": LEDGER, "name": "Ledger", "address": address(7), "type": "ledger",
          "path": "44'/60'/0'/0/0", "addressCheck": "matched" },
        { "index": PHONE, "name": "Phone", "address": address(9), "type": "remote",
          "addressCheck": "matched" },
    ])
}

/// A core over `root` with `vault_meta` moved (or not) and `grants` in
/// `grant_moved`, the `abandon` vault imported and unlocked, and
/// [`records`] once moved.
fn start(root: &Path, moved: bool, grants: &[&'static str]) -> (Core, u64) {
    let mut core = spawn("serve", &root.join("identity"), &root.join("locks"), &[]);
    std::fs::create_dir_all(&core.grant_root).unwrap();
    if moved {
        core.store_moved = vec!["vault_meta"];
    }
    core.grant_moved = grants.to_vec();
    assert!(core.hello()["result"].is_object());
    let mut id = 10;
    let imported = call(
        &mut core,
        &mut id,
        "vault.import",
        json!({ "password_b64": STANDARD.encode("testpass1"), "mnemonic_b64": STANDARD.encode(ABANDON),
                "user_knows_password": true }),
    );
    result(&imported);
    if moved {
        let mut meta: Value =
            serde_json::from_str(&std::fs::read_to_string(meta_path(root)).unwrap()).unwrap();
        meta["derivedWallets"] = records();
        std::fs::write(meta_path(root), serde_json::to_string(&meta).unwrap()).unwrap();
        result(&call(&mut core, &mut id, "accounts.list", json!({})));
    }
    (core, id)
}

fn typed() -> Value {
    json!({ "domain": {}, "types": { "M": [] }, "message": {} })
}

/// `method` as `key` signs it, with `expect` if given, `more` added.
fn sign_params(
    core: &mut Core,
    id: &mut u64,
    method: &str,
    key: Value,
    expect: Option<Value>,
) -> Value {
    let mut params = match method {
        "sign.message" => json!({ "key": key, "message": "0x68656c6c6f" }),
        "sign.transaction" => json!({ "key": key, "tx": {
            "type": 2, "chain_id": "1", "nonce": "0", "gas_limit": "21000", "to": TO,
            "value": "1", "data": "0x", "max_fee_per_gas": "2", "max_priority_fee_per_gas": "1",
        } }),
        _ => {
            let hashed = call(
                core,
                id,
                "typed_data.hash",
                json!({ "typed_data": typed() }),
            );
            json!({ "key": key, "typed_data": typed(), "expected_hash": result(&hashed)["hash"] })
        }
    };
    if let Some(expect) = expect {
        params["expect"] = expect;
    }
    params
}

fn sign_as(
    core: &mut Core,
    id: &mut u64,
    method: &str,
    index: u32,
    expect: Option<Value>,
) -> Value {
    let key = json!({ "kind": "account", "index": index });
    let params = sign_params(core, id, method, key, expect);
    call(core, id, method, params)
}

fn expect(address: &str, kind: &str) -> Option<Value> {
    Some(json!({ "address": address, "kind": kind }))
}

/// Signed as `address`: a message's signature recovers to it; a
/// transaction's sender is it; typed data is signed.
fn signed_as(reply: &Value, method: &str, address: &str) {
    match method {
        "sign.message" => {
            let text = result(reply)["signature"].as_str().unwrap();
            let signature: [u8; 65] = fc_evm::parse_bytes(text, "signature")
                .unwrap()
                .try_into()
                .unwrap();
            let digest = fc_evm::eip191_digest(b"hello");
            let signer = fc_evm::recover_address(&digest, &signature).unwrap();
            assert_eq!(fc_evm::checksum_address(&signer), address, "{reply}");
        }
        "sign.transaction" => {
            let raw = fc_evm::parse_bytes(result(reply)["raw"].as_str().unwrap(), "raw").unwrap();
            let sender = fc_evm::decode_signed(&raw).unwrap().signer().unwrap();
            assert_eq!(fc_evm::checksum_address(&sender), address, "{reply}");
        }
        _ => assert!(result(reply)["signature"].is_string(), "{reply}"),
    }
}

const SIGNS: [&str; 3] = ["sign.message", "sign.transaction", "sign.typed_data"];

/// `sign.*` with `expect`: the account the core resolves at the index, its
/// key's address, signs; another address, another kind, the stored address
/// of a record whose key is now another's, an index two records name, a
/// device's gone: `signer_changed`, nothing signed. Without `expect` the
/// shared index is still refused (`ACCOUNT_INDEX_SHARED`), as nothing
/// picks the first record. A locked vault can't say which address its key
/// has: `vault_locked`. A Ledger key expected as another address is
/// refused before the device is asked; as its own, the device is.
#[test]
fn a_signature_is_the_expected_signer_s_or_none() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = start(root.path(), true, &[]);
    let main = address(0);
    for method in SIGNS {
        signed_as(
            &sign_as(&mut core, &mut id, method, 0, expect(&main, "vault")),
            method,
            &main,
        );
        let lower = main.to_lowercase();
        signed_as(
            &sign_as(&mut core, &mut id, method, 0, expect(&lower, "vault")),
            method,
            &main,
        );
        signer_changed(
            &sign_as(&mut core, &mut id, method, 0, expect(&address(1), "vault")),
            0,
        );
        signer_changed(
            &sign_as(&mut core, &mut id, method, 0, expect(&main, "ledger")),
            0,
        );
        // Account 1's record stores its old address; its key is at its path.
        signer_changed(
            &sign_as(&mut core, &mut id, method, 1, expect(&address(1), "vault")),
            1,
        );
        signed_as(
            &sign_as(&mut core, &mut id, method, 1, expect(METAMASK, "vault")),
            method,
            METAMASK,
        );
        signer_changed(
            &sign_as(
                &mut core,
                &mut id,
                method,
                SHARED,
                expect(&address(4), "vault"),
            ),
            SHARED,
        );
        let shared = sign_as(&mut core, &mut id, method, SHARED, None);
        assert_eq!(
            shared["error"]["data"],
            json!({ "code": "ACCOUNT_INDEX_SHARED" }),
            "{shared}"
        );
        signer_changed(
            &sign_as(
                &mut core,
                &mut id,
                method,
                LEDGER,
                expect(&address(7), "vault"),
            ),
            LEDGER,
        );
        signer_changed(
            &sign_as(
                &mut core,
                &mut id,
                method,
                1_000_009,
                expect(&main, "vault"),
            ),
            1_000_009,
        );
        for bad in [
            json!({ "address": main }),
            json!({ "address": main, "kind": "account" }),
        ] {
            let reply = sign_as(&mut core, &mut id, method, 0, Some(bad.clone()));
            assert_eq!(reply["error"]["code"], "invalid_argument", "{bad}: {reply}");
        }
    }
    result(&call(&mut core, &mut id, "vault.lock", json!({})));
    let locked = sign_as(
        &mut core,
        &mut id,
        "sign.message",
        0,
        expect(&main, "vault"),
    );
    assert_eq!(locked["error"]["code"], "vault_locked", "{locked}");
    // A Ledger key: another address is refused before the device is asked.
    let ledger = json!({ "kind": "ledger", "index": LEDGER });
    let params = sign_params(
        &mut core,
        &mut id,
        "sign.message",
        ledger.clone(),
        expect(&address(9), "ledger"),
    );
    signer_changed(&call(&mut core, &mut id, "sign.message", params), LEDGER);
    let params = sign_params(
        &mut core,
        &mut id,
        "sign.message",
        ledger,
        expect(&address(7), "ledger"),
    );
    id += 1;
    core.send(
        &json!({ "type": "request", "id": id, "method": "sign.message",
        "params": params, "context": shell() }),
    );
    loop {
        let message = core.recv();
        if message["type"] == "event" {
            continue;
        }
        assert_eq!(message["method"], "shell.ledger_apdu", "{message}");
        break;
    }
}

/// Before the handoff the core reads no records, and `expect` is checked
/// against the route the request takes: an account key's is the vault's,
/// its key at the index compared, and any other kind expected is a change;
/// a device's (`x402.authorize`'s `device`, `phone.job`) is main's word,
/// its kind and address, which `expect` must match. Without `expect`
/// nothing changes.
#[test]
fn before_the_handoff_expect_is_checked_against_the_route_taken() {
    let root = tempfile::tempdir().unwrap();
    cap_file(root.path());
    let (mut core, mut id) = start(root.path(), false, &["x402"]);
    for method in SIGNS {
        signed_as(
            &sign_as(&mut core, &mut id, method, 1, expect(&address(1), "vault")),
            method,
            &address(1),
        );
        signer_changed(
            &sign_as(&mut core, &mut id, method, 1, expect(&address(0), "vault")),
            1,
        );
        for kind in ["ledger", "phone", "safe"] {
            signer_changed(
                &sign_as(&mut core, &mut id, method, 1, expect(&address(1), kind)),
                1,
            );
        }
        signed_as(
            &sign_as(&mut core, &mut id, method, 1, None),
            method,
            &address(1),
        );
    }
    // A phone's job: main's kind and address.
    let phone = address(9);
    for expected in [
        expect(&address(7), "phone"),
        expect(&phone, "ledger"),
        expect(&phone, "vault"),
    ] {
        signer_changed(&job(&mut core, &mut id, PHONE, &phone, expected), PHONE);
    }
    let opened = job(&mut core, &mut id, PHONE, &phone, expect(&phone, "phone"));
    assert!(result(&opened)["job"].is_string(), "{opened}");
    // A payment: the vault's key with no device, main's device with one.
    let device = || Some(json!({ "kind": "phone", "address": address(9) }));
    for (account, device, expected) in [
        (0, None, expect(&address(0), "phone")),
        (0, None, expect(&address(1), "vault")),
        (PHONE, device(), expect(&address(9), "ledger")),
        (PHONE, device(), expect(&address(7), "phone")),
        (PHONE, device(), expect(&address(9), "vault")),
    ] {
        signer_changed(&pay(&mut core, &mut id, account, device, expected), account);
    }
    assert_eq!(spent(root.path()), "0", "nothing charged");
    let paid = pay(&mut core, &mut id, 0, None, expect(&address(0), "vault"));
    assert_eq!(
        result(&paid)["payload"]["payload"]["authorization"]["from"],
        address(0)
    );
    let handed = pay(
        &mut core,
        &mut id,
        PHONE,
        device(),
        expect(&address(9), "phone"),
    );
    assert!(result(&handed)["device"].is_object(), "{handed}");
    assert_eq!(spent(root.path()), "2000");
}

/// Kinds come before the lock: a phone's record turned into a vault
/// account's (a path at its index) is a changed signer for a phone's job,
/// whether the vault is unlocked or locked, `data` the index alone and no
/// job opened; and an account key expected as a phone is the same, where a
/// locked vault once answered `vault_locked` for a kind it could tell.
#[test]
fn a_phone_turned_vault_account_is_a_changed_signer_locked_or_not() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = start(root.path(), true, &[]);
    let mut meta: Value =
        serde_json::from_str(&std::fs::read_to_string(meta_path(root.path())).unwrap()).unwrap();
    for record in meta["derivedWallets"].as_array_mut().unwrap() {
        if record["index"] == PHONE {
            *record = json!({ "index": PHONE, "name": "Phone", "address": address(9),
                              "path": "m/44'/60'/0'/0/2" });
        }
    }
    std::fs::write(meta_path(root.path()), meta.to_string()).unwrap();
    result(&call(&mut core, &mut id, "accounts.list", json!({})));
    let phone = address(9);
    for locked in [false, true] {
        if locked {
            result(&call(&mut core, &mut id, "vault.lock", json!({})));
        }
        let refused = job(&mut core, &mut id, PHONE, &phone, expect(&phone, "phone"));
        signer_changed(&refused, PHONE);
        for method in SIGNS {
            let refused = sign_as(&mut core, &mut id, method, PHONE, expect(&phone, "phone"));
            signer_changed(&refused, PHONE);
        }
    }
}

/// A signature refused `signer_changed` counts none of a standing rule's
/// uses: five refused, then the rule's five, then its rate.
#[test]
fn a_refused_signer_counts_no_rule_use() {
    let root = tempfile::tempdir().unwrap();
    let granted = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        - 600_000;
    let dapp = json!({ SITE: {
        "origin": SITE, "connectedAt": 1_762_000_000_000_u64, "lastUsed": 1_762_000_000_000_u64,
        "walletIndex": 0, "chainId": 100,
        "autoApprove": { "signing": false, "transactions": [],
            "limited": { "signing": { "grantedAt": granted }, "transactions": [] } },
    } });
    std::fs::create_dir_all(root.path().join("userData")).unwrap();
    std::fs::write(
        root.path().join("userData").join("dapp-permissions.json"),
        dapp.to_string(),
    )
    .unwrap();
    let (mut core, mut id) = start(root.path(), true, &["dapp"]);
    let page_sign = |core: &mut Core, id: &mut u64, expected: &str| {
        let params = json!({ "key": { "kind": "account", "index": 0 }, "message": "0x68656c6c6f",
            "authorization": { "standing": {} }, "expect": { "address": expected, "kind": "vault" } });
        call_as(core, id, &page(), "sign.message", params)
    };
    for _ in 0..5 {
        signer_changed(&page_sign(&mut core, &mut id, &address(1)), 0);
    }
    for _ in 0..5 {
        signed_as(
            &page_sign(&mut core, &mut id, &address(0)),
            "sign.message",
            &address(0),
        );
    }
    let sixth = page_sign(&mut core, &mut id, &address(0));
    assert_eq!(sixth["error"]["data"]["reason"], "rate_limited", "{sixth}");
}

fn cap_key() -> String {
    format!("8453:{}", USDC.to_lowercase())
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A cap over USDC on Base for the seller, `30000` with none spent.
fn cap_file(root: &Path) {
    let now = now_s();
    let dir = root.join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    let text = serde_json::to_string_pretty(&json!({ SELLER: { cap_key(): {
        "capAmount": "30000", "spentAmount": "0", "createdAt": now - 100, "expiresAt": now + 3600,
    } } }))
    .unwrap();
    std::fs::write(dir.join("x402-permissions.json"), text).unwrap();
}

fn spent(root: &Path) -> String {
    let text =
        std::fs::read_to_string(root.join("userData").join("x402-permissions.json")).unwrap();
    let caps: Value = serde_json::from_str(&text).unwrap();
    caps[SELLER][cap_key()]["spentAmount"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A payment of `1000` from `account` under the cap, with `device` and
/// `expect`.
fn pay(
    core: &mut Core,
    id: &mut u64,
    account: u32,
    device: Option<Value>,
    expect: Option<Value>,
) -> Value {
    let mut params = json!({
        "account": account,
        "detection": { "tab": 1, "id": format!("d{id}"), "url": format!("{SELLER}/a") },
        "requirements": {
            "x402Version": 2,
            "resource": { "url": format!("{SELLER}/a"), "description": "An article" },
            "accepts": [{
                "scheme": "exact", "network": "eip155:8453", "amount": "1000", "asset": USDC,
                "payTo": PAY_TO, "maxTimeoutSeconds": 60,
                "extra": { "name": "USD Coin", "version": "2" },
            }],
        },
        "authorization": { "cap": { "agent": false, "attributable": true } },
    });
    if let Some(device) = device {
        params["device"] = device;
    }
    if let Some(expect) = expect {
        params["expect"] = expect;
    }
    call(core, id, "x402.authorize", params)
}

/// `x402.authorize` with `expect`: the account that pays is the one
/// expected, or `signer_changed` before the cap is charged. The vault's
/// key pays as its address; a device's account as its record's.
#[test]
fn a_payment_pays_only_as_the_expected_account() {
    let root = tempfile::tempdir().unwrap();
    cap_file(root.path());
    let (mut core, mut id) = start(root.path(), true, &["x402"]);
    let main = address(0);
    for (account, device, expected) in [
        (0, None, expect(&address(1), "vault")),
        (0, None, expect(&main, "phone")),
        (1, None, expect(&address(1), "vault")),
        (SHARED, None, expect(&address(4), "vault")),
        (
            LEDGER,
            Some(json!({ "kind": "ledger", "address": address(7) })),
            expect(&address(9), "ledger"),
        ),
        (
            PHONE,
            Some(json!({ "kind": "phone", "address": address(9) })),
            expect(&address(9), "ledger"),
        ),
    ] {
        signer_changed(&pay(&mut core, &mut id, account, device, expected), account);
    }
    assert_eq!(spent(root.path()), "0", "nothing charged");
    let paid = pay(&mut core, &mut id, 0, None, expect(&main, "vault"));
    assert_eq!(result(&paid)["charged"], true, "{paid}");
    assert_eq!(
        result(&paid)["payload"]["payload"]["authorization"]["from"],
        main
    );
    let paid = pay(&mut core, &mut id, 1, None, expect(METAMASK, "vault"));
    assert_eq!(
        result(&paid)["payload"]["payload"]["authorization"]["from"],
        METAMASK
    );
    let device = Some(json!({ "kind": "phone", "address": address(9) }));
    let handed = pay(
        &mut core,
        &mut id,
        PHONE,
        device,
        expect(&address(9), "phone"),
    );
    assert!(result(&handed)["device"].is_object(), "{handed}");
    assert_eq!(spent(root.path()), "3000");
}

fn job(core: &mut Core, id: &mut u64, account: u32, address: &str, expect: Option<Value>) -> Value {
    let mut params = json!({ "account": account, "address": address, "method": "message",
        "payload": { "message": "0x68656c6c6f" }, "target": 42 });
    if let Some(expect) = expect {
        params["expect"] = expect;
    }
    call(core, id, "phone.job", params)
}

/// `phone.job` with `expect`: the phone's record, at its address, opens
/// the job; another address or kind is `signer_changed`, no job opened. An
/// index two records name opens none either: `signer_changed` with
/// `expect`, `ACCOUNT_INDEX_SHARED` without.
#[test]
fn a_phone_job_opens_only_for_the_expected_phone() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = start(root.path(), true, &[]);
    let phone = address(9);
    for expected in [
        expect(&address(7), "phone"),
        expect(&phone, "ledger"),
        expect(&phone, "vault"),
    ] {
        signer_changed(&job(&mut core, &mut id, PHONE, &phone, expected), PHONE);
    }
    let shared = address(4);
    let expected = expect(&shared, "phone");
    signer_changed(&job(&mut core, &mut id, SHARED, &shared, expected), SHARED);
    let refused = job(&mut core, &mut id, SHARED, &shared, None);
    assert_eq!(
        refused["error"]["data"],
        json!({ "code": "ACCOUNT_INDEX_SHARED" }),
        "{refused}"
    );
    let opened = job(
        &mut core,
        &mut id,
        PHONE,
        &phone,
        expect(&phone.to_lowercase(), "phone"),
    );
    assert!(result(&opened)["job"].is_string(), "{opened}");
}

/// A replacement signs only as the account whose transaction it replaces:
/// an `intent-replace` whose sender isn't the key at the index it names is
/// `signer_changed`, nothing signed; its own sender's key signs it.
#[test]
fn a_replacement_signs_only_as_its_sender() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = start(root.path(), true, &[]);
    let tx = json!({
        "type": 2, "chain_id": "1", "nonce": "4", "gas_limit": "21000", "to": TO,
        "value": "1", "data": "0x", "max_fee_per_gas": "3", "max_priority_fee_per_gas": "2",
    });
    let intent = "7b0c6c1e-0c62-4a6e-9a49-0d6a3f6d1a07";
    for (sender, signs) in [(address(1), false), (address(0), true)] {
        let issued = call(
            &mut core,
            &mut id,
            "approval.issue",
            json!({ "kind": "intent-replace", "account": 0, "payload": {
                "intent_id": intent, "sender": sender, "tx": tx,
            } }),
        );
        let token = result(&issued)["token"].as_str().unwrap().to_owned();
        let signed = call(
            &mut core,
            &mut id,
            "sign.transaction",
            json!({ "key": { "kind": "account", "index": 0 }, "tx": tx,
                    "authorization": { "token": token, "intent": { "id": intent } } }),
        );
        if signs {
            signed_as(&signed, "sign.transaction", &address(0));
        } else {
            signer_changed(&signed, 0);
        }
    }
}
