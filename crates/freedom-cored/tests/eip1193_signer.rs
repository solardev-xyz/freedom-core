//! A page's signature and send sign only as the account the core resolves
//! by index, and only as the address its prompt showed (G20b; design 0013,
//! "The expected signer"), once `vault_meta` is moved: the real binary,
//! with the test playing main and the chain's node.
//!
//! - **Two records at the granted index:** `personal_sign`,
//!   `eth_signTypedData_v4` and `eth_sendTransaction` answer `-32603` "The
//!   connected account is no longer available" before anything is shown,
//!   quoted or signed, with and without a standing rule that covers them,
//!   whichever record comes first. One record there signs, as before.
//! - **A stored address that isn't the key's:** the prompt (or the unlock a
//!   rule asks for) shows the stored address while the vault is locked;
//!   once unlocked, the key at the index has another, so nothing signs: a
//!   signature answers the same `-32603`, and a send's token, bound to the
//!   address shown, is refused `signer_changed` by `sign.transaction`.
//! - **No address stored:** a prompt with no address to show isn't asked;
//!   a rule's request asks its unlock, and once unlocked the account is
//!   read again and confirmed by the vault, so a prompt the rule falls back
//!   to (past its rate at main's recheck, or its fee needing the user at
//!   its quote) shows the key's address, and the send's token binds it; a
//!   vault locked again or a path refused meanwhile reads and asks nothing.
//!   A Safe with none is gone, locked or not, and so is one that loses its
//!   address while its prompt is open.
//! - **A rule's `{ send }`** carries the sender the vault confirmed for it
//!   as `expect`, and main's signature under `{ standing }`, passing it on,
//!   signs only as that address, however the transaction is spelled and
//!   with two answers live at once.
//! - **A grant past the account range** is the account gone at once.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Core, dirs, spawn_env};
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NOW: u64 = 1_763_000_000_000;
const GWEI: u64 = 1_000_000_000;
const PLAIN: &str = "https://plain.example";
const RULED: &str = "https://ruled.example";
/// The granted account's index.
const INDEX: u32 = 6;
const TO: &str = "0xabababababababababababababababababababab";
const GONE: &str =
    r#"{"error":{"code":-32603,"message":"The connected account is no longer available"}}"#;
/// An `approve` call to `TO`, which `RULED`'s transaction rule covers.
const APPROVE_DATA: &str = "0x095ea7b3000000000000000000000000555555555555555555555555555555555555555500000000000000000000000000000000000000000000000000000000000003e8";

fn bytes_of(index: u32) -> [u8; 20] {
    let seed = fc_keys::Mnemonic::parse(ABANDON).unwrap().to_seed();
    let key = fc_keys::freedom::derive_user_wallet(&seed, index).unwrap();
    fc_evm::address_of(key.signing_key())
}

/// The `abandon` vault's account `index`, checksummed.
fn address(index: u32) -> String {
    fc_evm::checksum_address(&bytes_of(index))
}

/// `PLAIN` and `RULED` connected to account [`INDEX`] on chain 1; `RULED`
/// with Q9's limited rules, given ten minutes before `NOW`: for signing,
/// and for `approve` calls to `TO` with no more value than 5.
fn grants() -> Value {
    let entry = |site: &str, ruled: bool| {
        let mut rules = json!({ "signing": false, "transactions": [] });
        if ruled {
            rules["limited"] = json!({
                "signing": { "grantedAt": NOW - 600_000 },
                "transactions": [{ "to": TO, "selector": "0x095ea7b3", "chainId": 1,
                    "maxValue": "5", "grantedAt": NOW - 600_000 }],
            });
        }
        json!({ "origin": site, "connectedAt": NOW, "lastUsed": NOW, "walletIndex": INDEX,
                "chainId": 1, "autoApprove": rules })
    };
    json!({ PLAIN: entry(PLAIN, false), RULED: entry(RULED, true) })
}

fn meta_path(root: &Path) -> PathBuf {
    root.join("identity").join("vault-meta.json")
}

/// The file with `wallets` as its list, taken in by the next `accounts.*`.
fn write_wallets(core: &mut Core, id: &mut u64, root: &Path, wallets: Value) {
    let mut meta: Value =
        serde_json::from_str(&std::fs::read_to_string(meta_path(root)).unwrap()).unwrap();
    meta["derivedWallets"] = wallets;
    std::fs::write(meta_path(root), serde_json::to_string(&meta).unwrap()).unwrap();
    *id += 1;
    let listed = core.call_shell(*id, "accounts.list", json!({}));
    assert!(listed["result"].is_object(), "{listed}");
}

/// A core whose dApp store and `vault_meta` have moved, holding
/// [`grants`], the `abandon` vault imported and unlocked, its wall clock at
/// `NOW`, chain 1 read from one endpoint, and `wallets` as its records.
fn core(wallets: Value) -> (tempfile::TempDir, Core, u64) {
    core_on(wallets, &["e1"])
}

/// [`core`], chain 1 read from `endpoints` (two give fee evidence that
/// isn't one endpoint's word, which a rule's send needs).
fn core_on(wallets: Value, endpoints: &[&str]) -> (tempfile::TempDir, Core, u64) {
    core_holding(wallets, endpoints, &grants())
}

/// [`core_on`], holding `grants` in place of [`grants`].
fn core_holding(
    wallets: Value,
    endpoints: &[&str],
    grants: &Value,
) -> (tempfile::TempDir, Core, u64) {
    let (root, data, locks) = dirs();
    let (wall, clock) = (root.path().join("wall"), root.path().join("approval"));
    std::fs::write(&wall, NOW.to_string()).unwrap();
    std::fs::write(&clock, "1000000").unwrap();
    let env = [
        ("FREEDOM_CORED_TEST_WALL_CLOCK", wall.to_str().unwrap()),
        ("FREEDOM_CORED_TEST_APPROVAL_CLOCK", clock.to_str().unwrap()),
    ];
    let mut core = spawn_env("serve", &data, &locks, &[], &env);
    std::fs::create_dir_all(&core.grant_root).unwrap();
    let text = serde_json::to_string_pretty(grants).unwrap();
    std::fs::write(core.grant_root.join("dapp-permissions.json"), text).unwrap();
    core.grant_moved = vec!["dapp"];
    core.store_moved = vec!["vault_meta"];
    assert_eq!(core.hello_fragments()["result"]["protocol"], 2);
    let imported = core.call_shell(
        2,
        "vault.import",
        json!({ "password_b64": STANDARD.encode("testpass1"), "mnemonic_b64": STANDARD.encode(ABANDON),
                "user_knows_password": true }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    let chain = json!({
        "chain_id": 1, "display_name": "1", "read_order": ["direct"], "broadcast_order": ["direct"],
        "quorum": { "k": 3, "m": 2, "timeout_ms": 5000 },
        "rpc": endpoints.iter().map(|e| json!({ "endpoint": e, "user_configured": false })).collect::<Vec<_>>(),
        "prover": null, "myotis": false,
    });
    let reply = core.call_shell(3, "chain.configure", json!({ "chains": [chain] }));
    assert!(reply["result"]["generations"].is_object(), "{reply}");
    let mut id = 10;
    write_wallets(&mut core, &mut id, root.path(), wallets);
    (root, core, id)
}

fn page(site: &str) -> Value {
    json!({ "caller": "page", "page": {
        "origin": site, "top_origin": site, "frame": 1, "navigation": 1, "agent": false,
    } })
}

/// Main's world: main's own list, which the core replaces with its own.
fn world() -> Value {
    json!({
        "enabled": true, "chain": null, "window_chain": 1, "paused": true,
        "wallets": [{ "index": INDEX, "name": "Main's word", "address": address(INDEX), "type": "mnemonic" }],
        "networks": { "1": { "name": "Ethereum", "available": true, "symbol": "ETH" } },
    })
}

fn typed() -> Value {
    json!({
        "types": {
            "EIP712Domain": [{ "name": "name", "type": "string" }, { "name": "chainId", "type": "uint256" }],
            "Mail": [{ "name": "contents", "type": "string" }],
        },
        "primaryType": "Mail",
        "domain": { "name": "Ether Mail", "chainId": 1 },
        "message": { "contents": "Hello" },
    })
}

/// The page's request for each method.
fn body(method: &str) -> Value {
    let params = match method {
        "personal_sign" => json!(["0x68656c6c6f", address(INDEX)]),
        "eth_signTypedData_v4" => json!([address(INDEX), typed()]),
        _ => json!([{ "to": TO, "value": "0x5", "data": "0x" }]),
    };
    json!({ "method": method, "params": params, "world": world() })
}

fn ask(core: &mut Core, id: &mut u64, site: &str, method: &str) -> u64 {
    *id += 1;
    core.send(&json!({
        "type": "request", "id": *id, "method": "eip1193.request",
        "params": body(method), "context": page(site),
    }));
    *id
}

fn respond(core: &mut Core, request: &Value, result: Value) {
    core.send(&json!({ "type": "response", "id": request["id"], "result": result }));
}

/// The node's answer to a chain read: the estimate, the gas price, the
/// priority fee.
fn node(request: &Value) -> Value {
    let body: Value = serde_json::from_str(request["params"]["body"].as_str().unwrap()).unwrap();
    let outcome = match body["method"].as_str().unwrap() {
        "eth_estimateGas" => json!({ "result": "0x5208" }),
        "eth_gasPrice" => json!({ "result": format!("{:#x}", 16 * GWEI) }),
        "eth_maxPriorityFeePerGas" => json!({ "result": format!("{:#x}", 2 * GWEI) }),
        _ => json!({ "error": { "code": -32601, "message": "the method does not exist" } }),
    };
    let mut text = json!({ "jsonrpc": "2.0", "id": body["id"] });
    for (key, value) in outcome.as_object().unwrap() {
        text[key] = value.clone();
    }
    json!({ "status": 200, "body": STANDARD.encode(text.to_string()) })
}

/// What main sees next of request `id`, the node's reads answered and
/// main's rechecks answered live: a prompt, or the request's response.
/// `reads` counts the node's reads and `rechecks` main's.
fn next(core: &mut Core, id: u64, reads: &mut usize, rechecks: &mut usize) -> Value {
    loop {
        let message = core.recv();
        match (message["type"].as_str(), message["method"].as_str()) {
            (Some("event"), _) => {}
            (Some("request"), Some("shell.rpc")) => {
                *reads += 1;
                respond(core, &message, node(&message));
            }
            (Some("request"), Some("approval.recheck")) => {
                *rechecks += 1;
                respond(core, &message, json!({ "live": true, "agent": false }));
            }
            (Some("request"), Some("approval.request")) => return message,
            (Some("response"), _) if message["id"] == id => return message,
            _ => panic!("unexpected {message}"),
        }
    }
}

/// Request `id`'s answer, with nothing asked of main and nothing read on
/// the way.
fn answered_at_once(core: &mut Core, id: u64) -> Value {
    let (mut reads, mut rechecks) = (0, 0);
    let reply = next(core, id, &mut reads, &mut rechecks);
    assert_eq!(reply["type"], "response", "asked main: {reply}");
    assert_eq!((reads, rechecks), (0, 0), "{reply}");
    reply["result"].clone()
}

/// Main approves prompt `asked` for request `id`: what follows.
fn approve(core: &mut Core, id: u64, asked: &Value) -> Value {
    let handle = format!("{:064x}", 1000 + asked["id"].as_u64().unwrap());
    let answer = json!({ "prompt": asked["params"]["prompt"], "handle": handle,
        "approve": true, "choices": {}, "world": world() });
    respond(core, asked, answer);
    let (mut reads, mut rechecks) = (0, 0);
    next(core, id, &mut reads, &mut rechecks)
}

/// A message's signature's signer, checksummed.
fn signer(result: &Value) -> String {
    let text = result["result"]
        .as_str()
        .unwrap_or_else(|| panic!("{result}"));
    let signature: [u8; 65] = fc_evm::parse_bytes(text, "signature")
        .unwrap()
        .try_into()
        .unwrap();
    let digest = fc_evm::eip191_digest(b"hello");
    fc_evm::checksum_address(&fc_evm::recover_address(&digest, &signature).unwrap())
}

/// `sign.transaction` as main calls it on `{ send }`, the nonce added.
fn sign_send(core: &mut Core, id: &mut u64, site: &str, send: &Value) -> Value {
    let mut tx = send["tx"].clone();
    tx["nonce"] = json!("7");
    *id += 1;
    core.send(&json!({
        "type": "request", "id": *id, "method": "sign.transaction",
        "params": {
            "key": { "kind": "account", "index": send["account"] }, "tx": tx,
            "authorization": { "token": send["token"], "kind": send["kind"], "handle": send["handle"] },
        },
        "context": page(site),
    }));
    core.until_response(*id)
}

/// Two records at the granted index, either first: every signature and
/// send is the account gone at once, nothing shown, read, rechecked or
/// signed, whether the site's rule covers it or not. Once one record is
/// left there the same requests sign as its key: the rule's at once, the
/// prompt's once approved, and the send's token on `sign.transaction`.
#[test]
fn a_shared_index_signs_and_sends_nothing() {
    for copy_first in [false, true] {
        let mut wallets = vec![
            json!({ "index": 0, "name": "Main", "address": address(0) }),
            json!({ "index": INDEX, "name": "Six", "address": address(INDEX) }),
        ];
        let copy = json!({ "index": INDEX, "name": "Copy", "address": address(11) });
        if copy_first {
            wallets.insert(1, copy);
        } else {
            wallets.push(copy);
        }
        let (root, mut core, mut id) = core(json!(wallets));
        for site in [PLAIN, RULED] {
            for method in [
                "personal_sign",
                "eth_signTypedData_v4",
                "eth_sendTransaction",
            ] {
                let sent = ask(&mut core, &mut id, site, method);
                assert_eq!(
                    answered_at_once(&mut core, sent).to_string(),
                    GONE,
                    "{site} {method}, copy first: {copy_first}"
                );
            }
        }
        // One record at the index: signed as its key.
        write_wallets(
            &mut core,
            &mut id,
            root.path(),
            json!([
                { "index": 0, "name": "Main", "address": address(0) },
                { "index": INDEX, "name": "Six", "address": address(INDEX) },
            ]),
        );
        let (mut reads, mut rechecks) = (0, 0);
        let sent = ask(&mut core, &mut id, RULED, "personal_sign");
        let reply = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(rechecks, 1, "{reply}");
        assert_eq!(signer(&reply["result"]), address(INDEX));
        let sent = ask(&mut core, &mut id, RULED, "eth_signTypedData_v4");
        let reply = next(&mut core, sent, &mut reads, &mut rechecks);
        assert!(reply["result"]["result"].is_string(), "{reply}");
        let sent = ask(&mut core, &mut id, PLAIN, "personal_sign");
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(asked["params"]["kind"], "eth.sign", "{asked}");
        assert_eq!(
            asked["params"]["view"]["account"]["address"],
            address(INDEX)
        );
        let reply = approve(&mut core, sent, &asked);
        assert_eq!(signer(&reply["result"]), address(INDEX));
        let sent = ask(&mut core, &mut id, PLAIN, "eth_sendTransaction");
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(asked["params"]["kind"], "eth.send", "{asked}");
        let reply = approve(&mut core, sent, &asked);
        let send = reply["result"]["send"].clone();
        assert!(send["token"].is_string(), "{reply}");
        let signed = sign_send(&mut core, &mut id, PLAIN, &send);
        let raw = fc_evm::parse_bytes(signed["result"]["raw"].as_str().unwrap(), "raw").unwrap();
        let sender = fc_evm::decode_signed(&raw).unwrap().signer().unwrap();
        assert_eq!(fc_evm::checksum_address(&sender), address(INDEX));
    }
}

/// The record at the granted index stores another address than its key's
/// (a stale copy). While the vault is locked the core's list, and so its
/// prompt, shows the stored one; once unlocked the key at the index is
/// another, so the request signs nothing: a signature, asked through the
/// prompt or the rule's unlock, is the account gone, and a send's token,
/// bound to the address shown, is refused `signer_changed` (`{ index }`)
/// by `sign.transaction`. With the key's own address stored, the same
/// flows sign.
#[test]
fn a_stored_address_its_key_does_not_have_signs_nothing() {
    for (stored, signs) in [(address(11), false), (address(INDEX), true)] {
        let (_root, mut core, mut id) = core(json!([
            { "index": 0, "name": "Main", "address": address(0) },
            { "index": INDEX, "name": "Six", "address": stored },
        ]));
        let lock = |core: &mut Core, id: &mut u64| {
            *id += 1;
            let reply = core.call_shell(*id, "vault.lock", json!({}));
            assert!(reply["result"].is_object(), "{reply}");
        };
        let unlock = |core: &mut Core, id: &mut u64| {
            *id += 1;
            let reply = core.call_shell(
                *id,
                "vault.unlock",
                json!({ "password_b64": STANDARD.encode("testpass1") }),
            );
            assert!(reply["result"].is_object(), "{reply}");
        };
        let (mut reads, mut rechecks) = (0, 0);
        // The rule's request: the unlock is asked, showing the stored
        // address; main unlocks, then approves the unlock.
        lock(&mut core, &mut id);
        let sent = ask(&mut core, &mut id, RULED, "personal_sign");
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(asked["params"]["kind"], "vault.unlock", "{asked}");
        assert_eq!(asked["params"]["view"]["account"]["address"], stored);
        unlock(&mut core, &mut id);
        let reply = approve(&mut core, sent, &asked);
        if signs {
            assert_eq!(signer(&reply["result"]), address(INDEX));
        } else {
            assert_eq!(reply["result"].to_string(), GONE, "{reply}");
        }
        // The prompt's: shown locked, approved once unlocked.
        lock(&mut core, &mut id);
        let sent = ask(&mut core, &mut id, PLAIN, "personal_sign");
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(asked["params"]["kind"], "eth.sign", "{asked}");
        assert_eq!(asked["params"]["view"]["account"]["address"], stored);
        unlock(&mut core, &mut id);
        let reply = approve(&mut core, sent, &asked);
        if signs {
            assert_eq!(signer(&reply["result"]), address(INDEX));
        } else {
            assert_eq!(reply["result"].to_string(), GONE, "{reply}");
        }
        // A send approved while locked: its token binds the address shown;
        // main signs it once unlocked.
        lock(&mut core, &mut id);
        let sent = ask(&mut core, &mut id, PLAIN, "eth_sendTransaction");
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(asked["params"]["kind"], "eth.send", "{asked}");
        assert_eq!(asked["params"]["view"]["account"]["address"], stored);
        let reply = approve(&mut core, sent, &asked);
        let send = reply["result"]["send"].clone();
        assert!(send["token"].is_string(), "{reply}");
        unlock(&mut core, &mut id);
        let signed = sign_send(&mut core, &mut id, PLAIN, &send);
        if signs {
            assert!(signed["result"]["raw"].is_string(), "{signed}");
        } else {
            assert_eq!(signed["error"]["code"], "signer_changed", "{signed}");
            assert_eq!(signed["error"]["data"], json!({ "index": INDEX }));
        }
    }
}

/// Request `body` from `site`: its id.
fn ask_body(core: &mut Core, id: &mut u64, site: &str, body: Value) -> u64 {
    *id += 1;
    core.send(&json!({
        "type": "request", "id": *id, "method": "eip1193.request",
        "params": body, "context": page(site),
    }));
    *id
}

fn grant_file(core: &Core) -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(core.grant_root.join("dapp-permissions.json")).unwrap(),
    )
    .unwrap()
}

/// Two records at the granted index, either first, the active index one
/// of them: the page sees no account there, never the first. `eth_accounts`
/// and a connected key's `eth_requestAccounts` answer `[]`, as for a grant
/// whose account is gone; a new site's connect offers neither record and
/// shows nothing of them, its default the first account it does show; and
/// an approve that picks the index anyway is crossed, nothing written. With
/// one record left there, the page sees it.
#[test]
fn a_page_sees_no_account_at_a_shared_index() {
    const NEW: &str = "https://new.example";
    let accounts = json!({ "method": "eth_accounts", "world": world() });
    let request = json!({ "method": "eth_requestAccounts", "world": world() });
    for copy_first in [false, true] {
        let mut wallets = vec![
            json!({ "index": 0, "name": "Main", "address": address(0) }),
            json!({ "index": INDEX, "name": "Six", "address": address(INDEX) }),
        ];
        let copy = json!({ "index": INDEX, "name": "Copy", "address": address(11) });
        if copy_first {
            wallets.insert(1, copy);
        } else {
            wallets.push(copy);
        }
        let (root, mut core, mut id) = core(json!(wallets));
        let mut meta: Value =
            serde_json::from_str(&std::fs::read_to_string(meta_path(root.path())).unwrap())
                .unwrap();
        meta["activeWalletIndex"] = json!(INDEX);
        std::fs::write(meta_path(root.path()), meta.to_string()).unwrap();
        id += 1;
        assert!(core.call_shell(id, "accounts.list", json!({}))["result"].is_object());
        let (mut reads, mut rechecks) = (0, 0);
        let sent = ask_body(&mut core, &mut id, PLAIN, accounts.clone());
        assert_eq!(answered_at_once(&mut core, sent), json!({ "result": [] }));
        let sent = ask_body(&mut core, &mut id, PLAIN, request.clone());
        let reply = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(reply["result"], json!({ "result": [] }), "{reply}");
        // A new site's connect.
        let sent = ask_body(&mut core, &mut id, NEW, request.clone());
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(asked["params"]["kind"], "eth.connect", "{asked}");
        let view = &asked["params"]["view"];
        let offered: Vec<&Value> = view["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|account| &account["index"])
            .collect();
        assert_eq!(offered, [&json!(0)], "{asked}");
        assert_eq!(view["defaultIndex"], 0, "{asked}");
        assert_eq!(
            asked["params"]["choices"],
            json!({ "walletIndex": [0] }),
            "{asked}"
        );
        let text = asked.to_string();
        for shown in ["Six", "Copy", &address(INDEX), &address(11)] {
            assert!(!text.contains(shown), "{shown}: {asked}");
        }
        let handle = format!("{:064x}", 1000 + asked["id"].as_u64().unwrap());
        let answer = json!({ "prompt": asked["params"]["prompt"], "handle": handle,
            "approve": true, "choices": { "walletIndex": INDEX }, "world": world() });
        respond(&mut core, &asked, answer);
        let reply = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(reply["error"]["data"]["reason"], "mismatch", "{reply}");
        assert!(grant_file(&core).get(NEW).is_none(), "nothing written");
        // One record at the index: seen again.
        write_wallets(
            &mut core,
            &mut id,
            root.path(),
            json!([
                { "index": 0, "name": "Main", "address": address(0) },
                { "index": INDEX, "name": "Six", "address": address(INDEX) },
            ]),
        );
        let sent = ask_body(&mut core, &mut id, PLAIN, accounts.clone());
        assert_eq!(
            answered_at_once(&mut core, sent),
            json!({ "result": [address(INDEX)] })
        );
        let sent = ask_body(&mut core, &mut id, NEW, request.clone());
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(
            asked["params"]["choices"],
            json!({ "walletIndex": [0, INDEX] }),
            "{asked}"
        );
        assert_eq!(asked["params"]["view"]["defaultIndex"], INDEX, "{asked}");
    }
}

fn lock(core: &mut Core, id: &mut u64) {
    *id += 1;
    let reply = core.call_shell(*id, "vault.lock", json!({}));
    assert!(reply["result"].is_object(), "{reply}");
}

fn unlock(core: &mut Core, id: &mut u64) {
    *id += 1;
    let reply = core.call_shell(
        *id,
        "vault.unlock",
        json!({ "password_b64": STANDARD.encode("testpass1") }),
    );
    assert!(reply["result"].is_object(), "{reply}");
}

/// The address a prompt shows is read once, when the request is asked, and
/// carried to the effect. One that isn't an address in any form (stored
/// text the lock leaves on show) is the account gone at once, for a prompt
/// and for a rule's request, nothing shown, read or signed. None at all (a
/// vault account with no stored address, the vault locked) asks no prompt:
/// the request answers the locked vault's `-32603` "Vault is locked", so
/// the user unlocks first; a rule's request, which shows no address, asks
/// its unlock and signs once unlocked. With the vault unlocked the key's
/// address is shown, and the same requests sign.
#[test]
fn a_prompt_shows_a_readable_address_or_is_not_asked() {
    const LOCKED: &str = r#"{"error":{"code":-32603,"message":"Vault is locked"}}"#;
    for stored in [Some("not an address"), None] {
        let mut six = json!({ "index": INDEX, "name": "Six" });
        if let Some(stored) = stored {
            six["address"] = json!(stored);
        }
        let (_root, mut core, mut id) = core(json!([
            { "index": 0, "name": "Main", "address": address(0) },
            six,
        ]));
        let at_once = if stored.is_some() { GONE } else { LOCKED };
        lock(&mut core, &mut id);
        for method in ["personal_sign", "eth_sendTransaction"] {
            let sent = ask(&mut core, &mut id, PLAIN, method);
            assert_eq!(
                answered_at_once(&mut core, sent).to_string(),
                at_once,
                "{stored:?} {method}"
            );
        }
        let (mut reads, mut rechecks) = (0, 0);
        let sent = ask(&mut core, &mut id, RULED, "personal_sign");
        if stored.is_some() {
            assert_eq!(answered_at_once(&mut core, sent).to_string(), GONE);
        } else {
            let asked = next(&mut core, sent, &mut reads, &mut rechecks);
            assert_eq!(asked["params"]["kind"], "vault.unlock", "{asked}");
            unlock(&mut core, &mut id);
            let reply = approve(&mut core, sent, &asked);
            assert_eq!(signer(&reply["result"]), address(INDEX));
            lock(&mut core, &mut id);
        }
        // Unlocked: the key's address shown, and signed as it.
        unlock(&mut core, &mut id);
        let sent = ask(&mut core, &mut id, PLAIN, "personal_sign");
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(asked["params"]["kind"], "eth.sign", "{asked}");
        assert_eq!(
            asked["params"]["view"]["account"]["address"],
            address(INDEX)
        );
        let reply = approve(&mut core, sent, &asked);
        assert_eq!(signer(&reply["result"]), address(INDEX));
    }
}

/// The missing-address fixture: account [`INDEX`] a vault account with no
/// address stored, so the core's list shows none for it while the vault is
/// locked.
fn unstored() -> (tempfile::TempDir, Core, u64) {
    core(json!([
        { "index": 0, "name": "Main", "address": address(0) },
        { "index": INDEX, "name": "Six" },
    ]))
}

/// A rule's signature asked while the vault is locked, for an account with
/// no address stored: its unlock shows none. Q9's burst of five spent while
/// the unlock is open, the rule falls back at main's recheck to the user's
/// prompt, which shows the account read again once unlocked: the key's
/// address, never none. Approved, it signs as that key. With the vault
/// locked again before the unlock is approved, there is still no address
/// to show: the prompt isn't asked, and the request answers the locked
/// vault's `-32603` "Vault is locked".
#[test]
fn a_rule_past_its_rate_after_the_unlock_shows_the_key_s_address() {
    const LOCKED: &str = r#"{"error":{"code":-32603,"message":"Vault is locked"}}"#;
    for relocked in [false, true] {
        let (_root, mut core, mut id) = unstored();
        let (mut reads, mut rechecks) = (0, 0);
        lock(&mut core, &mut id);
        let sent = ask(&mut core, &mut id, RULED, "personal_sign");
        let unlocking = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(unlocking["params"]["kind"], "vault.unlock", "{unlocking}");
        let shown = &unlocking["params"]["view"]["account"]["address"];
        assert!(shown.is_null(), "{unlocking}");
        unlock(&mut core, &mut id);
        for n in 0..5 {
            let other = ask(&mut core, &mut id, RULED, "personal_sign");
            let reply = next(&mut core, other, &mut reads, &mut rechecks);
            assert_eq!(signer(&reply["result"]), address(INDEX), "#{n}");
        }
        if relocked {
            lock(&mut core, &mut id);
            let reply = approve(&mut core, sent, &unlocking);
            assert_eq!(reply["type"], "response", "asked: {reply}");
            assert_eq!(reply["result"].to_string(), LOCKED, "{reply}");
            continue;
        }
        let asked = approve(&mut core, sent, &unlocking);
        assert_eq!(asked["params"]["kind"], "eth.sign", "{asked}");
        assert_eq!(
            asked["params"]["view"]["account"]["address"],
            address(INDEX),
            "{asked}"
        );
        let reply = approve(&mut core, sent, &asked);
        assert_eq!(signer(&reply["result"]), address(INDEX));
    }
}

/// A rule's send of an `approve` call to `TO` (D12's pause off).
fn rule_send() -> Value {
    let mut unpaused = world();
    unpaused["paused"] = json!(false);
    json!({ "method": "eth_sendTransaction", "world": unpaused,
        "params": [{ "to": TO, "value": "0x5", "data": APPROVE_DATA }] })
}

/// Main approves unlock prompt `unlocking` of request `id`; then what
/// follows, the node's reads answered: the next prompt or the response,
/// with the estimates' `from` and the count of reads.
fn unlocked_then(core: &mut Core, id: u64, unlocking: &Value) -> (Value, Vec<Value>, usize) {
    let handle = format!("{:064x}", 1000 + unlocking["id"].as_u64().unwrap());
    respond(
        core,
        unlocking,
        json!({ "prompt": unlocking["params"]["prompt"], "handle": handle,
            "approve": true, "choices": {}, "world": world() }),
    );
    let (mut from, mut reads) = (Vec::new(), 0);
    loop {
        let message = core.recv();
        match (message["type"].as_str(), message["method"].as_str()) {
            (Some("event"), _) => {}
            (Some("request"), Some("shell.rpc")) => {
                reads += 1;
                let text = message["params"]["body"].as_str().unwrap();
                let body: Value = serde_json::from_str(text).unwrap();
                if body["method"] == "eth_estimateGas" {
                    from.push(body["params"][0]["from"].clone());
                }
                respond(core, &message, node(&message));
            }
            (Some("request"), Some("approval.request")) => return (message, from, reads),
            (Some("response"), _) if message["id"] == id => return (message, from, reads),
            _ => panic!("unexpected {message}"),
        }
    }
}

/// A rule's send asked while the vault is locked, for an account with no
/// address stored: its unlock shows none. Once unlocked the account is
/// read again before the quote, and the vault confirms it, so the estimate
/// is from the key's address; the fee check, on one endpoint's evidence,
/// doesn't let it through, and the user is asked, the prompt showing that
/// address. The approve's token binds it: with the record at the index
/// moved to another key, main's `sign.transaction` is refused
/// `signer_changed`. With the vault locked again before the unlock's
/// approve, the answer is the locked vault's; with the record given a
/// stored address and a path the core refuses meanwhile, the account is
/// gone: either way nothing is read, asked or sent.
#[test]
fn a_rule_send_asked_for_its_fee_after_the_unlock_shows_the_key_s_address() {
    const LOCKED: &str = r#"{"error":{"code":-32603,"message":"Vault is locked"}}"#;
    for case in ["confirmed", "locked again", "refused path"] {
        let (root, mut core, mut id) = unstored();
        let (mut reads, mut rechecks) = (0, 0);
        lock(&mut core, &mut id);
        let sent = ask_body(&mut core, &mut id, RULED, rule_send());
        let unlocking = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(unlocking["params"]["kind"], "vault.unlock", "{unlocking}");
        assert_eq!(unlocking["params"]["view"]["reason"], "send");
        let shown = &unlocking["params"]["view"]["account"]["address"];
        assert!(shown.is_null(), "{unlocking}");
        assert_eq!(reads, 0, "nothing quoted before the unlock");
        if case == "refused path" {
            // A path the core never signs at: the list shows the stored
            // address, which no key the core derives has.
            write_wallets(
                &mut core,
                &mut id,
                root.path(),
                json!([
                    { "index": 0, "name": "Main", "address": address(0) },
                    { "index": INDEX, "name": "Six", "address": address(INDEX),
                      "path": "m/44'/60'/0'/0/1" },
                ]),
            );
        }
        unlock(&mut core, &mut id);
        if case == "locked again" {
            lock(&mut core, &mut id);
        }
        let (asked, from, reads) = unlocked_then(&mut core, sent, &unlocking);
        if case != "confirmed" {
            assert_eq!(asked["type"], "response", "{case}: asked {asked}");
            let expected = if case == "locked again" { LOCKED } else { GONE };
            assert_eq!(asked["result"].to_string(), expected, "{case}");
            assert_eq!(reads, 0, "{case}: nothing read");
            continue;
        }
        assert_eq!(from, [json!(address(INDEX))]);
        assert_eq!(asked["params"]["kind"], "eth.send", "{asked}");
        let view = &asked["params"]["view"];
        assert_eq!(view["feeCheck"]["autoApprove"], false, "{asked}");
        assert_eq!(view["account"]["address"], address(INDEX), "{asked}");
        let reply = approve(&mut core, sent, &asked);
        let send = reply["result"]["send"].clone();
        assert!(send["token"].is_string(), "{reply}");
        // The record at the index moved to account 11's key.
        write_wallets(
            &mut core,
            &mut id,
            root.path(),
            json!([
                { "index": 0, "name": "Main", "address": address(0) },
                { "index": INDEX, "name": "Six", "path": "m/44'/60'/11'/0/0" },
            ]),
        );
        let signed = sign_send(&mut core, &mut id, RULED, &send);
        assert_eq!(signed["error"]["code"], "signer_changed", "{signed}");
        assert_eq!(signed["error"]["data"], json!({ "index": INDEX }));
    }
}

/// `sign.transaction` as main calls it on a rule's `{ send }`, under
/// `{ standing }`, the nonce added, and the reply's `expect` passed on as
/// it came. The transaction as main's signer spells it once ethers has
/// read it: `to` checksummed, `data` in lowercase.
fn sign_standing(core: &mut Core, id: &mut u64, send: &Value) -> Value {
    let mut tx = send["tx"].clone();
    tx["nonce"] = json!("7");
    let to = fc_evm::parse_address(tx["to"].as_str().unwrap()).unwrap();
    tx["to"] = json!(fc_evm::checksum_address(&to));
    tx["data"] = json!(tx["data"].as_str().unwrap().to_lowercase());
    let mut params = json!({
        "key": { "kind": "account", "index": send["account"] }, "tx": tx,
        "authorization": { "standing": { "paused": false } },
    });
    if let Some(expect) = send.get("expect") {
        params["expect"] = expect.clone();
    }
    *id += 1;
    core.send(&json!({
        "type": "request", "id": *id, "method": "sign.transaction",
        "params": params, "context": page(RULED),
    }));
    core.until_response(*id)
}

/// A signed transaction's sender, checksummed.
fn sender(signed: &Value) -> String {
    let text = signed["result"]["raw"]
        .as_str()
        .unwrap_or_else(|| panic!("{signed}"));
    let raw = fc_evm::parse_bytes(text, "raw").unwrap();
    let sender = fc_evm::decode_signed(&raw).unwrap().signer().unwrap();
    fc_evm::checksum_address(&sender)
}

/// The record at [`INDEX`] given account `key`'s path, or its own (none)
/// for [`INDEX`].
fn move_key(core: &mut Core, id: &mut u64, root: &Path, key: u32) {
    let mut six = json!({ "index": INDEX, "name": "Six" });
    if key != INDEX {
        six["path"] = json!(format!("m/44'/60'/{key}'/0/0"));
    }
    write_wallets(
        core,
        id,
        root,
        json!([{ "index": 0, "name": "Main", "address": address(0) }, six]),
    );
}

/// A rule's `{ send }` for `body` from `RULED`, its rule answering it.
fn standing(core: &mut Core, id: &mut u64, body: Value) -> Value {
    let (mut reads, mut rechecks) = (0, 0);
    let sent = ask_body(core, id, RULED, body);
    let reply = next(core, sent, &mut reads, &mut rechecks);
    let send = reply["result"]["send"].clone();
    assert_eq!(send["standing"], true, "{reply}");
    send
}

/// The `expect` a rule's `{ send }` carries for account `key`'s address.
fn expect_of(key: u32) -> Value {
    json!({ "address": address(key), "kind": "vault" })
}

/// A rule's `{ send }` carries the index and the transaction, no token,
/// and the sender the vault confirmed for it as `expect: { address, kind:
/// "vault" }`, which main passes on with its signature under
/// `{ standing }`. With the record at the index unchanged it signs as that
/// key; with the record moved to another key between the answer and the
/// signature, it is refused `signer_changed`, nothing signed.
#[test]
fn a_rule_s_send_signs_only_as_the_address_confirmed() {
    let (root, mut core, mut id) = core_on(
        json!([
            { "index": 0, "name": "Main", "address": address(0) },
            { "index": INDEX, "name": "Six", "address": address(INDEX) },
        ]),
        &["e1", "e1b"],
    );
    let first = standing(&mut core, &mut id, rule_send());
    let second = standing(&mut core, &mut id, rule_send());
    assert_eq!(first["expect"], expect_of(INDEX), "{first}");
    assert_eq!(second["expect"], first["expect"], "{second}");
    assert_eq!(
        sender(&sign_standing(&mut core, &mut id, &first)),
        address(INDEX)
    );
    move_key(&mut core, &mut id, root.path(), 11);
    let signed = sign_standing(&mut core, &mut id, &second);
    assert_eq!(signed["error"]["code"], "signer_changed", "{signed}");
    assert_eq!(signed["error"]["data"], json!({ "index": INDEX }));
}

/// The sender a rule's `{ send }` carries doesn't depend on how the page
/// spelled its transaction: a lowercase `to` and mixed-case `data` give
/// the same `expect`, and main's signer, which checksums `to` and
/// lowercases `data`, signs as it, and is refused `signer_changed` once
/// the record at the index is another key's.
#[test]
fn a_rule_s_send_signer_does_not_depend_on_its_spelling() {
    let (root, mut core, mut id) = core_on(
        json!([
            { "index": 0, "name": "Main", "address": address(0) },
            { "index": INDEX, "name": "Six", "address": address(INDEX) },
        ]),
        &["e1", "e1b"],
    );
    let mut body = rule_send();
    let mixed = APPROVE_DATA
        .replacen("5555", "5A5a", 1)
        .replacen("3e8", "3E8", 1);
    body["params"][0]["to"] = json!(TO.to_lowercase());
    body["params"][0]["data"] = json!(mixed);
    let first = standing(&mut core, &mut id, body.clone());
    let second = standing(&mut core, &mut id, body);
    assert_eq!(first["tx"]["data"], mixed, "{first}");
    assert_eq!(first["expect"], expect_of(INDEX), "{first}");
    assert_eq!(second["expect"], expect_of(INDEX), "{second}");
    assert_eq!(
        sender(&sign_standing(&mut core, &mut id, &first)),
        address(INDEX)
    );
    move_key(&mut core, &mut id, root.path(), 11);
    let signed = sign_standing(&mut core, &mut id, &second);
    assert_eq!(signed["error"]["code"], "signer_changed", "{signed}");
}

/// Two rule `{ send }`s live at once for the same document, account and
/// transaction, answered for different keys (the record at the index moved
/// between them): each signs only as its own, in either order of
/// completion, never as the other's.
#[test]
fn two_live_rule_sends_each_sign_only_as_their_own() {
    let (root, mut core, mut id) = core_on(
        json!([
            { "index": 0, "name": "Main", "address": address(0) },
            { "index": INDEX, "name": "Six", "address": address(INDEX) },
        ]),
        &["e1", "e1b"],
    );
    let for_six = standing(&mut core, &mut id, rule_send());
    move_key(&mut core, &mut id, root.path(), 11);
    let for_eleven = standing(&mut core, &mut id, rule_send());
    assert_eq!(for_six["expect"], expect_of(INDEX), "{for_six}");
    assert_eq!(for_eleven["expect"], expect_of(11), "{for_eleven}");
    assert_eq!(for_six["tx"], for_eleven["tx"]);
    // Account 11's key at the index: only its own signs.
    let signed = sign_standing(&mut core, &mut id, &for_six);
    assert_eq!(signed["error"]["code"], "signer_changed", "{signed}");
    assert_eq!(
        sender(&sign_standing(&mut core, &mut id, &for_eleven)),
        address(11)
    );
    // The index's own key again: only its own signs.
    move_key(&mut core, &mut id, root.path(), INDEX);
    assert_eq!(
        sender(&sign_standing(&mut core, &mut id, &for_six)),
        address(INDEX)
    );
    let signed = sign_standing(&mut core, &mut id, &for_eleven);
    assert_eq!(signed["error"]["code"], "signer_changed", "{signed}");
}

/// A grant whose index is past the largest account index (2^31 − 1), with
/// a device's record at that index: no account can be at it, so a
/// signature and a send are the account gone at once, nothing shown, read
/// or rechecked.
#[test]
fn a_grant_past_the_account_range_is_gone_at_once() {
    const FAR: u64 = 2_147_483_648;
    let mut grants = grants();
    grants[PLAIN]["walletIndex"] = json!(FAR);
    let (_root, mut core, mut id) = core_holding(
        json!([
            { "index": 0, "name": "Main", "address": address(0) },
            { "index": FAR, "name": "Far", "address": "0x6666666666666666666666666666666666666666",
              "type": "ledger", "path": "m/44'/60'/0'/0/0" },
        ]),
        &["e1"],
        &grants,
    );
    for method in ["personal_sign", "eth_sendTransaction"] {
        let sent = ask(&mut core, &mut id, PLAIN, method);
        assert_eq!(
            answered_at_once(&mut core, sent).to_string(),
            GONE,
            "{method}"
        );
    }
}

/// A Safe at the granted index whose record stores no address: no unlock
/// gives it one, so a signature and a send are the account gone at once,
/// locked or not, never "Vault is locked".
#[test]
fn an_addressless_safe_is_gone_locked_or_not() {
    let (_root, mut core, mut id) = core(json!([
        { "index": 0, "name": "Main", "address": address(0) },
        { "index": INDEX, "name": "Team", "type": "safe" },
    ]));
    let mut gnosis = world();
    gnosis["window_chain"] = json!(100);
    gnosis["networks"]["100"] = json!({ "name": "Gnosis", "available": true, "symbol": "xDAI" });
    for locked in [true, false] {
        if locked {
            lock(&mut core, &mut id);
        } else {
            unlock(&mut core, &mut id);
        }
        for method in ["personal_sign", "eth_sendTransaction"] {
            let mut body = body(method);
            body["world"] = gnosis.clone();
            let sent = ask_body(&mut core, &mut id, PLAIN, body);
            assert_eq!(
                answered_at_once(&mut core, sent).to_string(),
                GONE,
                "{method}, locked: {locked}"
            );
        }
    }
}

/// A Safe at the granted index, its record's address shown on the prompt,
/// whose record loses that address while the prompt is open: a Safe has no
/// key for an unlock to derive one from, so the approve is the account
/// gone, a signature's and a send's alike, with no device token returned.
/// So is one whose record becomes a vault account's while the vault is
/// locked: the prompt was for the Safe, and a vault account's lock is no
/// Safe's.
#[test]
fn a_safe_that_loses_its_address_while_asked_gets_no_token() {
    const TEAM: &str = "0x4444444444444444444444444444444444444444";
    let mut gnosis = world();
    gnosis["window_chain"] = json!(100);
    gnosis["networks"]["100"] = json!({ "name": "Gnosis", "available": true, "symbol": "xDAI" });
    for (method, vault_now) in [
        ("personal_sign", false),
        ("eth_sendTransaction", false),
        ("personal_sign", true),
        ("eth_sendTransaction", true),
    ] {
        let (root, mut core, mut id) = core(json!([
            { "index": 0, "name": "Main", "address": address(0) },
            { "index": INDEX, "name": "Team", "address": TEAM, "type": "safe" },
        ]));
        let (mut reads, mut rechecks) = (0, 0);
        let mut body = body(method);
        body["world"] = gnosis.clone();
        let sent = ask_body(&mut core, &mut id, PLAIN, body);
        let asked = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(asked["method"], "approval.request", "{method}: {asked}");
        let account = &asked["params"]["view"]["account"];
        assert_eq!(account["address"], TEAM, "{method}: {asked}");
        let replaced = if vault_now {
            json!({ "index": INDEX, "name": "Team" })
        } else {
            json!({ "index": INDEX, "name": "Team", "type": "safe" })
        };
        write_wallets(
            &mut core,
            &mut id,
            root.path(),
            json!([{ "index": 0, "name": "Main", "address": address(0) }, replaced]),
        );
        if vault_now {
            lock(&mut core, &mut id);
        }
        let handle = format!("{:064x}", 1000 + asked["id"].as_u64().unwrap());
        respond(
            &mut core,
            &asked,
            json!({ "prompt": asked["params"]["prompt"], "handle": handle,
                "approve": true, "choices": {}, "world": gnosis }),
        );
        let reply = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(reply["type"], "response", "{method}: {reply}");
        assert!(reply["result"].get("device").is_none(), "{method}: {reply}");
        assert_eq!(
            reply["result"].to_string(),
            GONE,
            "{method}, vault: {vault_now}"
        );
    }
}

/// A rule's signature whose vault is locked while main's recheck is out,
/// after the vault confirmed its account: the signature is refused "Vault
/// is locked" before the rule's use is counted, so once unlocked Q9's
/// burst still has all five, each signed under the rule with no prompt.
#[test]
fn a_rule_signature_the_lock_refuses_counts_no_use() {
    const LOCKED: &str = r#"{"error":{"code":-32603,"message":"Vault is locked"}}"#;
    let (_root, mut core, mut id) = core(json!([
        { "index": 0, "name": "Main", "address": address(0) },
        { "index": INDEX, "name": "Six", "address": address(INDEX) },
    ]));
    let sent = ask(&mut core, &mut id, RULED, "personal_sign");
    let recheck = loop {
        let message = core.recv();
        match (message["type"].as_str(), message["method"].as_str()) {
            (Some("event"), _) => {}
            (Some("request"), Some("approval.recheck")) => break message,
            _ => panic!("unexpected {message}"),
        }
    };
    lock(&mut core, &mut id);
    respond(&mut core, &recheck, json!({ "live": true, "agent": false }));
    let (mut reads, mut rechecks) = (0, 0);
    let reply = next(&mut core, sent, &mut reads, &mut rechecks);
    assert_eq!(reply["result"].to_string(), LOCKED, "{reply}");
    unlock(&mut core, &mut id);
    for n in 0..5 {
        let sent = ask(&mut core, &mut id, RULED, "personal_sign");
        let reply = next(&mut core, sent, &mut reads, &mut rechecks);
        assert_eq!(reply["type"], "response", "#{n} asked: {reply}");
        assert_eq!(signer(&reply["result"]), address(INDEX), "#{n}");
    }
}
