//! The final writer (#697; design 0001, "Deadlines, cancellation and
//! commit"), at a test build's lower limit standing in for one frame
//! (`FREEDOM_CORED_TEST_REPLY_LIMIT` from `_FROM`'s id on, and
//! `FREEDOM_CORED_TEST_EVENT_LIMIT`): a read past it is refused
//! `too_large` to its own request; a change's success past it goes as a
//! bounded success naming what changed, and the change is there; an event
//! past it is dropped; and the core answers on. The real-size cases of
//! each method are with their stores' tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Core, dirs, spawn_env};
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SECOND: &str = "0x78839F6054d7ed13918bAe0473BA31b1Ca9D7265";
const SITE: &str = "https://app.example";

fn call_id(core: &mut Core, id: u64, method: &str, params: Value) -> Value {
    core.send(&json!({
        "type": "request", "id": id, "method": method, "params": params,
        "context": { "caller": "shell" },
    }));
    core.response(id)
}

fn site(n: u32) -> (String, Value) {
    let key = format!("https://s{n}.example");
    let entry = json!({
        "origin": key, "connectedAt": 1_762_000_000_000_u64,
        "lastUsed": 1_762_000_000_000_u64, "walletIndex": 0, "chainId": 100,
    });
    (key, entry)
}

/// Every reply and event at 200 and 10 bytes: the grant store and the
/// file read back are refused as reads; an account added is answered with
/// a bounded success naming its index and address, and the file holds it;
/// small replies go whole; no event goes at all (none is buffered); and
/// the core answers on.
#[test]
fn nothing_the_core_sends_ends_it() {
    let (_root, data, locks) = dirs();
    let mut core = spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[
            ("FREEDOM_CORED_TEST_REPLY_LIMIT", "200"),
            ("FREEDOM_CORED_TEST_REPLY_LIMIT_FROM", "1000"),
            ("FREEDOM_CORED_TEST_EVENT_LIMIT", "10"),
        ],
    );
    std::fs::create_dir_all(&core.grant_root).unwrap();
    let sites: serde_json::Map<String, Value> = (0..3).map(site).collect();
    std::fs::write(
        core.grant_root.join("dapp-permissions.json"),
        serde_json::to_string_pretty(&Value::Object(sites)).unwrap(),
    )
    .unwrap();
    core.store_moved = vec!["vault_meta"];
    core.grant_moved = vec!["dapp"];
    core.hello();
    let imported = call_id(
        &mut core,
        2,
        "vault.import",
        json!({ "password_b64": STANDARD.encode("testpass1"),
            "mnemonic_b64": STANDARD.encode(ABANDON), "user_knows_password": true }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    // Reads past the limit: refused, each to its own id.
    let grants = call_id(
        &mut core,
        1000,
        "approval.grants",
        json!({ "store": "dapp" }),
    );
    assert_eq!(grants["error"]["code"], "too_large", "{grants}");
    assert_eq!(grants["error"]["data"]["reason"], "reply_too_large");
    let meta = call_id(&mut core, 1001, "accounts.meta", json!({}));
    assert_eq!(meta["error"]["data"]["reason"], "reply_too_large", "{meta}");
    // A change past it: committed, and named.
    let name = "n".repeat(150);
    let added = call_id(
        &mut core,
        1002,
        "accounts.add_mnemonic",
        json!({ "name": name }),
    );
    assert_eq!(
        added["result"],
        json!({ "committed": true, "reply_too_large": true, "index": 1, "address": SECOND }),
        "{added}"
    );
    let file: Value =
        serde_json::from_slice(&std::fs::read(data.join("vault-meta.json")).unwrap()).unwrap();
    assert_eq!(file["derivedWallets"][1]["name"], name.as_str());
    // Within it, whole; the lock's event past it, dropped.
    let locked = call_id(&mut core, 1003, "vault.lock", json!({}));
    assert!(locked["result"].is_object(), "{locked}");
    let active = call_id(&mut core, 1004, "accounts.active", json!({}));
    assert_eq!(active["result"], json!({ "index": 0 }), "{active}");
    assert_eq!(core.events, Vec::<Value>::new(), "no event goes");
}

/// A page's connect whose answer is past the limit (an approved
/// `eth_requestAccounts`): the grant is written, and the page's request
/// is answered with a bounded success naming the method, not `too_large`.
/// A page's read past it is refused as a read.
#[test]
fn a_connect_past_the_limit_is_answered_bounded() {
    let (_root, data, locks) = dirs();
    let mut core = spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[
            ("FREEDOM_CORED_TEST_REPLY_LIMIT", "40"),
            ("FREEDOM_CORED_TEST_REPLY_LIMIT_FROM", "31"),
        ],
    );
    std::fs::create_dir_all(&core.grant_root).unwrap();
    core.grant_moved = vec!["dapp"];
    assert_eq!(core.hello_fragments()["result"]["protocol"], 2);
    let world = json!({
        "enabled": true, "window_chain": 100, "active": 0,
        "wallets": [{ "index": 0, "address": "0xa" }, { "index": 1, "address": "0xb" }],
        "networks": { "100": { "name": "Gnosis", "available": true } },
    });
    core.send(&json!({
        "type": "request", "id": 31, "method": "eip1193.request",
        "params": { "method": "eth_requestAccounts", "params": [], "world": world },
        "context": { "caller": "page", "page": {
            "origin": SITE, "top_origin": SITE, "frame": 1, "navigation": 1, "agent": false,
        } },
    }));
    let asked = core.recv();
    assert_eq!(asked["method"], "approval.request", "{asked}");
    core.send(&json!({ "type": "response", "id": asked["id"], "result": {
        "prompt": asked["params"]["prompt"], "handle": format!("{:064x}", 31),
        "approve": true, "choices": { "walletIndex": 1 }, "world": world,
    } }));
    let answered = core.response(31);
    assert_eq!(
        answered["result"],
        json!({ "committed": true, "reply_too_large": true, "method": "eth_requestAccounts" }),
        "{answered}"
    );
    let file: Value = serde_json::from_slice(
        &std::fs::read(core.grant_root.join("dapp-permissions.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(file[SITE]["walletIndex"], 1);
    core.send(&json!({
        "type": "request", "id": 32, "method": "eip1193.request",
        "params": { "method": "eth_chainId", "world": world },
        "context": { "caller": "page", "page": {
            "origin": SITE, "top_origin": SITE, "frame": 1, "navigation": 1, "agent": false,
        } },
    }));
    let read = core.response(32);
    assert_eq!(read["error"]["data"]["reason"], "reply_too_large", "{read}");
}
