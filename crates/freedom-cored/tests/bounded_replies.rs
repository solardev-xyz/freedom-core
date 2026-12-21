//! The final writer (#697; design 0001, "Deadlines, cancellation and
//! commit"), at a test build's lower limit standing in for one frame
//! (`FREEDOM_CORED_TEST_REPLY_LIMIT` from `_FROM`'s id on, and
//! `FREEDOM_CORED_TEST_EVENT_LIMIT`): a read past it is refused
//! `too_large` to its own request; a change's success past it goes with
//! its state unknown, naming what to re-read it by, and the re-read shows
//! the truth; a page's error stays an error; an event past it is dropped;
//! and the core answers on. The real-size cases of each method are with
//! their stores' tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Core, default_grant_root, dirs, spawn_env};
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

/// The bounded reply to a change past one frame: no claim, the members to
/// re-read by.
fn unknown(reread: Value) -> Value {
    json!({ "reply_too_large": true, "state": "unknown", "reread": reread })
}

/// `files` written into the Freedom root a core in `data` will name,
/// before it starts. On Windows its start gives every file there the entry
/// its restricted token reads through (design 0010's walk, in fc-service's
/// `confine::acl`); a file made while the walk runs, in a directory it has
/// listed but not yet marked, gets none, and the core can't read it.
fn seed(data: &std::path::Path, files: &[(&str, &Value)]) {
    let root = default_grant_root(data);
    std::fs::create_dir_all(&root).unwrap();
    for (name, value) in files {
        std::fs::write(
            root.join(name),
            serde_json::to_string_pretty(value).unwrap(),
        )
        .unwrap();
    }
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
/// its state unknown, naming its index and address, and the file holds
/// it; small replies go whole; no event goes at all (none is buffered);
/// and the core answers on.
#[test]
fn nothing_the_core_sends_ends_it() {
    let (_root, data, locks) = dirs();
    let sites: serde_json::Map<String, Value> = (0..3).map(site).collect();
    seed(&data, &[("dapp-permissions.json", &Value::Object(sites))]);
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
    // A change past it: no claim, and what to re-read by.
    let name = "n".repeat(150);
    let added = call_id(
        &mut core,
        1002,
        "accounts.add_mnemonic",
        json!({ "name": name }),
    );
    assert_eq!(
        added["result"],
        unknown(json!({ "index": 1, "address": SECOND })),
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
/// `eth_requestAccounts`): answered with its state unknown, naming the
/// method, not `too_large`; the grant file read back holds the account. A
/// page's read past it is refused as a read.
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
        unknown(json!({ "method": "eth_requestAccounts" })),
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

fn page() -> Value {
    json!({ "caller": "page", "page": {
        "origin": SITE, "top_origin": SITE, "frame": 1, "navigation": 1, "agent": false,
    } })
}

fn page_core(env: &[(&str, &str)], grants: Option<&Value>) -> (tempfile::TempDir, Core) {
    let (root, data, locks) = dirs();
    match grants {
        Some(grants) => seed(&data, &[("dapp-permissions.json", grants)]),
        None => seed(&data, &[]),
    }
    let mut core = spawn_env("serve", &data, &locks, &[], env);
    core.grant_moved = vec!["dapp"];
    assert_eq!(core.hello_fragments()["result"]["protocol"], 2);
    (root, core)
}

/// A page's error is a failure at any size (#697): a chain switch refused
/// at once with error 4902, its message naming the network as main named
/// it, a name whose text is past one frame (an array of 66,000 empty
/// objects: `[object Object]` each), is refused `too_large`, never a
/// bounded success; nothing selected a chain.
#[test]
fn a_switch_refused_at_once_past_a_frame_stays_an_error() {
    let (_root, mut core) = page_core(&[], None);
    let name = vec![json!({}); 66_000];
    let world = json!({
        "enabled": true, "wallets": [], "active": 0,
        "networks": { "100": { "name": name, "available": false } },
    });
    core.send(&json!({
        "type": "request", "id": 10, "method": "eip1193.request",
        "params": { "method": "wallet_switchEthereumChain",
            "params": [{ "chainId": "0x64" }], "world": world },
        "context": page(),
    }));
    let refused = core.response(10);
    assert_eq!(refused["error"]["code"], "too_large", "{refused}");
    assert_eq!(refused["error"]["data"]["reason"], "reply_too_large");
    assert!(!core.grant_root.join("dapp-permissions.json").exists());
}

/// A switch main's recheck denies (the document gone: 4100), answered
/// past the limit: the page's error stays an error, and the grant's chain
/// is as it was.
#[test]
fn a_switch_denied_later_past_the_limit_stays_an_error() {
    let grant = json!({ SITE: { "origin": SITE, "connectedAt": 1, "lastUsed": 1,
        "walletIndex": 0, "chainId": 1, "autoApprove": { "signing": false, "transactions": [] } } });
    let (_root, mut core) = page_core(
        &[
            ("FREEDOM_CORED_TEST_REPLY_LIMIT", "40"),
            ("FREEDOM_CORED_TEST_REPLY_LIMIT_FROM", "10"),
        ],
        Some(&grant),
    );
    let world = json!({
        "enabled": true, "window_chain": 1, "active": 0,
        "wallets": [{ "index": 0, "address": "0xa" }],
        "networks": { "100": { "name": "Gnosis", "available": true } },
    });
    core.send(&json!({
        "type": "request", "id": 10, "method": "eip1193.request",
        "params": { "method": "wallet_switchEthereumChain",
            "params": [{ "chainId": "0x64" }], "world": world },
        "context": page(),
    }));
    let recheck = core.recv();
    assert_eq!(recheck["method"], "approval.recheck", "{recheck}");
    core.send(&json!({ "type": "response", "id": recheck["id"],
        "result": { "live": false, "agent": false } }));
    let denied = core.response(10);
    assert_eq!(
        denied["error"]["data"]["reason"], "reply_too_large",
        "{denied}"
    );
    let file: Value = serde_json::from_slice(
        &std::fs::read(core.grant_root.join("dapp-permissions.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(file[SITE]["chainId"], 1);
}

/// A change whose write stood but whose flush failed, answered past the
/// limit: its state unknown, as any change's past one frame (no claim of
/// durability either way); the file read back holds the change.
#[test]
fn a_change_not_flushed_is_answered_state_unknown() {
    let (root, data, locks) = dirs();
    let fail = root.path().join("fail");
    let mut core = spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[
            ("FREEDOM_CORED_TEST_REPLY_LIMIT", "40"),
            ("FREEDOM_CORED_TEST_REPLY_LIMIT_FROM", "20"),
            (
                "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL",
                fail.to_str().unwrap(),
            ),
        ],
    );
    std::fs::create_dir_all(&core.grant_root).unwrap();
    core.store_moved = vec!["vault_meta"];
    core.hello();
    let imported = call_id(
        &mut core,
        2,
        "vault.import",
        json!({ "password_b64": STANDARD.encode("testpass1"),
            "mnemonic_b64": STANDARD.encode(ABANDON), "user_knows_password": true }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    assert!(call_id(&mut core, 3, "accounts.list", json!({}))["result"].is_object());
    std::fs::write(&fail, "vault_meta:flush\n").unwrap();
    let renamed = call_id(
        &mut core,
        20,
        "accounts.rename",
        json!({ "index": 0, "name": "Renamed" }),
    );
    assert_eq!(
        renamed["result"],
        unknown(json!({ "index": 0 })),
        "{renamed}"
    );
    let file: Value =
        serde_json::from_slice(&std::fs::read(data.join("vault-meta.json")).unwrap()).unwrap();
    assert_eq!(file["derivedWallets"][0]["name"], "Renamed");
}

/// A connect of a site already connected, past the limit: the grant was
/// there (its last use is maintenance), and the answer goes with its state
/// unknown; the grant read back is the same account.
#[test]
fn a_connect_already_granted_past_the_limit_is_answered_state_unknown() {
    let grant = json!({ SITE: { "origin": SITE, "connectedAt": 1, "lastUsed": 1,
        "walletIndex": 0, "chainId": 100, "autoApprove": { "signing": false, "transactions": [] } } });
    let (_root, mut core) = page_core(
        &[
            ("FREEDOM_CORED_TEST_REPLY_LIMIT", "40"),
            ("FREEDOM_CORED_TEST_REPLY_LIMIT_FROM", "10"),
        ],
        Some(&grant),
    );
    let world = json!({
        "enabled": true, "window_chain": 100, "active": 0,
        "wallets": [{ "index": 0, "address": "0xa" }],
        "networks": { "100": { "name": "Gnosis", "available": true } },
    });
    core.send(&json!({
        "type": "request", "id": 10, "method": "eip1193.request",
        "params": { "method": "eth_requestAccounts", "params": [], "world": world },
        "context": page(),
    }));
    let recheck = core.recv();
    assert_eq!(recheck["method"], "approval.recheck", "{recheck}");
    core.send(&json!({ "type": "response", "id": recheck["id"],
        "result": { "live": true, "agent": false } }));
    let answered = core.response(10);
    assert_eq!(
        answered["result"],
        unknown(json!({ "method": "eth_requestAccounts" })),
        "{answered}"
    );
    let file: Value = serde_json::from_slice(
        &std::fs::read(core.grant_root.join("dapp-permissions.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(file[SITE]["walletIndex"], 0);
}

/// A Swarm identity op whose answer main can't take (#697's fourth look):
/// a hello offering streams alone, and a site whose feed entry holds a
/// 1.1 MiB field. Main's `ensureAntWalletIdentity` with `activate` saves
/// the site's new active Bee identity and answers the decorated entry,
/// past a frame: its state unknown, naming the op and the site. The feed
/// store read back is the truth: the Bee identity there and active. A
/// held op that lands later answers through the same writer.
#[test]
fn a_swarm_identity_change_past_a_frame_is_answered_state_unknown() {
    let (_root, data, locks) = dirs();
    let feed = json!({
        "topic": "2d8b6efca0db6410add40ecd6bda25b3ee2d614a8e6c12933931d91cca63c3e4",
        "owner": "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0",
        "manifestReference": "cd".repeat(32), "identityId": "app-scoped:0",
        "createdAt": 1_767_225_560_123_u64, "lastUpdated": null, "lastReference": null,
        "note": "f".repeat(1_100 * 1024),
    });
    let feeds = json!({ "version": 2, "nextPublisherKeyIndex": 1, "origins": { SITE: {
        "activeIdentityId": "app-scoped:0",
        "identities": { "app-scoped:0": {
            "id": "app-scoped:0", "mode": "app-scoped", "publisherKeyIndex": 0,
            "walletIndex": null, "label": "App-scoped identity 1",
            "createdAt": 1_767_225_550_123_u64, "lastUsedAt": null,
        } },
        "feedGranted": true, "grantedAt": 1_767_225_550_123_u64, "feeds": { "blog": feed },
    } } });
    let grants = json!({ SITE: { "origin": SITE, "connectedAt": 1_767_225_540_123_u64,
        "lastUsed": 1_767_225_540_123_u64,
        "autoApprove": { "publish": false, "feeds": true, "signing": true, "messaging": false } } });
    seed(
        &data,
        &[
            ("swarm-feeds.json", &feeds),
            ("swarm-permissions.json", &grants),
        ],
    );
    let mut core = spawn_env("serve", &data, &locks, &[], &[]);
    core.grant_moved = vec!["swarm"];
    core.store_moved = vec!["swarm_stores"];
    assert!(core.hello()["result"].is_object());
    let made = call_id(
        &mut core,
        10,
        "swarm.identities",
        json!({ "op": "ensureAntWalletIdentity", "key": { "string": SITE },
            "options": { "object": [["activate", { "boolean": true }]] } }),
    );
    assert_eq!(
        made["result"],
        unknown(json!({ "op": "ensureAntWalletIdentity", "key": { "string": SITE } })),
        "{}",
        &made.to_string()[..made.to_string().len().min(300)]
    );
    let stored: Value =
        serde_json::from_slice(&std::fs::read(core.grant_root.join("swarm-feeds.json")).unwrap())
            .unwrap();
    let site = &stored["origins"][SITE];
    assert_eq!(site["activeIdentityId"], "bee-wallet", "the re-read");
    assert!(site["identities"]["bee-wallet"].is_object());
}
