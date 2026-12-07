//! SAFE-2's S6 through the real binary (design 0016, SAFE-2's tests,
//! *Owners*): owners who sign after a proposal. A 2-of-3 Safe of two vault
//! accounts and a Ledger, proposed while the vault is locked: the Ledger
//! owner signs the pending SafeTx through `safe.sign_owner` on the device
//! lane (the vault still locked), each read through the core's own chain
//! machine and main's `shell.rpc`, each APDU a `shell.ledger_apdu` main
//! relays to a scripted device; then, unlocked, the board's sweep has the
//! vault owner sign until the threshold. A page's Safe message the same
//! way, through `safe.message_sign`, completed with the reference's join.
//! An entry shell wrote through `safe_pending.set` is never signed
//! (`not_proposed`), and a proposal's mark survives a restart of the core.
//! SAFE-3's C2: a phone owner signs a pending SafeTx and a page's Safe
//! message through its phone job, the Safe held until the job settles, a
//! cancel settling a session's job and a restart ending one, and its
//! signature kept, `durable: false`, when the write's flush fails; and under
//! SAFE-3's field `approval.spend` gives no Safe approval for a
//! `safe-message`. The test plays main, the chrome and Gnosis.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

/// fc-ledger's scripted device (abandon-12) and its runner, the same the
/// crate's own vector tests run.
#[path = "../../fc-ledger/tests/common/mod.rs"]
mod device;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use device::{Device, Owned};
use fc_evm::{U256, checksum_address, to_hex};
use fc_safe::constants::{FALLBACK_HANDLER, SENTINEL, SINGLETON};
use fc_safe::{OwnerSignature, Setup, Signatures};
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// The Ledger's path: abandon-12's key there, which no vault account has.
const LEDGER_PATH: &str = "44'/60'/0'/3";
const VAULT_PATH: &str = "44'/60'/0'/0/0";
const HANDLE: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const CONFIRM_MS: u64 = 300_000;
const APDU_MS: u64 = 15_000;

fn context(caller: &str) -> Value {
    match caller {
        "page" => json!({ "caller": "page", "page": {
            "origin": "https://app.example", "top_origin": "https://app.example",
            "frame": 1, "navigation": 1, "agent": false,
        } }),
        caller => json!({ "caller": caller }),
    }
}

fn send(core: &mut Core, id: u64, caller: &str, method: &str, params: Value) {
    core.send(&json!({
        "type": "request", "id": id, "method": method, "params": params,
        "context": context(caller),
    }));
}

/// A call no `shell.*` request may come before: its result.
fn call(core: &mut Core, id: u64, caller: &str, method: &str, params: Value) -> Value {
    send(core, id, caller, method, params);
    let reply = core.response(id);
    assert!(reply["result"].is_object(), "{method}: {reply}");
    reply["result"].clone()
}

fn word(bytes: &[u8]) -> String {
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(bytes);
    to_hex(&word)[2..].to_owned()
}

/// What Gnosis answers each setup read of the Safe of `owners` with
/// `threshold`, as Freedom made it, at nonce 3.
fn answer(method: &str, params: &Value, owners: &[[u8; 20]], threshold: u8) -> Value {
    let data = params[0]["data"].as_str().unwrap_or("");
    let slot = params[1].as_str().unwrap_or("");
    let words = |words: Vec<String>| Value::String(format!("0x{}", words.concat()));
    let uint = |n: u64| word(&n.to_be_bytes());
    match method {
        "eth_getCode" => json!("0x6080604052"),
        "eth_getStorageAt" if slot == to_hex(&[0u8; 32]) => words(vec![word(&SINGLETON)]),
        "eth_getStorageAt" if slot == to_hex(&fc_safe::reads::FALLBACK_HANDLER_SLOT) => {
            words(vec![word(&FALLBACK_HANDLER)])
        }
        "eth_getStorageAt" => words(vec![uint(0)]),
        "eth_call" if data == "0xa0e67e2b" => {
            let mut list = vec![uint(0x20), uint(owners.len() as u64)];
            list.extend(owners.iter().map(|owner| word(owner)));
            words(list)
        }
        "eth_call" if data == "0xe75235b8" => words(vec![uint(u64::from(threshold))]),
        "eth_call" if data.starts_with("0xcc2f8452") => {
            words(vec![uint(0x40), word(&SENTINEL), uint(0)])
        }
        "eth_call" if data == "0xaffed0e0" => words(vec![uint(3)]),
        other => panic!("{other} {params}"),
    }
}

/// One `shell.ledger_apdu` the core sent.
#[derive(Debug, Clone)]
struct Asked {
    parent: u64,
    apdu: Vec<u8>,
    deadline_ms: u64,
}

/// Plays main until request `id`'s response: every `shell.rpc` read
/// answered alike by both endpoints for the Safe of `owners`, every
/// `shell.ledger_apdu` relayed to `ledger`, as main does (a `6D00` to the
/// first `E0 1A` with `hash_only: "shown"`). The reads' methods, and the
/// APDUs.
fn played(
    core: &mut Core,
    id: u64,
    owners: &[[u8; 20]],
    ledger: &mut Device,
) -> (Value, Vec<String>, Vec<Asked>) {
    let (mut methods, mut apdus) = (Vec::new(), Vec::new());
    loop {
        let message = core.recv();
        match (message["type"].as_str(), message["method"].as_str()) {
            (Some("response"), _) if message["id"] == id => return (message, methods, apdus),
            (Some("request"), Some("shell.rpc")) => {
                let body: Value =
                    serde_json::from_str(message["params"]["body"].as_str().unwrap()).unwrap();
                let method = body["method"].as_str().unwrap();
                methods.push(method.to_owned());
                let text = json!({
                    "jsonrpc": "2.0", "id": body["id"],
                    "result": answer(method, &body["params"], owners, 2),
                });
                core.send(&json!({
                    "type": "response", "id": message["id"],
                    "result": { "status": 200, "body": STANDARD.encode(text.to_string()) },
                }));
            }
            (Some("request"), Some("shell.ledger_apdu")) => {
                let params = &message["params"];
                let asked = Asked {
                    parent: params["for"].as_u64().unwrap(),
                    apdu: device::unhex(params["apdu"].as_str().unwrap()),
                    deadline_ms: params["deadline_ms"].as_u64().unwrap(),
                };
                let answered = ledger.answer(&asked.apdu);
                let result = match device::relay(apdus.len(), &asked.apdu, answered) {
                    Owned::Answer(bytes, shown) => {
                        let mut result = json!({ "answer": device::hex(&bytes) });
                        if shown {
                            result["hash_only"] = json!("shown");
                        }
                        result
                    }
                    other => panic!("{other:?}"),
                };
                apdus.push(asked);
                core.send(&json!({ "type": "response", "id": message["id"], "result": result }));
            }
            (Some("event"), _) => {}
            _ => panic!("unexpected {message}"),
        }
    }
}

/// The APDUs fc-ledger's operation over `typed` (a Safe's typed data, its
/// domain and its primary type alone) sends to a device holding the
/// account at [`LEDGER_PATH`]: what the lane must have carried.
fn stream(typed: &Value, primary: &str, hash: &[u8; 32]) -> Vec<Vec<u8>> {
    let types = json!({ primary: typed["types"][primary].clone() });
    let mut op = fc_ledger::Operation::sign_typed_data(
        device::account_at(LEDGER_PATH),
        &typed["domain"],
        &types,
        &typed["message"],
        None,
        hash,
    )
    .unwrap();
    let mut ledger = signing(*hash);
    let run = device::run_device(&mut op, &mut ledger);
    assert!(run.done.is_ok());
    run.apdus
}

/// A Ledger with the Ethereum app open, holding abandon-12, whose
/// `E0 0C 00 01` signs `hash`.
fn signing(hash: [u8; 32]) -> Device {
    let mut ledger = Device::default();
    ledger.typed_hash = Some(hash);
    ledger
}

/// Each APDU named request `id` in `for`, and only the last, the one the
/// user confirms, waits 5 minutes.
fn lane_shape(apdus: &[Asked], id: u64) {
    assert!(apdus.len() > 3, "{apdus:?}");
    for (at, asked) in apdus.iter().enumerate() {
        assert_eq!(asked.parent, id);
        let wait = if at + 1 == apdus.len() {
            CONFIRM_MS
        } else {
            APDU_MS
        };
        assert_eq!(asked.deadline_ms, wait, "APDU {at}");
    }
}

/// The signature abandon-12's key at `path` makes over `hash`, as the
/// vault and the scripted device both make it.
fn signature_at(path: &str, hash: &[u8; 32]) -> [u8; 65] {
    let key = device::key_at(&fc_ledger::LedgerPath::parse(path).unwrap());
    fc_evm::sign_digest(key.signing_key(), hash).unwrap()
}

fn signed_at(path: &str, hash: &[u8; 32]) -> String {
    to_hex(&signature_at(path, hash))
}

fn hash_of(text: &Value) -> [u8; 32] {
    fc_evm::parse_bytes(text.as_str().unwrap(), "hash")
        .unwrap()
        .try_into()
        .unwrap()
}

/// The core on the profile at `root`, both stores moved, its hello done.
fn started(root: &std::path::Path) -> Core {
    started_env(root, &[])
}

/// [`started`], with `env` in the core's environment too.
fn started_env(root: &std::path::Path, env: &[(&str, &str)]) -> Core {
    let mut vars = vec![MAINS_WORD];
    vars.extend_from_slice(env);
    let mut core = spawn_env(
        "serve",
        &root.join("identity"),
        &root.join("locks"),
        &[],
        &vars,
    );
    std::fs::create_dir_all(&core.grant_root).unwrap();
    core.store_moved = vec!["vault_meta", "safe_pending"];
    assert!(core.hello()["result"].is_object());
    core
}

/// Gnosis, read through two endpoints that must agree.
fn gnosis(core: &mut Core, id: u64) {
    call(
        core,
        id,
        "shell",
        "chain.configure",
        json!({ "chains": [{
            "chain_id": 100, "display_name": "Gnosis Chain",
            "read_order": ["quorum", "direct"], "broadcast_order": ["direct"],
            "quorum": { "k": 2, "m": 2, "timeout_ms": 5000 },
            "rpc": [
                { "endpoint": "https://a.example", "user_configured": false },
                { "endpoint": "https://b.example", "user_configured": false },
            ],
            "prover": null, "myotis": false, "blockscout": null,
        }] }),
    );
}

/// The profile's Safe: its wallet index and address, its owners (the
/// vault's accounts A and B, then the Ledger) and setup, and the Ledger
/// owner's index.
struct World {
    index: u64,
    safe_address: String,
    owners: [[u8; 20]; 3],
    setup: Setup,
    ledger_index: u64,
    password: String,
}

/// The vault imported (A, at index 0), a second vault account B, a Ledger,
/// and the 2-of-3 Safe of the three, marked deployed; Gnosis configured;
/// the vault locked. Requests 2 to 8.
fn world(core: &mut Core) -> World {
    let password = STANDARD.encode("testpass1");
    call(
        core,
        2,
        "shell",
        "vault.import",
        json!({
            "password_b64": password, "mnemonic_b64": STANDARD.encode(ABANDON),
            "overwrite": true, "user_knows_password": true,
        }),
    );
    let b = call(
        core,
        3,
        "shell",
        "accounts.add_mnemonic",
        json!({ "name": "B" }),
    );
    assert_eq!(b["wallet"]["index"], 1);
    let ledger_address = device::account_at(LEDGER_PATH).address;
    let added = call(
        core,
        4,
        "shell",
        "accounts.add_ledger",
        json!({ "address": checksum_address(&ledger_address), "path": LEDGER_PATH }),
    );
    let ledger_index = added["wallet"]["index"].as_u64().unwrap();
    let owners = [
        device::account_at(VAULT_PATH).address,
        fc_evm::parse_address(b["wallet"]["address"].as_str().unwrap()).unwrap(),
        ledger_address,
    ];
    let setup = Setup::new(owners.to_vec(), 2).unwrap();
    let safe_address = checksum_address(&setup.address(&U256::from_u64(7)));
    let safe = call(
        core,
        5,
        "shell",
        "accounts.add_safe",
        json!({ "address": safe_address, "owners": [0, 1, ledger_index], "threshold": 2,
                "salt_nonce": "7" }),
    );
    let index = safe["wallet"]["index"].as_u64().unwrap();
    call(
        core,
        6,
        "shell",
        "accounts.mark_safe_deployed",
        json!({ "index": index, "chain_id": 100 }),
    );
    gnosis(core, 7);
    call(core, 8, "shell", "vault.lock", json!({}));
    World {
        index,
        safe_address,
        owners,
        setup,
        ledger_index,
        password,
    }
}

/// The pending store's file, as JSON.
fn pending_file(core: &Core) -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(core.grant_root.join("safe-pending.json")).unwrap(),
    )
    .unwrap()
}

#[test]
fn a_ledger_owner_signs_later_on_the_lane_and_the_sweep_after_unlock() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("identity")).unwrap();
    let mut core = started(root.path());
    let World {
        index,
        safe_address,
        owners,
        setup,
        ledger_index,
        password,
    } = world(&mut core);
    let ledger_address = owners[2];

    // Proposed while the vault is locked: no owner signs.
    let mut unused = Device::default();
    let tx = json!({ "to": checksum_address(&[0x77; 20]), "value": "1000", "data": "0x" });
    send(
        &mut core,
        9,
        "chrome",
        "safe.prepare",
        json!({ "safe": index, "chain_id": 100, "tx": tx }),
    );
    let (reply, _, _) = played(&mut core, 9, &owners, &mut unused);
    let prepared = reply["result"].clone();
    let hash = hash_of(&prepared["safe_tx_hash"]);
    let token = call(
        &mut core,
        10,
        "shell",
        "approval.issue",
        json!({
            "kind": "safe-send", "account": index,
            "payload": {
                "safe": safe_address, "chain_id": "100",
                "safe_tx": prepared["safe_tx"], "safe_tx_hash": prepared["safe_tx_hash"],
            },
        }),
    )["token"]
        .clone();
    send(
        &mut core,
        11,
        "shell",
        "safe.propose",
        json!({ "safe": index, "safe_tx_hash": prepared["safe_tx_hash"],
                "authorization": { "token": token } }),
    );
    let (reply, _, _) = played(&mut core, 11, &owners, &mut unused);
    assert_eq!(reply["result"]["collected"], 0, "{reply}");

    // The Ledger owner, the vault still locked: the eight reads, then the
    // lane, fc-ledger's stream over the pending SafeTx.
    let mut ledger = signing(hash);
    send(
        &mut core,
        12,
        "chrome",
        "safe.sign_owner",
        json!({ "safe": index, "owner": ledger_index, "safe_tx_hash": prepared["safe_tx_hash"] }),
    );
    let (reply, methods, apdus) = played(&mut core, 12, &owners, &mut ledger);
    let state = &reply["result"];
    assert_eq!(state["collected"], 1, "{reply}");
    assert_eq!(methods.len(), 16, "{methods:?}");
    assert_eq!(methods[14..], ["eth_call"; 2], "the nonce last");
    lane_shape(&apdus, 12);
    let file: Value = serde_json::from_str(
        &std::fs::read_to_string(core.grant_root.join("safe-pending.json")).unwrap(),
    )
    .unwrap();
    let entry = &file[index.to_string()];
    let sent: Vec<Vec<u8>> = apdus.iter().map(|asked| asked.apdu.clone()).collect();
    assert_eq!(sent, stream(&entry["typedData"], "SafeTx", &hash));
    assert_eq!(
        entry["signatures"],
        json!([{ "signer": checksum_address(&ledger_address),
                 "data": signed_at(LEDGER_PATH, &hash) }])
    );

    // Unlocked, the board's sweep: the vault owner A, to the threshold.
    call(
        &mut core,
        13,
        "shell",
        "vault.unlock",
        json!({ "password_b64": password }),
    );
    send(
        &mut core,
        14,
        "shell",
        "safe.sign_owner",
        json!({ "safe": index }),
    );
    let (reply, methods, apdus) = played(&mut core, 14, &owners, &mut unused);
    assert_eq!(reply["result"]["collected"], 2, "{reply}");
    assert_eq!(methods.len(), 16);
    assert!(apdus.is_empty());
    let file: Value = serde_json::from_str(
        &std::fs::read_to_string(core.grant_root.join("safe-pending.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        file[index.to_string()]["signatures"][1],
        json!({ "signer": checksum_address(&owners[0]), "data": signed_at(VAULT_PATH, &hash) })
    );
    // A page never reaches it.
    send(
        &mut core,
        15,
        "page",
        "safe.sign_owner",
        json!({ "safe": index }),
    );
    assert_eq!(core.response(15)["error"]["code"], "forbidden");

    // A page's Safe message, started while the vault is locked.
    let request = json!({ "method": "personal_sign", "params": ["From a Ledger", safe_address] });
    let token = call(
        &mut core,
        16,
        "page",
        "approval.issue",
        json!({
            "kind": "safe-message", "account": index, "handle": HANDLE,
            "payload": {
                "safe": safe_address, "chain_id": "100",
                "method": "personal_sign", "params": request["params"],
            },
        }),
    )["token"]
        .clone();
    call(&mut core, 17, "shell", "vault.lock", json!({}));
    send(
        &mut core,
        18,
        "page",
        "safe.message_start",
        json!({ "safe": index, "request": request,
                "authorization": { "token": token, "handle": HANDLE } }),
    );
    let (reply, _, _) = played(&mut core, 18, &owners, &mut unused);
    let session = reply["result"]["session"].as_str().unwrap().to_owned();
    let message_hash = hash_of(&reply["result"]["state"]["hash"]);
    assert_eq!(reply["result"]["state"]["collected"], 0, "{reply}");
    let mut ledger = signing(message_hash);
    send(
        &mut core,
        19,
        "chrome",
        "safe.message_sign",
        json!({ "safe": index, "session": session, "owner": ledger_index }),
    );
    let (reply, methods, apdus) = played(&mut core, 19, &owners, &mut ledger);
    assert_eq!(reply["result"]["collected"], 1, "{reply}");
    assert_eq!(methods.len(), 16);
    lane_shape(&apdus, 19);
    let digest = fc_evm::eip191_digest(b"From a Ledger");
    let typed = fc_safe::SafeMessage::new(digest).typed_data(&setup.address(&U256::from_u64(7)));
    let sent: Vec<Vec<u8>> = apdus.iter().map(|asked| asked.apdu.clone()).collect();
    assert_eq!(sent, stream(&typed, "SafeMessage", &message_hash));
    call(
        &mut core,
        20,
        "shell",
        "vault.unlock",
        json!({ "password_b64": password }),
    );
    send(
        &mut core,
        21,
        "shell",
        "safe.message_sign",
        json!({ "safe": index, "session": session }),
    );
    let (reply, _, _) = played(&mut core, 21, &owners, &mut unused);
    assert_eq!(reply["result"]["complete"], true, "{reply}");
    let done = call(
        &mut core,
        22,
        "shell",
        "safe.message_complete",
        json!({ "safe": index, "session": session }),
    );
    // The reference's join: one signature per owner, sorted by owner.
    let mut joined = Signatures::new();
    for (path, owner) in [(LEDGER_PATH, ledger_address), (VAULT_PATH, owners[0])] {
        let signature = signature_at(path, &message_hash);
        joined.add(OwnerSignature::check(&message_hash, &signature, &owner, &owners).unwrap());
    }
    assert_eq!(done["signature"], to_hex(&joined.joined()));
}

/// Codex's round 1 on #538, through the binary: shell writes the SafeTx
/// `safe.prepare` built for a transfer through `safe_pending.set`, with a
/// mark of its own in the core's form. The set drops the mark, and neither
/// the board's sweep, a named vault owner nor the Ledger owner signs it,
/// the vault unlocked: `not_proposed`, before any `shell.rpc`, the file
/// unchanged. Then a proposal made while the vault is locked carries the
/// core's mark through a restart of the core: unlocked, the sweep signs it,
/// both vault owners to the threshold.
#[test]
fn a_shell_written_entry_is_never_signed_and_a_proposal_survives_a_restart() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("identity")).unwrap();
    let mut core = started(root.path());
    let w = world(&mut core);
    let key = w.index.to_string();
    let unlock = json!({ "password_b64": w.password });
    call(&mut core, 9, "shell", "vault.unlock", unlock.clone());
    let mut unused = Device::default();
    let tx = json!({ "to": checksum_address(&[0x77; 20]), "value": "1000", "data": "0x" });
    send(
        &mut core,
        10,
        "chrome",
        "safe.prepare",
        json!({ "safe": w.index, "chain_id": 100, "tx": tx }),
    );
    let (reply, _, _) = played(&mut core, 10, &w.owners, &mut unused);
    let prepared = reply["result"].clone();
    let mark = json!({
        "chainId": 100, "safeAddress": w.safe_address, "safeTxHash": prepared["safe_tx_hash"],
    });
    call(
        &mut core,
        11,
        "shell",
        "safe_pending.set",
        json!({ "index": w.index, "entry": {
            "chainId": 100, "safeAddress": w.safe_address, "safeTxData": prepared["safe_tx"],
            "safeTxHash": prepared["safe_tx_hash"], "signatures": [], "coreProposal": mark,
        } }),
    );
    let before = pending_file(&core);
    assert!(before[&key].get("coreProposal").is_none(), "{before}");
    assert_eq!(before[&key]["safeTxHash"], prepared["safe_tx_hash"]);
    for (id, owner) in [
        (12, None),
        (13, Some(0)),
        (14, Some(1)),
        (15, Some(w.ledger_index)),
    ] {
        let mut params = json!({ "safe": w.index });
        if let Some(owner) = owner {
            params["owner"] = json!(owner);
        }
        send(&mut core, id, "shell", "safe.sign_owner", params);
        // The answer comes first: no `shell.rpc`, no `shell.ledger_apdu`.
        let reply = core.response(id);
        assert_eq!(reply["error"]["code"], "invalid_argument", "{reply}");
        assert_eq!(
            reply["error"]["data"]["safe"], "not_proposed",
            "{owner:?}: {reply}"
        );
    }
    assert_eq!(pending_file(&core), before);

    // Discarded; then proposed with the vault locked, and the core restarted.
    call(
        &mut core,
        16,
        "shell",
        "safe.discard",
        json!({ "safe": w.index }),
    );
    call(&mut core, 17, "shell", "vault.lock", json!({}));
    let token = call(
        &mut core,
        18,
        "shell",
        "approval.issue",
        json!({
            "kind": "safe-send", "account": w.index,
            "payload": {
                "safe": w.safe_address, "chain_id": "100",
                "safe_tx": prepared["safe_tx"], "safe_tx_hash": prepared["safe_tx_hash"],
            },
        }),
    )["token"]
        .clone();
    send(
        &mut core,
        19,
        "shell",
        "safe.propose",
        json!({ "safe": w.index, "safe_tx_hash": prepared["safe_tx_hash"],
                "authorization": { "token": token } }),
    );
    let (reply, _, _) = played(&mut core, 19, &w.owners, &mut unused);
    assert_eq!(reply["result"]["collected"], 0, "{reply}");
    assert_eq!(pending_file(&core)[&key]["coreProposal"], mark);
    drop(core);
    let mut core = started(root.path());
    gnosis(&mut core, 2);
    call(&mut core, 3, "shell", "vault.unlock", unlock);
    send(
        &mut core,
        4,
        "shell",
        "safe.sign_owner",
        json!({ "safe": w.index, "safe_tx_hash": prepared["safe_tx_hash"] }),
    );
    let (reply, methods, apdus) = played(&mut core, 4, &w.owners, &mut unused);
    assert_eq!(reply["result"]["collected"], 2, "{reply}");
    assert_eq!(methods.len(), 16);
    assert!(apdus.is_empty());
    let entry = &pending_file(&core)[&key];
    let hash = hash_of(&prepared["safe_tx_hash"]);
    assert_eq!(
        entry["signatures"][0],
        json!({ "signer": checksum_address(&w.owners[0]), "data": signed_at(VAULT_PATH, &hash) })
    );
    assert_eq!(
        entry["signatures"][1]["signer"],
        checksum_address(&w.owners[1])
    );
    assert_eq!(entry["coreProposal"], mark);
}

// --- SAFE-3's C2: a phone owner, through its job ----------------------------

/// The chrome main relays a phone owner's job to.
const TARGET: u64 = 42;

/// The phone's key: abandon-12's user wallet 5, which no vault account
/// here has.
fn phone_key() -> fc_keys::Secp256k1Key {
    let seed = fc_keys::Mnemonic::parse(ABANDON).unwrap().to_seed();
    fc_keys::freedom::derive_user_wallet(&seed, 5).unwrap()
}

fn phone_address() -> [u8; 20] {
    fc_evm::address_of(phone_key().signing_key())
}

/// The phone's signature over `hash`, its `v` as the phone's wallet may
/// write it: 0 or 1.
fn phone_signs_low_v(hash: &[u8; 32]) -> String {
    let mut signature = fc_evm::sign_digest(phone_key().signing_key(), hash).unwrap();
    signature[64] -= 27;
    to_hex(&signature)
}

/// The profile's phone-owned Safe: its wallet index and address, its
/// owners (A and B, the vault's, then the phone), and the phone's index.
struct PhoneWorld {
    index: u64,
    safe_address: String,
    owners: [[u8; 20]; 3],
    phone_index: u64,
}

/// The core on the profile at `root`, both stores moved, its hello done,
/// with SAFE-3's field when `safe3`.
fn started_with(root: &std::path::Path, safe3: bool) -> Core {
    let mut core = spawn_env(
        "serve",
        &root.join("identity"),
        &root.join("locks"),
        &[],
        &[MAINS_WORD],
    );
    std::fs::create_dir_all(&core.grant_root).unwrap();
    let mut hello = json!({
        "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
        "frames": ["stream"], "grant_root": core.grant_root, "grant_moved": [],
        "store_moved": ["vault_meta", "safe_pending"],
    });
    if safe3 {
        hello["safe3"] = json!(true);
    }
    assert!(core.call_shell(1, "core.hello", hello)["result"].is_object());
    core
}

/// The vault imported (A, at index 0), a second vault account B, a phone,
/// matched, and the 2-of-3 Safe of the three, marked deployed; Gnosis
/// configured; the vault locked. Requests 2 to 9.
fn phone_world(core: &mut Core) -> PhoneWorld {
    let password = STANDARD.encode("testpass1");
    call(
        core,
        2,
        "shell",
        "vault.import",
        json!({
            "password_b64": password, "mnemonic_b64": STANDARD.encode(ABANDON),
            "overwrite": true, "user_knows_password": true,
        }),
    );
    let b = call(
        core,
        3,
        "shell",
        "accounts.add_mnemonic",
        json!({ "name": "B" }),
    );
    let phone = call(
        core,
        4,
        "shell",
        "accounts.add_remote",
        json!({ "name": "Phone", "address": checksum_address(&phone_address()) }),
    );
    let phone_index = phone["wallet"]["index"].as_u64().unwrap();
    // A new phone record starts unchecked (`phone-add-unchecked`): the phone
    // answers as the account (main's Check on Phone, or a phone signature
    // main verified) before it can own a Safe.
    let checked = call(
        core,
        5,
        "shell",
        "accounts.record_address_check",
        json!({ "type": "remote", "index": phone_index, "matched": true }),
    );
    assert_eq!(checked["address_check"], "matched", "{checked}");
    let owners = [
        device::account_at(VAULT_PATH).address,
        fc_evm::parse_address(b["wallet"]["address"].as_str().unwrap()).unwrap(),
        phone_address(),
    ];
    let setup = Setup::new(owners.to_vec(), 2).unwrap();
    let safe_address = checksum_address(&setup.address(&U256::from_u64(7)));
    let safe = call(
        core,
        6,
        "shell",
        "accounts.add_safe",
        json!({ "address": safe_address, "owners": [0, 1, phone_index], "threshold": 2,
                "salt_nonce": "7" }),
    );
    let index = safe["wallet"]["index"].as_u64().unwrap();
    call(
        core,
        7,
        "shell",
        "accounts.mark_safe_deployed",
        json!({ "index": index, "chain_id": 100 }),
    );
    gnosis(core, 8);
    call(core, 9, "shell", "vault.lock", json!({}));
    PhoneWorld {
        index,
        safe_address,
        owners,
        phone_index,
    }
}

/// A transfer prepared, minted and proposed with the vault locked, so no
/// owner signs: requests `id` to `id + 2`. The prepared answer.
fn proposed_locked(core: &mut Core, w: &PhoneWorld, id: u64) -> Value {
    let mut unused = Device::default();
    let tx = json!({ "to": checksum_address(&[0x77; 20]), "value": "1000", "data": "0x" });
    send(
        core,
        id,
        "chrome",
        "safe.prepare",
        json!({ "safe": w.index, "chain_id": 100, "tx": tx }),
    );
    let (reply, _, _) = played(core, id, &w.owners, &mut unused);
    let prepared = reply["result"].clone();
    let token = call(
        core,
        id + 1,
        "shell",
        "approval.issue",
        json!({
            "kind": "safe-send", "account": w.index,
            "payload": {
                "safe": w.safe_address, "chain_id": "100",
                "safe_tx": prepared["safe_tx"], "safe_tx_hash": prepared["safe_tx_hash"],
            },
        }),
    )["token"]
        .clone();
    send(
        core,
        id + 2,
        "shell",
        "safe.propose",
        json!({ "safe": w.index, "safe_tx_hash": prepared["safe_tx_hash"],
                "authorization": { "token": token } }),
    );
    let (reply, _, _) = played(core, id + 2, &w.owners, &mut unused);
    assert_eq!(reply["result"]["collected"], 0, "{reply}");
    prepared
}

/// A phone owner's step (`safe.sign_owner` or `safe.message_sign`, from the
/// chrome) played through its reads: its job, checked for the phone's
/// address and typed data hashing to `hash`, after the eight reads from
/// both endpoints, the nonce last.
fn phone_job(
    core: &mut Core,
    id: u64,
    w: &PhoneWorld,
    method: &str,
    params: Value,
    hash: &[u8; 32],
) -> String {
    let mut unused = Device::default();
    send(core, id, "chrome", method, params);
    let (reply, methods, apdus) = played(core, id, &w.owners, &mut unused);
    let phone = &reply["result"]["phone"];
    assert_eq!(phone["expires_in_ms"], 300_000, "{reply}");
    assert_eq!(methods.len(), 16, "{methods:?}");
    assert_eq!(methods[14..], ["eth_call"; 2], "the nonce last");
    assert!(apdus.is_empty());
    let request = &phone["request"];
    assert_eq!(request["method"], "eth_signTypedData_v4");
    assert_eq!(request["params"].as_array().unwrap().len(), 2);
    assert_eq!(request["params"][0], checksum_address(&phone_address()));
    let mut typed: Value = serde_json::from_str(request["params"][1].as_str().unwrap()).unwrap();
    typed["types"]
        .as_object_mut()
        .unwrap()
        .remove("EIP712Domain");
    let asked =
        fc_evm::typed_data_hash(&typed["domain"], &typed["types"], &typed["message"]).unwrap();
    assert_eq!(asked, *hash);
    phone["job"].as_str().unwrap().to_owned()
}

/// A phone owner signs the pending SafeTx through its job, over the wire:
/// `safe.sign_owner` with `target` reads the setup from both endpoints and
/// answers the job, whose request asks the phone's address to sign the
/// entry's SafeTx; meanwhile the Safe is held (a discard and the sweep are
/// `SAFE_BUSY`); `phone.sent` and `phone.result` only from the target; the
/// phone's `v` 0 or 1 is written as 27 or 28 and the answer is `{ state }`;
/// a replay is `settled`; and the Safe is free again.
#[test]
fn a_phone_owner_signs_through_its_job_over_the_wire() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("identity")).unwrap();
    let mut core = started(root.path());
    let w = phone_world(&mut core);
    let prepared = proposed_locked(&mut core, &w, 10);
    let hash = hash_of(&prepared["safe_tx_hash"]);
    let params = json!({ "safe": w.index, "owner": w.phone_index,
                         "safe_tx_hash": prepared["safe_tx_hash"], "target": TARGET });
    let job = phone_job(&mut core, 13, &w, "safe.sign_owner", params, &hash);
    let before = pending_file(&core);
    // The Safe waits for the job.
    for (id, method) in [(14, "safe.discard"), (15, "safe.sign_owner")] {
        send(&mut core, id, "shell", method, json!({ "safe": w.index }));
        let reply = core.response(id);
        assert_eq!(
            reply["error"]["data"]["safe"], "SAFE_BUSY",
            "{method}: {reply}"
        );
    }
    send(
        &mut core,
        16,
        "chrome",
        "phone.sent",
        json!({ "job": job, "sender": TARGET + 1 }),
    );
    assert_eq!(core.response(16)["error"]["data"]["reason"], "wrong_sender");
    assert_eq!(
        call(
            &mut core,
            17,
            "chrome",
            "phone.sent",
            json!({ "job": job, "sender": TARGET })
        ),
        json!({})
    );
    let answer = phone_signs_low_v(&hash);
    send(
        &mut core,
        18,
        "chrome",
        "phone.result",
        json!({ "job": job, "sender": TARGET + 1, "result": answer }),
    );
    assert_eq!(core.response(18)["error"]["data"]["reason"], "wrong_sender");
    assert_eq!(pending_file(&core), before);
    let reply = call(
        &mut core,
        19,
        "chrome",
        "phone.result",
        json!({ "job": job, "sender": TARGET, "result": answer }),
    );
    assert_eq!(reply["state"]["collected"], 1, "{reply}");
    assert!(reply.get("signature").is_none());
    let entry = &pending_file(&core)[w.index.to_string()];
    let mut written = parse_bytes_65(&answer);
    written[64] += 27;
    assert_eq!(
        entry["signatures"],
        json!([{ "signer": checksum_address(&phone_address()), "data": to_hex(&written) }])
    );
    send(
        &mut core,
        20,
        "chrome",
        "phone.result",
        json!({ "job": job, "sender": TARGET, "result": answer }),
    );
    assert_eq!(core.response(20)["error"]["data"]["reason"], "settled");
    // Free again: the sweep, with the vault locked, answers at once.
    let state = call(
        &mut core,
        21,
        "shell",
        "safe.sign_owner",
        json!({ "safe": w.index }),
    );
    assert_eq!(state["collected"], 1, "{state}");
}

fn parse_bytes_65(text: &str) -> [u8; 65] {
    fc_evm::parse_bytes(text, "signature")
        .unwrap()
        .try_into()
        .unwrap()
}

/// The directory flush after the phone's signature is renamed into
/// `safe-pending.json` fails (`FREEDOM_CORED_TEST_GRANT_WRITE_FAIL`'s
/// `safe_pending:flush`, fc-store's not-durable outcome): the signature is
/// committed all the same, so `phone.result` answers `{ state }` with it
/// counted and `durable: false` (design 0016, "Phone owners": the reply),
/// the entry holds it, and a restarted core reads it back. The job held
/// the Safe until then (the sweep `SAFE_BUSY`), and its hold is gone: the
/// sweep runs. A SafeMessage's session is in the core's memory, so no
/// flush can fail for it.
#[cfg(feature = "testhooks")]
#[test]
fn a_phone_owner_s_signature_whose_flush_fails_is_kept_not_durable() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("identity")).unwrap();
    let hook = root.path().join("write-fail");
    std::fs::write(&hook, "").unwrap();
    let mut core = started_env(
        root.path(),
        &[(
            "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL",
            hook.to_str().unwrap(),
        )],
    );
    let w = phone_world(&mut core);
    let prepared = proposed_locked(&mut core, &w, 10);
    let hash = hash_of(&prepared["safe_tx_hash"]);
    let params = json!({ "safe": w.index, "owner": w.phone_index,
                         "safe_tx_hash": prepared["safe_tx_hash"], "target": TARGET });
    let job = phone_job(&mut core, 13, &w, "safe.sign_owner", params, &hash);
    // The job holds the Safe.
    send(
        &mut core,
        14,
        "shell",
        "safe.sign_owner",
        json!({ "safe": w.index }),
    );
    let reply = core.response(14);
    assert_eq!(reply["error"]["data"]["safe"], "SAFE_BUSY", "{reply}");
    std::fs::write(&hook, "safe_pending:flush\n").unwrap();
    let answer = phone_signs_low_v(&hash);
    let reply = call(
        &mut core,
        15,
        "chrome",
        "phone.result",
        json!({ "job": job, "sender": TARGET, "result": answer }),
    );
    let state = &reply["state"];
    assert_eq!(state["collected"], 1, "{reply}");
    assert_eq!(state["durable"], false, "{reply}");
    assert_eq!(state["safeTxHash"], prepared["safe_tx_hash"], "{reply}");
    assert!(reply.get("signature").is_none());
    let mut written = parse_bytes_65(&answer);
    written[64] += 27;
    let signatures =
        json!([{ "signer": checksum_address(&phone_address()), "data": to_hex(&written) }]);
    let key = w.index.to_string();
    assert_eq!(pending_file(&core)[&key]["signatures"], signatures);
    // The hold is gone: the sweep, the vault locked, answers at once, the
    // phone's signature counted.
    let state = call(
        &mut core,
        16,
        "shell",
        "safe.sign_owner",
        json!({ "safe": w.index }),
    );
    assert_eq!(state["collected"], 1, "{state}");
    let phone_row = |state: &Value| {
        state["owners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["index"] == w.phone_index)
            .unwrap()["signed"]
            .clone()
    };
    assert_eq!(phone_row(&state), true, "{state}");
    // Committed: a restarted core, its flushes no longer failing, reads
    // the signature back.
    drop(core);
    let mut core = started(root.path());
    assert_eq!(pending_file(&core)[&key]["signatures"], signatures);
    let state = call(
        &mut core,
        2,
        "shell",
        "safe.sign_owner",
        json!({ "safe": w.index }),
    );
    assert_eq!(state["collected"], 1, "{state}");
    assert_eq!(phone_row(&state), true, "{state}");
    assert!(state.get("durable").is_none(), "{state}");
}

/// A phone owner's job lives in the core's memory: a restart ends it and
/// its hold. Its `phone.result` after the restart is `unknown_job`, nothing
/// kept, and the phone owner's step opens a new job, which signs.
#[test]
fn a_phone_owner_s_job_ends_with_its_core() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("identity")).unwrap();
    let mut core = started(root.path());
    let w = phone_world(&mut core);
    let prepared = proposed_locked(&mut core, &w, 10);
    let hash = hash_of(&prepared["safe_tx_hash"]);
    let params = json!({ "safe": w.index, "owner": w.phone_index,
                         "safe_tx_hash": prepared["safe_tx_hash"], "target": TARGET });
    let job = phone_job(&mut core, 13, &w, "safe.sign_owner", params.clone(), &hash);
    drop(core);
    let mut core = started(root.path());
    gnosis(&mut core, 2);
    let before = pending_file(&core);
    send(
        &mut core,
        3,
        "chrome",
        "phone.result",
        json!({ "job": job, "sender": TARGET, "result": phone_signs_low_v(&hash) }),
    );
    let reply = core.response(3);
    assert_eq!(reply["error"]["data"]["reason"], "unknown_job", "{reply}");
    assert_eq!(pending_file(&core), before);
    let job = phone_job(&mut core, 4, &w, "safe.sign_owner", params, &hash);
    let reply = call(
        &mut core,
        5,
        "chrome",
        "phone.result",
        json!({ "job": job, "sender": TARGET, "result": phone_signs_low_v(&hash) }),
    );
    assert_eq!(reply["state"]["collected"], 1, "{reply}");
}

/// A page's Safe message for the phone-owned Safe: the phone owner signs it
/// through `safe.message_sign`'s job. A cancel while a job is open settles
/// it: `{}`, then `phone.sent` is refused (`discarded`) and the phone's
/// answer is `SAFE_DISCARDED`. A new session's job then signs, `{ state }`.
#[test]
fn a_phone_owner_signs_a_safe_message_and_a_cancel_settles_its_job() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("identity")).unwrap();
    let mut core = started(root.path());
    let w = phone_world(&mut core);
    let request = json!({ "method": "personal_sign", "params": ["From a phone", w.safe_address] });
    let start = |core: &mut Core, id: u64| {
        let token = call(
            core,
            id,
            "page",
            "approval.issue",
            json!({
                "kind": "safe-message", "account": w.index, "handle": HANDLE,
                "payload": {
                    "safe": w.safe_address, "chain_id": "100",
                    "method": "personal_sign", "params": request["params"],
                },
            }),
        )["token"]
            .clone();
        send(
            core,
            id + 1,
            "page",
            "safe.message_start",
            json!({ "safe": w.index, "request": request,
                    "authorization": { "token": token, "handle": HANDLE } }),
        );
        let mut unused = Device::default();
        let (reply, _, _) = played(core, id + 1, &w.owners, &mut unused);
        assert_eq!(reply["result"]["state"]["collected"], 0, "{reply}");
        (
            reply["result"]["session"].as_str().unwrap().to_owned(),
            hash_of(&reply["result"]["state"]["hash"]),
        )
    };
    let (session, hash) = start(&mut core, 10);
    let sign = |session: &str| json!({ "safe": w.index, "session": session, "owner": w.phone_index, "target": TARGET });
    let job = phone_job(
        &mut core,
        12,
        &w,
        "safe.message_sign",
        sign(&session),
        &hash,
    );
    assert_eq!(
        call(
            &mut core,
            13,
            "chrome",
            "safe.message_cancel",
            json!({ "safe": w.index, "session": session })
        ),
        json!({})
    );
    send(
        &mut core,
        14,
        "chrome",
        "phone.sent",
        json!({ "job": job, "sender": TARGET }),
    );
    assert_eq!(core.response(14)["error"]["data"]["reason"], "discarded");
    send(
        &mut core,
        15,
        "chrome",
        "phone.result",
        json!({ "job": job, "sender": TARGET, "result": phone_signs_low_v(&hash) }),
    );
    let reply = core.response(15);
    assert_eq!(reply["error"]["data"]["safe"], "SAFE_DISCARDED", "{reply}");
    let (session, hash) = start(&mut core, 16);
    let job = phone_job(
        &mut core,
        18,
        &w,
        "safe.message_sign",
        sign(&session),
        &hash,
    );
    let reply = call(
        &mut core,
        19,
        "chrome",
        "phone.result",
        json!({ "job": job, "sender": TARGET, "result": phone_signs_low_v(&hash) }),
    );
    assert_eq!(reply["state"]["collected"], 1, "{reply}");
    assert_eq!(reply["state"]["complete"], false);
}

/// Under SAFE-3's field (C2) `approval.spend` gives no Safe approval for a
/// `safe-message`: a page's token is refused `mismatch` and burnt, and the
/// standing form is `forbidden`; so a `{ safe }` presented to `phone.job`
/// is `unknown_token`, and a phone signs a Safe's SafeMessage only through
/// `safe.message_sign`. Without the field the token gives a Safe approval,
/// as before.
#[test]
fn under_safe3_a_safe_message_spend_gives_no_safe_approval() {
    for safe3 in [true, false] {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("identity")).unwrap();
        let mut core = started_with(root.path(), safe3);
        let w = phone_world(&mut core);
        let payload = json!({
            "safe": w.safe_address, "chain_id": "100",
            "method": "personal_sign", "params": ["0x6869", w.safe_address],
        });
        let token = call(
            &mut core,
            10,
            "page",
            "approval.issue",
            json!({ "kind": "safe-message", "account": w.index, "handle": HANDLE, "payload": payload }),
        )["token"]
            .clone();
        let spend = json!({ "token": token, "kind": "safe-message", "account": w.index,
                            "payload": payload, "handle": HANDLE });
        send(&mut core, 11, "page", "approval.spend", spend.clone());
        let reply = core.response(11);
        if !safe3 {
            assert!(reply["result"]["safe"].is_string(), "{reply}");
            continue;
        }
        assert_eq!(reply["error"]["data"]["reason"], "mismatch", "{reply}");
        // Burnt: presented for another kind, past the field's refusal, it
        // is no token at all.
        let mut again = spend;
        again["kind"] = json!("dapp-send");
        send(&mut core, 12, "page", "approval.spend", again);
        assert_eq!(
            core.response(12)["error"]["data"]["reason"],
            "unknown_token"
        );
        send(
            &mut core,
            13,
            "page",
            "approval.spend",
            json!({ "standing": { "paused": false }, "kind": "safe-message",
                    "account": w.index, "payload": payload }),
        );
        assert_eq!(core.response(13)["error"]["code"], "forbidden");
        let digest = fc_evm::eip191_digest(b"hi");
        let safe = fc_evm::parse_address(&w.safe_address).unwrap();
        let typed = fc_safe::SafeMessage::new(digest).typed_data(&safe);
        let mut types = typed["types"].clone();
        types.as_object_mut().unwrap().remove("EIP712Domain");
        let hash = fc_safe::SafeMessage::new(digest).hash(&safe).unwrap();
        send(
            &mut core,
            14,
            "shell",
            "phone.job",
            json!({
                "account": w.phone_index, "address": checksum_address(&phone_address()),
                "method": "typed_data",
                "payload": {
                    "typed_data": { "domain": typed["domain"], "types": types, "message": typed["message"] },
                    "expected_hash": to_hex(&hash),
                },
                "authorization": { "safe": "00".repeat(16) }, "target": TARGET,
            }),
        );
        let reply = core.response(14);
        assert_eq!(reply["error"]["data"]["reason"], "unknown_token", "{reply}");
    }
}
