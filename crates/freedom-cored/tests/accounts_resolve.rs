//! `accounts.resolve` through the real binary (freedom-browser #1566): the
//! core says which account it signs as, and its answer is what signing
//! then does. Each index's `can_sign` is checked against `sign.message` at
//! that index, and each address it gives against the signature's signer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSWORD: &str = "testpass1";
/// `m/44'/60'/0'/0/2`, MetaMask's third account of the `abandon` vault.
const METAMASK: &str = "0xb6716976A3ebe8D39aCEB04372f22Ff8e6802D7A";
/// The `abandon` vault's accounts 0, 1 and 2 at Freedom's own scheme
/// (`m/44'/60'/{n}'/0/0`; tests/wallet_paths.rs).
const MAIN: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const SECOND: &str = "0x78839F6054d7ed13918bAe0473BA31b1Ca9D7265";
const THIRD: &str = "0x07B5FdfEB4E11826D233403Fe8Db0611CCF4c231";
const DEVICE: &str = "0xA1A1a1a1A1A1A1A1A1a1a1a1a1a1A1A1a1A1a1a1";
const PHONE: &str = "0xB1B1B1B1b1B1b1b1b1B1B1B1B1b1b1B1b1b1B1B1";
const SAFE: &str = "0x1111111111111111111111111111111111111111";

fn b64(text: &str) -> String {
    STANDARD.encode(text)
}

fn call(core: &mut Core, id: &mut u64, method: &str, params: Value) -> Value {
    *id += 1;
    core.send(&json!({
        "type": "request", "id": *id, "method": method, "params": params,
        "context": { "caller": "shell" },
    }));
    core.response(*id)
}

fn result(reply: &Value) -> &Value {
    assert!(reply["result"].is_object(), "{reply}");
    &reply["result"]
}

fn start(root: &Path) -> (Core, u64) {
    let (core, id, _) = start_reporting(root);
    (core, id)
}

/// [`start`], and the hello's answer (its `confinement` report).
fn start_reporting(root: &Path) -> (Core, u64, Value) {
    let mut core = spawn("serve", &root.join("identity"), &root.join("locks"), &[]);
    std::fs::create_dir_all(&core.grant_root).unwrap();
    core.store_moved = vec!["vault_meta"];
    core.grant_moved = vec!["dapp"];
    let hello = core.hello();
    (core, 1, hello)
}

/// The `abandon` vault, unlocked.
fn with_vault(root: &Path) -> (Core, u64) {
    let (core, id, _) = with_vault_reporting(root);
    (core, id)
}

/// [`with_vault`], and the hello's answer.
fn with_vault_reporting(root: &Path) -> (Core, u64, Value) {
    let (mut core, mut id, hello) = start_reporting(root);
    let imported = call(
        &mut core,
        &mut id,
        "vault.import",
        json!({ "password_b64": b64(PASSWORD), "mnemonic_b64": b64(ABANDON), "user_knows_password": true }),
    );
    assert_eq!(result(&imported)["addresses"]["user_wallet"], MAIN);
    (core, id, hello)
}

fn meta_path(root: &Path) -> PathBuf {
    root.join("identity").join("vault-meta.json")
}

/// The file with `wallets` as its list, the vault's addresses kept.
fn write_wallets(root: &Path, wallets: Value) {
    let path = meta_path(root);
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["derivedWallets"] = wallets;
    std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
}

fn resolve(core: &mut Core, id: &mut u64, params: Value) -> Value {
    let reply = call(core, id, "accounts.resolve", params);
    result(&reply).clone()
}

/// Who signed "hello" at `index`, or the refusal.
fn signed_by(core: &mut Core, id: &mut u64, index: u64) -> Result<String, Value> {
    let reply = call(
        core,
        id,
        "sign.message",
        json!({ "key": { "kind": "account", "index": index }, "message": "0x68656c6c6f" }),
    );
    let Some(text) = reply["result"]["signature"].as_str() else {
        return Err(reply["error"].clone());
    };
    let signature: [u8; 65] = fc_evm::parse_bytes(text, "signature")
        .unwrap()
        .try_into()
        .unwrap();
    let digest = fc_evm::eip191_digest(b"hello");
    Ok(fc_evm::checksum_address(
        &fc_evm::recover_address(&digest, &signature).unwrap(),
    ))
}

/// Every case #1566's reviews raised, in one list.
fn every_case() -> Value {
    json!([
        { "index": 0, "name": "Main Wallet", "address": MAIN },
        { "index": 1, "name": "Second", "address": SECOND },
        // Before addresses were stored: the unlocked vault derives it.
        { "index": 2, "name": "Third" },
        // Two records at one index, the second without an address.
        { "index": 3, "name": "First at 3", "address": SAFE, "type": "remote" },
        { "index": 3, "name": "Second at 3" },
        // A path the vault refuses (Freedom's node key).
        { "index": 5, "name": "Node path", "path": "m/44'/60'/0'/0/1" },
        { "index": 6, "name": "Odd", "type": "other" },
        // A stale copy of index 1's address on a phone record.
        { "index": 7, "name": "Stale", "address": SECOND, "type": "remote" },
        { "index": 8, "name": "Low path", "path": "m/2" },
        // A name that isn't a string answers none.
        { "index": 9, "name": { "label": "Ninth" } },
        { "index": -1, "name": "Negative" },
        // The signing limit (fc_approval::MAX_ACCOUNT) and one past it, at
        // a path the vault signs at.
        { "index": 2_147_483_647_u64, "name": "At the limit", "path": "m/44'/60'/0'/0/2" },
        { "index": 2_147_483_648_u64, "name": "Past the limit", "path": "m/44'/60'/0'/0/2" },
        { "index": 2_147_483_649_u64, "name": "Phone past the limit", "address": PHONE, "type": "remote" },
        { "index": 4_294_967_296_u64, "name": "Too far" },
        { "index": 1_000_000, "name": "Ledger", "address": DEVICE, "type": "ledger", "path": "44'/60'/0'/0/0" },
        // A phone's address as bare hex, as an older release stored it.
        { "index": 1_000_001, "name": "Phone", "address": PHONE[2..].to_lowercase(), "type": "remote" },
        { "index": 1_000_002, "name": "Safe", "address": SAFE, "type": "safe", "owners": [0], "threshold": 1, "saltNonce": "0" },
        // A mnemonic record in the hardware range without a path.
        { "index": 1_000_003, "name": "High" },
        { "index": 1_000_004, "name": "Ledger, bad path", "address": DEVICE, "type": "ledger", "path": "m/1" },
    ])
}

/// An index's expected answer: its status, kind, address and reason.
type Expected = (
    u64,
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);

#[test]
fn every_index_resolves_as_signing_then_signs() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(root.path(), every_case());

    let expected: &[Expected] = &[
        // (index, status, kind, address, reason)
        (0, "ok", "vault", Some(MAIN), None),
        (1, "ok", "vault", Some(SECOND), None),
        (2, "ok", "vault", Some(THIRD), None),
        (3, "ambiguous", "phone", Some(SAFE), None),
        (4, "ok", "vault", None, None),
        (5, "ok", "vault", None, Some("path")),
        (6, "ok", "unknown", None, Some("unknown_type")),
        (7, "ok", "phone", Some(SECOND), None),
        (8, "ok", "vault", None, None),
        (9, "ok", "vault", None, None),
        (10, "ok", "vault", None, None),
        (2_147_483_647, "ok", "vault", Some(METAMASK), None),
        (2_147_483_648, "ok", "vault", Some(METAMASK), Some("index")),
        (2_147_483_649, "ok", "phone", Some(PHONE), Some("index")),
        (1_000_000, "ok", "ledger", Some(DEVICE), None),
        (1_000_001, "ok", "phone", Some(PHONE), None),
        (1_000_002, "ok", "safe", Some(SAFE), Some("safe")),
        (1_000_003, "ok", "vault", None, Some("on_device")),
        (
            1_000_004,
            "ok",
            "ledger",
            Some(DEVICE),
            Some("ledger_record"),
        ),
        (1_000_005, "absent", "unknown", None, Some("device_gone")),
    ];
    for (index, status, kind, address, reason) in expected.iter().copied() {
        let answer = resolve(&mut core, &mut id, json!({ "index": index }));
        let at = format!("index {index}: {answer}");
        assert_eq!(answer["metadata"], "ok", "{at}");
        assert_eq!(answer["status"], status, "{at}");
        let account = &answer["account"];
        assert_eq!(account["index"], index, "{at}");
        assert_eq!(account["kind"], kind, "{at}");
        if let Some(address) = address {
            assert_eq!(account["address"], address, "{at}");
        }
        assert_eq!(account["can_sign"], reason.is_none(), "{at}");
        assert_eq!(
            account["reason"],
            reason.map_or(Value::Null, |reason| json!(reason)),
            "{at}"
        );
        // The vault's own accounts: the core signs exactly where it says it
        // does, as the account it names.
        if kind == "vault" || kind == "safe" || kind == "unknown" {
            match signed_by(&mut core, &mut id, index) {
                Ok(signer) => {
                    assert_eq!(account["can_sign"], true, "{at}: signed as {signer}");
                    assert_eq!(account["address"], signer, "{at}");
                }
                Err(error) => assert_eq!(account["can_sign"], false, "{at}: {error}"),
            }
        }
    }
    let nine = resolve(&mut core, &mut id, json!({ "index": 9 }));
    assert_eq!(nine["account"]["name"], Value::Null, "{nine}");
    // Index 4 has no record: the vault's key at 4 signs, unrecorded.
    let four = resolve(&mut core, &mut id, json!({ "index": 4 }));
    assert_eq!(four["account"]["recorded"], false, "{four}");
    assert!(four["account"]["address"].is_string(), "{four}");
}

#[test]
fn an_address_resolves_to_one_account_or_says_why_not() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(root.path(), every_case());
    let by = |core: &mut Core, id: &mut u64, params: Value| resolve(core, id, params);

    let main = by(
        &mut core,
        &mut id,
        json!({ "address": MAIN.to_lowercase() }),
    );
    assert_eq!(
        (main["status"].clone(), main["account"]["index"].clone()),
        (json!("ok"), json!(0)),
        "{main}"
    );
    // The legacy record's address, derived.
    let third = by(&mut core, &mut id, json!({ "address": THIRD }));
    assert_eq!(third["account"]["index"], 2, "{third}");
    // A bare-hex phone record, asked for in checksummed form.
    let phone = by(&mut core, &mut id, json!({ "address": PHONE }));
    assert_eq!(phone["account"]["index"], 1_000_001, "{phone}");
    // A stale copy on index 7: ambiguous, unless the recorded index picks.
    let stale = by(&mut core, &mut id, json!({ "address": SECOND }));
    assert_eq!(stale["status"], "ambiguous", "{stale}");
    assert!(stale["account"].is_null(), "{stale}");
    let picked = by(
        &mut core,
        &mut id,
        json!({ "address": SECOND, "prefer_index": 1 }),
    );
    assert_eq!(
        (picked["status"].clone(), picked["account"]["index"].clone()),
        (json!("ok"), json!(1)),
        "{picked}"
    );
    // A preferred index that isn't one of them picks nothing.
    let wrong = by(
        &mut core,
        &mut id,
        json!({ "address": SECOND, "prefer_index": 0 }),
    );
    assert_eq!(wrong["status"], "ambiguous", "{wrong}");
    // An address only a record at a duplicated index holds.
    let shared = by(
        &mut core,
        &mut id,
        json!({ "address": SAFE, "prefer_index": 3 }),
    );
    assert_eq!(shared["status"], "ambiguous", "{shared}");
    let nobody = by(
        &mut core,
        &mut id,
        json!({ "address": format!("0x{}", "c3".repeat(20)) }),
    );
    assert_eq!(nobody["status"], "absent", "{nobody}");

    // Locked: a stored address still resolves; one only the vault could
    // derive can't be ruled out, so an address no record holds is
    // `unavailable`, not `absent`.
    call(&mut core, &mut id, "vault.lock", json!({}));
    let main = by(&mut core, &mut id, json!({ "address": MAIN }));
    assert_eq!(main["status"], "ok", "{main}");
    assert_eq!(main["account"]["can_sign"], false, "{main}");
    assert_eq!(main["account"]["reason"], "locked", "{main}");
    let third = by(&mut core, &mut id, json!({ "address": THIRD }));
    assert_eq!(third["status"], "unavailable", "{third}");
    assert_eq!(third["unlocked"], false, "{third}");
}

#[test]
fn the_list_flags_what_signing_can_t_use() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(root.path(), every_case());
    let all = resolve(&mut core, &mut id, json!({}));
    assert_eq!(all["active_index"], 0, "{all}");
    let rows = all["accounts"].as_array().unwrap();
    assert_eq!(rows.len(), every_case().as_array().unwrap().len(), "{all}");
    let row = |name: &str| {
        rows.iter()
            .find(|row| row["name"] == name)
            .unwrap_or_else(|| panic!("{name}: {all}"))
            .clone()
    };
    let first = row("First at 3");
    assert_eq!(
        (first["duplicate"].clone(), first["shadowed"].clone()),
        (json!(true), json!(false))
    );
    let second = row("Second at 3");
    assert_eq!(
        (second["duplicate"].clone(), second["shadowed"].clone()),
        (json!(true), json!(true))
    );
    assert_eq!(second["can_sign"], false);
    assert_eq!(second["reason"], "shadowed");
    for name in ["Negative", "Too far"] {
        let bad = row(name);
        assert_eq!(
            (bad["can_sign"].clone(), bad["reason"].clone()),
            (json!(false), json!("index")),
            "{name}"
        );
    }
    assert_eq!(row("Third")["address"], THIRD);
    assert_eq!(row("Phone")["address"], PHONE);
    assert_eq!(row("High")["reason"], "on_device");
    assert_eq!(row("Main Wallet")["can_sign"], true);
}

#[test]
fn the_file_s_state_is_part_of_the_answer() {
    let root = tempfile::tempdir().unwrap();
    // No vault, no file.
    let (mut core, mut id) = start(root.path());
    let none = resolve(&mut core, &mut id, json!({ "index": 0 }));
    assert_eq!(none["metadata"], "none", "{none}");
    drop(core);

    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    // A damaged file: set aside, and the answer says so. Signing then
    // reads no records, as the answer does: index 0 is the vault's key.
    std::fs::write(meta_path(root.path()), b"{ not json").unwrap();
    let aside = resolve(&mut core, &mut id, json!({ "index": 0 }));
    assert_eq!(aside["metadata"], "set_aside", "{aside}");
    assert_eq!(aside["account"]["recorded"], false, "{aside}");
    assert_eq!(aside["account"]["address"], MAIN, "{aside}");
    assert_eq!(signed_by(&mut core, &mut id, 0).unwrap(), MAIN);
    assert!(
        root.path()
            .join("identity")
            .join("vault-meta.json.unreadable")
            .is_file()
    );
    // The next question reads no file either, and says it was set aside.
    let again = resolve(&mut core, &mut id, json!({}));
    assert_eq!(again["metadata"], "set_aside", "{again}");
    assert_eq!(again["accounts"], json!([]), "{again}");
}

#[test]
fn a_question_is_one_of_three() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = start(root.path());
    for params in [
        json!({ "index": 0, "address": MAIN }),
        json!({ "index": 0, "prefer_index": 0 }),
        json!({ "prefer_index": 0 }),
        json!({ "index": -1 }),
        json!({ "index": 1.5 }),
        // Spelled as no integer, though equal to one: sign.* refuses it.
        json!({ "index": 1.0 }),
        json!({ "index": -0.0 }),
        json!({ "address": MAIN, "prefer_index": 0.0 }),
        json!({ "index": 4_294_967_296_u64 }),
        json!({ "index": "0" }),
        json!({ "address": "0x12" }),
        json!({ "address": 7 }),
        json!({ "address": "0xa1A1a1a1A1A1A1A1A1a1a1a1a1a1A1A1a1A1a1a1" }),
        json!({ "address": "XE54ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ" }),
        json!({ "other": 1 }),
    ] {
        let reply = call(&mut core, &mut id, "accounts.resolve", params.clone());
        assert_eq!(
            reply["error"]["code"], "invalid_argument",
            "{params}: {reply}"
        );
    }
}

/// `accounts-remove-duplicate-index`: a removal at an index more than one
/// record names removes none of them, where the reference removed all.
#[test]
fn a_shared_index_is_removed_by_no_one() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(
        root.path(),
        json!([
            { "index": 0, "name": "Main Wallet", "address": MAIN },
            { "index": 1_000_000, "name": "Phone", "address": PHONE, "type": "remote" },
            { "index": 1_000_000, "name": "No address" },
        ]),
    );
    let before = std::fs::read_to_string(meta_path(root.path())).unwrap();
    let reply = call(
        &mut core,
        &mut id,
        "accounts.remove",
        json!({ "index": 1_000_000, "swarm_references": [] }),
    );
    assert_eq!(reply["error"]["code"], "invalid_argument", "{reply}");
    assert_eq!(
        reply["error"]["data"]["code"], "ACCOUNT_INDEX_SHARED",
        "{reply}"
    );
    assert_eq!(
        std::fs::read_to_string(meta_path(root.path())).unwrap(),
        before
    );
    // Both orders.
    write_wallets(
        root.path(),
        json!([
            { "index": 0, "name": "Main Wallet", "address": MAIN },
            { "index": 1_000_000, "name": "No address" },
            { "index": 1_000_000, "name": "Phone", "address": PHONE, "type": "remote" },
        ]),
    );
    let reply = call(
        &mut core,
        &mut id,
        "accounts.remove",
        json!({ "index": 1_000_000, "swarm_references": [] }),
    );
    assert_eq!(
        reply["error"]["data"]["code"], "ACCOUNT_INDEX_SHARED",
        "{reply}"
    );
    let shared = resolve(&mut core, &mut id, json!({ "index": 1_000_000 }));
    assert_eq!(shared["status"], "ambiguous", "{shared}");
}

/// Before the handoff main owns the file and pre-handoff signing reads no
/// records, so the core doesn't answer who signs (design 0013).
#[test]
fn before_the_handoff_the_core_doesn_t_answer() {
    let root = tempfile::tempdir().unwrap();
    let mut core = spawn(
        "serve",
        &root.path().join("identity"),
        &root.path().join("locks"),
        &[],
    );
    std::fs::create_dir_all(&core.grant_root).unwrap();
    core.hello();
    let mut id = 1;
    let reply = call(
        &mut core,
        &mut id,
        "accounts.resolve",
        json!({ "index": 0 }),
    );
    assert_eq!(reply["error"]["code"], "not_moved", "{reply}");
    assert_eq!(reply["error"]["data"]["store"], "vault_meta", "{reply}");
}

/// The address a Safe knows an owner by is the record's: an unlocked
/// vault's key at another path shows beside it.
#[test]
fn the_recorded_address_shows_beside_the_key() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(
        root.path(),
        json!([
            { "index": 0, "name": "Main Wallet", "address": MAIN },
            // Stored as A (SECOND), its path now B's (METAMASK).
            { "index": 1, "name": "Owner", "address": SECOND, "path": "m/44'/60'/0'/0/2" },
            { "index": 2, "name": "No address" },
        ]),
    );
    let owner = resolve(&mut core, &mut id, json!({ "index": 1 }));
    assert_eq!(owner["account"]["address"], METAMASK, "{owner}");
    assert_eq!(owner["account"]["recorded_address"], SECOND, "{owner}");
    assert_eq!(signed_by(&mut core, &mut id, 1).unwrap(), METAMASK);
    let bare = resolve(&mut core, &mut id, json!({ "index": 2 }));
    assert_eq!(bare["account"]["address"], THIRD, "{bare}");
    assert_eq!(bare["account"]["recorded_address"], Value::Null, "{bare}");
}

/// Choosing a signer for an address: the preferred record's own answer
/// while locked, and a record no key signs with never stands in the way.
#[test]
fn a_signer_for_an_address_is_one_that_can_sign() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(
        root.path(),
        json!([
            { "index": 0, "name": "Main Wallet", "address": MAIN },
            // A refused path still holding the sender's address, and the
            // sender added again at a path the vault signs at.
            { "index": 1, "name": "Broken", "address": SECOND, "path": 7 },
            { "index": 1_000_002, "name": "Again", "path": "m/44'/60'/1'/0/0" },
            // The legacy record, and a phone holding a stale copy of it.
            { "index": 2, "name": "Third" },
            { "index": 1_000_001, "name": "Stale phone", "address": THIRD, "type": "remote" },
        ]),
    );
    let again = resolve(
        &mut core,
        &mut id,
        json!({ "address": SECOND, "prefer_index": 1 }),
    );
    assert_eq!(again["status"], "ok", "{again}");
    assert_eq!(again["account"]["index"], 1_000_002, "{again}");
    assert_eq!(again["account"]["can_sign"], true, "{again}");
    // The legacy record, preferred, unlocked: it.
    let third = resolve(
        &mut core,
        &mut id,
        json!({ "address": THIRD, "prefer_index": 2 }),
    );
    assert_eq!(third["account"]["index"], 2, "{third}");
    let either = resolve(&mut core, &mut id, json!({ "address": THIRD }));
    assert_eq!(either["status"], "ambiguous", "{either}");
    // Locked, the preferred record can't be told: never the stale phone.
    call(&mut core, &mut id, "vault.lock", json!({}));
    let locked = resolve(
        &mut core,
        &mut id,
        json!({ "address": THIRD, "prefer_index": 2 }),
    );
    assert_eq!(locked["status"], "unavailable", "{locked}");
    assert!(locked["account"].is_null(), "{locked}");
    // Only the broken record holds an address no one else does: it, with
    // its reason.
    write_wallets(
        root.path(),
        json!([
            { "index": 0, "name": "Main Wallet", "address": MAIN },
            { "index": 1, "name": "Broken", "address": SECOND, "path": 7 },
        ]),
    );
    let broken = resolve(&mut core, &mut id, json!({ "address": SECOND }));
    assert_eq!(broken["status"], "ok", "{broken}");
    assert_eq!(broken["account"]["reason"], "path", "{broken}");
}

/// The set-aside is the load's own outcome: a link renamed aside counts in
/// the very request, and a numbered copy counts once the first is gone.
#[test]
fn a_set_aside_is_seen_whatever_is_kept() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id, hello) = with_vault_reporting(root.path());
    // The linked file below is Unix's case: Windows creates no symlink
    // without a privilege the test doesn't have.
    #[cfg(not(unix))]
    let _ = hello;
    let dir = root.path().join("identity");
    std::fs::write(meta_path(root.path()), b"[]").unwrap();
    let first = resolve(&mut core, &mut id, json!({ "index": 0 }));
    assert_eq!(first["metadata"], "set_aside", "{first}");
    // Only a numbered copy left.
    std::fs::rename(
        dir.join("vault-meta.json.unreadable"),
        dir.join("vault-meta.json.unreadable-3"),
    )
    .unwrap();
    let numbered = resolve(&mut core, &mut id, json!({}));
    assert_eq!(numbered["metadata"], "set_aside", "{numbered}");
    #[cfg(unix)]
    {
        // Landlock confining the daemon's files (tests/serve_confined.rs).
        let files_confined =
            cfg!(target_os = "linux") && hello["result"]["confinement"]["files"] == "enforced";
        std::fs::remove_file(dir.join("vault-meta.json.unreadable-3")).unwrap();
        let target = root.path().join("elsewhere.json");
        std::fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, meta_path(root.path())).unwrap();
        let reply = call(
            &mut core,
            &mut id,
            "accounts.resolve",
            json!({ "index": 0 }),
        );
        if files_confined {
            // The link is refused as unreadable (not a regular file), and
            // Landlock blocks its rename aside: the read answers `storage`
            // and the link stays (tests/phone.rs). Without Landlock the
            // rename goes through, as below.
            assert_eq!(reply["error"]["code"], "storage", "{reply}");
            assert!(
                meta_path(root.path())
                    .symlink_metadata()
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert!(
                dir.join("vault-meta.json.unreadable")
                    .symlink_metadata()
                    .is_err()
            );
        } else {
            assert_eq!(result(&reply)["metadata"], "set_aside", "{reply}");
            assert!(
                dir.join("vault-meta.json.unreadable")
                    .symlink_metadata()
                    .is_ok()
            );
        }
    }
}

/// The answers whole, every field and null, for a small file.
#[test]
fn the_answers_whole() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(
        root.path(),
        json!([
            { "index": 0, "name": "Main Wallet", "address": MAIN },
            { "index": 1_000_000, "name": "Phone", "address": PHONE, "type": "remote" },
            { "index": 1_000_000, "name": "Shadow" },
        ]),
    );
    let main = json!({
        "index": 0, "kind": "vault", "name": "Main Wallet", "address": MAIN,
        "recorded_address": MAIN, "recorded": true, "can_sign": true, "reason": null,
    });
    let phone = json!({
        "index": 1_000_000, "kind": "phone", "name": "Phone", "address": PHONE,
        "recorded_address": PHONE, "recorded": true, "can_sign": true, "reason": null,
    });
    assert_eq!(
        resolve(&mut core, &mut id, json!({ "index": 0 })),
        json!({ "unlocked": true, "status": "ok", "account": main, "metadata": "ok" })
    );
    assert_eq!(
        resolve(&mut core, &mut id, json!({ "index": 1_000_000 })),
        json!({ "unlocked": true, "status": "ambiguous", "account": phone, "metadata": "ok" })
    );
    assert_eq!(
        resolve(&mut core, &mut id, json!({ "address": MAIN })),
        json!({ "unlocked": true, "status": "ok", "account": main, "metadata": "ok" })
    );
    assert_eq!(
        resolve(&mut core, &mut id, json!({ "address": PHONE })),
        json!({ "unlocked": true, "status": "ambiguous", "account": null, "metadata": "ok" })
    );
    let mut main_row = main.clone();
    main_row["shadowed"] = json!(false);
    main_row["duplicate"] = json!(false);
    let mut phone_row = phone.clone();
    phone_row["shadowed"] = json!(false);
    phone_row["duplicate"] = json!(true);
    let shadow = json!({
        "index": 1_000_000, "kind": "vault", "name": "Shadow", "address": null,
        "recorded_address": null, "recorded": true, "can_sign": false, "reason": "shadowed",
        "shadowed": true, "duplicate": true,
    });
    assert_eq!(
        resolve(&mut core, &mut id, json!({})),
        json!({
            "unlocked": true, "accounts": [main_row, phone_row, shadow],
            "active_index": 0, "metadata": "ok",
        })
    );
    let refused = call(
        &mut core,
        &mut id,
        "accounts.remove",
        json!({ "index": 1_000_000, "swarm_references": [] }),
    );
    assert_eq!(
        refused["error"],
        json!({
            "code": "invalid_argument",
            "message": "More than one account has index 1000000; none is deleted",
            "data": { "code": "ACCOUNT_INDEX_SHARED" },
        })
    );
}

/// The file with `raw` as its list's JSON text, the vault's addresses kept:
/// for spellings serde can't write (`-0`).
fn write_raw_wallets(root: &Path, raw: &str) {
    let path = meta_path(root);
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["derivedWallets"] = json!("__WALLETS__");
    let text = serde_json::to_string_pretty(&value)
        .unwrap()
        .replace("\"__WALLETS__\"", raw);
    std::fs::write(&path, text).unwrap();
}

/// `0` and `-0` are one index, as signing reads it: every answer says the
/// index is shared, in either order, and nothing signs there (design 0013,
/// "The expected signer"), where signing once took the first record.
#[test]
fn zero_and_minus_zero_are_one_index() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    for (raw, signer, other) in [
        (
            r#"[{"index":0},{"index":-0,"path":"m/44'/60'/0'/0/2"}]"#,
            MAIN,
            METAMASK,
        ),
        (
            r#"[{"index":-0,"path":"m/44'/60'/0'/0/2"},{"index":0}]"#,
            METAMASK,
            MAIN,
        ),
    ] {
        write_raw_wallets(root.path(), raw);
        let all = resolve(&mut core, &mut id, json!({}));
        let rows = all["accounts"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{raw}: {all}");
        assert_eq!(
            rows.iter()
                .map(|row| (row["shadowed"].clone(), row["duplicate"].clone()))
                .collect::<Vec<_>>(),
            vec![(json!(false), json!(true)), (json!(true), json!(true))],
            "{raw}: {all}"
        );
        assert_eq!(rows[0]["address"], signer, "{raw}");
        assert_eq!(rows[1]["reason"], "shadowed", "{raw}");
        let at = resolve(&mut core, &mut id, json!({ "index": 0 }));
        assert_eq!(at["status"], "ambiguous", "{raw}: {at}");
        assert_eq!(at["account"]["address"], signer, "{raw}: {at}");
        let by = resolve(&mut core, &mut id, json!({ "address": signer }));
        assert_eq!(by["status"], "ambiguous", "{raw}: {by}");
        let shadowed = resolve(&mut core, &mut id, json!({ "address": other }));
        assert_ne!(shadowed["status"], "ok", "{raw}: {shadowed}");
        let refused = signed_by(&mut core, &mut id, 0).unwrap_err();
        assert_eq!(refused["code"], "invalid_argument", "{raw}: {refused}");
        assert_eq!(
            refused["data"],
            json!({ "code": "ACCOUNT_INDEX_SHARED" }),
            "{raw}"
        );
    }
}

/// Past the signing limit a record never signs, locked or not: it takes
/// no preference from a signer that can, with or without an address.
#[test]
fn past_the_limit_a_record_never_takes_the_preference() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    for high in [
        json!({ "index": 2_147_483_648_u64, "name": "High", "path": "m/44'/60'/0'/0/2", "address": METAMASK }),
        json!({ "index": 2_147_483_648_u64, "name": "High, no address", "path": "m/44'/60'/0'/0/2" }),
    ] {
        write_wallets(
            root.path(),
            json!([
                { "index": 0, "name": "Main Wallet", "address": MAIN },
                high,
                { "index": 1_000_001, "name": "Phone", "address": METAMASK, "type": "remote" },
            ]),
        );
        for locked in [false, true] {
            if locked {
                call(&mut core, &mut id, "vault.lock", json!({}));
            }
            let at = format!("{high} locked {locked}");
            let one = resolve(&mut core, &mut id, json!({ "index": 2_147_483_648_u64 }));
            assert_eq!(one["account"]["reason"], "index", "{at}: {one}");
            for params in [
                json!({ "address": METAMASK, "prefer_index": 2_147_483_648_u64 }),
                json!({ "address": METAMASK }),
            ] {
                let by = resolve(&mut core, &mut id, params.clone());
                assert_eq!(by["status"], "ok", "{at} {params}: {by}");
                assert_eq!(by["account"]["index"], 1_000_001, "{at} {params}: {by}");
            }
        }
        call(
            &mut core,
            &mut id,
            "vault.unlock",
            json!({ "password_b64": b64(PASSWORD) }),
        );
    }
    // A record past the limit is still removable.
    let removed = call(
        &mut core,
        &mut id,
        "accounts.remove",
        json!({ "index": 2_147_483_648_u64, "swarm_references": [] }),
    );
    assert!(removed["result"].is_object(), "{removed}");
}

/// Locked, a preferred record whose stored address isn't the one asked
/// for may still derive it: decided once unlocked, never another record.
#[test]
fn a_preferred_record_holding_another_address_waits_for_the_vault() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(
        root.path(),
        json!([
            { "index": 0, "name": "Main Wallet", "address": MAIN },
            // Stores A (SECOND), derives B (METAMASK).
            { "index": 1, "name": "Moved", "address": SECOND, "path": "m/44'/60'/0'/0/2" },
            { "index": 1_000_001, "name": "Phone", "address": METAMASK, "type": "remote" },
            // A refused record at a shared index holding the address, and
            // a signer elsewhere: one eligible candidate, so it.
            { "index": 4, "name": "Odd", "type": "other", "address": THIRD },
            { "index": 4, "name": "Odd too", "type": "other" },
            { "index": 1_000_003, "name": "Phone three", "address": THIRD, "type": "remote" },
        ]),
    );
    let unlocked = resolve(
        &mut core,
        &mut id,
        json!({ "address": METAMASK, "prefer_index": 1 }),
    );
    assert_eq!(unlocked["account"]["index"], 1, "{unlocked}");
    let mixed = resolve(&mut core, &mut id, json!({ "address": THIRD }));
    assert_eq!(mixed["status"], "ok", "{mixed}");
    assert_eq!(mixed["account"]["index"], 1_000_003, "{mixed}");
    call(&mut core, &mut id, "vault.lock", json!({}));
    let locked = resolve(
        &mut core,
        &mut id,
        json!({ "address": METAMASK, "prefer_index": 1 }),
    );
    assert_eq!(locked["status"], "unavailable", "{locked}");
    assert!(locked["account"].is_null(), "{locked}");
}

/// A lone record holding the address at a shared index that never signs
/// (a shadowed one): `ok` with its reason, which authorizes nothing; and
/// two records past the limit at one index both answer `index`.
#[test]
fn a_shadowed_holder_says_so_and_the_limit_comes_first() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    write_wallets(
        root.path(),
        json!([
            { "index": 0, "name": "Main Wallet", "address": MAIN },
            { "index": 3, "name": "First at 3", "address": SAFE, "type": "remote" },
            { "index": 3, "name": "Second at 3", "address": PHONE, "type": "remote" },
            { "index": 2_147_483_648_u64, "name": "High one", "address": DEVICE, "type": "remote" },
            { "index": 2_147_483_648_u64, "name": "High two", "address": DEVICE, "type": "remote" },
        ]),
    );
    let shadowed = resolve(&mut core, &mut id, json!({ "address": PHONE }));
    assert_eq!(shadowed["status"], "ok", "{shadowed}");
    assert_eq!(shadowed["account"]["name"], "Second at 3", "{shadowed}");
    assert_eq!(shadowed["account"]["can_sign"], false, "{shadowed}");
    assert_eq!(shadowed["account"]["reason"], "shadowed", "{shadowed}");
    // The first at 3 may sign and shares its index: ambiguous.
    let first = resolve(&mut core, &mut id, json!({ "address": SAFE }));
    assert_eq!(first["status"], "ambiguous", "{first}");
    let all = resolve(&mut core, &mut id, json!({}));
    let reasons: Vec<Value> = all["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["index"] == 2_147_483_648_u64)
        .map(|row| row["reason"].clone())
        .collect();
    assert_eq!(reasons, vec![json!("index"), json!("index")], "{all}");
    // Neither signs, so the address has no signer: both are held, so
    // ambiguous rather than either.
    let high = resolve(&mut core, &mut id, json!({ "address": DEVICE }));
    assert_eq!(high["status"], "ambiguous", "{high}");
}

/// A list whose answer won't fit one frame is refused, and the daemon
/// answers the next request: a vault reply past it would end the daemon.
#[test]
fn a_list_too_large_to_send_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    call(&mut core, &mut id, "vault.lock", json!({}));
    // Small records, a large answer: each record answers a dozen fields.
    let wallets: Vec<Value> = (0..30_000)
        .map(|n| json!({ "index": n, "name": "n" }))
        .collect();
    let path = meta_path(root.path());
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["derivedWallets"] = Value::Array(wallets);
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() < 1 << 20);
    let reply = call(&mut core, &mut id, "accounts.resolve", json!({}));
    assert_eq!(
        reply["error"]["code"],
        "too_large",
        "{}",
        &reply.to_string()[..200]
    );
    assert_eq!(reply["error"]["data"]["reason"], "list_too_large");
    // One account still answers, and the daemon is there.
    let one = resolve(&mut core, &mut id, json!({ "index": 7 }));
    assert_eq!(one["account"]["reason"], "locked", "{one}");
}

/// The bound is the final reply's size, not a reserve: one account whose
/// name nearly fills the file still gets its answer.
#[test]
fn one_account_near_the_frame_still_answers() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    call(&mut core, &mut id, "vault.lock", json!({}));
    let name = "n".repeat((1 << 20) - 1_000);
    let path = meta_path(root.path());
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["derivedWallets"] = json!([{ "index": 1, "name": name }]);
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() < 1 << 20);
    let one = resolve(&mut core, &mut id, json!({ "index": 1 }));
    assert_eq!(
        one["account"]["name"].as_str().map(str::len),
        Some(name.len())
    );
    assert_eq!(one["account"]["reason"], "locked");
}

/// `accounts.list`'s reply past one frame is refused as `accounts.resolve`'s
/// is, and the daemon answers the next request: before, it ended the core.
#[test]
fn an_account_list_too_large_to_send_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    call(&mut core, &mut id, "vault.lock", json!({}));
    let wallets: Vec<Value> = (0..30_000)
        .map(|n| json!({ "index": n, "name": "n" }))
        .collect();
    let path = meta_path(root.path());
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["derivedWallets"] = Value::Array(wallets);
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() < 1 << 20);
    let reply = call(&mut core, &mut id, "accounts.list", json!({}));
    assert_eq!(
        reply["error"]["code"],
        "too_large",
        "{}",
        &reply.to_string()[..200]
    );
    assert_eq!(reply["error"]["data"]["reason"], "list_too_large");
    let active = call(&mut core, &mut id, "accounts.active", json!({}));
    assert_eq!(result(&active)["index"], 0, "{active}");
}

/// Every vault reply past one frame is refused, whatever the method: the
/// file read back whole (`accounts.meta`) can be just past it.
#[test]
fn a_file_read_back_too_large_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    let path = meta_path(root.path());
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["derivedWallets"] = json!([{ "index": 0, "name": "Main Wallet", "address": MAIN }]);
    let base = serde_json::to_string(&value).unwrap().len();
    value["note"] = json!("n".repeat((1 << 20) - base - 32));
    let text = serde_json::to_string(&value).unwrap();
    assert!(text.len() <= 1 << 20, "{}", text.len());
    std::fs::write(&path, text).unwrap();
    let reply = call(&mut core, &mut id, "accounts.meta", json!({}));
    assert_eq!(
        reply["error"]["code"],
        "too_large",
        "{}",
        &reply.to_string()[..200]
    );
    assert_eq!(reply["error"]["data"]["reason"], "reply_too_large");
    let one = resolve(&mut core, &mut id, json!({ "index": 0 }));
    assert_eq!(one["account"]["address"], MAIN, "{one}");
}

/// Request `id` exactly, as main may number one (any id up to 2^53 − 1).
fn call_id(core: &mut Core, id: u64, method: &str, params: Value) -> Value {
    core.send(&json!({
        "type": "request", "id": id, "method": method, "params": params,
        "context": { "caller": "shell" },
    }));
    core.response(id)
}

/// The bytes of request `id`'s reply carrying `answer` (key order doesn't
/// change a length).
fn reply_bytes(id: u64, answer: &Value) -> usize {
    r#"{"type":"response","id":,"result":}"#.len()
        + id.to_string().len()
        + serde_json::to_string(answer).unwrap().len()
}

/// The file with `wallets` as its list, compact.
fn write_compact(root: &Path, wallets: &[Value]) {
    let path = meta_path(root);
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["derivedWallets"] = Value::Array(wallets.to_vec());
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() <= 1 << 20);
}

/// The list's boundary, with the request's own id and the finished answer:
/// a reply of exactly one frame is answered, one byte more is refused
/// `list_too_large`, for a short id and the longest, for `accounts.list`
/// and `accounts.resolve` (its `metadata` counted).
#[test]
fn the_list_boundary_is_the_reply_s_own() {
    let frame = 1usize << 20;
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    call(&mut core, &mut id, "vault.lock", json!({}));
    // Each request its own id (a reused one ends the session), the pair
    // of a case the same length: a short one, and the longest legal.
    let mut ids = [
        4_u64,
        5,
        6,
        7,
        9_007_199_254_740_988,
        9_007_199_254_740_989,
        9_007_199_254_740_990,
        9_007_199_254_740_991,
    ]
    .into_iter();
    for _ in 0..2 {
        for method in ["accounts.list", "accounts.resolve"] {
            let pair = [ids.next().unwrap(), ids.next().unwrap()];
            let max_id = pair[1];
            assert_eq!(pair[0].to_string().len(), max_id.to_string().len());
            let rows = if method == "accounts.list" {
                17_000
            } else {
                5_800
            };
            let names = |pad: usize| -> Vec<String> {
                (1..=rows)
                    .map(|n| {
                        if n == 1 {
                            "p".repeat(pad + 1)
                        } else {
                            "n".to_owned()
                        }
                    })
                    .collect()
            };
            let answer = |pad: usize| -> Value {
                let names = names(pad);
                if method == "accounts.list" {
                    json!({ "wallets": names.iter().enumerate().map(|(i, name)| json!({
                        "index": i + 1, "name": name, "address": null, "type": "mnemonic",
                    })).collect::<Vec<_>>() })
                } else {
                    json!({
                        "unlocked": false,
                        "accounts": names.iter().enumerate().map(|(i, name)| json!({
                            "index": i + 1, "kind": "vault", "name": name, "address": null,
                            "recorded_address": null, "recorded": true, "can_sign": false,
                            "reason": "locked", "shadowed": false, "duplicate": false,
                        })).collect::<Vec<_>>(),
                        "active_index": 0, "metadata": "ok",
                    })
                }
            };
            let pad = frame - reply_bytes(max_id, &answer(0));
            assert_eq!(reply_bytes(max_id, &answer(pad)), frame);
            for (extra, fits) in [(0, true), (1, false)] {
                let wallets: Vec<Value> = names(pad + extra)
                    .iter()
                    .enumerate()
                    .map(|(i, name)| json!({ "index": i + 1, "name": name }))
                    .collect();
                write_compact(root.path(), &wallets);
                let reply = call_id(&mut core, pair[extra], method, json!({}));
                let at = format!("{method} id {max_id} +{extra}");
                if fits {
                    assert!(
                        reply["result"].is_object(),
                        "{at}: {}",
                        &reply.to_string()[..200]
                    );
                    assert_eq!(reply["result"], answer(pad), "{at}");
                } else {
                    assert_eq!(reply["error"]["code"], "too_large", "{at}");
                    assert_eq!(reply["error"]["data"]["reason"], "list_too_large", "{at}");
                }
            }
        }
    }
}

/// A write whose answer won't fit one frame changes nothing; a write that
/// would make the file past what a load reads is refused before it
/// replaces it; and the first list's default isn't written where it would
/// be (#697).
#[test]
fn a_write_that_can_t_be_answered_or_read_back_changes_nothing() {
    let frame = 1usize << 20;
    let root = tempfile::tempdir().unwrap();
    let (mut core, _) = with_vault(root.path());
    let path = meta_path(root.path());
    let before = std::fs::read(&path).unwrap();
    // A name whose request fits exactly, and whose answer, with the new
    // account's address, doesn't.
    let id = 777;
    let request_bytes = |name: &str| {
        serde_json::to_string(&json!({
            "type": "request", "id": id, "method": "accounts.add_mnemonic",
            "params": { "name": name }, "context": { "caller": "shell" },
        }))
        .unwrap()
        .len()
    };
    let name = "a".repeat(frame - request_bytes(""));
    assert_eq!(request_bytes(&name), frame);
    let answer =
        json!({ "wallet": { "index": 1, "name": name, "address": SECOND, "type": "mnemonic" } });
    assert!(reply_bytes(id, &answer) > frame);
    let reply = call_id(
        &mut core,
        id,
        "accounts.add_mnemonic",
        json!({ "name": name }),
    );
    assert_eq!(
        reply["error"]["code"],
        "too_large",
        "{}",
        &reply.to_string()[..200]
    );
    assert_eq!(reply["error"]["data"]["reason"], "reply_too_large");
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing written");
    // A rename whose answer is small and whose file would be past 1 MiB.
    let long = "r".repeat(frame - 200);
    let reply = call_id(
        &mut core,
        778,
        "accounts.rename",
        json!({ "index": 0, "name": long }),
    );
    assert_eq!(
        reply["error"]["code"],
        "too_large",
        "{}",
        &reply.to_string()[..200]
    );
    assert_eq!(reply["error"]["data"]["reason"], "file_too_large");
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing replaced");
    // A nearly full file without a list: the default is answered, unwritten.
    let mut value: Value = serde_json::from_slice(&before).unwrap();
    value.as_object_mut().unwrap().remove("derivedWallets");
    value.as_object_mut().unwrap().remove("activeWalletIndex");
    let base = serde_json::to_string(&value).unwrap().len();
    value["note"] = json!("n".repeat(frame - base - 40));
    let legacy = serde_json::to_string(&value).unwrap();
    assert!(legacy.len() <= frame);
    std::fs::write(&path, &legacy).unwrap();
    let listed = call_id(&mut core, 779, "accounts.list", json!({}));
    assert_eq!(
        listed["result"]["wallets"][0]["index"],
        0,
        "{}",
        &listed.to_string()[..200]
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), legacy, "unwritten");
    let active = call_id(&mut core, 780, "accounts.active", json!({}));
    assert_eq!(active["result"]["index"], 0, "{active}");
}

/// `accounts.remove` measures the file it would leave before any cleanup
/// (#697): a compact file whose pretty text, the record gone, would be
/// past what a load reads is refused `file_too_large` with the account's
/// dApp grant kept, the grant file and `vault-meta.json` as they were.
#[test]
fn a_removal_past_the_file_s_bound_cleans_up_nothing() {
    const SITE: &str = "https://app.example";
    let root = tempfile::tempdir().unwrap();
    let mut core = spawn(
        "serve",
        &root.path().join("identity"),
        &root.path().join("locks"),
        &[],
    );
    std::fs::create_dir_all(&core.grant_root).unwrap();
    let grants = core.grant_root.join("dapp-permissions.json");
    std::fs::write(
        &grants,
        serde_json::to_string_pretty(&json!({ SITE: {
            "origin": SITE, "connectedAt": 1_762_000_000_000_u64,
            "lastUsed": 1_762_000_000_000_u64, "walletIndex": 1, "chainId": 100,
        } }))
        .unwrap(),
    )
    .unwrap();
    let granted = std::fs::read(&grants).unwrap();
    core.store_moved = vec!["vault_meta"];
    core.grant_moved = vec!["dapp"];
    core.hello();
    let mut id = 1;
    let imported = call(
        &mut core,
        &mut id,
        "vault.import",
        json!({ "password_b64": b64(PASSWORD), "mnemonic_b64": b64(ABANDON), "user_knows_password": true }),
    );
    assert_eq!(result(&imported)["addresses"]["user_wallet"], MAIN);
    let path = meta_path(root.path());
    let mut value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["derivedWallets"] = json!([
        { "index": 0, "name": "Main", "address": MAIN, "type": "mnemonic" },
        { "index": 1, "name": "Second", "address": SECOND, "type": "mnemonic" },
    ]);
    // Two bytes an element compact, seven pretty.
    value["note"] = json!(vec![0; 200_000]);
    let compact = serde_json::to_string(&value).unwrap();
    assert!(compact.len() < 1 << 20);
    std::fs::write(&path, &compact).unwrap();
    let removed = call(
        &mut core,
        &mut id,
        "accounts.remove",
        json!({ "index": 1, "swarm_references": [] }),
    );
    assert_eq!(removed["error"]["code"], "too_large", "{removed}");
    assert_eq!(removed["error"]["data"]["reason"], "file_too_large");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), compact);
    assert_eq!(std::fs::read(&grants).unwrap(), granted, "the grant kept");
    let records = call(
        &mut core,
        &mut id,
        "approval.grants",
        json!({ "store": "dapp" }),
    );
    assert_eq!(
        result(&records)["records"][0]["walletIndex"],
        1,
        "{records}"
    );
    assert_eq!(result(&records)["records"][0]["origin"], SITE);
}
