//! Accounts at a path the user chose (freedom-browser #1095), and the
//! address an import would give (#1107), through the real binary: every
//! operation `vectors/wallet-paths.json` records from freedom-browser's
//! `main`, answered as it answers and with the file it writes, byte for
//! byte; and what that can't show. The expected addresses and key are ethers
//! 6.17.0's.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSWORD: &str = "testpass1";
const MAIN: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
/// `m/44'/60'/1'/0/0`, Freedom's second account, and its third.
const SECOND: &str = "0x78839F6054d7ed13918bAe0473BA31b1Ca9D7265";
const THIRD: &str = "0x07B5FdfEB4E11826D233403Fe8Db0611CCF4c231";
/// `m/44'/60'/0'/0/2`, MetaMask's third account, and its key.
const METAMASK: &str = "0xb6716976A3ebe8D39aCEB04372f22Ff8e6802D7A";
const METAMASK_KEY: &str = "0x5b824bd1104617939cd07c117ddc4301eb5beeca0904f964158963d69ab9d831";
/// `m/44'/60'/0'/2`, MEW's third.
const LEGACY: &str = "0xf1e6B562fCb2BdF5579D3A2Fe7069E26A7831053";
/// The passphrase " Secret ": the main wallet, and `m/44'/60'/0'/0/2`.
const SECRET_MAIN: &str = "0x9d26A9f30d258ce9B9084aDa8030522D8C830342";
const SECRET_METAMASK: &str = "0xb602b5CFfBf46790F08FB66c61e9F01453D31880";

const MALFORMED: &str = "Enter a path like m/44'/60'/0'/0/0";
const SWARM_NODE: &str =
    "This path is your Swarm node's wallet, so it can't be added as an account";
const RESERVED: &str = "This path is reserved for Freedom's node, publishing and encryption keys";
const NOT_EXPORTABLE: &str =
    "This account has no exportable private key — the key never leaves its device";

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

fn refused(reply: &Value, code: &str, message: &str) {
    assert_eq!(reply["error"]["code"], code, "{reply}");
    assert_eq!(reply["error"]["message"], message, "{reply}");
}

fn start(root: &Path) -> (Core, u64) {
    let mut core = spawn("serve", &root.join("identity"), &root.join("locks"), &[]);
    std::fs::create_dir_all(&core.grant_root).unwrap();
    core.store_moved = vec!["vault_meta"];
    core.grant_moved = vec!["dapp"];
    core.hello();
    (core, 1)
}

/// The `abandon` vault, unlocked, with its metadata.
fn with_vault(root: &Path) -> (Core, u64) {
    let (mut core, mut id) = start(root);
    let imported = call(
        &mut core,
        &mut id,
        "vault.import",
        json!({ "password_b64": b64(PASSWORD), "mnemonic_b64": b64(ABANDON), "user_knows_password": true }),
    );
    assert_eq!(result(&imported)["addresses"]["user_wallet"], MAIN);
    (core, id)
}

fn add(core: &mut Core, id: &mut u64, name: &str, path: &str) -> Value {
    call(
        core,
        id,
        "accounts.add_at_path",
        json!({ "name": name, "path": path }),
    )
}

fn list(core: &mut Core, id: &mut u64) -> Vec<(u64, String)> {
    let reply = call(core, id, "accounts.list", json!({}));
    result(&reply)["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|wallet| {
            (
                wallet["index"].as_u64().unwrap(),
                wallet["address"].as_str().unwrap_or("none").to_owned(),
            )
        })
        .collect()
}

fn sign(core: &mut Core, id: &mut u64, index: u64) -> Value {
    call(
        core,
        id,
        "sign.message",
        json!({ "key": { "kind": "account", "index": index }, "message": "0x68656c6c6f" }),
    )
}

/// Who signed "hello".
fn signer(reply: &Value) -> String {
    let text = result(reply)["signature"].as_str().unwrap();
    let signature: [u8; 65] = fc_evm::parse_bytes(text, "signature")
        .unwrap()
        .try_into()
        .unwrap();
    let digest = fc_evm::eip191_digest(b"hello");
    fc_evm::checksum_address(&fc_evm::recover_address(&digest, &signature).unwrap())
}

fn export(core: &mut Core, id: &mut u64, account: u64) -> Value {
    call(
        core,
        id,
        "vault.export_private_key",
        json!({ "password_b64": b64(PASSWORD), "account": account }),
    )
}

fn vectors(name: &str) -> Value {
    let path = format!("{}/../../vectors/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The reference's refusals the core words otherwise: those of a key the
/// vault doesn't sign with. It refuses them all the same.
fn is_signing_refusal(message: &str) -> bool {
    message.contains("no derivable private key") || message.ends_with("does not exist")
}

#[test]
fn every_preview_of_the_vectors() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = start(root.path());
    let file = vectors("wallet-paths");
    let previews = file["previews"].as_array().unwrap();
    assert!(previews.len() >= 11);
    for preview in previews {
        let mut params = preview["options"].clone();
        params["mnemonic_b64"] = json!(b64(preview["mnemonic"].as_str().unwrap()));
        if let Some(passphrase) = params.as_object_mut().unwrap().remove("passphrase") {
            params["passphrase_b64"] = json!(b64(passphrase.as_str().unwrap()));
        }
        let reply = call(&mut core, &mut id, "keys.preview_import", params);
        if let Some(error) = preview.get("error") {
            assert_eq!(&reply["error"]["message"], error, "{preview}");
        } else {
            let expected = &preview["result"];
            assert_eq!(
                result(&reply),
                &json!({
                    "address": expected["address"], "path": expected["path"],
                    "main_wallet": expected["isMainWallet"],
                }),
                "{preview}"
            );
        }
    }
}

#[test]
fn every_run_of_the_vectors() {
    replay(&vectors("wallet-paths"), 6, 80);
}

/// Account list files imported (freedom-browser #1037), and the accounts
/// made after. `fc-wallet-state`'s tests read the vectors' `lists`.
#[test]
fn every_imported_list_of_the_vectors() {
    replay(&vectors("account-list"), 12, 50);
}

/// Every run of a file, through the binary.
fn replay(file: &Value, count: usize, least: usize) {
    let runs = file["runs"].as_array().unwrap();
    assert_eq!(runs.len(), count);
    let mut replayed = 0;
    for run in runs {
        let name = run["id"].as_str().unwrap();
        let root = tempfile::tempdir().unwrap();
        let meta = root.path().join("identity").join("vault-meta.json");
        let (mut core, mut id) = start(root.path());
        let imported = call(
            &mut core,
            &mut id,
            "vault.import",
            json!({
                "password_b64": b64(PASSWORD), "mnemonic_b64": b64(ABANDON),
                "passphrase_b64": b64(run["passphrase"].as_str().unwrap_or("")), "user_knows_password": true,
            }),
        );
        result(&imported);
        match run["start"].as_str() {
            Some(text) => std::fs::write(&meta, text).unwrap(),
            None => std::fs::remove_file(&meta).unwrap(),
        }
        let read = || std::fs::read_to_string(&meta).ok();
        let mut text = read();
        for (n, step) in run["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{name} {n} {} {}", step["op"], step["args"]);
            let (x, y) = (&step["args"][0], &step["args"][1]);
            let index = || x.as_u64().unwrap();
            let mut ask = |method, params| call(&mut core, &mut id, method, params);
            // The core's answer, in the reference's form.
            let (reply, answer) = match step["op"].as_str().unwrap() {
                "previewWalletAtPath" => {
                    let reply = ask("accounts.preview_path", json!({ "path": x }));
                    let shown = &reply["result"];
                    let answer = json!({
                        "path": shown["path"], "address": shown["address"],
                        "existingName": shown["existing_name"],
                    });
                    (reply, answer)
                }
                "addWalletAtPath" => {
                    let reply = ask("accounts.add_at_path", json!({ "name": x, "path": y }));
                    let answer = reply["result"]["wallet"].clone();
                    (reply, answer)
                }
                "preview" | "import" => {
                    let method = match step["op"] == "import" {
                        true => "accounts.import",
                        false => "accounts.preview_import",
                    };
                    let reply = ask(method, json!({ "accounts": x }));
                    let answer = reply["result"]["rows"].clone();
                    (reply, answer)
                }
                "createDerivedWallet" => {
                    let reply = ask("accounts.add_mnemonic", json!({ "name": x }));
                    let answer = reply["result"]["wallet"].clone();
                    (reply, answer)
                }
                "getDerivedWallets" => {
                    let reply = ask("accounts.list", json!({}));
                    let answer = reply["result"]["wallets"].clone();
                    (reply, answer)
                }
                "getActiveWalletIndex" => {
                    let reply = ask("accounts.active", json!({}));
                    let answer = reply["result"]["index"].clone();
                    (reply, answer)
                }
                "setActiveWalletIndex" => (
                    ask("accounts.set_active", json!({ "index": x })),
                    Value::Null,
                ),
                "renameDerivedWallet" => (
                    ask("accounts.rename", json!({ "index": x, "name": y })),
                    Value::Null,
                ),
                "deleteDerivedWallet" => (
                    ask(
                        "accounts.remove",
                        json!({ "index": x, "swarm_references": [] }),
                    ),
                    Value::Null,
                ),
                "lockVault" => (ask("vault.lock", json!({})), Value::Null),
                "exportPrivateKeyForAccount" => {
                    let reply = export(&mut core, &mut id, index());
                    let answer = reply["result"]["private_key_hex"].clone();
                    (reply, answer)
                }
                "getUserWalletKey" => {
                    let reply = sign(&mut core, &mut id, index());
                    let answer = match reply["result"].is_object() {
                        true => json!(signer(&reply)),
                        false => Value::Null,
                    };
                    (reply, answer)
                }
                op => panic!("no method for {op}"),
            };
            match step["error"].as_str() {
                None => {
                    result(&reply);
                    assert_eq!(answer, step["result"], "{at}");
                }
                Some(message) => {
                    let error = &reply["error"];
                    if message == "Vault must be unlocked to derive wallet keys" {
                        assert_eq!(error["code"], "vault_locked", "{at}: {reply}");
                    } else {
                        assert_eq!(error["code"], "invalid_argument", "{at}: {reply}");
                        if !is_signing_refusal(message) {
                            assert_eq!(error["message"], message, "{at}");
                        }
                    }
                }
            }
            if let Some(after) = step["text"].as_str() {
                text = Some(after.to_owned());
            }
            assert_eq!(read(), text, "{at}");
            replayed += 1;
        }
    }
    assert!(replayed >= least, "{replayed}");
}

/// `keys.preview_import`: with no vault, nothing written, the address for
/// what was typed, and the refusals an import would end in.
#[test]
fn an_import_is_previewed() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = start(root.path());
    let mut preview = |params: Value| call(&mut core, &mut id, "keys.preview_import", params);
    let words = b64(ABANDON);
    for (params, address, path, main) in [
        (json!({}), MAIN, "m/44'/60'/0'/0/0", true),
        (
            json!({ "passphrase_b64": "" }),
            MAIN,
            "m/44'/60'/0'/0/0",
            true,
        ),
        (
            json!({ "passphrase_b64": b64(" Secret ") }),
            SECRET_MAIN,
            "m/44'/60'/0'/0/0",
            true,
        ),
        (
            json!({ "path": "44'/060'/0'/0/2" }),
            METAMASK,
            "m/44'/60'/0'/0/2",
            false,
        ),
        (
            json!({ "passphrase_b64": b64(" Secret "), "path": "m/44'/60'/0'/0/2" }),
            SECRET_METAMASK,
            "m/44'/60'/0'/0/2",
            false,
        ),
        // Most schemes' first account is the main wallet.
        (
            json!({ "path": "m/44'/60'/0'/0/0" }),
            MAIN,
            "m/44'/60'/0'/0/0",
            true,
        ),
        (json!({ "path": null }), MAIN, "m/44'/60'/0'/0/0", true),
    ] {
        let mut params = params;
        params["mnemonic_b64"] = json!(words);
        let reply = preview(params.clone());
        assert_eq!(
            result(&reply),
            &json!({ "address": address, "path": path, "main_wallet": main }),
            "{params}"
        );
    }
    for (path, message) in [
        ("", MALFORMED),
        ("m/x", MALFORMED),
        ("m/44'/60'/0'/0/1", SWARM_NODE),
        ("m/44'/73404'/0'", RESERVED),
    ] {
        let reply = preview(json!({ "mnemonic_b64": words, "path": path }));
        refused(&reply, "invalid_argument", message);
    }
    let reply = preview(json!({ "mnemonic_b64": b64("not a phrase"), "path": "m/x" }));
    refused(&reply, "invalid_mnemonic", "Invalid mnemonic");
    let reply = preview(json!({ "mnemonic_b64": words, "passphrase_b64": "/w==" }));
    refused(
        &reply,
        "invalid_argument",
        "Passphrase contains a character that cannot be used",
    );
    let status = call(&mut core, &mut id, "vault.status", json!({}));
    assert_eq!(result(&status)["exists"], false);
}

/// An account at a path is listed, signs and is exported with the key at
/// that path, never the one at its index, across a lock and a restart.
#[test]
fn an_account_at_a_path_uses_the_key_there() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    let shown = call(
        &mut core,
        &mut id,
        "accounts.preview_path",
        json!({ "path": " 44'/60'/0'/0/2 " }),
    );
    assert_eq!(
        result(&shown),
        &json!({ "path": "m/44'/60'/0'/0/2", "address": METAMASK, "existing_name": null })
    );
    let added = add(&mut core, &mut id, " MetaMask 3 ", "44'/060'/0'/0/2");
    assert_eq!(
        result(&added)["wallet"],
        json!({
            "index": 1_000_000, "name": "MetaMask 3", "address": METAMASK,
            "type": "mnemonic", "path": "m/44'/60'/0'/0/2",
        }),
    );
    let added = add(&mut core, &mut id, "", "m/44'/60'/0'/2");
    assert_eq!(result(&added)["wallet"]["name"], "Wallet 3");
    assert_eq!(result(&added)["wallet"]["index"], 1_000_001);
    let expected = vec![
        (0, MAIN.to_owned()),
        (1_000_000, METAMASK.to_owned()),
        (1_000_001, LEGACY.to_owned()),
    ];
    assert_eq!(list(&mut core, &mut id), expected);

    for restarted in [false, true] {
        if restarted {
            drop(core);
            (core, id) = start(root.path());
        } else {
            call(&mut core, &mut id, "vault.lock", json!({}));
        }
        // Locked: the addresses stored, and no key.
        assert_eq!(list(&mut core, &mut id), expected);
        let locked = sign(&mut core, &mut id, 1_000_000);
        assert_eq!(locked["error"]["code"], "vault_locked", "{locked}");
        let unlocked = call(
            &mut core,
            &mut id,
            "vault.unlock",
            json!({ "password_b64": b64(PASSWORD) }),
        );
        result(&unlocked);
        assert_eq!(list(&mut core, &mut id), expected);
        for (index, address) in &expected {
            assert_eq!(&signer(&sign(&mut core, &mut id, *index)), address);
        }
        let exported = export(&mut core, &mut id, 1_000_000);
        assert_eq!(result(&exported)["private_key_hex"], METAMASK_KEY);
    }

    // Removed: neither it nor the key its index would derive is in reach,
    // and the index isn't handed out again.
    let removed = call(
        &mut core,
        &mut id,
        "accounts.remove",
        json!({ "index": 1_000_000, "swarm_references": [] }),
    );
    result(&removed);
    let gone = sign(&mut core, &mut id, 1_000_000);
    assert_eq!(gone["error"]["code"], "invalid_argument", "{gone}");
    let exported = export(&mut core, &mut id, 1_000_000);
    refused(&exported, "invalid_argument", NOT_EXPORTABLE);
    let again = add(&mut core, &mut id, "", "m/44'/60'/0'/0/2");
    assert_eq!(result(&again)["wallet"]["index"], 1_000_002);
}

#[test]
fn a_path_no_account_may_use_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    // A third account of Freedom's own, whose address the file doesn't
    // hold (as before addresses were stored).
    let meta = root.path().join("identity").join("vault-meta.json");
    let mut value: Value = serde_json::from_slice(&std::fs::read(&meta).unwrap()).unwrap();
    value["derivedWallets"] = json!([
        { "index": 0, "name": "Main Wallet", "address": MAIN },
        { "index": 2, "name": "Third" },
    ]);
    let text = serde_json::to_string_pretty(&value).unwrap();
    std::fs::write(&meta, &text).unwrap();

    let listed = |name: &str| format!("This account is already in your wallet list as \"{name}\"");
    for (path, message) in [
        (json!("m/44'/60'/0'/0/1"), SWARM_NODE.to_owned()),
        (json!("m/044'/60'/0'/0/01"), SWARM_NODE.to_owned()),
        (json!("m/44'/73404'/0'/0'/0'"), RESERVED.to_owned()),
        (json!("m/44'/73405'"), RESERVED.to_owned()),
        (json!("m/044'/073406'/0'/0/0"), RESERVED.to_owned()),
        (json!("m/44'/73407'/1'/2'/3'"), RESERVED.to_owned()),
        (json!("m/44'/60'/x"), MALFORMED.to_owned()),
        (json!(7), MALFORMED.to_owned()),
        (Value::Null, MALFORMED.to_owned()),
        (json!("m/44'/60'/0'/0/0"), listed("Main Wallet")),
        (json!("m/44'/60'/2'/0/0"), listed("Third")),
    ] {
        let params = json!({ "name": "x", "path": path });
        let reply = call(&mut core, &mut id, "accounts.add_at_path", params);
        refused(&reply, "invalid_argument", &message);
        let shown = call(
            &mut core,
            &mut id,
            "accounts.preview_path",
            json!({ "path": path }),
        );
        if message.starts_with("This account") {
            // A preview names the account instead.
            let name = result(&shown)["existing_name"].as_str().unwrap();
            assert_eq!(listed(name), message);
        } else {
            refused(&shown, "invalid_argument", &message);
        }
    }
    assert_eq!(std::fs::read_to_string(&meta).unwrap(), text, "unwritten");

    call(&mut core, &mut id, "vault.lock", json!({}));
    refused(
        &add(&mut core, &mut id, "x", "m/0"),
        "invalid_argument",
        "Vault must be unlocked to create a new wallet",
    );
    let shown = call(
        &mut core,
        &mut id,
        "accounts.preview_path",
        json!({ "path": "m/0" }),
    );
    refused(
        &shown,
        "invalid_argument",
        "Vault must be unlocked to preview a wallet",
    );
}

/// `vault-meta.json` is outside the encrypted vault. A path put there by
/// hand is checked again before any key: one of Freedom's own keys signs
/// nothing and isn't exported, and the rest of the list still shows.
#[test]
fn a_path_edited_into_the_file_is_checked_again() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    result(&add(&mut core, &mut id, "", "m/44'/60'/0'/0/2"));
    let meta = root.path().join("identity").join("vault-meta.json");
    let good = std::fs::read_to_string(&meta).unwrap();
    for (path, message) in [
        ("m/44'/60'/0'/0/1", SWARM_NODE),
        ("m/044'/060'/0'/0/1", SWARM_NODE),
        ("m/44'/73406'/0'/0/0", RESERVED),
        ("m/44'/73407'/1'/2'/3'", RESERVED),
        ("nonsense", MALFORMED),
    ] {
        std::fs::write(&meta, good.replace("m/44'/60'/0'/0/2", path)).unwrap();
        assert_eq!(
            list(&mut core, &mut id),
            [(0, MAIN.to_owned()), (1_000_000, METAMASK.to_owned())],
            "{path}"
        );
        let signed = sign(&mut core, &mut id, 1_000_000);
        refused(&signed, "invalid_argument", message);
        let exported = export(&mut core, &mut id, 1_000_000);
        refused(&exported, "invalid_argument", message);
        assert_eq!(signer(&sign(&mut core, &mut id, 0)), MAIN);
    }
    // Another path a wallet may use: the address shown is the key's.
    std::fs::write(&meta, good.replace("m/44'/60'/0'/0/2", "m/44'/60'/0'/2")).unwrap();
    assert_eq!(list(&mut core, &mut id)[1].1, LEGACY);
    assert_eq!(signer(&sign(&mut core, &mut id, 1_000_000)), LEGACY);
}

/// A device's account exports nothing, whatever its index would derive.
#[test]
fn a_device_account_has_no_key_to_export() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    let ledger = call(
        &mut core,
        &mut id,
        "accounts.add_ledger",
        json!({ "address": METAMASK, "path": "44'/60'/0'/0/0" }),
    );
    assert_eq!(result(&ledger)["wallet"]["index"], 1_000_000);
    for account in [1_000_000, 1_000_001] {
        let exported = export(&mut core, &mut id, account);
        refused(&exported, "invalid_argument", NOT_EXPORTABLE);
    }
    // The Ledger's address isn't added again as the vault's.
    refused(
        &add(&mut core, &mut id, "", "m/44'/60'/0'/0/2"),
        "invalid_argument",
        "This account is already in your wallet list as \"Ledger 1\"",
    );
}

/// "Next account" skips one already added by its path.
#[test]
fn the_next_account_is_not_one_added_by_its_path() {
    let root = tempfile::tempdir().unwrap();
    let (mut core, mut id) = with_vault(root.path());
    let added = add(&mut core, &mut id, "", "m/44'/60'/1'/0/0");
    assert_eq!(result(&added)["wallet"]["address"], SECOND);
    let next = call(
        &mut core,
        &mut id,
        "accounts.add_mnemonic",
        json!({ "name": "Next" }),
    );
    assert_eq!(
        result(&next)["wallet"],
        json!({ "index": 2, "name": "Next", "address": THIRD })
    );
}
