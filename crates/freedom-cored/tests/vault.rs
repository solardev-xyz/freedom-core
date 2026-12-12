//! The vault methods through the real binary: lifecycle, JS parity strings,
//! lock semantics, throttling, auto-lock, and opening vaults written by
//! freedom-browser's JS.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use serde_json::{Value, json};
use sha2::Digest;

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn b64(s: &str) -> String {
    STANDARD.encode(s)
}

fn decoded(value: &Value) -> String {
    String::from_utf8(STANDARD.decode(value.as_str().unwrap()).unwrap()).unwrap()
}

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

#[test]
fn create_lock_unlock_export_change_delete() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();

    // Create: the phrase for backup display, the addresses, and unlocked.
    let created = core.call(
        2,
        "vault.create",
        json!({ "password_b64": b64("testpass1"), "words": 24 }),
    );
    let phrase = decoded(&created["result"]["mnemonic_b64"]);
    assert_eq!(phrase.split(' ').count(), 24);
    let user_wallet = created["result"]["addresses"]["user_wallet"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(user_wallet.starts_with("0x"));
    assert_eq!(core.event()["event"], "vault.unlocked");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(data.join("identity-vault.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "written with 0600");
    }

    let status = core.call(3, "vault.status", json!({}));
    assert_eq!(status["result"]["exists"], true);
    assert_eq!(status["result"]["unlocked"], true);

    let addresses = core.call(
        4,
        "keys.addresses",
        json!({ "accounts": [0, 1], "publishers": [0] }),
    );
    assert_eq!(
        addresses["result"]["user_wallets"][0]["address"],
        user_wallet
    );
    assert!(
        addresses["result"]["radicle"]["did"]
            .as_str()
            .unwrap()
            .starts_with("did:key:z6Mk")
    );

    // Lock: event, and every key is out of reach.
    assert_eq!(core.call(5, "vault.lock", json!({}))["result"], json!({}));
    let locked = core.event();
    assert_eq!(locked["event"], "vault.locked");
    assert_eq!(locked["data"]["reason"], "manual");
    let refused = core.call(6, "keys.addresses", json!({}));
    assert_eq!(refused["error"]["code"], "vault_locked");
    assert_eq!(refused["error"]["message"], "Vault is locked");

    // Unlock: a wrong password, then the right one.
    let wrong = core.call(
        7,
        "vault.unlock",
        json!({ "password_b64": b64("nope-nope") }),
    );
    assert_eq!(wrong["error"]["code"], "incorrect_password");
    assert_eq!(wrong["error"]["message"], "Incorrect password");
    let unlocked = core.call(
        8,
        "vault.unlock",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], user_wallet);
    assert_eq!(core.event()["event"], "vault.unlocked");

    // The backup export, and the keys back for signing.
    let exported = core.call(
        9,
        "vault.export_mnemonic",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(decoded(&exported["result"]["mnemonic_b64"]), phrase);
    let signed = core.call_shell(
        10,
        "sign.message",
        json!({ "key": { "kind": "account", "index": 0 }, "message": "0x01" }),
    );
    let signature = signed["result"]["signature"].as_str().unwrap();
    assert_eq!(signature.len(), 132, "{signed}");

    // Change password: the lock state is unchanged (stays unlocked).
    let changed = core.call(
        12,
        "vault.change_password",
        json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") }),
    );
    assert_eq!(changed["result"], json!({}));
    assert_eq!(
        core.call(13, "vault.status", json!({}))["result"]["unlocked"],
        true
    );
    assert_eq!(
        core.call(
            14,
            "vault.verify_password",
            json!({ "password_b64": b64("testpass1") })
        )["error"]["code"],
        "incorrect_password"
    );
    assert_eq!(
        core.call(
            15,
            "vault.verify_password",
            json!({ "password_b64": b64("testpass2") })
        )["result"],
        json!({})
    );

    // Delete: locked, file gone.
    assert_eq!(
        core.call(
            16,
            "vault.delete",
            json!({ "password_b64": b64("testpass2") })
        )["result"],
        json!({})
    );
    let deleted = core.event();
    assert_eq!(deleted["data"]["reason"], "delete");
    assert!(!data.join("identity-vault.json").exists());
    assert_eq!(
        core.call(
            17,
            "vault.unlock",
            json!({ "password_b64": b64("testpass2") })
        )["error"]["message"],
        "No vault found. Create one first."
    );
    assert_eq!(
        core.call(
            18,
            "vault.verify_password",
            json!({ "password_b64": b64("testpass2") })
        )["error"]["message"],
        "No vault found"
    );
}

/// Phase 2 removed the temporary raw-key exports (designs 0001 and 0002):
/// keys sign inside the core. The three are unknown to every caller, with
/// the vault unlocked, and `core.hello` no longer offers them.
#[test]
fn compat_exports_are_gone() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    let hello = core.hello();
    let capabilities = hello["result"]["capabilities"].as_array().unwrap();
    assert!(
        capabilities
            .iter()
            .all(|c| !c.as_str().unwrap().starts_with("compat.")),
        "{hello}"
    );
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert_eq!(core.event()["event"], "vault.unlocked");
    let mut id = 2;
    for method in [
        "compat.private_key",
        "compat.bee_wallet_key",
        "compat.publisher_key",
    ] {
        for params in [
            json!({}),
            json!({ "account": 0 }),
            json!({ "origin_index": 0 }),
        ] {
            id += 1;
            let shell = core.call_shell(id, method, params.clone());
            assert_eq!(
                shell["error"]["code"], "unknown_method",
                "{method}: {shell}"
            );
            assert!(shell["result"].is_null(), "{method}: {shell}");
            id += 1;
            let chrome = core.call(id, method, params.clone());
            assert_eq!(
                chrome["error"]["code"], "unknown_method",
                "{method}: {chrome}"
            );
            id += 1;
            let mut page = request(id, method, params);
            page["context"] = json!({ "caller": "page", "page": { "origin": "https://a", "top_origin": "https://a", "frame": 1, "navigation": 1 } });
            core.send(&page);
            let page = core.response(id);
            assert_eq!(page["error"]["code"], "unknown_method", "{method}: {page}");
        }
    }
    // Still unlocked: the keys are there, and only sign inside the core.
    id += 1;
    let signed = core.call_shell(
        id,
        "sign.message",
        json!({ "key": { "kind": "account", "index": 0 }, "message": "0x01" }),
    );
    assert_eq!(
        signed["result"]["signature"].as_str().map(str::len),
        Some(132),
        "{signed}"
    );
}

#[test]
fn import_and_parity_errors() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();

    let invalid = core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64("not a phrase") }),
    );
    assert_eq!(invalid["error"]["message"], "Invalid mnemonic");
    let weak = core.call(
        3,
        "vault.import",
        json!({ "password_b64": b64("short"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert_eq!(weak["error"]["code"], "weak_password");
    assert_eq!(
        weak["error"]["message"],
        "Password must be at least 8 characters"
    );

    let imported = core.call(
        4,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert_eq!(
        imported["result"]["addresses"]["user_wallet"],
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );

    let again = core.call(
        5,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert_eq!(
        again["error"]["message"],
        "Vault already exists. Set overwrite=true to replace."
    );
    let create = core.call(
        6,
        "vault.create",
        json!({ "password_b64": b64("testpass1"), "words": 12 }),
    );
    assert_eq!(
        create["error"]["message"],
        "Vault already exists. Use importVault to replace."
    );
    let overwrite = core.call(7, "vault.import",
        json!({ "password_b64": b64("testpass9"), "mnemonic_b64": b64(ABANDON), "overwrite": true }));
    assert!(overwrite["result"]["addresses"].is_object());

    let generated = core.call(8, "keys.generate_mnemonic", json!({ "words": 15 }));
    assert_eq!(
        decoded(&generated["result"]["mnemonic_b64"])
            .split(' ')
            .count(),
        15
    );
    assert_eq!(
        core.call(
            9,
            "keys.validate_mnemonic",
            json!({ "mnemonic_b64": b64(ABANDON) })
        )["result"]["valid"],
        true
    );
    assert_eq!(
        core.call(10, "keys.generate_mnemonic", json!({ "words": 13 }))["error"]["code"],
        "invalid_argument"
    );
    // The well-known key of that address, in ethers' format.
    const KEY: &str = "0x1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727";
    let exported = core.call(
        12,
        "vault.export_private_key",
        json!({ "password_b64": b64("testpass9"), "account": 0 }),
    );
    assert_eq!(exported["result"]["private_key_hex"], KEY);
}

#[test]
fn opens_vaults_written_by_the_js() {
    let fixtures: Value = serde_json::from_str(
        &std::fs::read_to_string(vectors().join("fixtures/vaults.json")).unwrap(),
    )
    .unwrap();
    let fixture = &fixtures["fixtures"][0];
    let (_root, data, locks) = dirs();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(
        data.join("identity-vault.json"),
        fixture["fileContents"].as_str().unwrap(),
    )
    .unwrap();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let password = fixture["password"].as_str().unwrap();
    let unlocked = core.call(2, "vault.unlock", json!({ "password_b64": b64(password) }));
    assert!(unlocked["result"]["addresses"].is_object(), "{unlocked}");
    let exported = core.call(
        3,
        "vault.export_mnemonic",
        json!({ "password_b64": b64(password) }),
    );
    assert_eq!(
        decoded(&exported["result"]["mnemonic_b64"]),
        fixture["mnemonic"].as_str().unwrap()
    );
    // Opening never rewrites the file.
    assert_eq!(
        std::fs::read_to_string(data.join("identity-vault.json")).unwrap(),
        fixture["fileContents"].as_str().unwrap()
    );
}

#[test]
fn a_lock_revokes_an_unlock_in_flight() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    core.call(3, "vault.lock", json!({}));
    // Both frames in one write: the lock is handled while the unlock derives.
    let burst = [
        frame(&request(
            4,
            "vault.unlock",
            json!({ "password_b64": b64("testpass1") }),
        )),
        frame(&request(5, "vault.lock", json!({}))),
    ]
    .concat();
    core.send_raw(&burst);
    // The lock answers the revoked unlock at once, then itself.
    let unlock = core.response(4);
    assert_eq!(unlock["error"]["code"], "vault_locked", "{unlock}");
    assert_eq!(core.response(5)["result"], json!({}));
    assert_eq!(
        core.call(6, "vault.status", json!({}))["result"]["unlocked"],
        false
    );
}

#[test]
fn wrong_passwords_are_throttled() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    for id in 3..8 {
        let wrong = core.call(
            id,
            "vault.unlock",
            json!({ "password_b64": b64("wrong-password") }),
        );
        assert_eq!(wrong["error"]["code"], "incorrect_password");
    }
    let throttled = core.call(
        8,
        "vault.verify_password",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(throttled["error"]["code"], "throttled", "{throttled}");
    assert!(
        throttled["error"]["data"]["retry_after_ms"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[test]
fn auto_lock_fires() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello_with(1_500);
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert_eq!(core.event()["event"], "vault.unlocked");
    let unlocked = Instant::now();
    let locked = core.event();
    assert_eq!(locked["event"], "vault.locked");
    assert_eq!(locked["data"]["reason"], "auto");
    // Its own bound: the read guard is generous, and a late auto-lock leaves
    // secrets unlocked. 1.5 s configured, with room for a loaded runner.
    let after = unlocked.elapsed();
    assert!(
        after < Duration::from_millis(6_500),
        "auto-lock after {after:?}"
    );
    assert_eq!(
        core.call(3, "vault.status", json!({}))["result"]["unlocked"],
        false
    );
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

#[test]
fn two_queued_creates_never_overwrite() {
    // Both pass admission (no vault yet); the second must fail at run time
    // instead of replacing the vault whose phrase the first one returned.
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let create = |id| {
        frame(&request(
            id,
            "vault.create",
            json!({ "password_b64": b64("testpass1"), "words": 12 }),
        ))
    };
    core.send_raw(&[create(2), create(3)].concat());
    let first = core.response(2);
    let phrase = decoded(&first["result"]["mnemonic_b64"]);
    let second = core.response(3);
    assert_eq!(second["error"]["code"], "vault_exists", "{second}");
    assert_eq!(
        second["error"]["message"],
        "Vault already exists. Use importVault to replace."
    );
    let exported = core.call(
        4,
        "vault.export_mnemonic",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(decoded(&exported["result"]["mnemonic_b64"]), phrase);
    // The snapshot followed the write.
    let status = core.call(5, "vault.status", json!({}));
    assert_eq!(status["result"]["exists"], true);
    let bytes = std::fs::read(data.join("identity-vault.json")).unwrap();
    let expected: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(status["result"]["fingerprint"], expected);
}

// ---- Review regressions (PR #9): commit gating, revocation, deadlines ----

const VAULT: &str = "identity-vault.json";

// ---- BIP-39 passphrases (freedom-browser #1107) ----

/// A passphrase is used exactly as typed, spaces included.
const PASSPHRASE: &str = " Secret ";
/// `ABANDON` with [`PASSPHRASE`], from ethers 6.17.0: account 0 and Bee's.
const PASSPHRASE_WALLET: &str = "0x9d26A9f30d258ce9B9084aDa8030522D8C830342";
const PASSPHRASE_BEE: &str = "0x40427DB5948869C3C6D6c7643Fc2d1dC80ED21C0";
/// `ABANDON` with no passphrase: account 0.
const PLAIN_WALLET: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
/// `vectors/wallet-seed.json`, from the JS.
fn wallet_seed() -> Value {
    serde_json::from_str(&std::fs::read_to_string(vectors().join("wallet-seed.json")).unwrap())
        .unwrap()
}

/// `vault.import`'s params, under "testpass1".
fn import_with(passphrase: &str) -> Value {
    json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON), "passphrase_b64": b64(passphrase) })
}

/// The passphrase is part of the seed wherever the vault goes: a lock and
/// unlock, a restart, a password change, the export.
#[test]
fn a_passphrase_stays_with_its_words() {
    let (_root, data, locks) = dirs();
    let vault = data.join("identity-vault.json");
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let imported = core.call(2, "vault.import", import_with(PASSPHRASE));
    let addresses = json!({ "user_wallet": PASSPHRASE_WALLET, "bee_wallet": PASSPHRASE_BEE });
    assert_eq!(imported["result"]["addresses"], addresses, "{imported}");
    let text = std::fs::read_to_string(&vault).unwrap();
    assert!(text.starts_with("{\n  \"version\": 2,\n"), "{text}");
    assert!(!text.contains("Secret"), "encrypted: {text}");
    drop(core);

    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let password = json!({ "password_b64": b64("testpass1") });
    let unlocked = core.call(2, "vault.unlock", password.clone());
    assert_eq!(unlocked["result"]["addresses"], addresses);
    // Every key is the passphrase's, not only the two above.
    let derived = core.call(
        3,
        "keys.addresses",
        json!({ "accounts": [0, 1], "publishers": [0] }),
    );
    let result = &derived["result"];
    assert_eq!(result["user_wallets"][0]["address"], PASSPHRASE_WALLET);
    assert_eq!(result["bee_wallet"], PASSPHRASE_BEE);
    let exported = core.call(4, "vault.export_mnemonic", password.clone());
    assert_eq!(decoded(&exported["result"]["mnemonic_b64"]), ABANDON);
    assert_eq!(decoded(&exported["result"]["passphrase_b64"]), PASSPHRASE);

    let change = json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") });
    assert_eq!(
        core.call(5, "vault.change_password", change)["result"],
        json!({})
    );
    core.call(6, "vault.lock", json!({}));
    let old = core.call(7, "vault.unlock", password);
    assert_eq!(old["error"]["code"], "incorrect_password");
    let password = json!({ "password_b64": b64("testpass2") });
    let unlocked = core.call(8, "vault.unlock", password.clone());
    assert_eq!(unlocked["result"]["addresses"], addresses);
    let exported = core.call(9, "vault.export_mnemonic", password.clone());
    assert_eq!(decoded(&exported["result"]["passphrase_b64"]), PASSPHRASE);
    assert_eq!(core.call(10, "vault.delete", password)["result"], json!({}));
    assert!(!vault.exists());
}

/// Without one, nothing changes: the version 1 every build reads, and an
/// export that says there's none.
#[test]
fn no_passphrase_is_the_vault_it_always_was() {
    for passphrase in [None, Some(json!("")), Some(Value::Null)] {
        let (_root, data, locks) = dirs();
        let mut core = spawn("serve", &data, &locks, &[]);
        core.hello();
        let mut params = import_with("");
        params.as_object_mut().unwrap().remove("passphrase_b64");
        if let Some(passphrase) = passphrase {
            params["passphrase_b64"] = passphrase;
        }
        let imported = core.call(2, "vault.import", params);
        assert_eq!(
            imported["result"]["addresses"]["user_wallet"], PLAIN_WALLET,
            "{imported}"
        );
        let text = std::fs::read_to_string(data.join("identity-vault.json")).unwrap();
        assert!(text.starts_with("{\n  \"version\": 1,\n"), "{text}");
        let exported = core.call(
            3,
            "vault.export_mnemonic",
            json!({ "password_b64": b64("testpass1") }),
        );
        assert_eq!(decoded(&exported["result"]["mnemonic_b64"]), ABANDON);
        assert_eq!(exported["result"]["passphrase_b64"], "");
    }
}

#[test]
fn a_passphrase_that_cannot_be_used_is_refused_before_anything_is_written() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let with = |passphrase: &[u8]| json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON), "passphrase_b64": STANDARD.encode(passphrase) });
    let refuse = |core: &mut Core, id, passphrase: &[u8], message| {
        let refused = core.call(id, "vault.import", with(passphrase));
        assert_eq!(refused["error"]["code"], "invalid_argument", "{refused}");
        assert_eq!(refused["error"]["message"], message);
    };
    // What isn't text, refused in the JS's words: its lone surrogates,
    // encoded as if UTF-8 could.
    let file = wallet_seed();
    let mut id = 100;
    for case in file["refused"].as_array().unwrap() {
        let bytes: Vec<u8> = case["utf16"]
            .as_str()
            .unwrap()
            .as_bytes()
            .chunks(4)
            .flat_map(|unit| {
                let unit = u16::from_str_radix(std::str::from_utf8(unit).unwrap(), 16).unwrap();
                match u8::try_from(unit) {
                    Ok(ascii) => vec![ascii],
                    Err(_) => vec![
                        0xe0 | (unit >> 12) as u8,
                        0x80 | (unit >> 6 & 0x3f) as u8,
                        0x80 | (unit & 0x3f) as u8,
                    ],
                }
            })
            .collect();
        id += 1;
        refuse(&mut core, id, &bytes, case["error"].as_str().unwrap());
    }
    assert_eq!(id, 103);
    refuse(
        &mut core,
        104,
        &[b'x'; (64 << 10) + 1],
        "Passphrase is too long",
    );
    // The words are checked first, as in JS.
    let mut both = with(b"\xff");
    both["mnemonic_b64"] = json!(b64("not a phrase"));
    let refused = core.call(105, "vault.import", both);
    assert_eq!(refused["error"]["code"], "invalid_mnemonic", "{refused}");
    assert_eq!(
        core.call(106, "vault.status", json!({}))["result"]["exists"],
        false
    );
    // The longest, of what JSON escapes longest: the vault still opens.
    let longest = core.call(107, "vault.import", with(&[1; 64 << 10]));
    assert!(longest["result"].is_object(), "{longest}");
    core.call(108, "vault.lock", json!({}));
    let unlocked = core.call(
        109,
        "vault.unlock",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(unlocked["result"], longest["result"], "{unlocked}");
}

#[test]
fn opens_a_passphrase_vault_written_by_the_js() {
    let (_root, data, locks) = dirs();
    std::fs::create_dir_all(&data).unwrap();
    let vault = data.join("identity-vault.json");
    let file = wallet_seed();
    let contents = file["vaults"][1]["fileContents"].as_str().unwrap();
    std::fs::write(&vault, contents).unwrap();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let password = json!({ "password_b64": b64("testpass1") });
    assert_eq!(
        core.call(2, "vault.verify_password", password.clone())["result"],
        json!({})
    );
    let unlocked = core.call(3, "vault.unlock", password.clone());
    assert_eq!(
        unlocked["result"]["addresses"]["user_wallet"],
        PASSPHRASE_WALLET
    );
    let exported = core.call(4, "vault.export_mnemonic", password);
    assert_eq!(decoded(&exported["result"]["mnemonic_b64"]), ABANDON);
    assert_eq!(decoded(&exported["result"]["passphrase_b64"]), PASSPHRASE);
    assert_eq!(std::fs::read_to_string(&vault).unwrap(), contents);
}

/// A vault whose version disagrees with what's inside is refused rather
/// than opened as another wallet, and left as it is.
#[test]
fn a_vault_whose_version_does_not_match_is_refused() {
    let (_root, data, locks) = dirs();
    let vault = data.join("identity-vault.json");
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let mut id = 2;
    for (version, edited, passphrase) in [(2, 1, PASSPHRASE), (1, 2, "")] {
        let mut params = import_with(passphrase);
        params["overwrite"] = json!(true);
        assert!(core.call(id, "vault.import", params)["result"].is_object());
        let text = std::fs::read_to_string(&vault).unwrap().replacen(
            &format!("\"version\": {version}"),
            &format!("\"version\": {edited}"),
            1,
        );
        std::fs::write(&vault, &text).unwrap();
        for method in [
            "vault.unlock",
            "vault.verify_password",
            "vault.change_password",
            "vault.export_mnemonic",
            "vault.delete",
        ] {
            id += 1;
            let refused = core.call(
                id,
                method,
                json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") }),
            );
            assert_eq!(refused["error"]["code"], "corrupt_vault", "{refused}");
            assert_eq!(
                refused["error"]["message"],
                format!("Vault version {edited} does not match its contents")
            );
        }
        assert_eq!(std::fs::read_to_string(&vault).unwrap(), text);
        id += 1;
    }
}

/// Every vault job stalls this long before doing anything (pre-commit).
const SLOW_JOBS: (&str, &str) = ("FREEDOM_CORED_TEST_JOB_DELAY_MS", "800");

/// A core with `env` hooks and the abandon...about wallet imported under
/// "testpass1" (unlocked). The next free request ID is 3.
fn imported(env: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf, Core) {
    let (root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], env);
    core.hello();
    let imported = core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    assert_eq!(core.event()["event"], "vault.unlocked");
    (root, data, core)
}

fn cancel(id: u64) -> Vec<u8> {
    frame(&json!({ "type": "cancel", "id": id }))
}

#[test]
fn cancel_stops_mutations_before_their_commit() {
    let mutations = [
        ("vault.delete", json!({ "password_b64": b64("testpass1") })),
        (
            "vault.change_password",
            json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") }),
        ),
        (
            "vault.import",
            json!({ "password_b64": b64("testpass9"), "mnemonic_b64": b64(ABANDON), "overwrite": true }),
        ),
    ];
    for (method, params) in mutations {
        let (_root, data, mut core) = imported(&[SLOW_JOBS]);
        let before = std::fs::read(data.join(VAULT)).unwrap();
        core.send_raw(&[frame(&request(3, method, params)), cancel(3)].concat());
        let reply = core.response(3);
        assert_eq!(reply["error"]["code"], "cancelled", "{method}: {reply}");
        // Queued behind the abandoned job: proves it finished without writing.
        let verify = core.call(
            4,
            "vault.verify_password",
            json!({ "password_b64": b64("testpass1") }),
        );
        assert_eq!(verify["result"], json!({}), "{method}: {verify}");
        assert_eq!(std::fs::read(data.join(VAULT)).unwrap(), before, "{method}");
    }

    // A cancelled create writes no vault.
    let (_root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], &[SLOW_JOBS]);
    core.hello();
    let create = request(
        2,
        "vault.create",
        json!({ "password_b64": b64("testpass1"), "words": 12 }),
    );
    core.send_raw(&[frame(&create), cancel(2)].concat());
    assert_eq!(core.response(2)["error"]["code"], "cancelled");
    let verify = core.call(
        3,
        "vault.verify_password",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(verify["error"]["code"], "no_vault", "{verify}");
    assert!(!data.join(VAULT).exists());
}

#[test]
fn a_lock_revokes_all_pre_commit_work() {
    let (_root, data, mut core) = imported(&[SLOW_JOBS]);
    core.call(3, "vault.lock", json!({}));
    assert_eq!(core.event()["data"]["reason"], "manual");
    let before = std::fs::read(data.join(VAULT)).unwrap();
    // A slow verify runs; an unlock and an overwriting import wait behind it.
    let burst = [
        frame(&request(4, "vault.verify_password", json!({ "password_b64": b64("testpass1") }))),
        frame(&request(5, "vault.unlock", json!({ "password_b64": b64("testpass1") }))),
        frame(&request(
            6,
            "vault.import",
            json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON), "overwrite": true }),
        )),
        frame(&request(7, "vault.lock", json!({}))),
    ]
    .concat();
    core.send_raw(&burst);
    // Everything admitted before the lock is revoked, in admission order.
    for id in 4..7 {
        assert_eq!(core.response(id)["error"]["code"], "vault_locked", "{id}");
    }
    assert_eq!(core.response(7)["result"], json!({}));
    let status = core.call(8, "vault.status", json!({}));
    assert_eq!(status["result"]["unlocked"], false, "{status}");
    assert_eq!(std::fs::read(data.join(VAULT)).unwrap(), before);
}

#[test]
fn deadlines_answer_stalled_work_once_and_stop_its_commit() {
    let env = [
        ("FREEDOM_CORED_TEST_JOB_DELAY_MS", "1500"),
        ("FREEDOM_CORED_TEST_KDF_DEADLINE_MS", "400"),
    ];
    let (_root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], &env);
    core.hello();
    let started = Instant::now();
    let burst = [
        frame(&request(
            2,
            "vault.create",
            json!({ "password_b64": b64("testpass1"), "words": 12 }),
        )),
        frame(&request(
            3,
            "vault.verify_password",
            json!({ "password_b64": b64("testpass1") }),
        )),
    ]
    .concat();
    core.send_raw(&burst);
    // Running and queued work both time out on the loop's own wakeup, long
    // before the stalled worker returns.
    assert_eq!(core.response(2)["error"]["code"], "deadline");
    assert_eq!(core.response(3)["error"]["code"], "deadline");
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "{:?}",
        started.elapsed()
    );
    // The loop stays live, and the stalled create never commits.
    assert_eq!(
        core.call(4, "vault.status", json!({}))["result"]["exists"],
        false
    );
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!data.join(VAULT).exists());
    // No second reply for 2 or 3: the next response is this one.
    assert_eq!(
        core.call(5, "vault.status", json!({}))["result"]["exists"],
        false
    );
}

#[test]
fn auto_lock_is_not_postponed_by_a_busy_queue() {
    // 1,500 requests deriving 64 addresses each take far longer than the
    // 150 ms auto-lock, so the lock must land while the queue is busy, and
    // the signature queued at the end must find the vault locked.
    let (_root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], &[]);
    core.hello_with(150);
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    let accounts: Vec<u32> = (0..64).collect();
    let mut burst = Vec::new();
    for id in 3..1503 {
        burst.extend(frame(&request(
            id,
            "keys.addresses",
            json!({ "accounts": accounts }),
        )));
    }
    burst.extend(frame(&shell_request(
        1503,
        "sign.message",
        json!({ "key": { "kind": "account", "index": 0 }, "message": "0x01" }),
    )));
    core.send_raw(&burst);
    let signed = core.until_response(1503);
    assert_eq!(signed["error"]["code"], "vault_locked", "{signed}");
    let events = core.events();
    assert!(
        events.iter().any(|e| e["data"]["reason"] == "auto"),
        "{events:?}"
    );
}

#[test]
fn a_burst_survives_main_pausing_its_reads() {
    // The flake behind `auto_lock_is_not_postponed_by_a_busy_queue`: main
    // stopped reading during a burst (a GC pause, a busy main thread), the
    // replies filled the loop's allowance, and the core exited. Now the loop
    // stops taking requests, the reader stops reading, and everything is
    // answered, in order, once main reads again.
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    #[cfg(target_os = "linux")]
    let (resident, _) = core.memory_kib();
    // 64 KiB of padding the method ignores, in each of 1,500 requests: a
    // 96 MiB burst, far past the 16 MiB of frames the core may hold.
    let pad = "x".repeat(64 * 1024);
    let burst: Vec<u8> = (2..1502u64)
        .flat_map(|id| frame(&request(id, "vault.status", json!({ "pad": pad }))))
        .collect();
    core.pause_reading();
    let paused = Instant::now();
    let resume = core.resume_reading_after(Duration::from_secs(2));
    core.send_raw(&burst);
    // The core took the burst in only as main read its replies.
    assert!(
        paused.elapsed() >= Duration::from_millis(1900),
        "the core kept reading: {:?}",
        paused.elapsed()
    );
    for id in 2..1502u64 {
        let reply = core.recv();
        assert_eq!(reply["id"], id, "{reply}");
        assert_eq!(reply["result"]["exists"], false, "{reply}");
    }
    resume.join().unwrap();
    // What the core held at its peak is its bounds' (the frames read and the
    // replies queued), not the burst's.
    #[cfg(target_os = "linux")]
    {
        let (_, peak) = core.memory_kib();
        assert!(
            peak < resident + 40 * 1024,
            "peak {peak} KiB, from {resident} KiB"
        );
    }
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// `ids` requests deriving 8 addresses each. Their replies, about 900
/// bytes, fill any OS's stdout pipe and the loop's 256-frame allowance
/// within a few hundred, so 450 of them leave what follows within the
/// reader's 256 credits. Each is padded to 64 KiB, which the method
/// ignores, so the core reads them only as it handles them
/// (`Feed::wait_stalled`).
fn filling(ids: std::ops::Range<u64>) -> Vec<Vec<u8>> {
    let accounts: Vec<u32> = (0..8).collect();
    let pad = "x".repeat(64 * 1024);
    ids.map(|id| {
        frame(&request(
            id,
            "keys.addresses",
            json!({ "accounts": accounts, "pad": pad }),
        ))
    })
    .collect()
}

#[test]
fn auto_lock_fires_while_main_is_not_reading() {
    // An export starts, then replies fill the loop's allowance while main
    // reads nothing. The auto-lock lands on time all the same: it revokes
    // the export, whose job only finishes later, still before main reads
    // again. Had the lock waited for room, the export would have returned
    // the phrase.
    let (_root, data, locks) = dirs();
    let mut core = spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[("FREEDOM_CORED_TEST_JOB_DELAY_MS", "4000")],
    );
    core.hello_with(2_000);
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert_eq!(core.event()["event"], "vault.unlocked");
    core.pause_reading();
    let resume = core.resume_reading_after(Duration::from_secs(6));
    let mut burst = frame(&request(
        3,
        "vault.export_mnemonic",
        json!({ "password_b64": b64("testpass1") }),
    ));
    // Small, quick replies: they fill the pipe and the allowance within
    // milliseconds, long before the lock is due.
    for id in 4..1504u64 {
        burst.extend(frame(&request(id, "vault.status", json!({}))));
    }
    core.send_raw(&burst);
    let mut seen = Vec::new();
    while seen.last().is_none_or(|m: &Value| m["id"] != 1503) {
        seen.push(core.recv());
    }
    resume.join().unwrap();
    let export = seen.iter().find(|m| m["id"] == 3).unwrap();
    assert_eq!(export["error"]["code"], "vault_locked", "{export}");
    let events: Vec<&Value> = seen.iter().filter(|m| m["type"] == "event").collect();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["event"], "vault.locked");
    assert_eq!(events[0]["data"]["reason"], "auto");
    // The lock landed while requests waited: those answered before it saw
    // the vault unlocked, and those that waited, locked.
    let unlocked = |m: &Value| m["result"]["unlocked"].as_bool();
    let lock = seen.iter().position(|m| m["type"] == "event").unwrap();
    let (before, after) = seen.split_at(lock);
    assert!(before.iter().filter_map(unlocked).all(|u| u));
    let waited: Vec<bool> = after.iter().filter_map(unlocked).collect();
    assert!(!waited.is_empty() && waited.iter().all(|u| !u));
}

#[test]
fn shutdown_is_honored_while_main_is_not_reading() {
    // The shutdown waits behind requests main hasn't read replies for; the
    // core still finds it, and exits 0 without main reading anything more.
    let (root, data, mut core) = imported(&[]);
    core.pause_reading();
    let mut burst = filling(3..453).concat();
    burst.extend(frame(&shell_request(453, "core.shutdown", json!({}))));
    // Stdin stays open: the exit is the shutdown's, not EOF's.
    let writer = core.send_in_background(burst);
    assert_eq!(core.exit_code(Duration::from_secs(10)), 0);
    drop(writer.join().unwrap());
    // The gate is free for the next core.
    let mut next = spawn("serve", &data, &root.path().join("locks"), &[]);
    assert_eq!(next.hello()["result"]["protocol"], 2);
}

#[test]
fn a_lock_is_honored_while_main_is_not_reading() {
    // A vault.lock behind requests that wait for main to read locks at once:
    // the requests sent before it find the vault locked when their turn
    // comes, and the lock is acknowledged in its own turn.
    let (_root, _data, mut core) = imported(&[]);
    core.pause_reading();
    let mut frames = filling(3..453);
    frames.push(frame(&request(453, "vault.lock", json!({}))));
    frames.extend(filling(454..464));
    // Past the reader's credits: feeding stalls once the core waits.
    frames.extend(padded(464..764));
    let feed = core.feed(frames);
    feed.wait_stalled(Duration::from_secs(1));
    core.resume_reading();
    core.fed(feed);
    let mut seen = Vec::new();
    while seen.last().is_none_or(|m: &Value| m["id"] != 763) {
        seen.push(core.recv());
    }
    let events: Vec<usize> = (0..seen.len())
        .filter(|&i| seen[i]["type"] == "event")
        .collect();
    assert_eq!(events.len(), 1);
    let event = events[0];
    assert_eq!(seen[event]["event"], "vault.locked");
    assert_eq!(seen[event]["data"]["reason"], "manual");
    let lock = seen.iter().position(|m| m["id"] == 453).unwrap();
    assert_eq!(seen[lock]["result"], json!({}));
    // Lookups sent before the lock were answered after it took effect.
    let first_locked = seen
        .iter()
        .position(|m| m["error"]["code"] == "vault_locked")
        .unwrap();
    assert!(seen[first_locked]["id"].as_u64().unwrap() < 453);
    assert!(event < first_locked && first_locked < lock);
    // Replies stay in request order, and none after the lock found keys.
    let ids: Vec<u64> = seen.iter().filter_map(|m| m["id"].as_u64()).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    for reply in &seen[first_locked..] {
        if reply["id"] == 453 || reply["type"] == "event" {
            continue;
        }
        let locked =
            reply["error"]["code"] == "vault_locked" || reply["result"]["unlocked"] == false;
        assert!(locked, "{}", reply["id"]);
    }
}

#[test]
fn a_cancel_reaches_queued_work_while_main_is_not_reading() {
    // A verify runs and a second one is queued behind it. Replies then fill
    // the loop's allowance, and a cancel for the queued verify comes behind
    // requests that wait for main to read. It still reaches the verify at
    // once, which would otherwise run to its end while main reads nothing.
    let (_root, _data, mut core) = imported(&[("FREEDOM_CORED_TEST_JOB_DELAY_MS", "2000")]);
    core.pause_reading();
    let paused = Instant::now();
    let verify = |id| {
        frame(&request(
            id,
            "vault.verify_password",
            json!({ "password_b64": b64("testpass1") }),
        ))
    };
    let mut frames = vec![verify(3), verify(4)];
    frames.extend(filling(5..455));
    frames.push(cancel(4));
    frames.extend(padded(455..755));
    let feed = core.feed(frames);
    feed.wait_stalled(Duration::from_secs(1));
    // Long enough for both verifies to have run (2 s of delay each).
    std::thread::sleep(Duration::from_secs(7).saturating_sub(paused.elapsed()));
    core.resume_reading();
    core.fed(feed);
    let mut seen = Vec::new();
    while seen.len() < 752 {
        let message = core.recv();
        if message["type"] == "response" {
            seen.push(message);
        }
    }
    let reply = |id: u64| seen.iter().find(|m| m["id"] == id).unwrap();
    assert_eq!(reply(3)["result"], json!({}), "{}", reply(3));
    assert_eq!(reply(4)["error"]["code"], "cancelled", "{}", reply(4));
}

/// `keys.addresses` for accounts and publishers `0..n`, padded like
/// `filling`. With `n = 4` it is light: a few milliseconds, and a reply of
/// about 1 KB. With `n = 64`, the most, it is heavy: tens of milliseconds,
/// and about 10 KB.
fn addresses(id: u64, n: u32) -> Vec<u8> {
    let indices: Vec<u32> = (0..n).collect();
    frame(&request(
        id,
        "keys.addresses",
        json!({ "accounts": indices, "publishers": indices, "pad": "x".repeat(64 * 1024) }),
    ))
}

/// A backlog that drains slowly once main reads again, from ID `first`:
/// 330 light lookups, then 170 heavy ones. The light replies fill any OS's
/// stdout pipe and the loop's allowance within the first 321 frames, so
/// all the heavy lookups wait, and the frames right after them still fall
/// within the reader's credits. Every 10th of the first 250 frames is a
/// `vault.touch` instead, so the auto-lock counts from just before the
/// wait. Returns the frames and the heavy lookups' IDs.
fn slow_backlog(first: u64) -> (Vec<Vec<u8>>, std::ops::Range<u64>) {
    let pad = "x".repeat(64 * 1024);
    let mut frames = Vec::new();
    for id in first..first + 330 {
        frames.push(if (id - first).is_multiple_of(10) && id - first <= 250 {
            frame(&request(id, "vault.touch", json!({ "pad": pad })))
        } else {
            addresses(id, 4)
        });
    }
    let heavy = first + 330..first + 500;
    frames.extend(heavy.clone().map(|id| addresses(id, 64)));
    (frames, heavy)
}

/// Main stops reading while a slow backlog waits, then reads again before
/// the auto-lock is due, and the lock comes due while the backlog drains.
/// A key request at its end, after a `vault.touch` if `late_touch`, must
/// find the vault locked.
fn auto_lock_due_while_draining(late_touch: bool) {
    // The frames are made before the unlock: on a loaded machine, making
    // them could take as long as the auto-lock.
    let (mut frames, heavy) = slow_backlog(3);
    let pad = "x".repeat(64 * 1024);
    let touch = heavy.end;
    if late_touch {
        frames.push(frame(&request(touch, "vault.touch", json!({ "pad": pad }))));
    }
    let key = if late_touch { touch + 1 } else { touch };
    // As large as the others: the message is the padding.
    let message = format!("0x{}", "00".repeat(32 * 1024));
    frames.push(frame(&shell_request(
        key,
        "sign.message",
        json!({ "key": { "kind": "account", "index": 0 }, "message": message }),
    )));
    // Past the reader's credits: feeding stalls once the core waits.
    frames.extend(padded(key + 1..key + 101));
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello_with(4_000);
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert_eq!(core.event()["event"], "vault.unlocked");
    core.pause_reading();
    let feed = core.feed(frames);
    feed.wait_stalled(Duration::from_secs(1));
    core.resume_reading();
    core.fed(feed);
    let mut seen = Vec::new();
    while seen.last().is_none_or(|m: &Value| m["id"] != key + 100) {
        seen.push(core.recv());
    }
    let at = |id: u64| seen.iter().position(|m| m["id"] == id).unwrap();
    // Main read again before the lock was due: heavy lookups that waited
    // still found keys.
    assert!(
        seen.iter()
            .any(|m| heavy.contains(&m["id"].as_u64().unwrap_or(0)) && m["result"].is_object()),
        "main read again only after the lock was due"
    );
    let events: Vec<usize> = (0..seen.len())
        .filter(|&i| seen[i]["type"] == "event")
        .collect();
    assert_eq!(
        events.len(),
        1,
        "{:?}",
        events.iter().map(|&i| &seen[i]).collect::<Vec<_>>()
    );
    let lock = events[0];
    assert_eq!(seen[lock]["event"], "vault.locked");
    assert_eq!(seen[lock]["data"]["reason"], "auto");
    // The lock landed before the requests that came after its deadline: the
    // touch didn't postpone it, and the key request found the vault locked.
    if late_touch {
        assert!(lock < at(touch));
    }
    assert!(lock < at(key));
    assert_eq!(
        seen[at(key)]["error"]["code"],
        "vault_locked",
        "{}",
        seen[at(key)]
    );
    assert!(seen.iter().all(|m| m["result"]["signature"].is_null()));
    // Nothing after the lock found keys.
    for reply in &seen[lock + 1..] {
        if reply["id"] == touch && late_touch {
            continue;
        }
        let locked =
            reply["error"]["code"] == "vault_locked" || reply["result"]["unlocked"] == false;
        assert!(locked, "{}", reply["id"]);
    }
    let status = core.call(key + 101, "vault.status", json!({}));
    assert_eq!(status["result"]["unlocked"], false, "{status}");
}

#[test]
fn auto_lock_due_while_waiting_requests_drain_locks_before_the_next() {
    auto_lock_due_while_draining(false);
}

#[test]
fn a_late_touch_cannot_postpone_a_lock_due_while_requests_drain() {
    auto_lock_due_while_draining(true);
}

#[test]
fn a_draining_backlog_does_not_starve_a_shutdown() {
    // A shutdown that arrives while a slow backlog drains is handled within
    // a request or so: the core exits with much of the backlog unanswered,
    // rather than answering all of it first.
    let (_root, _data, mut core) = imported(&[]);
    core.pause_reading();
    let (mut frames, heavy) = slow_backlog(3);
    // Past the reader's credits: it reads the shutdown only as the backlog
    // drains.
    frames.extend(padded(heavy.end..heavy.end + 100));
    frames.push(frame(&shell_request(
        heavy.end + 100,
        "core.shutdown",
        json!({}),
    )));
    let feed = core.feed(frames);
    feed.wait_stalled(Duration::from_secs(1));
    core.resume_reading();
    core.fed(feed);
    let replies = core.rest();
    assert_eq!(core.exit_code(Duration::from_secs(10)), 0);
    let answered = replies
        .iter()
        .filter(|m| heavy.contains(&m["id"].as_u64().unwrap_or(0)))
        .count();
    // 170 heavy lookups; the shutdown came after the first 100 or so frames.
    assert!(answered <= 120, "{answered} of 170 heavy lookups answered");
}

#[test]
fn a_draining_backlog_does_not_starve_a_cancel() {
    // 32 verifies, half a second each: the last is still queued long after
    // the rest of this test. A cancel for it arrives while a slow backlog
    // drains, and is handled within a request or so: its reply comes before
    // most of the backlog's, not after all of it.
    let (_root, _data, mut core) = imported(&[("FREEDOM_CORED_TEST_JOB_DELAY_MS", "500")]);
    core.pause_reading();
    let mut frames: Vec<Vec<u8>> = (3..35)
        .map(|id| {
            frame(&request(
                id,
                "vault.verify_password",
                json!({ "password_b64": b64("testpass1") }),
            ))
        })
        .collect();
    let (backlog, heavy) = slow_backlog(35);
    frames.extend(backlog);
    frames.extend(padded(heavy.end..heavy.end + 100));
    frames.push(cancel(34));
    let feed = core.feed(frames);
    feed.wait_stalled(Duration::from_secs(1));
    core.resume_reading();
    core.fed(feed);
    let mut seen = Vec::new();
    while seen
        .last()
        .is_none_or(|m: &Value| m["id"] != heavy.end + 99)
    {
        let message = core.recv();
        if message["type"] == "response" {
            seen.push(message);
        }
    }
    let cancelled = seen
        .iter()
        .position(|m| m["id"] == 34)
        .expect("no reply to the cancelled verify before the backlog's end");
    assert_eq!(
        seen[cancelled]["error"]["code"], "cancelled",
        "{}",
        seen[cancelled]
    );
    let heavy_after = seen[cancelled..]
        .iter()
        .filter(|m| heavy.contains(&m["id"].as_u64().unwrap_or(0)))
        .count();
    assert!(
        heavy_after >= 50,
        "only {heavy_after} heavy replies after the cancel's"
    );
}

#[test]
fn malformed_public_keys_never_crash_the_core() {
    let (_root, _data, mut core) = imported(&[]);
    for id in 3..6 {
        let wrong = core.call(
            id,
            "vault.verify_password",
            json!({ "password_b64": b64("wrong-password") }),
        );
        assert_eq!(wrong["error"]["code"], "incorrect_password");
    }
    // A 64-byte string with a multi-byte character at every position.
    let mut id = 6;
    for k in 0..=61 {
        let key = format!("{}€{}", "0".repeat(k), "0".repeat(61 - k));
        assert_eq!(key.len(), 64);
        let reply = core.call(id, "keys.radicle_did", json!({ "public_key": key }));
        assert_eq!(reply["error"]["code"], "invalid_argument", "{k}: {reply}");
        id += 1;
    }
    let did = core.call(
        id,
        "keys.radicle_did",
        json!({ "public_key": "0x".to_owned() + &"ab".repeat(32) }),
    );
    assert!(
        did["result"]["did"]
            .as_str()
            .unwrap()
            .starts_with("did:key:z6Mk")
    );
    // The process and its throttle counter survived: 3 + 2 failures, then
    // the next attempt is throttled.
    for next in [id + 1, id + 2] {
        let wrong = core.call(
            next,
            "vault.verify_password",
            json!({ "password_b64": b64("wrong-password") }),
        );
        assert_eq!(wrong["error"]["code"], "incorrect_password");
    }
    let throttled = core.call(
        id + 3,
        "vault.verify_password",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(throttled["error"]["code"], "throttled", "{throttled}");
}

#[test]
fn verify_and_exports_check_passwords_like_js() {
    // JS verifyPassword only decrypts: a version-2 envelope still verifies,
    // while unlock refuses it.
    let fixtures: Value = serde_json::from_str(
        &std::fs::read_to_string(vectors().join("fixtures/vaults.json")).unwrap(),
    )
    .unwrap();
    let fixture = &fixtures["fixtures"][0];
    let original = fixture["fileContents"].as_str().unwrap();
    let contents = original.replacen("\"version\": 1", "\"version\": 3", 1);
    let (_root, data, locks) = dirs();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join(VAULT), contents).unwrap();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let password = b64(fixture["password"].as_str().unwrap());
    // The version is checked by unlock and verify alike.
    for (id, method) in [(2, "vault.verify_password"), (3, "vault.unlock")] {
        let refused = core.call(id, method, json!({ "password_b64": password }));
        assert_eq!(refused["error"]["code"], "unsupported_vault_version");
        assert_eq!(refused["error"]["message"], "Unsupported vault version: 3");
    }
    // Exports: password first, then the lock state.
    std::fs::write(data.join(VAULT), original).unwrap();
    let wrong = core.call(
        4,
        "vault.export_mnemonic",
        json!({ "password_b64": b64("nope-nope") }),
    );
    assert_eq!(wrong["error"]["code"], "incorrect_password", "{wrong}");
    let export = core.call(
        5,
        "vault.export_mnemonic",
        json!({ "password_b64": password }),
    );
    assert_eq!(export["error"]["code"], "vault_locked", "{export}");
}

#[test]
fn wire_fields_follow_design_0001() {
    let (_root, _data, mut core) = imported(&[]);
    let addresses = core.call(
        3,
        "keys.addresses",
        json!({ "accounts": [0], "publishers": [0] }),
    );
    let result = &addresses["result"];
    let mut keys: Vec<&str> = result
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["bee_wallet", "publishers", "radicle", "user_wallets"]
    );
    let mut radicle: Vec<&str> = result["radicle"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    radicle.sort_unstable();
    assert_eq!(radicle, ["did", "node_id", "public_key"]);
    let public_key = result["radicle"]["public_key"].as_str().unwrap();
    let did = core.call(4, "keys.radicle_did", json!({ "public_key": public_key }));
    assert_eq!(did["result"]["did"], result["radicle"]["did"]);
    let status = core.call(5, "vault.status", json!({}));
    let mut fields: Vec<&str> = status["result"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["epoch", "exists", "fingerprint", "unlocked"]);
    let changed = core.call(
        6,
        "vault.change_password",
        json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") }),
    );
    assert_eq!(changed["result"], json!({}));
    let key = core.call(
        7,
        "vault.export_private_key",
        json!({ "password_b64": b64("testpass2"), "account": 0 }),
    );
    let mut fields: Vec<&str> = key["result"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["private_key_hex"]);
}

// ---- The commit point (PR #9 confirmation pass) ----

/// Each job stalls this long right after claiming its commit point, before
/// the rename or unlink.
const COMMIT_STALL: &str = "3000";

/// Hooks that stall the commit and mark the moment it's claimed.
fn commit_hooks(marker: &std::path::Path) -> Vec<(&'static str, String)> {
    vec![
        (
            "FREEDOM_CORED_TEST_COMMIT_DELAY_MS",
            COMMIT_STALL.to_owned(),
        ),
        (
            "FREEDOM_CORED_TEST_COMMIT_MARKER",
            marker.display().to_string(),
        ),
    ]
}

fn env_refs<'a>(env: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
    env.iter().map(|(k, v)| (*k, v.as_str())).collect()
}

/// Waits until the core has claimed a commit point (the marker exists).
fn wait_for_claim(marker: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !marker.exists() {
        assert!(
            Instant::now() < deadline,
            "the job never claimed its commit point"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn past_the_commit_point_the_reply_is_the_real_outcome() {
    // A cancel arriving after the claim doesn't apply: the delete happens
    // and replies success, exactly once.
    let marker_dir = tempfile::tempdir().unwrap();
    let marker = marker_dir.path().join("claimed");
    let env = commit_hooks(&marker);
    let (_root, data, mut core) = imported(&env_refs(&env));
    // The import above claimed a commit too; wait for the delete's own claim.
    std::fs::remove_file(&marker).unwrap();
    let delete = request(
        3,
        "vault.delete",
        json!({ "password_b64": b64("testpass1") }),
    );
    core.send_raw(&frame(&delete));
    wait_for_claim(&marker);
    core.send_raw(&cancel(3));
    let reply = core.response(3);
    assert_eq!(reply["result"], json!({}), "{reply}");
    assert!(!data.join(VAULT).exists());
    // The snapshot follows the commit, and nothing else replies to 3.
    assert_eq!(
        core.call(4, "vault.status", json!({}))["result"]["exists"],
        false
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_committed_job_past_its_deadline_does_not_spin_the_loop() {
    let marker_dir = tempfile::tempdir().unwrap();
    let marker = marker_dir.path().join("claimed");
    // The committed job holds until the test releases it, so the sample
    // below always falls between the deadline and its end. The marker
    // proves the claim came within the core's cutoff.
    let release = marker_dir.path().join("release");
    let mut env = commit_hooks(&marker);
    env[0].1 = "0".into();
    env.push((
        "FREEDOM_CORED_TEST_COMMIT_HOLD",
        release.display().to_string(),
    ));
    env.push(("FREEDOM_CORED_TEST_KDF_DEADLINE_MS", "6000".into()));
    let (_root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], &env_refs(&env));
    core.hello();
    let create = request(
        2,
        "vault.create",
        json!({ "password_b64": b64("testpass1"), "words": 12 }),
    );
    core.send_raw(&frame(&create));
    wait_for_claim(&marker);
    // The claim follows admission, so 6 s after seeing it the 6 s deadline
    // has passed, however late the test runs. The rename is still held:
    // measure CPU.
    std::thread::sleep(Duration::from_millis(6100));
    let before = core.cpu_ticks();
    std::thread::sleep(Duration::from_millis(500));
    let spent = core.cpu_ticks() - before;
    assert!(spent < 20, "the loop spun: {spent} ticks in 0.5 s");
    std::fs::write(&release, b"go").unwrap();
    let reply = core.response(2);
    assert!(reply["result"]["mnemonic_b64"].is_string(), "{reply}");
}

#[test]
fn a_claim_late_in_its_deadline_is_refused_and_nothing_is_written() {
    // With a 6 s deadline, claims end at 4 s. The job starts at 4.2 s, so
    // it reaches its commit point within the deadline but past its claim
    // time: it stops uncommitted, answered `deadline` (#127).
    let marker_dir = tempfile::tempdir().unwrap();
    let marker = marker_dir.path().join("claimed");
    let mut env = commit_hooks(&marker);
    env.push(("FREEDOM_CORED_TEST_KDF_DEADLINE_MS", "6000".into()));
    env.push(("FREEDOM_CORED_TEST_JOB_DELAY_MS", "4200".into()));
    let (_root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], &env_refs(&env));
    core.hello();
    let create = request(
        2,
        "vault.create",
        json!({ "password_b64": b64("testpass1"), "words": 12 }),
    );
    core.send_raw(&frame(&create));
    assert_eq!(core.response(2)["error"]["code"], "deadline");
    // A vault job queued behind it starts only once the worker is done, so
    // its reply means the refused job has cleaned up: nothing was claimed
    // or written, and no second reply to 2 came first.
    let verify = core.call(
        3,
        "vault.verify_password",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(verify["id"], 3);
    assert!(!marker.exists());
    assert!(!data.join(VAULT).exists());
    assert!(vault_temps(&data).is_empty());
}

#[test]
fn shutdown_waits_for_committed_work_and_sends_its_reply() {
    let marker_dir = tempfile::tempdir().unwrap();
    let marker = marker_dir.path().join("claimed");
    // The committed job holds until the core begins to exit (the release
    // file is never written), so the shutdown always finds it committed
    // and unfinished, and it finishes well within the 2 s drain.
    let release = marker_dir.path().join("never");
    let mut env = commit_hooks(&marker);
    env[0].1 = "0".into();
    env.push((
        "FREEDOM_CORED_TEST_COMMIT_HOLD",
        release.display().to_string(),
    ));
    let (_root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], &env_refs(&env));
    core.hello();
    let create = request(
        2,
        "vault.create",
        json!({ "password_b64": b64("testpass1"), "words": 12 }),
    );
    core.send_raw(&frame(&create));
    wait_for_claim(&marker);
    core.send_raw(&frame(&shell_request(3, "core.shutdown", json!({}))));
    // The shutdown is acknowledged, and the committed create still delivers
    // its phrase before the process exits.
    assert_eq!(core.response(3)["result"], json!({}));
    let reply = core.response(2);
    assert!(reply["result"]["mnemonic_b64"].is_string(), "{reply}");
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
    assert!(data.join(VAULT).exists());
}

#[test]
fn shutdown_stops_waiting_for_committed_work_after_two_seconds() {
    // A commit stalled far past any drain: the core gives up after its 2 s
    // and exits (#127). The core measures that wait itself and logs it, so
    // the test reads the core's own clock, never its own. The stalled
    // create never renames: the next start's recovery covers it, as it
    // would a kill.
    let marker_dir = tempfile::tempdir().unwrap();
    let marker = marker_dir.path().join("claimed");
    let mut env = commit_hooks(&marker);
    env[0].1 = "60000".into();
    let (_root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], &env_refs(&env));
    core.hello();
    let create = request(
        2,
        "vault.create",
        json!({ "password_b64": b64("testpass1"), "words": 12 }),
    );
    core.send_raw(&frame(&create));
    wait_for_claim(&marker);
    core.send_raw(&frame(&shell_request(3, "core.shutdown", json!({}))));
    assert_eq!(core.response(3)["result"], json!({}));
    assert_eq!(core.exit_code(Duration::from_secs(30)), 0);
    assert!(!data.join(VAULT).exists());
    let stderr = core.stderr();
    let gave_up: Value = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|line| line["msg"] == "a committed vault job did not finish before exit")
        .unwrap_or_else(|| panic!("{stderr}"));
    let waited = gave_up["waited_ms"].as_u64().unwrap();
    assert!((2000..5000).contains(&waited), "{gave_up}");
}

#[test]
fn a_refused_claim_is_answered_by_its_deadline_whatever_its_cleanup_takes() {
    // Claims end at 4 s of a 6 s deadline. The job reaches its commit point
    // at about 4.2 s and is refused, then holds before its cleanup until the
    // test releases it. The deadline's reply comes while it holds: the loop
    // answers by the deadline, not when the worker is done.
    let hold_dir = tempfile::tempdir().unwrap();
    let release = hold_dir.path().join("release");
    let release_env = release.display().to_string();
    let env = [
        ("FREEDOM_CORED_TEST_KDF_DEADLINE_MS", "6000"),
        ("FREEDOM_CORED_TEST_JOB_DELAY_MS", "4200"),
        (
            "FREEDOM_CORED_TEST_REFUSED_CLAIM_HOLD",
            release_env.as_str(),
        ),
    ];
    let (_root, data, locks) = dirs();
    let mut core = spawn_env("serve", &data, &locks, &[], &env);
    core.hello();
    let create = request(
        2,
        "vault.create",
        json!({ "password_b64": b64("testpass1"), "words": 12 }),
    );
    core.send_raw(&frame(&create));
    assert_eq!(core.response(2)["error"]["code"], "deadline");
    // Released, the worker cleans up and returns. A vault job queued
    // behind it starts only then, so its reply comes after any second
    // reply to 2 would have: the next response must be its own.
    std::fs::write(&release, b"go").unwrap();
    let verify = core.call(
        3,
        "vault.verify_password",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(verify["id"], 3);
    assert!(!data.join(VAULT).exists());
}

/// The vault's temp files in `data`: what a write killed before its rename
/// leaves (`.identity-vault.json.<pid>.<n>.tmp`).
fn vault_temps(data: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(data)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".identity-vault.json.") && n.ends_with(".tmp"))
        .collect()
}

/// #81: a password change killed between its staged write and the rename
/// (the user quits, or main's 3 s shutdown kill or hang watchdog fires)
/// leaves an encrypted copy of the mnemonic as a temp file. The next start
/// removes it, under the gate, before anything else runs; the vault itself
/// is unchanged.
#[test]
fn a_write_killed_before_its_rename_leaves_no_copy_behind() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    let before = core.call(3, "vault.status", json!({}))["result"]["fingerprint"].clone();
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);

    let marker_dir = tempfile::tempdir().unwrap();
    let marker = marker_dir.path().join("claimed");
    let mut env = commit_hooks(&marker);
    env[0].1 = "60000".into();
    let mut core = spawn_env("serve", &data, &locks, &[], &env_refs(&env));
    core.hello();
    core.send(&request(
        2,
        "vault.change_password",
        json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") }),
    ));
    wait_for_claim(&marker);
    core.child.kill().unwrap();
    core.child.wait().unwrap();
    assert_eq!(vault_temps(&data).len(), 1, "the staged copy is left");

    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    assert_eq!(vault_temps(&data), Vec::<String>::new());
    assert_eq!(
        core.call(2, "vault.status", json!({}))["result"]["fingerprint"],
        before
    );
    let unlocked = core.call(
        3,
        "vault.unlock",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert!(unlocked["result"].is_object(), "{unlocked}");
}

/// #81: `vault.delete` takes leftover copies of the vault with it.
#[test]
fn delete_removes_leftover_copies_of_the_vault() {
    let (_root, data, mut core) = imported(&[]);
    // As a write killed in an earlier run left it (startup removes those, so
    // this one appears after it).
    let left = data.join(".identity-vault.json.4242.0.tmp");
    std::fs::copy(data.join(VAULT), &left).unwrap();
    // And as the JS vault's write left it, in a build before the core.
    let js = data.join("identity-vault.json.4242.0a1b2c3d4e5f.tmp");
    std::fs::copy(data.join(VAULT), &js).unwrap();
    let unrelated = data.join("vault-meta.json");
    std::fs::write(&unrelated, b"{}").unwrap();
    let deleted = core.call(
        3,
        "vault.delete",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(deleted["result"], json!({}), "{deleted}");
    assert!(!data.join(VAULT).exists());
    assert!(!left.exists() && !js.exists());
    assert!(unrelated.exists());
}

/// #83: whatever replaces the vault after startup (a FIFO, a symlink) is
/// refused on the open handle, without blocking the worker: the next job
/// still runs.
#[cfg(unix)]
#[test]
fn a_vault_swapped_for_a_fifo_or_symlink_is_refused_without_blocking() {
    let (root, data, mut core) = imported(&[]);
    let real = root.path().join("real-vault.json");
    std::fs::rename(data.join(VAULT), &real).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(data.join(VAULT))
        .status()
        .unwrap();
    assert!(made.success());
    let unlock = json!({ "password_b64": b64("testpass1") });
    let refused = core.call(3, "vault.unlock", unlock.clone());
    assert_eq!(refused["error"]["data"]["kind"], "not_regular", "{refused}");
    std::fs::remove_file(data.join(VAULT)).unwrap();
    std::os::unix::fs::symlink(&real, data.join(VAULT)).unwrap();
    let refused = core.call(4, "vault.verify_password", unlock.clone());
    assert_eq!(refused["error"]["data"]["kind"], "not_regular", "{refused}");
    assert_eq!(
        refused["error"]["message"],
        "The vault file is not a regular file. Freedom only opens the vault as a regular file: \
         if it is a link, replace the link with the file it points to."
    );
    std::fs::remove_file(data.join(VAULT)).unwrap();
    std::fs::rename(&real, data.join(VAULT)).unwrap();
    let verified = core.call(5, "vault.verify_password", unlock);
    assert_eq!(verified["result"], json!({}), "{verified}");
}

/// Review of #114: the vault's temp file was checked (decrypted) by name,
/// then renamed by name, so a file swapped in between was committed. Now the
/// check reads it through the handle that wrote it, and the rename happens
/// only if the temp name still names that file: otherwise nothing changes,
/// and the write fails before its commit.
#[cfg(unix)]
#[test]
fn a_temp_vault_swapped_after_its_check_is_never_committed() {
    let (root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    let before = std::fs::read(data.join(VAULT)).unwrap();
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);

    let evil = root.path().join("evil");
    std::fs::write(&evil, "{}").unwrap();
    let swap = format!("checked={}", evil.display());
    let mut core = spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[("FREEDOM_CORED_TEST_SWAP", swap.as_str())],
    );
    core.hello();
    let changed = core.call(
        2,
        "vault.change_password",
        json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") }),
    );
    assert_eq!(changed["error"]["code"], "storage", "{changed}");
    assert_eq!(std::fs::read(data.join(VAULT)).unwrap(), before);
    let unlocked = core.call(
        3,
        "vault.unlock",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert!(unlocked["result"].is_object(), "{unlocked}");
}

/// #82: design 0001's parity table orders `no_vault`, then
/// `unsupported_vault_version`, before `throttled`. The attempt used to be reserved before
/// the file was read, so a throttled core said `throttled` for a vault that
/// was gone or unsupported.
#[test]
fn file_errors_come_before_throttled() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    // Seven failures (waiting out the delays after the fifth and sixth):
    // the next attempt then waits 4 s, ample for what follows.
    let mut id = 2;
    for _ in 0..7 {
        loop {
            id += 1;
            let wrong = core.call(
                id,
                "vault.unlock",
                json!({ "password_b64": b64("wrong-password") }),
            );
            match wrong["error"]["code"].as_str() {
                Some("incorrect_password") => break,
                Some("throttled") => std::thread::sleep(Duration::from_millis(
                    wrong["error"]["data"]["retry_after_ms"].as_u64().unwrap(),
                )),
                _ => panic!("{wrong}"),
            }
        }
    }
    let vault = data.join(VAULT);
    let good = std::fs::read_to_string(&vault).unwrap();
    let password = json!({ "password_b64": b64("testpass1") });
    let change = json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") });
    let export_key = json!({ "password_b64": b64("testpass1"), "account": 0 });
    let mut call = |core: &mut Core, method: &str, params: &Value| {
        id += 1;
        core.call(id, method, params.clone())["error"].clone()
    };

    // The file is fine: the attempt waits.
    for method in ["vault.unlock", "vault.verify_password"] {
        assert_eq!(call(&mut core, method, &password)["code"], "throttled");
    }

    // Gone (outside the core, as by hand).
    std::fs::remove_file(&vault).unwrap();
    for (method, params, message) in [
        (
            "vault.unlock",
            &password,
            "No vault found. Create one first.",
        ),
        (
            "vault.change_password",
            &change,
            "No vault found. Create one first.",
        ),
        (
            "vault.delete",
            &password,
            "No vault found. Create one first.",
        ),
        ("vault.verify_password", &password, "No vault found"),
        ("vault.export_mnemonic", &password, "No vault found"),
        ("vault.export_private_key", &export_key, "No vault found"),
    ] {
        let error = call(&mut core, method, params);
        assert_eq!(error["code"], "no_vault", "{method}: {error}");
        assert_eq!(error["message"], message, "{method}");
    }

    // An unsupported version. It comes first, whatever `encrypted` holds, as
    // in JS (a later format may change it).
    for unsupported in [
        good.replacen("\"version\": 1", "\"version\": 3", 1),
        r#"{"version":3,"encrypted":7}"#.to_owned(),
    ] {
        std::fs::write(&vault, unsupported).unwrap();
        for (method, params) in [
            ("vault.unlock", &password),
            ("vault.change_password", &change),
            ("vault.delete", &password),
            ("vault.verify_password", &password),
            ("vault.export_mnemonic", &password),
            ("vault.export_private_key", &export_key),
        ] {
            let error = call(&mut core, method, params);
            assert_eq!(
                error["code"], "unsupported_vault_version",
                "{method}: {error}"
            );
            assert_eq!(error["message"], "Unsupported vault version: 3");
        }
    }
    // A version that only the contents, and so the password, show to be
    // wrong: the attempt waits.
    std::fs::write(&vault, good.replacen("\"version\": 1", "\"version\": 2", 1)).unwrap();
    assert_eq!(
        call(&mut core, "vault.unlock", &password)["code"],
        "throttled"
    );

    // Not a vault at all: corrupt, whatever the password.
    std::fs::write(&vault, "not json").unwrap();
    for method in ["vault.unlock", "vault.verify_password"] {
        assert_eq!(
            call(&mut core, method, &password)["code"],
            "corrupt_vault",
            "{method}"
        );
    }

    // Back: the attempt waits again, and nothing above counted against it.
    std::fs::write(&vault, &good).unwrap();
    let throttled = call(&mut core, "vault.unlock", &password);
    assert_eq!(throttled["code"], "throttled", "{throttled}");
    assert!(throttled["data"]["retry_after_ms"].as_u64().unwrap() > 0);
}
