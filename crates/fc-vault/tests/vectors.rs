//! Checks fc-vault against the vault fixtures generated from freedom-browser's
//! JS (`vectors/fixtures/vaults.json`, and `vectors/wallet-seed.json` for
//! those with a BIP-39 passphrase).

// Test helpers outside #[test] functions; panicking on bad fixtures is intended.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use fc_keys::Mnemonic;
use fc_vault::Error;
use fc_vault::format::{self, SealParams};
use serde_json::Value;

fn load() -> Value {
    load_file("fixtures/vaults.json")
}

fn load_file(name: &str) -> Value {
    let dir = std::env::var_os("FC_VECTORS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors"));
    serde_json::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap()
}

fn s(value: &Value) -> &str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("not a string: {value}"))
}

fn b64<const N: usize>(value: &Value) -> [u8; N] {
    STANDARD.decode(s(value)).unwrap().try_into().unwrap()
}

#[test]
fn opens_every_fixture_and_rejects_every_negative_case() {
    let file = load();
    let fixtures = file["fixtures"].as_array().unwrap();
    assert_eq!(fixtures.len(), 5);
    for fixture in fixtures {
        let id = s(&fixture["id"]);
        let password = s(&fixture["password"]).as_bytes();
        let opened = format::open(s(&fixture["fileContents"]), password).unwrap();
        assert_eq!(opened.mnemonic.phrase(), s(&fixture["mnemonic"]), "{id}");
        assert_eq!(opened.iterations, 900_000, "{id}");

        let negatives = fixture["negativeCases"].as_array().unwrap();
        assert!(negatives.len() >= 6, "{id}");
        for negative in negatives {
            let case = s(&negative["id"]);
            // Every JS negative outcome is "Incorrect password".
            assert_eq!(
                s(&negative["outcome"]["message"]),
                "Incorrect password",
                "{id}/{case}"
            );
            assert_eq!(
                format::open(
                    s(&negative["fileContents"]),
                    s(&negative["password"]).as_bytes()
                )
                .unwrap_err(),
                Error::IncorrectPassword,
                "{id}/{case}"
            );
        }
    }
}

#[test]
fn reproduces_every_fixture_byte_for_byte() {
    let file = load();
    for fixture in file["fixtures"].as_array().unwrap() {
        let contents = s(&fixture["fileContents"]);
        let outer: Value = serde_json::from_str(contents).unwrap();
        let payload = &fixture["payload"];
        let params = SealParams {
            salt: b64(&payload["salt"]),
            iv: b64(&payload["iv"]),
            iterations: 900_000,
            created_at: s(&outer["createdAt"]).to_owned(),
        };
        let mnemonic = Mnemonic::parse(s(&fixture["mnemonic"])).unwrap();
        let sealed = format::seal(&mnemonic, s(&fixture["password"]).as_bytes(), &params).unwrap();
        assert_eq!(sealed, contents, "{}", s(&fixture["id"]));
    }
}

#[test]
fn opens_legacy_10k_vaults() {
    let file = load();
    let legacy = file["legacyFixtures"].as_array().unwrap();
    assert!(!legacy.is_empty());
    for fixture in legacy {
        let opened = format::open(
            s(&fixture["fileContents"]),
            s(&fixture["password"]).as_bytes(),
        )
        .unwrap();
        assert_eq!(opened.mnemonic.phrase(), s(&fixture["mnemonic"]));
        assert_eq!(opened.iterations, 10_000);
        assert_eq!(
            format::open(s(&fixture["fileContents"]), b"wrong password").unwrap_err(),
            Error::IncorrectPassword
        );
    }
}

#[test]
fn password_minimum_matches_js() {
    let file = load();
    for case in file["passwordValidation"].as_array().unwrap() {
        assert_eq!(
            s(&case["outcome"]["message"]),
            "Password must be at least 8 characters"
        );
        assert!(!format::is_strong_enough(s(&case["password"])));
    }
    for fixture in file["fixtures"].as_array().unwrap() {
        assert!(
            format::is_strong_enough(s(&fixture["password"])),
            "{}",
            s(&fixture["id"])
        );
    }
}

/// What `open` and `verify_password` answer, as the vectors write it.
fn outcomes(file: &str, password: &str) -> (Value, Value) {
    let error = |error: Error| serde_json::json!({ "error": error.to_string() });
    let unlock = match format::open(file, password.as_bytes()) {
        Ok(opened) => serde_json::json!({
            "mnemonic": opened.mnemonic.phrase(), "passphrase": opened.mnemonic.passphrase(),
        }),
        Err(e) => error(e),
    };
    let verify = match format::verify_password(file, password.as_bytes()) {
        Ok(()) => serde_json::json!({}),
        Err(e) => error(e),
    };
    (unlock, verify)
}

/// The vector's `unlock` without the wallet, which is fc-keys' to check.
fn expected_unlock(case: &Value) -> Value {
    let mut unlock = case["unlock"].clone();
    unlock.as_object_mut().unwrap().remove("wallet");
    unlock
}

#[test]
fn passphrase_vaults_open_as_in_the_js() {
    let file = load_file("wallet-seed.json");
    let vaults = file["vaults"].as_array().unwrap();
    assert_eq!(vaults.len(), 4);
    for vault in vaults {
        let cases = vault["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 6);
        for case in cases {
            let contents = case.get("fileContents").unwrap_or(&vault["fileContents"]);
            let (unlock, verify) = outcomes(s(contents), s(&case["password"]));
            let at = format!("{} {}", vault["id"], case["id"]);
            assert_eq!(unlock, expected_unlock(case), "{at}");
            assert_eq!(verify, case["verify"], "{at}");
        }
    }
    let mut deviations = 0;
    for case in file["contents"].as_array().unwrap() {
        let (unlock, verify) = outcomes(s(&case["fileContents"]), s(&case["password"]));
        if let Some(core) = case.get("core") {
            assert_eq!(case["deviation"], "passphrase-not-text");
            assert_eq!((&unlock, &verify), (core, core), "{}", case["id"]);
            deviations += 1;
        } else {
            assert_eq!(unlock, expected_unlock(case), "{}", case["id"]);
            assert_eq!(verify, case["verify"], "{}", case["id"]);
        }
    }
    assert_eq!(deviations, 2);
}

#[test]
fn passphrase_vaults_are_reproduced_byte_for_byte() {
    for vault in load_file("wallet-seed.json")["vaults"].as_array().unwrap() {
        let contents = s(&vault["fileContents"]);
        let outer: Value = serde_json::from_str(contents).unwrap();
        let params = SealParams {
            salt: b64(&vault["payload"]["salt"]),
            iv: b64(&vault["payload"]["iv"]),
            iterations: 900_000,
            created_at: s(&outer["createdAt"]).to_owned(),
        };
        let mnemonic = Mnemonic::parse(s(&vault["mnemonic"]))
            .unwrap()
            .with_passphrase(s(&vault["passphrase"]));
        let password = s(&vault["cases"][0]["password"]).as_bytes();
        let sealed = format::seal(&mnemonic, password, &params).unwrap();
        assert_eq!(sealed, contents, "{}", s(&vault["id"]));
    }
}
