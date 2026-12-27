//! Checks the text of a wallet's backup copy (`fc_vault::copy`) against
//! design 0019's cases (`vectors/wallet-copy.json`).

// Test helpers outside #[test] functions; panicking on bad fixtures is intended.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use fc_keys::Mnemonic;
use fc_vault::copy::{self, Unwritable};
use serde_json::{Value, json};

fn load() -> Value {
    let dir = std::env::var_os("FC_VECTORS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors"));
    let text = std::fs::read_to_string(dir.join("wallet-copy.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn s(value: &Value) -> &str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("not a string: {value}"))
}

#[test]
fn writes_every_copy_as_the_design_has_it() {
    let file = load();
    assert_eq!(file["max_bytes"], copy::MAX_BYTES);
    let rows = file["written"].as_array().unwrap();
    assert_eq!(rows.len(), 12);
    for row in rows {
        let case = s(&row["id"]);
        let made = &row["copy"];
        let mnemonic = Mnemonic::parse(s(&made["mnemonic"]))
            .unwrap()
            .with_passphrase(s(&made["passphrase"]));
        let written = copy::write(
            s(&made["id"]),
            s(&made["address"]),
            made["made_at_ms"].as_u64().unwrap(),
            &mnemonic,
        );
        let outcome = match &written {
            Ok(text) => json!({ "text": std::str::from_utf8(text).unwrap() }),
            Err(Unwritable::TooLarge) => json!({ "refused": "too_large" }),
            Err(other) => panic!("{case}: {other:?}"),
        };
        assert_eq!(outcome, row["outcome"], "{case}");
    }
}

#[test]
fn reads_every_text_as_the_design_has_it() {
    let file = load();
    let rows = file["read"].as_array().unwrap();
    assert_eq!(rows.len(), 42);
    for row in rows {
        let case = s(&row["id"]);
        let text = match row.get("text") {
            Some(text) => s(text).as_bytes().to_vec(),
            None => hex(s(&row["hex"])),
        };
        let outcome = match copy::read(s(&row["kept_under"]), &text) {
            Ok(copy) => json!({
                "mnemonic": copy.mnemonic.phrase(), "passphrase": copy.mnemonic.passphrase(),
                "address": copy.address, "made_at_ms": copy.made_at_ms,
            }),
            Err(error) => json!({ "unreadable": error.reason() }),
        };
        assert_eq!(outcome, row["outcome"], "{case}");
    }
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}
