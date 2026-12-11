//! vectors/account-list.json's `lists`: what freedom-browser's `main` takes
//! from an account list file's `accounts`, or refuses (#1037). Its `runs`
//! are replayed through the binary (freedom-cored's tests/wallet_paths.rs).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_json::JsValue;
use fc_keys::{WalletPath, WalletPathError};
use fc_wallet_state::account_list::{
    Account, Kind, MAX_ACCOUNTS, NO_ROOM, PathError, Safe, Vault, parse,
};
use fc_wallet_state::vault_meta::{Failed, VaultMeta};

fn path(text: &str) -> Result<String, PathError> {
    match text.parse::<WalletPath>() {
        Ok(path) => Ok(path.to_string()),
        Err(WalletPathError::Malformed) => Err(PathError::Malformed),
        Err(_) => Err(PathError::Reserved),
    }
}

fn json(value: &JsValue) -> JsValue {
    fc_json::parse(value.as_str().unwrap()).unwrap()
}

fn text<'a>(value: &'a JsValue, key: &str) -> &'a str {
    value.get(key).and_then(JsValue::as_str).unwrap()
}

fn same(account: &Account, expected: &JsValue) {
    let name = expected.get("name").and_then(JsValue::as_js_string);
    assert_eq!(Some(&account.name), name);
    assert_eq!(account.address, text(expected, "address"));
    match (&account.kind, text(expected, "type")) {
        (Kind::Mnemonic { path: Some(at) }, "mnemonic") => assert_eq!(at, text(expected, "path")),
        // The reference tells it apart when it plans the import.
        (Kind::Mnemonic { path: None }, "mnemonic") => {
            assert_eq!(path(text(expected, "path")), Err(PathError::Reserved));
        }
        (Kind::Ledger, "ledger") | (Kind::Remote, "remote") => {}
        (Kind::Safe(safe), "safe") => {
            let owners: Vec<&str> = expected
                .get("owners")
                .and_then(JsValue::as_array)
                .unwrap()
                .iter()
                .map(|owner| owner.as_str().unwrap())
                .collect();
            assert_eq!(safe.owners, owners);
            let threshold = JsValue::Number(safe.threshold as f64);
            assert_eq!(expected.get("threshold"), Some(&threshold));
            assert_eq!(safe.salt_nonce, text(expected, "saltNonce"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_list_of_the_vectors() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/account-list.json"
    );
    let vectors = fc_json::parse(&std::fs::read_to_string(file).unwrap()).unwrap();
    let (mut taken, mut refused) = (0, 0);
    for list in vectors.get("lists").and_then(JsValue::as_array).unwrap() {
        let input = list.get("accounts").unwrap();
        match (parse(&json(input), path), list.get("result")) {
            (Ok(accounts), Some(expected)) => {
                let expected = json(expected);
                let expected = expected.as_array().unwrap();
                assert_eq!(accounts.len(), expected.len(), "{input:?}");
                for (account, expected) in accounts.iter().zip(expected) {
                    same(account, expected);
                }
                taken += 1;
            }
            (Err(refusal), None) => {
                assert_eq!(refusal.message, text(list, "error"), "{input:?}");
                assert_eq!(refusal.code, Some(text(list, "code")), "{input:?}");
                refused += 1;
            }
            (got, expected) => panic!("{input:?}: {got:?} where it records {expected:?}"),
        }
    }
    assert!(
        taken >= 30 && refused >= 60,
        "{taken} taken, {refused} refused"
    );
}

/// A ledger account's entry, at an address of its own.
fn entry(n: usize, name: &str) -> JsValue {
    let mut entry = JsValue::Object(Vec::new());
    entry.set("type", JsValue::string("ledger"));
    entry.set("name", JsValue::string(name));
    entry.set("address", JsValue::string(format!("0x{n:040x}").as_str()));
    entry
}

#[test]
fn a_list_holds_at_most_1000_accounts() {
    let list = |n| JsValue::Array((0..n).map(|n| entry(n, "x")).collect());
    assert_eq!(parse(&list(MAX_ACCOUNTS), path).unwrap().len(), 1000);
    assert!(parse(&list(MAX_ACCOUNTS + 1), path).is_err());
}

/// A vault whose key at any path is the one asked for.
struct Any;

impl Vault for Any {
    type Error = ();
    fn unlocked(&self) -> bool {
        true
    }
    fn address_at(&self, path: &str) -> Result<String, ()> {
        Ok(format!(
            "0x{:040x}",
            path.rsplit('/').next().unwrap().parse::<u64>().unwrap()
        ))
    }
    fn safe_address(&self, _: &Safe) -> Option<String> {
        None
    }
}

/// The file is read back only up to its bound, past which the wallet list
/// would be lost: an import that would pass it changes nothing.
#[test]
fn an_import_never_outgrows_the_file() {
    let pad = "x".repeat(fc_wallet_state::vault_meta::MAX_FILE_BYTES - 2_000);
    let mut meta =
        VaultMeta::load(format!(r#"{{"pad":"{pad}","derivedWallets":[]}}"#).as_bytes()).unwrap();
    let before = meta.clone();
    let list = |range: std::ops::Range<usize>| {
        let accounts = range.map(|n| {
            let mut entry = entry(n, "Account");
            entry.set("type", JsValue::string("mnemonic"));
            entry.set("path", JsValue::string(format!("m/0/{n}").as_str()));
            entry
        });
        parse(&JsValue::Array(accounts.collect()), path).unwrap()
    };
    let Err(Failed::Refused(refusal)) = meta.import_accounts(&list(0..100), &[], &Any) else {
        panic!("taken");
    };
    assert_eq!(refusal.message, NO_ROOM);
    assert_eq!(meta, before);
    // What fits is taken, and the file reads back.
    assert!(meta.import_accounts(&list(0..3), &[], &Any).unwrap().wrote);
    let text = meta.text().unwrap();
    assert_eq!(VaultMeta::load(text.as_bytes()).unwrap(), meta);
}

/// Codex's review of #661: past `Number.MAX_SAFE_INTEGER` the next index is
/// the same double, so a counter edited up to it hands out no index, and the
/// last one below it goes once.
#[test]
fn no_index_is_handed_out_twice() {
    let at = |counter: u64| {
        VaultMeta::load(
            format!(r#"{{"derivedWallets":[],"nextHardwareWalletIndex":{counter}}}"#).as_bytes(),
        )
        .unwrap()
    };
    let list = |n: usize| {
        let accounts = (0..n).map(|n| {
            let mut entry = entry(n + 1, "Account");
            entry.set("type", JsValue::string("mnemonic"));
            entry.set("path", JsValue::string(format!("m/1/{}", n + 1).as_str()));
            entry
        });
        parse(&JsValue::Array(accounts.collect()), path).unwrap()
    };
    let mut past = at(1 << 53);
    let before = past.clone();
    let Err(Failed::Refused(refusal)) = past.import_accounts(&list(2), &[], &Any) else {
        panic!("indices handed out past 2^53 - 1");
    };
    assert_eq!(
        refusal.message,
        "No free account index is left for a new wallet"
    );
    assert_eq!(past, before);
    let mut last = at((1 << 53) - 1);
    assert!(last.import_accounts(&list(2), &[], &Any).is_err());
    let rows = last.import_accounts(&list(1), &[], &Any).unwrap();
    assert!(rows.wrote);
}
