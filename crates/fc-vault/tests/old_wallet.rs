//! The old app's wallet as CryptoKit sealed it (`fixtures/old-wallet.swift`,
//! design 0021), opened, or refused with the reason.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_vault::old;
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    name: String,
    level: String,
    blob: String,
    dek: String,
    mnemonic: Option<String>,
    reason: Option<String>,
}

/// The first address of each phrase, from `vectors/keys.json`.
fn address(phrase: &str) -> String {
    let keys = include_str!("../../../vectors/keys.json");
    let keys: serde_json::Value = serde_json::from_str(keys).unwrap();
    let of_it = keys["vectors"].as_array().unwrap().iter();
    let mut of_it = of_it.filter(|vector| vector["mnemonic"] == phrase);
    let first = &of_it.next().unwrap()["userWallets"][0]["address"];
    first.as_str().unwrap().to_owned()
}

#[test]
fn what_the_old_app_sealed_opens() {
    let cases: Vec<Case> = serde_json::from_str(include_str!("fixtures/old-wallet.json")).unwrap();
    assert_eq!(cases.len(), 14);
    for case in cases {
        let bytes = |text: &str| hex::decode(text).unwrap();
        let (blob, dek) = (bytes(&case.blob), bytes(&case.dek));
        match old::read(case.level.as_bytes(), &blob, &dek) {
            Ok(wallet) => {
                let phrase = case.mnemonic.expect(&case.name);
                assert_eq!(wallet.mnemonic.phrase(), phrase, "{}", case.name);
                assert_eq!(wallet.mnemonic.passphrase(), "", "{}", case.name);
                assert_eq!(wallet.address, address(&phrase), "{}", case.name);
            }
            Err(why) => assert_eq!(Some(why.reason()), case.reason.as_deref(), "{}", case.name),
        }
    }
}

/// Any byte changed or cut off, and no wallet comes out.
#[test]
fn a_blob_opens_whole_or_not_at_all() {
    let cases: Vec<Case> = serde_json::from_str(include_str!("fixtures/old-wallet.json")).unwrap();
    let blob = hex::decode(&cases[0].blob).unwrap();
    let dek = hex::decode(&cases[0].dek).unwrap();
    let opens = |blob: &[u8]| old::read(b"cloud-synced", blob, &dek).is_ok();
    assert!(opens(&blob));
    for at in 0..blob.len() {
        let mut changed = blob.clone();
        changed[at] ^= 0x80;
        assert!(!opens(&changed) && !opens(&blob[..at]), "{at}");
    }
    let mut longer = blob.clone();
    longer.resize(old::MAX_BLOB_BYTES + 1, 0);
    assert!(!opens(&longer));
}
