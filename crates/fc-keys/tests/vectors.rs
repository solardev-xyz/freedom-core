//! Checks fc-keys against the golden vectors generated from freedom-browser's
//! JS (`vectors/`). Set `FC_VECTORS_DIR` to use another checkout's vectors.

// Test helpers outside #[test] functions; panicking on bad fixtures is intended.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use fc_keys::freedom::{
    self, derive_publisher, derive_site_encryption, derive_site_publisher, derive_user_wallet,
};
use fc_keys::{Ed25519Key, Error, Mnemonic, Secp256k1Key, WalletPath, is_valid_mnemonic};
use serde_json::Value;
use sha2::{Digest, Sha256};

const INDICES: [u32; 5] = [0, 1, 2, 1000, 2_147_483_647];

fn load(name: &str) -> Value {
    let dir = std::env::var_os("FC_VECTORS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors"));
    let text = std::fs::read_to_string(dir.join(name)).unwrap();
    // A lone surrogate can't exist in a Rust string, and the core's JSON
    // decoder rejects it; the vector expects `valid: false` for it anyway.
    let text = text.replace("\\ud800", "<lone-surrogate>");
    serde_json::from_str(&text).unwrap()
}

fn str_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key} in {value}"))
}

fn check_secp(expected: &Value, key: &Secp256k1Key) {
    assert_eq!(key.path().to_string(), str_of(expected, "path"));
    assert_eq!(
        format!("0x{}", hex::encode(key.to_secret_bytes().as_slice())),
        str_of(expected, "privateKey")
    );
    assert_eq!(
        format!("0x{}", hex::encode(key.public_key())),
        str_of(expected, "publicKey")
    );
    assert_eq!(key.address().to_string(), str_of(expected, "address"));
}

/// The site a key's derivation takes: its recipe's hash of the permission
/// key.
fn site_of(domain: &str, expected: &Value) -> [u8; 32] {
    Sha256::new()
        .chain_update(domain)
        .chain_update(str_of(expected, "site"))
        .finalize()
        .into()
}

fn check_ed25519(expected: &Value, key: &Ed25519Key) {
    assert_eq!(key.path().to_string(), str_of(expected, "path"));
    assert_eq!(
        hex::encode(key.to_secret_bytes().as_slice()),
        str_of(expected, "privateKey")
    );
    assert_eq!(hex::encode(key.public_key()), str_of(expected, "publicKey"));
}

#[test]
fn keys_json() {
    let file = load("keys.json");
    let vectors = file["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 6);
    for vector in vectors {
        let id = str_of(vector, "id");
        let seed = Mnemonic::parse(str_of(vector, "mnemonic"))
            .unwrap()
            .to_seed();
        assert_eq!(
            hex::encode(seed.as_bytes()),
            str_of(vector, "seed"),
            "{id} seed"
        );

        // `zip` stops at the shorter side, so pin the counts first; otherwise a
        // truncated vector file would pass silently.
        let user_wallets = vector["userWallets"].as_array().unwrap();
        let publishers = vector["publisherKeys"].as_array().unwrap();
        assert_eq!(user_wallets.len(), INDICES.len(), "{id}: user wallet count");
        assert_eq!(publishers.len(), INDICES.len(), "{id}: publisher count");
        for (expected, index) in user_wallets.iter().zip(INDICES) {
            check_secp(expected, &derive_user_wallet(&seed, index).unwrap());
            assert_eq!(expected["accountIndex"], index, "{id} account {index}");
        }
        for (expected, index) in publishers.iter().zip(INDICES) {
            check_secp(expected, &derive_publisher(&seed, index).unwrap());
            assert_eq!(expected["originIndex"], index, "{id} origin {index}");
        }
        // A site's own publisher keys: the site as the Swarm provider's
        // recipe hashes it (fc-swarm-provider's `SiteKey`).
        let sites = vector["sitePublisherKeys"].as_array().unwrap();
        assert_eq!(sites.len(), 15, "{id}: site key count");
        for expected in sites {
            let site = site_of("swarm-provider/publisher-key/v1\n", expected);
            let index = u32::try_from(expected["index"].as_u64().unwrap()).unwrap();
            check_secp(
                expected,
                &derive_site_publisher(&seed, &site, index).unwrap(),
            );
        }
        // And its encryption key, with what it shares with each key.
        let sites = vector["siteEncryptionKeys"].as_array().unwrap();
        assert_eq!(sites.len(), 5, "{id}: encryption key count");
        for expected in sites {
            let site = site_of("swarm-provider/encryption-key/v1\n", expected);
            let key = derive_site_encryption(&seed, &site).unwrap();
            assert_eq!(key.path().to_string(), str_of(expected, "path"));
            let public = format!("0x{}", hex::encode(key.public_key()));
            assert_eq!(public, str_of(expected, "publicKey"));
            for shared in expected["shared"].as_array().unwrap() {
                let public = hex::decode(str_of(shared, "public")).unwrap();
                assert_eq!(
                    hex::encode(*key.shared_x(&public).unwrap()),
                    str_of(shared, "secret")
                );
            }
            assert_eq!(key.shared_x(&[5; 33]).unwrap_err(), Error::InvalidPoint);
        }
        let all = freedom::derive_all(&seed).unwrap();
        check_secp(&vector["beeWallet"], &all.bee_wallet);
        check_ed25519(&vector["radicleKey"], &all.radicle);
        check_ed25519(&vector["ipfsKey"], &all.ipfs);
        check_secp(&vector["userWallets"][0], &all.user_wallet);
    }
}

/// Every key of a seed with a BIP-39 passphrase.
#[test]
fn wallet_seed_json() {
    let file = load("wallet-seed.json");
    let vectors = file["seeds"].as_array().unwrap();
    assert!(vectors.len() >= 20);
    let mut seeds = std::collections::BTreeMap::new();
    for vector in vectors {
        let id = str_of(vector, "id");
        let seed = Mnemonic::parse(str_of(vector, "mnemonic"))
            .unwrap()
            .with_passphrase(str_of(vector, "passphrase"))
            .to_seed();
        assert_eq!(
            hex::encode(seed.as_bytes()),
            str_of(vector, "seed"),
            "{id} seed"
        );
        let user_wallets = vector["userWallets"].as_array().unwrap();
        let publishers = vector["publisherKeys"].as_array().unwrap();
        assert_eq!((user_wallets.len(), publishers.len()), (3, 3), "{id}");
        for (wallet, publisher) in user_wallets.iter().zip(publishers) {
            let index = u32::try_from(wallet["accountIndex"].as_u64().unwrap()).unwrap();
            check_secp(wallet, &derive_user_wallet(&seed, index).unwrap());
            assert_eq!(publisher["originIndex"], index, "{id}");
            check_secp(publisher, &derive_publisher(&seed, index).unwrap());
        }
        let all = freedom::derive_all(&seed).unwrap();
        check_secp(&user_wallets[0], &all.user_wallet);
        check_secp(&vector["beeWallet"], &all.bee_wallet);
        check_ed25519(&vector["radicleKey"], &all.radicle);
        check_ed25519(&vector["ipfsKey"], &all.ipfs);
        seeds.insert(id, str_of(vector, "seed"));
    }
    // One wallet where NFKD makes one text of two, and nowhere else.
    let distinct: std::collections::BTreeSet<_> = seeds.values().collect();
    assert_eq!(distinct.len(), seeds.len() - 2);
    for (a, b) in [
        ("accent-composed", "accent-decomposed"),
        ("marks-in-order", "marks-out-of-order"),
    ] {
        let seed = |id| seeds[format!("abandon-12/{id}").as_str()];
        assert_eq!(seed(a), seed(b));
    }
}

/// Every path a user may type for a wallet account.
#[test]
fn wallet_paths_json() {
    let file = load("wallet-paths.json");
    let vectors = file["paths"].as_array().unwrap();
    assert!(vectors.len() >= 100);
    for vector in vectors {
        let path = str_of(vector, "input").parse::<WalletPath>();
        if let Some(error) = vector.get("error") {
            assert_eq!(path.unwrap_err().message(), error, "{vector}");
            continue;
        }
        let path = path.unwrap();
        let expected = &vector["value"];
        assert_eq!(path.to_string(), str_of(expected, "path"));
        let seed = Mnemonic::parse(str_of(&file, "mnemonic"))
            .unwrap()
            .with_passphrase(str_of(vector, "passphrase"))
            .to_seed();
        check_secp(expected, &freedom::derive_wallet_at(&seed, &path).unwrap());
    }
}

#[test]
fn index_above_max_is_rejected_like_ethers() {
    let file = load("keys.json");
    for entry in file["edgeCases"].as_array().unwrap() {
        let case = entry["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "max-plus-one")
            .unwrap();
        // JS throws for both; integer-typing errors are the protocol layer's job.
        assert_eq!(case["userWallet"]["status"], "error");
        assert_eq!(case["publisherKey"]["status"], "error");
        assert_eq!(
            freedom::user_wallet_path(1 << 31).unwrap_err(),
            Error::IndexOutOfRange(1 << 31)
        );
        assert_eq!(
            freedom::publisher_path(1 << 31).unwrap_err(),
            Error::IndexOutOfRange(1 << 31)
        );
    }
}

#[test]
fn mnemonic_validation_json() {
    let file = load("mnemonic-validation.json");
    let mut checked = 0;
    for vector in file["vectors"].as_array().unwrap() {
        let id = str_of(vector, "id");
        let Some(input) = vector["input"].as_str() else {
            // Non-string inputs are rejected by the protocol's typed params.
            assert_eq!(vector["valid"], false, "{id}");
            continue;
        };
        let valid = vector["valid"].as_bool().unwrap();
        assert_eq!(is_valid_mnemonic(input), valid, "{id}: {input:?}");
        let seed = &vector["getSeed"];
        if valid {
            let rust = hex::encode(Mnemonic::parse(input).unwrap().to_seed().as_bytes());
            assert_eq!(seed["status"], "success", "{id}");
            assert_eq!(rust, str_of(seed, "value"), "{id} seed");
            let wallet = &vector["userWallet0"];
            assert_eq!(wallet["status"], "success", "{id}");
            let seed = Mnemonic::parse(input).unwrap().to_seed();
            check_secp(&wallet["value"], &derive_user_wallet(&seed, 0).unwrap());
        } else {
            assert_eq!(seed["status"], "error", "{id}");
        }
        checked += 1;
    }
    assert!(checked >= 25, "only {checked} string vectors checked");
}
