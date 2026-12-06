//! Typed data that names its primary type (fc-evm, design 0002's named
//! primary type, deviation `named-primary`; the field report of 2026-12-06,
//! a Ledger Stax on MetaMask's test dApp): the device is defined the named
//! type and the types it reaches, never a type it doesn't reach, and the
//! values, the hash-only form and the signature are over that tree.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use fc_evm::typed_data_hash_named;
use fc_ledger::{Operation, Refusal};
use serde_json::{Value, json};

const PATH: &str = "44'/60'/0'/0/0";

/// The MetaMask test dApp's "Sign Typed Data V4" request on chain 1, in the
/// core's form (`types` without `EIP712Domain`): `Group` is a type `Mail`
/// doesn't reach.
fn metamask_v4() -> Value {
    json!({
        "domain": { "chainId": "1", "name": "Ether Mail", "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC", "version": "1" },
        "types": {
            "Group": [{ "name": "name", "type": "string" }, { "name": "members", "type": "Person[]" }],
            "Mail": [{ "name": "from", "type": "Person" }, { "name": "to", "type": "Person[]" }, { "name": "contents", "type": "string" }, { "name": "attachment", "type": "bytes" }],
            "Person": [{ "name": "name", "type": "string" }, { "name": "wallets", "type": "address[]" }],
        },
        "message": {
            "contents": "Hello, Bob!",
            "from": { "name": "Cow", "wallets": ["0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826", "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"] },
            "to": [{ "name": "Bob", "wallets": ["0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB", "0xB0BdaBea57B0BDABeA57b0bdABEA57b0BDabEa57", "0xB0B0b0b0b0b0B000000000000000000000000000"] }],
            "attachment": "0x",
        },
    })
}

/// `eip712Hash`, `eip712DomainHash` and `hashStruct("Mail", …)` of
/// `@metamask/eth-sig-util` 10.0.1 (V4) for the dApp's request on chain 1.
const ETH_SIG_UTIL_HASH: &str = "37524b6d85cc097f8918e1782290ed31bf1939302ec96e054bdfba7abefb1427";
const ETH_SIG_UTIL_DOMAIN: &str =
    "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f";
const ETH_SIG_UTIL_MAIL: &str = "37868e3d4cab67e747febe2ac4c6138c4d02671f4770392f2d828a03064b43a4";

fn operation(
    typed: &Value,
    primary: Option<&Value>,
    hash: &[u8; 32],
) -> Result<Operation, Refusal> {
    Operation::sign_typed_data(
        account_at(PATH),
        &typed["domain"],
        &typed["types"],
        &typed["message"],
        primary,
        hash,
    )
}

/// The device for `hash`: field by field, or (`fields: false`) a Nano S's
/// `6D00` to the first definition, then the hash-only form.
fn device(hash: [u8; 32], fields: bool) -> Device {
    let mut device = Device::default();
    device.typed_hash = Some(hash);
    device.fields = fields;
    device
}

/// The names of the types defined (`E0 1A 00 00`), in order.
fn defined(apdus: &[Vec<u8>]) -> Vec<String> {
    apdus
        .iter()
        .filter(|apdu| apdu[..4] == [0xe0, 0x1a, 0x00, 0x00])
        .map(|apdu| String::from_utf8(apdu[5..].to_vec()).unwrap())
        .collect()
}

#[test]
fn the_device_is_defined_the_named_types_tree_alone() {
    let typed = metamask_v4();
    let mail = json!("Mail");
    let hash: [u8; 32] = typed_data_hash_named(
        &typed["domain"],
        &typed["types"],
        &typed["message"],
        Some(&mail),
    )
    .unwrap();
    assert_eq!(hex(&hash), ETH_SIG_UTIL_HASH);

    let mut op = operation(&typed, Some(&mail), &hash).unwrap();
    let run = run_device(&mut op, &mut device(hash, true));
    assert!(run.done.is_ok(), "{:?}", run.done);
    // Group is defined nowhere: no definition, no descriptor, no value.
    assert_eq!(defined(&run.apdus), ["EIP712Domain", "Mail", "Person"]);
    assert!(
        !run.apdus
            .iter()
            .any(|apdu| apdu.windows(5).any(|w| w == b"Group")),
        "an APDU names Group"
    );
    // The values: the domain's root, then Mail's.
    let roots: Vec<&[u8]> = run
        .apdus
        .iter()
        .filter(|apdu| apdu[..4] == [0xe0, 0x1c, 0x00, 0x00])
        .map(|apdu| &apdu[5..])
        .collect();
    assert_eq!(roots, [&b"EIP712Domain"[..], &b"Mail"[..]]);

    // The same stream as the tree's alone, where Mail is the only root.
    let mut tree = typed.clone();
    tree["types"].as_object_mut().unwrap().remove("Group");
    let mut alone = operation(&tree, None, &hash).unwrap();
    let alone = run_device(&mut alone, &mut device(hash, true));
    assert_eq!(run.apdus, alone.apdus);

    // Without the name, ethers' rule refuses it before any APDU.
    assert!(
        matches!(operation(&typed, None, &hash), Err(Refusal::TypedData(_))),
        "the unnamed request was accepted"
    );
    // A name that isn't one of the types is refused too.
    assert!(matches!(
        operation(&typed, Some(&json!("Order")), &hash),
        Err(Refusal::TypedData(_))
    ));
}

/// After a `6D00` to the first definition (Q23), the hash-only APDU carries
/// eth-sig-util's domain separator and `hashStruct` of Mail.
#[test]
fn the_hash_only_form_carries_the_named_types_hashes() {
    let typed = metamask_v4();
    let mail = json!("Mail");
    let hash: [u8; 32] = unhex(ETH_SIG_UTIL_HASH).try_into().unwrap();
    let mut op = operation(&typed, Some(&mail), &hash).unwrap();
    let run = run_device(&mut op, &mut device(hash, false));
    assert!(run.done.is_ok(), "{:?}", run.done);
    let path = account_at(PATH).path.encode();
    let mut want = vec![0xe0, 0x0c, 0x00, 0x00, (path.len() + 64) as u8];
    want.extend_from_slice(&path);
    want.extend_from_slice(&unhex(ETH_SIG_UTIL_DOMAIN));
    want.extend_from_slice(&unhex(ETH_SIG_UTIL_MAIL));
    assert!(run.apdus.contains(&want), "no hash-only APDU over Mail");
}

/// A type that isn't defined on the device needs no written form the device
/// rebuilds: an unused type's `uint8[02]` is no refusal, while the same
/// suffix in the named tree is (`array-suffix-written-form`).
#[test]
fn an_unused_types_written_form_isnt_checked() {
    let mut typed = metamask_v4();
    typed["types"]["Group"] = json!([{ "name": "ids", "type": "uint8[02]" }]);
    let mail = json!("Mail");
    let hash = typed_data_hash_named(
        &typed["domain"],
        &typed["types"],
        &typed["message"],
        Some(&mail),
    )
    .unwrap();
    assert_eq!(hex(&hash), ETH_SIG_UTIL_HASH);
    let mut op = operation(&typed, Some(&mail), &hash).unwrap();
    assert!(run_device(&mut op, &mut device(hash, true)).done.is_ok());

    let mut written = metamask_v4();
    written["types"]["Person"][1]["type"] = json!("address[02]");
    written["message"]["from"]["wallets"] = json!([
        "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826",
        "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"
    ]);
    written["message"]["to"][0]["wallets"] = json!([
        "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
        "0xB0BdaBea57B0BDABeA57b0bdABEA57b0BDabEa57"
    ]);
    written["types"]
        .as_object_mut()
        .unwrap()
        .remove("Group")
        .unwrap();
    let hash = typed_data_hash_named(
        &written["domain"],
        &written["types"],
        &written["message"],
        Some(&mail),
    )
    .unwrap();
    assert!(matches!(
        operation(&written, Some(&mail), &hash),
        Err(Refusal::NotCanonical)
    ));
}
