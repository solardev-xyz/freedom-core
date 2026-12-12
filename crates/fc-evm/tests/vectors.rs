//! Replays vectors/signing.json (transactions, messages, typed data), which
//! the pinned JS produced with ethers 6.17.0.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use fc_evm::{
    ParsedTypedData, Transaction, TypedBase, TypedValue, ViewRequest, keccak256, parse_bytes,
    parse_json, parse_unsigned, sign_digest, sign_message, sign_typed_data, to_hex,
    typed_data_hash, typed_data_hash_named, typed_data_parse, typed_data_view,
};
use fc_keys::{Mnemonic, Secp256k1Key, freedom};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Every key the vectors use, derived by fc-keys.
fn keys() -> BTreeMap<String, Secp256k1Key> {
    let mnemonics: BTreeMap<String, String> = load("keys.json")["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["id"].as_str().unwrap().to_owned(),
                v["mnemonic"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    load("signing.json")["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let seed = Mnemonic::parse(&mnemonics[entry["mnemonicId"].as_str().unwrap()])
                .unwrap()
                .to_seed();
            let key = &entry["key"];
            let derived = match key["kind"].as_str().unwrap() {
                "account" => {
                    freedom::derive_user_wallet(&seed, key["index"].as_u64().unwrap() as u32)
                }
                "bee_wallet" => freedom::derive_all(&seed).map(|all| all.bee_wallet),
                "publisher" => {
                    freedom::derive_publisher(&seed, key["origin_index"].as_u64().unwrap() as u32)
                }
                other => panic!("unknown key kind {other}"),
            }
            .unwrap();
            assert_eq!(
                derived.address().to_string(),
                entry["address"].as_str().unwrap()
            );
            (entry["id"].as_str().unwrap().to_owned(), derived)
        })
        .collect()
}

/// No bound on the view's length: the core sets one (#88), tested there.
const UNBOUNDED: usize = usize::MAX;

/// Checks `typed_data_parse` against the hash and the view of a case the
/// core accepts: the same digest from its two hashes, the view's types
/// (EIP712Domain last), and every value the view shows, in its order.
fn check_parse(
    id: &str,
    data: &Value,
    primary_type: Option<&Value>,
    hash: &[u8; 32],
    view: &Value,
) {
    let parsed = typed_data_parse(
        &data["domain"],
        &data["types"],
        &data["message"],
        primary_type,
    )
    .unwrap_or_else(|e| panic!("{id}: {e}"));
    assert_eq!(&parsed.hash, hash, "{id}");
    let mut whole = vec![0x19, 0x01];
    whole.extend_from_slice(&parsed.domain_separator);
    whole.extend_from_slice(&parsed.struct_hash);
    assert_eq!(&keccak256(&whole), hash, "{id}");
    assert_eq!(
        parsed.primary_type,
        view["primary_type"].as_str().unwrap(),
        "{id}"
    );
    let view_types = view["types"].as_object().unwrap();
    assert_eq!(parsed.types.len(), view_types.len(), "{id}");
    assert_eq!(parsed.types.last().unwrap().name, "EIP712Domain", "{id}");
    for ty in &parsed.types {
        let listed = view_types[&ty.name].as_array().unwrap();
        let names: Vec<&str> = listed.iter().map(|f| f["name"].as_str().unwrap()).collect();
        let parsed_names: Vec<&str> = ty.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(parsed_names, names, "{id}: {}", ty.name);
    }
    let domain_view = view["domain"].as_object().unwrap();
    let domain_fields = &parsed.types.last().unwrap().fields;
    assert_eq!(domain_fields.len(), parsed.domain.len(), "{id}");
    for (field, value) in domain_fields.iter().zip(&parsed.domain) {
        let shown = &domain_view[&field.name];
        if field.name == "chainId" {
            // The view writes the chain as a hex quantity.
            let TypedValue::Uint(id_value) = value else {
                panic!("{id}: chainId")
            };
            assert_eq!(parse_unsigned(shown.as_str().unwrap()).unwrap(), *id_value);
        } else {
            assert_value(id, &parsed, &field.base, &field.dims, value, shown);
        }
    }
    let primary = TypedBase::Struct(parsed.primary_type.clone());
    let message = TypedValue::Struct(parsed.message.clone());
    assert_value(id, &parsed, &primary, &[], &message, &view["message"]);
}

/// A parsed value of a type against the view's JSON for it (`getPayload`'s
/// forms).
fn assert_value(
    id: &str,
    parsed: &ParsedTypedData,
    base: &TypedBase,
    dims: &[Option<u64>],
    value: &TypedValue,
    shown: &Value,
) {
    if let Some((_, inner)) = dims.split_last() {
        let TypedValue::Array(items) = value else {
            panic!("{id}: an array")
        };
        let shown = shown.as_array().unwrap();
        assert_eq!(items.len(), shown.len(), "{id}");
        for (item, shown) in items.iter().zip(shown) {
            assert_value(id, parsed, base, inner, item, shown);
        }
        return;
    }
    match (base, value) {
        (TypedBase::Uint(_), TypedValue::Uint(n)) => {
            assert_eq!(shown.as_str().unwrap(), n.to_decimal(), "{id}")
        }
        (
            TypedBase::Int(_),
            TypedValue::Int {
                negative,
                magnitude,
            },
        ) => {
            let text = format!(
                "{}{}",
                if *negative { "-" } else { "" },
                magnitude.to_decimal()
            );
            assert_eq!(shown.as_str().unwrap(), text, "{id}");
        }
        (TypedBase::FixedBytes(width), TypedValue::FixedBytes(bytes)) => {
            assert_eq!(bytes.len(), *width, "{id}");
            assert_eq!(shown.as_str().unwrap(), to_hex(bytes), "{id}")
        }
        (TypedBase::Bytes, TypedValue::Bytes(bytes)) => {
            assert_eq!(shown.as_str().unwrap(), to_hex(bytes), "{id}")
        }
        (TypedBase::Address, TypedValue::Address(address)) => {
            assert_eq!(shown.as_str().unwrap(), to_hex(address), "{id}")
        }
        (TypedBase::String, TypedValue::String(text)) => {
            assert_eq!(shown.as_str().unwrap(), text, "{id}")
        }
        (TypedBase::Bool, TypedValue::Bool(flag)) => {
            assert_eq!(shown.as_bool().unwrap(), *flag, "{id}")
        }
        (TypedBase::Struct(name), TypedValue::Struct(values)) => {
            let fields = &parsed
                .types
                .iter()
                .find(|t| &t.name == name)
                .unwrap()
                .fields;
            let shown = shown.as_object().unwrap();
            assert_eq!(fields.len(), values.len(), "{id}");
            assert_eq!(fields.len(), shown.len(), "{id}");
            for (field, item) in fields.iter().zip(values) {
                assert_value(
                    id,
                    parsed,
                    &field.base,
                    &field.dims,
                    item,
                    &shown[&field.name],
                );
            }
        }
        other => panic!("{id}: a value of another type: {other:?}"),
    }
}

/// Checks the view of a case the core accepts (#88, test 1): it is the
/// reference's `getPayload`, with `primaryType` as `primary_type`; its own
/// types (less `EIP712Domain`), domain and message hash to the same digest;
/// the message's undeclared top-level keys are in `ignored`, sorted, and in
/// nothing else. Returns the view.
fn check_view(id: &str, data: &Value, request: &ViewRequest<'_>, expected: &Value) -> Value {
    let (domain, types, message) = (&data["domain"], &data["types"], &data["message"]);
    let hashed =
        typed_data_view(domain, types, message, request).unwrap_or_else(|e| panic!("{id}: {e}"));
    assert_eq!(
        to_hex(&hashed.hash),
        expected["hash"].as_str().unwrap(),
        "{id}"
    );
    assert_eq!(
        hashed.hash,
        typed_data_hash_named(domain, types, message, request.primary_type).unwrap(),
        "{id}"
    );
    let view: Value = serde_json::from_str(&hashed.view).unwrap();
    let payload = &expected["payload"];
    for (ours, theirs) in [
        ("types", "types"),
        ("domain", "domain"),
        ("primary_type", "primaryType"),
        ("message", "message"),
    ] {
        assert_eq!(view[ours], payload[theirs], "{id}: {ours}");
    }
    let mut own_types = view["types"].as_object().unwrap().clone();
    assert!(own_types.remove("EIP712Domain").is_some(), "{id}");
    let rehashed =
        typed_data_hash(&view["domain"], &Value::Object(own_types), &view["message"]).unwrap();
    assert_eq!(
        rehashed, hashed.hash,
        "{id}: the view hashes to another digest"
    );
    let root = view["primary_type"].as_str().unwrap();
    let declared: Vec<&str> = view["types"][root]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field["name"].as_str().unwrap())
        .collect();
    let mut ignored: Vec<&str> = message
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .filter(|key| !declared.contains(key))
        .collect();
    ignored.sort_unstable();
    assert_eq!(view["ignored"], serde_json::json!(ignored), "{id}");
    // Exactly these, and in this order (freedom-cored's replay checks the
    // order of every nested object too).
    assert_eq!(view.as_object().unwrap().len(), 7, "{id}");
    assert!(hashed.view.starts_with(r#"{"types":{"#), "{id}");
    view
}

fn expects_error(entry: &Value) -> bool {
    entry["result"]["status"] == "error" || entry.get("deviation").is_some()
}

#[test]
fn transactions() {
    let keys = keys();
    let cases = load("signing.json")["transactions"]
        .as_array()
        .unwrap()
        .clone();
    assert!(cases.len() >= 30);
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let key = keys[case["keyId"].as_str().unwrap()].signing_key();
        let signed = Transaction::from_json(&case["tx"]).and_then(|tx| tx.sign(key));
        if expects_error(case) {
            assert!(
                signed.is_err(),
                "{id}: ethers rejected it, the core signed it"
            );
            continue;
        }
        let signed = signed.unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            to_hex(&signed.raw),
            case["result"]["raw"].as_str().unwrap(),
            "{id}"
        );
        assert_eq!(
            to_hex(&signed.hash),
            case["result"]["hash"].as_str().unwrap(),
            "{id}"
        );
        assert_eq!(signed.hash, keccak256(&signed.raw));
    }
}

#[test]
fn messages() {
    let keys = keys();
    for case in load("signing.json")["messages"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let key = keys[case["keyId"].as_str().unwrap()].signing_key();
        let message = parse_bytes(case["message"].as_str().unwrap(), "message").unwrap();
        let signature = sign_message(key, &message).unwrap();
        assert_eq!(
            to_hex(&signature),
            case["result"]["signature"].as_str().unwrap(),
            "{id}"
        );
    }
}

/// `storageSignIns` (design 0002's amendment "The Bee wallet's storage
/// sign-in"): EIP-191 over each message's UTF-8, as ethers'
/// `Wallet.signMessage`. `swip` is the SWIP storage extension's own test
/// vector, under Foundry's anvil key #0, which the generator checks against
/// the SWIP's signature; the others are the `abandon` Bee wallet's.
#[test]
fn storage_sign_ins() {
    let keys = keys();
    let cases = load("signing.json")["storageSignIns"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(cases.len(), 5);
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let message = case["message"].as_str().unwrap();
        let signature = match case.get("privateKey") {
            Some(private) => {
                let bytes = parse_bytes(private.as_str().unwrap(), "key").unwrap();
                let key = k256::ecdsa::SigningKey::from_slice(&bytes).unwrap();
                assert_eq!(
                    fc_evm::checksum_address(&fc_evm::address_of(&key)),
                    case["address"].as_str().unwrap(),
                    "{id}"
                );
                sign_message(&key, message.as_bytes()).unwrap()
            }
            None => {
                let key = keys[case["keyId"].as_str().unwrap()].signing_key();
                sign_message(key, message.as_bytes()).unwrap()
            }
        };
        assert_eq!(
            to_hex(&signature),
            case["result"]["signature"].as_str().unwrap(),
            "{id}"
        );
    }
    assert_eq!(
        cases[0]["result"]["signature"],
        "0xc89c8332bf0d94987fc1dc3490b18edac0ec4cf4ef96af01e29802fb3218d0ac6b86ccc92ae384d493018698ce7f2d54bf158ab8c1adc6f2ff3d62c5704c065c1c"
    );
}

#[test]
fn typed_data() {
    let keys = keys();
    let cases = load("signing.json")["typedData"]
        .as_array()
        .unwrap()
        .clone();
    let mut deviations = 0;
    let mut viewed = 0;
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let key = keys[case["keyId"].as_str().unwrap()].signing_key();
        let data = &case["typed_data"];
        let (domain, types, message) = (&data["domain"], &data["types"], &data["message"]);
        let signed = sign_typed_data(key, domain, types, message);
        if expects_error(case) {
            if case.get("deviation").is_some() {
                // ethers signs these; the core must not (design 0002).
                assert_eq!(case["result"]["status"], "success", "{id}");
                deviations += 1;
            }
            assert!(
                signed.is_err(),
                "{id}: expected a rejection, the core signed it"
            );
            assert!(
                typed_data_parse(domain, types, message, None).is_err(),
                "{id}: the parse accepted what the hash refuses"
            );
            continue;
        }
        let signature = signed.unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            to_hex(&signature),
            case["result"]["signature"].as_str().unwrap(),
            "{id}"
        );
        let hash = typed_data_hash(domain, types, message).unwrap();
        assert_eq!(
            to_hex(&hash),
            case["result"]["hash"].as_str().unwrap(),
            "{id}"
        );
        let request = ViewRequest {
            primary_type: None,
            chain_id: None,
            max_len: UNBOUNDED,
        };
        let view = check_view(id, data, &request, &case["result"]);
        check_parse(id, data, None, &hash, &view);
        // Without parameters: never a match.
        assert_eq!(view["named_type"], "unknown", "{id}");
        let has_chain = domain.get("chainId").is_some_and(|c| !c.is_null());
        assert_eq!(
            view["chain"],
            if has_chain { "unknown" } else { "absent" },
            "{id}"
        );
        viewed += 1;
    }
    assert!(deviations >= 10, "the deviation cases went missing");
    assert!(viewed >= 150, "only {viewed} views");
    // Undeclared keys: top-level ones are listed as ignored, nested ones
    // are nowhere in the view.
    let nested = cases
        .iter()
        .find(|c| c["id"] == "mail-nested-extra-field-ignored/account-0")
        .unwrap();
    let data = &nested["typed_data"];
    let hashed = typed_data_view(
        &data["domain"],
        &data["types"],
        &data["message"],
        &ViewRequest {
            primary_type: None,
            chain_id: None,
            max_len: UNBOUNDED,
        },
    )
    .unwrap();
    let view: Value = serde_json::from_str(&hashed.view).unwrap();
    assert_eq!(view["ignored"], serde_json::json!(["alpha", "zeta"]));
    assert!(!hashed.view.contains("nested"), "{}", hashed.view);
    assert_eq!(
        view["message"]["from"],
        serde_json::json!({ "name": "Cow", "wallet": "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826" })
    );
}

/// The reports (#88, tests 4 and 5): `named_type` and `chain` for the
/// `primary_type` and `chain_id` given, as the design text expects them,
/// while the hash and signature are ethers', whatever the chain says. A
/// named primary type is the type signed (deviation `named-primary`): where
/// that differs from ethers, the case's `core` is the answer, a refusal or
/// ethers' over the named type's tree alone.
#[test]
fn typed_data_reports() {
    let keys = keys();
    let cases = load("signing.json")["typedDataReports"]
        .as_array()
        .unwrap()
        .clone();
    let mut seen = std::collections::BTreeSet::new();
    let (mut refused, mut named) = (0, 0);
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let key = keys[case["keyId"].as_str().unwrap()].signing_key();
        let data = &case["typed_data"];
        let (domain, types, message) = (&data["domain"], &data["types"], &data["message"]);
        let expected = match case.get("deviation") {
            Some(deviation) => {
                assert_eq!(deviation, "named-primary", "{id}");
                named += 1;
                &case["core"]
            }
            None => &case["result"],
        };
        let primary_type = case.get("primary_type");
        let request = ViewRequest {
            primary_type,
            chain_id: case
                .get("chain_id")
                .map(|c| parse_unsigned(c.as_str().unwrap()).unwrap()),
            max_len: UNBOUNDED,
        };
        if expected["status"] == "error" {
            assert!(case.get("report").is_none(), "{id}");
            let viewed = typed_data_view(domain, types, message, &request);
            assert!(viewed.is_err(), "{id}: the core signed what it refuses");
            assert!(
                typed_data_hash_named(domain, types, message, primary_type).is_err(),
                "{id}"
            );
            assert!(
                typed_data_parse(domain, types, message, primary_type).is_err(),
                "{id}: the parse accepted what the hash refuses"
            );
            refused += 1;
            continue;
        }
        let hash = typed_data_hash_named(domain, types, message, primary_type)
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let signature = sign_digest(key, &hash).unwrap();
        assert_eq!(
            to_hex(&signature),
            expected["signature"].as_str().unwrap(),
            "{id}"
        );
        let view = check_view(id, data, &request, expected);
        check_parse(id, data, primary_type, &hash, &view);
        for report in ["named_type", "chain"] {
            assert_eq!(view[report], case["report"][report], "{id}: {report}");
            seen.insert((report, view[report].as_str().unwrap().to_owned()));
        }
    }
    // Every value of both reports is exercised; a named type never
    // mismatches (it is signed, or refused).
    for (report, value) in [
        ("named_type", "match"),
        ("named_type", "unknown"),
        ("chain", "match"),
        ("chain", "mismatch"),
        ("chain", "absent"),
        ("chain", "unknown"),
    ] {
        assert!(
            seen.contains(&(report, value.to_owned())),
            "{report} {value}"
        );
    }
    assert!(!seen.contains(&("named_type", "mismatch".to_owned())));
    assert!(refused >= 60, "only {refused} refusals");
    assert!(named >= 40, "only {named} named-primary cases");
}

/// The MetaMask test dApp's "Sign Typed Data V4" (MetaMask/test-dapp
/// 017a9f6b, `signTypedDataV4-sign.js`), whose unused `Group` the core once
/// refused (the field report of 2026-12-06), hashes to MetaMask's digest:
/// `TypedDataUtils.eip712Hash(JSON.parse(text), "V4")` of
/// `@metamask/eth-sig-util` 10.0.1 (Node v24.15.0), for the dApp's text on
/// chain 1 and on Sepolia. The text is the dApp's `JSON.stringify(msgParams)`
/// byte for byte; main strips `EIP712Domain` and passes `primaryType` beside
/// the rest, as here.
#[test]
fn the_metamask_test_dapp_v4_hashes_as_eth_sig_util() {
    let text = |chain: u64| {
        format!(
            r#"{{"domain":{{"chainId":"{chain}","name":"Ether Mail","verifyingContract":"0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC","version":"1"}},"message":{{"contents":"Hello, Bob!","from":{{"name":"Cow","wallets":["0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826","0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"]}},"to":[{{"name":"Bob","wallets":["0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB","0xB0BdaBea57B0BDABeA57b0bdABEA57b0BDabEa57","0xB0B0b0b0b0b0B000000000000000000000000000"]}}],"attachment":"0x"}},"primaryType":"Mail","types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"version","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}],"Group":[{{"name":"name","type":"string"}},{{"name":"members","type":"Person[]"}}],"Mail":[{{"name":"from","type":"Person"}},{{"name":"to","type":"Person[]"}},{{"name":"contents","type":"string"}},{{"name":"attachment","type":"bytes"}}],"Person":[{{"name":"name","type":"string"}},{{"name":"wallets","type":"address[]"}}]}}}}"#
        )
    };
    for (chain, eth_sig_util) in [
        (
            1,
            "0x37524b6d85cc097f8918e1782290ed31bf1939302ec96e054bdfba7abefb1427",
        ),
        (
            11_155_111,
            "0x883b2315149383b36affdb25883e98f1d53970d5c41b0952d17a111db537e6ec",
        ),
    ] {
        let sent = text(chain);
        assert_eq!(sent.len(), if chain == 1 { 976 } else { 983 });
        let mut dapp = parse_json(&sent).unwrap();
        let primary = dapp["primaryType"].clone();
        // Main's `toCoreTypedData`: the types less EIP712Domain, in their
        // order (whichever map serde_json was built with).
        let core_types: serde_json::Map<String, Value> = dapp["types"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(name, _)| *name != "EIP712Domain")
            .map(|(name, fields)| (name.clone(), fields.clone()))
            .collect();
        dapp["types"] = Value::Object(core_types);
        let (domain, types, message) = (&dapp["domain"], &dapp["types"], &dapp["message"]);
        let request = ViewRequest {
            primary_type: Some(&primary),
            chain_id: Some(fc_evm::U256::from_u64(chain)),
            max_len: UNBOUNDED,
        };
        let hashed = typed_data_view(domain, types, message, &request).unwrap();
        assert_eq!(to_hex(&hashed.hash), eth_sig_util, "chain {chain}");
        // Group plays no part, and isn't shown.
        assert!(
            hashed.view.starts_with(r#"{"types":{"Mail":"#),
            "chain {chain}: {}",
            hashed.view
        );
        assert!(!hashed.view.contains("Group"), "chain {chain}");
        let view: Value = serde_json::from_str(&hashed.view).unwrap();
        let shown: Vec<&String> = view["types"].as_object().unwrap().keys().collect();
        assert_eq!(shown.len(), 3, "chain {chain}");
        assert_eq!(view["named_type"], "match");
        assert_eq!(view["chain"], "match");
        assert_eq!(
            typed_data_parse(domain, types, message, Some(&primary))
                .unwrap()
                .hash,
            hashed.hash
        );
        // Without the name, ethers' rule refuses it, as the field report
        // saw.
        let error = typed_data_hash(domain, types, message).unwrap_err();
        assert_eq!(
            error.to_string(),
            r#"invalid typed data: ambiguous primary types or unused types: ["Group", "Mail"]"#
        );
    }
    // The vector is the same request on chain 1.
    let vector = load("signing.json")["typedDataReports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "named-metamask-test-dapp-v4/account-0")
        .unwrap()
        .clone();
    assert_eq!(
        vector["core"]["hash"],
        "0x37524b6d85cc097f8918e1782290ed31bf1939302ec96e054bdfba7abefb1427"
    );
}

/// Typed data given as JSON text (#87): `parse_json` reads every number as
/// JSON.parse does, so the core signs what ethers signs, padded ties and
/// halfway subnormals included.
#[test]
fn typed_data_text() {
    let keys = keys();
    let cases = load("signing.json")["typedDataText"]
        .as_array()
        .unwrap()
        .clone();
    let mut tested = 0;
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let key = keys[case["keyId"].as_str().unwrap()].signing_key();
        let data = parse_json(case["typed_data_json"].as_str().unwrap()).unwrap();
        let (domain, types, message) = (&data["domain"], &data["types"], &data["message"]);
        let signed = sign_typed_data(key, domain, types, message);
        tested += 1;
        if expects_error(case) {
            assert!(
                signed.is_err(),
                "{id}: expected a rejection, the core signed it"
            );
            continue;
        }
        let signature = signed.unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            to_hex(&signature),
            case["result"]["signature"].as_str().unwrap(),
            "{id}"
        );
        let hash = typed_data_hash(domain, types, message).unwrap();
        assert_eq!(
            to_hex(&hash),
            case["result"]["hash"].as_str().unwrap(),
            "{id}"
        );
        let request = ViewRequest {
            primary_type: None,
            chain_id: None,
            max_len: UNBOUNDED,
        };
        check_view(id, &data, &request, &case["result"]);
    }
    assert!(tested >= 30, "the text cases went missing");
}
