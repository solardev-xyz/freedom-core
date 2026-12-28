//! Replays vectors/approvals.json's `x402` (design 0012, X402-1), which the
//! approvals reference's x402 code produced over the pinned @x402 SDK: the
//! client's default assets, the cap key of a paid URL, `tupleFromAccept`,
//! `findCoveringPermission` with its charge, and each payment payload, byte
//! for byte, under the vector's clock, nonce and test key, but for the
//! payments the client's default spend controls refused, which the core
//! now pays, keeping those controls only for a cap's payment from a caller
//! that names no wallet token list (design 0012, `x402-wallet-limits`);
//! and for a device account (core #392), the typed data its signer is
//! handed, the device's signature checked, and the payload around it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use fc_approval::phone::check_signature;
use fc_approval::stores::CapStore;
use fc_approval::x402::{self, DEFAULT_ASSETS, Payment, Requirements, V1_ASSETS, V1_NETWORKS};
use serde_json::Value;

fn x402() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/approvals.json");
    let all: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    all["x402"].clone()
}

fn hex(text: &str) -> Vec<u8> {
    let digits = text.strip_prefix("0x").unwrap();
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
        .collect()
}

/// The client's default assets, which limit only a cap's payment from a
/// caller that names no token list now (`x402-wallet-limits`).
#[test]
fn default_assets_are_the_sdk_s() {
    let vectors = x402();
    let listed: Vec<(u64, String, u64)> = vectors["defaultAssets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["chainId"].as_u64().unwrap(),
                a["asset"].as_str().unwrap().to_owned(),
                a["decimals"].as_u64().unwrap(),
            )
        })
        .collect();
    let ours: Vec<(u64, String, u64)> = DEFAULT_ASSETS
        .iter()
        .map(|a| (a.chain_id, a.asset.to_owned(), u64::from(a.decimals)))
        .collect();
    assert_eq!(ours, listed);
}

/// A V1 entry's asset: on each V1 network's chain, the one default asset
/// the SDK lists for it.
#[test]
fn v1_assets_are_the_sdk_s_defaults_for_their_chains() {
    let vectors = x402();
    let listed = vectors["defaultAssets"].as_array().unwrap();
    assert_eq!(listed.len(), 31);
    for (network, chain) in V1_NETWORKS {
        let defaults: Vec<&str> = listed
            .iter()
            .filter(|a| a["chainId"].as_u64() == Some(chain))
            .map(|a| a["asset"].as_str().unwrap())
            .collect();
        let ours: Vec<&str> = V1_ASSETS
            .iter()
            .filter(|(c, _)| *c == chain)
            .map(|(_, asset)| *asset)
            .collect();
        assert_eq!(ours, defaults, "{network}");
    }
    assert_eq!(V1_ASSETS.len(), V1_NETWORKS.len());
}

#[test]
fn keys_are_the_paid_url_s_origin() {
    for case in x402()["keys"].as_array().unwrap() {
        let url = case["url"].as_str().unwrap();
        assert_eq!(
            x402::cap_key(url).as_deref(),
            case["core"].as_str(),
            "{url}"
        );
        // Where the core keys a URL, it keys it as the reference does.
        if !case["core"].is_null() {
            assert_eq!(case["core"], case["js"], "{url}");
        }
    }
}

#[test]
fn tuples_as_the_reference_takes_them() {
    for case in x402()["tuples"].as_array().unwrap() {
        let ours = x402::tuple(&case["accept"]);
        let js = &case["js"];
        match ours {
            None => assert!(js.is_null(), "{case}"),
            Some(tuple) => {
                assert_eq!(Some(tuple.chain_id), js["chainId"].as_f64(), "{case}");
                assert_eq!(Some(tuple.asset.as_str()), js["asset"].as_str(), "{case}");
                assert_eq!(Some(tuple.amount.as_str()), js["amount"].as_str(), "{case}");
            }
        }
    }
}

#[test]
fn covering_as_the_reference_charges() {
    let cases = x402()["covering"].as_array().unwrap().clone();
    let mut deviations = 0;
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let now_s = case["at"].as_u64().unwrap() / 1000;
        let store = match case["start"].as_str() {
            Some(text) => CapStore::load(text.as_bytes(), now_s).unwrap(),
            None => CapStore::new(),
        };
        let accepts = case["accepts"].as_array().unwrap();
        let ours = store
            .covering(case["origin"].as_str().unwrap(), accepts, now_s)
            .map(|(index, _)| index as u64);
        assert_eq!(ours, case["core"].as_u64(), "{id}");
        // The core's answer is the reference's, but where 0012 says.
        if case.get("deviation").is_some() {
            deviations += 1;
        } else {
            let reference = case["charged"]
                .as_bool()
                .unwrap()
                .then(|| case["js"].as_u64())
                .flatten();
            assert_eq!(ours, reference, "{id}");
        }
    }
    assert_eq!(deviations, 1);
}

/// Whether the client's old spend controls take a vector's entry, where
/// the core builds one ([`Payment::within_client_limits`]).
fn within_client_limits(case: &Value) -> Option<bool> {
    let requirements = Requirements::parse(&case["requirements"]).ok()?;
    let payment = Payment::new(
        requirements,
        case["accept_index"].as_u64().unwrap() as usize,
    )
    .ok()?;
    Some(payment.within_client_limits().is_ok())
}

/// The payload the core builds for a vector, signed with its test key, or
/// why it refuses.
fn build(case: &Value) -> Result<String, x402::Unpayable> {
    let requirements = Requirements::parse(&case["requirements"])?;
    let payment = Payment::new(
        requirements,
        case["accept_index"].as_u64().unwrap() as usize,
    )?;
    let from: [u8; 20] = hex(case["signer"]["address"].as_str().unwrap())
        .try_into()
        .unwrap();
    let nonce: [u8; 32] = hex(case["nonce"].as_str().unwrap()).try_into().unwrap();
    let built = payment.build(&from, case["now"].as_u64().unwrap(), &nonce)?;
    let key =
        k256::ecdsa::SigningKey::from_slice(&hex(case["signer"]["privateKey"].as_str().unwrap()))
            .unwrap();
    let signature = fc_evm::sign_digest(&key, &built.digest).unwrap();
    Ok(built.payload(&signature))
}

/// The cases the reference refused for its client's default spend
/// controls (at most $1 a payment, only the SDK's default assets and their
/// networks), which freedom-browser#1590 turned off: the core pays each
/// (design 0012, `x402-wallet-limits`). Each is `v2-eip3009` with one field
/// of its entry changed.
const SPEND_CONTROLS: [&str; 4] = [
    "v2-amount-over-limit",
    "v2-asset-not-default",
    "v2-network-not-default",
    "v2-network-padded",
];

#[test]
fn payloads_byte_for_byte() {
    let mut kinds = [0; 3];
    let cases = x402()["payloads"].as_array().unwrap().clone();
    let mut deviations = Vec::new();
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let ours = build(case);
        let spend_controls = case["js"]["error"]
            .as_str()
            .is_some_and(|error| error.contains("spendControls"));
        // The old controls, kept for a cap's payment with no token list,
        // refuse exactly what the reference's did.
        let kept = within_client_limits(case);
        assert_eq!(kept, ours.is_ok().then_some(!spend_controls), "{id}");
        if spend_controls {
            assert_eq!(case["core"], "refused", "{id}");
            let payload = ours.unwrap_or_else(|e| panic!("{id}: {e}"));
            paid_without_spend_controls(&cases, case, &payload);
            deviations.push(id);
            continue;
        }
        match case["core"].as_str().unwrap() {
            "payload" => {
                let payload = ours.unwrap_or_else(|e| panic!("{id}: {e}"));
                assert_eq!(payload, case["js"]["payload"].as_str().unwrap(), "{id}");
                let index = if payload.contains("\"permit2Authorization\"") {
                    1
                } else if payload.starts_with("{\"x402Version\":1") {
                    2
                } else {
                    0
                };
                kinds[index] += 1;
            }
            "refused" => {
                assert!(ours.is_err(), "{id}: {ours:?}");
                // A refusal is the reference's, or a narrowing 0012 notes.
                assert!(
                    case["js"].get("error").is_some() || case["inferred"] == true,
                    "{id}"
                );
            }
            other => panic!("{id}: core {other}"),
        }
    }
    // EIP-3009 V2, Permit2 and EIP-3009 V1 each signed.
    assert!(kinds.iter().all(|n| *n >= 2), "{kinds:?}");
    assert_eq!(deviations, SPEND_CONTROLS);
}

/// A case the spend controls refused, paid: `v2-eip3009`'s payload, byte
/// for byte, with the one field of the entry the case changed (and for the
/// amount, the authorization's `value`), and the core's signature, which
/// recovers to the case's signer over the authorization on the entry's
/// chain, as `getEvmChainId` reads it.
fn paid_without_spend_controls(cases: &[Value], case: &Value, payload: &str) {
    let id = case["id"].as_str().unwrap();
    let base = cases.iter().find(|c| c["id"] == "v2-eip3009").unwrap();
    for field in ["now", "nonce", "signer", "accept_index"] {
        assert_eq!(case[field], base[field], "{id}: {field}");
    }
    let (ours, theirs) = (
        &case["requirements"]["accepts"][0],
        &base["requirements"]["accepts"][0],
    );
    let changed: Vec<&String> = ours
        .as_object()
        .unwrap()
        .keys()
        .filter(|key| ours[*key] != theirs[*key])
        .collect();
    assert_eq!(changed.len(), 1, "{id}: {changed:?}");
    let field = changed[0].as_str();
    let (new, old) = (
        ours[field].as_str().unwrap(),
        theirs[field].as_str().unwrap(),
    );
    let mut expected = base["js"]["payload"].as_str().unwrap().replace(
        &format!("\"{field}\":\"{old}\""),
        &format!("\"{field}\":\"{new}\""),
    );
    if field == "amount" {
        expected = expected.replace(
            &format!("\"value\":\"{old}\""),
            &format!("\"value\":\"{new}\""),
        );
    }
    let parsed: Value = serde_json::from_str(payload).unwrap();
    let signature = parsed["payload"]["signature"].as_str().unwrap();
    let reference: Value = serde_json::from_str(base["js"]["payload"].as_str().unwrap()).unwrap();
    let expected = expected.replace(
        reference["payload"]["signature"].as_str().unwrap(),
        signature,
    );
    assert_eq!(payload, expected, "{id}");
    // The signature, over the authorization on the entry's chain.
    let chain: u64 = ours["network"]
        .as_str()
        .unwrap()
        .strip_prefix("eip155:")
        .unwrap()
        .parse()
        .unwrap();
    let asset = fc_evm::parse_address(&ours["asset"].as_str().unwrap().to_lowercase()).unwrap();
    let domain = serde_json::json!({
        "name": "USD Coin", "version": "2", "chainId": chain,
        "verifyingContract": fc_evm::checksum_address(&asset),
    });
    let types = serde_json::json!({ "TransferWithAuthorization": [
        { "name": "from", "type": "address" }, { "name": "to", "type": "address" },
        { "name": "value", "type": "uint256" }, { "name": "validAfter", "type": "uint256" },
        { "name": "validBefore", "type": "uint256" }, { "name": "nonce", "type": "bytes32" },
    ] });
    let authorization = &parsed["payload"]["authorization"];
    let digest = fc_evm::typed_data_hash(&domain, &types, authorization).unwrap();
    let signature: [u8; 65] = hex(signature).try_into().unwrap();
    let signer = fc_evm::recover_address(&digest, &signature).unwrap();
    assert_eq!(
        fc_evm::checksum_address(&signer),
        case["signer"]["address"].as_str().unwrap(),
        "{id}"
    );
}

/// The device payloads (core #392): the typed data the client hands a
/// device's signer, and its hash, byte for byte; the device's signature
/// checked as PHN-1 checks a phone's; and the payload around the text the
/// device returned, byte for byte, or the reason the core refuses it.
#[test]
fn device_payloads_byte_for_byte() {
    let cases = x402()["devices"].as_array().unwrap().clone();
    let (mut paid, mut refused, mut inferred) = (0, [0; 2], 0);
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let requirements = Requirements::parse(&case["requirements"]).unwrap();
        let payment = Payment::new(
            requirements,
            case["accept_index"].as_u64().unwrap() as usize,
        )
        .unwrap();
        let from: [u8; 20] = hex(case["address"].as_str().unwrap()).try_into().unwrap();
        let nonce: [u8; 32] = hex(case["nonce"].as_str().unwrap()).try_into().unwrap();
        let built = payment
            .build(&from, case["now"].as_u64().unwrap(), &nonce)
            .unwrap();
        assert_eq!(
            built.typed_data(),
            case["typedData"].as_str().unwrap(),
            "{id}"
        );
        assert_eq!(
            fc_evm::to_hex(&built.digest),
            case["hash"].as_str().unwrap(),
            "{id}"
        );
        let checked = check_signature(&case["signature"], &built.digest, &from);
        if case["core"] == "payload" {
            let text = checked.unwrap_or_else(|e| panic!("{id}: {e:?}"));
            assert_eq!(text, case["signature"].as_str().unwrap(), "{id}");
            assert_eq!(
                built.payload_with(text),
                case["js"]["payload"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(case["recovers"], case["address"], "{id}");
            paid += 1;
        } else {
            let reason = case["core"]["refused"].as_str().unwrap();
            assert_eq!(checked.map_err(|e| e.reason()), Err(reason), "{id}");
            refused[usize::from(reason == "bad_response")] += 1;
            // A signature ethers recovers to the account is refused only
            // where 0012 notes it.
            if case["recovers"] == case["address"] {
                assert_eq!(case["inferred"], true, "{id}");
                inferred += 1;
            }
        }
    }
    assert!(
        paid >= 20 && refused.iter().all(|n| *n >= 1) && inferred == 1,
        "{paid} {refused:?} {inferred}"
    );
}

/// Design 0016's D10, checked as its LDG-2 L5 asks: `vectors/approvals.json`,
/// which every case above replays, was built over `@x402/evm` 2.28.0, and
/// `vectors/ledger.json`'s three x402 forms over the lockfile's 2.29.0. The
/// three agree: for each of `ledger.json`'s x402 cases, the core builds,
/// under the case's clock and nonce for the record's address, the very
/// typed data 2.29.0 handed the Ledger's signer (the same text, members in
/// its order) and the hash the user confirmed; and the payload around the
/// device's signature is the one the case's client wrote (for version 2 its
/// scheme payload, which the case records alone; for version 1 the whole).
#[test]
fn ledger_s_three_forms_are_the_same_under_2_29_0() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/ledger.json");
    let ledger: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(ledger["meta"]["packages"]["@x402/evm"], "2.29.0");
    let mut forms = Vec::new();
    for case in ledger["cases"].as_array().unwrap() {
        if case["family"] != "x402" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        let x402 = &case["x402"];
        let accept = x402["requirements"].clone();
        let requirements = match x402["version"].as_u64().unwrap() {
            1 => serde_json::json!({ "x402Version": 1, "accepts": [accept] }),
            _ => serde_json::json!({
                "x402Version": 2,
                "resource": { "url": "https://paid.example/a" },
                "accepts": [accept],
            }),
        };
        let payment = Payment::new(Requirements::parse(&requirements).unwrap(), 0).unwrap();
        let from: [u8; 20] = hex(case["record"]["address"].as_str().unwrap())
            .try_into()
            .unwrap();
        let nonce: [u8; 32] = hex(&format!("0x{}", x402["nonce"].as_str().unwrap()))
            .try_into()
            .unwrap();
        let built = payment
            .build(&from, x402["now_s"].as_u64().unwrap(), &nonce)
            .unwrap();
        let typed = &case["request"]["typed_data"];
        assert_eq!(
            built.typed_data(),
            serde_json::to_string(typed).unwrap(),
            "{id}"
        );
        assert_eq!(
            fc_evm::to_hex(&built.digest),
            case["request"]["expected_hash"].as_str().unwrap(),
            "{id}"
        );
        // The device's signature, as the case's client wrote it into the
        // payload.
        let theirs: Value =
            serde_json::from_str(case["result"]["payload"].as_str().unwrap()).unwrap();
        let signature = theirs["payload"]["signature"].as_str().unwrap();
        let text = Value::String(signature.to_owned());
        assert_eq!(
            check_signature(&text, &built.digest, &from).map_err(|e| e.reason()),
            Ok(signature),
            "{id}"
        );
        let ours: Value = serde_json::from_str(&built.payload_with(signature)).unwrap();
        if x402["version"] == 1 {
            assert_eq!(
                built.payload_with(signature),
                case["result"]["payload"].as_str().unwrap(),
                "{id}"
            );
        } else {
            assert_eq!(theirs["x402Version"], 2, "{id}");
            assert_eq!(
                serde_json::to_string(&ours["payload"]).unwrap(),
                serde_json::to_string(&theirs["payload"]).unwrap(),
                "{id}"
            );
        }
        forms.push(id.to_owned());
    }
    assert_eq!(
        forms,
        ["x402-eip3009-v2", "x402-eip3009-v1", "x402-permit2-v2"]
    );
}

/// A token's grant is refused as main's `assertValidGrant` refuses it
/// before it asks (freedom-browser#1589, #1590): a cap of 0 or below the
/// entry's amount, and a grant on an entry with no cap tuple (a V1 entry).
/// The V1 entry itself still gets a token, without a grant.
#[test]
fn a_grant_main_refuses_gets_no_token() {
    use fc_approval::{Kind, Limits, Request, bind};
    use serde_json::json;

    let v2 = json!({
        "scheme": "exact", "network": "eip155:8453", "amount": "10000",
        "asset": V1_ASSETS[0].1, "payTo": "0x209693bc6afc0c5328ba36faf03c514ef312287c",
        "maxTimeoutSeconds": 60, "extra": { "name": "USD Coin", "version": "2" },
    });
    let v1 = json!({
        "scheme": "exact", "network": "base", "maxAmountRequired": "10000", "resource": "r",
        "description": "", "asset": V1_ASSETS[0].1,
        "payTo": "0x209693bc6afc0c5328ba36faf03c514ef312287c", "maxTimeoutSeconds": 60,
        "extra": { "name": "USD Coin", "version": "2" },
    });
    let account = json!(0);
    let binds = |accept: &Value, grant: Value| {
        let payload = json!({
            "detection": { "tab": 1, "id": "d1", "url": "https://paid.example/a" },
            "accept_index": 0, "accept": accept, "grant": grant,
        });
        let request = Request {
            kind: Kind::X402Payment,
            account: Some(&account),
            payload: &payload,
            page: None,
        };
        bind(
            &request,
            &Limits {
                max_view_len: 1 << 20,
            },
        )
        .map(|_| ())
    };
    let grant = |cap: &str| json!({ "cap_amount": cap, "window_seconds": 3600 });
    for cap in ["10000", "10001", &"9".repeat(77)] {
        assert_eq!(binds(&v2, grant(cap)), Ok(()), "{cap}");
    }
    for cap in ["0", "000", "9999", "1", &format!("1{}", "0".repeat(78))] {
        assert!(binds(&v2, grant(cap)).is_err(), "{cap}");
    }
    assert!(binds(&v2, json!({ "cap_amount": "10000", "window_seconds": 0 })).is_err());
    assert_eq!(binds(&v1, Value::Null), Ok(()));
    assert!(binds(&v1, grant("10000")).is_err());
}

/// Under a cap, the core picks only among entries in the wallet's token
/// list (`x402-wallet-limits`): a covered entry in another asset is passed
/// over, before its cap or its amount is read.
#[test]
fn a_cap_picks_only_listed_assets() {
    use serde_json::json;

    let (usdc, other) = (
        "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "0x1111111111111111111111111111111111111111",
    );
    let entry = |asset: &str, amount: &str| {
        json!({ "scheme": "exact", "network": "eip155:8453", "amount": amount, "asset": asset,
                "payTo": "0x209693bc6afc0c5328ba36faf03c514ef312287c", "maxTimeoutSeconds": 60 })
    };
    let cap = |asset: &str| {
        format!(
            r#""8453:{}": {{"capAmount": "10000000", "spentAmount": "0", "createdAt": 1000, "expiresAt": 9000}}"#,
            asset.to_lowercase()
        )
    };
    let text = format!(
        r#"{{"https://paid.example": {{{}, {}}}}}"#,
        cap(usdc),
        cap(other)
    );
    let store = CapStore::load(text.as_bytes(), 2000).unwrap();
    let listed = |tuple: &x402::Tuple| tuple.key() == format!("8453:{}", usdc.to_lowercase());
    let pick = |accepts: &[Value]| {
        store
            .covering_among(
                "https://paid.example",
                accepts,
                2000,
                |_| fc_evm::U256::ZERO,
                listed,
            )
            .map(|(index, _)| index)
    };
    // The unlisted asset is first and covered: the listed one is paid.
    let both = [entry(other, "5000000"), entry(usdc, "5000000")];
    assert_eq!(
        store
            .covering("https://paid.example", &both, 2000)
            .map(|(i, _)| i),
        Some(0)
    );
    assert_eq!(pick(&both), Some(1));
    // Only the unlisted one: nothing.
    assert_eq!(pick(&[entry(other, "5000000")]), None);
    // An unlisted entry's amount isn't read: it ends no search.
    assert_eq!(pick(&[entry(other, "0x10"), entry(usdc, "1")]), Some(1));
    assert_eq!(
        store
            .covering(
                "https://paid.example",
                &[entry(other, "0x10"), entry(usdc, "1")],
                2000
            )
            .map(|(i, _)| i),
        None
    );
}
