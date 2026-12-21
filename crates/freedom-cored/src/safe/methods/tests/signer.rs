//! The expected signer in the Safe's steps (design 0013, "The expected
//! signer"; design 0016, "The executor"): a Safe or an owner at an index
//! more than one record names is refused at every step, from the core's own
//! snapshot, before any read; a step's `expect` names the Safe, and any
//! other answers `signer_changed`; and the executor pays only as the
//! address its balance and fee were quoted for, at the quote and at
//! `sign.transaction`.

use fc_protocol::message::CallerKind;

use super::execute::{executed_step, pending, send_of};
use super::propose::{Flows, OA, S2, S3, SIGNING_READS, page_context, unlocked, world};
use super::*;
use crate::signing::Checks;

/// MetaMask's third account of the `abandon` vault, `m/44'/60'/0'/0/2`:
/// the key a record of index 0 given that path signs with.
const METAMASK: &str = "0xb6716976A3ebe8D39aCEB04372f22Ff8e6802D7A";

fn shell() -> Context {
    Context {
        caller: CallerKind::Shell,
        page: None,
    }
}

/// `signer_changed` for index `index`, its data the index alone.
fn signer_changed(reply: &Value, index: u64) {
    assert_eq!(reply["error"]["code"], "signer_changed", "{reply}");
    assert_eq!(reply["error"]["data"], json!({ "index": index }), "{reply}");
}

/// Refused for an index more than one record names.
fn shared(reply: &Value) {
    assert_eq!(reply["error"]["code"], "invalid_argument", "{reply}");
    assert_eq!(
        reply["error"]["data"],
        json!({ "code": "ACCOUNT_INDEX_SHARED" }),
        "{reply}"
    );
}

impl Harness {
    /// One more record at `index`, taken into the snapshot.
    fn add_record(&mut self, record: Value) {
        self.meta["derivedWallets"]
            .as_array_mut()
            .unwrap()
            .push(record);
        self.records();
    }
}

/// Every step that signs, proposes or pays for the Safe at `index`, as
/// little as it needs to reach the Safe's record: `(method, params, page)`.
fn steps(index: u64, more: &Value) -> Vec<(&'static str, Value, bool)> {
    let with = |params: Value| {
        let mut params = params;
        for (key, value) in more.as_object().unwrap() {
            params[key] = value.clone();
        }
        params
    };
    vec![
        ("safe.deploy", with(json!({ "safe": index })), false),
        ("safe.execute", with(json!({ "safe": index })), false),
        ("safe.sign_owner", with(json!({ "safe": index })), false),
        (
            "safe.message_sign",
            with(json!({ "safe": index, "session": "00" })),
            false,
        ),
        (
            "safe.propose",
            with(json!({ "safe": index, "safe_tx_hash": to_hex(&[0x11; 32]),
                         "authorization": { "token": "00" } })),
            false,
        ),
        (
            "safe.message_start",
            with(json!({ "safe": index,
                         "request": { "method": "personal_sign", "params": ["0x68656c6c6f"] },
                         "authorization": { "token": "00" } })),
            true,
        ),
    ]
}

/// A step called under `shell`, or the page for `safe.message_start`.
fn step(h: &mut Harness, method: &str, params: Value, page: bool) -> Value {
    h.context = if page { page_context() } else { shell() };
    let reply = h.call(method, params);
    h.context = shell();
    reply
}

/// An owner at an index another record names too, or the Safe at one: no
/// step reads, signs, proposes or pays, whichever record comes first; the
/// refusal is `accounts.resolve`'s `ambiguous` as the removal words it.
/// Without the second record the same steps go on to their own checks.
#[test]
fn a_safe_or_an_owner_at_a_shared_index_is_refused_at_every_step() {
    let (entry, _) = executed_step("two-of-three-vault-owners");
    for (shared_at, first) in [(1, true), (1, false), (S3, true)] {
        let case = format!("index {shared_at}, the copy first: {first}");
        let mut h = pending(S3, 4, &entry);
        let copy = json!({ "index": shared_at, "name": "Copy", "address": METAMASK });
        let wallets = h.meta["derivedWallets"].as_array_mut().unwrap();
        if first {
            wallets.insert(0, copy);
        } else {
            wallets.push(copy);
        }
        h.records();
        let refused = resolve(h.approvals.account_records().unwrap(), S3).unwrap_err();
        assert_eq!(refused.code, ErrorCode::InvalidArgument, "{case}");
        assert_eq!(
            refused.data,
            Some(json!({ "code": "ACCOUNT_INDEX_SHARED" })),
            "{case}"
        );
        for (method, params, page) in steps(S3, &json!({})) {
            // The message's and the proposal's own checks come first where
            // the request names what it signs; the record next.
            if matches!(
                method,
                "safe.propose" | "safe.message_start" | "safe.message_sign"
            ) {
                continue;
            }
            let reply = step(&mut h, method, params, page);
            shared(&reply);
            assert!(h.asked.is_empty(), "{case}: {method} read {:?}", h.asked);
        }
        // The board and the status read the same Safe: refused too.
        let reply = h.call("safe.status", json!({ "safe": S3 }));
        shared(&reply);
        assert!(h.asked.is_empty(), "{case}");
    }
    // One record at each index: the execution goes on to its reads.
    let mut h = pending(S3, 4, &entry);
    let reply = h.call("safe.execute", json!({ "safe": S3 }));
    send_of(&reply);
    assert!(h.asked.starts_with(&SIGNING_READS), "{:?}", h.asked);
}

/// A step's `expect` names the Safe, `{ address, kind: "safe" }`: the
/// Safe the record at its index is, at its address, goes on; another
/// address, another kind, or an index two records name answers
/// `signer_changed` with the index alone, before any read, signature or
/// token. One that isn't `{ address, kind }` is `invalid_argument`.
#[test]
fn a_safe_step_runs_only_for_the_safe_expected() {
    let safe = checksum_address(&Flows::address(S2));
    let mut h = world(S2, 3);
    let reply = h.call(
        "safe.deploy",
        json!({ "safe": S2, "expect": { "address": safe, "kind": "safe" } }),
    );
    assert_eq!(result(&reply), &json!({ "deployed": true }));
    // Its address in any case: compared as bytes.
    let lower = safe.to_lowercase();
    let reply = h.call(
        "safe.deploy",
        json!({ "safe": S2, "expect": { "address": lower, "kind": "safe" } }),
    );
    assert_eq!(result(&reply), &json!({ "deployed": true }));
    let others = [
        json!({ "address": OA, "kind": "safe" }),
        json!({ "address": safe, "kind": "vault" }),
        json!({ "address": safe, "kind": "ledger" }),
    ];
    for expect in &others {
        for (method, params, page) in steps(S2, &json!({ "expect": expect })) {
            let reply = step(&mut h, method, params, page);
            signer_changed(&reply, S2);
            assert!(h.asked.is_empty(), "{method}: {expect}");
        }
    }
    for bad in [
        json!({ "address": safe }),
        json!({ "address": safe, "kind": "safe", "index": S2 }),
        json!({ "address": safe, "kind": "Safe" }),
        json!({ "address": &safe[2..], "kind": "safe" }),
        json!({ "address": "0x12", "kind": "safe" }),
        json!([safe, "safe"]),
    ] {
        let reply = h.call("safe.deploy", json!({ "safe": S2, "expect": bad }));
        assert_eq!(reply["error"]["code"], "invalid_argument", "{bad}: {reply}");
    }
    // Two records at the Safe's index: whatever was expected.
    h.add_record(
        json!({ "index": S2, "name": "Copy", "address": safe, "type": "safe",
                         "owners": [0, 1], "threshold": 1, "saltNonce": "0" }),
    );
    for (method, params, page) in steps(
        S2,
        &json!({ "expect": { "address": safe, "kind": "safe" } }),
    ) {
        let reply = step(&mut h, method, params, page);
        signer_changed(&reply, S2);
    }
    assert!(h.asked.is_empty());
}

/// Who signed `sign.transaction`'s reply, checksummed.
fn sender_of(signed: &Value) -> String {
    let raw = fc_evm::parse_bytes(signed["raw"].as_str().unwrap(), "raw").unwrap();
    checksum_address(&fc_evm::decode_signed(&raw).unwrap().signer().unwrap())
}

/// Main's `sign.transaction` of a prepared `{ send }` with a nonce, as
/// `sign.*` runs it with the vault's `state`: its reply, or its refusal.
fn sign_send(h: &mut Harness, state: &VaultState, send: &Value) -> Result<Value, ErrorBody> {
    let mut tx = send["tx"].clone();
    tx["nonce"] = json!("9");
    let params = json!({
        "key": { "kind": "account", "index": send["account"] },
        "tx": tx,
        "authorization": { "token": send["token"], "kind": send["kind"] },
    });
    let context = shell();
    let mut checks = Checks {
        approvals: &mut h.approvals,
        context: &context,
        clocks: CLOCKS,
    };
    crate::signing::handle(
        state,
        &mut checks,
        "sign.transaction",
        Some(&params.to_string()),
    )
    .map(|raw| serde_json::from_str(raw.get()).unwrap())
}

/// The executor pays only as the address its balance and fee were quoted
/// for (design 0016, "The executor"): its record's, which the Safe knows
/// it by. While the vault is unlocked a key at that index with another
/// address (a path changed, a stored address stale) is `signer_changed`
/// before its balance or fee is read, and a confirmed offer mints
/// nothing. While it is locked the deployment is prepared, its token bound
/// to the quoted address, and `sign.transaction` refuses it once the key
/// turns out to be another, with nothing signed. The executor whose key is
/// its record's signs.
#[test]
fn the_executor_pays_only_as_the_address_its_fee_was_quoted_for() {
    // Index 0 is A (0x1111…) in the record, the `abandon` key OA once
    // derived: quoted for A, it would pay from OA.
    let mut h = Harness::new(meta(false), Chain::undeployed());
    h.state = unlocked();
    let reply = h.call("safe.deploy", json!({ "safe": SAFE }));
    signer_changed(&reply, 0);
    assert_eq!(h.asked, ["code"], "no balance or fee read for it");
    // An offer made while locked, confirmed once unlocked: nothing minted.
    let mut h = Harness::new(meta(false), Chain::undeployed());
    let reply = h.call("safe.deploy", json!({ "safe": SAFE }));
    assert_eq!(result(&reply)["fee_check"]["above"], true, "{reply}");
    h.state = unlocked();
    let reply = h.call("safe.deploy", json!({ "safe": SAFE, "fee_ack": true }));
    signer_changed(&reply, 0);
    assert!(h.safes.sends.is_empty(), "nothing minted");
    // Locked, within the check: the send, bound to A; signed once unlocked
    // with the key at index 0, which is OA: refused, nothing signed.
    let legacy = json!({ "type": "legacy", "gasPrice": "2000000000", "source": "quorum",
                         "verified": true, "generation": 0 });
    let mut h = Harness::new(meta(false), Chain::undeployed().with("fee", legacy.clone()));
    let send = send_of(&h.call("safe.deploy", json!({ "safe": SAFE })));
    let refused = sign_send(&mut h, &unlocked(), &send).unwrap_err();
    assert_eq!(refused.code, ErrorCode::SignerChanged, "{refused:?}");
    assert_eq!(refused.data, Some(json!({ "index": 0 })));

    // The flows' Safe, its executor OA at index 0, as its key is: signed.
    let undeployed = |meta: Value| {
        let mut h = Harness::new(
            meta,
            super::propose::chain_for(S2, 3)
                .with("code", json!("0x"))
                .with("fee", legacy.clone()),
        );
        h.state = unlocked();
        h
    };
    let mut h = undeployed(super::propose::flows_meta(true));
    let send = send_of(&h.call("safe.deploy", json!({ "safe": S2 })));
    assert_eq!(send["account"], 0);
    let state = unlocked();
    let signed = sign_send(&mut h, &state, &send).unwrap();
    assert_eq!(sender_of(&signed), OA);
    // The same Safe, index 0's record given a path whose key is another:
    // the record still says OA, which the Safe knows, but OA's key isn't
    // the one at index 0 now.
    let mut meta = super::propose::flows_meta(true);
    meta["derivedWallets"][0]["path"] = json!("m/44'/60'/0'/0/2");
    let mut h = undeployed(meta);
    let reply = h.call("safe.deploy", json!({ "safe": S2 }));
    signer_changed(&reply, 0);
    assert_eq!(h.asked, ["code"]);
}

/// An execution quoted for the executor's record pays only from that
/// address: a key at the executor's index with another address is
/// `signer_changed` after the eight reads and before its quote's, with
/// nothing minted.
#[test]
fn an_execution_pays_only_as_the_executor_quoted() {
    let (entry, _) = executed_step("one-of-two");
    let mut h = pending(S2, 3, &entry);
    h.meta["derivedWallets"][0]["path"] = json!("m/44'/60'/0'/0/2");
    h.records();
    let reply = h.call("safe.execute", json!({ "safe": S2 }));
    signer_changed(&reply, 0);
    assert_eq!(h.asked, SIGNING_READS, "no quote read");
    assert!(h.safes.sends.is_empty());
    // Its key its record's: prepared, from OA.
    let mut h = pending(S2, 3, &entry);
    let send = send_of(&h.call("safe.execute", json!({ "safe": S2 })));
    let state = unlocked();
    let signed = sign_send(&mut h, &state, &send).unwrap();
    assert_eq!(sender_of(&signed), OA);
}

/// A Safe is made only for owners each the only record at its index:
/// `safe.create` refuses an owner's index two records name, whichever comes
/// first, where the reference took the first record's address for it.
#[test]
fn a_safe_is_made_only_for_owners_each_alone_at_its_index() {
    for first in [true, false] {
        let mut meta = meta(false);
        let copy = json!({ "index": 1, "name": "Copy", "address": C });
        let wallets = meta["derivedWallets"].as_array_mut().unwrap();
        if first {
            wallets.insert(0, copy);
        } else {
            wallets.push(copy);
        }
        let meta = VaultMeta::load(meta.to_string().as_bytes()).unwrap();
        let owners = fc_json::parse("[0,1]").unwrap();
        let refused = created(&meta, &owners, &JsValue::Number(1.0)).unwrap_err();
        assert_eq!(refused.code, ErrorCode::InvalidArgument, "{first}");
        assert_eq!(
            refused.data,
            Some(json!({ "code": "ACCOUNT_INDEX_SHARED" })),
            "{first}"
        );
        // Without that owner, made.
        let owners = fc_json::parse("[0,1000000]").unwrap();
        assert!(created(&meta, &owners, &JsValue::Number(1.0)).is_ok());
    }
}
