//! An ENS name's address on an EVM chain other than 1 (design 0004,
//! Address on any EVM chain): the chain's own record (ENSIP-11), then the
//! default EVM record (ENSIP-19), then the Ethereum address, the first one
//! set. Driven through Myotis, so each read is one proven call whose coin
//! type the test sees. The replay vectors (`deviation-evm-fallback-*`)
//! hold the same rule against the patched reference, through the quorum,
//! Myotis and Direct.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_naming::abi::{self, Token};
use fc_naming::jsjson::JsValue;
use fc_naming::session::ens::{Answer, Config, Request, Thrown, Verified, VerifiedOp};
use fc_naming::session::exec::Effect;
use fc_naming::session::machine::Machine;
use fc_naming::session::random::Mulberry32;

mod universal;
use universal::Asked;

const GNOSIS: f64 = 100.0;
const CHAIN: u64 = 0x8000_0000 + 100;
const DEFAULT: u64 = 0x8000_0000;
const ETHEREUM: u64 = 60;

fn machine() -> Machine {
    let config = Config {
        rpc: vec!["https://a.rpc.example".into()],
        direct: None,
        order: vec!["myotis".into()],
        prefer_verified: false,
        providers: Default::default(),
        quorum: JsValue::Null,
        myotis_enabled: true,
        myotis_timeout_ms: None,
        prover: None,
        tezos: Vec::new(),
        bounds: fc_naming::session::bounds::Bounds::default(),
    };
    let mut machine = Machine::new(0, config, Box::new(Mulberry32::new(7)));
    machine.availability(true);
    machine
}

/// Stands for a name with no resolver in a table of records.
const NO_RESOLVER: &str = "noResolver";

/// The answer to an address read: `address`, no record, or no resolver.
fn record_answer(coin: u64, address: Option<&str>) -> Verified {
    match address {
        Some(NO_RESOLVER) => Verified::Revert(universal::no_resolver("vitalik.eth")),
        address => {
            let address = hex::decode(address.unwrap_or("0x").trim_start_matches("0x")).unwrap();
            result(&universal::address_record(coin, &address))
        }
    }
}

fn result(data: &[u8]) -> Verified {
    let hex = JsValue::string(format!("0x{}", hex::encode(data)));
    Verified::Result(JsValue::Object(vec![("resultHex".into(), hex)]))
}

/// Looks `name` up on `chain`, answering each read from `records` by its coin type (absent: no record). The coin types asked, in
/// order, and the result.
fn lookup(chain: f64, records: &[(u64, &str)]) -> (Vec<u64>, JsValue) {
    let (asked, outcome) = lookup_outcome(chain, records, &[]);
    (asked, outcome.expect("a result"))
}

/// [`lookup`], where the reads of the coin types in `reverts` prove that
/// revert, and the outcome may be an error.
fn lookup_outcome(
    chain: f64,
    records: &[(u64, &str)],
    reverts: &[(u64, Vec<u8>)],
) -> (Vec<u64>, Result<JsValue, Thrown>) {
    let mut machine = machine();
    let caller = machine.resolve_address("vitalik.eth", chain);
    let mut asked = Vec::new();
    for _ in 0..16 {
        machine.poll();
        for emitted in machine.take_effects() {
            if let Effect::Request {
                id,
                request: Request::Verified(VerifiedOp::MyotisCall { to, data }),
                ..
            } = emitted.effect
            {
                let Asked::Addr(name, coin_type) = universal::asked(&to, &data) else {
                    panic!("not an address read");
                };
                assert_eq!(name, "vitalik.eth");
                asked.push(coin_type);
                let answer =
                    if let Some((_, data)) = reverts.iter().find(|(coin, _)| *coin == coin_type) {
                        Verified::Revert(data.clone())
                    } else {
                        let record = records.iter().find(|(coin, _)| *coin == coin_type);
                        record_answer(coin_type, record.map(|(_, address)| *address))
                    };
                machine.complete(id, Answer::Verified(answer));
            }
        }
        machine.poll();
        if let Some(reply) = machine
            .take_replies()
            .into_iter()
            .find(|r| r.caller == caller)
        {
            return (asked, reply.outcome);
        }
    }
    panic!("no reply; asked {asked:?}");
}

fn field<'a>(value: &'a JsValue, key: &str) -> Option<&'a str> {
    value.get(key).and_then(JsValue::as_str)
}

const CHAIN_ADDRESS: &str = "0xefefefefefefefefefefefefefefefefefefefef";
const DEFAULT_ADDRESS: &str = "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const ETHEREUM_ADDRESS: &str = "0xabababababababababababababababababababab";

#[test]
fn the_chains_own_record_wins_in_one_read() {
    let (asked, result) = lookup(
        GNOSIS,
        &[
            (CHAIN, CHAIN_ADDRESS),
            (DEFAULT, DEFAULT_ADDRESS),
            (ETHEREUM, ETHEREUM_ADDRESS),
        ],
    );
    assert_eq!(asked, vec![CHAIN]);
    assert_eq!(field(&result, "record"), Some("chain"));
    assert_eq!(
        field(&result, "address"),
        Some("0xeFEfeFEfeFeFEFEFEfefeFeFefEfEfEfeFEFEFEf")
    );
}

#[test]
fn the_default_record_comes_before_the_ethereum_address() {
    let (asked, result) = lookup(
        GNOSIS,
        &[(DEFAULT, DEFAULT_ADDRESS), (ETHEREUM, ETHEREUM_ADDRESS)],
    );
    assert_eq!(asked, vec![CHAIN, DEFAULT]);
    assert_eq!(field(&result, "record"), Some("default"));
    assert_eq!(
        field(&result, "address"),
        Some("0xCdCDCdCdcdcdcdCdcDcDCdcDcDCdCdcdCdcDCDcD")
    );
}

/// The user's report: on Gnosis, a name that sets only its Ethereum
/// address sends there.
#[test]
fn only_the_ethereum_address_set_gives_it() {
    let (asked, result) = lookup(GNOSIS, &[(ETHEREUM, ETHEREUM_ADDRESS)]);
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert_eq!(result.get("success"), Some(&JsValue::Bool(true)));
    assert_eq!(field(&result, "record"), Some("ethereum"));
    assert_eq!(
        field(&result, "address"),
        Some("0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB")
    );
    assert_eq!(
        result.get("trust").and_then(|t| field(t, "method")),
        Some("myotis")
    );
}

#[test]
fn nothing_set_is_no_address_after_all_three() {
    let (asked, result) = lookup(GNOSIS, &[]);
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert_eq!(field(&result, "reason"), Some("NO_ADDRESS"));
    assert_eq!(result.get("record"), None);
}

/// A record that isn't an address is an error, not a record to skip: the
/// next one isn't read.
#[test]
fn a_record_that_isnt_an_address_stops_the_lookup() {
    let (asked, result) = lookup(GNOSIS, &[(DEFAULT, "0x0102"), (ETHEREUM, ETHEREUM_ADDRESS)]);
    assert_eq!(asked, vec![CHAIN, DEFAULT]);
    assert_eq!(field(&result, "reason"), Some("RESOLUTION_ERROR"));
    assert_eq!(field(&result, "error"), Some("Invalid EVM address record"));
}

/// Chain 1 is unchanged: Ether's record alone, and no `record` member.
#[test]
fn chain_1_reads_the_ethereum_address_alone() {
    let (asked, result) = lookup(
        1.0,
        &[(DEFAULT, DEFAULT_ADDRESS), (ETHEREUM, ETHEREUM_ADDRESS)],
    );
    assert_eq!(asked, vec![ETHEREUM]);
    assert_eq!(result.get("record"), None);
    assert_eq!(
        field(&result, "address"),
        Some("0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB")
    );
    let (asked, result) = lookup(1.0, &[(DEFAULT, DEFAULT_ADDRESS)]);
    assert_eq!(asked, vec![ETHEREUM]);
    assert_eq!(field(&result, "reason"), Some("NO_ADDRESS"));
}

/// The Universal Resolver's revert for a resolver without
/// `addr(bytes32,uint256)`: `ResolverError` with no data.
fn lacks_multicoin() -> Vec<u8> {
    let mut data = vec![0x95, 0xc0, 0xc7, 0x52];
    data.extend_from_slice(&[0; 31]);
    data.push(0x20);
    data.extend_from_slice(&[0; 32]);
    data
}

/// A resolver from before multicoin records: the chain's and the default
/// read revert, which is no record, and the Ethereum address answers.
#[test]
fn a_resolver_without_multicoin_records_gives_the_ethereum_address() {
    let (asked, outcome) = lookup_outcome(
        GNOSIS,
        &[(ETHEREUM, ETHEREUM_ADDRESS)],
        &[(CHAIN, lacks_multicoin()), (DEFAULT, lacks_multicoin())],
    );
    let result = outcome.expect("a result");
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert_eq!(field(&result, "record"), Some("ethereum"));
    // Any other revert on the chain's read still ends the lookup there.
    let mut other = lacks_multicoin();
    other[67] = 1;
    let (asked, outcome) =
        lookup_outcome(GNOSIS, &[(ETHEREUM, ETHEREUM_ADDRESS)], &[(CHAIN, other)]);
    assert_eq!(asked, vec![CHAIN]);
    assert!(outcome.is_err(), "{outcome:?}");
    // On the Ethereum read, and on chain 1, the same revert is an error.
    let (asked, outcome) = lookup_outcome(
        GNOSIS,
        &[],
        &[
            (CHAIN, lacks_multicoin()),
            (DEFAULT, lacks_multicoin()),
            (ETHEREUM, lacks_multicoin()),
        ],
    );
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert!(outcome.is_err(), "{outcome:?}");
    let (asked, outcome) = lookup_outcome(1.0, &[], &[(ETHEREUM, lacks_multicoin())]);
    assert_eq!(asked, vec![ETHEREUM]);
    assert!(outcome.is_err(), "{outcome:?}");
}

/// Through Myotis, a name with no resolver stops at once, as it does through the quorum and Direct;
/// three empty records take three reads.
#[test]
fn through_myotis_a_name_with_no_resolver_stops_at_once() {
    let (asked, result) = lookup(
        GNOSIS,
        &[
            (CHAIN, NO_RESOLVER),
            (DEFAULT, NO_RESOLVER),
            (ETHEREUM, NO_RESOLVER),
        ],
    );
    assert_eq!(asked, vec![CHAIN]);
    assert_eq!(field(&result, "reason"), Some("NO_ADDRESS"));
    assert_eq!(
        result.get("trust").and_then(|t| field(t, "method")),
        Some("myotis")
    );
    let (asked, result) = lookup(GNOSIS, &[]);
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert_eq!(field(&result, "reason"), Some("NO_ADDRESS"));
    // Chain 1 reads once either way, with the same answer.
    let (asked, no_resolver) = lookup(1.0, &[(ETHEREUM, NO_RESOLVER)]);
    assert_eq!(asked, vec![ETHEREUM]);
    let (_, empty) = lookup(1.0, &[]);
    assert_eq!(no_resolver, empty);
}

/// The quorum: four endpoints, K = 3, M = 2.
const ENDPOINTS: [&str; 4] = [
    "https://a.rpc.example",
    "https://b.rpc.example",
    "https://c.rpc.example",
    "https://d.rpc.example",
];

fn quorum_machine() -> Machine {
    let number = JsValue::Number;
    let config = Config {
        rpc: ENDPOINTS.iter().map(|e| (*e).to_owned()).collect(),
        direct: None,
        order: vec!["quorum".into()],
        prefer_verified: false,
        providers: Default::default(),
        quorum: JsValue::Object(vec![
            ("k".into(), number(3.0)),
            ("m".into(), number(2.0)),
            ("timeoutMs".into(), number(5000.0)),
            ("anchor".into(), JsValue::string("latest")),
            ("anchorTtlMs".into(), number(30000.0)),
        ]),
        myotis_enabled: false,
        myotis_timeout_ms: None,
        prover: None,
        tezos: Vec::new(),
        bounds: fc_naming::session::bounds::Bounds::default(),
    };
    Machine::new(0, config, Box::new(Mulberry32::new(7)))
}

/// The Universal Resolver's two reverts for a resolver without
/// `addr(bytes32,uint256)`, and one that is the resolver's own error.
fn resolver_error(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x95, 0xc0, 0xc7, 0x52];
    out.extend(abi::encode(&[Token::Dynamic(data)]));
    out
}
fn unsupported_profile() -> Vec<u8> {
    let mut out = vec![0x7b, 0x1c, 0x46, 0x1b, 0xf1, 0xcb, 0x7e, 0x06];
    out.extend_from_slice(&[0; 28]);
    out
}
fn boom() -> Vec<u8> {
    // Error("boom")
    let mut error = vec![0x08, 0xc3, 0x79, 0xa0];
    let mut text = [0u8; 32];
    text[..4].copy_from_slice(b"boom");
    error.extend_from_slice(&{
        let mut word = [0u8; 32];
        word[31] = 0x20;
        word
    });
    error.extend_from_slice(&{
        let mut word = [0u8; 32];
        word[31] = 4;
        word
    });
    error.extend_from_slice(&text);
    resolver_error(&error)
}

/// A JSON-RPC answer to `body`'s request: heads, blocks, and the Universal
/// Resolver's answer for each read (`None`: the chain's read, held back).
fn rpc_answer(body: &str) -> (String, Option<String>) {
    let request: serde_json::Value = serde_json::from_str(body).unwrap();
    let id = request["id"].clone();
    let reply = |result: serde_json::Value| {
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
    };
    let method = request["method"].as_str().unwrap().to_owned();
    let answer = match method.as_str() {
        "eth_blockNumber" => Some(reply(serde_json::json!("0x1312d00"))),
        "eth_getBlockByNumber" => {
            let tag = request["params"][0].as_str().unwrap();
            let n = u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap();
            Some(reply(serde_json::json!({
                "number": tag, "hash": format!("0x{n:064x}"), "parentHash": format!("0x{:064x}", n + 1),
                "timestamp": "0x1", "nonce": "0x0000000000000000", "difficulty": "0x0",
                "gasLimit": "0x1", "gasUsed": "0x0", "miner": format!("0x{}", "00".repeat(20)),
                "extraData": "0x", "baseFeePerGas": "0x1", "transactions": [],
            })))
        }
        "eth_call" => {
            let data = request["params"][0]["data"].as_str().unwrap();
            if data.contains("3b3b57de") {
                // The Ethereum address.
                let mut address = [0u8; 20];
                address.copy_from_slice(&hex::decode(&ETHEREUM_ADDRESS[2..]).unwrap());
                let inner = abi::encode(&[Token::Word(abi::word_from_address(&address))]);
                let outer = abi::encode(&[
                    Token::Dynamic(&inner),
                    Token::Word(abi::word_from_address(&[0x22; 20])),
                ]);
                Some(reply(serde_json::json!(format!(
                    "0x{}",
                    hex::encode(outer)
                ))))
            } else if data.contains(&format!("{CHAIN:064x}")) {
                None
            } else {
                // The default record: an old resolver has none either.
                Some(revert_answer(&id, &resolver_error(&[])))
            }
        }
        other => panic!("unscripted {other}"),
    };
    (method, answer)
}

fn revert_answer(id: &serde_json::Value, data: &[u8]) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": id,
        "error": { "code": 3, "message": "execution reverted", "data": format!("0x{}", hex::encode(data)) },
    })
    .to_string()
}

/// Looks the name up on Gnosis through the quorum. The chain's read gets
/// `reverts`, one per leg in the order the legs finish. The calls made, by
/// kind, and the outcome.
fn quorum_lookup(reverts: [Vec<u8>; 3]) -> (Vec<String>, Result<JsValue, Thrown>) {
    let mut machine = quorum_machine();
    let caller = machine.resolve_address("vitalik.eth", GNOSIS);
    let mut calls = Vec::new();
    let mut held: Vec<(u64, serde_json::Value)> = Vec::new();
    let mut answered = 0;
    for _ in 0..64 {
        machine.poll();
        for emitted in machine.take_effects() {
            let Effect::Request {
                id,
                request: Request::Rpc { body, .. },
                ..
            } = emitted.effect
            else {
                continue;
            };
            let (method, answer) = rpc_answer(&body);
            match answer {
                Some(answer) => {
                    if method == "eth_call" {
                        calls.push(if body.contains("3b3b57de") {
                            "ethereum".to_owned()
                        } else {
                            "default".to_owned()
                        });
                    }
                    machine.complete(
                        id,
                        Answer::Rpc {
                            status: 200,
                            body: answer.into_bytes(),
                        },
                    );
                }
                None => {
                    calls.push("chain".to_owned());
                    let request: serde_json::Value = serde_json::from_str(&body).unwrap();
                    held.push((id, request["id"].clone()));
                }
            }
        }
        // The chain's legs finish one at a time, in the order given.
        if held.len() == 3 && answered < 3 {
            let (id, rpc_id) = held[answered].clone();
            let body = revert_answer(&rpc_id, &reverts[answered]).into_bytes();
            machine.complete(id, Answer::Rpc { status: 200, body });
            answered += 1;
        }
        machine.poll();
        if let Some(reply) = machine
            .take_replies()
            .into_iter()
            .find(|r| r.caller == caller)
        {
            return (calls, reply.outcome);
        }
    }
    panic!("no reply; calls {calls:?}");
}

/// Mixed evidence (Codex, #623 round 1): the two endpoints that agree on
/// the chain's negative give the missing-profile revert and the resolver's
/// own error. It is an error, whichever finishes first, and the default and
/// Ethereum records aren't read.
#[test]
fn mixed_reverts_behind_a_negative_stop_in_either_order() {
    for reverts in [
        [resolver_error(&[]), boom(), resolver_error(&[])],
        [boom(), resolver_error(&[]), resolver_error(&[])],
        [unsupported_profile(), boom(), unsupported_profile()],
    ] {
        let (calls, outcome) = quorum_lookup(reverts);
        let result = outcome.expect("a result");
        assert_eq!(
            field(&result, "reason"),
            Some("RESOLUTION_ERROR"),
            "{result:?}"
        );
        assert_eq!(calls, vec!["chain", "chain", "chain"]);
    }
}

/// Both encodings of the missing profile agree with each other: the next
/// record is read.
#[test]
fn the_missing_profiles_two_encodings_agree() {
    for reverts in [
        [resolver_error(&[]), unsupported_profile(), boom()],
        [unsupported_profile(), resolver_error(&[]), boom()],
    ] {
        let (calls, outcome) = quorum_lookup(reverts);
        let result = outcome.expect("a result");
        assert_eq!(field(&result, "record"), Some("ethereum"), "{result:?}");
        assert_eq!(
            calls,
            vec![
                "chain", "chain", "chain", "default", "default", "default", "ethereum", "ethereum",
                "ethereum"
            ]
        );
    }
}
