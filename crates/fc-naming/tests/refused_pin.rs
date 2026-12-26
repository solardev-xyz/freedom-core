//! A node that refuses the block-hash pin (freedom-browser#1543) fails its
//! leg; it is no `NO_CONTENTHASH` vote. In the failing e2e-live runs every
//! first wave was one answer, cloudflare-eth.com refusing the pin, and an
//! endpoint that was rate-limited or forbade `eth_call`. Counted as a
//! not-found, the refusal conflicted with the answer and the name was
//! blocked; as an endpoint failure the wave escalates instead, and the
//! second wave verifies the answer.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_naming::abi::{self, Token};
use fc_naming::jsjson::JsValue;
use fc_naming::session::ens::{Answer, Config, Request, Thrown};
use fc_naming::session::exec::Effect;
use fc_naming::session::machine::Machine;
use fc_naming::session::random::Random;

/// Five endpoints, K = 3, M = 2: the first wave asks a, b and c.
const ENDPOINTS: [&str; 5] = [
    "https://a.rpc.example",
    "https://b.rpc.example",
    "https://c.rpc.example",
    "https://d.rpc.example",
    "https://e.rpc.example",
];

/// A shuffle that keeps the configured order: Fisher–Yates swaps index
/// `i` with `floor(r × (i + 1))`, which is `i` itself for `r` just below 1.
struct KeepOrder;

impl Random for KeepOrder {
    fn next_f64(&mut self) -> f64 {
        0.999_999
    }
}

fn machine() -> Machine {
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
    Machine::new(0, config, Box::new(KeepOrder))
}

/// The Universal Resolver's answer for an IPFS contenthash.
fn content_answer() -> String {
    let contenthash =
        hex::decode("e3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f")
            .unwrap();
    let inner = abi::encode(&[Token::Dynamic(&contenthash)]);
    let outer = abi::encode(&[
        Token::Dynamic(&inner),
        Token::Word(abi::word_from_address(&[0x22; 20])),
    ]);
    format!("0x{}", hex::encode(outer))
}

/// How an endpoint answers the Universal Resolver's call. An endpoint the
/// script doesn't name answers with the content.
enum Call {
    /// A JSON-RPC `error` member.
    Error(serde_json::Value),
    /// HTTP 403: an endpoint that forbids `eth_call`.
    Forbidden,
}

/// cloudflare-eth.com's refusal of the pin from b, and c forbidding
/// `eth_call`: #1543's first wave.
fn refused_by_b(error: serde_json::Value) -> Vec<(&'static str, Call)> {
    vec![
        ("https://b.rpc.example", Call::Error(error)),
        ("https://c.rpc.example", Call::Forbidden),
    ]
}

/// An endpoint's answer to `body`: heads and blocks alike everywhere; the
/// Universal Resolver's call as `script` says.
fn answer(endpoint: &str, body: &str, script: &[(&str, Call)]) -> (u16, String) {
    let request: serde_json::Value = serde_json::from_str(body).unwrap();
    let id = request["id"].clone();
    let reply = |result: serde_json::Value| {
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
    };
    match request["method"].as_str().unwrap() {
        "eth_blockNumber" => (200, reply(serde_json::json!("0x1312d00"))),
        "eth_getBlockByNumber" => {
            let tag = request["params"][0].as_str().unwrap();
            let n = u64::from_str_radix(tag.trim_start_matches("0x"), 16).unwrap();
            (
                200,
                reply(serde_json::json!({
                    "number": tag, "hash": format!("0x{n:064x}"), "parentHash": format!("0x{:064x}", n + 1),
                    "timestamp": "0x1", "nonce": "0x0000000000000000", "difficulty": "0x0",
                    "gasLimit": "0x1", "gasUsed": "0x0", "miner": format!("0x{}", "00".repeat(20)),
                    "extraData": "0x", "baseFeePerGas": "0x1", "transactions": [],
                })),
            )
        }
        "eth_call" => match script.iter().find(|(e, _)| *e == endpoint) {
            Some((_, Call::Error(error))) => (
                200,
                serde_json::json!({ "jsonrpc": "2.0", "id": id, "error": error }).to_string(),
            ),
            Some((_, Call::Forbidden)) => (403, "Forbidden".to_owned()),
            None => (200, reply(serde_json::json!(content_answer()))),
        },
        other => panic!("unscripted {other}"),
    }
}

/// Looks `name` up with the endpoints answering as `script` says: the
/// outcome and the endpoints whose `eth_call` was asked, in order.
fn lookup(name: &str, script: &[(&str, Call)]) -> (Result<JsValue, Thrown>, Vec<String>) {
    let mut machine = machine();
    let caller = machine.resolve_content(name);
    let mut called = Vec::new();
    for _ in 0..64 {
        machine.poll();
        for emitted in machine.take_effects() {
            let Effect::Request {
                id,
                request: Request::Rpc { endpoint, body },
                ..
            } = emitted.effect
            else {
                continue;
            };
            if body.contains("eth_call") {
                called.push(endpoint.clone());
            }
            let (status, body) = answer(&endpoint, &body, script);
            machine.complete(
                id,
                Answer::Rpc {
                    status,
                    body: body.into_bytes(),
                },
            );
        }
        machine.poll();
        if let Some(reply) = machine
            .take_replies()
            .into_iter()
            .find(|r| r.caller == caller)
        {
            return (reply.outcome, called);
        }
    }
    panic!("no reply; eth_call asked of {called:?}");
}

fn field<'a>(value: &'a JsValue, path: &[&str]) -> Option<&'a JsValue> {
    path.iter().try_fold(value, |v, key| v.get(key))
}

/// The content, verified by the second wave alone (d and e), after the
/// first wave asked a, b and c.
fn assert_verified_by_the_second_wave(
    label: &str,
    outcome: Result<JsValue, Thrown>,
    called: &[String],
) {
    let result = outcome.unwrap_or_else(|e| panic!("{label}: {e:?}"));
    for (path, expected) in [
        (&["type"][..], "ok"),
        (
            &["uri"][..],
            "ipfs://QmW81r84Aihiqqi2Jw6nM1LnpeMfRCenRxtjwHNkXVkZYa",
        ),
        (&["trust", "level"][..], "verified"),
    ] {
        assert_eq!(
            field(&result, path).and_then(JsValue::as_str),
            Some(expected),
            "{label}: {}",
            result.stringify()
        );
    }
    // The second wave verifies on its own, so it replaces the first.
    let queried: Vec<&str> = field(&result, &["trust", "queried"])
        .and_then(JsValue::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| e.get("ref").and_then(JsValue::as_str))
        .collect();
    assert_eq!(
        queried,
        ["https://d.rpc.example", "https://e.rpc.example"],
        "{label}"
    );
    // The first wave, then the escalation to the two left.
    assert_eq!(called, ENDPOINTS, "{label}");
}

#[test]
fn one_answer_a_refused_pin_and_an_error_escalate_to_verified() {
    for refusal in [
        // The hash tag the legs send.
        "invalid argument 0: hex string without 0x prefix",
        // An EIP-1898 block hash.
        "block 862109d350b0a15b1ada6420dc414a271e8af62e8ce00935e756ed30dafb77a1 not found",
    ] {
        let error = serde_json::json!({ "code": -32000, "message": refusal });
        let (outcome, called) = lookup("refused-pin.eth", &refused_by_b(error));
        assert_verified_by_the_second_wave(refusal, outcome, &called);
    }
}

/// The message is read as `String(rpcError.message || '')` reads it: two
/// refusals inside arrays are no agreed not-found (Codex, #693).
#[test]
fn two_refusals_in_array_messages_cast_no_vote() {
    let refusal = serde_json::json!({ "code": -32000, "message": ["block a not found"] });
    let script = [
        ("https://a.rpc.example", Call::Error(refusal.clone())),
        ("https://b.rpc.example", Call::Error(refusal)),
        ("https://c.rpc.example", Call::Forbidden),
    ];
    let (outcome, called) = lookup("refused-pin.eth", &script);
    assert_verified_by_the_second_wave("array messages", outcome, &called);
}

/// Revert data with `0X` keeps the endpoint's dissent, as with `0x`: the
/// wave is a conflict and doesn't escalate (Codex, #693).
#[test]
fn a_revert_with_either_prefix_keeps_its_dissent() {
    for (code, message) in [
        (-32602, "invalid params"),
        (-32000, "invalid argument 0: hex string without 0x prefix"),
        (-32000, "block 862109d350b0a15b not found"),
    ] {
        for data in ["0x08c379a0", "0X08c379a0", "Reverted 0X08c379a0"] {
            let label = format!("{code} {message:?} {data:?}");
            let error = serde_json::json!({ "code": code, "message": message, "data": data });
            let (outcome, called) = lookup("refused-pin.eth", &refused_by_b(error));
            let result = outcome.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert_eq!(
                field(&result, &["type"]).and_then(JsValue::as_str),
                Some("conflict"),
                "{label}: {}",
                result.stringify()
            );
            assert_eq!(called, &ENDPOINTS[..3], "{label}");
        }
    }
}
