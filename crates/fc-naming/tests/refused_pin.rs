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

/// An endpoint's answer to `body`: heads and blocks alike everywhere; the
/// Universal Resolver's call answered, refused (b) or forbidden (c).
fn answer(endpoint: &str, body: &str, refusal: &str) -> (u16, String) {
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
        "eth_call" => match endpoint {
            // cloudflare-eth.com's refusal of the pin.
            "https://b.rpc.example" => (
                200,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32000, "message": refusal },
                })
                .to_string(),
            ),
            // An endpoint that forbids eth_call.
            "https://c.rpc.example" => (403, "Forbidden".to_owned()),
            _ => (200, reply(serde_json::json!(content_answer()))),
        },
        other => panic!("unscripted {other}"),
    }
}

/// Looks `name` up with b refusing the pin with `refusal`: the outcome and
/// the endpoints whose `eth_call` was asked, in order.
fn lookup(name: &str, refusal: &str) -> (Result<JsValue, Thrown>, Vec<String>) {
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
            let (status, body) = answer(&endpoint, &body, refusal);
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

#[test]
fn one_answer_a_refused_pin_and_an_error_escalate_to_verified() {
    for refusal in [
        // The hash tag the legs send.
        "invalid argument 0: hex string without 0x prefix",
        // An EIP-1898 block hash.
        "block 862109d350b0a15b1ada6420dc414a271e8af62e8ce00935e756ed30dafb77a1 not found",
    ] {
        let (outcome, called) = lookup("refused-pin.eth", refusal);
        let result = outcome.unwrap_or_else(|e| panic!("{refusal}: {e:?}"));
        assert_eq!(
            field(&result, &["type"]).and_then(JsValue::as_str),
            Some("ok"),
            "{refusal}: {}",
            result.stringify()
        );
        assert_eq!(
            field(&result, &["uri"]).and_then(JsValue::as_str),
            Some("ipfs://QmW81r84Aihiqqi2Jw6nM1LnpeMfRCenRxtjwHNkXVkZYa"),
            "{refusal}: {}",
            result.stringify()
        );
        assert_eq!(
            field(&result, &["trust", "level"]).and_then(JsValue::as_str),
            Some("verified"),
            "{refusal}: {}",
            result.stringify()
        );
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
            "{refusal}"
        );
        // The first wave, then the escalation to the two left.
        assert_eq!(called, ENDPOINTS, "{refusal}");
    }
}
