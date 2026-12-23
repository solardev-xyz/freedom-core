//! A name lookup through Myotis (design 0004, Verified methods): the core
//! asks for one proven call at a time. The replay vectors hold what the
//! recorded lookups do; these are the bounds none of them reaches.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_naming::abi::{self, Token};
use fc_naming::jsjson::JsValue;
use fc_naming::session::ens::{Answer, Config, Direct, Request, Thrown, Verified, VerifiedOp};
use fc_naming::session::exec::{Effect, Fired, Ms};
use fc_naming::session::machine::Machine;
use fc_naming::session::random::Mulberry32;
use fc_naming::session::rpc;

mod universal;
use universal::Asked;

fn config() -> Config {
    Config {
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
    }
}

fn machine(config: Config) -> Machine {
    let mut machine = Machine::new(0, config, Box::new(Mulberry32::new(7)));
    machine.availability(true);
    machine
}

fn result(data: &[u8]) -> Answer {
    let hex = JsValue::string(rpc::hex(data));
    let fields = vec![("resultHex".into(), hex)];
    Answer::Verified(Verified::Result(JsValue::Object(fields)))
}

fn revert(data: Vec<u8>) -> Answer {
    Answer::Verified(Verified::Revert(data))
}

/// Runs `caller`'s lookup. `main` answers each request, and says how long it
/// takes; without an answer it never does. The outcome, and when it came.
fn run(
    machine: &mut Machine,
    caller: u64,
    mut main: impl FnMut(&Request) -> Option<(Ms, Answer)>,
) -> (Ms, Result<JsValue, Thrown>) {
    let mut coming = Vec::new();
    for _ in 0..256 {
        machine.poll();
        if let Some(reply) = machine
            .take_replies()
            .into_iter()
            .find(|r| r.caller == caller)
        {
            return (machine.now(), reply.outcome);
        }
        for emitted in machine.take_effects() {
            if let Effect::Request { id, request, .. } = emitted.effect
                && let Some((after, answer)) = main(&request)
            {
                machine.schedule(machine.now() + after, coming.len() as u64);
                coming.push(Some((id, answer)));
            }
        }
        if let Some(Fired::External(token)) = machine.fire_next(Ms::MAX) {
            let (id, answer) = coming[usize::try_from(token).unwrap()].take().unwrap();
            machine.complete(id, answer);
        }
    }
    panic!("no reply");
}

fn asked(request: &Request) -> Asked {
    match request {
        Request::Verified(VerifiedOp::MyotisCall { to, data }) => universal::asked(to, data),
        other => panic!("not a proven call: {other:?}"),
    }
}

const GATEWAY: &str = "https://gateway.example/{sender}/{data}.json";

/// Ten gateway rounds, as a leg has (deviation `verified-lookup`), and no
/// eleventh.
#[test]
fn a_lookup_takes_ten_gateway_rounds() {
    let lookup = |rounds: usize| {
        let mut machine = machine(config());
        let caller = machine.resolve_address("vitalik.eth", 1.0);
        let (mut calls, mut fetches) = (0, 0);
        let (_, outcome) = run(&mut machine, caller, |request| {
            let answer = match request {
                Request::Gateway { .. } => {
                    fetches += 1;
                    Answer::Gateway {
                        status: 200,
                        body: br#"{"data":"0x02"}"#.to_vec(),
                    }
                }
                _ => {
                    calls += 1;
                    if calls <= rounds {
                        revert(universal::offchain_lookup(GATEWAY, [0xc0; 4], b"extra"))
                    } else {
                        result(&universal::address_record(60, &[0xab; 20]))
                    }
                }
            };
            Some((0, answer))
        });
        (calls, fetches, outcome)
    };
    let (calls, fetches, outcome) = lookup(10);
    assert_eq!((calls, fetches), (11, 10));
    let found = outcome.expect("a result");
    assert_eq!(found.get("success"), Some(&JsValue::Bool(true)));
    let (calls, fetches, outcome) = lookup(11);
    assert_eq!((calls, fetches), (11, 10));
    assert_eq!(
        outcome.expect_err("over the limit").message,
        "verified call failed: error"
    );
}

/// A NameNFT call that Myotis proves reverted says so (deviation
/// `verified-lookup`).
#[test]
fn a_reverted_namenft_call_is_a_revert() {
    let mut machine = machine(config());
    let caller = machine.resolve_address("alice.wei", 1.0);
    let (_, outcome) = run(&mut machine, caller, |request| {
        assert_eq!(asked(request), Asked::NameNft);
        Some((0, revert(vec![0x01])))
    });
    assert_eq!(outcome.expect_err("a revert").message, "execution reverted");
}

/// The time Myotis may take holds for all the reads of a lookup: here an
/// address's three records on Gnosis, 3 s each.
#[test]
fn the_time_limit_holds_for_the_whole_lookup() {
    let lookup = |limit: Option<Ms>, reverse: bool| {
        let mut config = config();
        config.myotis_timeout_ms = limit;
        let mut machine = machine(config);
        let caller = if reverse {
            machine.resolve_reverse("0xabababababababababababababababababababab", 1.0)
        } else {
            machine.resolve_address("vitalik.eth", 100.0)
        };
        let mut calls = 0;
        let (at, outcome) = run(&mut machine, caller, |request| {
            calls += 1;
            let data = match asked(request) {
                Asked::Addr(_, 60) => universal::address_record(60, &[0xab; 20]),
                Asked::Addr(_, coin) => universal::address_record(coin, &[]),
                Asked::Reverse(..) => universal::primary_name(""),
                Asked::NameNft => abi::encode(&[Token::Dynamic(&[])]),
                Asked::Contenthash(_) => panic!("a content lookup"),
            };
            Some((3000, result(&data)))
        });
        (calls, at, outcome.map(|_| ()).map_err(|e| e.message))
    };
    let timeout = || Err("verified call failed: timeout".to_owned());
    assert_eq!(lookup(None, false), (3, 9000, Ok(())));
    assert_eq!(lookup(Some(9001), false), (3, 9000, Ok(())));
    assert_eq!(lookup(Some(5000), false), (2, 5000, timeout()));
    // An address's names: the ENS reverse, then WNS and GNS.
    assert_eq!(lookup(None, true), (3, 9000, Ok(())));
    assert_eq!(lookup(Some(5000), true), (2, 5000, timeout()));
}

/// Once Myotis has used its time up, the next method answers the lookup's
/// other reads at once. Another lookup has the whole time again.
#[test]
fn past_the_time_limit_the_order_goes_on() {
    let mut config = config();
    config.order.push("direct".into());
    config.direct = Some(Direct {
        endpoint: "https://a.rpc.example".into(),
        user_configured: true,
    });
    config.myotis_timeout_ms = Some(5000);
    let mut machine = machine(config);
    for (name, at) in [("vitalik.eth", 5000), ("nick.eth", 10_000)] {
        let caller = machine.resolve_address(name, 100.0);
        let mut proven = 0;
        let (settled, outcome) = run(&mut machine, caller, |request| match request {
            Request::Rpc { body, .. } => Some((0, rpc_answer(body))),
            _ => {
                proven += 1;
                None
            }
        });
        let found = outcome.expect("a result");
        assert_eq!((proven, settled), (1, at));
        let member = |of: &JsValue, key| of.get(key).and_then(|v| v.as_str().map(str::to_owned));
        assert_eq!(member(&found, "record").as_deref(), Some("ethereum"));
        let level = member(found.get("trust").unwrap(), "level");
        assert_eq!(level.as_deref(), Some("user-configured"));
    }
}

/// An endpoint's answer, for a name with an Ethereum address alone.
fn rpc_answer(body: &str) -> Answer {
    let request: serde_json::Value = serde_json::from_str(body).unwrap();
    let result = match request["method"].as_str().unwrap() {
        "eth_blockNumber" => serde_json::json!("0x1312d00"),
        "eth_getBlockByNumber" => serde_json::json!({
            "number": request["params"][0], "hash": format!("0x{:064x}", 1),
            "parentHash": format!("0x{:064x}", 2), "timestamp": "0x1",
            "nonce": "0x0000000000000000", "difficulty": "0x0", "gasLimit": "0x1",
            "gasUsed": "0x0", "miner": format!("0x{}", "00".repeat(20)),
            "extraData": "0x", "baseFeePerGas": "0x1", "transactions": [],
        }),
        "eth_call" => {
            let call = &request["params"][0];
            let bytes = |key: &str| rpc::hex_string(call[key].as_str().unwrap()).unwrap();
            let to = bytes("to").try_into().unwrap();
            let data = match universal::asked(&to, &bytes("data")) {
                Asked::Addr(_, 60) => universal::address_record(60, &[0xab; 20]),
                Asked::Addr(_, coin) => universal::address_record(coin, &[]),
                other => panic!("unscripted {other:?}"),
            };
            rpc::hex(&data).into()
        }
        other => panic!("unscripted {other}"),
    };
    let reply = serde_json::json!({ "jsonrpc": "2.0", "id": request["id"], "result": result });
    Answer::Rpc {
        status: 200,
        body: reply.to_string().into_bytes(),
    }
}
