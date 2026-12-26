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
use fc_naming::ur;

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
/// eleventh. What the tenth's callback proves is read like any other's.
#[test]
fn a_lookup_takes_ten_gateway_rounds() {
    let lookup = |rounds: usize, last: Option<Vec<u8>>| {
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
                        let found = || result(&universal::address_record(60, &[0xab; 20]));
                        last.clone().map_or_else(found, revert)
                    }
                }
            };
            Some((0, answer))
        });
        (calls, fetches, outcome)
    };
    let (calls, fetches, outcome) = lookup(10, None);
    assert_eq!((calls, fetches), (11, 10));
    let found = outcome.expect("a result");
    assert_eq!(found.get("success"), Some(&JsValue::Bool(true)));
    let (calls, fetches, outcome) = lookup(11, None);
    assert_eq!((calls, fetches), (11, 10));
    assert_eq!(
        outcome.expect_err("over the limit").message,
        "verified call failed: error"
    );
    for rounds in [9, 10] {
        let (calls, fetches, outcome) = lookup(rounds, Some(universal::no_resolver("vitalik.eth")));
        assert_eq!((calls, fetches), (rounds + 1, rounds));
        let none = outcome.expect("a result");
        assert_eq!(none.get("success"), Some(&JsValue::Bool(false)));
        let reason = none.get("reason").and_then(JsValue::as_str);
        assert_eq!(reason, Some("NO_ADDRESS"));
        let (_, _, outcome) = lookup(rounds, Some(vec![0x12, 0x34, 0x56, 0x78]));
        assert_eq!(outcome.expect_err("a revert").message, "execution reverted");
    }
}

/// An `OffchainLookup` is read as a leg reads it (deviation
/// `verified-lookup`): these two, which ethers' own CCIP-Read refuses, ask
/// their gateway and are called back.
#[test]
fn an_offchain_lookup_is_read_as_a_leg_reads_it() {
    let text = include_str!("../../../vectors/naming.json");
    let mut vectors = serde_json::Deserializer::from_str(text);
    vectors.disable_recursion_limit();
    let vectors: serde_json::Value = serde::Deserialize::deserialize(&mut vectors).unwrap();
    let cases = vectors["offchain_lookup"].as_array().unwrap();
    for id in ["callback-padding", "bad-later-url"] {
        let case = cases.iter().find(|c| c["id"] == id).unwrap();
        assert_eq!(case["builtin"]["error"], "OFFCHAIN_FAULT", "{id}");
        let asks = rpc::hex_string(case["data"].as_str().unwrap()).unwrap();
        // Its first gateway answers, or none that can be read does.
        for answers in [true, false] {
            let mut machine = machine(config());
            let caller = machine.resolve_address("vitalik.eth", 1.0);
            let (mut calls, mut fetches) = (0, 0);
            let (_, outcome) = run(&mut machine, caller, |request| {
                let answer = match request {
                    Request::Gateway { url, .. } => {
                        fetches += 1;
                        assert!(url.starts_with("https://gw.example/"), "{id}: {url}");
                        let status = if answers { 200 } else { 500 };
                        let body = br#"{"data":"0x02"}"#.to_vec();
                        Answer::Gateway { status, body }
                    }
                    _ => {
                        calls += 1;
                        match calls {
                            1 => revert(asks.clone()),
                            _ => result(&universal::address_record(60, &[0xab; 20])),
                        }
                    }
                };
                Some((0, answer))
            });
            assert_eq!((calls, fetches), (1 + usize::from(answers), 1), "{id}");
            let outcome = outcome.map(|found| found.get("success") == Some(&JsValue::Bool(true)));
            let want = match answers {
                true => Ok(true),
                false => Err("verified call failed: error".to_owned()),
            };
            assert_eq!(outcome.map_err(|e| e.message), want, "{id}");
        }
    }
}

/// A revert of the resolver's own, on every kind of lookup and in a callback:
/// where the order ends on it, it is one (as the reference's adapter threw
/// it), not a failure to prove.
#[test]
fn a_lookup_that_reverts_says_so() {
    // `ResolverError(bytes)` with an error of the resolver's.
    let error = [
        &ur::RESOLVER_ERROR[..],
        &abi::encode(&[Token::Dynamic(&[0x12, 0x34, 0x56, 0x78])]),
    ]
    .concat();
    let lookups: [fn(&mut Machine) -> u64; 4] = [
        |m| m.resolve_content("vitalik.eth"),
        |m| m.resolve_address("vitalik.eth", 1.0),
        |m| m.resolve_address("vitalik.eth", 100.0),
        |m| m.resolve_reverse("0xabababababababababababababababababababab", 1.0),
    ];
    for (kind, lookup) in lookups.into_iter().enumerate() {
        for in_callback in [false, true] {
            let mut machine = machine(config());
            let caller = lookup(&mut machine);
            let mut calls = 0;
            let (_, outcome) = run(&mut machine, caller, |request| {
                let answer = match request {
                    Request::Gateway { .. } => Answer::Gateway {
                        status: 200,
                        body: br#"{"data":"0x02"}"#.to_vec(),
                    },
                    _ => {
                        calls += 1;
                        if in_callback && calls == 1 {
                            revert(universal::offchain_lookup(GATEWAY, [0xc0; 4], b"extra"))
                        } else {
                            revert(error.clone())
                        }
                    }
                };
                Some((0, answer))
            });
            assert_eq!(calls, 1 + usize::from(in_callback), "{kind}");
            let message = outcome.expect_err("a revert").message;
            assert_eq!(message, "execution reverted", "{kind}");
        }
    }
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

/// A limit that main sets while a lookup runs counts what Myotis took in it
/// before, too.
#[test]
fn a_limit_set_later_counts_the_time_already_taken() {
    let mut machine = machine(config());
    let caller = machine.resolve_address("vitalik.eth", 100.0);
    let mut calls = 0;
    // The first read, without a limit.
    machine.poll();
    let first: Vec<_> = machine.take_effects().into_iter().collect();
    let [emitted] = first.as_slice() else {
        panic!("one call: {first:?}");
    };
    let Effect::Request { id, request, .. } = &emitted.effect else {
        panic!("not a request: {emitted:?}");
    };
    assert!(matches!(asked(request), Asked::Addr(_, coin) if coin != 60));
    machine.schedule(3000, 0);
    let mut limited = config();
    limited.myotis_timeout_ms = Some(5000);
    machine.configure(limited, false);
    while machine.fire_next(Ms::MAX) != Some(Fired::External(0)) {}
    let Asked::Addr(_, coin) = asked(request) else {
        panic!("not an address");
    };
    machine.complete(*id, result(&universal::address_record(coin, &[])));
    let (at, outcome) = run(&mut machine, caller, |request| {
        calls += 1;
        let Asked::Addr(_, coin) = asked(request) else {
            panic!("not an address");
        };
        Some((3000, result(&universal::address_record(coin, &[]))))
    });
    assert_eq!((calls, at), (1, 5000));
    assert_eq!(
        outcome.expect_err("past the limit").message,
        "verified call failed: timeout"
    );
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

/// Polls, then fires every timer due up to `until`, polling after each.
/// The effects the machine emitted on the way.
fn advance(machine: &mut Machine, until: Ms) -> Vec<Effect<Request>> {
    let mut effects = Vec::new();
    loop {
        machine.poll();
        effects.extend(machine.take_effects().into_iter().map(|e| e.effect));
        match machine.fire_next(until) {
            Some(Fired::Timer) => {}
            Some(Fired::External(token)) => panic!("nothing scheduled: {token}"),
            None => break,
        }
    }
    machine.poll();
    effects.extend(machine.take_effects().into_iter().map(|e| e.effect));
    effects
}

/// The one request among `effects`, and its id.
fn only_request(effects: Vec<Effect<Request>>) -> (u64, Request) {
    let [Effect::Request { id, request, .. }] =
        <[_; 1]>::try_from(effects).unwrap_or_else(|e| panic!("one request: {e:?}"))
    else {
        panic!("not a request");
    };
    (id, request)
}

/// A gateway request's URL.
fn gateway_url(request: &Request) -> &str {
    match request {
        Request::Gateway { url, .. } => url,
        other => panic!("not a gateway: {other:?}"),
    }
}

/// An address lookup whose first proven call reverts with an
/// `OffchainLookup` naming `urls`, its caller's deadline `caller_ms`: the
/// machine as the first gateway is asked, the caller, and that gateway's
/// request id.
fn gateways(config: Config, urls: &[&str], caller_ms: Ms) -> (Machine, u64, u64) {
    let mut machine = machine(config);
    let options = fc_naming::session::machine::CallOptions {
        deadline_ms: Some(caller_ms),
        ..Default::default()
    };
    let caller = machine.resolve_address_with("vitalik.eth", 1.0, options);
    let (id, request) = only_request(advance(&mut machine, 0));
    assert_eq!(asked(&request), Asked::Addr("vitalik.eth".into(), 60));
    let lookup = universal::offchain_lookup_urls(urls, [0xc0; 4], b"extra");
    assert!(machine.complete(id, revert(lookup)));
    let (first, request) = only_request(advance(&mut machine, 0));
    let host = urls[0].split('/').nth(2).unwrap();
    assert!(gateway_url(&request).starts_with(&format!("https://{host}/")));
    (machine, caller, first)
}

/// Answers the gateway `id` with readable data, then the callback with an
/// address: the lookup's outcome, after exactly one proven callback.
fn answered(machine: &mut Machine, caller: u64, id: u64) -> Result<JsValue, Thrown> {
    let now = machine.now();
    let body = br#"{"data":"0x02"}"#.to_vec();
    assert!(machine.complete(id, Answer::Gateway { status: 200, body }));
    let (callback, request) = only_request(advance(machine, now));
    let Request::Verified(VerifiedOp::MyotisCall { to, data }) = &request else {
        panic!("not a proven call: {request:?}");
    };
    assert_eq!((*to, &data[..4]), (ur::UNIVERSAL_RESOLVER, &[0xc0; 4][..]));
    assert!(machine.complete(
        callback,
        result(&universal::address_record(60, &[0xab; 20]))
    ));
    let effects = advance(machine, now);
    assert!(effects.is_empty(), "nothing more asked: {effects:?}");
    let reply = machine
        .take_replies()
        .into_iter()
        .find(|r| r.caller == caller);
    reply.expect("a reply").outcome
}

const STALLS: &str = "https://stalls.example/{sender}/{data}.json";
const ANSWERS: &str = "https://answers.example/{sender}/{data}.json";

/// Each gateway has 15 s, as in the reference's `ccipReadFetch`: a silent
/// one is cancelled then, and not before, and the next is asked at once.
/// Its answer is called back once.
#[test]
fn a_silent_gateway_has_fifteen_seconds() {
    // The session's and the caller's time are well past 15 s.
    assert!(config().bounds.deadline_ms > 30_000);
    let (mut machine, caller, first) = gateways(config(), &[STALLS, ANSWERS], 60_000);
    let asked_at = machine.now();
    let effects = advance(&mut machine, asked_at + 14_999);
    assert!(effects.is_empty(), "nothing yet: {effects:?}");
    let effects = advance(&mut machine, asked_at + 15_000);
    let [
        Effect::Cancel { id, .. },
        Effect::Request {
            id: second,
            request,
            ..
        },
    ] = <[_; 2]>::try_from(effects).unwrap_or_else(|e| panic!("a cancel, then a request: {e:?}"))
    else {
        panic!("a cancel, then a request");
    };
    assert_eq!(id, first);
    assert!(gateway_url(&request).starts_with("https://answers.example/"));
    let found = answered(&mut machine, caller, second).expect("a result");
    assert_eq!(found.get("success"), Some(&JsValue::Bool(true)));
}

/// The session's deadline ends the gateway loop: the gateway asked is
/// cancelled, and no later one is.
#[test]
fn the_session_deadline_ends_the_gateways() {
    let mut config = config();
    config.bounds.deadline_ms = 20_000;
    let third = "https://third.example/{sender}/{data}.json";
    // The caller would wait longer: only the session ends it.
    let (mut machine, caller, first) = gateways(config, &[STALLS, ANSWERS, third], 60_000);
    let effects = advance(&mut machine, 15_000);
    let [
        Effect::Cancel { id, .. },
        Effect::Request {
            id: second,
            request,
            ..
        },
    ] = <[_; 2]>::try_from(effects).unwrap_or_else(|e| panic!("a cancel, then a request: {e:?}"))
    else {
        panic!("a cancel, then a request");
    };
    assert_eq!(id, first);
    assert!(gateway_url(&request).starts_with("https://answers.example/"));
    let effects = advance(&mut machine, 19_999);
    assert!(effects.is_empty(), "nothing yet: {effects:?}");
    let effects = advance(&mut machine, 20_000);
    assert!(
        matches!(effects.as_slice(), [Effect::Cancel { id, .. }] if *id == second),
        "the second cancelled, nothing asked: {effects:?}"
    );
    let reply = machine
        .take_replies()
        .into_iter()
        .find(|r| r.caller == caller);
    assert_eq!(
        reply.expect("a reply").outcome.unwrap_err().code,
        Some("deadline")
    );
    // Nothing is asked after it, ever.
    let effects = advance(&mut machine, 120_000);
    assert!(effects.is_empty(), "nothing more: {effects:?}");
}

/// Main's refusal of an onion gateway (its onion gate, while Tor's route
/// isn't on the session) moves on to the next, clearnet, one at once.
#[test]
fn a_refused_onion_gateway_moves_on_to_the_next() {
    let onion = "https://ccipgatewayprobe.onion/{sender}/{data}.json";
    let (mut machine, caller, first) = gateways(config(), &[onion, ANSWERS], 60_000);
    let asked_at = machine.now();
    assert!(machine.complete(first, Answer::Failed(rpc::Transport::Refused)));
    let (second, request) = only_request(advance(&mut machine, asked_at));
    assert!(gateway_url(&request).starts_with("https://answers.example/"));
    assert_eq!(machine.now(), asked_at);
    let found = answered(&mut machine, caller, second).expect("a result");
    assert_eq!(found.get("success"), Some(&JsValue::Bool(true)));
}
