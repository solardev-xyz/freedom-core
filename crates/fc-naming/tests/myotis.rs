//! A name lookup through Myotis (design 0004, Verified methods): the core
//! asks for one proven call at a time. The replay vectors hold what the
//! recorded lookups do; these are the bounds none of them reaches.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_naming::jsjson::JsValue;
use fc_naming::session::ens::{Answer, Config, Request, Thrown, Verified, VerifiedOp};
use fc_naming::session::exec::{Effect, Fired, Ms};
use fc_naming::session::machine::Machine;
use fc_naming::session::random::Mulberry32;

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
    let hex = JsValue::string(format!("0x{}", hex::encode(data)));
    Answer::Verified(Verified::Result(JsValue::Object(vec![(
        "resultHex".into(),
        hex,
    )])))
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
