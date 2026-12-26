//! The machine's sessions through its public API.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_naming::jsjson::JsValue;
use fc_naming::session::ens::{Answer, BlockDisagreement, Config, Request, Verified, VerifiedOp};
use fc_naming::session::exec::Effect;
use fc_naming::session::machine::{CallOptions, Machine};
use fc_naming::session::random::Mulberry32;

mod universal;

fn machine() -> Machine {
    Machine::new(0, machine_config(), Box::new(Mulberry32::new(7)))
}

fn machine_config() -> Config {
    Config {
        rpc: vec!["https://a.rpc.example".into()],
        direct: None,
        order: vec!["quorum".into()],
        prefer_verified: false,
        providers: Default::default(),
        quorum: JsValue::Null,
        myotis_enabled: false,
        myotis_timeout_ms: None,
        prover: None,
        tezos: vec!["https://t1.tez.example".into()],
        bounds: fc_naming::session::bounds::Bounds::default(),
    }
}

/// ENS events (a Myotis transition, `reset: "providers"`) retire ENS
/// sessions' in-flight keys; Tezos has its own table and keeps sharing.
#[test]
fn ens_events_leave_tezos_lookups_shared() {
    let mut machine = machine();
    machine.resolve_tezos("alice.tez");
    machine.poll();
    assert_eq!(machine.running(), 1);
    machine.availability(true);
    machine.invalidate_providers();
    machine.resolve_tezos("alice.tez");
    machine.poll();
    assert_eq!(machine.running(), 1, "the second lookup joined the first");
    // An ENS lookup after the same events starts afresh, as today.
    machine.resolve_content("vitalik.eth");
    machine.poll();
    machine.availability(false);
    machine.resolve_content("vitalik.eth");
    machine.poll();
    assert_eq!(machine.running(), 3);
}

/// Deviation `reply-size` holds for replies made at once too: an invalid
/// address is echoed back, and a huge one would outgrow the frame.
#[test]
fn immediate_replies_obey_the_reply_size() {
    let mut machine = machine();
    let address = "x".repeat(600_000);
    machine.resolve_reverse(&address, 1.0);
    let replies = machine.take_replies();
    assert_eq!(
        replies[0]
            .outcome
            .as_ref()
            .err()
            .map(|e| e.message.as_str()),
        Some("result too large")
    );
}

/// A session needs room for its first caller: none per session admits none.
#[test]
fn zero_callers_per_session_admits_none() {
    let mut config = machine_config();
    config.bounds.callers_per_session = 0;
    let mut machine = Machine::new(0, config, Box::new(Mulberry32::new(7)));
    machine.resolve_content("vitalik.eth");
    let replies = machine.take_replies();
    assert_eq!(
        replies[0].outcome.as_ref().err().and_then(|e| e.code),
        Some("busy")
    );
    assert_eq!(machine.running(), 0);
}

/// Each verified operation's request, with the name it looks up.
fn verified_ops(machine: &mut Machine) -> Vec<(u64, String)> {
    machine.poll();
    machine
        .take_effects()
        .into_iter()
        .filter_map(|emitted| match emitted.effect {
            Effect::Request {
                id,
                request: Request::Verified(VerifiedOp::MyotisCall { to, data }),
                ..
            } => match universal::asked(&to, &data) {
                universal::Asked::Contenthash(name) => Some((id, name)),
                other => panic!("not a content lookup: {other:?}"),
            },
            _ => None,
        })
        .collect()
}

/// `callers_of` names the callers a request serves now (freedom-core
/// #285): those waiting on the session whose attempt made it, in the order
/// they came. One that joins the session is named; one that leaves (a
/// cancel, its own deadline) is not, from its reply on; lookups of other
/// names never share a request; and one no caller waits for names none.
#[test]
fn a_request_serves_the_callers_waiting_on_its_session() {
    let mut config = machine_config();
    config.order = vec!["myotis".into()];
    config.myotis_enabled = true;
    let mut machine = Machine::new(0, config, Box::new(Mulberry32::new(7)));
    machine.availability(true);
    let first = machine.resolve_content("a.eth");
    let ops = verified_ops(&mut machine);
    assert_eq!(ops.len(), 1, "{ops:?}");
    let (a, ref name) = ops[0];
    assert_eq!(name, "a.eth");
    assert_eq!(machine.callers_of(a), vec![first]);
    // A second lookup of the name joins the session; another name has its
    // own.
    let joined = machine.resolve_content_with(
        "a.eth",
        CallOptions {
            attempts_used: 0,
            deadline_ms: Some(1_000),
        },
    );
    let other = machine.resolve_content("b.eth");
    let ops = verified_ops(&mut machine);
    assert_eq!(ops.len(), 1, "{ops:?}");
    let (b, ref name) = ops[0];
    assert_eq!(name, "b.eth");
    assert_eq!(machine.callers_of(a), vec![first, joined]);
    assert_eq!(machine.callers_of(b), vec![other]);
    // The first leaves: the session runs on for the one that joined.
    assert!(machine.cancel(first));
    assert_eq!(machine.callers_of(a), vec![joined]);
    // The one that joined reaches its own deadline: it is answered, and the
    // session, which no caller waits for any more, runs on.
    while machine.fire_next(1_000).is_some() {
        machine.poll();
    }
    machine.poll();
    let replies = machine.take_replies();
    assert!(replies.iter().any(|r| r.caller == joined), "{replies:?}");
    assert!(machine.callers_of(a).is_empty());
    assert_eq!(machine.running(), 2);
    assert_eq!(machine.callers_of(b), vec![other]);
    // A request the machine never made serves nobody.
    assert!(machine.callers_of(a.max(b) + 100).is_empty());
}

/// The RPC endpoints asked so far.
fn rpc_endpoints(machine: &mut Machine) -> Vec<String> {
    machine.poll();
    machine
        .take_effects()
        .into_iter()
        .filter_map(|emitted| match emitted.effect {
            Effect::Request {
                request: Request::Rpc { endpoint, .. },
                ..
            } => Some(endpoint),
            _ => None,
        })
        .collect()
}

/// Main's providers (freedom-browser #1097): the ENS quorum counts each
/// provider once, at its first available endpoint, so its anchor asks no
/// provider twice; with fewer than three providers it is no quorum, and the
/// single-source path, which claims no agreement, takes one endpoint.
#[test]
fn the_ens_quorum_counts_providers_not_endpoints() {
    let config = |rpc: &[(&str, u32)]| {
        let mut config = machine_config();
        config.rpc = rpc.iter().map(|(e, _)| (*e).to_owned()).collect();
        config.providers = rpc.iter().map(|(e, p)| ((*e).to_owned(), *p)).collect();
        config
    };
    let providers = |asked: &[String], rpc: &[(&str, u32)]| {
        let mut seen: Vec<u32> = asked
            .iter()
            .map(|e| rpc.iter().find(|(x, _)| x == e).unwrap().1)
            .collect();
        seen.sort_unstable();
        seen
    };
    let three = [("a1", 0), ("a2", 0), ("a3", 0), ("b", 1), ("c", 2)];
    let mut machine = Machine::new(0, config(&three), Box::new(Mulberry32::new(7)));
    machine.resolve_content("vitalik.eth");
    let asked = rpc_endpoints(&mut machine);
    // The anchor's heads: one endpoint of each provider.
    assert_eq!(providers(&asked, &three), [0, 1, 2], "{asked:?}");

    let two = [("a1", 0), ("a2", 0), ("a3", 0), ("b", 1)];
    let mut machine = Machine::new(0, config(&two), Box::new(Mulberry32::new(7)));
    machine.resolve_content("vitalik.eth");
    let asked = rpc_endpoints(&mut machine);
    assert_eq!(
        asked.len(),
        1,
        "one endpoint's single-source read: {asked:?}"
    );
}

/// A provider regrouping is an ENS change: the generation advances and a
/// running lookup ends (freedom-core #665's review).
#[test]
fn a_provider_regrouping_ends_the_running_lookup() {
    let rpc = [("a", 0), ("b", 1), ("c", 2)];
    let config = |rpc: &[(&str, u32)]| {
        let mut config = machine_config();
        config.rpc = rpc.iter().map(|(e, _)| (*e).to_owned()).collect();
        config.providers = rpc.iter().map(|(e, p)| ((*e).to_owned(), *p)).collect();
        config
    };
    let mut machine = Machine::new(0, config(&rpc), Box::new(Mulberry32::new(7)));
    let before = machine.generations();
    let caller = machine.resolve_content("vitalik.eth");
    assert!(!rpc_endpoints(&mut machine).is_empty());
    let after = machine.configure(config(&[("a", 0), ("b", 0), ("c", 2)]), false);
    assert_ne!(after, before);
    let replies = machine.take_replies();
    let reply = replies
        .iter()
        .find(|r| r.caller == caller)
        .expect("the lookup ended");
    assert!(reply.outcome.is_err(), "{reply:?}");
}

/// Endpoints that name different hashes for the anchor's block: the error
/// says so, also when a later method of the order fails with its own.
/// Endpoints that give no hash don't contradict anyone.
#[test]
fn a_disagreement_about_the_block_is_named() {
    let lookup = |order: &[&str], hashes: [Option<&str>; 4]| {
        let mut config = machine_config();
        config.rpc = ["a", "b", "c", "d"].map(str::to_owned).to_vec();
        config.order = order.iter().map(|m| (*m).to_owned()).collect();
        config.myotis_enabled = true;
        let mut machine = Machine::new(0, config, Box::new(Mulberry32::new(7)));
        machine.availability(true);
        let caller = machine.resolve_content("vitalik.eth");
        for _ in 0..16 {
            machine.poll();
            if let Some(reply) = machine.take_replies().pop() {
                assert_eq!(reply.caller, caller);
                return reply.outcome.expect_err("no answer to agree on");
            }
            for emitted in machine.take_effects() {
                let Effect::Request { id, request, .. } = emitted.effect else {
                    continue;
                };
                machine.complete(id, block_answer(&request, hashes));
            }
        }
        panic!("no reply");
    };
    let split = |largest, answered| {
        Some(BlockDisagreement {
            largest,
            answered,
            needed: 3,
        })
    };
    let two_and_two = [Some("aa"), Some("aa"), Some("bb"), Some("bb")];
    let error = lookup(&["quorum"], two_and_two);
    assert!(error.message.contains("2 of 4 responses, need ≥3"));
    assert_eq!(error.block_disagreement, split(2, 4));
    // Myotis, asked next, fails.
    let error = lookup(&["quorum", "myotis"], two_and_two);
    assert!(error.message.starts_with("verified call failed"));
    assert_eq!(error.block_disagreement, split(2, 4));
    // One hash in both hex cases, and another block's.
    let error = lookup(
        &["quorum"],
        [Some("aa"), Some("aa"), Some("AA"), Some("AA")],
    );
    assert!(error.message.contains("2 of 4 responses, need ≥3"));
    assert_eq!(error.block_disagreement, None);
    // Enough of them agree but for the case: the text's rule fails the
    // anchor, but nobody contradicts that many.
    let error = lookup(
        &["quorum"],
        [Some("aa"), Some("aa"), Some("AA"), Some("bb")],
    );
    assert!(error.message.contains("2 of 4 responses, need ≥3"));
    assert_eq!(error.block_disagreement, None);
    let another = [Some("aa"), Some("aa"), Some("-bb"), Some("-bb")];
    assert_eq!(lookup(&["quorum"], another).block_disagreement, None);
    let another = [Some("aa"), Some("AA"), Some("bb"), Some("-cc")];
    let error = lookup(&["quorum"], another);
    assert_eq!(error.block_disagreement, split(2, 3));
    // Myotis' failure alone, and one hash of the two needed.
    let error = lookup(&["myotis"], two_and_two);
    assert_eq!(error.block_disagreement, None);
    let error = lookup(&["quorum"], [Some("aa"), None, None, None]);
    assert!(error.message.contains("1 of 1 responses, need ≥2"));
    assert_eq!(error.block_disagreement, None);
}

/// Endpoint `a` to `d`'s answer to an anchor's requests: a head, and its
/// block with that endpoint's hash (a `-` before it: the block before), or no
/// block. Myotis fails.
fn block_answer(request: &Request, hashes: [Option<&str>; 4]) -> Answer {
    let Request::Rpc { endpoint, body } = request else {
        return Answer::Verified(Verified::Failure("error".into()));
    };
    let request: serde_json::Value = serde_json::from_str(body).unwrap();
    let hash = hashes[usize::from(endpoint.as_bytes()[0] - b'a')];
    let result = match (request["method"].as_str().unwrap(), hash) {
        ("eth_blockNumber", _) => serde_json::json!("0x1312d00"),
        ("eth_getBlockByNumber", None) => serde_json::Value::Null,
        ("eth_getBlockByNumber", Some(hash)) => serde_json::json!({
            "number": match hash.strip_prefix('-') {
                None => request["params"][0].clone(),
                Some(_) => "0x1312cf7".into(),
            },
            "hash": format!("0x{}", hash.trim_start_matches('-').repeat(32)),
            "parentHash": format!("0x{}", "11".repeat(32)), "timestamp": "0x1",
            "nonce": "0x0000000000000000", "difficulty": "0x0", "gasLimit": "0x1",
            "gasUsed": "0x0", "miner": format!("0x{}", "00".repeat(20)),
            "extraData": "0x", "baseFeePerGas": "0x1", "transactions": [],
        }),
        other => panic!("unscripted {other:?}"),
    };
    let reply = serde_json::json!({ "jsonrpc": "2.0", "id": request["id"], "result": result });
    Answer::Rpc {
        status: 200,
        body: reply.to_string().into_bytes(),
    }
}
