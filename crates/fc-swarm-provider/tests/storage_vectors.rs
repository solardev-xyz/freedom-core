//! The storage extension's reads against vectors/swarm.json's `methods`
//! (freedom-browser main's #1416, with #1444's stored bytes):
//! `getStorageOwner` and `getStorageStatus`, each case's steps as main's
//! dispatcher handed them to the service, and the dispatcher's own answers
//! for them (no storage grant and a rejected prompt, not connected, a
//! keyless page), which never reach the core.
//!
//! **The world:** the case's grants (the storage grant, and each site's
//! batch claims as `getStorageBatches` reads them), main's grant writes
//! before the hand-off applied, then `at_execute`; the vault's Bee wallet,
//! keys.json's test key, `None` while the case's vault is locked; and the
//! node over the case's `node`, with its rules' world changes (the name
//! moved) as their requests arrive.
//!
//! **What is checked,** each step: the answer (the case's `core` where a
//! deviation changes it), the core's calls against the step's honest
//! scenario in `vectors/swarm-grammar.json` and its row's forms and
//! counts, each call's charge, and that no store is written. A stopped
//! node has no scenario (the reference made no request): every call the
//! core asks is answered `stopped`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;

use common::*;
use fc_json::JsString;
use fc_json::index::{Index, Kind};
use fc_swarm_provider::machine::{Call, Form, Outcome};

const METHODS: [&str; 2] = ["swarm_getStorageOwner", "swarm_getStorageStatus"];

fn row_of(method: &str) -> &'static str {
    match method {
        "swarm_getStorageOwner" => "getStorageOwner",
        "swarm_getStorageStatus" => "getStorageStatus",
        other => panic!("{other}"),
    }
}

#[test]
fn storage_reads() {
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let grammar_text = text_of("swarm-grammar.json");
    let grammar_index = Index::new(&grammar_text).unwrap();
    let grammar = grammar_index.root();
    let keys_text = text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = keys(&keys_index);
    let bee = fc_evm::address_of(keys.of("bee"));
    let scenarios = scenarios(grammar);

    let (mut played, mut main_answered, mut stopped) = (0usize, 0usize, 0usize);
    let mut scenarios_used = BTreeSet::new();
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        let steps: Vec<_> = get(case, "steps").children().collect();
        let ours = steps.iter().all(|s| {
            s.get("method")
                .is_some_and(|m| METHODS.contains(&string(m).as_str()))
        });
        if !ours {
            assert!(
                !steps.iter().any(|s| s
                    .get("method")
                    .is_some_and(|m| METHODS.contains(&string(m).as_str()))),
                "{id}: a case that mixes in another method"
            );
            continue;
        }
        let mut world = TestWorld::of(case);
        world.bee_wallet = (!get(case, "vault").is_str("locked")).then_some(bee);
        let node = Node::of(case, &keys);
        let origin = js(get(case, "origin"));
        let deviation = case.get("deviation").map(string);
        let want = match &deviation {
            Some(d) => shared_answer(d, get(case, "core"))
                .unwrap_or_else(|| panic!("{id}: a deviation this test doesn't answer: {d}")),
            None => {
                assert!(case.get("core").is_none(), "{id}");
                Want::Reference
            }
        };
        for (k, step) in steps.iter().enumerate() {
            let sid = if steps.len() > 1 {
                format!("{id}/{k}")
            } else {
                id.clone()
            };
            let Some(handoff) = handoff(*step, &origin, &mut world) else {
                // Main answered: the core never sees the request.
                assert_eq!(get(*step, "requests").children().count(), 0, "{sid}");
                main_answered += 1;
                continue;
            };
            if let Some(change) = case.get("at_execute") {
                world.change(&handoff.key, change);
            }
            let call = Call {
                method: handoff.method.clone(),
                params: handoff.params.clone(),
                key: handoff.key.clone(),
                approval: None,
            };
            let ran = run(&mut world, &node, &call);
            played += 1;
            check_outcome(&sid, want, k + 1 == steps.len(), case, *step, &ran.outcome);

            let name = handoff.name.unwrap();
            let row = row_of(&name);
            check_row_shape(&sid, grammar, row, &ran);
            for logged in &ran.calls {
                assert_eq!(
                    logged.charge,
                    fc_swarm_provider::machine::whole_charge(logged.call.form),
                    "{sid}"
                );
                assert!(
                    logged.call.headers.is_empty(),
                    "{sid}: no header of its own"
                );
                assert!(logged.call.body.is_none(), "{sid}");
            }
            if node.stopped {
                // No node to dial: every call main is asked fails `stopped`,
                // and the reference made none.
                assert_eq!(get(*step, "requests").children().count(), 0, "{sid}");
                assert!(!scenarios.contains_key(&sid), "{sid}");
                stopped += 1;
                continue;
            }
            match scenarios.get(&sid) {
                Some(scenario) => {
                    assert!(get(*scenario, "row").is_str(row), "{sid}");
                    check_scenario(&sid, *scenario, &ran, false);
                    scenarios_used.insert(sid.clone());
                }
                None => assert!(ran.calls.is_empty(), "{sid}: calls, and no honest scenario"),
            }
        }
        // No store written.
        let after = get(case, "after");
        assert!(
            after.get("feeds").is_none_or(|f| f.kind() == Kind::Null),
            "{id}"
        );
        assert_eq!(get(after, "history").children().count(), 0, "{id}");
    }
    // Every honest scenario of these rows is one a step played.
    for (sid, scenario) in &scenarios {
        let row = string(get(*scenario, "row"));
        if ["getStorageOwner", "getStorageStatus"].contains(&row.as_str()) {
            assert!(
                scenarios_used.contains(sid),
                "{sid}: an honest scenario no step played"
            );
        }
    }
    assert_eq!((played, main_answered, stopped), (49, 6, 2));
    assert_eq!(scenarios_used.len(), 43);
}

/// The status's two reads, in the order the reference's answer comes in:
/// the batches, then the node's address, only once the vault gave the Bee
/// wallet's. A locked vault reads the batches alone.
#[test]
fn the_status_reads_the_batches_then_the_owner() {
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let keys_text = text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = keys(&keys_index);
    let bee = fc_evm::address_of(keys.of("bee"));
    for (id, forms) in [
        (
            "storage-status-batches",
            vec![Form::Stamps, Form::Addresses],
        ),
        ("storage-status-locked", vec![Form::Stamps]),
        ("storage-status-stamps-500", vec![Form::Stamps]),
    ] {
        let case = get(index.root(), "methods")
            .children()
            .find(|c| get(*c, "id").is_str(id))
            .unwrap();
        let mut world = TestWorld::of(case);
        world.bee_wallet = (!get(case, "vault").is_str("locked")).then_some(bee);
        let node = Node::of(case, &keys);
        let call = Call {
            method: fc_swarm_provider::value::Value::str("swarm_getStorageStatus"),
            params: fc_swarm_provider::value::Value::Undefined,
            key: js(get(case, "origin")),
            approval: None,
        };
        let ran = run(&mut world, &node, &call);
        let got: Vec<Form> = ran.calls.iter().map(|l| l.call.form).collect();
        assert_eq!(got, forms, "{id}");
        assert!(
            matches!(ran.outcome, Outcome::Result(_) | Outcome::Error(_)),
            "{id}"
        );
    }
}

/// Main's answers to a description's asks: the site's turn at once, the
/// vault's Bee wallet, the node over the case's world, and each chain read
/// from the reads the reference made, in order, held to them (chain 100,
/// the contract, the call data).
fn describe(
    world: &mut TestWorld,
    node: &Node,
    call: &Call,
    chain: &[fc_json::index::Value<'_, '_>],
) -> (Outcome, Vec<Logged>, usize) {
    use fc_swarm_provider::machine::{ChainAnswer, Effect, Event, Need, Request};
    let mut request = Request::describe(call, world);
    let mut queue: std::collections::VecDeque<Effect> = request.take_effects().into();
    let mut calls = Vec::new();
    let mut reads = 0usize;
    while request.outcome().is_none() {
        let Some(Effect::Ask(ask)) = queue.pop_front() else {
            continue;
        };
        let event = match ask.need {
            Need::StorageTurn(_) => Event::Locked,
            Need::Owner(fc_swarm_provider::machine::SignKey::BeeWallet) => {
                Event::Owner(Ok(world.bee_wallet))
            }
            Need::Node(node_call) => {
                assert_eq!(
                    ask.charge,
                    fc_swarm_provider::machine::whole_charge(node_call.form)
                );
                let (_, mut events) = main_answer(node, &node_call);
                if let Some(rule) = node.matching(node_call.method(), &node_call.path) {
                    for (what, value) in rule.world.clone() {
                        world.apply(&call.key, &what, &value);
                    }
                }
                calls.push(Logged {
                    call: node_call,
                    charge: ask.charge,
                    body: None,
                });
                assert_eq!(events.len(), 1);
                events.remove(0)
            }
            Need::Chain(eth) => {
                let read = chain
                    .get(reads)
                    .unwrap_or_else(|| panic!("a chain read the reference didn't make: {eth:?}"));
                reads += 1;
                assert_eq!(eth.chain_id, number(get(*read, "chain_id")) as u64);
                assert_eq!(
                    format!("0x{}", hex(&eth.to)),
                    string(get(*read, "to")).to_lowercase()
                );
                assert_eq!(format!("0x{}", hex(&eth.data)), string(get(*read, "data")));
                match read.get("error") {
                    Some(text) => Event::Chain(Err(js(text))),
                    None => {
                        let text = string(get(*read, "result"));
                        let digits = text.trim_start_matches("0x");
                        // Hex the router passes on as it is: odd hex reaches
                        // the machine as the engine's failure.
                        if digits.len() % 2 == 1 {
                            Event::Chain(Err(JsString::from(
                                fc_swarm_provider::methods::add_batch::UNDECODED_TEXT,
                            )))
                        } else {
                            Event::Chain(Ok(ChainAnswer {
                                result: unhex(digits),
                                verified: get(*read, "verified").kind() == Kind::True,
                            }))
                        }
                    }
                }
            }
            other => panic!("an ask a description doesn't make: {other:?}"),
        };
        request.answer(world, ask.id, event);
        queue.extend(request.take_effects());
    }
    (request.outcome().unwrap().clone(), calls, reads)
}

/// `swarm.describe` (#1416's `describeAddBatch`) against every add's
/// description: its answer as main's renderer read it (the step's error
/// where a deviation changes it), its node calls against the honest
/// scenario and the row, and every chain read the reference made, in
/// order.
#[test]
fn describes() {
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let grammar_text = text_of("swarm-grammar.json");
    let grammar_index = Index::new(&grammar_text).unwrap();
    let grammar = grammar_index.root();
    let keys_text = text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = keys(&keys_index);
    let bee = fc_evm::address_of(keys.of("bee"));
    let scenarios = scenarios(grammar);
    let (mut described, mut chain_reads, mut deviated) = (0usize, 0usize, 0usize);
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        if !id.starts_with("add-batch-") {
            continue;
        }
        let mut world = TestWorld::of(case);
        world.bee_wallet = (!get(case, "vault").is_str("locked")).then_some(bee);
        let node = Node::of(case, &keys);
        for step in get(case, "steps").children() {
            let events: Vec<_> = step
                .get("events")
                .map(|e| e.children().collect())
                .unwrap_or_default();
            // The grant main writes after its prompt, before the description.
            for event in &events {
                if let Some(g) = event.get("grant")
                    && get(get(g, "change"), "op").is_str("storage")
                {
                    world.storage.insert(js(get(case, "origin")));
                }
            }
            let Some(mark) = events.iter().find_map(|e| e.get("describe")) else {
                assert_eq!(get(step, "requests").children().count(), 0, "{id}");
                continue;
            };
            let chain: Vec<_> = events.iter().filter_map(|e| e.get("chain")).collect();
            let call = Call {
                method: fc_swarm_provider::value::Value::str("swarm_addBatch"),
                params: typed(get(step, "params")),
                key: js(get(mark, "key")),
                approval: None,
            };
            let (outcome, calls, reads) = describe(&mut world, &node, &call, &chain);
            assert_eq!(
                reads,
                chain.len(),
                "{id}: every chain read the reference made"
            );
            chain_reads += reads;
            described += 1;
            match case.get("deviation") {
                Some(deviation) => {
                    assert!(deviation.is_str("chain-reply-text"), "{id}");
                    check_answer(&id, get(case, "core"), &outcome);
                    deviated += 1;
                }
                None => check_answer(&id, get(mark, "outcome"), &outcome),
            }
            let ran = Ran {
                outcome,
                ready: Vec::new(),
                calls,
                cancels_after_outcome: 0,
                most_open: 1,
            };
            check_row_shape(&id, grammar, "swarm.describe", &ran);
            let sid = format!("{id}/describe");
            match scenarios.get(&sid) {
                Some(scenario) => {
                    assert!(get(*scenario, "row").is_str("swarm.describe"), "{sid}");
                    check_scenario(&sid, *scenario, &ran, false);
                }
                None => assert!(ran.calls.is_empty(), "{sid}: calls, and no honest scenario"),
            }
        }
    }
    assert_eq!((described, chain_reads, deviated), (96, 200, 5));
}
