//! The storage extension against vectors/swarm.json's `methods`
//! (freedom-browser main's #1416, with #1444's stored bytes): the reads,
//! `getStorageOwner` and `getStorageStatus`, each case's steps as main's
//! dispatcher handed them to the service, and the dispatcher's own answers
//! for them (no storage grant and a rejected prompt, not connected, a
//! keyless page), which never reach the core; `swarm_addBatch`, its
//! description (`swarm.describe`) and the add itself, with its claims; and
//! `swarm_signIn`, with the vault's signature.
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
use fc_swarm_provider::machine::{
    Approval, Call, ClaimChange, ClaimedBatch, Form, Outcome, Request,
};
use fc_swarm_provider::value::Value;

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
                approved_owner: None,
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
            approved_owner: None,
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

/// What a storage request asked of main, played: its outcome, its node
/// calls, how many chain reads it made, and its claim writes with their
/// answers.
struct Played {
    outcome: Outcome,
    calls: Vec<Logged>,
    reads: usize,
    claims: Vec<(ClaimChange, bool)>,
    /// The storage sign-ins asked of the vault.
    signed_in: Vec<fc_swarm_provider::machine::SignInAsk>,
    /// The room the request reserved for its sign-in's message
    /// ([`Need::SignInRoom`]).
    reserved: usize,
}

/// A claim write ([`StoreWrite::StorageClaim`]) on the test world, as the
/// core's store makes it: a record under the site's storage grant, never
/// over another site's claim, the batch the newest of the site's; a removal
/// from the site's claims, else from its parked ones.
fn claim(world: &mut TestWorld, change: &ClaimChange) -> bool {
    use fc_swarm_provider::machine::{Reads, World};
    match change {
        ClaimChange::Record {
            key, batch, relay, ..
        } => {
            if !world.storage(key)
                || world
                    .storage_batch_origin(batch)
                    .is_some_and(|claimant| claimant != *key)
            {
                return false;
            }
            let claims = world.claims.entry(key.clone()).or_default();
            claims.retain(|c| c.batch_id != batch.as_str());
            claims.push(ClaimedBatch {
                batch_id: JsString::from(batch.as_str()),
                relay: relay
                    .as_deref()
                    .map_or(fc_swarm_provider::value::Value::Null, |r| {
                        fc_swarm_provider::value::Value::str(r)
                    }),
            });
            match world.claimants.iter_mut().find(|(k, _)| k == key) {
                Some((_, batches)) => {
                    batches.insert(batch.clone());
                }
                None => world
                    .claimants
                    .push((key.clone(), BTreeSet::from([batch.clone()]))),
            }
            true
        }
        ClaimChange::Remove { key, batch } => {
            if let Some(claims) = world.claims.get_mut(key) {
                claims.retain(|c| c.batch_id != batch.as_str());
            }
            world
                .claimants
                .iter_mut()
                .find(|(k, batches)| k == key && batches.contains(batch))
                .is_some_and(|(_, batches)| batches.remove(batch))
        }
    }
}

/// Main's answers to a storage request's asks: the site's turn at once,
/// the vault's Bee wallet, the node over the case's world, each chain read
/// from the reads the reference made, in order, held to them (chain 100,
/// the contract, the call data), the live facts from the world, and each
/// claim write on the world.
fn play(
    world: &mut TestWorld,
    node: &Node,
    request: Request,
    key: &JsString,
    chain: &[fc_json::index::Value<'_, '_>],
) -> Played {
    play_with(world, node, request, key, chain, &Answers::default())
}

/// Main's answers a test gives in place of the world's.
#[derive(Default)]
struct Answers {
    /// Ant's connect.
    connect: Option<fc_swarm_provider::machine::Event>,
    /// The first claim write's, which then changes nothing.
    claim: Option<fc_swarm_provider::machine::Event>,
    /// The Bee wallet's key, which signs a storage sign-in as the vault
    /// does (design 0002's amendment).
    signer: Option<k256::ecdsa::SigningKey>,
}

/// The vault's storage sign-in (design 0002's amendment), over the test
/// world: the grant (for `auto`, the rule and no custody), the message read
/// back as a sign-in for the page's own origin, the Bee wallet's address
/// the message's; then the Bee wallet's EIP-191 signature.
fn vault_sign_in(
    world: &TestWorld,
    key: &JsString,
    signer: &k256::ecdsa::SigningKey,
    ask: &fc_swarm_provider::machine::SignInAsk,
) -> Result<[u8; 65], fc_swarm_provider::machine::SignInRefusal> {
    use fc_swarm_provider::machine::{Reads, SignInRefusal};
    use fc_swarm_provider::stores::manifests::Capability;
    let refused = |text: &str| SignInRefusal::Refused(JsString::from(text));
    let covered = world.storage(key)
        && (ask.approval == Approval::User
            || (world.auto_approve(key, Capability::Storage) && !ask.agent));
    if !covered {
        return Err(refused("the page's Swarm grant doesn't cover this sign-in"));
    }
    let Some(sign_in) = fc_swarm_provider::sign_in::read(&ask.message)
        .filter(|sign_in| sign_in.origin.uri() == key.as_str())
    else {
        return Err(refused(
            "the Bee wallet signs only a storage sign-in for the page's own origin",
        ));
    };
    if world.bee_wallet.is_none() {
        return Err(SignInRefusal::Locked);
    }
    if fc_evm::checksum_address(&fc_evm::address_of(signer)) != sign_in.address {
        return Err(SignInRefusal::OtherKey);
    }
    Ok(fc_evm::sign_message(signer, ask.message.as_bytes()).unwrap())
}

/// [`play`], with `answers` in place of the world's.
fn play_with(
    world: &mut TestWorld,
    node: &Node,
    mut request: Request,
    key: &JsString,
    chain: &[fc_json::index::Value<'_, '_>],
    answers: &Answers,
) -> Played {
    let connect = answers.connect.as_ref();
    let mut claim_answer = answers.claim.clone();
    let mut signed_in = Vec::new();
    let mut reserved = 0usize;
    use fc_swarm_provider::machine::{ChainAnswer, Effect, Event, Need, StoreWrite};
    let mut queue: std::collections::VecDeque<Effect> = request.take_effects().into();
    let mut calls = Vec::new();
    let mut claims = Vec::new();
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
            Need::Live => Event::Live(world.live()),
            // A sign-in's room for its message, before it is built.
            Need::SignInRoom => {
                reserved += ask.charge;
                Event::Reserved
            }
            Need::SignIn(sign_in) => {
                let signer = answers.signer.as_ref().expect("a sign-in's signer");
                let answer = vault_sign_in(world, key, signer, &sign_in);
                signed_in.push(sign_in);
                Event::SignedIn(answer)
            }
            Need::Write(StoreWrite::StorageClaim(change)) => {
                assert_eq!(ask.charge, 0);
                if let Some(given) = claim_answer.take() {
                    claims.push((change, false));
                    given
                } else {
                    let answer = claim(world, &change);
                    claims.push((change, answer));
                    Event::Claimed(Ok(answer))
                }
            }
            Need::Node(node_call)
                if node_call.form == Form::StorageConnect && connect.is_some() =>
            {
                calls.push(Logged {
                    call: node_call,
                    charge: ask.charge,
                    body: None,
                });
                connect.cloned().unwrap()
            }
            Need::Node(node_call) => {
                assert_eq!(
                    ask.charge,
                    fc_swarm_provider::machine::whole_charge(node_call.form)
                );
                let (_, mut events) = main_answer(node, &node_call);
                if let Some(rule) = node.matching(node_call.method(), &node_call.path) {
                    for (what, value) in rule.world.clone() {
                        world.apply(key, &what, &value);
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
            other => panic!("an ask a storage request doesn't make: {other:?}"),
        };
        request.answer(world, ask.id, event);
        queue.extend(request.take_effects());
    }
    Played {
        outcome: request.outcome().unwrap().clone(),
        calls,
        reads,
        claims,
        signed_in,
        reserved,
    }
}

/// A step's events, and where its hand-off to the service is (the add's
/// own events come after it; its description's before).
fn split_events<'i, 't>(
    step: fc_json::index::Value<'i, 't>,
) -> (
    Vec<fc_json::index::Value<'i, 't>>,
    Vec<fc_json::index::Value<'i, 't>>,
) {
    let events: Vec<_> = step
        .get("events")
        .map(|e| e.children().collect())
        .unwrap_or_default();
    let at = events
        .iter()
        .position(|e| e.get("service").is_some())
        .unwrap_or(events.len());
    let after = events[at..].to_vec();
    let mut before = events;
    before.truncate(at);
    (before, after)
}

/// `swarm.describe` (#1416's `describeAddBatch`) against every add's
/// description: its answer as main's renderer read it (the step's error
/// where a deviation changes it), its node calls against the honest
/// scenario and the row, and every chain read the reference made before
/// the hand-off, in order.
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
    let mut doubted = 0usize;
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        if !id.starts_with("add-batch-") {
            continue;
        }
        let mut world = TestWorld::of(case);
        world.bee_wallet = (!get(case, "vault").is_str("locked")).then_some(bee);
        let node = Node::of(case, &keys);
        for step in get(case, "steps").children() {
            let (events, _) = split_events(step);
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
                approved_owner: None,
            };
            let request = Request::describe(&call, &mut world);
            let played = play(&mut world, &node, request, &call.key, &chain);
            assert!(
                played.claims.is_empty(),
                "{id}: a description claims nothing"
            );
            assert_eq!(
                played.reads,
                chain.len(),
                "{id}: every chain read the reference made"
            );
            chain_reads += played.reads;
            described += 1;
            // Where a phone's old claims are lost, the question says so for
            // each batch no site is known to have added.
            world.claims_lost = true;
            let request = Request::describe(&call, &mut world);
            let lost = play(&mut world, &node, request, &call.key, &chain);
            world.claims_lost = false;
            let (is_shown, mut expected) = outcome_value(&played.outcome);
            let is_new = ("addedBefore".into(), Value::Bool(false));
            if let Value::Object(shown) = &mut expected
                && shown.contains(&is_new)
            {
                shown.push(("mayBeClaimed".into(), Value::Bool(true)));
                doubted += 1;
            }
            assert_eq!(outcome_value(&lost.outcome), (is_shown, expected), "{id}");
            match case.get("deviation") {
                Some(deviation) => {
                    assert!(deviation.is_str("chain-reply-text"), "{id}");
                    check_answer(&id, get(case, "core"), &played.outcome);
                    deviated += 1;
                }
                None => check_answer(&id, get(mark, "outcome"), &played.outcome),
            }
            let ran = Ran {
                outcome: played.outcome,
                ready: Vec::new(),
                calls: played.calls,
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
    assert_eq!((described, chain_reads, deviated), (DESCRIBED, 311, 5));
    assert!(doubted > 0);
}

/// Descriptions the reference made: C7a's 98, and the 36 adds'.
const DESCRIBED: usize = 134;

/// `swarm_addBatch` (#1416's `handleAddBatch` and `addBatchLocked`) against
/// every add main handed the service: its answer, its node calls against
/// the honest scenario and the row (the connect's body the reference's,
/// byte for byte), the chain reads the reference made after the hand-off,
/// in order, and each claim write the reference made, in order, with its
/// answer. The case's description is played first, on the same world, as
/// main made it.
#[test]
fn adds() {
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
    let (mut added, mut connects, mut writes) = (0usize, 0usize, 0usize);
    let mut used = BTreeSet::new();
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        if !id.starts_with("add-batch-") {
            continue;
        }
        let mut world = TestWorld::of(case);
        world.bee_wallet = (!get(case, "vault").is_str("locked")).then_some(bee);
        let node = Node::of(case, &keys);
        let origin = js(get(case, "origin"));
        for step in get(case, "steps").children() {
            let (before, after) = split_events(step);
            if after.is_empty() {
                continue;
            }
            // The description main made before its prompt, on this world.
            let mark = before.iter().find_map(|e| e.get("describe")).unwrap();
            let chain: Vec<_> = before.iter().filter_map(|e| e.get("chain")).collect();
            for event in &before {
                if let Some(g) = event.get("grant")
                    && get(get(g, "change"), "op").is_str("storage")
                {
                    world.storage.insert(origin.clone());
                }
            }
            let described = Call {
                method: fc_swarm_provider::value::Value::str("swarm_addBatch"),
                params: typed(get(step, "params")),
                key: js(get(mark, "key")),
                approval: None,
                approved_owner: None,
            };
            let request = Request::describe(&described, &mut world);
            let description = play(&mut world, &node, request, &described.key, &chain);
            let [_, to] =
                [0, 1].map(|k| number(get(mark, "requests").children().nth(k).unwrap()) as usize);
            assert_eq!(description.calls.len(), to, "{id}: the description's calls");
            // The hand-off: main's grant writes, then the world as the
            // request reaches the service.
            let handoff = handoff(step, &origin, &mut world).unwrap();
            if let Some(change) = case.get("at_execute") {
                world.change(&handoff.key, change);
            }
            let service = after[0].get("service").unwrap();
            let approval = match service.get("approval").map(string).as_deref() {
                Some("user") => Some(Approval::User),
                Some("auto") => Some(Approval::Auto),
                other => panic!("{id}: an add handed over as {other:?}"),
            };
            let call = Call {
                method: handoff.method.clone(),
                params: handoff.params.clone(),
                key: handoff.key.clone(),
                approval,
                approved_owner: None,
            };
            let chain: Vec<_> = after.iter().filter_map(|e| e.get("chain")).collect();
            let request = Request::start(&call, &mut world).unwrap();
            let played = play(&mut world, &node, request, &call.key, &chain);
            added += 1;
            assert_eq!(
                played.reads,
                chain.len(),
                "{id}: every chain read the reference made"
            );
            check_answer(&id, step, &played.outcome);
            // Each claim write the reference made, in order, with its answer.
            let wants: Vec<_> = after
                .iter()
                .filter(|e| e.get("claim").is_some() || e.get("unclaim").is_some())
                .collect();
            assert_eq!(played.claims.len(), wants.len(), "{id}: the claim writes");
            for ((change, answer), want) in played.claims.iter().zip(&wants) {
                writes += 1;
                match (change, want.get("claim"), want.get("unclaim")) {
                    (
                        ClaimChange::Record {
                            key,
                            batch,
                            relay,
                            added_at,
                        },
                        Some(w),
                        None,
                    ) => {
                        assert_eq!(*key, js(get(w, "key")), "{id}");
                        assert!(get(w, "batch").is_str(batch), "{id}");
                        match relay {
                            Some(relay) => assert!(get(w, "relay").is_str(relay), "{id}"),
                            None => assert_eq!(get(w, "relay").kind(), Kind::Null, "{id}"),
                        }
                        assert_eq!(*added_at, world.now, "{id}: Date.now()");
                        assert_eq!(*answer, get(w, "recorded").kind() == Kind::True, "{id}");
                    }
                    (ClaimChange::Remove { key, batch }, None, Some(w)) => {
                        assert_eq!(*key, js(get(w, "key")), "{id}");
                        assert!(get(w, "batch").is_str(batch), "{id}");
                        assert_eq!(*answer, get(w, "removed").kind() == Kind::True, "{id}");
                    }
                    _ => panic!("{id}: {change:?} where the reference made {}", want.raw()),
                }
            }
            // The add's own calls: past the description's in the step.
            let recorded: Vec<_> = get(step, "requests").children().skip(to).collect();
            for logged in &played.calls {
                if logged.call.form != Form::StorageConnect {
                    assert!(logged.call.body.is_none(), "{id}");
                    continue;
                }
                connects += 1;
                let sent = recorded
                    .iter()
                    .find(|r| get(**r, "path").is_str("/v0/storage/connect"))
                    .unwrap();
                let Some(fc_swarm_provider::machine::Body::Base64(body)) = &logged.call.body else {
                    panic!("{id}: a connect with no inline body");
                };
                assert_eq!(
                    fc_swarm_provider::value::encode_base64(body),
                    string(get(get(*sent, "body"), "base64")),
                    "{id}: the connect's body"
                );
            }
            let ran = Ran {
                outcome: played.outcome,
                ready: Vec::new(),
                calls: played.calls,
                cancels_after_outcome: 0,
                most_open: 1,
            };
            check_row_shape(&id, grammar, "addBatch", &ran);
            match scenarios.get(&id) {
                Some(scenario) => {
                    assert!(get(*scenario, "row").is_str("addBatch"), "{id}");
                    check_scenario(&id, *scenario, &ran, false);
                    used.insert(id.clone());
                }
                None => assert!(ran.calls.is_empty(), "{id}: calls, and no honest scenario"),
            }
        }
    }
    // Every honest scenario of the add's row is one an add played.
    for (sid, scenario) in &scenarios {
        if get(*scenario, "row").is_str("addBatch") {
            assert!(
                used.contains(sid),
                "{sid}: an honest scenario no add played"
            );
        }
    }
    assert_eq!((added, connects, writes), (36, 29, 49));
}

/// Ant's connect failing before any answer, by the core's failure class
/// (deviation `connect-uncertain`): `stopped` (main had no node to dial)
/// and `busy` (main's pool full) were never sent, so the claim goes;
/// `unreachable` (main can't tell a refused connection from one lost after
/// sending), `error`, `aborted` and `too_large` may have reached the node,
/// so it stays. A grammar refusal of the connect is main breaking the
/// protocol: -32603, the claim kept.
#[test]
fn the_connect_fails_by_class() {
    use fc_swarm_provider::machine::{Event, Failed, Failure, Rule};
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let keys_text = text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = keys(&keys_index);
    let bee = fc_evm::address_of(keys.of("bee"));
    let case = get(index.root(), "methods")
        .children()
        .find(|c| get(*c, "id").is_str("add-batch-connect-hangs-up"))
        .unwrap();
    let step = get(case, "steps").children().next().unwrap();
    let (_, after) = split_events(step);
    let chain: Vec<_> = after.iter().filter_map(|e| e.get("chain")).collect();
    let unclaimed = |failure: Failure| (failure, true);
    let kept = |failure: Failure| (failure, false);
    let not_answered = || Failure {
        code: 4900,
        message: JsString::from("The node did not answer"),
        data: Some(fc_swarm_provider::value::Value::object([(
            "reason",
            fc_swarm_provider::value::Value::str("node-not-ready"),
        )])),
    };
    let cases = [
        (
            Event::Failed(Failed::Stopped),
            unclaimed(Failure {
                code: -32603,
                message: JsString::from("The node could not adopt the batch"),
                data: Some(fc_swarm_provider::value::Value::object([(
                    "reason",
                    fc_swarm_provider::value::Value::str("internal_error"),
                )])),
            }),
        ),
        (Event::Failed(Failed::Busy), unclaimed(Failure::busy())),
        (Event::Failed(Failed::Unreachable), kept(not_answered())),
        (Event::Failed(Failed::Error), kept(not_answered())),
        (Event::Failed(Failed::Aborted), kept(not_answered())),
        (Event::Failed(Failed::TooLarge), kept(not_answered())),
        (Event::Refused(Rule::Body), kept(Failure::internal_error())),
    ];
    for (event, (failure, removed)) in cases {
        let mut world = TestWorld::of(case);
        world.bee_wallet = Some(bee);
        let node = Node::of(case, &keys);
        let origin = js(get(case, "origin"));
        let call = Call {
            method: fc_swarm_provider::value::Value::str("swarm_addBatch"),
            params: typed(get(step, "params")),
            key: origin.clone(),
            approval: Some(Approval::User),
            approved_owner: None,
        };
        let request = Request::start(&call, &mut world).unwrap();
        let answers = Answers {
            connect: Some(event.clone()),
            ..Answers::default()
        };
        let played = play_with(&mut world, &node, request, &origin, &chain, &answers);
        assert_eq!(played.outcome, Outcome::Error(failure), "{event:?}");
        let kinds: Vec<_> = played
            .claims
            .iter()
            .map(|(change, answer)| (matches!(change, ClaimChange::Record { .. }), *answer))
            .collect();
        let want = if removed {
            vec![(true, true), (false, true)]
        } else {
            vec![(true, true)]
        };
        assert_eq!(kinds, want, "{event:?}");
        // What the site holds after: the claim, unless it went.
        use fc_swarm_provider::machine::World;
        let held = world
            .storage_batch_origin(&"a7".repeat(32))
            .is_some_and(|k| k == origin);
        assert_eq!(held, !removed, "{event:?}");
    }
}

/// The claim before the connect: a claim the store didn't record (main's
/// `!recordStorageBatch(…)`: the grant gone, a batch map the file can't
/// keep, another site's claim) is 4100 `storage_not_granted`, and a write
/// that failed is its text; either way the node isn't asked.
#[test]
fn an_unrecorded_claim_asks_the_node_nothing() {
    use fc_swarm_provider::machine::{Event, Failure};
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let keys_text = text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = keys(&keys_index);
    let bee = fc_evm::address_of(keys.of("bee"));
    let case = get(index.root(), "methods")
        .children()
        .find(|c| get(*c, "id").is_str("add-batch-added"))
        .unwrap();
    let step = get(case, "steps").children().next().unwrap();
    let (_, after) = split_events(step);
    let chain: Vec<_> = after.iter().filter_map(|e| e.get("chain")).collect();
    for (answer, want) in [
        (
            Event::Claimed(Ok(false)),
            Failure::not_authorized("storage_not_granted"),
        ),
        (
            Event::Claimed(Err(JsString::from("The Swarm grants could not be written"))),
            Failure::internal("The Swarm grants could not be written"),
        ),
    ] {
        let mut world = TestWorld::of(case);
        world.bee_wallet = Some(bee);
        let node = Node::of(case, &keys);
        let origin = js(get(case, "origin"));
        let call = Call {
            method: fc_swarm_provider::value::Value::str("swarm_addBatch"),
            params: typed(get(step, "params")),
            key: origin.clone(),
            approval: Some(Approval::User),
            approved_owner: None,
        };
        let request = Request::start(&call, &mut world).unwrap();
        let answers = Answers {
            claim: Some(answer.clone()),
            ..Answers::default()
        };
        let played = play_with(&mut world, &node, request, &origin, &chain, &answers);
        assert_eq!(played.outcome, Outcome::Error(want), "{answer:?}");
        assert_eq!(played.claims.len(), 1, "{answer:?}");
        assert!(
            played
                .calls
                .iter()
                .all(|c| c.call.form != Form::StorageConnect),
            "{answer:?}: no connect"
        );
    }
}

/// `swarm_signIn` (#1416's `handleSignIn` and `signIn`) against every
/// sign-in main handed the service: its answer (the case's `core` where a
/// deviation changes it), its node calls against the honest scenario and
/// the `signIn` row, and the message the vault was asked to sign, which is
/// the reference's byte for byte; the vault's floor and signature as the
/// core's vault makes them, the Bee wallet keys.json's.
#[test]
fn sign_ins() {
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
    let (mut played, mut main_answered, mut signed, mut deviated) = (0usize, 0, 0, 0);
    let mut used = BTreeSet::new();
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        if !id.starts_with("sign-in-") {
            continue;
        }
        let mut world = TestWorld::of(case);
        world.bee_wallet = (!get(case, "vault").is_str("locked")).then_some(bee);
        let node = Node::of(case, &keys);
        let origin = js(get(case, "origin"));
        let step = get(case, "steps").children().next().unwrap();
        let Some(handoff) = handoff(step, &origin, &mut world) else {
            assert_eq!(get(step, "requests").children().count(), 0, "{id}");
            main_answered += 1;
            continue;
        };
        if let Some(change) = case.get("at_execute") {
            world.change(&handoff.key, change);
        }
        let (_, after) = split_events(step);
        let service = after[0].get("service").unwrap();
        let approval = match service.get("approval").map(string).as_deref() {
            Some("user") => Some(Approval::User),
            Some("auto") => Some(Approval::Auto),
            other => panic!("{id}: a sign-in handed over as {other:?}"),
        };
        let call = Call {
            method: handoff.method.clone(),
            params: handoff.params.clone(),
            key: handoff.key.clone(),
            approval,
            approved_owner: None,
        };
        let request = Request::start(&call, &mut world).unwrap();
        let answers = Answers {
            signer: Some(keys.of("bee").clone()),
            ..Answers::default()
        };
        let played_ = play_with(&mut world, &node, request, &call.key, &[], &answers);
        played += 1;
        match case.get("deviation") {
            Some(deviation) => {
                assert!(deviation.is_str("sign-in-expiry"), "{id}");
                check_answer(&id, get(case, "core"), &played_.outcome);
                assert!(
                    played_.calls.is_empty() && played_.signed_in.is_empty(),
                    "{id}"
                );
                deviated += 1;
                continue;
            }
            None => check_answer(&id, step, &played_.outcome),
        }
        // The message the vault was asked to sign: the reference's.
        let wants: Vec<_> = after.iter().filter_map(|e| e.get("sign_in")).collect();
        assert_eq!(played_.signed_in.len(), wants.len(), "{id}: the sign-ins");
        for (ask, want) in played_.signed_in.iter().zip(&wants) {
            assert!(get(*want, "message").is_str(&ask.message), "{id}");
            // The room reserved before the message was built is exactly
            // the ask's charge: one room, the message's own bytes.
            assert_eq!(played_.reserved, ask.charge(), "{id}");
            assert_eq!(ask.message.capacity(), ask.message.len(), "{id}");
            assert!(get(*want, "approval").is_str(match ask.approval {
                Approval::User => "user",
                Approval::Auto => "auto",
            }));
            signed += 1;
        }
        let ran = Ran {
            outcome: played_.outcome,
            ready: Vec::new(),
            calls: played_.calls,
            cancels_after_outcome: 0,
            most_open: 1,
        };
        check_row_shape(&id, grammar, "signIn", &ran);
        if node.stopped {
            // No node to dial: the call main is asked fails `stopped`, and
            // the reference made none.
            assert_eq!(get(step, "requests").children().count(), 0, "{id}");
            assert!(!scenarios.contains_key(&id), "{id}");
            continue;
        }
        match scenarios.get(&id) {
            Some(scenario) => {
                assert!(get(*scenario, "row").is_str("signIn"), "{id}");
                check_scenario(&id, *scenario, &ran, false);
                used.insert(id.clone());
            }
            None => assert!(ran.calls.is_empty(), "{id}: calls, and no honest scenario"),
        }
    }
    for (sid, scenario) in &scenarios {
        if get(*scenario, "row").is_str("signIn") {
            assert!(
                used.contains(sid),
                "{sid}: an honest scenario no sign-in played"
            );
        }
    }
    assert_eq!((played, main_answered, signed, deviated), (39, 4, 13, 1));
}

/// A vault whose Bee wallet isn't the address the message states (another
/// identity unlocked since the owner's read): main's key mismatch, 4900
/// `node-not-ready`, and nothing goes out.
#[test]
fn a_sign_in_under_another_key_is_the_key_mismatch() {
    use fc_swarm_provider::machine::Failure;
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let keys_text = text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = keys(&keys_index);
    let bee = fc_evm::address_of(keys.of("bee"));
    let case = get(index.root(), "methods")
        .children()
        .find(|c| get(*c, "id").is_str("sign-in-signed"))
        .unwrap();
    let step = get(case, "steps").children().next().unwrap();
    let mut world = TestWorld::of(case);
    world.bee_wallet = Some(bee);
    let node = Node::of(case, &keys);
    let origin = js(get(case, "origin"));
    let call = Call {
        method: fc_swarm_provider::value::Value::str("swarm_signIn"),
        params: typed(get(step, "params")),
        key: origin.clone(),
        approval: Some(Approval::User),
        approved_owner: None,
    };
    let request = Request::start(&call, &mut world).unwrap();
    let answers = Answers {
        signer: Some(keys.of("publisher:0").clone()),
        ..Answers::default()
    };
    let played = play_with(&mut world, &node, request, &origin, &[], &answers);
    assert_eq!(played.signed_in.len(), 1);
    assert_eq!(
        played.outcome,
        Outcome::Error(Failure {
            code: 4900,
            message: JsString::from(fc_swarm_provider::methods::storage::NODE_KEY_MISMATCH_MESSAGE),
            data: Some(fc_swarm_provider::value::Value::object([(
                "reason",
                fc_swarm_provider::value::Value::str("node-not-ready"),
            )])),
        })
    );
}

/// An add main hands over with no approval (Codex's review of core #683):
/// neither its prompt nor the site's rule, so never read as either. A first
/// add and a re-add alike are refused before any ask: no turn, no claim,
/// no node call. (The daemon's reader refuses such a `swarm.request` first,
/// `invalid_argument`.)
#[test]
fn an_add_without_an_approval_is_refused_before_any_ask() {
    use fc_swarm_provider::machine::Failure;
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let keys_text = text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = keys(&keys_index);
    let bee = fc_evm::address_of(keys.of("bee"));
    for id in [
        "add-batch-added",
        "add-batch-re-add-user",
        "add-batch-re-add-rule",
    ] {
        let case = get(index.root(), "methods")
            .children()
            .find(|c| get(*c, "id").is_str(id))
            .unwrap();
        let step = get(case, "steps").children().next().unwrap();
        let mut world = TestWorld::of(case);
        world.bee_wallet = Some(bee);
        let claimants = world.claimants.clone();
        let origin = js(get(case, "origin"));
        let call = Call {
            method: fc_swarm_provider::value::Value::str("swarm_addBatch"),
            params: typed(get(step, "params")),
            key: origin.clone(),
            approval: None,
            approved_owner: None,
        };
        let mut request = Request::start(&call, &mut world).unwrap();
        assert_eq!(
            request.outcome(),
            Some(&Outcome::Error(Failure::internal_error())),
            "{id}"
        );
        let asked = request
            .take_effects()
            .into_iter()
            .filter(|e| matches!(e, fc_swarm_provider::machine::Effect::Ask(_)))
            .count();
        assert_eq!(asked, 0, "{id}: nothing asked");
        assert_eq!(world.claimants, claimants, "{id}: no claim");
    }
}

/// A sign-in main hands over with no approval, as an add without one
/// (Codex's review of core #683): refused before any ask, nothing signed.
#[test]
fn a_sign_in_without_an_approval_is_refused_before_any_ask() {
    use fc_swarm_provider::machine::Failure;
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    for id in ["sign-in-signed", "sign-in-ruled"] {
        let case = get(index.root(), "methods")
            .children()
            .find(|c| get(*c, "id").is_str(id))
            .unwrap();
        let step = get(case, "steps").children().next().unwrap();
        let mut world = TestWorld::of(case);
        let call = Call {
            method: fc_swarm_provider::value::Value::str("swarm_signIn"),
            params: typed(get(step, "params")),
            key: js(get(case, "origin")),
            approval: None,
            approved_owner: None,
        };
        let mut request = Request::start(&call, &mut world).unwrap();
        assert_eq!(
            request.outcome(),
            Some(&Outcome::Error(Failure::internal_error())),
            "{id}"
        );
        assert!(
            !request
                .take_effects()
                .iter()
                .any(|e| matches!(e, fc_swarm_provider::machine::Effect::Ask(_))),
            "{id}: nothing asked"
        );
    }
}
