//! `swarm.request` through the core (design 0015, SWM-4 PRs 5 and 6): the
//! real binary, one core playing every case (D11), and the test as main
//! answering the swarm thread's requests from the case
//! ([`swarm_world`]), streaming a node's body within the core's credit.
//!
//! **What is played:** every `methods` case of `vectors/swarm.json` whose
//! steps the swarm thread serves without writing the stores (which it
//! holds, moved: `swarm_stores`, D3): `requestAccess`, `listFeeds` (the
//! feed store's records and the read budget's charges, PR 7),
//! `getCapabilities`, `readChunk`, `readSingleOwnerChunk`, `readData`
//! (0009's walk, its leaves streamed and checked on the thread's hashing
//! pool), `readFeedEntry` (an index's SOC and its streamed join, the latest
//! entry streamed; a feed by name from the case's feed store),
//! `getUploadStatus`, `getMessagingIdentity`, `subscribe` (D16's open and
//! close inside the request, a GSOC topic's signer mined on the lane),
//! `sendPss` and `sendGsoc` (its signer mined on the lane, PR 8),
//! `openAct`, the storage extension's reads (`getStorageOwner`,
//! `getStorageStatus`, #1416: the vault's own Bee wallet, of the test
//! mnemonic, locked where a case says so), the storage sign-in
//! (`swarm_signIn`: that Bee wallet signs it in the vault, after the
//! vault's own checks), and the method dispatch's own cases. A `getUploadStatus` case's `publishFiles`
//! steps aren't played (`tests/swarm_writes.rs` plays them with their
//! uploads): the tag each gave the site is set in the thread's world
//! instead, as the reference's upload recorded it. Not played, and
//! counted: cases with other methods (none now: the writes are
//! `tests/swarm_writes.rs`'s). The streams' own cases (windows and credit,
//! parts and `swarm.body`, the idle bound) are in `tests/swarm_streams.rs`.
//!
//! **What is checked,** each step: the answer, read back from its typed
//! form, against the reference's (the case's `core` where a deviation
//! changes it); the core's node calls against the grammar's honest
//! scenario and its row's forms and counts; the subscriptions main opened
//! and closed; and that the thread holds no charge and no request once the
//! step has ended.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
mod swarm_world;

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use fc_json::index::{Index, Kind};
use serde_json::json;
use swarm_world::logic::{self, Want};
use swarm_world::{
    CHAIN_ENDPOINTS, ChainScript, Main, Name, Naming, SUBSCRIPTION_ID, Script, gnosis, grants_json,
    named_page, page, rpc_reply, wire_typed,
};

/// The methods whose cases this step plays.
const PLAYED: [&str; 17] = [
    "swarm_requestAccess",
    "swarm_listFeeds",
    "swarm_getCapabilities",
    "swarm_readChunk",
    "swarm_readSingleOwnerChunk",
    "swarm_readData",
    "swarm_readFeedEntry",
    "swarm_getUploadStatus",
    "swarm_getMessagingIdentity",
    "swarm_subscribe",
    "swarm_sendPss",
    "swarm_sendGsoc",
    "swarm_openAct",
    "swarm_getStorageOwner",
    "swarm_getStorageStatus",
    "swarm_addBatch",
    "swarm_signIn",
];

/// Cases of those methods not played, each with why.
const LEFT_OUT: &[(&str, &str)] = &[
    (
        "subscribe-no-page",
        "executeSwarmMethod with no page: a swarm.request is always a page's (0011)",
    ),
    (
        "sign-in-locked-at-addresses",
        "the vault locks as the node answers the owner's read, which this harness can't make \
         of the core's own vault mid-request: fc-swarm-provider's sign_ins plays it",
    ),
    (
        "send-pss-targets-megabyte",
        "a 1 MiB targets string: a request is one frame (0005), and 0011's walk bounds a \
         page request's size before main sends it",
    ),
];

/// The row a step's request plays, as swarm-grammar.json names it.
fn row_of(method: &str, params: fc_json::index::Value<'_, '_>) -> &'static str {
    match method {
        "swarm_requestAccess" => "requestAccess",
        "swarm_listFeeds" => "listFeeds",
        "swarm_getCapabilities" => "getCapabilities",
        "swarm_readChunk" => "readChunk",
        "swarm_readSingleOwnerChunk" => "readSingleOwnerChunk",
        "swarm_readData" => "readData",
        "swarm_readFeedEntry" if indexed(params) => "readFeedEntry_index",
        "swarm_readFeedEntry" => "readFeedEntry_latest",
        "swarm_getUploadStatus" => "getUploadStatus",
        "swarm_getMessagingIdentity" => "getMessagingIdentity",
        "swarm_subscribe" => "subscribe",
        "swarm_sendPss" => "sendPss",
        "swarm_sendGsoc" => "sendGsoc",
        "swarm_openAct" => "openAct",
        "swarm_getStorageOwner" => "getStorageOwner",
        "swarm_getStorageStatus" => "getStorageStatus",
        "swarm_signIn" => "signIn",
        other => panic!("{other}"),
    }
}

/// The reads' deviation whose answer is the reference's: the verified walk
/// gives it (as fc-swarm-provider's `methods_vectors` reads it).
fn read_answer(deviation: &str, core: fc_json::index::Value<'_, '_>) -> Option<Want> {
    if deviation != "read-data-verified" {
        return None;
    }
    let text = logic::string(core);
    let same = [
        "the same result",
        "the first read through the verified walk; the same results",
        "chunk_not_found when a leaf is missing",
        "the walk reads a ranged /bytes; its 500 is -32603",
        "the walk refuses the short stream",
    ];
    assert!(
        same.iter().any(|s| text.starts_with(s)),
        "{deviation}: {text}"
    );
    Some(Want::Reference)
}

/// Whether a `readFeedEntry`'s typed params give an `index` that isn't
/// nullish.
fn indexed(params: fc_json::index::Value<'_, '_>) -> bool {
    let Some(members) = params.get("object") else {
        return false;
    };
    members.children().any(|pair| {
        let mut it = pair.children();
        let (Some(key), Some(value)) = (it.next(), it.next()) else {
            return false;
        };
        key.is_str("index") && value.get("null").is_none() && value.get("undefined").is_none()
    })
}

/// How main approved a send: a standing rule read custody and showed no
/// prompt; anything else the user's. Other methods carry none.
fn approval_of(method: &str, step: fc_json::index::Value<'_, '_>) -> Option<&'static str> {
    if method == "swarm_openAct" || method == "swarm_signIn" {
        // `meta.page.act.approval` or `meta.page.storage.approval`, as the
        // service was handed it.
        let service = step
            .get("events")?
            .children()
            .find_map(|e| e.get("service"))?;
        return match service.get("approval").map(logic::string).as_deref() {
            Some("user") => Some("user"),
            Some("auto") => Some("auto"),
            _ => None,
        };
    }
    if method != "swarm_sendPss" && method != "swarm_sendGsoc" {
        return None;
    }
    let events: Vec<_> = step
        .get("events")
        .map(|e| e.children().collect())
        .unwrap_or_default();
    let prompted = events.iter().any(|e| e.get("prompt").is_some());
    let ruled = events
        .iter()
        .any(|e| e.get("custody").is_some_and(|c| c.kind() == Kind::False));
    Some(if ruled && !prompted { "auto" } else { "user" })
}

#[test]
fn every_served_case_plays() {
    let text = logic::text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let grammar_text = logic::text_of("swarm-grammar.json");
    let grammar_index = Index::new(&grammar_text).unwrap();
    let grammar = grammar_index.root();
    let keys_text = logic::text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = logic::keys(&keys_index);
    let scenarios = logic::scenarios(grammar);

    let mut main = swarm_world::main();
    // The storage methods' node wallet: the vault's own Bee wallet, of the
    // test mnemonic, locked where a case says so.
    main.import_vault();
    let mut unlocked = true;
    let (mut played, mut main_answered, mut seeded) = (0usize, 0usize, 0usize);
    // swarm_addBatch's descriptions (`swarm.describe`): played, and those
    // that read the chain, left to fc-swarm-provider's storage_vectors
    // (a_description_reads_the_chain_through_the_chain_thread plays two of
    // them through the chain thread), with every add (each describes again,
    // reading the chain): its `adds`, and the engine's claim writes
    // (`a_batch_claim_is_written_through_the_grants`).
    let (mut described, mut chained) = (0usize, 0usize);
    let mut later = 0usize;
    let mut scenarios_used = std::collections::BTreeSet::new();
    let mut skipped = std::collections::BTreeSet::new();
    let mut left_out_seen = Vec::new();
    for case in logic::get(index.root(), "methods").children() {
        let id = logic::string(logic::get(case, "id"));
        let steps: Vec<_> = logic::get(case, "steps").children().collect();
        let methods: Vec<Option<String>> = steps
            .iter()
            .map(|s| s.get("method").map(logic::string))
            .collect();
        let dispatch = steps
            .iter()
            .all(|s| s.get("page").is_some_and(|p| p.kind() == Kind::False))
            && methods
                .iter()
                .all(|m| m.as_ref().is_none_or(|m| !PLAYED.contains(&m.as_str())))
            && id.starts_with("method-");
        let ours = methods
            .iter()
            .any(|m| m.as_ref().is_some_and(|m| PLAYED.contains(&m.as_str())));
        if !ours && !dispatch {
            continue;
        }
        if let Some((_, why)) = LEFT_OUT.iter().find(|(l, _)| *l == id) {
            assert!(!why.is_empty());
            skipped.insert(id.clone());
            left_out_seen.push(id);
            continue;
        }
        let status = methods
            .iter()
            .any(|m| m.as_deref() == Some("swarm_getUploadStatus"));
        let others = methods.iter().any(|m| {
            m.as_ref().is_some_and(|m| {
                !PLAYED.contains(&m.as_str())
                    && m != "swarm_unsubscribe"
                    && !(status && m == "swarm_publishFiles")
            })
        });
        if others && !dispatch {
            later += 1;
            skipped.insert(id);
            continue;
        }
        let deviation = case.get("deviation").map(logic::string);
        let want = match &deviation {
            Some(d) => logic::shared_answer(d, logic::get(case, "core"))
                .or_else(|| read_answer(d, logic::get(case, "core")))
                .unwrap_or_else(|| panic!("{id}: a deviation this step doesn't answer: {d}")),
            None => Want::Reference,
        };
        let origin = logic::js(logic::get(case, "origin"));
        let subscribe_check = case.get("session").map(|s| {
            let check = logic::get(s, "subscribe_check");
            if logic::get(check, "ok").kind() == Kind::True {
                Ok(())
            } else {
                Err(logic::js(logic::get(check, "reason")))
            }
        });
        let mut script = Script {
            world: logic::TestWorld::of(case),
            node: logic::Node::of(case, &keys),
            readiness: logic::publish_readiness(case),
            subscribe_check,
            mailbox: logic::mailbox(case),
            subscription_id: SUBSCRIPTION_ID.to_owned(),
            key: origin.clone(),
            naming: None,
            parts: std::collections::BTreeMap::new(),
            write_node: None,
            chain: None,
        };
        let mut world = json!({
            "reset": true,
            "clock": script.world.now,
            "grants": grants_json(&script.world),
        });
        if let Some(feeds) = case.get("feeds").filter(|f| f.kind() == Kind::String) {
            world["feeds"] = json!(logic::string(feeds));
        }
        main.world(world);
        let locked = logic::get(case, "vault").is_str("locked");
        if unlocked == locked {
            main.set_vault(!locked);
            unlocked = !locked;
        }
        for (k, step) in steps.iter().enumerate() {
            let sid = if steps.len() > 1 {
                format!("{id}/{k}")
            } else {
                id.clone()
            };
            if let Some(clock) = step.get("clock") {
                script.world.now = logic::number(clock) as u64;
                main.world(json!({ "clock": script.world.now }));
            }
            if methods[k].as_deref() == Some("swarm_unsubscribe") {
                // Main's own: it ends the subscription it opened.
                continue;
            }
            if methods[k].as_deref() == Some("swarm_addBatch") {
                let events: Vec<_> = step
                    .get("events")
                    .map(|e| e.children().collect())
                    .unwrap_or_default();
                let Some(mark) = events.iter().find_map(|e| e.get("describe")) else {
                    assert_eq!(
                        step.get("requests").map_or(0, |r| r.children().count()),
                        0,
                        "{sid}"
                    );
                    main_answered += 1;
                    continue;
                };
                // A description that reads the chain needs the chain
                // thread's sources to answer as the vectors' world does,
                // `verified` included: fc-swarm-provider's storage_vectors
                // plays those, and
                // a_description_reads_the_chain_through_the_chain_thread
                // the whole path, through the chain thread.
                if events.iter().any(|e| e.get("chain").is_some()) {
                    chained += 1;
                    continue;
                }
                for event in &events {
                    if let Some(g) = event.get("grant")
                        && logic::get(logic::get(g, "change"), "op").is_str("storage")
                    {
                        script.world.storage.insert(origin.clone());
                    }
                }
                main.world(json!({ "grants": grants_json(&script.world) }));
                script.key = logic::js(logic::get(mark, "key"));
                let request = format!(
                    r#"{{"method":{{"string":"swarm_addBatch"}},"params":{}}}"#,
                    wire_typed(logic::get(*step, "params"))
                );
                main.describe = true;
                let describer = page(script.key.as_str());
                let ran = main.play(&mut script, &describer, &request);
                main.describe = false;
                described += 1;
                match case.get("deviation") {
                    Some(_) => logic::check_answer(&sid, logic::get(case, "core"), &ran.outcome),
                    None => logic::check_answer(&sid, logic::get(mark, "outcome"), &ran.outcome),
                }
                let shape = ran.ran();
                logic::check_row_shape(&sid, grammar, "swarm.describe", &shape);
                match scenarios.get(&format!("{sid}/describe")) {
                    Some(scenario) => logic::check_scenario(&sid, *scenario, &shape, false),
                    None => assert!(shape.calls.is_empty(), "{sid}"),
                }
                continue;
            }
            let Some(handoff) = logic::handoff(*step, &origin, &mut script.world) else {
                assert_eq!(
                    step.get("requests").map_or(0, |r| r.children().count()),
                    0,
                    "{sid}"
                );
                main_answered += 1;
                continue;
            };
            if handoff.name.as_deref() == Some("swarm_publishFiles") {
                // The tag the reference's upload gave the site.
                if let Some(tag) = step
                    .get("result")
                    .and_then(|r| r.get("tagUid"))
                    .filter(|t| t.kind() == Kind::Number)
                {
                    main.world(json!({
                        "grants": grants_json(&script.world),
                        "tags": [[logic::number(tag) as u64, handoff.key.as_str()]],
                    }));
                }
                seeded += 1;
                continue;
            }
            if let Some(change) = case.get("at_execute") {
                script.world.change(&handoff.key, change);
                // The vault's auto-lock as the request reaches the core.
                if change.get("vault").is_some_and(|v| v.is_str("locked")) && unlocked {
                    main.set_vault(false);
                    unlocked = false;
                }
            }
            main.world(json!({ "grants": grants_json(&script.world) }));
            script.key = handoff.key.clone();
            // Main opens the step's subscription under the id the
            // reference's registry gave it.
            if let Some(opened) = step.get("result").and_then(|r| r.get("subscriptionId")) {
                script.subscription_id = logic::string(opened);
            }
            let method = match step.get("method") {
                Some(m) => format!(r#"{{"string":{}}}"#, m.raw()),
                None => wire_typed(logic::get(*step, "method_typed")),
            };
            let params = if handoff.name.as_deref() == Some("swarm_requestAccess") {
                r#"{"object":[]}"#.to_owned()
            } else {
                wire_typed(logic::get(*step, "params"))
            };
            assert!(!swarm_world::has_part(logic::get(*step, "params")), "{sid}");
            let approval = handoff
                .name
                .as_deref()
                .and_then(|name| approval_of(name, *step))
                .map_or(String::new(), |a| format!(r#","approval":"{a}""#));
            let request = format!(r#"{{"method":{method},"params":{params}{approval}}}"#);
            let page = page(handoff.key.as_str());
            let ran = main.play(&mut script, &page, &request);
            played += 1;

            let last = k + 1 == steps.len();
            logic::check_outcome(&sid, want, last, case, *step, &ran.outcome);
            // At the page's timer the core cancels its open call, unless
            // main's answer to it was read first (the event loop takes it
            // as main's cancel reaches the swarm thread): either way the
            // answer is taken and dropped, and nothing is held after.
            let Some(name) = handoff.name.filter(|m| PLAYED.contains(&m.as_str())) else {
                assert!(ran.calls.is_empty() && ran.ready.is_empty(), "{sid}");
                continue;
            };
            // A subscription the page got is the one main opened; one that
            // didn't reach it is closed.
            if name == "swarm_subscribe"
                && matches!(ran.outcome, fc_swarm_provider::machine::Outcome::Result(_))
            {
                assert_eq!(ran.opened.len(), 1, "{sid}: one subscription opened");
                assert!(ran.closed.is_empty(), "{sid}: and kept");
                let result = logic::get(*step, "result");
                assert!(logic::get(result, "kind").is_str(ran.opened[0].kind.as_str()));
                assert!(logic::get(result, "key").is_str(&logic::hex(&ran.opened[0].key)));
                // Its socket, with the mailbox or without, among those the
                // case's main opened.
                let opened = &ran.opened[0];
                let socket = format!(
                    "/{}/subscribe/{}{}",
                    opened.kind.as_str(),
                    logic::hex(&opened.key),
                    if opened.history { "?history=true" } else { "" }
                );
                let sockets = logic::get(case, "websockets").children().map(logic::string);
                assert!(
                    sockets.into_iter().any(|url| url.ends_with(&socket)),
                    "{sid}: its socket and mailbox"
                );
            } else {
                assert_eq!(ran.closed.len(), ran.opened.len(), "{sid}: closed");
            }
            let row = row_of(&name, logic::get(*step, "params"));
            let shape = ran.ran();
            logic::check_row_shape(&sid, grammar, row, &shape);
            match scenarios.get(&sid) {
                Some(scenario) => {
                    assert!(logic::get(*scenario, "row").is_str(row), "{sid}");
                    let earlier = last && want == Want::Exact;
                    let verified = deviation.as_deref() == Some("read-data-verified");
                    if !earlier || verified {
                        logic::check_scenario(&sid, *scenario, &shape, verified);
                    }
                    scenarios_used.insert(sid.clone());
                }
                // A stopped node: the storage reads ask main, which has no
                // node to dial, and the reference made no request.
                None => assert!(
                    ran.calls.is_empty() || want == Want::Transport || script.node.stopped,
                    "{sid}: calls, and no honest scenario"
                ),
            }
        }
    }
    assert_eq!(
        left_out_seen.len(),
        LEFT_OUT.len(),
        "every case left out exists"
    );
    // Every honest scenario of the rows played, but a skipped case's.
    for (sid, scenario) in &scenarios {
        let from = logic::string(logic::get(*scenario, "from"));
        let Some(case_id) = from.strip_prefix("methods/") else {
            continue;
        };
        let row = logic::string(logic::get(*scenario, "row"));
        let played_row = [
            "requestAccess",
            "listFeeds",
            "getCapabilities",
            "readChunk",
            "readSingleOwnerChunk",
            "readData",
            "readFeedEntry_index",
            "readFeedEntry_latest",
            "getUploadStatus",
            "getMessagingIdentity",
            "subscribe",
            "sendPss",
            "sendGsoc",
            "getStorageOwner",
            "getStorageStatus",
            "signIn",
        ];
        if skipped.contains(case_id) || !played_row.contains(&row.as_str()) {
            continue;
        }
        assert!(
            scenarios_used.contains(sid),
            "{sid}: an honest scenario no step played"
        );
    }
    assert_eq!(
        (played, main_answered, seeded, later),
        (824, 61, 7, 0),
        "steps played, main's own, uploads seeded and later cases"
    );
    assert_eq!(scenarios_used.len(), 271);
    assert_eq!((described, chained), (27, 107));
}

/// A `readChunk` of the vectors' 11-byte chunk.
const READ_CHUNK: &str = r#"{"method":{"string":"swarm_readChunk"},"params":{"object":[["reference",{"string":"f9335c1f06d729ae3e725352a445fa01a1e9dc20e937f0ef19ab199b1fb2827b"}]]}}"#;
const SITE: &str = "https://app.example";

fn connected(main: &mut Main) {
    main.world(json!({
        "reset": true,
        "clock": 1_767_225_600_123u64,
        "grants": { SITE: {
            "origin": SITE, "connectedAt": 1, "lastUsed": 1,
            "autoApprove": { "publish": false, "feeds": false, "signing": false, "messaging": false },
        } },
    }));
}

/// The next request the core makes of main.
fn asked(main: &mut Main, method: &str) -> serde_json::Value {
    let message = main.core.recv();
    assert_eq!(message["type"], "request", "expected {method}: {message}");
    assert_eq!(message["method"], method, "{message}");
    message
}

#[test]
fn the_door_answers_before_any_machine_runs() {
    // The Swarm grants haven't moved: not_moved, nothing asked.
    let mut main = swarm_world::main_with(&[], &[]);
    let id = main.request(&page(SITE), READ_CHUNK);
    let answer = main.core.response(id);
    assert_eq!(answer["error"]["code"], "not_moved", "{answer}");
    assert_eq!(answer["error"]["data"], json!({ "store": "swarm" }));

    let mut main = swarm_world::main_stores(&["swarm"], &[], &[]);
    connected(&mut main);
    // A store method before the stores move (D3); main's own unsubscribe
    // (D5); params that aren't typed.
    for (request, code) in [
        (
            r#"{"method":{"string":"swarm_listFeeds"},"params":{"undefined":true}}"#,
            "not_moved",
        ),
        (
            r#"{"method":{"string":"swarm_unsubscribe"},"params":{"undefined":true}}"#,
            "invalid_argument",
        ),
        (
            r#"{"method":"swarm_readChunk","params":{"undefined":true}}"#,
            "invalid_argument",
        ),
    ] {
        let id = main.request(&page(SITE), request);
        let answer = main.core.response(id);
        assert_eq!(answer["error"]["code"], code, "{request}: {answer}");
    }
    // Only a page may call it.
    let id = main.id();
    let answer = main.core.call(
        id,
        "swarm.request",
        serde_json::from_str(READ_CHUNK).unwrap(),
    );
    assert_eq!(answer["error"]["code"], "forbidden", "{answer}");
    settled(&mut main);
}

/// The thread holds nothing, once the writer has told it of the answers
/// it wrote.
fn settled(main: &mut Main) {
    for _ in 0..200 {
        if main.world(json!({})) == json!({ "memory": 0, "requests": 0, "streams": 0 }) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("the thread still holds {}", main.world(json!({})));
}

#[test]
fn admission_busy_and_the_deadline_through_the_pipe() {
    let mut main = swarm_world::main_with(
        &["swarm"],
        &[
            ("FREEDOM_CORED_TEST_SWARM_RUNNING", "1"),
            ("FREEDOM_CORED_TEST_SWARM_WAITING", "0"),
        ],
    );
    connected(&mut main);
    // The first runs, to its readiness check, under a 300 ms deadline.
    let first = main.request(
        &page(SITE),
        &READ_CHUNK.replace(r#""params""#, r#""deadline_ms":300,"params""#),
    );
    let ready = asked(&mut main, "shell.swarm_ready");
    assert_eq!(
        ready["params"],
        json!({ "for": first, "check": "reachable" })
    );
    // The second finds no place and no room to wait: 4900 busy, typed.
    let second = main.request(&page(SITE), READ_CHUNK);
    let answer = main.core.response(second);
    assert_eq!(
        answer["result"],
        json!({ "error_typed": { "object": [
            ["code", { "number": "4900" }],
            ["message", { "string": "busy" }],
            ["data", { "object": [["reason", { "string": "busy" }]] }],
        ] } })
    );
    // At its deadline the first is cancelled, and so is its check: the
    // cancel goes first.
    let cancel = main.core.recv();
    assert_eq!(cancel, json!({ "type": "cancel", "id": ready["id"] }));
    let answer = main.core.response(first);
    assert_eq!(answer["error"]["code"], "cancelled", "{answer}");
    // The check keeps its slot until main's answer; then nothing is held.
    assert_eq!(main.world(json!({}))["requests"], 1);
    main.refuse(
        ready["id"].as_u64().unwrap(),
        json!({ "code": "cancelled", "message": "Cancelled" }),
    );
    settled(&mut main);
}

#[test]
fn a_malformed_answer_ends_the_core() {
    for (what, answer) in [
        (
            "a readiness of another shape",
            json!({ "result": { "ok": "yes" } }),
        ),
        (
            "a refusal of a check never cancelled",
            json!({ "error": { "code": "cancelled", "message": "Cancelled" } }),
        ),
        (
            "a whole call with no body",
            json!({ "call": { "result": { "status": 200, "status_text": "OK", "headers": [] } } }),
        ),
        (
            "base64 that doesn't decode",
            json!({ "call": { "result": { "status": 200, "status_text": "OK", "headers": [], "body_base64": "AQ" } } }),
        ),
        (
            "a chunk past its cap",
            json!({ "call": { "result": { "status": 200, "status_text": "OK", "headers": [],
                "body_base64": base64_of(&[0u8; 4202]) } } }),
        ),
    ] {
        let mut main = swarm_world::main();
        connected(&mut main);
        main.request(&page(SITE), READ_CHUNK);
        let ready = asked(&mut main, "shell.swarm_ready");
        let id = ready["id"].as_u64().unwrap();
        let reply = match answer.get("call") {
            Some(call) => {
                main.answer(id, json!({ "ok": true }));
                let call_id = asked(&mut main, "shell.swarm_api")["id"].as_u64().unwrap();
                json!({ "type": "response", "id": call_id })
                    .as_object()
                    .unwrap()
                    .clone()
                    .into_iter()
                    .chain(call.as_object().unwrap().clone())
                    .collect::<serde_json::Map<_, _>>()
            }
            None => json!({ "type": "response", "id": id })
                .as_object()
                .unwrap()
                .clone()
                .into_iter()
                .chain(answer.as_object().unwrap().clone())
                .collect(),
        };
        main.core.send(&serde_json::Value::Object(reply));
        assert_eq!(main.core.exit_code(Duration::from_secs(10)), 76, "{what}");
    }
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A name-keyed document's page request, `eip1193.request` `eth_accounts`,
/// answered while main serves naming's lookups: its answer.
fn accounts(main: &mut Main, naming: &mut Naming, navigation: u64) -> serde_json::Value {
    let id = main.id();
    let world: serde_json::Value = serde_json::from_str(ACCOUNTS_WORLD).unwrap();
    main.core.send(&json!({
        "type": "request", "id": id, "method": "eip1193.request",
        "params": { "method": "eth_accounts", "params": [], "world": world },
        "context": { "caller": "page", "page": named_page(navigation) },
    }));
    loop {
        let message = main.core.recv();
        match (message["type"].as_str(), message["method"].as_str()) {
            (Some("request"), Some("shell.rpc")) => main.serve_rpc(naming, &message),
            (Some("request"), Some("shell.prefetch")) | (Some("cancel"), _) => {}
            // The page's answer: `{ result }` or `{ error }`.
            (Some("response"), _) if message["id"] == id => {
                return message["result"]["result"].clone();
            }
            _ => panic!("{message}"),
        }
    }
}

/// eip1193.json's `name-accounts-honest` world: the Identity & Wallet
/// switch on, the abandon wallet first.
const ACCOUNTS_WORLD: &str = r#"{"enabled":true,"chain":null,"window_chain":null,"wallets":[{"index":0,"name":"Main Wallet","address":"0x9858EfFD232B4033E47d90003D41EC34EcaEda94","type":"mnemonic"}],"networks":{"1":{"name":"Ethereum","available":true},"100":{"name":"Gnosis","available":true}},"active":0}"#;

/// `getUploadStatus` of a tag the site doesn't own: refused once the live
/// facts are read, `tag_ownership_mismatch` while the name holds and the
/// document is live, `NO_ADDRESS` once the name doesn't serve its key.
const UNOWNED_STATUS: &str = r#"{"method":{"string":"swarm_getUploadStatus"},"params":{"object":[["tagUid",{"number":"7"}]]}}"#;

fn reason(outcome: &fc_swarm_provider::machine::Outcome) -> String {
    let fc_swarm_provider::machine::Outcome::Error(failure) = outcome else {
        panic!("{outcome:?}")
    };
    failure
        .data
        .as_ref()
        .unwrap()
        .get("reason")
        .as_js_string()
        .unwrap()
        .as_str()
        .to_owned()
}

/// A name-keyed document (D1, through the pipe): the swarm thread checks
/// the name with the core's own naming before main's recheck; a check that
/// fails ends the document's binding for good, for every later check of
/// either family: a later Swarm check resolves nothing, an EIP-1193
/// failure refuses a Swarm check, and a Swarm failure an EIP-1193 one. A
/// new document binds again.
#[test]
fn a_failed_name_ends_the_binding_for_swarm_and_ethereum() {
    let mut main = swarm_world::main_with(
        &["swarm"],
        &[("FREEDOM_CORED_TEST_EIP1193_NAMES_UNCACHED", "1")],
    );
    main.configure_naming();
    // The dApp grant main still writes: a holding name reveals the account.
    let dapp = json!({ swarm_world::NAME: {
        "origin": swarm_world::NAME, "connectedAt": 1, "lastUsed": 1, "walletIndex": 0,
        "chainId": 100, "autoApprove": { "signing": false, "transactions": [] },
    } });
    std::fs::write(
        main.core.grant_root.join("dapp-permissions.json"),
        dapp.to_string(),
    )
    .unwrap();
    main.world(json!({
        "reset": true,
        "clock": 1_767_225_600_123u64,
        "grants": { swarm_world::NAME: {
            "origin": swarm_world::NAME, "connectedAt": 1, "lastUsed": 1,
            "autoApprove": { "publish": false, "feeds": false, "signing": false, "messaging": false },
        } },
    }));
    let mut script = Script {
        world: logic::TestWorld::new(1_767_225_600_123),
        node: logic::Node::new(),
        readiness: Ok(()),
        subscribe_check: None,
        mailbox: (true, true),
        subscription_id: SUBSCRIPTION_ID.to_owned(),
        key: fc_json::JsString::from(swarm_world::NAME),
        naming: Some(Naming::new()),
        parts: std::collections::BTreeMap::new(),
        write_node: None,
        chain: None,
    };
    let names = |script: &mut Script, names: &[Name]| {
        script.naming.as_mut().unwrap().names.extend(names);
    };
    let checks = |script: &Script| script.naming.as_ref().unwrap().checks;

    // The name holds: main's recheck, then the method's own refusal.
    names(&mut script, &[Name::Serves]);
    let ran = main.play(&mut script, &named_page(1), UNOWNED_STATUS);
    assert_eq!((checks(&script), ran.rechecks), (1, 1));
    assert_eq!(reason(&ran.outcome), "tag_ownership_mismatch");

    // It fails: NO_ADDRESS, no recheck; and the document's next request
    // resolves nothing, whatever the name would answer now.
    names(&mut script, &[Name::Fails]);
    let ran = main.play(&mut script, &named_page(1), UNOWNED_STATUS);
    assert_eq!((checks(&script), ran.rechecks), (2, 0));
    assert_eq!(reason(&ran.outcome), "no_address");
    let ran = main.play(&mut script, &named_page(1), UNOWNED_STATUS);
    assert_eq!((checks(&script), ran.rechecks), (2, 0));
    assert_eq!(reason(&ran.outcome), "no_address");
    // ...and the document's EIP-1193 checks read it too: no account, and
    // nothing resolved.
    let mut naming = script.naming.take().unwrap();
    assert_eq!(accounts(&mut main, &mut naming, 1), json!([]));
    assert_eq!(naming.checks, 2);

    // An EIP-1193 check that finds the name moved ends a new document's
    // binding: its Swarm check resolves nothing.
    naming.names.extend([Name::Moved]);
    assert_eq!(accounts(&mut main, &mut naming, 2), json!([]));
    assert_eq!(naming.checks, 3);
    script.naming = Some(naming);
    let ran = main.play(&mut script, &named_page(2), UNOWNED_STATUS);
    assert_eq!((checks(&script), ran.rechecks), (3, 0));
    assert_eq!(reason(&ran.outcome), "no_address");

    // A document whose name holds reveals the account through both of its
    // EIP-1193 checks, and binds on.
    let mut naming = script.naming.take().unwrap();
    naming.names.extend([Name::Serves, Name::Serves]);
    assert_eq!(
        accounts(&mut main, &mut naming, 3),
        json!(["0x9858EfFD232B4033E47d90003D41EC34EcaEda94"])
    );
    assert_eq!(naming.checks, 5);
    script.naming = Some(naming);
}

/// An address for main's own read on the chain thread.
const OWN_READ: &str = "0x1111111111111111111111111111111111111111";

/// A 32-byte word of zeros: a stale reply's wrong `remainingBalance`.
const ZERO_WORD: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// The chain reads `case`'s description recorded, in order: each
/// `eth_call`'s data, its result and whether it was verified.
fn chain_reads(case: fc_json::index::Value<'_, '_>) -> Vec<(String, String, bool)> {
    let step = logic::get(case, "steps").children().next().unwrap();
    logic::get(step, "events")
        .children()
        .filter_map(|e| e.get("chain"))
        .map(|c| {
            (
                logic::string(logic::get(c, "data")),
                logic::string(logic::get(c, "result")),
                logic::get(c, "verified").kind() == Kind::True,
            )
        })
        .collect()
}

/// Main's RPC answering those reads.
fn chain_of(reads: &[(String, String, bool)]) -> ChainScript {
    ChainScript {
        calls: reads
            .iter()
            .map(|(data, result, _)| (data.clone(), result.clone()))
            .collect(),
        ..ChainScript::default()
    }
}

/// Plays `case`'s one description (`swarm.describe`, its step's params)
/// with the chain thread's reads answered by `chain`, calling `idle` as the
/// play waits: what it did, and the reference's answer.
fn describe<'a>(
    main: &mut Main,
    case: fc_json::index::Value<'a, 'a>,
    keys: &logic::Keys,
    chain: &Rc<RefCell<ChainScript>>,
    idle: &mut dyn FnMut(&mut Main) -> Option<u64>,
) -> (swarm_world::Played, fc_json::index::Value<'a, 'a>) {
    let step = logic::get(case, "steps").children().next().unwrap();
    let mark = logic::get(step, "events")
        .children()
        .find_map(|e| e.get("describe"))
        .unwrap();
    let mut script = Script {
        world: logic::TestWorld::of(case),
        node: logic::Node::of(case, keys),
        readiness: logic::publish_readiness(case),
        subscribe_check: None,
        mailbox: logic::mailbox(case),
        subscription_id: SUBSCRIPTION_ID.to_owned(),
        key: logic::js(logic::get(mark, "key")),
        naming: None,
        parts: std::collections::BTreeMap::new(),
        write_node: None,
        chain: Some(Rc::clone(chain)),
    };
    main.world(json!({
        "reset": true,
        "clock": script.world.now,
        "grants": grants_json(&script.world),
    }));
    let request = format!(
        r#"{{"method":{{"string":"swarm_addBatch"}},"params":{}}}"#,
        wire_typed(logic::get(step, "params"))
    );
    main.describe = true;
    let describer = page(script.key.as_str());
    let ran = main.play_with(&mut script, &describer, &request, idle);
    main.describe = false;
    (ran, logic::get(mark, "outcome"))
}

/// Main's own `chain.request` on Gnosis, while a description reads it.
fn own_read(main: &mut Main) -> u64 {
    let id = main.id();
    main.core.send(&json!({
        "type": "request", "id": id, "method": "chain.request",
        "params": {
            "chain_id": 100, "method": "eth_getBalance", "params": [OWN_READ, "latest"],
            "include_trust": false, "background": false, "profile": "default",
            "deadline_ms": 60_000,
        },
        "context": { "caller": "shell" },
    }));
    id
}

/// What each read asked of the endpoints: the data, in order, and the
/// endpoints each went to.
fn reads_asked(chain: &ChainScript) -> Vec<(String, std::collections::BTreeSet<String>)> {
    let mut out: Vec<(String, std::collections::BTreeSet<String>)> = Vec::new();
    for (endpoint, what) in chain.asked.iter().filter(|(_, w)| w.starts_with("0x")) {
        match out.last_mut() {
            Some((last, endpoints)) if last == what => {
                endpoints.insert(endpoint.clone());
            }
            _ => out.push((what.clone(), [endpoint.clone()].into())),
        }
    }
    out
}

/// swarm_addBatch's description through the core's own chain reads
/// (design 0015, "the swarm thread reads the chain"; Codex's review of
/// core #681): each `Need::Chain` crosses the event loop and the real chain
/// thread, whose router asks main's `shell.rpc` for Gnosis, and its reply
/// comes back to the description. It fails if a reply is lost, crossed or
/// loses its verified bit:
/// - a quorum's agreement on all three reads is a verified description,
///   and Direct's an unverified one, each the reference's answer;
/// - main's own read on the chain thread, while the description's first
///   read is held, keeps its own answer, and the description its own;
/// - a cancel while a read is out answers `cancelled` and holds nothing,
///   and that read's late reply, a wrong one, lands in no later
///   description's read.
#[test]
fn a_description_reads_the_chain_through_the_chain_thread() {
    let text = logic::text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let keys_text = logic::text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = logic::keys(&keys_index);
    let case_of = |id: &str| {
        logic::get(index.root(), "methods")
            .children()
            .find(|c| logic::get(*c, "id").is_str(id))
            .unwrap_or_else(|| panic!("{id}"))
    };
    let configure = |main: &mut Main, read: &[&str]| {
        let id = main.id();
        let reply = main
            .core
            .call(id, "chain.configure", json!({ "chains": [gnosis(read)] }));
        assert!(reply["result"].is_object(), "{reply}");
    };
    let all: std::collections::BTreeSet<String> =
        CHAIN_ENDPOINTS.iter().map(|e| (*e).to_owned()).collect();
    let direct: std::collections::BTreeSet<String> = ["g1".to_owned()].into();
    let mut main = swarm_world::main();
    main.import_vault();

    // Verified: the quorum agrees on each read. The first is held while
    // main's own read goes through the chain thread and is answered.
    configure(&mut main, &["quorum"]);
    let verified = case_of("add-batch-verified");
    let reads = chain_reads(verified);
    assert_eq!(reads.len(), 3);
    assert!(reads.iter().all(|(_, _, v)| *v));
    let chain = Rc::new(RefCell::new(chain_of(&reads)));
    chain
        .borrow_mut()
        .methods
        .insert("eth_getBalance".into(), "0x2a".into());
    chain.borrow_mut().hold = Some(reads[0].0.clone());
    let mut own = None;
    let (ran, want) = describe(&mut main, verified, &keys, &chain, &mut |main| {
        let mut chain = chain.borrow_mut();
        let Some(id) = own else {
            if chain.held.is_empty() {
                return None;
            }
            own = Some(own_read(main));
            return own;
        };
        if main.answers.contains_key(&id) && chain.hold.is_some() {
            chain.hold = None;
            let result = chain.calls[&reads[0].0].clone();
            for message in std::mem::take(&mut chain.held) {
                main.answer(
                    message["id"].as_u64().unwrap(),
                    rpc_reply(&message, &result),
                );
            }
        }
        None
    });
    logic::check_answer("add-batch-verified", want, &ran.outcome);
    let own = main.answers.remove(&own.unwrap()).unwrap();
    assert_eq!(own["result"]["result"], "0x2a", "{own}");
    assert_eq!(own["result"]["verified"], true, "{own}");
    let ran_reads = reads_asked(&chain.borrow());
    assert_eq!(
        ran_reads,
        reads
            .iter()
            .map(|(data, _, _)| (data.clone(), all.clone()))
            .collect::<Vec<_>>()
    );

    // Unverified: Direct answers each read.
    configure(&mut main, &["direct"]);
    let unverified = case_of("add-batch-all-unverified");
    let reads = chain_reads(unverified);
    assert!(reads.iter().all(|(_, _, v)| !*v));
    let chain = Rc::new(RefCell::new(chain_of(&reads)));
    let (ran, want) = describe(&mut main, unverified, &keys, &chain, &mut |_| None);
    logic::check_answer("add-batch-all-unverified", want, &ran.outcome);
    assert_eq!(
        reads_asked(&chain.borrow()),
        reads
            .iter()
            .map(|(data, _, _)| (data.clone(), direct.clone()))
            .collect::<Vec<_>>()
    );

    // Cancelled with its second read out: `cancelled`, and nothing held
    // (`play` checks the thread's memory and requests).
    configure(&mut main, &["quorum"]);
    let reads = chain_reads(verified);
    let chain = Rc::new(RefCell::new(chain_of(&reads)));
    chain.borrow_mut().hold = Some(reads[1].0.clone());
    let mut cancelled = false;
    let (ran, _) = describe(&mut main, verified, &keys, &chain, &mut |main| {
        if !cancelled && !chain.borrow().held.is_empty() {
            let request = main.last_request();
            main.core.send(&json!({ "type": "cancel", "id": request }));
            cancelled = true;
        }
        None
    });
    assert!(
        matches!(ran.outcome, fc_swarm_provider::machine::Outcome::Cancelled),
        "{:?}",
        ran.outcome
    );
    let stale = std::mem::take(&mut chain.borrow_mut().held);
    assert!(!stale.is_empty());

    // The next description holds the same read: the stale one's reply, a
    // wrong one (nothing left), comes first, then its own. It is the
    // reference's answer only if the stale reply was dropped.
    let next = Rc::new(RefCell::new(chain_of(&reads)));
    next.borrow_mut().hold = Some(reads[1].0.clone());
    let mut stage = 0;
    let (ran, want) = describe(&mut main, verified, &keys, &next, &mut |main| {
        let mut next = next.borrow_mut();
        match stage {
            0 if !next.held.is_empty() => {
                for message in &stale {
                    main.answer(
                        message["id"].as_u64().unwrap(),
                        rpc_reply(message, ZERO_WORD),
                    );
                }
                stage = 1;
            }
            // An idle more: the stale reply has crossed the chain thread.
            1 => stage = 2,
            2 => {
                next.hold = None;
                let result = next.calls[&reads[1].0].clone();
                for message in std::mem::take(&mut next.held) {
                    main.answer(
                        message["id"].as_u64().unwrap(),
                        rpc_reply(&message, &result),
                    );
                }
                stage = 3;
            }
            _ => {}
        }
        None
    });
    logic::check_answer("add-batch-verified", want, &ran.outcome);
    assert_eq!(stage, 3);
}

/// An approved ACT read past one frame (#697's fifth look):
/// `swarm_openAct` only reads (`READ_METHODS`). The `open-act-granted`
/// case, its body 768 KiB (1 MiB of Base64): with main's fragments the
/// typed data comes whole; on a hello offering streams alone it can't go,
/// and is refused `too_large` as a read is, never answered with its state
/// unknown. The core answers on either way.
#[test]
fn a_large_act_read_is_a_read() {
    // The case's own text (the file holds strings serde_json won't read),
    // its body grown.
    let all = logic::text_of("swarm.json");
    let all_index = Index::new(&all).unwrap();
    let raw = logic::get(all_index.root(), "methods")
        .children()
        .find(|c| logic::get(*c, "id").is_str("open-act-granted"))
        .unwrap()
        .raw()
        .to_owned();
    let body = r#""body": "shared with you""#;
    assert_eq!(raw.matches(body).count(), 1);
    let text = raw.replace(body, &format!(r#""body": "{}""#, "a".repeat(768 * 1024)));
    let index = Index::new(&text).unwrap();
    let case = index.root();
    let keys_text = logic::text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = logic::keys(&keys_index);
    let step = logic::get(case, "steps").children().next().unwrap();
    for fragments in [true, false] {
        let mut main = if fragments {
            swarm_world::main()
        } else {
            let mut main = swarm_world::main_stream_only(&["swarm"]);
            main.too_large_read = true;
            main
        };
        main.import_vault();
        let origin = logic::js(logic::get(case, "origin"));
        let mut script = Script {
            world: logic::TestWorld::of(case),
            node: logic::Node::of(case, &keys),
            readiness: logic::publish_readiness(case),
            subscribe_check: None,
            mailbox: logic::mailbox(case),
            subscription_id: SUBSCRIPTION_ID.to_owned(),
            key: origin.clone(),
            naming: None,
            parts: std::collections::BTreeMap::new(),
            write_node: None,
            chain: None,
        };
        main.world(json!({
            "reset": true, "clock": script.world.now, "grants": grants_json(&script.world),
        }));
        let handoff = logic::handoff(step, &origin, &mut script.world).unwrap();
        main.world(json!({ "grants": grants_json(&script.world) }));
        script.key = handoff.key.clone();
        let request = format!(
            r#"{{"method":{{"string":"swarm_openAct"}},"params":{},"approval":"auto"}}"#,
            wire_typed(logic::get(step, "params"))
        );
        let page = page(handoff.key.as_str());
        let ran = main.play(&mut script, &page, &request);
        if fragments {
            let fc_swarm_provider::machine::Outcome::Result(result) = &ran.outcome else {
                panic!("{:?}", ran.error);
            };
            let fc_swarm_provider::value::Value::Object(members) = result else {
                panic!("an object");
            };
            let data = members.iter().find(|(k, _)| k.as_str() == "data").unwrap();
            let fc_swarm_provider::value::Value::String(data) = &data.1 else {
                panic!("data");
            };
            assert_eq!(data.len(), 1 << 20);
        } else {
            let error = ran.error.as_ref().expect("an error");
            assert_eq!(error["code"], "too_large", "{error}");
            assert_eq!(error["data"]["reason"], "reply_too_large", "{error}");
        }
        // The core answers on.
        main.world(json!({}));
    }
}

/// A sign-in's description (design 0015's amendment "A feed write's
/// publisher before its prompt") and then its request, through the binary,
/// in `sign-in-expiry`'s world: the description names the moment its expiry
/// brings the refusal; the request on the case's clock signs as the
/// reference's did; the same request at that moment gets exactly the
/// description's refusal, before the vault or the node is asked.
#[test]
fn a_sign_in_s_description_is_its_request_s_moment() {
    use fc_swarm_provider::machine::{Failure, Outcome};
    use fc_swarm_provider::value::Value as Typed;
    let text = logic::text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let keys_text = logic::text_of("keys.json");
    let keys_index = Index::new(&keys_text).unwrap();
    let keys = logic::keys(&keys_index);
    let case = logic::get(index.root(), "methods")
        .children()
        .find(|c| logic::get(*c, "id").is_str("sign-in-expiry"))
        .unwrap();
    let mut main = swarm_world::main();
    main.import_vault();
    let origin = logic::js(logic::get(case, "origin"));
    let mut script = Script {
        world: logic::TestWorld::of(case),
        node: logic::Node::of(case, &keys),
        readiness: logic::publish_readiness(case),
        subscribe_check: None,
        mailbox: logic::mailbox(case),
        subscription_id: SUBSCRIPTION_ID.to_owned(),
        key: origin.clone(),
        naming: None,
        parts: std::collections::BTreeMap::new(),
        write_node: None,
        chain: None,
    };
    main.world(json!({
        "reset": true,
        "clock": script.world.now,
        "grants": grants_json(&script.world),
    }));
    let step = logic::get(case, "steps").children().next().unwrap();
    let handoff = logic::handoff(step, &origin, &mut script.world).unwrap();
    main.world(json!({ "grants": grants_json(&script.world) }));
    script.key = handoff.key.clone();
    let params = wire_typed(logic::get(step, "params"));
    let at = page(handoff.key.as_str());
    // The description: the moment, and the refusal it brings.
    main.describe = true;
    let described = main.play(
        &mut script,
        &at,
        &format!(r#"{{"method":{{"string":"swarm_signIn"}},"params":{params}}}"#),
    );
    main.describe = false;
    let refusal = Failure::invalid_params("expirationTime is in the past", "invalid_params");
    let ms = 1_767_312_000_000_u64;
    assert_eq!(
        described.outcome,
        Outcome::Result(Typed::object([(
            "expiry",
            Typed::object([
                ("ms", Typed::Number(ms as f64)),
                ("refusal", refusal.value())
            ])
        )]))
    );
    assert!(described.calls.is_empty() && described.rechecks == 0);
    assert!(script.world.now < ms);
    // The request on the case's clock: signed, as the reference's was.
    let approval = approval_of("swarm_signIn", step).unwrap();
    let request = format!(
        r#"{{"method":{{"string":"swarm_signIn"}},"params":{params},"approval":"{approval}"}}"#
    );
    let signed = main.play(&mut script, &at, &request);
    logic::check_outcome(
        "sign-in-expiry",
        Want::Reference,
        true,
        case,
        step,
        &signed.outcome,
    );
    // The same request at the description's moment: its refusal, nothing
    // asked of the node.
    script.world.now = ms;
    main.world(json!({ "clock": ms }));
    let late = main.play(&mut script, &at, &request);
    assert_eq!(late.outcome, Outcome::Error(refusal));
    assert!(late.calls.is_empty() && late.ready.is_empty());
}

/// `swarm.describe`'s params check (`check: "params"`, design 0015's
/// amendment "A request's params before its prompt") through the binary:
/// each request's own refusal for its params, or `null`, at once. The site
/// is connected and has no other grant (no storage grant for the sign-in):
/// the check reads none. It asks main nothing, makes no node call and
/// holds nothing after it. (The engine's own test holds the grants' lock
/// and fills every place while it asks: `a_params_check_takes_no_place_store_read_or_lock`.)
#[test]
fn a_params_check_asks_nothing() {
    let mut main = swarm_world::main_with(&["swarm"], &[]);
    connected(&mut main);
    main.describe = true;
    let checked = |main: &mut Main, method: &str, params: &str| {
        let request =
            format!(r#"{{"method":{{"string":"{method}"}},"params":{params},"check":"params"}}"#);
        let id = main.request(&page(SITE), &request);
        // The answer comes first: nothing was asked of main.
        let message = main.core.recv();
        assert_eq!(message["type"], "response", "{method}: {message}");
        assert_eq!(message["id"], id, "{method}: {message}");
        message["result"].clone()
    };
    // The answer in the typed form, as a request's.
    let error = |code: &str, message: &str, reason: &str| {
        json!({ "error_typed": { "object": [
            ["code", { "number": code }],
            ["message", { "string": message }],
            ["data", { "object": [["reason", { "string": reason }]] }],
        ] } })
    };
    let null = json!({ "result_typed": { "null": true } });
    let nonce = |nonce: &str| format!(r#"{{"object":[["nonce",{{"string":"{nonce}"}}]]}}"#);
    assert_eq!(
        checked(&mut main, "swarm_signIn", &nonce("abc1234")),
        error(
            "-32602",
            "nonce must be at least 8 alphanumeric characters",
            "invalid_params"
        )
    );
    assert_eq!(checked(&mut main, "swarm_signIn", &nonce("abcd1234")), null);
    // A batch ID that isn't one, with no storage grant either.
    let add = r#"{"object":[["batchId",{"string":"0x12"}]]}"#;
    assert_eq!(
        checked(&mut main, "swarm_addBatch", add),
        error(
            "-32602",
            "batchId must be 64 hex characters",
            "invalid_batch_id"
        )
    );
    // A feed write's empty entry, which its request refuses at the write.
    let empty = r#"{"object":[["name",{"string":"posts"}],["data",{"string":""}]]}"#;
    assert_eq!(
        checked(&mut main, "swarm_writeFeedEntry", empty),
        error(
            "-32602",
            "A feed entry needs at least 1 byte of data",
            "payload_too_large"
        )
    );
    // Bytes as their request carries them, a part main holds: its
    // declared length checked, no part asked for (the answer comes first).
    let entry = |bytes: u64| {
        format!(
            r#"{{"object":[["name",{{"string":"posts"}}],["data",{{"string_bytes":{bytes},"part":0}}]]}}"#
        )
    };
    assert_eq!(
        checked(&mut main, "swarm_writeFeedEntry", &entry(65_537)),
        null
    );
    let over = checked(&mut main, "swarm_writeFeedEntry", &entry(10_485_761));
    assert_eq!(
        over,
        json!({ "error_typed": { "object": [
            ["code", { "number": "-32602" }],
            ["message", { "string": "Payload exceeds maximum size of 10485760 bytes" }],
            ["data", { "object": [
                ["reason", { "string": "payload_too_large" }],
                ["limit", { "number": "10485760" }],
                ["actual", { "number": "10485761" }],
            ] }],
        ] } })
    );
    // A read main never asks about, with params its request refuses: null.
    assert_eq!(
        checked(&mut main, "swarm_readChunk", r#"{"object":[]}"#),
        null
    );
    // `swarm_unsubscribe`, main's own, has nothing to check either.
    assert_eq!(
        checked(&mut main, "swarm_unsubscribe", r#"{"object":[]}"#),
        null
    );
    // An unknown method, as its request answers it.
    let unknown = checked(&mut main, "swarm_nothing", r#"{"object":[]}"#);
    assert_eq!(
        unknown["error_typed"]["object"][0],
        json!(["code", { "number": "4200" }]),
        "{unknown}"
    );
    // `swarm.request` takes no check.
    main.describe = false;
    let id = main.request(
        &page(SITE),
        r#"{"method":{"string":"swarm_readChunk"},"params":{"object":[]},"check":"params"}"#,
    );
    let answer = main.core.response(id);
    assert_eq!(answer["error"]["code"], "invalid_argument", "{answer}");
    settled(&mut main);
}

/// Sends `swarm.describe`'s params check of a sign-in with `nonce` from
/// `SITE`: its request ID.
fn send_checked_sign_in(main: &mut Main, nonce: &str) -> u64 {
    main.describe = true;
    let request = format!(
        r#"{{"method":{{"string":"swarm_signIn"}},"params":{{"object":[["nonce",{{"string":"{nonce}"}}]]}},"check":"params"}}"#
    );
    let id = main.request(&page(SITE), &request);
    main.describe = false;
    id
}

/// The next message, which must come within five seconds: the check's
/// answer, sent while something else holds the core.
fn answered_within(main: &mut Main, id: u64) -> serde_json::Value {
    let message = main
        .core
        .recv_or_closed(Duration::from_secs(5))
        .expect("the core ended")
        .unwrap_or_else(|| panic!("no answer to {id}: the check waited"));
    assert_eq!(message["type"], "response", "{message}");
    assert_eq!(message["id"], id, "{message}");
    message["result"].clone()
}

/// The two answers of a short and a valid nonce's checks.
fn sign_in_answers() -> (serde_json::Value, serde_json::Value) {
    let refused = json!({ "error_typed": { "object": [
        ["code", { "number": "-32602" }],
        ["message", { "string": "nonce must be at least 8 alphanumeric characters" }],
        ["data", { "object": [["reason", { "string": "invalid_params" }]] }],
    ] } });
    (refused, json!({ "result_typed": { "null": true } }))
}

/// A params check doesn't wait for the swarm thread's load (Codex's second
/// look at #766): with the stores' load held, both a short and a valid
/// nonce's checks are answered, each within five seconds, before the load
/// is released; the thread takes its mailbox only after.
#[test]
fn a_params_check_waits_for_no_load() {
    let hold = tempfile::tempdir().unwrap();
    let release = hold.path().join("loaded");
    let mut main = swarm_world::main_with(
        &["swarm"],
        &[(
            "FREEDOM_CORED_TEST_SWARM_LOAD_HOLD",
            release.to_str().unwrap(),
        )],
    );
    let (refused, passes) = sign_in_answers();
    let short = send_checked_sign_in(&mut main, "abc1234");
    assert_eq!(answered_within(&mut main, short), refused);
    let valid = send_checked_sign_in(&mut main, "abcd1234");
    assert_eq!(answered_within(&mut main, valid), passes);
    std::fs::write(&release, "").unwrap();
    // A round trip through the thread, now loaded.
    main.world(json!({}));
}

/// A params check doesn't wait for a write that holds the Swarm grants'
/// lock (Codex's second look at #766): two checks, then another site's
/// connect whose write holds the lock until released. Both checks are
/// answered while it holds it; the connect after its release.
#[test]
fn a_params_check_waits_for_no_grant_save() {
    let hold = tempfile::tempdir().unwrap();
    let file = hold.path().join("grant-hold");
    let mut main = swarm_world::main_with(
        &["swarm"],
        &[(
            "FREEDOM_CORED_TEST_GRANT_WRITE_HOLD",
            file.to_str().unwrap(),
        )],
    );
    connected(&mut main);
    // The next Swarm grant write holds its lock.
    std::fs::write(&file, "swarm").unwrap();
    let short = send_checked_sign_in(&mut main, "abc1234");
    let valid = send_checked_sign_in(&mut main, "abcd1234");
    let connect = main.id();
    main.core.send(&json!({
        "type": "request", "id": connect, "method": "approval.grant",
        "params": { "store": "swarm", "change": { "op": "connect" } },
        "context": { "caller": "page", "page": page("https://other.example") },
    }));
    let held = hold.path().join("grant-hold.held");
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while !held.exists() && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(held.exists(), "the connect's write never held its lock");
    let (refused, passes) = sign_in_answers();
    assert_eq!(answered_within(&mut main, short), refused);
    assert_eq!(answered_within(&mut main, valid), passes);
    std::fs::write(hold.path().join("grant-hold.release"), "").unwrap();
    let reply = main.core.response(connect);
    assert!(reply["result"].is_object(), "the connect: {reply}");
}
