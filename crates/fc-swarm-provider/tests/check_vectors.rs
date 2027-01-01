//! The params check (`swarm.describe`'s `check: "params"`, design 0015's
//! amendment "A request's params before its prompt") against
//! vectors/swarm.json's `methods`. The check is a pure function of the
//! call, the page's key and the clock ([`check`]): it has no world to read
//! and no ask to leave open.
//!
//! **Each step that reached the core** (main's dispatcher handed it to the
//! service: [`handoff`]) is checked on the step's clock and key, as main
//! would ask before its prompt, and the check's answer is held to the
//! step's own: the case's `core` on its last step where a deviation changes
//! it, else the step's recorded answer.
//! - **The check refuses:** the request refused with exactly that (code,
//!   message, data); never a request that went through. The one other case
//!   is pinned, step by step: nine SOCs whose owner is one of Freedom's
//!   keys, which their request refuses `freedom_identity` before it checks
//!   the signature, and the check with the signature's own refusal.
//! - **The check passes:** the request went through, or it was refused on
//!   the state (a grant, a feed, the vault, the node, the chain, the rate),
//!   never on its params with -32602 for one of the 16 methods checked; six
//!   such refusals the node or a missing document gave are named.
//! - **A method main never asks about** (the public reads, whose params
//!   their request still refuses), or that takes no params, always passes.
//!
//! **Each step main's dispatcher refused itself** with -32602 before any
//! hand-off (its own checks of `openAct`'s, `deriveSharedSecrets`' and
//! `subscribe`'s params, and `addBatch`'s description), which the harness
//! above never sees, is checked too, with no grant in play: the check gives
//! that refusal, or passes where the description refused on the chain.
//!
//! The vector records the reference's dispatcher, which prompted first and
//! refused after: the steps where it showed a prompt and then refused with
//! the params' own -32602 are the ones main now refuses before any prompt
//! (deviation `params-before-prompt`); their count is pinned.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use fc_json::index::{Index, Kind, Value as V};
use fc_swarm_provider::machine::{Call, Failure, KNOWN_METHODS, Outcome, Request, check};
use fc_swarm_provider::value::Value;

/// The methods main asks the user about that take params: each has a
/// check of its own. Every other method passes.
const CHECKED: [&str; 16] = [
    "swarm_publishData",
    "swarm_publishFiles",
    "swarm_publishChunk",
    "swarm_getUploadStatus",
    "swarm_createFeed",
    "swarm_updateFeed",
    "swarm_writeFeedEntry",
    "swarm_writeSingleOwnerChunk",
    "swarm_publishSingleOwnerChunk",
    "swarm_deriveSharedSecrets",
    "swarm_sendPss",
    "swarm_sendGsoc",
    "swarm_subscribe",
    "swarm_openAct",
    "swarm_addBatch",
    "swarm_signIn",
];

/// The -32602 refusals that come from the state, not the params: a feed's
/// record, a written index, the rate, a batch's chain reads and claims, an
/// ACT share's or a chunk's absence on the node, a site's subscriptions or
/// batches past their bound.
const STATE_REASONS: [&str; 17] = [
    "feed_not_found",
    "feed_owner_changed",
    "index_already_exists",
    "rate_limited",
    "batch_in_use",
    "batch_not_found",
    "not_batch_owner",
    "batch_expired",
    "limit_exceeded",
    "act_not_found",
    "content_not_found",
    "chunk_not_found",
    "feed_empty",
    "entry_not_found",
    "chunk_type_mismatch",
    "too_many_subscriptions",
    "data_too_large",
];

/// `publishSingleOwnerChunk` checks its owner against Freedom's keys (the
/// vault) and the node's readiness before the signature. These nine SOCs'
/// owners are Freedom's keys and their signatures don't recover to them:
/// each request answers 4100 `freedom_identity`, and the check, which reads
/// neither, the signature's own refusal ([`signature_refused`]). Both refuse
/// it. Every one is prompted. In the vector's order.
const OWNER_FIRST: [&str; 9] = [
    "publish-soc-owner-bee-wallet/0",
    "publish-soc-owner-bee-wallet-locked/0",
    "publish-soc-owner-bee-wallet-not-in-meta/0",
    "publish-soc-owner-bee-wallet-no-meta/0",
    "publish-soc-owner-user-wallet/0",
    "publish-soc-owner-user-wallet-locked/0",
    "publish-soc-owner-second-account/0",
    "publish-soc-owner-device-account/0",
    "publish-soc-owner-before-readiness/0",
];

/// What their requests answer, as the vector records it.
const FREEDOM_IDENTITY: &str = r#"{"code":4100,"message":"The owner is one of Freedom's own identities; use swarm_writeSingleOwnerChunk or a feed method","data":{"reason":"freedom_identity"}}"#;

/// What the check answers them: the signature's refusal, as
/// `publish-soc-signed-by-another`'s request answers it, compared whole as
/// the daemon sends it (no member JSON's text would drop).
fn signature_refused() -> Outcome {
    Outcome::Error(Failure {
        code: -32602,
        message: "The signature does not recover to owner for this identifier and chunk".into(),
        data: Some(Value::object([("reason", Value::str("invalid_signature"))])),
    })
}

/// Steps refused with a -32602 whose reason a params check also gives, but
/// which the state gave, in the vector's order: each with whose refusal it
/// is.
const STATE_REFUSED: [(&str, &str); 6] = [
    (
        "subscribe-no-page/0",
        "a subscription needs a document, which a direct call has none of",
    ),
    (
        "subscribe-pss-history-starting-node/0",
        "the node has no PSS mailbox for `history`",
    ),
    (
        "subscribe-pss-history-starting-node-no-grant/0",
        "the node has no PSS mailbox for `history`",
    ),
    ("open-act-node-400/0", "the node refused the ACT read, 400"),
    (
        "add-batch-connect-400-relay/0",
        "Ant's connect refused the relay, 400",
    ),
    (
        "add-batch-connect-400-relay-chain-capability/0",
        "Ant's connect refused the relay, 400",
    ),
];

/// The step's answer as the core gives it: `(true, None)` for a result,
/// `(false, Some((code, reason)))` for an error.
fn answer_of(answer: V<'_, '_>) -> (bool, Option<(f64, Option<String>)>) {
    if answer.get("result").is_some()
        || answer.get("result_typed").is_some()
        || answer.get("result_digest").is_some()
    {
        return (true, None);
    }
    let error = answer
        .get("error")
        .or_else(|| answer.get("error_typed"))
        .unwrap_or_else(|| {
            panic!(
                "no answer: {}",
                &answer.raw()[..answer.raw().len().min(200)]
            )
        });
    // An `error_typed` is `{ object: [[k, v], …] }`: its code and reason
    // are read from the pairs.
    if answer.get("error").is_some() {
        let reason = error
            .get("data")
            .and_then(|d| d.get("reason"))
            .filter(|r| r.kind() == Kind::String)
            .map(string);
        return (false, Some((number(get(error, "code")), reason)));
    }
    let pairs: Vec<_> = get(error, "object").children().collect();
    let member = |name: &str| {
        pairs.iter().find_map(|pair| {
            let mut it = pair.children();
            let (k, v) = (it.next().unwrap(), it.next().unwrap());
            (string(k) == name).then_some(v)
        })
    };
    let code: f64 = string(get(member("code").unwrap(), "number"))
        .parse()
        .unwrap();
    let reason = member("data").and_then(|data| {
        get(data, "object").children().find_map(|pair| {
            let mut it = pair.children();
            let (k, v) = (it.next().unwrap(), it.next().unwrap());
            (string(k) == "reason").then(|| string(get(v, "string")))
        })
    });
    (false, Some((code, reason)))
}

/// The step's recorded error as JSON text, where it is plain JSON.
fn error_text(answer: V<'_, '_>) -> Option<String> {
    answer
        .get("error")
        .map(|error| error.stringify(fc_json::index::KeyOrder::Property))
}

#[test]
fn every_step_s_params_check_is_its_own_refusal() {
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let (mut checked, mut matched, mut passed) = (0, 0, 0);
    // The steps the reference prompted for and the core then refuses with
    // -32602, and those of them the check refuses so, before any prompt.
    let (mut prompted_refused, mut before_prompt) = (0, 0);
    let mut owner_first = Vec::new();
    let mut state_refused = Vec::new();
    // The others the check refuses as their request did, by method.
    let mut unprompted: std::collections::BTreeMap<String, usize> = Default::default();
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        let steps: Vec<_> = get(case, "steps").children().collect();
        let mut world = TestWorld::of(case);
        let origin = js(get(case, "origin"));
        // A deviation's `core` object is the core's answer on the last
        // step; a text describes one no params decide.
        let core = case
            .get("deviation")
            .and_then(|_| case.get("core"))
            .filter(|core| core.kind() == Kind::Object);
        for (k, step) in steps.iter().enumerate() {
            let sid = format!("{id}/{k}");
            if let Some(clock) = step.get("clock") {
                world.now = number(clock) as u64;
            }
            let Some(handoff) = handoff(*step, &origin, &mut world) else {
                continue;
            };
            let call = Call {
                method: handoff.method.clone(),
                params: handoff.params.clone(),
                key: handoff.key.clone(),
                approval: None,
                approved_owner: None,
            };
            let outcome = check(&call, world.now);
            checked += 1;
            let want = match core {
                Some(core) if k + 1 == steps.len() => core,
                _ => *step,
            };
            let (ok, error) = answer_of(want);
            let name = handoff.name.clone().unwrap_or_default();
            let prompted = step
                .get("events")
                .is_some_and(|e| e.children().any(|ev| ev.get("prompt").is_some()));
            let refused_32602 = error.as_ref().is_some_and(|(code, _)| *code == -32602.0);
            if prompted && refused_32602 {
                prompted_refused += 1;
            }
            // A method main never asks about, or that takes no params, has
            // nothing to check (an unknown one is answered as the request
            // answers it).
            if !CHECKED.contains(&name.as_str()) && KNOWN_METHODS.contains(&name.as_str()) {
                assert_eq!(outcome, Outcome::Result(Value::Null), "{sid}");
            }
            if OWNER_FIRST.contains(&sid.as_str()) {
                assert!(prompted, "{sid}");
                assert_eq!(error_text(want).as_deref(), Some(FREEDOM_IDENTITY), "{sid}");
                assert_eq!(outcome, signature_refused(), "{sid}");
                owner_first.push(sid);
                continue;
            }
            match &outcome {
                Outcome::Error(_) => {
                    assert!(!ok, "{sid}: the check refuses what the request did");
                    // The very refusal, code, message and data.
                    check_answer(&sid, want, &outcome);
                    matched += 1;
                    if prompted && refused_32602 {
                        before_prompt += 1;
                    } else {
                        *unprompted.entry(name.clone()).or_insert(0) += 1;
                    }
                }
                Outcome::Result(value) => {
                    assert_eq!(*value, Value::Null, "{sid}");
                    // Refused with -32602, it is the state's.
                    if let Some((code, reason)) = &error
                        && *code == -32602.0
                        && CHECKED.contains(&name.as_str())
                        && !reason
                            .as_deref()
                            .is_some_and(|r| STATE_REASONS.contains(&r))
                    {
                        let named = STATE_REFUSED.iter().find(|(s, _)| *s == sid);
                        assert!(
                            named.is_some_and(|(_, why)| !why.is_empty()),
                            "{sid}: the request refused its params ({reason:?}), the check didn't"
                        );
                        state_refused.push(sid.clone());
                    }
                    passed += 1;
                }
                other => panic!("{sid}: {other:?}"),
            }
        }
    }
    assert_eq!(owner_first, OWNER_FIRST, "every pinned SOC, in order");
    assert_eq!(
        state_refused,
        STATE_REFUSED.map(|(sid, _)| sid.to_owned()),
        "every named state refusal"
    );
    // Every step that reached the core, checked: 199 refused as their
    // request refused them, the 9 pinned SOCs, 1,093 passed. Of the 189 the
    // reference prompted for and the core then refuses with -32602 (the 186
    // the vector records, and the 3 a deviation's `core` refuses:
    // `signed-soc-low-s`, `sign-in-expiry`, `feed-entry-bound`), 173 are
    // now refused before the prompt (`params-before-prompt`), the other 16
    // on the state.
    assert_eq!(
        (checked, matched, owner_first.len(), passed),
        (1301, 199, 9, 1093)
    );
    assert_eq!((prompted_refused, before_prompt), (189, 173));
    // The other 26 the check refuses as their request did: the upload
    // statuses' and the subscriptions' (no approval prompt, but their
    // hand-off), and the method's own five (missing or not a string, and
    // three names no method has).
    let unprompted: Vec<_> = unprompted.iter().map(|(m, n)| (m.as_str(), *n)).collect();
    assert_eq!(
        unprompted,
        [
            ("", 2),
            ("swarm_ReadChunk", 1),
            ("swarm_getUploadStatus", 8),
            ("swarm_mint", 1),
            ("swarm_subscribe", 13),
            ("toString", 1),
        ]
    );
}

/// Main's own refusals before any hand-off whose -32602 the state gave: a
/// PSS mailbox `history` needs, which only the bundled node has.
const MAIN_STATE_REFUSED: [(&str, &str); 2] = [
    (
        "subscribe-pss-history-other-node/0",
        "the node isn't the bundled one, which has the PSS mailbox",
    ),
    (
        "subscribe-pss-history-other-node-no-grant/0",
        "the node isn't the bundled one, which has the PSS mailbox",
    ),
];

/// The steps main's dispatcher refused itself with -32602, before any
/// hand-off: its own checks of a request's params (`openAct`,
/// `deriveSharedSecrets`, `subscribe`'s `history`), and `addBatch`'s
/// description through the core, which reads the params before the chain.
/// The check, with no grant in play, gives each that refusal, but where the
/// state gave it: the description's chain reads, and the PSS mailbox
/// ([`MAIN_STATE_REFUSED`]).
#[test]
fn every_refusal_main_made_before_its_hand_off_is_the_check_s() {
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let mut counts: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        let origin = js(get(case, "origin"));
        let mut now = number(get(case, "clock")) as u64;
        for (k, step) in get(case, "steps").children().enumerate() {
            let sid = format!("{id}/{k}");
            if let Some(clock) = step.get("clock") {
                now = number(clock) as u64;
            }
            let events: Vec<_> = step
                .get("events")
                .map(|e| e.children().collect())
                .unwrap_or_default();
            let page = step.get("page").is_none_or(|p| p.kind() != Kind::False);
            let handed = events.iter().any(|e| e.get("service").is_some());
            let Some((code, reason)) = answer_of(step).1 else {
                continue;
            };
            if handed || !page || code != -32602.0 {
                continue;
            }
            let name = string(get(step, "method"));
            let call = Call {
                method: Value::String(js(get(step, "method"))),
                params: typed(get(step, "params")),
                key: origin.clone(),
                approval: None,
                approved_owner: None,
            };
            let outcome = check(&call, now);
            let tally = counts.entry(name).or_default();
            match &outcome {
                Outcome::Error(_) => {
                    check_answer(&sid, step, &outcome);
                    tally.0 += 1;
                }
                Outcome::Result(_) => {
                    assert!(
                        reason
                            .as_deref()
                            .is_some_and(|r| STATE_REASONS.contains(&r))
                            || MAIN_STATE_REFUSED.iter().any(|(s, _)| *s == sid),
                        "{sid}: main refused its params ({reason:?}), the check didn't"
                    );
                    tally.1 += 1;
                }
                other => panic!("{sid}: {other:?}"),
            }
        }
    }
    // Each method's refusals the check gives, and the state's it doesn't:
    // the description's chain reads (9), the PSS mailbox (2).
    let counts: Vec<_> = counts
        .iter()
        .map(|(m, (refused, state))| (m.as_str(), *refused, *state))
        .collect();
    assert_eq!(
        counts,
        [
            ("swarm_addBatch", 23, 9),
            ("swarm_deriveSharedSecrets", 12, 0),
            ("swarm_openAct", 24, 0),
            ("swarm_subscribe", 4, 2),
        ]
    );
}

/// A sign-in's description (`swarm.describe` of `swarm_signIn`, design
/// 0015's amendment "A feed write's publisher before its prompt") on `now`:
/// it asks nothing, so it has its outcome at once.
fn describe_sign_in(key: &fc_json::JsString, params: Value, now: u64) -> Outcome {
    let call = Call {
        method: Value::str("swarm_signIn"),
        params,
        key: key.clone(),
        approval: None,
        approved_owner: None,
    };
    let mut world = TestWorld::new(now);
    let mut request = Request::describe(&call, &mut world);
    assert!(request.take_effects().is_empty(), "it asks nothing");
    request.outcome().expect("answered at once").clone()
}

/// What a sign-in's description says of it, held to its params check,
/// which is its request's own check: refused as the check refuses it on
/// the same clock; else `{ expiry: null }` for a sign-in with no expiry,
/// or `{ expiry: { ms, refusal } }` where the check passes at `ms - 1` and
/// gives exactly `refusal` at `ms`. Returns `ms`, if there is one.
fn sign_in_described(id: &str, key: &fc_json::JsString, params: &Value, now: u64) -> Option<u64> {
    let call = |now| {
        check(
            &Call {
                method: Value::str("swarm_signIn"),
                params: params.clone(),
                key: key.clone(),
                approval: None,
                approved_owner: None,
            },
            now,
        )
    };
    let described = describe_sign_in(key, params.clone(), now);
    let checked = call(now);
    if let Outcome::Error(_) = checked {
        assert_eq!(described, checked, "{id}: the check's refusal");
        return None;
    }
    let Outcome::Result(value) = &described else {
        panic!("{id}: {described:?}");
    };
    let expiry = value.get("expiry");
    if *expiry == Value::Null {
        assert_eq!(*value, Value::object([("expiry", Value::Null)]), "{id}");
        // No expiry: the check passes whenever it is asked.
        assert_eq!(call(u64::MAX >> 11), Outcome::Result(Value::Null), "{id}");
        return None;
    }
    let Value::Number(ms) = expiry.get("ms") else {
        panic!("{id}: {expiry:?}");
    };
    assert!(ms.fract() == 0.0 && *ms > now as f64, "{id}: {ms}");
    let ms = *ms as u64;
    let Outcome::Error(refusal) = call(ms) else {
        panic!("{id}: the check passes at the expiry");
    };
    assert_eq!(
        *expiry.get("refusal"),
        refusal.value(),
        "{id}: the refusal it brings"
    );
    assert_eq!(
        call(ms - 1),
        Outcome::Result(Value::Null),
        "{id}: still passes"
    );
    assert_eq!(
        *value,
        Value::object([(
            "expiry",
            Value::object([
                ("ms", Value::Number(ms as f64)),
                ("refusal", refusal.value())
            ])
        )]),
        "{id}"
    );
    Some(ms)
}

/// Every sign-in step of the vector that reached the core, described on
/// its clock: each refused as its params check refuses it, or passing with
/// the moment its expiry brings the check's refusal.
#[test]
fn every_sign_in_s_description_is_its_params_check() {
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let (mut refused, mut plain, mut expiring) = (0, 0, 0);
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        let mut world = TestWorld::of(case);
        let origin = js(get(case, "origin"));
        for (k, step) in get(case, "steps").children().enumerate() {
            let sid = format!("{id}/{k}");
            if let Some(clock) = step.get("clock") {
                world.now = number(clock) as u64;
            }
            let Some(handoff) = handoff(step, &origin, &mut world) else {
                continue;
            };
            if handoff.name.as_deref() != Some("swarm_signIn") {
                continue;
            }
            let passes = matches!(
                check(
                    &Call {
                        method: handoff.method.clone(),
                        params: handoff.params.clone(),
                        key: handoff.key.clone(),
                        approval: None,
                        approved_owner: None,
                    },
                    world.now
                ),
                Outcome::Result(_)
            );
            match sign_in_described(&sid, &handoff.key, &handoff.params, world.now) {
                Some(_) => expiring += 1,
                None if passes => plain += 1,
                None => refused += 1,
            }
        }
    }
    // The 16 sign-ins refused on their params (the page's origin among
    // them), the 21 with no expiry, and the two with one still ahead
    // (`sign-in-expiry`, `sign-in-expiry-offset-fraction`).
    assert_eq!((refused, plain, expiring), (16, 21, 2));
}

/// The expiries main's own copy of the core's reading got subtly wrong or
/// had to work hard for (freedom-browser's page-swarm.js `signInExpiryMs`,
/// which the description replaces): a fraction read to its first three
/// digits before hour 24 is tested, a day past the month's end, an offset,
/// a leap day. Each description's moment is exactly where the check starts
/// refusing.
#[test]
fn a_sign_in_s_expiry_is_the_moment_its_check_refuses() {
    let key = fc_json::JsString::from("https://app.example");
    let now = 1_767_225_600_123; // 2026-01-01T00:00:00.123Z
    let cases = [
        ("2026-01-02T00:00:00Z", 1_767_312_000_000),
        ("2026-01-01T24:00:00.0001Z", 1_767_312_000_000),
        ("2026-02-30T00:00:00Z", 1_772_409_600_000),
        ("2026-06-01T12:00:00.5+02:00", 1_780_308_000_500),
        ("2028-02-29T00:00:00.999-00:30", 1_835_397_000_999),
    ];
    for (text, want) in cases {
        let params = Value::object([
            ("nonce", Value::str("k7Xf2Qp9rTz4")),
            ("expirationTime", Value::str(text)),
        ]);
        assert_eq!(
            sign_in_described(text, &key, &params, now),
            Some(want),
            "{text}"
        );
    }
    // Past, or no time at all: the check's own refusal.
    for text in [
        "2026-01-01T00:00:00.123Z",
        "2026-01-01T24:00:00.0001+24:00",
        "2026-13-01T00:00:00Z",
    ] {
        let params = Value::object([
            ("nonce", Value::str("k7Xf2Qp9rTz4")),
            ("expirationTime", Value::str(text)),
        ]);
        assert_eq!(sign_in_described(text, &key, &params, now), None, "{text}");
        assert!(
            matches!(describe_sign_in(&key, params, now), Outcome::Error(_)),
            "{text}"
        );
    }
}
