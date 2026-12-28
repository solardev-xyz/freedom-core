//! The params check (`swarm.describe`'s `check: "params"`, design 0015's
//! amendment "A request's params before its prompt") against
//! vectors/swarm.json's `methods`.
//!
//! **Each step that reached the core** (main's dispatcher handed it to the
//! service: [`handoff`]) is checked under the case's world and the step's
//! clock, as main would ask before its prompt, and the check's answer is
//! held to the step's own: the case's `core` on its last step where a
//! deviation changes it, else the step's recorded answer.
//! - **The check refuses:** the request refused with exactly that (code,
//!   message, data), or with a refusal of the state checked before the
//!   params, which main's own checks before the prompt give first (a site
//!   not connected, no storage grant): never a request that went through.
//! - **The check passes:** the request went through, or it was refused on
//!   the state (a grant, a feed, the vault, the node, the chain, the
//!   rate), never on its params with -32602.
//! - **A method main never asks about** (the public reads), or that takes
//!   no params, always passes.
//!
//! The vector records the reference's dispatcher, which prompted first and
//! refused after: the steps where it showed a prompt and then refused with
//! the params' own -32602 are the ones main now refuses before any prompt
//! (deviation `params-before-prompt`); their count is pinned.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use fc_json::index::{Index, Kind, Value as V};
use fc_swarm_provider::machine::{Call, Failure, KNOWN_METHODS, Outcome, Request};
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

/// A refusal of the state checked before the params: the connection, or
/// the storage grant a storage method needs first.
fn before_params(code: f64, reason: Option<&str>) -> bool {
    code == 4100.0 && matches!(reason, Some("not_connected" | "storage_not_granted"))
}

/// `publishSingleOwnerChunk` checks its owner against Freedom's keys (the
/// vault) and the node's readiness before the signature: where the owner
/// is one of Freedom's keys, the request answers `freedom_identity` (or
/// `vault_locked` where the addresses aren't known) and the check, which
/// reads neither, the signature's own refusal. Both refuse it.
fn owner_first(method: &str, check: &Failure, code: f64, reason: Option<&str>) -> bool {
    let signature = check.data.as_ref().is_some_and(|data| {
        data.get("reason").as_js_string().map(|r| r.as_str()) == Some("invalid_signature")
    });
    method == "swarm_publishSingleOwnerChunk"
        && signature
        && matches!(
            (code, reason),
            (4100.0, Some("freedom_identity")) | (-32603.0, Some("vault_locked"))
        )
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

#[test]
fn every_step_s_params_check_is_its_own_refusal() {
    let text = text_of("swarm.json");
    let index = Index::new(&text).unwrap();
    let (mut checked, mut matched, mut state_first, mut passed) = (0, 0, 0, 0);
    // The steps the reference prompted for and then refused with -32602,
    // and those of them the check refuses, before any prompt.
    let (mut prompted_refused, mut before_prompt) = (0, 0);
    let mut state_refused = Vec::new();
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
            let request = Request::check(&call, &mut world);
            let outcome = request.outcome().unwrap().clone();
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
            if prompted && error.as_ref().is_some_and(|(code, _)| *code == -32602.0) {
                prompted_refused += 1;
            }
            // A method main never asks about, or that takes no params, has
            // nothing to check (an unknown one is answered as the request
            // answers it).
            if !CHECKED.contains(&name.as_str()) && KNOWN_METHODS.contains(&name.as_str()) {
                assert_eq!(outcome, Outcome::Result(Value::Null), "{sid}");
            }
            match &outcome {
                Outcome::Error(failure) => {
                    assert!(!ok, "{sid}: the check refuses what the request did");
                    let (code, reason) = error.clone().unwrap();
                    if before_params(code, reason.as_deref())
                        || owner_first(&name, failure, code, reason.as_deref())
                    {
                        state_first += 1;
                        continue;
                    }
                    // The very refusal, code, message and data.
                    check_answer(&sid, want, &outcome);
                    matched += 1;
                    if prompted {
                        before_prompt += 1;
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
    // Each named state refusal met.
    assert_eq!(
        state_refused,
        STATE_REFUSED.map(|(sid, _)| sid.to_owned()),
        "every named state refusal"
    );
    // Every step that reached the core, checked: 199 refused as their
    // request refused them, 9 whose owner the request refused first. Of
    // the 189 the reference prompted for and the core then refuses with
    // -32602 (the 186 the vector records, and the 3 a deviation's `core`
    // refuses: `signed-soc-low-s`, `sign-in-expiry`, `feed-entry-bound`),
    // 173 are now refused before the prompt (`params-before-prompt`), the
    // other 16 on the state.
    assert_eq!(
        (checked, matched, state_first, passed),
        (1301, 199, 9, 1093)
    );
    assert_eq!((prompted_refused, before_prompt), (189, 173));
}
