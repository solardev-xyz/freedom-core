//! Discarding on desktop (design 0025, DSK-6b; Q32): `send.discard` is
//! main's, with the user's `intent-discard` token, bound as an
//! `intent-close` is, to the payment and every hash it has, in the journal's
//! order. The core spends it under the account's turn once `may` offers
//! `discard`, then voids the payment under 0005's conditions. A resend's
//! and a closing's tokens are read in the same order. 0022's own
//! discard cases run on desktop too (`sends::again_on_desktop`), each with
//! the token main asks for.

use super::sends::{GWEI, Payer, accepts, coins, journal, refuses, unsent};
use super::*;

/// What main binds a discard's token to (design 0025, "Held payments on
/// desktop"): the payment as the journal has it, and every hash it has, in
/// order (`intents.get`, as the harness reads it for a closing).
fn binding(payer: &mut Payer, intent: &Value) -> Value {
    let got = payer.call("intents.get", json!({ "intent_id": intent }));
    let view = &got["result"]["intent"];
    let hashes = view["hashes"].as_array().unwrap().iter();
    json!({
        "intent_id": view["intentId"], "chain_id": view["chainId"].to_string(),
        "sender": view["sender"], "nonce": view["nonce"].to_string(),
        "hashes": hashes.map(|of| of["hash"].clone()).collect::<Vec<_>>(),
    })
}

/// The user's `intent-discard` for `payload`.
fn discards(payer: &mut Payer, payload: &Value) -> String {
    payer.issues(json!({ "kind": "intent-discard", "payload": payload }))
}

/// The user's `intent-discard` for the payment `intent`, as the journal has
/// it now: the one main asks for.
fn users(payer: &mut Payer, intent: &Value) -> String {
    let bound = binding(payer, intent);
    discards(payer, &bound)
}

fn discard(payer: &mut Payer, intent: &Value, token: &str) -> Value {
    payer.call(
        "send.discard",
        json!({ "intent_id": intent, "token": token }),
    )
}

fn not_offered(answer: &Value) {
    assert_eq!(code(answer), "invalid_argument", "{answer}");
    assert_eq!(
        answer["error"]["data"]["code"], "SEND_NOT_OFFERED",
        "{answer}"
    );
}

fn refused_as(answer: &Value, reason: &str) {
    assert_eq!(code(answer), "not_authorized", "{answer}");
    assert_eq!(answer["error"]["data"]["reason"], reason, "{answer}");
}

/// How many payments the journal holds as given up: by a `void` line, or
/// by the tombstone compaction leaves of one (`closed: "voided"`).
fn voids(payer: &Payer) -> usize {
    let lines = payer.journal();
    let voided = |line: &&Value| {
        line["type"] == "void" || (line["type"] == "tombstone" && line["closed"] == "voided")
    };
    lines.iter().filter(voided).count()
}

/// A payment that never left, in this start of the core: `send.list`
/// offers `discard`, and `send.discard` with the user's token voids it, the
/// journal synced before the answer, and its nonce is free again. Without a
/// token it is `invalid_argument`; an empty one is given, not missing; a
/// token of other hashes, of another payment or of another kind is refused
/// `mismatch`. Each is burnt, and nothing is voided.
#[test]
fn a_payment_that_never_left_is_given_up_with_the_users_token() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let first = payer.sends(&coins(5));
        let intent = first["error"]["data"]["intent_id"].clone();
        let held = payer.held_payments();
        assert_eq!(held[0]["may"], json!(["again", "discard"]), "{held:?}");
        let bound = binding(&mut payer, &intent);
        assert_eq!(bound["hashes"], json!([held[0]["hash"]]));
        // None at all: refused before the turn.
        let bare = json!({ "intent_id": intent });
        let missing = payer.shell.call("shell", "send.discard", bare);
        assert_eq!(code(&missing), "invalid_argument", "{missing}");
        assert!(missing["error"]["data"].get("code").is_none(), "{missing}");
        // An empty one is given: offered, and its spend refuses it.
        refused_as(&discard(&mut payer, &intent, ""), "no_token");
        // Tokens for anything else are spent, and refused.
        let mut other_hashes = bound.clone();
        other_hashes["hashes"] = json!([format!("0x{}", "11".repeat(32))]);
        let mut more_hashes = bound.clone();
        more_hashes["hashes"]
            .as_array_mut()
            .unwrap()
            .push(json!(format!("0x{}", "22".repeat(32))));
        let mut other_payment = bound.clone();
        other_payment["intent_id"] = json!("7b0c6c1e-0c62-4a6e-9a49-0d6a3f6d1a07");
        let mut other_nonce = bound.clone();
        other_nonce["nonce"] = json!("8");
        let tokens = [
            discards(&mut payer, &other_hashes),
            discards(&mut payer, &more_hashes),
            discards(&mut payer, &other_payment),
            discards(&mut payer, &other_nonce),
            payer.issues(json!({ "kind": "intent-close", "payload": bound })),
            payer.confirms(0, &coins(5)),
        ];
        for token in tokens {
            refused_as(&discard(&mut payer, &intent, &token), "mismatch");
            refused_as(&discard(&mut payer, &intent, &token), "unknown_token");
        }
        assert_eq!(voids(&payer), 0);
        let held = payer.held_payments();
        assert_eq!(held[0]["may"], json!(["again", "discard"]), "{held:?}");
        // The user's, bound to the payment as the journal has it.
        payer.events.clear();
        let token = discards(&mut payer, &bound);
        let given_up = discard(&mut payer, &intent, &token);
        assert_eq!(given_up["result"], json!({}), "{given_up}");
        assert_eq!(voids(&payer), 1);
        assert!(payer.held_payments().is_empty());
        assert!(payer.events.iter().any(|event| event == "send.changed"));
        // Once: the payment no longer waits, before any token is read.
        let twice = discard(&mut payer, &intent, &token);
        assert_eq!(twice["error"]["data"]["code"], "INTENT_NOT_HELD", "{twice}");
        // Its nonce is free, and nothing of it went out or has a row.
        payer.broadcasts = VecDeque::from([accepts()]);
        let next = payer.sends(&coins(6));
        assert_eq!(next["result"]["nonce"], 7, "{next}");
        assert_eq!(payer.history().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// 0005's conditions, each unmet: a handoff that didn't end `not_sent`, one
/// of an earlier start of the core, and a held payment of the account at a
/// higher nonce. `may` offers no discard, and `send.discard` with the
/// user's token, bound to the payment as it is, is `SEND_NOT_OFFERED`: the
/// token burnt, nothing voided.
#[test]
fn what_0005_doesnt_void_isnt_offered_whatever_the_token() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        // A node refused it, or it may be out.
        for answer in [
            refuses(-32000, "insufficient funds for gas * price + value"),
            refuses(-32603, "Internal error"),
            accepts(),
        ] {
            payer.broadcasts = VecDeque::from([answer.clone()]);
            let sent = payer.sends(&coins(5));
            let intent = match sent["result"]["intent_id"].is_string() {
                true => sent["result"]["intent_id"].clone(),
                false => sent["error"]["data"]["intent_id"].clone(),
            };
            let held = payer.held_payments();
            let this = held
                .iter()
                .find(|held| held["intent_id"] == intent)
                .unwrap();
            let may = this["may"].as_array().unwrap();
            assert!(!may.contains(&json!("discard")), "{answer}: {this}");
            let token = users(&mut payer, &intent);
            not_offered(&discard(&mut payer, &intent, &token));
        }
        assert_eq!(voids(&payer), 0);
        assert_eq!(payer.shell.close(), End::Closed);
        // Two that never left, the second above the first.
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let lower = payer.sends(&coins(5))["error"]["data"]["intent_id"].clone();
        let upper = payer.sends(&coins(6))["error"]["data"]["intent_id"].clone();
        let held = payer.held_payments();
        assert_eq!(
            (&held[0]["may"], &held[1]["may"]),
            (&json!(["again"]), &json!(["again", "discard"])),
            "{held:?}"
        );
        let early = users(&mut payer, &lower);
        not_offered(&discard(&mut payer, &lower, &early));
        let token = users(&mut payer, &upper);
        assert_eq!(discard(&mut payer, &upper, &token)["result"], json!({}));
        // The lower one may go now; the token presented while it couldn't
        // was burnt all the same.
        let held = payer.held_payments();
        assert_eq!(held[0]["may"], json!(["again", "discard"]), "{held:?}");
        refused_as(&discard(&mut payer, &lower, &early), "unknown_token");
        assert_eq!(voids(&payer), 1);
        assert_eq!(payer.shell.close(), End::Closed);
        // Of an earlier start: each start of the core is a run.
        let mut payer = Payer::over(root.path());
        payer.opens();
        let held = payer.held_payments();
        assert_eq!(
            (&held[0]["attention"], &held[0]["may"]),
            (&json!("not-sent"), &json!(["again"])),
            "{held:?}"
        );
        let token = users(&mut payer, &lower);
        not_offered(&discard(&mut payer, &lower, &token));
        assert_eq!(voids(&payer), 1);
        assert_eq!(payer.held_payments().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A replacement is offered only after a try that may be out, or that a
/// node refused over its fees, and either rules a void out. So a discard
/// after a replacement is `SEND_NOT_OFFERED` before its token is compared:
/// a token given before the replacement, whose hashes no longer match, is
/// refused as not offered, not as `mismatch`, and so is one of the hashes
/// the payment has now.
#[test]
fn a_discard_after_a_replacement_isnt_offered() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([refuses(-32000, "transaction underpriced")]);
        let first = payer.sends(&coins(5));
        let intent = first["error"]["data"]["intent_id"].clone();
        let before = users(&mut payer, &intent);
        let raised = json!({
            "max_fee_per_gas": (78 * GWEI).to_string(),
            "max_priority_fee_per_gas": (22 * GWEI / 10).to_string(),
        });
        let replace = payer.issues(json!({
            "kind": "intent-replace", "fee_ack": true,
            "payload": { "intent_id": intent, "fees": raised },
        }));
        payer.broadcasts = VecDeque::from([unsent()]);
        let params = json!({ "intent_id": intent, "fees": raised, "token": replace });
        let replaced = payer.call("send.replace", params);
        assert_eq!(
            replaced["error"]["data"]["outcome"], "not_sent",
            "{replaced}"
        );
        let now = binding(&mut payer, &intent);
        assert_eq!(now["hashes"].as_array().unwrap().len(), 2);
        let held = payer.held_payments();
        let may = held[0]["may"].as_array().unwrap();
        assert!(!may.contains(&json!("discard")), "{held:?}");
        not_offered(&discard(&mut payer, &intent, &before));
        let after = discards(&mut payer, &now);
        not_offered(&discard(&mut payer, &intent, &after));
        assert_eq!(voids(&payer), 0);
        assert_eq!(payer.held_payments().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A discard and a resend of one payment wait at its account's turn. The
/// first to have it decides: a resend first hands the payment over, so the
/// discard behind it finds it under way, `SEND_NOT_OFFERED`, its token
/// burnt; a discard first voids it, and the resend behind it finds it no
/// longer held, nothing sent.
#[test]
fn a_discard_and_a_resend_at_the_accounts_turn() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let first = payer.sends(&coins(5));
        let intent = first["error"]["data"]["intent_id"].clone();
        // A new payment holds the turn at its count, which then fails: it
        // takes no nonce, and the two behind it have the turn in order.
        let behind = |payer: &mut Payer, methods: [&str; 2]| {
            payer.holds("eth_getTransactionCount");
            let holder = payer.starts(0, &coins(1));
            payer.holding(1);
            let mut ids = Vec::new();
            let mut tokens = Vec::new();
            for method in methods {
                let params = payer.mains_token(method, json!({ "intent_id": intent }));
                tokens.push(params["token"].as_str().unwrap().to_owned());
                ids.push(payer.shell.begin("shell", method, params));
            }
            payer.count = json!("0x");
            payer.lets_go();
            let refused = payer.answer(holder);
            assert_eq!(refused["error"]["data"]["outcome"], "not_sent", "{refused}");
            payer.count = json!("0x7");
            let answers: Vec<Value> = ids.into_iter().map(|id| payer.answer(id)).collect();
            (answers, tokens)
        };
        let tried = payer.sent().len();
        let (answers, tokens) = behind(&mut payer, ["send.again", "send.discard"]);
        assert_eq!(
            answers[0]["error"]["data"]["outcome"], "not_sent",
            "{answers:?}"
        );
        not_offered(&answers[1]);
        assert_eq!(payer.sent().len(), tried + 1);
        assert_eq!(voids(&payer), 0);
        // Its try never left either: it may be given up now, and the token
        // that lost the race was burnt.
        let held = payer.held_payments();
        assert_eq!(held[0]["may"], json!(["again", "discard"]), "{held:?}");
        refused_as(&discard(&mut payer, &intent, &tokens[1]), "unknown_token");
        // The other way round.
        let tried = payer.sent().len();
        let (answers, _) = behind(&mut payer, ["send.discard", "send.again"]);
        assert_eq!(answers[0]["result"], json!({}), "{answers:?}");
        let data = &answers[1]["error"]["data"];
        assert_eq!(data["code"], "INTENT_NOT_HELD", "{answers:?}");
        assert_eq!(payer.sent().len(), tried);
        assert_eq!(voids(&payer), 1);
        assert!(payer.held_payments().is_empty());
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// The core killed once the void is written: the next start lists nothing
/// of the payment, and its nonce goes to the next one.
#[test]
fn a_core_killed_after_the_void_lists_nothing() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let first = payer.sends(&coins(5));
        let intent = first["error"]["data"]["intent_id"].clone();
        let token = users(&mut payer, &intent);
        assert_eq!(discard(&mut payer, &intent, &token)["result"], json!({}));
        let Payer { shell, .. } = payer;
        shell.killed();
        // Written and synced before the answer: compacted, the journal
        // keeps the payment's tombstone alone.
        let lines = journal(root.path());
        assert_eq!(lines.len(), 1, "{lines:?}");
        let (line, closed) = (&lines[0], json!("voided"));
        assert_eq!((&line["intent_id"], &line["closed"]), (&intent, &closed));
        let mut payer = Payer::over(root.path());
        payer.opens();
        assert!(payer.held_payments().is_empty());
        payer.broadcasts = VecDeque::from([accepts()]);
        let next = payer.sends(&coins(6));
        assert_eq!(next["result"]["nonce"], 7, "{next}");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// `intent-discard` is a wallet kind: minted only under `shell`, and spent
/// only by `send.discard`. Presented to `approval.spend`, or to a resend,
/// it is refused and burnt.
#[test]
fn an_intent_discard_is_mains_and_spent_only_by_a_discard() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let first = payer.sends(&coins(5));
        let intent = first["error"]["data"]["intent_id"].clone();
        let bound = binding(&mut payer, &intent);
        let asked = json!({ "kind": "intent-discard", "payload": bound });
        let chrome = payer.shell.call("chrome", "approval.issue", asked.clone());
        assert_eq!(code(&chrome), "forbidden", "{chrome}");
        let by_page = payer.shell.call("page", "approval.issue", asked);
        assert_eq!(code(&by_page), "forbidden", "{by_page}");
        // `approval.spend` doesn't spend it, and burns it.
        let token = discards(&mut payer, &bound);
        let spend = json!({ "token": token, "kind": "intent-discard", "payload": bound });
        let spent = payer.call("approval.spend", spend);
        refused_as(&spent, "mismatch");
        refused_as(&discard(&mut payer, &intent, &token), "unknown_token");
        // Nor does a resend, which a discard's token doesn't authorize.
        let token = discards(&mut payer, &bound);
        let params = json!({ "intent_id": intent, "token": token });
        refused_as(&payer.call("send.again", params), "mismatch");
        refused_as(&discard(&mut payer, &intent, &token), "unknown_token");
        assert_eq!(voids(&payer), 0);
        let token = discards(&mut payer, &bound);
        assert_eq!(discard(&mut payer, &intent, &token)["result"], json!({}));
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A discard's token dies (Codex's review of #801, A2). At its turn a
/// discard reads `may` first, whatever the token: a payment a resend has
/// sent since is `SEND_NOT_OFFERED`, and one still offered hears the
/// spend's `expired`, nothing voided. While it waits behind another
/// request, it ends at its token's death, as any does.
#[test]
fn a_discards_token_that_dies() {
    const CLOCK: &str = "FREEDOM_CORED_TEST_APPROVAL_CLOCK";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let clock = root.path().join("clock");
        set_clock(&clock, 1_000_000);
        let env = [(CLOCK, clock.as_os_str())];
        if !in_child("desktop_discard::a_discards_token_that_dies", &env) {
            return;
        }
        let clock = std::env::var(CLOCK).unwrap();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let first = payer.sends(&coins(5));
        let sent_since = first["error"]["data"]["intent_id"].clone();
        let early = users(&mut payer, &sent_since);
        payer.broadcasts = VecDeque::from([accepts()]);
        let again = payer.call("send.again", json!({ "intent_id": sent_since }));
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        // Its token dead, the turn free: not offered, as any token would be.
        set_clock(&clock, 1_120_000);
        not_offered(&discard(&mut payer, &sent_since, &early));
        // Still offered: the spend refuses the dead token.
        payer.broadcasts = VecDeque::from([unsent()]);
        let next = payer.sends(&coins(6));
        let offered = next["error"]["data"]["intent_id"].clone();
        let held = payer.held_payments();
        assert_eq!(held[1]["may"], json!(["again", "discard"]), "{held:?}");
        let dying = users(&mut payer, &offered);
        set_clock(&clock, 1_240_000);
        refused_as(&discard(&mut payer, &offered, &dying), "expired");
        assert_eq!(voids(&payer), 0);
        // Waiting behind a payment whose count is held, whose token lives
        // on: it ends at its own token's death.
        let waiting = users(&mut payer, &offered);
        set_clock(&clock, 1_300_000);
        payer.holds("eth_getTransactionCount");
        let holder = payer.starts(0, &coins(1));
        payer.holding(1);
        let params = json!({ "intent_id": offered, "token": waiting });
        let id = payer.shell.begin("shell", "send.discard", params);
        set_clock(&clock, 1_360_000);
        refused_as(&payer.answer(id), "expired");
        payer.count = json!("0x");
        payer.lets_go();
        let refused = payer.answer(holder);
        assert_eq!(refused["error"]["data"]["outcome"], "not_sent", "{refused}");
        payer.count = json!("0x7");
        assert_eq!(voids(&payer), 0);
        // The user's, alive, gives it up.
        let token = users(&mut payer, &offered);
        assert_eq!(discard(&mut payer, &offered, &token)["result"], json!({}));
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A resend's token dies while the payment goes out once more (Codex's
/// review of #801, A2's order for `send.again`): at its turn the resend
/// reads `may` first, so it is `SEND_NOT_OFFERED` then, as any token would
/// be, not `expired`, and burnt. Once the resend is offered again, the
/// spend refuses a dead token as `expired`.
#[test]
fn a_resends_token_that_dies() {
    const CLOCK: &str = "FREEDOM_CORED_TEST_APPROVAL_CLOCK";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let clock = root.path().join("clock");
        set_clock(&clock, 1_000_000);
        let env = [(CLOCK, clock.as_os_str())];
        if !in_child("desktop_discard::a_resends_token_that_dies", &env) {
            return;
        }
        let clock = std::env::var(CLOCK).unwrap();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let first = payer.sends(&coins(5));
        let intent = first["error"]["data"]["intent_id"].clone();
        let asked = json!({ "intent_id": intent });
        let dying = [(); 2].map(|()| payer.mains_token("send.again", asked.clone()));
        payer.holds("eth_sendRawTransaction");
        let going = payer.begin("send.again", asked.clone());
        payer.holding(1);
        set_clock(&clock, 1_120_000);
        let late = payer.call("send.again", dying[0].clone());
        not_offered(&late);
        payer.lets_go();
        let went = payer.answer(going);
        assert_eq!(went["error"]["data"]["outcome"], "not_sent", "{went}");
        let held = payer.held_payments();
        assert_eq!(held[0]["may"], json!(["again", "discard"]), "{held:?}");
        refused_as(&payer.call("send.again", dying[0].clone()), "unknown_token");
        refused_as(&payer.call("send.again", dying[1].clone()), "expired");
        // The user's, alive, sends it again.
        payer.broadcasts = VecDeque::from([accepts()]);
        let again = payer.call("send.again", asked);
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Requests that wait for the turn end at their token's death, whoever
/// passes the turn on and whenever (Codex's review of #801, B1): a
/// discard, a closing and a resend queued behind a payment whose count is
/// held, their tokens dead 500 ms before the holder's, are each `expired`,
/// though the loop first looks after both have died, before their two
/// minutes' wait is up, and ends the holder first; and the payment they
/// name is under way.
#[test]
fn waiters_whose_tokens_died_end_expired() {
    const CLOCK: &str = "FREEDOM_CORED_TEST_APPROVAL_CLOCK";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let clock = root.path().join("clock");
        set_clock(&clock, 1_000_000);
        let env = [(CLOCK, clock.as_os_str())];
        if !in_child(
            "desktop_discard::waiters_whose_tokens_died_end_expired",
            &env,
        ) {
            return;
        }
        let clock = std::env::var(CLOCK).unwrap();
        let mut payer = Payer::new(root.path());
        payer.broadcasts = VecDeque::from([unsent()]);
        let first = payer.sends(&coins(5));
        let intent = first["error"]["data"]["intent_id"].clone();
        let asked = json!({ "intent_id": intent });
        let waiters = [
            ("send.discard", asked.clone()),
            ("send.close", json!({ "intent_id": intent, "block": 1 })),
            ("send.again", asked.clone()),
        ]
        .map(|(method, params)| (method, payer.mains_token(method, params)));
        // The payment goes out once more, its broadcast held; a newer
        // payment holds the turn at its count, its token 500 ms younger.
        payer.holds("eth_sendRawTransaction");
        let going = payer.begin("send.again", asked);
        payer.holding(1);
        set_clock(&clock, 1_000_500);
        payer.holds("eth_getTransactionCount");
        let holder = payer.starts(0, &coins(1));
        payer.holding(2);
        // They come later, so they haven't waited their two minutes when
        // the loop looks: only their tokens' death ends them.
        set_clock(&clock, 1_050_000);
        let ids = waiters.map(|(method, params)| payer.shell.begin("shell", method, params));
        // Answered after the three, in order: they wait for the turn.
        let status = payer.call("vault.status", json!({}));
        assert!(status["result"].is_object(), "{status}");
        set_clock(&clock, 1_120_600);
        for id in ids {
            refused_as(&payer.answer(id), "expired");
        }
        refused_as(&payer.answer(holder), "expired");
        payer.lets_go();
        let went = payer.answer(going);
        assert_eq!(went["error"]["data"]["outcome"], "not_sent", "{went}");
        assert_eq!(voids(&payer), 0);
        assert_eq!(payer.held_payments().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Without design 0025's switch `intent-discard` is no kind the core knows
/// (Codex's review of #801, A3): `approval.issue` and `approval.spend`
/// answer it as any name they don't know, as before the kind came. An
/// app's discard takes no token, and a desktop whose main didn't declare
/// `sends` discards nothing.
fn no_kind_without_the_switch() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut payer = Payer::new(root.path());
    let payload = json!({
        "intent_id": "7b0c6c1e-0c62-4a6e-9a49-0d6a3f6d1a07", "chain_id": "100",
        "sender": WALLET.to_lowercase(), "nonce": "7",
        "hashes": [format!("0x{}", "11".repeat(32))],
    });
    for kind in ["intent-discard", "x402-cap-update"] {
        for (method, params) in [
            (
                "approval.issue",
                json!({ "kind": kind, "payload": payload }),
            ),
            (
                "approval.spend",
                json!({ "token": "a1".repeat(32), "kind": kind, "payload": payload }),
            ),
        ] {
            let refused = payer.call(method, params);
            let place = format!("{kind} {method}: {refused}");
            assert_eq!(code(&refused), "invalid_argument", "{place}");
            let message = &refused["error"]["message"];
            assert_eq!(message, "unknown confirmation kind", "{place}");
        }
    }
    assert_eq!(payer.shell.close(), End::Closed);
}

#[test]
fn intent_discard_is_no_kind_in_an_app() {
    no_kind_without_the_switch();
}

#[test]
fn intent_discard_is_no_kind_on_a_desktop_without_the_switch() {
    on_desktop_unswitched(no_kind_without_the_switch);
}
