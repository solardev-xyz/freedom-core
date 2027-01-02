//! A site's SafeTx, and a held execution from its board (design 0025, "A
//! Safe's executor"; DSK-5b): a site's execution takes the site's turn and
//! asks main to run the site's guard (`shell.send_look`) before anything is
//! signed or handed over; a held execution goes again from its board with
//! `send.again { intent_id, hash, safe_step }`, the only resend without a
//! token, checked under both turns and again in the step of main's `go`;
//! a guard that says no is `site_withdrawn`, told apart from an expired
//! token; and `send.withdraw_origin` takes a SafeTx from its site. The test
//! plays main and Gnosis over `vectors/safe.json`'s `one-of-two` flow, as
//! the rest of [`super`] does.

use super::super::sends::{Payer, accepts, refuses, unsent};
use super::*;

/// The site that proposed the SafeTx, by its key.
const SITE: &str = "https://shop.example";

/// The flow's pending entry as the core writes a page's proposal of it:
/// its proposal mark, its source the page's key, and the board's
/// `display.site` the page's, as `page-core-sends.js` `safeDisplay` gives
/// it.
fn sites_entry(flow: &Value) -> Value {
    let mut entry = flow_entry(flow);
    entry["coreSource"] = json!({ "site": SITE });
    entry["display"]["site"] = json!(SITE);
    entry
}

/// The flow's SafeTx's hash.
fn safe_tx_hash(flow: &Value) -> Value {
    flow["steps"][0]["pending"]["safeTxHash"].clone()
}

impl Payer {
    /// Plays the node until the core asks main to run a site's guard: that
    /// request.
    fn look_asked(&mut self) -> Value {
        if self.asks.is_none() {
            self.asks = Some(VecDeque::new());
        }
        loop {
            let asks = self.asks.as_mut().unwrap();
            if let Some(at) = asks.iter().position(|m| m["method"] == "shell.send_look") {
                return asks.remove(at).unwrap();
            }
            self.turn();
        }
    }

    /// How many site's guards the core has asked for and main hasn't
    /// answered, once the core has answered a read of main's.
    fn looks_waiting(&mut self) -> usize {
        self.asks.get_or_insert_with(VecDeque::new);
        self.held_payments();
        let asks = self.asks.as_ref().unwrap();
        asks.iter()
            .filter(|m| m["method"] == "shell.send_look")
            .count()
    }

    /// `send.start` of a site's SafeTx's first execution, as main's board
    /// sends it: the site as `row.origin`, and `look`.
    fn starts_sites(&mut self, send: &Value) -> u64 {
        self.starts_safe(send, json!({ "row": { "origin": SITE }, "look": true }))
    }

    /// The board's retry of the held execution `held` (`INTENT_HELD`'s
    /// data, or `send.list`'s summary), with no token, as main sends it.
    fn retries(&mut self, held: &Value, flow: &Value) -> u64 {
        let params = json!({
            "intent_id": held["intent_id"], "hash": held["hash"],
            "safe_step": { "safe": SAFE, "safe_tx_hash": safe_tx_hash(flow) },
        });
        self.shell.begin("shell", "send.again", params)
    }

    /// The board's execute, as `core-sends.js` `execute` runs it: the Safe's
    /// step asked, then its `{ send }` presented, a site's with its look; a
    /// held execution is refused `INTENT_HELD` as the request arrives,
    /// whose data names it.
    fn executes_held(&mut self) -> Value {
        let send = self.prepared("safe.execute");
        let refused = self.sends_safe(&send);
        assert_eq!(refused["error"]["data"]["code"], "INTENT_HELD", "{refused}");
        refused["error"]["data"].clone()
    }

    fn executes_sites_held(&mut self) -> Value {
        let send = self.prepared("safe.execute");
        let id = self.starts_sites(&send);
        let refused = self.answer(id);
        assert_eq!(refused["error"]["data"]["code"], "INTENT_HELD", "{refused}");
        refused["error"]["data"].clone()
    }

    /// How many handoffs the journal has.
    fn handoffs(&self) -> usize {
        self.kinds()
            .iter()
            .filter(|kind| *kind == "handoff")
            .count()
    }

    /// How many counts the node was asked for.
    fn counts(&self) -> usize {
        let seen = self.seen.iter();
        seen.filter(|(m, _)| m == "eth_getTransactionCount").count()
    }

    /// The journal's view of payment `intent`.
    fn intent(&mut self, intent: &Value) -> Value {
        let got = self.call("intents.get", json!({ "intent_id": intent }));
        got["result"]["intent"].clone()
    }

    /// The Safe's pending entry, as the core's store has it.
    fn pending_entry(&mut self) -> Value {
        let got = self.call("safe_pending.get", json!({ "index": SAFE }));
        got["result"]["entry"].clone()
    }
}

/// A site's SafeTx executed for the first time: `send.start` with `look`
/// and the site as `row.origin` waits for the site's turn, then the
/// account's, reads the count, and asks main to run the site's guard
/// (`shell.send_look { request }`) with nothing signed or written yet. On
/// `go` it is signed, journaled under its key with the site as its origin,
/// and handed over, its row the reference's for a site's execution.
/// Without `look`, with another site, or for the wallet's own SafeTx with a
/// site, the start is refused and its token burnt, nothing signed.
#[test]
fn a_sites_safe_tx_goes_with_its_guard() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        for (what, more, refusal) in [
            (
                "no look",
                json!({ "row": { "origin": SITE } }),
                "SAFE_SITE_LOOK",
            ),
            ("no row", json!({}), "SAFE_SITE_LOOK"),
            (
                "another site",
                json!({ "row": { "origin": "https://other.example" }, "look": true }),
                "",
            ),
            ("no site", json!({ "look": true }), ""),
        ] {
            let send = payer.prepared("safe.execute");
            let id = payer.starts_safe(&send, more);
            let refused = payer.answer(id);
            assert_eq!(code(&refused), "invalid_argument", "{what}: {refused}");
            let named = refused["error"]["data"]["code"].as_str().unwrap_or("");
            assert_eq!(named, refusal, "{what}: {refused}");
            let burnt = payer.sends_safe(&send);
            assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{what}");
        }
        assert!(payer.journal().is_empty());
        let send = payer.prepared("safe.execute");
        let counts = payer.counts();
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        assert_eq!(look["params"], json!({ "request": id }), "{look}");
        // Asked after the count, before anything is signed or written.
        assert!(payer.counts() > counts);
        assert!(payer.journal().is_empty());
        assert!(payer.given().is_empty());
        payer.reply(&look, &json!({ "go": true }));
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        let commit = payer.last_commit();
        assert_eq!(commit["context"]["key"], execution_key(&flow));
        assert_eq!(commit["context"]["kind"], "safe-send");
        assert_eq!(commit["context"]["origin"], SITE);
        let rows = payer.history();
        assert_eq!(rows[0]["origin"], SITE);
        assert_eq!(rows[0]["kind"], "safe-send");
        named_as_the_references(&rows[0], "safe-execution-site");
        let held = payer.the_held();
        assert_eq!(held["origin"], SITE);
        assert_eq!(payer.given().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let mut payer = safes(root.path(), true, true);
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let refused = payer.answer(id);
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
        let send = payer.prepared("safe.execute");
        let id = payer.starts_safe(&send, json!({ "look": true }));
        let refused = payer.answer(id);
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
        // A wallet's token asks no look either.
        let token = payer.confirms(0, &super::super::sends::coins(5));
        let id = payer.shell.begin(
            "shell",
            "send.start",
            json!({
                "account": 0, "expect": { "address": WALLET, "kind": "vault" },
                "tx": super::super::sends::coins(5), "token": token, "look": true,
            }),
        );
        let refused = payer.answer(id);
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
        assert!(payer.journal().is_empty());
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// The guard says no, or main has none (its page gone, main restarted):
/// `not_authorized` with `data.reason: "site_withdrawn"`, nothing signed,
/// written or sent, the token burnt. An expired token is `expired`: each
/// is told apart (design 0025, "A Safe's executor"). A late answer, or
/// one the core can't read, ends it unsent and takes nothing from the site.
#[test]
fn a_guards_no_is_told_apart_from_an_expired_token() {
    const CLOCK: &str = "FREEDOM_CORED_TEST_APPROVAL_CLOCK";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let clock = root.path().join("clock");
        set_clock(&clock, 1_000_000);
        let env = [(CLOCK, clock.as_os_str())];
        let name = "safe_sends::board::a_guards_no_is_told_apart_from_an_expired_token";
        if !in_child(name, &env) {
            return;
        }
        let clock = std::env::var(CLOCK).unwrap();
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": false }));
        let refused = payer.answer(id);
        assert_eq!(code(&refused), "not_authorized", "{refused}");
        assert_eq!(refused["error"]["data"]["reason"], "site_withdrawn");
        let burnt = payer.sends_safe(&send);
        assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        // Answered in another form, or an error: unsent, nothing taken.
        for answer in [
            json!({}),
            json!({ "go": "yes" }),
            json!({ "go": true, "more": 1 }),
        ] {
            let send = payer.prepared("safe.execute");
            let id = payer.starts_sites(&send);
            let look = payer.look_asked();
            payer.reply(&look, &answer);
            let refused = payer.answer(id);
            assert_eq!(code(&refused), "send_failed", "{answer}: {refused}");
            assert_eq!(refused["error"]["data"]["outcome"], "not_sent");
        }
        assert!(payer.journal().is_empty());
        assert!(payer.given().is_empty());
        // The token dies while main's guard answers: `expired`, as the
        // spend refuses it, after a `go`.
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        set_clock(&clock, 1_120_001);
        payer.reply(&look, &json!({ "go": true }));
        let refused = payer.answer(id);
        assert_eq!(code(&refused), "not_authorized", "{refused}");
        assert_eq!(refused["error"]["data"]["reason"], "expired");
        assert!(payer.journal().is_empty());
        assert!(payer.given().is_empty());
        // The site was never taken from its SafeTx.
        assert_eq!(payer.pending_entry()["coreSource"], json!({ "site": SITE }));
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Main's guard that never answers: past the 30 s of the count the core
/// cancels its request, and the send ends unsent, nothing signed.
#[test]
fn a_guard_that_never_answers_sends_nothing() {
    const LOOK: &str = "FREEDOM_CORED_TEST_SEND_LOOK_MS";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let env = [(LOOK, std::ffi::OsStr::new("300"))];
        let name = "safe_sends::board::a_guard_that_never_answers_sends_nothing";
        if !in_child(name, &env) {
            return;
        }
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        let refused = payer.answer(id);
        assert_eq!(code(&refused), "send_failed", "{refused}");
        assert_eq!(refused["error"]["data"]["outcome"], "not_sent");
        // Main's late answer to the cancelled request changes nothing.
        payer.reply(&look, &json!({ "go": true }));
        assert!(payer.held_payments().is_empty());
        assert!(payer.journal().is_empty());
        assert!(payer.given().is_empty());
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A held execution goes again from its board after each way its send
/// can fail: a node's refusal, a broadcast that never left, one whose
/// outcome is unknown. The board's execute hears `INTENT_HELD` whether
/// `safe.execute` answered `{ send }` or `{ fee_check }`, whose token or
/// offer goes unused, and `send.again { intent_id, hash, safe_step }`, with
/// no token, hands the same bytes over again at the same nonce: nothing is
/// signed or committed anew.
#[test]
fn a_held_execution_goes_again_from_its_board() {
    on_desktop(|| {
        let _alone = alone();
        let flow = flow();
        let busy = || refuses(-32603, "busy");
        for (what, first) in [
            (
                "refused",
                refuses(-32000, "insufficient funds for gas * price + value"),
            ),
            ("never left", unsent()),
            ("unknown", busy()),
        ] {
            let (root, ..) = dirs();
            let mut payer = safes(root.path(), true, true);
            payer.broadcasts = VecDeque::from([first]);
            let send = payer.prepared("safe.execute");
            let failed = payer.sends_safe(&send);
            assert!(failed["error"].is_object() || failed["result"]["outcome"] == "uncertain");
            payer.broadcasts = VecDeque::from([accepts()]);
            let commit = payer.last_commit();
            let raw = commit["raw"].as_str().unwrap().to_owned();
            let held = payer.executes_held();
            assert_eq!(held["hash"], commit["hash"], "{what}");
            // And after `{ fee_check }`, whose offer needs no new decision
            // for bytes signed at their fee: today's fee is ten times what
            // the chain's evidence says.
            payer.gas_price *= 10;
            payer.tip = payer.tip.map(|tip| tip * 10);
            let asked = payer.call("safe.execute", json!({ "safe": SAFE }));
            assert!(asked["result"]["fee_check"].is_object(), "{what}: {asked}");
            let id = payer.retries(&held, &flow);
            let again = payer.answer(id);
            assert_eq!(again["result"]["outcome"], "sent", "{what}: {again}");
            assert_eq!(again["result"]["intent_id"], held["intent_id"], "{what}");
            let given = payer.given();
            assert_eq!(given.last(), Some(&raw), "{what}");
            let kinds = payer.kinds();
            let commits = kinds.iter().filter(|kind| *kind == "commit").count();
            assert_eq!(commits, 1, "{what}: {kinds:?}");
            assert_eq!(decoded(&raw).nonce(), 7);
            assert_eq!(payer.shell.close(), End::Closed);
        }
    });
}

/// Killed between the commit and the handoff: the next start lists the
/// execution as never sent, and the board's retry hands over the bytes
/// signed then.
#[test]
fn an_execution_committed_before_a_kill_goes_again_from_its_board() {
    const COMMITTED: &str = "FREEDOM_CORED_TEST_SEND_COMMITTED";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let marker = root.path().join("committed");
        let env = [(COMMITTED, marker.as_os_str())];
        let name =
            "safe_sends::board::an_execution_committed_before_a_kill_goes_again_from_its_board";
        if !in_child(name, &env) {
            return;
        }
        let marker = std::path::PathBuf::from(std::env::var_os(COMMITTED).unwrap());
        let flow = flow();
        let mut payer = safes(root.path(), true, true);
        let send = payer.prepared("safe.execute");
        payer.holds("eth_getTransactionCount");
        payer.starts_safe(&send, json!({}));
        payer.holding(1);
        payer.lets_go();
        wait_for("the commit", || marker.exists());
        let raw = payer.last_commit()["raw"].as_str().unwrap().to_owned();
        let Payer { shell, .. } = payer;
        shell.killed();
        let mut payer = Payer::over_with(root.path(), &["safe_pending"], true);
        payer.opens();
        let set = payer.call("chain.configure", gnosis_of_two());
        assert!(set["result"].is_object(), "{set}");
        payer.reads = Some(safe_reads(true));
        let listed = payer.the_held();
        assert_eq!(listed["attention"], "not-sent");
        let held = payer.executes_held();
        assert_eq!(held["intent_id"], listed["intent_id"]);
        let id = payer.retries(&held, &flow);
        let again = payer.answer(id);
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        assert_eq!(payer.given(), [raw]);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A held execution of a site's SafeTx asks the site's guard of the site
/// its journal names, though main's retry names none: the look follows
/// the journal. On `go` the same bytes go again; on no, nothing is handed
/// over. `send.withdraw_origin` then takes it from its site, the journal's
/// origin first and then the entry's site, and its next retry asks no
/// guard.
#[test]
fn a_held_sites_execution_asks_its_site_again() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        payer.broadcasts = VecDeque::from([unsent()]);
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": true }));
        let failed = payer.answer(id);
        assert_eq!(failed["error"]["data"]["outcome"], "not_sent", "{failed}");
        payer.broadcasts = VecDeque::from([accepts()]);
        let raw = payer.last_commit()["raw"].as_str().unwrap().to_owned();
        let held = payer.executes_sites_held();
        let before = payer.handoffs();
        let id = payer.retries(&held, &flow);
        let look = payer.look_asked();
        assert_eq!(look["params"], json!({ "request": id }));
        assert_eq!(payer.handoffs(), before, "nothing handed over before go");
        payer.reply(&look, &json!({ "go": true }));
        let again = payer.answer(id);
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        assert_eq!(
            payer.given(),
            std::slice::from_ref(&raw),
            "the same bytes again"
        );
        // Its guard says no: nothing handed over.
        let before = payer.handoffs();
        let id = payer.retries(&held, &flow);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": false }));
        let refused = payer.answer(id);
        assert_eq!(
            refused["error"]["data"]["reason"], "site_withdrawn",
            "{refused}"
        );
        assert_eq!(payer.handoffs(), before);
        // Taken from its site: the journal's origin, then the entry's.
        let taken = payer.call(
            "send.withdraw_origin",
            json!({ "intent_id": held["intent_id"] }),
        );
        assert_eq!(
            taken["result"],
            json!({ "origin": true, "site": true }),
            "{taken}"
        );
        assert_eq!(
            payer.intent(&held["intent_id"])["context"]["origin"],
            Value::Null
        );
        let entry = payer.pending_entry();
        assert_eq!(entry["coreSource"], json!({ "withdrawn": SITE }));
        assert_eq!(entry["display"].get("site"), None);
        let again = payer.call(
            "send.withdraw_origin",
            json!({ "intent_id": held["intent_id"] }),
        );
        assert_eq!(
            again["result"],
            json!({ "origin": false, "site": false }),
            "{again}"
        );
        // Its next retry asks no guard.
        let id = payer.retries(&held, &flow);
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(payer.looks_waiting(), 0);
        assert_eq!(payer.given(), [raw]);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A site's first execution its guard refused is taken from its site by
/// `send.withdraw_origin { safe_step }`: no execution is held, so its entry
/// alone. Its next execution is the wallet's own, with no look and no
/// origin.
#[test]
fn a_first_execution_refused_is_taken_from_its_site() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": false }));
        let refused = payer.answer(id);
        assert_eq!(refused["error"]["data"]["reason"], "site_withdrawn");
        let step = json!({ "safe": SAFE, "safe_tx_hash": safe_tx_hash(&flow) });
        let taken = payer.call("send.withdraw_origin", json!({ "safe_step": step }));
        assert_eq!(
            taken["result"],
            json!({ "origin": false, "site": true }),
            "{taken}"
        );
        // Another SafeTx's: nothing to take.
        let other = json!({ "safe": SAFE, "safe_tx_hash": format!("0x{}", "11".repeat(32)) });
        let none = payer.call("send.withdraw_origin", json!({ "safe_step": other }));
        assert_eq!(
            none["result"],
            json!({ "origin": false, "site": false }),
            "{none}"
        );
        for params in [json!({}), json!({ "intent_id": "x", "safe_step": step })] {
            let refused = payer.call("send.withdraw_origin", params.clone());
            assert_eq!(code(&refused), "invalid_argument", "{params}: {refused}");
        }
        let send = payer.prepared("safe.execute");
        let sent = payer.sends_safe(&send);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(payer.last_commit()["context"]["origin"], Value::Null);
        assert_eq!(payer.looks_waiting(), 0);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// In the step of main's `go` every check of the retry is made once more:
/// a pending SafeTx discarded while main's guard answered is
/// `SAFE_DISCARDED`, nothing handed over. A retry that names an earlier
/// transaction than the latest is `SEND_NOT_OFFERED` under the turns.
#[test]
fn a_retry_is_checked_again_when_main_says_go() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        payer.broadcasts = VecDeque::from([unsent()]);
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": true }));
        payer.answer(id);
        payer.broadcasts = VecDeque::from([accepts()]);
        let held = payer.executes_sites_held();
        let before = payer.handoffs();
        let mut earlier = held.clone();
        earlier["hash"] = json!(format!("0x{}", "22".repeat(32)));
        let id = payer.retries(&earlier, &flow);
        let refused = payer.answer(id);
        assert_eq!(
            refused["error"]["data"]["code"], "SEND_NOT_OFFERED",
            "{refused}"
        );
        let id = payer.retries(&held, &flow);
        let look = payer.look_asked();
        let discarded = payer.call(
            "safe.discard",
            json!({ "safe": SAFE, "safe_tx_hash": safe_tx_hash(&flow) }),
        );
        assert!(discarded["result"].is_object(), "{discarded}");
        payer.reply(&look, &json!({ "go": true }));
        let refused = payer.answer(id);
        assert_eq!(
            refused["error"]["data"]["safe"], "SAFE_DISCARDED",
            "{refused}"
        );
        assert_eq!(payer.handoffs(), before);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A site's turn is one at a time, for its SafeTx's executions as for its
/// page's payments (D12): a second retry of the site's held execution waits
/// for the site's turn while the first has it, asks no guard meanwhile, and
/// after two minutes ends as a wait for the site's turn does, nothing sent.
#[test]
fn a_sites_safe_tx_waits_for_its_sites_turn() {
    const CLOCK: &str = "FREEDOM_CORED_TEST_APPROVAL_CLOCK";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let clock = root.path().join("clock");
        set_clock(&clock, 1_000_000);
        let env = [(CLOCK, clock.as_os_str())];
        let name = "safe_sends::board::a_sites_safe_tx_waits_for_its_sites_turn";
        if !in_child(name, &env) {
            return;
        }
        let clock = std::env::var(CLOCK).unwrap();
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        payer.broadcasts = VecDeque::from([unsent()]);
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": true }));
        payer.answer(id);
        payer.broadcasts = VecDeque::from([accepts()]);
        let held = payer.executes_sites_held();
        let first = payer.retries(&held, &flow);
        let look = payer.look_asked();
        let second = payer.retries(&held, &flow);
        assert_eq!(payer.looks_waiting(), 0, "the second waits for the site");
        assert!(!payer.done.contains_key(&second));
        set_clock(&clock, 1_120_000);
        let waited = payer.answer(second);
        assert_eq!(code(&waited), "send_waiting", "{waited}");
        assert_eq!(
            waited["error"]["message"],
            "Another payment for this site is being sent"
        );
        payer.reply(&look, &json!({ "go": true }));
        let sent = payer.answer(first);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(payer.looks_waiting(), 0);
        assert_eq!(payer.handoffs(), 2, "the first try and the first retry");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Without a token only the board's retry of a held execution goes: with
/// `hash` and `safe_step` both, for the SafeTx its key names. A token
/// beside `safe_step` is refused and burnt; a deployment, another SafeTx or
/// another Safe is refused; nothing is handed over.
#[test]
fn only_a_boards_retry_goes_without_a_token() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes(root.path(), true, true);
        payer.broadcasts = VecDeque::from([unsent()]);
        let send = payer.prepared("safe.execute");
        payer.sends_safe(&send);
        payer.broadcasts = VecDeque::from([accepts()]);
        let held = payer.executes_held();
        let before = payer.handoffs();
        let step = json!({ "safe": SAFE, "safe_tx_hash": safe_tx_hash(&flow) });
        let token = payer.confirms(0, &super::super::sends::coins(5));
        let other_tx = json!({ "safe": SAFE, "safe_tx_hash": format!("0x{}", "11".repeat(32)) });
        let other_safe = json!({ "safe": 0, "safe_tx_hash": safe_tx_hash(&flow) });
        for (what, params, refusal) in [
            (
                "a token too",
                json!({ "intent_id": held["intent_id"], "hash": held["hash"], "safe_step": step, "token": token }),
                "invalid_argument",
            ),
            (
                "no hash",
                json!({ "intent_id": held["intent_id"], "safe_step": step }),
                "invalid_argument",
            ),
            (
                "another SafeTx",
                json!({ "intent_id": held["intent_id"], "hash": held["hash"], "safe_step": other_tx }),
                "INTENT_KEY_MISMATCH",
            ),
            (
                "another Safe",
                json!({ "intent_id": held["intent_id"], "hash": held["hash"], "safe_step": other_safe }),
                "invalid_argument",
            ),
            (
                "no safe_step",
                json!({ "intent_id": held["intent_id"], "hash": held["hash"] }),
                "invalid_argument",
            ),
        ] {
            let id = payer.shell.begin("shell", "send.again", params);
            let refused = payer.answer(id);
            let named = refused["error"]["data"]["code"]
                .as_str()
                .unwrap_or_else(|| code(&refused));
            assert_eq!(named, refusal, "{what}: {refused}");
        }
        let burnt = payer.call(
            "send.start",
            json!({
                "account": 0, "expect": { "address": WALLET, "kind": "vault" },
                "tx": super::super::sends::coins(5), "token": token,
            }),
        );
        assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        assert_eq!(payer.handoffs(), before);
        assert_eq!(payer.shell.close(), End::Closed);
    });
    // A held deployment goes again only on its own prompt.
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes(root.path(), false, false);
        payer.broadcasts = VecDeque::from([unsent()]);
        let send = payer.prepared("safe.deploy");
        let first = payer.sends_safe(&send);
        payer.broadcasts = VecDeque::from([accepts()]);
        let intent = first["error"]["data"]["intent_id"].clone();
        let hash = payer.last_commit()["hash"].clone();
        let id = payer.retries(&json!({ "intent_id": intent, "hash": hash }), &flow);
        let refused = payer.answer(id);
        assert_eq!(
            refused["error"]["data"]["code"], "INTENT_KEY_MISMATCH",
            "{refused}"
        );
        let again = payer.call("send.again", json!({ "intent_id": intent }));
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Main's cancel while its guard is asked ends the send `cancelled`, with
/// nothing signed or written: the core cancels its own request to main,
/// whose late answer changes nothing, and both turns pass on, so the next
/// execution of the site goes.
#[test]
fn a_cancel_while_main_looks_ends_the_send() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        payer.shell.send(&json!({ "type": "cancel", "id": id }));
        let cancelled = payer.answer(id);
        assert_eq!(code(&cancelled), "cancelled", "{cancelled}");
        payer.reply(&look, &json!({ "go": true }));
        assert!(payer.held_payments().is_empty());
        assert!(payer.journal().is_empty());
        let burnt = payer.sends_safe(&send);
        assert_eq!(burnt["error"]["data"]["reason"], "unknown_token", "{burnt}");
        let send = payer.prepared("safe.execute");
        let id = payer.starts_sites(&send);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": true }));
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(payer.given().len(), 1);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A held site's execution, its guard refused once: the state the review's
/// cases start from (Codex's review of #798).
fn held_sites_execution(root: &Path, flow: &Value) -> (Payer, Value) {
    let mut payer = safes_with(root, true, Some(sites_entry(flow)));
    payer.broadcasts = VecDeque::from([unsent()]);
    let send = payer.prepared("safe.execute");
    let id = payer.starts_sites(&send);
    let look = payer.look_asked();
    payer.reply(&look, &json!({ "go": true }));
    payer.answer(id);
    payer.broadcasts = VecDeque::from([accepts()]);
    let held = payer.executes_sites_held();
    (payer, held)
}

/// `send.withdraw_origin` writes nothing unless all of it can be written:
/// with an index that is no Safe, or a Safe the held execution doesn't pay,
/// it is refused before the journal's origin is touched, the entry keeps
/// its site, and the next retry still asks the site's guard (Codex's review
/// of #798, A1).
#[test]
fn a_withdrawal_that_cant_be_whole_writes_nothing() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let (mut payer, held) = held_sites_execution(root.path(), &flow);
        let step = json!({ "safe": 0, "safe_tx_hash": safe_tx_hash(&flow) });
        let refused = payer.call("send.withdraw_origin", json!({ "safe_step": step }));
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
        assert_eq!(payer.intent(&held["intent_id"])["context"]["origin"], SITE);
        assert_eq!(payer.pending_entry()["coreSource"], json!({ "site": SITE }));
        let id = payer.retries(&held, &flow);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": true }));
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A retry is bound to the origin the journal named as it arrived. Three
/// are queued behind the site's turn; the first's guard refuses, and main
/// takes the SafeTx from its site while the second's guard is asked. Its
/// `go` is then refused in the step of the answer, and the third at its
/// turn, with nothing handed over; only a fresh attempt goes, with no look
/// (Codex's review of #798, A2).
#[test]
fn a_retry_withdrawn_meanwhile_needs_a_fresh_attempt() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let (mut payer, held) = held_sites_execution(root.path(), &flow);
        let before = payer.sent().len();
        let first = payer.retries(&held, &flow);
        let look = payer.look_asked();
        let second = payer.retries(&held, &flow);
        let third = payer.retries(&held, &flow);
        payer.reply(&look, &json!({ "go": false }));
        let refused = payer.answer(first);
        assert_eq!(refused["error"]["data"]["reason"], "site_withdrawn");
        let look = payer.look_asked();
        assert_eq!(look["params"], json!({ "request": second }));
        let taken = payer.call(
            "send.withdraw_origin",
            json!({ "intent_id": held["intent_id"] }),
        );
        assert_eq!(
            taken["result"],
            json!({ "origin": true, "site": true }),
            "{taken}"
        );
        payer.reply(&look, &json!({ "go": true }));
        for id in [second, third] {
            let refused = payer.answer(id);
            assert_eq!(
                refused["error"]["data"]["code"], "SEND_NOT_OFFERED",
                "{refused}"
            );
        }
        assert_eq!(payer.looks_waiting(), 0);
        // The journal was compacted by the withdrawal: the node says it.
        assert_eq!(payer.sent().len(), before);
        let id = payer.retries(&held, &flow);
        let sent = payer.answer(id);
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert!(payer.sent().len() > before);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A SafeTx the Safe has moved past, which `safe.execute` marks superseded
/// on a verified nonce, goes no more: a retry waiting for its guard is
/// refused `SAFE_SUPERSEDED` on `go`, and a new one under its turns
/// (Codex's review of #798, A3).
#[test]
fn a_superseded_safe_tx_is_retried_no_more() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let (mut payer, held) = held_sites_execution(root.path(), &flow);
        let before = payer.handoffs();
        let id = payer.retries(&held, &flow);
        let look = payer.look_asked();
        // The Safe's nonce is past the SafeTx's now.
        let reads = safe_reads(true);
        payer.reads = Some(Box::new(move |method, params| {
            let nonce = params[0]["data"] == "0xaffed0e0";
            if method == "eth_call" && nonce {
                return Some(json!(format!("0x{}", word(&4u64.to_be_bytes()))));
            }
            reads(method, params)
        }));
        let superseded = payer.call("safe.execute", json!({ "safe": SAFE }));
        assert!(
            superseded["result"]["superseded"].is_object(),
            "{superseded}"
        );
        payer.reply(&look, &json!({ "go": true }));
        let refused = payer.answer(id);
        assert_eq!(
            refused["error"]["data"]["safe"], "SAFE_SUPERSEDED",
            "{refused}"
        );
        let id = payer.retries(&held, &flow);
        let refused = payer.answer(id);
        assert_eq!(
            refused["error"]["data"]["safe"], "SAFE_SUPERSEDED",
            "{refused}"
        );
        assert_eq!(payer.handoffs(), before);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Main's answer names `go` once: `go` twice, in either order, is no answer,
/// and the send ends unsent, nothing signed or written (Codex's review of
/// #798, A4).
#[test]
fn a_look_that_says_go_twice_sends_nothing() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        for body in [r#"{"go":false,"go":true}"#, r#"{"go":true,"go":false}"#] {
            let send = payer.prepared("safe.execute");
            let id = payer.starts_sites(&send);
            let look = payer.look_asked();
            let answer = format!(
                r#"{{"type":"response","id":{},"result":{body}}}"#,
                look["id"]
            );
            payer.shell.send_text(&answer);
            let refused = payer.answer(id);
            assert_eq!(code(&refused), "send_failed", "{body}: {refused}");
            assert_eq!(refused["error"]["data"]["outcome"], "not_sent", "{body}");
        }
        assert!(payer.journal().is_empty());
        assert!(payer.given().is_empty());
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A withdrawal begun and not finished, its journal write done and the
/// pending file's rename failed: the journal no longer names the site and
/// the entry still does. A board retry is refused `SAFE_SITE_WITHDRAWING`
/// before any handoff, asking no look; repeating the withdrawal takes the
/// rest, and the retry then goes as the wallet's (Codex's review of #798,
/// B1).
#[test]
fn a_withdrawal_left_half_done_holds_the_retry() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let hook = root.path().join("fails");
        let env = [(FAIL, hook.as_os_str())];
        let name = "safe_sends::board::a_withdrawal_left_half_done_holds_the_retry";
        if !in_child(name, &env) {
            return;
        }
        let hook = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
        let flow = flow();
        let (mut payer, held) = held_sites_execution(root.path(), &flow);
        let id = payer.retries(&held, &flow);
        let look = payer.look_asked();
        payer.reply(&look, &json!({ "go": false }));
        payer.answer(id);
        std::fs::write(&hook, "safe_pending:rename\n").unwrap();
        let failed = payer.call(
            "send.withdraw_origin",
            json!({ "intent_id": held["intent_id"] }),
        );
        assert_eq!(code(&failed), "storage", "{failed}");
        assert_eq!(
            payer.intent(&held["intent_id"])["context"]["origin"],
            Value::Null
        );
        assert_eq!(payer.pending_entry()["coreSource"], json!({ "site": SITE }));
        std::fs::write(&hook, "").unwrap();
        let sent = payer.sent().len();
        let id = payer.retries(&held, &flow);
        let refused = payer.answer(id);
        assert_eq!(
            refused["error"]["data"]["code"], "SAFE_SITE_WITHDRAWING",
            "{refused}"
        );
        assert_eq!(payer.looks_waiting(), 0);
        assert_eq!(payer.sent().len(), sent);
        let taken = payer.call(
            "send.withdraw_origin",
            json!({ "intent_id": held["intent_id"] }),
        );
        assert_eq!(
            taken["result"],
            json!({ "origin": false, "site": true }),
            "{taken}"
        );
        let id = payer.retries(&held, &flow);
        let again = payer.answer(id);
        assert_eq!(again["result"]["outcome"], "sent", "{again}");
        assert_eq!(payer.looks_waiting(), 0);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// Under a hello that leaves the pending Safe transactions with main, the
/// core writes none of a withdrawal and takes no board retry: each is
/// `not_moved`, and the journal keeps its origin (Codex's review of #798,
/// B2).
#[test]
fn nothing_is_withdrawn_or_retried_while_main_keeps_the_pending_file() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let (payer, held) = held_sites_execution(root.path(), &flow);
        assert_eq!(payer.shell.close(), End::Closed);
        let mut payer = Payer::over_with(root.path(), &[], true);
        payer.opens();
        let set = payer.call("chain.configure", gnosis_of_two());
        assert!(set["result"].is_object(), "{set}");
        payer.reads = Some(safe_reads(true));
        let step = json!({ "safe": SAFE, "safe_tx_hash": safe_tx_hash(&flow) });
        for params in [
            json!({ "intent_id": held["intent_id"] }),
            json!({ "safe_step": step }),
        ] {
            let refused = payer.call("send.withdraw_origin", params.clone());
            assert_eq!(code(&refused), "not_moved", "{params}: {refused}");
        }
        assert_eq!(payer.intent(&held["intent_id"])["context"]["origin"], SITE);
        let id = payer.retries(&held, &flow);
        let refused = payer.answer(id);
        assert_eq!(code(&refused), "not_moved", "{refused}");
        assert_eq!(payer.looks_waiting(), 0);
        assert_eq!(payer.shell.close(), End::Closed);
    });
}

/// A payment journaled under a SafeTx's execution on another chain, to the
/// same Safe address, is no execution of the Safe's: `send.withdraw_origin
/// { intent_id }` refuses it, and neither its origin nor the Gnosis
/// proposal's site is taken (Codex's review of #798, B3).
#[test]
fn another_chains_payment_withdraws_no_proposal() {
    on_desktop(|| {
        let _alone = alone();
        let (root, ..) = dirs();
        let flow = flow();
        let hash = safe_tx_hash(&flow).as_str().unwrap().to_lowercase();
        let context = json!({
            "kind": "safe-send", "origin": SITE, "walletIndex": null,
            "key": format!("safe-exec:1:{hash}"),
        });
        let mut tx = super::super::sends::coins(0);
        tx["chain_id"] = json!("1");
        tx["to"] = flow["safe"]["address"].clone();
        let intents = mains_journal(root.path(), &[(context, vec![at(&tx, 7, 30, 2)])]);
        let mut payer = safes_with(root.path(), true, Some(sites_entry(&flow)));
        let refused = payer.call("send.withdraw_origin", json!({ "intent_id": intents[0] }));
        assert_eq!(
            refused["error"]["data"]["code"], "INTENT_KEY_MISMATCH",
            "{refused}"
        );
        assert_eq!(payer.intent(&intents[0])["context"]["origin"], SITE);
        assert_eq!(payer.pending_entry()["coreSource"], json!({ "site": SITE }));
        assert_eq!(payer.shell.close(), End::Closed);
    });
}
