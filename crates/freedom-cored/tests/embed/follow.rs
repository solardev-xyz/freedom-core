//! What went out is followed until it is final (design 0022, SND-5): the real
//! engine, with the test as the app, the chain's nodes and both clocks. And
//! on desktop from its hello on, under main's `sends` (design 0025, DSK-1):
//! [`again_on_desktop`], with the rows of what main sent before (DSK-3), and
//! the `dropped` sweep over the rows main wrote before the journal (DSK-6).

use super::chain::{Chain, word};
use super::desktop_sends::{
    SAFE, is_the_references, row_of, the_references_rows, their_metadata, transaction_of,
};
use super::sends::{
    GWEI, Payer, accepts, coins, hash_of, method_of, params_of, refuses, runs, unsent,
};
use super::*;

const VAULT: &str = "FREEDOM_CORED_TEST_APPROVAL_CLOCK";
const WALL: &str = "FREEDOM_CORED_TEST_WALL_CLOCK";
const START: u64 = 1_790_000_000_000;
const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;

/// Three nodes that answer alike, so that what they say is verified.
pub fn chains() -> Value {
    let mut chains = super::sends::chains();
    let gnosis = &mut chains["chains"][1];
    gnosis["read_order"] = json!(["quorum", "direct"]);
    gnosis["rpc"] = ["a", "b", "c"]
        .map(|id| json!({ "endpoint": id, "user_configured": false }))
        .into();
    chains
}

/// A wallet whose time the test makes.
pub struct Days {
    pub payer: Payer,
    at: u64,
}

/// Runs the test `name` in its own process, whose clocks stand still. None in
/// this one.
fn begin(name: &str) -> Option<(MutexGuard<'static, ()>, tempfile::TempDir, Days)> {
    begin_as(&format!("follow::{name}"))
}

/// [`begin`] for a test of another module, by its path in this binary: a
/// Ledger's payments (design 0025, DSK-4).
pub fn begin_as(path: &str) -> Option<(MutexGuard<'static, ()>, tempfile::TempDir, Days)> {
    let (alone, root) = child_as(path)?;
    let days = Days::on(Payer::new(root.path()), 0);
    Some((alone, root, days))
}

/// [`begin`], with no wallet started yet.
fn child(name: &str) -> Option<(MutexGuard<'static, ()>, tempfile::TempDir)> {
    child_as(&format!("follow::{name}"))
}

/// [`child`], by the test's path in this binary.
fn child_as(path: &str) -> Option<(MutexGuard<'static, ()>, tempfile::TempDir)> {
    let alone = alone();
    let (root, ..) = dirs();
    let [vault, wall] = ["vault", "wall"].map(|clock| root.path().join(clock));
    tell(&[vault.clone(), wall.clone()], 0);
    let env = [(VAULT, vault.as_os_str()), (WALL, wall.as_os_str())];
    if !in_child(path, &env) {
        return None;
    }
    Some((alone, root))
}

fn tell(clocks: &[std::path::PathBuf; 2], at: u64) {
    for (clock, start) in clocks.iter().zip([SECOND, START]) {
        set_clock(clock, start + at);
    }
}

impl Days {
    /// With an app that was just started, over three nodes, and its first look
    /// at nothing done.
    fn on(payer: Payer, at: u64) -> Days {
        let mut days = Days { payer, at };
        let set = days.payer.call("chain.configure", chains());
        assert!(set["result"].is_object(), "{set}");
        if days.payer.held_payments().is_empty() && days.payer.history().is_empty() {
            assert_eq!(days.asked_in(15 * SECOND), [""; 0]);
        }
        days
    }

    /// The app ends, and starts again on the same files.
    fn starts_again(self) -> Days {
        let root = self.payer.shell.root.clone();
        assert_eq!(self.payer.shell.close(), End::Closed);
        Days::on(Payer::over(&root), self.at)
    }

    /// The app is put away, or comes back.
    fn lifecycle(&mut self, params: Value) {
        let told = self.payer.call("host.lifecycle", params);
        assert!(told["result"].is_object(), "{told}");
    }

    /// Lets `ms` pass.
    pub fn time(&mut self, ms: u64) {
        self.at += ms;
        let clocks = [VAULT, WALL].map(|clock| std::env::var_os(clock).unwrap().into());
        tell(&clocks, self.at);
    }

    /// Lets `ms` pass, and wakes the engine as its timer would.
    pub fn pass(&mut self, ms: u64) {
        self.time(ms);
        self.wake();
    }

    pub fn wake(&mut self) {
        let status = self.payer.call("vault.status", json!({}));
        assert!(status["result"].is_object(), "{status}");
        // Nothing to set: the thread that asks the nodes says so itself, once
        // it has seen to all that came before.
        let refused = self.payer.call("chain.availability", json!({}));
        assert_eq!(refused["error"]["code"], "invalid_argument", "{refused}");
    }

    /// Waits for `done`, with the node answering meanwhile.
    pub fn until(&mut self, what: &str, mut done: impl FnMut(&mut Payer) -> bool) {
        let end = Instant::now() + READ_TIMEOUT;
        while !done(&mut self.payer) {
            let list = self.payer.held_payments();
            let rows = self.payer.history();
            assert!(Instant::now() < end, "{what} never came: {list:?} {rows:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Waits until the engine asks for nothing any more.
    pub fn quiet(&mut self) {
        let mut seen = usize::MAX;
        while seen != self.payer.seen.len() {
            seen = self.payer.seen.len();
            for _ in 0..5 {
                self.wake();
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// What the nodes are asked while `ms` pass, by method, once each.
    fn asked_in(&mut self, ms: u64) -> Vec<String> {
        self.quiet();
        self.payer.seen.clear();
        self.pass(ms);
        self.quiet();
        let mut seen: Vec<String> = self.payer.seen.iter().map(|(m, _)| m.clone()).collect();
        seen.dedup();
        seen
    }

    /// The chain up to `head`, final up to `finalized`, with `txs`.
    pub fn chain(&mut self, head: u64, finalized: u64, txs: Value) {
        self.chain_with(json!({ "head": head, "finalized": finalized, "txs": txs }));
    }

    fn chain_with(&mut self, mut spec: Value) {
        spec["sender"] = json!(WALLET.to_lowercase());
        if spec.get("patches").is_none() {
            let gas = json!({ "gasUsed": "0x5208", "effectiveGasPrice": "0x6fc23ac00" });
            spec["patches"] = json!({ "receipt": { "set": gas } });
        }
        self.payer.chain = Some(Chain::new(&spec));
    }

    fn row(&mut self) -> Value {
        let rows = self.payer.history();
        assert_eq!(rows.len(), 1, "{rows:?}");
        rows[0].clone()
    }

    fn status(&mut self) -> String {
        self.row()["status"].as_str().unwrap().to_owned()
    }

    fn last_line(&self) -> Value {
        self.payer.journal().pop().unwrap()
    }

    /// The only held payment.
    fn held(&mut self) -> Value {
        let held = self.payer.held_payments();
        assert_eq!(held.len(), 1, "{held:?}");
        held[0].clone()
    }

    /// How often the app heard that something changed, since this was last
    /// asked.
    fn told(&mut self) -> usize {
        let events = std::mem::take(&mut self.payer.events);
        events
            .iter()
            .filter(|event| *event == "send.changed")
            .count()
    }

    pub fn ends(self) {
        assert_eq!(self.payer.shell.close(), End::Closed);
    }
}

fn mined(hash: &Value, block: u64) -> Value {
    json!({ "hash": hash, "nonce": 7, "block": block })
}

/// Of `sent`'s answer, whatever it is.
fn intent_of(sent: &Value) -> Value {
    let of = match sent.get("result") {
        Some(result) => &result["intent_id"],
        None => &sent["error"]["data"]["intent_id"],
    };
    assert!(of.is_string(), "{sent}");
    of.clone()
}

const RECEIPT: &str = "eth_getTransactionReceipt";

/// `count` other payments, each a second younger than the one before it, from
/// `at` on.
fn others(root: &Path, at: u64, count: u64) {
    let history = rusqlite::Connection::open(root.join("userData/payment-history.sqlite")).unwrap();
    history.execute_batch("BEGIN").unwrap();
    for n in 0..count {
        let sql = "INSERT INTO payments (kind, chain_id, tx_hash, amount, status, created_at, metadata) \
                   VALUES ('wallet-send', 100, ?1, '1', 'confirmed', ?2, 'no JSON')";
        let made = i64::try_from(START + at + 1 + n).unwrap();
        history.execute(sql, (format!("0xb{n}"), made)).unwrap();
    }
    history.execute_batch("COMMIT").unwrap();
}

/// The rows of payments of `amount`: status, hash and metadata.
fn rows_of(root: &Path, amount: &str) -> Vec<(String, String, Value)> {
    let history = rusqlite::Connection::open(root.join("userData/payment-history.sqlite")).unwrap();
    let sql = "SELECT status, tx_hash, metadata FROM payments WHERE amount = ?1";
    let mut found = history.prepare(sql).unwrap();
    let row = |row: &rusqlite::Row<'_>| Ok((row.get(0)?, row.get(1)?, row.get::<_, String>(2)?));
    let rows = found.query_map([amount], row).unwrap().map(Result::unwrap);
    rows.map(|(status, hash, metadata)| (status, hash, serde_json::from_str(&metadata).unwrap()))
        .collect()
}

/// The only row is as it was before its payment's end was written to it.
fn forgets_the_end(root: &Path) {
    let history = rusqlite::Connection::open(root.join("userData/payment-history.sqlite"));
    let sql = "UPDATE payments SET status = 'pending', \
               metadata = json_remove(metadata, '$.finality')";
    assert_eq!(history.unwrap().execute(sql, []).unwrap(), 1);
}

#[test]
fn a_payment_is_followed_until_it_is_final() {
    let Some((_alone, _root, mut days)) = begin("a_payment_is_followed_until_it_is_final") else {
        return;
    };
    days.chain(120, 100, json!([]));
    let sent = days.payer.sends(&coins(5));
    let hash = sent["result"]["hash"].clone();
    assert_eq!(days.row()["status"], "pending");
    // Looked for at once, and every two seconds from then on.
    assert_eq!(days.asked_in(1_999), [""; 0]);
    assert_eq!(days.asked_in(1), ["eth_getTransactionReceipt"]);
    assert_eq!(days.held()["mined"], false);
    days.told();
    days.chain(122, 100, json!([mined(&hash, 121)]));
    days.pass(2 * SECOND);
    days.until("the receipt", |payer| {
        payer.history()[0]["status"] != "pending"
    });
    assert_eq!(days.told(), 1);
    let row = days.row();
    let confirmed = json!([
        "confirmed",
        "21000",
        (30 * GWEI).to_string(),
        START + 19 * SECOND
    ]);
    assert_eq!(
        json!([
            row["status"],
            row["gasUsed"],
            row["gasPrice"],
            row["confirmedAt"]
        ]),
        confirmed
    );
    assert_eq!(
        (&row["txHash"], &row["metadata"]["outcome"]),
        (&hash, &json!("sent"))
    );
    let held = days.held();
    assert_eq!((&held["mined"], &held["may"]), (&json!(true), &json!([])));
    // Not looked for again. A minute after it went out its label is read, and
    // it isn't final.
    assert_eq!(days.asked_in(55 * SECOND), [""; 0]);
    let pass = days.asked_in(SECOND);
    assert_eq!(pass[0], "eth_getBlockByNumber", "{pass:?}");
    assert_eq!(days.held()["mined"], true);
    let line = days.last_line();
    assert_eq!(
        (
            &line["type"],
            &line["bracket"]["number"],
            &line["unread_since"]
        ),
        (&json!("track"), &json!(100), &Value::Null)
    );
    // Nodes that are behind undo nothing of that.
    days.chain(122, 90, json!([mined(&hash, 121)]));
    let pass = days.asked_in(2 * MINUTE);
    assert_eq!(pass[0], "eth_getBlockByNumber", "{pass:?}");
    assert_eq!(days.last_line()["bracket"]["number"], 100);
    // Two minutes later it is.
    days.chain(150, 130, json!([mined(&hash, 121)]));
    days.told();
    days.pass(2 * MINUTE);
    days.until("the end", |payer| payer.held_payments().is_empty());
    assert_eq!(days.told(), 1);
    let line = days.last_line();
    assert_eq!(
        json!([line["type"], line["label"], line["hash"], line["block"]]),
        json!(["settle", "paid", hash, 130])
    );
    let mut row = days.row();
    assert_eq!(
        row["metadata"]["finality"].take(),
        json!({ "label": "paid", "block": 130 })
    );
    // As the reference has it: confirmed is final now.
    let confirmed = json!([
        "confirmed",
        "21000",
        (30 * GWEI).to_string(),
        START + 315 * SECOND
    ]);
    assert_eq!(
        json!([
            row["status"],
            row["gasUsed"],
            row["gasPrice"],
            row["confirmedAt"]
        ]),
        confirmed
    );
    // Nothing is left to look at.
    assert_eq!(days.asked_in(HOUR), [""; 0]);
    assert_eq!(days.told(), 0);
    days.ends();
}

/// The reference's rows of payments that are paid, failed, taken by another
/// transaction or closed by hand, with a row from before and without one.
#[test]
fn the_references_ends_are_the_same() {
    let runs = runs(true);
    assert_eq!(runs.len(), 8);
    let Some((alone, root, days)) = begin("the_references_ends_are_the_same") else {
        return;
    };
    let mut at = days.at;
    days.ends();
    drop(root);
    for run in runs {
        let id = run["id"].as_str().unwrap();
        let (root, ..) = dirs();
        let mut payer = Payer::new(root.path());
        // Over one node, as the reference's.
        let (step, intents) = payer.replays(&run).unwrap();
        let mut days = Days::on(payer, at);
        let hashes = &intents[0].1;
        let block = step["block"].as_u64().unwrap();
        let (label, of) = (step["label"].as_str().unwrap(), step["of"].as_u64());
        let mut tx = match of {
            Some(of) => mined(&hashes[of as usize], 80),
            None => mined(&json!(word("dd", 1)), 80),
        };
        if label == "failed" {
            tx["status"] = json!(0);
        }
        let mut chain = json!({ "head": 100, "finalized": block, "txs": [tx] });
        if label == "closed" {
            // No node has the block that used its nonce.
            chain["patches"] = json!({ "block": { "fails": true } });
        }
        days.chain_with(chain);
        days.pass(MINUTE);
        if label == "closed" {
            days.quiet();
            days.pass(24 * HOUR);
            days.until(id, |payer| {
                payer.held_payments()[0]["couldnt_confirm"].is_object()
            });
            let params = json!({ "intent_id": intents[0].0, "block": block });
            let closed = days.payer.call("send.close", params);
            assert_eq!(closed["result"], json!({}), "{closed}");
        }
        days.until(id, |payer| payer.held_payments().is_empty());
        days.payer.has_rows(&step["history"], &intents, id);
        let line = days.last_line();
        let hash = of.map_or(Value::Null, |of| hashes[of as usize].clone());
        let (kind, ours) = match label {
            "closed" => ("retire", json!([line["type"], block, null])),
            _ => ("settle", json!([line["type"], line["block"], line["hash"]])),
        };
        assert_eq!(ours, json!([kind, block, hash]), "{id}: {line}");
        at = days.at;
        days.ends();
    }
    drop(alone);
}

/// One that can't be confirmed for a day can be closed by hand, on what the
/// user was shown.
#[test]
fn what_cant_be_confirmed_is_closed_by_hand() {
    let Some((_alone, root, mut days)) = begin("what_cant_be_confirmed_is_closed_by_hand") else {
        return;
    };
    days.payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
    let sent = days.payer.sends(&coins(5));
    let intent = intent_of(&sent);
    let close = |days: &mut Days, block: Value| {
        let params = json!({ "intent_id": intent, "block": block });
        days.payer.call("send.close", params)
    };
    let refused = |answer: Value| {
        assert_eq!(
            answer["error"]["data"]["code"], "SEND_NOT_OFFERED",
            "{answer}"
        );
    };
    // The nonce is used at the finalized block, and nobody can say by whom.
    let chain = |fails: Value| {
        json!({
            "head": 120, "finalized": 100, "txs": [mined(&json!(word("dd", 1)), 90)],
            "patches": fails,
        })
    };
    days.chain_with(chain(json!({ "count": { "fails": true } })));
    days.pass(MINUTE);
    days.quiet();
    let line = days.last_line();
    let since = START + 75 * SECOND;
    assert_eq!(
        (&line["type"], &line["unread_since"]),
        (&json!("track"), &json!(since))
    );
    refused(close(&mut days, json!(100)));
    days.pass(24 * HOUR - 1);
    days.quiet();
    assert_eq!(days.held()["couldnt_confirm"], Value::Null);
    days.told();
    days.pass(10 * MINUTE);
    days.quiet();
    assert_eq!(days.told(), 1);
    let held = days.held();
    assert_eq!(
        json!([held["couldnt_confirm"], held["attention"], held["may"]]),
        json!([{ "since_ms": since, "block": null }, "uncertain", ["again", "replace"]])
    );
    // No evidence that its nonce is used.
    refused(close(&mut days, json!(100)));
    days.chain_with(chain(json!({ "block": { "fails": true } })));
    days.pass(2 * MINUTE - SECOND);
    days.quiet();
    // Found while it goes out once more: it can't be closed until that ends.
    days.payer.holds("eth_sendRawTransaction");
    let params = json!({ "intent_id": intent });
    let again = days.payer.begin("send.again", params);
    days.payer.holding(1);
    days.pass(SECOND);
    days.until("the evidence", |payer| {
        payer.held_payments()[0]["couldnt_confirm"]["block"] == 100
    });
    refused(close(&mut days, json!(100)));
    days.payer.lets_go();
    let again = days.payer.answer(again);
    assert_eq!(again["result"]["outcome"], "uncertain", "{again}");
    let may = days.held()["may"].clone();
    assert!(may.as_array().unwrap().contains(&json!("close")), "{may}");
    // Not the block that was shown.
    refused(close(&mut days, json!(99)));
    let form = close(&mut days, json!("100"));
    assert_eq!(form["error"]["code"], "invalid_argument", "{form}");
    // On desktop the user's token binds the payment and every hash it has
    // (design 0025, Q33): one for another hash is spent, and closes nothing.
    if desktop() {
        let payload = json!({
            "intent_id": intent, "chain_id": "100", "sender": WALLET, "nonce": "7",
            "hashes": [format!("0x{}", "ee".repeat(32))],
        });
        let token = days
            .payer
            .issues(json!({ "kind": "intent-close", "payload": payload }));
        let params = json!({ "intent_id": intent, "block": 100, "token": token });
        let other = days.payer.call("send.close", params);
        assert_eq!(other["error"]["code"], "not_authorized", "{other}");
        assert_eq!(days.held()["intent_id"], intent);
    }
    let closed = close(&mut days, json!(100));
    assert_eq!(closed["result"], json!({}), "{closed}");
    assert!(days.payer.held_payments().is_empty());
    assert_eq!(days.status(), "unconfirmed");
    let twice = close(&mut days, json!(100));
    assert_eq!(twice["error"]["data"]["code"], "INTENT_NOT_HELD", "{twice}");
    // As if the app had ended before that was in the history.
    let row = days.row();
    let finality = json!({ "label": "closed", "block": 100 });
    assert_eq!(row["metadata"]["finality"], finality, "{row}");
    forgets_the_end(root.path());
    // Its label is of no interest any more.
    let asked = days.asked_in(HOUR);
    let row = days.row();
    assert_eq!(
        (&row["status"], &row["metadata"]["finality"]),
        (&json!("unconfirmed"), &finality)
    );
    assert!(asked.iter().all(|method| method == RECEIPT), "{asked:?}");
    // Its nonce is used, says the chain, and the next payment goes on.
    days.payer.count = json!("0x8");
    days.payer.broadcasts = VecDeque::from([accepts()]);
    let next = days.payer.sends(&coins(6));
    assert_eq!(next["result"]["nonce"], 8, "{next}");
    days.ends();
}

/// While the app is away nothing new is read. What came due meanwhile starts
/// as it comes back, and what was read by then counts.
#[test]
fn an_app_that_is_away_reads_nothing() {
    let Some((_alone, _root, mut days)) = begin("an_app_that_is_away_reads_nothing") else {
        return;
    };
    days.chain(120, 100, json!([]));
    let sent = days.payer.sends(&coins(5));
    let hash = sent["result"]["hash"].clone();
    days.quiet();
    days.chain(122, 100, json!([mined(&hash, 121)]));
    let left = json!({ "state": "background", "left_at_ms": START + days.at });
    days.lifecycle(left.clone());
    assert_eq!(days.asked_in(2 * SECOND), [""; 0]);
    assert_eq!(days.asked_in(3 * MINUTE), [""; 0]);
    days.lifecycle(json!({ "state": "active" }));
    days.until("the receipt", |payer| {
        payer.history()[0]["status"] == "confirmed"
    });
    // It leaves in the middle of a look: the reads that are out end it no
    // further than they reach.
    days.quiet();
    days.chain(150, 130, json!([mined(&hash, 121)]));
    days.payer.holds("eth_getTransactionCount");
    days.pass(2 * MINUTE);
    days.payer.holding(1);
    days.lifecycle(left);
    days.quiet();
    days.payer.seen.clear();
    days.payer.lets_go();
    days.quiet();
    assert_eq!(days.payer.seen, []);
    assert_eq!(days.held()["mined"], true);
    // An open wallet's lock would wake the engine every second.
    let locked = days.payer.call("vault.lock", json!({}));
    assert!(locked["result"].is_object(), "{locked}");
    days.quiet();
    days.told();
    // It goes on by itself.
    days.lifecycle(json!({ "state": "active" }));
    while days.payer.events.is_empty() {
        days.payer.turn();
    }
    assert!(days.payer.held_payments().is_empty());
    assert_eq!(days.row()["metadata"]["finality"]["label"], "paid");
    days.ends();
}

/// A desktop's wallet runs all the time (design 0025, "Following a
/// payment"): a `host.lifecycle` puts none of its reads off. Desktop's alone
/// ([`again_on_desktop`]).
fn a_desktop_reads_whatever_lifecycle_says() {
    let name = "again_on_desktop::a_desktop_reads_whatever_lifecycle_says";
    let Some((_alone, _root, mut days)) = begin(name) else {
        return;
    };
    days.chain(120, 100, json!([]));
    let sent = days.payer.sends(&coins(5));
    let hash = sent["result"]["hash"].clone();
    days.quiet();
    days.chain(122, 100, json!([mined(&hash, 121)]));
    let left = json!({ "state": "background", "left_at_ms": START + days.at });
    days.lifecycle(left);
    let asked = days.asked_in(2 * SECOND);
    assert!(asked.iter().any(|method| method == RECEIPT), "{asked:?}");
    days.until("the receipt", |payer| {
        payer.history()[0]["status"] == "confirmed"
    });
    days.ends();
}

/// On desktop the user's `intent-close` binds every transaction of the
/// payment, in the journal's order (design 0025, Q33): in another order, for
/// another payment, or given twice, it closes nothing. Desktop's alone
/// ([`again_on_desktop`]).
fn a_closing_binds_every_transaction_in_order() {
    let name = "again_on_desktop::a_closing_binds_every_transaction_in_order";
    let Some((_alone, _root, mut days)) = begin(name) else {
        return;
    };
    days.payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
    let sent = days.payer.sends(&coins(5));
    let intent = intent_of(&sent);
    let fees = json!({
        "max_fee_per_gas": (78 * GWEI).to_string(),
        "max_priority_fee_per_gas": (3 * GWEI).to_string(),
    });
    let token = days.payer.issues(json!({
        "kind": "intent-replace", "fee_ack": true,
        "payload": { "intent_id": intent, "fees": fees },
    }));
    let params = json!({ "intent_id": intent, "fees": fees, "token": token });
    let replaced = days.payer.call("send.replace", params);
    assert_eq!(replaced["result"]["outcome"], "uncertain", "{replaced}");
    let (first, second) = (&sent["result"]["hash"], &replaced["result"]["hash"]);
    // Two of the user's tokens, which die long before the closing is
    // offered (Codex's review of #801): at the turn `may` is read first, so
    // the first is `SEND_NOT_OFFERED` then, as any token would be, not
    // `expired`, and the second is refused once the closing is offered.
    let payload = json!({
        "intent_id": intent, "chain_id": "100", "sender": WALLET, "nonce": "7",
        "hashes": [first, second],
    });
    let mut dying = [(); 2].map(|()| {
        let asked = json!({ "kind": "intent-close", "payload": payload });
        json!({ "intent_id": intent, "block": 100, "token": days.payer.issues(asked) })
    });
    // Its nonce is used at the finalized block, by neither, for a day.
    let chain = |fails: Value| {
        json!({
            "head": 120, "finalized": 100, "txs": [mined(&json!(word("dd", 1)), 90)],
            "patches": fails,
        })
    };
    days.chain_with(chain(json!({ "count": { "fails": true } })));
    days.pass(MINUTE);
    days.quiet();
    days.pass(24 * HOUR - 1);
    days.quiet();
    let late = days.payer.call("send.close", dying[0].take());
    assert_eq!(late["error"]["data"]["code"], "SEND_NOT_OFFERED", "{late}");
    days.pass(10 * MINUTE);
    days.quiet();
    days.chain_with(chain(json!({ "block": { "fails": true } })));
    days.pass(2 * MINUTE);
    days.until("the evidence", |payer| {
        payer.held_payments()[0]["couldnt_confirm"]["block"] == 100
    });
    let may = days.held()["may"].clone();
    assert!(may.as_array().unwrap().contains(&json!("close")), "{may}");
    let close = |days: &mut Days, of: &Value, hashes: [&Value; 2], block: u64| {
        let payload = json!({
            "intent_id": of, "chain_id": "100", "sender": WALLET, "nonce": "7",
            "hashes": hashes,
        });
        let token = days
            .payer
            .issues(json!({ "kind": "intent-close", "payload": payload }));
        let params = json!({ "intent_id": intent, "block": block, "token": token });
        (params.clone(), days.payer.call("send.close", params))
    };
    // An empty token is given, not missing: the closing is offered, and the
    // token refused.
    let params = json!({ "intent_id": intent, "block": 100, "token": "" });
    let empty = days.payer.call("send.close", params);
    assert_eq!(empty["error"]["data"]["reason"], "no_token", "{empty}");
    let another = json!("another-payment-0001");
    for (of, hashes) in [(&intent, [second, first]), (&another, [first, second])] {
        let (_, refused) = close(&mut days, of, hashes, 100);
        assert_eq!(refused["error"]["data"]["reason"], "mismatch", "{refused}");
        assert_eq!(days.held()["intent_id"], intent);
    }
    // Spent on a block that wasn't shown, it is gone.
    let (mut params, refused) = close(&mut days, &intent, [first, second], 99);
    assert_eq!(
        refused["error"]["data"]["code"], "SEND_NOT_OFFERED",
        "{refused}"
    );
    params["block"] = json!(100);
    let replay = days.payer.call("send.close", params);
    assert_eq!(
        replay["error"]["data"]["reason"], "unknown_token",
        "{replay}"
    );
    assert_eq!(days.held()["intent_id"], intent);
    // Offered now, the spend refuses the second dead token: a day on, a
    // mint has dropped it from the approvals, so it is no token they have.
    let dead = days.payer.call("send.close", dying[1].take());
    assert_eq!(dead["error"]["code"], "not_authorized", "{dead}");
    assert_eq!(dead["error"]["data"]["reason"], "unknown_token", "{dead}");
    assert_eq!(days.held()["intent_id"], intent);
    let (_, closed) = close(&mut days, &intent, [first, second], 100);
    assert_eq!(closed["result"], json!({}), "{closed}");
    assert!(days.payer.held_payments().is_empty());
    days.ends();
}

/// The receipt is looked for every two seconds for a minute, then every two
/// minutes, and every ten once the payment is an hour old.
#[test]
fn a_receipt_is_looked_for_ever_less_often() {
    let Some((_alone, _root, mut days)) = begin("a_receipt_is_looked_for_ever_less_often") else {
        return;
    };
    // No node says what is final, so no pass gets as far as a receipt.
    let patches = json!({ "finalized": { "fails": true } });
    days.chain_with(json!({ "patches": patches }));
    let sent = days.payer.sends(&coins(5));
    let start = days.at;
    for _ in 0..3 {
        assert_eq!(days.asked_in(1_999), [""; 0]);
        assert_eq!(days.asked_in(1), [RECEIPT]);
    }
    for _ in 4..30 {
        assert_eq!(days.asked_in(2 * SECOND), [RECEIPT], "{}", days.at);
    }
    // Then by the minute.
    let mut looked = Vec::new();
    let mut look = |days: &mut Days, ms: u64| {
        if days.asked_in(ms).contains(&RECEIPT.to_owned()) {
            looked.push((days.at - start) / MINUTE);
        }
    };
    look(&mut days, 2 * SECOND);
    for _ in 1..6 {
        look(&mut days, MINUTE);
    }
    look(&mut days, 48 * MINUTE);
    for _ in 54..82 {
        look(&mut days, MINUTE);
    }
    assert_eq!(looked, [1, 2, 4, 6, 54, 56, 58, 60, 70, 80]);
    // One that failed is mined, too.
    let mut failed = mined(&sent["result"]["hash"], 121);
    failed["status"] = json!(0);
    days.chain_with(json!({ "head": 122, "txs": [failed], "patches": patches }));
    assert_eq!(days.held()["mined"], false);
    days.pass(10 * MINUTE);
    days.until("the receipt", |payer| {
        payer.history()[0]["status"] == "failed"
    });
    assert_eq!(days.held()["mined"], true);
    days.ends();
}

/// iOS can end the app while a payment is under way: before its row is
/// written, and before anybody knows whether it went out.
#[test]
fn a_payment_the_app_ended_in_is_found_again() {
    let Some((_alone, _root, mut days)) = begin("a_payment_the_app_ended_in_is_found_again") else {
        return;
    };
    days.payer.holds("eth_sendRawTransaction");
    days.payer.starts(0, &coins(5));
    days.payer.holding(1);
    let made = START + days.at;
    assert_eq!(days.payer.kinds(), ["commit", "handoff"]);
    let mut days = days.starts_again();
    let hash = days.held()["hash"].clone();
    let intent = days.held()["intent_id"].clone();
    assert!(days.payer.history().is_empty());
    days.told();
    days.chain(122, 100, json!([mined(&hash, 121)]));
    assert_eq!(days.asked_in(15 * SECOND - 1), [""; 0]);
    // The receipt sweep and the first label check start together. Keep
    // the label from producing its own send.changed before we count the
    // recovered row and the receipt.
    days.payer.holds("eth_getTransactionCount");
    days.pass(1);
    days.payer.holding(1);
    days.until("the receipt", |payer| {
        payer
            .history()
            .first()
            .is_some_and(|row| row["status"] == "confirmed")
    });
    // The row, and then the receipt.
    assert_eq!(days.told(), 2);
    let row = days.row();
    assert_eq!(
        json!([
            row["createdAt"],
            row["txHash"],
            row["amount"],
            row["toAddress"]
        ]),
        json!([made, hash, "5", super::sends::SHOP])
    );
    assert_eq!(row["metadata"]["outcome"], "uncertain");
    assert_eq!(row["metadata"]["intentId"], intent);
    // Its label is read in the same first look.
    days.payer.lets_go();
    days.until("the label change", |payer| {
        payer.events.iter().any(|event| event == "send.changed")
    });
    days.quiet();
    assert_eq!(days.last_line()["type"], "track");
    assert_eq!(days.told(), 1);
    // One that never left has none, however often it is looked at.
    days.payer.broadcasts = VecDeque::from([unsent()]);
    days.payer.sends(&coins(6));
    days.pass(10 * MINUTE);
    days.quiet();
    assert_eq!(days.row()["amount"], "5");
    days.ends();
}

/// A sweep that comes while a payment is on its way leaves its row to the
/// answer.
#[test]
fn a_payment_on_its_way_gets_one_row() {
    let Some((_alone, _root, mut days)) = begin("a_payment_on_its_way_gets_one_row") else {
        return;
    };
    days.chain(120, 100, json!([]));
    days.payer.sends(&coins(5));
    days.pass(2 * MINUTE - SECOND);
    days.quiet();
    days.payer.count = json!("0x8");
    days.payer.holds("eth_sendRawTransaction");
    days.told();
    let id = days.payer.starts(0, &coins(6));
    days.payer.holding(1);
    // It is among the held ones from here on.
    assert_eq!(days.told(), 1);
    assert_eq!(days.asked_in(SECOND), [RECEIPT]);
    assert_eq!(days.payer.history().len(), 1);
    days.payer.lets_go();
    assert_eq!(days.payer.answer(id)["result"]["nonce"], 8);
    let rows = days.payer.history();
    assert_eq!((rows.len(), &rows[0]["amount"]), (2, &json!("6")));
    days.ends();
}

/// What is due wakes the engine without anybody's asking, and a payment that
/// goes out again is due after a minute again.
#[test]
fn a_payment_sent_again_is_looked_for_anew() {
    let Some((_alone, _root, mut days)) = begin("a_payment_sent_again_is_looked_for_anew") else {
        return;
    };
    days.chain(120, 100, json!([]));
    days.payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
    let sent = days.payer.sends(&coins(5));
    assert_eq!(days.asked_in(MINUTE)[1], "eth_getBlockByNumber");
    let params = json!({ "intent_id": intent_of(&sent) });
    let again = days.payer.call("send.again", params);
    assert_eq!(again["result"]["outcome"], "uncertain", "{again}");
    // An open wallet's lock would wake the engine every second.
    let locked = days.payer.call("vault.lock", json!({}));
    assert!(locked["result"].is_object(), "{locked}");
    days.quiet();
    days.payer.seen.clear();
    days.time(MINUTE);
    while !days
        .payer
        .seen
        .iter()
        .any(|(method, _)| method == "eth_getBlockByNumber")
    {
        days.payer.turn();
    }
    days.ends();
}

/// The reference's row of `case` as the core writes it at a start after the
/// payment `intent` was handed over and the row never written: without
/// main's display members, which the journal doesn't keep, and its payment
/// possibly sent (design 0025, "The row").
fn found_again(case: &Value, intent: &Value) -> Value {
    let mut metadata = their_metadata(&case["row"], intent, false);
    metadata["outcome"] = json!("uncertain");
    metadata
}

/// Main wrote the journal before the switch, as today's desktop does, and
/// ended between each payment's handoff and its row: the wallet's own send,
/// the agent's, a domain step, a page's and the Safe's executions and
/// deployment, as `vectors/sends-desktop.json` has them. The first core
/// under the switch writes each row at its first sweep, from the journal as
/// main left it (design 0025, "The data"): the reference's row but main's
/// display members, with a Safe's own members from the key and the sender.
/// Desktop's alone ([`again_on_desktop`]).
fn mains_payments_get_the_references_rows() {
    let name = "again_on_desktop::mains_payments_get_the_references_rows";
    let Some((_alone, root)) = child(name) else {
        return;
    };
    let cases = the_references_rows();
    assert_eq!(cases.len(), 9);
    let keys: Value = serde_json::from_slice(
        &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/keys.json"))
            .unwrap(),
    )
    .unwrap();
    let key = keys["vectors"][0]["userWallets"][0]["privateKey"]
        .as_str()
        .unwrap();
    let key = k256::ecdsa::SigningKey::from_slice(&fc_evm::parse_bytes(key, "key").unwrap());
    let key = key.unwrap();
    assert_eq!(fc_evm::checksum_address(&fc_evm::address_of(&key)), WALLET);
    // Today's desktop: a hello without `sends`, and main's journal.
    let mut shell = Shell::over(root.path(), super::sends::keys().stores());
    let hello = shell.call(
        "shell",
        "core.hello",
        json!({
            "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
            "frames": ["stream"], "grant_root": root.path().join("userData"),
            "grant_moved": ["dapp"],
            "store_moved": ["vault_meta", "rpc_api_keys", "intents", "payments"],
        }),
    );
    assert_eq!(hello["result"].get("sends"), None, "{hello}");
    let run = "00000000-0000-4000-8000-000000000025";
    let mut sent = Vec::new();
    for (case, nonce) in cases.iter().zip(7u64..) {
        let mut tx = match case.get("call") {
            // The executor's call of the Safe, with the SafeTx's.
            Some(call) => {
                let to = fc_evm::parse_address(call["to"].as_str().unwrap()).unwrap();
                let value = fc_evm::parse_unsigned(call["value"].as_str().unwrap()).unwrap();
                let data = fc_evm::parse_bytes(call["data"].as_str().unwrap(), "data").unwrap();
                let data = fc_safe::exec_call(&to, &value, &data, &[0x11; 65]);
                let mut tx = coins(0);
                tx["to"] = json!(SAFE);
                tx["data"] = json!(fc_evm::to_hex(&data));
                tx
            }
            None => transaction_of(case),
        };
        tx["gas_limit"] = json!("300000");
        tx["nonce"] = json!(nonce.to_string());
        let signed = fc_evm::Transaction::from_json(&tx)
            .unwrap()
            .sign(&key)
            .unwrap();
        let hash = fc_evm::to_hex(&signed.hash);
        let committed = shell.call(
            "shell",
            "intents.commit",
            json!({
                "run": run, "chain_id": 100, "sender": WALLET, "nonce": nonce,
                "hash": hash, "raw": fc_evm::to_hex(&signed.raw), "via": "original",
                "context": case["journal"],
            }),
        );
        let intent = committed["result"]["intent"]["intentId"].clone();
        assert!(intent.is_string(), "{committed}");
        let handoff = shell.call(
            "shell",
            "intents.handoff",
            json!({ "run": run, "intent_id": intent }),
        );
        assert!(handoff["result"].is_object(), "{handoff}");
        sent.push((intent, hash));
    }
    assert_eq!(shell.close(), End::Closed);
    // The switch.
    let mut days = Days::on(Payer::new(root.path()), 0);
    assert_eq!(days.payer.held_payments().len(), cases.len());
    assert!(days.payer.history().is_empty());
    days.chain(120, 100, json!([]));
    days.pass(15 * SECOND);
    days.until("the rows", |payer| payer.history().len() == cases.len());
    let rows = days.payer.history();
    for (case, (intent, hash)) in cases.iter().zip(&sent) {
        let place = case["id"].as_str().unwrap();
        let of = |row: &&Value| row["metadata"]["intentId"] == *intent;
        let row = rows.iter().find(of).unwrap();
        assert_eq!(row["txHash"], json!(hash), "{place}");
        is_the_references(row, &case["row"], &found_again(case, intent), place);
    }
    days.ends();
}

/// Desktop's core killed between a payment's handoff and its row (design
/// 0025, DSK-3): the next start writes the row, the same as the core would
/// have written it but main's display members, which went with the core.
/// Its kind and origin are main's `row`'s, from the journal. Desktop's alone
/// ([`again_on_desktop`]).
fn a_row_lost_with_its_core_is_written_at_the_next_start() {
    let name = "again_on_desktop::a_row_lost_with_its_core_is_written_at_the_next_start";
    let Some((_alone, root, mut days)) = begin(name) else {
        return;
    };
    let cases = the_references_rows();
    let case = cases
        .iter()
        .find(|case| case["id"] == "agent-token")
        .unwrap();
    days.payer.holds("eth_sendRawTransaction");
    let tx = transaction_of(case);
    let token = days.payer.confirms(0, &tx);
    let params = json!({
        "account": 0, "expect": { "address": WALLET, "kind": "vault" },
        "tx": tx, "token": token, "row": row_of(case),
    });
    days.payer.shell.begin("shell", "send.start", params);
    days.payer.holding(1);
    let raw = params_of(&days.payer.held[0])[0]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(days.payer.kinds(), ["commit", "handoff"]);
    let commit = &days.payer.journal()[0];
    assert_eq!(commit["context"]["origin"], "freedom-agent");
    let intent = commit["intent_id"].clone();
    let Days { payer, at } = days;
    payer.shell.killed();
    let mut payer = Payer::over(root.path());
    payer.opens();
    let mut days = Days::on(payer, at);
    assert!(days.payer.history().is_empty());
    days.chain(120, 100, json!([]));
    days.pass(15 * SECOND);
    days.until("the row", |payer| !payer.history().is_empty());
    let row = days.row();
    assert_eq!(row["txHash"], json!(hash_of(&raw)));
    is_the_references(
        &row,
        &case["row"],
        &found_again(case, &intent),
        "agent-token",
    );
    days.ends();
}

/// Desktop's first row of a payment can fail, the history held by another
/// connection past its wait: main's display members wait for the row the
/// core writes next in this start, a sweep's or a settlement's (design
/// 0025, "The row"), once the history's busy wait has run out. Desktop's
/// alone ([`again_on_desktop`]).
fn mains_display_outlives_a_row_that_failed() {
    let name = "again_on_desktop::mains_display_outlives_a_row_that_failed";
    let Some((_alone, root, mut days)) = begin(name) else {
        return;
    };
    days.chain(120, 100, json!([]));
    let display = json!({ "source": "agent", "assetSymbol": "xDAI" });
    let start = |days: &mut Days, value: u64| {
        let tx = coins(value);
        let token = days.payer.confirms(0, &tx);
        let params = json!({
            "account": 0, "expect": { "address": WALLET, "kind": "vault" },
            "tx": tx, "token": token,
            "row": { "origin": "freedom-agent", "metadata": display },
        });
        days.payer.call("send.start", params)
    };
    let held = |start: &mut dyn FnMut() -> Value| {
        let history =
            rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"));
        let history = history.unwrap();
        history.execute_batch("BEGIN IMMEDIATE").unwrap();
        let sent = start();
        history.execute_batch("ROLLBACK").unwrap();
        assert_eq!(sent["result"]["outcome"], "sent", "{sent}");
        assert_eq!(sent["result"]["payment_id"], Value::Null, "{sent}");
        // The history's writes fail at once for a second after it answered
        // busy (Codex's E1 on #802): the next payment's row waits that out.
        std::thread::sleep(Duration::from_millis(1_100));
        sent
    };
    let shows = |row: &Value| {
        for name in ["source", "assetSymbol"] {
            assert_eq!(row["metadata"][name], display[name], "{row}");
        }
    };
    let row_of = |days: &mut Days, sent: &Value| {
        let rows = days.payer.history();
        let of = |row: &&Value| row["metadata"]["intentId"] == sent["result"]["intent_id"];
        rows.iter().find(of).cloned()
    };
    // A sweep's: the next payment's row brings one in two minutes.
    let swept = held(&mut || start(&mut days, 5));
    assert!(days.payer.history().is_empty());
    let next = start(&mut days, 6);
    assert!(next["result"]["payment_id"].is_i64(), "{next}");
    days.pass(2 * MINUTE);
    days.until("the sweep's row", |payer| payer.history().len() == 2);
    let row = row_of(&mut days, &swept).unwrap();
    shows(&row);
    assert_eq!(row["metadata"]["outcome"], "sent");
    // A settlement's, before any sweep: the first two are mined too.
    let settled = held(&mut || start(&mut days, 7));
    assert!(row_of(&mut days, &settled).is_none());
    let txs: Vec<Value> = [&swept, &next, &settled]
        .iter()
        .map(|sent| {
            let (hash, nonce) = (&sent["result"]["hash"], &sent["result"]["nonce"]);
            json!({ "hash": hash, "nonce": nonce, "block": 121 })
        })
        .collect();
    days.chain(150, 130, json!(txs));
    days.pass(MINUTE);
    days.until("the end", |payer| payer.held_payments().is_empty());
    let row = row_of(&mut days, &settled).unwrap();
    shows(&row);
    assert_eq!(row["metadata"]["finality"]["label"], "paid", "{row}");
    assert_eq!(row["status"], "confirmed");
    days.ends();
}

/// The rows of the app before this core have no payment in the journal. One
/// older than a day is looked for once in each run.
#[test]
fn a_row_without_a_payment_is_looked_for_too() {
    let Some((_alone, root, days)) = begin("a_row_without_a_payment_is_looked_for_too") else {
        return;
    };
    let at = days.at;
    days.ends();
    let history = root.path().join("userData/payment-history.sqlite");
    let history = rusqlite::Connection::open(history).unwrap();
    let day = 24 * HOUR;
    for (hash, status, created_at) in [
        ("0xa1", "pending", START + at - 2 * day),
        ("0xa2", "pending", START + at - day - MINUTE),
        ("0xa3", "pending", START + at - 2 * HOUR),
        ("0xa4", "confirmed", START + at - HOUR),
    ] {
        let sql = "INSERT INTO payments (kind, chain_id, tx_hash, amount, status, created_at) \
                   VALUES ('wallet-send', 100, ?1, '1', ?2, ?3)";
        let made = i64::try_from(created_at).unwrap();
        history.execute(sql, (hash, status, made)).unwrap();
    }
    drop(history);
    let mut days = Days::on(Payer::over(root.path()), at);
    // Chains and gas aside, the scripted receipts are by their hash.
    let paid = json!([{ "hash": "0xa2", "nonce": 1, "block": 90, "status": 0 }]);
    days.chain(120, 100, paid);
    let hashes = |days: &mut Days, ms: u64| -> Vec<Value> {
        days.asked_in(ms);
        let mut hashes: Vec<Value> = days
            .payer
            .seen
            .iter()
            .map(|(_, hash)| hash.clone())
            .collect();
        hashes.dedup();
        hashes
    };
    assert_eq!(hashes(&mut days, 15 * SECOND), ["0xa1", "0xa2", "0xa3"]);
    let status = |days: &mut Days| -> Vec<Value> {
        let rows = days.payer.history();
        rows.iter().map(|row| row["status"].clone()).collect()
    };
    assert_eq!(
        status(&mut days),
        ["confirmed", "pending", "failed", "pending"]
    );
    assert_eq!(hashes(&mut days, 10 * MINUTE - 1), [""; 0]);
    assert_eq!(hashes(&mut days, 1), ["0xa3"]);
    // Then it is a day old as well, and there is nothing to do.
    assert_eq!(hashes(&mut days, 22 * HOUR), [""; 0]);
    assert_eq!(hashes(&mut days, HOUR), [""; 0]);
    let mut days = days.starts_again();
    days.chain(
        120,
        100,
        json!([{ "hash": "0xa1", "nonce": 1, "block": 90 }]),
    );
    // One after the other, whatever else the engine does meanwhile.
    days.payer.holds(RECEIPT);
    assert_eq!(hashes(&mut days, 15 * SECOND), ["0xa1"]);
    days.payer.seen.clear();
    days.payer.held_payments();
    days.quiet();
    assert_eq!(days.payer.seen, []);
    days.payer.lets_go();
    days.quiet();
    assert_eq!(days.payer.seen.pop().unwrap().1, "0xa3");
    assert_eq!(
        status(&mut days),
        ["confirmed", "pending", "failed", "confirmed"]
    );
    days.ends();
}

/// Any of a payment's transactions may be the one that is mined.
#[test]
fn an_earlier_transaction_can_be_the_one() {
    let Some((_alone, _root, mut days)) = begin("an_earlier_transaction_can_be_the_one") else {
        return;
    };
    days.chain(120, 100, json!([]));
    days.payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
    let sent = days.payer.sends(&coins(5));
    let (intent, first) = (intent_of(&sent), sent["result"]["hash"].clone());
    // While the first one's label is read, it is replaced.
    days.payer.broadcasts = VecDeque::from([accepts()]);
    days.quiet();
    days.chain(150, 130, json!([mined(&first, 121)]));
    days.payer.holds("eth_getTransactionCount");
    days.payer.holds(RECEIPT);
    days.pass(MINUTE);
    let counts = |payer: &Payer| {
        let held = payer.held.iter();
        held.filter(|request| method_of(request) == "eth_getTransactionCount")
            .count()
    };
    while counts(&days.payer) == 0 {
        days.payer.turn();
    }
    let fees = json!({
        "max_fee_per_gas": (78 * GWEI).to_string(),
        "max_priority_fee_per_gas": (3 * GWEI).to_string(),
    });
    let token = days.payer.issues(json!({
        "kind": "intent-replace", "fee_ack": true,
        "payload": { "intent_id": intent, "fees": fees },
    }));
    let params = json!({ "intent_id": intent, "fees": fees, "token": token });
    let replaced = days.payer.call("send.replace", params);
    let second = replaced["result"]["hash"].clone();
    assert!(second.is_string() && second != first, "{replaced}");
    assert_eq!(days.row()["txHash"], second);
    days.payer.lets_go();
    days.quiet();
    // What was read ends nothing: it wasn't about both of them. The receipt
    // is the first one's, and so is the row.
    assert_eq!(days.held()["hash"], second);
    let row = days.row();
    assert_eq!(
        (&row["status"], &row["txHash"]),
        (&json!("confirmed"), &first)
    );
    assert_eq!(days.last_line()["type"], "outcome");
    days.pass(MINUTE);
    days.until("the end", |payer| payer.held_payments().is_empty());
    let line = days.last_line();
    assert_eq!((&line["label"], &line["hash"]), (&json!("paid"), &first));
    assert_eq!(days.row()["txHash"], first);
    days.ends();
}

/// A receipt that comes once a payment is final changes nothing any more.
#[test]
fn a_late_receipt_changes_nothing() {
    let Some((_alone, _root, mut days)) = begin("a_late_receipt_changes_nothing") else {
        return;
    };
    days.chain(120, 100, json!([]));
    days.payer.sends(&coins(5));
    days.quiet();
    days.payer.holds(RECEIPT);
    days.pass(MINUTE - SECOND);
    days.payer.holding(1);
    days.quiet();
    let late = std::mem::take(&mut days.payer.held);
    days.payer.hold.clear();
    days.chain(150, 130, json!([mined(&json!(word("dd", 1)), 121)]));
    days.pass(SECOND);
    days.until("the end", |payer| payer.held_payments().is_empty());
    assert_eq!(days.status(), "taken");
    days.quiet();
    days.told();
    let receipt = json!({
        "status": "0x1", "blockNumber": "0x79", "blockHash": word("c0", 0x79),
        "transactionHash": late[0]["params"], "gasUsed": "0x5208",
    });
    for request in late {
        days.payer.node(&request, &json!({ "result": receipt }));
    }
    days.quiet();
    assert_eq!(days.status(), "taken");
    assert_eq!(days.told(), 0);
    days.ends();
}

/// Only what several nodes agree on ends a payment.
#[test]
fn one_nodes_word_ends_nothing() {
    let Some((_alone, _root, mut days)) = begin("one_nodes_word_ends_nothing") else {
        return;
    };
    let set = days.payer.call("chain.configure", super::sends::chains());
    assert!(set["result"].is_object(), "{set}");
    let sent = days.payer.sends(&coins(5));
    let hash = sent["result"]["hash"].clone();
    days.chain(150, 130, json!([mined(&hash, 121)]));
    days.pass(MINUTE);
    days.quiet();
    let line = days.last_line();
    assert_eq!(line["type"], "track", "{line}");
    assert!(line["unread_since"].is_u64(), "{line}");
    // Its receipt is shown, and it stays held.
    assert_eq!(days.held()["mined"], true);
    // Three say that another transaction has its nonce.
    let set = days.payer.call("chain.configure", chains());
    assert!(set["result"].is_object(), "{set}");
    days.chain(150, 130, json!([mined(&json!(word("dd", 1)), 121)]));
    days.pass(2 * MINUTE);
    days.until("the end", |payer| payer.held_payments().is_empty());
    assert_eq!(days.status(), "taken");
    days.ends();
}

/// The user can clear the history. What ends after that has a row again.
#[test]
fn a_cleared_history_gets_what_ends() {
    let Some((_alone, _root, mut days)) = begin("a_cleared_history_gets_what_ends") else {
        return;
    };
    days.chain(120, 100, json!([]));
    let sent = days.payer.sends(&coins(5));
    let hash = sent["result"]["hash"].clone();
    days.pass(2 * SECOND);
    days.quiet();
    let cleared = days.payer.call("payments.clear", json!({}));
    assert!(cleared["result"].is_object(), "{cleared}");
    days.chain(150, 130, json!([mined(&hash, 121)]));
    days.pass(2 * SECOND);
    days.quiet();
    // The receipt has no row to mark.
    assert!(days.payer.history().is_empty());
    days.pass(56 * SECOND);
    days.until("the end", |payer| payer.held_payments().is_empty());
    let row = days.row();
    assert_eq!(
        json!([row["status"], row["txHash"], row["metadata"]]),
        json!(["confirmed", hash, {
            "intentId": intent_of(&sent), "finality": { "label": "paid", "block": 130 },
        }])
    );
    days.ends();
}

/// A payment stays in the history as long as it isn't final: one that was
/// cleared comes back.
#[test]
fn a_held_payment_comes_back_into_the_history() {
    let Some((_alone, root, mut days)) = begin("a_held_payment_comes_back_into_the_history") else {
        return;
    };
    days.chain(120, 100, json!([]));
    let sent = days.payer.sends(&coins(5));
    let hash = sent["result"]["hash"].clone();
    days.chain(122, 100, json!([mined(&hash, 121)]));
    days.pass(2 * SECOND);
    days.until("the receipt", |payer| {
        payer.history()[0]["status"] == "confirmed"
    });
    // Nothing waits for a receipt now.
    days.pass(2 * MINUTE);
    days.quiet();
    let cleared = days.payer.call("payments.clear", json!({}));
    assert!(cleared["result"].is_object(), "{cleared}");
    // That it is mined is known without a row as well.
    assert_eq!(days.held()["mined"], true);
    // A row that says something else in its metadata is in nobody's way.
    let history = root.path().join("userData/payment-history.sqlite");
    let history = rusqlite::Connection::open(history).unwrap();
    let sql = "INSERT INTO payments (kind, chain_id, amount, status, created_at, metadata) \
               VALUES ('wallet-send', 100, '1', 'confirmed', 1, 'no JSON')";
    history.execute(sql, ()).unwrap();
    drop(history);
    days.pass(10 * MINUTE);
    days.quiet();
    let rows = days.payer.history();
    assert_eq!(rows.len(), 2, "{rows:?}");
    // The newest is the first.
    let row = &rows[0];
    assert_eq!(
        json!([row["status"], row["txHash"], row["metadata"]["outcome"]]),
        json!(["confirmed", hash, "sent"])
    );
    days.ends();
}

/// A receipt is one node's word about a block that isn't final. If a day later
/// the final chain has no such transaction, the payment waits for the user
/// again.
#[test]
fn a_receipt_whose_block_is_gone_is_taken_back() {
    let Some((_alone, _root, mut days)) = begin("a_receipt_whose_block_is_gone_is_taken_back")
    else {
        return;
    };
    days.chain(120, 100, json!([]));
    let sent = days.payer.sends(&coins(5));
    let hash = sent["result"]["hash"].clone();
    days.chain(122, 100, json!([mined(&hash, 121)]));
    days.pass(2 * SECOND);
    days.until("the receipt", |payer| {
        payer.history()[0]["status"] == "confirmed"
    });
    // The final chain has another block there, and the nonce is unused.
    days.chain(150, 130, json!([]));
    for _ in 0..3 {
        days.pass(7 * HOUR);
        days.quiet();
    }
    assert_eq!(days.status(), "confirmed");
    let held = days.held();
    assert_eq!((&held["mined"], &held["may"]), (&json!(true), &json!([])));
    days.told();
    days.pass(3 * HOUR);
    days.quiet();
    assert_eq!(days.status(), "pending");
    assert_eq!(days.told(), 1);
    let held = days.held();
    assert_eq!(
        (&held["mined"], &held["may"]),
        (&json!(false), &json!(["again"]))
    );
    // Mined after all, in another block.
    days.chain(170, 150, json!([mined(&hash, 145)]));
    days.pass(10 * MINUTE);
    days.until("the end", |payer| payer.held_payments().is_empty());
    let row = days.row();
    assert_eq!(
        json!([row["status"], row["metadata"]["finality"]]),
        json!(["confirmed", { "label": "paid", "block": 150 }])
    );
    days.ends();
}

/// iOS can end the app between the journal's line and the history's. The next
/// start writes the row's end, and which one it was.
#[test]
fn a_row_the_app_ended_in_gets_its_end() {
    let Some((_alone, root, mut days)) = begin("a_row_the_app_ended_in_gets_its_end") else {
        return;
    };
    days.chain(150, 130, json!([mined(&json!(word("dd", 1)), 121)]));
    days.payer.sends(&coins(5));
    days.pass(MINUTE);
    days.until("the end", |payer| payer.held_payments().is_empty());
    let ended = days.row();
    assert_eq!(ended["status"], "taken");
    let at = days.at;
    days.ends();
    forgets_the_end(root.path());
    let mut days = Days::on(Payer::over(root.path()), at);
    assert_eq!(days.status(), "pending");
    days.pass(15 * SECOND);
    days.quiet();
    let row = days.row();
    assert_eq!(
        (&row["status"], &row["metadata"], &row["txHash"]),
        (&ended["status"], &ended["metadata"], &ended["txHash"])
    );
    // Once.
    days.told();
    days.pass(10 * MINUTE);
    days.quiet();
    assert_eq!(days.told(), 0);
    days.ends();
}

/// Colibri proves the receipt of a payment that just went out. A sweep, whose
/// rows mostly have none, does without: it can't prove that.
#[test]
fn colibri_is_asked_only_for_what_just_went_out() {
    let Some((_alone, _root, mut days)) = begin("colibri_is_asked_only_for_what_just_went_out")
    else {
        return;
    };
    let mut chains = chains();
    chains["chains"][1]["read_order"] = json!(["colibri", "quorum", "direct"]);
    chains["chains"][1]["prover"] = json!({ "endpoint": "p1", "zk": true });
    let set = days.payer.call("chain.configure", chains);
    assert!(set["result"].is_object(), "{set}");
    // No label gets as far as a receipt.
    let chain = |txs: Value| json!({ "head": 122, "txs": txs, "patches": { "finalized": { "fails": true } } });
    days.chain_with(chain(json!([])));
    let sent = days.payer.sends(&coins(5));
    let first = mined(&sent["result"]["hash"], 121);
    days.quiet();
    days.pass(MINUTE);
    days.quiet();
    days.chain_with(chain(json!([first])));
    days.pass(MINUTE);
    days.quiet();
    assert_eq!(days.status(), "confirmed");
    assert!(days.payer.colibri.is_empty(), "{:?}", days.payer.colibri);
    days.payer.count = json!("0x8");
    let sent = days.payer.sends(&coins(6));
    days.chain_with(chain(json!([first, mined(&sent["result"]["hash"], 122)])));
    days.pass(2 * SECOND);
    days.quiet();
    assert_eq!(days.payer.history()[0]["status"], "confirmed");
    assert_eq!(days.payer.colibri, [RECEIPT]);
    days.ends();
}

/// The node takes a minute over the bytes, and the payment is final by then.
/// On desktop, the row the settlement makes has main's display members
/// (design 0025, "The row"), as the broadcast's would have.
#[test]
fn a_payment_that_ends_while_it_goes_out_has_one_row() {
    let test = "a_payment_that_ends_while_it_goes_out_has_one_row";
    let Some((_alone, root, mut days)) = begin(test) else {
        return;
    };
    days.chain(120, 100, json!([]));
    days.payer.holds("eth_sendRawTransaction");
    let display = json!({ "source": "agent", "assetSymbol": "xDAI" });
    let id = match desktop() {
        false => days.payer.starts(0, &coins(5)),
        true => {
            let token = days.payer.confirms(0, &coins(5));
            let params = json!({
                "account": 0, "expect": { "address": WALLET, "kind": "vault" },
                "tx": coins(5), "token": token,
                "row": { "origin": "freedom-agent", "metadata": display },
            });
            days.payer.shell.begin("shell", "send.start", params)
        }
    };
    days.payer.holding(1);
    let hash = days.held()["hash"].clone();
    days.chain(150, 130, json!([mined(&hash, 121)]));
    days.pass(MINUTE);
    days.until("the end", |payer| payer.held_payments().is_empty());
    assert_eq!(days.status(), "confirmed");
    let shown = |metadata: &Value| {
        let members = ["source", "assetSymbol"].map(|name| metadata.get(name).cloned());
        let theirs = ["source", "assetSymbol"].map(|name| Some(display[name].clone()));
        assert_eq!(
            members,
            theirs.map(|member| member.filter(|_| desktop())),
            "{metadata}"
        );
    };
    let row = days.row();
    let end = row["metadata"]["finality"].clone();
    assert_eq!(end["label"], "paid", "{row}");
    shown(&row["metadata"]);
    days.payer.lets_go();
    let answer = days.payer.answer(id);
    assert_eq!(answer["result"]["hash"], hash, "{answer}");
    assert_eq!(answer["result"]["payment_id"], days.row()["id"]);
    days.pass(10 * MINUTE);
    days.quiet();
    let rows = rows_of(root.path(), "5");
    let [(status, of, metadata)] = rows.as_slice() else {
        panic!("{rows:?}");
    };
    assert_eq!((status.as_str(), json!(of)), ("confirmed", hash));
    assert_eq!(metadata["finality"], end);
    shown(metadata);
    // Nor is it looked for any more.
    assert_eq!(days.asked_in(10 * MINUTE), [""; 0]);
    days.ends();
}

/// The first one is mined while its replacement goes out, and the user sees
/// the hash of the one that paid.
#[test]
fn a_replacement_that_comes_too_late_leaves_the_row_alone() {
    let test = "a_replacement_that_comes_too_late_leaves_the_row_alone";
    let Some((_alone, _root, mut days)) = begin(test) else {
        return;
    };
    for is_final in [false, true] {
        let head = if is_final { 400 } else { 120 };
        days.chain(head, head - 20, json!([]));
        days.payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
        let sent = days.payer.sends(&coins(5));
        let (intent, first) = (intent_of(&sent), sent["result"]["hash"].clone());
        days.quiet();
        let fees = json!({
            "max_fee_per_gas": (78 * GWEI).to_string(),
            "max_priority_fee_per_gas": (3 * GWEI).to_string(),
        });
        let token = days.payer.issues(json!({
            "kind": "intent-replace", "fee_ack": true,
            "payload": { "intent_id": intent, "fees": fees },
        }));
        let params = json!({ "intent_id": intent, "fees": fees, "token": token });
        days.payer.holds("eth_sendRawTransaction");
        let id = days.payer.shell.begin("shell", "send.replace", params);
        days.payer.holding(1);
        let nonce = days.held()["nonce"].clone();
        let paid = json!([{ "hash": first, "nonce": nonce, "block": head + 1 }]);
        let finalized = if is_final { head + 10 } else { head };
        days.chain(head + 30, finalized, paid);
        days.pass(MINUTE);
        days.until("the first one's receipt", |payer| {
            payer.history()[0]["status"] == "confirmed"
        });
        days.quiet();
        days.payer.lets_go();
        let answer = days.payer.answer(id);
        assert_ne!(answer["result"]["hash"], first, "{answer}");
        let row = days.payer.history().remove(0);
        assert_eq!(
            (&row["txHash"], &row["status"]),
            (&first, &json!("confirmed"))
        );
        assert_eq!(row["metadata"]["finality"].is_object(), is_final, "{row}");
        if !is_final {
            days.chain(
                head + 60,
                head + 40,
                json!([{ "hash": first, "nonce": nonce, "block": head + 1 }]),
            );
            days.pass(10 * MINUTE);
            days.until("the end", |payer| payer.held_payments().is_empty());
        }
    }
    days.ends();
}

/// However many came after it.
#[test]
fn an_old_payment_keeps_its_one_row() {
    let Some((_alone, root, mut days)) = begin("an_old_payment_keeps_its_one_row") else {
        return;
    };
    days.chain(120, 100, json!([]));
    days.payer.broadcasts = VecDeque::from([refuses(-32603, "busy")]);
    let sent = days.payer.sends(&coins(5));
    days.quiet();
    others(root.path(), days.at, 501);
    for _ in 0..3 {
        days.pass(10 * MINUTE);
        days.quiet();
        assert_eq!(rows_of(root.path(), "5").len(), 1);
    }
    let again = json!({ "intent_id": intent_of(&sent) });
    let again = days.payer.call("send.again", again);
    let hash = again["result"]["hash"].clone();
    assert_eq!(hash, sent["result"]["hash"], "{again}");
    assert_eq!(rows_of(root.path(), "5").len(), 1);
    // Its receipt counts, and its end is written to it.
    days.chain(150, 100, json!([mined(&hash, 121)]));
    days.pass(MINUTE);
    days.until("its receipt", |payer| {
        payer.held_payments()[0]["mined"] == true
    });
    days.quiet();
    days.chain(150, 130, json!([mined(&hash, 121)]));
    days.pass(10 * MINUTE);
    days.until("the end", |payer| payer.held_payments().is_empty());
    let rows = rows_of(root.path(), "5");
    let [(status, _, metadata)] = rows.as_slice() else {
        panic!("{rows:?}");
    };
    assert_eq!(status, "confirmed");
    assert_eq!(metadata["finality"]["label"], "paid");
    days.ends();
}

/// One node can mix up its answers, or answer for a transaction that is in no
/// block. Whoever reads "failed" pays again.
#[test]
fn only_its_own_receipt_says_what_became_of_it() {
    let test = "only_its_own_receipt_says_what_became_of_it";
    let Some((_alone, _root, mut days)) = begin(test) else {
        return;
    };
    // Read from single nodes.
    let set = days.payer.call("chain.configure", super::sends::chains());
    assert!(set["result"].is_object(), "{set}");
    days.chain(120, 100, json!([]));
    days.payer.holds(RECEIPT);
    let sent = days.payer.sends(&coins(5));
    let hash = &sent["result"]["hash"];
    let receipt = |of: &Value, block: Value| {
        json!({
            "status": "0x0", "blockNumber": block, "blockHash": null,
            "transactionHash": of, "gasUsed": "0x5208",
        })
    };
    let other = json!(word("dd", 1));
    for (receipt, status) in [
        (receipt(&other, json!("0x79")), "pending"),
        (receipt(&json!(null), json!("0x79")), "pending"),
        (receipt(hash, json!(null)), "pending"),
        (receipt(hash, json!("0x79")), "failed"),
    ] {
        days.payer.holding(1);
        let request = days.payer.held.remove(0);
        days.payer.node(&request, &json!({ "result": receipt }));
        days.quiet();
        assert_eq!(days.status(), status, "{receipt}");
        assert_eq!(days.held()["mined"], status == "failed", "{receipt}");
        days.pass(2 * SECOND);
    }
    days.ends();
}

/// `vectors/sends-desktop.json`'s sweep `id`: `payment-history.js`'s over
/// rows main wrote before the journal.
fn the_references_sweep(id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sends-desktop.json");
    let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let sweeps = file["sweeps"].as_array().unwrap();
    sweeps
        .iter()
        .find(|sweep| sweep["id"] == id)
        .unwrap()
        .clone()
}

/// Every column of every row of the history, as `payments.pending` answers
/// them, the metadata parsed.
fn whole_rows(root: &Path) -> Vec<Value> {
    use rusqlite::types::Value as Cell;
    let history = rusqlite::Connection::open(root.join("userData/payment-history.sqlite")).unwrap();
    let mut found = history
        .prepare("SELECT * FROM payments ORDER BY id")
        .unwrap();
    let names: Vec<String> = found.column_names().map(str::to_owned).collect();
    let row = |row: &rusqlite::Row<'_>| {
        let mut columns = serde_json::Map::new();
        for (index, name) in names.iter().enumerate() {
            let value = match row.get::<_, Cell>(index)? {
                Cell::Null => Value::Null,
                Cell::Integer(number) => json!(number),
                Cell::Text(text) => json!(text),
                other => panic!("{name}: {other:?}"),
            };
            columns.insert(name.clone(), value);
        }
        Ok(Value::Object(columns))
    };
    let rows = found.query_map([], row).unwrap().map(Result::unwrap);
    rows.map(parsed_metadata).collect()
}

fn parsed_metadata(mut row: Value) -> Value {
    if let Some(text) = row["metadata"].as_str() {
        row["metadata"] = serde_json::from_str(text).unwrap();
    }
    row
}

/// Writes the reference's `rows` into the history, as main left them.
fn writes_rows(root: &Path, rows: &[Value]) {
    use rusqlite::types::Value as Cell;
    let history = rusqlite::Connection::open(root.join("userData/payment-history.sqlite")).unwrap();
    for row in rows {
        let columns = row.as_object().unwrap();
        let names: Vec<&str> = columns.keys().map(String::as_str).collect();
        let slots: Vec<String> = (1..=names.len()).map(|n| format!("?{n}")).collect();
        let sql = format!(
            "INSERT INTO payments ({}) VALUES ({})",
            names.join(", "),
            slots.join(", ")
        );
        let cells = columns.values().map(|value| match value {
            Value::Null => Cell::Null,
            Value::Number(number) => Cell::Integer(number.as_i64().unwrap()),
            Value::String(text) => Cell::Text(text.clone()),
            other => panic!("{other}"),
        });
        history
            .execute(&sql, rusqlite::params_from_iter(cells))
            .unwrap();
    }
}

/// Gives the row `id` the hash `hash` and the metadata `metadata`, as
/// another writer of the file would, beside the engine.
fn rewrites_row(root: &Path, id: i64, hash: &Value, metadata: &Value) {
    let history = rusqlite::Connection::open(root.join("userData/payment-history.sqlite")).unwrap();
    let sql = "UPDATE payments SET tx_hash = ?1, metadata = ?2 WHERE id = ?3";
    let params = rusqlite::params![hash.as_str().unwrap(), metadata.to_string(), id];
    assert_eq!(history.execute(sql, params).unwrap(), 1);
}

/// The wall clock and the vault's at `at`.
fn now_at(at: u64) {
    let clocks = [VAULT, WALL].map(|clock| std::env::var_os(clock).unwrap().into());
    tell(&clocks, at);
}

/// Answers the engine's reads with `reads`, the reference's, in their order:
/// each is the same method and params, and a quorum's members are all
/// answered alike. One that `fails` fails at every source the engine asks.
fn answers_reads(days: &mut Days, reads: &[Value]) {
    for read in reads {
        answers_read(days, read);
    }
    days.quiet();
    assert_eq!(days.payer.held, [] as [Value; 0]);
}

/// Answers the engine's `read`, one of [`answers_reads`]: with its `result`,
/// or as it `fails`, or without a result where it has neither.
fn answers_read(days: &mut Days, read: &Value) {
    {
        let answer = match (read.get("fails"), read.get("result")) {
            (Some(_), _) => refuses(-32000, "the node failed"),
            (None, Some(result)) => json!({ "result": result }),
            (None, None) => json!({}),
        };
        let mut answered = 0;
        loop {
            if answered == 0 {
                while days.payer.held.is_empty() {
                    days.payer.turn();
                }
            }
            days.quiet();
            let asked = std::mem::take(&mut days.payer.held);
            let (this, next): (Vec<Value>, Vec<Value>) = asked.into_iter().partition(|request| {
                method_of(request) == read["method"] && params_of(request) == read["params"]
            });
            assert!(next.is_empty() || answered > 0, "{read} {next:?}");
            days.payer.held = next;
            if this.is_empty() {
                break;
            }
            for request in &this {
                days.payer.node(request, &answer);
            }
            answered += this.len();
            // A success ends the read; a failure goes on to the next source.
            if read.get("fails").is_none() {
                days.quiet();
                break;
            }
        }
        assert!(answered > 0, "{read}");
    }
}

/// Replays the reference's sweep `id` on desktop: each pass's reads, in their
/// order, at its time, and the history after it. A start is the core's, 15
/// seconds before its first sweep; a confirming sweep comes at the time the
/// reference's timer was set for, and not a moment before.
fn replays_the_references_sweep(name: &str, id: &str) {
    let Some((_alone, root, days)) = begin(name) else {
        return;
    };
    let case = the_references_sweep(id);
    days.ends();
    writes_rows(root.path(), case["rows"].as_array().unwrap());
    assert_eq!(
        whole_rows(root.path()),
        case["rows"]
            .as_array()
            .unwrap()
            .iter()
            .cloned()
            .map(parsed_metadata)
            .collect::<Vec<_>>()
    );
    let mut running: Option<Days> = None;
    for pass in case["passes"].as_array().unwrap() {
        let at = pass["at"].as_u64().unwrap();
        let mut days = match pass["by"].as_str().unwrap() {
            "start" => {
                if let Some(days) = running.take() {
                    days.ends();
                }
                now_at(at - 15 * SECOND);
                let mut days = Days::on(Payer::over(root.path()), at - 15 * SECOND);
                days.payer.holds(RECEIPT);
                days.payer.holds("eth_getTransactionCount");
                days.quiet();
                assert_eq!(days.payer.held, [] as [Value; 0]);
                days.pass(15 * SECOND);
                days
            }
            _ => {
                let mut days = running.take().unwrap();
                days.quiet();
                days.pass(at - 1 - days.at);
                days.quiet();
                assert_eq!(days.payer.held, [] as [Value; 0], "{id}: before {at}");
                days.pass(1);
                days
            }
        };
        answers_reads(&mut days, pass["reads"].as_array().unwrap());
        let history: Vec<Value> = pass["history"]
            .as_array()
            .unwrap()
            .iter()
            .cloned()
            .map(parsed_metadata)
            .collect();
        assert_eq!(whole_rows(root.path()), history, "{id} at {at}");
        running = Some(days);
    }
    running.unwrap().ends();
}

/// A row seen dropped, and again two minutes later, is `dropped`; a phone's
/// row, and one whose nonce the sender hasn't passed, stay pending.
fn a_row_seen_dropped_twice_is_dropped() {
    let name = "again_on_desktop::a_row_seen_dropped_twice_is_dropped";
    replays_the_references_sweep(name, "seen-twice");
}

/// A read that finds the row pending clears its sighting.
fn a_sighting_starts_over_when_the_row_is_pending() {
    let name = "again_on_desktop::a_sighting_starts_over_when_the_row_is_pending";
    replays_the_references_sweep(name, "seen-cleared");
}

/// The source that passed the nonce finds the receipt after all.
fn a_row_mined_after_all_is_confirmed() {
    let name = "again_on_desktop::a_row_mined_after_all_is_confirmed";
    replays_the_references_sweep(name, "mined-after-all");
}

/// A row more than a day old, seen dropped at a start, doesn't wait for the
/// next start to be confirmed.
fn an_old_row_seen_dropped_is_confirmed_in_two_minutes() {
    let name = "again_on_desktop::an_old_row_seen_dropped_is_confirmed_in_two_minutes";
    replays_the_references_sweep(name, "a-day-old");
}

/// Seen again before its two minutes are up: confirmed when they are.
fn a_sighting_is_confirmed_no_sooner_than_two_minutes() {
    let name = "again_on_desktop::a_sighting_is_confirmed_no_sooner_than_two_minutes";
    replays_the_references_sweep(name, "too-soon");
}

/// A read that fails decides nothing.
fn a_failed_read_keeps_the_sighting() {
    let name = "again_on_desktop::a_failed_read_keeps_the_sighting";
    replays_the_references_sweep(name, "unknown");
}

/// A sighting later than the clock is seen again now.
fn a_sighting_after_the_clock_is_seen_again() {
    let name = "again_on_desktop::a_sighting_after_the_clock_is_seen_again";
    replays_the_references_sweep(name, "clock-set-back");
}

/// A row whose hash is empty is never read, nor dropped.
fn a_row_without_a_hash_is_never_read() {
    let name = "again_on_desktop::a_row_without_a_hash_is_never_read";
    replays_the_references_sweep(name, "no-hash");
}

/// A read that is `eth_getTransactionReceipt` of `hash`, with `result`, or
/// none.
fn receipt_read(hash: &Value, result: Option<Value>) -> Value {
    let mut read = json!({ "method": RECEIPT, "params": [hash] });
    if let Some(result) = result {
        read["result"] = result;
    }
    read
}

fn count_read(result: &str) -> Value {
    json!({ "method": "eth_getTransactionCount", "params": [WALLET, "latest"], "result": result })
}

/// The reference's first row, seen dropped three minutes before the first
/// sweep, at 30 seconds: seen again, it is dropped at once. The engine is
/// started, its reads held, and its first sweep due.
fn seen_long_ago(name: &str) -> Option<(MutexGuard<'static, ()>, tempfile::TempDir, Days, Value)> {
    let (alone, root, days) = begin(name)?;
    let mut row = the_references_sweep("seen-twice")["rows"][0].clone();
    let mut metadata: Value = serde_json::from_str(row["metadata"].as_str().unwrap()).unwrap();
    metadata["txDroppedSeenAt"] = json!(START + 30 * SECOND - 3 * MINUTE);
    row["metadata"] = json!(metadata.to_string());
    let at = days.at;
    days.ends();
    writes_rows(root.path(), std::slice::from_ref(&row));
    let mut days = Days::on(Payer::over(root.path()), at);
    days.payer.holds(RECEIPT);
    days.payer.holds("eth_getTransactionCount");
    days.pass(30 * SECOND - at);
    Some((alone, root, days, row))
}

/// A row without an intent changes while the sweep's reads of it are out
/// (another writer of the file: main writes no row under the switch, design
/// 0025, Q35): what they found is of the row as it was, so it writes nothing
/// to the row as it is. The next sweep reads it afresh. Here it gets another
/// transaction and nonce. Desktop's alone ([`again_on_desktop`]).
fn a_row_changed_while_it_is_read_is_left_alone() {
    let name = "again_on_desktop::a_row_changed_while_it_is_read_is_left_alone";
    let Some((_alone, root, mut days, row)) = seen_long_ago(name) else {
        return;
    };
    answers_read(&mut days, &receipt_read(&row["tx_hash"], Some(Value::Null)));
    let other = json!(word("b2", 1));
    let metadata = json!({ "txFrom": WALLET, "txNonce": 10 });
    rewrites_row(root.path(), 1, &other, &metadata);
    answers_read(&mut days, &count_read("0x8"));
    answers_read(&mut days, &receipt_read(&row["tx_hash"], Some(Value::Null)));
    days.quiet();
    assert_eq!(days.payer.held, [] as [Value; 0]);
    let mut expected = parsed_metadata(row);
    expected["tx_hash"] = other.clone();
    expected["metadata"] = metadata;
    assert_eq!(whole_rows(root.path()), [expected.clone()]);
    // Its own transaction, whose nonce the sender hasn't passed.
    days.pass(2 * MINUTE);
    let reads = [receipt_read(&other, Some(Value::Null)), count_read("0x8")];
    answers_reads(&mut days, &reads);
    assert_eq!(whole_rows(root.path()), [expected]);
    days.ends();
}

/// [`a_row_changed_while_it_is_read_is_left_alone`], where only the
/// sighting is taken back. Desktop's alone ([`again_on_desktop`]).
fn a_sighting_taken_back_while_it_is_read_stays_back() {
    let name = "again_on_desktop::a_sighting_taken_back_while_it_is_read_stays_back";
    let Some((_alone, root, mut days, row)) = seen_long_ago(name) else {
        return;
    };
    answers_read(&mut days, &receipt_read(&row["tx_hash"], Some(Value::Null)));
    answers_read(&mut days, &count_read("0x8"));
    let mut metadata: Value = serde_json::from_str(row["metadata"].as_str().unwrap()).unwrap();
    metadata.as_object_mut().unwrap().remove("txDroppedSeenAt");
    rewrites_row(root.path(), 1, &row["tx_hash"], &metadata);
    answers_read(&mut days, &receipt_read(&row["tx_hash"], Some(Value::Null)));
    days.quiet();
    let mut expected = parsed_metadata(row.clone());
    expected["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("txDroppedSeenAt");
    assert_eq!(whole_rows(root.path()), [expected]);
    // Seen afresh at the next sweep.
    days.pass(2 * MINUTE);
    let reads = [
        receipt_read(&row["tx_hash"], Some(Value::Null)),
        count_read("0x8"),
        receipt_read(&row["tx_hash"], Some(Value::Null)),
    ];
    answers_reads(&mut days, &reads);
    let rows = whole_rows(root.path());
    assert_eq!(rows[0]["status"], "pending");
    assert_eq!(
        rows[0]["metadata"]["txDroppedSeenAt"],
        START + 30 * SECOND + 2 * MINUTE
    );
    days.ends();
}

/// A receipt read whose answer has no result says nothing of the chain
/// (deviation `receipt-null`, design 0025), where the reference's
/// `!receipt` takes it for no receipt: neither the first read nor the one
/// from the nonce's source marks the row. Desktop's alone
/// ([`again_on_desktop`]).
fn a_reply_without_a_result_decides_nothing() {
    let name = "again_on_desktop::a_reply_without_a_result_decides_nothing";
    let Some((_alone, root, mut days, row)) = seen_long_ago(name) else {
        return;
    };
    answers_reads(&mut days, &[receipt_read(&row["tx_hash"], None)]);
    let rows = vec![parsed_metadata(row.clone())];
    assert_eq!(whole_rows(root.path()), rows);
    days.pass(2 * MINUTE);
    let reads = [
        receipt_read(&row["tx_hash"], Some(Value::Null)),
        count_read("0x8"),
        receipt_read(&row["tx_hash"], None),
    ];
    answers_reads(&mut days, &reads);
    assert_eq!(whole_rows(root.path()), rows);
    days.ends();
}

/// Rows that main wrote before the journal, in an app's history, stay
/// `pending` there (design 0022): only their receipt is read.
#[test]
fn an_apps_rows_without_an_intent_stay_pending() {
    let Some((_alone, root, days)) = begin("an_apps_rows_without_an_intent_stay_pending") else {
        return;
    };
    let case = the_references_sweep("seen-twice");
    let rows = case["rows"].as_array().unwrap();
    let at = days.at;
    days.ends();
    writes_rows(root.path(), rows);
    let mut days = Days::on(Payer::over(root.path()), at);
    days.chain(120, 100, json!([]));
    days.payer.count = json!("0x8");
    assert_eq!(days.asked_in(15 * SECOND), [RECEIPT]);
    let mut hashes: Vec<&Value> = days.payer.seen.iter().map(|(_, hash)| hash).collect();
    hashes.dedup();
    assert_eq!(
        hashes,
        rows.iter().map(|row| &row["tx_hash"]).collect::<Vec<_>>()
    );
    assert_eq!(days.asked_in(10 * MINUTE), [RECEIPT]);
    let rows: Vec<Value> = rows.iter().cloned().map(parsed_metadata).collect();
    assert_eq!(whole_rows(root.path()), rows);
    days.ends();
}

/// A row of an intent stays `pending` until the tracker ends its payment,
/// whatever its metadata says of its nonce (design 0025, "Following a
/// payment"). Desktop's alone ([`again_on_desktop`]).
fn a_row_of_an_intent_is_never_dropped() {
    let name = "again_on_desktop::a_row_of_an_intent_is_never_dropped";
    let Some((_alone, root, days)) = begin(name) else {
        return;
    };
    let mut rows = the_references_sweep("seen-twice")["rows"]
        .as_array()
        .unwrap()[..1]
        .to_vec();
    let mut metadata: Value = serde_json::from_str(rows[0]["metadata"].as_str().unwrap()).unwrap();
    metadata["intentId"] = json!("payment-9");
    metadata["txDroppedSeenAt"] = json!(START);
    rows[0]["metadata"] = json!(metadata.to_string());
    let at = days.at;
    days.ends();
    writes_rows(root.path(), &rows);
    let mut days = Days::on(Payer::over(root.path()), at);
    days.chain(120, 100, json!([]));
    days.payer.count = json!("0x8");
    assert_eq!(days.asked_in(15 * SECOND), [RECEIPT]);
    assert_eq!(days.asked_in(2 * MINUTE), [RECEIPT]);
    let rows: Vec<Value> = rows.into_iter().map(parsed_metadata).collect();
    assert_eq!(whole_rows(root.path()), rows);
    days.ends();
}

/// Design 0022's tests of following a payment again, on desktop (design
/// 0025, DSK-1): the tracker and the sweep begin at main's hello that takes
/// `sends`, and `send.changed` goes to main. One is an app's alone: a
/// desktop's wallet runs all the time, whatever `host.lifecycle` says, which
/// the first test here shows. The second is desktop's too: its closing
/// takes the user's token.
mod again_on_desktop {
    use super::super::on_desktop;

    #[test]
    fn a_desktop_reads_whatever_lifecycle_says() {
        on_desktop(super::a_desktop_reads_whatever_lifecycle_says);
    }

    #[test]
    fn a_closing_binds_every_transaction_in_order() {
        on_desktop(super::a_closing_binds_every_transaction_in_order);
    }

    #[test]
    fn mains_payments_get_the_references_rows() {
        on_desktop(super::mains_payments_get_the_references_rows);
    }

    #[test]
    fn a_row_lost_with_its_core_is_written_at_the_next_start() {
        on_desktop(super::a_row_lost_with_its_core_is_written_at_the_next_start);
    }

    #[test]
    fn mains_display_outlives_a_row_that_failed() {
        on_desktop(super::mains_display_outlives_a_row_that_failed);
    }

    #[test]
    fn a_payment_is_followed_until_it_is_final() {
        on_desktop(super::a_payment_is_followed_until_it_is_final);
    }

    #[test]
    fn the_references_ends_are_the_same() {
        on_desktop(super::the_references_ends_are_the_same);
    }

    #[test]
    fn what_cant_be_confirmed_is_closed_by_hand() {
        on_desktop(super::what_cant_be_confirmed_is_closed_by_hand);
    }

    #[test]
    fn a_receipt_is_looked_for_ever_less_often() {
        on_desktop(super::a_receipt_is_looked_for_ever_less_often);
    }

    #[test]
    fn a_payment_the_app_ended_in_is_found_again() {
        on_desktop(super::a_payment_the_app_ended_in_is_found_again);
    }

    #[test]
    fn a_payment_on_its_way_gets_one_row() {
        on_desktop(super::a_payment_on_its_way_gets_one_row);
    }

    #[test]
    fn a_payment_sent_again_is_looked_for_anew() {
        on_desktop(super::a_payment_sent_again_is_looked_for_anew);
    }

    #[test]
    fn a_row_without_a_payment_is_looked_for_too() {
        on_desktop(super::a_row_without_a_payment_is_looked_for_too);
    }

    #[test]
    fn an_earlier_transaction_can_be_the_one() {
        on_desktop(super::an_earlier_transaction_can_be_the_one);
    }

    #[test]
    fn a_late_receipt_changes_nothing() {
        on_desktop(super::a_late_receipt_changes_nothing);
    }

    #[test]
    fn one_nodes_word_ends_nothing() {
        on_desktop(super::one_nodes_word_ends_nothing);
    }

    #[test]
    fn a_cleared_history_gets_what_ends() {
        on_desktop(super::a_cleared_history_gets_what_ends);
    }

    #[test]
    fn a_held_payment_comes_back_into_the_history() {
        on_desktop(super::a_held_payment_comes_back_into_the_history);
    }

    #[test]
    fn a_receipt_whose_block_is_gone_is_taken_back() {
        on_desktop(super::a_receipt_whose_block_is_gone_is_taken_back);
    }

    #[test]
    fn a_row_the_app_ended_in_gets_its_end() {
        on_desktop(super::a_row_the_app_ended_in_gets_its_end);
    }

    #[test]
    fn colibri_is_asked_only_for_what_just_went_out() {
        on_desktop(super::colibri_is_asked_only_for_what_just_went_out);
    }

    #[test]
    fn a_payment_that_ends_while_it_goes_out_has_one_row() {
        on_desktop(super::a_payment_that_ends_while_it_goes_out_has_one_row);
    }

    #[test]
    fn a_replacement_that_comes_too_late_leaves_the_row_alone() {
        on_desktop(super::a_replacement_that_comes_too_late_leaves_the_row_alone);
    }

    #[test]
    fn an_old_payment_keeps_its_one_row() {
        on_desktop(super::an_old_payment_keeps_its_one_row);
    }

    #[test]
    fn only_its_own_receipt_says_what_became_of_it() {
        on_desktop(super::only_its_own_receipt_says_what_became_of_it);
    }

    #[test]
    fn a_row_seen_dropped_twice_is_dropped() {
        on_desktop(super::a_row_seen_dropped_twice_is_dropped);
    }

    #[test]
    fn a_sighting_starts_over_when_the_row_is_pending() {
        on_desktop(super::a_sighting_starts_over_when_the_row_is_pending);
    }

    #[test]
    fn a_row_mined_after_all_is_confirmed() {
        on_desktop(super::a_row_mined_after_all_is_confirmed);
    }

    #[test]
    fn an_old_row_seen_dropped_is_confirmed_in_two_minutes() {
        on_desktop(super::an_old_row_seen_dropped_is_confirmed_in_two_minutes);
    }

    #[test]
    fn a_sighting_is_confirmed_no_sooner_than_two_minutes() {
        on_desktop(super::a_sighting_is_confirmed_no_sooner_than_two_minutes);
    }

    #[test]
    fn a_failed_read_keeps_the_sighting() {
        on_desktop(super::a_failed_read_keeps_the_sighting);
    }

    #[test]
    fn a_sighting_after_the_clock_is_seen_again() {
        on_desktop(super::a_sighting_after_the_clock_is_seen_again);
    }

    #[test]
    fn a_row_of_an_intent_is_never_dropped() {
        on_desktop(super::a_row_of_an_intent_is_never_dropped);
    }

    #[test]
    fn a_row_without_a_hash_is_never_read() {
        on_desktop(super::a_row_without_a_hash_is_never_read);
    }

    #[test]
    fn a_row_changed_while_it_is_read_is_left_alone() {
        on_desktop(super::a_row_changed_while_it_is_read_is_left_alone);
    }

    #[test]
    fn a_sighting_taken_back_while_it_is_read_stays_back() {
        on_desktop(super::a_sighting_taken_back_while_it_is_read_stays_back);
    }

    #[test]
    fn a_reply_without_a_result_decides_nothing() {
        on_desktop(super::a_reply_without_a_result_decides_nothing);
    }
}
