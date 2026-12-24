//! The feeds, the published and the paid of the app before this core, taken
//! over (design 0021, "The stores").

use super::old_app::{accounts, finishes, imported, over, state, takes};
use super::*;

/// Of ABANDON_MNEMONIC, by ethers: the node's key, the counter's at 7, and the
/// own keys number 0 of `https://own.example` and `name.eth`.
const NODE: &str = "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0";
const COUNTER_7: &str = "0x568A46D10b845596702CC9a73F596Beb93dDd6cA";
const OWN: &str = "0xEB6C358d749A355127F6374582f39C77BbED117B";
const NAME: &str = "0x640acb8Af2b7F90541bF896293ba01F3f8aec606";

/// `keccak256(origin + "/" + name)`, by ethers.
const TOPICS: [(&str, &str, &str); 5] = [
    (
        "https://own.example",
        "blog",
        "db14857dc69e34dc2db3fb3186d5dd061382af81b01214f3b31642cab33f1f87",
    ),
    (
        "name.eth",
        "2",
        "854d5590b5e34fb6a450159a92956b3f92d039a4b1aa1f69550782d5ae5fd68b",
    ),
    (
        "name.eth",
        "1",
        "4172185ab2999e6a1c7733eef6f2f0a1f9408958b58cf6e1b0c5de33ce57dd47",
    ),
    (
        "https://node.example",
        "x",
        "6ed20a4d3f3a57048f7f717c8cd308b5322fd1c7ef2ec8b001a8b19751d30522",
    ),
    (
        "https://old.example",
        "log",
        "ed87e960773abfca483806ae82eea3ca2c5002debcf225523f922d4d2a72d5b0",
    ),
];

fn reference(digit: char) -> String {
    digit.to_string().repeat(64)
}

fn site(origin: &str, key: &str, may_write: bool) -> Value {
    json!({ "site": {
        "origin": origin, "key": key, "granted_at_ms": 1_000, "may_write": may_write,
    } })
}

fn topic(origin: &str, name: &str) -> &'static str {
    let is_it = |(at, of, _): &&(&str, &str, &str)| (*at, *of) == (origin, name);
    TOPICS.iter().find(is_it).map_or("", |(.., topic)| topic)
}

fn feed(origin: &str, name: &str, owner: &str) -> Value {
    json!({ "feed": {
        "origin": origin, "name": name, "topic": topic(origin, name), "owner": owner,
        "manifest": reference('a'), "created_at_ms": 2_000,
        "updated_at_ms": null, "reference": null,
    } })
}

/// A typed answer of `window.swarm`'s stores as plain JSON.
fn plain(typed: &Value) -> Value {
    let (kind, value) = typed.as_object().unwrap().iter().next().unwrap();
    let number = |text: &Value| serde_json::from_str(text.as_str().unwrap()).unwrap();
    match kind.as_str() {
        "undefined" | "null" => Value::Null,
        "number" => number(value),
        "array" => value.as_array().unwrap().iter().map(plain).collect(),
        "object" => {
            let members = value.as_array().unwrap().iter();
            let members = members.map(|member| (member[0].as_str().unwrap(), plain(&member[1])));
            json!(members.collect::<std::collections::BTreeMap<_, _>>())
        }
        _ => value.clone(),
    }
}

pub fn db(root: &Path, name: &str, sql: &str) -> Vec<Vec<rusqlite::types::Value>> {
    let conn = rusqlite::Connection::open(root.join("userData").join(name)).unwrap();
    let mut all = conn.prepare(sql).unwrap();
    let columns = all.column_count();
    let rows = all.query_map([], |row| (0..columns).map(|at| row.get(at)).collect());
    rows.unwrap().map(Result::unwrap).collect()
}

/// A site signs with the key it had, may write only if it may now, and a feed
/// that isn't this wallet's is left. The counter never comes back to an index.
#[test]
fn each_feed_keeps_its_owner() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    shell.chrome("old_app.take", takes("accounts", &accounts()));
    let unprefixed = |owner: &str| owner[2..].to_lowercase();
    let mut updated = feed("name.eth", "1", NAME);
    updated["feed"]["updated_at_ms"] = json!(3_000);
    updated["feed"]["reference"] = json!(reference('b'));
    let mut elsewhere = feed("name.eth", "2", NAME);
    elsewhere["feed"]["name"] = json!("3");
    let mut encrypted = feed("https://node.example", "x", NODE);
    encrypted["feed"]["manifest"] = json!(reference('c').repeat(2));
    let rows = [
        // The old app keeps an owner without `0x`.
        feed("https://own.example", "blog", &unprefixed(OWN)),
        site("https://own.example", "app-scoped:site:0", true),
        site("name.eth", "app-scoped:site:0", false),
        feed("name.eth", "2", NAME),
        updated,
        site("https://node.example", "bee-wallet", true),
        encrypted,
        site("https://old.example", "app-scoped:7", true),
        feed("https://old.example", "log", COUNTER_7),
        // Left: another wallet's, and rows that are no feed or no site.
        elsewhere,
        site("https://App.example", "app-scoped:30", true),
        site("https://a.example", "app-scoped:07", true),
        site("https://b.example", "ethereum-wallet:0", true),
        json!({ "site": { "origin": "https://c.example", "key": "app-scoped:41" } }),
        json!({ "other": {} }),
    ];
    let taken = shell.chrome("old_app.take", takes("feeds", &rows));
    let left = [
        (9, "form"),
        (10, "origin"),
        (11, "form"),
        (12, "form"),
        (13, "form"),
        (14, "form"),
    ];
    let left = left.map(|(row, reason)| json!({ "row": row, "reason": reason }));
    assert_eq!(
        taken["result"],
        json!({ "taken": 9, "left": left }),
        "{taken}"
    );
    let finished = finishes(&mut shell, &[]);
    assert_eq!(finished["result"]["state"], "taken", "{finished}");
    assert_eq!(shell.close(), End::Closed);

    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    shell.opens();
    let file = root.path().join("userData/swarm-feeds.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    assert_eq!(file["nextPublisherKeyIndex"], 42);
    for (origin, id, owner, may_write, feeds) in [
        (
            "https://own.example",
            "app-scoped:site:0",
            OWN,
            true,
            json!(["blog"]),
        ),
        (
            "name.eth",
            "app-scoped:site:0",
            NAME,
            false,
            json!(["1", "2"]),
        ),
        (
            "https://node.example",
            "bee-wallet",
            NODE,
            true,
            json!(["x"]),
        ),
        (
            "https://old.example",
            "app-scoped:7",
            COUNTER_7,
            true,
            json!(["log"]),
        ),
    ] {
        let params = json!({ "op": "get-origin-identities", "origin": { "string": origin } });
        let answer = shell.chrome("swarm.identities", params);
        assert!(answer["result"].is_object(), "{answer}");
        let state = plain(&answer["result"]["result_typed"]);
        assert_eq!(state["activeIdentityId"], id, "{state}");
        assert_eq!(state["feedGranted"], may_write, "{state}");
        let identities = state["identities"].as_array().unwrap();
        let active = identities.iter().find(|identity| identity["id"] == id);
        assert_eq!(active.unwrap()["owner"], owner, "{state}");
        let there = file["origins"][origin]["feeds"].as_object().unwrap();
        assert_eq!(json!(there.keys().collect::<Vec<_>>()), feeds);
        for (name, feed) in there {
            assert_eq!(feed["owner"], owner);
            assert_eq!(feed["identityId"], id);
            assert_eq!(feed["topic"], topic(origin, name));
        }
    }
    let feed = &file["origins"]["name.eth"]["feeds"]["1"];
    assert_eq!(
        *feed,
        json!({
            "topic": topic("name.eth", "1"), "owner": NAME, "manifestReference": reference('a'),
            "identityId": "app-scoped:site:0", "createdAt": 2_000, "lastUpdated": 3_000,
            "lastReference": reference('b'),
        })
    );
    assert_eq!(shell.close(), End::Closed);
}

/// A feed of a key that isn't its site's is from another wallet. Without its
/// site it has none, and with the wallet closed nobody can say.
#[test]
fn a_feed_of_another_wallet_is_left() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    let rows = [
        site("https://own.example", "app-scoped:site:0", true),
        feed("https://own.example", "blog", NODE),
        feed("name.eth", "1", NAME),
        site("https://node.example", "app-scoped:0", true),
        feed("https://node.example", "x", NODE),
        feed("https://old.example", "log", "0x12"),
    ];
    let locked = shell.chrome("old_app.take", takes("feeds", &rows));
    assert_eq!(code(&locked), "vault_locked", "{locked}");
    shell.chrome("vault.import", import());
    let twice = |row: &Value| [row.clone(), row.clone()];
    for wrong in [twice(&rows[0]), twice(&rows[1])] {
        let refused = shell.chrome("old_app.take", takes("feeds", &wrong));
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
    }
    let taken = shell.chrome("old_app.take", takes("feeds", &rows));
    let left = [(1, "owner"), (2, "site"), (4, "owner"), (5, "site")];
    let left = left.map(|(row, reason)| json!({ "row": row, "reason": reason }));
    assert_eq!(
        taken["result"],
        json!({ "taken": 2, "left": left }),
        "{taken}"
    );
    assert_eq!(shell.close(), End::Closed);
}

pub fn published(kind: &str, origin: &str, at: u64) -> Value {
    json!({
        "kind": kind, "name": null, "status": "completed", "reference": reference('a'),
        "tag": null, "batch": reference('b'), "origin": origin, "bytes": null,
        "started_at_ms": at, "completed_at_ms": at + 1, "error": null,
    })
}

/// What was published is there as the core writes it, and one that was
/// interrupted is no longer under way.
#[test]
fn what_was_published_is_taken_over() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    let mut first = published("files", "freedom://publish", 3_000);
    first["name"] = json!("site.tar");
    first["tag"] = json!(12);
    first["bytes"] = json!(345);
    let mut interrupted = published("data", "name.eth", 5_000);
    for nothing in ["reference", "batch", "completed_at_ms"] {
        interrupted[nothing] = Value::Null;
    }
    interrupted["status"] = json!("uploading");
    let mut failed = published("soc", "name.eth", 1_000);
    failed["status"] = json!("failed");
    failed["reference"] = Value::Null;
    failed["error"] = json!("Bee unreachable.");
    let mut wrong = vec![
        published("post", "name.eth", 1),
        published("data", "bzz://AB/", 1),
    ];
    for (field, value) in [
        ("status", json!("done")),
        ("reference", json!("0x12")),
        ("batch", json!(reference('B'))),
        ("bytes", json!(-1)),
        ("started_at_ms", Value::Null),
        ("size", json!(1)),
    ] {
        let mut row = published("data", "name.eth", 1);
        row[field] = value;
        wrong.push(row);
    }
    let mut rows = vec![
        first,
        interrupted,
        failed,
        published("feed-entry", "name.eth", 2_000),
    ];
    rows.extend(wrong);
    let taken = shell.chrome("old_app.take", takes("published", &rows));
    let reason = |row: usize| if row == 5 { "origin" } else { "form" };
    let left: Vec<Value> = (4..12)
        .map(|row| json!({ "row": row, "reason": reason(row) }))
        .collect();
    assert_eq!(
        taken["result"],
        json!({ "taken": 4, "left": left }),
        "{taken}"
    );
    finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(shell.close(), End::Closed);

    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    let list = shell.chrome("swarm.history", json!({ "op": "list" }));
    let list = plain(&list["result"]["result_typed"]);
    let list = list.as_array().unwrap();
    let shown = |entry: &Value| {
        let shown = ["id", "type", "status", "bzzUrl", "timestamp"].map(|key| entry[key].clone());
        json!(shown)
    };
    let url = format!("bzz://{}", reference('a'));
    let at = |second: u8| format!("1970-01-01T00:00:0{second}.000Z");
    assert_eq!(
        list.iter().map(shown).collect::<Vec<_>>(),
        [
            json!([4, "data", "failed", null, at(5)]),
            json!([3, "files", "completed", url, at(3)]),
            json!([2, "feed-entry", "completed", null, at(2)]),
            json!([1, "soc", "failed", null, at(1)]),
        ],
        "{list:?}"
    );
    assert_eq!(shell.close(), End::Closed);
    let all = "SELECT name, tag_uid, bytes_size, reference, batch_id, origin, completed_at \
        FROM publishes WHERE type = 'files'";
    use rusqlite::types::Value::{Integer, Text};
    assert_eq!(
        db(root.path(), "publish-history.sqlite", all),
        [[
            Text("site.tar".into()),
            Integer(12),
            Integer(345),
            Text(reference('a')),
            Text(reference('b')),
            Text("freedom://publish".into()),
            Integer(3_001),
        ]]
    );
}

/// The core keeps the newest 10,000 of what was published.
#[test]
fn older_uploads_than_the_core_keeps_are_left() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    // The oldest are in between.
    let at = |row: u64| {
        if (7..10).contains(&row) {
            row
        } else {
            1_000 + row
        }
    };
    let rows: Vec<Value> = (0..10_003)
        .map(|row| published("data", "a.eth", at(row)))
        .collect();
    let mut answer = Value::Null;
    for (at, rows) in rows.chunks(2_000).enumerate() {
        let params = json!({
            "store": "published", "from": at * 2_000, "rows": rows, "last": at == 5,
        });
        answer = shell.chrome("old_app.take", params);
    }
    let left = [7, 8, 9].map(|row| json!({ "row": row, "reason": "limit" }));
    assert_eq!(
        answer["result"],
        json!({ "taken": 10_000, "left": left }),
        "{answer}"
    );
    finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(shell.close(), End::Closed);
    let sql = "SELECT COUNT(*), MIN(started_at), MAX(id) FROM publishes";
    let found = db(root.path(), "publish-history.sqlite", sql);
    assert_eq!(
        found,
        [[10_000, 1_000, 10_000].map(rusqlite::types::Value::Integer)]
    );
}

/// What was left is kept as well, in a file that must be read again: of too
/// much, the answer only says that there is more.
#[test]
fn an_answer_names_only_so_many_rows() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    let taken = shell.chrome("old_app.take", takes("payments", &vec![json!(1); 200_000]));
    assert_eq!(taken["result"]["taken"], 0, "{}", code(&taken));
    let left = taken["result"]["left"].as_array().unwrap();
    assert_eq!(left.len(), 4_097);
    assert_eq!(left[4_095], json!({ "row": 4_095, "reason": "form" }));
    assert_eq!(left[4_096], json!({ "row": null, "reason": "more" }));
    let status = shell.chrome("old_app.status", json!({}));
    assert_eq!(status["result"]["taken"]["payments"], taken["result"]);
    finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(shell.close(), End::Closed);
}

pub fn payment(status: &str, at: u64) -> Value {
    json!({
        "kind": "dapp-send", "chain_id": 100, "tx_hash": format!("0x{}", reference('c')),
        "from": WALLET, "to": NODE, "asset": OWN, "symbol": "USDC", "decimals": 6,
        "amount": "2500000", "origin": "https://app.example", "status": status,
        "created_at_ms": at, "confirmed_at_ms": null, "gas_used": null, "gas_price": null,
        "failure_reason": null,
    })
}

/// A payment is what it was: the ones under way are looked for again, and none
/// is called failed that isn't.
#[test]
fn what_was_paid_is_taken_over() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    let mut confirmed = payment("confirmed", 3_000);
    confirmed["confirmed_at_ms"] = json!(9_000);
    confirmed["gas_used"] = json!("0x5208");
    confirmed["gas_price"] = json!("0x3b9aca00");
    let mut own = payment("failed", 2_000);
    own["kind"] = json!("wallet-send");
    own["asset"] = Value::Null;
    own["origin"] = Value::Null;
    own["symbol"] = json!("xDAI");
    own["decimals"] = json!(18);
    own["failure_reason"] = json!("Reverted");
    let mut rows = vec![payment("pending", 1_000), own, confirmed];
    for (field, value) in [
        ("kind", json!("x402")),
        ("status", json!("sent")),
        ("chain_id", json!(0)),
        ("tx_hash", json!("0x12")),
        ("to", json!("name.eth")),
        ("asset", json!("0x12")),
        ("amount", json!("0x10")),
        ("gas_used", json!("21000")),
        ("origin", json!("https://App.example")),
        ("nonce", json!(1)),
    ] {
        let mut row = payment("pending", 1);
        row[field] = value;
        rows.push(row);
    }
    let taken = shell.chrome("old_app.take", takes("payments", &rows));
    let reason = |row: usize| if row == 11 { "origin" } else { "form" };
    let left: Vec<Value> = (3..13)
        .map(|row| json!({ "row": row, "reason": reason(row) }))
        .collect();
    assert_eq!(
        taken["result"],
        json!({ "taken": 3, "left": left }),
        "{taken}"
    );
    finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(shell.close(), End::Closed);

    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    let hash = format!("0x{}", reference('c'));
    let token = json!({ "symbol": "USDC", "decimals": 6 });
    let row = |id: u32, status: &str, at: u32| {
        json!({
            "id": id, "kind": "dapp-send", "chainId": 100, "txHash": hash, "fromAddress": WALLET,
            "toAddress": NODE, "asset": OWN, "amount": "2500000",
            "origin": "https://app.example", "url": null, "status": status, "createdAt": at,
            "confirmedAt": null, "gasUsed": null, "gasPrice": null, "metadata": token,
        })
    };
    let mut confirmed = row(3, "confirmed", 3_000);
    confirmed["confirmedAt"] = json!(9_000);
    confirmed["gasUsed"] = json!("21000");
    confirmed["gasPrice"] = json!("1000000000");
    let mut own = row(2, "failed", 2_000);
    own["kind"] = json!("wallet-send");
    own["asset"] = Value::Null;
    own["origin"] = Value::Null;
    own["metadata"] = json!({ "symbol": "xDAI", "decimals": 18, "failureReason": "Reverted" });
    let found = shell.call("shell", "payments.get_recent", json!({}));
    let expected = json!([confirmed, own, row(1, "pending", 1_000)]);
    assert_eq!(found["result"]["payments"], expected, "{found}");
    // The core's own there: nothing in an app writes the history beside it.
    let pending = shell.call("shell", "payments.pending", json!({}));
    assert_eq!(code(&pending), "unknown_method", "{pending}");
    assert_eq!(shell.close(), End::Closed);
}
