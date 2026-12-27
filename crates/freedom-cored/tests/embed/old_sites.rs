//! What the app before this core let websites do, taken over (design 0021,
//! "The stores"), and the connections that end with their wallet.

use super::old_app::{accounts, finishes, imported, over, state, takes};
#[cfg(feature = "testhooks")]
use super::old_histories::{db, payment, published};
use super::*;

const BATCH: &str = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809";

fn root_file(root: &Path, name: &str) -> Option<Value> {
    let text = std::fs::read_to_string(root.join("userData").join(name)).ok()?;
    Some(serde_json::from_str(&text).unwrap())
}

/// The connected sites, the last used first.
fn sites(shell: &mut Shell, store: &str) -> Vec<Value> {
    let records = shell.chrome("approval.grants", json!({ "store": store }));
    let records = records["result"]["records"].as_array().cloned();
    records.unwrap_or_else(|| panic!("no records of {store}"))
}

/// What `old-app.json` says of claims nobody knows of.
fn claims_lost(root: &Path) -> bool {
    let text = std::fs::read_to_string(root.join("identity/old-app.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    file["claims_lost"].as_bool().unwrap()
}

fn origins(shell: &mut Shell, store: &str) -> Vec<String> {
    let origin = |site: &Value| site["origin"].as_str().unwrap().to_owned();
    sites(shell, store).iter().map(origin).collect()
}

fn left(rows: &[(usize, &str)]) -> Value {
    let row = |(row, reason): &(usize, &str)| json!({ "row": row, "reason": reason });
    rows.iter().map(row).collect()
}

/// The addresses of the old list's accounts, in its order.
fn addresses(shell: &mut Shell) -> Vec<String> {
    let derived = shell.chrome("keys.addresses", json!({ "accounts": [0, 3, 1, 2] }));
    let wallets = derived["result"]["user_wallets"]
        .as_array()
        .unwrap()
        .clone();
    let address = |wallet: &Value| wallet["address"].as_str().unwrap().to_owned();
    wallets.iter().map(address).collect()
}

fn connection(origin: &str, account: &str, used: u64) -> Value {
    json!({
        "origin": origin, "account": account, "chain_id": 100,
        "granted_at_ms": 1_000, "last_used_at_ms": used,
    })
}

fn site(origin: &str, used: u64) -> Value {
    json!({ "origin": origin, "connected_at_ms": 1_000, "last_used_at_ms": used })
}

/// Each site keeps what the user allowed it, as the core would have written
/// it, but for rules. What can't be taken is named with its reason.
#[test]
fn what_sites_may_do_is_taken_over() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    let [main, third, hidden, second] = &addresses(&mut shell)[..] else {
        panic!("four accounts");
    };
    shell.chrome("old_app.take", takes("accounts", &accounts()));

    let mut wrong_chain = connection("https://chain.example", main, 1);
    wrong_chain["chain_id"] = json!(0);
    let mut with_a_rule = connection("https://rule.example", main, 1);
    with_a_rule["auto_approve"] = json!(true);
    let stranger = format!("0x{}", "11".repeat(20));
    let rows = [
        connection("https://app.example", main, 5_000),
        wrong_chain,
        connection("name.eth", &third.to_lowercase(), 7_000),
        connection("https://App.example/", main, 1),
        connection("https://hidden.example", hidden, 1),
        connection("https://other.example", &stranger, 1),
        with_a_rule,
        connection(
            "web3://0x1111111111111111111111111111111111111111:100",
            second,
            6_000,
        ),
        connection("https://none.example", "", 1),
    ];
    let taken = shell.chrome("old_app.take", takes("dapp", &rows));
    let reasons = left(&[
        (1, "form"),
        (3, "origin"),
        (4, "hidden"),
        (5, "account"),
        (6, "form"),
        (8, "account"),
    ]);
    assert_eq!(taken["result"], json!({ "taken": 3, "left": reasons }));

    let mut full = site("name.eth", 9_000);
    full["messaging_at_ms"] = json!(2_000);
    full["storage_at_ms"] = json!(3_000);
    let claim = |last: char, origin: &str| {
        let batch = format!("{}{last}", &BATCH[..63]);
        json!({ "claim": {
            "batch": batch, "origin": origin, "relay": "wss://relay.example", "added_at_ms": 4_000,
        } })
    };
    let mut no_relay = claim('2', "https://app.example");
    no_relay["claim"]["relay"] = Value::Null;
    let rows = [
        claim('1', "name.eth"),
        json!({ "site": full }),
        json!({ "site": site("https://app.example", 8_000) }),
        no_relay,
        claim('3', "https://gone.example"),
        claim('4', "https://gone.example"),
        claim('5', "HTTPS://no.page"),
        json!({ "site": site("bzz://AB/", 1) }),
        json!({ "site": { "origin": "https://half.example" } }),
    ];
    let taken = shell.chrome("old_app.take", takes("swarm", &rows));
    let reasons = left(&[(7, "origin"), (8, "form")]);
    assert_eq!(
        taken["result"],
        json!({ "taken": 7, "left": reasons }),
        "{taken}"
    );

    let record = json!({
        "acknowledged": { "publish": { "decision": "managed", "source": "sheet", "decidedAt": 1.5 } },
        "managed": { "connection": ["publish"], "autoApprove.publish": ["publish"] },
        "detached": {}, "receipts": [], "revision": 1,
    });
    let manifest = |origin: &str, record: &Value| json!({ "origin": origin, "record": record });
    let rows = [
        manifest("name.eth", &record),
        manifest("bzz://ab", &json!({ "managed": 1 })),
        manifest("bzz://AB/x", &record),
        json!({ "origin": "bzz://cd" }),
    ];
    let taken = shell.chrome("old_app.take", takes("manifests", &rows));
    let reasons = left(&[(1, "form"), (2, "origin"), (3, "form")]);
    assert_eq!(
        taken["result"],
        json!({ "taken": 1, "left": reasons }),
        "{taken}"
    );

    let mut signs = site("rad://z3x", 1);
    signs["signing_at_ms"] = json!(1);
    let rows = [
        site("rad://z2x", 90_000),
        site("https://radicle.example", 95_000),
        signs,
        site("rad://z4x/tree", 1),
    ];
    let taken = shell.chrome("old_app.take", takes("radicle", &rows));
    let reasons = left(&[(2, "form"), (3, "origin")]);
    assert_eq!(
        taken["result"],
        json!({ "taken": 2, "left": reasons }),
        "{taken}"
    );
    assert_eq!(finishes(&mut shell, &[])["result"]["state"], "taken");
    assert_eq!(shell.close(), End::Closed);

    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    let web3 = "web3://0x1111111111111111111111111111111111111111:100";
    let connected = |origin: &str, account: u32, used: u64| {
        json!({
            "origin": origin, "connectedAt": 1_000, "lastUsed": used,
            "walletIndex": account, "chainId": 100,
            "autoApprove": { "signing": false, "transactions": [] },
        })
    };
    let found = sites(&mut shell, "dapp");
    let expected = [
        connected("name.eth", 3, 7_000),
        connected(web3, 2, 6_000),
        connected("https://app.example", 0, 5_000),
    ];
    assert_eq!(found, expected);

    let no_rules = json!({
        "publish": false, "feeds": false, "signing": false, "messaging": false, "storage": false,
    });
    let batch = |last: char, relay: Value| json!({ format!("{}{last}", &BATCH[..63]): { "relay": relay, "addedAt": 4_000 } });
    let relay = || json!("wss://relay.example");
    let expected = [
        json!({
            "origin": "name.eth", "connectedAt": 1_000, "lastUsed": 9_000,
            "autoApprove": no_rules, "messaging": { "grantedAt": 2_000 },
            "storage": { "grantedAt": 3_000, "batches": batch('1', relay()) },
        }),
        // Its claim grants it nothing.
        json!({
            "origin": "https://app.example", "connectedAt": 1_000, "lastUsed": 8_000,
            "autoApprove": no_rules, "storage": { "batches": batch('2', Value::Null) },
        }),
    ];
    assert_eq!(sites(&mut shell, "swarm"), expected);
    let mut gone = batch('3', relay());
    let more = batch('4', relay());
    gone.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    assert_eq!(
        root_file(root.path(), "swarm-storage-claims.json").unwrap(),
        json!({
            "https://gone.example": { "batches": gone },
            "HTTPS://no.page": { "batches": batch('5', relay()) },
        })
    );

    let mut kept = record.clone();
    kept["managed"] = json!({ "connection": ["publish"] });
    let manifests = root_file(root.path(), "swarm-manifest-grants.json").unwrap();
    assert_eq!(
        manifests,
        json!({ "version": 1, "records": { "name.eth": kept } })
    );

    let radicle = sites(&mut shell, "radicle");
    let shown = |site: &Value| (site["origin"].clone(), site["signing"].clone());
    let shown: Vec<_> = radicle.iter().map(shown).collect();
    let no = || json!(false);
    let expected = [
        (json!("https://radicle.example"), no()),
        (json!("rad://z2x"), no()),
    ];
    assert_eq!(shown, expected);

    // The wallet goes, and with it the connections to it, but nothing else.
    let status = shell.status();
    let named = json!({ "fingerprint": status["fingerprint"] });
    let gone = shell.chrome("quick_unlock.delete", named);
    assert_eq!(gone["result"], json!({}), "{gone}");
    assert_eq!(origins(&mut shell, "dapp"), [""; 0]);
    assert_eq!(
        root_file(root.path(), "dapp-permissions.json").unwrap(),
        json!({})
    );
    assert_eq!(sites(&mut shell, "swarm").len(), 2);
    assert_eq!(sites(&mut shell, "radicle").len(), 2);
    assert_eq!(shell.close(), End::Closed);
}

/// What would lose a claim is refused, and so are two rows for one site. The
/// claims can be said to be unknown, but not with some of them there.
#[test]
fn no_claim_is_lost_on_the_way() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    let claim = |batch: &str| json!({ "claim": { "batch": batch, "origin": "a.eth", "relay": null, "added_at_ms": 1 } });
    let mut half = claim(BATCH);
    half["claim"].as_object_mut().unwrap().remove("added_at_ms");
    let mut both = claim(BATCH);
    both["site"] = site("a.eth", 1);
    let twice = |row: &Value| vec![row.clone(), row.clone()];
    let mut refused = vec![
        ("swarm", vec![claim(&BATCH[1..])]),
        ("swarm", vec![claim(&BATCH.to_uppercase())]),
        ("swarm", twice(&claim(BATCH))),
        ("swarm", vec![half]),
        ("swarm", vec![both]),
        ("swarm", vec![json!({ "other": {} })]),
        ("swarm", twice(&json!({ "site": site("a.eth", 1) }))),
        (
            "manifests",
            twice(&json!({ "origin": "a.eth", "record": { "acknowledged": {} } })),
        ),
        ("radicle", twice(&site("a.eth", 1))),
        ("dapp", twice(&connection("a.eth", WALLET, 1))),
    ];
    for (store, rows) in refused.drain(..) {
        let answer = shell.chrome("old_app.take", takes(store, &rows));
        assert_eq!(code(&answer), "invalid_argument", "{store} {rows:?}");
    }
    let unknown = |store: &str, rows: &[Value], word: &str| {
        let mut params = takes(store, rows);
        params["claims"] = json!(word);
        params
    };
    for wrong in [
        unknown("swarm", &[claim(BATCH)], "unknown"),
        unknown("swarm", &[], "gone"),
        unknown("radicle", &[], "unknown"),
    ] {
        let answer = shell.chrome("old_app.take", wrong);
        assert_eq!(code(&answer), "invalid_argument", "{answer}");
    }
    let mut said = takes("dapp", &[]);
    said["same_phrase"] = json!(true);
    assert_eq!(
        code(&shell.chrome("old_app.take", said)),
        "invalid_argument"
    );
    // Without a wallet there is nothing a site could be connected to.
    let none = shell.chrome("old_app.take", takes("dapp", &[]));
    assert_eq!(code(&none), "no_vault", "{none}");
    assert_eq!(root_file(root.path(), "swarm-permissions.json"), None);

    // One of several requests says so for all of them.
    let rows = [json!({ "site": site("a.eth", 5) })];
    let mut first = unknown("swarm", &rows, "unknown");
    first["last"] = json!(false);
    assert_eq!(code(&shell.chrome("old_app.take", first)), "none");
    let mut last = takes("swarm", &[]);
    last["from"] = json!(1);
    let taken = shell.chrome("old_app.take", last);
    // So that the app keeps its file.
    let left = json!([{ "row": null, "reason": "claims" }]);
    assert_eq!(
        taken["result"],
        json!({ "taken": 1, "left": left }),
        "{taken}"
    );
    let finished = finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(finished["result"]["wallet"], Value::Null, "{finished}");
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(origins(&mut shell, "swarm"), ["a.eth"]);
    assert!(claims_lost(root.path()));
    assert_eq!(shell.close(), End::Closed);
}

/// The file with a site's claims, or with those of a site that isn't connected
/// any more, doesn't read one day: it is moved aside, and the app is told to
/// keep what the old one had.
#[test]
fn claims_that_no_longer_read_are_not_forgotten() {
    let _alone = alone();
    for file in ["swarm-permissions.json", "swarm-storage-claims.json"] {
        let (root, ..) = dirs();
        let keys = Arc::new(Memory::default());
        let mut shell = over(root.path(), &keys, true);
        shell.hello();
        let claim = json!({ "batch": BATCH, "origin": "a.eth", "relay": null, "added_at_ms": 1 });
        shell.chrome("old_app.take", takes("swarm", &[json!({ "claim": claim })]));
        finishes(&mut shell, &["accounts", "dapp", "feeds"]);
        assert_eq!(shell.close(), End::Closed);
        let left = || {
            let mut shell = over(root.path(), &keys, true);
            assert_eq!(state(&shell.hello()), "done");
            let status = shell.chrome("old_app.status", json!({}));
            assert_eq!(shell.close(), End::Closed);
            let swarm = &status["result"]["taken"]["swarm"];
            assert_eq!(swarm["taken"], 1, "{status}");
            swarm["left"].clone()
        };
        assert_eq!(left(), json!([]), "{file}");
        let path = root.path().join("userData").join(file);
        std::fs::write(&path, "{").unwrap();
        for _ in 0..2 {
            assert_eq!(left(), json!([{ "row": null, "reason": "claims" }]));
            assert!(!path.exists());
        }
    }
}

/// A site is disconnected while the file for its claims can't be read. Its
/// batch isn't anybody's then, and the phone says so also once the file reads.
#[cfg(unix)]
#[test]
fn a_claim_that_could_not_be_kept_is_not_forgotten() {
    use std::os::unix::fs::PermissionsExt;
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    let claim = |batch: &str, origin| json!({ "claim": { "batch": batch, "origin": origin, "relay": null, "added_at_ms": 1 } });
    let parked = "2b".repeat(32);
    let rows = [
        json!({ "site": site("a.eth", 1) }),
        claim(BATCH, "a.eth"),
        claim(&parked, "b.eth"),
    ];
    shell.chrome("old_app.take", takes("swarm", &rows));
    finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(shell.close(), End::Closed);
    // The start that reads back what was taken.
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(shell.close(), End::Closed);
    let warns = |shell: &mut Shell| {
        let status = shell.chrome("old_app.status", json!({}));
        !status["result"]["taken"]["swarm"]["left"]
            .as_array()
            .unwrap()
            .is_empty()
    };
    let file = root.path().join("userData/swarm-storage-claims.json");
    let allow = |mode| {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    for disconnected in [false, true] {
        allow(0o000);
        if std::fs::read(&file).is_ok() {
            return;
        }
        let mut shell = over(root.path(), &keys, true);
        assert_eq!(state(&shell.hello()), "done");
        assert!(warns(&mut shell));
        if disconnected {
            let what = json!({ "store": "swarm", "key": "a.eth", "what": "grant" });
            // Refused until the Swarm thread has read its stores.
            let ends = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                let answer = shell.chrome("approval.revoke", what.clone());
                if answer["result"]["revoked"] == true {
                    break;
                }
                assert_eq!(answer["error"]["code"], "storage", "{answer}");
                assert!(std::time::Instant::now() < ends, "{answer}");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        allow(0o600);
        assert_eq!(shell.close(), End::Closed);
        let mut shell = over(root.path(), &keys, true);
        assert_eq!(state(&shell.hello()), "done");
        assert_eq!(warns(&mut shell), disconnected);
        assert_eq!(shell.close(), End::Closed);
        let claims = root_file(root.path(), "swarm-storage-claims.json").unwrap();
        assert!(claims.to_string().contains(&parked), "{claims}");
    }
}

/// Nor is one a reason to be stuck, whenever the old app says it was made.
#[test]
fn a_claim_has_any_time() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    let rows = [
        json!({ "claim": { "batch": BATCH, "origin": "a.eth", "relay": null, "added_at_ms": 0 } }),
    ];
    let taken = shell.chrome("old_app.take", takes("swarm", &rows));
    assert_eq!(
        taken["result"],
        json!({ "taken": 1, "left": [] }),
        "{taken}"
    );
    let claims = root_file(root.path(), "swarm-storage-claims.json").unwrap();
    assert!(claims.to_string().contains(BATCH), "{claims}");
    assert_eq!(shell.close(), End::Closed);
}

/// More sites than the file holds: those used last come over, and every claim.
/// The user couldn't go on without this store.
#[test]
fn more_sites_than_fit_are_no_reason_to_be_stuck() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    let row = |at: u32| match at {
        4097 => {
            let claim =
                json!({ "batch": BATCH, "origin": "site-0.eth", "relay": null, "added_at_ms": 1 });
            json!({ "claim": claim })
        }
        at => json!({ "site": site(&format!("site-{at}.eth"), u64::from(at) + 1) }),
    };
    let rows: Vec<Value> = (0..4098).map(row).collect();
    let taken = shell.chrome("old_app.take", takes("swarm", &rows));
    let expected = json!({ "taken": 4097, "left": [{ "row": 0, "reason": "limit" }] });
    assert_eq!(taken["result"], expected, "{taken}");
    finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(shell.close(), End::Closed);
    let claims = root_file(root.path(), "swarm-storage-claims.json").unwrap();
    assert!(claims.to_string().contains(BATCH), "{claims}");
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    let sites = origins(&mut shell, "swarm");
    assert_eq!(sites.len(), 4096);
    assert!(!sites.contains(&"site-0.eth".to_owned()));
    assert_eq!(shell.close(), End::Closed);
}

fn taken_in_parts(shell: &mut Shell, rows: &[Value], size: usize) -> Value {
    let mut answer = Value::Null;
    for (at, part) in rows.chunks(size).enumerate() {
        let mut params = takes("swarm", part);
        params["from"] = json!(at * size);
        params["last"] = json!((at + 1) * size >= rows.len());
        answer = shell.chrome("old_app.take", params);
    }
    answer
}

/// Nor are origins that are too long together.
#[test]
fn long_origins_are_no_reason_to_be_stuck() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, true);
    shell.hello();
    // A KiB each, of which the file may have a thousand.
    let row = |at: u64| json!({ "site": site(&format!("{at:01020}.eth"), at) });
    let rows: Vec<Value> = (1..=4_096).map(row).collect();
    let answer = taken_in_parts(&mut shell, &rows, 256);
    assert_eq!(answer["result"]["taken"], 1_024, "{answer}");
    let left = answer["result"]["left"].as_array().unwrap();
    let expected = |at: usize| json!({ "row": at, "reason": "limit" });
    assert_eq!(*left, (0..3_072).map(expected).collect::<Vec<_>>());
    finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(shell.close(), End::Closed);
}

/// Nor are more claims than fit, of sites that are connected or aren't: the
/// sites come over, and the answer says that the claims didn't.
#[test]
fn more_claims_than_fit_are_no_reason_to_be_stuck() {
    let _alone = alone();
    let claim = |site: u32, batch: u32| {
        let batch = format!("{:064x}", u64::from(site) * 10 + u64::from(batch));
        let origin = format!("site-{site}.eth");
        json!({ "claim": { "batch": batch, "origin": origin, "relay": null, "added_at_ms": 1 } })
    };
    let connected = |at: u32| json!({ "site": site(&format!("site-{at}.eth"), 1) });
    let many = 0..4_097;
    let alone_there: Vec<Value> = many.clone().map(|at| claim(at, 0)).collect();
    let sites: Vec<Value> = (0..4_000).map(connected).collect();
    let claims = (0..4_000).flat_map(|at| (0..6).map(move |batch| claim(at, batch)));
    let theirs: Vec<Value> = sites.iter().cloned().chain(claims).collect();
    for (rows, taken) in [(alone_there, 0), (theirs, 4_000)] {
        let (root, ..) = dirs();
        let keys = Arc::new(Memory::default());
        let mut shell = over(root.path(), &keys, true);
        shell.hello();
        let answer = taken_in_parts(&mut shell, &rows, 1_000);
        let left = json!([{ "row": null, "reason": "claims" }]);
        assert_eq!(
            answer["result"],
            json!({ "taken": taken, "left": left }),
            "{answer}"
        );
        finishes(&mut shell, &["accounts", "dapp", "feeds"]);
        assert_eq!(shell.close(), End::Closed);
        let mut shell = over(root.path(), &keys, true);
        assert_eq!(state(&shell.hello()), "done");
        assert_eq!(origins(&mut shell, "swarm").len(), taken);
        assert!(claims_lost(root.path()));
        assert_eq!(shell.close(), End::Closed);
    }
}

/// A site that was connected to one wallet never sees the address of the next,
/// whatever became of the deletion.
#[test]
fn a_connection_ends_with_its_wallet() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let starts = |keys: &Arc<Memory>| {
        let mut shell = over(root.path(), keys, false);
        assert_eq!(state(&shell.hello()), "done");
        shell
    };
    let file = root.path().join("userData/dapp-permissions.json");
    let grants = json!({ "a.eth": {
        "origin": "a.eth", "connectedAt": 1, "lastUsed": 1, "walletIndex": 0, "chainId": 100,
    } });
    let mut shell = starts(&keys);
    shell.chrome("vault.import", import());
    assert_eq!(shell.close(), End::Closed);
    std::fs::write(&file, grants.to_string()).unwrap();
    let mut shell = starts(&keys);
    assert_eq!(origins(&mut shell, "dapp"), ["a.eth"]);
    // As if it crashed once the vault was gone.
    let named = json!({ "fingerprint": shell.status()["fingerprint"] });
    let gone = shell.chrome("quick_unlock.delete", named);
    assert_eq!(gone["result"], json!({}), "{gone}");
    // The engine may have looked for the vault before its hello, or not yet.
    for looks_first in [true, false] {
        assert_eq!(shell.close(), End::Closed);
        std::fs::write(&file, grants.to_string()).unwrap();
        shell = over(root.path(), &keys, false);
        if looks_first {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        assert_eq!(state(&shell.hello()), "done");
        assert_eq!(origins(&mut shell, "dapp"), [""; 0], "{looks_first}");
    }
    let made = shell.chrome("vault.create", create());
    assert!(made["result"].is_object(), "{made}");
    assert_eq!(origins(&mut shell, "dapp"), [""; 0]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{}");
    assert_eq!(shell.close(), End::Closed);
}

/// Connections that were written and never said to be taken, or that are
/// beside another wallet than theirs, are nobody's.
#[cfg(feature = "testhooks")]
#[test]
fn no_connection_is_left_beside_another_wallet() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    let name = "old_sites::no_connection_is_left_beside_another_wallet";
    if !in_child(name, &[(FAIL, fails.as_os_str())]) {
        return;
    }
    let fails = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
    std::fs::write(&fails, "").unwrap();
    let rows = [connection("a.eth", WALLET, 1)];
    let file = |root: &Path| root_file(root, "dapp-permissions.json");

    // The next step fails, the wallet goes, and the user goes on without them.
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    std::fs::write(&fails, "old_app:write").unwrap();
    let failed = shell.chrome("old_app.take", takes("dapp", &rows));
    assert_eq!(code(&failed), "storage", "{failed}");
    assert!(file(root.path()).unwrap()["a.eth"].is_object());
    std::fs::write(&fails, "").unwrap();
    let named = json!({ "fingerprint": shell.status()["fingerprint"] });
    let gone = shell.chrome("quick_unlock.delete", named);
    assert_eq!(gone["result"], json!({}), "{gone}");
    shell.chrome("vault.create", create());
    let finished = finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(finished["result"]["state"], "taken", "{finished}");
    assert_eq!(file(root.path()), None);
    assert_eq!(shell.close(), End::Closed);

    // The vault is another's when the next engine starts.
    let other = root.path().join("identity");
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    shell.chrome("old_app.take", takes("accounts", &accounts()));
    let taken = shell.chrome("old_app.take", takes("dapp", &rows));
    assert_eq!(taken["result"]["taken"], 1, "{taken}");
    finishes(&mut shell, &[]);
    assert_eq!(shell.close(), End::Closed);
    for name in ["identity-vault.json", "vault-meta.json"] {
        std::fs::copy(other.join(name), root.path().join("identity").join(name)).unwrap();
    }
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "open");
    let status = shell.chrome("old_app.status", json!({}))["result"].clone();
    let still = status["taken"].as_object().unwrap().keys();
    assert_eq!(
        still.collect::<Vec<_>>(),
        ["manifests", "payments", "published", "radicle", "swarm"]
    );
    let refused = shell.chrome("old_app.take", takes("dapp", &rows));
    assert_eq!(code(&refused), "other_wallet", "{refused}");
    assert_eq!(shell.close(), End::Closed);
}

/// Where the disk doesn't let go of the connections, no other wallet is made.
#[cfg(feature = "testhooks")]
#[test]
fn no_wallet_is_made_beside_old_connections() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    let name = "old_sites::no_wallet_is_made_beside_old_connections";
    if !in_child(name, &[(FAIL, fails.as_os_str())]) {
        return;
    }
    let fails = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
    std::fs::write(&fails, "").unwrap();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let file = root.path().join("userData/dapp-permissions.json");
    let mut shell = over(root.path(), &keys, false);
    shell.hello();
    shell.chrome("vault.import", import());
    assert_eq!(shell.close(), End::Closed);
    let grants = json!({ "a.eth": { "origin": "a.eth", "walletIndex": 0, "chainId": 100 } });
    std::fs::write(&file, grants.to_string()).unwrap();
    let mut shell = over(root.path(), &keys, false);
    shell.hello();
    std::fs::write(&fails, "dapp:write").unwrap();
    let named = json!({ "fingerprint": shell.status()["fingerprint"] });
    let gone = shell.chrome("quick_unlock.delete", named);
    assert_eq!(gone["result"], json!({}), "{gone}");
    for _ in 0..2 {
        let refused = shell.chrome("vault.import", import());
        assert_eq!(code(&refused), "storage", "{refused}");
        assert_eq!(shell.status()["exists"], false);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), grants.to_string());
    }
    std::fs::write(&fails, "").unwrap();
    let made = shell.chrome("vault.import", import());
    assert!(made["result"].is_object(), "{made}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{}");
    assert_eq!(shell.close(), End::Closed);
}

/// The files of a store, with the names its writes have for the test hook.
#[cfg(feature = "testhooks")]
const FILES: [(&str, &str, &str); 8] = [
    ("dapp", "dapp", "dapp-permissions.json"),
    ("swarm", "swarm_claims", "swarm-storage-claims.json"),
    ("swarm", "swarm", "swarm-permissions.json"),
    ("manifests", "swarm_manifests", "swarm-manifest-grants.json"),
    ("radicle", "radicle", "radicle-permissions.json"),
    ("feeds", "swarm_feeds", "swarm-feeds.json"),
    ("published", "swarm_history", "publish-history.sqlite"),
    ("payments", "payments", "payment-history.sqlite"),
];

#[cfg(feature = "testhooks")]
fn a_row_of(store: &str) -> Vec<Value> {
    match store {
        "dapp" => vec![connection("a.eth", WALLET, 1)],
        "swarm" => vec![
            json!({ "site": site("a.eth", 5) }),
            json!({ "claim": {
                "batch": BATCH, "origin": "b.eth", "relay": null, "added_at_ms": 1,
            } }),
        ],
        "manifests" => vec![json!({ "origin": "a.eth", "record": { "acknowledged": {} } })],
        "feeds" => vec![json!({ "site": {
            "origin": "a.eth", "key": "app-scoped:site:0", "granted_at_ms": 1, "may_write": true,
        } })],
        "published" => vec![published("data", "a.eth", 1), published("soc", "a.eth", 2)],
        "payments" => vec![payment("pending", 1), payment("failed", 2)],
        _ => vec![site("a.eth", 5)],
    }
}

/// A store that couldn't be written isn't taken, and the same request again
/// comes to the same. One that doesn't read when the import is to end is
/// asked for again, and the others aren't.
#[cfg(feature = "testhooks")]
#[test]
fn a_store_that_is_not_there_is_not_taken() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    let name = "old_sites::a_store_that_is_not_there_is_not_taken";
    if !in_child(name, &[(FAIL, fails.as_os_str())]) {
        return;
    }
    let fails = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
    std::fs::write(&fails, "").unwrap();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    shell.chrome("old_app.take", takes("accounts", &accounts()));
    for (store, hook, _) in FILES {
        let steps: &[&str] = match store {
            "published" | "payments" => &["write", "commit"],
            _ => &["write", "fsync", "rename", "flush"],
        };
        for step in steps {
            std::fs::write(&fails, format!("{hook}:{step}")).unwrap();
            let failed = shell.chrome("old_app.take", takes(store, &a_row_of(store)));
            assert_eq!(code(&failed), "storage", "{hook} {step} {failed}");
            let status = shell.chrome("old_app.status", json!({}));
            assert_eq!(status["result"]["taken"].get(store), None, "{hook} {step}");
        }
    }
    std::fs::write(&fails, "").unwrap();
    for store in [
        "payments",
        "published",
        "feeds",
        "radicle",
        "manifests",
        "swarm",
        "dapp",
    ] {
        let rows = a_row_of(store);
        for _ in 0..2 {
            let taken = shell.chrome("old_app.take", takes(store, &rows));
            assert_eq!(
                taken["result"],
                json!({ "taken": rows.len(), "left": [] }),
                "{taken}"
            );
        }
    }
    let text = |name: &str| std::fs::read_to_string(root.path().join("userData").join(name));
    // SQLite lays out a file as it likes.
    let content = || {
        FILES.map(|(.., name)| match name {
            "publish-history.sqlite" => {
                format!("{:?}", db(root.path(), name, "SELECT * FROM publishes"))
            }
            "payment-history.sqlite" => {
                format!("{:?}", db(root.path(), name, "SELECT * FROM payments"))
            }
            _ => text(name).unwrap(),
        })
    };
    let written = content();
    finishes(&mut shell, &[]);
    assert_eq!(shell.close(), End::Closed);

    for (store, _, name) in FILES {
        let path = root.path().join("userData").join(name);
        for broken in [Some("{"), None] {
            match broken {
                Some(text) => std::fs::write(&path, text).unwrap(),
                None => std::fs::remove_file(&path).unwrap(),
            }
            let mut shell = over(root.path(), &keys, true);
            assert_eq!(state(&shell.hello()), "open", "{name} {broken:?}");
            assert_eq!(text(name).ok().as_deref(), broken);
            let status = shell.chrome("old_app.status", json!({}))["result"].clone();
            let still = status["taken"].as_object().unwrap();
            assert_eq!(
                (still.len(), still.get(store)),
                (7, None),
                "{name} {broken:?}"
            );
            shell.opens();
            let taken = shell.chrome("old_app.take", takes(store, &a_row_of(store)));
            assert!(taken["result"].is_object(), "{taken}");
            assert_eq!(content(), written);
            finishes(&mut shell, &[]);
            assert_eq!(shell.close(), End::Closed);
        }
    }
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(content(), written);
    assert_eq!(shell.close(), End::Closed);
}
