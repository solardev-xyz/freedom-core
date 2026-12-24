//! What the app before this core kept, while it isn't all taken over (design
//! 0021, "What has been taken").

use std::collections::BTreeSet;

use fc_keystore::{OldItem, Place};
use fc_protocol::methods::{Callers, Host, METHODS, Method};

use super::old_wallet::{MORE, TWELVE};
use super::*;

/// One of each kind of store, as no reader of the core's would leave it: what
/// is loaded as a store is set aside, and what is opened as a journal or a
/// database gets its companions.
const FILES: [&str; 8] = [
    "dapp-permissions.json",
    "swarm-permissions.json",
    "radicle-permissions.json",
    "x402-permissions.json",
    "swarm-feeds.json",
    "safe-pending.json",
    "wallet-intents.jsonl",
    "payment-history.sqlite",
];
const MOVED: [&str; 4] = ["intents", "payments", "safe_pending", "swarm_stores"];
const GRANTS: [&str; 4] = ["dapp", "swarm", "radicle", "x402"];
/// Those that are taken.
const STORES: [&str; 8] = [
    "accounts",
    "dapp",
    "swarm",
    "manifests",
    "radicle",
    "feeds",
    "published",
    "payments",
];

pub fn over(root: &Path, keys: &Arc<Memory>, old_app: bool) -> Shell {
    let mut shell = Shell::over(root, keys.stores());
    shell.old_app = old_app;
    shell.moved = MOVED.into();
    shell.grants = GRANTS.into();
    shell
}

/// The hello's word on it.
pub fn state(hello: &Value) -> &str {
    hello["result"]["old_app"].as_str().unwrap()
}

/// Ends the import without some of the stores. Each other that isn't taken yet
/// has no rows.
pub fn finishes(shell: &mut Shell, without: &[&str]) -> Value {
    let status = shell.chrome("old_app.status", json!({}));
    for store in STORES {
        if !without.contains(&store) && status["result"]["taken"].get(store).is_none() {
            shell.chrome("old_app.take", takes(store, &[]));
        }
    }
    shell.chrome("old_app.finish", json!({ "without": without }))
}

/// What [`finishes`] was answered for a store without rows.
fn none() -> Value {
    json!({ "taken": 0, "left": [] })
}

fn is_pending(shell: &mut Shell, method: &Method) -> bool {
    let caller = match method.callers {
        Callers::Shell | Callers::ChromeOrShell | Callers::PageOrShell => "shell",
        Callers::Chrome | Callers::PageChromeOrShell => "chrome",
        Callers::Page => "page",
    };
    let answer = shell.call(caller, method.name, json!({ "no_such_member": 1 }));
    code(&answer) == "old_app_pending"
}

fn in_the_root(root: &Path) -> BTreeSet<String> {
    let entries = std::fs::read_dir(root.join("userData")).unwrap();
    let names = entries.map(|entry| entry.unwrap().file_name());
    names.map(|name| name.into_string().unwrap()).collect()
}

/// The engine loads none of the stores until all is taken, and says so to
/// whoever needs one. The next engine loads them.
#[test]
fn the_stores_wait_for_what_the_old_app_kept() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    // The first start, which says so for good.
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "open");
    assert_eq!(shell.close(), End::Closed);
    std::fs::create_dir_all(root.path().join("userData")).unwrap();
    for file in FILES {
        std::fs::write(root.path().join("userData").join(file), "not one").unwrap();
    }
    let planted = in_the_root(root.path());
    let app = |method: &&Method| method.served.on(Host::App);
    // Those three end an engine: one is asked to, and the others won't take
    // what they don't know.
    let ends_it = ["core.hello", "core.shutdown", "host.lifecycle"];
    let goes_on = |method: &&Method| !ends_it.contains(&method.name);

    let mut shell = over(root.path(), &keys, true);
    let hello = shell.hello();
    assert_eq!(state(&hello), "open");
    let served = &hello["result"]["store_moved"];
    assert_eq!(*served, json!(["vault_meta", "rpc_api_keys"]));
    for method in METHODS.iter().filter(app).filter(goes_on) {
        assert_eq!(
            is_pending(&mut shell, method),
            !method.early,
            "{}",
            method.name
        );
    }
    // A wallet can be made and opened, and it is the one the next one has.
    let made = shell.chrome("vault.import", import());
    assert_eq!(made["result"]["addresses"]["user_wallet"], WALLET, "{made}");
    assert_eq!(
        code(&shell.chrome("accounts.list", json!({}))),
        "old_app_pending"
    );

    let open = json!({ "state": "open", "wallet": null, "taken": {}, "without": [] });
    assert_eq!(shell.chrome("old_app.status", json!({}))["result"], open);
    let refused = shell.chrome("old_app.finish", json!({ "without": ["swarm"] }));
    assert_eq!(code(&refused), "invalid_argument", "{refused}");
    // But for the claims, the user may go on without any.
    let without = STORES.into_iter().filter(|store| *store != "swarm");
    let without: Vec<&str> = without.collect();
    let taken = json!({
        "state": "taken", "wallet": WALLET, "taken": { "swarm": none() }, "without": without,
    });
    for _ in 0..2 {
        let finished = finishes(&mut shell, &without);
        assert_eq!(finished["result"], taken, "{finished}");
    }
    // What nothing was taken for starts empty.
    let mut left = planted.clone();
    let emptied = [
        "dapp-permissions.json",
        "radicle-permissions.json",
        "swarm-feeds.json",
        "payment-history.sqlite",
    ];
    left.retain(|file| !emptied.contains(&&**file));
    left.insert("swarm-storage-claims.json".to_owned());
    // Not in this one.
    assert_eq!(
        code(&shell.chrome("accounts.list", json!({}))),
        "old_app_pending"
    );
    assert_eq!(in_the_root(root.path()), left);
    assert_eq!(shell.close(), End::Closed);
    assert_eq!(in_the_root(root.path()), left);

    // Whatever the app says from here on.
    for old_app in [true, false] {
        let mut shell = over(root.path(), &keys, old_app);
        let hello = shell.hello();
        assert_eq!(state(&hello), "done");
        let served = hello["result"]["store_moved"].as_array().unwrap();
        assert_eq!(served.len(), 2 + MOVED.len());
        assert_ne!(in_the_root(root.path()), left);
        for method in METHODS.iter().filter(app).filter(goes_on) {
            assert!(!is_pending(&mut shell, method), "{}", method.name);
        }
        let accounts = shell.chrome("accounts.list", json!({}));
        assert!(accounts["result"].is_object(), "{accounts}");
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Where the app before this core never was, there is nothing to wait for. A
/// wallet without the file, or with one that isn't ours, has lost it, and goes
/// on with what it has.
#[test]
fn a_new_phone_has_nothing_to_wait_for() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = over(root.path(), &keys, false);
    assert_eq!(state(&shell.hello()), "done");
    let made = shell.chrome("vault.import", import());
    assert_eq!(made["result"]["addresses"]["user_wallet"], WALLET, "{made}");
    assert_eq!(shell.close(), End::Closed);

    let file = root.path().join("identity/old-app.json");
    let kept: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    for lost in [None, Some("{}")] {
        match lost {
            None => std::fs::remove_file(&file).unwrap(),
            Some(text) => std::fs::write(&file, text).unwrap(),
        }
        let mut shell = over(root.path(), &keys, true);
        assert_eq!(state(&shell.hello()), "done", "{lost:?}");
        let list = shell.chrome("accounts.list", json!({}));
        assert_eq!(list["result"]["wallets"][0]["address"], WALLET, "{list}");
        assert_eq!(shell.close(), End::Closed);
        let mut now: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        // It may have said that claims were lost.
        assert_eq!(now["claims_lost"], true);
        now["claims_lost"] = json!(false);
        assert_eq!(now, kept);
    }
}

/// One that goes missing under a running engine isn't made anew: that one
/// would say that nothing was taken, and the next rows would go over what the
/// core has by now.
#[test]
fn nothing_is_taken_without_the_file() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    finishes(&mut shell, &["accounts", "dapp", "feeds"]);
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    shell.opens();
    let before = in_the_root(root.path());
    let file = root.path().join("identity/old-app.json");
    std::fs::remove_file(&file).unwrap();
    for (method, params) in [
        ("old_app.status", json!({})),
        ("old_app.take", takes("swarm", &[])),
        ("old_app.take", takes("accounts", &accounts())),
        ("old_app.finish", json!({ "without": STORES })),
    ] {
        let refused = shell.chrome(method, params);
        assert_eq!(code(&refused), "storage", "{method} {refused}");
    }
    // Nobody can say either whether what is taken still waits for the vault.
    let whose = fingerprint(&mut shell);
    let refused = shell.chrome("quick_unlock.delete", whose);
    assert_eq!(code(&refused), "storage", "{refused}");
    assert!(!file.exists());
    assert_eq!(in_the_root(root.path()), before);
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(shell.close(), End::Closed);
}

/// A store that went missing before the next engine read it opens the import
/// again, for each that isn't taken: also for one the user had gone on
/// without.
#[test]
fn what_is_open_again_is_open_for_all_that_is_left() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    finishes(&mut shell, &["accounts", "radicle"]);
    assert_eq!(shell.close(), End::Closed);
    std::fs::remove_file(root.path().join("userData/swarm-permissions.json")).unwrap();
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "open");
    let status = shell.chrome("old_app.status", json!({}))["result"].clone();
    assert_eq!(status["without"], json!([]));
    let taken: BTreeSet<&String> = status["taken"].as_object().unwrap().keys().collect();
    assert_eq!(
        taken.into_iter().collect::<Vec<_>>(),
        ["dapp", "feeds", "manifests", "payments", "published"]
    );
    let finished = finishes(&mut shell, &["accounts"]);
    assert_eq!(finished["result"]["without"], json!(["accounts"]));
    assert_eq!(finished["result"]["taken"]["radicle"], none(), "{finished}");
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    let after = shell.chrome("old_app.status", json!({}))["result"].clone();
    assert_eq!(after["taken"], finished["result"]["taken"]);
    assert_eq!(shell.close(), End::Closed);
}

/// A disk that doesn't take the file: the engine goes on without the stores,
/// and the next one tries again.
#[cfg(feature = "testhooks")]
#[test]
fn a_disk_that_does_not_take_it_is_asked_again() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    let name = "old_app::a_disk_that_does_not_take_it_is_asked_again";
    if !in_child(name, &[(FAIL, fails.as_os_str())]) {
        return;
    }
    let fails = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
    let keys = Arc::new(Memory::default());
    let starts = |root: &Path, old_app: bool, finishes: bool| {
        let mut shell = over(root, &keys, old_app);
        let answer = state(&shell.hello()).to_owned();
        let accounts = shell.chrome("accounts.list", json!({}));
        assert_eq!(code(&accounts) == "old_app_pending", answer != "done");
        if finishes {
            let without = STORES.into_iter().filter(|store| *store != "swarm");
            let without: Vec<&str> = without.collect();
            let finished = shell.chrome("old_app.finish", json!({ "without": without }));
            assert_eq!(code(&finished), "storage", "{finished}");
        }
        assert_eq!(shell.close(), End::Closed);
        answer
    };
    for step in ["write", "rename", "flush"] {
        let fail = || std::fs::write(&fails, format!("old_app:{step}")).unwrap();
        let (new, ..) = dirs();
        fail();
        assert_eq!(starts(new.path(), false, false), "taken", "{step}");
        std::fs::write(&fails, "").unwrap();
        assert_eq!(starts(new.path(), false, false), "done", "{step}");

        let (old, ..) = dirs();
        let mut shell = over(old.path(), &keys, true);
        shell.hello();
        let taken = shell.chrome("old_app.take", takes("swarm", &[]));
        assert_eq!(taken["result"], none(), "{taken}");
        assert_eq!(shell.close(), End::Closed);
        fail();
        assert_eq!(starts(old.path(), true, true), "open", "{step}");
        // It is there, if only the flush failed. The hello writes it again.
        let next = starts(old.path(), true, false);
        assert_eq!(next, if step == "flush" { "taken" } else { "open" });
        std::fs::write(&fails, "").unwrap();
        let next = starts(old.path(), true, false);
        assert_eq!(next, if step == "flush" { "done" } else { "open" });
    }
}

/// An account of the old app's list, as the app sends it.
fn account(index: u32, name: &str, hidden: bool, active: bool) -> Value {
    json!({ "index": index, "name": name, "hidden": hidden, "active": active })
}

/// The main account, a second and a hidden one, in the user's order.
pub fn accounts() -> Vec<Value> {
    vec![
        account(0, "Main Wallet", false, false),
        account(3, "Savings", false, true),
        account(1, "Old one", true, false),
        account(2, "Trips", false, false),
    ]
}

pub fn takes(store: &str, rows: &[Value]) -> Value {
    json!({ "store": store, "from": 0, "rows": rows, "last": true })
}

/// A phone that comes from the old app, with its wallet in iCloud taken over.
pub fn imported(root: &Path, keys: &Arc<Memory>) -> Shell {
    keys.old_app.put(Place::ICloud, TWELVE);
    let mut shell = over(root, keys, true);
    assert_eq!(state(&shell.hello()), "open");
    let from = json!({ "place": "icloud", "address": WALLET });
    let params = json!({ "from_old": from, "policy": "user_presence", "copy": false });
    let made = shell.chrome("vault.import", params);
    assert_eq!(made["result"]["addresses"]["user_wallet"], WALLET, "{made}");
    shell
}

pub fn fingerprint(shell: &mut Shell) -> Value {
    json!({ "fingerprint": shell.status()["fingerprint"] })
}

/// All accounts come over, the hidden ones too, in the user's order, each
/// with the address the wallet has for it. Until the next engine has read
/// them, the wallet can't go.
#[test]
fn the_accounts_are_taken_over() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    let rows = accounts();
    // In three requests, one of them empty.
    for (from, to) in [(0, 1), (1, 1)] {
        let part = json!({
            "store": "accounts", "from": from, "rows": rows[from..to], "last": false,
        });
        let kept = shell.chrome("old_app.take", part);
        assert_eq!(kept["result"], json!({}), "{kept}");
    }
    let rest = json!({ "store": "accounts", "from": 1, "rows": rows[1..], "last": true });
    let taken = shell.chrome("old_app.take", rest);
    let answer = json!({ "taken": 4, "left": [] });
    assert_eq!(taken["result"], answer, "{taken}");
    let there = shell.file("vault-meta.json").unwrap();
    // Asked again, whatever the rows are, it writes nothing.
    let again = shell.chrome("old_app.take", takes("accounts", &rows[..1]));
    assert_eq!(again["result"], answer, "{again}");
    assert_eq!(shell.file("vault-meta.json").unwrap(), there);

    let named = fingerprint(&mut shell);
    let goes = |shell: &mut Shell| {
        ["quick_unlock.delete", "vault.discard"]
            .map(|method| code(&shell.chrome(method, named.clone())).to_owned())
    };
    let asked = keys.times_asked();
    assert_eq!(goes(&mut shell), ["old_app_pending"; 2]);
    let mut status = json!({
        "state": "open", "wallet": WALLET, "taken": { "accounts": answer }, "without": [],
    });
    assert_eq!(shell.chrome("old_app.status", json!({}))["result"], status);
    let refused = shell.chrome("old_app.finish", json!({ "without": ["accounts"] }));
    assert_eq!(code(&refused), "invalid_argument", "{refused}");
    let finished = finishes(&mut shell, &[]);
    status["state"] = json!("taken");
    for store in &STORES[1..] {
        status["taken"][store] = none();
    }
    assert_eq!(finished["result"], status, "{finished}");
    assert_eq!(goes(&mut shell), ["old_app_pending"; 2]);
    assert_eq!(keys.times_asked(), asked);
    assert_eq!(shell.close(), End::Closed);

    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(shell.file("vault-meta.json").unwrap(), there);
    shell.opens();
    let derived = shell.chrome("keys.addresses", json!({ "accounts": [0, 3, 1, 2] }));
    let derived = derived["result"]["user_wallets"].clone();
    shell.chrome("vault.lock", json!({}));
    // Locked, the list has the addresses that were written.
    for unlocks in [false, true] {
        if unlocks {
            shell.opens();
        }
        let list = shell.chrome("accounts.list", json!({}));
        let list = list["result"]["wallets"].as_array().unwrap();
        assert_eq!(list.len(), rows.len());
        for (at, (account, row)) in list.iter().zip(&rows).enumerate() {
            assert_eq!(account["index"], row["index"]);
            assert_eq!(account["name"], row["name"]);
            assert_eq!(account.get("hidden").is_some(), row["hidden"] == true);
            assert_eq!(account["address"], derived[at]["address"]);
            assert!(account["address"].is_string(), "{derived}");
        }
    }
    let active = shell.chrome("accounts.active", json!({}));
    assert_eq!(active["result"]["index"], 3);
    // The hidden one's number isn't given out again, and what is over stays so.
    let made = shell.chrome("accounts.add_mnemonic", json!({}));
    assert_eq!(made["result"]["wallet"]["index"], 4, "{made}");
    let again = shell.chrome("old_app.take", takes("accounts", &rows[..1]));
    assert_eq!(again["result"], answer);
    let gone = shell.chrome("quick_unlock.delete", named.clone());
    assert_eq!(gone["result"], json!({}), "{gone}");
    assert_eq!(shell.close(), End::Closed);
}

/// The list doesn't say which phrase it goes with, and under another one each
/// name would stand for another key.
#[test]
fn accounts_go_with_their_wallet() {
    let _alone = alone();
    let rows = accounts();
    let said = |same_phrase: bool| {
        let mut params = takes("accounts", &rows);
        params["same_phrase"] = json!(same_phrase);
        params
    };
    // The old wallets on the phone, and what is answered without the user's
    // word that the phrase is the same, and with it.
    let lost = |keys: &Memory| {
        keys.old_app.put(Place::ICloud, TWELVE);
        keys.old_app.lose(Place::ICloud, OldItem::WalletKey);
    };
    let other = |keys: &Memory| keys.old_app.put(Place::ICloud, MORE);
    let both = |keys: &Memory| {
        keys.old_app.put(Place::Device, TWELVE);
        keys.old_app.put(Place::ICloud, MORE);
    };
    type Puts<'a> = &'a dyn Fn(&Memory);
    let cases: [(Puts, [&str; 2]); 4] = [
        (&|_: &Memory| {}, ["other_wallet", "none"]),
        (&lost, ["other_wallet", "none"]),
        (&other, ["other_wallet", "other_wallet"]),
        (&both, ["none", "none"]),
    ];
    for (puts, answers) in cases {
        let (root, ..) = dirs();
        let keys = Arc::new(Memory::default());
        puts(&keys);
        let mut shell = over(root.path(), &keys, true);
        shell.hello();
        let none = shell.chrome("old_app.take", takes("accounts", &rows));
        assert_eq!(code(&none), "vault_locked", "{none}");
        shell.chrome("vault.import", import());
        let before = shell.file("vault-meta.json");
        shell.chrome("vault.lock", json!({}));
        let locked = shell.chrome("old_app.take", takes("accounts", &rows));
        assert_eq!(code(&locked), "vault_locked", "{locked}");
        shell.opens();
        for (same_phrase, expected) in [false, true].into_iter().zip(answers) {
            let taken = shell.chrome("old_app.take", said(same_phrase));
            assert_eq!(code(&taken), expected, "{same_phrase} {taken}");
            if expected != "none" {
                assert_eq!(shell.file("vault-meta.json"), before);
                let status = shell.chrome("old_app.status", json!({}));
                assert_eq!(status["result"]["wallet"], Value::Null);
            }
        }
        assert_eq!(shell.close(), End::Closed);
    }

    // Any of its requests may say so.
    let (root, ..) = dirs();
    let mut shell = over(root.path(), &Arc::new(Memory::default()), true);
    shell.hello();
    shell.chrome("vault.import", import());
    let mut first = said(true);
    (first["rows"], first["last"]) = (json!(&rows[..1]), json!(false));
    assert_eq!(code(&shell.chrome("old_app.take", first)), "none");
    let mut last = said(false);
    (last["rows"], last["from"]) = (json!(&rows[1..]), json!(1));
    let taken = shell.chrome("old_app.take", last);
    assert_eq!(taken["result"]["taken"], 4, "{taken}");
    assert_eq!(shell.close(), End::Closed);

    // A list that would lose an account is no list.
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    let before = shell.file("vault-meta.json");
    let mut twice = rows.clone();
    twice.push(account(1, "", false, false));
    let mut half = rows.clone();
    half[2] = json!({ "index": 1, "name": "Old one", "hidden": true });
    for wrong in [&rows[1..], &rows[..1], &[], &twice, &half] {
        let refused = shell.chrome("old_app.take", takes("accounts", wrong));
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
    }
    assert_eq!(shell.file("vault-meta.json"), before);
    // The user goes on without it, and that is that.
    let finished = finishes(&mut shell, &["accounts"]);
    assert_eq!(finished["result"]["state"], "taken", "{finished}");
    let over = shell.chrome("old_app.take", takes("accounts", &rows));
    assert_eq!(code(&over), "invalid_argument", "{over}");
    assert_eq!(shell.file("vault-meta.json"), before);
    assert_eq!(shell.close(), End::Closed);
}

/// What was taken has to read when the next engine starts, or it is asked for
/// again. Nothing is moved.
#[test]
fn what_does_not_read_is_taken_again() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    shell.chrome("old_app.take", takes("accounts", &accounts()));
    let there = shell.file("vault-meta.json").unwrap();
    finishes(&mut shell, &[]);
    assert_eq!(shell.close(), End::Closed);

    let file = root.path().join("identity/vault-meta.json");
    std::fs::write(&file, "{").unwrap();
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "open");
    assert_eq!(shell.file("vault-meta.json").unwrap(), "{");
    let status = shell.chrome("old_app.status", json!({}))["result"].clone();
    // The sites' connections are nothing without the wallet's records.
    let mut rest = json!({});
    for store in ["swarm", "manifests", "radicle", "published", "payments"] {
        rest[store] = none();
    }
    let open = json!({ "state": "open", "wallet": WALLET, "taken": rest, "without": [] });
    assert_eq!(status, open);
    // The unlock gives the wallet its records, and the list comes again.
    let opened = shell.opens();
    assert_eq!(
        opened["result"]["addresses"]["user_wallet"], WALLET,
        "{opened}"
    );
    let taken = shell.chrome("old_app.take", takes("accounts", &accounts()));
    assert_eq!(taken["result"]["taken"], 4, "{taken}");
    let of_the_list = |text: &str| -> Value {
        let mut meta: Value = serde_json::from_str(text).unwrap();
        meta["createdAt"] = Value::Null;
        meta
    };
    let again = shell.file("vault-meta.json").unwrap();
    assert_eq!(of_the_list(&again), of_the_list(&there));
    finishes(&mut shell, &[]);
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    assert_eq!(shell.close(), End::Closed);
}

/// Records that were made anew after the list was taken have the main account
/// only. A hidden one's number would be given out again.
#[test]
fn a_list_that_was_lost_is_taken_again() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = imported(root.path(), &keys);
    shell.chrome("old_app.take", takes("accounts", &accounts()));
    let file = root.path().join("identity/vault-meta.json");
    std::fs::remove_file(&file).unwrap();
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "open");
    shell.opens();
    assert!(file.exists());
    finishes(&mut shell, &[]);
    assert_eq!(shell.close(), End::Closed);

    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "open");
    shell.opens();
    let taken = shell.chrome("old_app.take", takes("accounts", &accounts()));
    assert_eq!(taken["result"]["taken"], 4, "{taken}");
    finishes(&mut shell, &[]);
    assert_eq!(shell.close(), End::Closed);
    let mut shell = over(root.path(), &keys, true);
    assert_eq!(state(&shell.hello()), "done");
    let list = shell.chrome("accounts.list", json!({}));
    assert_eq!(list["result"]["wallets"].as_array().unwrap().len(), 4);
    assert_eq!(shell.close(), End::Closed);
}

/// A disk that fails at any step of either write: the list is asked for again,
/// and comes to the same.
#[cfg(feature = "testhooks")]
#[test]
fn a_write_that_fails_is_asked_for_again() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    let name = "old_app::a_write_that_fails_is_asked_for_again";
    if !in_child(name, &[(FAIL, fails.as_os_str())]) {
        return;
    }
    let fails = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
    for store in ["vault_meta", "old_app"] {
        for step in ["write", "fsync", "rename", "flush"] {
            std::fs::write(&fails, "").unwrap();
            let (root, ..) = dirs();
            let keys = Arc::new(Memory::default());
            let mut shell = imported(root.path(), &keys);
            let before = shell.file("vault-meta.json");
            std::fs::write(&fails, format!("{store}:{step}")).unwrap();
            let failed = shell.chrome("old_app.take", takes("accounts", &accounts()));
            assert_eq!(code(&failed), "storage", "{store}:{step} {failed}");
            let written = store == "old_app" || step == "flush";
            assert_eq!(shell.file("vault-meta.json") != before, written);
            let refused = shell.chrome("old_app.finish", json!({ "without": [] }));
            assert_eq!(code(&refused), "invalid_argument", "{refused}");
            std::fs::write(&fails, "").unwrap();
            let taken = shell.chrome("old_app.take", takes("accounts", &accounts()));
            assert_eq!(taken["result"]["taken"], 4, "{store}:{step} {taken}");
            let finished = finishes(&mut shell, &[]);
            assert_eq!(finished["result"]["state"], "taken", "{finished}");
            assert_eq!(shell.close(), End::Closed);
            let mut shell = over(root.path(), &keys, true);
            assert_eq!(state(&shell.hello()), "done");
            let list = shell.chrome("accounts.list", json!({}));
            assert_eq!(list["result"]["wallets"].as_array().unwrap().len(), 4);
            assert_eq!(shell.close(), End::Closed);
        }
    }
}
