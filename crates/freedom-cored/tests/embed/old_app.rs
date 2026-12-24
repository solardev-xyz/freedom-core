//! What the app before this core kept, while it isn't all taken over (design
//! 0021, "What has been taken").

use std::collections::BTreeSet;

use fc_protocol::methods::{Callers, Host, METHODS, Method};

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

fn over(root: &Path, keys: &Arc<Memory>, old_app: bool) -> Shell {
    let mut shell = Shell::over(root, keys.stores());
    shell.old_app = old_app;
    shell.moved = MOVED.into();
    shell.grants = GRANTS.into();
    shell
}

/// The hello's word on it.
fn state(hello: &Value) -> &str {
    hello["result"]["old_app"].as_str().unwrap()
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
    let taken = json!({ "state": "taken", "wallet": null, "taken": {}, "without": [] });
    for _ in 0..2 {
        let finished = shell.chrome("old_app.finish", json!({ "without": [] }));
        assert_eq!(finished["result"], taken, "{finished}");
    }
    // Not in this one.
    assert_eq!(
        code(&shell.chrome("accounts.list", json!({}))),
        "old_app_pending"
    );
    assert_eq!(in_the_root(root.path()), planted);
    assert_eq!(shell.close(), End::Closed);
    assert_eq!(in_the_root(root.path()), planted);

    // Whatever the app says from here on.
    for old_app in [true, false] {
        let mut shell = over(root.path(), &keys, old_app);
        let hello = shell.hello();
        assert_eq!(state(&hello), "done");
        let served = hello["result"]["store_moved"].as_array().unwrap();
        assert_eq!(served.len(), 2 + MOVED.len());
        assert_ne!(in_the_root(root.path()), planted);
        for method in METHODS.iter().filter(app).filter(goes_on) {
            assert!(!is_pending(&mut shell, method), "{}", method.name);
        }
        let accounts = shell.chrome("accounts.list", json!({}));
        assert!(accounts["result"].is_object(), "{accounts}");
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Where the app before this core never was, there is nothing to wait for.
/// But a vault without the file isn't a new phone's.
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
    let kept = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let mut shell = over(root.path(), &keys, false);
    assert_eq!(state(&shell.hello()), "open");
    assert_eq!(shell.close(), End::Closed);

    // One that isn't ours isn't written over.
    std::fs::write(&file, "{}").unwrap();
    let mut shell = over(root.path(), &keys, false);
    assert_eq!(state(&shell.hello()), "open");
    for (method, params) in [
        ("old_app.status", json!({})),
        ("old_app.finish", json!({ "without": [] })),
    ] {
        assert_eq!(code(&shell.chrome(method, params)), "storage", "{method}");
    }
    assert_eq!(shell.close(), End::Closed);
    assert_eq!(std::fs::read(&file).unwrap(), b"{}");
    std::fs::write(&file, kept).unwrap();
    let mut shell = over(root.path(), &keys, false);
    assert_eq!(state(&shell.hello()), "done");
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
            let finished = shell.chrome("old_app.finish", json!({ "without": [] }));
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
