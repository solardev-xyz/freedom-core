//! Exercise the real frame loop, profile gate and phone vault over cold starts.
//! Only the protocol, display and delivery are fixtures.

use super::*;
use std::ffi::OsStr;
use std::fs;

const METHOD: &str = "test.private_payment";
const HOOK: &str = "FREEDOM_CORED_TEST_METHODS";

fn setup(root: &Path) -> Shell {
    let mut wallet = Shell::open(root);
    wallet.hello();
    assert_eq!(
        code(&wallet.chrome(METHOD, json!({"action":"history"}))),
        "vault_locked"
    );
    assert_eq!(
        wallet.chrome("vault.import", import())["result"]["addresses"]["user_wallet"],
        WALLET
    );
    assert_eq!(
        wallet.chrome(METHOD, json!({"action":"enroll"}))["result"]["excluded"],
        false
    );
    wallet
}

fn history(wallet: &mut Shell) -> Value {
    wallet.chrome(METHOD, json!({"action":"history"}))
}

fn prompt(wallet: &mut Shell) -> Value {
    let review = wallet.chrome(METHOD, json!({"action":"review","amount":4387}));
    let shown = &review["result"]["terms"];
    assert_eq!(shown["amount"], "4387", "{review}");
    assert_eq!(shown["fee"], "10");
    assert_eq!(shown["input"], "10000");
    assert_eq!(shown["change"], "5603");
    assert_eq!(shown["recipient"], "fixture:Bob");
    assert_eq!(shown["chain"], 31337);
    assert!(review["result"]["ticket"].is_string());
    json!({"action":"decide", "ticket":review["result"]["ticket"], "approve":true})
}

#[test]
fn one_handoff_and_recovery_only() {
    if !in_child(
        "private_payments::one_handoff_and_recovery_only",
        &[(HOOK, OsStr::new("1"))],
    ) {
        return;
    }
    let (root, ..) = dirs();
    let mut wallet = setup(root.path());
    assert_eq!(
        code(&wallet.call("shell", METHOD, json!({"action":"history"}))),
        "unknown_method"
    );
    assert_eq!(
        code(&wallet.chrome(METHOD, json!({"action":"enroll"}))),
        "invalid_argument"
    );
    assert_eq!(
        code(&wallet.chrome(
            METHOD,
            json!({"action":"review","amount":4387,"plan":"fake"})
        )),
        "invalid_argument"
    );
    let invalidated = prompt(&mut wallet);
    assert_eq!(
        code(&wallet.chrome(METHOD, json!({"action":"decide","approve":true}))),
        "invalid_argument"
    );
    assert_eq!(
        code(&wallet.chrome(METHOD, invalidated)),
        "invalid_argument"
    );
    let stale = prompt(&mut wallet);
    let mut decline = prompt(&mut wallet);
    assert_eq!(code(&wallet.chrome(METHOD, stale)), "invalid_argument");
    assert_eq!(
        code(&wallet.chrome(METHOD, decline.clone())),
        "invalid_argument"
    );
    decline = prompt(&mut wallet);
    decline["approve"] = json!(false);
    assert_eq!(code(&wallet.chrome(METHOD, decline)), "cancelled");
    assert_eq!(history(&mut wallet)["result"]["excluded"], false);
    let old = prompt(&mut wallet);
    wallet.chrome("vault.lock", json!({}));
    assert_eq!(code(&history(&mut wallet)), "vault_locked");
    assert_eq!(wallet.opens()["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(code(&wallet.chrome(METHOD, old)), "invalid_argument");

    let decide = prompt(&mut wallet);
    assert_eq!(
        wallet.chrome(METHOD, decide.clone())["result"],
        json!({"admissions":1,"state":"uncertain"})
    );
    assert_eq!(
        code(&wallet.chrome(METHOD, decide.clone())),
        "invalid_argument"
    );
    assert_eq!(wallet.close(), End::Closed);

    let mut wallet = Shell::open(root.path());
    wallet.hello();
    assert_eq!(wallet.opens()["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(code(&wallet.chrome(METHOD, decide)), "invalid_argument");
    let recovered = history(&mut wallet);
    assert_eq!(recovered["result"]["excluded"], true);
    assert_eq!(recovered["result"]["history"][0]["state"], "uncertain");
    assert_eq!(recovered["result"]["history"][0]["terms"]["change"], "5603");
    let other = json!({"action":"review","amount":2311});
    assert_eq!(code(&wallet.chrome(METHOD, other.clone())), "busy");
    let settle = json!({"action":"settle"});
    let settled = wallet.chrome(METHOD, settle.clone());
    assert_eq!(settled["result"]["history"][0]["state"], "settled");
    assert_eq!(wallet.close(), End::Closed);

    let mut wallet = Shell::open(root.path());
    wallet.hello();
    wallet.opens();
    assert_eq!(history(&mut wallet)["result"], settled["result"]);
    assert_eq!(wallet.chrome(METHOD, settle)["result"], settled["result"]);
    assert_eq!(code(&wallet.chrome(METHOD, other)), "busy");
    for slot in ["private-test-v1.a", "private-test-v1.b"] {
        let path = root.path().join("identity").join(slot);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let bytes = fs::read(path).unwrap();
        assert!(!bytes.windows(7).any(|s| s == b"fixture"));
    }
    assert!(
        wallet
            .app
            .lines
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.contains("fixture:Bob"))
    );
    assert_eq!(wallet.close(), End::Closed);
}

#[test]
fn profile_restore_and_same_seed_elsewhere() {
    if !in_child(
        "private_payments::profile_restore_and_same_seed_elsewhere",
        &[(HOOK, OsStr::new("1"))],
    ) {
        return;
    }
    let (a, ..) = dirs();
    let (b, ..) = dirs();
    let mut wallet = setup(a.path());
    let old = prompt(&mut wallet);
    assert_eq!(wallet.close(), End::Closed);
    let mut other = setup(b.path());
    let _ = prompt(&mut other);
    assert_eq!(code(&other.chrome(METHOD, old.clone())), "invalid_argument");
    let decide = prompt(&mut other);
    assert_eq!(other.chrome(METHOD, decide)["result"]["admissions"], 1);
    let active = b.path().join("identity/private-test-v1.b");
    let b_reserved = fs::read(&active).unwrap();
    let a_empty = fs::read(a.path().join("identity/private-test-v1.a")).unwrap();
    fs::write(&active, a_empty).unwrap();
    assert_eq!(code(&history(&mut other)), "storage");
    assert_eq!(
        code(&other.chrome(METHOD, json!({"action":"enroll"}))),
        "storage"
    );
    fs::write(&active, b_reserved).unwrap();
    assert_eq!(history(&mut other)["result"]["excluded"], true);
    assert_eq!(other.close(), End::Closed);
    let mut wallet = Shell::open(a.path());
    wallet.hello();
    wallet.opens();
    assert_eq!(code(&wallet.chrome(METHOD, old)), "invalid_argument");
    assert_eq!(history(&mut wallet)["result"]["excluded"], false);
    assert_eq!(wallet.close(), End::Closed);
}

#[test]
fn lock_before_commit() {
    pause("lock_before_commit", "claim", "vault_locked");
}

#[test]
fn lock_after_commit() {
    pause("lock_after_commit", "confirm", "vault_locked");
}

#[test]
fn expiry_at_claim() {
    pause("expiry_at_claim", "claim", "timeout");
}

#[test]
fn expiry_after_commit() {
    pause("expiry_after_commit", "confirm", "timeout");
}

#[test]
fn wall_expiry_after_commit() {
    pause("wall_expiry_after_commit", "confirm", "wall");
}

#[test]
fn wall_expiry_at_claim() {
    pause("wall_expiry_at_claim", "claim", "wall");
}

#[test]
fn cancellation_before_commit() {
    pause("cancellation_before_commit", "claim", "cancelled");
}

#[test]
fn cancellation_after_commit() {
    pause("cancellation_after_commit", "confirm", "cancelled");
}

#[test]
fn suspension_at_claim() {
    pause("suspension_at_claim", "claim", "suspended");
}

fn pause(name: &str, phase: &str, expected: &str) {
    let (dir, ..) = dirs();
    let marker = dir.path().join("pause");
    let ticks = dir.path().join("ticks");
    let wall = dir.path().join("wall");
    if !in_child(
        &format!("private_payments::{name}"),
        &[
            (HOOK, OsStr::new("1")),
            ("FREEDOM_CORED_TEST_PRIVATE_HOLD", marker.as_os_str()),
            ("FREEDOM_CORED_TEST_APPROVAL_CLOCK", ticks.as_os_str()),
            ("FREEDOM_CORED_TEST_WALL_CLOCK", wall.as_os_str()),
        ],
    ) {
        return;
    }
    let marker =
        std::path::PathBuf::from(std::env::var_os("FREEDOM_CORED_TEST_PRIVATE_HOLD").unwrap());
    let ticks = std::env::var_os("FREEDOM_CORED_TEST_APPROVAL_CLOCK").unwrap();
    let wall = std::env::var_os("FREEDOM_CORED_TEST_WALL_CLOCK").unwrap();
    set_clock(&wall, 1_700_000_000_000);
    set_clock(&ticks, 1000);
    let (root, ..) = dirs();
    let mut wallet = setup(root.path());
    let decide = prompt(&mut wallet);
    fs::write(&marker, phase).unwrap();
    let pending = wallet.begin("chrome", METHOD, decide);
    wait_for("the private store worker", || {
        marker.with_extension("held").exists()
    });
    assert_eq!(code(&history(&mut wallet)), "busy");
    if expected == "suspended" {
        wallet.call(
            "shell",
            "host.lifecycle",
            json!({"state":"background","left_at_ms":1}),
        );
        wallet.call("shell", "host.lifecycle", json!({"state":"active"}));
        assert_eq!(wallet.status()["unlocked"], false);
        wallet.opens();
    }
    match expected {
        "suspended" => (),
        "vault_locked" => {
            wallet.chrome("vault.lock", json!({}));
            assert_eq!(wallet.status()["unlocked"], false);
            assert_eq!(wallet.opens()["result"]["addresses"]["user_wallet"], WALLET);
            assert_eq!(code(&history(&mut wallet)), "busy");
        }
        "cancelled" => {
            wallet.send(&json!({"type":"cancel", "id":pending}));
            assert_eq!(wallet.status()["unlocked"], true);
        }
        "timeout" => set_clock(&ticks, if phase == "confirm" { 121_000 } else { 120_999 }),
        "wall" => set_clock(&wall, 1_700_000_180_000),
        _ => unreachable!(),
    }
    fs::write(marker.with_extension("release"), b"go").unwrap();
    let answer = wallet.answer(pending).unwrap();
    let code_expected = match expected {
        "suspended" => "vault_locked",
        "wall" => "timeout",
        _ => expected,
    };
    assert_eq!(code(&answer), code_expected, "{answer}");
    let status = history(&mut wallet);
    assert_eq!(status["result"]["excluded"], phase == "confirm", "{status}");
    assert_eq!(
        code(&wallet.chrome(METHOD, json!({"action":"settle"}))),
        "invalid_argument"
    );
    assert_eq!(status["result"], history(&mut wallet)["result"]);
    assert_eq!(wallet.close(), End::Closed);
}
