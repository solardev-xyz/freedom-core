//! The engine in an app's process (design 0018, `src/embed.rs`): the real
//! engine on this test's own threads, and beside it `freedom-cored` as a
//! process, over the same profile.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use fc_keystore::{
    Backend, Capabilities, ItemId, KeyStore, KeyStoreError, Label, Policy, Reason, Sealed, WrapKey,
};
use freedom_cored::embed::{App, End, Engine, OpenError, Profile, SendError, Stores};
use serde_json::{Value, json};

use common::{ABANDON_MNEMONIC, READ_TIMEOUT, dirs, spawn};

/// `userWallets[0]` of abandon-12 in vectors/keys.json.
const WALLET: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const PASSWORD: &str = "correct horse battery staple";

/// One engine at a time in a process, so one test at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

enum Call {
    Frame(u8, Vec<u8>),
    Ended(End),
}

struct Calls {
    calls: Mutex<Sender<Call>>,
    lines: Mutex<Vec<String>>,
}

impl App for Calls {
    fn frame(&self, kind: u8, payload: &[u8]) {
        let _ = self
            .calls
            .lock()
            .unwrap()
            .send(Call::Frame(kind, payload.to_vec()));
    }
    fn log(&self, line: &str) {
        self.lines.lock().unwrap().push(line.to_owned());
    }
    fn ended(&self, end: End) {
        let _ = self.calls.lock().unwrap().send(Call::Ended(end));
    }
}

/// The app's side of one engine.
struct Shell {
    engine: Option<Engine>,
    app: Arc<Calls>,
    calls: Receiver<Call>,
    root: std::path::PathBuf,
    id: u64,
}

fn profile(root: &Path) -> Profile {
    Profile {
        identity_dir: root.join("identity"),
        lock_dir: root.join("locks"),
        freedom_root: root.join("userData"),
        bee_root: None,
        radicle_root: None,
    }
}

impl Shell {
    fn open(root: &Path) -> Shell {
        Shell::over(root, PHONE.stores())
    }

    fn over(root: &Path, stores: Stores) -> Shell {
        let (sender, calls) = mpsc::channel();
        let app = Arc::new(Calls {
            calls: Mutex::new(sender),
            lines: Mutex::default(),
        });
        let engine = Engine::open(profile(root), stores, Arc::clone(&app) as Arc<dyn App>).unwrap();
        Shell {
            engine: Some(engine),
            app,
            calls,
            root: root.to_owned(),
            id: 0,
        }
    }

    fn send(&self, message: &Value) {
        let payload = serde_json::to_vec(message).unwrap();
        self.engine.as_ref().unwrap().send(0x01, &payload).unwrap();
    }

    fn begin(&mut self, caller: &str, method: &str, params: Value) -> u64 {
        self.id += 1;
        self.send(&json!({
            "type": "request", "id": self.id, "method": method, "params": params,
            "context": { "caller": caller },
        }));
        self.id
    }

    /// The answer to `id`, or `None` if the engine ended first.
    fn answer(&self, id: u64) -> Option<Value> {
        loop {
            match self.calls.recv_timeout(READ_TIMEOUT).unwrap() {
                Call::Frame(0x01, payload) => {
                    let message: Value = serde_json::from_slice(&payload).unwrap();
                    assert_ne!(message["method"], "shell.keystore", "{message}");
                    if message["type"] == "response" && message["id"] == id {
                        return Some(message);
                    }
                }
                Call::Frame(..) => {}
                Call::Ended(_) => return None,
            }
        }
    }

    fn call(&mut self, caller: &str, method: &str, params: Value) -> Value {
        let id = self.begin(caller, method, params);
        self.answer(id)
            .unwrap_or_else(|| panic!("ended before {method} was answered"))
    }

    fn begin_hello(&mut self) -> u64 {
        let root = self.root.join("userData");
        self.begin(
            "shell",
            "core.hello",
            json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["fragment", "stream"],
                "grant_root": root, "grant_moved": [], "store_moved": ["vault_meta"],
            }),
        )
    }

    fn hello(&mut self) -> Value {
        let id = self.begin_hello();
        let reply = self.answer(id).expect("ended before the hello");
        assert!(reply["result"].is_object(), "{reply}");
        reply
    }

    /// What `App::ended` said, whatever came before it.
    fn ended(&self) -> End {
        loop {
            if let Call::Ended(end) = self.calls.recv_timeout(READ_TIMEOUT).unwrap() {
                return end;
            }
        }
    }

    fn close(mut self) -> End {
        let end = self.engine.take().unwrap().close().unwrap();
        assert_eq!(self.ended(), end);
        // Nothing after the end.
        assert!(self.calls.try_recv().is_err());
        end
    }
}

/// Runs the test named `name` again, alone, in a process of its own with
/// `env` set, and checks that it passed there. True in that process.
#[cfg(feature = "testhooks")]
fn in_child(name: &str, env: &[(&str, &std::ffi::OsStr)]) -> bool {
    const CHILD: &str = "FREEDOM_CORED_TEST_EMBED_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env(CHILD, "1")
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "in its own process:\n{stdout}\n{stderr}"
    );
    false
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let until = Instant::now() + READ_TIMEOUT;
    while !done() {
        assert!(Instant::now() < until, "{what} never came");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Opens engines on `root` until one gets the gate.
#[cfg(feature = "testhooks")]
fn open_when_free(root: &Path) -> Shell {
    let until = Instant::now() + READ_TIMEOUT;
    loop {
        let mut shell = Shell::open(root);
        let id = shell.begin_hello();
        if shell.answer(id).is_some() {
            return shell;
        }
        assert!(Instant::now() < until, "the gate is never free");
    }
}

fn b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

fn import() -> Value {
    json!({
        "password_b64": b64(PASSWORD), "mnemonic_b64": b64(ABANDON_MNEMONIC),
        "quick_unlock": true, "user_knows_password": false,
    })
}

/// Desktop's.
fn unlock() -> Value {
    json!({ "password_b64": b64(PASSWORD) })
}

#[test]
fn an_app_runs_the_engine_ends_it_and_runs_it_again() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    let hello = shell.hello();
    // Nothing of the app's process was confined.
    assert_eq!(hello["result"]["confinement"], Value::Null);
    let imported = shell.call("chrome", "vault.import", import());
    assert_eq!(imported["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.close(), End::Closed);

    // The next engine starts locked, on what the last one wrote.
    for _ in 0..5 {
        let mut shell = Shell::open(root.path());
        shell.hello();
        let status = shell.call("chrome", "vault.status", json!({}));
        assert_eq!(status["result"]["unlocked"], false, "{status}");
        let unlocked = shell.call("chrome", "quick_unlock.unlock", json!({}));
        assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
        assert_eq!(shell.close(), End::Closed);
    }
}

/// The key store of the phone every test is on but those with their own.
static PHONE: LazyLock<Arc<Memory>> = LazyLock::new(Arc::default);

/// A phone's key store, in memory: what the app gives the engine.
#[derive(Default)]
struct Memory {
    items: Mutex<BTreeMap<ItemId, (Policy, [u8; 32])>>,
    /// The reasons a key that asks for the user was opened for.
    asked: Mutex<Vec<Reason>>,
    /// The next prompt: says that it is up, and waits for the user.
    prompt: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    /// How often an engine asked what it can do.
    capabilities: AtomicUsize,
}

impl Memory {
    fn stores(self: &Arc<Memory>) -> Stores {
        Stores {
            keys: Arc::clone(self) as _,
        }
    }
}

impl KeyStore for Memory {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.fetch_add(1, Ordering::Relaxed);
        Capabilities {
            backend: Some(Backend::IosKeychain),
            unattended: true,
            user_presence: true,
        }
    }
    fn create(&self, policy: Policy, label: &Label) -> Result<(WrapKey, Sealed), KeyStoreError> {
        let mut items = self.items.lock().unwrap();
        let byte = u8::try_from(items.len()).unwrap() + 1;
        items.insert(label.item(), (policy, [byte; 32]));
        let sealed = Sealed::new(Backend::IosKeychain, policy, label.item(), None).unwrap();
        Ok((WrapKey::take(&mut [byte; 32]), sealed))
    }
    fn open(&self, sealed: &Sealed, reason: Option<Reason>) -> Result<WrapKey, KeyStoreError> {
        let items = self.items.lock().unwrap();
        let (policy, mut key) = *items.get(&sealed.item()).ok_or(KeyStoreError::NotFound)?;
        assert_eq!(policy, sealed.policy());
        drop(items);
        if policy == Policy::UserPresence {
            self.asked.lock().unwrap().extend(reason);
            let prompt = self.prompt.lock().unwrap().take();
            if let Some((up, answered)) = prompt {
                up.send(()).unwrap();
                answered.recv().unwrap();
            }
        }
        Ok(WrapKey::take(&mut key))
    }
    fn forget(&self, sealed: &Sealed) -> Result<(), KeyStoreError> {
        self.items.lock().unwrap().remove(&sealed.item());
        Ok(())
    }
}

/// The engine makes its calls to the key store itself: the app gets no
/// `shell.keystore`.
#[test]
fn the_engine_uses_the_key_store_the_app_gave() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    let imported = shell.call("chrome", "vault.import", import());
    assert_eq!(imported["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.close(), End::Closed);
    {
        let items = keys.items.lock().unwrap();
        let policies: Vec<Policy> = items.values().map(|(policy, _)| *policy).collect();
        assert_eq!(policies, [Policy::UserPresence]);
    }
    let file = std::fs::read_to_string(root.path().join("identity/secrets.json")).unwrap();
    assert!(file.contains("ios-keychain"), "{file}");

    // Another start opens it with the key alone.
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    let unlocked = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(*keys.asked.lock().unwrap(), [Reason::QuickUnlock]);
    let status = shell.call("chrome", "quick_unlock.status", json!({}));
    assert_eq!(status["result"]["enabled"], true, "{status}");
    assert_eq!(shell.close(), End::Closed);
    // Once by each engine: none of its threads waits for it later.
    assert_eq!(keys.capabilities.load(Ordering::Relaxed), 2);

    // On a phone the item didn't come along to, it is gone, and nothing is
    // removed because of it.
    let elsewhere = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), elsewhere.stores());
    shell.hello();
    let refused = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert_eq!(
        refused["error"]["code"], "key_store_unavailable",
        "{refused}"
    );
    assert_eq!(refused["error"]["data"]["reason"], "not_found");
    assert_eq!(shell.close(), End::Closed);
    let after = std::fs::read_to_string(root.path().join("identity/secrets.json")).unwrap();
    assert_eq!(after, file);
}

/// A prompt can't be taken back. It outlives its engine, whose thread keeps
/// the profile until the user has answered: the next engine says so, and the
/// one after that starts locked.
#[test]
fn a_prompt_keeps_the_profile_until_it_is_answered() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    shell.call("chrome", "vault.import", import());
    shell.call("chrome", "vault.lock", json!({}));

    let (up, is_up) = mpsc::channel();
    let (answer, answered) = mpsc::channel();
    *keys.prompt.lock().unwrap() = Some((up, answered));
    shell.begin("chrome", "quick_unlock.unlock", json!({}));
    is_up.recv_timeout(READ_TIMEOUT).unwrap();
    assert_eq!(shell.close(), End::Closed);
    let next = Shell::over(root.path(), keys.stores());
    assert_eq!(next.ended(), End::LockHeld);

    // One that waits when the answer comes gets the profile.
    let mut shell = Shell::over(root.path(), keys.stores());
    answer.send(()).unwrap();
    shell.hello();
    let status = shell.call("chrome", "vault.status", json!({}));
    assert_eq!(status["result"]["unlocked"], false, "{status}");
    let unlocked = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.close(), End::Closed);
}

/// Without one, nothing is asked of the app either.
#[test]
fn an_engine_without_a_key_store_says_so() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::over(root.path(), Stores::none());
    shell.hello();
    let refused = shell.call("chrome", "vault.import", import());
    assert_eq!(
        refused["error"]["data"]["reason"], "unsupported",
        "{refused}"
    );
    let status = shell.call("chrome", "vault.status", json!({}));
    assert_eq!(status["result"]["exists"], false);
    assert_eq!(shell.close(), End::Closed);
}

/// Design 0019, "A phone's vault methods": nobody on a phone has the vault's
/// password, so what takes one is desktop's alone, and what stands in for
/// `vault.reconcile` is a phone's.
#[test]
fn each_host_has_its_own_vault_methods() {
    const DESKTOP: [(&str, &str); 9] = [
        ("chrome", "vault.unlock"),
        ("chrome", "vault.verify_password"),
        ("chrome", "vault.change_password"),
        ("chrome", "vault.delete"),
        ("chrome", "vault.export_mnemonic"),
        ("chrome", "vault.export_private_key"),
        ("shell", "vault.reconcile"),
        ("shell", "quick_unlock.enroll"),
        ("chrome", "quick_unlock.disable"),
    ];
    const PHONE: [(&str, &str); 1] = [("chrome", "vault.refresh")];
    let offers = |hello: &Value, name: &str| {
        let all = hello["result"]["capabilities"].as_array().unwrap();
        all.iter().any(|offered| offered == name)
    };
    let _alone = alone();
    let (root, data, locks) = dirs();
    let mut shell = Shell::open(root.path());
    let hello = shell.hello();
    shell.call("chrome", "vault.import", import());
    for (caller, method) in DESKTOP {
        let refused = shell.call(caller, method, unlock());
        assert_eq!(refused["error"]["code"], "unknown_method", "{method}");
        assert!(!offers(&hello, method), "{method}");
    }
    assert!(PHONE.iter().all(|(_, method)| offers(&hello, method)));
    assert_eq!(shell.close(), End::Closed);

    let mut process = spawn("serve", &data, &locks, &[]);
    let hello = process.hello();
    for (at, (_, method)) in PHONE.iter().enumerate() {
        let refused = process.call(2 + at as u64, method, json!({}));
        assert_eq!(refused["error"]["code"], "unknown_method", "{method}");
        assert!(!offers(&hello, method), "{method}");
    }
    assert!(DESKTOP.iter().all(|(_, method)| offers(&hello, method)));
}

/// `vault.refresh` (design 0019, "After an answer that never came"): a write
/// that committed and couldn't be finished is `storage`, over a new start
/// too, until it can be. `vault.status` keeps saying what the start read
/// until somebody asks again.
#[cfg(feature = "testhooks")]
#[test]
fn a_refresh_says_what_became_of_a_write() {
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    if !in_child(
        "a_refresh_says_what_became_of_a_write",
        &[("FREEDOM_CORED_TEST_GRANT_WRITE_FAIL", fails.as_os_str())],
    ) {
        return;
    }
    let fails =
        std::path::PathBuf::from(std::env::var_os("FREEDOM_CORED_TEST_GRANT_WRITE_FAIL").unwrap());
    let refresh = |shell: &mut Shell| shell.call("chrome", "vault.refresh", json!({}));
    let status = |shell: &mut Shell| shell.call("chrome", "vault.status", json!({}));
    let storage = |answer: &Value| assert_eq!(answer["error"]["code"], "storage", "{answer}");
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    let none = refresh(&mut shell);
    assert_eq!(none["result"]["exists"], false, "{none}");

    std::fs::write(&fails, "vault_meta_journal:vault-rename").unwrap();
    let imported = shell.call("chrome", "vault.import", import());
    assert_eq!(imported["result"]["durable"], false, "{imported}");
    storage(&refresh(&mut shell));
    storage(&status(&mut shell));
    assert_eq!(shell.close(), End::Closed);

    let mut shell = Shell::open(root.path());
    shell.hello();
    storage(&status(&mut shell));
    std::fs::write(&fails, "vault:refresh-flush").unwrap();
    storage(&status(&mut shell));
    // Finished now, but not sure to stay.
    storage(&refresh(&mut shell));
    std::fs::write(&fails, "").unwrap();
    storage(&status(&mut shell));
    let there = refresh(&mut shell);
    assert_eq!(there["result"]["exists"], true, "{there}");
    assert_eq!(there["result"]["unlocked"], false, "{there}");
    let said = status(&mut shell);
    assert_eq!(said["result"], there["result"]);
    let unlocked = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
    let there = refresh(&mut shell);
    assert_eq!(there["result"]["unlocked"], true, "{there}");
    assert_eq!(
        there["result"]["fingerprint"],
        said["result"]["fingerprint"]
    );
    assert_eq!(shell.close(), End::Closed);

    // One that is lost before it is finished leaves no wallet, on the disk
    // or in the engine.
    let (root, data, _) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    std::fs::write(&fails, "vault_meta_journal:vault-rename").unwrap();
    let imported = shell.call("chrome", "vault.import", import());
    assert_eq!(imported["result"]["durable"], false, "{imported}");
    std::fs::remove_file(data.join("identity-vault.json.freedom-new")).unwrap();
    std::fs::write(&fails, "").unwrap();
    let gone = refresh(&mut shell);
    assert_eq!(gone["result"]["exists"], false, "{gone}");
    assert_eq!(gone["result"]["unlocked"], false, "{gone}");
    assert_eq!(status(&mut shell)["result"], gone["result"]);
    assert_eq!(shell.close(), End::Closed);
}

#[test]
fn a_profile_moves_between_the_app_and_the_process() {
    let _alone = alone();
    let (root, data, locks) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    let created = shell.call(
        "chrome",
        "vault.create",
        json!({
            "password_b64": b64(PASSWORD), "words": 12,
            "quick_unlock": true, "user_knows_password": false,
        }),
    );
    let wallet = created["result"]["addresses"]["user_wallet"].clone();
    assert!(wallet.is_string(), "{created}");

    // Held by the app's engine: the process waits its 5 s, and gives up.
    let mut process = spawn("serve", &data, &locks, &[]);
    assert_eq!(process.exit_code(READ_TIMEOUT), 75);
    assert_eq!(shell.close(), End::Closed);

    // Free once it ended, its threads included.
    let mut process = spawn("serve", &data, &locks, &[]);
    process.hello();
    let unlocked = process.call(2, "vault.unlock", unlock());
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], wallet);

    // And the other way round.
    let held = Shell::open(root.path());
    assert_eq!(held.ended(), End::LockHeld);
    drop(process);
    let mut shell = Shell::open(root.path());
    shell.hello();
    assert_eq!(shell.close(), End::Closed);
}

#[test]
fn a_frame_that_breaks_the_protocol_ends_the_engine_and_not_the_app() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.call("chrome", "vault.import", import());
    for (kind, payload) in [
        (0x0f, &b"{}"[..]),
        (0x01, b"{"),
        (0x01, br#"{"type":"response","id":99,"result":{}}"#),
    ] {
        shell.engine.as_ref().unwrap().send(kind, payload).unwrap();
        assert_eq!(shell.ended(), End::Protocol, "{kind:#04x}");
        assert_eq!(
            shell.engine.as_ref().unwrap().send(0x01, b"{}"),
            Err(SendError::Ended)
        );
        // A new engine beside the ended one's handle, which starts locked.
        shell = Shell::open(root.path());
        shell.hello();
        let status = shell.call("chrome", "vault.status", json!({}));
        assert_eq!(status["result"]["unlocked"], false, "{status}");
    }
    assert_eq!(shell.close(), End::Closed);
}

#[test]
fn ended_while_a_password_is_being_checked_it_leaves_the_profile_usable() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.call("chrome", "vault.import", import());
    assert_eq!(shell.close(), End::Closed);
    for wait in [0, 5, 20, 60] {
        let mut shell = Shell::open(root.path());
        shell.hello();
        // Its thread may run on past the end. It keeps the gate, and the
        // next engine waits for it rather than failing.
        shell.begin("chrome", "quick_unlock.unlock", json!({}));
        std::thread::sleep(Duration::from_millis(wait));
        assert_eq!(shell.close(), End::Closed);
    }
    let mut shell = Shell::open(root.path());
    shell.hello();
    let unlocked = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.close(), End::Closed);
}

#[test]
fn a_process_runs_one_engine_at_a_time() {
    let _alone = alone();
    let (root, ..) = dirs();
    let (other, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    let (calls, _seen) = mpsc::channel();
    let app: Arc<dyn App> = Arc::new(Calls {
        calls: Mutex::new(calls),
        lines: Mutex::default(),
    });
    // A refusal takes nothing from the engine that runs: the next is
    // refused too, from any thread.
    for _ in 0..3 {
        let refused = Engine::open(profile(other.path()), Stores::none(), Arc::clone(&app));
        assert_eq!(refused.unwrap_err(), OpenError::Running);
    }
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let refused = Engine::open(profile(other.path()), Stores::none(), Arc::clone(&app));
                assert_eq!(refused.unwrap_err(), OpenError::Running);
            });
        }
    });
    assert!(!other.path().join("identity").exists());
    assert_eq!(shell.close(), End::Closed);

    let mut relative = profile(other.path());
    relative.freedom_root = "userData".into();
    let refused = Engine::open(relative, Stores::none(), Arc::clone(&app));
    assert_eq!(refused.unwrap_err(), OpenError::Directory);
    let mut dotted = profile(other.path());
    dotted.bee_root = Some(other.path().join("..").join("bee"));
    let refused = Engine::open(dotted, Stores::none(), app);
    assert_eq!(refused.unwrap_err(), OpenError::Directory);
    // Neither refusal kept the place.
    let mut shell = Shell::open(other.path());
    shell.hello();
    assert_eq!(shell.close(), End::Closed);
}

/// `host.lifecycle`, over the wire. When it locks: `src/vault.rs` and
/// fc-vault, on a clock they hold.
#[test]
fn the_app_says_when_it_leaves_and_comes_back() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.call("chrome", "vault.import", import());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let left = |ago: Duration| {
        let at = u64::try_from((now - ago).as_millis()).unwrap();
        json!({ "state": "background", "left_at_ms": at })
    };
    let active = json!({ "state": "active" });
    let say = |shell: &mut Shell, params: &Value| {
        let reply = shell.call("shell", "host.lifecycle", params.clone());
        assert_eq!(reply["result"], json!({}), "{params}");
        let status = shell.call("chrome", "vault.status", json!({}));
        status["result"]["unlocked"].as_bool().unwrap()
    };
    let leaves = left(Duration::ZERO);
    for params in [&leaves, &leaves, &active, &active] {
        assert!(say(&mut shell, params), "{params}");
    }
    // Suspended before the core took the word: it comes an hour late, with
    // what the app sent on its return right behind it.
    let hour = left(Duration::from_secs(60 * 60));
    let late = [
        shell.begin("shell", "host.lifecycle", hour.clone()),
        shell.begin("shell", "host.lifecycle", active.clone()),
        shell.begin("chrome", "vault.status", json!({})),
    ];
    let [_, _, status] = late.map(|id| shell.answer(id).unwrap());
    assert_eq!(status["result"]["unlocked"], false);
    // An unlock that ends too late is none.
    assert!(!say(&mut shell, &hour));
    let reply = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert_eq!(reply["error"]["code"], "vault_locked", "{reply}");
    assert!(!say(&mut shell, &active));
    let reply = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert!(reply["result"]["addresses"].is_object(), "{reply}");
    for params in [
        json!({}),
        json!({ "state": "suspended" }),
        json!({ "state": "background" }),
        json!({ "state": "background", "left_at_ms": -1 }),
        json!({ "state": "background", "left_at_ms": 1, "why": "" }),
        json!({ "state": "active", "left_at_ms": 1 }),
    ] {
        let reply = shell.call("shell", "host.lifecycle", params);
        assert_eq!(reply["error"]["code"], "invalid_argument", "{reply}");
    }
    let reply = shell.call("chrome", "host.lifecycle", json!({ "state": "active" }));
    assert_eq!(reply["error"]["code"], "forbidden", "{reply}");
    assert_eq!(shell.close(), End::Closed);
}

#[test]
fn dropping_the_handle_ends_the_engine() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    drop(shell.engine.take());
    assert_eq!(shell.ended(), End::Closed);
}

#[test]
fn a_shutdown_ends_it_too() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.begin("shell", "core.shutdown", json!({}));
    assert_eq!(shell.ended(), End::Closed);
}

/// The app's process keeps its core-file limit and its files: the engine
/// changes neither.
#[cfg(unix)]
#[test]
fn it_leaves_the_app_as_it_was() {
    use rustix::process::{Resource, getrlimit};
    let _alone = alone();
    let (root, ..) = dirs();
    let (other, ..) = dirs();
    let limit = |r| (getrlimit(r).current, getrlimit(r).maximum);
    let before = limit(Resource::Core);
    let mut shell = Shell::open(root.path());
    shell.hello();
    assert_eq!(limit(Resource::Core), before);
    std::fs::write(other.path().join("of the app"), b"x").unwrap();
    assert!(std::net::TcpListener::bind("127.0.0.1:0").is_ok());
    assert_eq!(shell.close(), End::Closed);
}

#[test]
fn log_lines_are_json_and_reach_the_app() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.call("chrome", "vault.import", import());
    let app = Arc::clone(&shell.app);
    assert_eq!(shell.close(), End::Closed);
    let lines = app.lines.lock().unwrap().clone();
    assert!(!lines.is_empty());
    for line in &lines {
        let line: Value = serde_json::from_str(line).unwrap();
        assert!(line["level"].is_string() && line["msg"].is_string());
    }
    assert!(lines.iter().any(|line| line.contains("gate taken")));
    let all = lines.concat();
    assert!(!all.contains("abandon") && !all.contains(&b64(PASSWORD)));
}

/// Frames keep coming while the app is slow to take them, and the app may
/// send from several threads.
#[test]
fn requests_from_several_threads_are_each_answered_once() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    let first = shell.id + 1;
    let count = 400;
    let engine = shell.engine.as_ref().unwrap();
    let next = Mutex::new(first);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    // IDs go up in the order sent (0001), so one lock
                    // covers both.
                    let mut next = next.lock().unwrap();
                    if *next >= first + count {
                        return;
                    }
                    let message = common::request(*next, "vault.status", json!({}));
                    let payload = serde_json::to_vec(&message).unwrap();
                    engine.send(0x01, &payload).unwrap();
                    *next += 1;
                }
            });
        }
    });
    let started = Instant::now();
    let mut answered = std::collections::BTreeSet::new();
    while answered.len() < usize::try_from(count).unwrap() {
        assert!(started.elapsed() < READ_TIMEOUT);
        if let Call::Frame(_, payload) = shell.calls.recv_timeout(READ_TIMEOUT).unwrap() {
            let message: Value = serde_json::from_slice(&payload).unwrap();
            if message["type"] == "response" {
                assert!(answered.insert(message["id"].as_u64().unwrap()));
            }
        }
    }
    assert_eq!(shell.close(), End::Closed);
}

/// An app that takes the engine from its shelf and closes it in the call
/// named, then opens the next one in [`App::ended`].
struct Closes {
    at: &'static str,
    engine: Mutex<Option<Engine>>,
    waited: Mutex<Vec<Option<End>>>,
    next: Mutex<Option<(Profile, Arc<Calls>)>>,
    opened: Mutex<Sender<(End, Engine)>>,
}

impl Closes {
    fn close(&self, at: &str) {
        if at == self.at
            && let Some(engine) = self.engine.lock().unwrap().take()
        {
            let end = engine.close();
            self.waited.lock().unwrap().push(end);
        }
    }
}

impl App for Closes {
    fn frame(&self, _kind: u8, _payload: &[u8]) {
        self.close("frame");
    }
    fn log(&self, line: &str) {
        // The first line may come before the test has the engine.
        if line.contains("core.hello") {
            self.close("log");
        }
    }
    fn ended(&self, end: End) {
        self.close("ended");
        if let Some((profile, app)) = self.next.lock().unwrap().take() {
            let engine = Engine::open(profile, Stores::none(), app).unwrap();
            let _ = self.opened.lock().unwrap().send((end, engine));
        }
    }
}

/// Closing the engine in any call it makes returns at once, since it waits
/// for that call; the end comes after, and the next engine can be opened in
/// it.
#[test]
fn it_can_be_closed_and_opened_in_its_own_calls() {
    let _alone = alone();
    for at in ["frame", "log", "ended"] {
        let (root, ..) = dirs();
        let (calls, ended) = mpsc::channel();
        let next = Arc::new(Calls {
            calls: Mutex::new(calls),
            lines: Mutex::default(),
        });
        let (opened, wait) = mpsc::channel();
        let app = Arc::new(Closes {
            at,
            engine: Mutex::default(),
            waited: Mutex::default(),
            next: Mutex::new(Some((profile(root.path()), next))),
            opened: Mutex::new(opened),
        });
        let engine = Engine::open(
            profile(root.path()),
            Stores::none(),
            Arc::clone(&app) as Arc<dyn App>,
        )
        .unwrap();
        let hello = json!({
            "type": "request", "id": 1, "method": "core.hello", "context": { "caller": "shell" },
            "params": {
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["fragment", "stream"],
                "grant_root": root.path().join("userData"), "grant_moved": [], "store_moved": [],
            },
        });
        {
            let mut shelf = app.engine.lock().unwrap();
            engine
                .send(0x01, &serde_json::to_vec(&hello).unwrap())
                .unwrap();
            if at == "ended" {
                engine.stop();
            }
            *shelf = Some(engine);
        }
        let (end, engine) = wait.recv_timeout(READ_TIMEOUT).unwrap();
        assert_eq!(end, End::Closed, "{at}");
        assert_eq!(*app.waited.lock().unwrap(), [None], "{at}");
        assert_eq!(engine.close(), Some(End::Closed), "{at}");
        assert!(matches!(
            ended.recv_timeout(READ_TIMEOUT).unwrap(),
            Call::Ended(End::Closed)
        ));
    }
}

/// An app that takes no frame until it is let go, with the thread that
/// sends stuck on a full queue: `stop` lets that thread go at once, and the
/// engine ends when the app's call returns.
#[cfg(feature = "testhooks")]
#[test]
fn stop_lets_a_sender_go() {
    const WAITS: &str = "FREEDOM_CORED_TEST_SEND_WAITS";
    let dir = tempfile::tempdir().unwrap();
    let waits = dir.path().join("waits");
    if !in_child("stop_lets_a_sender_go", &[(WAITS, waits.as_os_str())]) {
        return;
    }
    let waits = std::path::PathBuf::from(std::env::var_os(WAITS).unwrap());
    struct Stuck {
        called: Mutex<Sender<()>>,
        go: Mutex<Receiver<()>>,
        ended: Mutex<Sender<End>>,
    }
    impl App for Stuck {
        fn frame(&self, _kind: u8, _payload: &[u8]) {
            let _ = self.called.lock().unwrap().send(());
            let _ = self.go.lock().unwrap().recv();
        }
        fn log(&self, _line: &str) {}
        fn ended(&self, end: End) {
            let _ = self.ended.lock().unwrap().send(end);
        }
    }
    let _alone = alone();
    let (root, ..) = dirs();
    let (go, wait) = mpsc::channel();
    let (said, ended) = mpsc::channel();
    let (call, called) = mpsc::channel();
    let app = Arc::new(Stuck {
        called: Mutex::new(call),
        go: Mutex::new(wait),
        ended: Mutex::new(said),
    });
    let engine = Engine::open(profile(root.path()), Stores::none(), app).unwrap();
    let hello = json!({
        "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
        "frames": ["fragment", "stream"], "grant_root": root.path().join("userData"),
        "grant_moved": [], "store_moved": [],
    });
    let hello = common::shell_request(1, "core.hello", hello);
    engine
        .send(0x01, &serde_json::to_vec(&hello).unwrap())
        .unwrap();
    // In the call with the hello's answer from here on: every frame made
    // waits behind it.
    called.recv_timeout(READ_TIMEOUT).unwrap();
    std::thread::scope(|scope| {
        let (done, stopped) = mpsc::channel();
        let sender = &engine;
        scope.spawn(move || {
            // The answers that fit the writer's share, then requests large
            // enough to use up the reader's.
            let pad = "x".repeat(512 * 1024);
            for id in 2.. {
                let pad = if id > 300 { &pad } else { "" };
                let message = common::request(id, "vault.status", json!({ "pad": pad }));
                if let Err(error) = sender.send(0x01, &serde_json::to_vec(&message).unwrap()) {
                    let _ = done.send(error);
                    return;
                }
            }
        });
        wait_for("a sender that waits", || waits.exists());
        assert!(stopped.try_recv().is_err());
        engine.stop();
        let let_go = stopped.recv_timeout(READ_TIMEOUT);
        if let_go.is_err() {
            // Let the engine end, which wakes it, or this never returns.
            let _ = go.send(());
        }
        assert_eq!(let_go, Ok(SendError::Ended));
    });
    assert!(ended.recv_timeout(Duration::from_millis(100)).is_err());
    drop(go);
    assert_eq!(ended.recv_timeout(READ_TIMEOUT).unwrap(), End::Closed);
    assert_eq!(engine.close(), Some(End::Closed));
}

/// Large replies over the app's calls: fragments, one credit each way, and
/// whole frames between them.
#[cfg(feature = "testhooks")]
#[test]
fn a_large_reply_comes_in_fragments() {
    let on = std::ffi::OsStr::new("1");
    if !in_child(
        "a_large_reply_comes_in_fragments",
        &[("FREEDOM_CORED_TEST_METHODS", on)],
    ) {
        return;
    }
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    let first = shell.begin("chrome", "test.large", json!({ "bytes": 3 << 20 }));
    let second = shell.begin("chrome", "test.large", json!({ "bytes": 2 << 20 }));
    // Whole, and made after the second: once it is here, the second waits
    // for nothing but the credit.
    let small = shell.begin("chrome", "test.large", json!({ "bytes": 10 }));
    let mut answered = false;
    for id in [first, second] {
        let mut parts: Option<Vec<u8>> = None;
        let mut whole = false;
        while !whole || !answered {
            match shell.calls.recv_timeout(READ_TIMEOUT).unwrap() {
                Call::Frame(0x01, payload) => {
                    let message: Value = serde_json::from_slice(&payload).unwrap();
                    answered |= message["id"] == small;
                }
                Call::Frame(0x12, payload) => {
                    let begin: Value = serde_json::from_slice(&payload).unwrap();
                    // The second only once the credit is back.
                    assert_eq!(begin["id"], id);
                    assert!(parts.replace(Vec::new()).is_none());
                }
                Call::Frame(0x10, payload) => parts.as_mut().unwrap().extend(payload),
                Call::Frame(0x11, payload) => {
                    parts.as_mut().unwrap().extend(payload);
                    whole = true;
                }
                Call::Frame(kind, _) => panic!("{kind:#04x}"),
                Call::Ended(end) => panic!("{end:?}"),
            }
        }
        let message: Value = serde_json::from_slice(&parts.unwrap()).unwrap();
        assert_eq!(message["id"], id);
        shell.engine.as_ref().unwrap().send(0x13, b"").unwrap();
    }
    assert_eq!(shell.close(), End::Closed);
}

/// A job past its commit point outlives its engine, and keeps the profile to
/// itself until it is done: the next engine is refused, and then finds what
/// the job wrote.
#[cfg(feature = "testhooks")]
#[test]
fn a_committed_job_keeps_the_gate_past_the_end() {
    let hold = tempfile::tempdir().unwrap();
    let release = hold.path().join("release");
    let claimed = hold.path().join("claimed");
    if !in_child(
        "a_committed_job_keeps_the_gate_past_the_end",
        &[
            ("FREEDOM_CORED_TEST_COMMIT_HOLD_ON", release.as_os_str()),
            ("FREEDOM_CORED_TEST_COMMIT_MARKER", claimed.as_os_str()),
        ],
    ) {
        return;
    }
    let file = |name: &str| std::path::PathBuf::from(std::env::var_os(name).unwrap());
    let release = file("FREEDOM_CORED_TEST_COMMIT_HOLD_ON");
    let claimed = file("FREEDOM_CORED_TEST_COMMIT_MARKER");
    let (root, data, locks) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.begin("chrome", "vault.import", import());
    wait_for("the commit", || claimed.exists());
    // The engine's 2 s for it pass, and it ends.
    assert_eq!(shell.close(), End::Closed);
    let refused = Shell::open(root.path());
    assert_eq!(refused.ended(), End::LockHeld);
    let mut process = spawn("serve", &data, &locks, &[]);
    assert_eq!(process.exit_code(READ_TIMEOUT), 75);

    std::fs::write(&release, b"").unwrap();
    let mut shell = open_when_free(root.path());
    let unlocked = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.close(), End::Closed);
    let mut process = spawn("serve", &data, &locks, &[]);
    process.hello();
    let unlocked = process.call(2, "vault.unlock", unlock());
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
}

/// A panic on the loop's thread ends the engine and nothing else: the job
/// that hadn't committed never does, every thread lets go of the app, and a
/// new engine works.
#[cfg(feature = "testhooks")]
#[test]
fn a_panic_ends_the_engine_and_not_the_app() {
    let on = std::ffi::OsStr::new("1");
    let hold = tempfile::tempdir().unwrap();
    let release = hold.path().join("job");
    if !in_child(
        "a_panic_ends_the_engine_and_not_the_app",
        &[
            ("FREEDOM_CORED_TEST_METHODS", on),
            ("FREEDOM_CORED_TEST_JOB_HOLD", release.as_os_str()),
        ],
    ) {
        return;
    }
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.begin("chrome", "vault.import", import());
    let release =
        std::path::PathBuf::from(std::env::var_os("FREEDOM_CORED_TEST_JOB_HOLD").unwrap());
    wait_for("the job", || release.with_extension("held").exists());
    shell.begin("shell", "test.panic", json!({}));
    assert_eq!(shell.ended(), End::Internal);
    assert_eq!(shell.engine.take().unwrap().close(), Some(End::Internal));
    let app = Arc::downgrade(&shell.app);
    drop(shell);
    // The job goes on, after the engine that revoked it.
    std::fs::write(&release, b"").unwrap();

    let mut shell = open_when_free(root.path());
    let status = shell.call("chrome", "vault.status", json!({}));
    assert_eq!(status["result"]["exists"], false, "{status}");
    wait_for("the app let go", || app.strong_count() == 0);
    let imported = shell.call("chrome", "vault.import", import());
    assert_eq!(imported["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.close(), End::Closed);
}

/// A thread that can't be started ends the engine as well, and leaves none
/// of the others behind.
#[cfg(feature = "testhooks")]
#[test]
fn a_thread_that_does_not_start_ends_it() {
    let on = std::ffi::OsStr::new("1");
    if !in_child(
        "a_thread_that_does_not_start_ends_it",
        &[("FREEDOM_CORED_TEST_START_FAILS", on)],
    ) {
        return;
    }
    let (root, ..) = dirs();
    let shell = Shell::open(root.path());
    assert_eq!(shell.ended(), End::Internal);
    let app = Arc::downgrade(&shell.app);
    drop(shell);
    wait_for("the app let go", || app.strong_count() == 0);
}

/// A panic in the app's own `frame` ends the engine: as an error while it
/// runs, and as what it was asked for once it is on its way out, since the
/// first reason stands.
#[test]
fn a_panic_in_a_frame_ends_the_engine() {
    struct Panics {
        at: &'static str,
        panics: Mutex<Sender<()>>,
        ended: Mutex<Sender<End>>,
        seen: Mutex<Sender<()>>,
    }
    impl App for Panics {
        fn frame(&self, _kind: u8, payload: &[u8]) {
            let text = String::from_utf8_lossy(payload);
            if text.contains(self.at) {
                let _ = self.panics.lock().unwrap().send(());
                panic!("the app's own");
            }
            if text.contains(r#""type":"response""#) {
                let _ = self.seen.lock().unwrap().send(());
            }
        }
        fn log(&self, _line: &str) {}
        fn ended(&self, end: End) {
            let _ = self.ended.lock().unwrap().send(end);
        }
    }
    let _alone = alone();
    for (at, expected) in [
        (r#""protocol""#, End::Internal),
        ("vault.locked", End::Closed),
    ] {
        let (root, ..) = dirs();
        let (ended, end) = mpsc::channel();
        let (seen, answered) = mpsc::channel();
        let (panics, panicked) = mpsc::channel();
        let app = Arc::new(Panics {
            at,
            panics: Mutex::new(panics),
            ended: Mutex::new(ended),
            seen: Mutex::new(seen),
        });
        let held = Arc::downgrade(&app);
        let engine = Engine::open(profile(root.path()), PHONE.stores(), app).unwrap();
        let hello = json!({
            "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
            "frames": ["fragment", "stream"], "grant_root": root.path().join("userData"),
            "grant_moved": [], "store_moved": ["vault_meta"],
        });
        let hello = common::shell_request(1, "core.hello", hello);
        engine
            .send(0x01, &serde_json::to_vec(&hello).unwrap())
            .unwrap();
        if expected == End::Closed {
            answered.recv_timeout(READ_TIMEOUT).unwrap();
            let import = common::request(2, "vault.import", import());
            engine
                .send(0x01, &serde_json::to_vec(&import).unwrap())
                .unwrap();
            answered.recv_timeout(READ_TIMEOUT).unwrap();
            engine.stop();
        }
        assert_eq!(end.recv_timeout(READ_TIMEOUT).unwrap(), expected, "{at}");
        assert_eq!(engine.close(), Some(expected), "{at}");
        assert!(panicked.try_recv().is_ok(), "{at}: no such frame");
        wait_for("the app let go", || held.strong_count() == 0);
    }
}
