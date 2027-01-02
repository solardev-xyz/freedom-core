//! The engine in an app's process (design 0018, `src/embed.rs`): the real
//! engine on this test's own threads, and beside it `freedom-cored` as a
//! process, over the same profile.
//!
//! Design 0022's tests of payments run again on desktop (design 0025,
//! DSK-1): `freedom-cored serve` in the engine's place, under a desktop hello
//! that takes `sends`, with the test as main ([`on_desktop`]).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "embed/accounts.rs"]
mod accounts;
#[cfg(feature = "testhooks")]
#[allow(dead_code)]
#[path = "../../fc-sends/tests/chain/mod.rs"]
mod chain;
mod common;
#[path = "embed/copies.rs"]
mod copies;
// A desktop core takes `sends` only in a build with the test hooks, until
// DSK-6 (design 0025).
#[cfg(feature = "testhooks")]
#[path = "embed/desktop_discard.rs"]
mod desktop_discard;
#[cfg(feature = "testhooks")]
#[path = "embed/desktop_sends.rs"]
mod desktop_sends;
/// fc-ledger's scripted device and its vector loaders, for a Ledger's
/// payments (design 0025, DSK-4).
#[cfg(feature = "testhooks")]
#[path = "../../fc-ledger/tests/common/mod.rs"]
mod device;
#[cfg(feature = "testhooks")]
#[path = "embed/follow.rs"]
mod follow;
#[cfg(feature = "testhooks")]
#[path = "embed/ledger_sends.rs"]
mod ledger_sends;
#[path = "embed/nodes.rs"]
mod nodes;
#[path = "embed/old_app.rs"]
mod old_app;
#[path = "embed/old_histories.rs"]
mod old_histories;
#[path = "embed/old_sites.rs"]
mod old_sites;
#[path = "embed/old_wallet.rs"]
mod old_wallet;
#[path = "embed/page_sends.rs"]
mod page_sends;
#[cfg(feature = "testhooks")]
#[path = "embed/private_payments.rs"]
mod private_payments;
#[path = "embed/remote.rs"]
mod remote;
#[cfg(feature = "testhooks")]
#[path = "embed/safe_sends.rs"]
mod safe_sends;
#[path = "embed/sends.rs"]
mod sends;

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead as _, Read as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use fc_keystore::{
    Backend, Capabilities, ItemId, KeyStore, KeyStoreError, Label, Policy, Reason, Sealed,
    UnavailableReason, WrapKey,
};
use freedom_cored::embed::{App, End, Engine, OpenError, Profile, SendError, Stores};
use serde_json::{Value, json};

use common::{ABANDON_MNEMONIC, READ_TIMEOUT, dirs, spawn};

/// `userWallets[0]` of abandon-12 in vectors/keys.json.
const WALLET: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";

/// One engine at a time in a process, so one test at a time.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    /// This test runs on desktop ([`on_desktop`]).
    static DESKTOP: Cell<bool> = const { Cell::new(false) };
    /// Main's hello there leaves `sends` out ([`on_desktop_unswitched`]).
    static UNSWITCHED: Cell<bool> = const { Cell::new(false) };
}

/// Set in the process [`in_child`] starts for a test on desktop.
const DESKTOP_CHILD: &str = "FREEDOM_EMBED_TEST_DESKTOP";

/// Whether this test plays main to `freedom-cored serve`, under a desktop
/// hello that takes `sends` (design 0025, DSK-1), rather than the app to the
/// engine.
fn desktop() -> bool {
    DESKTOP.with(Cell::get) || std::env::var_os(DESKTOP_CHILD).is_some()
}

/// Runs `test` on desktop: design 0022's test of a payment, under design
/// 0025's switch.
#[cfg(feature = "testhooks")]
fn on_desktop(test: fn()) {
    DESKTOP.with(|desktop| desktop.set(true));
    test();
}

/// Runs `test` on desktop under a main that doesn't declare `sends` (design
/// 0025, "The switch"): everything as before the design, the records moved
/// all the same.
#[cfg(feature = "testhooks")]
fn on_desktop_unswitched(test: fn()) {
    UNSWITCHED.with(|unswitched| unswitched.set(true));
    on_desktop(test);
}

/// Whether main's desktop hello declares `sends`.
fn declares_sends() -> bool {
    !UNSWITCHED.with(Cell::get)
}

/// What desktop's main unlocks its vault with.
const PASSWORD: &str = "testpass1";

enum Call {
    Frame(u8, Vec<u8>),
    Ended(End),
}

struct Calls {
    calls: Mutex<Sender<Call>>,
    lines: Mutex<Vec<String>>,
    /// Every frame there was.
    frames: Mutex<Vec<Vec<u8>>>,
}

impl App for Calls {
    fn frame(&self, kind: u8, payload: &[u8]) {
        self.frames.lock().unwrap().push(payload.to_vec());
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

/// The app's side of one engine, or main's of one desktop core.
struct Shell {
    engine: Option<Engine>,
    /// On desktop, `freedom-cored serve` in the engine's place: its frames
    /// come on `calls`, as the engine's do.
    process: Option<Serving>,
    app: Arc<Calls>,
    calls: Receiver<Call>,
    root: std::path::PathBuf,
    id: u64,
    /// What its hello says about the app before this core.
    old_app: bool,
    /// The stores its hello hands over, beside the two every app does, and
    /// the permission files.
    moved: Vec<&'static str>,
    grants: Vec<&'static str>,
    /// Main's Safe runs on the core: its desktop hello declares SAFE-3's
    /// `safe3` (design 0016, C1).
    safe3: bool,
}

/// `freedom-cored serve` over a test's profile, as main runs it.
struct Serving {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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
            frames: Mutex::default(),
        });
        let (engine, process) = match desktop() {
            false => {
                let app = Arc::clone(&app) as Arc<dyn App>;
                (
                    Some(Engine::open(profile(root), stores, app).unwrap()),
                    None,
                )
            }
            true => (None, Some(Shell::serve(root, &app))),
        };
        Shell {
            engine,
            process,
            app,
            calls,
            root: root.to_owned(),
            id: 0,
            old_app: false,
            moved: Vec::new(),
            grants: vec!["dapp"],
            safe3: false,
        }
    }

    /// `freedom-cored serve` over `root`'s profile, at its places in an app's
    /// ([`profile`]): each frame it writes goes to `app` as the engine's
    /// would, then its end.
    fn serve(root: &Path, app: &Arc<Calls>) -> Serving {
        for dir in ["identity", "userData"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let mut command = std::process::Command::new(common::BIN);
        command
            .arg("serve")
            .arg("--data-dir")
            .arg(root.join("identity"))
            .arg("--lock-dir")
            .arg(root.join("locks"))
            .arg("--grant-root")
            .arg(root.join("userData"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = {
            let _spawning = common::spawning();
            command.spawn().unwrap()
        };
        let stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let frames = Arc::clone(app);
        std::thread::spawn(move || {
            let mut header = [0u8; 5];
            while stdout.read_exact(&mut header).is_ok() {
                let length = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
                let Some(length) = (length as usize).checked_sub(1) else {
                    break;
                };
                let mut payload = vec![0u8; length];
                if stdout.read_exact(&mut payload).is_err() {
                    break;
                }
                frames.frame(header[4], &payload);
            }
            frames.ended(End::Closed);
        });
        let lines = Arc::clone(app);
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stderr).lines() {
                let Ok(line) = line else { return };
                lines.log(&line);
            }
        });
        Serving { child, stdin }
    }

    fn send(&self, message: &Value) {
        self.send_text(&serde_json::to_string(message).unwrap());
    }

    /// A message as its text, which may say what no `Value` holds: a
    /// member twice, say.
    fn send_text(&self, message: &str) {
        let payload = message.as_bytes();
        if let Some(process) = &self.process {
            let frame = common::raw_frame(0x01, payload);
            (&process.stdin).write_all(&frame).unwrap();
            return;
        }
        self.engine.as_ref().unwrap().send(0x01, payload).unwrap();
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
        let mut stores = vec!["vault_meta", "rpc_api_keys"];
        stores.extend(&self.moved);
        // Main's, as it will be from DSK-7: it sends every payment through
        // the core.
        if desktop() {
            let mut hello = json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["stream"], "grant_root": root, "grant_moved": self.grants,
                "store_moved": stores,
            });
            if declares_sends() {
                hello["sends"] = json!(true);
            }
            if self.safe3 {
                hello["safe3"] = json!(true);
            }
            return self.begin("shell", "core.hello", hello);
        }
        self.begin(
            "shell",
            "core.hello",
            json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["fragment", "stream"],
                "grant_root": root, "grant_moved": self.grants,
                "swarm_dir": self.root.join("swarm"),
                "store_moved": stores, "old_app": self.old_app,
            }),
        )
    }

    fn hello(&mut self) -> Value {
        self.waits_for_hello()
            .unwrap_or_else(|| panic!("ended before the hello"))
    }

    fn waits_for_hello(&mut self) -> Option<Value> {
        let id = self.begin_hello();
        let reply = self.answer(id)?;
        assert!(reply["result"].is_object(), "{reply}");
        // A desktop's core takes `sends` only where main declares it, with
        // both records (design 0025, "The switch").
        if desktop() {
            let records = ["intents", "payments"]
                .iter()
                .all(|store| self.moved.contains(store));
            let echoed = reply["result"].get("sends").cloned();
            let takes = records && declares_sends();
            assert_eq!(echoed, takes.then(|| json!(true)), "{reply}");
        }
        Some(reply)
    }

    /// The `chrome` calls most tests make.
    fn chrome(&mut self, method: &str, params: Value) -> Value {
        self.call("chrome", method, params)
    }

    fn opens(&mut self) -> Value {
        if desktop() {
            let password = json!({ "password_b64": b64(PASSWORD) });
            return self.chrome("vault.unlock", password);
        }
        self.chrome("quick_unlock.unlock", json!({}))
    }

    fn status(&mut self) -> Value {
        self.chrome("vault.status", json!({}))["result"].clone()
    }

    /// Waits until no key is left, nor a record of one: a thread of the
    /// engine's own removes them once the answer is out.
    fn keeps_no_key(&self, keys: &Memory) {
        wait_for("the end of the key", || {
            let secrets = self.file("secrets.json").unwrap_or_default();
            keys.policies().is_empty() && !secrets.contains("ios-keychain")
        });
    }

    fn file(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join("identity").join(name)).ok()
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
        if self.process.is_some() {
            return self.shuts_down();
        }
        let end = self.engine.take().unwrap().close().unwrap();
        assert_eq!(self.ended(), end);
        // Nothing after the end.
        assert!(self.calls.try_recv().is_err());
        end
    }

    /// Main ends desktop's core: `core.shutdown`, its answer and its exit.
    fn shuts_down(mut self) -> End {
        let id = self.begin("shell", "core.shutdown", json!({}));
        let answer = self.answer(id);
        assert!(answer.is_some_and(|answer| answer["result"].is_object()));
        let end = self.ended();
        let mut process = self.process.take().unwrap();
        let status = process.child.wait().unwrap();
        let lines = self.app.lines.lock().unwrap().join("\n");
        assert!(status.success(), "{status}: {lines}");
        assert!(self.calls.try_recv().is_err());
        end
    }

    /// Desktop's core is killed where it stands, as main's watchdog or the
    /// OS may.
    #[cfg(feature = "testhooks")]
    fn killed(mut self) {
        let mut process = self.process.take().unwrap();
        process.child.kill().unwrap();
        process.child.wait().unwrap();
        assert_eq!(self.ended(), End::Closed);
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
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    if desktop() {
        child.env(DESKTOP_CHILD, "1");
    }
    let output = child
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

/// What a test's clock says from now on. The engine reads the file whenever it
/// likes, and one that is empty for a moment is today's date to it.
#[cfg(feature = "testhooks")]
fn set_clock(clock: impl AsRef<Path>, at: u64) {
    let clock = clock.as_ref();
    let next = clock.with_extension("next");
    std::fs::write(&next, at.to_string()).unwrap();
    std::fs::rename(&next, clock).unwrap();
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

/// Whether an address or anything longer is in it. A folder's random name may
/// have an `0x` as well.
fn has_an_address(line: &str) -> bool {
    line.match_indices("0x").any(|(at, _)| {
        let digits = line[at + 2..].bytes().take(40);
        digits.filter(u8::is_ascii_hexdigit).count() == 40
    })
}

fn b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

/// `vault.import` and `vault.create` on a phone (design 0019), and on
/// desktop, under a password, in a test that runs there.
fn import() -> Value {
    if desktop() {
        return json!({
            "mnemonic_b64": b64(ABANDON_MNEMONIC), "password_b64": b64(PASSWORD),
            "user_knows_password": true,
        });
    }
    json!({ "mnemonic_b64": b64(ABANDON_MNEMONIC), "policy": "user_presence", "copy": false })
}

fn create() -> Value {
    json!({ "words": 12, "policy": "user_presence", "copy": false })
}

fn code(answer: &Value) -> &str {
    answer["error"]["code"].as_str().unwrap_or("none")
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
    /// The next look for a key that asks for nobody: the same.
    slow: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    /// How the next ones end, if not with the key.
    ends: Mutex<VecDeque<Ends>>,
    /// It says that it keeps what it is given, and doesn't.
    loses: AtomicBool,
    /// The phone is locked.
    locked: AtomicBool,
    /// How often it won't find a key that asks for nobody.
    misses: AtomicUsize,
    /// How often it finds one before that.
    finds: AtomicUsize,
    /// How often an engine asked what it can do.
    capabilities: AtomicUsize,
    /// Where the items are kept over the end of the process.
    file: Option<std::path::PathBuf>,
    copies: Arc<copies::Copies>,
    old_app: Arc<old_wallet::OldApp>,
}

/// The policies of a wallet's key and of the one its nodes' keys are under.
fn beside_the_nodes(wallets: Policy) -> Vec<Policy> {
    match wallets {
        Policy::Unattended => vec![Policy::Unattended],
        Policy::UserPresence => vec![Policy::Unattended, Policy::UserPresence],
    }
}

/// Each item has a key of its own, which another process finds too.
fn key_of(item: ItemId) -> [u8; 32] {
    let mut key = [0; 32];
    key[..16].copy_from_slice(item.as_bytes());
    key[16..].copy_from_slice(item.as_bytes());
    key
}

enum Ends {
    With(KeyStoreError),
    WithAnotherKey,
}

impl Memory {
    /// The keys that are kept in `file`, by whichever process.
    #[cfg(feature = "testhooks")]
    fn on(file: &Path) -> Arc<Memory> {
        let text = std::fs::read_to_string(file).unwrap_or("[]".into());
        let kept: Vec<(String, String)> = serde_json::from_str(&text).unwrap();
        let items = kept.into_iter().map(|(item, policy)| {
            let item = ItemId::parse(&item).unwrap();
            (item, (Policy::parse(&policy).unwrap(), key_of(item)))
        });
        Arc::new(Memory {
            items: Mutex::new(items.collect()),
            file: Some(file.to_owned()),
            ..Memory::default()
        })
    }

    fn keep(&self, items: &BTreeMap<ItemId, (Policy, [u8; 32])>) {
        if let Some(file) = &self.file {
            let kept: Vec<_> = items
                .iter()
                .map(|(item, (policy, _))| (item.hex(), policy.name()))
                .collect();
            // Whole or not at all: a test may end this process meanwhile.
            let new = file.with_extension("new");
            std::fs::write(&new, serde_json::to_vec(&kept).unwrap()).unwrap();
            std::fs::rename(new, file).unwrap();
        }
    }

    /// A prompt that says when it is up and waits for the answer.
    fn holds(&self) -> (Receiver<()>, Sender<()>) {
        Memory::held(&self.prompt)
    }

    fn held(at: &Mutex<Option<(Sender<()>, Receiver<()>)>>) -> (Receiver<()>, Sender<()>) {
        let (up, is_up) = mpsc::channel();
        let (answer, answered) = mpsc::channel();
        *at.lock().unwrap() = Some((up, answered));
        (is_up, answer)
    }

    fn ends(&self, ends: Ends) {
        self.ends.lock().unwrap().push_back(ends);
    }

    fn policies(&self) -> Vec<Policy> {
        let items = self.items.lock().unwrap();
        let mut policies: Vec<Policy> = items.values().map(|(policy, _)| *policy).collect();
        policies.sort_by_key(|policy| policy.name());
        policies
    }

    fn times_asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    fn stores(self: &Arc<Memory>) -> Stores {
        Stores {
            keys: Arc::clone(self) as _,
            copies: Arc::clone(&self.copies) as _,
            old_app: Arc::clone(&self.old_app) as _,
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
        let mut key = key_of(label.item());
        if !self.loses.load(Ordering::Relaxed) {
            items.insert(label.item(), (policy, key));
            self.keep(&items);
        }
        let sealed = Sealed::new(Backend::IosKeychain, policy, label.item(), None).unwrap();
        Ok((WrapKey::take(&mut key), sealed))
    }
    fn open(&self, sealed: &Sealed, reason: Option<Reason>) -> Result<WrapKey, KeyStoreError> {
        if self.locked.load(Ordering::Relaxed) {
            let locked = UnavailableReason::new("locked");
            return Err(KeyStoreError::Unavailable(locked));
        }
        let one_of = |left: &AtomicUsize| {
            let one = |left: usize| left.checked_sub(1);
            left.try_update(Ordering::Relaxed, Ordering::Relaxed, one)
                .is_ok()
        };
        if sealed.policy() == Policy::Unattended && !one_of(&self.finds) && one_of(&self.misses) {
            return Err(KeyStoreError::NotFound);
        }
        let items = self.items.lock().unwrap();
        let (policy, mut key) = *items.get(&sealed.item()).ok_or(KeyStoreError::NotFound)?;
        assert_eq!(policy, sealed.policy());
        drop(items);
        if policy == Policy::Unattended {
            let slow = self.slow.lock().unwrap().take();
            if let Some((up, answered)) = slow {
                up.send(()).unwrap();
                answered.recv().unwrap();
            }
        }
        if policy == Policy::UserPresence {
            self.asked.lock().unwrap().extend(reason);
            let prompt = self.prompt.lock().unwrap().take();
            if let Some((up, answered)) = prompt {
                up.send(()).unwrap();
                answered.recv().unwrap();
            }
            match self.ends.lock().unwrap().pop_front() {
                Some(Ends::With(error)) => return Err(error),
                Some(Ends::WithAnotherKey) => key = [0; 32],
                None => {}
            }
        }
        Ok(WrapKey::take(&mut key))
    }
    fn forget(&self, sealed: &Sealed) -> Result<(), KeyStoreError> {
        let mut items = self.items.lock().unwrap();
        items.remove(&sealed.item());
        self.keep(&items);
        Ok(())
    }
}

#[test]
fn no_private_fixture_without_the_test_switch() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    let response = shell.chrome("test.private_payment", json!({"action":"enroll"}));
    assert_eq!(code(&response), "unknown_method");
    assert_eq!(shell.close(), End::Closed);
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
    assert_eq!(keys.policies(), beside_the_nodes(Policy::UserPresence));
    let file = std::fs::read_to_string(root.path().join("identity/secrets.json")).unwrap();
    assert!(file.contains("ios-keychain"), "{file}");

    // Another start opens it with the key alone.
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    let unlocked = shell.call("chrome", "quick_unlock.unlock", json!({}));
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(*keys.asked.lock().unwrap(), [Reason::QuickUnlock; 2]);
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

    let (is_up, answer) = keys.holds();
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
    const DESKTOP: [(&str, &str); 15] = [
        ("chrome", "vault.unlock"),
        ("chrome", "vault.verify_password"),
        ("chrome", "vault.change_password"),
        ("chrome", "vault.delete"),
        ("chrome", "vault.export_mnemonic"),
        ("chrome", "vault.export_private_key"),
        ("shell", "vault.reconcile"),
        ("shell", "quick_unlock.enroll"),
        ("chrome", "quick_unlock.disable"),
        ("chrome", "nodes.write_identity"),
        ("shell", "nodes.op_status"),
        ("shell", "nodes.seal_radicle_key"),
        ("shell", "nodes.bee_handoff"),
        ("shell", "nodes.bee_handoff_done"),
        ("shell", "nodes.adopt_bee_password"),
    ];
    const PHONE: [&str; 8] = [
        "vault.refresh",
        "vault.recover",
        "vault.discard",
        "quick_unlock.delete",
        "wallet_copy.list",
        "wallet_copy.make",
        "wallet_copy.delete",
        "nodes.identities",
    ];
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
        let refused = shell.call(caller, method, json!({ "password_b64": b64("password") }));
        assert_eq!(refused["error"]["code"], "unknown_method", "{method}");
        assert!(!offers(&hello, method), "{method}");
    }
    assert!(PHONE.iter().all(|method| offers(&hello, method)));
    assert_eq!(shell.close(), End::Closed);

    let mut process = spawn("serve", &data, &locks, &[]);
    let hello = process.hello();
    for (id, method) in (2..).zip(PHONE) {
        let refused = process.call(id, method, json!({}));
        assert_eq!(refused["error"]["code"], "unknown_method", "{method}");
        assert!(!offers(&hello, method), "{method}");
    }
    assert!(DESKTOP.iter().all(|(_, method)| offers(&hello, method)));
    // And a phone's form of a method both have.
    for (id, method, params) in [
        (20, "vault.create", create()),
        (21, "vault.import", import()),
    ] {
        let refused = process.call(id, method, params);
        assert_eq!(refused["error"]["code"], "invalid_argument", "{refused}");
    }
}

/// Design 0019, "Making a wallet": the answer has the addresses and never
/// the words, the key is under the policy asked for and was read once, and the
/// metadata names its vault. A wallet that is there is never written over.
#[test]
fn a_phone_makes_a_wallet_and_answers_its_addresses() {
    let _alone = alone();
    for (policy, name, asked) in [
        (Policy::UserPresence, "user_presence", 1),
        (Policy::Unattended, "unattended", 0),
    ] {
        for (words, made) in [
            (12, json!({ "words": 12, "policy": name, "copy": false })),
            (24, json!({ "words": 24, "policy": name, "copy": false })),
            (
                12,
                json!({ "mnemonic_b64": b64(ABANDON_MNEMONIC), "policy": name, "copy": false }),
            ),
            (
                12,
                json!({
                    "mnemonic_b64": b64(ABANDON_MNEMONIC), "passphrase_b64": b64("TREZOR"),
                    "policy": name, "copy": false,
                }),
            ),
        ] {
            let (root, ..) = dirs();
            let keys = Arc::new(Memory::default());
            let mut shell = Shell::over(root.path(), keys.stores());
            shell.hello();
            let given = made["words"].is_null();
            let method = if given {
                "vault.import"
            } else {
                "vault.create"
            };
            let answer = shell.chrome(method, made.clone());
            let result = answer["result"].as_object().unwrap();
            assert_eq!(result.keys().collect::<Vec<_>>(), ["addresses", "copy"]);
            assert_eq!(result["copy"], Value::Null, "{answer}");
            let wallet = &answer["result"]["addresses"]["user_wallet"];
            let is_abandon = given && made["passphrase_b64"].is_null();
            assert_eq!(wallet == WALLET, is_abandon, "{answer}");
            assert_eq!(keys.policies(), beside_the_nodes(policy));
            assert_eq!(keys.times_asked(), asked);

            let status = shell.status();
            assert_eq!(status["unlocked"], true, "{status}");
            let meta: Value =
                serde_json::from_str(&shell.file("vault-meta.json").unwrap()).unwrap();
            assert_eq!(meta["vaultFile"], status["fingerprint"], "{meta}");
            assert_eq!(meta["userKnowsPassword"], false, "{meta}");
            assert_eq!(&meta["addresses"]["userWallet"], wallet, "{meta}");

            for (method, params) in [("vault.create", create()), ("vault.import", import())] {
                assert_eq!(code(&shell.chrome(method, params)), "vault_exists");
            }
            assert_eq!(shell.status(), status);
            assert_eq!(keys.policies(), beside_the_nodes(policy));
            assert_eq!(shell.close(), End::Closed);

            let mut shell = Shell::over(root.path(), keys.stores());
            shell.hello();
            assert_eq!(&shell.opens()["result"]["addresses"]["user_wallet"], wallet);
            assert_eq!(shell.file("vault-meta.json").unwrap(), meta_text(&meta));
            let phrase = shell.chrome("quick_unlock.export_mnemonic", json!({}));
            let phrase = phrase["result"]["mnemonic_b64"].as_str().unwrap();
            let phrase = base64::engine::general_purpose::STANDARD
                .decode(phrase)
                .unwrap();
            let phrase = String::from_utf8(phrase).unwrap();
            assert_eq!(phrase.split(' ').count(), words);
            assert_eq!(phrase == ABANDON_MNEMONIC, given);
            assert_eq!(shell.close(), End::Closed);
        }
    }
}

/// The metadata as the core writes it.
fn meta_text(meta: &Value) -> String {
    serde_json::to_string_pretty(meta).unwrap()
}

#[test]
fn a_phone_takes_no_password_and_wants_a_policy() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    let with = |mut params: Value, name: &str, value: Value| {
        params[name] = value;
        params
    };
    for (method, params) in [("vault.create", create()), ("vault.import", import())] {
        let mut without = params.clone();
        without.as_object_mut().unwrap().remove("policy");
        for refused in [
            without,
            with(params.clone(), "policy", json!("none")),
            with(params.clone(), "policy", Value::Null),
            with(params.clone(), "password_b64", json!(b64("a password"))),
            with(params.clone(), "quick_unlock", json!(true)),
            with(params.clone(), "overwrite", json!(true)),
        ] {
            let answer = shell.chrome(method, refused.clone());
            assert_eq!(code(&answer), "invalid_argument", "{refused}");
        }
    }
    let words = shell.chrome("vault.create", with(create(), "words", json!(13)));
    assert_eq!(code(&words), "invalid_argument", "{words}");
    let phrase = with(import(), "mnemonic_b64", json!(b64("abandon abandon")));
    let phrase = shell.chrome("vault.import", phrase);
    assert_eq!(code(&phrase), "invalid_mnemonic", "{phrase}");
    assert_eq!(shell.status()["exists"], false);
    assert_eq!(keys.policies(), []);
    assert_eq!(shell.close(), End::Closed);
}

/// The key is read once before there is a wallet. Where that fails, or
/// gives the wrong key, there is none, and nothing of it is left.
#[test]
fn no_wallet_rests_on_a_key_that_could_not_be_read() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    for (ends, expected) in [
        (Ends::With(KeyStoreError::Cancelled), "key_store_cancelled"),
        (Ends::With(KeyStoreError::NotFound), "key_store_unavailable"),
        (Ends::WithAnotherKey, "key_store_unavailable"),
    ] {
        keys.ends(ends);
        let refused = shell.chrome("vault.create", create());
        assert_eq!(code(&refused), expected, "{refused}");
        assert_eq!(shell.status()["exists"], false);
        shell.keeps_no_key(&keys);
        for name in ["identity-vault.json", "vault-meta.json"] {
            assert_eq!(shell.file(name), None, "{name}");
        }
    }
    let imported = shell.chrome("vault.import", import());
    assert_eq!(imported["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.close(), End::Closed);
}

/// An app that ends while iOS asks: what the user answers then makes no
/// wallet, and the key goes again.
#[test]
fn an_answer_after_the_end_makes_no_wallet() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    let (is_up, answer) = keys.holds();
    shell.begin("chrome", "vault.import", import());
    is_up.recv_timeout(READ_TIMEOUT).unwrap();
    assert_eq!(keys.policies(), [Policy::UserPresence]);
    assert_eq!(shell.close(), End::Closed);

    let mut shell = Shell::over(root.path(), keys.stores());
    answer.send(()).unwrap();
    shell.hello();
    assert_eq!(shell.status()["exists"], false);
    shell.keeps_no_key(&keys);
    assert_eq!(shell.file("vault-meta.json"), None);
    assert_eq!(shell.close(), End::Closed);
}

/// Design 0019, "A phone's vault methods": the names and accounts of
/// another wallet are never shown for the one that opens.
#[test]
fn a_vault_that_opens_has_metadata_of_its_own() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    shell.chrome("vault.import", import());
    let named = shell.chrome("accounts.rename", json!({ "index": 0, "name": "Mine" }));
    assert!(named["result"].is_object(), "{named}");
    let path = root.path().join("identity/vault-meta.json");
    let mine = std::fs::read_to_string(&path).unwrap();
    let meta: Value = serde_json::from_str(&mine).unwrap();
    let changed = |name: &str, value: Value| {
        let mut meta = meta.clone();
        meta[name] = value;
        Some(meta_text(&meta))
    };
    let theirs = mine
        .replace(meta["vaultFile"].as_str().unwrap(), &"00".repeat(32))
        .replace(WALLET, "0x0000000000000000000000000000000000000001");
    let mut aside = 0;
    for (what, file, stays) in [
        ("its own", Some(mine.clone()), true),
        (
            "this wallet's, of another file",
            changed("vaultFile", json!("00".repeat(32))),
            true,
        ),
        (
            "this wallet's, of none",
            changed("vaultFile", Value::Null),
            true,
        ),
        ("none", None, false),
        ("another's", Some(theirs), false),
        ("damaged", Some("{".to_owned()), false),
    ] {
        for method in ["quick_unlock.unlock", "quick_unlock.export_mnemonic"] {
            shell.chrome("vault.lock", json!({}));
            match &file {
                Some(text) => std::fs::write(&path, text).unwrap(),
                None => std::fs::remove_file(&path).unwrap(),
            }
            let opened = shell.chrome(method, json!({}));
            assert!(opened["result"].is_object(), "{what}: {opened}");
            let after = shell.file("vault-meta.json").unwrap();
            let list = shell.chrome("accounts.list", json!({}));
            let name = &list["result"]["wallets"][0]["name"];
            if stays {
                assert_eq!(after, mine, "{what}");
                assert_eq!(name, "Mine", "{list}");
                continue;
            }
            let after: Value = serde_json::from_str(&after).unwrap();
            assert_eq!(after["vaultFile"], meta["vaultFile"], "{what}");
            assert_eq!(after["addresses"], meta["addresses"], "{what}");
            assert_eq!(name, "Main Wallet", "{what}: {list}");
            if let Some(text) = &file {
                aside += 1;
                let kept = match aside {
                    1 => "vault-meta.json.unreadable".to_owned(),
                    n => format!("vault-meta.json.unreadable-{n}"),
                };
                assert_eq!(shell.file(&kept).as_ref(), Some(text), "{what}");
            }
        }
    }
    assert_eq!(shell.close(), End::Closed);
}

/// Until its own metadata is written, the vault stays locked.
#[cfg(feature = "testhooks")]
#[test]
fn a_vault_without_its_metadata_stays_locked() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    if !in_child(
        "a_vault_without_its_metadata_stays_locked",
        &[(FAIL, fails.as_os_str())],
    ) {
        return;
    }
    let fails = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.chrome("vault.import", import());
    shell.chrome("vault.lock", json!({}));
    std::fs::remove_file(root.path().join("identity/vault-meta.json")).unwrap();
    std::fs::write(&fails, "vault_meta:rename").unwrap();
    for method in ["quick_unlock.unlock", "quick_unlock.export_mnemonic"] {
        let refused = shell.chrome(method, json!({}));
        assert_eq!(code(&refused), "storage", "{refused}");
        assert_eq!(shell.status()["unlocked"], false);
    }
    std::fs::write(&fails, "").unwrap();
    assert_eq!(shell.opens()["result"]["addresses"]["user_wallet"], WALLET);

    // A file there that names another vault: nothing in it is shown for
    // this one, and an unlock that can't write this one's own ends the one
    // that stood.
    shell.chrome("accounts.rename", json!({ "index": 0, "name": "Mine" }));
    let path = root.path().join("identity/vault-meta.json");
    let mut meta: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    meta["vaultFile"] = json!("00".repeat(32));
    meta["addresses"]["userWallet"] = json!("0x0000000000000000000000000000000000000001");
    meta["derivedWallets"][0]["name"] = json!("Theirs");
    std::fs::write(&path, meta_text(&meta)).unwrap();
    let theirs = shell.file("vault-meta.json");
    for (method, params) in [
        ("accounts.list", json!({})),
        ("accounts.active", json!({})),
        ("accounts.rename", json!({ "index": 0, "name": "Mine" })),
        ("accounts.add_mnemonic", json!({ "name": "Second" })),
    ] {
        let refused = shell.chrome(method, params);
        assert_eq!(code(&refused), "storage", "{method}: {refused}");
        assert_eq!(refused["error"]["data"]["kind"], "other_vault", "{refused}");
    }
    assert_eq!(shell.file("vault-meta.json"), theirs);
    assert_eq!(shell.status()["unlocked"], true);
    std::fs::write(&fails, "vault_meta:rename").unwrap();
    let refused = shell.chrome("quick_unlock.unlock", json!({}));
    assert_eq!(code(&refused), "storage", "{refused}");
    assert_eq!(refused["error"]["data"]["file"], "vault_meta", "{refused}");
    assert_eq!(shell.status()["unlocked"], false);
    std::fs::write(&fails, "").unwrap();
    assert_eq!(shell.opens()["result"]["addresses"]["user_wallet"], WALLET);
    let list = shell.chrome("accounts.list", json!({}));
    assert_eq!(
        list["result"]["wallets"][0]["name"], "Main Wallet",
        "{list}"
    );
    assert_eq!(shell.close(), End::Closed);
}

/// Design 0019, "Deleting a wallet": a delete that can't be finished yet may
/// still be set aside, and the wallet then has its names and accounts. Its
/// metadata goes once it is finished.
#[cfg(feature = "testhooks")]
#[test]
fn a_delete_that_is_set_aside_leaves_the_accounts() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    if !in_child(
        "a_delete_that_is_set_aside_leaves_the_accounts",
        &[(FAIL, fails.as_os_str())],
    ) {
        return;
    }
    let fails = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
    for set_aside in [true, false] {
        let (root, ..) = dirs();
        let keys = Arc::new(Memory::default());
        let mut shell = Shell::over(root.path(), keys.stores());
        shell.hello();
        shell.chrome("vault.import", import());
        shell.chrome("accounts.rename", json!({ "index": 0, "name": "Mine" }));
        let meta = shell.file("vault-meta.json");
        let vault = shell.status()["fingerprint"].clone();
        std::fs::write(&fails, "delete_journal:install").unwrap();
        let deleted = shell.chrome("quick_unlock.delete", json!({ "fingerprint": vault }));
        assert_eq!(deleted["result"]["durable"], false, "{deleted}");
        assert_eq!(shell.file("vault-meta.json"), meta);
        if set_aside {
            std::fs::remove_file(root.path().join("identity/secrets.json.freedom-new")).unwrap();
        }
        std::fs::write(&fails, "").unwrap();
        let now = shell.chrome("vault.refresh", json!({}));
        assert_eq!(now["result"]["exists"], set_aside, "{now}");
        if set_aside {
            assert_eq!(now["result"]["fingerprint"], vault);
            assert_eq!(shell.opens()["result"]["addresses"]["user_wallet"], WALLET);
            let list = shell.chrome("accounts.list", json!({}));
            assert_eq!(list["result"]["wallets"][0]["name"], "Mine", "{list}");
        } else {
            assert_eq!(shell.file("vault-meta.json"), None);
            shell.keeps_no_key(&keys);
        }
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Nobody else in an app writes the account records, and only the app knows
/// where its Swarm node keeps its files: a hello that doesn't say so ends the
/// engine.
#[test]
fn an_app_says_in_its_hello_what_only_it_knows() {
    let _alone = alone();
    let meta = || json!(["vault_meta"]);
    for (stores, grants, swarm, old_app) in [
        (json!([]), json!(["dapp"]), json!("/swarm"), json!(false)),
        (meta(), json!(["swarm"]), json!("/swarm"), json!(false)),
        (meta(), json!(["dapp"]), json!(null), json!(false)),
        (meta(), json!(["dapp"]), json!("swarm"), json!(false)),
        (meta(), json!(["dapp"]), json!("/a/../swarm"), json!(false)),
        (meta(), json!(["dapp"]), json!("/swarm"), json!(null)),
    ] {
        let (root, ..) = dirs();
        let mut shell = Shell::open(root.path());
        let userdata = root.path().join("userData");
        let id = shell.begin(
            "shell",
            "core.hello",
            json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["fragment", "stream"], "grant_root": userdata,
                "grant_moved": grants, "store_moved": stores, "swarm_dir": swarm,
                "old_app": old_app,
            }),
        );
        assert_eq!(code(&shell.answer(id).unwrap()), "invalid_argument");
        assert_eq!(shell.close(), End::Protocol);
    }
}

/// Design 0019, "Deleting a wallet": the one the user was asked about, once
/// its key has opened it, with its key and its metadata.
#[test]
fn a_delete_takes_the_wallet_it_names_and_no_other() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    let delete = |shell: &mut Shell, fingerprint: &Value| {
        shell.chrome("quick_unlock.delete", json!({ "fingerprint": fingerprint }))
    };
    let other = json!("ab".repeat(32));
    assert_eq!(code(&delete(&mut shell, &other)), "vault_changed");

    shell.chrome("vault.create", create());
    let first = shell.status()["fingerprint"].clone();
    for bad in [json!(null), json!(""), json!("AB".repeat(32)), json!(7)] {
        assert_eq!(code(&delete(&mut shell, &bad)), "invalid_argument", "{bad}");
    }
    let none = shell.call("shell", "quick_unlock.delete", json!({}));
    assert_eq!(code(&none), "forbidden", "{none}");
    let asked = keys.times_asked();
    assert_eq!(code(&delete(&mut shell, &other)), "vault_changed");
    // For another's the user isn't asked at all.
    assert_eq!(keys.times_asked(), asked);
    keys.ends(Ends::With(KeyStoreError::Cancelled));
    assert_eq!(code(&delete(&mut shell, &first)), "key_store_cancelled");
    assert_eq!(shell.status()["fingerprint"], first);
    assert_eq!(shell.status()["unlocked"], true);
    assert_eq!(keys.policies(), beside_the_nodes(Policy::UserPresence));

    let deleted = delete(&mut shell, &first);
    assert_eq!(deleted["result"], json!({}), "{deleted}");
    assert_eq!(keys.times_asked(), asked + 2);
    let status = shell.status();
    assert_eq!(status["exists"], false, "{status}");
    assert_eq!(status["unlocked"], false, "{status}");
    shell.keeps_no_key(&keys);
    for name in ["identity-vault.json", "vault-meta.json"] {
        assert_eq!(shell.file(name), None, "{name}");
    }

    // The request once more, after the user made another wallet.
    let imported = shell.chrome("vault.import", import());
    assert_eq!(imported["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(code(&delete(&mut shell, &first)), "vault_changed");

    // The vault went while the user was asked.
    let second = shell.status()["fingerprint"].clone();
    let (is_up, answer) = keys.holds();
    let id = shell.begin(
        "chrome",
        "quick_unlock.delete",
        json!({ "fingerprint": second }),
    );
    is_up.recv_timeout(READ_TIMEOUT).unwrap();
    std::fs::remove_file(root.path().join("identity/identity-vault.json")).unwrap();
    answer.send(()).unwrap();
    assert_eq!(code(&shell.answer(id).unwrap()), "vault_changed");
    assert_eq!(shell.close(), End::Closed);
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

/// A wallet of [`import`] with an account's name of its own, on a phone that
/// got the app's files and no Keychain item: the vault's fingerprint, and
/// the phone's empty key store.
fn restored(root: &Path, policy: &str) -> (Shell, Value, Arc<Memory>) {
    let mut shell = Shell::over(root, Arc::new(Memory::default()).stores());
    shell.hello();
    let mut params = import();
    params["policy"] = json!(policy);
    shell.chrome("vault.import", params);
    let named = shell.chrome("accounts.rename", json!({ "index": 0, "name": "Mine" }));
    assert!(named["result"].is_object(), "{named}");
    let fingerprint = shell.status()["fingerprint"].clone();
    assert_eq!(shell.close(), End::Closed);

    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root, keys.stores());
    shell.hello();
    let gone = shell.opens();
    assert_eq!(gone["error"]["data"]["reason"], "not_found", "{gone}");
    (shell, fingerprint, keys)
}

fn recover(fingerprint: &Value) -> Value {
    let mut params = import();
    params["fingerprint"] = fingerprint.clone();
    params
}

fn discard(fingerprint: &Value) -> Value {
    json!({ "fingerprint": fingerprint })
}

/// Design 0019, "A vault whose key is gone": the wallet comes back from its
/// phrase, with its accounts, and only from its own.
#[test]
fn a_phone_that_lost_the_key_gets_its_wallet_back() {
    let _alone = alone();
    for (before, policy) in [
        ("user_presence", Policy::UserPresence),
        ("user_presence", Policy::Unattended),
        ("unattended", Policy::UserPresence),
        ("unattended", Policy::Unattended),
    ] {
        let (root, ..) = dirs();
        let (mut shell, first, keys) = restored(root.path(), before);
        let with = |name: &str, value: Value| {
            let mut params = recover(&first);
            params["policy"] = json!(policy.name());
            params[name] = value;
            params
        };
        for (params, expected) in [
            (with("fingerprint", json!("ab".repeat(32))), "vault_changed"),
            (with("fingerprint", json!("ab")), "invalid_argument"),
            (with("policy", json!("none")), "invalid_argument"),
            (with("overwrite", json!(true)), "invalid_argument"),
            (
                with("passphrase_b64", json!(b64("another"))),
                "other_wallet",
            ),
        ] {
            let refused = shell.chrome("vault.recover", params);
            assert_eq!(code(&refused), expected, "{refused}");
        }
        assert_eq!(
            code(&shell.chrome("vault.import", import())),
            "vault_exists"
        );
        assert_eq!(shell.status()["fingerprint"], first);
        assert_eq!(keys.policies(), []);

        // The user cancels, and tries again.
        let whole = || with("policy", json!(policy.name()));
        if policy == Policy::UserPresence {
            keys.ends(Ends::With(KeyStoreError::Cancelled));
            let refused = shell.chrome("vault.recover", whole());
            assert_eq!(code(&refused), "key_store_cancelled", "{refused}");
            wait_for("the end of the key", || keys.policies().is_empty());
            assert_eq!(shell.status()["fingerprint"], first);
        }
        let back = shell.chrome("vault.recover", whole());
        assert_eq!(back["result"]["addresses"]["user_wallet"], WALLET, "{back}");
        assert_eq!(shell.status()["unlocked"], true);
        let second = shell.status()["fingerprint"].clone();
        assert_ne!(second, first);
        assert_eq!(keys.policies(), beside_the_nodes(policy));
        assert_eq!(shell.close(), End::Closed);

        let mut shell = Shell::over(root.path(), keys.stores());
        shell.hello();
        assert_eq!(shell.opens()["result"]["addresses"]["user_wallet"], WALLET);
        let meta: Value = serde_json::from_str(&shell.file("vault-meta.json").unwrap()).unwrap();
        assert_eq!(meta["vaultFile"], second, "{meta}");
        let list = shell.chrome("accounts.list", json!({}));
        assert_eq!(list["result"]["wallets"][0]["name"], "Mine", "{list}");
        let secrets: Value = serde_json::from_str(&shell.file("secrets.json").unwrap()).unwrap();
        // Its credential, and its nodes'.
        assert_eq!(secrets["entries"].as_object().unwrap().len(), 3);
        let under = secrets["keys"].as_object().unwrap().len();
        assert_eq!(under, beside_the_nodes(policy).len(), "{secrets}");
        assert_eq!(shell.close(), End::Closed);
    }
}

/// A recovery that committed and is lost before it is finished: the old
/// vault is there again, locked, and can be recovered. One that lost only the
/// metadata has the wallet, and its accounts from the file it had.
#[cfg(feature = "testhooks")]
#[test]
fn a_recovery_that_is_lost_leaves_nothing_unlocked() {
    const FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    if !in_child(
        "a_recovery_that_is_lost_leaves_nothing_unlocked",
        &[(FAIL, fails.as_os_str())],
    ) {
        return;
    }
    let fails = std::path::PathBuf::from(std::env::var_os(FAIL).unwrap());
    for (step, staged) in [
        ("vault-rename", "identity-vault.json.freedom-new"),
        ("meta-rename", "vault-meta.json.freedom-new"),
    ] {
        let (root, ..) = dirs();
        let (mut shell, first, keys) = restored(root.path(), "user_presence");
        std::fs::write(&fails, format!("vault_meta_journal:{step}")).unwrap();
        let back = shell.chrome("vault.recover", recover(&first));
        assert_eq!(back["result"]["durable"], false, "{back}");
        let refused = shell.chrome("vault.refresh", json!({}));
        assert_eq!(code(&refused), "storage", "{refused}");
        std::fs::remove_file(root.path().join("identity").join(staged)).unwrap();
        std::fs::write(&fails, "").unwrap();
        let now = shell.chrome("vault.refresh", json!({}))["result"].clone();
        assert_eq!(now["exists"], true, "{now}");
        assert_eq!(now["unlocked"], false, "{now}");
        if step == "vault-rename" {
            assert_eq!(now["fingerprint"], first);
            // Of the vault that was lost.
            wait_for("the end of the key", || keys.policies().is_empty());
            let back = shell.chrome("vault.recover", recover(&first));
            assert_eq!(back["result"]["addresses"]["user_wallet"], WALLET, "{back}");
        } else {
            assert_ne!(now["fingerprint"], first);
            assert_eq!(shell.opens()["result"]["addresses"]["user_wallet"], WALLET);
        }
        let list = shell.chrome("accounts.list", json!({}));
        assert_eq!(list["result"]["wallets"][0]["name"], "Mine", "{list}");
        assert_eq!(keys.policies(), beside_the_nodes(Policy::UserPresence));
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Neither method takes a wallet whose key is there, or where the key store
/// can't be believed.
#[test]
fn a_wallet_with_its_key_is_not_taken_for_a_lost_one() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    shell.chrome("vault.import", import());
    let first = shell.status()["fingerprint"].clone();
    let secrets = shell.file("secrets.json");
    let requests = [
        ("vault.recover", recover(&first)),
        ("vault.discard", discard(&first)),
    ];
    for (method, params) in &requests {
        for (ends, expected) in [
            (None, "key_present"),
            (Some(KeyStoreError::Cancelled), "key_store_cancelled"),
            (Some(KeyStoreError::Denied), "key_store_unavailable"),
            // Missed once, and there when it is looked for again.
            (Some(KeyStoreError::NotFound), "key_present"),
        ] {
            keys.ends.lock().unwrap().extend(ends.map(Ends::With));
            let refused = shell.chrome(method, params.clone());
            assert_eq!(code(&refused), expected, "{method}: {refused}");
        }
    }
    // Missed twice, and there for the new wallet: the old one stays.
    for _ in 0..2 {
        keys.ends(Ends::With(KeyStoreError::NotFound));
    }
    let refused = shell.chrome("vault.recover", recover(&first));
    assert_eq!(code(&refused), "key_present", "{refused}");
    assert_eq!(shell.status()["fingerprint"], first);
    assert_eq!(keys.policies(), beside_the_nodes(Policy::UserPresence));
    assert_eq!(shell.file("secrets.json"), secrets);
    assert_eq!(shell.close(), End::Closed);

    // It finds nothing, not even what it was given a moment ago.
    let elsewhere = Arc::new(Memory::default());
    elsewhere.loses.store(true, Ordering::Relaxed);
    let mut shell = Shell::over(root.path(), elsewhere.stores());
    shell.hello();
    for (method, params) in requests {
        let refused = shell.chrome(method, params);
        let data = &refused["error"]["data"];
        assert_eq!(data["reason"], "unreliable", "{method}: {refused}");
    }
    assert_eq!(shell.file("secrets.json"), secrets);
    assert_eq!(shell.close(), End::Closed);
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    assert_eq!(shell.opens()["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.close(), End::Closed);
}

/// Whose a vault is, only metadata that names it says. Without that there
/// is `vault.discard`, and the phrase makes the wallet anew.
#[test]
fn a_lost_vault_nobody_can_name_is_only_discarded() {
    let _alone = alone();
    for lost in [true, false] {
        let (root, ..) = dirs();
        let (mut shell, first, keys) = restored(root.path(), "user_presence");
        let dir = root.path().join("identity");
        let path = dir.join("vault-meta.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let fingerprint = first.as_str().unwrap();
        for other in [
            Some(text.replace(fingerprint, &"00".repeat(32))),
            Some(text.replace("vaultFile", "ofVault")),
            Some("{".to_owned()),
            None,
        ] {
            match &other {
                Some(text) => std::fs::write(&path, text).unwrap(),
                None => std::fs::remove_file(&path).unwrap(),
            }
            let refused = shell.chrome("vault.recover", recover(&first));
            assert_eq!(code(&refused), "no_record", "{refused}");
            // Left for the user to look at.
            assert_eq!(shell.file("vault-meta.json"), other);
        }
        if lost {
            // Not even a credential.
            std::fs::remove_file(dir.join("secrets.json")).unwrap();
        }
        // What nothing can be made of goes with the vault.
        let beside = if lost {
            "{".to_owned()
        } else {
            text.replace("vaultFile", "ofVault")
        };
        for name in ["vault-meta.json", "vault-meta.json.unreadable-2"] {
            std::fs::write(dir.join(name), &beside).unwrap();
        }
        let other = discard(&json!("ab".repeat(32)));
        assert_eq!(code(&shell.chrome("vault.discard", other)), "vault_changed");
        assert_eq!(shell.status()["exists"], true);
        let discarded = shell.chrome("vault.discard", discard(&first));
        assert_eq!(discarded["result"], json!({}), "{discarded}");
        assert_eq!(keys.times_asked(), 0);
        assert_eq!(shell.status()["exists"], false);
        shell.keeps_no_key(&keys);
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(!name.contains("vault"), "{name}");
        }
        let again = shell.chrome("vault.discard", discard(&first));
        assert_eq!(code(&again), "vault_changed", "{again}");
        let imported = shell.chrome("vault.import", import());
        assert_eq!(imported["result"]["addresses"]["user_wallet"], WALLET);
        assert_eq!(shell.close(), End::Closed);
    }
}

#[test]
fn a_profile_moves_between_the_app_and_the_process() {
    let _alone = alone();
    let (root, data, locks) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    let created = shell.chrome("vault.create", create());
    assert!(created["result"].is_object(), "{created}");
    let made = shell.status()["fingerprint"].clone();

    // Held by the app's engine: the process waits its 5 s, and gives up.
    let mut process = spawn("serve", &data, &locks, &[]);
    assert_eq!(process.exit_code(READ_TIMEOUT), 75);
    assert_eq!(shell.close(), End::Closed);

    // Free once it ended, its threads included.
    let mut process = spawn("serve", &data, &locks, &[]);
    process.hello();
    let status = process.call(2, "vault.status", json!({}));
    assert_eq!(status["result"]["fingerprint"], made, "{status}");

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
        frames: Mutex::default(),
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
    assert!(!all.contains("abandon") && !all.contains(&b64(ABANDON_MNEMONIC)));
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
            frames: Mutex::default(),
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
                "grant_root": root.path().join("userData"), "grant_moved": ["dapp"], "store_moved": ["vault_meta"],
                "swarm_dir": root.path().join("swarm"), "old_app": false,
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
        "grant_moved": ["dapp"], "store_moved": ["vault_meta"],
        "swarm_dir": root.path().join("swarm"), "old_app": false,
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
    let status = process.call(2, "vault.status", json!({}));
    assert_eq!(status["result"]["exists"], true, "{status}");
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
            "grant_moved": ["dapp"], "store_moved": ["vault_meta"],
            "swarm_dir": root.path().join("swarm"), "old_app": false,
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
