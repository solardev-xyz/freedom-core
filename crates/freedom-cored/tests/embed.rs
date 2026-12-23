//! The engine in an app's process (design 0018, `src/embed.rs`): the real
//! engine on this test's own threads, and beside it `freedom-cored` as a
//! process, over the same profile.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::Path;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use freedom_cored::embed::{App, End, Engine, OpenError, Profile, SendError};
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
        let (sender, calls) = mpsc::channel();
        let app = Arc::new(Calls {
            calls: Mutex::new(sender),
            lines: Mutex::default(),
        });
        let engine = Engine::open(profile(root), Arc::clone(&app) as Arc<dyn App>).unwrap();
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

    fn call(&mut self, caller: &str, method: &str, params: Value) -> Value {
        let id = self.begin(caller, method, params);
        loop {
            match self.calls.recv_timeout(READ_TIMEOUT).unwrap() {
                Call::Frame(0x01, payload) => {
                    let message: Value = serde_json::from_slice(&payload).unwrap();
                    if message["type"] == "response" && message["id"] == id {
                        return message;
                    }
                }
                Call::Frame(..) => {}
                Call::Ended(end) => panic!("ended ({end:?}) before {method} was answered"),
            }
        }
    }

    fn hello(&mut self) -> Value {
        let root = self.root.join("userData");
        let reply = self.call(
            "shell",
            "core.hello",
            json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["fragment", "stream"],
                "grant_root": root, "grant_moved": [], "store_moved": [],
            }),
        );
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

fn b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

fn import() -> Value {
    json!({ "password_b64": b64(PASSWORD), "mnemonic_b64": b64(ABANDON_MNEMONIC) })
}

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
        let unlocked = shell.call("chrome", "vault.unlock", unlock());
        assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);
        assert_eq!(shell.close(), End::Closed);
    }
}

#[test]
fn a_profile_moves_between_the_app_and_the_process() {
    let _alone = alone();
    let (root, data, locks) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.call("chrome", "vault.import", import());

    // Held by the app's engine: the process waits its 5 s, and gives up.
    let mut process = spawn("serve", &data, &locks, &[]);
    assert_eq!(process.exit_code(READ_TIMEOUT), 75);
    assert_eq!(shell.close(), End::Closed);

    // Free once it ended, its threads included.
    let mut process = spawn("serve", &data, &locks, &[]);
    process.hello();
    let unlocked = process.call(2, "vault.unlock", unlock());
    assert_eq!(unlocked["result"]["addresses"]["user_wallet"], WALLET);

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
        shell.begin("chrome", "vault.unlock", unlock());
        std::thread::sleep(Duration::from_millis(wait));
        assert_eq!(shell.close(), End::Closed);
    }
    let mut shell = Shell::open(root.path());
    shell.hello();
    let unlocked = shell.call("chrome", "vault.unlock", unlock());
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
    let refused = Engine::open(profile(other.path()), Arc::clone(&app));
    assert_eq!(refused.unwrap_err(), OpenError::Running);
    assert!(!other.path().join("identity").exists());
    assert_eq!(shell.close(), End::Closed);

    let mut relative = profile(other.path());
    relative.freedom_root = "userData".into();
    let refused = Engine::open(relative, Arc::clone(&app));
    assert_eq!(refused.unwrap_err(), OpenError::Directory);
    let mut dotted = profile(other.path());
    dotted.bee_root = Some(other.path().join("..").join("bee"));
    let refused = Engine::open(dotted, app);
    assert_eq!(refused.unwrap_err(), OpenError::Directory);
    // Neither refusal kept the place.
    let mut shell = Shell::open(other.path());
    shell.hello();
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
