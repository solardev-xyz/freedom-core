//! The Bee suites' harness (design 0013, 5.4c): main over a core with a
//! Bee root, its keychain, and what each place holds. `bee_handoff.rs`
//! (PRF-7g) and `bee_adopt.rs` (PRF-7h) load it with `#[path]`.
//!
//! The test plays main, as `rpc_keys.rs` does: with
//! `FREEDOM_CORED_TEST_KEYSTORE_BACKEND=secret-service` the core's key
//! store offers the Secret Service's `Unattended` on every OS, and main's
//! keychain ([`Keychain`]) answers its `shell.keystore` requests; with
//! `none` the core has no key store on any OS (PRF-7's C3). The keychain
//! outlives each core, so a crash hook's exit and a restart show what each
//! place holds. A hand-off's password is checked against the keystore on
//! disk by opening it (`fc_keys::keystore::decrypt`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fc_keystore::{EntryName, Policy, SecretsFile};
use serde_json::{Value, json};
use sha2::Digest as _;

use crate::common::{self, Core, Keychain};
pub const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
pub const BACKEND: &str = "FREEDOM_CORED_TEST_KEYSTORE_BACKEND";
pub const DEADLINE: (&str, &str) = ("FREEDOM_CORED_TEST_KEYSTORE_DEADLINE_MS", "1500");
pub const CRASH: &str = "FREEDOM_CORED_TEST_SECRETS_CRASH";
/// The writes of the secrets file to fail, or, with `-flush`, their flush.
pub const FAIL: &str = "FREEDOM_CORED_TEST_SECRETS_FAIL";
pub const HOLD: &str = "FREEDOM_CORED_TEST_STEP_HOLD";
pub const RUN: &str = "run-aaaaaaaa";
pub const OTHER_RUN: &str = "run-bbbbbbbb";
pub const ENTRY: &str = "bee-keystore-password";
pub const ENTRY_NEXT: &str = "bee-keystore-password.next";
/// The steps of a Bee identity write, in order (design 0013, "The identity
/// write"): before and after `.next` is staged, after the node journal's
/// commit (not installed), after its install (before the settlement), and
/// after the settlement.
pub const STEPS: [&str; 5] = [
    "before-bee-stage",
    "after-bee-stage",
    "after-bee-node-commit",
    "after-bee-journal",
    "after-bee-fold",
];

/// Whether a write that stopped at `step` has committed its keystore.
pub fn committed_at(step: &str) -> bool {
    matches!(
        step,
        "after-bee-node-commit" | "after-bee-journal" | "after-bee-fold"
    )
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(unix)]
pub fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

/// A profile with a Bee root (`serve`'s `--node-root bee=`), main's
/// keychain, and the core running on it, if one is.
pub struct Main {
    pub root: tempfile::TempDir,
    pub data: PathBuf,
    pub locks: PathBuf,
    pub grant_root: PathBuf,
    pub bee: PathBuf,
    pub hold: PathBuf,
    pub keychain: Keychain,
    pub core: Option<Core>,
    pub next_id: u64,
    pub backend: &'static str,
    pub imported: bool,
    /// Responses read while waiting for another.
    pub seen: Vec<Value>,
}

impl Main {
    pub fn new(backend: &'static str) -> Main {
        let (root, data, locks) = common::dirs();
        let bee = root.path().join("bee-data");
        let hold = root.path().join("hold");
        std::fs::write(&hold, "").unwrap();
        Main {
            grant_root: common::default_grant_root(&data),
            bee,
            hold,
            root,
            data,
            locks,
            keychain: Keychain::default(),
            core: None,
            next_id: 10,
            backend,
            imported: false,
            seen: Vec::new(),
        }
    }

    /// Starts a core with `env`, and says hello.
    pub fn start(&mut self, env: &[(&str, &str)]) {
        self.core = None;
        let hold = self.hold.to_str().unwrap().to_owned();
        let mut all: Vec<(&str, &str)> = vec![(BACKEND, self.backend), DEADLINE, (HOLD, &hold)];
        all.extend_from_slice(env);
        let root = format!("bee={}", self.bee.display());
        let mut core = common::spawn_env(
            "serve",
            &self.data,
            &self.locks,
            &["--node-root", &root],
            &all,
        );
        assert_eq!(core.grant_root, self.grant_root);
        let hello = core.hello();
        assert_eq!(hello["result"]["protocol"], 2, "{hello}");
        self.core = Some(core);
        self.seen.clear();
    }

    pub fn core(&mut self) -> &mut Core {
        self.core.as_mut().expect("a core runs")
    }

    /// Sends `method` from main, its ID.
    pub fn send(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.core().send(&json!({
            "type": "request", "id": id, "method": method, "params": params,
            "context": { "caller": "shell" },
        }));
        id
    }

    /// The response to `id` within `within`, the keychain served meanwhile:
    /// `None` if none came. Panics if the core exits.
    pub fn response(&mut self, id: u64, within: Duration) -> Option<Value> {
        if let Some(at) = self.seen.iter().position(|r| r["id"] == id) {
            return Some(self.seen.remove(at));
        }
        let until = Instant::now() + within;
        while Instant::now() < until {
            let left = until.saturating_duration_since(Instant::now());
            let core = self.core.as_mut().expect("a core runs");
            match core
                .serve_keychain(&mut self.keychain, left)
                .expect("the core runs")
            {
                Some(message) if message["type"] == "response" && message["id"] == id => {
                    return Some(message);
                }
                Some(message) if message["type"] == "response" => self.seen.push(message),
                _ => {}
            }
        }
        None
    }

    /// `method` from main: its response, or `None` if the core exited
    /// first (its exit code then checked by the caller).
    pub fn try_call(&mut self, method: &str, params: Value) -> Option<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let core = self.core.as_mut().expect("a core runs");
        core.call_keychain(&mut self.keychain, id, "shell", method, params)
    }

    pub fn call(&mut self, method: &str, params: Value) -> Value {
        self.try_call(method, params)
            .unwrap_or_else(|| panic!("the core exited during {method}"))
    }

    /// The vault, imported at the first start, unlocked after.
    pub fn unlock(&mut self) {
        let password = STANDARD.encode("testpass1");
        let reply = if self.imported {
            self.call("vault.unlock", json!({ "password_b64": password }))
        } else {
            self.imported = true;
            self.call(
                "vault.import",
                json!({ "password_b64": password, "mnemonic_b64": STANDARD.encode(ABANDON) }),
            )
        };
        assert!(reply["result"].is_object(), "{reply}");
    }

    pub fn write_params(&self, op_id: &str, run: Option<&str>) -> Value {
        let mut params = json!({
            "op_id": op_id, "node": "bee", "data_dir": self.bee,
            "api_port": 1733, "p2p_port": 1734,
        });
        if let Some(run) = run {
            params["run"] = json!(run);
        }
        params
    }

    /// `nodes.write_identity`'s Bee form: `None` if the core exited.
    pub fn write(&mut self, op_id: &str, run: Option<&str>) -> Option<Value> {
        let params = self.write_params(op_id, run);
        self.try_call("nodes.write_identity", params)
    }

    pub fn handoff_params(&self, run: &str) -> Value {
        json!({ "data_dir": self.bee, "run": run })
    }

    pub fn handoff(&mut self, run: &str) -> Value {
        let params = self.handoff_params(run);
        self.call("nodes.bee_handoff", params)
    }

    pub fn done(&mut self, handoff: &Path) -> Value {
        self.call("nodes.bee_handoff_done", json!({ "handoff": handoff }))
    }

    pub fn handoff_dir(&self) -> PathBuf {
        self.grant_root.join("run").join("ant-handoff")
    }

    pub fn keystore(&self) -> PathBuf {
        self.bee.join("keys").join("swarm.key")
    }

    pub fn seal(&self) -> PathBuf {
        self.bee.join("keys").join("keystore-password.sealed")
    }

    pub fn config(&self) -> String {
        std::fs::read_to_string(self.bee.join("config.yaml")).unwrap()
    }

    /// `swarm.key`'s SHA-256, if there is one.
    pub fn digest(&self) -> Option<String> {
        std::fs::read(self.keystore()).ok().map(|b| sha256_hex(&b))
    }

    /// Whether `password` opens `swarm.key` as it is on disk.
    pub fn opens(&self, password: &str) -> bool {
        let text = std::fs::read_to_string(self.keystore()).unwrap();
        fc_keys::keystore::decrypt(&text, password).is_ok()
    }

    pub fn secrets(&self) -> SecretsFile {
        match std::fs::read(self.data.join("secrets.json")) {
            Ok(bytes) => SecretsFile::parse(&bytes).unwrap(),
            Err(_) => SecretsFile::new(),
        }
    }

    /// Bee's names in the secrets file, with the digest each is bound to.
    pub fn entries(&self) -> Vec<(String, String)> {
        let file = self.secrets();
        [ENTRY, ENTRY_NEXT]
            .into_iter()
            .filter_map(|name| {
                let binding = file.binding(&EntryName::new(name).unwrap())?;
                Some((
                    name.to_owned(),
                    binding.get("keystore_sha256").unwrap().to_owned(),
                ))
            })
            .collect()
    }

    /// Checks that a `create` was never asked for, though the secrets file
    /// names its item as `pending`: that item's id.
    pub fn no_item_made(&self) -> String {
        assert_eq!(self.keychain.calls, Vec::<String>::new());
        assert!(self.entries().is_empty());
        let (_, item) = self.secrets().pending(Policy::Unattended).unwrap();
        item.hex()
    }

    /// Checks that a later try made one item, that it isn't `unflushed`, and
    /// that nothing waits for `unflushed`: its record went into `forget`.
    pub fn made_another_item(&self, unflushed: &str) {
        let made: Vec<&String> = self.keychain.items.keys().collect();
        assert_eq!(made.len(), 1);
        assert_ne!(made[0], unflushed);
        let file = self.secrets();
        assert_eq!(file.pending(Policy::Unattended), None);
        assert!(
            file.forget_list()
                .iter()
                .any(|f| f.item().hex() == unflushed)
                || self.keychain.calls.iter().any(|op| op == "forget")
        );
    }

    /// The names in the hand-off directory, sorted.
    pub fn handed(&self) -> Vec<String> {
        let mut names: Vec<String> = match std::fs::read_dir(self.handoff_dir()) {
            Ok(entries) => entries
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect(),
            Err(_) => Vec::new(),
        };
        names.sort();
        names
    }

    /// Holds the core at `step` (`FREEDOM_CORED_TEST_STEP_HOLD`).
    pub fn hold_at(&self, step: &str) {
        let _ = std::fs::remove_file(self.marker("held"));
        let _ = std::fs::remove_file(self.marker("release"));
        std::fs::write(&self.hold, step).unwrap();
    }

    pub fn marker(&self, suffix: &str) -> PathBuf {
        PathBuf::from(format!("{}.{suffix}", self.hold.display()))
    }

    /// Waits until the core is held at the step, request `id` meanwhile
    /// unanswered.
    pub fn wait_held(&mut self, id: u64) {
        let until = Instant::now() + Duration::from_secs(30);
        while !self.marker("held").exists() {
            assert!(Instant::now() < until, "never held");
            if let Some(reply) = self.response(id, Duration::from_millis(10)) {
                panic!("answered before it was held: {reply}");
            }
        }
    }

    /// Lets it go on, and holds nothing more.
    pub fn release(&self) {
        std::fs::write(&self.hold, "").unwrap();
        std::fs::write(self.marker("release"), "").unwrap();
    }

    /// A snapshot of what a refused write must leave as it was.
    pub fn state(&self) -> State {
        State {
            keystore: self.digest(),
            config: std::fs::read_to_string(self.bee.join("config.yaml")).ok(),
            entries: self.entries(),
            journal: self.data.join("node-identity-journal.json").exists(),
        }
    }
}

/// What a refused Bee write must leave as it was.
#[derive(Debug, PartialEq, Eq)]
pub struct State {
    pub keystore: Option<String>,
    pub config: Option<String>,
    pub entries: Vec<(String, String)>,
    pub journal: bool,
}

/// A hand-off's file and the password in it.
pub fn handed_off(reply: &Value) -> (PathBuf, String) {
    let path = PathBuf::from(
        reply["result"]["handoff"]
            .as_str()
            .unwrap_or_else(|| panic!("{reply}")),
    );
    let password = std::fs::read_to_string(&path).unwrap();
    (path, password)
}

/// `path`'s modification time set two minutes back: older than a
/// hand-off's 70 s, as a file of a main long gone is.
pub fn age(path: &Path) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
        .unwrap();
}

/// antd's instance lock in the Bee root, held as a live antd holds it
/// (v0.5.77's `acquire_instance_lock`: an exclusive lock on
/// `antd.lock`), by this test process, until dropped.
pub fn hold_antd_lock(bee: &Path) -> std::fs::File {
    std::fs::create_dir_all(bee).unwrap();
    let file = std::fs::File::options()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(bee.join("antd.lock"))
        .unwrap();
    file.lock().unwrap();
    file
}

pub fn assert_lock_held(reply: &Value) {
    assert_eq!(reply["error"]["code"], "lock_held", "{reply}");
    assert_eq!(reply["error"]["data"]["node"], "bee", "{reply}");
}
