//! Bee's keystore password in the core (design 0013, 5.4c; PRF-7g):
//! `nodes.write_identity`'s Bee form with the entry, `nodes.bee_handoff`
//! and `nodes.bee_handoff_done`, the Bee lock and the hand-off's lease.
//!
//! The test plays main, as `rpc_keys.rs` does: with
//! `FREEDOM_CORED_TEST_KEYSTORE_BACKEND=secret-service` the core's key
//! store offers the Secret Service's `Unattended` on every OS, and main's
//! keychain ([`common::Keychain`]) answers its `shell.keystore` requests;
//! with `none` the core has no key store on any OS (PRF-7's C3). The
//! keychain outlives each core, so a crash hook's exit and a restart show
//! what each place holds. A hand-off's password is checked against the
//! keystore on disk by opening it (`fc_keys::keystore::decrypt`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Core, Keychain};
use fc_keystore::{EntryName, Policy, SecretsFile};
use serde_json::{Value, json};
use sha2::Digest as _;

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BACKEND: &str = "FREEDOM_CORED_TEST_KEYSTORE_BACKEND";
const DEADLINE: (&str, &str) = ("FREEDOM_CORED_TEST_KEYSTORE_DEADLINE_MS", "1500");
const CRASH: &str = "FREEDOM_CORED_TEST_SECRETS_CRASH";
const HOLD: &str = "FREEDOM_CORED_TEST_STEP_HOLD";
const RUN: &str = "run-aaaaaaaa";
const OTHER_RUN: &str = "run-bbbbbbbb";
const ENTRY: &str = "bee-keystore-password";
const ENTRY_NEXT: &str = "bee-keystore-password.next";
/// The steps of a Bee identity write, in order (design 0013, "The identity
/// write"): before and after `.next` is staged, after the node journal's
/// commit (not installed), after its install (before the settlement), and
/// after the settlement.
const STEPS: [&str; 5] = [
    "before-bee-stage",
    "after-bee-stage",
    "after-bee-node-commit",
    "after-bee-journal",
    "after-bee-fold",
];

/// Whether a write that stopped at `step` has committed its keystore.
fn committed_at(step: &str) -> bool {
    matches!(
        step,
        "after-bee-node-commit" | "after-bee-journal" | "after-bee-fold"
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

/// A profile with a Bee root (`serve`'s `--node-root bee=`), main's
/// keychain, and the core running on it, if one is.
struct Main {
    root: tempfile::TempDir,
    data: PathBuf,
    locks: PathBuf,
    grant_root: PathBuf,
    bee: PathBuf,
    hold: PathBuf,
    keychain: Keychain,
    core: Option<Core>,
    next_id: u64,
    backend: &'static str,
    imported: bool,
    /// Responses read while waiting for another.
    seen: Vec<Value>,
}

impl Main {
    fn new(backend: &'static str) -> Main {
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
    fn start(&mut self, env: &[(&str, &str)]) {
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

    fn core(&mut self) -> &mut Core {
        self.core.as_mut().expect("a core runs")
    }

    /// Sends `method` from main, its ID.
    fn send(&mut self, method: &str, params: Value) -> u64 {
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
    fn response(&mut self, id: u64, within: Duration) -> Option<Value> {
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
    fn try_call(&mut self, method: &str, params: Value) -> Option<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let core = self.core.as_mut().expect("a core runs");
        core.call_keychain(&mut self.keychain, id, "shell", method, params)
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        self.try_call(method, params)
            .unwrap_or_else(|| panic!("the core exited during {method}"))
    }

    /// The vault, imported at the first start, unlocked after.
    fn unlock(&mut self) {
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

    fn write_params(&self, op_id: &str, run: Option<&str>) -> Value {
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
    fn write(&mut self, op_id: &str, run: Option<&str>) -> Option<Value> {
        let params = self.write_params(op_id, run);
        self.try_call("nodes.write_identity", params)
    }

    fn handoff_params(&self, run: &str) -> Value {
        json!({ "data_dir": self.bee, "run": run })
    }

    fn handoff(&mut self, run: &str) -> Value {
        let params = self.handoff_params(run);
        self.call("nodes.bee_handoff", params)
    }

    fn done(&mut self, handoff: &Path) -> Value {
        self.call("nodes.bee_handoff_done", json!({ "handoff": handoff }))
    }

    fn handoff_dir(&self) -> PathBuf {
        self.grant_root.join("run").join("ant-handoff")
    }

    fn keystore(&self) -> PathBuf {
        self.bee.join("keys").join("swarm.key")
    }

    fn seal(&self) -> PathBuf {
        self.bee.join("keys").join("keystore-password.sealed")
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.bee.join("config.yaml")).unwrap()
    }

    /// `swarm.key`'s SHA-256, if there is one.
    fn digest(&self) -> Option<String> {
        std::fs::read(self.keystore()).ok().map(|b| sha256_hex(&b))
    }

    /// Whether `password` opens `swarm.key` as it is on disk.
    fn opens(&self, password: &str) -> bool {
        let text = std::fs::read_to_string(self.keystore()).unwrap();
        fc_keys::keystore::decrypt(&text, password).is_ok()
    }

    fn secrets(&self) -> SecretsFile {
        match std::fs::read(self.data.join("secrets.json")) {
            Ok(bytes) => SecretsFile::parse(&bytes).unwrap(),
            Err(_) => SecretsFile::new(),
        }
    }

    /// Bee's names in the secrets file, with the digest each is bound to.
    fn entries(&self) -> Vec<(String, String)> {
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

    /// The names in the hand-off directory, sorted.
    fn handed(&self) -> Vec<String> {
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
    fn hold_at(&self, step: &str) {
        let _ = std::fs::remove_file(self.marker("held"));
        let _ = std::fs::remove_file(self.marker("release"));
        std::fs::write(&self.hold, step).unwrap();
    }

    fn marker(&self, suffix: &str) -> PathBuf {
        PathBuf::from(format!("{}.{suffix}", self.hold.display()))
    }

    /// Waits until the core is held at the step, request `id` meanwhile
    /// unanswered.
    fn wait_held(&mut self, id: u64) {
        let until = Instant::now() + Duration::from_secs(30);
        while !self.marker("held").exists() {
            assert!(Instant::now() < until, "never held");
            if let Some(reply) = self.response(id, Duration::from_millis(10)) {
                panic!("answered before it was held: {reply}");
            }
        }
    }

    /// Lets it go on, and holds nothing more.
    fn release(&self) {
        std::fs::write(&self.hold, "").unwrap();
        std::fs::write(self.marker("release"), "").unwrap();
    }

    /// A snapshot of what a refused write must leave as it was.
    fn state(&self) -> State {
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
struct State {
    keystore: Option<String>,
    config: Option<String>,
    entries: Vec<(String, String)>,
    journal: bool,
}

/// A hand-off's file and the password in it.
fn handed_off(reply: &Value) -> (PathBuf, String) {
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
fn age(path: &Path) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
        .unwrap();
}

/// antd's instance lock in the Bee root, held as a live antd holds it
/// (v0.5.77's `acquire_instance_lock`: an exclusive lock on
/// `antd.lock`), by this test process, until dropped.
fn hold_antd_lock(bee: &Path) -> std::fs::File {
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

fn assert_lock_held(reply: &Value) {
    assert_eq!(reply["error"]["code"], "lock_held", "{reply}");
    assert_eq!(reply["error"]["data"]["node"], "bee", "{reply}");
}

/// Design 0013, "The identity write" and "At each Ant start": where a key
/// store answers, the write keeps the password in the entry, bound to the
/// keystore's digest, `config.yaml` has no line, and #946's seal goes. The
/// hand-off is a new 0600 file in a 0700 directory under the Freedom root,
/// named for main's run, holding the password and nothing else, and gone
/// after `done`; a `done` sent again is success, and one for a path that
/// isn't one of the core's hand-offs is refused with nothing removed.
#[test]
fn a_written_identity_is_handed_off_as_a_one_use_file() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    std::fs::create_dir_all(m.bee.join("keys")).unwrap();
    std::fs::write(m.seal(), r#"{"version":2}"#).unwrap();
    let written = m.write("op-1", Some(RUN)).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    let config = m.config();
    assert!(!config.contains("password"), "{config}");
    assert!(
        config.ends_with(&format!("data-dir: {}\n", m.bee.display())),
        "{config}"
    );
    assert!(!m.seal().exists());
    let digest = m.digest().unwrap();
    assert_eq!(m.entries(), [(ENTRY.to_owned(), digest.clone())]);
    assert_eq!(
        m.secrets().entry_key(&EntryName::new(ENTRY).unwrap()),
        Some(Policy::Unattended)
    );

    let reply = m.handoff(RUN);
    let (path, password) = handed_off(&reply);
    assert_eq!(path.parent(), Some(m.handoff_dir().as_path()));
    let name = path.file_name().unwrap().to_str().unwrap();
    let hex = name.strip_prefix(&format!("bee-{RUN}-")).unwrap();
    assert!(
        hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "{name}"
    );
    assert_eq!(password.len(), 64);
    assert!(m.opens(&password));
    assert!(!reply.to_string().contains(&password));
    #[cfg(unix)]
    {
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&m.handoff_dir()), 0o700);
        assert_eq!(mode(&m.grant_root), 0o700);
        assert_eq!(mode(&m.grant_root.join("run")), 0o700);
    }
    // The same password again: one file each.
    let (second, again) = handed_off(&m.handoff(RUN));
    assert_ne!(second, path);
    assert_eq!(again, password);

    assert_eq!(m.done(&path)["result"], json!({}));
    assert!(!path.exists());
    assert_eq!(m.done(&path)["result"], json!({}));
    assert_eq!(m.done(&second)["result"], json!({}));
    assert!(m.handed().is_empty());

    // Not the core's: main's own, another directory, a relative path.
    let main_own = m
        .handoff_dir()
        .join(format!("password-{RUN}-{}", "ab".repeat(8)));
    std::fs::write(&main_own, "main's").unwrap();
    let outside = m.root.path().join(format!("bee-{RUN}-{}", "cd".repeat(16)));
    std::fs::write(&outside, "outside").unwrap();
    for handoff in [
        main_own.clone(),
        outside.clone(),
        PathBuf::from(format!("bee-{RUN}-{}", "cd".repeat(16))),
        m.handoff_dir()
            .join("..")
            .join(format!("bee-{RUN}-{}", "cd".repeat(16))),
    ] {
        let refused = m.done(&handoff);
        assert_eq!(refused["error"]["code"], "invalid_argument", "{refused}");
    }
    assert!(main_own.exists() && outside.exists());
}

/// Design 0013, "Where no key store answers": with no key store on this
/// OS, the write keeps the password in `config.yaml`, as before, and still
/// removes the seal; nothing goes into the secrets file, and a hand-off
/// answers `key_store_unavailable` (main's no-key-store branch).
#[test]
fn with_no_key_store_config_keeps_the_line() {
    let mut m = Main::new("none");
    m.start(&[]);
    m.unlock();
    std::fs::create_dir_all(m.bee.join("keys")).unwrap();
    std::fs::write(m.seal(), r#"{"version":2}"#).unwrap();
    let written = m.write("op-1", Some(RUN)).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    let config = m.config();
    let password = config
        .lines()
        .find_map(|line| line.strip_prefix("password: "))
        .unwrap_or_else(|| panic!("{config}"))
        .to_owned();
    assert!(config.ends_with(&format!("password: {password}\n")));
    assert!(m.opens(&password));
    assert!(!m.seal().exists());
    assert!(m.entries().is_empty());
    assert!(m.keychain.calls.is_empty());
    let reply = m.handoff(RUN);
    assert_eq!(reply["error"]["code"], "key_store_unavailable", "{reply}");
    assert_eq!(reply["error"]["data"]["reason"], "unsupported", "{reply}");
    assert!(m.handed().is_empty());
}

/// Design 0013, T2 and "The identity write": a key store that is there but
/// doesn't answer this time (`timeout`) refuses the write with nothing
/// changed; one that answers definitively that there is none
/// (`no_service`) sends the password into `config.yaml` in the same
/// request, leaves no `pending` item, and the start remembers it.
#[test]
fn a_key_store_gone_keeps_the_line_and_one_that_doesnt_answer_refuses() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.keychain.create_answer =
        Some(json!({ "ok": false, "error": "unavailable", "reason": "timeout" }));
    let refused = m.write("op-1", None).unwrap();
    assert_eq!(
        refused["error"]["code"], "key_store_unavailable",
        "{refused}"
    );
    assert_eq!(refused["error"]["data"]["reason"], "timeout", "{refused}");
    assert!(!m.keystore().exists() && !m.bee.join("config.yaml").exists());
    assert!(m.entries().is_empty());
    assert!(!m.data.join("node-identity-journal.json").exists());

    m.keychain.create_answer =
        Some(json!({ "ok": false, "error": "unavailable", "reason": "no_service" }));
    let written = m.write("op-2", None).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    let config = m.config();
    let password = config
        .lines()
        .find_map(|line| line.strip_prefix("password: "))
        .unwrap_or_else(|| panic!("{config}"))
        .to_owned();
    assert!(m.opens(&password));
    assert!(m.entries().is_empty());
    assert_eq!(m.secrets().pending(Policy::Unattended), None);
    let reply = m.handoff(RUN);
    assert_eq!(reply["error"]["code"], "key_store_unavailable", "{reply}");
    assert_eq!(reply["error"]["data"]["reason"], "no_service", "{reply}");
}

/// Design 0013, 5.4c: the entry for a keystore is the name bound to
/// `swarm.key` as the core reads it now. Another keystore in its place has
/// no entry (`not_found`, and nothing removed); the keystore back, its
/// entry serves again.
#[test]
fn the_entry_is_bound_to_swarm_key_as_it_is_now() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-1", None).unwrap();
    let keystore = std::fs::read(m.keystore()).unwrap();
    let entries = m.entries();
    let (path, password) = handed_off(&m.handoff(RUN));
    m.done(&path);

    let mut other = keystore.clone();
    let last = other.len() - 2;
    other[last] ^= 1;
    std::fs::write(m.keystore(), &other).unwrap();
    let reply = m.handoff(RUN);
    assert_eq!(reply["error"]["code"], "not_found", "{reply}");
    assert_eq!(m.entries(), entries);
    assert!(m.handed().is_empty());

    std::fs::write(m.keystore(), &keystore).unwrap();
    let (path, again) = handed_off(&m.handoff(RUN));
    assert_eq!(again, password);
    m.done(&path);
}

/// A dead `Unattended` key (a profile copied to another computer, a reset
/// keyring): the re-injection still writes the identity, with the password
/// in `config.yaml`, and changes nothing in the secrets file; the new
/// keystore has no entry, so main adopts the line (PRF-7h).
#[test]
fn a_dead_key_store_item_keeps_the_line_and_the_file() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let entries = m.entries();
    let file = std::fs::read(m.data.join("secrets.json")).unwrap();
    m.keychain.items.clear();
    let written = m.write("op-1", None).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    let config = m.config();
    let password = config
        .lines()
        .find_map(|line| line.strip_prefix("password: "))
        .unwrap_or_else(|| panic!("{config}"))
        .to_owned();
    assert!(m.opens(&password));
    assert_eq!(std::fs::read(m.data.join("secrets.json")).unwrap(), file);
    assert_eq!(m.entries(), entries);
    let reply = m.handoff(RUN);
    assert_eq!(reply["error"]["code"], "not_found", "{reply}");
}

/// Design 0013, "Keystore-less starts" (T4): with no keystore and no
/// entry, a hand-off mints a password (32 random bytes in hex) and keeps
/// it as the entry bound to no keystore, without a vault. It serves while
/// there is no keystore, the Bee root gone included; a keystore antd made
/// has no entry; the identity write replaces it.
#[test]
fn a_keystore_less_start_mints_an_entry_bound_to_none() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    let (path, password) = handed_off(&m.handoff(RUN));
    assert!(password.len() == 64 && password.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(m.entries(), [(ENTRY.to_owned(), "none".to_owned())]);
    m.done(&path);
    let (path, again) = handed_off(&m.handoff(RUN));
    assert_eq!(again, password);
    m.done(&path);

    // A keystore antd made under it: no entry for it, nothing removed.
    std::fs::create_dir_all(m.bee.join("keys")).unwrap();
    std::fs::write(m.keystore(), "antd's keystore").unwrap();
    let reply = m.handoff(RUN);
    assert_eq!(reply["error"]["code"], "not_found", "{reply}");
    assert_eq!(m.entries(), [(ENTRY.to_owned(), "none".to_owned())]);

    // No Bee root at all: no keystore, and nothing settled.
    std::fs::remove_dir_all(&m.bee).unwrap();
    let (path, again) = handed_off(&m.handoff(RUN));
    assert_eq!(again, password);
    m.done(&path);

    // The re-injection replaces it with the keystore's own.
    m.unlock();
    let written = m.write("op-1", None).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    assert_eq!(m.entries(), [(ENTRY.to_owned(), m.digest().unwrap())]);
    let (path, password) = handed_off(&m.handoff(RUN));
    assert!(m.opens(&password));
    m.done(&path);
}

/// Design 0013, PRF-7g's row: a crash at each step of the write leaves
/// the old pair or the new, and the next Bee request settles the two
/// names: the one bound to `swarm.key` stays, as `bee-keystore-password`.
#[test]
fn a_crash_at_each_step_of_the_write_leaves_the_old_pair_or_the_new() {
    for step in STEPS {
        let mut m = Main::new("secret-service");
        m.start(&[]);
        m.unlock();
        m.write("op-0", None).unwrap();
        let old = m.digest().unwrap();

        m.start(&[(CRASH, step)]);
        m.unlock();
        assert!(m.write("op-1", None).is_none(), "{step}");
        assert_eq!(m.core().exit_code(Duration::from_secs(10)), 99, "{step}");

        // The next start recovers a committed journal.
        m.start(&[]);
        let now = m.digest().unwrap();
        assert_eq!(now != old, committed_at(step), "{step}");
        let names: Vec<String> = m.entries().into_iter().map(|(name, _)| name).collect();
        let next_left = matches!(
            step,
            "after-bee-stage" | "after-bee-node-commit" | "after-bee-journal"
        );
        assert_eq!(
            names.contains(&ENTRY_NEXT.to_owned()),
            next_left,
            "{step}: {names:?}"
        );
        let (path, password) = handed_off(&m.handoff(RUN));
        assert!(m.opens(&password), "{step}");
        assert_eq!(m.entries(), [(ENTRY.to_owned(), now.clone())], "{step}");
        m.done(&path);
    }
}

/// Design 0013, "The Bee lock", and PRF-7g's row: a hand-off racing an
/// identity write, held at each of its steps, waits for it; let go, the
/// write installs and the hand-off answers the new keystore's password;
/// killed there instead, the next start's hand-off answers the password of
/// whichever keystore is on disk. No hand-off answers while the write holds
/// the lock, and none answers the other generation's password.
#[test]
fn a_hand_off_racing_a_write_waits_for_it_at_each_step() {
    for step in STEPS {
        for kill in [false, true] {
            let mut m = Main::new("secret-service");
            m.start(&[]);
            m.unlock();
            m.write("op-0", None).unwrap();
            let old = m.digest().unwrap();

            m.hold_at(step);
            let params = m.write_params("op-1", Some(RUN));
            let write = m.send("nodes.write_identity", params);
            m.wait_held(write);
            let params = m.handoff_params(RUN);
            let handoff = m.send("nodes.bee_handoff", params);
            assert!(
                m.response(handoff, Duration::from_millis(800)).is_none(),
                "{step}: a hand-off answered while the write held the lock"
            );
            if kill {
                m.core = None;
                m.release();
                m.start(&[]);
                assert_eq!(m.digest().unwrap() != old, committed_at(step), "{step}");
                let (path, password) = handed_off(&m.handoff(RUN));
                assert!(m.opens(&password), "{step}");
                assert_eq!(m.entries(), [(ENTRY.to_owned(), m.digest().unwrap())]);
                m.done(&path);
            } else {
                m.release();
                let written = m.response(write, Duration::from_secs(60)).unwrap();
                assert_eq!(
                    written["result"]["status"], "installed",
                    "{step}: {written}"
                );
                let reply = m.response(handoff, Duration::from_secs(60)).unwrap();
                let (path, password) = handed_off(&reply);
                assert_ne!(m.digest().unwrap(), old);
                assert!(m.opens(&password), "{step}");
                m.done(&path);
            }
        }
    }
}

/// Design 0013, "The Bee lock": a write that finds a hand-off holding the
/// lock (here waiting on the key store, as on a prompt) waits at most 5 s,
/// then answers `lock_held` with nothing changed; the hand-off then
/// answers the keystore's password.
#[test]
fn a_write_behind_a_held_hand_off_answers_lock_held_within_5_s() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let before = m.state();

    m.hold_at("bee-handoff-locked");
    let params = m.handoff_params(RUN);
    let handoff = m.send("nodes.bee_handoff", params);
    m.wait_held(handoff);
    let started = Instant::now();
    let reply = m.write("op-1", Some(RUN)).unwrap();
    let waited = started.elapsed();
    assert_lock_held(&reply);
    assert!(
        waited >= Duration::from_millis(4500) && waited < Duration::from_secs(12),
        "{waited:?}"
    );
    assert_eq!(m.state(), before);
    let status = m.call("nodes.op_status", json!({ "op_id": "op-1" }));
    assert_eq!(status["result"]["status"], "not_committed", "{status}");

    m.release();
    let reply = m.response(handoff, Duration::from_secs(60)).unwrap();
    let (path, password) = handed_off(&reply);
    assert!(m.opens(&password));
    m.done(&path);
}

/// Design 0013, "A live hand-off is a lease": paused after
/// `bee_handoff`'s answer, an identity write answers `lock_held` with
/// nothing changed, before and after a core restart, since the lease is
/// the file; once `done` has removed it, the write goes through.
#[test]
fn a_live_hand_off_holds_writes_off_across_a_restart_until_done() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let (path, password) = handed_off(&m.handoff(RUN));
    let before = m.state();

    let reply = m.write("op-1", Some(RUN)).unwrap();
    assert_lock_held(&reply);
    assert_eq!(m.state(), before);

    m.start(&[]);
    m.unlock();
    let reply = m.write("op-2", Some(RUN)).unwrap();
    assert_lock_held(&reply);
    assert_eq!(m.state(), before);
    // A write without a run sweeps nothing: still held.
    let reply = m.write("op-3", None).unwrap();
    assert_lock_held(&reply);
    assert!(path.exists() && m.opens(&password));

    assert_eq!(m.done(&path)["result"], json!({}));
    let written = m.write("op-4", Some(RUN)).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    assert!(!m.opens(&password));
}

/// Design 0013, "The sweep" (as amended after #570's round 2): at each
/// `bee_handoff`, and at a Bee write that names main's run, what is stale
/// goes: another run's hand-off once antd's lock is free and it is older
/// than the hand-off's 70 s, and anything that is no hand-off, through the
/// directory's handle and following no link. The request's own run's stay,
/// across a core restart too, and so does another run's that is still
/// young. Main's own file of the run is a lease.
#[test]
fn the_sweep_takes_what_is_stale_and_spares_the_rest() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let (first, _) = handed_off(&m.handoff(RUN));
    // A core restart within the run: its file stays for antd.
    m.start(&[]);
    m.unlock();
    let (second, _) = handed_off(&m.handoff(RUN));
    assert!(first.exists() && second.exists());

    // A new main's run: the old run's files, still young, hold it off.
    let before = m.state();
    let reply = m.write("op-1", Some(OTHER_RUN)).unwrap();
    assert_lock_held(&reply);
    assert_eq!(m.state(), before);
    assert!(first.exists() && second.exists());
    // Past the hand-off's deadline, with no antd's lock: swept, and on.
    age(&first);
    age(&second);
    let written = m.write("op-1", Some(OTHER_RUN)).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    assert!(!first.exists() && !second.exists());

    // A hand-off of that run sweeps what is stale, and spares its run's
    // own, the core's and main's, and another run's still young.
    let (own, _) = handed_off(&m.handoff(OTHER_RUN));
    let dir = m.handoff_dir();
    let mains = dir.join(format!("password-{OTHER_RUN}-{}", "ab".repeat(8)));
    std::fs::write(&mains, "main's").unwrap();
    let young = dir.join(format!("bee-{RUN}-{}", "ef".repeat(16)));
    std::fs::write(&young, "x").unwrap();
    let target = m.root.path().join("target");
    std::fs::write(&target, "kept").unwrap();
    let stale = [
        dir.join(format!("password-{RUN}-{}", "ab".repeat(8))),
        dir.join(format!("bee-{RUN}-{}", "cd".repeat(16))),
    ];
    for file in &stale {
        std::fs::write(file, "x").unwrap();
        age(file);
    }
    for stray in [dir.join("password-0123456789abcdef"), dir.join("stray")] {
        std::fs::write(stray, "x").unwrap();
    }
    std::fs::create_dir_all(dir.join("nested").join("deeper")).unwrap();
    std::fs::write(dir.join("nested").join("deeper").join("file"), "x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, dir.join("link")).unwrap();
    let (again, _) = handed_off(&m.handoff(OTHER_RUN));
    let name = |path: &Path| path.file_name().unwrap().to_str().unwrap().to_owned();
    let mut expected = vec![name(&own), name(&mains), name(&young), name(&again)];
    expected.sort();
    assert_eq!(m.handed(), expected);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");

    // Main's own file of the run, and the young one, hold writes off.
    m.done(&own);
    m.done(&again);
    let reply = m.write("op-2", Some(OTHER_RUN)).unwrap();
    assert_lock_held(&reply);
    std::fs::remove_file(&mains).unwrap();
    let reply = m.write("op-2", Some(OTHER_RUN)).unwrap();
    assert_lock_held(&reply);
    std::fs::remove_file(&young).unwrap();
    let written = m.write("op-3", Some(OTHER_RUN)).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
}

/// #570's review, rounds 2 and 3: a run id is no proof that the old
/// hand-off's antd is gone. A main killed after its hand-off leaves its
/// file, and its antd running, an orphan holding `antd.lock` (here this
/// test holds it): a new main's write answers `lock_held` with nothing
/// changed, and so does a held `antd.lock` alone. With the lock let go and
/// the file still younger than the hand-off's 70 s: still `lock_held`.
/// Aged past it, the dead main's lease ends: the file is swept and the
/// write goes through. That proves nothing about an orphan suspended
/// before its lock, which no age can; such an orphan is safe by antd's own
/// order (it reads `swarm.key` only under its lock and exits on a password
/// that doesn't open it: design 0013, 5.4c, a check at each ant pin).
#[test]
fn an_orphaned_antd_holds_writes_off_and_a_dead_main_s_hand_off_ends() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let (path, password) = handed_off(&m.handoff(RUN));
    let antd = hold_antd_lock(&m.bee);
    // Main killed and started again: a new run, and a new core.
    m.start(&[]);
    m.unlock();
    let before = m.state();
    let reply = m.write("op-1", Some(OTHER_RUN)).unwrap();
    assert_lock_held(&reply);
    assert_eq!(m.state(), before);
    assert!(path.exists() && m.opens(&password));
    // Its own hand-off's sweep leaves the orphan's file too.
    let (own, _) = handed_off(&m.handoff(OTHER_RUN));
    m.done(&own);
    assert!(path.exists());

    drop(antd);
    let reply = m.write("op-1", Some(OTHER_RUN)).unwrap();
    assert_lock_held(&reply);
    assert_eq!(m.state(), before);

    age(&path);
    let written = m.write("op-1", Some(OTHER_RUN)).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    assert!(!path.exists());

    let antd = hold_antd_lock(&m.bee);
    let before = m.state();
    let reply = m.write("op-2", Some(OTHER_RUN)).unwrap();
    assert_lock_held(&reply);
    assert_eq!(m.state(), before);
    drop(antd);
    let written = m.write("op-2", Some(OTHER_RUN)).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
}

/// Whether `antd.lock` in the Bee root can be taken now, as an antd
/// starting would take it (fs4's `try_lock`): taken and let go at once.
fn antd_lock_free(bee: &Path) -> bool {
    let file = std::fs::File::options()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(bee.join("antd.lock"))
        .unwrap();
    match file.try_lock() {
        Ok(()) => true,
        Err(std::fs::TryLockError::WouldBlock) => false,
        Err(std::fs::TryLockError::Error(e)) => panic!("{e}"),
    }
}

/// #570's review, round 4: a keystore-less start's orphan. With no
/// `swarm.key` yet, an antd that read its password and only now takes its
/// lock would find no keystore and run on an identity of its own, so the
/// write holds `antd.lock` itself from before it reads `swarm.key` through
/// the install, the settlement and the fold. Held between the journal's
/// commit and its install (`swarm.key` still absent), a process that tries
/// the lock as antd does can't take it; let go, the write installs the
/// core's keystore, and the lock is free again. A write that fails lets it
/// go too.
#[test]
fn a_keystore_less_write_holds_antd_s_lock_until_its_keystore_lands() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    // A keystore-less start: its hand-off minted a password, and no
    // keystore is there.
    let (path, _) = handed_off(&m.handoff(RUN));
    m.done(&path);
    m.unlock();
    assert!(!m.keystore().exists());
    for step in ["bee-antd-taken", "after-bee-node-commit", "after-bee-fold"] {
        m.hold_at(step);
        let params = m.write_params(&format!("op-{step}"), Some(RUN));
        let write = m.send("nodes.write_identity", params);
        m.wait_held(write);
        assert!(!antd_lock_free(&m.bee), "{step}: an antd could start");
        m.release();
        let written = m.response(write, Duration::from_secs(60)).unwrap();
        assert_eq!(
            written["result"]["status"], "installed",
            "{step}: {written}"
        );
        assert!(antd_lock_free(&m.bee), "{step}: the lock wasn't let go");
        let (path, password) = handed_off(&m.handoff(RUN));
        assert!(m.opens(&password), "{step}");
        m.done(&path);
        // The next case starts keystore-less again.
        std::fs::remove_file(m.keystore()).unwrap();
    }
    // A write refused after it took the lock (its key store didn't answer)
    // lets it go.
    m.keychain.create_answer =
        Some(json!({ "ok": false, "error": "unavailable", "reason": "timeout" }));
    // No key in the file any more, so the write must make one.
    std::fs::remove_file(m.data.join("secrets.json")).unwrap();
    let refused = m.write("op-refused", None).unwrap();
    assert_eq!(
        refused["error"]["code"], "key_store_unavailable",
        "{refused}"
    );
    assert!(antd_lock_free(&m.bee));
}

/// #570's review, round 4: a crash between a Bee journal's commit and its
/// install, then an antd that took `antd.lock` meanwhile (an orphan): the
/// next start's recovery leaves the journal pending rather than install a
/// keystore under it; once the lock is free, the following start finishes
/// it.
#[test]
fn recovery_installs_a_bee_keystore_only_under_antd_s_lock() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let old = m.digest().unwrap();
    m.start(&[(CRASH, "after-bee-node-commit")]);
    m.unlock();
    assert!(m.write("op-1", None).is_none());
    assert_eq!(m.core().exit_code(Duration::from_secs(10)), 99);
    let antd = hold_antd_lock(&m.bee);
    m.core = None;
    let mut core = common::spawn_env(
        "serve",
        &m.data,
        &m.locks,
        &["--node-root", &format!("bee={}", m.bee.display())],
        &[(BACKEND, m.backend)],
    );
    let hello = core.hello();
    assert_eq!(
        hello["result"]["node_recovery"]["status"], "pending_recovery",
        "{hello}"
    );
    assert_eq!(m.digest().unwrap(), old);
    drop(core);
    drop(antd);
    m.start(&[]);
    assert_ne!(m.digest().unwrap(), old);
    let (path, password) = handed_off(&m.handoff(RUN));
    assert!(m.opens(&password));
    m.done(&path);
}

/// #570's review, rounds 1 and 2: the pass over the hand-off directory is
/// read as it comes and bounded by the write's 5 s, entry by entry. Many
/// top-level entries (each look and each removal stalled 20 ms: 300
/// entries, 12 s, and a deep one) can't be judged in that time, so a write
/// fails closed, `lock_held` within the bound, leaving the rest for the
/// next sweep; each write sweeps more, and one finds the directory clear.
/// How many writes that takes is the runner's: macOS's runners took more
/// than eight (#570's CI), so each `lock_held` must have removed something
/// and the writes go on until one installs.
#[test]
fn a_scan_the_bound_cuts_short_fails_closed_and_the_next_goes_on() {
    let mut m = Main::new("secret-service");
    m.start(&[("FREEDOM_CORED_TEST_SWEEP_DELAY_MS", "20")]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let (path, _) = handed_off(&m.handoff(RUN));
    m.done(&path);
    let dir = m.handoff_dir();
    for i in 0..300 {
        std::fs::write(dir.join(format!("stray-{i}")), "x").unwrap();
    }
    let deep = dir.join(format!("bee-{OTHER_RUN}-{}", "ab".repeat(16)));
    std::fs::create_dir_all(&deep).unwrap();
    for i in 0..50 {
        std::fs::write(deep.join(format!("f{i}")), "x").unwrap();
    }
    // What is left to sweep: each entry, and what is in the deep one.
    let left = |dir: &Path| -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                1 + if entry.file_type().unwrap().is_dir() {
                    std::fs::read_dir(entry.path()).map_or(0, Iterator::count)
                } else {
                    0
                }
            })
            .sum()
    };
    let before = m.state();
    let mut remaining = left(&dir);
    let mut answers = Vec::new();
    for attempt in 0..60 {
        let started = Instant::now();
        let reply = m.write(&format!("op-{}", attempt + 1), Some(RUN)).unwrap();
        let took = started.elapsed();
        assert!(took < Duration::from_secs(10), "{attempt}: {took:?}");
        if reply["result"]["status"] == "installed" {
            answers.push("installed".to_owned());
            break;
        }
        assert_lock_held(&reply);
        assert_eq!(m.state(), before);
        let now = left(&dir);
        answers.push(format!("lock_held in {took:?}, {now} left"));
        assert!(now < remaining, "no entry swept: {answers:?}");
        remaining = now;
    }
    assert!(answers[0].starts_with("lock_held"), "{answers:?}");
    assert_eq!(
        answers.last().map(String::as_str),
        Some("installed"),
        "{answers:?}"
    );
    assert!(m.handed().is_empty(), "{:?}", m.handed());
}

/// #570's review, round 2: the hand-off directory is bound to the one this
/// core checked. Renamed and replaced after a hand-off, a write answers
/// `lock_held` (the moved one may hold a live lease), `done` `storage` with
/// the file left, and a hand-off `storage`. Swapped between a hand-off's
/// file and its answer, no path is answered, and the file goes again
/// through the directory it was made in. On Windows that swap can't
/// happen: a directory with a file in it open can't be renamed, and the
/// core holds the hand-off open until it answers, so the path is answered.
#[test]
fn a_hand_off_directory_swapped_after_its_check_fails_closed() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let (path, _) = handed_off(&m.handoff(RUN));
    let dir = m.handoff_dir();
    let away = m.grant_root.join("run").join("away");
    std::fs::rename(&dir, &away).unwrap();
    std::fs::create_dir(&dir).unwrap();
    let before = m.state();
    let reply = m.write("op-1", Some(RUN)).unwrap();
    assert_lock_held(&reply);
    assert_eq!(m.state(), before);
    let done = m.done(&path);
    assert_eq!(done["error"]["code"], "storage", "{done}");
    assert!(away.join(path.file_name().unwrap()).exists());
    let reply = m.handoff(RUN);
    assert_eq!(reply["error"]["code"], "storage", "{reply}");
    assert_eq!(reply["error"]["data"]["kind"], "handoff_moved", "{reply}");
    assert!(m.handed().is_empty());

    // A new core checks afresh; then a swap between the file and the answer.
    m.start(&[]);
    m.hold_at("after-bee-handoff-file");
    let params = m.handoff_params(RUN);
    let handoff = m.send("nodes.bee_handoff", params);
    m.wait_held(handoff);
    let made = m.handed();
    assert_eq!(made.len(), 1, "{made:?}");
    let swapped = m.grant_root.join("run").join("swapped");
    #[cfg(not(windows))]
    {
        std::fs::rename(&dir, &swapped).unwrap();
        std::fs::create_dir(&dir).unwrap();
        m.release();
        let reply = m.response(handoff, Duration::from_secs(30)).unwrap();
        assert_eq!(reply["error"]["code"], "storage", "{reply}");
        assert_eq!(reply["error"]["data"]["kind"], "handoff_moved", "{reply}");
        assert!(!swapped.join(&made[0]).exists());
    }
    #[cfg(windows)]
    {
        let refused = std::fs::rename(&dir, &swapped).unwrap_err();
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{refused}"
        );
        m.release();
        let reply = m.response(handoff, Duration::from_secs(30)).unwrap();
        let (path, _) = handed_off(&reply);
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some(made[0].as_str())
        );
        assert!(m.done(&path).get("error").is_none());
        assert!(m.handed().is_empty(), "{:?}", m.handed());
    }
}

/// Review of #570, round 1: a hand-off whose work ends after its claim
/// time (2 s before its deadline) but before the deadline itself answers
/// `deadline`, from the worker, and leaves no file.
#[test]
fn a_hand_off_past_its_claim_time_answers_deadline() {
    let mut m = Main::new("secret-service");
    m.start(&[("FREEDOM_CORED_TEST_BEE_HANDOFF_DEADLINE_MS", "4000")]);
    m.unlock();
    m.write("op-0", None).unwrap();
    m.hold_at("before-bee-handoff-file");
    let started = Instant::now();
    let params = m.handoff_params(RUN);
    let handoff = m.send("nodes.bee_handoff", params);
    m.wait_held(handoff);
    // Past the claim time (2 s), short of the deadline (4 s).
    let release = started + Duration::from_millis(2500);
    std::thread::sleep(release.saturating_duration_since(Instant::now()));
    m.release();
    let reply = m.response(handoff, Duration::from_secs(10)).unwrap();
    let took = started.elapsed();
    assert_eq!(reply["error"]["code"], "deadline", "{reply}");
    assert!(took < Duration::from_millis(3900), "{took:?}");
    assert!(m.handed().is_empty(), "{:?}", m.handed());
}

/// Review of #570, round 1: `run/` and `run/ant-handoff/` are managed
/// directories, as main's `openDir` manages them: ones already there,
/// open to other accounts, are narrowed to 0700 before a hand-off is made
/// in them.
#[cfg(unix)]
#[test]
fn an_open_hand_off_tree_is_narrowed_to_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    std::fs::create_dir_all(m.handoff_dir()).unwrap();
    for dir in [m.grant_root.join("run"), m.handoff_dir()] {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // A Freedom root another account could write: narrowed too (round 2).
    std::fs::set_permissions(&m.grant_root, std::fs::Permissions::from_mode(0o777)).unwrap();
    let (path, password) = handed_off(&m.handoff(RUN));
    assert!(m.opens(&password));
    assert_eq!(mode(&m.grant_root.join("run")), 0o700);
    assert_eq!(mode(&m.handoff_dir()), 0o700);
    assert_eq!(mode(&path), 0o600);
    m.done(&path);
}

/// A committed Bee journal not yet installed (an install that failed after
/// the commit): a hand-off reads and settles nothing until recovery has
/// run, so the keystore about to land keeps its staged entry.
#[test]
fn a_hand_off_waits_for_a_committed_write_to_be_recovered() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    let mut files = Vec::new();
    for (target, contents) in [
        (m.keystore(), "new key"),
        (m.bee.join("config.yaml"), "new config"),
    ] {
        let staged = PathBuf::from(format!("{}.freedom-new", target.display()));
        std::fs::write(&staged, contents).unwrap();
        files.push(json!({ "target": target, "staged": staged, "sha256": sha256_hex(contents.as_bytes()) }));
    }
    files.push(json!({ "target": m.seal(), "remove": true }));
    let journal = json!({ "op_id": "op-stuck", "node": "bee", "root": m.bee, "files": files });
    std::fs::write(
        m.data.join("node-identity-journal.json"),
        journal.to_string(),
    )
    .unwrap();
    let entries = m.entries();
    let reply = m.handoff(RUN);
    assert_eq!(reply["error"]["code"], "storage", "{reply}");
    assert_eq!(
        reply["error"]["data"]["kind"], "pending_recovery",
        "{reply}"
    );
    assert_eq!(m.entries(), entries);
    assert!(m.handed().is_empty());
}

/// Parameters are checked before anything runs: `data_dir` must be the Bee
/// root `serve`'s `--node-root` names, `run` the intent journal's form;
/// the methods are main's own; a write's `run` too.
#[test]
fn the_methods_check_their_parameters() {
    let mut m = Main::new("secret-service");
    m.start(&[]);
    let elsewhere = m.root.path().join("elsewhere");
    for params in [
        json!({ "data_dir": elsewhere, "run": RUN }),
        json!({ "data_dir": "relative", "run": RUN }),
        json!({ "data_dir": m.bee, "run": "short" }),
        json!({ "data_dir": m.bee, "run": "has/slash-aaaa" }),
        json!({ "data_dir": m.bee }),
    ] {
        let reply = m.call("nodes.bee_handoff", params.clone());
        assert_eq!(
            reply["error"]["code"], "invalid_argument",
            "{params}: {reply}"
        );
    }
    assert!(m.handed().is_empty());
    assert!(m.entries().is_empty());
    for (method, params) in [
        ("nodes.bee_handoff", m.handoff_params(RUN)),
        (
            "nodes.bee_handoff_done",
            json!({ "handoff": m.handoff_dir().join("x") }),
        ),
    ] {
        let id = m.next_id;
        m.next_id += 1;
        let reply = m.core().call(id, method, params);
        assert_eq!(reply["error"]["code"], "forbidden", "{method}: {reply}");
    }
    m.unlock();
    let mut params = m.write_params("op-1", None);
    params["run"] = json!("bad run");
    let reply = m.call("nodes.write_identity", params);
    assert_eq!(reply["error"]["code"], "invalid_argument", "{reply}");
}
