//! DPAPI's `Unattended` backend through the helper and the core (design
//! 0013, "DPAPI's blob" and "Forgetting an item"; PRF-7e).
//!
//! - **Through the core, on every OS:** the test plays main. On Windows it
//!   runs the real helper for each `shell.keystore` request, as main does:
//!   argv from the request's fixed-form fields, and stdin a pipe carrying
//!   `sealed`'s decoded bytes for an `open`, the null device otherwise.
//!   Elsewhere the core offers DPAPI's `Unattended` through the backend
//!   hook, and the test answers as DPAPI would (a blob opens only for the
//!   item it was made for, and only whole), so the same flows run on every
//!   OS:
//!   - `create`, then `open` in a fresh helper, and again after the core
//!     restarts, from the blob in the secrets file; the blob in no argv;
//!   - a dropped key leaves no record and copies no blob, and no `forget`
//!     ever goes out (a stray one answers `ok`, below);
//!   - a `pending` DPAPI id a killed helper left is dropped at the next
//!     start with no call;
//!   - `invalidated`, with nothing deleted and each secret on its fallback
//!     path: a blob changed in one byte, cut short, sent with another
//!     item's id, or made under no entropy;
//!   - a replace: a `create` and the write that drops the old blob, with no
//!     helper run for the old one, and the new key opening in a fresh
//!     helper;
//!   - 0013's D7 test: the key created, opened, replaced and forgotten
//!     after `serve` has confined itself, each `open` with the blob the
//!     confined `serve` read from its own secrets file.
//! - **The helper itself, on Windows:** create and open in fresh helpers,
//!   the blob refused anywhere but on an `open`'s stdin, a stray `forget`,
//!   each blob DPAPI refuses `invalidated`, the entropy as the design
//!   spells it, a replace as one write of the secrets file, and children
//!   refused by its job.
//! - **On every OS:** a refused confinement answers `backend`/`confine`;
//!   and a key that opens to 32 wrong bytes (a corrupted DPAPI result that
//!   still has the size) opens no entry, deletes nothing, and leaves each
//!   secret on its fallback path (Codex's point on PRF-7d).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fc_keystore::{Policy, SecretsFile};
use serde_json::{Value, json};

use common::BIN;

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSWORD: &str = "testpass1";
/// DPAPI's `Unattended`, offered by the core on any OS.
const DPAPI: (&str, &str) = ("FREEDOM_CORED_TEST_KEYSTORE_BACKEND", "dpapi");
const TEST_METHODS: (&str, &str) = ("FREEDOM_CORED_TEST_METHODS", "1");
const EXIT_AFTER_STORE: &str = "FREEDOM_CORED_TEST_KEYSTORE_EXIT_AFTER_STORE";
/// DPAPI's entropy starts with this, then the item id's 16 bytes.
const ENTROPY_LABEL: &[u8] = b"freedom-keystore/1 dpapi";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    STANDARD.encode(bytes)
}

/// The OS's RNG, for the test's own keys and seals.
struct OsRng;

impl rand_core::TryRng for OsRng {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).unwrap();
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRng {}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

fn fresh_item() -> String {
    hex(&random::<16>())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The entropy as the design spells it, apart from the helper's code: the
/// label's ASCII bytes, then the item id's 16 bytes.
fn spelled_entropy(item: &str) -> Vec<u8> {
    let mut entropy = ENTROPY_LABEL.to_vec();
    entropy.extend_from_slice(&unhex(item));
    entropy
}

/// fc-sys's `CryptProtectData`, for a blob the test makes itself.
#[cfg(windows)]
fn protect(data: &[u8], entropy: &[u8]) -> Vec<u8> {
    fc_sys::dpapi::protect(data, entropy).unwrap()
}

#[cfg(not(windows))]
fn protect(_data: &[u8], _entropy: &[u8]) -> Vec<u8> {
    unreachable!("DPAPI is Windows'")
}

fn spellings(key: &[u8]) -> Vec<String> {
    vec![
        hex(key),
        hex(key).to_uppercase(),
        STANDARD.encode(key),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key),
    ]
}

/// Whether `haystack` holds `needle`, raw or in any common spelling.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    let text = String::from_utf8_lossy(haystack);
    haystack.windows(needle.len()).any(|w| w == needle)
        || spellings(needle).iter().any(|s| text.contains(s.as_str()))
}

fn reply_key() -> (fc_seal::RecipientKey, String) {
    let pair = fc_seal::RecipientKey::generate(&mut OsRng).unwrap();
    let public = b64(pair.public_key());
    (pair, public)
}

/// What an answer's seal binds, spelled out apart from the core: the
/// label, 0, the op, 0, the item, and for a blob 0 and its SHA-256.
fn aad(op: &str, item: &str, blob: Option<&[u8]>) -> Vec<u8> {
    use sha2::Digest as _;
    let mut aad = b"freedom-keystore/1\0".to_vec();
    aad.extend_from_slice(op.as_bytes());
    aad.push(0);
    aad.extend_from_slice(item.as_bytes());
    if let Some(blob) = blob {
        aad.push(0);
        aad.extend_from_slice(&sha2::Sha256::digest(blob));
    }
    aad
}

/// `key` sealed to the request's `reply_key` for its op and item, with a
/// `create`'s blob beside it: the answer the helper gives.
fn sealed_answer(params: &Value, key: &[u8; 32], blob: Option<&[u8]>) -> Value {
    let op = params["op"].as_str().unwrap();
    let item = params["item"].as_str().unwrap();
    let reply: [u8; 32] = STANDARD
        .decode(params["reply_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let seal = fc_seal::seal_with(
        &reply,
        key,
        b"freedom-keystore/1",
        &aad(op, item, blob),
        &mut OsRng,
    )
    .unwrap();
    let mut bytes = seal.enc.to_vec();
    bytes.extend_from_slice(&seal.ciphertext);
    match blob {
        Some(blob) => json!({ "ok": true, "sealed": b64(blob), "key": b64(bytes) }),
        None => json!({ "ok": true, "key": b64(bytes) }),
    }
}

/// The key a `create` or `open` answer seals, opened with the request's
/// private half; a `create`'s blob is the answer's own.
fn opened(answer: &Value, pair: fc_seal::RecipientKey, op: &str, item: &str) -> [u8; 32] {
    assert_eq!(answer["ok"], true, "{answer}");
    let members: Vec<&String> = answer.as_object().unwrap().keys().collect();
    let blob = match op {
        "create" => {
            assert_eq!(members, ["ok", "sealed", "key"], "{answer}");
            let blob = STANDARD.decode(answer["sealed"].as_str().unwrap()).unwrap();
            assert!((1..=1024).contains(&blob.len()), "{}", blob.len());
            Some(blob)
        }
        _ => {
            assert_eq!(members, ["ok", "key"], "{answer}");
            None
        }
    };
    let sealed = STANDARD.decode(answer["key"].as_str().unwrap()).unwrap();
    assert_eq!(sealed.len(), 80);
    *pair
        .open_with(
            &sealed[..32],
            &sealed[32..],
            b"freedom-keystore/1",
            &aad(op, item, blob.as_deref()),
        )
        .expect("the answer opens under the request's key, op, item and blob")
}

// ----- The helper, run as main runs it

/// What main saw of one helper run.
struct Run {
    line: Option<Value>,
    /// Everything on stdout, at most 4 KiB and one byte.
    stdout: Vec<u8>,
    status: Option<i32>,
}

impl Run {
    /// The one line, within 4 KiB, after a clean exit.
    fn answer(&self) -> &Value {
        assert!(self.stdout.len() <= 4096, "answer over 4 KiB");
        assert_eq!(self.status, Some(0));
        self.line.as_ref().expect("one line")
    }
}

/// Runs the helper with `args`, stdin the null device or a pipe carrying
/// `stdin`, and `env` besides the test's own; killed past 60 s.
fn helper(args: &[String], stdin: Option<&[u8]>, env: &[(String, String)]) -> Run {
    let mut command = Command::new(BIN);
    command
        .arg("keystore")
        .args(args)
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = {
        let _spawning = common::spawning();
        command.spawn().unwrap()
    };
    if let Some(bytes) = stdin {
        use std::io::Write;
        let mut pipe = child.stdin.take().unwrap();
        // The helper may answer before reading it all; the pipe closes here.
        let _ = pipe.write_all(bytes);
    }
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = (&mut stdout).take(4097).read_to_end(&mut bytes);
        bytes
    });
    let until = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let stdout = reader.join().unwrap();
    let line = std::str::from_utf8(&stdout)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .filter(|line| !line.contains('\n'))
        .map(|line| serde_json::from_str(line).unwrap());
    Run {
        line,
        stdout,
        status,
    }
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn create_args(item: &str, reply: &str) -> Vec<String> {
    args(&[
        "--op",
        "create",
        "--policy",
        "unattended",
        "--item",
        item,
        "--reply-key",
        reply,
    ])
}

fn open_args(item: &str, reply: &str) -> Vec<String> {
    args(&[
        "--op",
        "open",
        "--policy",
        "unattended",
        "--item",
        item,
        "--reply-key",
        reply,
    ])
}

fn forget_args(item: &str) -> Vec<String> {
    args(&["--op", "forget", "--policy", "unattended", "--item", item])
}

/// A `create` in a helper of its own: the key and its blob.
fn create(item: &str) -> ([u8; 32], Vec<u8>) {
    let (pair, reply) = reply_key();
    let run = helper(&create_args(item, &reply), None, &[]);
    let answer = run.answer();
    let key = opened(answer, pair, "create", item);
    assert!(!holds(&run.stdout, &key));
    let blob = STANDARD.decode(answer["sealed"].as_str().unwrap()).unwrap();
    (key, blob)
}

/// An `open` in a helper of its own, `blob` on its stdin: the key, or the
/// failure's answer.
fn open(item: &str, blob: &[u8]) -> Result<[u8; 32], Value> {
    let (pair, reply) = reply_key();
    let run = helper(&open_args(item, &reply), Some(blob), &[]);
    let answer = run.answer().clone();
    if answer["ok"] != true {
        return Err(answer);
    }
    let key = opened(&answer, pair, "open", item);
    assert!(!holds(&run.stdout, &key));
    Ok(key)
}

fn bad_request() -> Value {
    json!({ "ok": false, "error": "backend", "reason": "bad_request" })
}

fn invalidated() -> Value {
    json!({ "ok": false, "error": "invalidated" })
}

// ----- Main, over the core

/// What main did for one `shell.keystore` request.
struct Ran {
    op: String,
    item: String,
    /// The helper's arguments after `keystore`.
    argv: Vec<String>,
    /// What its stdin carried: a DPAPI `open`'s blob, decoded.
    stdin: Option<Vec<u8>>,
    /// Its stdout: the answer main relayed.
    stdout: Vec<u8>,
}

/// Main's form for a request: argv from its fixed-form fields; `sealed`
/// only on an `open`, decoded, for stdin.
fn main_form(params: &Value) -> (String, String, Vec<String>, Option<Vec<u8>>) {
    let op = params["op"].as_str().unwrap().to_owned();
    let item = params["item"].as_str().unwrap().to_owned();
    assert_eq!(params["policy"], "unattended", "{params}");
    let mut argv = Vec::new();
    for (field, flag) in [
        ("op", "--op"),
        ("policy", "--policy"),
        ("item", "--item"),
        ("reply_key", "--reply-key"),
        ("reason", "--reason"),
    ] {
        if let Some(value) = params.get(field) {
            argv.push(flag.to_owned());
            argv.push(value.as_str().unwrap().to_owned());
        }
    }
    let stdin = params.get("sealed").map(|sealed| {
        assert_eq!(op, "open", "a blob on a {op}");
        STANDARD.decode(sealed.as_str().unwrap()).unwrap()
    });
    if op == "open" {
        assert!(stdin.is_some(), "a DPAPI open without its blob: {params}");
    }
    (op, item, argv, stdin)
}

/// The answer main relays when the helper wrote none.
fn no_answer() -> Value {
    json!({ "ok": false, "error": "backend", "reason": "no_answer" })
}

/// DPAPI as the test plays it where there is none: each blob random, and
/// opening only for the item it was made for, and only whole; a `forget`
/// is never asked.
#[derive(Default)]
struct Stand {
    made: BTreeMap<String, ([u8; 32], Vec<u8>)>,
    /// Each `open` answers a fresh 32-byte key, sealed as the helper seals:
    /// a corrupted result that still has the size.
    wrong_key: bool,
    /// Each `create` stores, and the answer is lost.
    lose_create_answers: bool,
}

impl Stand {
    fn answer(&mut self, params: &Value, stdin: Option<&[u8]>) -> Option<Value> {
        let item = params["item"].as_str().unwrap().to_owned();
        match params["op"].as_str().unwrap() {
            "create" => {
                assert!(!self.made.contains_key(&item), "a create of a named item");
                let key = random::<32>();
                let blob = random::<230>().to_vec();
                self.made.insert(item, (key, blob.clone()));
                (!self.lose_create_answers).then(|| sealed_answer(params, &key, Some(&blob)))
            }
            "open" => Some(match self.made.get(&item) {
                Some((key, blob)) if Some(blob.as_slice()) == stdin => {
                    let key = if self.wrong_key { random::<32>() } else { *key };
                    sealed_answer(params, &key, None)
                }
                _ => invalidated(),
            }),
            other => panic!("a DPAPI {other} asked of main"),
        }
    }
}

/// A profile and the core on it, with main's executor.
struct Main {
    _root: tempfile::TempDir,
    data: PathBuf,
    locks: PathBuf,
    core: Option<common::Core>,
    next_id: u64,
    /// Every request main ran, in order.
    ran: Vec<Ran>,
    /// `None`: the real helper (Windows). `Some`: DPAPI played by the test,
    /// the core offering it through the backend hook.
    stand: Option<Stand>,
    /// The helper's environment, besides the test's own.
    helper_env: Vec<(String, String)>,
}

impl Main {
    /// The real helper on Windows; DPAPI played by the test elsewhere.
    fn new() -> Main {
        Main::with(if cfg!(windows) {
            None
        } else {
            Some(Stand::default())
        })
    }

    /// DPAPI played by the test, on every OS.
    fn standing_in() -> Main {
        Main::with(Some(Stand::default()))
    }

    fn with(stand: Option<Stand>) -> Main {
        let (root, data, locks) = common::dirs();
        Main {
            _root: root,
            data,
            locks,
            core: None,
            next_id: 10,
            ran: Vec::new(),
            stand,
            helper_env: Vec::new(),
        }
    }

    fn real(&self) -> bool {
        self.stand.is_none()
    }

    /// Starts a core (a running one stopped first) and says hello: its
    /// answer.
    fn start(&mut self) -> Value {
        self.core = None;
        let mut env = vec![TEST_METHODS];
        if !self.real() {
            env.push(DPAPI);
        }
        let mut core = common::spawn_env("serve", &self.data, &self.locks, &[], &env);
        core.store_moved = vec!["rpc_api_keys"];
        let hello = core.hello();
        assert_eq!(hello["result"]["protocol"], 2, "{hello}");
        self.core = Some(core);
        hello
    }

    fn core(&mut self) -> &mut common::Core {
        self.core.as_mut().expect("a core runs")
    }

    /// Main's executor for one `shell.keystore` request: the answer relayed.
    fn execute(&mut self, message: &Value) {
        let id = message["id"].as_u64().unwrap();
        let params = &message["params"];
        let (op, item, argv, stdin) = main_form(params);
        let (result, stdout) = match &mut self.stand {
            Some(stand) => {
                let line = stand.answer(params, stdin.as_deref());
                let stdout = line.as_ref().map(|l| l.to_string()).unwrap_or_default();
                (line.unwrap_or_else(no_answer), stdout.into_bytes())
            }
            None => {
                let run = helper(&argv, stdin.as_deref(), &self.helper_env);
                (run.line.unwrap_or_else(no_answer), run.stdout)
            }
        };
        self.ran.push(Ran {
            op,
            item,
            argv,
            stdin,
            stdout,
        });
        self.core()
            .send(&json!({ "type": "response", "id": id, "result": result }));
    }

    /// `method` from `caller`, main's executor serving the core until its
    /// response.
    fn call(&mut self, caller: &str, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.core().send(&json!({
            "type": "request", "id": id, "method": method, "params": params,
            "context": { "caller": caller },
        }));
        let until = Instant::now() + Duration::from_secs(150);
        loop {
            assert!(Instant::now() < until, "no response to {method}");
            let message = self
                .core()
                .recv_or_closed(Duration::from_millis(200))
                .unwrap_or_else(|()| panic!("the core exited during {method}"));
            let Some(message) = message else { continue };
            if message["type"] == "request" && message["method"] == "shell.keystore" {
                self.execute(&message);
            } else if message["type"] == "response" && message["id"] == id {
                return message;
            }
        }
    }

    /// Serves the core for `within`: a key-store request it makes meanwhile
    /// (a drain's) is run.
    fn serve_for(&mut self, within: Duration) {
        let until = Instant::now() + within;
        while Instant::now() < until {
            let message = self
                .core()
                .recv_or_closed(Duration::from_millis(100))
                .expect("the core runs");
            if let Some(message) = message
                && message["type"] == "request"
                && message["method"] == "shell.keystore"
            {
                self.execute(&message);
            }
        }
    }

    /// `test.keystore` on the core's key store (design 0013's D7 test).
    fn test_keystore(&mut self, params: Value) -> Value {
        let reply = self.call("shell", "test.keystore", params);
        reply["result"].clone()
    }

    fn import(&mut self) {
        let imported = self.call(
            "chrome",
            "vault.import",
            json!({ "password_b64": b64(PASSWORD), "mnemonic_b64": b64(ABANDON), "overwrite": true }),
        );
        assert!(imported["result"].is_object(), "{imported}");
    }

    fn enroll(&mut self) -> Value {
        self.call(
            "shell",
            "quick_unlock.enroll",
            json!({ "password_b64": b64(PASSWORD) }),
        )
    }

    fn quick_unlock(&mut self) -> Value {
        self.call("chrome", "quick_unlock.unlock", json!({}))
    }

    fn lock(&mut self) {
        self.call("chrome", "vault.lock", json!({}));
    }

    /// The vault unlocked with its password: quick unlock's fallback.
    fn password_unlocks(&mut self) {
        let unlocked = self.call(
            "chrome",
            "vault.unlock",
            json!({ "password_b64": b64(PASSWORD) }),
        );
        assert!(unlocked["result"].is_object(), "{unlocked}");
        self.lock();
    }

    fn set(&mut self, id: &str, key: &str) -> Value {
        self.call(
            "chrome",
            "secrets.set_rpc_api_key",
            json!({ "id": id, "api_key": key }),
        )
    }

    fn remove(&mut self, id: &str) -> Value {
        self.call("chrome", "secrets.remove_rpc_api_key", json!({ "id": id }))
    }

    /// `secrets.rpc_api_keys`'s reply.
    fn keys_reply(&mut self) -> Value {
        self.call("shell", "secrets.rpc_api_keys", json!({}))
    }

    /// Each provider's key.
    fn keys(&mut self) -> BTreeMap<String, String> {
        let reply = self.keys_reply();
        reply["result"]["keys"]
            .as_array()
            .unwrap_or_else(|| panic!("{reply}"))
            .iter()
            .map(|k| {
                (
                    k["id"].as_str().unwrap().into(),
                    k["api_key"].as_str().unwrap().into(),
                )
            })
            .collect()
    }

    /// The providers `rpc_api_key_status` names present.
    fn providers(&mut self) -> Vec<String> {
        let reply = self.call("chrome", "secrets.rpc_api_key_status", json!({}));
        reply["result"]["providers"]
            .as_array()
            .unwrap_or_else(|| panic!("{reply}"))
            .iter()
            .filter(|p| p["present"] == true)
            .map(|p| p["id"].as_str().unwrap().to_owned())
            .collect()
    }

    fn secrets_path(&self) -> PathBuf {
        self.data.join("secrets.json")
    }

    fn secrets_text(&self) -> String {
        std::fs::read_to_string(self.secrets_path()).unwrap_or_default()
    }

    fn secrets(&self) -> SecretsFile {
        match std::fs::read(self.secrets_path()) {
            Ok(bytes) => SecretsFile::parse(&bytes).unwrap(),
            Err(_) => SecretsFile::new(),
        }
    }

    /// The `Unattended` key's item and blob, as the file holds them.
    fn key_in_file(&self) -> (String, Vec<u8>) {
        let sealed = self.secrets().key(Policy::Unattended).expect("a key");
        assert_eq!(sealed.backend().name(), "dpapi");
        let blob = sealed.blob().expect("DPAPI's blob").as_bytes().to_vec();
        (sealed.item().hex(), blob)
    }

    /// A blob made for another item, by the helper (or the stand-in).
    fn blob_for_another_item(&mut self) -> Vec<u8> {
        let item = fresh_item();
        if let Some(stand) = &mut self.stand {
            let (_, reply) = reply_key();
            let params =
                json!({ "op": "create", "policy": "unattended", "item": item, "reply_key": reply });
            let answer = stand.answer(&params, None).unwrap();
            return STANDARD.decode(answer["sealed"].as_str().unwrap()).unwrap();
        }
        create(&item).1
    }

    /// A blob made under no entropy (one random to the stand-in, which
    /// opens only its own).
    fn blob_under_no_entropy(&self) -> Vec<u8> {
        if self.real() {
            protect(&random::<32>(), &[])
        } else {
            random::<230>().to_vec()
        }
    }

    /// Each `create` stores its key, and its answer is lost: the real
    /// helper exits before it answers, as one killed there would.
    fn lose_create_answers(&mut self, lose: bool) {
        match &mut self.stand {
            Some(stand) => stand.lose_create_answers = lose,
            None if lose => self.helper_env = vec![(EXIT_AFTER_STORE.into(), "1".into())],
            None => self.helper_env.clear(),
        }
    }

    /// Every op main ran since the `from`th, in order.
    fn ops_since(&self, from: usize) -> Vec<&str> {
        self.ran[from..].iter().map(|r| r.op.as_str()).collect()
    }
}

fn error_code(reply: &Value) -> &str {
    reply["error"]["code"].as_str().unwrap_or("")
}

/// `reply` is `key_store_unavailable` with `reason`.
fn unavailable(reply: &Value, reason: &str, what: &str) {
    assert_eq!(
        error_code(reply),
        "key_store_unavailable",
        "{what}: {reply}"
    );
    assert_eq!(reply["error"]["data"]["reason"], reason, "{what}: {reply}");
}

/// `secrets.rpc_api_keys` answering no key, and `alchemy`, held only in its
/// entry, unavailable (design 0013, "A dead key").
fn no_key_readable(reply: &Value, what: &str) {
    assert_eq!(
        reply["result"],
        json!({ "keys": [], "unavailable": ["alchemy"] }),
        "{what}: {reply}"
    );
}

/// The blob in no argv main ran, in any spelling.
fn blob_in_no_argv(main: &Main, blob: &[u8]) {
    for ran in &main.ran {
        assert!(
            !holds(ran.argv.join(" ").as_bytes(), blob),
            "{} {}: {:?}",
            ran.op,
            ran.item,
            ran.argv
        );
    }
}

/// `create`, then `open` in a fresh helper, and again after the core
/// restarts, each from the blob in the secrets file on the helper's stdin
/// and in no argv. Then the key dropped: no record, no blob copied, no
/// call.
#[test]
fn dpapi_keys_open_in_fresh_helpers_from_the_blob_in_the_file() {
    let mut main = Main::new();
    main.start();
    let set = main.set("alchemy", "k-a");
    assert!(set["result"].is_object(), "{set}");
    assert_eq!(main.ops_since(0), ["create"]);
    let created = &main.ran[0];
    assert!(created.stdin.is_none());
    let answer: Value = serde_json::from_slice(&created.stdout).unwrap();
    let (item, blob) = main.key_in_file();
    assert_eq!(created.item, item);
    assert_eq!(
        answer["sealed"],
        b64(&blob),
        "the file keeps the create's blob"
    );
    let file = main.secrets();
    assert_eq!(file.pending(Policy::Unattended), None);
    assert!(file.forget_list().is_empty());
    assert_eq!(main.keys()["alchemy"], "k-a");
    assert_eq!(main.ops_since(1), ["open"]);
    assert_eq!(main.ran[1].stdin.as_deref(), Some(blob.as_slice()));
    assert_eq!(main.ran[1].item, item);
    // After the core restarts, from the file again.
    main.start();
    assert_eq!(main.keys()["alchemy"], "k-a");
    assert_eq!(main.ops_since(2), ["open"]);
    assert_eq!(main.ran[2].stdin.as_deref(), Some(blob.as_slice()));
    blob_in_no_argv(&main, &blob);
    // The key dropped with its last entry: no call, no record, and no blob
    // copied anywhere in the file.
    let removed = main.remove("alchemy");
    assert!(removed["result"].is_object(), "{removed}");
    assert_eq!(main.ran.len(), 3);
    assert_eq!(main.secrets(), SecretsFile::new());
    assert!(!holds(main.secrets_text().as_bytes(), &blob));
    main.serve_for(Duration::from_millis(500));
    assert_eq!(main.ran.len(), 3, "no drain call");
    // A new key: a new item and blob.
    assert!(main.set("infura", "k-i")["result"].is_object());
    assert_eq!(main.ops_since(3), ["create"]);
    let (again, new_blob) = main.key_in_file();
    assert_ne!(again, item);
    assert_ne!(new_blob, blob);
    assert_eq!(main.keys()["infura"], "k-i");
}

/// A `create` whose helper exited after DPAPI sealed the key and before it
/// answered leaves its id `pending`. The next start drops it with no call
/// and no record: its `create` left nothing in the OS.
#[test]
fn a_leftover_pending_dpapi_id_is_dropped_at_the_next_start_with_no_call() {
    let mut main = Main::new();
    main.start();
    main.lose_create_answers(true);
    let set = main.set("alchemy", "k-a");
    assert!(set["error"].is_object(), "{set}");
    assert_eq!(main.ops_since(0), ["create"]);
    let file = main.secrets();
    let lost = main.ran[0].item.clone();
    assert_eq!(
        file.pending(Policy::Unattended)
            .map(|(b, i)| (b.name(), i.hex())),
        Some(("dpapi", lost.clone()))
    );
    assert_eq!(file.key(Policy::Unattended), None);
    main.lose_create_answers(false);
    main.start();
    main.serve_for(Duration::from_millis(500));
    assert_eq!(main.ran.len(), 1, "no call for the pending id");
    assert_eq!(main.secrets(), SecretsFile::new(), "no record left");
    assert!(main.set("alchemy", "k-a")["result"].is_object());
    assert_eq!(main.ops_since(1), ["create"]);
    assert_ne!(main.ran[1].item, lost);
    assert_eq!(main.keys()["alchemy"], "k-a");
}

/// `invalidated` (design 0013, "DPAPI's blob"): a blob changed in one byte,
/// cut short, sent with another item's id (another item's blob under this
/// record, or this blob under another id), or made under no entropy. Each
/// is refused at the open, deletes nothing (the secrets file stays byte for
/// byte), and each secret takes its fallback path: quick unlock answers
/// `key_store_unavailable` (`invalidated`) and the password unlocks the
/// vault; the RPC keys' read answers no key and names the provider
/// unavailable (design 0013, "A dead key"), the providers stay listed, and
/// nothing is deleted.
#[test]
fn a_blob_dpapi_refuses_is_invalidated_and_deletes_nothing() {
    let mut main = Main::new();
    main.start();
    main.import();
    assert!(main.set("alchemy", "k-a")["result"].is_object());
    assert_eq!(main.enroll()["result"], json!({}));
    assert_eq!(main.ops_since(0), ["create", "open"]);
    let good = main.secrets_text();
    let (item, blob) = main.key_in_file();
    assert_eq!(main.secrets().entry_names().count(), 2);
    let quoted = |blob: &[u8]| format!("\"{}\"", b64(blob));
    let mut cases: Vec<(String, String)> = Vec::new();
    for at in [blob.len() - 1, blob.len() / 2] {
        let mut changed = blob.clone();
        changed[at] ^= 0x01;
        cases.push((
            format!("byte {at} of {} changed", blob.len()),
            good.replace(&quoted(&blob), &quoted(&changed)),
        ));
    }
    for len in [blob.len() - 1, blob.len() / 2] {
        cases.push((
            format!("cut to {len} of {}", blob.len()),
            good.replace(&quoted(&blob), &quoted(&blob[..len])),
        ));
    }
    let other = main.blob_for_another_item();
    cases.push((
        "another item's blob".into(),
        good.replace(&quoted(&blob), &quoted(&other)),
    ));
    cases.push((
        "sent with another id".into(),
        good.replace(&item, &fresh_item()),
    ));
    let bare = main.blob_under_no_entropy();
    cases.push((
        "made under no entropy".into(),
        good.replace(&quoted(&blob), &quoted(&bare)),
    ));
    for (case, text) in cases {
        assert_ne!(text, good, "{case}");
        assert!(SecretsFile::parse(text.as_bytes()).is_ok(), "{case}");
        std::fs::write(main.secrets_path(), &text).unwrap();
        main.start();
        let from = main.ran.len();
        unavailable(&main.quick_unlock(), "invalidated", &case);
        no_key_readable(&main.keys_reply(), &case);
        assert_eq!(main.providers(), ["alchemy"], "{case}");
        main.password_unlocks();
        main.serve_for(Duration::from_millis(300));
        assert_eq!(main.ops_since(from), ["open", "open"], "{case}");
        for ran in &main.ran[from..] {
            let answer: Value = serde_json::from_slice(&ran.stdout).unwrap();
            assert_eq!(answer, invalidated(), "{case}");
        }
        assert_eq!(main.secrets_text(), text, "{case}: the file changed");
    }
    // Back as it was, each secret opens again.
    std::fs::write(main.secrets_path(), &good).unwrap();
    main.start();
    assert!(main.quick_unlock()["result"].is_object());
    assert_eq!(main.keys()["alchemy"], "k-a");
    assert_eq!(main.secrets_text(), good);
}

/// A replace (design 0013, "DPAPI's blob"): quick unlock's key, its blob
/// refused, is replaced at the next enroll by a `create` and the write that
/// drops the old blob. No helper runs for the old key (no `forget`), no
/// record or copy of its blob is left, and the new key opens in a fresh
/// helper. Disabling then drops the new key the same way.
#[test]
fn a_replace_is_a_create_and_drops_the_old_blob_with_no_call() {
    let mut main = Main::new();
    main.start();
    main.import();
    assert_eq!(main.enroll()["result"], json!({}));
    let (first, first_blob) = main.key_in_file();
    main.lock();
    assert!(main.quick_unlock()["result"].is_object());
    assert_eq!(main.ops_since(0), ["create", "open"]);
    let mut changed = first_blob.clone();
    let last = changed.len() - 1;
    changed[last] ^= 0x01;
    let text = main
        .secrets_text()
        .replace(&b64(&first_blob), &b64(&changed));
    std::fs::write(main.secrets_path(), &text).unwrap();
    main.start();
    unavailable(&main.quick_unlock(), "invalidated", "the old blob");
    assert_eq!(main.secrets_text(), text, "nothing deleted at the open");
    let from = main.ran.len();
    assert_eq!(main.enroll()["result"], json!({}));
    assert_eq!(main.ops_since(from), ["open", "create"]);
    let (second, second_blob) = main.key_in_file();
    assert_ne!(second, first);
    assert_eq!(main.ran[from + 1].item, second);
    let answer: Value = serde_json::from_slice(&main.ran[from + 1].stdout).unwrap();
    assert_eq!(answer["sealed"], b64(&second_blob));
    let file = main.secrets();
    assert_eq!(file.items().len(), 1, "{:?}", file.items());
    assert!(file.forget_list().is_empty());
    let text = main.secrets_text();
    for old in [&first_blob, &changed] {
        assert!(!holds(text.as_bytes(), old), "the old blob is gone");
    }
    // The new key opens in a fresh helper.
    main.lock();
    let from = main.ran.len();
    assert!(main.quick_unlock()["result"].is_object());
    assert_eq!(main.ops_since(from), ["open"]);
    assert_eq!(
        main.ran[from].stdin.as_deref(),
        Some(second_blob.as_slice())
    );
    // Disabled: the key dropped with its entry, no call, no record.
    assert_eq!(
        main.call("chrome", "quick_unlock.disable", json!({}))["result"],
        json!({})
    );
    main.serve_for(Duration::from_millis(500));
    assert_eq!(main.secrets(), SecretsFile::new());
    assert!(!main.ran.iter().any(|r| r.op == "forget"));
    blob_in_no_argv(&main, &second_blob);
}

/// 0013's D7 test for DPAPI: after `serve` has confined itself (on
/// Windows relaunched under the restricted token, whose S0 can't use DPAPI
/// itself, as 0017 notes, with its job, which refuses it a child process;
/// the helper runs as main's child, with main's token), the `Unattended`
/// key is created, opened, replaced and forgotten through the helper.
/// Through the secrets file, each `open` carries the blob the confined
/// `serve` read from its own file, in a fresh helper; through
/// `test.keystore`, a replace is a second `create`, the old key's
/// `forget` asks main nothing, and the new key opens from its blob. No
/// wrapping key is in any argv, stdin or answer main relayed, and no blob
/// in any argv.
#[test]
fn the_dpapi_key_works_after_serve_confines_itself() {
    let mut main = Main::new();
    let hello = main.start();
    let report = &hello["result"]["confinement"];
    if cfg!(windows) {
        assert_eq!(report["mechanism"], "restricted-token+job", "{report}");
    }
    let probe = main
        .core()
        .call(2, "test.probe", json!({ "op": "exec", "path": BIN }));
    assert_eq!(probe["result"]["ok"], false, "{probe}");
    // Through the secrets file.
    assert!(main.set("alchemy", "k-a")["result"].is_object());
    assert_eq!(main.keys()["alchemy"], "k-a");
    let (_, file_blob) = main.key_in_file();
    assert_eq!(main.ops_since(0), ["create", "open"]);
    assert_eq!(main.ran[1].stdin.as_deref(), Some(file_blob.as_slice()));
    // Through the core's key store.
    let first = fresh_item();
    let created =
        main.test_keystore(json!({ "op": "create", "policy": "unattended", "item": first }));
    assert_eq!(created["ok"], true, "{created}");
    assert_eq!(created["backend"], "dpapi");
    let first_blob = created["blob"].as_str().unwrap().to_owned();
    let open = |item: &str, blob: &str| json!({ "op": "open", "policy": "unattended", "item": item, "backend": "dpapi", "blob": blob });
    let opened = main.test_keystore(open(&first, &first_blob));
    assert_eq!(opened["key"], created["key"], "{opened}");
    let second = fresh_item();
    let replaced =
        main.test_keystore(json!({ "op": "create", "policy": "unattended", "item": second }));
    assert_eq!(replaced["ok"], true, "{replaced}");
    assert_ne!(replaced["key"], created["key"]);
    let second_blob = replaced["blob"].as_str().unwrap().to_owned();
    let asked = main.ran.len();
    let forgot = main.test_keystore(json!({
        "op": "forget", "policy": "unattended", "item": first, "backend": "dpapi", "blob": first_blob,
    }));
    assert_eq!(forgot, json!({ "ok": true }));
    assert_eq!(main.ran.len(), asked, "a DPAPI forget asks main nothing");
    let opened = main.test_keystore(open(&second, &second_blob));
    assert_eq!(opened["key"], replaced["key"], "{opened}");
    assert_eq!(
        main.ops_since(0),
        ["create", "open", "create", "open", "create", "open"]
    );
    for (at, blob) in [(3, &first_blob), (5, &second_blob)] {
        assert_eq!(
            main.ran[at].stdin.as_deref(),
            Some(STANDARD.decode(blob).unwrap().as_slice())
        );
    }
    for key in [&created["key"], &replaced["key"]] {
        let key = unhex(key.as_str().unwrap());
        for ran in &main.ran {
            assert!(!holds(ran.argv.join(" ").as_bytes(), &key));
            assert!(!holds(ran.stdin.as_deref().unwrap_or_default(), &key));
            assert!(!holds(&ran.stdout, &key));
        }
    }
    for blob in [&first_blob, &second_blob] {
        blob_in_no_argv(&main, &STANDARD.decode(blob).unwrap());
    }
    blob_in_no_argv(&main, &file_blob);
    // Forgotten through the file: the key dropped with its entry, no call.
    assert!(main.remove("alchemy")["result"].is_object());
    assert_eq!(main.secrets(), SecretsFile::new());
    assert_eq!(main.ran.len(), 6);
}

/// Codex's point on PRF-7d: DPAPI could open a corrupted blob to 32 wrong
/// bytes, which pass the helper's size check. Such a key opens no entry
/// under it: quick unlock answers `key_store_unavailable` (`entry_refused`,
/// which 0013's T8 counts with `invalidated` as a dead credential), and the
/// RPC keys' read names each provider whose entry is refused unavailable
/// (design 0013, "A dead key"). Nothing is deleted, the password unlocks
/// the vault, and the right key opens everything again.
/// On every OS, DPAPI played by the test.
#[test]
fn a_key_that_opens_to_32_wrong_bytes_deletes_nothing() {
    let mut main = Main::standing_in();
    main.start();
    main.import();
    assert!(main.set("alchemy", "k-a")["result"].is_object());
    assert_eq!(main.enroll()["result"], json!({}));
    let good = main.secrets_text();
    main.stand.as_mut().unwrap().wrong_key = true;
    main.start();
    unavailable(&main.quick_unlock(), "entry_refused", "quick unlock");
    no_key_readable(&main.keys_reply(), "the RPC keys");
    assert_eq!(main.providers(), ["alchemy"]);
    main.password_unlocks();
    assert_eq!(main.secrets_text(), good, "nothing deleted");
    main.stand.as_mut().unwrap().wrong_key = false;
    main.start();
    assert!(main.quick_unlock()["result"].is_object());
    assert_eq!(main.keys()["alchemy"], "k-a");
    assert_eq!(main.secrets_text(), good);
    assert!(!main.ran.iter().any(|r| r.op == "forget"));
}

/// A refused confinement (the job on Windows, the process limit on macOS)
/// answers `backend`/`confine`, for every op, with no OS call; on Windows
/// no blob, so nothing to open. On every OS, through the hook that takes
/// the refusal as failed.
#[test]
fn a_refused_confinement_answers_confine() {
    let (_, reply) = reply_key();
    let item = fresh_item();
    let env = [(
        "FREEDOM_CORED_TEST_KEYSTORE_CONFINE_FAILS".to_owned(),
        "1".to_owned(),
    )];
    let confine = json!({ "ok": false, "error": "backend", "reason": "confine" });
    for (argv, stdin) in [
        (create_args(&item, &reply), None),
        (open_args(&item, &reply), Some(&[7u8; 200][..])),
        (forget_args(&item), None),
    ] {
        let run = helper(&argv, stdin, &env);
        assert_eq!(run.answer(), &confine, "{argv:?}");
    }
}

// ----- The helper itself, on Windows

/// `create`, then `open` in two fresh helpers from the blob on stdin. The
/// blob is refused in argv, on a `create`'s or a `forget`'s stdin, and
/// missing from an `open`'s; a stray `forget` answers `ok` and changes
/// nothing (the blob still opens). A blob fc-sys makes under the entropy
/// the design spells, the label then the id's 16 bytes, opens too, and one
/// of a payload that isn't 32 bytes is `backend`/`blob_form`.
#[test]
fn the_helper_creates_and_opens_dpapi_keys() {
    if !cfg!(windows) {
        return;
    }
    let item = fresh_item();
    let (key, blob) = create(&item);
    assert_eq!(open(&item, &blob), Ok(key));
    assert_eq!(open(&item, &blob), Ok(key));
    let (_, reply) = reply_key();
    let mut in_argv = open_args(&item, &reply);
    in_argv.extend(["--sealed".to_owned(), b64(&blob)]);
    for (argv, stdin) in [
        (in_argv.clone(), None),
        (in_argv, Some(blob.as_slice())),
        (open_args(&item, &reply), None),
        (open_args(&item, &reply), Some(&b""[..])),
        (open_args(&item, &reply), Some(&[7u8; 1025][..])),
        (create_args(&fresh_item(), &reply), Some(blob.as_slice())),
        (forget_args(&item), Some(blob.as_slice())),
    ] {
        let run = helper(&argv, stdin, &[]);
        assert_eq!(run.answer(), &bad_request(), "{argv:?}");
    }
    let run = helper(&forget_args(&item), None, &[]);
    assert_eq!(run.answer(), &json!({ "ok": true }));
    assert_eq!(open(&item, &blob), Ok(key));
    let mine = random::<32>();
    let made = protect(&mine, &spelled_entropy(&item));
    assert_eq!(open(&item, &made), Ok(mine));
    // Not under another item's entropy, nor the label's alone.
    assert_eq!(open(&fresh_item(), &made), Err(invalidated()));
    let labelled = protect(&mine, ENTROPY_LABEL);
    assert_eq!(open(&item, &labelled), Err(invalidated()));
    // A blob that opens to anything but 32 bytes is no key of the helper's.
    for size in [0, 16, 31, 33, 64] {
        let wrong = protect(&vec![7u8; size], &spelled_entropy(&item));
        assert_eq!(
            open(&item, &wrong),
            Err(json!({ "ok": false, "error": "backend", "reason": "blob_form" })),
            "{size}"
        );
    }
}

/// Each blob DPAPI refuses is `invalidated` through the helper: changed in
/// one byte (its MAC's last, and one in the middle), cut short, sent with
/// another item's id, another item's own blob, and one made under no
/// entropy.
#[test]
fn the_helper_answers_invalidated_for_each_blob_dpapi_refuses() {
    if !cfg!(windows) {
        return;
    }
    let item = fresh_item();
    let (key, blob) = create(&item);
    let mut cases: Vec<(String, String, Vec<u8>)> = Vec::new();
    for at in [blob.len() - 1, blob.len() / 2] {
        let mut changed = blob.clone();
        changed[at] ^= 0x01;
        cases.push((format!("byte {at} changed"), item.clone(), changed));
    }
    for len in [blob.len() - 1, blob.len() / 2, 1] {
        cases.push((format!("cut to {len}"), item.clone(), blob[..len].to_vec()));
    }
    cases.push(("another item's id".into(), fresh_item(), blob.clone()));
    let other = fresh_item();
    cases.push(("another item's blob".into(), item.clone(), create(&other).1));
    cases.push((
        "made under no entropy".into(),
        item.clone(),
        protect(&key, &[]),
    ));
    for (case, item, blob) in cases {
        assert_eq!(open(&item, &blob), Err(invalidated()), "{case}");
    }
    assert_eq!(open(&item, &blob), Ok(key));
}

/// A replace in the secrets file (design 0013, "DPAPI's blob"): a
/// `create`, then the one write that re-wraps the entries under the new key
/// and drops the old blob, with no `forget` record and no copy of it; the
/// new key opens in a fresh helper from the blob in the file, and opens the
/// entry.
#[test]
fn a_replace_is_a_create_and_one_write() {
    use fc_keystore::{Backend, Binding, Blob, EntryName, ItemId, Put, Sealed, WrapKey};
    if !cfg!(windows) {
        return;
    }
    let name = EntryName::new("rpc-api-key.alchemy").unwrap();
    let sealed = |item: &str, blob: &[u8]| {
        Sealed::new(
            Backend::Dpapi,
            Policy::Unattended,
            ItemId::parse(item).unwrap(),
            Some(Blob::new(blob.to_vec()).unwrap()),
        )
        .unwrap()
    };
    let first = fresh_item();
    let pending = SecretsFile::new()
        .begin_create(
            Policy::Unattended,
            Backend::Dpapi,
            ItemId::parse(&first).unwrap(),
        )
        .unwrap();
    let (mut key, first_blob) = create(&first);
    let first_key = WrapKey::take(&mut key);
    let put = Put {
        name: name.clone(),
        binding: Binding::empty(),
        secret: b"k-a",
    };
    let file = pending
        .commit(
            &sealed(&first, &first_blob),
            &first_key,
            None,
            Some(put),
            &mut OsRng,
        )
        .unwrap();
    let second = fresh_item();
    let pending = file
        .begin_create(
            Policy::Unattended,
            Backend::Dpapi,
            ItemId::parse(&second).unwrap(),
        )
        .unwrap();
    let (mut key, second_blob) = create(&second);
    let second_key = WrapKey::take(&mut key);
    let replaced = pending
        .commit(
            &sealed(&second, &second_blob),
            &second_key,
            Some(&first_key),
            None,
            &mut OsRng,
        )
        .unwrap();
    assert!(replaced.forget_list().is_empty(), "no record");
    assert_eq!(replaced.items().len(), 1);
    assert!(!holds(replaced.text().as_bytes(), &first_blob));
    let in_file = replaced.key(Policy::Unattended).unwrap();
    assert_eq!(in_file.item().hex(), second);
    let mut opened = open(&second, in_file.blob().unwrap().as_bytes()).unwrap();
    let opened = WrapKey::take(&mut opened);
    let secret = replaced.open(&name, &Binding::empty(), &opened).unwrap();
    assert_eq!(secret.expose(), b"k-a");
}

/// The helper refuses child processes (design 0013, T6): its job allows
/// one active process, so the spawn probe, run after the job and the form
/// checks in place of the OS call, can't start the helper's own binary,
/// which the test process starts at once.
#[test]
fn the_helper_refuses_children_on_windows() {
    if !cfg!(windows) {
        return;
    }
    let (_, reply) = reply_key();
    let probe = [(
        "FREEDOM_CORED_TEST_KEYSTORE_SPAWN_PROBE".to_owned(),
        "1".to_owned(),
    )];
    let run = helper(&create_args(&fresh_item(), &reply), None, &probe);
    assert_eq!(
        run.answer(),
        &json!({ "ok": false, "error": "backend", "reason": "no_spawn" })
    );
    // The control: the same program starts from an unconfined process.
    let status = Command::new(BIN)
        .arg("keystore")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    assert!(status.is_ok(), "{status:?}");
}
