//! RPC API keys in the core (design 0013, "RPC API keys"; PRF-5h).
//!
//! The test plays main, as `quick_unlock.rs` does: it answers the core's
//! `shell.keystore` requests from a keychain of its own, with
//! `FREEDOM_CORED_TEST_KEYSTORE_BACKEND` offering the Keychain's
//! `Unattended` on every OS; with `none` the core has no key store on any
//! OS, so the tests of none don't depend on which OS has one (PRF-7's C3).
//! With `secret-service` or `dpapi` it offers that backend's, as Linux and
//! Windows will: main answering that no Secret Service (or no executor)
//! answers is the runtime's no key store (design 0013, T2), and a DPAPI
//! key's blob travels with each `open`. The keychain outlives each core, so
//! a crash hook's exit and a restart show what each place holds.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fc_keystore::SecretsFile;
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BACKEND: (&str, &str) = ("FREEDOM_CORED_TEST_KEYSTORE_BACKEND", "macos-keychain");
const DEADLINE: (&str, &str) = ("FREEDOM_CORED_TEST_KEYSTORE_DEADLINE_MS", "1500");
const METHODS: [&str; 4] = [
    "secrets.rpc_api_keys",
    "secrets.rpc_api_key_status",
    "secrets.set_rpc_api_key",
    "secrets.remove_rpc_api_key",
];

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

/// How main answers a `create`, instead of from the keychain.
#[derive(Clone)]
enum CreateFault {
    /// This line, as the helper's answer.
    Line(Value),
    /// An error response of main's own, by its code.
    MainError(&'static str),
}

/// Main's keychain.
#[derive(Default)]
struct Keychain {
    items: BTreeMap<String, [u8; 32]>,
    /// DPAPI's blobs, by item: with `dpapi`, a `create` answers one and an
    /// `open` must carry it.
    blobs: BTreeMap<String, Vec<u8>>,
    dpapi: bool,
    create_fault: Option<CreateFault>,
    /// How main answers an `open`, instead of from the keychain: a later
    /// start with no key store, for a key an earlier one committed.
    open_fault: Option<CreateFault>,
    /// Items whose `open` answers `invalidated` (DPAPI refusing a blob):
    /// each stays in the keychain, and a `forget` of it succeeds.
    invalidated: BTreeSet<String>,
    /// Every op asked, in order.
    calls: Vec<String>,
    /// The item of every `forget` asked, in order.
    forgotten: Vec<String>,
}

impl Keychain {
    /// Main's answer to one `shell.keystore` request (the `result`, or an
    /// error code), or none.
    fn answer(&mut self, params: &Value) -> Option<Result<Value, &'static str>> {
        let op = params["op"].as_str().unwrap().to_owned();
        let item = params["item"].as_str().unwrap().to_owned();
        assert_eq!(params["policy"], "unattended", "{params}");
        // DPAPI's blob, on a DPAPI `open` alone.
        if !(self.dpapi && op == "open") {
            assert!(params.get("sealed").is_none(), "{params}");
        }
        self.calls.push(op.clone());
        if op == "forget" {
            self.forgotten.push(item.clone());
        }
        let fault = match op.as_str() {
            "create" => &self.create_fault,
            "open" => &self.open_fault,
            _ => &None,
        };
        match fault {
            Some(CreateFault::Line(line)) => return Some(Ok(line.clone())),
            Some(CreateFault::MainError(code)) => return Some(Err(code)),
            None => {}
        }
        Some(Ok(match op.as_str() {
            "create" => {
                assert!(!self.items.contains_key(&item), "a create of a named item");
                let mut key = [0u8; 32];
                getrandom::fill(&mut key).unwrap();
                self.items.insert(item.clone(), key);
                if self.dpapi {
                    let mut blob = vec![0u8; 230];
                    getrandom::fill(&mut blob).unwrap();
                    self.blobs.insert(item.clone(), blob.clone());
                    sealed_with(params, "create", &item, &key, Some(&blob))
                } else {
                    sealed(params, "create", &item, &key)
                }
            }
            "open" if self.invalidated.contains(&item) => {
                json!({ "ok": false, "error": "invalidated" })
            }
            "open" => match self.items.get(&item) {
                Some(key) => {
                    if self.dpapi {
                        let carried = STANDARD
                            .decode(params["sealed"].as_str().expect("a DPAPI open's blob"))
                            .unwrap();
                        assert_eq!(Some(&carried), self.blobs.get(&item), "another blob");
                    }
                    sealed(params, "open", &item, key)
                }
                None => json!({ "ok": false, "error": "not_found" }),
            },
            "forget" => {
                assert!(!self.dpapi, "a DPAPI forget makes no call");
                match self.items.remove(&item) {
                    Some(_) => json!({ "ok": true }),
                    None => json!({ "ok": false, "error": "not_found" }),
                }
            }
            other => panic!("op {other}"),
        }))
    }
}

/// `key` sealed to the request's `reply_key`, bound to its op and item, as
/// the helper answers.
fn sealed(params: &Value, op: &str, item: &str, key: &[u8; 32]) -> Value {
    sealed_with(params, op, item, key, None)
}

/// [`sealed`], with a DPAPI `create`'s blob beside the key and its SHA-256
/// in the seal's associated data.
fn sealed_with(params: &Value, op: &str, item: &str, key: &[u8; 32], blob: Option<&[u8]>) -> Value {
    use sha2::Digest as _;
    let reply: [u8; 32] = STANDARD
        .decode(params["reply_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut aad = b"freedom-keystore/1\0".to_vec();
    aad.extend_from_slice(op.as_bytes());
    aad.push(0);
    aad.extend_from_slice(item.as_bytes());
    if let Some(blob) = blob {
        aad.push(0);
        aad.extend_from_slice(&sha2::Sha256::digest(blob));
    }
    let seal = fc_seal::seal_with(&reply, key, b"freedom-keystore/1", &aad, &mut OsRng).unwrap();
    let mut bytes = seal.enc.to_vec();
    bytes.extend_from_slice(&seal.ciphertext);
    match blob {
        Some(blob) => {
            json!({ "ok": true, "sealed": STANDARD.encode(blob), "key": STANDARD.encode(bytes) })
        }
        None => json!({ "ok": true, "key": STANDARD.encode(bytes) }),
    }
}

/// A profile, its keychain, and the core running on it, if one is.
struct Main {
    _root: tempfile::TempDir,
    data: PathBuf,
    locks: PathBuf,
    grant_root: PathBuf,
    keychain: Keychain,
    core: Option<common::Core>,
    next_id: u64,
    /// The hello's `store_moved`.
    moved: Vec<&'static str>,
    /// Whether the core has the test's key store.
    key_store: bool,
    /// The backend the test's key store offers.
    backend: &'static str,
}

impl Main {
    /// The test's key store offering `backend`'s `Unattended`.
    fn with_backend(backend: &'static str) -> Main {
        let mut main = Main::new(true);
        main.backend = backend;
        main.keychain.dpapi = backend == "dpapi";
        main
    }

    fn new(key_store: bool) -> Main {
        let (root, data, locks) = common::dirs();
        let grant_root = root.path().join("userData");
        std::fs::create_dir_all(&grant_root).unwrap();
        Main {
            _root: root,
            data,
            locks,
            grant_root,
            keychain: Keychain::default(),
            core: None,
            next_id: 10,
            moved: vec!["rpc_api_keys"],
            key_store,
            backend: BACKEND.1,
        }
    }

    fn env(&self, env: &[(&str, &str)]) -> Vec<(&'static str, String)> {
        let mut all: Vec<(&'static str, String)> = Vec::new();
        if self.key_store {
            all.push((BACKEND.0, self.backend.into()));
            all.push((DEADLINE.0, DEADLINE.1.into()));
        } else {
            // macOS's own Keychain off too.
            all.push((BACKEND.0, "none".into()));
        }
        for (k, v) in env {
            let k: &'static str = Box::leak(k.to_string().into_boxed_str());
            all.push((k, v.to_string()));
        }
        all
    }

    /// Starts a core with `env`, and says hello: its answer.
    fn start(&mut self, env: &[(&str, &str)]) -> Value {
        self.core = None;
        let all = self.env(env);
        let all: Vec<(&str, &str)> = all.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let mut core = common::spawn_env("serve", &self.data, &self.locks, &[], &all);
        assert_eq!(core.grant_root, self.grant_root);
        core.store_moved = self.moved.clone();
        let hello = core.hello();
        self.core = Some(core);
        hello
    }

    fn core(&mut self) -> &mut common::Core {
        self.core.as_mut().expect("a core runs")
    }

    fn serve_one(&mut self, within: Duration) -> Result<Option<Value>, ()> {
        let Some(message) = self.core().recv_or_closed(within)? else {
            return Ok(None);
        };
        if message["type"] == "request" && message["method"] == "shell.keystore" {
            let id = message["id"].as_u64().unwrap();
            match self.keychain.answer(&message["params"]) {
                Some(Ok(result)) => self
                    .core()
                    .send(&json!({ "type": "response", "id": id, "result": result })),
                Some(Err(code)) => self.core().send(&json!({
                    "type": "response", "id": id,
                    "error": { "code": code, "message": "x" },
                })),
                None => {}
            }
            return Ok(None);
        }
        Ok(Some(message))
    }

    /// `method` from `caller`, the keychain served until its response;
    /// `None` if the core exited first (its exit awaited).
    fn try_call(&mut self, caller: &str, method: &str, params: Value) -> Option<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.core().send(&json!({
            "type": "request", "id": id, "method": method, "params": params,
            "context": { "caller": caller },
        }));
        let until = Instant::now() + Duration::from_secs(60);
        while Instant::now() < until {
            match self.serve_one(Duration::from_millis(200)) {
                Err(()) => {
                    self.core().exit_code(Duration::from_secs(10));
                    self.core = None;
                    return None;
                }
                Ok(Some(message)) if message["type"] == "response" && message["id"] == id => {
                    return Some(message);
                }
                Ok(_) => {}
            }
        }
        panic!("no response to {method}");
    }

    /// `method` from `caller`, its key-store requests held unanswered (a
    /// slow key store) for `hold` after the first, or until its response,
    /// then answered.
    fn call_holding(
        &mut self,
        caller: &str,
        method: &str,
        params: Value,
        hold: Option<Duration>,
    ) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.core().send(&json!({
            "type": "request", "id": id, "method": method, "params": params,
            "context": { "caller": caller },
        }));
        let mut held: Vec<Value> = Vec::new();
        let mut first: Option<Instant> = None;
        let mut answered = false;
        let until = Instant::now() + Duration::from_secs(60);
        while Instant::now() < until {
            if let (Some(hold), Some(first)) = (hold, first)
                && first.elapsed() >= hold
            {
                answered = true;
                for request in std::mem::take(&mut held) {
                    let result = self.keychain.answer(&request["params"]).unwrap().unwrap();
                    let id = request["id"].as_u64().unwrap();
                    self.core()
                        .send(&json!({ "type": "response", "id": id, "result": result }));
                }
            }
            let message = self
                .core()
                .recv_or_closed(Duration::from_millis(200))
                .expect("the core runs");
            let Some(message) = message else { continue };
            if message["type"] == "request" && message["method"] == "shell.keystore" {
                first.get_or_insert_with(Instant::now);
                held.push(message);
            } else if message["type"] == "response" && message["id"] == id {
                assert!(
                    answered || !held.is_empty(),
                    "nothing asked the key store: {message}"
                );
                for request in held {
                    let result = self.keychain.answer(&request["params"]).unwrap().unwrap();
                    let id = request["id"].as_u64().unwrap();
                    self.core()
                        .send(&json!({ "type": "response", "id": id, "result": result }));
                }
                return message;
            }
        }
        panic!("no response to {method}");
    }

    fn call(&mut self, caller: &str, method: &str, params: Value) -> Value {
        self.try_call(caller, method, params)
            .unwrap_or_else(|| panic!("the core exited during {method}"))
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

    /// The providers `rpc_api_key_status` answers present.
    fn status(&mut self) -> Vec<String> {
        let reply = self.call("chrome", "secrets.rpc_api_key_status", json!({}));
        let providers = reply["result"]["providers"]
            .as_array()
            .unwrap_or_else(|| panic!("{reply}"));
        assert!(!reply.to_string().contains("api_key"), "{reply}");
        providers
            .iter()
            .filter(|p| p["present"] == true)
            .map(|p| p["id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// `secrets.rpc_api_keys`: each provider's key.
    fn keys(&mut self) -> BTreeMap<String, String> {
        let reply = self.call("shell", "secrets.rpc_api_keys", json!({}));
        assert!(reply["result"].get("unavailable").is_none(), "{reply}");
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

    /// `secrets.rpc_api_keys` while no key store answers: each provider's
    /// key, and the providers held only in the secrets file.
    fn keys_and_unavailable(&mut self) -> (BTreeMap<String, String>, Vec<String>) {
        let reply = self.call("shell", "secrets.rpc_api_keys", json!({}));
        let keys = reply["result"]["keys"]
            .as_array()
            .unwrap_or_else(|| panic!("{reply}"))
            .iter()
            .map(|k| {
                (
                    k["id"].as_str().unwrap().into(),
                    k["api_key"].as_str().unwrap().into(),
                )
            })
            .collect();
        let unavailable = reply["result"]
            .get("unavailable")
            .map(|ids| {
                ids.as_array()
                    .unwrap()
                    .iter()
                    .map(|id| id.as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default();
        (keys, unavailable)
    }

    fn file_path(&self) -> PathBuf {
        self.grant_root.join("rpc-api-keys.json")
    }

    fn file(&self) -> Option<Value> {
        std::fs::read(self.file_path())
            .ok()
            .map(|b| serde_json::from_slice(&b).unwrap())
    }

    fn secrets(&self) -> SecretsFile {
        match std::fs::read(self.data.join("secrets.json")) {
            Ok(bytes) => SecretsFile::parse(&bytes).unwrap(),
            Err(_) => SecretsFile::new(),
        }
    }

    /// The RPC-key entries' providers.
    fn entries(&self) -> BTreeSet<String> {
        self.secrets()
            .entry_names()
            .filter_map(|n| n.as_str().strip_prefix("rpc-api-key.").map(str::to_owned))
            .collect()
    }
}

fn code(reply: &Value) -> &str {
    reply["error"]["code"].as_str().unwrap_or("")
}

/// `rpc-api-keys.json` in the reference's text: `JSON.stringify(keys, null,
/// 2)`, each key `{ apiKey, enabled: true, addedAt }`.
fn reference_text(keys: &[(&str, &str)]) -> String {
    let mut map = serde_json::Map::new();
    for (id, key) in keys {
        map.insert(
            (*id).into(),
            json!({ "apiKey": key, "enabled": true, "addedAt": 1_700_000_000_000u64 }),
        );
    }
    serde_json::to_string_pretty(&Value::Object(map)).unwrap()
}

/// The hello's `store_moved`: unknown names refused (and the core exits),
/// a name given twice echoed once, absent meaning none. Every known name
/// is served now (`payments`, PRF-5g-2; `intents`, PRF-5e-3).
#[test]
fn the_hello_names_the_stores() {
    let mut main = Main::new(false);
    main.moved = vec![
        "vault_meta",
        "intents",
        "payments",
        "safe_pending",
        "rpc_api_keys",
        "rpc_api_keys",
    ];
    let hello = main.start(&[]);
    assert_eq!(
        hello["result"]["store_moved"],
        json!([
            "vault_meta",
            "intents",
            "payments",
            "safe_pending",
            "rpc_api_keys"
        ]),
        "{hello}"
    );
    main.moved = vec![];
    let hello = main.start(&[]);
    assert_eq!(hello["result"]["store_moved"], json!([]), "{hello}");
    main.moved = vec!["rpc_api_keys", "cookies"];
    let hello = main.start(&[]);
    assert_eq!(code(&hello), "invalid_argument", "{hello}");
    assert_eq!(main.core().exit_code(Duration::from_secs(5)), 76);
}

/// Before the store is named, all four answer `not_moved` (`data.store`)
/// and `rpc-api-keys.json` is never opened: an unreadable one stays where
/// it is. `secrets.rpc_api_keys` is the shell's alone; a page reaches none.
#[test]
fn callers_and_not_moved() {
    let mut main = Main::new(true);
    main.moved = vec!["vault_meta"];
    std::fs::write(main.file_path(), b"not json").unwrap();
    main.start(&[]);
    for method in METHODS {
        let params = json!({ "id": "alchemy", "api_key": "k" });
        for caller in ["chrome", "shell"] {
            let reply = main.call(caller, method, params.clone());
            if caller == "chrome" && method == "secrets.rpc_api_keys" {
                assert_eq!(code(&reply), "forbidden", "{reply}");
            } else {
                assert_eq!(code(&reply), "not_moved", "{method} {caller}: {reply}");
                assert_eq!(reply["error"]["data"]["store"], "rpc_api_keys");
            }
        }
        let reply = main.call("page", method, params);
        assert!(
            matches!(code(&reply), "forbidden" | "unknown_method"),
            "{reply}"
        );
    }
    assert_eq!(std::fs::read(main.file_path()).unwrap(), b"not json");
    assert!(
        !main
            .grant_root
            .join("rpc-api-keys.json.unreadable")
            .exists()
    );
    assert!(main.keychain.calls.is_empty(), "{:?}", main.keychain.calls);
    // Named: the chrome still can't read a key.
    main.moved = vec!["rpc_api_keys"];
    main.start(&[]);
    let reply = main.call("chrome", "secrets.rpc_api_keys", json!({}));
    assert_eq!(code(&reply), "forbidden", "{reply}");
}

/// Without a key store, set and remove write the file in the reference's
/// text, 0600, and nothing moves; the id form and the key's size hold.
#[test]
fn no_key_store_writes_the_file() {
    let mut main = Main::new(false);
    main.start(&[]);
    assert_eq!(main.status(), Vec::<String>::new());
    let reply = main.set("alchemy", "k-alchemy");
    assert_eq!(
        reply["result"]["providers"],
        json!([{ "id": "alchemy", "present": true }]),
        "{reply}"
    );
    let id52 = "a".repeat(52);
    assert!(main.set(&id52, "k52")["result"].is_object());
    for bad in [
        "a".repeat(53),
        "Alchemy".into(),
        String::new(),
        "a b".into(),
        "é".into(),
    ] {
        let reply = main.set(&bad, "k");
        assert_eq!(code(&reply), "invalid_argument", "{bad}: {reply}");
    }
    assert_eq!(
        code(&main.set("drpc", &"x".repeat(1025))),
        "invalid_argument"
    );
    assert!(main.set("drpc", &"x".repeat(1024))["result"].is_object());
    let text = std::fs::read_to_string(main.file_path()).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let ids: Vec<&String> = file.as_object().unwrap().keys().collect();
    assert_eq!(ids, ["alchemy", id52.as_str(), "drpc"]);
    let added = file["alchemy"]["addedAt"].as_u64().unwrap();
    assert!(text.starts_with(&format!(
        "{{\n  \"alchemy\": {{\n    \"apiKey\": \"k-alchemy\",\n    \"enabled\": true,\n    \"addedAt\": {added}\n  }},"
    )), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(main.file_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert_eq!(main.keys()["alchemy"], "k-alchemy");
    assert!(main.entries().is_empty());
    main.remove("alchemy");
    main.remove(&id52);
    main.remove("drpc");
    assert_eq!(std::fs::read_to_string(main.file_path()).unwrap(), "{}");
    assert!(main.status().is_empty());
}

/// An unreadable file is set aside once moved, and reads as none.
#[test]
fn an_unreadable_file_is_set_aside() {
    for text in ["not json", "[]", "null", "\u{feff}{}"] {
        let mut main = Main::new(false);
        std::fs::write(main.file_path(), text).unwrap();
        main.start(&[]);
        assert!(main.status().is_empty());
        assert!(!main.file_path().exists(), "{text}");
        assert_eq!(
            std::fs::read_to_string(main.grant_root.join("rpc-api-keys.json.unreadable")).unwrap(),
            text
        );
    }
}

/// A file the OS won't let the core read is left as it is: the requests
/// fail, and the keys are there again once it can be read.
#[cfg(unix)]
#[test]
fn a_file_whose_read_fails_stays() {
    use std::os::unix::fs::PermissionsExt;
    let mut main = Main::new(false);
    main.start(&[]);
    assert!(main.set("alchemy", "k-alchemy")["result"].is_object());
    let before = std::fs::read(main.file_path()).unwrap();
    let mode = |path: &std::path::Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(&main.file_path(), 0o000);
    if std::fs::read(main.file_path()).is_ok() {
        // Root reads it all the same.
        return;
    }
    let reply = main.call("chrome", "secrets.rpc_api_key_status", json!({}));
    assert_eq!(code(&reply), "storage", "{reply}");
    let reply = main.set("drpc", "k-drpc");
    assert_eq!(code(&reply), "storage", "{reply}");
    mode(&main.file_path(), 0o600);
    assert_eq!(std::fs::read(main.file_path()).unwrap(), before);
    assert!(
        !main
            .grant_root
            .join("rpc-api-keys.json.unreadable")
            .exists()
    );
    assert_eq!(main.keys()["alchemy"], "k-alchemy");
}

/// With a key store: set and remove write entries, not the file; status
/// asks the key store nothing and answers no key; 16 entries beside quick
/// unlock's, a 17th refused and a replace taken.
#[test]
fn set_remove_and_the_bound() {
    let mut main = Main::new(true);
    main.start(&[]);
    let imported = main.call(
        "chrome",
        "vault.import",
        json!({ "password_b64": STANDARD.encode("testpass1"), "mnemonic_b64": STANDARD.encode(ABANDON), "overwrite": true }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    let enrolled = main.call(
        "shell",
        "quick_unlock.enroll",
        json!({ "password_b64": STANDARD.encode("testpass1") }),
    );
    assert!(enrolled["result"].is_object(), "{enrolled}");
    for i in 0..16 {
        let reply = main.set(&format!("p{i:02}"), &format!("k{i}"));
        assert!(reply["result"].is_object(), "{reply}");
    }
    let reply = main.set("p16", "k16");
    assert_eq!(code(&reply), "invalid_argument", "{reply}");
    assert_eq!(reply["error"]["data"]["rule"], "rpc-keys-bound");
    assert!(main.set("p03", "k3-new")["result"].is_object());
    assert_eq!(main.entries().len(), 16);
    assert!(
        main.secrets()
            .entry_names()
            .any(|n| n.as_str() == "quick-unlock")
    );
    assert!(!main.file_path().exists());
    let calls = main.keychain.calls.len();
    assert_eq!(main.status().len(), 16);
    assert_eq!(
        main.keychain.calls.len(),
        calls,
        "status asked the key store"
    );
    let keys = main.keys();
    assert_eq!(keys["p03"], "k3-new");
    assert_eq!(keys["p15"], "k15");
    main.remove("p03");
    assert!(!main.entries().contains("p03"));
    assert!(main.set("p16", "k16")["result"].is_object());
    // A restart: the keys are where they were.
    main.start(&[]);
    assert_eq!(main.keys().len(), 16);
}

/// The migration: the file's keys the secrets file can hold move in one
/// write, then leave the file; an id outside the form and the keys past
/// the bound stay, answered, counted and removable; a set for that id
/// refused.
#[test]
fn the_migration_and_what_stays() {
    let mut main = Main::new(true);
    let mut keys: Vec<(String, String)> = vec![("Bad Id".into(), "k-bad".into())];
    keys.extend((0..20).map(|i| (format!("p{i:02}"), format!("k{i}"))));
    let refs: Vec<(&str, &str)> = keys.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    std::fs::write(main.file_path(), reference_text(&refs)).unwrap();
    main.start(&[]);
    assert_eq!(main.status().len(), 21);
    assert!(main.keychain.calls.is_empty(), "status asked the key store");
    assert!(main.entries().is_empty(), "status migrated");
    let answered = main.keys();
    assert_eq!(answered.len(), 21);
    for (id, key) in &keys {
        assert_eq!(&answered[id], key);
    }
    assert_eq!(main.entries().len(), 16);
    let left = main.file().unwrap();
    let left: Vec<&String> = left.as_object().unwrap().keys().collect();
    assert_eq!(left, ["Bad Id", "p16", "p17", "p18", "p19"]);
    assert_eq!(code(&main.set("Bad Id", "k")), "invalid_argument");
    main.remove("Bad Id");
    main.remove("p16");
    assert_eq!(main.status().len(), 19);
    let left = main.file().unwrap();
    assert_eq!(left.as_object().unwrap().len(), 3);
}

/// A crash at each write step of the migration: the next start resumes,
/// each provider's key answered once and equal to the file's.
#[test]
fn a_migration_killed_at_each_step() {
    let keys = [("alchemy", "k-a"), ("infura", "k-i"), ("drpc", "k-d")];
    for step in [
        "before-rpc-migrate-pending",
        "after-rpc-migrate-pending",
        "before-rpc-migrate",
        "after-rpc-migrate",
        "before-rpc-file",
        "after-rpc-file",
    ] {
        let mut main = Main::new(true);
        std::fs::write(main.file_path(), reference_text(&keys)).unwrap();
        main.start(&[("FREEDOM_CORED_TEST_SECRETS_CRASH", step)]);
        assert!(
            main.try_call("shell", "secrets.rpc_api_keys", json!({}))
                .is_none(),
            "{step}"
        );
        main.start(&[]);
        let answered = main.keys();
        assert_eq!(answered.len(), 3, "{step}");
        for (id, key) in keys {
            assert_eq!(answered[id], key, "{step}");
        }
        assert_eq!(main.entries().len(), 3, "{step}");
        assert!(!main.file_path().exists(), "{step}");
    }
}

/// A replacing set with the old key in the file (put there after this
/// start's migration, as an older build would): a failure before the
/// entry's write leaves the old key answered; a crash after it and before
/// the file's rewrite leaves the old key answered at the next start, and
/// after its migration only the old key, in an entry.
#[test]
fn a_replacing_set_over_the_file() {
    let old = [("alchemy", "k-old")];
    for step in ["rpc-set-pending", "rpc-set"] {
        let mut main = Main::new(true);
        main.start(&[("FREEDOM_CORED_TEST_SECRETS_FAIL", step)]);
        assert!(main.keys().is_empty());
        std::fs::write(main.file_path(), reference_text(&old)).unwrap();
        let reply = main.set("alchemy", "k-new");
        assert!(reply["error"].is_object(), "{step}: {reply}");
        assert_eq!(main.keys()["alchemy"], "k-old", "{step}");
        assert!(main.set("alchemy", "k-new")["result"].is_object(), "{step}");
        assert_eq!(main.keys()["alchemy"], "k-new", "{step}");
        assert!(!main.file_path().exists(), "{step}");
    }
    let mut main = Main::new(true);
    main.start(&[("FREEDOM_CORED_TEST_SECRETS_CRASH", "after-rpc-set")]);
    assert!(main.keys().is_empty());
    std::fs::write(main.file_path(), reference_text(&old)).unwrap();
    let set = json!({ "id": "alchemy", "api_key": "k-new" });
    assert!(
        main.try_call("chrome", "secrets.set_rpc_api_key", set)
            .is_none()
    );
    assert!(main.entries().contains("alchemy"));
    assert!(main.file().is_some());
    main.start(&[]);
    assert_eq!(main.status(), ["alchemy"]);
    assert_eq!(main.keys()["alchemy"], "k-old");
    assert!(!main.file_path().exists());
    assert_eq!(main.entries(), BTreeSet::from(["alchemy".to_owned()]));
    main.start(&[]);
    assert_eq!(main.keys()["alchemy"], "k-old");
}

/// A job abandoned before its commit writes nothing (design 0001's commit
/// claim): a set and the migration riding with it, the key store answering
/// after the request's deadline, answer `deadline`, and neither the secrets
/// file nor `rpc-api-keys.json` changes.
#[test]
fn an_abandoned_set_writes_nothing() {
    // A 6 s deadline, whose claim time is two thirds into it (4 s), and a
    // key store that waits as long as the test holds it.
    let long_key_store = ("FREEDOM_CORED_TEST_KEYSTORE_DEADLINE_MS", "30000");
    let env = [
        ("FREEDOM_CORED_TEST_KDF_DEADLINE_MS", "6000"),
        long_key_store,
    ];
    let mut main = Main::new(true);
    // The first key is set under the default 30 s deadline, and the same
    // long key store wait: only the abandoned sets below need the short
    // deadline, which a slow runner's first write (the secrets file's
    // creation, with the key store's) can outlast.
    main.start(&[long_key_store]);
    let first = main.set("alchemy", "k-a");
    assert!(first["result"].is_object(), "{first}");
    // A new start, whose migration has yet to run.
    main.start(&env);
    std::fs::write(main.file_path(), reference_text(&[("drpc", "k-d")])).unwrap();
    let secrets = std::fs::read(main.data.join("secrets.json")).unwrap();
    let file = std::fs::read(main.file_path()).unwrap();
    let set = json!({ "id": "infura", "api_key": "k-i" });
    let reply = main.call_holding("chrome", "secrets.set_rpc_api_key", set.clone(), None);
    assert_eq!(code(&reply), "deadline", "{reply}");
    // Served after the abandoned job's end.
    assert_eq!(main.status(), ["alchemy", "drpc"]);
    assert_eq!(
        std::fs::read(main.data.join("secrets.json")).unwrap(),
        secrets
    );
    assert_eq!(std::fs::read(main.file_path()).unwrap(), file);
    // Answered past the claim time (4 s), before the loop gives up (6 s):
    // the claim itself refuses the write. The hold counts from the key
    // store's request, which comes after the job's start, so the answer is
    // always past the claim time; the 1.7 s before the deadline is for the
    // job's work before that request, the hold's 200 ms polling, and the
    // pipe, on a slow runner.
    let hold = Some(Duration::from_millis(4300));
    let reply = main.call_holding("chrome", "secrets.set_rpc_api_key", set, hold);
    assert_eq!(code(&reply), "deadline", "{reply}");
    assert_eq!(main.status(), ["alchemy", "drpc"]);
    assert_eq!(
        std::fs::read(main.data.join("secrets.json")).unwrap(),
        secrets
    );
    assert_eq!(std::fs::read(main.file_path()).unwrap(), file);
    assert_eq!(main.keys()["drpc"], "k-d");
    assert_eq!(main.entries().len(), 2);
}

/// Where the file's write or removal is the first that changes an answer,
/// it is the commit: a job that reaches it past its claim time answers
/// `deadline` and writes nothing. Without a key store, a set; with one, the
/// remove of the last key (outside the entry form) that empties the file.
#[test]
fn a_job_past_its_claim_time_writes_nothing() {
    let late = [
        ("FREEDOM_CORED_TEST_KDF_DEADLINE_MS", "1500"),
        ("FREEDOM_CORED_TEST_JOB_DELAY_MS", "1200"),
    ];
    let mut main = Main::new(false);
    main.start(&late);
    let reply = main.set("alchemy", "k");
    assert_eq!(code(&reply), "deadline", "{reply}");
    std::thread::sleep(Duration::from_millis(500));
    assert!(!main.file_path().exists());

    let mut main = Main::new(true);
    std::fs::write(main.file_path(), reference_text(&[("Bad Id", "k-bad")])).unwrap();
    main.start(&late);
    // Nothing to move: no write, so no claim.
    assert_eq!(main.keys()["Bad Id"], "k-bad");
    let reply = main.remove("Bad Id");
    assert_eq!(code(&reply), "deadline", "{reply}");
    std::thread::sleep(Duration::from_millis(500));
    assert!(main.file().unwrap().get("Bad Id").is_some());
}

/// The file keeps every key whose entry's write isn't durable (its
/// directory flush failing after the rename).
#[test]
fn a_write_that_isnt_durable_keeps_the_file() {
    // The migration: every key stays in the file too, and the next start
    // moves them again.
    let keys = [("alchemy", "k-a"), ("infura", "k-i")];
    let mut main = Main::new(true);
    std::fs::write(main.file_path(), reference_text(&keys)).unwrap();
    main.start(&[("FREEDOM_CORED_TEST_SECRETS_FAIL", "rpc-migrate-flush")]);
    assert_eq!(main.keys().len(), 2);
    assert_eq!(main.entries().len(), 2);
    assert_eq!(main.file().unwrap().as_object().unwrap().len(), 2);
    main.start(&[]);
    assert_eq!(main.keys()["infura"], "k-i");
    assert!(!main.file_path().exists());

    // A set over a key the file counts is refused, the file's key still
    // answered; then taken.
    let mut main = Main::new(true);
    main.start(&[("FREEDOM_CORED_TEST_SECRETS_FAIL", "rpc-set-flush")]);
    assert!(main.keys().is_empty());
    std::fs::write(main.file_path(), reference_text(&[("alchemy", "k-old")])).unwrap();
    let reply = main.set("alchemy", "k-new");
    assert_eq!(code(&reply), "storage", "{reply}");
    assert_eq!(reply["error"]["data"]["kind"], "not_durable");
    assert_eq!(main.keys()["alchemy"], "k-old");
    assert!(main.file().is_some());
    let reply = main.set("alchemy", "k-new");
    assert!(reply["result"].get("durable").is_none(), "{reply}");
    assert_eq!(main.keys()["alchemy"], "k-new");
    assert!(!main.file_path().exists());

    // Over no key in the file: the result, with `durable: false`.
    let mut main = Main::new(true);
    main.start(&[("FREEDOM_CORED_TEST_SECRETS_FAIL", "rpc-set-flush")]);
    let reply = main.set("infura", "k-i");
    assert_eq!(reply["result"]["durable"], false, "{reply}");
    assert_eq!(main.keys()["infura"], "k-i");

    // Without a key store, the file's own write.
    let mut main = Main::new(false);
    main.start(&[("FREEDOM_CORED_TEST_SECRETS_FAIL", "rpc-file-flush")]);
    let reply = main.set("infura", "k-i");
    assert_eq!(reply["result"]["durable"], false, "{reply}");
    assert_eq!(main.file().unwrap()["infura"]["apiKey"], "k-i");
    let reply = main.set("drpc", "k-d");
    assert!(reply["result"].get("durable").is_none(), "{reply}");
}

/// Design 0013, T2: the OS has a backend, but no Secret Service answers
/// (or main has no executor, or the helper no backend). The first `create`
/// is answered so: its `pending` item is dropped at once, and the request
/// goes on as without a key store. The start remembers it, so ten sets go
/// into `rpc-api-keys.json` with nothing asked, nothing pending and no
/// forget backlog; each key stays where it is. The next start with a key
/// store moves them.
#[test]
fn no_secret_service_keeps_each_key_where_it_is() {
    let unavailable = |reason: &str| {
        CreateFault::Line(json!({ "ok": false, "error": "unavailable", "reason": reason }))
    };
    for (what, fault, first_a_set) in [
        ("no Secret Service", unavailable("no_service"), false),
        (
            "no Secret Service, a set first",
            unavailable("no_service"),
            true,
        ),
        ("no backend in the helper", unavailable("unsupported"), true),
        (
            "no executor in main",
            CreateFault::MainError("unknown_method"),
            false,
        ),
    ] {
        let mut main = Main::with_backend("secret-service");
        main.keychain.create_fault = Some(fault);
        let text = reference_text(&[("alchemy", "k-a"), ("infura", "k-i")]);
        std::fs::write(main.file_path(), &text).unwrap();
        main.start(&[]);
        let mut expected: BTreeMap<String, String> = [("alchemy", "k-a"), ("infura", "k-i")]
            .into_iter()
            .map(|(id, key)| (id.into(), key.into()))
            .collect();
        if first_a_set {
            // The migration rides in the set's write: the set goes into the
            // file with the rest.
            let reply = main.set("drpc", "k-d");
            assert!(reply["result"].is_object(), "{what}: {reply}");
            expected.insert("drpc".into(), "k-d".into());
        } else {
            assert_eq!(main.keys(), expected, "{what}");
            assert_eq!(std::fs::read_to_string(main.file_path()).unwrap(), text);
        }
        assert_eq!(main.keychain.calls, ["create"], "{what}");
        // No pending item, no record: the file as if none was asked for.
        assert_eq!(main.secrets(), SecretsFile::new(), "{what}");
        for n in 0..10 {
            let (id, key) = (format!("p{n}"), format!("k{n}"));
            let reply = main.set(&id, &key);
            assert!(reply["result"].is_object(), "{what}: {reply}");
            expected.insert(id, key);
        }
        assert_eq!(main.keychain.calls, ["create"], "{what}: asked again");
        assert_eq!(main.secrets(), SecretsFile::new(), "{what}");
        assert!(main.entries().is_empty());
        let file = main.file().unwrap();
        assert_eq!(file.as_object().unwrap().len(), expected.len(), "{what}");
        assert_eq!(main.keys(), expected, "{what}");
        assert_eq!(main.status().len(), expected.len());
        main.remove("alchemy");
        expected.remove("alchemy");
        assert!(main.file().unwrap().get("alchemy").is_none());
        assert_eq!(main.keychain.calls, ["create"], "{what}");
        // The next start has a key store: everything moves.
        main.keychain.create_fault = None;
        main.start(&[]);
        assert_eq!(main.keys(), expected, "{what}");
        assert!(main.file().is_none(), "{what}");
        assert_eq!(main.entries().len(), expected.len());
        assert_eq!(main.keychain.calls, ["create", "create", "open"], "{what}");
    }
}

/// A `create` past its deadline (`timeout`) keeps today's forget path:
/// the set fails, its `pending` item stays for the next start, nothing is
/// remembered (the next set asks again), and the next start forgets both.
#[test]
fn a_timed_out_create_keeps_the_forget_path() {
    let mut main = Main::with_backend("secret-service");
    main.keychain.create_fault = Some(CreateFault::Line(
        json!({ "ok": false, "error": "unavailable", "reason": "timeout" }),
    ));
    main.start(&[]);
    for _ in 0..2 {
        let reply = main.set("alchemy", "k");
        assert_eq!(code(&reply), "key_store_unavailable", "{reply}");
        assert_eq!(reply["error"]["data"]["reason"], "timeout");
        assert!(
            main.secrets()
                .pending(fc_keystore::Policy::Unattended)
                .is_some()
        );
    }
    // Asked again: the second create moved the first's pending item into
    // `forget` (which the drain may already have forgotten).
    let creates = |main: &Main| {
        main.keychain
            .calls
            .iter()
            .filter(|c| *c == "create")
            .count()
    };
    assert_eq!(creates(&main), 2);
    assert!(main.file().is_none());
    // The next start settles the pending item and forgets both.
    main.keychain.create_fault = None;
    main.start(&[]);
    let reply = main.set("alchemy", "k");
    assert!(reply["result"].is_object(), "{reply}");
    assert_eq!(creates(&main), 3);
    let until = Instant::now() + Duration::from_secs(20);
    while !main.secrets().forget_list().is_empty() {
        assert!(Instant::now() < until, "records left");
        main.serve_one(Duration::from_millis(100)).unwrap();
    }
    assert!(
        main.keychain
            .calls
            .iter()
            .filter(|c| *c == "forget")
            .count()
            >= 2
    );
    assert_eq!(main.secrets().items().len(), 1);
    assert_eq!(main.keys()["alchemy"], "k");
}

/// A DPAPI key's blob travels with each `open` and with nothing else, and
/// a DPAPI `forget` makes no call. A blob in the file that's missing, of
/// 1,025 bytes, or not in base64 form is refused by the core before any
/// call: the file is out of form, nothing it names is opened, and it isn't
/// written over.
#[test]
fn a_dpapi_blob_out_of_form_is_refused_before_any_call() {
    let mut main = Main::with_backend("dpapi");
    main.start(&[]);
    assert!(main.set("alchemy", "k-a")["result"].is_object());
    assert_eq!(main.keys()["alchemy"], "k-a");
    assert_eq!(main.keychain.calls, ["create", "open"]);
    let good = std::fs::read_to_string(main.data.join("secrets.json")).unwrap();
    let parsed: Value = serde_json::from_str(&good).unwrap();
    let blob = parsed["keys"]["unattended"]["sealed"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(parsed["keys"]["unattended"]["backend"], "dpapi");
    let too_long = STANDARD.encode([5u8; 1025]);
    let unpadded = blob.trim_end_matches('=').to_owned();
    let mut cases = vec![
        ("missing", "null".to_owned()),
        ("1,025 bytes", format!("\"{too_long}\"")),
        ("not base64", "\"not base64!\"".to_owned()),
        ("empty", "\"\"".to_owned()),
    ];
    if unpadded != blob {
        cases.push(("unpadded", format!("\"{unpadded}\"")));
    }
    for (what, sealed) in cases {
        let text = good.replace(&format!("\"{blob}\""), &sealed);
        assert_ne!(text, good);
        std::fs::write(main.data.join("secrets.json"), &text).unwrap();
        main.start(&[]);
        let calls = main.keychain.calls.len();
        let reply = main.call("shell", "secrets.rpc_api_keys", json!({}));
        assert_eq!(code(&reply), "storage", "{what}: {reply}");
        let reply = main.set("infura", "k-i");
        assert_eq!(code(&reply), "storage", "{what}: {reply}");
        assert_eq!(main.keychain.calls.len(), calls, "{what}: asked main");
        assert_eq!(
            std::fs::read_to_string(main.data.join("secrets.json")).unwrap(),
            text,
            "{what}"
        );
    }
    // Back in form, it opens; a remove drops the key and its blob with no
    // forget call (the keychain would panic on one).
    std::fs::write(main.data.join("secrets.json"), &good).unwrap();
    main.start(&[]);
    assert_eq!(main.keys()["alchemy"], "k-a");
    main.remove("alchemy");
    assert_eq!(main.secrets(), SecretsFile::new());
    assert!(!main.keychain.calls.contains(&"forget".to_owned()));
}

/// The write that drops a `pending` item whose `create` met no key store,
/// killed on either side of it (Codex's round 1 on #564), for the
/// migration, a set and a remove (each with keys in the file, so each
/// needs a new key). The request is never answered, and:
/// - `rpc-api-keys.json` is as it was, byte for byte, and no entry exists;
/// - before the drop, the `pending` item is still there; after it, none;
/// - at the restart (still no Secret Service) the start settles a `pending`
///   item left into `forget`, the drain forgets it (nothing was stored, so
///   main answers `not_found`), and the request asked again takes the
///   file: each key where the reference keeps it, none lost, and the
///   secrets file empty.
#[test]
fn a_pending_drop_killed_at_each_step() {
    let keys = [("alchemy", "k-a"), ("infura", "k-i")];
    let text = reference_text(&keys);
    let no_service =
        CreateFault::Line(json!({ "ok": false, "error": "unavailable", "reason": "no_service" }));
    for (what, pending_step) in [
        ("migration", "rpc-migrate-pending"),
        ("set", "rpc-set-pending"),
        ("remove", "rpc-remove-pending"),
    ] {
        for side in ["before", "after"] {
            let step = format!("{side}-{pending_step}-dropped");
            let mut main = Main::with_backend("secret-service");
            main.keychain.create_fault = Some(no_service.clone());
            std::fs::write(main.file_path(), &text).unwrap();
            let request = |main: &mut Main| match what {
                "migration" => main.try_call("shell", "secrets.rpc_api_keys", json!({})),
                "set" => main.try_call(
                    "chrome",
                    "secrets.set_rpc_api_key",
                    json!({ "id": "drpc", "api_key": "k-d" }),
                ),
                _ => main.try_call(
                    "chrome",
                    "secrets.remove_rpc_api_key",
                    json!({ "id": "alchemy" }),
                ),
            };
            main.start(&[("FREEDOM_CORED_TEST_SECRETS_CRASH", &step)]);
            assert!(request(&mut main).is_none(), "{step}: answered");
            assert_eq!(main.keychain.calls, ["create"], "{step}");
            assert_eq!(
                std::fs::read_to_string(main.file_path()).unwrap(),
                text,
                "{step}"
            );
            assert!(main.entries().is_empty(), "{step}");
            let left = main.secrets();
            if side == "before" {
                assert!(
                    left.pending(fc_keystore::Policy::Unattended).is_some(),
                    "{step}"
                );
            } else {
                assert_eq!(left, SecretsFile::new(), "{step}");
            }
            assert!(left.forget_list().is_empty(), "{step}");
            // The restart, still with no Secret Service: the start settles
            // the pending item, and the drain (after the hello, before the
            // request) forgets it.
            main.start(&[]);
            let until = Instant::now() + Duration::from_secs(20);
            while !main.secrets().forget_list().is_empty() {
                assert!(Instant::now() < until, "{step}: records left");
                main.serve_one(Duration::from_millis(100)).unwrap();
            }
            assert_eq!(main.secrets(), SecretsFile::new(), "{step}");
            let answered = request(&mut main).expect("answered after the restart");
            assert!(answered["result"].is_object(), "{step}: {answered}");
            assert_eq!(main.secrets(), SecretsFile::new(), "{step}");
            assert!(main.entries().is_empty(), "{step}");
            let forgets = main
                .keychain
                .calls
                .iter()
                .filter(|c| *c == "forget")
                .count();
            assert_eq!(forgets, usize::from(side == "before"), "{step}");
            let creates = main
                .keychain
                .calls
                .iter()
                .filter(|c| *c == "create")
                .count();
            assert_eq!(creates, 2, "{step}");
            let mut expected: BTreeMap<String, String> = keys
                .iter()
                .map(|(id, key)| ((*id).into(), (*key).into()))
                .collect();
            match what {
                "set" => {
                    expected.insert("drpc".into(), "k-d".into());
                }
                "remove" => {
                    expected.remove("alchemy");
                }
                _ => assert_eq!(
                    std::fs::read_to_string(main.file_path()).unwrap(),
                    text,
                    "{step}"
                ),
            }
            assert_eq!(main.keys(), expected, "{step}");
            let file = main.file().unwrap();
            assert_eq!(file.as_object().unwrap().len(), expected.len(), "{step}");
        }
    }
}

/// Main's answer that no key store answers, by each way it can say so.
fn no_key_store_answers() -> [(&'static str, CreateFault); 3] {
    let unavailable = |reason: &str| {
        CreateFault::Line(json!({ "ok": false, "error": "unavailable", "reason": reason }))
    };
    [
        ("no Secret Service", unavailable("no_service")),
        ("no backend in the helper", unavailable("unsupported")),
        (
            "no executor in main",
            CreateFault::MainError("unknown_method"),
        ),
    ]
}

/// The coordinator's call on PRF-7b's review (PRF-7c): a later start with
/// no key store, for a profile whose `Unattended` key an earlier start
/// committed. Its `open` is answered with a definitive `unavailable`, which
/// the start remembers, as for a `create`: nothing more is asked, and
/// nothing is deleted. `rpc_api_keys` answers the keys the file holds and
/// names the providers held only in the secrets file as unavailable,
/// without failing the request; a set writes the file; and the next start
/// with a key store answers the file's key (it wins) and moves it over the
/// entry. On every OS, through the test's key store.
#[test]
fn a_later_start_with_no_key_store_keeps_every_entry() {
    for (what, fault) in no_key_store_answers() {
        let mut main = Main::with_backend("secret-service");
        main.start(&[]);
        assert!(main.set("alchemy", "k-a")["result"].is_object());
        assert!(main.set("infura", "k-i")["result"].is_object());
        assert_eq!(
            main.entries(),
            BTreeSet::from(["alchemy".to_owned(), "infura".to_owned()])
        );
        let secrets = std::fs::read(main.data.join("secrets.json")).unwrap();
        main.keychain.open_fault = Some(fault.clone());
        main.keychain.create_fault = Some(fault.clone());
        main.start(&[]);
        let asked = main.keychain.calls.len();
        let unavailable = vec!["alchemy".to_owned(), "infura".to_owned()];
        assert_eq!(
            main.keys_and_unavailable(),
            (BTreeMap::new(), unavailable.clone()),
            "{what}"
        );
        assert_eq!(main.keychain.calls[asked..], ["open"], "{what}");
        // Remembered: asked nothing more, and the entries stay as they were.
        assert_eq!(main.keys_and_unavailable().1, unavailable, "{what}");
        assert_eq!(
            main.status(),
            ["alchemy", "infura"],
            "{what}: still present"
        );
        assert_eq!(
            std::fs::read(main.data.join("secrets.json")).unwrap(),
            secrets,
            "{what}"
        );
        // A set writes the file, which wins.
        assert!(main.set("alchemy", "k-a2")["result"].is_object());
        assert_eq!(main.file().unwrap()["alchemy"]["apiKey"], "k-a2", "{what}");
        let expected: BTreeMap<String, String> =
            BTreeMap::from([("alchemy".to_owned(), "k-a2".to_owned())]);
        assert_eq!(
            main.keys_and_unavailable(),
            (expected, vec!["infura".to_owned()]),
            "{what}"
        );
        // Quick unlock is unavailable for the start.
        let status = main.call("chrome", "quick_unlock.status", json!({}));
        assert_eq!(status["result"]["available"], false, "{what}: {status}");
        assert_eq!(main.keychain.calls[asked..], ["open"], "{what}");
        assert_eq!(
            std::fs::read(main.data.join("secrets.json")).unwrap(),
            secrets,
            "{what}"
        );
        // The next start has the key store: the file's key answered, then
        // moved over the entry.
        main.keychain.open_fault = None;
        main.keychain.create_fault = None;
        main.start(&[]);
        let expected: BTreeMap<String, String> = [("alchemy", "k-a2"), ("infura", "k-i")]
            .into_iter()
            .map(|(id, key)| (id.into(), key.into()))
            .collect();
        assert_eq!(main.keys(), expected, "{what}");
        assert!(main.file().is_none(), "{what}");
        main.start(&[]);
        assert_eq!(main.keys(), expected, "{what}: from the entries");
    }
}

/// The coordinator's second call on PRF-7b's review (PRF-7c): a remove
/// with no key store deletes the provider's entry from the secrets file
/// too. That needs no key-store call; the key's item, once nothing is under
/// it, gets its `forget` record, which a later start with the key store
/// drains. So a provider held only in the secrets file can be removed. On
/// every OS, through the test's key store; and where the OS has none (the
/// hook's `none`), for an entry an earlier start made with one.
#[test]
fn a_remove_with_no_key_store_deletes_the_entry() {
    for (what, fault) in no_key_store_answers() {
        let mut main = Main::with_backend("secret-service");
        main.start(&[]);
        assert!(main.set("alchemy", "k-a")["result"].is_object());
        assert!(main.set("infura", "k-i")["result"].is_object());
        let item = main
            .secrets()
            .key(fc_keystore::Policy::Unattended)
            .unwrap()
            .item();
        main.keychain.open_fault = Some(fault.clone());
        main.keychain.create_fault = Some(fault);
        main.start(&[]);
        let asked = main.keychain.calls.len();
        // The start learns there is no key store.
        assert_eq!(
            main.keys_and_unavailable().1,
            ["alchemy", "infura"],
            "{what}"
        );
        let removed = main.remove("infura");
        assert_eq!(
            removed["result"]["providers"],
            json!([{ "id": "alchemy", "present": true }, { "id": "infura", "present": false }]),
            "{what}: {removed}"
        );
        assert_eq!(main.entries(), BTreeSet::from(["alchemy".to_owned()]));
        // The key still holds an entry: no record yet.
        assert!(main.secrets().forget_list().is_empty(), "{what}");
        let removed = main.remove("alchemy");
        assert!(removed["result"].is_object(), "{what}: {removed}");
        assert!(main.entries().is_empty(), "{what}");
        assert!(main.status().is_empty(), "{what}");
        assert_eq!(main.keys_and_unavailable(), (BTreeMap::new(), vec![]));
        let records = main.secrets().forget_list();
        assert_eq!(records.len(), 1, "{what}");
        assert_eq!(records[0].item(), item);
        assert_eq!(
            main.keychain.calls[asked..],
            ["open"],
            "{what}: asked again"
        );
        // A later start with the key store forgets the item.
        main.keychain.open_fault = None;
        main.keychain.create_fault = None;
        main.start(&[]);
        let until = Instant::now() + Duration::from_secs(20);
        while !main.secrets().forget_list().is_empty() {
            assert!(Instant::now() < until, "{what}: records left");
            main.serve_one(Duration::from_millis(100)).unwrap();
        }
        assert_eq!(
            main.keychain.calls.last().map(String::as_str),
            Some("forget")
        );
        assert!(main.keychain.items.is_empty(), "{what}");
        assert!(main.secrets().items().is_empty(), "{what}");
    }
    // An OS with no key store at all.
    let mut main = Main::with_backend("secret-service");
    main.start(&[]);
    assert!(main.set("alchemy", "k-a")["result"].is_object());
    main.key_store = false;
    main.start(&[]);
    assert_eq!(main.keys_and_unavailable().1, ["alchemy"]);
    assert!(main.remove("alchemy")["result"].is_object());
    assert!(main.entries().is_empty());
    assert!(main.status().is_empty());
}

/// How the profile's committed `Unattended` key is dead (design 0013, "A
/// dead key").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Death {
    /// Its item is gone from the keychain (a profile copied to another
    /// machine, a keyring reset): its `open` and its `forget` answer
    /// `not_found`.
    NotFound,
    /// Its item is there, but its `open` answers `invalidated` (DPAPI
    /// refusing the blob); a `forget` of it succeeds.
    Invalidated,
}

/// Each way a key dies, with the backends it is tried in: `not_found`
/// where the OS keeps items, and `invalidated` in DPAPI, where it happens
/// and the dead key leaves no record, and in the Secret Service, where its
/// item still needs its `forget`.
const DEATHS: [(Death, &str); 4] = [
    (Death::NotFound, "macos-keychain"),
    (Death::NotFound, "secret-service"),
    (Death::Invalidated, "dpapi"),
    (Death::Invalidated, "secret-service"),
];

impl Main {
    /// The committed `Unattended` key's item.
    fn key_item(&self) -> Option<String> {
        self.secrets()
            .key(fc_keystore::Policy::Unattended)
            .map(|sealed| sealed.item().hex())
    }

    /// Makes the committed `Unattended` key dead in main's keychain,
    /// `death`'s way: its item.
    fn kill_key(&mut self, death: Death) -> String {
        let item = self.key_item().expect("a committed key");
        match death {
            Death::NotFound => {
                self.keychain.items.remove(&item);
                self.keychain.blobs.remove(&item);
            }
            Death::Invalidated => {
                self.keychain.invalidated.insert(item.clone());
            }
        }
        item
    }

    /// Serves the core until the secrets file holds no `forget` record.
    fn drained(&mut self) {
        let until = Instant::now() + Duration::from_secs(20);
        while !self.secrets().forget_list().is_empty() {
            assert!(Instant::now() < until, "records left");
            self.serve_one(Duration::from_millis(100)).unwrap();
        }
    }

    fn secrets_bytes(&self) -> Vec<u8> {
        std::fs::read(self.data.join("secrets.json")).unwrap()
    }

    /// The ops asked since `asked` calls.
    fn asked_since(&self, asked: usize) -> Vec<String> {
        self.keychain.calls[asked..].to_vec()
    }
}

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(id, key)| ((*id).into(), (*key).into()))
        .collect()
}

fn names(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

fn list(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|id| (*id).to_owned()).collect()
}

/// Design 0013, "A dead key": the profile's `Unattended` key is dead, its
/// item gone (`not_found`) or refused (`invalidated`), on every OS through
/// the test's key store.
/// - **The read** answers the keys `rpc-api-keys.json` holds and names the
///   providers held only in an entry as unavailable, with one `open` each
///   time (nothing remembers the dead key), and deletes nothing: the
///   migration leaves the file's keys where they are.
/// - **A set** replaces the key: `open`, then `create`; the commit drops
///   the dead key's RPC-key entries (`infura`'s is lost: it can't be
///   recovered), writes the set's entry under the new key, carries this
///   start's migration (`drpc` moves; `Bad Id` can't, and stays), and moves
///   the dead key into `forget`, which the drain forgets (no record and no
///   call for DPAPI).
/// - Every key the file held is still answered, and the new key answers the
///   next read and the next start.
#[test]
fn a_dead_key_reads_the_file_and_a_set_replaces_it() {
    for (death, backend) in DEATHS {
        let what = format!("{death:?} in {backend}");
        let mut main = Main::with_backend(backend);
        main.start(&[]);
        assert!(main.set("alchemy", "k-a")["result"].is_object());
        assert!(main.set("infura", "k-i")["result"].is_object());
        let dead = main.kill_key(death);
        // A key the secrets file can hold, and one it can't.
        let text = reference_text(&[("drpc", "k-d"), ("Bad Id", "k-bad")]);
        std::fs::write(main.file_path(), &text).unwrap();
        main.start(&[]);
        let secrets = main.secrets_bytes();
        let from_file = map(&[("drpc", "k-d"), ("Bad Id", "k-bad")]);
        for _ in 0..2 {
            let asked = main.keychain.calls.len();
            assert_eq!(
                main.keys_and_unavailable(),
                (from_file.clone(), list(&["alchemy", "infura"])),
                "{what}"
            );
            assert_eq!(main.asked_since(asked), ["open"], "{what}");
        }
        assert_eq!(main.secrets_bytes(), secrets, "{what}: written");
        assert_eq!(
            std::fs::read_to_string(main.file_path()).unwrap(),
            text,
            "{what}"
        );
        assert_eq!(
            main.status(),
            ["Bad Id", "alchemy", "drpc", "infura"],
            "{what}"
        );
        let asked = main.keychain.calls.len();
        let reply = main.set("alchemy", "k-a2");
        assert!(reply["result"].is_object(), "{what}: {reply}");
        assert!(reply["result"].get("durable").is_none(), "{what}: {reply}");
        assert_eq!(main.asked_since(asked)[..2], ["open", "create"], "{what}");
        let new = main.key_item().unwrap();
        assert_ne!(new, dead, "{what}");
        assert_eq!(main.entries(), names(&["alchemy", "drpc"]), "{what}");
        let left = main.file().unwrap();
        let left: Vec<&String> = left.as_object().unwrap().keys().collect();
        assert_eq!(left, ["Bad Id"], "{what}");
        main.drained();
        let forgotten = if backend == "dpapi" {
            Vec::new()
        } else {
            vec![dead.clone()]
        };
        assert_eq!(main.keychain.forgotten, forgotten, "{what}");
        assert_eq!(
            main.keychain.items.contains_key(&dead),
            backend == "dpapi" && death == Death::Invalidated,
            "{what}"
        );
        assert_eq!(main.secrets().items().len(), 1, "{what}: only the new key");
        let expected = map(&[("alchemy", "k-a2"), ("drpc", "k-d"), ("Bad Id", "k-bad")]);
        assert_eq!(main.keys(), expected, "{what}");
        assert_eq!(main.status(), ["Bad Id", "alchemy", "drpc"], "{what}");
        main.start(&[]);
        assert_eq!(main.keys(), expected, "{what}: after a restart");
        assert_eq!(main.key_item(), Some(new), "{what}");
    }
}

/// A remove under a dead key deletes the provider's entry with no
/// key-store call; once the dead key's last entry is gone, its `forget`
/// record (none for DPAPI) is drained. A remove that is the start's first
/// request while the file holds a key to move carries the migration, whose
/// `open` meets the dead key: the entry is then removed the same way, and
/// the file's key stays, answered, until a start with a key moves it.
#[test]
fn a_remove_under_a_dead_key_asks_nothing_and_loses_nothing() {
    for (death, backend) in DEATHS {
        let what = format!("{death:?} in {backend}");
        let mut main = Main::with_backend(backend);
        main.start(&[]);
        for (id, key) in [("alchemy", "k-a"), ("infura", "k-i"), ("drpc", "k-d")] {
            assert!(main.set(id, key)["result"].is_object());
        }
        let dead = main.kill_key(death);
        main.start(&[]);
        let asked = main.keychain.calls.len();
        let reply = main.remove("alchemy");
        assert!(reply["result"].is_object(), "{what}: {reply}");
        assert!(reply["result"].get("durable").is_none(), "{what}: {reply}");
        assert!(main.asked_since(asked).is_empty(), "{what}: asked");
        assert_eq!(main.entries(), names(&["drpc", "infura"]), "{what}");
        assert_eq!(main.key_item().as_ref(), Some(&dead), "{what}");
        assert!(main.secrets().forget_list().is_empty(), "{what}");
        // The migration rides with the start's first request.
        let text = reference_text(&[("etherscan", "k-e")]);
        std::fs::write(main.file_path(), &text).unwrap();
        main.start(&[]);
        let asked = main.keychain.calls.len();
        assert!(main.remove("infura")["result"].is_object(), "{what}");
        assert_eq!(main.asked_since(asked), ["open"], "{what}");
        assert_eq!(main.entries(), names(&["drpc"]), "{what}");
        assert_eq!(
            std::fs::read_to_string(main.file_path()).unwrap(),
            text,
            "{what}"
        );
        assert_eq!(
            main.keys_and_unavailable(),
            (map(&[("etherscan", "k-e")]), list(&["drpc"])),
            "{what}"
        );
        // The dead key's last entry: its `forget` record, drained.
        assert!(main.remove("drpc")["result"].is_object(), "{what}");
        main.drained();
        assert!(main.entries().is_empty(), "{what}");
        assert!(main.secrets().items().is_empty(), "{what}");
        let forgotten = if backend == "dpapi" {
            Vec::new()
        } else {
            vec![dead.clone()]
        };
        assert_eq!(main.keychain.forgotten, forgotten, "{what}");
        // No key left: the next read's migration makes one, and the file's
        // key moves into it.
        assert_eq!(main.keys(), map(&[("etherscan", "k-e")]), "{what}");
        assert!(main.file().is_none(), "{what}");
        assert_eq!(main.entries(), names(&["etherscan"]), "{what}");
    }
}

/// A set's replace of a dead key killed at each step: before its `pending`
/// write, after it, after `create` (before the commit), and after the
/// commit. The `pending` write keeps the dead key and its entries; the
/// commit drops them and holds the dead key's `forget` record (none for
/// DPAPI). After a restart: the old state, the dead key with its entries
/// (and a set then replaces it), or the new key with the set's entry; in
/// both, no `pending` item and no record left, and the dead key's item
/// forgotten only once it was replaced.
#[test]
fn a_replace_of_a_dead_key_killed_at_each_step() {
    for (death, backend) in DEATHS {
        for hook in [
            "before-rpc-set-pending",
            "after-rpc-set-pending",
            "before-rpc-set",
            "after-rpc-set",
        ] {
            let what = format!("{death:?} in {backend}, {hook}");
            let dpapi = backend == "dpapi";
            let mut main = Main::with_backend(backend);
            main.start(&[]);
            assert!(main.set("alchemy", "k-a")["result"].is_object());
            assert!(main.set("infura", "k-i")["result"].is_object());
            let dead = main.kill_key(death);
            main.start(&[("FREEDOM_CORED_TEST_SECRETS_CRASH", hook)]);
            let set = json!({ "id": "alchemy", "api_key": "k-new" });
            assert!(
                main.try_call("chrome", "secrets.set_rpc_api_key", set)
                    .is_none(),
                "{what}: answered"
            );
            // What the kill left.
            let left = main.secrets();
            let records: Vec<String> = left
                .forget_list()
                .iter()
                .map(|sealed| sealed.item().hex())
                .collect();
            if hook == "after-rpc-set" {
                assert_ne!(main.key_item().as_ref(), Some(&dead), "{what}");
                assert_eq!(main.entries(), names(&["alchemy"]), "{what}");
                let expected = if dpapi {
                    Vec::new()
                } else {
                    vec![dead.clone()]
                };
                assert_eq!(records, expected, "{what}: the dead key's record");
            } else {
                assert_eq!(main.key_item().as_ref(), Some(&dead), "{what}");
                assert_eq!(main.entries(), names(&["alchemy", "infura"]), "{what}");
                assert!(records.is_empty(), "{what}");
                assert_eq!(
                    left.pending(fc_keystore::Policy::Unattended).is_some(),
                    hook != "before-rpc-set-pending",
                    "{what}"
                );
            }
            main.start(&[]);
            main.drained();
            let settled = main.secrets();
            assert_eq!(
                settled.pending(fc_keystore::Policy::Unattended),
                None,
                "{what}"
            );
            assert!(settled.forget_list().is_empty(), "{what}");
            assert_eq!(settled.items().len(), 1, "{what}: one key in use");
            if hook == "after-rpc-set" {
                assert_eq!(main.keys(), map(&[("alchemy", "k-new")]), "{what}");
                let expected = if dpapi {
                    Vec::new()
                } else {
                    vec![dead.clone()]
                };
                assert_eq!(main.keychain.forgotten, expected, "{what}");
            } else {
                assert_eq!(main.key_item().as_ref(), Some(&dead), "{what}");
                assert_eq!(
                    main.keys_and_unavailable(),
                    (BTreeMap::new(), list(&["alchemy", "infura"])),
                    "{what}"
                );
                // The `pending` item settled and forgotten (none for DPAPI);
                // never the dead key's.
                let pending = usize::from(!dpapi && hook != "before-rpc-set-pending");
                assert_eq!(main.keychain.forgotten.len(), pending, "{what}");
                assert!(!main.keychain.forgotten.contains(&dead), "{what}");
                // And the replace goes through now.
                assert!(main.set("alchemy", "k-new")["result"].is_object());
                assert_ne!(main.key_item().as_ref(), Some(&dead), "{what}");
                assert_eq!(main.keys(), map(&[("alchemy", "k-new")]), "{what}");
            }
        }
    }
}

/// `entry_refused` (the key opens, one entry doesn't: changed by a byte)
/// isn't a dead key: the read answers the rest and names that provider
/// unavailable, deleting nothing; a set rewrites its entry under the key
/// that opened, with no `create` and no `forget` record.
#[test]
fn an_entry_refused_is_unavailable_and_a_set_rewrites_it_under_the_same_key() {
    for backend in ["secret-service", "dpapi"] {
        let mut main = Main::with_backend(backend);
        main.start(&[]);
        assert!(main.set("alchemy", "k-a")["result"].is_object());
        assert!(main.set("infura", "k-i")["result"].is_object());
        let item = main.key_item().unwrap();
        let text = String::from_utf8(main.secrets_bytes()).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        let ciphertext = parsed["entries"]["rpc-api-key.alchemy"]["ciphertext"]
            .as_str()
            .unwrap();
        let mut bytes = STANDARD.decode(ciphertext).unwrap();
        bytes[0] ^= 1;
        let changed = text.replacen(ciphertext, &STANDARD.encode(&bytes), 1);
        assert_ne!(changed, text);
        std::fs::write(main.data.join("secrets.json"), &changed).unwrap();
        main.start(&[]);
        let asked = main.keychain.calls.len();
        for _ in 0..2 {
            assert_eq!(
                main.keys_and_unavailable(),
                (map(&[("infura", "k-i")]), list(&["alchemy"])),
                "{backend}"
            );
        }
        assert_eq!(main.asked_since(asked), ["open", "open"], "{backend}");
        assert_eq!(main.secrets_bytes(), changed.as_bytes(), "{backend}");
        assert_eq!(main.status(), ["alchemy", "infura"], "{backend}");
        let asked = main.keychain.calls.len();
        assert!(main.set("alchemy", "k-a2")["result"].is_object());
        assert_eq!(main.asked_since(asked), ["open"], "{backend}: a new key");
        assert_eq!(main.key_item(), Some(item), "{backend}");
        assert!(main.secrets().forget_list().is_empty(), "{backend}");
        assert_eq!(
            main.keys(),
            map(&[("alchemy", "k-a2"), ("infura", "k-i")]),
            "{backend}"
        );
    }
}

/// Another secret's entry under the dead key too: quick unlock's (enrolled
/// there), or Bee's (`bee-keystore-password`, bound as PRF-7g binds one,
/// put under the same key). One key per policy means a new key can't keep
/// it, and only its own path takes it down (a Quick Setup credential only
/// by an explicit disable or a vault delete). So a set leaves the key and
/// that entry as they are and writes `rpc-api-keys.json`, which wins, as
/// with no key store: the secrets file isn't written and no key is made.
/// The read answers the file and names the rest unavailable; a remove still
/// deletes its entry with no call. Once quick unlock's own disable takes
/// its entry off, the next set replaces the key, and the next start's
/// migration moves the file's key into it.
#[test]
fn quick_unlocks_or_bees_entry_under_a_dead_key_stays_and_a_set_writes_the_file() {
    for (death, backend) in [
        (Death::NotFound, "macos-keychain"),
        (Death::Invalidated, "dpapi"),
    ] {
        for other in ["quick-unlock", "bee-keystore-password"] {
            let what = format!("{death:?} in {backend}, {other}");
            let mut main = Main::with_backend(backend);
            main.start(&[]);
            assert!(main.set("alchemy", "k-a")["result"].is_object());
            assert!(main.set("infura", "k-i")["result"].is_object());
            if other == "quick-unlock" {
                let imported = main.call(
                    "chrome",
                    "vault.import",
                    json!({ "password_b64": STANDARD.encode("testpass1"), "mnemonic_b64": STANDARD.encode(ABANDON), "overwrite": true }),
                );
                assert!(imported["result"].is_object(), "{imported}");
                let enrolled = main.call(
                    "shell",
                    "quick_unlock.enroll",
                    json!({ "password_b64": STANDARD.encode("testpass1") }),
                );
                assert!(enrolled["result"].is_object(), "{enrolled}");
            } else {
                let item = main.key_item().unwrap();
                let mut bytes = *main.keychain.items.get(&item).unwrap();
                let key = fc_keystore::WrapKey::take(&mut bytes);
                let put = fc_keystore::Put {
                    name: fc_keystore::EntryName::new(other).unwrap(),
                    binding: fc_keystore::Binding::new([("keystore_sha256", "none")]).unwrap(),
                    secret: b"bee-password",
                };
                let file = main
                    .secrets()
                    .put(fc_keystore::Policy::Unattended, &key, put, &mut OsRng)
                    .unwrap();
                std::fs::write(main.data.join("secrets.json"), file.text()).unwrap();
            }
            let dead = main.kill_key(death);
            main.start(&[]);
            let secrets = main.secrets_bytes();
            assert_eq!(
                main.keys_and_unavailable(),
                (BTreeMap::new(), list(&["alchemy", "infura"])),
                "{what}"
            );
            let asked = main.keychain.calls.len();
            let reply = main.set("alchemy", "k-a2");
            assert!(reply["result"].is_object(), "{what}: {reply}");
            assert_eq!(main.asked_since(asked), ["open"], "{what}: a new key");
            assert_eq!(main.secrets_bytes(), secrets, "{what}: written");
            assert_eq!(main.file().unwrap()["alchemy"]["apiKey"], "k-a2", "{what}");
            assert_eq!(
                main.keys_and_unavailable(),
                (map(&[("alchemy", "k-a2")]), list(&["infura"])),
                "{what}"
            );
            let asked = main.keychain.calls.len();
            assert!(main.remove("infura")["result"].is_object(), "{what}");
            assert!(main.asked_since(asked).is_empty(), "{what}: asked");
            assert_eq!(main.entries(), names(&["alchemy"]), "{what}");
            assert_eq!(main.key_item().as_ref(), Some(&dead), "{what}");
            assert!(
                main.secrets().entry_names().any(|n| n.as_str() == other),
                "{what}"
            );
            assert!(main.secrets().forget_list().is_empty(), "{what}");
            if other != "quick-unlock" {
                continue;
            }
            // Quick unlock's own path: enabled until its disable.
            let status = main.call("chrome", "quick_unlock.status", json!({}));
            assert_eq!(status["result"]["enabled"], true, "{what}: {status}");
            let disabled = main.call("chrome", "quick_unlock.disable", json!({}));
            assert!(disabled["result"].is_object(), "{what}: {disabled}");
            let asked = main.keychain.calls.len();
            assert!(main.set("infura", "k-i2")["result"].is_object(), "{what}");
            assert_eq!(main.asked_since(asked)[..2], ["open", "create"], "{what}");
            assert_ne!(main.key_item().as_ref(), Some(&dead), "{what}");
            // `alchemy`'s dead entry went with the key; its key, set into
            // the file, stays there and wins.
            assert_eq!(main.entries(), names(&["infura"]), "{what}");
            assert_eq!(main.file().unwrap()["alchemy"]["apiKey"], "k-a2", "{what}");
            main.drained();
            let expected = map(&[("alchemy", "k-a2"), ("infura", "k-i2")]);
            assert_eq!(main.keys(), expected, "{what}");
            // The next start's migration moves it under the new key.
            main.start(&[]);
            assert_eq!(main.keys(), expected, "{what}");
            assert!(main.file().is_none(), "{what}");
            assert_eq!(main.entries(), names(&["alchemy", "infura"]), "{what}");
        }
    }
}

/// The bound under a dead key (Codex's round 1 on #573): it counts only the
/// entries that survive the replace. With 16 RPC-key entries, a set for a
/// provider not among them:
/// - **under the live key** is refused (`rpc-keys-bound`) with nothing
///   written, as before; it opens the key once, to tell it from a dead one;
/// - **under the dead key** replaces it: the 16 dead entries go, and the
///   new key holds the set's entry and the key this start's migration moves
///   from the file (`drpc`; `Bad Id` can't move, and stays). The migration's
///   own bound counts the same way: over the dead key it would skip `drpc`.
#[test]
fn a_set_for_a_new_provider_over_a_full_bound_of_dead_entries_replaces_the_key() {
    for (death, backend) in [
        (Death::NotFound, "secret-service"),
        (Death::Invalidated, "dpapi"),
    ] {
        let what = format!("{death:?} in {backend}");
        let mut main = Main::with_backend(backend);
        main.start(&[]);
        for i in 0..16 {
            let reply = main.set(&format!("p{i:02}"), &format!("k{i}"));
            assert!(reply["result"].is_object(), "{what}: {reply}");
        }
        // Live: refused, nothing written, one `open`.
        let secrets = main.secrets_bytes();
        let asked = main.keychain.calls.len();
        let reply = main.set("alchemy", "k-a");
        assert_eq!(code(&reply), "invalid_argument", "{what}: {reply}");
        assert_eq!(reply["error"]["data"]["rule"], "rpc-keys-bound", "{what}");
        assert_eq!(main.asked_since(asked), ["open"], "{what}");
        assert_eq!(main.secrets_bytes(), secrets, "{what}");
        // A replace at the bound is still taken under the live key.
        assert!(main.set("p03", "k3-new")["result"].is_object(), "{what}");
        assert_eq!(main.entries().len(), 16, "{what}");
        // Dead, with keys in the file for the start's migration.
        let dead = main.kill_key(death);
        std::fs::write(
            main.file_path(),
            reference_text(&[("drpc", "k-d"), ("Bad Id", "k-bad")]),
        )
        .unwrap();
        main.start(&[]);
        let asked = main.keychain.calls.len();
        let reply = main.set("alchemy", "k-a");
        assert!(reply["result"].is_object(), "{what}: {reply}");
        assert_eq!(main.asked_since(asked)[..2], ["open", "create"], "{what}");
        assert_ne!(main.key_item().as_ref(), Some(&dead), "{what}");
        assert_eq!(main.entries(), names(&["alchemy", "drpc"]), "{what}");
        let left = main.file().unwrap();
        let left: Vec<&String> = left.as_object().unwrap().keys().collect();
        assert_eq!(left, ["Bad Id"], "{what}");
        main.drained();
        assert_eq!(main.secrets().items().len(), 1, "{what}: only the new key");
        let expected = map(&[("alchemy", "k-a"), ("drpc", "k-d"), ("Bad Id", "k-bad")]);
        assert_eq!(main.keys(), expected, "{what}");
        main.start(&[]);
        assert_eq!(main.keys(), expected, "{what}: after a restart");
    }
}

/// A remove whose answer won't fit one frame (#697): a legacy file's
/// provider id just short of a frame, with no key store (the test hooks'
/// `none`: without them the OS key store answers, and the short ids move
/// out of the file). The answer, which names the removed id `present:
/// false` after the others, goes with its state unknown instead of
/// `too_large` (the id, past what it names back, left out), and the
/// status read and the file show it gone. The same remove again, which
/// finds nothing, answers the same, and the file is as it was.
#[cfg(feature = "testhooks")]
#[test]
fn a_remove_too_large_to_answer_is_answered_state_unknown() {
    const MAX_PAYLOAD: usize = 1 << 20;
    let mut main = Main::new(false);
    let long = "l".repeat(MAX_PAYLOAD - 116);
    let entry = json!({ "apiKey": "k", "enabled": true });
    let mut file = serde_json::Map::new();
    for id in ["b", "c", long.as_str()] {
        file.insert(id.to_owned(), entry.clone());
    }
    std::fs::write(
        main.file_path(),
        serde_json::to_string(&Value::Object(file)).unwrap(),
    )
    .unwrap();
    main.start(&[]);
    let removed = main.remove(&long);
    assert_eq!(
        removed["result"],
        json!({ "reply_too_large": true, "state": "unknown", "reread": {} }),
        "{}",
        &removed.to_string()[..removed.to_string().len().min(300)]
    );
    assert_eq!(main.status(), ["b", "c"]);
    let ids: Vec<String> = main
        .file()
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(ids, ["b", "c"]);
    let file = std::fs::read(main.file_path()).unwrap();
    let again = main.remove(&long);
    assert_eq!(
        again["result"],
        json!({ "reply_too_large": true, "state": "unknown", "reread": {} }),
        "{}",
        &again.to_string()[..again.to_string().len().min(300)]
    );
    assert_eq!(std::fs::read(main.file_path()).unwrap(), file);
}

/// A first remove that rides this start's migration, past one frame (Codex,
/// #697's fourth look): the same legacy file, a key store this time, and
/// `b` removed first. The migration moves `c` into the secrets store and
/// the remove takes `b` out of the file, and the answer, `c` and the long
/// id present and `b` not, is past a frame: its state unknown, naming
/// `b`. The re-read shows the truth: `b` nowhere, `c` an entry, the long id
/// alone in the file.
#[cfg(feature = "testhooks")]
#[test]
fn a_migrating_remove_too_large_to_answer_is_answered_state_unknown() {
    const MAX_PAYLOAD: usize = 1 << 20;
    let mut main = Main::new(true);
    let long = "l".repeat(MAX_PAYLOAD - 116);
    let entry = json!({ "apiKey": "k", "enabled": true });
    let mut file = serde_json::Map::new();
    for id in ["b", "c", long.as_str()] {
        file.insert(id.to_owned(), entry.clone());
    }
    std::fs::write(
        main.file_path(),
        serde_json::to_string(&Value::Object(file)).unwrap(),
    )
    .unwrap();
    main.start(&[]);
    let removed = main.remove("b");
    assert_eq!(
        removed["result"],
        json!({ "reply_too_large": true, "state": "unknown", "reread": { "id": "b" } }),
        "{}",
        &removed.to_string()[..removed.to_string().len().min(300)]
    );
    assert_eq!(main.entries(), BTreeSet::from(["c".to_owned()]));
    let ids: Vec<String> = main
        .file()
        .unwrap()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(ids, std::slice::from_ref(&long));
    let status = main.status();
    assert!(!status.contains(&"b".to_owned()), "{:?}", &status[..1]);
    assert!(status.contains(&"c".to_owned()));
}
