//! Design 0012's phone jobs through the real binary (PHN-1): a job only
//! from a checked authorization, for the `target` it names; the answer only
//! from that webContents, once, within the job's life; a signature that
//! recovers to the account over what was confirmed; a payment compared on
//! the job's chain at the answer, or recorded in `phone-payments.json` and
//! compared once it shows, across restarts; a failed save at each stage of
//! the write; and the bounds: the site key, the 256 slots, the file and its
//! records, and a record's day. The test plays main: it answers the core's
//! `shell.rpc` reads from a table of transactions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use common::*;
use fc_approval::phone::{Fields, JobId, Payment, Record};
use serde_json::{Value, json};

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const HANDLE: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const SITE: &str = "https://app.example";
const TO: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const OTHER: &str = "0x3333333333333333333333333333333333333333";
const TARGET: u64 = 42;
const ACCOUNT: u32 = 7;
const WALL: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;
const FILE: &str = "phone-payments.json";

fn key(index: u32) -> fc_keys::Secp256k1Key {
    let seed = fc_keys::Mnemonic::parse(ABANDON).unwrap().to_seed();
    fc_keys::freedom::derive_user_wallet(&seed, index).unwrap()
}

/// The phone account's address, lowercase.
fn address() -> String {
    fc_evm::to_hex(&fc_evm::address_of(key(ACCOUNT).signing_key()))
}

fn sign(index: u32, digest: &[u8; 32]) -> String {
    fc_evm::to_hex(&fc_evm::sign_digest(key(index).signing_key(), digest).unwrap())
}

fn page_as(origin: &str) -> Value {
    json!({ "caller": "page", "page": {
        "origin": origin, "top_origin": origin, "frame": 1, "navigation": 1, "agent": false,
    } })
}

fn site() -> Value {
    page_as(SITE)
}

fn chrome() -> Value {
    json!({ "caller": "chrome" })
}

fn shell() -> Value {
    json!({ "caller": "shell" })
}

fn tx_with(value: &str, data: &str) -> Value {
    json!({
        "type": 2, "chain_id": "100", "gas_limit": "60000", "to": TO,
        "value": value, "data": data,
        "max_fee_per_gas": "2000000000", "max_priority_fee_per_gas": "1000000000",
    })
}

fn tx() -> Value {
    tx_with("5", "0xabcd")
}

/// The transaction as the chain shows it.
fn seen(value: &str, data: &str) -> Value {
    json!({
        "from": address(), "to": TO, "value": value, "input": data, "chainId": "0x64",
        "nonce": "0x3", "gas": "0x5208",
    })
}

fn seen_tx() -> Value {
    seen("0x5", "0xabcd")
}

fn hash(n: u8) -> String {
    format!("0x{}", format!("{n:02x}").repeat(32))
}

/// The clock and hook files a core reads.
struct Hooks {
    wall: PathBuf,
    vault: PathBuf,
    fail: PathBuf,
}

impl Hooks {
    fn new(root: &Path) -> Self {
        let hooks = Hooks {
            wall: root.join("wall"),
            vault: root.join("vault"),
            fail: root.join("fail"),
        };
        hooks.set_wall(WALL);
        hooks.set_vault(1_000_000);
        hooks.fail("");
        hooks
    }

    fn set_wall(&self, ms: u64) {
        replace(&self.wall, &ms.to_string());
    }

    fn set_vault(&self, ms: u64) {
        replace(&self.vault, &ms.to_string());
    }

    fn fail(&self, spec: &str) {
        std::fs::write(&self.fail, spec).unwrap();
    }
}

/// Writes `text` to `file` whole, through a rename: a core reading the
/// clock's file never finds it half written.
fn replace(file: &Path, text: &str) {
    let mut staged = file.as_os_str().to_owned();
    staged.push(".staged");
    std::fs::write(&staged, text).unwrap();
    std::fs::rename(&staged, file).unwrap();
}

/// One core, with main played: reads answered from `txs` (a hash missing
/// is a transaction not visible), and a receipt's from `receipts` (none
/// where it is missing).
struct World {
    /// Its main declares `sends`: the core writes the phone's rows.
    rows: bool,
    receipts: BTreeMap<String, Value>,
    core: Core,
    root: PathBuf,
    hooks: Hooks,
    id: u64,
    txs: BTreeMap<String, Value>,
    /// The hashes the core read, in order.
    reads: Vec<String>,
    /// Reads held, unanswered, while `hold` is set.
    held: Vec<Value>,
    hold: bool,
    events: Vec<Value>,
    responses: BTreeMap<u64, Value>,
}

/// Chain 100: one RPC endpoint, read directly.
fn chain_snapshot() -> Value {
    json!({
        "chain_id": 100,
        "display_name": "Gnosis",
        "read_order": ["direct"],
        "broadcast_order": ["direct"],
        "quorum": { "k": 3, "m": 2, "timeout_ms": 5_000 },
        "rpc": [{ "endpoint": "https://rpc.example", "user_configured": false }],
        "prover": null,
        "myotis": false,
    })
}

impl World {
    fn start(root: &Path) -> World {
        let hooks = Hooks::new(root);
        World::spawn(root, hooks)
    }

    fn spawn(root: &Path, hooks: Hooks) -> World {
        World::spawn_moved(root, hooks, &[])
    }

    /// With `moved` in the hello's `grant_moved`.
    fn spawn_moved(root: &Path, hooks: Hooks, moved: &[&'static str]) -> World {
        World::spawn_as(root, hooks, moved, false)
    }

    /// With `moved` in the hello's `grant_moved`; with `rows`, a desktop
    /// main that declares design 0025's `sends` and hands the core the
    /// journal and the history, so the core writes the phone's rows.
    fn spawn_as(root: &Path, hooks: Hooks, moved: &[&'static str], rows: bool) -> World {
        let env = [
            (
                "FREEDOM_CORED_TEST_WALL_CLOCK",
                hooks.wall.to_str().unwrap(),
            ),
            (
                "FREEDOM_CORED_TEST_APPROVAL_CLOCK",
                hooks.vault.to_str().unwrap(),
            ),
            (
                "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL",
                hooks.fail.to_str().unwrap(),
            ),
            ("FREEDOM_CORED_TEST_PHONE_RECHECK_MS", "50"),
            MAINS_WORD,
        ];
        let mut core = spawn_env(
            "serve",
            &root.join("identity"),
            &root.join("locks"),
            &[],
            &env,
        );
        core.grant_root = root.join("userData");
        core.grant_moved = moved.to_vec();
        std::fs::create_dir_all(&core.grant_root).unwrap();
        if rows {
            let hello = core.call_shell(
                1,
                "core.hello",
                json!({
                    "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                    "frames": ["stream"], "grant_root": core.grant_root,
                    "grant_moved": moved, "store_moved": ["intents", "payments"],
                    "sends": true,
                }),
            );
            assert_eq!(hello["result"]["sends"], true, "{hello}");
        } else {
            assert_eq!(core.hello()["result"]["protocol"], 2);
        }
        let mut world = World {
            rows,
            receipts: BTreeMap::new(),
            events: std::mem::take(&mut core.events),
            core,
            root: root.to_owned(),
            hooks,
            id: 100,
            txs: BTreeMap::new(),
            reads: Vec::new(),
            held: Vec::new(),
            hold: false,
            responses: BTreeMap::new(),
        };
        let configured = world.call(
            &shell(),
            "chain.configure",
            json!({ "chains": [chain_snapshot()] }),
        );
        assert!(configured["result"].is_object(), "{configured}");
        world
    }

    /// The same profile, started again (the old core killed): the table of
    /// transactions carries over.
    fn restart(self) -> World {
        self.restart_moved(&[])
    }

    /// As [`World::restart`], with `moved` in the hello's `grant_moved`.
    fn restart_moved(self, moved: &[&'static str]) -> World {
        let World {
            core,
            root,
            hooks,
            txs,
            rows,
            receipts,
            ..
        } = self;
        drop(core);
        let mut world = World::spawn_as(&root, hooks, moved, rows);
        world.txs = txs;
        world.receipts = receipts;
        world
    }

    fn file(&self) -> PathBuf {
        self.core.grant_root.join(FILE)
    }

    fn send(&mut self, context: &Value, method: &str, params: Value) -> u64 {
        self.id += 1;
        self.core.send(&json!({
            "type": "request", "id": self.id, "method": method, "params": params,
            "context": context,
        }));
        self.id
    }

    fn call(&mut self, context: &Value, method: &str, params: Value) -> Value {
        let id = self.send(context, method, params);
        self.wait(|world| world.responses.contains_key(&id));
        self.responses.remove(&id).unwrap()
    }

    /// Plays main until `done`, at most 30 s.
    fn wait(&mut self, mut done: impl FnMut(&World) -> bool) {
        let until = Instant::now() + Duration::from_secs(30);
        while !done(self) {
            assert!(
                Instant::now() < until,
                "waited 30 s; events {:?}",
                self.events
            );
            self.step(Duration::from_millis(200));
        }
    }

    /// Plays main for `period`, whatever comes.
    fn idle(&mut self, period: Duration) {
        let until = Instant::now() + period;
        while Instant::now() < until {
            self.step(until.saturating_duration_since(Instant::now()));
        }
    }

    fn step(&mut self, within: Duration) {
        let Some(wire) = self.core.recv_wire_within(within) else {
            return;
        };
        let message = match wire {
            Wire::Message(message) => message,
            Wire::Credit => return,
            other => panic!("unexpected {other:?}"),
        };
        match message["type"].as_str() {
            Some("request") if message["method"] == "shell.rpc" => {
                if self.hold {
                    self.held.push(message);
                } else {
                    self.answer_read(&message, None);
                }
            }
            Some("event") => self.events.push(message),
            Some("response") => {
                self.responses
                    .insert(message["id"].as_u64().unwrap(), message);
            }
            _ => panic!("unexpected {message}"),
        }
    }

    /// Answers a held or live read: from the table, or `forced`.
    fn answer_read(&mut self, request: &Value, forced: Option<Value>) {
        let body: Value =
            serde_json::from_str(request["params"]["body"].as_str().unwrap()).unwrap();
        let hash = body["params"][0].as_str().unwrap().to_owned();
        let tx = match body["method"].as_str() {
            // The payments' own receipt reads (design 0025), where the core
            // writes the rows.
            Some("eth_getTransactionReceipt") if self.rows => {
                self.receipts.get(&hash).cloned().unwrap_or(Value::Null)
            }
            Some("eth_getTransactionByHash") => {
                let tx =
                    forced.unwrap_or_else(|| self.txs.get(&hash).cloned().unwrap_or(Value::Null));
                self.reads.push(hash);
                tx
            }
            _ => panic!("{body}"),
        };
        let text = json!({ "jsonrpc": "2.0", "id": body["id"], "result": tx }).to_string();
        self.core.send(&json!({
            "type": "response", "id": request["id"],
            "result": { "status": 200, "body": base64::engine::general_purpose::STANDARD.encode(text) },
        }));
    }

    /// Waits for the next event named `name`, and takes it.
    fn event(&mut self, name: &str) -> Value {
        self.wait(|world| world.events.iter().any(|e| e["event"] == name));
        let index = self.events.iter().position(|e| e["event"] == name).unwrap();
        self.events.remove(index)
    }

    fn checked(&mut self, job: &str) -> Value {
        self.wait(|world| {
            world
                .events
                .iter()
                .any(|e| e["event"] == "phone.checked" && e["data"]["job"] == job)
        });
        let index = self
            .events
            .iter()
            .position(|e| e["event"] == "phone.checked" && e["data"]["job"] == job)
            .unwrap();
        self.events.remove(index)["data"].clone()
    }

    /// How many times the core read `hash`.
    fn read_count(&self, hash: &str) -> usize {
        self.reads.iter().filter(|read| *read == hash).count()
    }

    /// Waits until the core has read `hash` `count` times in all.
    fn reads_of(&mut self, hash: &str, count: usize) {
        let hash = hash.to_owned();
        self.wait(|world| world.read_count(&hash) >= count);
    }

    fn token(&mut self, context: &Value, kind: &str, payload: Value, phone: bool) -> String {
        let mut params = json!({ "kind": kind, "account": ACCOUNT, "payload": payload });
        if context["caller"] == "page" {
            params["handle"] = HANDLE.into();
        }
        if phone {
            params["phone"] = true.into();
        }
        let issued = self.call(context, "approval.issue", params);
        issued["result"]["token"]
            .as_str()
            .unwrap_or_else(|| panic!("{issued}"))
            .to_owned()
    }

    fn job(
        &mut self,
        context: &Value,
        method: &str,
        payload: Value,
        authorization: Option<Value>,
    ) -> Value {
        let mut params = json!({
            "account": ACCOUNT, "address": address(), "method": method, "payload": payload,
            "target": TARGET,
        });
        if let Some(authorization) = authorization {
            params["authorization"] = authorization;
        }
        self.call(context, "phone.job", params)
    }

    /// A page's payment job, from its `dapp-send` token: the job's id.
    fn page_payment(&mut self, tx: Value) -> String {
        let token = self.token(&site(), "dapp-send", json!({ "tx": tx }), true);
        let opened = self.job(
            &site(),
            "transaction",
            json!({ "tx": tx }),
            Some(json!({ "token": token, "kind": "dapp-send", "handle": HANDLE })),
        );
        job_of(&opened)
    }

    /// Main's own payment job (`shell`, on main's word): the job's id.
    fn shell_payment(&mut self, tx: Value) -> String {
        let opened = self.job(&shell(), "transaction", json!({ "tx": tx }), None);
        job_of(&opened)
    }

    fn sent(&mut self, job: &str, sender: u64) -> Value {
        self.call(
            &chrome(),
            "phone.sent",
            json!({ "job": job, "sender": sender }),
        )
    }

    fn result(&mut self, job: &str, sender: u64, result: Value) -> Value {
        self.call(
            &chrome(),
            "phone.result",
            json!({ "job": job, "sender": sender, "result": result }),
        )
    }

    fn error(&mut self, job: &str, sender: u64, error: Value) -> Value {
        self.call(
            &chrome(),
            "phone.result",
            json!({ "job": job, "sender": sender, "error": error }),
        )
    }

    /// The records the file holds, by job.
    fn recorded(&self) -> Vec<String> {
        match std::fs::read(self.file()) {
            Ok(bytes) => fc_approval::phone::read_file(&bytes)
                .unwrap()
                .iter()
                .map(|record| record.job.text())
                .collect(),
            Err(_) => Vec::new(),
        }
    }
}

fn job_of(opened: &Value) -> String {
    opened["result"]["job"]
        .as_str()
        .unwrap_or_else(|| panic!("{opened}"))
        .to_owned()
}

fn refused(reply: &Value, code: &str, reason: Option<&str>) {
    assert_eq!(reply["error"]["code"], code, "{reply}");
    if let Some(reason) = reason {
        assert_eq!(reply["error"]["data"]["reason"], reason, "{reply}");
    }
}

fn outcome(reply: &Value) -> &Value {
    assert!(reply["result"].is_object(), "{reply}");
    &reply["result"]["outcome"]
}

/// A page's message of nothing opens no job (freedom-browser#1408).
#[test]
fn a_page_s_empty_message_opens_no_job() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    let payload = json!({ "message": "0x" });
    let token = world.token(&site(), "sign-message", payload.clone(), false);
    let reply = world.job(
        &site(),
        "message",
        payload,
        Some(json!({ "token": token, "kind": "sign-message", "handle": HANDLE })),
    );
    refused(&reply, "invalid_argument", None);
    assert_eq!(reply["error"]["message"], "Empty messages cannot be signed");
}

/// A job comes only from a checked authorization, as `sign.*` checks it:
/// none from a page or the chrome without one, nor with another document's
/// token, nor with one spent; main's own on its word. The job is for the
/// `target` main names, and its reply is the request to relay.
#[test]
fn a_job_comes_only_from_a_checked_authorization() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    let payload = json!({ "tx": tx() });
    for context in [site(), chrome()] {
        let refused_job = world.job(&context, "transaction", payload.clone(), None);
        refused(&refused_job, "not_authorized", Some("no_token"));
    }
    // Another document's token, and a token spent.
    let token = world.token(&site(), "dapp-send", payload.clone(), true);
    let authorization = json!({ "token": token, "kind": "dapp-send", "handle": HANDLE });
    let other = world.job(
        &page_as("https://other.example"),
        "transaction",
        payload.clone(),
        Some(authorization.clone()),
    );
    refused(&other, "not_authorized", None);
    let token = world.token(&site(), "dapp-send", payload.clone(), true);
    let authorization = json!({ "token": token, "kind": "dapp-send", "handle": HANDLE });
    // Another transaction than the token's.
    let changed = world.job(
        &site(),
        "transaction",
        json!({ "tx": tx_with("6", "0xabcd") }),
        Some(authorization.clone()),
    );
    refused(&changed, "not_authorized", Some("mismatch"));
    let token = world.token(&site(), "dapp-send", payload.clone(), true);
    let authorization = json!({ "token": token, "kind": "dapp-send", "handle": HANDLE });
    let opened = world.job(
        &site(),
        "transaction",
        payload.clone(),
        Some(authorization.clone()),
    );
    let job = job_of(&opened);
    assert_eq!(job.len(), 32);
    assert_eq!(opened["result"]["expires_in_ms"], 300_000);
    let checksummed = fc_evm::checksum_address(&fc_evm::address_of(key(ACCOUNT).signing_key()));
    assert_eq!(
        opened["result"]["request"],
        json!({ "method": "eth_sendTransaction", "params": [{
            "from": checksummed,
            "to": fc_evm::checksum_address(&fc_evm::parse_address(TO).unwrap()),
            "value": "0x5", "chainId": "0x64", "data": "0xabcd",
        }] })
    );
    let spent = world.job(&site(), "transaction", payload.clone(), Some(authorization));
    refused(&spent, "not_authorized", Some("unknown_token"));
    // The chrome's wallet-kind token, and main's own word.
    let wallet = world.token(&shell(), "wallet-send", payload.clone(), true);
    let chrome_job = world.job(
        &chrome(),
        "transaction",
        payload.clone(),
        Some(json!({ "token": wallet, "kind": "wallet-send" })),
    );
    refused(&chrome_job, "not_authorized", None);
    let main_job = world.job(&shell(), "transaction", payload.clone(), None);
    assert_eq!(job_of(&main_job).len(), 32);
    // A creation, which could never check, and a page without its context.
    let mut creation = tx();
    creation.as_object_mut().unwrap().remove("to");
    let refused_creation = world.job(&shell(), "transaction", json!({ "tx": creation }), None);
    refused(&refused_creation, "invalid_argument", None);
    let bare = world.job(
        &json!({ "caller": "page" }),
        "transaction",
        payload.clone(),
        None,
    );
    refused(&bare, "invalid_argument", None);
    // A standing rule answers only a page, and only with its grant.
    let standing = world.job(
        &site(),
        "transaction",
        payload,
        Some(json!({ "standing": {} })),
    );
    refused(&standing, "not_authorized", None);
}

/// Main's sign-in to a site (freedom-browser #1152) is signed on the phone
/// under its token, and no other message is.
#[test]
fn a_sign_in_s_job_is_its_token_s() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    let text = "club.example wants you to sign in with your Ethereum account:\n\
        0x9858EfFD232B4033E47d90003D41EC34EcaEda94\n\n\
        \nURI: https://club.example/\nVersion: 1\nChain ID: 1\nNonce: 8nQ2vLx0mK91\n\
        Issued At: 2026-12-11T18:00:00.000Z";
    let payload = json!({ "message": fc_evm::to_hex(text.as_bytes()) });
    let token = world.token(&shell(), "sign-in", payload.clone(), false);
    let authorization = json!({ "token": token });
    let other = world.job(
        &shell(),
        "message",
        json!({ "message": "0x68656c6c6f" }),
        Some(authorization),
    );
    refused(&other, "not_authorized", Some("mismatch"));
    let token = world.token(&shell(), "sign-in", payload.clone(), false);
    let authorization = json!({ "token": token });
    let opened = world.job(&shell(), "message", payload, Some(authorization.clone()));
    let job = job_of(&opened);
    let signature = sign(ACCOUNT, &fc_evm::eip191_digest(text.as_bytes()));
    let answered = world.result(&job, TARGET, signature.clone().into());
    assert_eq!(answered["result"]["signature"], signature, "{answered}");
}

/// `phone.sent` and `phone.result` only from the job's target: another
/// sender is refused and the job stays open for its own. A second answer,
/// one for another job, and one after the job's life are refused.
#[test]
fn only_the_target_marks_or_answers_a_job_once() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    let message = json!({ "message": "0x68656c6c6f" });
    let token = world.token(&site(), "sign-message", message.clone(), false);
    let job = job_of(&world.job(
        &site(),
        "message",
        message.clone(),
        Some(json!({ "token": token, "handle": HANDLE })),
    ));
    refused(
        &world.sent(&job, TARGET + 1),
        "not_authorized",
        Some("wrong_sender"),
    );
    let signature = sign(ACCOUNT, &fc_evm::eip191_digest(b"hello"));
    refused(
        &world.result(&job, TARGET + 1, signature.clone().into()),
        "not_authorized",
        Some("wrong_sender"),
    );
    assert_eq!(world.sent(&job, TARGET)["result"], json!({}));
    let answered = world.result(&job, TARGET, signature.clone().into());
    assert_eq!(answered["result"], json!({ "signature": signature }));
    refused(
        &world.result(&job, TARGET, signature.clone().into()),
        "not_authorized",
        Some("settled"),
    );
    refused(&world.sent(&job, TARGET), "not_authorized", Some("settled"));
    refused(
        &world.result(&"00".repeat(16), TARGET, signature.clone().into()),
        "not_authorized",
        Some("unknown_job"),
    );
    refused(
        &world.result("not-a-job", TARGET, signature.clone().into()),
        "invalid_argument",
        None,
    );
    // Both or neither of result and error.
    let token = world.token(&site(), "sign-message", message.clone(), false);
    let late = job_of(&world.job(
        &site(),
        "message",
        message,
        Some(json!({ "token": token, "handle": HANDLE })),
    ));
    let both = world.call(
        &chrome(),
        "phone.result",
        json!({ "job": late, "sender": TARGET, "result": signature, "error": {} }),
    );
    refused(&both, "invalid_argument", None);
    // After its life of five minutes on the vault's clock: refused. At a
    // millisecond before, still open.
    world.hooks.set_vault(1_000_000 + 299_999);
    assert_eq!(world.sent(&late, TARGET)["result"], json!({}));
    world.hooks.set_vault(1_000_000 + 300_000);
    let expired = world.result(&late, TARGET, signature.into());
    refused(&expired, "not_authorized", Some("expired"));
    // A signature's job may not have gone: no unknown outcome.
    assert!(
        expired["error"]["data"].get("outcome").is_none(),
        "{expired}"
    );
    // A payment marked sent, past its life: its outcome is unknown.
    let payment = world.shell_payment(tx());
    world.sent(&payment, TARGET);
    world.hooks.set_vault(1_000_000 + 600_000);
    let late_payment = world.result(&payment, TARGET, hash(1).into());
    refused(&late_payment, "not_authorized", Some("expired"));
    assert_eq!(late_payment["error"]["data"]["outcome"], "unknown");
    assert_eq!(world.read_count(&hash(1)), 0);
}

/// A signature must be 65 bytes and recover to the account over the bound
/// digest: the message's EIP-191 digest, or the confirmed EIP-712 hash,
/// which the relayed view hashes to.
#[test]
fn a_signature_recovers_to_the_account_over_what_was_confirmed() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    let message = json!({ "message": "0x68656c6c6f" });
    let message_job = |world: &mut World| {
        let token = world.token(&site(), "sign-message", message.clone(), false);
        let opened = world.job(
            &site(),
            "message",
            message.clone(),
            Some(json!({ "token": token, "handle": HANDLE })),
        );
        assert_eq!(
            opened["result"]["request"],
            json!({ "method": "personal_sign", "params": [
                "0x68656c6c6f",
                fc_evm::checksum_address(&fc_evm::address_of(key(ACCOUNT).signing_key())),
            ] })
        );
        job_of(&opened)
    };
    let digest = fc_evm::eip191_digest(b"hello");
    // Another account's signature, and malformed ones; each settles its job.
    let job = message_job(&mut world);
    refused(
        &world.result(&job, TARGET, sign(ACCOUNT + 1, &digest).into()),
        "not_authorized",
        Some("wrong_account"),
    );
    refused(
        &world.result(&job, TARGET, sign(ACCOUNT, &digest).into()),
        "not_authorized",
        Some("settled"),
    );
    let good = sign(ACCOUNT, &digest);
    let mut zero_v = good.clone();
    zero_v.replace_range(
        130..,
        &format!("{:02x}", u8::from_str_radix(&good[130..], 16).unwrap() - 27),
    );
    let mut bad_v = good.clone();
    bad_v.replace_range(130.., "1d");
    for bad in [
        json!(good[..130]),
        json!(format!("{good}00")),
        json!(good.replace("0x", "")),
        json!(bad_v),
        json!(null),
        json!(1),
    ] {
        let job = message_job(&mut world);
        refused(
            &world.result(&job, TARGET, bad),
            "not_authorized",
            Some("bad_response"),
        );
    }
    // `v` as 0 or 1, as ethers reads it.
    let job = message_job(&mut world);
    assert_eq!(
        world.result(&job, TARGET, zero_v.clone().into())["result"]["signature"],
        zero_v
    );
    // Typed data: the phone gets the core's view, which hashes to the
    // confirmed hash, and its signature is checked over that hash.
    let typed = json!({
        "domain": { "name": "Mail", "version": "1", "chainId": 100 },
        "types": { "Mail": [{ "name": "contents", "type": "string" }] },
        "message": { "contents": "hi", "unsigned": "dropped" },
    });
    let issued = world.call(
        &site(),
        "approval.issue",
        json!({ "kind": "sign-typed-data", "account": ACCOUNT, "handle": HANDLE,
                "payload": { "typed_data": typed } }),
    );
    let token = issued["result"]["token"].as_str().unwrap().to_owned();
    let confirmed = issued["result"]["hash"].as_str().unwrap().to_owned();
    let opened = world.job(
        &site(),
        "typed_data",
        json!({ "typed_data": typed, "expected_hash": confirmed }),
        Some(json!({ "token": token, "handle": HANDLE })),
    );
    assert_eq!(
        opened["result"]["request"]["method"],
        "eth_signTypedData_v4"
    );
    let relayed: Value =
        serde_json::from_str(opened["result"]["request"]["params"][1].as_str().unwrap()).unwrap();
    assert_eq!(relayed["primaryType"], "Mail");
    assert_eq!(relayed["message"], json!({ "contents": "hi" }));
    let mut types = relayed["types"].clone();
    types.as_object_mut().unwrap().remove("EIP712Domain");
    let rehashed =
        fc_evm::typed_data_hash(&relayed["domain"], &types, &relayed["message"]).unwrap();
    assert_eq!(fc_evm::to_hex(&rehashed), confirmed);
    let job = job_of(&opened);
    // A signature over other typed data recovers elsewhere.
    let other =
        fc_evm::typed_data_hash(&relayed["domain"], &types, &json!({ "contents": "other" }))
            .unwrap();
    refused(
        &world.result(&job, TARGET, sign(ACCOUNT, &other).into()),
        "not_authorized",
        Some("wrong_account"),
    );
    let issued = world.call(
        &site(),
        "approval.issue",
        json!({ "kind": "sign-typed-data", "account": ACCOUNT, "handle": HANDLE,
                "payload": { "typed_data": typed } }),
    );
    let token = issued["result"]["token"].as_str().unwrap().to_owned();
    let job = job_of(&world.job(
        &site(),
        "typed_data",
        json!({ "typed_data": typed, "expected_hash": confirmed }),
        Some(json!({ "token": token, "handle": HANDLE })),
    ));
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&fc_evm::parse_bytes(&confirmed, "hash").unwrap());
    let signature = sign(ACCOUNT, &digest);
    assert_eq!(
        world.result(&job, TARGET, signature.clone().into())["result"]["signature"],
        signature
    );
    // Another expected hash than the view's: no job.
    let mismatched = world.job(
        &shell(),
        "typed_data",
        json!({ "typed_data": typed, "expected_hash": hash(9) }),
        None,
    );
    refused(&mismatched, "invalid_argument", None);
    // A named primary type (fc-evm, deviation `named-primary`): the phone
    // gets the named type's tree alone, MetaMask's test dApp's `Group`
    // left out, which hashes to eth-sig-util's digest (10.0.1, V4).
    let metamask = json!({
        "domain": { "chainId": "1", "name": "Ether Mail", "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC", "version": "1" },
        "types": {
            "Group": [{ "name": "name", "type": "string" }, { "name": "members", "type": "Person[]" }],
            "Mail": [{ "name": "from", "type": "Person" }, { "name": "to", "type": "Person[]" }, { "name": "contents", "type": "string" }, { "name": "attachment", "type": "bytes" }],
            "Person": [{ "name": "name", "type": "string" }, { "name": "wallets", "type": "address[]" }],
        },
        "message": {
            "contents": "Hello, Bob!",
            "from": { "name": "Cow", "wallets": ["0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826", "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"] },
            "to": [{ "name": "Bob", "wallets": ["0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB", "0xB0BdaBea57B0BDABeA57b0bdABEA57b0BDabEa57", "0xB0B0b0b0b0b0B000000000000000000000000000"] }],
            "attachment": "0x",
        },
    });
    let eth_sig_util = "0x37524b6d85cc097f8918e1782290ed31bf1939302ec96e054bdfba7abefb1427";
    let issued = world.call(
        &site(),
        "approval.issue",
        json!({ "kind": "sign-typed-data", "account": ACCOUNT, "handle": HANDLE,
                "payload": { "typed_data": metamask, "primary_type": "Mail" } }),
    );
    assert_eq!(issued["result"]["hash"], eth_sig_util, "{issued}");
    let token = issued["result"]["token"].as_str().unwrap().to_owned();
    let opened = world.job(
        &site(),
        "typed_data",
        json!({ "typed_data": metamask, "expected_hash": eth_sig_util, "primary_type": "Mail" }),
        Some(json!({ "token": token, "handle": HANDLE })),
    );
    let relayed: Value =
        serde_json::from_str(opened["result"]["request"]["params"][1].as_str().unwrap())
            .unwrap_or_else(|e| panic!("{opened}: {e}"));
    assert_eq!(relayed["primaryType"], "Mail");
    let mut types = relayed["types"].clone();
    let types = types.as_object_mut().unwrap();
    assert!(types.shift_remove("EIP712Domain").is_some());
    let mut names: Vec<&String> = types.keys().collect();
    names.sort();
    assert_eq!(names, ["Mail", "Person"]);
    let rehashed = fc_evm::typed_data_hash(
        &relayed["domain"],
        &Value::Object(types.clone()),
        &relayed["message"],
    )
    .unwrap();
    assert_eq!(fc_evm::to_hex(&rehashed), eth_sig_util);
}

/// A payment's hash read at the answer: visible and the same, verified;
/// visible with another sender, recipient, amount, data or chain, or with
/// no chain id, refused with the transaction's fields. No record either way.
#[test]
fn a_payment_visible_at_the_answer_is_compared() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    world.txs.insert(hash(1), seen_tx());
    let job = world.page_payment(tx());
    world.sent(&job, TARGET);
    let verified = world.result(&job, TARGET, hash(1).into());
    assert_eq!(
        verified["result"],
        json!({ "outcome": "verified", "hash": hash(1) })
    );
    assert_eq!(world.read_count(&hash(1)), 1);
    let mut cases: Vec<(Value, &str)> = Vec::new();
    let mut other_from = seen_tx();
    other_from["from"] = OTHER.into();
    cases.push((other_from, "wrong_account"));
    for (field, value) in [
        ("to", json!(OTHER)),
        ("value", json!("0x6")),
        ("input", json!("0xabce")),
        ("input", json!("0xabcd00")),
        ("chainId", json!("0x1")),
        ("chainId", Value::Null),
    ] {
        let mut changed = seen_tx();
        if value.is_null() {
            changed.as_object_mut().unwrap().remove(field);
        } else {
            changed[field] = value;
        }
        cases.push((changed, "wrong_transaction"));
    }
    for (n, (shown, reason)) in cases.into_iter().enumerate() {
        let n = 10 + n as u8;
        world.txs.insert(hash(n), shown.clone());
        let job = world.page_payment(tx());
        let refused_answer = world.result(&job, TARGET, hash(n).into());
        refused(&refused_answer, "not_authorized", Some(reason));
        let fields = &refused_answer["error"]["data"]["transaction"];
        assert_eq!(
            fields["value"],
            if shown["value"] == "0x6" { "6" } else { "5" }
        );
        refused(
            &world.result(&job, TARGET, hash(n).into()),
            "not_authorized",
            Some("settled"),
        );
    }
    assert!(world.recorded().is_empty());
    // An answer that isn't a hash leaves the payment unknown.
    let job = world.page_payment(tx());
    let unreadable = world.result(&job, TARGET, json!("sent!"));
    assert_eq!(unreadable["result"], json!({ "outcome": "unknown" }));
}

/// Not visible at the answer: `unverified`, and recorded; it becomes
/// `verified` once it shows the same, `mismatch` (never `verified`) once it
/// shows otherwise, and the same with a restart between the answer and the
/// transaction appearing, `data` compared by its length and SHA-256.
#[test]
fn an_unseen_payment_is_unverified_until_it_shows() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    // A payment of large data: the record keeps its length and digest.
    let data = format!("0x{}", "ab".repeat(200 * 1024));
    let big = world.shell_payment(tx_with("5", &data));
    let same = world.page_payment(tx());
    let differs = world.page_payment(tx());
    for (job, n) in [(&big, 1), (&same, 2), (&differs, 3)] {
        world.sent(job, TARGET);
        let answer = world.result(job, TARGET, hash(n).into());
        assert_eq!(
            answer["result"],
            json!({ "outcome": "unverified", "hash": hash(n) })
        );
    }
    let text = std::fs::read_to_string(world.file()).unwrap();
    assert!(
        text.contains(&format!(r#""data_length":{}"#, 200 * 1024)),
        "{text}"
    );
    assert!(!text.contains("abababab"));
    assert!(text.contains(&format!(r#""site":"{SITE}""#)));
    assert_eq!(world.recorded().len(), 3);
    // What each record keeps: the job, the hash, the account, the bound
    // fields, the authorization's kind and site, and `answeredAt` on the
    // wall clock.
    let kept = fc_approval::phone::read_file(&std::fs::read(world.file()).unwrap()).unwrap();
    assert_eq!(kept[0].job.text(), big);
    assert_eq!(
        (kept[0].kind.as_str(), kept[0].site.as_deref()),
        ("none", None)
    );
    assert_eq!(kept[0].fields.data_length, 200 * 1024);
    let page = &kept[1];
    assert_eq!(page.job.text(), same);
    assert_eq!(fc_evm::to_hex(&page.hash), hash(2));
    assert_eq!(
        (page.kind.as_str(), page.site.as_deref()),
        ("dapp-send", Some(SITE))
    );
    assert_eq!((page.account, page.answered_at), (ACCOUNT, WALL));
    assert_eq!(page.fields.from, address());
    assert_eq!(page.fields.to, TO);
    assert_eq!(page.fields.value, "5");
    assert_eq!(page.fields.chain_id, "100");
    assert_eq!(page.fields.data_length, 2);
    // Rechecked: still not visible, nothing reported.
    world.reads_of(&hash(2), 3);
    assert!(world.events.is_empty(), "{:?}", world.events);
    world.txs.insert(hash(1), seen("0x5", &data));
    world.txs.insert(hash(2), seen_tx());
    let mut other = seen_tx();
    other["to"] = OTHER.into();
    world.txs.insert(hash(3), other);
    assert_eq!(
        world.checked(&big),
        json!({ "job": big, "outcome": "verified" })
    );
    assert_eq!(
        world.checked(&same),
        json!({ "job": same, "outcome": "verified" })
    );
    let mismatch = world.checked(&differs);
    assert_eq!(mismatch["outcome"], "mismatch");
    assert_eq!(mismatch["reason"], "wrong_transaction");
    assert_eq!(mismatch["transaction"]["to"], OTHER);
    world.wait(|world| world.recorded().is_empty());
    // Dropped: no more reads of them.
    let reads = world.reads.len();
    world.idle(Duration::from_millis(400));
    assert_eq!(world.reads.len(), reads);

    // With a restart between the answer and the transaction appearing:
    // the same, the data differing only in its last byte, and in its
    // length.
    let mut jobs = Vec::new();
    for n in 20..24u8 {
        let job = world.page_payment(tx());
        let answer = world.result(&job, TARGET, hash(n).into());
        assert_eq!(outcome(&answer), "unverified");
        jobs.push(job);
    }
    let mut world = world.restart();
    world.txs.insert(hash(20), seen_tx());
    world.txs.insert(hash(21), seen("0x5", "0xabce"));
    world.txs.insert(hash(22), seen("0x5", "0xabcd00"));
    world.txs.insert(hash(23), seen("0x6", "0xabcd"));
    assert_eq!(world.checked(&jobs[0])["outcome"], "verified");
    for job in &jobs[1..] {
        let checked = world.checked(job);
        assert_eq!(checked["outcome"], "mismatch", "{checked}");
    }
    world.wait(|world| world.recorded().is_empty());
    assert!(
        world.events.iter().all(|e| e["event"] != "phone.lost"),
        "{:?}",
        world.events
    );
}

/// Errors map as today: 4001, 4100 and 4200 fail as the phone's refusals,
/// before and after `phone.sent`; after it, any other error, a minted code
/// and main's timeout leave a payment unknown. A signature's errors fail.
#[test]
fn errors_and_timeouts_map_as_today() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    for sent in [false, true] {
        for (rpc, code) in [
            (4001, "REMOTE_USER_REJECTED"),
            (4100, "REMOTE_WRONG_ACCOUNT"),
            (4200, "REMOTE_UNSUPPORTED"),
        ] {
            let job = world.shell_payment(tx());
            if sent {
                world.sent(&job, TARGET);
            }
            let answer = world.error(&job, TARGET, json!({ "rpc_code": rpc, "message": "no" }));
            assert_eq!(outcome(&answer), "failed", "{answer}");
            assert_eq!(answer["result"]["code"], code);
            assert_eq!(
                answer["result"].get("message").is_some(),
                rpc != 4001,
                "{answer}"
            );
        }
    }
    for error in [
        json!({ "rpc_code": -32603, "message": "internal" }),
        json!({ "rpc_code": 4900 }),
        json!({ "code": "REMOTE_TIMEOUT" }),
        json!({ "code": "REMOTE_USER_CANCELLED" }),
        json!({}),
    ] {
        let job = world.shell_payment(tx());
        world.sent(&job, TARGET);
        let answer = world.error(&job, TARGET, error.clone());
        assert_eq!(answer["result"], json!({ "outcome": "unknown" }), "{error}");
        // Before `phone.sent`, the request never reached the phone.
        let job = world.shell_payment(tx());
        let answer = world.error(&job, TARGET, error.clone());
        assert_eq!(outcome(&answer), "failed", "{error}");
    }
    let job = world.shell_payment(tx());
    let answer = world.error(&job, TARGET, json!({ "code": "REMOTE_TIMEOUT" }));
    assert_eq!(
        answer["result"],
        json!({ "outcome": "failed", "code": "REMOTE_TIMEOUT" })
    );
    let job = world.shell_payment(tx());
    let answer = world.error(&job, TARGET, json!({ "code": "MADE_UP" }));
    assert_eq!(answer["result"]["code"], "REMOTE_UNKNOWN");
    // A malformed error changes nothing: the job is still open.
    let job = world.shell_payment(tx());
    refused(
        &world.error(&job, TARGET, json!({ "rpc_code": "4001" })),
        "invalid_argument",
        None,
    );
    refused(
        &world.error(&job, TARGET, json!({ "extra": 1 })),
        "invalid_argument",
        None,
    );
    assert_eq!(world.sent(&job, TARGET)["result"], json!({}));
    // A signature's job: its errors fail, sent or not.
    let message = json!({ "message": "0x68656c6c6f" });
    let opened = world.job(&shell(), "message", message, None);
    let job = job_of(&opened);
    world.sent(&job, TARGET);
    let answer = world.error(&job, TARGET, json!({ "code": "REMOTE_TIMEOUT" }));
    assert_eq!(
        answer["result"],
        json!({ "outcome": "failed", "code": "REMOTE_TIMEOUT" })
    );
    assert!(world.reads.is_empty());
}

/// A failed save, at each stage of the write: `unknown` with the hash and
/// `durable: false`; a second answer refused; the record kept in memory
/// and reported once its transaction shows; before the rename the file
/// unchanged and a restart with no record, after a failed flush the file
/// holding it; the next good write carrying it.
#[test]
fn a_failed_save_answers_unknown_and_keeps_the_record() {
    for stage in ["write", "fsync", "rename", "flush"] {
        let root = tempfile::tempdir().unwrap();
        let mut world = World::start(root.path());
        // One saved record before: the file's text to compare.
        let first = world.page_payment(tx());
        world.result(&first, TARGET, hash(1).into());
        let before = std::fs::read(world.file()).unwrap();
        world.hooks.fail(&format!("phone:{stage}"));
        let job = world.page_payment(tx());
        world.sent(&job, TARGET);
        let answer = world.result(&job, TARGET, hash(2).into());
        assert_eq!(
            answer["result"],
            json!({ "outcome": "unknown", "hash": hash(2), "durable": false }),
            "{stage}"
        );
        refused(
            &world.result(&job, TARGET, hash(2).into()),
            "not_authorized",
            Some("settled"),
        );
        if stage == "flush" {
            assert_eq!(
                world.recorded(),
                vec![first.clone(), job.clone()],
                "{stage}"
            );
        } else {
            assert_eq!(std::fs::read(world.file()).unwrap(), before, "{stage}");
        }
        // Checked as a saved one is.
        world.txs.insert(hash(2), seen_tx());
        assert_eq!(world.checked(&job)["outcome"], "verified", "{stage}");

        // Another, unsaved, then a good write that carries it.
        let carried = world.page_payment(tx());
        let answer = world.result(&carried, TARGET, hash(3).into());
        assert_eq!(answer["result"]["durable"], false);
        world.hooks.fail("");
        let next = world.page_payment(tx());
        let answer = world.result(&next, TARGET, hash(4).into());
        assert_eq!(outcome(&answer), "unverified");
        let recorded = world.recorded();
        assert!(
            recorded.contains(&carried) && recorded.contains(&next),
            "{stage}"
        );

        // Unsaved before the rename, then a restart: no record of it.
        world.hooks.fail(&format!("phone:{stage}"));
        let lost = world.page_payment(tx());
        let answer = world.result(&lost, TARGET, hash(5).into());
        assert_eq!(answer["result"]["durable"], false);
        world.hooks.fail("");
        let mut world = world.restart();
        world.reads_of(&hash(4), 2);
        if stage == "flush" {
            world.reads_of(&hash(5), 2);
        } else {
            world.idle(Duration::from_millis(300));
            assert_eq!(world.read_count(&hash(5)), 0, "{stage}");
        }
    }
}

/// A record whose drop isn't saved is found again after a restart, and
/// reported once more.
#[test]
fn a_failed_drop_is_found_again_after_a_restart() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    let job = world.page_payment(tx());
    assert_eq!(
        outcome(&world.result(&job, TARGET, hash(1).into())),
        "unverified"
    );
    world.hooks.fail("phone:rename");
    world.txs.insert(hash(1), seen_tx());
    assert_eq!(world.checked(&job)["outcome"], "verified");
    assert_eq!(world.recorded(), vec![job.clone()]);
    world.hooks.fail("");
    let mut world = world.restart();
    assert_eq!(world.checked(&job)["outcome"], "verified");
    world.wait(|world| world.recorded().is_empty());
}

/// A site key of 2,048 bytes as written, and one that reaches it through
/// escapes, recorded, saved and reloaded; one of 2,049 refused at
/// `phone.job`, with nothing to relay and the token burnt.
#[test]
fn a_site_key_is_bounded_as_written() {
    let root = tempfile::tempdir().unwrap();
    let mut world = World::start(root.path());
    let plain = format!("https://{}", "a".repeat(2_048 - 8));
    let escaped = format!("https://{}", "\"".repeat(1_020));
    assert_eq!(serde_json::to_string(&escaped).unwrap().len() - 2, 2_048);
    let mut jobs = Vec::new();
    for (n, origin) in [(1u8, &plain), (2, &escaped)] {
        let context = page_as(origin);
        let token = world.token(&context, "dapp-send", json!({ "tx": tx() }), true);
        let opened = world.job(
            &context,
            "transaction",
            json!({ "tx": tx() }),
            Some(json!({ "token": token, "kind": "dapp-send", "handle": HANDLE })),
        );
        let job = job_of(&opened);
        assert_eq!(
            outcome(&world.result(&job, TARGET, hash(n).into())),
            "unverified"
        );
        jobs.push(job);

        let long = format!("{origin}a");
        let context = page_as(&long);
        let token = world.token(&context, "dapp-send", json!({ "tx": tx() }), true);
        let authorization = json!({ "token": token, "kind": "dapp-send", "handle": HANDLE });
        let refused_job = world.job(
            &context,
            "transaction",
            json!({ "tx": tx() }),
            Some(authorization.clone()),
        );
        refused(&refused_job, "invalid_argument", None);
        assert!(refused_job["error"]["data"].get("job").is_none());
        // The token presented is burnt all the same.
        let spend = world.call(
            &context,
            "approval.spend",
            json!({ "token": authorization["token"], "kind": "dapp-send", "account": ACCOUNT,
                    "payload": { "tx": tx() }, "handle": HANDLE }),
        );
        refused(&spend, "not_authorized", Some("unknown_token"));
    }
    let bytes = std::fs::read(world.file()).unwrap();
    let records = fc_approval::phone::read_file(&bytes).unwrap();
    let sites: Vec<_> = records.iter().map(|r| r.site.clone().unwrap()).collect();
    assert_eq!(sites, vec![plain, escaped]);
    let mut world = world.restart();
    world.txs.insert(hash(1), seen_tx());
    world.txs.insert(hash(2), seen_tx());
    for job in &jobs {
        assert_eq!(world.checked(job)["outcome"], "verified");
    }
}

/// Records for a profile's file, answered at `answered_at`.
fn records(count: usize, answered_at: u64) -> Vec<Record> {
    let address: [u8; 20] = fc_evm::parse_address(&address()).unwrap();
    let payment = Payment {
        chain_id: 100,
        to: fc_evm::parse_address(TO).unwrap(),
        value: fc_evm::U256::from_u64(5),
        data: vec![0xab, 0xcd],
    };
    (0..count)
        .map(|n| {
            let mut job = [0u8; 16];
            job[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
            let mut hash = [0x77u8; 32];
            hash[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
            Record {
                job: JobId::parse(&fc_evm::to_hex(&job)[2..]).unwrap(),
                hash,
                account: ACCOUNT,
                fields: Fields::bound(&address, &payment),
                kind: "dapp-send".into(),
                site: Some(SITE.into()),
                answered_at,
                decided: None,
            }
        })
        .collect()
}

fn write_records(root: &Path, records: &[Record]) {
    let dir = root.join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(FILE), fc_approval::phone::file_text(records)).unwrap();
}

/// The 256 slots, held by open payment jobs and records together: a 257th
/// payment job refused before anything is relayed, and one accepted once a
/// job ends without a record or a record is dropped.
#[test]
fn payments_share_256_slots() {
    let root = tempfile::tempdir().unwrap();
    let held = records(200, WALL);
    write_records(root.path(), &held);
    let mut world = World::start(root.path());
    let mut open = Vec::new();
    for _ in 0..56 {
        open.push(world.shell_payment(tx()));
    }
    let busy = world.job(&shell(), "transaction", json!({ "tx": tx() }), None);
    refused(&busy, "busy", None);
    // A page's job too, its authorization checked or not.
    let token = world.token(&site(), "dapp-send", json!({ "tx": tx() }), true);
    let authorization = json!({ "token": token, "kind": "dapp-send", "handle": HANDLE });
    let busy = world.job(
        &site(),
        "transaction",
        json!({ "tx": tx() }),
        Some(authorization),
    );
    refused(&busy, "busy", None);
    // A signature's job takes no payment slot.
    let message = world.job(&shell(), "message", json!({ "message": "0x00" }), None);
    assert_eq!(job_of(&message).len(), 32);
    // A job ends without a record: its slot is free.
    world.error(&open[0], TARGET, json!({ "rpc_code": 4001 }));
    let again = world.shell_payment(tx());
    refused(
        &world.job(&shell(), "transaction", json!({ "tx": tx() }), None),
        "busy",
        None,
    );
    // A transaction visible at the answer ends its job without a record.
    world.txs.insert(hash(1), seen_tx());
    assert_eq!(
        outcome(&world.result(&again, TARGET, hash(1).into())),
        "verified"
    );
    let another = world.shell_payment(tx());
    // An unverified answer keeps its slot as a record.
    assert_eq!(
        outcome(&world.result(&another, TARGET, hash(2).into())),
        "unverified"
    );
    refused(
        &world.job(&shell(), "transaction", json!({ "tx": tx() }), None),
        "busy",
        None,
    );
    // A record dropped frees one.
    let first = fc_evm::to_hex(&held[0].hash);
    world.txs.insert(first, seen("0x5", "0xabcd"));
    let dropped = held[0].job.text();
    assert_eq!(world.checked(&dropped)["outcome"], "verified");
    assert_eq!(world.shell_payment(tx()).len(), 32);
    refused(
        &world.job(&shell(), "transaction", json!({ "tx": tx() }), None),
        "busy",
        None,
    );
    // An expiry frees every open job's.
    world.hooks.set_vault(1_000_000 + 300_000);
    assert_eq!(world.shell_payment(tx()).len(), 32);
}

/// The file's bounds when read at a start: a file of exactly 1 MiB and a
/// record of exactly 4,000 bytes read; a byte more of either, a 257th
/// record, a symlink, a FIFO, a file that doesn't parse, or one another
/// user owns, is renamed aside and `phone.lost` sent. On Linux a symlink
/// or a FIFO stays where it is, `phone.lost` sent all the same: the
/// confined core may make neither (design 0017, C2), and Landlock counts a
/// special file renamed as one made at its new name. The next write
/// replaces it, and never follows a link to its target.
#[test]
fn the_file_s_bounds_and_its_unreadable_forms() {
    let record = records(1, WALL);
    let one = String::from_utf8(fc_approval::phone::file_text(&record)).unwrap();
    // Padded with whitespace to a length.
    let padded = |len: usize| {
        let mut text = one.clone();
        let pad = len - text.len();
        text.insert_str(text.len() - 1, &" ".repeat(pad));
        text
    };
    // A record of a length, by a longer site than a job takes.
    let sized = |len: usize| {
        let mut long = record.clone();
        long[0].site = Some(String::new());
        let base = fc_approval::phone::record_len(&long[0]);
        long[0].site = Some("s".repeat(len - base));
        assert_eq!(fc_approval::phone::record_len(&long[0]), len);
        String::from_utf8(fc_approval::phone::file_text(&long)).unwrap()
    };
    let hash = fc_evm::to_hex(&record[0].hash);
    // The longest record that keeps room for its check's largest decision
    // (Codex's D7 on #802): a byte more doesn't read.
    let room = |len: usize| {
        let mut long = record.clone();
        long[0].site = Some(String::new());
        let base = fc_approval::phone::record_len(&long[0]);
        long[0].site = Some("s".repeat(len - base));
        fc_approval::phone::has_room_to_decide(&long[0])
    };
    let roomy = (1_000..4_000).take_while(|len| room(*len)).last().unwrap();
    let readable = [padded(1_048_576), sized(roomy)];
    for text in readable {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("userData");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(FILE), &text).unwrap();
        let mut world = World::start(root.path());
        world.reads_of(&hash, 1);
        assert!(world.events.iter().all(|e| e["event"] != "phone.lost"));
        assert!(!dir.join(format!("{FILE}.unreadable")).exists());
    }
    let many = String::from_utf8(fc_approval::phone::file_text(&records(257, WALL))).unwrap();
    let unreadable: Vec<(&str, Option<String>)> = vec![
        ("long file", Some(padded(1_048_577))),
        ("long record", Some(sized(4_001))),
        ("no room to decide", Some(sized(roomy + 1))),
        ("257 records", Some(many)),
        ("torn", Some(one[..one.len() - 3].to_owned())),
        ("symlink", None),
        ("fifo", None),
    ];
    for (case, text) in unreadable {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("userData");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(FILE);
        match (case, text) {
            (_, Some(text)) => std::fs::write(&file, text).unwrap(),
            #[cfg(unix)]
            ("symlink", None) => {
                std::fs::write(dir.join("good"), &one).unwrap();
                std::os::unix::fs::symlink(dir.join("good"), &file).unwrap();
            }
            #[cfg(unix)]
            ("fifo", None) => {
                let status = std::process::Command::new("mkfifo")
                    .arg(&file)
                    .status()
                    .unwrap();
                assert!(status.success());
            }
            _ => continue,
        }
        let mut world = World::start(root.path());
        world.event("phone.lost");
        let aside = dir.join(format!("{FILE}.unreadable"));
        if matches!(case, "symlink" | "fifo") && cfg!(target_os = "linux") {
            assert!(!file.symlink_metadata().unwrap().is_file(), "{case}");
            assert!(aside.symlink_metadata().is_err(), "{case}");
        } else {
            assert!(!file.exists(), "{case}");
            assert!(aside.symlink_metadata().is_ok(), "{case}");
        }
        world.idle(Duration::from_millis(200));
        assert_eq!(world.read_count(&hash), 0, "{case}");
        // The core starts with no records, and writes a good file.
        let job = world.shell_payment(tx());
        world.result(&job, TARGET, hash.clone().into());
        assert_eq!(world.recorded(), vec![job], "{case}");
        assert!(file.symlink_metadata().unwrap().is_file(), "{case}");
        if case == "symlink" {
            assert_eq!(std::fs::read_to_string(dir.join("good")).unwrap(), one);
        }
    }
    // A file another user owns: refused before a byte is read. Only root
    // can give a file away.
    #[cfg(unix)]
    if rustix::process::getuid().is_root() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("userData");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(FILE);
        std::fs::write(&file, &one).unwrap();
        let status = std::process::Command::new("chown")
            .arg("65534")
            .arg(&file)
            .status()
            .unwrap();
        assert!(status.success());
        let mut world = World::start(root.path());
        world.event("phone.lost");
        assert!(dir.join(format!("{FILE}.unreadable")).exists());
        assert_eq!(world.read_count(&hash), 0);
    }
}

/// The age comes first: a record waits while `answeredAt ≤ now <
/// answeredAt + 24 h` on the wall clock, and ends `unknown` (never
/// `verified`, with its transaction visible) at its end or under a clock
/// set before it, at a recheck and at a start.
#[test]
fn a_record_waits_a_day_of_the_wall_clock() {
    // At a recheck: still waiting at 86,399,999 ms, ended at 86,400,000.
    for (last, end) in [(WALL + DAY - 1, WALL + DAY), (WALL, WALL - 1)] {
        let root = tempfile::tempdir().unwrap();
        let mut world = World::start(root.path());
        let job = world.page_payment(tx());
        assert_eq!(
            outcome(&world.result(&job, TARGET, hash(1).into())),
            "unverified"
        );
        world.hooks.set_wall(last);
        let reads = world.read_count(&hash(1));
        world.reads_of(&hash(1), reads + 2);
        assert!(world.events.is_empty(), "{:?}", world.events);
        // A read in flight when the clock moves answers "not visible";
        // after that, the transaction shows, and the age ends it first.
        world.hold = true;
        world.wait(|world| !world.held.is_empty());
        world.hooks.set_wall(end);
        world.txs.insert(hash(1), seen_tx());
        for held in std::mem::take(&mut world.held) {
            world.answer_read(&held, Some(Value::Null));
        }
        world.hold = false;
        assert_eq!(
            world.checked(&job),
            json!({ "job": job, "outcome": "unknown" })
        );
        world.wait(|world| world.recorded().is_empty());
        world.idle(Duration::from_millis(300));
        assert!(world.events.is_empty(), "{:?}", world.events);
    }
    // At a start: the same edges, before any read.
    for (wall, waits) in [
        (WALL + DAY - 1, true),
        (WALL + DAY, false),
        (WALL - 1, false),
    ] {
        let root = tempfile::tempdir().unwrap();
        let held = records(1, WALL);
        write_records(root.path(), &held);
        let hooks = Hooks::new(root.path());
        hooks.set_wall(wall);
        let mut world = World::spawn(root.path(), hooks);
        let hash = fc_evm::to_hex(&held[0].hash);
        world.txs.insert(hash.clone(), seen("0x5", "0xabcd"));
        let checked = world.checked(&held[0].job.text());
        if waits {
            assert_eq!(checked["outcome"], "verified");
        } else {
            assert_eq!(checked["outcome"], "unknown");
            assert_eq!(world.read_count(&hash), 0);
        }
    }
    // 256 records under a clock set back: all ended, and their slots free.
    let root = tempfile::tempdir().unwrap();
    let held = records(256, WALL);
    write_records(root.path(), &held);
    let mut world = World::start(root.path());
    refused(
        &world.job(&shell(), "transaction", json!({ "tx": tx() }), None),
        "busy",
        None,
    );
    world.hooks.set_wall(WALL - 1);
    world.wait(|world| {
        world
            .events
            .iter()
            .filter(|e| e["event"] == "phone.checked" && e["data"]["outcome"] == "unknown")
            .count()
            == 256
    });
    assert!(
        world
            .events
            .iter()
            .all(|e| e["data"]["outcome"] == "unknown")
    );
    world.wait(|world| world.recorded().is_empty());
    assert_eq!(world.shell_payment(tx()).len(), 32);
}

/// A start removes the file's leftover temp files, and rechecks its
/// records 16 at a time.
#[test]
fn a_start_removes_its_temp_files_and_rechecks_16_at_a_time() {
    let root = tempfile::tempdir().unwrap();
    write_records(root.path(), &records(40, WALL));
    let dir = root.path().join("userData");
    let temp = dir.join(format!(".{FILE}.123.4.tmp"));
    let other = dir.join(format!(".{FILE}.x.tmp"));
    std::fs::write(&temp, b"torn").unwrap();
    std::fs::write(&other, b"not ours").unwrap();
    let mut world = World::start(root.path());
    assert!(!temp.exists());
    assert!(other.exists());
    world.hold = true;
    world.wait(|world| world.held.len() >= 16);
    world.idle(Duration::from_millis(300));
    assert_eq!(world.held.len(), 16);
}

/// A site's standing rule answers a phone's send as a phone's: the fee
/// check, which the phone's own fee escapes, doesn't stop it.
#[test]
fn a_standing_rule_judges_a_phone_s_send_as_a_phone_s() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    let grant = json!({ SITE: {
        "origin": SITE, "connectedAt": 1_762_000_000_000_u64, "lastUsed": 1_762_000_000_000_u64,
        "walletIndex": ACCOUNT, "chainId": 100,
        "autoApprove": { "signing": true, "transactions": [
            { "to": TO, "selector": "0x095ea7b3", "chainId": 100, "maxValue": "5" },
        ] },
    } });
    std::fs::write(dir.join("dapp-permissions.json"), grant.to_string()).unwrap();
    let mut world = World::start(root.path());
    let approve = format!("0x095ea7b3{}", "00".repeat(32));
    let opened = world.job(
        &site(),
        "transaction",
        json!({ "tx": tx_with("5", &approve) }),
        Some(json!({ "standing": { "paused": false } })),
    );
    assert_eq!(job_of(&opened).len(), 32);
    // Paused, the rule answers nothing.
    let paused = world.job(
        &site(),
        "transaction",
        json!({ "tx": tx_with("5", &approve) }),
        Some(json!({ "standing": { "paused": true } })),
    );
    refused(&paused, "not_authorized", Some("paused"));
}

/// Room first: a job refused as busy spends none of the standing rule's
/// rate (R-6's burst of 5), so once there is room the next job is still
/// within it.
#[test]
fn a_busy_job_spends_none_of_the_rule_s_rate() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    let granted = WALL - 600_000;
    let grant = json!({ SITE: {
        "origin": SITE, "connectedAt": granted, "lastUsed": granted,
        "walletIndex": ACCOUNT, "chainId": 100,
        "autoApprove": {
            "signing": false, "transactions": [],
            "limited": { "signing": { "grantedAt": granted }, "transactions": [] },
        },
    } });
    std::fs::write(dir.join("dapp-permissions.json"), grant.to_string()).unwrap();
    let hooks = Hooks::new(root.path());
    let mut world = World::spawn_moved(root.path(), hooks, &["dapp"]);
    let message = || json!({ "message": "0x68656c6c6f" });
    let standing = || Some(json!({ "standing": { "paused": false } }));
    // 64 signature jobs: no room for another.
    let held: Vec<String> = (0..64)
        .map(|_| job_of(&world.job(&shell(), "message", message(), None)))
        .collect();
    for _ in 0..5 {
        refused(
            &world.job(&site(), "message", message(), standing()),
            "busy",
            None,
        );
    }
    // Room again: the rule still answers, its burst unspent.
    world.error(&held[0], TARGET, json!({ "rpc_code": 4001 }));
    let opened = world.job(&site(), "message", message(), standing());
    assert_eq!(job_of(&opened).len(), 32, "{opened}");
}

/// A flagged `dapp-send`'s "Always allow" (design 0012, "A phone
/// payment's rule"): a page whose dApp file has moved, connected to the
/// account, and the calls' rules it holds.
struct Flagged {
    world: World,
    selectors: u32,
}

impl Flagged {
    fn start(root: &Path) -> Flagged {
        let hooks = Hooks::new(root);
        let mut flagged = Flagged {
            world: World::spawn_moved(root, hooks, &["dapp"]),
            selectors: 0,
        };
        flagged.connect();
        flagged
    }

    fn connect(&mut self) {
        let connected = self.world.call(
            &site(),
            "approval.grant",
            json!({ "store": "dapp", "change": { "op": "connect", "account": ACCOUNT, "chain_id": 100 } }),
        );
        assert!(connected["result"].is_object(), "{connected}");
    }

    fn restart(self) -> Flagged {
        Flagged {
            world: self.world.restart_moved(&["dapp"]),
            selectors: self.selectors,
        }
    }

    /// A new call (its own selector), confirmed with "Always allow" and
    /// sent to the phone: the job, and the call's data.
    fn job(&mut self) -> (String, String) {
        self.selectors += 1;
        let data = format!("0x{:08x}{}", 0x1000_0000 + self.selectors, "00".repeat(32));
        (self.job_for(&data), data)
    }

    /// The call `data`, confirmed with "Always allow" and sent to the
    /// phone: the job.
    fn job_for(&mut self, data: &str) -> String {
        let tx = tx_with("5", data);
        let token = self.world.token(
            &site(),
            "dapp-send",
            json!({ "tx": tx, "remember": true }),
            true,
        );
        let opened = self.world.job(
            &site(),
            "transaction",
            json!({ "tx": tx }),
            Some(json!({ "token": token, "kind": "dapp-send", "handle": HANDLE })),
        );
        job_of(&opened)
    }

    /// The page's grant moved to `account`.
    fn switch(&mut self, account: u32) {
        let switched = self.world.call(
            &site(),
            "approval.grant",
            json!({ "store": "dapp", "change": { "op": "account", "account": account } }),
        );
        assert!(switched["result"].is_object(), "{switched}");
    }

    /// A dApp revoke for the page, from `context`: its reply.
    fn revoke(&mut self, context: &Value, what: Value) -> Value {
        self.world.call(
            context,
            "approval.revoke",
            json!({ "store": "dapp", "key": SITE, "what": what }),
        )
    }

    fn forget_account(&mut self, account: u32) -> Value {
        self.world.call(
            &shell(),
            "approval.forget_account",
            json!({ "wallet_index": account }),
        )
    }

    fn dapp_file(&self) -> String {
        std::fs::read_to_string(self.world.core.grant_root.join("dapp-permissions.json")).unwrap()
    }

    /// The page's `connectedAt`, as the dApp file holds it.
    fn connected_at(&self) -> Value {
        serde_json::from_str::<Value>(&self.dapp_file()).unwrap()[SITE]["connectedAt"].clone()
    }

    /// The payment `job` (the call `data`, sent as `hash`) shows, and
    /// matches: verified, and no rule written.
    fn verified_without_rule(&mut self, job: &str, hash: &str, data: &str, case: &str) {
        self.world.txs.insert(hash.to_owned(), seen("0x5", data));
        let checked = self.world.checked(job);
        assert_eq!(checked["outcome"], "verified", "{case}: {checked}");
        assert!(checked.get("rule").is_none(), "{case}: {checked}");
        assert!(!self.has_rule(data), "{case}");
    }

    /// An open flagged payment answered with `hash`, not visible yet.
    fn unverified(&mut self, job: &str, hash: &str) {
        let answer = self.world.result(job, TARGET, hash.into());
        assert_eq!(answer["result"]["outcome"], "unverified", "{answer}");
    }

    /// Whether the dApp file holds the rule for the call `data` begins.
    fn has_rule(&self, data: &str) -> bool {
        self.dapp_file().contains(&data[..10])
    }
}

/// The rule waits for the transaction, in memory (design 0012, "A phone
/// payment's rule"): never written on the hash alone, written once when the
/// payment shows and matches, at the answer or later in the same run; never
/// on a swap, a mismatch, an `unknown` end, or after a restart, though the
/// payment still verifies. The phone's file never holds it.
#[test]
fn a_flagged_send_s_rule_waits_for_its_transaction() {
    let root = tempfile::tempdir().unwrap();
    let mut f = Flagged::start(root.path());
    // Swapped at the answer: refused, and no rule.
    let (job, data) = f.job();
    let mut swapped = seen("0x5", &data);
    swapped["to"] = OTHER.into();
    f.world.txs.insert(hash(1), swapped);
    refused(
        &f.world.result(&job, TARGET, hash(1).into()),
        "not_authorized",
        Some("wrong_transaction"),
    );
    assert!(!f.has_rule(&data));
    // Visible and the same at the answer: written.
    let (job, data) = f.job();
    f.world.txs.insert(hash(2), seen("0x5", &data));
    let answer = f.world.result(&job, TARGET, hash(2).into());
    assert_eq!(answer["result"]["outcome"], "verified");
    assert_eq!(
        answer["result"]["rule"],
        json!({ "added": true }),
        "{answer}"
    );
    assert!(f.has_rule(&data));
    // Not visible: unverified, and nothing written on the hash alone, nor
    // in the phone's file.
    let (later, later_data) = f.job();
    let answer = f.world.result(&later, TARGET, hash(3).into());
    assert_eq!(
        answer["result"],
        json!({ "outcome": "unverified", "hash": hash(3) })
    );
    assert!(!f.has_rule(&later_data));
    assert!(
        !std::fs::read_to_string(f.world.file())
            .unwrap()
            .contains("rule")
    );
    // Later another transaction: a mismatch, and no rule.
    let (other, other_data) = f.job();
    f.unverified(&other, &hash(4));
    f.world.txs.insert(hash(4), seen("0x6", &other_data));
    let checked = f.world.checked(&other);
    assert_eq!(checked["outcome"], "mismatch");
    assert!(checked.get("rule").is_none(), "{checked}");
    assert!(!f.has_rule(&other_data));
    // Later the same: verified, and the rule written then, once.
    f.world.txs.insert(hash(3), seen("0x5", &later_data));
    let checked = f.world.checked(&later);
    assert_eq!(checked["outcome"], "verified");
    assert_eq!(checked["rule"], json!({ "added": true }), "{checked}");
    assert_eq!(f.dapp_file().matches(&later_data[2..10]).count(), 1);
    // A restart between the answer and the transaction: the payment
    // verifies, and no rule is written.
    let (restarted, restarted_data) = f.job();
    f.unverified(&restarted, &hash(5));
    let mut f = f.restart();
    f.verified_without_rule(&restarted, &hash(5), &restarted_data, "restart");
    // A day passes with the transaction visible: unknown, and no rule.
    let (aged, aged_data) = f.job();
    f.unverified(&aged, &hash(7));
    f.world.hooks.set_wall(WALL + DAY);
    f.world.txs.insert(hash(7), seen("0x5", &aged_data));
    assert_eq!(f.world.checked(&aged)["outcome"], "unknown");
    assert!(!f.has_rule(&aged_data));
}

/// Codex's D1 on #802, where main writes the rows: a recheck's read of
/// nothing that comes back once the record's day is over (the clock set
/// back before the answer) ends the check `unknown`, and the payment shown
/// after the clock is put right is read no more, and grants no rule.
#[test]
fn a_read_of_nothing_after_the_day_ends_the_check() {
    let root = tempfile::tempdir().unwrap();
    let mut f = Flagged::start(root.path());
    let (job, data) = f.job();
    f.unverified(&job, &hash(1));
    // Read five times: the next recheck waits seconds.
    f.world.reads_of(&hash(1), 5);
    f.world.hold = true;
    f.world.wait(|world| !world.held.is_empty());
    let read = f.world.held.remove(0);
    f.world.hold = false;
    f.world.hooks.set_wall(WALL - 100);
    f.world.answer_read(&read, None);
    // Put right before the next recheck, the payment shown then.
    f.world.idle(Duration::from_millis(200));
    f.world.hooks.set_wall(WALL);
    f.world.txs.insert(hash(1), seen("0x5", &data));
    assert_eq!(f.world.checked(&job)["outcome"], "unknown");
    assert!(!f.has_rule(&data));
}

/// Every dApp revoke for the key forgets its waiting rules, whatever it
/// revokes, whoever asks and whatever its write does, and so does a deleted
/// account: the payment verifies later in the same run, and no rule is
/// written, a connect made again included.
#[test]
fn every_revoke_forgets_the_waiting_rule() {
    let root = tempfile::tempdir().unwrap();
    let mut f = Flagged::start(root.path());
    // A rule the site holds, for the exact rule's revoke.
    let (held, held_data) = f.job();
    f.world.txs.insert(hash(1), seen("0x5", &held_data));
    let answer = f.world.result(&held, TARGET, hash(1).into());
    assert_eq!(answer["result"]["rule"], json!({ "added": true }));
    let call = |selector: &str| json!({ "transaction": { "to": TO, "selector": selector, "chain_id": 100 } });
    let cases = [
        ("the exact rule", chrome(), call(&held_data[..10]), ""),
        ("another rule", chrome(), call("0xdeadbeef"), ""),
        ("signing", chrome(), json!("signing"), ""),
        ("the grant", chrome(), json!("grant"), ""),
        ("the page's own", site(), json!("grant"), ""),
        ("an unsaved revoke", chrome(), json!("grant"), "dapp:write"),
        ("a malformed revoke", chrome(), json!({ "flag": "x" }), ""),
    ];
    let mut n = 10;
    for (case, context, what, fail) in cases {
        n += 1;
        let (job, data) = f.job();
        f.unverified(&job, &hash(n));
        f.world.hooks.fail(fail);
        let revoked = f.revoke(&context, what);
        f.world.hooks.fail("");
        if case == "the exact rule" {
            assert!(revoked["result"].is_object(), "{revoked}");
            assert!(!f.has_rule(&held_data));
        }
        f.connect();
        f.verified_without_rule(&job, &hash(n), &data, case);
    }
    // Revoked between the job and its answer, the transaction visible then.
    for case in ["revoke", "forget_account"] {
        n += 1;
        let (job, data) = f.job();
        match case {
            "revoke" => f.revoke(&chrome(), json!("grant")),
            _ => f.forget_account(ACCOUNT),
        };
        f.connect();
        f.world.txs.insert(hash(n), seen("0x5", &data));
        let answer = f.world.result(&job, TARGET, hash(n).into());
        assert_eq!(answer["result"]["outcome"], "verified", "{case}");
        assert!(answer["result"].get("rule").is_none(), "{case}: {answer}");
        assert!(!f.has_rule(&data), "{case}");
    }
    // The account the rule names deleted, the page on another by then.
    n += 1;
    let (job, data) = f.job();
    f.unverified(&job, &hash(n));
    f.switch(ACCOUNT + 1);
    f.forget_account(ACCOUNT);
    f.switch(ACCOUNT);
    f.verified_without_rule(&job, &hash(n), &data, "its account");
    // Another account deleted, which ends the page's grant.
    n += 1;
    let (job, data) = f.job();
    f.unverified(&job, &hash(n));
    f.switch(ACCOUNT + 1);
    f.forget_account(ACCOUNT + 1);
    f.connect();
    f.verified_without_rule(&job, &hash(n), &data, "its grant's account");
    // A deleted account whose write fails.
    n += 1;
    let (job, data) = f.job();
    f.unverified(&job, &hash(n));
    f.world.hooks.fail("dapp:write");
    f.forget_account(ACCOUNT);
    f.world.hooks.fail("");
    f.connect();
    f.verified_without_rule(&job, &hash(n), &data, "an unsaved deletion");
}

/// Review round 3's three ways for an old decision to write under a revoke,
/// each writing nothing now: a revoke and a connect made again between the
/// job and its visible answer, with a grant at the largest safe
/// `connectedAt` in the file; the exact rule revoked, a failed phone write
/// and a restart; and a revoke or a deleted account, a failed phone write,
/// a restart, then a connect at the same millisecond.
#[test]
fn an_old_decision_never_writes_under_a_revoke() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    let far = 9_007_199_254_740_991_u64;
    let other = "https://other.example";
    let grant = json!({ other: {
        "origin": other, "connectedAt": far, "lastUsed": far,
        "walletIndex": ACCOUNT, "chainId": 100,
        "autoApprove": {
            "signing": false, "transactions": [],
            "limited": { "signing": { "grantedAt": far }, "transactions": [] },
        },
    } });
    std::fs::write(dir.join("dapp-permissions.json"), grant.to_string()).unwrap();
    let mut f = Flagged::start(root.path());
    // A connect writes the wall clock, as main does.
    assert_eq!(f.connected_at(), json!(WALL));
    let (job, data) = f.job();
    f.revoke(&chrome(), json!("grant"));
    f.connect();
    assert_eq!(f.connected_at(), json!(WALL));
    f.world.txs.insert(hash(1), seen("0x5", &data));
    let answer = f.world.result(&job, TARGET, hash(1).into());
    assert_eq!(answer["result"]["outcome"], "verified");
    assert!(answer["result"].get("rule").is_none(), "{answer}");
    assert!(!f.has_rule(&data));
    // The exact rule, written; another payment of the same call; a failed
    // phone write; the rule revoked; a restart.
    let (first, data) = f.job();
    f.world.txs.insert(hash(2), seen("0x5", &data));
    let answer = f.world.result(&first, TARGET, hash(2).into());
    assert_eq!(answer["result"]["rule"], json!({ "added": true }));
    let job = f.job_for(&data);
    f.unverified(&job, &hash(3));
    f.world.hooks.fail("phone:write");
    let call = json!({ "to": TO, "selector": &data[..10], "chain_id": 100 });
    let revoked = f.revoke(&chrome(), json!({ "transaction": call }));
    assert!(revoked["result"].is_object(), "{revoked}");
    f.world.hooks.fail("");
    assert!(!f.has_rule(&data));
    let mut f = f.restart();
    f.verified_without_rule(&job, &hash(3), &data, "the exact rule");
    // A revoke or a deleted account, a failed phone write, a restart before
    // the connect made again at the same millisecond.
    for (n, case) in [(4, "revoke"), (5, "forget_account")] {
        let (job, data) = f.job();
        f.unverified(&job, &hash(n));
        f.world.hooks.fail("phone:write");
        let narrowed = match case {
            "revoke" => f.revoke(&chrome(), json!("grant")),
            _ => f.forget_account(ACCOUNT),
        };
        assert!(narrowed["result"].is_object(), "{narrowed}");
        f.world.hooks.fail("");
        f = f.restart();
        f.connect();
        assert_eq!(f.connected_at(), json!(WALL));
        f.verified_without_rule(&job, &hash(n), &data, case);
    }
}

/// A failed save of the record, at each stage: `unknown`, no rule yet, and
/// the rule written once the transaction shows in the same run. A failed
/// drop writes it once: the restart that verifies the payment again writes
/// none.
#[test]
fn a_flagged_send_s_rule_waits_through_a_failed_save() {
    let root = tempfile::tempdir().unwrap();
    let mut f = Flagged::start(root.path());
    for (n, stage) in ["write", "fsync", "rename", "flush"]
        .into_iter()
        .enumerate()
    {
        let n = u8::try_from(n).unwrap() + 1;
        f.world.hooks.fail(&format!("phone:{stage}"));
        let (job, data) = f.job();
        let answer = f.world.result(&job, TARGET, hash(n).into());
        assert_eq!(
            answer["result"],
            json!({ "outcome": "unknown", "hash": hash(n), "durable": false }),
            "{stage}"
        );
        assert!(!f.has_rule(&data), "{stage}");
        f.world.hooks.fail("");
        f.world.txs.insert(hash(n), seen("0x5", &data));
        let checked = f.world.checked(&job);
        assert_eq!(
            checked["rule"],
            json!({ "added": true }),
            "{stage}: {checked}"
        );
        assert!(f.has_rule(&data), "{stage}");
    }
    // The drop unsaved: the rule written once, then revoked, and the record
    // found again after a restart writes it no more.
    let (job, data) = f.job();
    f.unverified(&job, &hash(9));
    f.world.hooks.fail("phone:write");
    f.world.txs.insert(hash(9), seen("0x5", &data));
    let checked = f.world.checked(&job);
    assert_eq!(checked["rule"], json!({ "added": true }), "{checked}");
    assert!(f.has_rule(&data));
    f.world.hooks.fail("");
    let call = json!({ "to": TO, "selector": &data[..10], "chain_id": 100 });
    f.revoke(&chrome(), json!({ "transaction": call }));
    assert!(!f.has_rule(&data));
    assert!(f.world.recorded().contains(&job));
    let mut f = f.restart();
    f.verified_without_rule(&job, &hash(9), &data, "found again");
}

/// APR-4d at `phone.job`, as at `sign.*`: under `shell`, a 32-byte message
/// job is refused `no_token`, where 31 and 33 bytes open; a job calling
/// `approveHash` or a module's `execTransactionFromModule`, to any address,
/// is refused without a token and opens with a `wallet-send` that binds
/// it. Under `page`, a matching rule answers none (`no_rule`), and its
/// `dapp-send` opens it. The selector counts only at the start of `data`.
#[test]
fn a_safe_route_needs_a_token_at_a_job() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("userData");
    std::fs::create_dir_all(&dir).unwrap();
    let selectors = ["0xd4d9bdcd", "0x468721a7", "0x5229073f"];
    let args = "55".repeat(32);
    let mut rules = Vec::new();
    for to in [TO, OTHER] {
        for selector in selectors {
            rules.push(json!({ "to": to, "selector": selector, "chainId": 100, "maxValue": "5" }));
        }
    }
    let grant = json!({ SITE: {
        "origin": SITE, "connectedAt": 1_762_000_000_000_u64, "lastUsed": 1_762_000_000_000_u64,
        "walletIndex": ACCOUNT, "chainId": 100,
        "autoApprove": { "signing": true, "transactions": rules },
    } });
    std::fs::write(dir.join("dapp-permissions.json"), grant.to_string()).unwrap();
    let mut world = World::start(root.path());
    let message = |len: usize| json!({ "message": format!("0x{}", "00".repeat(len)) });
    let refused_job = world.job(&shell(), "message", message(32), None);
    refused(&refused_job, "not_authorized", Some("no_token"));
    for len in [31, 33] {
        assert_eq!(
            job_of(&world.job(&shell(), "message", message(len), None)).len(),
            32
        );
    }
    let call = |to: &str, data: &str| {
        let mut tx = tx_with("0", data);
        tx["to"] = json!(to);
        json!({ "tx": tx })
    };
    for to in [TO, OTHER] {
        for selector in selectors {
            let payload = call(to, &format!("{selector}{args}"));
            let refused_job = world.job(&shell(), "transaction", payload.clone(), None);
            refused(&refused_job, "not_authorized", Some("no_token"));
            let wallet = world.token(&shell(), "wallet-send", payload.clone(), true);
            let opened = world.job(
                &shell(),
                "transaction",
                payload.clone(),
                Some(json!({ "token": wallet, "kind": "wallet-send" })),
            );
            assert_eq!(job_of(&opened).len(), 32);
            let ruled = world.job(
                &site(),
                "transaction",
                payload.clone(),
                Some(json!({ "standing": { "paused": false } })),
            );
            refused(&ruled, "not_authorized", Some("no_rule"));
            let dapp = world.token(&site(), "dapp-send", payload.clone(), true);
            let opened = world.job(
                &site(),
                "transaction",
                payload,
                Some(json!({ "token": dapp, "kind": "dapp-send", "handle": HANDLE })),
            );
            assert_eq!(job_of(&opened).len(), 32);
        }
        for data in [
            "0xd4d9bd".to_owned(),
            format!("0x00468721a7{args}"),
            format!("0x5229073e{args}"),
        ] {
            let opened = world.job(&shell(), "transaction", call(to, &data), None);
            assert_eq!(job_of(&opened).len(), 32);
        }
    }
}

/// A records file the OS won't read (its mode `000`) isn't a damaged one:
/// the core leaves it as it is and sends no `phone.lost`. A payment's job
/// is refused `storage` while it can't be read, nothing written; once it
/// reads, the next payment's job reads it first, its record is rechecked,
/// and the new answer is recorded beside it. Unix alone: on Windows a hold
/// at the start would keep `serve`'s walk from the file (the unit test
/// covers Windows).
#[cfg(unix)]
#[test]
fn a_records_file_the_os_wont_read_is_never_lost() {
    let root = tempfile::tempdir().unwrap();
    let one = records(1, WALL);
    write_records(root.path(), &one);
    let file = root.path().join("userData").join(FILE);
    let text = std::fs::read(&file).unwrap();
    let hash = fc_evm::to_hex(&one[0].hash);
    let Some(held) = Unreadable::make(&file) else {
        return;
    };
    let mut world = World::start(root.path());
    world.idle(Duration::from_millis(200));
    assert!(world.events.iter().all(|e| e["event"] != "phone.lost"));
    assert_eq!(world.read_count(&hash), 0);
    let refused = world.job(&shell(), "transaction", json!({ "tx": tx() }), None);
    assert_eq!(refused["error"]["code"], "storage", "{refused}");
    assert_eq!(
        refused["error"]["message"],
        "The phone payments could not be read"
    );
    drop(held);
    let names: Vec<_> = std::fs::read_dir(root.path().join("userData"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("phone-payments"))
        .collect();
    assert_eq!(names, [FILE]);
    assert_eq!(std::fs::read(&file).unwrap(), text);

    let job = world.shell_payment(tx());
    world.reads_of(&hash, 1);
    let paid = "0x".to_owned() + &"88".repeat(32);
    world.result(&job, TARGET, paid.into());
    let mut recorded = world.recorded();
    recorded.sort();
    let mut want = vec![one[0].job.text(), job];
    want.sort();
    assert_eq!(recorded, want);
}

/// Design 0025's rows (DSK-6c, Q35): under a desktop main that declares
/// `sends`, the core writes a phone payment's history row, from the job and
/// the chain's read, ends it at its own check, and main writes none.
#[cfg(feature = "testhooks")]
mod rows {
    use super::*;

    const RECEIPT_STATUS_OK: &str = "0x1";

    fn start(root: &Path) -> World {
        World::spawn_as(root, Hooks::new(root), &[], true)
    }

    fn checksummed(address: &str) -> String {
        fc_evm::checksum_address(&fc_evm::parse_address(address).unwrap())
    }

    /// An ERC-20 `transfer` of `amount` to `to`.
    fn transfer(to: &str, amount: u64) -> String {
        format!(
            "0xa9059cbb{:0>64}{:064x}",
            to.trim_start_matches("0x").to_lowercase(),
            amount
        )
    }

    fn receipt(hash: &str) -> Value {
        json!({
            "transactionHash": hash, "blockNumber": "0x79", "blockHash": format!("0x{}", "c0".repeat(32)),
            "status": RECEIPT_STATUS_OK, "gasUsed": "0x5208", "effectiveGasPrice": "0x6fc23ac00",
        })
    }

    /// The history, oldest first, as the chrome reads it.
    fn history(world: &mut World) -> Vec<Value> {
        let recent = world.call(&chrome(), "payments.get_recent", json!({}));
        let mut rows = recent["result"]["payments"].as_array().unwrap().clone();
        rows.sort_by_key(|row| row["id"].as_i64());
        rows
    }

    /// Plays main until row `index` of the history is `status`, the vault's
    /// clock, which the payments' receipt reads follow, going on 2 s at a
    /// time.
    fn waits_for(world: &mut World, index: usize, status: &str) -> Value {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            let rows = history(world);
            if rows.get(index).is_some_and(|row| row["status"] == status) {
                return rows[index].clone();
            }
            assert!(Instant::now() < until, "{rows:?}");
            let vault: u64 = std::fs::read_to_string(&world.hooks.vault)
                .unwrap()
                .parse()
                .unwrap();
            world.hooks.set_vault(vault + 2_000);
            world.idle(Duration::from_millis(100));
        }
    }

    /// Main's own payment job with `row`: the job's id.
    fn shell_payment_with(world: &mut World, tx: Value, row: Value) -> String {
        let params = json!({
            "account": ACCOUNT, "address": address(), "method": "transaction",
            "payload": { "tx": tx }, "target": TARGET, "row": row,
        });
        job_of(&world.call(&shell(), "phone.job", params))
    }

    fn no_phone_events(world: &World) {
        let told = world
            .events
            .iter()
            .filter(|e| e["event"] == "phone.checked" || e["event"] == "phone.lost");
        assert_eq!(told.count(), 0, "{:?}", world.events);
    }

    /// A payment the chain shows at its answer: a `pending` row, the reply
    /// naming it, then its receipt read at once (the vault's clock standing
    /// still, before any sweep) and written as any pending row's.
    /// The job's row names its kind, origin and main's display members;
    /// the rest is the core's: the phone account, what the bytes pay, the
    /// hash. Each write is told of with `send.changed`.
    #[test]
    fn a_verified_payment_gets_a_pending_row_and_its_receipt() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let row = json!({
            "origin": "freedom-agent", "metadata": { "source": "agent", "assetSymbol": "xDAI" },
        });
        let job = shell_payment_with(&mut world, tx(), row);
        world.txs.insert(hash(1), seen_tx());
        world.receipts.insert(hash(1), receipt(&hash(1)));
        let answer = world.result(&job, TARGET, hash(1).into());
        assert_eq!(
            answer["result"],
            json!({ "outcome": "verified", "hash": hash(1), "payment_id": 1 })
        );
        let rows = history(&mut world);
        assert_eq!(rows.len(), 1);
        let written = &rows[0];
        assert_eq!(written["status"], "pending");
        assert_eq!(written["kind"], "wallet-send");
        assert_eq!(written["chainId"], 100);
        assert_eq!(written["txHash"], hash(1));
        assert_eq!(written["fromAddress"], checksummed(&address()));
        assert_eq!(written["toAddress"], checksummed(TO));
        assert_eq!(written["asset"], Value::Null);
        assert_eq!(written["amount"], "5");
        assert_eq!(written["origin"], "freedom-agent");
        assert_eq!(
            written["metadata"],
            json!({ "source": "agent", "assetSymbol": "xDAI" })
        );
        assert_eq!(written["createdAt"], WALL);
        let until = Instant::now() + Duration::from_secs(10);
        let confirmed = loop {
            let row = history(&mut world).remove(0);
            if row["status"] == "confirmed" {
                break row;
            }
            assert!(Instant::now() < until, "{row}");
            world.idle(Duration::from_millis(100));
        };
        assert_eq!(confirmed["gasUsed"], "21000");
        assert!(world.events.iter().any(|e| e["event"] == "send.changed"));
        no_phone_events(&world);
    }

    /// A page's payment the chain doesn't show yet: an `unverified` row
    /// that keeps its job, a page's under its key, and what its ERC-20
    /// transfer pays. The core's check ends each row in it where
    /// `phone.checked` went to main: the same transaction `pending`, then
    /// its receipt; another `wrong-transaction`, with what was seen; none
    /// within its day `unknown`.
    #[test]
    fn an_unverified_payment_is_checked_in_its_row() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let data = transfer(OTHER, 7);
        let paid = tx_with("0", &data);
        let jobs: Vec<String> = (2..5u8)
            .map(|n| {
                let job = world.page_payment(paid.clone());
                world.sent(&job, TARGET);
                let answer = world.result(&job, TARGET, hash(n).into());
                assert_eq!(
                    answer["result"],
                    json!({ "outcome": "unverified", "hash": hash(n), "payment_id": n - 1 })
                );
                job
            })
            .collect();
        let rows = history(&mut world);
        for (row, job) in rows.iter().zip(&jobs) {
            assert_eq!(row["kind"], "dapp-send");
            assert_eq!(row["origin"], SITE);
            assert_eq!(row["asset"], checksummed(TO));
            assert_eq!(row["toAddress"], checksummed(OTHER));
            assert_eq!(row["amount"], "7");
            assert_eq!(row["status"], "unverified");
            assert_eq!(
                row["metadata"],
                json!({ "phoneCheck": { "state": "unverified", "job": job, "answeredAt": WALL } })
            );
        }
        // Checked a second into the wall clock.
        world.hooks.set_wall(WALL + 1_000);
        world.txs.insert(hash(2), seen("0x0", &data));
        let mut other = seen("0x0", &data);
        other["to"] = OTHER.into();
        world.txs.insert(hash(3), other.clone());
        let verified = waits_for(&mut world, 0, "pending");
        assert_eq!(
            verified["metadata"]["phoneCheck"],
            json!({ "state": "verified", "job": jobs[0], "answeredAt": WALL, "checkedAt": WALL + 1_000 })
        );
        let mismatch = waits_for(&mut world, 1, "wrong-transaction");
        let check = &mismatch["metadata"]["phoneCheck"];
        assert_eq!(check["state"], "mismatch");
        assert_eq!(check["code"], "wrong_transaction");
        assert_eq!(check["observed"]["to"], OTHER);
        assert_eq!(check["checkedAt"], WALL + 1_000);
        world.receipts.insert(hash(2), receipt(&hash(2)));
        waits_for(&mut world, 0, "confirmed");
        // The third's day runs out on the wall clock.
        world.hooks.set_wall(WALL + DAY + 1);
        let unknown = waits_for(&mut world, 2, "unknown");
        assert_eq!(unknown["metadata"]["phoneCheck"]["state"], "unknown");
        assert_eq!(
            unknown["metadata"]["phoneCheck"]["checkedAt"],
            WALL + DAY + 1
        );
        assert_eq!(history(&mut world)[1]["status"], "wrong-transaction");
        no_phone_events(&world);
    }

    /// A record the core couldn't save: the row is `unknown` and keeps the
    /// job with `durable: false`, and the core's check in memory ends it all
    /// the same.
    #[test]
    fn an_unsaved_record_is_checked_in_its_row_all_the_same() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        world.hooks.fail("phone:write");
        let job = world.page_payment(tx());
        let answer = world.result(&job, TARGET, hash(1).into());
        assert_eq!(
            answer["result"],
            json!({ "outcome": "unknown", "hash": hash(1), "durable": false, "payment_id": 1 })
        );
        let row = &history(&mut world)[0];
        assert_eq!(row["status"], "unknown");
        assert_eq!(
            row["metadata"]["phoneCheck"],
            json!({ "state": "unknown", "job": job, "answeredAt": WALL, "durable": false })
        );
        world.hooks.fail("");
        world.txs.insert(hash(1), seen_tx());
        let verified = waits_for(&mut world, 0, "pending");
        assert_eq!(verified["metadata"]["phoneCheck"]["state"], "verified");
        assert_eq!(verified["metadata"]["phoneCheck"]["durable"], false);
        no_phone_events(&world);
    }

    /// A row the history can't take at once (another program holds the
    /// file): the reply names none, and an `unverified` answer is told as
    /// `unknown`, since no row names its check then; a verified one keeps its
    /// outcome (0025's fallback). The rows are kept in order and written
    /// once the history is free (Codex's E2 on #802).
    #[test]
    fn a_row_that_cant_be_written_is_told() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let first = world.page_payment(tx());
        world.txs.insert(hash(1), seen_tx());
        assert_eq!(
            world.result(&first, TARGET, hash(1).into())["result"]["payment_id"],
            1
        );
        let held = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        let unseen = world.page_payment(tx());
        let answer = world.result(&unseen, TARGET, hash(2).into());
        assert_eq!(
            answer["result"],
            json!({ "outcome": "unknown", "hash": hash(2), "payment_id": null })
        );
        world.txs.insert(hash(3), seen_tx());
        let seen_at_once = world.page_payment(tx());
        let answer = world.result(&seen_at_once, TARGET, hash(3).into());
        assert_eq!(
            answer["result"],
            json!({ "outcome": "verified", "hash": hash(3), "payment_id": null })
        );
        held.execute_batch("ROLLBACK").unwrap();
        let verified = waits_for(&mut world, 2, "pending");
        assert_eq!(verified["txHash"], hash(3));
        let rows = history(&mut world);
        assert_eq!(
            (&rows[1]["txHash"], &rows[1]["status"]),
            (&json!(hash(2)), &json!("unverified"))
        );
    }

    /// `phone.job`'s `row` is held to `send.start`'s bounds, before anything
    /// is spent: a kind or an origin for a page's payment, whose row is the
    /// page's; a kind that isn't one of main's two; an origin empty or past
    /// 2,048; metadata that isn't an object, sets one of the core's members
    /// or the `dropped` sweep's, or is past 4 KiB; another member; a row for
    /// a signature. A page's display members go. Without `sends` there is no
    /// `row`.
    #[test]
    fn a_jobs_row_is_bounded_as_a_sends() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let payload = json!({ "tx": tx() });
        let page_job = |world: &mut World, row: Value| {
            let token = world.token(&site(), "dapp-send", payload.clone(), true);
            let authorization = json!({ "token": token, "kind": "dapp-send", "handle": HANDLE });
            let params = json!({
                "account": ACCOUNT, "address": address(), "method": "transaction",
                "payload": payload, "target": TARGET, "authorization": authorization,
                "row": row,
            });
            (world.call(&site(), "phone.job", params), authorization)
        };
        for row in [json!({ "kind": "dapp-send" }), json!({ "origin": SITE })] {
            let (refused_job, authorization) = page_job(&mut world, row);
            refused(&refused_job, "invalid_argument", None);
            // Its token burnt all the same.
            let again = world.job(&site(), "transaction", payload.clone(), Some(authorization));
            refused(&again, "not_authorized", Some("unknown_token"));
        }
        let (opened, _) = page_job(&mut world, json!({ "metadata": { "note": "shown" } }));
        let job = job_of(&opened);
        world.result(&job, TARGET, hash(1).into());
        assert_eq!(history(&mut world)[0]["metadata"]["note"], "shown");
        let long = "o".repeat(2049);
        let big = "b".repeat(4096);
        let shell_job = |world: &mut World, row: Value| {
            let params = json!({
                "account": ACCOUNT, "address": address(), "method": "transaction",
                "payload": { "tx": tx() }, "target": TARGET, "row": row,
            });
            world.call(&shell(), "phone.job", params)
        };
        for row in [
            json!({ "kind": "safe-send" }),
            json!({ "kind": "x402" }),
            json!({ "origin": "" }),
            json!({ "origin": long }),
            json!({ "metadata": [] }),
            json!({ "metadata": { "txFrom": address() } }),
            json!({ "metadata": { "txNonce": 3 } }),
            json!({ "metadata": { "txDroppedSeenAt": 1 } }),
            json!({ "metadata": { "phoneCheck": {} } }),
            json!({ "metadata": { "intentId": "payment-0" } }),
            json!({ "metadata": { "note": big } }),
            json!({ "status": "pending" }),
            json!([]),
        ] {
            refused(
                &shell_job(&mut world, row.clone()),
                "invalid_argument",
                None,
            );
        }
        let origin = "o".repeat(2048);
        let kept = shell_job(&mut world, json!({ "kind": "dapp-send", "origin": origin }));
        let job = job_of(&kept);
        world.result(&job, TARGET, hash(2).into());
        let row = &history(&mut world)[1];
        assert_eq!(
            (&row["kind"], &row["origin"]),
            (&json!("dapp-send"), &json!(origin))
        );
        let message = json!({
            "account": ACCOUNT, "address": address(), "method": "message",
            "payload": { "message": "0x68656c6c6f" }, "target": TARGET, "row": {},
        });
        refused(
            &world.call(&shell(), "phone.job", message),
            "invalid_argument",
            None,
        );
        // Without `sends`, main's job names no row.
        let root = tempfile::tempdir().unwrap();
        let mut world = World::start(root.path());
        let refused_row = shell_job(&mut world, json!({}));
        refused(&refused_row, "invalid_argument", None);
        assert!(
            refused_row["error"]["message"]
                .as_str()
                .unwrap()
                .contains("row")
        );
    }

    /// No row for an answer without a hash, for the phone's error, or for
    /// a transaction the chain shows at once and that isn't the one
    /// confirmed: main's bridge rejects each, and the reference writes none.
    #[test]
    fn no_row_without_a_payment_the_core_knows() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let job = world.page_payment(tx());
        world.sent(&job, TARGET);
        let answer = world.result(&job, TARGET, json!("0x1234"));
        assert_eq!(answer["result"], json!({ "outcome": "unknown" }));
        let job = world.page_payment(tx());
        world.sent(&job, TARGET);
        let answer = world.error(&job, TARGET, json!({ "rpc_code": 4001 }));
        assert_eq!(outcome(&answer), "failed");
        let job = world.page_payment(tx());
        let mut other = seen_tx();
        other["to"] = OTHER.into();
        world.txs.insert(hash(1), other);
        let answer = world.result(&job, TARGET, hash(1).into());
        refused(&answer, "not_authorized", Some("wrong_transaction"));
        assert!(history(&mut world).is_empty());
    }

    /// A check ends only a row that still waits on its job, whoever wrote
    /// it: one main wrote before the switch is ended as one of the core's
    /// own, and one no longer waiting is left as it is.
    #[test]
    fn a_check_ends_the_row_that_waits_on_its_job() {
        let root = tempfile::tempdir().unwrap();
        let recorded = records(2, WALL);
        write_records(root.path(), &recorded);
        let mut world = start(root.path());
        // Main's rows of the two records, as `tx-recorder.js` wrote them;
        // the second no longer waits (another writer took it).
        let history_file = root.path().join("userData/payment-history.sqlite");
        history(&mut world);
        let file = rusqlite::Connection::open(&history_file).unwrap();
        for (record, status) in recorded.iter().zip(["unverified", "unknown"]) {
            let metadata = json!({ "phoneCheck": {
                "state": "unverified", "job": record.job.text(), "answeredAt": WALL,
            } });
            file.execute(
                "INSERT INTO payments (kind, chain_id, tx_hash, amount, status, created_at, metadata)
                 VALUES ('dapp-send', 100, ?1, '5', ?2, ?3, ?4)",
                rusqlite::params![fc_evm::to_hex(&record.hash), status, WALL as i64, metadata.to_string()],
            )
            .unwrap();
        }
        drop(file);
        for record in &recorded {
            world
                .txs
                .insert(fc_evm::to_hex(&record.hash), seen("0x5", "0xabcd"));
        }
        let verified = waits_for(&mut world, 0, "pending");
        assert_eq!(verified["metadata"]["phoneCheck"]["state"], "verified");
        world.wait(|world| world.recorded().is_empty());
        world.idle(Duration::from_millis(200));
        let left = &history(&mut world)[1];
        assert_eq!(left["status"], "unknown");
        assert_eq!(left["metadata"]["phoneCheck"]["state"], "unverified");
        no_phone_events(&world);
    }

    /// A damaged file of records, where `phone.lost` went to main: every
    /// `unverified` row ends `unknown` with `lost: true`, and no other.
    #[test]
    fn lost_records_end_every_unverified_row() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let first = world.page_payment(tx());
        world.result(&first, TARGET, hash(1).into());
        let second = world.page_payment(tx());
        world.txs.insert(hash(2), seen_tx());
        world.result(&second, TARGET, hash(2).into());
        let World { core, hooks, .. } = world;
        drop(core);
        std::fs::write(root.path().join("userData").join(FILE), "not json").unwrap();
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        let lost = waits_for(&mut world, 0, "unknown");
        assert_eq!(lost["metadata"]["phoneCheck"]["lost"], true);
        assert_eq!(lost["metadata"]["phoneCheck"]["state"], "unknown");
        assert_eq!(history(&mut world)[1]["status"], "pending");
        no_phone_events(&world);
    }

    /// An otherwise idle profile: a row whose record is gone stays
    /// `unverified` until a day and 10 minutes after its answer, across a
    /// restart, then ends `unknown` on the core's own deadline. An earlier
    /// build's row, with no job, ends at the start.
    #[test]
    fn an_unverified_row_ends_a_day_and_ten_minutes_after_its_answer() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let job = world.page_payment(tx());
        assert_eq!(
            outcome(&world.result(&job, TARGET, hash(1).into())),
            "unverified"
        );
        let World { core, hooks, .. } = world;
        drop(core);
        std::fs::remove_file(root.path().join("userData").join(FILE)).unwrap();
        let file = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        file.execute(
            "INSERT INTO payments (kind, chain_id, amount, status, created_at) VALUES ('wallet-send', 100, '1', 'unverified', ?1)",
            rusqlite::params![WALL as i64],
        )
        .unwrap();
        drop(file);
        hooks.set_wall(WALL + 3_600_000);
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        let earlier = waits_for(&mut world, 1, "unknown");
        assert_eq!(earlier["metadata"]["phoneCheck"]["state"], "unknown");
        assert_eq!(history(&mut world)[0]["status"], "unverified");
        // A millisecond before, read at a start: it waits.
        let World { core, hooks, .. } = world;
        drop(core);
        hooks.set_wall(WALL + DAY + 10 * 60_000 - 1);
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        world.idle(Duration::from_millis(500));
        assert_eq!(history(&mut world)[0]["status"], "unverified");
        world.hooks.set_wall(WALL + DAY + 10 * 60_000);
        let ended = waits_for(&mut world, 0, "unknown");
        assert_eq!(
            ended["metadata"]["phoneCheck"],
            json!({
                "state": "unknown", "job": job, "answeredAt": WALL,
                "checkedAt": WALL + DAY + 10 * 60_000,
            })
        );
        no_phone_events(&world);
    }

    /// `vectors/sends-desktop.json`'s `phone`: the reference's history for
    /// one case, as the core's store answers it, with the core's job in
    /// JOB's place, and read under design 0025's differences: addresses
    /// checksummed, and no `erc20Method`.
    fn the_references(history: &Value, job: &str) -> Vec<Value> {
        let text = history.to_string().replace(&"a1".repeat(16), job);
        let mut rows: Vec<Value> = serde_json::from_str(&text).unwrap();
        for row in &mut rows {
            for member in ["fromAddress", "toAddress", "asset"] {
                if let Some(address) = row[member].as_str() {
                    row[member] = json!(checksummed(address));
                }
            }
            if let Some(metadata) = row["metadata"].as_object_mut() {
                metadata.remove("erc20Method");
            }
        }
        rows
    }

    /// The chain's view of `tx`, sent by the phone, as the generator's
    /// `shown` writes it.
    fn shown(tx: &Value, changes: &Value) -> Value {
        let value: u64 = tx["value"].as_str().unwrap().parse().unwrap();
        let mut seen = json!({
            "from": address(), "to": tx["to"], "value": format!("{value:#x}"),
            "input": tx["data"], "chainId": "0x64", "nonce": "0x3", "gas": "0x5208",
        });
        for (member, value) in changes.as_object().into_iter().flatten() {
            seen[member] = value.clone();
        }
        seen
    }

    /// Writes the reference's `rows` into the history, as main left them.
    fn writes_rows(root: &Path, rows: &[Value]) {
        let file =
            rusqlite::Connection::open(root.join("userData/payment-history.sqlite")).unwrap();
        for row in rows {
            let text = |member: &str| row[member].as_str().map(str::to_owned);
            file.execute(
                "INSERT INTO payments (id, kind, chain_id, tx_hash, from_address, to_address, asset, amount,
                 origin, url, status, created_at, confirmed_at, metadata)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                rusqlite::params![
                    row["id"].as_i64(), text("kind"), row["chainId"].as_i64(), text("txHash"),
                    text("fromAddress"), text("toAddress"), text("asset"), text("amount"),
                    text("origin"), text("url"), text("status"), row["createdAt"].as_i64(),
                    row["confirmedAt"].as_i64(),
                    (!row["metadata"].is_null()).then(|| row["metadata"].to_string()),
                ],
            )
            .unwrap();
        }
    }

    /// Plays main until the history is `expected`.
    fn history_is(world: &mut World, expected: &[Value], case: &str) {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            let rows = history(world);
            if rows == expected {
                return;
            }
            assert!(Instant::now() < until, "{case}:\n{rows:#?}\n{expected:#?}");
            let vault: u64 = std::fs::read_to_string(&world.hooks.vault)
                .unwrap()
                .parse()
                .unwrap();
            world.hooks.set_vault(vault + 2_000);
            world.idle(Duration::from_millis(100));
        }
    }

    /// Each case of `vectors/sends-desktop.json`'s `phone`, through the
    /// core: the job main opens with its row, the phone's answer at the
    /// case's clock, and each end as the core comes to it (its check of the
    /// transaction the chain shows, the record's day, a damaged file of
    /// records, the row's own deadline with the record gone, an earlier
    /// build's row at a start). After each, the core's history is the
    /// reference's, under the differences.
    #[test]
    fn the_phones_rows_are_the_references() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sends-desktop.json");
        let vectors: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let cases = vectors["phone"].as_array().unwrap();
        assert_eq!(cases.len(), 8);
        for case in cases {
            let id = case["id"].as_str().unwrap();
            assert_eq!(case["answeredAt"], WALL, "{id}");
            let root = tempfile::tempdir().unwrap();
            let mut world = start(root.path());
            let tx = json!({
                "type": 2, "chain_id": "100", "gas_limit": "90000", "to": case["tx"]["to"],
                "value": case["tx"]["value"], "data": case["tx"]["data"],
                "max_fee_per_gas": "30000000000", "max_priority_fee_per_gas": "2000000000",
            });
            let answer = &case["answer"];
            let hash = format!("0x{}", "22".repeat(32));
            let job = if answer["job"].is_null() {
                // An earlier build's row, which no job of the core's made:
                // the core finds it at its next start.
                assert!(history(&mut world).is_empty());
                writes_rows(root.path(), case["history"].as_array().unwrap());
                String::new()
            } else {
                let job = match case["job"]["context"].as_str() {
                    Some("page") => world.page_payment(tx.clone()),
                    _ => match &case["job"]["row"] {
                        Value::Null => world.shell_payment(tx.clone()),
                        row => shell_payment_with(&mut world, tx.clone(), row.clone()),
                    },
                };
                world.sent(&job, TARGET);
                if answer["phoneCheck"] == "verified" {
                    world
                        .txs
                        .insert(hash.clone(), shown(&case["tx"], &json!({})));
                }
                if answer["durable"] == false {
                    world.hooks.fail("phone:write");
                }
                let reply = world.result(&job, TARGET, json!(hash));
                world.hooks.fail("");
                assert_eq!(
                    reply["result"]["outcome"], case["recorded"]["phoneCheck"],
                    "{id}: {reply}"
                );
                assert_eq!(
                    reply["result"]["payment_id"], case["recorded"]["paymentId"],
                    "{id}: {reply}"
                );
                let expected = the_references(&case["history"], &job);
                assert_eq!(history(&mut world), expected, "{id}");
                job
            };
            for step in case["steps"].as_array().unwrap() {
                let at = WALL + step["at"].as_u64().unwrap();
                let expected = the_references(&step["history"], &job);
                match step["does"].as_str().unwrap() {
                    "checked" => {
                        world.hooks.set_wall(at);
                        match step["outcome"].as_str().unwrap() {
                            "verified" => {
                                world
                                    .txs
                                    .insert(hash.clone(), shown(&case["tx"], &json!({})));
                            }
                            "mismatch" => {
                                let seen = shown(&case["tx"], &step["seen"]);
                                assert_eq!(
                                    fc_approval::phone::Observed::of(&seen).to_json(),
                                    step["data"]["transaction"],
                                    "{id}"
                                );
                                world.txs.insert(hash.clone(), seen);
                            }
                            // The record's day runs out.
                            _ => {}
                        }
                    }
                    does => {
                        let World { core, hooks, .. } = world;
                        drop(core);
                        let records = root.path().join("userData").join(FILE);
                        match does {
                            "lost" => std::fs::write(&records, "not json").unwrap(),
                            "deadline" => std::fs::remove_file(&records).unwrap(),
                            _ => {}
                        }
                        hooks.set_wall(at);
                        world = World::spawn_as(root.path(), hooks, &[], true);
                    }
                }
                history_is(&mut world, &expected, &format!("{id} {}", step["does"]));
            }
            no_phone_events(&world);
        }
    }

    /// The statuses of the history's rows, by id, read from the file (the
    /// protocol's reader takes no lone surrogate).
    fn statuses(root: &Path) -> Vec<(i64, String)> {
        let file =
            rusqlite::Connection::open(root.join("userData/payment-history.sqlite")).unwrap();
        let mut read = file
            .prepare("SELECT id, status FROM payments ORDER BY id")
            .unwrap();
        read.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// Codex's A1 on #802: a check whose row the history can't end (another
    /// program holds the file) keeps its record, and comes again: once the
    /// file is free, the row ends as the check found, a verification and a
    /// mismatch alike, and after a restart too.
    #[test]
    fn a_check_the_history_cant_take_comes_again() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let same = world.page_payment(tx());
        world.result(&same, TARGET, hash(1).into());
        let other = world.page_payment(tx());
        world.result(&other, TARGET, hash(2).into());
        let history_file = root.path().join("userData/payment-history.sqlite");
        let held = rusqlite::Connection::open(&history_file).unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        world.txs.insert(hash(1), seen_tx());
        let mut another = seen_tx();
        another["to"] = OTHER.into();
        world.txs.insert(hash(2), another);
        world.reads_of(&hash(1), 2);
        world.reads_of(&hash(2), 2);
        // Decided, and kept: the records stay, and nothing is read again.
        world.wait(|world| decided(world).len() == 2);
        assert_eq!(world.recorded(), vec![same.clone(), other.clone()]);
        let reads = world.reads.len();
        world.idle(Duration::from_millis(300));
        assert_eq!(world.reads.len(), reads);
        held.execute_batch("ROLLBACK").unwrap();
        waits_for(&mut world, 0, "pending");
        waits_for(&mut world, 1, "wrong-transaction");
        world.wait(|world| world.recorded().is_empty());
        // And across a restart while the file is held.
        let third = world.page_payment(tx());
        world.result(&third, TARGET, hash(3).into());
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        world.txs.insert(hash(3), seen_tx());
        world.wait(|world| decided(world).len() == 1);
        let World { core, hooks, .. } = world;
        drop(core);
        held.execute_batch("ROLLBACK").unwrap();
        // The chain shows nothing now: only the decision ends the row.
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        let verified = waits_for(&mut world, 2, "pending");
        assert_eq!(verified["metadata"]["phoneCheck"]["state"], "verified");
        world.wait(|world| decided(world).is_empty() && world.recorded().is_empty());
        no_phone_events(&world);
    }

    /// The checks decided and not yet in the history, as the records file
    /// holds them on their records: each job and its end.
    fn decided(world: &World) -> Vec<(String, String)> {
        let Ok(bytes) = std::fs::read(world.file()) else {
            return Vec::new();
        };
        let Ok(file) = fc_approval::phone::read_file_with(&bytes) else {
            return Vec::new();
        };
        file.records
            .iter()
            .filter_map(|record| {
                let decided = record.decided.as_ref()?;
                Some((record.job.text(), decided.state().to_owned()))
            })
            .collect()
    }

    /// Codex's B1 on #802: a record whose day is over (the clock set back
    /// before its answer) is decided `unknown`, its waiting rule gone, while
    /// the history is held. The clock put right and the payment then visible
    /// change nothing: nothing reads it again, no "Always allow" is written,
    /// and the row ends `unknown` as decided, when it was decided.
    #[test]
    fn a_day_over_is_decided_once_and_grants_nothing() {
        let root = tempfile::tempdir().unwrap();
        let mut f = Flagged {
            world: World::spawn_as(root.path(), Hooks::new(root.path()), &["dapp"], true),
            selectors: 0,
        };
        f.connect();
        let (job, data) = f.job();
        f.unverified(&job, &hash(1));
        let held = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        f.world.hooks.set_wall(WALL - 100);
        f.world
            .wait(|world| decided(world) == [(job.clone(), "unknown".to_owned())]);
        f.world.hooks.set_wall(WALL + 1_000);
        f.world.txs.insert(hash(1), seen("0x5", &data));
        let reads = f.world.read_count(&hash(1));
        f.world.idle(Duration::from_millis(300));
        assert_eq!(f.world.read_count(&hash(1)), reads);
        held.execute_batch("ROLLBACK").unwrap();
        let ended = waits_for(&mut f.world, 0, "unknown");
        assert_eq!(
            ended["metadata"]["phoneCheck"],
            json!({ "state": "unknown", "job": job, "answeredAt": WALL, "checkedAt": WALL - 100 })
        );
        f.world
            .wait(|world| decided(world).is_empty() && world.recorded().is_empty());
        assert!(!f.has_rule(&data));
        no_phone_events(&f.world);
    }

    /// Codex's B2 on #802: a mismatch seen 50 ms before the record's day is
    /// over stays a mismatch, though the history is held until after it:
    /// only the row's end is written again, with what was seen.
    #[test]
    fn a_mismatch_decided_before_the_day_is_over_stays_one() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let job = world.page_payment(tx());
        world.result(&job, TARGET, hash(1).into());
        let held = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        world.hooks.set_wall(WALL + DAY - 50);
        let mut other = seen_tx();
        other["to"] = OTHER.into();
        world.txs.insert(hash(1), other);
        world.wait(|world| decided(world) == [(job.clone(), "mismatch".to_owned())]);
        world.hooks.set_wall(WALL + DAY + 1_000);
        world.idle(Duration::from_millis(300));
        held.execute_batch("ROLLBACK").unwrap();
        let ended = waits_for(&mut world, 0, "wrong-transaction");
        let check = &ended["metadata"]["phoneCheck"];
        assert_eq!(check["state"], "mismatch");
        assert_eq!(check["code"], "wrong_transaction");
        assert_eq!(check["observed"]["to"], OTHER);
        assert_eq!(check["checkedAt"], WALL + DAY - 50);
        no_phone_events(&world);
    }

    /// Codex's B3 on #802: a damaged records file's loss, found while the
    /// history is held, is kept beside the records: after a restart, once
    /// the history is free, its rows end `unknown` with `lost: true`, as
    /// found when it was found.
    #[test]
    fn a_loss_the_history_couldnt_take_is_kept_across_a_restart() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let job = world.page_payment(tx());
        world.result(&job, TARGET, hash(1).into());
        let World { core, hooks, .. } = world;
        drop(core);
        std::fs::write(root.path().join("userData").join(FILE), "not json").unwrap();
        let history_file = root.path().join("userData/payment-history.sqlite");
        let held = rusqlite::Connection::open(&history_file).unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        hooks.set_wall(WALL + 2_000);
        let world = World::spawn_as(root.path(), hooks, &[], true);
        let records = world.file();
        let until = Instant::now() + Duration::from_secs(30);
        let kept = |text: String| text.contains(r#""lost":1700000002000"#);
        while !std::fs::read_to_string(&records).is_ok_and(kept) {
            assert!(Instant::now() < until, "the loss is never kept");
            std::thread::sleep(Duration::from_millis(20));
        }
        let World { core, hooks, .. } = world;
        drop(core);
        held.execute_batch("ROLLBACK").unwrap();
        hooks.set_wall(WALL + 5_000);
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        let lost = waits_for(&mut world, 0, "unknown");
        let check = &lost["metadata"]["phoneCheck"];
        assert_eq!(
            (&check["lost"], &check["checkedAt"]),
            (&json!(true), &json!(WALL + 2_000))
        );
        no_phone_events(&world);
    }

    /// Codex's B4 on #802: where the history's next id would pass
    /// `Number.MAX_SAFE_INTEGER`, the row isn't written, and the answer
    /// names none.
    #[test]
    fn a_row_past_the_safe_ids_is_not_written() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let first = world.page_payment(tx());
        world.txs.insert(hash(1), seen_tx());
        let answer = world.result(&first, TARGET, hash(1).into());
        assert_eq!(answer["result"]["payment_id"], 1);
        let file = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        file.execute(
            "UPDATE sqlite_sequence SET seq = 9007199254740991 WHERE name = 'payments'",
            [],
        )
        .unwrap();
        drop(file);
        let next = world.page_payment(tx());
        world.txs.insert(hash(2), seen_tx());
        let answer = world.result(&next, TARGET, hash(2).into());
        assert_eq!(
            answer["result"],
            json!({ "outcome": "verified", "hash": hash(2), "payment_id": null })
        );
        assert_eq!(history(&mut world).len(), 1);
    }

    /// Codex's A2 on #802: a damaged records file whose rows the history
    /// can't end at once (another program holds it) ends them once it can,
    /// with `lost: true`, and no row of a payment answered after the loss,
    /// whose record the core holds.
    #[test]
    fn lost_records_end_their_rows_once_the_history_is_free() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let first = world.page_payment(tx());
        world.result(&first, TARGET, hash(1).into());
        let World { core, hooks, .. } = world;
        drop(core);
        std::fs::write(root.path().join("userData").join(FILE), "not json").unwrap();
        let history_file = root.path().join("userData/payment-history.sqlite");
        let held = rusqlite::Connection::open(&history_file).unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        // A payment after the loss, its record the core's; its row, as the
        // core would have written it, put in by the holder.
        let later = world.page_payment(tx());
        let answer = world.result(&later, TARGET, hash(2).into());
        assert_eq!(answer["result"]["payment_id"], Value::Null, "{answer}");
        let metadata =
            json!({ "phoneCheck": { "state": "unverified", "job": later, "answeredAt": WALL } });
        held.execute(
            "INSERT INTO payments (kind, chain_id, tx_hash, amount, status, created_at, metadata)
             VALUES ('dapp-send', 100, ?1, '5', 'unverified', ?2, ?3)",
            rusqlite::params![hash(2), WALL as i64, metadata.to_string()],
        )
        .unwrap();
        world.idle(Duration::from_millis(300));
        held.execute_batch("COMMIT").unwrap();
        let lost = waits_for(&mut world, 0, "unknown");
        assert_eq!(lost["metadata"]["phoneCheck"]["lost"], true);
        world.idle(Duration::from_millis(300));
        let rows = history(&mut world);
        assert_eq!(rows[1]["status"], "unverified");
        assert_eq!(rows[1]["metadata"]["phoneCheck"].get("lost"), None);
        no_phone_events(&world);
    }

    /// Codex's A4 on #802: a row an earlier writer left with text only
    /// JavaScript's JSON reader takes (a lone surrogate in its metadata)
    /// holds up no deadline: it ends at the start as a row with no job, and
    /// the other row's deadline comes.
    #[test]
    fn an_odd_row_holds_up_no_deadline() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let job = world.page_payment(tx());
        world.result(&job, TARGET, hash(1).into());
        let World { core, hooks, .. } = world;
        drop(core);
        std::fs::remove_file(root.path().join("userData").join(FILE)).unwrap();
        let file = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        file.execute(
            r#"INSERT INTO payments (kind, chain_id, amount, status, created_at, metadata)
               VALUES ('wallet-send', 100, '1', 'unverified', 1, '{"note":"\ud800"}')"#,
            [],
        )
        .unwrap();
        drop(file);
        hooks.set_wall(WALL + DAY + 10 * 60_000);
        let world = World::spawn_as(root.path(), hooks, &[], true);
        let until = Instant::now() + Duration::from_secs(30);
        while statuses(root.path()) != [(1, "unknown".to_owned()), (2, "unknown".to_owned())] {
            assert!(Instant::now() < until, "{:?}", statuses(root.path()));
            std::thread::sleep(Duration::from_millis(50));
        }
        let file = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        let metadata: String = file
            .query_row("SELECT metadata FROM payments WHERE id = 2", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(metadata.contains(r#""note":"\ud800""#), "{metadata}");
        drop(world);
    }

    /// Holds the core's next read of `hash`, and takes it.
    fn held_read(world: &mut World, hash: &str) -> Value {
        world.hold = true;
        let find = |world: &World| {
            world.held.iter().position(|read| {
                let body: Value =
                    serde_json::from_str(read["params"]["body"].as_str().unwrap()).unwrap();
                body["params"][0] == hash
            })
        };
        world.wait(|world| find(world).is_some());
        let index = find(world).unwrap();
        let read = world.held.remove(index);
        world.hold = false;
        for other in std::mem::take(&mut world.held) {
            world.answer_read(&other, None);
        }
        read
    }

    /// Codex's C1 on #802: a recheck's read that comes back once the
    /// record's day is over, by the clock then (100 ms before its answer, or
    /// a day after it), decides `unknown`, and grants no "Always allow",
    /// though it shows the payment.
    #[test]
    fn a_read_back_after_the_day_decides_unknown() {
        let root = tempfile::tempdir().unwrap();
        let mut f = Flagged {
            world: World::spawn_as(root.path(), Hooks::new(root.path()), &["dapp"], true),
            selectors: 0,
        };
        f.connect();
        for (n, at) in [(1u8, WALL - 100), (2, WALL + DAY)] {
            let (job, data) = f.job();
            f.unverified(&job, &hash(n));
            let read = held_read(&mut f.world, &hash(n));
            f.world.hooks.set_wall(at);
            f.world.answer_read(&read, Some(seen("0x5", &data)));
            let ended = waits_for(&mut f.world, usize::from(n) - 1, "unknown");
            assert_eq!(ended["metadata"]["phoneCheck"]["checkedAt"], at, "{n}");
            assert!(!f.has_rule(&data), "{n}");
            f.world.hooks.set_wall(WALL);
        }
        no_phone_events(&f.world);
    }

    /// Codex's C2 on #802: a decision whose save fails decided nothing: no
    /// row is touched, and the check comes again, in this run or after a
    /// restart, finding what the chain shows. A damaged file whose loss
    /// can't be written stays where it is, and is dealt with once it can.
    #[test]
    fn a_decision_the_records_cant_keep_is_none() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let job = world.page_payment(tx());
        world.result(&job, TARGET, hash(1).into());
        world.hooks.fail("phone:rename");
        let mut other = seen_tx();
        other["to"] = OTHER.into();
        world.txs.insert(hash(1), other);
        world.reads_of(&hash(1), 3);
        assert!(decided(&world).is_empty());
        assert_eq!(history(&mut world)[0]["status"], "unverified");
        // After a restart, the check comes again.
        let World {
            core, hooks, txs, ..
        } = world;
        drop(core);
        hooks.fail("");
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        world.txs = txs;
        waits_for(&mut world, 0, "wrong-transaction");
        // A damaged file, whose loss can't be written: it stays.
        let next = world.page_payment(tx());
        world.result(&next, TARGET, hash(2).into());
        let World { core, hooks, .. } = world;
        drop(core);
        let records = root.path().join("userData").join(FILE);
        std::fs::write(&records, "not json").unwrap();
        hooks.fail("phone:rename");
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        world.idle(Duration::from_millis(300));
        assert_eq!(std::fs::read_to_string(&records).unwrap(), "not json");
        assert_eq!(history(&mut world)[1]["status"], "unverified");
        world.hooks.fail("");
        let lost = waits_for(&mut world, 1, "unknown");
        assert_eq!(lost["metadata"]["phoneCheck"]["lost"], true);
        let aside = root
            .path()
            .join("userData")
            .join(format!("{FILE}.unreadable"));
        assert_eq!(std::fs::read_to_string(aside).unwrap(), "not json");
        no_phone_events(&world);
    }

    /// Codex's D1 on #802: a recheck's read that comes back once the
    /// record's day is over decides `unknown` whatever it found, nothing or
    /// an error included: a payment shown after the clock is put right
    /// grants no "Always allow".
    #[test]
    fn a_read_of_nothing_after_the_day_decides_unknown() {
        let root = tempfile::tempdir().unwrap();
        let mut f = Flagged {
            world: World::spawn_as(root.path(), Hooks::new(root.path()), &["dapp"], true),
            selectors: 0,
        };
        f.connect();
        for n in [1u8, 2] {
            let (job, data) = f.job();
            f.unverified(&job, &hash(n));
            // Read five times: the next recheck waits seconds.
            f.world.reads_of(&hash(n), 5);
            let read = held_read(&mut f.world, &hash(n));
            f.world.hooks.set_wall(WALL - 100);
            match n {
                1 => f.world.answer_read(&read, None),
                _ => f.world.core.send(&json!({
                    "type": "response", "id": read["id"],
                    "error": { "code": "network", "message": "the node failed" },
                })),
            }
            // Put right before the next recheck, the payment shown then.
            f.world.idle(Duration::from_millis(200));
            f.world.hooks.set_wall(WALL);
            f.world.txs.insert(hash(n), seen("0x5", &data));
            let ended = waits_for(&mut f.world, usize::from(n) - 1, "unknown");
            assert_eq!(
                ended["metadata"]["phoneCheck"]["checkedAt"],
                WALL - 100,
                "{n}"
            );
            assert!(!f.has_rule(&data), "{n}");
        }
        no_phone_events(&f.world);
    }

    /// Codex's C3 and C5 on #802: a records file the OS won't read is left
    /// as it is, never renamed, and no loss's rows are ended meanwhile;
    /// once it reads, its loss ends its rows, but the row of a job it holds
    /// (a later payment's).
    #[cfg(unix)]
    #[test]
    fn a_loss_waits_for_its_records_to_read() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        assert!(history(&mut world).is_empty());
        let World { core, hooks, .. } = world;
        drop(core);
        let later = records(1, WALL).remove(0);
        let text = fc_approval::phone::file_text_with(std::slice::from_ref(&later), Some(WALL - 1));
        let records_file = root.path().join("userData").join(FILE);
        std::fs::write(&records_file, &text).unwrap();
        let history_file =
            rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
                .unwrap();
        // Both rows made before the loss was found: the later payment's
        // is left for the job its record holds.
        for (job, created) in [("00".repeat(16), WALL - 5), (later.job.text(), WALL - 2)] {
            let metadata = json!({ "phoneCheck": { "state": "unverified", "job": job, "answeredAt": created } });
            history_file
                .execute(
                    "INSERT INTO payments (kind, chain_id, tx_hash, amount, status, created_at, metadata)
                     VALUES ('dapp-send', 100, ?1, '5', 'unverified', ?2, ?3)",
                    rusqlite::params![hash(7), created as i64, metadata.to_string()],
                )
                .unwrap();
        }
        drop(history_file);
        let Some(held) = unreadable(&records_file) else {
            return;
        };
        let mut world = World::spawn_as(root.path(), hooks, &[], true);
        world.idle(Duration::from_millis(500));
        assert_eq!(std::fs::read(&records_file).unwrap_or_default().len(), 0);
        let names: Vec<String> = std::fs::read_dir(root.path().join("userData"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !names.iter().any(|name| name.contains("unreadable")),
            "{names:?}"
        );
        drop(held);
        let lost = waits_for(&mut world, 0, "unknown");
        assert_eq!(lost["metadata"]["phoneCheck"]["lost"], true);
        assert_eq!(history(&mut world)[1]["status"], "unverified");
        assert_eq!(
            std::fs::read(&records_file).unwrap(),
            fc_approval::phone::file_text(&[later])
        );
        no_phone_events(&world);
    }

    /// `file` unreadable to the OS for this user until the guard drops;
    /// none where the test can't make it so (run as root, say).
    #[cfg(unix)]
    fn unreadable(file: &Path) -> Option<impl Drop> {
        use std::os::unix::fs::PermissionsExt as _;
        struct Held(PathBuf);
        impl Drop for Held {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o600));
            }
        }
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o000)).unwrap();
        let held = Held(file.to_owned());
        std::fs::read(file).is_err().then_some(held)
    }

    /// Codex's C7 on #802: while the history is busy, the core stops
    /// writing it for a while, so a dozen checks decided at once hold up
    /// nothing else: `vault.status` answers at once meanwhile, and each row
    /// ends once the history is free.
    #[test]
    fn a_busy_history_holds_up_nothing() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        let jobs: Vec<String> = (1..=12u8)
            .map(|n| {
                let job = world.page_payment(tx());
                world.result(&job, TARGET, hash(n).into());
                job
            })
            .collect();
        let held = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        for n in 1..=12u8 {
            world.txs.insert(hash(n), seen_tx());
        }
        let until = Instant::now() + Duration::from_secs(3);
        let mut slowest = Duration::ZERO;
        while Instant::now() < until {
            let asked = Instant::now();
            let status = world.call(&chrome(), "vault.status", json!({}));
            assert!(status["result"].is_object(), "{status}");
            slowest = slowest.max(asked.elapsed());
        }
        assert!(slowest < Duration::from_millis(1_500), "{slowest:?}");
        world.wait(|world| decided(world).len() == jobs.len());
        held.execute_batch("ROLLBACK").unwrap();
        for index in 0..jobs.len() {
            waits_for(&mut world, index, "pending");
        }
    }

    /// Codex's E2 on #802: with another program holding the history, 36
    /// answers read at once as not yet visible don't each wait on the loop
    /// for their rows: `vault.status` asked behind them answers well within
    /// its watchdog, each answer names no row (0025's fallback, `unknown`),
    /// and every row is written once the history is free.
    #[test]
    fn answers_at_once_under_a_held_history_hold_up_nothing() {
        let root = tempfile::tempdir().unwrap();
        let mut world = start(root.path());
        assert!(history(&mut world).is_empty());
        let jobs: Vec<String> = (0..36).map(|_| world.page_payment(tx())).collect();
        let held = rusqlite::Connection::open(root.path().join("userData/payment-history.sqlite"))
            .unwrap();
        held.execute_batch("BEGIN IMMEDIATE").unwrap();
        world.hold = true;
        let ids: Vec<u64> = jobs
            .iter()
            .enumerate()
            .map(|(n, job)| {
                let hash = format!("0x{:064x}", n + 1);
                world.send(
                    &chrome(),
                    "phone.result",
                    json!({ "job": job, "sender": TARGET, "result": hash }),
                )
            })
            .collect();
        world.wait(|world| world.held.len() == 36);
        for read in std::mem::take(&mut world.held) {
            world.answer_read(&read, None);
        }
        world.hold = false;
        let asked = Instant::now();
        let status = world.send(&chrome(), "vault.status", json!({}));
        world.wait(|world| world.responses.contains_key(&status));
        let took = asked.elapsed();
        assert!(took < Duration::from_secs(3), "{took:?}");
        world.wait(|world| ids.iter().all(|id| world.responses.contains_key(id)));
        for id in &ids {
            let answer = &world.responses[id]["result"];
            assert_eq!(answer["payment_id"], Value::Null, "{answer}");
            assert_eq!(answer["outcome"], "unknown", "{answer}");
        }
        held.execute_batch("ROLLBACK").unwrap();
        let until = Instant::now() + Duration::from_secs(30);
        while history(&mut world).len() < 36 {
            assert!(Instant::now() < until);
            world.idle(Duration::from_millis(100));
        }
        let rows = history(&mut world);
        assert!(rows.iter().all(|row| row["status"] == "unverified"));
    }
}
