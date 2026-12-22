//! The wallet's intent records in the core (design 0013, "The intent
//! journal"; PRF-5e-3): vectors/stores.json's `intents`, which the pinned
//! reference's intent-store.js produced, replayed over the wire, each
//! file byte for byte, with `run` written as main passes it; the reads a
//! fresh load gives, served from main's file before `intents` is in
//! `store_moved`, and every write `not_moved` then; main's alone; members
//! checked before the rules; a failed append, admission compaction and
//! `withdraw_origin` compaction; a damaged file set aside.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::PathBuf;

use fc_json::JsValue;
use serde_json::{Value, json};

const FILE: &str = "wallet-intents.jsonl";
const WRITE_FAIL: &str = "FREEDOM_CORED_TEST_GRANT_WRITE_FAIL";
const WRITES: [&str; 9] = [
    "intents.commit",
    "intents.handoff",
    "intents.outcome",
    "intents.settle",
    "intents.void",
    "intents.retire",
    "intents.track",
    "intents.withdraw_origin",
    "intents.compact",
];
const READS: [&str; 10] = [
    "intents.get",
    "intents.by_key",
    "intents.held",
    "intents.list",
    "intents.held_nonces",
    "intents.usage",
    "intents.void_refusal",
    "intents.held_page",
    "intents.fields",
    "intents.hashes",
];
/// The run a fresh load's void refusals are asked for (the vectors').
const LOAD_RUN: &str = "00000000-0000-4000-8000-000000900001";

static UNDEFINED: JsValue = JsValue::Undefined;

fn intents() -> JsValue {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/stores.json");
    let all = fc_json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    all.get("intents").unwrap().clone()
}

fn field<'a>(value: &'a JsValue, key: &str) -> &'a JsValue {
    value.get(key).unwrap_or(&UNDEFINED)
}

fn items(value: &JsValue) -> &[JsValue] {
    value.as_array().expect("an array")
}

/// A vector value as the wire's JSON.
fn wire(value: &JsValue) -> Value {
    serde_json::from_str(&value.stringify()).unwrap()
}

/// The journal's bytes for these records.
fn lines(records: &[JsValue]) -> Vec<u8> {
    records
        .iter()
        .flat_map(|r| fc_store::journal::encode_line(r).unwrap())
        .collect()
}

/// A reference argument object as `intents.*`'s members: snake_case, the
/// reference's handoff answer dropped, `run` added.
fn members(call: &JsValue, run: Option<&str>) -> String {
    let mut props: Vec<(fc_json::JsString, JsValue)> = Vec::new();
    if let JsValue::Object(given) = call {
        for (key, value) in given {
            let key = match key.to_string().as_str() {
                "result" => continue,
                "intentId" => "intent_id".to_owned(),
                "chainId" => "chain_id".to_owned(),
                "handoffId" => "handoff_id".to_owned(),
                "reasonClass" => "reason_class".to_owned(),
                "unreadSince" => "unread_since".to_owned(),
                other => other.to_owned(),
            };
            props.push((key.as_str().into(), value.clone()));
        }
    }
    if let Some(run) = run {
        props.push(("run".into(), JsValue::string(run)));
    }
    JsValue::Object(props).stringify()
}

fn code(response: &Value) -> &str {
    response["error"]["code"].as_str().unwrap_or("")
}

/// A profile, the files the hooks read, and the core running on it.
struct Main {
    _root: tempfile::TempDir,
    data: PathBuf,
    locks: PathBuf,
    grant_root: PathBuf,
    hooks: PathBuf,
    core: Option<common::Core>,
    next_id: u64,
    moved: Vec<&'static str>,
}

impl Main {
    fn new(moved: &[&'static str]) -> Main {
        let (root, data, locks) = common::dirs();
        let grant_root = root.path().join("userData");
        std::fs::create_dir_all(&grant_root).unwrap();
        let hooks = root.path().join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        Main {
            _root: root,
            data,
            locks,
            grant_root,
            hooks,
            core: None,
            next_id: 10,
            moved: moved.to_vec(),
        }
    }

    fn hook(&self, name: &str) -> PathBuf {
        self.hooks.join(name)
    }

    fn set(&self, name: &str, text: &str) {
        std::fs::write(self.hook(name), text).unwrap();
    }

    fn start(&mut self) -> Value {
        self.core = None;
        let env = [
            ("clock", "FREEDOM_CORED_TEST_WALL_CLOCK"),
            ("ids", "FREEDOM_CORED_TEST_INTENT_IDS"),
            ("limits", "FREEDOM_CORED_TEST_INTENT_LIMITS"),
            ("fail", WRITE_FAIL),
        ]
        .map(|(file, var)| (var, self.hook(file).to_string_lossy().into_owned()));
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let mut core = common::spawn_env("serve", &self.data, &self.locks, &[], &env);
        assert_eq!(core.grant_root, self.grant_root);
        core.store_moved = self.moved.clone();
        let hello = core.hello();
        assert!(hello.get("result").is_some(), "{hello}");
        self.core = Some(core);
        hello
    }

    fn send(&mut self, context: &str, method: &str, params: &str) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let payload = format!(
            r#"{{"type":"request","id":{id},"method":"{method}","params":{params},"context":{context}}}"#
        );
        let core = self.core.as_mut().expect("a core runs");
        core.send_raw(&common::raw_frame(1, payload.as_bytes()));
        core.response(id)
    }

    /// A request from main, its members as JSON text (a vector's numbers
    /// reach the core exactly as JS writes them).
    fn call(&mut self, method: &str, params: &str) -> Value {
        self.send(r#"{"caller":"shell"}"#, method, params)
    }

    fn result(&mut self, method: &str, params: &str) -> Value {
        let response = self.call(method, params);
        assert!(response.get("result").is_some(), "{method}: {response}");
        response["result"].clone()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.grant_root.join(name)
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.path(FILE)).unwrap_or_default()
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.grant_root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

/// The views a fresh load gives (a step's `load`), read from a core that
/// main's file wasn't handed to.
fn check_load(reader: &mut Main, name: &str, load: &JsValue) {
    assert!(
        matches!(field(load, "reason"), JsValue::Null),
        "{name}: a step's file is never damaged"
    );
    let list = reader.result("intents.list", "{}");
    assert_eq!(list["intents"], wire(field(load, "list")), "{name}: list");
    let held: Vec<Value> = reader.result("intents.held", "{}")["intents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["intentId"].clone())
        .collect();
    assert_eq!(Value::from(held), wire(field(load, "held")), "{name}: held");
    for entry in items(field(load, "by_key")) {
        let key = JsValue::Object(vec![("key".into(), field(entry, "key").clone())]);
        let found = reader.result("intents.by_key", &key.stringify());
        assert_eq!(
            found["intent"]
                .get("intentId")
                .cloned()
                .unwrap_or(Value::Null),
            wire(field(entry, "id")),
            "{name}: by_key"
        );
    }
    for entry in items(field(load, "held_nonces")) {
        let params = format!(
            r#"{{"chain_id":{},"sender":{}}}"#,
            field(entry, "chain_id").stringify(),
            field(entry, "sender").stringify()
        );
        let nonces = reader.result("intents.held_nonces", &params);
        assert_eq!(
            nonces["nonces"],
            wire(field(entry, "nonces")),
            "{name}: held_nonces"
        );
    }
    let views = list["intents"].as_array().unwrap().clone();
    for (view, refusal) in views.iter().zip(items(field(load, "void_refusal"))) {
        let params = json!({ "intent_id": view["intentId"], "run": LOAD_RUN }).to_string();
        let ours = reader.result("intents.void_refusal", &params);
        assert_eq!(ours["refusal"], wire(refusal), "{name}: void_refusal");
    }
    let usage = reader.result("intents.usage", "{}")["usage"].clone();
    let theirs = wire(field(load, "usage"));
    for key in ["owed", "budget", "limit"] {
        assert_eq!(usage[key], theirs[key], "{name}: usage.{key}");
    }
    // Main's file as it is: nothing compacted before the name.
    assert_eq!(
        usage["file"],
        json!(reader.bytes().len()),
        "{name}: usage.file"
    );
}

/// One step through the moved core: its refusal, if any.
fn step(main: &mut Main, name: &str, step: &JsValue, limits: &mut JsValue) -> Option<Value> {
    let op = field(step, "op").as_str().unwrap();
    let run = field(step, "run").as_str().unwrap();
    let call = field(step, "call");
    main.set("clock", &field(step, "at").stringify());
    let uuids: Vec<&str> = items(field(step, "uuids"))
        .iter()
        .map(|u| u.as_str().unwrap())
        .collect();
    main.set("ids", &uuids.join("\n"));
    let (method, params) = match op {
        "restart" => {
            if let JsValue::Object(_) = field(field(step, "args"), "limits") {
                *limits = field(field(step, "args"), "limits").clone();
            }
            main.set("limits", &limits.stringify());
            main.start();
            // The load, at the first request, as the reference's at start.
            main.result("intents.get", r#"{"intent_id":"none-such-id"}"#);
            return None;
        }
        "compact" => ("intents.compact".to_owned(), "{}".to_owned()),
        "withdrawOrigin" => ("intents.withdraw_origin".to_owned(), members(call, None)),
        "commit" | "handoff" | "outcome" | "settle" | "void" | "retire" | "track" => {
            (format!("intents.{op}"), members(call, Some(run)))
        }
        other => panic!("unknown op {other}"),
    };
    let response = main.call(&method, &params);
    if response.get("error").is_some() {
        return Some(response);
    }
    let result = &response["result"];
    match op {
        "withdrawOrigin" => assert_eq!(result["withdrawn"], wire(field(call, "result")), "{name}"),
        "handoff" => assert_eq!(result["handoff"], wire(field(call, "result")), "{name}"),
        "compact" => assert_eq!(result, &json!({}), "{name}"),
        _ => {
            let id = &result["intent"]["intentId"];
            let get = main.result("intents.get", &json!({ "intent_id": id }).to_string());
            assert_eq!(
                result["intent"], get["intent"],
                "{name}: a write answers get"
            );
        }
    }
    None
}

/// Every step of every run, over the wire: the refusal (code and message),
/// the file byte for byte (so each line's `run` is main's), and the live
/// views; and after each step, a core main's file wasn't handed to reads
/// it as a fresh load does.
#[test]
fn every_vector_step_through_the_daemon() {
    let vectors = intents();
    let (mut refused, mut type_errors, mut restarts) = (0, 0, 0);
    for run in items(field(&vectors, "runs")) {
        let run_name = field(run, "name").as_str().unwrap();
        let mut limits = match field(run, "limits") {
            JsValue::Object(_) => field(run, "limits").clone(),
            _ => JsValue::Object(vec![]),
        };
        let mut main = Main::new(&["intents"]);
        main.set("limits", &limits.stringify());
        let hello = main.start();
        assert_eq!(hello["result"]["store_moved"], json!(["intents"]));
        let mut reader = Main::new(&[]);
        reader.start();
        for (i, s) in items(field(run, "steps")).iter().enumerate() {
            let name = format!("{run_name} step {i} ({})", field(s, "op").as_str().unwrap());
            restarts += usize::from(field(s, "op").as_str() == Some("restart"));
            let error = step(&mut main, &name, s, &mut limits);
            match (error, field(s, "refusal")) {
                (None, JsValue::Null) => {}
                (Some(e), JsValue::Null) => panic!("{name}: refused {e}"),
                (None, theirs) => panic!("{name}: written, refused as {theirs:?}"),
                (Some(e), theirs) => {
                    refused += 1;
                    let theirs_code = field(theirs, "code").as_str().unwrap();
                    assert_eq!(code(&e), "invalid_argument", "{name}: {e}");
                    if theirs_code.is_empty() {
                        // JavaScript's own TypeError: the members' check.
                        type_errors += 1;
                        assert_eq!(e["error"]["message"], "Invalid parameters", "{name}");
                        assert!(e["error"].get("data").is_none(), "{name}: {e}");
                    } else {
                        assert_eq!(e["error"]["data"]["code"], theirs_code, "{name}: {e}");
                        assert_eq!(
                            e["error"]["message"],
                            wire(field(theirs, "message")),
                            "{name}"
                        );
                    }
                }
            }
            assert_eq!(
                String::from_utf8(main.bytes()).unwrap(),
                String::from_utf8(lines(items(field(s, "records")))).unwrap(),
                "{name}: the file"
            );
            let live = field(s, "live");
            if !matches!(live, JsValue::Null) {
                let list = main.result("intents.list", "{}");
                assert_eq!(list["intents"], wire(field(live, "list")), "{name}: list");
                // Asked only where the reference asked: usage sizes snapshots.
                let usage = main.result("intents.usage", "{}");
                assert_eq!(usage["usage"], wire(field(live, "usage")), "{name}: usage");
                let run_id = field(s, "run").as_str().unwrap();
                let views = list["intents"].as_array().unwrap().clone();
                for (view, refusal) in views.iter().zip(items(field(live, "void_refusal"))) {
                    let params = json!({ "intent_id": view["intentId"], "run": run_id });
                    let ours = main.result("intents.void_refusal", &params.to_string());
                    assert_eq!(ours["refusal"], wire(refusal), "{name}: void_refusal");
                }
            }
            std::fs::write(reader.path(FILE), main.bytes()).unwrap();
            reader.set("limits", &limits.stringify());
            check_load(&mut reader, &name, field(s, "load"));
        }
    }
    assert!(refused >= 30, "{refused} refusals");
    assert_eq!(type_errors, 3, "the reference's TypeErrors");
    assert!(restarts >= 9, "{restarts} restarts");
}

/// Replays a run's first `upto` steps on a moved core.
fn replay(run_name: &str, upto: usize) -> (Main, Vec<JsValue>) {
    let vectors = intents();
    let run = items(field(&vectors, "runs"))
        .iter()
        .find(|r| field(r, "name").as_str() == Some(run_name))
        .unwrap()
        .clone();
    let steps = items(field(&run, "steps")).to_vec();
    let mut limits = match field(&run, "limits") {
        JsValue::Object(_) => field(&run, "limits").clone(),
        _ => JsValue::Object(vec![]),
    };
    let mut main = Main::new(&["intents"]);
    main.set("limits", &limits.stringify());
    main.start();
    for s in &steps[..upto] {
        step(&mut main, run_name, s, &mut limits);
    }
    (main, steps)
}

fn failed_write(response: &Value) {
    assert_eq!(code(response), "storage", "{response}");
    assert_eq!(
        response["error"]["message"],
        "Could not save the wallet's payment record."
    );
    assert_eq!(response["error"]["data"]["code"], "INTENT_WRITE_FAILED");
    assert_eq!(response["error"]["data"]["store"], "intents");
}

/// A failed append (its write, its fsync) answers `INTENT_WRITE_FAILED`,
/// the file and the records as they were, and the next write goes
/// through. A cut back that fails too leaves the journal broken: every
/// write fails until the core opens it again, and the line whose fsync
/// failed, whole, stays: the reopened journal accepts it, as the
/// reference's does, and the load folds that handoff into `possiblySent`.
#[test]
fn a_failed_append_changes_nothing() {
    let (mut main, steps) = replay("lifecycle", 2);
    let handoff = &steps[2];
    assert_eq!(field(handoff, "op").as_str(), Some("handoff"));
    let params = members(field(handoff, "call"), field(handoff, "run").as_str());
    let before = main.bytes();
    let list = main.result("intents.list", "{}");
    for fail in ["intents:write", "intents:fsync"] {
        main.set("fail", fail);
        main.set("ids", "00000000-0000-4000-8000-0000000000aa");
        failed_write(&main.call("intents.handoff", &params));
        assert_eq!(main.bytes(), before, "{fail}");
        assert_eq!(main.result("intents.list", "{}"), list, "{fail}");
    }
    main.set("fail", "intents:fsync\nintents:truncate");
    failed_write(&main.call("intents.handoff", &params));
    main.set("fail", "");
    failed_write(&main.call("intents.handoff", &params));
    assert_eq!(main.result("intents.list", "{}"), list);
    // Opened again by a new core. The fsync failed after the whole line
    // was written, and the cut back failed too, so the line stays: the
    // reopened journal accepts it, as the reference's does, and the load
    // folds that handoff, never answered, into `possiblySent`.
    main.start();
    let records = std::fs::read_to_string(main.path(FILE)).unwrap();
    assert_eq!(
        records.matches(r#""type":"handoff""#).count(),
        1,
        "the failed handoff's line kept: {records}"
    );
    let id: Value = serde_json::from_str(&params).unwrap();
    let get = main.result(
        "intents.get",
        &json!({ "intent_id": id["intent_id"] }).to_string(),
    );
    let intent = &get["intent"];
    assert_eq!(intent["recovered"], true, "{get}");
    assert_eq!(intent["handoffs"], json!([]), "{get}");
    assert_eq!(intent["handoffCount"], 1, "{get}");
    assert_eq!(intent["possiblySent"], true, "{get}");
    main.set("ids", "00000000-0000-4000-8000-0000000000ab");
    main.result("intents.handoff", &params);
    let records = std::fs::read_to_string(main.path(FILE)).unwrap();
    assert!(records.ends_with("\n") && records.contains("0000000000ab"));
}

/// A commit whose fsync and cut back both failed: its whole line stays,
/// so the reopened journal holds the intent, recovered, and a retry under
/// another id for the same nonce is refused: no two intents claim it.
#[test]
fn a_failed_commit_kept_on_reopen_holds_its_nonce() {
    let (mut main, steps) = replay("lifecycle", 0);
    let commit = &steps[0];
    assert_eq!(field(commit, "op").as_str(), Some("commit"));
    let params = members(field(commit, "call"), field(commit, "run").as_str());
    main.set("clock", &field(commit, "at").stringify());
    main.set("fail", "intents:fsync\nintents:truncate");
    main.set("ids", "00000000-0000-4000-8000-0000000000c1");
    failed_write(&main.call("intents.commit", &params));
    main.set("fail", "");
    main.start();
    main.set("clock", &field(commit, "at").stringify());
    let list = main.result("intents.list", "{}");
    assert_eq!(list["intents"].as_array().map(Vec::len), Some(1), "{list}");
    assert_eq!(list["intents"][0]["recovered"], true, "{list}");
    main.set("ids", "00000000-0000-4000-8000-0000000000c2");
    let retry = main.call("intents.commit", &params);
    assert_eq!(code(&retry), "invalid_argument", "{retry}");
    assert!(
        retry["error"]["data"]["code"]
            .as_str()
            .is_some_and(|c| c.starts_with("INTENT_")),
        "{retry}"
    );
    let list = main.result("intents.list", "{}");
    assert_eq!(list["intents"].as_array().map(Vec::len), Some(1), "{list}");
}

/// A commit that needs the file compacted first: a failed compaction
/// answers `INTENT_WRITE_FAILED` with nothing changed, and the same commit
/// then compacts and writes as the reference does.
#[test]
fn a_failed_admission_compaction_changes_nothing() {
    let (mut main, steps) = replay("a commit that needs room", 13);
    let commit = &steps[13];
    let before = main.bytes();
    let list = main.result("intents.list", "{}");
    let params = members(field(commit, "call"), field(commit, "run").as_str());
    let ids = items(field(commit, "uuids"))[0]
        .as_str()
        .unwrap()
        .to_owned();
    main.set("clock", &field(commit, "at").stringify());
    for fail in ["intents:write", "intents:fsync", "intents:rename"] {
        main.set("fail", fail);
        main.set("ids", &ids);
        failed_write(&main.call("intents.commit", &params));
        assert_eq!(main.bytes(), before, "{fail}");
        assert_eq!(main.result("intents.list", "{}"), list, "{fail}");
    }
    main.set("fail", "");
    main.set("ids", &ids);
    main.result("intents.commit", &params);
    assert_eq!(main.bytes(), lines(items(field(commit, "records"))));
}

/// `withdraw_origin` whose compaction fails puts the origin back; a void
/// whose compaction fails still answers the void, its line appended.
#[test]
fn compactions_that_fail_after_a_change() {
    let (mut main, steps) = replay("void and recovery", 8);
    let held = main.result("intents.held", "{}")["intents"]
        .as_array()
        .unwrap()
        .clone();
    let with_origin = held
        .iter()
        .find(|v| v["context"]["origin"].is_string())
        .expect("a held intent with a site")["intentId"]
        .clone();
    let params = json!({ "intent_id": with_origin }).to_string();
    main.set("fail", "intents:rename");
    let response = main.call("intents.withdraw_origin", &params);
    assert_eq!(code(&response), "storage", "{response}");
    let get = main.result("intents.get", &params);
    assert!(get["intent"]["context"]["origin"].is_string(), "{get}");
    main.set("fail", "");
    assert_eq!(
        main.result("intents.withdraw_origin", &params)["withdrawn"],
        true
    );
    let get = main.result("intents.get", &params);
    assert_eq!(get["intent"]["context"]["origin"], Value::Null);
    // A void (the lifecycle's own) with its compaction failing.
    let (mut main, steps2) = replay("refusals", 8);
    let void = steps2
        .iter()
        .position(|s| {
            field(s, "op").as_str() == Some("void") && matches!(field(s, "refusal"), JsValue::Null)
        })
        .unwrap();
    assert_eq!(void, 8, "the refusals run's void");
    let s = &steps2[void];
    let before = main.bytes();
    main.set("fail", "intents:rename");
    main.set("clock", &field(s, "at").stringify());
    let answer = main.result(
        "intents.void",
        &members(field(s, "call"), field(s, "run").as_str()),
    );
    assert_eq!(answer["intent"]["state"], "voided");
    let after = String::from_utf8(main.bytes()).unwrap();
    assert!(after.starts_with(std::str::from_utf8(&before).unwrap()));
    assert!(after[before.len()..].contains(r#""type":"void""#));
    drop(steps);
}

/// Before `intents` is named: every write answers `not_moved`, whatever
/// its members, and nothing in `grant_root` changes (a damaged file and a
/// torn tail included); reads are served, a damaged file reading as empty.
/// Not echoed.
#[test]
fn before_the_name_main_writes_it() {
    let mut main = Main::new(&["vault_meta"]);
    let torn = b"{\"v\":1,\"sha256\":\"00\",\"record\":{}}\n{\"v\":1,\"sha";
    std::fs::write(main.path(FILE), torn).unwrap();
    let hello = main.start();
    let echo = hello["result"]["store_moved"].as_array().unwrap();
    assert!(!echo.contains(&json!("intents")), "{hello}");
    let names = main.names();
    for method in WRITES {
        for params in [r#"{}"#, r#"{"intent_id":7}"#, r#"[1]"#] {
            let response = main.call(method, params);
            assert_eq!(code(&response), "not_moved", "{method}: {response}");
            assert_eq!(response["error"]["data"]["store"], "intents");
        }
    }
    assert_eq!(main.names(), names);
    assert_eq!(main.bytes(), torn);
    assert_eq!(main.result("intents.list", "{}")["intents"], json!([]));
    assert_eq!(
        main.result("intents.usage", "{}")["usage"],
        json!({ "file": 0, "owed": 0, "budget": 0, "limit": 8388608 })
    );
    assert_eq!(main.bytes(), torn);
    assert_eq!(main.names(), names);
}

/// Every method is main's: the chrome and a page get `forbidden`, with the
/// store moved or not, and nothing is written.
#[test]
fn every_method_is_mains() {
    for moved in [&["intents"][..], &[][..]] {
        let mut main = Main::new(moved);
        main.start();
        for method in WRITES.iter().chain(&READS) {
            for context in [
                r#"{"caller":"chrome"}"#,
                r#"{"caller":"page","page":{"origin":"https://a.example","top_origin":"https://a.example","frame":1,"navigation":1,"agent":false}}"#,
            ] {
                let response = main.send(context, method, "{}");
                assert_eq!(
                    code(&response),
                    "forbidden",
                    "{method} {context}: {response}"
                );
            }
        }
        assert!(!main.path(FILE).exists());
    }
}

/// Members are checked before the rules: an unknown member, a missing
/// one, or one of another JSON type than main passes is `invalid_argument`
/// ("Invalid parameters", no `data.code`), and nothing is written; `run`
/// must have the reference's id form.
#[test]
fn members_are_checked_first() {
    let mut main = Main::new(&["intents"]);
    main.start();
    let run = r#""00000000-0000-4000-8000-000000000001""#;
    let id = r#""00000000-0000-4000-8000-000000000002""#;
    let bad = [
        ("intents.handoff", format!(r#"{{"intent_id":{id}}}"#)),
        (
            "intents.handoff",
            format!(r#"{{"run":"short","intent_id":{id}}}"#),
        ),
        (
            "intents.handoff",
            format!(r#"{{"run":7,"intent_id":{id}}}"#),
        ),
        (
            "intents.handoff",
            format!(r#"{{"run":{run},"intent_id":{{"toString":1}}}}"#),
        ),
        (
            "intents.handoff",
            format!(r#"{{"run":{run},"intent_id":{id},"extra":1}}"#),
        ),
        (
            "intents.handoff",
            format!(r#"{{"run":{run},"intentId":{id}}}"#),
        ),
        (
            "intents.void",
            format!(r#"{{"run":{run},"intent_id":{id}}}"#),
        ),
        (
            "intents.void",
            format!(r#"{{"run":{run},"intent_id":{id},"lock":"yes"}}"#),
        ),
        (
            "intents.settle",
            format!(r#"{{"run":{run},"intent_id":{id},"label":"paid","block":1,"hashes":"abc"}}"#),
        ),
        (
            "intents.retire",
            format!(r#"{{"run":{run},"intent_id":{id},"block":1,"hashes":[{{}}],"lock":true}}"#),
        ),
        (
            "intents.retire",
            format!(r#"{{"run":{run},"intent_id":{id},"block":1,"lock":true}}"#),
        ),
        (
            "intents.commit",
            format!(
                r#"{{"run":{run},"chain_id":"1","sender":"0x","nonce":0,"hash":"0x","raw":"0x","via":"original"}}"#
            ),
        ),
        ("intents.get", r#"{"intent_id":2}"#.to_owned()),
        ("intents.get", r#"{"intent_id":{"a":1}}"#.to_owned()),
        ("intents.held_nonces", r#"{"chain_id":1}"#.to_owned()),
        ("intents.void_refusal", format!(r#"{{"intent_id":{id}}}"#)),
        ("intents.list", r#"{"all":true}"#.to_owned()),
        ("intents.usage", "[]".to_owned()),
    ];
    for (method, params) in bad {
        let response = main.call(method, &params);
        assert_eq!(
            code(&response),
            "invalid_argument",
            "{method} {params}: {response}"
        );
        assert_eq!(
            response["error"]["message"], "Invalid parameters",
            "{params}"
        );
        assert!(
            response["error"].get("data").is_none(),
            "{params}: {response}"
        );
    }
    assert!(!main.path(FILE).exists());
    // A refusal of the rules carries the reference's code.
    let response = main.call(
        "intents.void_refusal",
        &format!(r#"{{"intent_id":"not-an-intent-01","run":{run}}}"#),
    );
    assert_eq!(
        response["error"]["data"]["code"], "INTENT_UNKNOWN",
        "{response}"
    );
    assert_eq!(
        response["error"]["message"],
        "Unknown wallet intent not-an-intent-01"
    );
}

/// Each damaged file of the vectors, once moved: set aside as
/// `<file>.corrupt-<ms>` with the reference's reason logged, the store
/// empty; a file the reference loads stays.
#[test]
fn a_damaged_file_is_set_aside() {
    let vectors = intents();
    let mut set_aside = 0;
    for case in items(field(&vectors, "damaged")) {
        let name = field(case, "name").as_str().unwrap();
        let mut main = Main::new(&["intents"]);
        let text = lines(items(field(case, "records")));
        std::fs::write(main.path(FILE), &text).unwrap();
        main.set("clock", "1763000009999");
        main.start();
        let list = main.result("intents.list", "{}");
        match field(case, "reason") {
            JsValue::Null => {
                assert!(main.path(FILE).exists(), "{name}");
                assert!(!main.path(&format!("{FILE}.corrupt-1763000009999")).exists());
            }
            reason => {
                set_aside += 1;
                assert_eq!(list["intents"], json!([]), "{name}");
                assert!(!main.path(FILE).exists(), "{name}");
                let aside = main.path(&format!("{FILE}.corrupt-1763000009999"));
                assert_eq!(std::fs::read(aside).unwrap(), text, "{name}");
                let core = main.core.as_mut().unwrap();
                core.close_stdin();
                core.exit_code(std::time::Duration::from_secs(10));
                let log = core.stderr();
                let reason = serde_json::to_string(reason.as_str().unwrap()).unwrap();
                assert!(log.contains(&reason), "{name}: {reason} not in {log}");
            }
        }
    }
    assert!(set_aside >= 60, "{set_aside}");

    // A line whose checksum doesn't match, after one the reference loads:
    // the file is set aside, as `doLoad` does for any damaged line.
    let case = items(field(&vectors, "damaged"))
        .iter()
        .find(|c| matches!(field(c, "reason"), JsValue::Null))
        .unwrap();
    let good = lines(items(field(case, "records")));
    let mut bad = good.clone();
    let at = b"{\"v\":1,\"sha256\":\"".len();
    bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
    let text = [good, bad].concat();
    let mut main = Main::new(&["intents"]);
    std::fs::write(main.path(FILE), &text).unwrap();
    main.set("clock", "1763000009999");
    main.start();
    assert_eq!(main.result("intents.list", "{}")["intents"], json!([]));
    assert!(!main.path(FILE).exists());
    let aside = main.path(&format!("{FILE}.corrupt-1763000009999"));
    assert_eq!(std::fs::read(aside).unwrap(), text);
    let core = main.core.as_mut().unwrap();
    core.close_stdin();
    core.exit_code(std::time::Duration::from_secs(10));
    let log = core.stderr();
    assert!(
        log.contains("1 damaged line(s), the first at line 2"),
        "{log}"
    );
}

/// A fee replacement whose answer won't fit one frame (#697): an original
/// and three replacements of 90 KiB of data each, in one process, so the
/// fourth view holds six copies of it. The fourth is answered with its
/// state unknown, naming the intent and its new hash, never `too_large`:
/// the journal's last line is its commit, and the read of the whole view
/// is refused as a read is. An outcome for a handoff the intent never had
/// answers the same view with its state unknown too, and the journal shows
/// the truth: unchanged. A core opened again (which prunes the earlier
/// bytes) shows the new hash as the latest.
#[test]
fn a_replacement_too_large_to_answer_is_answered_state_unknown() {
    let key = k256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
    let sender = fc_evm::to_hex(&fc_evm::address_of(&key));
    let data = format!("0x{}", "ab".repeat(90 * 1024));
    let signed = |gas_price: u64| {
        let tx = fc_evm::Transaction::from_json(&json!({
            "type": 0, "chain_id": "1", "nonce": "0", "gas_limit": "3000000",
            "to": "0xabababababababababababababababababababab", "value": "0",
            "data": data, "gas_price": gas_price.to_string(),
        }))
        .unwrap()
        .sign(&key)
        .unwrap();
        (fc_evm::to_hex(&tx.hash), fc_evm::to_hex(&tx.raw))
    };
    let run = "00000000-0000-4000-8000-000000000697";
    let mut main = Main::new(&["intents"]);
    main.start();
    let (hash, raw) = signed(1_000_000_000);
    let original = main.result(
        "intents.commit",
        &json!({
            "run": run, "chain_id": 1, "sender": sender, "nonce": 0, "hash": hash,
            "raw": raw, "via": "original",
            "context": { "kind": "payment", "origin": "https://shop.example",
                "key": "order-697", "walletIndex": 0 },
        })
        .to_string(),
    );
    let intent_id = original["intent"]["intentId"].as_str().unwrap().to_owned();
    let replace = |main: &mut Main, gas_price: u64| {
        let (hash, raw) = signed(gas_price);
        let reply = main.call(
            "intents.commit",
            &json!({
                "run": run, "intent_id": intent_id, "chain_id": 1, "sender": sender,
                "nonce": 0, "hash": hash, "raw": raw, "via": "replacement",
            })
            .to_string(),
        );
        (hash, reply)
    };
    for gas_price in [2_000_000_000, 3_000_000_000] {
        let (hash, reply) = replace(&mut main, gas_price);
        assert_eq!(reply["result"]["intent"]["hash"], hash.as_str());
    }
    let before = main.bytes();
    let (fourth, reply) = replace(&mut main, 4_000_000_000);
    assert_eq!(
        reply["result"],
        json!({ "reply_too_large": true, "state": "unknown",
            "reread": { "intentId": intent_id, "hash": fourth } }),
        "{}",
        &reply.to_string()[..reply.to_string().len().min(400)]
    );
    let after = main.bytes();
    assert!(after.starts_with(&before) && after.len() > before.len());
    let last = String::from_utf8(after).unwrap();
    let last = last.trim_end().rsplit('\n').next().unwrap().to_owned();
    assert!(
        last.contains(r#""type":"commit""#) && last.contains(&fourth),
        "the journal's last line is the fourth's commit"
    );
    let whole = main.call(
        "intents.get",
        &json!({ "intent_id": intent_id }).to_string(),
    );
    assert_eq!(whole["error"]["data"]["reason"], "reply_too_large");
    // An outcome for a handoff the intent never had: the journal owes it
    // nothing and writes nothing; the same oversized view goes with its
    // state unknown, naming what was asked, and the journal is the truth.
    let before = main.bytes();
    let ignored = main.call(
        "intents.outcome",
        &json!({
            "run": run, "intent_id": intent_id, "handoff_id": "missing-697",
            "outcome": "sent",
        })
        .to_string(),
    );
    assert_eq!(
        ignored["result"],
        json!({ "reply_too_large": true, "state": "unknown",
            "reread": { "intent_id": intent_id, "handoff_id": "missing-697" } }),
        "{}",
        &ignored.to_string()[..ignored.to_string().len().min(400)]
    );
    assert_eq!(main.bytes(), before, "nothing written");
    // Retried, it is already committed: the bounded success was the truth.
    let (_, again) = replace(&mut main, 4_000_000_000);
    assert_eq!(code(&again), "invalid_argument", "{again}");
    assert!(
        again["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already committed")
    );
    main.start();
    let view = main.result(
        "intents.get",
        &json!({ "intent_id": intent_id }).to_string(),
    );
    assert_eq!(view["intent"]["hash"], fourth.as_str());
    assert_eq!(view["intent"]["hashes"].as_array().unwrap().len(), 4);
}

/// Before `intents` is moved, the core reads main's file for the reads:
/// a read the OS fails (its mode `000` on Unix, a handle that shares
/// nothing on Windows) isn't an empty file, so `intents.held` answers
/// `storage` (`INTENT_STORE_UNAVAILABLE`) rather than no intents; once
/// the file reads, the read answers it.
#[test]
fn a_read_before_the_move_says_when_main_s_file_cant_be_read() {
    let mut main = Main::new(&[]);
    main.start();
    std::fs::write(main.path(FILE), b"").unwrap();
    let Some(held) = common::Unreadable::make(&main.path(FILE)) else {
        return;
    };
    let refused = main.call("intents.held", "{}");
    assert_eq!(refused["error"]["code"], "storage", "{refused}");
    assert_eq!(
        refused["error"]["data"]["code"], "INTENT_STORE_UNAVAILABLE",
        "{refused}"
    );
    drop(held);
    assert_eq!(main.result("intents.held", "{}"), json!({ "intents": [] }));
}

const HELD_RUN: &str = "00000000-0000-4000-8000-000000000700";

/// A signer the paging tests commit as, `seed` its key's bytes.
fn signer(seed: u8) -> (k256::ecdsa::SigningKey, String) {
    let key = k256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let sender = fc_evm::to_hex(&fc_evm::address_of(&key));
    (key, sender)
}

/// A signed legacy transaction on chain 1: its hash and raw bytes.
fn signed_tx(
    key: &k256::ecdsa::SigningKey,
    nonce: u64,
    data: &str,
    gas_price: u64,
) -> (String, String) {
    let tx = fc_evm::Transaction::from_json(&json!({
        "type": 0, "chain_id": "1", "nonce": nonce.to_string(), "gas_limit": "3000000",
        "to": "0xabababababababababababababababababababab", "value": "0",
        "data": data, "gas_price": gas_price.to_string(),
    }))
    .unwrap()
    .sign(key)
    .unwrap();
    (fc_evm::to_hex(&tx.hash), fc_evm::to_hex(&tx.raw))
}

/// An original committed for `sender` at `nonce`, its context's origin
/// `origin`: its id.
fn commit_at(
    main: &mut Main,
    key: &k256::ecdsa::SigningKey,
    sender: &str,
    nonce: u64,
    origin: &str,
) -> String {
    let (hash, raw) = signed_tx(key, nonce, "0x", 1_000_000_000);
    let committed = main.result(
        "intents.commit",
        &json!({
            "run": HELD_RUN, "chain_id": 1, "sender": sender, "nonce": nonce, "hash": hash,
            "raw": raw, "via": "original",
            "context": { "kind": "payment", "origin": origin,
                "key": format!("order-{sender}-{nonce}"), "walletIndex": 0 },
        })
        .to_string(),
    );
    committed["intent"]["intentId"].as_str().unwrap().to_owned()
}

fn commit_original(
    main: &mut Main,
    key: &k256::ecdsa::SigningKey,
    sender: &str,
    nonce: u64,
) -> String {
    commit_at(main, key, sender, nonce, "https://shop.example")
}

/// The ids of a list's intents.
fn ids_of(list: &Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|v| v["intentId"].as_str().unwrap().to_owned())
        .collect()
}

/// Every page of `intents.held_page` at `limit`, in order: each page's
/// ids. The first page's request names `cursor: null`, as the browser's
/// first will.
fn held_pages(main: &mut Main, limit: Option<u64>) -> Vec<Vec<String>> {
    let mut pages = Vec::new();
    let mut cursor = Value::Null;
    loop {
        let mut params = json!({ "cursor": cursor });
        if let Some(limit) = limit {
            params["limit"] = json!(limit);
        }
        let page = main.result("intents.held_page", &params.to_string());
        pages.push(ids_of(&page["intents"]));
        if page["next"].is_null() {
            return pages;
        }
        cursor = page["next"].clone();
    }
}

/// `intents.held {}` is the reference's, unchanged by #700: every held
/// intent's whole view, signed bytes included, in one answer (52 of them,
/// past `held_page`'s default page), and no member taken.
#[test]
fn held_is_unchanged() {
    let mut main = Main::new(&["intents"]);
    main.start();
    // Two accounts (32 held at most each).
    let mut ids = Vec::new();
    for seed in [3u8, 4] {
        let (key, sender) = signer(seed);
        for nonce in 0..26u64 {
            ids.push((
                sender.clone(),
                nonce,
                commit_original(&mut main, &key, &sender, nonce),
            ));
        }
    }
    ids.sort();
    let ids: Vec<String> = ids.into_iter().map(|(_, _, id)| id).collect();
    assert_eq!(ids.len(), 52);
    let held = main.result("intents.held", "{}");
    assert_eq!(held.as_object().unwrap().len(), 1, "only `intents`");
    assert_eq!(ids_of(&held["intents"]), ids);
    for view in held["intents"].as_array().unwrap() {
        assert!(
            view["raw"].is_string() && view["hashes"][0]["raw"].is_string(),
            "{view}"
        );
        assert!(view["handoffs"].is_array() && view["fields"]["data"].is_string());
    }
    for params in [json!({ "limit": 1 }), json!({ "cursor": null })] {
        let refused = main.call("intents.held", &params.to_string());
        assert_eq!(code(&refused), "invalid_argument", "{params}");
    }
}

/// `intents.held_page` (#700): 120 held intents of four senders come 50,
/// 50 and 20 at the default size, and every intent exactly once, in
/// `held()`'s order (chain, sender, nonce), at any size; each a summary,
/// without signed bytes or calldata. A size out of range, a cursor of the
/// wrong format (each part on its own, the others valid), or another
/// member is `invalid_argument`.
#[test]
fn many_held_intents_come_in_pages() {
    let mut main = Main::new(&["intents"]);
    main.start();
    let mut held = Vec::new();
    for seed in 1..=4u8 {
        let (key, sender) = signer(seed);
        for nonce in 0..30u64 {
            let id = commit_original(&mut main, &key, &sender, nonce);
            held.push((sender.clone(), nonce, id));
        }
    }
    held.sort();
    let ids: Vec<String> = held.into_iter().map(|(_, _, id)| id).collect();
    let pages = held_pages(&mut main, None);
    assert_eq!(pages.iter().map(Vec::len).collect::<Vec<_>>(), [50, 50, 20]);
    assert_eq!(pages.concat(), ids);
    for (limit, sizes) in [
        (1, vec![1; 120]),
        (7, [vec![7; 17], vec![1]].concat()),
        (100, vec![100, 20]),
    ] {
        let pages = held_pages(&mut main, Some(limit));
        assert_eq!(
            pages.iter().map(Vec::len).collect::<Vec<_>>(),
            sizes,
            "{limit}"
        );
        assert_eq!(pages.concat(), ids, "{limit}");
    }
    let first = main.result("intents.held_page", "{}");
    let summary = &first["intents"][0];
    for absent in ["raw", "hashes", "handoffs"] {
        assert!(summary.get(absent).is_none(), "{absent}: {summary}");
    }
    assert!(summary["fields"].get("data").is_none());
    assert_eq!(summary["hashCount"], 1);
    assert_eq!(summary["fields"]["dataBytes"], 0);
    assert_eq!(summary["fields"]["gasPrice"], "1000000000");
    assert_eq!(summary["state"], "held");
    assert_eq!(summary["context"]["kind"], "payment");
    assert!(summary["createdAt"].is_number() && summary["lastHandoff"].is_null());
    // A cursor's every part, wrong on its own.
    let cursor = first["next"].as_str().unwrap().to_owned();
    let parts: Vec<&str> = cursor.split(':').collect();
    let with = |at: usize, part: &str| {
        let mut parts = parts.clone();
        parts[at] = part;
        parts.join(":")
    };
    let mut bad: Vec<String> = Vec::new();
    for chain in ["0", "01", "-1", "1.5", "9007199254740992", "x", ""] {
        bad.push(with(0, chain));
    }
    let upper = parts[1].to_uppercase().replace("0X", "0x");
    for sender in [
        "z",
        "0xab",
        parts[1].trim_start_matches("0x"),
        upper.as_str(),
        &format!("{}0", parts[1]),
    ] {
        bad.push(with(1, sender));
    }
    for nonce in ["-1", "-0", "01", "1.5", "9007199254740992", "1e3", ""] {
        bad.push(with(2, nonce));
    }
    for id in ["x", "short", &"y".repeat(65), "has space", "with.dot"] {
        bad.push(with(3, id));
    }
    bad.push(format!("{cursor}:extra"));
    bad.push(parts[..3].join(":"));
    for cursor in &bad {
        let refused = main.call(
            "intents.held_page",
            &json!({ "cursor": cursor }).to_string(),
        );
        assert_eq!(code(&refused), "invalid_argument", "{cursor}: {refused}");
    }
    let accepted = main.result(
        "intents.held_page",
        &json!({ "cursor": cursor }).to_string(),
    );
    assert_eq!(ids_of(&accepted["intents"]), ids[50..100]);
    for params in [
        json!({ "limit": 0 }),
        json!({ "limit": 101 }),
        json!({ "limit": 1.5 }),
        json!({ "limit": "5" }),
        json!({ "cursor": 5 }),
        json!({ "extra": true }),
    ] {
        let refused = main.call("intents.held_page", &params.to_string());
        assert_eq!(code(&refused), "invalid_argument", "{params}: {refused}");
    }
}

/// A page stops at its byte budget (#700) before its size: 50 small
/// intents whose origins are 2,048 control characters each (six bytes
/// each as JSON, about 12 KiB a summary) split before 50, every page
/// within one frame, and every intent comes once.
#[test]
fn a_page_stops_at_its_budget() {
    let mut main = Main::new(&["intents"]);
    main.start();
    let origin = "\u{1}".repeat(2048);
    let mut ids = Vec::new();
    for seed in [8u8, 9] {
        let (key, sender) = signer(seed);
        for nonce in 0..25u64 {
            ids.push((
                sender.clone(),
                nonce,
                commit_at(&mut main, &key, &sender, nonce, &origin),
            ));
        }
    }
    ids.sort();
    let ids: Vec<String> = ids.into_iter().map(|(_, _, id)| id).collect();
    let mut cursor = Value::Null;
    let mut pages = Vec::new();
    loop {
        let params = json!({ "limit": 100, "cursor": cursor }).to_string();
        let response = main.call("intents.held_page", &params);
        assert!(response.to_string().len() < 1 << 20);
        let page = &response["result"];
        for summary in page["intents"].as_array().unwrap() {
            assert!(summary["fields"].get("data").is_none());
        }
        pages.push(ids_of(&page["intents"]));
        if page["next"].is_null() {
            break;
        }
        cursor = page["next"].clone();
    }
    assert!(
        pages.len() > 1 && pages[0].len() < 50,
        "{:?}",
        pages.iter().map(Vec::len).collect::<Vec<_>>()
    );
    assert_eq!(pages.concat(), ids);
}

/// One held intent whose whole view is past one frame (an original and
/// three replacements, each with the same 90 KiB of calldata, the last
/// handoff refused as underpriced) among small
/// ones: the held pages answer every one, its summary small and enough to
/// list and track it: the last handoff pending, then refused, each at its
/// own time, with the outcome's reason; the tracker's bracket and unread
/// time. `intents.fields` pages its latest calldata and `intents.hashes`
/// its hashes in order, each with its own time; `intents.get` refuses its
/// whole view as too large on its own, and answers the others whole.
#[test]
fn an_oversized_intent_among_small_ones_pages() {
    let mut main = Main::new(&["intents"]);
    main.start();
    let (small_key, small_sender) = signer(2);
    let mut small = Vec::new();
    for nonce in 0..3u64 {
        small.push(commit_original(&mut main, &small_key, &small_sender, nonce));
    }
    let (key, sender) = signer(0x11);
    let mut hashes = Vec::new();
    let mut big = String::new();
    // A replacement keeps its payment's data: 90 KiB of it. The original
    // and its three replacements come a second apart, from COMMITTED.
    const COMMITTED: u64 = 1_763_000_100_000;
    let data = format!("0x{}", "ab".repeat(90 * 1024));
    for (n, gas_price) in [1u64, 2, 3, 4].into_iter().enumerate() {
        main.set("clock", &(COMMITTED + n as u64 * 1000).to_string());
        let (hash, raw) = signed_tx(&key, 0, &data, gas_price * 1_000_000_000);
        hashes.push(hash.clone());
        let mut params = json!({
            "run": HELD_RUN, "chain_id": 1, "sender": sender, "nonce": 0, "hash": hash,
            "raw": raw, "via": if n == 0 { "original" } else { "replacement" },
        });
        if n == 0 {
            params["context"] = json!({ "kind": "payment", "origin": "https://shop.example",
                "key": "order-big", "walletIndex": 0 });
        } else {
            params["intent_id"] = json!(big);
        }
        let reply = main.call("intents.commit", &params.to_string());
        if n == 0 {
            big = reply["result"]["intent"]["intentId"]
                .as_str()
                .unwrap()
                .to_owned();
        }
    }
    // The latest handed off, pending: the summary says so, at its time.
    const HANDED_OFF: u64 = 1_763_000_200_000;
    const REFUSED: u64 = 1_763_000_300_000;
    main.set("clock", &HANDED_OFF.to_string());
    main.set("ids", "00000000-0000-4000-8000-0000000007aa");
    let handoff = main.call(
        "intents.handoff",
        &json!({ "run": HELD_RUN, "intent_id": big }).to_string(),
    );
    let handoff_id = handoff["result"]["handoff"]["handoffId"]
        .as_str()
        .unwrap()
        .to_owned();
    let pending = held_summary(&mut main, &big);
    assert_eq!(
        pending["lastHandoff"],
        json!({ "handoffId": handoff_id, "hash": hashes[3], "at": HANDED_OFF,
            "outcome": null }),
        "{pending}"
    );
    assert_eq!(
        (&pending["handoffCount"], &pending["possiblySent"]),
        (&json!(1), &json!(true))
    );
    assert_eq!(
        (&pending["createdAt"], &pending["updatedAt"]),
        (&json!(COMMITTED), &json!(HANDED_OFF))
    );
    // Then refused as underpriced, a refusal a higher fee answers (the
    // browser offers a replacement for it), later.
    main.set("clock", &REFUSED.to_string());
    main.result(
        "intents.outcome",
        &json!({ "run": HELD_RUN, "intent_id": big, "handoff_id": handoff_id,
            "outcome": "rejected", "source": "rpc",
            "reason_class": "transaction underpriced" })
        .to_string(),
    );
    // The tracker's bracket and unread time, later still (a track moves no
    // `updatedAt`, as in the whole view).
    let bracket = json!({ "number": 19_000_123, "hash": format!("0x{}", "cd".repeat(32)) });
    main.set("clock", "1763000400000");
    main.result(
        "intents.track",
        &json!({ "run": HELD_RUN, "intent_id": big, "bracket": bracket,
            "unread_since": 1_763_000_350_000u64 })
        .to_string(),
    );
    let page = main.result("intents.held_page", "{}");
    assert!(page["next"].is_null());
    assert_eq!(page["intents"].as_array().unwrap().len(), 4);
    let summary = page["intents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["intentId"] == big.as_str())
        .unwrap();
    assert_eq!(summary["hashCount"], 4);
    assert_eq!(summary["hash"], hashes[3].as_str());
    assert_eq!(summary["fields"]["dataBytes"], 90 * 1024);
    assert_eq!(summary["fields"]["gasPrice"], "4000000000");
    assert_eq!(
        summary["lastHandoff"],
        json!({ "handoffId": handoff_id, "hash": hashes[3], "at": HANDED_OFF,
            "outcome": { "outcome": "rejected", "source": "rpc",
                "reasonClass": "transaction underpriced", "at": REFUSED } }),
        "{summary}"
    );
    assert_eq!(
        (&summary["createdAt"], &summary["updatedAt"]),
        (&json!(COMMITTED), &json!(REFUSED))
    );
    assert_eq!(summary["bracket"], bracket);
    assert_eq!(summary["unreadSince"], 1_763_000_350_000u64);
    assert!(summary.to_string().len() < 4096, "{summary}");
    // Its details, without the whole view.
    let fields = main.result("intents.fields", &json!({ "intent_id": big }).to_string());
    assert_eq!(fields["fields"]["dataBytes"], 90 * 1024);
    assert_eq!(fields["data"], data.as_str());
    assert_eq!(
        (fields["offset"].clone(), fields["next"].clone()),
        (json!(0), Value::Null)
    );
    let tail = main.result(
        "intents.fields",
        &json!({ "intent_id": big, "offset": 90 * 1024 - 2 }).to_string(),
    );
    assert_eq!(tail["data"], "0xabab");
    let history = main.result(
        "intents.hashes",
        &json!({ "intent_id": big, "limit": 3 }).to_string(),
    );
    assert_eq!(history["count"], 4);
    assert_eq!(history["next"], 3);
    let first: Vec<&str> = history["hashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["hash"].as_str().unwrap())
        .collect();
    assert_eq!(first, hashes[..3]);
    assert_eq!(history["hashes"][0]["via"], "original");
    assert_eq!(history["hashes"][2]["at"], COMMITTED + 2000);
    assert!(history["hashes"][0].get("raw").is_none());
    let rest = main.result(
        "intents.hashes",
        &json!({ "intent_id": big, "limit": 3, "cursor": 3 }).to_string(),
    );
    assert_eq!(rest["hashes"][0]["hash"], hashes[3].as_str());
    assert_eq!(rest["next"], Value::Null);
    for method in ["intents.fields", "intents.hashes"] {
        let unknown = main.call(
            method,
            &json!({ "intent_id": "00000000-unknown" }).to_string(),
        );
        assert_eq!(
            unknown["error"]["data"]["code"], "INTENT_UNKNOWN",
            "{method}"
        );
    }
    let whole = main.call("intents.get", &json!({ "intent_id": big }).to_string());
    assert_eq!(
        whole["error"]["data"]["reason"], "reply_too_large",
        "a read refused"
    );
    for id in &small {
        let got = main.result("intents.get", &json!({ "intent_id": id }).to_string());
        assert_eq!(got["intent"]["intentId"], id.as_str());
    }
}

/// Intent `id`'s summary, from the held pages.
fn held_summary(main: &mut Main, id: &str) -> Value {
    let mut cursor = Value::Null;
    loop {
        let page = main.result(
            "intents.held_page",
            &json!({ "cursor": cursor }).to_string(),
        );
        if let Some(found) = page["intents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["intentId"] == id)
        {
            return found.clone();
        }
        assert!(!page["next"].is_null(), "{id} is not held");
        cursor = page["next"].clone();
    }
}

/// A cursor names a place, not an index (#700). Three senders, low <
/// mid < high: a first page of two (low's 5 and 10), then between pages
/// the intent the cursor names (low's 10) is voided, mid's last one too,
/// and two are committed, low's 6 (before the cursor) and high's 0 (after
/// it). The later pages give mid's held ones and high's, each once; not
/// low's 6, and neither voided one.
#[test]
fn a_cursor_holds_its_place_across_a_change() {
    let mut main = Main::new(&["intents"]);
    main.start();
    let mut signers: Vec<_> = (5..=7u8).map(signer).collect();
    signers.sort_by(|a, b| a.1.cmp(&b.1));
    let [(low_key, low), (mid_key, mid), (high_key, high)] = <[_; 3]>::try_from(signers).unwrap();
    let lows: Vec<String> = [5u64, 10]
        .into_iter()
        .map(|nonce| commit_original(&mut main, &low_key, &low, nonce))
        .collect();
    let mids: Vec<String> = (1..=4u64)
        .map(|nonce| commit_original(&mut main, &mid_key, &mid, nonce))
        .collect();
    let first = main.result("intents.held_page", &json!({ "limit": 2 }).to_string());
    assert_eq!(ids_of(&first["intents"]), lows);
    // Each void the highest held nonce of its account, as a void needs.
    for id in [&lows[1], &mids[3]] {
        let voided = main.call(
            "intents.void",
            &json!({ "run": HELD_RUN, "intent_id": id, "lock": true }).to_string(),
        );
        assert_eq!(voided["result"]["intent"]["state"], "voided", "{voided}");
    }
    let before = commit_original(&mut main, &low_key, &low, 6);
    let after = commit_original(&mut main, &high_key, &high, 0);
    let mut rest = Vec::new();
    let mut cursor = first["next"].clone();
    while !cursor.is_null() {
        let page = main.result(
            "intents.held_page",
            &json!({ "limit": 2, "cursor": cursor }).to_string(),
        );
        rest.extend(ids_of(&page["intents"]));
        cursor = page["next"].clone();
    }
    assert_eq!(
        rest,
        [mids[0].clone(), mids[1].clone(), mids[2].clone(), after],
        "mid's 1, 2 and 3, then high's 0"
    );
    assert!(!rest.contains(&before) && !rest.contains(&lows[1]) && !rest.contains(&mids[3]));
}

/// An unknown intent's id, quoted in `INTENT_UNKNOWN`, is at most 64
/// characters of it (design 0001, "Error replies stay small"): an id that
/// fills a whole request frame still gets its refusal's code back, which a
/// reply quoting it whole, past one frame, would lose.
#[test]
fn an_unknown_intents_id_is_quoted_short() {
    let mut main = Main::new(&["intents"]);
    main.start();
    for method in ["intents.fields", "intents.hashes"] {
        // The request is exactly one frame.
        let empty = format!(
            r#"{{"type":"request","id":{},"method":"{method}","params":{{"intent_id":""}},"context":{{"caller":"shell"}}}}"#,
            main.next_id + 1
        );
        let id = "u".repeat((1 << 20) - empty.len());
        let refused = main.call(method, &json!({ "intent_id": id }).to_string());
        assert_eq!(code(&refused), "invalid_argument", "{method}");
        assert_eq!(
            refused["error"]["data"]["code"], "INTENT_UNKNOWN",
            "{method}: {}",
            refused["error"]["message"]
        );
        assert_eq!(
            refused["error"]["message"],
            format!("Unknown wallet intent {}…", "u".repeat(64)),
            "{method}"
        );
        // An id of 64 characters or fewer is quoted whole.
        let id = "v".repeat(64);
        let refused = main.call(method, &json!({ "intent_id": id }).to_string());
        assert_eq!(
            refused["error"]["message"],
            format!("Unknown wallet intent {id}"),
            "{method}"
        );
    }
}

/// A summary's times are its whole view's (#700): `createdAt` when it was
/// committed, `updatedAt` when it last changed, which a replacement, a
/// handoff and an outcome each move and a track doesn't. An hour-old
/// intent whose payment just failed to go out is as recent in its summary
/// as in its view, so the tracker polls it as often. After a compaction and
/// a restart both are the `held` line's `at`, in the summary as in the view,
/// even where that isn't the first hash's time, and earlier than the latest
/// hash's: neither is a durable last-activity time, and each hash's own
/// time stays in `intents.hashes`.
#[test]
fn a_summary_has_its_views_times() {
    let mut main = Main::new(&["intents"]);
    main.start();
    let (key, sender) = signer(0x31);
    const HOUR: u64 = 3_600_000;
    const COMMITTED: u64 = 1_763_000_000_000;
    let times = |main: &mut Main, id: &str| {
        let summary = held_summary(main, id);
        let view = main.result("intents.get", &json!({ "intent_id": id }).to_string());
        let view = &view["intent"];
        assert_eq!(summary["createdAt"], view["createdAt"], "{summary}");
        assert_eq!(summary["updatedAt"], view["updatedAt"], "{summary}");
        let last = view["handoffs"]
            .as_array()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(summary["lastHandoff"], last);
        (
            summary["createdAt"].as_u64().unwrap(),
            summary["updatedAt"].as_u64().unwrap(),
        )
    };
    main.set("clock", &COMMITTED.to_string());
    let id = commit_original(&mut main, &key, &sender, 0);
    assert_eq!(times(&mut main, &id), (COMMITTED, COMMITTED));
    // A speed-up, ten minutes on.
    let replaced = COMMITTED + HOUR / 6;
    main.set("clock", &replaced.to_string());
    let (hash, raw) = signed_tx(&key, 0, "0x", 2_000_000_000);
    main.result(
        "intents.commit",
        &json!({ "run": HELD_RUN, "intent_id": id, "chain_id": 1, "sender": sender,
            "nonce": 0, "hash": hash, "raw": raw, "via": "replacement" })
        .to_string(),
    );
    assert_eq!(times(&mut main, &id), (COMMITTED, replaced));
    // Handed off an hour after the commit, pending.
    let handed_off = COMMITTED + HOUR;
    main.set("clock", &handed_off.to_string());
    let handoff = main.result(
        "intents.handoff",
        &json!({ "run": HELD_RUN, "intent_id": id }).to_string(),
    );
    let handoff_id = handoff["handoff"]["handoffId"].as_str().unwrap().to_owned();
    assert_eq!(times(&mut main, &id), (COMMITTED, handed_off));
    // Not sent, a minute later.
    let not_sent = handed_off + 60_000;
    main.set("clock", &not_sent.to_string());
    main.result(
        "intents.outcome",
        &json!({ "run": HELD_RUN, "intent_id": id, "handoff_id": handoff_id,
            "outcome": "not_sent", "source": "rpc", "reason_class": "network" })
        .to_string(),
    );
    assert_eq!(times(&mut main, &id), (COMMITTED, not_sent));
    // A track moves neither.
    main.set("clock", &(not_sent + 60_000).to_string());
    main.result(
        "intents.track",
        &json!({ "run": HELD_RUN, "intent_id": id, "unread_since": not_sent + 30_000 }).to_string(),
    );
    assert_eq!(times(&mut main, &id), (COMMITTED, not_sent));
    // Each hash keeps its own time, in the history.
    let hash_times = |main: &mut Main| {
        let history = main.result("intents.hashes", &json!({ "intent_id": id }).to_string());
        history["hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["at"].as_u64().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(hash_times(&mut main), [COMMITTED, replaced]);
    // Compacted to one `held` line, whose `at` is the commit's time, then
    // set an hour earlier: a file compaction never writes, but one a load
    // takes. After a restart, the view's times are both that `at`, and so
    // are the summary's: not the first hash's time, nor the latest's.
    main.result("intents.compact", "{}");
    let mut records = fc_store::journal::parse(&main.bytes()).records;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(field(&records[0], "type").as_str(), Some("held"));
    let JsValue::Object(held) = &mut records[0] else {
        panic!("{records:?}")
    };
    let snapshot = COMMITTED - HOUR;
    for (key, value) in held.iter_mut() {
        if *key == "at" {
            assert_eq!(*value, JsValue::Number(COMMITTED as f64));
            *value = JsValue::Number(snapshot as f64);
        }
    }
    std::fs::write(main.path(FILE), lines(&records)).unwrap();
    main.start();
    assert_eq!(times(&mut main, &id), (snapshot, snapshot));
    assert_eq!(hash_times(&mut main), [COMMITTED, replaced]);
}

/// A loaded transaction past what a live write takes (#700): a file may
/// hold a valid one with 600 KiB of calldata, which the 16 MiB read bound
/// loads and the 128 KiB cap, a live commit's alone, doesn't refuse.
/// - Every read answers it: it is listed, `intents.fields` pages its
///   calldata at the 256 KiB boundaries, and the pages join to it whole.
/// - A same-payment replacement is past the live cap (a 200 KiB one is
///   refused `INTENT_TOO_LARGE`), so no speed-up.
/// - A resend hands the 200 KiB one's bytes over. The 600 KiB one's line is
///   written, but its bytes' hex alone is past one frame, so the answer is
///   the state unknown without them, and no bounded read gives them.
#[test]
fn a_loaded_transaction_past_a_page() {
    let mut main = Main::new(&["intents"]);
    const LOADED: u64 = 1_763_000_600_000;
    let (key, sender) = signer(0x41);
    let record = |nonce: u64, id: &str, data: &str| {
        let (hash, raw) = signed_tx(&key, nonce, data, 1_000_000_000);
        let text = format!(
            r#"{{"type":"commit","run":"00000000-0000-4000-8000-000000000699","at":{LOADED},"intent_id":"{id}","chain_id":1,"sender":"{sender}","nonce":{nonce},"hash":"{hash}","raw":"{raw}","via":"original","context":{{"kind":"payment","origin":"https://shop.example","key":"order-{id}","wallet_index":0}},"fields":{{"type":0,"to":"0xabababababababababababababababababababab","value":"0","data":"{data}","gas_limit":"3000000","max_fee_per_gas":null,"max_priority_fee_per_gas":null,"gas_price":"1000000000"}}}}"#
        );
        (fc_json::parse(&text).unwrap(), hash, raw)
    };
    // Byte i is i mod 251, so no page's bytes are another's (the second
    // starts at 100, the third at 200): a page repeated or shifted doesn't
    // join to the whole.
    let large: String = std::iter::once("0x".to_owned())
        .chain((0..600 * 1024).map(|i| format!("{:02x}", i % 251)))
        .collect();
    let mid = format!("0x{}", "ef".repeat(200 * 1024));
    let (large_record, large_hash, _) = record(0, "loaded-large", &large);
    let (mid_record, _, mid_raw) = record(1, "loaded-mid", &mid);
    std::fs::write(main.path(FILE), lines(&[large_record, mid_record])).unwrap();
    main.set("clock", &(LOADED + 1000).to_string());
    main.start();
    let page = main.result("intents.held_page", "{}");
    assert_eq!(ids_of(&page["intents"]), ["loaded-large", "loaded-mid"]);
    assert_eq!(page["intents"][0]["fields"]["dataBytes"], 600 * 1024);
    assert_eq!(page["intents"][1]["fields"]["dataBytes"], 200 * 1024);
    // Its calldata in three pages, each within one frame.
    let mut joined = String::from("0x");
    let mut places = Vec::new();
    let mut offset = Value::Null;
    loop {
        let mut params = json!({ "intent_id": "loaded-large" });
        if !offset.is_null() {
            params["offset"] = offset.clone();
        }
        let response = main.call("intents.fields", &params.to_string());
        assert!(response.to_string().len() < 1 << 20);
        let page = &response["result"];
        assert_eq!(page["fields"]["dataBytes"], 600 * 1024);
        assert!(page["fields"].get("data").is_none());
        joined.push_str(page["data"].as_str().unwrap().strip_prefix("0x").unwrap());
        places.push((page["offset"].clone(), page["next"].clone()));
        if page["next"].is_null() {
            break;
        }
        offset = page["next"].clone();
    }
    assert_eq!(
        places,
        [
            (json!(0), json!(262_144)),
            (json!(262_144), json!(524_288)),
            (json!(524_288), Value::Null),
        ]
    );
    assert_eq!(joined, large);
    // The offset and the hash cursor are nonnegative safe integers.
    for bad in [
        json!(-1),
        json!(1.5),
        json!(9_007_199_254_740_992u64),
        json!("1"),
    ] {
        for (method, member) in [("intents.fields", "offset"), ("intents.hashes", "cursor")] {
            let refused = main.call(
                method,
                &json!({ "intent_id": "loaded-large", member: bad }).to_string(),
            );
            assert_eq!(
                code(&refused),
                "invalid_argument",
                "{method} {member}: {bad}"
            );
        }
    }
    let past = json!(9_007_199_254_740_991u64);
    let end = main.result(
        "intents.fields",
        &json!({ "intent_id": "loaded-large", "offset": past }).to_string(),
    );
    assert_eq!((&end["data"], &end["next"]), (&json!("0x"), &Value::Null));
    let end = main.result(
        "intents.hashes",
        &json!({ "intent_id": "loaded-large", "cursor": past }).to_string(),
    );
    assert_eq!(
        (&end["hashes"], &end["count"], &end["next"]),
        (&json!([]), &json!(1), &Value::Null)
    );
    // Its whole view is past one frame.
    let whole = main.call(
        "intents.get",
        &json!({ "intent_id": "loaded-large" }).to_string(),
    );
    assert_eq!(whole["error"]["data"]["reason"], "reply_too_large");
    // No speed-up: the same payment at a higher fee is past the live cap.
    let (hash, raw) = signed_tx(&key, 1, &mid, 2_000_000_000);
    let refused = main.call(
        "intents.commit",
        &json!({ "run": HELD_RUN, "intent_id": "loaded-mid", "chain_id": 1,
            "sender": sender, "nonce": 1, "hash": hash, "raw": raw, "via": "replacement" })
        .to_string(),
    );
    assert_eq!(
        refused["error"]["data"]["code"], "INTENT_TOO_LARGE",
        "{}",
        refused["error"]["message"]
    );
    // A resend of the 200 KiB one hands its bytes over.
    let handoff = main.result(
        "intents.handoff",
        &json!({ "run": HELD_RUN, "intent_id": "loaded-mid" }).to_string(),
    );
    assert_eq!(handoff["handoff"]["raw"], mid_raw.as_str());
    // The 600 KiB one's handoff is written, but its answer can't carry the
    // bytes: the state unknown, the ids to read it again by.
    let response = main.call(
        "intents.handoff",
        &json!({ "run": HELD_RUN, "intent_id": "loaded-large" }).to_string(),
    );
    assert!(response.to_string().len() < 4096, "no bytes");
    let unknown = &response["result"];
    assert_eq!(
        (&unknown["reply_too_large"], &unknown["state"]),
        (&json!(true), &json!("unknown")),
        "{response}"
    );
    assert_eq!(unknown["reread"]["intent_id"], "loaded-large");
    assert_eq!(unknown["reread"]["hash"], large_hash.as_str());
    // The handoff's id is named back, and the summary's last handoff is that
    // one (two missing ids would compare equal).
    let handoff_id = unknown["reread"]["handoffId"].as_str().unwrap_or("");
    assert!(!handoff_id.is_empty(), "{response}");
    let summary = held_summary(&mut main, "loaded-large");
    assert_eq!(summary["lastHandoff"]["handoffId"], handoff_id, "{summary}");
    assert_eq!(summary["lastHandoff"]["hash"], large_hash.as_str());
    assert_eq!(summary["lastHandoff"]["outcome"], Value::Null);
}
