//! Main's own methods through the engine (SWM-4 PR 9): the shell parents'
//! door, admission, answers and D13's bounds; the store ops' door, gate,
//! asks (the vault's, D6's `shell.swarm_manifest` and its bound) and the
//! `approval.changed` a projection sends after its answer.

use super::super::store_ops::HOLD_WAIT_MS;
use super::*;
use fc_swarm_provider::machine::shell::{MEMORY_WAIT_MS, WHOLE_REPLY_MS};
use fc_swarm_provider::stores::manifests::FileRead;

/// A read's kept charge beside the pool's other waits (PR #559's round 2).
mod kept_reads;

/// D17's order of a user's change against the swarm thread's queued work:
/// a manifest journal, a check whose fetch is out, a crash between a
/// detach's journal and its commit.
mod ordering;

/// The Swarm grants' writer, in memory: the change made, never failing.
struct MemoryWriter;

impl GrantsWriter for MemoryWriter {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        let mut store = grants.lock().unwrap();
        GrantWritten {
            effect: change(&mut store).effect,
            error: None,
            full: false,
        }
    }
}

/// An engine whose stores and grants have moved, with an in-memory grants
/// writer.
fn moved(bounds: Bounds) -> Engine {
    let mut shared = Shared::new(Arc::new(Mutex::new(SwarmStore::new())), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(MemoryWriter));
    Engine::new(bounds, shared, true)
}

fn stamps_reply() -> String {
    whole_json(200, br#"{"stamps":[]}"#)
}

fn whole_json(status: u16, body: &[u8]) -> String {
    serde_json::json!({
        "status": status,
        "status_text": if status == 200 { "OK" } else { "Not Found" },
        "headers": [["content-type", "application/json"]],
        "body_base64": fc_swarm_provider::value::encode_base64(body),
    })
    .to_string()
}

fn error_of(answer: Answer) -> ErrorBody {
    match answer {
        Answer::Error(error) => error,
        other => panic!("an error: {other:?}"),
    }
}

fn result_of(answer: Answer) -> String {
    match answer {
        Answer::Result(text) => text,
        other => panic!("a result: {other:?}"),
    }
}

const FEED_READ: &str = r#"{"op":"read","key":{"kind":"bee_wallet"},"owner":"1111111111111111111111111111111111111111","topic":"7777777777777777777777777777777777777777777777777777777777777777"}"#;

#[test]
fn a_shell_parent_runs_and_answers_typed() {
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    engine
        .shell(&mut io, 0, 5, ShellMethod::Stamps, Some("{}"))
        .unwrap();
    let (call, method, params) = io.last();
    assert_eq!(method, "shell.swarm_api");
    assert_eq!(params["for"], 5);
    assert_eq!(params["form"], "stamps");
    assert_eq!(
        engine.memory_used(),
        REQUEST_CHARGE + whole_charge(Form::Stamps)
    );
    engine
        .response(&mut io, 0, call, Ok(&stamps_reply()))
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(5)),
        r#"{"result_typed":{"array":[]}}"#
    );
    engine.written(&mut io, 0, 5).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
    // What the service throws is `{ error_typed }` in today's shape.
    engine
        .shell(
            &mut io,
            0,
            6,
            ShellMethod::UploadStatus,
            Some(r#"{"tag_uid":9}"#),
        )
        .unwrap();
    let (call, _, params) = io.last();
    assert_eq!(params["form"], "tag");
    engine
        .response(&mut io, 0, call, Ok(r#"{"failed":"stopped"}"#))
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(6)),
        r#"{"error_typed":{"object":[["message",{"string":"Swarm node is not ready"}]]}}"#
    );
}

#[test]
fn the_shell_door_reads_strictly_and_waits_for_the_stores() {
    let mut io = Fake::default();
    let mut engine = moved(Bounds::default());
    for (id, method, params) in [
        (1, ShellMethod::Stamps, Some(r#"{"id":"zz"}"#)),
        (2, ShellMethod::Feed, Some(r#"{"op":"read"}"#)),
        (3, ShellMethod::UploadStatus, None),
        (4, ShellMethod::Publish, Some("not json")),
    ] {
        engine.shell(&mut io, 0, id, method, params).unwrap();
        assert_eq!(error_of(io.answer_of(id)).code, ErrorCode::InvalidArgument);
    }
    // A text from a reader that names main's member is bounded.
    let long = format!(r#"{{"{}":1}}"#, "k".repeat(1000));
    engine
        .shell(&mut io, 0, 5, ShellMethod::Stamps, Some(&long))
        .unwrap();
    assert!(error_of(io.answer_of(5)).message.len() <= MOST_INVALID_TEXT);
    // A publish that keeps a history row needs the stores; one that keeps
    // none doesn't.
    let mut unmoved = Engine::new(
        Bounds::default(),
        Shared::new(grants(), Bindings::default()),
        true,
    );
    let publish = |history: &str| {
        format!(
            r#"{{"kind":"data","parts":[{{"bytes":5,"base64":"aGVsbG8="}}],"pin":true,"deferred":false,"batch":"{}"{history}}}"#,
            "ab".repeat(32)
        )
    };
    unmoved
        .shell(
            &mut io,
            0,
            6,
            ShellMethod::Publish,
            Some(&publish(r#","history":{"type":"data","name":"n"}"#)),
        )
        .unwrap();
    let error = error_of(io.answer_of(6));
    assert_eq!(error.code, ErrorCode::NotMoved);
    assert_eq!(
        error.data,
        Some(serde_json::json!({ "store": "swarm_stores" }))
    );
    unmoved
        .shell(&mut io, 0, 7, ShellMethod::Publish, Some(&publish("")))
        .unwrap();
    assert!(io.answers.iter().all(|(id, _)| *id != 7));
    assert_eq!(io.last().1, "shell.swarm_api");
}

/// Admission's `busy` for main's own methods is the protocol error; a page's
/// is 4900 inside `{ error_typed }`; the ops that take no place still run.
#[test]
fn a_full_gate_is_busy_for_main() {
    let mut engine = moved(Bounds {
        running: 1,
        waiting: 0,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    engine
        .shell(&mut io, 0, 1, ShellMethod::Stamps, Some("{}"))
        .unwrap();
    engine
        .shell(&mut io, 0, 2, ShellMethod::Stamps, Some("{}"))
        .unwrap();
    assert_eq!(error_of(io.answer_of(2)).code, ErrorCode::Busy);
    let (_, reference) = chunk();
    engine
        .request(
            &mut io,
            0,
            3,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    assert_eq!(
        io.answer_of(3),
        Answer::Result(wire::error_typed(&Failure::busy()))
    );
    // An owner-reading identity op takes a place: busy.
    engine
        .op(
            &mut io,
            0,
            4,
            ops::IDENTITIES,
            Some(r#"{"op":"get-origin-identities","origin":{"string":"a"}}"#),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(error_of(io.answer_of(4)).code, ErrorCode::Busy);
    // A store read takes none: it answers at once.
    engine
        .op(
            &mut io,
            0,
            5,
            ops::IDENTITIES,
            Some(r#"{"op":"get-all-origins"}"#),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(5)),
        r#"{"result_typed":{"array":[]}}"#
    );
    engine
        .op(
            &mut io,
            0,
            6,
            ops::HISTORY,
            Some(r#"{"op":"list"}"#),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(6)),
        r#"{"result_typed":{"array":[]}}"#
    );
    assert!(io.statements.iter().any(|s| s.sql.starts_with("SELECT")));
}

/// D13 under `swarm.publish`: a whole node reply's bound in all, past
/// which the call is cancelled at main and the publish fails; its late
/// answer is dropped, and its charge goes then.
#[test]
fn a_whole_reply_under_a_publish_is_bound_in_all() {
    let mut engine = moved(Bounds {
        whole_ms: 1000,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    engine
        .shell(
            &mut io,
            0,
            1,
            ShellMethod::Publish,
            Some(r#"{"kind":"data","parts":[{"bytes":5,"base64":"aGVsbG8="}],"pin":true,"deferred":false}"#),
        )
        .unwrap();
    let (call, _, params) = io.last();
    assert_eq!(params["form"], "stamps");
    // No total deadline: only the call's own bound.
    assert_eq!(engine.next_due(), Some(1000));
    engine.tick(&mut io, 999).unwrap();
    assert!(io.answers.is_empty());
    engine.tick(&mut io, 1000).unwrap();
    assert_eq!(io.cancels, vec![call]);
    let text = result_of(io.answer_of(1));
    assert!(text.starts_with(r#"{"error_typed":"#), "{text}");
    engine.written(&mut io, 1000, 1).unwrap();
    assert_eq!(engine.memory_used(), whole_charge(Form::Stamps));
    engine
        .response(&mut io, 1001, call, Ok(&stamps_reply()))
        .unwrap();
    assert!(io.answers.is_empty());
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
    assert_eq!(WHOLE_REPLY_MS, Bounds::default().whole_ms);
}

/// D13: a request with no total deadline waits at most the bound for a
/// charge, then is the protocol error `busy`.
#[test]
fn a_publish_waits_for_memory_within_its_bound() {
    let mut engine = moved(Bounds {
        memory: REQUEST_CHARGE + 1024,
        wait_ms: 1000,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    engine
        .shell(
            &mut io,
            0,
            1,
            ShellMethod::Publish,
            Some(r#"{"kind":"data","parts":[{"bytes":5,"base64":"aGVsbG8="}],"pin":true,"deferred":false}"#),
        )
        .unwrap();
    assert!(io.sent.is_empty());
    assert_eq!(engine.next_due(), Some(1000));
    engine.tick(&mut io, 1000).unwrap();
    assert_eq!(error_of(io.answer_of(1)).code, ErrorCode::Busy);
    engine.written(&mut io, 1000, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
    assert_eq!(MEMORY_WAIT_MS, Bounds::default().wait_ms);
}

/// `swarm.feed`'s read: the Bee wallet's owner from the vault, then the
/// lookup; main's own update signs with no page decision.
#[test]
fn a_feed_reads_its_owner_from_the_vault() {
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    engine
        .shell(&mut io, 0, 1, ShellMethod::Feed, Some(FEED_READ))
        .unwrap();
    let (tag, ask) = io.vaults.pop().unwrap();
    assert_eq!(ask, VaultAsk::Owner(SignKey::BeeWallet));
    engine
        .vaulted(
            &mut io,
            0,
            tag,
            VaultAnswer::Event(Event::Owner(Ok(Some([0x11; 20])))),
        )
        .unwrap();
    let (call, _, params) = io.last();
    assert_eq!(params["form"], "feed_head");
    engine
        .response(
            &mut io,
            0,
            call,
            Ok(&whole_json(404, br#"{"code":404,"message":"Not Found"}"#)),
        )
        .unwrap();
    let (call, _, params) = io.last();
    assert_eq!(params["form"], "chunk");
    assert_eq!(params["feed"]["index"], 0);
    engine
        .response(
            &mut io,
            0,
            call,
            Ok(&whole_json(404, br#"{"code":404,"message":"Not Found"}"#)),
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"object":[["exists",{"boolean":false}]]}}"#
    );
    // An update's signature: main's own SOC, the Bee wallet key, no page.
    engine
        .shell(
            &mut io,
            0,
            2,
            ShellMethod::Feed,
            Some(&format!(
                r#"{{"op":"update","key":{{"kind":"bee_wallet"}},"owner":"{}","topic":"{}","reference":"{}","batch":"{}"}}"#,
                "11".repeat(20),
                "77".repeat(32),
                "ab".repeat(32),
                "cd".repeat(32)
            )),
        )
        .unwrap();
    let (tag, _) = io.vaults.pop().unwrap();
    engine
        .vaulted(
            &mut io,
            0,
            tag,
            VaultAnswer::Event(Event::Owner(Ok(Some([0x11; 20])))),
        )
        .unwrap();
    let (call, _, _) = io.last();
    engine
        .response(
            &mut io,
            0,
            call,
            Ok(&serde_json::json!({
                "status": 200,
                "status_text": "OK",
                "headers": [
                    ["swarm-feed-index", "0000000000000002"],
                    ["swarm-feed-index-next", "0000000000000003"],
                ],
                "body_base64": "",
            })
            .to_string()),
        )
        .unwrap();
    let (_, ask) = io.vaults.pop().unwrap();
    let VaultAsk::OwnSign(ask) = ask else {
        panic!("main's own SOC: {ask:?}")
    };
    let soc = &ask.soc;
    assert_eq!(soc.key, SignKey::BeeWallet);
    assert_eq!(soc.hold, None);
    // K2: the vault's Bee wallet isn't the owner main named, so the update
    // ends at the owner's answer: no call to main, nothing to sign.
    let sent = io.sent.len();
    engine
        .shell(
            &mut io,
            0,
            3,
            ShellMethod::Feed,
            Some(&format!(
                r#"{{"op":"update","key":{{"kind":"bee_wallet"}},"owner":"{}","topic":"{}","reference":"{}","batch":"{}"}}"#,
                "11".repeat(20),
                "77".repeat(32),
                "ab".repeat(32),
                "cd".repeat(32)
            )),
        )
        .unwrap();
    let (tag, ask) = io.vaults.pop().unwrap();
    assert_eq!(ask, VaultAsk::Owner(SignKey::BeeWallet));
    engine
        .vaulted(
            &mut io,
            0,
            tag,
            VaultAnswer::Event(Event::Owner(Ok(Some([0x22; 20])))),
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(3)),
        r#"{"error_typed":{"object":[["message",{"string":"The Bee wallet this feed request names is no longer the vault's"}],["code",{"string":"owner_changed"}]]}}"#
    );
    assert_eq!(io.sent.len(), sent);
    assert!(io.vaults.is_empty(), "{:?}", io.vaults);
}

/// The store ops' door: the stores moved, `swarm.manifest` the grants too;
/// an op only main makes is forbidden to the chrome.
#[test]
fn the_ops_door() {
    let mut io = Fake::default();
    let mut unmoved = Engine::new(
        Bounds::default(),
        Shared::new(grants(), Bindings::default()),
        true,
    );
    unmoved
        .op(
            &mut io,
            0,
            1,
            ops::HISTORY,
            Some(r#"{"op":"list"}"#),
            ops::Caller::Chrome,
        )
        .unwrap();
    let error = error_of(io.answer_of(1));
    assert_eq!(error.code, ErrorCode::NotMoved);
    assert_eq!(
        error.data,
        Some(serde_json::json!({ "store": "swarm_stores" }))
    );
    let mut grants_unmoved = {
        let mut shared = Shared::new(grants(), Bindings::default());
        shared.stores_moved = true;
        Engine::new(Bounds::default(), shared, false)
    };
    grants_unmoved
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(r#"{"op":"get","origin":{"string":"a"}}"#),
            ops::Caller::Shell,
        )
        .unwrap();
    let error = error_of(io.answer_of(2));
    assert_eq!(error.code, ErrorCode::NotMoved);
    assert_eq!(error.data, Some(serde_json::json!({ "store": "swarm" })));
    let mut engine = moved(Bounds::default());
    engine
        .op(
            &mut io,
            0,
            3,
            ops::IDENTITIES,
            Some(r#"{"op":"grantFeedAccess","key":{"string":"a"}}"#),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(error_of(io.answer_of(3)).code, ErrorCode::Forbidden);
    // `swarm.history`'s `add` is main's alone too: nothing written.
    let statements = io.statements.len();
    engine
        .op(
            &mut io,
            0,
            40,
            ops::HISTORY,
            Some(r#"{"op":"add","entry":{"object":[]}}"#),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(error_of(io.answer_of(40)).code, ErrorCode::Forbidden);
    assert_eq!(io.statements.len(), statements);
    engine
        .op(
            &mut io,
            0,
            4,
            ops::HISTORY,
            Some(r#"{"op":"nope"}"#),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(error_of(io.answer_of(4)).code, ErrorCode::InvalidArgument);
    // An owner-reading op asks the vault and answers once it has.
    engine
        .op(
            &mut io,
            0,
            5,
            ops::IDENTITIES,
            Some(r#"{"op":"previewAppScopedIdentity","key":{"string":"a"}}"#),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(engine.memory_used(), REQUEST_CHARGE);
    let (tag, ask) = io.vaults.pop().unwrap();
    // The preview's new identity is the site's own key (#1164).
    assert!(
        matches!(ask, VaultAsk::Owner(SignKey::SitePublisher(_))),
        "{ask:?}"
    );
    engine
        .vaulted(&mut io, 0, tag, VaultAnswer::Event(Event::Owner(Ok(None))))
        .unwrap();
    let text = result_of(io.answer_of(5));
    assert!(text.starts_with(r#"{"error_typed":"#) || text.starts_with(r#"{"result_typed":"#));
    engine.written(&mut io, 0, 5).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

const SITE_BZZ: &str = "bzz://5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Notes","description":"Notes on Swarm","capabilities":{"swarm":{"publish":{"why":"To publish your notes"}}}}"#;

fn check_params() -> String {
    format!(
        r#"{{"op":"check","key":{{"string":"{SITE_BZZ}"}},"url":{{"string":"{SITE_BZZ}/index.html"}},"eager":{{"boolean":true}}}}"#
    )
}

/// D6: a check asks main `shell.swarm_manifest { for, url }`, its reply's
/// room reserved; a decision's projections write the grants and send
/// `approval.changed` after the answer.
#[test]
fn a_check_fetches_through_main_and_a_decision_projects() {
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, method, params) = io.last();
    assert_eq!(method, "shell.swarm_manifest");
    assert_eq!(
        params,
        serde_json::json!({ "for": 1, "url": format!("{SITE_BZZ}/swarm-manifest.json") })
    );
    assert_eq!(
        io.sent.last().unwrap().3,
        MANIFEST_MOST.div_ceil(3) * 4 + ENVELOPE
    );
    assert_eq!(
        engine.memory_used(),
        REQUEST_CHARGE + store_ops::MANIFEST_CHARGE
    );
    // No swarm-manifest.json: the check asks for freedom-manifest.json
    // (#1160), the first fetch's room released before the second's is
    // reserved.
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    engine.response(&mut io, 0, fetch, Ok(&missing)).unwrap();
    let (fetch, method, params) = io.last();
    assert_eq!(method, "shell.swarm_manifest");
    assert_eq!(
        params,
        serde_json::json!({ "for": 1, "url": format!("{SITE_BZZ}/freedom-manifest.json") })
    );
    assert_eq!(
        engine.memory_used(),
        REQUEST_CHARGE + store_ops::MANIFEST_CHARGE
    );
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
    })
    .to_string();
    engine.response(&mut io, 0, fetch, Ok(&reply)).unwrap();
    let text = result_of(io.answer_of(1));
    assert!(text.contains(r#"["kind",{"string":"consent"}]"#), "{text}");
    let token = text
        .split(r#"["token",{"string":""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned();
    engine.written(&mut io, 0, 1).unwrap();
    assert_eq!(engine.memory_used(), 0);
    assert!(io.changed.is_empty());
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    let text = result_of(io.answer_of(2));
    assert!(text.contains(r#"["allowed",{"boolean":true}]"#), "{text}");
    // The connection and the rule: two changes, each told after the answer.
    assert_eq!(io.changed, vec![SITE_BZZ.to_owned(); 2]);
    let store = engine.shared_mut().grants.lock().unwrap().clone();
    assert!(store.entry(SITE_BZZ).is_some());
    assert!(store.flag(SITE_BZZ, SwarmFlag::Publish));
}

/// D13: `shell.swarm_manifest` has 60 s in all; past it the core cancels it
/// and the check reads `{ failed }` (unresolved); main's late answer is
/// dropped, and the fetch's charge goes then. A malformed answer ends the
/// connection.
#[test]
fn a_fetch_is_bound_in_all_and_read_strictly() {
    let mut engine = moved(Bounds {
        wait_ms: 1000,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    assert_eq!(engine.next_due(), Some(1000));
    engine.tick(&mut io, 1000).unwrap();
    assert_eq!(io.cancels, vec![fetch]);
    let text = result_of(io.answer_of(1));
    assert!(
        text.contains(r#"["reason",{"string":"unresolved"}]"#),
        "{text}"
    );
    engine.written(&mut io, 1000, 1).unwrap();
    assert_eq!(engine.memory_used(), store_ops::MANIFEST_CHARGE);
    engine
        .response(
            &mut io,
            1001,
            fetch,
            Err(r#"{"code":"cancelled","message":"Cancelled"}"#),
        )
        .unwrap();
    assert!(io.answers.is_empty());
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
    // Main's answers, read strictly.
    for bad in [
        r#"{"status":200}"#.to_owned(),
        r#"{"status":99,"body_base64":""}"#.to_owned(),
        r#"{"status":200,"body_base64":"!!"}"#.to_owned(),
        r#"{"failed":"unreachable"}"#.to_owned(),
        r#"{"failed":false}"#.to_owned(),
        serde_json::json!({
            "status": 200,
            "body_base64": fc_swarm_provider::value::encode_base64(&vec![b' '; MANIFEST_MOST + 1]),
        })
        .to_string(),
        r#"{"status":200,"body_base64":"","extra":1}"#.to_owned(),
    ] {
        let mut engine = moved(Bounds::default());
        let mut io = Fake::default();
        engine
            .op(
                &mut io,
                0,
                1,
                ops::MANIFEST,
                Some(&check_params()),
                ops::Caller::Shell,
            )
            .unwrap();
        let (fetch, _, _) = io.last();
        assert_eq!(
            engine.response(&mut io, 0, fetch, Ok(&bad)),
            Err(Fault("swarm_reply")),
            "{bad}"
        );
    }
    // A failure main reports reads as unresolved too.
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    engine
        .response(&mut io, 0, fetch, Ok(r#"{"failed":true}"#))
        .unwrap();
    assert!(result_of(io.answer_of(1)).contains(r#"["reason",{"string":"unresolved"}]"#));
}

/// Main cancels a check while its fetch is out: `cancelled`, the fetch
/// cancelled at main, its charge held until main's answer.
#[test]
fn a_cancelled_check_lets_its_fetch_go_at_main_s_answer() {
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    engine.cancel(&mut io, 0, 1).unwrap();
    assert_eq!(io.answer_of(1), cancelled());
    assert_eq!(io.cancels, vec![fetch]);
    engine.written(&mut io, 0, 1).unwrap();
    assert_eq!(engine.memory_used(), store_ops::MANIFEST_CHARGE);
    assert_eq!(engine.requests(), 1);
    engine
        .response(
            &mut io,
            0,
            fetch,
            Err(r#"{"code":"cancelled","message":"Cancelled"}"#),
        )
        .unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// SW-1's hold defers an identity op's change: the op answers nothing until
/// the hold ends, then its change is made and answered to it (its owners
/// read after), and the file written once.
#[test]
fn a_held_change_is_answered_to_its_op() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::feeds::FeedStore;
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    let text = r#"{"version":2,"nextPublisherKeyIndex":1,"origins":{"a":{"activeIdentityId":"app-scoped:0","identities":{"app-scoped:0":{"id":"app-scoped:0","mode":"app-scoped","publisherKeyIndex":0,"walletIndex":null,"label":"A","createdAt":1,"lastUsedAt":null},"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}},"feedGranted":true,"grantedAt":1,"feeds":{}}}}"#;
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(FeedStore::load(Some(text.as_bytes()), 0, |_| false).store);
    shared.keeper.hold(HoldId(99), JsString::from("a"));
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(r#"{"op":"activateIdentity","key":{"string":"a"},"identity_id":{"string":"bee-wallet"}}"#),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(io.answers.is_empty());
    assert!(io.feed_texts.is_empty());
    assert_eq!(engine.requests(), 1);
    engine.release_hold(&mut io, HoldId(99));
    engine.room(&mut io, 0).unwrap();
    assert_eq!(io.feed_texts.len(), 1);
    // The state with owners: the vault's owners asked, then the answer.
    while let Some((tag, ask)) = io.vaults.pop() {
        let answer = match ask {
            VaultAsk::Owner(_) => VaultAnswer::Event(Event::Owner(Ok(Some([0x22; 20])))),
            VaultAsk::Accounts => VaultAnswer::Accounts(Ok(Vec::new())),
            other => panic!("{other:?}"),
        };
        engine.vaulted(&mut io, 0, tag, answer).unwrap();
    }
    let text = result_of(io.answer_of(1));
    assert!(
        text.contains(r#"["activeIdentityId",{"string":"bee-wallet"}]"#),
        "{text}"
    );
    engine.written(&mut io, 0, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

// --- D17: a user's Swarm grant change detaches -----------------------------------

/// `SITE_BZZ`'s record: a manifest that manages the connection and the
/// publish rule, the publish capability acknowledged.
const MANAGED: &str = r#"{"managed":{"connection":["publish"],"autoApprove.publish":["publish"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;

/// An engine whose stores and grants have moved, the manifest store
/// holding `SITE_BZZ`'s record [`MANAGED`] and the grants its connection
/// with the publish rule.
fn managed() -> Engine {
    let mut engine = moved(Bounds::default());
    let shared = engine.shared_mut();
    let file = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    shared
        .manifests
        .load(&FileRead::Bytes(file.as_bytes().to_vec()), || {
            FileRead::Missing
        })
        .unwrap();
    let mut grants = shared.grants.lock().unwrap();
    let _ = grants.connect(SITE_BZZ, 1);
    let _ = grants.set_flag(SITE_BZZ, SwarmFlag::Publish, true);
    drop(grants);
    engine
}

/// The site's record in the last text the manifest store saved.
fn saved_record(io: &Fake, site: &str) -> Option<String> {
    let text = io.manifest_saves.last()?;
    let file: serde_json::Value = serde_json::from_str(text).unwrap();
    let record = &file["records"][site];
    (!record.is_null()).then(|| record.to_string())
}

fn get_params(site: &str) -> String {
    format!(r#"{{"op":"get","origin":{{"string":"{site}"}}}}"#)
}

/// D17: a user's change of a rule detaches that projection from the site's
/// record as `detachManaged` does (marked detached, no longer managed, the
/// revision moved on, saved through its journal), the other projections
/// staying managed; nothing is answered or told. A connection the user
/// revoked disconnects: the record goes. A site with no record, or a core
/// whose stores haven't moved, changes nothing.
#[test]
fn a_users_grant_change_detaches_its_projection() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut engine = managed();
    let mut io = Fake::default();
    let publish = Projection::AutoApprove(Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, publish, 0, false)
        .unwrap();
    // The journal, then the commit.
    assert_eq!(io.manifest_saves.len(), 2);
    assert!(io.manifest_saves[0].contains(r#""pending""#));
    assert_eq!(
        saved_record(&io, SITE_BZZ).unwrap(),
        r#"{"managed":{"connection":["publish"]},"acknowledged":{"publish":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":2,"detached":{"autoApprove.publish":true}}"#
    );
    assert!(io.answers.is_empty());
    assert!(io.changed.is_empty());
    assert_eq!(engine.requests(), 0);
    // A site with no record: nothing saved.
    engine
        .grant_changed(&mut io, 0, "https://b.example", publish, 0, false)
        .unwrap();
    assert_eq!(io.manifest_saves.len(), 2);
    // The connection, which the event loop revoked first: the record goes,
    // and nothing is told (the revoke finds no grant left).
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert_eq!(io.manifest_saves.len(), 4);
    assert_eq!(saved_record(&io, SITE_BZZ), None);
    assert!(io.changed.is_empty());
    // Before the stores move, main holds the manifest store.
    let mut unmoved = Engine::new(
        Bounds::default(),
        Shared::new(grants(), Bindings::default()),
        true,
    );
    let mut io = Fake::default();
    unmoved
        .grant_changed(&mut io, 0, SITE, publish, 0, false)
        .unwrap();
    assert!(io.manifest_saves.is_empty());
    assert!(!unmoved.shared_mut().manifests.is_loaded());
}

/// D17's order: a detach waits for the site's `swarm.manifest` op that came
/// before it (a check whose fetch is out, which decides against the record
/// as it stands once the fetch returns), and the site's op that comes after
/// it waits for the detach; another site's op goes on.
#[test]
fn a_detach_keeps_its_place_among_the_sites_ops() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut engine = managed();
    let mut io = Fake::default();
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, method, _) = io.last();
    assert_eq!(method, "shell.swarm_manifest");
    let publish = Projection::AutoApprove(Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, publish, 0, false)
        .unwrap();
    assert!(
        io.manifest_saves.is_empty(),
        "the detach waits for the check"
    );
    // The site's own op waits behind the detach; another site's doesn't.
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&get_params(SITE_BZZ)),
            ops::Caller::Shell,
        )
        .unwrap();
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&get_params("https://b.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(3)),
        r#"{"result_typed":{"null":true}}"#
    );
    assert!(io.answers.is_empty());
    // No swarm-manifest.json: the check asks for freedom-manifest.json
    // (#1160), and the detach and the site's op still wait.
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    engine.response(&mut io, 0, fetch, Ok(&missing)).unwrap();
    let (fetch, method, params) = io.last();
    assert_eq!(method, "shell.swarm_manifest");
    assert_eq!(params["url"], format!("{SITE_BZZ}/freedom-manifest.json"));
    assert!(io.answers.is_empty());
    assert!(
        io.manifest_saves.is_empty(),
        "the detach waits for the check"
    );
    // The check's manifest: it answers and keeps the record it read, with
    // what it observed; then the detach; then the site's op.
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
    })
    .to_string();
    engine.response(&mut io, 0, fetch, Ok(&reply)).unwrap();
    let answered: Vec<u64> = io.answers.iter().map(|(id, _)| *id).collect();
    assert_eq!(answered, [1, 2]);
    assert!(result_of(io.answer_of(1)).contains(r#"["kind",{"string":"ready"}]"#));
    assert_eq!(
        io.manifest_saves.len(),
        3,
        "the check's save, then the detach's two"
    );
    let record: serde_json::Value =
        serde_json::from_str(&saved_record(&io, SITE_BZZ).unwrap()).unwrap();
    assert!(record["observed"].is_object(), "{record}");
    assert_eq!(
        record["detached"],
        serde_json::json!({ "autoApprove.publish": true })
    );
    assert_eq!(
        record["managed"],
        serde_json::json!({ "connection": ["publish"] })
    );
    assert_eq!(record["revision"], 2);
    let text = result_of(io.answer_of(2));
    assert!(
        text.contains(r#"["autoApprove.publish",{"boolean":true}]"#),
        "{text}"
    );
    assert!(text.contains(r#"["revision",{"number":"2"}]"#), "{text}");
    for id in 1..=3 {
        engine.written(&mut io, 0, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// D17 and SW-1's hold: a connection the user revoked disconnects, which
/// revokes the site's feed grant; no hold defers that revoke, so while the
/// site's SOC holds the keeper the detach goes on at once, whole: the feed
/// grant goes, the record goes, and the site's next op is answered.
#[test]
fn a_detach_goes_on_during_a_hold_on_its_site() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::manifests::Projection;
    let mut engine = managed();
    let mut io = Fake::default();
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let _ = shared.grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert!(engine.detaches.is_empty(), "made at once");
    assert_eq!(saved_record(&io, SITE_BZZ), None);
    assert!(!feed_granted(&mut engine));
    let file: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
    assert_eq!(file["origins"][SITE_BZZ]["feedGranted"], false);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&get_params(SITE_BZZ)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"null":true}}"#
    );
    engine.release_hold(&mut io, HoldId(7));
    engine.written(&mut io, 0, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// `SITE_BZZ` on the Bee wallet, its feed grant given.
fn site_feeds() -> fc_swarm_provider::stores::feeds::FeedStore {
    site_feeds_granted(true)
}

/// `SITE_BZZ` on the Bee wallet, its feed grant given or not.
fn site_feeds_granted(granted: bool) -> fc_swarm_provider::stores::feeds::FeedStore {
    let feeds = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{SITE_BZZ}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":{granted},"grantedAt":1,"feeds":{{}}}}}}}}"#
    );
    fc_swarm_provider::stores::feeds::FeedStore::load(Some(feeds.as_bytes()), 0, |_| false).store
}

/// The Swarm grants' writer in memory, whose writes fail while `down` is
/// set, as `GrantsFile` fails: a narrowing stands in memory all the same
/// and leaves the file behind, which `settle` writes once writes work.
struct FlakyWriter {
    down: Arc<std::sync::atomic::AtomicBool>,
    behind: bool,
}

impl FlakyWriter {
    fn down(&self) -> bool {
        self.down.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl GrantsWriter for FlakyWriter {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        let mut store = grants.lock().unwrap();
        let mut next = store.clone();
        let effect = change(&mut next).effect;
        if !self.down() {
            *store = next;
            self.behind = false;
            return GrantWritten {
                effect,
                error: None,
                full: false,
            };
        }
        let error = Some(JsString::from("The Swarm grants could not be written"));
        if effect == GrantEffect::Narrowing {
            *store = next;
            self.behind = true;
            return GrantWritten {
                effect,
                error,
                full: false,
            };
        }
        GrantWritten {
            effect: GrantEffect::Unchanged,
            error,
            full: false,
        }
    }

    fn settle(&mut self, _grants: &Mutex<SwarmStore>) -> Option<JsString> {
        if !self.behind {
            return None;
        }
        if self.down() {
            return Some(JsString::from("The Swarm grants could not be written"));
        }
        self.behind = false;
        None
    }

    fn behind(&self) -> bool {
        self.behind
    }
}

fn connected(engine: &mut Engine) -> bool {
    engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .entry(SITE_BZZ)
        .is_some()
}

fn feed_granted(engine: &mut Engine) -> bool {
    engine
        .shared_mut()
        .keeper
        .store()
        .has_feed_grant(&JsString::from(SITE_BZZ))
}

/// Whether `SITE_BZZ`'s active identity is still the Bee wallet.
fn bee_active(engine: &Engine) -> bool {
    engine
        .shared()
        .keeper
        .store()
        .active_origin_identity(&JsString::from(SITE_BZZ))
        .and_then(|identity| identity.get("id").cloned())
        == Some(fc_json::JsValue::String(JsString::from("bee-wallet")))
}

/// D17 fails closed. The event loop writes the user's disconnect at once,
/// so an older manifest decision can connect the site again after it
/// (deviation `grant-check-order`), and the disconnect's detach is what
/// takes that back. When the manifest store can't be written, the detach's
/// transaction fails, and the site's connection and feed grant go all the
/// same, told to main: the record is left as it was, granting nothing.
#[test]
fn a_disconnects_detach_that_cant_save_still_disconnects() {
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::manifests::Projection;
    let mut engine = managed();
    let mut io = Fake::default();
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    {
        // The user's revoke, then the older decision's connect.
        let mut grants = engine.shared_mut().grants.lock().unwrap();
        let _ = grants.revoke(SITE_BZZ);
        let _ = grants.connect(SITE_BZZ, 2);
    }
    io.fail_manifests = true;
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert!(!connected(&mut engine), "the disconnect stands");
    assert!(!feed_granted(&mut engine));
    assert_eq!(io.changed, [SITE_BZZ]);
    assert!(io.manifest_saves.is_empty());
    assert_eq!(io.feed_texts.len(), 1);
    // A rule's detach that can't save leaves the grants as the user made
    // them.
    let mut engine = managed();
    let mut io = Fake {
        fail_manifests: true,
        ..Fake::default()
    };
    let publish =
        Projection::AutoApprove(fc_swarm_provider::stores::manifests::Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, publish, 0, false)
        .unwrap();
    assert!(connected(&mut engine));
    assert!(io.changed.is_empty());
}

/// "SW-1 in the core": the chrome's `revoke-feed-access` while a feed
/// signature holds its site is made at once and answered (no hold defers a
/// revoke: the upload's guard refuses the SOC the hold covers). Main's
/// `grantFeedAccess` for the site after it (the user's own prompt) is made
/// after it, so the revoke can't undo it; the hold's end makes nothing
/// more, and the file's last text holds the grant. Codex's finding 1 on
/// #704 (a batch of deferred changes undoing a revoke) needs a revoke
/// deferred behind a hold, which none is.
#[test]
fn a_feed_revoke_during_a_hold_is_made_at_once_and_a_later_grant_stands() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(!feed_granted(&mut engine));
    let file: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
    assert_eq!(file["origins"][SITE_BZZ]["feedGranted"], false);
    let grant = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::IDENTITIES,
            Some(&grant),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(2)).contains("result"));
    let texts = io.feed_texts.len();
    engine.release_hold(&mut io, HoldId(7));
    assert_eq!(io.feed_texts.len(), texts, "nothing deferred is left");
    assert!(feed_granted(&mut engine), "the later grant stands");
    let file: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
    assert_eq!(file["origins"][SITE_BZZ]["feedGranted"], true);
    for id in [1, 2] {
        engine.written(&mut io, 0, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// D17's unsettled site, a hold: while an identity change of the site
/// waits for a signature, the site's next change of a user's that widens
/// (another switch, a feed grant) is refused `busy`, to try again, rather
/// than queued behind it; its revoke still goes on, at once. Once the hold
/// ends, the change waiting is made and answered, and the site takes
/// changes again.
#[test]
fn a_site_whose_change_waits_for_a_hold_refuses_its_next_widening() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let ensure = format!(
        r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{SITE_BZZ}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
    );
    let grant = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let run = |engine: &mut Engine, io: &mut Fake, id: u64, params: &str, caller| {
        let method = ops::IDENTITIES;
        engine.op(io, 0, id, method, Some(params), caller).unwrap();
    };
    run(&mut engine, &mut io, 1, &ensure, ops::Caller::Shell);
    assert!(io.answers.is_empty(), "deferred by the hold");
    for (id, params) in [(2, &ensure), (3, &grant)] {
        run(&mut engine, &mut io, id, params, ops::Caller::Shell);
        let text = result_of(io.answer_of(id));
        assert!(text.contains("try again"), "{text}");
        assert!(text.contains(r#"["code",{"string":"busy"}]"#), "{text}");
    }
    run(&mut engine, &mut io, 4, &revoke, ops::Caller::Chrome);
    assert_eq!(
        result_of(io.answer_of(4)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    engine.release_hold(&mut io, HoldId(7));
    engine.room(&mut io, 0).unwrap();
    assert!(result_of(io.answer_of(1)).contains("result"));
    run(&mut engine, &mut io, 5, &grant, ops::Caller::Shell);
    assert!(result_of(io.answer_of(5)).contains("result"));
    assert!(feed_granted(&mut engine));
    for id in 1..=5 {
        engine.written(&mut io, 0, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// Codex's second review of #704, the per-site drain, on the engine: two
/// sites' switches each wait for their own site's hold. The second site's
/// hold ends first: its switch is made, written and answered while the
/// first's still waits for its own hold, whose end then makes it. So too
/// when the second's write fails (answered with the error, the store
/// unchanged) and when its caller was cancelled (the change made, answered
/// once, as cancelled). Each op is answered once, no ticket or charge is
/// left, and nothing is written but each change's own.
#[test]
fn a_holds_end_makes_its_sites_change_past_another_sites_waiting() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    for case in ["made", "failed", "cancelled"] {
        let mut engine = moved(Bounds::default());
        let mut io = Fake::default();
        let (a, b) = (SITE_BZZ, "https://b.example");
        let shared = engine.shared_mut();
        shared.keeper = Keeper::new(site_feeds());
        shared.keeper.hold(HoldId(1), JsString::from(a));
        shared.keeper.hold(HoldId(2), JsString::from(b));
        let ensure = |key: &str| {
            format!(
                r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{key}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
            )
        };
        for (id, key) in [(1, a), (2, b)] {
            engine
                .op(
                    &mut io,
                    0,
                    id,
                    ops::IDENTITIES,
                    Some(&ensure(key)),
                    ops::Caller::Shell,
                )
                .unwrap();
        }
        assert!(io.answers.is_empty(), "{case}");
        assert_eq!(engine.shared_mut().keeper.deferred(), 2, "{case}");
        let texts = io.feed_texts.len();
        match case {
            "failed" => io.fail_feeds = true,
            "cancelled" => engine.cancel(&mut io, 0, 2).unwrap(),
            _ => {}
        }
        let owners = |engine: &mut Engine, io: &mut Fake| {
            while let Some((tag, ask)) = io.vaults.pop() {
                let answer = match ask {
                    VaultAsk::Owner(_) => VaultAnswer::Event(Event::Owner(Ok(Some([0x22; 20])))),
                    VaultAsk::Accounts => VaultAnswer::Accounts(Ok(Vec::new())),
                    other => panic!("{other:?}"),
                };
                engine.vaulted(io, 0, tag, answer).unwrap();
            }
        };
        engine.release_hold(&mut io, HoldId(2));
        engine.room(&mut io, 0).unwrap();
        owners(&mut engine, &mut io);
        io.fail_feeds = false;
        let answered = |io: &Fake, id: u64| io.answers.iter().filter(|(i, _)| *i == id).count();
        assert_eq!(answered(&io, 2), 1, "{case}: once");
        assert_eq!(answered(&io, 1), 0, "{case}: a's still waits");
        assert_eq!(engine.shared_mut().keeper.deferred(), 1, "{case}");
        let made = case != "failed";
        assert_eq!(io.feed_texts.len(), texts + usize::from(made), "{case}");
        let b_active = engine
            .shared_mut()
            .keeper
            .store()
            .active_origin_identity(&JsString::from(b))
            .is_some();
        assert_eq!(b_active, made, "{case}");
        match case {
            "made" => assert!(result_of(io.answer_of(2)).contains("result"), "{case}"),
            "failed" => assert!(result_of(io.answer_of(2)).contains("disk full"), "{case}"),
            _ => {}
        }
        engine.release_hold(&mut io, HoldId(1));
        engine.room(&mut io, 0).unwrap();
        owners(&mut engine, &mut io);
        assert_eq!(answered(&io, 1), 1, "{case}");
        assert!(result_of(io.answer_of(1)).contains("result"), "{case}");
        assert_eq!(io.feed_texts.len(), texts + usize::from(made) + 1, "{case}");
        assert!(engine.tickets.is_empty(), "{case}: no ticket left");
        for id in [1, 2] {
            engine.written(&mut io, 0, id).unwrap();
        }
        assert_eq!((engine.memory_used(), engine.requests()), (0, 0), "{case}");
    }
}

/// The chrome's manifest `disconnect` while a feed signature holds the site
/// is made at once and answered: no hold defers its feed grant's revoke.
/// The record, the connection and the feed grant go, and the hold's end
/// makes nothing more.
#[test]
fn a_manifest_disconnect_during_a_hold_is_made_at_once() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let mut engine = managed();
    let mut io = Fake::default();
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&disconnect),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert_eq!(saved_record(&io, SITE_BZZ), None);
    assert!(!connected(&mut engine));
    assert!(!feed_granted(&mut engine));
    let texts = io.feed_texts.len();
    engine.release_hold(&mut io, HoldId(7));
    assert_eq!(io.feed_texts.len(), texts);
    engine.written(&mut io, 0, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// A widening that waits for SW-1's hold (main's `ensureAntWalletIdentity`
/// with `activate`, which the hold defers) ends `busy` at `HOLD_WAIT_MS`,
/// its deferred change taken back: the hold's end makes nothing of it.
#[test]
fn a_widening_waiting_on_a_hold_ends_busy_at_its_bound_and_makes_nothing() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let ensure = format!(
        r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{SITE_BZZ}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&ensure),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(io.answers.is_empty(), "deferred by the hold");
    let store = engine.shared_mut().keeper.store().clone();
    engine.tick(&mut io, HOLD_WAIT_MS).unwrap();
    assert_eq!(error_of(io.answer_of(1)).code, ErrorCode::Busy);
    engine.release_hold(&mut io, HoldId(7));
    assert!(io.feed_texts.is_empty(), "nothing made");
    assert_eq!(engine.shared_mut().keeper.store(), &store);
    engine.written(&mut io, HOLD_WAIT_MS, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// `manifest` as the check's first file serves it: #1160's
/// `swarm-manifest.json` takes `swarm-manifest/1`, so the check reads it at
/// its first fetch and asks for no `freedom-manifest.json`. The consent's
/// fingerprint is the same for either file.
fn first_file(manifest: &str) -> String {
    manifest.replacen(
        r#""schema":"freedom-manifest/1""#,
        r#""schema":"swarm-manifest/1""#,
        1,
    )
}

/// A first check of `SITE_BZZ` with `manifest`, answered: its consent's
/// token, the check answered and written.
fn consent_token(engine: &mut Engine, io: &mut Fake, manifest: &str) -> String {
    engine
        .op(
            io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, method, _) = io.last();
    assert_eq!(method, "shell.swarm_manifest");
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(manifest).as_bytes()),
    })
    .to_string();
    engine.response(io, 0, fetch, Ok(&reply)).unwrap();
    let text = result_of(io.answer_of(1));
    assert!(text.contains(r#"["kind",{"string":"consent"}]"#), "{text}");
    engine.written(io, 0, 1).unwrap();
    text.split(r#"["token",{"string":""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned()
}

/// `decide` `allow` of `token` for `SITE_BZZ`, as request `id`, answered.
fn decide_allow(engine: &mut Engine, io: &mut Fake, id: u64, token: &str) {
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(io, 0, id, ops::MANIFEST, Some(&decide), ops::Caller::Shell)
        .unwrap();
    let text = result_of(io.answer_of(id));
    assert!(text.contains(r#"["allowed",{"boolean":true}]"#), "{text}");
    engine.written(io, 0, id).unwrap();
}

/// D17 and main's hang watchdog: `swarm.manifest`'s `get`, `decide`,
/// `use-individual` and `disconnect` are immediate methods (main's 15 s).
/// One of a site's that waits for a detach (itself waiting for a check's
/// fetch, up to D13's 60 s) waits at most `HOLD_WAIT_MS` from its coming:
/// then a `get` or a `use-individual` ends `busy`, having made nothing.
#[test]
fn a_manifest_op_waiting_for_a_detach_ends_busy_at_its_bound() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut engine = managed();
    let mut io = Fake::default();
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let rule = Projection::AutoApprove(Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, false)
        .unwrap();
    let get = get_params(SITE_BZZ);
    let individual = format!(
        r#"{{"op":"use-individual","origin":{{"string":"{SITE_BZZ}"}},"capability":{{"string":"publish"}}}}"#
    );
    engine
        .op(
            &mut io,
            1_000,
            2,
            ops::MANIFEST,
            Some(&get),
            ops::Caller::Shell,
        )
        .unwrap();
    engine
        .op(
            &mut io,
            1_000,
            3,
            ops::MANIFEST,
            Some(&individual),
            ops::Caller::Chrome,
        )
        .unwrap();
    engine.tick(&mut io, 1_000 + HOLD_WAIT_MS - 1).unwrap();
    assert!(io.answers.is_empty());
    let saves = io.manifest_saves.len();
    engine.tick(&mut io, 1_000 + HOLD_WAIT_MS).unwrap();
    assert_eq!(error_of(io.answer_of(2)).code, ErrorCode::Busy);
    assert_eq!(error_of(io.answer_of(3)).code, ErrorCode::Busy);
    assert_eq!(io.manifest_saves.len(), saves, "nothing made");
    assert!(connected(&mut engine));
    // The check and the detach go on.
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    })
    .to_string();
    engine
        .response(&mut io, 1_000 + HOLD_WAIT_MS, fetch, Ok(&reply))
        .unwrap();
    assert!(result_of(io.answer_of(1)).contains("ready"));
    let record: serde_json::Value =
        serde_json::from_str(&saved_record(&io, SITE_BZZ).unwrap()).unwrap();
    assert_eq!(record["detached"]["autoApprove.publish"], true);
    for id in 1..=3 {
        engine.written(&mut io, 1_000 + HOLD_WAIT_MS, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// The chrome's `disconnect` waiting for that detach only takes access
/// away: at `HOLD_WAIT_MS` from its coming it runs, through SW-1's hold on
/// the site too, the time being out, and answers: the record, the
/// connection and the feed grant gone. Nothing before it gives that access
/// back: the check in flight, deciding against the store as it stands,
/// finds the record gone and saves a fresh observation of the site, which
/// grants nothing, and the detach only marks it.
#[test]
fn a_manifest_disconnect_waiting_for_a_detach_is_made_at_its_bound() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut engine = managed();
    let mut io = Fake::default();
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    // The user turned the publish rule off: its detach waits for the check.
    let _ =
        engine
            .shared_mut()
            .grants
            .lock()
            .unwrap()
            .set_flag(SITE_BZZ, SwarmFlag::Publish, false);
    let rule = Projection::AutoApprove(Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&disconnect),
            ops::Caller::Chrome,
        )
        .unwrap();
    engine.tick(&mut io, HOLD_WAIT_MS - 1).unwrap();
    assert!(io.answers.is_empty());
    engine.tick(&mut io, HOLD_WAIT_MS).unwrap();
    assert_eq!(
        result_of(io.answer_of(2)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert_eq!(saved_record(&io, SITE_BZZ), None);
    assert!(!connected(&mut engine));
    assert!(!feed_granted(&mut engine));
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    })
    .to_string();
    engine
        .response(&mut io, HOLD_WAIT_MS, fetch, Ok(&reply))
        .unwrap();
    assert!(io.answers.iter().any(|(id, _)| *id == 1));
    // The check saved a fresh observation of the site, which grants
    // nothing.
    assert!(saved_record(&io, SITE_BZZ).is_some());
    assert!(!connected(&mut engine));
    assert!(!feed_granted(&mut engine));
    engine.release_hold(&mut io, HoldId(7));
    for id in 1..=2 {
        engine.written(&mut io, HOLD_WAIT_MS, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// D17: the narrowing a disconnect's detach makes sure of stands on disk
/// before its transaction runs. The feed store's writes fail, or the
/// grants', or both: the site's feed grant and connection go in memory all
/// the same, so nothing reads them, and main is told; the detach waits.
/// The files left behind are the thread's own to write again, 1 s later,
/// then 2 s after that while writes still fail; once they work, the files
/// hold what memory does, and the detach's transaction runs (failing here,
/// as the manifest store can't be saved) and the detach goes.
#[test]
fn a_disconnects_narrowing_that_cant_be_written_stands_in_memory_and_is_written_later() {
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::manifests::Projection;
    use std::sync::atomic::{AtomicBool, Ordering};
    for (feeds_down, grants_down) in [(true, false), (false, true), (true, true)] {
        let down = Arc::new(AtomicBool::new(grants_down));
        let mut engine = managed();
        let shared = engine.shared_mut();
        shared.grants_writer = Some(Box::new(FlakyWriter {
            down: Arc::clone(&down),
            behind: false,
        }));
        shared.keeper = Keeper::new(site_feeds());
        {
            // The user's revoke, then an older decision's connect.
            let mut grants = shared.grants.lock().unwrap();
            let _ = grants.revoke(SITE_BZZ);
            let _ = grants.connect(SITE_BZZ, 2);
        }
        let mut io = Fake {
            fail_manifests: true,
            fail_feeds: feeds_down,
            ..Fake::default()
        };
        engine
            .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
            .unwrap();
        let case = format!("feeds down {feeds_down}, grants down {grants_down}");
        assert!(!connected(&mut engine), "{case}");
        assert!(!feed_granted(&mut engine), "{case}");
        assert_eq!(io.changed, [SITE_BZZ], "{case}");
        assert_eq!(
            engine.detaches.len(),
            1,
            "waits for its take-back on disk: {case}"
        );
        assert_eq!(
            engine.next_due(),
            Some(1_000),
            "written again in 1 s: {case}"
        );
        let mut now = 1_000;
        if feeds_down && grants_down {
            // Still failing: the next try 2 s later.
            engine.tick(&mut io, now).unwrap();
            assert_eq!(engine.next_due(), Some(3_000), "{case}");
            now = 3_000;
        }
        io.fail_feeds = false;
        down.store(false, Ordering::SeqCst);
        engine.tick(&mut io, now).unwrap();
        // Written: no file's write is planned (the manifest store, which
        // its failed save unloaded, is read again on its own timer).
        assert_eq!(engine.settle_due, None, "written: {case}");
        assert!(
            engine.detaches.is_empty(),
            "then its transaction ran: {case}"
        );
        assert!(!engine.shared_mut().keeper.behind(), "{case}");
        if feeds_down {
            let file: serde_json::Value =
                serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
            assert_eq!(file["origins"][SITE_BZZ]["feedGranted"], false, "{case}");
        }
        assert!(!connected(&mut engine), "{case}");
    }
}

/// [`a_disconnects_narrowing_that_cant_be_written_stands_in_memory_and_is_written_later`]
/// with the manifest store saving: the chrome's `get` of the site, waiting
/// behind that detach while the feed store's write fails, answers once the
/// write works and the detach's transaction has run, and answers the
/// record as that transaction left it, removed: typed `null` (Codex's
/// review of #749).
#[test]
fn a_get_behind_a_disconnects_unwritten_narrowing_answers_null_once_it_runs() {
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::manifests::Projection;
    let mut engine = managed();
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    {
        let mut grants = shared.grants.lock().unwrap();
        let _ = grants.revoke(SITE_BZZ);
        let _ = grants.connect(SITE_BZZ, 2);
    }
    let mut io = Fake {
        fail_feeds: true,
        ..Fake::default()
    };
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 1, "waits for its take-back on disk");
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&get_params(SITE_BZZ)),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert!(io.answers.is_empty(), "the get waits for the detach");
    assert_eq!(engine.next_due(), Some(1_000), "written again in 1 s");
    let saves = io.manifest_saves.len();
    io.fail_feeds = false;
    engine.tick(&mut io, 1_000).unwrap();
    assert!(engine.detaches.is_empty(), "the detach's transaction ran");
    assert!(io.manifest_saves.len() > saves, "and saved");
    assert_eq!(saved_record(&io, SITE_BZZ), None, "the record removed");
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"null":true}}"#,
        "the get reads the record as the detach left it"
    );
    engine.written(&mut io, 1_000, 1).unwrap();
    assert!(!connected(&mut engine));
    assert!(!feed_granted(&mut engine));
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// A manifest asking for feeds.
const FEEDS_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Feeds","description":"Feeds on Swarm","capabilities":{"swarm":{"feeds":{"why":"To keep your feeds"}}}}"#;

/// D17's fail-open, exactly as Codex's review of #689 laid it out: the
/// site has its feeds rule on but not its feed grant, so a check mints a
/// consent for `feeds`; the user allows it, then turns the feeds rule off
/// before the swarm thread applies the decision, which then reads the rule
/// off and turns it on. The rule's detach turns it off again; the feed
/// grant the user allowed stands.
#[test]
fn a_feeds_rules_detach_turns_it_off_again_after_a_consent_minted_while_it_was_on() {
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds_granted(false));
    {
        let mut grants = shared.grants.lock().unwrap();
        let _ = grants.connect(SITE_BZZ, 1);
        let _ = grants.set_flag(SITE_BZZ, SwarmFlag::Feeds, true);
    }
    let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
    let feeds_rule = |engine: &mut Engine| {
        engine
            .shared_mut()
            .grants
            .lock()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Feeds)
    };
    let _ = engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .set_flag(SITE_BZZ, SwarmFlag::Feeds, false);
    decide_allow(&mut engine, &mut io, 2, &token);
    assert!(feeds_rule(&mut engine), "the decision turned it back on");
    let rule = Projection::AutoApprove(Capability::Feeds);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    assert!(!feeds_rule(&mut engine), "the user's off stands");
    assert!(feed_granted(&mut engine));
    assert!(engine.detaches.is_empty());
}

/// A check of `site`, eager.
fn check_params_for(site: &str) -> String {
    format!(
        r#"{{"op":"check","key":{{"string":"{site}"}},"url":{{"string":"{site}/index.html"}},"eager":{{"boolean":true}}}}"#
    )
}

/// D13 and main's hang watchdog: a check's whole life, from its coming,
/// fits its five D13 waits (its place and base, then each of #1160's two
/// files' charge and fetch: 300 s; main's watchdog for it is 315 s), so
/// time it spends waiting for a detach comes out of them. A check behind a
/// disconnect whose detach waits for the manifest store to read again
/// answers `busy` at 300 s, having made nothing.
#[test]
fn a_check_blocked_behind_a_waiting_detach_answers_within_its_budget() {
    use fc_swarm_provider::stores::manifests::{ManifestStore, Projection};
    let mut engine = managed();
    let mut io = Fake {
        fail_reads: u32::MAX,
        ..Fake::default()
    };
    let shared = engine.shared_mut();
    shared.manifests = ManifestStore::new();
    let _ = shared.grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 1, "the detach waits for a read");
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        io.sent.is_empty(),
        "no fetch: the check waits for the detach"
    );
    // Past the three waits of a one-file check, it still waits.
    engine.tick(&mut io, 3 * 60_000).unwrap();
    assert!(io.answers.is_empty());
    engine.tick(&mut io, 5 * 60_000 - 1).unwrap();
    assert!(io.answers.is_empty());
    engine.tick(&mut io, 5 * 60_000).unwrap();
    assert_eq!(error_of(io.answer_of(1)).code, ErrorCode::Busy);
    io.fail_reads = 0;
    engine.tick(&mut io, 6 * 60_000).unwrap();
    assert!(engine.detaches.is_empty());
    engine.written(&mut io, 6 * 60_000, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// D17 and main's hang watchdog: the chrome's `get` (which the browser
/// awaits inside the site's origin lock) behind a disconnect's detach that
/// waits for the manifest store to read again is never left unanswered. If
/// the store reads at the detach's retry, the detach runs and the `get`
/// answers the record after it; if it never does, the `get` ends `busy` at
/// `HOLD_WAIT_MS` from its coming, having read nothing, and the detach goes
/// on. (Found as the explorer's classic seed 2036, whose drain let no time
/// pass.)
#[test]
fn a_get_behind_a_waiting_detach_is_answered_by_its_retry_or_its_bound() {
    use fc_swarm_provider::stores::manifests::{ManifestStore, Projection};
    for reads_again in [true, false] {
        let mut engine = managed();
        let mut io = Fake {
            fail_reads: u32::MAX,
            ..Fake::default()
        };
        let shared = engine.shared_mut();
        shared.manifests = ManifestStore::new();
        let _ = shared.grants.lock().unwrap().revoke(SITE_BZZ);
        engine
            .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
            .unwrap();
        assert_eq!(engine.detaches.len(), 1, "the detach waits for a read");
        engine
            .op(
                &mut io,
                0,
                1,
                ops::MANIFEST,
                Some(&get_params(SITE_BZZ)),
                ops::Caller::Chrome,
            )
            .unwrap();
        assert!(io.answers.is_empty(), "the get waits for the detach");
        let retry = engine.next_due().expect("the detach's retry is due");
        assert!(retry < HOLD_WAIT_MS, "{retry}");
        if reads_again {
            io.fail_reads = 0;
            engine.tick(&mut io, retry).unwrap();
            assert!(engine.detaches.is_empty(), "the detach ran");
            let text = result_of(io.answer_of(1));
            assert!(!text.contains("error_typed"), "the record, read: {text}");
            engine.written(&mut io, retry, 1).unwrap();
        } else {
            // Woken only as the thread wakes, at what is due: the detach's
            // retries, then the get's own bound, which is due itself.
            let mut now = 0;
            while let Some(due) = engine.next_due().filter(|due| *due < HOLD_WAIT_MS) {
                assert!(due > now, "{due}");
                now = due;
                engine.tick(&mut io, now).unwrap();
                assert!(io.answers.is_empty(), "within its bound, at {now}");
            }
            engine.tick(&mut io, HOLD_WAIT_MS - 1).unwrap();
            assert!(io.answers.is_empty(), "within its bound");
            assert_eq!(
                engine.next_due(),
                Some(HOLD_WAIT_MS),
                "the get's bound is in the wake-up schedule"
            );
            engine.tick(&mut io, HOLD_WAIT_MS).unwrap();
            assert_eq!(error_of(io.answer_of(1)).code, ErrorCode::Busy);
            engine.written(&mut io, HOLD_WAIT_MS, 1).unwrap();
            assert_eq!(engine.detaches.len(), 1, "the detach goes on waiting");
            io.fail_reads = 0;
            engine.tick(&mut io, 6 * 60_000).unwrap();
            assert!(engine.detaches.is_empty());
        }
        assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
    }
}

/// The budget counts a check's own waits, and cuts none of them: a check
/// that waits 30 s for a place, then 59 s for its fetch, answers.
#[test]
fn a_check_not_blocked_keeps_its_own_waits() {
    let mut engine = moved(Bounds {
        running: 1,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    let other = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params_for(other)),
            ops::Caller::Shell,
        )
        .unwrap();
    let (first, _, _) = io.last();
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    })
    .to_string();
    engine.response(&mut io, 30_000, first, Ok(&reply)).unwrap();
    assert!(io.answers.iter().any(|(id, _)| *id == 1));
    engine.written(&mut io, 30_000, 1).unwrap();
    let (second, method, _) = io.last();
    assert_eq!(method, "shell.swarm_manifest");
    assert_ne!(second, first);
    engine.tick(&mut io, 89_000).unwrap();
    engine
        .response(&mut io, 89_000, second, Ok(&reply))
        .unwrap();
    let text = result_of(io.answer_of(2));
    assert!(text.contains("consent"), "{text}");
    engine.written(&mut io, 89_000, 2).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// The detach queue stays bounded: changes of one site's projection fold
/// into its one pending detach, its latest change's direction kept. While
/// a check's fetch holds the site's detaches back, fifty connect and
/// disconnect rounds and fifty rule changes leave two pending detaches, one
/// per projection; once the check answers, both go.
#[test]
fn repeated_changes_keep_one_pending_detach_per_site_and_projection() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut engine = managed();
    let mut io = Fake::default();
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let rule = Projection::AutoApprove(Capability::Publish);
    for round in 0..50u64 {
        {
            let mut grants = engine.shared_mut().grants.lock().unwrap();
            let _ = grants.connect(SITE_BZZ, round);
            let _ = grants.revoke(SITE_BZZ);
        }
        engine
            .grant_changed(&mut io, round, SITE_BZZ, Projection::Connection, 0, true)
            .unwrap();
        engine
            .grant_changed(&mut io, round, SITE_BZZ, rule, 0, round % 2 == 0)
            .unwrap();
        assert!(engine.detaches.len() <= 2, "round {round}");
    }
    assert_eq!(engine.detaches.len(), 2);
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    })
    .to_string();
    engine.response(&mut io, 100, fetch, Ok(&reply)).unwrap();
    assert!(engine.detaches.is_empty());
    engine.written(&mut io, 100, 1).unwrap();
}

/// `count` sites connected, each disconnected by the user while the
/// manifest store can't be read, so each disconnect's detach waits for a
/// read (its take-back made): the sites.
fn unread_disconnects(engine: &mut Engine, io: &mut Fake, count: u64) -> Vec<String> {
    use fc_swarm_provider::stores::manifests::{ManifestStore, Projection};
    let sites: Vec<String> = (0..count)
        .map(|n| format!("https://s{n}.example"))
        .collect();
    let shared = engine.shared_mut();
    shared.manifests = ManifestStore::new();
    for site in &sites {
        let _ = shared.grants.lock().unwrap().connect(site, 1);
    }
    io.fail_reads = u32::MAX;
    for site in &sites {
        engine
            .grant_changed(io, 0, site, Projection::Connection, 0, true)
            .unwrap();
        while engine.next_due() == Some(0) {
            engine.tick(io, 0).unwrap();
        }
    }
    sites
}

/// One turn of the thread works on a bounded share of the detaches that
/// can go (`DETACH_STEPS`); the rest stay due, and the thread comes back
/// to them at once, so none waits for long.
#[test]
fn a_turn_works_on_a_bounded_share_of_the_due_detaches() {
    use super::super::store_ops::DETACH_STEPS;
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    let sites = unread_disconnects(&mut engine, &mut io, 40);
    assert_eq!(engine.detaches.len(), sites.len(), "each waits for a read");
    io.fail_reads = 0;
    let due = engine.next_due().unwrap();
    engine.tick(&mut io, due).unwrap();
    let mut left = sites.len().saturating_sub(DETACH_STEPS);
    assert_eq!(engine.detaches.len(), left);
    while left > 0 {
        assert_eq!(engine.next_due(), Some(0), "back to them at once");
        engine.tick(&mut io, due).unwrap();
        let now = engine.detaches.len();
        assert_eq!(now, left.saturating_sub(DETACH_STEPS));
        left = now;
    }
}

/// D17 and the loop's connects: a user's revoke whose detach runs after
/// the event loop wrote a page's connect that came next leaves that
/// connection, as the reference's detach, run inside the revoke, comes
/// before it; the record goes all the same, and nothing is told. A
/// connection a manifest's projection made again in between, which the
/// loop didn't number, is still taken back, and told. Once no detach
/// waits, the numbers are forgotten.
#[test]
fn a_detach_leaves_a_connect_the_loop_made_after_the_change() {
    use crate::grants::Grants;
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::Projection;
    let dir = tempfile::tempdir().unwrap();
    let mut grants = Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let file = grants.swarm_file().unwrap();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(MemoryWriter));
    shared.connects = file.connects.clone();
    (shared.ledger, shared.owed) = grants.swarm_shared();
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    shared
        .manifests
        .load(&FileRead::Bytes(records.as_bytes().to_vec()), || {
            FileRead::Missing
        })
        .unwrap();
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    let connected = |grants: &Grants| grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some();
    // Connected, revoked by the user, and connected again by the page,
    // all on the loop before the thread runs the revoke's detach.
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    grants
        .write::<SwarmStore, _>(|store| store.revoke(SITE_BZZ))
        .unwrap();
    let since = grants.swarm_connected();
    grants.connect_swarm(SITE_BZZ, 2).unwrap();
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(connected(&grants), "the page's connect stands");
    assert_eq!(saved_record(&io, SITE_BZZ), None, "the record went");
    assert!(io.changed.is_empty());
    // Revoked again; a manifest's projection connects the site before the
    // detach runs: the detach takes it back, and tells main.
    grants
        .write::<SwarmStore, _>(|store| store.revoke(SITE_BZZ))
        .unwrap();
    let since = grants.swarm_connected();
    let _ = engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .connect(SITE_BZZ, 3);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(!connected(&grants));
    assert_eq!(io.changed, [SITE_BZZ]);
    // No detach waits: the loop's numbers up to the last change's are gone.
    assert!(!file.connects.after(SITE_BZZ, 0));
}

/// D17's numbers stay bounded: a site's number goes with its entry, so
/// the connects the loop makes and the chrome's manifest disconnects take
/// away leave none behind, however many sites come and go.
#[test]
fn the_loops_numbers_go_with_the_entries_a_disconnect_takes() {
    use crate::grants::Grants;
    use fc_approval::stores::StoreKind;
    let dir = tempfile::tempdir().unwrap();
    let mut grants = Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let file = grants.swarm_file().unwrap();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(MemoryWriter));
    shared.connects = file.connects.clone();
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared
        .manifests
        .load(
            &FileRead::Bytes(br#"{"version":1,"records":{}}"#.to_vec()),
            || FileRead::Missing,
        )
        .unwrap();
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    for n in 0..100u64 {
        let site = format!("https://s{n}.example");
        grants.connect_swarm(&site, n).unwrap();
        let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{site}"}}}}"#);
        engine
            .op(
                &mut io,
                0,
                n + 1,
                ops::MANIFEST,
                Some(&disconnect),
                ops::Caller::Chrome,
            )
            .unwrap();
        engine.written(&mut io, 0, n + 1).unwrap();
        assert!(grants.view::<SwarmStore>(0).entry(&site).is_none());
    }
    assert_eq!(file.connects.len(), 0);
}

/// The Swarm grants' writer with a disk beside memory: what the last
/// write that worked put there. Once `dead` is set every write fails, a
/// narrowing standing in memory all the same, as `GrantsFile`'s does; what
/// a restart would load is `disk`.
struct DiskWriter {
    disk: Arc<Mutex<Option<SwarmStore>>>,
    dead: Arc<std::sync::atomic::AtomicBool>,
    behind: bool,
}

impl DiskWriter {
    fn dead(&self) -> bool {
        self.dead.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl GrantsWriter for DiskWriter {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        let mut store = grants.lock().unwrap();
        let mut next = store.clone();
        let effect = change(&mut next).effect;
        if !self.dead() {
            *self.disk.lock().unwrap() = Some(next.clone());
            *store = next;
            self.behind = false;
            return GrantWritten {
                effect,
                error: None,
                full: false,
            };
        }
        if effect == GrantEffect::Narrowing {
            *store = next;
            self.behind = true;
        }
        GrantWritten {
            effect,
            error: Some(JsString::from("The Swarm grants could not be written")),
            full: false,
        }
    }

    fn settle(&mut self, grants: &Mutex<SwarmStore>) -> Option<JsString> {
        if !self.behind {
            return None;
        }
        if self.dead() {
            return Some(JsString::from("The Swarm grants could not be written"));
        }
        *self.disk.lock().unwrap() = Some(grants.lock().unwrap().clone());
        self.behind = false;
        None
    }

    fn behind(&self) -> bool {
        self.behind
    }
}

/// The combined stack's race, set up to the older decision: real grants
/// numbering the loop's connects, an empty manifest store read back from
/// its saves, the consent minted while `SITE_BZZ` was connected, then the
/// user's disconnect and the page's connect on the loop. The grants'
/// writer is `writer`; the change's number is returned.
fn stack_race(
    writer: Box<dyn GrantsWriter>,
) -> (
    tempfile::TempDir,
    crate::grants::Grants,
    Engine,
    Fake,
    String,
    u64,
) {
    use crate::grants::Grants;
    use fc_approval::stores::StoreKind;
    let dir = tempfile::tempdir().unwrap();
    let mut grants = Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let file = grants.swarm_file().unwrap();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(writer);
    shared.connects = file.connects.clone();
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared
        .manifests
        .load(
            &FileRead::Bytes(br#"{"version":1,"records":{}}"#.to_vec()),
            || FileRead::Missing,
        )
        .unwrap();
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    grants
        .write::<SwarmStore, _>(|store| store.revoke(SITE_BZZ))
        .unwrap();
    let since = grants.swarm_connected();
    grants.connect_swarm(SITE_BZZ, 2).unwrap();
    (dir, grants, engine, io, token, since)
}

/// D17, the re-check of the stack fix: a projection a pending journal
/// holds is taken back too. The older decision's journal is saved, its
/// grant made (the publish rule on, in the page's fresh entry), and its
/// commit fails, so the record lives only in the journal. The disconnect's
/// detach then takes the rule back, whether the journal can't be committed
/// at the detach either (what it would give, read from the journal) or can
/// (replayed and committed first, then read from the record).
#[test]
fn a_projection_in_a_pending_journal_is_taken_back_with_the_record() {
    use fc_swarm_provider::stores::manifests::Projection;
    for saves_work in [false, true] {
        let (_dir, grants, mut engine, mut io, token, since) = stack_race(Box::new(MemoryWriter));
        let publish = |grants: &crate::grants::Grants| {
            grants
                .view::<SwarmStore>(0)
                .flag(SITE_BZZ, SwarmFlag::Publish)
        };
        io.fail_saves_from = Some(io.manifest_saves.len() + 1);
        let decide = format!(
            r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
        );
        engine
            .op(
                &mut io,
                0,
                2,
                ops::MANIFEST,
                Some(&decide),
                ops::Caller::Shell,
            )
            .unwrap();
        engine.written(&mut io, 0, 2).unwrap();
        assert!(publish(&grants), "the decision's grant is made");
        assert!(io.manifest_saves.last().unwrap().contains(r#""pending""#));
        if saves_work {
            io.fail_saves_from = None;
        }
        engine
            .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
            .unwrap();
        let case = format!("saves work at the detach: {saves_work}");
        assert!(
            grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some(),
            "the page's connect stands: {case}"
        );
        assert!(!publish(&grants), "the decision's rule is gone: {case}");
        if saves_work {
            assert_eq!(saved_record(&io, SITE_BZZ), None, "{case}");
        }
    }
}

/// The #690 race up to a pending journal: the older decision's journal is
/// saved, its rule made in the page's fresh entry, and its commit fails,
/// so the manifest store is unloaded and must be read again. With the
/// document as it stood before the decision's transaction, which a backup
/// of the file holds.
fn stack_race_pending() -> (
    tempfile::TempDir,
    crate::grants::Grants,
    Engine,
    Fake,
    u64,
    String,
) {
    let (dir, grants, mut engine, mut io, token, since) = stack_race(Box::new(MemoryWriter));
    let before = io
        .manifest_saves
        .last()
        .cloned()
        .unwrap_or_else(|| r#"{"version":1,"records":{}}"#.to_owned());
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    engine.written(&mut io, 0, 2).unwrap();
    assert!(
        grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish)
    );
    io.fail_saves_from = None;
    (dir, grants, engine, io, since, before)
}

/// D17, the re-check of d5e8710, a regression test of the simpler rule: the
/// manifest store can't be read, so the older decision's journal can't be
/// replayed. The disconnect's detach takes back every grant the entry
/// holds but the page's later connection (the decision's rule with them)
/// and waits, as that journal replayed later could give the rule back; it
/// tries again after 1 s, then 2 s more; once the store reads, the journal
/// is replayed, the take-back made again, and the record goes.
#[test]
fn an_unreadable_manifest_takes_back_every_grant_but_the_later_connect() {
    use fc_swarm_provider::stores::manifests::Projection;
    let (_dir, grants, mut engine, mut io, since, _) = stack_race_pending();
    let publish = |grants: &crate::grants::Grants| {
        grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    let saves = io.manifest_saves.len();
    io.fail_reads = u32::MAX;
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(
        grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some(),
        "the page's connect"
    );
    assert!(!publish(&grants), "the older decision's rule is gone");
    assert_eq!(engine.detaches.len(), 1, "the detach waits");
    assert_eq!(io.manifest_saves.len(), saves, "nothing saved");
    assert_eq!(engine.next_due(), Some(1_000));
    engine.tick(&mut io, 1_000).unwrap();
    assert_eq!(engine.detaches.len(), 1, "still unreadable");
    assert_eq!(engine.next_due(), Some(3_000));
    io.fail_reads = 0;
    engine.tick(&mut io, 3_000).unwrap();
    assert!(engine.detaches.is_empty());
    assert_eq!(saved_record(&io, SITE_BZZ), None, "the record went");
    assert!(grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some());
    assert!(!publish(&grants));
    assert_eq!(engine.next_due(), None);
}

/// The same with the store unreadable for the detach's first reads, then
/// readable: what the replayed journal gives is still taken back.
#[test]
fn a_manifest_read_that_fails_then_works_still_takes_back_the_journals_rule() {
    use fc_swarm_provider::stores::manifests::Projection;
    let (_dir, grants, mut engine, mut io, since, _) = stack_race_pending();
    io.fail_reads = 3;
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    let mut now = 0;
    while let Some(due) = engine.next_due() {
        assert!(due < 200_000, "it ends");
        now = due.max(now);
        engine.tick(&mut io, now).unwrap();
    }
    assert!(engine.detaches.is_empty());
    assert_eq!(saved_record(&io, SITE_BZZ), None, "the record went");
    assert!(
        grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some(),
        "the page's connect"
    );
    assert!(
        !grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish),
        "the journal's rule is gone"
    );
}

/// D17, the re-check of 040b54f, a regression test of the simpler rule: the
/// manifest store loads a document from its backup, the file unreadable,
/// or from nothing, the file missing beside a backup. Neither names the
/// rule the older decision's transaction made. The disconnect takes back
/// everything but the page's later connection all the same, as it asks
/// the store nothing; the record goes.
#[test]
fn a_manifest_backup_or_a_missing_file_still_loses_the_older_rule() {
    use fc_swarm_provider::stores::manifests::Projection;
    for missing in [false, true] {
        let (_dir, grants, mut engine, mut io, since, before) = stack_race_pending();
        let publish = |grants: &crate::grants::Grants| {
            grants
                .view::<SwarmStore>(0)
                .flag(SITE_BZZ, SwarmFlag::Publish)
        };
        assert!(!before.contains("autoApprove.publish"));
        io.backup = Some(before);
        if missing {
            io.primary_missing = true;
        } else {
            io.fail_reads = u32::MAX;
        }
        engine
            .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
            .unwrap();
        let case = format!("file missing: {missing}");
        assert!(
            grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some(),
            "the page's connect: {case}"
        );
        assert!(
            !publish(&grants),
            "the older decision's rule is gone: {case}"
        );
        let mut now = 0;
        while let Some(due) = engine.next_due() {
            assert!(due < 200_000, "it ends: {case}");
            now = due.max(now);
            engine.tick(&mut io, now).unwrap();
        }
        assert!(engine.detaches.is_empty(), "{case}");
        assert_eq!(saved_record(&io, SITE_BZZ), None, "the record went: {case}");
        assert!(
            grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some(),
            "{case}"
        );
        assert!(!publish(&grants), "{case}");
    }
}

/// D17, Codex's eighth review of #689 and its review of df1e1d0: the older
/// decision's journal is pending and the manifest file unreadable; the
/// disconnect's detach loads the store's backup (the document before the
/// decision's transaction), and takes back everything but the page's later
/// connection whatever the store says: the decision's rule and the feed
/// grant go, while SW-1 holds the site too (no hold defers the feed
/// grant's revoke). Another site's manifest op then saves the backup's
/// document as the file, and nothing comes back.
#[test]
fn a_backup_read_for_a_detach_still_loses_the_older_rule() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::manifests::Projection;
    let (_dir, grants, mut engine, mut io, since, before) = stack_race_pending();
    let publish = |grants: &crate::grants::Grants| {
        grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    io.backup = Some(before);
    io.fail_reads = u32::MAX;
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(engine.detaches.is_empty(), "made at once");
    assert!(!publish(&grants), "the rule is gone");
    assert!(
        !feed_granted(&mut engine),
        "the feed grant too, through the hold"
    );
    assert!(grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some());
    // Another site's op saves the backup's document as the file.
    let saves = io.manifest_saves.len();
    let other = r#"{"op":"disconnect","origin":{"string":"https://b.example"}}"#;
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(other),
            ops::Caller::Chrome,
        )
        .unwrap();
    engine.written(&mut io, 0, 3).unwrap();
    assert!(
        io.manifest_saves.len() > saves,
        "the backup's document is the file now"
    );
    engine.release_hold(&mut io, HoldId(7));
    engine.tick(&mut io, 0).unwrap();
    assert!(
        grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some(),
        "the page's connect"
    );
    assert!(!publish(&grants), "the older decision's rule is gone");
    assert!(!feed_granted(&mut engine));
}

/// D17, Codex's review of df1e1d0: once a disconnect's detach has run,
/// while SW-1 holds the site too, a page's publish the site's rule approved
/// (`auto`) is refused, as the take-back turned the older decision's rule
/// off on the page's later connection; nothing goes to the node.
#[test]
fn a_page_publish_after_a_disconnects_detach_is_not_auto_approved() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::manifests::Projection;
    use fc_swarm_provider::value::{Bytes, BytesKind, Source};
    let (_dir, grants, mut engine, mut io, token, since) = stack_race(Box::new(MemoryWriter));
    decide_allow(&mut engine, &mut io, 2, &token);
    assert!(
        grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish)
    );
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(engine.detaches.is_empty(), "made at once, the hold or not");
    let sent = io.sent.len();
    let data = Value::Bytes(Bytes {
        len: 3,
        kind: BytesKind::Uint8Array,
        source: Source::Inline(b"abc".to_vec()),
        data: true,
    });
    engine
        .request(
            &mut io,
            0,
            9,
            Ok(Params {
                method: Value::str("swarm_publishData"),
                params: Value::object([
                    ("data", data),
                    ("contentType", Value::str("application/octet-stream")),
                ]),
                approval: Some(fc_swarm_provider::machine::Approval::Auto),
                approved_owner: None,
                deadline_ms: None,
                describe: false,
                check: false,
            }),
            Some(PageContext {
                origin: SITE_BZZ.to_owned(),
                top_origin: SITE_BZZ.to_owned(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        )
        .unwrap();
    let stamps = r#"{"stamps":[{"batchID":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","utilization":0,"usable":true,"label":"freedom","depth":22,"amount":"100000000000","bucketDepth":16,"blockNumber":1000,"immutableFlag":true,"exists":true,"batchTTL":864000}]}"#;
    let mut answered = false;
    for _ in 0..16 {
        if io.answers.iter().any(|(id, _)| *id == 9) {
            answered = true;
            break;
        }
        if io.sent.len() == sent {
            break;
        }
        let (id, method, params) = io.last();
        match method {
            "shell.swarm_ready" => engine
                .response(&mut io, 0, id, Ok(r#"{"ok":true}"#))
                .unwrap(),
            "approval.recheck" => engine
                .response(&mut io, 0, id, Ok(r#"{"live":true,"agent":false}"#))
                .unwrap(),
            "shell.swarm_api" if params["form"] == "stamps" => engine
                .response(&mut io, 0, id, Ok(&whole(200, stamps.as_bytes())))
                .unwrap(),
            other => panic!("{other}: {params}"),
        }
    }
    assert!(answered, "the publish is answered");
    assert!(
        !io.sent.iter().any(
            |(_, method, params, _)| *method == "shell.swarm_api" && params["form"] != "stamps"
        ),
        "nothing goes to the node: {:?}",
        io.sent
    );
    let answer = format!("{:?}", io.answer_of(9));
    assert!(answer.contains("not_auto_approved"), "{answer}");
}

/// D17, the re-check of the stack fix: the take-back is on disk before the
/// record goes. The disk dies right after the disconnect's detach commits
/// the record's removal; a restart then loads the grants as the disk
/// holds them: the page's connection, the older decision's rule off.
#[test]
fn a_crash_after_the_detach_commits_finds_the_take_back_on_disk() {
    use fc_swarm_provider::stores::manifests::Projection;
    let disk = Arc::new(Mutex::new(None));
    let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = DiskWriter {
        disk: Arc::clone(&disk),
        dead: Arc::clone(&dead),
        behind: false,
    };
    let (_dir, _grants, mut engine, mut io, token, since) = stack_race(Box::new(writer));
    decide_allow(&mut engine, &mut io, 2, &token);
    assert!(
        disk.lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Publish)
    );
    // The detach's journal and commit are the next two saves.
    io.dies_after = Some((io.manifest_saves.len() + 2, Arc::clone(&dead)));
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(
        dead.load(std::sync::atomic::Ordering::SeqCst),
        "it committed"
    );
    assert_eq!(saved_record(&io, SITE_BZZ), None, "the record went on disk");
    let reloaded = disk.lock().unwrap().clone().unwrap();
    assert!(reloaded.entry(SITE_BZZ).is_some(), "the page's connect");
    assert!(
        !reloaded.flag(SITE_BZZ, SwarmFlag::Publish),
        "the rule was off on disk before the record went"
    );
}

/// D17, the re-check of the stack fix: a crash between the take-back and
/// the transaction (here the transaction's journal can't be saved, so
/// nothing after the take-back reaches the disk) leaves the grants
/// narrowed on disk and the record as it stood, still listing what it
/// projected, with no journal. A restart replays nothing, and a check of
/// the site, its manifest unchanged, turns nothing on: only a decision
/// the user allows does.
#[test]
fn a_crash_before_the_detach_commits_leaves_the_record_beside_narrowed_grants() {
    use fc_swarm_provider::stores::manifests::Projection;
    let disk = Arc::new(Mutex::new(None));
    let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = DiskWriter {
        disk: Arc::clone(&disk),
        dead,
        behind: false,
    };
    let (_dir, _grants, mut engine, mut io, token, since) = stack_race(Box::new(writer));
    decide_allow(&mut engine, &mut io, 2, &token);
    io.fail_saves_from = Some(io.manifest_saves.len());
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    let reloaded = disk.lock().unwrap().clone().unwrap();
    assert!(reloaded.entry(SITE_BZZ).is_some(), "the page's connect");
    assert!(!reloaded.flag(SITE_BZZ, SwarmFlag::Publish));
    let records = io.manifest_saves.last().unwrap().clone();
    assert!(!records.contains(r#""pending""#), "no journal to replay");
    let record = saved_record(&io, SITE_BZZ).expect("the record stays");
    assert!(record.to_string().contains("autoApprove.publish"));
    // The restart: the stores as the disk holds them, and a check.
    let mut shared = Shared::new(Arc::new(Mutex::new(reloaded)), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(MemoryWriter));
    shared
        .manifests
        .load(&FileRead::Bytes(records.as_bytes().to_vec()), || {
            FileRead::Missing
        })
        .unwrap();
    let mut restarted = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    restarted
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    })
    .to_string();
    restarted.response(&mut io, 0, fetch, Ok(&reply)).unwrap();
    let answer = result_of(io.answer_of(1));
    assert!(answer.contains("result"), "{answer}");
    restarted.written(&mut io, 0, 1).unwrap();
    let grants = restarted.shared_mut().grants.lock().unwrap().clone();
    assert!(grants.entry(SITE_BZZ).is_some());
    assert!(
        !grants.flag(SITE_BZZ, SwarmFlag::Publish),
        "a check turns nothing on"
    );
}

/// D17, the combined stack's review: a disconnect whose detach keeps a
/// connect the loop made after the user's change still takes back every
/// projection the record listed. The user's `decide allow` waits on the
/// swarm thread; the user disconnects the site, and the page connects it
/// again at once, numbered after the change; the older decision then
/// projects the publish rule into that fresh entry; then the detach runs.
/// In the reference the decision comes first, the user's disconnect next
/// and the page's connect last, so the site ends connected with the rule
/// off. The record goes, and main is told of the rule.
#[test]
fn a_later_connect_stands_without_what_an_older_decision_projected_into_it() {
    use crate::grants::Grants;
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::Projection;
    let dir = tempfile::tempdir().unwrap();
    let mut grants = Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let file = grants.swarm_file().unwrap();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(MemoryWriter));
    shared.connects = file.connects.clone();
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared
        .manifests
        .load(
            &FileRead::Bytes(br#"{"version":1,"records":{}}"#.to_vec()),
            || FileRead::Missing,
        )
        .unwrap();
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    let connected = |grants: &Grants| grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some();
    let publish = |grants: &Grants| {
        grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    // The user's disconnect and the page's connect, on the loop, while the
    // decision that came before them waits.
    grants
        .write::<SwarmStore, _>(|store| store.revoke(SITE_BZZ))
        .unwrap();
    let since = grants.swarm_connected();
    grants.connect_swarm(SITE_BZZ, 2).unwrap();
    decide_allow(&mut engine, &mut io, 2, &token);
    assert!(publish(&grants), "the older decision projected the rule");
    assert!(saved_record(&io, SITE_BZZ).is_some());
    io.changed.clear();
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(connected(&grants), "the page's connect stands");
    assert!(!publish(&grants), "the rule the decision projected is gone");
    assert_eq!(saved_record(&io, SITE_BZZ), None, "the record went");
    assert_eq!(io.changed, [SITE_BZZ]);
}

/// A manifest that asks for #1416's storage tier: a decision to allow it
/// projects the storage grant and its rule.
const STORAGE_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Drive","description":"Files on Swarm","capabilities":{"swarm":{"storage":{"why":"To keep your files"}}}}"#;

/// D17 for #1416's storage projections, Codex's sequence on the combined
/// stack: the user's `decide allow` of a storage manifest waits on the
/// swarm thread; the user disconnects the site, and the page connects it
/// again at once, numbered after the change; the older decision then
/// projects the storage grant and its rule into that fresh entry; then the
/// disconnect's detach runs. In the reference the decision comes first,
/// the disconnect next and the page's connect last, so the site ends
/// connected with no storage grant and the storage rule off. The detach
/// keeps the later connection and takes both back (`Projection::all()`
/// names them), and main is told.
#[test]
fn a_later_connect_stands_without_the_storage_an_older_decision_projected_into_it() {
    use crate::grants::Grants;
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::Projection;
    let dir = tempfile::tempdir().unwrap();
    let mut grants = Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let file = grants.swarm_file().unwrap();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(MemoryWriter));
    shared.connects = file.connects.clone();
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared
        .manifests
        .load(
            &FileRead::Bytes(br#"{"version":1,"records":{}}"#.to_vec()),
            || FileRead::Missing,
        )
        .unwrap();
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    let connected = |grants: &Grants| grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some();
    let storage = |grants: &Grants| grants.view::<SwarmStore>(0).has_storage(SITE_BZZ);
    let rule = |grants: &Grants| {
        grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Storage)
    };
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let token = consent_token(&mut engine, &mut io, STORAGE_MANIFEST);
    // The user's disconnect and the page's connect, on the loop, while the
    // decision that came before them waits.
    grants
        .write::<SwarmStore, _>(|store| store.revoke(SITE_BZZ))
        .unwrap();
    let since = grants.swarm_connected();
    grants.connect_swarm(SITE_BZZ, 2).unwrap();
    assert!(
        !storage(&grants) && !rule(&grants),
        "a connect grants no storage"
    );
    decide_allow(&mut engine, &mut io, 2, &token);
    assert!(
        storage(&grants),
        "the older decision projected the storage grant"
    );
    assert!(rule(&grants), "and the storage rule");
    io.changed.clear();
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(connected(&grants), "the page's connect stands");
    assert!(
        !storage(&grants),
        "the storage grant the decision projected is gone"
    );
    assert!(!rule(&grants), "the storage rule is off");
    assert_eq!(saved_record(&io, SITE_BZZ), None, "the record went");
    assert_eq!(io.changed, [SITE_BZZ]);
}

/// D17, #686's numbers with #689's narrowing: what a detach makes sure of
/// after its transaction leaves a connect the loop made after the user's
/// change, as the transaction does, but still takes back a rule an older
/// decision turned on again after the page connected since: in the
/// reference's order (the decision, the change, then the connect) the rule
/// is off, as a connect turns no rule on. A disconnect whose transaction
/// fails leaves the page's later connect too.
#[test]
fn a_narrowing_made_sure_of_leaves_a_later_connect_but_not_an_older_decisions_rule() {
    use crate::grants::Grants;
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let dir = tempfile::tempdir().unwrap();
    let mut grants = Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let file = grants.swarm_file().unwrap();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(MemoryWriter));
    shared.connects = file.connects.clone();
    (shared.ledger, shared.owed) = grants.swarm_shared();
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    shared
        .manifests
        .load(&FileRead::Bytes(records.as_bytes().to_vec()), || {
            FileRead::Missing
        })
        .unwrap();
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    let connected = |grants: &Grants| grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some();
    let publish = |grants: &Grants| {
        grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    grants
        .write::<SwarmStore, _>(|store| store.set_flag(SITE_BZZ, SwarmFlag::Publish, true))
        .unwrap();
    // The user turns the rule off; the page connects again, numbered after
    // the change (a connect writes a fresh entry, the rule off); then an
    // older decision, which waited, turns the rule on.
    grants
        .write::<SwarmStore, _>(|store| store.set_flag(SITE_BZZ, SwarmFlag::Publish, false))
        .unwrap();
    let since = grants.swarm_connected();
    grants.connect_swarm(SITE_BZZ, 2).unwrap();
    let _ = engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .set_flag(SITE_BZZ, SwarmFlag::Publish, true);
    assert!(publish(&grants));
    assert!(file.connects.after(SITE_BZZ, since));
    let rule = Projection::AutoApprove(Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, since, true)
        .unwrap();
    assert!(!publish(&grants), "the user's off stands");
    assert!(connected(&grants));
    assert_eq!(io.changed, [SITE_BZZ]);
    // The user disconnects, the page connects again, and the disconnect's
    // transaction fails: its narrowing leaves the page's connect.
    io.changed.clear();
    io.fail_manifests = true;
    grants
        .write::<SwarmStore, _>(|store| store.revoke(SITE_BZZ))
        .unwrap();
    let since = grants.swarm_connected();
    grants.connect_swarm(SITE_BZZ, 3).unwrap();
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, since, true)
        .unwrap();
    assert!(connected(&grants), "the page's connect stands");
    assert!(io.changed.is_empty());
}

/// An `invalid_argument`'s text is at most 256 bytes, its ellipsis within
/// the bound, cut at a character's boundary.
#[test]
fn an_invalid_texts_bound_holds_its_ellipsis() {
    let most = MOST_INVALID_TEXT;
    assert_eq!(bounded_text(&"a".repeat(most)), "a".repeat(most));
    for text in [
        "a".repeat(most + 1),
        "a".repeat(300),
        "é".repeat(200),
        "€".repeat(100),
        format!("{}é{}", "a".repeat(252), "b".repeat(10)),
        format!("{}€{}", "a".repeat(252), "b".repeat(10)),
        "😀".repeat(80),
    ] {
        let cut = bounded_text(&text);
        assert!(cut.len() <= most, "{} bytes", cut.len());
        assert!(cut.ends_with('…'));
        let kept = cut.strip_suffix('…').unwrap();
        assert!(text.starts_with(kept));
        // As much as fits: one more character wouldn't.
        let next = text[kept.len()..].chars().next().unwrap();
        assert!(
            kept.len() + next.len_utf8() + '…'.len_utf8() > most,
            "{text:?}"
        );
    }
    assert_eq!(bounded_text(&"a".repeat(300)).len(), most);
    // Through the door: an unknown 300-character member's text.
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    let long = format!(r#"{{"{}":1}}"#, "k".repeat(300));
    engine
        .shell(&mut io, 0, 1, ShellMethod::Stamps, Some(&long))
        .unwrap();
    let error = error_of(io.answer_of(1));
    assert_eq!(error.code, ErrorCode::InvalidArgument);
    assert!(error.message.len() <= most, "{}", error.message.len());
}

/// A usable batch: depth 22, nothing used.
const USABLE_STAMPS: &str = r#"{"stamps":[{"batchID":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","utilization":0,"usable":true,"label":"freedom","depth":22,"amount":"100000000000","bucketDepth":16,"blockNumber":1000,"immutableFlag":true,"exists":true,"batchTTL":864000}]}"#;

/// A list at the bound (design 0015, "A folder's list"): exactly
/// `LIST_MAX_BYTES`, in `entries` entries of the longest length an entry
/// may have, each file empty and its path mostly JSON escapes of `a`
/// (a backslash, `u` and four hex digits: six bytes for one), so the tar
/// stays a few MiB.
fn list_at_the_bound(entries: u32) -> Vec<u8> {
    use fc_swarm_provider::machine::shell::list::{ENTRY_MAX_BYTES, LIST_MAX_BYTES};
    let escape: String = ['\\', 'u', '0', '0', '6', '1'].into_iter().collect();
    let mut list = Vec::new();
    for k in 0..entries {
        // `{"path":"`, `","bytes":0,"part":`, `}` and the newline.
        let room = ENTRY_MAX_BYTES - 30 - k.to_string().len();
        let prefix = format!("{k:03}/");
        let rest = room - prefix.len();
        let path = format!(
            "{prefix}{}{}",
            escape.repeat(rest / 6),
            "b".repeat(rest % 6)
        );
        let entry = format!(r#"{{"path":"{path}","bytes":0,"part":{k}}}"#);
        list.extend_from_slice(entry.as_bytes());
        list.push(b'\n');
    }
    assert_eq!(list.len() as u64, LIST_MAX_BYTES);
    list
}

/// Three `swarm.publish` folders, each with a list at the bound: 16 MiB,
/// 26.2 MiB of charge, so an empty pool would hold two (design 0015, "A
/// folder's list"; PR #559's round 1). Before the fix, the first two
/// reserved their lists and read them while the third's reservation
/// waited at the head of the pool's queue; their next charges (the
/// first's `/stamps`, the second's upload turn, its batch given) queued
/// behind it, nothing could free the room it waited for, and all three
/// ended `busy` at D13's memory wait. Now a list waits for room in the
/// lists' own budget, outside the pool's queue, and a holder's charges
/// come first: each publish runs to its reference in turn, one list at
/// the bound at a time, with no `busy`, all at one instant.
#[test]
fn three_lists_at_the_bound_each_publish_in_turn() {
    const FRAME: usize = 64 * 1024;
    let entries = 256u32;
    let list = list_at_the_bound(entries);
    let mut engine = moved(Bounds::default());
    let mut io = Fake::default();
    for id in 1..=3u64 {
        let batch = if id == 2 {
            format!(r#","batch":"{}""#, "a1".repeat(32))
        } else {
            String::new()
        };
        let params = format!(
            r#"{{"kind":"collection","list":{{"bytes":{},"part":{entries}}},"pin":true,"deferred":true{batch}}}"#,
            list.len()
        );
        engine
            .shell(&mut io, 0, id, ShellMethod::Publish, Some(&params))
            .unwrap();
    }
    let node_reply = serde_json::json!({
        "status": 201, "status_text": "Created", "headers": [["swarm-tag", "41"]],
        "body_base64": fc_swarm_provider::value::encode_base64(
            format!(r#"{{"reference":"{}"}}"#, "b2".repeat(32)).as_bytes(),
        ),
    })
    .to_string();
    // Main and the node: each of the core's requests answered in order,
    // each body taken as it comes and its call answered once it has ended.
    // (body, call, bytes taken, answered)
    let mut bodies: Vec<(u64, u64, usize, bool)> = Vec::new();
    // Each list as its part is asked, with the requests answered by then.
    let mut lists_read: Vec<(u64, Vec<u64>)> = Vec::new();
    let mut next = 0;
    loop {
        if let Some((core, method, params, _)) = io.sent.get(next).cloned() {
            next += 1;
            match (method, params["form"].as_str()) {
                ("shell.swarm_part", _) => {
                    let id = params["for"].as_u64().unwrap();
                    let bytes: &[u8] = if params["part"] == entries {
                        let answered = io.answers.iter().map(|(a, _)| *a).collect();
                        lists_read.push((id, answered));
                        &list
                    } else {
                        &[]
                    };
                    let head = format!(r#"{{"bytes":{}}}"#, bytes.len());
                    engine.response(&mut io, 0, core, Ok(&head)).unwrap();
                    for frame in bytes.chunks(FRAME) {
                        engine
                            .stream_data(&mut io, 0, core, frame.to_vec())
                            .unwrap();
                    }
                    engine.stream_end(&mut io, 0, core, None).unwrap();
                }
                ("shell.swarm_api", Some("stamps")) => engine
                    .response(
                        &mut io,
                        0,
                        core,
                        Ok(&whole_json(200, USABLE_STAMPS.as_bytes())),
                    )
                    .unwrap(),
                ("shell.swarm_api", Some("bzz_tar")) => {
                    let body = 900 + core;
                    let ask = format!(r#"{{"for":{core}}}"#);
                    engine.body_request(&mut io, 0, body, Some(&ask)).unwrap();
                    bodies.push((body, core, 0, false));
                }
                other => panic!("{other:?}"),
            }
            continue;
        }
        let mut moved_on = false;
        for (body, call, taken, answered) in &mut bodies {
            if *answered {
                continue;
            }
            let ended = io.bodies.contains(&(*body, BodyOut::End));
            let out: usize = io
                .bodies
                .iter()
                .filter(|(b, _)| b == body)
                .map(|(_, out)| match out {
                    BodyOut::Data(bytes) => bytes.len(),
                    _ => 0,
                })
                .sum();
            if ended {
                engine.response(&mut io, 0, *call, Ok(&node_reply)).unwrap();
                *answered = true;
                moved_on = true;
            } else if out > *taken {
                engine.body_credit(&mut io, 0, *body, out - *taken).unwrap();
                *taken = out;
                moved_on = true;
            }
        }
        if !moved_on {
            break;
        }
    }
    // Nothing left to answer. Before the fix the three waited here, and
    // ended at the memory wait.
    if io.answers.len() < 3 {
        engine.tick(&mut io, MEMORY_WAIT_MS).unwrap();
    }
    for id in 1..=3 {
        let text = result_of(io.answer_of(id));
        assert!(text.contains(&"b2".repeat(32)), "{id}: {text}");
    }
    assert_eq!(bodies.len(), 3);
    // One list at the bound at a time: each read once the one before it
    // had answered.
    assert_eq!(
        lists_read,
        [(1, vec![]), (2, vec![1]), (3, vec![1, 2])],
        "the lists read, and what had answered by each"
    );
    for id in 1..=3 {
        engine.written(&mut io, 0, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// `swarm-feeds.json` the OS failed to read (its load left it as it is):
/// a request that touches the stores and a store op each try the read
/// again and answer `storage` while it fails, nothing written; once it
/// reads, the store is the file's, it isn't read again, and the flag the
/// event loop reads before a user's Swarm permission change is down.
#[test]
fn an_unread_feed_file_refuses_the_stores_until_it_reads() {
    let mut io = Fake::default();
    let mut engine = moved(Bounds::default());
    engine.shared_mut().feeds_unread = true;
    engine.shared_mut().publish_stores();
    assert!(engine.shared().stores_unread.feeds());
    engine
        .request(
            &mut io,
            0,
            1,
            params("swarm_listFeeds", Value::Undefined, None),
            Some(page(None)),
        )
        .unwrap();
    let all = Some(r#"{"op":"get-all-origins"}"#);
    engine
        .op(&mut io, 0, 2, ops::IDENTITIES, all, ops::Caller::Chrome)
        .unwrap();
    for id in [1, 2] {
        let error = error_of(io.answer_of(id));
        assert_eq!(error.code, ErrorCode::Storage, "{id}");
        assert_eq!(error.message, crate::swarm::stores::FEEDS_UNREAD);
        assert_eq!(
            error.data,
            Some(serde_json::json!({ "store": "swarm_feeds" }))
        );
    }
    assert_eq!(io.rereads, 2);
    assert!(io.feed_texts.is_empty());
    assert!(engine.shared().stores_unread.feeds());
    // The file reads now: its store, which the op answers.
    let site = r#"{"version":2,"nextPublisherKeyIndex":0,"origins":{"https://a.example":{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}},"feedGranted":true,"grantedAt":1,"feeds":{}}}}"#;
    io.reread = Some(FeedStore::load(Some(site.as_bytes()), 0, |_| false).store);
    for id in [3, 4] {
        engine
            .op(&mut io, 0, id, ops::IDENTITIES, all, ops::Caller::Chrome)
            .unwrap();
        assert!(
            result_of(io.answer_of(id)).contains("https://a.example"),
            "{id}"
        );
    }
    assert_eq!(io.rereads, 3);
    assert!(!engine.shared_mut().feeds_unread);
    assert!(!engine.shared().stores_unread.feeds());
}

/// A pending manifest journal that enables `SITE_BZZ`'s feed grant.
fn journal_enabling_the_feed_grant() -> String {
    let record = r#"{"managed":{"feedGrant":["feeds"]},"acknowledged":{"feeds":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":2}"#;
    format!(
        r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}},"pending":{{"origin":"{SITE_BZZ}","record":{record},"operations":[{{"projection":"feedGrant","enabled":true}}]}}}}"#
    )
}

/// The Swarm stores moved but the grants not (no grants writer: main still
/// writes `swarm-permissions.json`), with a pending manifest journal. Its
/// projections write the grants, which aren't the core's: it isn't
/// replayed against the empty stand-in, so it stays pending. A user's feed
/// revoke is made all the same, as #704 never refuses a narrowing (#701
/// refused it, `not_moved`): the feed grant goes, and the journal waits.
#[test]
fn a_journal_waits_until_the_grants_are_the_cores() {
    use fc_swarm_provider::machine::keeper::Keeper;
    let mut unmoved = Engine::new(
        Bounds::default(),
        Shared::new(grants(), Bindings::default()),
        false,
    );
    let shared = unmoved.shared_mut();
    shared.stores_moved = true;
    shared.keeper = Keeper::new(site_feeds());
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![journal_enabling_the_feed_grant()],
        ..Fake::default()
    };
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    unmoved
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(
        io.manifest_saves.last().unwrap().contains("\"pending\""),
        "the journal is left pending"
    );
    assert!(!feed_granted(&mut unmoved), "the feed grant taken away");
}

/// The Swarm stores moved but the Swarm grants not (no writer: they are
/// main's): a feed revoke with no pending journal is made and answered,
/// and its detach, which writes no grant (the revoke is the feed store's),
/// lets the record go of the feed grant at once; nothing waits or is
/// scheduled. (#701 skipped the detach, the grants not the core's; #704
/// runs it, as it changes only the record.)
#[test]
fn a_feed_revoke_with_the_grants_unmoved_leaves_no_detach() {
    use fc_swarm_provider::machine::keeper::Keeper;
    let mut engine = moved(Bounds::default());
    let shared = engine.shared_mut();
    shared.grants_writer = None;
    shared.keeper = Keeper::new(site_feeds());
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
        )],
        ..Fake::default()
    };
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(!feed_granted(&mut engine));
    assert!(engine.detaches.is_empty(), "no detach waits");
    assert_eq!(engine.next_due(), None);
    // The detach ran: the record lets the feed grant go.
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    let record = &file["records"][SITE_BZZ];
    assert!(record["managed"].get("feedGrant").is_none(), "{file}");
    assert!(file.get("pending").is_none(), "{file}");
}

/// The Swarm grants' writer in memory whose file never reads, counting each
/// time it is read again.
struct CountedUnread {
    reads: Arc<std::sync::atomic::AtomicUsize>,
}

impl GrantsWriter for CountedUnread {
    fn write(
        &mut self,
        _grants: &Mutex<SwarmStore>,
        _change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        GrantWritten {
            effect: GrantEffect::Unchanged,
            error: Some(JsString::from(CLAIM_NOT_WRITTEN)),
            full: false,
        }
    }

    fn known(&self) -> bool {
        false
    }

    fn reload(&mut self, _grants: &Mutex<SwarmStore>, _wall_ms: u64) -> bool {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        false
    }
}

/// While `swarm-permissions.json` stays unread, a page's request reads it
/// again once; the next request reads it again. Meanwhile the store grants
/// nothing: the list is empty (#701 refused the request, `storage`; #704
/// reads an unknown store as granting nothing).
#[test]
fn a_request_reads_unread_grants_again_once() {
    let mut engine = moved(Bounds::default());
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    engine.shared_mut().grants_writer = Some(Box::new(CountedUnread {
        reads: Arc::clone(&reads),
    }));
    let mut io = Fake::default();
    for id in [1, 2] {
        engine
            .request(
                &mut io,
                0,
                id,
                params("swarm_listFeeds", Value::Undefined, None),
                Some(page(None)),
            )
            .unwrap();
        assert_eq!(
            result_of(io.answer_of(id)),
            r#"{"result_typed":{"array":[]}}"#,
            "{id}"
        );
        assert_eq!(
            reads.load(std::sync::atomic::Ordering::SeqCst),
            usize::try_from(id).unwrap()
        );
    }
}

/// Parked batch claims whose file the OS failed to read at the hello read
/// as none, so `swarm.stamps` names no funder for a parked batch. Once the
/// hold ends, the first call is `swarm.stamps` itself, with no Swarm
/// change before it: the claims are read again, and the batch's funder is
/// the site that parked it.
#[test]
fn parked_claims_read_again_at_the_first_stamps_after_a_hold() {
    use fc_approval::stores::{STORAGE_CLAIMS_FILE, StoreKind};
    let dir = tempfile::tempdir().unwrap();
    let batch = "a1".repeat(32);
    let moved = || {
        let mut grants = crate::grants::Grants::new();
        grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        grants
    };
    let mut grants = moved();
    grants
        .write::<SwarmStore, _>(|s| s.connect(SITE_BZZ, 1))
        .unwrap();
    grants
        .write::<SwarmStore, _>(|s| s.grant_storage(SITE_BZZ, 2))
        .unwrap();
    grants
        .write::<SwarmStore, _>(|s| s.record_storage_batch(SITE_BZZ, &batch, None, 3))
        .unwrap();
    grants
        .write::<SwarmStore, _>(|s| s.revoke(SITE_BZZ))
        .unwrap();
    let funder = |grants: &crate::grants::Grants| {
        grants
            .view::<SwarmStore>(0)
            .storage_batch_origin(&batch)
            .map(|key| key.as_str().to_owned())
    };
    assert_eq!(funder(&grants).as_deref(), Some(SITE_BZZ), "parked");
    let claims = dir.path().join(STORAGE_CLAIMS_FILE);
    let Some(held) = crate::unreadable::Unreadable::make(&claims) else {
        return;
    };
    let grants = moved();
    assert!(!grants.unread(StoreKind::Swarm));
    assert_eq!(funder(&grants), None, "the claims unread");
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    drop(held);
    engine
        .shell(&mut io, 0, 5, ShellMethod::Stamps, Some("{}"))
        .unwrap();
    let (call, _, params) = io.last();
    assert_eq!(params["form"], "stamps");
    engine
        .response(&mut io, 0, call, Ok(&whole(200, USABLE_STAMPS.as_bytes())))
        .unwrap();
    let answer = result_of(io.answer_of(5));
    assert!(
        answer.contains(&format!(r#""fundedBy",{{"string":"{SITE_BZZ}"}}"#)),
        "{answer}"
    );
    assert_eq!(funder(&grants).as_deref(), Some(SITE_BZZ));
}

/// A manifest store at its bound, `SITE_BZZ` without a record. The loop's
/// disconnect's detach has room for its journal past the bound, commits
/// within it, and is done: nothing waits or is tried again, and another
/// site's `get` answers.
#[test]
fn a_disconnect_on_a_manifest_store_at_its_bound_settles() {
    use fc_swarm_provider::stores::manifests::{MAX_FILE_BYTES, MAX_HELD_BYTES, Projection};
    let mut engine = moved(Bounds::default());
    let _ = engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .connect(SITE_BZZ, 1);
    let mut big = String::from("{\"version\":1,\"records\":{},\"pad\":\"");
    big.push_str(&"x".repeat(MAX_FILE_BYTES - 64));
    big.push_str("\"}");
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![big],
        ..Fake::default()
    };
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert!(engine.detaches.is_empty(), "the detach ran");
    assert_eq!(engine.next_due(), None, "nothing tried again");
    let journal = &io.manifest_saves[io.manifest_saves.len() - 2];
    assert!(journal.contains(r#""pending""#) && journal.len() > MAX_FILE_BYTES);
    assert!(journal.len() <= MAX_HELD_BYTES);
    assert!(io.manifest_saves.last().unwrap().len() <= MAX_FILE_BYTES);
    let get = get_params("https://b.example");
    engine
        .op(&mut io, 0, 7, ops::MANIFEST, Some(&get), ops::Caller::Shell)
        .unwrap();
    let answered = result_of(io.answer_of(7));
    assert!(!answered.contains("error_typed"), "{answered}");
}

/// Design 0015: a user's feed change (here a revoke) while the OS fails the
/// manifest store's read, read again first, is refused, `storage` with the
/// store named: nothing reaches the feed store, and no detach is owed. The
/// flag the event loop reads before a user's Swarm permission change goes
/// up with the failed read. Once the file reads, the store loads at the
/// event loop's request to read it again, the flag goes down, and the same
/// revoke is made with its detach. The file holds a pending journal that
/// enables the feed grant (seventh look): it is replayed and committed
/// before the revoke, so the revoke stands, in memory, in the feed file's
/// bytes, and in the record, which lets the feed grant go.
#[test]
fn a_feed_revoke_is_refused_while_the_manifest_store_cant_be_read() {
    use fc_swarm_provider::machine::keeper::Keeper;
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![journal_enabling_the_feed_grant()],
        os_fails_reads: true,
        ..Fake::default()
    };
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    let error = error_of(io.answer_of(1));
    assert_eq!(error.code, ErrorCode::Storage);
    assert_eq!(error.message, crate::grants::MANIFESTS_UNREAD);
    assert_eq!(
        error.data,
        Some(serde_json::json!({ "store": "swarm_manifests" }))
    );
    assert!(feed_granted(&mut engine), "nothing changed");
    assert!(io.feed_texts.is_empty());
    assert!(engine.detaches.is_empty(), "no detach owed");
    assert!(engine.shared().stores_unread.manifests());
    // A read that answers no change of the feed store isn't refused.
    let all = Some(r#"{"op":"get-all-origins"}"#);
    engine
        .op(&mut io, 0, 2, ops::IDENTITIES, all, ops::Caller::Chrome)
        .unwrap();
    assert!(result_of(io.answer_of(2)).contains(SITE_BZZ));
    // The file reads now: the loop's refusal asks for it read again.
    io.os_fails_reads = false;
    engine.reread_stores(&mut io, 0).unwrap();
    assert!(engine.shared().manifests.is_loaded());
    assert!(!engine.shared().stores_unread.manifests());
    engine
        .op(
            &mut io,
            0,
            3,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(3)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(!feed_granted(&mut engine));
    let feeds: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
    assert_eq!(feeds["origins"][SITE_BZZ]["feedGranted"], false, "{feeds}");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(file.get("pending").is_none(), "{file}");
    let record = &file["records"][SITE_BZZ];
    assert!(record["managed"].get("feedGrant").is_none(), "{record}");
    assert_eq!(record["detached"]["feedGrant"], true, "{record}");
}

/// Design 0015: the event loop's request to read the unread Swarm stores
/// again. `swarm-feeds.json` still unread leaves its flag up and the
/// keeper's stand-in; once it reads, its store goes in and the flag down.
/// Before the stores move, nothing is read.
#[test]
fn the_loops_reread_brings_an_unread_feed_store_back() {
    let mut io = Fake::default();
    let mut unmoved = moved(Bounds::default());
    unmoved.shared_mut().stores_moved = false;
    unmoved.reread_stores(&mut io, 0).unwrap();
    assert_eq!(io.rereads, 0);
    let mut engine = moved(Bounds::default());
    engine.shared_mut().feeds_unread = true;
    engine.shared_mut().publish_stores();
    engine.reread_stores(&mut io, 0).unwrap();
    assert_eq!(io.rereads, 1);
    assert!(engine.shared().stores_unread.feeds());
    io.reread = Some(site_feeds());
    engine.reread_stores(&mut io, 0).unwrap();
    assert_eq!(io.rereads, 2);
    assert!(!engine.shared().stores_unread.feeds());
    assert!(!engine.shared_mut().feeds_unread);
    assert!(feed_granted(&mut engine));
}

/// The twentieth look's C5: an unread feed file read again on the debts'
/// timer (#704's reload) puts its store in and clears the unread flags, the
/// loop's included, as the loop's reread does: the next loop edit isn't
/// refused for a file that reads.
#[test]
fn a_feed_file_read_on_the_debts_timer_is_unread_no_more() {
    use fc_swarm_provider::machine::keeper::Keeper;
    let mut engine = moved(Bounds::default());
    let shared = engine.shared_mut();
    shared.keeper = Keeper::with_evidence(
        fc_swarm_provider::stores::feeds::FeedStore::load(None, 0, |_| false).store,
        false,
    );
    shared.feeds_unread = true;
    shared.publish_stores();
    assert!(shared.stores_unread.feeds(), "published unread");
    let mut io = Fake {
        reloads: Some(site_feeds()),
        ..Fake::default()
    };
    engine.shared_mut().reload_feeds(&mut io);
    assert!(engine.shared().keeper.known(), "the file's store in");
    assert!(!engine.shared().feeds_unread, "unread no more");
    assert!(
        !engine.shared().stores_unread.feeds(),
        "the loop's flag down"
    );
    assert!(feed_granted(&mut engine));
}

/// Round 19's sweep, seed 229: `SITE_BZZ` owes a feed revoke (a durable
/// debt, its write having failed before a restart) and the restarted
/// thread finds `swarm-feeds.json` unread, its file still granting the
/// site. When the file reads again (the loop's request, or a store op's
/// admission, which runs the op at once), the store that goes in withholds
/// the site's feed access as the debt says, at once rather than at the
/// turn's end: the revoke never stands undone, even for that op.
#[test]
fn a_feed_store_read_again_withholds_what_a_debt_owes() {
    for through_an_op in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = moved(Bounds::default());
        // The manifest store loaded, nothing of it due: no turn reads the
        // feed file before the reread itself.
        engine
            .shared_mut()
            .manifests
            .load(&FileRead::Missing, || FileRead::Missing)
            .unwrap();
        engine.shared().owed.load(dir.path(), true, false);
        assert!(
            engine.shared().owed.owe_feed(SITE_BZZ, 1),
            "the debt on disk"
        );
        engine.shared_mut().feeds_unread = true;
        engine.shared_mut().publish_stores();
        let mut io = Fake {
            reread: Some(site_feeds()),
            ..Fake::default()
        };
        if through_an_op {
            // A store op's admission reads the file again, then runs the
            // op at once: it reads the site's feed access withheld.
            engine
                .op(
                    &mut io,
                    0,
                    1,
                    ops::IDENTITIES,
                    Some(&format!(
                        r#"{{"op":"hasFeedGrant","key":{{"string":"{SITE_BZZ}"}}}}"#
                    )),
                    ops::Caller::Shell,
                )
                .unwrap();
            assert_eq!(
                result_of(io.answer_of(1)),
                r#"{"result_typed":{"boolean":false}}"#,
                "the op reads it withheld"
            );
        } else {
            engine.reread_stores(&mut io, 0).unwrap();
        }
        assert!(
            !engine.shared_mut().feeds_unread,
            "{through_an_op}: read again"
        );
        assert!(
            engine
                .shared()
                .keeper
                .store()
                .feed_granted_on_file(&JsString::from(SITE_BZZ)),
            "{through_an_op}: the file still grants it"
        );
        assert!(!feed_granted(&mut engine), "{through_an_op}: withheld");
    }
}

/// A manifest store that is damaged, not unread (neither its file nor a
/// backup reads as a store), doesn't hold a user's feed change: the revoke
/// is made, as on main, its detach failing; the event loop's flag stays
/// down.
#[test]
fn a_feed_revoke_on_a_damaged_manifest_store_goes_on() {
    use fc_swarm_provider::machine::keeper::Keeper;
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    let mut io = Fake {
        fail_reads: u32::MAX,
        ..Fake::default()
    };
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(!feed_granted(&mut engine));
    assert!(!engine.shared().manifests.is_loaded());
    assert!(!engine.shared().stores_unread.manifests());
}

/// While `swarm-permissions.json` stays unread, a user's feed revoke is
/// made, as #704 never refuses a narrowing: the feed grant goes at once,
/// and nothing is written over the unread permission file. (#701 refused
/// the revoke, `storage`, the grants named; #704 keeps the user's
/// narrowing instead, and no manifest change of the grants is made while
/// they aren't known to be the file's.)
#[test]
fn a_feed_revoke_with_unread_grants_is_made() {
    use fc_swarm_provider::machine::keeper::Keeper;
    let mut engine = moved(Bounds::default());
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.grants_writer = Some(Box::new(CountedUnread {
        reads: Arc::clone(&reads),
    }));
    let mut io = Fake::default();
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(!feed_granted(&mut engine), "the feed grant taken away");
    assert!(
        reads.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the permission file read again"
    );
}

/// Seventh look: a primary that doesn't read as a store, and a backup the
/// OS won't read, holding a pending enable of the feed grant. The store is
/// unread, not damaged: a user's feed revoke is refused (`storage`, the
/// manifest store named), nothing written to the feeds or the grants, no
/// detach queued, and the event loop's flag goes up. Once the backup reads,
/// the store is the backup's, its journal replayed before the revoke, which
/// stands.
#[test]
fn a_backup_the_os_wont_read_holds_a_feed_revoke() {
    use fc_swarm_provider::machine::keeper::Keeper;
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    let grants_before = engine.shared().grants.lock().unwrap().clone();
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec!["{".to_owned()],
        backup: Some(journal_enabling_the_feed_grant()),
        os_fails_backup: true,
        ..Fake::default()
    };
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    let error = error_of(io.answer_of(1));
    assert_eq!(error.code, ErrorCode::Storage);
    assert_eq!(
        error.data,
        Some(serde_json::json!({ "store": "swarm_manifests" }))
    );
    assert!(feed_granted(&mut engine));
    assert!(io.feed_texts.is_empty());
    assert_eq!(*engine.shared().grants.lock().unwrap(), grants_before);
    assert!(engine.detaches.is_empty() && engine.ops.is_empty());
    assert!(engine.shared().stores_unread.manifests());
    // The backup reads.
    io.os_fails_backup = false;
    engine.reread_stores(&mut io, 0).unwrap();
    assert!(engine.shared().manifests.is_loaded());
    assert!(!engine.shared().stores_unread.manifests());
    engine
        .op(
            &mut io,
            0,
            2,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(2)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(!feed_granted(&mut engine));
    let feeds: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
    assert_eq!(feeds["origins"][SITE_BZZ]["feedGranted"], false, "{feeds}");
}

/// Seventh look: a user's rule-off whose detach meets a manifest store the
/// OS won't read waits in D17's queue. A new Disconnect, and a new Ask each
/// time, for the same site are then refused at once (`storage`, the
/// manifest store named), taking no slot, rather than waiting behind that
/// detach; once the file reads and the detach runs, neither is made.
#[test]
fn new_manifest_changes_behind_an_unread_store_are_refused() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut engine = moved(Bounds::default());
    let _ = engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .connect(SITE_BZZ, 1);
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
        )],
        os_fails_reads: true,
        ..Fake::default()
    };
    let rule = Projection::AutoApprove(Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 1, "the detach waits");
    assert!(engine.shared().stores_unread.manifests());
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let individual = format!(
        r#"{{"op":"use-individual","origin":{{"string":"{SITE_BZZ}"}},"capability":{{"string":"publish"}}}}"#
    );
    for (id, params) in [(1, &disconnect), (2, &individual)] {
        engine
            .op(
                &mut io,
                0,
                id,
                ops::MANIFEST,
                Some(params),
                ops::Caller::Chrome,
            )
            .unwrap();
        let error = error_of(io.answer_of(id));
        assert_eq!(error.code, ErrorCode::Storage, "{id}");
        assert_eq!(
            error.data,
            Some(serde_json::json!({ "store": "swarm_manifests" })),
            "{id}"
        );
    }
    assert!(engine.ops.is_empty(), "no slot taken");
    // A read keeps its own answer: the store's failure, thrown.
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&get_params("https://b.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(3)).contains("could not be read"));
    // The file reads: the detach runs, and nothing else.
    io.os_fails_reads = false;
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "the detach ran");
    let record: serde_json::Value =
        serde_json::from_str(&saved_record(&io, SITE_BZZ).expect("the record stays")).unwrap();
    assert_eq!(record["detached"]["autoApprove.publish"], true, "{record}");
    assert!(record["managed"].get("connection").is_some(), "{record}");
    assert!(connected(&mut engine), "no disconnect made");
    assert!(io.answers.is_empty(), "nothing else answered");
}

/// Seventh look: a user's feed change SW-1's hold defers, admitted while
/// the manifest store read (#701 deferred a feed revoke; #704 makes a
/// revoke through the hold, and defers a user's identity change, here
/// `ensureAntWalletIdentity` activating). The store is unloaded meanwhile
/// (a failed save) and its read then fails: at the hold's end the change is
/// checked again, refused (`storage`), taken back from the keeper and not
/// made. At its wait's bound instead it ends `busy`, taken back, not made
/// (#701 checked the store there, for the revoke it made through the hold).
#[test]
fn a_deferred_identity_change_is_checked_again_as_it_would_be_made() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::manifests::ManifestStore;
    for timed_out in [false, true] {
        let mut engine = moved(Bounds::default());
        let shared = engine.shared_mut();
        shared.keeper = Keeper::new(site_feeds());
        shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
        let mut io = Fake {
            reads_saves: true,
            manifest_saves: vec![format!(
                r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
            )],
            ..Fake::default()
        };
        let ensure = format!(
            r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{SITE_BZZ}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
        );
        engine
            .op(
                &mut io,
                0,
                1,
                ops::IDENTITIES,
                Some(&ensure),
                ops::Caller::Shell,
            )
            .unwrap();
        assert!(io.answers.is_empty(), "deferred");
        assert_eq!(engine.shared().keeper.deferred(), 1);
        engine.shared_mut().manifests = ManifestStore::new();
        io.os_fails_reads = true;
        if timed_out {
            engine.tick(&mut io, HOLD_WAIT_MS).unwrap();
        } else {
            engine.release_hold(&mut io, HoldId(7));
        }
        let error = error_of(io.answer_of(1));
        if timed_out {
            assert_eq!(error.code, ErrorCode::Busy);
        } else {
            assert_eq!(error.code, ErrorCode::Storage);
            assert_eq!(
                error.data,
                Some(serde_json::json!({ "store": "swarm_manifests" }))
            );
        }
        assert_eq!(engine.shared().keeper.deferred(), 0, "{timed_out}");
        assert!(
            bee_active(&engine),
            "{timed_out}: the Bee wallet stays active"
        );
        assert!(io.feed_texts.is_empty(), "{timed_out}");
    }
}

/// Seventh look: a pending journal (an off of the site's feed grant)
/// older than a user's feed change of that site (main's grant), made during
/// SW-1's hold on it. #701 held the off's replay for the hold, the grant
/// waiting behind it; on #704 a revoke isn't held, so the grant replays and
/// commits the journal first and is then made at once. Either way the
/// grant stands: the older off doesn't undo it later.
#[test]
fn a_feed_change_waits_for_a_held_older_journal() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let mut engine = moved(Bounds::default());
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let record = r#"{"managed":{},"acknowledged":{"feeds":{"decision":"individual","source":"sheet","decidedAt":1}},"revision":2}"#;
    let off = format!(
        r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}},"pending":{{"origin":"{SITE_BZZ}","record":{record},"operations":[{{"projection":"feedGrant","enabled":false}}]}}}}"#
    );
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![off],
        ..Fake::default()
    };
    let grant = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&grant),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(!result_of(io.answer_of(1)).contains("error"));
    assert_eq!(engine.shared().keeper.deferred(), 0, "nothing deferred");
    // The journal's off was written first, then the grant.
    let granted: Vec<serde_json::Value> = io
        .feed_texts
        .iter()
        .map(|text| {
            let feeds: serde_json::Value = serde_json::from_str(text).unwrap();
            feeds["origins"][SITE_BZZ]["feedGranted"].clone()
        })
        .collect();
    assert_eq!(
        granted,
        [serde_json::json!(false), serde_json::json!(true)],
        "the off, then the grant: {granted:?}"
    );
    engine.release_hold(&mut io, HoldId(7));
    engine.tick(&mut io, 1).unwrap();
    assert!(feed_granted(&mut engine), "the grant stands");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(file.get("pending").is_none(), "{file}");
    let feeds: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
    assert_eq!(feeds["origins"][SITE_BZZ]["feedGranted"], true, "{feeds}");
}

/// Seventh look: the stores pending until the thread's first load says how
/// they read: the flags it publishes then take the pending state away.
#[test]
fn the_stores_load_publishes_past_the_pending_state() {
    let mut engine = moved(Bounds::default());
    let shared = engine.shared_mut();
    shared.stores_unread.set_pending();
    assert!(shared.stores_unread.ready().is_err());
    shared.publish_stores();
    assert!(!shared.stores_unread.pending());
    assert!(shared.stores_unread.ready().is_ok());
}

/// Eighth look, a change after an older journal's failed commit: a
/// pending off of the site's feed grant during SW-1's hold on it. Another
/// site's `get` replays the off (false written; on #704 a revoke isn't
/// held, where #701 held both behind the hold) and its commit's copy of the
/// file fails its read, unloading the store; the OS then fails its reads.
/// Main's feed grant, checked immediately before its write, finds the read
/// failing and is refused (`storage`), writing nothing: only the replay's
/// false is written, and no grant comes after recovery.
#[test]
fn a_change_retried_after_its_journal_waits_checks_the_read_again() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let mut engine = moved(Bounds::default());
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let record = r#"{"managed":{},"acknowledged":{"feeds":{"decision":"individual","source":"sheet","decidedAt":1}},"revision":2}"#;
    let off = format!(
        r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}},"pending":{{"origin":"{SITE_BZZ}","record":{record},"operations":[{{"projection":"feedGrant","enabled":false}}]}}}}"#
    );
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![off],
        ..Fake::default()
    };
    // The commit's copy of the file fails its read from now on.
    io.os_fails_copy = true;
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&get_params("https://b.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    // The OS fails the manifest file's reads from now on.
    io.os_fails_reads = true;
    let grant = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::IDENTITIES,
            Some(&grant),
            ops::Caller::Shell,
        )
        .unwrap();
    engine.release_hold(&mut io, HoldId(7));
    engine.tick(&mut io, 1).unwrap();
    assert!(result_of(io.answer_of(1)).contains("could not be read"));
    let error = error_of(io.answer_of(2));
    assert_eq!(error.code, ErrorCode::Storage);
    assert_eq!(
        error.data,
        Some(serde_json::json!({ "store": "swarm_manifests" }))
    );
    assert!(!feed_granted(&mut engine), "only the replay's off");
    let writes: Vec<serde_json::Value> = io
        .feed_texts
        .iter()
        .map(|text| serde_json::from_str(text).unwrap())
        .collect();
    assert!(!writes.is_empty(), "the replay's off was written");
    assert!(
        writes
            .iter()
            .all(|feeds| feeds["origins"][SITE_BZZ]["feedGranted"] == false),
        "{writes:?}"
    );
    assert_eq!(engine.shared().keeper.deferred(), 0, "nothing queued");
    assert!(engine.shared().stores_unread.manifests());
    // The file reads again: no grant comes.
    io.os_fails_reads = false;
    io.os_fails_copy = false;
    engine.reread_stores(&mut io, 2).unwrap();
    engine
        .op(
            &mut io,
            2,
            3,
            ops::MANIFEST,
            Some(&get_params("https://b.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    let _ = io.answer_of(3);
    assert!(!feed_granted(&mut engine));
}

/// Eighth look, a cancelled caller: a user's feed change SW-1's hold
/// defers (an identity change on #704, which makes a revoke through the
/// hold) is cancelled by main, its change left in the keeper. The manifest
/// store is unloaded and its read then fails. At the hold's end the change
/// is checked as it would be made, though no op waits for it: taken back,
/// nothing written, the keeper empty; once the file reads, the site's
/// identity is as it was.
#[test]
fn a_cancelled_callers_deferred_change_is_checked_as_it_would_be_made() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::manifests::ManifestStore;
    let mut engine = moved(Bounds::default());
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
        )],
        ..Fake::default()
    };
    let ensure = format!(
        r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{SITE_BZZ}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&ensure),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(engine.shared().keeper.deferred(), 1);
    engine.cancel(&mut io, 0, 1).unwrap();
    assert_eq!(error_of(io.answer_of(1)).code, ErrorCode::Cancelled);
    assert_eq!(engine.shared().keeper.deferred(), 1, "the change stays");
    engine.shared_mut().manifests = ManifestStore::new();
    io.os_fails_reads = true;
    engine.release_hold(&mut io, HoldId(7));
    assert_eq!(engine.shared().keeper.deferred(), 0);
    assert!(io.feed_texts.is_empty(), "nothing written");
    assert!(bee_active(&engine));
    assert!(io.answers.is_empty(), "nothing more answered");
    io.os_fails_reads = false;
    engine.reread_stores(&mut io, 0).unwrap();
    assert!(bee_active(&engine));
}

/// Eighth look, a save's read failure published: a manifest store loaded
/// well, then the OS fails reads of its file. Another site's Disconnect
/// reaches its first journal save, whose copy of the file fails its read:
/// it fails, and the store is unread, published for the event loop at once
/// (no later load needed), so the loop's next user change is refused.
#[test]
fn a_saves_read_failure_is_published_at_once() {
    let mut engine = managed();
    let other = "https://b.example";
    let record =
        format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED},"{other}":{MANAGED}}}}}"#);
    engine
        .shared_mut()
        .manifests
        .load(&FileRead::Bytes(record.as_bytes().to_vec()), || {
            FileRead::Missing
        })
        .unwrap();
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![record],
        os_fails_reads: true,
        os_fails_copy: true,
        ..Fake::default()
    };
    assert!(!engine.shared().stores_unread.manifests());
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{other}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&disconnect),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert!(result_of(io.answer_of(1)).contains("could not be read"));
    assert!(!engine.shared().manifests.is_loaded());
    assert!(engine.shared().manifests.read_failed());
    assert!(engine.shared().stores_unread.manifests(), "published");
    assert!(engine.shared().stores_unread.ready().is_err());
}

/// The twentieth look's C3, unread at execution rather than at admission:
/// the chrome's Disconnect, admitted while the manifest store reads, waits
/// behind the site's earlier detach (a widening's, itself behind the
/// site's check). Another site's failed save then unloads the store and
/// the OS fails its next read. The Disconnect runs as it resumes (the
/// check answers, the widening's detach dropped) or at its blocked bound:
/// a narrowing, its disconnect made first, so the site's access is gone,
/// then refused for the store it can't read (`storage`), as D17 says.
#[test]
fn a_blocked_disconnect_meeting_an_unread_store_disconnects_then_refuses() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    for at_the_bound in [false, true] {
        let case = if at_the_bound {
            "at the bound"
        } else {
            "as it resumes"
        };
        let mut engine = managed();
        let mut io = Fake::default();
        engine
            .op(
                &mut io,
                0,
                2,
                ops::MANIFEST,
                Some(&check_params()),
                ops::Caller::Shell,
            )
            .unwrap();
        let (fetch, _, _) = io.last();
        let rule = Projection::AutoApprove(Capability::Publish);
        engine
            .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, false)
            .unwrap();
        assert_eq!(engine.detaches.len(), 1, "{case}: behind the check");
        let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
        engine
            .op(
                &mut io,
                0,
                1,
                ops::MANIFEST,
                Some(&disconnect),
                ops::Caller::Chrome,
            )
            .unwrap();
        assert!(io.answers.is_empty(), "{case}: blocked behind the detach");
        if at_the_bound {
            // Another site's failed save unloads the store; its reads fail.
            let other = "bzz://6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c";
            io.fail_manifests = true;
            let gone = format!(r#"{{"op":"disconnect","origin":{{"string":"{other}"}}}}"#);
            engine
                .op(
                    &mut io,
                    0,
                    5,
                    ops::MANIFEST,
                    Some(&gone),
                    ops::Caller::Chrome,
                )
                .unwrap();
            let _ = io.answer_of(5);
            io.fail_manifests = false;
            assert!(!engine.shared().manifests.is_loaded(), "{case}: unloaded");
            io.os_fails_reads = true;
            engine.tick(&mut io, HOLD_WAIT_MS).unwrap();
        } else {
            // The check answers, the manifest as it was; the widening's
            // detach then fails its save (dropped, the store unloaded), and
            // the OS fails the next read, the Disconnect's as it resumes.
            io.fail_saves_from = Some(io.manifest_saves.len() + 1);
            io.os_fails_reads = true;
            let same = serde_json::json!({
                "status": 200,
                "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
            })
            .to_string();
            answer_fetches(&mut engine, &mut io, 0, &same, fetch - 1);
            let _ = io.answer_of(2);
        }
        let error = error_of(io.answer_of(1));
        assert_eq!(error.code, ErrorCode::Storage, "{case}: {error:?}");
        assert!(!connected(&mut engine), "{case}: the disconnect made first");
    }
}

/// Eighth look, a flip between admission and a later start: a live
/// decide waits behind its site's check, the check's fetch out (#704: a
/// decision on a consent waits for an earlier check of its site; #701 had a
/// Disconnect wait behind a detach SW-1's hold deferred, which #704 makes
/// at once). The store is then unloaded and the OS fails its read; the
/// check answers, and the decide starts and is refused with the store
/// named, nothing of it made.
#[test]
fn a_blocked_manifest_change_starting_on_an_unread_store_is_refused() {
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(io.answers.is_empty(), "blocked behind the check");
    // Another site's disconnect, its save failing, unloads the store (its
    // consents kept in memory); the OS then fails the store's reads.
    let other = "bzz://6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c";
    io.fail_manifests = true;
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{other}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            5,
            ops::MANIFEST,
            Some(&disconnect),
            ops::Caller::Chrome,
        )
        .unwrap();
    let _ = io.answer_of(5);
    io.fail_manifests = false;
    assert!(!engine.shared().manifests.is_loaded(), "the store unloaded");
    io.os_fails_reads = true;
    let saves = io.manifest_saves.len();
    // The check finds the manifest as it was: the consent stands.
    let same = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
    })
    .to_string();
    answer_fetches(&mut engine, &mut io, 0, &same, fetch - 1);
    let _ = io.answer_of(2);
    let error = error_of(io.answer_of(1));
    assert_eq!(error.code, ErrorCode::Storage);
    assert_eq!(
        error.data,
        Some(serde_json::json!({ "store": "swarm_manifests" }))
    );
    assert_eq!(io.manifest_saves.len(), saves, "nothing of it made");
}

/// Eighth look, consent first: a live `decide` whose consent is gone
/// answers "Manifest consent expired" though the OS fails the manifest
/// store's read, reading no file; one whose consent stands is refused
/// (`storage`) before it takes a slot.
#[test]
fn an_expired_consent_answers_before_the_stores_read() {
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    // A save that fails unloads the store, its consents kept in memory;
    // the OS then fails its reads.
    io.fail_manifests = true;
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            9,
            ops::MANIFEST,
            Some(&disconnect),
            ops::Caller::Chrome,
        )
        .unwrap();
    let _ = io.answer_of(9);
    assert!(!engine.shared().manifests.is_loaded());
    io.fail_manifests = false;
    io.os_fails_reads = true;
    let reads = io.manifest_reads;
    let decide = |token: &str| {
        format!(
            r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
        )
    };
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide("gone")),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        result_of(io.answer_of(2)).contains("Manifest consent expired"),
        "consent first"
    );
    assert_eq!(io.manifest_reads, reads, "no file read");
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&decide(&token)),
            ops::Caller::Shell,
        )
        .unwrap();
    let error = error_of(io.answer_of(3));
    assert_eq!(error.code, ErrorCode::Storage);
    assert!(engine.ops.get(&3).is_none_or(|op| op.answered));
}

/// Eighth look, an older journal found after a user's revoke: the user
/// revokes a site's feed access during SW-1's hold on it, which #704 makes
/// at once through the hold (#701 deferred it to the hold's end). The store
/// is unloaded meanwhile; its file then fails to parse once and its backup
/// holds an older journal that enables the feed grant, or the file itself
/// holds it. As the store loads again (the hold ended, or at the wait's
/// bound, for another site's `get`), the journal is replayed and committed
/// without its widening (#704: a journal read, not decided by this
/// process, widens nothing): the revoke stands, in memory and in the feed
/// file's bytes.
#[test]
fn a_journal_found_at_a_holds_end_is_settled_before_the_deferred_change() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::manifests::ManifestStore;
    for (timed_out, in_backup) in [(false, true), (true, true), (false, false), (true, false)] {
        let mut engine = moved(Bounds::default());
        let shared = engine.shared_mut();
        shared.keeper = Keeper::new(site_feeds());
        shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
        let mut io = Fake {
            reads_saves: true,
            manifest_saves: vec![format!(
                r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
            )],
            ..Fake::default()
        };
        let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
        engine
            .op(
                &mut io,
                0,
                1,
                ops::IDENTITIES,
                Some(&revoke),
                ops::Caller::Chrome,
            )
            .unwrap();
        assert_eq!(
            result_of(io.answer_of(1)),
            r#"{"result_typed":{"boolean":true}}"#,
            "{timed_out}: made at once"
        );
        assert!(!feed_granted(&mut engine), "{timed_out}");
        engine.shared_mut().manifests = ManifestStore::new();
        // The journal in the backup, its file damaged once; or in the file
        // itself, a failed save having left it there.
        if in_backup {
            io.fail_reads = 1;
            io.backup = Some(journal_enabling_the_feed_grant());
        } else {
            io.manifest_saves.push(journal_enabling_the_feed_grant());
        }
        let (saves, feed_writes) = (io.manifest_saves.len(), io.feed_texts.len());
        let now = if timed_out {
            engine.tick(&mut io, HOLD_WAIT_MS).unwrap();
            HOLD_WAIT_MS
        } else {
            engine.release_hold(&mut io, HoldId(7));
            engine.tick(&mut io, 1).unwrap();
            1
        };
        engine
            .op(
                &mut io,
                now,
                2,
                ops::MANIFEST,
                Some(&get_params("https://b.example")),
                ops::Caller::Shell,
            )
            .unwrap();
        let _ = io.answer_of(2);
        assert!(!feed_granted(&mut engine), "{timed_out} {in_backup}");
        let feeds: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
        assert_eq!(
            feeds["origins"][SITE_BZZ]["feedGranted"], false,
            "{timed_out} {in_backup}: {feeds}"
        );
        // The journal was replayed without its enable and committed: its
        // record, at revision 2, with nothing pending.
        assert!(
            io.feed_texts[feed_writes..].iter().all(|text| {
                let feeds: serde_json::Value = serde_json::from_str(text).unwrap();
                feeds["origins"][SITE_BZZ]["feedGranted"] == false
            }),
            "{timed_out} {in_backup}: the enable never written"
        );
        let committed: serde_json::Value = serde_json::from_str(&io.manifest_saves[saves]).unwrap();
        assert!(committed.get("pending").is_none(), "{committed}");
        assert_eq!(
            committed["records"][SITE_BZZ]["revision"], 2,
            "{timed_out} {in_backup}: {committed}"
        );
        let file: serde_json::Value =
            serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
        assert!(file.get("pending").is_none(), "{timed_out}: {file}");
        assert!(engine.shared().manifests.is_loaded(), "{timed_out}");
    }
}

/// `SITE_BZZ` and `https://b.example`, each on the Bee wallet with its
/// feed grant.
fn two_sites_feeds() -> fc_swarm_provider::stores::feeds::FeedStore {
    let origin = |granted: bool| {
        format!(
            r#"{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":{granted},"grantedAt":1,"feeds":{{}}}}"#
        )
    };
    let feeds = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{SITE_BZZ}":{},"https://b.example":{}}}}}"#,
        origin(true),
        origin(true)
    );
    fc_swarm_provider::stores::feeds::FeedStore::load(Some(feeds.as_bytes()), 0, |_| false).store
}

/// Ninth look, a settlement's grant changes told: A's feed change deferred
/// by A's hold (an identity change on #704, which makes a feed revoke
/// through the hold); B's Disconnect fails B's feed write once and answers
/// its error. #701 left B's journal pending, B still connected, for A's
/// change to replay first; #704 makes the narrowing at once all the same,
/// its feed write settled later, nothing pending. Either way, once A's
/// change is made (at the hold's end, or forced at its bound) B is
/// disconnected, the store has no journal, and B's `approval.changed` has
/// been told once.
#[test]
fn a_settlements_grant_changes_are_told_once() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let other = "https://b.example";
    for timed_out in [false, true] {
        let mut engine = moved(Bounds::default());
        let shared = engine.shared_mut();
        shared.keeper = Keeper::new(two_sites_feeds());
        shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
        {
            let mut grants = shared.grants.lock().unwrap();
            let _ = grants.connect(SITE_BZZ, 1);
            let _ = grants.connect(other, 1);
        }
        let mut io = Fake {
            reads_saves: true,
            manifest_saves: vec![r#"{"version":1,"records":{}}"#.to_owned()],
            ..Fake::default()
        };
        let ensure = format!(
            r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{SITE_BZZ}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
        );
        engine
            .op(
                &mut io,
                0,
                1,
                ops::IDENTITIES,
                Some(&ensure),
                ops::Caller::Shell,
            )
            .unwrap();
        assert_eq!(engine.shared().keeper.deferred(), 1, "{timed_out}");
        io.fail_feeds = true;
        io.changed.clear();
        let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{other}"}}}}"#);
        engine
            .op(
                &mut io,
                0,
                2,
                ops::MANIFEST,
                Some(&disconnect),
                ops::Caller::Chrome,
            )
            .unwrap();
        let failed = result_of(io.answer_of(2));
        assert!(failed.contains("error_typed"), "{timed_out}: {failed}");
        io.fail_feeds = false;
        if timed_out {
            engine.tick(&mut io, HOLD_WAIT_MS).unwrap();
        } else {
            engine.release_hold(&mut io, HoldId(7));
            engine.tick(&mut io, 1).unwrap();
        }
        if timed_out {
            assert_eq!(error_of(io.answer_of(1)).code, ErrorCode::Busy);
        } else {
            assert!(result_of(io.answer_of(1)).contains("result_typed"));
        }
        assert!(
            engine
                .shared()
                .grants
                .lock()
                .unwrap()
                .entry(other)
                .is_none(),
            "{timed_out}: B's connection gone"
        );
        assert!(
            !io.manifest_saves.last().unwrap().contains("\"pending\""),
            "{timed_out}: no journal stands"
        );
        assert_eq!(
            io.changed
                .iter()
                .filter(|key| key.as_str() == other)
                .count(),
            1,
            "{timed_out}: B told once: {:?}",
            io.changed
        );
    }
}

/// Ninth look, a failed read published at once: A's disconnect detaches
/// with the manifest store unloaded (an ordinary failed write) and the OS
/// failing its file's reads. The disconnect is made again as its report
/// comes (twelfth round), before any read, the status clear; a replay then
/// gives the feed grant back, and the detach's retry reads again: before
/// its mandatory close writes the feed store, the loop's view already
/// refuses (`swarm_manifests`), so a change the loop takes meanwhile is
/// refused; the close is still made. Where only the first read fails, the
/// second read already sees the refusal, and the successful second read
/// clears it at the end.
#[test]
fn a_failed_manifest_read_is_published_before_more_work() {
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::manifests::Projection;
    let mut engine = moved(Bounds::default());
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(site_feeds());
    let _ = shared.grants.lock().unwrap().connect(SITE_BZZ, 1);
    let status = shared.stores_unread.clone();
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
        )],
        os_fails_reads: true,
        status: Some(status.clone()),
        ..Fake::default()
    };
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    let refused = Some(serde_json::json!({ "store": "swarm_manifests" }));
    // Made as the report came (#704 tries the detach's read first, so the
    // write may already see its failure published; #701 made it before
    // any read).
    assert_eq!(io.status_at_feed_writes.len(), 1, "made as the report came");
    assert!(status.manifests(), "the detach's read failed, published");
    assert_eq!(engine.detaches.len(), 1, "the detach waits");
    // A replay gives the feed grant back; the status is clear, as a read
    // that succeeded in between would leave it; the detach's retry reads
    // again, and its failure is published before the close writes.
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    status.set_manifests(false);
    io.status_at_feed_writes.clear();
    engine.tick(&mut io, 120_000).unwrap();
    assert!(!io.status_at_feed_writes.is_empty(), "the close was made");
    assert!(
        io.status_at_feed_writes.iter().all(|seen| *seen == refused),
        "{:?}",
        io.status_at_feed_writes
    );
    assert!(!feed_granted(&mut engine), "A's close stands");
    assert!(status.manifests());
    // Only the first of the next reads fails: the second read already sees
    // the refusal, and the store, read, is clear again at the end.
    let mut engine = moved(Bounds::default());
    let status = engine.shared().stores_unread.clone();
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
        )],
        os_fails_next_reads: 1,
        status: Some(status.clone()),
        ..Fake::default()
    };
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    // The detach's retry reads again (#701 read again within the report's
    // own call).
    engine.tick(&mut io, 120_000).unwrap();
    assert!(io.status_at_reads.len() >= 2, "{:?}", io.status_at_reads);
    assert_eq!(io.status_at_reads[0], None);
    assert_eq!(io.status_at_reads[1], refused);
    assert!(!status.manifests(), "cleared once the file read");
}

/// Ninth look, a decide's consent on its retry: a valid live decide waits
/// behind its site's check, the check's fetch out (#701 had it wait for
/// SW-1's hold; on #704 a decide doesn't wait for a hold, the journal it
/// replays revoking through it); its consent is released meanwhile.
/// Resuming once the check answers it answers "Manifest consent expired",
/// reading no file and writing nothing. And a decide whose consent is
/// already gone, behind the same site's check, answers so at once rather
/// than waiting.
#[test]
fn a_decides_consent_is_checked_again_on_its_retry() {
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    engine
        .op(
            &mut io,
            0,
            5,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(io.answers.is_empty(), "the decide waits for the check");
    // A gone consent behind the same site's check: answered at once.
    let gone = decide.replace(&token, "gone");
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&gone),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        result_of(io.answer_of(4)).contains("Manifest consent expired"),
        "at once"
    );
    let release = format!(r#"{{"op":"release","token":{{"string":"{token}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&release),
            ops::Caller::Shell,
        )
        .unwrap();
    let _ = io.answer_of(3);
    let same = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
    })
    .to_string();
    let reads = io.manifest_reads;
    let (feed_writes, saves) = (io.feed_texts.len(), io.manifest_saves.len());
    answer_fetches(&mut engine, &mut io, 0, &same, fetch - 1);
    let _ = io.answer_of(5);
    assert!(
        result_of(io.answer_of(2)).contains("Manifest consent expired"),
        "consent first on the retry"
    );
    assert_eq!(io.manifest_reads, reads, "no file read");
    assert_eq!(
        (io.feed_texts.len(), io.manifest_saves.len()),
        (feed_writes, saves + 1),
        "nothing written but the check's own save"
    );
}

/// The store after `SITE_BZZ`'s consent, as its check saved it, with site
/// `c`'s small record and `pad` bytes of padding: loaded into `engine`'s
/// manifest store (its consents kept) and saved as the file.
fn padded_store(engine: &mut Engine, io: &mut Fake, c: &str, pad: usize) {
    let mut saved: serde_json::Value =
        serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    saved["records"][c] = serde_json::json!({ "acknowledged": {}, "revision": 1 });
    if pad > 0 {
        saved["pad"] = serde_json::Value::String("x".repeat(pad));
    }
    let text = serde_json::to_string(&saved).unwrap();
    engine
        .shared_mut()
        .manifests
        .load(&FileRead::Bytes(text.clone().into_bytes()), || {
            FileRead::Missing
        })
        .unwrap();
    io.manifest_saves.push(text);
}

/// Tenth look, a returning check against a newer journal: C's check waits
/// on its second fetch while B's allow, near the bound (#701: its commit
/// just fitting 1 MiB, its journal past it; #704 keeps the journal within
/// the bound, so here both fit), saves its journal and makes its grants,
/// then fails its commit. C's fetch then returns absent: its
/// conclusion replays B's journal first and decides against the store as
/// it stands, so B's replacement and receipt survive in the file beside
/// C's prune. A later check finding B's manifest gone then takes B's
/// connection and rule away.
#[test]
fn a_returning_check_replays_a_newer_journal_first() {
    use fc_swarm_provider::stores::manifests::MAX_FILE_BYTES;
    let c = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    // B's journal and commit, measured on the same store with no padding.
    let (journal, commit) = {
        let mut engine = moved(Bounds::default());
        let mut io = Fake {
            reads_saves: true,
            ..Fake::default()
        };
        let token = consent_token(&mut engine, &mut io, MANIFEST);
        padded_store(&mut engine, &mut io, c, 0);
        let before = io.manifest_saves.len();
        decide_allow(&mut engine, &mut io, 2, &token);
        assert_eq!(io.manifest_saves.len(), before + 2, "journal, commit");
        (
            io.manifest_saves[before].len(),
            io.manifest_saves[before + 1].len(),
        )
    };
    // Near the bound, its journal within it with the records' removal
    // room (#704: an ordinary change keeps that room within 1 MiB, its
    // journal too; #701 let the journal pass 1 MiB when the commit fit,
    // which #704 refuses as `store_full`).
    let margin = 4096;
    let pad = MAX_FILE_BYTES - margin - journal - 13;
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    padded_store(&mut engine, &mut io, c, pad);
    // C's check: its first fetch absent, its second left out.
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params_for(c)),
            ops::Caller::Shell,
        )
        .unwrap();
    let (first, _, _) = io.last();
    engine.response(&mut io, 0, first, Ok(&missing)).unwrap();
    let (second, _, params) = io.last();
    assert_eq!(params["url"], format!("{c}/freedom-manifest.json"));
    // B's allow: its journal saved past 1 MiB, its grants made, its commit
    // failing.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    let saved_journal = io.manifest_saves.last().unwrap().clone();
    assert!(saved_journal.contains("\"pending\""));
    assert!(
        saved_journal.len() > MAX_FILE_BYTES - 2 * margin && saved_journal.len() <= MAX_FILE_BYTES,
        "near the bound: {} (journal {journal}, commit {commit})",
        saved_journal.len()
    );
    assert!(connected(&mut engine), "B's connection made");
    assert!(
        !engine.shared().manifests.is_loaded(),
        "the failed commit unloads"
    );
    // C's fetch returns absent.
    io.fail_saves_from = None;
    engine.response(&mut io, 0, second, Ok(&missing)).unwrap();
    let answer = result_of(io.answer_of(3));
    assert!(answer.contains("legacy"), "{answer}");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(file.get("pending").is_none(), "nothing left pending");
    assert!(file["records"].get(c).is_none(), "C pruned");
    let b = &file["records"][SITE_BZZ];
    assert!(b["managed"].get("autoApprove.publish").is_some(), "{b}");
    assert!(
        b["receipts"].as_array().is_some_and(|r| !r.is_empty()),
        "{b}"
    );
    assert!(io.manifest_saves.last().unwrap().len() <= MAX_FILE_BYTES);
    // B's manifest gone: a check of B prunes its record and its grants.
    engine
        .op(
            &mut io,
            0,
            5,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (first, _, _) = io.last();
    engine.response(&mut io, 0, first, Ok(&missing)).unwrap();
    let (second, _, _) = io.last();
    engine.response(&mut io, 0, second, Ok(&missing)).unwrap();
    assert!(result_of(io.answer_of(5)).contains("pruned"));
    assert!(
        !connected(&mut engine),
        "B's connection gone with its record"
    );
}

/// Tenth look, a consent that runs out while its decide waits: a live
/// decide whose consent stands is blocked behind its site's check, the
/// check's fetch out (#701 blocked it behind a detach SW-1's hold deferred,
/// which #704 makes at once); by the bound its consent has expired, and it
/// answers "Manifest consent expired", not `busy`.
#[test]
fn a_consent_expiring_by_the_blocked_bound_answers_so() {
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(io.answers.is_empty(), "blocked behind the check");
    io.wall_later = 5 * 60 * 1000 + 1;
    engine.tick(&mut io, HOLD_WAIT_MS).unwrap();
    assert!(
        result_of(io.answer_of(2)).contains("Manifest consent expired"),
        "expired by the bound"
    );
}

/// Tenth look, one notice per site either way: a pending journal for B,
/// replayed as A's deferred change would be made, takes B's connection and
/// its rule away, two grant effects for one site. B's `approval.changed`
/// is told once whether A's caller is still there (after its answer) or
/// cancelled (at once). (#701's journal was an allow, which connected B;
/// on #704 a journal read rather than decided by this process widens
/// nothing, so the notice is a narrowing journal's, and A's deferred
/// change an identity change, #704 making a feed revoke through the hold.)
#[test]
fn a_settlements_notices_are_one_per_site_either_way() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let other = "https://b.example";
    for cancelled in [false, true] {
        let mut engine = moved(Bounds::default());
        let shared = engine.shared_mut();
        shared.keeper = Keeper::new(two_sites_feeds());
        shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
        {
            let mut grants = shared.grants.lock().unwrap();
            let _ = grants.connect(other, 1);
            let _ = grants.set_flag(other, SwarmFlag::Publish, true);
        }
        let record = r#"{"managed":{},"acknowledged":{"publish":{"decision":"individual","source":"sheet","decidedAt":1}},"revision":2}"#;
        let off = format!(
            r#"{{"version":1,"records":{{"{other}":{MANAGED}}},"pending":{{"origin":"{other}","record":{record},"operations":[{{"projection":"autoApprove.publish","enabled":false}},{{"projection":"connection","enabled":false}}]}}}}"#
        );
        let mut io = Fake {
            reads_saves: true,
            manifest_saves: vec![r#"{"version":1,"records":{}}"#.to_owned()],
            ..Fake::default()
        };
        let ensure = format!(
            r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{SITE_BZZ}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
        );
        engine
            .op(
                &mut io,
                0,
                1,
                ops::IDENTITIES,
                Some(&ensure),
                ops::Caller::Shell,
            )
            .unwrap();
        assert_eq!(engine.shared().keeper.deferred(), 1);
        if cancelled {
            engine.cancel(&mut io, 0, 1).unwrap();
            let _ = io.answer_of(1);
        }
        // B's journal, found by the next load.
        engine.shared_mut().manifests = fc_swarm_provider::stores::manifests::ManifestStore::new();
        io.manifest_saves.push(off);
        io.changed.clear();
        engine.release_hold(&mut io, HoldId(7));
        engine.tick(&mut io, 1).unwrap();
        if !cancelled {
            let _ = io.answer_of(1);
        }
        let grants = engine.shared().grants.lock().unwrap().clone();
        assert!(
            grants.entry(other).is_none(),
            "{cancelled}: B disconnected by the replay"
        );
        assert!(
            !grants.flag(other, SwarmFlag::Publish),
            "{cancelled}: B's rule off by the replay"
        );
        assert!(
            !io.manifest_saves.last().unwrap().contains("\"pending\""),
            "{cancelled}: the journal committed"
        );
        assert_eq!(
            io.changed
                .iter()
                .filter(|key| key.as_str() == other)
                .count(),
            1,
            "{cancelled}: {:?}",
            io.changed
        );
    }
}

/// Eleventh look, a returning check against a narrowing waiting for its
/// journal: B's allow saves its journal and makes its grants, its commit
/// failing; the user turns B's publish rule off, and that narrowing's
/// detach, saves still failing, commits nothing and takes the rule off
/// again, waiting to retry. C's check, its fetch out meanwhile, then gets a
/// 503: its conclusion replays B's journal (#701 held it for B's narrowing
/// and refused C), the rule not made over the user's later off (#704's
/// ledger), and fails with the save. The rule stays off, in memory and in
/// the permission file, across C's answer while saves fail, and after B's
/// retry once they work.
#[test]
fn a_returning_check_leaves_a_waiting_narrowing_its_journal() {
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let dir = tempfile::tempdir().unwrap();
    let mut grants = crate::grants::Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let on_file = || {
        let mut fresh = crate::grants::Grants::new();
        fresh.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        fresh
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    let publish = |engine: &mut Engine| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    let c = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    padded_store(&mut engine, &mut io, c, 0);
    // C's check: its first fetch absent, its second left out.
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params_for(c)),
            ops::Caller::Shell,
        )
        .unwrap();
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    let (first, _, _) = io.last();
    engine.response(&mut io, 0, first, Ok(&missing)).unwrap();
    let (second, _, _) = io.last();
    // B's allow: its journal saved, its grants made, its commit failing,
    // and every save after it.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    assert!(publish(&mut engine) && on_file(), "the allow's rule");
    // The user turns the rule off, as the loop writes it; its detach can't
    // commit the journal, whose rule it doesn't give back, and waits.
    let rule = Projection::AutoApprove(Capability::Publish);
    loop_change(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, false)
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 1, "the narrowing waits");
    assert!(
        !publish(&mut engine) && !on_file(),
        "off after its first try"
    );
    // C's fetch answers 503, saves still failing: it fails, the rule off.
    // (#701 held B's journal for B's narrowing and refused C, "being
    // settled"; on #704 C's conclusion replays B's journal, the rule not
    // made over the user's later off, and fails with the save.)
    let unavailable = serde_json::json!({ "status": 503, "body_base64": "" }).to_string();
    engine
        .response(&mut io, 0, second, Ok(&unavailable))
        .unwrap();
    let answer = result_of(io.answer_of(3));
    assert!(answer.contains("error_typed"), "{answer}");
    assert!(!publish(&mut engine) && !on_file(), "off across C's answer");
    assert!(
        io.manifest_saves.last().unwrap().contains("\"pending\""),
        "B's journal kept"
    );
    // Saves work: B's retry replays its journal, commits, and takes the
    // rule off again.
    io.fail_saves_from = None;
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "the narrowing ran");
    assert!(!publish(&mut engine) && !on_file(), "off after B's retry");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(file.get("pending").is_none(), "{file}");
    assert_eq!(
        file["records"][SITE_BZZ]["detached"]["autoApprove.publish"], true,
        "{file}"
    );
}

/// Eleventh look, the same site read again: B's check, its manifest fetch
/// out, and meanwhile the chrome's Ask each time for B's publish rule,
/// which moves B's record on. The check's conclusion reads the record as
/// it stands: Ask each time's change stays, at its revision.
#[test]
fn a_returning_check_reads_its_sites_record_again() {
    let mut engine = managed();
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
        )],
        ..Fake::default()
    };
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let individual = format!(
        r#"{{"op":"use-individual","origin":{{"string":"{SITE_BZZ}"}},"capability":{{"string":"publish"}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&individual),
            ops::Caller::Chrome,
        )
        .unwrap();
    let _ = io.answer_of(2);
    let moved_on: serde_json::Value =
        serde_json::from_str(&saved_record(&io, SITE_BZZ).unwrap()).unwrap();
    let revision = moved_on["revision"].as_f64().unwrap();
    assert!(revision > 1.0, "{moved_on}");
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    })
    .to_string();
    engine.response(&mut io, 0, fetch, Ok(&reply)).unwrap();
    let _ = io.answer_of(1);
    let record: serde_json::Value =
        serde_json::from_str(&saved_record(&io, SITE_BZZ).unwrap()).unwrap();
    assert!(
        record["revision"].as_f64().unwrap() >= revision,
        "the revision kept: {record}"
    );
    assert_eq!(
        record["acknowledged"]["publish"]["decision"],
        moved_on["acknowledged"]["publish"]["decision"],
        "Ask each time's decision kept: {record}"
    );
    assert!(
        record["managed"].get("autoApprove.publish").is_none(),
        "the rule no longer managed: {record}"
    );
}

/// Eleventh look, the replay accounted for: a pending off of a held
/// site's feed grant, left by another change, when another site's check
/// returns. The check's conclusion replays it first: #701 held that replay
/// for the hold, the check waiting; on #704 a revoke isn't held, so the
/// check goes on at once, the off made first through the hold.
#[test]
fn a_returning_check_waits_for_a_held_journal() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    let c = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{c}":{{"acknowledged":{{}},"revision":1}}}}}}"#
        )],
        ..Fake::default()
    };
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params_for(c)),
            ops::Caller::Shell,
        )
        .unwrap();
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    let (first, _, _) = io.last();
    engine.response(&mut io, 0, first, Ok(&missing)).unwrap();
    let (second, _, _) = io.last();
    // Meanwhile: an off of SITE_BZZ's feed grant left pending, and a hold
    // on SITE_BZZ.
    let record = r#"{"managed":{},"acknowledged":{"feeds":{"decision":"individual","source":"sheet","decidedAt":1}},"revision":2}"#;
    let off = format!(
        r#"{{"version":1,"records":{{"{c}":{{"acknowledged":{{}},"revision":1}}}},"pending":{{"origin":"{SITE_BZZ}","record":{record},"operations":[{{"projection":"feedGrant","enabled":false}}]}}}}"#
    );
    engine
        .shared_mut()
        .manifests
        .load(&FileRead::Bytes(off.clone().into_bytes()), || {
            FileRead::Missing
        })
        .unwrap();
    io.manifest_saves.push(off);
    engine
        .shared_mut()
        .keeper
        .hold(HoldId(7), JsString::from(SITE_BZZ));
    let saves = io.manifest_saves.len();
    engine.response(&mut io, 0, second, Ok(&missing)).unwrap();
    assert!(result_of(io.answer_of(1)).contains("legacy"));
    assert!(io.manifest_saves.len() > saves, "the journal committed");
    assert!(!feed_granted(&mut engine), "the off made first");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(file.get("pending").is_none(), "{file}");
    assert!(file["records"].get(c).is_none(), "C pruned after");
}

/// The state machine's seed 57: a journal is held for any queued
/// narrowing of its site, not only one waiting for its recovery's retry.
/// C is connected on its own, and its allow manages its publish rule. B's
/// allow saves its journal and makes its grants, its commit failing; B's
/// check is out; the user disconnects B, whose detach waits behind that
/// check. The user turns C's rule off, then a page gives it back, folded
/// into C's queued detach as a widening: its replay of B's journal is
/// refused, so B stays disconnected, and (twelfth look's P2) it keeps its
/// place rather than being dropped. Once B's check answers, the narrowing
/// replays B's journal itself and disconnects B again, and C's widening
/// then lets the rule go from C's record: pruning C later leaves the
/// user's grant.
#[test]
fn a_journal_is_held_for_a_narrowing_waiting_behind_its_sites_op() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let c = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let c_publish = |engine: &Engine| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(c, SwarmFlag::Publish)
    };
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    // C connected on its own; its allow manages its publish rule.
    let _ = engine.shared_mut().grants.lock().unwrap().connect(c, 1);
    let c_token = consent_for(&mut engine, &mut io, c, 10);
    let c_decide = format!(
        r#"{{"op":"decide","key":{{"string":"{c}"}},"token":{{"string":"{c_token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            11,
            ops::MANIFEST,
            Some(&c_decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(11)).contains(r#"["allowed",{"boolean":true}]"#));
    assert!(c_publish(&engine), "C's allowed rule");
    assert!(
        saved_record(&io, c)
            .unwrap()
            .contains(r#""autoApprove.publish":["publish"]"#),
        "C's rule managed"
    );
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    // B's allow: its journal saved, its grants made, its commit failing.
    // (#701 ran it while B's check was out; #704 makes a decide wait for an
    // earlier check of its site, so B's check goes out after it.)
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    io.fail_saves_from = None;
    assert!(connected(&mut engine), "the allow's connection");
    // B's check out, its first fetch left.
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    // The user disconnects B: its detach waits behind B's check.
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 1, "behind B's check");
    assert!(!connected(&mut engine));
    // The user turns C's rule off, then a page gives it back: one queued
    // detach of C's, now a widening, whose replay of B's journal is
    // refused. It keeps its place.
    let rule = Projection::AutoApprove(Capability::Publish);
    let _ = engine
        .shared()
        .grants
        .lock()
        .unwrap()
        .set_flag(c, SwarmFlag::Publish, false);
    engine.grant_changed(&mut io, 0, c, rule, 0, true).unwrap();
    let _ = engine
        .shared()
        .grants
        .lock()
        .unwrap()
        .set_flag(c, SwarmFlag::Publish, true);
    engine.grant_changed(&mut io, 0, c, rule, 0, false).unwrap();
    // (#701 queued C's widening behind its narrowing, two detaches; on
    // #704 C's narrowing runs at once, B's journal's widening admitted
    // only later, and a widening queues no detach.)
    assert_eq!(engine.detaches.len(), 1, "B's narrowing waits");
    assert!(!connected(&mut engine), "B stays disconnected");
    assert!(c_publish(&engine), "C's rule given back");
    // (#701 held B's journal for B's waiting narrowing; on #704 C's detach
    // replays and commits it, B's connection not made again: the user's
    // disconnect came after B's decision.)
    // B's check answers, its fetches absent; the narrowing then runs.
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    engine.response(&mut io, 0, fetch, Ok(&missing)).unwrap();
    let (second, _, _) = io.last();
    engine.response(&mut io, 0, second, Ok(&missing)).unwrap();
    let _ = io.answer_of(3);
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "the narrowing ran, then C's");
    assert!(!connected(&mut engine), "B disconnected after its replay");
    assert!(
        !io.manifest_saves.last().unwrap().contains("\"pending\""),
        "B's journal committed"
    );
    // C's widening let the rule go from C's record.
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    let record = &file["records"][c];
    assert_eq!(record["detached"]["autoApprove.publish"], true, "{record}");
    assert!(
        record["managed"].get("autoApprove.publish").is_none(),
        "{record}"
    );
    // C pruned, its manifest gone: the user's grant stays.
    engine
        .op(
            &mut io,
            120_000,
            12,
            ops::MANIFEST,
            Some(&check_params_for(c)),
            ops::Caller::Shell,
        )
        .unwrap();
    let (first, _, _) = io.last();
    engine
        .response(&mut io, 120_000, first, Ok(&missing))
        .unwrap();
    let (second, _, _) = io.last();
    engine
        .response(&mut io, 120_000, second, Ok(&missing))
        .unwrap();
    let pruned = result_of(io.answer_of(12));
    assert!(
        pruned.contains(r#"["pruned",{"boolean":true}]"#),
        "{pruned}"
    );
    assert!(saved_record(&io, c).is_none(), "C's record gone");
    assert!(c_publish(&engine), "the user's grant survives C's prune");
}

/// Twelfth round, from the state machine's seed 1073: B's allow journaled
/// and its commit failing; the user turns B's publish rule off while saves
/// fail (its detach waits for its retry), then disconnects B, queued behind
/// it, each noted in the ledger with the loop's write (as on #704). The
/// rule's retry replays B's journal and fails to commit it (the OS fails
/// the read of the file the save copies): the replay gives back neither
/// the connection nor the rule (#704's ledger; #701 gave the connection
/// back and took it again at once), so memory never grants them, and both
/// narrowings run once the journal commits (on #704 within the same turn).
#[test]
fn a_replay_takes_back_the_sites_later_narrowings_too() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let publish = |engine: &Engine| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    // B's allow: its journal saved, its grants made, its commit failing.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    assert!(
        connected(&mut engine) && publish(&engine),
        "the allow's grants"
    );
    // The user turns the rule off, every save failing: its detach can't
    // commit the journal, takes the rule off again, and waits.
    io.fail_saves_from = Some(io.manifest_saves.len());
    let _ = engine
        .shared()
        .grants
        .lock()
        .unwrap()
        .set_flag(SITE_BZZ, SwarmFlag::Publish, false);
    // Noted in the ledger with the loop's write, as on #704.
    let _ = engine.shared().ledger.note(
        SITE_BZZ,
        crate::grants::Narrowing::Of(&[Projection::AutoApprove(Capability::Publish)]),
        true,
    );
    let rule = Projection::AutoApprove(Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 1, "the rule's narrowing waits");
    // The user disconnects B: its detach waits behind the rule's.
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    let _ = engine
        .shared()
        .ledger
        .note(SITE_BZZ, crate::grants::Narrowing::All, true);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 2, "the disconnect behind it");
    assert!(!connected(&mut engine));
    // Saves work, but the OS fails the read of the file the next one
    // copies: the rule's retry replays B's journal and can't commit it.
    io.fail_saves_from = None;
    io.os_fails_next_copies = 1;
    engine.tick(&mut io, 120_000).unwrap();
    // (On #704 the failed copy only delays the commit within the turn: the
    // journal commits and both narrowings run here, where #701 kept the
    // journal until the next retry.)
    // (#701 let the replay give the connection back and took it again at
    // once; on #704 the ledger admits the journal's widenings only before
    // the user's narrowings, so the replay never gives them.)
    assert!(!connected(&mut engine), "the disconnect stands");
    assert!(!publish(&engine), "the rule-off stands");
    // The next retry commits the journal; both narrowings run.
    engine.tick(&mut io, 240_000).unwrap();
    assert!(engine.detaches.is_empty(), "both ran");
    assert!(!connected(&mut engine) && !publish(&engine));
    assert!(
        !io.manifest_saves.last().unwrap().contains("\"pending\""),
        "B's journal committed"
    );
}

/// Twelfth round, from the state machine's seed 19540: B connected, B's
/// check out, the user's publish rule-off waits behind it; a second check
/// of B and B's allow come next; then the user disconnects B (noted in the
/// ledger with the loop's write, as on #704). Once the first check
/// answers, the rule's detach runs and the second check sends its fetch;
/// the allow, which came before the disconnect, runs once the second check
/// answers (#704: a decision waits for every earlier check of its site;
/// #701 ran it after the first). It gives nothing the disconnect takes
/// back: memory never grants B's connection meanwhile, and the
/// disconnect's detach runs.
#[test]
fn an_older_decide_running_after_a_disconnect_leaves_it_off() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    let _ = engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .connect(SITE_BZZ, 1);
    // B's check out, its first fetch left.
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    // The user's rule-off: its detach waits behind B's check.
    let rule = Projection::AutoApprove(Capability::Publish);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 1, "behind B's check");
    // Another check of B, after the rule-off: it waits behind the rule's
    // detach, then stays out.
    engine
        .op(
            &mut io,
            0,
            5,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    // B's allow waits behind the rule's detach.
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        !io.answers.iter().any(|(id, _)| *id == 4),
        "the allow waits"
    );
    // The user disconnects B, after the allow: the loop's write, noted in
    // the ledger with it.
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    let _ = engine
        .shared()
        .ledger
        .note(SITE_BZZ, crate::grants::Narrowing::All, true);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 2, "the disconnect behind it");
    // B's check answers, the same manifest again; its save and the rule's
    // detach's fail, B's record left as it was (the allow's consent
    // stands). The allow still waits for the second check.
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    })
    .to_string();
    io.fail_next_saves = 2;
    io.changed.clear();
    let before = last_call(&io);
    engine.response(&mut io, 0, fetch, Ok(&reply)).unwrap();
    let _ = io.answer_of(3);
    assert!(
        !io.answers.iter().any(|(id, _)| *id == 4),
        "the allow waits for the second check"
    );
    assert!(!connected(&mut engine), "B stays disconnected");
    // The second check answers: the allow runs, then the disconnect's
    // detach.
    answer_fetches(&mut engine, &mut io, 0, &reply, before);
    let _ = io.answer_of(5);
    let decided = result_of(io.answer_of(4));
    assert!(
        decided.contains(r#"["allowed",{"boolean":true}]"#),
        "{decided}"
    );
    // No write of B's grants by the allow: it gives neither the connection
    // nor the rule, which the disconnect takes back.
    assert!(!connected(&mut engine), "the allow doesn't connect B");
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "the disconnect ran");
    assert!(!connected(&mut engine), "B disconnected");
    let told = io.changed.iter().filter(|key| *key == SITE_BZZ).count();
    assert_eq!(told, 0, "{:?}", io.changed);
}

/// A consent for `site` through check `id`, the manifest fetched: its token.
fn consent_for(engine: &mut Engine, io: &mut Fake, site: &str, id: u64) -> String {
    consent_with(engine, io, site, id, MANIFEST)
}

/// A consent for `site` through check `id`, `manifest` fetched: its token.
fn consent_with(engine: &mut Engine, io: &mut Fake, site: &str, id: u64, manifest: &str) -> String {
    engine
        .op(
            io,
            0,
            id,
            ops::MANIFEST,
            Some(&check_params_for(site)),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(manifest).as_bytes()),
    })
    .to_string();
    engine.response(io, 0, fetch, Ok(&reply)).unwrap();
    let text = result_of(io.answer_of(id));
    assert!(text.contains(r#"["kind",{"string":"consent"}]"#), "{text}");
    engine.written(io, 0, id).unwrap();
    text.split(r#"["token",{"string":""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned()
}

/// Twelfth round, from the state machine's seed 4785: a chrome decide
/// whose `key` isn't its token's site is refused as it comes ("Manifest
/// consent expired"), nothing written, so it never decides one site under
/// another's key, out of that site's turn. With distinct tokens, B's token
/// under C's key; and where B's and C's consents had the same token (the
/// fake's random bytes, always the same), a decide under C's key, which
/// the store would have taken as B's.
#[test]
fn a_decide_whose_key_isnt_its_tokens_site_is_refused() {
    let c = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let decide = |key: &str, token: &str| {
        format!(
            r#"{{"op":"decide","key":{{"string":"{key}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
        )
    };
    let grants_of = |engine: &Engine| {
        let grants = engine.shared().grants.lock().unwrap();
        (
            format!("{:?}", grants.entry(SITE_BZZ)),
            format!("{:?}", grants.entry(c)),
        )
    };
    for distinct in [true, false] {
        let mut engine = moved(Bounds::default());
        let mut io = Fake {
            reads_saves: true,
            same_random: !distinct,
            ..Fake::default()
        };
        let b_token = consent_for(&mut engine, &mut io, SITE_BZZ, 1);
        let c_token = consent_for(&mut engine, &mut io, c, 2);
        assert_eq!(b_token == c_token, !distinct, "the tokens as drawn");
        let saves = io.manifest_saves.len();
        let feeds = io.feed_texts.len();
        let before = grants_of(&engine);
        io.changed.clear();
        // B's token under C's key.
        engine
            .op(
                &mut io,
                0,
                3,
                ops::MANIFEST,
                Some(&decide(c, &b_token)),
                ops::Caller::Shell,
            )
            .unwrap();
        let answer = result_of(io.answer_of(3));
        assert!(answer.contains("Manifest consent expired"), "{answer}");
        assert_eq!(io.manifest_saves.len(), saves, "no manifest save");
        assert_eq!(io.feed_texts.len(), feeds, "no feed write");
        assert_eq!(grants_of(&engine), before, "no grant made");
        assert!(io.changed.is_empty(), "nothing told");
        // B's token under B's key still decides B.
        engine
            .op(
                &mut io,
                0,
                4,
                ops::MANIFEST,
                Some(&decide(SITE_BZZ, &b_token)),
                ops::Caller::Shell,
            )
            .unwrap();
        let answer = result_of(io.answer_of(4));
        assert!(
            answer.contains(r#"["allowed",{"boolean":true}]"#),
            "{answer}"
        );
        assert!(connected(&mut engine), "B allowed");
        assert!(
            engine.shared().grants.lock().unwrap().entry(c).is_none(),
            "C untouched"
        );
    }
}

/// Twelfth look's P1, the returning check's setting with C's rule-off
/// before B's: B's allow journaled, its commit failing, and every save
/// failing after it. C's rule-off comes first: its detach replays B's
/// journal (B has no narrowing yet), can't commit it, takes C's rule off
/// and waits for its retry. B's rule-off comes next: its detach replays its
/// own journal, can't commit it either, and waits. Saves then work. At the
/// retry's time C's detach finds B's journal held for B's narrowing: it
/// keeps its place without arming the retry again, B's detach commits the
/// journal, and C's then goes, in the same turn. Before, C's refusal armed
/// the retry before B's turn, every time, and neither ever moved.
#[test]
fn a_held_journal_waits_for_its_sites_narrowing_not_a_retry() {
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let dir = tempfile::tempdir().unwrap();
    let mut grants = crate::grants::Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    shared.keeper = Keeper::new(site_feeds());
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let c = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let on_file = |site: &str| {
        let mut fresh = crate::grants::Grants::new();
        fresh.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        fresh.view::<SwarmStore>(0).flag(site, SwarmFlag::Publish)
    };
    let publish = |engine: &Engine, site: &str| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(site, SwarmFlag::Publish)
    };
    let rule = Projection::AutoApprove(Capability::Publish);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    // C connected, its publish rule on.
    {
        let shared = engine.shared();
        let mut store = shared.grants.lock().unwrap();
        let _ = store.connect(c, 1);
        let _ = store.set_flag(c, SwarmFlag::Publish, true);
    }
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    // B's allow: its journal saved, its grants made, its commit failing,
    // and every save after it.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    assert!(publish(&engine, SITE_BZZ), "the allow's rule");
    // C's rule-off first, as the loop writes it: its detach replays B's
    // journal, can't commit it, and waits for its retry.
    write_grants(&mut engine, |store| {
        store.set_flag(c, SwarmFlag::Publish, false).effect
    });
    engine.grant_changed(&mut io, 0, c, rule, 0, true).unwrap();
    assert_eq!(engine.detaches.len(), 1, "C's waits");
    // B's rule-off next: its detach replays its own journal, can't commit
    // it, and waits too.
    write_grants(&mut engine, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, false).effect
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 2, "C's, then B's");
    assert!(!publish(&engine, c) && !publish(&engine, SITE_BZZ));
    assert!(
        io.manifest_saves.last().unwrap().contains("\"pending\""),
        "B's journal kept"
    );
    // Saves work. The retries' times pass, no user change meanwhile: the
    // queue drains at the first.
    io.fail_saves_from = None;
    engine.tick(&mut io, 2_000).unwrap();
    assert!(engine.detaches.is_empty(), "both ran at the first retry");
    for now in [10_000, 60_000, 180_000] {
        engine.tick(&mut io, now).unwrap();
    }
    assert!(engine.detaches.is_empty(), "both detaches ran");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "B's journal committed: {file}"
    );
    assert_eq!(
        file["records"][SITE_BZZ]["detached"]["autoApprove.publish"], true,
        "{file}"
    );
    assert!(!publish(&engine, c) && !on_file(c), "C's rule off");
    assert!(
        !publish(&engine, SITE_BZZ) && !on_file(SITE_BZZ),
        "B's rule off"
    );
    // A feed change goes through: nothing is left to settle.
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            180_000,
            5,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(5)),
        r#"{"result_typed":{"boolean":true}}"#
    );
}

/// Twelfth round, from the state machine's seed 8595: B's allow journaled
/// and its commit failing; the user disconnects B, whose report hasn't
/// reached the worker. Another site's read replays B's journal: #704's
/// loop notes the disconnect in the ledger with its write, so the replay
/// doesn't connect B again (#701 let it, and made the disconnect again as
/// the report came). B's check goes out (after the allow: #704 makes a
/// decide wait for an earlier check of its site); the report comes, its
/// detach waits behind the check, and runs once the check answers. B is
/// never connected after the user's disconnect.
#[test]
fn a_narrowing_is_made_again_as_its_report_comes() {
    use fc_swarm_provider::stores::manifests::Projection;
    let c = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    // B's allow: its journal saved, its grants made, its commit failing.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    io.fail_saves_from = None;
    assert!(
        io.manifest_saves.last().unwrap().contains("\"pending\""),
        "B's journal stands"
    );
    // The user disconnects B, the loop's write, noted in the ledger with
    // it (as `Grants::write_swarm` does); its report is on its way.
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    let _ = engine
        .shared()
        .ledger
        .note(SITE_BZZ, crate::grants::Narrowing::All, true);
    // Another site's read replays B's journal meanwhile.
    engine
        .op(
            &mut io,
            0,
            5,
            ops::MANIFEST,
            Some(&get_params(c)),
            ops::Caller::Shell,
        )
        .unwrap();
    let _ = io.answer_of(5);
    assert!(
        !connected(&mut engine),
        "the replay doesn't connect B again"
    );
    assert!(
        !io.manifest_saves.last().unwrap().contains("\"pending\""),
        "B's journal committed"
    );
    // B's check out, its first fetch left.
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    // The report comes: its detach waits behind B's check.
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    assert_eq!(engine.detaches.len(), 1, "behind B's check");
    assert!(!connected(&mut engine), "B stays disconnected");
    // B's check answers: the detach runs.
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    answer_fetches(&mut engine, &mut io, 0, &missing, fetch - 1);
    let _ = io.answer_of(3);
    assert!(engine.detaches.is_empty(), "the detach ran");
    assert!(!connected(&mut engine), "B disconnected");
}

/// Twelfth round, from the state machine's seed 1668: B connected, its
/// publish rule on, B's check out; the user turns the rule off, its detach
/// waiting behind the check; B's allow comes next and waits behind that
/// detach; then the user turns the rule off again. That later change isn't
/// folded into the earlier detach, which runs before the allow: it waits
/// behind the allow, and is made again once the allow turns the rule on.
#[test]
fn a_later_change_isnt_folded_past_an_op_that_came_between() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let publish = |engine: &Engine| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    {
        let shared = engine.shared();
        let mut store = shared.grants.lock().unwrap();
        let _ = store.connect(SITE_BZZ, 1);
        let _ = store.set_flag(SITE_BZZ, SwarmFlag::Publish, true);
    }
    // B's check out, its first fetch left.
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let rule = Projection::AutoApprove(Capability::Publish);
    let rule_off =
        |engine: &mut Engine, io: &mut Fake| {
            let _ = engine.shared().grants.lock().unwrap().set_flag(
                SITE_BZZ,
                SwarmFlag::Publish,
                false,
            );
            // Noted in the ledger with the loop's write, as on #704.
            let _ = engine.shared().ledger.note(
                SITE_BZZ,
                crate::grants::Narrowing::Of(&[Projection::AutoApprove(Capability::Publish)]),
                true,
            );
            engine
                .grant_changed(io, 0, SITE_BZZ, rule, 0, true)
                .unwrap();
        };
    // The user turns the rule off: its detach waits behind B's check.
    rule_off(&mut engine, &mut io);
    assert_eq!(engine.detaches.len(), 1, "behind B's check");
    // B's allow waits behind that detach.
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        !io.answers.iter().any(|(id, _)| *id == 4),
        "the allow waits"
    );
    // The user turns it off again, after the allow. (#701 queued it behind
    // the allow, not folded; on #704 the ledger numbers it after the
    // allow's admission, so the allow's widening isn't made over it,
    // whichever detach carries it.)
    rule_off(&mut engine, &mut io);
    assert!(!engine.detaches.is_empty(), "the detaches wait");
    // B's check answers, the same manifest again; its save and the earlier
    // detach's fail, B's record left as it was (the allow's consent
    // stands): the earlier detach goes, then the allow turns the rule on,
    // and the later change makes it again.
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    })
    .to_string();
    io.fail_next_saves = 2;
    engine.response(&mut io, 0, fetch, Ok(&reply)).unwrap();
    let _ = io.answer_of(3);
    let decided = result_of(io.answer_of(4));
    assert!(
        decided.contains(r#"["allowed",{"boolean":true}]"#),
        "{decided}"
    );
    assert!(!publish(&engine), "the later rule-off stands");
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "both detaches ran");
    assert!(!publish(&engine), "the rule off");
}

/// The thirteenth look's P1, at the per-turn share: `others` sites' rule-offs
/// queued before B's, around B's journal left, every save failing; then the
/// saves work. Every detach runs in a bounded number of turns, the thread
/// owing no turn at once after: B's journal committed (on #704 by whichever
/// detach comes first, B's widening not made again over B's later
/// rule-off; #701 held the journal for B's narrowing and parked the others
/// behind it), every rule off and B's let go. #701's variants with B's
/// narrowing behind B's own check can't arise on #704: a decide waits for
/// an earlier check of its site, and a check started after B's decide
/// replays B's journal first (committing it, or answering the failed save).
fn held_journal_with_others(others: usize) {
    use super::super::store_ops::DETACH_STEPS;
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let dir = tempfile::tempdir().unwrap();
    let mut grants = crate::grants::Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    shared.keeper = Keeper::new(site_feeds());
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let sites: Vec<String> = (1..=others).map(|i| format!("bzz://{i:064x}")).collect();
    let on_file = |site: &str| {
        let mut fresh = crate::grants::Grants::new();
        fresh.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        fresh.view::<SwarmStore>(0).flag(site, SwarmFlag::Publish)
    };
    let publish = |engine: &Engine, site: &str| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(site, SwarmFlag::Publish)
    };
    let rule = Projection::AutoApprove(Capability::Publish);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    for site in &sites {
        write_grants(&mut engine, |store| store.connect(site, 1).effect);
        write_grants(&mut engine, |store| {
            store.set_flag(site, SwarmFlag::Publish, true).effect
        });
    }
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    // B's allow: its journal saved, its grants made, its commit failing,
    // and every save after it.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    // The others' rule-offs, then B's, each detach failing its commit.
    for site in sites.iter().map(String::as_str).chain([SITE_BZZ]) {
        write_grants(&mut engine, |store| {
            store.set_flag(site, SwarmFlag::Publish, false).effect
        });
        engine
            .grant_changed(&mut io, 0, site, rule, 0, true)
            .unwrap();
    }
    assert_eq!(engine.detaches.len(), others + 1, "every narrowing waits");
    // The saves work; the thread's turns from the retry's time on, each
    // taken at once while one is owed.
    io.fail_saves_from = None;
    let turns = |engine: &mut Engine, io: &mut Fake, now: Ms| {
        let mut turns = 0;
        loop {
            engine.tick(io, now).unwrap();
            turns += 1;
            if engine.next_due() != Some(0) {
                return turns;
            }
            assert!(turns < 8, "a turn owed at once, again and again");
        }
    };
    let taken = turns(&mut engine, &mut io, 2_000);
    assert!(taken <= others.div_ceil(DETACH_STEPS) + 2, "{taken} turns");
    assert!(engine.detaches.is_empty(), "every detach ran");
    assert_ne!(engine.next_due(), Some(0), "no turn owed at once");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "B's journal committed: {file}"
    );
    assert_eq!(
        file["records"][SITE_BZZ]["detached"]["autoApprove.publish"], true,
        "B's rule let go: {file}"
    );
    for site in sites.iter().map(String::as_str).chain([SITE_BZZ]) {
        assert!(
            !publish(&engine, site) && !on_file(site),
            "{site}'s rule off"
        );
    }
    // A feed change goes through: nothing is left to settle.
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            10_000,
            5,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(5)),
        r#"{"result_typed":{"boolean":true}}"#
    );
}

/// The thirteenth look's P1: a turn's share of sites around B's journal
/// ahead of B's detach, and one more.
#[test]
fn sites_waiting_for_a_journal_dont_starve_its_site() {
    use super::super::store_ops::DETACH_STEPS;
    for others in [DETACH_STEPS, DETACH_STEPS + 1] {
        held_journal_with_others(others);
    }
}

/// A change of the Swarm grants made through the engine's writer, as the
/// loop makes it: in memory, then the whole store to the file.
fn write_grants(engine: &mut Engine, change: impl Fn(&mut SwarmStore) -> GrantEffect) {
    let shared = engine.shared_mut();
    let grants = &shared.grants;
    let writer = shared.grants_writer.as_deref_mut().unwrap();
    let _ = writer.write(grants, &mut |store| Applied {
        value: (),
        effect: change(store),
    });
}

/// The thirteenth look's P2, and the fourteenth's: B connected, its publish
/// rule on and managed, with a real permission file; B's check out. The
/// user turns the rule off, its detach waiting behind the check; B's read
/// comes next, behind that detach; the user turns the rule off again
/// (reported though off), behind the read; then a page gives the rule back,
/// folded into that second off. The later grant supersedes both earlier
/// take-backs, whose record work is still due: the read shows the first's,
/// and once the check answers, the rule stays on, in memory and in a fresh
/// load of the file, and the record lets it go.
#[test]
fn a_later_grant_isnt_taken_back_by_an_earlier_off() {
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let dir = tempfile::tempdir().unwrap();
    let mut grants = crate::grants::Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    let file = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    shared
        .manifests
        .load(&FileRead::Bytes(file.as_bytes().to_vec()), || {
            FileRead::Missing
        })
        .unwrap();
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let on_file = || {
        let mut fresh = crate::grants::Grants::new();
        fresh.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        fresh
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    let publish = |engine: &Engine| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Publish)
    };
    write_grants(&mut engine, |store| store.connect(SITE_BZZ, 1).effect);
    write_grants(&mut engine, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, true).effect
    });
    assert!(on_file(), "the rule on in the file");
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![file],
        ..Fake::default()
    };
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let rule = Projection::AutoApprove(Capability::Publish);
    // The user's changes are the loop's (`Grants::write_swarm`, the
    // ledger noted).
    let set = |grants: &mut crate::grants::Grants, on: bool| {
        loop_change(grants, SITE_BZZ, rule, |store| {
            store.set_flag(SITE_BZZ, SwarmFlag::Publish, on)
        })
    };
    // The user turns the rule off: its detach waits behind the check.
    set(&mut grants, false);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    // B's read, behind that detach.
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&get_params(SITE_BZZ)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(io.answers.is_empty(), "the read waits");
    // The user turns the rule off again (another view; reported though it
    // was off): behind the read.
    set(&mut grants, false);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, true)
        .unwrap();
    // A page gives the rule back: the earlier take-backs don't take it
    // (#701 folded it into the second off, two detaches queued; #704's
    // ledger notes the widening after both).
    set(&mut grants, true);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, false)
        .unwrap();
    assert!(!engine.detaches.is_empty(), "the detaches wait");
    assert!(publish(&engine) && on_file());
    // More changes, with no op between them: each folds into the latest.
    for _ in 0..10 {
        for on in [false, true] {
            set(&mut grants, on);
            engine
                .grant_changed(&mut io, 0, SITE_BZZ, rule, 0, !on)
                .unwrap();
        }
    }
    assert!(
        engine.detaches.len() <= 3,
        "bounded: {}",
        engine.detaches.len()
    );
    // The check answers, the manifest unchanged: the detaches and the read
    // go, and the rule stays on.
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    let before = last_call(&io);
    engine.response(&mut io, 0, fetch, Ok(&missing)).unwrap();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
    })
    .to_string();
    answer_fetches(&mut engine, &mut io, 0, &reply, before);
    let _ = io.answer_of(1);
    // The read, after the first detach's record work: the rule let go.
    let read = result_of(io.answer_of(2));
    assert!(
        read.contains(r#"["detached",{"object":[["autoApprove.publish",{"boolean":true}]]}]"#),
        "{read}"
    );
    assert!(
        read.contains(
            r#"["managed",{"object":[["connection",{"array":[{"string":"publish"}]}]]}]"#
        ),
        "{read}"
    );
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "both detaches ran");
    assert!(publish(&engine), "the later grant on in memory");
    assert!(on_file(), "the later grant on in a fresh load");
    let record: serde_json::Value =
        serde_json::from_str(&saved_record(&io, SITE_BZZ).unwrap()).unwrap();
    assert_eq!(record["detached"]["autoApprove.publish"], true, "{record}");
    assert!(
        record["managed"].get("autoApprove.publish").is_none(),
        "{record}"
    );
}

/// The thirteenth look's P2, around B's journal: Shell 5190's setting (C
/// connected on its own, its rule managed by its allow; B's allow
/// journaled, B's disconnect waiting behind B's check), and C's read
/// between C's rule-off and the page giving it back. (#701 held B's journal
/// for B's narrowing, C's off waiting for it, the grant behind the read;
/// on #704 the loop's writes are noted in the ledger, B's check goes out
/// after B's allow, and C's detaches replay B's journal without B's
/// connection.) The earlier off doesn't take the later grant back, at the
/// next turn or once B settles; C's record lets the rule go, and pruning C
/// leaves the user's grant.
#[test]
fn a_later_grant_isnt_taken_back_while_a_journal_is_held() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let c = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let c_publish = |engine: &Engine| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(c, SwarmFlag::Publish)
    };
    let mut engine = moved(Bounds::default());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let _ = engine.shared_mut().grants.lock().unwrap().connect(c, 1);
    let c_token = consent_for(&mut engine, &mut io, c, 10);
    let c_decide = format!(
        r#"{{"op":"decide","key":{{"string":"{c}"}},"token":{{"string":"{c_token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            11,
            ops::MANIFEST,
            Some(&c_decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(11)).contains(r#"["allowed",{"boolean":true}]"#));
    let token = consent_token(&mut engine, &mut io, MANIFEST);
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    io.fail_saves_from = None;
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let ledger = engine.shared().ledger.clone();
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    let _ = ledger.note(SITE_BZZ, crate::grants::Narrowing::All, true);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    // C's rule off.
    let rule = Projection::AutoApprove(Capability::Publish);
    let _ = engine
        .shared()
        .grants
        .lock()
        .unwrap()
        .set_flag(c, SwarmFlag::Publish, false);
    let _ = ledger.note(
        c,
        crate::grants::Narrowing::Of(&[Projection::AutoApprove(Capability::Publish)]),
        true,
    );
    engine.grant_changed(&mut io, 0, c, rule, 0, true).unwrap();
    // C's read, behind C's off.
    engine
        .op(
            &mut io,
            0,
            12,
            ops::MANIFEST,
            Some(&get_params(c)),
            ops::Caller::Shell,
        )
        .unwrap();
    // The page gives C's rule back.
    let _ = engine
        .shared()
        .grants
        .lock()
        .unwrap()
        .set_flag(c, SwarmFlag::Publish, true);
    let _ = ledger.widen(c, rule);
    engine.grant_changed(&mut io, 0, c, rule, 0, false).unwrap();
    engine.tick(&mut io, 1).unwrap();
    assert!(c_publish(&engine), "C's grant on at the next turn");
    // B's check answers; B settles, then C's detaches and read go.
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    answer_fetches(&mut engine, &mut io, 0, &missing, fetch - 1);
    let _ = io.answer_of(3);
    engine.tick(&mut io, 120_000).unwrap();
    // C's read, after C's earlier detach's record work: the rule let go.
    let read = result_of(io.answer_of(12));
    assert!(
        read.contains(r#"["detached",{"object":[["autoApprove.publish",{"boolean":true}]]}]"#),
        "{read}"
    );
    assert!(engine.detaches.is_empty(), "every detach ran");
    assert!(c_publish(&engine), "C's grant on once B settled");
    let record: serde_json::Value = serde_json::from_str(&saved_record(&io, c).unwrap()).unwrap();
    assert_eq!(record["detached"]["autoApprove.publish"], true, "{record}");
    assert!(
        record["managed"].get("autoApprove.publish").is_none(),
        "{record}"
    );
    // C pruned: its check finds no manifest, and the user's grant stays.
    engine
        .op(
            &mut io,
            120_000,
            13,
            ops::MANIFEST,
            Some(&check_params_for(c)),
            ops::Caller::Shell,
        )
        .unwrap();
    let (first, _, _) = io.last();
    engine
        .response(&mut io, 120_000, first, Ok(&missing))
        .unwrap();
    let (second, _, _) = io.last();
    engine
        .response(&mut io, 120_000, second, Ok(&missing))
        .unwrap();
    let pruned = result_of(io.answer_of(13));
    assert!(
        pruned.contains(r#"["pruned",{"boolean":true}]"#),
        "{pruned}"
    );
    assert!(saved_record(&io, c).is_none(), "C's record gone");
    assert!(c_publish(&engine), "the user's grant survives C's prune");
}

/// The feed store `SITE_BZZ`'s alone, granted, its text padded to `margin`
/// bytes below the store's bound.
fn feeds_near_full(margin: usize) -> fc_swarm_provider::stores::feeds::FeedStore {
    padded(site_feeds(), margin)
}

/// `store`, `SITE_BZZ`'s feeds padded so its text is `margin` bytes below
/// the store's bound.
fn padded(
    mut store: fc_swarm_provider::stores::feeds::FeedStore,
    margin: usize,
) -> fc_swarm_provider::stores::feeds::FeedStore {
    use fc_json::JsValue;
    use fc_swarm_provider::stores::feeds::MAX_FILE_BYTES;
    let site = JsString::from(SITE_BZZ);
    let name = JsString::from("pad");
    let mut data = JsValue::Object(Vec::new());
    data.set("topic", JsValue::string(String::new()));
    store.set_feed(&site, &name, &data, 1).unwrap();
    let base = store.text().unwrap().len();
    data.set(
        "topic",
        JsValue::string("x".repeat(MAX_FILE_BYTES - margin - base)),
    );
    store.set_feed(&site, &name, &data, 1).unwrap();
    assert_eq!(store.text().unwrap().len(), MAX_FILE_BYTES - margin);
    store
}

/// The thirteenth look's last P1: the feed store 64 bytes below its bound,
/// C (`SITE_BZZ`) granted, B with no feed record. B's allow of a feeds
/// manifest needs an identity the store can't take: refused, nothing of it
/// left pending (#701 refused it before its journal was saved), so C's
/// revoke, which fits, goes through. And where
/// such a journal was saved already (an allow that fit then, reloaded
/// beside the full store), C's revoke settles it as for an unavailable
/// identity: the record lets go of what needs one, the journal commits,
/// and C's revoke is made, in memory and in the file.
#[test]
fn a_journal_the_feed_store_cant_take_doesnt_block_a_revoke() {
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::feeds::FeedStore;
    let b = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let full = feeds_near_full(64);
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let decide = |token: &str| {
        format!(
            r#"{{"op":"decide","key":{{"string":"{b}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
        )
    };
    let c_off = |engine: &mut Engine, io: &Fake| {
        let site = JsString::from(SITE_BZZ);
        let reloaded =
            FeedStore::load(Some(io.feed_texts.last().unwrap().as_bytes()), 0, |_| false).store;
        !engine.shared_mut().keeper.store().has_feed_grant(&site) && !reloaded.has_feed_grant(&site)
    };
    // In one run: B's allow refused, nothing saved; C's revoke made.
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(full.clone());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let token = consent_with(&mut engine, &mut io, b, 1, FEEDS_MANIFEST);
    let saves = io.manifest_saves.len();
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide(&token)),
            ops::Caller::Shell,
        )
        .unwrap();
    let refused = result_of(io.answer_of(2));
    assert!(refused.contains("store_full"), "{refused}");
    // (#701 refused it before its journal was saved; #704 saves the
    // journal and commits nothing of it.)
    assert!(io.manifest_saves.len() >= saves, "{saves}");
    assert!(
        !io.manifest_saves.last().unwrap().contains("\"pending\""),
        "no journal stands"
    );
    engine
        .op(
            &mut io,
            0,
            3,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(3)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(
        c_off(&mut engine, &io),
        "C's revoke made, in memory and on disk"
    );
    // Room for B's identity made with its grant off but a byte short, and
    // for its grant turned on after (a byte less): the change that makes
    // the identity can't be written, so the allow is refused all the same.
    let tight = {
        use fc_swarm_provider::stores::feeds::{FeedChange, Source};
        let mut options = fc_json::JsValue::Object(Vec::new());
        options.set("activate", fc_json::JsValue::Bool(true));
        let mut copy = site_feeds();
        let before = copy.text().unwrap().len();
        FeedChange::CreateAppScopedIdentity {
            key: JsString::from(b),
            options,
            source: Source::Manifest,
        }
        .apply(&mut copy, 1_767_225_600_123)
        .unwrap();
        copy.text().unwrap().len() - before - 1
    };
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(feeds_near_full(tight));
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let token = consent_with(&mut engine, &mut io, b, 1, FEEDS_MANIFEST);
    let saves = io.manifest_saves.len();
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide(&token)),
            ops::Caller::Shell,
        )
        .unwrap();
    let refused = result_of(io.answer_of(2));
    assert!(refused.contains("store_full"), "{refused}");
    // (#701 refused it before its journal was saved; #704 saves the
    // journal and commits nothing of it.)
    assert!(io.manifest_saves.len() >= saves, "{saves}");
    assert!(
        !io.manifest_saves.last().unwrap().contains("\"pending\""),
        "no journal stands"
    );
    // A journal saved by an allow that fit then: B's allow with a small feed
    // store, its commit failing.
    let mut small = moved(Bounds::default());
    small.shared_mut().keeper = Keeper::new(site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let token = consent_with(&mut small, &mut io, b, 1, FEEDS_MANIFEST);
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    small
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide(&token)),
            ops::Caller::Shell,
        )
        .unwrap();
    let failed = result_of(io.answer_of(2));
    assert!(failed.contains("error_typed"), "{failed}");
    let journal = io.manifest_saves.last().unwrap().clone();
    assert!(journal.contains("\"pending\""), "{failed}");
    assert!(journal.contains(r#""identity""#), "{journal}");
    // Reloaded beside the full feed store, B without its identity.
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(full);
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![journal],
        ..Fake::default()
    };
    engine
        .op(
            &mut io,
            0,
            3,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(3)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(
        c_off(&mut engine, &io),
        "C's revoke made, in memory and on disk"
    );
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "B's journal committed: {file}"
    );
    let managed = &file["records"][b]["managed"];
    assert!(managed.is_object(), "B's record kept: {file}");
    // (#701 replayed the reloaded journal's connection and let go of what
    // needed an identity; on #704 a journal read rather than decided by
    // this process widens nothing, so the record lets go of the connection
    // too.)
    for projection in ["connection", "identity", "feedGrant", "autoApprove.feeds"] {
        assert!(managed.get(projection).is_none(), "{projection}: {managed}");
    }
    // B has no identity and no feeds rule; C's entry stands, its grant off.
    let feeds: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
    assert!(feeds["origins"].get(b).is_none(), "no identity made for B");
    assert_eq!(
        feeds["origins"][SITE_BZZ]["feedGranted"],
        serde_json::Value::Bool(false),
        "C's entry, its grant off"
    );
    assert!(
        !engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(b, SwarmFlag::Feeds),
        "no feeds rule for B"
    );
    // The stores go on: another change is made.
    let grant = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            4,
            ops::IDENTITIES,
            Some(&grant),
            ops::Caller::Shell,
        )
        .unwrap();
    let granted = result_of(io.answer_of(4));
    assert!(!granted.contains("error"), "{granted}");
}

/// How a page gives back what the user's revoke of a grant took
/// ([`a_grant_alone_given_back`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GiveBack {
    /// The grant alone.
    Grant,
    /// The rule alone: the grant's take-back, still owed, goes alone and
    /// leaves the rule.
    Rule,
    /// The grant, then its rule.
    GrantThenRule,
    /// The rule, then the grant (the fifteenth look's order).
    RuleThenGrant,
}

/// The fourteenth look's last P1 and the fifteenth's P2, for `capability`'s
/// grant (messaging or storage), with a real permission file: B connected
/// on its own; B's allow of a manifest asking for it journaled, the grant
/// and its rule made, its commit failing; B's second check out. The user
/// revokes the grant, which takes the rule with it, its take-backs waiting
/// behind the check; `with_read`, B's read behind that; then a page gives
/// back what `order` says, each write reported at once; `again`, the user
/// revokes the grant once more. Each give-back clears its own take-back
/// alone, a revoke owes both again: once the check answers, the pair is as
/// the user left it, in memory and in a fresh load.
///
/// On #704 B's check goes out after B's allow (a decide waits for an
/// earlier check of its site), and its start replays and commits B's
/// journal, the saves working again: a page's give-back while B's journal
/// waits would be refused (`busy`, the site unsettled), which #701 took. The
/// user's writes are the loop's (`Grants::write_swarm`, the ledger noted).
fn a_grant_alone_given_back(
    capability: fc_swarm_provider::stores::manifests::Capability,
    with_read: bool,
    order: GiveBack,
    again: bool,
) {
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let (manifest, grant, flag) = match capability {
        Capability::Messaging => (
            MESSAGING_MANIFEST,
            Projection::MessagingGrant,
            SwarmFlag::Messaging,
        ),
        _ => (
            STORAGE_MANIFEST,
            Projection::StorageGrant,
            SwarmFlag::Storage,
        ),
    };
    let case = format!("{capability:?}, read {with_read}, {order:?}, again {again}");
    let dir = tempfile::tempdir().unwrap();
    let mut grants = crate::grants::Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let has = |store: &SwarmStore| match capability {
        Capability::Messaging => store.has_messaging(SITE_BZZ),
        _ => store.has_storage(SITE_BZZ),
    };
    let pair = |engine: &Engine| {
        let store = engine.shared().grants.lock().unwrap();
        (has(&store), store.flag(SITE_BZZ, flag))
    };
    let on_file = || {
        let mut fresh = crate::grants::Grants::new();
        fresh.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        let view = fresh.view::<SwarmStore>(0);
        (has(&view), view.flag(SITE_BZZ, flag))
    };
    write_grants(&mut engine, |store| store.connect(SITE_BZZ, 1).effect);
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let token = consent_with(&mut engine, &mut io, SITE_BZZ, 1, manifest);
    // B's allow: its journal saved, the grant and its rule made, its commit
    // failing.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    io.fail_saves_from = None;
    assert_eq!(pair(&engine), (true, true), "the allow's grant and rule");
    // B's check out: its start replays and commits B's journal.
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    assert!(
        !io.manifest_saves.last().unwrap().contains("\"pending\""),
        "{case}: B's journal committed by the check's start"
    );
    let revoke = |engine: &mut Engine, io: &mut Fake, grants: &mut crate::grants::Grants| {
        let number = loop_change(grants, SITE_BZZ, grant, |store| match capability {
            Capability::Messaging => store.revoke_messaging(SITE_BZZ),
            _ => store.revoke_storage(SITE_BZZ),
        });
        engine
            .grant_changed(io, 0, SITE_BZZ, grant, number, true)
            .unwrap();
    };
    let give_grant = |engine: &mut Engine, io: &mut Fake, grants: &mut crate::grants::Grants| {
        let number = loop_change(grants, SITE_BZZ, grant, |store| match capability {
            Capability::Messaging => store.grant_messaging(SITE_BZZ, 2),
            _ => store.grant_storage(SITE_BZZ, 2),
        });
        engine
            .grant_changed(io, 0, SITE_BZZ, grant, number, false)
            .unwrap();
    };
    let give_rule = |engine: &mut Engine, io: &mut Fake, grants: &mut crate::grants::Grants| {
        let rule = Projection::AutoApprove(capability);
        let number = loop_change(grants, SITE_BZZ, rule, |store| {
            store.set_flag(SITE_BZZ, flag, true)
        });
        engine
            .grant_changed(io, 0, SITE_BZZ, rule, number, false)
            .unwrap();
    };
    // The user revokes the grant, and the rule with it.
    revoke(&mut engine, &mut io, &mut grants);
    assert_eq!(pair(&engine), (false, false), "{case}: both off");
    if with_read {
        engine
            .op(
                &mut io,
                0,
                5,
                ops::MANIFEST,
                Some(&get_params(SITE_BZZ)),
                ops::Caller::Shell,
            )
            .unwrap();
    }
    match order {
        GiveBack::Grant => give_grant(&mut engine, &mut io, &mut grants),
        GiveBack::Rule => give_rule(&mut engine, &mut io, &mut grants),
        GiveBack::GrantThenRule => {
            give_grant(&mut engine, &mut io, &mut grants);
            assert_eq!(pair(&engine), (true, false), "{case}: the grant back");
            give_rule(&mut engine, &mut io, &mut grants);
        }
        GiveBack::RuleThenGrant => {
            give_rule(&mut engine, &mut io, &mut grants);
            assert_eq!(pair(&engine), (false, true), "{case}: the rule back first");
            give_grant(&mut engine, &mut io, &mut grants);
        }
    }
    let mut given = match order {
        GiveBack::Grant => (true, false),
        GiveBack::Rule => (false, true),
        GiveBack::GrantThenRule | GiveBack::RuleThenGrant => (true, true),
    };
    assert_eq!(pair(&engine), given, "{case}: as the user gave them");
    if again {
        revoke(&mut engine, &mut io, &mut grants);
        given = (false, false);
    }
    // The check answers, the same manifest.
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(manifest).as_bytes()),
    })
    .to_string();
    answer_fetches(&mut engine, &mut io, 0, &reply, fetch - 1);
    engine.tick(&mut io, 120_000).unwrap();
    let _ = io.answer_of(3);
    if with_read {
        let _ = io.answer_of(5);
    }
    assert!(engine.detaches.is_empty(), "{case}: every detach ran");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "{case}: no journal stands: {file}"
    );
    assert_eq!(
        pair(&engine),
        given,
        "{case}: in memory once the check answered"
    );
    assert_eq!(on_file(), given, "{case}: in a fresh load");
}

/// The fourteenth look's last P1 and the fifteenth's P2: the messaging and
/// the storage grant, with and without a read between; the grant given back
/// alone, the rule alone, the grant then its rule, the rule first; and with
/// both given back, a revoke once more.
#[test]
fn a_grant_given_back_alone_doesnt_bring_back_its_rule() {
    use fc_swarm_provider::stores::manifests::Capability;
    for capability in [Capability::Messaging, Capability::Storage] {
        for with_read in [false, true] {
            a_grant_alone_given_back(capability, with_read, GiveBack::Grant, false);
            a_grant_alone_given_back(capability, with_read, GiveBack::Rule, false);
            for order in [GiveBack::GrantThenRule, GiveBack::RuleThenGrant] {
                for again in [false, true] {
                    a_grant_alone_given_back(capability, with_read, order, again);
                }
            }
        }
    }
}

/// The fifteenth look's P1, for `capability`'s grant, with a real
/// permission file: B connected and given the grant on its own, its rule
/// off. B's allow of a manifest asking for it manages only the rule (the
/// connection and the grant are the user's): its journal holds just the
/// rule's operation, the rule made, the commit failing. The user then
/// revokes the grant, which takes the rule with it, and that narrowing's
/// detach replays the journal, which makes the rule again with the grant
/// gone: the rule's take-back is owed apart and made. Both stay off once
/// the queue drains, in memory and in a fresh load; then a page gives the
/// grant back alone, and the rule stays off. On #704 the replay doesn't
/// make the rule (the ledger admits it only before the revoke), the user's
/// writes are the loop's, and in `again` B's check goes out after the
/// allow, its start committing the journal.
fn a_rule_only_journal_after_a_revoke(
    capability: fc_swarm_provider::stores::manifests::Capability,
    again: bool,
) {
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let (manifest, grant, flag, rule_key) = match capability {
        Capability::Messaging => (
            MESSAGING_MANIFEST,
            Projection::MessagingGrant,
            SwarmFlag::Messaging,
            "autoApprove.messaging",
        ),
        _ => (
            STORAGE_MANIFEST,
            Projection::StorageGrant,
            SwarmFlag::Storage,
            "autoApprove.storage",
        ),
    };
    let dir = tempfile::tempdir().unwrap();
    let mut grants = crate::grants::Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let has = |store: &SwarmStore| match capability {
        Capability::Messaging => store.has_messaging(SITE_BZZ),
        _ => store.has_storage(SITE_BZZ),
    };
    let pair = |engine: &Engine| {
        let store = engine.shared().grants.lock().unwrap();
        (has(&store), store.flag(SITE_BZZ, flag))
    };
    let on_file = || {
        let mut fresh = crate::grants::Grants::new();
        fresh.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        let view = fresh.view::<SwarmStore>(0);
        (has(&view), view.flag(SITE_BZZ, flag))
    };
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    // B connected and given the grant on its own, its report detaching
    // nothing (no record yet).
    write_grants(&mut engine, |store| store.connect(SITE_BZZ, 1).effect);
    write_grants(&mut engine, |store| match capability {
        Capability::Messaging => store.grant_messaging(SITE_BZZ, 1).effect,
        _ => store.grant_storage(SITE_BZZ, 1).effect,
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, grant, 0, false)
        .unwrap();
    engine.tick(&mut io, 0).unwrap();
    assert!(engine.detaches.is_empty(), "the grant's report ran");
    assert_eq!(pair(&engine), (true, false), "the grant, its rule off");
    let token = consent_with(&mut engine, &mut io, SITE_BZZ, 1, manifest);
    // B's allow: its journal saved with just the rule, the rule made, the
    // commit failing.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(4)).contains("error_typed"));
    io.fail_saves_from = None;
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert_eq!(
        file["pending"]["operations"],
        serde_json::json!([{ "projection": rule_key, "enabled": true }]),
        "{capability:?}: the journal holds just the rule: {file}"
    );
    assert_eq!(pair(&engine), (true, true), "{capability:?}: the rule made");
    // `again`: B's check out after the allow (#704 makes a decide wait for
    // an earlier check of its site; #701 sent it before, the journal pending
    // behind it): its start replays and commits the journal.
    let checked = last_call(&io);
    if again {
        engine
            .op(
                &mut io,
                0,
                6,
                ops::MANIFEST,
                Some(&check_params()),
                ops::Caller::Shell,
            )
            .unwrap();
    }
    // The user revokes the grant, and the rule with it; its detach replays
    // the journal. `again` (the sixteenth look's extra case), the detach
    // waits behind B's check while the user gives back both, then revokes
    // once more: the folded narrowing owes the rule again, which the
    // rule-only replay would otherwise leave on.
    // The user's writes are the loop's (`Grants::write_swarm`, the ledger
    // noted).
    let revoke = |engine: &mut Engine, io: &mut Fake, grants: &mut crate::grants::Grants| {
        let number = loop_change(grants, SITE_BZZ, grant, |store| match capability {
            Capability::Messaging => store.revoke_messaging(SITE_BZZ),
            _ => store.revoke_storage(SITE_BZZ),
        });
        engine
            .grant_changed(io, 0, SITE_BZZ, grant, number, true)
            .unwrap();
    };
    revoke(&mut engine, &mut io, &mut grants);
    if again {
        assert_eq!(engine.detaches.len(), 1, "{capability:?}: behind the check");
        let number = loop_change(&mut grants, SITE_BZZ, grant, |store| match capability {
            Capability::Messaging => store.grant_messaging(SITE_BZZ, 2),
            _ => store.grant_storage(SITE_BZZ, 2),
        });
        engine
            .grant_changed(&mut io, 0, SITE_BZZ, grant, number, false)
            .unwrap();
        let number = loop_change(
            &mut grants,
            SITE_BZZ,
            Projection::AutoApprove(capability),
            |store| store.set_flag(SITE_BZZ, flag, true),
        );
        engine
            .grant_changed(
                &mut io,
                0,
                SITE_BZZ,
                Projection::AutoApprove(capability),
                number,
                false,
            )
            .unwrap();
        revoke(&mut engine, &mut io, &mut grants);
        let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
        answer_fetches(&mut engine, &mut io, 0, &missing, checked);
        let _ = io.answer_of(6);
    }
    engine.tick(&mut io, 120_000).unwrap();
    assert!(
        engine.detaches.is_empty(),
        "{capability:?}: the queue drained"
    );
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "{capability:?}: the journal committed: {file}"
    );
    assert_eq!(
        pair(&engine),
        (false, false),
        "{capability:?}: both off in memory"
    );
    assert_eq!(
        on_file(),
        (false, false),
        "{capability:?}: both off in a fresh load"
    );
    // A page gives the grant back alone: the rule stays off.
    let number = loop_change(&mut grants, SITE_BZZ, grant, |store| match capability {
        Capability::Messaging => store.grant_messaging(SITE_BZZ, 2),
        _ => store.grant_storage(SITE_BZZ, 2),
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, grant, number, false)
        .unwrap();
    engine.tick(&mut io, 240_000).unwrap();
    assert!(
        engine.detaches.is_empty(),
        "{capability:?}: the grant's detach ran"
    );
    assert_eq!(
        pair(&engine),
        (true, false),
        "{capability:?}: the grant alone, in memory"
    );
    assert_eq!(
        on_file(),
        (true, false),
        "{capability:?}: the grant alone, in a fresh load"
    );
}

/// The fifteenth look's P1: the messaging and the storage grant.
#[test]
fn a_rule_only_journal_doesnt_survive_a_revoke() {
    use fc_swarm_provider::stores::manifests::Capability;
    for capability in [Capability::Messaging, Capability::Storage] {
        for again in [false, true] {
            a_rule_only_journal_after_a_revoke(capability, again);
        }
    }
}

/// The fourteenth look's feed-bound P1. A revoke takes a byte more than the
/// grant it turns off; at the feed store's bound it is never refused (#701
/// wrote it compact; #704 writes it into the room kept for revokes). B
/// (`SITE_BZZ`, its connection and rule managed) and A both granted, the
/// store a byte below its bound: B's Disconnect fails its feed writes (#701
/// left its journal; on #704 its revoke stands in memory, nothing pending);
/// the loop's revoke of A takes the last byte at once; A's detach settles
/// what is left. Both revokes stand, in memory and in a reload, the journal commits,
/// and a third site's Disconnect goes through. And a loop disconnect of a
/// site in a store already at its bound, no journal pending.
#[test]
fn a_feed_revoke_is_written_at_the_stores_bound() {
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::feeds::{FeedStore, MAX_HELD_BYTES};
    use fc_swarm_provider::stores::manifests::Projection;
    let a = "https://b.example";
    let granted = |engine: &mut Engine, io: &Fake, site: &str| {
        let site = JsString::from(site);
        let text = io.feed_texts.last().unwrap();
        // Within what the store holds: #704 writes a revoke past the
        // bound into the room kept for revokes (#701 wrote it compact).
        assert!(text.len() <= MAX_HELD_BYTES, "the file within its room");
        let reloaded = FeedStore::load(Some(text.as_bytes()), 0, |_| false).store;
        assert!(
            reloaded.origin_entry(&site).is_some(),
            "the file loads, its entry kept"
        );
        (
            engine.shared_mut().keeper.store().has_feed_grant(&site),
            reloaded.has_feed_grant(&site),
        )
    };
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(padded(two_sites_feeds(), 1));
    {
        let shared = engine.shared();
        let mut store = shared.grants.lock().unwrap();
        let _ = store.connect(SITE_BZZ, 1);
        let _ = store.connect(a, 1);
    }
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#
        )],
        ..Fake::default()
    };
    // B's Disconnect: its journal saved, its feed writes failing (on #704
    // a single failed write is tried again within the op).
    io.fail_feeds = true;
    let disconnect =
        |site: &str| format!(r#"{{"op":"disconnect","origin":{{"string":"{site}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&disconnect(SITE_BZZ)),
            ops::Caller::Shell,
        )
        .unwrap();
    let answered = result_of(io.answer_of(1));
    io.fail_feeds = false;
    assert!(answered.contains("error_typed"), "{answered}");
    // (#701 left B's journal pending, B still granted; on #704 the
    // disconnect's revoke stands in memory, its write settled later, and no
    // journal is left.)
    assert!(
        !engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&JsString::from(SITE_BZZ)),
        "B's revoke stands in memory"
    );
    // The loop revokes A: its take-back takes the last byte at once, and
    // A's detach settles B's journal.
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(a);
    engine
        .grant_changed(&mut io, 0, a, Projection::Connection, 0, true)
        .unwrap();
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "A's detach ran");
    assert_eq!(granted(&mut engine, &io, a), (false, false), "A revoked");
    assert_eq!(
        granted(&mut engine, &io, SITE_BZZ),
        (false, false),
        "B revoked"
    );
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "B's journal committed: {file}"
    );
    // A third site's Disconnect, no feed record: it goes through.
    engine
        .op(
            &mut io,
            120_000,
            2,
            ops::MANIFEST,
            Some(&disconnect(
                "bzz://7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c",
            )),
            ops::Caller::Shell,
        )
        .unwrap();
    let answered = result_of(io.answer_of(2));
    assert!(!answered.contains("error"), "{answered}");
    // A loop disconnect of a site in a store already at its bound.
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(feeds_near_full(0));
    let _ = engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .connect(SITE_BZZ, 1);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "the detach ran");
    assert_eq!(
        granted(&mut engine, &io, SITE_BZZ),
        (false, false),
        "revoked at the bound"
    );
    // The same, the take-back's write failing once: the revoke stands in
    // memory, and the settlement before the detach writes the same store
    // (#701 compact; #704 as it writes it, in the room kept for revokes).
    let mut engine = moved(Bounds::default());
    engine.shared_mut().keeper = Keeper::new(feeds_near_full(0));
    let _ = engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .connect(SITE_BZZ, 1);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    io.fail_next_feeds = 1;
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection, 0, true)
        .unwrap();
    engine.tick(&mut io, 120_000).unwrap();
    assert_eq!(io.fail_next_feeds, 0, "the take-back's first write failed");
    assert!(engine.detaches.is_empty(), "the detach ran");
    let settled = io.feed_texts.last().unwrap();
    assert!(
        *settled == engine.shared_mut().keeper.store().text().unwrap(),
        "the settlement wrote the store as memory holds it"
    );
    assert_eq!(
        granted(&mut engine, &io, SITE_BZZ),
        (false, false),
        "revoked at the bound, settled"
    );
}

/// The fourteenth look's prune P1, at the feed store's bound: B's record
/// owns its connection, its feed grant and its feeds rule; the store is at
/// its bound. B's check finds no manifest: the prune's feed revoke is
/// written compact, the record goes and every grant it owned is taken
/// back, in memory and in a fresh load.
#[test]
fn a_prune_at_the_feed_stores_bound_takes_its_grants_back() {
    use fc_approval::stores::StoreKind;
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::feeds::FeedStore;
    let dir = tempfile::tempdir().unwrap();
    let mut grants = crate::grants::Grants::new();
    grants.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    shared.keeper = Keeper::new(feeds_near_full(0));
    let mut engine = Engine::new(Bounds::default(), shared, true);
    write_grants(&mut engine, |store| store.connect(SITE_BZZ, 1).effect);
    write_grants(&mut engine, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Feeds, true).effect
    });
    let record = r#"{"managed":{"connection":["feeds"],"feedGrant":["feeds"],"autoApprove.feeds":["feeds"]},"acknowledged":{"feeds":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{record}}}}}"#
        )],
        ..Fake::default()
    };
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    let (first, _, _) = io.last();
    engine.response(&mut io, 0, first, Ok(&missing)).unwrap();
    let (second, _, _) = io.last();
    engine.response(&mut io, 0, second, Ok(&missing)).unwrap();
    let pruned = result_of(io.answer_of(1));
    assert!(
        pruned.contains(r#"["pruned",{"boolean":true}]"#),
        "{pruned}"
    );
    assert!(saved_record(&io, SITE_BZZ).is_none(), "the record gone");
    let site = JsString::from(SITE_BZZ);
    let reloaded =
        FeedStore::load(Some(io.feed_texts.last().unwrap().as_bytes()), 0, |_| false).store;
    assert!(
        reloaded.origin_entry(&site).is_some(),
        "the file loads, its entry kept"
    );
    assert!(
        !engine.shared_mut().keeper.store().has_feed_grant(&site)
            && !reloaded.has_feed_grant(&site),
        "the feed grant taken back"
    );
    let mut fresh = crate::grants::Grants::new();
    fresh.configure(dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
    assert!(
        !connected(&mut engine) && fresh.view::<SwarmStore>(0).entry(SITE_BZZ).is_none(),
        "the connection taken back, in memory and in a fresh load"
    );
}

// --- the sixteenth look -----------------------------------------------------

/// An engine over a real permission file in `dir` and `feeds`, whose
/// event-loop side is the returned [`crate::grants::Grants`]: the loop's
/// changes made there are numbered as the event loop numbers them, and the
/// engine's take-backs read those numbers (D17).
fn engine_and_loop(
    dir: &std::path::Path,
    feeds: fc_swarm_provider::stores::feeds::FeedStore,
) -> (Engine, crate::grants::Grants) {
    use fc_approval::stores::StoreKind;
    let mut grants = crate::grants::Grants::new();
    grants.configure(dir.to_path_buf(), vec![StoreKind::Swarm], 0);
    let file = grants.swarm_file().unwrap();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    shared.connects = file.connects.clone();
    // The ledger and the owed revokes the loop's `Grants` shares (D17), as
    // the vault hands them to the thread.
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared.grants_writer = Some(Box::new(FileWriter(file)));
    shared.keeper = Keeper::new(feeds);
    (Engine::new(Bounds::default(), shared, true), grants)
}

/// The swarm thread's first load of the manifest store at its start: the
/// file read, a journal it holds published as standing (the ledger told),
/// nothing replayed yet, its replay planned (`swarm/thread.rs`'s load,
/// [`Shared::manifests_read`], [`Shared::publish_stores`], then
/// [`Engine::begin`]).
fn started(engine: &mut Engine, io: &mut Fake) {
    let file = io.read_manifests();
    let shared = engine.shared_mut();
    shared
        .manifests
        .load(&file, || {
            fc_swarm_provider::stores::manifests::FileRead::Missing
        })
        .unwrap();
    shared.manifests_read();
    shared.publish_stores();
    // What waits planned, as the thread's start plans it (D17).
    engine.begin(io, 0);
}

/// A user's change of `site`'s `projection` on the loop, numbered as the
/// event loop numbers a change it reports, and acknowledged: its report's
/// number.
fn loop_change(
    grants: &mut crate::grants::Grants,
    site: &str,
    projection: fc_swarm_provider::stores::manifests::Projection,
    change: impl Fn(&mut SwarmStore) -> Applied<bool>,
) -> u64 {
    let (number, refused) = loop_change_answered(grants, site, projection, change);
    assert!(
        !refused,
        "{site}'s change acknowledged: no journal of it stands"
    );
    number
}

/// [`loop_change`], and whether the loop refused it (D17): a widening of a
/// site that is unsettled (its manifest journal waits) changes nothing. A
/// narrowing is never refused. The change is tried on a copy first, as
/// the loop knows from its request whether it widens or narrows.
fn loop_change_answered(
    grants: &mut crate::grants::Grants,
    site: &str,
    projection: fc_swarm_provider::stores::manifests::Projection,
    change: impl Fn(&mut SwarmStore) -> Applied<bool>,
) -> (u64, bool) {
    use crate::grants::{Narrowing, Reach, WriteFailure};
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let mut probe = grants.view::<SwarmStore>(0).into_owned();
    let narrows = change(&mut probe).effect == GrantEffect::Narrowing;
    let narrowing = match projection {
        Projection::Connection => Narrowing::All,
        Projection::MessagingGrant => Narrowing::Of(&[
            Projection::MessagingGrant,
            Projection::AutoApprove(Capability::Messaging),
        ]),
        Projection::StorageGrant => Narrowing::Of(&[
            Projection::StorageGrant,
            Projection::AutoApprove(Capability::Storage),
        ]),
        Projection::AutoApprove(Capability::Publish) => {
            Narrowing::Of(&[Projection::AutoApprove(Capability::Publish)])
        }
        Projection::AutoApprove(Capability::Feeds) => {
            Narrowing::Of(&[Projection::AutoApprove(Capability::Feeds)])
        }
        Projection::AutoApprove(Capability::Signing) => {
            Narrowing::Of(&[Projection::AutoApprove(Capability::Signing)])
        }
        Projection::AutoApprove(Capability::Messaging) => {
            Narrowing::Of(&[Projection::AutoApprove(Capability::Messaging)])
        }
        Projection::AutoApprove(Capability::Storage) => {
            Narrowing::Of(&[Projection::AutoApprove(Capability::Storage)])
        }
        Projection::FeedGrant | Projection::Identity => Narrowing::None,
    };
    let reach = if narrows {
        Reach::Narrows(narrowing)
    } else {
        Reach::Widens(Some(projection))
    };
    let written = grants.write_swarm(site, reach, true, change);
    let refused = matches!(written, Err(WriteFailure::Unsettled(_)));
    if !refused {
        written.unwrap();
    }
    (grants.swarm_connected(), refused)
}

/// The last call sent so far.
fn last_call(io: &Fake) -> u64 {
    io.sent.iter().map(|(id, _, _, _)| *id).max().unwrap_or(0)
}

/// The first manifest fetch sent after call `after` answered `reply`, then
/// each one that answer leads to (sent after it), in turn.
fn answer_fetches(engine: &mut Engine, io: &mut Fake, now: Ms, reply: &str, after: u64) {
    let fetch_after = |io: &Fake, after: u64| {
        io.sent
            .iter()
            .filter(|(id, method, _, _)| *id > after && *method == "shell.swarm_manifest")
            .map(|(id, _, _, _)| *id)
            .min()
    };
    let mut next = fetch_after(io, after);
    for _ in 0..4 {
        let Some(call) = next else {
            return;
        };
        let before = last_call(io);
        engine.response(io, now, call, Ok(reply)).unwrap();
        next = fetch_after(io, before);
    }
}

/// `site`'s grant and rule of `capability` (messaging or storage) in
/// `store`.
fn pair_in(
    store: &SwarmStore,
    site: &str,
    capability: fc_swarm_provider::stores::manifests::Capability,
) -> (bool, bool) {
    use fc_swarm_provider::stores::manifests::Capability;
    match capability {
        Capability::Messaging => (
            store.has_messaging(site),
            store.flag(site, SwarmFlag::Messaging),
        ),
        _ => (
            store.has_storage(site),
            store.flag(site, SwarmFlag::Storage),
        ),
    }
}

/// The same in a fresh load of the permission file in `dir`.
fn pair_on_file(
    dir: &std::path::Path,
    site: &str,
    capability: fc_swarm_provider::stores::manifests::Capability,
) -> (bool, bool) {
    use fc_approval::stores::StoreKind;
    let mut fresh = crate::grants::Grants::new();
    fresh.configure(dir.to_path_buf(), vec![StoreKind::Swarm], 0);
    pair_in(&fresh.view::<SwarmStore>(0), site, capability)
}

/// The sixteenth look's first P2, and the fifteenth's ordering point. B
/// connected and given `capability`'s grant, its rule off. The user revokes
/// the grant on the loop (the rule with it), then gives the rule ("Always
/// allow"), each numbered as the loop numbers them. Without a check, both
/// are written before the revoke's report comes; `behind_check`, the
/// revoke's narrowing waits behind B's check and the rule is written after
/// its report but before the rule's own, when the check answers and the
/// narrowing's detach runs. Its take-backs leave the rule the user gave
/// after it: (off, on) before and after the rule's report, in memory and on
/// disk; then the grant given back, (on, on).
fn an_older_report_and_a_newer_rule(
    capability: fc_swarm_provider::stores::manifests::Capability,
    behind_check: bool,
) {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let (grant, flag) = match capability {
        Capability::Messaging => (Projection::MessagingGrant, SwarmFlag::Messaging),
        _ => (Projection::StorageGrant, SwarmFlag::Storage),
    };
    let rule = Projection::AutoApprove(capability);
    let case = format!("{capability:?}, behind a check {behind_check}");
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    let pair = |engine: &Engine| {
        pair_in(
            &engine.shared().grants.lock().unwrap(),
            SITE_BZZ,
            capability,
        )
    };
    let give = |store: &mut SwarmStore| match capability {
        Capability::Messaging => store.grant_messaging(SITE_BZZ, 1),
        _ => store.grant_storage(SITE_BZZ, 1),
    };
    let take = |store: &mut SwarmStore| match capability {
        Capability::Messaging => store.revoke_messaging(SITE_BZZ),
        _ => store.revoke_storage(SITE_BZZ),
    };
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let given = loop_change(&mut grants, SITE_BZZ, grant, give);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, grant, given, false)
        .unwrap();
    engine.tick(&mut io, 0).unwrap();
    assert!(engine.detaches.is_empty(), "{case}: the grant's report ran");
    assert_eq!(
        pair(&engine),
        (true, false),
        "{case}: the grant, its rule off"
    );
    let checked = last_call(&io);
    if behind_check {
        engine
            .op(
                &mut io,
                0,
                3,
                ops::MANIFEST,
                Some(&check_params()),
                ops::Caller::Shell,
            )
            .unwrap();
    }
    // The user revokes the grant, the rule with it.
    let revoked = loop_change(&mut grants, SITE_BZZ, grant, take);
    let always = |grants: &mut crate::grants::Grants| {
        loop_change(grants, SITE_BZZ, rule, |store| {
            store.set_flag(SITE_BZZ, flag, true)
        })
    };
    let mut ruled = None;
    if !behind_check {
        // "Always allow", written before the revoke's report comes.
        ruled = Some(always(&mut grants));
    }
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, grant, revoked, true)
        .unwrap();
    if behind_check {
        assert_eq!(engine.detaches.len(), 1, "{case}: behind the check");
        // "Always allow", its report still to come; the check answers and
        // the revoke's detach runs, its take-backs made again.
        ruled = Some(always(&mut grants));
        let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
        answer_fetches(&mut engine, &mut io, 0, &missing, checked);
        let _ = io.answer_of(3);
    }
    engine.tick(&mut io, 120_000).unwrap();
    assert!(
        engine.detaches.is_empty(),
        "{case}: the revoke's detach ran"
    );
    assert_eq!(
        pair(&engine),
        (false, true),
        "{case}: the newer rule, in memory"
    );
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, capability),
        (false, true),
        "{case}: the newer rule, on disk"
    );
    // The rule's report.
    engine
        .grant_changed(&mut io, 120_000, SITE_BZZ, rule, ruled.unwrap(), false)
        .unwrap();
    engine.tick(&mut io, 240_000).unwrap();
    assert!(engine.detaches.is_empty(), "{case}: the rule's detach ran");
    assert_eq!(
        pair(&engine),
        (false, true),
        "{case}: after its report, in memory"
    );
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, capability),
        (false, true),
        "{case}: after its report, on disk"
    );
    // The grant given back.
    let back = loop_change(&mut grants, SITE_BZZ, grant, give);
    engine
        .grant_changed(&mut io, 240_000, SITE_BZZ, grant, back, false)
        .unwrap();
    engine.tick(&mut io, 360_000).unwrap();
    assert_eq!(pair(&engine), (true, true), "{case}: both, in memory");
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, capability),
        (true, true),
        "{case}: both, on disk"
    );
}

/// The sixteenth look's first P2 (no journal, both writes before the first
/// report) and the fifteenth's ordering point (a narrowing's take-backs
/// made again between a loop write and its report): messaging and storage.
#[test]
fn an_older_revoke_report_leaves_a_newer_rule() {
    use fc_swarm_provider::stores::manifests::Capability;
    for capability in [Capability::Messaging, Capability::Storage] {
        for behind_check in [false, true] {
            an_older_report_and_a_newer_rule(capability, behind_check);
        }
    }
}

/// A site key of the padding sites.
fn nth_site(i: usize) -> String {
    format!("bzz://{i:064x}")
}

/// `others` sites connected besides `SITE_BZZ` (connected too), in one
/// loop write.
fn connect_many(grants: &mut crate::grants::Grants, others: usize) {
    grants
        .write::<SwarmStore, _>(|store| {
            for i in 0..others {
                let _ = store.connect(&nth_site(i), 1);
            }
            let _ = store.connect(SITE_BZZ, 1);
            Applied {
                value: (),
                effect: GrantEffect::Widening,
            }
        })
        .unwrap();
}

/// A new site's allow journaled with its commit failing, on a store with
/// room: the manifest file's text, its journal pending.
fn journal_of(
    site: &str,
    manifest: &str,
    prepare: impl FnOnce(&mut crate::grants::Grants),
) -> String {
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    prepare(&mut grants);
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let token = consent_with(&mut engine, &mut io, site, 1, manifest);
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{site}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(io.answer_of(2)).contains("error_typed"));
    let text = io.manifest_saves.last().unwrap().clone();
    assert!(text.contains("\"pending\""), "{text}");
    text
}

/// The sixteenth look's second P2, at the permission file's 4,096 sites
/// (`SITE_BZZ`, granted feeds, among them). A new site's allow of a
/// messaging manifest, whose connection can't fit, is refused
/// (`store_full`), nothing of it committed or left pending (#701 refused it
/// before its journal was saved). And a journal already saved (one that
/// fit when admitted, its site's place since taken) doesn't hold back
/// `SITE_BZZ`'s feed revoke: the replay lets go of the connection it can't
/// make, the journal commits, the revoke reaches disk, and a get and a
/// disconnect then go through.
#[test]
fn a_full_permission_store_doesnt_block_a_feed_revoke() {
    use fc_approval::stores::MAX_KEYS;
    let n = "bzz://7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c";
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let feed_granted = |io: &Fake| {
        let file: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
        file["origins"][SITE_BZZ]["feedGranted"] == true
    };
    // Admission: refused before the journal.
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    connect_many(&mut grants, MAX_KEYS - 1);
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let token = consent_with(&mut engine, &mut io, n, 1, MESSAGING_MANIFEST);
    let saves = io.manifest_saves.len();
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{n}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    let refused = result_of(io.answer_of(2));
    assert!(
        refused.contains("store_full")
            && refused.contains(fc_swarm_provider::ops::manifest::GRANTS_FULL_MESSAGE),
        "{refused}"
    );
    // (#701 refused it before its journal was saved; #704 saves the
    // journal, finds the grants full, and commits nothing of it.)
    assert!(io.manifest_saves.len() >= saves, "{saves}");
    assert!(
        !io.manifest_saves.last().unwrap().contains("\"pending\""),
        "no journal stands"
    );
    assert!(
        engine.shared().grants.lock().unwrap().entry(n).is_none(),
        "nothing granted"
    );
    engine
        .op(
            &mut io,
            0,
            3,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(3)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(!feed_granted(&io), "the revoke on disk");
    // A journal already saved, its connection no longer fitting.
    let journal = journal_of(n, MESSAGING_MANIFEST, |_| {});
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    connect_many(&mut grants, MAX_KEYS - 1);
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![journal],
        ..Fake::default()
    };
    engine
        .op(
            &mut io,
            0,
            3,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(3)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(!feed_granted(&io), "the revoke on disk");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "the journal committed: {file}"
    );
    assert!(
        file["records"][n]["managed"]
            .as_object()
            .is_none_or(serde_json::Map::is_empty),
        "the record lets go of what it couldn't make: {file}"
    );
    assert!(
        engine.shared().grants.lock().unwrap().entry(n).is_none(),
        "no connection made"
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&get_params(n)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        !result_of(io.answer_of(4)).contains("error"),
        "a get goes through"
    );
    let disconnect = format!(
        r#"{{"op":"disconnect","origin":{{"string":"{}"}}}}"#,
        nth_site(0)
    );
    engine
        .op(
            &mut io,
            0,
            5,
            ops::MANIFEST,
            Some(&disconnect),
            ops::Caller::Shell,
        )
        .unwrap();
    let answered = result_of(io.answer_of(5));
    assert!(
        !answered.contains("error"),
        "a disconnect goes through: {answered}"
    );
    assert!(
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .entry(&nth_site(0))
            .is_none()
    );
}

/// The padding site of [`padded_permissions`].
const PADDING_SITE: &str = "bzz://e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0";

/// Messaging and storage, for the mixed journal.
const CHAT_DRIVE_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Chat","description":"Chat and files on Swarm","capabilities":{"swarm":{"messaging":{"why":"To chat"},"storage":{"why":"To keep your files"}}}}"#;

/// The permission file of the sixteenth look's P1, written to `dir`, in
/// bytes once B's messaging is revoked: B's entry as an earlier writer left
/// it (its rules without `storage`), connected with the messaging grant and
/// its rule off; a padding site sized so that, B's messaging revoked, the
/// file is `L + 1 - g - r` bytes, `g` and `r` what B's storage grant and
/// its rule then add. A journal of `[messaging rule, storage grant,
/// storage rule]` then fits exactly with the messaging rule made (a byte
/// back), leaving no byte for its take-back; and, the messaging rule not
/// made, its last enable doesn't fit.
fn padded_permissions(dir: &std::path::Path) -> usize {
    use fc_approval::stores::MAX_FILE_BYTES;
    let pad = PADDING_SITE;
    let file = |padding: usize| {
        serde_json::json!({
            SITE_BZZ: {
                "origin": SITE_BZZ,
                "connectedAt": 1_767_225_600_123_u64,
                "lastUsed": 1_767_225_600_123_u64,
                "autoApprove": { "publish": false, "feeds": false, "signing": false, "messaging": false },
                "messaging": { "grantedAt": 1_767_225_600_123_u64 },
            },
            pad: { "pad": "x".repeat(padding) },
        })
        .to_string()
    };
    let revoked = |text: &str| {
        let mut store = SwarmStore::load(text.as_bytes()).unwrap();
        let _ = store.revoke_messaging(SITE_BZZ);
        store
    };
    let mut store = revoked(&file(0));
    let empty = store.text().unwrap().len();
    let _ = store.grant_storage(SITE_BZZ, 1_767_225_600_123);
    let g = store.text().unwrap().len() - empty;
    let _ = store.set_flag(SITE_BZZ, SwarmFlag::Storage, true);
    let r = store.text().unwrap().len() - empty - g;
    assert!(r > 1, "the storage rule is a new member: {r}");
    let target = MAX_FILE_BYTES + 1 - g - r;
    let text = file(target - empty);
    assert_eq!(revoked(&text).text().unwrap().len(), target);
    let store = SwarmStore::load(text.as_bytes()).unwrap();
    std::fs::write(dir.join("swarm-permissions.json"), store.text().unwrap()).unwrap();
    target
}

/// The sixteenth look's P1, at the permission file's bound
/// ([`padded_permissions`]). B's allow of a messaging-and-storage manifest
/// journals the messaging rule, the storage grant and the storage rule (the
/// connection and the messaging grant being B's own). Admitted on that
/// file, it is refused (`store_full`), nothing of it left pending (#701
/// refused it before its journal was saved): the storage rule can't fit.
/// Saved already (on a file with room), the journal is replayed by
/// the detach of the user's messaging revoke: the messaging rule, which
/// that revoke still takes back, isn't made, so its take-back needs no
/// room; the storage rule, which can't fit, is let go of; the journal
/// commits. Messaging is (off, off) after the revoke, in memory and on
/// disk, then (on, off) once room is made and the grant alone given back.
#[test]
fn a_take_back_owed_needs_no_room_at_the_permission_bound() {
    use fc_approval::stores::MAX_FILE_BYTES;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let file_len = |dir: &std::path::Path| {
        std::fs::metadata(dir.join("swarm-permissions.json"))
            .unwrap()
            .len() as usize
    };
    // Admission, on the padded file: refused before the journal.
    let dir = tempfile::tempdir().unwrap();
    padded_permissions(dir.path());
    let (mut engine, _grants) = engine_and_loop(dir.path(), site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let token = consent_with(&mut engine, &mut io, SITE_BZZ, 1, CHAT_DRIVE_MANIFEST);
    let saves = io.manifest_saves.len();
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide),
            ops::Caller::Shell,
        )
        .unwrap();
    let refused = result_of(io.answer_of(2));
    assert!(refused.contains("store_full"), "{refused}");
    // (#701 refused it before its journal was saved; #704 saves the
    // journal, finds the grants full, and commits nothing of it.)
    assert!(io.manifest_saves.len() >= saves, "{saves}");
    assert!(
        !io.manifest_saves.last().unwrap().contains("\"pending\""),
        "no journal stands"
    );
    // A journal saved already, on a file with room.
    let journal = journal_of(SITE_BZZ, CHAT_DRIVE_MANIFEST, |grants| {
        grants.connect_swarm(SITE_BZZ, 1).unwrap();
        grants
            .write::<SwarmStore, _>(|store| store.grant_messaging(SITE_BZZ, 1))
            .unwrap();
    });
    let doc: serde_json::Value = serde_json::from_str(&journal).unwrap();
    assert_eq!(
        doc["pending"]["operations"],
        serde_json::json!([
            { "projection": "autoApprove.messaging", "enabled": true },
            { "projection": "storageGrant", "enabled": true },
            { "projection": "autoApprove.storage", "enabled": true },
        ]),
        "{journal}"
    );
    let dir = tempfile::tempdir().unwrap();
    let target = padded_permissions(dir.path());
    let (mut engine, _grants) = engine_and_loop(dir.path(), site_feeds());
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: vec![journal],
        ..Fake::default()
    };
    let pair = |engine: &Engine, capability| {
        pair_in(
            &engine.shared().grants.lock().unwrap(),
            SITE_BZZ,
            capability,
        )
    };
    // The user revokes messaging, as the loop writes it.
    write_grants(&mut engine, |store| store.revoke_messaging(SITE_BZZ).effect);
    assert_eq!(file_len(dir.path()), target, "the revoke written");
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::MessagingGrant, 0, true)
        .unwrap();
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "the revoke's detach ran");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "the journal committed: {file}"
    );
    let managed = &file["records"][SITE_BZZ]["managed"];
    assert!(managed.get("autoApprove.storage").is_none(), "{managed}");
    assert_eq!(
        pair(&engine, Capability::Messaging),
        (false, false),
        "messaging off, in memory"
    );
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, Capability::Messaging),
        (false, false),
        "messaging off, on disk"
    );
    // (#701 replayed the file's journal, making the storage grant and
    // letting go of the rule that couldn't fit; on #704 a journal read
    // rather than decided by this process widens nothing, so neither is
    // made, and no take-back needs room.)
    assert_eq!(
        pair(&engine, Capability::Storage),
        (false, false),
        "nothing of the read journal's widening made"
    );
    assert!(file_len(dir.path()) <= MAX_FILE_BYTES);
    // Room made (the padding site disconnected), and the grant alone
    // given back.
    write_grants(&mut engine, |store| store.revoke(PADDING_SITE).effect);
    write_grants(&mut engine, |store| {
        store.grant_messaging(SITE_BZZ, 2).effect
    });
    engine
        .grant_changed(
            &mut io,
            120_000,
            SITE_BZZ,
            Projection::MessagingGrant,
            0,
            false,
        )
        .unwrap();
    engine.tick(&mut io, 240_000).unwrap();
    assert_eq!(pair(&engine, Capability::Messaging), (true, false));
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, Capability::Messaging),
        (true, false)
    );
}

// --- the seventeenth look ---------------------------------------------------

/// The Swarm grants' writer as the thread's, failing its next `fail` writes
/// with `text` (nothing changed, in memory either), and, where `slip` is
/// armed, making that change first, as the event loop's write coming in
/// between a transaction's preflight and its own write.
struct SlippingWriter {
    inner: FileWriter,
    fail: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    text: &'static str,
    slip: Slip,
}

/// The change a [`SlippingWriter`] makes before its next write, as the
/// event loop's.
type Slip = std::sync::Arc<Mutex<Option<Box<dyn FnMut(&mut SwarmStore) -> GrantEffect + Send>>>>;

impl GrantsWriter for SlippingWriter {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        use std::sync::atomic::Ordering;
        let slip = self.slip.lock().unwrap().take();
        if let Some(mut slip) = slip {
            let written = self.inner.write(grants, &mut |store| Applied {
                value: (),
                effect: slip(store),
            });
            assert!(written.error.is_none(), "the loop's write slipped in");
        }
        if self
            .fail
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return GrantWritten {
                effect: GrantEffect::Unchanged,
                error: Some(JsString::from(self.text)),
                full: false,
            };
        }
        self.inner.write(grants, change)
    }

    fn known(&self) -> bool {
        self.inner.known()
    }

    fn reload(&mut self, grants: &Mutex<SwarmStore>, wall_ms: u64) -> bool {
        self.inner.reload(grants, wall_ms)
    }
}

/// [`engine_and_loop`] with a [`SlippingWriter`]: the engine, the loop, the
/// writes to fail, the change to slip in.
fn engine_loop_and_writer(
    dir: &std::path::Path,
    text: &'static str,
) -> (
    Engine,
    crate::grants::Grants,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    Slip,
) {
    let (mut engine, grants) = engine_and_loop(dir, site_feeds());
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let slip = std::sync::Arc::new(Mutex::new(None));
    let file = grants.swarm_file().unwrap();
    engine.shared_mut().grants_writer = Some(Box::new(SlippingWriter {
        inner: FileWriter(file),
        fail: std::sync::Arc::clone(&fail),
        text,
        slip: std::sync::Arc::clone(&slip),
    }));
    (engine, grants, fail, slip)
}

/// A decide allowing `site`'s consent `token`.
fn decide_json(site: &str, token: &str) -> String {
    format!(
        r#"{{"op":"decide","key":{{"string":"{site}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    )
}

/// `site`'s publish rule in memory and in a fresh load of `dir`'s file.
fn publish_rule(engine: &Engine, dir: &std::path::Path, site: &str) -> (bool, bool) {
    use fc_approval::stores::StoreKind;
    let mut fresh = crate::grants::Grants::new();
    fresh.configure(dir.to_path_buf(), vec![StoreKind::Swarm], 0);
    (
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(site, SwarmFlag::Publish),
        fresh.view::<SwarmStore>(0).flag(site, SwarmFlag::Publish),
    )
}

/// The seventeenth look's last P2. B connected on its own, its publish rule
/// on and managed by its allow. The user chooses Ask each time: its journal
/// (the rule off) and its write go through, its commit fails, the journal
/// left. Then "Always allow", before any further manifest op: the loop
/// refuses it while the journal stands, which a restart would replay over
/// it (the eighteenth look's second P1), and nothing is written. The
/// journal settles (`read_first`: another site's read replays it; else the
/// thread's own replay, #704's, where #701's refusal called for it), and
/// the try again is acknowledged; its
/// report's detach leaves the rule on, the record lets it go, nothing is
/// left pending.
fn a_newer_rule_after_a_failed_commit(read_first: bool) {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let case = format!("read first {read_first}");
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let token = consent_with(&mut engine, &mut io, SITE_BZZ, 1, MANIFEST);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide_json(SITE_BZZ, &token)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(!result_of(io.answer_of(2)).contains("error"));
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (true, true),
        "{case}: the allow's rule"
    );
    // Ask each time: the journal and the rule's write, the commit failing.
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    let individual = format!(
        r#"{{"op":"use-individual","origin":{{"string":"{SITE_BZZ}"}},"capability":{{"string":"publish"}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&individual),
            ops::Caller::Shell,
        )
        .unwrap();
    let _ = io.answer_of(3);
    io.fail_saves_from = None;
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert_eq!(
        file["pending"]["operations"],
        serde_json::json!([{ "projection": "autoApprove.publish", "enabled": false }]),
        "{case}: the journal left: {file}"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "{case}: the rule off"
    );
    // "Always allow", numbered: refused while the journal stands (the
    // eighteenth look's second P1), nothing written.
    let rule = Projection::AutoApprove(Capability::Publish);
    let (_, refused) = loop_change_answered(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, true)
    });
    assert!(refused, "{case}: the rule refused while the journal stands");
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "{case}: nothing written"
    );
    // The journal settled: by another site's read, or by the thread's own
    // replay (#704's, 1 s after it owes one; #701's refusal called for it).
    if read_first {
        let other = "bzz://7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c";
        engine
            .op(
                &mut io,
                0,
                4,
                ops::MANIFEST,
                Some(&get_params(other)),
                ops::Caller::Shell,
            )
            .unwrap();
        assert!(
            !result_of(io.answer_of(4)).contains("error"),
            "{case}: the read"
        );
    } else {
        let due = engine.next_due().expect("the journal's replay planned");
        engine.tick(&mut io, due).unwrap();
    }
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "{case}: the journal committed: {file}"
    );
    // The try again: acknowledged, and its report.
    let ruled = loop_change(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, true)
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, ruled, false)
        .unwrap();
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "{case}: the rule's detach ran");
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "{case}: nothing pending: {file}"
    );
    assert_eq!(
        file["records"][SITE_BZZ]["detached"]["autoApprove.publish"], true,
        "{case}: the record lets the rule go: {file}"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (true, true),
        "{case}: the newer rule stands, in memory and on disk"
    );
}

/// The seventeenth look's last P2, with and without a read replaying the
/// journal before the newer rule's report.
#[test]
fn a_newer_rules_report_doesnt_replay_an_older_off_over_it() {
    for read_first in [false, true] {
        a_newer_rule_after_a_failed_commit(read_first);
    }
}

/// Publish and messaging, for a record that manages both rules.
const PUBLISH_CHAT_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Notes","description":"Notes and chat on Swarm","capabilities":{"swarm":{"publish":{"why":"To publish your notes"},"messaging":{"why":"To chat"}}}}"#;

/// Which change replays B's journal first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FirstReplay {
    /// A's narrowing's detach, retried on its schedule, waiting since
    /// before B's changes.
    OthersDetach,
    /// A third site's read.
    Read,
}

/// A connected with its publish rule on; A's rule-off (the loop's,
/// numbered), whose detach finds the manifest store unread (its reads
/// failing) and waits for its retry: an older cleanup that replays whatever
/// journal is pending when that retry comes.
fn an_older_cleanup_waiting(
    engine: &mut Engine,
    grants: &mut crate::grants::Grants,
    io: &mut Fake,
    a: &str,
) {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let rule = Projection::AutoApprove(Capability::Publish);
    grants.connect_swarm(a, 1).unwrap();
    let given = loop_change(grants, a, rule, |store| {
        store.set_flag(a, SwarmFlag::Publish, true)
    });
    engine.grant_changed(io, 0, a, rule, given, false).unwrap();
    engine.tick(io, 0).unwrap();
    assert!(engine.detaches.is_empty(), "A's rule's report ran");
    // The manifest store unloaded, its next reads failing: the report's
    // own read and the detach's (on #704 the report doesn't read the store
    // apart, so the one left is cleared once the detach waits).
    engine.shared_mut().manifests = ManifestStore::new();
    io.os_fails_next_reads = 2;
    let taken = loop_change(grants, a, rule, |store| {
        store.set_flag(a, SwarmFlag::Publish, false)
    });
    engine.grant_changed(io, 0, a, rule, taken, true).unwrap();
    assert_eq!(
        engine.detaches.len(),
        1,
        "A's narrowing waits for its retry"
    );
    io.os_fails_next_reads = 0;
}

/// B's journal replayed first by `first`, then everything drained.
fn replay_first(engine: &mut Engine, io: &mut Fake, first: FirstReplay) {
    if first == FirstReplay::Read {
        let third = "bzz://8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d";
        engine
            .op(
                io,
                0,
                20,
                ops::MANIFEST,
                Some(&get_params(third)),
                ops::Caller::Shell,
            )
            .unwrap();
        assert!(!result_of(io.answer_of(20)).contains("error"), "the read");
    }
    for now in [60_000, 600_000] {
        engine.tick(io, now).unwrap();
    }
    assert!(engine.detaches.is_empty(), "every detach ran");
}

/// The seventeenth look's P1, its first trace. B connected and given
/// messaging on its own, before A's cleanup; then, after it, B's messaging
/// rule turned on and off by hand, both reported. B's allow of a publish
/// and messaging manifest manages both rules; its check then finds it gone,
/// and the prune's journal (publish off, the messaging rule off) is left,
/// its first write failing. Whichever replays it first, A's waiting cleanup
/// or a read, reads it against its own position, after B's hand changes:
/// both rules go off, the record goes, nothing is pending, alike in memory
/// and in a fresh load.
fn a_prune_replayed_by_another_sites_cleanup(first: FirstReplay) {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let case = format!("{first:?}");
    let a = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants, fail, _slip) =
        engine_loop_and_writer(dir.path(), "The Swarm grants could not be written");
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    // B before A's cleanup: connected, given messaging, reported.
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let given = loop_change(&mut grants, SITE_BZZ, Projection::MessagingGrant, |store| {
        store.grant_messaging(SITE_BZZ, 1)
    });
    engine
        .grant_changed(
            &mut io,
            0,
            SITE_BZZ,
            Projection::MessagingGrant,
            given,
            false,
        )
        .unwrap();
    an_older_cleanup_waiting(&mut engine, &mut grants, &mut io, a);
    // B's messaging rule on and off by hand, after A's change; reported.
    let rule = Projection::AutoApprove(Capability::Messaging);
    for on in [true, false] {
        let number = loop_change(&mut grants, SITE_BZZ, rule, |store| {
            store.set_flag(SITE_BZZ, SwarmFlag::Messaging, on)
        });
        engine
            .grant_changed(&mut io, 0, SITE_BZZ, rule, number, !on)
            .unwrap();
    }
    engine.tick(&mut io, 0).unwrap();
    assert!(
        engine
            .detaches
            .iter()
            .all(|detach| detach.site().as_str() == a),
        "{case}: B's reports drained"
    );
    // B's allow manages both rules.
    let token = consent_with(&mut engine, &mut io, SITE_BZZ, 1, PUBLISH_CHAT_MANIFEST);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide_json(SITE_BZZ, &token)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        !result_of(io.answer_of(2)).contains("error"),
        "{case}: the allow"
    );
    // B's check finds it gone: the prune's journal left, its first write
    // failing.
    let checked = last_call(&io);
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    fail.store(1, std::sync::atomic::Ordering::SeqCst);
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    answer_fetches(&mut engine, &mut io, 0, &missing, checked);
    let _ = io.answer_of(3);
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert_eq!(
        file["pending"]["operations"],
        serde_json::json!([
            { "projection": "autoApprove.publish", "enabled": false },
            { "projection": "autoApprove.messaging", "enabled": false },
        ]),
        "{case}: the prune's journal left: {file}"
    );
    assert_eq!(engine.detaches.len(), 1, "{case}: A's cleanup still waits");
    replay_first(&mut engine, &mut io, first);
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "{case}: nothing pending: {file}"
    );
    assert!(
        file["records"].get(SITE_BZZ).is_none(),
        "{case}: B's record gone: {file}"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "{case}: publish off"
    );
    assert_eq!(
        pair_in(
            &engine.shared().grants.lock().unwrap(),
            SITE_BZZ,
            Capability::Messaging
        ),
        (true, false),
        "{case}: messaging kept, its rule off, in memory"
    );
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, Capability::Messaging),
        (true, false),
        "{case}: messaging kept, its rule off, on disk"
    );
}

/// The seventeenth look's P1, its second trace: B connected by the loop
/// after A's cleanup; B's allow of the publish manifest journaled, its rule's
/// write failing once. Whichever replays it first reads it against its own
/// position, after B's connect: the rule is made, the record manages it.
fn an_allow_replayed_by_another_sites_cleanup(first: FirstReplay) {
    let case = format!("{first:?}");
    let a = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants, fail, _slip) =
        engine_loop_and_writer(dir.path(), "The Swarm grants could not be written");
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    an_older_cleanup_waiting(&mut engine, &mut grants, &mut io, a);
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let token = consent_with(&mut engine, &mut io, SITE_BZZ, 1, MANIFEST);
    fail.store(1, std::sync::atomic::Ordering::SeqCst);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide_json(SITE_BZZ, &token)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        result_of(io.answer_of(2)).contains("error"),
        "{case}: the rule's write failed"
    );
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert_eq!(
        file["pending"]["operations"],
        serde_json::json!([{ "projection": "autoApprove.publish", "enabled": true }]),
        "{case}: the allow's journal left: {file}"
    );
    assert_eq!(publish_rule(&engine, dir.path(), SITE_BZZ), (false, false));
    assert_eq!(engine.detaches.len(), 1, "{case}: A's cleanup still waits");
    replay_first(&mut engine, &mut io, first);
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "{case}: nothing pending: {file}"
    );
    assert_eq!(
        file["records"][SITE_BZZ]["managed"]["autoApprove.publish"],
        serde_json::json!(["publish"]),
        "{case}: the record manages the rule: {file}"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (true, true),
        "{case}: the rule made, in memory and on disk"
    );
}

/// The seventeenth look's P1: a journal replayed by another site's waiting
/// cleanup is read against its own position, as a read replaying it is.
#[test]
fn another_sites_cleanup_replays_a_journal_at_its_own_position() {
    for first in [FirstReplay::OthersDetach, FirstReplay::Read] {
        a_prune_replayed_by_another_sites_cleanup(first);
        an_allow_replayed_by_another_sites_cleanup(first);
    }
}

/// The seventeenth look's first P1. B (`SITE_BZZ`) connected and given
/// messaging on its own; B's allow of a messaging-and-storage manifest
/// journaled; the user revokes messaging on the loop (numbered; #704 never
/// refuses a narrowing, where #701 refused it while B's journal stood, the
/// access taken away all the same); before that report comes, another
/// site's read replays the journal. Then the report, and the timers.
///
/// `known`, the journal was saved in this run, its first write failing:
/// the replay is read against its decision, before the user's revoke, and
/// drops what the revoke took (the messaging grant and rule); the storage
/// grant and rule are made. Else the journal is one another run saved, at
/// the permission file's bound ([`padded_permissions`]): on #704 it widens
/// nothing (#701 replayed it at position zero). Either way the replay gives
/// nothing back: (off, off) before the report; the queue empties, the
/// journal committed; room made, the grant alone gives (on, off).
fn a_replay_before_the_revoke_report(known: bool) {
    use fc_approval::stores::MAX_FILE_BYTES;
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let case = format!("known {known}");
    let other = "bzz://8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d";
    let dir = tempfile::tempdir().unwrap();
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    let (mut engine, mut grants, fail, _slip) = if known {
        engine_loop_and_writer(dir.path(), "The Swarm grants could not be written")
    } else {
        padded_permissions(dir.path());
        io.manifest_saves = vec![journal_of(SITE_BZZ, CHAT_DRIVE_MANIFEST, |grants| {
            grants.connect_swarm(SITE_BZZ, 1).unwrap();
            grants
                .write::<SwarmStore, _>(|store| store.grant_messaging(SITE_BZZ, 1))
                .unwrap();
        })];
        let (mut engine, grants, fail, slip) =
            engine_loop_and_writer(dir.path(), "The Swarm grants could not be written");
        started(&mut engine, &mut io);
        (engine, grants, fail, slip)
    };
    let pair = |engine: &Engine, capability| {
        pair_in(
            &engine.shared().grants.lock().unwrap(),
            SITE_BZZ,
            capability,
        )
    };
    if known {
        grants.connect_swarm(SITE_BZZ, 1).unwrap();
        let given = loop_change(&mut grants, SITE_BZZ, Projection::MessagingGrant, |store| {
            store.grant_messaging(SITE_BZZ, 1)
        });
        engine
            .grant_changed(
                &mut io,
                0,
                SITE_BZZ,
                Projection::MessagingGrant,
                given,
                false,
            )
            .unwrap();
        engine.tick(&mut io, 0).unwrap();
        let token = consent_with(&mut engine, &mut io, SITE_BZZ, 1, CHAT_DRIVE_MANIFEST);
        fail.store(1, std::sync::atomic::Ordering::SeqCst);
        engine
            .op(
                &mut io,
                0,
                2,
                ops::MANIFEST,
                Some(&decide_json(SITE_BZZ, &token)),
                ops::Caller::Shell,
            )
            .unwrap();
        assert!(
            result_of(io.answer_of(2)).contains("error"),
            "{case}: the first write failed"
        );
        assert_eq!(
            pair(&engine, Capability::Messaging),
            (true, false),
            "{case}: nothing made"
        );
    }
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert_eq!(
        file["pending"]["origin"], SITE_BZZ,
        "{case}: the journal pending: {file}"
    );
    // The user revokes messaging on the loop: made and acknowledged (#704
    // never refuses a narrowing; #701 refused it while the journal stood,
    // made all the same).
    let (revoked, refused) =
        loop_change_answered(&mut grants, SITE_BZZ, Projection::MessagingGrant, |store| {
            store.revoke_messaging(SITE_BZZ)
        });
    assert!(!refused, "{case}: a narrowing is never refused");
    assert_eq!(
        pair(&engine, Capability::Messaging),
        (false, false),
        "{case}: the access taken away"
    );
    // Another site's read, before that report: it replays the journal.
    engine
        .op(
            &mut io,
            0,
            5,
            ops::MANIFEST,
            Some(&get_params(other)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        !result_of(io.answer_of(5)).contains("error"),
        "{case}: the read"
    );
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "{case}: the journal committed: {file}"
    );
    assert_eq!(
        pair(&engine, Capability::Messaging),
        (false, false),
        "{case}: the replay gives back nothing the user took"
    );
    let record = &file["records"][SITE_BZZ];
    // At the bound, the storage rule needed the byte the messaging rule
    // gave back as it was made again: left off, the rule doesn't fit, and
    // the record lets it go.
    // (#701 replayed another run's journal at position zero, making the
    // storage grant; on #704 a journal read rather than decided by this
    // process widens nothing.)
    assert_eq!(
        pair(&engine, Capability::Storage),
        if known { (true, true) } else { (false, false) },
        "{case}: the storage grant made, its rule as the bound allows"
    );
    if !known {
        assert!(
            record["managed"].get("autoApprove.storage").is_none(),
            "{case}: the record lets go of the rule that doesn't fit: {file}"
        );
    }
    // The report, and the timers.
    engine
        .grant_changed(
            &mut io,
            0,
            SITE_BZZ,
            Projection::MessagingGrant,
            revoked,
            true,
        )
        .unwrap();
    for now in [0, 2_000, 60_000, 600_000] {
        engine.tick(&mut io, now).unwrap();
    }
    assert!(engine.detaches.is_empty(), "{case}: the queue empty");
    assert_eq!(
        pair(&engine, Capability::Messaging),
        (false, false),
        "{case}: messaging off, in memory"
    );
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, Capability::Messaging),
        (false, false),
        "{case}: messaging off, on disk"
    );
    // The grant was the user's before the allow: the record never manages
    // it. (#701 also let the rule go from the record; on #704 the loop
    // reports `messagingGrant` alone, as main's `revokeMessaging` does, so
    // the record keeps the rule, which stays off below.)
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    let record = &file["records"][SITE_BZZ];
    assert!(
        record["managed"].get("messagingGrant").is_none(),
        "{case}: the record doesn't manage the user's grant: {file}"
    );
    let text = std::fs::read_to_string(dir.path().join("swarm-permissions.json")).unwrap();
    assert!(text.len() <= MAX_FILE_BYTES, "{case}: within the bound");
    if !known {
        // Room made, and the grant alone given back.
        write_grants(&mut engine, |store| store.revoke(PADDING_SITE).effect);
    }
    let back = loop_change(&mut grants, SITE_BZZ, Projection::MessagingGrant, |store| {
        store.grant_messaging(SITE_BZZ, 2)
    });
    engine
        .grant_changed(
            &mut io,
            600_000,
            SITE_BZZ,
            Projection::MessagingGrant,
            back,
            false,
        )
        .unwrap();
    engine.tick(&mut io, 700_000).unwrap();
    assert_eq!(
        pair(&engine, Capability::Messaging),
        (true, false),
        "{case}: the grant alone, in memory"
    );
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, Capability::Messaging),
        (true, false),
        "{case}: the grant alone, on disk"
    );
    // The user turns the messaging rule on too, then a check finds the
    // manifest gone and prunes the record: the user's own grant and rule
    // stay, the record having let the rule go as it was turned on.
    let rule = Projection::AutoApprove(Capability::Messaging);
    let ruled = loop_change(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Messaging, true)
    });
    engine
        .grant_changed(&mut io, 700_000, SITE_BZZ, rule, ruled, false)
        .unwrap();
    engine.tick(&mut io, 800_000).unwrap();
    let checked = last_call(&io);
    engine
        .op(
            &mut io,
            800_000,
            9,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    answer_fetches(&mut engine, &mut io, 800_000, &missing, checked);
    let _ = io.answer_of(9);
    engine.tick(&mut io, 900_000).unwrap();
    assert!(
        manifest_file(&io)["records"].get(SITE_BZZ).is_none(),
        "{case}: the record pruned"
    );
    assert_eq!(
        pair(&engine, Capability::Messaging),
        (true, true),
        "{case}: the user's grant and rule after the prune, in memory"
    );
    assert_eq!(
        pair_on_file(dir.path(), SITE_BZZ, Capability::Messaging),
        (true, true),
        "{case}: the user's grant and rule after the prune, on disk"
    );
}

/// The seventeenth look's first P1: a journal this run saved, and one
/// another run saved at the permission file's bound.
#[test]
fn a_replay_before_the_revoke_report_leaves_the_rule_off() {
    for known in [true, false] {
        a_replay_before_the_revoke_report(known);
    }
}

/// The permission file in `dir` padded (its [`PADDING_SITE`]) to `target`
/// bytes as the reference writes it.
fn pad_permissions_to(dir: &std::path::Path, target: usize) {
    let path = dir.join("swarm-permissions.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let with_pad = |pad: usize| {
        let mut doc = doc.clone();
        doc[PADDING_SITE] = serde_json::json!({ "pad": "x".repeat(pad) });
        SwarmStore::load(doc.to_string().as_bytes()).unwrap()
    };
    let empty = with_pad(0).text().unwrap().len();
    let padded = with_pad(target - empty).text().unwrap();
    assert_eq!(padded.len(), target);
    std::fs::write(&path, padded).unwrap();
}

/// B connected on its own, its publish rule on and managed by its allow; C
/// connected, its publish rule on; `SITE_BZZ` (A) with feed access. The
/// manifest file's text.
fn three_sites(dir: &std::path::Path, b: &str, c: &str) -> Vec<String> {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let (mut engine, mut grants) = engine_and_loop(dir, site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    grants.connect_swarm(b, 1).unwrap();
    grants.connect_swarm(c, 1).unwrap();
    let rule = Projection::AutoApprove(Capability::Publish);
    let given = loop_change(&mut grants, c, rule, |store| {
        store.set_flag(c, SwarmFlag::Publish, true)
    });
    engine
        .grant_changed(&mut io, 0, c, rule, given, false)
        .unwrap();
    let token = consent_with(&mut engine, &mut io, b, 1, MANIFEST);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide_json(b, &token)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(!result_of(io.answer_of(2)).contains("error"));
    engine.tick(&mut io, 0).unwrap();
    assert!(engine.detaches.is_empty());
    io.manifest_saves
}

/// The checks after B's Ask each time stood (or, pending, once A's feed
/// revoke replays it): A's feed revoke reaches disk; B and C off, nothing
/// pending or waiting; a manifest disconnect goes through.
fn rule_offs_stood(
    engine: &mut Engine,
    io: &mut Fake,
    dir: &std::path::Path,
    b: &str,
    c: &str,
    case: &str,
) {
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            io,
            0,
            30,
            ops::IDENTITIES,
            Some(&revoke),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(30)),
        r#"{"result_typed":{"boolean":true}}"#,
        "{case}"
    );
    let feeds: serde_json::Value = serde_json::from_str(io.feed_texts.last().unwrap()).unwrap();
    assert_eq!(
        feeds["origins"][SITE_BZZ]["feedGranted"], false,
        "{case}: A's revoke on disk"
    );
    for site in [b, c] {
        assert_eq!(
            publish_rule(engine, dir, site),
            (false, false),
            "{case}: {site}'s rule off"
        );
    }
    let file: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        file.get("pending").is_none(),
        "{case}: nothing pending: {file}"
    );
    engine.tick(io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "{case}: no cleanup waiting");
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{c}"}}}}"#);
    engine
        .op(
            io,
            0,
            31,
            ops::MANIFEST,
            Some(&disconnect),
            ops::Caller::Shell,
        )
        .unwrap();
    let answered = result_of(io.answer_of(31));
    assert!(
        !answered.contains("error"),
        "{case}: a disconnect goes through: {answered}"
    );
}

/// The seventeenth look's second P2: a rule-off past the permission file's
/// bound is preserved (#701 wrote it compact; #704 writes it into the room
/// it keeps for narrowings). The file a byte below its bound
/// ([`three_sites`]): B's Ask each time is admitted (its copy fits at the
/// bound); between that and its write, the loop turns C's rule off, which
/// takes the last byte. B's off then takes a byte past the bound, and is
/// written. And with B's off already pending in the file, the file at its
/// bound, read by a fresh thread: A's feed revoke replays it first, and
/// goes through.
#[test]
fn a_rule_off_past_the_permission_bound_is_written() {
    use fc_approval::stores::MAX_FILE_BYTES;
    let b = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
    let c = "bzz://7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c";
    let individual = format!(
        r#"{{"op":"use-individual","origin":{{"string":"{b}"}},"capability":{{"string":"publish"}}}}"#
    );
    // C's rule-off slipping in between B's preflight and its write.
    let dir = tempfile::tempdir().unwrap();
    let saves = three_sites(dir.path(), b, c);
    pad_permissions_to(dir.path(), MAX_FILE_BYTES - 1);
    let (mut engine, _grants, _fail, slip) =
        engine_loop_and_writer(dir.path(), "The Swarm grants could not be written");
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: saves,
        ..Fake::default()
    };
    let c_key = c.to_owned();
    *slip.lock().unwrap() = Some(Box::new(move |store: &mut SwarmStore| {
        store.set_flag(&c_key, SwarmFlag::Publish, false).effect
    }));
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&individual),
            ops::Caller::Shell,
        )
        .unwrap();
    let answered = result_of(io.answer_of(3));
    assert!(
        !answered.contains("error"),
        "B's Ask each time stands: {answered}"
    );
    // (#701 wrote it compact within the bound; #704 writes a narrowing
    // past the bound into the room kept for narrowings.)
    let text = std::fs::read_to_string(dir.path().join("swarm-permissions.json")).unwrap();
    assert!(
        text.len() <= fc_approval::stores::MAX_HELD_SWARM_BYTES,
        "written within the narrowings' room: {}",
        text.len()
    );
    rule_offs_stood(&mut engine, &mut io, dir.path(), b, c, "slipped in");
    // B's off already pending, the file at its bound.
    let dir = tempfile::tempdir().unwrap();
    let saves = three_sites(dir.path(), b, c);
    let pending = {
        let (mut engine, _grants, fail, _slip) =
            engine_loop_and_writer(dir.path(), "The Swarm grants could not be written");
        let mut io = Fake {
            reads_saves: true,
            manifest_saves: saves,
            ..Fake::default()
        };
        fail.store(1, std::sync::atomic::Ordering::SeqCst);
        engine
            .op(
                &mut io,
                0,
                3,
                ops::MANIFEST,
                Some(&individual),
                ops::Caller::Shell,
            )
            .unwrap();
        assert!(
            result_of(io.answer_of(3)).contains("error"),
            "the off's write failed"
        );
        let file: serde_json::Value =
            serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
        assert_eq!(
            file["pending"]["operations"],
            serde_json::json!([{ "projection": "autoApprove.publish", "enabled": false }]),
            "{file}"
        );
        io.manifest_saves
    };
    // C's rule off already (the loop's), the file at its bound.
    {
        let mut grants = crate::grants::Grants::new();
        grants.configure(
            dir.path().to_path_buf(),
            vec![fc_approval::stores::StoreKind::Swarm],
            0,
        );
        grants
            .write::<SwarmStore, _>(|store| store.set_flag(c, SwarmFlag::Publish, false))
            .unwrap();
    }
    pad_permissions_to(dir.path(), MAX_FILE_BYTES);
    let (mut engine, _grants, _fail, _slip) =
        engine_loop_and_writer(dir.path(), "The Swarm grants could not be written");
    let mut io = Fake {
        reads_saves: true,
        manifest_saves: pending,
        ..Fake::default()
    };
    assert_eq!(
        publish_rule(&engine, dir.path(), b),
        (true, true),
        "B's rule on, its off pending"
    );
    rule_offs_stood(&mut engine, &mut io, dir.path(), b, c, "pending");
}

// --- the eighteenth look ----------------------------------------------------

/// The engine and loop a restart makes from `dir`'s permission file and the
/// manifest file `io` last saved: the queue, both stores' memory and the
/// loop's numbers gone; the first load publishes a journal the file holds
/// ([`started`]).
fn reopened(dir: &std::path::Path, io: &Fake) -> (Engine, crate::grants::Grants, Fake) {
    let (mut engine, grants) = engine_and_loop(dir, site_feeds());
    let mut fresh = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    fresh.manifest_saves = io.manifest_saves.last().cloned().into_iter().collect();
    started(&mut engine, &mut fresh);
    (engine, grants, fresh)
}

/// The manifest file `io` last saved.
fn manifest_file(io: &Fake) -> serde_json::Value {
    serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap()
}

/// `SITE_BZZ` connected on its own and its allow of [`MANIFEST`] (its
/// publish rule) decided, `fail_commits` of the saves that commit failing.
fn allowed_publish(
    engine: &mut Engine,
    grants: &mut crate::grants::Grants,
    io: &mut Fake,
    fail_commits: usize,
) {
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let token = consent_with(engine, io, SITE_BZZ, 1, MANIFEST);
    io.fail_commits = fail_commits;
    engine
        .op(
            io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide_json(SITE_BZZ, &token)),
            ops::Caller::Shell,
        )
        .unwrap();
    let _ = io.answer_of(2);
    io.fail_commits = 0;
}

/// Ask each time for `SITE_BZZ`'s publish rule, `fail_commits` of the
/// saves that commit failing.
fn individual_publish(engine: &mut Engine, io: &mut Fake, id: u64, fail_commits: usize) {
    let individual = format!(
        r#"{{"op":"use-individual","origin":{{"string":"{SITE_BZZ}"}},"capability":{{"string":"publish"}}}}"#
    );
    io.fail_commits = fail_commits;
    engine
        .op(
            io,
            0,
            id,
            ops::MANIFEST,
            Some(&individual),
            ops::Caller::Shell,
        )
        .unwrap();
    let _ = io.answer_of(id);
    io.fail_commits = 0;
}

/// The eighteenth look's first P2. As the seventeenth look's last P2: B's
/// Ask each time journaled, its rule written off, its commit failing; then
/// the app restarts from the two files, the journal published as it loads.
/// "Always allow" before any manifest op is refused while the journal
/// stands (nothing written); the journal settles (`read_first`: another
/// site's read replays it; else the thread's own replay, #704's, where
/// #701 had the refusal call for it), read as older than every change of
/// the new run; the try again is acknowledged,
/// and its own report leaves it on: on in memory and after another
/// restart, the record letting it go, nothing pending.
fn an_inherited_journal_and_a_new_rule(read_first: bool) {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let case = format!("read first {read_first}");
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    allowed_publish(&mut engine, &mut grants, &mut io, 0);
    individual_publish(&mut engine, &mut io, 3, 1);
    assert_eq!(
        manifest_file(&io)["pending"]["operations"],
        serde_json::json!([{ "projection": "autoApprove.publish", "enabled": false }]),
        "{case}: Ask each time's journal left"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "{case}: the rule off"
    );
    drop((engine, grants));
    let (mut engine, mut grants, mut io) = reopened(dir.path(), &io);
    let rule = Projection::AutoApprove(Capability::Publish);
    let (_, refused) = loop_change_answered(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, true)
    });
    assert!(refused, "{case}: the rule refused while the journal stands");
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "{case}: nothing written"
    );
    if read_first {
        let other = "bzz://7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d";
        engine
            .op(
                &mut io,
                0,
                4,
                ops::MANIFEST,
                Some(&get_params(other)),
                ops::Caller::Shell,
            )
            .unwrap();
        assert!(
            !result_of(io.answer_of(4)).contains("error"),
            "{case}: the read"
        );
    } else {
        // The thread's own replay (#704: 1 s after it owes one; #701's
        // refusal asked for it at once).
        let due = engine.next_due().expect("the journal's replay planned");
        engine.tick(&mut io, due).unwrap();
    }
    assert!(
        manifest_file(&io).get("pending").is_none(),
        "{case}: the journal settled"
    );
    let ruled = loop_change(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, true)
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, ruled, false)
        .unwrap();
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "{case}: the rule's detach ran");
    let file = manifest_file(&io);
    assert!(
        file.get("pending").is_none(),
        "{case}: nothing pending: {file}"
    );
    assert_eq!(
        file["records"][SITE_BZZ]["detached"]["autoApprove.publish"], true,
        "{case}: the record lets the rule go: {file}"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (true, true),
        "{case}: the new rule stands"
    );
    let (again, _, again_io) = reopened(dir.path(), &io);
    assert!(
        again
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Publish),
        "{case}: the new rule stands after another restart"
    );
    assert!(manifest_file(&again_io).get("pending").is_none());
}

#[test]
fn an_inherited_journal_predates_every_change_of_the_run() {
    for read_first in [false, true] {
        an_inherited_journal_and_a_new_rule(read_first);
    }
}

/// The eighteenth look's second P1. B connected on its own; its allow
/// journaled, the rule written on, the commit failing (the journal left:
/// the rule's enable). The user turns the rule off in settings:
/// acknowledged (#704 never refuses a narrowing; #701 refused it while the
/// journal stood, the rule off all the same). Its report's detach leaves
/// no enable of the rule to replay (#701 saved the journal without it),
/// and its commit fails, through the first retry. The app
/// closes: both stores and the queue gone. Reopened, the rule is off; a
/// read settles the journal, which makes nothing; reopened again, the rule
/// is still off, nothing pending, the record managing nothing of it.
#[test]
fn a_revoke_while_a_journal_stands_survives_a_restart() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    allowed_publish(&mut engine, &mut grants, &mut io, 1);
    assert_eq!(
        manifest_file(&io)["pending"]["operations"],
        serde_json::json!([{ "projection": "autoApprove.publish", "enabled": true }]),
        "the allow's journal left"
    );
    assert_eq!(publish_rule(&engine, dir.path(), SITE_BZZ), (true, true));
    let rule = Projection::AutoApprove(Capability::Publish);
    let (off, refused) = loop_change_answered(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, false)
    });
    assert!(!refused, "a narrowing is never refused (#704)");
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "the rule off"
    );
    io.fail_commits = 2;
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, off, true)
        .unwrap();
    engine.tick(&mut io, 0).unwrap();
    engine.tick(&mut io, 2_000).unwrap();
    assert_eq!(
        io.fail_commits, 0,
        "the commit failed, through the first retry"
    );
    // (#701 saved the journal without the enable, its record letting the
    // rule go; on #704 the detach's replay leaves the enable unmade, the
    // ledger admitting it only before the off, and whether the journal
    // still stands or was committed, no enable of the rule is left in it.)
    let file = manifest_file(&io);
    let ops = file["pending"]["operations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !ops.contains(&serde_json::json!({ "projection": "autoApprove.publish", "enabled": true })),
        "no enable left to replay: {file}"
    );
    assert_eq!(publish_rule(&engine, dir.path(), SITE_BZZ), (false, false));
    drop((engine, grants));
    let (mut engine, _grants, mut io) = reopened(dir.path(), &io);
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "reopened"
    );
    let other = "bzz://7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e";
    engine
        .op(
            &mut io,
            0,
            9,
            ops::MANIFEST,
            Some(&get_params(other)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(!result_of(io.answer_of(9)).contains("error"), "the read");
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "the recovery makes nothing"
    );
    let file = manifest_file(&io);
    assert!(file.get("pending").is_none(), "nothing pending: {file}");
    let record = &file["records"][SITE_BZZ];
    assert!(
        record["managed"].get("autoApprove.publish").is_none(),
        "the record doesn't manage the user's choice: {file}"
    );
    assert_eq!(record["detached"]["autoApprove.publish"], true, "{file}");
    let (again, _, again_io) = reopened(dir.path(), &io);
    assert!(
        !again
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Publish),
        "reopened again: the rule still off"
    );
    assert!(manifest_file(&again_io).get("pending").is_none());
}

/// The second P1's reverse: B's allow committed; Ask each time journaled,
/// its off written, its commit failing. "Always allow" is refused while the
/// journal stands, nothing written, and the settlement it asks for fails
/// too. The app closes; reopened, a read settles the journal: the rule
/// off, as the refused rule never stood. "Always allow" again: acknowledged
/// now, and on after another restart, the record letting it go.
#[test]
fn a_rule_refused_while_a_journal_stands_is_never_lost() {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    allowed_publish(&mut engine, &mut grants, &mut io, 0);
    individual_publish(&mut engine, &mut io, 3, 1);
    assert_eq!(publish_rule(&engine, dir.path(), SITE_BZZ), (false, false));
    let rule = Projection::AutoApprove(Capability::Publish);
    let (_, refused) = loop_change_answered(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, true)
    });
    assert!(refused, "the rule refused while the journal stands");
    // The thread's own replay of the journal (#704: 1 s after it owes one;
    // #701's refusal asked the thread to settle at once) fails its commit.
    io.fail_commits = 1;
    let due = engine.next_due().expect("the journal's replay planned");
    engine.tick(&mut io, due).unwrap();
    assert_eq!(io.fail_commits, 0, "the settlement's commit failed");
    assert!(
        manifest_file(&io).get("pending").is_some(),
        "the journal still stands"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (false, false),
        "nothing written"
    );
    drop((engine, grants));
    let (mut engine, mut grants, mut io) = reopened(dir.path(), &io);
    let other = "bzz://7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f";
    engine
        .op(
            &mut io,
            0,
            9,
            ops::MANIFEST,
            Some(&get_params(other)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        manifest_file(&io).get("pending").is_none(),
        "the journal settled"
    );
    assert_eq!(publish_rule(&engine, dir.path(), SITE_BZZ), (false, false));
    let ruled = loop_change(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, true)
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, ruled, false)
        .unwrap();
    engine.tick(&mut io, 120_000).unwrap();
    assert_eq!(publish_rule(&engine, dir.path(), SITE_BZZ), (true, true));
    let file = manifest_file(&io);
    assert_eq!(
        file["records"][SITE_BZZ]["detached"]["autoApprove.publish"], true,
        "{file}"
    );
    let (again, _, _) = reopened(dir.path(), &io);
    assert!(
        again
            .shared()
            .grants
            .lock()
            .unwrap()
            .flag(SITE_BZZ, SwarmFlag::Publish),
        "the acknowledged rule stands after a restart"
    );
}

/// The eighteenth look's last P2. B connected and allowed; the user
/// disconnects it on the loop (numbered d), and the page connects it again
/// (numbered after) before the disconnect's cleanup runs. The cleanup's own
/// transaction is read at d: the connection's removal, which the new
/// connect supersedes, is never journaled, and the journal (the feed
/// grant's off alone, the record removed) is left by a failed commit. The
/// connection stands; a read replays the journal; the new connection and
/// its time stand after a restart, the old record gone.
#[test]
fn a_delayed_disconnect_journals_its_own_position() {
    use fc_swarm_provider::stores::manifests::Projection;
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    allowed_publish(&mut engine, &mut grants, &mut io, 0);
    assert!(manifest_file(&io)["records"][SITE_BZZ].is_object());
    let disconnect = loop_change(&mut grants, SITE_BZZ, Projection::Connection, |store| {
        store.revoke(SITE_BZZ)
    });
    grants.connect_swarm(SITE_BZZ, 7).unwrap();
    io.fail_saves_from = Some(io.manifest_saves.len() + 1);
    engine
        .grant_changed(
            &mut io,
            0,
            SITE_BZZ,
            Projection::Connection,
            disconnect,
            true,
        )
        .unwrap();
    engine.tick(&mut io, 0).unwrap();
    io.fail_saves_from = None;
    let file = manifest_file(&io);
    assert_eq!(
        file["pending"]["origin"], SITE_BZZ,
        "the cleanup's journal left: {file}"
    );
    assert_eq!(
        file["pending"]["operations"],
        serde_json::json!([{ "projection": Projection::FeedGrant.key(), "enabled": false }]),
        "the feed grant's off alone: {file}"
    );
    assert!(
        file["pending"]["record"].is_null(),
        "the record removed: {file}"
    );
    let connected_at = |engine: &Engine| {
        engine
            .shared()
            .grants
            .lock()
            .unwrap()
            .entry(SITE_BZZ)
            .and_then(|entry| entry.get("connectedAt").cloned())
    };
    assert_eq!(
        connected_at(&engine),
        Some(fc_json::JsValue::Number(7.0)),
        "the new connection stands"
    );
    let other = "bzz://7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a";
    engine
        .op(
            &mut io,
            0,
            9,
            ops::MANIFEST,
            Some(&get_params(other)),
            ops::Caller::Shell,
        )
        .unwrap();
    let file = manifest_file(&io);
    assert!(
        file.get("pending").is_none(),
        "the journal replayed: {file}"
    );
    assert!(
        file["records"].get(SITE_BZZ).is_none(),
        "the old record gone: {file}"
    );
    let (again, _, _) = reopened(dir.path(), &io);
    assert_eq!(
        connected_at(&again),
        Some(fc_json::JsValue::Number(7.0)),
        "the new connection and its time stand after a restart"
    );
}

// --- the nineteenth look ----------------------------------------------------

/// The nineteenth look's A4, the file `size` bytes long. B connected on
/// its own; its allow of Publish and Messaging (the record manages both,
/// no `detached` yet); the manifest file padded so that its committed text,
/// as the core writes it, is `size` bytes, and read again at a restart.
/// The user turns Publish off, then on ("Always allow"), each numbered and
/// its report drained: the first detach lets the rule go (the record's
/// `detached` named, one byte longer), the second finds it let go.
/// Reopened, a fresh check finds both manifest files gone and prunes: the
/// rule the record no longer manages stays on, in memory and on reload.
fn an_ownership_release_at_the_manifest_bound(size: usize) {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
    let case = format!("a file of {size} bytes");
    let dir = tempfile::tempdir().unwrap();
    let (mut engine, mut grants) = engine_and_loop(dir.path(), site_feeds());
    let mut io = Fake {
        reads_saves: true,
        distinct_random: true,
        ..Fake::default()
    };
    grants.connect_swarm(SITE_BZZ, 1).unwrap();
    let token = consent_with(&mut engine, &mut io, SITE_BZZ, 1, PUBLISH_CHAT_MANIFEST);
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&decide_json(SITE_BZZ, &token)),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        !result_of(io.answer_of(2)).contains("error"),
        "{case}: the allow"
    );
    let managed = &manifest_file(&io)["records"][SITE_BZZ]["managed"];
    assert!(
        managed.get("autoApprove.publish").is_some()
            && managed.get("autoApprove.messaging").is_some(),
        "{case}: the record manages both rules: {managed}"
    );
    assert_eq!(publish_rule(&engine, dir.path(), SITE_BZZ), (true, true));
    // The file padded, its committed text as the core writes it.
    let text = io.manifest_saves.last().unwrap().clone();
    let mut doc = fc_json::parse(&text).unwrap();
    doc.set("pad", fc_json::JsValue::String(fc_json::JsString::from("")));
    let bare = doc.stringify_pretty().len();
    let fill = size - bare;
    doc.set(
        "pad",
        fc_json::JsValue::String(fc_json::JsString::from("x".repeat(fill))),
    );
    let padded = doc.stringify_pretty();
    assert_eq!(padded.len(), size, "{case}: padded");
    io.manifest_saves.push(padded);
    drop((engine, grants));
    let (mut engine, mut grants, mut io) = reopened(dir.path(), &io);
    let rule = Projection::AutoApprove(Capability::Publish);
    // Off, numbered; its report drained.
    let off = loop_change(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, false)
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, off, true)
        .unwrap();
    engine.tick(&mut io, 0).unwrap();
    assert!(engine.detaches.is_empty(), "{case}: the off's detach ran");
    let file = manifest_file(&io);
    let record = &file["records"][SITE_BZZ];
    assert!(
        record["managed"].get("autoApprove.publish").is_none(),
        "{case}: the record lets the rule go"
    );
    assert_eq!(record["detached"]["autoApprove.publish"], true, "{case}");
    assert_eq!(
        io.manifest_saves.last().unwrap().len(),
        size + 1,
        "{case}: the release takes a byte"
    );
    // On, numbered ("Always allow"); its report drained.
    let on = loop_change(&mut grants, SITE_BZZ, rule, |store| {
        store.set_flag(SITE_BZZ, SwarmFlag::Publish, true)
    });
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, rule, on, false)
        .unwrap();
    engine.tick(&mut io, 120_000).unwrap();
    assert!(engine.detaches.is_empty(), "{case}: the on's detach ran");
    assert!(
        manifest_file(&io)["records"][SITE_BZZ]["managed"]
            .get("autoApprove.publish")
            .is_none(),
        "{case}: no managed Publish owner after the edits"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (true, true),
        "{case}: the rule on before the prune"
    );
    // Reopened: a fresh check finds both manifest files gone.
    drop((engine, grants));
    let (mut engine, _grants, mut io) = reopened(dir.path(), &io);
    let checked = last_call(&io);
    engine
        .op(
            &mut io,
            0,
            9,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let missing = serde_json::json!({ "status": 404, "body_base64": "" }).to_string();
    answer_fetches(&mut engine, &mut io, 0, &missing, checked);
    let _ = io.answer_of(9);
    engine.tick(&mut io, 240_000).unwrap();
    assert!(
        manifest_file(&io)["records"].get(SITE_BZZ).is_none(),
        "{case}: the check pruned the record"
    );
    assert_eq!(
        publish_rule(&engine, dir.path(), SITE_BZZ),
        (true, true),
        "{case}: the rule on after the prune"
    );
}

/// The nineteenth look's A4: at the bound, and one byte below it (the
/// control). And the twentieth's: a file of 1,310,720 bytes (1 MiB and the
/// 256 KiB the old allowance for releases took, all of it spent), and one
/// byte less, as a writer without the removals' room (main's JavaScript,
/// with no byte bound) could leave one, no journal pending.
#[test]
fn an_ownership_release_at_the_manifest_bound_is_never_refused() {
    use fc_swarm_provider::stores::manifests::MAX_FILE_BYTES;
    for size in [MAX_FILE_BYTES, MAX_FILE_BYTES - 1, 1_310_720, 1_310_719] {
        an_ownership_release_at_the_manifest_bound(size);
    }
}

/// A manifest that declares messaging alone.
const MESSAGING_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Chat","description":"Chat on Swarm","capabilities":{"swarm":{"messaging":{"why":"To chat"}}}}"#;
