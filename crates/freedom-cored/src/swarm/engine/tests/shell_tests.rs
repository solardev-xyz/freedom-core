//! Main's own methods through the engine (SWM-4 PR 9): the shell parents'
//! door, admission, answers and D13's bounds; the store ops' door, gate,
//! asks (the vault's, D6's `shell.swarm_manifest` and its bound) and the
//! `approval.changed` a projection sends after its answer.

use super::*;
use fc_swarm_provider::machine::shell::{MEMORY_WAIT_MS, WHOLE_REPLY_MS};

/// A read's kept charge beside the pool's other waits (PR #559's round 2).
mod kept_reads;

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
    assert!(
        matches!(ask, VaultAsk::Owner(SignKey::Publisher(_))),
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
        serde_json::json!({ "for": 1, "url": format!("{SITE_BZZ}/freedom-manifest.json") })
    );
    assert_eq!(
        io.sent.last().unwrap().3,
        MANIFEST_MOST.div_ceil(3) * 4 + ENVELOPE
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
        .load(Some(file.as_bytes()), || None)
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
    engine.grant_changed(&mut io, 0, SITE_BZZ, publish).unwrap();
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
        .grant_changed(&mut io, 0, "https://b.example", publish)
        .unwrap();
    assert_eq!(io.manifest_saves.len(), 2);
    // The connection, which the event loop revoked first: the record goes,
    // and nothing is told (the revoke finds no grant left).
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection)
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
    unmoved.grant_changed(&mut io, 0, SITE, publish).unwrap();
    assert!(io.manifest_saves.is_empty());
    assert!(!unmoved.shared_mut().manifests.is_loaded());
    // Nothing to detach: the loop hears at once.
    assert_eq!(io.detached, [SITE]);
}

/// D17's order: a detach waits for the site's `swarm.manifest` op that came
/// before it (a check whose fetch is out, which read the record and would
/// put it back as it read it), and the site's op that comes after it waits
/// for the detach; another site's op goes on.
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
    engine.grant_changed(&mut io, 0, SITE_BZZ, publish).unwrap();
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
/// revokes the site's feed grant; while the site's SOC holds the keeper,
/// that revoke would be deferred, so the detach waits, whole, for the
/// hold's end, and the site's ops after it wait too.
#[test]
fn a_detach_waits_for_a_hold_on_its_site() {
    use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
    use fc_swarm_provider::stores::feeds::FeedStore;
    use fc_swarm_provider::stores::manifests::Projection;
    let mut engine = managed();
    let mut io = Fake::default();
    let feeds = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{SITE_BZZ}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#
    );
    let shared = engine.shared_mut();
    shared.keeper = Keeper::new(FeedStore::load(Some(feeds.as_bytes()), 0, |_| false).store);
    shared.keeper.hold(HoldId(7), JsString::from(SITE_BZZ));
    let _ = shared.grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection)
        .unwrap();
    assert!(io.manifest_saves.is_empty());
    assert!(io.feed_texts.is_empty());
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
    assert!(io.answers.is_empty());
    engine.release_hold(&mut io, HoldId(7));
    engine.room(&mut io, 0).unwrap();
    assert_eq!(saved_record(&io, SITE_BZZ), None);
    assert_eq!(io.feed_texts.len(), 1);
    assert!(
        !engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&JsString::from(SITE_BZZ))
    );
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"null":true}}"#
    );
    engine.written(&mut io, 0, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// `SITE_BZZ` on the Bee wallet, its feed grant given.
fn site_feeds() -> fc_swarm_provider::stores::feeds::FeedStore {
    let feeds = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{SITE_BZZ}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#
    );
    fc_swarm_provider::stores::feeds::FeedStore::load(Some(feeds.as_bytes()), 0, |_| false).store
}

/// D17 and the feed store: a site's `swarm.identities` ops keep their
/// place among its user's changes, as the reference's origin lock orders
/// them. Main's feed grant for the site, which comes after the chrome's
/// disconnect while that disconnect's detach waits for a check in flight,
/// waits for the detach and stands: the detach takes the old grant back,
/// then the new one is made. The loop hears of the detach once it has run.
#[test]
fn a_feed_grant_after_a_disconnect_waits_for_its_detach_and_stands() {
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::manifests::Projection;
    let mut engine = managed();
    let mut io = Fake::default();
    engine.shared_mut().keeper = Keeper::new(site_feeds());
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
    // The loop's revoke, then its change: the detach waits for the check.
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection)
        .unwrap();
    assert!(io.detached.is_empty());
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
    assert!(io.answers.is_empty(), "the feed grant waits for the detach");
    let feeds_before = io.feed_texts.len();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
    })
    .to_string();
    engine.response(&mut io, 0, fetch, Ok(&reply)).unwrap();
    let answered: Vec<u64> = io.answers.iter().map(|(id, _)| *id).collect();
    assert_eq!(answered, [1, 2]);
    assert_eq!(io.detached, [SITE_BZZ]);
    assert_eq!(saved_record(&io, SITE_BZZ), None, "the record went");
    // The detach's revoke, then the grant.
    let texts = &io.feed_texts[feeds_before..];
    assert_eq!(texts.len(), 2, "{texts:?}");
    assert!(texts[0].contains(r#""feedGranted": false"#), "{}", texts[0]);
    assert!(
        engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&JsString::from(SITE_BZZ)),
        "the feed grant made after the disconnect stands"
    );
    for id in 1..=2 {
        engine.written(&mut io, 0, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// D17 and main's hang watchdog: `swarm.identities` and `swarm.manifest`
/// are immediate methods, which main kills the core over after 15 s, so a
/// site's op that waits for a detach past `HOLD_MS` ends `busy`, changing
/// nothing, while the detach still waits for a check in flight. The site's
/// op behind it still runs, once the detach has.
#[test]
fn a_site_op_waiting_past_its_bound_for_a_detach_ends_busy() {
    use crate::approvals::swarm_writes::HOLD_MS;
    use fc_swarm_provider::machine::keeper::Keeper;
    use fc_swarm_provider::stores::manifests::Projection;
    let mut engine = managed();
    let mut io = Fake::default();
    engine.shared_mut().keeper = Keeper::new(site_feeds());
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
    let _ = engine.shared_mut().grants.lock().unwrap().revoke(SITE_BZZ);
    engine
        .grant_changed(&mut io, 0, SITE_BZZ, Projection::Connection)
        .unwrap();
    let op = |name: &str| format!(r#"{{"op":"{name}","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let identities = |engine: &mut Engine, io: &mut Fake, now, id, name: &str| {
        engine
            .op(
                io,
                now,
                id,
                ops::IDENTITIES,
                Some(&op(name)),
                ops::Caller::Shell,
            )
            .unwrap();
    };
    identities(&mut engine, &mut io, 0, 2, "grantFeedAccess");
    identities(&mut engine, &mut io, 5_000, 3, "hasFeedGrant");
    engine.tick(&mut io, HOLD_MS - 1).unwrap();
    assert!(io.answers.is_empty());
    engine.tick(&mut io, HOLD_MS).unwrap();
    assert_eq!(error_of(io.answer_of(2)).code, ErrorCode::Busy);
    assert!(io.answers.is_empty(), "the later op waits on");
    let feeds = io.feed_texts.len();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
    })
    .to_string();
    engine
        .response(&mut io, HOLD_MS + 1, fetch, Ok(&reply))
        .unwrap();
    let answered: Vec<u64> = io.answers.iter().map(|(id, _)| *id).collect();
    assert_eq!(answered, [1, 3]);
    assert_eq!(io.detached, [SITE_BZZ]);
    // The detach's revoke alone: the grant that ended `busy` made nothing.
    assert_eq!(io.feed_texts.len(), feeds + 1);
    assert_eq!(
        result_of(io.answer_of(3)),
        r#"{"result_typed":{"boolean":false}}"#
    );
    for id in 1..=3 {
        engine.written(&mut io, HOLD_MS + 1, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// A check of `SITE_BZZ` with its fetch out, and a user's change of its
/// publish rule waiting behind it to detach (which changes the record
/// alone): the fetch's ID.
fn detach_behind_a_check(engine: &mut Engine, io: &mut Fake) -> u64 {
    use fc_swarm_provider::stores::manifests::{Capability, Projection};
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
    let publish = Projection::AutoApprove(Capability::Publish);
    engine.grant_changed(io, 0, SITE_BZZ, publish).unwrap();
    fetch
}

/// The check's manifest, at `now`.
fn answer_the_check(engine: &mut Engine, io: &mut Fake, now: Ms, fetch: u64) {
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
    })
    .to_string();
    engine.response(io, now, fetch, Ok(&reply)).unwrap();
}

/// The last feed store text's `feedGranted` for `SITE_BZZ`.
fn feed_granted(text: &str) -> bool {
    let file: serde_json::Value = serde_json::from_str(text).unwrap();
    file["origins"][SITE_BZZ]["feedGranted"] == true
}

/// D17: a user's narrowing never fails for waiting. The chrome's
/// `revoke-feed-access`, waiting for a detach past `HOLD_MS`, runs then and
/// answers. It is made again in its place, after the detach: a feed grant
/// that something which came before the detach makes in between (made here
/// directly in the keeper) doesn't outlive it, and the record lets go of
/// the feed grant again, though the check wrote back the record it read.
/// Main's feed grant, queued behind the revoke, still waits for the detach,
/// then stands. The loop hears only of the user's change's detach.
#[test]
fn a_feed_revoke_past_its_bound_is_made_and_made_again_after_the_detach() {
    use crate::approvals::swarm_writes::HOLD_MS;
    use fc_swarm_provider::machine::keeper::{Keeper, Ticket};
    use fc_swarm_provider::stores::feeds::{FeedChange, Source};
    let mut engine = managed();
    let mut io = Fake::default();
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    let fetch = detach_behind_a_check(&mut engine, &mut io);
    let revoke = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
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
    let grant = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            1_000,
            3,
            ops::IDENTITIES,
            Some(&grant),
            ops::Caller::Shell,
        )
        .unwrap();
    engine.tick(&mut io, HOLD_MS - 1).unwrap();
    assert!(io.answers.is_empty());
    engine.tick(&mut io, HOLD_MS).unwrap();
    let text = result_of(io.answer_of(2));
    assert!(!text.contains("error"), "{text}");
    assert!(
        !feed_granted(io.feed_texts.last().unwrap()),
        "made at its bound"
    );
    assert!(io.answers.is_empty(), "the feed grant behind it waits");
    // Something that came before the detach grants the feed again.
    let site = JsString::from(SITE_BZZ);
    let again = FeedChange::GrantFeedAccess {
        key: site.clone(),
        source: Source::Manifest,
    };
    let _ = engine
        .shared_mut()
        .keeper
        .change(Ticket(u64::MAX - 1), again, 0, &mut |_| Ok(()));
    assert!(engine.shared_mut().keeper.store().has_feed_grant(&site));
    let texts = io.feed_texts.len();
    answer_the_check(&mut engine, &mut io, HOLD_MS + 500, fetch);
    let answered: Vec<u64> = io.answers.iter().map(|(id, _)| *id).collect();
    assert_eq!(answered, [1, 3]);
    assert_eq!(io.detached, [SITE_BZZ]);
    // The revoke again, then the grant behind it.
    let granted: Vec<bool> = io.feed_texts[texts..]
        .iter()
        .map(|t| feed_granted(t))
        .collect();
    assert_eq!(granted, [false, true]);
    let record: serde_json::Value =
        serde_json::from_str(&saved_record(&io, SITE_BZZ).unwrap()).unwrap();
    assert_eq!(record["detached"]["feedGrant"], true, "{record}");
    for id in 1..=3 {
        engine.written(&mut io, HOLD_MS + 500, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// D17: the chrome's manifest `disconnect`, waiting for a detach past
/// `HOLD_MS`, runs then and answers: the record goes, and the connection
/// and the feed grant with it. The check in flight writes back the record
/// it read, so the disconnect is made again in its place, after the
/// detach, and the record goes for good. A feed grant queued behind it
/// waits for that, then stands.
#[test]
fn a_manifest_disconnect_past_its_bound_is_made_and_made_again_after_the_detach() {
    use crate::approvals::swarm_writes::HOLD_MS;
    use fc_swarm_provider::machine::keeper::Keeper;
    let mut engine = managed();
    let mut io = Fake::default();
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    let fetch = detach_behind_a_check(&mut engine, &mut io);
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
    let grant = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            1_000,
            3,
            ops::IDENTITIES,
            Some(&grant),
            ops::Caller::Shell,
        )
        .unwrap();
    engine.tick(&mut io, HOLD_MS).unwrap();
    assert_eq!(
        result_of(io.answer_of(2)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert_eq!(saved_record(&io, SITE_BZZ), None);
    let connected = |engine: &mut Engine| {
        engine
            .shared_mut()
            .grants
            .lock()
            .unwrap()
            .entry(SITE_BZZ)
            .is_some()
    };
    assert!(!connected(&mut engine));
    assert!(io.answers.is_empty(), "the feed grant behind it waits");
    answer_the_check(&mut engine, &mut io, HOLD_MS + 500, fetch);
    let answered: Vec<u64> = io.answers.iter().map(|(id, _)| *id).collect();
    assert_eq!(answered, [1, 3]);
    assert_eq!(saved_record(&io, SITE_BZZ), None, "gone for good");
    assert!(!connected(&mut engine));
    assert!(feed_granted(io.feed_texts.last().unwrap()));
    assert_eq!(io.detached, [SITE_BZZ]);
    for id in 1..=3 {
        engine.written(&mut io, HOLD_MS + 500, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// D17 and a crash: the manifest store's journal the last run left (a
/// disconnect's, cut off before its commit) is replayed as the thread
/// starts, before any op: the record goes, the connection it finds is
/// taken back and told, the journal is committed, and the loop hears, so
/// it lets the connects it held meanwhile go. With the stores unmoved
/// there is nothing to replay, and the loop hears all the same.
#[test]
fn the_journal_a_crash_left_is_replayed_at_the_start() {
    let mut engine = managed();
    let mut io = Fake::default();
    let file = format!(
        r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}},"pending":{{"origin":"{SITE_BZZ}","record":null,"operations":[{{"projection":"feedGrant","enabled":false}},{{"projection":"connection","enabled":false}}]}}}}"#
    );
    engine
        .shared_mut()
        .manifests
        .load(Some(file.as_bytes()), || None)
        .unwrap();
    engine.recover(&mut io);
    assert!(io.recovered);
    assert_eq!(saved_record(&io, SITE_BZZ), None);
    assert!(!io.manifest_saves.last().unwrap().contains(r#""pending""#));
    assert!(
        engine
            .shared_mut()
            .grants
            .lock()
            .unwrap()
            .entry(SITE_BZZ)
            .is_none()
    );
    assert_eq!(io.changed, [SITE_BZZ]);
    let mut unmoved = Engine::new(
        Bounds::default(),
        Shared::new(grants(), Bindings::default()),
        true,
    );
    let mut io = Fake::default();
    unmoved.recover(&mut io);
    assert!(io.recovered);
    assert!(io.manifest_saves.is_empty());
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
