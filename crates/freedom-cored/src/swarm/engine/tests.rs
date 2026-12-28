//! The engine through a fake [`Io`]: the door, admission, the deadline,
//! the memory queue and `busy`, each release point, a cancel at each
//! stage, the live facts, a close's bound and main's malformed answers.

#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use fc_swarm_provider::machine::Form;
use fc_swarm_provider::machine::{UPLOAD_CHARGE, whole_charge};

const SITE: &str = "https://a.example";
const KIB: usize = 1024;

/// The streams' own tests (SWM-4 PR 6).
mod stream_tests;

/// Main's own methods' tests (SWM-4 PR 9).
mod shell_tests;
mod state_machine;

/// `deriveSharedSecrets`' secrets, from the vault to the frame, and what
/// they leave behind.
mod secrets_tests;

/// The writes that failed (a manifest save, a feed write, a permission
/// write), by the site whose transaction met them: a save's journal origin,
/// else the transaction in progress, from its journal's save until its
/// commit or its first failure (`""`: none). What can make a detach drop,
/// charged to that detach's attempt alone.
#[derive(Default)]
struct WriteFaults {
    by_site: BTreeMap<String, u64>,
    /// The origin of the journal whose transaction is in progress.
    transaction: Option<String>,
}

impl WriteFaults {
    /// A write failed: charged to `origin`, else to the transaction in
    /// progress, which it ends.
    fn met(&mut self, origin: Option<String>) {
        let site = origin
            .or_else(|| self.transaction.take())
            .unwrap_or_default();
        self.transaction = None;
        *self.by_site.entry(site).or_default() += 1;
    }

    /// The writes `site`'s transactions met.
    fn of(&self, site: &str) -> u64 {
        self.by_site.get(site).copied().unwrap_or(0)
    }
}

#[derive(Default)]
struct Fake {
    next: u64,
    /// What went to main: its ID, method and params.
    sent: Vec<(u64, &'static str, serde_json::Value, usize)>,
    cancels: Vec<u64>,
    checks: Vec<(u64, String, u64)>,
    name_cancels: Vec<u64>,
    answers: Vec<(u64, Answer)>,
    /// The gate is full: nothing goes.
    full: bool,
    /// The core's requests that may open a stream, with its codes.
    opens: BTreeMap<u64, Codes>,
    /// Main's replies to those, and whether each opened its stream.
    replied: Vec<(u64, Option<Option<u64>>)>,
    /// Credit for the core's requests' streams.
    credits: Vec<(u64, usize)>,
    /// The parts of the core's `swarm.body` answers.
    bodies: Vec<(u64, BodyOut)>,
    /// `swarm.body` refusals.
    refused: Vec<(u64, ErrorBody)>,
    /// The stream routes let go of.
    forgotten: Vec<StreamKey>,
    /// Work handed to the hashing pool.
    hashes: Vec<(u64, AskId, Job)>,
    /// `swarm-feeds.json`'s texts written, in order.
    feed_texts: Vec<String>,
    /// Every feed store write fails while set.
    fail_feeds: bool,
    /// The event loop's view of the Swarm stores, a clone of the engine's,
    /// where a test watches it: its refusal (`Some`) or readiness (`None`)
    /// recorded at each feed write and at each manifest read's start.
    status: Option<crate::grants::StoresUnread>,
    status_at_feed_writes: Vec<Option<serde_json::Value>>,
    status_at_reads: Vec<Option<serde_json::Value>>,
    /// The OS fails this many of the next reads of the manifest file.
    os_fails_next_reads: u32,
    /// How far the wall clock has moved on from its start.
    wall_later: u64,
    /// One-shot failures, each taking effect once per count: the next
    /// reads of the manifest's backup, the next saves' copy reads, the
    /// next manifest saves and the next feed writes.
    os_fails_next_backups: u32,
    os_fails_next_copies: u32,
    fail_next_saves: u32,
    fail_next_feeds: u32,
    /// Each draw of `random` distinct (a counter in its first bytes) where
    /// set, as the OS's are; else the same bytes each time.
    distinct_random: bool,
    /// Each draw of `random` the same 24 bytes, where set (#701's default
    /// before #704's distinct draws).
    same_random: bool,
    randoms: u64,
    /// `.bak` holds the previous primary, as each save that copies the
    /// file first leaves it, where set; else `backup` stays as given.
    backup_follows: bool,
    /// The next rereads of `swarm-feeds.json` the OS fails, before
    /// `reread` gives the file's store.
    reread_fails: u32,
    /// `swarm-manifest-grants.json` doesn't parse until a save rewrites
    /// it, as damage stays.
    damaged: bool,
    /// How many times `.bak` was read and found, the store loaded from it.
    backups_loaded: u32,
    /// Whether the last read of the manifest store's files (the file, the
    /// backup it needed, or a save's copy) was one the OS failed.
    last_manifest_read_failed: bool,
    /// `swarm-feeds.json` read again where it was unread: `None` while the
    /// OS still fails the read; how many times it was tried.
    reread: Option<FeedStore>,
    rereads: usize,
    /// The feed store's writes from this many made on fail, until
    /// cleared.
    fail_feeds_from: Option<usize>,
    /// The feed store's writes land, their directory flush failing.
    feeds_not_durable: bool,
    /// What a read of the feed store again finds: known to be the file's.
    reloads: Option<fc_swarm_provider::stores::feeds::FeedStore>,
    /// The history's statements run, in order.
    statements: Vec<Statement>,
    /// The vault's asks, by tag.
    vaults: Vec<(u64, VaultAsk)>,
    /// `approval.changed`'s keys, in order.
    changed: Vec<String>,
    /// `swarm-manifest-grants.json`'s texts saved, in order.
    manifest_saves: Vec<String>,
    /// Every save of `swarm-manifest-grants.json` fails.
    fail_manifests: bool,
    /// The saves from this many made on fail, until cleared.
    fail_saves_from: Option<usize>,
    /// How many saves that hold no pending journal (a transaction's
    /// commit, a record's own write) from now fail; a journal's save goes
    /// through.
    fail_commits: usize,
    /// Set once this many saves are made: the disk is gone from then on,
    /// for the saves after it and whatever else reads the flag.
    dies_after: Option<(usize, Arc<std::sync::atomic::AtomicBool>)>,
    /// `swarm-manifest-grants.json` read back as the last save left it.
    reads_saves: bool,
    /// How many reads of `swarm-manifest-grants.json` from now fail, as an
    /// unreadable file reads (`u32::MAX`: all of them).
    fail_reads: u32,
    /// The writes that failed, by the transaction that met them
    /// ([`WriteFaults`]), shared with the state machine's permission writer.
    write_faults: std::sync::Arc<std::sync::Mutex<WriteFaults>>,
    /// Every op answered, in order, never drained.
    answer_log: Vec<u64>,
    /// For each manifest save (by its index in `manifest_saves`), how many
    /// ops had answered before it: an op saves its journals, then answers,
    /// so within one engine call the next answered is the op that wrote it
    /// (the state machine's `engine_call`).
    save_answered: BTreeMap<usize, usize>,
    /// The OS fails every read of `swarm-manifest-grants.json`.
    os_fails_reads: bool,
    /// How many times `swarm-manifest-grants.json` was read.
    manifest_reads: usize,
    /// The OS fails every read of `swarm-manifest-grants.json.bak`.
    os_fails_backup: bool,
    /// A save that copies the file to `.bak` first fails as the OS fails
    /// that read.
    os_fails_copy: bool,
    /// `swarm-manifest-grants.json` is missing.
    primary_missing: bool,
    /// What `swarm-manifest-grants.json.bak` holds, if there is one.
    backup: Option<String>,
    /// The mining batches handed out, with their lane thread.
    batches: Vec<(u64, fc_swarm_provider::mining::Batch)>,
    /// The chain reads handed to the event loop, in order.
    chain_reads: Vec<crate::phone::ChainRead>,
}

impl Io for Fake {
    fn send(&mut self, outgoing: Outgoing) -> Sent {
        if self.full {
            return Sent::Wait;
        }
        self.next += 1;
        let params = serde_json::from_slice(&outgoing.params).unwrap();
        self.sent
            .push((self.next, outgoing.method, params, outgoing.reply_bound));
        if let Some(codes) = outgoing.opens {
            self.opens.insert(self.next, codes);
        }
        Sent::Id(self.next)
    }
    fn cancel(&mut self, core: u64) {
        self.cancels.push(core);
    }
    fn name_check(&mut self, tag: u64, binding: Binding, deadline_ms: u64) {
        self.checks
            .push((tag, binding.name().to_owned(), deadline_ms));
    }
    fn name_cancel(&mut self, tag: u64) {
        self.name_cancels.push(tag);
    }
    fn answer(&mut self, id: u64, answer: Answer) {
        self.answer_log.push(id);
        self.answers.push((id, answer));
    }
    fn wall_ms(&self) -> u64 {
        1_767_225_600_123 + self.wall_later
    }
    fn replied(&mut self, core: u64, head: Option<Option<u64>>) -> Result<bool, Fault> {
        assert!(self.opens.contains_key(&core), "a reply that opens nothing");
        self.replied.push((core, head));
        // As the duplex: a request the core cancelled retires.
        Ok(!self.cancels.contains(&core))
    }
    fn credit(&mut self, core: u64, bytes: usize) {
        self.credits.push((core, bytes));
    }
    fn body(&mut self, body: u64, out: BodyOut) {
        self.bodies.push((body, out));
    }
    fn body_refuse(&mut self, body: u64, error: ErrorBody) {
        self.refused.push((body, error));
    }
    fn forget(&mut self, key: StreamKey) {
        self.forgotten.push(key);
    }
    fn hash(&mut self, id: u64, ask: AskId, job: Job) {
        self.hashes.push((id, ask, job));
    }
    fn mine(&mut self, lane: u64, batch: fc_swarm_provider::mining::Batch) {
        self.batches.push((lane, batch));
    }
    fn reload_feeds(&mut self) -> Option<crate::swarm::stores::FeedsRead> {
        let known = |store| crate::swarm::stores::FeedsRead {
            store,
            known: true,
            durable: true,
        };
        // A feed file the OS failed to read: read again until it reads.
        self.rereads += 1;
        if self.reread_fails > 0 {
            self.reread_fails -= 1;
            return None;
        }
        if let Some(store) = self.reread.take() {
            return Some(known(store));
        }
        self.reloads.take().map(known)
    }

    fn write_feeds(&mut self, text: &str) -> Result<bool, JsString> {
        if let Some(status) = &self.status {
            let seen = status.ready().err().and_then(|refused| refused.data);
            self.status_at_feed_writes.push(seen);
        }
        let from = self
            .fail_feeds_from
            .is_some_and(|from| self.feed_texts.len() >= from);
        if self.fail_feeds || from {
            self.write_fault(None);
            return Err(JsString::from("disk full"));
        }
        if self.fail_next_feeds > 0 {
            self.fail_next_feeds -= 1;
            self.write_fault(None);
            return Err(JsString::from("disk full"));
        }
        self.feed_texts.push(text.to_owned());
        Ok(!self.feeds_not_durable)
    }
    fn save_manifests(&mut self, save: &Save) -> Result<(), crate::swarm::stores::SaveFailed> {
        use crate::swarm::stores::SaveFailed;
        use std::sync::atomic::Ordering;
        let dead = self
            .dies_after
            .as_ref()
            .is_some_and(|(_, dead)| dead.load(Ordering::SeqCst));
        let from = self
            .fail_saves_from
            .is_some_and(|from| self.manifest_saves.len() >= from);
        let origin = serde_json::from_str::<serde_json::Value>(&save.text)
            .ok()
            .and_then(|doc| doc["pending"]["origin"].as_str().map(str::to_owned));
        if self.fail_manifests || from || dead {
            self.write_fault(origin);
            return Err(SaveFailed::Write(JsString::from("ENOSPC")));
        }
        if save.backup
            && !self.manifest_saves.is_empty()
            && (self.os_fails_copy || self.os_fails_next_copies > 0)
        {
            self.os_fails_next_copies = self.os_fails_next_copies.saturating_sub(1);
            self.last_manifest_read_failed = true;
            self.write_fault(origin);
            return Err(SaveFailed::CopyUnread);
        }
        if self.fail_next_saves > 0 {
            self.fail_next_saves -= 1;
            self.write_fault(origin);
            return Err(SaveFailed::Write(JsString::from("ENOSPC")));
        }
        if self.fail_commits > 0
            && serde_json::from_str::<serde_json::Value>(&save.text)
                .is_ok_and(|doc| doc.get("pending").is_none_or(serde_json::Value::is_null))
        {
            self.fail_commits -= 1;
            self.write_fault(origin);
            return Err(SaveFailed::Write(JsString::from("ENOSPC")));
        }
        if self.backup_follows && save.backup {
            self.backup = self.manifest_saves.last().cloned();
        }
        self.damaged = false;
        // A journal saved starts its transaction; a save without one (its
        // commit) ends it.
        self.write_faults.lock().unwrap().transaction = origin;
        self.save_answered
            .insert(self.manifest_saves.len(), self.answer_log.len());
        self.manifest_saves.push(save.text.clone());
        if let Some((after, dead)) = &self.dies_after
            && self.manifest_saves.len() == *after
        {
            dead.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
    fn history(&mut self, statements: &[Statement]) -> Result<(), JsString> {
        self.statements.extend_from_slice(statements);
        Ok(())
    }
    fn history_insert(&mut self, statement: &Statement) -> Result<i64, JsString> {
        self.statements.push(statement.clone());
        Ok(i64::try_from(self.statements.len()).unwrap_or(i64::MAX))
    }
    fn vault(&mut self, tag: u64, ask: VaultAsk) {
        self.vaults.push((tag, ask));
    }
    fn chain_read(&mut self, read: crate::phone::ChainRead) {
        self.chain_reads.push(read);
    }
    fn read_manifests(&mut self) -> fc_swarm_provider::stores::manifests::FileRead {
        use fc_swarm_provider::stores::manifests::FileRead;
        self.manifest_reads += 1;
        if let Some(status) = &self.status {
            let seen = status.ready().err().and_then(|refused| refused.data);
            self.status_at_reads.push(seen);
        }
        if self.os_fails_reads {
            self.last_manifest_read_failed = true;
            return FileRead::Failed;
        }
        if self.os_fails_next_reads > 0 {
            self.os_fails_next_reads -= 1;
            self.last_manifest_read_failed = true;
            return FileRead::Failed;
        }
        self.last_manifest_read_failed = false;
        if self.damaged {
            return FileRead::Bytes(Vec::new());
        }
        if self.fail_reads > 0 {
            if self.fail_reads != u32::MAX {
                self.fail_reads -= 1;
            }
            // What an unreadable file gives the store, its backup
            // missing: `Unreadable`.
            return FileRead::Bytes(Vec::new());
        }
        if self.primary_missing || !self.reads_saves {
            return FileRead::Missing;
        }
        self.manifest_saves
            .last()
            .map_or(FileRead::Missing, |text| {
                FileRead::Bytes(text.clone().into_bytes())
            })
    }
    fn read_manifests_backup(&mut self) -> fc_swarm_provider::stores::manifests::FileRead {
        use fc_swarm_provider::stores::manifests::FileRead;
        if self.os_fails_backup || self.os_fails_next_backups > 0 {
            self.os_fails_next_backups = self.os_fails_next_backups.saturating_sub(1);
            self.last_manifest_read_failed = true;
            return FileRead::Failed;
        }
        if self.backup.is_some() {
            self.backups_loaded += 1;
        }
        FileRead::found(self.backup.clone().map(String::into_bytes))
    }
    /// A different 24 bytes each time, so two consents give two tokens.
    fn random(&mut self) -> Option<[u8; 24]> {
        let mut bytes = [7; 24];
        if self.same_random {
            return Some(bytes);
        }
        if self.distinct_random {
            self.randoms += 1;
            bytes[..8].copy_from_slice(&self.randoms.to_le_bytes());
            return Some(bytes);
        }
        self.randoms = self.randoms.wrapping_add(1);
        bytes = [self.randoms.to_le_bytes()[0].wrapping_add(6); 24];
        Some(bytes)
    }
    fn history_rows(&mut self, statement: &Statement) -> Result<Vec<Row>, JsString> {
        self.statements.push(statement.clone());
        Ok(Vec::new())
    }
    fn history_run(&mut self, statement: &Statement) -> Result<usize, JsString> {
        self.statements.push(statement.clone());
        Ok(0)
    }
    fn changed(&mut self, key: &str) {
        self.changed.push(key.to_owned());
    }
}

impl Fake {
    /// A write failed, met by `origin`'s transaction (a save's journal
    /// origin), else by the one in progress.
    fn write_fault(&mut self, origin: Option<String>) {
        self.write_faults.lock().unwrap().met(origin);
    }

    /// The last thing sent: its ID, method and params.
    fn last(&self) -> (u64, &'static str, serde_json::Value) {
        let (id, method, params, _) = self.sent.last().unwrap().clone();
        (id, method, params)
    }

    /// The answer to request `id`, taken.
    fn answer_of(&mut self, id: u64) -> Answer {
        let at = self
            .answers
            .iter()
            .position(|(answered, _)| *answered == id)
            .unwrap_or_else(|| panic!("no answer to {id}: {:?}", self.answers));
        self.answers.remove(at).1
    }
}

/// The Swarm grants: `SITE` connected, with the messaging grant.
fn grants() -> Arc<Mutex<SwarmStore>> {
    let mut store = SwarmStore::new();
    let _ = store.connect(SITE, 1);
    let _ = store.grant_messaging(SITE, 1);
    Arc::new(Mutex::new(store))
}

fn engine(bounds: Bounds) -> Engine {
    Engine::new(bounds, Shared::new(grants(), Bindings::default()), true)
}

fn page(transport_key: Option<&str>) -> PageContext {
    PageContext {
        origin: SITE.to_owned(),
        top_origin: SITE.to_owned(),
        frame: 1,
        navigation: 1,
        agent: Some(false),
        transport_key: transport_key.map(str::to_owned),
    }
}

fn params(method: &str, params: Value, deadline_ms: Option<u64>) -> Result<Params, &'static str> {
    Ok(Params {
        method: Value::str(method),
        params,
        approval: None,
        approved_owner: None,
        deadline_ms,
        describe: false,
        check: false,
    })
}

/// A content chunk and its reference.
fn chunk() -> (Vec<u8>, String) {
    let payload = b"hello swarm".to_vec();
    let span = (payload.len() as u64).to_le_bytes();
    let address = fc_swarm::verify::address_of(&span, &payload).unwrap();
    let mut wire = span.to_vec();
    wire.extend_from_slice(&payload);
    (wire, address.iter().map(|b| format!("{b:02x}")).collect())
}

fn read_chunk(reference: &str, deadline_ms: Option<u64>) -> Result<Params, &'static str> {
    params(
        "swarm_readChunk",
        Value::object([("reference", Value::str(reference))]),
        deadline_ms,
    )
}

fn ok_ready() -> &'static str {
    r#"{"ok":true}"#
}

fn whole(status: u16, body: &[u8]) -> String {
    serde_json::json!({
        "status": status,
        "status_text": if status == 200 { "OK" } else { "Not Found" },
        "headers": [],
        "body_base64": fc_swarm_provider::value::encode_base64(body),
    })
    .to_string()
}

/// Request `id`, a `readChunk`, to its node call: the engine and main's ID
/// for the call.
fn to_node_call(engine: &mut Engine, io: &mut Fake, id: u64, deadline_ms: Option<u64>) -> u64 {
    let (_, reference) = chunk();
    engine
        .request(
            io,
            0,
            id,
            read_chunk(&reference, deadline_ms),
            Some(page(None)),
        )
        .unwrap();
    let (ready, method, params) = io.last();
    assert_eq!(method, "shell.swarm_ready");
    assert_eq!(
        params,
        serde_json::json!({ "for": id, "check": "reachable" })
    );
    engine.response(io, 0, ready, Ok(ok_ready())).unwrap();
    let (call, method, params) = io.last();
    assert_eq!(method, "shell.swarm_api");
    assert_eq!(params["for"], id);
    assert_eq!(params["form"], "chunk");
    call
}

const BASE: usize = REQUEST_CHARGE;

fn call_charge() -> usize {
    whole_charge(Form::Chunk)
}

#[test]
fn a_read_runs_and_frees_each_charge_at_its_point() {
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    let call = to_node_call(&mut engine, &mut io, 7, None);
    // The base and the call's charge, reserved before the call went; the
    // reply's bound is the form's cap's base64 and the envelope.
    assert_eq!(engine.memory_used(), BASE + call_charge());
    assert_eq!(io.sent.last().unwrap().3, b64(ERROR_BODY) + ENVELOPE);
    let (wire, _) = chunk();
    engine
        .response(&mut io, 0, call, Ok(&whole(200, &wire)))
        .unwrap();
    let Answer::Result(text) = io.answer_of(7) else {
        panic!("a result")
    };
    assert!(text.starts_with(r#"{"result_typed":{"object":["#), "{text}");
    assert!(
        text.contains(r#"["data",{"string":"aGVsbG8gc3dhcm0="}]"#),
        "{text}"
    );
    // The call's charge went with the step that consumed its reply; the
    // base waits for the answer to be written.
    assert_eq!(engine.memory_used(), BASE);
    assert_eq!(engine.requests(), 0);
    engine.written(&mut io, 0, 7).unwrap();
    assert_eq!(engine.memory_used(), 0);
}

#[test]
fn the_door_answers_what_the_core_doesnt_run() {
    let mut io = Fake::default();
    // The Swarm grants haven't moved.
    let mut unmoved = Engine::new(
        Bounds::default(),
        Shared::new(grants(), Bindings::default()),
        false,
    );
    let (_, reference) = chunk();
    unmoved
        .request(
            &mut io,
            0,
            1,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    let Answer::Error(error) = io.answer_of(1) else {
        panic!()
    };
    assert_eq!(error.code, ErrorCode::NotMoved);
    assert_eq!(error.data, Some(serde_json::json!({ "store": "swarm" })));

    let mut engine = engine(Bounds::default());
    let cases = [
        ("swarm_listFeeds", ErrorCode::NotMoved),
        ("swarm_publishData", ErrorCode::NotMoved),
        ("swarm_getSigningIdentity", ErrorCode::NotMoved),
        ("swarm_unsubscribe", ErrorCode::InvalidArgument),
    ];
    for (id, (method, code)) in (10..).zip(cases) {
        engine
            .request(
                &mut io,
                0,
                id,
                params(method, Value::Undefined, None),
                Some(page(None)),
            )
            .unwrap();
        let Answer::Error(error) = io.answer_of(id) else {
            panic!("{method}")
        };
        assert_eq!(error.code, code, "{method}");
        if code == ErrorCode::NotMoved {
            assert_eq!(
                error.data,
                Some(serde_json::json!({ "store": "swarm_stores" }))
            );
        }
    }
    // Params main sent wrong, or no page.
    engine
        .request(&mut io, 0, 20, Err("bad"), Some(page(None)))
        .unwrap();
    assert!(matches!(io.answer_of(20), Answer::Error(e) if e.code == ErrorCode::InvalidArgument));
    engine
        .request(&mut io, 0, 21, read_chunk(&reference, None), None)
        .unwrap();
    assert!(matches!(io.answer_of(21), Answer::Error(e) if e.code == ErrorCode::InvalidArgument));
    // A method that isn't one runs: the machine answers it as the
    // reference does.
    engine
        .request(
            &mut io,
            0,
            22,
            params("swarm_mint", Value::Undefined, None),
            Some(page(None)),
        )
        .unwrap();
    assert_eq!(
        io.answer_of(22),
        Answer::Result(wire::error_typed(&Failure::bare(
            4200,
            "Unknown method: swarm_mint"
        )))
    );
    assert!(io.sent.is_empty());
    engine.written(&mut io, 0, 22).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// A grants writer that counts every call of it and never knows the file:
/// a request reads the grants again, through it, before anything else.
struct CountingWriter(Arc<std::sync::atomic::AtomicUsize>);

impl CountingWriter {
    fn count(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl GrantsWriter for CountingWriter {
    fn write(
        &mut self,
        _grants: &Mutex<SwarmStore>,
        _change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        self.count();
        GrantWritten {
            effect: GrantEffect::Unchanged,
            error: None,
            full: false,
        }
    }
    fn known(&self) -> bool {
        self.count();
        false
    }
    fn reload(&mut self, _grants: &Mutex<SwarmStore>, _wall_ms: u64) -> bool {
        self.count();
        false
    }
    fn refresh_claims(&mut self, _grants: &Mutex<SwarmStore>) {
        self.count();
    }
}

/// `swarm.describe`'s params check of a sign-in with `nonce`.
fn checked_sign_in(nonce: &str) -> Result<Params, &'static str> {
    Ok(Params {
        describe: true,
        check: true,
        ..params(
            "swarm_signIn",
            Value::object([("nonce", Value::str(nonce))]),
            None,
        )?
    })
}

/// The params check is answered at once, past the gates alone (core #766's
/// review, round 2): with every place taken and the queue full, a grants
/// writer that never knows its file, and the grants' lock held by another
/// thread, a short nonce gets its refusal and a valid one `null`, with no
/// place, memory or store read taken, and no wait on the lock. A request
/// then still waits its turn and reads the grants again first.
#[test]
fn a_params_check_takes_no_place_store_read_or_lock() {
    let grants = grants();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut shared = Shared::new(Arc::clone(&grants), Bindings::default());
    shared.grants_writer = Some(Box::new(CountingWriter(Arc::clone(&calls))));
    let mut engine = Engine::new(
        Bounds {
            running: 1,
            waiting: 1,
            ..Bounds::default()
        },
        shared,
        true,
    );
    let mut io = Fake::default();
    let (_, reference) = chunk();
    // Every place taken, and the queue full: a request is `busy`, and each
    // read the grants again through the writer.
    to_node_call(&mut engine, &mut io, 1, None);
    engine
        .request(
            &mut io,
            0,
            2,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    engine
        .request(
            &mut io,
            0,
            3,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    let busy = Answer::Result(wire::error_typed(&Failure::busy()));
    assert_eq!(io.answer_of(3), busy);
    let read = calls.load(std::sync::atomic::Ordering::SeqCst);
    assert!(read >= 3, "{read}");
    let held = (engine.memory_used(), engine.requests());
    let short = Answer::Result(wire::error_typed(&Failure::invalid_params(
        "nonce must be at least 8 alphanumeric characters",
        "invalid_params",
    )));
    let passes = Answer::Result(wire::result_typed(&Value::Null));
    let ask = |engine: &mut Engine, io: &mut Fake, id: u64| {
        engine
            .request(io, 0, id, checked_sign_in("abc1234"), Some(page(None)))
            .unwrap();
        assert_eq!(io.answer_of(id), short, "{id}");
        engine
            .request(io, 0, id + 1, checked_sign_in("abcd1234"), Some(page(None)))
            .unwrap();
        assert_eq!(io.answer_of(id + 1), passes, "{id}");
    };
    ask(&mut engine, &mut io, 10);
    // The grants' lock held by another thread, as a write holds it through
    // the file's write: answered all the same, without waiting for it.
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn({
        let grants = Arc::clone(&grants);
        move || {
            let _guard = grants.lock().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
        }
    });
    locked_rx.recv().unwrap();
    let started = std::time::Instant::now();
    ask(&mut engine, &mut io, 20);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "it waited for the lock"
    );
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    // Nothing taken, nothing read again; `swarm_unsubscribe`, which the
    // door keeps from a request, has nothing to check.
    assert_eq!((engine.memory_used(), engine.requests()), held);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), read);
    let unsubscribe = Ok(Params {
        describe: true,
        check: true,
        ..params("swarm_unsubscribe", Value::Object(Vec::new()), None).unwrap()
    });
    engine
        .request(&mut io, 0, 30, unsubscribe, Some(page(None)))
        .unwrap();
    assert_eq!(io.answer_of(30), passes);
    // A request still waits: busy again, the grants read again first.
    engine
        .request(
            &mut io,
            0,
            31,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    assert_eq!(io.answer_of(31), busy);
    assert!(calls.load(std::sync::atomic::Ordering::SeqCst) > read);
}

#[test]
fn admission_queues_then_answers_busy() {
    let mut engine = engine(Bounds {
        running: 1,
        waiting: 1,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    let (_, reference) = chunk();
    let call = to_node_call(&mut engine, &mut io, 1, None);
    // The second waits for a place: nothing of it goes.
    engine
        .request(
            &mut io,
            0,
            2,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    assert_eq!(io.sent.len(), 2);
    assert_eq!(engine.memory_used(), BASE + call_charge());
    // The third finds the queue full: 4900 busy inside `{ error_typed }`.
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
    // With no room to wait, a request still runs while a place is free.
    let mut direct = super::Engine::new(
        Bounds {
            running: 1,
            waiting: 0,
            ..Bounds::default()
        },
        Shared::new(grants(), Bindings::default()),
        true,
    );
    let mut other = Fake::default();
    to_node_call(&mut direct, &mut other, 1, None);
    direct
        .request(
            &mut other,
            0,
            2,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    assert_eq!(
        other.answer_of(2),
        Answer::Result(wire::error_typed(&Failure::busy()))
    );
    // The first's answer frees its place: the second starts.
    let (wire, _) = chunk();
    engine
        .response(&mut io, 0, call, Ok(&whole(200, &wire)))
        .unwrap();
    assert!(matches!(io.answer_of(1), Answer::Result(_)));
    let (_, method, params) = io.last();
    assert_eq!(method, "shell.swarm_ready");
    assert_eq!(params["for"], 2);
}

#[test]
fn the_deadline_cancels_and_main_s_answer_frees_the_call() {
    for terminal in [
        Err(r#"{"code":"cancelled","message":"Cancelled"}"#.to_owned()),
        Ok(whole(200, &chunk().0)),
    ] {
        let mut engine = engine(Bounds::default());
        let mut io = Fake::default();
        let call = to_node_call(&mut engine, &mut io, 1, Some(1000));
        assert_eq!(engine.next_due(), Some(1000));
        engine.tick(&mut io, 999).unwrap();
        assert!(io.answers.is_empty());
        engine.tick(&mut io, 1000).unwrap();
        // The page's timer: `cancelled`, and the call cancelled at main.
        assert_eq!(io.answer_of(1), cancelled());
        assert_eq!(io.cancels, vec![call]);
        // Answered and written: the base goes. The call keeps its charge
        // until main's terminal answer (D13), and the request its record.
        engine.written(&mut io, 1000, 1).unwrap();
        assert_eq!(engine.memory_used(), call_charge());
        assert_eq!(engine.requests(), 1);
        let terminal = terminal
            .as_ref()
            .map(String::as_str)
            .map_err(String::as_str);
        engine.response(&mut io, 1001, call, terminal).unwrap();
        assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
        assert!(io.answers.is_empty(), "one answer");
    }
}

/// A request ended at its deadline, its answer written, while main still
/// owes its cancelled call's answer: its base is another request's to take
/// meanwhile; the call's charge goes only with main's late answer.
#[test]
fn an_ended_request_s_base_goes_before_its_cancelled_call_s_answer() {
    // One base and one call.
    let mut engine = engine(Bounds {
        memory: BASE + call_charge(),
        ..Bounds::default()
    });
    let mut io = Fake::default();
    let call = to_node_call(&mut engine, &mut io, 1, Some(1000));
    engine.tick(&mut io, 1000).unwrap();
    assert_eq!(io.answer_of(1), cancelled());
    // A second request finds no room for its base while the first's is
    // held.
    let (_, reference) = chunk();
    engine
        .request(
            &mut io,
            1000,
            2,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    assert_eq!(io.sent.len(), 2, "the second waits for its base");
    // The first's answer written: its base goes to the second, which
    // starts before main's late answer to the cancelled call.
    engine.written(&mut io, 1001, 1).unwrap();
    let (ready, method, params) = io.last();
    assert_eq!(
        (method, params["for"].as_u64()),
        ("shell.swarm_ready", Some(2))
    );
    assert_eq!(engine.memory_used(), BASE + call_charge());
    assert_eq!(engine.requests(), 2);
    // The late answer frees the call's charge and the first's record.
    engine
        .response(
            &mut io,
            1002,
            call,
            Err(r#"{"code":"cancelled","message":"Cancelled"}"#),
        )
        .unwrap();
    assert_eq!(engine.memory_used(), BASE);
    assert_eq!(engine.requests(), 1);
    // The second runs on: its call takes the freed charge.
    engine
        .response(&mut io, 1003, ready, Ok(ok_ready()))
        .unwrap();
    assert_eq!(io.last().1, "shell.swarm_api");
    assert_eq!(engine.memory_used(), BASE + call_charge());
}

#[test]
fn a_charge_waits_first_in_first_out_and_its_deadline_is_busy() {
    // Two bases and one call.
    let mut engine = engine(Bounds {
        memory: 2 * BASE + call_charge(),
        ..Bounds::default()
    });
    let mut io = Fake::default();
    let call = to_node_call(&mut engine, &mut io, 1, None);
    let (_, reference) = chunk();
    engine
        .request(
            &mut io,
            0,
            2,
            read_chunk(&reference, Some(5000)),
            Some(page(None)),
        )
        .unwrap();
    let (ready, _, _) = io.last();
    engine.response(&mut io, 0, ready, Ok(ok_ready())).unwrap();
    // Its call waits for memory: nothing goes.
    assert_eq!(io.last().1, "shell.swarm_ready");
    assert!(stages(&engine, 2).contains("Memory"));
    // A third request's base fits nowhere either: it waits behind.
    engine
        .request(
            &mut io,
            0,
            3,
            read_chunk(&reference, Some(9000)),
            Some(page(None)),
        )
        .unwrap();
    assert_eq!(io.sent.len(), 3);
    // At its deadline, the waiting charge is `busy`; its withdrawal lets
    // the third's base in.
    engine.tick(&mut io, 5000).unwrap();
    assert_eq!(
        io.answer_of(2),
        Answer::Result(wire::error_typed(&Failure::busy()))
    );
    engine.written(&mut io, 5000, 2).unwrap();
    assert_eq!(io.last().2["for"], 3);
    // The first's reply frees its call: the third's goes once it asks.
    engine
        .response(&mut io, 5001, call, Ok(&whole(200, &chunk().0)))
        .unwrap();
    let (ready, _, _) = io.last();
    engine
        .response(&mut io, 5001, ready, Ok(ok_ready()))
        .unwrap();
    assert_eq!(io.last().1, "shell.swarm_api");
    assert_eq!(io.last().2["for"], 3);
}

#[test]
fn a_cancel_at_each_stage_leaves_no_ask_open_and_no_charge_held() {
    let (_, reference) = chunk();
    // Waiting for a place, and for its base.
    {
        let mut engine = engine(Bounds {
            running: 1,
            memory: BASE + call_charge(),
            ..Bounds::default()
        });
        let mut io = Fake::default();
        let call = to_node_call(&mut engine, &mut io, 1, None);
        engine
            .request(
                &mut io,
                0,
                2,
                read_chunk(&reference, None),
                Some(page(None)),
            )
            .unwrap();
        engine.cancel(&mut io, 0, 2).unwrap();
        assert_eq!(io.answer_of(2), cancelled());
        engine.cancel(&mut io, 0, 1).unwrap();
        assert_eq!(io.answer_of(1), cancelled());
        engine
            .response(
                &mut io,
                0,
                call,
                Err(r#"{"code":"cancelled","message":"Cancelled"}"#),
            )
            .unwrap();
        engine.written(&mut io, 0, 1).unwrap();
        assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
    }
    {
        let mut engine = engine(Bounds {
            memory: BASE + call_charge(),
            ..Bounds::default()
        });
        let mut io = Fake::default();
        let call = to_node_call(&mut engine, &mut io, 1, None);
        // No room for the second's base.
        engine
            .request(
                &mut io,
                0,
                2,
                read_chunk(&reference, None),
                Some(page(None)),
            )
            .unwrap();
        assert_eq!(io.sent.len(), 2);
        engine.cancel(&mut io, 0, 2).unwrap();
        assert_eq!(io.answer_of(2), cancelled());
        engine
            .response(&mut io, 0, call, Ok(&whole(200, &chunk().0)))
            .unwrap();
        engine.written(&mut io, 0, 1).unwrap();
        assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
        assert_eq!(io.sent.len(), 2, "the cancelled one never started");
    }
    // Its readiness check sent; its call waiting for memory, for a slot,
    // for the gate, and sent.
    for stage in ["ready", "memory", "slot", "gate", "sent"] {
        let mut engine = engine(Bounds {
            memory: 3 * BASE + call_charge(),
            api: 1,
            ..Bounds::default()
        });
        let mut io = Fake::default();
        let first = to_node_call(&mut engine, &mut io, 1, None);
        engine
            .request(
                &mut io,
                0,
                2,
                read_chunk(&reference, None),
                Some(page(None)),
            )
            .unwrap();
        let (ready, _, _) = io.last();
        let mut open = vec![first];
        match stage {
            "ready" => open.push(ready),
            "memory" => {
                // The first's call holds all the room for calls.
                engine.response(&mut io, 0, ready, Ok(ok_ready())).unwrap();
                assert!(stages(&engine, 2).contains("Memory"), "{stage}");
            }
            "slot" => {
                engine.memory = Pool::new(usize::MAX, usize::MAX);
                engine.memory.reserve(Waiter::Base(1), BASE);
                engine.memory.reserve(Waiter::Base(2), BASE);
                engine
                    .memory
                    .reserve(Waiter::Ask(1, AskId(2)), call_charge());
                engine.response(&mut io, 0, ready, Ok(ok_ready())).unwrap();
                assert!(stages(&engine, 2).contains("Slot"), "{stage}");
            }
            "gate" => {
                engine.bounds.api = 2;
                io.full = true;
                engine.memory = Pool::new(usize::MAX, usize::MAX);
                engine.memory.reserve(Waiter::Base(1), BASE);
                engine.memory.reserve(Waiter::Base(2), BASE);
                engine
                    .memory
                    .reserve(Waiter::Ask(1, AskId(2)), call_charge());
                engine.response(&mut io, 0, ready, Ok(ok_ready())).unwrap();
                assert!(stages(&engine, 2).contains("Outbox"), "{stage}");
            }
            _ => {
                engine.bounds.api = 2;
                engine.memory = Pool::new(usize::MAX, usize::MAX);
                engine.memory.reserve(Waiter::Base(1), BASE);
                engine.memory.reserve(Waiter::Base(2), BASE);
                engine
                    .memory
                    .reserve(Waiter::Ask(1, AskId(2)), call_charge());
                engine.response(&mut io, 0, ready, Ok(ok_ready())).unwrap();
                let (call, method, _) = io.last();
                assert_eq!(method, "shell.swarm_api");
                open.push(call);
            }
        }
        engine.cancel(&mut io, 0, 2).unwrap();
        assert_eq!(io.answer_of(2), cancelled(), "{stage}");
        io.full = false;
        engine.cancel(&mut io, 0, 1).unwrap();
        assert_eq!(io.answer_of(1), cancelled(), "{stage}");
        // Main answers each cancelled ask; nothing else was sent.
        let mut cancels = io.cancels.clone();
        cancels.sort_unstable();
        open.sort_unstable();
        assert_eq!(cancels, open, "{stage}");
        for core in open {
            engine
                .response(
                    &mut io,
                    0,
                    core,
                    Err(r#"{"code":"cancelled","message":"Cancelled"}"#),
                )
                .unwrap();
        }
        engine.written(&mut io, 0, 1).unwrap();
        engine.written(&mut io, 0, 2).unwrap();
        engine.room(&mut io, 0).unwrap();
        assert_eq!(
            (engine.memory_used(), engine.requests(), engine.api_open),
            (0, 0, 0),
            "{stage}"
        );
        assert!(
            engine.sent.is_empty() && engine.outbox.is_empty(),
            "{stage}"
        );
    }
}

/// `getUploadStatus` of a tag the site owns: the tag read, then the live
/// facts: a name check, then main's recheck.
fn upload_status(engine: &mut Engine, io: &mut Fake, id: u64, binding: Option<&str>) -> u64 {
    engine.shared_mut().tags.set(7, JsString::from(SITE));
    engine
        .request(
            io,
            0,
            id,
            params(
                "swarm_getUploadStatus",
                Value::object([("tagUid", Value::int(7))]),
                Some(60_000),
            ),
            Some(page(binding)),
        )
        .unwrap();
    let (call, method, params) = io.last();
    assert_eq!(method, "shell.swarm_api");
    assert_eq!(params["path"], "/tags/7");
    let tag = br#"{"uid":7,"split":4,"seen":0,"stored":4,"sent":4,"synced":4,"address":"","startedAt":"2026-01-01T00:00:00Z"}"#;
    engine.response(io, 10, call, Ok(&whole(200, tag))).unwrap();
    call
}

#[test]
fn the_live_facts_check_the_name_then_ask_main() {
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    upload_status(&mut engine, &mut io, 1, Some("ipns://k51abc"));
    // The name first, within what is left of the request's time.
    let (tag, name, deadline) = io.checks.pop().unwrap();
    assert_eq!(tag & NAME_TAG, NAME_TAG);
    assert_eq!((name.as_str(), deadline), (SITE, 60_000 - 10));
    let sent = io.sent.len();
    engine
        .named(&mut io, 20, tag, crate::eip1193::Verdict::Holds)
        .unwrap();
    // Then main's recheck of the document.
    let (recheck, method, params) = io.last();
    assert_eq!(io.sent.len(), sent + 1);
    assert_eq!(method, "approval.recheck");
    assert_eq!(params["request"], 1);
    assert_eq!(params["page"]["transport_key"], "ipns://k51abc");
    engine
        .response(&mut io, 21, recheck, Ok(r#"{"live":true,"agent":false}"#))
        .unwrap();
    let Answer::Result(text) = io.answer_of(1) else {
        panic!()
    };
    assert!(text.starts_with(r#"{"result_typed":"#), "{text}");
    assert!(!text.contains("no_address"), "{text}");

    // A name that moved answers with no recheck: NO_ADDRESS.
    upload_status(&mut engine, &mut io, 2, Some("ipns://k51abc"));
    let (tag, _, _) = io.checks.pop().unwrap();
    let sent = io.sent.len();
    engine
        .named(&mut io, 20, tag, crate::eip1193::Verdict::Fails)
        .unwrap();
    assert_eq!(io.sent.len(), sent);
    let Answer::Result(text) = io.answer_of(2) else {
        panic!()
    };
    assert!(text.contains("no_address"), "{text}");

    // No binding: main's recheck alone; a document gone is NO_ADDRESS.
    upload_status(&mut engine, &mut io, 3, None);
    assert!(io.checks.is_empty());
    let (recheck, method, _) = io.last();
    assert_eq!(method, "approval.recheck");
    engine
        .response(&mut io, 21, recheck, Ok(r#"{"live":false,"agent":false}"#))
        .unwrap();
    let Answer::Result(text) = io.answer_of(3) else {
        panic!()
    };
    assert!(text.contains("no_address"), "{text}");

    // Main refusing the recheck itself refuses the effect, as APR-5 does;
    // an answer of no known shape ends the connection.
    upload_status(&mut engine, &mut io, 5, None);
    let (recheck, _, _) = io.last();
    engine
        .response(
            &mut io,
            21,
            recheck,
            Err(r#"{"code":"not_authorized","message":"no such request"}"#),
        )
        .unwrap();
    let Answer::Result(text) = io.answer_of(5) else {
        panic!()
    };
    assert!(text.contains("no_address"), "{text}");
    engine.written(&mut io, 22, 5).unwrap();

    // Cancelled while its name is checked: the check is withdrawn. (Another
    // document: the moved name above ended this one's binding.)
    upload_status(&mut engine, &mut io, 4, Some("ipns://k51def"));
    let (tag, _, _) = io.checks.pop().unwrap();
    engine.cancel(&mut io, 30, 4).unwrap();
    assert_eq!(io.name_cancels, vec![tag]);
    assert_eq!(io.answer_of(4), cancelled());
    // A verdict that crossed the cancel changes nothing.
    engine
        .named(&mut io, 31, tag, crate::eip1193::Verdict::Holds)
        .unwrap();
    for id in 1..=4 {
        engine.written(&mut io, 40, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// The page's document, as the ended-binding record names it.
fn document() -> Document {
    Document::new(SITE, "ipns://k51abc", 1, 1)
}

/// A failed check ends the document's binding for good, for every later
/// check of either family (D1): a lookup that holds afterwards, a late one
/// among them, can't revive it; a binding the loop's EIP-1193 check ended
/// refuses with nothing resolved; a failure here is the loop's to read.
#[test]
fn a_failed_name_check_ends_the_binding_for_every_family() {
    let bindings = Bindings::default();
    let mut engine = Engine::new(
        Bounds::default(),
        Shared::new(grants(), bindings.clone()),
        true,
    );
    let mut io = Fake::default();
    // Two requests of one document, each with its lookup out.
    upload_status(&mut engine, &mut io, 1, Some("ipns://k51abc"));
    upload_status(&mut engine, &mut io, 2, Some("ipns://k51abc"));
    let (late, _, _) = io.checks.pop().unwrap();
    let (first, _, _) = io.checks.pop().unwrap();
    let sent = io.sent.len();
    engine
        .named(&mut io, 20, first, crate::eip1193::Verdict::Fails)
        .unwrap();
    // The loop's EIP-1193 checks read the ended binding.
    assert!(bindings.has(&document()));
    // The late lookup holds: the binding stays ended, and no recheck goes.
    engine
        .named(&mut io, 21, late, crate::eip1193::Verdict::Holds)
        .unwrap();
    assert_eq!(io.sent.len(), sent, "no recheck");
    for id in [1, 2] {
        let Answer::Result(text) = io.answer_of(id) else {
            panic!()
        };
        assert!(text.contains("no_address"), "{id}: {text}");
    }
    // The document's next request resolves nothing.
    upload_status(&mut engine, &mut io, 3, Some("ipns://k51abc"));
    assert!(io.checks.is_empty(), "nothing resolved");
    assert_eq!(io.sent.len(), sent + 1, "its tag read only");
    let Answer::Result(text) = io.answer_of(3) else {
        panic!()
    };
    assert!(text.contains("no_address"), "{text}");
    // A new document of the same page binds again.
    assert!(!bindings.has(&Document::new(SITE, "ipns://k51abc", 1, 2)));

    // A binding the loop ended (an EIP-1193 check that failed): the swarm
    // thread's check fails with nothing resolved.
    let bindings = Bindings::default();
    bindings.end(&document());
    let mut engine = Engine::new(
        Bounds::default(),
        Shared::new(grants(), bindings.clone()),
        true,
    );
    let mut io = Fake::default();
    upload_status(&mut engine, &mut io, 1, Some("ipns://k51abc"));
    assert!(io.checks.is_empty());
    let Answer::Result(text) = io.answer_of(1) else {
        panic!()
    };
    assert!(text.contains("no_address"), "{text}");

    // Ended while main's recheck is out: read again as its answer comes.
    let bindings = Bindings::default();
    let mut engine = Engine::new(
        Bounds::default(),
        Shared::new(grants(), bindings.clone()),
        true,
    );
    let mut io = Fake::default();
    upload_status(&mut engine, &mut io, 1, Some("ipns://k51abc"));
    let (tag, _, _) = io.checks.pop().unwrap();
    engine
        .named(&mut io, 20, tag, crate::eip1193::Verdict::Holds)
        .unwrap();
    let (recheck, method, _) = io.last();
    assert_eq!(method, "approval.recheck");
    bindings.end(&document());
    engine
        .response(&mut io, 21, recheck, Ok(r#"{"live":true,"agent":false}"#))
        .unwrap();
    let Answer::Result(text) = io.answer_of(1) else {
        panic!()
    };
    assert!(text.contains("no_address"), "{text}");

    // The request's deadline on naming's clock ends no binding; a
    // transport key that isn't `ipns://<key>` fails with nothing resolved,
    // and ends none either.
    let bindings = Bindings::default();
    let mut engine = Engine::new(
        Bounds::default(),
        Shared::new(grants(), bindings.clone()),
        true,
    );
    let mut io = Fake::default();
    upload_status(&mut engine, &mut io, 1, Some("ipns://k51abc"));
    let (tag, _, _) = io.checks.pop().unwrap();
    engine
        .named(&mut io, 20, tag, crate::eip1193::Verdict::Deadline)
        .unwrap();
    assert_eq!(io.answer_of(1), cancelled());
    assert!(!bindings.has(&document()));
    upload_status(&mut engine, &mut io, 2, Some("ipns://k5_1"));
    assert!(io.checks.is_empty());
    let Answer::Result(text) = io.answer_of(2) else {
        panic!()
    };
    assert!(text.contains("no_address"), "{text}");
    assert!(!bindings.has(&Document::new(SITE, "ipns://k5_1", 1, 1)));
}

/// An answer handled at or after its request's deadline is the deadline's
/// (Codex round 2 on #498): a naming verdict that fails then answers
/// `cancelled` and ends no binding, as a deadline ends nothing, and main's
/// recheck then lets no effect go.
#[test]
fn an_answer_at_the_deadline_is_the_deadline_s() {
    let bindings = Bindings::default();
    let mut engine = Engine::new(
        Bounds::default(),
        Shared::new(grants(), bindings.clone()),
        true,
    );
    let mut io = Fake::default();
    // A 60,000 ms request whose name check is out when its deadline comes,
    // and whose verdict the thread handles at it, before any tick.
    upload_status(&mut engine, &mut io, 1, Some("ipns://k51abc"));
    let (tag, _, _) = io.checks.pop().unwrap();
    engine
        .named(&mut io, 60_000, tag, crate::eip1193::Verdict::Fails)
        .unwrap();
    assert_eq!(io.answer_of(1), cancelled());
    assert!(!bindings.has(&document()), "a deadline ends no binding");
    assert_eq!(io.name_cancels, vec![tag]);

    // Main's recheck answered at the deadline: `cancelled`, not the
    // effect's answer.
    upload_status(&mut engine, &mut io, 2, Some("ipns://k51abc"));
    let (tag, _, _) = io.checks.pop().unwrap();
    engine
        .named(&mut io, 20, tag, crate::eip1193::Verdict::Holds)
        .unwrap();
    let (recheck, method, _) = io.last();
    assert_eq!(method, "approval.recheck");
    engine
        .response(
            &mut io,
            60_000,
            recheck,
            Ok(r#"{"live":true,"agent":false}"#),
        )
        .unwrap();
    assert_eq!(io.answer_of(2), cancelled());
    assert!(io.answers.is_empty(), "one answer");
    for id in [1, 2] {
        engine.written(&mut io, 60_001, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// A PSS subscription to its open: the subscribe check, the guard's live
/// facts, then main's open.
fn subscribed(engine: &mut Engine, io: &mut Fake, id: u64) -> u64 {
    engine
        .request(
            io,
            0,
            id,
            params(
                "swarm_subscribe",
                Value::object([("kind", Value::str("pss")), ("topic", Value::str("chat"))]),
                None,
            ),
            Some(page(None)),
        )
        .unwrap();
    let (ready, method, params) = io.last();
    assert_eq!(
        (method, &params["check"]),
        ("shell.swarm_ready", &"subscribe".into())
    );
    engine.response(io, 0, ready, Ok(ok_ready())).unwrap();
    let (recheck, method, _) = io.last();
    assert_eq!(method, "approval.recheck");
    engine
        .response(io, 0, recheck, Ok(r#"{"live":true,"agent":false}"#))
        .unwrap();
    let (open, method, params) = io.last();
    assert_eq!(method, "shell.swarm_subscribe");
    assert_eq!(params["kind"], "pss");
    assert_eq!(params["for"], id);
    open
}

#[test]
fn a_subscription_opens_inside_the_request_and_its_close_is_bounded() {
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    let open = subscribed(&mut engine, &mut io, 1);
    engine
        .response(&mut io, 0, open, Ok(r#"{"id":"sub-1"}"#))
        .unwrap();
    // The live facts again once it is open; the document has gone, so main
    // closes it, and only then does the page get NO_ADDRESS.
    let (recheck, _, _) = io.last();
    engine
        .response(&mut io, 0, recheck, Ok(r#"{"live":false,"agent":false}"#))
        .unwrap();
    let (close, method, params) = io.last();
    assert_eq!(method, "shell.swarm_unsubscribe");
    assert_eq!(params, serde_json::json!({ "id": "sub-1" }));
    assert!(io.answers.is_empty());
    assert_eq!(
        engine.next_due(),
        Some(fc_swarm_provider::machine::CLOSE_BOUND_MS)
    );
    engine.response(&mut io, 5, close, Ok("{}")).unwrap();
    let Answer::Result(text) = io.answer_of(1) else {
        panic!()
    };
    assert!(text.contains("no_address"), "{text}");
    engine.written(&mut io, 5, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));

    // A close main doesn't answer within its bound ends the connection.
    let open = subscribed(&mut engine, &mut io, 2);
    engine.cancel(&mut io, 100, 2).unwrap();
    assert_eq!(io.answer_of(2), cancelled());
    assert_eq!(io.cancels, vec![open]);
    // The open answers after the cancel: what it opened is closed.
    engine
        .response(&mut io, 200, open, Ok(r#"{"id":"sub-2"}"#))
        .unwrap();
    let (_, method, params) = io.last();
    assert_eq!(method, "shell.swarm_unsubscribe");
    assert_eq!(params["id"], "sub-2");
    engine.tick(&mut io, 200 + 59_999).unwrap();
    assert_eq!(
        engine.tick(&mut io, 200 + 60_000),
        Err(Fault("swarm_close_unanswered"))
    );
}

#[test]
fn main_s_malformed_answers_end_the_connection() {
    let (_, reference) = chunk();
    let mut io = Fake::default();
    let ready_of = |engine: &mut Engine, io: &mut Fake, id: u64| {
        engine
            .request(io, 0, id, read_chunk(&reference, None), Some(page(None)))
            .unwrap();
        io.last().0
    };
    let mut engine = engine(Bounds::default());
    let ready = ready_of(&mut engine, &mut io, 1);
    assert_eq!(
        engine.response(&mut io, 0, ready, Ok(r#"{"ok":"yes"}"#)),
        Err(Fault("swarm_reply"))
    );
    let ready = ready_of(&mut engine, &mut io, 2);
    // A refusal of a check that wasn't cancelled.
    assert_eq!(
        engine.response(
            &mut io,
            0,
            ready,
            Err(r#"{"code":"cancelled","message":"Cancelled"}"#)
        ),
        Err(Fault("swarm_reply"))
    );
    // An answer to nothing the thread asked.
    assert_eq!(
        engine.response(&mut io, 0, 999, Ok(ok_ready())),
        Err(Fault("swarm_unsolicited"))
    );
    // A chunk past its form's cap: the machine's bound, a protocol error.
    let call = to_node_call(&mut engine, &mut io, 3, None);
    assert_eq!(
        engine.response(&mut io, 0, call, Ok(&whole(200, &[0; 4202]))),
        Err(Fault("swarm_reply_bounds"))
    );
    // Main's grammar refusing a call is the method's internal error, not a
    // protocol error.
    let call = to_node_call(&mut engine, &mut io, 4, None);
    engine
        .response(
            &mut io,
            0,
            call,
            Err(r#"{"code":"invalid_argument","message":"m","data":{"rule":"value"}}"#),
        )
        .unwrap();
    assert_eq!(
        io.answer_of(4),
        Answer::Result(wire::error_typed(&Failure::internal_error()))
    );
}

#[test]
fn a_topic_and_an_upload_turn_go_in_order() {
    let mut locks: Locks<u32> = Locks::default();
    let topic = [1; 32];
    assert!(locks.take(topic, 1, 10));
    assert!(locks.take(topic, 1, 11), "its holder asks again");
    assert!(!locks.take(topic, 2, 20));
    assert!(!locks.take(topic, 3, 30));
    assert!(locks.take([2; 32], 4, 40));
    // The second waiter went before its turn: the third gets it.
    assert_eq!(
        locks.release(topic, 1, |w| (*w != 20).then_some(u64::from(*w / 10))),
        Some(30)
    );
    assert_eq!(locks.release(topic, 1, |_| Some(9)), None, "not its holder");
    assert_eq!(locks.release(topic, 3, |_| Some(9)), None);
    assert_eq!(locks.held(), 1);

    // Through the engine: a request's topic is its until its answer, and
    // an upload's turn holds its charge until then too.
    let mut engine = engine(Bounds {
        uploads: 1,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    let call = to_node_call(&mut engine, &mut io, 1, None);
    let (_, reference) = chunk();
    engine
        .request(
            &mut io,
            0,
            2,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    engine.ask(&mut io, 0, 1, AskId(50), Need::Lock(topic), 0);
    engine.ask(&mut io, 0, 2, AskId(50), Need::Lock(topic), 0);
    engine.ask(&mut io, 0, 1, AskId(51), Need::Upload, UPLOAD_CHARGE);
    engine.ask(&mut io, 0, 2, AskId(51), Need::Upload, UPLOAD_CHARGE);
    let ready: Vec<_> = engine
        .ready
        .drain(..)
        .map(|(id, ask, _)| (id, ask))
        .collect();
    assert_eq!(ready, vec![(1, AskId(50)), (1, AskId(51))]);
    assert_eq!(engine.topics_held(), 1);
    assert_eq!(
        engine.memory_used(),
        2 * BASE + call_charge() + 2 * UPLOAD_CHARGE
    );
    assert!(stages(&engine, 2).contains("Turn"));
    // The first's answer hands both on to the second, and frees its
    // upload's charge.
    engine.end_holdings(&mut io, 1);
    let ready: Vec<_> = engine
        .ready
        .iter()
        .map(|(id, ask, _)| (*id, *ask))
        .collect();
    assert_eq!(ready, vec![(2, AskId(51)), (2, AskId(50))]);
    assert_eq!(
        engine.memory_used(),
        2 * BASE + call_charge() + UPLOAD_CHARGE
    );
    let _ = call;
}

/// A site's storage turn (#1416's per-origin add queue, which the core's
/// descriptions share: deviation `storage-describe-serial`): one request of
/// the site at a time, in order, until its answer; another site's goes at
/// once, and a feed topic of the same 32 bytes is no turn of the site's,
/// since the turns are a table of their own.
#[test]
fn a_sites_storage_turn_goes_in_order_and_is_its_own() {
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    let site = [7; 32];
    let (_, reference) = chunk();
    for id in 1..=3 {
        engine
            .request(
                &mut io,
                0,
                id,
                read_chunk(&reference, None),
                Some(page(None)),
            )
            .unwrap();
    }
    engine.ask(&mut io, 0, 1, AskId(50), Need::StorageTurn(site), 0);
    engine.ask(&mut io, 0, 2, AskId(50), Need::StorageTurn(site), 0);
    engine.ask(&mut io, 0, 3, AskId(50), Need::StorageTurn([8; 32]), 0);
    // The same 32 bytes as a feed topic: no turn of the site's.
    engine.ask(&mut io, 0, 3, AskId(51), Need::Lock(site), 0);
    let ready: Vec<_> = engine.ready.drain(..).collect();
    assert_eq!(
        ready,
        vec![
            (1, AskId(50), Event::Locked),
            (3, AskId(50), Event::Locked),
            (3, AskId(51), Event::Locked),
        ]
    );
    assert!(
        stages(&engine, 2)
            .iter()
            .any(|s| s.starts_with("StorageTurn")),
        "{:?}",
        stages(&engine, 2)
    );
    // The first's answer hands the site's turn on to the second.
    engine.end_holdings(&mut io, 1);
    let ready: Vec<_> = engine
        .ready
        .drain(..)
        .map(|(id, ask, _)| (id, ask))
        .collect();
    assert_eq!(ready, vec![(2, AskId(50))]);
    engine.end_holdings(&mut io, 2);
    engine.end_holdings(&mut io, 3);
    assert!(engine.ready.is_empty());
    assert_eq!(engine.topics_held(), 0);
}

/// The Swarm grants' writer, in memory, whose writes fail on demand.
struct ClaimWriter {
    fail: Arc<Mutex<bool>>,
}

impl GrantsWriter for ClaimWriter {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        let mut store = grants.lock().unwrap();
        let mut next = store.clone();
        let effect = change(&mut next).effect;
        if *self.fail.lock().unwrap() {
            return GrantWritten {
                effect: GrantEffect::Unchanged,
                error: Some(JsString::from("The Swarm grants could not be written")),
                full: false,
            };
        }
        *store = next;
        GrantWritten {
            effect,
            error: None,
            full: false,
        }
    }
}

/// `swarm_addBatch`'s claims (#1416's `recordStorageBatch` and
/// `removeStorageBatch`): written through the Swarm grants' writer, under
/// the store's lock, and answered at once, in order. A record needs the
/// site's storage grant and is never made over another site's claim; a
/// failed write records nothing; with no writer (the grants are main's)
/// nothing is claimed.
#[test]
fn a_batch_claim_is_written_through_the_grants() {
    const OTHER: &str = "https://b.example";
    let batch = "a7".repeat(32);
    let mut store = SwarmStore::new();
    for site in [SITE, OTHER] {
        let _ = store.connect(site, 1);
        let _ = store.grant_storage(site, 1);
    }
    let grants = Arc::new(Mutex::new(store));
    let fail = Arc::new(Mutex::new(false));
    let mut shared = Shared::new(Arc::clone(&grants), Bindings::default());
    shared.grants_writer = Some(Box::new(ClaimWriter {
        fail: Arc::clone(&fail),
    }));
    let mut engine = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    let (_, reference) = chunk();
    engine
        .request(
            &mut io,
            0,
            1,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    engine.ready.clear();
    let record = |key: &str, relay: Option<&str>| {
        Need::Write(StoreWrite::StorageClaim(ClaimChange::Record {
            key: JsString::from(key),
            batch: batch.clone(),
            relay: relay.map(str::to_owned),
            added_at: 7,
        }))
    };
    let remove = |key: &str| {
        Need::Write(StoreWrite::StorageClaim(ClaimChange::Remove {
            key: JsString::from(key),
            batch: batch.clone(),
        }))
    };
    let holder = || {
        grants
            .lock()
            .unwrap()
            .storage_batch_origin(&batch)
            .map(|k| k.as_str().to_owned())
    };
    // A failed write records nothing.
    *fail.lock().unwrap() = true;
    engine.ask(&mut io, 0, 1, AskId(10), record(SITE, None), 0);
    *fail.lock().unwrap() = false;
    // The site's claim; another site's record of the same batch refused.
    engine.ask(
        &mut io,
        0,
        1,
        AskId(11),
        record(SITE, Some("wss://r.example/chunks/stream")),
        0,
    );
    engine.ask(&mut io, 0, 1, AskId(12), record(OTHER, None), 0);
    let ready: Vec<_> = engine.ready.drain(..).collect();
    assert_eq!(
        ready,
        vec![
            (
                1,
                AskId(10),
                Event::Claimed(Err(JsString::from("The Swarm grants could not be written")))
            ),
            (1, AskId(11), Event::Claimed(Ok(true))),
            (1, AskId(12), Event::Claimed(Ok(false))),
        ]
    );
    assert_eq!(holder().as_deref(), Some(SITE));
    let added = grants.lock().unwrap().storage_batches(SITE).unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].added_at, 7.0);
    // Removed, once.
    engine.ask(&mut io, 0, 1, AskId(13), remove(SITE), 0);
    engine.ask(&mut io, 0, 1, AskId(14), remove(SITE), 0);
    let ready: Vec<_> = engine.ready.drain(..).collect();
    assert_eq!(
        ready,
        vec![
            (1, AskId(13), Event::Claimed(Ok(true))),
            (1, AskId(14), Event::Claimed(Ok(false))),
        ]
    );
    assert_eq!(holder(), None);
    // No grant, no claim.
    let _ = grants.lock().unwrap().revoke_storage(SITE);
    engine.ask(&mut io, 0, 1, AskId(15), record(SITE, None), 0);
    assert_eq!(
        engine.ready.drain(..).collect::<Vec<_>>(),
        vec![(1, AskId(15), Event::Claimed(Ok(false)))]
    );
    // With no writer of the grants, the core claims nothing.
    let mut unmoved = Engine::new(
        Bounds::default(),
        Shared::new(Arc::clone(&grants), Bindings::default()),
        true,
    );
    unmoved
        .request(
            &mut io,
            0,
            2,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    unmoved.ready.clear();
    unmoved.ask(&mut io, 0, 2, AskId(16), record(OTHER, None), 0);
    assert_eq!(
        unmoved.ready.drain(..).collect::<Vec<_>>(),
        vec![(
            2,
            AskId(16),
            Event::Claimed(Err(JsString::from(CLAIM_NOT_WRITTEN)))
        )]
    );
    assert_eq!(holder(), None);
}

/// A whole JSON reply of `status`.
fn json_reply(status: u16, body: &[u8]) -> String {
    serde_json::json!({
        "status": status,
        "status_text": if status < 300 { "OK" } else { "Error" },
        "headers": [["content-type", "application/json"]],
        "body_base64": fc_swarm_provider::value::encode_base64(body),
    })
    .to_string()
}

/// The Swarm grants' writer as the swarm thread's: `swarm-permissions.json`
/// and the claims file written to disk (`grants::write_swarm`).
struct FileWriter(crate::grants::SwarmFile);

impl GrantsWriter for FileWriter {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        match crate::grants::write_swarm(grants, &self.0, |store| change(store)) {
            Ok(written) => GrantWritten {
                effect: written.effect,
                error: None,
                full: false,
            },
            // As the thread's writer answers the file's bound.
            Err(crate::grants::WriteFailure::Bounds(_)) => GrantWritten {
                effect: GrantEffect::Unchanged,
                error: Some(JsString::from(CLAIM_NOT_WRITTEN)),
                full: true,
            },
            Err(_) => GrantWritten {
                effect: GrantEffect::Unchanged,
                error: Some(JsString::from(CLAIM_NOT_WRITTEN)),
                full: false,
            },
        }
    }

    fn refresh_claims(&mut self, grants: &Mutex<SwarmStore>) {
        crate::grants::refresh_swarm_claims(grants, &self.0);
    }
}

/// The add's stages a cancel lands at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddStop {
    /// The guard's live facts out: nothing claimed yet.
    BeforeClaim,
    /// Claimed, the connect waiting at the gate: never sent.
    ClaimedNotSent,
    /// The connect out at the node.
    Connecting,
    /// The connect out at the node, and no cancel.
    AtConnect,
    /// Adopted and claimed again, the status's vault read out.
    Adopted,
    /// No cancel: the add answers.
    Done,
}

const ADD_BATCH: &str = "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7";
const ADD_RELAY: &str = "wss://relay.example/chunks/stream";
const ADD_OWNER: [u8; 20] = [0x11; 20];

/// A 32-byte ABI word.
fn word(low: &[u8]) -> String {
    format!(
        "{}{}",
        "00".repeat(32 - low.len()),
        fc_swarm_provider::chunks::hex(low)
    )
}

/// SITE's add of [`ADD_BATCH`] through the engine, every ask answered as
/// main, the vault and the chain answer it, up to `stop`, where the request
/// is cancelled. The grants are on disk in `dir`: what the claims left
/// there is the file's.
fn add_until(dir: &std::path::Path, stop: AddStop) -> (Fake, Engine) {
    let mut grants = crate::grants::Grants::new();
    grants.configure(
        dir.to_path_buf(),
        vec![fc_approval::stores::StoreKind::Swarm],
        0,
    );
    grants
        .write::<SwarmStore, _>(|s| s.connect(SITE, 1))
        .unwrap();
    grants
        .write::<SwarmStore, _>(|s| s.grant_storage(SITE, 1))
        .unwrap();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    let mut core = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    let add = Params {
        method: Value::str("swarm_addBatch"),
        params: Value::object([
            ("batchId", Value::str(ADD_BATCH)),
            ("relay", Value::str(ADD_RELAY)),
        ]),
        approval: Some(fc_swarm_provider::machine::Approval::User),
        approved_owner: None,
        deadline_ms: None,
        describe: false,
        check: false,
    };
    core.request(&mut io, 0, 1, Ok(add), Some(page(None)))
        .unwrap();
    let owner = |core: &mut Engine, io: &mut Fake| {
        let (tag, ask) = io.vaults.last().cloned().unwrap();
        assert_eq!(ask, VaultAsk::Owner(SignKey::BeeWallet));
        core.vaulted(
            io,
            0,
            tag,
            VaultAnswer::Event(Event::Owner(Ok(Some(ADD_OWNER)))),
        )
        .unwrap();
    };
    let node = |core: &mut Engine, io: &mut Fake, form: &str, body: &str| {
        let (call, method, params) = io.last();
        assert_eq!(
            (method, params["form"].as_str()),
            ("shell.swarm_api", Some(form))
        );
        core.response(io, 0, call, Ok(&json_reply(200, body.as_bytes())))
            .unwrap();
    };
    let addresses = format!(r#"{{"ethereum":"0x{}"}}"#, "11".repeat(20));
    // The description again: the owner, the batch on chain, Ant's health
    // and batches.
    owner(&mut core, &mut io);
    node(&mut core, &mut io, "addresses", &addresses);
    let batch = format!(
        "0x{}{}{}{}{}{}",
        word(&ADD_OWNER),
        word(&[22]),
        word(&[16]),
        word(&[1]),
        word(&[]),
        word(&[])
    );
    for result in [
        batch,
        format!("0x{}", word(&[0x0f, 0x42, 0x40])),
        format!("0x{}", word(&[0x5d, 0xc0])),
    ] {
        let read = io.chain_reads.last().unwrap().tag;
        let payload = serde_json::json!({ "result": { "result": result, "verified": true } });
        core.chain_read(&mut io, 0, read, payload.to_string().as_bytes(), false)
            .unwrap();
    }
    node(
        &mut core,
        &mut io,
        "health",
        r#"{"walletScan":{"state":"done"}}"#,
    );
    node(&mut core, &mut io, "stamps", r#"{"stamps":[]}"#);
    // The effect's guard: main's recheck of the document.
    let (recheck, method, _) = io.last();
    assert_eq!(method, "approval.recheck");
    if stop == AddStop::BeforeClaim {
        core.cancel(&mut io, 0, 1).unwrap();
        return (io, core);
    }
    if stop == AddStop::ClaimedNotSent {
        io.full = true;
    }
    core.response(&mut io, 0, recheck, Ok(r#"{"live":true,"agent":false}"#))
        .unwrap();
    if stop == AddStop::ClaimedNotSent {
        assert_ne!(io.last().2["form"], "storage_connect");
        core.cancel(&mut io, 0, 1).unwrap();
        io.full = false;
        core.drive(&mut io, 0).unwrap();
        return (io, core);
    }
    let (connect, _, params) = io.last();
    assert_eq!(params["form"], "storage_connect");
    if stop == AddStop::Connecting {
        core.cancel(&mut io, 0, 1).unwrap();
        return (io, core);
    }
    if stop == AddStop::AtConnect {
        return (io, core);
    }
    core.response(
        &mut io,
        0,
        connect,
        Ok(&json_reply(201, ADD_BATCH.as_bytes())),
    )
    .unwrap();
    // The status: the vault's address, then the node's batches and owner.
    if stop == AddStop::Adopted {
        core.cancel(&mut io, 0, 1).unwrap();
        return (io, core);
    }
    owner(&mut core, &mut io);
    node(&mut core, &mut io, "stamps", r#"{"stamps":[]}"#);
    node(&mut core, &mut io, "addresses", &addresses);
    let (recheck, method, _) = io.last();
    assert_eq!(method, "approval.recheck");
    core.response(&mut io, 0, recheck, Ok(r#"{"live":true,"agent":false}"#))
        .unwrap();
    (io, core)
}

/// `swarm_addBatch` cancelled at each of its own stages (#1416; Codex's
/// review of core #683): what the claims left in `swarm-permissions.json`
/// on disk. Before the claim, nothing; once claimed (the connect not yet
/// sent, out at the node, or answered), the claim stays, the site's, with
/// its relay, as an uncertain connect leaves it; the node never asked
/// after a cancel. Uncancelled, the add answers with the claim in place.
#[test]
fn an_add_cancelled_at_each_stage_leaves_its_claim_as_it_stood() {
    for stop in [
        AddStop::BeforeClaim,
        AddStop::ClaimedNotSent,
        AddStop::Connecting,
        AddStop::Adopted,
        AddStop::Done,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (mut io, _core) = add_until(dir.path(), stop);
        let answer = io.answer_of(1);
        if stop == AddStop::Done {
            let Answer::Result(text) = answer else {
                panic!("{stop:?}: {answer:?}")
            };
            assert!(text.contains(r#"["added",{"boolean":true}]"#), "{text}");
        } else {
            assert_eq!(answer, cancelled(), "{stop:?}");
        }
        let file = std::fs::read_to_string(dir.path().join("swarm-permissions.json")).unwrap();
        let store = SwarmStore::load(file.as_bytes()).unwrap();
        let claimed = store
            .storage_batch_origin(ADD_BATCH)
            .map(|k| k.as_str().to_owned());
        let connects = io
            .sent
            .iter()
            .filter(|(_, _, params, _)| params["form"] == "storage_connect")
            .count();
        match stop {
            AddStop::BeforeClaim => {
                assert_eq!(claimed, None, "{stop:?}");
                assert_eq!(connects, 0, "{stop:?}");
            }
            AddStop::ClaimedNotSent => {
                assert_eq!(claimed.as_deref(), Some(SITE), "{stop:?}");
                assert_eq!(connects, 0, "{stop:?}: no connect after the cancel");
            }
            AddStop::Connecting | AddStop::AtConnect | AddStop::Adopted | AddStop::Done => {
                assert_eq!(claimed.as_deref(), Some(SITE), "{stop:?}");
                assert_eq!(connects, 1, "{stop:?}");
            }
        }
        if claimed.is_some() {
            let batches = store.storage_batches(SITE).unwrap();
            assert_eq!(batches.len(), 1, "{stop:?}");
            assert_eq!(
                batches[0].relay,
                fc_json::JsValue::string(ADD_RELAY),
                "{stop:?}"
            );
        }
    }
}

/// Ant's connect has main's own two minutes (`CONNECT_TIMEOUT_MS`; Codex's
/// review of core #683), under a page request's 300 s: past them the call
/// is cancelled at main and the add reads it as main reads its timeout,
/// uncertain, 4900 `The node did not answer`, the claim kept.
#[test]
fn the_connect_ends_at_main_s_two_minutes() {
    let dir = tempfile::tempdir().unwrap();
    let (mut io, mut core) = add_until(dir.path(), AddStop::AtConnect);
    let (connect, _, params) = io.last();
    assert_eq!(params["form"], "storage_connect");
    let bound = fc_swarm_provider::methods::add_batch::CONNECT_MS;
    core.tick(&mut io, bound - 1).unwrap();
    assert!(!io.cancels.contains(&connect), "not before its bound");
    assert!(io.answers.is_empty());
    core.tick(&mut io, bound).unwrap();
    assert!(io.cancels.contains(&connect), "cancelled at its bound");
    let answer = io.answer_of(1);
    let Answer::Result(text) = answer else {
        panic!("{answer:?}")
    };
    assert!(text.contains("The node did not answer"), "{text}");
    let file = std::fs::read_to_string(dir.path().join("swarm-permissions.json")).unwrap();
    let store = SwarmStore::load(file.as_bytes()).unwrap();
    assert_eq!(
        store
            .storage_batch_origin(ADD_BATCH)
            .map(|k| k.as_str().to_owned())
            .as_deref(),
        Some(SITE),
        "the claim kept"
    );
}

/// A request's own reservation (`swarm.publish`'s list, design 0015's "A
/// folder's list"): it takes room in the own budget
/// ([`memory::OWN_BUDGET`]), first in, first out; once granted, it is the
/// request's, with no ask left open, until its answer. One past the budget
/// waits for room apart, though the pool has it, and the pool's other
/// charges pass it; cancelled, it is withdrawn; it is granted once the
/// first request's answer gives the room back.
#[test]
fn a_reservation_is_the_requests_until_its_answer() {
    use fc_swarm_provider::machine::NodeCall;
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    let call = to_node_call(&mut engine, &mut io, 1, None);
    let (_, reference) = chunk();
    engine
        .request(
            &mut io,
            0,
            2,
            read_chunk(&reference, None),
            Some(page(None)),
        )
        .unwrap();
    engine.ready.clear();
    let used = engine.memory_used();
    assert_eq!(used, 2 * BASE + call_charge());
    let big = memory::OWN_BUDGET - 1000;
    engine.ask(&mut io, 0, 1, AskId(60), Need::Reserve, big);
    let ready: Vec<_> = engine.ready.drain(..).collect();
    assert_eq!(ready, vec![(1, AskId(60), Event::Reserved)]);
    assert_eq!(engine.memory_used(), used + big);
    assert!(!stages(&engine, 1).contains("Memory"), "no ask left");
    // One past the budget waits, with room in the pool; cancelled, it is
    // withdrawn.
    assert!(memory::POOL - engine.memory_used() > 2000 + call_charge());
    engine.ask(&mut io, 0, 2, AskId(61), Need::Reserve, 2000);
    assert!(engine.ready.is_empty());
    assert!(stages(&engine, 2).contains("Memory"));
    engine.cancel_ask(&mut io, 0, 2, AskId(61));
    assert!(!stages(&engine, 2).contains("Memory"));
    assert_eq!(engine.memory_used(), used + big);
    // Waiting again, it holds nothing back: a charge of a request that
    // holds nothing goes past it.
    engine.ask(&mut io, 0, 2, AskId(62), Need::Reserve, 2000);
    assert!(engine.ready.is_empty());
    engine.ask(
        &mut io,
        0,
        2,
        AskId(63),
        Need::Node(NodeCall::stamps()),
        call_charge(),
    );
    assert_eq!(engine.memory_used(), used + big + call_charge());
    // The first request's answer gives its room back: the second's is
    // granted.
    engine.end_holdings(&mut io, 1);
    let ready: Vec<_> = engine.ready.drain(..).collect();
    assert_eq!(ready, vec![(2, AskId(62), Event::Reserved)]);
    assert_eq!(engine.memory_used(), used + call_charge() + 2000);
    engine.end_holdings(&mut io, 2);
    assert_eq!(engine.memory_used(), used + call_charge());
    let _ = call;
}

/// A holder's charges come first (design 0015, "The swarm thread's
/// memory"; PR #559's round 1). A request that holds what it keeps until
/// its answer, a list's reservation or an upload's charge, asks the pool
/// only for the bounded steps that let it answer (`/stamps`, the upload's
/// turn and call), and those pass the charges of requests that hold
/// nothing yet, which keep their order among themselves.
#[test]
fn a_holders_charges_pass_the_waiting_ones() {
    use fc_swarm_provider::machine::NodeCall;
    use fc_swarm_provider::machine::shell::list::{LIST_MAX_BYTES, list_charge};
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    let calls: Vec<u64> = (1..=4)
        .map(|id| to_node_call(&mut engine, &mut io, id, None))
        .collect();
    engine.ready.clear();
    // 1 holds a list's reservation at the bound; 3 an upload's charge and
    // its turn.
    engine.ask(
        &mut io,
        0,
        1,
        AskId(60),
        Need::Reserve,
        list_charge(LIST_MAX_BYTES),
    );
    engine.ask(&mut io, 0, 3, AskId(61), Need::Upload, UPLOAD_CHARGE);
    let ready: Vec<_> = engine.ready.drain(..).collect();
    assert_eq!(
        ready,
        [(1, AskId(60), Event::Reserved), (3, AskId(61), Event::Turn)]
    );
    // 2, which holds nothing, asks for more than the pool has left: it
    // waits. 4's small charge, which would fit, waits behind it.
    let left = memory::POOL - engine.memory_used();
    engine.ask(
        &mut io,
        0,
        2,
        AskId(62),
        Need::Node(NodeCall::stamps()),
        left + 1,
    );
    engine.ask(
        &mut io,
        0,
        4,
        AskId(63),
        Need::Node(NodeCall::stamps()),
        call_charge(),
    );
    assert!(stages(&engine, 2).contains("Memory"));
    assert!(stages(&engine, 4).contains("Memory"));
    // 1's `/stamps` and 3's upload call pass them both.
    let used = engine.memory_used();
    engine.ask(
        &mut io,
        0,
        1,
        AskId(64),
        Need::Node(NodeCall::stamps()),
        whole_charge(Form::Stamps),
    );
    engine.ask(
        &mut io,
        0,
        3,
        AskId(65),
        Need::Node(NodeCall::stamps()),
        call_charge(),
    );
    assert!(!stages(&engine, 1).contains("Memory"), "1's /stamps waits");
    assert!(!stages(&engine, 3).contains("Memory"), "3's call waits");
    assert_eq!(
        engine.memory_used(),
        used + whole_charge(Form::Stamps) + call_charge()
    );
    // 2 withdrawn, 4 goes.
    engine.cancel_ask(&mut io, 0, 2, AskId(62));
    assert!(!stages(&engine, 4).contains("Memory"));
    let _ = calls;
}

// The mining lane under the engine (SWM-4 PR 8).

use fc_swarm_provider::mining::{JOB_CHARGE, STUCK_MS};

/// A GSOC subscription by `topic`, request `id`, to its search: main's
/// readiness answered.
fn subscribe_gsoc(engine: &mut Engine, io: &mut Fake, id: u64, topic: &str, now: Ms) {
    engine
        .request(
            io,
            now,
            id,
            params(
                "swarm_subscribe",
                Value::object([("kind", Value::str("gsoc")), ("topic", Value::str(topic))]),
                None,
            ),
            Some(page(None)),
        )
        .unwrap();
    let (ready, method, params) = io.last();
    assert_eq!(method, "shell.swarm_ready");
    assert_eq!(params["check"], "subscribe");
    engine.response(io, now, ready, Ok(ok_ready())).unwrap();
}

/// The lane thread's work, done here: each batch handed out run and
/// answered at `now`, until none is out.
fn run_batches(engine: &mut Engine, io: &mut Fake, now: Ms) -> usize {
    let mut ran = 0;
    while !io.batches.is_empty() {
        let (lane, batch) = io.batches.remove(0);
        engine.mined(io, now, lane, batch.run()).unwrap();
        ran += 1;
    }
    ran
}

/// The SOC address of bee-js's signer for `topic`.
fn gsoc_address(topic: &str) -> String {
    let job = fc_swarm_provider::methods::messaging::gsoc_job(topic);
    let signer = fc_swarm::gsoc::mine(&job.target, &job.identifier, job.proximity).unwrap();
    signer
        .soc_address()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A search's charge is reserved before it runs, one batch goes at a
/// time, the charge goes with its answer, and the subscription opens at
/// the mined signer's address.
#[test]
fn a_gsoc_search_runs_on_the_lane_with_its_charge() {
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    subscribe_gsoc(&mut engine, &mut io, 1, "room", 0);
    assert_eq!(engine.memory_used(), BASE + JOB_CHARGE);
    assert_eq!(io.batches.len(), 1, "one batch out");
    assert_eq!(io.batches[0].0, 0, "on the first lane thread");
    assert_eq!(engine.next_due(), Some(STUCK_MS), "its watchdog");
    let sent = io.sent.len();
    // "room"'s signer is the 6,478th candidate: its 26th batch.
    assert_eq!(run_batches(&mut engine, &mut io, 5), 26);
    assert_eq!(engine.memory_used(), BASE);
    let (recheck, method, _) = io.last();
    assert_eq!((method, io.sent.len()), ("approval.recheck", sent + 1));
    engine
        .response(&mut io, 5, recheck, Ok(r#"{"live":true,"agent":false}"#))
        .unwrap();
    let (open, method, params) = io.last();
    assert_eq!(method, "shell.swarm_subscribe");
    assert_eq!(params["key"], gsoc_address("room"));
    engine
        .response(&mut io, 5, open, Ok(r#"{"id":"s1"}"#))
        .unwrap();
    let (recheck, _, _) = io.last();
    engine
        .response(&mut io, 5, recheck, Ok(r#"{"live":true,"agent":false}"#))
        .unwrap();
    let Answer::Result(text) = io.answer_of(1) else {
        panic!("a result")
    };
    assert!(text.contains(&gsoc_address("room")), "{text}");
    engine.written(&mut io, 5, 1).unwrap();
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
    // A second search of the topic is the cache's: no batch.
    subscribe_gsoc(&mut engine, &mut io, 2, "room", 6);
    assert!(io.batches.is_empty());
    assert_eq!(io.last().1, "approval.recheck");
}

/// No room for the search's charge: nothing runs, and at the deadline the
/// request is `busy`.
#[test]
fn a_search_waits_for_its_charge() {
    let mut engine = engine(Bounds {
        memory: BASE + JOB_CHARGE - 1,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    engine
        .request(
            &mut io,
            0,
            1,
            params(
                "swarm_subscribe",
                Value::object([("kind", Value::str("gsoc")), ("topic", Value::str("chat"))]),
                Some(1_000),
            ),
            Some(page(None)),
        )
        .unwrap();
    let (ready, _, _) = io.last();
    engine.response(&mut io, 0, ready, Ok(ok_ready())).unwrap();
    assert!(io.batches.is_empty(), "nothing mined without its charge");
    assert_eq!(engine.memory_used(), BASE);
    engine.tick(&mut io, 1_000).unwrap();
    let Answer::Result(text) = io.answer_of(1) else {
        panic!("a result")
    };
    assert!(text.contains(r#"["reason",{"string":"busy"}]"#), "{text}");
}

/// A waiter's cancel ends only its own wait and frees its charge: a join's
/// other waiter still gets its signer; the last waiter's cancel stops the
/// job at its batch's answer, and the next job's batch goes at once.
#[test]
fn a_cancel_ends_its_own_wait_and_the_last_stops_the_job() {
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    subscribe_gsoc(&mut engine, &mut io, 1, "room", 0);
    subscribe_gsoc(&mut engine, &mut io, 2, "room", 0);
    subscribe_gsoc(&mut engine, &mut io, 3, "chat", 0);
    assert_eq!(engine.memory_used(), 3 * (BASE + JOB_CHARGE));
    engine.cancel(&mut io, 0, 1).unwrap();
    assert_eq!(io.answer_of(1), cancelled());
    assert_eq!(engine.memory_used(), 2 * (BASE + JOB_CHARGE) + BASE);
    // The join's other waiter: the job runs on to its signer.
    assert_eq!(run_batches(&mut engine, &mut io, 0), 26 + 1);
    let opened: Vec<serde_json::Value> = io
        .sent
        .iter()
        .filter(|(_, method, _, _)| *method == "approval.recheck")
        .map(|(_, _, params, _)| params["request"].clone())
        .collect();
    assert_eq!(opened, [2, 3], "room's waiter, then chat's");
    // A lone waiter's cancel while its batch is out: the job ends at the
    // batch's answer, and the next job's batch goes then.
    subscribe_gsoc(&mut engine, &mut io, 4, "long-608", 0);
    subscribe_gsoc(&mut engine, &mut io, 5, "fast-29", 0);
    assert_eq!(io.batches.len(), 1);
    engine.cancel(&mut io, 0, 4).unwrap();
    assert_eq!(io.answer_of(4), cancelled());
    assert_eq!(io.batches.len(), 1, "the batch out is left to its answer");
    let (lane, batch) = io.batches.remove(0);
    engine.mined(&mut io, 0, lane, batch.run()).unwrap();
    assert_eq!(io.batches.len(), 1, "fast-29's batch, at once");
    assert_eq!(run_batches(&mut engine, &mut io, 0), 1);
    assert_eq!(io.last().2["request"], 5);
}

/// The watchdog is one of the engine's deadlines: a batch out for 1 s ends
/// its search `gsoc_mining_failed` and the next batch goes to lane thread
/// 1; lane 0's late answer is dropped. A second stuck lane turns mining
/// off for the search waiting and every later one.
#[test]
fn a_stuck_batch_is_watched_and_the_second_turns_mining_off() {
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    subscribe_gsoc(&mut engine, &mut io, 1, "room", 0);
    subscribe_gsoc(&mut engine, &mut io, 2, "chat", 0);
    let (stuck_lane, stuck) = io.batches.remove(0);
    assert_eq!(engine.next_due(), Some(STUCK_MS));
    engine.tick(&mut io, STUCK_MS).unwrap();
    let Answer::Result(text) = io.answer_of(1) else {
        panic!("a result")
    };
    assert!(
        text.contains("GSOC mining failed: mining lane stuck"),
        "{text}"
    );
    assert_eq!(io.batches.len(), 1);
    assert_eq!((stuck_lane, io.batches[0].0), (0, 1), "a fresh lane");
    // Lane 0's answer comes late: dropped.
    engine.mined(&mut io, STUCK_MS, 0, stuck.run()).unwrap();
    assert_eq!(io.batches.len(), 1);
    assert_eq!(run_batches(&mut engine, &mut io, STUCK_MS), 1);
    assert_eq!(io.last().2["request"], 2);
    // The second stuck lane.
    subscribe_gsoc(&mut engine, &mut io, 3, "long-608", 2_000);
    subscribe_gsoc(&mut engine, &mut io, 4, "fast-29", 2_000);
    io.batches.clear();
    engine.tick(&mut io, 2_000 + STUCK_MS).unwrap();
    for id in [3, 4] {
        let Answer::Result(text) = io.answer_of(id) else {
            panic!("a result")
        };
        let want = if id == 3 {
            "mining lane stuck"
        } else {
            "mining is off until the core restarts"
        };
        assert!(text.contains(want), "{id}: {text}");
    }
    assert!(io.batches.is_empty());
    assert_eq!(engine.next_due().map(|due| due > 3_000), Some(true));
    subscribe_gsoc(&mut engine, &mut io, 5, "chat", 3_000);
    let Answer::Result(text) = io.answer_of(5) else {
        panic!("a result")
    };
    assert!(text.contains("mining is off"), "{text}");
    assert!(io.batches.is_empty());
    let _ = KIB;
}

/// A batch's answer that reaches the engine at or after its watchdog's
/// second, before the thread's own tick, is the stuck lane's: the job
/// ends `mining lane stuck` and the answer is dropped, as the tick would
/// have left them had it turned first. One just inside its second counts.
#[test]
fn a_batch_answered_past_its_watchdog_is_the_stuck_lanes() {
    let mut engine = engine(Bounds::default());
    let mut io = Fake::default();
    subscribe_gsoc(&mut engine, &mut io, 1, "chat", 0);
    let (lane, batch) = io.batches.remove(0);
    engine
        .mined(&mut io, STUCK_MS - 1, lane, batch.run())
        .unwrap();
    assert_eq!(io.last().1, "approval.recheck", "found, inside its second");
    subscribe_gsoc(&mut engine, &mut io, 2, "fast-29", 2_000);
    let (lane, batch) = io.batches.remove(0);
    engine
        .mined(&mut io, 2_000 + STUCK_MS, lane, batch.run())
        .unwrap();
    let Answer::Result(text) = io.answer_of(2) else {
        panic!("a result")
    };
    assert!(text.contains("mining lane stuck"), "{text}");
    // The next search goes to a fresh lane thread.
    subscribe_gsoc(&mut engine, &mut io, 3, "fast-31", 3_100);
    assert_eq!(io.batches[0].0, 1);
}

/// A storage method's chain read (`Need::Chain`): it goes to the event loop
/// under the chain tag, an `eth_call` at `latest` with what is left of the
/// request's deadline, at most 30 s; its reply reaches the request's
/// machine (here one that never asked, so the machine refuses the answer as
/// an unknown ask, which is how the test sees it arrive); a reply under a
/// tag the engine doesn't hold, or for an ask whose request ended, is
/// dropped; one that failed past its deadline is the request's deadline.
#[test]
fn a_chain_read_goes_out_under_its_tag_and_its_reply_comes_back() {
    let call = EthCall {
        chain_id: 100,
        to: [0x45; 20],
        data: vec![0xab, 0xcd],
    };
    let mut core = engine(Bounds::default());
    let mut io = Fake::default();
    to_node_call(&mut core, &mut io, 1, Some(100_000));
    core.ask(&mut io, 10, 1, AskId(70), Need::Chain(call.clone()), 0);
    let read = io.chain_reads.pop().unwrap();
    assert_eq!(read.tag & CHAIN_TAG, CHAIN_TAG);
    assert_eq!(read.tag & crate::eip1193::SEND_TAG, 0);
    assert_eq!((read.chain_id, read.method), (100, "eth_call"));
    assert_eq!(
        read.params,
        format!(
            r#"[{{"to":"0x{}","data":"0xabcd"}},"latest"]"#,
            "45".repeat(20)
        )
    );
    assert_eq!(read.deadline_ms, 30_000);
    assert!(stages(&core, 1).contains(&format!("Chain({})", read.tag)));
    // Another tag's reply: nothing held under it.
    core.chain_read(&mut io, 11, read.tag + 1, b"{}", false)
        .unwrap();
    assert!(stages(&core, 1).contains(&format!("Chain({})", read.tag)));
    // Its own: the ask goes, and the machine gets the answer.
    let reply = br#"{"id":1,"result":{"result":"0x01","source":"quorum","verified":true,"undefined_keys":[],"generation":1}}"#;
    let fault = core.chain_read(&mut io, 12, read.tag, reply, false);
    assert!(fault.is_err(), "the machine never asked: {fault:?}");

    // A request with less than 30 s left gives the read what is left; its
    // deadline ends it, and the late reply is dropped.
    let mut core = engine(Bounds::default());
    let mut io = Fake::default();
    to_node_call(&mut core, &mut io, 1, Some(1000));
    core.ask(&mut io, 400, 1, AskId(70), Need::Chain(call.clone()), 0);
    let read = io.chain_reads.pop().unwrap();
    assert_eq!(read.deadline_ms, 600);
    core.tick(&mut io, 1000).unwrap();
    assert_eq!(io.answer_of(1), cancelled());
    core.chain_read(&mut io, 1001, read.tag, reply, false)
        .unwrap();
    assert!(io.answers.is_empty());

    // A read that failed past its deadline is the request's deadline.
    let mut core = engine(Bounds::default());
    let mut io = Fake::default();
    to_node_call(&mut core, &mut io, 1, Some(100_000));
    core.ask(&mut io, 0, 1, AskId(70), Need::Chain(call), 0);
    let read = io.chain_reads.pop().unwrap();
    let failed = br#"{"id":1,"error":{"code":"deadline","message":"Deadline exceeded","data":{"generation":1}}}"#;
    core.chain_read(&mut io, 5, read.tag, failed, true).unwrap();
    assert_eq!(io.answer_of(1), cancelled());
}

/// A chain read's reply as the machine gets it: the return data and
/// `verified` (only `true` is verified), or the error's text, a
/// `chain_error`'s own message first.
#[test]
fn a_chain_reads_reply_is_its_data_or_its_errors_text() {
    let ok = |result: &[u8], verified| {
        Event::Chain(Ok(ChainAnswer {
            result: result.to_vec(),
            verified,
        }))
    };
    let failed = |text: &str| Event::Chain(Err(JsString::from(text)));
    let cases: [(&[u8], Event); 9] = [
        (
            br#"{"id":1,"result":{"result":"0x00ff","source":"colibri","verified":true}}"#,
            ok(&[0, 0xff], true),
        ),
        (
            br#"{"id":1,"result":{"result":"0x","source":"direct","verified":false}}"#,
            ok(&[], false),
        ),
        (
            br#"{"id":1,"result":{"result":"0x01","verified":"true"}}"#,
            ok(&[1], false),
        ),
        (
            br#"{"id":1,"result":{"result":"0xabc","verified":true}}"#,
            failed(fc_swarm_provider::methods::add_batch::UNDECODED_TEXT),
        ),
        (
            br#"{"id":1,"result":{"verified":true,"undefined_keys":["result"]}}"#,
            failed(fc_swarm_provider::methods::add_batch::UNDECODED_TEXT),
        ),
        (
            br#"{"id":1,"error":{"code":"chain_error","message":"execution reverted","data":{"kind":"node","message":"execution reverted (0x)"}}}"#,
            failed("execution reverted (0x)"),
        ),
        (
            br#"{"id":1,"error":{"code":"busy","message":"Too many requests"}}"#,
            failed("Too many requests"),
        ),
        (
            br#"{"id":1,"error":{"code":"busy"}}"#,
            failed("The chain read failed"),
        ),
        (b"not json", failed("The chain read's reply could not be read")),
    ];
    for (payload, want) in cases {
        assert_eq!(
            chain_event(payload),
            want,
            "{}",
            String::from_utf8_lossy(payload)
        );
    }
}

/// Request `id`, a `readChunk` main cancelled at once, its readiness check
/// still out: its machine has its answer and drops what the engine hands it
/// after, so the asks a test makes on its slot run in the engine alone, as
/// a sign-in's machine would make them (no method makes one yet). Main's
/// ID for the readiness check, which keeps the request until main answers
/// it.
fn answered_request(core: &mut Engine, io: &mut Fake, id: u64) -> u64 {
    let (_, reference) = chunk();
    core.request(io, 0, id, read_chunk(&reference, None), Some(page(None)))
        .unwrap();
    let (ready, method, _) = io.last();
    assert_eq!(method, "shell.swarm_ready");
    core.cancel(io, 0, id).unwrap();
    assert_eq!(io.answer_of(id), cancelled());
    ready
}

/// The bytes of the storage sign-in messages the engine and the vault hold:
/// each ask's own (none, once moved to the vault) and each the vault hasn't
/// answered.
fn messages_held(core: &Engine, io: &Fake) -> usize {
    let asks: usize = core
        .slots
        .values()
        .flat_map(|slot| slot.asks.values())
        .map(|ask| match &ask.need {
            Need::SignIn(sign_in) => sign_in.message.capacity(),
            _ => 0,
        })
        .sum();
    let vault: usize = io
        .vaults
        .iter()
        .map(|(_, ask)| match ask {
            VaultAsk::SignIn(ask) => ask.ask.message.capacity(),
            _ => 0,
        })
        .sum();
    asks + vault
}

/// A storage sign-in (`Need::SignIn`): a page's goes to the vault at once, in
/// the room its request reserved for the message (`Need::SignInRoom`), with
/// the page's origin, the machine's message, approval and custody, and the
/// request's cancellation, and waits there. The message moves to the vault:
/// the engine keeps no copy of it.
#[test]
fn a_sign_in_goes_to_the_vault_with_its_page() {
    use fc_swarm_provider::machine::{Approval, SignInAsk};
    let sign_in = SignInAsk {
        message: "storage.example wants you to sign in".to_owned(),
        approval: Approval::Auto,
        agent: false,
    };
    let room = sign_in.charge();
    let mut core = engine(Bounds::default());
    let mut io = Fake::default();
    answered_request(&mut core, &mut io, 1);
    core.ask(&mut io, 0, 1, AskId(79), Need::SignInRoom, room);
    core.drive(&mut io, 0).unwrap();
    assert_eq!(
        (core.slots[&1].sign_in_room, core.memory_used()),
        (room, BASE + room)
    );
    core.ask(&mut io, 0, 1, AskId(80), Need::SignIn(sign_in.clone()), 0);
    let (tag, ask) = io.vaults.pop().unwrap();
    let VaultAsk::SignIn(ask) = ask else {
        panic!("{ask:?}");
    };
    assert_eq!((ask.key.as_str(), &ask.ask), (SITE, &sign_in));
    assert!(stages(&core, 1).contains(&format!("Vault({tag})")));
    // The ask holds the room now, and no copy of the message.
    assert_eq!(
        (core.slots[&1].sign_in_room, core.memory_used()),
        (0, BASE + room)
    );
    assert_eq!(messages_held(&core, &io), 0);
}

/// `swarm_signIn` (#1416) through the engine: the owner's read, then the
/// room for its message, reserved before the message is built
/// (`Cx::sign_in_room`). The page's nonce is bounded only by the request's
/// frame, as main's, so 64 running sign-ins with nonces near 1 MiB would
/// need more room than the pool: those whose room fits go on to their
/// effect's guard (main's recheck), the rest wait for theirs, and the pool
/// never passes its bound.
#[test]
fn sixty_four_sign_in_requests_near_a_frame_never_pass_the_pool() {
    use fc_protocol::frame::MAX_PAYLOAD;
    let mut store = SwarmStore::new();
    let _ = store.connect(SITE, 1);
    let _ = store.grant_storage(SITE, 1);
    let shared = Shared::new(Arc::new(Mutex::new(store)), Bindings::default());
    let mut core = Engine::new(Bounds::default(), shared, true);
    let mut io = Fake::default();
    let nonce = "a".repeat(MAX_PAYLOAD - 4096);
    let running = RUNNING_REQUESTS;
    // Uncharged, the messages alone would pass the pool.
    assert!(running * (BASE + nonce.len()) > memory::POOL);
    for id in 1..=running as u64 {
        let sign_in = Params {
            method: Value::str("swarm_signIn"),
            params: Value::object([("nonce", Value::str(&nonce))]),
            approval: Some(fc_swarm_provider::machine::Approval::User),
            approved_owner: None,
            deadline_ms: Some(100_000),
            describe: false,
            check: false,
        };
        core.request(&mut io, 0, id, Ok(sign_in), Some(page(None)))
            .unwrap();
    }
    // The vault's Bee wallet, then the node's address, for each.
    let owner = [0x11; 20];
    for (tag, ask) in std::mem::take(&mut io.vaults) {
        assert_eq!(ask, VaultAsk::Owner(SignKey::BeeWallet));
        core.vaulted(
            &mut io,
            0,
            tag,
            VaultAnswer::Event(Event::Owner(Ok(Some(owner)))),
        )
        .unwrap();
    }
    let addresses = format!(r#"{{"ethereum":"0x{}"}}"#, "11".repeat(20));
    let mut replied = std::collections::BTreeSet::new();
    loop {
        let calls: Vec<u64> = io
            .sent
            .iter()
            .filter(|(_, method, params, _)| {
                *method == "shell.swarm_api" && params["form"] == "addresses"
            })
            .map(|(core_id, _, _, _)| *core_id)
            .filter(|core_id| !replied.contains(core_id))
            .collect();
        if calls.is_empty() {
            break;
        }
        for call in calls {
            replied.insert(call);
            core.response(&mut io, 0, call, Ok(&json_reply(200, addresses.as_bytes())))
                .unwrap();
        }
    }
    // Those whose room fit asked main's recheck for their guard; the rest
    // wait for their room, and nothing of them went.
    let rechecks = io
        .sent
        .iter()
        .filter(|(_, method, _, _)| *method == "approval.recheck")
        .count();
    assert!(rechecks >= 1 && rechecks < running, "{rechecks}");
    let used = core.memory_used();
    assert!(used <= memory::POOL, "{used}");
    assert!(used >= running * BASE + rechecks * nonce.len(), "{used}");
    let waiting = (1..=running as u64)
        .filter(|id| stages(&core, *id).contains("Memory"))
        .count();
    assert_eq!(rechecks + waiting, running);
    assert!(core.memory.most() <= memory::POOL);
}

/// Every other path of a sign-in's room: one smaller than its message, by a
/// byte, refuses the sign-in and gives the room back; two sign-ins of one
/// request, each after its own room, each keep their own until the vault
/// answers; a waiting room withdrawn (its machine's cancel) is never
/// granted; and a granted room no sign-in took goes when its request does.
#[test]
fn a_sign_ins_room_is_released_on_every_path() {
    use fc_swarm_provider::machine::{Approval, SignInAsk};
    let sign_in = || SignInAsk {
        message: "storage.example wants you to sign in".to_owned(),
        approval: Approval::User,
        agent: false,
    };
    let room = sign_in().charge();
    let drive = |core: &mut Engine, io: &mut Fake| core.drive(io, 0).unwrap();

    // Too small by a byte: refused, nothing to the vault, the room back.
    let mut core = engine(Bounds::default());
    let mut io = Fake::default();
    answered_request(&mut core, &mut io, 1);
    core.ask(&mut io, 0, 1, AskId(79), Need::SignInRoom, room - 1);
    drive(&mut core, &mut io);
    assert_eq!(core.memory_used(), BASE + room - 1);
    core.ask(&mut io, 0, 1, AskId(80), Need::SignIn(sign_in()), 0);
    drive(&mut core, &mut io);
    assert!(io.vaults.is_empty());
    assert!(!core.slots[&1].asks.contains_key(&AskId(80)));
    assert_eq!((core.memory_used(), core.slots[&1].sign_in_room), (BASE, 0));

    // Two sign-ins, each after its own room: each holds its own until the
    // vault answers it.
    for k in [81, 83] {
        core.ask(&mut io, 0, 1, AskId(k), Need::SignInRoom, room);
        drive(&mut core, &mut io);
        core.ask(&mut io, 0, 1, AskId(k + 1), Need::SignIn(sign_in()), 0);
        drive(&mut core, &mut io);
    }
    assert_eq!(io.vaults.len(), 2);
    assert_eq!(core.memory_used(), BASE + 2 * room);
    assert_eq!(messages_held(&core, &io), 2 * sign_in().message.capacity());
    let (tag, _) = io.vaults.remove(0);
    core.vaulted(
        &mut io,
        0,
        tag,
        VaultAnswer::Event(Event::SignedIn(Ok([1; 65]))),
    )
    .unwrap();
    assert_eq!(core.memory_used(), BASE + room);
    let (tag, _) = io.vaults.remove(0);
    core.vaulted(
        &mut io,
        0,
        tag,
        VaultAnswer::Event(Event::SignedIn(Ok([1; 65]))),
    )
    .unwrap();
    assert_eq!(core.memory_used(), BASE);

    // Room for one: the second's waits, and its cancel withdraws it.
    let mut core = engine(Bounds {
        memory: 2 * BASE + room,
        ..Bounds::default()
    });
    let mut io = Fake::default();
    let ready = answered_request(&mut core, &mut io, 1);
    answered_request(&mut core, &mut io, 2);
    core.ask(&mut io, 0, 1, AskId(79), Need::SignInRoom, room);
    core.ask(&mut io, 0, 2, AskId(79), Need::SignInRoom, room);
    drive(&mut core, &mut io);
    assert_eq!(core.slots[&1].sign_in_room, room);
    assert!(stages(&core, 2).contains("Memory"));
    core.cancel_ask(&mut io, 0, 2, AskId(79));
    drive(&mut core, &mut io);
    assert!(!stages(&core, 2).contains("Memory"));
    // The first's room, granted and never taken, goes when its request
    // does: main answers its readiness check, and its answer is written.
    core.response(
        &mut io,
        0,
        ready,
        Err(r#"{"code":"cancelled","message":"Cancelled"}"#),
    )
    .unwrap();
    core.written(&mut io, 0, 1).unwrap();
    assert!(!core.slots.contains_key(&1));
    assert_eq!(core.memory_used(), BASE);
    // Nothing waits: the withdrawn room was never granted.
    assert_eq!(core.slots[&2].sign_in_room, 0);
}

/// A storage sign-in reserves its message's room before the message exists,
/// and keeps it until the vault answers (design 0015, "The swarm thread's
/// memory"). The page's nonce has no bound but the request's 1 MiB frame, as
/// main's, so a sign-in can be nearly 1 MiB: 64 running requests with one
/// each never take the pool past its 64 MiB, and at every step the messages
/// the engine and the vault hold are within what the pool counts. Rooms
/// that don't fit wait, first in, first out, as any charge does, with no
/// message built; one cancelled at the vault keeps its room until the vault
/// has answered; and a sign-in that comes without its room (what an engine
/// that let a message wait for its charge would keep) is refused, and
/// nothing of it is kept.
#[test]
fn sixty_four_sign_ins_near_a_frame_never_pass_the_pool() {
    use fc_protocol::frame::MAX_PAYLOAD;
    use fc_swarm_provider::machine::{Approval, SignInAsk, SignInRefusal};
    use fc_swarm_provider::sign_in::{SignIn, WebOrigin, build, len, read};
    let parts = SignIn {
        origin: WebOrigin::of(SITE).unwrap(),
        address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".to_owned(),
        nonce: "a".repeat(MAX_PAYLOAD - 1024),
        issued_at: "2026-11-29T12:00:00Z".to_owned(),
        expiration_time: None,
    };
    assert!(read(&build(&parts)).is_some());
    let room = SignInAsk::charge_for(len(&parts));
    assert!(room > MAX_PAYLOAD - 1024, "{room}");
    let sign_in = || SignInAsk {
        message: build(&parts),
        approval: Approval::User,
        agent: false,
    };
    let running = RUNNING_REQUESTS;
    // Uncharged, they would hold more than the pool.
    assert!(running * (BASE + room) > memory::POOL);
    let mut core = engine(Bounds::default());
    let mut io = Fake::default();
    let ids = 1..=running as u64;
    for id in ids.clone() {
        answered_request(&mut core, &mut io, id);
    }
    assert_eq!(core.memory_used(), running * BASE);
    // What the pool counts beside the bases holds every message there is.
    let within = |core: &Engine, io: &Fake| {
        let held = messages_held(core, io);
        let charged = core.memory_used() - running * BASE;
        assert!(
            held <= charged,
            "{held} bytes of messages, {charged} charged"
        );
    };
    let granted = |core: &Engine| -> Vec<u64> {
        core.slots
            .iter()
            .filter(|(_, slot)| slot.sign_in_room > 0)
            .map(|(id, _)| *id)
            .collect()
    };
    // Each reserves its room first: those that fit beside every base are
    // granted, in order; the rest wait, and no message exists for them.
    for id in ids.clone() {
        core.ask(&mut io, 0, id, AskId(79), Need::SignInRoom, room);
    }
    core.drive(&mut io, 0).unwrap();
    let fit = (memory::POOL - running * BASE) / room;
    assert!(fit < running, "{fit}");
    assert_eq!(granted(&core), (1..=fit as u64).collect::<Vec<_>>());
    for id in fit as u64 + 1..=running as u64 {
        assert!(stages(&core, id).contains("Memory"), "{id}");
    }
    // Once its room is granted, the machine builds the message and asks the
    // sign-in, which goes to the vault at once.
    let sign = |core: &mut Engine, io: &mut Fake, id: u64| {
        core.ask(io, 0, id, AskId(80), Need::SignIn(sign_in()), 0);
        core.drive(io, 0).unwrap();
    };
    for id in 1..=fit as u64 {
        sign(&mut core, &mut io, id);
        within(&core, &io);
    }
    assert_eq!(io.vaults.len(), fit);
    assert_eq!(core.memory_used(), running * BASE + fit * room);
    assert!(messages_held(&core, &io) >= fit * (MAX_PAYLOAD - 1024));
    // The vault answers the first: its room goes, and the next is granted.
    let (tag, _) = io.vaults.remove(0);
    let signed = Event::SignedIn(Ok([1; 65]));
    core.vaulted(&mut io, 0, tag, VaultAnswer::Event(signed))
        .unwrap();
    assert!(granted(&core).contains(&(fit as u64 + 1)));
    sign(&mut core, &mut io, fit as u64 + 1);
    within(&core, &io);
    assert_eq!(core.memory_used(), running * BASE + fit * room);
    // Cancelled at the vault, the second keeps its room: the vault still
    // holds its message, and nothing more is granted.
    let (tag, _) = io.vaults[0];
    core.cancel_ask(&mut io, 0, 2, AskId(80));
    core.drive(&mut io, 0).unwrap();
    assert!(!granted(&core).contains(&(fit as u64 + 2)));
    assert_eq!(core.memory_used(), running * BASE + fit * room);
    within(&core, &io);
    // The vault answers it: the answer is dropped, the room goes, and the
    // next is granted in its place.
    io.vaults.remove(0);
    let refused = Event::SignedIn(Err(SignInRefusal::Refused(JsString::from("Cancelled"))));
    core.vaulted(&mut io, 0, tag, VaultAnswer::Event(refused))
        .unwrap();
    assert!(granted(&core).contains(&(fit as u64 + 2)));
    sign(&mut core, &mut io, fit as u64 + 2);
    within(&core, &io);
    // A sign-in without its room, whose room still waits: refused at once,
    // nothing sent to the vault, and nothing of its message kept.
    let out = io.vaults.len();
    for id in fit as u64 + 3..=running as u64 {
        assert!(stages(&core, id).contains("Memory"), "{id}");
        core.ask(&mut io, 0, id, AskId(81), Need::SignIn(sign_in()), 0);
        core.drive(&mut io, 0).unwrap();
        within(&core, &io);
        assert!(!core.slots[&id].asks.contains_key(&AskId(81)), "{id}");
    }
    assert_eq!(io.vaults.len(), out);
    assert_eq!(core.memory_used(), running * BASE + fit * room);
    assert!(core.memory.most() <= memory::POOL);
}

/// A batch claim whose write comes after the hold on `swarm-permissions.json`
/// ended, with no request in between to read the file again: the claim
/// reads it first, so it writes on the file's store rather than fail on
/// the stand-in.
#[test]
fn a_claim_after_a_hold_ends_reads_the_grants_first() {
    let dir = tempfile::tempdir().unwrap();
    let moved = || {
        let mut grants = crate::grants::Grants::new();
        grants.configure(
            dir.path().to_path_buf(),
            vec![fc_approval::stores::StoreKind::Swarm],
            0,
        );
        grants
    };
    let mut seeded = moved();
    seeded
        .write::<SwarmStore, _>(|s| s.connect(SITE, 1))
        .unwrap();
    seeded
        .write::<SwarmStore, _>(|s| s.grant_storage(SITE, 1))
        .unwrap();
    let Some(held) =
        crate::unreadable::Unreadable::make(&dir.path().join("swarm-permissions.json"))
    else {
        return;
    };
    let grants = moved();
    assert!(grants.unread(fc_approval::stores::StoreKind::Swarm));
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.grants_writer = Some(Box::new(FileWriter(grants.swarm_file().unwrap())));
    let mut engine = Engine::new(Bounds::default(), shared, true);
    drop(held);
    let claim = fc_swarm_provider::machine::ClaimChange::Record {
        key: JsString::from(SITE),
        batch: ADD_BATCH.to_owned(),
        relay: None,
        added_at: 2,
    };
    assert_eq!(engine.claim(&claim), Ok(true));
    let origin = grants
        .view::<SwarmStore>(0)
        .storage_batch_origin(ADD_BATCH)
        .map(|key| key.as_str().to_owned());
    assert_eq!(origin.as_deref(), Some(SITE));
}
