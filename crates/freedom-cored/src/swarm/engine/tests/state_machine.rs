//! A seeded, randomized state machine over the swarm thread's engine and
//! the event loop's approvals (design 0015's refusal of a user's Swarm
//! permission change, D17's detaches): random sequences of user changes
//! from the loop and the worker, manifest checks whose fetches are
//! answered in random order, decisions, SW-1's holds, one-shot read and
//! write failures of each store, time passing and restarts from the
//! files, with four invariants checked after every step:
//!
//! - **Refusal:** a user change answered with a refusal wrote nothing (a
//!   worker feed change that first settles an older journal may have its
//!   replay write the feed file before the refusal: the site's own record
//!   then stays as it was, unless the journal names the site).
//! - **Revoke:** a change answered as a success that took access away
//!   leaves it off, in memory and in the files, until a user's change
//!   gives it back.
//! - **Status:** while a store a change needs failed its last read, the
//!   shared status refuses.
//! - **Notifications:** every site whose grants changed in a step was told
//!   (`approval.changed`), and the worker told no site more times than its
//!   writes changed it.
//!
//! Two hundred fixed seeds of forty steps run in every test run;
//! `FREEDOM_SWARM_STATE_SEEDS` (how many) and `FREEDOM_SWARM_STATE_STEPS`
//! (per seed) set a longer sweep, `FREEDOM_SWARM_STATE_FIRST` its first
//! seed, `FREEDOM_SWARM_STATE_REPORT` prints what the seeds reached, and
//! `FREEDOM_SWARM_STATE_TRACE` each step. A failing seed is printed with
//! its steps, and pinned below once fixed ([`PINNED`]).
//!
//! Known limits, left out of the invariants and named where they are: a
//! restart drops a narrowing whose detach hadn't run (D17's crash window),
//! so its revoke isn't held to the files past the restart; an op's own
//! notices are told after its answer (D2), so a change may be owed while
//! its op is out; the Swarm store calls a rule turned off a narrowing even
//! where it was off, as the reference notifies each such write, so notices
//! are counted against effective writes, not changed entries; a refusal
//! at an op's later run (not as it came) is checked by the revoke
//! invariant rather than for no write at all.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fc_approval::stores::{StoreKind, SwarmFlag};
use fc_protocol::message::{CallerKind, Context, PageContext};
use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
use fc_swarm_provider::stores::feeds::FeedStore;
use fc_swarm_provider::stores::manifests::ManifestStore;

use super::*;
use crate::approvals::{Approvals, Clocks};

const SITES: [&str; 2] = [
    "bzz://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bzz://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
];

const MANIFEST: &str = r#"{"schema":"swarm-manifest/1","name":"Notes","description":"Notes on Swarm","capabilities":{"swarm":{"publish":{"why":"To publish"}}}}"#;

const CLOCKS: Clocks = Clocks {
    vault_ms: 10_000,
    wall_ms: 1_767_225_600_123,
};

/// xorshift64*: enough for picking steps, and the same everywhere.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn site(&mut self) -> &'static str {
        SITES[usize::try_from(self.below(2)).unwrap_or(0)]
    }
}

/// The swarm thread's own Swarm grants' writer to the real file
/// (`GrantsFile`), noting each write that took effect.
struct CountingWriter {
    file: crate::swarm::thread::GrantsFile,
    changed: Arc<Mutex<Vec<String>>>,
}

impl GrantsWriter for CountingWriter {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        let written = self.file.write(grants, change);
        // A write that took effect, whatever it changed: the store calls a
        // rule turned off a narrowing even where it was off, as the
        // reference notifies each such write.
        if written.effect != GrantEffect::Unchanged {
            self.changed.lock().unwrap().push(String::new());
        }
        written
    }

    fn readable(&mut self, grants: &Mutex<SwarmStore>) -> bool {
        self.file.readable(grants)
    }

    fn settle(&mut self, grants: &Mutex<SwarmStore>) -> Option<JsString> {
        self.file.settle(grants)
    }

    fn behind(&self) -> bool {
        self.file.behind()
    }
}

/// Each site's entry in the Swarm grants, as text.
fn snapshot(grants: &Mutex<SwarmStore>) -> BTreeMap<&'static str, String> {
    let store = grants
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    SITES
        .iter()
        .map(|site| (*site, format!("{:?}", store.entry(site))))
        .collect()
}

/// What a site's user took away, which nothing but the user gives back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Off {
    Connection,
    Publish,
    Messaging,
    Storage,
    FeedGrant,
}

/// What a user's op does to a site's access if it succeeds.
#[derive(Debug, Clone)]
enum Effect {
    Takes(&'static str, Vec<Off>),
    Gives(&'static str, Vec<Off>),
    Neither,
}

/// A feed change's view before it runs, for its refusal's check.
struct FeedsBefore {
    written: usize,
    record: Option<serde_json::Value>,
    journal: bool,
    journal_names_site: bool,
}

/// The world: the loop's approvals over a real permission file, the
/// engine over the fake's files, and what the oracle knows.
struct World {
    dir: tempfile::TempDir,
    approvals: Approvals,
    engine: Engine,
    io: Fake,
    now: Ms,
    next_id: u64,
    next_hold: u64,
    holds: Vec<(HoldId, &'static str)>,
    /// Checks out: their op's ID and site.
    checks: Vec<(u64, &'static str)>,
    /// Consents to decide, by site.
    tokens: Vec<(&'static str, String)>,
    /// Ops answered later: their ID, and what each takes away or gives
    /// back if it succeeds.
    pending_ops: Vec<(u64, Effect)>,
    /// What the users took away, held off until they give it back.
    off: BTreeSet<(&'static str, Off)>,
    changed: Arc<Mutex<Vec<String>>>,
    /// Sites whose grants changed and aren't told yet: an op's own changes
    /// are told after its answer (design 0015, D2), so they may wait while
    /// it is out, but none once no op is.
    owed: BTreeSet<&'static str>,
    /// The worker's writes that took effect and its notices, so far:
    /// notices never pass writes.
    wrote: usize,
    told: usize,
    /// A permission file held unreadable for one step.
    held: Option<crate::unreadable::Unreadable>,
    /// The permission file's bytes while a directory stands in its place.
    broken: Option<Vec<u8>>,
    /// What the run reached, for a sweep's report.
    stats: BTreeMap<&'static str, usize>,
    log: Vec<String>,
}

fn feeds_text() -> String {
    let origin = r#"{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}},"feedGranted":true,"grantedAt":1,"feeds":{}}"#;
    format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{}":{origin},"{}":{origin}}}}}"#,
        SITES[0], SITES[1]
    )
}

impl World {
    /// The world at its start; `distinct` draws distinct random bytes, as
    /// the OS does, else the same each time (every consent's token the
    /// same).
    fn new(distinct: bool) -> World {
        let dir = tempfile::tempdir().unwrap();
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            dir.path().to_path_buf(),
            vec![StoreKind::Swarm],
            CLOCKS.wall_ms,
        );
        let changed = Arc::new(Mutex::new(Vec::new()));
        let mut io = Fake {
            reads_saves: true,
            manifest_saves: vec![r#"{"version":1,"records":{}}"#.to_owned()],
            feed_texts: vec![feeds_text()],
            distinct_random: distinct,
            ..Fake::default()
        };
        let engine = Self::engine(&approvals, &mut io, &changed);
        World {
            dir,
            approvals,
            engine,
            io,
            now: 0,
            next_id: 100,
            next_hold: 0,
            holds: Vec::new(),
            checks: Vec::new(),
            tokens: Vec::new(),
            pending_ops: Vec::new(),
            off: BTreeSet::new(),
            changed,
            owed: BTreeSet::new(),
            broken: None,
            stats: BTreeMap::new(),
            wrote: 0,
            told: 0,
            held: None,
            log: Vec::new(),
        }
    }

    /// The engine as the swarm thread starts it: the loop's Swarm grants,
    /// their file's writer, the feed store from its last text, the manifest
    /// store loaded from the fake's files as the thread's start loads it
    /// (a read the OS fails leaving it unread), and the flags published.
    fn engine(approvals: &Approvals, io: &mut Fake, changed: &Arc<Mutex<Vec<String>>>) -> Engine {
        let (grants, file) = approvals.swarm_grants();
        let file = file.unwrap();
        let mut shared = Shared::new(grants, Bindings::default());
        shared.connects = file.connects.clone();
        shared.stores_unread = file.stores_unread.clone();
        shared.grants_writer = Some(Box::new(CountingWriter {
            file: crate::swarm::thread::GrantsFile { file },
            changed: Arc::clone(changed),
        }));
        let text = io.feed_texts.last().cloned().unwrap_or_else(feeds_text);
        shared.keeper = Keeper::new(FeedStore::load(Some(text.as_bytes()), 0, |_| false).store);
        let mut manifests = ManifestStore::new();
        let file = super::Io::read_manifests(io);
        let _ = manifests.load(&file, || super::Io::read_manifests_backup(io));
        shared.manifests = manifests;
        shared.stores_moved = true;
        shared.publish_stores();
        Engine::new(Bounds::default(), shared, true)
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn page(site: &str) -> Context {
        Context {
            caller: CallerKind::Page,
            page: Some(PageContext {
                origin: site.into(),
                top_origin: site.into(),
                frame: 1,
                navigation: 1,
                agent: Some(false),
                transport_key: None,
            }),
        }
    }

    /// The permission file's grants, as a restart would read them.
    fn on_file(&self) -> crate::grants::Grants {
        let mut grants = crate::grants::Grants::new();
        grants.configure(self.dir.path().to_path_buf(), vec![StoreKind::Swarm], 0);
        grants
    }

    fn permission_bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(self.dir.path().join("swarm-permissions.json")).ok()
    }

    /// A loop request: its reply, the changes it reports handed to the
    /// worker as serve hands them, and its reread request.
    fn loop_request(
        &mut self,
        method: &str,
        params: serde_json::Value,
        context: &Context,
    ) -> Result<serde_json::Value, ErrorBody> {
        let reply = self
            .approvals
            .request(1, method, &params, context, CLOCKS)
            .map(|payload| serde_json::from_slice::<serde_json::Value>(&payload).unwrap());
        reply.map(|reply| reply["result"].clone())
    }

    /// The loop's reports to the worker after a request.
    fn hand_over(&mut self) {
        for change in self.approvals.take_swarm_changes() {
            self.engine
                .grant_changed(
                    &mut self.io,
                    self.now,
                    &change.key,
                    change.projection,
                    change.since,
                    change.narrowed,
                )
                .unwrap();
        }
        if self.approvals.take_swarm_reread() {
            self.engine.reread_stores(&mut self.io, self.now).unwrap();
        }
    }

    /// The `approval.changed` keys the loop sent since the last call.
    fn loop_events(&mut self) -> Vec<String> {
        self.approvals
            .take_events()
            .iter()
            .filter_map(|payload| serde_json::from_slice::<serde_json::Value>(payload).ok())
            .filter(|event| event["data"]["store"] == "swarm")
            .filter_map(|event| event["data"]["key"].as_str().map(str::to_owned))
            .collect()
    }

    fn worker_op(&mut self, method: &'static str, params: &str, caller: ops::Caller) -> u64 {
        let id = self.id();
        self.engine
            .op(&mut self.io, self.now, id, method, Some(params), caller)
            .unwrap();
        id
    }

    /// One random step, and what it says about the invariants.
    #[expect(clippy::too_many_lines, reason = "one arm per kind of step")]
    fn step(&mut self, rng: &mut Rng) {
        let snapshot_before = snapshot(&self.engine.shared().grants);
        self.changed.lock().unwrap().clear();
        self.io.changed.clear();
        let mut loop_told = Vec::new();
        // Weighted towards what makes journals and waiting narrowings: checks
        // answered with the manifest, decisions, failed saves.
        const WEIGHTS: [(u64, u64); 15] = [
            (0, 3),  // the loop takes access away
            (3, 3),  // a page gives it back
            (6, 1),  // a feed revoke
            (7, 1),  // a feed grant
            (8, 3),  // a check
            (9, 4),  // a fetch answered
            (11, 3), // a decision
            (12, 1), // Disconnect or Ask each time
            (13, 1), // a hold
            (14, 4), // a failure
            (15, 2), // time
            (18, 1), // a file mended
            (19, 1), // a restart
            (20, 2), // a decision whose commit fails
            (21, 2), // the loop takes access away while saves fail
        ];
        let total: u64 = WEIGHTS.iter().map(|(_, w)| w).sum();
        let mut pick = rng.below(total);
        let mut kind = 0;
        for (k, w) in WEIGHTS {
            if pick < w {
                kind = k;
                break;
            }
            pick -= w;
        }
        let site = rng.site();
        self.log.push(format!("(step {kind})"));
        match kind {
            // The chrome takes access away from the loop.
            0..=2 => {
                let (what, off) = match rng.below(4) {
                    0 => (serde_json::json!("grant"), Off::Connection),
                    1 => (serde_json::json!({ "flag": "publish" }), Off::Publish),
                    2 => (serde_json::json!("messaging"), Off::Messaging),
                    _ => (serde_json::json!("storage"), Off::Storage),
                };
                let before = (self.permission_bytes(), snapshot_before.clone());
                let params = serde_json::json!({ "store": "swarm", "key": site, "what": what });
                self.log.push(format!("loop revoke {site} {what}"));
                match self.loop_request("approval.revoke", params, &Context::chrome()) {
                    Err(ref error) if error.code == ErrorCode::Storage => {
                        self.note("loop refused");
                        if error
                            .data
                            .as_ref()
                            .is_some_and(|d| d.get("applied").is_none())
                        {
                            assert_eq!(
                                (
                                    self.permission_bytes(),
                                    snapshot(&self.engine.shared().grants)
                                ),
                                before,
                                "a refused revoke wrote: {error:?}"
                            );
                        }
                    }
                    Ok(reply) => {
                        if reply["revoked"] == true {
                            self.took_away(site, off);
                        }
                    }
                    Err(error) => {
                        // Refusal: nothing written.
                        if error
                            .data
                            .as_ref()
                            .is_some_and(|d| d.get("applied").is_none())
                        {
                            assert_eq!(
                                (
                                    self.permission_bytes(),
                                    snapshot(&self.engine.shared().grants)
                                ),
                                before,
                                "a refused revoke wrote: {error:?}"
                            );
                        }
                    }
                }
                loop_told.extend(self.loop_events());
                self.hand_over();
            }
            // A page gives access back from the loop.
            3..=5 => {
                let (change, gives) = match rng.below(4) {
                    0 => (
                        serde_json::json!({ "op": "connect" }),
                        vec![Off::Connection],
                    ),
                    1 => (
                        serde_json::json!({ "op": "flag", "flag": "publish" }),
                        vec![Off::Publish],
                    ),
                    2 => (
                        serde_json::json!({ "op": "messaging" }),
                        vec![Off::Messaging],
                    ),
                    _ => (serde_json::json!({ "op": "storage" }), vec![Off::Storage]),
                };
                let before = (self.permission_bytes(), snapshot_before.clone());
                self.log.push(format!("page grant {site} {change}"));
                let params = serde_json::json!({ "store": "swarm", "change": change });
                match self.loop_request("approval.grant", params, &Self::page(site)) {
                    Ok(_) => {
                        for off in gives {
                            self.gave_back(site, off);
                        }
                        // A connect replaces the entry: its rules and grants
                        // start off.
                    }
                    Err(error) => {
                        if error.code == ErrorCode::Storage
                            && error
                                .data
                                .as_ref()
                                .is_some_and(|d| d.get("applied").is_none())
                        {
                            assert_eq!(
                                (
                                    self.permission_bytes(),
                                    snapshot(&self.engine.shared().grants)
                                ),
                                before,
                                "a refused grant wrote: {error:?}"
                            );
                        }
                    }
                }
                loop_told.extend(self.loop_events());
                self.hand_over();
            }
            // The chrome revokes a site's feed access on the worker.
            6 => {
                self.log.push(format!("feed revoke {site}"));
                let feeds = self.feeds_before(site);
                let params =
                    format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{site}"}}}}"#);
                let id = self.worker_op(ops::IDENTITIES, &params, ops::Caller::Chrome);
                self.pending_ops
                    .push((id, Effect::Takes(site, vec![Off::FeedGrant])));
                self.refused_wrote_nothing(id, site, &feeds);
            }
            // Main grants a site's feed access on the worker.
            7 => {
                self.log.push(format!("feed grant {site}"));
                let feeds = self.feeds_before(site);
                let params = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{site}"}}}}"#);
                let id = self.worker_op(ops::IDENTITIES, &params, ops::Caller::Shell);
                self.pending_ops
                    .push((id, Effect::Gives(site, vec![Off::FeedGrant])));
                self.refused_wrote_nothing(id, site, &feeds);
            }
            // A manifest check starts.
            8 => {
                self.log.push(format!("check {site}"));
                let params = format!(
                    r#"{{"op":"check","key":{{"string":"{site}"}},"url":{{"string":"{site}/index.html"}},"eager":{{"boolean":true}}}}"#
                );
                let id = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
                self.checks.push((id, site));
            }
            // A fetch out is answered: absent, the manifest, or unavailable.
            9 | 10 => {
                let out: Vec<u64> = self
                    .io
                    .sent
                    .iter()
                    .filter(|(_, method, _, _)| *method == "shell.swarm_manifest")
                    .map(|(id, _, _, _)| *id)
                    .collect();
                if let Some(call) = out
                    .get(usize::try_from(rng.below(out.len() as u64)).unwrap_or(0))
                    .copied()
                {
                    self.io.sent.retain(|(id, _, _, _)| *id != call);
                    let reply = match rng.below(5) {
                        0 => serde_json::json!({ "status": 404, "body_base64": "" }),
                        1..=3 => serde_json::json!({
                            "status": 200,
                            "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
                        }),
                        _ => serde_json::json!({ "status": 503, "body_base64": "" }),
                    };
                    self.log
                        .push(format!("fetch {call} -> {}", reply["status"]));
                    self.engine
                        .response(&mut self.io, self.now, call, Ok(&reply.to_string()))
                        .unwrap();
                }
            }
            // A consent decided: allow.
            11 => {
                if let Some(at) = (!self.tokens.is_empty())
                    .then(|| usize::try_from(rng.below(self.tokens.len() as u64)).unwrap_or(0))
                {
                    let (site, token) = self.tokens.remove(at);
                    self.log.push(format!("decide allow {site}"));
                    let params = format!(
                        r#"{{"op":"decide","key":{{"string":"{site}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
                    );
                    let id = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
                    // The user allowed it: what it grants is theirs, now or
                    // when its journal is replayed, though it fails after
                    // saving that journal.
                    for off in [
                        Off::Connection,
                        Off::Publish,
                        Off::Messaging,
                        Off::Storage,
                        Off::FeedGrant,
                    ] {
                        self.gave_back(site, off);
                    }
                    self.pending_ops.push((id, Effect::Neither));
                }
            }
            // The chrome's Disconnect or Ask each time on the worker.
            12 => {
                let disconnect = rng.below(2) == 0;
                self.log.push(format!(
                    "manifest {} {site}",
                    if disconnect {
                        "disconnect"
                    } else {
                        "individual"
                    }
                ));
                let params = if disconnect {
                    format!(r#"{{"op":"disconnect","origin":{{"string":"{site}"}}}}"#)
                } else {
                    format!(
                        r#"{{"op":"use-individual","origin":{{"string":"{site}"}},"capability":{{"string":"publish"}}}}"#
                    )
                };
                let id = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
                // A Disconnect takes the connection and the feed grant.
                let effect = if disconnect {
                    Effect::Takes(site, vec![Off::Connection, Off::FeedGrant])
                } else {
                    Effect::Neither
                };
                self.pending_ops.push((id, effect));
            }
            // SW-1's hold on a site starts, or one ends.
            13 => {
                if self.holds.is_empty() || rng.below(2) == 0 {
                    self.next_hold += 1;
                    let hold = HoldId(1000 + self.next_hold);
                    self.log.push(format!("hold {site}"));
                    self.engine
                        .shared_mut()
                        .keeper
                        .hold(hold, JsString::from(site));
                    self.holds.push((hold, site));
                } else {
                    let (hold, site) = self.holds.remove(0);
                    self.log.push(format!("release {site}"));
                    self.engine.release_hold(&mut self.io, hold);
                    self.engine.tick(&mut self.io, self.now).unwrap();
                }
            }
            // One-shot failures.
            14 => {
                let which =
                    [0, 1, 2, 2, 3, 3, 3, 4, 5, 6][usize::try_from(rng.below(10)).unwrap_or(0)];
                self.log.push(format!("fail {which}"));
                match which {
                    0 => self.io.os_fails_next_reads += 1,
                    1 => {
                        self.io.fail_reads += 1;
                        self.io.os_fails_next_backups += 1;
                    }
                    2 => self.io.os_fails_next_copies += 1,
                    3 => self.io.fail_next_saves += 1,
                    4 => self.io.fail_next_feeds += 1,
                    5 => {
                        let path = self.dir.path().join("swarm-permissions.json");
                        if path.exists() && self.held.is_none() && self.broken.is_none() {
                            self.held = crate::unreadable::Unreadable::make(&path);
                        }
                    }
                    // The permission file's writes fail: a directory stands
                    // where each write renames its temp file to, the file's
                    // bytes kept to put back.
                    _ => {
                        let path = self.dir.path().join("swarm-permissions.json");
                        if self.held.is_none()
                            && self.broken.is_none()
                            && let Ok(bytes) = std::fs::read(&path)
                        {
                            std::fs::remove_file(&path).unwrap();
                            std::fs::create_dir(&path).unwrap();
                            self.broken = Some(bytes);
                        }
                    }
                }
            }
            // Time passes: retries, bounds.
            15..=17 => {
                let by = [1, 1_000, 10_000, 60_000][usize::try_from(rng.below(4)).unwrap_or(0)];
                self.now = self.now.saturating_add(by);
                self.log.push(format!("tick {by}"));
                self.engine.tick(&mut self.io, self.now).unwrap();
            }
            // A held permission file reads again.
            18 => {
                if self.held.take().is_some() {
                    self.log.push("permission file readable".to_owned());
                }
                self.mend();
            }
            // A decision whose journal is saved and whose commit fails: its
            // grants made, its journal left for a replay.
            20 => {
                if let Some(at) = (!self.tokens.is_empty())
                    .then(|| usize::try_from(rng.below(self.tokens.len() as u64)).unwrap_or(0))
                {
                    let (site, token) = self.tokens.remove(at);
                    self.log
                        .push(format!("decide allow {site}, its commit failing"));
                    for off in [
                        Off::Connection,
                        Off::Publish,
                        Off::Messaging,
                        Off::Storage,
                        Off::FeedGrant,
                    ] {
                        self.gave_back(site, off);
                    }
                    self.io.fail_saves_from = Some(self.io.manifest_saves.len() + 1);
                    let params = format!(
                        r#"{{"op":"decide","key":{{"string":"{site}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
                    );
                    let id = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
                    self.pending_ops.push((id, Effect::Neither));
                    self.io.fail_saves_from = None;
                }
            }
            // The chrome turns a rule off, or disconnects, while every
            // manifest save fails: its detach can't commit, and waits.
            21 => {
                let (what, off) = if rng.below(2) == 0 {
                    (serde_json::json!({ "flag": "publish" }), Off::Publish)
                } else {
                    (serde_json::json!("grant"), Off::Connection)
                };
                self.log
                    .push(format!("loop revoke {site} {what}, saves failing"));
                let params = serde_json::json!({ "store": "swarm", "key": site, "what": what });
                if let Ok(reply) = self.loop_request("approval.revoke", params, &Context::chrome())
                    && reply["revoked"] == true
                {
                    self.took_away(site, off);
                }
                loop_told.extend(self.loop_events());
                self.io.fail_saves_from = Some(self.io.manifest_saves.len());
                self.hand_over();
                self.io.fail_saves_from = None;
            }
            // A restart from the files.
            _ => {
                if self.holds.is_empty() && self.held.is_none() && self.broken.is_none() {
                    self.log.push("restart".to_owned());
                    self.note("restart");
                    self.restart();
                }
            }
        }
        self.collect_answers();
        // A restart reads the grants afresh from the file (one a failed
        // narrowing's write left behind memory gives that grant back, as
        // its refusal said): main reads them anew too, so the step tells
        // nothing.
        let snapshot_before = if self.log.last().is_some_and(|step| step == "restart") {
            snapshot(&self.engine.shared().grants)
        } else {
            snapshot_before
        };
        if !self.engine.detaches.is_empty() {
            self.note("a detach waiting");
        }
        if !self.engine.shared().held_replays.is_empty() {
            self.note("a journal held");
        }
        if self.engine.shared().stores_unread.manifests() {
            self.note("manifest store unread");
        }
        if self.engine.shared().manifests.pending_journal() {
            self.note("a journal pending");
        }
        self.check(&snapshot_before, &loop_told);
    }

    /// The permission file back where a directory stood, with the bytes it
    /// had: the writes that failed meanwhile never reached it.
    fn mend(&mut self) {
        if let Some(bytes) = self.broken.take() {
            let path = self.dir.path().join("swarm-permissions.json");
            std::fs::remove_dir_all(&path).unwrap();
            std::fs::write(&path, bytes).unwrap();
            self.log.push("permission file writable".to_owned());
        }
    }

    fn note(&mut self, what: &'static str) {
        *self.stats.entry(what).or_default() += 1;
    }

    /// What a feed change's refusal is checked against: the feed texts
    /// written so far, the site's record in the last, and whether a journal
    /// admitted earlier, which the change settles first, may write the site.
    fn feeds_before(&self, site: &'static str) -> FeedsBefore {
        // A journal in memory, or in the file, which a store not loaded
        // loads and settles first.
        let saved = self
            .io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .and_then(|doc| {
                doc.get("pending")
                    .filter(|p| !p.is_null())
                    .map(ToString::to_string)
            });
        let journal = self.engine.shared().manifests.pending_journal() || saved.is_some();
        // One that names the site may change its record when its replay
        // writes. Not readable in the file, it may.
        let journal_names_site = journal && saved.is_none_or(|pending| pending.contains(site));
        FeedsBefore {
            written: self.io.feed_texts.len(),
            record: self.feed_record(site),
            journal,
            journal_names_site,
        }
    }

    /// The site's record in the last feed text written.
    fn feed_record(&self, site: &str) -> Option<serde_json::Value> {
        let text = self.io.feed_texts.last()?;
        let doc: serde_json::Value = serde_json::from_str(text).ok()?;
        doc.get("origins")?.get(site).cloned()
    }

    /// A worker feed change answered with a refusal wrote nothing of its
    /// own. With no journal pending it wrote nothing at all; with one, the
    /// journal's replay may write the file first (a settlement that then
    /// fails is refused too), and the site's record stays as it was unless
    /// the journal names the site.
    fn refused_wrote_nothing(&mut self, id: u64, site: &'static str, before: &FeedsBefore) {
        let refused = self
            .io
            .answers
            .iter()
            .any(|(answered, answer)| *answered == id && matches!(answer, Answer::Error(e) if e.code == ErrorCode::Storage || e.code == ErrorCode::NotMoved));
        if !refused {
            return;
        }
        if before.journal {
            self.note("worker refused after settling");
            if !before.journal_names_site {
                assert_eq!(
                    self.feed_record(site),
                    before.record,
                    "a refused feed change wrote its site"
                );
            }
        } else {
            assert_eq!(
                self.io.feed_texts.len(),
                before.written,
                "a refused feed change wrote"
            );
        }
    }

    fn took_away(&mut self, site: &'static str, off: Off) {
        self.off.insert((site, off));
        if off == Off::Connection {
            // A disconnect takes everything the entry held.
            for off in [Off::Publish, Off::Messaging, Off::Storage] {
                self.off.insert((site, off));
            }
        }
    }

    fn gave_back(&mut self, site: &'static str, off: Off) {
        self.off.remove(&(site, off));
        if off == Off::Connection {
            for off in [Off::Publish, Off::Messaging, Off::Storage] {
                self.off.remove(&(site, off));
            }
        }
    }

    /// The worker's answers: a feed revoke that succeeded took access
    /// away; a check's consent kept to decide.
    fn collect_answers(&mut self) {
        let answers = std::mem::take(&mut self.io.answers);
        for (id, answer) in answers {
            match &answer {
                Answer::Error(error) if error.code == ErrorCode::Storage => {
                    self.note("worker refused: storage");
                }
                Answer::Error(error) if error.code == ErrorCode::NotMoved => {
                    self.note("worker refused: not_moved");
                }
                Answer::Error(_) => self.note("worker error"),
                Answer::Result(text) if text.contains("being settled") => {
                    self.note("worker refused: journal held");
                }
                Answer::Result(text) if text.contains("error_typed") => {
                    self.note("worker thrown");
                }
                Answer::Result(text) if text.contains(r#"["allowed",{"boolean":true}]"#) => {
                    self.note("decide allowed");
                }
                _ => self.note("worker answered"),
            }
            if let Some(at) = self.checks.iter().position(|(check, _)| *check == id) {
                let (_, site) = self.checks.remove(at);
                if let Answer::Result(text) = &answer
                    && text.contains(r#"["kind",{"string":"consent"}]"#)
                    && let Some(token) = text
                        .split(r#"["token",{"string":""#)
                        .nth(1)
                        .and_then(|rest| rest.split('"').next())
                {
                    self.tokens.push((site, token.to_owned()));
                }
                continue;
            }
            if let Some(at) = self.pending_ops.iter().position(|(op, _)| *op == id) {
                let (_, effect) = self.pending_ops.remove(at);
                let succeeded =
                    matches!(&answer, Answer::Result(text) if !text.contains("error_typed"));
                match effect {
                    Effect::Takes(site, offs) if succeeded => {
                        for off in offs {
                            self.took_away(site, off);
                        }
                    }
                    Effect::Gives(site, offs) if succeeded => {
                        for off in offs {
                            self.gave_back(site, off);
                        }
                    }
                    Effect::Takes(..) | Effect::Gives(..) | Effect::Neither => {}
                }
            }
        }
    }

    fn restart(&mut self) {
        // D17's crash window: a narrowing whose detach hadn't run is lost
        // with the thread, so its revoke isn't held past the restart.
        let pending: BTreeSet<String> = self
            .engine
            .detaches
            .iter()
            .map(|detach| detach.site().as_str().to_owned())
            .collect();
        self.off.retain(|(site, _)| !pending.contains(*site));
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            self.dir.path().to_path_buf(),
            vec![StoreKind::Swarm],
            CLOCKS.wall_ms,
        );
        self.approvals = approvals;
        self.io.sent.clear();
        self.io.answers.clear();
        // The ops out are gone with the thread, and their notices: main
        // reads the grants afresh at a restart.
        self.owed.clear();
        self.checks.clear();
        self.tokens.clear();
        self.pending_ops.clear();
        self.engine = Self::engine(&self.approvals, &mut self.io, &self.changed);
        // The feed grants a user gave back meanwhile (main's grant) are the
        // file's now.
    }

    /// The invariants after a step.
    #[expect(
        clippy::print_stderr,
        reason = "the trace a sweep asks for in its environment"
    )]
    fn check(&mut self, before: &BTreeMap<&'static str, String>, loop_told: &[String]) {
        let shared = self.engine.shared();
        // Revoke: what a user took away stays off, in memory and in the
        // files.
        // The permission file as a restart reads it, where it reads: a held
        // one isn't read (its load would wait out the read's retries).
        let readable = self.held.is_none() && self.broken.is_none();
        let file = if readable {
            self.on_file()
        } else {
            crate::grants::Grants::new()
        };
        let feeds_file: serde_json::Value = self
            .io
            .feed_texts
            .last()
            .map(|text| serde_json::from_str(text).unwrap())
            .unwrap_or(serde_json::Value::Null);
        for (site, off) in &self.off {
            let memory = shared.grants.lock().unwrap();
            let on_disk = file.view::<SwarmStore>(0);
            let (in_memory, in_file) = match off {
                Off::Connection => (memory.entry(site).is_some(), on_disk.entry(site).is_some()),
                Off::Publish => (
                    memory.flag(site, SwarmFlag::Publish),
                    on_disk.flag(site, SwarmFlag::Publish),
                ),
                Off::Messaging => (memory.has_messaging(site), on_disk.has_messaging(site)),
                Off::Storage => (memory.has_storage(site), on_disk.has_storage(site)),
                Off::FeedGrant => (
                    shared.keeper.store().has_feed_grant(&JsString::from(*site)),
                    feeds_file["origins"][*site]["feedGranted"] == true,
                ),
            };
            assert!(!in_memory, "{site}'s {off:?} back on in memory");
            if readable {
                assert!(!in_file, "{site}'s {off:?} back on in its file");
            }
        }
        // Status: a store whose last read failed is refused.
        if self.io.last_manifest_read_failed && !shared.manifests.is_loaded() {
            assert!(
                shared.stores_unread.manifests(),
                "the manifest store's read failed, the status clear"
            );
        }
        if shared.feeds_unread {
            assert!(shared.stores_unread.feeds());
        }
        // Notifications: every site whose grants changed was told, and the
        // worker told no site more times than its writes changed it.
        let after = snapshot(&shared.grants);
        if std::env::var_os("FREEDOM_SWARM_STATE_TRACE").is_some() {
            eprintln!(
                "TRACE {:?} told {:?} wrote {:?} loop {:?} A {} B {} off {:?} detaches {} held {:?} pending {}",
                self.log.last(),
                self.io.changed,
                self.changed.lock().unwrap(),
                loop_told,
                after[SITES[0]],
                after[SITES[1]],
                self.off,
                self.engine.detaches.len(),
                self.engine.shared().held_replays,
                self.engine.shared().manifests.pending_journal(),
            );
        }
        let told: Vec<String> = self
            .io
            .changed
            .iter()
            .cloned()
            .chain(loop_told.iter().cloned())
            .collect();
        for site in SITES {
            if told.iter().any(|key| key == site) {
                self.owed.remove(site);
            } else if before.get(site) != after.get(site) {
                self.owed.insert(site);
            }
        }
        self.told += self.io.changed.len();
        self.wrote += self.changed.lock().unwrap().len();
        assert!(
            self.told <= self.wrote,
            "{} notices for {} writes so far",
            self.told,
            self.wrote
        );
        if self.engine.ops.is_empty() {
            assert!(
                self.owed.is_empty(),
                "grants changed untold with no op out: {:?}",
                self.owed
            );
        }
    }
}

/// One seed's run: its steps, each checked; what it reached. Consent
/// tokens are distinct, as the OS's random bytes make them.
fn run(seed: u64, steps: usize) -> BTreeMap<&'static str, usize> {
    run_with(seed, steps, true)
}

/// [`run`], the random bytes `distinct` or each the same.
fn run_with(seed: u64, steps: usize, distinct: bool) -> BTreeMap<&'static str, usize> {
    let mut rng = Rng::new(seed);
    let mut world = World::new(distinct);
    for step in 0..steps {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            world.step(&mut rng);
        }));
        if let Err(panic) = outcome {
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            panic!(
                "seed {seed} failed at step {step}: {message}\nsteps:\n{}",
                world.log.join("\n")
            );
        }
    }
    world.mend();
    world.stats
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Seeds that found a failure, kept: each with the steps it took.
const PINNED: &[(u64, usize)] = &[
    // The engine's: a narrowing queued behind its site's own check wasn't
    // held, so another site's detach replayed the site's allow journal and
    // gave the connection back. The eleventh round held only a narrowing
    // waiting for its unread store; this seed fails with either hold out.
    (57, 60),
    // The engine's: a narrowing's retry replayed its site's allow journal
    // and took back only its own rule, its settlement then failing; the
    // user's disconnect queued behind it waited, the connection given
    // back in memory meanwhile.
    (1073, 60),
    // The engine's: an allow that waited behind an earlier detach of its
    // site ran after the user's disconnect, which came after it, and
    // connected the site again while the disconnect's detach waited for an
    // older check whose fetch was out.
    (19540, 60),
    // The oracle's: a failed narrowing write the test's own writer called
    // unchanged (it uses the thread's writer now); a restart's reread of
    // the permission file counted as notices owed; a refused feed change
    // whose settlement of an earlier journal (one only in the file, as the
    // store wasn't loaded) rewrote the feed file before the refusal.
    (22, 60),
    (277, 60),
    (918, 60),
];

/// Seeds run with every consent's token the same, each with its steps.
const PINNED_SAME_TOKENS: &[(u64, usize)] = &[
    // The engine's: two checks' consents with the same token (the fake's
    // random bytes, then always the same), and a decide under one site's
    // key decided the other's consent, the store taking the first with that
    // token, so the other site was connected out of its turn. It also runs
    // with distinct tokens, as every seed does.
    (4785, 60),
];

#[test]
fn the_pinned_seeds_hold() {
    for (seed, steps) in PINNED.iter().chain(PINNED_SAME_TOKENS) {
        run(*seed, *steps);
    }
    for (seed, steps) in PINNED_SAME_TOKENS {
        run_with(*seed, *steps, false);
    }
}

/// A few hundred fixed seeds, or a longer sweep where the environment
/// asks for one.
#[test]
#[expect(
    clippy::print_stderr,
    reason = "the report a sweep asks for in its environment"
)]
fn the_refusal_holds_across_random_orderings() {
    let first = env("FREEDOM_SWARM_STATE_FIRST", 1);
    let seeds = env("FREEDOM_SWARM_STATE_SEEDS", 200);
    let steps = usize::try_from(env("FREEDOM_SWARM_STATE_STEPS", 40)).unwrap_or(40);
    let mut reached: BTreeMap<&'static str, usize> = BTreeMap::new();
    for seed in first..first.saturating_add(seeds) {
        for (what, count) in run(seed, steps) {
            *reached.entry(what).or_default() += count;
        }
    }
    if std::env::var_os("FREEDOM_SWARM_STATE_REPORT").is_some() {
        eprintln!("seeds {first}..{} of {steps} steps reached:", first + seeds);
        for (what, count) in &reached {
            eprintln!("  {what}: {count}");
        }
    }
}
