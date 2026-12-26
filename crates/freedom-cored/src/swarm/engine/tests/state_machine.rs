//! A seeded, randomized state machine over the swarm thread's engine and
//! the event loop's approvals (design 0015's refusal of a user's Swarm
//! permission change, D17's detaches). Each seed runs a random sequence of
//! user changes from the loop and the worker, the loop's reports handed to
//! the worker later, in order (a response or an op may come first), checks
//! whose fetches are answered in random order, decisions, SW-1's holds,
//! one-shot read and write failures of each store (a damaged manifest file
//! falling back to its real previous primary, a feed file that reads only
//! after some tries), the wall clock and the monotonic one moving, and
//! restarts from the files (the stores pending until the thread's first
//! load). After every step:
//!
//! - **Refusal:** a loop change answered with a refusal left the
//!   permission file's bytes and memory as they were, reported nothing and
//!   told nothing; a worker feed change refused as it came wrote nothing of
//!   its own (one that first settles an older journal may have its replay
//!   write the feed file before the refusal: the site's own record then
//!   stays as it was, unless the journal names the site).
//! - **Revoke:** what a user took away, answered as a success, stays off in
//!   memory and in the files until a user's change gives it back.
//! - **Grant:** what a user gave (a page's grant, main's feed grant),
//!   answered as a success, stays on in memory and in the files until a
//!   user's change takes it away, or a decision the user allowed manages
//!   it.
//! - **Status:** the shared status follows the stores' last reads: pending
//!   until the thread's first load, then the feed store unread while its
//!   file hasn't read, the manifest store while its last read failed; a
//!   loop change meets the refusal naming that store, and goes through once
//!   they read.
//! - **Notifications:** the loop tells a site once for a change of its
//!   entry, never for a refusal; the worker tells each write of a site's
//!   grants once, a settlement's writes once per site, and with no op out
//!   every write is told.
//!
//! Each seed ends with a recovery: the faults gone, the holds released, the
//! reports delivered, every fetch answered and every answer acknowledged,
//! time moved past every retry. Every detach, journal and op must then
//! drain, the invariants hold, and a fresh change of each kind go through.
//!
//! Two hundred fixed seeds of forty steps run in every test run;
//! `FREEDOM_SWARM_STATE_SEEDS` (how many) and `FREEDOM_SWARM_STATE_STEPS`
//! (per seed) set a longer sweep, `FREEDOM_SWARM_STATE_FIRST` its first
//! seed, `FREEDOM_SWARM_STATE_REPORT` prints what the seeds reached, and
//! `FREEDOM_SWARM_STATE_TRACE` each step. A failing seed is printed with
//! its steps, and pinned below once fixed ([`PINNED`]).
//!
//! Known limits, left out of the invariants and named where they are: a
//! restart drops a change whose detach hadn't run, or whose report hadn't
//! reached the worker (D17's crash window), so that change's projection
//! isn't held past the restart; the Swarm store calls a rule turned off a
//! narrowing even where it was off, as the reference notifies each such
//! write, so such a write, which changes no entry, is counted against the
//! notices in total rather than per site; a damaged manifest file rolls the
//! store back to its backup, the previous primary, whose journal may make
//! again what was committed since (nothing can tell it was), so nothing
//! the users gave or took is held across that; a grant whose detach failed
//! and was dropped (best effort, as on main) isn't held while the record
//! still manages it, nor what they give while
//! that journal waits to replay, nor while a journal a failed Disconnect left
//! waits (it completes at its replay, as the reference's does), nor while
//! any journal pending in the file turns a grant off (a detach that failed
//! after saving its journal is dropped, as on main, and the journal replays
//! later over what was given since); a refusal at an op's later run
//! (not as it came) is checked by the revoke and grant invariants rather
//! than for no write at all.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use fc_approval::stores::{StoreKind, SwarmFlag};
use fc_protocol::message::{CallerKind, Context, PageContext};
use fc_swarm_provider::machine::keeper::{HoldId, Keeper};
use fc_swarm_provider::stores::feeds::FeedStore;
use fc_swarm_provider::stores::manifests::{Capability, ManifestStore, Projection};

use super::*;
use crate::approvals::{Approvals, Clocks, SwarmChange};

const SITES: [&str; 2] = [
    "bzz://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bzz://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
];

const MANIFEST: &str = r#"{"schema":"swarm-manifest/1","name":"Notes","description":"Notes on Swarm","capabilities":{"swarm":{"publish":{"why":"To publish"}}}}"#;

/// Sites of their own for the grant-given-back-alone template, which no
/// other step picks: its outcome is required whatever the others did.
const CHAT: &str = "bzz://c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";
const DRIVE: &str = "bzz://d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0";

/// Sites of their own for the rule-only-journal template.
const CHAT_ALONE: &str = "bzz://c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
const DRIVE_ALONE: &str = "bzz://d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";

/// Their manifests: the messaging grant and its rule, the storage grant
/// and its rule.
const CHAT_MANIFEST: &str = r#"{"schema":"swarm-manifest/1","name":"Chat","description":"Chat on Swarm","capabilities":{"swarm":{"messaging":{"why":"To chat"}}}}"#;
const DRIVE_MANIFEST: &str = r#"{"schema":"swarm-manifest/1","name":"Drive","description":"Files on Swarm","capabilities":{"swarm":{"storage":{"why":"To keep your files"}}}}"#;

/// Sites of their own for the sixteenth look's templates.
const CHAT_NEWER: &str = "bzz://c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
const DRIVE_NEWER: &str = "bzz://d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2";
const FULL_SITE: &str = "bzz://c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
const FULL_SECOND: &str = "bzz://c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5";
const BOUND_SITE: &str = "bzz://c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4";
const BOUND_PAD: &str = "bzz://e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";

const AFTER_COMMIT_SITE: &str =
    "bzz://c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6";
const CLEANUP_SITE: &str = "bzz://c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7";
const REPLAYED_SITE: &str =
    "bzz://c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8";
const READ_SITE: &str = "bzz://c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9";
const OFF_SITE: &str = "bzz://cacacacacacacacacacacacacacacacacacacacacacacacacacacacacacacaca";
const OTHER_OFF_SITE: &str =
    "bzz://cbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcb";
const INHERITED_SITE: &str =
    "bzz://cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const STANDING_SITE: &str =
    "bzz://cececececececececececececececececececececececececececececececece";
const DELAYED_SITE: &str = "bzz://cfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcfcf";
const BYTE_PAD: &str = "bzz://e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2";

/// Publish and messaging, for a record that manages both rules.
const PUBLISH_CHAT_MANIFEST: &str = r#"{"schema":"swarm-manifest/1","name":"Notes","description":"Notes and chat on Swarm","capabilities":{"swarm":{"publish":{"why":"To publish"},"messaging":{"why":"To chat"}}}}"#;

/// Messaging and storage, for the mixed journal.
const CHAT_DRIVE_MANIFEST: &str = r#"{"schema":"swarm-manifest/1","name":"Chat","description":"Chat and files on Swarm","capabilities":{"swarm":{"messaging":{"why":"To chat"},"storage":{"why":"To keep your files"}}}}"#;

/// The feed store's padding, under a site of its own that no step picks.
const PAD_SITE: &str = "bzz://e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0";

/// The fake's wall clock at its start.
const WALL: u64 = 1_767_225_600_123;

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

    /// One time in `n`.
    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[usize::try_from(self.below(of.len() as u64)).unwrap_or(0)]
    }

    fn site(&mut self) -> &'static str {
        self.pick(&SITES)
    }
}

/// The swarm thread's own Swarm grants' writer to the real file
/// (`GrantsFile`), noting each write that took effect, by the site whose
/// entry it changed (`None`: it changed none, a rule turned off where it
/// was off).
/// A loss waiting on later ops ([`World::judge_loss`]): their ids, the
/// site, the access, its widening's number, the writes its site's
/// transactions had met then, and what was found.
type DeferredLoss = (Vec<u64>, &'static str, Access, u64, u64, &'static str);

/// The sites each permission write changed (`None`: none of [`SITES`]).
type Writes = Arc<Mutex<Vec<Option<&'static str>>>>;

struct CountingWriter {
    file: crate::swarm::thread::GrantsFile,
    writes: Arc<Mutex<Vec<Option<&'static str>>>>,
    /// The writes that failed, by the transaction that met them (shared
    /// with the fake): a permission write is charged as its saves are.
    faults: Arc<Mutex<super::WriteFaults>>,
}

impl GrantsWriter for CountingWriter {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        let before = snapshot(grants);
        let written = self.file.write(grants, change);
        if written.error.is_some() {
            self.faults.lock().unwrap().met(None);
        }
        if written.effect != GrantEffect::Unchanged {
            let after = snapshot(grants);
            let sites: Vec<&'static str> = SITES
                .iter()
                .copied()
                .filter(|site| before[site] != after[site])
                .collect();
            let mut writes = self.writes.lock().unwrap();
            if sites.is_empty() {
                writes.push(None);
            } else {
                writes.extend(sites.into_iter().map(Some));
            }
        }
        written
    }

    fn known(&self) -> bool {
        self.file.known()
    }

    fn reload(&mut self, grants: &Mutex<SwarmStore>, wall_ms: u64) -> bool {
        self.file.reload(grants, wall_ms)
    }

    fn refresh_claims(&mut self, grants: &Mutex<SwarmStore>) {
        self.file.refresh_claims(grants);
    }

    /// The settlement of a file left behind (a detach makes it before its
    /// journal): a failed write as any.
    fn settle(&mut self, grants: &Mutex<SwarmStore>) -> Option<JsString> {
        let failed = self.file.settle(grants);
        if failed.is_some() {
            self.faults.lock().unwrap().met(None);
        }
        failed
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

/// A grant a site holds, which its user gives or takes away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Access {
    Connection,
    Publish,
    Messaging,
    Storage,
    FeedGrant,
}

impl Access {
    /// The access a detached projection is.
    fn of(projection: Projection) -> Option<Access> {
        match projection {
            Projection::Connection => Some(Access::Connection),
            Projection::AutoApprove(Capability::Publish) => Some(Access::Publish),
            Projection::MessagingGrant => Some(Access::Messaging),
            Projection::StorageGrant => Some(Access::Storage),
            _ => None,
        }
    }

    /// What taking it away takes: a disconnect, the entry and all it held.
    fn group(self) -> &'static [Access] {
        match self {
            Access::Connection => &[
                Access::Connection,
                Access::Publish,
                Access::Messaging,
                Access::Storage,
            ],
            Access::Publish => &[Access::Publish],
            Access::Messaging => &[Access::Messaging],
            Access::Storage => &[Access::Storage],
            Access::FeedGrant => &[Access::FeedGrant],
        }
    }
}

/// Whether site `site`'s own feed-revoke debt is on disk under `root`
/// (`swarm-feed-revokes/`, each record `{"version":1,"site":…}`).
/// The projection a loop revoke of `what` narrows.
fn narrowed_projection(what: &serde_json::Value) -> Option<Projection> {
    match what {
        serde_json::Value::String(what) => match what.as_str() {
            "grant" => Some(Projection::Connection),
            "messaging" => Some(Projection::MessagingGrant),
            "storage" => Some(Projection::StorageGrant),
            _ => None,
        },
        what => match what["flag"].as_str() {
            Some("publish") => Some(Projection::AutoApprove(Capability::Publish)),
            Some("messaging") => Some(Projection::AutoApprove(Capability::Messaging)),
            Some("storage") => Some(Projection::AutoApprove(Capability::Storage)),
            _ => None,
        },
    }
}

fn debt_on_disk(root: &std::path::Path, site: &str) -> bool {
    // As a restart reads it (`grants/owed.rs`): named by the site's digest,
    // version 1, naming the site.
    let digest = fc_swarm_provider::stores::feeds::site_digest(site);
    let path = root
        .join(crate::grants::OWED_REVOKES_DIR)
        .join(format!("{digest}.json"));
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_some_and(|record| record["version"] == 1 && record["site"] == site)
}

/// What a worker op does to a site's access if it succeeds.
#[derive(Debug, Clone)]
enum Effect {
    Takes(&'static str, Vec<Access>),
    Gives(&'static str, Access),
    /// Ask each time for publish: the rule it manages goes off.
    Individual(&'static str),
    Neither,
}

/// The loop's word to the worker, in the order the loop gave it.
enum Mail {
    Change(SwarmChange),
    Reread,
}

/// A feed change's view before it runs, for its refusal's check.
struct FeedsBefore {
    written: usize,
    record: Option<serde_json::Value>,
    /// The site's record as memory holds it, which a settlement writes
    /// where a failed write left the file behind; `None` inside where the
    /// feed file is unread (an empty store stands in until it reads).
    in_memory: Option<Option<serde_json::Value>>,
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
    /// Ops answered later: their ID, and what each does if it succeeds.
    pending_ops: Vec<(u64, Effect)>,
    /// Each worker op's place in the ledger as it was admitted (D17): a
    /// Disconnect leaves a connection the loop made after it.
    op_seq: BTreeMap<u64, u64>,
    /// The oracle's own count of the user's actions (production's ledger
    /// not read): each op's admission and each successful widening or
    /// narrowing takes the next number.
    action_seq: u64,
    /// The writes its site's transactions met as each widening came (the
    /// fake's `WriteFaults`): a loss is explained by one met since (#752:
    /// only what its detach's attempt met, not every fault armed).
    widened_faults: BTreeMap<(String, Access), u64>,
    /// The writes charged to each site as each worker op came
    /// ([`World::faults_now`], the same total a loss is judged against), for
    /// main's direct feed grant, whose detach can run inline.
    op_faults: BTreeMap<u64, BTreeMap<&'static str, u64>>,
    /// A survivor's check waiting on later takes still out: their ids, the
    /// site, the access and its widening's number (the twenty-second
    /// review: kept, and resolved on those takes' outcome).
    deferred_survivors: Vec<(Vec<u64>, &'static str, Access, u64)>,
    /// The access the next loop change gives ([`World::loop_grant`]).
    giving: Option<Access>,
    /// The debts' writes fail ([`World::fail`] 8) until mended.
    debts_failing: bool,
    /// The sites whose Disconnect answered `feed_revoke_owed`: its debt
    /// owed in memory only, lost at a restart unless written since (design
    /// 0015, known limits: a narrowing not on disk when the process ends).
    unpersisted_debts: BTreeSet<&'static str>,
    /// The failed writes (the fake's, all sites) charged so far.
    faults_seen: u64,
    /// Each journal save's writer, by its index in the fake's saves: the op
    /// whose answer followed it in the same engine call, admitted before it.
    /// A detach's, or a background save's, has none (#752).
    save_owner: BTreeMap<usize, u64>,
    /// The manifest saves made before each worker op came: none before it
    /// is its own.
    op_admitted_saves: BTreeMap<u64, usize>,
    /// The failed writes charged to a site's detach that may have met them,
    /// beside its transactions' own.
    charged: BTreeMap<&'static str, u64>,
    /// The latest admission number of a check whose journal turned each
    /// site's access off (a prune's, a removal's): a later op that took it
    /// (D17), by the removal it made (#752).
    pruned_at: BTreeMap<(&'static str, Access), u64>,
    /// Losses (or ownership kept) that only a later op still out can
    /// explain: those ops, the site, the access, its widening's number, the
    /// writes met then, and what was found. Judged again once they reply
    /// (#752: a pending op explains nothing for good).
    deferred_losses: Vec<DeferredLoss>,
    /// Whether the site of main's direct feed grant (by op) had a feed
    /// record in memory as it came: a success then grants.
    feed_record_at: BTreeMap<u64, bool>,
    /// How often template 38 reached its journal standing after the failed
    /// retries (in this world's order, [`World::replay_in_process`]).
    t38_journal: usize,
    /// The commits template 38's off's detach meets failing: two (its
    /// replay and its first try), or a third, so its journal stands after
    /// the retries.
    t38_failing_commits: usize,
    /// When the user last widened, and last narrowed, each site's access,
    /// by [`World::action_seq`].
    widened_at: BTreeMap<(String, Access), u64>,
    narrowed_at: BTreeMap<(String, Access), u64>,
    /// Template 38 replays its journal in the same process in this world
    /// (else it restarts with it standing): set per seed.
    replay_in_process: bool,
    /// The loop's reports and reread requests not yet with the worker.
    mailbox: VecDeque<Mail>,
    /// The thread's first load hasn't said how the stores read.
    unpublished: bool,
    /// A journal that may take back what was given since, until it is
    /// replayed: one a rollback to the manifest file's backup brought back,
    /// or one a Disconnect left when its answer failed (it completes at its
    /// replay, as the reference's does).
    /// The journal a rollback to the backup restored, while it stands: it
    /// may replay over what the user gave since.
    rollback_journal: Option<serde_json::Value>,
    /// Whether the last loop change changed its site's entry.
    changed_entry: bool,
    /// Whether the seed ran its turn's-share template.
    starved: bool,
    /// Whether the seed ran its grant-given-back template.
    alone: bool,
    /// Whether the seed ran its feed-store-at-its-bound template.
    bounded: bool,
    /// Whether the seed ran its rule-only-journal template.
    rule_only: bool,
    /// Whether the seed ran its newer-rule template.
    newer: bool,
    /// Whether the seed ran its full-permission-file template.
    full: bool,
    /// Whether the seed ran its permission-bound template.
    bound: bool,
    /// Whether the seed ran its newer-rule-after-a-failed-commit template.
    after_commit: bool,
    /// Whether the seed ran its replay-at-its-own-position template.
    own_position: bool,
    /// Whether the seed ran its rule-off-at-the-byte-bound template.
    byte_bound: bool,
    /// Whether the seed ran its inherited-journal template.
    inherited: bool,
    /// Whether the seed ran its change-while-a-journal-stands template.
    standing: bool,
    /// Whether the seed ran its delayed-disconnect template.
    delayed: bool,
    /// What the users took away, held off until they give it back.
    off: BTreeSet<(&'static str, Access)>,
    /// What the users gave, held on until they take it away.
    on: BTreeSet<(&'static str, Access)>,
    /// What the users gave whose widening hasn't detached yet.
    awaiting: BTreeSet<(&'static str, Access)>,
    writes: Arc<Mutex<Vec<Option<&'static str>>>>,
    /// The worker's writes that took effect, by site, and those that
    /// changed no entry; its notices, and a settlement's left out, by site.
    wrote: BTreeMap<&'static str, usize>,
    unattributed: usize,
    told: BTreeMap<String, usize>,
    collapsed: BTreeMap<String, usize>,
    /// A permission file held unreadable until mended.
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
        approvals.configure_grants(dir.path().to_path_buf(), vec![StoreKind::Swarm], WALL);
        // The hello moved the Swarm stores too: the thread writes the feed
        // store and pays the debts (D17), as the vault sets it.
        approvals.configure_feed_owner();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mut io = Fake {
            reads_saves: true,
            manifest_saves: vec![r#"{"version":1,"records":{}}"#.to_owned()],
            feed_texts: vec![feeds_text()],
            distinct_random: distinct,
            backup_follows: true,
            ..Fake::default()
        };
        let engine = Self::engine(&mut approvals, &mut io, &writes, None, true, None);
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
            op_seq: BTreeMap::new(),
            action_seq: 0,
            widened_faults: BTreeMap::new(),
            op_faults: BTreeMap::new(),
            deferred_survivors: Vec::new(),
            feed_record_at: BTreeMap::new(),
            giving: None,
            debts_failing: false,
            unpersisted_debts: BTreeSet::new(),
            faults_seen: 0,
            save_owner: BTreeMap::new(),
            op_admitted_saves: BTreeMap::new(),
            charged: BTreeMap::new(),
            pruned_at: BTreeMap::new(),
            deferred_losses: Vec::new(),
            t38_journal: 0,
            t38_failing_commits: 2,
            widened_at: BTreeMap::new(),
            narrowed_at: BTreeMap::new(),
            replay_in_process: true,
            mailbox: VecDeque::new(),
            unpublished: false,
            rollback_journal: None,
            changed_entry: false,
            starved: false,
            alone: false,
            bounded: false,
            rule_only: false,
            newer: false,
            full: false,
            bound: false,
            after_commit: false,
            own_position: false,
            byte_bound: false,
            inherited: false,
            standing: false,
            delayed: false,
            off: BTreeSet::new(),
            on: BTreeSet::new(),
            awaiting: BTreeSet::new(),
            writes,
            wrote: BTreeMap::new(),
            unattributed: 0,
            told: BTreeMap::new(),
            collapsed: BTreeMap::new(),
            held: None,
            broken: None,
            stats: BTreeMap::new(),
            log: Vec::new(),
        }
    }

    /// The engine as the swarm thread starts it: the loop's Swarm grants,
    /// their file's writer, the feed store from its last text (or, where
    /// its read fails `feeds_unread` more times, an empty one standing in
    /// until it reads), the manifest store loaded from the fake's files as
    /// the thread's start loads it (a read the OS fails leaving it unread),
    /// and the flags pending until published (`publish`: at once). The
    /// stores published before the journal they found is registered, as
    /// `swarm/thread.rs` orders them; `connect`: a site the loop connects
    /// between the two (the twenty-second review, oracle items 1 and 4).
    fn engine(
        approvals: &mut Approvals,
        io: &mut Fake,
        writes: &Writes,
        feeds_unread: Option<u32>,
        publish: bool,
        connect: Option<(&'static str, Clocks)>,
    ) -> Engine {
        let (grants, file) = approvals.swarm_grants();
        let file = file.unwrap();
        let mut shared = Shared::new(grants, Bindings::default());
        shared.connects = file.connects.clone();
        // The ledger and the owed revokes the loop's grants share (D17), as
        // the vault hands them to the thread.
        (shared.ledger, shared.owed) = approvals.swarm_shared();
        shared.stores_unread = file.stores_unread.clone();
        shared.stores_unread.set_pending();
        shared.grants_writer = Some(Box::new(CountingWriter {
            file: crate::swarm::thread::GrantsFile { file },
            writes: Arc::clone(writes),
            faults: Arc::clone(&io.write_faults),
        }));
        let text = io.feed_texts.last().cloned().unwrap_or_else(feeds_text);
        let store = FeedStore::load(Some(text.as_bytes()), 0, |_| false).store;
        io.reread = None;
        io.reread_fails = 0;
        match feeds_unread {
            Some(fails) => {
                // As the thread starts it (`swarm/thread.rs`): the stand-in
                // not known to be the file's, so nothing is inferred from it
                // (no debt paid from its empty store).
                shared.keeper =
                    Keeper::with_evidence(FeedStore::load(None, 0, |_| false).store, false);
                shared.feeds_unread = true;
                io.reread = Some(store);
                io.reread_fails = fails;
            }
            None => shared.keeper = Keeper::new(store),
        }
        let mut manifests = ManifestStore::new();
        let file = super::Io::read_manifests(io);
        let _ = manifests.load(&file, || super::Io::read_manifests_backup(io));
        shared.manifests = manifests;
        shared.stores_moved = true;
        // The stores published, then a journal the file holds told to the
        // ledger and what waits planned, as the thread's start orders them;
        // while publication waits, so do they (#752, item 1:
        // [`World::publish`]).
        if !publish {
            assert!(
                connect.is_none(),
                "a connect between publication and registration"
            );
            return Engine::new(Bounds::default(), shared, true);
        }
        shared.publish_stores();
        if let Some((site, clocks)) = connect {
            let params = serde_json::json!({ "store": "swarm", "change": { "op": "connect" } });
            assert!(
                approvals
                    .request(1, "approval.grant", &params, &Self::page(site), clocks)
                    .is_ok(),
                "{site} connected before the journal is registered"
            );
        }
        shared.manifests_read();
        let mut engine = Engine::new(Bounds::default(), shared, true);
        // What waits planned, as the thread's start plans it.
        engine.begin(io, 0);
        engine
    }

    /// The clocks the loop reads: the fake's wall clock.
    fn clocks(&self) -> Clocks {
        Clocks {
            vault_ms: 10_000 + self.now,
            wall_ms: WALL + self.io.wall_later,
        }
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

    /// The thread's first load says how the stores read, then tells the
    /// ledger the journal it found and plans what waits, as the thread's
    /// start does (#752, item 1).
    fn publish(&mut self) {
        if std::mem::take(&mut self.unpublished) {
            self.log.push("stores published".to_owned());
            self.engine.shared().publish_stores();
            self.engine.shared_mut().manifests_read();
            let now = self.now;
            self.engine_call(&[], |engine, io| engine.begin(io, now));
        }
    }

    /// The store a loop change must be refused for, as the oracle knows
    /// the stores' reads: pending, the feed file unread, or the manifest
    /// file's last read failed.
    fn refused_for(&self) -> Option<&'static str> {
        if self.unpublished || self.io.reread.is_some() {
            Some("swarm_feeds")
        } else if self.io.last_manifest_read_failed {
            Some("swarm_manifests")
        } else {
            None
        }
    }

    /// A loop change of `site`: its reply, checked against the stores'
    /// reads and for what it wrote, told and reported; its reports and
    /// reread request mailed to the worker, half the time handed over now.
    /// [`World::changed_entry`] says whether it changed the site's entry.
    #[expect(
        clippy::print_stderr,
        reason = "the trace a sweep asks for in its environment"
    )]
    fn loop_change(
        &mut self,
        rng: &mut Rng,
        site: &'static str,
        method: &str,
        params: &serde_json::Value,
        context: &Context,
    ) -> Result<serde_json::Value, ErrorBody> {
        let bytes = self.permission_bytes();
        let memory = snapshot(&self.engine.shared().grants);
        // A page's connect goes on: no detach follows it (design 0015).
        let connect = params["change"]["op"] == "connect";
        // A connect goes on while a store doesn't read (no detach follows
        // it), before the first load too: a journal the load finds was read,
        // not decided by this run, so it widens nothing and its disconnect
        // leaves a connect the loop made (#704; #701 refused a connect until
        // the first load said whether a journal of the site stood).
        let refused_for = self.refused_for().filter(|_| !connect);
        // A site unsettled (its manifest journal waits, or a change of its
        // feed identity): a user's widening of it is refused (D17, #704),
        // `busy` with the reason that names which; a narrowing never is.
        let unsettled = self.engine.shared().ledger.unsettled(site);
        let widening = method == "approval.grant";
        // A user's grant this change gives ([`World::loop_grant`]): tracked
        // before any delivery below can take it (#752, item 2).
        let giving = self.giving.take();
        let had = giving.map(|access| self.holds_now(site, access));
        let reply = self
            .approvals
            .request(1, method, params, context, self.clocks())
            .map(|payload| {
                serde_json::from_slice::<serde_json::Value>(&payload).unwrap()["result"].clone()
            });
        let events = self.loop_events();
        let changes = self.approvals.take_swarm_changes();
        let reread = self.approvals.take_swarm_reread();
        let after = snapshot(&self.engine.shared().grants);
        self.changed_entry = after[site] != memory[site];
        if std::env::var_os("FREEDOM_SWARM_STATE_TRACE").is_some() {
            eprintln!("LOOP {method} {site} {reply:?} reports {changes:?} reread {reread}");
        }
        match &reply {
            Err(error) => {
                let data = error.data.clone().unwrap_or(serde_json::Value::Null);
                let applied = data.get("applied") == Some(&serde_json::Value::Bool(true));
                // A refusal at admission (busy, unread, not moved) made
                // nothing: it says nothing of `applied`.
                let admission = matches!(error.code, ErrorCode::Busy | ErrorCode::NotMoved)
                    || data.get("reason") == Some(&serde_json::json!("unread"));
                if admission {
                    assert!(
                        data.get("applied").is_none(),
                        "an admission refusal says applied: {error:?}"
                    );
                }
                if applied {
                    // An applied narrowing (the twenty-first review): the
                    // Swarm store's storage error; what this call took from
                    // the entry in memory reported and told once; its
                    // durability apart (a debt not on disk: the permission
                    // file written; else the file as it was).
                    assert!(!widening, "a widening applied: {error:?}");
                    assert_eq!(error.code, ErrorCode::Storage, "{error:?}");
                    assert_eq!(data["store"], "swarm", "{error:?}");
                    let told = events.iter().filter(|key| *key == site).count();
                    if after[site] != memory[site] {
                        assert_eq!(told, 1, "an applied narrowing, told: {events:?}");
                        // Its own projection's report (the twenty-second
                        // review), not any narrowing of the site.
                        let projection = narrowed_projection(&params["what"]);
                        assert!(
                            changes.iter().any(|change| change.key == site
                                && change.narrowed
                                && Some(change.projection) == projection),
                            "an applied narrowing, reported as {projection:?}: {changes:?}"
                        );
                    } else {
                        // Taken before (the file behind since), or a rule
                        // turned off where it was off, which the reference
                        // tells too: at most once, as a success's notices.
                        assert!(told <= 1, "nothing taken, told: {events:?}");
                    }
                    if data["reason"] == "feed_revoke_owed" {
                        assert_ne!(
                            self.permission_bytes(),
                            bytes,
                            "a debt not on disk, its revoke unwritten"
                        );
                        assert!(
                            !debt_on_disk(self.dir.path(), site),
                            "feed_revoke_owed, its debt on disk"
                        );
                        self.note("applied: its debt not on disk");
                        self.unpersisted_debts.insert(site);
                    } else {
                        assert_eq!(
                            self.permission_bytes(),
                            bytes,
                            "applied, and written: {error:?}"
                        );
                        self.note("applied: not on disk");
                    }
                }
                if !applied {
                    assert_eq!(
                        (&self.permission_bytes(), &after),
                        (&bytes, &memory),
                        "a refused change wrote: {error:?}"
                    );
                    assert!(changes.is_empty(), "a refused change reported");
                    assert!(events.is_empty(), "a refused change told {events:?}");
                }
                let store = data.get("store").and_then(serde_json::Value::as_str);
                // The Swarm stores' refusal first, as a reported change
                // checks them before the grants (`write_swarm`), with its
                // exact store-only data; busy only past it, before the
                // permission file's reread (the twenty-second review).
                match refused_for {
                    Some(expected) => {
                        self.note("loop refused: store unread");
                        assert_eq!(error.code, ErrorCode::Storage, "{error:?}");
                        assert_eq!(
                            data,
                            serde_json::json!({ "store": expected }),
                            "the refusal's store: {error:?}"
                        );
                    }
                    None if error.code == ErrorCode::Busy => {
                        self.note("loop refused: a site unsettled");
                        let expected = match unsettled {
                            Some(crate::grants::Unsettled::Journal) => "manifest_journal",
                            Some(crate::grants::Unsettled::Waits) => "feed_identity",
                            None => panic!("busy for a settled site: {error:?}"),
                        };
                        assert!(widening, "busy for a narrowing: {error:?}");
                        assert_eq!(
                            data,
                            serde_json::json!({ "store": "swarm", "reason": expected }),
                            "{error:?}"
                        );
                    }
                    None => assert!(
                        !matches!(store, Some("swarm_feeds" | "swarm_manifests")),
                        "refused for a store that reads: {error:?}"
                    ),
                }
            }
            Ok(result) => {
                let changed = after[site] != memory[site];
                // A widening of an unsettled site is refused before its
                // entry is looked up, changed or not, `grant: null` included
                // (#752, item 3); and any change, changed or not, while a
                // store it needs is unread.
                assert!(
                    !(widening && unsettled.is_some()),
                    "a widening answered while {site} is unsettled ({unsettled:?}): {result}"
                );
                assert!(
                    refused_for.is_none(),
                    "a change answered while {refused_for:?} is unread: {result}"
                );
                // Once for a change of the entry; at most once for a write
                // that changed none (a rule turned off where it was off,
                // which the reference tells too).
                let told = events.iter().filter(|key| *key == site).count();
                assert!(
                    told == usize::from(changed) || (!changed && told <= 1),
                    "the loop's notices of a change: {events:?}"
                );
                assert!(
                    events.iter().all(|key| key == site),
                    "the loop told another site: {events:?}"
                );
                // The user's widening, as it succeeded: the oracle's own
                // record, which an op that came before it leaves (D17).
                if let Ok(result) = &reply {
                    self.record_widening(site, method, params, result);
                }
                // Given where the grant gave it (its report detaching it from
                // a record that managed it), before any delivery; `grant:
                // null` (no entry) gave nothing, and leaves an off as it
                // stands; one that found it granted (a decision's) reports
                // nothing, and the record still manages it.
                if let (Some(access), Some(had)) = (giving, had) {
                    if !result["grant"].is_null() {
                        self.off.remove(&(site, access));
                    }
                    if !had && changed && self.holds_now(site, access) {
                        self.given(site, access);
                    }
                }
            }
        }
        // What the user's own change took from the site in memory (a
        // revoke applied whose write failed; a connect, which replaces the
        // entry) isn't held on; a disconnect's detach takes the feed grant
        // too, its report sent though its write failed.
        for access in Access::Connection.group() {
            if !self.holds_now(site, *access) {
                self.ungive(site, *access);
            }
        }
        if memory[site] != "None" && after[site] == "None" {
            self.ungive(site, Access::FeedGrant);
        }
        self.mailbox.extend(changes.into_iter().map(Mail::Change));
        if reread {
            self.mailbox.push_back(Mail::Reread);
        }
        if rng.one_in(2) {
            self.deliver(usize::MAX);
        }
        reply
    }

    /// A user's grant of `site`'s `access` on the loop (`params`, from its
    /// page): [`World::loop_change`], the grant tracked before any delivery
    /// can take it (#752, item 2).
    fn loop_grant(
        &mut self,
        rng: &mut Rng,
        site: &'static str,
        access: Access,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, ErrorBody> {
        self.giving = Some(access);
        self.loop_change(rng, site, "approval.grant", params, &Self::page(site))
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

    /// The loop's next `n` words handed to the worker, in order, once its
    /// first load has published.
    fn deliver(&mut self, n: usize) {
        if self.mailbox.is_empty() {
            return;
        }
        self.publish();
        for _ in 0..n {
            let Some(mail) = self.mailbox.pop_front() else {
                break;
            };
            match mail {
                Mail::Change(change) => {
                    self.log.push(format!(
                        "report {} {:?}{}",
                        change.key,
                        change.projection,
                        if change.narrowed { " narrowed" } else { "" }
                    ));
                    let report: Vec<(&'static str, Access)> = SITES
                        .iter()
                        .copied()
                        .find(|s| *s == change.key)
                        .zip(Access::of(change.projection))
                        .into_iter()
                        .collect();
                    let now = self.now;
                    self.engine_call(&report, |engine, io| {
                        engine.grant_changed(
                            io,
                            now,
                            &change.key,
                            change.projection,
                            change.since,
                            change.narrowed,
                        )
                    })
                    .unwrap();
                }
                Mail::Reread => {
                    self.log.push("reread asked".to_owned());
                    let now = self.now;
                    self.engine_call(&[], |engine, io| engine.reread_stores(io, now))
                        .unwrap();
                }
            }
        }
    }

    fn worker_op(&mut self, method: &'static str, params: &str, caller: ops::Caller) -> u64 {
        self.publish();
        let id = self.id();
        let snapshot = self.fault_snapshot();
        self.op_faults.insert(id, snapshot);
        self.op_admitted_saves
            .insert(id, self.io.manifest_saves.len());
        let now = self.now;
        self.engine_call(&[], |engine, io| {
            engine.op(io, now, id, method, Some(params), caller)
        })
        .unwrap();
        self.action_seq += 1;
        self.op_seq.insert(id, self.action_seq);
        id
    }

    /// A consent for `site`: a check of it, its fetch answered with the
    /// manifest at once; its token, where the check answered one.
    fn consent(&mut self, site: &'static str) -> Option<String> {
        if let Some(at) = self.tokens.iter().position(|(s, _)| *s == site) {
            return Some(self.tokens.remove(at).1);
        }
        self.consent_with(site, MANIFEST)
    }

    /// A check of `site` answered with `manifest`, and its consent's token.
    fn consent_with(&mut self, site: &'static str, manifest: &str) -> Option<String> {
        let params = format!(
            r#"{{"op":"check","key":{{"string":"{site}"}},"url":{{"string":"{site}/index.html"}},"eager":{{"boolean":true}}}}"#
        );
        let check = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
        self.checks.push((check, site));
        if let Some(call) = self.fetches_out().last().copied() {
            let manifest = serde_json::json!({
                "status": 200,
                "body_base64": fc_swarm_provider::value::encode_base64(manifest.as_bytes()),
            });
            self.answer_fetch(call, &manifest);
        }
        self.collect_answers();
        let at = self.tokens.iter().position(|(s, _)| *s == site)?;
        Some(self.tokens.remove(at).1)
    }

    fn decide_params(site: &str, token: &str) -> String {
        format!(
            r#"{{"op":"decide","key":{{"string":"{site}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
        )
    }

    /// A decision allowed by the user: what it grants (the connection
    /// where it makes it, and the rule it manages) is theirs, now or when
    /// its journal is replayed, though it fails after saving that journal;
    /// a grant of the rule they gave before is the manifest's from then.
    fn allowed(&mut self, site: &'static str) {
        self.off.remove(&(site, Access::Connection));
        self.off.remove(&(site, Access::Publish));
        self.ungive(site, Access::Publish);
    }

    /// One random step, and what it says about the invariants.
    #[expect(clippy::too_many_lines, reason = "one arm per kind of step")]
    fn step(&mut self, rng: &mut Rng) {
        let snapshot_before = snapshot(&self.engine.shared().grants);
        // Weighted towards what makes journals and waiting narrowings: checks
        // answered with the manifest, decisions, failed saves.
        const WEIGHTS: [(u64, u64); 33] = [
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
            (22, 4), // the loop's reports reach the worker
            (23, 2), // two sites' rule-offs around a journal left
            (24, 2), // a site's rule off and on while another's journal is held
            (25, 2), // a site connected from the page, then its allow
            (26, 1), // a turn's share of other sites waiting for a journal
            (27, 2), // a read between a rule-off and the rule given back
            (28, 1), // a grant and its rule given back, in either order
            (29, 1), // the feed store at its bound
            (30, 1), // a rule-only journal replayed after a revoke
            (31, 1), // an older revoke's report and a newer rule
            (32, 1), // the permission file at its 4,096 sites
            (33, 1), // the permission file at its bound, a mixed journal
            (34, 1), // a newer rule after Ask each time's failed commit
            (35, 1), // another site's cleanup replays a journal
            (36, 1), // a rule-off past the permission file's byte bound
            (37, 1), // a journal another run left, and a new rule
            (38, 1), // a change while a journal stands, then restarts
            (39, 1), // a delayed disconnect after a reconnect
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
        let rollbacks = self.io.backups_loaded;
        match kind {
            // The chrome takes access away from the loop.
            0..=2 => {
                let (what, access) = match rng.below(4) {
                    0 => (serde_json::json!("grant"), Access::Connection),
                    1 => (serde_json::json!({ "flag": "publish" }), Access::Publish),
                    2 => (serde_json::json!("messaging"), Access::Messaging),
                    _ => (serde_json::json!("storage"), Access::Storage),
                };
                self.log.push(format!("loop revoke {site} {what}"));
                let params = serde_json::json!({ "store": "swarm", "key": site, "what": what });
                let reply =
                    self.loop_change(rng, site, "approval.revoke", &params, &Context::chrome());
                self.revoked(site, access, &reply);
            }
            // A page gives access back from the loop.
            3..=5 => {
                let (change, access) = match rng.below(4) {
                    0 => (serde_json::json!({ "op": "connect" }), Access::Connection),
                    1 => (
                        serde_json::json!({ "op": "flag", "flag": "publish" }),
                        Access::Publish,
                    ),
                    2 => (serde_json::json!({ "op": "messaging" }), Access::Messaging),
                    _ => (serde_json::json!({ "op": "storage" }), Access::Storage),
                };
                self.log.push(format!("page grant {site} {change}"));
                let params = serde_json::json!({ "store": "swarm", "change": change });
                // Given where the grant gave it, its report detaching it
                // from a record that managed it; one that found it granted
                // (a decision's) reports nothing, and the record still
                // manages it.
                let _ = self.loop_grant(rng, site, access, &params);
            }
            // The chrome revokes a site's feed access on the worker.
            6 => {
                self.log.push(format!("feed revoke {site}"));
                // The user asked: made later through a hold, or standing in
                // memory though its write fails, it isn't held on from now;
                // off once it answers as a success.
                self.ungive(site, Access::FeedGrant);
                let feeds = self.feeds_before(site);
                let params =
                    format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{site}"}}}}"#);
                let id = self.worker_op(ops::IDENTITIES, &params, ops::Caller::Chrome);
                self.pending_ops
                    .push((id, Effect::Takes(site, vec![Access::FeedGrant])));
                self.refused_wrote_nothing(id, site, &feeds);
            }
            // Main grants a site's feed access on the worker.
            7 => {
                self.log.push(format!("feed grant {site}"));
                let feeds = self.feeds_before(site);
                let params = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{site}"}}}}"#);
                let id = self.worker_op(ops::IDENTITIES, &params, ops::Caller::Shell);
                self.feed_record_at
                    .insert(id, feeds.in_memory.as_ref().is_some_and(Option::is_some));
                self.pending_ops
                    .push((id, Effect::Gives(site, Access::FeedGrant)));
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
                self.publish();
                let out = self.fetches_out();
                if let Some(call) = out
                    .get(usize::try_from(rng.below(out.len() as u64)).unwrap_or(0))
                    .copied()
                {
                    let reply = match rng.below(5) {
                        0 => serde_json::json!({ "status": 404, "body_base64": "" }),
                        1..=3 => serde_json::json!({
                            "status": 200,
                            "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
                        }),
                        _ => serde_json::json!({ "status": 503, "body_base64": "" }),
                    };
                    self.answer_fetch(call, &reply);
                }
            }
            // A consent decided: allow.
            11 => {
                if let Some(at) = (!self.tokens.is_empty())
                    .then(|| usize::try_from(rng.below(self.tokens.len() as u64)).unwrap_or(0))
                {
                    let (site, token) = self.tokens.remove(at);
                    self.log.push(format!("decide allow {site}"));
                    self.allowed(site);
                    let id = self.worker_op(
                        ops::MANIFEST,
                        &Self::decide_params(site, &token),
                        ops::Caller::Shell,
                    );
                    self.pending_ops.push((id, Effect::Neither));
                }
            }
            // The chrome's Disconnect or Ask each time on the worker.
            12 => {
                let disconnect = rng.one_in(2);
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
                // A Disconnect the user asked for may complete later, its
                // journal saved though its answer fails (as a decision's):
                // nothing of the site is held on from now; off once it
                // answers as a success.
                if disconnect {
                    for access in Access::Connection.group() {
                        self.ungive(site, *access);
                    }
                    self.ungive(site, Access::FeedGrant);
                } else {
                    // Ask each time takes the rule, whoever gave it.
                    self.ungive(site, Access::Publish);
                }
                let id = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
                // A Disconnect takes the connection and the feed grant.
                let effect = if disconnect {
                    Effect::Takes(site, vec![Access::Connection, Access::FeedGrant])
                } else {
                    Effect::Individual(site)
                };
                self.pending_ops.push((id, effect));
            }
            // SW-1's hold on a site starts, or one ends.
            13 => {
                self.publish();
                if self.holds.is_empty() || rng.one_in(2) {
                    self.next_hold += 1;
                    let hold = HoldId(1000 + self.next_hold);
                    self.log.push(format!("hold {site}"));
                    self.engine
                        .shared_mut()
                        .keeper
                        .hold(hold, JsString::from(site));
                    self.holds.push((hold, site));
                } else {
                    let at = usize::try_from(rng.below(self.holds.len() as u64)).unwrap_or(0);
                    let (hold, site) = self.holds.remove(at);
                    self.log.push(format!("release {site}"));
                    self.engine_call(&[], |engine, io| engine.release_hold(io, hold));
                    self.tick();
                }
            }
            // One-shot failures.
            14 => self.fail(rng.pick(&[0, 1, 2, 2, 3, 3, 3, 4, 5, 6, 7, 8])),
            // Time passes: retries, bounds, consents' expiry.
            15..=17 => {
                self.publish();
                let by = rng.pick(&[1, 1_000, 10_000, 60_000, 301_000]);
                self.now = self.now.saturating_add(by);
                self.io.wall_later = self.io.wall_later.saturating_add(by);
                self.log.push(format!("tick {by}"));
                self.tick();
            }
            // A held permission file reads again, a broken one is mended.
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
                    self.allowed(site);
                    self.publish();
                    self.fail_saves_from(self.io.manifest_saves.len() + 1);
                    let id = self.worker_op(
                        ops::MANIFEST,
                        &Self::decide_params(site, &token),
                        ops::Caller::Shell,
                    );
                    self.pending_ops.push((id, Effect::Neither));
                    self.io.fail_saves_from = None;
                }
            }
            // The chrome turns a rule off, or disconnects, and its report
            // reaches the worker while every manifest save fails: its
            // detach can't commit, and waits.
            21 => {
                let (what, access) = if rng.one_in(2) {
                    (serde_json::json!({ "flag": "publish" }), Access::Publish)
                } else {
                    (serde_json::json!("grant"), Access::Connection)
                };
                self.log
                    .push(format!("loop revoke {site} {what}, saves failing"));
                let params = serde_json::json!({ "store": "swarm", "key": site, "what": what });
                let reply =
                    self.loop_change(rng, site, "approval.revoke", &params, &Context::chrome());
                self.revoked(site, access, &reply);
                self.publish();
                self.fail_saves_from(self.io.manifest_saves.len());
                self.deliver(usize::MAX);
                self.io.fail_saves_from = None;
            }
            // The loop's reports reach the worker, some or all.
            22 => {
                let n = rng.pick(&[1, 1, 2, usize::MAX]);
                self.deliver(n);
            }
            // Two sites' rule-offs around a journal left: a site's allow
            // journaled, its commit and every save after it failing; the
            // other site's rule off, then this site's, each report with the
            // worker at once; then the saves work again.
            23 => {
                if let Some(token) = self.consent(site) {
                    let other = if site == SITES[0] { SITES[1] } else { SITES[0] };
                    self.log.push(format!(
                        "motif: {other}'s rule off, then {site}'s, around {site}'s journal"
                    ));
                    self.note("motif: rule-offs around a journal");
                    self.allowed(site);
                    self.publish();
                    self.fail_saves_from(self.io.manifest_saves.len() + 1);
                    let id = self.worker_op(
                        ops::MANIFEST,
                        &Self::decide_params(site, &token),
                        ops::Caller::Shell,
                    );
                    self.pending_ops.push((id, Effect::Neither));
                    self.fail_saves_from(self.io.manifest_saves.len());
                    for revoked in [other, site] {
                        let params = serde_json::json!({ "store": "swarm", "key": revoked, "what": { "flag": "publish" } });
                        let reply = self.loop_change(
                            rng,
                            revoked,
                            "approval.revoke",
                            &params,
                            &Context::chrome(),
                        );
                        self.revoked(revoked, Access::Publish, &reply);
                        self.deliver(usize::MAX);
                    }
                    self.io.fail_saves_from = None;
                }
            }
            // While another site's journal waits (#704: that site
            // unsettled), a site's rule off and given back from the page,
            // its reports with the worker at once: one queued detach, a
            // widening; then a check of the site, whose absent manifest
            // prunes its record.
            24 => {
                let other = if site == SITES[0] { SITES[1] } else { SITES[0] };
                if self.engine.shared().ledger.unsettled(other)
                    == Some(crate::grants::Unsettled::Journal)
                {
                    self.log.push(format!(
                        "motif: {site}'s rule off and on, {other}'s journal waits"
                    ));
                    self.note("motif: rule off and on, a journal waits");
                    let params = serde_json::json!({ "store": "swarm", "key": site, "what": { "flag": "publish" } });
                    let reply =
                        self.loop_change(rng, site, "approval.revoke", &params, &Context::chrome());
                    self.revoked(site, Access::Publish, &reply);
                    let params = serde_json::json!({ "store": "swarm", "change": { "op": "flag", "flag": "publish" } });
                    let _ = self.loop_grant(rng, site, Access::Publish, &params);
                    self.deliver(usize::MAX);
                    let params = format!(
                        r#"{{"op":"check","key":{{"string":"{site}"}},"url":{{"string":"{site}/index.html"}},"eager":{{"boolean":true}}}}"#
                    );
                    let id = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
                    self.checks.push((id, site));
                }
            }
            // A site connected from the page, then a check of it answered
            // with the manifest at once, and its consent allowed: the allow
            // manages its rule only, the connection the user's.
            25 => {
                self.log
                    .push(format!("motif: {site} connected, then its allow"));
                self.note("motif: connected, then its allow");
                let params = serde_json::json!({ "store": "swarm", "change": { "op": "connect" } });
                let _ = self.loop_grant(rng, site, Access::Connection, &params);
                self.deliver(usize::MAX);
                if let Some(token) = self.consent(site) {
                    self.allowed(site);
                    let id = self.worker_op(
                        ops::MANIFEST,
                        &Self::decide_params(site, &token),
                        ops::Caller::Shell,
                    );
                    self.pending_ops.push((id, Effect::Neither));
                }
            }
            // A turn's share of other sites, and one more, connected from
            // the page with their rule on; this site's allow journaled, its
            // commit and every save after it failing; their rule-offs, then
            // this site's, each with the worker at once; then the saves
            // work. The recovery must drain them in a bounded number of
            // turns, none owed at once while nothing can move.
            26 => {
                // Once a seed, for the time it takes.
                if !std::mem::replace(&mut self.starved, true)
                    && let Some(token) = self.consent(site)
                {
                    use super::super::store_ops::DETACH_STEPS;
                    self.log.push(format!(
                        "template: a turn's share waiting for {site}'s journal"
                    ));
                    self.note("template: a turn's share waiting for a journal");
                    let others: Vec<String> = (0..=DETACH_STEPS)
                        .map(|i| format!("bzz://{:064x}", 0x100 + i))
                        .collect();
                    for other in &others {
                        for change in [
                            serde_json::json!({ "op": "connect" }),
                            serde_json::json!({ "op": "flag", "flag": "publish" }),
                        ] {
                            let params = serde_json::json!({ "store": "swarm", "change": change });
                            self.loop_plain("approval.grant", &params, &Self::page(other));
                        }
                    }
                    self.deliver(usize::MAX);
                    self.allowed(site);
                    self.publish();
                    self.fail_saves_from(self.io.manifest_saves.len() + 1);
                    let id = self.worker_op(
                        ops::MANIFEST,
                        &Self::decide_params(site, &token),
                        ops::Caller::Shell,
                    );
                    self.pending_ops.push((id, Effect::Neither));
                    self.fail_saves_from(self.io.manifest_saves.len());
                    for other in &others {
                        let params = serde_json::json!({ "store": "swarm", "key": other, "what": { "flag": "publish" } });
                        self.loop_plain("approval.revoke", &params, &Context::chrome());
                        self.deliver(usize::MAX);
                    }
                    let params = serde_json::json!({ "store": "swarm", "key": site, "what": { "flag": "publish" } });
                    let reply =
                        self.loop_change(rng, site, "approval.revoke", &params, &Context::chrome());
                    self.revoked(site, Access::Publish, &reply);
                    self.deliver(usize::MAX);
                    self.io.fail_saves_from = None;
                }
            }
            // A read between two reports, with no fault pending: the site
            // connected with its rule on and a check of it out; the user's
            // rule-off reaches the worker, its detach waiting behind the
            // check; then the site's read; then the page gives the rule
            // back, its report behind the read. Once the check answers,
            // the earlier off hasn't taken the later grant back.
            27 => {
                if self.quiet(site) {
                    self.log.push(format!(
                        "template: a read between {site}'s rule-off and its grant"
                    ));
                    for change in [
                        serde_json::json!({ "op": "connect" }),
                        serde_json::json!({ "op": "flag", "flag": "publish" }),
                    ] {
                        let params = serde_json::json!({ "store": "swarm", "change": change });
                        let access = if change["op"] == "connect" {
                            Access::Connection
                        } else {
                            Access::Publish
                        };
                        let _ = self.loop_grant(rng, site, access, &params);
                    }
                    self.deliver(usize::MAX);
                    if self.holds_now(site, Access::Publish) && self.quiet(site) {
                        self.note("template: a read between a rule-off and its grant");
                        let params = format!(
                            r#"{{"op":"check","key":{{"string":"{site}"}},"url":{{"string":"{site}/index.html"}},"eager":{{"boolean":true}}}}"#
                        );
                        let check = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
                        self.checks.push((check, site));
                        let fetch = self.fetches_out().last().copied();
                        let params = serde_json::json!({ "store": "swarm", "key": site, "what": { "flag": "publish" } });
                        let reply = self.loop_change(
                            rng,
                            site,
                            "approval.revoke",
                            &params,
                            &Context::chrome(),
                        );
                        self.revoked(site, Access::Publish, &reply);
                        self.deliver(usize::MAX);
                        let get = format!(r#"{{"op":"get","origin":{{"string":"{site}"}}}}"#);
                        self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
                        // The rule turned off again, though off (another
                        // view): its narrowing reported, behind the read.
                        if rng.one_in(2) {
                            self.log.push(format!("{site}'s rule off again"));
                            self.note("template: a second off behind the read");
                            let params = serde_json::json!({ "store": "swarm", "key": site, "what": { "flag": "publish" } });
                            let reply = self.loop_change(
                                rng,
                                site,
                                "approval.revoke",
                                &params,
                                &Context::chrome(),
                            );
                            self.revoked(site, Access::Publish, &reply);
                            self.deliver(usize::MAX);
                        }
                        let params = serde_json::json!({ "store": "swarm", "change": { "op": "flag", "flag": "publish" } });
                        let granted = self.loop_grant(rng, site, Access::Publish, &params).is_ok()
                            && self.holds_now(site, Access::Publish);
                        self.deliver(usize::MAX);
                        if let Some(call) = fetch {
                            let manifest = serde_json::json!({
                                "status": 200,
                                "body_base64": fc_swarm_provider::value::encode_base64(MANIFEST.as_bytes()),
                            });
                            self.answer_fetch(call, &manifest);
                        }
                        self.tick();
                        let site_waits = self
                            .engine
                            .detaches
                            .iter()
                            .any(|detach| detach.site().as_str() == site);
                        if granted && !site_waits {
                            assert!(
                                self.holds_now(site, Access::Publish),
                                "{site}'s rule, given after its off, taken back"
                            );
                        }
                    }
                }
            }
            // A grant and its rule given back (the fourteenth look's last
            // P1, the fifteenth's P2): a site of its own connected from the
            // page; its allow of a messaging (or storage) manifest
            // journaled, the grant and its rule made, its commit failing, a
            // second check out; the user revokes the grant, the rule with
            // it; maybe the site's read; then a page gives back the grant,
            // the rule, or both in either order; maybe the user revokes
            // once more. Once the check answers and the journal is
            // replayed, the pair is as the user left it, in memory and in
            // the file. Tried each time until it runs, once a seed.
            28 => {
                if !self.alone {
                    self.alone = self.grant_back(rng);
                }
            }
            // The feed store at its bound exactly (the fourteenth look's
            // feed P1, the fifteenth's P3), once a seed (the rest of the
            // seed at the bound one time in eight), both sites connected
            // and granted: a site's Disconnect saves its journal and fails
            // its feed write; the loop's revoke of the other is written
            // compact, and its detach replays the journal, whose revoke is
            // too. Both revokes are made, in memory and in the file, and
            // the journal commits; then a feed update of the same length is
            // made, compact, and both grants given back, the second
            // bringing the reference's text back at the bound.
            29 => {
                if !self.bounded {
                    self.bounded = self.feeds_at_bound(rng, site);
                }
            }
            // A rule-only journal replayed after a revoke (the fifteenth
            // look's P1): a site of its own connected and given the
            // messaging (or storage) grant from the page; its allow manages
            // only the rule, journaled, its commit failing; the user
            // revokes the grant, and its detach replays the journal: both
            // off, then the grant given back alone, the rule still off, in
            // memory and in the file.
            30 => {
                if !self.rule_only {
                    self.rule_only = self.rule_only_journal(rng);
                }
            }
            // An older revoke's report and a newer rule (the sixteenth
            // look's first P2, the fifteenth's ordering point): a site of
            // its own given its messaging (or storage) grant; the user
            // revokes it and gives the rule, both written before the
            // revoke's report comes (or, behind a check, the rule written
            // after it but before the rule's own, when the narrowing's
            // detach runs). The rule the user gave stays, then the grant
            // given back gives both.
            31 => {
                if !self.newer {
                    self.newer = self.newer_rule(rng);
                }
            }
            // The permission file at its 4,096 sites (the sixteenth look's
            // second P2): a site's allow journaled, then its place taken;
            // another site's feed revoke goes through, the journal letting
            // go of the connection it can't make; another site's allow is
            // refused, nothing of it left pending. The sites taken out after.
            32 => {
                if !self.full {
                    self.full = self.permissions_full(site);
                }
            }
            // The permission file at its bound (the sixteenth look's P1): a
            // site of its own, its rules as an earlier writer left them,
            // its allow of a messaging-and-storage manifest journaled; the
            // file padded so the journal fits only with the messaging rule
            // made, leaving no byte to take it back. The user's messaging
            // revoke replays it without that rule: both off; then, room
            // made, the grant alone.
            33 => {
                if !self.bound {
                    self.bound = self.permission_bound(rng);
                }
            }
            // A newer rule after Ask each time's failed commit (the
            // seventeenth look's last P2): a site of its own, its publish rule
            // managed by its allow; Ask each time journaled, its write made,
            // its commit failing; "Always allow" on the loop, maybe another
            // site's read first; its report's detach replays the journal at
            // the journal's own position: the newer rule stands.
            34 => {
                if !self.after_commit {
                    self.after_commit = self.newer_after_commit(rng);
                }
            }
            // Another site's cleanup replays a journal (the seventeenth
            // look's P1): an older cleanup waits for its retry; a site's
            // prune journaled after its own hand changes, or its allow after
            // the loop connected it, the first write failing; the replay,
            // the cleanup's or a read's, is read at the journal's position.
            35 => {
                if !self.own_position {
                    self.own_position = self.replay_at_own_position(rng);
                }
            }
            // A rule-off past the permission file's byte bound (the
            // seventeenth look's second P2): the file a byte below it; the
            // loop takes the last byte; a site's Ask each time is admitted
            // and written compact (or, its write failing, replayed later).
            36 => {
                if !self.byte_bound {
                    self.byte_bound = self.rule_off_at_byte_bound(rng);
                }
            }
            // A journal another run left, and a new rule (the eighteenth
            // look's first P2): Ask each time journaled, its commit
            // failing; a restart; "Always allow" refused while the journal
            // stands; the journal settled (a read, or the refusal's call);
            // the try again stands, after another restart too.
            37 => {
                if !self.inherited {
                    self.inherited = self.inherited_journal(rng);
                }
            }
            // A change while a journal stands (the eighteenth look's second
            // P1): an allow's commit failing, the user's off refused but
            // made, its detach's commits failing through the first retry, a
            // restart, a read, another restart: the rule off throughout;
            // or Ask each time's journal standing, "Always allow" refused,
            // a restart, and the rule given again.
            38 => {
                if !self.standing {
                    self.standing = self.change_while_a_journal_stands(rng);
                }
            }
            // A delayed disconnect after a reconnect (the eighteenth look's
            // last P2): its cleanup's commit failing, the journal never
            // holding the connection's removal; the new connection stands.
            39 => {
                if !self.delayed {
                    self.delayed = self.delayed_disconnect();
                }
            }
            // A restart from the files.
            _ => {
                if self.holds.is_empty() && self.held.is_none() && self.broken.is_none() {
                    self.log.push("restart".to_owned());
                    self.note("restart");
                    self.restart(rng);
                }
            }
        }
        self.collect_answers();
        // A damaged manifest file's backup loaded: the store rolled back to
        // it, the previous primary, whose journal may make again what was
        // committed since, over what the users gave or took meanwhile.
        // Nothing is held across it.
        if self.io.backups_loaded > rollbacks {
            self.log.push("rolled back to the backup".to_owned());
            self.note("rolled back to the backup");
            self.off.clear();
            self.on.clear();
            self.awaiting.clear();
            self.rollback_journal = self
                .io
                .backup
                .as_deref()
                .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
                .map(|doc| doc["pending"].clone())
                .filter(|pending| !pending.is_null());
        }
        if !self.journal_left() {
            self.rollback_journal = None;
        }
        // A restart reads the grants afresh from the file (one a failed
        // narrowing's write left behind memory gives that grant back, as
        // its refusal said): main reads them anew too.
        let restarted = self.log.last().is_some_and(|step| step == "restart");
        let snapshot_before = if restarted {
            snapshot(&self.engine.shared().grants)
        } else {
            snapshot_before
        };
        self.settle_given();
        self.note_reached();
        self.check(&snapshot_before);
    }

    /// One failure, taking effect at the store's next read or write.
    /// Every manifest save from the `from`th fails until it is cleared.
    fn fail_saves_from(&mut self, from: usize) {
        self.io.fail_saves_from = Some(from);
    }

    fn fail(&mut self, which: u8) {
        self.log.push(format!("fail {which}"));
        match which {
            // The manifest file's next read fails.
            0 => self.io.os_fails_next_reads += 1,
            // It doesn't parse until a save rewrites it, and its backup's
            // next read fails.
            1 => {
                self.io.damaged = true;
                self.io.os_fails_next_backups += 1;
            }
            // A save's read of the file it copies fails.
            2 => self.io.os_fails_next_copies += 1,
            // A manifest save fails.
            3 => self.io.fail_next_saves += 1,
            // A feed write fails.
            4 => self.io.fail_next_feeds += 1,
            // The permission file is held unreadable.
            5 => {
                let path = self.dir.path().join("swarm-permissions.json");
                if path.exists() && self.held.is_none() && self.broken.is_none() {
                    self.held = crate::unreadable::Unreadable::make(&path);
                }
            }
            // The permission file's writes fail: a directory stands where
            // each write renames its temp file to, the file's bytes kept to
            // put back.
            6 => {
                let _ = self.break_file();
            }
            // The debts' writes fail until mended: a disconnect's debt owed
            // in memory only (`feed_revoke_owed`, #752 item 6).
            8 => {
                self.engine.shared().owed.fail(true, false, false);
                self.debts_failing = true;
            }
            // The manifest file doesn't parse until a save rewrites it: its
            // backup, the previous primary, loads.
            _ => self.io.damaged = true,
        }
    }

    /// The fetches out: their call IDs.
    fn fetches_out(&self) -> Vec<u64> {
        self.io
            .sent
            .iter()
            .filter(|(_, method, _, _)| *method == "shell.swarm_manifest")
            .map(|(id, _, _, _)| *id)
            .collect()
    }

    fn answer_fetch(&mut self, call: u64, reply: &serde_json::Value) {
        self.io.sent.retain(|(id, _, _, _)| *id != call);
        self.log
            .push(format!("fetch {call} -> {}", reply["status"]));
        let now = self.now;
        let reply = reply.to_string();
        self.engine_call(&[], |engine, io| engine.response(io, now, call, Ok(&reply)))
            .unwrap();
    }

    /// Whether the site holds `access` in memory now.
    fn holds_now(&self, site: &str, access: Access) -> bool {
        let shared = self.engine.shared();
        let memory = shared.grants.lock().unwrap();
        match access {
            Access::Connection => memory.entry(site).is_some(),
            Access::Publish => memory.flag(site, SwarmFlag::Publish),
            Access::Messaging => memory.has_messaging(site),
            Access::Storage => memory.has_storage(site),
            Access::FeedGrant => shared.keeper.store().has_feed_grant(&JsString::from(site)),
        }
    }

    fn note_reached(&mut self) {
        if !self.engine.detaches.is_empty() {
            self.note("a detach waiting");
        }
        if self.engine.shared().stores_unread.manifests() {
            self.note("manifest store unread");
        }
        if self.engine.shared().stores_unread.feeds() {
            self.note("feed store unread");
        }
        if self.engine.shared().manifests.pending_journal() {
            self.note("a journal pending");
        }
        if !self.mailbox.is_empty() {
            self.note("a report on its way");
        }
        if !self.on.is_empty() {
            self.note("a grant held");
        }
    }

    /// The permission file back where a directory stood, with the bytes it
    /// had: the writes that failed meanwhile never reached it.
    /// A directory stands where the permission file is renamed to: its
    /// writes fail until [`World::mend`]. Whether it broke it.
    fn break_file(&mut self) -> bool {
        let path = self.dir.path().join("swarm-permissions.json");
        if self.held.is_none()
            && self.broken.is_none()
            && let Ok(bytes) = std::fs::read(&path)
        {
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            self.broken = Some(bytes);
            return true;
        }
        false
    }

    /// The answer to worker op `id` so far, read without taking it.
    fn peek_answer(&self, id: u64) -> Option<String> {
        self.io
            .answers
            .iter()
            .find(|(answered, _)| *answered == id)
            .map(|(_, answer)| format!("{answer:?}"))
    }

    fn mend(&mut self) {
        if std::mem::take(&mut self.debts_failing) {
            self.engine.shared().owed.fail(false, false, false);
            self.log.push("debts writable".to_owned());
        }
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
            in_memory: self
                .io
                .reread
                .is_none()
                .then(|| self.memory_feed_record(site)),
            journal,
            journal_names_site,
        }
    }

    /// The site's record in the feed store memory holds.
    fn memory_feed_record(&self, site: &str) -> Option<serde_json::Value> {
        let text = self.engine.shared().keeper.store().text().ok()?;
        let doc: serde_json::Value = serde_json::from_str(&text).ok()?;
        doc.get("origins")?.get(site).cloned()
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
                // Its record unchanged in memory; in the file, as it was or
                // as memory held it (the settlement a journal's commit
                // makes first writes a narrowing a failed write left behind).
                if let Some(in_memory) = &before.in_memory {
                    assert_eq!(
                        &self.memory_feed_record(site),
                        in_memory,
                        "a refused feed change changed its site"
                    );
                }
                let record = self.feed_record(site);
                assert!(
                    record == before.record || before.in_memory.as_ref() == Some(&record),
                    "a refused feed change wrote its site: {record:?}"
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

    /// A loop revoke's reply: answered as a success, the user took the
    /// access away (one applied in memory whose write failed isn't held off
    /// in a file it never reached; [`World::loop_change`] stops holding it
    /// on).
    fn revoked(
        &mut self,
        site: &'static str,
        access: Access,
        reply: &Result<serde_json::Value, ErrorBody>,
    ) {
        // Made: revoked, or refused with `applied: true` (the narrowing
        // stands in memory, its write failed, a disconnect's debt on disk).
        let made = match reply {
            Ok(reply) => reply["revoked"] == true,
            Err(error) => error
                .data
                .as_ref()
                .and_then(|data| data.get("applied"))
                .is_some_and(|applied| applied == true),
        };
        if made && reply.is_err() {
            // Applied: the access gone from memory (the twenty-first review).
            assert!(
                !self.holds_now(site, access) || access == Access::FeedGrant,
                "{site}'s {access:?}: applied, and still held in memory"
            );
        }
        if made {
            self.took_away(site, access);
            // The user's disconnect owes the site's feed grant a revoke
            // (D17): its feed access goes too, withheld at once.
            if access == Access::Connection {
                self.off.insert((site, Access::FeedGrant));
                self.ungive(site, Access::FeedGrant);
                self.narrowed_at
                    .insert((site.to_owned(), Access::FeedGrant), self.action_seq);
            }
        }
    }

    /// The user gave `access`: held on once its widening detaches, unless
    /// the record or a journal may still take it.
    fn given(&mut self, site: &'static str, access: Access) {
        let in_entry = matches!(
            access,
            Access::Publish | Access::Messaging | Access::Storage
        );
        if access == Access::Connection && self.record_manages_connection(site) {
            // A connect reports nothing: a record that manages the
            // connection still does, and its prune takes it.
            self.note("a connect the record manages");
        } else if in_entry && !self.on.contains(&(site, Access::Connection)) {
            // The entry it lives in may be a manifest's connection, which
            // a prune takes with all it holds.
            self.note("a grant in a connection the user didn't give");
        } else if self.journal_takes_access(site, access) {
            // Its site's journal that takes it may replay over the grant.
            self.note("a grant under a journal that takes it");
        } else {
            self.awaiting.insert((site, access));
        }
    }

    /// Whether the site's record, as last saved, manages its connection.
    fn record_manages_connection(&self, site: &str) -> bool {
        self.record_manages(site, Access::Connection)
    }

    /// Whether the site's record, as last saved, manages `access`: the
    /// record a journal of the site left in the file holds, which its
    /// replay commits whatever the site was granted meanwhile (a decision
    /// whose commit failed completes later, as main's does), else the
    /// committed one.
    fn record_manages(&self, site: &str, access: Access) -> bool {
        let key = match access {
            Access::Connection => "connection",
            Access::Publish => "autoApprove.publish",
            Access::Messaging => "messagingGrant",
            Access::Storage => "storageGrant",
            Access::FeedGrant => "feedGrant",
        };
        self.io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .is_some_and(|doc| {
                let record = if doc["pending"]["origin"] == site {
                    &doc["pending"]["record"]
                } else {
                    &doc["records"][site]
                };
                record["managed"][key]
                    .as_array()
                    .is_some_and(|owners| !owners.is_empty())
            })
    }

    /// Drops what the user gave from what is held, or awaited.
    fn ungive(&mut self, site: &'static str, access: Access) {
        self.on.remove(&(site, access));
        self.awaiting.remove(&(site, access));
    }

    /// Whether the user's widening of `site`'s `access` still waits to
    /// detach, or to reach the worker.
    fn widening_queued(&self, site: &str, access: Access) -> bool {
        self.engine.detaches.iter().any(|detach| {
            !detach.narrowed()
                && Access::of(detach.projection()) == Some(access)
                && detach.site().as_str() == site
        }) || self.mailbox.iter().any(|mail| {
            matches!(mail, Mail::Change(change)
                if !change.narrowed && Access::of(change.projection) == Some(access) && change.key == site)
        })
    }

    /// The grants awaited whose widening has detached (or was dropped):
    /// held from now where they still stand.
    fn settle_given(&mut self) {
        let awaited: Vec<(&'static str, Access)> = self.awaiting.iter().copied().collect();
        for (site, access) in awaited {
            // Its widening's detach still queued, or its report still on its
            // way: the obligation stays until that detach's real outcome.
            if self.widening_queued(site, access) {
                continue;
            }
            self.awaiting.remove(&(site, access));
            let key = (site.to_owned(), access);
            let widened = self.widened_at.get(&key).copied().unwrap_or(0);
            let faults = self.widened_faults.get(&key).copied().unwrap_or(0);
            let held = self.holds_now(site, access);
            let journal = self.journal_takes_access(site, access);
            if held && !journal && !self.record_manages(site, access) {
                self.on.insert((site, access));
            } else if held && journal {
                // Its site's journal turns it off, and may replay over it.
                self.note("a grant under a journal that takes it");
            } else if held {
                // Its detach failed and was dropped, best effort, as on main:
                // the record still manages it, and a prune takes it. Only a
                // write its detach's attempt met, or a later change of it,
                // explains that.
                self.note("a grant the record still manages");
                self.judge_loss(site, access, widened, faults, "the record still manages it");
            } else {
                // Gone before its detach settled: as explained, or a loss.
                self.note("a grant gone before its detach");
                self.judge_loss(site, access, widened, faults, "given, and lost");
            }
        }
    }

    /// Op `id` answered: the survivors whose check waited on it. A take that
    /// succeeded decided them (it came after their widening); one that
    /// failed without a journal left to complete it took nothing, and once
    /// no later take is out, each survives unless the user changed it since.
    fn resolve_survivors(&mut self, id: u64, succeeded: bool) {
        let mut ready = Vec::new();
        let mut survivors = std::mem::take(&mut self.deferred_survivors);
        survivors.retain_mut(|(ops, site, access, widened)| {
            let Some(at) = ops.iter().position(|op| *op == id) else {
                return true;
            };
            ops.remove(at);
            // Its journal left to complete it: the site's, turning this
            // access off (#752), not any journal.
            if succeeded || self.journal_takes_access(site, *access) {
                return false;
            }
            if ops.is_empty() {
                ready.push((*site, *access, *widened));
                return false;
            }
            true
        });
        self.deferred_survivors = survivors;
        for (site, access, widened) in ready {
            let changed = self
                .narrowed_at
                .get(&(site.to_owned(), access))
                .is_some_and(|at| *at > widened);
            if !changed {
                assert!(
                    self.holds_now(site, access),
                    "{site}'s {access:?}: its later take refused, it survives"
                );
                self.note("a deferred survivor held");
            }
        }
    }

    /// The user's detaches queued in the engine now, each with whether it
    /// waits for the thread's settlement.
    fn queued_settling(&self) -> Vec<((&'static str, Access), bool)> {
        self.engine
            .detaches
            .iter()
            .filter_map(|detach| {
                let site = SITES
                    .iter()
                    .copied()
                    .find(|s| *s == detach.site().as_str())?;
                Some(((site, Access::of(detach.projection())?), detach.settling))
            })
            .collect()
    }

    /// An engine call (`call`), handed `reports` (the changes it gives the
    /// worker), and what the oracle learns from it (#752):
    ///
    /// - The detach attempts it made: one gone after it, one that waits for
    ///   the settlement from it, and, where the retry timer it waits for
    ///   fired or was set again, one waiting for that. One that only waited
    ///   for its retry made no attempt.
    /// - A failed write during it is charged to those attempts that didn't
    ///   commit (the record still manages its projection), where none of
    ///   their own transactions met it: one outside any transaction (the
    ///   settlement a detach makes before its journal), or one in the
    ///   transaction of a journal left standing as the call began (an
    ///   attempt replays it first).
    /// - Each journal saved during it is the op's whose answer followed it
    ///   in the call, if that op came before it; one keeping the record of
    ///   a site whose detach the call attempted is that detach's; any other
    ///   is no op's.
    fn engine_call<R>(
        &mut self,
        reports: &[(&'static str, Access)],
        call: impl FnOnce(&mut Engine, &mut Fake) -> R,
    ) -> R {
        let before = self.queued_settling();
        let (reread, settle) = (self.engine.reread, self.engine.settle_due);
        let by_site = self.io.write_faults.lock().unwrap().by_site.clone();
        let standing = self.standing_journal();
        let (saves, answers) = (self.io.manifest_saves.len(), self.io.answer_log.len());
        let result = call(&mut self.engine, &mut self.io);
        let after = self.queued_settling();
        let reread_moved = self.engine.reread != reread;
        let settle_moved = self.engine.settle_due != settle;
        // The attempts it made.
        let mut attempted: BTreeSet<(&'static str, Access)> = BTreeSet::new();
        let present: BTreeMap<(&'static str, Access), bool> = after.iter().copied().collect();
        let was: BTreeMap<(&'static str, Access), bool> = before.iter().copied().collect();
        let candidates: BTreeSet<(&'static str, Access)> = before
            .iter()
            .map(|(key, _)| *key)
            .chain(reports.iter().copied())
            .chain(after.iter().map(|(key, _)| *key))
            .collect();
        for key in candidates {
            let tried = match present.get(&key) {
                None => true,
                Some(settling) => {
                    (*settling && !was.get(&key).copied().unwrap_or(false))
                        || (*settling && settle_moved)
                        || (!*settling && reread_moved)
                }
            };
            if tried {
                attempted.insert(key);
            }
        }
        // The failures it met, charged to those attempts.
        let now = self.io.write_faults.lock().unwrap().by_site.clone();
        let grew = |site: &str| -> u64 {
            now.get(site).copied().unwrap_or(0) - by_site.get(site).copied().unwrap_or(0)
        };
        let met = grew("") + standing.as_deref().map_or(0, grew);
        if met > 0 {
            let sites: BTreeSet<&'static str> = attempted
                .iter()
                .filter(|(site, access)| self.record_manages(site, *access))
                .map(|(site, _)| *site)
                .collect();
            for site in sites {
                *self.charged.entry(site).or_default() += met;
            }
        }
        self.faults_seen = now.values().sum();
        // Its journals' writers. A detach attempt keeps its site's record,
        // so a journal that removes it (a prune's, a disconnect's) is never
        // a detach's.
        let detach_sites: BTreeSet<&'static str> =
            attempted.iter().map(|(site, _)| *site).collect();
        for index in saves..self.io.manifest_saves.len() {
            let pending = serde_json::from_str::<serde_json::Value>(&self.io.manifest_saves[index])
                .ok()
                .map(|doc| doc["pending"].clone())
                .filter(|pending| !pending.is_null());
            let Some(pending) = pending else {
                continue;
            };
            let Some(origin) = pending["origin"].as_str() else {
                continue;
            };
            if detach_sites.contains(origin) && !pending["record"].is_null() {
                continue;
            }
            let Some(answered) = self.io.save_answered.get(&index).copied() else {
                continue;
            };
            if answered < answers || answered >= self.io.answer_log.len() {
                continue;
            }
            let op = self.io.answer_log[answered];
            if self
                .op_admitted_saves
                .get(&op)
                .is_some_and(|admitted| *admitted <= index)
            {
                self.save_owner.insert(index, op);
            }
        }
        result
    }

    /// The origin of the journal standing in the manifest file.
    fn standing_journal(&self) -> Option<String> {
        self.io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .and_then(|doc| doc["pending"]["origin"].as_str().map(str::to_owned))
    }

    /// The engine's timers run at the world's clock ([`World::engine_call`]).
    fn tick(&mut self) {
        let now = self.now;
        self.engine_call(&[], |engine, io| engine.tick(io, now))
            .unwrap();
    }

    /// [`World::faults_now`] for every site: what an op's admission
    /// snapshots, so its loss is judged against the same total (#752).
    fn fault_snapshot(&self) -> BTreeMap<&'static str, u64> {
        SITES
            .iter()
            .map(|site| (*site, self.faults_now(site)))
            .collect()
    }

    /// The writes charged to `site` so far: those its transactions met (the
    /// fake's `WriteFaults`) and those met by its detach's attempts
    /// ([`World::engine_call`]).
    fn faults_now(&self, site: &str) -> u64 {
        self.io.write_faults.lock().unwrap().of(site)
            + SITES
                .iter()
                .find(|s| **s == site)
                .and_then(|s| self.charged.get(s))
                .copied()
                .unwrap_or(0)
    }

    /// Whether a loss of `site`'s `access`, given at the oracle's number
    /// `widened` with its site's transactions having met `faults` writes
    /// then, is explained now: a write such a transaction met since, a
    /// later change of it by the user or by an op that took it, a later
    /// check whose journal turned it off, or its site's journal standing to
    /// turn it off (#752: only what its detach's attempt met, and only a
    /// matching removal).
    fn loss_explained(&self, site: &str, access: Access, widened: u64, faults: u64) -> bool {
        let key = (site.to_owned(), access);
        self.faults_now(site) > faults
            || self.narrowed_at.get(&key).is_some_and(|at| *at > widened)
            || SITES.iter().find(|s| **s == site).is_some_and(|s| {
                self.pruned_at
                    .get(&(*s, access))
                    .is_some_and(|at| *at > widened)
            })
            || self.journal_takes_access(site, access)
    }

    /// The later ops still out that may yet explain a loss: takes of it and
    /// checks of its site, admitted after `widened`.
    fn later_ops_out(&self, site: &str, access: Access, widened: u64) -> Vec<u64> {
        let mut ops = self.later_takes_out(site, access, widened);
        ops.extend(
            self.checks
                .iter()
                .filter(|(check, s)| {
                    *s == site && self.op_seq.get(check).is_some_and(|at| *at > widened)
                })
                .map(|(check, _)| *check),
        );
        ops
    }

    /// A loss (or ownership kept) found: explained now, or waiting on the
    /// later ops still out that may explain it, judged again once they
    /// reply; with neither, the run fails.
    fn judge_loss(
        &mut self,
        site: &'static str,
        access: Access,
        widened: u64,
        faults: u64,
        what: &'static str,
    ) {
        if self.loss_explained(site, access, widened, faults) {
            return;
        }
        let ops = self.later_ops_out(site, access, widened);
        assert!(
            !ops.is_empty(),
            "{site}'s {access:?}: {what}, with no failed write or later change"
        );
        self.note("a loss waiting on a later op");
        self.deferred_losses
            .push((ops, site, access, widened, faults, what));
    }

    /// Op `id` replied (or was lost): the losses waiting on it, once no
    /// later op is left out for them, explained by what was done or the
    /// run fails. One that answered `storage` or took nothing explains
    /// nothing (#752).
    fn resolve_losses(&mut self, id: u64) {
        let mut ready = Vec::new();
        self.deferred_losses
            .retain_mut(|(ops, site, access, widened, faults, what)| {
                let Some(at) = ops.iter().position(|op| *op == id) else {
                    return true;
                };
                ops.remove(at);
                if ops.is_empty() {
                    ready.push((*site, *access, *widened, *faults, *what));
                    return false;
                }
                true
            });
        for (site, access, widened, faults, what) in ready {
            assert!(
                self.loss_explained(site, access, widened, faults),
                "{site}'s {access:?}: {what}; the later ops it waited on took nothing"
            );
            self.note("a deferred loss explained");
        }
    }

    /// What `site`'s journals written by op `op` turned off, as a later op
    /// admitted at `admitted` made it.
    fn record_removals(&mut self, site: &'static str, op: u64, admitted: u64) {
        for access in self.journal_removals(site, op) {
            let at = self.pruned_at.entry((site, access)).or_default();
            *at = (*at).max(admitted);
        }
    }

    /// The takes of `site`'s `access` still out that came after `widened`.
    fn later_takes_out(&self, site: &str, access: Access, widened: u64) -> Vec<u64> {
        let takes = |taken: &[Access]| {
            taken.iter().any(|a| {
                a.group().contains(&access)
                    || (*a == Access::Connection && access == Access::FeedGrant)
            })
        };
        self.pending_ops
            .iter()
            .filter(|(op, effect)| {
                let takes_it = match effect {
                    Effect::Takes(s, taken) => *s == site && takes(taken),
                    Effect::Individual(s) => *s == site && access == Access::Publish,
                    _ => false,
                };
                takes_it && self.op_seq.get(op).is_some_and(|at| *at > widened)
            })
            .map(|(op, _)| *op)
            .collect()
    }

    /// The user took `access` away: it and what it takes are off, and no
    /// longer held on; a disconnect's detach takes the feed grant too.
    fn took_away(&mut self, site: &'static str, access: Access) {
        self.action_seq += 1;
        for taken in access.group() {
            self.narrowed_at
                .insert((site.to_owned(), *taken), self.action_seq);
            self.off.insert((site, *taken));
            self.ungive(site, *taken);
        }
        if access == Access::Connection {
            self.ungive(site, Access::FeedGrant);
        }
    }

    /// The sites marked for an unpersisted debt whose debt is gone from that
    /// state: written to disk (durable), paid (no live debt names the site),
    /// or superseded by a grant since ([`World::regranted`]). A marker never
    /// outlives its debt (#752).
    fn expire_debt_markers(&mut self) {
        let live: BTreeSet<String> = self
            .engine
            .shared()
            .owed
            .owed()
            .into_iter()
            .filter_map(|debt| debt.site)
            .collect();
        let root = self.dir.path().to_path_buf();
        self.unpersisted_debts
            .retain(|site| !debt_on_disk(&root, site) && live.contains(*site));
    }

    /// The user gave `site`'s feed access again: a debt marked for it is
    /// superseded (the grant pays it first).
    fn regranted(&mut self, site: &str, access: Access) {
        if access == Access::FeedGrant {
            self.unpersisted_debts.retain(|marked| *marked != site);
        }
    }

    /// The ops out lost at a restart: what each did before it, read from
    /// its journals (a feed revoke's from the feed file), then the losses
    /// that waited on them judged.
    fn lost_with_the_thread(&mut self) {
        let checks: Vec<(u64, &'static str)> = self.checks.clone();
        let takes: Vec<(u64, &'static str, Vec<Access>)> = self
            .pending_ops
            .iter()
            .filter_map(|(op, effect)| match effect {
                Effect::Takes(site, taken) => Some((*op, *site, taken.clone())),
                Effect::Individual(site) => Some((*op, *site, vec![Access::Publish])),
                _ => None,
            })
            .collect();
        let feeds_file: serde_json::Value = self
            .io
            .feed_texts
            .last()
            .map(|text| serde_json::from_str(text).unwrap())
            .unwrap_or(serde_json::Value::Null);
        let mut lost = Vec::new();
        for (op, site) in checks {
            if let Some(admitted) = self.op_seq.get(&op).copied() {
                self.record_removals(site, op, admitted);
            }
            lost.push(op);
        }
        for (op, site, taken) in takes {
            if let Some(admitted) = self.op_seq.get(&op).copied() {
                self.record_removals(site, op, admitted);
                if taken.contains(&Access::FeedGrant)
                    && !feeds_file.is_null()
                    && feeds_file["origins"][site]["feedGranted"] != true
                {
                    let at = self.pruned_at.entry((site, Access::FeedGrant)).or_default();
                    *at = (*at).max(admitted);
                }
            }
            lost.push(op);
        }
        for op in lost {
            self.resolve_losses(op);
        }
    }

    /// The worker's answers, each acknowledged as main writes it: what a
    /// change that succeeded did; a check's consent kept to decide.
    fn collect_answers(&mut self) {
        while !self.io.answers.is_empty() {
            let answers = std::mem::take(&mut self.io.answers);
            for (id, answer) in answers {
                self.answered(id, &answer);
                let now = self.now;
                self.engine_call(&[], |engine, io| engine.written(io, now, id))
                    .unwrap();
            }
        }
    }

    #[expect(
        clippy::print_stderr,
        reason = "the trace a sweep asks for in its environment"
    )]
    fn answered(&mut self, id: u64, answer: &Answer) {
        if std::env::var_os("FREEDOM_SWARM_STATE_TRACE").is_some() {
            eprintln!("ANSWER {id} {answer:?}");
        }
        match answer {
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
            Answer::Result(text) if text.contains("consent expired") => {
                self.note("worker refused: consent expired");
            }
            Answer::Result(text) if text.contains("error_typed") => {
                self.note("worker thrown");
            }
            Answer::Result(text) if text.contains(r#"["allowed",{"boolean":true}]"#) => {
                self.note("decide allowed");
            }
            _ => self.note("worker answered"),
        }
        let op_faults = self.op_faults.remove(&id);
        let had_record = self.feed_record_at.remove(&id).unwrap_or(false);
        if let Some(at) = self.checks.iter().position(|(check, _)| *check == id) {
            let (_, site) = self.checks.remove(at);
            // What a check's own journals turned off (a prune's, a removal's):
            // a later op for what the user gave before it came, by the
            // removal it made (#752).
            if let Some(admitted) = self.op_seq.remove(&id) {
                self.record_removals(site, id, admitted);
            }
            self.resolve_losses(id);
            if let Answer::Result(text) = answer
                && text.contains(r#"["kind",{"string":"consent"}]"#)
                && let Some(token) = text
                    .split(r#"["token",{"string":""#)
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
            {
                self.tokens.push((site, token.to_owned()));
            }
            return;
        }
        if let Some(at) = self.pending_ops.iter().position(|(op, _)| *op == id) {
            let (_, effect) = self.pending_ops.remove(at);
            let succeeded = matches!(answer, Answer::Result(text) if !text.contains("error_typed"));
            let since = self.op_seq.remove(&id).unwrap_or(u64::MAX);
            self.resolve_survivors(id, succeeded);
            match effect {
                Effect::Takes(site, accesses) if succeeded => {
                    // D17 (#704): an op leaves what the user turned on after
                    // it came (a connection the loop made, a rule or grant
                    // given, main's direct feed grant), taking the rest. By
                    // the oracle's own record of the user's widenings, not
                    // production's ledger; the surviving grant asserted held
                    // where that widening is the user's last action on it.
                    let key = |access: Access| (site.to_owned(), access);
                    let later = |world: &World, access: Access| {
                        world
                            .widened_at
                            .get(&key(access))
                            .is_some_and(|at| *at > since)
                    };
                    // The user's last action on it a widening: no narrowing
                    // answered since. A later take still out defers the check
                    // to its outcome (the twenty-second review), rather than
                    // dropping it.
                    let last_widened = |world: &World, access: Access| {
                        let widened = world.widened_at.get(&key(access)).copied().unwrap_or(0);
                        widened > world.narrowed_at.get(&key(access)).copied().unwrap_or(0)
                    };
                    let mut surviving = Vec::new();
                    // The entry removed (no connect of the loop's since):
                    // the rules and grants in it go with it, whenever they
                    // came. A page write while a Disconnect of its site is
                    // out is what main's per-origin queue orders away (D17's
                    // caller's contract); the feed grant stands apart.
                    let entry_goes =
                        accesses.contains(&Access::Connection) && !later(self, Access::Connection);
                    for access in accesses {
                        for taken in access.group() {
                            let in_entry = matches!(
                                taken,
                                Access::Publish | Access::Messaging | Access::Storage
                            );
                            if later(self, *taken) && entry_goes && in_entry {
                                self.note("an entry removed, a later rule in it with it");
                                self.off.insert((site, *taken));
                                self.ungive(site, *taken);
                            } else if later(self, *taken) {
                                // Asserted held where production keeps it
                                // whatever the overlap: a connection the loop
                                // made since (`connects.after`). A rule or
                                // grant in the entry given while the op was
                                // out is an order main's per-origin queue
                                // keeps from happening: neither held nor
                                // required off.
                                if *taken == Access::Connection && last_widened(self, *taken) {
                                    surviving.push(*taken);
                                }
                            } else {
                                self.off.insert((site, *taken));
                                self.ungive(site, *taken);
                                // The op's take, a narrowing as it came.
                                let at = self.narrowed_at.entry(key(*taken)).or_default();
                                *at = (*at).max(since);
                            }
                        }
                        if access == Access::Connection && !later(self, Access::FeedGrant) {
                            self.ungive(site, Access::FeedGrant);
                        }
                        // Main's direct feed grant since the op came: the
                        // feed store's revoke leaves it (`rewidened`), held.
                        if access == Access::FeedGrant
                            && later(self, Access::FeedGrant)
                            && last_widened(self, Access::FeedGrant)
                        {
                            surviving.push(Access::FeedGrant);
                        }
                    }
                    for taken in surviving {
                        let widened = self.widened_at.get(&key(taken)).copied().unwrap_or(0);
                        let later_takes = self.later_takes_out(site, taken, widened);
                        if later_takes.is_empty() {
                            assert!(
                                self.holds_now(site, taken),
                                "{site}'s {taken:?}, widened after the op came, survives it"
                            );
                        } else {
                            self.note("a survivor's check deferred to a later take");
                            self.deferred_survivors
                                .push((later_takes, site, taken, widened));
                        }
                    }
                }
                // Given where the store holds it once answered (main's
                // grant for a site with no feed record grants nothing), and
                // held unless a narrowing still queued takes it back.
                // Whether or not it still holds at the answer, a success on a
                // site with a feed record granted (the twenty-second review):
                // numbered as the request was admitted (D17), with the
                // failed writes then; one gone by the answer is a loss.
                Effect::Gives(site, access)
                    if succeeded && (had_record || self.holds_now(site, access)) =>
                {
                    let key = (site.to_owned(), access);
                    self.widened_at.insert(key.clone(), since);
                    let faults = op_faults.map_or_else(
                        || self.faults_now(site),
                        |by_site| by_site.get(&site).copied().unwrap_or(0),
                    );
                    self.widened_faults.insert(key, faults);
                    self.regranted(site, access);
                    self.off.remove(&(site, access));
                    if self.holds_now(site, access) {
                        self.given(site, access);
                    } else {
                        self.note("a feed grant gone by its answer");
                        self.judge_loss(
                            site,
                            access,
                            since,
                            faults,
                            "granted, and gone by its answer",
                        );
                    }
                }
                // Ask each time turned the rule off where the record
                // managed it: off until the user gives it back.
                Effect::Individual(site)
                    if succeeded
                        && matches!(answer, Answer::Result(text) if text.contains("true"))
                        && !self.holds_now(site, Access::Publish) =>
                {
                    self.off.insert((site, Access::Publish));
                }
                Effect::Takes(..) | Effect::Gives(..) | Effect::Individual(_) | Effect::Neither => {
                }
            }
            // Losses that waited on this op, judged with what it did.
            self.resolve_losses(id);
        }
    }

    /// A loop request of a site the oracle doesn't follow (a template's
    /// other sites): its reports and reread request mailed to the worker.
    fn loop_plain(&mut self, method: &str, params: &serde_json::Value, context: &Context) {
        let _ = self.loop_ok(method, params, context);
    }

    /// [`World::loop_ok`], or a narrowing refused while a manifest journal
    /// of its site stood and made all the same (`data.applied`): whether
    /// the access went.
    fn loop_taken(&mut self, method: &str, params: &serde_json::Value, context: &Context) -> bool {
        let reply = self
            .approvals
            .request(1, method, params, context, self.clocks());
        if let (Ok(payload), Some(page)) = (&reply, &context.page) {
            let result =
                serde_json::from_slice::<serde_json::Value>(payload).unwrap()["result"].clone();
            self.record_widening(&page.origin.clone(), method, params, &result);
        }
        let _ = self.loop_events();
        let changes = self.approvals.take_swarm_changes();
        self.mailbox.extend(changes.into_iter().map(Mail::Change));
        if self.approvals.take_swarm_reread() {
            self.mailbox.push_back(Mail::Reread);
        }
        reply.is_ok()
    }

    /// A loop change of `site` that succeeded: where it widened an access
    /// the oracle tracks, the user's widening, numbered by the oracle's own
    /// count ([`World::widened_at`]).
    fn record_widening(
        &mut self,
        site: &str,
        method: &str,
        params: &serde_json::Value,
        result: &serde_json::Value,
    ) {
        // The actual effect: `grant: null` (no entry) widens nothing.
        if method != "approval.grant" || result["grant"].is_null() {
            return;
        }
        let access = match params["change"]["op"].as_str() {
            Some("connect") => Access::Connection,
            Some("messaging") => Access::Messaging,
            Some("storage") => Access::Storage,
            Some("flag") if params["change"]["flag"] == "publish" => Access::Publish,
            _ => return,
        };
        self.action_seq += 1;
        self.widened_at
            .insert((site.to_owned(), access), self.action_seq);
        let faults = self.faults_now(site);
        self.widened_faults
            .insert((site.to_owned(), access), faults);
    }

    /// [`World::loop_plain`]: whether the loop answered a success.
    fn loop_ok(&mut self, method: &str, params: &serde_json::Value, context: &Context) -> bool {
        let reply = self
            .approvals
            .request(1, method, params, context, self.clocks());
        let ok = reply.is_ok();
        if let (Ok(payload), Some(page)) = (&reply, &context.page) {
            let result =
                serde_json::from_slice::<serde_json::Value>(payload).unwrap()["result"].clone();
            self.record_widening(&page.origin.clone(), method, params, &result);
        }
        let _ = self.loop_events();
        let changes = self.approvals.take_swarm_changes();
        self.mailbox.extend(changes.into_iter().map(Mail::Change));
        if self.approvals.take_swarm_reread() {
            self.mailbox.push_back(Mail::Reread);
        }
        ok
    }

    /// The site's messaging (or storage) grant and its rule, in memory and
    /// in the permission file (`None` where the file can't be read now or
    /// is behind memory).
    fn grant_pair(
        &self,
        site: &str,
        messaging: bool,
        flag: SwarmFlag,
    ) -> ((bool, bool), Option<(bool, bool)>) {
        let of = |store: &SwarmStore| {
            let granted = if messaging {
                store.has_messaging(site)
            } else {
                store.has_storage(site)
            };
            (granted, store.flag(site, flag))
        };
        let shared = self.engine.shared();
        let memory = of(&shared.grants.lock().unwrap());
        let behind = shared
            .grants_writer
            .as_deref()
            .is_some_and(|writer| writer.behind());
        let file = (self.held.is_none() && self.broken.is_none() && !behind)
            .then(|| of(&self.on_file().view::<SwarmStore>(0)));
        (memory, file)
    }

    /// Template 28: a grant and its rule given back, in either order.
    /// Whether it ran (else it waits for a quiet turn).
    fn grant_back(&mut self, rng: &mut Rng) -> bool {
        let messaging = rng.one_in(2);
        let (site, manifest, grant, flag) = if messaging {
            (CHAT, CHAT_MANIFEST, "messaging", SwarmFlag::Messaging)
        } else {
            (DRIVE, DRIVE_MANIFEST, "storage", SwarmFlag::Storage)
        };
        let with_read = rng.one_in(2);
        // The grant, the rule, the grant then the rule, the rule first.
        let order = rng.below(4);
        let again = order >= 2 && rng.one_in(2);
        self.publish();
        if !self.quiet(site) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: {site}'s {grant} given back (read {with_read}, order {order}, again {again})"
        ));
        let pair = |world: &World| world.grant_pair(site, messaging, flag).0;
        let connect = serde_json::json!({ "store": "swarm", "change": { "op": "connect" } });
        self.loop_plain("approval.grant", &connect, &Self::page(site));
        self.deliver(usize::MAX);
        if !self.holds_now(site, Access::Connection) {
            return true;
        }
        let Some(token) = self.consent_with(site, manifest) else {
            return true;
        };
        let params = format!(
            r#"{{"op":"check","key":{{"string":"{site}"}},"url":{{"string":"{site}/index.html"}},"eager":{{"boolean":true}}}}"#
        );
        let check = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
        self.checks.push((check, site));
        let Some(fetch) = self.fetches_out().last().copied() else {
            return true;
        };
        // The allow: its journal saved, its commit failing.
        self.fail_saves_from(self.io.manifest_saves.len() + 1);
        let id = self.worker_op(
            ops::MANIFEST,
            &Self::decide_params(site, &token),
            ops::Caller::Shell,
        );
        self.pending_ops.push((id, Effect::Neither));
        self.io.fail_saves_from = None;
        let mut held = self.journal_left() && pair(self) == (true, true);
        let revoke = serde_json::json!({ "store": "swarm", "key": site, "what": grant });
        let give_grant = serde_json::json!({ "store": "swarm", "change": { "op": grant } });
        let give_rule =
            serde_json::json!({ "store": "swarm", "change": { "op": "flag", "flag": grant } });
        // The user revokes the grant, and the rule with it.
        self.loop_plain("approval.revoke", &revoke, &Context::chrome());
        self.deliver(usize::MAX);
        held &= pair(self) == (false, false);
        if with_read {
            let get = format!(r#"{{"op":"get","origin":{{"string":"{site}"}}}}"#);
            self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
        }
        // A page gives back what `order` says, each reported at once.
        let steps: &[(&serde_json::Value, (bool, bool))] = match order {
            0 => &[(&give_grant, (true, false))],
            1 => &[(&give_rule, (false, true))],
            2 => &[(&give_grant, (true, false)), (&give_rule, (true, true))],
            _ => &[(&give_rule, (false, true)), (&give_grant, (true, true))],
        };
        let mut left = (false, false);
        for (give, then) in steps {
            self.loop_plain("approval.grant", give, &Self::page(site));
            self.deliver(usize::MAX);
            held &= pair(self) == *then;
            left = *then;
        }
        if again {
            self.loop_plain("approval.revoke", &revoke, &Context::chrome());
            self.deliver(usize::MAX);
            held &= pair(self) == (false, false);
            left = (false, false);
        }
        let reply = serde_json::json!({
            "status": 200,
            "body_base64": fc_swarm_provider::value::encode_base64(manifest.as_bytes()),
        });
        self.answer_fetch(fetch, &reply);
        self.tick();
        self.collect_answers();
        let site_waits = self
            .engine
            .detaches
            .iter()
            .any(|detach| detach.site().as_str() == site);
        if held && !site_waits && !self.journal_left() {
            self.note("template: a grant and its rule given back");
            self.note(match (order, again) {
                (0, _) => "template 28: the grant alone",
                (1, _) => "template 28: the rule alone",
                (2, false) => "template 28: the grant, then the rule",
                (2, true) => "template 28: the grant, the rule, again",
                (_, false) => "template 28: the rule, then the grant",
                (_, true) => "template 28: the rule, the grant, again",
            });
            let (memory, file) = self.grant_pair(site, messaging, flag);
            assert_eq!(
                memory, left,
                "{site}'s {grant} and its rule given back (order {order}, again {again}): as the user left them, in memory"
            );
            if let Some(file) = file {
                assert_eq!(
                    file, left,
                    "{site}'s {grant} and its rule given back (order {order}, again {again}): as the user left them, in the file"
                );
            }
        }
        true
    }

    /// Template 30: a rule-only journal replayed after a revoke. Whether it
    /// ran (else it waits for a quiet turn).
    fn rule_only_journal(&mut self, rng: &mut Rng) -> bool {
        let messaging = rng.one_in(2);
        let (site, manifest, grant, flag) = if messaging {
            (CHAT_ALONE, CHAT_MANIFEST, "messaging", SwarmFlag::Messaging)
        } else {
            (DRIVE_ALONE, DRIVE_MANIFEST, "storage", SwarmFlag::Storage)
        };
        self.publish();
        if !self.quiet(site) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: {site}'s rule-only journal after a revoke"
        ));
        let pair = |world: &World| world.grant_pair(site, messaging, flag).0;
        // Connected and given the grant from the page, each reported.
        for change in [
            serde_json::json!({ "op": "connect" }),
            serde_json::json!({ "op": grant }),
        ] {
            let params = serde_json::json!({ "store": "swarm", "change": change });
            self.loop_plain("approval.grant", &params, &Self::page(site));
            self.deliver(usize::MAX);
        }
        self.tick();
        if pair(self) != (true, false) || !self.engine.detaches.is_empty() {
            return true;
        }
        let Some(token) = self.consent_with(site, manifest) else {
            return true;
        };
        // The allow: only the rule is the manifest's; its journal saved,
        // the rule made, its commit failing.
        self.fail_saves_from(self.io.manifest_saves.len() + 1);
        let id = self.worker_op(
            ops::MANIFEST,
            &Self::decide_params(site, &token),
            ops::Caller::Shell,
        );
        self.pending_ops.push((id, Effect::Neither));
        self.io.fail_saves_from = None;
        let journal = self
            .io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .map(|doc| doc["pending"].clone())
            .unwrap_or_default();
        if journal["origin"] != site || pair(self) != (true, true) {
            return true;
        }
        assert_eq!(
            journal["operations"],
            serde_json::json!([{ "projection": format!("autoApprove.{grant}"), "enabled": true }]),
            "{site}'s journal holds just the rule"
        );
        // The user revokes the grant, the rule with it; its detach replays
        // the journal.
        let revoke = serde_json::json!({ "store": "swarm", "key": site, "what": grant });
        self.loop_plain("approval.revoke", &revoke, &Context::chrome());
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        let drained = |world: &World| {
            !world
                .engine
                .detaches
                .iter()
                .any(|detach| detach.site().as_str() == site)
                && !world.journal_left()
        };
        if !drained(self) {
            return true;
        }
        self.note("template: a rule-only journal after a revoke");
        let (memory, file) = self.grant_pair(site, messaging, flag);
        assert_eq!(
            memory,
            (false, false),
            "{site}'s {grant} and its rule off after the revoke, in memory"
        );
        if let Some(file) = file {
            assert_eq!(
                file,
                (false, false),
                "{site}'s {grant} and its rule off after the revoke, in the file"
            );
        }
        // The grant given back alone: the rule stays off.
        let give = serde_json::json!({ "store": "swarm", "change": { "op": grant } });
        self.loop_plain("approval.grant", &give, &Self::page(site));
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        if drained(self) && pair(self).0 {
            let (memory, file) = self.grant_pair(site, messaging, flag);
            assert_eq!(
                memory,
                (true, false),
                "{site}'s {grant} given back alone, in memory"
            );
            if let Some(file) = file {
                assert_eq!(
                    file,
                    (true, false),
                    "{site}'s {grant} given back alone, in the file"
                );
            }
        }
        true
    }

    /// Template 29: the feed store at its bound, both sites connected and
    /// granted (given here where they aren't); `site`'s Disconnect saves
    /// its journal and fails its feed write, the loop revokes the other;
    /// then a feed update of the same length, and both grants given back.
    /// Whether it ran (else it waits for a quiet turn).
    fn feeds_at_bound(&mut self, rng: &mut Rng, site: &'static str) -> bool {
        use fc_swarm_provider::machine::keeper::{Ran, Ticket};
        use fc_swarm_provider::stores::feeds::{FeedChange, MAX_FILE_BYTES};
        let other = if site == SITES[0] { SITES[1] } else { SITES[0] };
        self.publish();
        if !self.quiet(site) || !self.quiet(other) || self.refused_for().is_some() {
            return false;
        }
        // Both sites connected from the page and granted on the worker,
        // where they aren't, as the steps that give them do.
        for s in [site, other] {
            if !self.holds_now(s, Access::Connection) {
                let connect =
                    serde_json::json!({ "store": "swarm", "change": { "op": "connect" } });
                let _ = self.loop_grant(rng, s, Access::Connection, &connect);
                self.deliver(usize::MAX);
            }
            if !self.holds_now(s, Access::FeedGrant) {
                let feeds = self.feeds_before(s);
                let params = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{s}"}}}}"#);
                let id = self.worker_op(ops::IDENTITIES, &params, ops::Caller::Shell);
                self.pending_ops
                    .push((id, Effect::Gives(s, Access::FeedGrant)));
                self.feed_record_at
                    .insert(id, feeds.in_memory.as_ref().is_some_and(Option::is_some));
                self.refused_wrote_nothing(id, s, &feeds);
            }
        }
        self.collect_answers();
        // The file as memory holds it (parsed: a fixture's text is compact).
        let parsed = |text: &String| serde_json::from_str::<serde_json::Value>(text).ok();
        let text = self.engine.shared().keeper.store().text().ok();
        let ready = self.quiet(site)
            && self.quiet(other)
            && self.refused_for().is_none()
            && self.pending_ops.is_empty()
            && text.as_ref().and_then(parsed) == self.io.feed_texts.last().and_then(parsed)
            && [site, other].iter().all(|s| {
                self.holds_now(s, Access::Connection) && self.holds_now(s, Access::FeedGrant)
            });
        let Some(text) = text.filter(|_| ready) else {
            return false;
        };
        self.log.push(format!(
            "template: the feed store at its bound, {site} disconnects"
        ));
        // The padding: a site of its own, with a feed updated once (a
        // 64-digit reference, a 13-digit time) whose topic fills the store
        // to its bound exactly, as written.
        let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        doc["origins"][PAD_SITE] = doc["origins"][site].clone();
        doc["origins"][PAD_SITE]["feedGranted"] = serde_json::Value::Bool(false);
        let mut store = FeedStore::load(Some(doc.to_string().as_bytes()), 0, |_| false).store;
        let pad = JsString::from(PAD_SITE);
        let name = JsString::from("pad");
        let mut data = fc_json::JsValue::Object(Vec::new());
        data.set("topic", fc_json::JsValue::string(String::new()));
        store.set_feed(&pad, &name, &data, WALL).unwrap();
        store
            .update_feed_reference(&pad, &name, &fc_json::JsValue::string("a".repeat(64)), WALL)
            .unwrap();
        let base = store.text().unwrap().len();
        data.set(
            "topic",
            fc_json::JsValue::string("x".repeat(MAX_FILE_BYTES - base)),
        );
        store.set_feed(&pad, &name, &data, WALL).unwrap();
        let padded = store.text().unwrap();
        assert_eq!(padded.len(), MAX_FILE_BYTES);
        self.io.feed_texts.push(padded);
        self.engine.shared_mut().keeper = Keeper::new(store);
        // `site`'s Disconnect: its journal saved, its feed write failing.
        for access in Access::Connection.group() {
            self.ungive(site, *access);
        }
        self.ungive(site, Access::FeedGrant);
        self.io.fail_next_feeds = 1;
        let params = format!(r#"{{"op":"disconnect","origin":{{"string":"{site}"}}}}"#);
        let id = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
        self.pending_ops.push((
            id,
            Effect::Takes(site, vec![Access::Connection, Access::FeedGrant]),
        ));
        self.io.fail_next_feeds = 0;
        let journaled = self.journal_left();
        // The loop revokes the other: its take-back takes the last byte.
        let params = serde_json::json!({ "store": "swarm", "key": other, "what": "grant" });
        let reply = self.loop_change(rng, other, "approval.revoke", &params, &Context::chrome());
        self.revoked(other, Access::Connection, &reply);
        let revoked = reply.as_ref().is_ok_and(|r| r["revoked"] == true);
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        if journaled && revoked && self.engine.detaches.is_empty() && !self.journal_left() {
            self.note("template: the feed store at its bound");
            let file = self.io.feed_texts.last().unwrap();
            assert!(
                file.len() <= MAX_FILE_BYTES,
                "the feed file within its bound"
            );
            let reloaded = FeedStore::load(Some(file.as_bytes()), 0, |_| false).store;
            for s in [site, other] {
                let key = JsString::from(s);
                assert!(reloaded.origin_entry(&key).is_some(), "the feed file loads");
                assert!(
                    !self.holds_now(s, Access::FeedGrant) && !reloaded.has_feed_grant(&key),
                    "{s}'s feed grant revoked at the bound, in memory and in the file"
                );
            }
            // The fifteenth look's P3: a feed update of the same length,
            // the reference's text two bytes past the bound, is made
            // compact, as the feed-write path saves one.
            let reference = fc_json::JsValue::string("b".repeat(64));
            let change = FeedChange::UpdateFeedReference {
                key: pad.clone(),
                name: name.clone(),
                reference: reference.clone(),
            };
            let now = self.clocks().wall_ms;
            let io = &mut self.io;
            let mut write = |text: &str| super::Io::write_feeds(io, text);
            let ran =
                self.engine
                    .shared_mut()
                    .keeper
                    .change(Ticket(u64::MAX), change, now, &mut write);
            assert!(
                matches!(ran, Ran::Applied(Ok(_))),
                "a feed update of the same length made at the bound"
            );
            let file = self.io.feed_texts.last().unwrap();
            assert!(!file.contains('\n'), "the update written compact");
            let reloaded = FeedStore::load(Some(file.as_bytes()), 0, |_| false).store;
            assert_eq!(
                reloaded
                    .feed(&pad, &name)
                    .and_then(|feed| feed.get("lastReference").cloned()),
                Some(reference),
                "the update in the file"
            );
            // Both grants given back on the worker: the first still
            // compact, a byte past; the second the reference's text, at
            // the bound exactly.
            for (s, pretty) in [(other, false), (site, true)] {
                let feeds = self.feeds_before(s);
                let params = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{s}"}}}}"#);
                let id = self.worker_op(ops::IDENTITIES, &params, ops::Caller::Shell);
                self.pending_ops
                    .push((id, Effect::Gives(s, Access::FeedGrant)));
                self.feed_record_at
                    .insert(id, feeds.in_memory.as_ref().is_some_and(Option::is_some));
                self.refused_wrote_nothing(id, s, &feeds);
                self.collect_answers();
                assert!(
                    self.holds_now(s, Access::FeedGrant),
                    "{s}'s feed grant given back at the bound"
                );
                let file = self.io.feed_texts.last().unwrap();
                let reloaded = FeedStore::load(Some(file.as_bytes()), 0, |_| false).store;
                assert!(
                    reloaded.has_feed_grant(&JsString::from(s)),
                    "{s}'s feed grant given back at the bound, in the file"
                );
                assert_eq!(
                    file.contains('\n'),
                    pretty,
                    "{s}'s grant written {}",
                    if pretty {
                        "as the reference writes it"
                    } else {
                        "compact"
                    }
                );
                if pretty {
                    assert_eq!(file.len(), MAX_FILE_BYTES, "at the bound exactly");
                }
            }
            // The padding taken out again, seven times in eight, as a file
            // mended: the rest of the seed runs faster, the eighth at the
            // bound.
            if !rng.one_in(8) {
                let text = self.engine.shared().keeper.store().text().unwrap();
                let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
                if let Some(origins) = doc["origins"].as_object_mut() {
                    origins.remove(PAD_SITE);
                }
                let store = FeedStore::load(Some(doc.to_string().as_bytes()), 0, |_| false).store;
                self.io.feed_texts.push(store.text().unwrap());
                self.engine.shared_mut().keeper = Keeper::new(store);
                self.log
                    .push("the feed store's padding taken out".to_owned());
            }
        }
        true
    }

    /// Template 31: an older revoke's report and a newer rule. Whether it
    /// ran (else it waits for a quiet turn).
    fn newer_rule(&mut self, rng: &mut Rng) -> bool {
        let messaging = rng.one_in(2);
        let behind_check = rng.one_in(2);
        let (site, grant, flag) = if messaging {
            (CHAT_NEWER, "messaging", SwarmFlag::Messaging)
        } else {
            (DRIVE_NEWER, "storage", SwarmFlag::Storage)
        };
        self.publish();
        if !self.quiet(site) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: {site}'s older revoke and newer rule (behind a check {behind_check})"
        ));
        let pair = |world: &World| world.grant_pair(site, messaging, flag);
        for change in [
            serde_json::json!({ "op": "connect" }),
            serde_json::json!({ "op": grant }),
        ] {
            let params = serde_json::json!({ "store": "swarm", "change": change });
            self.loop_plain("approval.grant", &params, &Self::page(site));
        }
        self.deliver(usize::MAX);
        self.tick();
        if pair(self).0 != (true, false) || !self.engine.detaches.is_empty() {
            return true;
        }
        let mut fetch = None;
        if behind_check {
            let params = format!(
                r#"{{"op":"check","key":{{"string":"{site}"}},"url":{{"string":"{site}/index.html"}},"eager":{{"boolean":true}}}}"#
            );
            let check = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
            self.checks.push((check, site));
            fetch = self.fetches_out().last().copied();
            if fetch.is_none() {
                return true;
            }
        }
        let revoke = serde_json::json!({ "store": "swarm", "key": site, "what": grant });
        let always =
            serde_json::json!({ "store": "swarm", "change": { "op": "flag", "flag": grant } });
        // The user revokes the grant, the rule with it; without a check,
        // "Always allow" is written before the revoke's report comes.
        let revoked = self.loop_ok("approval.revoke", &revoke, &Context::chrome());
        let mut ruled = !behind_check && self.loop_ok("approval.grant", &always, &Self::page(site));
        // The revoke's report alone.
        self.deliver(1);
        let mut waited = false;
        if behind_check {
            // The revoke's ticket waits behind the check.
            waited = self
                .engine
                .detaches
                .iter()
                .any(|detach| detach.site().as_str() == site);
            // "Always allow" now, its report still to come; the check
            // answers (its fetch and the fallback it leads to), and the
            // revoke's detach runs.
            ruled = self.loop_ok("approval.grant", &always, &Self::page(site));
            if let Some(call) = fetch {
                let missing = serde_json::json!({ "status": 404, "body_base64": "" });
                let before = self.fetches_out();
                self.answer_fetch(call, &missing);
                let next = self
                    .fetches_out()
                    .into_iter()
                    .filter(|call| !before.contains(call))
                    .max();
                if let Some(next) = next {
                    self.answer_fetch(next, &missing);
                }
            }
        }
        self.tick();
        self.collect_answers();
        let drained = |world: &World| {
            !world
                .engine
                .detaches
                .iter()
                .any(|detach| detach.site().as_str() == site)
        };
        let expect = (false, ruled);
        let check = |world: &World, when: &str| {
            let (memory, file) = world.grant_pair(site, messaging, flag);
            assert_eq!(
                memory, expect,
                "{site}'s {grant} and its newer rule, {when}, in memory"
            );
            if let Some(file) = file {
                assert_eq!(
                    file, expect,
                    "{site}'s {grant} and its newer rule, {when}, in the file"
                );
            }
        };
        let required = revoked && self.quiet_faults();
        if required && behind_check && waited {
            assert!(
                drained(self),
                "{site}'s revoke's detach drained before the rule's report"
            );
        }
        if required && drained(self) {
            self.note("template: an older revoke's report and a newer rule");
            self.note(if behind_check {
                "template 31: behind a check"
            } else {
                "template 31: both writes first"
            });
            check(self, "before the rule's report");
        }
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        if required && drained(self) {
            check(self, "after it");
        }
        // The grant given back.
        let back = serde_json::json!({ "store": "swarm", "change": { "op": grant } });
        let given = self.loop_ok("approval.grant", &back, &Self::page(site));
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        if required && given && drained(self) && self.quiet_faults() {
            let (memory, file) = self.grant_pair(site, messaging, flag);
            assert_eq!(
                memory,
                (true, ruled),
                "{site}'s {grant} given back, in memory"
            );
            if let Some(file) = file {
                assert_eq!(
                    file,
                    (true, ruled),
                    "{site}'s {grant} given back, in the file"
                );
            }
        }
        true
    }

    /// Whether no I/O fault is pending: a template's outcome can be
    /// required of what it did since it started quiet.
    fn quiet_faults(&self) -> bool {
        let io = &self.io;
        io.os_fails_next_reads == 0
            && io.fail_reads == 0
            && io.fail_next_saves == 0
            && io.fail_next_feeds == 0
            && !io.damaged
            && self.held.is_none()
            && self.broken.is_none()
    }

    /// Template 32: the permission file at its 4,096 sites. Whether it ran
    /// (else it waits for a quiet turn).
    fn permissions_full(&mut self, site: &'static str) -> bool {
        use fc_approval::stores::MAX_KEYS;
        self.publish();
        if !self.quiet(site)
            || !self.quiet(FULL_SITE)
            || self.refused_for().is_some()
            || !self.holds_now(site, Access::FeedGrant)
        {
            return false;
        }
        self.log.push(format!(
            "template: the permission file full, {site}'s feed revoke"
        ));
        let filler = |i: usize| format!("bzz://f{i:063x}");
        // FULL_SITE's allow journaled, its commit failing.
        let Some(token) = self.consent_with(FULL_SITE, CHAT_MANIFEST) else {
            return true;
        };
        self.fail_saves_from(self.io.manifest_saves.len() + 1);
        let id = self.worker_op(
            ops::MANIFEST,
            &Self::decide_params(FULL_SITE, &token),
            ops::Caller::Shell,
        );
        self.pending_ops.push((id, Effect::Neither));
        self.io.fail_saves_from = None;
        self.collect_answers();
        let journaled = self
            .io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .is_some_and(|doc| doc["pending"]["origin"] == FULL_SITE);
        // The file filled to its 4,096 sites, FULL_SITE's place taken.
        self.rewrite_permissions(|sites| {
            sites.remove(FULL_SITE);
            let mut i = 0;
            while sites.len() < MAX_KEYS {
                sites.insert(filler(i), serde_json::json!({}));
                i += 1;
            }
        });
        // `site`'s feed revoke on the worker, as step 6 asks it.
        self.ungive(site, Access::FeedGrant);
        let feeds = self.feeds_before(site);
        let params = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{site}"}}}}"#);
        let id = self.worker_op(ops::IDENTITIES, &params, ops::Caller::Chrome);
        self.pending_ops
            .push((id, Effect::Takes(site, vec![Access::FeedGrant])));
        self.refused_wrote_nothing(id, site, &feeds);
        self.collect_answers();
        if journaled && self.quiet_faults() && self.refused_for().is_none() {
            self.note("template: the permission file full");
            assert!(
                !self.holds_now(site, Access::FeedGrant)
                    && self.io.feed_texts.last().is_some_and(|text| {
                        serde_json::from_str::<serde_json::Value>(text)
                            .is_ok_and(|file| file["origins"][site]["feedGranted"] != true)
                    }),
                "{site}'s feed revoke past a journal whose connection can't fit"
            );
            assert!(!self.journal_left(), "the journal committed");
            assert!(
                self.engine
                    .shared()
                    .grants
                    .lock()
                    .unwrap()
                    .entry(FULL_SITE)
                    .is_none(),
                "no connection made past the bound"
            );
            // Another site's allow: refused, nothing of it left pending
            // (#701 refused it before its journal; #704 saves the journal
            // and commits nothing of it).
            if let Some(token) = self.consent_with(FULL_SECOND, CHAT_MANIFEST) {
                let saves = self.io.manifest_saves.len();
                let id = self.worker_op(
                    ops::MANIFEST,
                    &Self::decide_params(FULL_SECOND, &token),
                    ops::Caller::Shell,
                );
                let answered = self.peek_answer(id).unwrap_or_default();
                assert!(
                    answered.contains("store_full")
                        && answered.contains(fc_swarm_provider::ops::manifest::GRANTS_FULL_MESSAGE),
                    "an allow past the bound refused store_full: {answered}"
                );
                self.pending_ops.push((id, Effect::Neither));
                self.collect_answers();
                assert!(
                    !self.journal_left(),
                    "an allow past the bound leaves no journal"
                );
                // Its journal was saved first, then nothing of it committed.
                let journaled = self.io.manifest_saves[saves..].iter().any(|text| {
                    serde_json::from_str::<serde_json::Value>(text)
                        .is_ok_and(|doc| doc["pending"]["origin"] == FULL_SECOND)
                });
                assert!(journaled, "the allow's journal saved before its refusal");
                assert!(
                    self.engine
                        .shared()
                        .grants
                        .lock()
                        .unwrap()
                        .entry(FULL_SECOND)
                        .is_none(),
                    "an allow past the bound grants nothing"
                );
            }
        }
        // The fillers taken out again.
        self.rewrite_permissions(|sites| {
            sites.retain(|key, _| !key.starts_with("bzz://f"));
        });
        true
    }

    /// Template 33: the permission file at its bound, a mixed journal.
    /// Whether it ran (else it waits for a quiet turn).
    fn permission_bound(&mut self, rng: &mut Rng) -> bool {
        // Another site's read replays the journal before the revoke's
        // report (the seventeenth look's first P1), half the time.
        let read_first = rng.one_in(2);
        use fc_approval::stores::MAX_FILE_BYTES;
        let site = BOUND_SITE;
        self.publish();
        if !self.quiet(site) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: the permission file at its bound, {site}"
        ));
        let pair = |world: &World, messaging: bool| {
            let flag = if messaging {
                SwarmFlag::Messaging
            } else {
                SwarmFlag::Storage
            };
            world.grant_pair(site, messaging, flag)
        };
        for change in [
            serde_json::json!({ "op": "connect" }),
            serde_json::json!({ "op": "messaging" }),
        ] {
            let params = serde_json::json!({ "store": "swarm", "change": change });
            self.loop_plain("approval.grant", &params, &Self::page(site));
        }
        self.deliver(usize::MAX);
        self.tick();
        if pair(self, true).0 != (true, false) || !self.engine.detaches.is_empty() {
            return true;
        }
        let Some(token) = self.consent_with(site, CHAT_DRIVE_MANIFEST) else {
            return true;
        };
        self.fail_saves_from(self.io.manifest_saves.len() + 1);
        let id = self.worker_op(
            ops::MANIFEST,
            &Self::decide_params(site, &token),
            ops::Caller::Shell,
        );
        self.pending_ops.push((id, Effect::Neither));
        self.io.fail_saves_from = None;
        self.collect_answers();
        let journal = self
            .io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .map(|doc| doc["pending"].clone())
            .unwrap_or_default();
        if journal["origin"] != site {
            return true;
        }
        assert_eq!(
            journal["operations"],
            serde_json::json!([
                { "projection": "autoApprove.messaging", "enabled": true },
                { "projection": "storageGrant", "enabled": true },
                { "projection": "autoApprove.storage", "enabled": true },
            ]),
            "{site}'s mixed journal"
        );
        // The site's entry as an earlier writer left it (its rules without
        // `storage`), before the allow; the file padded so that, messaging
        // revoked, the journal fits only with the messaging rule made.
        let legacy = serde_json::json!({
            "origin": site,
            "connectedAt": WALL,
            "lastUsed": WALL,
            "autoApprove": { "publish": false, "feeds": false, "signing": false, "messaging": false },
            "messaging": { "grantedAt": WALL },
        });
        let path = self.dir.path().join("swarm-permissions.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        doc[site] = legacy;
        let with_pad = |doc: &serde_json::Value, pad: usize| {
            let mut doc = doc.clone();
            doc[BOUND_PAD] = serde_json::json!({ "pad": "x".repeat(pad) });
            SwarmStore::load(doc.to_string().as_bytes()).unwrap()
        };
        let mut store = with_pad(&doc, 0);
        let _ = store.revoke_messaging(site);
        let Ok(empty) = store.text().map(|text| text.len()) else {
            return true;
        };
        let _ = store.grant_storage(site, WALL);
        let g = store.text().unwrap().len() - empty;
        let _ = store.set_flag(site, SwarmFlag::Storage, true);
        let r = store.text().unwrap().len() - empty - g;
        let target = MAX_FILE_BYTES + 1 - g - r;
        let padded = with_pad(&doc, target - empty);
        std::fs::write(&path, padded.text().unwrap()).unwrap();
        self.reload();
        // The user revokes messaging; its detach replays the journal.
        let revoke = serde_json::json!({ "store": "swarm", "key": site, "what": "messaging" });
        let revoked = self.loop_taken("approval.revoke", &revoke, &Context::chrome());
        if read_first {
            // The journal, saved before the reload, was read, not decided
            // by this run: the read replays it before the revoke's report
            // comes, making none of its widenings (#704).
            let get = format!(r#"{{"op":"get","origin":{{"string":"{READ_SITE}"}}}}"#);
            self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
            self.collect_answers();
        }
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        let drained = |world: &World| {
            !world
                .engine
                .detaches
                .iter()
                .any(|detach| detach.site().as_str() == site)
                && !world.journal_left()
        };
        let required = revoked && self.quiet_faults() && self.refused_for().is_none();
        if required {
            assert!(drained(self), "{site}'s revoke drained at the bound");
        }
        if required && drained(self) {
            self.note("template: the permission file at its bound");
            self.note(if read_first {
                "template 33: a read before the report"
            } else {
                "template 33: the report first"
            });
            let (memory, file) = pair(self, true);
            assert_eq!(
                memory,
                (false, false),
                "{site}'s messaging off at the bound, in memory"
            );
            if let Some(file) = file {
                assert_eq!(
                    file,
                    (false, false),
                    "{site}'s messaging off at the bound, in the file"
                );
            }
            // Neither replay makes the messaging rule the user took. The
            // journal, saved before this run, is read, not decided by it:
            // on #704 it widens nothing, so the storage grant isn't made
            // either (#701 replayed it at position zero, making the grant
            // and letting go of the rule that didn't fit).
            let (memory, file) = pair(self, false);
            assert_eq!(
                memory,
                (false, false),
                "{site}'s storage: nothing of the read journal's widening made"
            );
            assert_eq!(
                file,
                Some((false, false)),
                "{site}'s storage: nothing of it made on disk either"
            );
        }
        // Room made, and the grant alone given back.
        self.rewrite_permissions(|sites| {
            sites.remove(BOUND_PAD);
        });
        let back = serde_json::json!({ "store": "swarm", "change": { "op": "messaging" } });
        let given = self.loop_ok("approval.grant", &back, &Self::page(site));
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        if required && given && drained(self) && self.quiet_faults() {
            let (memory, file) = pair(self, true);
            assert_eq!(
                memory,
                (true, false),
                "{site}'s messaging given back alone, in memory"
            );
            if let Some(file) = file {
                assert_eq!(
                    file,
                    (true, false),
                    "{site}'s messaging given back alone, in the file"
                );
            }
        }
        true
    }

    /// A site connected from the page, and its allow of `manifest`, which
    /// manages what the site doesn't hold already. Whether the allow stood.
    fn allowed_from_page(&mut self, site: &'static str, manifest: &str) -> bool {
        let connect = serde_json::json!({ "store": "swarm", "change": { "op": "connect" } });
        self.loop_plain("approval.grant", &connect, &Self::page(site));
        self.deliver(usize::MAX);
        let Some(token) = self.consent_with(site, manifest) else {
            return false;
        };
        let id = self.worker_op(
            ops::MANIFEST,
            &Self::decide_params(site, &token),
            ops::Caller::Shell,
        );
        let answered = self.peek_answer(id).unwrap_or_default();
        self.pending_ops.push((id, Effect::Neither));
        self.collect_answers();
        self.tick();
        !answered.contains("Error")
    }

    /// The pending journal in the file: its origin and operations.
    fn pending_journal(&self) -> (serde_json::Value, serde_json::Value) {
        let doc = self
            .io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .unwrap_or_default();
        (
            doc["pending"]["origin"].clone(),
            doc["pending"]["operations"].clone(),
        )
    }

    /// The record of `site` in the manifest file.
    fn saved_record(&self, site: &str) -> serde_json::Value {
        self.io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .map(|doc| doc["records"][site].clone())
            .unwrap_or_default()
    }

    /// `site`'s publish rule, in memory and in the file (where it can be
    /// read and isn't behind memory).
    fn publish_pair(&self, site: &str) -> (bool, Option<bool>) {
        let shared = self.engine.shared();
        let memory = shared.grants.lock().unwrap().flag(site, SwarmFlag::Publish);
        let behind = shared
            .grants_writer
            .as_deref()
            .is_some_and(|writer| writer.behind());
        let file = (self.held.is_none() && self.broken.is_none() && !behind).then(|| {
            self.on_file()
                .view::<SwarmStore>(0)
                .flag(site, SwarmFlag::Publish)
        });
        (memory, file)
    }

    /// `site` connected from the page and its allow of [`MANIFEST`] (its
    /// publish rule) decided, `fail_commits` of the saves that commit
    /// failing. Whether the rule stands in memory.
    fn allowed_with_commits(&mut self, site: &'static str, fail_commits: usize) -> bool {
        let connect = serde_json::json!({ "store": "swarm", "change": { "op": "connect" } });
        self.loop_plain("approval.grant", &connect, &Self::page(site));
        self.deliver(usize::MAX);
        let Some(token) = self.consent_with(site, MANIFEST) else {
            return false;
        };
        self.io.fail_commits = fail_commits;
        let id = self.worker_op(
            ops::MANIFEST,
            &Self::decide_params(site, &token),
            ops::Caller::Shell,
        );
        self.io.fail_commits = 0;
        self.pending_ops.push((id, Effect::Neither));
        self.collect_answers();
        self.tick();
        self.publish_pair(site).0
    }

    /// Ask each time for `site`'s publish rule, `fail_commits` of the saves
    /// that commit failing.
    fn individual_with_commits(&mut self, site: &str, fail_commits: usize) {
        let individual = format!(
            r#"{{"op":"use-individual","origin":{{"string":"{site}"}},"capability":{{"string":"publish"}}}}"#
        );
        self.io.fail_commits = fail_commits;
        let id = self.worker_op(ops::MANIFEST, &individual, ops::Caller::Shell);
        self.io.fail_commits = 0;
        self.pending_ops.push((id, Effect::Neither));
        self.collect_answers();
    }

    /// A read of another site: whatever journal stands replays first.
    fn read_another(&mut self) {
        let get = format!(r#"{{"op":"get","origin":{{"string":"{READ_SITE}"}}}}"#);
        self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
        self.collect_answers();
    }

    /// "Always allow" for `site`'s publish rule, on the loop from its page.
    fn always_publish(&mut self, site: &'static str) -> bool {
        let always =
            serde_json::json!({ "store": "swarm", "change": { "op": "flag", "flag": "publish" } });
        self.loop_ok("approval.grant", &always, &Self::page(site))
    }

    /// Template 37: a journal another run left, and a new rule. Whether it
    /// ran (else it waits for a quiet turn).
    fn inherited_journal(&mut self, rng: &mut Rng) -> bool {
        let site = INHERITED_SITE;
        let read_first = rng.one_in(2);
        self.publish();
        if !self.quiet(site) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: {site}'s inherited journal and a new rule (read first {read_first})"
        ));
        if !self.allowed_with_commits(site, 0) {
            return true;
        }
        self.individual_with_commits(site, 1);
        let (origin, operations) = self.pending_journal();
        if origin != site
            || operations
                != serde_json::json!([{ "projection": "autoApprove.publish", "enabled": false }])
        {
            return true;
        }
        // The app restarts: the journal published as it loads.
        self.reload();
        let refused = !self.always_publish(site);
        if self.quiet_faults() {
            assert!(refused, "{site}'s rule refused while the journal stands");
            assert_eq!(
                self.publish_pair(site),
                (false, Some(false)),
                "{site}: nothing written"
            );
        }
        if read_first {
            self.read_another();
        }
        self.deliver(usize::MAX);
        self.collect_answers();
        if self.journal_left() {
            return true;
        }
        let ruled = self.always_publish(site);
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        let drained = !self
            .engine
            .detaches
            .iter()
            .any(|detach| detach.site().as_str() == site)
            && !self.journal_left();
        if ruled && self.quiet_faults() && self.refused_for().is_none() {
            assert!(drained, "{site}'s rule's detach drained");
            self.note(if read_first {
                "template 37: settled by a read"
            } else {
                "template 37: settled as the refusal asked"
            });
            assert_eq!(
                self.publish_pair(site),
                (true, Some(true)),
                "{site}'s new rule stands"
            );
            assert_eq!(
                self.saved_record(site)["detached"]["autoApprove.publish"],
                true,
                "{site}'s record lets the rule go"
            );
            self.reload();
            assert!(
                self.publish_pair(site).0,
                "{site}'s new rule stands after another restart"
            );
            assert!(!self.journal_left(), "nothing pending after the restart");
        }
        true
    }

    /// Template 38: a change while a journal stands, then restarts. Whether
    /// it ran (else it waits for a quiet turn).
    fn change_while_a_journal_stands(&mut self, rng: &mut Rng) -> bool {
        let site = STANDING_SITE;
        let reverse = rng.one_in(2);
        self.publish();
        if !self.quiet(site) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: a change of {site} while a journal stands (reverse {reverse})"
        ));
        if reverse {
            if !self.allowed_with_commits(site, 0) {
                return true;
            }
            self.individual_with_commits(site, 1);
            if self.pending_journal().0 != site {
                return true;
            }
            let refused = !self.always_publish(site);
            // The settlement the refusal asks for fails too.
            self.io.fail_commits = 1;
            self.deliver(usize::MAX);
            self.io.fail_commits = 0;
            self.collect_answers();
            let required = self.quiet_faults();
            if required {
                assert!(refused, "{site}'s rule refused while the journal stands");
                assert_eq!(
                    self.publish_pair(site),
                    (false, Some(false)),
                    "{site}: nothing written"
                );
            }
            self.reload();
            self.read_another();
            if self.journal_left() {
                return true;
            }
            if required {
                assert!(
                    !self.publish_pair(site).0,
                    "{site}: the refused rule never stood"
                );
            }
            let ruled = self.always_publish(site);
            self.deliver(usize::MAX);
            self.tick();
            self.collect_answers();
            if ruled && self.quiet_faults() && self.refused_for().is_none() {
                self.note("template 38: a rule refused, then given");
                assert_eq!(
                    self.publish_pair(site),
                    (true, Some(true)),
                    "{site}'s rule given"
                );
                self.reload();
                assert!(self.publish_pair(site).0, "{site}'s rule after a restart");
            }
            return true;
        }
        if !self.allowed_with_commits(site, 1) {
            return true;
        }
        let (origin, operations) = self.pending_journal();
        if origin != site
            || operations
                != serde_json::json!([{ "projection": "autoApprove.publish", "enabled": true }])
        {
            return true;
        }
        // The user turns the rule off: acknowledged and made (#704 never
        // refuses a narrowing; #701 refused it while the journal stood,
        // made all the same).
        let off =
            serde_json::json!({ "store": "swarm", "key": site, "what": { "flag": "publish" } });
        let acknowledged = self.loop_ok("approval.revoke", &off, &Context::chrome());
        let required = self.quiet_faults();
        if required {
            assert!(acknowledged, "{site}'s off acknowledged");
            assert_eq!(
                self.publish_pair(site),
                (false, Some(false)),
                "{site}'s off made"
            );
        }
        // Its detach: the commit failing through the first retry (or the
        // second, so its journal stands).
        self.io.fail_commits = self.t38_failing_commits;
        self.deliver(usize::MAX);
        self.tick();
        self.now += 2_000;
        self.tick();
        self.collect_answers();
        let failed_through = self.io.fail_commits == 0;
        self.io.fail_commits = 0;
        if required && failed_through {
            assert_eq!(
                self.publish_pair(site),
                (false, Some(false)),
                "{site}'s rule off through the failed retries"
            );
        }
        // A standing journal may still hold the rule's enable (#701 saved it
        // without the enable; #704 leaves the journal as it is): #704's
        // ledger admits that enable only before the user's later off, so no
        // replay in this run makes it, and after a restart the journal is
        // read, not decided, and makes no enable (the checks below).
        if required && failed_through && self.journal_left() {
            self.t38_journal += 1;
            let (_, operations) = self.pending_journal();
            let enable =
                serde_json::json!({ "projection": "autoApprove.publish", "enabled": true });
            if operations
                .as_array()
                .is_some_and(|ops| ops.contains(&enable))
            {
                let ledger = &self.engine.shared().ledger;
                assert_ne!(
                    ledger.admits(
                        site,
                        Projection::AutoApprove(Capability::Publish),
                        ledger.decided(site)
                    ),
                    crate::grants::Admit::Yes,
                    "{site}'s journal's enable isn't admitted over the later off"
                );
            }
            // Every other run, the journal replayed in this process, its
            // commit working: the replay makes no enable over the off.
            if self.replay_in_process {
                self.note("template 38: replayed in the process");
                self.read_another();
                if self.quiet_faults() {
                    assert_eq!(
                        self.publish_pair(site),
                        (false, Some(false)),
                        "{site}'s rule off right after the in-process replay"
                    );
                    assert!(
                        !self.journal_left(),
                        "{site}'s journal replayed by the read"
                    );
                }
                // The off's detach, waiting for its retry, runs before the
                // restart below (one that came first would drop it: D17's
                // crash window, which this branch doesn't test).
                for _ in 0..8 {
                    if self.engine.detaches.is_empty() {
                        break;
                    }
                    self.now = self.engine.next_due().unwrap_or(self.now).max(self.now);
                    self.tick();
                    self.collect_answers();
                }
                if self.quiet_faults() && !self.journal_left() {
                    assert_eq!(
                        self.publish_pair(site),
                        (false, Some(false)),
                        "{site}'s rule off after an in-process replay"
                    );
                }
            }
        }
        self.reload();
        if required {
            assert!(
                !self.publish_pair(site).0,
                "{site}'s rule off when reopened"
            );
        }
        self.read_another();
        if self.quiet_faults() && !self.journal_left() {
            self.note("template 38: an off survives restarts");
            assert!(
                !self.publish_pair(site).0,
                "{site}'s rule off after the recovery"
            );
            assert!(
                self.saved_record(site)["managed"]
                    .get("autoApprove.publish")
                    .is_none(),
                "{site}'s record doesn't manage the user's choice"
            );
            self.reload();
            assert!(
                !self.publish_pair(site).0,
                "{site}'s rule off reopened again"
            );
        }
        true
    }

    /// Template 39: a delayed disconnect after a reconnect. Whether it ran
    /// (else it waits for a quiet turn).
    fn delayed_disconnect(&mut self) -> bool {
        let site = DELAYED_SITE;
        self.publish();
        if !self.quiet(site) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: {site}'s delayed disconnect after a reconnect"
        ));
        if !self.allowed_with_commits(site, 0) || self.saved_record(site).is_null() {
            return true;
        }
        let revoke = serde_json::json!({ "store": "swarm", "key": site, "what": "grant" });
        let disconnected = self.loop_ok("approval.revoke", &revoke, &Context::chrome());
        let connect = serde_json::json!({ "store": "swarm", "change": { "op": "connect" } });
        let reconnected = self.loop_ok("approval.grant", &connect, &Self::page(site));
        let connected_at = |world: &World| {
            world
                .engine
                .shared()
                .grants
                .lock()
                .unwrap()
                .entry(site)
                .and_then(|entry| entry.get("connectedAt").cloned())
        };
        let at = connected_at(self);
        // The cleanup: its journal saved, its commit failing.
        self.fail_saves_from(self.io.manifest_saves.len() + 1);
        self.deliver(usize::MAX);
        self.tick();
        self.io.fail_saves_from = None;
        self.collect_answers();
        if !(disconnected && reconnected && self.quiet_faults()) {
            return true;
        }
        let (origin, operations) = self.pending_journal();
        if origin == site {
            assert!(
                !operations
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|op| op["projection"] == "connection"),
                "{site}'s cleanup never journals the connection's removal: {operations}"
            );
        }
        assert_eq!(connected_at(self), at, "{site}'s new connection stands");
        self.read_another();
        if self.journal_left() || self.refused_for().is_some() {
            return true;
        }
        self.note("template 39: a delayed disconnect after a reconnect");
        assert!(
            self.saved_record(site).is_null(),
            "{site}'s old record gone"
        );
        self.reload();
        assert_eq!(
            connected_at(self),
            at,
            "{site}'s new connection and its time after a restart"
        );
        true
    }

    /// Template 34: a newer rule after Ask each time's failed commit.
    /// Whether it ran (else it waits for a quiet turn).
    fn newer_after_commit(&mut self, rng: &mut Rng) -> bool {
        let site = AFTER_COMMIT_SITE;
        let read_first = rng.one_in(2);
        let revoke_mode = rng.one_in(2);
        self.publish();
        if !self.quiet(site) || self.refused_for().is_some() {
            return false;
        }
        if revoke_mode {
            return self.revoke_before_a_replay(site);
        }
        self.log.push(format!(
            "template: {site}'s newer rule after a failed commit (read first {read_first})"
        ));
        if !self.allowed_from_page(site, MANIFEST) || !self.publish_pair(site).0 {
            return true;
        }
        // Ask each time: journaled, its write made, its commit failing.
        self.fail_saves_from(self.io.manifest_saves.len() + 1);
        let individual = format!(
            r#"{{"op":"use-individual","origin":{{"string":"{site}"}},"capability":{{"string":"publish"}}}}"#
        );
        let id = self.worker_op(ops::MANIFEST, &individual, ops::Caller::Shell);
        self.pending_ops.push((id, Effect::Neither));
        self.io.fail_saves_from = None;
        self.collect_answers();
        let (origin, operations) = self.pending_journal();
        if origin != site
            || operations
                != serde_json::json!([{ "projection": "autoApprove.publish", "enabled": false }])
            || self.publish_pair(site).0
        {
            return true;
        }
        // "Always allow" on the loop: refused while the journal stands (the
        // eighteenth look's second P1); the journal settled, by another
        // site's read or as the refusal asks; then the try again.
        let refused = !self.always_publish(site);
        if self.quiet_faults() {
            assert!(refused, "{site}'s rule refused while the journal stands");
        }
        if read_first {
            self.read_another();
        }
        self.deliver(usize::MAX);
        self.collect_answers();
        if self.journal_left() {
            return true;
        }
        let ruled = self.always_publish(site);
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        let drained = !self
            .engine
            .detaches
            .iter()
            .any(|detach| detach.site().as_str() == site)
            && !self.journal_left();
        if ruled && self.quiet_faults() && self.refused_for().is_none() {
            assert!(drained, "{site}'s rule's detach and the journal drained");
            self.note("template: a newer rule after a failed commit");
            let (memory, file) = self.publish_pair(site);
            assert!(memory, "{site}'s newer rule stands, in memory");
            assert!(
                file.unwrap_or(true),
                "{site}'s newer rule stands, in the file"
            );
            assert_eq!(
                self.saved_record(site)["detached"]["autoApprove.publish"],
                true,
                "{site}'s record lets the rule go"
            );
        }
        true
    }

    /// Template 34's other mode (the seventeenth look's first P1, a journal
    /// this run saved): `site` connected and given messaging from the page;
    /// its allow of a messaging manifest journaled, its first write failing
    /// (nothing made); the user revokes messaging on the loop; before that
    /// report, another site's read replays the journal, read against its
    /// position: the rule the user took after it isn't made.
    fn revoke_before_a_replay(&mut self, site: &'static str) -> bool {
        self.log
            .push(format!("template: {site}'s revoke before a replay"));
        let grant =
            |change: serde_json::Value| serde_json::json!({ "store": "swarm", "change": change });
        for change in [
            serde_json::json!({ "op": "connect" }),
            serde_json::json!({ "op": "messaging" }),
        ] {
            self.loop_plain("approval.grant", &grant(change), &Self::page(site));
        }
        self.deliver(usize::MAX);
        self.tick();
        if self.grant_pair(site, true, SwarmFlag::Messaging).0 != (true, false) {
            return true;
        }
        let Some(token) = self.consent_with(site, CHAT_MANIFEST) else {
            return true;
        };
        if !self.break_file() {
            return true;
        }
        let id = self.worker_op(
            ops::MANIFEST,
            &Self::decide_params(site, &token),
            ops::Caller::Shell,
        );
        self.pending_ops.push((id, Effect::Neither));
        self.collect_answers();
        self.mend();
        let (origin, _) = self.pending_journal();
        if origin != site || self.grant_pair(site, true, SwarmFlag::Messaging).0 != (true, false) {
            return true;
        }
        let revoke = serde_json::json!({ "store": "swarm", "key": site, "what": "messaging" });
        let revoked = self.loop_taken("approval.revoke", &revoke, &Context::chrome());
        let get = format!(r#"{{"op":"get","origin":{{"string":"{READ_SITE}"}}}}"#);
        self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
        self.collect_answers();
        let replayed = !self.journal_left();
        let before_report = self.grant_pair(site, true, SwarmFlag::Messaging);
        self.deliver(usize::MAX);
        self.tick();
        self.collect_answers();
        if revoked && replayed && self.quiet_faults() && self.refused_for().is_none() {
            self.note("template: a revoke before a replay");
            assert_eq!(
                before_report.0,
                (false, false),
                "{site}'s replay before the revoke's report gives back nothing the user took"
            );
            let (memory, file) = self.grant_pair(site, true, SwarmFlag::Messaging);
            assert_eq!(memory, (false, false), "{site}'s messaging off, in memory");
            assert_eq!(
                file.unwrap_or((false, false)),
                (false, false),
                "{site}'s messaging off, in the file"
            );
        }
        true
    }

    /// Template 35: another site's cleanup replays a journal at the
    /// journal's own position. Whether it ran (else it waits for a quiet
    /// turn).
    fn replay_at_own_position(&mut self, rng: &mut Rng) -> bool {
        let (a, b) = (CLEANUP_SITE, REPLAYED_SITE);
        let prune = rng.one_in(2);
        let cleanup_first = rng.one_in(2);
        self.publish();
        if !self.quiet(a) || !self.quiet(b) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: a journal replayed at its own position (prune {prune}, the cleanup first {cleanup_first})"
        ));
        let grant =
            |change: serde_json::Value| serde_json::json!({ "store": "swarm", "change": change });
        if prune {
            // B connected and given messaging, before A's cleanup.
            self.loop_plain(
                "approval.grant",
                &grant(serde_json::json!({ "op": "connect" })),
                &Self::page(b),
            );
            self.loop_plain(
                "approval.grant",
                &grant(serde_json::json!({ "op": "messaging" })),
                &Self::page(b),
            );
        }
        // A connected, its rule on; its rule-off's detach finds the
        // manifest store unread and waits for its retry.
        self.loop_plain(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &Self::page(a),
        );
        self.loop_plain(
            "approval.grant",
            &grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
            &Self::page(a),
        );
        self.deliver(usize::MAX);
        self.tick();
        if !self.engine.detaches.is_empty() {
            return true;
        }
        self.engine.shared_mut().manifests = ManifestStore::new();
        self.io.os_fails_next_reads = 2;
        let off = serde_json::json!({ "store": "swarm", "key": a, "what": { "flag": "publish" } });
        self.loop_plain("approval.revoke", &off, &Context::chrome());
        self.deliver(usize::MAX);
        let waiting = |world: &World| {
            world
                .engine
                .detaches
                .iter()
                .any(|detach| detach.site().as_str() == a)
        };
        // A read of a third site reads the store again (its stores ready
        // for the loop); A's cleanup still waits.
        let get = format!(r#"{{"op":"get","origin":{{"string":"{READ_SITE}"}}}}"#);
        self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
        self.collect_answers();
        if !waiting(self) || self.refused_for().is_some() {
            return true;
        }
        let expected = if prune {
            // B's messaging rule on and off by hand, after A's change.
            let rule = |on: bool| {
                if on {
                    (
                        "approval.grant",
                        grant(serde_json::json!({ "op": "flag", "flag": "messaging" })),
                        Self::page(b),
                    )
                } else {
                    (
                        "approval.revoke",
                        serde_json::json!({ "store": "swarm", "key": b, "what": { "flag": "messaging" } }),
                        Context::chrome(),
                    )
                }
            };
            for on in [true, false] {
                let (method, params, context) = rule(on);
                self.loop_plain(method, &params, &context);
            }
            self.deliver(usize::MAX);
            self.tick();
            // B's allow manages both rules; its check finds it gone; the
            // prune's journal left, its first write failing.
            let Some(token) = self.consent_with(b, PUBLISH_CHAT_MANIFEST) else {
                return true;
            };
            let id = self.worker_op(
                ops::MANIFEST,
                &Self::decide_params(b, &token),
                ops::Caller::Shell,
            );
            self.pending_ops.push((id, Effect::Neither));
            self.collect_answers();
            let params = format!(
                r#"{{"op":"check","key":{{"string":"{b}"}},"url":{{"string":"{b}/index.html"}},"eager":{{"boolean":true}}}}"#
            );
            let check = self.worker_op(ops::MANIFEST, &params, ops::Caller::Shell);
            self.checks.push((check, b));
            let missing = serde_json::json!({ "status": 404, "body_base64": "" });
            let Some(call) = self.fetches_out().last().copied() else {
                return true;
            };
            if !self.break_file() {
                return true;
            }
            let before = self.fetches_out();
            self.answer_fetch(call, &missing);
            if let Some(next) = self
                .fetches_out()
                .into_iter()
                .filter(|c| !before.contains(c))
                .max()
            {
                self.answer_fetch(next, &missing);
            }
            self.collect_answers();
            self.mend();
            let (origin, operations) = self.pending_journal();
            if origin != b
                || operations
                    != serde_json::json!([
                        { "projection": "autoApprove.publish", "enabled": false },
                        { "projection": "autoApprove.messaging", "enabled": false },
                    ])
            {
                return true;
            }
            false
        } else {
            // B connected by the loop after A's change; its allow
            // journaled, the rule's write failing.
            self.loop_plain(
                "approval.grant",
                &grant(serde_json::json!({ "op": "connect" })),
                &Self::page(b),
            );
            self.deliver(usize::MAX);
            let Some(token) = self.consent_with(b, MANIFEST) else {
                return true;
            };
            if !self.break_file() {
                return true;
            }
            let id = self.worker_op(
                ops::MANIFEST,
                &Self::decide_params(b, &token),
                ops::Caller::Shell,
            );
            self.pending_ops.push((id, Effect::Neither));
            self.collect_answers();
            self.mend();
            let (origin, operations) = self.pending_journal();
            if origin != b
                || operations
                    != serde_json::json!([{ "projection": "autoApprove.publish", "enabled": true }])
            {
                return true;
            }
            true
        };
        if !waiting(self) {
            return true;
        }
        // The first replay: A's cleanup, at its retry, or a read.
        if !cleanup_first {
            let get = format!(r#"{{"op":"get","origin":{{"string":"{READ_SITE}"}}}}"#);
            self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
            self.collect_answers();
        }
        for later in [60_000, 600_000] {
            self.now += later;
            self.tick();
            self.collect_answers();
        }
        let drained = self.engine.detaches.is_empty() && !self.journal_left();
        if self.quiet_faults() && self.refused_for().is_none() {
            assert!(drained, "{b}'s journal and A's cleanup drained");
            self.note(if prune {
                "template 35: a prune replayed at its position"
            } else {
                "template 35: an allow replayed at its position"
            });
            let (memory, file) = self.publish_pair(b);
            assert_eq!(memory, expected, "{b}'s publish rule, in memory");
            assert_eq!(
                file.unwrap_or(expected),
                expected,
                "{b}'s publish rule, in the file"
            );
            if prune {
                let (messaging, file) = self.grant_pair(b, true, SwarmFlag::Messaging);
                assert_eq!(
                    messaging,
                    (true, false),
                    "{b}'s messaging rule off, in memory"
                );
                assert_eq!(
                    file.unwrap_or((true, false)),
                    (true, false),
                    "{b}'s messaging rule off, in the file"
                );
                assert!(self.saved_record(b).is_null(), "{b}'s record gone");
            } else {
                assert_eq!(
                    self.saved_record(b)["managed"]["autoApprove.publish"],
                    serde_json::json!(["publish"]),
                    "{b}'s record manages the rule"
                );
            }
        }
        true
    }

    /// Template 36: a rule-off past the permission file's byte bound.
    /// Whether it ran (else it waits for a quiet turn).
    fn rule_off_at_byte_bound(&mut self, rng: &mut Rng) -> bool {
        use fc_approval::stores::MAX_FILE_BYTES;
        let (b, c) = (OFF_SITE, OTHER_OFF_SITE);
        let pending = rng.one_in(2);
        self.publish();
        if !self.quiet(b) || !self.quiet(c) || self.refused_for().is_some() {
            return false;
        }
        self.log.push(format!(
            "template: a rule-off past the byte bound (pending {pending})"
        ));
        if !self.allowed_from_page(b, MANIFEST) || !self.publish_pair(b).0 {
            return true;
        }
        let grant =
            |change: serde_json::Value| serde_json::json!({ "store": "swarm", "change": change });
        self.loop_plain(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &Self::page(c),
        );
        self.loop_plain(
            "approval.grant",
            &grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
            &Self::page(c),
        );
        self.deliver(usize::MAX);
        self.tick();
        if !self.publish_pair(c).0 || !self.engine.detaches.is_empty() {
            return true;
        }
        // The file padded to a byte below its bound, read again.
        let path = self.dir.path().join("swarm-permissions.json");
        let Ok(text) = std::fs::read_to_string(&path) else {
            return true;
        };
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let with_pad = |pad: usize| {
            let mut doc = doc.clone();
            doc[BYTE_PAD] = serde_json::json!({ "pad": "x".repeat(pad) });
            SwarmStore::load(doc.to_string().as_bytes()).unwrap()
        };
        let Ok(empty) = with_pad(0).text().map(|text| text.len()) else {
            return true;
        };
        std::fs::write(&path, with_pad(MAX_FILE_BYTES - 1 - empty).text().unwrap()).unwrap();
        self.reload();
        // The loop takes the last byte: C's rule off.
        let off = serde_json::json!({ "store": "swarm", "key": c, "what": { "flag": "publish" } });
        let c_off = self.loop_ok("approval.revoke", &off, &Context::chrome());
        self.deliver(usize::MAX);
        self.tick();
        // B's Ask each time: admitted, its off a byte past the bound as the
        // reference writes the file, written compact (or, `pending`, its
        // write failing, replayed by a read).
        if pending && !self.break_file() {
            return true;
        }
        let individual = format!(
            r#"{{"op":"use-individual","origin":{{"string":"{b}"}},"capability":{{"string":"publish"}}}}"#
        );
        let id = self.worker_op(ops::MANIFEST, &individual, ops::Caller::Shell);
        let answered = self.peek_answer(id).unwrap_or_default();
        self.pending_ops.push((id, Effect::Neither));
        self.collect_answers();
        if pending {
            self.mend();
            let get = format!(r#"{{"op":"get","origin":{{"string":"{READ_SITE}"}}}}"#);
            self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
            self.collect_answers();
        }
        self.tick();
        self.collect_answers();
        if c_off && self.quiet_faults() && self.refused_for().is_none() {
            if !pending {
                assert!(
                    !answered.contains("store_full"),
                    "{b}'s Ask each time admitted: {answered}"
                );
            }
            self.note(if pending {
                "template 36: a pending off replayed past the byte bound"
            } else {
                "template 36: an off written past the byte bound"
            });
            for site in [b, c] {
                let (memory, file) = self.publish_pair(site);
                assert!(!memory, "{site}'s rule off past the byte bound, in memory");
                assert!(
                    !file.unwrap_or(false),
                    "{site}'s rule off past the byte bound, in the file"
                );
            }
            assert!(!self.journal_left(), "nothing pending past the byte bound");
            // Within what the file holds: #704 writes a narrowing past the
            // bound into the room kept for narrowings (#701 wrote it
            // compact within the bound).
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                text.len() <= fc_approval::stores::MAX_HELD_SWARM_BYTES,
                "the file within its narrowings' room"
            );
            // Those exact bytes load as a store (the text and the room its
            // later narrowings take within the bound), the offs in them.
            let loaded = SwarmStore::load(text.as_bytes()).expect("the bytes on disk load");
            for site in [b, c] {
                assert!(
                    !loaded.flag(site, SwarmFlag::Publish),
                    "{site}'s off in the bytes that load"
                );
            }
        }
        // The padding taken out again.
        self.rewrite_permissions(|sites| {
            sites.remove(BYTE_PAD);
        });
        true
    }

    /// Whether no fault is pending, the stores read, and nothing of `site`
    /// is in flight: a template's own outcome can be required.
    fn quiet(&self, site: &str) -> bool {
        let io = &self.io;
        io.os_fails_next_reads == 0
            && io.fail_reads == 0
            && io.os_fails_next_backups == 0
            && io.os_fails_next_copies == 0
            && io.fail_next_saves == 0
            && io.fail_next_feeds == 0
            && !io.damaged
            && io.reread.is_none()
            && self.held.is_none()
            && self.broken.is_none()
            && !self.unpublished
            && self.holds.iter().all(|(_, held)| *held != site)
            && self.mailbox.is_empty()
            && self.engine.detaches.is_empty()
            && self.engine.ops.is_empty()
            && !self.journal_left()
            && self.engine.shared().stores_unread.ready().is_ok()
    }

    /// Whether the journal pending in the file turns any grant off: its
    /// replay, whenever it comes (a detach or an op that failed after
    /// saving it, dropped or answered), takes back what was given since,
    /// as the reference's replay does.
    /// Whether the journal pending in the file is `site`'s and turns
    /// `access` off (the twenty-second review: another site's journal
    /// suppresses nothing).
    fn journal_takes_access(&self, site: &str, access: Access) -> bool {
        let projection = match access {
            Access::Connection => "connection",
            Access::Publish => "autoApprove.publish",
            Access::Messaging => "messagingGrant",
            Access::Storage => "storageGrant",
            Access::FeedGrant => "feedGrant",
        };
        let takes = |pending: &serde_json::Value| {
            pending["origin"] == site
                && pending["operations"].as_array().is_some_and(|ops| {
                    ops.iter().any(|op| {
                        op["enabled"] == false
                            && (op["projection"] == projection
                                || (op["projection"] == "connection"
                                    && access != Access::FeedGrant))
                    })
                })
        };
        self.io
            .manifest_saves
            .last()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
            .is_some_and(|doc| takes(&doc["pending"]))
            || self.rollback_journal.as_ref().is_some_and(takes)
    }

    /// The accesses `site`'s journals written by op `op` turned off
    /// ([`World::save_owner`]): a connection takes the entry's rules and
    /// grants with it. Another op's journal, a detach's or a background
    /// save, isn't this one's (#752).
    fn journal_removals(&self, site: &str, op: u64) -> Vec<Access> {
        let mut removed = Vec::new();
        for (index, text) in self.io.manifest_saves.iter().enumerate() {
            if self.save_owner.get(&index) != Some(&op) {
                continue;
            }
            let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else {
                continue;
            };
            if doc["pending"]["origin"] != site {
                continue;
            }
            for op in doc["pending"]["operations"]
                .as_array()
                .into_iter()
                .flatten()
            {
                if op["enabled"] != false {
                    continue;
                }
                let accesses: &[Access] = match op["projection"].as_str() {
                    Some("connection") => Access::Connection.group(),
                    Some("autoApprove.publish") => &[Access::Publish],
                    Some("messagingGrant") => &[Access::Messaging],
                    Some("storageGrant") => &[Access::Storage],
                    Some("feedGrant") => &[Access::FeedGrant],
                    _ => &[],
                };
                removed.extend_from_slice(accesses);
            }
        }
        removed
    }

    /// Whether a journal is pending, in memory or in the file.
    fn journal_left(&self) -> bool {
        self.engine.shared().manifests.pending_journal()
            || self
                .io
                .manifest_saves
                .last()
                .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok())
                .is_some_and(|doc| doc.get("pending").is_some_and(|p| !p.is_null()))
    }

    /// D17's crash window: a change whose detach hadn't run, or whose
    /// report hadn't reached the worker, is lost with the thread, so its
    /// projection isn't held past the restart, either way.
    fn crash_window(&mut self) {
        self.expire_debt_markers();
        // A Disconnect answered `feed_revoke_owed` whose debt still isn't on
        // disk: its feed revoke, owed in memory only, is lost with the
        // process where the feed file still grants (design 0015, known
        // limits). Any other feed grant back on still fails.
        let feeds: serde_json::Value = self
            .io
            .feed_texts
            .last()
            .map(|text| serde_json::from_str(text).unwrap())
            .unwrap_or(serde_json::Value::Null);
        for site in std::mem::take(&mut self.unpersisted_debts) {
            if !debt_on_disk(self.dir.path(), site)
                && feeds["origins"][site]["feedGranted"] == true
                && self.off.remove(&(site, Access::FeedGrant))
            {
                self.note("an unpersisted debt's feed revoke lost at the restart");
            }
        }
        // The files as a restart reads them (the twenty-first review): a
        // removal on disk whose record lets it go stays off across the
        // restart; one the file still holds (unpersisted) or whose record
        // still manages it (its ownership update lost with the detach) may
        // come back.
        let readable = self.held.is_none() && self.broken.is_none();
        let file = readable.then(|| self.on_file());
        let feeds_file: serde_json::Value = self
            .io
            .feed_texts
            .last()
            .map(|text| serde_json::from_str(text).unwrap())
            .unwrap_or(serde_json::Value::Null);
        let on_disk = |world: &World, site: &str, access: Access| -> bool {
            if access == Access::FeedGrant {
                return debt_on_disk(world.dir.path(), site)
                    || (!feeds_file.is_null()
                        && feeds_file["origins"][site]["feedGranted"] != true);
            }
            file.as_ref().is_some_and(|file| {
                let view = file.view::<SwarmStore>(0);
                !match access {
                    Access::Connection => view.entry(site).is_some(),
                    Access::Publish => view.flag(site, SwarmFlag::Publish),
                    Access::Messaging => view.has_messaging(site),
                    Access::Storage => view.has_storage(site),
                    Access::FeedGrant => unreachable!(),
                }
            })
        };
        let mut lost: Vec<(String, Projection, bool)> = self
            .engine
            .detaches
            .iter()
            .map(|detach| {
                (
                    detach.site().as_str().to_owned(),
                    detach.projection(),
                    detach.narrowed(),
                )
            })
            .collect();
        for mail in &self.mailbox {
            if let Mail::Change(change) = mail {
                lost.push((change.key.clone(), change.projection, change.narrowed));
            }
        }
        for (key, projection, narrowed) in lost {
            let (Some(site), Some(access)) = (
                SITES.iter().copied().find(|site| *site == key),
                Access::of(projection),
            ) else {
                continue;
            };
            if narrowed {
                for taken in access.group() {
                    if !on_disk(self, site, *taken) {
                        self.off.remove(&(site, *taken));
                    } else {
                        self.note("a removal on disk kept off across the restart");
                    }
                }
            } else {
                self.ungive(site, access);
            }
        }
    }

    fn restart(&mut self, rng: &mut Rng) {
        // The feed file reads only after some tries, a time in four; the
        // stores are pending until the thread's first load, a time in
        // three.
        let feeds_unread = rng
            .one_in(4)
            .then(|| u32::try_from(rng.below(3)).unwrap_or(0));
        let publish = !rng.one_in(3);
        self.restart_with(feeds_unread, publish);
    }

    /// A restart whose stores read at once: a template's own.
    fn reload(&mut self) {
        self.log.push("reload".to_owned());
        self.restart_with(None, true);
    }

    /// The permission file rewritten as `edit` makes its sites (a file
    /// mended by hand), then read again at a [`World::reload`].
    fn rewrite_permissions(
        &mut self,
        edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) {
        let path = self.dir.path().join("swarm-permissions.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|_| "{}".to_owned());
        let mut doc: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({}));
        if let Some(sites) = doc.as_object_mut() {
            edit(sites);
        }
        let store = SwarmStore::load(doc.to_string().as_bytes()).unwrap();
        std::fs::write(&path, store.text().unwrap()).unwrap();
        self.reload();
    }

    fn restart_with(&mut self, feeds_unread: Option<u32>, publish: bool) {
        self.restart_connecting(feeds_unread, publish, None);
    }

    /// [`World::restart_with`], `connect` (a site) connected by the loop
    /// after the stores publish and before the journal they found is
    /// registered.
    fn restart_connecting(
        &mut self,
        feeds_unread: Option<u32>,
        publish: bool,
        connect: Option<&'static str>,
    ) {
        self.crash_window();
        self.mailbox.clear();
        let mut approvals = Approvals::new();
        approvals.configure_grants(
            self.dir.path().to_path_buf(),
            vec![StoreKind::Swarm],
            self.clocks().wall_ms,
        );
        approvals.configure_feed_owner();
        self.approvals = approvals;
        self.io.sent.clear();
        self.io.answers.clear();
        // The ops out are gone with the thread, and their notices: main
        // reads the grants afresh at a restart. What they did before it is
        // in their journals (or, for a feed revoke, the feed file): the
        // losses waiting on them are judged by that.
        self.lost_with_the_thread();
        self.checks.clear();
        self.tokens.clear();
        self.pending_ops.clear();
        self.deferred_survivors.clear();
        self.op_faults.clear();
        self.feed_record_at.clear();
        self.writes.lock().unwrap().clear();
        self.io.changed.clear();
        self.wrote.clear();
        self.unattributed = 0;
        self.told.clear();
        self.collapsed.clear();
        if feeds_unread.is_some() {
            self.log.push("feed file unread".to_owned());
        }
        let clocks = self.clocks();
        // The thread's transaction in progress is gone with it.
        self.io.write_faults.lock().unwrap().transaction = None;
        self.engine = Self::engine(
            &mut self.approvals,
            &mut self.io,
            &self.writes,
            feeds_unread,
            publish,
            connect.map(|site| (site, clocks)),
        );
        self.unpublished = !publish;
    }

    /// The invariants after a step.
    #[expect(
        clippy::print_stderr,
        reason = "the trace a sweep asks for in its environment"
    )]
    fn check(&mut self, before: &BTreeMap<&'static str, String>) {
        self.expire_debt_markers();
        if std::env::var_os("FREEDOM_SWARM_STATE_TRACE").is_some() {
            eprintln!(
                "TRACE {:?} told {:?} wrote {:?} collapsed {:?} changed {:?} off {:?} on {:?} detaches {:?} pending {} mail {} feeds read {} file journal {} damaged {} backup journal {}",
                self.log.last(),
                self.io.changed,
                self.writes.lock().unwrap(),
                self.engine.collapsed,
                SITES
                    .iter()
                    .filter(|site| before[*site] != snapshot(&self.engine.shared().grants)[*site])
                    .collect::<Vec<_>>(),
                self.off,
                self.on,
                self.engine
                    .detaches
                    .iter()
                    .map(|d| format!(
                        "{}:{:?}{}",
                        &d.site().as_str()[6..7],
                        d.projection(),
                        if d.narrowed() { "-" } else { "+" }
                    ))
                    .collect::<Vec<_>>(),
                self.engine.shared().manifests.pending_journal(),
                self.mailbox.len(),
                self.io.reread.is_none(),
                self.journal_left(),
                self.io.damaged,
                self.io
                    .backup
                    .as_deref()
                    .is_some_and(|b| b.contains("\"pending\"")),
            );
        }
        // As a store op reads the feed store: what the owed revokes withhold
        // withheld first (`Shared::sync`), so the keeper's own view is
        // checked, not `owes`, which an unknown or stale debt also answers
        // (#752, item 6).
        self.engine.shared_mut().sync();
        let shared = self.engine.shared();
        // Revoke and grant: what a user took away stays off, what a user
        // gave stays on, in memory and in the files. The permission file as
        // a restart reads it, where it reads: a held one isn't read (its
        // load would wait out the read's retries).
        let readable = self.held.is_none() && self.broken.is_none();
        // The permission file behind memory: a narrowing whose write failed
        // (a take-back the thread made again, the file a directory then),
        // and no write since. What it took away is off in memory; the file
        // catches up at the settlement, before the next manifest save or
        // detach writes (D17), or is lost with the thread at a restart.
        let behind = shared
            .grants_writer
            .as_deref()
            .is_some_and(|writer| writer.behind());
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
        // While the feed file is unread, an empty store stands in for it.
        let feeds_read = self.io.reread.is_none();
        let held = |site: &str, access: Access| -> (bool, bool) {
            let memory = shared.grants.lock().unwrap();
            let on_disk = file.view::<SwarmStore>(0);
            match access {
                Access::Connection => (memory.entry(site).is_some(), on_disk.entry(site).is_some()),
                Access::Publish => (
                    memory.flag(site, SwarmFlag::Publish),
                    on_disk.flag(site, SwarmFlag::Publish),
                ),
                Access::Messaging => (memory.has_messaging(site), on_disk.has_messaging(site)),
                Access::Storage => (memory.has_storage(site), on_disk.has_storage(site)),
                // The keeper's view after the sync above.
                Access::FeedGrant => (
                    shared.keeper.store().has_feed_grant(&JsString::from(site)),
                    feeds_file["origins"][site]["feedGranted"] == true,
                ),
            }
        };
        for (site, access) in &self.off {
            let (in_memory, in_file) = held(site, *access);
            if *access != Access::FeedGrant || feeds_read {
                assert!(!in_memory, "{site}'s {access:?} back on in memory");
            }
            // A feed revoke owed (#704's durable debt): its record on disk,
            // the site's access withheld, the feed file written on the
            // debt's schedule (as #704's explorer holds it). Not an unknown
            // debts directory, a stale paid marker or a debt whose own
            // write failed: none of those is the site's debt on disk.
            // Or a live debt of the site in memory, its record's write failed
            // (`feed_revoke_owed`): withheld, the feed file written on the
            // debt's schedule, not at once. An unknown or stale debt defers
            // nothing (#752, item 6).
            let live = shared
                .owed
                .owed()
                .iter()
                .any(|debt| debt.site.as_deref() == Some(*site));
            let owed =
                *access == Access::FeedGrant && (debt_on_disk(self.dir.path(), site) || live);
            if (*access == Access::FeedGrant && !owed)
                || (*access != Access::FeedGrant && readable && !behind)
            {
                assert!(!in_file, "{site}'s {access:?} back on in its file");
            }
        }
        for (site, access) in &self.on {
            let (in_memory, in_file) = held(site, *access);
            if *access != Access::FeedGrant || feeds_read {
                assert!(in_memory, "{site}'s {access:?}, given, gone from memory");
            }
            if readable || *access == Access::FeedGrant {
                assert!(in_file, "{site}'s {access:?}, given, gone from its file");
            }
        }
        // Status: the flags follow the stores' last reads.
        let status = &shared.stores_unread;
        assert_eq!(status.pending(), self.unpublished, "the status's pending");
        if !self.unpublished {
            assert_eq!(
                status.feeds(),
                self.io.reread.is_some(),
                "the feed store's status, its file's read"
            );
            assert_eq!(
                status.manifests(),
                self.io.last_manifest_read_failed,
                "the manifest store's status, its file's last read"
            );
        }
        // Notifications: the worker's notices against its writes, by site.
        let writes: Vec<Option<&'static str>> = std::mem::take(&mut *self.writes.lock().unwrap());
        let notices = std::mem::take(&mut self.io.changed);
        let collapsed = std::mem::take(&mut self.engine.collapsed);
        for write in writes {
            match write {
                Some(site) => *self.wrote.entry(site).or_default() += 1,
                None => self.unattributed += 1,
            }
        }
        for key in notices {
            *self.told.entry(key).or_default() += 1;
        }
        for key in collapsed {
            *self.collapsed.entry(key.as_str().to_owned()).or_default() += 1;
        }
        let told = |site: &str| {
            self.told.get(site).copied().unwrap_or(0)
                + self.collapsed.get(site).copied().unwrap_or(0)
        };
        for (key, _) in self.told.iter().chain(self.collapsed.iter()) {
            let wrote = SITES
                .iter()
                .find(|site| *site == key)
                .and_then(|site| self.wrote.get(site))
                .copied()
                .unwrap_or(0);
            assert!(
                told(key) <= wrote + self.unattributed,
                "{key} told {} times for {wrote} writes ({} changing no entry)",
                told(key),
                self.unattributed
            );
        }
        if self.engine.ops.is_empty() {
            for site in SITES {
                let wrote = self.wrote.get(site).copied().unwrap_or(0);
                assert!(
                    told(site) >= wrote,
                    "{site} written {wrote} times, told {} with no op out",
                    told(site)
                );
            }
            // Every site's notices, a template's other sites' included
            // (their writes counted with those that change no tracked entry).
            let all_told: usize =
                self.told.values().sum::<usize>() + self.collapsed.values().sum::<usize>();
            let all_wrote: usize = self.wrote.values().sum::<usize>() + self.unattributed;
            assert_eq!(all_told, all_wrote, "notices against writes, no op out");
        }
    }

    /// The end of a seed: the faults gone, the holds released, the reports
    /// delivered, every fetch answered absent and every answer
    /// acknowledged, time moved past each retry, until nothing is left. The
    /// queue, the journal and the ops must drain, the invariants hold with
    /// no op out, and a fresh change of each kind go through.
    fn recover(&mut self) {
        self.log.push("recovery".to_owned());
        let io = &mut self.io;
        io.os_fails_next_reads = 0;
        io.fail_reads = 0;
        io.os_fails_next_backups = 0;
        io.os_fails_next_copies = 0;
        io.fail_next_saves = 0;
        io.fail_next_feeds = 0;
        io.fail_saves_from = None;
        io.reread_fails = 0;
        // A damaged manifest file stays so until a save rewrites it, and
        // none can while neither it nor its backup reads as a store: its
        // narrowings' detaches wait, their take-backs made (as on main). The
        // user replaces it, here with an empty store.
        if io.damaged {
            io.damaged = false;
            io.manifest_saves
                .push(r#"{"version":1,"records":{}}"#.to_owned());
            self.log.push("damaged file replaced".to_owned());
        }
        self.held = None;
        self.mend();
        self.publish();
        // Each hold's end is an event the thread drives at once, as step
        // 13's: what it made is answered before any later deadline.
        for (hold, _) in std::mem::take(&mut self.holds) {
            self.engine_call(&[], |engine, io| engine.release_hold(io, hold));
            self.tick();
        }
        self.collect_answers();
        let absent = serde_json::json!({ "status": 404, "body_base64": "" });
        for _ in 0..40 {
            self.deliver(usize::MAX);
            // What the loop's refusal would ask: the unread stores read.
            let now = self.now;
            self.engine_call(&[], |engine, io| engine.reread_stores(io, now))
                .unwrap();
            // Every fetch answered, the next files' too, before time moves
            // on (a fetch past its bound is unresolved, not absent).
            for _ in 0..8 {
                let out = self.fetches_out();
                if out.is_empty() {
                    break;
                }
                for call in out {
                    self.answer_fetch(call, &absent);
                }
                self.collect_answers();
            }
            self.now = self.now.saturating_add(61_000);
            self.io.wall_later = self.io.wall_later.saturating_add(61_000);
            self.tick();
            // A turn owed at once is taken at once, as the thread takes
            // it; one owed again and again never lets the thread wait.
            let mut owed = 0;
            while self.engine.next_due() == Some(0) {
                owed += 1;
                assert!(owed < 64, "a turn owed at once, again and again");
                self.tick();
            }
            self.collect_answers();
            // A journal left with nothing queued replays at the store's
            // next use, as the reference's does: a read of a record.
            if self.engine.ops.is_empty()
                && self.engine.detaches.is_empty()
                && self.engine.shared().manifests.pending_journal()
            {
                let get = format!(r#"{{"op":"get","origin":{{"string":"{}"}}}}"#, SITES[0]);
                self.worker_op(ops::MANIFEST, &get, ops::Caller::Shell);
                self.collect_answers();
            }
            if self.drained() {
                break;
            }
        }
        assert!(self.mailbox.is_empty(), "reports left");
        assert!(self.fetches_out().is_empty(), "fetches left");
        assert!(
            self.engine.detaches.is_empty(),
            "detaches left: {:?}",
            self.engine.detaches
        );
        assert!(
            !self.engine.shared().manifests.pending_journal(),
            "a journal left"
        );
        assert!(self.engine.ops.is_empty(), "ops left");
        assert_ne!(self.engine.next_due(), Some(0), "a turn owed at once");
        assert!(!self.journal_left(), "a journal left in the file");
        self.settle_given();
        assert!(self.awaiting.is_empty(), "grants awaiting their detach");
        let before = snapshot(&self.engine.shared().grants);
        self.check(&before);
        // After a drain with no fault, every feed revoke is on disk itself
        // and its debt paid (#704's durable debts).
        let feeds_file: serde_json::Value = self
            .io
            .feed_texts
            .last()
            .map(|text| serde_json::from_str(text).unwrap())
            .unwrap_or(serde_json::Value::Null);
        for (site, access) in &self.off {
            if *access == Access::FeedGrant {
                assert!(
                    feeds_file["origins"][*site]["feedGranted"] != true,
                    "{site}'s feed revoke on disk after the drain"
                );
                assert!(
                    !debt_on_disk(self.dir.path(), site),
                    "{site}'s debt paid after the drain"
                );
            }
        }
        // A fresh change of each kind goes through: the loop's, then the
        // worker's.
        let mut rng = Rng::new(1);
        self.log.push("fresh changes".to_owned());
        let site = SITES[0];
        let params =
            serde_json::json!({ "store": "swarm", "key": site, "what": { "flag": "publish" } });
        let reply = self.loop_change(
            &mut rng,
            site,
            "approval.revoke",
            &params,
            &Context::chrome(),
        );
        assert!(reply.is_ok(), "a fresh revoke refused: {reply:?}");
        if reply.is_ok_and(|reply| reply["revoked"] == true) {
            self.took_away(site, Access::Publish);
        }
        self.deliver(usize::MAX);
        let revoke = format!(
            r#"{{"op":"revoke-feed-access","origin":{{"string":"{}"}}}}"#,
            SITES[1]
        );
        let id = self.worker_op(ops::IDENTITIES, &revoke, ops::Caller::Chrome);
        let answer = self
            .io
            .answers
            .iter()
            .find(|(answered, _)| *answered == id)
            .map(|(_, answer)| answer.clone());
        assert!(
            matches!(&answer, Some(Answer::Result(text)) if text == r#"{"result_typed":{"boolean":true}}"#),
            "a fresh feed revoke: {answer:?}"
        );
        self.pending_ops
            .push((id, Effect::Takes(SITES[1], vec![Access::FeedGrant])));
        self.collect_answers();
        self.now = self.now.saturating_add(61_000);
        self.tick();
        self.collect_answers();
        assert!(
            self.engine.detaches.is_empty(),
            "the fresh revoke's detach left"
        );
        self.settle_given();
        let before = snapshot(&self.engine.shared().grants);
        self.check(&before);
    }

    /// Whether nothing is left to drain.
    fn drained(&self) -> bool {
        self.mailbox.is_empty()
            && self.fetches_out().is_empty()
            && self.engine.detaches.is_empty()
            && self.engine.ops.is_empty()
            && !self.engine.shared().manifests.pending_journal()
            && self.engine.shared().stores_unread.ready().is_ok()
    }
}

/// One seed's run: its steps, each checked, then its recovery; what it
/// reached. Consent tokens are distinct, as the OS's random bytes make
/// them.
fn run(seed: u64, steps: usize) -> BTreeMap<&'static str, usize> {
    run_with(seed, steps, true)
}

/// [`run`], the random bytes `distinct` or each the same.
fn run_with(seed: u64, steps: usize, distinct: bool) -> BTreeMap<&'static str, usize> {
    let mut rng = Rng::new(seed);
    let mut world = World::new(distinct);
    // Template 38's order, per world: half the seeds replay its journal in
    // the process, half restart with it standing.
    world.replay_in_process = seed.is_multiple_of(2);
    let fail = |world: &World, at: String, panic: Box<dyn std::any::Any + Send>| -> ! {
        let message = panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default();
        panic!(
            "seed {seed} failed at {at}: {message}\nsteps:\n{}",
            world.log.join("\n")
        );
    };
    for step in 0..steps {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            world.step(&mut rng);
        }));
        if let Err(panic) = outcome {
            fail(&world, format!("step {step}"), panic);
        }
    }
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| world.recover()));
    if let Err(panic) = outcome {
        fail(&world, "its recovery".to_owned(), panic);
    }
    world.stats
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Seeds that found a failure, kept: each with the steps it took. A change
/// of the steps or their weights replays other sequences under the same
/// seeds, so each engine case a seed found is also a focused test (named
/// beside it), which keeps it whatever the steps become.
const PINNED: &[(u64, usize)] = &[
    // The engine's: a narrowing queued behind its site's own check wasn't
    // held, so another site's detach replayed the site's allow journal and
    // gave the connection back
    // (`a_journal_is_held_for_a_narrowing_waiting_behind_its_sites_op`).
    (57, 60),
    // The engine's: a narrowing's retry replayed its site's allow journal
    // and took back only its own rule, its settlement then failing; the
    // user's disconnect queued behind it waited, the connection given
    // back in memory meanwhile
    // (`a_replay_takes_back_the_sites_later_narrowings_too`).
    (1073, 60),
    // The engine's: an allow that waited behind an earlier detach of its
    // site ran after the user's disconnect, which came after it, and
    // connected the site again while the disconnect's detach waited for an
    // older check whose fetch was out
    // (`an_older_decide_running_after_a_disconnect_leaves_it_off`).
    (19540, 60),
    // The engine's: a replay the worker ran before a disconnect's report
    // came connected the site again, and the report's detach waited
    // (`a_narrowing_is_made_again_as_its_report_comes`).
    (8595, 60),
    // The engine's: a later rule-off folded into the site's earlier
    // detach, which ran before an allow that came between them; the allow
    // then gave the rule back
    // (`a_later_change_isnt_folded_past_an_op_that_came_between`).
    (1668, 60),
    // The oracle's: a failed narrowing write the test's own writer called
    // unchanged (it uses the thread's writer now); a restart's reread of
    // the permission file counted as notices owed; a refused feed change
    // whose settlement of an earlier journal (one only in the file, as the
    // store wasn't loaded) rewrote the feed file before the refusal.
    (22, 60),
    (277, 60),
    (918, 60),
    // The oracle's, on #704: an op leaves what the user turned on after it
    // came, as the ledger numbers it (a manifest Disconnect answered after
    // the user's feed grant, a rule or grant given), not only a later
    // connect (918).
    (147, 60),
    (5080, 60),
    (8909, 60),
];

/// Seeds run with every consent's token the same, each with its steps.
const PINNED_SAME_TOKENS: &[(u64, usize)] = &[
    // The engine's: two checks' consents with the same token (the fake's
    // random bytes, then always the same), and a decide under one site's
    // key decided the other's consent, the store taking the first with that
    // token, so the other site was connected out of its turn
    // (`a_decide_whose_key_isnt_its_tokens_site_is_refused`). It also runs
    // with distinct tokens, as every seed does.
    (4785, 60),
];

/// #752, fault attribution: an op's admission snapshots the same total its
/// loss is judged against. A charge to the site before it (its detach met
/// a failed write) explains no loss after it; one after it does.
#[test]
fn a_past_charge_explains_no_later_loss() {
    let mut world = World::new(true);
    let site = SITES[0];
    world.charged.insert(site, 1);
    let faults = world.fault_snapshot()[&site];
    let admitted = world.action_seq;
    assert!(
        !world.loss_explained(site, Access::FeedGrant, admitted, faults),
        "a charge before the op explains nothing after it"
    );
    *world.charged.entry(site).or_default() += 1;
    assert!(world.loss_explained(site, Access::FeedGrant, admitted, faults));
}

/// #752, fault scope: a failure is charged to the detach attempt that met
/// it. A's narrowing taken back while the permission file can't be
/// written: its detach waits for the thread's settlement. A write that
/// fails in a call that doesn't attempt it (B's, unrelated) isn't charged to
/// A; the settlement's own retry, failing again, is.
#[test]
fn a_failure_is_charged_only_to_the_attempt_that_met_it() {
    let a = SITES[0];
    let mut world = World::new(true);
    assert!(world.allowed_with_commits(a, 0), "{a} allowed");
    assert!(world.break_file(), "the permission file broken");
    let off = serde_json::json!({ "store": "swarm", "key": a, "what": { "flag": "publish" } });
    world.loop_ok("approval.revoke", &off, &Context::chrome());
    world.deliver(usize::MAX);
    assert!(
        world.engine.detaches.iter().any(|detach| detach.settling),
        "{a}'s detach waits for the settlement"
    );
    let waiting = world.faults_now(a);
    // Unrelated: a write that fails outside any transaction, in a call
    // that attempts no detach.
    world.engine_call(&[], |_, io| {
        let mut faults = io.write_faults.lock().unwrap();
        faults.transaction = None;
        faults.met(None);
    });
    assert_eq!(
        world.faults_now(a),
        waiting,
        "not charged to a detach waiting for its retry"
    );
    // The settlement's retry at its time, the file still broken.
    let due = world.engine.settle_due.map(|(at, _)| at).unwrap();
    world.now = world.now.max(due);
    world.tick();
    assert!(
        world.faults_now(a) > waiting,
        "charged to the attempt that met it"
    );
}

/// #752, journal writers, Codex's sequence: a background cleanup journals
/// a site's rule off and commits in a call no op answers; the user gives
/// the rule back; a check of the site, admitted after, answers `storage` in
/// a later call. The cleanup's journal isn't the check's, so it explains no
/// loss of the rule given back. A check's own journal, saved before its
/// answer in its call, is its own; of two checks out at once, only the one
/// whose answer followed the journal claims it.
#[test]
fn a_check_claims_only_the_journals_it_wrote() {
    let site = SITES[0];
    let mut world = World::new(true);
    let journal = format!(
        r#"{{"version":1,"records":{{}},"pending":{{"origin":"{site}","record":null,"operations":[{{"projection":"autoApprove.publish","enabled":false}}]}}}}"#
    );
    let commit = r#"{"version":1,"records":{}}"#.to_owned();
    let saved = |io: &mut Fake, text: &str| {
        io.save_answered
            .insert(io.manifest_saves.len(), io.answer_log.len());
        io.manifest_saves.push(text.to_owned());
    };
    // The cleanup, no op answering.
    world.engine_call(&[], |_, io| {
        saved(io, &journal);
        saved(io, &commit);
    });
    // The user gives the rule back.
    world.action_seq += 1;
    let widened = world.action_seq;
    world
        .widened_at
        .insert((site.to_owned(), Access::Publish), widened);
    let faults = world.faults_now(site);
    // A check of the site admitted after, answering `storage` later.
    let check = 9101;
    world
        .op_admitted_saves
        .insert(check, world.io.manifest_saves.len());
    world.action_seq += 1;
    let admitted = world.action_seq;
    world.engine_call(&[], |_, io| io.answer_log.push(check));
    assert!(
        world.journal_removals(site, check).is_empty(),
        "the cleanup's journal isn't the check's"
    );
    world.record_removals(site, check, admitted);
    assert!(
        !world.loss_explained(site, Access::Publish, widened, faults),
        "the rule given back isn't excused"
    );
    // A check's own journal, then its answer, in its call.
    let (older, newer) = (9102, 9103);
    for op in [older, newer] {
        world
            .op_admitted_saves
            .insert(op, world.io.manifest_saves.len());
    }
    world.engine_call(&[], |_, io| {
        saved(io, &journal);
        io.answer_log.push(older);
        io.answer_log.push(newer);
    });
    assert_eq!(world.journal_removals(site, older), vec![Access::Publish]);
    assert!(
        world.journal_removals(site, newer).is_empty(),
        "not the newer's"
    );
}

/// #752, the restart exception: a marker for an unpersisted debt expires
/// with its debt (paid, or superseded by a grant), so a feed off standing at
/// a later restart, the feed file granting and no debt on disk, isn't
/// dropped by it.
#[test]
fn a_spent_debts_marker_drops_no_later_off() {
    let site = SITES[0];
    let mut world = World::new(true);
    // Paid: no live debt names the site.
    world.unpersisted_debts.insert(site);
    world.off.insert((site, Access::FeedGrant));
    world.crash_window();
    assert!(
        world.off.contains(&(site, Access::FeedGrant)),
        "a paid debt's marker drops no later off"
    );
    // Superseded by a grant.
    world.unpersisted_debts.insert(site);
    world.regranted(site, Access::FeedGrant);
    assert!(
        world.unpersisted_debts.is_empty(),
        "a grant supersedes the debt"
    );
}

/// Oracle 4 (the twenty-second review of #701): a loop connect made after
/// the stores publish and before the thread registers the journal it found
/// (`manifests_read`, as `swarm/thread.rs` orders them) stands through that
/// journal's replay. A journal read at load grants nothing and leaves the
/// loop's connects (D17).
#[test]
fn a_connect_before_an_inherited_journal_is_registered_stands() {
    let site = SITES[0];
    let mut world = World::new(true);
    assert!(world.allowed_with_commits(site, 0), "{site} allowed");
    // The chrome's Disconnect through the manifest store, its commit
    // failing: its journal (the feed grant and the connection off) stands.
    world.io.fail_commits = 1;
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{site}"}}}}"#);
    world.worker_op(ops::MANIFEST, &disconnect, ops::Caller::Chrome);
    world.io.fail_commits = 0;
    world.collect_answers();
    let (origin, operations) = world.pending_journal();
    assert_eq!(origin, site, "its journal stands");
    assert!(
        operations.as_array().is_some_and(|ops| ops
            .iter()
            .any(|op| op["projection"] == "connection" && op["enabled"] == false)),
        "its journal takes the connection: {operations}"
    );
    // The app restarts, and the page connects before the journal is
    // registered.
    world.restart_connecting(None, true, Some(site));
    assert!(
        world.holds_now(site, Access::Connection),
        "{site} connected before its journal is registered"
    );
    // The journal replays at the next read.
    world.read_another();
    world.deliver(usize::MAX);
    world.collect_answers();
    assert!(!world.journal_left(), "the journal replayed");
    assert!(
        world.holds_now(site, Access::Connection),
        "{site}'s connect stands in memory"
    );
    assert!(
        world.on_file().view::<SwarmStore>(0).entry(site).is_some(),
        "{site}'s connect stands in its file"
    );
}

/// Template 38's two orders, each on fresh worlds of its own (the
/// twenty-first review of #701): its journal replayed in the process, the
/// pair checked right after the read; and its journal standing at the
/// restart. Each order reaches its journal standing after the failed
/// retries, and holds.
#[test]
fn template_38_runs_both_orders_on_fresh_worlds() {
    for in_process in [false, true] {
        let mut reached = 0;
        for seed in 0..40 {
            let mut world = World::new(true);
            world.replay_in_process = in_process;
            world.t38_failing_commits = 3;
            let mut rng = Rng::new(seed);
            world.change_while_a_journal_stands(&mut rng);
            reached += world.t38_journal;
        }
        assert!(
            reached >= 5,
            "in process {in_process}: its journal standing {reached} times"
        );
    }
}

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
