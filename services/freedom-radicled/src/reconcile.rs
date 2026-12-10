//! `rad.reconcile` (design 0008, "Reconciliation"): heartwood's procedure
//! (`radicle::storage::git::reconcile::driver::run`, heartwood item 13),
//! run before the node, with the home's gate held, and the dirty marker
//! around it.
//!
//! **In order:**
//! 1. **The marker** ([`marker`]) is read: whether it was present selects
//!    the full repair, and the identities it names are the namespaces
//!    checked in every repository. A marker that doesn't read is
//!    `recovery_failed`, with nothing touched. So is the record of the
//!    repositories clones cut off left (`node/dirty-repositories`), which a
//!    clean stop writes in the marker's place ([`crate::node`]).
//! 2. **It is written durably** before anything changes, naming the running
//!    identity too, so that every mutation of this run happens while it is
//!    present. A throwaway key isn't named: it owns no namespace and signs
//!    nothing (0008, "Profiles without a vault"), so a check of it would
//!    find nothing.
//! 3. **The repair runs** on the storage (`storage/`), with its progress in
//!    `cobs/cache.db` and the quarantine record in `node/reconcile.db`.
//!    Only the running identity's key signs, and only its own namespace; a
//!    throwaway key signs nothing. No unit starts after the cutoff, 240 s
//!    from admission ([`CUTOFF`]), and none after `rad.shutdown`.
//!
//!    **With no marker but that record** (0008, "Reconciliation": "a clone
//!    cut off"), the run is a clean start's, then the repair of each
//!    repository the record names, as a dirty start repairs each: the
//!    namespaces named in step 2, then its COB cache, skipping one that
//!    isn't in storage (its clone never landed) or is quarantined. No other
//!    repository is reconciled. The reply's `was_dirty` is `false`; its
//!    counts include these repairs. The marker written in step 2 stays
//!    until the run is done, so a run cut off here leaves a dirty start.
//! 4. **Its ending:**
//!    - **done:** the record is removed, and the marker rewritten durably
//!      to name only the running identity, and the reply gives the counts
//!      and the first quarantined repositories;
//!    - **the cutoff:** `deadline`, with the marker and the progress kept,
//!      for a retry in a new process to continue;
//!    - **`rad.shutdown`:** `stopped`, with the same kept;
//!    - **a failure outside any one repository:** `recovery_failed`, its
//!      message naming the step, and nothing deleted.
//!
//! **A COB history heartwood's own load leaves out** (a change whose
//! signature doesn't verify, or whose actions don't apply) is left out of
//! the cache as heartwood leaves it out, not quarantined. Each is logged
//! ([`log_left_out`]), and the reply counts them (`repaired.left_out`).
//!
//! **Messages and logs** carry counts, repository IDs, COB and change IDs
//! and the kind of an I/O error, never a path, nor a COB's error text,
//! which may name a ref.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_service::log;
use radicle::git::UserInfo;
use radicle::prelude::{NodeId, RepoId};
use radicle::storage::git::Storage;
use radicle::storage::git::reconcile::cache::LeftOut;
use radicle::storage::git::reconcile::driver::{
    self, Context, Ending, Progress, Repair, Report, Stop, Watch,
};
use radicle::storage::git::reconcile::quarantine::{self, Quarantine, Record};
use radicle::storage::git::reconcile::state::State;
use serde_json::{Value, json};

use crate::marker::{self, Names};

/// No unit starts after this, from `rad.reconcile`'s admission: it leaves
/// the unit already running and a cut off batch's commit, 30 s each, before
/// the reply's 300 s (0008, "The deadline").
pub const CUTOFF: Duration = Duration::from_secs(240);

/// The alias the storage is opened with. Reconciliation makes no
/// repository and no commit, so it names no one.
const ALIAS: &str = "freedom-radicled";

/// What a run needs.
pub struct Run<'a> {
    /// The Radicle home: its gate is held.
    pub home: &'a Path,
    /// The running identity.
    pub own: NodeId,
    /// Its key, unless it is a throwaway one.
    pub signer: Option<&'a radicle::crypto::SigningKey>,
    /// When `rad.reconcile` was admitted.
    pub admitted: Instant,
    /// How long after admission units may start.
    pub cutoff: Duration,
    /// Set by `rad.shutdown`.
    pub cancel: Arc<AtomicBool>,
}

/// How a run ended, short of a failure.
#[derive(Debug)]
pub enum Outcome {
    /// Every repair is done, or its repository quarantined: the reply, the
    /// repositories whose own namespace was re-signed, to be announced once
    /// the node runs, and how many repositories the record holds
    /// (`rad.stats`).
    Done {
        reply: Value,
        resigned: Vec<RepoId>,
        quarantined: usize,
    },
    /// The cutoff passed: `deadline`.
    Deadline(ErrorBody),
    /// `rad.shutdown` came: `stopped`.
    Cancelled(ErrorBody),
}

/// A failure outside any one repository: `recovery_failed`.
#[derive(Debug)]
pub struct Failure(pub ErrorBody);

fn failed(step: &str, what: impl std::fmt::Display) -> Failure {
    Failure(ErrorBody::new(
        ErrorCode::RecoveryFailed,
        format!("{step}: {what}"),
    ))
}

/// The home's paths, as heartwood lays them out.
struct Paths {
    storage: PathBuf,
    cobs: PathBuf,
    node: PathBuf,
    progress: PathBuf,
    record: PathBuf,
}

impl Paths {
    fn of(home: &Path) -> Self {
        let cobs = home.join("cobs");
        let node = home.join("node");
        Self {
            storage: home.join("storage"),
            progress: cobs.join(radicle::cob::cache::COBS_DB_FILE),
            cobs,
            record: node.join(quarantine::QUARANTINE_DB_FILE),
            node,
        }
    }
}

/// Runs the reconciliation of `run.home`, telling `watch` of each unit.
///
/// Only after libgit2's search paths are emptied (`libradicle::process_init`,
/// which does what `isolate_git_config` does), which `_git_config` proves.
/// Otherwise libgit2 would look for the system's git configuration with
/// every repository it opens, and confinement leaves an `/etc/gitconfig`
/// unreadable: every open would fail, and every repository would be
/// quarantined at its unit's `begin`.
pub fn run(
    run: &Run<'_>,
    watch: &dyn Watch,
    _git_config: libradicle::GitConfigIsolated,
) -> Result<Outcome, Failure> {
    let found = marker::read(run.home).map_err(|e| failed("the dirty marker", e))?;
    let cut_off = marker::read_repositories(run.home)
        .map_err(|e| failed("the record of the repositories clones cut off left", e))?;
    // Named only for an identity that can sign: see the module's doc.
    let named = match (run.signer, found.clone().unwrap_or_default()) {
        (Some(_), names) => names.with(run.own),
        (None, names) => names,
    };
    marker::write(run.home, &named).map_err(|e| failed("the dirty marker", e))?;

    let paths = Paths::of(run.home);
    for dir in [&paths.cobs, &paths.node] {
        std::fs::create_dir_all(dir).map_err(|e| failed("the home's directories", e.kind()))?;
    }
    let info = UserInfo {
        alias: radicle::node::Alias::new(ALIAS),
        key: run.own,
    };
    // Out of memory in any of these ends the process, never
    // `recovery_failed` ([`crate::oom`]).
    let storage = Storage::open(&paths.storage, info).map_err(|e| {
        crate::oom::check_heartwood(&e);
        failed("the storage", kind_of(&e))
    })?;
    // The COB cache's own tables, migrated as a node start migrates them: a
    // home whose node never started has none, and a repair rebuilds a
    // repository's COBs into them (#306). A no-op on a migrated cache.
    // It is the reconcile state's own database, so a failure is named so.
    radicle::cob::cache::StoreWriter::open(&paths.progress)
        .and_then(|db| db.with_migrations(radicle::cob::cache::migrate::ignore))
        .map_err(|e| {
            crate::oom::check_heartwood(&e);
            failed("the reconcile state", "its database doesn't open or answer")
        })?;
    let mut state = State::open(&paths.progress).map_err(|e| {
        crate::oom::check_heartwood(&e);
        failed("the reconcile state", state_error(&e))
    })?;
    let mut quarantine = Quarantine::open(&paths.record).map_err(|e| {
        crate::oom::check_heartwood(&e);
        failed("the quarantine record", record_error(&e))
    })?;
    let stop = Stop {
        cancel: run.cancel.clone(),
        cutoff: run.admitted.checked_add(run.cutoff),
    };
    let dirty = found.as_ref().map(Names::node_ids);
    let mut cx = Context {
        storage: &storage,
        state: &mut state,
        quarantine: &mut quarantine,
        signer: run.signer,
        stop: &stop,
        watch,
    };
    let mut report = driver::run(&mut cx, dirty.as_ref()).map_err(|e| {
        crate::oom::check_heartwood(&e);
        failure(&e)
    })?;
    // A full run repaired every repository already.
    if let (None, Some(rids), Ending::Done) = (&found, &cut_off, report.ending) {
        repair_cut_off(&mut cx, &named.node_ids(), rids, &mut report).map_err(|e| {
            crate::oom::check_heartwood(&e);
            failure(&e)
        })?;
    }
    // Whatever the ending: what was left out was, this run.
    for (rid, left_out) in &report.left_out_first {
        log_left_out(*rid, left_out);
    }
    match report.ending {
        Ending::Done => {
            // Every repository a clone cut off left is repaired, by the full
            // run or its own.
            if cut_off.is_some() {
                marker::remove_repositories(run.home)
                    .map_err(|e| failed("the record of the repositories clones cut off left", e))?;
            }
            // Every earlier identity is checked, or its repositories
            // quarantined: the marker names the running identity alone.
            let now = match run.signer {
                Some(_) => Names::of([run.own]),
                None => Names::default(),
            };
            marker::write(run.home, &now).map_err(|e| failed("the dirty marker", e))?;
            Ok(Outcome::Done {
                reply: reply(&report),
                resigned: report.resigned.clone(),
                quarantined: report.quarantined,
            })
        }
        Ending::Deadline => Ok(Outcome::Deadline(ErrorBody::new(
            ErrorCode::Deadline,
            "reconciliation reached its cutoff; a retry continues from its checkpoints",
        ))),
        Ending::Cancelled => Ok(Outcome::Cancelled(ErrorBody::new(
            ErrorCode::Stopped,
            "the service is shutting down",
        ))),
    }
}

/// The repair of each of `rids`, the repositories clones cut off left, after
/// a clean start's run that is done (see the module's doc): as a dirty
/// start repairs each, checking `names`' namespaces and rebuilding its COB
/// cache, unit by unit, with the progress state, its escape and the
/// cutoff. One that isn't in storage, or is quarantined, is skipped, as the
/// full run lists and skips them (`reconcile::repositories`): one whose
/// directory is there but doesn't open is repaired, and its repair's first
/// unit quarantines it, as a full run's would. Its
/// counts go into `report`; once every one is done, the progress state is
/// cleared and the quarantine counted again, as the driver does at its end.
fn repair_cut_off<S: radicle::crypto::Signer>(
    cx: &mut Context<'_, S>,
    names: &BTreeSet<NodeId>,
    rids: &BTreeSet<RepoId>,
    report: &mut Report,
) -> Result<(), driver::Error> {
    let stored: BTreeSet<RepoId> =
        radicle::storage::git::reconcile::repositories(cx.storage.path())?
            .into_iter()
            .collect();
    let mut repaired = Vec::new();
    let mut skipped = 0;
    for rid in rids {
        if !stored.contains(rid) || cx.quarantine.get(rid)?.is_some() {
            skipped += 1;
            continue;
        }
        let mut repair = Repair::start(*rid, Some(names));
        let stopped = loop {
            match repair.step(cx)? {
                Progress::More => {}
                Progress::Done => break None,
                Progress::Quarantined(_) => {
                    report.newly_quarantined.push(*rid);
                    break None;
                }
                Progress::Stopped(ending) => break Some(ending),
            }
        };
        let did = repair.did();
        report.locks += did.locks;
        report.namespaces += did.namespaces;
        if did.resigned {
            report.resigned.push(*rid);
        }
        report.caches += usize::from(did.cache);
        report.left_out += did.left_out;
        for left_out in &did.left_out_first {
            if report.left_out_first.len() < driver::REPORTED {
                report.left_out_first.push((*rid, left_out.clone()));
            }
        }
        if let Some(ending) = stopped {
            report.ending = ending;
            return Ok(());
        }
        repaired.push(rid.to_string());
    }
    cx.state.clear()?;
    report.quarantined = cx.quarantine.count()?;
    report.first = cx.quarantine.page(0, driver::REPORTED)?;
    log::info(
        "the repositories clones cut off left are repaired",
        json!({ "rids": repaired, "skipped": skipped }),
    );
    Ok(())
}

/// Logs a COB history the cache rebuild left out of `rid`'s cache, as
/// heartwood's own load leaves it out: the COB, whether it has no row, how
/// many changes, the first, and why, as a fixed name. Not the error's text,
/// which may name a ref.
pub fn log_left_out(rid: RepoId, left_out: &LeftOut) {
    log::warn(
        "the cache rebuild left out a COB history heartwood leaves out; its repository isn't quarantined",
        json!({
            "rid": rid.to_string(),
            "kind": left_out.kind.as_str(),
            "cob": left_out.id.to_string(),
            "whole": left_out.whole,
            "changes": left_out.changes,
            "first": left_out.first.to_string(),
            "why": left_out.why.as_str(),
        }),
    );
}

/// A failure's message: its step, never a path.
pub(crate) fn failure(e: &driver::Error) -> Failure {
    match e {
        driver::Error::Io(e) => failed("the storage", e.kind()),
        driver::Error::State(e) => failed("the reconcile state", state_error(e)),
        driver::Error::Quarantine(e) => failed("the quarantine record", record_error(e)),
        driver::Error::Fsync(e) => failed("libgit2's fsync", e),
        driver::Error::Clone { .. } => failed("a temporary clone", "it wasn't removed"),
        // Only a temporary clone's unit fails the run so: any other unit
        // quarantines its repository instead.
        driver::Error::Poison { .. } => failed(
            "a temporary clone",
            "its removal was in progress when two processes ended",
        ),
        driver::Error::NotBegun => failed("a repair", "a step ran before it began"),
        // Every repository would fail alike, so none is quarantined
        // (heartwood#27). libgit2's message can name a path: its class
        // alone.
        driver::Error::Host(e) => failed(
            "the host's environment",
            format_args!(
                "libgit2 refused it ({:?}): its configuration outside any repository, or a repository's ownership",
                e.class()
            ),
        ),
    }
}

/// The kind of a storage error's I/O, or that it wasn't I/O.
fn kind_of(e: &radicle::storage::Error) -> String {
    match e {
        radicle::storage::Error::Io(e) => e.kind().to_string(),
        _ => "it doesn't open".to_owned(),
    }
}

/// What went wrong with the progress state, without its details: libgit2's
/// and SQLite's messages can name a path, and a ref name is inside a
/// repository.
pub(crate) fn state_error(e: &radicle::storage::git::reconcile::state::Error) -> String {
    use radicle::storage::git::reconcile::state::Error;
    match e {
        Error::Sql(_) => "its database doesn't open or answer".to_owned(),
        Error::Git(_) => "a repository's refs don't read".to_owned(),
        Error::Invalid(_) => "it holds what it can't have written".to_owned(),
        Error::Undecodable(_) => "a symbolic ref's target isn't UTF-8".to_owned(),
        Error::Interrupted(n) => format!("{n} units were started and never completed"),
    }
}

/// What went wrong with the quarantine record, without its details.
pub(crate) fn record_error(e: &quarantine::Error) -> String {
    match e {
        quarantine::Error::Sql(_) => "its database doesn't open or answer".to_owned(),
        quarantine::Error::Invalid(_) => "it holds what it can't have written".to_owned(),
        quarantine::Error::Random(_) => "the OS's random generator failed".to_owned(),
        quarantine::Error::Collision(_) => "a new record's ID is another record's".to_owned(),
    }
}

/// `rad.reconcile`'s reply: `{ was_dirty, repaired, quarantined: { count,
/// first } }`. `repaired.left_out` counts the COBs whose history the cache
/// rebuilds left out, whole or in part, as heartwood leaves it out.
fn reply(report: &Report) -> Value {
    json!({
        "was_dirty": report.dirty,
        "repaired": {
            "clones": report.clones,
            "left": report.left,
            "locks": report.locks,
            "namespaces": report.namespaces,
            "resigned": report.resigned.len(),
            "caches": report.caches,
            "left_out": report.left_out,
            "quarantined": report.newly_quarantined.len(),
        },
        "quarantined": {
            "count": report.quarantined,
            "first": report.first.iter().map(entry).collect::<Vec<_>>(),
        },
    })
}

/// A quarantine entry, as `rad.reconcile` and `rad.quarantine_list` give it:
/// `{ rid, qid, kind, step, unit, since }`. The evidence stays in the
/// record: it may name a ref.
pub fn entry(record: &Record) -> Value {
    json!({
        "rid": record.rid.to_string(),
        "qid": record.qid.to_string(),
        "kind": record.kind.as_str(),
        "step": record.step,
        "unit": record.unit,
        "since": record.since.as_millis(),
    })
}
