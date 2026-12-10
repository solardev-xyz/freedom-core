//! `rad.reconcile` through the real binary (design 0008, "Reconciliation"
//! and "Tests first": "The dirty marker", "Reconciliation", "a dirty home
//! across an identity's loss"): the marker around the run, the repairs on
//! homes libradicle made, and the endings that end the process.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::fixture::{self, OTHER_SEED};
use common::*;
use radicle::prelude::RepoId;
use radicle::storage::git::reconcile::quarantine;
use serde_json::{Value, json};

/// A process for `dirs`, through `rad.identity` with `seed`'s key, or a
/// throwaway one for `None`.
fn identified(dirs: &Dirs, seed: Option<&[u8; 32]>, extra: &[(&str, &str)]) -> Radicled {
    let mut radicled = Radicled::serve(dirs, extra);
    let hello = radicled.hello();
    let params = match seed {
        Some(seed) => sealed_to(&hello, seed),
        None => json!({ "ephemeral": true }),
    };
    let identity = radicled.call("rad.identity", params);
    assert!(identity["result"].is_object(), "{identity}");
    radicled
}

fn reconcile(radicled: &mut Radicled) -> Value {
    radicled.call("rad.reconcile", json!({}))
}

fn repaired(reply: &Value, what: &str) -> u64 {
    reply["result"]["repaired"][what].as_u64().unwrap()
}

/// `reply`, and what the quarantine record says, for a failing assertion.
fn context(reply: &Value, dirs: &Dirs) -> String {
    format!("{reply}; quarantined: {}", fixture::evidence(&dirs.home))
}

#[test]
fn a_clean_home_reconciles_and_is_marked_for_the_run() {
    let dirs = Dirs::new();
    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(
        reply["result"],
        json!({
            "was_dirty": false,
            "repaired": {
                "clones": 0, "left": 0, "locks": 0, "namespaces": 0,
                "resigned": 0, "caches": 0, "left_out": 0, "quarantined": 0,
            },
            "quarantined": { "count": 0, "first": [] },
        }),
        "{reply}"
    );
    // Present for the whole run, naming the running identity.
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));
    // Once only: a second is invalid, and ends the process.
    let again = reconcile(&mut radicled);
    assert_eq!(again["error"]["code"], "invalid_argument", "{again}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

#[test]
fn reconcile_takes_no_params() {
    let dirs = Dirs::new();
    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = radicled.call("rad.reconcile", json!({ "full": true }));
    assert_eq!(reply["error"]["code"], "invalid_argument", "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    assert_eq!(fixture::marked(&dirs.home), None);
}

#[test]
fn temporary_clones_are_removed_and_lookalikes_left() {
    let dirs = Dirs::new();
    let rid = fixture::repository(&dirs.home, &SEED, "clones");
    let storage = dirs.home.join("storage");
    // A first clone, killed before its rename.
    let clone = storage.join(format!("{}.tmp", rid.canonical()));
    std::fs::create_dir_all(clone.join("objects")).unwrap();
    std::fs::write(clone.join("HEAD"), "ref: refs/heads/master\n").unwrap();
    // A name with an extension that isn't a clone's.
    let other = storage.join("notes.txt");
    std::fs::write(&other, "left alone").unwrap();
    // A link with a clone's name: never followed, never removed.
    #[cfg(unix)]
    let link = {
        let target = dirs.home.join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("kept"), "kept").unwrap();
        let link = storage.join(format!("{}.lock", rid.canonical()));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        (link, target)
    };

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(repaired(&reply, "clones"), 1, "{}", context(&reply, &dirs));
    assert!(!clone.exists());
    assert!(other.exists());
    assert!(fixture::storage_of(&dirs.home, rid).is_dir());
    #[cfg(unix)]
    {
        assert_eq!(repaired(&reply, "left"), 2, "{}", context(&reply, &dirs));
        assert!(link.0.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(link.1.join("kept").exists());
    }
    #[cfg(not(unix))]
    assert_eq!(repaired(&reply, "left"), 1, "{}", context(&reply, &dirs));
}

/// A kill between a COB's ref and its `rad/sigrefs`, then a start as the
/// same identity: its namespace is re-signed, and its cache rebuilt.
#[test]
fn the_running_identitys_stale_namespace_is_resigned() {
    let dirs = Dirs::new();
    let rid = fixture::repository(&dirs.home, &SEED, "resign");
    fixture::unsigned_ref(&dirs.home, rid, NID);
    fixture::mark(&dirs.home, &[NID]);
    let before = fixture::sigrefs(&dirs.home, rid, NID);

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    let result = &reply["result"];
    assert_eq!(result["was_dirty"], true, "{reply}");
    assert_eq!(
        repaired(&reply, "resigned"),
        1,
        "{}",
        context(&reply, &dirs)
    );
    assert_eq!(repaired(&reply, "caches"), 1, "{}", context(&reply, &dirs));
    assert_eq!(
        result["quarantined"]["count"],
        0,
        "{}",
        context(&reply, &dirs)
    );
    assert_ne!(fixture::sigrefs(&dirs.home, rid, NID), before);
    assert!(fixture::has_unsigned_ref(&dirs.home, rid, NID));
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));
}

/// The same kill, then a start under another key: the namespace is checked,
/// never signed, and its repository quarantined with every byte kept. The
/// marker then names only the running identity.
#[test]
fn another_identitys_stale_namespace_is_quarantined_and_kept() {
    for seed in [Some(&OTHER_SEED), None] {
        let dirs = Dirs::new();
        let rid = fixture::repository(&dirs.home, &SEED, "quarantine");
        fixture::unsigned_ref(&dirs.home, rid, NID);
        fixture::mark(&dirs.home, &[NID]);
        let before = fixture::sigrefs(&dirs.home, rid, NID);

        let mut radicled = identified(&dirs, seed, &[]);
        let reply = reconcile(&mut radicled);
        let result = &reply["result"];
        assert_eq!(result["was_dirty"], true, "{reply}");
        assert_eq!(
            repaired(&reply, "resigned"),
            0,
            "{}",
            context(&reply, &dirs)
        );
        assert_eq!(
            repaired(&reply, "quarantined"),
            1,
            "{}",
            context(&reply, &dirs)
        );
        assert_eq!(
            result["quarantined"]["count"],
            1,
            "{}",
            context(&reply, &dirs)
        );
        let entry = &result["quarantined"]["first"][0];
        assert_eq!(entry["rid"], rid.to_string(), "{reply}");
        assert_eq!(entry["kind"], "namespace", "{reply}");
        assert_eq!(entry["qid"].as_str().unwrap().len(), 32, "{reply}");
        assert!(entry["since"].as_u64().unwrap() > 0, "{reply}");
        assert!(entry.get("evidence").is_none(), "{reply}");
        // Nothing signed, nothing deleted.
        assert_eq!(fixture::sigrefs(&dirs.home, rid, NID), before);
        assert!(fixture::has_unsigned_ref(&dirs.home, rid, NID));
        let named = match seed {
            Some(seed) => vec![fixture::nid_of(seed)],
            // A throwaway key isn't named: it owns no namespace.
            None => vec![],
        };
        assert_eq!(fixture::marked(&dirs.home), Some(named));
        assert!(!dirs.home.join("keys").join("radicle").exists());
    }
}

/// A COB history heartwood's own load leaves out isn't the repository's
/// failure (0008, "The escape"): another identity, no delegate, opened an
/// issue whose root change labels it, as heartwood's own issue `696fb92a`
/// in `rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5` does, which heartwood's issue
/// rules refuse. A dirty start, as after a kill, leaves the issue out of the
/// cache, as heartwood does on a fetch, logs it, and quarantines nothing.
/// The node then runs, and the issue the rules accept is read.
#[test]
fn a_cob_history_heartwood_leaves_out_is_left_out_not_quarantined() {
    let dirs = Dirs::new();
    let rid = fixture::repository(&dirs.home, &SEED, "left-out");
    let issue = fixture::unauthorized_issue(&dirs.home, rid, &OTHER_SEED);
    fixture::mark(&dirs.home, &[NID]);

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    let result = &reply["result"];
    assert_eq!(result["was_dirty"], true, "{reply}");
    assert_eq!(repaired(&reply, "caches"), 1, "{}", context(&reply, &dirs));
    assert_eq!(
        repaired(&reply, "left_out"),
        1,
        "{}",
        context(&reply, &dirs)
    );
    assert_eq!(
        repaired(&reply, "quarantined"),
        0,
        "{}",
        context(&reply, &dirs)
    );
    assert_eq!(
        result["quarantined"]["count"],
        0,
        "{}",
        context(&reply, &dirs)
    );
    // The cache holds the fixture's issue alone.
    let cached = fixture::issues(&dirs.home, rid);
    assert_eq!(cached.len(), 1, "{cached:?}");
    assert!(cached[0].contains("Its description."), "{cached:?}");
    assert!(radicled.logs(&issue, EXIT_TIMEOUT));
    assert_eq!(radicled.logged("left out a COB history"), 1);
    assert_eq!(radicled.logged("\"why\":\"actions\""), 1);
    // No error text: it may name a ref.
    assert_eq!(radicled.logged("not authorized"), 0);

    let started = radicled.call("rad.start", json!({ "alias": "started" }));
    assert!(started["result"].is_object(), "{started}");
    let issues = radicled.read("issues", json!({ "rid": rid.to_string() }));
    let issues: Value = serde_json::from_slice(&issues.unwrap()).unwrap();
    assert_eq!(issues.as_array().map(Vec::len), Some(1), "{issues}");
}

/// A COB that doesn't load from the store is still the repository's
/// failure: the fixture's issue, whose root change's bytes no longer match
/// its hash, as a disk that corrupted it would leave it. A dirty start
/// quarantines the repository's cache, with the evidence kept.
#[test]
fn a_cob_the_store_doesn_t_read_still_quarantines_its_cache() {
    let dirs = Dirs::new();
    let rid = fixture::repository(&dirs.home, &SEED, "corrupt");
    let issue = fixture::corrupt_issue(&dirs.home, rid, NID);
    fixture::mark(&dirs.home, &[NID]);

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    let result = &reply["result"];
    assert_eq!(
        repaired(&reply, "quarantined"),
        1,
        "{}",
        context(&reply, &dirs)
    );
    assert_eq!(
        repaired(&reply, "left_out"),
        0,
        "{}",
        context(&reply, &dirs)
    );
    let entry = &result["quarantined"]["first"][0];
    assert_eq!(entry["rid"], rid.to_string(), "{reply}");
    assert_eq!(entry["kind"], "cache", "{reply}");
    assert_eq!(entry["unit"], format!("cache@issue:{issue}"), "{reply}");
    let evidence = fixture::evidence(&dirs.home);
    assert!(evidence.contains("hash mismatch"), "{evidence}");
}

/// An object a COB's change reaches through its parents, missing from the
/// store, is the store's failure too (heartwood #35, round 1): an issue
/// whose root names as its identity revision a commit of its own, a parent
/// of the change, which is then gone, as a store that lost it would leave
/// it. A dirty start quarantines the repository's cache, with the evidence
/// kept, rather than leaving the issue out.
#[test]
fn a_cob_whose_revision_is_missing_still_quarantines_its_cache() {
    let dirs = Dirs::new();
    let rid = fixture::repository(&dirs.home, &SEED, "missing");
    let issue = fixture::missing_revision_issue(&dirs.home, rid, &OTHER_SEED);
    fixture::mark(&dirs.home, &[NID]);

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    let result = &reply["result"];
    assert_eq!(
        repaired(&reply, "quarantined"),
        1,
        "{}",
        context(&reply, &dirs)
    );
    assert_eq!(
        repaired(&reply, "left_out"),
        0,
        "{}",
        context(&reply, &dirs)
    );
    let entry = &result["quarantined"]["first"][0];
    assert_eq!(entry["rid"], rid.to_string(), "{reply}");
    assert_eq!(entry["kind"], "cache", "{reply}");
    assert_eq!(entry["unit"], format!("cache@issue:{issue}"), "{reply}");
    let evidence = fixture::evidence(&dirs.home);
    assert!(evidence.contains("not found"), "{evidence}");
}

/// The cutoff: `deadline`, and the process ends, with the marker and the
/// progress kept; a retry in a new process finishes.
#[test]
fn the_cutoff_answers_deadline_and_a_retry_finishes() {
    let cutoff = [("FREEDOM_RADICLED_TEST_RECONCILE_CUTOFF_MS", "0")];
    // On a clean home the marker is written before anything else, so a run
    // cut off before its first unit leaves it.
    let dirs = Dirs::new();
    fixture::repository(&dirs.home, &SEED, "clean");
    let mut radicled = identified(&dirs, Some(&SEED), &cutoff);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["error"]["code"], "deadline", "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));

    let dirs = Dirs::new();
    let rid = fixture::repository(&dirs.home, &SEED, "cutoff");
    fixture::unsigned_ref(&dirs.home, rid, NID);
    fixture::mark(&dirs.home, &[NID]);

    let mut radicled = identified(&dirs, Some(&SEED), &cutoff);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["error"]["code"], "deadline", "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["result"]["was_dirty"], true, "{reply}");
    assert_eq!(
        repaired(&reply, "resigned"),
        1,
        "{}",
        context(&reply, &dirs)
    );
}

/// A failure outside any one repository: `recovery_failed`, naming the
/// step, and nothing deleted.
#[test]
fn an_unreadable_cache_database_is_recovery_failed_with_nothing_deleted() {
    let dirs = Dirs::new();
    let rid = fixture::repository(&dirs.home, &SEED, "unreadable");
    let db = dirs.home.join("cobs").join("cache.db");
    for sidecar in ["cache.db-wal", "cache.db-shm"] {
        let _ = std::fs::remove_file(dirs.home.join("cobs").join(sidecar));
    }
    let garbage = vec![0xa5u8; 8192];
    std::fs::write(&db, &garbage).unwrap();

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["error"]["code"], "recovery_failed", "{reply}");
    let message = reply["error"]["message"].as_str().unwrap();
    assert!(message.starts_with("the reconcile state"), "{reply}");
    assert!(!message.contains(dirs.home.to_str().unwrap()), "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    assert_eq!(std::fs::read(&db).unwrap(), garbage);
    assert!(fixture::storage_of(&dirs.home, rid).is_dir());
}

#[test]
fn an_unreadable_marker_is_recovery_failed_and_left() {
    let dirs = Dirs::new();
    std::fs::create_dir_all(dirs.home.join("node")).unwrap();
    let marker = dirs.home.join("node").join("dirty");
    std::fs::write(&marker, b"{not json").unwrap();

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["error"]["code"], "recovery_failed", "{reply}");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("the dirty marker"),
        "{reply}"
    );
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    assert_eq!(std::fs::read(&marker).unwrap(), b"{not json");
}

/// The record of the repositories clones cut off left, as a clean stop
/// writes it, naming `rids`.
fn record(dirs: &Dirs, rids: &[RepoId]) {
    let node = dirs.home.join("node");
    std::fs::create_dir_all(&node).unwrap();
    let mut rids: Vec<String> = rids.iter().map(ToString::to_string).collect();
    rids.sort();
    std::fs::write(
        node.join("dirty-repositories"),
        json!({ "rids": rids }).to_string(),
    )
    .unwrap();
}

/// A home of three repositories, each with its issue's row deleted from
/// the COB cache, as a fetch whose cache tail never ran leaves it: `cut`,
/// which a record names with a repository storage doesn't hold, and
/// `closed`, quarantined, which it names too; and `other`, which nothing
/// names.
struct Recorded {
    dirs: Dirs,
    cut: RepoId,
    other: RepoId,
}

impl Recorded {
    fn new() -> Self {
        let dirs = Dirs::new();
        let cut = fixture::repository(&dirs.home, &OTHER_SEED, "cut");
        let other = fixture::repository(&dirs.home, &OTHER_SEED, "other");
        let closed = fixture::repository(&dirs.home, &OTHER_SEED, "closed");
        fixture::quarantine(&dirs.home, closed, quarantine::Kind::Cache);
        for rid in [cut, other, closed] {
            fixture::forget_cache(&dirs.home, rid);
        }
        let absent = RepoId::from(radicle::git::Oid::from_sha1([0xab; 20]));
        record(&dirs, &[cut, closed, absent]);
        Self { dirs, cut, other }
    }
}

/// 0008, "Reconciliation": "a clone cut off". With no marker but the
/// record, the run is a clean start's, then the repair of each recorded
/// repository storage holds and the record doesn't quarantine: `cut`'s
/// cache is rebuilt, `other`'s isn't, the quarantined one and the absent
/// one are skipped. The record goes; the marker names the running identity
/// for the run.
#[test]
fn with_no_marker_the_record_repairs_its_repositories_alone() {
    let home = Recorded::new();
    let dirs = &home.dirs;
    let mut radicled = identified(dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    let result = &reply["result"];
    assert_eq!(result["was_dirty"], false, "{reply}");
    assert_eq!(repaired(&reply, "caches"), 1, "{}", context(&reply, dirs));
    assert_eq!(repaired(&reply, "quarantined"), 0, "{reply}");
    assert_eq!(result["quarantined"]["count"], 1, "{reply}");
    assert_eq!(fixture::issues(&dirs.home, home.cut).len(), 1);
    assert!(fixture::issues(&dirs.home, home.other).is_empty());
    assert_eq!(fixture::recorded(&dirs.home), None);
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));
    radicled.shutdown();
    assert!(radicled.exit_code(EXIT_TIMEOUT).is_some());
    let log = radicled.stderr();
    assert!(
        log.contains("the repositories clones cut off left are repaired"),
        "{log}"
    );
    assert!(log.contains(r#""skipped":2"#), "{log}");
}

/// With the marker too, from another cause, the run repairs every
/// repository, and the record goes with it.
#[test]
fn with_the_marker_the_record_goes_with_the_full_repair() {
    let home = Recorded::new();
    let dirs = &home.dirs;
    fixture::mark(&dirs.home, &[NID]);
    let mut radicled = identified(dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["result"]["was_dirty"], true, "{reply}");
    assert_eq!(repaired(&reply, "caches"), 2, "{}", context(&reply, dirs));
    assert_eq!(fixture::issues(&dirs.home, home.cut).len(), 1);
    assert_eq!(fixture::issues(&dirs.home, home.other).len(), 1);
    assert_eq!(fixture::recorded(&dirs.home), None);
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));
}

/// A record that doesn't read is `recovery_failed`, as a marker is: it is
/// left as it was, and nothing is repaired.
#[test]
fn an_unreadable_record_is_recovery_failed_and_left() {
    let home = Recorded::new();
    let dirs = &home.dirs;
    let path = dirs.home.join("node").join("dirty-repositories");
    std::fs::write(&path, br#"{"rids":["not a rid"]}"#).unwrap();
    let mut radicled = identified(dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["error"]["code"], "recovery_failed", "{reply}");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("the record of the repositories clones cut off left"),
        "{reply}"
    );
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    assert_eq!(std::fs::read(&path).unwrap(), br#"{"rids":["not a rid"]}"#);
    assert!(fixture::issues(&dirs.home, home.cut).is_empty());
    assert_eq!(fixture::marked(&dirs.home), None);
}

/// A throwaway key between runs of the real one (0008, "successive
/// throwaway keys" and "with A's vault kept or restored"): a throwaway run
/// names no one, and loses no name, so the real key's next run checks its
/// own namespace and re-signs it.
#[test]
fn a_throwaway_run_keeps_the_real_identitys_name_for_its_next_run() {
    let dirs = Dirs::new();
    let rid = fixture::repository(&dirs.home, &SEED, "throwaway");

    // A clean home, then a throwaway run: present for the run, naming no
    // one.
    let mut radicled = identified(&dirs, None, &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["result"]["was_dirty"], false, "{reply}");
    assert_eq!(fixture::marked(&dirs.home), Some(vec![]));
    drop(radicled);

    // The real key next: the marker was present, so the full repair runs,
    // and the marker names it.
    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["result"]["was_dirty"], true, "{reply}");
    assert_eq!(
        reply["result"]["quarantined"]["count"],
        0,
        "{}",
        context(&reply, &dirs)
    );
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));
    drop(radicled);

    // The real key killed between a ref and its sigrefs, then a throwaway
    // run cut off before its first unit: the marker still names the real
    // identity, and nothing is quarantined.
    fixture::unsigned_ref(&dirs.home, rid, NID);
    let before = fixture::sigrefs(&dirs.home, rid, NID);
    let mut radicled = identified(
        &dirs,
        None,
        &[("FREEDOM_RADICLED_TEST_RECONCILE_CUTOFF_MS", "0")],
    );
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["error"]["code"], "deadline", "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));

    // The real key again: its namespace is re-signed, with its own key.
    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(
        repaired(&reply, "resigned"),
        1,
        "{}",
        context(&reply, &dirs)
    );
    assert_eq!(
        reply["result"]["quarantined"]["count"],
        0,
        "{}",
        context(&reply, &dirs)
    );
    assert_ne!(fixture::sigrefs(&dirs.home, rid, NID), before);
    assert_eq!(fixture::marked(&dirs.home), Some(vec![NID.to_owned()]));
}

/// The process starts, `main` having called `libradicle::process_init`
/// while it had one thread, and reconciliation runs with the token that
/// returned: the repository's open reads no git configuration outside the
/// repository. A malformed `.gitconfig` and XDG configuration in the
/// service's `HOME` would fail the open, and quarantine the repository at
/// its unit's `begin`.
#[test]
fn reconciliation_reads_no_git_configuration_from_home() {
    let dirs = Dirs::new();
    fixture::repository(&dirs.home, &SEED, "no-config");
    // Dirty, so that the full repair opens the repository.
    fixture::mark(&dirs.home, &[NID]);
    let malformed = "[user\n\tname = unterminated\n";
    std::fs::write(dirs.own_home.join(".gitconfig"), malformed).unwrap();
    let xdg = dirs.own_home.join(".config").join("git");
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::write(xdg.join("config"), malformed).unwrap();

    let mut radicled = identified(&dirs, Some(&SEED), &[]);
    let reply = reconcile(&mut radicled);
    assert_eq!(reply["result"]["was_dirty"], true, "{reply}");
    assert_eq!(
        reply["result"]["quarantined"]["count"],
        0,
        "{}",
        context(&reply, &dirs)
    );
    assert_eq!(
        repaired(&reply, "quarantined"),
        0,
        "{}",
        context(&reply, &dirs)
    );
}
