//! SQLite's hard heap limit (design 0010's 2026-12-05 amendment;
//! `.cargo/config.toml`'s `SQLITE_MAX_MEMORY`), in a test process of its
//! own. The limit is the process's, and this test lowers it, so no other
//! test shares the process: this file holds one.
//!
//! - **The limit in force** before anything lowers it is the build's,
//!   256 MiB, as heartwood's and libradicle's connections meet it.
//! - **A sort past a lowered limit** fails with `SQLITE_NOMEM` instead of
//!   growing: the `GROUP BY` that heartwood's `patches.counts()` ran before
//!   heartwood #34, over 32 MiB of cached patch JSON, under 8 MiB. With
//!   temp files in memory, the sort holds all its rows in the heap.
//! - **A read of the same rows without a sort** goes on under that limit,
//!   one page at a time through the page cache, and so does the connection
//!   after the refusal.
//!
//! tests/memory.rs runs the service under the same lowered limit: a value
//! past it ends the process with 71 through the backstop, and the same
//! 32 MiB is counted with no sort, as heartwood counts now.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// The build's limit: `.cargo/config.toml`'s `SQLITE_MAX_MEMORY`.
const BUILT: i64 = 256 << 20;

/// The lowered limit: above a connection's page cache (2,000 KiB), below
/// the sort.
const LOWERED: i64 = 8 << 20;

/// 512 patches of 64 KiB of JSON each: 32 MiB, four times the lowered
/// limit.
const PATCHES: usize = 512;
const PAD: usize = 64 << 10;

/// The repository the rows belong to.
const REPO: &str = "rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5";

/// A sort of every row's JSON: heartwood's `patches.counts()`
/// (`cob/patch/cache.rs`) as it ran until heartwood #34 took the sort away.
const GROUPED: &str = "SELECT
         patch->'$.state' AS state,
         COUNT(*) AS count
     FROM patches
     WHERE repo = ?1
     GROUP BY patch->'$.state.status'";

/// Every row's JSON read, with no sort.
const LENGTHS: &str = "SELECT SUM(length(patch)) FROM patches WHERE repo = ?1";

/// The hard heap limit in force, as `PRAGMA hard_heap_limit` reads it.
fn limit(db: &sqlite::Connection) -> i64 {
    let mut stmt = db.prepare("PRAGMA hard_heap_limit").unwrap();
    assert_eq!(stmt.next().unwrap(), sqlite::State::Row);
    stmt.read::<i64, _>(0).unwrap()
}

/// [`LENGTHS`]' answer.
fn lengths(db: &sqlite::Connection) -> i64 {
    let mut stmt = db.prepare(LENGTHS).unwrap();
    stmt.bind((1, REPO)).unwrap();
    assert_eq!(stmt.next().unwrap(), sqlite::State::Row);
    stmt.read::<i64, _>(0).unwrap()
}

#[test]
fn a_sort_past_the_heap_limit_fails_with_out_of_memory_instead_of_growing() {
    let dir = tempfile::tempdir().unwrap();
    let db = sqlite::open(dir.path().join("cache.db")).unwrap();
    assert_eq!(
        limit(&db),
        BUILT,
        "the bundled SQLite's heap limit isn't the build's: cargo doesn't \
         rebuild it when .cargo/config.toml changes, so run \
         `cargo clean -p sqlite3-src`"
    );

    // heartwood's COB cache table (`cob/cache/migrations/1.sql`).
    db.execute(
        r#"CREATE TABLE "patches" (
               "id" text primary key not null,
               "repo" text not null,
               "patch" text not null
           ) strict;
           CREATE INDEX "ix_patches_repo_id" ON "patches" (repo, id);"#,
    )
    .unwrap();
    let patch = format!(
        r#"{{"state":{{"status":"open"}},"pad":"{}"}}"#,
        "p".repeat(PAD)
    );
    db.execute("BEGIN").unwrap();
    let mut insert = db
        .prepare("INSERT INTO patches (id, repo, patch) VALUES (?1, ?2, ?3)")
        .unwrap();
    for n in 0..PATCHES {
        insert.reset().unwrap();
        insert.bind((1, format!("{n:040x}").as_str())).unwrap();
        insert.bind((2, REPO)).unwrap();
        insert.bind((3, patch.as_str())).unwrap();
        assert_eq!(insert.next().unwrap(), sqlite::State::Done);
    }
    drop(insert);
    db.execute("COMMIT").unwrap();
    let total = i64::try_from(PATCHES * patch.len()).unwrap();

    db.execute(format!("PRAGMA hard_heap_limit = {LOWERED}"))
        .unwrap();
    assert_eq!(limit(&db), LOWERED);
    assert_eq!(lengths(&db), total);

    let mut grouped = db.prepare(GROUPED).unwrap();
    grouped.bind((1, REPO)).unwrap();
    let refused = loop {
        match grouped.next() {
            Ok(sqlite::State::Row) => {}
            Ok(sqlite::State::Done) => panic!("the sort fit under {LOWERED} bytes"),
            Err(e) => break e,
        }
    };
    assert_eq!(
        refused.code,
        Some(sqlite::ffi::SQLITE_NOMEM as isize),
        "{refused:?}"
    );
    drop(grouped);

    assert_eq!(limit(&db), LOWERED);
    assert_eq!(lengths(&db), total);
}
