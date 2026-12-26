//! The stores' files: the loads (a file that doesn't parse, one past the
//! bound, a v1 file, one the core can't read), the manifest store's backup,
//! and the history's open (the schema, the legacy import, the sweep, the
//! bound) and statements.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;

use fc_swarm_provider::stores::history::{self, Bind, Cell, Statement};

use super::*;

const NOW: u64 = 1_767_225_600_123;

/// A v2 store with one site and one feed.
const V2: &str = r#"{"version":2,"nextPublisherKeyIndex":0,"origins":{"https://a.example":{"activeIdentityId":"bee-wallet","identities":{"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}},"feedGranted":true,"grantedAt":1,"feeds":{"blog":{"topic":"t"}}}}}"#;

fn place(root: &Path) -> Place {
    Place {
        root: root.to_path_buf(),
        history_import: Import::at(root.to_path_buf()),
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn feeds_load_as_load_feeds_reads_them() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(feeds::FILE_NAME);
    // None: the empty store, nothing written.
    assert_eq!(load_feeds(root, NOW), FeedStore::empty());
    assert!(names(root).is_empty());

    // A v2 file, as it is.
    std::fs::write(&file, V2).unwrap();
    let store = load_feeds(root, NOW);
    assert!(store.has_feed_grant(&JsString::from("https://a.example")));
    assert_eq!(names(root), ["swarm-feeds.json"]);

    // A file that doesn't parse: copied aside, the first free name each
    // time, and left in place until the next change writes the empty store.
    std::fs::write(&file, "{not json").unwrap();
    assert_eq!(load_feeds(root, NOW), FeedStore::empty());
    assert_eq!(load_feeds(root, NOW), FeedStore::empty());
    assert_eq!(
        names(root),
        [
            "swarm-feeds.corrupt-1.json",
            "swarm-feeds.corrupt.json",
            "swarm-feeds.json"
        ]
    );
    assert_eq!(read(&root.join("swarm-feeds.corrupt.json")), "{not json");
    assert_eq!(read(&file), "{not json");

    // Past the bound by a byte: read, and copied aside as one that doesn't
    // parse.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(feeds::FILE_NAME);
    let mut big = b"{}".to_vec();
    big.resize(feeds::MAX_HELD_BYTES + 1, b' ');
    std::fs::write(&file, &big).unwrap();
    assert_eq!(load_feeds(root, NOW), FeedStore::empty());
    assert_eq!(
        std::fs::metadata(root.join("swarm-feeds.corrupt.json"))
            .unwrap()
            .len(),
        big.len() as u64
    );

    // Past it by more: unreadable under 0001's rules, so renamed aside.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(feeds::FILE_NAME);
    big.resize(feeds::MAX_HELD_BYTES + 2, b' ');
    std::fs::write(&file, &big).unwrap();
    assert_eq!(load_feeds(root, NOW), FeedStore::empty());
    assert_eq!(names(root), ["swarm-feeds.corrupt.json"]);

    // A directory in its place: renamed aside too.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join(feeds::FILE_NAME)).unwrap();
    assert_eq!(load_feeds(root, NOW), FeedStore::empty());
    assert_eq!(names(root), ["swarm-feeds.corrupt.json"]);
}

/// A read the OS fails (no permission, another program's hold) says
/// nothing about the file: tried again for a moment, it is then left as it
/// is, not renamed, copied or written over; the store is unread and its
/// writes refused; and once the file reads again, the store is the file's.
#[test]
fn a_feed_file_the_os_wont_read_is_left_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(feeds::FILE_NAME);
    std::fs::write(&file, V2).unwrap();
    let Some(held) = crate::unreadable::Unreadable::make(&file) else {
        return;
    };
    assert_eq!(load_feeds_known(root, NOW), (FeedStore::empty(), false));
    let Loaded {
        feeds,
        feeds_known,
        mut files,
        ..
    } = Files::load(place(root), NOW);
    assert_eq!(feeds, FeedStore::empty());
    assert!(!feeds_known, "the store not known to be the file's");
    // (#701 refused the write at the file; #704's keeper takes no change
    // but a revoke while the store isn't known.)
    assert!(!files.reload_feeds(NOW).known);
    drop(held);
    let left: Vec<String> = names(root)
        .into_iter()
        .filter(|name| !name.starts_with("publish-history"))
        .collect();
    assert_eq!(left, ["swarm-feeds.json"]);
    assert_eq!(read(&file), V2);
    let read_again = files.reload_feeds(NOW);
    assert!(read_again.known);
    assert!(
        read_again
            .store
            .has_feed_grant(&JsString::from("https://a.example"))
    );
    files.write_feeds(V2).unwrap();
}

#[test]
fn a_v1_file_is_kept_aside_and_migrated() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(feeds::FILE_NAME);
    let v1 = r#"{"version":1,"nextPublisherKeyIndex":0,"origins":{"https://a.example":{"identityMode":"bee-wallet","feedGranted":true,"grantedAt":5,"feeds":{"blog":{"topic":"t"}}}}}"#;
    std::fs::write(&file, v1).unwrap();
    let store = load_feeds(root, NOW);
    assert_eq!(read(&root.join("swarm-feeds.v1-backup.json")), v1);
    // The migration, written over the file as the codec gives its text.
    assert_eq!(read(&file), store.text().unwrap());
    assert!(read(&file).contains("\"version\": 2"));
    assert!(
        store
            .feed(
                &JsString::from("https://a.example"),
                &JsString::from("blog")
            )
            .is_some()
    );
}

/// A v1 file whose migration can't be written is whole still: it is left
/// as it is and the store isn't known to be the file's, never an empty
/// store a later write would put over the file. The next read migrates it.
/// (#701 also took its copy away again, and refused a load whose copy
/// failed; #704 keeps the copy, and has no failing copy to try.)
#[test]
fn a_v1_file_whose_migration_fails_is_left_unread() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(feeds::FILE_NAME);
    let v1 = r#"{"version":1,"nextPublisherKeyIndex":0,"origins":{"https://a.example":{"identityMode":"bee-wallet","feedGranted":true,"grantedAt":5,"feeds":{"blog":{"topic":"t"}}}}}"#;
    std::fs::write(&file, v1).unwrap();
    MIGRATION_FAILS.with(|fails| fails.set(true));
    let (store, known) = load_feeds_known(root, NOW);
    MIGRATION_FAILS.with(|fails| fails.set(false));
    assert!(!known);
    assert_eq!(store, FeedStore::empty());
    assert_eq!(read(&file), v1);
    let (store, known) = load_feeds_known(root, NOW);
    assert!(known);
    assert!(store.has_feed_grant(&JsString::from("https://a.example")));
    assert_eq!(read(&file), store.text().unwrap());
}

/// A v1 file within the read's bound whose migration's text passes the
/// store's: whole, and no store the core writes can hold it. It is left as
/// it is, no copy made, and the store unread, never an empty store a later
/// write would put over it.
#[test]
fn a_v1_file_whose_migration_passes_the_bound_is_left_unread() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(feeds::FILE_NAME);
    let origins: Vec<String> = (0..60_000)
        .map(|n| {
            format!(
                r#""https://s{n}.example":{{"identityMode":"bee-wallet","feedGranted":true,"grantedAt":5,"feeds":{{}}}}"#
            )
        })
        .collect();
    let v1 = format!(
        r#"{{"version":1,"nextPublisherKeyIndex":0,"origins":{{{}}}}}"#,
        origins.join(",")
    );
    assert!(v1.len() <= feeds::MAX_FILE_BYTES, "{}", v1.len());
    assert!(
        FeedStore::load(Some(v1.as_bytes()), NOW, |_| false).unrepresentable,
        "the fixture's migration passes the bound"
    );
    std::fs::write(&file, &v1).unwrap();
    assert!(!load_feeds_known(root, NOW).1, "not known to be the file's");
    assert_eq!(read(&file), v1);
    assert_eq!(names(root), ["swarm-feeds.json"]);
}

#[test]
fn the_feed_stores_writes_are_durable_and_whole() {
    let dir = tempfile::tempdir().unwrap();
    let Loaded { mut files, .. } = Files::load(place(dir.path()), NOW);
    files.write_feeds(V2).unwrap();
    assert_eq!(read(&dir.path().join(feeds::FILE_NAME)), V2);
    // No temp file is left beside it.
    let feeds: Vec<String> = names(dir.path())
        .into_iter()
        .filter(|name| !name.starts_with("publish-history"))
        .collect();
    assert_eq!(feeds, ["swarm-feeds.json"]);
}

/// A manifest file the OS won't read isn't one that doesn't parse: its
/// backup, older, isn't read in its place (a save would write that older
/// store over a file that may be whole). The store stays unloaded and the
/// files as they are; once the file reads, the store is the file's.
#[test]
fn a_manifest_file_the_os_wont_read_reads_no_backup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(manifests::FILE_NAME);
    let bak = root.join(manifests::BACKUP_NAME);
    let newer = r#"{"version":1,"records":{"https://a.example":{"acknowledged":{},"revision":2}}}"#;
    let older = r#"{"version":1,"records":{}}"#;
    std::fs::write(&file, newer).unwrap();
    std::fs::write(&bak, older).unwrap();
    let Some(held) = crate::unreadable::Unreadable::make(&file) else {
        return;
    };
    assert!(!load_manifests(root).is_loaded());
    let Loaded {
        manifests: store,
        mut files,
        ..
    } = Files::load(place(root), NOW);
    assert!(!store.is_loaded());
    assert_eq!(files.read_manifests(), FileRead::Failed);
    drop(held);
    assert_eq!(read(&file), newer);
    assert_eq!(read(&bak), older);
    assert_eq!(
        files.read_manifests(),
        FileRead::Bytes(newer.as_bytes().to_vec())
    );
    assert!(load_manifests(root).is_loaded());
    assert_eq!(read(&bak), older);
}

/// Seventh look: a primary that doesn't read as a store, and a backup the
/// OS won't read. The backup may hold the store (a journal its last commit
/// copied there), so the store is unread, not damaged: nothing loaded, at
/// the hello's load and at a store op's reads alike, and the files left as
/// they are. Once the backup reads, the store is the backup's.
#[test]
fn a_backup_the_os_wont_read_leaves_the_store_unread() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(manifests::FILE_NAME);
    let bak = root.join(manifests::BACKUP_NAME);
    let pending = r#"{"version":1,"records":{},"pending":{"origin":"https://a.example","record":null,"operations":[{"projection":"feedGrant","enabled":true}]}}"#;
    std::fs::write(&file, "{").unwrap();
    std::fs::write(&bak, pending).unwrap();
    let Some(held) = crate::unreadable::Unreadable::make(&bak) else {
        return;
    };
    let store = load_manifests(root);
    assert!(!store.is_loaded() && store.read_failed());
    let Loaded {
        manifests: store,
        mut files,
        ..
    } = Files::load(place(root), NOW);
    assert!(!store.is_loaded() && store.read_failed());
    assert_eq!(files.read_manifests_backup(), FileRead::Failed);
    let mut again = ManifestStore::new();
    let primary = files.read_manifests();
    assert_eq!(
        again.load(&primary, || files.read_manifests_backup()),
        Err(manifests::Unreadable::Failed)
    );
    drop(held);
    assert_eq!(read(&file), "{");
    assert_eq!(read(&bak), pending);
    let mut again = ManifestStore::new();
    again
        .load(&primary, || files.read_manifests_backup())
        .unwrap();
    assert!(again.pending_journal() && !again.read_failed());
    let reloaded = load_manifests(root);
    assert!(reloaded.is_loaded() && reloaded.pending_journal());
}

#[test]
fn the_manifest_store_reads_its_backup_and_saves_one() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(manifests::FILE_NAME);
    let bak = root.join(manifests::BACKUP_NAME);
    // None: an empty store, loaded.
    assert!(load_manifests(root).is_loaded());
    // A good file.
    let good = r#"{"version":1,"records":{}}"#;
    std::fs::write(&file, good).unwrap();
    assert!(load_manifests(root).is_loaded());
    // A file that doesn't parse: its backup.
    std::fs::write(&file, "{").unwrap();
    assert!(!load_manifests(root).is_loaded());
    std::fs::write(&bak, good).unwrap();
    assert!(load_manifests(root).is_loaded());
    // Past the bound a change that only takes away may write (D17): its
    // backup too.
    let mut big = good.as_bytes().to_vec();
    big.resize(manifests::MAX_HELD_BYTES + 5, b' ');
    std::fs::write(&file, &big).unwrap();
    assert!(load_manifests(root).is_loaded());
    std::fs::remove_file(&bak).unwrap();
    assert!(!load_manifests(root).is_loaded());

    // A save copies the file as it stands to `.bak` first.
    std::fs::write(&file, good).unwrap();
    let Loaded { mut files, .. } = Files::load(place(root), NOW);
    let next = r#"{"version":1,"records":{"k":{}}}"#;
    files
        .save_manifests(&Save {
            text: next.to_owned(),
            backup: true,
            journal: false,
        })
        .unwrap();
    assert_eq!(read(&bak), good);
    assert_eq!(read(&file), next);
    // Unless the store was read from it.
    files
        .save_manifests(&Save {
            text: good.to_owned(),
            backup: false,
            journal: false,
        })
        .unwrap();
    assert_eq!(read(&bak), good);
    assert_eq!(read(&file), good);
}

/// A manifest change's world over the real files: the grants and the feed
/// store make nothing (each site connected), and the saves go to `files`,
/// the `fail`th failing as a write would.
struct RealFiles<'a> {
    files: &'a mut Files,
    feeds: FeedStore,
    saves: usize,
    fail: Option<usize>,
}

impl manifests::Reads for RealFiles<'_> {
    fn connected(&self, _: &fc_json::JsString) -> bool {
        true
    }
    fn messaging(&self, _: &fc_json::JsString) -> bool {
        false
    }
    fn storage(&self, _: &fc_json::JsString) -> bool {
        false
    }
    fn auto_approve(&self, _: &fc_json::JsString, _: manifests::Capability) -> bool {
        false
    }
    fn feeds(&self) -> &FeedStore {
        &self.feeds
    }
}

impl manifests::World for RealFiles<'_> {
    type Error = fc_json::JsString;
    fn apply(
        &mut self,
        _: &fc_json::JsString,
        _: manifests::Effect,
    ) -> Result<(), manifests::ManifestError<Self::Error>> {
        Ok(())
    }
    fn save(&mut self, save: &Save) -> Result<(), Self::Error> {
        self.saves += 1;
        if self.fail == Some(self.saves) {
            return Err(fc_json::JsString::from("the test's failed write"));
        }
        self.files
            .save_manifests(save)
            .map_err(|failed| match failed {
                SaveFailed::Write(text) => text,
                SaveFailed::CopyUnread => fc_json::JsString::from(MANIFESTS_COPY_UNREAD),
            })
    }
}

/// A manifest store at its bound, as the real files hold it: a disconnect's
/// journal takes the file past the bound, and the commit, which first copies
/// that file to `.bak`, brings it back within it. The file then reloads,
/// and so does the `.bak` holding the journal, by the hello's loader and by
/// a store op's reads alike. With the commit's write failing, the file left
/// holding the journal reloads with it, by both readers, and its replay
/// commits.
#[test]
fn a_journal_past_the_bound_saves_and_reloads_through_the_real_files() {
    let site = fc_json::JsString::from("https://a.example");
    let mut big = String::from("{\"version\":1,\"records\":{},\"pad\":\"");
    big.push_str(&"x".repeat(manifests::MAX_FILE_BYTES - 64));
    big.push_str("\"}");
    for fail_commit in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (file, bak) = (
            root.join(manifests::FILE_NAME),
            root.join(manifests::BACKUP_NAME),
        );
        std::fs::write(&file, &big).unwrap();
        let mut store = load_manifests(root);
        assert!(store.is_loaded());
        let Loaded { mut files, .. } = Files::load(place(root), NOW);
        let mut world = RealFiles {
            files: &mut files,
            feeds: FeedStore::empty(),
            saves: 0,
            fail: fail_commit.then_some(2),
        };
        let disconnected = store.disconnect(&site, &mut world);
        assert_eq!(world.saves, 2, "the journal, then the commit");
        if !fail_commit {
            assert_eq!(disconnected, Ok(true));
            let on_disk = read(&file);
            assert!(on_disk.len() <= manifests::MAX_FILE_BYTES);
            assert!(!on_disk.contains("\"pending\""));
            let journal = read(&bak);
            assert!(
                journal.len() > manifests::MAX_FILE_BYTES,
                "the journal copied whole"
            );
            assert!(journal.contains("\"pending\""));
            // The file reloads, by the hello's loader and a store op's read.
            let reloaded = load_manifests(root);
            assert!(reloaded.is_loaded() && !reloaded.pending_journal());
            // The `.bak` holding the journal reloads where the file doesn't
            // parse, by both.
            std::fs::write(&file, "{").unwrap();
            let from_backup = load_manifests(root);
            assert!(from_backup.is_loaded() && from_backup.pending_journal());
            let mut again = ManifestStore::new();
            let read_file = files.read_manifests();
            again
                .load(&read_file, || files.read_manifests_backup())
                .unwrap();
            assert!(again.pending_journal());
            continue;
        }
        assert!(disconnected.is_err(), "the commit's write failed");
        let left = read(&file);
        assert!(left.len() > manifests::MAX_FILE_BYTES && left.contains("\"pending\""));
        // The file holding the journal reloads with it, by both readers.
        let mut reloaded = load_manifests(root);
        assert!(reloaded.is_loaded() && reloaded.pending_journal());
        let mut again = ManifestStore::new();
        let read_file = files.read_manifests();
        again
            .load(&read_file, || files.read_manifests_backup())
            .unwrap();
        assert!(again.pending_journal());
        // Its replay commits, within the bound.
        let mut world = RealFiles {
            files: &mut files,
            feeds: FeedStore::empty(),
            saves: 0,
            fail: None,
        };
        reloaded.recover_pending(&mut world).unwrap();
        let on_disk = read(&file);
        assert!(on_disk.len() <= manifests::MAX_FILE_BYTES);
        assert!(!on_disk.contains("\"pending\""));
        assert!(load_manifests(root).is_loaded());
    }
}

/// A manifest file a removal left past the 1 MiB an enable may write,
/// within the 2 MiB a removal may (D17, found by review of #704): read at
/// the next start, not set aside for its backup, and copied to `.bak` at
/// the next save, so the store isn't read as one that can't be.
#[test]
fn a_manifest_file_a_removal_left_past_the_bound_reads_and_backs_up() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join(manifests::FILE_NAME);
    let bak = root.join(manifests::BACKUP_NAME);
    let pad = "x".repeat(manifests::MAX_FILE_BYTES);
    let held = format!(r#"{{"version":1,"records":{{}},"pad":"{pad}"}}"#);
    assert!(held.len() > manifests::MAX_FILE_BYTES && held.len() < manifests::MAX_HELD_BYTES);
    std::fs::write(&file, &held).unwrap();
    assert!(load_manifests(root).is_loaded(), "read, with no backup");
    let mut files = Files::load(place(root), NOW).files;
    assert_eq!(
        files.read_manifests(),
        FileRead::Bytes(held.clone().into_bytes())
    );
    let next = r#"{"version":1,"records":{}}"#;
    files
        .save_manifests(&Save {
            text: next.to_owned(),
            backup: true,
            journal: false,
        })
        .unwrap();
    assert_eq!(read(&bak), held);
    assert_eq!(
        files.read_manifests_backup(),
        FileRead::Bytes(held.into_bytes())
    );
}

/// A connection of the test's own, as another reader sees the database.
fn reader(root: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(root.join(history::FILE_NAME)).unwrap()
}

fn rows(root: &Path) -> Vec<(i64, String, Option<String>)> {
    let conn = reader(root);
    let mut statement = conn
        .prepare("SELECT id, status, error_message FROM publishes ORDER BY id")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn insert(status: &str, started_at: f64) -> Statement {
    let entry = fc_json::parse(&format!(
        r#"{{"type":"data","name":"n","status":"{status}","origin":"https://a.example"}}"#
    ))
    .unwrap();
    let mut statement = history::add_entry(&entry, 0).unwrap();
    statement.params[9] = Bind::Real(started_at);
    statement
}

#[test]
fn the_history_opens_with_the_references_schema() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let Loaded { mut files, .. } = Files::load(place(root), NOW);
    let conn = reader(root);
    let version: i32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, history::SCHEMA_VERSION);
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    let ddl: String = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'publishes'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    // SQLite keeps the statement's text, but for `IF NOT EXISTS`.
    let body = ddl.strip_prefix("CREATE TABLE publishes").unwrap();
    assert!(history::DDL.contains(body), "{ddl}");

    // An insert answers its rowid; the row reads back as SQLite answers it.
    let id = files
        .history_insert(&insert("uploading", 7.0), NOW)
        .unwrap();
    assert_eq!(id, 1);
    files
        .history(
            &[history::update_entry(
                &fc_json::JsValue::Number(1.0),
                &fc_json::parse(r#"{"status":"completed","reference":"ab"}"#).unwrap(),
                NOW,
            )
            .unwrap()],
            NOW,
        )
        .unwrap();
    let read = files.history_rows(&history::by_rowid(1), NOW).unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0][3], Cell::Text("completed".to_owned()));
    assert_eq!(read[0][4], Cell::Text("ab".to_owned()));
    #[expect(clippy::cast_possible_wrap, reason = "a test clock")]
    let completed = NOW as i64;
    assert_eq!(read[0][11], Cell::Integer(completed));
    let entry = history::entry(&read[0]).unwrap();
    assert_eq!(
        entry.get("status").and_then(|v| v.as_str()),
        Some("completed")
    );
}

#[test]
fn an_open_sweeps_uploading_rows_and_keeps_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    {
        let Loaded { mut files, .. } = Files::load(place(root), NOW);
        files
            .history_insert(&insert("uploading", 1.0), NOW)
            .unwrap();
        files
            .history_insert(&insert("completed", 2.0), NOW)
            .unwrap();
    }
    // The next start: the row left uploading is failed, the other kept.
    let _ = Files::load(place(root), NOW + 5);
    assert_eq!(
        rows(root),
        [
            (
                1,
                "failed".to_owned(),
                Some(history::ORPHAN_SWEEP_MESSAGE.to_owned())
            ),
            (2, "completed".to_owned(), None),
        ]
    );
    // Past the bound at the open: trimmed to it, finished rows first,
    // oldest first.
    {
        let conn = reader(root);
        let tx = conn.unchecked_transaction().unwrap();
        for i in 0..history::MAX_ROWS {
            tx.execute(
                "INSERT INTO publishes (type, status, started_at) VALUES ('data', 'completed', ?)",
                [i64::try_from(i).unwrap() + 10],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let _ = Files::load(place(root), NOW + 6);
    let conn = reader(root);
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM publishes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, i64::try_from(history::MAX_ROWS).unwrap());
    let oldest: i64 = conn
        .query_row("SELECT MIN(id) FROM publishes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(oldest, 3, "the two oldest finished rows went");
}

#[test]
fn the_legacy_history_is_imported_once() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let legacy = root.join(PUBLISH_HISTORY.file);
    let migrated = root.join(PUBLISH_HISTORY.migrated);
    std::fs::write(
        &legacy,
        r#"{"entries":[{"type":"file","name":"a.txt","status":"completed","reference":"aa","timestamp":"2026-01-01T00:00:00.000Z"},{"name":"b","status":"uploading","timestamp":"2026-01-02T00:00:00.000Z"}]}"#,
    )
    .unwrap();
    let _ = Files::load(place(root), NOW);
    // Imported in one transaction, renamed, and the uploading one swept.
    assert!(!legacy.exists());
    assert!(migrated.exists());
    assert_eq!(
        rows(root),
        [
            (1, "completed".to_owned(), None),
            (
                2,
                "failed".to_owned(),
                Some(history::ORPHAN_SWEEP_MESSAGE.to_owned())
            ),
        ]
    );
    // A stray copy beside the `.migrated` is removed, nothing imported.
    std::fs::write(&legacy, r#"{"entries":[{"name":"c"}]}"#).unwrap();
    let _ = Files::load(place(root), NOW);
    assert!(!legacy.exists());
    assert_eq!(rows(root).len(), 2);
    // One that doesn't parse stays, unimported.
    std::fs::remove_file(&migrated).unwrap();
    std::fs::write(&legacy, "{").unwrap();
    let _ = Files::load(place(root), NOW);
    assert!(legacy.exists());
    assert_eq!(rows(root).len(), 2);
    // A hand-over that skipped the import leaves a good one too.
    std::fs::write(&legacy, r#"{"entries":[{"name":"d"}]}"#).unwrap();
    let skipped = Place {
        root: root.to_path_buf(),
        history_import: Import {
            root: root.to_path_buf(),
            skip: true,
        },
    };
    let _ = Files::load(skipped, NOW);
    assert!(legacy.exists());
    assert_eq!(rows(root).len(), 2);
}

#[test]
fn a_history_that_wont_open_fails_each_statement_and_retries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Another schema's database: refused, nothing written.
    {
        let conn = reader(root);
        conn.execute_batch("PRAGMA user_version = 7;").unwrap();
    }
    let Loaded { mut files, .. } = Files::load(place(root), NOW);
    assert_eq!(
        files.history_insert(&insert("uploading", 1.0), NOW),
        Err(JsString::from(HISTORY_FAILED))
    );
    {
        let conn = reader(root);
        conn.execute_batch("PRAGMA user_version = 0;").unwrap();
    }
    // The next statement opens it.
    assert_eq!(files.history_insert(&insert("uploading", 1.0), NOW), Ok(1));
}

/// A manifest save whose directory flush fails (D17, found by review of
/// #704): a commit's stands, as it is in place; a journal's fails, so no
/// operation is made on a journal a power loss could take away.
#[test]
fn a_journal_save_that_may_not_last_fails() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut files = Files::load(place(root), NOW).files;
    files.flush_fails = true;
    let commit = r#"{"version":1,"records":{}}"#;
    files
        .save_manifests(&Save {
            text: commit.to_owned(),
            backup: false,
            journal: false,
        })
        .unwrap();
    let journal = r#"{"version":1,"records":{},"pending":{"origin":"https://a.example","record":null,"operations":[]}}"#;
    let saved = files.save_manifests(&Save {
        text: journal.to_owned(),
        backup: false,
        journal: true,
    });
    assert!(saved.is_err());
    files.flush_fails = false;
    files
        .save_manifests(&Save {
            text: journal.to_owned(),
            backup: false,
            journal: true,
        })
        .unwrap();
}

/// A v1 store (one site, its grant on).
const V1: &str = r#"{"version":1,"origins":{"https://a.example":{"identityMode":"bee-wallet","publisherKeyIndex":null,"feedGranted":true,"grantedAt":1,"feeds":{}}}}"#;

/// Codex's fourth review of #704, "progress": a v1 store whose migration
/// can't be written (the directory takes new files, the file in place
/// can't be replaced) is copied aside once for its bytes: reading it again
/// while the write keeps failing copies nothing more, and a read once the
/// write works migrates it, still with no copy.
#[test]
fn a_feed_store_read_again_copies_no_backup_twice() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join(feeds::FILE_NAME), V1).unwrap();
    MIGRATION_FAILS.set(true);
    let loaded = Files::load(place(root), NOW);
    assert!(!loaded.feeds_known);
    let copies = names(root).len();
    let mut files = loaded.files;
    for _ in 0..3 {
        assert!(!files.reload_feeds(NOW).known);
    }
    assert_eq!(names(root).len(), copies, "{:?}", names(root));
    MIGRATION_FAILS.set(false);
    let read = files.reload_feeds(NOW);
    assert!(read.known && read.durable);
    assert!(
        read.store
            .feed_granted_on_file(&fc_json::JsString::from("https://a.example"))
    );
    assert_eq!(names(root).len(), copies);
    assert!(read_to_string_contains(
        &root.join(feeds::FILE_NAME),
        r#""version": 2"#
    ));
}

/// Codex's fourth review of #704, durability: a migration written whose
/// directory flush fails loads, the store the file's, but not durable, so
/// the keeper writes it again before anything counts on it.
#[test]
fn a_migration_that_isnt_flushed_isnt_durable() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join(feeds::FILE_NAME), V1).unwrap();
    MIGRATION_UNFLUSHED.set(true);
    let loaded = Files::load(place(root), NOW);
    MIGRATION_UNFLUSHED.set(false);
    assert!(loaded.feeds_known);
    assert!(!loaded.feeds_durable);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(feeds::FILE_NAME), V1).unwrap();
    assert!(Files::load(place(dir.path()), NOW).feeds_durable);
}

fn read_to_string_contains(path: &Path, text: &str) -> bool {
    std::fs::read_to_string(path).is_ok_and(|read| read.contains(text))
}

/// Codex's fourth review of #704: a primary that doesn't parse falls back
/// to its `.bak`, which a removal's journal left past the 1 MiB an
/// ordinary change writes: read whole, its journal waiting to be
/// replayed.
#[test]
fn a_bad_primary_falls_back_to_a_journal_past_the_bound() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join(manifests::FILE_NAME), "{").unwrap();
    let pad = "x".repeat(manifests::MAX_FILE_BYTES + manifests::MAX_FILE_BYTES / 2);
    let backup = format!(
        r#"{{"version":1,"records":{{}},"pad":"{pad}","pending":{{"origin":"https://a.example","record":null,"operations":[{{"projection":"connection","enabled":false}}]}}}}"#
    );
    assert!(backup.len() > manifests::MAX_FILE_BYTES && backup.len() < manifests::MAX_HELD_BYTES);
    std::fs::write(root.join(manifests::BACKUP_NAME), &backup).unwrap();
    let store = load_manifests(root);
    assert!(store.is_loaded());
    assert_eq!(
        store
            .journal_origin()
            .map(|origin| origin.as_str().to_owned()),
        Some("https://a.example".to_owned())
    );
}
