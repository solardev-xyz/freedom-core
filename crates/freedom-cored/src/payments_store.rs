//! The `payments.*` methods (design 0013, "Payment history"; PRF-5g-2's
//! second part), over [`crate::payments`]' glue.
//!
//! [`Store`] answers `not_moved` until `core.hello` names `payments` in
//! `store_moved`, and opens `payment-history.sqlite` only after that, at
//! the first request (0013, "One writer per store"), as the reference's
//! `getDb` opens it at its first use. That first open runs the one-shot
//! import of `x402-receipts.json` ([`Store::import`]) from its [`Import`]'s
//! root: the hello's `grant_root` without `user_data_dir`, or the same
//! directory as both (the old layout, at the profile's root as before);
//! for a moved profile, the Freedom root, once [`hand_over_legacy`] has
//! copied the profile's root's file there (design 0017, C5). A request the
//! reference function refuses before its first `getDb` comes before it
//! ([`Store::checked`]), so it opens nothing and imports nothing.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fc_json::JsValue;
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_store::file::{Read, read_file, write_file};
use fc_store::fsx::{self, Done};
use fc_store::{Hooks, Step};
use fc_wallet_state::payments::{self as codec, COLUMNS};
use serde_json::value::RawValue;

use crate::payments::{Error, Payments, SCHEMA};
use crate::sqlite;

/// The `payments.*` methods (design 0013, "Payment history"), all answered
/// at once on the vault's thread.
pub const METHODS: &[&str] = &[
    "payments.append",
    "payments.update",
    "payments.mark_confirmed",
    "payments.mark_failed",
    "payments.mark_dropped",
    "payments.set_dropped_seen",
    "payments.pending",
    "payments.get_recent",
    "payments.get_by_id",
    "payments.get_count",
    "payments.clear",
];

/// The database, at the Freedom root (`getFreedomDataPath`).
pub const DB_FILE: &str = "payment-history.sqlite";
/// The legacy receipts, at the profile's `userData` root
/// (`app.getPath('userData')`): the hello's `user_data_dir`, or its
/// `grant_root` without one, which equals `userData` before PRF-9. A moved
/// profile's are imported from their copy in the Freedom root (design 0017,
/// C5).
pub const LEGACY_FILE: &str = "x402-receipts.json";
/// The legacy file's name once imported.
pub const MIGRATED_FILE: &str = "x402-receipts.json.migrated";
/// The most of `x402-receipts.json` the import reads (`source: design`,
/// deviation `payments-import-bound`): the legacy store kept at most 1,000
/// receipts, so this leaves 16 KiB for each. A larger file is left in
/// place, unread, and the database serves without it.
pub const MAX_LEGACY_BYTES: usize = 16 << 20;

/// What the core's sweep writes of a row without an intent (design 0025,
/// "Following a payment").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sweep {
    /// `mark_dropped`.
    Dropped,
    /// `set_dropped_seen` at this time.
    SeenAt(u64),
    /// `set_dropped_seen` of `null`: the sighting goes.
    Unseen,
}

/// What the core's own writes of the history outside a payment's step (a
/// phone's rows and x402's, design 0025, "The phone's and x402's rows")
/// leave for the payments to follow: the rows that wait for their receipt
/// from now on, and whether anything changed, for `send.changed {}`.
#[derive(Debug, Default)]
pub struct Noted {
    pub pending: Vec<PendingRow>,
    pub changed: bool,
}

impl Noted {
    /// Whether anything waits to be followed.
    pub fn any(&self) -> bool {
        self.changed || !self.pending.is_empty()
    }
}

/// A row that waits for its receipt from now on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRow {
    pub id: i64,
    pub chain_id: u64,
    pub hash: String,
    pub created_at: u64,
}

impl PendingRow {
    /// `row`'s, as the store answered it, if it names a transaction.
    pub fn of(row: &JsValue) -> Option<PendingRow> {
        let hash = row.get("txHash").and_then(JsValue::as_js_string)?;
        if hash.is_empty() || !hash.is_well_formed() {
            return None;
        }
        Some(PendingRow {
            id: whole(row.get("id")?)?,
            chain_id: whole(row.get("chainId")?).and_then(|id| u64::try_from(id).ok())?,
            hash: hash.as_str().to_owned(),
            created_at: row
                .get("createdAt")
                .and_then(whole)
                .and_then(|at| u64::try_from(at).ok())
                .unwrap_or_default(),
        })
    }
}

/// A record's whole number: a JS number that is a safe integer.
pub fn whole(value: &JsValue) -> Option<i64> {
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    match value {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a safe integer, checked before the cast"
        )]
        JsValue::Number(n) if n.fract() == 0.0 && n.abs() <= MAX_SAFE => Some(*n as i64),
        _ => None,
    }
}

/// The history, for the core's own writes of a phone's and x402's rows,
/// on a desktop core that sends the payments (design 0025, Q35), and what
/// they leave for the payments to follow; `wall_ms` is the wall clock's
/// time, each row's.
pub struct Own<'a> {
    pub store: &'a mut Store,
    pub noted: &'a mut Noted,
    pub wall_ms: u64,
}

/// What the import did at the database's first open.
#[derive(Debug, PartialEq, Eq)]
pub enum Legacy {
    /// No `x402-receipts.json`.
    Absent,
    /// A `.migrated` was there already: the stray file was removed, or the
    /// removal failed (`false`), as the reference logs it.
    Stray(bool),
    /// Its rows were imported (this many new), in one transaction, and the
    /// file renamed `.migrated`, or the rename failed (`false`): the next
    /// start imports it again, finding every row already there.
    Imported(usize, bool),
    /// Left in place, nothing imported: unreadable (not a regular file the
    /// user owns, or past [`MAX_LEGACY_BYTES`]), refused as the reference
    /// refuses it, or its rows' write failed.
    Kept,
}

/// `payment-history.sqlite` for the methods: where it is once named, and
/// its one connection once opened.
#[derive(Default)]
pub struct Store {
    /// Set by `core.hello` naming `payments`: where the database and
    /// `x402-receipts.json` are. `None`: every method answers `not_moved`.
    roots: Option<Roots>,
    open: Option<Payments>,
    /// The history answered busy (another program holds its lock) to one of
    /// the core's own writes: until then each of them fails at once, with
    /// no wait, and the wait doubles at each busy answer (Codex's E1 and E2
    /// on #802). So whatever the requests, at most one write a wait waits
    /// on the loop, and for no longer than the busy timeout.
    busy: Option<(Instant, Duration)>,
}

/// The first wait after the history answered busy, and the longest.
const BUSY_FIRST: Duration = Duration::from_secs(1);
const BUSY_MAX: Duration = Duration::from_secs(60);

/// Where [`Store`]'s files are.
struct Roots {
    /// The database's: the Freedom root, the hello's `grant_root`.
    db: PathBuf,
    /// The legacy import at the first open.
    import: Import,
}

/// The legacy import at the database's first open, as the hello set it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// Where the legacy file (`x402-receipts.json`, or the publish
    /// history's `publish-history.json`) and its `.migrated` are: the hello's
    /// `grant_root` without `user_data_dir`; with it, the profile's root in
    /// the old layout, or the Freedom root once the hand-over ran
    /// ([`Handover::import`]).
    pub root: PathBuf,
    /// Skipped for this run: the hand-over selected no copy for this run's
    /// import, neither one it proved holds the root file's bytes nor one it
    /// made (design 0017, C5). A file may still be at the name, untrusted
    /// (a conflict, or one that didn't come from the root's) or imported
    /// already (beside its `.migrated`); it is left as it is. The database
    /// opens and serves, with no row imported and no legacy file renamed or
    /// removed.
    pub skip: bool,
}

impl Import {
    /// The import at `root`, run at the first open.
    pub fn at(root: PathBuf) -> Self {
        Import { root, skip: false }
    }
}

impl Store {
    pub fn new() -> Self {
        Store::default()
    }

    /// The hello named `payments`: the core serves the methods, with the
    /// database under `root` and the legacy import as `import` says.
    /// Nothing is opened yet.
    pub fn configure(&mut self, root: PathBuf, import: Import) {
        self.roots = Some(Roots { db: root, import });
    }

    /// `not_moved` until the hello names `payments`.
    pub fn moved(&self) -> Result<(), ErrorBody> {
        if self.roots.is_some() {
            return Ok(());
        }
        Err(ErrorBody::new(
            ErrorCode::NotMoved,
            "main still writes the payment history (payments isn't in store_moved)",
        )
        .with_data(serde_json::json!({ "store": "payments" })))
    }

    /// A `payments.*` request, main's or the core's own: its result, as
    /// JSON text. Main's writes never reach here while the core sends the
    /// payments (design 0025, Q35): the method table withdraws them.
    pub fn request(
        &mut self,
        method: &str,
        raw: Option<&str>,
        now_ms: u64,
        reply_room: usize,
    ) -> Result<Box<RawValue>, ErrorBody> {
        if !METHODS.contains(&method) {
            return Err(ErrorBody::new(ErrorCode::UnknownMethod, "Unknown method"));
        }
        self.moved()?;
        let Some(roots) = &self.roots else {
            return Err(crate::vault::internal());
        };
        let params = match raw {
            None => JsValue::Object(Vec::new()),
            Some(text) => fc_json::parse(text).map_err(|_| invalid())?,
        };
        if !matches!(params, JsValue::Object(_)) {
            return Err(invalid());
        }
        const UNDEFINED: &JsValue = &JsValue::Undefined;
        let arg = |name: &str| params.get(name).unwrap_or(UNDEFINED);
        #[expect(
            clippy::cast_precision_loss,
            reason = "Date.now(), a JS number of milliseconds"
        )]
        let now = now_ms as f64;
        Store::checked(method, arg)?;
        let payments = Store::opened(roots, &mut self.open, || now)?;
        // A write answers its record as `{"payment":…}`: the record may
        // take the reply's room less that wrapper, or the write rolls back.
        payments.set_row_room(reply_room.saturating_sub(r#"{"payment":}"#.len()));
        let answer = |key: &str, value: &JsValue| format!("{{\"{key}\":{}}}", value.stringify());
        let text = match method {
            "payments.append" => answer("payment", &payments.append(arg("entry"), now)?),
            "payments.update" => answer("payment", &payments.update(arg("id"), arg("patch"), now)?),
            "payments.mark_confirmed" => answer(
                "payment",
                &payments.mark_confirmed(arg("id"), arg("receipt"), now)?,
            ),
            "payments.mark_failed" => answer(
                "payment",
                &payments.mark_failed(arg("id"), arg("info"), now)?,
            ),
            "payments.mark_dropped" => answer("payment", &payments.mark_dropped(arg("id"), now)?),
            // `setDroppedSeenAt` returns nothing: the record written isn't
            // answered.
            "payments.set_dropped_seen" => {
                payments.set_dropped_seen(arg("id"), arg("seen_at"), now)?;
                "{}".to_owned()
            }
            // The repoll's rows as it reads them (`getPending.all()`): each
            // column by its name, as better-sqlite3 reads it, `metadata` as
            // its text.
            "payments.pending" => {
                let rows = payments
                    .pending()?
                    .iter()
                    .map(raw_row)
                    .collect::<Result<_, _>>()?;
                answer("payments", &JsValue::Array(rows))
            }
            "payments.get_recent" => answer(
                "payments",
                &JsValue::Array(payments.get_recent(arg("filters"))?),
            ),
            "payments.get_by_id" => answer("payment", &payments.get_by_id(arg("id"))?),
            "payments.get_count" => answer("count", &payments.get_count(arg("filters"))?),
            _ => {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "better-sqlite3's changes, a JS number"
                )]
                let removed = payments.clear()? as f64;
                answer("removed", &JsValue::Number(removed))
            }
        };
        RawValue::from_string(text).map_err(|_| crate::vault::internal())
    }

    /// The rows that name the payment `intent`, or without one those that
    /// name any and don't say how it ended ([`codec::of_intents`]): an app's
    /// payments read them, and no method does.
    pub fn of_intents(
        &mut self,
        intent: Option<&str>,
        now_ms: u64,
    ) -> Result<Vec<serde_json::Value>, ErrorBody> {
        self.moved()?;
        let roots = self.roots.as_ref().ok_or_else(crate::vault::internal)?;
        #[expect(
            clippy::cast_precision_loss,
            reason = "Date.now(), a JS number of milliseconds"
        )]
        let now = now_ms as f64;
        let payments = Store::opened(roots, &mut self.open, || now)?;
        let rows = payments.of_intents(intent)?;
        let row = |row: &JsValue| serde_json::from_str(&row.stringify());
        rows.iter()
            .map(row)
            .collect::<Result<_, _>>()
            .map_err(|_| crate::vault::internal())
    }

    /// The core's own sweep's write of a row without an intent
    /// ([`Payments::sighting`]), while the row is still the one `still` says.
    /// Whether it wrote.
    pub fn sighting(
        &mut self,
        id: i64,
        write: Sweep,
        still: impl FnOnce(&JsValue) -> bool,
        now_ms: u64,
    ) -> Result<bool, ErrorBody> {
        self.moved()?;
        let roots = self.roots.as_ref().ok_or_else(crate::vault::internal)?;
        #[expect(
            clippy::cast_precision_loss,
            reason = "Date.now(), a JS number of milliseconds, and a row's id"
        )]
        let (now, id, seen_at) = (
            now_ms as f64,
            JsValue::Number(id as f64),
            match write {
                Sweep::Dropped => None,
                Sweep::SeenAt(at) => Some(JsValue::Number(at as f64)),
                Sweep::Unseen => Some(JsValue::Null),
            },
        );
        self.gate()?;
        let written = Store::opened(roots, &mut self.open, || now).and_then(|payments| {
            // As a write of the core's own through [`Store::request`].
            let room = fc_protocol::frame::MAX_PAYLOAD;
            payments.set_row_room(room.saturating_sub(r#"{"payment":}"#.len()));
            Ok(payments.sighting(&id, seen_at.as_ref(), still, now)?)
        });
        self.noted(&written);
        Ok(!matches!(written?, JsValue::Null))
    }

    /// A `payments.*` request, main's or one of the core's own payments'
    /// (design 0022): as [`Store::request`], but a write fails at once while
    /// the history is busy, and a busy answer starts the wait
    /// ([`Store::busy_until`]). Reads go as they do: a writer's lock doesn't
    /// hold them.
    pub fn gated_request(
        &mut self,
        method: &str,
        raw: Option<&str>,
        now_ms: u64,
        reply_room: usize,
    ) -> Result<Box<RawValue>, ErrorBody> {
        let writes = !matches!(
            method,
            "payments.pending"
                | "payments.get_recent"
                | "payments.get_by_id"
                | "payments.get_count"
        );
        if !writes {
            return self.request(method, raw, now_ms, reply_room);
        }
        self.gate()?;
        let written = self.request(method, raw, now_ms, reply_room);
        self.noted(&written);
        written
    }

    /// Until when the core's own writes fail at once: the history answered
    /// busy, and the wait since hasn't run out.
    pub fn busy_until(&self) -> Option<Instant> {
        self.busy
            .map(|(until, _)| until)
            .filter(|until| *until > Instant::now())
    }

    /// One of the core's own writes may go now: not while the history is
    /// busy, when it fails at once as busy, with nothing touched.
    fn gate(&self) -> Result<(), ErrorBody> {
        match self.busy_until() {
            Some(_) => Err(storage("busy")),
            None => Ok(()),
        }
    }

    /// What one of the core's own writes found: a busy history starts, or
    /// doubles, the wait; a write that went ends it.
    fn noted<T>(&mut self, written: &Result<T, ErrorBody>) {
        match written {
            Ok(_) => self.busy = None,
            Err(error) if is_busy(error) => {
                let wait = self
                    .busy
                    .map_or(BUSY_FIRST, |(_, wait)| (wait * 2).min(BUSY_MAX));
                self.busy = Some((Instant::now() + wait, wait));
            }
            Err(_) => {}
        }
    }

    /// The database for one of the core's own writes, or reads, at `now_ms`:
    /// `not_moved` until the hello names `payments`, opened at its first
    /// use. A record written takes at most one frame, as a read of it
    /// answers it (#697).
    fn own(&mut self, now_ms: u64) -> Result<(&mut Payments, f64), ErrorBody> {
        self.moved()?;
        let roots = self.roots.as_ref().ok_or_else(crate::vault::internal)?;
        #[expect(
            clippy::cast_precision_loss,
            reason = "Date.now(), a JS number of milliseconds"
        )]
        let now = now_ms as f64;
        let payments = Store::opened(roots, &mut self.open, || now)?;
        let room = fc_protocol::frame::MAX_PAYLOAD;
        payments.set_row_room(room.saturating_sub(r#"{"payment":}"#.len()));
        Ok((payments, now))
    }

    /// One of the core's own rows (design 0025, "The phone's and x402's
    /// rows"), `entry` as `payments.append` takes it, written at `now_ms`:
    /// the record written, as the store reads it.
    pub fn append_own(&mut self, entry: &JsValue, now_ms: u64) -> Result<JsValue, ErrorBody> {
        self.gate()?;
        let written = self
            .own(now_ms)
            .and_then(|(payments, now)| Ok(payments.append_own(entry, now)?));
        self.noted(&written);
        written
    }

    /// The core's own write of the row `id` ([`Payments::rewrite`]):
    /// `change` is given the record as the write's transaction reads it,
    /// and answers the patch, or none. The record written, if one was.
    /// Records stay `fc_json`'s throughout, so whatever an older writer left
    /// in a row (a lone surrogate, say) is kept as it is.
    pub fn rewrite_own(
        &mut self,
        id: i64,
        change: impl FnOnce(&JsValue) -> Option<JsValue>,
        now_ms: u64,
    ) -> Result<Option<JsValue>, ErrorBody> {
        #[expect(clippy::cast_precision_loss, reason = "a row's id, a JS number")]
        let id = JsValue::Number(id as f64);
        self.gate()?;
        let written = self
            .own(now_ms)
            .and_then(|(payments, now)| Ok(payments.rewrite(&id, change, now)?));
        self.noted(&written);
        match written? {
            JsValue::Null => Ok(None),
            written => Ok(Some(written)),
        }
    }

    /// The core's own writes of the rows `found` answers, in one
    /// transaction ([`Payments::rewrite_found`]). The records written.
    pub fn rewrite_found_own(
        &mut self,
        found: &codec::Statement,
        change: impl FnMut(&JsValue) -> Option<JsValue>,
        first: bool,
        now_ms: u64,
    ) -> Result<Vec<JsValue>, ErrorBody> {
        self.gate()?;
        let written = self
            .own(now_ms)
            .and_then(|(payments, now)| Ok(payments.rewrite_found(found, change, first, now)?));
        self.noted(&written);
        written
    }

    /// The records `found` answers, for the core's own reads.
    pub fn found_own(
        &mut self,
        found: &codec::Statement,
        now_ms: u64,
    ) -> Result<Vec<JsValue>, ErrorBody> {
        let (payments, _) = self.own(now_ms)?;
        Ok(payments.found(found)?)
    }

    /// The checks `method`'s reference function makes before its first
    /// `getDb()`, in its order: `append`'s three (`insertRow` opens the
    /// database after them), and reading a `null` patch, receipt, info or
    /// filters (`update`, `markConfirmed`, `markFailed`, `sanitizeFilters`).
    /// A refusal here comes before the database's first open, so it creates
    /// nothing and imports nothing. The binder's refusals (a value SQLite
    /// can't bind) come after the open, as the reference prepares its
    /// statement, opening the database, before it binds.
    fn checked<'a>(method: &str, arg: impl Fn(&str) -> &'a JsValue) -> Result<(), Error> {
        match method {
            "payments.append" => codec::append_checks(arg("entry"))?,
            "payments.update" => codec::update_checks(arg("patch"))?,
            "payments.mark_confirmed" => {
                codec::confirmed_patch(arg("receipt"))?;
            }
            "payments.mark_failed" => {
                codec::failed_patch(arg("info"))?;
            }
            "payments.get_recent" | "payments.get_count" => {
                codec::filters_checks(arg("filters"))?;
            }
            _ => {}
        }
        Ok(())
    }

    /// The database, opened at the first request after the name, with
    /// `x402-receipts.json` imported then, unless the hand-over's conflict
    /// skips it ([`Import::skip`]); `clock` answers `Date.now()` for each
    /// entry the import reads it for. A failed open is tried again at the
    /// next request.
    fn opened<'a>(
        roots: &Roots,
        open: &'a mut Option<Payments>,
        clock: impl FnMut() -> f64,
    ) -> Result<&'a mut Payments, ErrorBody> {
        match open {
            Some(payments) => Ok(payments),
            None => {
                let mut payments = Payments::new(
                    sqlite::open(&roots.db.join(DB_FILE), &SCHEMA).map_err(open_failed)?,
                );
                if !roots.import.skip {
                    Store::import(&roots.import.root, &mut payments, clock);
                }
                Ok(open.insert(payments))
            }
        }
    }

    /// `migrateFromJson`, at the database's first open in this core:
    /// `root`'s `x402-receipts.json` dropped if a `.migrated` is there
    /// already (each as `fs.existsSync` finds it: a link followed, so a
    /// dangling one isn't there, and any error reads as absent), otherwise
    /// read (at most [`MAX_LEGACY_BYTES`]), its rows
    /// imported in one transaction, and the file renamed `.migrated` once
    /// they are committed. A failure leaves the file and is logged, as the
    /// reference logs it; the database serves either way.
    pub fn import(root: &Path, payments: &mut Payments, clock: impl FnMut() -> f64) -> Legacy {
        let file = root.join(LEGACY_FILE);
        let migrated = root.join(MIGRATED_FILE);
        if std::fs::metadata(&file).is_err() {
            return Legacy::Absent;
        }
        if std::fs::metadata(&migrated).is_ok() {
            return Legacy::Stray(drop_stray(&file));
        }
        let kept = |why: &str| {
            not_imported(why);
            Legacy::Kept
        };
        let bytes = match read_file(&file, MAX_LEGACY_BYTES) {
            Read::Bytes(bytes) => bytes,
            Read::Missing => return Legacy::Absent,
            Read::Unreadable | Read::Failed(_) => return kept("unreadable"),
        };
        // `readFileSync(path, 'utf-8')`: invalid UTF-8 as U+FFFD, a
        // byte-order mark kept (and refused by `JSON.parse`).
        let text = String::from_utf8_lossy(&bytes);
        let imported = match payments.import_legacy(&text, clock) {
            Ok(imported) => imported,
            Err(Error::Thrown(_)) => return kept("refused"),
            Err(_) => return kept("write"),
        };
        crate::log::info(
            "payments: imported x402-receipts.json",
            serde_json::json!({ "imported": imported }),
        );
        let renamed = std::fs::rename(&file, &migrated)
            .and_then(|()| fsx::sync_rename(root, &migrated))
            .is_ok();
        if !renamed {
            crate::log::error(
                "payments: cannot rename x402-receipts.json",
                serde_json::json!({}),
            );
        }
        Legacy::Imported(imported, renamed)
    }
}

/// Today's stray branch: `file` removed beside a `.migrated`
/// ([`fsx::remove`]), logged as the reference logs it. Whether it went.
fn drop_stray(file: &Path) -> bool {
    drop_stray_of(&RECEIPTS, file)
}

/// [`drop_stray`] for `legacy`'s file, logged under its store.
pub(crate) fn drop_stray_of(legacy: &LegacyFile, file: &Path) -> bool {
    let removed = matches!(fsx::remove(file, || true), Ok(Some(_)));
    if removed {
        crate::log::info(
            &format!(
                "{}: dropped a stray {} (already migrated)",
                legacy.store, legacy.file
            ),
            serde_json::json!({}),
        );
    } else {
        crate::log::error(
            &format!("{}: cannot remove a stray {}", legacy.store, legacy.file),
            serde_json::json!({}),
        );
    }
    removed
}

/// The import's line for a file left in place, nothing imported.
fn not_imported(why: &str) {
    not_imported_of(&RECEIPTS, why);
}

/// [`not_imported`] for `legacy`'s file.
pub(crate) fn not_imported_of(legacy: &LegacyFile, why: &str) {
    crate::log::error(
        &format!("{}: {} not imported", legacy.store, legacy.file),
        serde_json::json!({ "reason": why }),
    );
}

/// A legacy file at the profile's `userData` root that a moved profile
/// hands over to the Freedom root before `confine` (design 0017, C5; design
/// 0015's D10 extends it to `publish-history.json`): its name, its name
/// once imported, the most its import reads, the test hooks' store name for
/// the copy's writes, and the store its log lines name. Only these fixed
/// names are ever logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyFile {
    pub file: &'static str,
    pub migrated: &'static str,
    pub max_bytes: usize,
    /// `FREEDOM_CORED_TEST_GRANT_WRITE_FAIL`'s store name for the copy.
    pub hooks: &'static str,
    /// The store whose import reads it, as its log lines name it.
    pub store: &'static str,
}

/// `x402-receipts.json`, imported into `payment-history.sqlite`.
pub const RECEIPTS: LegacyFile = LegacyFile {
    file: LEGACY_FILE,
    migrated: MIGRATED_FILE,
    max_bytes: MAX_LEGACY_BYTES,
    hooks: "receipts",
    store: "payments",
};

/// `publish-history.json`, imported into `publish-history.sqlite` (design
/// 0015, D10). The reference reads it whole (`publish-history.js`); the
/// core reads at most 16 MiB, as for the receipts, and leaves a larger file
/// in place, unread (the history serves without it). The legacy store kept
/// at most a few hundred entries.
pub const PUBLISH_HISTORY: LegacyFile = LegacyFile {
    file: fc_swarm_provider::stores::history::LEGACY_FILE,
    migrated: "publish-history.json.migrated",
    max_bytes: 16 << 20,
    hooks: "publish_history",
    store: "swarm_stores",
};

// The migrated name is the reference's: the legacy name and its suffix.
const _: () = assert!(
    PUBLISH_HISTORY.migrated.len()
        == PUBLISH_HISTORY.file.len() + fc_swarm_provider::stores::history::MIGRATED_SUFFIX.len()
);

/// What [`hand_over_legacy`] did with a moved profile's
/// `x402-receipts.json` (design 0017, C5), or [`hand_over_file`] with
/// another [`LegacyFile`] (design 0015, D10: `publish-history.json`), by
/// the step that decided it. The steps' texts name the receipts; each is
/// the same for any legacy file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handover {
    /// The profile's root and the Freedom root are one directory (the old
    /// layout): nothing done, and the import reads that root, as before.
    /// With [`Handover::Waiting`] and [`Handover::Copied`], the only
    /// outcomes the legacy import runs after ([`Handover::import`]).
    Same,
    /// Step 1: no `x402-receipts.json` at the profile's root, as the
    /// import's `metadata` finds it (a link followed, any error as absent).
    Absent,
    /// Step 2: a `.migrated` at the profile's root too: the stray removed
    /// there, or the removal failed (`false`), as the import's stray branch
    /// does. Nothing copied.
    Stray(bool),
    /// Step 3: not readable as the import reads it ([`read_file`]: a link,
    /// a directory, a special file, another user's, past
    /// [`MAX_LEGACY_BYTES`]): left at the root, unread and uncopied.
    Kept,
    /// Step 4: the Freedom root's `.migrated` holds exactly its bytes, so an
    /// earlier start's copy was imported: the original removed once the
    /// Freedom root's directory and that file were synced, or left
    /// (`false`) because the sync or the removal failed.
    Dropped(bool),
    /// Step 5: the Freedom root holds its copy, not imported yet: nothing
    /// copied again, and the import retries on the copy.
    Waiting,
    /// Step 6: a file in the Freedom root, under either name, that isn't
    /// this one's copy (other bytes, or one [`read_file`] refuses), even
    /// beside a copy or `.migrated` that is: every file left as it is.
    Conflict,
    /// Step 7: copied into the Freedom root with fc-store's atomic write,
    /// durably or not. The original stays at the profile's root.
    Copied(Done),
    /// Step 7's write failed: no copy, the profile's root untouched; the
    /// next start copies again.
    CopyFailed,
}

impl Handover {
    /// This start's import after the hand-over: at the profile's root when
    /// it is the Freedom root (the old layout, as before); at the Freedom
    /// root after a copy proved to hold the root file's bytes (step 5) or
    /// just made (step 7); and skipped for this run after every other step,
    /// so a file there that today's import wouldn't read is never imported,
    /// renamed or removed. After step 4 the Freedom root holds the
    /// `.migrated`, and at most a copy of the same bytes (anything else is
    /// step 6's), whose rows are imported already: nothing is left for the
    /// import there, and such a copy stays where it is.
    pub fn import(self, user_data_dir: &Path, grant_root: &Path) -> Import {
        match self {
            Handover::Same => Import::at(user_data_dir.to_path_buf()),
            Handover::Waiting | Handover::Copied(_) => Import::at(grant_root.to_path_buf()),
            Handover::Absent
            | Handover::Stray(_)
            | Handover::Kept
            | Handover::Dropped(_)
            | Handover::Conflict
            | Handover::CopyFailed => Import {
                root: grant_root.to_path_buf(),
                skip: true,
            },
        }
    }
}

/// Design 0017, C5: a moved profile's legacy receipts handed over from its
/// root (`user_data_dir`) to the Freedom root (`grant_root`), as a copy
/// the import then reads there, the original dropped only at a later start,
/// once the copy's `.migrated` shows the import committed. Run once per
/// start, while nothing else touches these names, before the payments
/// store is configured; [`Handover::import`] says where the import reads.
/// Nothing is done when both are one directory.
pub fn hand_over_legacy(user_data_dir: &Path, grant_root: &Path) -> Handover {
    hand_over_file(&RECEIPTS, user_data_dir, grant_root)
}

/// [`hand_over_legacy`] for `legacy`'s file (design 0015, D10:
/// [`PUBLISH_HISTORY`] too), its copy's writes failing under its own test
/// hooks' name.
pub fn hand_over_file(legacy: &LegacyFile, user_data_dir: &Path, grant_root: &Path) -> Handover {
    hand_over_of(
        legacy,
        user_data_dir,
        grant_root,
        &crate::testhooks::GrantWrite(legacy.hooks),
    )
}

/// What a file of that name in the Freedom root is, beside the profile's
/// root's bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Found {
    Missing,
    /// Exactly the profile's root's bytes.
    Same,
    /// Other bytes, or refused by [`read_file`].
    Other,
}

/// [`hand_over_legacy`], with `hooks` failing the copy's write steps, and
/// step 4's sync as its `flush`.
#[cfg(test)]
fn hand_over(user_data_dir: &Path, grant_root: &Path, hooks: &dyn Hooks) -> Handover {
    hand_over_of(&RECEIPTS, user_data_dir, grant_root, hooks)
}

/// [`hand_over`] for `legacy`'s file.
fn hand_over_of(
    legacy: &LegacyFile,
    user_data_dir: &Path,
    grant_root: &Path,
    hooks: &dyn Hooks,
) -> Handover {
    if same_dir(user_data_dir, grant_root) {
        return Handover::Same;
    }
    let original = user_data_dir.join(legacy.file);
    // 1. As the import's existence check finds it.
    if std::fs::metadata(&original).is_err() {
        return Handover::Absent;
    }
    // 2. A stray beside the profile's root's own `.migrated`: dropped there,
    //    as the import drops it. That `.migrated` never moves.
    if std::fs::metadata(user_data_dir.join(legacy.migrated)).is_ok() {
        return Handover::Stray(drop_stray_of(legacy, &original));
    }
    // 3. Read as the import reads it: anything refused stays.
    let bytes = match read_file(&original, legacy.max_bytes) {
        Read::Bytes(bytes) => bytes,
        Read::Missing => return Handover::Absent,
        Read::Unreadable | Read::Failed(_) => {
            not_imported_of(legacy, "unreadable");
            return Handover::Kept;
        }
    };
    let copy = grant_root.join(legacy.file);
    let marker = grant_root.join(legacy.migrated);
    let found = |path: &Path| match read_file(path, legacy.max_bytes) {
        Read::Missing => Found::Missing,
        Read::Bytes(theirs) if theirs == bytes => Found::Same,
        Read::Bytes(_) | Read::Unreadable | Read::Failed(_) => Found::Other,
    };
    let (marker_found, copy_found) = (found(&marker), found(&copy));
    // 6, before 4 and 5: either name holding something that isn't this
    //    file's copy is a conflict, even beside a copy or `.migrated` that
    //    is. Acting on the matching one would drop the original (step 4)
    //    or import beside a foreign `.migrated`, whose stray branch drops
    //    the copy unimported (step 5); the other file would be left for an
    //    import that reads what today's never would.
    if marker_found == Found::Other || copy_found == Found::Other {
        crate::log::error(
            &format!(
                "{}: {} conflicts with the Freedom root's; legacy import skipped",
                legacy.store, legacy.file
            ),
            serde_json::json!({}),
        );
        return Handover::Conflict;
    }
    // 4. An earlier copy imported: the original goes once the marker is
    //    durable, and stays for the next start if the sync fails.
    if marker_found == Found::Same {
        let synced = if hooks.fails(Step::Flush) {
            Err(std::io::Error::other("test hook: flush fails"))
        } else {
            sync_marker(grant_root, &marker)
        };
        if let Err(e) = synced {
            crate::log::error(
                &format!(
                    "{}: cannot sync {} in the Freedom root; the original stays",
                    legacy.store, legacy.migrated
                ),
                serde_json::json!({ "error": e.kind().to_string() }),
            );
            return Handover::Dropped(false);
        }
        let removed = matches!(fsx::remove(&original, || true), Ok(Some(_)));
        if removed {
            crate::log::info(
                &format!(
                    "{}: dropped {} at the profile's root (imported from its copy)",
                    legacy.store, legacy.file
                ),
                serde_json::json!({}),
            );
        } else {
            crate::log::error(
                &format!(
                    "{}: cannot remove {} at the profile's root",
                    legacy.store, legacy.file
                ),
                serde_json::json!({}),
            );
        }
        return Handover::Dropped(removed);
    }
    // 5. Copied already, not imported yet: the import retries on the copy.
    if copy_found == Found::Same {
        crate::log::info(
            &format!(
                "{}: {}'s copy in the Freedom root awaits its import",
                legacy.store, legacy.file
            ),
            serde_json::json!({}),
        );
        return Handover::Waiting;
    }
    // 7. The copy: a crashed copy's temps first (nothing else calls this
    //    for the name), then the bytes read, by fc-store's atomic write.
    if let Err(e) = fsx::remove_temps(grant_root, legacy.file) {
        crate::log::warn(
            &format!(
                "{}: cannot remove {}'s temp files in the Freedom root",
                legacy.store, legacy.file
            ),
            serde_json::json!({ "error": e.kind().to_string() }),
        );
    }
    match write_file(&copy, &bytes, hooks) {
        Ok(done) => {
            crate::log::info(
                &format!(
                    "{}: copied {} into the Freedom root",
                    legacy.store, legacy.file
                ),
                serde_json::json!({ "durable": done == Done::Durable }),
            );
            Handover::Copied(done)
        }
        Err(e) => {
            crate::log::error(
                &format!(
                    "{}: cannot copy {} into the Freedom root",
                    legacy.store, legacy.file
                ),
                serde_json::json!({ "error": e.kind().to_string() }),
            );
            Handover::CopyFailed
        }
    }
}

/// Whether `a` and `b` are one directory: the same path, or the same
/// once canonicalized.
fn same_dir(a: &Path, b: &Path) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

/// Step 4's sync, so the Freedom root's `.migrated` survives power loss
/// before the original goes: on Unix, `fsync` on that file, opened through
/// no link, then on its directory; on Windows, fc-store's flush of the
/// renamed file ([`fsx::sync_rename`], `FlushFileBuffers`), best effort as
/// fc-store documents it, where the directory's flush does nothing.
fn sync_marker(dir: &Path, marker: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        fsx::sync_rename(dir, marker)?;
    }
    #[cfg(not(windows))]
    {
        match fsx::open_regular(marker, false)? {
            fsx::Regular::File(file) => file.sync_all()?,
            fsx::Regular::Missing | fsx::Regular::Other => {
                return Err(std::io::Error::other("not a regular file"));
            }
        }
    }
    fsx::sync_dir(dir)
}

/// A row as better-sqlite3's `.all()` reads it: an object of its columns,
/// a BLOB cell answering `null`, and logged (0013's `payments-json-values`).
fn raw_row(row: &fc_wallet_state::payments::Row) -> Result<JsValue, Error> {
    let mut blobs = Vec::new();
    let props = COLUMNS
        .iter()
        .zip(row)
        .map(|(column, cell)| {
            let value = cell.to_js().unwrap_or_else(|| {
                blobs.push(*column);
                JsValue::Null
            });
            ((*column).into(), value)
        })
        .collect();
    if !blobs.is_empty() {
        crate::log::warn(
            "a payment row holds a blob: answered as null",
            serde_json::json!({ "columns": blobs }),
        );
    }
    Ok(JsValue::Object(props))
}

fn invalid() -> ErrorBody {
    ErrorBody::new(ErrorCode::InvalidArgument, "Invalid parameters")
}

/// `storage`, with the store and what failed: `busy` (another connection
/// holds the database past [`sqlite::BUSY_TIMEOUT`]), `unreadable` (not a
/// regular file the user owns, another schema, not WAL, or damaged) or `io` (any other failure, a failed write among them).
/// Nothing was written.
fn storage(kind: &str) -> ErrorBody {
    ErrorBody::new(
        ErrorCode::Storage,
        "The payment history could not be read or written",
    )
    .with_data(serde_json::json!({ "store": "payments", "kind": kind }))
}

/// Whether `error` is the history answering busy, or failing at once while
/// it is ([`Store::busy_until`]).
pub fn is_busy(error: &ErrorBody) -> bool {
    error.code == ErrorCode::Storage
        && error
            .data
            .as_ref()
            .is_some_and(|data| data["kind"] == "busy")
}

fn sqlite_kind(e: &rusqlite::Error) -> &'static str {
    use rusqlite::ErrorCode as Code;
    match e.sqlite_error_code() {
        Some(Code::DatabaseBusy | Code::DatabaseLocked) => "busy",
        Some(Code::DatabaseCorrupt | Code::NotADatabase) => "unreadable",
        _ => "io",
    }
}

fn open_failed(e: sqlite::Error) -> ErrorBody {
    crate::log::error(
        "payments: cannot open payment-history.sqlite",
        serde_json::json!({ "error": e.to_string() }),
    );
    storage(match &e {
        sqlite::Error::Refused | sqlite::Error::JournalMode(_) | sqlite::Error::Version(_) => {
            "unreadable"
        }
        sqlite::Error::Sqlite(e) => sqlite_kind(e),
        sqlite::Error::Io(_) => "io",
    })
}

impl From<Error> for ErrorBody {
    /// The reference's refusal is `invalid_argument` with its message, and
    /// its class in `data.name`, for main to throw again as it was.
    fn from(e: Error) -> Self {
        match e {
            Error::Thrown(thrown) => ErrorBody::new(ErrorCode::InvalidArgument, thrown.message)
                .with_data(serde_json::json!({ "name": thrown.name.as_str() })),
            Error::Sqlite(e) => storage(sqlite_kind(&e)),
            Error::TooLarge => {
                ErrorBody::new(ErrorCode::TooLarge, "The answer is too large to send")
                    .with_data(serde_json::json!({ "reason": "reply_too_large" }))
            }
            Error::UnsafeId => ErrorBody::new(
                ErrorCode::Storage,
                "The payment history's next row id is past what its readers count exactly",
            )
            .with_data(serde_json::json!({ "store": "payments", "reason": "row_id" })),
        }
    }
}

#[cfg(test)]
mod tests;
