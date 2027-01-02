//! `payment-history.sqlite`'s operations (design 0013, "Payment history"):
//! `fc_wallet_state::payments`' statements, run on the one connection
//! [`sqlite::open`] gives, and their rows read back as SQLite answers them.
//! Each operation is one of payment-history.js's functions; a write and its
//! read-back run in one immediate transaction, so `mark_dropped`'s and
//! `set_dropped_seen`'s check of the row and their write see no other
//! writer between them. A refusal ([`Thrown`]) comes before any statement
//! runs, as in the reference, whose checks and binder throw before its
//! driver steps.
//!
//! Every value comes as JSON, so nothing here binds a BigInt or a Buffer as
//! the reference's driver can. A BLOB cell the reference wrote (a caller
//! handed it a `Buffer`) answers its field as `null` in a record, the row
//! still listed, and is logged (design 0013's `payments-json-values`).
//!
//! The methods that call these, their callers, `store_moved` and the
//! import's files are `payments_store`'s.

use std::fmt;

use fc_json::JsValue;
use fc_wallet_state::payments::{self as codec, Bind, Cell, Row, Statement, Thrown};
use rusqlite::types::{ToSqlOutput, Value, ValueRef};
use rusqlite::{Connection, ToSql, Transaction, TransactionBehavior};

use crate::sqlite::Schema;

/// `payment-history.sqlite`'s schema, the reference's.
pub const SCHEMA: Schema = Schema {
    version: codec::SCHEMA_VERSION,
    ddl: codec::DDL,
};

#[derive(Debug)]
pub enum Error {
    /// The reference throws this, before anything is written.
    Thrown(Thrown),
    Sqlite(rusqlite::Error),
    /// The record a write answers wouldn't fit its reply: the write is
    /// rolled back (#697).
    TooLarge,
    /// One of the core's own rows would have an id past
    /// `Number.MAX_SAFE_INTEGER`, which no reader of the history can name
    /// exactly: the insert is rolled back (Codex's B4 on #802).
    UnsafeId,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Thrown(thrown) => write!(f, "{thrown}"),
            Error::Sqlite(e) => write!(f, "{e}"),
            Error::TooLarge => f.write_str("the record is too large to answer"),
            Error::UnsafeId => f.write_str("the row's id is past what JavaScript counts exactly"),
        }
    }
}

impl From<Thrown> for Error {
    fn from(thrown: Thrown) -> Self {
        Error::Thrown(thrown)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Sqlite(e)
    }
}

/// A bound value, as rusqlite takes it: the same SQLite type the reference's
/// driver binds.
struct Param<'a>(&'a Bind);

impl ToSql for Param<'_> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self.0 {
            Bind::Null => ToSqlOutput::Owned(Value::Null),
            Bind::Real(n) => ToSqlOutput::Owned(Value::Real(*n)),
            Bind::Text(text) => ToSqlOutput::Borrowed(ValueRef::Text(text.as_bytes())),
        })
    }
}

fn cell(value: ValueRef<'_>) -> Cell {
    match value {
        ValueRef::Null => Cell::Null,
        ValueRef::Integer(n) => Cell::Integer(n),
        ValueRef::Real(n) => Cell::Real(n),
        // V8 reads invalid UTF-8 with U+FFFD, as this does.
        ValueRef::Text(bytes) => Cell::Text(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => Cell::Blob(bytes.to_vec()),
    }
}

/// Every row a statement answers, each column as SQLite holds it.
fn rows(conn: &Connection, statement: &Statement) -> Result<Vec<Row>, Error> {
    let mut prepared = conn.prepare(&statement.sql)?;
    let columns = prepared.column_count();
    let mut found = prepared.query(rusqlite::params_from_iter(
        statement.params.iter().map(Param),
    ))?;
    let mut out = Vec::new();
    while let Some(row) = found.next()? {
        let mut cells = Vec::with_capacity(columns);
        for index in 0..columns {
            cells.push(cell(row.get_ref(index)?));
        }
        out.push(cells);
    }
    #[cfg(test)]
    tests::after_read_hook(&statement.sql);
    Ok(out)
}

/// The rows a statement changed.
fn run(conn: &Connection, statement: &Statement) -> Result<usize, Error> {
    let mut prepared = conn.prepare(&statement.sql)?;
    Ok(prepared.execute(rusqlite::params_from_iter(
        statement.params.iter().map(Param),
    ))?)
}

/// `rowToEntry(row)`, a BLOB cell answering `null`, and logged.
fn record(row: &Row) -> JsValue {
    let blobs: Vec<&str> = codec::COLUMNS
        .iter()
        .zip(row)
        .filter(|(_, cell)| matches!(cell, Cell::Blob(_)))
        .map(|(column, _)| *column)
        .collect();
    if !blobs.is_empty() {
        crate::log::warn(
            "a payment row holds a blob: answered as null",
            serde_json::json!({ "columns": blobs }),
        );
    }
    codec::record(row)
}

/// `rowToEntry(getById.get(id))`: the record, or `null`.
fn by_id(conn: &Connection, id: &JsValue) -> Result<JsValue, Error> {
    Ok(rows(conn, &codec::by_id(id)?)?
        .first()
        .map_or(JsValue::Null, record))
}

/// The row by `id`, as SQLite holds it.
fn row_by_id(conn: &Connection, id: &JsValue) -> Result<Option<Row>, Error> {
    Ok(rows(conn, &codec::by_id(id)?)?.into_iter().next())
}

/// `update(id, patch)`: `null` when no row changed, the row read back by
/// `id` otherwise.
fn update_in(
    tx: &Transaction<'_>,
    id: &JsValue,
    patch: &JsValue,
    now_ms: f64,
) -> Result<JsValue, Error> {
    let statement = codec::update(id, patch, now_ms)?;
    if run(tx, &statement)? == 0 {
        return Ok(JsValue::Null);
    }
    by_id(tx, id)
}

/// Whether a row's `metadata` names an intent: an `intentId` that is
/// neither absent nor `null`. A metadata text that isn't JSON names none, as
/// the core's own lookups read it (`json_valid`).
pub fn names_intent(metadata: Option<&JsValue>) -> bool {
    let intent = metadata.and_then(|metadata| metadata.get("intentId"));
    intent.is_some_and(|intent| !matches!(intent, JsValue::Null | JsValue::Undefined))
}

/// One `payment-history.sqlite`, through its one connection.
pub struct Payments {
    conn: Connection,
    /// The most a record a write answers may take once serialized: the
    /// room its request's reply has ([`Payments::set_row_room`]).
    row_room: usize,
}

impl Payments {
    pub fn new(conn: Connection) -> Self {
        Payments {
            conn,
            row_room: usize::MAX,
        }
    }

    /// The room the next write's answered record has.
    pub fn set_row_room(&mut self, room: usize) {
        self.row_room = room;
    }

    /// [`Payments::write`] for a write that answers the record it wrote:
    /// a record past the reply's room rolls the write back, so nothing is
    /// written that the caller can't be told of (#697).
    fn write_row(
        &mut self,
        f: impl FnOnce(&Transaction<'_>) -> Result<JsValue, Error>,
    ) -> Result<JsValue, Error> {
        let room = self.row_room;
        self.write(|tx| {
            let row = f(tx)?;
            if row.stringify().len() > room {
                return Err(Error::TooLarge);
            }
            Ok(row)
        })
    }

    fn write<T>(
        &mut self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// `append(entry)`: the record inserted.
    pub fn append(&mut self, entry: &JsValue, now_ms: f64) -> Result<JsValue, Error> {
        let statement = codec::append(entry, now_ms)?;
        self.write_row(|tx| {
            run(tx, &statement)?;
            #[expect(
                clippy::cast_precision_loss,
                reason = "better-sqlite3's lastInsertRowid, a JS number"
            )]
            let rowid = JsValue::Number(tx.last_insert_rowid() as f64);
            by_id(tx, &rowid)
        })
    }

    /// One of the core's own rows (design 0025, "The phone's and x402's
    /// rows"): `append`, but an id past `Number.MAX_SAFE_INTEGER` rolls the
    /// insert back before it commits, so no row is written that its caller
    /// couldn't name.
    pub fn append_own(&mut self, entry: &JsValue, now_ms: f64) -> Result<JsValue, Error> {
        const MAX_SAFE: i64 = (1 << 53) - 1;
        let statement = codec::append(entry, now_ms)?;
        self.write_row(|tx| {
            run(tx, &statement)?;
            let rowid = tx.last_insert_rowid();
            if !(1..=MAX_SAFE).contains(&rowid) {
                return Err(Error::UnsafeId);
            }
            #[expect(clippy::cast_precision_loss, reason = "a safe integer, checked above")]
            let rowid = JsValue::Number(rowid as f64);
            by_id(tx, &rowid)
        })
    }

    /// `update(id, patch)`.
    pub fn update(&mut self, id: &JsValue, patch: &JsValue, now_ms: f64) -> Result<JsValue, Error> {
        codec::update(id, patch, now_ms)?;
        self.write_row(|tx| update_in(tx, id, patch, now_ms))
    }

    /// `markConfirmed(id, receipt)`.
    pub fn mark_confirmed(
        &mut self,
        id: &JsValue,
        receipt: &JsValue,
        now_ms: f64,
    ) -> Result<JsValue, Error> {
        let patch = codec::confirmed_patch(receipt)?;
        self.update(id, &patch, now_ms)
    }

    /// `markFailed(id, info)`.
    pub fn mark_failed(
        &mut self,
        id: &JsValue,
        info: &JsValue,
        now_ms: f64,
    ) -> Result<JsValue, Error> {
        let patch = codec::failed_patch(info)?;
        self.update(id, &patch, now_ms)
    }

    /// `markDropped(id)`: only a row still pending, read and written in one
    /// transaction.
    pub fn mark_dropped(&mut self, id: &JsValue, now_ms: f64) -> Result<JsValue, Error> {
        codec::by_id(id)?;
        self.write_row(|tx| {
            let existing = row_by_id(tx, id)?;
            match codec::dropped_patch(existing.as_ref()) {
                Some(patch) => update_in(tx, id, &patch, now_ms),
                None => Ok(JsValue::Null),
            }
        })
    }

    /// The repoll's write (`setDroppedSeenAt`): only a row still pending,
    /// read and written in one transaction. The record written, or `null`
    /// when nothing was. Its answer is `{}`, the record unanswered, so the
    /// record isn't held to a reply's room.
    pub fn set_dropped_seen(
        &mut self,
        id: &JsValue,
        seen_at: &JsValue,
        now_ms: f64,
    ) -> Result<JsValue, Error> {
        codec::by_id(id)?;
        self.write(|tx| {
            let current = row_by_id(tx, id)?;
            match codec::dropped_seen_patch(current.as_ref(), seen_at) {
                Some(patch) => update_in(tx, id, &patch, now_ms),
                None => Ok(JsValue::Null),
            }
        })
    }

    /// The core's own sweep's write of a row without an intent (design
    /// 0025, "Following a payment"): `mark_dropped`, or with `seen_at`
    /// `set_dropped_seen`. Only while the row, read in the write's own
    /// transaction, is still pending and still the one the sweep read, as
    /// `still` says of its record: main may write such a row while the
    /// sweep's reads are out. The record written, or `null`.
    pub fn sighting(
        &mut self,
        id: &JsValue,
        seen_at: Option<&JsValue>,
        still: impl FnOnce(&JsValue) -> bool,
        now_ms: f64,
    ) -> Result<JsValue, Error> {
        codec::by_id(id)?;
        let write = |tx: &Transaction<'_>| {
            let existing = row_by_id(tx, id)?;
            if !existing
                .as_ref()
                .is_some_and(|row| still(&codec::record(row)))
            {
                return Ok(JsValue::Null);
            }
            let patch = match seen_at {
                None => codec::dropped_patch(existing.as_ref()),
                Some(seen_at) => codec::dropped_seen_patch(existing.as_ref(), seen_at),
            };
            match patch {
                Some(patch) => update_in(tx, id, &patch, now_ms),
                None => Ok(JsValue::Null),
            }
        };
        // A sighting's record is answered to no one, so it isn't held to a
        // reply's room (`set_dropped_seen`).
        match seen_at {
            None => self.write_row(write),
            Some(_) => self.write(write),
        }
    }

    /// The core's own write of the row `id` (design 0025, "The phone's and
    /// x402's rows"): `change` is given the record as the write's own
    /// transaction reads it, and answers the patch to write, or none to
    /// leave it. The record written, or `null` when nothing was: no row by
    /// that id, or `change` left it.
    pub fn rewrite(
        &mut self,
        id: &JsValue,
        change: impl FnOnce(&JsValue) -> Option<JsValue>,
        now_ms: f64,
    ) -> Result<JsValue, Error> {
        codec::by_id(id)?;
        self.write_row(|tx| {
            let Some(row) = row_by_id(tx, id)? else {
                return Ok(JsValue::Null);
            };
            match change(&codec::record(&row)) {
                Some(patch) => update_in(tx, id, &patch, now_ms),
                None => Ok(JsValue::Null),
            }
        })
    }

    /// The core's own writes of the rows `found` answers, in its order, in
    /// one transaction: `change` is given each record as that transaction
    /// reads it, and answers the patch to write, or none to leave it. With
    /// `first`, only the first row it changes. The records written.
    pub fn rewrite_found(
        &mut self,
        found: &Statement,
        mut change: impl FnMut(&JsValue) -> Option<JsValue>,
        first: bool,
        now_ms: f64,
    ) -> Result<Vec<JsValue>, Error> {
        let room = self.row_room;
        self.write(|tx| {
            let mut written = Vec::new();
            for row in rows(tx, found)? {
                let record = codec::record(&row);
                let Some(patch) = change(&record) else {
                    continue;
                };
                let id = record.get("id").cloned().unwrap_or(JsValue::Null);
                let row = update_in(tx, &id, &patch, now_ms)?;
                if row.stringify().len() > room {
                    return Err(Error::TooLarge);
                }
                written.push(row);
                if first {
                    break;
                }
            }
            Ok(written)
        })
    }

    /// The records `found` answers, in its order.
    pub fn found(&mut self, found: &Statement) -> Result<Vec<JsValue>, Error> {
        Ok(rows(&self.conn, found)?.iter().map(record).collect())
    }

    /// The repoll's read: every pending row, oldest first.
    pub fn pending(&mut self) -> Result<Vec<Row>, Error> {
        rows(&self.conn, &codec::pending())
    }

    /// `getRecent(filters)`.
    pub fn get_recent(&mut self, filters: &JsValue) -> Result<Vec<JsValue>, Error> {
        Ok(rows(&self.conn, &codec::get_recent(filters)?)?
            .iter()
            .map(record)
            .collect())
    }

    /// The rows of an app's own payments ([`codec::of_intents`]).
    pub fn of_intents(&mut self, intent: Option<&str>) -> Result<Vec<JsValue>, Error> {
        let found = rows(&self.conn, &codec::of_intents(intent))?;
        Ok(found.iter().map(record).collect())
    }

    /// `getById(id)`.
    pub fn get_by_id(&mut self, id: &JsValue) -> Result<JsValue, Error> {
        by_id(&self.conn, id)
    }

    /// `getCount(filters)`.
    pub fn get_count(&mut self, filters: &JsValue) -> Result<JsValue, Error> {
        let found = rows(&self.conn, &codec::get_count(filters)?)?;
        let count = found
            .first()
            .and_then(|row| row.first())
            .and_then(Cell::to_js);
        Ok(count.unwrap_or(JsValue::Number(0.0)))
    }

    /// `clear()`: the rows deleted.
    pub fn clear(&mut self) -> Result<usize, Error> {
        self.write(|tx| run(tx, &codec::clear()))
    }

    /// The import's rows (`migrateFromJson`, inside its file checks): each
    /// entry of `text` not imported already, in one transaction. A refusal
    /// imports nothing, and the caller then leaves the file in place.
    /// `clock` is called once for each entry without a finite `settledAt`,
    /// as the reference calls `Date.now()`, so each such row has its own
    /// time.
    pub fn import_legacy(
        &mut self,
        text: &str,
        mut clock: impl FnMut() -> f64,
    ) -> Result<usize, Error> {
        let entries = codec::legacy_entries(text)?;
        if entries.is_empty() {
            return Ok(0);
        }
        self.write(|tx| {
            let mut imported = 0;
            for entry in &entries {
                let legacy = codec::legacy_row(entry, &mut clock)?;
                if rows(tx, &codec::legacy_rows())?
                    .iter()
                    .any(|row| legacy.imported_as(row))
                {
                    continue;
                }
                run(tx, &legacy.insert())?;
                imported += 1;
            }
            Ok(imported)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
