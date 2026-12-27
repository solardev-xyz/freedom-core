//! What was published and paid with the app before this core (design 0021,
//! "`published`" and "`payments`"). Both are only history: they belong to no
//! wallet, and nothing is allowed by them.
//!
//! A database is made anew at each [`take`](History::take), all its rows in
//! one transaction, and read back.

use std::path::Path;

use fc_evm::U256;
use fc_swarm_provider::stores::history as publishes;
use fc_swarm_provider::stores::origin::permission_key;
use fc_wallet_state::{address_bytes, payments};
use rusqlite::types::Value;
use rusqlite::{Connection, TransactionBehavior, params_from_iter};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use super::feeds::is_reference;
use super::sites::{FORM, Left, Ms, ORIGIN, is_batch, numbered};
use crate::payments_store::DB_FILE;
use crate::secrets::io_kind;
use crate::sqlite::{self, Schema};
use crate::swarm::stores::{HISTORY_HOOKS, HISTORY_SCHEMA};
use crate::testhooks::grant_write_fails;
use crate::vault::OpError;

/// Older than those the core keeps.
const LIMIT: &str = "limit";

/// The origin of what the user published on the browser's own page.
const OWN_PAGE: &str = "freedom://publish";

/// One of the two databases.
pub struct Db {
    pub file: &'static str,
    schema: &'static Schema,
    insert: &'static str,
    /// Of its one table.
    all: &'static str,
    /// Its name for the test hooks.
    hooks: &'static str,
}

pub const PUBLISHED: Db = Db {
    file: publishes::FILE_NAME,
    schema: &HISTORY_SCHEMA,
    insert: publishes::INSERT_SQL,
    all: "SELECT * FROM publishes ORDER BY id",
    hooks: HISTORY_HOOKS,
};

pub const PAYMENTS: Db = Db {
    file: DB_FILE,
    schema: &crate::payments::SCHEMA,
    insert: payments::INSERT_SQL,
    all: "SELECT * FROM payments ORDER BY id",
    hooks: "payments",
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publish {
    kind: String,
    name: Option<String>,
    status: String,
    reference: Option<String>,
    tag: Option<Ms>,
    batch: Option<String>,
    origin: String,
    bytes: Option<Ms>,
    started_at_ms: Ms,
    completed_at_ms: Option<Ms>,
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payment {
    kind: String,
    chain_id: u64,
    tx_hash: String,
    from: String,
    to: String,
    /// The token's contract, or none for the chain's own coin.
    asset: Option<String>,
    symbol: String,
    decimals: u8,
    /// In the token's smallest unit, as decimal digits.
    amount: String,
    origin: Option<String>,
    status: String,
    created_at_ms: Ms,
    confirmed_at_ms: Option<Ms>,
    /// As the node gave them: `0x` and hex digits.
    gas_used: Option<String>,
    gas_price: Option<String>,
    failure_reason: Option<String>,
}

/// What the table has no column for.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Metadata<'a> {
    symbol: &'a str,
    decimals: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_reason: Option<&'a str>,
}

fn is_a_page(origin: &str) -> bool {
    permission_key(origin).as_deref() == Some(origin)
}

fn text(value: Option<String>) -> Value {
    value.map_or(Value::Null, Value::Text)
}

/// A number the file's readers can hold.
fn number(value: Option<Ms>) -> Value {
    value.map_or(Value::Null, |ms| Value::from(ms.0 as i64))
}

/// `0x` and at least one hex digit, as the decimal digits desktop writes.
fn quantity(value: Option<String>) -> Result<Value, &'static str> {
    let Some(value) = value else {
        return Ok(Value::Null);
    };
    let number = value.strip_prefix("0x").and_then(U256::parse_hex);
    number.map(|n| Value::Text(n.to_decimal())).ok_or(FORM)
}

trait Row: DeserializeOwned {
    /// Its cells after the id, in the table's order, or why it is left.
    fn cells(self) -> Result<Vec<Value>, &'static str>;
}

impl Row for Publish {
    fn cells(self) -> Result<Vec<Value>, &'static str> {
        let is_opened = match self.kind.as_str() {
            "data" | "files" | "feed-create" => true,
            "feed-update" | "feed-entry" | "chunk" | "soc" => false,
            _ => return Err(FORM),
        };
        let has_its_form = ["uploading", "completed", "failed"].contains(&self.status.as_str())
            && self.reference.as_deref().is_none_or(is_reference)
            && self.batch.as_deref().is_none_or(is_batch);
        if !has_its_form {
            return Err(FORM);
        }
        if self.origin != OWN_PAGE && !is_a_page(&self.origin) {
            return Err(ORIGIN);
        }
        let url = self.reference.as_ref().filter(|_| is_opened);
        let url = url.map(|reference| format!("bzz://{reference}"));
        Ok(vec![
            Value::Text(self.kind),
            text(self.name),
            Value::Text(self.status),
            text(self.reference),
            text(url),
            number(self.tag),
            text(self.batch),
            Value::Text(self.origin),
            number(self.bytes),
            number(Some(self.started_at_ms)),
            number(self.completed_at_ms),
            text(self.error),
        ])
    }
}

impl Row for Payment {
    fn cells(self) -> Result<Vec<Value>, &'static str> {
        let is_hash = |hash: &str| {
            let digits = hash.strip_prefix("0x").unwrap_or_default();
            digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        };
        let addresses = [Some(&self.from), Some(&self.to), self.asset.as_ref()];
        let has_its_form = ["wallet-send", "dapp-send"].contains(&self.kind.as_str())
            && ["pending", "confirmed", "failed"].contains(&self.status.as_str())
            && (1..=fc_approval::MAX_CHAIN_ID).contains(&self.chain_id)
            && is_hash(&self.tx_hash)
            && addresses
                .into_iter()
                .flatten()
                .all(|address| address_bytes(address).is_some())
            && U256::parse_decimal(&self.amount).is_some();
        if !has_its_form {
            return Err(FORM);
        }
        if !self.origin.as_deref().is_none_or(is_a_page) {
            return Err(ORIGIN);
        }
        let metadata = Metadata {
            symbol: &self.symbol,
            decimals: self.decimals,
            failure_reason: self.failure_reason.as_deref(),
        };
        let metadata = serde_json::to_string(&metadata).map_err(|_| FORM)?;
        Ok(vec![
            Value::Text(self.kind),
            Value::from(self.chain_id as i64),
            Value::Text(self.tx_hash),
            Value::Text(self.from),
            Value::Text(self.to),
            text(self.asset),
            Value::Text(self.amount),
            text(self.origin),
            Value::Null,
            Value::Text(self.status),
            number(Some(self.created_at_ms)),
            number(self.confirmed_at_ms),
            quantity(self.gas_used)?,
            quantity(self.gas_price)?,
            Value::Text(metadata),
        ])
    }
}

/// The rows of one of them.
pub struct History {
    db: Db,
    /// Each with its number, in the order they are written.
    rows: Vec<(usize, Vec<Value>)>,
    pub left: Vec<Left>,
}

impl History {
    fn new<R: Row>(db: Db, rows: &[Box<RawValue>]) -> History {
        let mut history = History {
            db,
            rows: Vec::new(),
            left: Vec::new(),
        };
        for (row, text) in numbered(rows) {
            let cells = serde_json::from_str::<R>(text.get()).map_err(|_| FORM);
            match cells.and_then(R::cells) {
                Ok(cells) => history.rows.push((row, cells)),
                Err(reason) => history.left.push(Left { row, reason }),
            }
        }
        history
    }

    /// The newest, as many as the core keeps.
    pub fn published(rows: &[Box<RawValue>]) -> History {
        const STARTED_AT: usize = 9;
        let mut history = History::new::<Publish>(PUBLISHED, rows);
        let started_at = |(_, cells): &(usize, Vec<Value>)| match cells.get(STARTED_AT) {
            Some(Value::Integer(at)) => *at,
            _ => 0,
        };
        history.rows.sort_by_key(started_at);
        let too_many = history.rows.len().saturating_sub(publishes::MAX_ROWS);
        let old = history.rows.drain(..too_many);
        history
            .left
            .extend(old.map(|(row, _)| Left { row, reason: LIMIT }));
        history.left.sort_by_key(|left| left.row);
        history
    }

    pub fn payments(rows: &[Box<RawValue>]) -> History {
        History::new::<Payment>(PAYMENTS, rows)
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Writes them into a new database. `may` is asked once, right before.
    pub fn take(&self, root: &Path, may: &dyn Fn() -> Result<(), OpError>) -> Result<(), OpError> {
        may()?;
        remove(root, &self.db)?;
        let fails = |step| match grant_write_fails(self.db.hooks, step) {
            true => Err(OpError::Storage("other")),
            false => Ok(()),
        };
        fails("write")?;
        let path = root.join(self.db.file);
        let mut conn = sqlite::open(&path, self.db.schema).map_err(failed)?;
        self.insert(&mut conn, &fails)?;
        let there = all(&conn, &self.db).map_err(|error| failed(error.into()))?;
        let is_there = there.len() == self.rows.len()
            && there
                .iter()
                .zip(&self.rows)
                .all(|(there, (_, cells))| there.get(1..) == Some(cells.as_slice()));
        is_there.then_some(()).ok_or(OpError::Storage("changed"))
    }

    fn insert(
        &self,
        conn: &mut Connection,
        fails: &dyn Fn(&'static str) -> Result<(), OpError>,
    ) -> Result<(), OpError> {
        let failed = |error: rusqlite::Error| failed(error.into());
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failed)?;
        {
            let mut insert = tx.prepare(self.db.insert).map_err(failed)?;
            for (_, cells) in &self.rows {
                insert.execute(params_from_iter(cells)).map_err(failed)?;
            }
        }
        fails("commit")?;
        tx.commit().map_err(failed)
    }
}

fn failed(error: sqlite::Error) -> OpError {
    crate::log::error(
        "a history of the old app can't be written",
        serde_json::json!({ "error": error.to_string() }),
    );
    match error {
        sqlite::Error::Io(error) => OpError::Storage(io_kind(&error)),
        _ => OpError::Storage("sqlite"),
    }
}

fn all(conn: &Connection, db: &Db) -> rusqlite::Result<Vec<Vec<Value>>> {
    let mut all = conn.prepare(db.all)?;
    let columns = all.column_count();
    let rows = all.query_map([], |row| (0..columns).map(|at| row.get(at)).collect())?;
    rows.collect()
}

/// Whether it is there, and whole. It isn't made here.
pub fn reads(root: &Path, db: &Db) -> bool {
    sqlite::open_made(&root.join(db.file), db.schema).is_ok_and(|conn| {
        let check = conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0));
        check.is_ok_and(|said| said == "ok") && all(&conn, db).is_ok()
    })
}

/// Its log goes first: beside a new database it would be another's.
pub fn remove(root: &Path, db: &Db) -> Result<(), OpError> {
    for suffix in ["-wal", "-shm", ""] {
        super::sites::remove_file(&root.join(format!("{}{suffix}", db.file)))?;
    }
    Ok(())
}
