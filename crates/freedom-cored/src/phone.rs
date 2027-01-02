//! Phone jobs in the daemon (design 0012, "Phone jobs" and "Unverified
//! payments"; PHN-1). The decisions are `fc_approval::phone`'s; this module
//! wires them to the callers, the approvals, the chain thread, the clocks
//! and `phone-payments.json`.
//!
//! - **`phone.job { account, address, method, payload, authorization?,
//!   target, expect? }`:** `method` is `message`, `typed_data` or `transaction`, and
//!   `payload` is `sign.message`'s, `sign.typed_data`'s or
//!   `sign.transaction`'s params without the key (a transaction's nonce
//!   optional, as the phone picks its own). The authorization is checked as
//!   `sign.*` checks it, a presented token burnt however the request ends;
//!   a standing rule judges a send as a phone's. `address` is the phone
//!   account's: main's word while main owns `vault-meta.json`; once
//!   `vault_meta` is moved (G20), `account` must be a phone's record
//!   (`remote`) and `address` its address, agreeing when ethers'
//!   `getAddress` gives both the same, or the job is refused
//!   (`invalid_argument`) before anything is spent; so is an address past
//!   20 bytes, which no phone signs for. `expect: { address, kind }`, and
//!   the address a token the core minted binds, must be the phone
//!   account's, or `signer_changed` (design 0013, "The expected signer").
//!   A payment's slot, and its site's bound, are checked before the
//!   authorization is spent. The reply is `{ job, expires_in_ms, request: {
//!   method, params } }`, the JSON-RPC request to relay.
//! - **`phone.sent { job, sender }`** → `{}`, and **`phone.result { job,
//!   sender, result | error }`**: only from the job's `target`. A
//!   signature's answer is checked at once. A payment's hash is read on the
//!   job's chain (`eth_getTransactionByHash`, through the chain thread)
//!   before the reply: visible and the same, `verified`; visible and
//!   different, refused with the transaction's fields; otherwise
//!   `unverified` once its record is saved, or `unknown` with `durable:
//!   false` if any stage of the save failed.
//! - **A Safe owner's job** (design 0016, "Phone owners"; C2): opened by
//!   `safe.sign_owner` or `safe.message_sign` for a Safe's phone owner,
//!   after the Safe's reads ([`Phone::open_safe`]), rather than by
//!   `phone.job`: its authority is the pending SafeTx's proposal mark or
//!   the message session, recorded as the kind [`SAFE_OWNER`] with no site
//!   and no token, and it binds the SafeTx's or SafeMessage's hash and
//!   fc-safe's typed data. Its `phone.result` checks a signature as every
//!   phone signature is checked, then hands it, `v` read as 27 or 28, to
//!   the Safe methods ([`Phone::take_safe_answers`]), which append it to
//!   the entry or the session the step read and answer `{ state }`. An
//!   error, a refused signature or the job taken in any other way ends the
//!   Safe's hold all the same. A message session cancelled meanwhile
//!   discards the job ([`Phone::discard`]): `phone.sent` is refused.
//! - **The records** live in `phone-payments.json`, beside the four
//!   permission files, written by 0001's single-file write. A start reads
//!   them (a damaged file is renamed aside and `phone.lost` sent), ends
//!   each past its day as `unknown`, and rechecks the rest at once, then
//!   after 5 s, doubling up to 10 minutes. A read the OS fails (no
//!   permission, another program's hold, a disk error) says nothing about
//!   the file, which may be whole: tried again for a moment, it is then
//!   left as it is, `phone.lost` unsent, and the records are unread.
//!   Nothing writes the file then, and a payment's `phone.job`, whose answer
//!   would be recorded, reads it again first and is refused (`storage`)
//!   while it still fails. Each ends with one
//!   `phone.checked { job, outcome }`: `verified`, `mismatch` with the
//!   transaction's fields, or `unknown`.
//! - **The rows** (design 0025, "A phone's row"; DSK-6c): on a desktop core
//!   that sends the payments (`sends`), the core writes a payment's history
//!   row, and main none. `phone.job` takes `row { kind?, origin?, metadata?
//!   }` as `send.start` does, a page's job its display members only (its
//!   kind is `dapp-send`, its origin the page's key). In the step of an
//!   answer with a hash, before its reply, the row is written from the job
//!   and the chain's read: `pending` for `verified`, `unverified` with
//!   `metadata.phoneCheck { state, job, answeredAt }`, or `unknown` with
//!   `durable: false` where the record's save failed; the reply gains
//!   `payment_id`, the row's id or `null`, and an `unverified` answer whose
//!   row can't be written is told as `unknown`. A check ends the row
//!   waiting on its job, in one transaction and only while it waits, where
//!   `phone.checked` went to main: `pending`, `wrong-transaction` with its
//!   `code` and `observed`, or `unknown`; a damaged file, where `phone.lost`
//!   went, ends every `unverified` row `unknown` with `lost: true`. A row
//!   still `unverified` a day and 10 minutes after its answer ends
//!   `unknown` on a deadline of the core's own, read from the history at
//!   the start and kept at each `unverified` row written; at the start, an
//!   `unverified` row with no job, an earlier build's, ends `unknown`. No
//!   `phone.checked` or `phone.lost` goes to main then.
//! - **Decided once** (Codex's rounds 2 and 3 on #802): what a check finds
//!   (the transaction verified, another one, the record's day over, judged
//!   by the wall clock as its read comes back) is decided once, on its
//!   record in `phone-payments.json`, and only once that save is durable is
//!   a rule granted or the history written; a save that fails decided
//!   nothing, and the check comes again. Where the history can't take the
//!   row's end, only that write is tried again, with what was decided and
//!   when, backing off while the history is busy. A damaged records file's
//!   loss is written, with when it was found, into the fresh file that takes
//!   its place (its bytes kept aside first), and its rows are ended only
//!   while the records read: a row of a job the records hold isn't one.
//!
//! Everything runs inline on the event loop, as the approval methods do.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use fc_approval::phone::{
    self, Authorized, Binds, Decided, ErrorAnswer, Fields, JobId, Mapped, Observed, OpenRefusal,
    Payment, PhoneJobs, Record, Refusal, Taken, WaitingRule,
};
use fc_approval::standing::AccountKind;
use fc_chain::machine::ReadOptions;
use fc_evm::{Transaction, to_hex};
use fc_json::JsValue;
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_protocol::message::{Context, PageContext};
use fc_store::file::{self, Read as FileRead};
use fc_store::fsx::{self, Done};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use std::path::Path;
use zeroize::Zeroizing;

use crate::accounts::Account;
use crate::approvals::{After, Approvals, Clocks, Narrowed, Remember, Signed};
use crate::payments_store::{Own, PendingRow};
use crate::rng::OsRng;
use crate::testhooks::GrantWrite;
use crate::vault::{Out, error_payload, event_payload};

/// What a payment's `phone.job` reads while the records' file can't be read.
pub const RECORDS_UNREAD: &str = "The phone payments could not be read";

/// The methods this module serves.
pub const METHODS: [&str; 3] = ["phone.job", "phone.sent", "phone.result"];

/// The file, in `grant_root`.
pub const FILE_NAME: &str = "phone-payments.json";

/// The test hooks' name for the file's writes.
const STORE: &str = "phone";

/// The kind a Safe owner's job records (design 0016, "Phone owners"): its
/// authority is the Safe's step, the proposal mark or the message session,
/// with no token.
pub const SAFE_OWNER: &str = "safe-owner";

/// A Safe owner's job answered (design 0016, "Phone owners"), for the Safe
/// methods: the job, and the `phone.result` request that took it, with the
/// phone's signature checked against the job (65 bytes, `v` 27 or 28, a low
/// `s`, recovering to the owner over the bound hash), or none when the job
/// ended without one (an error, a refused signature), whose reply this
/// module sent. Either way the Safe's hold on the job ends.
pub struct SafeAnswer {
    pub job: JobId,
    pub request: u64,
    pub signature: Option<[u8; 65]>,
}

/// A Safe owner's job opened: its reply's members.
pub struct SafeJob {
    pub job: JobId,
    pub expires_in_ms: u64,
    /// The JSON-RPC request to relay, `{ method, params }`.
    pub request: Value,
}

/// A payment's read, answer or recheck, has this long (*inferred*).
const READ_DEADLINE_MS: u64 = 20_000;

/// Rechecks in flight at once (*inferred*); the rest wait their turn.
const MAX_RECHECK_READS: usize = 16;

/// How long past its answer an `unverified` row ends `unknown` (design 0025,
/// "A phone's row"): the records' day and `tx-recorder.js`'s margin
/// (`PHONE_CHECK_WINDOW_MS`, `PHONE_DEADLINE_MARGIN_MS`), after which no
/// record of the core's can still report it.
const ROW_DEADLINE_MS: u64 = phone::CHECK_WINDOW_MS + 10 * 60 * 1000;

/// What a job keeps until its answer: its authorization's effect, and for a
/// payment on a desktop core that writes its row, the row's kind, origin and
/// main's display members.
pub struct Extra {
    after: After,
    row: Option<JobRow>,
}

impl Extra {
    fn of(after: After) -> Self {
        Extra { after, row: None }
    }
}

/// A payment's row as the job names it (design 0025, "A phone's row").
struct JobRow {
    kind: &'static str,
    origin: Option<String>,
    metadata: Map<String, Value>,
}

/// Whether the core writes the payments' rows, as the hello said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Before the hello said: a damaged file's `phone.lost` waits.
    Unsaid,
    /// Main writes the rows: each check goes to it as `phone.checked`.
    Events,
    /// The core writes them (design 0025, Q35).
    Rows,
}

/// An answer's row the history was too busy to take, and what follows
/// once it is written.
struct Unwritten {
    entry: Value,
    follow: Follow,
}

/// What follows an answer's row once written.
enum Follow {
    /// Verified: its receipt is read, as a sent payment's.
    Receipt,
    /// Unverified: its deadline is kept, from its answer.
    Deadline(u64),
    Nothing,
}

/// How a record's check ended.
enum Checked {
    Verified { rule: Option<Value> },
    Mismatch { reason: &'static str, seen: Value },
    Unknown,
}

/// The wall clock, as the vault reads it (the test hooks' included).
fn wall_now() -> u64 {
    let wall_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        });
    crate::testhooks::wall_clock(wall_ms)
}

/// One of the core's own chain reads, for the chain thread.
pub struct ChainRead {
    pub tag: u64,
    pub chain_id: u64,
    pub method: &'static str,
    pub params: String,
    /// Whom it asks, and with what it is answered.
    pub options: ReadOptions,
    pub deadline_ms: u64,
}

/// A record's place in the recheck schedule.
struct Waiting {
    job: JobId,
    due: Instant,
    /// The last wait, for the doubling; `None` before the first.
    previous: Option<u64>,
    reading: bool,
}

/// A read in flight.
enum Pending {
    /// `phone.result`'s, before its reply.
    Answer {
        request: u64,
        taken: Box<Taken<Extra>>,
        hash: [u8; 32],
        fields: Fields,
        answered_at: u64,
    },
    /// A record's recheck.
    Recheck { job: JobId },
}

/// What a read found.
enum Lookup {
    Visible(Value),
    /// Not visible, or the read failed.
    NotVisible,
}

/// How a save of the file went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Saved {
    Durable,
    /// Any stage failed, the directory's flush included.
    NotDurable,
}

/// The phone jobs and the payments' records.
pub struct Phone {
    jobs: PhoneJobs<Extra>,
    path: Option<PathBuf>,
    waiting: Vec<Waiting>,
    reads: BTreeMap<u64, Pending>,
    next_tag: u64,
    events: Vec<Zeroizing<Vec<u8>>>,
    first_recheck_ms: u64,
    /// The Safe owners' jobs answered since the last
    /// [`Phone::take_safe_answers`].
    safe_answers: Vec<SafeAnswer>,
    /// The OS failed the file's read at the hello and at every try since:
    /// no records are known, and nothing writes the file ([module
    /// docs](self)).
    unread: bool,
    /// While unread, when the file is read again of itself, and the wait
    /// before the next try (the rechecks' 5 s, doubling to 10 minutes), so
    /// its records are rechecked without a payment's job to read it.
    reread: Option<(Instant, u64)>,
    mode: Mode,
    /// A damaged records file's loss whose rows aren't ended yet (design
    /// 0025), where `phone.lost` would have gone: when it was found, the
    /// rows' `checkedAt`. Kept in the records file, beside the records.
    lost: Option<u64>,
    /// When the decided records' rows, and a loss's, are written next.
    retry: Option<Instant>,
    /// Answers' rows the history was too busy to take (Codex's E2 on
    /// #802), in order: written before anything else once it is free, at
    /// most one for each slot. The reply named none (0025's fallback).
    unwritten: Vec<Unwritten>,
    /// The file was found damaged before the hello said who writes the
    /// rows: it is read again once it has.
    damaged_unsaid: bool,
    /// When the history's `unverified` rows are read next, for the earliest
    /// one's deadline ([`ROW_DEADLINE_MS`]); none while none waits.
    deadline: Option<Instant>,
    /// The history's `unverified` rows were read once in this start: those
    /// with no job end then.
    resumed: bool,
}

impl Default for Phone {
    fn default() -> Self {
        Self::new()
    }
}

fn invalid(message: impl Into<String>) -> ErrorBody {
    ErrorBody::new(ErrorCode::InvalidArgument, message.into())
}

fn not_authorized(reason: &str, message: &str, extra: Option<(&str, Value)>) -> ErrorBody {
    let mut data = Map::new();
    data.insert("reason".into(), reason.into());
    if let Some((key, value)) = extra {
        data.insert(key.into(), value);
    }
    ErrorBody::new(ErrorCode::NotAuthorized, message).with_data(Value::Object(data))
}

fn refusal(refusal: Refusal) -> ErrorBody {
    match refusal {
        Refusal::UnknownJob => not_authorized(refusal.reason(), "no such phone job", None),
        Refusal::Settled => not_authorized(
            refusal.reason(),
            "this phone job was answered already",
            None,
        ),
        Refusal::Expired { outcome_unknown } => not_authorized(
            refusal.reason(),
            "this phone job timed out",
            outcome_unknown.then(|| ("outcome", json!("unknown"))),
        ),
        Refusal::WrongSender => not_authorized(
            refusal.reason(),
            "this phone job was sent to another window",
            None,
        ),
        Refusal::Discarded => not_authorized(
            refusal.reason(),
            "this phone job's request was discarded",
            None,
        ),
    }
}

/// The params object, with exactly the given members.
fn object<'a>(
    params: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>, ErrorBody> {
    let object = params
        .as_object()
        .ok_or_else(|| invalid("Invalid parameters"))?;
    if let Some(unknown) = object
        .keys()
        .find(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(invalid(format!(
            "unknown field {}",
            fc_evm::shortened(unknown)
        )));
    }
    if let Some(missing) = required.iter().find(|key| !object.contains_key(**key)) {
        return Err(invalid(format!("missing field {missing}")));
    }
    Ok(object)
}

fn string<'a>(object: &'a Map<String, Value>, field: &str) -> Result<&'a str, ErrorBody> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("{field}: expected a string")))
}

/// A webContents id: a non-negative integer.
fn web_contents(object: &Map<String, Value>, field: &str) -> Result<u64, ErrorBody> {
    object
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid(format!("{field}: expected a webContents id")))
}

fn job_id(object: &Map<String, Value>) -> Result<JobId, ErrorBody> {
    JobId::parse(string(object, "job")?).ok_or_else(|| invalid("job: expected a job id"))
}

/// `phone.result`'s `error`: `{ rpc_code?, code?, message? }`.
fn error_answer(value: &Value) -> Result<ErrorAnswer, ErrorBody> {
    let fields = object(value, &[], &["rpc_code", "code", "message"])?;
    let rpc_code = match fields.get("rpc_code") {
        None => None,
        Some(code) => Some(
            code.as_i64()
                .ok_or_else(|| invalid("rpc_code: expected an integer"))?,
        ),
    };
    let text = |field: &str| match fields.get(field) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(invalid(format!("{field}: expected a string"))),
    };
    Ok(ErrorAnswer {
        rpc_code,
        code: text("code")?,
        message: text("message")?,
    })
}

fn reply<R: serde::Serialize>(id: u64, result: &R) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
    let mut payload = Zeroizing::new(Vec::with_capacity(256));
    fc_protocol::message::write_result(&mut *payload, id, result)
        .map_err(|_| crate::vault::internal())?;
    Ok(payload)
}

/// The typed data a phone signs: the core's view's `types`, `domain`,
/// `primary_type` and `message`, as ethers' `getPayload` gives them, under
/// `eth_signTypedData_v4`'s names, byte for byte as the view wrote them.
pub(crate) fn typed_payload(view: &str) -> Result<String, ErrorBody> {
    #[derive(Deserialize)]
    struct View<'a> {
        #[serde(borrow)]
        types: &'a RawValue,
        #[serde(borrow)]
        domain: &'a RawValue,
        #[serde(borrow)]
        primary_type: &'a RawValue,
        #[serde(borrow)]
        message: &'a RawValue,
    }
    let view: View<'_> = serde_json::from_str(view).map_err(|_| crate::vault::internal())?;
    Ok(format!(
        r#"{{"types":{},"domain":{},"primaryType":{},"message":{}}}"#,
        view.types.get(),
        view.domain.get(),
        view.primary_type.get(),
        view.message.get()
    ))
}

/// A job's transaction, read as `sign.transaction` reads one, its nonce
/// optional.
fn job_tx(value: &Value) -> Result<Transaction, ErrorBody> {
    let fields = value
        .as_object()
        .ok_or_else(|| invalid("tx: expected an object"))?;
    let parsed = if fields.contains_key("nonce") {
        Transaction::from_json(value)
    } else {
        let mut with_nonce = fields.clone();
        with_nonce.insert("nonce".into(), Value::String("0".into()));
        Transaction::from_json(&Value::Object(with_nonce))
    };
    parsed.map_err(|e| invalid(e.to_string()))
}

impl Phone {
    pub fn new() -> Self {
        Phone {
            jobs: PhoneJobs::new(),
            path: None,
            waiting: Vec::new(),
            reads: BTreeMap::new(),
            next_tag: 1,
            events: Vec::new(),
            first_recheck_ms: crate::testhooks::phone_recheck_ms(phone::FIRST_RECHECK_MS),
            safe_answers: Vec::new(),
            unread: false,
            reread: None,
            mode: Mode::Unsaid,
            lost: None,
            retry: None,
            unwritten: Vec::new(),
            damaged_unsaid: false,
            deadline: None,
            resumed: false,
        }
    }

    /// The hello's word: on a desktop core that sends the payments, the core
    /// writes a phone payment's row, and no `phone.checked` or `phone.lost`
    /// goes to main (design 0025, Q35). Its history is read at the next
    /// tick, for the rows the last start left.
    pub fn set_rows(&mut self, rows: bool) {
        self.mode = match rows {
            true => Mode::Rows,
            false => Mode::Events,
        };
        let now = Instant::now();
        if rows {
            self.deadline = Some(now);
            self.retry = Some(now);
        } else if self.lost.take().is_some() {
            // A loss a run that wrote the rows left: main ends them now.
            self.events.push(event_payload("phone.lost", &json!({})));
            self.save();
        }
        // A damaged file found before this: dealt with as this run does.
        if std::mem::take(&mut self.damaged_unsaid) {
            self.load(file::read_file, now);
        }
    }

    fn rows(&self) -> bool {
        self.mode == Mode::Rows
    }

    /// The longest the core waits before it reads the wall clock again for
    /// a row's deadline: the rechecks' longest wait.
    fn deadline_wait_cap(&self) -> u64 {
        self.first_recheck_ms
            .saturating_mul(phone::MAX_RECHECK_MS / phone::FIRST_RECHECK_MS)
    }

    /// When the rows are read again for a deadline at `due`, the wall
    /// clock's, now at `wall_ms`: then, or the cap sooner.
    fn deadline_at(&self, due: u64, wall_ms: u64) -> Instant {
        let wait = due.saturating_sub(wall_ms).min(self.deadline_wait_cap());
        Instant::now() + Duration::from_millis(wait)
    }

    /// After a write the history didn't take: the next try once the store
    /// says the history isn't busy, and no sooner than the first recheck's
    /// wait (Codex's C7, E1 and E2 on #802).
    fn retry_later(&mut self, own: &Own<'_>) {
        let later = Instant::now() + Duration::from_millis(self.first_recheck_ms);
        let at = own
            .store
            .busy_until()
            .map_or(later, |until| until.max(later));
        self.retry = Some(at);
    }

    /// An answer's row (design 0025, "A phone's row"): written now, its id;
    /// or, where the history is busy, kept in order and written once it is
    /// free, the reply naming none (0025's fallback). Rows kept before it go
    /// first. One the history can't take for another reason is logged and
    /// left out, as before.
    fn write_answer_row(
        &mut self,
        own: &mut Own<'_>,
        entry: Value,
        follow: Follow,
        wall_ms: u64,
    ) -> Option<i64> {
        if self.unwritten.is_empty() {
            match write_row(own, &entry) {
                Ok(written) => {
                    self.followed(own, &written, &follow, wall_ms);
                    return written.get("id").and_then(crate::payments_store::whole);
                }
                Err(error) if !crate::payments_store::is_busy(&error) => return None,
                Err(_) => {}
            }
        }
        if self.unwritten.len() < phone::MAX_SLOTS {
            self.unwritten.push(Unwritten { entry, follow });
        } else {
            crate::log::error(
                "a phone payment's row can't be kept for a busy history: left out",
                json!({}),
            );
        }
        self.retry_later(own);
        None
    }

    /// What follows an answer's row once written: its receipt read, or its
    /// deadline kept.
    fn followed(&mut self, own: &mut Own<'_>, written: &JsValue, follow: &Follow, wall_ms: u64) {
        match follow {
            Follow::Receipt => own.noted.pending.extend(PendingRow::of(written)),
            Follow::Deadline(answered_at) => {
                let due = answered_at.saturating_add(ROW_DEADLINE_MS);
                let at = self.deadline_at(due, wall_ms);
                self.deadline = Some(self.deadline.map_or(at, |next| next.min(at)));
            }
            Follow::Nothing => {}
        }
    }

    /// Record `job`'s check decided as `decided` (design 0025): on its
    /// record, saved. Whether that is durable: a save that fails decided
    /// nothing, the record is as it was, and its check comes again. Only
    /// then is a rule granted or the history written.
    fn record_decision(&mut self, job: &JobId, decided: &Decided) -> bool {
        let record = self.jobs.records().iter().find(|r| r.job == *job).cloned();
        let Some(mut record) = record else {
            return false;
        };
        record.decided = Some(decided.clone());
        // Within the records' bound, as a read holds it (Codex's C6).
        if phone::record_len(&record) > phone::MAX_RECORD_BYTES {
            crate::log::error(
                "a phone check's record would be too large: undecided",
                json!({}),
            );
            return false;
        }
        self.jobs.set_decided(job, Some(decided.clone()));
        if self.save() != Saved::Durable {
            self.jobs.set_decided(job, None);
            return false;
        }
        self.waiting.retain(|w| w.job != *job);
        true
    }

    /// Record `job`'s decided check into its row, unless the history is
    /// busy; a row the history couldn't take waits for its end alone, and
    /// the record stays until then.
    fn finish_decision(&mut self, job: &JobId, decided: &Decided, own: Option<&mut Own<'_>>) {
        let now = Instant::now();
        match own {
            // Its answer's row, or another's kept earlier, first.
            Some(own) if self.unwritten.is_empty() && own.store.busy_until().is_none() => {
                if end_row(own, job, decided) {
                    self.jobs.drop_record(job);
                    self.save();
                } else {
                    self.retry_later(own);
                }
            }
            Some(own) => self.retry_later(own),
            None => self.retry = Some(self.retry.map_or(now, |next| next.min(now))),
        }
    }

    /// The decided records' rows, and a loss's, written again with what was
    /// decided, while the history is free: a failure stops the pass, and the
    /// history isn't written again for a while (Codex's C7 on #802). A
    /// loss's rows are ended only while the records read (Codex's C5).
    fn write_decided(&mut self, own: &mut Own<'_>) {
        self.retry = None;
        if own.store.busy_until().is_some() {
            self.retry_later(own);
            return;
        }
        // The answers' rows kept for a busy history first, in order: a
        // check's end finds its row.
        while let Some(unwritten) = self.unwritten.first() {
            match write_row(own, &unwritten.entry) {
                Ok(written) => {
                    let Unwritten { follow, .. } = self.unwritten.remove(0);
                    self.followed(own, &written, &follow, own.wall_ms);
                }
                Err(error) if crate::payments_store::is_busy(&error) => {
                    self.retry_later(own);
                    return;
                }
                // Left out, as a row the history can't take.
                Err(_) => {
                    self.unwritten.remove(0);
                }
            }
        }
        let decided: Vec<(JobId, Decided)> = self
            .jobs
            .records()
            .iter()
            .filter_map(|record| Some((record.job, record.decided.clone()?)))
            .collect();
        let mut done = Vec::new();
        let mut failed = false;
        for (job, decided) in &decided {
            if !end_row(own, job, decided) {
                failed = true;
                break;
            }
            done.push(*job);
        }
        let mut lost_ended = false;
        if !failed && let Some(at) = self.lost.filter(|_| !self.unread) {
            let held: Vec<String> = self.jobs.records().iter().map(|r| r.job.text()).collect();
            match end_lost_rows(own, &held, at) {
                true => {
                    self.lost = None;
                    lost_ended = true;
                }
                false => failed = true,
            }
        }
        if !done.is_empty() || lost_ended {
            for job in &done {
                self.jobs.drop_record(job);
            }
            self.save();
        }
        if failed {
            self.retry_later(own);
        }
    }

    pub fn handles(method: &str) -> bool {
        METHODS.contains(&method)
    }

    /// The events to send, after the reply that made them.
    pub fn take_events(&mut self) -> Vec<Zeroizing<Vec<u8>>> {
        std::mem::take(&mut self.events)
    }

    /// Whether a Safe owner's job would open at `vault_ms`: one of the
    /// signature jobs' places is free (`busy` otherwise). The Safe's step
    /// asks before any read, and the job asks again as it opens.
    pub fn safe_room(&mut self, vault_ms: u64) -> Result<(), ErrorBody> {
        self.jobs
            .check_room(false, None, vault_ms)
            .map_err(open_refusal)
    }

    /// Opens a Safe owner's job (design 0016, "Phone owners") at `vault_ms`
    /// for the phone account `account` at `address`, relayed to `target`:
    /// it binds `hash`, the SafeTx's or SafeMessage's, and `payload`, the
    /// typed data the phone signs as [`typed_payload`] writes fc-safe's
    /// view. Its authority is the Safe's step ([`SAFE_OWNER`], no site, no
    /// token); it takes one of the signature jobs' places.
    pub fn open_safe(
        &mut self,
        account: u32,
        address: [u8; 20],
        target: u64,
        hash: [u8; 32],
        payload: String,
        vault_ms: u64,
    ) -> Result<SafeJob, ErrorBody> {
        let opened = self
            .jobs
            .open(
                phone::NewJob {
                    account,
                    address,
                    target,
                    binds: Binds::TypedData { hash, payload },
                    authorized: Authorized {
                        kind: SAFE_OWNER,
                        site: None,
                    },
                    extra: Extra::of(After::Nothing),
                },
                vault_ms,
                &mut OsRng,
            )
            .map_err(open_refusal)?;
        Ok(SafeJob {
            job: opened.job,
            expires_in_ms: opened.expires_in_ms,
            request: json!({ "method": opened.method, "params": opened.params }),
        })
    }

    /// A Safe owner's job given up before its request went (a message
    /// session cancelled meanwhile): `phone.sent` is refused from now on,
    /// and its answer, still taken once, is the Safe methods' to refuse.
    pub fn discard(&mut self, job: &JobId) {
        self.jobs.discard(job);
    }

    /// The open signature jobs, for the tests.
    #[cfg(test)]
    pub(crate) fn signature_jobs(&self) -> usize {
        self.jobs.signature_jobs()
    }

    /// Takes back a Safe owner's job just opened whose reply can't go: as
    /// if it never was.
    pub fn cancel_safe(&mut self, job: &JobId) {
        self.jobs.cancel(job);
    }

    /// The Safe owners' jobs answered since the last call, for the Safe
    /// methods ([`SafeAnswer`]).
    pub fn take_safe_answers(&mut self) -> Vec<SafeAnswer> {
        std::mem::take(&mut self.safe_answers)
    }

    /// Record `job`'s check ended as `checked`, where main writes the rows:
    /// main hears `phone.checked`.
    fn checked(&mut self, job: &JobId, checked: Checked) {
        let mut more = Map::new();
        let outcome = match checked {
            Checked::Verified { rule } => {
                if let Some(rule) = rule {
                    more.insert("rule".into(), rule);
                }
                "verified"
            }
            Checked::Mismatch { reason, seen } => {
                more.insert("reason".into(), reason.into());
                more.insert("transaction".into(), seen);
                "mismatch"
            }
            Checked::Unknown => "unknown",
        };
        let mut data = Map::new();
        data.insert("job".into(), job.text().into());
        data.insert("outcome".into(), outcome.into());
        data.extend(more);
        self.events
            .push(event_payload("phone.checked", &Value::Object(data)));
    }

    /// The hello's `grant_root`: the file's leftover temp files removed and
    /// its records read. A damaged file is renamed aside and `phone.lost`
    /// sent once; one the OS fails to read is left as it is, the records
    /// unread ([module docs](self)). Every record is due at once: the loop
    /// ticks before it handles anything after the hello, and
    /// [`Phone::tick`] ends a record past its day `unknown` before any read.
    pub fn configure(&mut self, root: PathBuf) {
        let path = root.join(FILE_NAME);
        self.path = Some(path);
        if let Err(e) = fsx::remove_temps(&root, FILE_NAME) {
            crate::log::warn(
                "cannot remove the phone payments' temp files",
                json!({ "kind": e.kind().to_string() }),
            );
        }
        self.load(file::read_file_patiently, Instant::now());
    }

    /// Whether the records are read: where the OS failed the file's read,
    /// it is read again now (`now`), without waiting.
    fn records_read(&mut self, now: Instant) -> bool {
        !self.unread || self.load(file::read_file, now)
    }

    /// The file read by `read` at `now` and its records taken: whether it
    /// read; its records come due at `now`, so the tick that read it sends
    /// their rechecks. A read the OS fails leaves the file as it is and the
    /// records unread, read again a wait after `now`. A missing file is no
    /// records, and a damaged one is dealt with as [`Phone::damaged`] says.
    fn load(&mut self, read: fn(&Path, usize) -> FileRead, now: Instant) -> bool {
        let Some(path) = self.path.clone() else {
            return true;
        };
        let file = match read(&path, phone::MAX_FILE_BYTES) {
            FileRead::Missing => Ok(phone::RecordsFile::default()),
            FileRead::Bytes(bytes) => phone::read_file_with(&bytes).map_err(|_| Some(bytes)),
            FileRead::Unreadable => Err(None),
            // The file may be whole: no `phone.lost`, and nothing writes
            // it while its records are unread.
            FileRead::Failed(kind) => {
                if !self.unread {
                    crate::log::error(
                        "the phone payments' file can't be read: left as it is, its records unread",
                        json!({ "kind": kind.to_string() }),
                    );
                }
                return self.unread_until_later(now);
            }
        };
        let file = match file {
            Ok(file) => file,
            Err(bytes) => match self.damaged(&path, bytes.as_deref()) {
                Some(file) => file,
                None => return self.unread_until_later(now),
            },
        };
        self.unread = false;
        self.reread = None;
        if file.lost.is_some() && self.mode == Mode::Events {
            // A loss a run that wrote the rows left: main ends them.
            self.events.push(event_payload("phone.lost", &json!({})));
        } else {
            self.lost = file.lost;
        }
        self.jobs.load(file.records);
        // A record whose check is decided waits for its row's end alone.
        self.waiting = self
            .jobs
            .records()
            .iter()
            .filter(|record| record.decided.is_none())
            .map(|record| Waiting {
                job: record.job,
                due: now,
                previous: None,
                reading: false,
            })
            .collect();
        if self.lost.is_some() || self.jobs.records().iter().any(|r| r.decided.is_some()) {
            self.retry = Some(now);
        }
        true
    }

    /// The records left unread, read again a wait after `now`: `false`.
    fn unread_until_later(&mut self, now: Instant) -> bool {
        self.unread = true;
        let wait = self.reread.map_or(self.first_recheck_ms, |(_, wait)| {
            phone::next_recheck_in(0, Some(wait), 0, self.first_recheck_ms)
        });
        self.reread = Some((now + Duration::from_millis(wait), wait));
        false
    }

    /// A damaged records file, `bytes` where it had them (none for an entry
    /// that isn't a regular file the user owns): the file that takes its
    /// place, or none while it can't (the damaged one left where it is).
    /// - While main writes the rows, as before: renamed aside, and
    ///   `phone.lost` sent.
    /// - Before the hello said, nothing yet: it is read again once it has.
    /// - Where the core writes them (design 0025; Codex's C2 on #802): its
    ///   bytes kept aside first, then a fresh file written over it, with the
    ///   loss and when it was found, so no rename loses the loss. A damaged
    ///   entry with no bytes to keep is renamed aside first, and the fresh
    ///   file written then. Either write failing leaves the damage where it
    ///   is, read again later.
    fn damaged(&mut self, path: &Path, bytes: Option<&[u8]>) -> Option<phone::RecordsFile> {
        let root = path.parent()?;
        match self.mode {
            Mode::Unsaid => {
                self.damaged_unsaid = true;
                None
            }
            Mode::Events => {
                let renamed = file::set_aside(root, FILE_NAME);
                crate::log::warn(
                    "the phone payments' file can't be read: renamed aside, its payments unknown",
                    json!({ "renamed": renamed.is_ok() }),
                );
                self.events.push(event_payload("phone.lost", &json!({})));
                Some(phone::RecordsFile::default())
            }
            Mode::Rows => {
                let kept = match bytes {
                    Some(bytes) => keep_aside(root, bytes),
                    None => file::set_aside(root, FILE_NAME).is_ok(),
                };
                if !kept {
                    crate::log::error(
                        "the phone payments' damaged file can't be kept aside: left as it is",
                        json!({}),
                    );
                    return None;
                }
                let fresh = phone::RecordsFile {
                    records: Vec::new(),
                    lost: Some(wall_now()),
                };
                let text = phone::file_text_with(&fresh.records, fresh.lost);
                match file::write_file(path, &text, &GrantWrite(STORE)) {
                    Ok(Done::Durable) => {
                        crate::log::warn(
                            "the phone payments' file can't be read: kept aside, its payments unknown",
                            json!({}),
                        );
                        Some(fresh)
                    }
                    _ => {
                        crate::log::error(
                            "the phone payments' loss couldn't be written: the damaged file stays",
                            json!({}),
                        );
                        None
                    }
                }
            }
        }
    }

    /// Writes every record, the unsaved ones included.
    fn save(&mut self) -> Saved {
        let Some(path) = self.path.clone() else {
            return Saved::NotDurable;
        };
        // A file the OS failed to read may be whole: never written over.
        if self.unread {
            crate::log::error("the phone payments' file is unread: not written", json!({}));
            return Saved::NotDurable;
        }
        let text = phone::file_text_with(self.jobs.records(), self.lost);
        match file::write_file(&path, &text, &GrantWrite(STORE)) {
            Ok(Done::Durable) => Saved::Durable,
            Ok(Done::NotDurable) => {
                crate::log::warn("the phone payments' file isn't flushed", json!({}));
                Saved::NotDurable
            }
            Err(e) => {
                crate::log::error(
                    "the phone payments' write failed",
                    json!({ "kind": e.kind().to_string() }),
                );
                Saved::NotDurable
            }
        }
    }

    /// Handles one of [`METHODS`].
    pub fn request(
        &mut self,
        id: u64,
        method: &str,
        raw: Option<&str>,
        context: &Context,
        approvals: &mut Approvals,
        clocks: Clocks,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        // Numbers as JSON.parse reads them, as `sign.*` parses them (#87).
        let params = match fc_evm::parse_json(raw.unwrap_or("{}")) {
            Ok(params) => params,
            Err(_) => {
                out.push(Out::Send(error_payload(id, &invalid("Invalid parameters"))));
                return out;
            }
        };
        let result = match method {
            "phone.job" => {
                // A presented token is burnt however the request ends.
                let presented = crate::approvals::presented_token(&params, true);
                let result = self.job(id, &params, context, approvals, clocks);
                if let Some(token) = presented {
                    approvals.burn(&token);
                }
                result.map(Some)
            }
            "phone.sent" => self.sent(id, &params, context, clocks).map(Some),
            "phone.result" => self.result(id, &params, context, approvals, clocks, &mut out),
            _ => Err(invalid("unknown method")),
        };
        match result {
            Ok(Some(payload)) => out.push(Out::Send(payload)),
            // The reply follows the answer's read.
            Ok(None) => {}
            Err(error) => out.push(Out::Send(error_payload(id, &error))),
        }
        out
    }

    fn job(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        approvals: &mut Approvals,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        let page = crate::approvals::page_context(context)?;
        // A payment's row, where the core writes it (design 0025, "A
        // phone's row"): checked before anything is spent.
        let optional: &[&str] = match self.rows() {
            true => &["authorization", "expect", "row"],
            false => &["authorization", "expect"],
        };
        let fields = object(
            params,
            &["account", "address", "method", "payload", "target"],
            optional,
        )?;
        let row = match self.rows() {
            true => Some(job_row(fields, page)?),
            false => None,
        };
        // A payment's answer is recorded in the file: where the OS failed
        // its read, it is read again first, and the job refused while it
        // still fails, before anything is spent.
        if fields.get("method").and_then(Value::as_str) == Some("transaction")
            && !self.records_read(Instant::now())
        {
            return Err(ErrorBody::new(ErrorCode::Storage, RECORDS_UNREAD)
                .with_data(json!({ "store": STORE })));
        }
        let account = fields
            .get("account")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n <= fc_approval::MAX_ACCOUNT)
            .ok_or_else(|| invalid("account: index out of range"))?;
        // Any form ethers' `isAddress` takes, as the phone's record stores
        // it and main's phone backend hands it back, read as `getAddress`
        // gives it.
        let address = fc_wallet_state::normalize_address(string(fields, "address")?)
            .ok_or_else(|| invalid("address: expected an address"))?;
        // The expected signer (design 0013, "The expected signer"): a
        // phone, the account as `accounts.resolve` resolves it (main's word
        // before the handoff), at its record's address, before any job
        // opens. No key is derived for a phone, so no vault state is read:
        // a record of another kind is that, whether the vault is locked or
        // not. An address past 20 bytes is refused below.
        if let Some(expect) = crate::accounts::Expect::of(fields)?
            && let Some(bytes) = fc_wallet_state::normalized_bytes(&address)
        {
            let route = crate::accounts::Route::Device {
                kind: crate::accounts::SignerKind::Phone,
                address: bytes,
            };
            crate::accounts::expected(
                approvals.account_records(),
                None,
                u64::from(account),
                &route,
                &expect,
            )?;
        }
        // The phone account's own record, once `vault_meta` is moved (G20);
        // main's word before.
        match approvals.recorded(account)? {
            None => {}
            Some(Account::Phone(Some(recorded))) if recorded == address => {}
            Some(Account::Phone(_)) => {
                return Err(invalid(
                    "address: not the phone account's (vault-meta.json)",
                ));
            }
            Some(_) => return Err(invalid("account: not a phone account (vault-meta.json)")),
        }
        // The job's request names 20 bytes: an address past them (an ICAP
        // past 2^160) has no phone to sign, as the reference's would fail.
        let address = fc_wallet_state::normalized_bytes(&address)
            .ok_or_else(|| invalid("address: not an address of 20 bytes"))?;
        // A token the core minted for the account its prompt showed binds
        // that address: the phone signs as it, or nothing (design 0013,
        // "The expected signer").
        if approvals
            .token_signer(fields.get("authorization"))
            .is_some_and(|bound| bound != address)
        {
            return Err(crate::accounts::signer_changed(u64::from(account)));
        }
        let target = web_contents(fields, "target")?;
        let payload = &fields["payload"];
        let site = page.map(|page| page.origin.clone());
        let message;
        let payload_fields;
        let typed;
        let tx;
        let method = string(fields, "method")?;
        if method != "transaction" && fields.contains_key("row") {
            return Err(invalid("row: only a payment has a history row"));
        }
        let (binds, signed) = match method {
            "message" => {
                payload_fields = object(payload, &["message"], &[])?;
                message = fc_evm::parse_bytes(string(payload_fields, "message")?, "message")
                    .map_err(|e| invalid(e.to_string()))?;
                crate::signing::signable(context, &message)?;
                (
                    Binds::Message(message.clone()),
                    Signed::Message {
                        account,
                        message: &payload_fields["message"],
                        bytes: &message,
                    },
                )
            }
            "typed_data" => {
                payload_fields = object(
                    payload,
                    &["typed_data", "expected_hash"],
                    &["primary_type", "chain_id"],
                )?;
                let expected: [u8; 32] =
                    fc_evm::parse_bytes(string(payload_fields, "expected_hash")?, "expected_hash")
                        .map_err(|e| invalid(e.to_string()))?
                        .try_into()
                        .map_err(|_| invalid("expected_hash: expected 32 bytes"))?;
                typed = crate::signing::typed_data_view(payload_fields)?;
                // The digest the user confirmed, or nothing.
                if typed.hash != expected {
                    return Err(invalid(
                        "typed data hash is not the confirmed one (expected_hash)",
                    ));
                }
                (
                    Binds::TypedData {
                        hash: typed.hash,
                        payload: typed_payload(&typed.view)?,
                    },
                    Signed::TypedData {
                        account,
                        fields: payload_fields,
                        hash: &typed.hash,
                        view: &typed,
                    },
                )
            }
            "transaction" => {
                payload_fields = object(payload, &["tx"], &[])?;
                tx = job_tx(&payload_fields["tx"])?;
                // A creation could never be the one confirmed: the phone
                // would send it, and it would never check (*inferred*).
                let to = *tx
                    .to()
                    .ok_or_else(|| invalid("tx: a phone payment needs its to"))?;
                let chain_id = tx
                    .chain_id()
                    .to_u64()
                    .filter(|n| *n <= fc_approval::MAX_CHAIN_ID)
                    .ok_or_else(|| invalid("tx: invalid chain_id"))?;
                (
                    Binds::Payment(Payment {
                        chain_id,
                        to,
                        value: *tx.value(),
                        data: tx.data().to_vec(),
                    }),
                    Signed::Transaction {
                        account,
                        tx_json: &payload_fields["tx"],
                        tx: &tx,
                    },
                )
            }
            _ => {
                return Err(invalid(
                    "method: expected message, typed_data or transaction",
                ));
            }
        };
        let payment = matches!(binds, Binds::Payment(_));
        // Room first: a refused job spends no authorization.
        self.jobs
            .check_room(payment, site.as_deref(), clocks.vault_ms)
            .map_err(open_refusal)?;
        let (after, kind) = match fields.get("authorization") {
            None => crate::approvals::without_authorization(context, &signed)
                .map(|()| (After::Nothing, "none"))?,
            Some(authorization) => approvals.authorize_for(
                context,
                authorization,
                signed,
                clocks,
                AccountKind::Phone,
            )?,
        };
        // A flagged send's "Always allow" waits for its payment, in memory
        // only: held by the job until it is verified (design 0012, "A phone
        // payment's rule").
        let (after, waiting) = match after {
            After::Remember(remember) => (After::Nothing, Some(remember.waiting())),
            after => (after, None),
        };
        let (kind, row) = match binds {
            // A payment's record names it; a signature's job keeps none.
            Binds::Payment(_) => (phone::record_kind(kind).unwrap_or("none"), row),
            _ => (kind, None),
        };
        let opened = self
            .jobs
            .open(
                phone::NewJob {
                    account,
                    address,
                    target,
                    binds,
                    authorized: Authorized { kind, site },
                    extra: Extra { after, row },
                },
                clocks.vault_ms,
                &mut OsRng,
            )
            .map_err(open_refusal)?;
        let payload = reply(
            id,
            &json!({
                "job": opened.job.text(),
                "expires_in_ms": opened.expires_in_ms,
                "request": { "method": opened.method, "params": opened.params },
            }),
        );
        if let Some(waiting) = waiting {
            self.jobs.wait_rule(&opened.job, waiting);
        }
        match payload {
            Ok(payload) if payload.len() <= fc_protocol::frame::MAX_PAYLOAD => Ok(payload),
            _ => {
                self.jobs.cancel(&opened.job);
                Err(invalid("the request is too large to relay"))
            }
        }
    }

    fn sent(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        clocks: Clocks,
    ) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
        crate::approvals::page_context(context)?;
        let fields = object(params, &["job", "sender"], &[])?;
        let job = job_id(fields)?;
        let sender = web_contents(fields, "sender")?;
        self.jobs
            .sent(&job, sender, clocks.vault_ms)
            .map_err(refusal)?;
        reply(id, &json!({}))
    }

    fn result(
        &mut self,
        id: u64,
        params: &Value,
        context: &Context,
        approvals: &mut Approvals,
        clocks: Clocks,
        out: &mut Vec<Out>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ErrorBody> {
        crate::approvals::page_context(context)?;
        let fields = object(params, &["job", "sender"], &["result", "error"])?;
        let job = job_id(fields)?;
        let sender = web_contents(fields, "sender")?;
        let answer = match (fields.get("result"), fields.get("error")) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => Err(error_answer(error)?),
            _ => return Err(invalid("expected one of result and error")),
        };
        let hash = answer
            .as_ref()
            .ok()
            .and_then(|result| phone::payment_hash(result));
        let taken = self
            .jobs
            .answer(&job, sender, clocks.vault_ms, hash.is_some())
            .map_err(refusal)?;
        if taken.authorized.kind == SAFE_OWNER {
            return self.safe_result(id, taken, answer);
        }
        let digest = match &taken.binds {
            Binds::Message(bytes) => Some(fc_evm::eip191_digest(bytes)),
            Binds::TypedData { hash, .. } => Some(*hash),
            Binds::Payment(_) => None,
        };
        if let Some(digest) = digest {
            return match answer {
                Err(error) => failed(id, &phone::map_error(false, &error)).map(Some),
                Ok(result) => {
                    let signature = phone::check_signature(result, &digest, &taken.address)
                        .map_err(|refused| {
                            not_authorized(
                                refused.reason(),
                                "the phone's signature is refused",
                                None,
                            )
                        })?
                        .to_owned();
                    let _ = approvals.signed(taken.extra.after, clocks);
                    reply(id, &json!({ "signature": signature })).map(Some)
                }
            };
        }
        let Binds::Payment(payment) = &taken.binds else {
            return Err(crate::vault::internal());
        };
        if let Err(error) = answer {
            return failed(id, &phone::map_error(taken.sent, &error)).map(Some);
        }
        // An answer that isn't a hash is the phone's all the same: the
        // payment may have gone.
        let Some(hash) = hash else {
            return reply(id, &json!({ "outcome": "unknown" })).map(Some);
        };
        let fields = Fields::bound(&taken.address, payment);
        let chain_id = payment.chain_id;
        let tag = self.tag();
        self.reads.insert(
            tag,
            Pending::Answer {
                request: id,
                taken: Box::new(taken),
                hash,
                fields,
                answered_at: clocks.wall_ms,
            },
        );
        out.push(read(tag, chain_id, &hash));
        Ok(None)
    }

    /// A Safe owner's job taken by `phone.result` `id` (design 0016, "Phone
    /// owners"): an error is `{ outcome: "failed", code, message? }`, as
    /// for any signature job, and a signature that isn't the owner's over
    /// the bound hash is refused (`wrong_account`, `bad_response`), each
    /// answered here, nothing kept. A signature the check takes goes to the
    /// Safe methods with its `v` read as 27 or 28, and they answer. Every
    /// way, the Safe methods hear the job ended.
    fn safe_result(
        &mut self,
        id: u64,
        taken: Taken<Extra>,
        answer: Result<&Value, ErrorAnswer>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ErrorBody> {
        let Binds::TypedData { hash, .. } = &taken.binds else {
            return Err(crate::vault::internal());
        };
        let checked = match answer {
            Err(error) => Err(failed(id, &phone::map_error(false, &error))),
            Ok(result) => phone::check_signature(result, hash, &taken.address)
                .map_err(|refused| {
                    Err(not_authorized(
                        refused.reason(),
                        "the phone's signature is refused",
                        None,
                    ))
                })
                .and_then(|text| {
                    let bytes = fc_evm::parse_bytes(text, "signature")
                        .map_err(|_| Err(crate::vault::internal()))?;
                    let mut signature: [u8; 65] = bytes
                        .try_into()
                        .map_err(|_| Err(crate::vault::internal()))?;
                    // 0 or 1 written as 27 or 28: what Safe 1.4.1 reads as
                    // an owner's signature (deviation `owner-signatures`).
                    if signature[64] < 27 {
                        signature[64] += 27;
                    }
                    Ok(signature)
                }),
        };
        let (signature, reply) = match checked {
            Ok(signature) => (Some(signature), Ok(None)),
            Err(reply) => (None, reply.map(Some)),
        };
        self.safe_answers.push(SafeAnswer {
            job: taken.id,
            request: id,
            signature,
        });
        reply
    }

    fn tag(&mut self) -> u64 {
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1).max(1);
        tag
    }

    /// The chain thread's reply to read `tag` (its whole payload); `own`
    /// the history where the core writes the rows (design 0025).
    pub fn chain_read(
        &mut self,
        tag: u64,
        payload: &[u8],
        approvals: &mut Approvals,
        clocks: Clocks,
        mut own: Option<Own<'_>>,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        let Some(pending) = self.reads.remove(&tag) else {
            return out;
        };
        let lookup = lookup(payload);
        match pending {
            Pending::Answer {
                request,
                taken,
                hash,
                fields,
                answered_at,
            } => {
                let reply = self.answered(
                    *taken,
                    hash,
                    fields,
                    answered_at,
                    lookup,
                    approvals,
                    clocks,
                    own.as_mut(),
                );
                out.push(Out::Send(
                    match reply.and_then(|result| self::reply(request, &result)) {
                        Ok(payload) => payload,
                        Err(error) => error_payload(request, &error),
                    },
                ));
            }
            Pending::Recheck { job } => {
                self.rechecked(job, lookup, approvals, clocks, own.as_mut());
            }
        }
        out
    }

    /// A payment's answer, read: its reply. Where the core writes the rows
    /// (design 0025, "A phone's row"), the row is written first, and the
    /// reply names it.
    #[allow(clippy::too_many_arguments)]
    fn answered(
        &mut self,
        taken: Taken<Extra>,
        hash: [u8; 32],
        fields: Fields,
        answered_at: u64,
        lookup: Lookup,
        approvals: &mut Approvals,
        clocks: Clocks,
        own: Option<&mut Own<'_>>,
    ) -> Result<Value, ErrorBody> {
        let hash_text = to_hex(&hash);
        let Extra { after, row } = taken.extra;
        let payment = match &taken.binds {
            Binds::Payment(payment) => Some(payment),
            _ => None,
        };
        // The row, where the core writes it and the job named one.
        let entry = |status: Option<&str>, check: Option<Value>| {
            Some(row_entry(
                row.as_ref()?,
                payment?,
                &taken.address,
                &hash_text,
                status,
                check,
            ))
        };
        if let Lookup::Visible(tx) = lookup {
            let waiting = self.jobs.take_rule(&taken.id);
            self.jobs.release(&taken.id);
            let seen = Observed::of(&tx);
            if let Some(difference) = phone::difference(&seen, &fields) {
                return Err(not_authorized(
                    difference.reason(),
                    "the phone sent another transaction than the one confirmed",
                    Some(("transaction", seen.to_json())),
                ));
            }
            let mut result = json!({ "outcome": "verified", "hash": hash_text });
            let _ = approvals.signed(after, clocks);
            if let Some(waiting) = waiting {
                result["rule"] = write_rule(approvals, waiting, clocks);
            }
            if self.rows() {
                let id = match (own, entry(None, None)) {
                    (Some(own), Some(entry)) => {
                        self.write_answer_row(own, entry, Follow::Receipt, clocks.wall_ms)
                    }
                    _ => None,
                };
                result["payment_id"] = json!(id);
            }
            return Ok(result);
        }
        // A flagged send's rule waits for its transaction, in memory: a
        // hash alone is the chrome's word, and no evidence that the phone
        // sent anything.
        let record = Record {
            job: taken.id,
            hash,
            account: taken.account,
            fields,
            kind: taken.authorized.kind.to_owned(),
            site: taken.authorized.site.clone(),
            answered_at,
            decided: None,
        };
        self.jobs.record(record);
        let saved = self.save();
        self.waiting.push(Waiting {
            job: taken.id,
            due: Instant::now() + Duration::from_millis(self.first_recheck_ms),
            previous: Some(self.first_recheck_ms),
            reading: false,
        });
        let mut result = match saved {
            Saved::Durable => json!({ "outcome": "unverified", "hash": hash_text }),
            Saved::NotDurable => {
                json!({ "outcome": "unknown", "hash": hash_text, "durable": false })
            }
        };
        let _ = approvals.signed(after, clocks);
        if self.rows() {
            // As `tx-recorder.js` `withPhoneRecord` keeps the job for its
            // check: `unverified`, or `unknown` where the record's save
            // failed, which the core still checks in memory.
            let job = taken.id.text();
            let (status, check) = match saved {
                Saved::Durable => (
                    "unverified",
                    json!({ "state": "unverified", "job": job, "answeredAt": answered_at }),
                ),
                Saved::NotDurable => (
                    "unknown",
                    json!({
                        "state": "unknown", "job": job, "answeredAt": answered_at,
                        "durable": false,
                    }),
                ),
            };
            let follow = match saved {
                Saved::Durable => Follow::Deadline(answered_at),
                Saved::NotDurable => Follow::Nothing,
            };
            let id = match (own, entry(Some(status), Some(check))) {
                (Some(own), Some(entry)) => {
                    self.write_answer_row(own, entry, follow, clocks.wall_ms)
                }
                _ => None,
            };
            // No row names its check now: its outcome is unknown at once
            // (`writeSendRow`), one kept for a busy history included.
            if id.is_none() {
                result["outcome"] = json!("unknown");
            }
            result["payment_id"] = json!(id);
        }
        Ok(result)
    }

    /// A dApp revoke or a deleted account: the waiting rules it names go,
    /// from memory, whatever its write did.
    pub fn narrowed(&mut self, narrowed: &Narrowed) {
        match narrowed {
            Narrowed::Key(key) => self.jobs.forget_key(key),
            Narrowed::Account(account) => self.jobs.forget_account(*account),
        }
    }

    /// A record's recheck, read.
    fn rechecked(
        &mut self,
        job: JobId,
        lookup: Lookup,
        approvals: &mut Approvals,
        clocks: Clocks,
        own: Option<&mut Own<'_>>,
    ) {
        let Some(index) = self.waiting.iter().position(|w| w.job == job) else {
            return;
        };
        let Some(record) = self.jobs.records().iter().find(|r| r.job == job).cloned() else {
            self.waiting.remove(index);
            return;
        };
        // The record's day first, by the clock as the read comes back: one
        // over is `unknown`, and no rule is granted for it, whatever the read
        // found, a payment, nothing or an error (Codex's C1 and D1 on #802).
        let at = clocks.wall_ms;
        if !phone::within_window(record.answered_at, at) {
            let _ = self.jobs.take_rule(&job);
            let decided = Decided::Unknown { at };
            self.conclude(&job, record.answered_at, decided, approvals, clocks, own);
            return;
        }
        match lookup {
            Lookup::Visible(tx) => {
                let seen = Observed::of(&tx);
                let decided = match phone::difference(&seen, &record.fields) {
                    None => Decided::Verified { at },
                    Some(difference) => Decided::Mismatch {
                        at,
                        difference,
                        seen,
                    },
                };
                self.conclude(&job, record.answered_at, decided, approvals, clocks, own);
            }
            Lookup::NotVisible => self.again(&job, record.answered_at, clocks.wall_ms),
        }
    }

    /// Record `job`'s check ended as `decided`. Where main writes the rows:
    /// the record goes and main hears `phone.checked`, a verified payment's
    /// rule written then. Where the core writes them: decided once, saved on
    /// the record first, then the rule, then the history (Codex's A1, B1,
    /// B2 and C2 on #802); a save that fails decided nothing, and the check
    /// comes again.
    fn conclude(
        &mut self,
        job: &JobId,
        answered_at: u64,
        decided: Decided,
        approvals: &mut Approvals,
        clocks: Clocks,
        own: Option<&mut Own<'_>>,
    ) {
        if !self.rows() {
            let checked = match &decided {
                // Taken once: a restart holds no rule.
                Decided::Verified { .. } => Checked::Verified {
                    rule: self
                        .jobs
                        .take_rule(job)
                        .map(|waiting| write_rule(approvals, waiting, clocks)),
                },
                Decided::Mismatch {
                    difference, seen, ..
                } => Checked::Mismatch {
                    reason: difference.reason(),
                    seen: seen.to_json(),
                },
                Decided::Unknown { .. } => Checked::Unknown,
            };
            self.waiting.retain(|w| w.job != *job);
            self.jobs.drop_record(job);
            self.save();
            self.checked(job, checked);
            return;
        }
        if !self.record_decision(job, &decided) {
            self.again(job, answered_at, clocks.wall_ms);
            return;
        }
        let waiting = self.jobs.take_rule(job);
        if let (Decided::Verified { .. }, Some(waiting)) = (&decided, waiting) {
            log_rule(&write_rule(approvals, waiting, clocks));
        }
        self.finish_decision(job, &decided, own);
    }

    /// Record `job`'s next recheck, after a read that found nothing: the
    /// rechecks' wait, doubled.
    fn again(&mut self, job: &JobId, answered_at: u64, wall_ms: u64) {
        let first = self.first_recheck_ms;
        let Some(waiting) = self.waiting.iter_mut().find(|w| w.job == *job) else {
            return;
        };
        let wait = phone::next_recheck_in(answered_at, waiting.previous, wall_ms, first);
        waiting.previous = Some(wait);
        waiting.due = Instant::now() + Duration::from_millis(wait);
        waiting.reading = false;
    }

    /// The rechecks due at `now`: each record's age first, on the wall
    /// clock, then its read. Where the core writes the rows (`own`, design
    /// 0025), first the rows a damaged file leaves unchecked, then the
    /// deadlines that are due.
    pub fn tick(&mut self, now: Instant, clocks: Clocks, mut own: Option<Own<'_>>) -> Vec<Out> {
        // An unread file read again of itself, when due: its records come
        // due at once, rechecked below.
        if self.reread.is_some_and(|(due, _)| due <= now) {
            self.records_read(now);
        }
        if let (true, Some(own)) = (self.rows(), own.as_mut()) {
            // The decided rows' ends and a loss's, and the deadlines, while
            // the history is free.
            if self.retry.is_some_and(|at| at <= now) {
                self.write_decided(own);
            }
            if self.deadline.is_some_and(|at| at <= now) {
                self.deadline = match own.store.busy_until() {
                    None => self.read_deadlines(own),
                    Some(until) => Some(until),
                };
            }
        }
        let mut out = Vec::new();
        let mut ended = Vec::new();
        let mut reading = self.waiting.iter().filter(|w| w.reading).count();
        for index in 0..self.waiting.len() {
            let waiting = &self.waiting[index];
            if waiting.reading || waiting.due > now {
                continue;
            }
            let job = waiting.job;
            let Some(record) = self.jobs.records().iter().find(|r| r.job == job) else {
                ended.push((job, false));
                continue;
            };
            if !phone::within_window(record.answered_at, clocks.wall_ms) {
                ended.push((job, true));
                continue;
            }
            if reading >= MAX_RECHECK_READS {
                continue;
            }
            let Some(chain_id) = record.fields.chain_id.parse::<u64>().ok() else {
                ended.push((job, true));
                continue;
            };
            let hash = record.hash;
            let tag = self.tag();
            self.reads.insert(tag, Pending::Recheck { job });
            self.waiting[index].reading = true;
            reading += 1;
            out.push(read(tag, chain_id, &hash));
        }
        if !ended.is_empty() {
            for (job, report) in &ended {
                let recorded = self.jobs.records().iter().any(|r| r.job == *job);
                if recorded && *report && self.rows() {
                    // Its day is over: no rule is granted for it from now
                    // on, whatever a later read finds (Codex's B1 on #802).
                    let _ = self.jobs.take_rule(job);
                    let decided = Decided::Unknown { at: clocks.wall_ms };
                    if self.record_decision(job, &decided) {
                        self.finish_decision(job, &decided, own.as_mut());
                    } else if let Some(waiting) = self.waiting.iter_mut().find(|w| w.job == *job) {
                        // Nothing decided: its end comes again.
                        waiting.due = now + Duration::from_millis(self.first_recheck_ms);
                    }
                    continue;
                }
                self.waiting.retain(|w| w.job != *job);
                if self.jobs.drop_record(job).is_some() && *report {
                    self.checked(job, Checked::Unknown);
                }
            }
            self.save();
        }
        out
    }

    /// The history's `unverified` rows (design 0025, "A phone's row"): one
    /// past its deadline ends `unknown`, and at the first read of this start
    /// one with no job, an earlier build's, too (`resumePhoneChecks`). When
    /// to read them again: at the earliest deadline left, or the cap sooner,
    /// or none while none waits. A read or a write that fails is tried again
    /// after the cap. The rows are read as the store holds them (`fc_json`),
    /// so one with text no other reader takes (a lone surrogate) holds up
    /// none of the rest (Codex's A4 on #802).
    fn read_deadlines(&mut self, own: &mut Own<'_>) -> Option<Instant> {
        let retry = Instant::now() + Duration::from_millis(self.deadline_wait_cap());
        let rows = match own
            .store
            .found_own(&fc_wallet_state::payments::unverified(), own.wall_ms)
        {
            Ok(rows) => rows,
            Err(error) => {
                history_error("the phone payments' rows couldn't be read", &error);
                return Some(retry);
            }
        };
        let wall = own.wall_ms;
        let resuming = !std::mem::replace(&mut self.resumed, true);
        let mut next: Option<u64> = None;
        #[expect(
            clippy::cast_precision_loss,
            reason = "the wall clock and a day and 10 minutes, JS numbers"
        )]
        let (now, margin) = (wall as f64, ROW_DEADLINE_MS as f64);
        let held: Vec<String> = self.jobs.records().iter().map(|r| r.job.text()).collect();
        for row in &rows {
            // A row whose record the core holds ends as its record does: at
            // its day, or as its check decided.
            if waiting_job(row).is_some_and(|job| held.iter().any(|held| held == job)) {
                continue;
            }
            let due = match (waiting_job(row), answered_at(row)) {
                (Some(_), Some(answered)) => Some(answered + margin),
                // Its answer's time unknown, it waits for its check alone,
                // as `phoneDeadline` sets no timer for it.
                (Some(_), None) => continue,
                (None, _) if resuming => None,
                (None, _) => continue,
            };
            match due {
                Some(due) if due > now => {
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "a time past the wall clock's, in milliseconds"
                    )]
                    let due = due.ceil() as u64;
                    next = Some(next.map_or(due, |next| next.min(due)));
                }
                _ => {
                    let Some(id) = row.get("id").and_then(crate::payments_store::whole) else {
                        continue;
                    };
                    // Only while it is still `unverified`; one with no job
                    // only while it still has none.
                    let jobless = due.is_none();
                    let ended = own.store.rewrite_own(
                        id,
                        |row| {
                            let waits = status_of(row) == Some("unverified")
                                && (!jobless || waiting_job(row).is_none());
                            waits.then(|| check_ended(row, "unknown", Vec::new(), wall))
                        },
                        wall,
                    );
                    match ended {
                        Ok(Some(_)) => own.noted.changed = true,
                        Ok(None) => {}
                        Err(error) => {
                            history_error("a phone payment's row couldn't be ended", &error);
                            // Read again whole after the wait, an earlier
                            // build's rows included; the history not
                            // written meanwhile (Codex's C7 on #802).
                            self.resumed &= !resuming;
                            return own
                                .store
                                .busy_until()
                                .map_or(Some(retry), |until| Some(until.max(retry)));
                        }
                    }
                }
            }
        }
        next.map(|due| self.deadline_at(due, wall))
    }

    /// When the loop must wake for this module: now while events wait,
    /// else the first recheck due that may start.
    pub fn next_wakeup(&self) -> Option<Instant> {
        if !self.events.is_empty() {
            return Some(Instant::now());
        }
        let reread = self.reread.map(|(due, _)| due);
        let deadline = [self.deadline, self.retry]
            .into_iter()
            .flatten()
            .min()
            .filter(|_| self.rows());
        let reading = self.waiting.iter().filter(|w| w.reading).count();
        if reading >= MAX_RECHECK_READS {
            return reread.into_iter().chain(deadline).min();
        }
        self.waiting
            .iter()
            .filter(|w| !w.reading)
            .map(|w| w.due)
            .chain(reread)
            .chain(deadline)
            .min()
    }
}

/// A payment's row as `phone.job` names it (design 0025, "A phone's row"):
/// a page's job is the page's, `dapp-send` under its key, and its `row`
/// carries display members only; any other job's kind and origin are its
/// `row`'s, as `send.start` takes them, or 0022's (`wallet-send`, none).
fn job_row(fields: &Map<String, Value>, page: Option<&PageContext>) -> Result<JobRow, ErrorBody> {
    let given = match fields.get("row") {
        None => crate::sends::MainsRow::default(),
        Some(row) => crate::sends::mains_row(row)?,
    };
    match page {
        Some(_) if given.kind.is_some() || given.origin.is_some() => Err(invalid(
            "row: a page's payment is the page's, and takes display members only",
        )),
        Some(page) => Ok(JobRow {
            kind: "dapp-send",
            origin: Some(page.origin.clone()),
            metadata: given.metadata,
        }),
        None => Ok(JobRow {
            kind: given.kind.unwrap_or("wallet-send"),
            origin: given.origin,
            metadata: given.metadata,
        }),
    }
}

/// A phone payment's row (design 0025, "A phone's row"): the job's kind,
/// origin and display members, its payment's chain and what its bytes pay
/// (the value, or an ERC-20 `transfer`'s recipient, token and amount, as a
/// send's row reads them), from the phone account, under the hash the phone
/// answered. `status` and the check's record where it isn't `pending`.
fn row_entry(
    row: &JobRow,
    payment: &Payment,
    from: &[u8; 20],
    hash: &str,
    status: Option<&str>,
    check: Option<Value>,
) -> Value {
    let paid = fc_sends::paid::paid(&payment.to, &payment.value, &payment.data);
    let mut metadata = row.metadata.clone();
    if let Some(check) = check {
        metadata.insert("phoneCheck".into(), check);
    }
    let mut entry = json!({
        "kind": row.kind,
        "chainId": payment.chain_id,
        "fromAddress": fc_evm::checksum_address(from),
        "toAddress": fc_evm::checksum_address(&paid.to),
        "asset": paid.token.as_ref().map(fc_evm::checksum_address),
        "amount": paid.amount.to_decimal(),
        "origin": row.origin,
        "txHash": hash,
    });
    if let Some(status) = status {
        entry["status"] = json!(status);
    }
    if !metadata.is_empty() {
        entry["metadata"] = Value::Object(metadata);
    }
    entry
}

/// Writes `entry`, one of the core's own rows: the record written, or none,
/// logged, where it can't be.
fn write_row(own: &mut Own<'_>, entry: &Value) -> Result<JsValue, ErrorBody> {
    let written = fc_json::parse(&entry.to_string())
        .map_err(|_| crate::vault::internal())
        .and_then(|entry| own.store.append_own(&entry, own.wall_ms));
    match &written {
        Ok(_) => own.noted.changed = true,
        Err(error) => history_error("a phone payment's row couldn't be written", error),
    }
    written
}

fn history_error(message: &str, error: &ErrorBody) {
    crate::log::error(message, json!({ "code": error.code }));
}

fn status_of(row: &JsValue) -> Option<&str> {
    row.get("status").and_then(JsValue::as_str)
}

fn phone_check(row: &JsValue) -> Option<&JsValue> {
    row.get("metadata")
        .and_then(|metadata| metadata.get("phoneCheck"))
}

/// The job a row waits on (`tx-recorder.js` `waitingJob`): an `unverified`
/// row's, or an `unknown` one's whose record the core couldn't save and
/// still checks in memory.
fn waiting_job(row: &JsValue) -> Option<&str> {
    let check = phone_check(row)?;
    let job = check.get("job").and_then(JsValue::as_js_string)?;
    let waits = match status_of(row) {
        Some("unverified") => true,
        Some("unknown") => {
            check.get("state").and_then(JsValue::as_str) == Some("unknown")
                && check.get("durable") == Some(&JsValue::Bool(false))
        }
        _ => false,
    };
    // A job is 32 hex digits: text with a lone surrogate names none.
    (waits && job.is_well_formed()).then(|| job.as_str())
}

/// A row's `phoneCheck.answeredAt`, where it is a finite number.
fn answered_at(row: &JsValue) -> Option<f64> {
    match phone_check(row)?.get("answeredAt")? {
        JsValue::Number(at) if at.is_finite() => Some(*at),
        _ => None,
    }
}

/// The patch that ends `row`'s check as `state`, at `wall_ms`, with `extra`
/// (`tx-recorder.js` `endPhoneCheck`): its status from then on, and its
/// record's `state` and `checkedAt`. Everything else of the row's metadata
/// is kept as the store holds it.
fn check_ended(row: &JsValue, state: &str, extra: Vec<(&str, JsValue)>, wall_ms: u64) -> JsValue {
    let status = match state {
        "verified" => "pending",
        "mismatch" => "wrong-transaction",
        _ => "unknown",
    };
    let object = |value: Option<&JsValue>| match value {
        Some(value @ JsValue::Object(_)) => value.clone(),
        _ => JsValue::Object(Vec::new()),
    };
    let mut metadata = object(row.get("metadata"));
    let mut check = object(metadata.get("phoneCheck"));
    check.set("state", JsValue::string(state));
    #[expect(clippy::cast_precision_loss, reason = "Date.now(), a JS number")]
    check.set("checkedAt", JsValue::Number(wall_ms as f64));
    for (name, value) in extra {
        check.set(name, value);
    }
    metadata.set("phoneCheck", check);
    let mut patch = JsValue::Object(Vec::new());
    patch.set("status", JsValue::string(status));
    patch.set("metadata", metadata);
    patch
}

/// A flagged send's "Always allow", written at `verified`, logged.
fn log_rule(rule: &Value) {
    match rule["added"] == true {
        true => crate::log::info(
            "a phone send's contract rule was saved once its payment verified",
            json!({}),
        ),
        false => crate::log::warn(
            "a phone send's contract rule was not saved",
            json!({ "reason": rule["reason"] }),
        ),
    }
}

/// Ends the row waiting on `job` as its check decided, at the time it
/// decided, in one transaction and only while it still waits on it
/// (`tx-recorder.js` `endJobCheck`). One found `pending` is followed for
/// its receipt from then on. Whether that is done: the row ended, or none
/// waits on the job; a write that fails is not.
fn end_row(own: &mut Own<'_>, job: &JobId, decided: &Decided) -> bool {
    let mut extra = Vec::new();
    if let Decided::Mismatch {
        difference, seen, ..
    } = decided
    {
        let Ok(observed) = fc_json::parse(&seen.to_json().to_string()) else {
            return false;
        };
        extra.push(("code", JsValue::string(difference.reason())));
        extra.push(("observed", observed));
    }
    let job = job.text();
    let (state, text, at) = (decided.state(), job.as_str(), decided.at());
    let found = fc_wallet_state::payments::of_phone_job(text);
    let ended = own.store.rewrite_found_own(
        &found,
        |row| {
            let waits = waiting_job(row) == Some(text);
            waits.then(|| check_ended(row, state, extra.clone(), at))
        },
        true,
        own.wall_ms,
    );
    match ended {
        Ok(rows) => {
            for row in rows {
                own.noted.changed = true;
                if state == "verified" {
                    own.noted.pending.extend(PendingRow::of(&row));
                }
                if state == "mismatch" {
                    let id = row.get("id").and_then(crate::payments_store::whole);
                    crate::log::warn(
                        "a phone payment's row is another transaction than the one confirmed",
                        json!({ "id": id }),
                    );
                }
            }
            true
        }
        Err(error) => {
            history_error("a phone payment's row couldn't be ended", &error);
            false
        }
    }
}

/// The file's records are lost, as found at `at`: every `unverified` row
/// made by then ends `unknown`, with `lost: true` (`tx-recorder.js`
/// `phoneLost`), in one transaction, but a row whose job `held` names (the
/// records hold it: a later payment's, or a check decided). Whether that is
/// done.
fn end_lost_rows(own: &mut Own<'_>, held: &[String], at: u64) -> bool {
    let wall = at;
    let lost = vec![("lost", JsValue::Bool(true))];
    let later = |row: &JsValue| {
        let job = phone_check(row)
            .and_then(|check| check.get("job"))
            .and_then(JsValue::as_str);
        job.is_some_and(|job| held.iter().any(|held| held == job))
    };
    let ended = own.store.rewrite_found_own(
        &fc_wallet_state::payments::unverified(),
        |row| {
            #[expect(clippy::cast_precision_loss, reason = "the wall clock, a JS number")]
            let by_then =
                matches!(row.get("createdAt"), Some(JsValue::Number(made)) if *made <= at as f64);
            let ends = status_of(row) == Some("unverified") && by_then && !later(row);
            ends.then(|| check_ended(row, "unknown", lost.clone(), wall))
        },
        false,
        own.wall_ms,
    );
    match ended {
        Ok(rows) => {
            own.noted.changed |= !rows.is_empty();
            true
        }
        Err(error) => {
            history_error("the phone payments' rows couldn't be ended", &error);
            false
        }
    }
}

/// Keeps a damaged records file's bytes aside, under the first free name
/// `file::set_aside_names` gives (or the last, which the next replaces):
/// whether they are, durably.
fn keep_aside(root: &Path, bytes: &[u8]) -> bool {
    let names: Vec<String> = file::set_aside_names(FILE_NAME).collect();
    let free = names
        .iter()
        .find(|name| std::fs::symlink_metadata(root.join(name.as_str())).is_err());
    let Some(name) = free.or(names.last()) else {
        return false;
    };
    matches!(
        file::write_file(&root.join(name.as_str()), bytes, &GrantWrite(STORE)),
        Ok(Done::Durable)
    )
}

fn open_refusal(refusal: OpenRefusal) -> ErrorBody {
    match refusal {
        OpenRefusal::Busy => ErrorBody::new(ErrorCode::Busy, "too many phone jobs are open"),
        OpenRefusal::SiteTooLong => invalid("the site key is too long for a phone payment"),
        OpenRefusal::Randomness => crate::vault::internal(),
    }
}

/// An error's reply: `{ outcome: "unknown" }`, or `{ outcome: "failed",
/// code, message? }`.
fn failed(id: u64, mapped: &Mapped) -> Result<Zeroizing<Vec<u8>>, ErrorBody> {
    match mapped {
        Mapped::Unknown => reply(id, &json!({ "outcome": "unknown" })),
        Mapped::Failed { code, message } => {
            let mut result = json!({ "outcome": "failed", "code": code });
            if let Some(message) = message {
                result["message"] = json!(message);
            }
            reply(id, &result)
        }
    }
}

/// A verified payment's waiting rule, written as `approval.remember`
/// writes a device send's: only while the page's grant exposes the account.
fn write_rule(approvals: &mut Approvals, waiting: WaitingRule, clocks: Clocks) -> Value {
    approvals
        .signed(After::Remember(Remember::verified(waiting)), clocks)
        .unwrap_or(Value::Null)
}

fn read(tag: u64, chain_id: u64, hash: &[u8; 32]) -> Out {
    Out::ChainRead(ChainRead {
        tag,
        chain_id,
        method: "eth_getTransactionByHash",
        params: format!(r#"["{}"]"#, to_hex(hash)),
        options: ReadOptions::default(),
        deadline_ms: READ_DEADLINE_MS,
    })
}

/// What a read's reply says: the transaction (`chain.request`'s
/// `result.result`), or nothing for a null one, a missing one or an error.
fn lookup(payload: &[u8]) -> Lookup {
    let Ok(response) = serde_json::from_slice::<Value>(payload) else {
        return Lookup::NotVisible;
    };
    match response
        .get("result")
        .and_then(|result| result.get("result"))
    {
        None | Some(Value::Null) => Lookup::NotVisible,
        Some(tx) => Lookup::Visible(tx.clone()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// One record, as `phone-payments.json` holds it.
    fn one_record() -> Record {
        let payment = Payment {
            chain_id: 100,
            to: [0x22; 20],
            value: fc_evm::U256::from_u64(5),
            data: vec![0xab],
        };
        Record {
            job: JobId::parse(&"11".repeat(16)).unwrap(),
            hash: [0x77; 32],
            account: 3,
            fields: Fields::bound(&[0x11; 20], &payment),
            kind: "dapp-send".into(),
            site: Some("https://a.example".into()),
            answered_at: wall_ms(),
            decided: None,
        }
    }

    fn wall_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    /// A records file the OS won't read (no permission, another program's
    /// hold) isn't a damaged one: tried again for a moment at the hello, it
    /// is left as it is, not renamed, `phone.lost` unsent, and the records
    /// unread; nothing writes it, and the loop wakes to read it again of
    /// itself, a payment's job or not. Once it reads at that wake, its
    /// records are the store's, and the same tick sends each one's recheck:
    /// they come due at the tick's own instant, which the loop takes as it
    /// wakes, before the read.
    #[test]
    fn a_records_file_the_os_wont_read_is_left_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(FILE_NAME);
        let text = phone::file_text(&[one_record()]);
        std::fs::write(&file, &text).unwrap();
        let Some(held) = crate::unreadable::Unreadable::make(&file) else {
            return;
        };
        let mut phone = Phone::new();
        phone.configure(dir.path().to_path_buf());
        assert!(phone.unread);
        assert!(phone.take_events().is_empty());
        assert!(phone.jobs.records().is_empty());
        assert!(matches!(phone.save(), Saved::NotDurable));
        let tried = Instant::now();
        assert!(!phone.records_read(tried));
        let due = phone.next_wakeup().unwrap();
        assert!(due > tried, "a wait before the next try");
        // The wait run out, as the loop's wake finds it: due now.
        phone.reread = phone.reread.map(|(_, wait)| (Instant::now(), wait));
        drop(held);
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(FILE_NAME)]);
        assert_eq!(std::fs::read(&file).unwrap(), text);
        let clocks = Clocks {
            vault_ms: 0,
            wall_ms: wall_ms(),
        };
        let woke = Instant::now();
        let out = phone.tick(woke, clocks, None);
        assert!(!phone.unread);
        assert_eq!(phone.jobs.records().len(), 1);
        assert_eq!(out.len(), 1, "the record's recheck read goes");
        assert!(phone.next_wakeup().is_none_or(|next| next > woke));
        assert!(phone.take_events().is_empty());
        assert!(matches!(phone.save(), Saved::Durable));
        assert_eq!(std::fs::read(&file).unwrap(), text);
    }
}
