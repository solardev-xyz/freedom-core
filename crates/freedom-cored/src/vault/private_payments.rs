//! Engine owner of one private payment scope. Exercise it with a fixed
//! offline adapter under testhooks until there is a trusted host path.
//!
//! The loop owns all plaintext, review and admission. A single flight
//! spans read, optional replacement and confirmation, even after a lock.
//! Workers can wait for the loop. The loop never waits for a worker.

mod disk;
mod fixture;

use std::path::PathBuf;
use std::sync::mpsc::{self, Sender};

use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_vault::state::{Epoch, payments::Binding};
use fc_wallet_state::private_spends::{
    Error as RecordError, Id,
    plans::{Plans, Snapshot},
    review::{Current, Refusal, Staged},
};
use serde_json::Value;
use zeroize::Zeroizing;

use super::Vault;
use crate::{gate::Held, rng::OsRng, serve::Event};
use disk::{Candidate, Record, Store};
use fixture::{Action, Offer};

#[derive(Debug)]
pub(crate) enum Error {
    Invalid,
    Busy,
    Storage,
    Revoked,
    Abandoned,
    Reserved,
    Stale,
}

impl From<Refusal> for Error {
    fn from(error: Refusal) -> Self {
        match error {
            Refusal::Declined => Self::Abandoned,
            Refusal::Stale => Self::Stale,
            Refusal::Record(RecordError::Duplicate | RecordError::Unavailable) => Self::Reserved,
            _ => Self::Storage,
        }
    }
}

impl Error {
    pub fn body(self) -> ErrorBody {
        match self {
            Self::Revoked => super::locked(),
            Self::Invalid => ErrorBody::new(
                ErrorCode::InvalidArgument,
                "Invalid private payment request",
            ),
            Self::Busy => ErrorBody::new(ErrorCode::Busy, "Private payment in progress"),
            Self::Reserved => ErrorBody::new(ErrorCode::Busy, "Private input unavailable"),
            Self::Storage => {
                ErrorBody::new(ErrorCode::Storage, "Private payment store unavailable")
            }
            Self::Abandoned => ErrorBody::new(ErrorCode::Cancelled, "Private payment stopped"),
            Self::Stale => ErrorBody::new(ErrorCode::Timeout, "Private payment review expired"),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

/// Workers send no secrets. A claim's channel is private to the write
/// whose head file is staged, checked and ready to publish.
pub(crate) struct Completion(Step);

enum Step {
    Read(Result<(Store, Option<Record>)>),
    Claim(Sender<()>),
    Written(Result<Record>),
}

pub(crate) struct Owner {
    events: Sender<Event>,
    session: Option<(Epoch, Id)>,
    prompt: Option<Offer>,
    active: Option<Flight>,
}

struct Flight {
    id: u64,
    epoch: Epoch,
    phase: Phase,
    stopped: Option<Error>,
}

enum Phase {
    Read(Action, Option<Offer>),
    Write(Purpose),
}

enum Purpose {
    Enroll,
    Settle,
    Dispatch(Staged),
}

enum Work {
    Reply(Value),
    Publish(Box<Candidate>, Purpose),
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Storage)?;
    Ok(bytes)
}

impl Vault {
    fn payment_time(&self, epoch: Epoch, session: Id) -> Result<Current> {
        if self.state.epoch() != Some(epoch)
            || self
                .state
                .auto_lock_deadline()
                .is_some_and(|at| self.now_ms() >= at)
        {
            return Err(Error::Revoked);
        }
        let clocks = self.clocks();
        Ok(Current {
            session,
            ticks_ms: clocks.vault_ms,
            unix_ms: clocks.wall_ms,
        })
    }

    fn payment_seal(
        &self,
        epoch: Epoch,
        binding: &Binding,
        snapshot: Snapshot<'_>,
    ) -> Option<Vec<u8>> {
        let mut bytes = Zeroizing::new(vec![0; snapshot.encoded_len()]);
        snapshot.encode(&mut bytes).ok()?;
        self.state
            .seal_payments(epoch, binding, &bytes, &mut OsRng)
            .ok()
    }
}

impl Owner {
    pub fn new(events: Sender<Event>) -> Self {
        Self {
            events,
            session: None,
            prompt: None,
            active: None,
        }
    }

    /// The vault epoch never repeats within this engine. Across restarts
    /// both the offer and its unpredictable review session cease to exist.
    pub fn tick(&mut self, vault: &Vault) {
        if self
            .session
            .is_some_and(|(e, _)| Some(e) != vault.state.epoch())
        {
            self.session = None;
            self.prompt = None;
        }
    }

    // Sample the current unlock independently of the prompt and the worker.
    fn current(&self, vault: &Vault, epoch: Epoch) -> Result<Current> {
        let (_, session) = self
            .session
            .filter(|(e, _)| *e == epoch)
            .ok_or(Error::Revoked)?;
        vault.payment_time(epoch, session)
    }

    pub fn cancel(&mut self, id: u64) {
        if let Some(active) = &mut self.active
            && active.id == id
        {
            active.stopped = Some(Error::Abandoned);
        }
    }

    pub fn begin(
        &mut self,
        vault: &Vault,
        gate: Held,
        root: PathBuf,
        id: u64,
        params: Option<&str>,
    ) -> Result<()> {
        self.tick(vault);
        let epoch = vault.state.epoch().ok_or(Error::Revoked)?;
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        // A new request supersedes a prompt. Any answer, including a
        // decline, wrong ticket or failed read, consumes the old prompt.
        let prompt = self.prompt.take();
        let action: Action =
            serde_json::from_str(params.ok_or(Error::Invalid)?).map_err(|_| Error::Invalid)?;
        if matches!(action, Action::Decide { .. }) && prompt.is_none() {
            return Err(Error::Invalid);
        }
        if self.session.is_none() {
            self.session = Some((epoch, random()?));
        }
        self.current(vault, epoch)?;
        let events = self.events.clone();
        spawn(move || {
            let read =
                Store::at(gate, &root).and_then(|store| store.read().map(|record| (store, record)));
            send(&events, Step::Read(read));
        })?;
        self.active = Some(Flight {
            id,
            epoch,
            phase: Phase::Read(action, prompt),
            stopped: None,
        });
        Ok(())
    }

    /// A claim is a linearization point like the vault worker's commit
    /// claim. Once granted, only storage may finish across a lock. A
    /// channel dropped on cancellation or engine exit refuses the commit.
    fn claim(&mut self, vault: &Vault, permit: Sender<()>) {
        let Some(op) = &self.active else { return };
        if op.stopped.is_some() {
            return;
        }
        let result = self
            .current(vault, op.epoch)
            .and_then(|now| match &op.phase {
                Phase::Write(Purpose::Dispatch(staged)) => {
                    staged.check_commit(&now).map_err(Error::from)
                }
                Phase::Write(_) => Ok(()),
                _ => Err(Error::Invalid),
            });
        match result {
            Err(error) => {
                if let Some(active) = &mut self.active {
                    active.stopped = Some(error);
                }
            }
            Ok(()) => {
                let _ = permit.send(());
            }
        }
    }

    pub fn step(
        &mut self,
        vault: &Vault,
        Completion(step): Completion,
    ) -> Option<(u64, u64, Result<Value>)> {
        if let Step::Claim(permit) = step {
            self.claim(vault, permit);
            return None;
        }
        let mut op = self.active.take()?;
        let (id, epoch) = (op.id, op.epoch.get());
        let reply = match op.stopped.take() {
            Some(error) => Err(error),
            None => self.advance(vault, op, step),
        };
        reply.transpose().map(|result| (id, epoch, result))
    }

    fn advance(&mut self, vault: &Vault, mut op: Flight, step: Step) -> Result<Option<Value>> {
        self.current(vault, op.epoch)?;
        match (op.phase, step) {
            (Phase::Read(action, prompt), Step::Read(read)) => {
                let (store, record) = read?;
                match self.prepare(vault, op.epoch, action, prompt, record)? {
                    Work::Reply(answer) => Ok(Some(answer)),
                    Work::Publish(candidate, purpose) => {
                        op.phase = Phase::Write(purpose);
                        let events = self.events.clone();
                        spawn(move || {
                            let result = store.publish(*candidate, || {
                                crate::testhooks::private_payment_hold("claim");
                                let (tx, rx) = mpsc::channel();
                                send(&events, Step::Claim(tx));
                                rx.recv().is_ok()
                            });
                            crate::testhooks::private_payment_hold("confirm");
                            send(&events, Step::Written(result));
                        })?;
                        self.active = Some(op);
                        Ok(None)
                    }
                }
            }
            (Phase::Write(purpose), Step::Written(written)) => {
                let durable = written?;
                let binding = Binding {
                    profile: durable.head.profile,
                    scope: fixture::scope(),
                };
                let bytes = vault
                    .state
                    .open_payments(op.epoch, &binding, &durable.sealed)
                    .map_err(|_| Error::Storage)?;
                let book =
                    Plans::open(binding.scope, bytes.as_bytes()).map_err(|_| Error::Storage)?;
                let now = self.current(vault, op.epoch)?;
                match purpose {
                    Purpose::Enroll | Purpose::Settle => fixture::history(&book).map(Some),
                    Purpose::Dispatch(staged) => staged
                        .dispatch(&book, &durable.sealed, now, fixture::admit)?
                        .map(Some),
                }
            }
            _ => Err(Error::Invalid),
        }
    }

    fn prepare(
        &mut self,
        vault: &Vault,
        epoch: Epoch,
        action: Action,
        prompt: Option<Offer>,
        record: Option<Record>,
    ) -> Result<Work> {
        if matches!(action, Action::Enroll { .. }) {
            if record.is_some() {
                return Err(Error::Invalid);
            }
            let profile = random()?;
            let binding = Binding {
                profile,
                scope: fixture::scope(),
            };
            let sealed = stage(
                |commit| Plans::enroll(binding.scope, commit).map(|_| ()),
                |s| vault.payment_seal(epoch, &binding, s),
            )?;
            return Ok(Work::Publish(
                Box::new(Candidate {
                    previous: None,
                    profile,
                    sealed,
                }),
                Purpose::Enroll,
            ));
        }
        let record = record.ok_or(Error::Storage)?;
        let profile = record.head.profile;
        let binding = Binding {
            profile,
            scope: fixture::scope(),
        };
        let bytes = vault
            .state
            .open_payments(epoch, &binding, &record.sealed)
            .map_err(|_| Error::Storage)?;
        let mut book = Plans::open(binding.scope, bytes.as_bytes()).map_err(|_| Error::Storage)?;
        let now = self.current(vault, epoch)?;
        let (purpose, sealed) = match action {
            Action::Enroll { .. } => return Err(Error::Invalid),
            Action::Review { amount } => {
                let (offer, answer) = Offer::present(&book, record.head, now, amount)?;
                self.prompt = Some(offer);
                return Ok(Work::Reply(answer));
            }
            Action::Decide { ticket, approve } => {
                let (approved, plan) =
                    prompt
                        .ok_or(Error::Invalid)?
                        .decide(record.head, &ticket, approve)?;
                let (staged, sealed) =
                    approved.stage(book, fixture::inputs(), &plan, now, |s| {
                        vault.payment_seal(epoch, &binding, s)
                    })?;
                (Purpose::Dispatch(staged), sealed)
            }
            Action::History { .. } => return Ok(Work::Reply(fixture::history(&book)?)),
            Action::Settle { .. } => {
                let (id, evidence) = fixture::receipt(&book)?;
                if book.spends().state(id).map_err(|_| Error::Storage)? == Some(evidence) {
                    return Ok(Work::Reply(fixture::history(&book)?));
                }
                let sealed = stage(
                    |commit| book.observe(id, evidence, commit),
                    |s| vault.payment_seal(epoch, &binding, s),
                )?;
                (Purpose::Settle, sealed)
            }
        };
        Ok(Work::Publish(
            Box::new(Candidate {
                previous: Some(record.head),
                profile,
                sealed,
            }),
            purpose,
        ))
    }
}

// Staging an encrypted snapshot is never a successful durable commit.
fn stage(
    change: impl FnOnce(&mut dyn FnMut(Snapshot<'_>) -> bool) -> std::result::Result<(), RecordError>,
    seal: impl Fn(Snapshot<'_>) -> Option<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut sealed = None;
    let result = change(&mut |snapshot| {
        sealed = seal(snapshot);
        false
    });
    match (result, sealed) {
        (Err(RecordError::Reload), Some(bytes)) => Ok(bytes),
        _ => Err(Error::Storage),
    }
}

fn send(events: &Sender<Event>, step: Step) {
    let _ = events.send(Event::PrivatePayment(Box::new(Completion(step))));
}

fn spawn(work: impl FnOnce() + Send + 'static) -> Result<()> {
    std::thread::Builder::new()
        .name("private-store".into())
        .spawn(work)
        .map(|_| ())
        .map_err(|_| Error::Storage)
}
