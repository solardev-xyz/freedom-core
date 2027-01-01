//! Durable exclusion of a private payment's inputs across a lost relay reply.
//!
//! A relayer spends its own nonce. The wallet might never learn the hash.
//! Before any request that can spend, reserve all the inputs and durably
//! replace the encrypted snapshot. Serialize each operation from reading
//! through confirmation or abandonment, including any outstanding writes.
//! Only the in-memory operation that staged and confirmed that reservation
//! may hand off once. Reopening the file cannot grant this authority.
//! A restart, new unlock, timeout or missing receipt never authorizes
//! another handoff.
//!
//! The caller owns a single writer, vault lifetime, approval and evidence.
//! Use one stable scope per profile, protocol, chain and pool, shared by
//! every local account that can spend the same inputs. Input ids must also
//! stay stable across reimport and key rotation. Bind the payment id to the
//! entire approved plan, including its scope, inputs, outputs and fees.
//! Keep the private plan with this snapshot in one authenticated commit.
//! Use [plans] to persist both if the host has no such format already.
//! For a wallet review and history over these records see [review].
//! Before opening the bytes, authenticate, check freshness and confirm
//! durability, even if a failed commit left a readable file. A missing or
//! damaged enrolled store is an error. Never initialize over it.
//!
//! This first version retains spent inputs and refuses new reservations at
//! capacity. It has no expiry, pruning or release based on negative evidence.
//! The caller must reconcile with the protocol before offering other funds.

pub mod plans;
pub mod review;

use std::collections::{BTreeMap, BTreeSet};

/// Opaque identifiers, never note secrets, proof material or signed bytes.
/// Keep scope, input and payment ids out of logs and external requests.
/// Transaction hashes can be used to look up receipts.
pub type Id = [u8; 32];

/// Per scope. Like the public journal this bounds both reads and live writes.
pub const MAX_PAYMENTS: usize = 256;
pub const MAX_INPUTS: usize = 32;
const HEADER: &[u8] = b"private-spends\x01";
const WORD: usize = 32;
pub const MAX_BYTES: usize =
    HEADER.len() + WORD + 2 + MAX_PAYMENTS * (2 * WORD + 2 + MAX_INPUTS * WORD);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid private payment record")]
    Invalid,
    #[error("different payment scope")]
    Scope,
    #[error("payment already reserved")]
    Duplicate,
    #[error("payment input already reserved or spent")]
    Unavailable,
    #[error("private payment store full")]
    Full,
    #[error("observation does not match the payment")]
    Mismatch,
    #[error("reload the durable store before continuing")]
    Reload,
}

/// A possible handoff starts at the durable reservation. The hash alone
/// never establishes finality.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum State {
    Uncertain,
    Submitted(Id),
    Settled(Id),
}

#[derive(Clone)]
struct Payment {
    inputs: BTreeSet<Id>,
    state: State,
}

/// No Debug or general-purpose serialization. Encode only for sealed storage.
pub struct Spends {
    scope: Id,
    payments: BTreeMap<Id, Payment>,
    reload: bool,
}

impl Spends {
    /// Commit an empty snapshot as part of enrolling a new scope. The
    /// caller must rule out a previous enrollment, including a lost store.
    /// On failure, resolve enrollment from durable storage before proceeding.
    pub fn enroll(scope: Id, commit: impl FnOnce(&[u8]) -> bool) -> Result<Self, Error> {
        let mut store = Self::empty(scope);
        store.persist(commit)?;
        Ok(store)
    }

    fn empty(scope: Id) -> Self {
        Self {
            scope,
            payments: BTreeMap::new(),
            reload: false,
        }
    }

    pub fn state(&self, payment: Id) -> Result<Option<State>, Error> {
        self.ready()?;
        Ok(self.payments.get(&payment).map(|p| p.state))
    }

    pub fn unavailable(&self, input: Id) -> Result<bool, Error> {
        self.ready()?;
        Ok(self.payments.values().any(|p| p.inputs.contains(&input)))
    }

    /// The caller can discover unresolved ids even when no hash came back.
    pub fn unresolved(&self) -> Result<impl Iterator<Item = (Id, State)> + '_, Error> {
        self.ready()?;
        Ok(self.payments.iter().filter_map(|(id, p)| {
            (!matches!(p.state, State::Settled(_))).then_some((*id, p.state))
        }))
    }

    /// Return Ok only after the caller confirmed a durable commit. Recheck
    /// the approval and vault epoch before sending. A crash or lock in that
    /// gap leaves the inputs unavailable, as for a lost network reply.
    pub fn reserve(
        &mut self,
        payment: Id,
        inputs: &[Id],
        commit: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(), Error> {
        self.insert(payment, inputs)?;
        self.persist(commit)
    }

    fn insert(&mut self, payment: Id, inputs: &[Id]) -> Result<(), Error> {
        self.ready()?;
        if inputs.is_empty() || inputs.len() > MAX_INPUTS {
            return Err(Error::Invalid);
        }
        if self.payments.contains_key(&payment) {
            return Err(Error::Duplicate);
        }
        if self.payments.len() >= MAX_PAYMENTS {
            return Err(Error::Full);
        }
        let unique: BTreeSet<_> = inputs.iter().copied().collect();
        if unique.len() != inputs.len() {
            return Err(Error::Invalid);
        }
        for input in inputs {
            if self.unavailable(*input)? {
                return Err(Error::Unavailable);
            }
        }
        self.payments.insert(
            payment,
            Payment {
                inputs: unique,
                state: State::Uncertain,
            },
        );
        Ok(())
    }

    /// Keep the first reported hash as a lookup hint. Reject conflicting
    /// hints. A verified settlement can supersede any hint, including one
    /// for a replaced transaction. The caller must match the approved plan,
    /// its effects and finality independently of the hint.
    ///
    /// Repeating an observation already durable at commit or open is a
    /// no-op. It never retries a failed flush.
    pub fn observe(
        &mut self,
        payment: Id,
        observed: State,
        commit: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(), Error> {
        self.ready()?;
        let p = self.payments.get_mut(&payment).ok_or(Error::Mismatch)?;
        match (p.state, observed) {
            (_, State::Uncertain) => return Err(Error::Mismatch),
            (old, new) if old == new => return Ok(()),
            (State::Uncertain, State::Submitted(_) | State::Settled(_)) => {}
            (State::Submitted(_), State::Settled(_)) => {}
            _ => return Err(Error::Mismatch),
        }
        p.state = observed;
        self.persist(commit)
    }

    fn ready(&self) -> Result<(), Error> {
        if self.reload {
            Err(Error::Reload)
        } else {
            Ok(())
        }
    }

    fn persist(&mut self, commit: impl FnOnce(&[u8]) -> bool) -> Result<(), Error> {
        // A failed flush can mean the new snapshot is already visible.
        // Leave this instance unusable even if the callback unwinds.
        self.reload = true;
        let mut bytes = HEADER.to_vec();
        bytes.extend(self.scope);
        bytes.extend((self.payments.len() as u16).to_be_bytes());
        for (id, p) in &self.payments {
            bytes.extend(id);
            bytes.push(p.inputs.len() as u8);
            for input in &p.inputs {
                bytes.extend(input);
            }
            match p.state {
                State::Uncertain => bytes.push(0),
                State::Submitted(hash) => {
                    bytes.push(1);
                    bytes.extend(hash);
                }
                State::Settled(hash) => {
                    bytes.push(2);
                    bytes.extend(hash);
                }
            }
        }
        self.reload = !commit(&bytes);
        self.ready()
    }

    /// Replay one complete authenticated snapshot, checking the same input
    /// exclusions as a live reservation. There is no prefix recovery.
    /// The caller must confirm durability of this exact snapshot first,
    /// including after a failed commit. Readability alone is insufficient.
    pub fn open(scope: Id, mut bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        bytes = bytes.strip_prefix(HEADER).ok_or(Error::Invalid)?;
        if take::<WORD>(&mut bytes)? != scope {
            return Err(Error::Scope);
        }
        let count = usize::from(u16::from_be_bytes(take(&mut bytes)?));
        if count > MAX_PAYMENTS {
            return Err(Error::Invalid);
        }
        let mut result = Self::empty(scope);
        for _ in 0..count {
            let id = take(&mut bytes)?;
            let [n] = take(&mut bytes)?;
            if usize::from(n) > MAX_INPUTS {
                return Err(Error::Invalid);
            }
            let inputs = (0..n)
                .map(|_| take(&mut bytes))
                .collect::<Result<Vec<Id>, _>>()?;
            result.insert(id, &inputs)?;
            let state = match take(&mut bytes)? {
                [0] => State::Uncertain,
                [1] => State::Submitted(take(&mut bytes)?),
                [2] => State::Settled(take(&mut bytes)?),
                _ => return Err(Error::Invalid),
            };
            result.payments.get_mut(&id).ok_or(Error::Invalid)?.state = state;
        }
        if !bytes.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(result)
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], Error> {
    let (word, rest) = bytes.split_first_chunk::<N>().ok_or(Error::Invalid)?;
    *bytes = rest;
    Ok(*word)
}
