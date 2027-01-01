//! One explicit wallet decision for a single-asset private payment.
//!
//! The trusted adapter verifies the recipient, amounts, inputs, route and
//! quote against the actual protocol request before review. Include the
//! exact request, destination and recovery data in the adapter bytes. Use
//! [encode] in a caller-owned protected buffer. [request] presents the
//! decoded terms and binds the decision to all those bytes and inputs.
//! Never expose these APIs to an untrusted caller or log their arguments.
//!
//! Follow [the writer rules](super). Stage only a sealed candidate, release
//! plaintext before I/O, recheck [Staged::check_commit] at the writer,
//! commit and confirm durability under the original
//! unlock, then reopen that exact snapshot. Consume [Staged] at the final
//! admission to transport. A restart can reconstruct [history] but cannot
//! recover an approval. A failed or abandoned submission leaves the inputs
//! unavailable. Settlement still requires independent protocol evidence.

use super::plans::{MAX_PLAN_BYTES, Plans, Snapshot, payment_id};
use super::{Error, Id, State, take};
use fc_evm::{U256, keccak256};

const HEADER: &[u8] = b"private-review\x01";
// Kind, chain, sender, asset, four values, two timestamps and recipient size.
const FIXED: usize = HEADER.len() + 1 + 8 + 20 + 20 + 4 * 32 + 2 * 8 + 2;
const MAX_RECIPIENT: usize = 256;
/// Maximum lifetime of an outstanding decision on the host's monotonic clock.
pub const MAX_AGE_MS: u64 = 120_000;
/// Keep at least this much of both deadlines for storage and admission.
/// A slow write can still leave an unsent reservation. Never auto-release it.
pub const HANDOFF_MARGIN_MS: u64 = 15_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Transfer,
    Withdrawal,
}

/// EVM chain, sending account, token contract (zero for native), and a
/// canonical protocol recipient. The adapter renders the full destination
/// and asset in trusted UI. Values are unsigned integers in base units.
/// The fee comes from the same asset. Times are Unix milliseconds.
pub struct Terms<'a> {
    pub kind: Kind,
    pub chain: u64,
    pub sender: [u8; 20],
    pub asset: [u8; 20],
    pub recipient: &'a [u8],
    pub input: U256,
    pub amount: U256,
    pub fee: U256,
    pub change: U256,
    pub created_ms: u64,
    pub expires_ms: u64,
}

impl Terms<'_> {
    fn check(&self) -> Result<(), Error> {
        if self.chain == 0
            || self.recipient.is_empty()
            || self.recipient.len() > MAX_RECIPIENT
            || self.amount.is_zero()
            || self
                .amount
                .checked_add(&self.fee)
                .and_then(|n| n.checked_add(&self.change))
                != Some(self.input)
            || self.created_ms >= self.expires_ms
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    pub fn encoded_len(&self, adapter: &[u8]) -> Result<usize, Error> {
        self.check()?;
        let size = FIXED + self.recipient.len();
        if adapter.is_empty() || adapter.len() > MAX_PLAN_BYTES - size {
            return Err(Error::Invalid);
        }
        Ok(size + adapter.len())
    }
}

/// Encode into exactly [Terms::encoded_len] bytes. Never include secret keys.
pub fn encode(terms: &Terms<'_>, adapter: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if terms.encoded_len(adapter)? != out.len() {
        return Err(Error::Invalid);
    }
    let kind = match terms.kind {
        Kind::Transfer => 1,
        Kind::Withdrawal => 2,
    };
    let mut tail = out;
    for bytes in [
        HEADER,
        &[kind],
        &terms.chain.to_be_bytes(),
        &terms.sender,
        &terms.asset,
        &terms.input.to_be_bytes(),
        &terms.amount.to_be_bytes(),
        &terms.fee.to_be_bytes(),
        &terms.change.to_be_bytes(),
        &terms.created_ms.to_be_bytes(),
        &terms.expires_ms.to_be_bytes(),
        &(terms.recipient.len() as u16).to_be_bytes(),
        terms.recipient,
        adapter,
    ] {
        let (field, rest) = tail
            .split_at_mut_checked(bytes.len())
            .ok_or(Error::Invalid)?;
        field.copy_from_slice(bytes);
        tail = rest;
    }
    Ok(())
}

/// Decode history without requiring the original adapter version to still
/// be installed. An expired quote remains readable. An unknown format fails.
pub fn decode(bytes: &[u8]) -> Result<(Terms<'_>, &[u8]), Error> {
    if bytes.len() > MAX_PLAN_BYTES {
        return Err(Error::Invalid);
    }
    let mut rest = bytes.strip_prefix(HEADER).ok_or(Error::Invalid)?;
    let kind = match take(&mut rest)? {
        [1] => Kind::Transfer,
        [2] => Kind::Withdrawal,
        _ => return Err(Error::Invalid),
    };
    let value = |buf: &mut &[u8]| U256::from_be_slice(&take::<32>(buf)?).ok_or(Error::Invalid);
    let terms = Terms {
        kind,
        chain: u64::from_be_bytes(take(&mut rest)?),
        sender: take(&mut rest)?,
        asset: take(&mut rest)?,
        input: value(&mut rest)?,
        amount: value(&mut rest)?,
        fee: value(&mut rest)?,
        change: value(&mut rest)?,
        created_ms: u64::from_be_bytes(take(&mut rest)?),
        expires_ms: u64::from_be_bytes(take(&mut rest)?),
        recipient: {
            let size = u16::from_be_bytes(take(&mut rest)?);
            let (who, tail) = rest
                .split_at_checked(usize::from(size))
                .ok_or(Error::Invalid)?;
            rest = tail;
            who
        },
    };
    terms.encoded_len(rest)?;
    Ok((terms, rest))
}

pub struct Entry<'a> {
    pub payment: Id,
    pub terms: Terms<'a>,
    pub state: State,
}

/// All entries in payment id order. One incompatible record refuses the
/// whole view. Prefer one format per scope. Payments that can spend
/// the same inputs must always share one scope. For migration, enumerate
/// [Plans::ids] and [decode] each record separately. Preserve input
/// exclusions even for unsupported records. For display, callers can sort
/// by created_ms, then payment. Keep this history out of the public
/// transaction database.
pub fn history<'a>(book: &'a Plans<'_>) -> Result<Vec<Entry<'a>>, Error> {
    book.ids()?
        .map(|payment| {
            let (terms, _) = decode(book.plan(payment)?.ok_or(Error::Invalid)?)?;
            Ok(Entry {
                payment,
                terms,
                state: book.spends().state(payment)?.ok_or(Error::Invalid)?,
            })
        })
        .collect()
}

/// Sample in trusted code. Use a unique id per profile and unlock instance,
/// never an epoch number shared by two processes. Revoke on lock or profile
/// change. ticks_ms is monotonic, includes sleep and has no Unix origin.
pub struct Current {
    pub session: Id,
    pub ticks_ms: u64,
    pub unix_ms: u64,
}

pub enum Decision {
    Approve,
    Decline,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("private payment declined")]
    Declined,
    #[error("review expired or wallet changed")]
    Stale,
    #[error("private payment snapshot could not be staged")]
    Seal,
    #[error(transparent)]
    Record(#[from] Error),
}

/// Only in the operation that obtained consent. Never persist or clone.
#[must_use]
pub struct Approved {
    payment: Id,
    start: Current,
    expires_ms: u64,
    lifetime_ms: u64,
}

/// Present the exact plan once. The trusted wallet must check the adapter
/// data and display the terms before answering. A changed quote needs a
/// new decision. Sample the clocks before showing the prompt.
pub fn request(
    scope: Id,
    inputs: &[Id],
    plan: &[u8],
    start: Current,
    review: impl FnOnce(&Terms<'_>, &[Id], &[u8]) -> Decision,
) -> Result<Approved, Refusal> {
    let payment = payment_id(scope, inputs, plan)?;
    let (terms, adapter) = decode(plan)?;
    if start.unix_ms < terms.created_ms
        || terms.expires_ms.saturating_sub(start.unix_ms) < HANDOFF_MARGIN_MS
    {
        return Err(Refusal::Stale);
    }
    if matches!(review(&terms, inputs, adapter), Decision::Decline) {
        return Err(Refusal::Declined);
    }
    Ok(Approved {
        payment,
        expires_ms: terms.expires_ms,
        lifetime_ms: MAX_AGE_MS.min(terms.expires_ms - start.unix_ms),
        start,
    })
}

#[must_use]
pub struct Staged {
    approval: Approved,
    staged: Current,
    envelope: Id,
}

impl Approved {
    fn check(&self, at: &Current, margin: u64) -> Result<(), Refusal> {
        if self.start.session != at.session
            || self.expires_ms.saturating_sub(at.unix_ms) < margin
            || at
                .ticks_ms
                .checked_sub(self.start.ticks_ms)
                .is_none_or(|age| self.lifetime_ms.saturating_sub(age) < margin)
        {
            return Err(Refusal::Stale);
        }
        Ok(())
    }

    /// Consume both decision and borrowed book. The callback must seal the
    /// whole snapshot in memory. A staged candidate is not yet durable.
    /// Drop all plaintext before sending the ciphertext to storage.
    pub fn stage<'a>(
        self,
        mut book: Plans<'a>,
        inputs: &[Id],
        plan: &'a [u8],
        now: Current,
        seal: impl FnOnce(Snapshot<'_>) -> Option<Vec<u8>>,
    ) -> Result<(Staged, Vec<u8>), Refusal> {
        self.check(&now, HANDOFF_MARGIN_MS)?;
        if now.unix_ms < self.start.unix_ms {
            return Err(Refusal::Stale);
        }
        book.spends().ready()?;
        let mut candidate = None;
        let result = book.reserve(self.payment, inputs, plan, |snapshot| {
            candidate = seal(snapshot);
            false // Only storage can confirm durability. Discard this instance.
        });
        match (result, candidate) {
            (Err(Error::Reload), Some(bytes)) if !bytes.is_empty() => Ok((
                Staged {
                    approval: self,
                    staged: now,
                    envelope: keccak256(&bytes),
                },
                bytes,
            )),
            (Err(Error::Reload), _) => Err(Refusal::Seal),
            (Err(error), _) => Err(error.into()),
            (Ok(()), _) => Err(Refusal::Seal),
        }
    }
}

impl Staged {
    /// Recheck immediately before the writer starts the commit, even if
    /// the sealed candidate sat in a queue. On failure discard both.
    pub fn check_commit(&self, now: &Current) -> Result<(), Refusal> {
        self.approval.check(now, HANDOFF_MARGIN_MS)?;
        if now.ticks_ms < self.staged.ticks_ms || now.unix_ms < self.staged.unix_ms {
            return Err(Refusal::Stale);
        }
        Ok(())
    }

    /// Only after confirming the sealed candidate is current and durable,
    /// while still serialized. Pass the exact envelope read back and the
    /// book authenticated from it. Recheck both clocks and the live unlock.
    /// A wall-clock correction cannot extend the original monotonic deadline.
    ///
    /// The callback only admits one request. It receives the **whole local
    /// adapter record**, including private recovery data. Extract only the
    /// reviewed wire request. Never send the record itself. Enqueue without
    /// waiting for transport and release vault plaintext before any I/O.
    /// Handle any reply later through [Plans::observe]. Even a failed
    /// admission consumes this object.
    pub fn dispatch<T>(
        self,
        durable: &Plans<'_>,
        envelope: &[u8],
        now: Current,
        admit: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, Refusal> {
        self.approval.check(&now, 1)?;
        if now.ticks_ms < self.staged.ticks_ms {
            return Err(Refusal::Stale);
        }
        let payment = self.approval.payment;
        if keccak256(envelope) != self.envelope
            || !matches!(durable.spends().state(payment)?, Some(State::Uncertain))
        {
            return Err(Error::Mismatch.into());
        }
        let (_, adapter) = decode(durable.plan(payment)?.ok_or(Error::Mismatch)?)?;
        Ok(admit(adapter))
    }
}
