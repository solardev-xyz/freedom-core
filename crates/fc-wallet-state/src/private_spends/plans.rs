//! Keep the exact approved recovery data alongside each input reservation.
//!
//! The protocol adapter supplies stable bytes covering the whole payment,
//! including the destination, value, change and fees. It must validate that
//! those bytes describe the supplied inputs, both at approval and on recovery.
//! Do not put keys or seeds here. A recovered plan never grants permission to
//! send. Retain even settled plans so a restart can explain every exclusion.
//!
//! This is an inner format for a single authenticated, encrypted commit.
//! Its digests check association, not authenticity, durability or freshness.
//! See the [single-writer requirements](super). Borrow the plans from the
//! caller's protected buffers. The caller wipes those buffers and the encoded
//! snapshot on drop, including on failure.

use super::{BTreeMap, BTreeSet, Error, Id, MAX_INPUTS, MAX_PAYMENTS, Spends, State, take};
use fc_evm::keccak256;

const HEADER: &[u8] = b"private-plans\x01";
const ID_DOMAIN: &[u8] = b"private-payment-id\x01";
const SIZE: usize = 4;
pub const MAX_PLAN_BYTES: usize = 64 * 1024;
pub const MAX_TOTAL_PLAN_BYTES: usize = 4 * 1024 * 1024;
/// Must fit in the fc-vault private payment envelope (payments::MAX_PLAINTEXT).
pub const MAX_BYTES: usize =
    HEADER.len() + SIZE + super::MAX_BYTES + SIZE * MAX_PAYMENTS + MAX_TOTAL_PLAN_BYTES;

/// Derive before approval and check again at reservation. Input order is
/// irrelevant to exclusion. The plan itself is bound byte for byte.
///
/// Treat the id as sensitive. It can confirm guesses about predictable
/// payment details. Keep it inside the encrypted store and the wallet's
/// approval and recovery logic. Never log it or send it to a relay.
pub fn payment_id(scope: Id, inputs: &[Id], plan: &[u8]) -> Result<Id, Error> {
    if inputs.is_empty()
        || inputs.len() > MAX_INPUTS
        || plan.is_empty()
        || plan.len() > MAX_PLAN_BYTES
    {
        return Err(Error::Invalid);
    }
    let unique: BTreeSet<_> = inputs.iter().collect();
    if unique.len() != inputs.len() {
        return Err(Error::Invalid);
    }
    let mut binding = ID_DOMAIN.to_vec();
    binding.extend(scope);
    binding.push(inputs.len() as u8);
    for input in unique {
        binding.extend(input);
    }
    binding.extend(keccak256(plan));
    Ok(keccak256(&binding))
}

pub struct Plans<'a> {
    spends: Spends,
    records: BTreeMap<Id, &'a [u8]>,
    total: usize,
}

/// A transient view for one commit. Encode directly into a protected
/// allocation so there are no intermediate copies of the plan bodies.
pub struct Snapshot<'a> {
    spends: &'a [u8],
    records: &'a BTreeMap<Id, &'a [u8]>,
}

impl Snapshot<'_> {
    pub fn encoded_len(&self) -> usize {
        HEADER.len()
            + SIZE
            + self.spends.len()
            + self
                .records
                .values()
                .map(|plan| SIZE + plan.len())
                .sum::<usize>()
    }

    /// The caller must supply exactly [Self::encoded_len] bytes.
    pub fn encode(&self, out: &mut [u8]) -> Result<(), Error> {
        if out.len() != self.encoded_len() {
            return Err(Error::Invalid);
        }
        let (header, mut rest) = out.split_at_mut(HEADER.len());
        header.copy_from_slice(HEADER);
        for bytes in std::iter::once(self.spends).chain(self.records.values().copied()) {
            let (size, payload) = rest.split_at_mut(SIZE);
            size.copy_from_slice(&(bytes.len() as u32).to_be_bytes());
            let (body, tail) = payload.split_at_mut(bytes.len());
            body.copy_from_slice(bytes);
            rest = tail;
        }
        Ok(())
    }
}

fn field<'a>(bytes: &mut &'a [u8], limit: usize) -> Result<&'a [u8], Error> {
    let len = u32::from_be_bytes(take(bytes)?) as usize;
    if len == 0 || len > limit {
        return Err(Error::Invalid);
    }
    let (body, tail) = bytes.split_at_checked(len).ok_or(Error::Invalid)?;
    *bytes = tail;
    Ok(body)
}

impl<'a> Plans<'a> {
    /// New scopes only. Never enroll on a failed open.
    pub fn enroll(scope: Id, commit: impl FnOnce(Snapshot<'_>) -> bool) -> Result<Self, Error> {
        let records = BTreeMap::new();
        let spends = Spends::enroll(scope, |spends| {
            commit(Snapshot {
                spends,
                records: &records,
            })
        })?;
        Ok(Self {
            spends,
            records,
            total: 0,
        })
    }

    /// Open one complete authenticated, current and durable snapshot.
    /// The inner spends record is followed by one length-prefixed plan per
    /// payment, in ascending id order. Reject missing, extra or switched plans.
    pub fn open(scope: Id, bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid);
        }
        let mut rest = bytes.strip_prefix(HEADER).ok_or(Error::Invalid)?;
        let spends = Spends::open(scope, field(&mut rest, super::MAX_BYTES)?)?;
        let mut records = BTreeMap::new();
        let mut total = 0;
        for (id, payment) in &spends.payments {
            let plan = field(&mut rest, MAX_PLAN_BYTES)?;
            total += plan.len();
            if total > MAX_TOTAL_PLAN_BYTES {
                return Err(Error::Invalid);
            }
            let inputs: Vec<_> = payment.inputs.iter().copied().collect();
            if payment_id(scope, &inputs, plan)? != *id {
                return Err(Error::Mismatch);
            }
            records.insert(*id, plan);
        }
        if !rest.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            spends,
            records,
            total,
        })
    }

    pub fn spends(&self) -> &Spends {
        &self.spends
    }

    /// Enumerate recovery ids, including those already settled, without
    /// relying on a separate index file or a transaction hash.
    pub fn ids(&self) -> Result<impl ExactSizeIterator<Item = Id> + '_, Error> {
        self.spends.ready()?;
        Ok(self.records.keys().copied())
    }

    pub fn plan(&self, payment: Id) -> Result<Option<&[u8]>, Error> {
        self.spends.ready()?;
        Ok(self.records.get(&payment).copied())
    }

    /// The caller checks the approved id before persisting. Return true
    /// only once the entire sealed snapshot is durable. On any commit failure,
    /// discard this instance and reconcile with durable storage.
    pub fn reserve(
        &mut self,
        approved: Id,
        inputs: &[Id],
        plan: &'a [u8],
        commit: impl FnOnce(Snapshot<'_>) -> bool,
    ) -> Result<(), Error> {
        self.spends.ready()?;
        if payment_id(self.spends.scope, inputs, plan)? != approved {
            return Err(Error::Mismatch);
        }
        // A retry after a lost reply must still identify the existing
        // reservation even when no more bytes can be added.
        if self.records.contains_key(&approved) {
            return Err(Error::Duplicate);
        }
        if self.total + plan.len() > MAX_TOTAL_PLAN_BYTES {
            return Err(Error::Full);
        }
        self.spends.reserve(approved, inputs, |spends| {
            self.total += plan.len();
            self.records.insert(approved, plan);
            commit(Snapshot {
                spends,
                records: &self.records,
            })
        })
    }

    /// Apply [Spends::observe] without changing any plan. The caller must
    /// independently establish settlement against that plan before recording it.
    pub fn observe(
        &mut self,
        payment: Id,
        observed: State,
        commit: impl FnOnce(Snapshot<'_>) -> bool,
    ) -> Result<(), Error> {
        self.spends.observe(payment, observed, |spends| {
            commit(Snapshot {
                spends,
                records: &self.records,
            })
        })
    }
}
