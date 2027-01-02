//! A single offline adapter. It owns the test input, recipient and evidence.
//! The caller can choose between two amounts competing for the same input.
//! No caller-supplied plan, hash, observation, destination or network.

use super::{Error, Result};
use fc_evm::{U256, keccak256};
use fc_wallet_state::private_spends::{
    Id, State,
    plans::Plans,
    review::{self, Approved, Current, Decision, Kind, Terms},
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub(super) fn scope() -> Id {
    keccak256(b"freedom/test-only/31337/pool-a/v1")
}
const INPUT: [Id; 1] = [[0x45; 32]];
// Stand in for a remote chain that survives the engine. A fresh test
// process has no receipt. Each process runs one scenario, with at most
// one accepted payment. Keep only the hash of the public fixture packet.
static MINED: std::sync::OnceLock<Id> = std::sync::OnceLock::new();
const PRIVATE: &[u8] = b"fixture:local recovery data";
const DESTINATION: &[u8] = b"fixture:Bob";
const FULL: u64 = 10_000;
const FEE: u64 = 10;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    Enroll {},
    Review { amount: u64 },
    Decide { ticket: String, approve: bool },
    History {},
    Settle {},
}

/// One outstanding prompt. Keep the time of presentation, never a secret
/// or an encoded plan. The fixture can reconstruct every byte from these.
pub(super) struct Offer {
    head: super::disk::Head,
    pub epoch: u64,
    pub start: Current,
    amount: u64,
    ticket: String,
    nonce: Id,
}

fn terms(amount: u64, created_ms: u64) -> Result<Terms<'static>> {
    if !matches!(amount, 4387 | 2311) {
        return Err(Error::Invalid);
    }
    Ok(Terms {
        kind: Kind::Transfer,
        chain: 31337,
        sender: [0x11; 20],
        asset: [0; 20],
        recipient: DESTINATION,
        input: U256::from_u64(FULL),
        amount: U256::from_u64(amount),
        fee: U256::from_u64(FEE),
        change: U256::from_u64(FULL - FEE - amount),
        created_ms,
        expires_ms: created_ms.checked_add(180_000).ok_or(Error::Invalid)?,
    })
}

// A nonce makes the fixture request distinct even across two identical
// proposals on the same clock. The local suffix must stay out of the packet.
fn encode(amount: u64, created_ms: u64, nonce: Id) -> Result<Zeroizing<Vec<u8>>> {
    let details = terms(amount, created_ms)?;
    let mut adapter = Zeroizing::new(Vec::with_capacity(48 + PRIVATE.len()));
    adapter.extend(nonce);
    adapter.extend(amount.to_be_bytes());
    adapter.extend(created_ms.to_be_bytes());
    adapter.extend(PRIVATE);
    let len = details.encoded_len(&adapter).map_err(|_| Error::Invalid)?;
    let mut record = Zeroizing::new(vec![0; len]);
    review::encode(&details, &adapter, &mut record).map_err(|_| Error::Invalid)?;
    Ok(record)
}

fn wire(adapter: &[u8]) -> Result<&[u8]> {
    adapter
        .strip_suffix(PRIVATE)
        .filter(|bytes| bytes.len() == 48)
        .ok_or(Error::Invalid)
}

fn display(t: &Terms<'_>) -> Value {
    json!({
        "kind": "transfer", "chain": t.chain, "sender": t.sender, "asset": t.asset,
        "recipient": "fixture:Bob", "input": t.input.to_decimal(),
        "amount": t.amount.to_decimal(), "fee": t.fee.to_decimal(), "change": t.change.to_decimal(),
        "created_ms": t.created_ms, "expires_ms": t.expires_ms
    })
}

impl Offer {
    pub fn present(
        book: &Plans<'_>,
        head: super::disk::Head,
        epoch: u64,
        start: Current,
        amount: u64,
    ) -> Result<(Self, Value)> {
        if book
            .spends()
            .unavailable(INPUT[0])
            .map_err(|_| Error::Storage)?
        {
            return Err(Error::Reserved);
        }
        let nonce = super::random()?;
        let bytes = encode(amount, start.unix_ms, nonce)?;
        let (terms, _) = review::decode(&bytes).map_err(|_| Error::Invalid)?;
        let ticket = format!("{:032x}", u128::from_be_bytes(super::random()?));
        let answer = json!({"ticket":ticket, "terms": display(&terms)});
        Ok((
            Self {
                head,
                nonce,
                epoch,
                start,
                amount,
                ticket,
            },
            answer,
        ))
    }

    pub fn decide(
        self,
        head: super::disk::Head,
        ticket: &str,
        approve: bool,
    ) -> Result<(Approved, Zeroizing<Vec<u8>>)> {
        if self.head != head || self.ticket != ticket {
            return Err(Error::Invalid);
        }
        let record = encode(self.amount, self.start.unix_ms, self.nonce)?;
        let approved = review::request(scope(), &INPUT, &record, self.start, |_, _, _| {
            if approve {
                Decision::Approve
            } else {
                Decision::Decline
            }
        })
        .map_err(Error::from)?;
        Ok((approved, record))
    }
}

pub(super) fn inputs() -> &'static [Id] {
    &INPUT
}

/// Compute the transaction to look for from the authenticated plan. Reject
/// incompatible records even if a future adapter can decode their terms.
fn expected(book: &Plans<'_>) -> Result<(Id, Id)> {
    let entries = review::history(book).map_err(|_| Error::Storage)?;
    let [entry] = entries.as_slice() else {
        return Err(Error::Invalid);
    };
    let t = &entry.terms;
    let stored = book
        .plan(entry.payment)
        .map_err(|_| Error::Storage)?
        .ok_or(Error::Storage)?;
    let (_, adapter) = review::decode(stored).map_err(|_| Error::Storage)?;
    let packet = wire(adapter)?;
    let nonce = packet[..32].try_into().map_err(|_| Error::Storage)?;
    let bytes = encode(
        t.amount.to_u64().ok_or(Error::Invalid)?,
        t.created_ms,
        nonce,
    )?;
    let id = fc_wallet_state::private_spends::plans::payment_id(scope(), &INPUT, &bytes)
        .map_err(|_| Error::Storage)?;
    if id != entry.payment {
        return Err(Error::Storage);
    }
    Ok((id, keccak256(packet)))
}

/// A reservation alone cannot settle. Match an actual fixture admission.
pub(super) fn receipt(book: &Plans<'_>) -> Result<(Id, State)> {
    let (id, hash) = expected(book)?;
    if MINED.get() != Some(&hash) {
        return Err(Error::Invalid);
    }
    Ok((id, State::Settled(hash)))
}

pub(super) fn history(book: &Plans<'_>) -> Result<Value> {
    let mut rows = Vec::new();
    if book.ids().map_err(|_| Error::Storage)?.len() != 0 {
        expected(book)?;
    }
    for entry in review::history(book).map_err(|_| Error::Storage)? {
        let state = match entry.state {
            State::Uncertain => "uncertain",
            State::Submitted(_) => "submitted",
            State::Settled(_) => "settled",
        };
        rows.push(json!({"terms":display(&entry.terms),"state":state}));
    }
    Ok(
        json!({"history":rows,"excluded":book.spends().unavailable(INPUT[0]).map_err(|_| Error::Storage)?}),
    )
}

/// The fixture admits one packet and loses its reply. Never echo the
/// adapter bytes or attempt to infer delivery from the local reservation.
pub(super) fn admit(adapter: &[u8]) -> Result<Value> {
    let packet = wire(adapter)?;
    MINED.set(keccak256(packet)).map_err(|_| Error::Invalid)?;
    Ok(json!({"admissions":1, "state":"uncertain"}))
}
