//! Swarm single-owner chunks (design 0002, "`swarm.sign_soc`": the SOC the
//! core's Swarm machine signs, though that method went at SWM-9),
//! byte-for-byte as bee-js 13 builds them with
//! `makeContentAddressedChunk(payload, span).toSingleOwnerChunk(identifier,
//! key)`. `vectors/signing.json` is the contract. The crate does no I/O.
//!
//! The chunk address is computed here from the payload, so a caller can only
//! get genuine SOC digests signed, never an arbitrary 32-byte value.
//!
//! [`verify`] checks what an external node serves (design 0009).
//!
//! The write side (design 0015, SWM-2) builds what the core sends a node,
//! as bee-js 13.2.0 and its `@ethersphere/core-sdk` 0.2.2 build it:
//! [`chunker`] the chunk tree, [`tar`] a collection's body, [`feed`] feed
//! topics, identifiers and updates, [`soc`] single-owner chunk bodies, and
//! [`gsoc`] GSOC signer mining. `tests/data/write-side.json` is their
//! contract.

pub mod chunker;
pub mod feed;
pub mod gsoc;
pub mod manifest;
pub mod soc;
pub mod tar;
pub mod tree;
pub mod verify;

use fc_evm::{address_of, eip191_digest, keccak256, sign_digest};
use k256::ecdsa::SigningKey;

/// The largest chunk payload.
pub const CHUNK_SIZE: usize = 4096;
const SEGMENT: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("payload size {0} outside 1..=4096")]
    PayloadSize(usize),
    #[error("signing failed")]
    Signing,
    #[error("the payload or identifier isn't the signed chunk's")]
    Mismatch,
}

/// The root of Swarm's binary Merkle tree over the payload, zero-padded to
/// 4096 bytes: 128 segments of 32 bytes, hashed pairwise with keccak256.
pub fn bmt_root(payload: &[u8]) -> Result<[u8; 32], Error> {
    if payload.is_empty() || payload.len() > CHUNK_SIZE {
        return Err(Error::PayloadSize(payload.len()));
    }
    let mut level = vec![0u8; CHUNK_SIZE];
    level[..payload.len()].copy_from_slice(payload);
    while level.len() > SEGMENT {
        level = level.chunks(2 * SEGMENT).flat_map(keccak256).collect();
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&level);
    Ok(root)
}

/// A content-addressed chunk's address: keccak256(span as 8 bytes little
/// endian ‖ BMT root).
pub fn chunk_address(span: u64, payload: &[u8]) -> Result<[u8; 32], Error> {
    let mut data = [0u8; 40];
    data[..8].copy_from_slice(&span.to_le_bytes());
    data[8..].copy_from_slice(&bmt_root(payload)?);
    Ok(keccak256(&data))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedChunk {
    pub span: u64,
    pub chunk_address: [u8; 32],
    /// 65 bytes `r ‖ s ‖ v`, `v ∈ {27, 28}`.
    pub signature: [u8; 65],
    pub owner: [u8; 20],
    pub soc_address: [u8; 32],
}

/// A single-owner chunk ready to sign: everything public, computed before a
/// key is touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedChunk {
    pub span: u64,
    pub chunk_address: [u8; 32],
    identifier: [u8; 32],
    digest: [u8; 32],
}

impl PreparedChunk {
    /// What the key signs: EIP-191 over keccak256(identifier ‖ chunk address),
    /// as bee-js' PrivateKey.sign does.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The signed chunk, from the signature of [`Self::digest`] and the
    /// signing key's address.
    pub fn finish(self, signature: [u8; 65], owner: [u8; 20]) -> SignedChunk {
        let mut soc_input = [0u8; 52];
        soc_input[..32].copy_from_slice(&self.identifier);
        soc_input[32..].copy_from_slice(&owner);
        SignedChunk {
            span: self.span,
            chunk_address: self.chunk_address,
            signature,
            owner,
            soc_address: keccak256(&soc_input),
        }
    }
}

/// Prepares a single-owner chunk. `span` defaults to the payload length; as
/// in bee-js, a span of 0 also means the payload length.
pub fn prepare_soc(
    identifier: &[u8; 32],
    span: Option<u64>,
    payload: &[u8],
) -> Result<PreparedChunk, Error> {
    let span = match span {
        Some(span) if span != 0 => span,
        _ => payload.len() as u64,
    };
    let chunk_address = chunk_address(span, payload)?;
    let mut digest_input = [0u8; 64];
    digest_input[..32].copy_from_slice(identifier);
    digest_input[32..].copy_from_slice(&chunk_address);
    Ok(PreparedChunk {
        span,
        chunk_address,
        identifier: *identifier,
        digest: eip191_digest(&keccak256(&digest_input)),
    })
}

/// `prepare_soc`, sign the digest, `finish`.
pub fn sign_soc(
    key: &SigningKey,
    identifier: &[u8; 32],
    span: Option<u64>,
    payload: &[u8],
) -> Result<SignedChunk, Error> {
    let prepared = prepare_soc(identifier, span, payload)?;
    let signature = sign_digest(key, &prepared.digest()).map_err(|_| Error::Signing)?;
    Ok(prepared.finish(signature, address_of(key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A SOC signature is EIP-191 over the 32-byte SOC digest, which is
    /// exactly an account's `sign.message` of those 32 bytes (#89). So the
    /// guarantee that a SOC signature is bound to a real chunk holds only
    /// for keys that sign nothing else (design 0002, "Accounts as feed
    /// owners").
    #[test]
    fn a_soc_signature_is_a_personal_sign_of_its_digest() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let identifier = [1u8; 32];
        let signed = sign_soc(&key, &identifier, None, b"any payload").unwrap();
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(&identifier);
        input[32..].copy_from_slice(&signed.chunk_address);
        let message = keccak256(&input);
        assert_eq!(
            signed.signature,
            sign_digest(&key, &eip191_digest(&message)).unwrap()
        );
    }

    #[test]
    fn payload_bounds() {
        assert_eq!(bmt_root(&[]), Err(Error::PayloadSize(0)));
        assert_eq!(bmt_root(&[0; 4097]), Err(Error::PayloadSize(4097)));
        assert!(bmt_root(&[0; 4096]).is_ok());
    }
}
