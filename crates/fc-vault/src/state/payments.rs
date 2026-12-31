//! Vault protection for the private payment journal. This is separate from
//! the identity-vault format. Nothing here opens a file or grants a send.
//!
//! Use the same [Binding] and seed to recover after a restart or vault
//! password change. Replacing the seed, including its BIP-39 passphrase,
//! loses access. The caller must enforce a single writer, durability, and
//! freshness independently of the files it is recovering. Even a perfectly
//! authenticated snapshot may predate an outstanding payment.
//!
//! The format starts with version 1 (1 byte), random salt (32), random
//! nonce (12), AES-256-GCM ciphertext and tag (16). The encrypted data
//! contains a big-endian u32 length, payload and zeroes up to a multiple of 4096.
//! The bucket and timing of writes are visible. The fresh key per write is
//! HMAC-SHA-256 keyed by the unlocked BIP-39 seed over DOMAIN, profile,
//! scope and salt, in that order. All fields after DOMAIN are fixed width.
//! DOMAIN is also the GCM associated data. A distinct purpose or format
//! must use a distinct domain.
//!
//! # Host sequencing
//!
//! Serialize the entire operation per scope, including across workers
//! and processes. Start before reading the current snapshot. Keep the
//! writer exclusive until the durable reservation has been confirmed or
//! the operation abandoned and all outstanding writes have settled.
//! Never hold the vault control path across disk I/O.
//!
//! Read durable ciphertext first. In memory, open, validate, and produce
//! the next sealed candidate. Drop all plaintext before giving a worker
//! only the ciphertext. With a borrowed journal whose commit callback
//! requires durability, stage the sealed bytes and return false (discard
//! the journal on Reload). That result grants no permission to send.
//! Check the epoch again at the actual commit point. Never let a lock
//! wait for a write. If already committed, finish storage only.
//!
//! Only the original, still-live operation that staged those bytes can
//! hand off once. Reopen and confirm that exact durable reservation,
//! check the original epoch, and consume the operation's authority once
//! at handoff. If approval was already consumed, retain its result only
//! in that operation. Never present the token twice. A stored reservation
//! cannot recreate this authority. After uncertainty, restart, revocation
//! or a new unlock, reconcile only. See design 0001,
//! “Concurrency, epochs and revocation”.

use super::{Epoch, VaultState};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use fc_keys::kdf::Hmac;
use sha2::Sha256;
// Re-export the traits a caller implementing the entropy source needs.
pub use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"freedom/private-payments/v1\0";
const SIZE: usize = 4;
const BUCKET: usize = 4096;
const VERSION: u8 = 1;
const SALT: usize = 32;
const NONCE: usize = 12;
const TAG: usize = 16;
const PREFIX: usize = 1 + SALT + NONCE;

/// Must cover fc-wallet-state private_spends::plans::MAX_BYTES (including reservations).
pub const MAX_PLAINTEXT: usize = 5 * 1024 * 1024;
/// Limit the file read before passing any bytes to the vault.
pub const MAX_ENVELOPE: usize = PREFIX + (MAX_PLAINTEXT + SIZE).next_multiple_of(BUCKET) + TAG;

/// Both values come from the trusted caller, never the envelope.
/// Keep them private. All accounts sharing inputs need the same scope.
pub struct Binding {
    /// Stable, independent of the display name and path. Do not reuse on deletion.
    pub profile: [u8; 32],
    /// The journal's protocol, network and deployment scope.
    pub scope: [u8; 32],
}

/// Authenticated plaintext. Borrow it only inside the core, while unlocked.
/// Drop it before releasing the vault or waiting for external work.
/// Rust prevents reading it across a lock on this vault.
/// ```compile_fail
/// use fc_vault::state::{Epoch, LockReason, VaultState, payments::Binding};
/// fn stale(v: &mut VaultState, e: Epoch, b: &Binding, file: &[u8]) {
///     if let Ok(plain) = v.open_payments(e, b, file) {
///         v.lock(LockReason::Manual);
///         let _ = plain.as_bytes();
///     }
/// }
/// ```
pub struct Opened<'vault>(
    Zeroizing<Vec<u8>>,
    std::marker::PhantomData<&'vault VaultState>,
);

impl Opened<'_> {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[SIZE..]
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("payment vault locked or unlock superseded")]
    Revoked,
    #[error("payment snapshot exceeds the size limit")]
    TooLarge,
    #[error("payment snapshot refused")]
    Invalid,
    #[error("payment snapshot randomness unavailable")]
    Randomness,
}

impl VaultState {
    fn payment_cipher(
        &self,
        epoch: Epoch,
        binding: &Binding,
        salt: &[u8; SALT],
    ) -> Result<Aes256Gcm, Error> {
        let active = self.unlocked().map_err(|_| Error::Revoked)?;
        if active.epoch != epoch {
            return Err(Error::Revoked);
        }
        let mut mac = Hmac::<Sha256>::new(active.prepared.seed.as_bytes());
        mac.update(DOMAIN);
        mac.update(&binding.profile);
        mac.update(&binding.scope);
        mac.update(salt);
        let mut key = Zeroizing::new(aes_gcm::Key::<Aes256Gcm>::default());
        mac.finalize_into(&mut key);
        Ok(Aes256Gcm::new(&key))
    }

    /// Seal one complete journal. Supply fresh cryptographic randomness on
    /// every call, even on a retry after a failed write. The source must be
    /// trusted. Repeating the 44 bytes for the same wallet and binding
    /// reuses a key and nonce and breaks confidentiality. Check the vault's
    /// clock before either operation. Epochs belong to one vault instance
    /// and do not authenticate a profile. No operation extends the unlock deadline.
    pub fn seal_payments<R: TryCryptoRng + ?Sized>(
        &self,
        epoch: Epoch,
        binding: &Binding,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        if !self.is_current(epoch) {
            return Err(Error::Revoked);
        }
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        if plaintext.is_empty() {
            return Err(Error::Invalid);
        }
        let mut bytes = [0; SALT + NONCE];
        rng.try_fill_bytes(&mut bytes)
            .map_err(|_| Error::Randomness)?;
        let (salt, nonce) = bytes.split_at(SALT);
        let cipher =
            self.payment_cipher(epoch, binding, salt.try_into().map_err(|_| Error::Invalid)?)?;
        let padded = (SIZE + plaintext.len()).next_multiple_of(BUCKET);
        let mut body = Zeroizing::new(Vec::with_capacity(padded + TAG));
        body.extend_from_slice(&(plaintext.len() as u32).to_be_bytes());
        body.extend_from_slice(plaintext);
        body.resize(padded, 0);
        cipher
            .encrypt_in_place(
                Nonce::try_from(nonce)
                    .as_ref()
                    .map_err(|_| Error::Invalid)?,
                DOMAIN,
                &mut *body,
            )
            .map_err(|_| Error::Invalid)?;
        let mut out = Vec::with_capacity(PREFIX + body.len());
        out.push(VERSION);
        out.extend_from_slice(&bytes);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Authenticate and decrypt under the current unlock. An older valid
    /// envelope also decrypts. Check it against a trusted external head
    /// before opening it and validate the payment records before use.
    pub fn open_payments(
        &self,
        epoch: Epoch,
        binding: &Binding,
        envelope: &[u8],
    ) -> Result<Opened<'_>, Error> {
        if !self.is_current(epoch) {
            return Err(Error::Revoked);
        }
        if envelope.len() > MAX_ENVELOPE {
            return Err(Error::TooLarge);
        }
        if envelope.len() < PREFIX + TAG + BUCKET
            || !(envelope.len() - PREFIX - TAG).is_multiple_of(BUCKET)
            || envelope.first() != Some(&VERSION)
        {
            return Err(Error::Invalid);
        }
        let (header, sealed) = envelope[1..].split_at(SALT + NONCE);
        let (salt, nonce) = header.split_at(SALT);
        let cipher =
            self.payment_cipher(epoch, binding, salt.try_into().map_err(|_| Error::Invalid)?)?;
        let mut body = Zeroizing::new(sealed.to_vec());
        cipher
            .decrypt_in_place(
                Nonce::try_from(nonce)
                    .as_ref()
                    .map_err(|_| Error::Invalid)?,
                DOMAIN,
                &mut *body,
            )
            .map_err(|_| Error::Invalid)?;
        let end = unpadded_len(&body)?;
        body.truncate(end);
        Ok(Opened(body, std::marker::PhantomData))
    }
}

fn unpadded_len(body: &[u8]) -> Result<usize, Error> {
    let (size, payload) = body.split_at_checked(SIZE).ok_or(Error::Invalid)?;
    let len = u32::from_be_bytes(size.try_into().map_err(|_| Error::Invalid)?) as usize;
    if !(1..=MAX_PLAINTEXT).contains(&len)
        || (SIZE + len).next_multiple_of(BUCKET) != body.len()
        || payload[len..].iter().any(|&b| b != 0)
    {
        return Err(Error::Invalid);
    }
    Ok(SIZE + len)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_noncanonical_padding_even_after_authentication() {
        let mut bytes = vec![0; BUCKET];
        assert_eq!(unpadded_len(&bytes), Err(Error::Invalid));
        bytes[3] = 1;
        assert_eq!(unpadded_len(&bytes), Ok(5));
        bytes[5] = 1;
        assert_eq!(unpadded_len(&bytes), Err(Error::Invalid));
        bytes[5] = 0;
        bytes.resize(BUCKET * 2, 0);
        assert_eq!(unpadded_len(&bytes), Err(Error::Invalid));
        bytes[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(unpadded_len(&bytes), Err(Error::Invalid));
    }
}
