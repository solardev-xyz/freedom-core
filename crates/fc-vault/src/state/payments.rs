//! Vault protection for the private payment journal. This is separate from
//! the identity-vault format. Nothing here opens a file or grants a send.
//!
//! Use the same [Binding] and seed to recover after a restart or vault
//! password change. Replacing the seed, including its BIP-39 passphrase,
//! loses access. The caller must enforce a single writer, durability, and
//! freshness independently of the files it is recovering. Even a perfectly
//! authenticated snapshot may predate an outstanding payment.
//!
//! Format (all sizes in bytes): version 1 (1), random salt (32), random
//! nonce (12), AES-256-GCM ciphertext, tag (16). The fresh key per write is
//! HMAC-SHA-256 keyed by the unlocked BIP-39 seed over DOMAIN, profile,
//! scope and salt, in that order. All fields after DOMAIN are fixed width.
//! DOMAIN is also the GCM associated data. A distinct purpose or format
//! must use a distinct domain.

use super::{Epoch, VaultState};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use fc_keys::kdf::Hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"freedom/private-payments/v1\0";
const VERSION: u8 = 1;
const SALT: usize = 32;
const NONCE: usize = 12;
const TAG: usize = 16;
const PREFIX: usize = 1 + SALT + NONCE;

/// Enough for the bounded private payment plans and all their reservations.
pub const MAX_PLAINTEXT: usize = 5 * 1024 * 1024;
/// Limit the file read before passing any bytes to the vault.
pub const MAX_ENVELOPE: usize = PREFIX + MAX_PLAINTEXT + TAG;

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
        &self.0
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("payment vault locked or unlock superseded")]
    Revoked,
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
    pub fn seal_payments(
        &self,
        epoch: Epoch,
        binding: &Binding,
        plaintext: &[u8],
        random: impl FnOnce() -> Option<[u8; SALT + NONCE]>,
    ) -> Result<Vec<u8>, Error> {
        if !self.is_current(epoch) {
            return Err(Error::Revoked);
        }
        if !(1..=MAX_PLAINTEXT).contains(&plaintext.len()) {
            return Err(Error::Invalid);
        }
        let bytes = random().ok_or(Error::Randomness)?;
        let (salt, nonce) = bytes.split_at(SALT);
        let cipher =
            self.payment_cipher(epoch, binding, salt.try_into().map_err(|_| Error::Invalid)?)?;
        let mut body = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG));
        body.extend_from_slice(plaintext);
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
        if !(PREFIX + TAG + 1..=MAX_ENVELOPE).contains(&envelope.len())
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
        Ok(Opened(body, std::marker::PhantomData))
    }
}
