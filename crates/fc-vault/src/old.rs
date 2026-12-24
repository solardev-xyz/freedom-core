//! The wallet of the iOS app before this core (design 0021, "The old
//! wallet"), which it kept as three Keychain items: `level`, `blob` and
//! `dek`. The blob is the nonce (12 bytes), the ciphertext and the tag (16)
//! of AES-256-GCM under `dek`, with no additional data, over
//!
//! ```text
//! {"version":1,"mnemonic":"…"}
//! ```
//!
//! Only read here. `tests/fixtures/old-wallet.json` was sealed by CryptoKit.

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use fc_keys::{Mnemonic, freedom};
use serde::Deserialize;
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use crate::format::unescape_json_string;

/// Longer than any blob the old app made: 24 words of eight letters.
pub const MAX_BLOB_BYTES: usize = 1024;
const NONCE: usize = 12;
const VERSION: u64 = 1;

/// An old wallet that was read.
pub struct OldWallet {
    /// Without a passphrase: the old app had none.
    pub mnemonic: Mnemonic,
    /// Its first address (EIP-55).
    pub address: String,
}

/// Why one can't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// The seal doesn't open, or what is in it is no phrase.
    Form,
    /// Its key isn't in the Keychain as it is. No released app wrote that.
    Level,
}

impl Unreadable {
    /// The reason's name on the wire.
    pub fn reason(self) -> &'static str {
        match self {
            Unreadable::Form => "form",
            Unreadable::Level => "level",
        }
    }
}

#[derive(Deserialize)]
struct Blob<'a> {
    version: u64,
    #[serde(borrow)]
    mnemonic: &'a RawValue,
}

/// Opens the three items of one place, and derives the address.
pub fn read(level: &[u8], blob: &[u8], dek: &[u8]) -> Result<OldWallet, Unreadable> {
    match level {
        b"cloud-synced" | b"device-bound" => open(blob, dek),
        _ => Err(Unreadable::Level),
    }
}

/// The same, where nothing says how the key is kept.
pub fn open(blob: &[u8], dek: &[u8]) -> Result<OldWallet, Unreadable> {
    let form = Unreadable::Form;
    if blob.len() > MAX_BLOB_BYTES {
        return Err(form);
    }
    let (nonce, sealed) = blob.split_at_checked(NONCE).ok_or(form)?;
    let nonce = <[u8; NONCE]>::try_from(nonce).map_err(|_| form)?;
    if dek.len() != 32 {
        return Err(form);
    }
    let mut key = Zeroizing::new(Key::<Aes256Gcm>::default());
    key.copy_from_slice(dek);
    let mut text = Zeroizing::new(sealed.to_vec());
    Aes256Gcm::new(&key)
        .decrypt_in_place(&Nonce::from(nonce), b"", &mut *text)
        .map_err(|_| form)?;
    let blob: Blob<'_> = serde_json::from_slice(&text).map_err(|_| form)?;
    if blob.version != VERSION {
        return Err(form);
    }
    let phrase = unescape_json_string(blob.mnemonic.get()).ok_or(form)?;
    let mnemonic = Mnemonic::parse(&phrase).map_err(|_| form)?;
    let key = freedom::derive_user_wallet(&mnemonic.to_seed(), 0).map_err(|_| form)?;
    let address = key.address().to_string();
    Ok(OldWallet { mnemonic, address })
}
