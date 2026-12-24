//! The text of a wallet's backup copy (design 0019, "The backup copy"),
//! which a phone keeps in the user's Keychain:
//!
//! ```text
//! {"version":1,"id":"<32 hex digits>","address":"0x…","made_at_ms":1766540000000,"mnemonic":"…","passphrase":""}
//! ```
//!
//! No desktop build has one, so `vectors/wallet-copy.json` is the design's.

use fc_keys::{Mnemonic, freedom};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use crate::format::unescape_json_string;

/// The longest text, in bytes.
pub const MAX_BYTES: usize = 4096;
const VERSION: u64 = 1;
/// The latest time a copy names: JavaScript's largest exact integer.
const MAX_TIME: u64 = (1 << 53) - 1;

/// A copy that was read.
pub struct WalletCopy {
    pub mnemonic: Mnemonic,
    /// The wallet's address (EIP-55), which its phrase gives.
    pub address: String,
    /// When it was made, in milliseconds since 1970.
    pub made_at_ms: u64,
}

/// Why a copy can't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// A version this code doesn't know: a newer app's.
    Version,
    /// Not a copy's text, or no valid phrase in it.
    Form,
    /// The address isn't its phrase's, or the id isn't its own.
    Mismatch,
}

impl Unreadable {
    /// The reason's name on the wire.
    pub fn reason(self) -> &'static str {
        match self {
            Unreadable::Version => "version",
            Unreadable::Form => "form",
            Unreadable::Mismatch => "mismatch",
        }
    }
}

/// Why a copy can't be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unwritable {
    /// Its text would be longer than [`MAX_BYTES`]: the passphrase is.
    TooLarge,
    /// The text doesn't read back: a bug, or an `id` or a time that is out
    /// of form.
    Unreadable,
}

#[derive(Serialize)]
struct Written<'a> {
    version: u64,
    id: &'a str,
    address: &'a str,
    made_at_ms: u64,
    mnemonic: &'a str,
    passphrase: &'a str,
}

/// Read first, and alone: a newer version may have any other form.
#[derive(Deserialize)]
struct Head {
    version: serde_json::Number,
}

/// The secrets stay raw until they are unescaped into `Zeroizing` buffers,
/// as the vault's are.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read<'a> {
    #[serde(rename = "version")]
    _version: serde::de::IgnoredAny,
    id: &'a str,
    address: &'a str,
    made_at_ms: u64,
    #[serde(borrow)]
    mnemonic: &'a RawValue,
    #[serde(borrow)]
    passphrase: &'a RawValue,
}

/// The text of the copy `id` of the wallet `mnemonic` gives, checked by
/// reading it.
pub fn write(
    id: &str,
    address: &str,
    made_at_ms: u64,
    mnemonic: &Mnemonic,
) -> Result<Zeroizing<Vec<u8>>, Unwritable> {
    let (phrase, passphrase) = (mnemonic.phrase(), mnemonic.passphrase());
    // An escaped byte is 6 at most, so this never reallocates.
    let mut text = Zeroizing::new(Vec::with_capacity(
        (phrase.len() + passphrase.len() + id.len() + address.len()) * 6 + 128,
    ));
    let written = Written {
        version: VERSION,
        id,
        address,
        made_at_ms,
        mnemonic: phrase,
        passphrase,
    };
    serde_json::to_writer(&mut *text, &written).map_err(|_| Unwritable::Unreadable)?;
    if text.len() > MAX_BYTES {
        return Err(Unwritable::TooLarge);
    }
    match read(id, &text) {
        Ok(copy) if copy.mnemonic.same_as(mnemonic) => Ok(text),
        _ => Err(Unwritable::Unreadable),
    }
}

/// Reads the text of the copy that is kept under `id`, and derives its
/// address.
pub fn read(id: &str, text: &[u8]) -> Result<WalletCopy, Unreadable> {
    let form = |_| Unreadable::Form;
    if text.len() > MAX_BYTES {
        return Err(Unreadable::Form);
    }
    let head: Head = serde_json::from_slice(text).map_err(form)?;
    if head.version.as_u64() != Some(VERSION) {
        return Err(Unreadable::Version);
    }
    let read: Read<'_> = serde_json::from_slice(text).map_err(form)?;
    if read.made_at_ms > MAX_TIME {
        return Err(Unreadable::Form);
    }
    let secret = |raw: &RawValue| unescape_json_string(raw.get()).ok_or(Unreadable::Form);
    let mnemonic = Mnemonic::parse(&secret(read.mnemonic)?)
        .map_err(|_| Unreadable::Form)?
        .with_passphrase(&secret(read.passphrase)?);
    let key = freedom::derive_user_wallet(&mnemonic.to_seed(), 0).map_err(|_| Unreadable::Form)?;
    let address = key.address().to_string();
    if read.id != id || read.address != address {
        return Err(Unreadable::Mismatch);
    }
    Ok(WalletCopy {
        mnemonic,
        address,
        made_at_ms: read.made_at_ms,
    })
}
