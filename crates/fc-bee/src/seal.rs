//! #946's seal record (`keys/keystore-password.sealed`), as `readSeal`
//! parses it, and the keystore it binds to.
//!
//! The record is `{ "version": 2, "ciphertext": <base64>, "keystoreSha256":
//! <64 lowercase hex, or null> }`: the password sealed with Electron's
//! `safeStorage`, and the SHA-256 of the `keys/swarm.key` bytes it was
//! sealed for, null when the node had no keystore then. A record whose
//! digest doesn't name the keystore as it is now is a broken pair, and a
//! null one names only the absence of a keystore (design 0013's T4).

use fc_json::JsValue;
use sha2::{Digest, Sha256};

/// The seal record format `readSeal` reads.
const SEAL_VERSION: f64 = 2.0;

/// The text isn't a seal record (`readSeal`'s `not a seal record`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotASeal;

impl std::fmt::Display for NotASeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a seal record")
    }
}

impl std::error::Error for NotASeal {}

/// A seal record's form and binding. Its ciphertext is checked to be a
/// string and not kept: only main opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealRecord {
    keystore_sha256: Option<[u8; 32]>,
}

/// The SHA-256 of a keystore's bytes, as a seal names it (`keystoreDigest`).
pub fn keystore_sha256(keystore: &[u8]) -> [u8; 32] {
    Sha256::digest(keystore).into()
}

impl SealRecord {
    /// The record in `text` (the seal file's bytes as UTF-8, as main reads
    /// them), as `readSeal` takes it: `JSON.parse`, then `version` exactly
    /// the number 2, a string `ciphertext`, and a `keystoreSha256` that is
    /// null or 64 lowercase hex digits. Anything else is [`NotASeal`].
    ///
    /// One deviation: a record nested deeper than fc-json reads (512
    /// levels) isn't one, where `JSON.parse` would read it
    /// (`vectors/bee-seal.json`, `json-depth`).
    pub fn parse(text: &str) -> Result<Self, NotASeal> {
        let record = fc_json::parse(text).map_err(|_| NotASeal)?;
        // `record?.version !== SEAL_VERSION`: a property of anything but an
        // object is undefined.
        if !matches!(record.get("version"), Some(JsValue::Number(n)) if *n == SEAL_VERSION) {
            return Err(NotASeal);
        }
        if !matches!(record.get("ciphertext"), Some(JsValue::String(_))) {
            return Err(NotASeal);
        }
        let keystore_sha256 = match record.get("keystoreSha256") {
            Some(JsValue::Null) => None,
            Some(JsValue::String(digest)) => Some(lower_hex_32(digest.as_str()).ok_or(NotASeal)?),
            _ => return Err(NotASeal),
        };
        Ok(SealRecord { keystore_sha256 })
    }

    /// The SHA-256 of the keystore the record was sealed for, or `None` for
    /// a record sealed with no keystore.
    pub fn keystore_sha256(&self) -> Option<&[u8; 32]> {
        self.keystore_sha256.as_ref()
    }

    /// Whether the record belongs to `keystore`, keys/swarm.key's bytes as
    /// they are now (`None`: there is none). A digest must be that
    /// keystore's; a null digest belongs only to no keystore.
    pub fn binds_to(&self, keystore: Option<&[u8]>) -> bool {
        match (&self.keystore_sha256, keystore) {
            (Some(digest), Some(bytes)) => *digest == keystore_sha256(bytes),
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
}

/// `/^[0-9a-f]{64}$/`, decoded.
fn lower_hex_32(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
        *byte = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(out)
}
