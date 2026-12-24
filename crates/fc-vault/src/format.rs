//! The `identity-vault.json` file, byte-compatible with freedom-browser's
//! `vault.js` and `@metamask/browser-passworder` 6:
//!
//! ```text
//! {
//!   "version": 1,
//!   "encrypted": "<payload JSON as a string>",
//!   "createdAt": "2026-10-11T19:47:02.123Z"
//! }
//! ```
//!
//! `version` is 1, or 2 when the seed has a BIP-39 passphrase, so a build
//! that knows no passphrase refuses the vault instead of opening another,
//! empty wallet from its words.
//!
//! 2-space indentation and no trailing newline. The payload is compact JSON
//! `{"data","iv","keyMetadata","salt"}`:
//!
//! - **KDF:** PBKDF2-HMAC-SHA-256 over the password's UTF-8 bytes (no
//!   normalization), a 32-byte salt, and `keyMetadata.params.iterations`
//!   (900,000 when writing). Without `keyMetadata`, the legacy 10,000.
//! - **Cipher:** AES-256-GCM with a 16-byte IV (not the usual 12). `data` is
//!   ciphertext followed by the 16-byte tag.
//! - **Encoding:** `data`, `iv` and `salt` are standard padded base64.
//! - **Plaintext:** `JSON.stringify({ mnemonic })`, or
//!   `JSON.stringify({ mnemonic, passphrase })` in version 2.

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use fc_keys::Mnemonic;
use rand_core::TryCryptoRng;
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;

type Aes256Gcm16 = AesGcm<Aes256, aes_gcm::aead::consts::U16>;
type Aes256Gcm12 = AesGcm<Aes256, aes_gcm::aead::consts::U12>;

/// Iterations for newly written vaults (passworder's default).
pub const ITERATIONS: u32 = 900_000;
/// Iterations passworder assumes when `keyMetadata` is missing.
pub const LEGACY_ITERATIONS: u32 = 10_000;
/// The highest iteration count `open` accepts, so a crafted file can't make
/// unlock run for hours. Freedom only ever wrote 900,000.
pub const MAX_ITERATIONS: u32 = 10_000_000;

/// The random and time inputs of one vault file. Fixed values reproduce a
/// file exactly; [`SealParams::random`] is what new vaults use.
#[derive(Clone)]
pub struct SealParams {
    pub salt: [u8; 32],
    pub iv: [u8; 16],
    pub iterations: u32,
    /// `new Date().toISOString()` at creation; see [`iso_timestamp`].
    pub created_at: String,
}

impl SealParams {
    pub fn random<R: TryCryptoRng + ?Sized>(
        rng: &mut R,
        created_at: String,
    ) -> Result<Self, Error> {
        let mut params = SealParams {
            salt: [0; 32],
            iv: [0; 16],
            iterations: ITERATIONS,
            created_at,
        };
        rng.try_fill_bytes(&mut params.salt)
            .map_err(|_| Error::Randomness)?;
        rng.try_fill_bytes(&mut params.iv)
            .map_err(|_| Error::Randomness)?;
        Ok(params)
    }
}

impl std::fmt::Debug for SealParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealParams")
            .field("iterations", &self.iterations)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// `identity-vault.json`'s versions. Which one a vault is says whether it
/// holds a passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Plain = 1,
    WithPassphrase = 2,
}

impl Version {
    fn of(mnemonic: &Mnemonic) -> Self {
        if mnemonic.passphrase().is_empty() {
            Version::Plain
        } else {
            Version::WithPassphrase
        }
    }
}

/// Writes a vault file for `mnemonic` (its words, and its passphrase when it
/// has one), encrypted with `password` (its UTF-8
/// bytes, as `Buffer.from(password, 'utf8')` produces them).
pub fn seal(mnemonic: &Mnemonic, password: &[u8], params: &SealParams) -> Result<String, Error> {
    let key = derive_key(password, &params.salt, params.iterations)?;
    let cipher = Aes256Gcm16::new(&key);

    // JSON.stringify({ mnemonic }) or ({ mnemonic, passphrase }); sized up
    // front (an escaped byte is 6 at most) so it never reallocates.
    let (phrase, passphrase) = (mnemonic.phrase(), mnemonic.passphrase());
    let version = Version::of(mnemonic);
    let plaintext = Plaintext {
        mnemonic: phrase,
        passphrase: (version == Version::WithPassphrase).then_some(passphrase),
    };
    let mut buffer = Zeroizing::new(Vec::with_capacity(
        (phrase.len() + passphrase.len()) * 6 + 64,
    ));
    serde_json::to_writer(&mut *buffer, &plaintext)
        .map_err(|_| Error::Internal("plaintext encoding"))?;
    cipher
        .encrypt_in_place(&Nonce::from(params.iv), b"", &mut *buffer)
        .map_err(|_| Error::Internal("AES-GCM encryption"))?;

    let payload = format!(
        r#"{{"data":"{}","iv":"{}","keyMetadata":{{"algorithm":"PBKDF2","params":{{"iterations":{}}}}},"salt":"{}"}}"#,
        STANDARD.encode(buffer.as_slice()),
        STANDARD.encode(params.iv),
        params.iterations,
        STANDARD.encode(params.salt),
    );
    let encrypted =
        serde_json::to_string(&payload).map_err(|_| Error::Internal("payload encoding"))?;
    let created_at = serde_json::to_string(&params.created_at)
        .map_err(|_| Error::Internal("timestamp encoding"))?;
    Ok(format!(
        "{{\n  \"version\": {},\n  \"encrypted\": {encrypted},\n  \"createdAt\": {created_at}\n}}",
        version as u8,
    ))
}

/// The result of opening a vault file.
pub struct Opened {
    pub mnemonic: Mnemonic,
    /// The PBKDF2 iteration count the file used.
    pub iterations: u32,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("iterations", &self.iterations)
            .finish_non_exhaustive()
    }
}

#[derive(serde::Serialize)]
struct Plaintext<'a> {
    mnemonic: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    passphrase: Option<&'a str>,
}

#[derive(Deserialize)]
struct Envelope {
    /// `None` when the field is missing (`undefined` in JS); an explicit
    /// `null` stays `Some(Null)`.
    #[serde(default, deserialize_with = "present")]
    version: Option<serde_json::Value>,
    /// Any JSON value: its type is checked only after the version, as JS
    /// reads `vault.encrypted` only once it knows the version, so a later
    /// format's envelope reports its version, not a corrupt file.
    encrypted: Option<serde_json::Value>,
}

impl Envelope {
    /// The passworder payload string.
    fn payload(self) -> Result<String, Error> {
        match self.encrypted {
            Some(serde_json::Value::String(payload)) => Ok(payload),
            None | Some(serde_json::Value::Null) => {
                Err(Error::Corrupt("missing encrypted payload"))
            }
            Some(_) => Err(Error::Corrupt("encrypted payload is not a string")),
        }
    }
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct Payload {
    data: String,
    iv: String,
    salt: String,
    /// `None` when missing (legacy 10k); an explicit `null` stays
    /// `Some(Null)`, which passworder fails on.
    #[serde(rename = "keyMetadata", default, deserialize_with = "present")]
    key_metadata: Option<serde_json::Value>,
}

/// The decrypted plaintext, with its secrets kept as raw JSON so they are
/// unescaped into `Zeroizing` buffers by [`unescape_json_string`], never
/// through serde_json's scratch buffer. Neither, for valid JSON of another
/// shape: `decrypted.mnemonic` is undefined in JS.
#[derive(Deserialize, Default)]
struct DecryptedPlaintext<'a> {
    #[serde(borrow, default)]
    mnemonic: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow, default)]
    passphrase: Option<&'a serde_json::value::RawValue>,
}

impl DecryptedPlaintext<'_> {
    /// The passphrase (`""`: none), checked against the envelope's
    /// `version`: there in version 2, and only there.
    fn passphrase(&self, version: Version) -> Result<Zeroizing<String>, Error> {
        let passphrase = match self.passphrase {
            None => Some(Zeroizing::default()),
            Some(raw) => unescape_json_string(raw.get()),
        };
        passphrase
            .filter(|passphrase| passphrase.is_empty() == (version == Version::Plain))
            .ok_or(Error::VersionMismatch(version as u8))
    }
}

/// Reads the envelope and returns its version and the passworder payload
/// string, with the checks `vault.js` makes before decrypting (`version` 1
/// or 2).
pub fn read_envelope(file: &str) -> Result<(Version, String), Error> {
    let envelope: Envelope =
        serde_json::from_str(file).map_err(|_| Error::Corrupt("vault file is not valid JSON"))?;
    let version = match &envelope.version {
        // JS compares numbers, so `1.0` counts as 1 too.
        Some(version) if version.as_f64() == Some(1.0) => Version::Plain,
        Some(version) if version.as_f64() == Some(2.0) => Version::WithPassphrase,
        Some(version) => return Err(Error::UnsupportedVersion(js_string(version))),
        None => return Err(Error::UnsupportedVersion("undefined".into())),
    };
    Ok((version, envelope.payload()?))
}

/// Decrypts a vault file with `password` (UTF-8 bytes), accepting what
/// passworder's reader accepts: Node's lenient base64, 12- or 16-byte IVs,
/// iteration counts as numbers or numeric strings, any algorithm label.
pub fn open(file: &str, password: &[u8]) -> Result<Opened, Error> {
    let (version, payload_json) = read_envelope(file)?;
    let (buffer, iterations) = decrypt_payload(&payload_json, password)?;
    let plaintext: DecryptedPlaintext<'_> = serde_json::from_slice(&buffer).unwrap_or_default();
    let passphrase = plaintext.passphrase(version)?;
    let raw = plaintext.mnemonic.ok_or(Error::InvalidDecryptedMnemonic)?;
    let phrase = unescape_json_string(raw.get()).ok_or(Error::InvalidDecryptedMnemonic)?;
    let mnemonic = Mnemonic::parse(&phrase)
        .map_err(|_| Error::InvalidDecryptedMnemonic)?
        .with_passphrase(&passphrase);
    Ok(Opened {
        mnemonic,
        iterations,
    })
}

/// Checks `password` as JS `vault.verifyPassword` does: [`open`], without
/// checking the decrypted mnemonic. The plaintext is wiped.
pub fn verify_password(file: &str, password: &[u8]) -> Result<(), Error> {
    let (version, payload_json) = read_envelope(file)?;
    let (buffer, _) = decrypt_payload(&payload_json, password)?;
    let plaintext: DecryptedPlaintext<'_> = serde_json::from_slice(&buffer).unwrap_or_default();
    plaintext.passphrase(version).map(|_| ())
}

/// Everything [`open`] and [`verify_password`] check before they derive a
/// key: the envelope, its version, and the payload's shape (JSON, iteration
/// count, base64 fields, IV length). A file that fails here fails whatever
/// the password, so a caller can report it before spending a throttle
/// attempt on it (design 0001's parity table: `no_vault`, then
/// `unsupported_vault_version`, then `throttled`).
pub fn check_structure(file: &str) -> Result<(), Error> {
    let (_, payload_json) = read_envelope(file)?;
    parse_payload(&payload_json).map(|_| ())
}

/// A payload's parts, checked, before any key is derived.
struct Parts {
    iterations: u32,
    salt: Vec<u8>,
    iv: Vec<u8>,
    data: Zeroizing<Vec<u8>>,
}

fn parse_payload(payload_json: &str) -> Result<Parts, Error> {
    let payload: Payload = serde_json::from_str(payload_json)
        .map_err(|_| Error::Corrupt("payload is not valid JSON"))?;
    let iterations = iterations_of(payload.key_metadata.as_ref())?;
    check_iterations(iterations)?;
    let salt = node_base64(&payload.salt, "salt")?;
    let iv = node_base64(&payload.iv, "iv")?;
    let data = Zeroizing::new(node_base64(&payload.data, "data")?);
    if !matches!(iv.len(), 12 | 16) {
        return Err(Error::Corrupt("iv is neither 12 nor 16 bytes"));
    }
    Ok(Parts {
        iterations,
        salt,
        iv,
        data,
    })
}

/// passworder's `decrypt`: derives the key, decrypts, and requires the
/// plaintext to be JSON. Returns the plaintext and the iteration count.
fn decrypt_payload(
    payload_json: &str,
    password: &[u8],
) -> Result<(Zeroizing<Vec<u8>>, u32), Error> {
    let Parts {
        iterations,
        salt,
        iv,
        data: mut buffer,
    } = parse_payload(payload_json)?;

    let key = derive_key(password, &salt, iterations)?;
    // passworder reports every authentication failure as a wrong password.
    match iv.len() {
        16 => Aes256Gcm16::new(&key)
            .decrypt_in_place(
                &Nonce::from(
                    <[u8; 16]>::try_from(iv.as_slice()).map_err(|_| Error::Internal("iv"))?,
                ),
                b"",
                &mut *buffer,
            )
            .map_err(|_| Error::IncorrectPassword)?,
        12 => Aes256Gcm12::new(&key)
            .decrypt_in_place(
                &Nonce::from(
                    <[u8; 12]>::try_from(iv.as_slice()).map_err(|_| Error::Internal("iv"))?,
                ),
                b"",
                &mut *buffer,
            )
            .map_err(|_| Error::IncorrectPassword)?,
        _ => return Err(Error::Corrupt("iv is neither 12 nor 16 bytes")),
    }

    // passworder parses inside the same try as decryption, so malformed
    // plaintext JSON is also "Incorrect password".
    if serde_json::from_slice::<serde::de::IgnoredAny>(buffer.as_slice()).is_err() {
        return Err(Error::IncorrectPassword);
    }
    Ok((buffer, iterations))
}

/// passworder's `keyMetadata.params.iterations`, converted as WebCrypto's
/// `unsigned long` would be: integral numbers, or numeric strings.
fn iterations_of(meta: Option<&serde_json::Value>) -> Result<u32, Error> {
    let Some(meta) = meta else {
        return Ok(LEGACY_ITERATIONS);
    };
    let value = meta
        .get("params")
        .and_then(|params| params.get("iterations"))
        .ok_or(Error::Corrupt("keyMetadata has no params.iterations"))?;
    let number = match value {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
    .ok_or(Error::Corrupt("iteration count is not a number"))?;
    if number.fract() != 0.0 || !(1.0..=f64::from(MAX_ITERATIONS)).contains(&number) {
        return Err(Error::Corrupt("iteration count out of range"));
    }
    // In range and integral, so the conversion is exact.
    Ok(number as u32)
}

fn check_iterations(iterations: u32) -> Result<(), Error> {
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(Error::Corrupt("iteration count out of range"));
    }
    Ok(())
}

/// Unescapes a JSON string literal (with its quotes) into an exactly
/// bounded `Zeroizing` buffer. `None` for a lone surrogate, which JS would
/// keep and then reject as an ill-formed mnemonic.
pub(crate) fn unescape_json_string(raw: &str) -> Option<Zeroizing<String>> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    // Unescaping never lengthens the text, so this never reallocates.
    let mut out = Zeroizing::new(String::with_capacity(inner.len()));
    let mut chars = inner.chars();
    let hex4 = |chars: &mut std::str::Chars<'_>| -> Option<u32> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16 + chars.next()?.to_digit(16)?;
        }
        Some(value)
    };
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let unescaped = match chars.next()? {
            '"' => '"',
            '\\' => '\\',
            '/' => '/',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                let unit = hex4(&mut chars)?;
                if (0xD800..0xDC00).contains(&unit) {
                    if chars.next()? != '\\' || chars.next()? != 'u' {
                        return None;
                    }
                    let low = hex4(&mut chars)?;
                    if !(0xDC00..0xE000).contains(&low) {
                        return None;
                    }
                    char::from_u32(0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00))?
                } else {
                    char::from_u32(unit)?
                }
            }
            _ => return None,
        };
        out.push(unescaped);
    }
    Some(out)
}

/// The JS `password.length >= 8` check: UTF-16 code units, not bytes or
/// characters.
pub fn is_strong_enough(password: &str) -> bool {
    password.encode_utf16().count() >= 8
}

fn derive_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<aes_gcm::Key<Aes256Gcm16>>, Error> {
    let rounds = std::num::NonZeroU32::new(iterations)
        .filter(|rounds| rounds.get() <= MAX_ITERATIONS)
        .ok_or(Error::InvalidParams("iteration count out of range"))?;
    // fc-keys' PBKDF2 wipes its key pads and round buffers; the pbkdf2
    // crate doesn't.
    let derived = fc_keys::kdf::pbkdf2::<Sha256, 32>(password, salt, rounds);
    let mut key = Zeroizing::new(aes_gcm::Key::<Aes256Gcm16>::default());
    key.copy_from_slice(derived.as_slice());
    Ok(key)
}

/// `Buffer.from(value, 'base64')` as passworder uses it: whitespace is
/// ignored, the URL-safe alphabet is accepted, and padding is optional.
/// Other characters make the file corrupt.
fn node_base64(value: &str, field: &'static str) -> Result<Vec<u8>, Error> {
    let mut cleaned = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            c if c.is_ascii_whitespace() => {}
            '-' => cleaned.push('+'),
            '_' => cleaned.push('/'),
            c => cleaned.push(c),
        }
    }
    let unpadded = cleaned.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(unpadded)
        .map_err(|_| Error::Corrupt(field))
}

/// `${value}` in JS, for the "Unsupported vault version: …" message.
fn js_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".into(),
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => i.to_string(),
            // JS prints integral floats without a fraction: `${2.0}` is "2".
            (None, Some(f)) if f.fract() == 0.0 && f.abs() < 1e21 => format!("{f:.0}"),
            _ => n.to_string(),
        },
        // Array.prototype.toString: elements joined by commas, null as "".
        serde_json::Value::Array(items) => items
            .iter()
            .map(|item| match item {
                serde_json::Value::Null => String::new(),
                other => js_string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        serde_json::Value::Object(_) => "[object Object]".into(),
    }
}

/// The latest time a JS `Date` can represent.
const MAX_DATE_MILLIS: u64 = 8_640_000_000_000_000;

/// `new Date(millis).toISOString()`, without reading a clock. Years after
/// 9999 use Date's `+YYYYYY` form; times a `Date` can't hold are an error.
pub fn iso_timestamp(unix_millis: u64) -> Result<String, Error> {
    if unix_millis > MAX_DATE_MILLIS {
        return Err(Error::InvalidParams("time beyond the JS Date range"));
    }
    let millis = unix_millis % 1000;
    let secs = unix_millis / 1000;
    let (hour, minute, second) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let year = if year > 9999 {
        format!("+{year:06}")
    } else {
        format!("{year:04}")
    };
    Ok(format!(
        "{year}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// A vault file around arbitrary `plaintext`, at 1,000 iterations.
    fn file_with(plaintext: &[u8], password: &[u8], iv_len: usize, meta: &str) -> String {
        let salt = [3u8; 32];
        let key = derive_key(password, &salt, 1000).unwrap();
        let mut buffer = plaintext.to_vec();
        let iv: Vec<u8> = (0..iv_len as u8).collect();
        match iv_len {
            16 => Aes256Gcm16::new(&key)
                .encrypt_in_place(
                    &Nonce::from(<[u8; 16]>::try_from(iv.as_slice()).unwrap()),
                    b"",
                    &mut buffer,
                )
                .unwrap(),
            _ => Aes256Gcm12::new(&key)
                .encrypt_in_place(
                    &Nonce::from(<[u8; 12]>::try_from(iv.as_slice()).unwrap()),
                    b"",
                    &mut buffer,
                )
                .unwrap(),
        }
        let payload = format!(
            r#"{{"data":"{}","iv":"{}"{meta},"salt":"{}"}}"#,
            STANDARD.encode(&buffer),
            STANDARD.encode(&iv),
            STANDARD.encode(salt),
        );
        format!(
            r#"{{"version":1,"encrypted":{}}}"#,
            serde_json::to_string(&payload).unwrap()
        )
    }

    const META_1000: &str = r#","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":1000}}"#;

    #[test]
    fn opens_reference_compatible_variants() {
        let plaintext = format!(r#"{{"mnemonic":"{PHRASE}"}}"#);
        // 12-byte IV, as passworder can also read.
        let file = file_with(plaintext.as_bytes(), b"password", 12, META_1000);
        assert_eq!(open(&file, b"password").unwrap().mnemonic.phrase(), PHRASE);
        // Iterations as a numeric string and as an integral float; any label.
        for meta in [
            r#","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":"1000"}}"#,
            r#","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":1000.0}}"#,
            r#","keyMetadata":{"algorithm":"anything","params":{"iterations":1000}}"#,
        ] {
            let file = file_with(plaintext.as_bytes(), b"password", 16, meta);
            assert_eq!(open(&file, b"password").unwrap().iterations, 1000, "{meta}");
        }
        // An explicit null keyMetadata fails in passworder.
        let file = file_with(
            plaintext.as_bytes(),
            b"password",
            16,
            r#","keyMetadata":null"#,
        );
        assert!(matches!(open(&file, b"password"), Err(Error::Corrupt(_))));
    }

    /// What fails whatever the password fails here, before any key is
    /// derived; what needs the password doesn't.
    #[test]
    fn check_structure_needs_no_password() {
        let good = file_with(br#"{"mnemonic":"x"}"#, b"pw", 16, "");
        assert!(check_structure(&good).is_ok());
        // A wrong password only shows when decrypting.
        assert!(matches!(
            verify_password(&good, b"wrong"),
            Err(Error::IncorrectPassword)
        ));

        // Nor does whether the version matches what's inside.
        let at_version =
            |version: u8| good.replacen(r#""version":1"#, &format!(r#""version":{version}"#), 1);
        assert!(check_structure(&at_version(2)).is_ok());
        assert!(matches!(
            check_structure(&at_version(3)),
            Err(Error::UnsupportedVersion(v)) if v == "3"
        ));
        // The version comes first, whatever `encrypted` holds, as in JS: a
        // later format may well change it (review of #116).
        for envelope in [
            r#"{"version":3,"encrypted":7}"#,
            r#"{"version":3,"encrypted":{"data":"x"}}"#,
            r#"{"version":3}"#,
        ] {
            for error in [
                check_structure(envelope).unwrap_err(),
                open(envelope, b"pw").unwrap_err(),
                verify_password(envelope, b"pw").unwrap_err(),
            ] {
                assert_eq!(error, Error::UnsupportedVersion("3".into()), "{envelope}");
            }
        }

        for corrupt in [
            "not json".to_owned(),
            r#"{"version":1}"#.to_owned(),
            r#"{"version":1,"encrypted":"not json"}"#.to_owned(),
            file_with(
                b"{}",
                b"pw",
                12,
                r#","keyMetadata":{"params":{"iterations":0}}"#,
            ),
            good.replacen(r#"\"iv\":\""#, r#"\"iv\":\"AAAA"#, 1),
        ] {
            assert!(
                matches!(check_structure(&corrupt), Err(Error::Corrupt(_))),
                "{corrupt}"
            );
        }
    }

    #[test]
    fn node_base64_variants() {
        let canonical = STANDARD.encode([0xfbu8, 0xff, 0x01, 0x02]);
        assert_eq!(canonical, "+/8BAg==");
        for variant in ["+/8BAg==", "+/8BAg", "-_8BAg==", " +/8B\nAg== "] {
            assert_eq!(
                node_base64(variant, "x").unwrap(),
                [0xfb, 0xff, 0x01, 0x02],
                "{variant:?}"
            );
        }
        assert!(node_base64("+/8B*g==", "x").is_err());
    }

    #[test]
    fn decrypted_plaintext_edge_cases() {
        let open_plain = |plaintext: &[u8]| {
            open(
                &file_with(plaintext, b"password", 16, META_1000),
                b"password",
            )
        };
        // Escaped JSON decodes like JSON.parse would.
        let escaped = format!(
            r#"{{"mnemonic":"{}"}}"#,
            PHRASE.replacen('a', "BSu0061", 1).replace("BS", "\\")
        );
        assert_eq!(
            open_plain(escaped.as_bytes()).unwrap().mnemonic.phrase(),
            PHRASE
        );
        // A lone surrogate is an ill-formed mnemonic.
        let lone = format!(r#"{{"mnemonic":"BSud800{PHRASE}"}}"#).replace("BS", "\\");
        assert_eq!(
            open_plain(lone.as_bytes()).unwrap_err(),
            Error::InvalidDecryptedMnemonic
        );
        // Malformed JSON is reported as passworder does.
        assert_eq!(
            open_plain(b"{not json").unwrap_err(),
            Error::IncorrectPassword
        );
        // Valid JSON without a usable mnemonic.
        for plaintext in [
            &br#"{}"#[..],
            br#"{"mnemonic":5}"#,
            b"5",
            br#"{"mnemonic":"zoo"}"#,
        ] {
            assert_eq!(
                open_plain(plaintext).unwrap_err(),
                Error::InvalidDecryptedMnemonic
            );
        }
    }

    /// A vault opens only when its version says what it holds: the JS's
    /// `Vault version N does not match its contents`, checked before the
    /// mnemonic. Otherwise an edited version could open another wallet.
    #[test]
    fn the_version_must_match_the_contents() {
        let file = |version: u8, plaintext: &str| {
            file_with(plaintext.as_bytes(), b"pw", 16, META_1000).replacen(
                r#""version":1"#,
                &format!(r#""version":{version}"#),
                1,
            )
        };
        let words = format!(r#"{{"mnemonic":"{PHRASE}"}}"#);
        let with =
            |passphrase: &str| format!(r#"{{"mnemonic":"{PHRASE}","passphrase":{passphrase}}}"#);

        for (version, plaintext, passphrase) in [
            (1, words.clone(), ""),
            (1, with(r#""""#), ""),
            (1, with("null"), ""),
            (2, with(r#"" Secret ""#), " Secret "),
        ] {
            let file = file(version, &plaintext);
            assert_eq!(verify_password(&file, b"pw"), Ok(()), "{plaintext}");
            let opened = open(&file, b"pw").unwrap().mnemonic;
            assert_eq!(opened.phrase(), PHRASE);
            assert_eq!(opened.passphrase(), passphrase, "{plaintext}");
        }
        for (version, plaintext) in [
            (1, with(r#""Secret""#)),
            (2, words.clone()),
            (2, with(r#""""#)),
            (2, with("null")),
            (2, with("5")),
            (2, with(r#""BSud800""#).replace("BS", "\\")),
            (2, "5".to_owned()),
            (1, r#"{"mnemonic":"zoo","passphrase":"x"}"#.to_owned()),
        ] {
            let file = file(version, &plaintext);
            let mismatch = Error::VersionMismatch(version);
            assert_eq!(open(&file, b"pw").unwrap_err(), mismatch, "{plaintext}");
            assert_eq!(verify_password(&file, b"pw"), Err(mismatch), "{plaintext}");
            // A wrong password says nothing of it.
            assert_eq!(open(&file, b"no").unwrap_err(), Error::IncorrectPassword);
        }
        assert_eq!(
            Error::VersionMismatch(2).to_string(),
            "Vault version 2 does not match its contents"
        );
    }

    #[test]
    fn a_passphrase_is_sealed_as_version_2() {
        let params = SealParams {
            salt: [1; 32],
            iv: [2; 16],
            iterations: 1000,
            created_at: "x".into(),
        };
        let plain = Mnemonic::parse(PHRASE).unwrap();
        let file = seal(&plain, b"pw", &params).unwrap();
        assert!(file.starts_with("{\n  \"version\": 1,\n"), "{file}");
        for passphrase in [" Secret ", "\u{e9}\u{1f510}", "\"\\\u{0}\n"] {
            let with = plain.duplicate().with_passphrase(passphrase);
            let file = seal(&with, b"pw", &params).unwrap();
            assert!(file.starts_with("{\n  \"version\": 2,\n"), "{file}");
            let opened = open(&file, b"pw").unwrap().mnemonic;
            assert!(opened.same_as(&with), "{passphrase:?}");
        }
    }

    #[test]
    fn unescape_matches_json() {
        let escaped_unicode = format!("\"{}\"", "BSu00e9BSud83dBSudd10").replace("BS", "\\");
        for raw in [
            r#""plain""#,
            r#""a\"b\\c\/d\b\f\n\r\t""#,
            escaped_unicode.as_str(),
        ] {
            let ours = unescape_json_string(raw).unwrap();
            let reference: String = serde_json::from_str(raw).unwrap();
            assert_eq!(ours.as_str(), reference, "{raw}");
            assert!(ours.capacity() <= raw.len());
        }
        assert!(unescape_json_string(r#""\ud800""#).is_none());
        assert!(unescape_json_string(r#""\udc00""#).is_none());
    }

    #[test]
    fn seal_refuses_out_of_range_iterations() {
        let mnemonic = Mnemonic::parse(PHRASE).unwrap();
        for iterations in [0, MAX_ITERATIONS + 1] {
            let params = SealParams {
                salt: [0; 32],
                iv: [0; 16],
                iterations,
                created_at: "x".into(),
            };
            assert!(matches!(
                seal(&mnemonic, b"password", &params),
                Err(Error::InvalidParams(_))
            ));
        }
    }

    #[test]
    fn version_arrays_render_like_js() {
        assert_eq!(
            read_envelope(r#"{"version": [1], "encrypted": "x"}"#).unwrap_err(),
            Error::UnsupportedVersion("1".into())
        );
        assert_eq!(
            read_envelope(r#"{"version": [null, 2, [3, 4]], "encrypted": "x"}"#).unwrap_err(),
            Error::UnsupportedVersion(",2,3,4".into())
        );
    }

    #[test]
    fn iso_timestamps() {
        assert_eq!(iso_timestamp(0).unwrap(), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            iso_timestamp(951_782_400_000).unwrap(),
            "2000-02-29T00:00:00.000Z"
        );
        assert_eq!(
            iso_timestamp(1_700_000_000_123).unwrap(),
            "2023-11-14T22:13:20.123Z"
        );
        assert_eq!(
            iso_timestamp(4_102_444_799_999).unwrap(),
            "2099-12-31T23:59:59.999Z"
        );
        assert_eq!(
            iso_timestamp(253_402_300_799_999).unwrap(),
            "9999-12-31T23:59:59.999Z"
        );
        assert_eq!(
            iso_timestamp(253_402_300_800_000).unwrap(),
            "+010000-01-01T00:00:00.000Z"
        );
        assert_eq!(
            iso_timestamp(MAX_DATE_MILLIS).unwrap(),
            "+275760-09-13T00:00:00.000Z"
        );
        assert!(iso_timestamp(MAX_DATE_MILLIS + 1).is_err());
    }

    #[test]
    fn strength_counts_utf16_units() {
        assert!(!is_strong_enough("1234567"));
        assert!(is_strong_enough("12345678"));
        assert!(
            is_strong_enough(&"\u{1f510}".repeat(4)),
            "4 emoji = 8 UTF-16 units"
        );
        assert!(!is_strong_enough("ééééééé"));
    }

    #[test]
    fn verify_password_only_decrypts_like_js() {
        let plaintext = format!(r#"{{"mnemonic":"{PHRASE}"}}"#);
        let good = file_with(plaintext.as_bytes(), b"pw", 16, META_1000);
        assert_eq!(verify_password(&good, b"pw"), Ok(()));
        assert_eq!(
            verify_password(&good, b"nope"),
            Err(Error::IncorrectPassword)
        );
        // It checks the version, as unlock does...
        let version_3 = good.replacen(r#""version":1"#, r#""version":3"#, 1);
        assert_eq!(
            verify_password(&version_3, b"pw"),
            Err(Error::UnsupportedVersion("3".into()))
        );
        // ...but not the mnemonic, as long as the plaintext is JSON.
        let not_a_mnemonic = file_with(br#"{"other":1}"#, b"pw", 12, META_1000);
        assert_eq!(verify_password(&not_a_mnemonic, b"pw"), Ok(()));
        assert_eq!(
            open(&not_a_mnemonic, b"pw").unwrap_err(),
            Error::InvalidDecryptedMnemonic
        );
        // Plaintext that isn't JSON is "Incorrect password", as in passworder.
        let not_json = file_with(b"not json", b"pw", 12, META_1000);
        assert_eq!(
            verify_password(&not_json, b"pw"),
            Err(Error::IncorrectPassword)
        );
        assert!(matches!(
            verify_password("{", b"pw"),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(
            verify_password(r#"{"version":1}"#, b"pw"),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn unsupported_versions_render_like_js() {
        assert_eq!(
            read_envelope(r#"{"version": 3, "encrypted": "x"}"#).unwrap_err(),
            Error::UnsupportedVersion("3".into())
        );
        for (version, expected) in [
            ("1", Version::Plain),
            ("1.0", Version::Plain),
            ("2", Version::WithPassphrase),
            ("2.0", Version::WithPassphrase),
        ] {
            assert_eq!(
                read_envelope(&format!(r#"{{"version": {version}, "encrypted": "x"}}"#)).unwrap(),
                (expected, "x".into()),
                "{version}"
            );
        }
        assert_eq!(
            read_envelope(r#"{"version": 3.0, "encrypted": "x"}"#).unwrap_err(),
            Error::UnsupportedVersion("3".into())
        );
        assert_eq!(
            read_envelope(r#"{"version": 1.5, "encrypted": "x"}"#).unwrap_err(),
            Error::UnsupportedVersion("1.5".into())
        );
        assert_eq!(
            read_envelope(r#"{"version": "1", "encrypted": "x"}"#).unwrap_err(),
            Error::UnsupportedVersion("1".into())
        );
        assert_eq!(
            read_envelope(r#"{"version": null, "encrypted": "x"}"#).unwrap_err(),
            Error::UnsupportedVersion("null".into())
        );
        assert_eq!(
            read_envelope(r#"{"encrypted": "x"}"#).unwrap_err(),
            Error::UnsupportedVersion("undefined".into())
        );
        assert!(matches!(read_envelope("{"), Err(Error::Corrupt(_))));
    }
}
