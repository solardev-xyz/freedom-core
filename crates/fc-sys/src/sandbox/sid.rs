//! SIDs: a [`Sid`] is a SID's binary form in memory this crate owns (or
//! static memory), always whole and valid, so every call that takes one
//! reads only a valid SID.
//!
//! - **Well-known SIDs** are static data, as `ADMINISTRATORS_SID` in
//!   [`crate::windows`]: [`NULL`], [`EVERYONE`], [`RESTRICTED`],
//!   [`SYSTEM`], [`USERS`], [`ADMINISTRATORS`], and the integrity levels
//!   [`LOW_INTEGRITY`], [`MEDIUM_INTEGRITY`] and [`HIGH_INTEGRITY`].
//! - **A grant's SID G** ([`Sid::grant`], the plan's T6) is built from its
//!   four sub-authorities under the resource-manager authority: S-1-9-
//!   1179796557-a-b-c-d. Deriving a–d (SHA-256 of the grant) is the
//!   caller's job.
//! - **A token's SIDs** are copied out of `GetTokenInformation`'s buffer
//!   ([`crate::sandbox::token`]), the logon SID among them.
//! - **The calls:** [`Sid::is_valid`] (`IsValidSid`) and
//!   [`Sid::to_string_sid`] (`ConvertSidToStringSidW`, for logs and tests).
//!   Each takes words that hold the whole SID their header describes, so
//!   neither can read past them, whatever the words say.

use std::borrow::Cow;
use std::fmt;
use std::io;

use windows_sys::Win32::Foundation::ERROR_INVALID_SID;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{IsValidSid, PSID};
use windows_sys::core::PWSTR;

use super::{Local, win32, win32_error};

/// The most sub-authorities a SID holds (`SID_MAX_SUB_AUTHORITIES`).
pub const MAX_SUB_AUTHORITIES: usize = 15;

/// The NULL authority (S-1-0).
pub const NULL_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 0];
/// The world authority (S-1-1).
pub const WORLD_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 1];
/// The NT authority (S-1-5).
pub const NT_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 5];
/// The resource-manager authority (S-1-9), G's: SIDs under it are an
/// application's own, granted by nothing Windows sets up.
pub const RESOURCE_MANAGER_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 9];
/// The mandatory-label authority (S-1-16): integrity levels.
pub const MANDATORY_LABEL_AUTHORITY: [u8; 6] = [0, 0, 0, 0, 0, 16];

/// G's first sub-authority: "FRDM" as a big-endian `u32`, 1179796557.
pub const GRANT_PREFIX: u32 = u32::from_be_bytes(*b"FRDM");

/// A SID's binary form: revision 1, its sub-authority count, its 48-bit
/// authority (big-endian), then its sub-authorities, each a `DWORD`. Held
/// as words, so it is aligned as the sub-authorities need, and never longer
/// than the SID itself, so it compares (and hashes) as the SID.
///
/// Every value is whole and valid: built here from its parts, checked by
/// `IsValidSid`, or one of the statics.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Sid(Cow<'static, [u32]>);

/// A SID's first word: revision 1, `count` sub-authorities, and the first
/// two bytes of `authority`.
const fn word0(count: u8, authority: [u8; 6]) -> u32 {
    u32::from_ne_bytes([1, count, authority[0], authority[1]])
}

/// A SID's second word: the last four bytes of `authority`.
const fn word1(authority: [u8; 6]) -> u32 {
    u32::from_ne_bytes([authority[2], authority[3], authority[4], authority[5]])
}

/// NULL, or Nobody (S-1-0-0): no one has it, so a token restricted to it
/// alone reaches nothing (Chromium's `USER_LOCKDOWN`).
pub static NULL: Sid = Sid(Cow::Borrowed(&[
    word0(1, NULL_AUTHORITY),
    word1(NULL_AUTHORITY),
    0,
]));
/// Everyone (S-1-1-0).
pub static EVERYONE: Sid = Sid(Cow::Borrowed(&[
    word0(1, WORLD_AUTHORITY),
    word1(WORLD_AUTHORITY),
    0,
]));
/// RESTRICTED (S-1-5-12), which many system objects grant as they grant
/// Users.
pub static RESTRICTED: Sid = Sid(Cow::Borrowed(&[
    word0(1, NT_AUTHORITY),
    word1(NT_AUTHORITY),
    12,
]));
/// LocalSystem (S-1-5-18).
pub static SYSTEM: Sid = Sid(Cow::Borrowed(&[
    word0(1, NT_AUTHORITY),
    word1(NT_AUTHORITY),
    18,
]));
/// BUILTIN\Users (S-1-5-32-545).
pub static USERS: Sid = Sid(Cow::Borrowed(&[
    word0(2, NT_AUTHORITY),
    word1(NT_AUTHORITY),
    32,
    545,
]));
/// BUILTIN\Administrators (S-1-5-32-544).
pub static ADMINISTRATORS: Sid = Sid(Cow::Borrowed(&[
    word0(2, NT_AUTHORITY),
    word1(NT_AUTHORITY),
    32,
    544,
]));
/// Low integrity (S-1-16-4096).
pub static LOW_INTEGRITY: Sid = Sid(Cow::Borrowed(&[
    word0(1, MANDATORY_LABEL_AUTHORITY),
    word1(MANDATORY_LABEL_AUTHORITY),
    0x1000,
]));
/// Medium integrity (S-1-16-8192): a standard user's.
pub static MEDIUM_INTEGRITY: Sid = Sid(Cow::Borrowed(&[
    word0(1, MANDATORY_LABEL_AUTHORITY),
    word1(MANDATORY_LABEL_AUTHORITY),
    0x2000,
]));
/// High integrity (S-1-16-12288): an elevated administrator's.
pub static HIGH_INTEGRITY: Sid = Sid(Cow::Borrowed(&[
    word0(1, MANDATORY_LABEL_AUTHORITY),
    word1(MANDATORY_LABEL_AUTHORITY),
    0x3000,
]));

/// `ERROR_INVALID_SID`.
fn invalid() -> io::Error {
    win32_error(ERROR_INVALID_SID)
}

/// How many words the SID `words` starts with says it takes: its 8-byte
/// header and its sub-authorities, by the count in its second byte.
fn declared_words(words: &[u32]) -> Option<usize> {
    let count = words.first()?.to_ne_bytes()[1];
    Some(2 + usize::from(count))
}

/// Whether `words` hold at least the whole SID their header describes, so a
/// call that reads that SID stays inside them.
fn covered(words: &[u32]) -> bool {
    declared_words(words).is_some_and(|declared| declared <= words.len())
}

impl Sid {
    /// The SID of `authority` and `sub_authorities`. `ERROR_INVALID_SID`
    /// for more than [`MAX_SUB_AUTHORITIES`].
    pub fn new(authority: [u8; 6], sub_authorities: &[u32]) -> io::Result<Sid> {
        let count = u8::try_from(sub_authorities.len())
            .ok()
            .filter(|&count| usize::from(count) <= MAX_SUB_AUTHORITIES)
            .ok_or_else(invalid)?;
        let mut words = Vec::with_capacity(2 + sub_authorities.len());
        words.push(word0(count, authority));
        words.push(word1(authority));
        words.extend_from_slice(sub_authorities);
        Ok(Sid(Cow::Owned(words)))
    }

    /// A grant's SID G (the plan's T6): S-1-9-1179796557-a-b-c-d, the
    /// resource-manager authority, [`GRANT_PREFIX`], then `parts`, which
    /// the caller derives (from SHA-256 of `freedom-sandbox/1`, the gate's
    /// namespace and the grant's path).
    pub fn grant(parts: [u32; 4]) -> Sid {
        let [a, b, c, d] = parts;
        Sid(Cow::Owned(vec![
            word0(5, RESOURCE_MANAGER_AUTHORITY),
            word1(RESOURCE_MANAGER_AUTHORITY),
            GRANT_PREFIX,
            a,
            b,
            c,
            d,
        ]))
    }

    /// The SID whose binary form is exactly `bytes`. `ERROR_INVALID_SID`
    /// for bytes that aren't one whole SID (the header's count and the
    /// length disagree, or more than [`MAX_SUB_AUTHORITIES`]) or a SID
    /// `IsValidSid` refuses, such as one of another revision.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Sid> {
        let words: Vec<u32> = bytes
            .chunks(size_of::<u32>())
            .map(|chunk| chunk.try_into().map(u32::from_ne_bytes))
            .collect::<Result<_, _>>()
            .map_err(|_| invalid())?;
        Sid::from_words(words)
    }

    /// The SID that is exactly `words`: as [`Sid::from_bytes`], for words a
    /// token's buffer held.
    pub(super) fn from_words(words: Vec<u32>) -> io::Result<Sid> {
        let declared = declared_words(&words).ok_or_else(invalid)?;
        if declared != words.len() || declared - 2 > MAX_SUB_AUTHORITIES {
            return Err(invalid());
        }
        if !is_valid_sid(&words) {
            return Err(invalid());
        }
        Ok(Sid(Cow::Owned(words)))
    }

    /// The SID's binary form.
    pub fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }

    /// Its 48-bit authority, big-endian.
    pub fn authority(&self) -> [u8; 6] {
        let [_, _, a0, a1] = self.0[0].to_ne_bytes();
        let [a2, a3, a4, a5] = self.0[1].to_ne_bytes();
        [a0, a1, a2, a3, a4, a5]
    }

    /// Its sub-authorities.
    pub fn sub_authorities(&self) -> &[u32] {
        &self.0[2..]
    }

    /// Its last sub-authority (its RID): an integrity level's value
    /// (`0x1000` Low, `0x2000` Medium, `0x3000` High). `None` for a SID
    /// with none.
    pub fn rid(&self) -> Option<u32> {
        self.sub_authorities().last().copied()
    }

    /// `IsValidSid` on it, which a [`Sid`] always is.
    pub fn is_valid(&self) -> bool {
        is_valid_sid(&self.0)
    }

    /// Its string form, `S-1-...`, as Windows prints it
    /// (`ConvertSidToStringSidW`).
    pub fn to_string_sid(&self) -> io::Result<String> {
        sid_string(&self.0)
    }

    /// Its address, for a call that only reads it (a `PSID`, though the
    /// calls take it as mutable).
    pub(super) fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    /// Its length in bytes.
    pub(super) fn len_bytes(&self) -> usize {
        size_of_val(&*self.0)
    }

    /// Its words.
    pub(super) fn words(&self) -> &[u32] {
        &self.0
    }
}

/// The string form, worked out here: the debug form, which needs no call.
impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a0, a1, a2, a3, a4, a5] = self.authority();
        let authority = u64::from_be_bytes([0, 0, a0, a1, a2, a3, a4, a5]);
        // Windows prints an authority past 32 bits in hex: upper case, no
        // leading zeros (seen on windows-latest).
        if authority >> 32 == 0 {
            write!(f, "S-1-{authority}")?;
        } else {
            write!(f, "S-1-{authority:#X}")?;
        }
        for sub_authority in self.sub_authorities() {
            write!(f, "-{sub_authority}")?;
        }
        Ok(())
    }
}

/// `IsValidSid` on `words`. `false` for words that don't hold the whole SID
/// their header describes, with no call.
#[allow(unsafe_code)]
fn is_valid_sid(words: &[u32]) -> bool {
    if !covered(words) {
        return false;
    }
    // SAFETY: `words` hold the whole SID their header describes (its 8-byte
    // header and the sub-authorities its count names: `covered`), aligned
    // for its DWORDs and live, unwritten, for the call; IsValidSid reads at
    // most that SID and keeps no reference.
    let valid = unsafe { IsValidSid(words.as_ptr().cast_mut().cast()) };
    valid != 0
}

/// `ConvertSidToStringSidW` on `words`: the string form, or the call's
/// code (`ERROR_INVALID_SID` for words that aren't a valid SID). Words
/// that don't hold the whole SID their header describes are
/// `ERROR_INVALID_SID` with no call.
#[allow(unsafe_code)]
fn sid_string(words: &[u32]) -> io::Result<String> {
    if !covered(words) {
        return Err(invalid());
    }
    let mut text: PWSTR = std::ptr::null_mut();
    // SAFETY: `words` hold the whole SID their header describes (`covered`),
    // aligned and live, unwritten, for the call, which reads at most that
    // SID and keeps no reference. `text` is ours, borrowed mutably for the
    // call, which writes only it: a string it allocates with LocalAlloc,
    // which Local frees.
    let ok = unsafe { ConvertSidToStringSidW(words.as_ptr().cast_mut().cast(), &raw mut text) };
    let text = Local::adopt(text.cast());
    win32(ok)?;
    text.wide_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// G's form (T6): valid, S-1-9-1179796557-a-b-c-d in Windows' own
    /// print, and its bytes as a SID lays them out.
    #[test]
    fn g_is_valid_and_prints_under_the_resource_manager_authority() {
        let g = Sid::grant([1, 0x8000_0000, 0xFFFF_FFFF, 0]);
        assert!(g.is_valid());
        let expected = "S-1-9-1179796557-1-2147483648-4294967295-0";
        assert_eq!(g.to_string_sid().unwrap(), expected);
        assert_eq!(format!("{g:?}"), expected);
        assert_eq!(GRANT_PREFIX, 1_179_796_557);
        let mut bytes = vec![1, 5, 0, 0, 0, 0, 0, 9];
        for sub in [GRANT_PREFIX, 1, 0x8000_0000, 0xFFFF_FFFF, 0] {
            bytes.extend(sub.to_le_bytes());
        }
        assert_eq!(g.bytes(), bytes);
        assert_eq!(Sid::from_bytes(&bytes).unwrap(), g);
        assert_eq!(g.authority(), RESOURCE_MANAGER_AUTHORITY);
        assert_eq!(g.sub_authorities()[0], GRANT_PREFIX);
        assert_ne!(Sid::grant([1, 0x8000_0000, 0xFFFF_FFFF, 1]), g);
    }

    /// Each static, as Windows prints it.
    #[test]
    fn the_well_known_sids_print_as_windows_names_them() {
        for (sid, expected) in [
            (&NULL, "S-1-0-0"),
            (&EVERYONE, "S-1-1-0"),
            (&RESTRICTED, "S-1-5-12"),
            (&SYSTEM, "S-1-5-18"),
            (&USERS, "S-1-5-32-545"),
            (&ADMINISTRATORS, "S-1-5-32-544"),
            (&LOW_INTEGRITY, "S-1-16-4096"),
            (&MEDIUM_INTEGRITY, "S-1-16-8192"),
            (&HIGH_INTEGRITY, "S-1-16-12288"),
        ] {
            assert!(sid.is_valid(), "{expected}");
            assert_eq!(sid.to_string_sid().unwrap(), expected);
            assert_eq!(format!("{sid:?}"), expected);
            assert_eq!(sid.len_bytes(), 8 + 4 * sid.sub_authorities().len());
        }
        assert_eq!(LOW_INTEGRITY.rid(), Some(0x1000));
        assert_eq!(
            Sid::new(NT_AUTHORITY, &[32, 545]).unwrap(),
            USERS,
            "built from its parts, it equals the static"
        );
    }

    /// An authority past 32 bits prints in hex, upper case with no leading
    /// zeros, in Windows' print and the debug form alike.
    #[test]
    fn a_wide_authority_prints_in_hex() {
        let sid = Sid::new([0, 1, 0, 0, 0, 0xAB], &[3]).unwrap();
        assert_eq!(sid.to_string_sid().unwrap(), "S-1-0x1000000AB-3");
        assert_eq!(format!("{sid:?}"), "S-1-0x1000000AB-3");
        let widest = Sid::new([0xFF; 6], &[]).unwrap();
        assert_eq!(widest.to_string_sid().unwrap(), "S-1-0xFFFFFFFFFFFF");
        assert_eq!(format!("{widest:?}"), "S-1-0xFFFFFFFFFFFF");
    }

    /// An invalid SID is `ERROR_INVALID_SID`: refused by `IsValidSid` (a
    /// revision 2), by its shape, and by `ConvertSidToStringSidW` itself,
    /// whose own code is kept.
    #[test]
    fn an_invalid_sid_keeps_error_invalid_sid() {
        let code = Some(ERROR_INVALID_SID as i32);
        let mut revision_2 = USERS.bytes();
        revision_2[0] = 2;
        let words: Vec<u32> = revision_2
            .chunks(4)
            .map(|chunk| u32::from_ne_bytes(chunk.try_into().unwrap()))
            .collect();
        assert!(!is_valid_sid(&words));
        assert_eq!(
            Sid::from_bytes(&revision_2).unwrap_err().raw_os_error(),
            code
        );
        // The OS's own refusal: the words are whole, so the call runs.
        assert!(covered(&words));
        assert_eq!(sid_string(&words).unwrap_err().raw_os_error(), code);
        // Its count says more sub-authorities than the bytes hold.
        let mut short = USERS.bytes();
        short[1] = 3;
        assert_eq!(Sid::from_bytes(&short).unwrap_err().raw_os_error(), code);
        assert!(!covered(&[u32::from_ne_bytes([1, 3, 0, 0]), 0, 32, 545]));
        // Not a whole number of words, and empty.
        assert_eq!(
            Sid::from_bytes(&USERS.bytes()[..11])
                .unwrap_err()
                .raw_os_error(),
            code
        );
        assert_eq!(Sid::from_bytes(&[]).unwrap_err().raw_os_error(), code);
        // Sixteen sub-authorities.
        assert_eq!(
            Sid::new(NT_AUTHORITY, &[1; 16]).unwrap_err().raw_os_error(),
            code
        );
        assert!(Sid::new(NT_AUTHORITY, &[1; 15]).unwrap().is_valid());
    }
}
