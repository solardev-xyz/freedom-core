//! DPAPI, Windows' data protection: the calls the key store's `Unattended`
//! backend makes on Windows (design 0013, "DPAPI's blob"; PRF-7e's helper
//! backend calls them). [`protect`] seals bytes into a blob that only this
//! user's account opens again, and only under the same entropy;
//! [`unprotect`] opens such a blob.
//!
//! - **How both calls run:** `CRYPTPROTECT_UI_FORBIDDEN`, so a call that
//!   would need a dialog fails instead; the user's scope (no
//!   `CRYPTPROTECT_LOCAL_MACHINE`); no description, no prompt, and the
//!   caller's entropy, none when it is empty.
//! - **Each FFI call** (`CryptProtectData`, `CryptUnprotectData`, and
//!   `LocalFree` on the buffer each allocates for its output) is one unsafe
//!   block with its `SAFETY` comment, as is `LocalSize`. That buffer is
//!   owned from the moment the call returns, on every path, and on drop is
//!   wiped whole, by the allocation's own size, then freed once.
//!   [`unprotect`] copies the bytes into a `Zeroizing` vector before the
//!   free.
//! - **The error map** ([`DpapiError::from_code`]) sorts Windows' codes
//!   into a blob DPAPI refuses (`invalidated`), no security authority
//!   reachable (`unavailable`, `no_authority`), and anything else. It is
//!   pure, so it builds on every OS, and its table test runs on each. The
//!   calls are Windows-only.

use std::fmt;

/// The flags of both calls: no UI, ever (a call that would need it fails
/// with `ERROR_PASSWORD_RESTRICTION`), in the user's scope, since
/// `CRYPTPROTECT_LOCAL_MACHINE` (4) isn't set: only this user's account
/// opens the blob. `CRYPTPROTECT_UI_FORBIDDEN`'s value (dpapi.h), checked
/// against windows-sys's at compile time on Windows.
#[cfg_attr(not(windows), allow(dead_code))]
const FLAGS: u32 = 0x1;

// The codes the map names (winerror.h). Literals, so the map and its table
// test build on every OS; on Windows each one windows-sys's
// `Win32_Foundation` has is checked against it at compile time. The RPC
// codes are in its `Win32_System_Rpc`, which this crate doesn't enable.

/// `ERROR_INVALID_DATA`: the blob's MAC doesn't verify, as for a blob
/// changed or cut short, or made under other entropy (Wine's tests, which
/// also run on Windows, expect it for missing or other entropy).
const ERROR_INVALID_DATA: u32 = 13;
/// `ERROR_INVALID_PARAMETER`: `CryptUnprotectData`'s documentation names
/// it, beside `ERROR_INVALID_DATA`, for a tampered blob. The calls' other
/// parameters are fixed and valid, so here it is the blob's.
const ERROR_INVALID_PARAMETER: u32 = 87;
/// `NTE_BAD_LEN`: a length in the blob doesn't fit.
const NTE_BAD_LEN: u32 = 0x8009_0004;
/// `NTE_BAD_DATA`: the blob's data doesn't decrypt.
const NTE_BAD_DATA: u32 = 0x8009_0005;
/// `NTE_BAD_VER`: a version in the blob that DPAPI doesn't know.
const NTE_BAD_VER: u32 = 0x8009_0007;
/// `NTE_BAD_ALGID`: an algorithm in the blob that DPAPI doesn't know.
const NTE_BAD_ALGID: u32 = 0x8009_0008;
/// `NTE_BAD_KEY_STATE`: the master key the blob names isn't usable by this
/// logon: another account's blob, another machine's, or a master key lost
/// to a password reset (SpecterOps' DPAPI notes; Chromium's
/// `OSCrypt.Win.KeyDecryptionError`).
const NTE_BAD_KEY_STATE: u32 = 0x8009_000B;

/// `ERROR_NO_LOGON_SERVERS`: no domain controller answers.
const ERROR_NO_LOGON_SERVERS: u32 = 1311;
/// `ERROR_NO_SUCH_LOGON_SESSION`: the security authority holds no logon
/// session, so no credentials, to open this user's master key with.
const ERROR_NO_SUCH_LOGON_SESSION: u32 = 1312;
/// `ERROR_CANT_ACCESS_DOMAIN_INFO`: the domain's information is out of
/// reach.
const ERROR_CANT_ACCESS_DOMAIN_INFO: u32 = 1351;
/// `ERROR_NO_SUCH_DOMAIN`: the domain's controller can't be found.
const ERROR_NO_SUCH_DOMAIN: u32 = 1355;
/// `RPC_S_UNKNOWN_IF`: the security authority's interface isn't
/// registered.
const RPC_S_UNKNOWN_IF: u32 = 1717;
/// `RPC_S_SERVER_UNAVAILABLE`: the security authority, or the domain
/// controller it asks, doesn't answer.
const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
/// `RPC_S_SERVER_TOO_BUSY`.
const RPC_S_SERVER_TOO_BUSY: u32 = 1723;
/// `RPC_S_CALL_FAILED`.
const RPC_S_CALL_FAILED: u32 = 1726;
/// `RPC_S_CALL_FAILED_DNE`.
const RPC_S_CALL_FAILED_DNE: u32 = 1727;
/// `EPT_S_NOT_REGISTERED`: no endpoint for the security authority's
/// interface.
const EPT_S_NOT_REGISTERED: u32 = 1753;
/// `ERROR_DOMAIN_CONTROLLER_NOT_FOUND`.
const ERROR_DOMAIN_CONTROLLER_NOT_FOUND: u32 = 1908;
/// `SEC_E_DELEGATION_REQUIRED`: a new master key's backup needs a
/// read-write domain controller it can't reach (Microsoft's "DPAPI
/// MasterKey backup failures when RWDC isn't available").
const SEC_E_DELEGATION_REQUIRED: u32 = 0x8009_0345;

/// `ERROR_ARITHMETIC_OVERFLOW`: an input past `u32::MAX` bytes, which a
/// `DATA_BLOB` can't describe. Not DPAPI's: refused before any call, and
/// not one the map names.
#[cfg_attr(not(windows), allow(dead_code))]
const ERROR_ARITHMETIC_OVERFLOW: u32 = 534;

/// `HRESULT_FROM_WIN32`'s form of a Win32 code: severity 1, facility 7
/// (`FACILITY_WIN32`), the code in the low 16 bits. The map reads it as
/// the code (.NET's `ProtectedData` reads DPAPI's `ERROR_FILE_NOT_FOUND`
/// in both forms).
const FACILITY_WIN32: u32 = 0x8007_0000;

/// Why a DPAPI call failed, sorted by what it means for the key, with
/// Windows' code (`GetLastError`) kept for the record.
///
/// [`DpapiError::from_code`] is the map: its variants are the key store's
/// answers (design 0013, "The helper"), which PRF-7e's backend gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpapiError {
    /// DPAPI refuses the blob: changed or cut short, made under other
    /// entropy, or made by another account, or on a machine this account's
    /// DPAPI keys don't reach. `CryptUnprotectData` doesn't tell these
    /// apart. The key store's `invalidated`: at an open it deletes
    /// nothing, and each secret under the key takes its fallback path
    /// (0013, "DPAPI's blob").
    Invalidated(u32),
    /// No security authority answers: the local one, or the domain
    /// controller it asks. The key store's `unavailable`, with the reason
    /// `no_authority`.
    NoAuthority(u32),
    /// Any other code: the key store's `backend`, with the reason
    /// `status`, as the macOS backend answers an OSStatus it doesn't tell
    /// apart.
    Other(u32),
}

impl DpapiError {
    /// The map, from a failed call's code. A Win32 code in its HRESULT form
    /// maps as the code; the variant keeps the code as it came.
    pub const fn from_code(code: u32) -> DpapiError {
        let win32 = if code & 0xFFFF_0000 == FACILITY_WIN32 {
            code & 0xFFFF
        } else {
            code
        };
        match win32 {
            ERROR_INVALID_DATA
            | ERROR_INVALID_PARAMETER
            | NTE_BAD_LEN
            | NTE_BAD_DATA
            | NTE_BAD_VER
            | NTE_BAD_ALGID
            | NTE_BAD_KEY_STATE => DpapiError::Invalidated(code),
            ERROR_NO_LOGON_SERVERS
            | ERROR_NO_SUCH_LOGON_SESSION
            | ERROR_CANT_ACCESS_DOMAIN_INFO
            | ERROR_NO_SUCH_DOMAIN
            | RPC_S_UNKNOWN_IF
            | RPC_S_SERVER_UNAVAILABLE
            | RPC_S_SERVER_TOO_BUSY
            | RPC_S_CALL_FAILED
            | RPC_S_CALL_FAILED_DNE
            | EPT_S_NOT_REGISTERED
            | ERROR_DOMAIN_CONTROLLER_NOT_FOUND
            | SEC_E_DELEGATION_REQUIRED => DpapiError::NoAuthority(code),
            _ => DpapiError::Other(code),
        }
    }

    /// Windows' code, as the call left it.
    pub const fn code(self) -> u32 {
        match self {
            DpapiError::Invalidated(code)
            | DpapiError::NoAuthority(code)
            | DpapiError::Other(code) => code,
        }
    }
}

impl fmt::Display for DpapiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DpapiError::Invalidated(code) => write!(f, "DPAPI refused the blob ({code:#010x})"),
            DpapiError::NoAuthority(code) => {
                write!(f, "no security authority answered DPAPI ({code:#010x})")
            }
            DpapiError::Other(code) => write!(f, "DPAPI failed ({code:#010x})"),
        }
    }
}

impl std::error::Error for DpapiError {}

#[cfg(windows)]
pub use calls::{protect, unprotect};

/// The calls themselves, on Windows.
#[cfg(windows)]
mod calls {
    use std::marker::PhantomData;
    use std::mem::MaybeUninit;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData,
    };
    use windows_sys::Win32::System::Memory::LocalSize;
    use windows_sys::core::BOOL;
    use zeroize::{Zeroize, Zeroizing};

    use super::{DpapiError, ERROR_ARITHMETIC_OVERFLOW, ERROR_INVALID_DATA, FLAGS};

    /// Each literal the map names, against windows-sys's value, where
    /// windows-sys's enabled features have it.
    mod checked {
        use crate::dpapi as d;
        use windows_sys::Win32::Foundation as f;
        use windows_sys::Win32::Security::Cryptography as c;

        const _: () = assert!(d::FLAGS == c::CRYPTPROTECT_UI_FORBIDDEN);
        const _: () = assert!(d::FLAGS & c::CRYPTPROTECT_LOCAL_MACHINE == 0);
        const _: () = assert!(d::ERROR_INVALID_DATA == f::ERROR_INVALID_DATA);
        const _: () = assert!(d::ERROR_INVALID_PARAMETER == f::ERROR_INVALID_PARAMETER);
        const _: () = assert!(d::NTE_BAD_LEN == f::NTE_BAD_LEN as u32);
        const _: () = assert!(d::NTE_BAD_DATA == f::NTE_BAD_DATA as u32);
        const _: () = assert!(d::NTE_BAD_VER == f::NTE_BAD_VER as u32);
        const _: () = assert!(d::NTE_BAD_ALGID == f::NTE_BAD_ALGID as u32);
        const _: () = assert!(d::NTE_BAD_KEY_STATE == f::NTE_BAD_KEY_STATE as u32);
        const _: () = assert!(d::ERROR_NO_LOGON_SERVERS == f::ERROR_NO_LOGON_SERVERS);
        const _: () = assert!(d::ERROR_NO_SUCH_LOGON_SESSION == f::ERROR_NO_SUCH_LOGON_SESSION);
        const _: () = assert!(d::ERROR_CANT_ACCESS_DOMAIN_INFO == f::ERROR_CANT_ACCESS_DOMAIN_INFO);
        const _: () = assert!(d::ERROR_NO_SUCH_DOMAIN == f::ERROR_NO_SUCH_DOMAIN);
        const _: () =
            assert!(d::ERROR_DOMAIN_CONTROLLER_NOT_FOUND == f::ERROR_DOMAIN_CONTROLLER_NOT_FOUND);
        const _: () = assert!(d::SEC_E_DELEGATION_REQUIRED == f::SEC_E_DELEGATION_REQUIRED as u32);
        const _: () = assert!(d::ERROR_ARITHMETIC_OVERFLOW == f::ERROR_ARITHMETIC_OVERFLOW);
    }

    /// The address an empty input points to: DPAPI refuses a NULL
    /// `pbData` even with `cbData` 0, so an empty input is this live byte
    /// with length 0, as .NET's `ProtectedData` points an empty array at a
    /// one-byte one. Length 0, so DPAPI never reads it.
    static NON_EMPTY: [u8; 1] = [0];

    /// A `DATA_BLOB` borrowing `'a`'s bytes: a call's input, which DPAPI
    /// only reads. Empty bytes are [`NON_EMPTY`]'s live address and a zero
    /// length.
    struct In<'a> {
        blob: CRYPT_INTEGER_BLOB,
        bytes: PhantomData<&'a [u8]>,
    }

    impl<'a> In<'a> {
        fn new(bytes: &'a [u8]) -> Result<In<'a>, DpapiError> {
            let len = u32::try_from(bytes.len())
                .map_err(|_| DpapiError::from_code(ERROR_ARITHMETIC_OVERFLOW))?;
            let data = if bytes.is_empty() {
                NON_EMPTY.as_ptr().cast_mut()
            } else {
                bytes.as_ptr().cast_mut()
            };
            Ok(In {
                blob: CRYPT_INTEGER_BLOB {
                    cbData: len,
                    pbData: data,
                },
                bytes: PhantomData,
            })
        }

        /// The entropy: `None`, so a NULL optional entropy blob, when it
        /// is empty.
        fn optional(bytes: &'a [u8]) -> Result<Option<In<'a>>, DpapiError> {
            if bytes.is_empty() {
                return Ok(None);
            }
            In::new(bytes).map(Some)
        }
    }

    /// The pointer a call takes for `entropy`: NULL for none.
    fn entropy_ptr(entropy: Option<&In<'_>>) -> *const CRYPT_INTEGER_BLOB {
        entropy.map_or(std::ptr::null(), |entropy| &raw const entropy.blob)
    }

    /// The buffer a call allocated for its output (`LocalAlloc`), owned
    /// from the call's return on every path: wiped whole, then freed
    /// (`LocalFree`) once, on drop. `out` starts NULL, so after a failed
    /// call it is NULL or a buffer the call handed over (.NET's
    /// `ProtectedData` wipes and frees it on every path too).
    struct LocalBuffer {
        data: *mut u8,
        /// The bytes a successful call wrote. 0 after a failed one, whose
        /// `cbData` nothing makes valid.
        written: usize,
    }

    impl LocalBuffer {
        /// Owns `out` as the call left it, trusting its length only if the
        /// call succeeded.
        fn adopt(out: CRYPT_INTEGER_BLOB, succeeded: bool) -> LocalBuffer {
            LocalBuffer {
                data: out.pbData,
                // A u32 always fits a Windows target's usize.
                written: if succeeded { out.cbData as usize } else { 0 },
            }
        }

        /// The bytes a successful call wrote.
        #[allow(unsafe_code)]
        fn bytes(&self) -> &[u8] {
            if self.data.is_null() || self.written == 0 {
                return &[];
            }
            // SAFETY: a successful call left `data` pointing to `written`
            // initialized bytes (at most `u32::MAX`, one allocation) it
            // allocated for this value alone, live until drop frees them;
            // nothing writes them while `self` is borrowed.
            unsafe { std::slice::from_raw_parts(self.data, self.written) }
        }

        /// Zeroes the whole allocation, by its own size (`LocalSize`),
        /// which no length the call reported has to make valid, and at
        /// least the bytes a successful call wrote.
        #[allow(unsafe_code)]
        fn wipe(&mut self) {
            if self.data.is_null() {
                return;
            }
            let len = local_size(self.data).max(self.written);
            if len == 0 {
                return;
            }
            // SAFETY: `data` is a live allocation of at least `len` bytes:
            // its own size, or the bytes a successful call wrote into it.
            // It is ours alone, and `&mut self` makes this the only borrow.
            // As `MaybeUninit<u8>` it may hold bytes no call initialized,
            // which a failed call's buffer may.
            let bytes =
                unsafe { std::slice::from_raw_parts_mut(self.data.cast::<MaybeUninit<u8>>(), len) };
            bytes.zeroize();
        }
    }

    impl Drop for LocalBuffer {
        fn drop(&mut self) {
            if self.data.is_null() {
                return;
            }
            self.wipe();
            local_free(self.data);
        }
    }

    /// `LocalFree` of a [`LocalBuffer`]'s allocation, once, from its drop;
    /// the tests' seam sees the bytes it frees and whether it freed them.
    #[allow(unsafe_code)]
    fn local_free(data: *mut u8) {
        seam::at_free(data);
        // SAFETY: `data` is the buffer a call allocated with LocalAlloc and
        // handed over, for one LocalBuffer alone, whose drop frees it once,
        // here; no borrow of it outlives that value.
        let left = unsafe { LocalFree(data.cast()) };
        seam::freed(left.is_null());
    }

    /// The cleanup's seam outside tests: nothing.
    #[cfg(not(test))]
    mod seam {
        pub(super) fn at_free(_data: *mut u8) {}
        pub(super) fn freed(_ok: bool) {}
    }

    /// The cleanup's seam in tests: on a thread that [`seam::watch`]es, each
    /// free [`local_free`] makes, with the allocation's bytes as
    /// `LocalFree` gets them and whether it freed them. Other threads (the
    /// real calls' tests) record nothing.
    #[cfg(test)]
    mod seam {
        use std::cell::{Cell, RefCell};

        use super::local_size;

        /// One free: the allocation's bytes, all `LocalSize` of them, just
        /// before `LocalFree`, and whether it returned NULL (freed).
        pub(super) struct Free {
            pub(super) bytes: Vec<u8>,
            pub(super) freed: bool,
        }

        thread_local! {
            static WATCHING: Cell<bool> = const { Cell::new(false) };
            static FREES: RefCell<Vec<Free>> = const { RefCell::new(Vec::new()) };
        }

        /// Records this thread's frees from now on.
        pub(super) fn watch() {
            FREES.with_borrow_mut(Vec::clear);
            WATCHING.set(true);
        }

        /// This thread's frees since [`watch`], which then stops.
        pub(super) fn frees() -> Vec<Free> {
            WATCHING.set(false);
            FREES.with_borrow_mut(std::mem::take)
        }

        #[allow(unsafe_code)]
        pub(super) fn at_free(data: *mut u8) {
            if !WATCHING.get() {
                return;
            }
            let len = local_size(data);
            // SAFETY: `data` is a live allocation of `len` bytes, not yet
            // freed and borrowed by nothing else. A watching thread's
            // buffers are the seam tests', which wrote every byte of them,
            // so all are initialized, whether or not the wipe ran.
            let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
            FREES.with_borrow_mut(|frees| {
                frees.push(Free {
                    bytes,
                    freed: false,
                })
            });
        }

        pub(super) fn freed(ok: bool) {
            if !WATCHING.get() {
                return;
            }
            FREES.with_borrow_mut(|frees| {
                if let Some(last) = frees.last_mut() {
                    last.freed = ok;
                }
            });
        }
    }

    /// `LocalSize`: the size of the local allocation at `data`, in bytes;
    /// 0 if it can't tell.
    #[allow(unsafe_code)]
    fn local_size(data: *mut u8) -> usize {
        // SAFETY: `data` is a live, fixed local allocation (its pointer is
        // its handle, as `LocalFree` takes it), not yet freed; LocalSize
        // only reads its bookkeeping and keeps no reference.
        unsafe { LocalSize(data.cast()) }
    }

    /// The thread's last error, read right after a failed call.
    fn last_error() -> u32 {
        // The HRESULT forms come back negative; their bits are the code.
        std::io::Error::last_os_error()
            .raw_os_error()
            .map_or(0, |code| code as u32)
    }

    /// An empty output, which the call fills.
    const fn empty() -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        }
    }

    /// `CryptProtectData` of `data` under `entropy`, with [`FLAGS`], no
    /// description and no prompt, into `out`.
    #[allow(unsafe_code)]
    fn crypt_protect_data(
        data: &In<'_>,
        entropy: Option<&In<'_>>,
        out: &mut CRYPT_INTEGER_BLOB,
    ) -> BOOL {
        let entropy = entropy_ptr(entropy);
        // SAFETY: `data`, and `entropy` unless NULL, are DATA_BLOBs whose
        // bytes are borrowed, unwritten, for the whole call, which only
        // reads them and keeps no reference. The description, reserved
        // and prompt pointers are NULL, which the call takes: no
        // description, and no prompt, which FLAGS forbids anyway. `out` is
        // ours, borrowed mutably for the call, which writes only it: the
        // blob it allocates and its length, which the caller frees.
        unsafe {
            CryptProtectData(
                &raw const data.blob,
                std::ptr::null(),
                entropy,
                std::ptr::null(),
                std::ptr::null(),
                FLAGS,
                out,
            )
        }
    }

    /// `CryptUnprotectData` of `blob` under `entropy`, with [`FLAGS`], no
    /// description asked for and no prompt, into `out`.
    #[allow(unsafe_code)]
    fn crypt_unprotect_data(
        blob: &In<'_>,
        entropy: Option<&In<'_>>,
        out: &mut CRYPT_INTEGER_BLOB,
    ) -> BOOL {
        let entropy = entropy_ptr(entropy);
        // SAFETY: `blob`, and `entropy` unless NULL, are DATA_BLOBs whose
        // bytes are borrowed, unwritten, for the whole call, which only
        // reads them and keeps no reference. The description pointer is
        // NULL, so the call allocates no description to free; the
        // reserved and prompt pointers are NULL, which it takes. `out` is
        // ours, borrowed mutably for the call, which writes only it: the
        // data it allocates and its length, which the caller frees.
        unsafe {
            CryptUnprotectData(
                &raw const blob.blob,
                std::ptr::null_mut(),
                entropy,
                std::ptr::null(),
                std::ptr::null(),
                FLAGS,
                out,
            )
        }
    }

    /// `data` sealed by `CryptProtectData` into a blob that only this
    /// user's account opens again (the user's scope), and only under
    /// `entropy` (none when empty), with no UI and no description.
    ///
    /// The blob is ciphertext, so the copy returned isn't wiped on drop
    /// (DPAPI's own is, as every output). `Err` is the map's for the
    /// call's code, or `Other(ERROR_ARITHMETIC_OVERFLOW)` for an input past
    /// `u32::MAX` bytes, with no call. A blob of 0 or more than 1,024 bytes
    /// is the caller's to refuse (design 0013's bound: PRF-7e answers
    /// `backend`/`blob_form`); 0 is what a success with no buffer, which
    /// .NET's `ProtectedData` reads as DPAPI out of memory, comes back as.
    pub fn protect(data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
        let data = In::new(data)?;
        let entropy = In::optional(entropy)?;
        let mut out = empty();
        let ok = crypt_protect_data(&data, entropy.as_ref(), &mut out);
        let failed = (ok == 0).then(last_error);
        let blob = LocalBuffer::adopt(out, failed.is_none());
        if let Some(code) = failed {
            return Err(DpapiError::from_code(code));
        }
        Ok(blob.bytes().to_vec())
    }

    /// The bytes `CryptUnprotectData` opens from `blob` under `entropy`
    /// (none when empty), with no UI, in a vector wiped on drop; DPAPI's
    /// own copy is wiped and freed before this returns.
    ///
    /// `Err` is the map's for the call's code: `Invalidated` for a blob
    /// DPAPI refuses. An empty blob, which no DPAPI blob is, is
    /// `Invalidated(ERROR_INVALID_DATA)` with no call; an input past
    /// `u32::MAX` bytes `Other(ERROR_ARITHMETIC_OVERFLOW)`. The caller
    /// checks the length it expects: a success with no buffer, which .NET's
    /// `ProtectedData` reads as DPAPI out of memory, comes back empty.
    pub fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
        if blob.is_empty() {
            return Err(DpapiError::from_code(ERROR_INVALID_DATA));
        }
        let blob = In::new(blob)?;
        let entropy = In::optional(entropy)?;
        let mut out = empty();
        let ok = crypt_unprotect_data(&blob, entropy.as_ref(), &mut out);
        let failed = (ok == 0).then(last_error);
        let data = LocalBuffer::adopt(out, failed.is_none());
        if let Some(code) = failed {
            return Err(DpapiError::from_code(code));
        }
        Ok(Zeroizing::new(data.bytes().to_vec()))
    }

    /// The output's cleanup, through its drop alone: a buffer as a call
    /// leaves it, made here with `LocalAlloc` as DPAPI makes its own, and
    /// watched at its free through [`seam`].
    #[cfg(test)]
    mod tests {
        use windows_sys::Win32::System::Memory::{LPTR, LocalAlloc};

        use super::{CRYPT_INTEGER_BLOB, LocalBuffer, empty, local_size, seam};

        /// A fixed local allocation of at least `size` bytes, every one of
        /// its `LocalSize` bytes 0xA5.
        #[allow(unsafe_code)]
        fn allocation(size: usize) -> *mut u8 {
            // SAFETY: LocalAlloc reads no memory of ours; LPTR asks for
            // fixed, zeroed memory, whose pointer is its handle.
            let data: *mut u8 = unsafe { LocalAlloc(LPTR, size) }.cast();
            assert!(!data.is_null());
            let len = local_size(data);
            assert!(len >= size, "{len}");
            // SAFETY: `data` is a live allocation of `len` bytes, just made
            // and ours alone; raw writes need none of them initialized.
            unsafe { std::ptr::write_bytes(data, 0xA5, len) };
            data
        }

        /// `out` as a call leaves it, dropped: the one free it makes, with
        /// every byte zero at it.
        fn dropped_once(out: CRYPT_INTEGER_BLOB, succeeded: bool, bytes: &[u8]) {
            seam::watch();
            let buffer = LocalBuffer::adopt(out, succeeded);
            assert_eq!(buffer.bytes(), bytes);
            drop(buffer);
            let frees = seam::frees();
            assert_eq!(frees.len(), 1, "frees");
            assert!(frees[0].freed, "LocalFree didn't free it");
            assert!(frees[0].bytes.len() >= 48, "{}", frees[0].bytes.len());
            assert!(
                frees[0].bytes.iter().all(|&b| b == 0),
                "not wiped at the free: {:02x?}",
                frees[0].bytes
            );
        }

        /// A successful call's buffer reads as its length, and is zero to
        /// the allocation's end at its one free.
        #[test]
        fn a_successful_call_s_buffer_is_zero_at_its_one_free() {
            let out = CRYPT_INTEGER_BLOB {
                cbData: 16,
                pbData: allocation(48),
            };
            dropped_once(out, true, &[0xA5; 16]);
        }

        /// A failed call that leaves a buffer: its length (0 here) says
        /// nothing, yet the whole allocation is zero at its one free.
        #[test]
        fn a_failed_call_s_buffer_is_zero_at_its_one_free() {
            let out = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: allocation(48),
            };
            dropped_once(out, false, &[]);
        }

        #[test]
        fn no_buffer_is_never_freed() {
            seam::watch();
            let buffer = LocalBuffer::adopt(empty(), false);
            assert!(buffer.bytes().is_empty());
            drop(buffer);
            assert!(seam::frees().is_empty());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The side a code lands on: a variant, which keeps the code.
    type Side = fn(u32) -> DpapiError;

    /// Each code the map names, the HRESULT form of each Win32 one, and
    /// some it doesn't, with the side it lands on.
    const TABLE: &[(u32, Side)] = &[
        // A blob DPAPI refuses.
        (ERROR_INVALID_DATA, DpapiError::Invalidated),
        (0x8007_000D, DpapiError::Invalidated),
        (ERROR_INVALID_PARAMETER, DpapiError::Invalidated),
        (0x8007_0057, DpapiError::Invalidated),
        (NTE_BAD_LEN, DpapiError::Invalidated),
        (NTE_BAD_DATA, DpapiError::Invalidated),
        (NTE_BAD_VER, DpapiError::Invalidated),
        (NTE_BAD_ALGID, DpapiError::Invalidated),
        // Another account's blob, or another machine's: no CI runner makes
        // one, so it is pinned by its code.
        (NTE_BAD_KEY_STATE, DpapiError::Invalidated),
        // No security authority answers: none on CI either.
        (ERROR_NO_LOGON_SERVERS, DpapiError::NoAuthority),
        (0x8007_051F, DpapiError::NoAuthority),
        (ERROR_NO_SUCH_LOGON_SESSION, DpapiError::NoAuthority),
        (0x8007_0520, DpapiError::NoAuthority),
        (ERROR_CANT_ACCESS_DOMAIN_INFO, DpapiError::NoAuthority),
        (0x8007_0547, DpapiError::NoAuthority),
        (ERROR_NO_SUCH_DOMAIN, DpapiError::NoAuthority),
        (0x8007_054B, DpapiError::NoAuthority),
        (RPC_S_UNKNOWN_IF, DpapiError::NoAuthority),
        (0x8007_06B5, DpapiError::NoAuthority),
        (RPC_S_SERVER_UNAVAILABLE, DpapiError::NoAuthority),
        (0x8007_06BA, DpapiError::NoAuthority),
        (RPC_S_SERVER_TOO_BUSY, DpapiError::NoAuthority),
        (0x8007_06BB, DpapiError::NoAuthority),
        (RPC_S_CALL_FAILED, DpapiError::NoAuthority),
        (0x8007_06BE, DpapiError::NoAuthority),
        (RPC_S_CALL_FAILED_DNE, DpapiError::NoAuthority),
        (0x8007_06BF, DpapiError::NoAuthority),
        (EPT_S_NOT_REGISTERED, DpapiError::NoAuthority),
        (0x8007_06D9, DpapiError::NoAuthority),
        (ERROR_DOMAIN_CONTROLLER_NOT_FOUND, DpapiError::NoAuthority),
        (0x8007_0774, DpapiError::NoAuthority),
        (SEC_E_DELEGATION_REQUIRED, DpapiError::NoAuthority),
        // Anything else.
        (0, DpapiError::Other),
        // ERROR_FILE_NOT_FOUND, and E_FILENOTFOUND: DPAPI couldn't find
        // the user's key data (a profile not loaded, a bad AppData path).
        (2, DpapiError::Other),
        (0x8007_0002, DpapiError::Other),
        // ERROR_ACCESS_DENIED.
        (5, DpapiError::Other),
        // ERROR_NOT_ENOUGH_MEMORY, ERROR_OUTOFMEMORY.
        (8, DpapiError::Other),
        (14, DpapiError::Other),
        // ERROR_PASSWORD_RESTRICTION: a blob that needs a dialog, which
        // FLAGS forbids, and none of this crate's makes.
        (1325, DpapiError::Other),
        (ERROR_ARITHMETIC_OVERFLOW, DpapiError::Other),
        // NTE_BAD_KEYSET, NTE_FAIL: not the blob's, nor an authority's.
        (0x8009_0016, DpapiError::Other),
        (0x8009_0020, DpapiError::Other),
        // A Win32 code's low bits in another facility aren't the code.
        (0x8009_000D, DpapiError::Other),
        (0x8004_06BA, DpapiError::Other),
        (u32::MAX, DpapiError::Other),
    ];

    #[test]
    fn the_map_pins_each_code() {
        for &(code, side) in TABLE {
            let error = DpapiError::from_code(code);
            assert_eq!(error, side(code), "{code:#010x}");
            assert_eq!(error.code(), code);
        }
    }

    /// Every code that lands on `invalidated` or `unavailable`, across the
    /// Win32 codes and the HRESULT facilities DPAPI answers in, is in the
    /// table: a code added to the map unpinned fails here.
    #[test]
    fn the_table_names_every_code_the_map_sorts() {
        let pinned = |code: u32| TABLE.iter().any(|&(pinned, _)| pinned == code);
        let ranges = [
            0..=0xFFFF,
            FACILITY_WIN32..=(FACILITY_WIN32 | 0xFFFF),
            0x8009_0000..=0x8009_FFFF,
        ];
        for code in ranges.into_iter().flatten() {
            if !matches!(DpapiError::from_code(code), DpapiError::Other(_)) {
                assert!(pinned(code), "{code:#010x} is sorted but not in the table");
            }
        }
    }

    /// No UI, in the user's scope: `CRYPTPROTECT_UI_FORBIDDEN` alone, so
    /// no `CRYPTPROTECT_LOCAL_MACHINE` (4) or `CRYPTPROTECT_AUDIT` (0x10).
    #[test]
    fn both_calls_forbid_ui_in_the_user_s_scope() {
        assert_eq!(FLAGS, 0x1);
    }

    #[test]
    fn each_error_says_which_side_and_code() {
        assert_eq!(
            DpapiError::from_code(NTE_BAD_KEY_STATE).to_string(),
            "DPAPI refused the blob (0x8009000b)"
        );
        assert_eq!(
            DpapiError::from_code(RPC_S_SERVER_UNAVAILABLE).to_string(),
            "no security authority answered DPAPI (0x000006ba)"
        );
        assert_eq!(
            DpapiError::from_code(5).to_string(),
            "DPAPI failed (0x00000005)"
        );
    }

    /// The real calls, in the runner user's scope (design 0013, PRF-7d's
    /// tests on Windows CI).
    #[cfg(windows)]
    mod windows {
        use crate::dpapi::{DpapiError, protect, unprotect};

        /// The entropy PRF-7e builds: `freedom-keystore/1 dpapi`, then an
        /// item id's 16 bytes.
        fn entropy(item: u8) -> Vec<u8> {
            let mut entropy = b"freedom-keystore/1 dpapi".to_vec();
            entropy.extend((0..16u8).map(|i| i.wrapping_mul(17) ^ item));
            entropy
        }

        /// A 32-byte key, as the key store's wrapping key.
        fn key() -> [u8; 32] {
            std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
        }

        /// `unprotect` refuses `blob` as a blob DPAPI refuses.
        fn refused(blob: &[u8], entropy: &[u8], case: &str) {
            match unprotect(blob, entropy) {
                Err(DpapiError::Invalidated(_)) => {}
                Err(other) => panic!("{case}: {other} ({other:?}), not invalidated"),
                Ok(_) => panic!("{case}: opened"),
            }
        }

        #[test]
        fn a_key_round_trips_and_its_blob_hides_it() {
            let key = key();
            let blob = protect(&key, &entropy(1)).unwrap();
            assert!(!blob.windows(key.len()).any(|w| w == key));
            let opened = unprotect(&blob, &entropy(1)).unwrap();
            assert_eq!(opened.as_slice(), key.as_slice());
        }

        /// 0013's bound: the key store keeps at most 1 KiB of blob.
        #[test]
        fn a_32_byte_key_s_blob_is_at_most_1_kib() {
            let blob = protect(&key(), &entropy(1)).unwrap();
            assert!(!blob.is_empty() && blob.len() <= 1024, "{}", blob.len());
        }

        #[test]
        fn a_blob_changed_in_one_byte_is_invalidated() {
            let blob = protect(&key(), &entropy(1)).unwrap();
            // The last byte is the MAC's; the middle one the salt's or
            // the ciphertext's.
            for at in [blob.len() - 1, blob.len() / 2] {
                let mut changed = blob.clone();
                changed[at] ^= 0x01;
                refused(
                    &changed,
                    &entropy(1),
                    &format!("byte {at} of {}", blob.len()),
                );
            }
        }

        #[test]
        fn a_blob_cut_short_is_invalidated() {
            let blob = protect(&key(), &entropy(1)).unwrap();
            for len in [blob.len() - 1, blob.len() / 2, 1] {
                refused(
                    &blob[..len],
                    &entropy(1),
                    &format!("{len} of {}", blob.len()),
                );
            }
            refused(&[], &entropy(1), "empty");
        }

        #[test]
        fn a_blob_under_other_entropy_is_invalidated() {
            let blob = protect(&key(), &entropy(1)).unwrap();
            refused(&blob, &entropy(2), "another item's entropy");
            refused(&blob, &[], "no entropy");
            // A blob made under no entropy doesn't open under any.
            let bare = protect(&key(), &[]).unwrap();
            refused(&bare, &entropy(1), "a blob made under none");
            assert_eq!(unprotect(&bare, &[]).unwrap().as_slice(), key().as_slice());
        }

        #[test]
        fn empty_data_round_trips() {
            let blob = protect(&[], &entropy(1)).unwrap();
            assert!(!blob.is_empty());
            assert!(unprotect(&blob, &entropy(1)).unwrap().is_empty());
        }
    }
}
