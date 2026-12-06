//! The Windows calls behind the services' second confinement step (design
//! 0010, D4: a restricted token, Chromium's model): the token, its SIDs and
//! the security descriptors a relaunch writes (the plan's WSB-1a), and the
//! window station, desktop and process it starts its confined copy on and
//! with (WSB-1b).
//!
//! - [`sid`]: SIDs as memory this crate owns, the well-known ones as static
//!   data, a grant's SID G built from its sub-authorities (the plan's T6),
//!   `IsValidSid` and `ConvertSidToStringSidW`.
//! - [`token`]: this process's token opened with the relaunch's access or
//!   less, read back (`GetTokenInformation`: user, groups, restricting SIDs,
//!   privileges, integrity level, elevation type, session, default DACL,
//!   impersonation level), restricted
//!   (`CreateRestrictedToken`, T4's shape), adjusted (`SetTokenInformation`:
//!   integrity level, default DACL, owner), duplicated (`DuplicateTokenEx`)
//!   and impersonated (`SetThreadToken`, `RevertToSelf`, `OpenThreadToken`),
//!   and `IsTokenRestricted`.
//! - [`acl`]: security descriptors in and out of SDDL, read from a path or a
//!   handle, their DACL and SACL, ACLs merged (`SetEntriesInAclW`), and
//!   written to a path (`SetNamedSecurityInfoW`) or a handle
//!   (`SetSecurityInfo`, `SetKernelObjectSecurity`).
//! - [`desktop`]: a window station (`CreateWindowStationW`) and a desktop
//!   on it (`CreateDesktopW`), each made with an [`acl::SecurityDescriptor`]
//!   and closed on drop; the process's window station switched to one and
//!   back (`GetProcessWindowStation`, `SetProcessWindowStation`), as
//!   `CreateDesktopW` needs; and their names (`GetUserObjectInformationW`),
//!   with the calling thread's desktop's (`GetThreadDesktop`).
//! - [`process`]: an attribute list (`InitializeProcThreadAttributeList`,
//!   `UpdateProcThreadAttribute`: the handle list, the job list, the
//!   child-process policy; `DeleteProcThreadAttributeList` on drop); a
//!   process created suspended under a [`token::Token`], with no console
//!   (`CreateProcessAsUserW`), with owned process and thread handles; that
//!   child resumed, waited for, read back and ended (`ResumeThread`,
//!   `WaitForSingleObject`, `GetExitCodeProcess`, `IsProcessInJob`,
//!   `TerminateProcess`); a handle's inheritance (`GetHandleInformation`,
//!   `SetHandleInformation`); an inherited handle value adopted
//!   (`DuplicateHandle`); and a volume's file system and flags from a
//!   handle (`GetVolumeInformationByHandleW`).
//!
//!   The relaunched child's handle check (WSB-4) reads its own handle
//!   table with each handle's type and name (`NtQueryInformationProcess`,
//!   `NtQueryObject`) and file type (`GetFileType`).
//! - [`random_bytes`]: `BCryptGenRandom`, for a random grant SID.
//!
//! Behind the `test-sandbox` feature, the calls only the compatibility
//! test (WSB-1c) makes, to check what a sandboxed child can't reach:
//! `OpenProcess`, `OpenDesktopW`, `OpenWindowStationW`, `GetModuleHandleW`,
//! and a named pipe with default security (`CreateNamedPipeW`); and the two
//! the confinement test makes to run as another account (#619): a logon
//! (`LogonUserW`) and a process under its token (`CreateProcessWithTokenW`).
//!
//! **`fc-service`'s relaunch calls these** (`confine::relaunch`, WSB-4),
//! and so does its compatibility test (`tests/token_compat.rs`, WSB-1c).
//! The services' long-running processes call that relaunch (WSB-5–8; the
//! callers are listed in `fc-service`'s `confine` module).
//!
//! **Each FFI call** is one unsafe block with its `SAFETY` comment, behind a
//! safe function. Every buffer a call fills is sized by the call itself and
//! owned by a type that frees it: [`Local`] for what a call allocates with
//! `LocalAlloc`, a zeroed vector for `GetTokenInformation`'s, and every
//! handle by a type that closes it. Every error is an `io::Error` that keeps
//! Windows' own code (`raw_os_error`); an NTSTATUS is mapped to its Win32
//! code, as [`crate::windows`] does.

pub mod acl;
pub mod desktop;
pub mod process;
pub mod sid;
pub mod token;

use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_DATA, ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER, LocalFree, WIN32_ERROR,
};
use windows_sys::Win32::System::Memory::LocalSize;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::core::BOOL;

/// Memory a call allocated with `LocalAlloc` and handed over: a security
/// descriptor, an ACL or a string. Owned from the moment the call returns,
/// on every path, and freed (`LocalFree`) once, on drop. NULL, which a
/// failed call may leave, is never freed.
struct Local(*mut c_void);

impl Local {
    /// Owns `memory`: NULL, or a buffer a call just allocated with
    /// `LocalAlloc` and handed over, which nothing else owns or frees.
    fn adopt(memory: *mut c_void) -> Local {
        Local(memory)
    }

    fn as_ptr(&self) -> *mut c_void {
        self.0
    }

    fn is_null(&self) -> bool {
        self.0.is_null()
    }

    /// The allocation's size in bytes (`LocalSize`); 0 for NULL, or if it
    /// can't tell.
    #[allow(unsafe_code)]
    fn size(&self) -> usize {
        if self.0.is_null() {
            return 0;
        }
        // SAFETY: `self.0` is a live, fixed local allocation this value owns
        // (its pointer is its handle, as `LocalFree` takes it), not yet
        // freed; LocalSize only reads its bookkeeping and keeps no
        // reference.
        unsafe { LocalSize(self.0) }
    }

    /// The NUL-terminated UTF-16 string the call wrote at the allocation's
    /// start, read one unit at a time up to its NUL and never past the
    /// allocation's own size. `ERROR_INVALID_DATA` for NULL, for no NUL
    /// inside the allocation, or for text that isn't UTF-16.
    #[allow(unsafe_code)]
    fn wide_string(&self) -> io::Result<String> {
        let units = self.size() / size_of::<u16>();
        let start = self.0.cast::<u16>().cast_const();
        let mut text = Vec::new();
        for at in 0..units {
            let unit = start.wrapping_add(at);
            // SAFETY: `unit` is inside the allocation (`at` is below its
            // size in UTF-16 units, LocalSize's), aligned for a u16
            // (LocalAlloc's memory is aligned for any type) and initialized:
            // the call wrote a NUL-terminated string from the start, and the
            // loop ends at its first NUL, so it reads only that string.
            let unit = unsafe { unit.read() };
            if unit == 0 {
                return String::from_utf16(&text).map_err(|_| win32_error(ERROR_INVALID_DATA));
            }
            text.push(unit);
        }
        Err(win32_error(ERROR_INVALID_DATA))
    }
}

impl std::fmt::Debug for Local {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Local({:p})", self.0)
    }
}

impl Drop for Local {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        // SAFETY: `self.0` is the buffer a call allocated with LocalAlloc
        // and handed over to this value alone, freed once, here; nothing
        // borrowed from it outlives `self`.
        unsafe { LocalFree(self.0) };
    }
}

/// `Ok` for a Win32 call's nonzero `BOOL`, or the thread's last error, read
/// right after the call.
fn win32(ok: BOOL) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `Ok` for a call that returns its Win32 code (`ERROR_SUCCESS`), or that
/// code.
fn status(code: WIN32_ERROR) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(win32_error(code))
    }
}

/// An `io::Error` carrying the Win32 code `code`, as `raw_os_error` reads
/// it back.
fn win32_error(code: WIN32_ERROR) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// This process's pseudo-handle (`GetCurrentProcess`): valid for the
/// process's life, and never closed.
#[allow(unsafe_code)]
fn current_process() -> windows_sys::Win32::Foundation::HANDLE {
    // SAFETY: GetCurrentProcess takes nothing, reads no memory of ours, and
    // returns a constant pseudo-handle that needs no closing.
    unsafe { GetCurrentProcess() }
}

/// An NTSTATUS failure as its Win32 code (`RtlNtStatusToDosError`), which
/// std reads its kind from.
#[allow(unsafe_code)]
fn nt_error(status: windows_sys::Win32::Foundation::NTSTATUS) -> io::Error {
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    // SAFETY: RtlNtStatusToDosError takes a status by value and reads no
    // memory of ours.
    let code = unsafe { RtlNtStatusToDosError(status) };
    win32_error(code)
}

/// Fills `buffer` with random bytes from the system's preferred generator
/// (`BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`): the relaunch's
/// grant SID G for a process with no read-write grant (design 0010's
/// 2026-12-03 amendment, T6), and its desktop's unique name.
/// `ERROR_INVALID_PARAMETER` for a buffer past 4 GiB, with no call.
#[allow(unsafe_code)]
pub fn random_bytes(buffer: &mut [u8]) -> io::Result<()> {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let length = u32::try_from(buffer.len()).map_err(|_| invalid_parameter())?;
    // SAFETY: `buffer` is ours, `length` bytes long, borrowed mutably for the
    // call, which writes at most that many bytes into it; the algorithm
    // handle is NULL, as BCRYPT_USE_SYSTEM_PREFERRED_RNG requires. The call
    // keeps no reference.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            length,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    Ok(())
}

/// `ERROR_INVALID_PARAMETER`: input refused before any call.
fn invalid_parameter() -> io::Error {
    win32_error(ERROR_INVALID_PARAMETER)
}

/// `handle` from a call that returns NULL on failure, or the thread's last
/// error, read right after the call.
fn last_error_unless_null(handle: *mut c_void) -> io::Result<*mut c_void> {
    if handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(handle)
    }
}

/// `text` as the NUL-terminated UTF-16 a `W` call reads.
/// `ERROR_INVALID_NAME` for a NUL inside it, which would cut it short.
fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = text.encode_wide().collect();
    if wide.contains(&0) {
        return Err(win32_error(ERROR_INVALID_NAME));
    }
    wide.push(0);
    Ok(wide)
}
