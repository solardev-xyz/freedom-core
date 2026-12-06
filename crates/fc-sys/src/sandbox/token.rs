//! Tokens: this process's own, opened with the relaunch's access
//! ([`Token::process`]) or with less ([`Token::open_process`]); read back
//! (`GetTokenInformation`), its default DACL and impersonation level
//! among the rest; a restricted
//! copy of it (`CreateRestrictedToken`, the plan's T4); adjusted
//! (`SetTokenInformation`); duplicated (`DuplicateTokenEx`); and a thread's
//! impersonation (`SetThreadToken`, `RevertToSelf`, `OpenThreadToken`).
//!
//! - **A token's handle** is owned by [`Token`] and closed on drop. A
//!   restricted copy's handle has the access of the handle it was made from
//!   ([`access::RELAUNCH`] for the process's own).
//! - **Reads:** each `GetTokenInformation` asks the call for the size it
//!   needs first: with no buffer the call answers `ERROR_INSUFFICIENT_BUFFER`
//!   (or `ERROR_BAD_LENGTH`) and the size, and a zeroed buffer of that size
//!   is asked again; a size that grew meanwhile is asked again, a few times
//!   at most. Each structure, array and SID is then read from inside what
//!   the call wrote, by bounds checked against it, and each SID is copied
//!   out as a [`Sid`], the logon SID among them.
//! - **Writes:** each `SetTokenInformation` passes one structure whose SID,
//!   if it names one, sits inside the same buffer, within the length given.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::Foundation::{
    ERROR_BAD_LENGTH, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_NO_TOKEN, HANDLE,
    SetLastError,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, DuplicateTokenEx, GetTokenInformation,
    IsTokenRestricted, LUID_AND_ATTRIBUTES, PSID, RevertToSelf, SECURITY_IMPERSONATION_LEVEL,
    SID_AND_ATTRIBUTES, SecurityAnonymous, SecurityIdentification, SecurityImpersonation,
    SetTokenInformation, TOKEN_DEFAULT_DACL, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
    TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_PRIVILEGES, TOKEN_TYPE, TOKEN_USER, TokenDefaultDacl,
    TokenElevationType, TokenGroups, TokenImpersonation, TokenImpersonationLevel,
    TokenIntegrityLevel, TokenOwner, TokenPrimary, TokenPrivileges, TokenRestrictedSids,
    TokenSessionId, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
};

use super::acl::AclRef;
use super::sid::{MAX_SUB_AUTHORITIES, Sid};
use super::{current_process, win32, win32_error};

/// Access rights on a token's handle (winnt.h), each checked against
/// windows-sys's at compile time.
pub mod access {
    /// `TOKEN_ASSIGN_PRIMARY`: start a process with it
    /// (`CreateProcessAsUserW`).
    pub const ASSIGN_PRIMARY: u32 = 0x0001;
    /// `TOKEN_DUPLICATE`: copy it (`DuplicateTokenEx`,
    /// `CreateRestrictedToken`).
    pub const DUPLICATE: u32 = 0x0002;
    /// `TOKEN_IMPERSONATE`: a thread impersonates it (`SetThreadToken`).
    pub const IMPERSONATE: u32 = 0x0004;
    /// `TOKEN_QUERY`: read it back (`GetTokenInformation`).
    pub const QUERY: u32 = 0x0008;
    /// `TOKEN_ADJUST_DEFAULT`: set its integrity level (lower only), default
    /// DACL and default owner (`SetTokenInformation`).
    pub const ADJUST_DEFAULT: u32 = 0x0080;
    /// `READ_CONTROL`: read the token object's own security descriptor.
    pub const READ_CONTROL: u32 = 0x0002_0000;
    /// `WRITE_DAC`: write the token object's own DACL (so a confined child
    /// can open its token: the plan's §2a).
    pub const WRITE_DAC: u32 = 0x0004_0000;
    /// What the relaunch needs of this process's token, and so of each
    /// restricted copy, whose handle has the same access: copy it, read it
    /// back, adjust the copy's defaults and its object's DACL, and start a
    /// process with it.
    pub const RELAUNCH: u32 =
        QUERY | DUPLICATE | ASSIGN_PRIMARY | ADJUST_DEFAULT | READ_CONTROL | WRITE_DAC;

    mod checked {
        use windows_sys::Win32::Security as s;
        use windows_sys::Win32::Storage::FileSystem as f;

        const _: () = assert!(super::ASSIGN_PRIMARY == s::TOKEN_ASSIGN_PRIMARY);
        const _: () = assert!(super::DUPLICATE == s::TOKEN_DUPLICATE);
        const _: () = assert!(super::IMPERSONATE == s::TOKEN_IMPERSONATE);
        const _: () = assert!(super::QUERY == s::TOKEN_QUERY);
        const _: () = assert!(super::ADJUST_DEFAULT == s::TOKEN_ADJUST_DEFAULT);
        const _: () = assert!(super::READ_CONTROL == f::READ_CONTROL);
        const _: () = assert!(super::WRITE_DAC == f::WRITE_DAC);
    }
}

/// A token group's attributes (`SE_GROUP_*`, winnt.h), each checked against
/// windows-sys's at compile time.
pub mod group {
    /// `SE_GROUP_MANDATORY`: it can't be disabled (only made deny-only).
    pub const MANDATORY: u32 = 0x0000_0001;
    /// `SE_GROUP_ENABLED_BY_DEFAULT`.
    pub const ENABLED_BY_DEFAULT: u32 = 0x0000_0002;
    /// `SE_GROUP_ENABLED`: an allow ACE for it counts.
    pub const ENABLED: u32 = 0x0000_0004;
    /// `SE_GROUP_OWNER`: it may be the default owner.
    pub const OWNER: u32 = 0x0000_0008;
    /// `SE_GROUP_USE_FOR_DENY_ONLY`: only a deny ACE for it counts.
    pub const USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
    /// `SE_GROUP_INTEGRITY`: the integrity-level label, not a group.
    pub const INTEGRITY: u32 = 0x0000_0020;
    /// `SE_GROUP_INTEGRITY_ENABLED`.
    pub const INTEGRITY_ENABLED: u32 = 0x0000_0040;
    /// `SE_GROUP_LOGON_ID`, both bits: the logon session's SID.
    pub const LOGON_ID: u32 = 0xC000_0000;

    mod checked {
        use windows_sys::Win32::System::SystemServices as s;

        const _: () = assert!(super::MANDATORY == s::SE_GROUP_MANDATORY as u32);
        const _: () = assert!(super::ENABLED_BY_DEFAULT == s::SE_GROUP_ENABLED_BY_DEFAULT as u32);
        const _: () = assert!(super::ENABLED == s::SE_GROUP_ENABLED as u32);
        const _: () = assert!(super::OWNER == s::SE_GROUP_OWNER as u32);
        const _: () = assert!(super::USE_FOR_DENY_ONLY == s::SE_GROUP_USE_FOR_DENY_ONLY as u32);
        const _: () = assert!(super::INTEGRITY == s::SE_GROUP_INTEGRITY as u32);
        const _: () = assert!(super::INTEGRITY_ENABLED == s::SE_GROUP_INTEGRITY_ENABLED as u32);
        const _: () = assert!(super::LOGON_ID == s::SE_GROUP_LOGON_ID as u32);
    }
}

/// `SeChangeNotifyPrivilege`'s LUID (`SE_CHANGE_NOTIFY_PRIVILEGE`, 23, in
/// wdm.h): bypass traverse checking, the one privilege
/// `DISABLE_MAX_PRIVILEGE` leaves.
pub const CHANGE_NOTIFY_PRIVILEGE: u64 = 23;

/// A group in a token: its SID and its attributes ([`group`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub sid: Sid,
    pub attributes: u32,
}

impl Group {
    /// Enabled, so an allow ACE for it counts.
    pub fn enabled(&self) -> bool {
        self.attributes & group::ENABLED != 0
    }

    /// Deny-only, so only a deny ACE for it counts.
    pub fn deny_only(&self) -> bool {
        self.attributes & group::USE_FOR_DENY_ONLY != 0
    }

    /// The token's integrity-level label rather than a group.
    pub fn integrity(&self) -> bool {
        self.attributes & group::INTEGRITY != 0
    }

    /// The logon session's SID.
    pub fn logon(&self) -> bool {
        self.attributes & group::LOGON_ID == group::LOGON_ID
    }
}

/// A privilege in a token: its LUID (`HighPart` above `LowPart`) and its
/// attributes (`SE_PRIVILEGE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Privilege {
    pub luid: u64,
    pub attributes: u32,
}

/// A token's elevation type (`TokenElevationType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Elevation {
    /// `TokenElevationTypeDefault`: no split token (UAC off, or a standard
    /// user, or the built-in Administrator).
    Default,
    /// `TokenElevationTypeFull`: an elevated administrator's.
    Full,
    /// `TokenElevationTypeLimited`: an administrator's unelevated half.
    Limited,
    /// A value windows-sys doesn't name.
    Other(i32),
}

/// An impersonation token's level (`TokenImpersonationLevel`): what a
/// thread that impersonates it may do as it. Windows gives a thread an
/// `Identification` copy, silently, when it refuses the impersonation asked
/// for (the plan's R1), so a read-back tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpersonationLevel {
    /// `SecurityAnonymous`: not even identified.
    Anonymous,
    /// `SecurityIdentification`: its checks identify the client, but a file
    /// or other object can't be opened as it.
    Identification,
    /// `SecurityImpersonation`: the thread acts as it, locally.
    Impersonation,
    /// `SecurityDelegation`: and on other machines.
    Delegation,
    /// A value windows-sys doesn't name.
    Other(i32),
}

/// An entry's type (`AceType`, winnt.h), for [`Ace::kind`], each checked
/// against windows-sys's at compile time.
pub mod ace {
    /// `ACCESS_ALLOWED_ACE_TYPE`.
    pub const ALLOWED: u8 = 0x00;
    /// `ACCESS_DENIED_ACE_TYPE`.
    pub const DENIED: u8 = 0x01;
    /// `SYSTEM_AUDIT_ACE_TYPE`.
    pub const AUDIT: u8 = 0x02;
    /// `SYSTEM_ALARM_ACE_TYPE`.
    pub const ALARM: u8 = 0x03;
    /// `SYSTEM_MANDATORY_LABEL_ACE_TYPE`.
    pub const LABEL: u8 = 0x11;

    mod checked {
        use windows_sys::Win32::System::SystemServices as s;

        const _: () = assert!(super::ALLOWED as u32 == s::ACCESS_ALLOWED_ACE_TYPE);
        const _: () = assert!(super::DENIED as u32 == s::ACCESS_DENIED_ACE_TYPE);
        const _: () = assert!(super::AUDIT as u32 == s::SYSTEM_AUDIT_ACE_TYPE);
        const _: () = assert!(super::ALARM as u32 == s::SYSTEM_ALARM_ACE_TYPE);
        const _: () = assert!(super::LABEL as u32 == s::SYSTEM_MANDATORY_LABEL_ACE_TYPE);
    }
}

/// One entry of an ACL a token read returned ([`Token::default_dacl`]), as
/// the call wrote it: its type ([`ace`]), its flags (inheritance, `INHERITED`:
/// [`super::acl::inherit`]), its access mask, as stored (a generic right
/// stays generic), and its SID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub kind: u8,
    pub flags: u8,
    pub mask: u32,
    /// The SID, for the types laid out as a mask and then a SID
    /// (`ACCESS_ALLOWED_ACE` and the other [`ace`] types); `None` for any
    /// other type, such as an object entry, whose SID sits after GUIDs.
    pub sid: Option<Sid>,
}

/// What [`Token::duplicate`] makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Duplicate {
    /// A primary token, to start a process with.
    Primary,
    /// An impersonation token at `SecurityImpersonation`: a thread acts as
    /// it, locally.
    Impersonation,
    /// An impersonation token at `SecurityIdentification`: a thread's checks
    /// can identify it but not act as it.
    Identification,
}

/// Which thread [`set_thread_token`] sets.
#[derive(Debug, Clone, Copy)]
pub enum Thread<'a> {
    /// The calling thread.
    Current,
    /// The thread this handle is open on, with `THREAD_SET_THREAD_TOKEN`
    /// (such as a process's main thread, created suspended).
    Other(BorrowedHandle<'a>),
}

/// A token's handle, owned and closed on drop.
#[derive(Debug)]
pub struct Token(OwnedHandle);

impl AsHandle for Token {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

/// A plain C structure a token call fills or reads: integers and pointers
/// only, so any bytes the call writes are a valid value of it.
trait Plain: Copy {}
impl Plain for u32 {}
impl Plain for i32 {}
impl Plain for [u8; 8] {}
impl Plain for SID_AND_ATTRIBUTES {}
impl Plain for LUID_AND_ATTRIBUTES {}
impl Plain for TOKEN_USER {}
impl Plain for TOKEN_OWNER {}
impl Plain for TOKEN_MANDATORY_LABEL {}
impl Plain for TOKEN_DEFAULT_DACL {}

/// What one `GetTokenInformation` wrote: a zeroed buffer of `u64`s, so
/// aligned for every class's structure, and the bytes the call wrote at
/// its start.
struct Info {
    buffer: Vec<u64>,
    written: usize,
}

/// How many times [`info`] asks: a size that grows between calls is asked
/// again, this many times at most.
const ATTEMPTS: usize = 4;

/// Whether `error` is a call's "the buffer is too small", whose size it
/// asked for is then the one to give.
fn too_small(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == ERROR_INSUFFICIENT_BUFFER as i32 || code == ERROR_BAD_LENGTH as i32
    )
}

/// One `GetTokenInformation` of `class` into `buffer` (NULL when it is
/// empty): `Ok` with the bytes written, or the call's error with the size
/// it asked for.
#[allow(unsafe_code)]
fn query(
    token: BorrowedHandle<'_>,
    class: TOKEN_INFORMATION_CLASS,
    buffer: &mut [u64],
) -> Result<usize, (io::Error, usize)> {
    let len = u32::try_from(size_of_val(buffer))
        .map_err(|_| (win32_error(ERROR_INSUFFICIENT_BUFFER), 0))?;
    let data = if buffer.is_empty() {
        std::ptr::null_mut()
    } else {
        buffer.as_mut_ptr().cast()
    };
    let mut needed = 0u32;
    // SAFETY: `data` is NULL with a length of 0, which the call takes (it
    // then only reports the size), or `buffer`: `len` bytes, aligned for
    // every class's structure (8), borrowed mutably for the call, which
    // writes at most `len` bytes into it. `needed` is ours; the token is open
    // for its borrow, and a handle that isn't a token's fails the call.
    let ok =
        unsafe { GetTokenInformation(token.as_raw_handle(), class, data, len, &raw mut needed) };
    if ok == 0 {
        return Err((io::Error::last_os_error(), needed as usize));
    }
    Ok(needed as usize)
}

/// `class` of `token`, in a buffer sized as the call asks (see the module's
/// "Reads"). Any other error is the call's, code kept.
fn info(token: BorrowedHandle<'_>, class: TOKEN_INFORMATION_CLASS) -> io::Result<Info> {
    let mut buffer: Vec<u64> = Vec::new();
    for _ in 0..ATTEMPTS {
        match query(token, class, &mut buffer) {
            Ok(written) => {
                return Ok(Info {
                    written: written.min(size_of_val(buffer.as_slice())),
                    buffer,
                });
            }
            Err((error, needed))
                if too_small(&error) && needed > size_of_val(buffer.as_slice()) =>
            {
                buffer = vec![0; needed.div_ceil(size_of::<u64>())];
            }
            Err((error, _)) => return Err(error),
        }
    }
    Err(win32_error(ERROR_INSUFFICIENT_BUFFER))
}

impl Info {
    /// The `T` at `offset`, which must lie whole inside what the call wrote
    /// and be aligned for `T`: `ERROR_INVALID_DATA` otherwise.
    #[allow(unsafe_code)]
    fn read<T: Plain>(&self, offset: usize) -> io::Result<T> {
        let fits = offset
            .checked_add(size_of::<T>())
            .is_some_and(|end| end <= self.written);
        if !fits || !offset.is_multiple_of(align_of::<T>()) || align_of::<T>() > align_of::<u64>() {
            return Err(win32_error(ERROR_INVALID_DATA));
        }
        let at = self
            .buffer
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(offset)
            .cast::<T>();
        // SAFETY: `at` is `size_of::<T>()` bytes inside the buffer, before
        // `written`, which is at most its length (checked); aligned for T (the
        // buffer is aligned for u64, T's alignment is at most that and
        // divides `offset`, checked); and initialized, since the buffer
        // started zeroed and the call wrote over part of it. T is Plain, so
        // any bytes there are a valid T.
        Ok(unsafe { at.read() })
    }

    /// `count` `T`s from `offset` on, as [`Info::read`] reads each.
    fn array<T: Plain>(&self, offset: usize, count: usize) -> io::Result<Vec<T>> {
        (0..count)
            .map(|index| {
                let at = index
                    .checked_mul(size_of::<T>())
                    .and_then(|bytes| bytes.checked_add(offset))
                    .ok_or_else(|| win32_error(ERROR_INVALID_DATA))?;
                self.read(at)
            })
            .collect()
    }

    /// The SID at `sid`, an address the call wrote, which must point inside
    /// what it wrote, with the whole SID there: copied out as a [`Sid`].
    /// `ERROR_INVALID_DATA` for an address outside it, `ERROR_INVALID_SID`
    /// for a SID that isn't valid.
    fn sid(&self, sid: PSID) -> io::Result<Sid> {
        self.sid_at(self.offset_of(sid.cast_const().cast())?)
    }

    /// The offset into the buffer of `address`, an address the call wrote:
    /// `ERROR_INVALID_DATA` for one before the buffer. (One past what the
    /// call wrote fails the read that follows.)
    fn offset_of(&self, address: *const u8) -> io::Result<usize> {
        address
            .addr()
            .checked_sub(self.buffer.as_ptr().addr())
            .ok_or_else(|| win32_error(ERROR_INVALID_DATA))
    }

    /// The SID at `offset`, with the whole SID inside what the call wrote,
    /// copied out as [`Info::sid`] says.
    fn sid_at(&self, offset: usize) -> io::Result<Sid> {
        let header: [u8; 8] = self.read(offset)?;
        let count = usize::from(header[1]);
        if count > MAX_SUB_AUTHORITIES {
            return Err(win32_error(ERROR_INVALID_DATA));
        }
        let words = self.array::<u32>(offset, 2 + count)?;
        Sid::from_words(words)
    }

    /// The entries of the ACL at `offset`, read field by field from what the
    /// call wrote: the ACL's header (revision, a pad byte, its size in bytes,
    /// its entry count, a pad word, as two words), then each entry's header
    /// (type, flags, size), its mask, and for the [`ace`] types its SID.
    /// `ERROR_INVALID_DATA` for an ACL or entry that runs past what the call
    /// wrote or past the ACL's own size, an entry size that isn't a whole
    /// number of words or is shorter than its header and mask, or a SID that
    /// runs past its entry.
    fn aces(&self, offset: usize) -> io::Result<Vec<Ace>> {
        let invalid = || win32_error(ERROR_INVALID_DATA);
        let after = |at: usize, bytes: usize| at.checked_add(bytes).ok_or_else(invalid);
        // Windows is little-endian: the first word's high half is the
        // ACL's size, the second's low half its entry count.
        let first: u32 = self.read(offset)?;
        let second: u32 = self.read(after(offset, 4)?)?;
        let size = (first >> 16) as usize;
        let count = (second & 0xFFFF) as usize;
        let end = after(offset, size)?;
        if size < 8 || end > self.written {
            return Err(invalid());
        }
        let mut at = after(offset, 8)?;
        let mut aces = Vec::with_capacity(count);
        for _ in 0..count {
            let header: u32 = self.read(at)?;
            let kind = (header & 0xFF) as u8;
            let flags = ((header >> 8) & 0xFF) as u8;
            let entry_size = (header >> 16) as usize;
            let entry_end = after(at, entry_size)?;
            if entry_size < 8 || !entry_size.is_multiple_of(4) || entry_end > end {
                return Err(invalid());
            }
            let mask: u32 = self.read(after(at, 4)?)?;
            let sid = if matches!(
                kind,
                ace::ALLOWED | ace::DENIED | ace::AUDIT | ace::ALARM | ace::LABEL
            ) {
                let sid = self.sid_at(after(at, 8)?)?;
                if after(after(at, 8)?, sid.len_bytes())? > entry_end {
                    return Err(invalid());
                }
                Some(sid)
            } else {
                None
            };
            aces.push(Ace {
                kind,
                flags,
                mask,
                sid,
            });
            at = entry_end;
        }
        Ok(aces)
    }

    /// The groups of a `TOKEN_GROUPS`: its count, then that many SIDs with
    /// their attributes, each SID copied out.
    fn groups(&self) -> io::Result<Vec<Group>> {
        let count = self.read::<u32>(std::mem::offset_of!(TOKEN_GROUPS, GroupCount))?;
        let entries = self.array::<SID_AND_ATTRIBUTES>(
            std::mem::offset_of!(TOKEN_GROUPS, Groups),
            count as usize,
        )?;
        entries
            .into_iter()
            .map(|entry| {
                Ok(Group {
                    sid: self.sid(entry.Sid)?,
                    attributes: entry.Attributes,
                })
            })
            .collect()
    }
}

/// The calling thread's pseudo-handle (`GetCurrentThread`), never closed.
#[allow(unsafe_code)]
fn current_thread() -> HANDLE {
    // SAFETY: GetCurrentThread takes nothing, reads no memory of ours, and
    // returns a constant pseudo-handle that needs no closing.
    unsafe { GetCurrentThread() }
}

/// Owns `handle`, a token handle the call that just succeeded opened for
/// this process.
#[allow(unsafe_code)]
fn owned(handle: HANDLE) -> Token {
    // SAFETY: the call that wrote `handle` succeeded, so it is a token handle
    // it opened for this process, which nothing else owns or closes.
    Token(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// A structure followed by room for the largest SID, for a
/// `SetTokenInformation` whose SID sits inside the buffer it passes.
#[repr(C)]
struct WithSid<T> {
    head: T,
    sid: [u32; 2 + MAX_SUB_AUTHORITIES],
}

impl<T> WithSid<T> {
    /// `head`, then a copy of `sid` after it, on the heap so its address is
    /// stable while the box lives. The caller then points `head` at the
    /// copy, through a raw place (`&raw const with.sid`) taken after this
    /// last write to it, and writes only `head` after that.
    fn new(head: T, sid: &Sid) -> Box<WithSid<T>> {
        let mut with = Box::new(WithSid {
            head,
            sid: [0; 2 + MAX_SUB_AUTHORITIES],
        });
        let words = sid.words();
        with.sid[..words.len()].copy_from_slice(words);
        with
    }
}

/// One `SetTokenInformation` of `class` with the first `len` bytes of
/// `info`: `T` itself, then whatever of the SID inside a [`WithSid`] the
/// length takes in. Refused (`ERROR_INVALID_DATA`) with no call for a
/// length past `info`.
#[allow(unsafe_code)]
fn set<T>(
    token: BorrowedHandle<'_>,
    class: TOKEN_INFORMATION_CLASS,
    info: &T,
    len: usize,
) -> io::Result<()> {
    if len > size_of::<T>() {
        return Err(win32_error(ERROR_INVALID_DATA));
    }
    let len = u32::try_from(len).map_err(|_| win32_error(ERROR_INVALID_DATA))?;
    // SAFETY: `info` is a whole T of at least `len` bytes (checked),
    // borrowed for the call, which only reads it and the memory its pointer
    // names: a SID inside `info` itself, or an ACL its caller borrows for
    // the call. The token is open for its borrow; one without
    // TOKEN_ADJUST_DEFAULT fails the call.
    let ok = unsafe {
        SetTokenInformation(token.as_raw_handle(), class, (&raw const *info).cast(), len)
    };
    win32(ok)
}

/// `SID_AND_ATTRIBUTES` naming `sid` with no attributes, as
/// `CreateRestrictedToken` takes each SID to disable or restrict to.
fn entry(sid: &Sid) -> SID_AND_ATTRIBUTES {
    SID_AND_ATTRIBUTES {
        Sid: sid.as_psid(),
        Attributes: 0,
    }
}

/// The address of `entries`, or NULL for none, as the calls take an empty
/// array.
fn entries_ptr(entries: &[SID_AND_ATTRIBUTES]) -> *const SID_AND_ATTRIBUTES {
    if entries.is_empty() {
        std::ptr::null()
    } else {
        entries.as_ptr()
    }
}

impl Token {
    /// This process's token (`OpenProcessToken`), open with
    /// [`access::RELAUNCH`].
    pub fn process() -> io::Result<Token> {
        Token::open_process(access::RELAUNCH)
    }

    /// This process's token (`OpenProcessToken`), open with `access` alone:
    /// how a confined process opens its own, whose object grants its grant
    /// SID only [`access::QUERY`] and [`access::ADJUST_DEFAULT`] (the plan's
    /// §2a), so [`Token::process`]'s access is refused there.
    #[allow(unsafe_code)]
    pub fn open_process(access: u32) -> io::Result<Token> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the process handle is this process's pseudo-handle; `token`
        // is ours, borrowed mutably for the call, which writes only it.
        let ok = unsafe { OpenProcessToken(current_process(), access, &raw mut token) };
        win32(ok)?;
        Ok(owned(token))
    }

    /// The calling thread's impersonation token, open with `access`
    /// (`OpenThreadToken`), checked against the process's own token
    /// (`OpenAsSelf`), so an impersonated token that may not open itself is
    /// still read. `None` when the thread impersonates no one
    /// (`ERROR_NO_TOKEN`).
    #[allow(unsafe_code)]
    pub fn thread(access: u32) -> io::Result<Option<Token>> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the thread handle is the calling thread's pseudo-handle;
        // `token` is ours, borrowed mutably for the call, which writes only
        // it.
        let ok = unsafe { OpenThreadToken(current_thread(), access, 1, &raw mut token) };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_TOKEN as i32) {
                return Ok(None);
            }
            return Err(error);
        }
        Ok(Some(owned(token)))
    }

    /// The token's user (`TokenUser`).
    pub fn user(&self) -> io::Result<Sid> {
        let info = info(self.as_handle(), TokenUser)?;
        let user: TOKEN_USER = info.read(0)?;
        info.sid(user.User.Sid)
    }

    /// The default owner of the objects it makes (`TokenOwner`).
    pub fn owner(&self) -> io::Result<Sid> {
        let info = info(self.as_handle(), TokenOwner)?;
        let owner: TOKEN_OWNER = info.read(0)?;
        info.sid(owner.Owner)
    }

    /// Its groups (`TokenGroups`), the integrity label and the logon SID
    /// among them.
    pub fn groups(&self) -> io::Result<Vec<Group>> {
        info(self.as_handle(), TokenGroups)?.groups()
    }

    /// Its restricting SIDs (`TokenRestrictedSids`): none for a token that
    /// isn't restricted.
    pub fn restricted_sids(&self) -> io::Result<Vec<Group>> {
        info(self.as_handle(), TokenRestrictedSids)?.groups()
    }

    /// Its logon session's SID (S-1-5-5-x-y), copied from its groups
    /// (`SE_GROUP_LOGON_ID`). `None` for a token with none.
    pub fn logon_sid(&self) -> io::Result<Option<Sid>> {
        Ok(self
            .groups()?
            .into_iter()
            .find(Group::logon)
            .map(|group| group.sid))
    }

    /// Its privileges (`TokenPrivileges`).
    pub fn privileges(&self) -> io::Result<Vec<Privilege>> {
        let info = info(self.as_handle(), TokenPrivileges)?;
        let count = info.read::<u32>(std::mem::offset_of!(TOKEN_PRIVILEGES, PrivilegeCount))?;
        let entries = info.array::<LUID_AND_ATTRIBUTES>(
            std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges),
            count as usize,
        )?;
        Ok(entries
            .into_iter()
            .map(|entry| Privilege {
                luid: (u64::from(entry.Luid.HighPart as u32) << 32) | u64::from(entry.Luid.LowPart),
                attributes: entry.Attributes,
            })
            .collect())
    }

    /// Its integrity level's label SID (`TokenIntegrityLevel`), such as
    /// [`super::sid::MEDIUM_INTEGRITY`]; its [`Sid::rid`] is the level.
    pub fn integrity_level(&self) -> io::Result<Sid> {
        let info = info(self.as_handle(), TokenIntegrityLevel)?;
        let label: TOKEN_MANDATORY_LABEL = info.read(0)?;
        info.sid(label.Label.Sid)
    }

    /// Its elevation type (`TokenElevationType`).
    pub fn elevation(&self) -> io::Result<Elevation> {
        use windows_sys::Win32::Security as s;
        let value: i32 = info(self.as_handle(), TokenElevationType)?.read(0)?;
        Ok(match value {
            s::TokenElevationTypeDefault => Elevation::Default,
            s::TokenElevationTypeFull => Elevation::Full,
            s::TokenElevationTypeLimited => Elevation::Limited,
            other => Elevation::Other(other),
        })
    }

    /// An impersonation token's level (`TokenImpersonationLevel`): what a
    /// thread's token, read with [`Token::thread`], says to tell a silent
    /// drop to identification. A primary token fails the call.
    pub fn impersonation_level(&self) -> io::Result<ImpersonationLevel> {
        use windows_sys::Win32::Security as s;
        let value: i32 = info(self.as_handle(), TokenImpersonationLevel)?.read(0)?;
        Ok(match value {
            s::SecurityAnonymous => ImpersonationLevel::Anonymous,
            s::SecurityIdentification => ImpersonationLevel::Identification,
            s::SecurityImpersonation => ImpersonationLevel::Impersonation,
            s::SecurityDelegation => ImpersonationLevel::Delegation,
            other => ImpersonationLevel::Other(other),
        })
    }

    /// The DACL it gives the objects it makes without a security descriptor
    /// of their own (`TokenDefaultDacl`), its entries as the call wrote them
    /// (the read-back of [`Token::set_default_dacl`]). `None` for a token
    /// with none.
    pub fn default_dacl(&self) -> io::Result<Option<Vec<Ace>>> {
        let info = info(self.as_handle(), TokenDefaultDacl)?;
        let head: TOKEN_DEFAULT_DACL = info.read(0)?;
        if head.DefaultDacl.is_null() {
            return Ok(None);
        }
        let offset = info.offset_of(head.DefaultDacl.cast_const().cast())?;
        info.aces(offset).map(Some)
    }

    /// Its Terminal Services session (`TokenSessionId`).
    pub fn session_id(&self) -> io::Result<u32> {
        info(self.as_handle(), TokenSessionId)?.read(0)
    }

    /// `IsTokenRestricted`: whether it has restricting SIDs. The call
    /// answers 0 both for "no" and for a failure, so the thread's last error
    /// is cleared first (`SetLastError`) and read after: 0 is "no", anything
    /// else the failure's code.
    #[allow(unsafe_code)]
    pub fn is_restricted(&self) -> io::Result<bool> {
        // SAFETY: SetLastError takes a code by value and only sets the
        // calling thread's last error.
        unsafe { SetLastError(0) };
        // SAFETY: the token is open while `self` lives; the call reads no
        // memory of ours, and a handle without TOKEN_QUERY fails it.
        let restricted = unsafe { IsTokenRestricted(self.0.as_raw_handle()) };
        if restricted != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            None | Some(0) => Ok(false),
            Some(_) => Err(error),
        }
    }

    /// A restricted copy of the token (`CreateRestrictedToken`), as the
    /// plan's T4 shapes it:
    ///
    /// - **every group deny-only** except those in `enabled` and the
    ///   integrity label (which isn't a group; Chromium skips it too). The
    ///   user's SID isn't a group, and stays enabled. T4 keeps Everyone and
    ///   Users enabled, and makes every other group deny-only, an elevated
    ///   administrator's Administrators and the logon SID included;
    /// - **`DISABLE_MAX_PRIVILEGE`**: every privilege but
    ///   `SeChangeNotifyPrivilege` gone;
    /// - **`restricting`** as its restricting SIDs, exactly: every access
    ///   check then runs twice, and needs both.
    ///
    /// Its handle has this one's access; its integrity level, default DACL
    /// and owner are this one's until set.
    #[allow(unsafe_code)]
    pub fn restrict(&self, enabled: &[&Sid], restricting: &[&Sid]) -> io::Result<Token> {
        let groups = self.groups()?;
        let disable: Vec<SID_AND_ATTRIBUTES> = groups
            .iter()
            .filter(|group| !group.integrity() && !enabled.contains(&&group.sid))
            .map(|group| entry(&group.sid))
            .collect();
        let restrict: Vec<SID_AND_ATTRIBUTES> = restricting.iter().map(|&sid| entry(sid)).collect();
        let too_many = |_| win32_error(ERROR_INVALID_DATA);
        let disable_count = u32::try_from(disable.len()).map_err(too_many)?;
        let restrict_count = u32::try_from(restrict.len()).map_err(too_many)?;
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the token is open while `self` lives. `disable` and
        // `restrict` hold `disable_count` and `restrict_count` entries (NULL
        // for none), each naming a valid SID borrowed from `groups` or
        // `restricting` for the call; no privileges are listed (NULL, 0),
        // since DISABLE_MAX_PRIVILEGE removes them. The call reads these,
        // keeps no reference, and writes only `token`, which is ours.
        let ok = unsafe {
            CreateRestrictedToken(
                self.0.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE,
                disable_count,
                entries_ptr(&disable),
                0,
                std::ptr::null(),
                restrict_count,
                entries_ptr(&restrict),
                &raw mut token,
            )
        };
        win32(ok)?;
        Ok(owned(token))
    }

    /// Sets its integrity level to `level`'s label (`SetTokenInformation`,
    /// `TokenIntegrityLevel`), such as [`super::sid::LOW_INTEGRITY`]. Only
    /// lowering it needs no privilege.
    pub fn set_integrity_level(&self, level: &Sid) -> io::Result<()> {
        let mut with = WithSid::new(TOKEN_MANDATORY_LABEL::default(), level);
        with.head.Label = SID_AND_ATTRIBUTES {
            Sid: (&raw const with.sid).cast_mut().cast(),
            Attributes: group::INTEGRITY,
        };
        let len = size_of::<TOKEN_MANDATORY_LABEL>() + level.len_bytes();
        set(self.as_handle(), TokenIntegrityLevel, &*with, len)
    }

    /// Sets the default owner of the objects it makes to `owner`
    /// (`TokenOwner`): its user, or one of its groups that may be
    /// (`SE_GROUP_OWNER`); anything else fails (`ERROR_INVALID_OWNER`).
    pub fn set_owner(&self, owner: &Sid) -> io::Result<()> {
        let mut with = WithSid::new(TOKEN_OWNER::default(), owner);
        with.head.Owner = (&raw const with.sid).cast_mut().cast();
        let len = size_of::<TOKEN_OWNER>() + owner.len_bytes();
        set(self.as_handle(), TokenOwner, &*with, len)
    }

    /// Sets the DACL of the objects it makes with no security descriptor of
    /// their own to `dacl` (`TokenDefaultDacl`).
    pub fn set_default_dacl(&self, dacl: AclRef<'_>) -> io::Result<()> {
        let info = TOKEN_DEFAULT_DACL {
            DefaultDacl: dacl.as_ptr(),
        };
        set(
            self.as_handle(),
            TokenDefaultDacl,
            &info,
            size_of::<TOKEN_DEFAULT_DACL>(),
        )
    }

    /// A copy of the token as `kind` says (`DuplicateTokenEx`), its handle
    /// open with `access` (0: this one's), not inheritable, and its object
    /// given the default security descriptor.
    #[allow(unsafe_code)]
    pub fn duplicate(&self, kind: Duplicate, access: u32) -> io::Result<Token> {
        let (level, token_type): (SECURITY_IMPERSONATION_LEVEL, TOKEN_TYPE) = match kind {
            Duplicate::Primary => (SecurityAnonymous, TokenPrimary),
            Duplicate::Impersonation => (SecurityImpersonation, TokenImpersonation),
            Duplicate::Identification => (SecurityIdentification, TokenImpersonation),
        };
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the token is open while `self` lives; the attributes
        // pointer is NULL (default security, not inheritable); `token` is
        // ours, borrowed mutably for the call, which writes only it.
        let ok = unsafe {
            DuplicateTokenEx(
                self.0.as_raw_handle(),
                access,
                std::ptr::null(),
                level,
                token_type,
                &raw mut token,
            )
        };
        win32(ok)?;
        Ok(owned(token))
    }
}

/// Sets `thread`'s impersonation token to `token` (`SetThreadToken`), an
/// impersonation token open with `TOKEN_IMPERSONATE`, or ends its
/// impersonation with `None`.
///
/// Windows may silently give the thread an identification-level copy
/// instead, when the token is less restricted than it allows (the plan's
/// R1): read it back with [`Token::thread`] to tell.
#[allow(unsafe_code)]
pub fn set_thread_token(thread: Thread<'_>, token: Option<&Token>) -> io::Result<()> {
    let other = match thread {
        Thread::Current => None,
        Thread::Other(handle) => Some(handle.as_raw_handle()),
    };
    let thread_ptr = other.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
    let token = token.map_or(std::ptr::null_mut(), |token| token.0.as_raw_handle());
    // SAFETY: `thread_ptr` is NULL (the calling thread) or the address of
    // `other`, a local holding a thread handle open for its borrow; `token`
    // is NULL (no impersonation) or a token open while its borrow lasts. The
    // call reads both and keeps no reference.
    let ok = unsafe { SetThreadToken(thread_ptr, token) };
    win32(ok)
}

/// Ends the calling thread's impersonation, for good (`RevertToSelf`): it
/// runs with the process's token again.
#[allow(unsafe_code)]
pub fn revert_to_self() -> io::Result<()> {
    // SAFETY: RevertToSelf takes nothing and reads no memory of ours.
    let ok = unsafe { RevertToSelf() };
    win32(ok)
}

/// Test only: the primary token of process `id` (`OpenProcess` for
/// `PROCESS_QUERY_LIMITED_INFORMATION`, then `OpenProcessToken`), its handle
/// open with `access`.
#[cfg(feature = "test-sandbox")]
#[allow(unsafe_code)]
pub fn of_process(id: u32, access: u32) -> io::Result<Token> {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: OpenProcess takes integers and reads no memory of ours.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) };
    let process = super::last_error_unless_null(process)?;
    // SAFETY: the call succeeded, so `process` is a handle it opened for this
    // call alone, owned here and closed on drop.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `process` is open for the call; `token` is ours, borrowed
    // mutably for the call, which writes only it.
    let ok = unsafe { OpenProcessToken(process.as_raw_handle(), access, &raw mut token) };
    win32(ok)?;
    Ok(owned(token))
}

/// `TOKEN_GROUPS` with room for four groups, its layout's prefix the same.
#[cfg(feature = "test-sandbox")]
#[repr(C)]
struct FourGroups {
    count: u32,
    groups: [SID_AND_ATTRIBUTES; 4],
}

#[cfg(feature = "test-sandbox")]
#[allow(unsafe_code)]
#[link(name = "advapi32")]
unsafe extern "system" {
    /// `LogonUserExExW` (winbase.h), which windows-sys doesn't bind.
    fn LogonUserExExW(
        username: *const u16,
        domain: *const u16,
        password: *const u16,
        logon_type: u32,
        provider: u32,
        groups: *const FourGroups,
        token: *mut HANDLE,
        logon_sid: *mut PSID,
        profile: *mut *mut std::ffi::c_void,
        profile_length: *mut u32,
        quota: *mut std::ffi::c_void,
    ) -> windows_sys::core::BOOL;
}

/// Test only: [`logon_interactive`] with at most four more groups, each with
/// its attributes (`LogonUserExExW`, which then adds no logon SID of its
/// own, so the caller passes one), which needs `SeTcbPrivilege` in the
/// calling thread's token: what a Microsoft account's logon adds, for a
/// local account (#619).
#[cfg(feature = "test-sandbox")]
#[allow(unsafe_code)]
pub fn logon_interactive_with_groups(
    user: &std::ffi::OsStr,
    password: &std::ffi::OsStr,
    groups: &[(&Sid, u32)],
) -> io::Result<Token> {
    use windows_sys::Win32::Security::{LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT};
    if groups.len() > 4 {
        return Err(win32_error(ERROR_INVALID_DATA));
    }
    let mut four = FourGroups {
        count: groups.len() as u32,
        groups: [SID_AND_ATTRIBUTES {
            Sid: std::ptr::null_mut(),
            Attributes: 0,
        }; 4],
    };
    for (slot, (sid, attributes)) in four.groups.iter_mut().zip(groups) {
        *slot = SID_AND_ATTRIBUTES {
            Sid: sid.as_psid(),
            Attributes: *attributes,
        };
    }
    let user = super::wide(user)?;
    let domain = super::wide(std::ffi::OsStr::new("."))?;
    let password = super::wide(password)?;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the strings are NUL-terminated UTF-16 that live for the call,
    // which only reads them; `four` is a TOKEN_GROUPS whose `count` entries
    // each name a valid SID borrowed from `groups` for the call; `token` is
    // ours, which the call writes; the other outputs are NULL, which the
    // call skips.
    let ok = unsafe {
        LogonUserExExW(
            user.as_ptr(),
            domain.as_ptr(),
            password.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &raw const four,
            &raw mut token,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    win32(ok)?;
    Ok(owned(token))
}

/// Test only: the local account `user`'s logon with `password` (`LogonUserW`
/// on this machine, `LOGON32_LOGON_INTERACTIVE`, the default provider), as a
/// desktop logon makes it: for an administrator under UAC, the filtered
/// token (`TokenElevationTypeLimited`: Administrators deny-only, Medium),
/// which the confinement tests start a process with (#619). Its primary
/// token, every access.
#[cfg(feature = "test-sandbox")]
#[allow(unsafe_code)]
pub fn logon_interactive(user: &std::ffi::OsStr, password: &std::ffi::OsStr) -> io::Result<Token> {
    use windows_sys::Win32::Security::{
        LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, LogonUserW,
    };
    let user = super::wide(user)?;
    let domain = super::wide(std::ffi::OsStr::new("."))?;
    let password = super::wide(password)?;
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `user`, `domain` and `password` are NUL-terminated UTF-16 that
    // live for the call, which only reads them; `token` is ours, borrowed
    // mutably for the call, which writes only it.
    let ok = unsafe {
        LogonUserW(
            user.as_ptr(),
            domain.as_ptr(),
            password.as_ptr(),
            LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
            &raw mut token,
        )
    };
    win32(ok)?;
    Ok(owned(token))
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

    use super::*;
    use crate::sandbox::sid::{EVERYONE, LOW_INTEGRITY, MEDIUM_INTEGRITY, USERS};

    /// A grant's SID for the tests.
    fn g() -> Sid {
        Sid::grant([0x0102_0304, 0x0506_0708, 0x090A_0B0C, 0x0D0E_0F10])
    }

    /// The restricting SIDs `token` reads back, as SIDs, each with no
    /// attributes but those Windows gives a restricting SID.
    fn restricting(token: &Token) -> Vec<Sid> {
        token
            .restricted_sids()
            .unwrap()
            .into_iter()
            .map(|group| group.sid)
            .collect()
    }

    /// `sids` in a fixed order, to compare as sets that keep duplicates.
    fn sorted(sids: Vec<Sid>) -> Vec<Vec<u8>> {
        let mut bytes: Vec<Vec<u8>> = sids.iter().map(Sid::bytes).collect();
        bytes.sort();
        bytes
    }

    /// A restricted copy of this process's token, in T4's shape with the
    /// plan's S1 (G, Users, Everyone), its integrity level lowered to Low,
    /// reads all of it back: the restricting SIDs exactly, the level,
    /// every group but Everyone and Users deny-only, and only
    /// `SeChangeNotifyPrivilege`. `IsTokenRestricted` says yes for it and no
    /// for the process's own.
    #[test]
    fn a_restricted_token_reads_back_its_shape() {
        let process = Token::process().unwrap();
        assert!(!process.is_restricted().unwrap());
        assert!(restricting(&process).is_empty());
        let user = process.user().unwrap();
        let before = process.groups().unwrap();
        let g = g();
        let restricted = process
            .restrict(&[&EVERYONE, &USERS], &[&g, &USERS, &EVERYONE])
            .unwrap();

        assert!(restricted.is_restricted().unwrap());
        assert_eq!(
            sorted(restricting(&restricted)),
            sorted(vec![g.clone(), USERS.clone(), EVERYONE.clone()]),
            "exactly the restricting SIDs given"
        );

        let level = process.integrity_level().unwrap();
        assert!(
            level.rid().unwrap() >= MEDIUM_INTEGRITY.rid().unwrap(),
            "{level:?}"
        );
        assert_eq!(restricted.integrity_level().unwrap(), level);
        restricted.set_integrity_level(&LOW_INTEGRITY).unwrap();
        assert_eq!(restricted.integrity_level().unwrap(), LOW_INTEGRITY);
        assert_eq!(
            process.integrity_level().unwrap(),
            level,
            "the source keeps its own"
        );

        // The same groups, but for the label, which now names Low.
        let after = restricted.groups().unwrap();
        let groups = |groups: &[Group]| -> Vec<Sid> {
            groups
                .iter()
                .filter(|group| !group.integrity())
                .map(|group| group.sid.clone())
                .collect()
        };
        assert_eq!(groups(&after), groups(&before), "the same groups");
        let labels: Vec<&Sid> = after
            .iter()
            .filter(|group| group.integrity())
            .map(|group| &group.sid)
            .collect();
        assert_eq!(labels, [&LOW_INTEGRITY]);
        let mut made_deny_only = 0;
        for (was, group) in before.iter().zip(&after) {
            if group.integrity() {
                assert!(was.integrity(), "{was:?} -> {group:?}");
                continue;
            }
            assert_eq!(was.sid, group.sid);
            if group.sid == EVERYONE || group.sid == USERS {
                assert!(group.enabled() && !group.deny_only(), "{group:?}");
            } else {
                assert!(group.deny_only() && !group.enabled(), "{group:?}");
                made_deny_only += usize::from(was.enabled());
            }
        }
        assert!(
            made_deny_only > 0,
            "no enabled group was made deny-only: {before:?}"
        );
        assert!(
            after
                .iter()
                .any(|group| group.sid == EVERYONE && group.enabled())
        );
        assert!(
            after
                .iter()
                .any(|group| group.sid == USERS && group.enabled())
        );

        let privileges = restricted.privileges().unwrap();
        assert_eq!(
            privileges.iter().map(|p| p.luid).collect::<Vec<_>>(),
            [CHANGE_NOTIFY_PRIVILEGE],
            "{privileges:?}"
        );
        assert!(
            process.privileges().unwrap().len() > 1,
            "the source keeps its own"
        );

        assert_eq!(restricted.user().unwrap(), user, "the user stays");
        assert_eq!(
            restricted.session_id().unwrap(),
            process.session_id().unwrap()
        );
        // Both read, as a type Windows names.
        assert!(!matches!(process.elevation().unwrap(), Elevation::Other(_)));
        assert!(!matches!(
            restricted.elevation().unwrap(),
            Elevation::Other(_)
        ));
    }

    /// The copy's owner is set to the user and reads back; its default DACL
    /// (T4: the user, SYSTEM and G) is set.
    #[test]
    fn a_restricted_token_s_owner_and_default_dacl_are_set() {
        use crate::sandbox::acl::{Acl, Entry, Mode};
        use crate::sandbox::sid::SYSTEM;
        let process = Token::process().unwrap();
        let user = process.user().unwrap();
        let g = g();
        let restricted = process.restrict(&[&EVERYONE, &USERS], &[&g]).unwrap();
        restricted.set_owner(&user).unwrap();
        assert_eq!(restricted.owner().unwrap(), user);
        let all = |sid| Entry {
            sid,
            access: windows_sys::Win32::Foundation::GENERIC_ALL,
            mode: Mode::Grant,
            inheritance: 0,
        };
        let dacl = Acl::merged(None, &[all(&user), all(&SYSTEM), all(&g)]).unwrap();
        restricted.set_default_dacl(dacl.as_acl()).unwrap();
        // An owner the token may not give is refused, its code kept.
        let refused = restricted.set_owner(&g).unwrap_err();
        assert_eq!(
            refused.raw_os_error(),
            Some(windows_sys::Win32::Foundation::ERROR_INVALID_OWNER as i32)
        );
    }

    /// The logon SID, copied from the groups: S-1-5-5-x-y, valid.
    #[test]
    fn the_logon_sid_is_copied_from_the_groups() {
        let logon = Token::process().unwrap().logon_sid().unwrap().unwrap();
        assert!(logon.is_valid());
        let printed = logon.to_string_sid().unwrap();
        assert!(printed.starts_with("S-1-5-5-"), "{printed}");
        assert_eq!(logon.sub_authorities().len(), 3);
    }

    /// An impersonation copy of the restricted token, set on a thread, is
    /// what `OpenThreadToken` finds there, restricted; after `RevertToSelf`
    /// the thread has none.
    #[test]
    fn a_thread_impersonates_the_restricted_token_until_it_reverts() {
        std::thread::spawn(|| {
            let process = Token::process().unwrap();
            let g = g();
            let restricted = process
                .restrict(&[&EVERYONE, &USERS], &[&g, &USERS, &EVERYONE])
                .unwrap();
            restricted.set_integrity_level(&LOW_INTEGRITY).unwrap();
            let impersonation = restricted
                .duplicate(
                    Duplicate::Impersonation,
                    access::IMPERSONATE | access::QUERY,
                )
                .unwrap();
            assert!(Token::thread(access::QUERY).unwrap().is_none());
            set_thread_token(Thread::Current, Some(&impersonation)).unwrap();
            let seen = Token::thread(access::QUERY).unwrap().unwrap();
            assert!(seen.is_restricted().unwrap());
            assert_eq!(restricting(&seen), restricting(&restricted));
            assert_eq!(seen.integrity_level().unwrap(), LOW_INTEGRITY);
            revert_to_self().unwrap();
            assert!(Token::thread(access::QUERY).unwrap().is_none());
            // Set and cleared through SetThreadToken alone.
            set_thread_token(Thread::Current, Some(&impersonation)).unwrap();
            assert!(Token::thread(access::QUERY).unwrap().is_some());
            set_thread_token(Thread::Current, None).unwrap();
            assert!(Token::thread(access::QUERY).unwrap().is_none());
        })
        .join()
        .unwrap();
    }

    /// A primary copy is unrestricted when its source is, and restricted
    /// when its source is.
    #[test]
    fn a_primary_copy_keeps_its_source_s_restriction() {
        let process = Token::process().unwrap();
        let copy = process.duplicate(Duplicate::Primary, 0).unwrap();
        assert!(!copy.is_restricted().unwrap());
        let restricted = process.restrict(&[], &[&g()]).unwrap();
        let copy = restricted.duplicate(Duplicate::Primary, 0).unwrap();
        assert_eq!(sorted(restricting(&copy)), sorted(vec![g()]));
    }

    /// A handle without `TOKEN_ADJUST_DEFAULT` is refused a write:
    /// `ERROR_ACCESS_DENIED`, code kept.
    #[test]
    fn an_access_refused_keeps_error_access_denied() {
        let process = Token::process().unwrap();
        let query_only = process
            .duplicate(Duplicate::Primary, access::QUERY)
            .unwrap();
        let error = query_only.set_integrity_level(&LOW_INTEGRITY).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        // Its reads still work.
        assert!(!query_only.groups().unwrap().is_empty());
    }

    /// A query-only handle on this process's token reads it back, and is
    /// refused a write; the relaunch's handle is the same token.
    #[test]
    fn the_process_token_opens_with_less_access() {
        let query = Token::open_process(access::QUERY).unwrap();
        let relaunch = Token::process().unwrap();
        assert_eq!(query.user().unwrap(), relaunch.user().unwrap());
        assert_eq!(query.groups().unwrap(), relaunch.groups().unwrap());
        let error = query.set_integrity_level(&LOW_INTEGRITY).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
    }

    /// Each impersonation copy reads back its own level; set on a thread, the
    /// impersonation copy is what `OpenThreadToken` finds, at its level. A
    /// primary token has no level: the call fails, its code kept.
    #[test]
    fn impersonation_levels_read_back() {
        std::thread::spawn(|| {
            let process = Token::process().unwrap();
            let restricted = process
                .restrict(&[&EVERYONE, &USERS], &[&g(), &USERS, &EVERYONE])
                .unwrap();
            let wanted = access::IMPERSONATE | access::QUERY;
            let impersonation = restricted
                .duplicate(Duplicate::Impersonation, wanted)
                .unwrap();
            let identification = restricted
                .duplicate(Duplicate::Identification, wanted)
                .unwrap();
            assert_eq!(
                impersonation.impersonation_level().unwrap(),
                ImpersonationLevel::Impersonation
            );
            assert_eq!(
                identification.impersonation_level().unwrap(),
                ImpersonationLevel::Identification
            );
            set_thread_token(Thread::Current, Some(&impersonation)).unwrap();
            let seen = Token::thread(access::QUERY).unwrap().unwrap();
            assert_eq!(
                seen.impersonation_level().unwrap(),
                ImpersonationLevel::Impersonation
            );
            revert_to_self().unwrap();
            let primary = process.impersonation_level().unwrap_err();
            assert!(primary.raw_os_error().is_some_and(|code| code != 0));
        })
        .join()
        .unwrap();
    }

    /// The default DACL set (T4: the user, SYSTEM and G) reads back entry by
    /// entry: allow entries, the masks as given (generic rights stay
    /// generic), the SIDs copied out.
    #[test]
    fn a_default_dacl_reads_back_entry_by_entry() {
        use crate::sandbox::acl::{Acl, Entry, Mode};
        use crate::sandbox::sid::SYSTEM;
        use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_READ};
        let process = Token::process().unwrap();
        // The process's own reads back too, with at least one allow entry.
        let own = process.default_dacl().unwrap().unwrap();
        assert!(own.iter().any(|ace| ace.kind == ace::ALLOWED), "{own:?}");
        let user = process.user().unwrap();
        let g = g();
        let restricted = process.restrict(&[&EVERYONE, &USERS], &[&g]).unwrap();
        let entry = |sid, access| Entry {
            sid,
            access,
            mode: Mode::Grant,
            inheritance: 0,
        };
        let dacl = Acl::merged(
            None,
            &[
                entry(&user, GENERIC_ALL),
                entry(&SYSTEM, GENERIC_ALL),
                entry(&g, GENERIC_READ),
            ],
        )
        .unwrap();
        restricted.set_default_dacl(dacl.as_acl()).unwrap();
        let read = restricted.default_dacl().unwrap().unwrap();
        let mut seen: Vec<(Vec<u8>, u32)> = read
            .iter()
            .map(|ace| {
                assert_eq!(ace.kind, ace::ALLOWED, "{read:?}");
                assert_eq!(ace.flags, 0, "{read:?}");
                (ace.sid.as_ref().unwrap().bytes(), ace.mask)
            })
            .collect();
        seen.sort();
        let mut expected = vec![
            (user.bytes(), GENERIC_ALL),
            (SYSTEM.bytes(), GENERIC_ALL),
            (g.bytes(), GENERIC_READ),
        ];
        expected.sort();
        assert_eq!(seen, expected, "{read:?}");
    }

    /// An `Info` holding `bytes` as if a call wrote them, for the parsers.
    fn written(bytes: &[u8]) -> Info {
        let mut buffer = vec![0u64; bytes.len().div_ceil(8)];
        for (at, byte) in bytes.iter().enumerate() {
            buffer[at / 8] |= u64::from(*byte) << (8 * (at % 8));
        }
        Info {
            buffer,
            written: bytes.len(),
        }
    }

    /// An ACL's bytes: its header, then each entry `(type, flags, mask,
    /// SID)` with its size, and `size` (none: the bytes' own) in the header.
    fn acl_bytes(entries: &[(u8, u8, u32, &Sid)], size: Option<u16>) -> Vec<u8> {
        let mut body = Vec::new();
        for &(kind, flags, mask, sid) in entries {
            let sid = sid.bytes();
            let entry_size = u16::try_from(8 + sid.len()).unwrap();
            body.extend([kind, flags]);
            body.extend(entry_size.to_le_bytes());
            body.extend(mask.to_le_bytes());
            body.extend(sid);
        }
        let total = size.unwrap_or(u16::try_from(8 + body.len()).unwrap());
        let mut bytes = vec![2, 0];
        bytes.extend(total.to_le_bytes());
        bytes.extend(u16::try_from(entries.len()).unwrap().to_le_bytes());
        bytes.extend([0, 0]);
        bytes.extend(body);
        bytes
    }

    /// The ACL parser reads each entry whole, and refuses an ACL past what
    /// the call wrote, an entry past the ACL, an entry size that isn't a
    /// whole number of words, and a SID past its entry, each with
    /// `ERROR_INVALID_DATA`.
    #[test]
    fn acl_entries_are_read_inside_the_acl() {
        let g = g();
        let entries = [
            (ace::ALLOWED, 0x03, 0x1301DF, &g),
            (ace::DENIED, 0, 1, &USERS),
        ];
        let bytes = acl_bytes(&entries, None);
        let read = written(&bytes).aces(0).unwrap();
        assert_eq!(
            read,
            vec![
                Ace {
                    kind: ace::ALLOWED,
                    flags: 0x03,
                    mask: 0x1301DF,
                    sid: Some(g.clone()),
                },
                Ace {
                    kind: ace::DENIED,
                    flags: 0,
                    mask: 1,
                    sid: Some(USERS.clone()),
                },
            ]
        );
        // An object entry's SID isn't read.
        let object = acl_bytes(&[(0x05, 0, 7, &g)], None);
        assert_eq!(written(&object).aces(0).unwrap()[0].sid, None);

        let invalid = Some(ERROR_INVALID_DATA as i32);
        // The ACL's size past what was written.
        let long = acl_bytes(&entries, Some(u16::try_from(bytes.len() + 4).unwrap()));
        assert_eq!(written(&long).aces(0).unwrap_err().raw_os_error(), invalid);
        // The ACL's size cuts its last entry short.
        let short = acl_bytes(&entries, Some(u16::try_from(bytes.len() - 4).unwrap()));
        assert_eq!(written(&short).aces(0).unwrap_err().raw_os_error(), invalid);
        // An entry size that isn't a whole number of words.
        let mut odd = bytes.clone();
        odd[10] += 2;
        assert_eq!(written(&odd).aces(0).unwrap_err().raw_os_error(), invalid);
        // An entry too short for its SID (G's 28 bytes), which would run into
        // the next entry.
        let mut cut = bytes.clone();
        cut[10] -= 4;
        assert_eq!(written(&cut).aces(0).unwrap_err().raw_os_error(), invalid);
    }

    /// A buffer too small is the call's `ERROR_INSUFFICIENT_BUFFER`, with the
    /// size it needs, which the reads handle inside: one word is too small
    /// for any token's groups, and the read asks again with the size.
    #[test]
    fn a_buffer_too_small_is_handled_inside() {
        let process = Token::process().unwrap();
        let mut one = [0u64; 1];
        let (error, needed) = query(process.as_handle(), TokenGroups, &mut one).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_INSUFFICIENT_BUFFER as i32));
        assert!(needed > size_of_val(&one), "{needed}");
        let (error, needed_again) = query(process.as_handle(), TokenGroups, &mut []).unwrap_err();
        assert!(too_small(&error), "{error:?}");
        assert_eq!(needed_again, needed);
        let read = info(process.as_handle(), TokenGroups).unwrap();
        assert_eq!(read.written, needed);
        assert!(!read.groups().unwrap().is_empty());
    }

    /// Reads stay inside what the call wrote: an offset past it, a
    /// misaligned one, and a SID address outside the buffer are each
    /// `ERROR_INVALID_DATA`, with no read.
    #[test]
    fn reads_stay_inside_what_the_call_wrote() {
        let process = Token::process().unwrap();
        let read = info(process.as_handle(), TokenUser).unwrap();
        let invalid = Some(ERROR_INVALID_DATA as i32);
        assert_eq!(
            read.read::<u32>(read.written).unwrap_err().raw_os_error(),
            invalid
        );
        assert_eq!(
            read.read::<u32>(read.written - 3)
                .unwrap_err()
                .raw_os_error(),
            invalid
        );
        assert_eq!(read.read::<u32>(2).unwrap_err().raw_os_error(), invalid);
        let outside = USERS.as_psid();
        assert!(read.sid(outside).is_err());
        let user: TOKEN_USER = read.read(0).unwrap();
        assert_eq!(read.sid(user.User.Sid).unwrap(), process.user().unwrap());
    }
}
