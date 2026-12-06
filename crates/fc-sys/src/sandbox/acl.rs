//! Security descriptors and ACLs: in and out of SDDL, read from a path or a
//! handle, their DACL and SACL, ACLs merged, and written back.
//!
//! - **A [`SecurityDescriptor`]** is a self-relative descriptor a call
//!   allocated (`ConvertStringSecurityDescriptorToSecurityDescriptorW`,
//!   `GetNamedSecurityInfoW`, `GetSecurityInfo`), or one
//!   `GetKernelObjectSecurity` wrote into a buffer allocated for it
//!   ([`SecurityDescriptor::of_kernel_object`]), owned and freed on drop
//!   ([`super::Local`]). [`SecurityDescriptor::to_sddl`] is SDDL out
//!   (`ConvertSecurityDescriptorToStringSecurityDescriptorW`), for
//!   read-backs and logs; [`SecurityDescriptor::dacl`] and
//!   [`SecurityDescriptor::sacl`] borrow its ACLs
//!   (`GetSecurityDescriptorDacl`, `GetSecurityDescriptorSacl`).
//! - **An [`Acl`]** is one `SetEntriesInAclW` made: an old ACL merged with
//!   entries for SIDs, owned and freed on drop. [`AclRef`] borrows either
//!   kind of ACL.
//! - **Writes:** [`set_path`] (`SetNamedSecurityInfoW`, which also
//!   propagates inheritable entries to what the directory holds) and
//!   [`set_handle`] (`SetSecurityInfo`) take an [`Update`], whose parts
//!   decide the flags, so no flag can name a part left NULL: a NULL DACL,
//!   which grants everyone everything, is never written.
//!   [`set_kernel_object`] (`SetKernelObjectSecurity`, which propagates
//!   nothing) takes a whole descriptor, and refuses one without the parts
//!   its flags name.

use std::ffi::OsStr;
use std::io;
use std::marker::PhantomData;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_ACL, ERROR_INVALID_PARAMETER, ERROR_INVALID_SECURITY_DESCR,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, DENY_ACCESS, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, GetNamedSecurityInfoW, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE, SE_WINDOW_OBJECT,
    SET_ACCESS, SetEntriesInAclW, SetNamedSecurityInfoW, SetSecurityInfo, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, GetSecurityDescriptorDacl, GetSecurityDescriptorSacl, PSECURITY_DESCRIPTOR, PSID,
    SetKernelObjectSecurity,
};
use windows_sys::core::{BOOL, PWSTR};

use super::sid::Sid;
use super::{Local, status, wide, win32, win32_error};

/// The parts of an object's security a call reads or writes
/// (`*_SECURITY_INFORMATION`, winnt.h), each checked against windows-sys's
/// at compile time.
pub mod info {
    /// `OWNER_SECURITY_INFORMATION`.
    pub const OWNER: u32 = 0x0000_0001;
    /// `GROUP_SECURITY_INFORMATION`.
    pub const GROUP: u32 = 0x0000_0002;
    /// `DACL_SECURITY_INFORMATION`.
    pub const DACL: u32 = 0x0000_0004;
    /// `SACL_SECURITY_INFORMATION`: the audit entries, which need
    /// `SeSecurityPrivilege`.
    pub const SACL: u32 = 0x0000_0008;
    /// `LABEL_SECURITY_INFORMATION`: the mandatory label (the integrity
    /// level), kept in the SACL, which needs no privilege.
    pub const LABEL: u32 = 0x0000_0010;
    /// `PROTECTED_DACL_SECURITY_INFORMATION`: with [`DACL`], the DACL
    /// inherits nothing from the parent.
    pub const PROTECTED_DACL: u32 = 0x8000_0000;
    /// `UNPROTECTED_DACL_SECURITY_INFORMATION`: with [`DACL`], the DACL
    /// inherits the parent's inheritable entries.
    pub const UNPROTECTED_DACL: u32 = 0x2000_0000;

    mod checked {
        use windows_sys::Win32::Security as s;

        const _: () = assert!(super::OWNER == s::OWNER_SECURITY_INFORMATION);
        const _: () = assert!(super::GROUP == s::GROUP_SECURITY_INFORMATION);
        const _: () = assert!(super::DACL == s::DACL_SECURITY_INFORMATION);
        const _: () = assert!(super::SACL == s::SACL_SECURITY_INFORMATION);
        const _: () = assert!(super::LABEL == s::LABEL_SECURITY_INFORMATION);
        const _: () = assert!(super::PROTECTED_DACL == s::PROTECTED_DACL_SECURITY_INFORMATION);
        const _: () = assert!(super::UNPROTECTED_DACL == s::UNPROTECTED_DACL_SECURITY_INFORMATION);
    }
}

/// An entry's inheritance flags (`*_ACE`, winnt.h), each checked against
/// windows-sys's at compile time.
pub mod inherit {
    /// `OBJECT_INHERIT_ACE` (`OI`): files below inherit it.
    pub const OBJECT: u32 = 0x01;
    /// `CONTAINER_INHERIT_ACE` (`CI`): directories below inherit it.
    pub const CONTAINER: u32 = 0x02;
    /// `NO_PROPAGATE_INHERIT_ACE` (`NP`): only the level below.
    pub const NO_PROPAGATE: u32 = 0x04;
    /// `INHERIT_ONLY_ACE` (`IO`): not for the object itself.
    pub const INHERIT_ONLY: u32 = 0x08;
    /// `INHERITED_ACE` (`ID`): inherited from the parent.
    pub const INHERITED: u32 = 0x10;

    mod checked {
        use windows_sys::Win32::Security as s;

        const _: () = assert!(super::OBJECT == s::OBJECT_INHERIT_ACE);
        const _: () = assert!(super::CONTAINER == s::CONTAINER_INHERIT_ACE);
        const _: () = assert!(super::NO_PROPAGATE == s::NO_PROPAGATE_INHERIT_ACE);
        const _: () = assert!(super::INHERIT_ONLY == s::INHERIT_ONLY_ACE);
        const _: () = assert!(super::INHERITED == s::INHERITED_ACE);
    }
}

/// The kind of object a handle is open on, as the handle calls take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// A file or directory (`SE_FILE_OBJECT`).
    File,
    /// A kernel object: a token, a process, a job, an event
    /// (`SE_KERNEL_OBJECT`).
    Kernel,
    /// A window station or desktop (`SE_WINDOW_OBJECT`).
    Window,
}

impl ObjectKind {
    fn raw(self) -> SE_OBJECT_TYPE {
        match self {
            ObjectKind::File => SE_FILE_OBJECT,
            ObjectKind::Kernel => SE_KERNEL_OBJECT,
            ObjectKind::Window => SE_WINDOW_OBJECT,
        }
    }
}

/// A valid ACL, borrowed for `'a`: from a [`SecurityDescriptor`] or an
/// [`Acl`]. Never NULL.
#[derive(Debug, Clone, Copy)]
pub struct AclRef<'a>(*mut ACL, PhantomData<&'a ACL>);

impl AclRef<'_> {
    /// Its address, for a call that only reads it.
    pub(super) fn as_ptr(self) -> *mut ACL {
        self.0
    }
}

/// A descriptor's DACL, as `GetSecurityDescriptorDacl` tells it.
#[derive(Debug, Clone, Copy)]
pub enum Dacl<'a> {
    /// None in the descriptor (not asked for, or not set).
    Absent,
    /// A NULL DACL: no check, everyone is granted everything.
    Null,
    /// An ACL, empty or not.
    Acl(AclRef<'a>),
}

/// A self-relative security descriptor a call allocated, owned and freed
/// on drop.
#[derive(Debug)]
pub struct SecurityDescriptor(Local);

impl SecurityDescriptor {
    /// Owns what a call that succeeded left in its descriptor pointer:
    /// `ERROR_INVALID_SECURITY_DESCR` if that is NULL.
    fn adopted(descriptor: Local) -> io::Result<SecurityDescriptor> {
        if descriptor.is_null() {
            return Err(win32_error(ERROR_INVALID_SECURITY_DESCR));
        }
        Ok(SecurityDescriptor(descriptor))
    }

    /// The descriptor's address, valid while `self` lives: for a call that
    /// reads it, such as [`super::desktop`]'s `SECURITY_ATTRIBUTES`.
    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0.as_ptr()
    }

    /// The descriptor `sddl` spells
    /// (`ConvertStringSecurityDescriptorToSecurityDescriptorW`, revision 1).
    /// `Err` is the call's code for text it refuses.
    #[allow(unsafe_code)]
    pub fn from_sddl(sddl: &str) -> io::Result<SecurityDescriptor> {
        let text = wide(OsStr::new(sddl))?;
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `text` is NUL-terminated UTF-16, live and unwritten for the
        // call, which only reads it. `descriptor` is ours, borrowed mutably
        // for the call, which writes only it: the descriptor it allocates
        // with LocalAlloc, which Local frees. The size pointer may be NULL.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                std::ptr::null_mut(),
            )
        };
        let descriptor = Local::adopt(descriptor);
        win32(ok)?;
        SecurityDescriptor::adopted(descriptor)
    }

    /// The descriptor's parts `parts` names ([`info`]) as SDDL
    /// (`ConvertSecurityDescriptorToStringSecurityDescriptorW`, revision 1),
    /// in Windows' canonical spelling.
    #[allow(unsafe_code)]
    pub fn to_sddl(&self, parts: u32) -> io::Result<String> {
        let mut text: PWSTR = std::ptr::null_mut();
        // SAFETY: the descriptor is a valid self-relative one this value owns,
        // live and unwritten for the call, which only reads it. `text` is
        // ours, borrowed mutably for the call, which writes only it: a string
        // it allocates with LocalAlloc, which Local frees. The length pointer
        // may be NULL.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.as_ptr(),
                SDDL_REVISION_1,
                parts,
                &raw mut text,
                std::ptr::null_mut(),
            )
        };
        let text = Local::adopt(text.cast());
        win32(ok)?;
        text.wide_string()
    }

    /// The parts `parts` names of the file or directory at `path`
    /// (`GetNamedSecurityInfoW`, `SE_FILE_OBJECT`), which follows a
    /// reparse point there. `Err` is the call's code: `ERROR_FILE_NOT_FOUND`,
    /// `ERROR_ACCESS_DENIED` without `READ_CONTROL`, and so on.
    #[allow(unsafe_code)]
    pub fn of_path(path: &Path, parts: u32) -> io::Result<SecurityDescriptor> {
        let name = wide(path.as_os_str())?;
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `name` is NUL-terminated UTF-16, live and unwritten for the
        // call, which only reads it. The owner, group, DACL and SACL pointers
        // are NULL, which the call takes when it returns the descriptor
        // (their parts are read from it after). `descriptor` is ours,
        // borrowed mutably for the call, which writes only it: the
        // descriptor it allocates with LocalAlloc, which Local frees.
        let code = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                parts,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        let descriptor = Local::adopt(descriptor);
        status(code)?;
        SecurityDescriptor::adopted(descriptor)
    }

    /// The parts `parts` names of the object `handle` is open on, of kind
    /// `kind` (`GetSecurityInfo`): the read-back of [`set_handle`] and
    /// [`set_kernel_object`]. The handle needs `READ_CONTROL`.
    #[allow(unsafe_code)]
    pub fn of_handle(
        handle: BorrowedHandle<'_>,
        kind: ObjectKind,
        parts: u32,
    ) -> io::Result<SecurityDescriptor> {
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: the handle is open for its borrow; one of another kind fails
        // the call. The owner, group, DACL and SACL pointers are NULL, as in
        // `of_path`. `descriptor` is ours, borrowed mutably for the call,
        // which writes only it: the descriptor it allocates with LocalAlloc,
        // which Local frees.
        let code = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                kind.raw(),
                parts,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        let descriptor = Local::adopt(descriptor);
        status(code)?;
        SecurityDescriptor::adopted(descriptor)
    }

    /// The parts `parts` names of the object `handle` is open on, read
    /// through that handle alone (`GetKernelObjectSecurity`, which is the
    /// kernel's own query, `NtQuerySecurityObject`): the read
    /// [`set_kernel_object`] writes back. The call is asked for the size it
    /// needs first (no buffer: `ERROR_INSUFFICIENT_BUFFER` and the size), then
    /// into a zeroed buffer of that size, a few times at most if the size
    /// grew meanwhile. The handle needs `READ_CONTROL` for the owner, group,
    /// DACL and label (`ERROR_ACCESS_DENIED` without it), and
    /// `ACCESS_SYSTEM_SECURITY` for the SACL.
    ///
    /// The ACL walk reads with this, not [`SecurityDescriptor::of_handle`]:
    /// in a Microsoft account's filtered administrator token on Windows 11,
    /// `GetSecurityInfo` refused the DACL and label asked together with error
    /// 5, through a handle open with `READ_CONTROL`, and this call read them
    /// (#619).
    #[allow(unsafe_code)]
    pub fn of_kernel_object(
        handle: BorrowedHandle<'_>,
        parts: u32,
    ) -> io::Result<SecurityDescriptor> {
        use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
        use windows_sys::Win32::Security::GetKernelObjectSecurity;
        use windows_sys::Win32::System::Memory::{LPTR, LocalAlloc};
        let mut needed: u32 = 0;
        // SAFETY: the handle is open for its borrow. With no buffer (NULL, 0)
        // the call writes only `needed`, which is ours.
        let ok = unsafe {
            GetKernelObjectSecurity(
                handle.as_raw_handle(),
                parts,
                std::ptr::null_mut(),
                0,
                &raw mut needed,
            )
        };
        if ok != 0 {
            // Every descriptor has a header, so an empty buffer can't hold one.
            return Err(win32_error(ERROR_INVALID_SECURITY_DESCR));
        }
        let mut error = io::Error::last_os_error();
        for _ in 0..4 {
            if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || needed == 0 {
                return Err(error);
            }
            let size = needed;
            // SAFETY: LocalAlloc takes integers and reads no memory of ours.
            let buffer = Local::adopt(unsafe { LocalAlloc(LPTR, size as usize) });
            if buffer.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the handle is open for its borrow; `buffer` is a zeroed
            // allocation of `size` bytes this function owns, into which the
            // call writes at most `size` bytes; `needed` is ours.
            let ok = unsafe {
                GetKernelObjectSecurity(
                    handle.as_raw_handle(),
                    parts,
                    buffer.as_ptr(),
                    size,
                    &raw mut needed,
                )
            };
            if ok != 0 {
                return SecurityDescriptor::adopted(buffer);
            }
            // Read before `buffer`'s drop, whose LocalFree may set another.
            error = io::Error::last_os_error();
        }
        Err(win32_error(ERROR_INSUFFICIENT_BUFFER))
    }

    /// Its DACL (`GetSecurityDescriptorDacl`), borrowed from it.
    #[allow(unsafe_code)]
    pub fn dacl(&self) -> io::Result<Dacl<'_>> {
        let mut present: BOOL = 0;
        let mut acl: *mut ACL = std::ptr::null_mut();
        let mut defaulted: BOOL = 0;
        // SAFETY: the descriptor is a valid one this value owns, live for the
        // call, which only reads it. `present`, `acl` and `defaulted` are
        // ours, borrowed mutably for the call, which writes only them: `acl`
        // with an address inside the descriptor, or NULL.
        let ok = unsafe {
            GetSecurityDescriptorDacl(
                self.as_ptr(),
                &raw mut present,
                &raw mut acl,
                &raw mut defaulted,
            )
        };
        win32(ok)?;
        Ok(if present == 0 {
            Dacl::Absent
        } else if acl.is_null() {
            Dacl::Null
        } else {
            Dacl::Acl(AclRef(acl, PhantomData))
        })
    }

    /// Its SACL (`GetSecurityDescriptorSacl`), borrowed from it: where the
    /// mandatory label is. `None` for none, or a NULL one.
    #[allow(unsafe_code)]
    pub fn sacl(&self) -> io::Result<Option<AclRef<'_>>> {
        let mut present: BOOL = 0;
        let mut acl: *mut ACL = std::ptr::null_mut();
        let mut defaulted: BOOL = 0;
        // SAFETY: as in `dacl`, for the SACL.
        let ok = unsafe {
            GetSecurityDescriptorSacl(
                self.as_ptr(),
                &raw mut present,
                &raw mut acl,
                &raw mut defaulted,
            )
        };
        win32(ok)?;
        Ok((present != 0 && !acl.is_null()).then_some(AclRef(acl, PhantomData)))
    }
}

/// How an [`Entry`] changes the ACL it is merged into (`ACCESS_MODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `GRANT_ACCESS`: an allow entry, combined with the SID's existing
    /// rights.
    Grant,
    /// `SET_ACCESS`: an allow entry replacing the SID's explicit entries.
    Set,
    /// `DENY_ACCESS`: a deny entry.
    Deny,
    /// `REVOKE_ACCESS`: the SID's explicit entries removed.
    Revoke,
}

/// One entry for `SetEntriesInAclW`: `sid` gets `access` (an access mask)
/// as `mode` says, with the inheritance flags `inheritance` ([`inherit`]).
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    pub sid: &'a Sid,
    pub access: u32,
    pub mode: Mode,
    pub inheritance: u32,
}

/// An ACL one `SetEntriesInAclW` made, owned and freed on drop.
#[derive(Debug)]
pub struct Acl(Local);

impl Acl {
    /// `old` (none: an empty ACL) merged with `entries`
    /// (`SetEntriesInAclW`): each entry's SID named by its address
    /// (`TRUSTEE_IS_SID`). The new ACL keeps `old`'s entries, explicit ones
    /// first, as Windows orders them. `Err` is the call's code.
    #[allow(unsafe_code)]
    pub fn merged(old: Option<AclRef<'_>>, entries: &[Entry<'_>]) -> io::Result<Acl> {
        let explicit: Vec<EXPLICIT_ACCESS_W> = entries
            .iter()
            .map(|entry| EXPLICIT_ACCESS_W {
                grfAccessPermissions: entry.access,
                grfAccessMode: match entry.mode {
                    Mode::Grant => GRANT_ACCESS,
                    Mode::Set => SET_ACCESS,
                    Mode::Deny => DENY_ACCESS,
                    Mode::Revoke => REVOKE_ACCESS,
                },
                grfInheritance: entry.inheritance,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: std::ptr::null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: entry.sid.as_psid().cast(),
                },
            })
            .collect();
        let count =
            u32::try_from(explicit.len()).map_err(|_| win32_error(ERROR_INVALID_PARAMETER))?;
        let list = if explicit.is_empty() {
            std::ptr::null()
        } else {
            explicit.as_ptr()
        };
        let old = old.map_or(std::ptr::null(), |acl| acl.as_ptr().cast_const());
        let mut new: *mut ACL = std::ptr::null_mut();
        // SAFETY: `list` holds `count` entries (NULL for none), each naming
        // its trustee by the address of a valid SID borrowed from `entries`
        // for the call (TRUSTEE_IS_SID, no multiple trustee); `old` is NULL
        // or a valid ACL borrowed for the call. The call reads these, keeps
        // no reference, and writes only `new`: an ACL it allocates with
        // LocalAlloc, which Local frees.
        let code = unsafe { SetEntriesInAclW(count, list, old, &raw mut new) };
        let new = Local::adopt(new.cast());
        status(code)?;
        if new.is_null() {
            return Err(win32_error(ERROR_INVALID_ACL));
        }
        Ok(Acl(new))
    }

    /// The ACL, borrowed.
    pub fn as_acl(&self) -> AclRef<'_> {
        AclRef(self.0.as_ptr().cast(), PhantomData)
    }
}

/// How [`Update`]'s DACL treats the parent's inheritable entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inheritance {
    /// As the object's DACL did before.
    Unchanged,
    /// Inherits nothing (`PROTECTED_DACL_SECURITY_INFORMATION`).
    Protected,
    /// Inherits the parent's inheritable entries
    /// (`UNPROTECTED_DACL_SECURITY_INFORMATION`).
    Unprotected,
}

/// What [`set_path`] or [`set_handle`] writes: each part given, and only
/// those, so the flags never name a part left NULL.
#[derive(Debug, Clone, Copy, Default)]
pub struct Update<'a> {
    /// The owner (`OWNER_SECURITY_INFORMATION`): the caller's user, or a
    /// group of its token that may own, unless it holds a privilege.
    pub owner: Option<&'a Sid>,
    /// The DACL, never NULL, and how it inherits.
    pub dacl: Option<(AclRef<'a>, Inheritance)>,
    /// The mandatory label: a SACL holding one label entry
    /// (`LABEL_SECURITY_INFORMATION`), such as SDDL's
    /// `S:(ML;OICI;NW;;;LW)`'s.
    pub label: Option<AclRef<'a>>,
}

/// An [`Update`]'s flags and its parts' addresses, NULL for each part the
/// flags don't name.
struct Parts {
    info: u32,
    owner: PSID,
    dacl: *const ACL,
    sacl: *const ACL,
}

impl Update<'_> {
    /// The flags and addresses; `ERROR_INVALID_PARAMETER` for an update with
    /// no part.
    fn parts(&self) -> io::Result<Parts> {
        let mut parts = Parts {
            info: 0,
            owner: std::ptr::null_mut(),
            dacl: std::ptr::null(),
            sacl: std::ptr::null(),
        };
        if let Some(owner) = self.owner {
            parts.info |= info::OWNER;
            parts.owner = owner.as_psid();
        }
        if let Some((dacl, inheritance)) = self.dacl {
            parts.info |= info::DACL
                | match inheritance {
                    Inheritance::Unchanged => 0,
                    Inheritance::Protected => info::PROTECTED_DACL,
                    Inheritance::Unprotected => info::UNPROTECTED_DACL,
                };
            parts.dacl = dacl.as_ptr().cast_const();
        }
        if let Some(label) = self.label {
            parts.info |= info::LABEL;
            parts.sacl = label.as_ptr().cast_const();
        }
        if parts.info == 0 {
            return Err(win32_error(ERROR_INVALID_PARAMETER));
        }
        Ok(parts)
    }
}

/// Writes `update` to the file or directory at `path`
/// (`SetNamedSecurityInfoW`, `SE_FILE_OBJECT`), which follows a reparse
/// point there. A DACL with inheritable entries, written to a directory,
/// propagates to what it holds, as Windows' own propagation does (the
/// plan's T10 has the walk use [`set_kernel_object`] instead). `Err` is the
/// call's code.
#[allow(unsafe_code)]
pub fn set_path(path: &Path, update: &Update<'_>) -> io::Result<()> {
    let parts = update.parts()?;
    let name = wide(path.as_os_str())?;
    // SAFETY: `name` is NUL-terminated UTF-16, live and unwritten for the
    // call. Each part the flags name is a valid SID or ACL borrowed by
    // `update` for the call; each part they don't name is NULL, which the
    // call ignores; no group is written (NULL). The call only reads these
    // and keeps no reference.
    let code = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            parts.info,
            parts.owner,
            std::ptr::null_mut(),
            parts.dacl,
            parts.sacl,
        )
    };
    status(code)
}

/// Writes `update` to the object `handle` is open on, of kind `kind`
/// (`SetSecurityInfo`): a window station or desktop, a token, any kernel
/// object. The handle needs `WRITE_DAC` for a DACL, and `WRITE_OWNER` for an
/// owner or a label. `Err` is the call's code.
#[allow(unsafe_code)]
pub fn set_handle(
    handle: BorrowedHandle<'_>,
    kind: ObjectKind,
    update: &Update<'_>,
) -> io::Result<()> {
    let parts = update.parts()?;
    // SAFETY: the handle is open for its borrow; one of another kind fails
    // the call. Each part the flags name is a valid SID or ACL borrowed by
    // `update` for the call; each part they don't name is NULL, which the
    // call ignores; no group is written (NULL). The call only reads these
    // and keeps no reference.
    let code = unsafe {
        SetSecurityInfo(
            handle.as_raw_handle(),
            kind.raw(),
            parts.info,
            parts.owner,
            std::ptr::null_mut(),
            parts.dacl,
            parts.sacl,
        )
    };
    status(code)
}

/// Writes the parts `parts` names of `descriptor` to the object `handle` is
/// open on (`SetKernelObjectSecurity`), which propagates nothing: the
/// plan's T10 sets each entry of a walk this way.
///
/// `parts` is [`info::DACL`] (with [`info::PROTECTED_DACL`] or
/// [`info::UNPROTECTED_DACL`], not both), [`info::LABEL`], or both. Refused
/// with no call: anything else (`ERROR_INVALID_PARAMETER`; an owner goes
/// through [`set_handle`]), and a descriptor whose DACL is absent or NULL
/// when the DACL is named, or whose SACL is absent when the label is
/// (`ERROR_INVALID_SECURITY_DESCR`), so a NULL DACL is never written.
#[allow(unsafe_code)]
pub fn set_kernel_object(
    handle: BorrowedHandle<'_>,
    descriptor: &SecurityDescriptor,
    parts: u32,
) -> io::Result<()> {
    let allowed = info::DACL | info::LABEL | info::PROTECTED_DACL | info::UNPROTECTED_DACL;
    let protection = info::PROTECTED_DACL | info::UNPROTECTED_DACL;
    let named = parts & (info::DACL | info::LABEL);
    if parts & !allowed != 0
        || named == 0
        || parts & protection == protection
        || (parts & protection != 0 && parts & info::DACL == 0)
    {
        return Err(win32_error(ERROR_INVALID_PARAMETER));
    }
    if parts & info::DACL != 0 && !matches!(descriptor.dacl()?, Dacl::Acl(_)) {
        return Err(win32_error(ERROR_INVALID_SECURITY_DESCR));
    }
    if parts & info::LABEL != 0 && descriptor.sacl()?.is_none() {
        return Err(win32_error(ERROR_INVALID_SECURITY_DESCR));
    }
    // SAFETY: the handle is open for its borrow; `descriptor` is a valid
    // self-relative one it owns, live and unwritten for the call, which only
    // reads it and keeps no reference.
    let ok = unsafe { SetKernelObjectSecurity(handle.as_raw_handle(), parts, descriptor.as_ptr()) };
    win32(ok)
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsHandle;
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_SECURITY_DESCR,
    };

    use super::*;
    use crate::sandbox::sid::{EVERYONE, USERS};
    use crate::sandbox::token::{Token, access};

    /// T10's mask: `FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE |
    /// FILE_DELETE_CHILD`.
    const GRANT_MASK: u32 = 0x0013_01DF;

    /// A grant's SID for the tests.
    fn g() -> Sid {
        Sid::grant([0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444])
    }

    /// A fresh directory under the temporary directory, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let dir = std::env::temp_dir().join(format!(
                "fc-sys-sandbox-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The entries of an SDDL part (`D:` or `S:`), each `(...)` as written.
    fn aces(sddl: &str, part: char) -> Vec<String> {
        let Some(start) = sddl.find(&format!("{part}:")) else {
            return Vec::new();
        };
        let mut rest = &sddl[start + 2..];
        // The part's flags (`P`, `AI`, ...), then its entries; it ends at the
        // next part's letter, or the end.
        let mut found = Vec::new();
        while let Some(open) = rest.find(['(', ':']) {
            if rest.as_bytes()[open] == b':' {
                break;
            }
            let close = rest[open..].find(')').unwrap() + open;
            found.push(rest[open..=close].to_owned());
            rest = &rest[close + 1..];
        }
        found
    }

    /// `ace` (one SDDL entry) as Windows spells it in a DACL: its own
    /// canonical form, read back through a descriptor.
    fn canonical(ace: &str) -> String {
        let descriptor = SecurityDescriptor::from_sddl(&format!("D:{ace}")).unwrap();
        let mut entries = aces(&descriptor.to_sddl(info::DACL).unwrap(), 'D');
        assert_eq!(entries.len(), 1, "{ace}");
        entries.remove(0)
    }

    /// A descriptor with an owner, a group, a protected DACL (an entry for
    /// G among them) and a Low label round-trips through SDDL unchanged.
    #[test]
    fn an_sddl_descriptor_round_trips() {
        let g = g().to_string_sid().unwrap();
        let sddl = format!(
            "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301df;;;{g})S:(ML;OICI;NW;;;LW)"
        );
        let descriptor = SecurityDescriptor::from_sddl(&sddl).unwrap();
        let all = info::OWNER | info::GROUP | info::DACL | info::LABEL;
        assert_eq!(descriptor.to_sddl(all).unwrap(), sddl);
        let again = SecurityDescriptor::from_sddl(&descriptor.to_sddl(all).unwrap()).unwrap();
        assert_eq!(again.to_sddl(all).unwrap(), sddl);
        // Only the parts asked for.
        assert_eq!(
            descriptor.to_sddl(info::DACL).unwrap(),
            format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301df;;;{g})")
        );
        assert!(matches!(descriptor.dacl().unwrap(), Dacl::Acl(_)));
        assert!(descriptor.sacl().unwrap().is_some());
        let no_dacl = SecurityDescriptor::from_sddl("O:SY").unwrap();
        assert!(matches!(no_dacl.dacl().unwrap(), Dacl::Absent));
        assert!(no_dacl.sacl().unwrap().is_none());
        let null_dacl = SecurityDescriptor::from_sddl("D:NO_ACCESS_CONTROL").unwrap();
        assert!(matches!(null_dacl.dacl().unwrap(), Dacl::Null));
    }

    /// A temporary directory's DACL, merged with T10's entry for G and
    /// written back, reads back with that entry, and with every entry it
    /// had before.
    #[test]
    fn a_directory_s_dacl_gains_an_entry_for_g_and_keeps_its_own() {
        let dir = TempDir::new("dacl");
        let g = g();
        let before = SecurityDescriptor::of_path(&dir.0, info::DACL).unwrap();
        let before_sddl = before.to_sddl(info::DACL).unwrap();
        let before_aces = aces(&before_sddl, 'D');
        assert!(!before_aces.is_empty(), "{before_sddl}");
        let Dacl::Acl(old) = before.dacl().unwrap() else {
            panic!("no DACL: {before_sddl}");
        };
        let merged = Acl::merged(
            Some(old),
            &[Entry {
                sid: &g,
                access: GRANT_MASK,
                mode: Mode::Grant,
                inheritance: inherit::OBJECT | inherit::CONTAINER,
            }],
        )
        .unwrap();
        set_path(
            &dir.0,
            &Update {
                dacl: Some((merged.as_acl(), Inheritance::Unchanged)),
                ..Update::default()
            },
        )
        .unwrap();

        let after_sddl = SecurityDescriptor::of_path(&dir.0, info::DACL)
            .unwrap()
            .to_sddl(info::DACL)
            .unwrap();
        let after_aces = aces(&after_sddl, 'D');
        let ace = canonical(&format!(
            "(A;OICI;0x1301df;;;{})",
            g.to_string_sid().unwrap()
        ));
        assert!(after_aces.contains(&ace), "{ace} not in {after_sddl}");
        for kept in &before_aces {
            assert!(
                after_aces.contains(kept),
                "{kept} lost: {before_sddl} -> {after_sddl}"
            );
        }
        assert_eq!(after_aces.len(), before_aces.len() + 1, "{after_sddl}");
        // A file made in it afterwards inherits the entry.
        std::fs::write(dir.0.join("file"), b"x").unwrap();
        let file_sddl = SecurityDescriptor::of_path(&dir.0.join("file"), info::DACL)
            .unwrap()
            .to_sddl(info::DACL)
            .unwrap();
        let g_string = g.to_string_sid().unwrap();
        assert!(
            aces(&file_sddl, 'D')
                .iter()
                .any(|entry| entry.starts_with("(A;ID;")
                    && entry.ends_with(&format!(";;;{g_string})"))),
            "{file_sddl}"
        );
    }

    /// A Low label written to a directory reads back.
    #[test]
    fn a_directory_s_label_is_written_and_read_back() {
        let dir = TempDir::new("label");
        let low = SecurityDescriptor::from_sddl("S:(ML;OICI;NW;;;LW)").unwrap();
        set_path(
            &dir.0,
            &Update {
                label: low.sacl().unwrap(),
                ..Update::default()
            },
        )
        .unwrap();
        let read = SecurityDescriptor::of_path(&dir.0, info::LABEL).unwrap();
        assert_eq!(
            aces(&read.to_sddl(info::LABEL).unwrap(), 'S'),
            ["(ML;OICI;NW;;;LW)"]
        );
    }

    /// `path` opened itself (a directory too), with `access` alone, as the
    /// walk opens an entry.
    fn open_with(path: &std::path::Path, access: u32) -> std::io::Result<std::fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .access_mode(access)
            .custom_flags(crate::windows::flags::BACKUP_SEMANTICS)
            .open(path)
    }

    /// `entry` (one SDDL entry) without `ID`, the inherited mark, in its
    /// flags: the walk compares entries so (fc-service's `unmarked`).
    fn unmarked(entry: &str) -> String {
        let inner = &entry[1..entry.len() - 1];
        let mut fields = inner.splitn(3, ';');
        let (kind, flags, rest) = (
            fields.next().unwrap(),
            fields.next().unwrap(),
            fields.next().unwrap(),
        );
        let flags: String = flags
            .as_bytes()
            .chunks(2)
            .filter(|pair| *pair != b"ID")
            .map(|pair| String::from_utf8_lossy(pair).into_owned())
            .collect();
        format!("({kind};{flags};{rest})")
    }

    /// The entries of `part` in `sddl`, each [`unmarked`].
    fn unmarked_aces(sddl: &str, part: char) -> Vec<String> {
        aces(sddl, part)
            .iter()
            .map(|entry| unmarked(entry))
            .collect()
    }

    /// The walk's read (#619): an ordinary directory's DACL and label, and a
    /// file's in it, read through the handle alone (`GetKernelObjectSecurity`)
    /// with both parts together, hold the entries `GetSecurityInfo`'s read of
    /// the same handle holds, in the same order, as the walk compares them:
    /// without the inherited mark, which `GetSecurityInfo` may add where the
    /// stored descriptor lacks it (seen on windows-latest, for a DACL read
    /// alone). Each part read alone through the handle is that part of the
    /// read of both. Checked as made, then after a Low label and an entry for
    /// G; a handle without `READ_CONTROL` is refused.
    #[test]
    fn the_kernel_read_holds_get_security_info_s_entries() {
        const READ_CONTROL: u32 = 0x0002_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        let both = info::DACL | info::LABEL;
        let read = |path: &std::path::Path, parts: u32| -> (String, String) {
            let opened = open_with(path, READ_CONTROL).unwrap();
            let kernel = SecurityDescriptor::of_kernel_object(opened.as_handle(), parts)
                .unwrap()
                .to_sddl(parts)
                .unwrap();
            let info = SecurityDescriptor::of_handle(opened.as_handle(), ObjectKind::File, parts)
                .unwrap()
                .to_sddl(parts)
                .unwrap();
            (kernel, info)
        };
        let dir = TempDir::new("kernel-read");
        let file = dir.0.join("file");
        std::fs::write(&file, b"x").unwrap();
        let check = |stage: &str| -> String {
            let mut dir_both = String::new();
            for path in [&dir.0, &file] {
                let (kernel, info) = read(path, both);
                for part in ['D', 'S'] {
                    assert_eq!(
                        unmarked_aces(&kernel, part),
                        unmarked_aces(&info, part),
                        "{stage}, {path:?}: {kernel} against {info}"
                    );
                }
                let (dacl, _) = read(path, info::DACL);
                let (label, _) = read(path, info::LABEL);
                assert_eq!(aces(&dacl, 'D'), aces(&kernel, 'D'), "{stage}, {path:?}");
                assert_eq!(aces(&label, 'S'), aces(&kernel, 'S'), "{stage}, {path:?}");
                if path == &dir.0 {
                    dir_both = kernel;
                }
            }
            dir_both
        };
        let as_made = check("as made");
        assert!(!aces(&as_made, 'D').is_empty(), "{as_made}");
        assert!(aces(&as_made, 'S').is_empty(), "{as_made}");

        let g = g();
        let low = SecurityDescriptor::from_sddl("S:(ML;OICI;NW;;;LW)").unwrap();
        let before = SecurityDescriptor::of_path(&dir.0, info::DACL).unwrap();
        let Dacl::Acl(old) = before.dacl().unwrap() else {
            panic!("no DACL");
        };
        let merged = Acl::merged(
            Some(old),
            &[Entry {
                sid: &g,
                access: GRANT_MASK,
                mode: Mode::Grant,
                inheritance: inherit::OBJECT | inherit::CONTAINER,
            }],
        )
        .unwrap();
        for path in [&dir.0, &file] {
            set_path(
                path,
                &Update {
                    dacl: Some((merged.as_acl(), Inheritance::Unchanged)),
                    label: low.sacl().unwrap(),
                    ..Update::default()
                },
            )
            .unwrap();
        }
        let changed = check("labelled, with G's entry");
        assert_eq!(aces(&changed, 'S'), ["(ML;OICI;NW;;;LW)"], "{changed}");
        let g_string = g.to_string_sid().unwrap();
        assert!(
            aces(&changed, 'D')
                .iter()
                .any(|entry| entry.ends_with(&format!(";;;{g_string})"))),
            "{changed}"
        );

        let without = open_with(&dir.0, FILE_READ_ATTRIBUTES).unwrap();
        let refused =
            SecurityDescriptor::of_kernel_object(without.as_handle(), info::DACL).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
    }

    /// A restricted token's own object gains an entry for G, through each
    /// handle write: `SetSecurityInfo` with a merged ACL, and
    /// `SetKernelObjectSecurity` with a descriptor from SDDL (the plan's
    /// §2a: so the child can open its own token).
    #[test]
    fn a_token_object_s_dacl_gains_an_entry_for_g_through_each_handle_write() {
        let process = Token::process().unwrap();
        let g = g();
        let g_string = g.to_string_sid().unwrap();
        let ace = canonical(&format!("(A;;0x88;;;{g_string})"));

        let restricted = process.restrict(&[&EVERYONE, &USERS], &[&g]).unwrap();
        let before =
            SecurityDescriptor::of_handle(restricted.as_handle(), ObjectKind::Kernel, info::DACL)
                .unwrap();
        let before_aces = aces(&before.to_sddl(info::DACL).unwrap(), 'D');
        let Dacl::Acl(old) = before.dacl().unwrap() else {
            panic!("no DACL");
        };
        let merged = Acl::merged(
            Some(old),
            &[Entry {
                sid: &g,
                access: access::QUERY | access::ADJUST_DEFAULT,
                mode: Mode::Grant,
                inheritance: 0,
            }],
        )
        .unwrap();
        set_handle(
            restricted.as_handle(),
            ObjectKind::Kernel,
            &Update {
                dacl: Some((merged.as_acl(), Inheritance::Unchanged)),
                ..Update::default()
            },
        )
        .unwrap();
        let after =
            SecurityDescriptor::of_handle(restricted.as_handle(), ObjectKind::Kernel, info::DACL)
                .unwrap()
                .to_sddl(info::DACL)
                .unwrap();
        assert!(aces(&after, 'D').contains(&ace), "{ace} not in {after}");
        for kept in &before_aces {
            assert!(aces(&after, 'D').contains(kept), "{kept} lost: {after}");
        }

        let other = process.restrict(&[&EVERYONE, &USERS], &[&g]).unwrap();
        let sddl = SecurityDescriptor::of_handle(other.as_handle(), ObjectKind::Kernel, info::DACL)
            .unwrap()
            .to_sddl(info::DACL)
            .unwrap();
        let descriptor = SecurityDescriptor::from_sddl(&format!("{sddl}{ace}")).unwrap();
        set_kernel_object(other.as_handle(), &descriptor, info::DACL).unwrap();
        let after =
            SecurityDescriptor::of_handle(other.as_handle(), ObjectKind::Kernel, info::DACL)
                .unwrap()
                .to_sddl(info::DACL)
                .unwrap();
        assert!(aces(&after, 'D').contains(&ace), "{ace} not in {after}");
    }

    /// Writes that would name a part left NULL, or nothing, are refused
    /// with no call.
    #[test]
    fn writes_never_name_a_null_part() {
        let process = Token::process().unwrap();
        let restricted = process.restrict(&[], &[&g()]).unwrap();
        let invalid_parameter = Some(ERROR_INVALID_PARAMETER as i32);
        let invalid_descriptor = Some(ERROR_INVALID_SECURITY_DESCR as i32);
        assert_eq!(
            set_handle(
                restricted.as_handle(),
                ObjectKind::Kernel,
                &Update::default()
            )
            .unwrap_err()
            .raw_os_error(),
            invalid_parameter
        );
        let null_dacl = SecurityDescriptor::from_sddl("D:NO_ACCESS_CONTROL").unwrap();
        assert_eq!(
            set_kernel_object(restricted.as_handle(), &null_dacl, info::DACL)
                .unwrap_err()
                .raw_os_error(),
            invalid_descriptor
        );
        let owner_only = SecurityDescriptor::from_sddl("O:SY").unwrap();
        for parts in [info::DACL, info::LABEL] {
            assert_eq!(
                set_kernel_object(restricted.as_handle(), &owner_only, parts)
                    .unwrap_err()
                    .raw_os_error(),
                invalid_descriptor
            );
        }
        let dacl = SecurityDescriptor::from_sddl("D:(A;;GA;;;SY)").unwrap();
        for parts in [
            info::OWNER,
            info::DACL | info::OWNER,
            info::DACL | info::PROTECTED_DACL | info::UNPROTECTED_DACL,
            info::LABEL | info::PROTECTED_DACL,
            0,
        ] {
            assert_eq!(
                set_kernel_object(restricted.as_handle(), &dacl, parts)
                    .unwrap_err()
                    .raw_os_error(),
                invalid_parameter,
                "{parts:#x}"
            );
        }
    }

    /// The calls' own codes are kept: a missing path, and SDDL the
    /// conversion refuses.
    #[test]
    fn the_calls_codes_are_kept() {
        let dir = TempDir::new("missing");
        let missing = dir.0.join("missing");
        let error = SecurityDescriptor::of_path(&missing, info::DACL).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_FILE_NOT_FOUND as i32));
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let error = SecurityDescriptor::from_sddl("D:(Z;;;;;)").unwrap_err();
        assert!(
            error.raw_os_error().is_some_and(|code| code != 0),
            "{error:?}"
        );
        let error = SecurityDescriptor::from_sddl("D:\0").unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(windows_sys::Win32::Foundation::ERROR_INVALID_NAME as i32)
        );
    }
}
