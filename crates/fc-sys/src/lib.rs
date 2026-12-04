//! `fc-sys`: the few OS calls the standard library lacks, each behind a safe
//! function. It is the workspace's only crate with `unsafe` code
//! (freedom-core#103). Every other crate inherits the workspace's
//! `forbid(unsafe_code)`, which no `#[allow]` can lift, so `unsafe` anywhere
//! else fails to compile.
//!
//! Each function makes one FFI call, in an unsafe block of one operation
//! with a `SAFETY` comment (both lints are denied here), under its own
//! `#[allow(unsafe_code)]`.
//!
//! The calls:
//! - [`windows::drive_type`]: storage qualification in `freedom-cored` and
//!   `fc-service` (design 0001, "Lifetime lock");
//! - [`windows::quiet_error_reporting`]: `fc-service`'s process hardening;
//! - [`windows::file_id`] and [`windows::file_index`]: a directory's
//!   identity, for `fc-service`'s `OpenDir` (design 0010, D5: the import's
//!   roots, checked again once confined);
//! - [`windows::owned_by_current_user`]: whether this process's user owns
//!   a permission file `freedom-cored` reads, from its handle (design 0012,
//!   "The files (Q10)", freedom-core#360);
//! - [`windows::open_dir_at`]: a directory opened or made relative to its
//!   parent's handle, never through a reparse point, for `fc-service`'s
//!   profile gate's lock directory (design 0013, "The lock");
//! - [`windows::open_at`], [`windows::attribute_tag`],
//!   [`windows::rename_at`], [`windows::delete`] and [`windows::list_dir`]:
//!   `fc-store`'s directory handles on Windows, each file opened, made,
//!   renamed, deleted or listed relative to its directory's handle, and a
//!   reparse point opened itself and refused (design 0013, "Windows handle
//!   I/O (#963)");
//! - [`windows::open_at_pinned`]: [`windows::open_at`] without sharing
//!   deletion, so what is open stays at its name while the handle is (the
//!   ACL walk's directories, design 0010, D4; the plan's WSB-3);
//! - [`windows::file_information`]: an entry's attributes, identity and
//!   name count from its handle, for `fc-service`'s ACL walk of the
//!   restricted token's grants (design 0010, D4; the plan's WSB-3): a
//!   reparse point is left alone, and a file with several names is changed
//!   only when every name is inside the grants. [`windows::file_index`]
//!   reads the same call;
//! - [`windows::final_path_nt`]: a file's path as on disk, under its
//!   volume's NT name (`GetFinalPathNameByHandleW`), which
//!   [`windows::resolves_to`] compares with a canonical path: std's
//!   `canonicalize`, which a process under design 0010's restricted token
//!   can't use, for the gates' and the node roots' checks under the lock;
//! - [`windows::volume_space`]: the free space on a directory's volume,
//!   from its handle, for a profile's cross-device copy (design 0013, "The
//!   move", PRF-9c);
//! - [`windows::Job`], [`windows::own_job_limits`] and
//!   [`windows::Mitigation`]: its confinement on Windows (design 0010), a job
//!   object of one process, with the services' memory limit, and the process
//!   mitigation policies, each read back;
//! - [`linux::landlock_abi`], [`linux::cloexec_from`] and
//!   [`unix::set_cloexec`]: `fc-service`'s confinement on Linux (design
//!   0010), and behind the `test-map` feature `linux::ReadOnlyMap`, its
//!   memory cap's test;
//! - [`macos::executable_path`], [`macos::thread_count`],
//!   [`macos::apply_profile`], [`macos::sandboxed`], [`macos::check`] and [`macos::exec_allowed`]:
//!   its confinement on macOS, through Seatbelt's private calls;
//! - [`macos::resident_bytes`] and [`windows::resident_bytes`]: the Colibri
//!   service's resident memory after each step (design 0014, Budgets);
//! - [`unix::fail_stop`] and [`windows::fail_stop`]: a static line to
//!   standard error, then the process ended at once, allocating nothing:
//!   `fc-service`'s fail-stop, which a service's out-of-memory backstop
//!   ends the process with (design 0010, "The memory cap");
//! - [`macos::set_times`]: the profile lock's mtime in `freedom-cored`,
//!   through the one call a confined process's `file-write-times` covers
//!   (design 0013, "The lock");
//! - [`dpapi::protect`] and [`dpapi::unprotect`]: DPAPI on Windows, for
//!   the key store's `Unattended` backend in `freedom-cored`'s helper, and
//!   [`dpapi::DpapiError`], their error codes sorted into a blob DPAPI
//!   refuses and no security authority reachable (design 0013, "DPAPI's
//!   blob");
//! - [`sandbox`]: the services' second confinement step on Windows (design
//!   0010, D4: a restricted token), called by `fc-service`'s relaunch
//!   (`confine::relaunch`, the plan's WSB-4) and its compatibility test (the
//!   plan's WSB-1a, WSB-1b and WSB-1c):
//!   - [`sandbox::sid`]: SIDs, the well-known ones as static data, a
//!     grant's SID G built from its sub-authorities, `IsValidSid` and
//!     `ConvertSidToStringSidW`;
//!   - [`sandbox::token`]: `OpenProcessToken` with the relaunch's access or
//!     less, `GetTokenInformation` (user, owner, groups and the logon SID,
//!     restricting SIDs, privileges, integrity level, elevation type,
//!     session, default DACL, impersonation level),
//!     `CreateRestrictedToken`, `SetTokenInformation` (integrity
//!     level, default DACL, owner), `DuplicateTokenEx`, `SetThreadToken`,
//!     `RevertToSelf`, `OpenThreadToken` and `IsTokenRestricted`;
//!   - [`sandbox::acl`]: SDDL in and out, `GetNamedSecurityInfoW`,
//!     `GetSecurityInfo`, `GetSecurityDescriptorDacl`,
//!     `GetSecurityDescriptorSacl`, `SetEntriesInAclW`,
//!     `SetNamedSecurityInfoW`, `SetSecurityInfo` and
//!     `SetKernelObjectSecurity`, each allocation freed with `LocalFree`;
//!   - [`sandbox::desktop`]: a window station and a desktop on it,
//!     `CreateWindowStationW`, `GetProcessWindowStation` and
//!     `SetProcessWindowStation` (switched to it and back),
//!     `CreateDesktopW`, each with an [`sandbox::acl::SecurityDescriptor`],
//!     `GetUserObjectInformationW` (names) and `GetThreadDesktop`, closed
//!     with `CloseWindowStation` and `CloseDesktop`; behind `test-sandbox`,
//!     `OpenWindowStationW` and `OpenDesktopW`;
//!   - [`sandbox::process`]: a process for the relaunch,
//!     `InitializeProcThreadAttributeList`, `UpdateProcThreadAttribute`
//!     (the handle list, the job list, the child-process policy) and
//!     `DeleteProcThreadAttributeList`; `CreateProcessAsUserW` (suspended,
//!     no console), `ResumeThread`, `WaitForSingleObject`,
//!     `GetExitCodeProcess`, `IsProcessInJob` and `TerminateProcess` of the
//!     child; `GetHandleInformation`, `SetHandleInformation`,
//!     `DuplicateHandle` (an inherited value) and
//!     `GetVolumeInformationByHandleW`; for the relaunched child's handle
//!     check, `NtQueryInformationProcess` (`ProcessHandleInformation`, of
//!     this process or of a child), `NtQueryObject` (a handle's type and
//!     name), `GetFileType` and `RtlNtStatusToDosError`; behind
//!     `test-sandbox`, `OpenProcess`, `GetModuleHandleW` and
//!     `CreateNamedPipeW`;
//!   - [`sandbox::random_bytes`]: `BCryptGenRandom`, for the relaunch's
//!     random grant SID and its desktop's name.
//!
//! On every other platform the crate holds only [`dpapi`]'s error map,
//! which is pure: it builds everywhere, so its table test and
//! `freedom-cored`'s DPAPI backend, through a stand-in for the calls, run
//! on every OS (PRF-7e). The calls are Windows-only.

pub mod dpapi;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod sandbox;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;
