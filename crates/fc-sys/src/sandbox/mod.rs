//! The Windows calls behind the services' second confinement step (design
//! 0010, D4: a restricted token, Chromium's model). This is part 2 (the
//! plan's WSB-1b): the window station and desktop a relaunched copy runs
//! on, and the process creation that starts it with only the handles and
//! the job it is given.
//!
//! - [`desktop`]: a window station (`CreateWindowStationW`) and a desktop
//!   on it (`CreateDesktopW`), each made with a security descriptor from
//!   SDDL and closed on drop; the process's window station switched to one
//!   and back (`GetProcessWindowStation`, `SetProcessWindowStation`), as
//!   `CreateDesktopW` needs; and their names (`GetUserObjectInformationW`),
//!   with the calling thread's desktop's (`GetThreadDesktop`).
//! - [`process`]: an attribute list (`InitializeProcThreadAttributeList`,
//!   `UpdateProcThreadAttribute`: the handle list, the job list, the
//!   child-process policy; `DeleteProcThreadAttributeList` on drop); a
//!   process created suspended under a token the caller made, with no
//!   console (`CreateProcessAsUserW`), with owned process and thread
//!   handles; that child resumed, waited for, read back and ended
//!   (`ResumeThread`, `WaitForSingleObject`, `GetExitCodeProcess`,
//!   `IsProcessInJob`, `TerminateProcess`); a handle's inheritance (`GetHandleInformation`,
//!   `SetHandleInformation`); an inherited handle value adopted
//!   (`DuplicateHandle`); and a volume's file system and flags from a
//!   handle (`GetVolumeInformationByHandleW`).
//!
//! Behind the `test-sandbox` feature, the calls only the compatibility
//! test (WSB-1c) makes, to check what a sandboxed child can't reach:
//! `OpenProcess`, `OpenDesktopW`, `OpenWindowStationW`, `GetModuleHandleW`,
//! a named pipe with default security (`CreateNamedPipeW`), and a process's
//! handle table with each handle's type and name
//! (`NtQueryInformationProcess`, `NtQueryObject`).
//!
//! **Nothing calls these yet:** the compatibility test (WSB-1c), then the
//! relaunch (WSB-4), will. They are public functions in a public module, so
//! none warns as unused.
//!
//! **Each FFI call** is one unsafe block with its `SAFETY` comment, behind a
//! safe function. Every handle is owned by a type that closes it, and every
//! buffer a call fills is ours, sized for the call. Every error is an
//! `io::Error` that keeps Windows' own code (`raw_os_error`); an NTSTATUS
//! is mapped to its Win32 code, as [`crate::windows`] does.

pub mod desktop;
pub mod process;
