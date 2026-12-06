//! A relaunched copy's process (design 0010, "Windows": the restricted
//! token's relaunch "passes it only stdio and the lock
//! (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, plus the child-process policy), and
//! relays its exit"; the plan's T9).
//!
//! - **The attribute list** ([`AttributeList`]): the handle list (the only
//!   handles the child inherits), the job list (the jobs it starts in, so
//!   libuv's silent breakaway can't leave it outside the broker's), and the
//!   child-process policy. Its memory, and the values it points to, are
//!   owned by it; it is deleted (`DeleteProcThreadAttributeList`) on drop.
//! - **The process** ([`spawn_suspended`]): `CreateProcessAsUserW` under a
//!   primary token the caller made, with `CREATE_SUSPENDED |
//!   EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT |
//!   DETACHED_PROCESS` (no console; `CREATION_FLAGS` says why not
//!   `CREATE_NO_WINDOW`), the desktop given, the environment given (and no
//!   other), and the attribute list. Each listed handle is inheritable only
//!   while the call runs, then set back as it was, so no other handle of the
//!   broker's crosses; another thread's process creation that inherits every
//!   inheritable handle (std's `Command`) could still take a listed one in
//!   that window, so a broker creates no other process meanwhile.
//! - **The child** ([`Child`]): its process and main thread handles, owned;
//!   resumed (`ResumeThread`), waited for (`WaitForSingleObject`), its exit
//!   code read (`GetExitCodeProcess`), its job read back
//!   (`IsProcessInJob`), and ended (`TerminateProcess`). Dropping it closes
//!   the handles and leaves the process alone: a broker holds a job with
//!   `KILL_ON_JOB_CLOSE` for that.
//! - **In the child:** an inherited handle value adopted as a handle of its
//!   own ([`duplicate_inherited`]); the volume a handle's file is on
//!   ([`volume_information`]: whether it keeps ACLs, and its file system);
//!   and at its revert point, its own handle table ([`own_handle_table`]),
//!   each handle's type ([`object_type`]) and, for a file, its kind
//!   ([`file_type`]): the handle check (design 0010's 2026-12-03 amendment,
//!   "For WSB-4").

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE,
    GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, MAX_PATH, SetHandleInformation, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::core::BOOL;

use super::token::Token;
use super::{current_process, invalid_parameter, nt_error, wide, win32, win32_error};

/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` (WinBase.h): the process
/// created may create no process of its own, a property of its token from
/// then on. windows-sys keeps it in `Win32_System_WindowsProgramming`, which
/// this crate doesn't enable.
const CHILD_PROCESS_RESTRICTED: u32 = 0x01;

/// Whether the process created may create processes of its own
/// (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildProcesses {
    /// No policy attribute: its jobs' limits decide.
    Allowed,
    /// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`: none, whatever its jobs
    /// allow (defense in depth beside step 1's job, the plan's T9).
    Restricted,
}

/// A process's attribute list (`InitializeProcThreadAttributeList`,
/// `UpdateProcThreadAttribute`), for [`spawn_suspended`]: the handle list,
/// the job list and the child-process policy, each set only when asked for.
/// The handles it names are borrowed for `'a`, so they stay open while it
/// lives. Deleted (`DeleteProcThreadAttributeList`) on drop.
#[derive(Debug)]
pub struct AttributeList<'a> {
    /// The list's own memory, the size the first
    /// `InitializeProcThreadAttributeList` asked for, in words, so it is
    /// aligned for the pointers it holds. On the heap, so moving `self`
    /// doesn't move it.
    list: Box<[usize]>,
    /// The values the list points to, which must stay where they are while
    /// it lives: on the heap, so moving `self` doesn't move them.
    handles: Box<[HANDLE]>,
    jobs: Box<[HANDLE]>,
    policy: Box<u32>,
    /// The listed handles, borrowed: what [`spawn_suspended`] makes
    /// inheritable while it creates the process.
    listed: Vec<BorrowedHandle<'a>>,
    /// Whether the list was initialized, so must be deleted.
    initialized: bool,
}

/// Which of the list's attributes [`AttributeList::update`] sets.
#[derive(Clone, Copy)]
enum Attribute {
    Handles,
    Jobs,
    ChildPolicy,
}

impl<'a> AttributeList<'a> {
    /// A list that gives the process created with it:
    ///
    /// - `handles`, and no other handle, to inherit
    ///   (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), when there are any: every
    ///   standard handle passed to [`spawn_suspended`] must be among them. A
    ///   handle named twice is listed once (Windows refuses a list with
    ///   one twice). None: the process inherits no handle at all.
    /// - `jobs`, the jobs it starts in (`PROC_THREAD_ATTRIBUTE_JOB_LIST`,
    ///   Windows 10 and later), when there are any, each nested in the
    ///   creator's own.
    /// - the child-process policy `children`
    ///   (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`).
    ///
    /// `ERROR_INVALID_HANDLE` for NULL or a pseudo-handle among them, which
    /// can't be listed. An OS without an attribute fails here, with the
    /// call's own code (the plan's T12: `unavailable`).
    pub fn new(
        handles: &[BorrowedHandle<'a>],
        jobs: &[BorrowedHandle<'a>],
        children: ChildProcesses,
    ) -> io::Result<AttributeList<'a>> {
        let mut listed: Vec<BorrowedHandle<'a>> = Vec::with_capacity(handles.len());
        for &handle in handles.iter().chain(jobs) {
            if !listable(handle) {
                return Err(win32_error(ERROR_INVALID_HANDLE));
            }
        }
        for &handle in handles {
            if !listed.iter().any(|seen| same(*seen, handle)) {
                listed.push(handle);
            }
        }
        let restricted = children == ChildProcesses::Restricted;
        let count =
            u32::from(!listed.is_empty()) + u32::from(!jobs.is_empty()) + u32::from(restricted);
        let size = list_size(count)?;
        let mut attributes = AttributeList {
            list: vec![0usize; size.div_ceil(size_of::<usize>()).max(1)].into_boxed_slice(),
            handles: listed.iter().map(|handle| handle.as_raw_handle()).collect(),
            jobs: jobs.iter().map(|job| job.as_raw_handle()).collect(),
            policy: Box::new(CHILD_PROCESS_RESTRICTED),
            listed,
            initialized: false,
        };
        attributes.initialize(count)?;
        if !attributes.handles.is_empty() {
            attributes.update(Attribute::Handles)?;
        }
        if !attributes.jobs.is_empty() {
            attributes.update(Attribute::Jobs)?;
        }
        if restricted {
            attributes.update(Attribute::ChildPolicy)?;
        }
        Ok(attributes)
    }

    /// Whether `handle` is in the handle list.
    fn lists(&self, handle: BorrowedHandle<'_>) -> bool {
        self.listed.iter().any(|listed| same(*listed, handle))
    }

    /// `InitializeProcThreadAttributeList` for `count` attributes in
    /// `self.list`.
    #[allow(unsafe_code)]
    fn initialize(&mut self, count: u32) -> io::Result<()> {
        let mut size = self.list.len() * size_of::<usize>();
        // SAFETY: `self.list` is ours, `size` bytes long and aligned for a
        // pointer, borrowed mutably for the call, which writes the empty list
        // into at most that many bytes of it, and its size into `size`, ours.
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                self.list.as_mut_ptr().cast(),
                count,
                0,
                &raw mut size,
            )
        };
        win32(ok)?;
        self.initialized = true;
        Ok(())
    }

    /// `UpdateProcThreadAttribute` of `which`, pointing at the value this
    /// list owns for it.
    #[allow(unsafe_code)]
    fn update(&mut self, which: Attribute) -> io::Result<()> {
        let (attribute, value, size): (u32, *const c_void, usize) = match which {
            Attribute::Handles => (
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                self.handles.as_ptr().cast(),
                size_of_val(&*self.handles),
            ),
            Attribute::Jobs => (
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                self.jobs.as_ptr().cast(),
                size_of_val(&*self.jobs),
            ),
            Attribute::ChildPolicy => (
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                (&raw const *self.policy).cast(),
                size_of::<u32>(),
            ),
        };
        // SAFETY: the list in `self.list` was initialized (`new` calls this
        // only after `initialize`) and is borrowed mutably for the call.
        // `value` points at `size` bytes this list owns on the heap (the
        // handle or job array, or the policy's DWORD), which the call
        // records and the list reads until it is deleted, before they are
        // freed (Drop). The previous-value and return-size pointers may be
        // NULL.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.list.as_mut_ptr().cast(),
                0,
                attribute as usize,
                value,
                size,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        win32(ok)
    }
}

impl Drop for AttributeList<'_> {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.initialized {
            return;
        }
        // SAFETY: the list in `self.list` was initialized and not yet
        // deleted; it is deleted once, here, before its memory and the
        // values it points to are freed (the fields drop after this body).
        unsafe { DeleteProcThreadAttributeList(self.list.as_mut_ptr().cast()) };
    }
}

/// The size in bytes of an attribute list of `count` attributes: a first
/// `InitializeProcThreadAttributeList` with no list, which fails with
/// `ERROR_INSUFFICIENT_BUFFER` and writes the size.
#[allow(unsafe_code)]
fn list_size(count: u32) -> io::Result<usize> {
    let mut size = 0usize;
    // SAFETY: a NULL list asks only for the size, which the call writes into
    // `size`, ours.
    let ok =
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &raw mut size) };
    match win32(ok) {
        Err(error) if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) => Err(error),
        _ if size == 0 => Err(win32_error(ERROR_INSUFFICIENT_BUFFER)),
        _ => Ok(size),
    }
}

/// Whether `handle` can be listed: not NULL, and not a pseudo-handle (the
/// small negative values, such as this process's).
fn listable(handle: BorrowedHandle<'_>) -> bool {
    let value = handle.as_raw_handle().addr();
    value != 0 && isize::try_from(value).is_ok()
}

/// Whether two borrowed handles are the same handle value.
fn same(one: BorrowedHandle<'_>, two: BorrowedHandle<'_>) -> bool {
    one.as_raw_handle() == two.as_raw_handle()
}

/// The flags [`spawn_suspended`] creates every process with: suspended,
/// with the attribute list, the environment as UTF-16, and no console
/// (`DETACHED_PROCESS`, as Chromium starts its sandboxed processes). Its
/// standard handles are the ones passed (`STARTF_USESTDHANDLES`), which need
/// no console.
///
/// Not `CREATE_NO_WINDOW` (the plan's T9): that gives a console program a
/// console of its own, whose host (`conhost.exe`) the new process starts as
/// it initializes, which `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`
/// refuses, so the process dies before `main` with `STATUS_DLL_INIT_FAILED`
/// (`0xC0000142`). On windows-latest (WSB-1b's probe run 47056258328),
/// `CREATE_NO_WINDOW` with the policy failed so on this process's desktop
/// and a desktop of its own, with and without a job; without the policy, or
/// with `DETACHED_PROCESS` instead, each started.
const CREATION_FLAGS: u32 =
    CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS;

/// What [`spawn_suspended`] starts.
#[derive(Debug, Clone, Copy)]
pub struct Spawn<'a> {
    /// The primary token the process runs as, which the caller made
    /// ([`Token::restrict`], or [`Token::duplicate`] as a primary token),
    /// with `TOKEN_QUERY`, `TOKEN_DUPLICATE` and `TOKEN_ASSIGN_PRIMARY`. A
    /// token made from this process's own needs no privilege.
    pub token: &'a Token,
    /// The executable, also the command line's first word: its full path,
    /// so nothing is searched for.
    pub program: &'a Path,
    /// The arguments after it, each quoted as Windows' command-line parser
    /// (and std's `args`) reads it back.
    pub args: &'a [&'a OsStr],
    /// The whole environment, as names and values: nothing of this
    /// process's is added.
    pub environment: &'a [(&'a OsStr, &'a OsStr)],
    /// The process's current directory.
    pub current_dir: &'a Path,
    /// The `lpDesktop` it starts on, `station\desktop`
    /// ([`super::desktop::WindowStation::desktop_path`]).
    pub desktop: &'a OsStr,
    /// Its standard handles, each one the attribute list lists; `None` is
    /// NULL. With all three `None`, none is passed (no
    /// `STARTF_USESTDHANDLES`).
    pub stdin: Option<BorrowedHandle<'a>>,
    pub stdout: Option<BorrowedHandle<'a>>,
    pub stderr: Option<BorrowedHandle<'a>>,
}

/// Starts `spawn` suspended (`CreateProcessAsUserW`, with
/// `CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
/// CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS`) with `attributes`: its
/// main thread waits for [`Child::resume`]. Each handle `attributes` lists is
/// inheritable while the call runs, then set back as it was.
///
/// `ERROR_INVALID_PARAMETER` for a standard handle the list doesn't name, a
/// NUL in an argument or the environment, a quote in the program's path, or
/// an environment name that is empty, holds `=` past its first character,
/// or comes twice (in any case); `ERROR_INVALID_NAME` for a NUL in the
/// program's path, the current directory or the desktop. Otherwise the
/// call's own code.
#[allow(unsafe_code)]
pub fn spawn_suspended(spawn: &Spawn<'_>, attributes: &mut AttributeList<'_>) -> io::Result<Child> {
    let standard = [spawn.stdin, spawn.stdout, spawn.stderr];
    if standard
        .into_iter()
        .flatten()
        .any(|handle| !attributes.lists(handle))
    {
        return Err(invalid_parameter());
    }
    let application = wide(spawn.program.as_os_str())?;
    let mut command_line = command_line(spawn.program.as_os_str(), spawn.args)?;
    let environment = environment_block(spawn.environment)?;
    let current_dir = wide(spawn.current_dir.as_os_str())?;
    let mut desktop = wide(spawn.desktop)?;

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    if standard.iter().any(Option::is_some) {
        let raw = |handle: Option<BorrowedHandle<'_>>| {
            handle.map_or(std::ptr::null_mut(), |handle| handle.as_raw_handle())
        };
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = raw(spawn.stdin);
        startup.StartupInfo.hStdOutput = raw(spawn.stdout);
        startup.StartupInfo.hStdError = raw(spawn.stderr);
    }
    startup.lpAttributeList = attributes.list.as_mut_ptr().cast();
    let inherit = BOOL::from(!attributes.handles.is_empty());

    let marked = Inheritance::mark(&attributes.listed)?;
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every pointer is to memory of ours that lives for the call:
    // `application`, `environment` (a block of NUL-terminated `name=value`
    // strings ending in an empty one) and `current_dir` are NUL-terminated
    // UTF-16, which the call only reads; `command_line` is NUL-terminated
    // UTF-16 borrowed mutably, which the call may change in place;
    // `startup` is a whole STARTUPINFOEXW, as EXTENDED_STARTUPINFO_PRESENT
    // tells the call, whose `lpDesktop` points into `desktop`, whose
    // standard handles are NULL or listed handles open for their borrow, and
    // whose `lpAttributeList` is `attributes`' initialized list, borrowed
    // mutably, every value of which it owns; `info` is ours, which the call
    // writes. The token is open for its borrow; one without the access the
    // call needs fails it. The process and thread security attributes are
    // NULL: default security, and handles that can't be inherited.
    let ok = unsafe {
        CreateProcessAsUserW(
            spawn.token.as_handle().as_raw_handle(),
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            inherit,
            CREATION_FLAGS,
            environment.as_ptr().cast(),
            current_dir.as_ptr(),
            (&raw const startup).cast(),
            &raw mut info,
        )
    };
    let created = win32(ok);
    drop(marked);
    created?;
    // SAFETY: the call succeeded, so `hProcess` is a handle it opened for
    // this call alone, which nothing else owns or closes.
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    // SAFETY: likewise `hThread`, the new process's main thread.
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    Ok(Child {
        process,
        thread,
        id: info.dwProcessId,
    })
}

/// The handles an attribute list lists, made inheritable while a process is
/// created, each set back on drop as it was.
struct Inheritance<'h, 'a> {
    handles: &'h [BorrowedHandle<'a>],
    /// Whether each handle, in order, was inheritable before; as many as
    /// were marked.
    was: Vec<bool>,
}

impl<'h, 'a> Inheritance<'h, 'a> {
    fn mark(handles: &'h [BorrowedHandle<'a>]) -> io::Result<Inheritance<'h, 'a>> {
        let mut marked = Inheritance {
            handles,
            was: Vec::with_capacity(handles.len()),
        };
        for &handle in handles {
            marked.was.push(is_inheritable(handle)?);
            set_inheritable(handle, true)?;
        }
        Ok(marked)
    }
}

impl Drop for Inheritance<'_, '_> {
    fn drop(&mut self) {
        for (&handle, &was) in self.handles.iter().zip(&self.was) {
            let _ = set_inheritable(handle, was);
        }
    }
}

/// A process [`spawn_suspended`] created: its process and main thread
/// handles, owned and closed on drop, which leaves the process running.
#[derive(Debug)]
pub struct Child {
    process: OwnedHandle,
    thread: OwnedHandle,
    id: u32,
}

impl Child {
    /// Its process handle, with every right.
    pub fn process(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }

    /// Its main thread's handle, with every right: suspended until
    /// [`Child::resume`] (for an initial token set on it first, the plan's
    /// mechanism B).
    pub fn thread(&self) -> BorrowedHandle<'_> {
        self.thread.as_handle()
    }

    /// Its process ID.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Resumes its main thread (`ResumeThread`), and returns the thread's
    /// suspend count before: 1 for a thread created suspended and not yet
    /// resumed, which now runs.
    #[allow(unsafe_code)]
    pub fn resume(&self) -> io::Result<u32> {
        // SAFETY: the thread handle is this child's, open while `self`
        // lives; the call reads no memory of ours.
        let previous = unsafe { ResumeThread(self.thread.as_raw_handle()) };
        if previous == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        Ok(previous)
    }

    /// Waits for it to exit (`WaitForSingleObject`), for at most `timeout`
    /// (`None`: for as long as it runs): `true` once it has, `false` if the
    /// time ran out first.
    pub fn wait(&self, timeout: Option<Duration>) -> io::Result<bool> {
        let milliseconds = timeout.map_or(INFINITE, |timeout| {
            u32::try_from(timeout.as_millis()).map_or(INFINITE - 1, |ms| ms.min(INFINITE - 1))
        });
        wait_for(self.process.as_raw_handle(), milliseconds)
    }

    /// Its exit code (`GetExitCodeProcess`), once it has exited; `None`
    /// while it runs. Read only after the process is signalled, so an exit
    /// code of `STILL_ACTIVE` (259) reads as itself.
    #[allow(unsafe_code)]
    pub fn exit_code(&self) -> io::Result<Option<u32>> {
        if !self.wait(Some(Duration::ZERO))? {
            return Ok(None);
        }
        let mut code = 0u32;
        // SAFETY: the process handle is this child's, open while `self`
        // lives; `code` is ours, which the call writes.
        let ok = unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) };
        win32(ok)?;
        Ok(Some(code))
    }

    /// Whether it is in `job`, directly or through a job nested in it
    /// (`IsProcessInJob`): the job list read back.
    #[allow(unsafe_code)]
    pub fn is_in_job(&self, job: BorrowedHandle<'_>) -> io::Result<bool> {
        let mut result: BOOL = 0;
        // SAFETY: both handles are open for the call (the process's while
        // `self` lives, the job's for its borrow; one that isn't a job's
        // fails the call), and `result` is ours, which the call writes.
        let ok = unsafe {
            IsProcessInJob(
                self.process.as_raw_handle(),
                job.as_raw_handle(),
                &raw mut result,
            )
        };
        win32(ok)?;
        Ok(result != 0)
    }

    /// Ends it at once with exit code `code` (`TerminateProcess`): a hung
    /// child's watchdog. Ending one that has already exited fails
    /// (`ERROR_ACCESS_DENIED`) and changes nothing.
    #[allow(unsafe_code)]
    pub fn terminate(&self, code: u32) -> io::Result<()> {
        // SAFETY: the process handle is this child's, open while `self`
        // lives, so the call can only end the process this value created;
        // it reads no memory of ours.
        let ok = unsafe { TerminateProcess(self.process.as_raw_handle(), code) };
        win32(ok)
    }
}

/// `WaitForSingleObject` on `object`, a handle open for the call.
#[allow(unsafe_code)]
fn wait_for(object: HANDLE, milliseconds: u32) -> io::Result<bool> {
    // SAFETY: the callers pass a handle open for the call; the call reads no
    // memory of ours.
    let event = unsafe { WaitForSingleObject(object, milliseconds) };
    match event {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        // WAIT_ABANDONED is a mutex's, which a process isn't.
        other => Err(io::Error::other(format!("wait ended with {other:#x}"))),
    }
}

/// Whether `handle` is inheritable (`GetHandleInformation`).
#[allow(unsafe_code)]
fn is_inheritable(handle: BorrowedHandle<'_>) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: the handle is open for its borrow, and `flags` is ours, which
    // the call writes.
    let ok = unsafe { GetHandleInformation(handle.as_raw_handle(), &raw mut flags) };
    win32(ok)?;
    Ok(flags & HANDLE_FLAG_INHERIT != 0)
}

/// Makes `handle` inheritable, or not (`SetHandleInformation`,
/// `HANDLE_FLAG_INHERIT`): a process created with `bInheritHandles` gets an
/// inheritable handle, unless a handle list leaves it out.
#[allow(unsafe_code)]
pub fn set_inheritable(handle: BorrowedHandle<'_>, inherit: bool) -> io::Result<()> {
    let flags = if inherit { HANDLE_FLAG_INHERIT } else { 0 };
    // SAFETY: the handle is open for its borrow; the call changes only its
    // inheritance flag and reads no memory of ours.
    let ok = unsafe { SetHandleInformation(handle.as_raw_handle(), HANDLE_FLAG_INHERIT, flags) };
    win32(ok)
}

/// The handle `value` names in this process, as a handle of its own
/// (`DuplicateHandle`, same access, not inheritable): how a relaunched child
/// takes a handle its broker listed, whose value it was told. The value
/// stays open as it was; it is never closed here, since this process may
/// own it otherwise.
///
/// `ERROR_INVALID_HANDLE` for a value no handle of this process has (one the
/// broker didn't list), and, without a call, for NULL, a value that isn't a
/// multiple of 4 (Windows ignores the low two bits, so it would alias
/// another) or past 32 bits, which includes the pseudo-handles.
#[allow(unsafe_code)]
pub fn duplicate_inherited(value: usize) -> io::Result<OwnedHandle> {
    if value == 0 || !value.is_multiple_of(4) || value > u32::MAX as usize {
        return Err(win32_error(ERROR_INVALID_HANDLE));
    }
    let source: HANDLE = std::ptr::without_provenance_mut(value);
    let process = current_process();
    let mut duplicate: HANDLE = std::ptr::null_mut();
    // SAFETY: both process handles are this process's pseudo-handle; the
    // source is a handle value the kernel checks (a value that names no
    // handle fails the call, and one that names any is only duplicated,
    // never closed: no DUPLICATE_CLOSE_SOURCE); `duplicate` is ours, which
    // the call writes.
    let ok = unsafe {
        DuplicateHandle(
            process,
            source,
            process,
            &raw mut duplicate,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    win32(ok)?;
    // SAFETY: the call succeeded, so `duplicate` is a new handle it made for
    // this call alone, which nothing else owns or closes.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

/// The volume a file is on, as [`volume_information`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// Its serial number.
    pub serial: u32,
    /// The longest file name component it takes, in UTF-16 units.
    pub max_component: u32,
    /// Its file system's flags (`FILE_*`, such as `FILE_PERSISTENT_ACLS`).
    pub flags: u32,
    /// Its file system's name, such as `NTFS`, `ReFS`, `FAT32` or `exFAT`.
    pub file_system: OsString,
}

impl Volume {
    /// Whether it keeps ACLs (`FILE_PERSISTENT_ACLS`): the restricted token
    /// protects nothing on a volume that doesn't, such as FAT and exFAT
    /// (design 0010, "Its limits").
    pub fn persistent_acls(&self) -> bool {
        self.flags & FILE_PERSISTENT_ACLS != 0
    }
}

/// The volume the file or directory `file` is open on
/// (`GetVolumeInformationByHandleW`), from its handle.
#[allow(unsafe_code)]
pub fn volume_information(file: BorrowedHandle<'_>) -> io::Result<Volume> {
    let mut serial = 0u32;
    let mut max_component = 0u32;
    let mut flags = 0u32;
    let mut name = [0u16; MAX_PATH as usize + 1];
    // SAFETY: `serial`, `max_component`, `flags` and `name` are ours,
    // borrowed mutably for the call, which writes at most `name.len()`
    // UTF-16 units into `name`, the file system's NUL-terminated name; the
    // volume name buffer is NULL with length 0, so not asked for. The handle
    // is open for its borrow, and one that isn't a file's fails the call.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            &raw mut serial,
            &raw mut max_component,
            &raw mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    win32(ok)?;
    let end = name
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(name.len());
    Ok(Volume {
        serial,
        max_component,
        flags,
        file_system: OsString::from_wide(&name[..end]),
    })
}

/// What [`file_type`] says a handle is open on (`GetFileType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// `FILE_TYPE_DISK`: a file or directory on a disk volume, or a disk
    /// volume or device itself.
    Disk,
    /// `FILE_TYPE_CHAR`: a character device, such as a console or `NUL`.
    Char,
    /// `FILE_TYPE_PIPE`: a pipe, or a socket.
    Pipe,
    /// `FILE_TYPE_UNKNOWN` (0), or a value this enum doesn't name: any
    /// other device.
    Other(u32),
}

/// What the handle `file` is open on (`GetFileType`), from the device type
/// the I/O manager keeps for it, whatever access the handle has: the
/// relaunched child's handle check (design 0010's 2026-12-03 amendment,
/// "For WSB-4") counts a [`FileType::Disk`] handle as a disk file or
/// directory. The call answers `FILE_TYPE_UNKNOWN` both for an unknown
/// device and for a failure, so the thread's last error is cleared first
/// (`SetLastError`) and read after: 0 is an unknown device, anything else
/// the failure's code.
///
/// A synchronous file's pending I/O can hold the call: ask from a thread
/// that can be left waiting.
#[allow(unsafe_code)]
pub fn file_type(file: BorrowedHandle<'_>) -> io::Result<FileType> {
    use windows_sys::Win32::Foundation::SetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE, FILE_TYPE_UNKNOWN, GetFileType,
    };
    // SAFETY: SetLastError takes a code by value and only sets the calling
    // thread's last error.
    unsafe { SetLastError(0) };
    // SAFETY: the handle is open for its borrow; the call reads no memory of
    // ours.
    let kind = unsafe { GetFileType(file.as_raw_handle()) };
    match kind {
        FILE_TYPE_DISK => Ok(FileType::Disk),
        FILE_TYPE_CHAR => Ok(FileType::Char),
        FILE_TYPE_PIPE => Ok(FileType::Pipe),
        FILE_TYPE_UNKNOWN => {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                None | Some(0) => Ok(FileType::Other(FILE_TYPE_UNKNOWN)),
                Some(_) => Err(error),
            }
        }
        other => Ok(FileType::Other(other)),
    }
}

/// The command line `program` then `args` make, NUL-terminated, as
/// `CommandLineToArgvW` and std's `args` read it back: the program's path in
/// quotes (a path has no quote, and the first word's quotes take no
/// escapes), then each argument, quoted when it is empty or holds a space,
/// a tab, a newline or a quote, with the backslashes before each quote (and
/// before the closing one) doubled and each quote escaped.
fn command_line(program: &OsStr, args: &[&OsStr]) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let mut line = vec![QUOTE];
    for unit in program.encode_wide() {
        if unit == 0 || unit == QUOTE {
            return Err(invalid_parameter());
        }
        line.push(unit);
    }
    line.push(QUOTE);
    for arg in args {
        line.push(u16::from(b' '));
        let units: Vec<u16> = arg.encode_wide().collect();
        if units.contains(&0) {
            return Err(invalid_parameter());
        }
        let quoted = units.is_empty()
            || units
                .iter()
                .any(|&unit| matches!(unit, 0x20 | 0x09 | 0x0A | 0x0B | QUOTE));
        if !quoted {
            line.extend_from_slice(&units);
            continue;
        }
        line.push(QUOTE);
        let mut backslashes = 0usize;
        for unit in units {
            if unit == BACKSLASH {
                backslashes += 1;
            } else {
                if unit == QUOTE {
                    line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
                }
                backslashes = 0;
            }
            line.push(unit);
        }
        line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
        line.push(QUOTE);
    }
    line.push(0);
    Ok(line)
}

/// An environment block for `CREATE_UNICODE_ENVIRONMENT`: each `name=value`
/// NUL-terminated, sorted by name without regard to ASCII case (as Windows
/// keeps its own), then an empty string; two NULs for no variable.
/// `ERROR_INVALID_PARAMETER` for a NUL anywhere, a name that is empty or
/// holds `=` past its first character (`=C:` is a drive's directory), or a
/// name given twice in any case.
fn environment_block(variables: &[(&OsStr, &OsStr)]) -> io::Result<Vec<u16>> {
    const EQUALS: u16 = b'=' as u16;
    let upper = |unit: u16| {
        if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
            unit - 32
        } else {
            unit
        }
    };
    let mut entries = Vec::with_capacity(variables.len());
    for (name, value) in variables {
        let name: Vec<u16> = name.encode_wide().collect();
        let value: Vec<u16> = value.encode_wide().collect();
        if name.is_empty()
            || name.contains(&0)
            || name.iter().skip(1).any(|&unit| unit == EQUALS)
            || value.contains(&0)
        {
            return Err(invalid_parameter());
        }
        let key: Vec<u16> = name.iter().copied().map(upper).collect();
        entries.push((key, name, value));
    }
    entries.sort_by(|one, two| one.0.cmp(&two.0));
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(invalid_parameter());
    }
    let mut block = Vec::new();
    for (_, name, value) in entries {
        block.extend_from_slice(&name);
        block.push(EQUALS);
        block.extend_from_slice(&value);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// Whether process `id` opens for `access` (`OpenProcess`, no inheritable
/// handle): a probe of what a sandboxed child can reach (the plan's K3:
/// its broker's process for `PROCESS_VM_READ` or `PROCESS_DUP_HANDLE`,
/// refused). It only asks: the handle is closed at once.
#[cfg(feature = "test-sandbox")]
#[allow(unsafe_code)]
pub fn open_process(id: u32, access: u32) -> io::Result<()> {
    use super::last_error_unless_null;
    use windows_sys::Win32::System::Threading::OpenProcess;
    // SAFETY: OpenProcess takes integers and reads no memory of ours.
    let process = unsafe { OpenProcess(access, 0, id) };
    let process = last_error_unless_null(process)?;
    // SAFETY: the call succeeded, so `process` is a handle it opened for this
    // call alone, owned here and closed at once.
    drop(unsafe { OwnedHandle::from_raw_handle(process) });
    Ok(())
}

/// Whether the module `name` (such as `user32.dll`) is loaded in this
/// process (`GetModuleHandleW`): the plan's W3. The module handle isn't
/// counted, and isn't kept.
#[cfg(feature = "test-sandbox")]
#[allow(unsafe_code)]
pub fn module_loaded(name: &OsStr) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::ERROR_MOD_NOT_FOUND;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    let name = wide(name)?;
    // SAFETY: `name` is NUL-terminated UTF-16 that lives for the call, which
    // only reads it.
    let module = unsafe { GetModuleHandleW(name.as_ptr()) };
    if !module.is_null() {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_MOD_NOT_FOUND as i32) {
        Ok(false)
    } else {
        Err(error)
    }
}

/// The first instance of the named pipe `name` (`\\.\pipe\...`), with
/// default security (`CreateNamedPipeW` with no security attributes: the
/// creator's default DACL), duplex, bytes, blocking, one instance, no remote
/// client: what a sandboxed child's connection to the user's pipes is
/// probed with (the plan's K6). A pipe of that name that exists fails the
/// call (`FILE_FLAG_FIRST_PIPE_INSTANCE`).
#[cfg(feature = "test-sandbox")]
#[allow(unsafe_code)]
pub fn create_named_pipe(name: &OsStr) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    let name = wide(name)?;
    // SAFETY: `name` is NUL-terminated UTF-16 that lives for the call, which
    // only reads it; the security attributes are NULL: default security, and
    // a handle that can't be inherited.
    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            std::ptr::null(),
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so `pipe` is a handle it made for this call
    // alone, which nothing else owns or closes.
    Ok(unsafe { OwnedHandle::from_raw_handle(pipe) })
}

/// Test only: starts `program` with `args` under another account's primary
/// token, `token` ([`super::token::logon_interactive`]'s), through the
/// Secondary Logon service (`CreateProcessWithTokenW`, which needs
/// `SeImpersonatePrivilege`): its profile loaded (`LOGON_WITH_PROFILE`), the
/// whole environment `environment`, in `current_dir`, with no console
/// window (`CREATE_NO_WINDOW`) and no standard handles, running. What the
/// confinement tests run as a filtered administrator and as a standard
/// user (#619).
///
/// The caller must first grant the account this process's window station
/// and desktop: `CreateProcessWithTokenW` makes no DACL grants of its own,
/// and a process the account can't attach to a desktop fails to start.
/// The logon test does it through its `grant_desktop`.
#[cfg(feature = "test-sandbox")]
#[allow(unsafe_code)]
pub fn spawn_with_token(
    token: &Token,
    program: &Path,
    args: &[&OsStr],
    environment: &[(&OsStr, &OsStr)],
    current_dir: &Path,
) -> io::Result<Child> {
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CreateProcessWithTokenW, LOGON_WITH_PROFILE, STARTUPINFOW,
    };
    let application = wide(program.as_os_str())?;
    let mut command_line = command_line(program.as_os_str(), args)?;
    let environment = environment_block(environment)?;
    let current_dir = wide(current_dir.as_os_str())?;
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..STARTUPINFOW::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: every pointer is to memory of ours that lives for the call:
    // `application`, `environment` (a block of NUL-terminated `name=value`
    // strings ending in an empty one) and `current_dir` are NUL-terminated
    // UTF-16, which the call only reads; `command_line` is NUL-terminated
    // UTF-16 borrowed mutably, which the call may change in place;
    // `startup` is a whole STARTUPINFOW with no handles and no desktop
    // named; `info` is ours, which the call writes. The token is open for
    // its borrow; one without the access the call needs fails it.
    let ok = unsafe {
        CreateProcessWithTokenW(
            token.as_handle().as_raw_handle(),
            LOGON_WITH_PROFILE,
            application.as_ptr(),
            command_line.as_mut_ptr(),
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            environment.as_ptr().cast(),
            current_dir.as_ptr(),
            &raw const startup,
            &raw mut info,
        )
    };
    win32(ok)?;
    // SAFETY: the call succeeded, so `hProcess` is a handle it opened for
    // this call alone, which nothing else owns or closes.
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    // SAFETY: likewise `hThread`, the new process's main thread.
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    Ok(Child {
        process,
        thread,
        id: info.dwProcessId,
    })
}

/// One handle a process holds, as [`handle_table`] reads it from the
/// process's handle snapshot (`PROCESS_HANDLE_TABLE_ENTRY_INFO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleEntry {
    /// Its value in that process (`HandleValue`).
    pub value: usize,
    /// The access it grants (`GrantedAccess`).
    pub granted_access: u32,
    /// Its object's type, as an index that is the same for every object of
    /// a type until the machine restarts (`ObjectTypeIndex`); [`object_type`]
    /// names it.
    pub object_type_index: u32,
    /// Its attributes (`HandleAttributes`): [`OBJ_INHERIT`], and
    /// `OBJ_PROTECT_CLOSE` (1).
    pub attributes: u32,
}

/// [`HandleEntry::attributes`]' `OBJ_INHERIT`: the handle is inheritable.
pub const OBJ_INHERIT: u32 = 0x2;

/// `PROCESS_HANDLE_SNAPSHOT_INFORMATION`'s header (System Informer's phnt,
/// `ntpsapi.h`; windows-sys has neither structure): the handle count, then a
/// reserved word, each pointer-sized, then that many [`SnapshotEntry`]s. A
/// layout mirror, read through `offset_of!` from the bytes the call wrote.
#[repr(C)]
struct SnapshotHeader {
    number_of_handles: usize,
    reserved: usize,
}

/// `PROCESS_HANDLE_TABLE_ENTRY_INFO` (phnt): one handle of the snapshot. A
/// layout mirror, as [`SnapshotHeader`] is.
#[repr(C)]
struct SnapshotEntry {
    handle_value: usize,
    handle_count: usize,
    pointer_count: usize,
    granted_access: u32,
    object_type_index: u32,
    handle_attributes: u32,
    reserved: u32,
}

// The mirrors' layout, field by field: pointer-sized words, then ULONGs.
const _: () = {
    use std::mem::offset_of;
    let word = size_of::<usize>();
    assert!(offset_of!(SnapshotHeader, number_of_handles) == 0);
    assert!(offset_of!(SnapshotHeader, reserved) == word);
    assert!(size_of::<SnapshotHeader>() == 2 * word);
    assert!(offset_of!(SnapshotEntry, handle_value) == 0);
    assert!(offset_of!(SnapshotEntry, handle_count) == word);
    assert!(offset_of!(SnapshotEntry, pointer_count) == 2 * word);
    assert!(offset_of!(SnapshotEntry, granted_access) == 3 * word);
    assert!(offset_of!(SnapshotEntry, object_type_index) == 3 * word + 4);
    assert!(offset_of!(SnapshotEntry, handle_attributes) == 3 * word + 8);
    assert!(offset_of!(SnapshotEntry, reserved) == 3 * word + 12);
    assert!(size_of::<SnapshotEntry>() == 3 * word + 16);
};

/// The handles open in `process`, with each one's access, type and
/// attributes (`NtQueryInformationProcess`, `ProcessHandleInformation`,
/// Windows 8 and later), which needs `PROCESS_QUERY_INFORMATION` (this
/// process's pseudo-handle and a child's process handle have it): the
/// plan's H6 and WSB-4's handle check. In this process,
/// [`duplicate_inherited`] makes a value a handle to ask [`object_type`]
/// and [`object_name`] about. `ERROR_INVALID_DATA` for a snapshot whose
/// count runs past the bytes the call returned.
pub fn handle_table(process: BorrowedHandle<'_>) -> io::Result<Vec<HandleEntry>> {
    let mut words = vec![0usize; 4096];
    // The table may grow between a short call and the next, so a few tries.
    for _ in 0..8 {
        match snapshot_into(process, &mut words)? {
            Ok(returned) => {
                let bytes: Vec<u8> = words
                    .iter()
                    .flat_map(|word| word.to_ne_bytes())
                    .take(returned)
                    .collect();
                return parse_snapshot(&bytes);
            }
            Err(needed) => {
                let more = (needed as usize)
                    .div_ceil(size_of::<usize>())
                    .max(words.len() * 2)
                    + 512;
                words = vec![0usize; more];
            }
        }
    }
    Err(win32_error(ERROR_INSUFFICIENT_BUFFER))
}

/// The handles open in this process, as [`handle_table`] reads them, from
/// this process's own pseudo-handle: what a relaunched child checks at its
/// revert point (the plan's H6), with no handle of its own to borrow.
#[allow(unsafe_code)]
pub fn own_handle_table() -> io::Result<Vec<HandleEntry>> {
    // SAFETY: the pseudo-handle is valid for the process's whole life, is
    // never closed, and outlives this borrow, which ends with the call.
    let own = unsafe { BorrowedHandle::borrow_raw(current_process()) };
    handle_table(own)
}

/// One `NtQueryInformationProcess(ProcessHandleInformation)` into `words`:
/// `Ok(Ok(bytes))` for the bytes it wrote, `Ok(Err(bytes))` when `words`
/// was short and the call asked for `bytes`.
#[allow(unsafe_code)]
fn snapshot_into(
    process: BorrowedHandle<'_>,
    words: &mut [usize],
) -> io::Result<Result<usize, u32>> {
    use windows_sys::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessHandleInformation,
    };
    use windows_sys::Win32::Foundation::{
        STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INFO_LENGTH_MISMATCH,
    };
    let bytes = u32::try_from(size_of_val(words)).map_err(|_| invalid_parameter())?;
    let mut returned = 0u32;
    // SAFETY: `words` is ours, `bytes` bytes long and aligned for a pointer,
    // as the snapshot's pointer-sized fields need, borrowed mutably for the
    // call, which writes at most that many bytes into it; `returned` is
    // ours, which the call writes. The process handle is open for its
    // borrow; one without PROCESS_QUERY_INFORMATION fails the call.
    let status = unsafe {
        NtQueryInformationProcess(
            process.as_raw_handle(),
            ProcessHandleInformation,
            words.as_mut_ptr().cast(),
            bytes,
            &raw mut returned,
        )
    };
    match status {
        STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW => {
            Ok(Err(returned))
        }
        failure if failure < 0 => Err(nt_error(failure)),
        _ => Ok(Ok((returned as usize).min(size_of_val(words)))),
    }
}

/// The handles a snapshot's bytes hold: the header's count of entries, each
/// read field by field at the mirrors' offsets. `ERROR_INVALID_DATA` for
/// bytes too short for the header, or for the count's entries.
fn parse_snapshot(bytes: &[u8]) -> io::Result<Vec<HandleEntry>> {
    use std::mem::offset_of;
    use windows_sys::Win32::Foundation::ERROR_INVALID_DATA;
    let invalid = || win32_error(ERROR_INVALID_DATA);
    let word = |at: usize| {
        bytes
            .get(at..at.checked_add(size_of::<usize>())?)
            .and_then(|field| field.try_into().ok())
            .map(usize::from_ne_bytes)
    };
    let dword = |at: usize| {
        bytes
            .get(at..at.checked_add(size_of::<u32>())?)
            .and_then(|field| field.try_into().ok())
            .map(u32::from_ne_bytes)
    };
    let count = word(offset_of!(SnapshotHeader, number_of_handles)).ok_or_else(invalid)?;
    let end = count
        .checked_mul(size_of::<SnapshotEntry>())
        .and_then(|entries| entries.checked_add(size_of::<SnapshotHeader>()))
        .ok_or_else(invalid)?;
    if end > bytes.len() {
        return Err(invalid());
    }
    (0..count)
        .map(|index| {
            let at = size_of::<SnapshotHeader>() + index * size_of::<SnapshotEntry>();
            Some(HandleEntry {
                value: word(at + offset_of!(SnapshotEntry, handle_value))?,
                granted_access: dword(at + offset_of!(SnapshotEntry, granted_access))?,
                object_type_index: dword(at + offset_of!(SnapshotEntry, object_type_index))?,
                attributes: dword(at + offset_of!(SnapshotEntry, handle_attributes))?,
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)
}

/// UTF-16 units of text an [`ObjectInfo`] has room for: more than a
/// `UNICODE_STRING` can hold (65,534 bytes), so no name is cut short.
const OBJECT_TEXT_UNITS: usize = 32_768;

/// What `NtQueryObject` fills: a structure whose first field is a
/// `UNICODE_STRING`, then the text it points to, inside the same buffer.
#[repr(C)]
struct ObjectInfo<T> {
    head: T,
    text: [u16; OBJECT_TEXT_UNITS],
}

/// A class of `NtQueryObject` whose structure starts with a
/// `UNICODE_STRING`.
trait ObjectClass: Default {
    const CLASS: windows_sys::Wdk::Foundation::OBJECT_INFORMATION_CLASS;
    fn string(&self) -> windows_sys::Win32::Foundation::UNICODE_STRING;
}

/// `ObjectNameInformation` (ntifs.h; windows-sys has its structure but not
/// the class): the object's name.
impl ObjectClass for windows_sys::Wdk::Foundation::OBJECT_NAME_INFORMATION {
    const CLASS: windows_sys::Wdk::Foundation::OBJECT_INFORMATION_CLASS = 1;
    fn string(&self) -> windows_sys::Win32::Foundation::UNICODE_STRING {
        self.Name
    }
}

/// `PUBLIC_OBJECT_TYPE_INFORMATION` (winternl.h): the type's name, then
/// 22 reserved ULONGs, the size of the whole `OBJECT_TYPE_INFORMATION` the
/// call writes. windows-sys keeps it in `Win32_System_WindowsProgramming`,
/// which this crate doesn't enable.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct TypeInformation {
    name: windows_sys::Win32::Foundation::UNICODE_STRING,
    reserved: [u32; 22],
}

/// `ObjectTypeInformation`: the object's type.
impl ObjectClass for TypeInformation {
    const CLASS: windows_sys::Wdk::Foundation::OBJECT_INFORMATION_CLASS =
        windows_sys::Wdk::Foundation::ObjectTypeInformation;
    fn string(&self) -> windows_sys::Win32::Foundation::UNICODE_STRING {
        self.name
    }
}

/// The type of the object `handle` is open on (`NtQueryObject`,
/// `ObjectTypeInformation`), such as `File`, `Key`, `Event` or `Desktop`:
/// the plan's H6.
pub fn object_type(handle: BorrowedHandle<'_>) -> io::Result<OsString> {
    query_object::<TypeInformation>(handle)
}

/// The name of the object `handle` is open on (`NtQueryObject`,
/// `ObjectNameInformation`): a file's as its device spells it
/// (`\Device\HarddiskVolume3\...`); empty for an unnamed object.
///
/// For a file opened for synchronous I/O, the call waits on the file's own
/// lock, so it doesn't return while another thread's synchronous read or
/// write on that file (such as a blocking read of a pipe) is pending: ask
/// only about a disk file, or from a thread that can be left waiting.
pub fn object_name(handle: BorrowedHandle<'_>) -> io::Result<OsString> {
    query_object::<windows_sys::Wdk::Foundation::OBJECT_NAME_INFORMATION>(handle)
}

/// One `NtQueryObject` of class `T` into a buffer of ours, and the text its
/// string points to, read from that buffer.
#[allow(unsafe_code)]
fn query_object<T: ObjectClass>(handle: BorrowedHandle<'_>) -> io::Result<OsString> {
    use windows_sys::Wdk::Foundation::NtQueryObject;
    let mut info = Box::new(ObjectInfo {
        head: T::default(),
        text: [0u16; OBJECT_TEXT_UNITS],
    });
    let size = u32::try_from(size_of::<ObjectInfo<T>>()).map_err(|_| invalid_parameter())?;
    let mut returned = 0u32;
    // SAFETY: `info` is ours, a whole ObjectInfo<T> of `size` bytes on the
    // heap, aligned for T, borrowed mutably for the call, which writes at
    // most that many: T, whose string it points at text it places inside the
    // same buffer; `returned` is ours, which the call writes. The handle is
    // open for its borrow.
    let status = unsafe {
        NtQueryObject(
            handle.as_raw_handle(),
            T::CLASS,
            (&raw mut *info).cast(),
            size,
            &raw mut returned,
        )
    };
    if status < 0 {
        return Err(nt_error(status));
    }
    text_in(&info)
}

/// The text `info`'s string points to, read from `info.text` itself:
/// `ERROR_INVALID_DATA` if it points anywhere else.
fn text_in<T: ObjectClass>(info: &ObjectInfo<T>) -> io::Result<OsString> {
    use windows_sys::Win32::Foundation::ERROR_INVALID_DATA;
    let invalid = || win32_error(ERROR_INVALID_DATA);
    let string = info.head.string();
    let units = usize::from(string.Length) / 2;
    if units == 0 {
        return Ok(OsString::new());
    }
    let offset = string
        .Buffer
        .addr()
        .checked_sub((&raw const info.text).addr())
        .ok_or_else(invalid)?;
    if !offset.is_multiple_of(2) {
        return Err(invalid());
    }
    let first = offset / 2;
    let text = first
        .checked_add(units)
        .and_then(|end| info.text.get(first..end))
        .ok_or_else(invalid)?;
    Ok(OsString::from_wide(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::desktop::tests::{base_station_name, station_and_desktop};
    use crate::sandbox::desktop::{process_window_station_name, thread_desktop_name};
    use crate::windows::{Job, Limits, file_id, limit};
    use std::io::{Read, Write};
    use std::os::windows::io::AsHandle;
    use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;

    /// Set in a child this test binary starts as itself: what [`child`] does.
    const CHILD: &str = "FC_SYS_SANDBOX_CHILD";
    /// [`child`]'s full name, which the child runs alone.
    const CHILD_TEST: &str = "sandbox::process::tests::child";
    /// The exit code of a child that reported.
    const REPORTED: u32 = 42;
    /// Arguments the report child echoes, which quoting must carry whole.
    /// libtest reads each as one more name filter, which `--exact` matches
    /// to no test.
    const ECHOED: [&str; 6] = [
        "with space",
        "",
        "quote\"inside",
        "trailing\\",
        "back\\\"slash quote",
        "tab\tand\\\\ two",
    ];

    /// This process's token as a primary token, for `CreateProcessAsUserW`
    /// (WSB-1a's [`Token::process`], then [`Token::duplicate`]).
    fn primary_token() -> Token {
        use crate::sandbox::token::{Duplicate, access};
        Token::process()
            .unwrap()
            .duplicate(
                Duplicate::Primary,
                access::QUERY | access::DUPLICATE | access::ASSIGN_PRIMARY,
            )
            .unwrap()
    }

    /// A job that ends its processes when its handle closes: the broker's J.
    fn kill_on_close_job() -> Job {
        let job = Job::new().unwrap();
        job.set_limits(Limits {
            flags: limit::KILL_ON_JOB_CLOSE,
            active_processes: 0,
            job_memory: 0,
        })
        .unwrap();
        job
    }

    /// The child's environment: `SystemRoot` (which Winsock and the loader
    /// read), the mode, and `more`.
    fn child_environment(mode: &str, more: &[(&str, String)]) -> Vec<(OsString, OsString)> {
        let mut variables = vec![
            (
                OsString::from("SystemRoot"),
                std::env::var_os("SystemRoot").unwrap(),
            ),
            (OsString::from(CHILD), OsString::from(mode)),
        ];
        for (name, value) in more {
            variables.push((OsString::from(name), OsString::from(value)));
        }
        variables
    }

    /// Starts this test binary, suspended, to run [`child`] alone.
    fn spawn_child(
        token: &Token,
        variables: &[(OsString, OsString)],
        current_dir: &Path,
        desktop: &OsStr,
        output: Option<BorrowedHandle<'_>>,
        attributes: &mut AttributeList<'_>,
    ) -> io::Result<Child> {
        let program = std::env::current_exe().unwrap();
        let mut args: Vec<&OsStr> = [CHILD_TEST, "--exact", "--nocapture", "--test-threads=1"]
            .into_iter()
            .map(OsStr::new)
            .collect();
        args.extend(ECHOED.iter().map(OsStr::new));
        let environment: Vec<(&OsStr, &OsStr)> = variables
            .iter()
            .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
            .collect();
        spawn_suspended(
            &Spawn {
                token,
                program: &program,
                args: &args,
                environment: &environment,
                current_dir,
                desktop,
                stdin: None,
                stdout: output,
                stderr: output,
            },
            attributes,
        )
    }

    /// Not a test by itself: the body of the children the other tests start
    /// as this same binary, with [`CHILD`] set. Without it, it does nothing.
    #[test]
    fn child() {
        let Some(mode) = std::env::var_os(CHILD) else {
            return;
        };
        let code = match mode.to_str() {
            Some("report") => child_report(),
            Some("hang") => loop {
                std::thread::sleep(Duration::from_secs(3600));
            },
            _ => 2,
        };
        std::process::exit(code);
    }

    /// What a report child holds, one `CHILD` line each: the listed file
    /// (adopted, the same file as its path names, and written through), the
    /// unlisted handle (`absent`: no such handle; `other`: the value names
    /// something else here; `present`: it names that file), its window
    /// station and desktop, and its arguments.
    fn child_report() -> i32 {
        let value = |name: &str| -> usize { std::env::var(name).unwrap().parse().unwrap() };
        let identity = |name: &str| {
            let file = std::fs::File::open(std::env::var_os(name).unwrap()).unwrap();
            file_id(file.as_handle()).unwrap()
        };
        let mut out = std::io::stdout().lock();

        let listed = match duplicate_inherited(value("FC_SYS_LISTED")) {
            Ok(handle) => {
                let file = std::fs::File::from(handle);
                let same = file_id(file.as_handle()).ok() == Some(identity("FC_SYS_LISTED_PATH"));
                let written = (&file).write_all(b"child\n").is_ok();
                format!("{} {}", if same { "same" } else { "other" }, written)
            }
            Err(error) => format!("absent {}", error.raw_os_error().unwrap_or(0)),
        };
        writeln!(out, "CHILD listed {listed}").unwrap();

        let unlisted = match duplicate_inherited(value("FC_SYS_UNLISTED")) {
            Err(error) => format!("absent {}", error.raw_os_error().unwrap_or(0)),
            Ok(handle)
                if file_id(handle.as_handle()).ok() == Some(identity("FC_SYS_UNLISTED_PATH")) =>
            {
                "present".to_owned()
            }
            Ok(_) => "other".to_owned(),
        };
        writeln!(out, "CHILD unlisted {unlisted}").unwrap();

        let name = |name: io::Result<OsString>| match name {
            Ok(name) => name.to_string_lossy().into_owned(),
            Err(error) => format!("error {error}"),
        };
        writeln!(out, "CHILD station {}", name(process_window_station_name())).unwrap();
        writeln!(out, "CHILD desktop {}", name(thread_desktop_name())).unwrap();
        let args: Vec<String> = std::env::args().skip(5).collect();
        writeln!(out, "CHILD args {args:?}").unwrap();
        out.flush().unwrap();
        REPORTED as i32
    }

    /// What follows `CHILD <key> ` on its line in `output`: anywhere in the
    /// line, since libtest starts the line with the test's name.
    fn reported<'o>(output: &'o str, key: &str) -> &'o str {
        let prefix = format!("CHILD {key} ");
        output
            .lines()
            .find_map(|line| line.find(&prefix).map(|at| &line[at + prefix.len()..]))
            .unwrap_or_else(|| panic!("no {key} line in:\n{output}"))
    }

    #[test]
    fn a_child_holds_only_its_listed_handles_on_its_desktop_in_its_job() {
        let dir = std::env::temp_dir().join(format!("fc-sys-sandbox-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (listed_path, unlisted_path) = (dir.join("listed"), dir.join("unlisted"));
        let listed = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&listed_path)
            .unwrap();
        let unlisted = std::fs::File::create(&unlisted_path).unwrap();
        let (station, desktop, desktop_path) = station_and_desktop("child");
        let job = kill_on_close_job();
        let token = primary_token();
        let (mut reader, writer) = std::io::pipe().unwrap();
        let variables = child_environment(
            "report",
            &[
                ("FC_SYS_LISTED", listed.as_raw_handle().addr().to_string()),
                ("FC_SYS_LISTED_PATH", listed_path.display().to_string()),
                (
                    "FC_SYS_UNLISTED",
                    unlisted.as_raw_handle().addr().to_string(),
                ),
                ("FC_SYS_UNLISTED_PATH", unlisted_path.display().to_string()),
            ],
        );

        let child = {
            let mut attributes = AttributeList::new(
                &[writer.as_handle(), listed.as_handle()],
                &[job.as_handle()],
                ChildProcesses::Restricted,
            )
            .unwrap();
            // Inheritable but not listed: only the handle list keeps it in.
            set_inheritable(unlisted.as_handle(), true).unwrap();
            let child = spawn_child(
                &token,
                &variables,
                &dir,
                &desktop_path,
                Some(writer.as_handle()),
                &mut attributes,
            );
            set_inheritable(unlisted.as_handle(), false).unwrap();
            // The listed handles are set back as they were: not inheritable.
            assert!(!is_inheritable(writer.as_handle()).unwrap());
            assert!(!is_inheritable(listed.as_handle()).unwrap());
            child.unwrap()
        };
        drop(writer);
        assert!(child.id() != 0);
        // In the job given, from its creation: before it runs.
        assert!(child.is_in_job(job.as_handle()).unwrap());
        assert_eq!(child.exit_code().unwrap(), None);
        assert_eq!(child.resume().unwrap(), 1);

        let read = std::thread::spawn(move || {
            let mut output = String::new();
            reader.read_to_string(&mut output).map(|_| output)
        });
        if !child.wait(Some(Duration::from_secs(60))).unwrap() {
            child.terminate(1).unwrap();
            panic!("the child didn't exit within 60 s");
        }
        let output = read.join().unwrap().unwrap();
        writeln!(std::io::stderr(), "the child's output:\n{output}").unwrap();
        assert_eq!(child.exit_code().unwrap(), Some(REPORTED), "{output}");

        assert_eq!(reported(&output, "listed"), "same true");
        let unlisted_seen = reported(&output, "unlisted");
        // The property: the unlisted value doesn't name that file in the
        // child. `absent 6` (ERROR_INVALID_HANDLE): no such handle.
        // `absent 50` (ERROR_NOT_SUPPORTED): the value names an object of the
        // child's own that can't be duplicated (seen on main's run
        // 47095338956), which an inherited file never is. `other`: a handle
        // of the child's own took the same value, which still isn't that
        // file. Any other refusal (resources, quota) proves nothing, and
        // fails, as `present` does.
        assert!(
            matches!(unlisted_seen, "absent 6" | "absent 50" | "other"),
            "the unlisted handle: {unlisted_seen}"
        );
        assert_eq!(
            reported(&output, "station"),
            station.name().unwrap().to_string_lossy()
        );
        assert_eq!(
            reported(&output, "desktop"),
            desktop.name().unwrap().to_string_lossy()
        );
        assert_eq!(reported(&output, "args"), format!("{ECHOED:?}"));
        assert_eq!(std::fs::read(&listed_path).unwrap(), b"child\n");

        drop((listed, unlisted, desktop, station));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_child_that_hangs_is_ended_and_its_code_read_back() {
        let job = kill_on_close_job();
        let token = primary_token();
        let mut desktop = base_station_name();
        desktop.push("\\");
        desktop.push(thread_desktop_name().unwrap());
        let mut attributes =
            AttributeList::new(&[], &[job.as_handle()], ChildProcesses::Restricted).unwrap();
        let child = spawn_child(
            &token,
            &child_environment("hang", &[]),
            &std::env::temp_dir(),
            &desktop,
            None,
            &mut attributes,
        )
        .unwrap();
        assert!(child.is_in_job(job.as_handle()).unwrap());
        assert_eq!(child.resume().unwrap(), 1);
        assert!(!child.wait(Some(Duration::from_millis(500))).unwrap());
        assert_eq!(child.exit_code().unwrap(), None);
        child.terminate(0xDEAD).unwrap();
        assert!(child.wait(Some(Duration::from_secs(30))).unwrap());
        assert_eq!(child.exit_code().unwrap(), Some(0xDEAD));
        // Ending it again fails, and its code stays.
        assert!(child.terminate(1).is_err());
        assert_eq!(child.exit_code().unwrap(), Some(0xDEAD));
    }

    #[test]
    fn a_standard_handle_the_list_doesn_t_name_is_refused() {
        let token = primary_token();
        let (_reader, writer) = std::io::pipe().unwrap();
        let mut attributes = AttributeList::new(&[], &[], ChildProcesses::Restricted).unwrap();
        let error = spawn_child(
            &token,
            &child_environment("report", &[]),
            &std::env::temp_dir(),
            OsStr::new("WinSta0\\Default"),
            Some(writer.as_handle()),
            &mut attributes,
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_INVALID_PARAMETER as i32));
    }

    #[test]
    fn a_handle_listed_twice_is_listed_once_and_a_pseudo_handle_refused() {
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let list = AttributeList::new(
            &[file.as_handle(), file.as_handle()],
            &[],
            ChildProcesses::Allowed,
        )
        .unwrap();
        assert_eq!(list.handles.len(), 1);
        drop(list);
        for (handles, jobs) in [
            (&[current_process_handle()][..], &[][..]),
            (&[], &[current_process_handle()]),
        ] {
            let error = AttributeList::new(handles, jobs, ChildProcesses::Allowed).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(ERROR_INVALID_HANDLE as i32));
        }
    }

    #[test]
    fn an_inherited_value_is_adopted_and_others_refused() {
        let path = std::env::current_exe().unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let adopted = duplicate_inherited(file.as_raw_handle().addr()).unwrap();
        assert_ne!(adopted.as_raw_handle(), file.as_raw_handle());
        assert_eq!(
            file_id(adopted.as_handle()).unwrap(),
            file_id(file.as_handle()).unwrap()
        );
        assert!(!is_inheritable(adopted.as_handle()).unwrap());
        let value = file.as_raw_handle().addr();
        for bad in [0, value + 1, value + 2, usize::MAX, 1 << 32, 0x7FFF_FFFC] {
            let error = duplicate_inherited(bad).unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(ERROR_INVALID_HANDLE as i32),
                "{bad:#x}"
            );
        }
    }

    #[test]
    fn inheritance_is_set_and_cleared() {
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        assert!(!is_inheritable(file.as_handle()).unwrap());
        set_inheritable(file.as_handle(), true).unwrap();
        assert!(is_inheritable(file.as_handle()).unwrap());
        set_inheritable(file.as_handle(), false).unwrap();
        assert!(!is_inheritable(file.as_handle()).unwrap());
    }

    #[test]
    fn a_volume_s_file_system_and_flags_are_read_from_a_handle() {
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let volume = volume_information(file.as_handle()).unwrap();
        writeln!(std::io::stderr(), "{volume:?}").unwrap();
        assert!(!volume.file_system.is_empty());
        assert!(volume.max_component >= 12);
        if volume.file_system == "NTFS" || volume.file_system == "ReFS" {
            assert!(volume.persistent_acls(), "{volume:?}");
        }
    }

    /// Each line, as `CommandLineToArgvW` reads it back.
    #[test]
    fn command_lines_quote_as_windows_reads_them() {
        let line = |args: &[&str]| {
            let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
            let line = command_line(OsStr::new("C:\\a b\\p.exe"), &args).unwrap();
            assert_eq!(line.last(), Some(&0));
            String::from_utf16(&line[..line.len() - 1]).unwrap()
        };
        assert_eq!(line(&[]), "\"C:\\a b\\p.exe\"");
        assert_eq!(
            line(&["plain", "", "a b", "t\\", "q\"q", "b\\\"x", "e\\ "]),
            "\"C:\\a b\\p.exe\" plain \"\" \"a b\" t\\ \"q\\\"q\" \"b\\\\\\\"x\" \"e\\ \""
        );
        assert_eq!(line(&["end\\\\ "]), "\"C:\\a b\\p.exe\" \"end\\\\ \"");
        assert_eq!(line(&["end\\ x\\"]), "\"C:\\a b\\p.exe\" \"end\\ x\\\\\"");
        let refused = |program: &str, args: &[&str]| {
            let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
            command_line(OsStr::new(program), &args)
                .unwrap_err()
                .raw_os_error()
        };
        let invalid = Some(ERROR_INVALID_PARAMETER as i32);
        assert_eq!(refused("C:\\p\".exe", &[]), invalid);
        assert_eq!(refused("C:\\p\0.exe", &[]), invalid);
        assert_eq!(refused("C:\\p.exe", &["a\0b"]), invalid);
    }

    #[test]
    fn environment_blocks_are_sorted_and_checked() {
        let block = |variables: &[(&str, &str)]| {
            let variables: Vec<(&OsStr, &OsStr)> = variables
                .iter()
                .map(|(name, value)| (OsStr::new(*name), OsStr::new(*value)))
                .collect();
            environment_block(&variables)
        };
        let text = |units: Vec<u16>| String::from_utf16(&units).unwrap();
        assert_eq!(text(block(&[]).unwrap()), "\0\0");
        assert_eq!(
            text(block(&[("b", "2"), ("A", "1=x"), ("=C:", "C:\\"), ("c", "")]).unwrap()),
            "=C:=C:\\\0A=1=x\0b=2\0c=\0\0"
        );
        let invalid = Some(ERROR_INVALID_PARAMETER as i32);
        for refused in [
            &[("", "x")][..],
            &[("a=b", "x")],
            &[("a\0", "x")],
            &[("a", "x\0")],
            &[("Path", "1"), ("PATH", "2")],
        ] {
            assert_eq!(
                block(refused).unwrap_err().raw_os_error(),
                invalid,
                "{refused:?}"
            );
        }
    }

    #[cfg(feature = "test-sandbox")]
    #[test]
    fn the_handle_table_names_this_process_s_open_file() {
        use std::sync::mpsc;
        let path = std::env::temp_dir().join(format!("fc-sys-handles-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        let own = file.as_raw_handle().addr();
        // Two more handles this test holds, so stable while it reads: the
        // same file again, and a job.
        let again = std::fs::File::open(&path).unwrap();
        let job = kill_on_close_job();
        let table = handle_table(current_process_handle()).unwrap();
        assert!(table.len() > 1, "{table:?}");
        // The same handles from this process's own read: this test's three
        // among them, each once.
        let own_read = own_handle_table().unwrap();
        for value in [
            own,
            again.as_raw_handle().addr(),
            job.as_handle().as_raw_handle().addr(),
        ] {
            assert_eq!(
                own_read.iter().filter(|entry| entry.value == value).count(),
                1,
                "{value:#x} in {own_read:x?}"
            );
        }
        // Every value is a handle's: nonzero, a multiple of 4, and once
        // each. A count, an access mask or a type index read as a handle
        // would break one of these.
        let mut values: Vec<usize> = table.iter().map(|entry| entry.value).collect();
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), table.len(), "a value twice: {table:x?}");
        assert!(
            table
                .iter()
                .all(|entry| entry.value != 0 && entry.value.is_multiple_of(4)),
            "{table:x?}"
        );
        let entry = |value: usize| {
            *table
                .iter()
                .find(|entry| entry.value == value)
                .unwrap_or_else(|| panic!("{value:#x} in {table:x?}"))
        };
        let mine = entry(own);
        let reread = entry(again.as_raw_handle().addr());
        let job_entry = entry(job.as_handle().as_raw_handle().addr());
        assert_eq!(mine.attributes & OBJ_INHERIT, 0, "{mine:x?}");
        assert_ne!(mine.granted_access, 0, "{mine:x?}");
        // A file's two handles share a type index, which isn't a job's; each
        // handle's access is its own (written, then read).
        assert_eq!(mine.object_type_index, reread.object_type_index);
        assert_ne!(mine.object_type_index, job_entry.object_type_index);
        assert_ne!(mine.granted_access, reread.granted_access);

        let wanted = path.file_name().unwrap().to_owned();
        let mut types = std::collections::BTreeMap::<String, usize>::new();
        let mut found = Vec::new();
        for entry in table {
            let Ok(handle) = duplicate_inherited(entry.value) else {
                continue;
            };
            let Ok(kind) = object_type(handle.as_handle()) else {
                continue;
            };
            let kind = kind.to_string_lossy().into_owned();
            *types.entry(kind.clone()).or_default() += 1;
            // Another test's handle may have closed since the snapshot and
            // its value gone to something else, so only this test's own are
            // checked against their entries.
            if entry.value == own {
                assert_eq!(kind, "File");
            }
            if entry.value == job_entry.value {
                assert_eq!(kind, "Job");
            }
            if kind != "File" {
                continue;
            }
            // A pipe another test reads synchronously would hold the query:
            // each asked from a thread that can be left waiting.
            let (send, receive) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = send.send(object_name(handle.as_handle()));
            });
            if let Ok(Ok(name)) = receive.recv_timeout(Duration::from_secs(2)) {
                let name = std::path::PathBuf::from(name);
                if name.file_name() == Some(wanted.as_os_str()) {
                    found.push((entry.value, name));
                }
            }
        }
        writeln!(
            std::io::stderr(),
            "handle types: {types:?}; found {found:?}"
        )
        .unwrap();
        assert!(types.contains_key("File"), "{types:?}");
        assert!(
            found.iter().any(|(value, _)| *value == own),
            "{own:#x} not named {wanted:?}: {found:?}"
        );
        drop((file, again, job));
        std::fs::remove_file(&path).unwrap();
    }

    /// A child created suspended holds nothing yet but what it inherited:
    /// its handle table is exactly its handle list, each entry at the
    /// parent's value, inheritable, with the parent's access and type.
    #[cfg(feature = "test-sandbox")]
    #[test]
    fn a_suspended_child_s_handle_table_is_its_handle_list() {
        let path = std::env::temp_dir().join(format!("fc-sys-snapshot-{}", std::process::id()));
        let listed = std::fs::File::create(&path).unwrap();
        let (_reader, writer) = std::io::pipe().unwrap();
        let job = kill_on_close_job();
        let token = primary_token();
        let mut attributes = AttributeList::new(
            &[writer.as_handle(), listed.as_handle()],
            &[job.as_handle()],
            ChildProcesses::Restricted,
        )
        .unwrap();
        let mut desktop = base_station_name();
        desktop.push("\\");
        desktop.push(thread_desktop_name().unwrap());
        let child = spawn_child(
            &token,
            &child_environment("hang", &[]),
            &std::env::temp_dir(),
            &desktop,
            Some(writer.as_handle()),
            &mut attributes,
        );
        // Read the parent's entries before anything else changes them.
        let parent = handle_table(current_process_handle()).unwrap();
        let child = child.unwrap();
        let table = handle_table(child.process()).unwrap();
        child.terminate(1).unwrap();

        let mut expected = vec![writer.as_raw_handle().addr(), listed.as_raw_handle().addr()];
        expected.sort_unstable();
        let mut values: Vec<usize> = table.iter().map(|entry| entry.value).collect();
        values.sort_unstable();
        assert_eq!(values, expected, "{table:x?}");
        for entry in &table {
            assert_eq!(entry.attributes & OBJ_INHERIT, OBJ_INHERIT, "{entry:x?}");
            let own = parent
                .iter()
                .find(|own| own.value == entry.value)
                .unwrap_or_else(|| panic!("{entry:x?} in {parent:x?}"));
            assert_eq!(entry.granted_access, own.granted_access, "{entry:x?}");
            assert_eq!(entry.object_type_index, own.object_type_index, "{entry:x?}");
        }
        drop(attributes);
        drop((listed, writer));
        std::fs::remove_file(&path).unwrap();
    }

    /// A snapshot's bytes, as `ProcessHandleInformation` lays them out:
    /// the header's `count`, then each entry `(value, access, type,
    /// attributes)` with the counts and reserved words zero.
    #[cfg(feature = "test-sandbox")]
    fn snapshot_bytes(count: usize, entries: &[(usize, u32, u32, u32)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(count.to_ne_bytes());
        bytes.extend(0usize.to_ne_bytes());
        for &(value, access, kind, attributes) in entries {
            bytes.extend(value.to_ne_bytes());
            bytes.extend(7usize.to_ne_bytes());
            bytes.extend(9usize.to_ne_bytes());
            for field in [access, kind, attributes, 0] {
                bytes.extend(field.to_ne_bytes());
            }
        }
        bytes
    }

    #[cfg(feature = "test-sandbox")]
    #[test]
    fn a_snapshot_is_read_entry_by_entry_and_a_short_one_refused() {
        use windows_sys::Win32::Foundation::ERROR_INVALID_DATA;
        let entries = [(0x130, 0x0012_0196, 0x2a, 2), (0x140, 0x001f_0003, 0x15, 0)];
        let read = parse_snapshot(&snapshot_bytes(2, &entries)).unwrap();
        let expected: Vec<HandleEntry> = entries
            .iter()
            .map(
                |&(value, granted_access, object_type_index, attributes)| HandleEntry {
                    value,
                    granted_access,
                    object_type_index,
                    attributes,
                },
            )
            .collect();
        assert_eq!(read, expected);
        assert_eq!(parse_snapshot(&snapshot_bytes(0, &[])).unwrap(), vec![]);
        let invalid = Some(ERROR_INVALID_DATA as i32);
        // A count past the bytes, bytes too short for the header, and a count
        // whose entries' size overflows.
        for bytes in [
            snapshot_bytes(3, &entries),
            snapshot_bytes(2, &entries)[..55].to_vec(),
            vec![0u8; 7],
            snapshot_bytes(usize::MAX, &entries),
        ] {
            assert_eq!(parse_snapshot(&bytes).unwrap_err().raw_os_error(), invalid);
        }
    }

    /// This process's pseudo-handle, borrowed: every right.
    #[allow(unsafe_code)]
    fn current_process_handle() -> BorrowedHandle<'static> {
        // SAFETY: the pseudo-handle is valid for the process's whole life and
        // is never closed.
        unsafe { BorrowedHandle::borrow_raw(current_process()) }
    }

    #[cfg(feature = "test-sandbox")]
    #[test]
    fn this_process_opens_for_a_query_and_a_missing_one_doesn_t() {
        use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
        open_process(std::process::id(), PROCESS_QUERY_LIMITED_INFORMATION).unwrap();
        // Process IDs are multiples of 4, so this one is never used.
        let missing = open_process(0xFFFF_FFFD, PROCESS_QUERY_LIMITED_INFORMATION).unwrap_err();
        assert!(missing.raw_os_error().is_some_and(|code| code != 0));
    }

    #[cfg(feature = "test-sandbox")]
    #[test]
    fn loaded_modules_are_found() {
        assert!(module_loaded(OsStr::new("kernel32.dll")).unwrap());
        // This crate's desktop calls are user32's.
        assert!(module_loaded(OsStr::new("user32.dll")).unwrap());
        assert!(!module_loaded(OsStr::new("fc-sys-no-such.dll")).unwrap());
    }

    #[cfg(feature = "test-sandbox")]
    #[test]
    fn a_named_pipe_with_default_security_takes_a_client() {
        let name = format!(r"\\.\pipe\fc-sys-probe-{}", std::process::id());
        let pipe = create_named_pipe(OsStr::new(&name)).unwrap();
        assert!(create_named_pipe(OsStr::new(&name)).is_err());
        let client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .unwrap();
        assert_eq!(object_type(pipe.as_handle()).unwrap(), "File");
        drop((client, pipe));
    }
}
