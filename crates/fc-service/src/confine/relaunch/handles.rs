//! The relaunched child's handle check at its revert point (design 0010's
//! 2026-12-03 amendment, "For WSB-4"; the plan's R5): the rules are the
//! module's "The handle check". A refusal is [`Invalid`], exit 77, as
//! Linux's descriptor check refuses; it names the handle's value and kind,
//! never a path.

use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};
use std::sync::mpsc;
use std::time::Duration;

use fc_sys::sandbox::process::{
    FileType, HandleEntry, OBJ_INHERIT, duplicate_inherited, file_type, object_name, object_type,
    own_handle_table, volume_information,
};

use crate::confine::Invalid;

/// `FILE_TRAVERSE`.
const FILE_TRAVERSE: u32 = 0x0020;
/// `SYNCHRONIZE`.
const SYNCHRONIZE: u32 = 0x0010_0000;

/// The rights of the current directory's own handle, which the process's
/// start opens (`RtlSetCurrentDirectory_U`: traverse and synchronize alone,
/// `0x100020` on windows-latest): no `CreateFileW` handle has them exactly,
/// since it adds `FILE_READ_ATTRIBUTES` to every open.
const CURRENT_DIRECTORY: u32 = FILE_TRAVERSE | SYNCHRONIZE;

/// `FILE_FLAG_BACKUP_SEMANTICS`: a directory opens.
const BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// How long one file handle's kind may take to read: a synchronous file's
/// pending I/O can hold the query (1b).
const QUERY_LIMIT: Duration = Duration::from_secs(2);

/// The check: every handle in this process's table, but its standard
/// handles and `registered` ([`crate::confine::Policy::descriptors`], handle
/// values on Windows).
pub(super) fn check(registered: &[i32]) -> Result<(), Invalid> {
    let table = own_handle_table().map_err(|_| Invalid::Unreadable("handle table"))?;
    let stdio = stdio();
    let registered: Vec<usize> = registered
        .iter()
        .filter_map(|&value| usize::try_from(value).ok())
        .collect();
    // Only stdio crosses from the broker (T7), and the service makes no
    // handle inheritable: any other inheritable handle crossed.
    if let Some(entry) = table
        .iter()
        .find(|entry| entry.attributes & OBJ_INHERIT != 0 && !stdio.contains(&entry.value))
    {
        return Err(Invalid::Descriptor {
            fd: value(entry.value),
            kind: "inheritable handle, not stdio",
        });
    }
    let mut file_index: Option<u32> = None;
    let mut files: Vec<(HandleEntry, OwnedHandle)> = Vec::new();
    let mut untyped: Vec<HandleEntry> = Vec::new();
    for entry in table {
        let typed = duplicate_inherited(entry.value)
            .ok()
            .and_then(|handle| Some((object_type(handle.as_handle()).ok()?, handle)));
        match typed {
            Some((kind, handle)) if kind == "File" => {
                if file_index.is_some_and(|index| index != entry.object_type_index) {
                    return Err(Invalid::Rules(
                        "two type indexes name files in the handle table".to_owned(),
                    ));
                }
                file_index = Some(entry.object_type_index);
                files.push((entry, handle));
            }
            Some(_) => {}
            None => untyped.push(entry),
        }
    }
    // A handle whose type can't be read, as one that refuses
    // `DuplicateHandle` (an ETW registration's), is refused if its type index
    // is the file type's, or if no file showed which that is.
    if let Some(entry) = untyped
        .iter()
        .find(|entry| file_index.is_none_or(|index| index == entry.object_type_index))
    {
        return Err(Invalid::Descriptor {
            fd: value(entry.value),
            kind: "handle of the file type whose type can't be read",
        });
    }
    let candidates: Vec<(HandleEntry, OwnedHandle)> = files
        .into_iter()
        .filter(|(entry, _)| !stdio.contains(&entry.value) && !registered.contains(&entry.value))
        .collect();
    let count = candidates.len();
    if count == 0 {
        return Ok(());
    }
    // The current directory, opened now (it isn't in the table read
    // above): its name is how the current directory's own handle is told
    // from every other disk handle. None, and that handle is refused too.
    let current = OpenOptions::new()
        .access_mode(0)
        .custom_flags(BACKUP_SEMANTICS)
        .open(".")
        .ok()
        .map(OwnedHandle::from);
    let (send, receive) = mpsc::channel();
    let asking = std::thread::Builder::new()
        .name("handle check".to_owned())
        .spawn(move || {
            let name = current
                .as_ref()
                .and_then(|current| object_name(current.as_handle()).ok());
            if send.send(Answer::Current(name)).is_err() {
                return;
            }
            for (entry, handle) in candidates {
                let kind = disk(handle.as_handle());
                // A disk handle's name, which only the current directory's
                // own may share.
                let name = kind.and_then(|_| object_name(handle.as_handle()).ok());
                if send.send(Answer::Handle(entry, kind, name)).is_err() {
                    return;
                }
            }
        })
        .map_err(|_| Invalid::Rules("the handle check's thread didn't start".to_owned()))?;
    let unanswered = || Invalid::Unreadable("kind of a file handle (the query didn't return)");
    let current = match receive.recv_timeout(QUERY_LIMIT) {
        Ok(Answer::Current(name)) => name,
        _ => return Err(unanswered()),
    };
    let mut current_seen = false;
    for _ in 0..count {
        let Ok(Answer::Handle(entry, kind, name)) = receive.recv_timeout(QUERY_LIMIT) else {
            return Err(unanswered());
        };
        let Some(kind) = kind else {
            continue;
        };
        // The current directory's own handle, once: its rights, and the
        // current directory's name. Every other unregistered disk handle is
        // refused, whatever it grants.
        let is_current = !current_seen
            && entry.granted_access == CURRENT_DIRECTORY
            && same_name(name.as_deref(), current.as_deref());
        if is_current {
            current_seen = true;
            continue;
        }
        return Err(Invalid::Descriptor {
            fd: value(entry.value),
            kind,
        });
    }
    // Every answer is in, so the thread has nothing left but to close its
    // duplicates and end: joined, it doesn't outlive the check, and the
    // process leaves confinement with its one thread, as on Linux, where
    // confinement counts them. A thread still ending then needs memory
    // (stack, the loader's thread detach) when nothing else runs:
    // freedom-radicled's exhausted-heap test takes all the job allows
    // first thing after confinement.
    let _ = asking.join();
    Ok(())
}

/// What the check's thread says, in order: the current directory's name,
/// then each candidate's kind (`None`: not a disk file's) and, for a disk
/// handle, its name.
enum Answer {
    Current(Option<OsString>),
    Handle(HandleEntry, Option<&'static str>, Option<OsString>),
}

/// Whether two object names (`\Device\HarddiskVolume3\...`) name the same
/// path: equal but for ASCII case and a trailing backslash. Either missing
/// is no match.
fn same_name(one: Option<&OsStr>, two: Option<&OsStr>) -> bool {
    let (Some(one), Some(two)) = (one, two) else {
        return false;
    };
    let trim = |name: &OsStr| name.to_string_lossy().trim_end_matches('\\').to_owned();
    let (one, two) = (trim(one), trim(two));
    !one.is_empty() && one.eq_ignore_ascii_case(&two)
}

/// This process's standard handles' values, those it has.
fn stdio() -> Vec<usize> {
    let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
    [
        stdin.as_raw_handle(),
        stdout.as_raw_handle(),
        stderr.as_raw_handle(),
    ]
    .into_iter()
    .map(|handle| handle.addr())
    .filter(|&value| value != 0)
    .collect()
}

/// A handle's value, as [`Invalid::Descriptor`] names it.
fn value(handle: usize) -> i32 {
    i32::try_from(handle).unwrap_or(i32::MAX)
}

/// Whether the file handle `file` is a disk file's or directory's: what
/// it is if so, `None` for a pipe, a mailslot or another device (such as
/// `\Device\CNG`). Either sign counts: `GetFileType` says disk, or a file
/// system other than the pipes' (NPFS) and mailslots' (MSFS) answers for its
/// volume.
fn disk(file: BorrowedHandle<'_>) -> Option<&'static str> {
    let typed = matches!(file_type(file), Ok(FileType::Disk));
    let mounted = volume_information(file)
        .is_ok_and(|volume| !matches!(volume.file_system.to_str(), Some("NPFS" | "MSFS")));
    if !(typed || mounted) {
        return None;
    }
    Some(match fc_sys::windows::file_information(file) {
        Ok(information) if information.directory() => "directory",
        Ok(_) => "file",
        Err(_) => "file or directory",
    })
}
