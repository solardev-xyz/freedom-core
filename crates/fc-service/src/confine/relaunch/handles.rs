//! The relaunched child's handle check at its revert point (design 0010's
//! 2026-12-03 amendment, "For WSB-4"; the plan's R5): the rules are the
//! module's "The handle check". A refusal is [`Invalid`], exit 77, as
//! Linux's descriptor check refuses; it names the handle's value and kind,
//! never a path.

use std::io;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle, OwnedHandle};
use std::sync::mpsc;
use std::time::Duration;

use fc_sys::sandbox::process::{
    FileType, HandleEntry, OBJ_INHERIT, duplicate_inherited, file_type, object_type,
    own_handle_table, volume_information,
};

use crate::confine::Invalid;

/// `FILE_TRAVERSE`.
const FILE_TRAVERSE: u32 = 0x0020;
/// `FILE_READ_ATTRIBUTES`.
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
/// `SYNCHRONIZE`.
const SYNCHRONIZE: u32 = 0x0010_0000;

/// What a disk handle may grant and pass unregistered: the current
/// directory's handle's rights (traverse and synchronize), and reading
/// attributes. Through them nothing is read or written: traversal is
/// bypassed anyway (`SeChangeNotifyPrivilege`), and an open relative to the
/// handle is checked against what it opens.
const HARMLESS: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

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
    let (send, receive) = mpsc::channel();
    std::thread::Builder::new()
        .name("handle check".to_owned())
        .spawn(move || {
            for (entry, handle) in candidates {
                let kind = disk(handle.as_handle());
                if send.send((entry, kind)).is_err() {
                    return;
                }
            }
        })
        .map_err(|_| Invalid::Rules("the handle check's thread didn't start".to_owned()))?;
    for _ in 0..count {
        let (entry, kind) = receive
            .recv_timeout(QUERY_LIMIT)
            .map_err(|_| Invalid::Unreadable("kind of a file handle (the query didn't return)"))?;
        if let Some(kind) = kind
            && entry.granted_access & !HARMLESS != 0
        {
            return Err(Invalid::Descriptor {
                fd: value(entry.value),
                kind,
            });
        }
    }
    Ok(())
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
