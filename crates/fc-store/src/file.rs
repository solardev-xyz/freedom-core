//! One store file: 0012's permission files and the phone payments today,
//! 0013's stores as they move (design 0013, "How the core writes them").
//!
//! - **Reading** ([`read_file`]) follows 0001's rules: a regular file the
//!   user owns, never through a symlink, judged on the open handle, and no
//!   more than a bound. Anything else is [`Read::Unreadable`]; what that
//!   means for the store is the caller's. A read the OS failed is
//!   [`Read::Failed`]: it says nothing about what the file holds, so a
//!   store whose loss matters leaves the file where it is and tries again.
//!   A store's load reads it with [`read_file_patiently`], which tries a
//!   failed read again a few times first: another program's hold on a file
//!   (a scanner's, a backup's, a sharing violation on Windows) is often
//!   that short.
//! - **Writing** ([`write_file`]) is 0001's single-file write
//!   ([`fsx::replace`]): a temp file of mode `0600`, its fsync, the rename,
//!   the directory's flush, with a test build's failure at each step.
//! - **A damaged file** is renamed aside ([`set_aside`]:
//!   `<name>.unreadable`, or the next free name after it).

use std::io;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::Hooks;
use crate::fsx::{self, Done};

/// The waits between [`read_file_patiently`]'s tries: 175 ms in all.
pub const PATIENT_WAITS: [std::time::Duration; 3] = [
    std::time::Duration::from_millis(25),
    std::time::Duration::from_millis(50),
    std::time::Duration::from_millis(100),
];

/// What reading a file found.
#[derive(Debug, PartialEq, Eq)]
pub enum Read {
    Missing,
    /// Not a regular file the user owns, or past the bound.
    Unreadable,
    /// The OS failed the read (no permission, too many open files, another
    /// program's hold on it, a disk error): the file may be whole.
    Failed(io::ErrorKind),
    Bytes(Vec<u8>),
}

/// Reads `path` under 0001's rules: a regular file, opened without
/// following a symlink and judged on the open handle, owned by the user,
/// and no more than `bound` bytes. On Windows the owner is read from the
/// handle too (freedom-core#360), so a file another account planted in a
/// split root (`--profile-dir`) reads as unreadable, and one whose owner
/// can't be read as failed; an administrator's files owned by the
/// Administrators group, as an elevated run's may be, count as the user's,
/// under 0010's restricted token too (`fc_sys::windows::owned_by_current_user`). A file the user owns that
/// another account may still edit is 0001's owner-only DACL follow-up.
pub fn read_file(path: &Path, bound: usize) -> Read {
    let file = match open_owned(path) {
        Opened::File(file) => file,
        Opened::Missing => return Read::Missing,
        Opened::Refused => return Read::Unreadable,
        Opened::Failed(kind) => return Read::Failed(kind),
    };
    match fsx::read_at_most(&file, bound as u64) {
        Ok(Some(bytes)) => Read::Bytes(bytes),
        Ok(None) => Read::Unreadable,
        Err(e) => Read::Failed(e.kind()),
    }
}

/// [`read_file`], a read the OS failed ([`Read::Failed`]) tried again after
/// each of [`PATIENT_WAITS`]; anything else is answered at once. For a
/// store's load, which blocks its thread for 175 ms at most, and only while
/// the reads fail: the last answer, a failure included, is the caller's.
pub fn read_file_patiently(path: &Path, bound: usize) -> Read {
    read_file_patiently_with(path, bound, &mut std::thread::sleep)
}

/// [`read_file_patiently`], each wait made by `sleep`.
fn read_file_patiently_with(
    path: &Path,
    bound: usize,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Read {
    let mut read = read_file(path, bound);
    for wait in PATIENT_WAITS {
        if !matches!(read, Read::Failed(_)) {
            break;
        }
        sleep(wait);
        read = read_file(path, bound);
    }
    read
}

/// What [`read_secret_file`] found. No `Debug`: the bytes are secret.
pub enum SecretRead {
    Missing,
    /// As [`Read::Unreadable`].
    Unreadable,
    /// As [`Read::Failed`].
    Failed(io::ErrorKind),
    /// In one buffer, wiped on drop.
    Bytes(Zeroizing<Vec<u8>>),
}

/// [`read_file`] for a file that holds secrets (the RPC API keys'
/// plaintext file): the same rules, the bytes read by
/// [`fsx::read_secret_at_most`].
pub fn read_secret_file(path: &Path, bound: usize) -> SecretRead {
    let file = match open_owned(path) {
        Opened::File(file) => file,
        Opened::Missing => return SecretRead::Missing,
        Opened::Refused => return SecretRead::Unreadable,
        Opened::Failed(kind) => return SecretRead::Failed(kind),
    };
    match fsx::read_secret_at_most(&file, bound as u64) {
        Ok(Some(bytes)) => SecretRead::Bytes(bytes),
        Ok(None) => SecretRead::Unreadable,
        Err(e) => SecretRead::Failed(e.kind()),
    }
}

/// `path` as [`open_owned`] found it.
enum Opened {
    Missing,
    /// Not a regular file the user owns.
    Refused,
    /// The OS failed the open, or wouldn't say what was opened.
    Failed(io::ErrorKind),
    File(std::fs::File),
}

/// `path` opened as [`read_file`] reads it.
fn open_owned(path: &Path) -> Opened {
    let file = match fsx::open_regular(path, false) {
        Ok(fsx::Regular::File(file)) => file,
        Ok(fsx::Regular::Missing) => return Opened::Missing,
        Ok(fsx::Regular::Other) => return Opened::Refused,
        Err(e) => return Opened::Failed(e.kind()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match file.metadata() {
            Ok(metadata) if metadata.uid() == rustix::process::getuid().as_raw() => {}
            Ok(_) => return Opened::Refused,
            Err(e) => return Opened::Failed(e.kind()),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        match fc_sys::windows::owned_by_current_user(file.as_handle()) {
            Ok(true) => {}
            Ok(false) => return Opened::Refused,
            Err(e) => return Opened::Failed(e.kind()),
        }
    }
    Opened::File(file)
}

/// 0001's single-file write of `target` ([`fsx::replace`], nothing checked
/// and nothing gating the commit), with `hooks`' failures at each step
/// (`write`, `fsync`, `rename`, `flush`). Before the rename an error leaves
/// the target untouched and the temp file removed; after it, a failed flush
/// is [`Done::NotDurable`].
pub fn write_file(target: &Path, contents: &[u8], hooks: &dyn Hooks) -> io::Result<Done> {
    match fsx::replace(target, contents, |_| Ok(()), || true, hooks) {
        Ok(done) => Ok(done),
        Err(fsx::WriteError::Io(error)) => Err(error),
        // Neither can happen: the check accepts everything, and the gate
        // always allows.
        Err(fsx::WriteError::Check(reason)) => Err(io::Error::other(reason)),
        Err(fsx::WriteError::Abandoned) => Err(io::Error::other("the write was abandoned")),
    }
}

/// How many damaged copies of one file are kept.
const MAX_ASIDE: u32 = 9;

/// The names a damaged `name` is kept under, in the order they are used.
pub fn set_aside_names(name: &str) -> impl Iterator<Item = String> {
    let first = format!("{name}.unreadable");
    let next = first.clone();
    std::iter::once(first).chain((2..=MAX_ASIDE).map(move |n| format!("{next}-{n}")))
}

/// Renames `dir/name`, which is damaged, aside to `dir/<name>.unreadable`,
/// then makes the rename durable ([`fsx::sync_rename`]). An earlier copy
/// there is kept, and this one named `<name>.unreadable-2`, and so on to
/// `-9`, which the next replaces. An error: the rename failed, and nothing
/// moved.
pub fn set_aside(dir: &Path, name: &str) -> io::Result<Done> {
    set_aside_as(dir, name).map(|(done, _)| done)
}

/// [`set_aside`], and the name the file has now.
pub fn set_aside_as(dir: &Path, name: &str) -> io::Result<(Done, String)> {
    // A name whose state can't be told counts as free: the rename decides.
    let free = |path: &PathBuf| std::fs::symlink_metadata(path).is_err();
    let mut names = set_aside_names(name).map(|aside| dir.join(aside));
    let aside = names.by_ref().find(free);
    let aside = aside.unwrap_or_else(|| dir.join(format!("{name}.unreadable-{MAX_ASIDE}")));
    std::fs::rename(dir.join(name), &aside)?;
    let done = fsx::flushed(fsx::sync_rename(dir, &aside));
    let named = aside
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok((done, named))
}

#[cfg(test)]
mod tests;
