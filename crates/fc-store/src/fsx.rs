//! Durable file operations (design 0001, "Writes and durability").
//!
//! **Replacing a file:**
//! 1. Create a temp file in the same directory with an exclusive create. On
//!    Unix its mode is `0600` from creation.
//! 2. Write it, then `fsync` it.
//! 3. Run the caller's check against the temp file, read back through the
//!    handle that wrote it (for the vault: decrypt it and compare the
//!    mnemonic). If the check fails, the temp file is removed and the target
//!    is untouched.
//! 4. Ask the caller's commit gate. It answers false when the operation was
//!    abandoned (cancelled, revoked or out of time) before this point; the
//!    temp file is then removed and the target is untouched.
//! 5. Rename it over the target, if the temp name still names the file
//!    checked ([`same_file`]): a file swapped in under that name is never
//!    committed.
//! 6. Make the rename durable ([`sync_rename`]): on Unix, `fsync` the
//!    directory; on Windows, flush the renamed file.
//!
//! Errors from every flush are reported, never ignored. A failure before the
//! rename is an error and leaves the target untouched. Once the rename (or
//! unlink) has happened the change is committed, so a failed directory flush
//! after it is reported as [`Done::NotDurable`] rather than as an error:
//! callers must never report a committed change as failed. The failure
//! itself goes to the function the process installs
//! ([`report_flush_failures`]): the core's log.
//!
//! **Test hooks** come in with each write ([`Hooks`]): a step made to fail as
//! if the OS had failed it, and a call once the temp file is checked. This
//! crate reads no environment.
//!
//! **Guarantee:** the target survives a process crash on every OS, and power
//! loss on local Unix filesystems. On Windows, durability under power loss
//! is best effort.
//!
//! **Leftover temp files.** A process killed between steps 1 and 5 leaves its
//! temp file behind; for the vault that is an encrypted copy of the
//! mnemonic. [`remove_temps`] removes them: at startup, under the gate, and
//! on `vault.delete` (#81).
//!
//! **Reading a file** ([`open_regular`], [`read_at_most`]) opens it once and
//! judges the open handle: anything but a regular file is refused before a
//! byte is read, and no more than a bound is read, so nothing swapped in
//! between a check and the read (a FIFO, a symlink, a growing file) can
//! block a thread or be read whole (#83).

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use zeroize::Zeroizing;

use crate::{Hooks, Step};

/// Why a write failed. In every case the target is untouched: `Check` means
/// the staged file didn't verify, `Abandoned` that the commit gate refused.
#[derive(Debug)]
pub enum WriteError {
    Io(std::io::Error),
    Check(String),
    Abandoned,
}

/// A change that has taken effect. `NotDurable`: the directory flush after
/// the rename or unlink failed, so the change is visible but may not survive
/// power loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Done {
    Durable,
    NotDurable,
}

impl From<std::io::Error> for WriteError {
    fn from(error: std::io::Error) -> Self {
        WriteError::Io(error)
    }
}

/// Atomically and durably replaces `target` with `contents`, after `check`
/// accepts the staged file, read back through the handle that wrote it, and
/// `commit` allows the rename. `hooks`: a test build's ([`Hooks`]).
pub fn replace(
    target: &Path,
    contents: &[u8],
    check: impl FnOnce(&File) -> Result<(), String>,
    commit: impl FnOnce() -> bool,
    hooks: &dyn Hooks,
) -> Result<Done, WriteError> {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    replace_as(target, &format!(".{name}"), contents, check, commit, hooks)
}

/// [`replace`], asking `still` again before each further try at a rename
/// Windows refused ([`rename_while`]): its no is [`WriteError::Abandoned`],
/// as `commit`'s is.
pub fn replace_while(
    target: &Path,
    contents: &[u8],
    check: impl FnOnce(&File) -> Result<(), String>,
    commit: impl FnOnce() -> bool,
    still: impl FnMut() -> bool,
    hooks: &dyn Hooks,
) -> Result<Done, WriteError> {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    write_over(
        target,
        &format!(".{name}"),
        contents,
        check,
        commit,
        still,
        hooks,
    )
}

/// [`replace`], with temp files named `<stem>.<pid>.<n>.tmp`: the profile
/// catalog's keep its name as their prefix, which every build's delete of
/// the packaged default profile spares (design 0013, 5.1).
pub fn replace_as(
    target: &Path,
    stem: &str,
    contents: &[u8],
    check: impl FnOnce(&File) -> Result<(), String>,
    commit: impl FnOnce() -> bool,
    hooks: &dyn Hooks,
) -> Result<Done, WriteError> {
    write_over(target, stem, contents, check, commit, || true, hooks)
}

fn write_over(
    target: &Path,
    stem: &str,
    contents: &[u8],
    check: impl FnOnce(&File) -> Result<(), String>,
    commit: impl FnOnce() -> bool,
    still: impl FnMut() -> bool,
    hooks: &dyn Hooks,
) -> Result<Done, WriteError> {
    use std::io::Seek;
    let injected = |step: Step| {
        WriteError::Io(std::io::Error::other(format!(
            "test hook: {} fails",
            step.name()
        )))
    };
    let dir = target
        .parent()
        .ok_or_else(|| std::io::Error::other("target has no parent directory"))?;
    let (temp_path, mut temp) = create_temp(dir, stem)?;
    let staged = (|| -> Result<(), WriteError> {
        if hooks.fails(Step::Write) {
            return Err(injected(Step::Write));
        }
        temp.write_all(contents)?;
        if hooks.fails(Step::Fsync) {
            return Err(injected(Step::Fsync));
        }
        temp.sync_all()?;
        temp.rewind()?;
        check(&temp).map_err(WriteError::Check)?;
        if !commit() {
            return Err(WriteError::Abandoned);
        }
        if hooks.fails(Step::Rename) {
            return Err(injected(Step::Rename));
        }
        // The rename moves whatever the name holds: it must still be the file
        // written and checked (review of #114). Nothing has changed if not.
        hooks.checked(&temp_path);
        if !same_file(&temp, &temp_path)? {
            return Err(WriteError::Io(std::io::Error::other(
                "the temp file was replaced before its rename",
            )));
        }
        drop(temp);
        if !rename_while(&temp_path, target, still)? {
            return Err(WriteError::Abandoned);
        }
        Ok(())
    })();
    if let Err(error) = staged {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error);
    }
    if hooks.fails(Step::Flush) {
        return Ok(flushed(Err(std::io::Error::other(
            "test hook: flush fails",
        ))));
    }
    Ok(flushed(sync_rename(dir, target)))
}

/// How long a rename Windows refuses is tried again: 385 ms in all, since
/// the event loop makes some of them.
const HELD_RETRIES_MS: [u64; 5] = [10, 25, 50, 100, 200];

/// `std::fs::rename`, over `to` if it exists. On Windows another program's
/// handle on either file (an antivirus scan's, the search indexer's) makes
/// it fail for a moment, so it is tried again for a while there, as main
/// does (freedom-browser#939). Elsewhere a failure is final.
pub fn rename(from: &Path, to: &Path) -> std::io::Result<()> {
    rename_while(from, to, || true).map(|_| ())
}

/// [`rename`], asking `still` before each try after the first: what the
/// caller checked of `to` may have changed during the wait, such as the
/// vault a backup was just restored over. `Ok(false)`: it said no, and
/// nothing was renamed.
pub fn rename_while(from: &Path, to: &Path, still: impl FnMut() -> bool) -> std::io::Result<bool> {
    // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION.
    let held = |e: &std::io::Error| cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32 | 33));
    tried_again(|| std::fs::rename(from, to), held, still)
}

/// `rename` until it ends in something other than an error `held` names,
/// [`HELD_RETRIES_MS`] apart.
fn tried_again(
    mut rename: impl FnMut() -> std::io::Result<()>,
    held: impl Fn(&std::io::Error) -> bool,
    mut still: impl FnMut() -> bool,
) -> std::io::Result<bool> {
    for wait in HELD_RETRIES_MS {
        match rename() {
            Err(e) if held(&e) => {}
            done => return done.map(|()| true),
        }
        std::thread::sleep(std::time::Duration::from_millis(wait));
        if !still() {
            return Ok(false);
        }
    }
    rename().map(|()| true)
}

/// Makes a rename of `target` in `dir` durable, as far as the OS allows
/// (design 0001, "Writes and durability"; #85).
/// - **Unix:** `fsync` the directory.
/// - **Windows:** flush the renamed file through a write handle
///   (`FlushFileBuffers`). NTFS journals a rename with the file's own
///   metadata, so flushing the file commits the journal through the rename.
///   std can't open a directory to flush it. `MoveFileExW`'s
///   `WRITE_THROUGH` documents its guarantee only for moves done as a copy
///   and a delete. The file is opened again by name, so a file put there
///   meanwhile is what gets flushed: durability there is best effort.
pub fn sync_rename(dir: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        let _ = dir;
        // Write access: Windows refuses to flush a read-only handle.
        OpenOptions::new().write(true).open(target)?.sync_all()
    }
    #[cfg(not(windows))]
    {
        let _ = target;
        sync_dir(dir)
    }
}

/// Removes `target` durably, if `commit` allows it: unlink, then `fsync` the
/// directory. A missing file is not an error. `Ok(None)`: the gate refused,
/// and the file is untouched.
pub fn remove(target: &Path, commit: impl FnOnce() -> bool) -> std::io::Result<Option<Done>> {
    if !commit() {
        return Ok(None);
    }
    match std::fs::remove_file(target) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(Done::Durable)),
        Err(e) => return Err(e),
    }
    Ok(Some(match target.parent() {
        Some(dir) => flushed(sync_dir(dir)),
        None => Done::Durable,
    }))
}

/// Where [`flushed`] reports a failure: set once by the process.
static FLUSH_FAILURES: OnceLock<fn(std::io::ErrorKind)> = OnceLock::new();

/// Installs where a failed directory flush after a commit is reported (the
/// core's log), once per process, before anything writes: a later call
/// changes nothing. Until then a failure is reported nowhere, and is still
/// [`Done::NotDurable`]. Whether this call installed it.
pub fn report_flush_failures(report: fn(std::io::ErrorKind)) -> bool {
    FLUSH_FAILURES.set(report).is_ok()
}

/// The outcome of the directory flush after a commit; a failure is reported
/// ([`report_flush_failures`]).
pub fn flushed(sync: std::io::Result<()>) -> Done {
    match sync {
        Ok(()) => Done::Durable,
        Err(e) => {
            if let Some(report) = FLUSH_FAILURES.get() {
                report(e.kind());
            }
            Done::NotDurable
        }
    }
}

/// Tightens an existing secret file to mode `0600` in place. This changes
/// metadata, not content, so quick unlock's fingerprint is unaffected. Only
/// regular files owned by the current user are touched; symlinks and
/// foreign files are left alone. It is judged and changed through one
/// handle ([`open_regular`]; `fchmod`), never by path twice. Returns whether
/// the mode was changed.
#[cfg(unix)]
pub fn tighten(path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let file = match open_regular(path, false)? {
        Regular::File(file) => file,
        Regular::Missing | Regular::Other => return Ok(false),
    };
    let metadata = file.metadata()?;
    if metadata.uid() != rustix::process::getuid().as_raw() {
        return Ok(false);
    }
    if metadata.mode() & 0o777 == 0o600 {
        return Ok(false);
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(true)
}

/// Windows has no POSIX modes: files inherit their directory's ACL.
#[cfg(not(unix))]
pub fn tighten(_path: &Path) -> std::io::Result<bool> {
    Ok(false)
}

/// Whether `path` (not followed) names the file `handle` has open: the same
/// device and inode, or on Windows the same volume serial number and file
/// ID ([`file_identity`]; a reparse point at `path` is opened itself). A
/// file renamed or swapped in under the name since the handle was opened is
/// a different file.
pub fn same_file(handle: &File, path: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let held = handle.metadata()?;
        let named = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        Ok(held.dev() == named.dev() && held.ino() == named.ino())
    }
    #[cfg(windows)]
    {
        use fc_sys::windows::{access, flags};
        use std::os::windows::fs::OpenOptionsExt as _;
        use std::os::windows::io::AsHandle as _;
        let named = match OpenOptions::new()
            .access_mode(access::ATTRIBUTES)
            .custom_flags(flags::BACKUP_SEMANTICS | flags::OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(named) => named,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        Ok(file_identity(handle.as_handle())? == file_identity(named.as_handle())?)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (handle, path);
        Ok(true)
    }
}

/// The identity of the file `file` is open on, among every file of the
/// machine's volumes: its volume's serial number and 128-bit file ID
/// (`fc_sys::windows::file_id`), or where the file system gives none, the
/// 32-bit serial number and 64-bit file index
/// (`fc_sys::windows::file_index`).
#[cfg(windows)]
pub(crate) fn file_identity(
    file: std::os::windows::io::BorrowedHandle<'_>,
) -> std::io::Result<(u64, u128)> {
    fc_sys::windows::file_id(file).or_else(|_| fc_sys::windows::file_index(file))
}

/// What [`open_regular`] found at a path.
#[derive(Debug)]
pub enum Regular {
    /// Nothing is there.
    Missing,
    /// Something other than a regular file: a directory, a FIFO, a socket, a
    /// device, or a symlink when not following them. Nothing was read.
    Other,
    /// A regular file, open for reading.
    File(File),
}

/// Opens `path` for reading if it is a regular file, judged on the opened
/// handle, so nothing can be swapped in between the check and the read
/// (#83). The open itself can't wait: on Unix it is non-blocking (a FIFO
/// opens at once, and is then refused), and without `follow` a symlink is
/// refused (`O_NOFOLLOW`). Windows has no FIFOs among files, and opening a
/// named pipe doesn't wait; without `follow`, a symlink's own reparse point
/// is opened (`FILE_FLAG_OPEN_REPARSE_POINT`), and the handle refuses it.
pub fn open_regular(path: &Path, follow: bool) -> std::io::Result<Regular> {
    open_regular_as(path, follow, false)
}

/// [`open_regular`], never following a symlink, open for writing as well:
/// a file judged and then flushed (or changed) through the same handle.
pub fn open_regular_rw(path: &Path) -> std::io::Result<Regular> {
    open_regular_as(path, false, true)
}

fn open_regular_as(path: &Path, follow: bool, write: bool) -> std::io::Result<Regular> {
    match open_nonblocking(path, follow, write) {
        Ok(file) => {
            let metadata = file.metadata()?;
            if metadata.is_file() && !metadata.file_type().is_symlink() {
                Ok(Regular::File(file))
            } else {
                Ok(Regular::Other)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Regular::Missing),
        Err(e) => {
            // A symlink refused by O_NOFOLLOW (ELOOP), or a directory Windows
            // won't open as a file: say what is there, without reading it.
            let found = if follow {
                std::fs::metadata(path)
            } else {
                std::fs::symlink_metadata(path)
            };
            match found {
                Ok(metadata) if !metadata.is_file() => Ok(Regular::Other),
                _ => Err(e),
            }
        }
    }
}

#[cfg(unix)]
fn open_nonblocking(path: &Path, follow: bool, write: bool) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let access = if write { OFlags::RDWR } else { OFlags::RDONLY };
    let mut flags = access | OFlags::NONBLOCK | OFlags::CLOEXEC;
    if !follow {
        flags |= OFlags::NOFOLLOW;
    }
    Ok(File::from(rustix::fs::open(path, flags, Mode::empty())?))
}

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a symlink itself, not its target.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[cfg(windows)]
fn open_nonblocking(path: &Path, follow: bool, write: bool) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.read(true).write(write);
    if !follow {
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_nonblocking(path: &Path, _follow: bool, write: bool) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(write).open(path)
}

/// Reads `file` to its end from where it stands, but never more than `max`
/// bytes: `None` if it holds more (it may have grown since it was opened).
/// The handle stays the caller's.
pub fn read_at_most(file: &File, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= max).then_some(bytes))
}

/// [`read_at_most`] for a file that holds secrets: into one buffer, sized
/// from the handle's length and wiped on drop, read straight into it (no
/// buffer of std's in between). It grows only if the file grew since its
/// length was read: each larger buffer is a copy, and the smaller one is
/// wiped as it goes.
pub fn read_secret_at_most(file: &File, max: u64) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let hint = usize::try_from(file.metadata()?.len())
        .unwrap_or(usize::MAX)
        .min(max);
    // One byte past the length: a read that fills it has found more.
    let mut buf = Zeroizing::new(vec![0u8; hint.saturating_add(1)]);
    let mut filled = 0usize;
    let mut reader = file;
    loop {
        if filled == buf.len() {
            if filled > max {
                return Ok(None);
            }
            let size = filled
                .saturating_mul(2)
                .min(max.saturating_add(1))
                .max(filled.saturating_add(1));
            let mut bigger = Zeroizing::new(vec![0u8; size]);
            bigger[..filled].copy_from_slice(&buf[..filled]);
            buf = bigger;
        }
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled > max {
        return Ok(None);
    }
    buf.truncate(filled);
    Ok(Some(buf))
}

/// Removes the temp files [`replace`] left in `dir` for its target `name`
/// (`.<name>.<pid>.<n>.tmp`), and those the JS vault's writes left
/// (`<name>.<pid>.<12 hex>.tmp`, freedom-browser's `vault.js`), then flushes
/// the directory if it removed any.
/// Only call it while nothing can be writing `name`: under the gate, with
/// no job running. Returns how many it removed.
pub fn remove_temps(dir: &Path, name: &str) -> std::io::Result<usize> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut removed = 0;
    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        if !file_name.to_str().is_some_and(|n| is_temp_of(n, name)) {
            continue;
        }
        // A directory or anything else under that name isn't ours: left.
        if !entry.file_type()?.is_file() {
            continue;
        }
        match std::fs::remove_file(entry.path()) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if removed > 0 {
        sync_dir(dir)?;
    }
    Ok(removed)
}

/// Whether `file_name` is a temp file [`create_temp`] makes for `name`,
/// `.<name>.<digits>.<digits>.tmp` exactly, or the JS vault's,
/// `<name>.<digits>.<12 hex digits>.tmp`.
fn is_temp_of(file_name: &str, name: &str) -> bool {
    let (own, rest) = match file_name.strip_prefix('.') {
        Some(rest) => (true, rest),
        None => (false, file_name),
    };
    let Some(rest) = rest
        .strip_prefix(name)
        .and_then(|r| r.strip_prefix('.'))
        .and_then(|r| r.strip_suffix(".tmp"))
    else {
        return false;
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let hex = |part: &str| {
        part.len() == 12
            && part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    match rest.split_once('.') {
        Some((pid, n)) => digits(pid) && if own { digits(n) } else { hex(n) },
        None => false,
    }
}

/// Creates `<target>.<pid>.<n>.tmp` exclusively in `dir`.
pub(crate) fn create_temp(dir: &Path, stem: &str) -> std::io::Result<(PathBuf, File)> {
    for attempt in 0u32..100 {
        let path = dir.join(format!("{stem}.{}.{attempt}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        // Read too: the check reads the file back through this handle.
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free temp file name"))
}

/// Flushes `dir`, so that the names last changed in it survive power loss
/// (design 0001, "Writes and durability"). Windows: std can't open a directory to flush
/// it, so nothing is done (best effort, as for [`sync_rename`]).
#[cfg(unix)]
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
pub fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoHooks;

    fn temp_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn replaces_atomically_with_private_mode() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("identity-vault.json");
        std::fs::write(&target, b"old").unwrap();
        let done = replace(
            &target,
            b"new",
            |staged| {
                assert_eq!(read_at_most(staged, 10).unwrap().unwrap(), b"new");
                Ok(())
            },
            || true,
            &NoHooks,
        )
        .unwrap();
        assert_eq!(done, Done::Durable);
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(temp_files(dir.path()).is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn a_failed_check_leaves_the_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("identity-vault.json");
        std::fs::write(&target, b"old").unwrap();
        let result = replace(
            &target,
            b"broken",
            |_| Err("does not decrypt".into()),
            || true,
            &NoHooks,
        );
        assert!(matches!(result, Err(WriteError::Check(_))));
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert!(temp_files(dir.path()).is_empty());
    }

    #[test]
    fn a_refused_commit_leaves_the_target_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("identity-vault.json");
        std::fs::write(&target, b"old").unwrap();
        let result = replace(&target, b"new", |_| Ok(()), || false, &NoHooks);
        assert!(matches!(result, Err(WriteError::Abandoned)));
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert!(temp_files(dir.path()).is_empty());
        assert_eq!(remove(&target, || false).unwrap(), None);
        assert!(target.exists());
    }

    /// A step's failure hook fires where the OS would fail that step: the
    /// rename's after the check and the commit gate, so a write the check
    /// refuses, or the gate abandons, still says so.
    #[test]
    fn the_rename_hook_fires_after_the_check_and_the_gate() {
        struct FailsRename;
        impl Hooks for FailsRename {
            fn fails(&self, step: Step) -> bool {
                step == Step::Rename
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("identity-vault.json");
        std::fs::write(&target, b"old").unwrap();
        let refused = replace(
            &target,
            b"new",
            |_| Err("does not decrypt".into()),
            || true,
            &FailsRename,
        );
        assert!(matches!(refused, Err(WriteError::Check(_))));
        let abandoned = replace(&target, b"new", |_| Ok(()), || false, &FailsRename);
        assert!(matches!(abandoned, Err(WriteError::Abandoned)));
        let failed = replace(&target, b"new", |_| Ok(()), || true, &FailsRename);
        assert!(
            matches!(&failed, Err(WriteError::Io(e)) if e.to_string() == "test hook: rename fails")
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert!(temp_files(dir.path()).is_empty());
    }

    #[test]
    fn remove_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("identity-vault.json");
        std::fs::write(&target, b"x").unwrap();
        assert_eq!(remove(&target, || true).unwrap(), Some(Done::Durable));
        assert!(!target.exists());
        assert_eq!(remove(&target, || true).unwrap(), Some(Done::Durable));
    }

    /// What was checked before a rename is checked again before each retry:
    /// the wait is long enough for a restore to put another file there.
    #[test]
    fn a_retried_rename_asks_again_first() {
        let held = || std::io::Error::from_raw_os_error(32);
        let is_held = |e: &std::io::Error| e.raw_os_error() == Some(32);
        // Refused once, then a no: not tried a second time.
        let mut tries = 0;
        let mut asked = 0;
        let done = tried_again(
            || {
                tries += 1;
                Err(held())
            },
            is_held,
            || {
                asked += 1;
                false
            },
        );
        assert!(matches!(done, Ok(false)));
        assert_eq!((tries, asked), (1, 1));
        // Refused twice: asked before the second try and the third.
        let (mut tries, mut asked) = (0, 0);
        let done = tried_again(
            || {
                tries += 1;
                if tries < 3 { Err(held()) } else { Ok(()) }
            },
            is_held,
            || {
                asked += 1;
                true
            },
        );
        assert!(matches!(done, Ok(true)));
        assert_eq!((tries, asked), (3, 2));
        // Another error is final, and the first try isn't asked about.
        let done = tried_again(
            || Err(std::io::Error::from_raw_os_error(2)),
            is_held,
            || panic!("asked"),
        );
        assert!(matches!(done, Err(e) if e.raw_os_error() == Some(2)));
    }

    /// The same of a whole write: a no at the retry leaves the target, and
    /// no temp file.
    #[cfg(windows)]
    #[test]
    fn a_held_write_called_off_leaves_the_target_untouched() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("identity-vault.json");
        std::fs::write(&target, b"old").unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&target)
            .unwrap();
        let write = replace_while(&target, b"new", |_| Ok(()), || true, || false, &NoHooks);
        drop(held);
        assert!(matches!(write, Err(WriteError::Abandoned)));
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert_eq!(temp_files(dir.path()), Vec::<String>::new());
    }

    /// #939: a program that holds the target for a moment only delays a
    /// write; one that keeps it fails the write, the target as it was.
    #[cfg(windows)]
    #[test]
    fn a_rename_over_a_held_file_is_tried_again() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("identity-vault.json");
        std::fs::write(&target, b"old").unwrap();
        // Read and write shared, not delete: what a scanner's handle does.
        let hold = || {
            OpenOptions::new()
                .read(true)
                .share_mode(3)
                .open(&target)
                .unwrap()
        };
        let write = || replace(&target, b"new", |_| Ok(()), || true, &NoHooks);
        let held = hold();
        assert!(matches!(write(), Err(WriteError::Io(_))));
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert_eq!(temp_files(dir.path()), Vec::<String>::new());
        let letting_go = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            drop(held);
        });
        assert!(write().is_ok());
        letting_go.join().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
    }

    #[test]
    fn leftover_temps_are_removed_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("identity-vault.json");
        std::fs::write(&target, b"vault").unwrap();
        // What a write killed before its rename leaves.
        let (left, file) = create_temp(dir.path(), ".identity-vault.json").unwrap();
        drop(file);
        std::fs::write(&left, b"an encrypted copy").unwrap();
        std::fs::write(dir.path().join(".identity-vault.json.1.2.tmp"), b"x").unwrap();
        // What freedom-browser's JS vault left.
        let js = dir.path().join("identity-vault.json.812.0a1b2c3d4e5f.tmp");
        std::fs::write(&js, b"an encrypted copy").unwrap();
        // Not ours: another target's, other shapes, a directory.
        let keep = [
            ".node-identity-journal.json.1.0.tmp",
            ".identity-vault.json.1.tmp",
            ".identity-vault.json.a.0.tmp",
            ".identity-vault.json.1.0.tmp.bak",
            "identity-vault.json.1.0.tmp",
            "identity-vault.json.1.0a1b2c3d4e5.tmp",
            "identity-vault.json.1.0A1B2C3D4E5F.tmp",
            "identity-vault.json.x.0a1b2c3d4e5f.tmp",
            ".identity-vault.json.1.0a1b2c3d4e5f.tmp",
            ".identity-vault.json..0.tmp",
        ];
        for name in keep {
            std::fs::write(dir.path().join(name), b"x").unwrap();
        }
        std::fs::create_dir(dir.path().join(".identity-vault.json.3.0.tmp")).unwrap();
        assert_eq!(remove_temps(dir.path(), "identity-vault.json").unwrap(), 3);
        assert!(!left.exists() && !js.exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"vault");
        for name in keep {
            assert!(dir.path().join(name).exists(), "{name}");
        }
        assert!(dir.path().join(".identity-vault.json.3.0.tmp").is_dir());
        assert_eq!(remove_temps(dir.path(), "identity-vault.json").unwrap(), 0);
        assert_eq!(
            remove_temps(&dir.path().join("missing"), "identity-vault.json").unwrap(),
            0
        );
    }

    #[test]
    fn a_secret_read_fills_one_buffer_and_keeps_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, b"0123456789").unwrap();
        let file = File::open(&path).unwrap();
        let bytes = read_secret_at_most(&file, 10).unwrap().unwrap();
        assert_eq!(&bytes[..], b"0123456789");
        // Sized from the length, one byte over to see the end: never grown.
        assert_eq!(bytes.capacity(), 11);
        let file = File::open(&path).unwrap();
        assert!(read_secret_at_most(&file, 9).unwrap().is_none());
        std::fs::write(&path, b"").unwrap();
        let file = File::open(&path).unwrap();
        assert!(read_secret_at_most(&file, 0).unwrap().unwrap().is_empty());
    }

    #[test]
    fn reads_only_regular_files_and_at_most_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"12345").unwrap();
        let read = |follow| match open_regular(&file, follow).unwrap() {
            Regular::File(f) => read_at_most(&f, 5).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(read(false).as_deref(), Some(&b"12345"[..]));
        assert_eq!(read(true).as_deref(), Some(&b"12345"[..]));
        // One byte over the bound: refused, however it got there.
        let Regular::File(f) = open_regular(&file, false).unwrap() else {
            panic!("not a file");
        };
        assert_eq!(read_at_most(&f, 4).unwrap(), None);
        assert!(matches!(
            open_regular(&dir.path().join("missing"), false).unwrap(),
            Regular::Missing
        ));
        assert!(matches!(
            open_regular(dir.path(), false).unwrap(),
            Regular::Other
        ));
    }

    /// #83: a FIFO (or a symlink) where a file should be is refused at
    /// once. A blocking open of a FIFO with no writer would wait forever.
    #[cfg(unix)]
    #[test]
    fn a_fifo_or_a_symlink_is_refused_without_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("identity-vault.json");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let (done, finished) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = done.send(matches!(open_regular(&path, false), Ok(Regular::Other)));
        });
        assert!(
            finished
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("open_regular blocked on a FIFO"),
        );
        // Followed or not, a FIFO is no regular file.
        assert!(matches!(open_regular(&fifo, true).unwrap(), Regular::Other));

        let target = dir.path().join("target");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            open_regular(&link, false).unwrap(),
            Regular::Other
        ));
        // Followed (Radicle's config, as JS reads it): the file it names.
        assert!(matches!(
            open_regular(&link, true).unwrap(),
            Regular::File(_)
        ));
        // Judged on the handle: once a regular file is open, whatever is
        // put at its path (here a FIFO) no longer matters.
        let vault = dir.path().join("vault");
        std::fs::write(&vault, b"contents").unwrap();
        let Regular::File(handle) = open_regular(&vault, false).unwrap() else {
            panic!("not a file");
        };
        std::fs::remove_file(&vault).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(&vault)
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(
            read_at_most(&handle, 100).unwrap().as_deref(),
            Some(&b"contents"[..])
        );

        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("nothing"), &dangling).unwrap();
        assert!(matches!(
            open_regular(&dangling, false).unwrap(),
            Regular::Other
        ));
        assert!(matches!(
            open_regular(&dangling, true).unwrap(),
            Regular::Missing
        ));
    }

    #[cfg(unix)]
    #[test]
    fn tighten_changes_mode_not_content() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("identity-vault.json");
        std::fs::write(&file, b"content").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(tighten(&file).unwrap());
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"content");
        assert!(!tighten(&file).unwrap(), "already 0600");

        // A symlink is left alone, and so is its target.
        let other = dir.path().join("other");
        std::fs::write(&other, b"x").unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert!(!tighten(&link).unwrap());
        assert_eq!(
            std::fs::metadata(&other).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(!tighten(&dir.path().join("missing")).unwrap());
    }
}
