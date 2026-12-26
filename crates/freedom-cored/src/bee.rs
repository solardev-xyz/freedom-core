//! Bee's keystore password released to antd (design 0013, 5.4c; PRF-7g):
//! the Bee lock, the hand-off directory and its leases, and
//! `nodes.bee_handoff`'s job; and #946's password adopted into the entry,
//! `nodes.adopt_bee_password`'s job (PRF-7h, [`adopt`]). The entry itself
//! is the secrets file's ([`crate::secrets::bee`]); the identity write is
//! `vault.rs`'s `job_node_write`.
//!
//! - **The Bee lock** ([`Locks`]): one per core, for every Bee data
//!   directory at once, rather than one per directory by its canonical path
//!   as the design has it: a canonical path depends on whether the
//!   directory exists yet (a write makes it), and on macOS and Windows a
//!   missing directory's path and its canonical one differ, so a hand-off
//!   and a write could key the same root apart. The hello has one Bee root,
//!   so nothing waits that wouldn't have. Every Bee request that reads or
//!   writes the two names takes it: `nodes.bee_handoff` and
//!   `nodes.adopt_bee_password` for their whole call, waiting within their
//!   key-store deadline; `nodes.write_identity`'s Bee form from before its
//!   recovery through the settlement after its commit, waiting at most
//!   [`WRITE_WAIT`] for it and for any live hand-off ([`wait_for_write`]),
//!   then `lock_held` with nothing changed. `nodes.bee_handoff_done` takes
//!   none: it reads no name.
//! - **The hand-off directory** is `run/ant-handoff/` under the Freedom
//!   root (the hello's `grant_root`), each directory `0700`, made when
//!   missing ([`Handoffs`]). A hand-off is a new `0600` file named
//!   `bee-<run>-<32 hex>`, holding the password and nothing else, as main's
//!   own `writePasswordFile` writes it. Main's own, on the no-key-store
//!   branch, are `password-<run>-<16 hex>`.
//! - **A live hand-off is a lease** (as amended after #570's review, round
//!   2): while one is live, the Bee write treats the lock as held. A hand-off
//!   of main's current run (the write's `run`; any run, when it names none)
//!   is live until its `done` or main's removal, across core restarts. One
//!   of another run is live while antd's own lock, `antd.lock` in the Bee
//!   root, is held (an antd runs there: an orphan of a killed main too), or
//!   while it is younger than the hand-off's deadline, 70 s, which bounds
//!   how long a dead main's hand-off holds writes off. A run id alone
//!   proves nothing. A held `antd.lock` is a lease by itself, file or no
//!   file. An orphan that read its password file and takes its lock only
//!   after a newer identity write is no risk, whatever its age: antd
//!   v0.5.77 reads `swarm.key` only under its lock, and exits on a password
//!   that doesn't open it (design 0013, 5.4c, after #570's round 3).
//! - **The sweep** removes what is stale (another run's hand-off past both,
//!   and anything that is no hand-off), through the directory's handle,
//!   following no link: first at each `bee_handoff`, whatever it answers,
//!   and at each Bee identity write that names main's `run`, in the same
//!   pass that looks for a lease ([`Handoffs::scan`]). The pass reads the
//!   directory as it comes and stops at its deadline; a write whose pass
//!   doesn't finish fails closed.
//! - **Bound to what it checked:** the directory's identity is recorded at
//!   this core's first check, and every later open by path must find it
//!   again; the path answered to main is checked to name the file made.
//!   The Freedom root must be writable by no other account, so none can
//!   rename `run/` in it.

use std::cell::Cell;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use fc_protocol::secret::SecretBytes;
use fc_store::anchor::{Dir, Resolve};
use fc_store::fsx::Regular;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::secrets::bee::{Found, Keystore};
use crate::secrets::{self, Gate, Secrets};

/// How long a Bee identity write waits for the Bee lock and any live
/// hand-off's lease before it answers `lock_held` (design 0013, "The Bee
/// lock"), so a key-store prompt inside a hand-off never holds the vault's
/// worker longer than that.
pub const WRITE_WAIT: Duration = Duration::from_secs(5);
/// How often a waiting write looks at the leases again.
const LEASE_POLL: Duration = Duration::from_millis(50);
/// A hand-off claims its answer at least this long before its deadline,
/// so the reply goes before main's watchdog gives up on it; past it, the
/// file goes again and the loop answers `deadline`.
pub const CLAIM_MARGIN: Duration = Duration::from_secs(2);
/// #946's seal, under the Bee root's `keys/`: removed by every Bee write.
pub const SEAL: &str = "keystore-password.sealed";
/// The node's config in the Bee root, whose `password:` line an adoption
/// `from_config` reads.
const CONFIG: &str = "config.yaml";
const RUN_DIR: &str = "run";
const HANDOFF_DIR: &str = "ant-handoff";
/// The core's hand-offs and main's: the prefix, and the hex digits after
/// the run.
const CORE_FORM: (&str, usize) = ("bee-", 32);
const MAIN_FORM: (&str, usize) = ("password-", 16);

/// Main's run id, in the intent journal's form (the reference's
/// `ID_PATTERN`): 8 to 64 of `[A-Za-z0-9_-]`.
pub fn valid_run(run: &str) -> bool {
    (8..=64).contains(&run.len())
        && run
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The run of a hand-off named `name` in `form`, if it is one.
fn run_of<'a>(name: &'a str, (prefix, digits): (&str, usize)) -> Option<&'a str> {
    let rest = name.strip_prefix(prefix)?;
    let cut = rest.len().checked_sub(digits + 1)?;
    let (run, tail) = rest.split_at(cut);
    let tail = tail.strip_prefix('-')?;
    (valid_run(run) && lower_hex(tail, digits)).then_some(run)
}

/// Whether `name` is a hand-off of any run, the core's or main's.
#[cfg(test)]
fn is_handoff(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        run_of(name, CORE_FORM)
            .or(run_of(name, MAIN_FORM))
            .is_some()
    })
}

/// Whether `name` is a hand-off of `run`, the core's or main's.
#[cfg(test)]
fn of_run(name: &OsStr, run: &str) -> bool {
    name.to_str().is_some_and(|name| {
        run_of(name, CORE_FORM) == Some(run) || run_of(name, MAIN_FORM) == Some(run)
    })
}

/// The Bee lock (see the module documentation).
#[derive(Default)]
pub struct Locks {
    held: Mutex<bool>,
    freed: Condvar,
}

/// The Bee lock, held until dropped.
pub struct Held {
    locks: Arc<Locks>,
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Ok(mut held) = self.locks.held.lock() {
            *held = false;
        }
        self.locks.freed.notify_all();
    }
}

impl Locks {
    pub fn new() -> Arc<Locks> {
        Arc::new(Locks::default())
    }

    /// The Bee lock, waiting for it until `until`: `None` if it was still
    /// held then.
    pub fn acquire(self: &Arc<Self>, until: Instant) -> Option<Held> {
        let mut held = self.held.lock().ok()?;
        loop {
            if !*held {
                *held = true;
                return Some(Held {
                    locks: Arc::clone(self),
                });
            }
            let left = until.checked_duration_since(Instant::now())?;
            held = self.freed.wait_timeout(held, left).ok()?.0;
        }
    }
}

/// The hand-off directory, `run/ant-handoff/` under the Freedom root.
///
/// **Bound to the directories it checked** (#570's review, round 2): the
/// directory's identity (Unix: device and inode; Windows: the volume serial
/// and file index) is recorded the first time this core opens and checks
/// it, and every later open by path (a lease scan, a sweep, `done`, and the
/// path handed to antd) must find the same one, or fails closed
/// ([`is_moved`]): a write then answers `lock_held`, `done` `storage`, and
/// the lease stays where it was.
#[derive(Debug)]
pub struct Handoffs {
    root: PathBuf,
    seen: Mutex<Option<(u64, u128)>>,
}

/// The hand-off directory found at its path isn't the one this core
/// opened and checked (renamed or replaced since), or is gone.
#[derive(Debug)]
struct Moved;

impl std::fmt::Display for Moved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the hand-off directory isn't the one this core checked")
    }
}

impl std::error::Error for Moved {}

fn moved() -> std::io::Error {
    std::io::Error::other(Moved)
}

/// Whether `error` says the hand-off directory moved ([`Handoffs`]).
pub fn is_moved(error: &std::io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Moved>())
}

/// What a scan of the hand-off directory found ([`Handoffs::scan`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scan {
    /// Every entry seen, and none a live hand-off.
    Clear,
    /// Every entry seen, and one a live hand-off: a lease.
    Live,
    /// The deadline came first: what wasn't seen may hold a lease.
    Unfinished,
}

/// How a scan judged one entry.
enum Judged {
    /// A live hand-off: a lease.
    Lease,
    /// A stale hand-off, or anything that isn't a hand-off: no lease, and
    /// the sweep may remove it.
    Stale,
}

/// A hand-off made: the directory it was made in (as checked), its name,
/// the path main hands antd, and the file, open, to bind the path to it.
struct Written {
    dir: Dir,
    name: std::ffi::OsString,
    path: PathBuf,
    file: std::fs::File,
}

/// How old another run's hand-off must be before it can be stale: the
/// key-store class's deadline, the hand-off's own (design 0013, T5). It
/// bounds how long a dead main's hand-off holds identity writes off; it
/// proves nothing about an orphaned antd, which no age can (one suspended
/// between reading `--password-file` and taking `antd.lock`, or a clock
/// jump). Such an orphan is safe by antd v0.5.77's own order: it reads
/// `swarm.key` only under the lock, and exits when the password it read
/// doesn't open it (design 0013, 5.4c).
fn lease_age() -> Duration {
    Duration::from_millis(
        fc_protocol::methods::Deadline::KeyStore
            .default_ms()
            .unwrap_or(70_000),
    )
}

impl Handoffs {
    /// Under the Freedom root `root`, the hello's `grant_root`.
    pub fn new(root: PathBuf) -> Handoffs {
        Handoffs {
            root,
            seen: Mutex::new(None),
        }
    }

    /// The directory's path.
    pub fn dir(&self) -> PathBuf {
        self.root.join(RUN_DIR).join(HANDOFF_DIR)
    }

    /// The directory, opened through its parents' handles, through no
    /// symlink below the Freedom root; made (`0700`) with `create`. `None`
    /// when missing and not made, before this core first checked one.
    ///
    /// - **The Freedom root** must be this account's and writable by no
    ///   one else, so another account can't rename `run/` in it: one that
    ///   group or other may write is narrowed to `0700` through its handle,
    ///   and refused if that doesn't hold ([`root_checked`]).
    /// - **`run/` and `ant-handoff/`** are managed, as main's `openDir`
    ///   manages them: each must be this account's, and is narrowed to
    ///   `0700` when group or other have any access ([`owner_only`]).
    /// - **The identity** the directory had at this core's first check must
    ///   be the one it has now; otherwise, or once it is gone, [`moved`].
    fn open(&self, create: bool) -> std::io::Result<Option<Dir>> {
        let recorded = *self
            .seen
            .lock()
            .map_err(|_| std::io::Error::other("the hand-off record's lock"))?;
        let missing = || {
            if recorded.is_some() {
                Err(moved())
            } else {
                Ok(None)
            }
        };
        let Some(top) = Dir::open_root(&self.root, Resolve::Follow)? else {
            return missing();
        };
        root_checked(&top)?;
        let Some(run) = top.child(OsStr::new(RUN_DIR), create)? else {
            return missing();
        };
        owner_only(&run)?;
        let Some(dir) = run.child(OsStr::new(HANDOFF_DIR), create)? else {
            return missing();
        };
        owner_only(&dir)?;
        let identity = dir.identity()?;
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| std::io::Error::other("the hand-off record's lock"))?;
        match *seen {
            Some(known) if known != identity => return Err(moved()),
            Some(_) => {}
            None => *seen = Some(identity),
        }
        Ok(Some(dir))
    }

    /// One entry, as a lease or not (design 0013, "A live hand-off is a
    /// lease", as amended after #570's round 2):
    /// - **a hand-off of `run`,** the core's or main's: a lease until its
    ///   `done` or main's removal, across core restarts;
    /// - **any hand-off, when the caller names no run:** a lease, since it
    ///   could be the current run's;
    /// - **another run's hand-off:** a lease while antd's lock is held
    ///   (`antd_held`: an antd runs on the Bee root, an orphan of a killed
    ///   main included), and while it is younger than [`lease_age`]; stale
    ///   once both are past. One that can't be judged is a lease;
    /// - **anything else** (a name that is no hand-off, a hand-off name
    ///   that isn't a regular file): no lease.
    fn judge(dir: &Dir, name: &OsStr, run: Option<&str>, antd_held: bool) -> Judged {
        let Some(text) = name.to_str() else {
            return Judged::Stale;
        };
        let Some(of) = run_of(text, CORE_FORM).or(run_of(text, MAIN_FORM)) else {
            return Judged::Stale;
        };
        match run {
            None => return Judged::Lease,
            Some(run) if of == run => return Judged::Lease,
            Some(_) if antd_held => return Judged::Lease,
            Some(_) => {}
        }
        let file = match dir.open_regular(name, false) {
            Ok(Regular::File(file)) => file,
            Ok(Regular::Missing | Regular::Other) => return Judged::Stale,
            Err(_) => return Judged::Lease,
        };
        let age = file
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| std::time::SystemTime::now().duration_since(modified).ok());
        match age {
            Some(age) if age >= lease_age() => Judged::Stale,
            // Younger, from the future, or unreadable: still a lease.
            _ => Judged::Lease,
        }
    }

    /// One pass over the directory, read as it comes ([`Dir::visit`]) and
    /// bounded by `until`, checked before each entry: each entry judged
    /// ([`Handoffs::judge`]), and with `sweep` each stale one removed (a
    /// directory with what is in it, never past its mount, its removal
    /// stopping at `until` too), through the directory's handle, following
    /// no link. A pass the deadline cuts short is [`Scan::Unfinished`]: what
    /// it didn't see may hold a lease, so a write fails closed on it, and
    /// the next sweep goes on where this one stopped.
    pub fn scan(
        &self,
        run: Option<&str>,
        antd_held: bool,
        sweep: bool,
        until: Instant,
    ) -> std::io::Result<Scan> {
        let Some(dir) = self.open(false)? else {
            return Ok(Scan::Clear);
        };
        let mut live = false;
        let mut cut = false;
        let mut removed = 0usize;
        let complete = dir.visit(&mut |name| {
            crate::testhooks::sweep_entry();
            if Instant::now() >= until {
                cut = true;
                return std::ops::ControlFlow::Break(());
            }
            match Self::judge(&dir, name, run, antd_held) {
                Judged::Lease => {
                    live = true;
                    // With nothing to sweep, the first lease decides.
                    if !sweep {
                        return std::ops::ControlFlow::Break(());
                    }
                }
                Judged::Stale if sweep => {
                    let mut each = || {
                        crate::testhooks::sweep_entry();
                        if Instant::now() >= until {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "the sweep's deadline",
                            ))
                        } else {
                            Ok(())
                        }
                    };
                    match dir.remove_tree_within(name, &mut each) {
                        Ok(true) => removed += 1,
                        Ok(false) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                            cut = true;
                            return std::ops::ControlFlow::Break(());
                        }
                        Err(e) => crate::log::warn(
                            "could not remove a stale hand-off",
                            serde_json::json!({ "error": e.kind().to_string() }),
                        ),
                    }
                }
                Judged::Stale => {}
            }
            std::ops::ControlFlow::Continue(())
        })?;
        if removed > 0 {
            crate::log::info(
                "swept stale hand-offs",
                serde_json::json!({ "count": removed }),
            );
        }
        Ok(if cut {
            crate::log::info(
                "the hand-off scan stopped at its deadline; the next one goes on",
                serde_json::json!({}),
            );
            Scan::Unfinished
        } else if live {
            Scan::Live
        } else if complete {
            Scan::Clear
        } else {
            // Stopped early without a lease or the deadline: can't be.
            Scan::Unfinished
        })
    }

    /// A new hand-off of `run` holding `password`: a `0600` file made new
    /// in the directory (made `0700` if missing), through its handle.
    fn write(&self, run: &str, password: &[u8]) -> std::io::Result<Written> {
        use std::io::Write as _;
        let dir = self
            .open(true)?
            .ok_or_else(|| std::io::Error::other("the Freedom root is gone"))?;
        let mut random = [0u8; 16];
        rand_core::TryRng::try_fill_bytes(&mut crate::rng::OsRng, &mut random)
            .map_err(|_| std::io::Error::other("the OS's RNG failed"))?;
        let mut name = String::with_capacity(CORE_FORM.0.len() + run.len() + 33);
        name.push_str(CORE_FORM.0);
        name.push_str(run);
        name.push('-');
        for byte in random {
            name.push_str(&format!("{byte:02x}"));
        }
        let name = std::ffi::OsString::from(name);
        let written = (|| {
            let mut file = dir.create_new(&name)?;
            file.write_all(password)?;
            file.sync_all()?;
            Ok::<_, std::io::Error>(file)
        })();
        match written {
            Ok(file) => Ok(Written {
                path: dir.path(&name),
                dir,
                name,
                file,
            }),
            Err(e) => {
                let _ = dir.unlink(&name);
                Err(e)
            }
        }
    }

    /// Whether the path main will hand antd still names the file made:
    /// the directory at its path is the one checked, and its entry is that
    /// file. Anything else, the path is never answered.
    fn bound(&self, written: &Written) -> std::io::Result<()> {
        let dir = self.open(false)?.ok_or_else(moved)?;
        if dir.same_file(&written.file, &written.name)? {
            Ok(())
        } else {
            Err(moved())
        }
    }

    /// `nodes.bee_handoff_done`: the core's hand-off at `handoff` removed,
    /// through the directory's handle, following no link. One already gone,
    /// or a directory never checked and gone, is success; a directory moved
    /// since this core checked it is `Err(Some(moved))`, and the lease
    /// stays. `Err(None)` when `handoff` isn't a path of the core's
    /// hand-offs in this directory.
    pub fn done(&self, handoff: &Path) -> Result<(), Option<std::io::Error>> {
        let name = handoff.file_name().ok_or(None)?;
        if handoff.parent() != Some(self.dir().as_path())
            || name.to_str().and_then(|n| run_of(n, CORE_FORM)).is_none()
        {
            return Err(None);
        }
        match self.open(false) {
            Ok(Some(dir)) => dir.unlink(name).map(|_| ()).map_err(Some),
            Ok(None) => Ok(()),
            Err(e) => Err(Some(e)),
        }
    }

    /// Removes a hand-off this core made but never answered, through the
    /// directory it was made in.
    fn take_back(written: &Written) {
        if let Err(e) = written.dir.unlink(&written.name) {
            crate::log::warn(
                "could not remove an unanswered hand-off; the next stale sweep does",
                serde_json::json!({ "error": e.kind().to_string() }),
            );
        }
    }
}

/// A managed directory, as main's `private-files.js` judges one: this
/// account's, and `0700` once narrowed. Narrowed through its handle only
/// when group or other have any access, and refused when it isn't ours or
/// is still open after that. Windows: its ACL is inherited, nothing to do.
#[cfg(unix)]
fn owner_only(dir: &Dir) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let file = std::fs::File::from(dir.as_fd().try_clone_to_owned()?);
    let metadata = file.metadata()?;
    if metadata.uid() != rustix::process::getuid().as_raw() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "a hand-off directory owned by another account",
        ));
    }
    if metadata.mode() & 0o077 == 0 {
        return Ok(());
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    if file.metadata()?.mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "a hand-off directory still open to other accounts",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn owner_only(_dir: &Dir) -> std::io::Result<()> {
    Ok(())
}

/// The Freedom root, as the hand-off directory's parent: this account's,
/// and writable by no other, so another account can't rename `run/` in it
/// (#570's review, round 2). One that group or other may write is narrowed
/// to `0700` through its handle (an owner-only mode, which a confined
/// `serve` may set, 0017's C4), and refused if it isn't ours or that
/// doesn't hold. Windows: the per-user ACL, inherited, as for every file.
#[cfg(unix)]
fn root_checked(top: &Dir) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let file = std::fs::File::from(top.as_fd().try_clone_to_owned()?);
    let metadata = file.metadata()?;
    if metadata.uid() != rustix::process::getuid().as_raw() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "a Freedom root owned by another account",
        ));
    }
    if metadata.mode() & 0o022 == 0 {
        return Ok(());
    }
    file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    if file.metadata()?.mode() & 0o022 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "a Freedom root other accounts can still write",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn root_checked(_top: &Dir) -> std::io::Result<()> {
    Ok(())
}

/// `keys/swarm.key` under the Bee root `top` (opened by the caller), as
/// the core reads it now: its digest, or absent. A `swarm.key` that isn't
/// a regular file, or larger than a node file, or a `keys` that is a
/// symlink, is an error: the root is unreadable, and nothing is settled.
pub fn keystore_now(top: Option<&Dir>) -> std::io::Result<Keystore> {
    let Some(top) = top else {
        return Ok(Keystore::NoRoot);
    };
    Ok(keystore_of(keystore_bytes(top)?.as_deref()))
}

/// `keys/swarm.key`'s bytes under the Bee root `top`, read through its
/// handle as [`keystore_now`] reads them: `None` when there is none, an
/// error as there.
fn keystore_bytes(top: &Dir) -> std::io::Result<Option<Vec<u8>>> {
    let target = top.location().join("keys").join("swarm.key");
    let Some((dir, name)) = top.under(&target, false)? else {
        return Ok(None);
    };
    match dir.open_regular(&name, false)? {
        Regular::Missing => Ok(None),
        Regular::Other => Err(std::io::Error::other("swarm.key isn't a regular file")),
        Regular::File(file) => fc_store::fsx::read_at_most(&file, crate::journal::MAX_FILE)?
            .map(Some)
            .ok_or_else(|| std::io::Error::other("swarm.key is too large")),
    }
}

/// The keystore whose bytes are `bytes` (`None`: there is none, in a root
/// the core reads).
fn keystore_of(bytes: Option<&[u8]>) -> Keystore {
    match bytes {
        Some(bytes) => Keystore::Digest(
            Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        ),
        None => Keystore::Absent,
    }
}

/// What a Bee identity write and a hand-off share: the locks, the
/// directory (once the hello has named the Freedom root), and the secrets
/// file over the key store.
#[derive(Clone)]
pub struct Bee {
    pub locks: Arc<Locks>,
    pub handoffs: Option<Arc<Handoffs>>,
    pub secrets: Option<Arc<Secrets>>,
}

/// Whether an antd holds its lock in the Bee root `data_dir`, opened as a
/// write opens it (following a link at the root itself: a linked data
/// directory is where antd runs, and where the write writes), and tried
/// as the profile move tries it ([`crate::profile::preconditions::
/// antd_lock_held`]). No root: no antd. One that can't be tried is held:
/// the caller fails closed.
fn antd_held(data_dir: &Path) -> bool {
    match Dir::open_root(data_dir, Resolve::Follow) {
        Ok(None) => false,
        Ok(Some(top)) => crate::profile::preconditions::antd_lock_held(&top).unwrap_or(true),
        Err(_) => true,
    }
}

/// Why a Bee identity write didn't get the lock.
#[derive(Debug, PartialEq, Eq)]
pub enum Wait {
    /// Held, or a hand-off's lease live, past [`WRITE_WAIT`].
    Held,
    /// The hand-off directory can't be read: no lease can be ruled out.
    Storage(&'static str),
}

/// A Bee identity write's wait (design 0013, "The Bee lock" and "A live
/// hand-off is a lease"): the Bee lock, antd's lock in `data_dir` free,
/// and no live hand-off, at most [`WRITE_WAIT`] for all three. Each look
/// is one bounded scan of the hand-off directory ([`Handoffs::scan`]),
/// which with main's `run` also sweeps what is stale. A scan the bound
/// cuts short, or a directory that moved since this core checked it,
/// fails closed: `lock_held`. The Bee lock comes back held; the caller
/// keeps it through the settlement after its commit, and takes antd's own
/// lock for good once its recovery has run ([`take_antd`]).
pub fn wait_for_write(bee: &Bee, data_dir: &Path, run: Option<&str>) -> Result<Held, Wait> {
    let until = Instant::now() + WRITE_WAIT;
    loop {
        let held = bee.locks.acquire(until).ok_or(Wait::Held)?;
        let antd = antd_held(data_dir);
        let scan = match &bee.handoffs {
            None => Scan::Clear,
            Some(handoffs) => match handoffs.scan(run, antd, run.is_some(), until) {
                Ok(scan) => scan,
                Err(e) if is_moved(&e) => return Err(Wait::Held),
                Err(e) => return Err(Wait::Storage(secrets::io_kind(&e))),
            },
        };
        match scan {
            Scan::Clear if !antd => return Ok(held),
            Scan::Unfinished => return Err(Wait::Held),
            Scan::Clear | Scan::Live => {}
        }
        drop(held);
        let left = until
            .checked_duration_since(Instant::now())
            .ok_or(Wait::Held)?;
        std::thread::sleep(left.min(LEASE_POLL));
    }
}

/// antd's own lock in a Bee write's root `top` (opened, and made if
/// missing, as the write opens it), taken and kept until the returned file
/// is dropped (design 0013, 5.4c, after #570's round 4;
/// [`crate::profile::preconditions::take_antd_lock`]). The write holds it
/// from before it reads `swarm.key` through the install, the settlement
/// and the fold: an antd that would start meanwhile (an orphan that read a
/// keystore-less start's password, resuming while `swarm.key` is still
/// absent, included) fails its own `try_lock` and exits, so no antd comes
/// to run on an identity of its own while the write's keystore lands.
/// `None` while an antd holds it, or when it can't be tried: the write
/// fails closed (`lock_held`).
pub fn take_antd(top: &Dir) -> Option<std::fs::File> {
    let taken = crate::profile::preconditions::take_antd_lock(top).ok()?;
    crate::testhooks::secrets_step("bee-antd-taken");
    taken
}

/// A hand-off's job, for the Bee thread: its reply, or none once the loop
/// answered the request.
pub type Job = Box<dyn FnOnce() -> Option<Zeroizing<Vec<u8>>> + Send>;

/// The Bee thread: `nodes.bee_handoff`'s and `nodes.adopt_bee_password`'s
/// jobs, one at a time, off the vault's worker, so a key-store prompt at
/// Ant's start never holds an unlock behind it (design 0013, T5). Each
/// reply goes back to the loop.
pub struct Worker {
    jobs: std::sync::mpsc::SyncSender<(u64, Job)>,
}

impl Worker {
    /// Its jobs write the hand-off's and the Bee node's files, so the thread
    /// keeps `gate` until it ends.
    pub fn spawn(
        events: std::sync::mpsc::Sender<crate::serve::Event>,
        gate: crate::gate::Held,
    ) -> std::io::Result<Worker> {
        // The vault holds at most MAX_BEE_JOBS at once.
        let (jobs, queue) = std::sync::mpsc::sync_channel::<(u64, Job)>(16);
        std::thread::Builder::new()
            .name("bee".into())
            .spawn(crate::gate::holding(gate, move || {
                let _notice = crate::transport::DeathNotice::new(events.clone(), "bee");
                for (id, job) in queue {
                    let reply = job();
                    if events
                        .send(crate::serve::Event::BeeDone(id, reply))
                        .is_err()
                    {
                        return;
                    }
                }
            }))?;
        Ok(Worker { jobs })
    }

    /// Queues request `id`'s job. False if the thread is gone.
    pub fn submit(&self, id: u64, job: Job) -> bool {
        self.jobs.send((id, job)).is_ok()
    }
}

/// The secrets file, where a key store offers the `Unattended` key. With
/// no key store at all (none on this OS, or a definitive `unavailable` this
/// start), a definitive `unavailable`, which puts main on #946's path
/// ("Where the core has no key store"), whatever the file holds.
fn key_store(bee: &Bee) -> Result<&Arc<Secrets>, secrets::Error> {
    let gone = secrets::Error::KeyStore;
    let secrets = bee
        .secrets
        .as_ref()
        .ok_or_else(|| gone(crate::keystore::unavailable("unsupported")))?;
    if !secrets
        .capabilities()
        .offers(fc_keystore::Policy::Unattended)
    {
        return Err(gone(match secrets.unavailable() {
            Some(why) => fc_keystore::KeyStoreError::Unavailable(why),
            None => crate::keystore::unavailable("unsupported"),
        }));
    }
    Ok(secrets)
}

/// `nodes.bee_handoff { data_dir, run }`, admitted.
pub struct HandoffRequest {
    pub data_dir: PathBuf,
    pub run: String,
}

/// Why a hand-off has no file.
#[derive(Debug)]
pub enum HandoffError {
    /// The keystore has no entry: main adopts what it can, then asks again.
    NotFound,
    /// The secrets file or the key store (`key_store_*`, `storage`).
    Secrets(secrets::Error),
    /// The Bee root or the hand-off directory (a storage error's kind).
    Storage(&'static str),
    /// A committed Bee identity write isn't installed yet: nothing is read
    /// or settled until recovery has run.
    PendingRecovery,
    /// The Bee lock wasn't free before the deadline.
    Deadline,
    /// The loop answered first (its deadline, a cancel): no file is left.
    Abandoned,
}

/// `nodes.bee_handoff`'s job, off the vault's worker (design 0013, "At
/// each Ant start"): the sweep, then under the Bee lock (waited for until
/// `until`) the keystore as it is now, its entry (settled, or minted for a
/// keystore-less start), and a new hand-off holding its password. `claim`
/// is asked once the file is written: refused (the loop answered the
/// request already), the file goes again. The password lives in wiped
/// buffers, and only in the file once written.
pub fn handoff(
    bee: &Bee,
    identity_dir: &Path,
    request: &HandoffRequest,
    until: Instant,
    claim: &dyn Fn() -> bool,
) -> Result<PathBuf, HandoffError> {
    let handoffs = bee
        .handoffs
        .as_ref()
        .ok_or(HandoffError::Storage("no_root"))?;
    // First, whatever it answers, and within the time a write would give
    // it, so the key-store work keeps the rest of the deadline. What it
    // finds is no answer's business: a hand-off's own file is a new one.
    let antd = antd_held(&request.data_dir);
    let swept = handoffs.scan(
        Some(&request.run),
        antd,
        true,
        until.min(Instant::now() + WRITE_WAIT),
    );
    if let Err(e) = swept {
        crate::log::warn(
            "could not sweep the hand-off directory",
            serde_json::json!({ "error": e.to_string() }),
        );
    }
    let held = bee.locks.acquire(until).ok_or(HandoffError::Deadline)?;
    crate::testhooks::secrets_step("bee-handoff-locked");
    // A committed write's keystore that isn't installed yet: settling now
    // would take its `.next` off.
    if crate::journal::pending_bee_root(identity_dir).is_some() {
        return Err(HandoffError::PendingRecovery);
    }
    let top = Dir::open_root(&request.data_dir, Resolve::Follow)
        .map_err(|e| HandoffError::Storage(secrets::io_kind(&e)))?;
    let keystore =
        keystore_now(top.as_ref()).map_err(|e| HandoffError::Storage(secrets::io_kind(&e)))?;
    drop(top);
    let secrets = key_store(bee).map_err(HandoffError::Secrets)?;
    let password: Zeroizing<Vec<u8>> = match secrets
        .bee_password(&keystore)
        .map_err(HandoffError::Secrets)?
    {
        Found::Password(password) => password,
        Found::NotFound => return Err(HandoffError::NotFound),
    };
    crate::testhooks::secrets_step("before-bee-handoff-file");
    let stored = |e: std::io::Error| {
        HandoffError::Storage(if is_moved(&e) {
            "handoff_moved"
        } else {
            secrets::io_kind(&e)
        })
    };
    let written = handoffs.write(&request.run, &password).map_err(stored)?;
    drop(password);
    crate::testhooks::secrets_step("after-bee-handoff-file");
    // The path main hands antd must still name the file made, in the
    // directory checked: otherwise it goes again, and no path is answered.
    if let Err(e) = handoffs.bound(&written) {
        Handoffs::take_back(&written);
        return Err(stored(e));
    }
    if !claim() {
        Handoffs::take_back(&written);
        // Past its claim time the worker stopped it itself, before the loop
        // answers at the deadline: that is the deadline's answer, not a
        // stop without one. Otherwise the loop answered it (its deadline, a
        // cancel).
        return Err(if Instant::now() >= until {
            HandoffError::Deadline
        } else {
            HandoffError::Abandoned
        });
    }
    drop(held);
    Ok(written.path)
}

/// What `nodes.adopt_bee_password` adopts (design 0013, "#946's seal, read
/// by the core"; T9).
pub enum AdoptForm {
    /// `{ record, password_b64 }`: #946's seal file's text as main read it,
    /// and the password main opened its ciphertext to (one or more bytes of
    /// UTF-8, checked at admission).
    Seal {
        record: String,
        password: SecretBytes,
    },
    /// `{ from_config: true }`: `config.yaml`'s `password:` line, which the
    /// core reads itself, so its password never enters main.
    Config,
}

/// `nodes.adopt_bee_password`, admitted.
pub struct AdoptRequest {
    pub data_dir: PathBuf,
    pub form: AdoptForm,
}

/// Why nothing was adopted: the keystore still has no entry, and nothing
/// was written (`not_found`, with `data.reason`; design 0013, amended for
/// PRF-7h).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The record isn't a seal, as `readSeal` parses one (and, the one
    /// deviation, one nested deeper than fc-json's 512 levels).
    NotASeal,
    /// No `config.yaml`, no `password` key in it, or a null one.
    NoLine,
    /// A line fc-bee leaves as it stands (`readConfigPassword`'s `raw`):
    /// Ant reads it, and main keeps it.
    LineForm,
    /// The record's digest isn't `swarm.key`'s as the core reads it now: a
    /// null one beside a keystore, or one beside none.
    OtherKeystore,
    /// One scrypt run with the password doesn't open `swarm.key` to its own
    /// `address`.
    WrongPassword,
    /// `swarm.key` changed between its check and the entry's write.
    KeystoreChanged,
    /// Longer than an entry holds (fc-keystore's 1 KiB).
    TooLong,
}

impl Refusal {
    /// `data.reason`.
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::NotASeal => "not_a_seal",
            Refusal::NoLine => "no_line",
            Refusal::LineForm => "line_form",
            Refusal::OtherKeystore => "other_keystore",
            Refusal::WrongPassword => "wrong_password",
            Refusal::KeystoreChanged => "keystore_changed",
            Refusal::TooLong => "too_long",
        }
    }

    /// The error's message: fixed text, never the password.
    pub fn message(self) -> &'static str {
        match self {
            Refusal::NotASeal => "The record isn't a seal",
            Refusal::NoLine => "config.yaml has no password",
            Refusal::LineForm => "config.yaml's password line isn't one the core decodes",
            Refusal::OtherKeystore => "The seal belongs to another keystore",
            Refusal::WrongPassword => "The password doesn't open the keystore",
            Refusal::KeystoreChanged => "The keystore changed after its password was checked",
            Refusal::TooLong => "The password is too long for the key store",
        }
    }
}

/// Why an adoption wrote no entry.
#[derive(Debug)]
pub enum AdoptError {
    /// What was offered isn't adopted ([`Refusal`]).
    Refused(Refusal),
    /// The secrets file or the key store (`key_store_*`, `storage`).
    Secrets(secrets::Error),
    /// The Bee root (a storage error's kind; `no_root` when it is missing).
    Storage(&'static str),
    /// A committed Bee identity write isn't installed yet.
    PendingRecovery,
    /// The Bee lock wasn't free before the deadline, or the claim time
    /// passed.
    Deadline,
    /// The loop answered first (its deadline, a cancel).
    Abandoned,
}

/// The password offered: the seal's, as main sent it, or the line's, as
/// fc-bee decoded it.
enum Offered<'a> {
    Seal(&'a str),
    Line(fc_bee::Password),
}

impl Offered<'_> {
    fn expose(&self) -> &str {
        match self {
            Offered::Seal(password) => password,
            Offered::Line(password) => password.expose(),
        }
    }
}

/// How the check at the entry's commit found `swarm.key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recheck {
    Unchecked,
    Same,
    Changed,
    Unreadable(&'static str),
}

/// `nodes.adopt_bee_password`'s job, off the vault's worker (design 0013,
/// "#946's seal, read by the core", T4, T9), all under the Bee lock (waited
/// for until `until`):
///
/// 1. **What is there:** nothing is read or settled while a committed Bee
///    write isn't installed (`pending_recovery`); the Bee root, opened once
///    (`storage`/`no_root` when missing), and `keys/swarm.key` read through
///    its handle; with no key store, the definitive `unavailable` that puts
///    main on #946's path.
/// 2. **Already adopted:** the keystore as it is now has an entry that
///    opens (the names settled as a hand-off settles them): `Ok`, nothing
///    written, no scrypt.
/// 3. **What is offered:** a record parsed as `readSeal` parses it (fc-bee),
///    whose digest must be `swarm.key`'s, or null where there is none; or
///    `config.yaml`'s line, read through the root's handle and decoded as
///    #946's serde_yaml rules decode it (fc-bee), never refused for its
///    keystore since it names none.
/// 4. **The password:** where there is a keystore, one scrypt run must open
///    it to its own `address`; where there is none, no scrypt runs.
/// 5. **The write:** `bee-keystore-password`, bound to the keystore's digest
///    or to none, and nothing else of Bee's, in one secrets write whose
///    commit is claimed only while `swarm.key`, read again through the
///    root's handle right before the rename, is still the one checked.
///
/// `abandoned` and `claim` are the job's control: the claim is asked once,
/// at the write's commit, or before answering when nothing is written.
pub fn adopt(
    bee: &Bee,
    identity_dir: &Path,
    request: &AdoptRequest,
    until: Instant,
    (abandoned, claim): (&dyn Fn() -> bool, &dyn Fn() -> bool),
) -> Result<(), AdoptError> {
    let held = bee.locks.acquire(until).ok_or(AdoptError::Deadline)?;
    crate::testhooks::secrets_step("bee-adopt-locked");
    // A committed write's keystore that isn't installed yet: settling now
    // would take its `.next` off, and an entry for the old one is no use.
    if crate::journal::pending_bee_root(identity_dir).is_some() {
        return Err(AdoptError::PendingRecovery);
    }
    let stored = |e: std::io::Error| AdoptError::Storage(secrets::io_kind(&e));
    // A missing root has neither the seal main read nor a line, and is no
    // ground to replace an entry (0001: nothing destructive is inferred
    // from a missing credential).
    let top = Dir::open_root(&request.data_dir, Resolve::Follow)
        .map_err(stored)?
        .ok_or(AdoptError::Storage("no_root"))?;
    let bytes = keystore_bytes(&top).map_err(stored)?;
    let keystore = keystore_of(bytes.as_deref());
    let secrets = key_store(bee).map_err(AdoptError::Secrets)?;
    if let Found::Password(_) = secrets.bee_entry(&keystore).map_err(AdoptError::Secrets)? {
        return answered(claim, until);
    }
    let refused = AdoptError::Refused;
    let offered = match &request.form {
        AdoptForm::Seal { record, password } => {
            let seal = fc_bee::SealRecord::parse(record).map_err(|_| refused(Refusal::NotASeal))?;
            if !seal.binds_to(bytes.as_deref()) {
                return Err(refused(Refusal::OtherKeystore));
            }
            Offered::Seal(
                password
                    .as_str()
                    .map_err(|_| AdoptError::Secrets(secrets::Error::Internal))?,
            )
        }
        AdoptForm::Config => Offered::Line(config_password(&top)?),
    };
    let password = offered.expose();
    if password.len() > fc_keystore::MAX_SECRET_BYTES {
        return Err(refused(Refusal::TooLong));
    }
    if let Some(bytes) = &bytes {
        if abandoned() {
            return Err(AdoptError::Abandoned);
        }
        if !opens(bytes, password) {
            return Err(refused(Refusal::WrongPassword));
        }
    }
    crate::testhooks::secrets_step("bee-adopt-checked");
    // At the commit: `swarm.key` again, through the same root, before the
    // claim (the reference's `KeystorePin::guard`, right before the commit).
    let recheck = Cell::new(Recheck::Unchecked);
    let commit = || {
        let now = match keystore_bytes(&top) {
            Ok(now) if keystore_of(now.as_deref()) == keystore => Recheck::Same,
            Ok(_) => Recheck::Changed,
            Err(e) => Recheck::Unreadable(secrets::io_kind(&e)),
        };
        recheck.set(now);
        now == Recheck::Same && claim()
    };
    let written = secrets.bee_adopt(
        &keystore,
        password.as_bytes(),
        &Gate {
            abandoned,
            claim: &commit,
        },
    );
    drop(offered);
    let result = match written {
        Ok(true) => Ok(()),
        // Bound after all: nothing written.
        Ok(false) => answered(claim, until),
        Err(secrets::Error::Abandoned) => Err(match recheck.get() {
            Recheck::Changed => refused(Refusal::KeystoreChanged),
            Recheck::Unreadable(kind) => AdoptError::Storage(kind),
            Recheck::Unchecked | Recheck::Same if Instant::now() >= until => AdoptError::Deadline,
            Recheck::Unchecked | Recheck::Same => AdoptError::Abandoned,
        }),
        Err(error) => Err(AdoptError::Secrets(error)),
    };
    drop(top);
    drop(held);
    result
}

/// An answer with nothing written, once claimed: past the claim time it is
/// the deadline's, and once the loop answered it is none.
fn answered(claim: &dyn Fn() -> bool, until: Instant) -> Result<(), AdoptError> {
    if claim() {
        Ok(())
    } else if Instant::now() >= until {
        Err(AdoptError::Deadline)
    } else {
        Err(AdoptError::Abandoned)
    }
}

/// `config.yaml`'s password under the Bee root `top`, read through its
/// handle (no link followed, at most a node file's 1 MiB) as main reads it
/// (`toString('utf-8')`) and decoded as `readConfigPassword` decodes it
/// (fc-bee). A file that isn't regular, or is larger, is a storage error.
fn config_password(top: &Dir) -> Result<fc_bee::Password, AdoptError> {
    let stored = |e: std::io::Error| AdoptError::Storage(secrets::io_kind(&e));
    let file = match top
        .open_regular(OsStr::new(CONFIG), false)
        .map_err(stored)?
    {
        Regular::File(file) => file,
        Regular::Missing => return Err(AdoptError::Refused(Refusal::NoLine)),
        Regular::Other => return Err(AdoptError::Storage("other")),
    };
    let bytes = fc_store::fsx::read_secret_at_most(&file, crate::journal::MAX_FILE)
        .map_err(stored)?
        .ok_or(AdoptError::Storage("other"))?;
    let text = utf8_lossy(&bytes);
    drop(bytes);
    match fc_bee::read_config_password(&text) {
        fc_bee::ConfigPassword::Value(password) => Ok(password),
        fc_bee::ConfigPassword::None => Err(AdoptError::Refused(Refusal::NoLine)),
        fc_bee::ConfigPassword::Raw(_) => Err(AdoptError::Refused(Refusal::LineForm)),
    }
}

/// `buffer.toString('utf-8')`: each maximal invalid sequence as U+FFFD, as
/// the WHATWG decoder Node uses, into one wiped buffer that never grows
/// (a replacement takes at most three bytes for each byte it stands for).
fn utf8_lossy(bytes: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(bytes.len().saturating_mul(3)));
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            text.push(char::REPLACEMENT_CHARACTER);
        }
    }
    text
}

/// Whether `password` opens the keystore `bytes` to the account its own
/// `address` names: one scrypt run, as the reference's `keystoreOpensWith`
/// (`Wallet.fromEncryptedJson`, then the address it declares, which must be
/// there). fc-keys' reader takes the form Freedom writes (scrypt with r 8,
/// p 1 and n at most 2^18, AES-128-CTR) and checks a declared address
/// itself.
fn opens(bytes: &[u8], password: &str) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let declared = serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .is_some_and(|keystore| {
            keystore
                .get("address")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|address| !address.is_empty())
        });
    declared && fc_keys::keystore::decrypt(text, password).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_off_names_are_read_by_their_run() {
        let run = "run-1234_abc";
        let core = format!("bee-{run}-{}", "0a".repeat(16));
        let main = format!("password-{run}-{}", "f1".repeat(8));
        assert!(of_run(OsStr::new(&core), run));
        assert!(of_run(OsStr::new(&main), run));
        assert!(is_handoff(OsStr::new(&core)) && is_handoff(OsStr::new(&main)));
        // Another run, even one this run's name begins or ends.
        assert!(!of_run(OsStr::new(&core), "run-1234"));
        assert!(!of_run(OsStr::new(&core), "1234_abc"));
        let longer = format!("bee-{run}-x-{}", "0a".repeat(16));
        assert!(!of_run(OsStr::new(&longer), run));
        assert!(is_handoff(OsStr::new(&longer)));
        // Not a hand-off: SEC-3f's own names, uppercase hex, short runs,
        // wrong digit counts, anything else.
        for name in [
            "password-0123456789abcdef".to_owned(),
            format!("bee-{run}-{}", "0A".repeat(16)),
            format!("bee-short-{}", "0a".repeat(16)),
            format!("bee-{run}-{}", "0a".repeat(8)),
            format!("password-{run}-{}", "0a".repeat(16)),
            "stray".to_owned(),
            ".tmp".to_owned(),
        ] {
            assert!(!is_handoff(OsStr::new(&name)), "{name}");
            assert!(!of_run(OsStr::new(&name), run), "{name}");
        }
        assert!(valid_run("abcdefgh") && valid_run(&"a".repeat(64)));
        assert!(!valid_run("abcdefg") && !valid_run(&"a".repeat(65)));
        assert!(!valid_run("abcd/efgh") && !valid_run("abcd.efgh"));
    }

    #[test]
    fn the_lock_waits_until_its_holder_drops_it() {
        let locks = Locks::new();
        let held = locks
            .acquire(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let start = Instant::now();
        assert!(
            locks
                .acquire(Instant::now() + Duration::from_millis(100))
                .is_none()
        );
        assert!(start.elapsed() >= Duration::from_millis(100));
        let waiter = {
            let locks = Arc::clone(&locks);
            std::thread::spawn(move || {
                locks
                    .acquire(Instant::now() + Duration::from_secs(10))
                    .is_some()
            })
        };
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
        assert!(waiter.join().unwrap());
        assert!(locks.acquire(Instant::now()).is_some());
    }
}
