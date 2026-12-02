//! Bee's keystore password released to antd (design 0013, 5.4c; PRF-7g):
//! the Bee lock, the hand-off directory and its leases, and
//! `nodes.bee_handoff`'s job. The entry itself is the secrets file's
//! ([`crate::secrets::bee`]); the identity write is `vault.rs`'s
//! `job_node_write`.
//!
//! - **The Bee lock** ([`Locks`]): one per core, for every Bee data
//!   directory at once, rather than one per directory by its canonical path
//!   as the design has it: a canonical path depends on whether the
//!   directory exists yet (a write makes it), and on macOS and Windows a
//!   missing directory's path and its canonical one differ, so a hand-off
//!   and a write could key the same root apart. The hello has one Bee root,
//!   so nothing waits that wouldn't have. Every Bee request that reads or
//!   writes the two names takes it: `nodes.bee_handoff` for its whole call, waiting within its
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
//! - **A live hand-off is a lease:** while a hand-off file of any run is in
//!   the directory, the Bee write treats the lock as held. The lease is the
//!   file, so it survives a core restart. It ends at `done`, at main's own
//!   removal, or at the sweep.
//! - **The sweep** removes every entry of the directory that isn't a
//!   hand-off of the request's run, the core's or main's, through the
//!   directory's handle, following no link: first at each `bee_handoff`,
//!   whatever it answers, and at each Bee identity write that names main's
//!   `run`, before it looks for a lease.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use fc_store::anchor::{Dir, Resolve};
use fc_store::fsx::Regular;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::secrets::bee::{Found, Keystore};
use crate::secrets::{self, Secrets};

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

/// Whether `name` is a hand-off of any run, the core's or main's: a lease.
fn is_handoff(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        run_of(name, CORE_FORM)
            .or(run_of(name, MAIN_FORM))
            .is_some()
    })
}

/// Whether `name` is a hand-off of `run`, the core's or main's: what the
/// sweep spares.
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
#[derive(Debug, Clone)]
pub struct Handoffs {
    root: PathBuf,
}

impl Handoffs {
    /// Under the Freedom root `root`, the hello's `grant_root`.
    pub fn new(root: PathBuf) -> Handoffs {
        Handoffs { root }
    }

    /// The directory's path.
    pub fn dir(&self) -> PathBuf {
        self.root.join(RUN_DIR).join(HANDOFF_DIR)
    }

    /// The directory, opened through its parents' handles, through no
    /// symlink below the Freedom root; made (`0700`) with `create`. `None`
    /// when missing and not made. `run/` and `ant-handoff/` are managed,
    /// as main's `openDir` manages them: each one that is already there
    /// must be this account's, and is narrowed to `0700` through its handle
    /// when group or other have any access; one that isn't ours, or stays
    /// open after that, is refused ([`owner_only`]).
    fn open(&self, create: bool) -> std::io::Result<Option<Dir>> {
        let Some(top) = Dir::open_root(&self.root, Resolve::Follow)? else {
            return Ok(None);
        };
        let Some(run) = top.child(OsStr::new(RUN_DIR), create)? else {
            return Ok(None);
        };
        owner_only(&run)?;
        let Some(dir) = run.child(OsStr::new(HANDOFF_DIR), create)? else {
            return Ok(None);
        };
        owner_only(&dir)?;
        Ok(Some(dir))
    }

    /// The sweep: every entry that isn't a hand-off of `run` removed
    /// (a directory with what is in it, never past its mount), through the
    /// directory's handle, following no link, until `until`: past it, the
    /// sweep stops between two removals and leaves the rest for the next
    /// one, so a large or slow tree never holds its caller (a write on the
    /// vault's worker) past its own bound. How many entries went. Failures
    /// are logged. What it leaves of another run is stale all the same: a
    /// write that names `run` doesn't count it as a lease ([`Handoffs::live`]).
    pub fn sweep(&self, run: &str, until: Instant) -> usize {
        let dir = match self.open(false) {
            Ok(Some(dir)) => dir,
            Ok(None) => return 0,
            Err(e) => {
                crate::log::warn(
                    "could not open the hand-off directory to sweep it",
                    serde_json::json!({ "error": e.kind().to_string() }),
                );
                return 0;
            }
        };
        let names = match dir.names() {
            Ok(names) => names,
            Err(e) => {
                crate::log::warn(
                    "could not list the hand-off directory",
                    serde_json::json!({ "error": e.kind().to_string() }),
                );
                return 0;
            }
        };
        let mut removed = 0;
        let mut stopped = false;
        for name in names.iter().filter(|name| !of_run(name, run)) {
            if Instant::now() >= until {
                stopped = true;
                break;
            }
            // After each entry it removes, a tree's removal stops at the
            // deadline.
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
                    stopped = true;
                    break;
                }
                Err(e) => crate::log::warn(
                    "could not remove another run's hand-off",
                    serde_json::json!({ "error": e.kind().to_string() }),
                ),
            }
        }
        if stopped {
            crate::log::info(
                "the hand-off sweep stopped at its deadline; the next sweep goes on",
                serde_json::json!({}),
            );
        }
        if removed > 0 {
            crate::log::info(
                "swept other runs' hand-offs",
                serde_json::json!({ "count": removed }),
            );
        }
        removed
    }

    /// Whether a live hand-off is in the directory, a lease on the Bee
    /// root: a hand-off file of `run`, the core's or main's, when the write
    /// names main's run; of any run otherwise. Another run's file belongs to
    /// a main that is gone, so for a write that names the current run it is
    /// stale whether or not its sweep got to it: its lease ends at that
    /// sweep (design 0013, "A live hand-off is a lease").
    pub fn live(&self, run: Option<&str>) -> std::io::Result<bool> {
        let Some(dir) = self.open(false)? else {
            return Ok(false);
        };
        Ok(dir.names()?.iter().any(|name| match run {
            Some(run) => of_run(name, run),
            None => is_handoff(name),
        }))
    }

    /// A new hand-off of `run` holding `password`: a `0600` file made new
    /// in the directory (made `0700` if missing), its path.
    fn write(&self, run: &str, password: &[u8]) -> std::io::Result<PathBuf> {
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
        let name = OsStr::new(&name);
        let written = (|| {
            let mut file = dir.create_new(name)?;
            file.write_all(password)?;
            file.sync_all()
        })();
        if let Err(e) = written {
            let _ = dir.unlink(name);
            return Err(e);
        }
        Ok(dir.path(name))
    }

    /// `nodes.bee_handoff_done`: the core's hand-off at `handoff` removed,
    /// through the directory's handle, following no link. One already gone,
    /// or a directory gone, is success. `Err(None)` when `handoff` isn't a
    /// path of the core's hand-offs in this directory.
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

    /// Removes a hand-off this core wrote but never answered.
    fn take_back(&self, handoff: &Path) {
        if let Err(Some(e)) = self.done(handoff) {
            crate::log::warn(
                "could not remove an unanswered hand-off; the next run's sweep does",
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

/// `keys/swarm.key` under the Bee root `top` (opened by the caller), as
/// the core reads it now: its digest, or absent. A `swarm.key` that isn't
/// a regular file, or larger than a node file, or a `keys` that is a
/// symlink, is an error: the root is unreadable, and nothing is settled.
pub fn keystore_now(top: Option<&Dir>) -> std::io::Result<Keystore> {
    let Some(top) = top else {
        return Ok(Keystore::NoRoot);
    };
    let target = top.location().join("keys").join("swarm.key");
    let Some((dir, name)) = top.under(&target, false)? else {
        return Ok(Keystore::Absent);
    };
    match dir.open_regular(&name, false)? {
        Regular::Missing => Ok(Keystore::Absent),
        Regular::Other => Err(std::io::Error::other("swarm.key isn't a regular file")),
        Regular::File(file) => {
            let bytes = fc_store::fsx::read_at_most(&file, crate::journal::MAX_FILE)?
                .ok_or_else(|| std::io::Error::other("swarm.key is too large"))?;
            let digest = Sha256::digest(&bytes);
            Ok(Keystore::Digest(
                digest.iter().map(|b| format!("{b:02x}")).collect(),
            ))
        }
    }
}

/// What a Bee identity write and a hand-off share: the locks, the
/// directory (once the hello has named the Freedom root), and the secrets
/// file over the key store.
#[derive(Clone)]
pub struct Bee {
    pub locks: Arc<Locks>,
    pub handoffs: Option<Handoffs>,
    pub secrets: Option<Arc<Secrets>>,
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
/// hand-off is a lease"): the Bee lock and no live hand-off,
/// at most [`WRITE_WAIT`] for both. With main's `run`, other runs'
/// hand-offs are swept first, each time it looks. The lock comes back
/// held; the caller keeps it through the settlement after its commit.
pub fn wait_for_write(bee: &Bee, run: Option<&str>) -> Result<Held, Wait> {
    let until = Instant::now() + WRITE_WAIT;
    loop {
        let held = bee.locks.acquire(until).ok_or(Wait::Held)?;
        let Some(handoffs) = &bee.handoffs else {
            return Ok(held);
        };
        if let Some(run) = run {
            handoffs.sweep(run, until);
        }
        match handoffs.live(run) {
            Ok(false) => return Ok(held),
            Ok(true) => {}
            Err(e) => return Err(Wait::Storage(secrets::io_kind(&e))),
        }
        drop(held);
        let left = until
            .checked_duration_since(Instant::now())
            .ok_or(Wait::Held)?;
        std::thread::sleep(left.min(LEASE_POLL));
    }
}

/// A hand-off's job, for the Bee thread: its reply, or none once the loop
/// answered the request.
pub type Job = Box<dyn FnOnce() -> Option<Zeroizing<Vec<u8>>> + Send>;

/// The Bee thread: `nodes.bee_handoff`'s jobs, one at a time, off the
/// vault's worker, so a key-store prompt at Ant's start never holds an
/// unlock behind it (design 0013, T5). Each reply goes back to the loop.
pub struct Worker {
    jobs: std::sync::mpsc::SyncSender<(u64, Job)>,
}

impl Worker {
    pub fn spawn(events: std::sync::mpsc::Sender<crate::serve::Event>) -> std::io::Result<Worker> {
        // The vault holds at most MAX_BEE_JOBS at once.
        let (jobs, queue) = std::sync::mpsc::sync_channel::<(u64, Job)>(16);
        std::thread::Builder::new()
            .name("bee".into())
            .spawn(move || {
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
            })?;
        Ok(Worker { jobs })
    }

    /// Queues request `id`'s job. False if the thread is gone.
    pub fn submit(&self, id: u64, job: Job) -> bool {
        self.jobs.send((id, job)).is_ok()
    }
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
    // it, so the key-store work keeps the rest of the deadline.
    handoffs.sweep(&request.run, until.min(Instant::now() + WRITE_WAIT));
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
    // No key store at all (none on this OS, or a definitive `unavailable`
    // this start): a definitive `unavailable`, which puts main on #946's
    // path ("Where the core has no key store"), whatever the file holds.
    let gone = |why| HandoffError::Secrets(secrets::Error::KeyStore(why));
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
    let password: Zeroizing<Vec<u8>> = match secrets
        .bee_password(&keystore)
        .map_err(HandoffError::Secrets)?
    {
        Found::Password(password) => password,
        Found::NotFound => return Err(HandoffError::NotFound),
    };
    crate::testhooks::secrets_step("before-bee-handoff-file");
    let path = handoffs
        .write(&request.run, &password)
        .map_err(|e| HandoffError::Storage(secrets::io_kind(&e)))?;
    drop(password);
    crate::testhooks::secrets_step("after-bee-handoff-file");
    if !claim() {
        handoffs.take_back(&path);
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
    Ok(path)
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
