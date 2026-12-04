//! OS confinement (design 0010): each service confines itself once, on its
//! main thread **while it is the process's only thread**, after its lock
//! and its directories are open, and before it starts another thread or
//! reads any untrusted input.
//!
//! [`confine`] applies a [`Policy`] with what the OS offers and returns a
//! [`Report`], one status per property, derived from what was installed.
//! A mechanism the OS lacks, or that something outside refuses, is
//! reported and the service runs (D2). Only an invalid policy, a second
//! thread, a descriptor the policy doesn't register, or an installation
//! stopped halfway is an [`Invalid`], which the service answers with exit
//! 77 (`confinement`).
//!
//! - **Linux:** Landlock at the kernel's ABI, with every right that ABI
//!   knows handled, and a seccomp denylist behind an ABI guard
//!   ([`linux`], [`seccomp`]).
//! - **macOS:** a Seatbelt profile generated from the policy
//!   ([`seatbelt`]), self-applied through Seatbelt's private calls, each
//!   status derived from the sandbox's own checks once it is applied
//!   ([`macos`]).
//! - **Windows,** step 1 (D4): a job object that allows one active
//!   process, nested in any job the process is in already (libuv's, under
//!   main), and the process mitigation policies, each set, then read back
//!   ([`windows`], its report from [`job`]). Files and local IPC need a
//!   restricted token, so on step 1 alone both are `unavailable`. Step 2 is
//!   that token (design 0010's 2026-12-03 amendment): a service opts in
//!   with one call, [`relaunch()`], first thing in `main`, which relaunches it
//!   under the token; in the relaunched process `confine` walks [`acl`]'s
//!   grants, reverts to the token, checks its handle table, lowers itself to
//!   Low, applies step 1, and reports `restricted-token+job`. The services'
//!   long-running processes opt in (WSB-5–8): colibrid's three, ipfsd's
//!   two, radicled's `serve` and `freedom-cored serve`. Import processes,
//!   `hold-lock`, the core's other subcommands and its key-store helper
//!   stay on step 1 (0010's T13).
//! - **Elsewhere:** nothing is applied, and every property is
//!   `unavailable`.
//!
//! **The memory cap** ([`Policy::memory_cap`], design 0010, "The memory
//! cap"), set in the same step: `RLIMIT_DATA`, soft and hard, on Linux; the
//! job's memory limit on Windows; none on macOS, which reports it
//! `unsupported`. Each is read back, and one that reads back otherwise is
//! [`Invalid`].
//!
//! **The order** (0010, "The recommendation", step 1):
//! 1. at entry, the panic hook, then [`clean_entry`]: if anything is open
//!    above stderr, one re-exec of the running image, with every
//!    descriptor above stderr close-on-exec, so the kernel closes them.
//!    Nothing is closed by a call: a close can't prove that no Rust object
//!    owns the descriptor, and the re-exec replaces the whole image;
//! 2. only the listed setup: hardening, the arguments, the lock and the
//!    data directory. No socket, no name lookup, no file outside the
//!    grants;
//! 3. `confine`, which checks the threads and the whole descriptor table
//!    before it installs anything. A descriptor above stderr that the
//!    policy doesn't register ([`Policy::descriptors`]) is [`Invalid`],
//!    whatever its type: one opened by the setup, or one the re-exec left.
//!    A table that can't be read is [`Invalid`] too;
//! 4. only then the runtimes and every other thread.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

pub mod acl;
mod dir;
// Derived and tested on every OS; applied on Windows.
#[cfg_attr(not(windows), allow(dead_code))]
mod job;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
pub mod relaunch;
#[cfg(target_os = "linux")]
mod resolver;
// Generated and tested on every OS; applied on macOS.
pub mod seatbelt;
#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(windows)]
mod windows;

pub use dir::{Identity, OpenDir};
pub use relaunch::{
    Flaw, LOADER_STATUSES, MARKER, RelaunchOptions, SidSet, Step, WALK_BUDGET, WALK_TAG, relaunch,
    relaunch_with,
};

/// What a service may use once confined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Directories it reads and writes: its data directory, or the Radicle
    /// home and its own `HOME`. Each must exist. Empty for the ephemeral
    /// IPFS process.
    pub read_write: Vec<PathBuf>,
    /// Files or directories it only reads, beyond the system's own
    /// ([`system_read_only`], which `confine` adds): an import's checked
    /// roots, say.
    pub read_only: Vec<PathBuf>,
    /// Directories it opened before `confine` and only reads, each held
    /// open with its identity ([`OpenDir`]): an import's checked roots. On
    /// Linux, Landlock's rule for each is made from its open handle, never
    /// by opening its path again; Seatbelt's names its path. Each one's
    /// descriptor must be in [`Policy::descriptors`], as any directory a
    /// service holds open.
    pub read_only_dirs: Vec<OpenDir>,
    /// Renames and links across the read-write directories (Landlock's
    /// `refer`, ABI 2): libgit2 links each loose object into place.
    pub refer: bool,
    /// The lowest Landlock ABI the service's file rules work under. Below
    /// it no Landlock rules are applied, and `files` is `unavailable`.
    pub min_abi: u32,
    pub network: Network,
    /// How the service resolves names in `direct` mode (0010, "Name
    /// resolution through glibc"): what is granted for it, and what the
    /// report's `resolution` says.
    pub resolver: Resolver,
    /// The descriptors above stderr the service opened before `confine`
    /// and keeps: the lock ([`crate::gate::Gate::descriptors`]), and any
    /// directory it holds open. Every other descriptor above stderr is
    /// [`Invalid::Descriptor`], whatever its type. Empty for the ephemeral
    /// IPFS process. Unix descriptor numbers; on Windows, handle values,
    /// which only the relaunched process's handle check reads ([`relaunch()`]:
    /// a disk file or directory it holds and didn't register is refused).
    pub descriptors: Vec<i32>,
    /// Whether the service looks interfaces up by name (`SIOCGIFINDEX`, the
    /// one `ioctl` this adds to the allowlist): NAT64 discovery's link-local
    /// resolvers with a named zone, such as `fe80::1%eth0` (design 0010).
    /// Sysfs's `/sys/class/net/<name>` resolves into `/sys/devices`, far
    /// more than a grant should cover, so no grant does it.
    pub interface_index: bool,
    /// Whether the process sets file times on descriptors it holds open:
    /// proper-lockfile's lock, which `freedom-cored`'s profile subcommands
    /// take and refresh by setting its directory's mtime (design 0013). On
    /// Linux, seccomp then lets `utimensat` through with no path and no
    /// flags (`futimens`, on an open descriptor) and refuses it as before
    /// with a path, so a file is reached only through what Landlock let the
    /// process open; the legacy calls (`utime`, `utimes`, `futimesat`) stay
    /// refused. On macOS, the profile allows `file-write-times` in the
    /// read-write grants alone. The report's `files` is then `partial`,
    /// naming `times`. No owner, flag or xattr change is allowed either
    /// way, and no mode change but [`Policy::modes`]'s.
    pub times: bool,
    /// Whether the process narrows modes on descriptors it holds open:
    /// `freedom-cored serve` tightens its gate, its vault's files, a node's
    /// layout and its intent journal to owner-only (design 0017, C4). On
    /// Linux, seccomp then lets `fchmod(fd, mode)` through when `mode` has
    /// none of the bits in [`MODES_REFUSED`] (group, other, setuid, setgid,
    /// sticky), so only an owner-only mode is set, and only on a file
    /// Landlock let the process open; `fchmodat`, `fchmodat2` and the legacy
    /// `chmod` stay refused, with every owner, xattr and times call. The
    /// report's `files` stays `enforced`. On macOS, Seatbelt can't compare a
    /// mode, so the profile allows `file-write-mode` in the read-write
    /// grants alone, and `files` is `partial`, naming `modes`. Nothing
    /// changes on Windows.
    pub modes: bool,
    /// Whether a symlink may be made in, or renamed into, the read-write
    /// directories (Landlock's `make_sym`, which a rename of a symlink
    /// needs at its new place): `freedom-cored profile migrate` moves an
    /// entry that is a symlink as the link (design 0013, "The move"), and
    /// renames it back in a rollback. No other special file is allowed
    /// either way. Seatbelt's grants already let a rename through.
    pub symlinks: bool,
    /// The memory cap in bytes (design 0010, "The memory cap"): the
    /// services pass [`MEMORY_CAP`].
    /// - **Linux:** `RLIMIT_DATA`, its soft and its hard limit both at the
    ///   cap, or at an inherited soft limit already lower, which is kept.
    ///   It counts the process's private writable memory (the heap,
    ///   anonymous maps, thread stacks), not read-only or shared maps. On
    ///   kernels before 4.7 it counts only the heap (`brk`), not `mmap`.
    /// - **Windows:** the job's memory limit (`JOB_OBJECT_LIMIT_JOB_MEMORY`),
    ///   set with its active-process limit.
    /// - **macOS:** none; the report says `unsupported`.
    ///
    /// `None` sets nothing, and the report leaves the field out:
    /// `freedom-cored` and its subcommands (design 0017).
    pub memory_cap: Option<u64>,
}

/// The services' memory cap: 2 GiB, 2^31 bytes (design 0010, "The memory
/// cap"; 0007's question 9 and 0008's question 10).
pub const MEMORY_CAP: u64 = 1 << 31;

/// Why the report's `memory_cap` is null on macOS (design 0010, "The memory
/// cap").
pub const MEMORY_CAP_UNSUPPORTED: &str =
    "unsupported: macOS has no reliable per-process memory cap";

/// The mode bits a [`Policy::modes`] change may not set: group and other
/// permissions, setuid, setgid and sticky (design 0017, C4). A mode without
/// any of them is owner-only, such as `0600` or `0700`.
pub const MODES_REFUSED: u32 = 0o7077;

/// The network policy, fixed for the process's life (0007's `--network`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Outbound TCP and UDP to any port.
    Direct,
    /// TCP to the proxy's port only. Seatbelt names the host too where the
    /// proxy is on loopback (`localhost`); Landlock names ports only.
    Socks5 { port: u16, loopback: bool },
    /// No network at all: the import process.
    Offline,
}

/// One property's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Enforced,
    /// Some of it holds; [`Report::gaps`] says what doesn't.
    Partial,
    /// The OS lacks the mechanism.
    Unavailable,
    /// Something outside refuses a mechanism the OS has.
    Blocked,
    /// Nothing to confine: `network` in `direct` mode.
    None,
}

/// How a service resolves names (0010, "Name resolution through glibc").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolver {
    /// The C library's resolver, `getaddrinfo` through `nsswitch.conf`
    /// (`freedom-radicled`): glibc's resolver configuration, the loader's
    /// cache and the C library's directory are granted, for its NSS
    /// sources. No lookup is made before the rules: glibc loads its
    /// sources at the first one after, from the read grants.
    System,
    /// The service's own resolver over `/etc/resolv.conf`'s servers
    /// (`freedom-ipfsd`'s hickory), never `getaddrinfo`: `resolv.conf` and
    /// `/etc/hosts` alone are granted, nothing of `nsswitch.conf` or the
    /// NSS sources. `confine` reports no `resolution` for it: the service
    /// reads its configuration once confined and reports what it got
    /// ([`Resolution::ResolvConf`] or [`Resolution::Fallback`]).
    ResolvConf,
    /// No name resolution.
    None,
}

/// What resolves names while confined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// The C library's: `nsswitch.conf` reaches its `dns` source once the
    /// sources that need a local socket answer that they are unavailable.
    System,
    /// The C library's doesn't: names outside `/etc/hosts` don't resolve
    /// while confined.
    FilesOnly,
    /// The service's own resolver, over the servers of the `/etc/resolv.conf`
    /// it read and parsed confined; `nsswitch.conf` doesn't apply.
    ResolvConf,
    /// The service's own resolver, over its built-in servers, because it
    /// couldn't read or parse `/etc/resolv.conf` confined: the reason says
    /// which, and why.
    Fallback,
}

/// A process mitigation policy, as read back (Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mitigation {
    /// Read back with every flag the service asked for.
    Set,
    /// Not set, or not read back: [`Report::reasons`] says why, under the
    /// mitigation's name.
    Missing,
}

/// What confinement the process got: `hello`'s `confinement`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// `landlock-<abi>+seccomp`, `landlock-<abi>`, `seccomp`, `seatbelt`,
    /// `restricted-token+job` (or `restricted-token`), `job` or `none`.
    pub mechanism: String,
    /// Outside the grant, no file is read or written; outside the
    /// read-write grant, none is truncated; and no file's mode, owner,
    /// xattrs, flags or times change, but for an owner-only mode set on a
    /// descriptor with [`Policy::modes`] on Linux (design 0017, C4).
    pub files: Status,
    /// No program runs, and no process is created.
    pub exec: Status,
    /// No local IPC reaches another process beyond the authorized
    /// channels: main's connection on stdio (and on macOS, mDNSResponder
    /// and `configd`). No other local socket connects, and no signal is
    /// sent to another process.
    pub ipc: Status,
    /// In `socks5` mode, TCP reaches only the proxy's port.
    pub network: Status,
    /// What a `partial` property leaves open.
    pub gaps: Vec<&'static str>,
    /// Why a property is `unavailable` or `blocked`, why resolution is
    /// `files_only` or `fallback`, and on Windows why a mitigation is
    /// missing.
    pub reasons: BTreeMap<&'static str, String>,
    /// On Windows, each process mitigation policy by name (`dynamic_code`,
    /// `image_load`, `extension_points`), as read back. Empty elsewhere, and
    /// then left out of the JSON.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub mitigations: BTreeMap<&'static str, Mitigation>,
    /// In `direct` mode: on Linux for a service that resolves through the C
    /// library, set here; for a service with its own resolver, set by the
    /// service once it has read its configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<Resolution>,
    /// The memory cap in bytes, as read back ([`Policy::memory_cap`]):
    /// `Some(Some(bytes))`. `Some(None)`, null in the JSON, with the reason
    /// under `memory_cap` in [`Report::reasons`], where none is in place: on
    /// macOS ([`MEMORY_CAP_UNSUPPORTED`]), or where something outside
    /// refused it (Linux's `setrlimit`, Windows's job). `None`, left out of
    /// the JSON, when the policy asks for none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_cap: Option<Option<u64>>,
    /// On Windows, in a process relaunched under the restricted token: what
    /// the walk that gave each read-write grant its G's entry did (design
    /// 0010's 2026-12-03 amendment, T11), for main's log. `None`, left out
    /// of the JSON, everywhere else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub walk: Option<acl::Walked>,
}

impl Report {
    /// The report as `hello`'s JSON.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Why confinement refused to report: exit 77 (`confinement`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// More than one thread before the rules: a thread started earlier
    /// would stay unconfined.
    Threads(usize),
    /// A descriptor above stderr that the policy doesn't register, open
    /// before the rules: Landlock and seccomp revoke nothing opened before
    /// them, so it would stay usable. `kind` says what it is (`socket`,
    /// `pipe`, `file`, `directory`, `eventfd`, `epoll`, …), never its path.
    Descriptor { fd: i32, kind: &'static str },
    /// The thread list or the descriptor table couldn't be read, or held
    /// an entry that isn't a number, so it couldn't be checked.
    Unreadable(&'static str),
    /// The mechanism refused the service's own rules, or stopped halfway.
    Rules(String),
    /// The entry's re-exec ran another file than the one recorded before
    /// it (macOS, where an exec runs a path, not the running image).
    Replaced,
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Invalid::Threads(n) => write!(f, "{n} threads before confinement"),
            Invalid::Descriptor { fd, kind } => write!(
                f,
                "descriptor {fd} ({kind}) open before confinement, and not registered"
            ),
            Invalid::Unreadable(what) => write!(f, "the {what} can't be read before confinement"),
            Invalid::Rules(why) => f.write_str(why),
            Invalid::Replaced => f.write_str("the re-executed file is not the one that ran"),
        }
    }
}

/// Test seams: an ABI cap, so CI's kernel exercises older ABIs' rules, and
/// forced outcomes for D2. Production passes the default.
#[doc(hidden)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// Use at most this Landlock ABI.
    pub landlock_abi_cap: Option<u32>,
    /// Pretend Landlock's version query failed with this errno.
    pub landlock_errno: Option<i32>,
    /// Pretend installing the seccomp filters failed with this errno.
    pub seccomp_errno: Option<i32>,
    /// Install, as the first seccomp filter, a program the kernel's checker
    /// rejects (an invalid opcode): the service's own rules refused.
    pub seccomp_invalid: bool,
    /// Append text Seatbelt can't compile to the profile: the service's own
    /// rules refused.
    pub seatbelt_invalid: bool,
    /// Append these rules to the profile: the confinement test's inverse
    /// controls (an exec the probe must then perform).
    pub seatbelt_extra: Option<String>,
    /// Make no job, as if creating or nesting it had failed with this Win32
    /// error: something outside refused it.
    pub job_error: Option<i32>,
    /// Set no mitigation, as if each had failed with this Win32 error; each
    /// is still read back.
    pub mitigation_error: Option<i32>,
    /// The relaunched process's walk budget instead of
    /// [`relaunch::WALK_BUDGET`]: zero stops the walk before it writes
    /// anything, unfinished, and its broker serves on step 1 (D2).
    pub walk_budget: Option<std::time::Duration>,
    /// Pretend setting `RLIMIT_DATA` failed with this errno: something
    /// outside refused the memory cap (Linux).
    pub rlimit_errno: Option<i32>,
}

/// The environment variable the entry's re-exec sets ([`clean_entry`]), to
/// the process's id. An exec keeps the id, so the re-executed image finds
/// its own id there and doesn't re-execute again. Any other value is no
/// marker: one inherited from a parent service names another process.
///
/// Nothing removes it: mutating the process's environment is unsafe, and
/// a stale value harms nothing (below). A child a service spawns drops it
/// with `Command::env_remove`, which touches only the child's environment.
pub const REEXEC_MARKER: &str = "FREEDOM_SERVICE_REEXEC";

/// How the process's entry went ([`clean_entry`]).
#[derive(Debug)]
pub enum Entry {
    /// Nothing open above stderr: no re-exec.
    Clean,
    /// This image is the re-exec, and nothing is left above stderr.
    Reexeced,
    /// This image is the re-exec, but of another file than the one recorded
    /// before it: [`confine`] refuses it ([`Invalid::Replaced`]). macOS.
    Replaced,
    /// Something is left above stderr, which [`confine`] refuses: after the
    /// re-exec (`reexeced`), because the re-exec failed (`error`), or
    /// because the descriptor table can't be read.
    Left {
        reexeced: bool,
        error: Option<std::io::Error>,
    },
}

impl Entry {
    /// A name for the log.
    pub fn name(&self) -> &'static str {
        match self {
            Entry::Clean => "clean",
            Entry::Reexeced => "reexeced",
            Entry::Replaced => "replaced",
            Entry::Left { .. } => "left",
        }
    }
}

/// At process entry, right after the panic hook and before anything opens
/// a descriptor (design 0010, step 1).
///
/// If a descriptor is open above stderr, it marks every descriptor above
/// stderr close-on-exec (`close_range` with `CLOSE_RANGE_CLOEXEC`, or
/// `fcntl` one at a time before Linux 5.11). It then executes the running
/// image again (`/proc/self/exe`), with the same arguments and environment
/// plus [`REEXEC_MARKER`], so the kernel closes them all. Returns only when
/// there is nothing to drop, or the re-exec failed.
///
/// - **Once:** with the marker set to this process's id, nothing is
///   re-executed. Since an exec keeps the id, a loop can't happen.
/// - **A reused id fails closed:** a far descendant that inherited the
///   marker and happens to get the same id doesn't re-execute; whatever it
///   inherited is then refused by [`confine`] (exit 77).
/// - **Sound:** nothing is closed by a call, so no Rust owner of a
///   descriptor is invalidated. The re-exec replaces the whole image; a
///   failed one leaves only close-on-exec set, and every owner valid.
/// - **The backstop:** [`confine`] still refuses whatever is left.
///
/// **On macOS** it lists `/dev/fd`, marks each descriptor above stderr
/// close-on-exec (there is no `close_range`), and executes the file
/// `proc_pidpath` names. An exec there runs a path, not the running image,
/// so the marker also carries that file's identity, `<pid>:<dev>:<ino>`
/// from an `fstat` of it, and the re-executed image compares it with its
/// own file's: another file is [`Entry::Replaced`], which [`confine`]
/// refuses (exit 77).
///
/// Elsewhere it does nothing. **On Windows** a handle is inherited only if
/// it was made inheritable and the parent asked; with `files` and `ipc`
/// `unavailable` on step 1, the report claims nothing an inherited handle
/// could undo, and the restricted token's relaunch passes only stdio and
/// checks the relaunched process's handle table at its revert point
/// ([`relaunch()`]; design 0010's 2026-12-03 amendment).
pub fn clean_entry() -> Entry {
    #[cfg(target_os = "linux")]
    {
        linux::clean_entry(Path::new("/proc/self/exe"), false)
    }
    #[cfg(target_os = "macos")]
    {
        macos::clean_entry(None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Entry::Clean
    }
}

/// [`clean_entry`], re-executing `exe`, and with `one_at_a_time` marking
/// each descriptor as before Linux 5.11: test seams.
#[doc(hidden)]
pub fn clean_entry_with(exe: &Path, one_at_a_time: bool) -> Entry {
    #[cfg(target_os = "linux")]
    {
        linux::clean_entry(exe, one_at_a_time)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = one_at_a_time;
        macos::clean_entry(Some(exe))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (exe, one_at_a_time);
        Entry::Clean
    }
}

/// Confines the process to `policy` (design 0010).
pub fn confine(policy: &Policy) -> Result<Report, Invalid> {
    confine_with(policy, &Options::default())
}

/// [`confine`], with test seams.
#[doc(hidden)]
pub fn confine_with(policy: &Policy, options: &Options) -> Result<Report, Invalid> {
    #[cfg(target_os = "linux")]
    {
        linux::confine(policy, options)
    }
    #[cfg(target_os = "macos")]
    {
        macos::confine(policy, options)
            .map(|report| without_memory_cap(report, policy, MEMORY_CAP_UNSUPPORTED))
    }
    #[cfg(windows)]
    {
        windows::confine(policy, options)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = options;
        Ok(without_memory_cap(
            unconfined("not confined on this OS"),
            policy,
            "unsupported: not confined on this OS",
        ))
    }
}

/// `report` with no memory cap in place, for `why`, if `policy` asks for
/// one: null, with the reason.
#[cfg(not(any(target_os = "linux", windows)))]
fn without_memory_cap(mut report: Report, policy: &Policy, why: &str) -> Report {
    if policy.memory_cap.is_some() {
        report.memory_cap = Some(None);
        report.reasons.insert("memory_cap", why.to_owned());
    }
    report
}

/// A report with every property `unavailable` for `why`.
#[cfg_attr(
    any(target_os = "linux", target_os = "macos", windows),
    allow(dead_code)
)]
fn unconfined(why: &str) -> Report {
    let mut reasons = BTreeMap::new();
    for property in ["files", "exec", "ipc", "network"] {
        reasons.insert(property, why.to_owned());
    }
    Report {
        mechanism: "none".into(),
        files: Status::Unavailable,
        exec: Status::Unavailable,
        ipc: Status::Unavailable,
        network: Status::Unavailable,
        gaps: Vec::new(),
        reasons,
        resolution: None,
        mitigations: BTreeMap::new(),
        memory_cap: None,
        walk: None,
    }
}

/// The read-only grant for a resolver file the service reads itself, such
/// as NAT64 discovery's (design 0010, "The recommendation", step 2): on
/// Linux, the file alone when it sits in `/etc` itself, or else the directory
/// that holds it after its symlinks are followed, so a replacement there
/// stays readable. `None` if it doesn't exist, or elsewhere.
///
/// On macOS, the file as named: the profile grants it where it really lives
/// (Seatbelt matches paths when a file is opened, so a replacement at that
/// path stays readable), and metadata on each link the name crosses, so the
/// service can open it by that name.
pub fn resolver_grant(file: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        resolver::grant_in(file, Path::new(resolver::ETC))
    }
    #[cfg(target_os = "macos")]
    {
        std::fs::canonicalize(file).ok().map(|_| file.to_path_buf())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = file;
        None
    }
}

/// [`resolver_grant`], with `etc` standing for `/etc`: a test seam.
#[doc(hidden)]
pub fn resolver_grant_in(file: &Path, etc: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        resolver::grant_in(file, etc)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, etc);
        None
    }
}

/// The system files a confined service reads (design 0010, "What each
/// service needs"):
/// - **On Linux:** `/proc/self`, the cgroup tree and the random devices, and
///   for `resolver` its files: glibc's resolver configuration, `ld.so.cache`
///   and the C library's own directory for [`Resolver::System`],
///   `resolv.conf` and `/etc/hosts` for [`Resolver::ResolvConf`]. Each is
///   named where it really lives, after its symlinks.
/// - **On macOS:** `resolv.conf` and `/etc/hosts` for
///   [`Resolver::ResolvConf`], as named: the profile grants each where it
///   really lives, and metadata on the links the name crosses. The system's
///   own reads are the profile's. The C library's resolver asks
///   mDNSResponder, an authorized channel, and needs no file.
/// - Elsewhere, none.
pub fn system_read_only(resolver: Resolver) -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        resolver::system_read_only(resolver)
    }
    #[cfg(target_os = "macos")]
    {
        match resolver {
            Resolver::ResolvConf => ["/etc/resolv.conf", "/etc/hosts"]
                .into_iter()
                .map(PathBuf::from)
                .filter(|path| path.exists())
                .collect(),
            Resolver::System | Resolver::None => Vec::new(),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = resolver;
        Vec::new()
    }
}
