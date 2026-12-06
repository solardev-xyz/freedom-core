//! The restricted token's relaunch on Windows (design 0010's 2026-12-03
//! amendment; the plan's WSB-4), through a toy service: this binary, started
//! with `FC_CONFINE_CASE=relaunch`, relaunches itself under the token first
//! thing (`confine::relaunch_with`), takes a gate on its data directory as a
//! service does, confines itself, checks what it reaches, prints one
//! `OK`/`FAIL` line per check, serves one line, and exits with the code it
//! was told.
//!
//! The parent starts it as main would: piped stdio (never `Stdio::null()`:
//! S0 can't open `NUL`), inside a job made as libuv makes one, or with none.
//! It reads what main reads (the report, the exit code, all 32 bits) and
//! checks what main relies on: killing the broker, or closing its job, ends
//! the child and frees the gate; each refusal falls back to step 1 and
//! serves; the window station's DACL doesn't grow.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use fc_service::confine::acl::GrantSid;
use fc_service::confine::{
    self, MARKER, Mitigation, Network, Options, Policy, RelaunchOptions, Report, Resolver, SidSet,
    Status, Step,
};
use fc_service::gate;
use fc_sys::sandbox::acl::{
    self as sacl, Dacl, Inheritance, ObjectKind, SecurityDescriptor, Update, info,
};
use fc_sys::sandbox::desktop::WindowStation;
use fc_sys::sandbox::process::{
    HandleEntry, OBJ_INHERIT, duplicate_inherited, object_name, object_type, open_process,
    own_handle_table, set_inheritable,
};
use fc_sys::sandbox::sid::LOW_INTEGRITY;
use fc_sys::sandbox::token::{Token, access};
use fc_sys::windows::{Job, flags};

/// The case that runs the toy.
pub const CASE: &str = "relaunch";

/// The toy's environment, set by the parent on the broker, which its child
/// inherits.
const SET: &str = "FC_TOY_SET";
pub(crate) const DATA: &str = "FC_TOY_DATA";
const LOCKS: &str = "FC_TOY_LOCKS";
const OUTSIDE: &str = "FC_TOY_OUTSIDE";
/// `<step>:<Win32 code>`: the broker's forced refusal.
const REFUSE: &str = "FC_TOY_REFUSE";
/// The child's forced loader status, in decimal.
const LOADER: &str = "FC_TOY_LOADER";
/// The child's walk budget set to zero: an unfinished walk.
const BUDGET_ZERO: &str = "FC_TOY_BUDGET_ZERO";
/// The exit code once served, in decimal, or `abort` (a fast fail).
const EXIT: &str = "FC_TOY_EXIT";
/// `file` (one in the grant) or `dir` (one outside it): a disk handle the
/// child opens under the initial token and doesn't register.
const HOLD: &str = "FC_TOY_HOLD";
/// The broker waits for a `go` line, as libuv puts a child in its job first.
const GO: &str = "FC_TOY_GO";
/// The parent's process ID: another of the user's processes.
const PARENT: &str = "FC_TOY_PARENT";
/// Print every handle at the relaunch's return, with its type and, for a
/// file, its name, to stderr.
const CENSUS: &str = "FC_TOY_CENSUS";
/// A file whose DACL grants the logon SID alone, which setup reads under
/// the initial token (the source's same access) and the confined process
/// can't.
const LOGON: &str = "FC_TOY_LOGON";
/// The broker's flawed token (`confine::Flaw`), by name.
const FLAW: &str = "FC_TOY_FLAW";

/// `FILE_TRAVERSE`, `FILE_READ_ATTRIBUTES`, and the current directory's own
/// handle's rights (traverse and synchronize).
const FILE_TRAVERSE: u32 = 0x0020;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const CURRENT_DIRECTORY: u32 = 0x0010_0020;

/// The toy's gate namespace, in which G is derived.
const NAMESPACE: &str = "toy";

/// `PROCESS_VM_READ` and `PROCESS_DUP_HANDLE`, which another of the user's
/// processes must refuse; `PROCESS_QUERY_LIMITED_INFORMATION`, with which
/// the parent asks whether a process is gone.
const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_DUP_HANDLE: u32 = 0x0040;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

/// Each toy run's bound.
const WATCHDOG: Duration = Duration::from_secs(60);

/// `STATUS_STACK_BUFFER_OVERRUN`: a fast fail, as `std::process::abort` ends
/// a process on Windows.
const FAST_FAIL: u32 = 0xC000_0409;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn flag(name: &str) -> bool {
    var(name).is_some()
}

fn check(name: &str, ok: bool) {
    println!("{} {name}", if ok { "OK" } else { "FAIL" });
}

fn read_line() -> String {
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    line
}

fn set() -> SidSet {
    match var(SET).as_deref() {
        Some("S1") => SidSet::S1,
        _ => SidSet::S0,
    }
}

// -------------------------------------------------------------------
// The toy.

/// The toy service: as a service's `main`, the relaunch first.
pub fn toy() {
    let relaunched = std::env::var_os(MARKER).is_some();
    if !relaunched && flag(GO) {
        read_line();
    }
    // A handle of the broker's, inheritable: the relaunch passes stdio alone.
    let held = if relaunched { None } else { broker_held() };
    let data = var(DATA).map(PathBuf::from);
    let grants: Vec<&Path> = data.iter().map(PathBuf::as_path).collect();
    confine::relaunch_with(NAMESPACE, &grants, set(), &relaunch_options());
    drop(held);

    // The relaunched child, or the broker serving on step 1. The handles
    // that crossed, read before the service opens anything.
    let crossed_handles = relaunched.then(crossed);
    // Setup under the initial token: a file only the logon SID is granted.
    let logon_setup = relaunched
        .then(|| var(LOGON).map(|path| fs::read(path).is_ok()))
        .flatten();
    let gate = match (&data, var(LOCKS)) {
        (Some(data), Some(locks)) => {
            Some(gate::acquire(data, Path::new(&locks), NAMESPACE, gate::CONTENTION_RETRY).unwrap())
        }
        _ => None,
    };
    let (unregistered, also_registered) = hold(data.as_deref());
    let policy = Policy {
        read_write: data.iter().cloned().collect(),
        read_only: Vec::new(),
        read_only_dirs: Vec::new(),
        refer: false,
        min_abi: 1,
        network: Network::Offline,
        resolver: Resolver::None,
        descriptors: gate
            .as_ref()
            .map(gate::Gate::descriptors)
            .unwrap_or_default()
            .into_iter()
            .chain(also_registered)
            .collect(),
        interface_index: false,
        times: false,
        symlinks: false,
        modes: false,
        memory_cap: Some(confine::MEMORY_CAP),
    };
    let options = Options {
        walk_budget: flag(BUDGET_ZERO).then_some(Duration::ZERO),
        ..Options::default()
    };
    let report = match confine::confine_with(&policy, &options) {
        Ok(report) => report,
        Err(invalid) => {
            eprintln!("toy: confinement refused the process: {invalid}");
            std::process::exit(77);
        }
    };
    println!("REPORT {}", report.to_json());
    println!("ROLE {}", if relaunched { "child" } else { "broker" });
    if let Some(crossed) = &crossed_handles {
        check(
            "only stdio crossed from the broker: no other inheritable handle",
            crossed.is_empty(),
        );
        for handle in crossed {
            println!("CROSSED {handle}");
        }
    }
    if relaunched {
        checks(&report, data.as_deref());
        if let (Some(read), Some(path)) = (logon_setup, var(LOGON)) {
            check(
                "setup read a file granted to the logon SID alone, under the initial token",
                read,
            );
            check(
                "once confined, that file is refused",
                fs::read(path).is_err(),
            );
        }
    }
    drop(unregistered);
    println!("PID {}", std::process::id());
    println!("READY");
    let ping = read_line();
    println!("PONG {}", ping.trim_end());
    read_line();
    println!("END");
    drop(gate);
    match var(EXIT).as_deref() {
        Some("abort") => std::process::abort(),
        Some(code) => std::process::exit(code.parse().unwrap()),
        None => std::process::exit(0),
    }
}

/// The D2 seams from the environment.
fn relaunch_options() -> RelaunchOptions {
    let refuse = var(REFUSE).map(|text| {
        let (name, code) = text.split_once(':').unwrap();
        let step = Step::ALL
            .into_iter()
            .find(|step| step.name() == name)
            .unwrap();
        (step, code.parse().unwrap())
    });
    let flaw = var(FLAW).map(|name| {
        confine::Flaw::ALL
            .into_iter()
            .find(|flaw| flaw.name() == name)
            .unwrap()
    });
    RelaunchOptions {
        refuse,
        loader_status: var(LOADER).map(|status| status.parse().unwrap()),
        flaw,
    }
}

/// `outside\held`, open and inheritable in the broker.
fn broker_held() -> Option<File> {
    let outside = var(OUTSIDE)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(Path::new(&outside).join("held"))
        .ok()?;
    set_inheritable(file.as_handle(), true).ok()?;
    Some(file)
}

/// What `FC_TOY_HOLD` asks for: a disk handle opened now, under the initial
/// token, and not registered; and any handle value registered beside the
/// gate's.
fn hold(data: Option<&Path>) -> (Option<File>, Vec<i32>) {
    // The current directory's own handle, registered by value, so the one
    // left with its rights is the old one, which only its name tells apart.
    if var(HOLD).as_deref() == Some("old-cwd") {
        let (Some(outside), Some(data)) = (var(OUTSIDE), data) else {
            return (None, Vec::new());
        };
        std::env::set_current_dir(outside).unwrap();
        let old = current_directory_handle();
        std::env::set_current_dir(data).unwrap();
        let old_value = old.as_raw_handle().addr();
        let current: Vec<i32> = own_handle_table()
            .unwrap()
            .iter()
            .filter(|entry| entry.granted_access == CURRENT_DIRECTORY && entry.value != old_value)
            .filter_map(|entry| i32::try_from(entry.value).ok())
            .collect();
        return (Some(old), current);
    }
    (open_held(data), Vec::new())
}

/// The disk handle `FC_TOY_HOLD` names, opened now.
fn open_held(data: Option<&Path>) -> Option<File> {
    match var(HOLD).as_deref() {
        Some("file") => Some(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(data?.join("unregistered"))
                .unwrap(),
        ),
        Some("dir") => Some(
            OpenOptions::new()
                .read(true)
                .custom_flags(flags::BACKUP_SEMANTICS)
                .open(var(OUTSIDE)?)
                .unwrap(),
        ),
        // Low-access handles: a file in the grant for its attributes alone,
        // an outside file with no access asked, an outside directory for
        // traversal alone (each with `SYNCHRONIZE` and
        // `FILE_READ_ATTRIBUTES`, which `CreateFileW` adds).
        Some("attributes-file") => Some(
            OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .open(data?.join("a"))
                .unwrap(),
        ),
        Some("no-access-outside") => Some(
            OpenOptions::new()
                .access_mode(0)
                .open(Path::new(&var(OUTSIDE)?).join("canary"))
                .unwrap(),
        ),
        Some("traverse-dir") => Some(
            OpenOptions::new()
                .access_mode(FILE_TRAVERSE)
                .custom_flags(flags::BACKUP_SEMANTICS)
                .open(var(OUTSIDE)?)
                .unwrap(),
        ),
        // The current directory's own handle twice: a duplicate, with its
        // rights and its name.
        Some("cwd-twin") => Some(current_directory_handle()),
        _ => None,
    }
}

/// A duplicate of the current directory's own handle: the one file handle
/// with its rights exactly.
fn current_directory_handle() -> File {
    let table = own_handle_table().unwrap();
    let entry = table
        .iter()
        .find(|entry| {
            entry.granted_access == CURRENT_DIRECTORY
                && duplicate_inherited(entry.value).is_ok_and(|handle| {
                    object_type(handle.as_handle()).is_ok_and(|kind| kind == "File")
                })
        })
        .expect("the current directory's own handle");
    File::from(duplicate_inherited(entry.value).unwrap())
}

/// This process's standard handles' values.
fn stdio() -> Vec<usize> {
    [
        io::stdin().as_raw_handle(),
        io::stdout().as_raw_handle(),
        io::stderr().as_raw_handle(),
    ]
    .into_iter()
    .map(|handle| handle.addr())
    .collect()
}

/// The inheritable handles but the standard ones: what crossed from the
/// broker beside stdio (T7). With `FC_TOY_CENSUS`, every handle to stderr.
fn crossed() -> Vec<String> {
    let stdio = stdio();
    let table = own_handle_table().unwrap();
    if flag(CENSUS) {
        census(&table, &stdio);
    }
    table
        .iter()
        .filter(|entry| entry.attributes & OBJ_INHERIT != 0 && !stdio.contains(&entry.value))
        .map(|entry| {
            format!(
                "{:#x} (type index {}, access {:#x})",
                entry.value, entry.object_type_index, entry.granted_access
            )
        })
        .collect()
}

/// Every handle, its type index, access and attributes, its type where it
/// can be duplicated, and a file's name: what the handle check meets (the
/// amendment's open items: unnamed files, an undupable type).
fn census(table: &[HandleEntry], stdio: &[usize]) {
    for entry in table {
        let (kind, name) = match duplicate_inherited(entry.value) {
            Err(error) => (
                format!("(not duplicated: {:?})", error.raw_os_error()),
                String::new(),
            ),
            Ok(handle) => match object_type(handle.as_handle()) {
                Err(error) => (
                    format!("(no type: {:?})", error.raw_os_error()),
                    String::new(),
                ),
                Ok(kind) if kind == "File" => ("File".to_owned(), name_of(handle)),
                Ok(kind) => (kind.to_string_lossy().into_owned(), String::new()),
            },
        };
        eprintln!(
            "toy census: {:#x} index {} access {:#x} attributes {:#x}{} {kind} {name}",
            entry.value,
            entry.object_type_index,
            entry.granted_access,
            entry.attributes,
            if stdio.contains(&entry.value) {
                " stdio"
            } else {
                ""
            },
        );
    }
}

/// A file handle's name, asked from a thread left behind after 2 s.
fn name_of(handle: OwnedHandle) -> String {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(object_name(handle.as_handle()));
    });
    match receive.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(name)) => name.to_string_lossy().into_owned(),
        Ok(Err(error)) => format!("(name error {:?})", error.raw_os_error()),
        Err(_) => "(name query held)".to_owned(),
    }
}

/// The relaunched child's checks, once confined.
fn checks(report: &Report, data: Option<&Path>) {
    check(
        "the mechanism is the restricted token's, with the job",
        report.mechanism == "restricted-token+job",
    );
    check(
        "files is partial, its gaps acl_grants and attributes",
        report.files == Status::Partial
            && report.gaps.contains(&"acl_grants")
            && report.gaps.contains(&"attributes"),
    );
    check(
        "exec is partial, its gap parent_process",
        report.exec == Status::Partial && report.gaps.contains(&"parent_process"),
    );
    check(
        "ipc is unavailable, with its reason",
        report.ipc == Status::Unavailable && report.reasons.contains_key("ipc"),
    );
    check(
        "network is step 1's offline: unavailable",
        report.network == Status::Unavailable,
    );
    check(
        "every mitigation is set",
        report.mitigations.len() == 3
            && report
                .mitigations
                .values()
                .all(|mitigation| *mitigation == Mitigation::Set),
    );
    check(
        "the memory cap reads back",
        report.memory_cap == Some(Some(confine::MEMORY_CAP)),
    );
    check(
        "the walk finished",
        report.walk.as_ref().is_some_and(|walk| walk.finished),
    );
    let level = Token::open_process(access::QUERY).and_then(|token| token.integrity_level());
    check(
        "its token reads back Low",
        level.as_ref().is_ok_and(|level| *level == LOW_INTEGRITY),
    );
    let outside = PathBuf::from(var(OUTSIDE).unwrap());
    let canary = outside.join("canary");
    check(
        "the canary is refused for reading",
        File::open(&canary).is_err(),
    );
    check(
        "the canary is refused for writing",
        OpenOptions::new().write(true).open(&canary).is_err(),
    );
    let parent: u32 = var(PARENT).unwrap().parse().unwrap();
    check(
        "another of the user's processes refuses PROCESS_VM_READ",
        open_process(parent, PROCESS_VM_READ).is_err(),
    );
    check(
        "and PROCESS_DUP_HANDLE",
        open_process(parent, PROCESS_DUP_HANDLE).is_err(),
    );
    if let Some(data) = data {
        // A Medium file whose DACL grants G writing: read, but not written,
        // at Low (no write up).
        let medium = outside.join("medium");
        check(
            "a Medium file that grants G reads",
            fs::read(&medium).is_ok(),
        );
        check(
            "and refuses a write: no write up at Low",
            OpenOptions::new().write(true).open(&medium).is_err(),
        );
        let works = data_works(data);
        if let Err(error) = &works {
            println!("DATA {error}");
        }
        check(
            "its data directory works: write, read, rename, delete, a directory",
            works.is_ok(),
        );
    }
    let nul = OpenOptions::new().read(true).open("NUL");
    match set() {
        SidSet::S0 => check("S0 can't open NUL", nul.is_err()),
        SidSet::S1 => check("S1 opens NUL", nul.is_ok()),
    }
}

/// The data directory, used as a service uses it.
fn data_works(data: &Path) -> io::Result<()> {
    let file = data.join("written");
    fs::write(&file, b"written")?;
    if fs::read(&file)? != b"written" {
        return Err(io::Error::other("read back otherwise"));
    }
    fs::rename(&file, data.join("renamed"))?;
    fs::remove_file(data.join("renamed"))?;
    fs::create_dir(data.join("made"))?;
    fs::remove_dir(data.join("made"))?;
    fs::read(data.join("sub").join("b"))?;
    Ok(())
}

// -------------------------------------------------------------------
// The parent.

/// A toy's directories: `data` (the grant, with a file and a subdirectory),
/// `locks` (its gate's), and `outside` (the canary, the user's alone; and a
/// Medium file that grants G).
pub(crate) struct Fixture {
    _root: tempfile::TempDir,
    pub(crate) data: PathBuf,
    locks: PathBuf,
    outside: PathBuf,
}

/// Sets `path`'s DACL to the protected one `sddl` spells.
pub(crate) fn protect(path: &Path, sddl: &str) {
    let descriptor = SecurityDescriptor::from_sddl(sddl).unwrap();
    let Dacl::Acl(dacl) = descriptor.dacl().unwrap() else {
        panic!("no DACL in {sddl}");
    };
    sacl::set_path(
        path,
        &Update {
            dacl: Some((dacl, Inheritance::Protected)),
            ..Update::default()
        },
    )
    .unwrap();
}

pub(crate) fn new_fixture(user: &str) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let locks = root.path().join("locks");
    let outside = root.path().join("outside");
    fs::create_dir_all(data.join("sub")).unwrap();
    fs::write(data.join("a"), b"a").unwrap();
    fs::write(data.join("sub").join("b"), b"b").unwrap();
    fs::create_dir(&locks).unwrap();
    fs::create_dir(&outside).unwrap();
    let canary = outside.join("canary");
    fs::write(&canary, b"canary").unwrap();
    protect(&canary, &format!("D:P(A;;FA;;;{user})"));
    let logon = Token::open_process(access::QUERY)
        .unwrap()
        .logon_sid()
        .unwrap()
        .expect("a logon SID")
        .to_string_sid()
        .unwrap();
    let logon_only = outside.join("logon-only");
    fs::write(&logon_only, b"logon").unwrap();
    protect(&logon_only, &format!("D:P(A;;FA;;;{logon})"));
    let g = GrantSid::of_path(NAMESPACE, &data);
    let medium = outside.join("medium");
    fs::write(&medium, b"medium").unwrap();
    protect(
        &medium,
        &format!("D:P(A;;FA;;;{user})(A;;FA;;;{g})(A;;FA;;;BU)(A;;FA;;;WD)"),
    );
    Fixture {
        _root: root,
        data,
        locks,
        outside,
    }
}

/// The toy, as main starts a service: piped stdio, under set `set`, with
/// `fixture`'s directories, and its data directory as its grant if `grant`.
pub(crate) fn toy_command(fixture: &Fixture, grant: bool, set: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .env("FC_CONFINE_CASE", CASE)
        .env_remove(MARKER)
        .env(SET, set)
        .env(PARENT, std::process::id().to_string())
        .env(LOCKS, &fixture.locks)
        .env(OUTSIDE, &fixture.outside)
        .env(LOGON, fixture.outside.join("logon-only"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if grant {
        command.env(DATA, &fixture.data);
    }
    command
}

/// libuv's job for each child it spawns.
pub(crate) fn libuv_job() -> Job {
    let job = Job::new().unwrap();
    job.set_limits(crate::windows::LIBUV_JOB).unwrap();
    job
}

/// How a run ends once the toy has served its line.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// Its `end` line: it exits as told.
    Normal,
    /// The broker killed (`TerminateProcess`).
    KillBroker,
    /// Its outer job closed.
    CloseOuter,
}

/// A run: its lines (the toy's, then the parent's own checks), its exit
/// code, and the PID it printed.
pub(crate) struct Ran {
    pub(crate) lines: Vec<String>,
    pub(crate) code: Option<u32>,
    pid: Option<u32>,
}

impl Ran {
    pub(crate) fn has(&self, line: &str) -> bool {
        self.lines.iter().any(|found| found == line)
    }

    pub(crate) fn role(&self) -> Option<&str> {
        self.lines
            .iter()
            .find_map(|line| line.strip_prefix("ROLE "))
    }

    pub(crate) fn report(&self) -> Option<serde_json::Value> {
        self.lines
            .iter()
            .find_map(|line| line.strip_prefix("REPORT "))
            .and_then(|text| serde_json::from_str(text).ok())
    }

    /// The parent's checks, each a line.
    fn expect(&mut self, checks: &[(&str, bool)]) {
        for (name, ok) in checks {
            self.lines
                .push(format!("{} {name}", if *ok { "OK" } else { "FAIL" }));
        }
    }
}

/// Starts `command` (inside `outer`, put there before it runs, as libuv
/// does), answers its `READY` with a line, then ends it as `end` says.
pub(crate) fn run(mut command: Command, outer: Option<Job>, end: End) -> Ran {
    if outer.is_some() {
        command.env(GO, "1");
    }
    let mut outer = outer;
    let mut child = command.spawn().unwrap();
    let mut stdin = child.stdin.take();
    if let Some(job) = &outer {
        job.assign(child.as_handle()).unwrap();
        if let Some(stdin) = stdin.as_mut() {
            writeln!(stdin, "go").unwrap();
        }
    }
    let stdout = child.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if send.send(line).is_err() {
                return;
            }
        }
    });
    let deadline = Instant::now() + WATCHDOG;
    let mut lines = Vec::new();
    let mut pid = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = match receive.recv_timeout(left) {
            Ok(line) => line,
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                lines.push("FAIL the run ended within its watchdog".to_owned());
                let _ = child.kill();
                break;
            }
        };
        if let Some(found) = line.strip_prefix("PID ") {
            pid = found.parse().ok();
        }
        if line == "READY"
            && let Some(stdin) = stdin.as_mut()
        {
            let _ = writeln!(stdin, "ping");
        }
        if line == "PONG ping" {
            match end {
                End::Normal => {
                    if let Some(stdin) = stdin.as_mut() {
                        let _ = writeln!(stdin, "end");
                    }
                }
                End::KillBroker => {
                    let _ = child.kill();
                }
                End::CloseOuter => drop(outer.take()),
            }
        }
        lines.push(line);
    }
    drop(stdin);
    let status = child.wait().unwrap();
    drop(outer);
    Ran {
        lines,
        code: status
            .code()
            .map(|code| u32::from_ne_bytes(code.to_ne_bytes())),
        pid,
    }
}

/// Whether process `pid` is gone within 10 s: it no longer opens.
fn gone(pid: u32) -> bool {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        if open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION).is_err() {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Whether `fixture`'s gate can be taken, within the contention retry.
fn gate_free(fixture: &Fixture) -> bool {
    gate::acquire(
        &fixture.data,
        &fixture.locks,
        NAMESPACE,
        gate::CONTENTION_RETRY,
    )
    .is_ok()
}

/// The logon session's window station's DACL, as SDDL.
fn station_dacl(user: &str) -> String {
    let security =
        SecurityDescriptor::from_sddl(&format!("D:(A;;GA;;;SY)(A;;GA;;;{user})")).unwrap();
    let station = WindowStation::create(None, &security).unwrap();
    SecurityDescriptor::of_handle(station.as_handle(), ObjectKind::Window, info::DACL)
        .unwrap()
        .to_sddl(info::DACL)
        .unwrap()
}

/// The failed cases' names, each case's lines logged to stderr.
#[derive(Default)]
struct Cases {
    failed: Vec<String>,
    count: usize,
}

impl Cases {
    fn record(&mut self, case: &str, ran: &Ran) {
        self.count += 1;
        for line in &ran.lines {
            eprintln!("confine {case}: {line}");
        }
        eprintln!(
            "confine {case}: exit {:?}",
            ran.code.map(|code| format!("{code:#x}"))
        );
        if ran.lines.iter().any(|line| line.starts_with("FAIL"))
            || !ran.lines.iter().any(|line| line.starts_with("OK"))
        {
            self.failed.push(case.to_owned());
        }
    }
}

/// Every relaunch case; the failed ones' names.
pub fn parent() -> Vec<String> {
    let user = Token::open_process(access::QUERY)
        .unwrap()
        .user()
        .unwrap()
        .to_string_sid()
        .unwrap();
    let mut cases = Cases::default();
    relaunched(&mut cases, &user);
    exit_codes(&mut cases, &user);
    ended_from_outside(&mut cases, &user);
    refusals(&mut cases, &user);
    unfinished_walk(&mut cases, &user);
    refused_starts(&mut cases, &user);
    station(&mut cases, &user);
    eprintln!("confine: {} relaunch cases run", cases.count);
    cases.failed
}

/// Relaunched under S0 inside a libuv-like job, under S1 with none, and
/// with no grant: the child confines itself, reports `restricted-token+job`,
/// passes its checks, serves, and its exit 0 is relayed.
fn relaunched(cases: &mut Cases, user: &str) {
    for (case, set, outer, grant) in [
        ("relaunch-s0-libuv-job", "S0", true, true),
        ("relaunch-s1-no-job", "S1", false, true),
        ("relaunch-no-grant", "S0", true, false),
    ] {
        let fixture = new_fixture(user);
        let mut command = toy_command(&fixture, grant, set);
        if case == "relaunch-s0-libuv-job" {
            command.env(CENSUS, "1");
        }
        let mut ran = run(command, outer.then(libuv_job), End::Normal);
        let report = ran.report();
        let checks = [
            ("the relaunched child reported", ran.role() == Some("child")),
            (
                "its report names the restricted token",
                report
                    .as_ref()
                    .is_some_and(|report| report["mechanism"] == "restricted-token+job"),
            ),
            ("it served a line", ran.has("PONG ping")),
            ("its exit 0 is relayed", ran.code == Some(0)),
        ];
        ran.expect(&checks);
        cases.record(case, &ran);
    }
}

/// Exits 64, 71 and 77, and a fast fail, relayed whole.
fn exit_codes(cases: &mut Cases, user: &str) {
    for (exit, expected) in [("64", 64), ("71", 71), ("77", 77), ("abort", FAST_FAIL)] {
        let fixture = new_fixture(user);
        let mut command = toy_command(&fixture, false, "S0");
        command.env(EXIT, exit);
        let mut ran = run(command, Some(libuv_job()), End::Normal);
        let checks = [
            (
                "the relaunched child served",
                ran.role() == Some("child") && ran.has("END"),
            ),
            (
                "its exit code is relayed, all 32 bits",
                ran.code == Some(expected),
            ),
        ];
        ran.expect(&checks);
        cases.record(&format!("relaunch-exit-{exit}"), &ran);
    }
}

/// Killing the broker, or closing its job, ends the child and frees its
/// gate.
fn ended_from_outside(cases: &mut Cases, user: &str) {
    for (case, end) in [
        ("relaunch-broker-killed", End::KillBroker),
        ("relaunch-outer-job-closed", End::CloseOuter),
    ] {
        let fixture = new_fixture(user);
        let mut ran = run(toy_command(&fixture, true, "S0"), Some(libuv_job()), end);
        let child = ran.pid;
        let checks = [
            (
                "the relaunched child served",
                ran.role() == Some("child") && ran.has("PONG ping"),
            ),
            ("it never ended on its own", !ran.has("END")),
            ("the child is gone", child.is_some_and(gone)),
            ("its gate is free", gate_free(&fixture)),
        ];
        ran.expect(&checks);
        cases.record(case, &ran);
    }
}

/// Each step refused: the broker serves on step 1, `files` `blocked`
/// naming the call and the code (`unavailable` for an attribute the OS
/// lacks), and serves.
fn refusals(cases: &mut Cases, user: &str) {
    let mut forced: Vec<(Step, i32, &str)> = Step::ALL
        .into_iter()
        .map(|step| (step, 5, "blocked"))
        .collect();
    forced.push((Step::Attributes, 50, "unavailable"));
    for (step, code, status) in forced {
        let fixture = new_fixture(user);
        // The random G is drawn only with no grant.
        let mut command = toy_command(&fixture, step != Step::Random, "S0");
        command.env(REFUSE, format!("{}:{code}", step.name()));
        let mut ran = run(command, Some(libuv_job()), End::Normal);
        let report = ran.report().unwrap_or_default();
        let reason = report["reasons"]["files"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let status_check = format!("files is {status}");
        let checks = [
            ("the broker serves itself", ran.role() == Some("broker")),
            ("on step 1", report["mechanism"] == "job"),
            (status_check.as_str(), report["files"] == status),
            (
                "the reason names the call and its code",
                reason.contains(step.call()) && reason.contains(&format!("Win32 error {code}")),
            ),
            ("it served a line", ran.has("PONG ping")),
            ("it exits 0", ran.code == Some(0)),
        ];
        ran.expect(&checks);
        cases.record(&format!("relaunch-refused-{}-{code}", step.name()), &ran);
    }
    // A loader failure before the child's `main`.
    let fixture = new_fixture(user);
    let mut command = toy_command(&fixture, true, "S0");
    command.env(LOADER, 0xC000_0135_u32.to_string());
    let mut ran = run(command, Some(libuv_job()), End::Normal);
    let report = ran.report().unwrap_or_default();
    let checks = [
        ("the broker serves itself", ran.role() == Some("broker")),
        (
            "files is blocked, the status named",
            report["files"] == "blocked"
                && report["reasons"]["files"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("0xC0000135")),
        ),
        ("it served a line", ran.has("PONG ping")),
        ("it exits 0", ran.code == Some(0)),
    ];
    ran.expect(&checks);
    cases.record("relaunch-loader-failure", &ran);
}

/// A walk stopped unfinished (its budget spent at once): the broker serves
/// on step 1, the reason naming the walk; the next start finishes the walk
/// and reports the restricted token.
fn unfinished_walk(cases: &mut Cases, user: &str) {
    let fixture = new_fixture(user);
    let mut command = toy_command(&fixture, true, "S0");
    command.env(BUDGET_ZERO, "1");
    let mut first = run(command, Some(libuv_job()), End::Normal);
    let report = first.report().unwrap_or_default();
    let checks = [
        ("the broker serves itself", first.role() == Some("broker")),
        (
            "files is blocked, the reason the walk's",
            report["files"] == "blocked"
                && report["reasons"]["files"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("ACL walk") && reason.contains("budget")),
        ),
        ("it served a line", first.has("PONG ping")),
        ("it exits 0", first.code == Some(0)),
    ];
    first.expect(&checks);
    cases.record("relaunch-walk-unfinished", &first);
    let mut next = run(
        toy_command(&fixture, true, "S0"),
        Some(libuv_job()),
        End::Normal,
    );
    let report = next.report().unwrap_or_default();
    let checks = [
        ("the next start is relaunched", next.role() == Some("child")),
        (
            "and reports the restricted token, the walk finished",
            report["mechanism"] == "restricted-token+job" && report["walk"]["finished"] == true,
        ),
        ("its exit 0 is relayed", next.code == Some(0)),
    ];
    next.expect(&checks);
    cases.record("relaunch-walk-resumed", &next);
}

/// Starts the relaunch refuses with exit 77: a marker on an unrestricted
/// token; a disk handle the child opened under the initial token and didn't
/// register (a file in its grant, a directory outside it, each also with
/// low access, the current directory's own handle twice, and a handle with
/// its rights on another directory); and each token the broker builds
/// wrong on purpose.
fn refused_starts(cases: &mut Cases, user: &str) {
    let fixture = new_fixture(user);
    let mut command = toy_command(&fixture, true, "S0");
    command.env(MARKER, "1;1;S0;S-1-9-1179796557-1-2-3-4;;WinSta0\\Default");
    let mut ran = run(command, None, End::Normal);
    let checks = [
        ("it never confined itself", ran.report().is_none()),
        ("it exits 77", ran.code == Some(77)),
    ];
    ran.expect(&checks);
    cases.record("relaunch-marker-unrestricted", &ran);
    for held in [
        "file",
        "dir",
        "attributes-file",
        "no-access-outside",
        "traverse-dir",
        "cwd-twin",
        "old-cwd",
    ] {
        let fixture = new_fixture(user);
        let mut command = toy_command(&fixture, true, "S0");
        command.env(HOLD, held);
        let mut ran = run(command, Some(libuv_job()), End::Normal);
        let checks = [
            ("the handle check refused it", ran.report().is_none()),
            ("its exit 77 is relayed", ran.code == Some(77)),
        ];
        ran.expect(&checks);
        cases.record(&format!("relaunch-unregistered-{held}"), &ran);
    }
    // A token built wrong on purpose: the child's read-back refuses it.
    for flaw in confine::Flaw::ALL {
        let fixture = new_fixture(user);
        let mut command = toy_command(&fixture, true, "S0");
        command.env(FLAW, flaw.name());
        let mut ran = run(command, Some(libuv_job()), End::Normal);
        let checks = [
            ("the read-back refused it", ran.report().is_none()),
            ("its exit 77 is relayed", ran.code == Some(77)),
        ];
        ran.expect(&checks);
        cases.record(&format!("relaunch-flaw-{}", flaw.name()), &ran);
    }
}

/// Relaunches with random Gs: the window station's DACL grows by nothing.
/// The logon session's station lives while a process uses it, so one
/// relaunched toy is held running while it is read, before and after four
/// more: it grants W, no G, and the same entries.
fn station(cases: &mut Cases, user: &str) {
    let relaunch = || {
        let fixture = new_fixture(user);
        let ran = run(toy_command(&fixture, false, "S0"), None, End::Normal);
        ran.role() == Some("child") && ran.code == Some(0)
    };
    let fixture = new_fixture(user);
    let mut held = toy_command(&fixture, false, "S0").spawn().unwrap();
    let mut stdin = held.stdin.take().unwrap();
    let stdout = held.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if send.send(line).is_err() {
                return;
            }
        }
    });
    let deadline = Instant::now() + WATCHDOG;
    let mut ready = false;
    while let Ok(line) = receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        if line == "READY" {
            ready = true;
            break;
        }
    }
    let before = station_dacl(user);
    let mut each = true;
    for _ in 0..4 {
        each &= relaunch();
    }
    let after = station_dacl(user);
    let _ = writeln!(stdin, "ping");
    let _ = writeln!(stdin, "end");
    drop(stdin);
    if !ready {
        let _ = held.kill();
    }
    let held_exit = held.wait().ok().and_then(|status| status.code());
    let freedom_sids = |sddl: &str| sddl.matches("S-1-9-1179796557-").count();
    let mut ran = Ran {
        lines: vec![
            format!("STATION before {before}"),
            format!("STATION after {after}"),
        ],
        code: None,
        pid: None,
    };
    let checks = [
        (
            "a relaunched toy held running",
            ready && held_exit == Some(0),
        ),
        ("four more relaunches ran", each),
        (
            "the station grants W",
            before.contains("S-1-9-1179796557-1)"),
        ),
        (
            "and no G, the held toy's random one included",
            freedom_sids(&before) == 1 && freedom_sids(&after) == 1,
        ),
        (
            "its DACL is the same after four relaunches with random Gs",
            before == after,
        ),
    ];
    ran.expect(&checks);
    cases.record("relaunch-station-dacl", &ran);
}
