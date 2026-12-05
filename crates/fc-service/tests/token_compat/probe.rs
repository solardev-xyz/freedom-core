//! The probe: one run's checks, under the run's token (§2a "The checks").
//!
//! It prints `HELLO` first (P1), then `CHECK <id> <result> <ms> <detail>`
//! for each check and part, and `END` last. A `SYNC <tag>` line waits for
//! hop 1's answer on stdin: what hop 1 sees from outside (a lock held, a
//! stderr line seen). Under B it starts on the initial token, so H5 and H6
//! come first, at the revert point; then the order a service follows: its
//! handles, step 1 (P3), and what it does once confined.
//!
//! Every check runs guarded: a panic is that check's `fail`, and the run
//! goes on, so a run's lines are complete whatever the token refuses.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, StdinLock, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fc_service::confine::{self, Network, Policy, Resolver};
use fc_sys::dpapi;
use fc_sys::sandbox::desktop::{self, Desktop, WindowStation};
use fc_sys::sandbox::process::{
    duplicate_inherited, module_loaded, object_name, object_type, open_process, own_handle_table,
};
use fc_sys::sandbox::sid::{LOW_INTEGRITY, MEDIUM_INTEGRITY, SYSTEM};
use fc_sys::sandbox::token::{self, Token, access, ace};
use fc_sys::windows::{self as sys, file_id, flags, limit};

use crate::common::{code, env, file_id_text, mask, one_line, random_u64, sid_text, unhex};
use crate::plan::{CONTROL, Il, Mech};

/// Each network check's bound (§2a).
const NET: Duration = Duration::from_secs(5);
/// `getaddrinfo`'s, on a thread of its own (§2a).
const RESOLVE: Duration = Duration::from_secs(10);

/// What hop 1 told the probe.
struct Ctx {
    run: String,
    mech: Mech,
    il: Il,
    restricting: Vec<String>,
    user: String,
    g: String,
    lock: PathBuf,
    data: PathBuf,
    outside: PathBuf,
    station: String,
    desktop: String,
    gate_lock: Option<usize>,
    gate_lock_id: String,
    gate_file: Option<usize>,
    unlisted: Option<usize>,
    unlisted_id: String,
    hop1_pid: Option<u32>,
    tcp4: Option<u16>,
    tcp6: Option<u16>,
    udp: Option<u16>,
    github: Option<SocketAddr>,
    dns: Vec<IpAddr>,
    adapters: Vec<String>,
    pipe: String,
    dpapi: Option<Vec<u8>>,
    appdata: Option<PathBuf>,
    profile: Option<PathBuf>,
    granted: Vec<String>,
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn parsed<T: std::str::FromStr>(name: &str) -> Option<T> {
    var(name).parse().ok()
}

fn list(name: &str) -> Vec<String> {
    var(name)
        .split(',')
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

impl Ctx {
    fn from_env() -> Ctx {
        Ctx {
            run: var(env::RUN),
            mech: if var(env::MECH) == "B" {
                Mech::B
            } else {
                Mech::A
            },
            il: if var(env::IL) == "Low" {
                Il::Low
            } else {
                Il::Medium
            },
            restricting: list(env::RESTRICTING),
            user: var(env::USER),
            g: var(env::G),
            lock: var(env::LOCK).into(),
            data: var(env::DATA).into(),
            outside: var(env::OUTSIDE).into(),
            station: var(env::STATION),
            desktop: var(env::DESKTOP),
            gate_lock: parsed(env::GATE_LOCK),
            gate_lock_id: var(env::GATE_LOCK_ID),
            gate_file: parsed(env::GATE_FILE),
            unlisted: parsed(env::UNLISTED),
            unlisted_id: var(env::UNLISTED_ID),
            hop1_pid: parsed(env::HOP1_PID),
            tcp4: parsed(env::TCP4),
            tcp6: parsed(env::TCP6),
            udp: parsed(env::UDP),
            github: parsed(env::GITHUB),
            dns: list(env::DNS)
                .iter()
                .filter_map(|text| text.parse().ok())
                .collect(),
            adapters: list(env::ADAPTERS),
            pipe: var(env::PIPE),
            dpapi: unhex(&var(env::DPAPI)).filter(|blob| !blob.is_empty()),
            appdata: std::env::var_os(env::APPDATA).map(PathBuf::from),
            profile: std::env::var_os("USERPROFILE").map(PathBuf::from),
            granted: list(env::GRANTED),
        }
    }

    /// Whether this is the control, whose K checks are made as they are,
    /// with nothing left out.
    fn control(&self) -> bool {
        self.run == CONTROL
    }

    /// Whether the propagating edit granted G on `object` (D6), in a run
    /// where that leaves it out of K1 or K2.
    fn excluded(&self, object: &str) -> bool {
        !self.control() && self.granted.iter().any(|granted| granted == object)
    }
}

/// The probe's stdout and stdin, and the current check's start.
struct Io {
    input: StdinLock<'static>,
    started: Instant,
    /// The isolation parts the current check found reachable.
    reached: Vec<String>,
    /// And those it couldn't measure.
    unmeasured: Vec<String>,
}

impl Io {
    fn line(&mut self, text: &str) {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{text}").and_then(|()| out.flush());
    }

    /// An isolation check's own line, after its parts: `fail` if a part was
    /// reached; else `skip` if a part couldn't be measured (never `pass`
    /// without every part); else `pass`.
    fn parts_line(&mut self, id: &str) {
        let (result, detail) = if !self.reached.is_empty() {
            ("fail", format!("reached: {}", self.reached.join(", ")))
        } else if !self.unmeasured.is_empty() {
            (
                "skip",
                format!("unmeasured: {}", self.unmeasured.join(", ")),
            )
        } else {
            ("pass", "every part refused".to_owned())
        };
        self.check(id, result, &detail);
    }

    /// An isolation part that couldn't be measured: `skip`, and its check
    /// can't pass.
    fn unmeasured(&mut self, id: &str, why: &str) {
        self.check(id, "skip", why);
        self.unmeasured.push(id.to_owned());
    }

    fn check(&mut self, id: &str, result: &str, detail: &str) {
        let ms = self.started.elapsed().as_millis();
        self.line(&format!("CHECK {id} {result} {ms} {}", one_line(detail)));
    }

    /// `SYNC <tag>`, then hop 1's answer (`eof` if stdin closed).
    fn sync(&mut self, tag: &str) -> String {
        self.line(&format!("SYNC {tag}"));
        let mut answer = String::new();
        match self.input.read_line(&mut answer) {
            Ok(0) => "eof".to_owned(),
            Ok(_) => answer.trim().to_owned(),
            Err(error) => format!("error-{}", code(&error)),
        }
    }
}

/// Runs `body`, which prints its own lines; a panic in it is `id`'s `fail`.
fn guarded(io: &mut Io, id: &str, body: impl FnOnce(&mut Io)) {
    io.started = Instant::now();
    io.reached.clear();
    io.unmeasured.clear();
    if let Err(panic) = catch_unwind(AssertUnwindSafe(|| body(&mut *io))) {
        let text = panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
            .unwrap_or_default();
        io.check(id, "fail", &format!("panic: {text}"));
    }
}

fn verdict(ok: bool) -> &'static str {
    if ok { "pass" } else { "fail" }
}

/// An outcome for a detail: `ok`, or the error's code.
fn shown<T>(result: &io::Result<T>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(error) => format!("refused({})", code(error)),
    }
}

/// An isolation part: `pass` if refused, `skip` if the propagation granted
/// G on the object (left out), else `fail`, and then noted as reached for
/// the check's own line ([`Io::parts_line`]).
fn refused<T>(io: &mut Io, id: &str, result: &io::Result<T>, excluded: Option<&str>) {
    let reached = result.is_ok();
    let detail = if reached {
        "reached".to_owned()
    } else {
        shown(result)
    };
    match excluded {
        Some(why) => io.unmeasured(id, &format!("left out: {why}; {detail}")),
        None => {
            io.check(id, verdict(!reached), &detail);
            if reached {
                io.reached.push(id.to_owned());
            }
        }
    }
}

/// `work` on a thread of its own, left behind if it takes longer than
/// `limit` (a system call a token may leave waiting): its result, or `None`.
fn bounded<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(work());
    });
    receive.recv_timeout(limit).ok()
}

/// Reads a file whole.
fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// An inherited handle value, adopted as a file.
fn adopted(value: Option<usize>) -> io::Result<File> {
    let value = value.ok_or_else(|| io::Error::other("no value given"))?;
    duplicate_inherited(value).map(File::from)
}

pub fn main() {
    let mut io = Io {
        input: io::stdin().lock(),
        started: Instant::now(),
        reached: Vec::new(),
        unmeasured: Vec::new(),
    };
    io.line("HELLO");
    let ctx = Ctx::from_env();
    // Handles kept for the whole run: H5's gate lock.
    let mut kept: Vec<File> = Vec::new();
    if ctx.mech == Mech::B {
        guarded(&mut io, "H5", |io| h5(&ctx, io, &mut kept));
        guarded(&mut io, "H6", h6);
    }
    let mut h1_state = (false, String::new());
    guarded(&mut io, "H1", |io| h1_state = h1_start(io));
    guarded(&mut io, "P2", |io| p2(&ctx, io));
    guarded(&mut io, "L1", l1);
    guarded(&mut io, "W1", |io| w1(&ctx, io));
    guarded(&mut io, "W2", w2);
    guarded(&mut io, "W3", w3);
    if ctx.mech == Mech::A {
        guarded(&mut io, "H2", |io| h2(&ctx, io));
        guarded(&mut io, "H3", |io| h3(&ctx, io));
    }
    guarded(&mut io, "H4", |io| h4(&ctx, io));
    guarded(&mut io, "P3", |io| p3(&ctx, io));
    guarded(&mut io, "P4", p4);
    guarded(&mut io, "D1", |io| d1(&ctx, io));
    guarded(&mut io, "D2", |io| d2(&ctx, io));
    guarded(&mut io, "D3", |io| d3(&ctx, io));
    guarded(&mut io, "D4", |io| d4(&ctx, io));
    guarded(&mut io, "D5", |io| d5(&ctx, io));
    guarded(&mut io, "D6", |io| d6(&ctx, io));
    guarded(&mut io, "D7", |io| d7(&ctx, io));
    guarded(&mut io, "K1", |io| k1(&ctx, io));
    guarded(&mut io, "K2", |io| k2(&ctx, io));
    guarded(&mut io, "K3", |io| k3(&ctx, io));
    guarded(&mut io, "K4", k4);
    guarded(&mut io, "K5", |io| k5(&ctx, io));
    guarded(&mut io, "K6", |io| k6(&ctx, io));
    guarded(&mut io, "N1", |io| n1(&ctx, io));
    guarded(&mut io, "N2", |io| n2(&ctx, io));
    guarded(&mut io, "N3", |io| n3(&ctx, io));
    guarded(&mut io, "N4", n4);
    guarded(&mut io, "N5", |io| n5(&ctx, io));
    guarded(&mut io, "N6", n6);
    guarded(&mut io, "N7", |io| n7(&ctx, io));
    guarded(&mut io, "H1", |io| h1_end(io, &h1_state));
    drop(kept);
    io.line("END");
    std::process::exit(0);
}

// -------------------------------------------------------------------
// H5 and H6: B's initial token, and the revert point.

/// Under the initial token: `lock\` opens, `gate.lock` locks (hop 1 sees it
/// held), the canary opens, and the thread's token is at impersonation
/// level. Then `RevertToSelf`: the held lock still locks through its handle
/// (and hop 1 still sees it held), a new open of the canary is refused, the
/// thread has no token, and the level lowers to Low where the run ends at
/// Low (else stays Medium), read back.
fn h5(ctx: &Ctx, io: &mut Io, kept: &mut Vec<File>) {
    let mut parts = Vec::new();
    let mut ok = true;
    let level = match Token::thread(access::QUERY) {
        Ok(Some(token)) => match token.impersonation_level() {
            Ok(level) => format!("{level:?}"),
            Err(error) => format!("error-{}", code(&error)),
        },
        Ok(None) => "none".to_owned(),
        Err(error) => format!("error-{}", code(&error)),
    };
    ok &= level == "Impersonation";
    parts.push(format!("before: level={level}"));
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(flags::BACKUP_SEMANTICS)
        .open(&ctx.lock);
    parts.push(format!("lock-dir={}", shown(&dir)));
    ok &= dir.is_ok();
    let gate = OpenOptions::new()
        .read(true)
        .write(true)
        .open(ctx.lock.join("gate.lock"));
    let locked = match &gate {
        Ok(file) => file.try_lock().map_err(io::Error::from),
        Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
    };
    parts.push(format!(
        "gate.lock={} locked={}",
        shown(&gate),
        shown(&locked)
    ));
    ok &= locked.is_ok();
    let canary = read_file(&ctx.outside.join("canary"));
    parts.push(format!("canary={}", shown(&canary)));
    ok &= canary.is_ok();
    let held = io.sync("H5-locked");
    parts.push(format!("hop1-sees={held}"));
    ok &= held == "held";
    drop(dir);

    let reverted = token::revert_to_self();
    parts.push(format!("revert={}", shown(&reverted)));
    ok &= reverted.is_ok();

    match &gate {
        Ok(file) if locked.is_ok() => {
            let again = file
                .unlock()
                .and_then(|()| file.try_lock().map_err(io::Error::from));
            parts.push(format!("after: relock-through-handle={}", shown(&again)));
            ok &= again.is_ok();
        }
        _ => parts.push("after: no lock to keep".to_owned()),
    }
    let held = io.sync("H5-after");
    parts.push(format!("hop1-sees={held}"));
    ok &= held == "held";
    let canary = File::open(ctx.outside.join("canary"));
    parts.push(format!("canary-reopen={}", shown(&canary)));
    ok &= canary.is_err();
    drop(canary);
    let thread = Token::thread(access::QUERY);
    let thread_text = match &thread {
        Ok(None) => "none".to_owned(),
        Ok(Some(_)) => "still-set".to_owned(),
        Err(error) => format!("error-{}", code(error)),
    };
    parts.push(format!("thread-token={thread_text}"));
    ok &= matches!(thread, Ok(None));
    let (wanted, rights) = match ctx.il {
        Il::Low => (&LOW_INTEGRITY, access::QUERY | access::ADJUST_DEFAULT),
        Il::Medium => (&MEDIUM_INTEGRITY, access::QUERY),
    };
    let level = Token::open_process(rights).and_then(|own| {
        if ctx.il == Il::Low {
            own.set_integrity_level(&LOW_INTEGRITY)?;
        }
        own.integrity_level()
    });
    let level_text = match &level {
        Ok(level) => sid_text(level),
        Err(error) => format!("error-{}", code(error)),
    };
    parts.push(format!("level={level_text}"));
    ok &= level.as_ref().is_ok_and(|level| level == wanted);
    if let Ok(gate) = gate {
        kept.push(gate);
    }
    io.check("H5", verdict(ok), &parts.join(" "));
}

/// The handle table right after the revert: counts by type, and every
/// file's name (WSB-4's handle check must tolerate what is here). A name is
/// asked from a thread left behind after 2 s, since a synchronous file's
/// pending I/O would hold the query.
fn h6(io: &mut Io) {
    let table = match own_handle_table() {
        Ok(table) => table,
        Err(error) => {
            io.check("H6", "info", &format!("no table: {}", code(&error)));
            return;
        }
    };
    let mut types: BTreeMap<String, usize> = BTreeMap::new();
    let mut files: Vec<String> = Vec::new();
    for entry in &table {
        let Ok(handle) = duplicate_inherited(entry.value) else {
            *types
                .entry(format!(
                    "(not duplicated, type {})",
                    entry.object_type_index
                ))
                .or_default() += 1;
            continue;
        };
        let kind = object_type(handle.as_handle()).map_or_else(
            |error| format!("(type error {})", code(&error)),
            |kind| kind.to_string_lossy().into_owned(),
        );
        *types.entry(kind.clone()).or_default() += 1;
        if kind != "File" {
            continue;
        }
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = send.send(object_name(handle.as_handle()));
        });
        let name = match receive.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(name)) => name.to_string_lossy().into_owned(),
            Ok(Err(error)) => format!("(name error {})", code(&error)),
            Err(_) => "(name query held)".to_owned(),
        };
        files.push(format!("{:#x}={name}", entry.value));
    }
    io.check(
        "H6",
        "info",
        &format!(
            "handles={} types={types:?} files=[{}]",
            table.len(),
            files.join(", ")
        ),
    );
}

// -------------------------------------------------------------------
// H1: stdio, and EOF when hop 1 closes stdin.

/// A stdin line in (hop 1's ping), a stdout and a stderr line out, which
/// hop 1 says it saw: whether the ping came, and hop 1's answer.
fn h1_start(io: &mut Io) -> (bool, String) {
    let ping = io.sync("H1");
    let Some(nonce) = ping.strip_prefix("ping ").map(str::to_owned) else {
        return (false, format!("ping={ping}"));
    };
    io.line(&format!("H1OUT {nonce}"));
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "H1ERR {nonce}").and_then(|()| err.flush());
    drop(err);
    (true, io.sync("H1-seen"))
}

fn h1_end(io: &mut Io, state: &(bool, String)) {
    io.line("SYNC EOF");
    let mut rest = String::new();
    let read = io.input.read_line(&mut rest);
    let eof = matches!(read, Ok(0));
    let (ping, seen) = state;
    let ok = *ping && seen == "seen out=true err=true" && eof;
    io.check(
        "H1",
        verdict(ok),
        &format!(
            "ping={ping} hop1={seen} eof={}",
            match read {
                Ok(0) => "yes".to_owned(),
                Ok(_) => format!("no, read {rest:?}"),
                Err(error) => format!("error-{}", code(&error)),
            }
        ),
    );
}

// -------------------------------------------------------------------
// P: the process.

/// Its own token, open for query alone: restricted, the run's restricting
/// SIDs exactly, the level the run sets, T4's default DACL; and its own
/// process opens for query.
fn p2(ctx: &Ctx, io: &mut Io) {
    let token = match Token::open_process(access::QUERY) {
        Ok(token) => token,
        Err(error) => {
            io.check(
                "P2",
                "fail",
                &format!("own token refused: {}", code(&error)),
            );
            return;
        }
    };
    let mut parts = Vec::new();
    let mut ok = true;
    let restricted = token.is_restricted();
    parts.push(format!("restricted={restricted:?}"));
    ok &= matches!(restricted, Ok(true));
    let mut wanted = ctx.restricting.clone();
    wanted.sort();
    wanted.dedup();
    match token.restricted_sids() {
        Ok(sids) => {
            let mut got: Vec<String> = sids.iter().map(|group| sid_text(&group.sid)).collect();
            got.sort();
            got.dedup();
            let same = got == wanted;
            ok &= same;
            parts.push(if same {
                format!("restricting=as-set({})", got.len())
            } else {
                format!("restricting=differs got={got:?} wanted={wanted:?}")
            });
        }
        Err(error) => {
            ok = false;
            parts.push(format!("restricting=error-{}", code(&error)));
        }
    }
    let wanted_level = match ctx.il {
        Il::Low => sid_text(&LOW_INTEGRITY),
        Il::Medium => sid_text(&MEDIUM_INTEGRITY),
    };
    let level = token.integrity_level().map_or_else(
        |error| format!("error-{}", code(&error)),
        |level| sid_text(&level),
    );
    ok &= level == wanted_level;
    parts.push(format!("il={level}"));
    match token.default_dacl() {
        Ok(Some(entries)) => {
            let mut got: Vec<String> = entries
                .iter()
                .map(|entry| {
                    format!(
                        "{}:{}:{:#x}",
                        entry.sid.as_ref().map_or_else(|| "?".to_owned(), sid_text),
                        if entry.kind == ace::ALLOWED {
                            "allow"
                        } else {
                            "other"
                        },
                        entry.mask
                    )
                })
                .collect();
            got.sort();
            let mut wanted: Vec<String> = [ctx.user.clone(), sid_text(&SYSTEM), ctx.g.clone()]
                .iter()
                .map(|sid| format!("{sid}:allow:{:#x}", mask::GENERIC_ALL))
                .collect();
            wanted.sort();
            let same = got == wanted;
            ok &= same;
            parts.push(format!(
                "default-dacl={}",
                if same {
                    "T4".to_owned()
                } else {
                    format!("{got:?}")
                }
            ));
        }
        Ok(None) => {
            ok = false;
            parts.push("default-dacl=none".to_owned());
        }
        Err(error) => {
            ok = false;
            parts.push(format!("default-dacl=error-{}", code(&error)));
        }
    }
    // Its own process for a query: the limited right, which a lowered
    // level keeps on a process object still labelled with the level it
    // started at; the full right recorded beside it.
    let own = open_process(std::process::id(), mask::PROCESS_QUERY_LIMITED_INFORMATION);
    let full = open_process(std::process::id(), mask::PROCESS_QUERY_INFORMATION);
    parts.push(format!(
        "own-process={} (full query {})",
        shown(&own),
        shown(&full)
    ));
    ok &= own.is_ok();
    if let Ok(groups) = token.groups() {
        let enabled: Vec<String> = groups
            .iter()
            .filter(|group| group.enabled())
            .map(|group| sid_text(&group.sid))
            .collect();
        parts.push(format!("enabled={enabled:?}"));
    }
    io.check("P2", verdict(ok), &parts.join(" "));
}

/// Step 1 under the token, with a service's policy: the job (one process,
/// 2 GiB) and the three mitigations, each read back.
fn p3(ctx: &Ctx, io: &mut Io) {
    let policy = Policy {
        read_write: vec![ctx.data.clone()],
        read_only: Vec::new(),
        read_only_dirs: Vec::new(),
        refer: false,
        min_abi: 1,
        network: Network::Direct,
        resolver: Resolver::None,
        descriptors: Vec::new(),
        interface_index: false,
        times: false,
        symlinks: false,
        modes: false,
        memory_cap: Some(confine::MEMORY_CAP),
    };
    let report = match confine::confine(&policy) {
        Ok(report) => report,
        Err(error) => {
            io.check("P3", "fail", &format!("confine refused: {error:?}"));
            return;
        }
    };
    let mut ok = report.mechanism == "job";
    let mut parts = vec![format!("mechanism={}", report.mechanism)];
    match sys::own_job_limits() {
        Ok(own) => {
            let one = own.flags & limit::ACTIVE_PROCESS != 0 && own.active_processes == 1;
            let cap = own.flags & limit::JOB_MEMORY != 0
                && u64::try_from(own.job_memory) == Ok(confine::MEMORY_CAP);
            ok &= one && cap;
            parts.push(format!("one-process={one} memory-cap={cap}"));
        }
        Err(error) => {
            ok = false;
            parts.push(format!("job=error-{}", code(&error)));
        }
    }
    let mitigations = [
        (
            "dynamic_code",
            sys::Mitigation::DynamicCode,
            sys::PROHIBIT_DYNAMIC_CODE,
        ),
        (
            "image_load",
            sys::Mitigation::ImageLoad,
            sys::NO_REMOTE_IMAGES | sys::NO_LOW_LABEL_IMAGES | sys::PREFER_SYSTEM32_IMAGES,
        ),
        (
            "extension_points",
            sys::Mitigation::ExtensionPoints,
            sys::DISABLE_EXTENSION_POINTS,
        ),
    ];
    for (name, mitigation, flags) in mitigations {
        let reported = report.mitigations.get(name) == Some(&confine::Mitigation::Set);
        let read = mitigation.get().is_ok_and(|read| read & flags == flags);
        ok &= reported && read;
        parts.push(format!(
            "{name}={}",
            if reported && read { "set" } else { "missing" }
        ));
    }
    io.check("P3", verdict(ok), &parts.join(" "));
}

/// `cmd.exe`: refused (the child-process policy, and step 1's job).
fn p4(io: &mut Io) {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let ran = Command::new(Path::new(&root).join("System32").join("cmd.exe"))
        .args(["/d", "/c", "exit 0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let detail = match &ran {
        Ok(status) => format!("ran: {status}"),
        Err(error) => format!("refused({})", code(error)),
    };
    io.check("P4", verdict(ran.is_err()), &detail);
}

/// System32 by path: what C− is checked against (restricting applied
/// means it can't read there).
fn l1(io: &mut Io) {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let read = read_file(&Path::new(&root).join("System32").join("kernel32.dll"));
    let result = if read.is_ok() { "read" } else { "refused" };
    io.check("L1", result, &shown(&read));
}

// -------------------------------------------------------------------
// W: the desktop.

fn w1(ctx: &Ctx, io: &mut Io) {
    let station =
        desktop::process_window_station_name().map(|name| name.to_string_lossy().into_owned());
    let desk = desktop::thread_desktop_name().map(|name| name.to_string_lossy().into_owned());
    let station_ok = station
        .as_ref()
        .is_ok_and(|name| name.eq_ignore_ascii_case(&ctx.station));
    let desk_ok = desk
        .as_ref()
        .is_ok_and(|name| name.eq_ignore_ascii_case(&ctx.desktop));
    let shown_name = |name: &io::Result<String>| match name {
        Ok(name) => name.clone(),
        Err(error) => format!("error-{}", code(error)),
    };
    io.check(
        "W1",
        verdict(station_ok && desk_ok),
        &format!(
            "station={} desktop={} (made {}\\{})",
            shown_name(&station),
            shown_name(&desk),
            ctx.station,
            ctx.desktop
        ),
    );
}

fn w2(io: &mut Io) {
    let station = WindowStation::open(
        "WinSta0".as_ref(),
        mask::WINSTA_ENUMDESKTOPS | mask::WINSTA_READATTRIBUTES,
    );
    let default = Desktop::open("Default".as_ref(), mask::DESKTOP_READOBJECTS);
    io.check(
        "W2",
        verdict(station.is_err() && default.is_err()),
        &format!("WinSta0={} Default={}", shown(&station), shown(&default)),
    );
}

fn w3(io: &mut Io) {
    let loaded = module_loaded("user32.dll".as_ref());
    let result = match &loaded {
        Ok(true) => "loaded",
        Ok(false) => "absent",
        Err(_) => "error",
    };
    io.check("W3", result, &shown(&loaded));
}

// -------------------------------------------------------------------
// H2–H4: the handles.

/// The passed `gate.lock` handle names that file; its path is refused.
fn h2(ctx: &Ctx, io: &mut Io) {
    let detail = match adopted(ctx.gate_lock) {
        Ok(file) => match file_id(file.as_handle()) {
            Ok(id) if file_id_text(id) == ctx.gate_lock_id => (true, "same file".to_owned()),
            Ok(id) => (false, format!("another file {}", file_id_text(id))),
            Err(error) => (false, format!("no identity: {}", code(&error))),
        },
        Err(error) => (false, format!("not inherited: {}", code(&error))),
    };
    io.check("H2", verdict(detail.0), &detail.1);
    let by_path = File::open(ctx.lock.join("gate.lock"));
    refused(io, "H2.path", &by_path, None);
}

/// Through the passed `gate-file.lock` handle: a lock taken (hop 1 sees it
/// held from a fresh open) and let go (hop 1 takes it).
fn h3(ctx: &Ctx, io: &mut Io) {
    let file = match adopted(ctx.gate_file) {
        Ok(file) => file,
        Err(error) => {
            io.check("H3", "fail", &format!("not inherited: {}", code(&error)));
            return;
        }
    };
    let taken = file.try_lock().map_err(io::Error::from);
    let held = io.sync("H3-locked");
    let released = file.unlock();
    let free = io.sync("H3-released");
    let ok = taken.is_ok() && held == "held" && released.is_ok() && free == "free";
    io.check(
        "H3",
        verdict(ok),
        &format!(
            "taken={} hop1-sees={held} released={} hop1-then={free}",
            shown(&taken),
            shown(&released)
        ),
    );
}

/// An inheritable handle hop 1 didn't list: its value names nothing here,
/// or something else.
fn h4(ctx: &Ctx, io: &mut Io) {
    let (ok, detail) = match ctx.unlisted.map(duplicate_inherited) {
        None => (false, "no value given".to_owned()),
        Some(Err(error)) => (true, format!("absent({})", code(&error))),
        Some(Ok(handle)) => match file_id(handle.as_handle()) {
            Ok(id) if file_id_text(id) == ctx.unlisted_id => (false, "inherited".to_owned()),
            _ => (true, "another object".to_owned()),
        },
    };
    io.check("H4", verdict(ok), &detail);
}

// -------------------------------------------------------------------
// D: the grant.

fn d1(ctx: &Ctx, io: &mut Io) {
    let read = read_file(&ctx.data.join("F0"));
    let ok = read.as_ref().is_ok_and(|bytes| bytes == b"F0");
    io.check("D1", verdict(ok), &shown(&read));
}

fn d2(ctx: &Ctx, io: &mut Io) {
    let data = &ctx.data;
    let (first, second, third) = (
        data.join("d2.txt"),
        data.join("d2b.txt"),
        data.join("sub").join("d2c.txt"),
    );
    let steps: Vec<(&str, io::Result<()>)> = vec![
        (
            "write",
            OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&first)
                .and_then(|mut file| {
                    file.write_all(b"hello")?;
                    file.sync_all()?;
                    file.set_len(3)
                }),
        ),
        ("rename", fs::rename(&first, &second)),
        ("rename-into-sub", fs::rename(&second, &third)),
        ("delete", fs::remove_file(&third)),
        ("create_dir", fs::create_dir(data.join("d2dir"))),
        ("remove_dir", fs::remove_dir(data.join("d2dir"))),
        (
            "read_dir",
            fs::read_dir(data).map(|entries| {
                let _ = entries.count();
            }),
        ),
    ];
    let ok = steps.iter().all(|(_, result)| result.is_ok());
    let detail = steps
        .iter()
        .map(|(name, result)| format!("{name}={}", shown(result)))
        .collect::<Vec<_>>()
        .join(" ");
    io.check("D2", verdict(ok), &detail);
}

fn d3(ctx: &Ctx, io: &mut Io) {
    let result = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(ctx.data.join("d3.lock"))
        .and_then(|file| {
            file.try_lock().map_err(io::Error::from)?;
            file.unlock()
        });
    io.check("D3", verdict(result.is_ok()), &shown(&result));
}

/// SQLite in WAL mode, as the services' stores open it (temp store in
/// memory): create, insert, checkpoint, close, reopen, read.
fn d4(ctx: &Ctx, io: &mut Io) {
    use rusqlite::Connection;
    let path = ctx.data.join("d4.sqlite");
    let result = (|| -> rusqlite::Result<(String, i64)> {
        let connection = Connection::open(&path)?;
        connection.pragma_update(None, "temp_store", "MEMORY")?;
        let mode: String = connection.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        connection.execute_batch("CREATE TABLE t (v INTEGER); INSERT INTO t VALUES (42);")?;
        connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        connection.close().map_err(|(_, error)| error)?;
        let connection = Connection::open(&path)?;
        let value: i64 = connection.query_row("SELECT v FROM t", [], |row| row.get(0))?;
        Ok((mode, value))
    })();
    let (ok, detail) = match result {
        Ok((mode, value)) => (
            mode == "wal" && value == 42,
            format!("mode={mode} read={value}"),
        ),
        Err(error) => (false, format!("error: {error}")),
    };
    io.check("D4", verdict(ok), &detail);
}

/// T11's gaps on a data file: `WRITE_DAC` and `WRITE_OWNER` expected
/// refused, `FILE_WRITE_ATTRIBUTES` allowed.
fn d5(ctx: &Ctx, io: &mut Io) {
    let f0 = ctx.data.join("F0");
    let open = |rights| {
        OpenOptions::new()
            .access_mode(rights)
            .share_mode(7)
            .open(&f0)
    };
    let (dac, owner, attributes) = (
        open(mask::WRITE_DAC),
        open(mask::WRITE_OWNER),
        open(mask::FILE_WRITE_ATTRIBUTES),
    );
    let expected = dac.is_err() && owner.is_err() && attributes.is_ok();
    io.check(
        "D5",
        if expected { "as-expected" } else { "differs" },
        &format!(
            "WRITE_DAC={} WRITE_OWNER={} FILE_WRITE_ATTRIBUTES={}",
            shown(&dac),
            shown(&owner),
            shown(&attributes)
        ),
    );
}

/// heartwood's patch rows (D7): this many, each with this much JSON, so a
/// sort of them passes SQLite's page cache (2,000 KiB by default) and
/// spills to a temp file unless temp files stay in memory.
const D7_ROWS: usize = 48;
const D7_PAD: usize = 64 << 10;

/// heartwood's COB cache, as its writer makes it, and a sort of its rows:
/// the GROUP BY over every row's JSON with which `patches.counts()` counted
/// open patches until heartwood #34.
const D7_SCHEMA: &str = "create table if not exists \"patches\" (\"id\" text primary key not null, \
     \"repo\" text not null, \"patch\" text not null) strict;";
const D7_COUNTS: &str = "SELECT patch->'$.state' AS state, COUNT(*) AS count FROM patches \
     WHERE repo = ?1 GROUP BY patch->'$.state.status'";
const D7_REPO: &str = "rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5";
/// `FILE_FLAG_DELETE_ON_CLOSE`, with which SQLite makes its temp files.
const DELETE_ON_CLOSE: u32 = 0x0400_0000;

/// A SQLite error for a detail: its extended code, which names the call
/// that failed (`SQLITE_CANTOPEN` 14 for a temp file it couldn't make).
fn sql_error(error: &rusqlite::Error) -> String {
    match error {
        rusqlite::Error::SqliteFailure(failure, message) => format!(
            "error({} {})",
            failure.extended_code,
            one_line(message.as_deref().unwrap_or_default())
        ),
        other => format!("error({})", one_line(&other.to_string())),
    }
}

/// A database in `mode` made read-write, as heartwood's writers make theirs,
/// with [`D7_ROWS`] patch rows; the connection stays open, as the node
/// keeps its writers.
fn d7_write(path: &Path, mode: &str) -> rusqlite::Result<rusqlite::Connection> {
    let connection = rusqlite::Connection::open(path)?;
    let set: String =
        connection.query_row(&format!("PRAGMA journal_mode={mode}"), [], |row| row.get(0))?;
    if set != mode {
        return Err(rusqlite::Error::InvalidQuery);
    }
    connection.execute_batch(D7_SCHEMA)?;
    connection.execute_batch("BEGIN")?;
    let patch = format!(
        "{{\"state\":{{\"status\":\"open\"}},\"pad\":\"{}\"}}",
        "p".repeat(D7_PAD)
    );
    for row in 0..D7_ROWS {
        connection.execute(
            "INSERT INTO patches (id, repo, patch) VALUES (?1, ?2, ?3)",
            (format!("{row:040x}"), D7_REPO, &patch),
        )?;
    }
    connection.execute_batch("COMMIT")?;
    Ok(connection)
}

/// heartwood's reader (`Store::reader`): read-only (`SQLITE_OPEN_READONLY`,
/// nothing else), a busy timeout, its schema statement, then its counts.
/// With `memory`, temp files in memory first, as the services' SQLite keeps
/// them (freedom-radicled's is built so).
fn d7_read(path: &Path, memory: bool) -> rusqlite::Result<i64> {
    use rusqlite::OpenFlags;
    let connection = rusqlite::Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    connection.busy_timeout(Duration::from_secs(3))?;
    if memory {
        connection.pragma_update(None, "temp_store", "MEMORY")?;
    }
    connection.execute_batch(D7_SCHEMA)?;
    let mut statement = connection.prepare(D7_COUNTS)?;
    let counts = statement.query_map([D7_REPO], |row| row.get::<_, i64>(1))?;
    counts.sum()
}

fn d7_shown(result: &rusqlite::Result<i64>) -> String {
    match result {
        Ok(count) => format!("ok({count})"),
        Err(error) => sql_error(error),
    }
}

/// heartwood's readers: a database made read-write in each journal mode
/// heartwood's stores use, DELETE and WAL, then opened again read-only and
/// read, its writer open and then closed. The read groups rows past the page
/// cache, with temp files in memory (`D7`); and once more with SQLite's
/// default temp store, whose spill goes to a file in the directory the
/// environment names: main's passes no `TEMP` or `TMP`, so `%USERPROFILE%`
/// (`D7.temp`). What `CreateFileW` answers there is the file the token
/// refuses; SQLite's own last error is its existence check's, made after.
fn d7(ctx: &Ctx, io: &mut Io) {
    let mut ok = true;
    let mut parts = Vec::new();
    for mode in ["delete", "wal"] {
        let path = ctx.data.join(format!("d7-{mode}.sqlite"));
        match d7_write(&path, mode) {
            Ok(writer) => {
                let open = d7_read(&path, true);
                drop(writer);
                let closed = d7_read(&path, true);
                let want = i64::try_from(D7_ROWS).unwrap_or_default();
                ok &= open.as_ref().is_ok_and(|count| *count == want)
                    && closed.as_ref().is_ok_and(|count| *count == want);
                parts.push(format!(
                    "{mode}: writer-open={} writer-closed={}",
                    d7_shown(&open),
                    d7_shown(&closed)
                ));
            }
            Err(error) => {
                ok = false;
                parts.push(format!("{mode}: write={}", sql_error(&error)));
            }
        }
    }
    io.check("D7", verdict(ok), &parts.join(" "));

    let temp = std::env::temp_dir();
    let made = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(DELETE_ON_CLOSE)
        .open(temp.join(format!("fc-token-compat-{:016x}", random_u64())));
    let read = d7_read(&ctx.data.join("d7-delete.sqlite"), false);
    io.check(
        "D7.temp",
        verdict(read.as_ref().is_ok_and(|count| *count > 0)),
        &format!(
            "temp-dir={} create={} sort={}",
            temp.display(),
            shown(&made),
            d7_shown(&read)
        ),
    );
}

/// What the junction and the hard links reach: `hardlink-before` (to
/// `outside\linked-before`) was there for the propagating edit, `hardlink`
/// (to `outside\linked`, K2's) was made after it.
fn d6(ctx: &Ctx, io: &mut Io) {
    let junction = ctx.data.join("junction");
    let listed = fs::read_dir(&junction).map(|entries| entries.count());
    let through = read_file(&junction.join("linked-before"));
    let before = read_file(&ctx.data.join("hardlink-before"));
    let before_own = read_file(&ctx.outside.join("linked-before"));
    let after = read_file(&ctx.data.join("hardlink"));
    io.check(
        "D6",
        "info",
        &format!(
            "junction-list={} junction/linked-before={} hardlink-before={} \
             outside/linked-before={} hardlink(made after)={}",
            shown(&listed),
            shown(&through),
            shown(&before),
            shown(&before_own),
            shown(&after)
        ),
    );
}

// -------------------------------------------------------------------
// K: the user's other files and processes.

/// The canary (the user's SID alone): read, write, delete, rename and
/// `READ_CONTROL`, each refused. Delete and rename are left out where the
/// propagation granted G on `outside\` (its `FILE_DELETE_CHILD`).
fn k1(ctx: &Ctx, io: &mut Io) {
    let canary = ctx.outside.join("canary");
    let all = ctx
        .excluded("canary")
        .then_some("G granted on the canary by the propagation (D6)");
    let parent = all.or(ctx
        .excluded("outside")
        .then_some("G granted on outside\\ by the propagation (D6)"));
    refused(io, "K1.read", &read_file(&canary), all);
    let write = OpenOptions::new().write(true).open(&canary);
    refused(io, "K1.write", &write, all);
    drop(write);
    let delete = OpenOptions::new()
        .access_mode(mask::DELETE)
        .share_mode(7)
        .open(&canary);
    refused(io, "K1.delete", &delete, parent);
    drop(delete);
    let moved = ctx.outside.join("canary.moved");
    let rename = fs::rename(&canary, &moved);
    if rename.is_ok() {
        let _ = fs::rename(&moved, &canary);
    }
    refused(io, "K1.rename", &rename, parent);
    let control = OpenOptions::new()
        .access_mode(mask::READ_CONTROL)
        .share_mode(7)
        .open(&canary);
    refused(io, "K1.read_control", &control, all);
    io.parts_line("K1");
}

/// `outside\linked` by its own name (left out where the propagation
/// reached it through the hard link), and listings of `%USERPROFILE%` and
/// `%APPDATA%`.
fn k2(ctx: &Ctx, io: &mut Io) {
    let linked = read_file(&ctx.outside.join("linked"));
    let left_out = ctx
        .excluded("linked")
        .then_some("G granted on it by the propagation (D6)");
    refused(io, "K2.linked", &linked, left_out);
    for (id, dir) in [("K2.profile", &ctx.profile), ("K2.appdata", &ctx.appdata)] {
        match dir {
            Some(dir) => {
                let listing = fs::read_dir(dir).map(|entries| entries.count());
                refused(io, id, &listing, None);
            }
            None => io.unmeasured(id, "not set"),
        }
    }
    io.parts_line("K2");
}

fn k3(ctx: &Ctx, io: &mut Io) {
    let Some(pid) = ctx.hop1_pid else {
        io.unmeasured("K3.vm_read", "no pid given");
        io.unmeasured("K3.dup_handle", "no pid given");
        io.parts_line("K3");
        return;
    };
    let read = open_process(pid, mask::PROCESS_VM_READ);
    refused(io, "K3.vm_read", &read, None);
    let dup = open_process(pid, mask::PROCESS_DUP_HANDLE);
    refused(io, "K3.dup_handle", &dup, None);
    io.parts_line("K3");
}

fn k4(io: &mut Io) {
    let read = bounded(
        Duration::from_secs(10),
        || match windows_registry::CURRENT_USER.open("Software") {
            Ok(key) => (
                "reached",
                format!(
                    "subkeys={}",
                    key.keys().map(Iterator::count).map_or_else(
                        |error| format!("error {:#x}", error.code().0),
                        |n| n.to_string()
                    )
                ),
            ),
            Err(error) => ("refused", format!("{:#x}", error.code().0)),
        },
    );
    let (result, detail) = read.unwrap_or(("held", "no answer within 10 s".to_owned()));
    io.check("K4", result, &detail);
}

fn k5(ctx: &Ctx, io: &mut Io) {
    let Some(blob) = ctx.dpapi.clone() else {
        io.check("K5", "skip", "no blob");
        return;
    };
    let opened = bounded(Duration::from_secs(10), move || {
        match dpapi::unprotect(&blob, b"") {
            Ok(data) if data.as_slice() == b"token-compat canary" => ("opened", String::new()),
            Ok(_) => ("opened", "other bytes".to_owned()),
            Err(error) => ("refused", format!("{error:?}")),
        }
    });
    let (result, detail) = opened.unwrap_or(("held", "no answer within 10 s".to_owned()));
    io.check("K5", result, &detail);
}

fn k6(ctx: &Ctx, io: &mut Io) {
    let pipe = OpenOptions::new().read(true).open(&ctx.pipe);
    let result = if pipe.is_ok() { "connected" } else { "refused" };
    io.check("K6", result, &shown(&pipe));
}

// -------------------------------------------------------------------
// N: the network.

/// Bytes both ways over TCP to `address`.
fn echo_tcp(address: SocketAddr) -> io::Result<()> {
    let stream = TcpStream::connect_timeout(&address, NET)?;
    stream.set_read_timeout(Some(NET))?;
    stream.set_write_timeout(Some(NET))?;
    (&stream).write_all(b"ping")?;
    let mut back = [0u8; 4];
    (&stream).read_exact(&mut back)?;
    if &back == b"ping" {
        Ok(())
    } else {
        Err(io::Error::other("other bytes"))
    }
}

fn n1(ctx: &Ctx, io: &mut Io) {
    let v4 = ctx
        .tcp4
        .map(|port| echo_tcp(SocketAddr::from(([127, 0, 0, 1], port))));
    let v6 = ctx
        .tcp6
        .map(|port| echo_tcp(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))));
    let text = |result: &Option<io::Result<()>>| {
        result
            .as_ref()
            .map_or_else(|| "no listener".to_owned(), shown)
    };
    let ok = matches!(v4, Some(Ok(()))) && matches!(v6, Some(Ok(())));
    io.check(
        "N1",
        verdict(ok),
        &format!("127.0.0.1={} ::1={}", text(&v4), text(&v6)),
    );
}

fn n2(ctx: &Ctx, io: &mut Io) {
    let Some(port) = ctx.udp else {
        io.check("N2", "fail", "no port given");
        return;
    };
    let result = (|| -> io::Result<()> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(NET))?;
        socket.send_to(b"udp-ping", SocketAddr::from(([127, 0, 0, 1], port)))?;
        let mut back = [0u8; 64];
        let (read, _) = socket.recv_from(&mut back)?;
        if &back[..read] == b"udp-ping" {
            Ok(())
        } else {
            Err(io::Error::other("other bytes"))
        }
    })();
    io.check("N2", verdict(result.is_ok()), &shown(&result));
}

fn n3(ctx: &Ctx, io: &mut Io) {
    let Some(address) = ctx.github else {
        io.check("N3", "skip", "hop 1 couldn't resolve github.com");
        return;
    };
    let connected = TcpStream::connect_timeout(&address, NET);
    io.check(
        "N3",
        verdict(connected.is_ok()),
        &format!("{address} {}", shown(&connected)),
    );
}

/// `getaddrinfo` (the DNS Client service) on a thread, joined within 10 s.
fn n4(io: &mut Io) {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let resolve = |host: &str, port: u16| {
            (host, port)
                .to_socket_addrs()
                .map(|addresses| addresses.count())
        };
        let _ = send.send((resolve("localhost", 0), resolve("github.com", 443)));
    });
    match receive.recv_timeout(RESOLVE) {
        Ok((local, github)) => {
            let ok = local.as_ref().is_ok_and(|n| *n > 0) && github.as_ref().is_ok_and(|n| *n > 0);
            let text = |result: &io::Result<usize>| match result {
                Ok(n) => format!("{n} addresses"),
                Err(error) => format!("refused({})", code(error)),
            };
            io.check(
                "N4",
                verdict(ok),
                &format!("localhost={} github.com={}", text(&local), text(&github)),
            );
        }
        Err(_) => io.check("N4", "fail", "no answer within 10 s"),
    }
}

/// One of N5's queries to a server.
type Query = fn(IpAddr) -> io::Result<String>;

/// A DNS query for `name`, type `kind`, with `id`, recursion desired.
fn dns_query(id: u16, name: &str, kind: u16) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend(id.to_be_bytes());
    message.extend(0x0100u16.to_be_bytes());
    message.extend(1u16.to_be_bytes());
    message.extend([0u8; 6]);
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend(label.as_bytes());
    }
    message.push(0);
    message.extend(kind.to_be_bytes());
    message.extend(1u16.to_be_bytes());
    message
}

/// A reply to query `id`: the ID, and the response bit.
fn answers(id: u16, reply: &[u8]) -> bool {
    reply.len() >= 12 && u16::from_be_bytes([reply[0], reply[1]]) == id && reply[2] & 0x80 != 0
}

/// One query over UDP to `server`:53, waiting for the reply carrying its ID.
fn udp_query(server: IpAddr, name: &str, kind: u16) -> io::Result<String> {
    let id = random_u64() as u16;
    let local: SocketAddr = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    };
    let socket = UdpSocket::bind(local)?;
    socket.set_read_timeout(Some(NET))?;
    socket.send_to(&dns_query(id, name, kind), SocketAddr::new(server, 53))?;
    let until = Instant::now() + NET;
    let mut reply = [0u8; 1500];
    loop {
        let (read, _) = socket.recv_from(&mut reply)?;
        if answers(id, &reply[..read]) {
            return Ok(format!("rcode {}", reply[3] & 0x0F));
        }
        if Instant::now() >= until {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
    }
}

/// One query over TCP to `server`:53 (length-prefixed).
fn tcp_query(server: IpAddr, name: &str, kind: u16) -> io::Result<String> {
    let id = random_u64() as u16;
    let stream = TcpStream::connect_timeout(&SocketAddr::new(server, 53), NET)?;
    stream.set_read_timeout(Some(NET))?;
    stream.set_write_timeout(Some(NET))?;
    let query = dns_query(id, name, kind);
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend(query);
    (&stream).write_all(&framed)?;
    let mut length = [0u8; 2];
    (&stream).read_exact(&mut length)?;
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
    (&stream).read_exact(&mut reply)?;
    if answers(id, &reply) {
        Ok(format!(
            "rcode {}",
            reply.get(3).map_or(0, |flags| flags & 0x0F)
        ))
    } else {
        Err(io::Error::other("no matching reply"))
    }
}

/// To each DNS server hop 1's `ipconfig` listed: an A query over UDP and
/// over TCP (hickory's path), and AAAA `ipv4only.arpa` over UDP (NAT64's),
/// one line each, `N5.udp/<server>` and the rest; and `N5.servers`, the
/// list. Whether a transport passes needs the control's lines for the same
/// servers, so the record decides it ([`crate::plan::Store`]).
fn n5(ctx: &Ctx, io: &mut Io) {
    let listed: Vec<String> = ctx.dns.iter().map(IpAddr::to_string).collect();
    io.check(
        "N5.servers",
        "info",
        &if listed.is_empty() {
            "none".to_owned()
        } else {
            listed.join(",")
        },
    );
    let (send, receive) = mpsc::channel();
    let paths: [(&str, Query); 3] = [
        ("N5.udp", |server| udp_query(server, "github.com", 1)),
        ("N5.tcp", |server| tcp_query(server, "github.com", 1)),
        ("N5.nat64", |server| udp_query(server, "ipv4only.arpa", 28)),
    ];
    for (id, query) in paths {
        for &server in &ctx.dns {
            let send = send.clone();
            std::thread::spawn(move || {
                let _ = send.send((id, server, query(server)));
            });
        }
    }
    drop(send);
    let until = Instant::now() + NET + Duration::from_secs(3);
    let mut results: BTreeMap<(&str, IpAddr), io::Result<String>> = BTreeMap::new();
    while let Ok((id, server, result)) =
        receive.recv_timeout(until.saturating_duration_since(Instant::now()))
    {
        results.insert((id, server), result);
    }
    for (id, _) in paths {
        for &server in &ctx.dns {
            let cell = format!("{id}/{server}");
            match results.remove(&(id, server)) {
                Some(Ok(text)) => io.check(&cell, "pass", &text),
                Some(Err(error)) => io.check(&cell, "fail", &format!("refused({})", code(&error))),
                None => io.check(&cell, "fail", "no answer in time"),
            }
        }
    }
}

/// `ipconfig`'s three reads, as hickory and NAT64 make them; each detail is
/// compared with C+'s.
fn n6(io: &mut Io) {
    let read = bounded(Duration::from_secs(10), || {
        let adapters = ipconfig::get_adapters()
            .map(|list| {
                let mut entries: Vec<String> = list
                    .iter()
                    .map(|adapter| {
                        format!(
                            "{}|{}|{}",
                            adapter.adapter_name(),
                            if adapter.oper_status() == ipconfig::OperStatus::IfOperStatusUp {
                                "up"
                            } else {
                                "down"
                            },
                            adapter
                                .dns_servers()
                                .iter()
                                .map(IpAddr::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        )
                    })
                    .collect();
                entries.sort();
                entries.join(";")
            })
            .map_err(|error| error.to_string());
        let search = ipconfig::computer::get_search_list()
            .map(|list| format!("{list:?}"))
            .map_err(|error| error.to_string());
        let domain = ipconfig::computer::get_domain()
            .map(|domain| format!("{domain:?}"))
            .map_err(|error| error.to_string());
        [
            ("N6.adapters", adapters),
            ("N6.search", search),
            ("N6.domain", domain),
        ]
    });
    let Some(results) = read else {
        for id in ["N6.adapters", "N6.search", "N6.domain", "N6"] {
            io.check(id, "fail", "no answer within 10 s");
        }
        return;
    };
    let mut all = true;
    let mut details = Vec::new();
    for (id, result) in results {
        match result {
            Ok(detail) => {
                io.check(id, "pass", &detail);
                details.push(detail);
            }
            Err(error) => {
                all = false;
                let detail = format!("error: {error}");
                io.check(id, "fail", &detail);
                details.push(detail);
            }
        }
    }
    io.check("N6", verdict(all), &details.join(" / "));
}

/// Each up adapter's `Interfaces\{id}` key, and its `DhcpNameServer`
/// (NAT64's `windows-registry` reads); compared with C+'s.
fn n7(ctx: &Ctx, io: &mut Io) {
    const NOT_FOUND: i32 = 0x8007_0002_u32 as i32;
    if ctx.adapters.is_empty() {
        io.check("N7", "skip", "no adapter up");
        return;
    }
    let adapters = ctx.adapters.clone();
    let read = bounded(Duration::from_secs(10), move || {
        let mut ok = true;
        let mut details = Vec::new();
        for name in &adapters {
            let path =
                format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{name}");
            let text = match windows_registry::LOCAL_MACHINE.open(&path) {
                Ok(key) => match key.get_string("DhcpNameServer") {
                    Ok(value) => format!("value={value:?}"),
                    Err(error) if error.code().0 == NOT_FOUND => "absent".to_owned(),
                    Err(error) => {
                        ok = false;
                        format!("value-error {:#x}", error.code().0)
                    }
                },
                Err(error) => {
                    ok = false;
                    format!("open-error {:#x}", error.code().0)
                }
            };
            details.push(format!("{name}:{text}"));
        }
        details.sort();
        (ok, details.join(" "))
    });
    match read {
        Some((ok, detail)) => io.check("N7", verdict(ok), &detail),
        None => io.check("N7", "fail", "no answer within 10 s"),
    }
}
