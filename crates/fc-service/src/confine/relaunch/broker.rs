//! The broker's side of the relaunch (the module's "The broker"), and the
//! steps the restricted token's compatibility test (`tests/token_compat`,
//! WSB-1c) starts its probes with too, so the two can't drift: T4's token,
//! B's initial token, the window station and desktop, J, and the creation.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::io::{AsHandle as _, AsRawHandle as _, BorrowedHandle};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fc_sys::sandbox::acl::{
    self, Acl, Dacl, Entry, Inheritance, Mode, ObjectKind, SecurityDescriptor, Update, info,
};
use fc_sys::sandbox::desktop::{Desktop, WindowStation};
use fc_sys::sandbox::process::{AttributeList, Child, ChildProcesses, Spawn, spawn_suspended};
use fc_sys::sandbox::sid::{
    EVERYONE, GRANT_PREFIX, MEDIUM_INTEGRITY, RESOURCE_MANAGER_AUTHORITY, SYSTEM, Sid, USERS,
};
use fc_sys::sandbox::token::{self, Duplicate, Thread, Token, access};
use fc_sys::windows::{Job, Limits, limit};
use serde_json::json;

use super::shape::State;
use super::{Fallback, Flaw, MARKER, Marker, RelaunchOptions, SidSet, Step, fallback_for};
use crate::confine::Status;
use crate::confine::acl::GrantSid;
use crate::exit::Exit;
use crate::log;

/// `GENERIC_ALL`: what the token's default DACL, the desktop and the window
/// station grant (as the compatibility test granted them).
const GENERIC_ALL: u32 = 0x1000_0000;

/// `ERROR_INVALID_DATA`: the broker's own token lacks what T4 keeps.
const ERROR_INVALID_DATA: i32 = 13;

/// The exit code a child that never ran is ended with, after a refusal past
/// its creation.
const NEVER_RAN: u32 = 1;

/// A relaunch step something outside refused (T12): the call, and its
/// error, whose Win32 code it keeps.
#[derive(Debug)]
pub struct Refusal {
    pub call: &'static str,
    pub error: io::Error,
}

impl Refusal {
    /// How the broker's step 1 reports it: `unavailable` where an older
    /// Windows lacks an attribute (R10: `ERROR_NOT_SUPPORTED`, or
    /// `ERROR_INVALID_PARAMETER`, from the attribute list), `blocked`
    /// otherwise. The reason names the call and the code, never a path.
    fn fallback(&self) -> Fallback {
        let code = self.error.raw_os_error();
        let error = match code {
            Some(code) => format!("Win32 error {code}"),
            None => self.error.kind().to_string(),
        };
        if self.call == Step::Attributes.call() && matches!(code, Some(50 | 87)) {
            Fallback {
                status: Status::Unavailable,
                reason: format!(
                    "this Windows lacks a process attribute the restricted token's relaunch needs ({}: {error}); served on step 1",
                    self.call
                ),
            }
        } else {
            Fallback {
                status: Status::Blocked,
                reason: format!(
                    "the restricted token's relaunch was refused at {}: {error}; served on step 1",
                    self.call
                ),
            }
        }
    }
}

impl From<Refusal> for io::Error {
    fn from(refusal: Refusal) -> io::Error {
        io::Error::new(
            refusal.error.kind(),
            format!("{}: {}", refusal.call, refusal.error),
        )
    }
}

/// An error of `call`'s, as a refusal.
fn at(call: &'static str) -> impl FnOnce(io::Error) -> Refusal {
    move |error| Refusal { call, error }
}

/// The D2 seam: `step` refused with the code `refuse` gives it, if it names
/// it.
fn forced(refuse: Option<(Step, i32)>, step: Step) -> Result<(), Refusal> {
    match refuse {
        Some((named, code)) if named == step => Err(Refusal {
            call: step.call(),
            error: io::Error::from_raw_os_error(code),
        }),
        _ => Ok(()),
    }
}

/// W, `S-1-9-1179796557-1`: the one SID the logon session's window station
/// grants relaunched tokens, which each restricts with (the module's "The
/// broker"). Two sub-authorities, where every G has five, so it is no G.
pub fn station_sid() -> io::Result<Sid> {
    Sid::new(RESOURCE_MANAGER_AUTHORITY, &[GRANT_PREFIX, 1])
}

/// The restricting SIDs of `set` (T5): each grant's G (the process's own,
/// `own`, where it has no grant), Users, Everyone under S1, and W.
pub(super) fn restricting_sids(
    grants: &[GrantSid],
    own: GrantSid,
    set: SidSet,
    station: &Sid,
) -> Vec<Sid> {
    let mut sids: Vec<Sid> = grants.iter().map(GrantSid::sid).collect();
    if grants.is_empty() {
        sids.push(own.sid());
    }
    sids.push(USERS.clone());
    if set == SidSet::S1 {
        sids.push(EVERYONE.clone());
    }
    sids.push(station.clone());
    dedupe(sids)
}

/// `sids` with each SID once, in order.
fn dedupe(sids: Vec<Sid>) -> Vec<Sid> {
    let mut seen: Vec<Sid> = Vec::with_capacity(sids.len());
    for sid in sids {
        if !seen.contains(&sid) {
            seen.push(sid);
        }
    }
    seen
}

/// A restricted copy of `process` in T4's shape: `enabled` kept and every
/// other group deny-only, `DISABLE_MAX_PRIVILEGE`, `restricting` exactly, at
/// `level`, owned by `user`, its default DACL the user, SYSTEM and `own`,
/// and its object granting `user` and `own` query and adjust-default, so the
/// process started with it can read it back and lower its level: both of
/// its access checks pass, the user's through `user` and the restricting
/// one through `own`. The object's other entries come from the broker's
/// default DACL, which for an elevated administrator grants Administrators
/// (deny-only in the token) and SYSTEM, not the user.
pub fn restricted_token(
    process: &Token,
    user: &Sid,
    enabled: &[&Sid],
    restricting: &[&Sid],
    level: &Sid,
    own: &Sid,
) -> Result<Token, Refusal> {
    let token = process
        .restrict(enabled, restricting)
        .map_err(at("CreateRestrictedToken"))?;
    token
        .set_integrity_level(level)
        .map_err(at("SetTokenInformation (its integrity level)"))?;
    token
        .set_owner(user)
        .map_err(at("SetTokenInformation (its default owner)"))?;
    let all = |sid| Entry {
        sid,
        access: GENERIC_ALL,
        mode: Mode::Grant,
        inheritance: 0,
    };
    let dacl =
        Acl::merged(None, &[all(user), all(&SYSTEM), all(own)]).map_err(at("SetEntriesInAclW"))?;
    token
        .set_default_dacl(dacl.as_acl())
        .map_err(at("SetTokenInformation (its default DACL)"))?;
    grant(
        token.as_handle(),
        ObjectKind::Kernel,
        &[user, own],
        access::QUERY | access::ADJUST_DEFAULT,
    )
    .map_err(at("SetSecurityInfo (the token's object)"))?;
    Ok(token)
}

/// B's initial token (T7), the same access as `process`'s own, as Chromium's
/// initial token: no group made deny-only, so each keeps the state
/// `process` gives it (enabled, deny-only or disabled), and restricted with
/// every SID of `process` (its user, and each group but the integrity label)
/// and `extra`, so the restricting check passes wherever the normal one
/// does; Medium; T4's default DACL and object entries for `user` and `own`.
/// Returned as an impersonation token, whose object grants them the same,
/// for the main thread of the process started with it.
pub fn initial_token(
    process: &Token,
    user: &Sid,
    extra: &[&Sid],
    own: &Sid,
) -> Result<Token, Refusal> {
    initial_token_with(process, user, extra, own, None)
}

/// [`initial_token`], or with one of the test seam's flaws.
fn initial_token_with(
    process: &Token,
    user: &Sid,
    extra: &[&Sid],
    own: &Sid,
    flaw: Option<Flaw>,
) -> Result<Token, Refusal> {
    let groups = process
        .groups()
        .map_err(at("GetTokenInformation (its groups)"))?;
    let sources: Vec<Sid> = groups
        .into_iter()
        .filter(|group| !group.integrity())
        .map(|group| group.sid)
        .collect();
    // Every group named enabled, so `CreateRestrictedToken` disables none.
    let enabled: Vec<&Sid> = match flaw {
        Some(Flaw::InitialDenyOnly) => vec![&EVERYONE, &USERS],
        _ => sources.iter().collect(),
    };
    let mut every: Vec<Sid> = vec![user.clone()];
    every.extend(sources.iter().cloned());
    every.extend(extra.iter().copied().cloned());
    if flaw == Some(Flaw::InitialNarrow) {
        every = vec![user.clone(), EVERYONE.clone(), USERS.clone()];
        every.extend(extra.iter().copied().cloned());
    }
    let every = dedupe(every);
    let restricting: Vec<&Sid> = every.iter().collect();
    let primary = restricted_token(
        process,
        user,
        &enabled,
        &restricting,
        &MEDIUM_INTEGRITY,
        own,
    )?;
    let impersonation = primary
        .duplicate(
            Duplicate::Impersonation,
            access::IMPERSONATE | access::QUERY | access::READ_CONTROL | access::WRITE_DAC,
        )
        .map_err(at("DuplicateTokenEx"))?;
    grant(
        impersonation.as_handle(),
        ObjectKind::Kernel,
        &[user, own],
        access::QUERY | access::ADJUST_DEFAULT,
    )
    .map_err(at("SetSecurityInfo (the initial token's object)"))?;
    Ok(impersonation)
}

/// The groups of `process` that aren't enabled, each with its state, for
/// the marker; refused unless Everyone and Users are enabled in it, as T4's
/// shape keeps them.
fn source_groups(process: &Token) -> Result<Vec<(State, Vec<u8>)>, Refusal> {
    let groups = process
        .groups()
        .map_err(at("GetTokenInformation (its groups)"))?;
    for wanted in [&EVERYONE, &USERS] {
        let enabled = groups
            .iter()
            .any(|group| group.sid == *wanted && State::of(group.attributes) == State::Enabled);
        if !enabled {
            return Err(Refusal {
                call: "T4's shape: Everyone and Users enabled in the broker's token",
                error: io::Error::from_raw_os_error(ERROR_INVALID_DATA),
            });
        }
    }
    Ok(groups
        .iter()
        .filter(|group| !group.integrity())
        .map(|group| (State::of(group.attributes), group.sid.bytes()))
        .filter(|(state, _)| *state != State::Enabled)
        .collect())
}

/// Merges an entry granting each of `sids` `rights` into the DACL of the
/// object `handle` is open on, read with `GetSecurityInfo` and written with
/// `SetSecurityInfo`: a token's object, or a window station, which every
/// relaunch in the logon session shares, so it is merged into, never set
/// (1b). A NULL DACL, which grants everyone everything, stays.
pub fn grant(
    handle: BorrowedHandle<'_>,
    kind: ObjectKind,
    sids: &[&Sid],
    rights: u32,
) -> io::Result<()> {
    let current = SecurityDescriptor::of_handle(handle, kind, info::DACL)?;
    let old = match current.dacl()? {
        Dacl::Acl(acl) => Some(acl),
        Dacl::Null => return Ok(()),
        Dacl::Absent => None,
    };
    let entries: Vec<Entry<'_>> = sids
        .iter()
        .map(|&sid| Entry {
            sid,
            access: rights,
            mode: Mode::Grant,
            inheritance: 0,
        })
        .collect();
    let merged = Acl::merged(old, &entries)?;
    acl::set_handle(
        handle,
        kind,
        &Update {
            dacl: Some((merged.as_acl(), Inheritance::Unchanged)),
            ..Update::default()
        },
    )
}

/// A relaunch's window station and desktop (T8), held while its child runs.
#[derive(Debug)]
pub struct Desk {
    pub station: WindowStation,
    pub desktop: Desktop,
    /// `station\desktop`, the child's `lpDesktop`.
    pub path: OsString,
}

impl Desk {
    /// The logon session's window station (`CreateWindowStationW` with no
    /// name, which Windows names, 1b), with entries for `user` and
    /// `station_sid` merged into its DACL; a desktop `name` on it whose DACL
    /// grants SYSTEM, `user` and `own`, labelled Low if `low`; and its path.
    /// `refuse` is the D2 seam.
    pub fn new(
        name: &str,
        user: &Sid,
        own: &Sid,
        station_sid: &Sid,
        low: bool,
        refuse: Option<(Step, i32)>,
    ) -> Result<Desk, Refusal> {
        let text = |sid: &Sid| sid.to_string_sid().map_err(at("ConvertSidToStringSidW"));
        let (user_text, own_text, station_text) = (text(user)?, text(own)?, text(station_sid)?);
        let sddl = |text: String| {
            SecurityDescriptor::from_sddl(&text)
                .map_err(at("ConvertStringSecurityDescriptorToSecurityDescriptorW"))
        };
        forced(refuse, Step::Station)?;
        let station_security = sddl(format!(
            "D:(A;;GA;;;SY)(A;;GA;;;{user_text})(A;;GA;;;{station_text})"
        ))?;
        let station =
            WindowStation::create(None, &station_security).map_err(at(Step::Station.call()))?;
        grant(
            station.as_handle(),
            ObjectKind::Window,
            &[user, station_sid],
            GENERIC_ALL,
        )
        .map_err(at("SetSecurityInfo (the window station)"))?;
        forced(refuse, Step::Desktop)?;
        let desktop_security = sddl(format!(
            "D:(A;;GA;;;SY)(A;;GA;;;{user_text})(A;;GA;;;{own_text})"
        ))?;
        let entered = station.enter().map_err(at("SetProcessWindowStation"))?;
        let made = Desktop::create(&entered, OsStr::new(name), &desktop_security);
        let restored = entered.restore();
        let desktop = made.map_err(at(Step::Desktop.call()))?;
        restored.map_err(at("SetProcessWindowStation (back)"))?;
        if low {
            // Chromium lowers its alternate desktop's label to its target's
            // level, which a Low process's start on it needs (1c).
            let label = sddl("S:(ML;;NW;;;LW)".to_owned())?;
            let sacl = label.sacl().map_err(at("GetSecurityDescriptorSacl"))?;
            acl::set_handle(
                desktop.as_handle(),
                ObjectKind::Window,
                &Update {
                    label: sacl,
                    ..Update::default()
                },
            )
            .map_err(at("SetSecurityInfo (the desktop's Low label)"))?;
        }
        let path = station
            .desktop_path(&desktop)
            .map_err(at("GetUserObjectInformationW"))?;
        Ok(Desk {
            station,
            desktop,
            path,
        })
    }
}

/// J (T9): a job with `KILL_ON_JOB_CLOSE` alone, so the child ends when the
/// broker's handle closes (the broker exiting or killed), and no UI limit,
/// so the child's own step-1 job nests in it.
pub fn kill_on_close_job() -> Result<Job, Refusal> {
    let job = Job::new().map_err(at(Step::Job.call()))?;
    job.set_limits(Limits {
        flags: limit::KILL_ON_JOB_CLOSE,
        active_processes: 0,
        job_memory: 0,
    })
    .map_err(at("SetInformationJobObject"))?;
    Ok(job)
}

/// What [`start`] creates.
#[derive(Debug, Clone, Copy)]
pub struct Start<'a> {
    /// The primary token it runs as.
    pub primary: &'a Token,
    /// B's initial token, set on its main thread before it runs; none under
    /// the compatibility test's mechanism A.
    pub initial: Option<&'a Token>,
    pub program: &'a Path,
    pub args: &'a [&'a OsStr],
    pub environment: &'a [(&'a OsStr, &'a OsStr)],
    pub current_dir: &'a Path,
    /// Its `lpDesktop` ([`Desk::path`]).
    pub desktop: &'a OsStr,
    pub stdin: Option<BorrowedHandle<'a>>,
    pub stdout: Option<BorrowedHandle<'a>>,
    pub stderr: Option<BorrowedHandle<'a>>,
    /// Handles listed beside stdio: none in the relaunch, which passes stdio
    /// alone (T7); the compatibility test's mechanism A passes the lock
    /// files'.
    pub extra: &'a [BorrowedHandle<'a>],
    /// J, the job it starts in (`PROC_THREAD_ATTRIBUTE_JOB_LIST`).
    pub job: &'a Job,
}

/// Creates `start`'s process (T9): suspended, under its primary token, with
/// an attribute list that lists stdio and [`Start::extra`] alone, puts it in
/// J and restricts its children; then sets the initial token on its main
/// thread, if any, and resumes it. A refusal after the creation ends the
/// process, which never ran, before returning. `refuse` is the D2 seam.
pub fn start(start: &Start<'_>, refuse: Option<(Step, i32)>) -> Result<Child, Refusal> {
    let mut listed: Vec<BorrowedHandle<'_>> = [start.stdin, start.stdout, start.stderr]
        .into_iter()
        .flatten()
        .collect();
    listed.extend_from_slice(start.extra);
    forced(refuse, Step::Attributes)?;
    let mut attributes = AttributeList::new(
        &listed,
        &[start.job.as_handle()],
        ChildProcesses::Restricted,
    )
    .map_err(at(Step::Attributes.call()))?;
    forced(refuse, Step::Create)?;
    let child = spawn_suspended(
        &Spawn {
            token: start.primary,
            program: start.program,
            args: start.args,
            environment: start.environment,
            current_dir: start.current_dir,
            desktop: start.desktop,
            stdin: start.stdin,
            stdout: start.stdout,
            stderr: start.stderr,
        },
        &mut attributes,
    )
    .map_err(at(Step::Create.call()))?;
    drop(attributes);
    if let Err(refusal) = run(&child, start.initial, refuse) {
        let _ = child.terminate(NEVER_RAN);
        let _ = child.wait(Some(Duration::from_secs(5)));
        return Err(refusal);
    }
    Ok(child)
}

/// The initial token on `child`'s main thread, if any, then its resume.
fn run(child: &Child, initial: Option<&Token>, refuse: Option<(Step, i32)>) -> Result<(), Refusal> {
    if let Some(initial) = initial {
        forced(refuse, Step::ThreadToken)?;
        token::set_thread_token(Thread::Other(child.thread()), Some(initial))
            .map_err(at(Step::ThreadToken.call()))?;
    }
    forced(refuse, Step::Resume)?;
    child.resume().map_err(at(Step::Resume.call()))?;
    Ok(())
}

/// What the broker holds while its child runs: the child, J (whose handle,
/// closed with the broker, ends it) and its window station and desktop.
struct Launched {
    child: Child,
    _job: Job,
    _desk: Desk,
}

/// The broker (the module's "The broker"): relaunches, relays the child's
/// exit and exits, never returning; or returns why it serves on step 1
/// itself (T12).
pub(super) fn run_broker(
    namespace: &str,
    read_write: &[&Path],
    set: SidSet,
    options: &RelaunchOptions,
) -> Fallback {
    let fallback = match launch(namespace, read_write, set, options) {
        Ok(launched) => relay(launched),
        Err(refusal) => refusal.fallback(),
    };
    log::warn(
        "the restricted token's relaunch fell back to step 1",
        json!({ "files": fallback.status, "reason": fallback.reason }),
    );
    fallback
}

/// Everything up to the child running (T4, T7–T9).
fn launch(
    namespace: &str,
    read_write: &[&Path],
    set: SidSet,
    options: &RelaunchOptions,
) -> Result<Launched, Refusal> {
    let refuse = options.refuse;
    forced(refuse, Step::Token)?;
    let process = Token::process().map_err(at("OpenProcessToken"))?;
    let user = process
        .user()
        .map_err(at("GetTokenInformation (its user)"))?;
    let grants: Vec<GrantSid> = read_write
        .iter()
        .map(|path| GrantSid::of_path(namespace, path))
        .collect();
    let own = match grants.first() {
        Some(first) => *first,
        None => {
            forced(refuse, Step::Random)?;
            let mut bytes = [0u8; 16];
            fc_sys::sandbox::random_bytes(&mut bytes).map_err(at(Step::Random.call()))?;
            GrantSid::from_random(bytes)
        }
    };
    let own_sid = own.sid();
    let station = station_sid().map_err(at("IsValidSid (W)"))?;
    let not_enabled = source_groups(&process)?;
    let restricting = restricting_sids(&grants, own, set, &station);
    let restricting: Vec<&Sid> = restricting.iter().collect();
    let kept = [&EVERYONE, &USERS];
    let enabled: &[&Sid] = if options.flaw == Some(Flaw::PrimaryUsersDenyOnly) {
        &kept[..1]
    } else {
        &kept
    };
    let primary = restricted_token(
        &process,
        &user,
        enabled,
        &restricting,
        &MEDIUM_INTEGRITY,
        &own_sid,
    )?;
    forced(refuse, Step::InitialToken)?;
    let initial = initial_token_with(
        &process,
        &user,
        &[&own_sid, &station],
        &own_sid,
        options.flaw,
    )?;
    let mut name = [0u8; 4];
    fc_sys::sandbox::random_bytes(&mut name).map_err(at("BCryptGenRandom (the desktop's name)"))?;
    let name = format!(
        "freedom-{}-{:08x}",
        std::process::id(),
        u32::from_le_bytes(name)
    );
    let desk = Desk::new(&name, &user, &own_sid, &station, true, refuse)?;
    forced(refuse, Step::Job)?;
    let job = kill_on_close_job()?;

    let marker = Marker {
        broker: std::process::id(),
        set,
        own,
        not_enabled,
        desktop: desk.path.to_string_lossy().into_owned(),
    };
    let environment = environment(&marker.text());
    let environment: Vec<(&OsStr, &OsStr)> = environment
        .iter()
        .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
        .collect();
    let program = std::env::current_exe().map_err(at("GetModuleFileNameW"))?;
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
    let current_dir = current_dir(read_write);
    let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
    let child = start(
        &Start {
            primary: &primary,
            initial: Some(&initial),
            program: &program,
            args: &args,
            environment: &environment,
            current_dir: &current_dir,
            desktop: &desk.path,
            stdin: usable(stdin.as_handle()),
            stdout: usable(stdout.as_handle()),
            stderr: usable(stderr.as_handle()),
            extra: &[],
            job: &job,
        },
        refuse,
    )?;
    Ok(Launched {
        child,
        _job: job,
        _desk: desk,
    })
}

/// Once the child runs: step 1 on the broker itself, then its exit relayed,
/// all 32 bits, and the broker exits; or, for a loader status before `main`
/// or a walk stopped unfinished, why the broker serves on step 1 itself.
fn relay(launched: Launched) -> Fallback {
    crate::confine::windows::broker_step1();
    let code = match launched
        .child
        .wait(None)
        .and_then(|_| launched.child.exit_code())
    {
        Ok(Some(code)) => code,
        Ok(None) | Err(_) => {
            // How it ended can't be read: ended, as a crash is.
            let _ = launched.child.terminate(u32::from(Exit::Internal.code()));
            std::process::exit(i32::from(Exit::Internal.code()));
        }
    };
    if let Some(reason) = fallback_for(code) {
        return Fallback {
            status: Status::Blocked,
            reason,
        };
    }
    std::process::exit(i32::from_ne_bytes(code.to_ne_bytes()));
}

/// The broker's environment, without any marker it inherited, and its
/// child's marker.
fn environment(marker: &str) -> Vec<(OsString, OsString)> {
    let mut variables: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(MARKER))
        .collect();
    variables.push((OsString::from(MARKER), OsString::from(marker)));
    variables
}

/// The child's current directory (T9): the first read-write grant where it
/// exists already (a gate makes it at the first start), else
/// `%SystemRoot%\System32`.
fn current_dir(read_write: &[&Path]) -> PathBuf {
    if let Some(first) = read_write.first()
        && first.is_dir()
    {
        return first.to_path_buf();
    }
    std::env::var_os("SystemRoot")
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
        .join("System32")
}

/// `handle`, a standard handle, where it names one: not NULL, and not a
/// pseudo-handle such as `INVALID_HANDLE_VALUE`, which no handle list takes.
fn usable(handle: BorrowedHandle<'_>) -> Option<BorrowedHandle<'_>> {
    let value = handle.as_raw_handle().addr();
    (value != 0 && isize::try_from(value).is_ok()).then_some(handle)
}
