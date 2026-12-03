//! The restricted token's relaunch on Windows (design 0010, D4; its
//! 2026-12-03 amendment: mechanism B, Chromium's own, with T4–T12 as
//! decided), which a service opts into with one call, [`relaunch`], first
//! thing in its `main`, before any thread exists. Its confinement point stays
//! [`super::confine`].
//!
//! # The call
//!
//! [`relaunch`] takes the gate's namespace, the read-write grants as main
//! passed them (the only thing the broker parses, for G), and the set, which
//! the service names itself: [`SidSet::S0`] for an offline process (colibrid,
//! `serve`), [`SidSet::S1`] for a networked one (ipfsd, radicled). Nothing
//! infers it. On every other OS it returns at once and does nothing.
//!
//! - **In the broker** (no [`MARKER`] in its environment) it doesn't return:
//!   it relaunches the running image under the token, applies step 1 to
//!   itself, waits, and exits with the child's exit code, all 32 bits. Or it
//!   falls back (T12) and returns, and `main` continues on step 1, with
//!   `files` `blocked` (or `unavailable`) in its report, naming the call and
//!   its code, or the walk and its counts.
//! - **In the child** (a [`MARKER`]) it returns, once the token reads back as
//!   asked: restricted, the set's SIDs exactly, Medium, T4's shape, the main
//!   thread impersonating the initial token, and the desktop its broker made.
//!   Anything else exits 77, a marker on an unrestricted token included.
//!   `main` then runs unchanged, gate and setup included, under the initial
//!   token, until [`super::confine`], which in this process:
//!   1. walks the ACLs of the grants ([`super::acl::walk`]), within
//!      [`WALK_BUDGET`] of the child's start;
//!   2. reverts to the restricted token for good (`RevertToSelf`), read back;
//!   3. checks its handle table (below);
//!   4. lowers itself to Low, read back;
//!   5. applies step 1;
//!   6. reports `restricted-token+job` (T11), with the walk's summary.
//!
//!   A walk that stops unfinished (its budget, its entry bound, a refusal)
//!   exits before step 2, with a status of its own ([`WALK_TAG`]) and before
//!   anything touched stdio, and the broker serves this start on step 1. The
//!   walk is resumable, so the next start goes on from where it stopped.
//!
//! # The broker (T4, T7–T9)
//!
//! - **G** per read-write grant ([`super::acl::GrantSid::of_path`]). The
//!   token restricts with every grant's G; the process's own objects (its
//!   default DACL, its token's object, its desktop) name the first grant's.
//!   A process with no read-write grant gets one random G for them, from 16
//!   bytes of the system's generator.
//! - **The token,** T4's shape ([`restricted_token`]): the user, Everyone and
//!   Users enabled, every other group deny-only, `DISABLE_MAX_PRIVILEGE`, the
//!   set's restricting SIDs, Medium, a default DACL of the user, SYSTEM and
//!   the process's G, and its object granting that G query and
//!   adjust-default, and the user too (an elevated broker's default DACL,
//!   which the object starts from, doesn't). **The initial token** ([`initial_token`]) restricts
//!   with every SID of the broker's own, so it opens what the broker opens,
//!   and starts on the child's main thread.
//! - **The window station** is the logon session's (`CreateWindowStationW`
//!   with no name, 1b), shared by every relaunch in it. Its DACL gets one
//!   entry, merged and never set, for one fixed SID every Freedom token
//!   restricts with: [`station_sid`], W, `S-1-9-1179796557-1`. So the
//!   station's DACL holds one entry for every relaunch there was or will be,
//!   whatever their Gs, a broker killed before it could clean up leaves
//!   nothing new, and two brokers merging at once write the same entry. W
//!   is granted nothing else: every relaunched process shares the station
//!   anyway, and each has a desktop of its own.
//! - **The desktop:** uniquely named, its DACL granting SYSTEM, the user and
//!   the process's G, labelled Low (both sets run at Low).
//! - **J:** `KILL_ON_JOB_CLOSE` only, given at creation (`JOB_LIST`), since
//!   libuv's job lets a child break away silently. Killing the broker
//!   closes J, which kills the child, which frees its gate.
//! - **The creation:** the handle list holds stdio alone, the child-process
//!   policy is restricted, `CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
//!   CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS`, the current directory is
//!   the first grant (if it exists yet), else `%SystemRoot%\System32`, and the
//!   environment is the broker's own plus [`MARKER`]. Then the initial token
//!   on the child's main thread, resume, step 1 on the broker itself, wait,
//!   relay.
//!
//! # The handle check (the amendment's "For WSB-4"; the plan's R5)
//!
//! Handles opened under the initial token survive the revert, so at the
//! revert point the child reads its own handle table, and exits 77 for:
//!
//! - **an inheritable handle but its standard handles,** whatever its type:
//!   only stdio crosses from the broker, and the service opens none;
//! - **a disk file or directory** it didn't register
//!   ([`super::Policy::descriptors`], the gate's lock and held directories,
//!   whose handle values `Gate::descriptors` and `OpenDir::descriptor` give
//!   on Windows), unless the handle grants no more than the current
//!   directory's does (traverse, synchronize, and reading attributes),
//!   through which nothing is read or written. Its standard handles are
//!   known by value and pass. A file handle is a disk file's when
//!   `GetFileType` says disk or a file system other than the pipes' and
//!   mailslots' answers for its volume; devices such as `\Device\CNG`, and
//!   pipes, pass by type. Each is asked from a thread that can be left
//!   waiting, since a synchronous file's pending I/O can hold the query; one
//!   that doesn't answer in time is refused;
//! - **a handle whose type can't be read,** because it refuses
//!   `DuplicateHandle` (the 40 handles of type index 55 the amendment
//!   found), if its type index is the file type's, read from the file
//!   handles that do duplicate; one of another type passes.
//!
//! What the amendment left open, as the confinement test's census showed
//! it on windows-latest (`tests/confine/relaunch.rs`, `FC_TOY_CENSUS`): the
//! three `File` handles whose name query answers error 161 are the child's
//! stdin, stdout and stderr (inheritable, at the standard handles' values),
//! which pass by value and are never asked their name; and the handles of
//! type index 55 refuse `DuplicateHandle` with `ERROR_NOT_SUPPORTED` and
//! grant `0x804`, ETW registrations' access, while the file type's index is
//! 42 there. The rest of the table at the revert point: the current
//! directory (`0x100020`), `\Device\CNG` and `\Device\KsecDD`, the
//! registered lock, and objects of other types (events, keys, ALPC, the
//! window station and desktop, `KnownDlls`).
//!
//! # The walk's budget (T14)
//!
//! Main's hello deadline is 10 s from the broker's spawn, and gives up on a
//! service after three crashes in a minute, so neither a longer deadline nor
//! back-off restarts carry a long first walk. The child stops walking at
//! [`WALK_BUDGET`], 6 s from its own start; WSB-3 measured 116–227 µs per
//! entry on the runners (a first walk of 100,000 entries took 11.7–22.7 s),
//! so a start walks 26,000–52,000 entries, and a 100,000-entry grant (a
//! Radicle home) finishes on the second to fourth start, each serving on
//! step 1 meanwhile. What follows the budget (the child's exit, the broker's
//! fallback, the gate taken again, setup, `hello`) takes well under a second
//! (a probe's first line came 18–25 ms after its creation), which leaves the
//! other ~3 s for a runner or a desktop twice as slow, or busy.

use std::path::Path;
use std::time::Duration;

use super::acl::{GrantSid, Stop, Walked};

#[cfg(windows)]
mod broker;
#[cfg(windows)]
pub(super) mod child;
#[cfg(windows)]
mod handles;

#[cfg(windows)]
#[doc(hidden)]
pub use broker::{
    Desk, Refusal, Start, grant, initial_token, kill_on_close_job, restricted_token, start,
    station_sid,
};

/// The restricting set a relaunched process's token gets, beside each
/// grant's G and W (the amendment's T5 and verdict): the service names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidSet {
    /// S0: G and Users. colibrid and `freedom-cored serve`, which are
    /// offline. It opens neither user-scope DPAPI blobs nor pipes made with
    /// default security, nor `NUL`.
    S0,
    /// S1: G, Users and Everyone. ipfsd and radicled: S0 breaks
    /// `getaddrinfo` of a remote name and `GetAdaptersAddresses`, which
    /// Everyone fixes.
    S1,
}

impl SidSet {
    /// `S0` or `S1`, as the marker carries it.
    pub fn name(self) -> &'static str {
        match self {
            SidSet::S0 => "S0",
            SidSet::S1 => "S1",
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn parse(text: &str) -> Option<SidSet> {
        match text {
            "S0" => Some(SidSet::S0),
            "S1" => Some(SidSet::S1),
            _ => None,
        }
    }
}

/// A step of the broker's (T12), for the D2 seam [`RelaunchOptions::refuse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The restricted token (T4).
    Token,
    /// B's initial token.
    InitialToken,
    /// The random G of a process with no read-write grant.
    Random,
    /// The logon session's window station, and W's entry in its DACL.
    Station,
    /// The desktop.
    Desktop,
    /// J.
    Job,
    /// The attribute list: the handle list, the job list and the
    /// child-process policy.
    Attributes,
    /// The creation.
    Create,
    /// The initial token on the child's main thread.
    ThreadToken,
    /// The child's main thread resumed.
    Resume,
}

impl Step {
    /// Every step, in the order the broker takes them.
    pub const ALL: [Step; 10] = [
        Step::Token,
        Step::InitialToken,
        Step::Random,
        Step::Station,
        Step::Desktop,
        Step::Job,
        Step::Attributes,
        Step::Create,
        Step::ThreadToken,
        Step::Resume,
    ];

    /// Its name, for a test's environment.
    pub fn name(self) -> &'static str {
        match self {
            Step::Token => "token",
            Step::InitialToken => "initial-token",
            Step::Random => "random",
            Step::Station => "station",
            Step::Desktop => "desktop",
            Step::Job => "job",
            Step::Attributes => "attributes",
            Step::Create => "create",
            Step::ThreadToken => "thread-token",
            Step::Resume => "resume",
        }
    }

    /// The Win32 call a forced refusal of it names in the report.
    pub fn call(self) -> &'static str {
        match self {
            Step::Token => "CreateRestrictedToken",
            Step::InitialToken => "DuplicateTokenEx",
            Step::Random => "BCryptGenRandom",
            Step::Station => "CreateWindowStationW",
            Step::Desktop => "CreateDesktopW",
            Step::Job => "CreateJobObjectW",
            Step::Attributes => "UpdateProcThreadAttribute",
            Step::Create => "CreateProcessAsUserW",
            Step::ThreadToken => "SetThreadToken",
            Step::Resume => "ResumeThread",
        }
    }
}

/// Test seams for D2 (T12). Production passes the default.
#[doc(hidden)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelaunchOptions {
    /// In the broker: pretend this step was refused with this Win32 code.
    /// The attribute list refused with `ERROR_NOT_SUPPORTED` or
    /// `ERROR_INVALID_PARAMETER` stands for an older Windows that lacks the
    /// attribute (`unavailable`); anything else is `blocked`.
    pub refuse: Option<(Step, i32)>,
    /// In the child: exit at once with this status, as a loader failure
    /// before `main` would (`0xC0000142`, say).
    pub loader_status: Option<u32>,
}

/// The marker's name: the broker sets it in its child's environment.
pub const MARKER: &str = "FREEDOM_SERVICE_RELAUNCH";

/// How long the child walks the ACLs of its grants, from its own start
/// (T14; the module's "The walk's budget"). [`super::Options::walk_budget`]
/// is its test seam.
pub const WALK_BUDGET: Duration = Duration::from_secs(6);

/// The loader's statuses before `main` (T12), on which the broker serves
/// on step 1: `STATUS_DLL_NOT_FOUND`, `STATUS_ENTRYPOINT_NOT_FOUND`,
/// `STATUS_DLL_INIT_FAILED` and `STATUS_ACCESS_DENIED`.
pub const LOADER_STATUSES: [u32; 4] = [0xC000_0135, 0xC000_0139, 0xC000_0142, 0xC000_0022];

/// The top byte of the child's exit status when its walk stops unfinished:
/// [`walk_status`] fills the rest. No service exits so: their codes are below
/// 256, and an NTSTATUS failure starts with 0x8 or 0xC.
pub const WALK_TAG: u32 = 0x2F00_0000;

/// The status bits below [`WALK_TAG`]: why the walk stopped, in four bits,
/// above the entries it wrote.
const WALK_WHY_SHIFT: u32 = 20;
/// The entries written, at most 2^20 - 1.
const WALK_CHANGED: u32 = (1 << WALK_WHY_SHIFT) - 1;

/// Relaunches the process under the restricted token (the module's rules):
/// in the broker it doesn't return, unless it falls back to step 1; in the
/// child it returns once the token reads back. Call it first thing in
/// `main`, before any thread exists. Elsewhere, nothing.
pub fn relaunch(namespace: &str, read_write: &[&Path], set: SidSet) {
    relaunch_with(namespace, read_write, set, &RelaunchOptions::default());
}

/// [`relaunch`], with test seams.
#[doc(hidden)]
pub fn relaunch_with(
    namespace: &str,
    read_write: &[&Path],
    set: SidSet,
    options: &RelaunchOptions,
) {
    #[cfg(windows)]
    {
        if STATE.get().is_some() {
            return;
        }
        let started = std::time::Instant::now();
        let state = match std::env::var_os(MARKER) {
            Some(marker) => State::Child(child::start(
                &marker, namespace, read_write, set, options, started,
            )),
            None => State::Fallback(broker::run_broker(namespace, read_write, set, options)),
        };
        let _ = STATE.set(state);
    }
    #[cfg(not(windows))]
    {
        let _ = (namespace, read_write, set, options);
    }
}

/// What [`relaunch`] left for [`super::confine`] (Windows).
#[cfg(windows)]
pub(super) enum State {
    /// This process is the relaunched child.
    Child(child::Relaunched),
    /// This process is a broker that serves on step 1 itself.
    Fallback(Fallback),
}

#[cfg(windows)]
static STATE: std::sync::OnceLock<State> = std::sync::OnceLock::new();

/// What [`relaunch`] left, if it ran.
#[cfg(windows)]
pub(super) fn state() -> Option<&'static State> {
    STATE.get()
}

/// The relaunched child's confinement point (the module's six steps).
#[cfg(windows)]
pub(super) fn confine_child(
    relaunched: &child::Relaunched,
    policy: &super::Policy,
    options: &super::Options,
) -> Result<super::Report, super::Invalid> {
    child::confine(relaunched, policy, options)
}

/// Why a broker serves on step 1 itself, and how `files` reads then (T12).
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Fallback {
    pub(super) status: super::Status,
    pub(super) reason: String,
}

/// The marker's text: `1;<broker's pid>;<set>;<the process's G>;<its
/// station>\<its desktop>`.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Marker {
    broker: u32,
    set: SidSet,
    own: GrantSid,
    desktop: String,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl Marker {
    fn text(&self) -> String {
        format!(
            "1;{};{};{};{}",
            self.broker,
            self.set.name(),
            self.own,
            self.desktop
        )
    }

    fn parse(text: &str) -> Option<Marker> {
        let mut fields = text.splitn(5, ';');
        if fields.next()? != "1" {
            return None;
        }
        let broker = fields.next()?;
        if broker.is_empty() || !broker.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let broker = broker.parse().ok()?;
        let set = SidSet::parse(fields.next()?)?;
        let own = GrantSid::parse(fields.next()?)?;
        let desktop = fields.next()?;
        if desktop.is_empty() {
            return None;
        }
        Some(Marker {
            broker,
            set,
            own,
            desktop: desktop.to_owned(),
        })
    }
}

/// The child's exit status for a walk that stopped unfinished: [`WALK_TAG`],
/// why (1 its budget, 2 its entry bound, 3 its level bound, 4 a refusal, 5
/// the test seam), and the entries it wrote, at most 2^20 - 1.
#[cfg_attr(not(windows), allow(dead_code))]
fn walk_status(walked: &Walked) -> u32 {
    let why: u32 = match walked.stopped {
        Some(Stop::Budget) => 1,
        Some(Stop::Entries) => 2,
        Some(Stop::Levels) => 3,
        None => 4,
        Some(Stop::Seam) => 5,
    };
    let changed = u32::try_from(walked.changed)
        .unwrap_or(u32::MAX)
        .min(WALK_CHANGED);
    WALK_TAG | (why << WALK_WHY_SHIFT) | changed
}

/// Why the broker serves on step 1 for its child's exit `code` (T12): a
/// loader status before `main`, or a walk stopped unfinished. `None`: the
/// code is relayed.
#[cfg_attr(not(windows), allow(dead_code))]
fn fallback_for(code: u32) -> Option<String> {
    if LOADER_STATUSES.contains(&code) {
        return Some(format!(
            "the relaunched process died before main ({}); served on step 1",
            status_text(code)
        ));
    }
    if code & !(WALK_CHANGED | (0xF << WALK_WHY_SHIFT)) != WALK_TAG {
        return None;
    }
    let why = match (code >> WALK_WHY_SHIFT) & 0xF {
        1 => "its time budget ran out",
        2 => "it reached its bound of entries",
        3 => "it reached its bound of levels",
        4 => "an entry was refused",
        5 => "the test seam stopped it",
        _ => "it stopped",
    };
    Some(format!(
        "the ACL walk of the read-write grants stopped unfinished: {why}, after writing {} entries; the next start resumes it; served on step 1",
        code & WALK_CHANGED
    ))
}

/// An exit status as Windows prints an NTSTATUS: `0xC0000142`.
#[cfg_attr(not(windows), allow(dead_code))]
fn status_text(code: u32) -> String {
    format!("{code:#010X}").replacen("0X", "0x", 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g() -> GrantSid {
        GrantSid::from_random([7; 16])
    }

    #[test]
    fn the_marker_round_trips() {
        let marker = Marker {
            broker: 4242,
            set: SidSet::S1,
            own: g(),
            desktop: r"Service-0x0-d1bbe$\freedom-4242-0a0b0c0d".to_owned(),
        };
        let text = marker.text();
        assert!(text.starts_with("1;4242;S1;S-1-9-1179796557-"));
        assert_eq!(Marker::parse(&text), Some(marker));
    }

    #[test]
    fn a_marker_that_isn_t_one_is_refused() {
        let good = Marker {
            broker: 1,
            set: SidSet::S0,
            own: g(),
            desktop: r"a\b".to_owned(),
        }
        .text();
        assert!(Marker::parse(&good).is_some());
        for bad in [
            String::new(),
            good.replacen("1;", "2;", 1),
            good.replacen(";1;", ";+1;", 1),
            good.replacen(";1;", ";;", 1),
            good.replacen("S0", "S2", 1),
            good.replacen("S-1-9-1179796557-", "S-1-9-1-", 1),
            good.replace(r"a\b", ""),
            "1;1;S0".to_owned(),
        ] {
            assert_eq!(Marker::parse(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_walk_s_status_says_why_and_how_far() {
        let stopped = |stopped, changed| Walked {
            changed,
            stopped,
            ..Walked::default()
        };
        let status = walk_status(&stopped(Some(Stop::Budget), 41_234));
        assert_eq!(status, 0x2F10_A112);
        let reason = fallback_for(status).unwrap();
        assert!(reason.contains("time budget"), "{reason}");
        assert!(reason.contains("41234 entries"), "{reason}");
        assert!(
            fallback_for(walk_status(&stopped(None, 3)))
                .unwrap()
                .contains("refused")
        );
        assert!(
            fallback_for(walk_status(&stopped(Some(Stop::Entries), 0)))
                .unwrap()
                .contains("bound of entries")
        );
        // Past 2^20 - 1 entries, the count saturates; the tag stays.
        let many = walk_status(&stopped(Some(Stop::Seam), u64::MAX));
        assert_eq!(many & 0xFF00_0000, WALK_TAG);
        assert_eq!(many & WALK_CHANGED, WALK_CHANGED);
        assert!(fallback_for(many).unwrap().contains("test seam"));
    }

    #[test]
    fn loader_statuses_fall_back_and_every_other_exit_is_relayed() {
        for status in LOADER_STATUSES {
            let reason = fallback_for(status).unwrap();
            assert!(reason.contains(&status_text(status)), "{reason}");
        }
        assert_eq!(status_text(0xC000_0142), "0xC0000142");
        for code in [
            0,
            64,
            70,
            71,
            74,
            75,
            76,
            77,
            0xC000_0409,
            0xC000_0005,
            0x2E00_0000,
            u32::MAX,
        ] {
            assert_eq!(fallback_for(code), None, "{code:#x}");
        }
    }

    #[test]
    fn every_step_has_a_name_and_a_call() {
        let mut names: Vec<&str> = Step::ALL.iter().map(|step| step.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Step::ALL.len());
        assert!(Step::ALL.iter().all(|step| !step.call().is_empty()));
    }

    /// Elsewhere it returns at once (and on Windows, without a marker and
    /// in a test binary, it isn't called here).
    #[cfg(not(windows))]
    #[test]
    fn elsewhere_it_does_nothing() {
        relaunch("toy", &[Path::new("/nonexistent")], SidSet::S0);
    }
}
