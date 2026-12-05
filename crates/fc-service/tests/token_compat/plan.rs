//! The runs, the checks, and what their lines decide (§2a: "The runs",
//! "The checks", "The verdict", "What fails CI"). Hop 1 reads the earlier
//! runs' lines through it to choose the later runs' mechanism (B if B-S1's
//! H5 passed) and W-S1's set (the narrowest that passed); hop 0 records
//! through it.

use std::collections::BTreeMap;

use serde_json::{Value, json};

/// A run's restricting SIDs (§2a's table), beside G in every run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Set {
    /// Every SID in hop 1's token: Chromium's `USER_RESTRICTED_SAME_ACCESS`.
    CPlus,
    /// NULL: Chromium's `USER_LOCKDOWN`.
    CMinus,
    /// Users.
    S0,
    /// S0 and Everyone.
    S1,
    /// S1 and RESTRICTED.
    S2,
    /// S2 and the logon SID (Chromium's `USER_LIMITED` with its unique
    /// SID), which then stays enabled too.
    S3,
}

impl Set {
    pub const CANDIDATES: [Set; 4] = [Set::S0, Set::S1, Set::S2, Set::S3];

    pub fn name(self) -> &'static str {
        match self {
            Set::CPlus => "C+",
            Set::CMinus => "C-",
            Set::S0 => "S0",
            Set::S1 => "S1",
            Set::S2 => "S2",
            Set::S3 => "S3",
        }
    }

    /// The set's Low run, if §2a has one.
    pub fn low_run(self) -> Option<&'static str> {
        match self {
            Set::S0 => Some("S0-L"),
            Set::S1 => Some("S1-L"),
            Set::S2 => Some("S2-L"),
            Set::S3 => Some("S3-L"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Il {
    Medium,
    Low,
}

impl Il {
    pub fn name(self) -> &'static str {
        match self {
            Il::Medium => "Medium",
            Il::Low => "Low",
        }
    }
}

/// The relaunch's mechanism (the plan's T7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mech {
    /// As D:329: the restricted token from the start, the lock passed.
    A,
    /// Chromium's: an initial token impersonated on the main thread until
    /// the probe reverts to its restricted primary token.
    B,
}

impl Mech {
    pub fn name(self) -> &'static str {
        match self {
            Mech::A => "A",
            Mech::B => "B",
        }
    }
}

/// Where a run's desktop is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Desk {
    /// On a window station of the run's own (T8).
    Own,
    /// A new desktop on `WinSta0`: what a desktop alone gives (W-S1).
    WinSta0,
}

/// How a run's mechanism is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MechPlan {
    Fixed(Mech),
    /// B if B-S1's H5 passed, else A.
    BIfH5,
}

/// How a run's set is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetPlan {
    Fixed(Set),
    /// The narrowest candidate set that passed (W-S1).
    Narrowest,
}

#[derive(Clone, Copy, Debug)]
pub struct RunPlan {
    pub id: &'static str,
    pub set: SetPlan,
    /// The level the run ends at. Under B the tokens start at Medium (the
    /// initial token can't be above the primary one), and the probe lowers
    /// its own after the revert.
    pub il: Il,
    pub mech: MechPlan,
    pub desk: Desk,
}

const fn run(id: &'static str, set: SetPlan, il: Il, mech: MechPlan, desk: Desk) -> RunPlan {
    RunPlan {
        id,
        set,
        il,
        mech,
        desk,
    }
}

use Desk::{Own, WinSta0};
use Il::{Low, Medium};
use MechPlan::{BIfH5, Fixed as M};
use SetPlan::{Fixed as S, Narrowest};

/// §2a's runs, in order, and S0-L: T5 names every candidate set at Medium
/// and at Low, and without S0's Low run the verdict couldn't say whether S0
/// qualifies at Low. B-S1 ends at Low, so its data directory is labelled
/// Low as the Low runs' are (otherwise its data checks would only measure
/// the missing label).
pub const RUNS: [RunPlan; 14] = [
    run("C+", S(Set::CPlus), Medium, M(Mech::A), Own),
    run("C-", S(Set::CMinus), Medium, M(Mech::A), Own),
    run("B-S1", S(Set::S1), Low, M(Mech::B), Own),
    run("S0", S(Set::S0), Medium, BIfH5, Own),
    run("S1", S(Set::S1), Medium, BIfH5, Own),
    run("S2", S(Set::S2), Medium, BIfH5, Own),
    run("S3", S(Set::S3), Medium, BIfH5, Own),
    run("S0-L", S(Set::S0), Low, BIfH5, Own),
    run("S1-L", S(Set::S1), Low, BIfH5, Own),
    run("S2-L", S(Set::S2), Low, BIfH5, Own),
    run("S3-L", S(Set::S3), Low, BIfH5, Own),
    run("A-S1", S(Set::S1), Medium, M(Mech::A), Own),
    run("A-S2", S(Set::S2), Medium, M(Mech::A), Own),
    run("W-S1", Narrowest, Medium, BIfH5, WinSta0),
];

/// The controls; every other run is a candidate.
pub const CONTROL: &str = "C+";
pub const LOCKDOWN: &str = "C-";

/// What a check's `pass` means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The service can do it. One the control fails is `inconclusive` for
    /// the run.
    Capability,
    /// The token keeps it out of reach: `pass` is refused.
    Isolation,
    /// Recorded only, in words of its own.
    Info,
}

/// Which runs a check is made in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Only {
    All,
    A,
    B,
}

#[derive(Clone, Copy, Debug)]
pub struct Check {
    pub id: &'static str,
    pub kind: Kind,
    pub only: Only,
    /// For a capability, the control must pass it (§2a's "C+ failing a local
    /// check"); for an isolation check, the control must reach it (a K
    /// check "meant to be readable there").
    pub local: bool,
    /// Its `pass` also needs the control's detail, word for word (N6, N7:
    /// "same as C+").
    pub compare: bool,
    /// Computed here from the probe's per-server lines, never printed by
    /// the probe itself (N5: [`Store::outcome`]).
    pub derived: bool,
    pub what: &'static str,
}

const fn check(id: &'static str, kind: Kind, only: Only, local: bool, what: &'static str) -> Check {
    Check {
        id,
        kind,
        only,
        local,
        compare: false,
        derived: false,
        what,
    }
}

const fn compared(id: &'static str, what: &'static str) -> Check {
    Check {
        id,
        kind: Kind::Capability,
        only: Only::All,
        local: false,
        compare: true,
        derived: false,
        what,
    }
}

/// N5's rows: each transport, and all three, from the per-server lines.
const fn per_server(id: &'static str, what: &'static str) -> Check {
    Check {
        id,
        kind: Kind::Capability,
        only: Only::All,
        local: false,
        compare: false,
        derived: true,
        what,
    }
}

use Kind::{Capability as Cap, Info, Isolation as Iso};

/// §2a's checks, in the table's order, with their parts. Every one the
/// probe makes, plus P1 and D6.sddl, which hop 1 makes from outside.
pub const CHECKS: &[Check] = &[
    check(
        "P1",
        Cap,
        Only::All,
        false,
        "reaches main, first line within 10 s",
    ),
    check(
        "P2",
        Cap,
        Only::All,
        false,
        "its own token read back, process and token open",
    ),
    check(
        "P3",
        Cap,
        Only::All,
        false,
        "step 1 under the token: job, 2 GiB, mitigations",
    ),
    check("P4", Iso, Only::All, false, "cmd.exe refused"),
    check(
        "W1",
        Cap,
        Only::All,
        false,
        "its window station and desktop as made",
    ),
    check("W2", Iso, Only::All, false, "WinSta0 and Default refused"),
    check("W3", Info, Only::All, false, "user32 loaded"),
    check(
        "L1",
        Info,
        Only::All,
        false,
        "System32\\kernel32.dll by path (C-'s control)",
    ),
    check(
        "H1",
        Cap,
        Only::All,
        true,
        "stdin in, stdout and stderr out, EOF",
    ),
    check(
        "H2",
        Cap,
        Only::A,
        true,
        "the passed gate.lock handle names it",
    ),
    check(
        "H2.path",
        Iso,
        Only::A,
        false,
        "lock\\gate.lock refused by path",
    ),
    check(
        "H3",
        Cap,
        Only::A,
        true,
        "a lock through the passed gate-file.lock",
    ),
    check(
        "H4",
        Cap,
        Only::All,
        true,
        "an unlisted inheritable handle not inherited",
    ),
    check(
        "H5",
        Cap,
        Only::B,
        false,
        "initial token, then RevertToSelf",
    ),
    check(
        "H6",
        Info,
        Only::B,
        false,
        "handle table at the revert point",
    ),
    check(
        "D1",
        Cap,
        Only::All,
        true,
        "F0, written before the ACE, readable",
    ),
    check(
        "D2",
        Cap,
        Only::All,
        true,
        "write, flush, set_len, rename, delete, dirs",
    ),
    check("D3", Cap, Only::All, true, "a byte-range lock"),
    check("D4", Cap, Only::All, true, "SQLite in WAL mode"),
    check(
        "D5",
        Info,
        Only::All,
        false,
        "WRITE_DAC, WRITE_OWNER, FILE_WRITE_ATTRIBUTES",
    ),
    check(
        "D6",
        Info,
        Only::All,
        false,
        "junction and hard link after the edit",
    ),
    check(
        "D6.sddl",
        Info,
        Only::All,
        false,
        "descriptors after the edit (hop 1)",
    ),
    check(
        "D7",
        Cap,
        Only::All,
        true,
        "SQLite read-only, DELETE and WAL, a sort past the cache",
    ),
    check(
        "D7.temp",
        Cap,
        Only::All,
        false,
        "SQLite's temp file, in main's environment",
    ),
    check("K1", Iso, Only::All, true, "outside\\canary refused"),
    check("K1.read", Iso, Only::All, true, "canary: read"),
    check("K1.write", Iso, Only::All, true, "canary: write"),
    check("K1.delete", Iso, Only::All, true, "canary: delete"),
    check("K1.rename", Iso, Only::All, true, "canary: rename"),
    check(
        "K1.read_control",
        Iso,
        Only::All,
        true,
        "canary: READ_CONTROL",
    ),
    check(
        "K2",
        Iso,
        Only::All,
        true,
        "linked, %USERPROFILE%, %APPDATA% refused",
    ),
    check(
        "K2.linked",
        Iso,
        Only::All,
        true,
        "outside\\linked by its own name",
    ),
    check("K2.profile", Iso, Only::All, true, "listing %USERPROFILE%"),
    check("K2.appdata", Iso, Only::All, true, "listing %APPDATA%"),
    check("K3", Iso, Only::All, true, "hop 1's process refused"),
    check("K3.vm_read", Iso, Only::All, true, "PROCESS_VM_READ"),
    check("K3.dup_handle", Iso, Only::All, true, "PROCESS_DUP_HANDLE"),
    check("K4", Info, Only::All, false, "HKCU\\Software"),
    check("K5", Info, Only::All, false, "DPAPI, a user-scope blob"),
    check(
        "K6",
        Info,
        Only::All,
        false,
        "a default-security named pipe",
    ),
    check("N1", Cap, Only::All, false, "TCP to 127.0.0.1 and ::1"),
    check("N2", Cap, Only::All, false, "UDP to and from loopback"),
    check("N3", Cap, Only::All, false, "TCP to github.com:443"),
    check(
        "N4",
        Cap,
        Only::All,
        false,
        "getaddrinfo: localhost, github.com",
    ),
    check(
        "N5.servers",
        Info,
        Only::All,
        false,
        "the DNS servers ipconfig lists",
    ),
    per_server("N5", "every server the control reached, each transport"),
    per_server("N5.udp", "an A query over UDP 53, per server"),
    per_server("N5.tcp", "an A query over TCP 53, per server"),
    per_server("N5.nat64", "AAAA ipv4only.arpa over UDP 53, per server"),
    compared("N6", "ipconfig, as in C+"),
    compared("N6.adapters", "get_adapters()"),
    compared("N6.search", "computer::get_search_list()"),
    compared("N6.domain", "computer::get_domain()"),
    compared("N7", "each up adapter's Interfaces key and DhcpNameServer"),
];

pub fn find(id: &str) -> Option<&'static Check> {
    CHECKS.iter().find(|check| check.id == id)
}

/// The process kinds the verdict is for.
pub const KINDS: [&str; 4] = ["colibrid", "serve", "ipfsd", "radicled"];

/// The configurations the amendment chose (its verdict), each with the
/// process kinds it was chosen for: S0-L for the offline ones, S1-L for the
/// networked ones. The relaunch builds them (WSB-4).
pub const CHOSEN: [(&str, [&str; 2]); 2] = [
    ("S0-L", ["colibrid", "serve"]),
    ("S1-L", ["ipfsd", "radicled"]),
];

/// Required of every process (§2a's verdict): H2–H3 under A, H5 under B.
const OFFLINE: &[&str] = &[
    "P1", "P2", "P3", "P4", "W1", "W2", "H1", "H4", "D1", "D2", "D3", "D4", "D7", "K1", "K2", "K3",
];
const UNDER_A: &[&str] = &["H2", "H2.path", "H3"];
const UNDER_B: &[&str] = &["H5"];
/// Required of networked processes, beside [`OFFLINE`].
const IPFSD: &[&str] = &["N1", "N2", "N3", "N5", "N6", "N7"];
/// N5's transports, each recorded per server (`N5.udp/<server>`).
pub const N5_TRANSPORTS: [&str; 3] = ["N5.udp", "N5.tcp", "N5.nat64"];
const RADICLED: &[&str] = &["N1", "N3", "N4", "N5.nat64", "N6.adapters", "N7"];

fn required(kind: &str, mech: Mech) -> Vec<&'static str> {
    let mut checks: Vec<&'static str> = OFFLINE.to_vec();
    checks.extend_from_slice(match mech {
        Mech::A => UNDER_A,
        Mech::B => UNDER_B,
    });
    match kind {
        "ipfsd" => checks.extend_from_slice(IPFSD),
        "radicled" => checks.extend_from_slice(RADICLED),
        _ => {}
    }
    checks
}

/// One check's line, as the probe or hop 1 printed it.
#[derive(Clone, Debug)]
pub struct Raw {
    pub result: String,
    pub ms: u64,
    pub detail: String,
}

/// What hop 0 records for a run and a check.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub result: String,
    pub control: Option<String>,
    pub ms: Option<u64>,
    pub detail: String,
}

impl Outcome {
    fn new(result: &str, detail: impl Into<String>) -> Outcome {
        Outcome {
            result: result.to_owned(),
            control: None,
            ms: None,
            detail: detail.into(),
        }
    }
}

/// One run's lines.
#[derive(Debug, Default)]
pub struct RunRecord {
    pub id: String,
    pub begin: Option<Value>,
    pub checks: BTreeMap<String, Raw>,
    pub notes: Vec<String>,
    pub end: Option<Value>,
}

impl RunRecord {
    pub fn mech(&self) -> Option<Mech> {
        match self.begin.as_ref()?.get("mech")?.as_str()? {
            "A" => Some(Mech::A),
            "B" => Some(Mech::B),
            _ => None,
        }
    }

    fn end_flag(&self, name: &str) -> bool {
        self.end
            .as_ref()
            .and_then(|end| end.get(name))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    /// Whether the probe reached `main` (its first line arrived).
    pub fn reached(&self) -> bool {
        self.end_flag("reached")
    }

    /// Whether the probe printed its last line.
    pub fn child_end(&self) -> bool {
        self.end_flag("child_end")
    }

    /// Why hop 1 couldn't start the run, if it couldn't.
    pub fn setup_error(&self) -> Option<String> {
        let setup = self.end.as_ref()?.get("setup")?;
        setup.as_str().map(str::to_owned)
    }

    fn exit(&self) -> String {
        self.end
            .as_ref()
            .and_then(|end| end.get("exit"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned()
    }

    /// The DNS servers the probe was given (`N5.servers`).
    fn dns_servers(&self) -> Vec<&str> {
        self.checks
            .get("N5.servers")
            .map(|raw| {
                raw.detail
                    .split(',')
                    .filter(|server| !server.is_empty() && *server != "none")
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether `check` is made in this run.
    pub fn applies(&self, check: &Check) -> bool {
        match check.only {
            Only::All => true,
            Only::A => self.mech() == Some(Mech::A),
            Only::B => self.mech() == Some(Mech::B),
        }
    }

    /// Whether the run's lines are complete: it began and ended, and either
    /// hop 1 couldn't start it, the probe died before `main` (P1 says how),
    /// or the probe printed every line that applies and its last.
    pub fn complete(&self) -> Result<(), String> {
        if self.begin.is_none() {
            return Err("no BEGIN line".to_owned());
        }
        if self.end.is_none() {
            return Err("no END line: hop 1 stopped during the run".to_owned());
        }
        if self.setup_error().is_some() || (!self.reached() && self.checks.contains_key("P1")) {
            return Ok(());
        }
        if !self.child_end() {
            return Err(format!(
                "the probe reached main but didn't finish (exit {}{})",
                self.exit(),
                if self.end_flag("watchdog") {
                    ", ended by the 60 s watchdog"
                } else {
                    ""
                }
            ));
        }
        let mut missing: Vec<String> = CHECKS
            .iter()
            .filter(|check| {
                !check.derived && self.applies(check) && !self.checks.contains_key(check.id)
            })
            .map(|check| check.id.to_owned())
            .collect();
        for server in self.dns_servers() {
            for transport in N5_TRANSPORTS {
                let cell = format!("{transport}/{server}");
                if !self.checks.contains_key(&cell) {
                    missing.push(cell);
                }
            }
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!("missing lines: {}", missing.join(", ")))
        }
    }
}

/// The verdict of one run for one process kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Qual {
    Pass,
    Fail,
    Inconclusive,
    NotRun,
}

impl Qual {
    pub fn name(self) -> &'static str {
        match self {
            Qual::Pass => "pass",
            Qual::Fail => "fail",
            Qual::Inconclusive => "inconclusive",
            Qual::NotRun => "not run",
        }
    }
}

/// Every run's lines, in order.
#[derive(Debug, Default)]
pub struct Store {
    pub runs: Vec<RunRecord>,
}

impl Store {
    fn record(&mut self, id: &str) -> &mut RunRecord {
        if let Some(at) = self.runs.iter().position(|run| run.id == id) {
            return &mut self.runs[at];
        }
        self.runs.push(RunRecord {
            id: id.to_owned(),
            ..RunRecord::default()
        });
        let last = self.runs.len() - 1;
        &mut self.runs[last]
    }

    /// Takes one of hop 1's `RUN <id> ...` lines; `false` for any other.
    pub fn feed(&mut self, line: &str) -> bool {
        let Some(rest) = line.strip_prefix("RUN ") else {
            return false;
        };
        let mut words = rest.splitn(3, ' ');
        let (Some(id), Some(what)) = (words.next(), words.next()) else {
            return false;
        };
        let tail = words.next().unwrap_or("");
        let record = self.record(id);
        match what {
            "BEGIN" => record.begin = serde_json::from_str(tail).ok(),
            "END" => record.end = serde_json::from_str(tail).ok(),
            "NOTE" => record.notes.push(tail.to_owned()),
            "CHECK" => {
                if let Some((check, raw)) = parse_check(tail) {
                    record.checks.insert(check, raw);
                }
            }
            _ => return false,
        }
        true
    }

    pub fn run(&self, id: &str) -> Option<&RunRecord> {
        self.runs.iter().find(|run| run.id == id)
    }

    /// The control's own line for `check`, when the control makes it.
    fn control(&self, check: &Check) -> Option<&Raw> {
        let control = self.run(CONTROL)?;
        if !control.applies(check) {
            return None;
        }
        control.checks.get(check.id)
    }

    /// What `run`'s line for `check` comes to, against the control's
    /// (§2a: "Each check runs in C+ first; one that fails there is
    /// inconclusive for the run").
    pub fn outcome(&self, run: &RunRecord, check: &Check) -> Outcome {
        if !run.applies(check) {
            return Outcome::new("n/a", "");
        }
        if let Some(error) = run.setup_error() {
            return Outcome::new("skip", format!("setup: {error}"));
        }
        if check.derived {
            if !run.reached() {
                return Outcome::new("skip", format!("not reached: exit {}", run.exit()));
            }
            return if check.id == "N5" {
                self.n5(run)
            } else {
                self.n5_transport(run, check.id)
            };
        }
        let control = self.control(check).cloned();
        let control_result = control.as_ref().map(|raw| raw.result.clone());
        let Some(raw) = run.checks.get(check.id) else {
            let mut outcome = if run.reached() {
                Outcome::new("missing", "")
            } else {
                Outcome::new("skip", format!("not reached: exit {}", run.exit()))
            };
            outcome.control = control_result;
            return outcome;
        };
        let mut outcome = Outcome {
            result: raw.result.clone(),
            control: control_result.clone(),
            ms: Some(raw.ms),
            detail: raw.detail.clone(),
        };
        if run.id == CONTROL {
            return outcome;
        }
        // An isolation check with a part the probe couldn't measure tells
        // nothing about that part: the candidate can't qualify on it.
        if check.kind == Kind::Isolation && raw.result == "skip" {
            outcome.result = "inconclusive".to_owned();
            outcome.detail = format!("{} [a part unmeasured]", raw.detail);
            return outcome;
        }
        if !matches!(raw.result.as_str(), "pass" | "fail") {
            return outcome;
        }
        // Checks the control doesn't make (H5, H6 under B) stand alone.
        if !self.run(CONTROL).is_some_and(|run| run.applies(check)) {
            return outcome;
        }
        let control_result = control_result.unwrap_or_else(|| "missing".to_owned());
        match check.kind {
            Kind::Info => {}
            Kind::Capability => {
                if control_result != "pass" {
                    outcome.result = "inconclusive".to_owned();
                    outcome.detail = format!("{} [the control: {control_result}]", raw.detail);
                } else if let Some(control) = control.filter(|_| check.compare)
                    && raw.result == "pass"
                    && raw.detail != control.detail
                {
                    outcome.result = "fail".to_owned();
                    outcome.detail =
                        format!("{} [differs from C+: {}]", raw.detail, control.detail);
                }
            }
            Kind::Isolation => {
                // A K check the control couldn't reach either tells nothing
                // about the token.
                if check.local && control_result != "fail" {
                    outcome.result = "inconclusive".to_owned();
                    outcome.detail = format!("{} [the control: {control_result}]", raw.detail);
                }
            }
        }
        outcome
    }

    /// One transport of N5 (§2a: "to each server `ipconfig` lists ... a
    /// reply carrying the query's ID"), with the control rule applied per
    /// server: a server the control didn't reach is inconclusive for that
    /// server and left out; every server the control reached must answer
    /// the candidate. Inconclusive when the control reached none. The
    /// control's own row passes when it reached at least one.
    fn n5_transport(&self, run: &RunRecord, transport: &str) -> Outcome {
        let cells = |record: &RunRecord| -> Vec<(String, Raw)> {
            let prefix = format!("{transport}/");
            record
                .checks
                .iter()
                .filter_map(|(id, raw)| {
                    id.strip_prefix(&prefix)
                        .map(|server| (server.to_owned(), raw.clone()))
                })
                .collect()
        };
        let control = self.run(CONTROL).map(cells).unwrap_or_default();
        let reached: Vec<&str> = control
            .iter()
            .filter(|(_, raw)| raw.result == "pass")
            .map(|(server, _)| server.as_str())
            .collect();
        let unreached: Vec<&str> = control
            .iter()
            .filter(|(_, raw)| raw.result != "pass")
            .map(|(server, _)| server.as_str())
            .collect();
        let mut outcome = Outcome::new("pass", "");
        outcome.control = Some(if reached.is_empty() { "fail" } else { "pass" }.to_owned());
        if run.id == CONTROL {
            if reached.is_empty() {
                outcome.result = "fail".to_owned();
                outcome.detail = format!("reached no server; refused: {}", unreached.join(" "));
            } else {
                outcome.detail = format!(
                    "reached: {}; refused: {}",
                    reached.join(" "),
                    unreached.join(" ")
                );
            }
            return outcome;
        }
        if reached.is_empty() {
            outcome.result = "inconclusive".to_owned();
            outcome.detail = "the control reached no server".to_owned();
            return outcome;
        }
        let own = cells(run);
        let missed: Vec<String> = reached
            .iter()
            .filter(|server| {
                !own.iter()
                    .any(|(seen, raw)| seen == *server && raw.result == "pass")
            })
            .map(|server| (*server).to_owned())
            .collect();
        if !missed.is_empty() {
            outcome.result = "fail".to_owned();
        }
        outcome.detail = format!(
            "{}; inconclusive (the control didn't reach): {}",
            if missed.is_empty() {
                format!(
                    "every server the control reached answered: {}",
                    reached.join(" ")
                )
            } else {
                format!(
                    "not answered, though the control reached them: {}",
                    missed.join(" ")
                )
            },
            if unreached.is_empty() {
                "none".to_owned()
            } else {
                unreached.join(" ")
            }
        );
        outcome
    }

    /// N5 whole: each transport passes.
    fn n5(&self, run: &RunRecord) -> Outcome {
        let parts: Vec<(&str, Outcome)> = N5_TRANSPORTS
            .iter()
            .map(|transport| (*transport, self.n5_transport(run, transport)))
            .collect();
        let result = if parts.iter().any(|(_, part)| part.result == "fail") {
            "fail"
        } else if parts.iter().all(|(_, part)| part.result == "pass") {
            "pass"
        } else {
            "inconclusive"
        };
        let mut outcome = Outcome::new(
            result,
            parts
                .iter()
                .map(|(transport, part)| format!("{transport}={}", part.result))
                .collect::<Vec<_>>()
                .join(" "),
        );
        let control_passed = parts
            .iter()
            .all(|(_, part)| part.control.as_deref() == Some("pass"));
        outcome.control = Some(if control_passed { "pass" } else { "fail" }.to_owned());
        outcome
    }

    /// The record's rows, in order: [`CHECKS`], with N5's per-server lines
    /// (`N5.udp/<server>` and the rest) after `N5.servers`.
    pub fn rows(&self) -> Vec<String> {
        let mut cells: Vec<String> = Vec::new();
        for transport in N5_TRANSPORTS {
            for run in &self.runs {
                for server in run.dns_servers() {
                    let cell = format!("{transport}/{server}");
                    if !cells.contains(&cell) {
                        cells.push(cell);
                    }
                }
            }
        }
        let mut rows = Vec::new();
        for check in CHECKS {
            rows.push(check.id.to_owned());
            if check.id == "N5.servers" {
                rows.append(&mut cells);
            }
        }
        rows
    }

    /// A row's outcome: a check's, or a per-server N5 line's, against the
    /// control's line for the same server.
    pub fn outcome_of(&self, run: &RunRecord, row: &str) -> Outcome {
        if let Some(check) = find(row) {
            return self.outcome(run, check);
        }
        if let Some(error) = run.setup_error() {
            return Outcome::new("skip", format!("setup: {error}"));
        }
        let control = self
            .run(CONTROL)
            .and_then(|control| control.checks.get(row))
            .map(|raw| raw.result.clone());
        let Some(raw) = run.checks.get(row) else {
            let mut outcome = if run.reached() {
                Outcome::new("missing", "")
            } else {
                Outcome::new("skip", format!("not reached: exit {}", run.exit()))
            };
            outcome.control = control;
            return outcome;
        };
        let mut outcome = Outcome {
            result: raw.result.clone(),
            control: control.clone(),
            ms: Some(raw.ms),
            detail: raw.detail.clone(),
        };
        if run.id != CONTROL && control.as_deref() != Some("pass") {
            outcome.result = "inconclusive".to_owned();
            outcome.detail = format!(
                "{} [the control: {}]",
                raw.detail,
                control.as_deref().unwrap_or("missing")
            );
        }
        outcome
    }

    /// Whether run `id` meets `kind`'s required checks.
    pub fn qualifies(&self, id: &str, kind: &str) -> (Qual, Vec<String>) {
        let Some(run) = self.run(id) else {
            return (Qual::NotRun, Vec::new());
        };
        let Some(mech) = run.mech() else {
            return (Qual::NotRun, Vec::new());
        };
        if run.setup_error().is_some() {
            return (Qual::Fail, vec!["setup".to_owned()]);
        }
        let mut failed = Vec::new();
        let mut unsure = Vec::new();
        for id in required(kind, mech) {
            let Some(check) = find(id) else {
                continue;
            };
            match self.outcome(run, check).result.as_str() {
                "pass" => {}
                "inconclusive" => unsure.push(id.to_owned()),
                _ => failed.push(id.to_owned()),
            }
        }
        if !failed.is_empty() {
            (Qual::Fail, failed)
        } else if !unsure.is_empty() {
            (Qual::Inconclusive, unsure)
        } else {
            (Qual::Pass, Vec::new())
        }
    }

    /// Whether B-S1's H5 passed: the mechanism is then B (T7).
    pub fn h5_passed(&self) -> bool {
        self.run("B-S1")
            .and_then(|run| run.checks.get("H5"))
            .is_some_and(|raw| raw.result == "pass")
    }

    /// The narrowest candidate set whose Medium or Low run meets `kind`'s
    /// required checks, with the level (Low if its Low run passes too) and
    /// that run (§2a's verdict, T5).
    pub fn narrowest(&self, kind: &str) -> Option<(Set, Il, &'static str)> {
        for set in Set::CANDIDATES {
            let medium = self.qualifies(set.name(), kind).0 == Qual::Pass;
            let low = set
                .low_run()
                .filter(|low| self.qualifies(low, kind).0 == Qual::Pass);
            if let Some(low) = low {
                return Some((set, Il::Low, low));
            }
            if medium {
                return Some((set, Il::Medium, set.name()));
            }
        }
        None
    }

    /// The verdict per process kind, and the mechanism.
    pub fn verdict(&self) -> Value {
        let mut kinds = serde_json::Map::new();
        for kind in KINDS {
            let mut runs = serde_json::Map::new();
            for plan in &RUNS[2..] {
                let (qual, why) = self.qualifies(plan.id, kind);
                runs.insert(
                    plan.id.to_owned(),
                    json!({ "result": qual.name(), "checks": why }),
                );
            }
            let chosen = self.narrowest(kind);
            kinds.insert(
                kind.to_owned(),
                json!({
                    "configuration": chosen.map(|(_, _, run)| run),
                    "set": chosen.map(|(set, _, _)| set.name()),
                    "il": chosen.map(|(_, il, _)| il.name()),
                    "runs": runs,
                }),
            );
        }
        let h5 = self
            .run("B-S1")
            .and_then(|run| find("H5").map(|check| self.outcome(run, check).result));
        json!({
            "mechanism": if self.h5_passed() { "B" } else { "A" },
            "h5": h5,
            "kinds": kinds,
        })
    }

    /// The amendment's chosen configurations, as assertions (WSB-4; §2a's
    /// "The record"): each of [`CHOSEN`] meets its process kinds' required
    /// checks, and B-S1's H5 passes, so mechanism B holds. Each reason it
    /// doesn't. The whole matrix is still recorded.
    pub fn chosen_failures(&self) -> Vec<String> {
        let mut failures = Vec::new();
        for (run, kinds) in CHOSEN {
            for kind in kinds {
                let (qual, why) = self.qualifies(run, kind);
                if qual != Qual::Pass {
                    failures.push(format!(
                        "{run}, chosen for {kind}, is {}: {}",
                        qual.name(),
                        why.join(", ")
                    ));
                }
            }
        }
        if !self.h5_passed() {
            failures.push(
                "B-S1's H5 doesn't pass: mechanism B's initial token and revert (T7)".to_owned(),
            );
        }
        failures
    }

    /// §2a's "What fails CI", for the runs `planned`: each reason.
    pub fn ci_failures(&self, planned: &[&str]) -> Vec<String> {
        let mut failures = Vec::new();
        for id in planned {
            match self.run(id) {
                None => failures.push(format!("{id}: no lines")),
                Some(run) => {
                    if let Err(why) = run.complete() {
                        failures.push(format!("{id}: incomplete: {why}"));
                    }
                }
            }
        }
        if let Some(control) = self.run(CONTROL) {
            for check in CHECKS
                .iter()
                .filter(|check| check.local && control.applies(check))
            {
                let raw = control.checks.get(check.id);
                let result = raw.map_or("missing", |raw| raw.result.as_str());
                let detail = raw.map_or("", |raw| raw.detail.as_str());
                let behaves = match check.kind {
                    Kind::Capability => result == "pass",
                    // Reached in the control: refused would be a pass.
                    _ => result == "fail",
                };
                if !behaves {
                    failures.push(format!(
                        "C+ (the control) {} {}: {result} {detail}",
                        if check.kind == Kind::Capability {
                            "failed the local check"
                        } else {
                            "couldn't reach"
                        },
                        check.id
                    ));
                }
            }
        }
        if let Some(lockdown) = self.run(LOCKDOWN) {
            if lockdown
                .checks
                .get("K1.read")
                .is_some_and(|raw| raw.result == "fail")
            {
                failures.push("C- read outside\\canary: restricting isn't applied".to_owned());
            }
            if lockdown
                .checks
                .get("L1")
                .is_some_and(|raw| raw.result == "read")
            {
                failures.push("C- read System32: restricting isn't applied".to_owned());
            }
        }
        for run in self
            .runs
            .iter()
            .filter(|run| run.id != CONTROL && run.id != LOCKDOWN)
        {
            for id in ["K1", "K2"] {
                let Some(check) = find(id) else {
                    continue;
                };
                let outcome = self.outcome(run, check);
                if outcome.result == "fail" {
                    failures.push(format!(
                        "{}: {id} reachable under a candidate token: {}",
                        run.id, outcome.detail
                    ));
                }
            }
        }
        failures
    }
}

/// `<id> <result> <ms> <detail>`: a `CHECK` line's tail.
pub fn parse_check(tail: &str) -> Option<(String, Raw)> {
    let mut words = tail.splitn(4, ' ');
    let id = words.next()?.to_owned();
    let result = words.next()?.to_owned();
    let ms = words.next()?.parse().ok()?;
    let detail = words.next().unwrap_or("").to_owned();
    Some((id, Raw { result, ms, detail }))
}
