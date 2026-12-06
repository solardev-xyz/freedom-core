//! The restricted token's relaunch as other accounts (#619): a filtered
//! administrator, as an administrator account runs Freedom under UAC, and
//! a standard user. GitHub's Windows runners run elevated, so the other
//! cases never meet a filtered administrator's token.
//!
//! Only with `FC_CONFINE_LOGON` set (CI's `confine-logon` job, which makes
//! the two local accounts): `admin=<user>:<password>;standard=<user>:<password>`.
//! Then the parent runs these cases alone. For each account it logs on
//! (`LogonUserW`, interactive, which gives an administrator the filtered
//! token, never the elevated one), checks the token is the one asked for,
//! and starts a copy of this binary under it (`CreateProcessWithTokenW`).
//! That copy makes its toy's directories itself, so the walk meets entries
//! the account's own token made, inheriting a profile's ACL (SYSTEM,
//! Administrators and the account, full control), and runs the toy as main
//! starts a service, under S0 and S1. Each start must relaunch under the
//! restricted token with its walk finished. Its lines come back through a
//! file, since the copy runs with no standard handles.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use std::os::windows::io::{AsHandle as _, BorrowedHandle};

use fc_service::confine::MARKER;
use fc_sys::sandbox::acl::{
    self as sacl, Acl, Dacl, Entry, Inheritance, Mode, ObjectKind, SecurityDescriptor, Update, info,
};
use fc_sys::sandbox::desktop::{
    Desktop, WindowStation, process_window_station_name, thread_desktop_name,
};
use fc_sys::sandbox::process::spawn_with_token;
use fc_sys::sandbox::sid::ADMINISTRATORS;
use fc_sys::sandbox::sid::Sid;
use fc_sys::sandbox::token::{Elevation, Token, access, logon_interactive};

use crate::relaunch::{DATA, End, libuv_job, new_fixture, protect, run, toy_command};

/// The accounts, from CI.
pub const LOGON: &str = "FC_CONFINE_LOGON";
/// The copy's first argument, then the account's kind and the file its
/// lines go to.
pub const COPY: &str = "--logon-copy";

/// How long a copy may run: two toys, each within its own watchdog.
const COPY_WATCHDOG: Duration = Duration::from_secs(300);

/// `GENERIC_ALL`, and `READ_CONTROL | WRITE_DAC`, which a window station's
/// or desktop's DACL is merged through.
const GENERIC_ALL: u32 = 0x1000_0000;
const READ_WRITE_DAC: u32 = 0x0002_0000 | 0x0004_0000;

/// An account under test, and what its logon token must be.
struct Account {
    kind: String,
    user: String,
    password: String,
}

fn accounts(spec: &str) -> Vec<Account> {
    spec.split(';')
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (kind, rest) = entry.split_once('=').expect("kind=user:password");
            let (user, password) = rest.split_once(':').expect("user:password");
            Account {
                kind: kind.to_owned(),
                user: user.to_owned(),
                password: password.to_owned(),
            }
        })
        .collect()
}

/// The Administrators group's state in `token`: `enabled`, `deny-only`,
/// `disabled` or `absent`.
fn administrators(token: &Token) -> &'static str {
    match token
        .groups()
        .unwrap()
        .into_iter()
        .find(|group| group.sid == ADMINISTRATORS)
    {
        Some(group) if group.deny_only() => "deny-only",
        Some(group) if group.enabled() => "enabled",
        Some(_) => "disabled",
        None => "absent",
    }
}

fn sid_text(token: &Token) -> String {
    token.user().unwrap().to_string_sid().unwrap()
}

/// The token's facts, as a line.
fn facts(token: &Token) -> String {
    format!(
        "TOKEN user {} elevation {:?} administrators {} owner {} level {}",
        sid_text(token),
        token.elevation().unwrap(),
        administrators(token),
        token.owner().unwrap().to_string_sid().unwrap(),
        token.integrity_level().unwrap().to_string_sid().unwrap(),
    )
}

// -------------------------------------------------------------------
// The parent: elevated, as the runner is.

/// Every account's case; the failed ones' names.
pub fn parent(spec: &str) -> Vec<String> {
    let root = tempfile::tempdir().unwrap();
    // A copy of this binary every account may read and run.
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    protect(
        &bin,
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)",
    );
    let program = bin.join("confine.exe");
    fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
    let mut failed = Vec::new();
    for account in accounts(spec) {
        let case = format!("logon-{}", account.kind);
        let lines = run_as(root.path(), &program, &account);
        for line in &lines {
            eprintln!("confine {case}: {line}");
        }
        if lines.iter().any(|line| line.starts_with("FAIL"))
            || !lines.iter().any(|line| line.starts_with("OK"))
        {
            failed.push(case);
        }
    }
    eprintln!("confine: the logon cases ran");
    failed
}

/// `account`'s logon. For `msa`, the administrator again with what a
/// Microsoft account's console logon adds to its token (#619): a
/// MicrosoftAccount SID (S-1-11-96-...), Cloud Account Authentication
/// (S-1-5-64-36) and LOCAL (S-1-2-0). Adding groups needs SeTcbPrivilege, so
/// the logon runs impersonating the token of the SYSTEM process
/// `FC_CONFINE_SYSTEM_PID` names (CI passes winlogon's).
fn logon(account: &Account) -> std::io::Result<Token> {
    let (user, password) = (OsStr::new(&account.user), OsStr::new(&account.password));
    if account.kind != "msa" {
        return logon_interactive(user, password);
    }
    let pid: u32 = std::env::var("FC_CONFINE_SYSTEM_PID")
        .map_err(std::io::Error::other)?
        .parse()
        .map_err(std::io::Error::other)?;
    let system = fc_sys::sandbox::token::of_process(pid, access::DUPLICATE | access::QUERY)?;
    let system = system.duplicate(
        fc_sys::sandbox::token::Duplicate::Impersonation,
        access::IMPERSONATE | access::QUERY,
    )?;
    let microsoft = Sid::new(
        [0, 0, 0, 0, 0, 11],
        &[
            96,
            1_111_111_111,
            22_222,
            33_333,
            1_444_444_444,
            1_555_555_555,
            1_666_666_666,
            1_777_777_777,
            88_888_888,
            1_999_999_999,
            101_010_101,
        ],
    )?;
    let cloud = Sid::new([0, 0, 0, 0, 0, 5], &[64, 36])?;
    let local = Sid::new([0, 0, 0, 0, 0, 2], &[0])?;
    // LogonUserExExW adds no logon SID once given groups.
    let logon_sid = Sid::new([0, 0, 0, 0, 0, 5], &[5, 0, 0x0007_ACE1])?;
    let enabled = 0x7;
    fc_sys::sandbox::token::set_thread_token(
        fc_sys::sandbox::token::Thread::Current,
        Some(&system),
    )?;
    let token = fc_sys::sandbox::token::logon_interactive_with_groups(
        user,
        password,
        &[
            (&microsoft, enabled),
            (&cloud, enabled),
            (&local, enabled),
            (&logon_sid, 0xC000_0007),
        ],
    );
    fc_sys::sandbox::token::revert_to_self()?;
    token
}

fn check(lines: &mut Vec<String>, name: &str, ok: bool) {
    lines.push(format!("{} {name}", if ok { "OK" } else { "FAIL" }));
}

/// Logs `account` on, checks its token, and runs the copy under it: its
/// lines, with the parent's checks among them.
fn run_as(root: &Path, program: &Path, account: &Account) -> Vec<String> {
    let mut lines = Vec::new();
    let token = match logon(account) {
        Ok(token) => token,
        Err(error) => {
            check(&mut lines, &format!("the logon: {error}"), false);
            return lines;
        }
    };
    lines.push(format!("PARENT {}", facts(&token)));
    let elevation = token.elevation().unwrap();
    let admins = administrators(&token);
    match account.kind.as_str() {
        "admin" | "msa" => check(
            &mut lines,
            "the administrator's logon token is the filtered one: Limited, Administrators deny-only",
            elevation == Elevation::Limited && admins == "deny-only",
        ),
        _ => check(
            &mut lines,
            "the standard user's logon token: no split token, no Administrators",
            elevation == Elevation::Default && admins == "absent",
        ),
    }
    // The account's directory: a profile's ACL, inherited by what it makes.
    let home = root.join(&account.kind);
    fs::create_dir(&home).unwrap();
    let user = sid_text(&token);
    protect(
        &home,
        &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})"),
    );
    let out = home.join("out.txt");
    // A grant an elevated process made, owned by Administrators, as a
    // profile made over SSH, or by an earlier elevated run, would be.
    let admins_data = home.join("admins-data");
    fs::create_dir_all(admins_data.join("sub")).unwrap();
    fs::write(admins_data.join("a"), b"a").unwrap();
    fs::write(admins_data.join("sub").join("b"), b"b").unwrap();
    for entry in [
        admins_data.clone(),
        admins_data.join("a"),
        admins_data.join("sub"),
        admins_data.join("sub").join("b"),
    ] {
        sacl::set_path(
            &entry,
            &Update {
                owner: Some(&ADMINISTRATORS),
                ..Update::default()
            },
        )
        .unwrap();
    }
    // The account's own profile, which the probe's logon made: the copy's
    // temporary directory, so its toy's grants inherit the profile's ACL.
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_owned());
    let profile = PathBuf::from(format!("{drive}\\Users")).join(&account.user);
    let temp = profile.join("AppData").join("Local").join("Temp");
    let environment: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(name, _)| {
            let name = name.to_string_lossy().to_ascii_uppercase();
            !matches!(
                name.as_str(),
                "FC_CONFINE_LOGON" | "FC_CONFINE_CASE" | "TEMP" | "TMP"
            ) && name != MARKER.to_ascii_uppercase()
        })
        .chain([
            ("TEMP".into(), temp.clone().into()),
            ("TMP".into(), temp.clone().into()),
        ])
        .collect();
    let environment: Vec<(&OsStr, &OsStr)> = environment
        .iter()
        .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
        .collect();
    // `CreateProcessWithTokenW` leaves granting the account this process's
    // window station and desktop to its caller, and the copy, which loads
    // user32, can't start on them otherwise.
    let granted = grant_desktop(&token.user().unwrap());
    lines.push(format!(
        "PARENT the account granted the desktop: {granted:?}"
    ));
    // The mechanism alone first: cmd.exe under the token writes a file.
    let probe = home.join("probe.txt");
    let cmd = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("cmd.exe");
    let probe_line = format!("echo probe>{}", probe.display());
    match spawn_with_token(
        &token,
        &cmd,
        &[OsStr::new("/d"), OsStr::new("/c"), OsStr::new(&probe_line)],
        &environment,
        &home,
    ) {
        Ok(child) => {
            let ended = child.wait(Some(Duration::from_secs(120))).unwrap();
            lines.push(format!(
                "PROBE cmd.exe ended {ended} exit {:?} wrote {}",
                child.exit_code().ok().flatten(),
                probe.exists()
            ));
        }
        Err(error) => lines.push(format!("PROBE cmd.exe refused: {error}")),
    }
    lines.push(format!(
        "PARENT the profile {} exists {}",
        profile.display(),
        profile.is_dir()
    ));
    let args = [
        OsStr::new(COPY),
        OsStr::new(&account.kind),
        out.as_os_str(),
        admins_data.as_os_str(),
    ];
    let child = match spawn_with_token(&token, program, &args, &environment, &home) {
        Ok(child) => child,
        Err(error) => {
            check(&mut lines, &format!("the copy starts: {error}"), false);
            return lines;
        }
    };
    let exited = child.wait(Some(COPY_WATCHDOG)).unwrap();
    if !exited {
        let _ = child.terminate(1);
        let _ = child.wait(Some(Duration::from_secs(10)));
    }
    let code = child.exit_code().ok().flatten();
    let written = fs::read(&out).unwrap_or_default();
    lines.push(format!("PARENT the copy wrote {} bytes", written.len()));
    lines.extend(String::from_utf8_lossy(&written).lines().map(str::to_owned));
    check(&mut lines, "the copy ended within its watchdog", exited);
    check(&mut lines, "the copy exits 0", code == Some(0));
    lines
}

/// Merges an entry granting `user` everything into this process's window
/// station's DACL and its thread's desktop's.
fn grant_desktop(user: &Sid) -> std::io::Result<()> {
    let station = WindowStation::open(&process_window_station_name()?, READ_WRITE_DAC)?;
    merge(station.as_handle(), user)?;
    let desktop = Desktop::open(&thread_desktop_name()?, READ_WRITE_DAC)?;
    merge(desktop.as_handle(), user)
}

fn merge(handle: BorrowedHandle<'_>, user: &Sid) -> std::io::Result<()> {
    let current = SecurityDescriptor::of_handle(handle, ObjectKind::Window, info::DACL)?;
    let old = match current.dacl()? {
        Dacl::Acl(acl) => Some(acl),
        Dacl::Null => return Ok(()),
        Dacl::Absent => None,
    };
    let merged = Acl::merged(
        old,
        &[Entry {
            sid: user,
            access: GENERIC_ALL,
            mode: Mode::Grant,
            inheritance: 0,
        }],
    )?;
    sacl::set_handle(
        handle,
        ObjectKind::Window,
        &Update {
            dacl: Some((merged.as_acl(), Inheritance::Unchanged)),
            ..Update::default()
        },
    )
}

// -------------------------------------------------------------------
// The copy, under the account's token.

/// The copy's lines, into the file the parent reads.
struct Out(File);

impl Out {
    fn line(&mut self, line: &str) {
        writeln!(self.0, "{line}").unwrap();
    }

    fn check(&mut self, name: &str, ok: bool) -> bool {
        self.line(&format!("{} {name}", if ok { "OK" } else { "FAIL" }));
        ok
    }
}

/// The copy: the toy under S0 and S1, with directories this token makes in
/// its own profile; and under S0 on `admins_data`, a grant Administrators
/// own.
pub fn inner(kind: &str, path: &Path, admins_data: &Path) {
    let path = path.to_path_buf();
    let hook_path = path.clone();
    std::panic::set_hook(Box::new(move |panic| {
        if let Ok(mut file) = OpenOptions::new().append(true).open(&hook_path) {
            let _ = writeln!(file, "FAIL the copy panicked: {panic}");
        }
    }));
    let mut out = Out(File::create(&path).unwrap());
    let token = Token::open_process(access::QUERY).unwrap();
    out.line(&format!("COPY {kind} {}", facts(&token)));
    let groups: Vec<String> = token
        .groups()
        .unwrap()
        .into_iter()
        .map(|group| {
            format!(
                "{}:{:#x}",
                group.sid.to_string_sid().unwrap(),
                group.attributes
            )
        })
        .collect();
    out.line(&format!("COPY groups {}", groups.join(" ")));
    let user = sid_text(&token);
    if let Some(temp) = std::env::var_os("TEMP") {
        let _ = fs::create_dir_all(temp);
    }
    let mut all = true;
    for (set, owned) in [("S0", false), ("S1", false), ("S0", true)] {
        if owned && !admins_data.is_dir() {
            out.line("no grant Administrators own was given: that case is skipped");
            continue;
        }
        let fixture = new_fixture(&user);
        let data = if owned {
            admins_data.to_path_buf()
        } else {
            fixture.data.clone()
        };
        let set_name = set;
        let set = if owned {
            "S0 (Administrators own the grant)"
        } else {
            set
        };
        out.line(&format!("{set} the grant {}", data.display()));
        let owner = SecurityDescriptor::of_path(&data, info::OWNER)
            .and_then(|descriptor| descriptor.to_sddl(info::OWNER))
            .map_err(|error| error.raw_os_error());
        out.line(&format!("{set} the grant's owner {owner:?}"));
        let mut command = toy_command(&fixture, true, set_name);
        command.env(DATA, &data);
        command.stderr(Stdio::from(out.0.try_clone().unwrap()));
        let ran = run(command, Some(libuv_job()), End::Normal);
        for line in &ran.lines {
            // The toy's own checks, kept apart from the copy's.
            out.line(&format!(
                "{set} toy: {}",
                line.replacen("FAIL", "TOY-FAIL", 1)
            ));
        }
        let report = ran.report().unwrap_or_default();
        all &= out.check(
            &format!("{set}: the relaunched child served, as {kind}"),
            ran.role() == Some("child") && ran.has("PONG ping"),
        );
        all &= out.check(
            &format!("{set}: its report names the restricted token, the walk finished"),
            report["mechanism"] == "restricted-token+job" && report["walk"]["finished"] == true,
        );
        all &= out.check(
            &format!("{set}: none of the toy's own checks failed"),
            !ran.lines.iter().any(|line| line.starts_with("FAIL")),
        );
        all &= out.check(
            &format!("{set}: its exit 0 is relayed"),
            ran.code == Some(0),
        );
    }
    out.line("END");
    std::process::exit(if all { 0 } else { 1 });
}
