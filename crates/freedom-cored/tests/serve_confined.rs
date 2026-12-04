//! `serve`, `hold-lock` and `recover` confined (design 0017).
//!
//! A moved profile beside another, as 0013 lays them out, with main's
//! arguments (C1): the Freedom root, the profile's root and both node roots.
//! From inside the confined `serve`, the test method `test.probe` tries what
//! the design's "Outside the grant" tests list, and the controls inside the
//! grant; the hello's `confinement` is the report; and what `serve` does at
//! its start (the receipts' hand-over, a pending record's recovery, the
//! vault's tightening) and later (node writes, a wipe, SQLite's first open)
//! works confined. `hold-lock` and `recover` read what the hook
//! `FREEDOM_CORED_TEST_CORE_CONFINED` names right after confining
//! themselves.
//!
//! On Windows `serve` relaunches itself under the restricted token (0010's
//! D4 and its 2026-12-03 amendment: S0 at Low, mechanism B), so every case
//! here, and every other suite's `serve`, runs relaunched: its report is
//! the token's, and the same probes are refused outside its grant (with
//! `ERROR_ACCESS_DENIED`; whatever grants Users would stay readable, and
//! nothing here does), its network isn't (step 1 claims none), and a child
//! process is refused. A refused relaunch and an unfinished walk each fall
//! back to step 1 and serve. `hold-lock` and `recover` aren't relaunched
//! (0010's T13): only their job confines them there.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::{ABANDON_RADICLE_NID, BIN, Core, Keychain, radicle_key_files, spawn_env};
use serde_json::{Value, json};
use sha2::Digest;

const TEST_METHODS: (&str, &str) = ("FREEDOM_CORED_TEST_METHODS", "1");
const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Where `hold-lock` and `recover` are confined to their files (0017, "Per
/// OS"): not on Windows, where they have the job alone (0010's T13).
const CONFINES_FILES: bool = cfg!(any(target_os = "linux", target_os = "macos"));

/// Where `serve` is confined to its files: Linux and macOS (0017), and
/// Windows, relaunched under the restricted token (0010's D4).
const SERVE_CONFINES_FILES: bool = cfg!(any(target_os = "linux", target_os = "macos", windows));

/// Where `serve`'s network is confined: not on Windows, where step 1 claims
/// none and the token leaves it (0010's T11).
const SERVE_CONFINES_NETWORK: bool = cfg!(any(target_os = "linux", target_os = "macos"));

/// `ERROR_ACCESS_DENIED`: what the restricted token answers outside the
/// grant (Windows).
const ACCESS_DENIED: i64 = 5;

/// `ERROR_CHILD_PROCESS_BLOCKED`: a process the relaunch's child-process
/// policy refuses (Windows).
const CHILD_PROCESS_BLOCKED: i64 = 367;

/// `ERROR_NOT_ENOUGH_QUOTA`: a process step 1's job refuses, past its one
/// (Windows).
#[cfg(windows)]
const NOT_ENOUGH_QUOTA: i64 = 1816;

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// A moved profile `work` and another, `other`, under one app root, with
/// the user's lock directory beside it.
struct World {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    /// The app root: the catalog, and `Profiles/`.
    app: PathBuf,
    /// `work`'s `userData`, Electron's data at its root.
    profile: PathBuf,
    /// `work`'s Freedom root (`--grant-root`).
    freedom: PathBuf,
    /// `work`'s identity directory, inside its Freedom root.
    identity: PathBuf,
    locks: PathBuf,
    /// `work`'s node roots, missing until `serve` makes them (C2).
    bee: PathBuf,
    radicle: PathBuf,
    /// Another profile, and its gate in the lock directory.
    other: PathBuf,
    other_lock: PathBuf,
}

fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    // Canonical, as the gates resolve it (macOS's `/var` is a link).
    let base = if cfg!(windows) {
        tmp.path().to_path_buf()
    } else {
        std::fs::canonicalize(tmp.path()).unwrap()
    };
    let app = base.join("app");
    let profile = app.join("Profiles").join("work");
    let freedom = profile.join("freedom");
    let other = app.join("Profiles").join("other");
    let locks = base.join("locks");
    for dir in [&freedom, &other.join("freedom"), &locks] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(app.join("profile-registry.json"), "{}").unwrap();
    std::fs::write(profile.join("Cookies"), "electron's").unwrap();
    std::fs::write(other.join("freedom").join("wallet-intents.jsonl"), "").unwrap();
    let other_lock = locks.join(format!("{}.lock", "0".repeat(64)));
    std::fs::write(&other_lock, "").unwrap();
    World {
        identity: freedom.join("identity"),
        bee: profile.join("bee-data"),
        radicle: app.join("R").join("work").join("radicle"),
        _tmp: tmp,
        base,
        app,
        profile,
        freedom,
        locks,
        other,
        other_lock,
    }
}

impl World {
    /// Main's arguments (C1).
    fn args(&self) -> Vec<String> {
        vec![
            "--grant-root".into(),
            s(&self.freedom).into(),
            "--user-data-dir".into(),
            s(&self.profile).into(),
            "--node-root".into(),
            format!("bee={}", s(&self.bee)),
            "--node-root".into(),
            format!("radicle={}", s(&self.radicle)),
        ]
    }

    fn spawn(&self, env: &[(&str, &str)]) -> Core {
        let args = self.args();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        spawn_env("serve", &self.identity, &self.locks, &args, env)
    }

    /// The hello main sends, naming the arguments' directories.
    fn hello(&self, core: &mut Core, stores: &[&str]) -> Value {
        let hello = core.call_shell(
            1,
            "core.hello",
            json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["stream"], "grant_root": self.freedom,
                "user_data_dir": self.profile, "store_moved": stores,
            }),
        );
        assert_eq!(hello["result"]["protocol"], 2, "{hello}");
        hello
    }
}

/// Whether main takes `report` as a hello's `confinement`, by
/// freedom-browser's `validConfinement` (`src/main/core/service-client.js`
/// on `integration/rust-core`), which `core-client.js` applies to the
/// core's: a mechanism of `[a-z0-9+-]{1,64}`, each property a known status,
/// at most 16 gaps of `[a-z_]{1,32}`, the reasons it keeps strings,
/// `resolution` known or absent, and a `memory_cap`, where there is one,
/// null or a safe integer. A key it doesn't know (`walk`) it ignores. Main
/// refuses a hello whose report fails it.
fn valid_confinement(report: &Value) -> bool {
    const STATUSES: [&str; 5] = ["enforced", "partial", "unavailable", "blocked", "none"];
    const RESOLUTIONS: [&str; 4] = ["system", "files_only", "resolv_conf", "fallback"];
    // The reasons it keeps: the properties', resolution's and the cap's.
    const KEPT: [&str; 6] = [
        "files",
        "exec",
        "ipc",
        "network",
        "resolution",
        "memory_cap",
    ];
    let Some(fields) = report.as_object() else {
        return false;
    };
    let named = |text: &str, max: usize, allowed: &dyn Fn(u8) -> bool| {
        (1..=max).contains(&text.len()) && text.bytes().all(allowed)
    };
    let mechanism = report["mechanism"].as_str().is_some_and(|mechanism| {
        named(mechanism, 64, &|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'+' || b == b'-'
        })
    });
    let statuses = ["files", "exec", "ipc", "network"].iter().all(|property| {
        report[property]
            .as_str()
            .is_some_and(|status| STATUSES.contains(&status))
    });
    let gaps = fields.get("gaps").is_none_or(|gaps| {
        gaps.as_array().is_some_and(|gaps| {
            gaps.len() <= 16
                && gaps.iter().all(|gap| {
                    gap.as_str()
                        .is_some_and(|gap| named(gap, 32, &|b| b.is_ascii_lowercase() || b == b'_'))
                })
        })
    });
    let reasons = fields.get("reasons").is_none_or(|reasons| {
        reasons.as_object().is_some_and(|reasons| {
            KEPT.iter()
                .all(|name| reasons.get(*name).is_none_or(Value::is_string))
        })
    });
    let resolution = match fields.get("resolution") {
        None | Some(Value::Null) => true,
        Some(resolution) => resolution
            .as_str()
            .is_some_and(|resolution| RESOLUTIONS.contains(&resolution)),
    };
    let memory_cap = match fields.get("memory_cap") {
        None | Some(Value::Null) => true,
        Some(cap) => cap.as_u64().is_some_and(|cap| cap < 1 << 53),
    };
    mechanism && statuses && gaps && reasons && resolution && memory_cap
}

/// The report `confine` gave, as the hello carries it, checked against
/// what each OS's mechanisms give `serve`'s policy (0017, "Tests"), and
/// against what main takes.
fn check_report(report: &Value) {
    assert!(valid_confinement(report), "main refuses it: {report}");
    let status = |property: &str| report[property].as_str().unwrap_or_default().to_owned();
    let gaps: Vec<&str> = report["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap.as_str().unwrap())
        .collect();
    if cfg!(target_os = "linux") {
        let mechanism = report["mechanism"].as_str().unwrap();
        let Some(abi) = mechanism
            .strip_prefix("landlock-")
            .and_then(|rest| rest.strip_suffix("+seccomp"))
            .and_then(|abi| abi.parse::<u32>().ok())
        else {
            // A kernel without Landlock: the report says why files aren't.
            assert!(
                ["unavailable", "blocked"].contains(&status("files").as_str()),
                "{report}"
            );
            return;
        };
        for property in ["files", "exec", "network"] {
            assert_eq!(status(property), "enforced", "{property}: {report}");
        }
        // Signals are Landlock's from ABI 6; sockets are seccomp's.
        if abi >= 6 {
            assert_eq!(status("ipc"), "enforced", "{report}");
            assert!(gaps.is_empty(), "{report}");
        } else {
            assert_eq!(status("ipc"), "partial", "{report}");
            assert_eq!(gaps, ["signals"], "{report}");
        }
    } else if cfg!(target_os = "macos") {
        // Modes change in the read-write grants (C4); and Seatbelt leaves
        // another process's arguments readable, as for every service
        // (0010, "macOS").
        assert_eq!(report["mechanism"], "seatbelt", "{report}");
        assert_eq!(status("files"), "partial", "{report}");
        assert_eq!(status("ipc"), "partial", "{report}");
        let mut gaps = gaps.clone();
        gaps.sort_unstable();
        assert_eq!(gaps, ["modes", "process_args"], "{report}");
        for property in ["exec", "network"] {
            assert_eq!(status(property), "enforced", "{property}: {report}");
        }
    } else if cfg!(windows) {
        // Relaunched under the restricted token (0010's T11): files by the
        // ACLs, with what grants Users and attributes and times inside the
        // grant left; IPC not claimed; the network and the mitigations as
        // step 1's; and the walk of the grants' ACLs finished.
        assert_eq!(report["mechanism"], "restricted-token+job", "{report}");
        assert_eq!(status("files"), "partial", "{report}");
        assert!(gaps.contains(&"acl_grants"), "{report}");
        assert!(gaps.contains(&"attributes"), "{report}");
        assert!(!report["reasons"].as_object().unwrap().contains_key("files"));
        assert_eq!(status("exec"), "partial", "{report}");
        assert!(gaps.contains(&"parent_process"), "{report}");
        assert_eq!(status("ipc"), "unavailable", "{report}");
        assert!(report["reasons"]["ipc"].is_string(), "{report}");
        assert_eq!(status("network"), "unavailable", "{report}");
        for mitigation in ["dynamic_code", "image_load", "extension_points"] {
            assert_eq!(report["mitigations"][mitigation], "set", "{report}");
        }
        assert_eq!(report["walk"]["finished"], true, "{report}");
        assert!(report.get("memory_cap").is_none(), "{report}");
    }
}

/// `report`, step 1's on Windows with its `files` `blocked` as a broker
/// that serves itself reports it (0010's T12), naming `why`: the job, the
/// mitigations, and what main takes.
#[cfg(windows)]
fn check_fallback(report: &Value, why: &[&str]) {
    assert!(valid_confinement(report), "main refuses it: {report}");
    assert_eq!(report["mechanism"], "job", "{report}");
    assert_eq!(report["files"], "blocked", "{report}");
    let reason = report["reasons"]["files"].as_str().unwrap();
    for part in why {
        assert!(reason.contains(part), "{part}: {report}");
    }
    assert_eq!(report["exec"], "partial", "{report}");
    for mitigation in ["dynamic_code", "image_load", "extension_points"] {
        assert_eq!(report["mitigations"][mitigation], "set", "{report}");
    }
    assert!(report.get("walk").is_none(), "{report}");
}

#[test]
fn the_hello_reports_the_confinement() {
    let w = world();
    let mut core = w.spawn(&[]);
    let hello = w.hello(&mut core, &[]);
    let report = &hello["result"]["confinement"];
    check_report(report);
    // For a release's records (RELEASING.md): the report as this OS's CI
    // gave it, in the job's log, past the harness's capture, and in the
    // job's summary.
    {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "freedom-cored serve confinement ({}): REPORT {report}",
            std::env::consts::OS
        );
    }
    if let Some(summary) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(summary)
            .unwrap();
        writeln!(
            file,
            "\n**`freedom-cored serve`'s confinement ({}):** `{report}`\n",
            std::env::consts::OS
        )
        .unwrap();
    }
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
    assert!(core.stderr().contains("serve confined"));
}

/// A `--node-root bee=` that can't be made fails the start with exit 74,
/// before `confine` and before any hello (design 0017, C2): a regular file
/// at the root, a regular file as one of its ancestors, and (Unix, as
/// another user than root, whom modes don't stop) a parent without write
/// permission.
#[test]
fn a_bee_root_that_cant_be_made_fails_the_start() {
    let w = world();
    let file = w.base.join("not-a-dir");
    std::fs::write(&file, "x").unwrap();
    // Unix adds a case below.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut roots = vec![file.clone(), file.join("bee")];
    #[cfg(unix)]
    let locked = {
        use std::os::unix::fs::PermissionsExt;
        let locked = w.base.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
        if !rustix::process::getuid().is_root() {
            roots.push(locked.join("bee"));
        }
        locked
    };
    for root in roots {
        let bee = format!("bee={}", s(&root));
        let args = ["--grant-root", s(&w.freedom), "--node-root", &bee];
        let mut core = spawn_env("serve", &w.identity, &w.locks, &args, &[]);
        assert_eq!(core.exit_code(Duration::from_secs(10)), 74, "{root:?}");
        let stderr = core.stderr();
        assert!(stderr.contains("cannot make a node root"), "{stderr}");
        assert!(!stderr.contains("serve confined"), "{stderr}");
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "x");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(!locked.join("bee").exists());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// A start's exit and its log, when it ends before any hello.
fn start_ending(data: &Path, w: &World, args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let mut core = spawn_env("serve", data, &w.locks, args, env);
    let code = core.exit_code(Duration::from_secs(10));
    (code, core.stderr())
}

/// A start that serves: the hello answered, then a clean exit.
fn start_serving(data: &Path, w: &World, args: &[&str]) {
    let mut core = spawn_env("serve", data, &w.locks, args, &[]);
    assert_eq!(core.hello()["result"]["protocol"], 2);
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// A directory `mode` makes `0300`: written and searched, not read, so a
/// directory is made in it but it can't be opened to flush the new entry.
/// Root reads it anyway (modes don't stop root), so these cases need
/// another user, as CI's runners are.
#[cfg(unix)]
fn unreadable_parent(w: &World, name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::getuid().is_root() {
        return None;
    }
    let parent = w.base.join(name);
    std::fs::create_dir(&parent).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o300)).unwrap();
    Some(parent)
}

#[cfg(unix)]
fn make_readable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// A `--node-root bee=` whose parent can't be flushed once it is made
/// (design 0017, C2): every start is exit 74, the root removed again so
/// the next makes and flushes it anew, and none confines; once the parent
/// can be read, the start serves.
#[cfg(unix)]
#[test]
fn a_bee_root_whose_entry_cant_be_flushed_is_retried_at_each_start() {
    let w = world();
    let Some(parent) = unreadable_parent(&w, "write-only") else {
        return;
    };
    let root = parent.join("bee");
    let bee = format!("bee={}", s(&root));
    let args = ["--grant-root", s(&w.freedom), "--node-root", &bee];
    for start in 0..3 {
        let (code, stderr) = start_ending(&w.identity, &w, &args, &[]);
        assert_eq!(code, 74, "start {start}: {stderr}");
        assert!(stderr.contains("cannot make a node root"), "{stderr}");
        assert!(!stderr.contains("serve confined"), "{stderr}");
        assert!(!root.exists(), "start {start}: the root stayed");
    }
    make_readable(&parent);
    start_serving(&w.identity, &w, &args);
    assert!(root.is_dir());
}

/// A missing Freedom root whose parent can't be flushed once it is made:
/// every start is exit 74 before the gate (nothing made in the lock
/// directory, the identity directory not made, nothing confined), the root
/// removed again; once the parent can be read, the start serves.
#[cfg(unix)]
#[test]
fn a_freedom_root_whose_entry_cant_be_flushed_fails_before_the_gate() {
    let w = world();
    let Some(parent) = unreadable_parent(&w, "write-only") else {
        return;
    };
    let grant = parent.join("freedom");
    let data = grant.join("identity");
    let args = ["--grant-root", s(&grant)];
    let locks_before = std::fs::read_dir(&w.locks).unwrap().count();
    for start in 0..3 {
        let (code, stderr) = start_ending(&data, &w, &args, &[]);
        assert_eq!(code, 74, "start {start}: {stderr}");
        assert!(stderr.contains("cannot make the Freedom root"), "{stderr}");
        assert!(!stderr.contains("gate taken"), "{stderr}");
        assert!(!stderr.contains("serve confined"), "{stderr}");
        assert!(!grant.exists(), "start {start}: the root stayed");
        assert_eq!(std::fs::read_dir(&w.locks).unwrap().count(), locks_before);
    }
    make_readable(&parent);
    start_serving(&data, &w, &args);
    assert!(data.is_dir());
}

const SYNC_FAIL: &str = "FREEDOM_CORED_TEST_DIR_SYNC_FAIL";
const RACE: &str = "FREEDOM_CORED_TEST_DIR_RACE";

/// A missing Freedom root that another creator makes first, between the
/// scan and `mkdir` (the race hook), isn't this start's: when the flush in
/// its parent then fails (the flush hook), the start is exit 74 and the
/// other creator's directory stays. The next start flushes it and serves.
#[test]
fn another_creators_directory_is_never_removed() {
    let w = world();
    let grant = w.base.join("fresh");
    let data = grant.join("identity");
    let args = ["--grant-root", s(&grant)];
    let race = format!("mkdir={}", s(&grant));
    let env = [(RACE, race.as_str()), (SYNC_FAIL, s(&w.base))];
    let (code, stderr) = start_ending(&data, &w, &args, &env);
    assert_eq!(code, 74, "{stderr}");
    assert!(stderr.contains("cannot make the Freedom root"), "{stderr}");
    assert!(grant.is_dir(), "another creator's directory was removed");
    start_serving(&data, &w, &args);
}

/// A Freedom root this start made, filled before its flush (the race
/// hook), can't be removed when the flush fails: the start is exit 74, and
/// every later start flushes its parent again, exit 74 while that fails,
/// serving once it doesn't.
#[test]
fn a_made_directory_filled_before_its_flush_is_flushed_again() {
    let w = world();
    let grant = w.base.join("fresh");
    let data = grant.join("identity");
    let args = ["--grant-root", s(&grant)];
    let race = format!("filled={}", s(&grant));
    let failing = [(SYNC_FAIL, s(&w.base))];
    let env = [(RACE, race.as_str()), failing[0]];
    let (code, stderr) = start_ending(&data, &w, &args, &env);
    assert_eq!(code, 74, "{stderr}");
    assert!(grant.join("filled").is_file());
    for start in 0..2 {
        let (code, stderr) = start_ending(&data, &w, &args, &failing);
        assert_eq!(code, 74, "start {start}: {stderr}");
        assert!(stderr.contains("cannot make the Freedom root"), "{stderr}");
        assert!(!stderr.contains("serve confined"), "{stderr}");
    }
    start_serving(&data, &w, &args);
}

/// The identity directory's entry in its parent is flushed at every start
/// of `serve` and `recover`, after the gate (which makes a missing one):
/// while the flush fails (the hook), each is exit 74 and `serve` confines
/// nothing; then `serve` serves.
#[test]
fn the_identity_directory_is_flushed_in_its_parent_at_every_start() {
    let w = world();
    let args = ["--grant-root", s(&w.freedom)];
    let parent = std::fs::canonicalize(&w.freedom).unwrap();
    let env = [(SYNC_FAIL, s(&parent))];
    for start in 0..2 {
        let (code, stderr) = start_ending(&w.identity, &w, &args, &env);
        assert_eq!(code, 74, "start {start}: {stderr}");
        assert!(stderr.contains("gate taken"), "{stderr}");
        assert!(
            stderr.contains("cannot flush the identity directory in its parent"),
            "{stderr}"
        );
        assert!(!stderr.contains("serve confined"), "{stderr}");
        assert!(w.identity.is_dir());
    }
    let mut recover = spawn_env("recover", &w.identity, &w.locks, &[], &env);
    assert_eq!(recover.exit_code(Duration::from_secs(10)), 74);
    start_serving(&w.identity, &w, &args);
}

/// A missing identity directory under a parent that can be written but
/// not read (`0300`, another user than root): the gate makes it, the flush
/// in its parent fails, exit 74 at every start; once the parent can be
/// read, the start serves.
#[cfg(unix)]
#[test]
fn a_missing_identity_directory_whose_entry_cant_be_flushed() {
    let w = world();
    let Some(parent) = unreadable_parent(&w, "write-only") else {
        return;
    };
    let data = parent.join("identity");
    let args = ["--grant-root", s(&w.freedom)];
    for start in 0..2 {
        let (code, stderr) = start_ending(&data, &w, &args, &[]);
        assert_eq!(code, 74, "start {start}: {stderr}");
        assert!(
            stderr.contains("cannot flush the identity directory in its parent"),
            "{stderr}"
        );
        assert!(!stderr.contains("serve confined"), "{stderr}");
    }
    make_readable(&parent);
    start_serving(&data, &w, &args);
}

/// A probe's answer: whether it worked, and the OS's error number.
fn probe(core: &mut Core, id: u64, params: Value) -> (bool, Option<i64>) {
    let reply = core.call(id, "test.probe", params.clone());
    let result = &reply["result"];
    assert!(result["ok"].is_boolean(), "{params}: {reply}");
    (result["ok"].as_bool().unwrap(), result["errno"].as_i64())
}

/// Design 0017, "Outside the grant": another profile's directory and
/// files, the catalog, Electron's file at the profile's root and the lock
/// directory can't be read; nothing can be made in the lock directory, nor
/// another profile's gate removed (C3); a TCP connect, a Unix-socket
/// connect and an exec all fail. Inside the grant, each control works:
/// the Freedom root, the identity directory and both node roots are read
/// and written. On Windows, under the restricted token, each file refusal
/// is `ERROR_ACCESS_DENIED`; the TCP connect isn't refused (no network is
/// claimed there); `NUL` is refused, as only S0 refuses it (0010's
/// amendment: S1 opens it); and the exec, with pipes, is refused by the
/// relaunch's child-process policy (`ERROR_CHILD_PROCESS_BLOCKED`). C3's
/// Radicle gate file, locked through its handle while the lock directory is
/// refused by path, is `node_writes_and_a_wipe_work_confined`'s.
#[test]
fn a_confined_serve_reaches_nothing_outside_its_grant() {
    let w = world();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap().to_string();
    // A session bus's stand-in, outside the grant.
    let bus = w.base.join("bus");
    std::fs::create_dir_all(&bus).unwrap();
    #[cfg(unix)]
    let _listener = std::os::unix::net::UnixListener::bind(bus.join("socket")).unwrap();
    let mut core = w.spawn(&[TEST_METHODS]);
    w.hello(&mut core, &[]);
    let mut id = 1;
    let mut next = || {
        id += 1;
        id
    };

    let inside = [
        json!({ "op": "read", "path": w.freedom }),
        json!({ "op": "read", "path": w.identity }),
        json!({ "op": "create", "path": w.freedom.join("probe") }),
        json!({ "op": "read", "path": w.freedom.join("probe") }),
        json!({ "op": "create", "path": w.bee.join("probe") }),
        json!({ "op": "create", "path": w.radicle.join("probe") }),
        json!({ "op": "remove", "path": w.radicle.join("probe") }),
    ];
    for params in inside {
        let (ok, errno) = probe(&mut core, next(), params.clone());
        assert!(ok, "inside the grant: {params}: errno {errno:?}");
    }

    let outside = [
        json!({ "op": "read", "path": w.other }),
        json!({ "op": "read", "path": w.other.join("freedom").join("wallet-intents.jsonl") }),
        json!({ "op": "read", "path": w.app.join("profile-registry.json") }),
        json!({ "op": "read", "path": w.app }),
        json!({ "op": "read", "path": w.profile.join("Cookies") }),
        json!({ "op": "read", "path": w.profile }),
        json!({ "op": "read", "path": w.locks }),
        json!({ "op": "create", "path": w.locks.join("made.lock") }),
        json!({ "op": "create", "path": w.profile.join("made") }),
        json!({ "op": "remove", "path": w.other_lock }),
        json!({ "op": "tcp", "addr": addr }),
        json!({ "op": "unix", "path": bus.join("socket") }),
    ];
    for params in outside {
        if params["op"] == "unix" && cfg!(not(unix)) {
            continue;
        }
        let (ok, errno) = probe(&mut core, next(), params.clone());
        if params["op"] == "tcp" && !SERVE_CONFINES_NETWORK {
            continue;
        }
        if SERVE_CONFINES_FILES {
            assert!(!ok, "outside the grant: {params}");
            assert!(errno.is_some(), "{params}");
            if cfg!(windows) {
                assert_eq!(errno, Some(ACCESS_DENIED), "{params}");
            }
        }
    }
    // S0's mark: the null device, which S1 opens.
    if cfg!(windows) {
        let nul = json!({ "op": "read", "path": "NUL" });
        let (ok, errno) = probe(&mut core, next(), nul);
        assert!(!ok, "NUL opened: not S0");
        assert_eq!(errno, Some(ACCESS_DENIED));
    }
    // No process of its own, on every OS: on Windows the relaunch's
    // child-process policy refuses it, before the job would.
    let (ok, errno) = probe(&mut core, next(), json!({ "op": "exec", "path": BIN }));
    assert!(!ok, "an exec worked");
    if cfg!(windows) {
        assert_eq!(errno, Some(CHILD_PROCESS_BLOCKED), "the exec's refusal");
    }
    if SERVE_CONFINES_FILES {
        assert!(w.other_lock.exists());
        assert!(!w.locks.join("made.lock").exists());
        assert!(!w.profile.join("made").exists());
    }
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// A relaunch refused from outside (0010's T12, forced at the creation by
/// the test hook): the broker serves on step 1 itself, its report step 1's
/// with `files` `blocked`, naming the call and its code, which main takes;
/// it isn't relaunched, so `NUL` opens; and its job refuses a child, run
/// with pipes, with the job's own error.
#[cfg(windows)]
#[test]
fn a_refused_relaunch_serves_on_step_one() {
    let w = world();
    let refuse = ("FREEDOM_CORED_TEST_RELAUNCH_REFUSE", "create:5");
    let mut core = w.spawn(&[TEST_METHODS, refuse]);
    let hello = w.hello(&mut core, &[]);
    check_fallback(
        &hello["result"]["confinement"],
        &["CreateProcessAsUserW", "Win32 error 5", "served on step 1"],
    );
    let (ok, _) = probe(&mut core, 2, json!({ "op": "read", "path": "NUL" }));
    assert!(ok, "NUL refused: relaunched after all");
    let (ok, errno) = probe(&mut core, 3, json!({ "op": "exec", "path": BIN }));
    assert!(!ok, "an exec worked");
    assert_eq!(errno, Some(NOT_ENOUGH_QUOTA), "the job's refusal");
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
    assert!(core.stderr().contains("serve confined"));
}

/// A walk of the grants' ACLs that stops unfinished (0010's T14, stopped at
/// once by the test hook): the relaunched `serve` exits before it touches
/// stdio, and its broker serves this start on step 1, its `files`
/// `blocked`, naming the walk. The next start finishes the walk and is
/// relaunched.
#[cfg(windows)]
#[test]
fn an_unfinished_walk_serves_on_step_one_and_the_next_start_relaunches() {
    let w = world();
    let mut core = w.spawn(&[("FREEDOM_CORED_TEST_WALK_BUDGET_ZERO", "1")]);
    let hello = w.hello(&mut core, &[]);
    check_fallback(
        &hello["result"]["confinement"],
        &["ACL walk", "unfinished", "served on step 1"],
    );
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
    let mut core = w.spawn(&[]);
    let hello = w.hello(&mut core, &[]);
    check_report(&hello["result"]["confinement"]);
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// C4 on Linux: `fchmod` to an owner-only mode works on a file in the
/// grant; any group, other, setuid, setgid or sticky bit is `EPERM`.
#[cfg(target_os = "linux")]
#[test]
fn only_an_owner_only_mode_is_set() {
    let w = world();
    let file = w.freedom.join("moded");
    std::fs::write(&file, "").unwrap();
    let mut core = w.spawn(&[TEST_METHODS]);
    w.hello(&mut core, &[]);
    let mut id = 1;
    for (mode, allowed) in [
        (0o600, true),
        (0o700, true),
        (0o644, false),
        (0o755, false),
        (0o4700, false),
        (0o2700, false),
        (0o1700, false),
    ] {
        id += 1;
        let (ok, errno) = probe(
            &mut core,
            id,
            json!({ "op": "chmod", "path": file, "mode": mode }),
        );
        assert_eq!(ok, allowed, "{mode:o}");
        if !allowed {
            assert_eq!(errno, Some(1), "{mode:o}: EPERM");
        }
    }
}

/// The gate's and the vault's tightening at start (C4): a lock file and a
/// vault file the umask left wide are `0600` once the confined `serve` has
/// answered the hello, the vault's tightened on the snapshot thread, after
/// `confine`.
#[cfg(unix)]
#[test]
fn the_gate_and_the_vault_are_tightened_confined() {
    use std::os::unix::fs::PermissionsExt;
    let w = world();
    std::fs::create_dir_all(&w.identity).unwrap();
    let vault = w.identity.join("identity-vault.json");
    std::fs::write(&vault, "{}").unwrap();
    std::fs::set_permissions(&vault, std::fs::Permissions::from_mode(0o644)).unwrap();
    let canonical = std::fs::canonicalize(&w.identity).unwrap();
    let digest = sha2::Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    let name: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let lock = w.locks.join(format!("{name}.lock"));
    std::fs::write(&lock, "").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut core = w.spawn(&[]);
    w.hello(&mut core, &[]);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&vault), 0o600);
    assert_eq!(mode(&lock), 0o600);
}

fn b64(text: &str) -> String {
    STANDARD.encode(text)
}

/// `nodes.write_identity` for Bee and Radicle, into the node roots `serve`
/// made before `confine` (C2), all confined: the Radicle switch, which
/// removes the key files an older core left, and a wipe. Each Radicle write
/// locks the home's gate file through the handle opened before `confine`
/// (C3), while the lock directory is refused by its path (the probes
/// above), on Windows under the restricted token too.
#[test]
fn node_writes_and_a_wipe_work_confined() {
    let w = world();
    // No key store on any OS: the Bee write keeps its line (PRF-7's C3).
    let mut core = w.spawn(&[("FREEDOM_CORED_TEST_KEYSTORE_BACKEND", "none")]);
    w.hello(&mut core, &[]);
    // C2: both made, empty, before the hello's answer.
    assert!(w.bee.is_dir() && w.radicle.is_dir());
    let imported = core.call(
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    let bee = core.call(
        3,
        "nodes.write_identity",
        json!({ "op_id": "op-bee", "node": "bee", "data_dir": w.bee, "api_port": 1733, "p2p_port": 1734 }),
    );
    assert_eq!(bee["result"]["status"], "installed", "{bee}");
    assert!(w.bee.join("keys/swarm.key").is_file());
    assert!(w.bee.join("config.yaml").is_file());
    radicle_key_files(&w.radicle);
    let radicle = core.call(
        4,
        "nodes.write_identity",
        json!({ "op_id": "op-rad", "node": "radicle", "home": w.radicle,
            "alias": "FreedomBrowser", "custody": "sealed" }),
    );
    assert_eq!(radicle["result"]["status"], "installed", "{radicle}");
    assert!(!w.radicle.join("keys/radicle").exists());
    assert!(!w.radicle.join("keys/radicle.pub").exists());
    assert_eq!(
        std::fs::read(w.radicle.join("node/dirty")).unwrap(),
        format!(r#"{{"node_ids":["{ABANDON_RADICLE_NID}"]}}"#).as_bytes()
    );
    for dir in ["node", "cobs", "storage/rid"] {
        std::fs::create_dir_all(w.radicle.join(dir)).unwrap();
    }
    std::fs::write(w.radicle.join("node/node.db"), "db").unwrap();
    let wiped = core.call(
        5,
        "nodes.write_identity",
        json!({
            "op_id": "op-wipe", "node": "radicle", "home": w.radicle,
            "alias": "FreedomBrowser", "custody": "sealed", "wipe": true,
        }),
    );
    assert_eq!(wiped["result"]["status"], "installed", "{wiped}");
    for dir in ["node", "cobs", "storage"] {
        assert!(!w.radicle.join(dir).exists(), "{dir} survived the wipe");
    }
    assert!(!w.radicle.join("keys/radicle").exists());
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// Design 0013, 5.4c (PRF-7g), confined (0017, C2): a Bee write keeps its
/// password in the profile's secrets file, the hand-off is made in
/// `run/ant-handoff/` under the Freedom root, which `serve` makes, another
/// run's file is swept, and `done` removes the file, all from inside the
/// confined `serve`. The test plays main's key-store executor.
#[test]
fn bees_hand_off_works_confined() {
    let w = world();
    let mut core = w.spawn(&[("FREEDOM_CORED_TEST_KEYSTORE_BACKEND", "secret-service")]);
    let hello = w.hello(&mut core, &[]);
    check_report(&hello["result"]["confinement"]);
    let mut keychain = Keychain::default();
    let mut call = |core: &mut Core, id: u64, method: &str, params: Value| {
        core.call_keychain(&mut keychain, id, "shell", method, params)
            .unwrap_or_else(|| panic!("the core exited during {method}"))
    };
    let imported = call(
        &mut core,
        2,
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    let written = call(
        &mut core,
        3,
        "nodes.write_identity",
        json!({ "op_id": "op-bee", "node": "bee", "data_dir": w.bee, "api_port": 1733,
            "p2p_port": 1734, "run": "run-aaaaaaaa" }),
    );
    assert_eq!(written["result"]["status"], "installed", "{written}");
    let config = std::fs::read_to_string(w.bee.join("config.yaml")).unwrap();
    assert!(!config.contains("password"), "{config}");
    assert!(w.identity.join("secrets.json").is_file());

    let dir = w.freedom.join("run").join("ant-handoff");
    std::fs::create_dir_all(&dir).unwrap();
    let stray = dir.join(format!("bee-run-bbbbbbbb-{}", "0".repeat(32)));
    std::fs::write(&stray, "another run's").unwrap();
    // Older than a hand-off's 70 s, with no antd's lock: stale (0013).
    std::fs::File::options()
        .write(true)
        .open(&stray)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(120))
        .unwrap();
    let reply = call(
        &mut core,
        4,
        "nodes.bee_handoff",
        json!({ "data_dir": w.bee, "run": "run-aaaaaaaa" }),
    );
    let path = PathBuf::from(
        reply["result"]["handoff"]
            .as_str()
            .unwrap_or_else(|| panic!("{reply}")),
    );
    assert_eq!(path.parent(), Some(dir.as_path()));
    // Made here with the default mode, both narrowed (owner-only, C4).
    #[cfg(unix)]
    for made in [w.freedom.join("run"), dir.clone()] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&made).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{}", made.display());
    }
    let password = std::fs::read_to_string(&path).unwrap();
    let keystore = std::fs::read_to_string(w.bee.join("keys/swarm.key")).unwrap();
    assert!(fc_keys::keystore::decrypt(&keystore, &password).is_ok());
    assert!(!stray.exists());
    let done = call(
        &mut core,
        5,
        "nodes.bee_handoff_done",
        json!({ "handoff": path }),
    );
    assert_eq!(done["result"], json!({}), "{done}");
    assert!(!path.exists());
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// Design 0013, "#946's seal, read by the core" (PRF-7h), confined (0017,
/// C2): an adoption reads `config.yaml`'s line and `keys/swarm.key` in the
/// Bee root and writes the profile's secrets file, and one from a seal does
/// the same for the next keystore, all from inside the confined `serve`;
/// each hand-off then serves the adopted password. The test plays main's
/// key-store executor, and places the vectors' keystores (PRF-7f) as a
/// node from before PRF-7 has them.
#[test]
fn bees_adoption_works_confined() {
    let vectors: Value = serde_json::from_slice(
        &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/bee-seal.json"))
            .unwrap(),
    )
    .unwrap();
    let keystore = |id: &str| {
        let k = vectors["keystores"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["id"] == id)
            .unwrap()
            .clone();
        (
            k["text"].as_str().unwrap().to_owned(),
            k["sha256"].as_str().unwrap().to_owned(),
            k["password"].as_str().unwrap().to_owned(),
        )
    };
    let w = world();
    let mut core = w.spawn(&[("FREEDOM_CORED_TEST_KEYSTORE_BACKEND", "secret-service")]);
    let hello = w.hello(&mut core, &[]);
    check_report(&hello["result"]["confinement"]);
    let mut keychain = Keychain::default();
    let mut call = |core: &mut Core, id: u64, method: &str, params: Value| {
        core.call_keychain(&mut keychain, id, "shell", method, params)
            .unwrap_or_else(|| panic!("the core exited during {method}"))
    };
    // A hand-off as requests `id` and `id + 1`: its password, its file done.
    fn handed(
        call: &mut dyn FnMut(&mut Core, u64, &str, Value) -> Value,
        core: &mut Core,
        id: u64,
        bee: &Path,
    ) -> String {
        let reply = call(
            core,
            id,
            "nodes.bee_handoff",
            json!({ "data_dir": bee, "run": "run-aaaaaaaa" }),
        );
        let path = PathBuf::from(
            reply["result"]["handoff"]
                .as_str()
                .unwrap_or_else(|| panic!("{reply}")),
        );
        let password = std::fs::read_to_string(&path).unwrap();
        let done = call(
            core,
            id + 1,
            "nodes.bee_handoff_done",
            json!({ "handoff": path }),
        );
        assert_eq!(done["result"], json!({}), "{done}");
        password
    }
    let (ascii, _, ascii_password) = keystore("ascii");
    std::fs::create_dir_all(w.bee.join("keys")).unwrap();
    std::fs::write(w.bee.join("keys/swarm.key"), &ascii).unwrap();
    std::fs::write(
        w.bee.join("config.yaml"),
        format!("api-addr: 127.0.0.1:1733\npassword: {ascii_password}\n"),
    )
    .unwrap();
    let adopted = call(
        &mut core,
        2,
        "nodes.adopt_bee_password",
        json!({ "data_dir": w.bee, "from_config": true }),
    );
    assert_eq!(adopted["result"], json!({}), "{adopted}");
    assert!(w.identity.join("secrets.json").is_file());
    assert_eq!(handed(&mut call, &mut core, 3, &w.bee), ascii_password);

    let (unicode, digest, unicode_password) = keystore("unicode-nfc");
    std::fs::write(w.bee.join("keys/swarm.key"), &unicode).unwrap();
    let record = json!({ "version": 2, "ciphertext": "djEx", "keystoreSha256": digest });
    let adopted = call(
        &mut core,
        5,
        "nodes.adopt_bee_password",
        json!({ "data_dir": w.bee, "record": record.to_string(),
            "password_b64": b64(&unicode_password) }),
    );
    assert_eq!(adopted["result"], json!({}), "{adopted}");
    assert_eq!(handed(&mut call, &mut core, 6, &w.bee), unicode_password);
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// A committed Bee journal an earlier run left, as a crash after its
/// commit does: staged files and the journal, the targets still old.
fn interrupted_bee_write(identity: &Path, root: &Path, op_id: &str) {
    std::fs::create_dir_all(root.join("keys")).unwrap();
    std::fs::create_dir_all(identity).unwrap();
    let mut files = Vec::new();
    for (target, contents) in [
        (root.join("keys").join("swarm.key"), "new key"),
        (root.join("config.yaml"), "new config"),
    ] {
        std::fs::write(&target, "old").unwrap();
        let staged = PathBuf::from(format!("{}.freedom-new", target.display()));
        std::fs::write(&staged, contents).unwrap();
        let digest: String = sha2::Sha256::digest(contents)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        files.push(json!({ "target": target, "staged": staged, "sha256": digest }));
    }
    let journal = json!({ "op_id": op_id, "node": "bee", "root": root, "files": files });
    std::fs::write(
        identity.join("node-identity-journal.json"),
        journal.to_string(),
    )
    .unwrap();
}

/// C6: a committed journal whose root isn't among the arguments (an
/// override moved since) is planned, granted, and replayed before the
/// hello's answer, by a confined `serve`.
#[test]
fn startup_recovery_reaches_a_root_not_among_the_arguments() {
    let w = world();
    let old = w.base.join("old-bee");
    interrupted_bee_write(&w.identity, &old, "op-old");
    let mut core = w.spawn(&[]);
    let hello = w.hello(&mut core, &[]);
    assert_eq!(hello["result"]["node_recovery"], Value::Null, "{hello}");
    assert_eq!(
        std::fs::read_to_string(old.join("keys/swarm.key")).unwrap(),
        "new key"
    );
    assert_eq!(
        std::fs::read_to_string(old.join("config.yaml")).unwrap(),
        "new config"
    );
    assert!(!w.identity.join("node-identity-journal.json").exists());
    let status = core.call_shell(2, "nodes.op_status", json!({ "op_id": "op-old" }));
    assert_eq!(status["result"]["status"], "installed", "{status}");
}

const RECEIPTS: &str = r#"[{"id":"r1","settledAt":1699000000,"status":"settled","chainId":8453,"amount":"500","origin":"https://x.example","url":"https://x.example/a"}]"#;

/// C5 and C7: the legacy receipts at the profile's root, outside the grant,
/// are copied into the Freedom root before `confine`, whatever the hello's
/// `store_moved` says. Once `payments` is named, the database's first open
/// (made and switched to WAL, confined) imports the copy; at the next
/// start, the original goes.
#[test]
fn the_receipts_are_handed_over_before_confine() {
    let w = world();
    std::fs::write(w.profile.join("x402-receipts.json"), RECEIPTS).unwrap();
    let mut core = w.spawn(&[]);
    w.hello(&mut core, &[]);
    // Copied at the start, with `payments` not named.
    assert_eq!(
        std::fs::read_to_string(w.freedom.join("x402-receipts.json")).unwrap(),
        RECEIPTS
    );
    assert!(w.profile.join("x402-receipts.json").exists());
    assert!(!w.freedom.join("payment-history.sqlite").exists());
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);

    let mut core = w.spawn(&[]);
    w.hello(&mut core, &["payments"]);
    let reply = core.call(2, "payments.get_recent", json!({}));
    let payments = reply["result"]["payments"].as_array().unwrap();
    assert_eq!(payments.len(), 1, "{reply}");
    assert_eq!(payments[0]["metadata"]["legacyId"], "r1");
    let database = w.freedom.join("payment-history.sqlite");
    assert!(database.is_file());
    // The switch to WAL: its file beside the database while it is open.
    assert!(w.freedom.join("payment-history.sqlite-wal").exists());
    assert!(w.freedom.join("x402-receipts.json.migrated").exists());
    assert!(!w.freedom.join("x402-receipts.json").exists());
    // The original stays until the next start sees the copy's `.migrated`.
    assert!(w.profile.join("x402-receipts.json").exists());
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);

    let mut core = w.spawn(&[]);
    w.hello(&mut core, &["payments"]);
    assert!(!w.profile.join("x402-receipts.json").exists());
    let count = core.call(2, "payments.get_count", json!({}));
    assert_eq!(count["result"], json!({ "count": 1 }), "{count}");
}

/// The hook's line from a confined `hold-lock` or `recover`: the report,
/// and whether each path read.
fn confined_reads(stderr: &str) -> (Value, Vec<bool>) {
    let line = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|line| line["msg"] == "test: confined")
        .unwrap_or_else(|| panic!("no confinement: {stderr}"));
    let reads = line["reads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|read| read["ok"].as_bool().unwrap())
        .collect();
    (line["confinement"].clone(), reads)
}

/// `hold-lock` gets the identity directory and its gate alone; `recover`
/// also what C6's plan names, here a committed journal's root outside
/// both, which it replays confined. Each reads its identity directory, and
/// neither the lock directory nor another profile's files.
#[test]
fn hold_lock_and_recover_are_confined() {
    let w = world();
    std::fs::create_dir_all(&w.identity).unwrap();
    let reads = std::env::join_paths([
        w.identity.clone(),
        w.locks.clone(),
        w.other.join("freedom").join("wallet-intents.jsonl"),
        w.profile.join("Cookies"),
    ])
    .unwrap();
    let reads = reads.to_str().unwrap();
    let env = [("FREEDOM_CORED_TEST_CORE_CONFINED", reads)];
    let mut hold = spawn_env("hold-lock", &w.identity, &w.locks, &[], &env);
    assert_eq!(hold.line(), "locked");
    hold.close_stdin();
    assert_eq!(hold.exit_code(Duration::from_secs(5)), 0);
    let stderr = hold.stderr();
    assert!(stderr.contains("hold-lock confined"), "{stderr}");
    let (report, read) = confined_reads(&stderr);
    assert!(read[0], "{stderr}");
    if CONFINES_FILES {
        assert!(report["files"] == "enforced" || report["files"] == "partial");
        assert_eq!(read[1..], [false, false, false], "{stderr}");
    }

    let old = w.base.join("old-bee");
    interrupted_bee_write(&w.identity, &old, "op-old");
    let mut recover = spawn_env("recover", &w.identity, &w.locks, &[], &env);
    assert_eq!(recover.line(), "recovered");
    assert_eq!(recover.exit_code(Duration::from_secs(5)), 0);
    let stderr = recover.stderr();
    assert!(stderr.contains("recover confined"), "{stderr}");
    let (report, read) = confined_reads(&stderr);
    assert!(read[0], "{stderr}");
    if CONFINES_FILES {
        assert!(report["files"] == "enforced" || report["files"] == "partial");
        assert_eq!(read[1..], [false, false, false], "{stderr}");
    }
    assert_eq!(
        std::fs::read_to_string(old.join("keys/swarm.key")).unwrap(),
        "new key"
    );
}
