//! Confinement through the binary (design 0014, "Confinement"; COL-4):
//! once confined, the process can't open a socket or reach a file outside
//! its grant, from the main thread or the verifier thread, and a private or
//! checkpoint process is granted no file at all. Each is checked where
//! `hello` reports the property enforced (Linux with Landlock and seccomp,
//! macOS), and the file probes on Windows under the restricted token;
//! elsewhere the report itself is checked. Each process's `hello` reports
//! 0010's memory cap, and every report is one freedom-browser's main keeps
//! whole ([`main_keeps`]).
//!
//! **Windows** (design 0010's 2026-12-03 amendment; WSB-5): each of the
//! three processes runs relaunched under the restricted token with S0, the
//! persistent one with its chain's directory as its grant. Its `hello`
//! carries the step-2 report ([`step2`]), which this suite prints with the
//! walk's counts for the release's records (RELEASING.md, freedom-colibrid's
//! step 5). The canary and a write outside the grant are refused from both
//! threads, a write inside it works, the grant's entry is lasting (a second
//! start writes none), and the null device, which S1 opens and S0 doesn't,
//! is refused.

// Test code: a failed setup ends the test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use common::{BIN, Colibrid, Dirs, RESTRICTED_TOKEN};
use serde_json::{Value, json};

/// The probes' log lines: (message, thread) → whether the probe could.
fn probes(stderr: &str) -> Vec<(String, String, bool)> {
    stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["msg"].as_str().is_some_and(|m| m.starts_with("test ")))
        .map(|line| {
            (
                line["msg"].as_str().unwrap().to_owned(),
                line["thread"].as_str().unwrap().to_owned(),
                line["ok"].as_bool().unwrap(),
            )
        })
        .collect()
}

/// Spawns `args` with the probes set, runs one request so the verifier
/// thread starts, and returns `hello` and the probes. `start` names the
/// process in the report's record.
fn probed(
    start: &str,
    args: &[&str],
    canary: &Path,
    write: &Path,
) -> (Value, Vec<(String, String, bool)>) {
    let mut command = Command::new(BIN);
    command
        .args(args)
        .env("FREEDOM_COLIBRID_TEST_CANARY", canary)
        .env("FREEDOM_COLIBRID_TEST_WRITE", write)
        .env("FREEDOM_COLIBRID_TEST_SOCKET", "1");
    let mut colibrid = Colibrid::spawn(command);
    let hello = colibrid.hello();
    record(start, &hello["confinement"]);
    colibrid.request("colibri.stats", json!({}));
    let _ = colibrid.recv(Duration::from_secs(10));
    colibrid.close_stdin();
    assert!(colibrid.exit_code(Duration::from_secs(20)).is_some());
    std::thread::sleep(Duration::from_millis(200));
    (hello, probes(&colibrid.stderr()))
}

fn check(hello: &Value, probes: &[(String, String, bool)], write_allowed: bool) {
    let confinement = &hello["confinement"];
    assert!(confinement.is_object(), "{hello}");
    if let Err(why) = main_keeps(confinement) {
        panic!("main would drop this report ({why}): {confinement}");
    }
    if cfg!(windows) {
        step2(confinement);
    }
    for thread in ["main", "verifier"] {
        for probe in ["test canary", "test write", "test socket"] {
            let ok = probe_result(probes, probe, thread);
            // Under the restricted token `files` is `partial`: its gaps
            // are what grants Users, a volume without ACLs, and attributes
            // inside the grant. The canary (the user's alone) and a file
            // outside the grant are none of those, so both are refused.
            let enforced = match probe {
                "test socket" => confinement["network"] == "enforced",
                _ => {
                    confinement["files"] == "enforced"
                        || confinement["mechanism"] == RESTRICTED_TOKEN
                }
            };
            if enforced {
                let expected = probe == "test write" && write_allowed;
                assert_eq!(ok, expected, "{probe} from {thread}: {confinement}");
            }
        }
    }
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        assert_eq!(confinement["network"], "enforced", "{confinement}");
    }
    // Files are enforced on macOS, and on Linux wherever the kernel has
    // Landlock (the CI runners' have): then the file probes above ran.
    if files_enforceable() {
        assert_eq!(confinement["files"], "enforced", "{confinement}");
    }
    // 0010's memory cap, each process's (0014, "Budgets"): 2 GiB as read
    // back on Linux and Windows, and null on macOS, which has none, with why.
    if cfg!(any(target_os = "linux", windows)) {
        assert_eq!(
            confinement["memory_cap"], 2_147_483_648_u64,
            "{confinement}"
        );
        assert!(
            confinement["reasons"].get("memory_cap").is_none(),
            "{confinement}"
        );
    }
    if cfg!(target_os = "macos") {
        assert_eq!(
            confinement.get("memory_cap"),
            Some(&Value::Null),
            "{confinement}"
        );
        assert!(
            confinement["reasons"]["memory_cap"]
                .as_str()
                .is_some_and(|why| why.starts_with("unsupported")),
            "{confinement}"
        );
    }
}

/// Whether `probe` succeeded on `thread`.
fn probe_result(probes: &[(String, String, bool)], probe: &str, thread: &str) -> bool {
    probes
        .iter()
        .find(|(m, t, _)| m == probe && t == thread)
        .map(|(_, _, ok)| *ok)
        .unwrap_or_else(|| panic!("no {probe} from {thread}: {probes:?}"))
}

/// The step-2 report on Windows (design 0010's 2026-12-03 amendment, T11),
/// as RELEASING.md's step 5a asks a release to record it: the restricted
/// token with its job; `files` `partial` with the gaps `acl_grants` and
/// `attributes`; `exec` `partial` with `parent_process`; `ipc`
/// `unavailable` with its reason; `network` and `mitigations` as step 1's
/// for an offline process; and the walk finished, nothing refused. A
/// fallback to step 1 (`files` `blocked` or `unavailable`) fails here.
fn step2(confinement: &Value) {
    assert_eq!(confinement["mechanism"], RESTRICTED_TOKEN, "{confinement}");
    assert_eq!(confinement["files"], "partial", "{confinement}");
    assert_eq!(
        confinement["gaps"],
        json!(["acl_grants", "attributes", "parent_process"]),
        "{confinement}"
    );
    assert!(
        confinement["reasons"].get("files").is_none(),
        "{confinement}"
    );
    assert_eq!(confinement["exec"], "partial", "{confinement}");
    assert_eq!(confinement["ipc"], "unavailable", "{confinement}");
    assert!(
        confinement["reasons"]["ipc"]
            .as_str()
            .is_some_and(|why| why.starts_with("the restricted token")),
        "{confinement}"
    );
    assert_eq!(confinement["network"], "unavailable", "{confinement}");
    assert!(
        confinement["reasons"]["network"].is_string(),
        "{confinement}"
    );
    assert_eq!(
        confinement["mitigations"],
        json!({ "dynamic_code": "set", "image_load": "set", "extension_points": "set" }),
        "{confinement}"
    );
    let walk = &confinement["walk"];
    assert_eq!(walk["finished"], true, "{confinement}");
    assert_eq!(walk["refused"], 0, "{confinement}");
    assert_eq!(walk["without_acls"], 0, "{confinement}");
    assert!(walk.get("stopped").is_none(), "{confinement}");
}

/// The entries the walk wrote and those it found done, from a step-2
/// report.
fn walked(confinement: &Value) -> (u64, u64) {
    let walk = &confinement["walk"];
    (
        walk["changed"].as_u64().unwrap(),
        walk["skipped"].as_u64().unwrap(),
    )
}

/// Whether freedom-browser's main keeps `confinement` whole: its
/// `validConfinement` (`src/main/core/service-client.js` on
/// `integration/rust-core` at 43bb70a2, lines 659–711), which returns null
/// for a report it refuses, so the nodes panel would show none. Its rules:
/// a mechanism `^[a-z0-9+-]{1,64}$`; each of `files`, `exec`, `ipc` and
/// `network` one of the five statuses; at most 16 gaps, each
/// `^[a-z_]{1,32}$`; the reasons an object, whose properties' and
/// `resolution`'s and `memory_cap`'s entries are strings; `resolution` null
/// or one of four; `memory_cap` null or a non-negative safe integer. Keys it
/// doesn't know (`mitigations`, `walk`) it leaves out of its copy.
fn main_keeps(confinement: &Value) -> Result<(), String> {
    const STATUSES: [&str; 5] = ["enforced", "partial", "unavailable", "blocked", "none"];
    const RESOLUTIONS: [&str; 4] = ["system", "files_only", "resolv_conf", "fallback"];
    let object = confinement.as_object().ok_or("not an object")?;
    let mechanism = object
        .get("mechanism")
        .and_then(Value::as_str)
        .ok_or("no mechanism")?;
    let mechanism_ok = (1..=64).contains(&mechanism.len())
        && mechanism
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'+' || b == b'-');
    if !mechanism_ok {
        return Err(format!("mechanism {mechanism:?}"));
    }
    for property in ["files", "exec", "ipc", "network"] {
        let status = object.get(property).and_then(Value::as_str);
        if !status.is_some_and(|status| STATUSES.contains(&status)) {
            return Err(format!("{property}: {status:?}"));
        }
    }
    if let Some(gaps) = object.get("gaps") {
        let gaps = gaps.as_array().ok_or("gaps isn't an array")?;
        let gap_ok = |gap: &Value| {
            gap.as_str().is_some_and(|gap| {
                (1..=32).contains(&gap.len())
                    && gap.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
        };
        if gaps.len() > 16 || !gaps.iter().all(gap_ok) {
            return Err(format!("gaps {gaps:?}"));
        }
    }
    if let Some(reasons) = object.get("reasons") {
        let reasons = reasons.as_object().ok_or("reasons isn't an object")?;
        for name in [
            "files",
            "exec",
            "ipc",
            "network",
            "resolution",
            "memory_cap",
        ] {
            if reasons.get(name).is_some_and(|reason| !reason.is_string()) {
                return Err(format!("reason {name}"));
            }
        }
    }
    if let Some(resolution) = object.get("resolution")
        && !resolution.is_null()
        && !resolution
            .as_str()
            .is_some_and(|resolution| RESOLUTIONS.contains(&resolution))
    {
        return Err(format!("resolution {resolution}"));
    }
    if let Some(cap) = object.get("memory_cap")
        && !cap.is_null()
        // `Number.isSafeInteger`: at most 2^53 - 1.
        && !cap.as_u64().is_some_and(|cap| cap < (1 << 53))
    {
        return Err(format!("memory_cap {cap}"));
    }
    Ok(())
}

/// Prints `start`'s report to the job's log, past the harness's capture,
/// and on CI into the job's summary: the step-2 report a release records
/// (RELEASING.md, freedom-colibrid's step 5).
fn record(start: &str, confinement: &Value) {
    let line = format!("colibrid confinement {start}: REPORT {confinement}");
    let _ = writeln!(std::io::stderr(), "{line}");
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        let appended = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .and_then(|mut file| writeln!(file, "`{line}`\n"));
        if let Err(error) = appended {
            let _ = writeln!(
                std::io::stderr(),
                "colibrid confinement: the job summary wasn't written: {error}"
            );
        }
    }
}

/// Whether this host can enforce file confinement: macOS always, Linux with
/// Landlock among its security modules.
fn files_enforceable() -> bool {
    if cfg!(target_os = "macos") {
        return true;
    }
    if cfg!(target_os = "linux") {
        return std::fs::read_to_string("/sys/kernel/security/lsm")
            .is_ok_and(|lsm| lsm.split(',').any(|m| m.trim() == "landlock"));
    }
    false
}

/// `serve` for chain 1, persistent on `dirs`.
fn persistent(dirs: &Dirs) -> Vec<String> {
    [
        "serve",
        "--chain",
        "1",
        "--data-dir",
        dirs.data().to_str().unwrap(),
        "--lock-dir",
        dirs.lock().to_str().unwrap(),
    ]
    .map(str::to_owned)
    .to_vec()
}

fn strs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

#[test]
fn a_persistent_process_reaches_its_directory_alone() {
    let dirs = Dirs::new("confined");
    let outside = Dirs::new("outside");
    let canary = outside.root.join("canary");
    std::fs::write(&canary, b"secret").unwrap();
    let args = persistent(&dirs);
    let (hello, probes) = probed(
        "persistent",
        &strs(&args),
        &canary,
        &outside.root.join("written"),
    );
    check(&hello, &probes, false);
    if cfg!(windows) {
        // The first start gave the chain's directory G's entry.
        let (changed, _) = walked(&hello["confinement"]);
        assert!(changed >= 1, "{hello}");
    }
    // Inside its grant it writes: the probe's file in the chain's
    // directory.
    let (hello, probes) = probed(
        "persistent, second start",
        &strs(&args),
        &canary,
        &dirs.data().join("written"),
    );
    check(&hello, &probes, true);
    if cfg!(windows) {
        // The entry lasts, and G is the same at each start (derived from
        // the gate's namespace and the directory as main passed it): the
        // second walk finds it done and writes nothing.
        let (changed, skipped) = walked(&hello["confinement"]);
        assert_eq!(changed, 0, "{hello}");
        assert!(skipped >= 1, "{hello}");
    }
}

#[test]
fn private_and_checkpoint_processes_are_granted_no_file() {
    let outside = Dirs::new("private");
    let canary = outside.root.join("canary");
    std::fs::write(&canary, b"secret").unwrap();
    for (start, args) in [
        ("private", &["serve", "--chain", "1"][..]),
        ("checkpoint", &["checkpoint", "--chain", "1"]),
    ] {
        let (hello, probes) = probed(start, args, &canary, &outside.data().join("written"));
        check(&hello, &probes, false);
        if cfg!(windows) {
            // No grant, so nothing to walk: a random G names its own
            // objects alone.
            assert_eq!(walked(&hello["confinement"]), (0, 0), "{hello}");
        }
    }
}

/// Each process takes S0, the set of an offline process (the amendment's
/// verdict), not S1: the null device, which S1 opens and S0 can't (the
/// amendment's "For WSB-4"), is refused from both threads. So nothing
/// colibrid runs may open `NUL`, and the tests that start it give it pipes.
#[cfg(windows)]
#[test]
fn each_process_takes_s0_which_can_t_open_the_null_device() {
    let dirs = Dirs::new("s0");
    let args = persistent(&dirs);
    for (start, args) in [
        ("persistent, S0", strs(&args)),
        ("private, S0", vec!["serve", "--chain", "1"]),
        ("checkpoint, S0", vec!["checkpoint", "--chain", "1"]),
    ] {
        let (hello, probes) = probed(start, &args, Path::new("NUL"), &dirs.root.join("written"));
        step2(&hello["confinement"]);
        for thread in ["main", "verifier"] {
            assert!(
                !probe_result(&probes, "test canary", thread),
                "{start}: NUL opened from {thread}: {probes:?}"
            );
            assert!(
                !probe_result(&probes, "test write", thread),
                "{start}: written outside its grant from {thread}: {probes:?}"
            );
        }
    }
}
