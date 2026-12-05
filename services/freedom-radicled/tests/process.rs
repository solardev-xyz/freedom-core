//! The process through the real binary (design 0008, "Spawn and lock",
//! "Start, stop and reconciliation" and "Keys"): the gate and `hold-lock`,
//! the environment, the handshake, `rad.identity`, and the order the
//! process starts in.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use serde_json::{Value, json};

#[test]
fn hello_names_this_starts_recipient_and_the_libradicle_it_links() {
    let dirs = Dirs::new();
    let mut a = Radicled::serve(&dirs, &[]);
    let hello = a.hello();
    let result = &hello["result"];
    assert_eq!(result["protocol"], 1);
    assert_eq!(result["service_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        result["libradicle"],
        json!({ "version": "0.8.0", "git_commit": "0b4aedcf751cb0dce8d61b3c34c059fd572c10a4" })
    );
    let recipient = STANDARD
        .decode(result["recipient"].as_str().unwrap())
        .unwrap();
    assert_eq!(recipient.len(), 32);
    // The policy as passed, and what confinement it got (design 0010).
    assert_eq!(result["network"], json!({ "mode": "direct" }));
    let confinement = &result["confinement"];
    #[cfg(target_os = "linux")]
    if let Ok(abi) = fc_sys::linux::landlock_abi() {
        let abi = abi.min(9);
        // The ABI the kernel offers: no silent downgrade.
        assert_eq!(
            confinement["mechanism"],
            format!("landlock-{abi}+seccomp"),
            "{confinement}"
        );
        // `refer` needs ABI 2; below it files are unavailable.
        let files = if abi >= 2 { "enforced" } else { "unavailable" };
        assert_eq!(confinement["files"], files, "{confinement}");
        assert_eq!(confinement["exec"], "enforced", "{confinement}");
    }
    // Windows: relaunched under the restricted token (design 0010's
    // 2026-12-03 amendment), on top of step 1's job and mitigations.
    if cfg!(windows) {
        assert_relaunched(confinement, "none");
        record("rad.hello's report on Windows", confinement);
    }
    assert!(confinement.is_object(), "{confinement}");
    assert_memory_capped(confinement);
    a.close_stdin();
    assert_eq!(a.exit_code(EXIT_TIMEOUT), Some(0));
    // A new start, a new key.
    let mut b = Radicled::serve(&dirs, &[]);
    assert_ne!(
        b.hello()["result"]["recipient"],
        hello["result"]["recipient"]
    );
}

/// `confinement`, a Windows report, is the restricted token's (design
/// 0010's 2026-12-03 amendment, T11): `serve` relaunched itself under it
/// (src/main.rs, `relaunch`), and its job and mitigations are step 1's, read
/// back. `files` is `partial`, with the gaps whatever grants Users or
/// Everyone leaves (`acl_grants`) and attributes inside the grants
/// (`attributes`), never `blocked` or `unavailable`, which a relaunch that
/// fell back to step 1 reports; `network` is step 1's (`network`); and the
/// walk of the two grants' ACLs finished, refusing nothing. What main's
/// `validConfinement` keeps of it passes (its mechanism and gaps match its
/// patterns; it ignores `walk`).
fn assert_relaunched(confinement: &Value, network: &str) {
    assert_eq!(
        confinement["mechanism"], "restricted-token+job",
        "{confinement}"
    );
    assert_eq!(confinement["files"], "partial", "{confinement}");
    assert_eq!(confinement["exec"], "partial", "{confinement}");
    assert_eq!(confinement["ipc"], "unavailable", "{confinement}");
    assert_eq!(confinement["network"], network, "{confinement}");
    assert_eq!(
        confinement["gaps"],
        json!(["acl_grants", "attributes", "parent_process"]),
        "{confinement}"
    );
    let reasons = confinement["reasons"].as_object().unwrap();
    assert!(reasons.get("files").is_none(), "{confinement}");
    assert!(
        reasons["ipc"]
            .as_str()
            .is_some_and(|why| why.contains("restricted token")),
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
    assert_memory_capped(confinement);
}

/// Writes `what`, a report, to the job's log, past the test harness's
/// capture, and with `$GITHUB_STEP_SUMMARY` set to the job's summary: the
/// release records the step-2 report from its commit's Windows CI
/// (RELEASING.md, 5a).
fn record(what: &str, report: &Value) {
    use std::io::Write as _;
    let line = format!("freedom-radicled | {what}: {report}\n");
    let _ = std::io::stderr().write_all(line.as_bytes());
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        let _ = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .and_then(|mut file| file.write_all(format!("{what}: `{report}`\n\n").as_bytes()));
    }
}

/// The sealed key, end to end: sealed to this start's recipient, opened
/// once, and the node's identity is the key's. Nothing is written under the
/// home's `keys/`, and no log line carries the key.
#[test]
fn a_sealed_key_gives_the_nodes_identity() {
    let dirs = Dirs::new();
    let mut radicled = Radicled::serve(&dirs, &[]);
    let hello = radicled.hello();
    let params = sealed_to(&hello, &SEED);
    let identity = radicled.call("rad.identity", params.clone());
    assert_eq!(
        identity["result"],
        json!({ "did": format!("did:key:{NID}"), "nid": NID, "ephemeral": false }),
        "{identity}"
    );
    // A second rad.identity: invalid_argument, and the process ends.
    let again = radicled.call("rad.identity", json!({ "ephemeral": true }));
    assert_eq!(again["error"]["code"], "invalid_argument", "{again}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    let log = radicled.stderr();
    let seed_hex: String = SEED.iter().map(|b| format!("{b:02x}")).collect();
    for secret in [
        seed_hex.as_str(),
        params["sealed"]["ciphertext"].as_str().unwrap(),
        params["sealed"]["enc"].as_str().unwrap(),
    ] {
        assert!(!log.contains(secret), "the log carries {secret}");
    }
    assert!(!dirs.home.join("keys").exists());
}

#[test]
fn a_profile_without_a_vault_gets_a_throwaway_key_each_start() {
    let dirs = Dirs::new();
    let mut nids = Vec::new();
    for _ in 0..2 {
        let mut radicled = Radicled::serve(&dirs, &[]);
        radicled.hello();
        let identity = radicled.call("rad.identity", json!({ "ephemeral": true }));
        assert_eq!(identity["result"]["ephemeral"], true, "{identity}");
        nids.push(identity["result"]["nid"].as_str().unwrap().to_owned());
        radicled.close_stdin();
        assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    }
    assert_ne!(nids[0], nids[1]);
    assert!(!dirs.home.join("keys").exists());
}

/// Every failed start step answers, then the process ends: exit 0, since
/// main read the error.
#[test]
fn a_failed_identity_answers_then_the_process_ends() {
    // A ciphertext sealed to another start's key.
    let dirs = Dirs::new();
    let mut earlier = Radicled::serve(&dirs, &[]);
    let earlier_hello = earlier.hello();
    earlier.close_stdin();
    assert_eq!(earlier.exit_code(EXIT_TIMEOUT), Some(0));
    let mut radicled = Radicled::serve(&dirs, &[]);
    radicled.hello();
    let reply = radicled.call("rad.identity", sealed_to(&earlier_hello, &SEED));
    assert_eq!(reply["error"]["code"], "bad_sealed_key", "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));

    // Neither form.
    let mut radicled = Radicled::serve(&dirs, &[]);
    radicled.hello();
    let reply = radicled.call("rad.identity", json!({ "ephemeral": false }));
    assert_eq!(reply["error"]["code"], "invalid_argument", "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

/// A key file left by an earlier build refuses the start before anything
/// opens: main runs the switch, then starts again.
#[test]
fn a_key_file_refuses_the_start() {
    let dirs = Dirs::new();
    std::fs::create_dir_all(dirs.home.join("keys")).unwrap();
    std::fs::write(dirs.home.join("keys").join("radicle"), b"an old key file").unwrap();
    for params in [None, Some(json!({ "ephemeral": true }))] {
        let mut radicled = Radicled::serve(&dirs, &[]);
        let hello = radicled.hello();
        let params = params.unwrap_or_else(|| sealed_to(&hello, &SEED));
        let reply = radicled.call("rad.identity", params);
        assert_eq!(reply["error"]["code"], "key_file_present", "{reply}");
        assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    }
}

/// Before `rad.identity`, the steps that need the identity end the process;
/// `rad.stats` is answered (tests/stats.rs); every other method 0008 lists
/// is `stopped` (no node runs), and a method 0008 doesn't list is
/// `unknown_method`. `rad.start` itself is tests/start.rs's.
#[test]
fn methods_before_running() {
    let dirs = Dirs::new();
    let mut radicled = Radicled::serve(&dirs, &[]);
    radicled.hello();
    let reply = radicled.call("rad.stats", json!({}));
    assert_eq!(reply["result"]["node"], "waiting", "{reply}");
    for method in [
        "rad.read",
        "rad.blob",
        "rad.quarantine_list",
        "rad.remove_repo",
        "rad.connect_seeds",
        "rad.clone",
        "rad.unseed",
        "rad.write",
        "rad.import_repo",
    ] {
        let reply = radicled.call(method, json!({}));
        assert_eq!(reply["error"]["code"], "stopped", "{method}: {reply}");
    }
    let reply = radicled.call("rad.other", json!({}));
    assert_eq!(reply["error"]["code"], "unknown_method", "{reply}");
    let reply = radicled.call("rad.start", json!({ "alias": "x" }));
    assert_eq!(reply["error"]["code"], "no_identity", "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));

    let mut radicled = Radicled::serve(&dirs, &[]);
    radicled.hello();
    let reply = radicled.call("rad.reconcile", json!({}));
    assert_eq!(reply["error"]["code"], "no_identity", "{reply}");
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));

    // With the identity, the home reconciles, and the methods are still
    // `stopped`.
    let mut radicled = Radicled::serve(&dirs, &[]);
    radicled.hello();
    radicled.call("rad.identity", json!({ "ephemeral": true }));
    let reply = radicled.call("rad.reconcile", json!({}));
    assert_eq!(reply["result"]["was_dirty"], false, "{reply}");
    let reply = radicled.call("rad.read", json!({}));
    assert_eq!(reply["error"]["code"], "stopped", "{reply}");
}

/// No `rad.identity` within its deadline after `rad.hello`'s reply: the
/// process ends, as for a missed handshake (76). One that came in time
/// disarms it.
#[test]
fn rad_identity_has_a_deadline() {
    let dirs = Dirs::new();
    let short = [("FREEDOM_RADICLED_TEST_IDENTITY_DEADLINE_MS", "300")];
    let mut late = Radicled::serve(&dirs, &short);
    late.hello();
    assert_eq!(late.exit_code(EXIT_TIMEOUT), Some(76));
    assert!(late.stderr().contains("identity_deadline"));

    // `rad.identity` must come in time, from `rad.hello`'s reply: no
    // signal can stand in for that, so this deadline has headroom. A
    // Windows runner has stalled every process for 5.9 s (issue #311);
    // the 300 ms the first process has left no room for it.
    let mut in_time = Radicled::serve(
        &dirs,
        &[("FREEDOM_RADICLED_TEST_IDENTITY_DEADLINE_MS", "8000")],
    );
    in_time.hello();
    in_time.call("rad.identity", json!({ "ephemeral": true }));
    std::thread::sleep(Duration::from_millis(8_500));
    assert_eq!(
        in_time.exit_code(Duration::ZERO),
        None,
        "it outlived the deadline"
    );
    in_time.close_stdin();
    assert_eq!(in_time.exit_code(EXIT_TIMEOUT), Some(0));
}

/// The gate: `hold-lock` holds it, and while it does, `serve` and another
/// `hold-lock` give up after 0001's 5 s with 75. A running service holds it
/// too.
#[test]
fn the_gate_keeps_one_owner_per_home() {
    let dirs = Dirs::new();
    let mut hold = HoldLock::spawn(&dirs);
    assert_eq!(hold.line(), "locked");
    let mut serve = Radicled::serve(&dirs, &[]);
    let mut second = HoldLock::spawn(&dirs);
    assert_eq!(serve.exit_code(EXIT_TIMEOUT), Some(75));
    assert_eq!(second.exit_code(EXIT_TIMEOUT), Some(75));
    hold.release();
    assert_eq!(hold.exit_code(EXIT_TIMEOUT), Some(0));

    let mut serve = Radicled::serve(&dirs, &[]);
    serve.hello();
    let mut other = Radicled::serve(&dirs, &[]);
    let mut hold = HoldLock::spawn(&dirs);
    assert_eq!(other.exit_code(EXIT_TIMEOUT), Some(75));
    assert_eq!(hold.exit_code(EXIT_TIMEOUT), Some(75));
    serve.close_stdin();
    assert_eq!(serve.exit_code(EXIT_TIMEOUT), Some(0));
    // The lock file is keyed by the canonical home.
    let names: Vec<String> = std::fs::read_dir(&dirs.locks)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    assert!(names[0].starts_with("radicle-") && names[0].ends_with(".lock"));
}

/// What heartwood, libgit2 or systemd would read refuses the start (64),
/// as does a missing `HOME`; nothing is opened, the gate included.
#[test]
fn an_environment_main_should_have_cleared_refuses_the_start() {
    let dirs = Dirs::new();
    for (name, value) in [
        ("RAD_SOCKET", "/tmp/x"),
        ("RAD_KEYGEN_SEED", "00"),
        ("GIT_COMMITTER_DATE", "1"),
        ("SSH_AUTH_SOCK", "/tmp/agent"),
        ("LISTEN_FDS", "1"),
        ("XDG_CONFIG_HOME", "/tmp"),
    ] {
        let mut radicled = Radicled::serve(&dirs, &[(name, value)]);
        assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(64), "{name}");
        assert!(
            !radicled.stderr().contains(value),
            "{name}'s value is logged"
        );
    }
    let mut command = std::process::Command::new(BIN);
    command
        .arg("serve")
        .arg("--home")
        .arg(&dirs.home)
        .arg("--lock-dir")
        .arg(&dirs.locks)
        .args(["--network", "direct"])
        .env_clear();
    let mut radicled = Radicled::spawn(command);
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(64));
    assert!(!dirs.locks.exists(), "the gate was touched");
}

/// The confinement point (design 0010's seam) is reached while the process
/// has one thread: after the gate, before logging's writer and the
/// connection's threads.
#[cfg(target_os = "linux")]
#[test]
fn the_confinement_point_is_single_threaded() {
    let dirs = Dirs::new();
    let mut radicled = Radicled::serve(&dirs, &[("FREEDOM_RADICLED_TEST_THREADS", "1")]);
    radicled.hello();
    radicled.close_stdin();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    let log = radicled.stderr();
    let line = log
        .lines()
        .find(|line| line.contains("confinement point"))
        .unwrap_or_else(|| panic!("no confinement point in {log}"));
    let line: Value = serde_json::from_str(line).unwrap();
    assert_eq!(line["threads"], 1, "{line}");
    // stdio and the lock: nothing else crosses confinement.
    let descriptors = line["descriptors"].as_array().unwrap();
    assert!(
        descriptors.len() == 1 && descriptors[0].as_str().unwrap().ends_with(".lock"),
        "{line}"
    );
}

/// libgit2's object cache is off before anything reads (0008, "Pools and
/// budgets"; review of #277, round 2): a tree looked up twice in a
/// repository in memory is two objects, so nothing a walk loads outlives
/// it. The probe sees the cache on in a process that hasn't turned it off
/// (the unit test `reads::tests::the_probe_sees_the_object_cache`).
#[test]
fn libgit2s_object_cache_is_off() {
    let dirs = Dirs::new();
    let mut radicled = Radicled::serve(&dirs, &[("FREEDOM_RADICLED_TEST_OBJECT_CACHE", "1")]);
    radicled.hello();
    radicled.close_stdin();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    let log = radicled.stderr();
    let line = log
        .lines()
        .find(|line| line.contains("libgit2's object cache"))
        .unwrap_or_else(|| panic!("no probe in {log}"));
    let line: Value = serde_json::from_str(line).unwrap();
    assert_eq!(line["on"], false, "{line}");
}

/// Under `socks5`, `rad.hello` reports the policy as passed.
#[test]
fn hello_reports_a_socks5_policy() {
    let dirs = Dirs::new();
    let mut radicled = Radicled::serve_on(&dirs, "socks5:[::1]:9150", &[]);
    let hello = radicled.hello();
    assert_eq!(
        hello["result"]["network"],
        json!({ "mode": "socks5", "ip": "::1", "port": 9150 })
    );
    radicled.close_stdin();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

#[test]
fn stdin_eof_ends_the_process() {
    let dirs = Dirs::new();
    let mut radicled = Radicled::serve(&dirs, &[]);
    radicled.close_stdin();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

#[test]
fn usage_errors_exit_64() {
    let dirs = Dirs::new();
    // Absolute, as main passes them: each case below is refused for its own
    // reason (a relative path is `a_relative_serve_path_exits_64_before_anything_starts`'s).
    let (home, locks) = (dirs.home.to_str().unwrap(), dirs.locks.to_str().unwrap());
    for args in [
        vec!["serve"],
        vec!["serve", "--home"],
        vec!["start"],
        vec!["serve", "--network", "direct"],
        // `--network`: required, and each form it refuses.
        vec!["serve", "--home", home, "--lock-dir", locks],
        vec![
            "serve",
            "--home",
            home,
            "--lock-dir",
            locks,
            "--network",
            "socks5:localhost:9150",
        ],
        vec![
            "serve",
            "--home",
            home,
            "--lock-dir",
            locks,
            "--network",
            "socks5:::1:9150",
        ],
        vec![
            "serve",
            "--home",
            home,
            "--lock-dir",
            locks,
            "--network",
            "socks5:127.0.0.1:0",
        ],
    ] {
        let mut command = std::process::Command::new(BIN);
        command.args(&args);
        environment(&mut command, &dirs, &[]);
        let mut radicled = Radicled::spawn(command);
        assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(64), "{args:?}");
    }
    assert!(!dirs.locks.exists(), "the gate was touched");
}

/// A relative `--home` or `--lock-dir` is a usage error for `serve`, on
/// every OS, before anything starts (src/args.rs): on Windows the relaunched
/// process would parse it again from another current directory. It exits
/// 64 with the usage line, and nothing is made where the path would lead,
/// from the directory it was started in, nor the gate.
#[test]
fn a_relative_serve_path_exits_64_before_anything_starts() {
    let dirs = Dirs::new();
    let started_in = tempfile::tempdir().unwrap();
    let (home, locks) = (dirs.home.to_str().unwrap(), dirs.locks.to_str().unwrap());
    let relative = std::path::Path::new("R").join("1");
    let relative = relative.to_str().unwrap();
    for args in [
        ["--home", relative, "--lock-dir", locks],
        ["--home", home, "--lock-dir", "locks"],
    ] {
        let mut command = std::process::Command::new(BIN);
        command
            .arg("serve")
            .args(args)
            .args(["--network", "direct"])
            .current_dir(started_in.path());
        environment(&mut command, &dirs, &[]);
        let mut radicled = Radicled::spawn(command);
        assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(64), "{args:?}");
        let log = radicled.stderr();
        assert!(log.contains("usage: freedom-radicled serve"), "{log}");
        let made: Vec<_> = std::fs::read_dir(started_in.path()).unwrap().collect();
        assert!(made.is_empty(), "{args:?}: {made:?}");
        assert!(!dirs.home.exists() && !dirs.locks.exists(), "{args:?}");
    }
}

/// On Windows, `serve` runs relaunched under the restricted token (design
/// 0010's 2026-12-03 amendment; src/main.rs, `relaunch`), and with what the
/// verdict gave radicled, S1-L:
/// - each of its two grants, the home and its own `HOME` as main passed
///   them, carries its G's entry and the Low label, and the lock directory,
///   which isn't a grant, neither;
/// - a file of the user's alone, outside both grants, is refused, while one
///   in its own `HOME` reads;
/// - `getaddrinfo` (the DNS Client service) resolves `localhost` as it does
///   for the test, and NAT64 discovery's resolver list (from
///   `GetAdaptersAddresses` and the registry, which S0 would refuse) reads
///   the same as the test's own: what Everyone, S1's, keeps working.
#[cfg(windows)]
#[test]
fn serve_runs_under_the_restricted_token() {
    use std::net::ToSocketAddrs as _;

    use fc_service::confine::acl::GrantSid;
    use fc_sys::sandbox::acl::{self as sacl, Dacl, Inheritance, SecurityDescriptor, Update, info};
    use fc_sys::sandbox::token::Token;

    // The gate's namespace (src/main.rs), in which each grant's G is derived.
    const NAMESPACE: &str = "radicle";

    let dirs = Dirs::new();
    let root = dirs.own_home.parent().unwrap().to_path_buf();
    // The canary: its DACL protected, granting the user's SID alone.
    let canary = root.join("canary");
    std::fs::write(&canary, b"canary").unwrap();
    let user = Token::process()
        .and_then(|token| token.user())
        .and_then(|sid| sid.to_string_sid())
        .unwrap();
    let descriptor = SecurityDescriptor::from_sddl(&format!("D:P(A;;FA;;;{user})")).unwrap();
    let Dacl::Acl(dacl) = descriptor.dacl().unwrap() else {
        panic!("no DACL");
    };
    sacl::set_path(
        &canary,
        &Update {
            dacl: Some((dacl, Inheritance::Protected)),
            ..Update::default()
        },
    )
    .unwrap();
    assert!(std::fs::read(&canary).is_ok(), "the test reads its canary");
    let inside = dirs.own_home.join("inside");
    std::fs::write(&inside, b"inside").unwrap();

    let probed = |read: &std::path::Path| {
        let read = read.to_str().unwrap();
        let mut radicled = Radicled::serve(
            &dirs,
            &[
                ("FREEDOM_RADICLED_TEST_PROBE_READ", read),
                ("FREEDOM_RADICLED_TEST_PROBE_RESOLVE", "1"),
                ("FREEDOM_RADICLED_TEST_PROBE_RESOLVERS", "1"),
            ],
        );
        let hello = radicled.hello();
        assert_relaunched(&hello["result"]["confinement"], "none");
        radicled.close_stdin();
        assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
        radicled.stderr()
    };
    let log = probed(&canary);
    let probe = |log: &str, name: &str| -> Value {
        log.lines()
            .filter(|line| line.contains("test hook: probe"))
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|line| line["probe"] == name)
            .unwrap_or_else(|| panic!("no {name} probe in {log}"))
    };
    assert_eq!(probe(&log, "read")["outcome"], "permission denied", "{log}");

    let mut localhost: Vec<String> = ("localhost", 0)
        .to_socket_addrs()
        .unwrap()
        .map(|addr| addr.ip().to_string())
        .collect();
    localhost.sort();
    localhost.dedup();
    let resolve = probe(&log, "resolve");
    assert_eq!(resolve["outcome"], "ok", "{log}");
    assert_eq!(resolve["addrs"], json!(localhost), "{log}");
    let resolvers: Vec<String> = fc_nat64::resolvers::learned("freedom-radicled")
        .iter()
        .map(|learned| format!("{learned:?}"))
        .collect();
    assert_eq!(
        probe(&log, "resolvers")["resolvers"],
        json!(resolvers),
        "{log}"
    );
    record(
        "the restricted token's probes on Windows",
        &json!({
            "read_outside": probe(&log, "read")["outcome"],
            "localhost": resolve["addrs"],
            "resolvers": resolvers.len(),
        }),
    );

    let log = probed(&inside);
    assert_eq!(probe(&log, "read")["outcome"], "ok", "{log}");

    // Each grant's entries, as the walk left them; none on the locks.
    let sddl = |dir: &std::path::Path| {
        SecurityDescriptor::of_path(dir, info::DACL | info::LABEL)
            .and_then(|descriptor| descriptor.to_sddl(info::DACL | info::LABEL))
            .unwrap()
    };
    for dir in [&dirs.home, &dirs.own_home] {
        let g = GrantSid::of_path(NAMESPACE, dir).to_string();
        let text = sddl(dir);
        assert!(
            text.contains(&format!("0x1301df;;;{g})")),
            "{}: no entry for {g}: {text}",
            dir.display()
        );
        assert!(text.contains(";NW;;;LW)"), "{}: {text}", dir.display());
    }
    let locks = sddl(&dirs.locks);
    assert!(!locks.contains("S-1-9-1179796557-"), "{locks}");
}

/// Every entry under `dir`, `dir` among them, links not followed (there are
/// none).
#[cfg(windows)]
fn entries(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = vec![dir.to_path_buf()];
    let mut at = 0;
    while at < found.len() {
        let path = found[at].clone();
        at += 1;
        if std::fs::symlink_metadata(&path).unwrap().is_dir() {
            for entry in std::fs::read_dir(&path).unwrap() {
                found.push(entry.unwrap().path());
            }
        }
    }
    found
}

/// `path`'s owner as SDDL: `O:BA` for Administrators, `O:LS` for
/// LocalService.
#[cfg(windows)]
fn owner(path: &std::path::Path) -> String {
    use fc_sys::sandbox::acl::{SecurityDescriptor, info};

    SecurityDescriptor::of_path(path, info::OWNER)
        .and_then(|descriptor| descriptor.to_sddl(info::OWNER))
        .unwrap()
}

/// `serve` under the restricted token reconciles and reads a home that an
/// elevated administrator made, where Administrators is an administrator's
/// default owner (Windows Server's default, or a client with that policy):
/// every file and directory in it is owned by `BUILTIN\Administrators`,
/// which the token holds deny-only. libgit2's owner validation stays on
/// (src/main.rs). libgit2 1.9.6 trusts a path Administrators owns only when
/// `CheckTokenMembership` finds the group enabled, so it refused each
/// repository (`GIT_EOWNER`, "not owned by current user"), and
/// `rad.reconcile` answered `recovery_failed`. The libgit2 fork's second
/// patch (Cargo.toml's `[patch.crates-io]`) trusts it when the token holds
/// the group deny-only too.
///
/// The test's own files are the user's (`owned_as_main_owns`), so it sets
/// the owner itself, and checks it on every entry before serving.
#[cfg(windows)]
#[test]
fn serve_reads_a_home_that_administrators_own_under_the_token() {
    use fc_sys::sandbox::acl::{self as sacl, Update};
    use fc_sys::sandbox::sid::ADMINISTRATORS;

    let dirs = Dirs::new();
    configure(&dirs.home, json!({}));
    let rid = fixture::repository(&dirs.home, &SEED, "elevated");
    let storage = fixture::storage_of(&dirs.home, rid);
    assert_ne!(
        owner(&storage),
        "O:BA",
        "the fixture's files are the user's"
    );
    let all = entries(&dirs.home);
    for path in &all {
        sacl::set_path(
            path,
            &Update {
                owner: Some(&ADMINISTRATORS),
                ..Update::default()
            },
        )
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    for path in &all {
        assert_eq!(owner(path), "O:BA", "{}", path.display());
    }
    assert!(
        all.iter()
            .any(|path| path.ends_with("HEAD") && path.starts_with(&storage)),
        "the repository's files are among them: {all:?}"
    );

    let mut radicled = Radicled::serve(&dirs, &[]);
    let hello = radicled.hello();
    assert_relaunched(&hello["result"]["confinement"], "none");
    let identity = radicled.call("rad.identity", sealed_to(&hello, &SEED));
    assert!(identity["result"].is_object(), "{identity}");
    let reconciled = radicled.call("rad.reconcile", json!({}));
    assert_eq!(
        reconciled["result"]["repaired"]["quarantined"], 0,
        "{reconciled}"
    );
    assert_eq!(
        reconciled["result"]["quarantined"]["count"], 0,
        "{reconciled}"
    );
    let started = radicled.call("rad.start", json!({ "alias": "started" }));
    assert!(started["result"].is_object(), "{started}");
    let r = json!({ "rid": rid.to_string() });
    let info = radicled
        .read("repo_info", r.clone())
        .unwrap_or_else(|e| panic!("repo_info: {e}"));
    let info = String::from_utf8(info).unwrap();
    assert!(info.contains("elevated"), "{info}");
    let issues = radicled
        .read("issues", r)
        .unwrap_or_else(|e| panic!("issues: {e}"));
    let issues = String::from_utf8(issues).unwrap();
    assert!(issues.contains("First"), "{issues}");
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    // The storage the service read is still Administrators'.
    assert_eq!(owner(&storage), "O:BA");
}

/// `serve` under the restricted token still refuses a repository another
/// account owns: owner validation stays on (src/main.rs), and the libgit2
/// fork's second patch trusts only Administrators, the group the token
/// holds deny-only. LocalService (`S-1-5-19`), neither the user nor
/// Administrators, owns the repository's files (`icacls /setowner`, which
/// takes an administrator's restore privilege, as CI's runner has). libgit2
/// refuses the repository (`GIT_EOWNER`), and every repository would fail
/// alike, so `rad.reconcile` answers `recovery_failed`, naming the
/// ownership, and quarantines and deletes nothing (src/reconcile.rs,
/// `failure`).
#[cfg(windows)]
#[test]
fn serve_refuses_a_repository_another_account_owns_under_the_token() {
    let dirs = Dirs::new();
    configure(&dirs.home, json!({}));
    let rid = fixture::repository(&dirs.home, &SEED, "planted");
    let storage = fixture::storage_of(&dirs.home, rid);
    let output = std::process::Command::new("icacls")
        .arg(&storage)
        .args(["/setowner", "*S-1-5-19", "/T", "/Q"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "icacls /setowner (run as an administrator): {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let all = entries(&storage);
    for path in &all {
        assert_eq!(owner(path), "O:LS", "{}", path.display());
    }
    assert!(
        all.iter().any(|path| path.ends_with("HEAD")),
        "the repository's files are among them: {all:?}"
    );

    let mut radicled = Radicled::serve(&dirs, &[]);
    let hello = radicled.hello();
    assert_relaunched(&hello["result"]["confinement"], "none");
    let identity = radicled.call("rad.identity", sealed_to(&hello, &SEED));
    assert!(identity["result"].is_object(), "{identity}");
    let reconciled = radicled.call("rad.reconcile", json!({}));
    assert_eq!(
        reconciled["error"]["code"], "recovery_failed",
        "{reconciled}"
    );
    let message = reconciled["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("the host's environment") && message.contains("ownership"),
        "{reconciled}"
    );
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    // Nothing was deleted, and the owner is unchanged.
    assert!(storage.join("HEAD").is_file());
    assert_eq!(owner(&storage), "O:LS");
}
