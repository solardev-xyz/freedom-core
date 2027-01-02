//! Integration tests: the real binary, spoken to over its pipes. Every read
//! has a timeout and every child is killed and reaped on drop, so a
//! regression fails a test instead of hanging the suite.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn hello_status_shutdown() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    let hello = core.hello();
    assert_eq!(hello["result"]["protocol"], 2);
    assert!(
        hello["result"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("vault.status"))
    );
    let status = core.call(2, "vault.status", json!({}));
    assert_eq!(
        status["result"],
        json!({ "exists": false, "unlocked": false, "epoch": null, "fingerprint": null })
    );
    assert_eq!(
        core.call_shell(3, "core.shutdown", json!({}))["result"],
        json!({})
    );
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);

    // An existing vault: its fingerprint, and the bytes stay untouched.
    let vault = br#"{"version": 1}"#;
    std::fs::write(data.join("identity-vault.json"), vault).unwrap();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let status = core.call(2, "vault.status", json!({}));
    assert_eq!(status["result"]["exists"], true);
    let expected: String = Sha256::digest(vault)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(status["result"]["fingerprint"], expected);
    assert_eq!(
        std::fs::read(data.join("identity-vault.json")).unwrap(),
        vault
    );
}

#[test]
fn errors_are_typed() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    assert_eq!(
        core.call(2, "vault.nope", json!({}))["error"]["code"],
        "unknown_method"
    );
    core.send(&json!({ "type": "request", "id": 3, "method": "vault.status", "params": {},
        "context": { "caller": "page", "page": { "origin": "https://a", "top_origin": "https://a", "frame": 1, "navigation": 1 } } }));
    assert_eq!(core.recv()["error"]["code"], "forbidden");
    let again = core.call_shell(
        4,
        "core.hello",
        json!({ "protocol": 2, "shell_version": "t", "auto_lock_ms": 0, "frames": ["stream"], "grant_root": core.grant_root }),
    );
    assert_eq!(again["error"]["code"], "invalid_argument");
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

#[test]
fn status_refuses_non_regular_vault_files_without_blocking() {
    let (_root, data, locks) = dirs();
    std::fs::create_dir_all(data.join("identity-vault.json")).unwrap();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let status = core.call(2, "vault.status", json!({}));
    assert_eq!(status["error"]["code"], "storage");
    assert_eq!(status["error"]["data"]["kind"], "not_regular");
    // The loop is still responsive.
    assert_eq!(
        core.call_shell(3, "core.shutdown", json!({}))["result"],
        json!({})
    );
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

#[cfg(unix)]
#[test]
fn a_fifo_vault_does_not_stall_the_core() {
    // Status is a startup snapshot: a FIFO in place of the vault is refused
    // at startup without blocking, and the loop stays responsive.
    let (_root, data, locks) = dirs();
    std::fs::create_dir_all(&data).unwrap();
    let status = Command::new("mkfifo")
        .arg(data.join("identity-vault.json"))
        .status()
        .unwrap();
    assert!(status.success());
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    assert_eq!(
        core.call(2, "vault.status", json!({}))["error"]["data"]["kind"],
        "not_regular"
    );
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

#[test]
fn handshake_rules() {
    // The first message must be a core.hello request.
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.send(&request(1, "vault.status", json!({})));
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);

    // Not even a cancel or event first.
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.send(&json!({ "type": "cancel", "id": 1 }));
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);

    // A protocol mismatch is answered, then the core exits. (Protocol 2
    // is the streams' version, design 0009.)
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    let reply = core.call_shell(
        1,
        "core.hello",
        json!({ "protocol": 3, "shell_version": "t", "auto_lock_ms": 0 }),
    );
    assert_eq!(reply["error"]["code"], "protocol_mismatch");
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);

    // No hello within the deadline.
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &["--hello-timeout-ms", "300"]);
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);
}

/// #101: fc-protocol's method table decides who may call what, once for
/// every request. `core.hello` and `core.shutdown` are main's own (`shell`):
/// a `chrome` caller, which a main bug could forward from a renderer, is
/// refused, and the core neither handshakes nor shuts down for it.
#[test]
fn the_method_table_decides_who_may_call() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    let hello = json!({ "protocol": 2, "shell_version": "t", "auto_lock_ms": 900_000, "frames": ["stream"], "grant_root": core.grant_root });
    let refused = core.call(1, "core.hello", hello.clone());
    assert_eq!(refused["error"]["code"], "forbidden", "{refused}");
    assert_eq!(
        core.call_shell(2, "core.hello", hello)["result"]["protocol"],
        2
    );

    let shutdown = core.call(3, "core.shutdown", json!({}));
    assert_eq!(shutdown["error"]["code"], "forbidden", "{shutdown}");
    // Still running.
    assert!(core.call(4, "vault.status", json!({}))["result"].is_object());
    // Main's own methods, from the browser UI.
    for (id, method) in [
        (5, "vault.reconcile"),
        (6, "nodes.op_status"),
        (10, "dweb.open"),
    ] {
        let reply = core.call(id, method, json!({}));
        assert_eq!(reply["error"]["code"], "forbidden", "{method}: {reply}");
    }
    // A name the table doesn't list is unknown, whoever asks.
    for (id, method) in [(11, "keys.root_key"), (12, "core.restart")] {
        let reply = core.call_shell(id, method, json!({}));
        assert_eq!(
            reply["error"]["code"], "unknown_method",
            "{method}: {reply}"
        );
    }
    assert_eq!(
        core.call_shell(13, "core.shutdown", json!({}))["result"],
        json!({})
    );
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

#[test]
fn request_ids_must_increase() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.call(5, "vault.status", json!({}));
    core.send(&request(5, "vault.status", json!({})));
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);
}

#[test]
fn malformed_input_closes_the_connection_without_logging_it() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.send_raw(&[0, 0, 0, 1, 0x07]);
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);

    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.send(&json!({ "type": "response", "id": 9, "result": {} }));
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);

    // A value in a malformed envelope must never reach the log.
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.send(
        &json!({ "type": "request", "id": "SECRET_SENTINEL_PASSWORD", "method": "vault.status",
        "context": { "caller": "chrome" } }),
    );
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);
    let stderr = core.stderr();
    assert!(!stderr.contains("SECRET_SENTINEL"), "{stderr}");
    assert!(stderr.contains("protocol error"));
}

#[test]
fn a_burst_beyond_the_decoder_budget_is_fully_served() {
    // 200 requests in one write: more than the decoder holds at once, so the
    // reader must keep feeding it after popping (backpressure, no drops).
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    let burst: Vec<u8> = (2..202u64)
        .flat_map(|id| frame(&request(id, "vault.status", json!({}))))
        .collect();
    core.send_raw(&burst);
    for id in 2..202u64 {
        let reply = core.recv();
        assert_eq!(reply["id"], id);
        assert_eq!(reply["result"]["exists"], false);
    }
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

#[test]
fn a_peer_that_stops_reading_gets_backpressure_then_an_exit() {
    // Replies pile up past the pipe and the loop's allowance: the core stops
    // taking requests, so its reader stops reading and main's writes back
    // up. Only once the writer has written nothing for the stall bound
    // (30 s, 3 s here) does it exit, and release its gate.
    let (_root, data, locks) = dirs();
    let mut core = spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[("FREEDOM_CORED_TEST_STALL_MS", "3000")],
    );
    core.hello();
    core.pause_reading();
    let burst: Vec<u8> = (2..5002u64)
        .flat_map(|id| frame(&request(id, "vault.status", json!({}))))
        .collect();
    let started = Instant::now();
    let writer = core.send_in_background(burst);
    // Within the bound: alive, and not reading what main writes.
    std::thread::sleep(Duration::from_millis(1000));
    assert!(core.child.try_wait().unwrap().is_none(), "exited early");
    assert!(!writer.is_finished(), "the core kept reading");
    assert_eq!(core.exit_code(Duration::from_secs(20)), 76);
    assert!(started.elapsed() >= Duration::from_secs(3));
    assert!(core.stderr().contains("main is not reading replies"));
    drop(writer.join().unwrap());
    let mut next = spawn("serve", &data, &locks, &[]);
    assert_eq!(next.hello()["result"]["protocol"], 2);
}

#[test]
fn eof_exits_cleanly() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// A file at the data directory (an older build's view of a moved
/// profile: the placeholder at `identity`) is refused: the core starts no
/// identity there, and the file stays as it was (0013, MD9 and MD10).
#[test]
fn a_file_as_the_data_dir_is_refused() {
    let (_root, data, locks) = dirs();
    let text = "This profile's Freedom data is in freedom/.\n";
    std::fs::write(&data, text).unwrap();
    let mut core = spawn("serve", &data, &locks, &[]);
    let code = core.exit_code(Duration::from_secs(10));
    assert_ne!(code, 0);
    assert_eq!(std::fs::read_to_string(&data).unwrap(), text);
}

#[test]
fn one_core_per_identity_dir() {
    let (_root, data, locks) = dirs();
    let mut first = spawn("serve", &data, &locks, &[]);
    first.hello();
    let mut second = spawn("serve", &data, &locks, &[]);
    assert_eq!(second.exit_code(Duration::from_secs(10)), 75);

    #[cfg(unix)]
    {
        // A symlink alias of the same directory shares the gate.
        let alias = data.parent().unwrap().join("alias");
        std::os::unix::fs::symlink(&data, &alias).unwrap();
        let mut third = spawn("serve", &alias, &locks, &[]);
        assert_eq!(third.exit_code(Duration::from_secs(10)), 75);
    }

    first.close_stdin();
    assert_eq!(first.exit_code(Duration::from_secs(5)), 0);
    let mut fourth = spawn("serve", &data, &locks, &[]);
    assert_eq!(fourth.hello()["result"]["protocol"], 2);
}

#[cfg(unix)]
#[test]
fn the_core_keeps_using_the_directory_it_locked() {
    // Retargeting a symlink after startup must not move the core to another
    // directory whose gate it doesn't hold.
    let (root, a, locks) = dirs();
    let b = root.path().join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(b.join("identity-vault.json"), b"B").unwrap();
    let alias = root.path().join("alias");
    std::os::unix::fs::symlink(&a, &alias).unwrap();
    let mut core = spawn("serve", &alias, &locks, &[]);
    core.hello();
    std::fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&b, &alias).unwrap();
    assert_eq!(
        core.call(2, "vault.status", json!({}))["result"]["exists"],
        false,
        "still reads A"
    );
}

/// #84: `flock` works on a read-only handle, so another local user who can
/// open the lock file can hold the gate and keep the core from starting.
/// The lock and identity directories are private (`0700`), the lock file
/// `0600`; what an earlier build or the umask left wider is tightened.
#[cfg(unix)]
#[test]
fn the_gate_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    let set = |path: &std::path::Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let lock_file = |locks: &std::path::Path| {
        let entries: Vec<_> = std::fs::read_dir(locks)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(entries.len(), 1, "{entries:?}");
        entries[0].clone()
    };

    let (_root, data, locks) = dirs();
    let mut holder = spawn("hold-lock", &data, &locks, &[]);
    assert_eq!(holder.line(), "locked");
    assert_eq!(mode(&data), 0o700);
    assert_eq!(mode(&locks), 0o700);
    assert_eq!(mode(&lock_file(&locks)), 0o600);
    holder.close_stdin();
    assert_eq!(holder.exit_code(Duration::from_secs(5)), 0);

    // As an earlier build and the default umask left them.
    set(&data, 0o755);
    set(&locks, 0o755);
    set(&lock_file(&locks), 0o644);
    let mut core = spawn("serve", &data, &locks, &[]);
    core.hello();
    assert_eq!(mode(&data), 0o700);
    assert_eq!(mode(&locks), 0o700);
    assert_eq!(mode(&lock_file(&locks)), 0o600);
}

/// A symlink in the lock file's place is never followed: the core refuses
/// to start (74), and the file it points to is untouched.
#[cfg(unix)]
#[test]
fn a_symlinked_lock_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let (root, data, locks) = dirs();
    let mut holder = spawn("hold-lock", &data, &locks, &[]);
    assert_eq!(holder.line(), "locked");
    holder.close_stdin();
    assert_eq!(holder.exit_code(Duration::from_secs(5)), 0);
    let lock = std::fs::read_dir(&locks)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(&lock).unwrap();
    let elsewhere = root.path().join("elsewhere");
    std::fs::write(&elsewhere, b"").unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &lock).unwrap();
    let mut core = spawn("serve", &data, &locks, &[]);
    assert_eq!(core.exit_code(Duration::from_secs(10)), 74);
    assert_eq!(
        std::fs::metadata(&elsewhere).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

/// Someone else's lock directory is refused (74). Only root can make one,
/// so elsewhere this checks nothing.
#[cfg(unix)]
#[test]
fn a_lock_dir_of_another_user_is_refused() {
    if !running_as_root() {
        return;
    }
    let (_root, data, locks) = dirs();
    std::fs::create_dir_all(&locks).unwrap();
    // Some sandboxes map no UID 65534 (EINVAL): nothing to check there.
    if std::os::unix::fs::chown(&locks, Some(65534), None).is_err() {
        return;
    }
    let mut core = spawn("serve", &data, &locks, &[]);
    assert_eq!(core.exit_code(Duration::from_secs(10)), 74);
}

#[cfg(unix)]
fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // The test's own files are owned by whoever runs it.
    let probe = tempfile::tempdir().unwrap();
    std::fs::metadata(probe.path()).unwrap().uid() == 0
}

#[test]
fn the_lock_dir_must_be_outside_the_identity_dir() {
    let (_root, data, _locks) = dirs();
    let mut inside = spawn("serve", &data, &data.join("locks"), &[]);
    assert_eq!(inside.exit_code(Duration::from_secs(10)), 74);
    let mut same = spawn("hold-lock", &data, &data, &[]);
    assert_eq!(same.exit_code(Duration::from_secs(10)), 74);
}

#[test]
fn hold_lock_survives_deleting_the_identity_dir() {
    let (_root, data, locks) = dirs();
    let mut holder = spawn("hold-lock", &data, &locks, &[]);
    assert_eq!(holder.line(), "locked");

    // Delete and recreate the identity directory while the gate is held, as
    // a profile reset does. A core still can't start: the gate lives outside.
    std::fs::remove_dir_all(&data).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    let mut blocked = spawn("serve", &data, &locks, &[]);
    assert_eq!(blocked.exit_code(Duration::from_secs(10)), 75);

    holder.close_stdin();
    assert_eq!(holder.exit_code(Duration::from_secs(5)), 0);
    let mut core = spawn("serve", &data, &locks, &[]);
    assert_eq!(core.hello()["result"]["protocol"], 2);
}

#[test]
fn recover_takes_the_gate() {
    let (_root, data, locks) = dirs();
    let mut recover = spawn("recover", &data, &locks, &[]);
    assert_eq!(recover.line(), "recovered");
    assert_eq!(recover.exit_code(Duration::from_secs(5)), 0);
}

#[cfg(unix)]
#[test]
fn exits_when_the_parent_is_not_main() {
    // PID 1 is never the test's child's parent.
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &["--parent-pid", "1"]);
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

#[test]
fn usage_errors() {
    let status = Command::new(BIN)
        .arg("serve")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(64));
    let status = Command::new(BIN)
        .args(["frobnicate", "--data-dir", "/tmp", "--lock-dir", "/tmp"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(64));
}

/// `serve` refuses a relative `--data-dir` or `--lock-dir` as a usage error
/// (64), on every OS, before anything starts: on Windows its copy relaunched
/// under the restricted token runs in another current directory and parses
/// them again (design 0010's D4), where they would name other directories.
/// Nothing is made where they name. `hold-lock` takes them as before.
#[test]
fn serve_refuses_a_relative_directory_before_anything_starts() {
    use std::io::{BufRead, BufReader, Write};
    let root = tempfile::tempdir().unwrap();
    let cwd = root.path();
    let grant = cwd.join("freedom").display().to_string();
    let absolute = |name: &str| cwd.join(name).display().to_string();
    for (data, locks) in [
        ("identity".to_owned(), absolute("locks")),
        (absolute("identity"), "locks".to_owned()),
        ("identity".to_owned(), "locks".to_owned()),
    ] {
        let mut serve = Command::new(BIN);
        serve
            .current_dir(cwd)
            .args(["serve", "--data-dir", &data, "--lock-dir", &locks])
            .args(["--grant-root", &grant])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = {
            let _spawning = spawning();
            serve.spawn().unwrap()
        };
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(64), "{data} {locks}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("every directory absolute"), "{stderr}");
        assert!(!stderr.contains("gate taken"), "{stderr}");
        let made: Vec<_> = std::fs::read_dir(cwd).unwrap().collect();
        assert!(made.is_empty(), "{data} {locks}: {made:?}");
    }
    let mut hold = Command::new(BIN);
    hold.current_dir(cwd)
        .args(["hold-lock", "--data-dir", "identity", "--lock-dir", "locks"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut hold = {
        let _spawning = spawning();
        hold.spawn().unwrap()
    };
    let mut line = String::new();
    BufReader::new(hold.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "locked\n");
    hold.stdin.take().unwrap().flush().unwrap();
    assert!(hold.wait().unwrap().success());
    assert!(cwd.join("identity").is_dir());
}

/// `serve`'s grant arguments (design 0017, C1): `--grant-root` required,
/// each absolute and normalized, `--node-root` only as `bee=` or
/// `radicle=`, each at most once, and `serve`'s alone. Anything else is a
/// usage error (64), before the gate. Each case but the ones about
/// `--grant-root` itself has a valid one, so it is refused for its own
/// reason. (A valid set that slipped through would serve, then exit 0 at
/// stdin's EOF, so a regression fails here instead of hanging.)
#[test]
fn the_grant_arguments_are_checked() {
    let (root, data, locks) = dirs();
    let dir = |name: &str| root.path().join(name).display().to_string();
    let (grant, user_data, bee, radicle) = (dir("freedom"), dir("profile"), dir("bee"), dir("rad"));
    let dotted = format!("{}/x/../freedom", root.path().display());
    let missing: Vec<(&str, Vec<String>)> = vec![
        ("serve", vec![]),
        (
            "serve",
            vec![
                "--user-data-dir".into(),
                user_data.clone(),
                "--node-root".into(),
                format!("bee={bee}"),
                "--node-root".into(),
                format!("radicle={radicle}"),
            ],
        ),
    ];
    let mut refused: Vec<(&str, Vec<String>)> = vec![
        (
            "serve",
            vec!["--grant-root".into(), "relative/freedom".into()],
        ),
        ("serve", vec!["--grant-root".into(), String::new()]),
        ("serve", vec!["--grant-root".into(), dotted.clone()]),
        ("serve", vec!["--grant-root".into()]),
        (
            "serve",
            vec!["--user-data-dir".into(), "relative/profile".into()],
        ),
        ("serve", vec!["--user-data-dir".into(), dotted.clone()]),
        ("serve", vec!["--node-root".into(), bee.clone()]),
        ("serve", vec!["--node-root".into(), format!("ipfs={bee}")]),
        ("serve", vec!["--node-root".into(), format!("Bee={bee}")]),
        ("serve", vec!["--node-root".into(), format!("={bee}")]),
        ("serve", vec!["--node-root".into(), "bee=".into()]),
        (
            "serve",
            vec!["--node-root".into(), "bee=relative/bee".into()],
        ),
        (
            "serve",
            vec!["--node-root".into(), format!("radicle={dotted}")],
        ),
        (
            "serve",
            vec![
                "--grant-root".into(),
                grant.clone(),
                "--grant-root".into(),
                grant.clone(),
            ],
        ),
        (
            "serve",
            vec![
                "--user-data-dir".into(),
                user_data.clone(),
                "--user-data-dir".into(),
                user_data.clone(),
            ],
        ),
        (
            "serve",
            vec![
                "--node-root".into(),
                format!("bee={bee}"),
                "--node-root".into(),
                format!("bee={radicle}"),
            ],
        ),
        (
            "serve",
            vec![
                "--node-root".into(),
                format!("radicle={radicle}"),
                "--node-root".into(),
                format!("radicle={radicle}"),
            ],
        ),
        ("hold-lock", vec!["--grant-root".into(), grant.clone()]),
        ("recover", vec!["--node-root".into(), format!("bee={bee}")]),
    ];
    for (command, extra) in &mut refused {
        if *command == "serve" && !extra.iter().any(|arg| arg == "--grant-root") {
            extra.splice(0..0, ["--grant-root".to_owned(), grant.clone()]);
        }
    }
    for (command, extra) in missing.into_iter().chain(refused) {
        let status = Command::new(BIN)
            .arg(command)
            .arg("--data-dir")
            .arg(&data)
            .arg("--lock-dir")
            .arg(&locks)
            .args(&extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(64), "{command} {extra:?}");
    }
    // Refused before the gate: nothing was made.
    assert!(!locks.exists());
    assert!(!data.exists());
}

/// The hello names the directories `serve`'s arguments gave (design 0017,
/// C1): `grant_root` and `user_data_dir` equal, compared by components (a
/// trailing separator doesn't count). Without `--user-data-dir`, a hello
/// without `user_data_dir` is answered.
#[test]
fn a_hello_naming_the_arguments_is_answered() {
    let (root, data, locks) = dirs();
    let grant = root.path().join("profile/freedom");
    let user_data = root.path().join("profile");
    let with_slash = format!("{}/", grant.display());
    let node_roots = [
        format!("bee={}", root.path().join("bee").display()),
        format!("radicle={}", root.path().join("rad").display()),
    ];
    let all = [
        "--grant-root",
        &with_slash,
        "--user-data-dir",
        user_data.to_str().unwrap(),
        "--node-root",
        &node_roots[0],
        "--node-root",
        &node_roots[1],
    ];
    let mut core = spawn("serve", &data, &locks, &all);
    let hello = core.call_shell(
        1,
        "core.hello",
        json!({
            "protocol": 2, "shell_version": "t", "auto_lock_ms": 900_000, "frames": ["stream"],
            "grant_root": grant, "user_data_dir": user_data,
        }),
    );
    assert_eq!(hello["result"]["protocol"], 2, "{hello}");
    let status = core.call(2, "vault.status", json!({}));
    assert_eq!(status["result"]["exists"], false, "{status}");
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);

    // Only --grant-root: a hello without user_data_dir.
    let mut core = spawn(
        "serve",
        &data,
        &locks,
        &["--grant-root", grant.to_str().unwrap()],
    );
    let hello = core.call_shell(
        1,
        "core.hello",
        json!({
            "protocol": 2, "shell_version": "t", "auto_lock_ms": 900_000, "frames": ["stream"],
            "grant_root": with_slash,
        }),
    );
    assert_eq!(hello["result"]["protocol"], 2, "{hello}");
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
}

/// A hello whose `grant_root` isn't `--grant-root`, or whose
/// `user_data_dir` isn't `--user-data-dir`, is missing while it was given,
/// or is given while it wasn't, is answered as a malformed `grant_root` is:
/// `invalid_argument`, then exit 76 (design 0017, C1). A confined `serve`
/// reaches the profile's root only through `--user-data-dir`'s hand-over,
/// before `confine` (C5).
#[test]
fn a_hello_differing_from_the_arguments_is_refused() {
    let (root, data, locks) = dirs();
    let grant = root.path().join("profile/freedom");
    let user_data = root.path().join("profile");
    let other = root.path().join("other");
    let args = [
        "--grant-root",
        grant.to_str().unwrap(),
        "--user-data-dir",
        user_data.to_str().unwrap(),
    ];
    let hello = |grant_root: &std::path::Path, user_data_dir: Option<&std::path::Path>| {
        let mut params = json!({
            "protocol": 2, "shell_version": "t", "auto_lock_ms": 900_000, "frames": ["stream"],
            "grant_root": grant_root,
        });
        if let Some(dir) = user_data_dir {
            params["user_data_dir"] = json!(dir);
        }
        params
    };
    for params in [
        hello(&other, Some(&user_data)),
        hello(&user_data, Some(&user_data)),
        hello(&grant.join("freedom"), Some(&user_data)),
        hello(&grant, Some(&other)),
        hello(&grant, Some(&grant)),
        hello(&grant, None),
    ] {
        let mut core = spawn("serve", &data, &locks, &args);
        let reply = core.call_shell(1, "core.hello", params.clone());
        assert_eq!(
            reply["error"]["code"], "invalid_argument",
            "{params}: {reply}"
        );
        assert_eq!(core.rest(), Vec::<serde_json::Value>::new(), "{params}");
        assert_eq!(core.exit_code(Duration::from_secs(5)), 76, "{params}");
    }
    // Without `--user-data-dir`, a hello naming one.
    let mut core = spawn("serve", &data, &locks, &args[..2]);
    let params = hello(&grant, Some(&user_data));
    let reply = core.call_shell(1, "core.hello", params.clone());
    assert_eq!(
        reply["error"]["code"], "invalid_argument",
        "{params}: {reply}"
    );
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);
}

/// The start-up snapshot's thread panics: the core ends at once with 70, as
/// for any thread of its, and main needn't wait for the hello's deadline.
#[test]
fn a_panic_at_the_start_ends_the_core() {
    let (_root, data, locks) = dirs();
    let env = [("FREEDOM_CORED_TEST_SNAPSHOT_PANICS", "1")];
    let mut core = common::spawn_env("serve", &data, &locks, &[], &env);
    assert_eq!(core.exit_code(Duration::from_secs(5)), 70);
}

const SLOW_SNAPSHOT: (&str, &str) = ("FREEDOM_CORED_TEST_SNAPSHOT_DELAY_MS", "30000");

#[test]
fn slow_storage_at_startup_does_not_block_eof() {
    let (_root, data, locks) = dirs();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("identity-vault.json"), b"{}").unwrap();
    let mut core = spawn_env("serve", &data, &locks, &[], &[SLOW_SNAPSHOT]);
    std::thread::sleep(Duration::from_millis(300));
    core.close_stdin();
    assert_eq!(core.exit_code(Duration::from_secs(3)), 0);
}

#[test]
fn slow_storage_at_startup_is_bounded_by_the_hello_deadline() {
    let (_root, data, locks) = dirs();
    let started = Instant::now();
    let mut core = spawn_env(
        "serve",
        &data,
        &locks,
        &["--hello-timeout-ms", "1000"],
        &[SLOW_SNAPSHOT],
    );
    core.send(&shell_request(
        1,
        "core.hello",
        json!({ "protocol": 2, "shell_version": "test", "auto_lock_ms": 900000, "frames": ["stream"], "grant_root": core.grant_root }),
    ));
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[test]
fn hello_waits_for_the_snapshot() {
    let (_root, data, locks) = dirs();
    let mut core = spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[("FREEDOM_CORED_TEST_SNAPSHOT_DELAY_MS", "500")],
    );
    let hello = core.hello();
    assert_eq!(hello["result"]["protocol"], 2);
    assert_eq!(
        core.call(2, "vault.status", json!({}))["result"]["exists"],
        false
    );
}

/// Design 0009, Streams in the core: the core speaks protocol 2 only. A
/// protocol-1 hello, in each form main sent it (with fragments or without,
/// or offering streams anyway), is answered `protocol_mismatch` naming the
/// core's version, and the core exits, as for any version but 2: there is
/// no fallback. Protocol 2 without stream frames is refused too. Protocol
/// 2's capabilities are every method, then the features, `streams` last.
#[test]
fn only_protocol_2_is_spoken() {
    let refused = [
        json!({ "protocol": 1, "shell_version": "test", "auto_lock_ms": 900_000 }),
        json!({ "protocol": 1, "shell_version": "test", "auto_lock_ms": 900_000, "frames": ["fragment"] }),
        json!({ "protocol": 1, "shell_version": "test", "auto_lock_ms": 900_000, "frames": ["fragment", "stream"] }),
        json!({ "protocol": 0, "shell_version": "test", "auto_lock_ms": 900_000, "frames": ["fragment", "stream"] }),
        json!({ "protocol": 3, "shell_version": "test", "auto_lock_ms": 900_000, "frames": ["fragment", "stream"] }),
    ];
    for params in refused {
        let (_root, data, locks) = dirs();
        let mut core = spawn("serve", &data, &locks, &[]);
        let reply = core.call_shell(1, "core.hello", params.clone());
        assert_eq!(
            reply["error"],
            json!({ "code": "protocol_mismatch", "message": "Protocol mismatch", "data": { "core": 2 } }),
            "{params}: {reply}"
        );
        // Nothing after the refusal: no capabilities, no streams.
        assert_eq!(core.rest(), Vec::<serde_json::Value>::new(), "{params}");
        assert_eq!(core.exit_code(Duration::from_secs(5)), 76, "{params}");
    }

    // Protocol 2 without stream frames.
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    let reply = core.call_shell(
        1,
        "core.hello",
        json!({ "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000, "frames": ["fragment"] }),
    );
    assert_eq!(reply["error"]["code"], "invalid_argument", "{reply}");
    assert_eq!(core.exit_code(Duration::from_secs(5)), 76);

    let capabilities: Vec<&str> = vec![
        "core.hello",
        "core.shutdown",
        "host.lifecycle",
        "vault.status",
        "vault.lock",
        "vault.touch",
        "vault.unlock",
        "vault.verify_password",
        "vault.change_password",
        "vault.delete",
        "vault.export_mnemonic",
        "vault.export_private_key",
        "vault.create",
        "vault.import",
        "vault.reconcile",
        "quick_unlock.enroll",
        "quick_unlock.unlock",
        "quick_unlock.export_mnemonic",
        "quick_unlock.export_private_key",
        "quick_unlock.status",
        "quick_unlock.disable",
        "secrets.rpc_api_keys",
        "secrets.rpc_api_key_status",
        "secrets.set_rpc_api_key",
        "secrets.remove_rpc_api_key",
        "accounts.list",
        "accounts.meta",
        "accounts.active",
        "accounts.add_mnemonic",
        "accounts.preview_path",
        "accounts.add_at_path",
        "accounts.preview_import",
        "accounts.import",
        "accounts.add_ledger",
        "accounts.add_remote",
        "accounts.record_address_check",
        "accounts.add_safe",
        "accounts.mark_safe_deployed",
        "accounts.set_active",
        "accounts.rename",
        "accounts.remove",
        "accounts.resolve",
        "nodes.write_identity",
        "nodes.op_status",
        "nodes.seal_radicle_key",
        "nodes.bee_handoff",
        "nodes.bee_handoff_done",
        "nodes.adopt_bee_password",
        "keys.generate_mnemonic",
        "keys.validate_mnemonic",
        "keys.preview_import",
        "keys.addresses",
        "keys.radicle_did",
        "sign.transaction",
        "sign.message",
        "sign.typed_data",
        "ledger.accounts",
        "ledger.add",
        "typed_data.hash",
        "naming.configure",
        "naming.availability",
        "naming.resolve_content",
        "naming.resolve_address",
        "naming.resolve_reverse",
        "naming.resolve_tezos",
        "naming.invalidate_content",
        "naming.invalidate_tezos",
        "approval.issue",
        "approval.discard",
        "approval.spend",
        "approval.end",
        "approval.check",
        "approval.grant",
        "approval.revoke",
        "approval.touch",
        "approval.radicle_write",
        "approval.grants",
        "approval.forget_account",
        "approval.remember",
        "phone.job",
        "phone.sent",
        "phone.result",
        "x402.authorize",
        "x402.settle",
        "x402.update",
        "safe_pending.get",
        "safe_pending.set",
        "safe_pending.clear",
        "safe_pending.list",
        "safe.create",
        "safe.status",
        "safe.deploy",
        "safe.deployed",
        "safe.pending",
        "safe.discard",
        "safe.prepare",
        "safe.propose",
        "safe.execute",
        "safe.executed",
        "safe.message_start",
        "safe.message_sign",
        "safe.message_state",
        "safe.message_cancel",
        "safe.message_complete",
        "safe.sign_owner",
        "payments.append",
        "payments.update",
        "payments.mark_confirmed",
        "payments.mark_failed",
        "payments.mark_dropped",
        "payments.set_dropped_seen",
        "payments.pending",
        "payments.get_recent",
        "payments.get_by_id",
        "payments.get_count",
        "payments.clear",
        "intents.commit",
        "intents.handoff",
        "intents.outcome",
        "intents.settle",
        "intents.void",
        "intents.retire",
        "intents.track",
        "intents.withdraw_origin",
        "intents.compact",
        "intents.get",
        "intents.by_key",
        "intents.held",
        "intents.list",
        "intents.held_nonces",
        "intents.usage",
        "intents.void_refusal",
        "intents.held_page",
        "intents.fields",
        "intents.hashes",
        "eip1193.request",
        "dweb.open",
        "dweb.verify",
        "dweb.forget",
        "swarm.request",
        "swarm.describe",
        "swarm.body",
        "swarm.publish",
        "swarm.feed",
        "swarm.stamps",
        "swarm.upload_status",
        "swarm.identities",
        "swarm.history",
        "swarm.manifest",
        "builtins.list",
        "fragments",
        "myotis_refusal_codes",
        "exclude_sources",
        "broadcast_exclude_sources",
        "colibri_faults",
        "streams",
    ];
    // With fragments, as main offers them, and without.
    for fragments in [true, false] {
        let (_root, data, locks) = dirs();
        let mut core = spawn("serve", &data, &locks, &[]);
        let hello = if fragments {
            core.hello_fragments()
        } else {
            core.hello()
        };
        assert_eq!(hello["result"]["protocol"], 2, "{hello}");
        assert_eq!(
            hello["result"]["capabilities"],
            json!(capabilities),
            "{hello}"
        );
        // The streamed methods are served: their params are read.
        for (id, method) in [(2, "dweb.verify"), (3, "dweb.forget")] {
            let reply = core.call_shell(id, method, json!({ "unknown": true }));
            assert_eq!(
                reply["error"]["code"], "invalid_argument",
                "{method}: {reply}"
            );
        }
        core.call_shell(4, "core.shutdown", json!({}));
        assert_eq!(core.exit_code(Duration::from_secs(5)), 0);
    }
}
