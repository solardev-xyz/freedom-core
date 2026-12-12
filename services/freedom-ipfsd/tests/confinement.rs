//! Confinement through the binary (design 0010, Tests): what `ipfs.hello`
//! reports, what the process holds at the confinement point, and what it
//! can't do once confined, from each kind of thread it has.
//!
//! On Windows both `serve` processes relaunch under the restricted token
//! (0010's 2026-12-03 amendment: S1-L, mechanism B), so every test here
//! that spawns one runs it there: `hello` reports step 2, no thread kind
//! reads a file the user alone is granted, `cmd.exe` doesn't run, and the
//! system's DNS configuration and NAT64 discovery's resolvers are still
//! read and still answer. Each report is also checked as main checks it
//! ([`valid_for_main`]).
//!
//! The thread kinds a test hook reaches are the main thread, a runtime
//! worker and a blocking-pool thread. fc-service's own (logging's writer,
//! the connection's reader, writer, stdin and lifecycle threads, the
//! watchdogs) start after confinement by construction: the confinement
//! point is checked to have one thread.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use serde_json::{Value, json};

/// The kernel's Landlock ABI, if it has Landlock (Linux).
fn landlock_abi() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        fc_sys::linux::landlock_abi().ok().map(|abi| abi.min(9))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// The log lines of `stderr` with message `msg`.
fn logged(stderr: &str, msg: &str) -> Vec<Value> {
    stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["msg"] == msg)
        .collect()
}

#[test]
fn hello_reports_the_policy_and_the_confinement_the_kernel_offers() {
    let dirs = Dirs::new();
    let mut ipfsd = Ipfsd::persistent(&dirs, &[]);
    let hello = ipfsd.hello();
    let result = &hello["result"];
    assert_eq!(result["network"], json!({ "mode": "direct" }), "{hello}");
    let confinement = &result["confinement"];
    match landlock_abi() {
        Some(abi) if cfg!(target_os = "linux") => {
            // The ABI the kernel offers, or CI fails: no silent downgrade.
            assert_eq!(
                confinement["mechanism"],
                format!("landlock-{abi}+seccomp"),
                "{confinement}"
            );
            assert_eq!(confinement["files"], "enforced", "{confinement}");
            assert_eq!(confinement["exec"], "enforced", "{confinement}");
            assert_eq!(confinement["network"], "none", "{confinement}");
            // The process's one DNS configuration: the host's
            // resolv.conf, read and parsed confined (nsswitch.conf doesn't
            // apply). tests/dns.rs shows every lookup asks it.
            assert_eq!(confinement["resolution"], "resolv_conf", "{confinement}");
            assert!(
                confinement["reasons"].get("resolution").is_none(),
                "{confinement}"
            );
        }
        _ if cfg!(target_os = "macos") => {
            // Seatbelt, each status from the sandbox's own checks.
            assert_eq!(confinement["mechanism"], "seatbelt", "{confinement}");
            for property in ["files", "exec"] {
                assert_eq!(confinement[property], "enforced", "{confinement}");
            }
            // Another process's arguments and environment stay readable
            // (KERN_PROCARGS2, design 0010): partial, and named.
            assert_eq!(confinement["ipc"], "partial", "{confinement}");
            assert!(
                confinement["gaps"]
                    .as_array()
                    .is_some_and(|gaps| gaps.iter().any(|g| g == "process_args")),
                "{confinement}"
            );
            assert_eq!(confinement["network"], "none", "{confinement}");
            // resolv.conf, read and parsed under the profile.
            assert_eq!(confinement["resolution"], "resolv_conf", "{confinement}");
            assert!(
                confinement["reasons"].get("resolution").is_none(),
                "{confinement}"
            );
        }
        _ if cfg!(windows) => {
            // Step 2: relaunched under the restricted token, its data
            // directory's ACLs walked on this first start.
            step_2(confinement, "none");
            let walk = &confinement["walk"];
            assert!(walk["changed"].as_u64().unwrap() >= 1, "{confinement}");
            summarize("the persistent process in direct mode", confinement);
        }
        _ => assert!(confinement.is_object(), "{confinement}"),
    }
    memory_capped(confinement);
    assert!(valid_for_main(confinement), "{confinement}");
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));

    // An ephemeral process under `socks5`: the policy as passed, and TCP to
    // the proxy's port alone from ABI 4.
    let mut ipfsd = Ipfsd::ephemeral_on("socks5:127.0.0.1:9150", &[]);
    let hello = ipfsd.hello();
    let result = &hello["result"];
    assert_eq!(
        result["network"],
        json!({ "mode": "socks5", "ip": "127.0.0.1", "port": 9150 }),
        "{hello}"
    );
    if let Some(abi) = landlock_abi().filter(|_| cfg!(target_os = "linux")) {
        let expected = if abi >= 4 { "enforced" } else { "unavailable" };
        assert_eq!(result["confinement"]["network"], expected, "{hello}");
    }
    if cfg!(target_os = "macos") {
        assert_eq!(result["confinement"]["network"], "enforced", "{hello}");
    }
    if cfg!(windows) {
        // Step 2 with no grant (a random G, nothing to walk). No port rule
        // here: the service's gate enforces it.
        let confinement = &result["confinement"];
        step_2(confinement, "unavailable");
        assert!(confinement["reasons"]["network"].is_string(), "{hello}");
        assert_eq!(confinement["walk"]["changed"], 0, "{hello}");
        assert_eq!(confinement["walk"]["skipped"], 0, "{hello}");
        summarize("the ephemeral process in socks5 mode", confinement);
    }
    // Its names go to the proxy: no DNS configuration is read.
    assert!(result["confinement"].get("resolution").is_none(), "{hello}");
    memory_capped(&result["confinement"]);
    assert!(valid_for_main(&result["confinement"]), "{hello}");
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
}

/// A persistent process under `--network none`, the cache-only node
/// (design 0007, "Modes", `none`): `network` is `enforced` where the OS
/// denies every socket (Linux's seccomp, whatever Landlock's ABI; macOS's
/// profile, with no network rule), and `unavailable` on Windows, whose
/// restricted token and job name no network rule: there the service's
/// revoked network enforces it (tests/network_none.rs). Nothing resolves
/// names, so no `resolution`.
#[test]
fn under_none_the_os_denies_every_socket_where_it_can() {
    let dirs = Dirs::new();
    let mut ipfsd = Ipfsd::persistent_on(&dirs, "none", &[]);
    let hello = ipfsd.hello();
    let result = &hello["result"];
    assert_eq!(result["network"], json!({ "mode": "none" }), "{hello}");
    let confinement = &result["confinement"];
    match landlock_abi() {
        Some(abi) if cfg!(target_os = "linux") => {
            assert_eq!(
                confinement["mechanism"],
                format!("landlock-{abi}+seccomp"),
                "{confinement}"
            );
            assert_eq!(confinement["network"], "enforced", "{confinement}");
        }
        _ if cfg!(target_os = "macos") => {
            assert_eq!(confinement["mechanism"], "seatbelt", "{confinement}");
            assert_eq!(confinement["network"], "enforced", "{confinement}");
        }
        _ if cfg!(windows) => {
            step_2(confinement, "unavailable");
            assert!(
                confinement["reasons"]["network"].is_string(),
                "{confinement}"
            );
            summarize("the persistent process in none mode", confinement);
        }
        _ => assert!(confinement.is_object(), "{confinement}"),
    }
    assert!(confinement.get("resolution").is_none(), "{confinement}");
    memory_capped(confinement);
    assert!(valid_for_main(confinement), "{confinement}");
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
}

/// Step 2's report on Windows (0010's 2026-12-03 amendment, T11): relaunched
/// under the restricted token, with its job (`restricted-token+job`);
/// `files` `partial`, with the gaps `acl_grants` and `attributes`; `exec`
/// `partial` with `parent_process`, as on step 1; `ipc` `unavailable`, since
/// the token limits IPC only through ACLs; `network` as `network` says;
/// each mitigation read back; and the ACL walk finished, with nothing
/// refused. A fallback to step 1 (`files` `blocked` or `unavailable`, with
/// why) fails here.
fn step_2(confinement: &Value, network: &str) {
    assert_eq!(
        confinement["mechanism"], "restricted-token+job",
        "{confinement}"
    );
    assert_eq!(confinement["files"], "partial", "{confinement}");
    assert_eq!(confinement["exec"], "partial", "{confinement}");
    assert_eq!(
        confinement["gaps"],
        json!(["acl_grants", "attributes", "parent_process"]),
        "{confinement}"
    );
    assert!(
        confinement["reasons"].get("files").is_none(),
        "{confinement}"
    );
    assert_eq!(confinement["ipc"], "unavailable", "{confinement}");
    assert!(
        confinement["reasons"]["ipc"]
            .as_str()
            .is_some_and(|why| why.contains("restricted token")),
        "{confinement}"
    );
    assert_eq!(confinement["network"], network, "{confinement}");
    assert_eq!(
        confinement["mitigations"],
        json!({ "dynamic_code": "set", "image_load": "set", "extension_points": "set" }),
        "{confinement}"
    );
    let walk = &confinement["walk"];
    assert_eq!(walk["finished"], true, "{confinement}");
    assert_eq!(walk["refused"], 0, "{confinement}");
    assert!(walk.get("stopped").is_none(), "{confinement}");
}

/// Writes `confinement`, step 2's report as `hello` gave it, to the test's
/// own stderr, past the harness's capture, so the job's log shows it, and
/// appends it to the job's summary when CI has one (`$GITHUB_STEP_SUMMARY`):
/// a release copies it from either (RELEASING.md, freedom-ipfsd's 5a), so a
/// summary that can't take it fails the test.
fn summarize(process: &str, confinement: &Value) {
    use std::io::Write;
    let line = format!("freedom-ipfsd step-2 report, {process}: {confinement}");
    let _ = writeln!(std::io::stderr(), "{line}");
    let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") else {
        return;
    };
    let line = format!("`{line}`\n\n");
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .and_then(|mut file| file.write_all(line.as_bytes()))
        .expect("the job summary takes the report");
}

/// Whether main keeps `confinement` (freedom-browser's `validConfinement`,
/// `src/main/core/service-client.js` on `integration/rust-core`, lines
/// 659-713, as of 2026-12-04): a mechanism of 1-64 of `[a-z0-9+-]`; each of
/// `files`, `exec`, `ipc` and `network` one of its five statuses; at most 16
/// gaps, each 1-32 of `[a-z_]`; reasons an object whose properties' and
/// `resolution`'s and `memory_cap`'s reasons are strings; `resolution`
/// absent, null or one of its four; and `memory_cap`, where present, null
/// or a safe non-negative integer. Anything else (`walk`) it ignores.
fn valid_for_main(confinement: &Value) -> bool {
    let token = |text: &str, max: usize, allowed: fn(char) -> bool| {
        (1..=max).contains(&text.len()) && text.chars().all(allowed)
    };
    let Some(object) = confinement.as_object() else {
        return false;
    };
    let mechanism = object.get("mechanism").and_then(Value::as_str);
    if !mechanism.is_some_and(|mechanism| {
        token(mechanism, 64, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '+' || c == '-'
        })
    }) {
        return false;
    }
    const STATUSES: [&str; 5] = ["enforced", "partial", "unavailable", "blocked", "none"];
    for property in ["files", "exec", "ipc", "network"] {
        if !object
            .get(property)
            .and_then(Value::as_str)
            .is_some_and(|status| STATUSES.contains(&status))
        {
            return false;
        }
    }
    let gaps = object.get("gaps").cloned().unwrap_or_else(|| json!([]));
    if !gaps.as_array().is_some_and(|gaps| {
        gaps.len() <= 16
            && gaps.iter().all(|gap| {
                gap.as_str()
                    .is_some_and(|gap| token(gap, 32, |c| c.is_ascii_lowercase() || c == '_'))
            })
    }) {
        return false;
    }
    let reasons = object.get("reasons").cloned().unwrap_or_else(|| json!({}));
    let Some(reasons) = reasons.as_object() else {
        return false;
    };
    for name in [
        "files",
        "exec",
        "ipc",
        "network",
        "resolution",
        "memory_cap",
    ] {
        if reasons.get(name).is_some_and(|reason| !reason.is_string()) {
            return false;
        }
    }
    match object.get("resolution") {
        None | Some(Value::Null) => {}
        Some(resolution) => {
            if !resolution.as_str().is_some_and(|resolution| {
                ["system", "files_only", "resolv_conf", "fallback"].contains(&resolution)
            }) {
                return false;
            }
        }
    }
    match object.get("memory_cap") {
        None | Some(Value::Null) => true,
        Some(cap) => cap.as_u64().is_some_and(|cap| cap < (1 << 53)),
    }
}

/// The memory cap (design 0010, "The memory cap"), each process's: 2 GiB as
/// read back on Linux and Windows, and null on macOS, which has none, with
/// why.
fn memory_capped(confinement: &Value) {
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

/// At the confinement point the process has one thread, and holds stdio
/// and its lock: the ephemeral process, stdio alone.
#[cfg(all(feature = "testhooks", target_os = "linux"))]
#[test]
fn at_the_confinement_point_one_thread_holds_stdio_and_the_lock() {
    let point = [("FREEDOM_IPFSD_TEST_CONFINEMENT_POINT", "1")];
    let dirs = Dirs::new();
    let mut ipfsd = Ipfsd::persistent(&dirs, &point);
    ipfsd.hello();
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
    let stderr = ipfsd.stderr();
    let points = logged(&stderr, "confinement point");
    assert_eq!(points.len(), 1, "{stderr}");
    assert_eq!(points[0]["threads"], 1, "{stderr}");
    let descriptors = points[0]["descriptors"].as_array().unwrap();
    assert!(
        descriptors.len() == 1 && descriptors[0].as_str().unwrap().ends_with(".lock"),
        "{stderr}"
    );

    let mut ipfsd = Ipfsd::ephemeral(&point);
    ipfsd.hello();
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
    let stderr = ipfsd.stderr();
    let points = logged(&stderr, "confinement point");
    assert_eq!(points.len(), 1, "{stderr}");
    assert_eq!(points[0]["threads"], 1, "{stderr}");
    assert_eq!(points[0]["descriptors"], json!([]), "{stderr}");
}

/// Once confined, no thread kind the hook reaches reads a file outside the
/// grant, no program runs, and under `socks5` TCP reaches only the proxy's
/// port: the kernel refuses, whatever the service's own gate would do.
#[cfg(all(feature = "testhooks", target_os = "linux"))]
#[test]
fn once_confined_no_thread_reads_outside_and_nothing_runs() {
    let Some(abi) = landlock_abi() else {
        return;
    };
    let dirs = Dirs::new();
    // A sibling of the data directory: outside every grant.
    let canary = dirs.data.with_file_name("canary");
    std::fs::create_dir_all(canary.parent().unwrap()).unwrap();
    std::fs::write(&canary, b"canary").unwrap();
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let other_port = other.local_addr().unwrap().port().to_string();
    let env = [
        ("FREEDOM_IPFSD_TEST_CANARY", canary.to_str().unwrap()),
        ("FREEDOM_IPFSD_TEST_EXEC", "1"),
        ("FREEDOM_IPFSD_TEST_CONNECT", other_port.as_str()),
    ];
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut ipfsd = Ipfsd::persistent_on(&dirs, &socks5(proxy.local_addr().unwrap()), &env);
    ipfsd.hello();
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
    let stderr = ipfsd.stderr();
    let canaries = logged(&stderr, "canary");
    let threads: Vec<&str> = canaries
        .iter()
        .map(|line| line["thread"].as_str().unwrap())
        .collect();
    assert_eq!(
        threads.len(),
        3,
        "main, a runtime worker and a blocking-pool thread: {stderr}"
    );
    for line in &canaries {
        assert_eq!(line["read"], false, "{line}");
    }
    assert_eq!(logged(&stderr, "exec probe")[0]["ran"], false, "{stderr}");
    if abi >= 4 {
        assert_eq!(
            logged(&stderr, "connect probe")[0]["connected"],
            false,
            "{stderr}"
        );
    }
    assert_eq!(std::fs::read(&canary).unwrap(), b"canary");

    // The control: unconfined by `direct`'s network, the same port connects.
    let mut ipfsd = Ipfsd::ephemeral(&[("FREEDOM_IPFSD_TEST_CONNECT", other_port.as_str())]);
    ipfsd.hello();
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
    let stderr = ipfsd.stderr();
    assert_eq!(
        logged(&stderr, "connect probe")[0]["connected"],
        true,
        "{stderr}"
    );
}

/// Sets `path`'s DACL to grant the test's user alone, inheriting nothing:
/// what the restricted token's restricting SIDs (G, Users, Everyone) are
/// never granted, while the user, and so a process on step 1 alone, is.
#[cfg(windows)]
fn user_only(path: &std::path::Path) {
    use fc_sys::sandbox::acl::{self, Dacl, Inheritance, SecurityDescriptor, Update};
    use fc_sys::sandbox::token::{Token, access};
    let user = Token::open_process(access::QUERY)
        .unwrap()
        .user()
        .unwrap()
        .to_string_sid()
        .unwrap();
    let descriptor = SecurityDescriptor::from_sddl(&format!("D:P(A;;FA;;;{user})")).unwrap();
    let Dacl::Acl(dacl) = descriptor.dacl().unwrap() else {
        panic!("no DACL");
    };
    acl::set_path(
        path,
        &Update {
            dacl: Some((dacl, Inheritance::Protected)),
            ..Update::default()
        },
    )
    .unwrap();
}

/// On Windows, relaunched under the restricted token: once confined, no
/// thread kind the hook reaches (the main thread, a runtime worker, a
/// blocking-pool thread) reads a file beside the data directory that the
/// user alone is granted, which this test reads, and which the service
/// would read on step 1 alone. Nor can the service run `cmd.exe`, which
/// this test can: the relaunch's child-process policy refuses it first.
#[cfg(all(feature = "testhooks", windows))]
#[test]
fn once_confined_no_thread_reads_outside_and_cmd_exe_is_refused() {
    let control = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "exit 0"])
        .status()
        .unwrap();
    assert!(control.success());
    let dirs = Dirs::new();
    // A sibling of the data directory: outside every grant.
    let canary = dirs.data.with_file_name("canary");
    std::fs::create_dir_all(canary.parent().unwrap()).unwrap();
    std::fs::write(&canary, b"canary").unwrap();
    user_only(&canary);
    assert_eq!(std::fs::read(&canary).unwrap(), b"canary");
    let env = [
        ("FREEDOM_IPFSD_TEST_CANARY", canary.to_str().unwrap()),
        ("FREEDOM_IPFSD_TEST_EXEC", "1"),
    ];
    let mut ipfsd = Ipfsd::persistent(&dirs, &env);
    let hello = ipfsd.hello();
    step_2(&hello["result"]["confinement"], "none");
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
    let stderr = ipfsd.stderr();
    let canaries = logged(&stderr, "canary");
    // The worker's and the blocking pool's reports race: any order.
    let mut threads: Vec<&str> = canaries
        .iter()
        .map(|line| line["thread"].as_str().unwrap())
        .collect();
    threads.sort_unstable();
    assert_eq!(
        threads,
        ["blocking pool", "main", "runtime worker"],
        "{stderr}"
    );
    for line in &canaries {
        assert_eq!(line["read"], false, "{line}");
    }
    let probes = logged(&stderr, "exec probe");
    assert_eq!(probes.len(), 1, "{stderr}");
    assert_eq!(probes[0]["ran"], false, "{stderr}");
    // ERROR_CHILD_PROCESS_BLOCKED: the relaunch's child-process policy, in
    // front of the job's one-process limit (ERROR_NOT_ENOUGH_QUOTA, 1816,
    // on step 1 alone), as 0010's amendment found it (P4).
    assert_eq!(probes[0]["error"], 367, "{stderr}");
    assert_eq!(std::fs::read(&canary).unwrap(), b"canary");
}

/// On Windows, relaunched under the restricted token (S1-L): the system's
/// DNS configuration, which `direct`'s lookups ask, and NAT64 discovery's
/// resolvers are still read once confined, through `GetAdaptersAddresses`
/// and the Tcpip keys (0010's amendment: S0 breaks the first, Everyone
/// fixes it), and the servers each lists answer a query over UDP from the
/// confined process. Where the host is known to have resolvers (CI's
/// runners set `FC_NAT64_TEST_OS_RESOLVERS`), each lists one, and one of
/// them answers. The report names neither: on Windows it has no
/// `resolution`, and discovery's stats can't tell no resolver from one that
/// answered with no prefix. For both processes: the persistent one with its
/// data directory, the ephemeral one with no grant.
#[cfg(all(feature = "testhooks", windows))]
#[test]
fn once_confined_the_system_s_resolvers_are_read_and_answer() {
    let required = std::env::var_os("FC_NAT64_TEST_OS_RESOLVERS").is_some();
    let env = [
        ("FREEDOM_IPFSD_TEST_SYSTEM_DNS", "1"),
        ("FREEDOM_IPFSD_TEST_NAT64_OS", "1"),
    ];
    let dirs = Dirs::new();
    for (kind, mut ipfsd) in [
        ("persistent", Ipfsd::persistent(&dirs, &env)),
        ("ephemeral", Ipfsd::ephemeral(&env)),
    ] {
        let hello = ipfsd.hello();
        step_2(&hello["result"]["confinement"], "none");
        ipfsd.shutdown();
        assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0), "{kind}");
        let stderr = ipfsd.stderr();
        let dns = logged(&stderr, "system dns");
        assert_eq!(dns.len(), 1, "{kind}: {stderr}");
        let nat64 = logged(&stderr, "nat64 os resolvers");
        assert_eq!(nat64.len(), 1, "{kind}: {stderr}");
        let (dns, nat64) = (&dns[0], &nat64[0]);
        assert_eq!(nat64["unreadable"], 0, "{kind}: {nat64}");
        if required {
            assert_eq!(dns["source"], "system", "{kind}: {dns}");
            assert!(dns["servers"].as_u64().unwrap() >= 1, "{kind}: {dns}");
            assert!(dns["answered"].as_u64().unwrap() >= 1, "{kind}: {dns}");
            assert!(nat64["ask"].as_u64().unwrap() >= 1, "{kind}: {nat64}");
            assert!(nat64["answered"].as_u64().unwrap() >= 1, "{kind}: {nat64}");
        }
    }
}

/// A descriptor inherited at spawn: one re-exec drops it, and the service
/// starts. With the marker already the process's own, it is refused:
/// exit 77, before `ipfs.hello`, its kind logged.
#[cfg(target_os = "linux")]
#[test]
fn an_inherited_descriptor_is_dropped_by_one_re_exec_or_refused() {
    // A shell holds /dev/null on descriptor 3 without close-on-exec, then
    // execs the service, which keeps it.
    let spawn = |script: &str| {
        let mut command = std::process::Command::new("/bin/sh");
        command.arg("-c").arg(script).arg(BIN).args([
            "serve",
            "--ephemeral",
            "--network",
            "direct",
        ]);
        Ipfsd::spawn(command, &[])
    };
    let mut ipfsd = spawn(r#"exec 3</dev/null; exec "$0" "$@""#);
    assert_eq!(ipfsd.hello()["result"]["kind"], "ephemeral");
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
    let stderr = ipfsd.stderr();
    assert_eq!(
        logged(
            &stderr,
            "re-executed once at entry: descriptors were inherited"
        )
        .len(),
        1,
        "{stderr}"
    );

    let mut ipfsd = spawn(r#"export FREEDOM_SERVICE_REEXEC=$$; exec 3</dev/null; exec "$0" "$@""#);
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(77));
    let stderr = ipfsd.stderr();
    let refused = logged(&stderr, "confinement refused the process");
    assert_eq!(refused.len(), 1, "{stderr}");
    let reason = refused[0]["reason"].as_str().unwrap();
    assert!(reason.contains("descriptor 3 (device)"), "{reason}");
}
