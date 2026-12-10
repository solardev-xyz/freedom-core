//! Fault injection for the integration tests (design 0007, Testing: "test
//! hooks behind a cargo feature"). **Only with the `testhooks` feature, in a
//! debug or test build:** without it every hook is a no-op and no variable
//! is read, and a release build with it doesn't compile.
//!
//! - **Holds** wait until a file exists at `<path>`, for at most 30 s, so
//!   the test decides when held work goes on. A confined process sees the
//!   file only where its confinement grants it: the persistent process's
//!   data directory. The ephemeral process is granted none, so its holds
//!   end only at the 30 s, which suits a hold the test never releases.
//!   - `FREEDOM_IPFSD_TEST_HOLD_TEARDOWN=until:<path>` holds each instance's
//!     teardown: the instance runs an untracked job on its runtime's
//!     blocking pool, as a library's would be (reqwest's `getaddrinfo`),
//!     which waits for the instance to be cancelled, logs `test hook: a
//!     teardown is held`, then waits for the file. Only the join of the
//!     instance's runtime waits for it, so quiescence comes once the file
//!     exists.
//!   - `FREEDOM_IPFSD_TEST_HOLD_START=until:<path>` holds each
//!     `ipfs.start`'s job before its build, before it opens its store.
//!   - `FREEDOM_IPFSD_TEST_HOLD_START=after:<path>` holds each
//!     `ipfs.start`'s job once its build has returned, before it looks at
//!     its fence, and logs `test hook: a start's build has returned` first.
//!     A start the test fences meanwhile has only its teardown left inside
//!     the 5 s bound the fence armed once the file exists.
//! - `FREEDOM_IPFSD_TEST_START_DEADLINE_MS` replaces `ipfs.start`'s 10 s
//!   deadline.
//! - `FREEDOM_IPFSD_TEST_PANIC=start` panics in each `ipfs.start`'s job,
//!   with a payload that names a path, as a fault in the service's own work
//!   would.
//! - `FREEDOM_IPFSD_TEST_MEMORY_BUDGET` replaces the process's memory budget
//!   (bytes), so a test can fill it.
//! - `FREEDOM_IPFSD_TEST_STREAM_MEMORY_WAIT_MS` replaces the 10 s a
//!   stream's next fetch waits for memory.
//! - `FREEDOM_IPFSD_TEST_MEMORY_MARGIN_MS` replaces the 50 ms before a
//!   head's deadline at which a request's wait for memory gives up, still at
//!   most half way to the deadline: a test can leave its `busy` room to be
//!   queued in time on a loaded machine.
//! - `FREEDOM_IPFSD_TEST_HTML_PREFETCH_ASSETS` turns upstream's HTML
//!   prefetch on (off by default, as 0007 keeps it), for that many assets,
//!   one at a time: background work, to fill an instance's background queue.
//! - `FREEDOM_IPFSD_TEST_PROGRESS_COUNTS=1` adds `test_progress` to each
//!   `ipfs.stats` reply, in either process: how many targets and events the
//!   instance's recorder and the process's default recorder hold, so a test
//!   can tell what was recorded, and where, even where `progress` is null.
//! - `FREEDOM_IPFSD_TEST_HANDLED_FILE=<path>` appends each request's ID to
//!   the file once the service has handled it on the reader thread (its
//!   reply queued, or its work started): a test can wait for the reader
//!   without reading stdout.
//! - `FREEDOM_IPFSD_TEST_REQUEST_HOOKS=1` lets an `ipfs.request`'s own
//!   headers ask for a fault in its work, so one process can serve held,
//!   panicking and ordinary requests side by side:
//!   - `x-freedom-test-hold: head` holds the work before it asks the
//!     gateway, and `body` once its head is queued, before its body, until
//!     the work is cancelled (as any await in it is);
//!   - `x-freedom-test-panic: request` panics in the work before it asks
//!     the gateway, and `body` once its head is queued, with a payload that
//!     names a path: as a fault inside freedom-ipfs on a request's task
//!     would.
//!
//! Out of memory (design 0010, Tests, "The memory cap"; 0007, Testing):
//! - `FREEDOM_IPFSD_TEST_MEMORY_CAP_HEADROOM=<bytes>` lowers the memory cap
//!   the process confines itself with to that much above the private
//!   writable memory it uses then (`VmData`, what `RLIMIT_DATA` counts), on
//!   Linux. `confinement.memory_cap` reports it as read back. Elsewhere it
//!   changes nothing.
//! - `FREEDOM_IPFSD_TEST_OUT_OF_MEMORY` acts in each `ipfs.start`'s build,
//!   once its store has opened, or in `ipfs.stats`, or (`exhaust`) first
//!   thing in `serve`:
//!   - `fill`: a memory store opens with its page cap lifted and its hot
//!     cache off, and is filled with distinct 64 KiB blocks, at most 1 GiB,
//!     before the instance is built, until SQLite can't allocate. It logs
//!     `test hook: filling the store` first, and `test hook: the store never
//!     ran out` if it didn't. A put's error goes where the store's open
//!     error goes.
//!   - `allocate`: one Rust allocation of 1 GiB, which past a lowered cap
//!     aborts the process.
//!   - `open`: the store's open fails with an out-of-memory error, and
//!     `stats`: `ipfs.stats`'s store figures do (`CoreError::OutOfMemory`
//!     in a `StoreError`), as an out-of-memory SQLite reports without its
//!     allocator failing would.
//!   - `exhaust`: `open`'s error, with the heap exhausted first, under a
//!     lowered cap, first thing in `serve`, once confined and before
//!     logging's writer, the runtime or any other thread starts
//!     ([`exhaust_heap_first`]): the error is built, `test hook: exhausting
//!     the heap` logged with the cap read back (and, on Linux, the
//!     process's thread count, `/proc/self/task`), then Rust allocations
//!     are taken until none of 16 bytes or more is left
//!     (`try_reserve_exact`, which fails without aborting), and kept. A
//!     static line says whether a 64-byte one then fails (`test hook: the
//!     heap is exhausted`), and the error goes the store's open error's way
//!     out ([`crate::oom::exit_on`], `At::StoreOpen`), which must then
//!     allocate nothing. With one thread, nothing else can need memory
//!     meanwhile: in the start's build, where it ran before, the runtime's
//!     threads and the start's own tasks could, and a thread's allocation
//!     or start could end the process first. `open` covers the store's open
//!     itself.
//!
//!   In `fill` and `allocate` nothing else in the process should allocate
//!   meanwhile: the tests run them under `socks5`, where no NAT64 discovery
//!   runs.
//! - `FREEDOM_IPFSD_TEST_SQLITE_FIRST=1` opens and closes a memory store on
//!   the main thread before `main` installs the out-of-memory hook, so the
//!   hook comes too late and is refused (exit 77).
//!
//! Confinement (design 0010, Tests):
//! - `FREEDOM_IPFSD_TEST_CONFINEMENT_POINT=1` logs, at the confinement
//!   point, the process's thread count and what each descriptor above stderr
//!   is (its `/proc/self/fd` link: a test may log a path).
//! - `FREEDOM_IPFSD_TEST_CANARY=<path>` reads the file once confined, from
//!   the main thread, a runtime worker and a blocking-pool thread, and logs
//!   whether each read it.
//! - `FREEDOM_IPFSD_TEST_EXEC=1` tries to run `/bin/sh` (`cmd.exe` on
//!   Windows) once confined, and logs whether it ran, or the spawn's error.
//! - `FREEDOM_IPFSD_TEST_CONNECT=<port>` tries TCP to `127.0.0.1:<port>`
//!   once confined.
//! - `FREEDOM_IPFSD_TEST_SYSTEM_DNS=1` logs, once confined, where the
//!   process's DNS configuration came from (`source`: `system`, `fallback`
//!   with its `reason`, or `none` in `socks5` mode) and how many
//!   nameservers it lists, and asks each one once for `ipv4only.arpa`'s
//!   AAAA records over UDP (fc-nat64's query), counting those that
//!   answered: on Windows that configuration is the system's, read through
//!   `GetAdaptersAddresses`, which the report doesn't name.
//! - `FREEDOM_IPFSD_TEST_NAT64_OS=1` logs, once confined, what NAT64
//!   discovery's OS source lists now (`Discovery::os_source`, whatever
//!   `FREEDOM_IPFSD_TEST_NAT64_RESOLVERS` says): the resolvers to ask, the
//!   unaskable and the unreadable, and asks each of the first once, as
//!   above. Discovery's own stats can't tell an OS that lists no resolver
//!   from resolvers that answered with no prefix.
//! - `FREEDOM_IPFSD_TEST_RESOLV_CONF=<path>` reads the process's DNS
//!   configuration from that file, once confined and at every later read,
//!   as `/etc/resolv.conf` is read (Unix). With
//!   `FREEDOM_IPFSD_TEST_DNS_PORT=<port>`, a parsed file's nameservers are
//!   asked on that port, which a resolv.conf can't name, so a fixture server
//!   needs no privileged port; the report still says what the parse gave.
//! - `FREEDOM_IPFSD_TEST_DNS_SERVERS=<path>` reads it from a file of
//!   `address:port` lines instead, on every OS, each server asked with a
//!   1 s timeout: a fixture configuration Windows can follow too. With
//!   `FREEDOM_IPFSD_TEST_DNS_DEFAULT_TIMEOUTS` set, its servers are asked
//!   with the resolver's default timeouts instead (5 s a try, two more
//!   tries), as a resolv.conf with no `options` line has them.
//! - `FREEDOM_IPFSD_TEST_DNS_REREAD_MS=<ms>` reads it again that long after
//!   the last read, in place of 30 s (0: before every lookup).

// The hooks are for debug and test builds only: some take a `direct`
// instance's address table away (FREEDOM_IPFSD_TEST_DIRECT_UNCHECKED), or
// choose who discovery asks (FREEDOM_IPFSD_TEST_NAT64_RESOLVERS), and others
// let a request's own headers hold or panic its work. build.rs refuses the
// feature in any release-profile or optimized build, by Cargo's profile, not
// by `debug_assertions` (CI checks both ways in).

use std::time::Duration;

use freedom_ipfs_gateway::{GatewayCoreRequest, Instance};
use freedom_ipfs_store::{SqliteBlockStore, StoreError, StoreOptions};

#[cfg(feature = "testhooks")]
fn millis(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

/// How long a hold waits for its file at most.
#[cfg(feature = "testhooks")]
const HOLD_GIVE_UP: Duration = Duration::from_secs(30);

/// A hold variable's file, if its value is `<at>:<path>`.
#[cfg(feature = "testhooks")]
fn hold(name: &str, at: &str) -> Option<std::path::PathBuf> {
    let value = std::env::var(name).ok()?;
    let path = value.strip_prefix(at)?.strip_prefix(':')?;
    Some(std::path::PathBuf::from(path))
}

/// Waits until a file exists at `path`, or [`HOLD_GIVE_UP`] has passed.
#[cfg(feature = "testhooks")]
fn until_released(path: &std::path::Path) {
    let give_up = std::time::Instant::now() + HOLD_GIVE_UP;
    while !path.exists() && std::time::Instant::now() < give_up {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// At the confinement point: logs the thread count and the descriptors
/// above stderr, when asked (`FREEDOM_IPFSD_TEST_CONFINEMENT_POINT`).
pub fn at_confinement_point() {
    #[cfg(all(feature = "testhooks", target_os = "linux"))]
    if std::env::var_os("FREEDOM_IPFSD_TEST_CONFINEMENT_POINT").is_some() {
        let threads = std::fs::read_dir("/proc/self/task").map_or(0, Iterator::count);
        let listing = format!("/proc/{}/fd", std::process::id());
        let descriptors: Vec<String> = std::fs::read_dir("/proc/self/fd")
            .map(|dir| {
                dir.filter_map(Result::ok)
                    .filter(|entry| {
                        entry
                            .file_name()
                            .to_str()
                            .and_then(|name| name.parse::<i32>().ok())
                            .is_some_and(|fd| fd > 2)
                    })
                    .filter_map(|entry| std::fs::read_link(entry.path()).ok())
                    .map(|target| target.to_string_lossy().into_owned())
                    // The listing's own descriptor.
                    .filter(|target| *target != listing)
                    .collect()
            })
            .unwrap_or_default();
        fc_service::log::info(
            "confinement point",
            serde_json::json!({ "threads": threads, "descriptors": descriptors }),
        );
    }
}

/// Once confined, with the runtime built: the canary, exec, connect, DNS
/// and NAT64 probes the variables ask for, each result logged. `dns` is the
/// process's DNS configuration, as read once confined.
pub fn after_confinement(runtime: &tokio::runtime::Handle, dns: Option<&crate::dns::Dns>) {
    #[cfg(feature = "testhooks")]
    {
        use serde_json::json;
        if let Some(canary) = std::env::var_os("FREEDOM_IPFSD_TEST_CANARY") {
            let canary = std::path::PathBuf::from(canary);
            let read = |path: &std::path::Path| std::fs::read(path).is_ok();
            let (sent, results) = std::sync::mpsc::channel();
            sent.send(("main", read(&canary))).ok();
            let (worker, blocking) = (sent.clone(), sent.clone());
            let path = canary.clone();
            drop(runtime.spawn(async move {
                worker.send(("runtime worker", read(&path))).ok();
            }));
            let path = canary.clone();
            drop(runtime.spawn_blocking(move || {
                blocking.send(("blocking pool", read(&path))).ok();
            }));
            drop(sent);
            for _ in 0..3 {
                if let Ok((thread, read)) = results.recv_timeout(Duration::from_secs(10)) {
                    fc_service::log::info("canary", json!({ "thread": thread, "read": read }));
                }
            }
        }
        if std::env::var_os("FREEDOM_IPFSD_TEST_EXEC").is_some() {
            let (program, args) = if cfg!(windows) {
                ("cmd.exe", ["/d", "/c", "exit 0"].as_slice())
            } else {
                ("/bin/sh", ["-c", "exit 0"].as_slice())
            };
            let status = std::process::Command::new(program).args(args).status();
            fc_service::log::info(
                "exec probe",
                json!({
                    "ran": status.is_ok(),
                    "error": status.as_ref().err().and_then(std::io::Error::raw_os_error),
                }),
            );
        }
        if let Some(port) = std::env::var("FREEDOM_IPFSD_TEST_CONNECT")
            .ok()
            .and_then(|port| port.parse::<u16>().ok())
        {
            let connected = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                Duration::from_secs(5),
            )
            .is_ok();
            fc_service::log::info(
                "connect probe",
                json!({ "port": port, "connected": connected }),
            );
        }
        if std::env::var_os("FREEDOM_IPFSD_TEST_SYSTEM_DNS").is_some() {
            use freedom_ipfs_gateway::net::DnsSource;
            let (source, reason) = match dns.map(|dns| &dns.source) {
                None => ("none", None),
                Some(DnsSource::System) => ("system", None),
                Some(DnsSource::Fallback(why)) => ("fallback", Some(why.to_string())),
                Some(DnsSource::Custom) => ("custom", None),
                Some(_) => ("other", None),
            };
            let servers = dns
                .map(|dns| dns.shared.current().servers())
                .unwrap_or_default();
            let (answered, failures) = asked(&servers);
            fc_service::log::info(
                "system dns",
                json!({
                    "source": source,
                    "reason": reason,
                    "servers": servers.len(),
                    "answered": answered,
                    "failures": failures,
                }),
            );
        }
        if std::env::var_os("FREEDOM_IPFSD_TEST_NAT64_OS").is_some() {
            use fc_nat64::resolvers::Learned;
            let learned: Vec<Learned> = (crate::nat64::Discovery::os_source())()
                .into_iter()
                .map(|listed| listed.resolver)
                .collect();
            let ask: Vec<std::net::SocketAddr> = learned
                .iter()
                .filter_map(|resolver| match resolver {
                    Learned::Ask(addr) => Some(*addr),
                    _ => None,
                })
                .collect();
            let count = |kind: fn(&Learned) -> bool| learned.iter().filter(|r| kind(r)).count();
            let (answered, failures) = asked(&ask);
            fc_service::log::info(
                "nat64 os resolvers",
                json!({
                    "ask": ask.len(),
                    "unaskable": count(|r| matches!(r, Learned::Unaskable(_))),
                    "unreadable": count(|r| matches!(r, Learned::Unreadable)),
                    "answered": answered,
                    "failures": failures,
                }),
            );
        }
    }
    let _ = (runtime, dns);
}

/// Asks each of `servers` once for `ipv4only.arpa`'s AAAA records over UDP
/// (fc-nat64's query: two sends, a second each), all at once: how many
/// answered (`NOERROR` or `NXDOMAIN`, with or without a prefix), and why
/// each other one didn't, a fixed name.
#[cfg(feature = "testhooks")]
fn asked(servers: &[std::net::SocketAddr]) -> (usize, Vec<&'static str>) {
    /// Every send allowed: a probe's own query, outside discovery.
    struct Open;
    impl fc_nat64::query::Gate for Open {
        fn run(&self, send: &dyn Fn() -> std::io::Result<usize>) -> Option<std::io::Result<usize>> {
            Some(send())
        }
    }
    let results: Vec<Result<(), &'static str>> = std::thread::scope(|scope| {
        let asking: Vec<_> = servers
            .iter()
            .zip(0x5a00_u16..)
            .map(|(server, id)| {
                scope.spawn(move || {
                    fc_nat64::query::ask(*server, id, Duration::from_secs(1), 2, &Open)
                        .map(drop)
                        .map_err(|failure| failure.as_str())
                })
            })
            .collect();
        asking
            .into_iter()
            .map(|asked| asked.join().unwrap_or(Err("panicked")))
            .collect()
    });
    let answered = results.iter().filter(|result| result.is_ok()).count();
    let failures = results.into_iter().filter_map(Result::err).collect();
    (answered, failures)
}

/// Holds the instance's teardown, as
/// `FREEDOM_IPFSD_TEST_HOLD_TEARDOWN=until:<path>` says.
#[cfg(feature = "testhooks")]
pub fn hold_teardown(instance: &Instance) {
    let Some(release) = hold("FREEDOM_IPFSD_TEST_HOLD_TEARDOWN", "until") else {
        return;
    };
    let cancelled = instance.context().cancellation_token().clone();
    // Untracked: the runtime's own blocking pool, not a counted region.
    drop(instance.context().handle().spawn_blocking(move || {
        while !cancelled.is_cancelled() {
            std::thread::sleep(Duration::from_millis(10));
        }
        fc_service::log::info("test hook: a teardown is held", serde_json::json!({}));
        until_released(&release);
    }));
}

#[cfg(not(feature = "testhooks"))]
pub fn hold_teardown(_instance: &Instance) {}

/// Records that the service has handled request `id`, if a test asks
/// (`FREEDOM_IPFSD_TEST_HANDLED_FILE`): one line per request.
pub fn handled(id: u64) {
    #[cfg(feature = "testhooks")]
    if let Some(path) = std::env::var_os("FREEDOM_IPFSD_TEST_HANDLED_FILE") {
        use std::io::Write;
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{id}");
        }
    }
    let _ = id;
}

/// What `instance`'s recorder and the process's default recorder hold, if
/// a test asks (`FREEDOM_IPFSD_TEST_PROGRESS_COUNTS=1`).
pub fn progress_counts(
    instance: &freedom_ipfs_gateway::progress::ProgressRecorder,
) -> Option<serde_json::Value> {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_IPFSD_TEST_PROGRESS_COUNTS").is_some() {
        let counts = |recorder: &freedom_ipfs_gateway::progress::ProgressRecorder| {
            let snapshot = serde_json::to_value(recorder.snapshot()).unwrap_or_default();
            serde_json::json!({ "active_count": snapshot["active_count"],
                "event_count": snapshot["event_count"] })
        };
        let default = freedom_ipfs_gateway::progress::default_recorder();
        return Some(
            serde_json::json!({ "instance": counts(instance), "default": counts(&default) }),
        );
    }
    let _ = instance;
    None
}

/// NAT64 discovery's resolvers: the OS's (`None`), unless a test names its
/// own in `FREEDOM_IPFSD_TEST_NAT64_RESOLVERS`, comma-separated: each a
/// socket address to ask, or anything else, which is a resolver that can't
/// be asked. Empty is none, so discovery knows no prefix at once.
pub fn nat64_source() -> Option<crate::nat64::Source> {
    #[cfg(feature = "testhooks")]
    if let Ok(list) = std::env::var("FREEDOM_IPFSD_TEST_NAT64_RESOLVERS") {
        use fc_nat64::resolvers::{Learned, Listed};
        // No adapter: each is a group of its own, as on Linux.
        let learned: Vec<Listed> = list
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| match item.parse() {
                Ok(addr) => Learned::Ask(addr),
                Err(_) => Learned::Unaskable(item.to_string()),
            })
            .map(Listed::from)
            .collect();
        return Some(std::sync::Arc::new(move || learned.clone()));
    }
    None
}

/// A `direct` instance's address table: `checked`, unless a test turns it
/// off (`FREEDOM_IPFSD_TEST_DIRECT_UNCHECKED`), for providers on loopback.
pub fn direct_addresses(
    checked: freedom_ipfs_gateway::net::Addresses,
) -> freedom_ipfs_gateway::net::Addresses {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_IPFSD_TEST_DIRECT_UNCHECKED").is_some() {
        return freedom_ipfs_gateway::net::Addresses::Unchecked;
    }
    checked
}

/// What reads the process's DNS configuration, at the start and every
/// time after (`dns.rs`).
pub type DnsReader = Box<dyn Fn() -> freedom_ipfs_gateway::net::DnsConfig + Send + Sync>;

/// The process's DNS reader and its timing from the test hooks; `None`
/// for the system's reader, every 30 s:
/// - `FREEDOM_IPFSD_TEST_RESOLV_CONF`: a fixture resolv.conf (Unix), read
///   as the system's at every read, its parsed nameservers asked on
///   `FREEDOM_IPFSD_TEST_DNS_PORT` when that is set;
/// - `FREEDOM_IPFSD_TEST_DNS_SERVERS`: a file of `address:port` lines (every
///   OS), read at every read, each a nameserver asked over UDP and TCP, with
///   a 1 s timeout and one attempt (with
///   `FREEDOM_IPFSD_TEST_DNS_DEFAULT_TIMEOUTS`, the resolver's defaults:
///   5 s and two more tries); a missing file, or one with no such line,
///   names none, a read the configuration ignores;
/// - `FREEDOM_IPFSD_TEST_DNS_REREAD_MS`: how long after the last read a
///   lookup reads again, in place of 30 s, for whichever reader.
pub fn dns() -> Option<(DnsReader, freedom_ipfs_gateway::net::Timing)> {
    #[cfg(feature = "testhooks")]
    {
        use freedom_ipfs_gateway::net::{DnsConfig, Timing};
        let mut timing = Timing::default();
        let interval = millis("FREEDOM_IPFSD_TEST_DNS_REREAD_MS");
        if let Some(ms) = interval {
            timing.interval = Duration::from_millis(ms);
        }
        #[cfg(unix)]
        if let Some(path) = std::env::var_os("FREEDOM_IPFSD_TEST_RESOLV_CONF") {
            use freedom_ipfs_gateway::net::DnsSource;
            let port = std::env::var("FREEDOM_IPFSD_TEST_DNS_PORT")
                .ok()
                .and_then(|port| port.parse::<u16>().ok());
            let path = std::path::PathBuf::from(path);
            let reader = move || {
                let parsed = DnsConfig::from_resolv_conf(&path);
                match port {
                    Some(port) if parsed.source() == &DnsSource::System => parsed.with_port(port),
                    _ => parsed,
                }
            };
            return Some((Box::new(reader), timing));
        }
        if let Some(path) = std::env::var_os("FREEDOM_IPFSD_TEST_DNS_SERVERS") {
            let path = std::path::PathBuf::from(path);
            let defaults = std::env::var_os("FREEDOM_IPFSD_TEST_DNS_DEFAULT_TIMEOUTS").is_some();
            return Some((Box::new(move || servers_file(&path, defaults)), timing));
        }
        if interval.is_some() {
            return Some((Box::new(DnsConfig::system), timing));
        }
    }
    None
}

/// The configuration a `FREEDOM_IPFSD_TEST_DNS_SERVERS` file names now
/// ([`dns`]): with a 1 s timeout and one attempt, or with `defaults`, the
/// resolver's own.
#[cfg(feature = "testhooks")]
fn servers_file(path: &std::path::Path, defaults: bool) -> freedom_ipfs_gateway::net::DnsConfig {
    use freedom_ipfs_gateway::net::DnsConfig;
    use freedom_ipfs_gateway::net::resolve::compatible_options;
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let servers = text
        .lines()
        .filter_map(|line| line.trim().parse::<std::net::SocketAddr>().ok())
        .map(|addr| {
            let mut server = NameServerConfig::udp_and_tcp(addr.ip());
            for connection in &mut server.connections {
                connection.port = addr.port();
            }
            server
        })
        .collect();
    let mut options = compatible_options();
    if !defaults {
        options.timeout = Duration::from_secs(1);
        options.attempts = 1;
    }
    DnsConfig::custom(
        ResolverConfig::from_parts(None, Vec::new(), servers),
        options,
    )
}

/// The process's memory budget: `default`, unless a test replaces it.
pub fn memory_budget(default: usize) -> usize {
    #[cfg(feature = "testhooks")]
    if let Some(bytes) = millis("FREEDOM_IPFSD_TEST_MEMORY_BUDGET") {
        return usize::try_from(bytes).unwrap_or(default);
    }
    default
}

/// How long a stream's next fetch waits for memory: `default`, unless a
/// test replaces it.
pub fn stream_memory_wait(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_IPFSD_TEST_STREAM_MEMORY_WAIT_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// How long before a head's deadline a request's wait for memory gives
/// up: `default`, unless a test replaces it.
pub fn memory_margin(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_IPFSD_TEST_MEMORY_MARGIN_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// The instance's gateway configuration, with HTML prefetch on if a test
/// asks for it.
pub fn gateway_config(
    config: freedom_ipfs_gateway::GatewayConfig,
) -> freedom_ipfs_gateway::GatewayConfig {
    #[cfg(feature = "testhooks")]
    if let Some(assets) = millis("FREEDOM_IPFSD_TEST_HTML_PREFETCH_ASSETS") {
        let assets = usize::try_from(assets).unwrap_or(0);
        return config.with_html_prefetch(freedom_ipfs_gateway::GatewayHtmlPrefetchConfig::new(
            assets,
            64 << 10,
            1,
        ));
    }
    config
}

/// Holds an `ipfs.start`'s job before its build, as
/// `FREEDOM_IPFSD_TEST_HOLD_START=until:<path>` says.
pub fn before_build() {
    #[cfg(feature = "testhooks")]
    if let Some(release) = hold("FREEDOM_IPFSD_TEST_HOLD_START", "until") {
        until_released(&release);
    }
}

/// Holds an `ipfs.start`'s job once its build has returned, before it
/// looks at its fence, as `FREEDOM_IPFSD_TEST_HOLD_START=after:<path>`
/// says.
pub fn at_build_end() {
    #[cfg(feature = "testhooks")]
    if let Some(release) = hold("FREEDOM_IPFSD_TEST_HOLD_START", "after") {
        fc_service::log::info(
            "test hook: a start's build has returned",
            serde_json::json!({}),
        );
        until_released(&release);
    }
}

/// `ipfs.start`'s deadline: `default`, unless a test replaces it.
pub fn start_deadline(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_IPFSD_TEST_START_DEADLINE_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// Where in a request's work a hook acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Before it asks the gateway.
    Request,
    /// Once its head is queued, before its body.
    Body,
}

/// What a request's test headers ask of its work: nothing, without the
/// feature or `FREEDOM_IPFSD_TEST_REQUEST_HOOKS`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestHooks {
    hold: Option<Phase>,
    panic: Option<Phase>,
}

impl RequestHooks {
    /// Read from `request`'s headers, once, before its work starts.
    pub fn of(request: &GatewayCoreRequest) -> RequestHooks {
        #[cfg(feature = "testhooks")]
        if std::env::var("FREEDOM_IPFSD_TEST_REQUEST_HOOKS").is_ok_and(|on| on == "1") {
            let phase = |name: &str| match request
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
            {
                Some("head" | "request") => Some(Phase::Request),
                Some("body") => Some(Phase::Body),
                _ => None,
            };
            return RequestHooks {
                hold: phase("x-freedom-test-hold"),
                panic: phase("x-freedom-test-panic"),
            };
        }
        let _ = request;
        RequestHooks::default()
    }

    /// Acts at `phase`: holds the work until it is cancelled, or panics.
    pub async fn at(&self, phase: Phase) {
        if self.panic == Some(phase) {
            #[allow(clippy::panic)]
            {
                panic!("test panic in a request: SECRET /ipfs/bafy/home/user/.config/Freedom");
            }
        }
        if self.hold == Some(phase) {
            std::future::pending::<()>().await;
        }
    }
}

/// Panics at `point` if `FREEDOM_IPFSD_TEST_PANIC` names it.
pub fn panic_at(point: &str) {
    #[cfg(feature = "testhooks")]
    if std::env::var("FREEDOM_IPFSD_TEST_PANIC").is_ok_and(|wanted| wanted == point) {
        #[allow(clippy::panic)]
        {
            panic!("test panic at {point}: SECRET /home/user/.config/Freedom/ipfs-data");
        }
    }
    let _ = point;
}

/// Before `main` installs the out-of-memory hook: SQLite used first, if a
/// test asks (`FREEDOM_IPFSD_TEST_SQLITE_FIRST`), so the hook is refused.
/// On the main thread, which is still the only one: the store opens and
/// closes, and starts no thread.
pub fn sqlite_first() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_IPFSD_TEST_SQLITE_FIRST").is_some()
        && let Ok(store) = SqliteBlockStore::in_memory(1 << 20)
    {
        let _ = store.close(Duration::from_secs(1));
    }
}

/// The process's private writable memory now, in bytes: `VmData` in
/// `/proc/self/status`, what `RLIMIT_DATA` counts.
#[cfg(all(feature = "testhooks", target_os = "linux"))]
fn vm_data() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kib: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("VmData:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

/// The confinement policy, with its memory cap lowered to a headroom above
/// what the process uses now, if a test asks
/// (`FREEDOM_IPFSD_TEST_MEMORY_CAP_HEADROOM`; Linux).
pub fn memory_cap(policy: &mut fc_service::confine::Policy) {
    #[cfg(all(feature = "testhooks", target_os = "linux"))]
    if let Some(headroom) = millis("FREEDOM_IPFSD_TEST_MEMORY_CAP_HEADROOM")
        && let Some(used) = vm_data()
    {
        policy.memory_cap = Some(used.saturating_add(headroom));
    }
    let _ = policy;
}

/// What `FREEDOM_IPFSD_TEST_OUT_OF_MEMORY` asks for, if it is `mode`.
#[cfg(feature = "testhooks")]
fn out_of_memory(mode: &str) -> bool {
    std::env::var("FREEDOM_IPFSD_TEST_OUT_OF_MEMORY").is_ok_and(|wanted| wanted == mode)
}

/// The out-of-memory error the hooks inject: one the store's
/// `is_out_of_memory` recognizes, as an `SQLITE_NOMEM` it reports.
#[cfg(feature = "testhooks")]
fn injected() -> StoreError {
    StoreError::Core(freedom_ipfs_core::CoreError::OutOfMemory(
        "test hook".to_owned(),
    ))
}

/// A memory store's options: `options`, or, for the `fill` hook, its page
/// cap lifted and its hot cache off, so that SQLite's pages hold the
/// blocks' only copies.
pub fn memory_store(options: StoreOptions) -> StoreOptions {
    #[cfg(feature = "testhooks")]
    if out_of_memory("fill") {
        return StoreOptions {
            max_bytes: u64::MAX,
            hot_cache_bytes: Some(0),
            max_page_count: None,
            ..options
        };
    }
    options
}

/// A start's store, once opened: as it is, or filled, or an out-of-memory
/// error, as `FREEDOM_IPFSD_TEST_OUT_OF_MEMORY` asks.
pub fn store_opened(store: SqliteBlockStore) -> Result<SqliteBlockStore, StoreError> {
    #[cfg(feature = "testhooks")]
    {
        /// The fill's blocks, and the most of them: 1 GiB.
        const BLOCK: usize = 64 << 10;
        const MAX_BLOCKS: u64 = 1 << 14;
        if out_of_memory("open") {
            return Err(injected());
        }
        if out_of_memory("allocate") {
            drop(std::hint::black_box(vec![0u8; 1 << 30]));
        }
        if out_of_memory("fill") {
            #[cfg(target_os = "linux")]
            let used = vm_data();
            #[cfg(not(target_os = "linux"))]
            let used: Option<u64> = None;
            fc_service::log::info(
                "test hook: filling the store",
                serde_json::json!({ "vm_data": used }),
            );
            // One buffer for every block, its first bytes making each
            // distinct: the store's own allocations are a few small ones
            // per put, so SQLite's meet the cap first.
            let mut data = vec![0u8; BLOCK];
            for i in 0..MAX_BLOCKS {
                data[..8].copy_from_slice(&i.to_be_bytes());
                let cid = freedom_ipfs_core::cid_from_data(freedom_ipfs_core::CODEC_RAW, &data);
                store.put_block(&cid, &data)?;
            }
            fc_service::log::info("test hook: the store never ran out", serde_json::json!({}));
        }
    }
    Ok(store)
}

/// First thing in `serve`, once confined and before logging's writer, the
/// runtime or any other thread starts: the heap exhausted under the
/// lowered cap, then the store's open's way out given its out-of-memory
/// error, if asked (`FREEDOM_IPFSD_TEST_OUT_OF_MEMORY=exhaust`). That ends
/// the process with 71; should it return, `serve` goes on, and the first
/// allocation aborts.
///
/// Nothing but this thread may need memory meanwhile, so it runs while the
/// process has no other: a thread that starts, or allocates, under the
/// exhausted cap ends the process its own way before the way out can. For
/// the same reason, the stack the way out will run on is committed first.
pub fn exhaust_heap_first(confinement: &serde_json::Value) {
    #[cfg(feature = "testhooks")]
    if out_of_memory("exhaust") {
        // Built while there is memory: nothing after the exhaustion may
        // allocate.
        let error = injected();
        #[cfg(target_os = "linux")]
        let threads = std::fs::read_dir("/proc/self/task")
            .ok()
            .map(Iterator::count);
        #[cfg(not(target_os = "linux"))]
        let threads: Option<usize> = None;
        // Before `log::init`: written at once, on this thread.
        fc_service::log::info(
            "test hook: exhausting the heap",
            serde_json::json!({
                "memory_cap": confinement["memory_cap"],
                "threads": threads,
            }),
        );
        commit_stack();
        let exhausted = exhaust_heap();
        let line: &[u8] = if exhausted {
            b"test hook: the heap is exhausted\n"
        } else {
            b"test hook: the heap is not exhausted\n"
        };
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line);
        crate::oom::exit_on(&error, crate::oom::At::StoreOpen);
    }
    #[cfg(not(feature = "testhooks"))]
    let _ = confinement;
}

/// Commits 64 KiB of this thread's stack below the caller's frame, many
/// times what the way out and its write take from it.
#[cfg(feature = "testhooks")]
#[inline(never)]
fn commit_stack() {
    let mut below = [0u8; 64 << 10];
    std::hint::black_box(&mut below);
}

/// Takes Rust allocations, halving their size from 64 MiB to 16 bytes, until
/// none is left, and leaks them: `try_reserve_exact` fails without aborting.
/// Whether a 64-byte allocation then fails too. Under a lowered cap only:
/// without one it would take the address space.
#[cfg(feature = "testhooks")]
fn exhaust_heap() -> bool {
    let mut size = 64usize << 20;
    while size >= 16 {
        loop {
            let mut hoard = Vec::<u8>::new();
            if hoard.try_reserve_exact(size).is_err() {
                break;
            }
            std::mem::forget(hoard);
        }
        size /= 2;
    }
    Vec::<u8>::new().try_reserve_exact(64).is_err()
}

/// `ipfs.stats`'s store figures: `figures`, or an out-of-memory error, as
/// `FREEDOM_IPFSD_TEST_OUT_OF_MEMORY=stats` asks.
pub fn store_figures(figures: Result<(u64, u64), StoreError>) -> Result<(u64, u64), StoreError> {
    #[cfg(feature = "testhooks")]
    if out_of_memory("stats") {
        return Err(injected());
    }
    figures
}
