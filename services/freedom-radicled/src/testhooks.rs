//! Fault injection for the integration tests (design 0008, "Rust tests
//! through the binary, with test hooks behind a feature"). **Only with the
//! `testhooks` feature, in a debug or test build:** without it every hook
//! is a no-op and no variable is read, and a release build with it doesn't
//! compile: build.rs refuses the feature in any release-profile or optimized
//! build, by Cargo's profile, not by `debug_assertions`.
//!
//! - `FREEDOM_RADICLED_TEST_IDENTITY_DEADLINE_MS` replaces the 30 s within
//!   which `rad.identity` must follow `rad.hello`'s reply.
//! - `FREEDOM_RADICLED_TEST_RECONCILE_CUTOFF_MS` replaces the 240 s after
//!   `rad.reconcile`'s admission past which no unit starts.
//! - `FREEDOM_RADICLED_TEST_UNIT_LIMIT_MS` replaces a repair unit's 30 s.
//! - `FREEDOM_RADICLED_TEST_HANG_UNIT=<kind>` makes the first repair unit of
//!   that kind (`cache`, `namespace`, … as heartwood's driver names them)
//!   never return, once its watchdog is armed: a unit that hangs. With
//!   `FREEDOM_RADICLED_TEST_HANG_LIMIT_MS`, units of that kind alone get that
//!   limit; every other unit keeps its own (30 s, or the one above). So a
//!   test can end the hung unit quickly while every unit before it, however
//!   much a slow runner's disk slows its fsyncs, still returns within its
//!   limit: the bound that fires is the hung unit's.
//! - `FREEDOM_RADICLED_TEST_THREADS=1` logs, at the confinement point, how
//!   many threads the process has (`/proc/self/task`), and what each
//!   descriptor above stderr is (its `/proc/self/fd` link: a test may log a
//!   path). Linux only.
//! - `FREEDOM_RADICLED_TEST_OBJECT_CACHE=1` logs, once libgit2's object
//!   cache should be off, whether it keeps what a repository loads
//!   (`libgit2's object cache`, with `on`: [`crate::reads::object_cache_on`]).
//! - `FREEDOM_RADICLED_TEST_START_DEADLINE_MS` replaces `rad.start`'s 30 s.
//! - `FREEDOM_RADICLED_TEST_SHUTDOWN_WITHIN_MS` replaces how long the stop
//!   takes, the pools' drain and then the node's ([`crate::node`]'s 3 s).
//! - `FREEDOM_RADICLED_TEST_STOP_NODE=1` asks the node to stop right after
//!   `rad.start` has answered, behind the stop's back: the node thread ends,
//!   and the node's watch finds it, or the stop does, as a request before
//!   its own (libradicle's `Asked::Earlier`).
//! - `FREEDOM_RADICLED_TEST_HOLD_DOWN=1` holds the node's watch once it has
//!   published `Down`, before it claims exit 70: it logs `test hook: the
//!   watch holds the node down` and never goes on, so only a stop that takes
//!   the `Down` node can end the process with 70.
//! - `FREEDOM_RADICLED_TEST_HOLD_LOOK=<ms>` holds each of the node's
//!   watch's looks at its peers that many milliseconds, with the node held
//!   shared, before it asks heartwood ([`crate::node`]), logging `test
//!   hook: the watch's look holds the node`: a look the stop meets.
//! - `FREEDOM_RADICLED_TEST_WEDGE_REACTOR=<path>` wedges the node's
//!   reactor (#340): while a file exists at `<path>`, each ask of the
//!   node's dial gate, which heartwood makes on its reactor's thread before
//!   a dial, holds that thread until the file is gone, or for 60 s, then
//!   goes on as the gate would ([`routing`]), each hold logging `test hook:
//!   the gate holds the reactor`. Arming it once the node runs leaves the
//!   start alone; a dial then wedges it (`rad.connect_seeds` of a seed).
//! - `FREEDOM_RADICLED_TEST_SLOW_GATE=<ms>@<first>-<last>` slows the node's
//!   reactor over a gossip burst (#612): each ask of the node's dial gate
//!   about an address whose port is in `<first>..=<last>` holds the
//!   reactor's thread `<ms>` milliseconds, then goes on as the gate would
//!   ([`routing`]), each logging `test hook: the gate takes its time` with
//!   the port. heartwood asks the gate of each address a peer's node
//!   announcement carries as it takes it into its address book, on the
//!   reactor's thread, so each seed's announcement in the burst takes that
//!   long, as each took in a release build before heartwood #36 (the
//!   proof of work it computed on receipt, about 70 ms). A debug build
//!   hashes with trivial parameters, so it has no such cost of its own.
//! - `FREEDOM_RADICLED_TEST_WORK_DEADLINE_MS` replaces the read pool's and
//!   the write queue's 60 s deadlines. With
//!   `FREEDOM_RADICLED_TEST_WORK_DEADLINE_FROM=<path>` it replaces them
//!   only for the requests admitted once a file exists at `<path>`, so that
//!   a test's setup isn't timed by the deadline it tests.
//! - `FREEDOM_RADICLED_TEST_BUDGET=<bytes>` replaces the output budget's
//!   256 MiB. A reservation that has to wait for it logs `test hook: a
//!   reservation waits for the budget` as it first waits, with the
//!   budget's lock held ([`crate::output`]): a request sent once the line
//!   is logged reserves after it.
//! - `FREEDOM_RADICLED_TEST_HOLD_WORK` holds a pooled method's work, which
//!   this build doesn't serve yet, in its slot before it answers: with `1`
//!   until its token is cancelled (main's cancel, its deadline or the stop),
//!   or for 30 s, and with `deaf` for 30 s whatever its token, as a call
//!   that doesn't check it. Each logs `test hook: work holds its slot`.
//!   `rad.remove_repo`'s, `rad.write`'s and `rad.unseed`'s work is held so
//!   too, with the node held, before its mutation starts ([`crate::quarantine`],
//!   [`crate::writes`]), and `rad.read`'s past its fence, before its build
//!   reserves anything ([`crate::reads`]); `rad.quarantine_list`'s isn't.
//! - `FREEDOM_RADICLED_TEST_HOLD_WRITE` acts on a write just past its
//!   mutation start, before libradicle's call (`rad.write`, `rad.unseed`,
//!   `rad.remove_repo`), logging `test hook: the write has started`: with a
//!   number, it holds it that many milliseconds whatever its token, as a
//!   libradicle call that doesn't check it; with `until:<path>`, it holds
//!   it, whatever its token, until a file exists at `<path>` or for 30 s,
//!   so that the test releases it (a path the confinement grants: in the
//!   service's own `HOME`); with `panic`, it panics there. With
//!   `after:<path>` it lets the call run, however long it takes, and holds
//!   the write once the call has returned, before its outcome is marked
//!   and answered, logging `test hook: libradicle's call has returned`,
//!   until a file exists at `<path>` or for 30 s. Once the call has
//!   returned and the write's outcome is marked and answered, it logs
//!   `test hook: the write has returned`, so that a test waits for the
//!   write's end instead of guessing how long a write takes.
//! - `FREEDOM_RADICLED_TEST_HOLD_READ=until:<path>` holds two reads where
//!   `rad.unseed` meets them (#338), until a file exists at `<path>` or for
//!   30 s, logging `test hook: the read holds` with its `op`: `node_info`
//!   between its steps, once the listing's identity check has returned and
//!   before the listing ([`crate::reads`]), and `repo_info` inside its
//!   step, with the node held shared, before libradicle's call. While it is
//!   set, `rad.unseed` logs `test hook: the unseed waits for the node` just
//!   before it waits to hold the node exclusively ([`crate::writes`]).
//! - `FREEDOM_RADICLED_TEST_HOLD_REPAIR` holds each turn of an online
//!   repair, with the node held shared, just before its unit, whatever the
//!   stop, as a slow unit holds the writer ([`crate::repair`]): with a
//!   number, that many milliseconds; with `until:<path>`, until a file
//!   exists at `<path>` or for 30 s. Each logs `test hook: a repair turn
//!   holds the node`. Once the writer has recorded the repair's end, done
//!   or abandoned, so that the repository's COB reads no longer count it
//!   ([`crate::pools`]), it logs `test hook: the repair's end is recorded`:
//!   `an online repair is done` comes a moment before, from the repair's
//!   last turn, so a COB read sent on that line alone can still be
//!   `stopped`. `0` holds nothing, for this line alone.
//! - `FREEDOM_RADICLED_TEST_NETWORK_SLACK_MS` replaces the 30 s a network
//!   operation's deadline adds to its `timeout_ms` ([`crate::network`]).
//! - `FREEDOM_RADICLED_TEST_CLONE=<JSON>` replaces libradicle's clone, past
//!   the clone's start, by a scripted one that reaches no one
//!   ([`scripted_clone`]): `{ "failures": N, "reason": "…", "repeat": R,
//!   "then": "ok" | "fail" | "timeout" | "busy" | "hold" | "deaf" | "until",
//!   "hold_ms": M, "release": "<path>" }`. It logs `test hook: the clone
//!   starts` with its budget (`budget_ms`, libradicle's `overall_timeout`
//!   as the service passes it). It emits `resolving` for N + 1 candidates,
//!   and for each of the N `connecting`, `fetching` and `peer-failed` with
//!   the reason repeated R times (1 by default), as fast as it can, looking
//!   at its token before each candidate as libradicle does; it logs `test
//!   hook: the clone has emitted its failures`. Then `ok` emits the last
//!   candidate's `connecting` and `fetching` and succeeds, and `fail` fails
//!   as libradicle's `FetchFailed` with the reason. `timeout` emits them
//!   too and answers libradicle's `Timeout`, as a clone whose budget ran
//!   out in its last fetch does, and `busy` answers its `CloneBusy` for
//!   that fetch, as with `CLONE_WAIT_LIMIT` of the clones' calls waiting
//!   on the node. `hold` waits for its
//!   token, at most 30 s. `deaf` waits M milliseconds, and `until` until a
//!   file exists at the path or 30 s, whatever the token: each then emits
//!   the last candidate's `connecting` and `fetching`, and is cancelled if
//!   its token is, else succeeds. The three log `test hook: the clone
//!   holds` as they begin. The terminal event follows as libradicle's
//!   `clone_repo_with` emits it, and once the clone has answered it logs
//!   `test hook: the clone has answered`.
//! - `FREEDOM_RADICLED_TEST_IMPORT_LIMIT_MS` replaces the import process's
//!   300 s for `rad.import_repo` from its admission ([`crate::import`]).
//! - `FREEDOM_RADICLED_TEST_HOLD_IMPORT=<stage>@<hold>` holds the import at
//!   `<stage>`: `admitted`, on its thread before the roots are found again
//!   and libradicle's checks and the start; `verified`, once the roots are
//!   found again and match, just before libradicle opens the working copy;
//!   `start`, just past its start, before libradicle's call; or
//!   `created`, `fetched`, `signed`, `seeded` or `moved` (the repository in
//!   place, before the storage directory's flush), each once libradicle has
//!   done that durable step. `<hold>` is a number of milliseconds,
//!   `until:<path>` (until a file exists there, or 30 s), or `panic`. While
//!   it is set, each stage reached logs `test hook: the import reached a
//!   stage`, and the held one `test hook: the import holds at a stage`,
//!   each with its `stage`.
//! - `FREEDOM_RADICLED_TEST_HOLD_CONFINE=until:<path>` holds the process
//!   at its confinement point, after the import's roots are found and
//!   checked and before the rules, until a file exists at `<path>` or for
//!   30 s, logging `test hook: the confinement point holds`: still the one
//!   thread, opening nothing, so a test can change the source there.
//! - `FREEDOM_RADICLED_TEST_HOLD_END=until:<path>` holds the import
//!   process's end, once it has closed an import not yet started to any
//!   start, until a file exists at `<path>` or for 4 s (within the
//!   connection's 5 s exit), logging `test hook: the end holds`: the
//!   process lives on while the import's thread meets the closed start.
//! - `FREEDOM_RADICLED_TEST_PROBE_READ=<path>`,
//!   `FREEDOM_RADICLED_TEST_PROBE_DIAL=<ip:port>` and, on Unix,
//!   `FREEDOM_RADICLED_TEST_PROBE_UNIX=<path>`: once `rad.import_repo` is
//!   admitted, confined, the import's thread reads the file, connects over
//!   TCP, or connects to the Unix socket, and logs `test hook: probe` with
//!   what it tried and whether it worked (`ok`, else the error's kind), so
//!   that a test shows what confinement refuses. `serve` runs the same
//!   probes once confined, on its main thread, after logging starts and
//!   before the connection ([`at_serving`]).
//! - `FREEDOM_RADICLED_TEST_PROBE_RESOLVE=1` and
//!   `FREEDOM_RADICLED_TEST_PROBE_RESOLVERS=1`, two more of those probes:
//!   the first resolves `localhost`, the one name it ever resolves, through
//!   the system's resolver as `direct` mode's dial gate does (std's
//!   `to_socket_addrs`, which is `getaddrinfo`: on Windows, the DNS Client
//!   service), and logs the addresses; the second lists the resolvers NAT64
//!   discovery would ask, from the OS's configuration
//!   ([`crate::nat64::Discovery::os_source`]: on Windows,
//!   `GetAdaptersAddresses` and the registry), asking none, and logs them.
//!   So a test shows what the restricted token leaves working (design
//!   0010's 2026-12-03 amendment: S1, for these two), and neither reaches
//!   off this host.
//! - `FREEDOM_RADICLED_TEST_MEMORY_CAP=<bytes>` replaces the memory cap's
//!   2 GiB in the service's policy and the import process's
//!   ([`crate::confine`]; design 0010, "The memory cap"), so that a test
//!   reaches it: confinement sets it, reads it back and reports it as it
//!   does the cap.
//! - `FREEDOM_RADICLED_TEST_ALLOCATE=<bytes>` makes `rad.identity`'s
//!   handler allocate that many bytes through Rust's allocator before
//!   anything else ([`crate::steps`]): past the memory cap, Rust's
//!   allocator aborts the process, and nothing is answered.
//! - `FREEDOM_RADICLED_TEST_EXHAUST_HEAP=1` makes `serve`, first thing once
//!   confined, before logging's writer or any other thread starts
//!   ([`exhaust_heap`]), make libgit2's `GIT_ERROR_NOMEMORY` as
//!   libradicle's `Error::Git`, log `test hook: exhausting the heap` with
//!   the memory cap read back (and, on Linux, the process's thread count,
//!   `/proc/self/task`), then take every block the allocator will still
//!   give, with fallible reservations, down to a byte (at most 4 GiB,
//!   should no cap be in place), write a fixed line saying whether a 64-byte
//!   reservation then fails, and ask the backstop about the error
//!   ([`crate::oom::check`]) with the heap exhausted: it must end the
//!   process with 71 and its fixed line, allocating nothing. With one
//!   thread, nothing else can need memory meanwhile. (In `rad.identity`'s
//!   handler, where it ran before, a thread still starting, `rad.hello`'s
//!   identity watchdog, could end the process first, its own way.)
//! - `FREEDOM_RADICLED_TEST_READ_ERROR=<class>` makes every `rad.read`'s
//!   build return libgit2's error of that class, as libradicle's
//!   `Error::Git`, before it reads anything ([`crate::reads`]): `nomemory`
//!   (`GIT_ERROR_NOMEMORY`, as zlib's out of memory comes back from a
//!   stream), which ends the process with 71 unanswered ([`crate::oom`]),
//!   or `zlib` (`GIT_ERROR_ZLIB`, as a corrupt object's inflate comes
//!   back), which is the read's `failed`.
//! - `FREEDOM_RADICLED_TEST_SQLITE_HEAP_LIMIT=<bytes>` lowers SQLite's hard
//!   heap limit, the process's, from its build's 256 MiB
//!   (`.cargo/config.toml`, `SQLITE_MAX_MEMORY`), once `serve` is confined
//!   and before the connection: `PRAGMA hard_heap_limit` on a connection of
//!   its own, which can only lower it. It logs `test hook: SQLite's heap
//!   limit` with the limit read back. So a test reaches the limit with a
//!   small sort.
//! - With `FREEDOM_RADICLED_TEST_HOLD_WRITE` or
//!   `FREEDOM_RADICLED_TEST_HOLD_REPAIR` set, the stop logs `test hook: the
//!   stop has fenced the pools` once every pool is fenced, before their
//!   drain ([`crate::pools`]): a test that releases held work only then
//!   knows the stop met it.
//!
//! **One hold on the node per thread** ([`Holding`]): in a build with the
//! feature, a thread that takes the node through `crate::node::Handle`
//! while it holds it panics, before it waits for the lock. Such a second
//! hold deadlocks once `rad.unseed` waits between the two (#338,
//! [`crate::node`]); this finds it in any test that runs the step, with no
//! writer to meet it.
//!
//! **Hermetic by construction:** a build with the feature never reaches
//! off this host, whatever a test asks of it.
//! - **The node's dial gate** ([`dial_gate`]) holds the service's own gate
//!   to loopback. An address off this host that the service's policy would
//!   let the node dial, or take into its address book, ends the process at
//!   once with a message naming it, before any socket: exit 101, as a
//!   failed test ends. What the policy refuses stays refused. In `direct`
//!   mode no name is resolved at all, so no DNS query leaves: a name is
//!   refused before the system's resolver sees it. In `socks5` mode names
//!   go to the proxy, which must be on loopback, as must its answers to be
//!   let through.
//! - **NAT64 discovery** ([`nat64_source`]) asks only the resolvers a test
//!   names in `FREEDOM_RADICLED_TEST_NAT64_RESOLVERS` (comma-separated
//!   socket addresses, each on loopback; anything else is a resolver that
//!   can't be asked), and none by default.

use std::time::Duration;

#[cfg(feature = "testhooks")]
fn millis(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

/// How long `rad.identity` may take after `rad.hello`'s reply.
pub fn identity_deadline(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_IDENTITY_DEADLINE_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// How long after `rad.reconcile`'s admission units may start.
pub fn reconcile_cutoff(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_RECONCILE_CUTOFF_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// A repair unit's time limit.
pub fn unit_limit(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_UNIT_LIMIT_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// The time limit of a repair unit of `kind`, whose units otherwise get
/// `limit`: the hung kind's own, if asked.
pub fn unit_limit_of(kind: &str, limit: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if std::env::var("FREEDOM_RADICLED_TEST_HANG_UNIT").is_ok_and(|hang| hang == kind)
        && let Some(ms) = millis("FREEDOM_RADICLED_TEST_HANG_LIMIT_MS")
    {
        return Duration::from_millis(ms);
    }
    #[cfg(not(feature = "testhooks"))]
    let _ = kind;
    limit
}

/// As a repair unit of `kind` starts, its watchdog armed: hangs, if asked.
pub fn at_unit_start(kind: &str) {
    #[cfg(feature = "testhooks")]
    if std::env::var("FREEDOM_RADICLED_TEST_HANG_UNIT").is_ok_and(|hang| hang == kind) {
        loop {
            std::thread::park();
        }
    }
    #[cfg(not(feature = "testhooks"))]
    let _ = kind;
}

/// At the confinement point: holds the process there, single-threaded and
/// opening nothing, if asked; then logs the process's thread count when
/// asked.
pub fn at_confinement_point() {
    #[cfg(feature = "testhooks")]
    if let Some(release) = std::env::var("FREEDOM_RADICLED_TEST_HOLD_CONFINE")
        .ok()
        .and_then(|hold| hold.strip_prefix("until:").map(str::to_owned))
    {
        fc_service::log::info(
            "test hook: the confinement point holds",
            serde_json::json!({}),
        );
        until_released(&release);
    }
    #[cfg(all(feature = "testhooks", target_os = "linux"))]
    if std::env::var_os("FREEDOM_RADICLED_TEST_THREADS").is_some() {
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

/// Once libgit2's object cache should be off: logs whether it is, when
/// asked.
pub fn object_cache() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_OBJECT_CACHE").is_some() {
        let on = crate::reads::object_cache_on().map_err(|e| e.to_string());
        fc_service::log::info(
            "libgit2's object cache",
            serde_json::json!({ "on": on.as_ref().ok(), "error": on.as_ref().err() }),
        );
    }
}

/// How long `rad.start` may take.
pub fn start_deadline(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_START_DEADLINE_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// How long the shutdown waits for the node to stop.
pub fn shutdown_within(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_SHUTDOWN_WITHIN_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// The read pool's and the write queue's deadline, for a request admitted
/// now.
pub fn work_deadline(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_WORK_DEADLINE_MS")
        && std::env::var_os("FREEDOM_RADICLED_TEST_WORK_DEADLINE_FROM")
            .is_none_or(|from| std::path::Path::new(&from).exists())
    {
        return Duration::from_millis(ms);
    }
    default
}

/// The memory cap in the confinement policy.
pub fn memory_cap(default: u64) -> u64 {
    #[cfg(feature = "testhooks")]
    if let Some(bytes) = millis("FREEDOM_RADICLED_TEST_MEMORY_CAP") {
        return bytes;
    }
    default
}

/// At `rad.identity`'s handler: allocates the bytes asked, through Rust's
/// allocator, and holds them until it returns, if asked.
pub fn allocate() {
    #[cfg(feature = "testhooks")]
    if let Some(bytes) =
        millis("FREEDOM_RADICLED_TEST_ALLOCATE").and_then(|bytes| usize::try_from(bytes).ok())
    {
        fc_service::log::info(
            "test hook: an allocation",
            serde_json::json!({ "bytes": bytes }),
        );
        // Past the cap, the allocator's failure aborts here.
        let held: Vec<u8> = Vec::with_capacity(bytes);
        fc_service::log::info(
            "test hook: the allocation was made",
            serde_json::json!({ "bytes": held.capacity() }),
        );
    }
}

/// First thing in `serve`, once confined and before logging's writer or
/// any other thread starts: the heap exhausted under the cap, then the
/// backstop asked about libgit2's out of memory, if asked
/// (`FREEDOM_RADICLED_TEST_EXHAUST_HEAP`). The backstop ends the process
/// with 71; should it return, `serve` goes on, and the first allocation
/// aborts.
///
/// Nothing but this thread may need memory meanwhile, so it runs while the
/// process has no other: a thread that starts, or grows its stack, under
/// the exhausted cap ends the process its own way before the backstop can.
/// For the same reason, the stack the backstop will run on is committed
/// first: Windows commits a thread's stack as it grows, against the job's
/// limit. In production the backstop's thread has already grown it
/// deeper, in the native call whose error the backstop meets.
pub fn exhaust_heap(confinement: &serde_json::Value) {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_EXHAUST_HEAP").is_some() {
        use radicle::git::raw::{Error, ErrorClass, ErrorCode};
        use std::io::Write as _;
        // Made while the heap has room: libgit2's error holds its message.
        let error = libradicle::Error::Git(Error::new(
            ErrorCode::GenericError,
            ErrorClass::NoMemory,
            "test hook: out of memory",
        ));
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
        exhaust();
        // Fixed, unformatted, and written straight to stderr: nothing here
        // allocates.
        let line: &[u8] = if Vec::<u8>::new().try_reserve_exact(64).is_err() {
            b"{\"level\":\"info\",\"msg\":\"test hook: the heap is exhausted\"}\n"
        } else {
            b"{\"level\":\"info\",\"msg\":\"test hook: the heap is not exhausted\"}\n"
        };
        let _ = std::io::stderr().write_all(line);
        crate::oom::check(&error);
    }
    #[cfg(not(feature = "testhooks"))]
    let _ = confinement;
}

/// Commits 64 KiB of this thread's stack below the caller's frame, many
/// times what the backstop and its write take from it.
#[cfg(feature = "testhooks")]
#[inline(never)]
fn commit_stack() {
    let mut below = [0u8; 64 << 10];
    std::hint::black_box(&mut below);
}

/// Takes every block the allocator still gives, each size from 1 GiB
/// halved down to a byte, with fallible reservations, which return an
/// error rather than abort, and keeps them: at most 4 GiB in all.
#[cfg(feature = "testhooks")]
fn exhaust() {
    const MOST: usize = 4 << 30;
    let mut size = 1 << 30;
    let mut taken = 0usize;
    while size > 0 && taken < MOST {
        let mut block: Vec<u8> = Vec::new();
        if block.try_reserve_exact(size).is_ok() {
            taken += size;
            // Held for the process's life: the heap stays exhausted.
            std::mem::forget(block);
        } else {
            size /= 2;
        }
    }
}

/// libgit2's error for a `rad.read`'s build to return in place of its
/// read, if asked.
pub fn read_error() -> Option<libradicle::Error> {
    #[cfg(feature = "testhooks")]
    if let Ok(asked) = std::env::var("FREEDOM_RADICLED_TEST_READ_ERROR") {
        use radicle::git::raw::{Error, ErrorClass, ErrorCode};
        let class = match asked.as_str() {
            "nomemory" => ErrorClass::NoMemory,
            "zlib" => ErrorClass::Zlib,
            _ => return None,
        };
        return Some(libradicle::Error::Git(Error::new(
            ErrorCode::GenericError,
            class,
            "test hook: libgit2's error",
        )));
    }
    None
}

/// The output budget's size.
pub fn budget(default: u64) -> u64 {
    #[cfg(feature = "testhooks")]
    if let Some(bytes) = millis("FREEDOM_RADICLED_TEST_BUDGET") {
        return bytes;
    }
    default
}

/// Holds a pooled method's work in its slot, if asked: until `cancel` is
/// cancelled, or whatever it is.
pub fn hold_work(cancel: &libradicle::CancelToken) {
    #[cfg(feature = "testhooks")]
    if let Some(hold) = std::env::var_os("FREEDOM_RADICLED_TEST_HOLD_WORK") {
        let deaf = hold == "deaf";
        fc_service::log::info("test hook: work holds its slot", serde_json::json!({}));
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while std::time::Instant::now() < until && (deaf || !cancel.is_cancelled()) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    #[cfg(not(feature = "testhooks"))]
    let _ = cancel;
}

/// Holds the calling thread until a file exists at `release`, or for 30 s.
#[cfg(feature = "testhooks")]
fn until_released(release: &str) {
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < until && !std::path::Path::new(release).exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Just past a write's mutation start: holds it, or panics, if asked.
// The panic is the fault this hook injects, and only with the feature.
#[allow(clippy::panic)]
pub fn at_write_start() {
    #[cfg(feature = "testhooks")]
    if let Ok(hold) = std::env::var("FREEDOM_RADICLED_TEST_HOLD_WRITE") {
        fc_service::log::info("test hook: the write has started", serde_json::json!({}));
        if hold == "panic" {
            panic!("test hook: a panic past the write's start");
        }
        if let Some(release) = hold.strip_prefix("until:") {
            until_released(release);
        } else if let Ok(ms) = hold.parse() {
            std::thread::sleep(Duration::from_millis(ms));
        }
    }
}

/// Once a write's libradicle call has returned, before its outcome is
/// marked and answered: holds it, if asked (`after:<path>`).
pub fn at_write_call_end() {
    #[cfg(feature = "testhooks")]
    if let Ok(hold) = std::env::var("FREEDOM_RADICLED_TEST_HOLD_WRITE")
        && let Some(release) = hold.strip_prefix("after:")
    {
        fc_service::log::info(
            "test hook: libradicle's call has returned",
            serde_json::json!({}),
        );
        until_released(release);
    }
}

/// A write's end, past its start, once its outcome is marked and answered:
/// logs it, if `FREEDOM_RADICLED_TEST_HOLD_WRITE` is set.
pub fn at_write_end() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_HOLD_WRITE").is_some() {
        fc_service::log::info("test hook: the write has returned", serde_json::json!({}));
    }
}

#[cfg(feature = "testhooks")]
thread_local! {
    /// Whether this thread holds the node through `crate::node::Handle`.
    static HOLDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A thread's hold on the node through `crate::node::Handle`, taken
/// before its lock is waited for and let go of with it (see the module's
/// doc). Without the feature it counts nothing.
pub struct Holding(());

impl Holding {
    /// The calling thread's hold. With the feature, a thread that holds
    /// the node already panics here, before it waits for the lock.
    // The panic is how a test finds the second hold, and only with the
    // feature.
    #[allow(clippy::panic)]
    pub fn take() -> Holding {
        #[cfg(feature = "testhooks")]
        if HOLDING.with(|holding| holding.replace(true)) {
            panic!("test hook: a thread took the node while it held it (#338)");
        }
        Holding(())
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        #[cfg(feature = "testhooks")]
        HOLDING.with(|holding| holding.set(false));
    }
}

/// Where `rad.unseed` meets read `op`: holds it, if asked.
pub fn hold_read(op: &str) {
    #[cfg(feature = "testhooks")]
    if let Ok(hold) = std::env::var("FREEDOM_RADICLED_TEST_HOLD_READ")
        && let Some(release) = hold.strip_prefix("until:")
    {
        fc_service::log::info("test hook: the read holds", serde_json::json!({ "op": op }));
        until_released(release);
    }
    #[cfg(not(feature = "testhooks"))]
    let _ = op;
}

/// Just before `rad.unseed` waits to hold the node exclusively: logs it,
/// if `FREEDOM_RADICLED_TEST_HOLD_READ` is set.
pub fn at_unseed_wait() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_HOLD_READ").is_some() {
        fc_service::log::info(
            "test hook: the unseed waits for the node",
            serde_json::json!({}),
        );
    }
}

/// Before an online repair's unit, with the node held: holds it, if asked.
pub fn hold_repair_turn() {
    #[cfg(feature = "testhooks")]
    if let Ok(hold) = std::env::var("FREEDOM_RADICLED_TEST_HOLD_REPAIR") {
        fc_service::log::info(
            "test hook: a repair turn holds the node",
            serde_json::json!({}),
        );
        if let Some(release) = hold.strip_prefix("until:") {
            until_released(release);
        } else if let Ok(ms) = hold.parse() {
            std::thread::sleep(Duration::from_millis(ms));
        }
    }
}

/// Once the writer has recorded an online repair's end, done or
/// abandoned: logs it, if `FREEDOM_RADICLED_TEST_HOLD_REPAIR` is set.
pub fn at_repair_end() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_HOLD_REPAIR").is_some() {
        fc_service::log::info(
            "test hook: the repair's end is recorded",
            serde_json::json!({}),
        );
    }
}

/// As a reservation first waits for the output budget, with its lock
/// held: logs it, if `FREEDOM_RADICLED_TEST_BUDGET` is set.
pub fn at_budget_wait() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_BUDGET").is_some() {
        fc_service::log::info(
            "test hook: a reservation waits for the budget",
            serde_json::json!({}),
        );
    }
}

/// The stop, once every pool is fenced and before their drain: logs it,
/// if `FREEDOM_RADICLED_TEST_HOLD_WRITE` or
/// `FREEDOM_RADICLED_TEST_HOLD_REPAIR` is set.
pub fn at_fence() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_HOLD_WRITE").is_some()
        || std::env::var_os("FREEDOM_RADICLED_TEST_HOLD_REPAIR").is_some()
    {
        fc_service::log::info(
            "test hook: the stop has fenced the pools",
            serde_json::json!({}),
        );
    }
}

/// What a network operation's deadline adds to its `timeout_ms`.
pub fn network_slack(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_NETWORK_SLACK_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// A scripted clone of `rid`, in place of libradicle's, if one is asked
/// for (see the module's doc): its result, its events emitted as
/// libradicle's `clone_repo_with` emits them. `None` otherwise.
pub fn scripted_clone(
    rid: radicle::prelude::RepoId,
    policy: &libradicle::FetchPolicy,
    cancel: &libradicle::CancelToken,
    emit: &mut dyn FnMut(libradicle::Progress),
) -> Option<Result<(), libradicle::Error>> {
    #[cfg(feature = "testhooks")]
    if let Ok(spec) = std::env::var("FREEDOM_RADICLED_TEST_CLONE") {
        fc_service::log::info(
            "test hook: the clone starts",
            serde_json::json!({
                "budget_ms": u64::try_from(policy.overall_timeout.as_millis()).unwrap_or(u64::MAX),
            }),
        );
        let result = scripted::run(&spec, rid, cancel, emit);
        emit(match &result {
            Ok(()) => libradicle::Progress::Done,
            Err(libradicle::Error::Cancelled) => libradicle::Progress::Cancelled,
            Err(e) => libradicle::Progress::Failed {
                reason: e.to_string(),
            },
        });
        return Some(result);
    }
    #[cfg(not(feature = "testhooks"))]
    let _ = (rid, policy, cancel, emit);
    None
}

/// A clone's end, once it has answered: logs it, if a scripted clone is
/// asked for.
pub fn at_clone_end() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_CLONE").is_some() {
        fc_service::log::info("test hook: the clone has answered", serde_json::json!({}));
    }
}

#[cfg(feature = "testhooks")]
mod scripted {
    use std::time::{Duration, Instant};

    use libradicle::{CancelToken, Progress};
    use radicle::prelude::RepoId;
    use serde::Deserialize;

    /// The script (see the module's doc).
    #[derive(Deserialize)]
    struct Script {
        failures: usize,
        #[serde(default)]
        reason: String,
        #[serde(default)]
        repeat: Option<usize>,
        then: String,
        #[serde(default)]
        hold_ms: u64,
        #[serde(default)]
        release: Option<String>,
    }

    const NID: &str = "z6MkScriptedSeedScriptedSeedScriptedSeedScripted";

    fn candidate(index: usize, total: usize, emit: &mut dyn FnMut(Progress)) {
        emit(Progress::Connecting {
            nid: NID.to_owned(),
            addr: format!("127.0.0.1:{}", 40000 + index),
            index,
            total,
        });
        emit(Progress::Fetching {
            nid: NID.to_owned(),
            index,
            total,
        });
    }

    pub fn run(
        spec: &str,
        rid: RepoId,
        cancel: &CancelToken,
        emit: &mut dyn FnMut(Progress),
    ) -> Result<(), libradicle::Error> {
        let script: Script = serde_json::from_str(spec)
            .map_err(|e| libradicle::Error::FetchFailed(rid, format!("a bad script: {e}")))?;
        let reason = script.reason.repeat(script.repeat.unwrap_or(1));
        let total = script.failures + 1;
        emit(Progress::Resolving { candidates: total });
        for index in 1..=script.failures {
            if cancel.is_cancelled() {
                return Err(libradicle::Error::Cancelled);
            }
            candidate(index, total, emit);
            emit(Progress::PeerFailed {
                nid: NID.to_owned(),
                index,
                total,
                reason: reason.clone(),
            });
        }
        fc_service::log::info(
            "test hook: the clone has emitted its failures",
            serde_json::json!({}),
        );
        let until = Instant::now() + Duration::from_secs(30);
        let wait = |done: &dyn Fn() -> bool| {
            fc_service::log::info("test hook: the clone holds", serde_json::json!({}));
            while Instant::now() < until && !done() {
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        match script.then.as_str() {
            "ok" => {
                candidate(total, total, emit);
                Ok(())
            }
            "fail" => Err(libradicle::Error::FetchFailed(rid, reason)),
            "timeout" => {
                candidate(total, total, emit);
                Err(libradicle::Error::Timeout(rid))
            }
            "busy" => {
                candidate(total, total, emit);
                Err(libradicle::Error::CloneBusy {
                    call: "fetch",
                    waiting: libradicle::CLONE_WAIT_LIMIT,
                })
            }
            "hold" => {
                wait(&|| cancel.is_cancelled());
                if cancel.is_cancelled() {
                    Err(libradicle::Error::Cancelled)
                } else {
                    Ok(())
                }
            }
            then => {
                if then == "until" {
                    let release = script.release.unwrap_or_default();
                    wait(&|| std::path::Path::new(&release).exists());
                } else {
                    let held = Instant::now() + Duration::from_millis(script.hold_ms.min(30_000));
                    wait(&|| Instant::now() >= held);
                }
                candidate(total, total, emit);
                if cancel.is_cancelled() {
                    Err(libradicle::Error::Cancelled)
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// Whether the node is to be asked to stop right after `rad.start` has
/// answered.
pub fn stop_node() -> bool {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_STOP_NODE").is_some() {
        return true;
    }
    false
}

/// In the node's watch's look at its peers, with the node held shared:
/// holds it, if asked.
pub fn hold_look() {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_HOLD_LOOK") {
        fc_service::log::info(
            "test hook: the watch's look holds the node",
            serde_json::json!({}),
        );
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// After the node's watch has published `Down`, before it claims the exit:
/// holds it there for good, if asked.
pub fn at_node_down() {
    #[cfg(feature = "testhooks")]
    if std::env::var_os("FREEDOM_RADICLED_TEST_HOLD_DOWN").is_some() {
        fc_service::log::info(
            "test hook: the watch holds the node down",
            serde_json::json!({}),
        );
        loop {
            std::thread::park();
        }
    }
}

/// NAT64 discovery's resolvers: the OS's (`None`), or, with the feature,
/// only those `FREEDOM_RADICLED_TEST_NAT64_RESOLVERS` names, none by
/// default.
pub fn nat64_source() -> Option<crate::nat64::Source> {
    #[cfg(feature = "testhooks")]
    {
        use fc_nat64::resolvers::{Learned, Listed};
        let list = std::env::var("FREEDOM_RADICLED_TEST_NAT64_RESOLVERS").unwrap_or_default();
        // No adapter: each is a group of its own, as on Linux.
        let learned: Vec<Listed> = list
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(|item| match item.parse::<std::net::SocketAddr>() {
                Ok(addr) if addr.ip().to_canonical().is_loopback() => Learned::Ask(addr),
                _ => Learned::Unaskable(item.to_string()),
            })
            .map(Listed::from)
            .collect();
        Some(std::sync::Arc::new(move || learned.clone()))
    }
    #[cfg(not(feature = "testhooks"))]
    {
        None
    }
}

/// The node's routing: with the feature, its gate held to loopback, and a
/// proxy off this host ends the process (see the module's doc).
pub fn routing(routing: libradicle::Routing) -> libradicle::Routing {
    #[cfg(feature = "testhooks")]
    {
        let mut routing = routing;
        let onion = match routing.onion {
            radicle::node::config::AddressConfig::Proxy { address } => Some(address),
            _ => None,
        };
        for proxy in routing.proxy.iter().chain(onion.iter()) {
            if !proxy.ip().to_canonical().is_loopback() {
                hermetic::off_host(format_args!("the proxy at {proxy}"));
            }
        }
        routing.gate = std::sync::Arc::new(hermetic::LoopbackOnly {
            inner: routing.gate,
            names: routing.proxy.is_some(),
        });
        routing
    }
    #[cfg(not(feature = "testhooks"))]
    routing
}

#[cfg(feature = "testhooks")]
mod hermetic {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use freedom_ipfs_addr::{Target, classify_host};
    use radicle::node::Address;
    use radicle::node::dial::Gate;

    /// The service's gate, held to loopback.
    #[derive(Debug)]
    pub struct LoopbackOnly {
        pub inner: Arc<dyn Gate>,
        /// Whether names may be resolved: through the proxy, in `socks5`
        /// mode, and never through the system's resolver.
        pub names: bool,
    }

    pub fn off_host(what: std::fmt::Arguments<'_>) -> ! {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "the node tried to reach {what}, off this host: a build with the test hooks \
             reaches loopback only (services/freedom-radicled/src/testhooks.rs)"
        );
        std::process::exit(101)
    }

    fn on_host(addr: &SocketAddr) -> bool {
        addr.ip().to_canonical().is_loopback()
    }

    /// The reactor's wedge (`FREEDOM_RADICLED_TEST_WEDGE_REACTOR`, see the
    /// module's doc): holds the reactor's thread while the file exists, at
    /// most 60 s.
    fn wedge() {
        let Some(armed) = std::env::var_os("FREEDOM_RADICLED_TEST_WEDGE_REACTOR") else {
            return;
        };
        let armed = std::path::Path::new(&armed);
        if !armed.exists() {
            return;
        }
        fc_service::log::info(
            "test hook: the gate holds the reactor",
            serde_json::json!({}),
        );
        let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while std::time::Instant::now() < until && armed.exists() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The gate's slowness over a burst (`FREEDOM_RADICLED_TEST_SLOW_GATE`,
    /// see the module's doc): holds the reactor's thread over an address in
    /// the range.
    fn slow(addr: &SocketAddr) {
        let Ok(asked) = std::env::var("FREEDOM_RADICLED_TEST_SLOW_GATE") else {
            return;
        };
        let Some((ms, ports)) = asked.split_once('@') else {
            return;
        };
        let Some((first, last)) = ports.split_once('-') else {
            return;
        };
        let (Ok(ms), Ok(first), Ok(last)) = (ms.parse(), first.parse(), last.parse()) else {
            return;
        };
        if !(first..=last).contains(&addr.port()) {
            return;
        }
        fc_service::log::info(
            "test hook: the gate takes its time",
            serde_json::json!({ "port": addr.port() }),
        );
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }

    impl Gate for LoopbackOnly {
        fn allows(&self, target: &Address, addr: &SocketAddr) -> bool {
            wedge();
            slow(addr);
            let allowed = self.inner.allows(target, addr);
            if allowed && !on_host(addr) {
                off_host(format_args!("{target} at {addr}"));
            }
            allowed
        }

        fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            if !self.names && matches!(classify_host(host), Ok(Target::Name(_))) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the test hooks resolve no name through the system",
                ));
            }
            self.inner.resolve(host, port)
        }

        fn resolve_timeout(&self) -> std::time::Duration {
            self.inner.resolve_timeout()
        }

        fn proxy_resolves_names(&self) -> bool {
            self.inner.proxy_resolves_names()
        }

        fn isolates_streams(&self) -> bool {
            self.inner.isolates_streams()
        }
    }
}

/// `rad.import_repo`'s time from its admission.
pub fn import_limit(default: Duration) -> Duration {
    #[cfg(feature = "testhooks")]
    if let Some(ms) = millis("FREEDOM_RADICLED_TEST_IMPORT_LIMIT_MS") {
        return Duration::from_millis(ms);
    }
    default
}

/// Once `rad.import_repo` is admitted, on the import's thread: the probes,
/// if asked.
pub fn at_import_admission() {
    #[cfg(feature = "testhooks")]
    probes();
}

/// In `serve`, once confined and logging, before the connection: SQLite's
/// heap limit lowered and the probes, if asked.
pub fn at_serving() {
    #[cfg(feature = "testhooks")]
    {
        sqlite_heap_limit();
        probes();
    }
}

/// `FREEDOM_RADICLED_TEST_SQLITE_HEAP_LIMIT`, if asked: SQLite's hard heap
/// limit lowered for the whole process, and the limit read back logged.
#[cfg(feature = "testhooks")]
fn sqlite_heap_limit() {
    let Some(bytes) = millis("FREEDOM_RADICLED_TEST_SQLITE_HEAP_LIMIT") else {
        return;
    };
    let limit = (|| -> Result<i64, sqlite::Error> {
        let db = sqlite::open(":memory:")?;
        db.execute(format!("PRAGMA hard_heap_limit = {bytes}"))?;
        let mut stmt = db.prepare("PRAGMA hard_heap_limit")?;
        stmt.next()?;
        stmt.read::<i64, _>(0)
    })();
    match limit {
        Ok(limit) => fc_service::log::info(
            "test hook: SQLite's heap limit",
            serde_json::json!({ "bytes": limit }),
        ),
        Err(e) => fc_service::log::error(
            "test hook: SQLite's heap limit wasn't lowered",
            serde_json::json!({ "error": e.to_string() }),
        ),
    }
}

/// The probes the module's doc lists, each one asked for, each logged.
#[cfg(feature = "testhooks")]
fn probes() {
    let outcome = |result: std::io::Result<()>| match result {
        Ok(()) => "ok".to_owned(),
        Err(e) => e.kind().to_string(),
    };
    if let Some(path) = std::env::var_os("FREEDOM_RADICLED_TEST_PROBE_READ") {
        let read = std::fs::read(&path).map(drop);
        fc_service::log::info(
            "test hook: probe",
            serde_json::json!({ "probe": "read", "outcome": outcome(read) }),
        );
    }
    if let Some(addr) = std::env::var("FREEDOM_RADICLED_TEST_PROBE_DIAL")
        .ok()
        .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
    {
        let dial = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map(drop);
        fc_service::log::info(
            "test hook: probe",
            serde_json::json!({ "probe": "dial", "outcome": outcome(dial) }),
        );
    }
    #[cfg(unix)]
    if let Some(path) = std::env::var_os("FREEDOM_RADICLED_TEST_PROBE_UNIX") {
        let unix = std::os::unix::net::UnixStream::connect(path).map(drop);
        fc_service::log::info(
            "test hook: probe",
            serde_json::json!({ "probe": "unix", "outcome": outcome(unix) }),
        );
    }
    if std::env::var_os("FREEDOM_RADICLED_TEST_PROBE_RESOLVE").is_some() {
        use std::net::ToSocketAddrs as _;
        let resolved = ("localhost", 0).to_socket_addrs().map(|addrs| {
            let mut ips: Vec<String> = addrs.map(|addr| addr.ip().to_string()).collect();
            ips.sort();
            ips.dedup();
            ips
        });
        let addrs = resolved.as_ref().ok().cloned().unwrap_or_default();
        fc_service::log::info(
            "test hook: probe",
            serde_json::json!({
                "probe": "resolve",
                "outcome": outcome(resolved.map(drop)),
                "addrs": addrs,
            }),
        );
    }
    if std::env::var_os("FREEDOM_RADICLED_TEST_PROBE_RESOLVERS").is_some() {
        let resolvers: Vec<String> = (crate::nat64::Discovery::os_source())()
            .iter()
            .map(|learned| format!("{learned:?}"))
            .collect();
        fc_service::log::info(
            "test hook: probe",
            serde_json::json!({ "probe": "resolvers", "resolvers": resolvers }),
        );
    }
}

/// At an import's `stage`: logs it, and holds it or panics there, if asked.
// The panic is the fault this hook injects, and only with the feature.
#[allow(clippy::panic)]
pub fn at_import_stage(stage: &str) {
    #[cfg(feature = "testhooks")]
    if let Ok(asked) = std::env::var("FREEDOM_RADICLED_TEST_HOLD_IMPORT") {
        fc_service::log::info(
            "test hook: the import reached a stage",
            serde_json::json!({ "stage": stage }),
        );
        let Some((at, hold)) = asked.split_once('@') else {
            return;
        };
        if at != stage {
            return;
        }
        fc_service::log::info(
            "test hook: the import holds at a stage",
            serde_json::json!({ "stage": stage }),
        );
        if hold == "panic" {
            panic!("test hook: a panic past the import's start");
        }
        if let Some(release) = hold.strip_prefix("until:") {
            until_released(release);
        } else if let Ok(ms) = hold.parse() {
            std::thread::sleep(Duration::from_millis(ms));
        }
    }
    #[cfg(not(feature = "testhooks"))]
    let _ = stage;
}

/// The import process's end, once no import can start: holds it, if asked.
pub fn hold_end() {
    #[cfg(feature = "testhooks")]
    if let Some(release) = std::env::var("FREEDOM_RADICLED_TEST_HOLD_END")
        .ok()
        .and_then(|hold| hold.strip_prefix("until:").map(str::to_owned))
    {
        fc_service::log::info("test hook: the end holds", serde_json::json!({}));
        let until = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < until && !std::path::Path::new(&release).exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(all(test, feature = "testhooks"))]
mod tests {
    use super::Holding;

    /// A thread holds the node once: a second hold under the first panics,
    /// before it would wait; one on another thread, or after the first is
    /// let go of, doesn't.
    #[test]
    fn a_thread_holds_the_node_once() {
        let first = Holding::take();
        assert!(std::panic::catch_unwind(Holding::take).is_err());
        assert!(std::thread::spawn(|| drop(Holding::take())).join().is_ok());
        drop(first);
        drop(Holding::take());
    }
}
