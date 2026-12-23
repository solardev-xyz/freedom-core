//! The service processes' shared skeleton (design 0007, "Process model",
//! and 0008, implementation step 3): what `freedom-ipfsd` and
//! `freedom-radicled` share, on 0001's conventions.
//!
//! - [`gate`]: the lifetime lock, `<lock-dir>/<namespace>-<sha256(canonical
//!   data dir)>.lock`, under 0001's rules, [`gate::hold_lock`] for the
//!   `hold-lock` subcommand, and [`gate::GateFile`], a gate's file opened
//!   before confinement and locked after it (design 0017, C3).
//! - [`hardening`]: not dumpable on Linux, no core files on macOS, no error
//!   reporting dialog or dumps on Windows where the API allows it, and the
//!   parent checks (`--parent-pid`, `PR_SET_PDEATHSIG`).
//! - [`panic`]: the startup panic hook. It writes one fixed JSON line,
//!   `{"panic":"<task kind>"}`, never a payload or a backtrace, and never
//!   waits on stderr. A panic in request work (polled or dropped) unwinds to
//!   its join handle; any other panic exits 70.
//! - [`conn`]: the frame I/O on stdin and stdout, with `fc-protocol`'s
//!   stream [`Sender`](fc_protocol::stream::Sender): a reader that handles
//!   control frames on arrival and calls the service one callback at a
//!   time, never after the end; requests bounded by what the connection
//!   holds, the rest parked; a writer that claims each frame only to write
//!   it, so what is unwritten stays cancellable; the handshake within its
//!   deadline, `<service>.shutdown`, parent death, the writer-stall exit,
//!   a closing phase for the teardown, and the exit watchdog; events a
//!   service waits to see written; and, for a service that turns them on,
//!   requests of its own to main with main's bodies in answer (0014,
//!   COL-3).
//! - [`confine`]: OS confinement (design 0010), applied once on the main
//!   thread while it is the only one: Landlock and seccomp on Linux,
//!   Seatbelt on macOS, a job object and mitigation policies on Windows,
//!   with one status per property for `hello`.
//! - [`network`]: the `--network` spawn argument both services take, which
//!   confinement applies and `hello` reports.
//! - [`watchdog`]: plain threads that end the process unless disarmed in
//!   time: the exit watchdog after EOF, and a teardown's 5 s bound
//!   (`teardown_unproven`, exit 70).
//! - [`log`], [`exit`] and [`storage`]: JSON-lines logging on stderr, the
//!   exit codes, and storage qualification, as `freedom-cored` has them.
//!
//! The reader, writer and lifecycle loops are plain threads, so the crate
//! needs no async runtime and adds none to the core's dependencies. A
//! service's async work waits for stream room through
//! [`conn::Connection::send`], a runtime-agnostic future.
//!
//! On Android the crate is empty. On iOS, where no service runs, the engine
//! an app links uses its gate (design 0018); confinement answers
//! `unavailable`.

#![cfg(not(target_os = "android"))]

pub mod confine;
pub mod conn;
pub mod exit;
pub mod gate;
pub mod hardening;
pub mod log;
pub mod network;
pub mod panic;
pub mod storage;
pub mod watchdog;

pub use exit::Exit;
