//! Shared test harness: the real binary over its pipes, with timeouts on
//! every read and a kill-and-reap guard.
//!
//! **One spawn at a time** ([`spawning`]): on macOS std makes a child's
//! pipes with `pipe()` and only then marks them close-on-exec, so a child
//! spawned from another test's thread in between inherits them, and holding
//! the write end of another child's stdin keeps that child from seeing EOF
//! (issue #171; freedom-ipfsd's harness has the details).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

pub const BIN: &str = env!("CARGO_BIN_EXE_freedom-cored");
/// A hang guard, never a timing assertion: no test waits on it to prove
/// silence, and a test whose timing matters asserts it itself (as
/// `auto_lock_fires` does). A generous guard only slows a failing test.
pub const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Held across every spawn of this test process (see the module's doc).
static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The spawn lock: hold it across `Command::spawn` (never across a wait).
pub fn spawning() -> std::sync::MutexGuard<'static, ()> {
    SPAWN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// stdout, read on a thread: either frames (serve) or lines (hold-lock,
/// recover).
pub enum Output {
    /// A whole message (kind 0x01).
    Frame(Value),
    /// The parts of a fragmented response and bulk credit (design 0005,
    /// Frames).
    Wire(Wire),
    Line(String),
    /// The reader stopped on a frame it couldn't parse.
    Malformed(String),
}

/// One frame as main reads it.
#[derive(Clone, PartialEq)]
pub enum Wire {
    /// A whole message.
    Message(Value),
    /// `0x12`: a fragmented response begins.
    Begin { id: u64, bytes: usize },
    /// `0x10`.
    Fragment(Vec<u8>),
    /// `0x11`.
    Last(Vec<u8>),
    /// `0x13`: the core returned main's bulk credit.
    Credit,
    /// A stream frame (design 0009, Streams in the core): `0x02` data,
    /// `0x03` end, `0x04` abort or `0x05` credit, for stream `id`, and the
    /// rest of its payload.
    Stream { kind: u8, id: u64, rest: Vec<u8> },
}

/// Fragments show their size only: a megabyte doesn't belong in a panic.
impl std::fmt::Debug for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Wire::Message(value) => write!(f, "Message({value})"),
            Wire::Begin { id, bytes } => write!(f, "Begin {{ id: {id}, bytes: {bytes} }}"),
            Wire::Fragment(bytes) => write!(f, "Fragment({} bytes)", bytes.len()),
            Wire::Last(bytes) => write!(f, "Last({} bytes)", bytes.len()),
            Wire::Credit => f.write_str("Credit"),
            Wire::Stream { kind, id, rest } => {
                write!(
                    f,
                    "Stream {{ kind: {kind:#04x}, id: {id}, {} bytes }}",
                    rest.len()
                )
            }
        }
    }
}

pub const KIND_DATA: u8 = 0x02;
pub const KIND_END: u8 = 0x03;
pub const KIND_ABORT: u8 = 0x04;
pub const KIND_STREAM_CREDIT: u8 = 0x05;
pub const KIND_FRAGMENT: u8 = 0x10;
pub const KIND_LAST: u8 = 0x11;
pub const KIND_BEGIN: u8 = 0x12;
pub const KIND_CREDIT: u8 = 0x13;

pub struct Core {
    pub child: Child,
    stdin: Option<ChildStdin>,
    /// What the reader read, and when it finished reading it.
    output: Receiver<(Output, Instant)>,
    /// When the last frame returned came off the pipe, so a latency a
    /// test measures leaves out the test's own backlog.
    arrived: Instant,
    stderr: Option<std::thread::JoinHandle<String>>,
    /// Events seen while waiting for responses.
    pub events: Vec<Value>,
    /// While set, stdout isn't read: the pipe fills, as when main stalls.
    paused: Arc<(Mutex<bool>, Condvar)>,
    /// Set: pause right after the next begin frame.
    pause_on_begin: Arc<AtomicBool>,
    /// The `grant_root` the handshake names, and `serve`'s `--grant-root`:
    /// `userData` beside the data directory (design 0012, "The files")
    /// unless the test names another. `serve` makes it if missing.
    pub grant_root: PathBuf,
    /// The `grant_moved` the handshake names.
    pub grant_moved: Vec<&'static str>,
    /// The `store_moved` the handshake names (design 0013).
    pub store_moved: Vec<&'static str>,
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The test build's hook that admits a page's `approval.issue`, and its
/// dApp `approval.grant`, on main's word as before APR-7 (design 0012), for
/// the tests of what such a token or grant then allows.
pub const MAINS_WORD: (&str, &str) = ("FREEDOM_CORED_TEST_MAINS_WORD", "1");

pub fn spawn(command: &str, data: &Path, locks: &Path, extra: &[&str]) -> Core {
    spawn_env(command, data, locks, extra, &[])
}

/// Spawns `command`. `serve` gets `--grant-root` as main passes it
/// (design 0017, C1): the `grant_root` its handshake names, `userData`
/// beside the data directory unless `extra` names another.
pub fn spawn_env(
    command: &str,
    data: &Path,
    locks: &Path,
    extra: &[&str],
    env: &[(&str, &str)],
) -> Core {
    let named = extra
        .iter()
        .position(|arg| *arg == "--grant-root")
        .and_then(|at| extra.get(at + 1))
        .map(PathBuf::from);
    let grant_root = named.clone().unwrap_or_else(|| default_grant_root(data));
    let mut spawned = Command::new(BIN);
    spawned
        .envs(env.iter().copied())
        .arg(command)
        .arg("--data-dir")
        .arg(data)
        .arg("--lock-dir")
        .arg(locks);
    if command == "serve" && named.is_none() {
        spawned.arg("--grant-root").arg(&grant_root);
    }
    spawned
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = {
        let _spawning = spawning();
        spawned.spawn().unwrap()
    };
    let stdin = child.stdin.take();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let (tx, output) = mpsc::channel();
    let lines = command != "serve";
    let paused = Arc::new((Mutex::new(false), Condvar::new()));
    let gate = Arc::clone(&paused);
    let pause_on_begin = Arc::new(AtomicBool::new(false));
    let on_begin = Arc::clone(&pause_on_begin);
    std::thread::spawn(move || {
        if lines {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                if tx.send((Output::Line(line), Instant::now())).is_err() {
                    return;
                }
            }
            return;
        }
        loop {
            {
                let (lock, resumed) = &*gate;
                let mut paused = lock.lock().unwrap();
                while *paused {
                    paused = resumed.wait(paused).unwrap();
                }
            }
            let mut header = [0u8; 5];
            if stdout.read_exact(&mut header).is_err() {
                return;
            }
            let Some(len) = (u32::from_be_bytes([header[0], header[1], header[2], header[3]])
                as usize)
                .checked_sub(1)
            else {
                let _ = tx.send((
                    Output::Malformed(format!("frame header {header:?}")),
                    Instant::now(),
                ));
                return;
            };
            let mut payload = vec![0u8; len];
            if stdout.read_exact(&mut payload).is_err() {
                return;
            }
            let output = match header[4] {
                1 => match serde_json::from_slice(&payload) {
                    Ok(value) => Output::Frame(value),
                    Err(err) => {
                        Output::Malformed(format!("{err}: {}", String::from_utf8_lossy(&payload)))
                    }
                },
                KIND_BEGIN => match serde_json::from_slice::<Value>(&payload) {
                    Ok(begin) if begin["id"].is_u64() && begin["bytes"].is_u64() => {
                        Output::Wire(Wire::Begin {
                            id: begin["id"].as_u64().unwrap(),
                            bytes: begin["bytes"].as_u64().unwrap() as usize,
                        })
                    }
                    _ => Output::Malformed(format!("begin {}", String::from_utf8_lossy(&payload))),
                },
                KIND_FRAGMENT => Output::Wire(Wire::Fragment(payload)),
                KIND_LAST => Output::Wire(Wire::Last(payload)),
                KIND_CREDIT if payload.is_empty() => Output::Wire(Wire::Credit),
                kind @ KIND_DATA..=KIND_STREAM_CREDIT if payload.len() >= 8 => {
                    let mut id = [0u8; 8];
                    id.copy_from_slice(&payload[..8]);
                    Output::Wire(Wire::Stream {
                        kind,
                        id: u64::from_be_bytes(id),
                        rest: payload[8..].to_vec(),
                    })
                }
                kind => Output::Malformed(format!("frame kind {kind:#04x}")),
            };
            // Paused before the test sees the begin, so a resume that
            // follows it can't come first.
            if matches!(output, Output::Wire(Wire::Begin { .. }))
                && on_begin.swap(false, Ordering::SeqCst)
            {
                *gate.0.lock().unwrap() = true;
            }
            if tx.send((output, Instant::now())).is_err() {
                return;
            }
        }
    });
    let stderr = std::thread::spawn(move || {
        let mut all = String::new();
        let _ = stderr.read_to_string(&mut all);
        all
    });
    Core {
        child,
        stdin,
        output,
        stderr: Some(stderr),
        events: Vec::new(),
        arrived: Instant::now(),
        paused,
        pause_on_begin,
        grant_root,
        grant_moved: Vec::new(),
        store_moved: Vec::new(),
    }
}

/// The `grant_root` a test's handshake names by default: `userData` beside
/// the data directory (design 0012, "The files").
pub fn default_grant_root(data: &Path) -> PathBuf {
    data.parent()
        .map_or_else(|| data.join("userData"), |root| root.join("userData"))
}

pub fn frame(message: &Value) -> Vec<u8> {
    let payload = serde_json::to_vec(message).unwrap();
    let mut frame = u32::try_from(payload.len() + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    frame.push(1);
    frame.extend_from_slice(&payload);
    frame
}

/// A frame of any kind.
pub fn raw_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(payload.len() + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    frame.push(kind);
    frame.extend_from_slice(payload);
    frame
}

/// A fragmented response: its begin, then `pieces` fragments of about equal
/// size, the last of kind 0x11.
/// A stream frame of `kind` for stream `id` (design 0007, Frames): the ID
/// as 8 bytes, big-endian, then `rest`.
pub fn stream_frame(kind: u8, id: u64, rest: &[u8]) -> Vec<u8> {
    let mut payload = id.to_be_bytes().to_vec();
    payload.extend_from_slice(rest);
    raw_frame(kind, &payload)
}

pub fn fragmented(message: &Value, pieces: usize) -> Vec<Vec<u8>> {
    let payload = serde_json::to_vec(message).unwrap();
    let id = message["id"].as_u64().unwrap();
    let begin = json!({ "id": id, "bytes": payload.len() }).to_string();
    let mut frames = vec![raw_frame(KIND_BEGIN, begin.as_bytes())];
    let size = payload.len().div_ceil(pieces);
    let chunks: Vec<&[u8]> = payload.chunks(size).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let kind = if i + 1 == chunks.len() {
            KIND_LAST
        } else {
            KIND_FRAGMENT
        };
        frames.push(raw_frame(kind, chunk));
    }
    frames
}

pub fn request(id: u64, method: &str, params: Value) -> Value {
    json!({ "type": "request", "id": id, "method": method, "params": params, "context": { "caller": "chrome" } })
}

/// A request from main itself (caller `shell`), e.g. vault.reconcile.
pub fn shell_request(id: u64, method: &str, params: Value) -> Value {
    json!({ "type": "request", "id": id, "method": method, "params": params, "context": { "caller": "shell" } })
}

impl Core {
    /// Stops reading stdout after the frame being read, until
    /// [`Core::resume_reading`].
    pub fn pause_reading(&self) {
        *self.paused.0.lock().unwrap() = true;
    }

    pub fn resume_reading(&self) {
        *self.paused.0.lock().unwrap() = false;
        self.paused.1.notify_all();
    }

    /// Resumes reading stdout after `delay`, from a thread: the test can
    /// meanwhile block writing a burst the core takes in only as main reads.
    pub fn resume_reading_after(&self, delay: Duration) -> std::thread::JoinHandle<()> {
        let paused = Arc::clone(&self.paused);
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            *paused.0.lock().unwrap() = false;
            paused.1.notify_all();
        })
    }

    /// Writes `bytes` to stdin from a thread: for a burst the core may never
    /// take in whole. The thread ends once the write is done or fails (the
    /// core exited), and hands stdin back still open, so EOF comes only
    /// when the test drops it.
    pub fn send_in_background(&mut self, bytes: Vec<u8>) -> std::thread::JoinHandle<ChildStdin> {
        let mut stdin = self.stdin.take().unwrap();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
            stdin
        })
    }

    /// Writes `frames` to stdin from a thread, one at a time, counting them
    /// as they go in ([`Feed`]).
    pub fn feed(&mut self, frames: Vec<Vec<u8>>) -> Feed {
        let mut stdin = self.stdin.take().unwrap();
        let written = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&written);
        let thread = std::thread::spawn(move || {
            for frame in frames {
                if stdin.write_all(&frame).is_err() {
                    break;
                }
                count.fetch_add(1, Ordering::SeqCst);
            }
            stdin
        });
        Feed { thread, written }
    }

    /// Takes stdin back from a feed once it has written everything.
    pub fn fed(&mut self, feed: Feed) {
        self.stdin = Some(feed.thread.join().unwrap());
    }

    /// The core's resident memory now (`VmRSS`) and at its peak (`VmHWM`),
    /// in KiB.
    #[cfg(target_os = "linux")]
    pub fn memory_kib(&self) -> (u64, u64) {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id())).unwrap();
        let field = |name: &str| -> u64 {
            let line = status.lines().find(|l| l.starts_with(name)).unwrap();
            line[name.len()..]
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap()
        };
        (field("VmRSS:"), field("VmHWM:"))
    }

    /// Stops reading stdout right after the next begin frame, until
    /// [`Core::resume_reading`]: the core then stalls in that response.
    pub fn pause_after_begin(&self) {
        self.pause_on_begin.store(true, Ordering::SeqCst);
    }

    /// Returns the core's bulk credit (`0x13`).
    pub fn send_credit(&mut self) {
        self.send_raw(&raw_frame(KIND_CREDIT, b""));
    }

    /// The next frame, whatever its kind.
    pub fn recv_wire(&mut self) -> Wire {
        match self.next(READ_TIMEOUT) {
            Ok(Output::Frame(value)) => Wire::Message(value),
            Ok(Output::Wire(wire)) => wire,
            Ok(Output::Line(line)) => panic!("expected a frame, got line {line:?}"),
            Ok(Output::Malformed(what)) => panic!("malformed frame: {what}"),
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("no frame within {READ_TIMEOUT:?}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => self.closed("a frame"),
        }
    }

    /// The next frame, if one comes within `within`.
    pub fn recv_wire_within(&mut self, within: Duration) -> Option<Wire> {
        match self.next(within) {
            Ok(Output::Frame(value)) => Some(Wire::Message(value)),
            Ok(Output::Wire(wire)) => Some(wire),
            Ok(Output::Line(line)) => panic!("expected a frame, got line {line:?}"),
            Ok(Output::Malformed(what)) => panic!("malformed frame: {what}"),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => self.closed("a frame"),
        }
    }

    /// The next whole message within `within`: `Ok(None)` if none came,
    /// `Err(())` once stdout has closed (the core exited), for a test that
    /// expects the core to exit as a crash hook makes it.
    #[allow(dead_code)]
    pub fn recv_or_closed(&mut self, within: Duration) -> Result<Option<Value>, ()> {
        match self.next(within) {
            Ok(Output::Frame(value)) => Ok(Some(value)),
            Ok(_) => panic!("expected a whole message"),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(()),
        }
    }

    /// The next output, noting when it was read.
    fn next(&mut self, within: Duration) -> Result<Output, mpsc::RecvTimeoutError> {
        let (output, arrived) = self.output.recv_timeout(within)?;
        self.arrived = arrived;
        Ok(output)
    }

    /// When the last frame returned was read off the core's stdout.
    pub fn arrived(&self) -> Instant {
        self.arrived
    }

    pub fn send(&mut self, message: &Value) {
        self.send_raw(&frame(message));
    }

    pub fn send_raw(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(bytes).unwrap();
        stdin.flush().unwrap();
    }

    pub fn recv(&mut self) -> Value {
        match self.next(READ_TIMEOUT) {
            Ok(Output::Frame(value)) => value,
            Ok(Output::Wire(wire)) => panic!("expected a whole message, got {wire:?}"),
            Ok(Output::Line(line)) => panic!("expected a frame, got line {line:?}"),
            Ok(Output::Malformed(what)) => panic!("malformed frame: {what}"),
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("no reply within {READ_TIMEOUT:?}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => self.closed("a reply"),
        }
    }

    /// stdout ended while a test waited on it: say how the core ended, which
    /// a timeout would hide.
    fn closed(&mut self, waiting_for: &str) -> ! {
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => break None,
            }
        };
        let stderr = match (status, self.stderr.take()) {
            (Some(_), Some(handle)) => handle.join().unwrap_or_default(),
            _ => String::from("(core still running: stderr not collected)"),
        };
        panic!(
            "stdout closed while waiting for {waiting_for}; core status {status:?}; stderr:\n{stderr}"
        )
    }

    /// Every whole message left, until the core closes stdout; a bulk
    /// credit returned meanwhile is passed over.
    pub fn rest(&mut self) -> Vec<Value> {
        let mut frames = Vec::new();
        loop {
            match self.next(READ_TIMEOUT) {
                Ok(Output::Frame(value)) => frames.push(value),
                Ok(Output::Wire(Wire::Credit)) => {}
                Ok(Output::Wire(wire)) => panic!("expected a whole message, got {wire:?}"),
                Ok(Output::Line(line)) => panic!("expected a frame, got line {line:?}"),
                Ok(Output::Malformed(what)) => panic!("malformed frame: {what}"),
                Err(mpsc::RecvTimeoutError::Disconnected) => return frames,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("stdout still open"),
            }
        }
    }

    pub fn line(&mut self) -> String {
        match self.next(READ_TIMEOUT) {
            Ok(Output::Line(line)) => line,
            Ok(Output::Frame(_) | Output::Wire(_)) => panic!("expected a line"),
            Ok(Output::Malformed(what)) => panic!("malformed frame: {what}"),
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("no line within {READ_TIMEOUT:?}"),
            Err(mpsc::RecvTimeoutError::Disconnected) => self.closed("a line"),
        }
    }

    pub fn call(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(&request(id, method, params));
        self.response(id)
    }

    /// Calls with caller `shell` (main-internal methods such as vault.reconcile).
    pub fn call_shell(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(&shell_request(id, method, params));
        self.response(id)
    }

    /// Reads until the response to `id`, setting events aside.
    pub fn response(&mut self, id: u64) -> Value {
        loop {
            let message = self.recv();
            if message["type"] == "event" {
                self.events.push(message);
                continue;
            }
            assert_eq!(message["type"], "response");
            assert_eq!(message["id"], id);
            return message;
        }
    }

    /// Reads until the response to `id`, setting events aside and skipping
    /// other responses.
    pub fn until_response(&mut self, id: u64) -> Value {
        loop {
            let message = self.recv();
            if message["type"] == "event" {
                self.events.push(message);
            } else if message["id"] == id {
                return message;
            }
        }
    }

    /// The process's user + system CPU time, in clock ticks.
    #[cfg(target_os = "linux")]
    pub fn cpu_ticks(&self) -> u64 {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.child.id())).unwrap();
        // Fields after the command name (which is in parentheses).
        let rest = &stat[stat.rfind(')').unwrap() + 2..];
        let fields: Vec<&str> = rest.split(' ').collect();
        fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap()
    }

    /// The events set aside so far.
    pub fn events(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.events)
    }

    /// Waits for the next event (already seen ones first).
    pub fn event(&mut self) -> Value {
        if !self.events.is_empty() {
            return self.events.remove(0);
        }
        let message = self.recv();
        assert_eq!(message["type"], "event", "{message}");
        message
    }

    pub fn hello(&mut self) -> Value {
        self.hello_with(900_000)
    }

    /// The handshake, offering fragments (design 0005, Frames) and streams
    /// (design 0009, Streams in the core), as main does.
    pub fn hello_fragments(&mut self) -> Value {
        self.call_shell(
            1,
            "core.hello",
            json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": 900_000,
                "frames": ["fragment", "stream"],
                "grant_root": self.grant_root, "grant_moved": self.grant_moved,
                "store_moved": self.store_moved,
            }),
        )
    }

    /// The handshake at protocol 2, the only version the core speaks: it
    /// offers streams, which protocol 2 requires, and no fragments.
    pub fn hello_with(&mut self, auto_lock_ms: u64) -> Value {
        self.call_shell(
            1,
            "core.hello",
            json!({
                "protocol": 2, "shell_version": "test", "auto_lock_ms": auto_lock_ms,
                "frames": ["stream"],
                "grant_root": self.grant_root, "grant_moved": self.grant_moved,
                "store_moved": self.store_moved,
            }),
        )
    }

    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }

    pub fn exit_code(&mut self, within: Duration) -> i32 {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code().unwrap_or(-1);
            }
            assert!(
                Instant::now() < deadline,
                "core did not exit within {within:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Everything the core wrote to stderr; call after it exited.
    pub fn stderr(&mut self) -> String {
        self.stderr.take().unwrap().join().unwrap()
    }
}

/// Frames going into stdin from a thread ([`Core::feed`]).
pub struct Feed {
    thread: std::thread::JoinHandle<ChildStdin>,
    written: Arc<AtomicUsize>,
}

impl Feed {
    /// Waits until no frame has gone in for `quiet`, and returns how many
    /// did. Frames of 64 KiB or more, larger than the pipe and the
    /// reader's chunk, go in only as the core handles the frames it holds,
    /// so feeding them stalls once the core stops taking frames, not while
    /// it is merely slow. (Smaller frames go in many to a read, ahead of
    /// their handling.)
    pub fn wait_stalled(&self, quiet: Duration) -> usize {
        let deadline = Instant::now() + READ_TIMEOUT;
        let mut seen = self.written.load(Ordering::SeqCst);
        let mut since = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(20));
            let written = self.written.load(Ordering::SeqCst);
            assert!(!self.thread.is_finished(), "the core took every frame");
            if written != seen {
                seen = written;
                since = Instant::now();
            } else if since.elapsed() >= quiet {
                return written;
            }
            assert!(Instant::now() < deadline, "the core kept taking frames");
        }
    }
}

/// Requests too large for any pipe: `vault.status` padded to 64 KiB.
pub fn padded(ids: std::ops::Range<u64>) -> Vec<Vec<u8>> {
    let pad = "x".repeat(64 * 1024);
    ids.map(|id| frame(&request(id, "vault.status", json!({ "pad": pad }))))
        .collect()
}

pub fn dirs() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("identity");
    let locks = root.path().join("locks");
    (root, data, locks)
}

/// The abandon...about mnemonic, whose Radicle node ID is
/// [`ABANDON_RADICLE_NID`].
pub const ABANDON_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// From vectors/fixtures/radicle-openssh.json (abandon-12).
pub const ABANDON_RADICLE_NID: &str = "z6Mkgb93MjdiDEUrHVCY2X4EfaSwzoFCorViqqPnjoQX8gAn";

/// The abandon wallet's Radicle key pair as files, with `comment`: the
/// OpenSSH private key file, as fc-keys encodes it for the JS reference
/// (check integer fixed), and the `.pub` line.
pub fn abandon_radicle_key_pair(comment: &str) -> (String, String) {
    let mnemonic = fc_keys::Mnemonic::parse(ABANDON_MNEMONIC).unwrap();
    let keys = fc_keys::freedom::derive_all(&mnemonic.to_seed()).unwrap();
    let private =
        fc_keys::openssh::private_key_file_with_check(&keys.radicle, comment, 0x5eed_0008);
    let public = fc_keys::openssh::public_key_line(&keys.radicle.public_key(), comment);
    (private.as_str().to_owned(), public)
}

/// The files a Radicle home holds from before design 0008's switch, for the
/// abandon wallet: `keys/radicle` and `keys/radicle.pub`
/// ([`abandon_radicle_key_pair`]), and a `config.json` with the alias
/// `old`. An older core's key-writing form, or the add-on, left them. That
/// form is gone (0008, implementation step 10), so the test writes them.
pub fn radicle_key_files(home: &Path) {
    let (private, public) = abandon_radicle_key_pair("old");
    let dir = home.join("keys");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("radicle"), private).unwrap();
    std::fs::write(dir.join("radicle.pub"), public).unwrap();
    std::fs::write(
        home.join("config.json"),
        "{\n  \"node\": {\n    \"alias\": \"old\"\n  }\n}",
    )
    .unwrap();
}

/// The answer body naming's `quorum-agree` replay scenario recorded for
/// each JSON-RPC method.
pub fn naming_recorded() -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/naming-replay.json"
    ))
    .unwrap();
    let vectors: Value = serde_json::from_str(&text).unwrap();
    let scenario = vectors["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "quorum-agree")
        .unwrap();
    let mut answers = BTreeMap::new();
    for exchange in scenario["io"].as_array().unwrap() {
        if let (Some(method), Some(body)) = (
            exchange["method"].as_str(),
            exchange["answer"]["body"].as_str(),
        ) {
            answers
                .entry(method.to_owned())
                .or_insert_with(|| body.to_owned());
        }
    }
    answers
}

/// A naming configuration: four RPC endpoints, a quorum of three.
pub fn naming_snapshot() -> Value {
    json!({
        "reset": "none",
        "rpc": [{ "endpoint": "e1" }, { "endpoint": "e2" }, { "endpoint": "e3" }, { "endpoint": "e4" }],
        "direct": null,
        "prover": null,
        "policy": { "order": ["quorum"], "prefer_verified": false },
        "quorum": { "k": 3, "m": 2, "timeout_ms": 5000, "anchor": "latest", "anchor_ttl_ms": 30000 },
        "myotis_enabled": false,
        "tezos": ["t1", "t2", "t3"],
    })
}

/// Main's keychain, for a test that plays main's `shell.keystore` executor
/// (design 0013, "The call"): with `FREEDOM_CORED_TEST_KEYSTORE_BACKEND`
/// offering a backend's `Unattended` on every OS, it answers the core's
/// requests from items of its own, the key sealed to the request's
/// `reply_key` as the helper seals it. It outlives each core, so a crash
/// and a restart see what the OS still holds.
#[derive(Default)]
pub struct Keychain {
    pub items: BTreeMap<String, [u8; 32]>,
    /// While set, the helper's answer to every `create` instead.
    pub create_answer: Option<Value>,
    /// Every op asked, in order.
    pub calls: Vec<String>,
}

/// The OS's RNG for the keychain's seals.
struct KeychainRng;

impl rand_core::TryRng for KeychainRng {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).unwrap();
        Ok(())
    }
}

impl rand_core::TryCryptoRng for KeychainRng {}

impl Keychain {
    /// The helper's answer to one `shell.keystore` request.
    pub fn answer(&mut self, params: &Value) -> Value {
        use base64::Engine as _;
        let op = params["op"].as_str().unwrap().to_owned();
        let item = params["item"].as_str().unwrap().to_owned();
        self.calls.push(op.clone());
        let sealed = |key: &[u8; 32]| {
            let reply: [u8; 32] = base64::engine::general_purpose::STANDARD
                .decode(params["reply_key"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let mut aad = b"freedom-keystore/1\0".to_vec();
            aad.extend_from_slice(op.as_bytes());
            aad.push(0);
            aad.extend_from_slice(item.as_bytes());
            let seal =
                fc_seal::seal_with(&reply, key, b"freedom-keystore/1", &aad, &mut KeychainRng)
                    .unwrap();
            let mut bytes = seal.enc.to_vec();
            bytes.extend_from_slice(&seal.ciphertext);
            json!({ "ok": true, "key": base64::engine::general_purpose::STANDARD.encode(bytes) })
        };
        match op.as_str() {
            "create" => {
                if let Some(answer) = &self.create_answer {
                    return answer.clone();
                }
                assert!(!self.items.contains_key(&item), "a create of a named item");
                let mut key = [0u8; 32];
                getrandom::fill(&mut key).unwrap();
                self.items.insert(item.clone(), key);
                sealed(&key)
            }
            "open" => match self.items.get(&item) {
                Some(key) => sealed(key),
                None => json!({ "ok": false, "error": "not_found" }),
            },
            "forget" => match self.items.remove(&item) {
                Some(_) => json!({ "ok": true }),
                None => json!({ "ok": false, "error": "not_found" }),
            },
            other => panic!("op {other}"),
        }
    }
}

impl Core {
    /// The next message within `within`, `keychain` answering every
    /// `shell.keystore` request meanwhile: `Ok(None)` if none came, `Err(())`
    /// once the core has closed stdout.
    pub fn serve_keychain(
        &mut self,
        keychain: &mut Keychain,
        within: Duration,
    ) -> Result<Option<Value>, ()> {
        let until = Instant::now() + within;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let Some(message) = self.recv_or_closed(left)? else {
                return Ok(None);
            };
            if message["type"] == "request" && message["method"] == "shell.keystore" {
                let id = message["id"].as_u64().unwrap();
                let result = keychain.answer(&message["params"]);
                self.send(&json!({ "type": "response", "id": id, "result": result }));
                continue;
            }
            return Ok(Some(message));
        }
    }

    /// `method` from `caller` as request `id`, `keychain` answering the
    /// core's key-store requests until its response: `None` if the core
    /// exited first.
    pub fn call_keychain(
        &mut self,
        keychain: &mut Keychain,
        id: u64,
        caller: &str,
        method: &str,
        params: Value,
    ) -> Option<Value> {
        self.send(&json!({
            "type": "request", "id": id, "method": method, "params": params,
            "context": { "caller": caller },
        }));
        let until = Instant::now() + READ_TIMEOUT;
        while Instant::now() < until {
            match self.serve_keychain(keychain, Duration::from_millis(200)) {
                Err(()) => return None,
                Ok(Some(message)) if message["type"] == "response" && message["id"] == id => {
                    return Some(message);
                }
                Ok(Some(message)) if message["type"] == "event" => self.events.push(message),
                Ok(_) => {}
            }
        }
        panic!("no response to {method}");
    }
}

// ----- The key store's helper, as main runs it (design 0013, PRF-7c)

/// Main's executor for one `shell.keystore` request: the real helper, run
/// with the request's fields as argv (`--op`, `--policy`, `--item`, and
/// `--reply-key` and `--reason` when the request has them), stdin the null
/// device, and `env` besides the test's own; killed past 60 s, as main
/// kills it. Its one line, or `None` (no line, or more than one).
pub fn run_keystore_helper(params: &Value, env: &[(&str, &str)]) -> Option<Value> {
    assert!(params.get("sealed").is_none(), "{params}");
    let mut args = vec!["keystore".to_owned()];
    for (field, flag) in [
        ("op", "--op"),
        ("policy", "--policy"),
        ("item", "--item"),
        ("reply_key", "--reply-key"),
        ("reason", "--reason"),
    ] {
        if let Some(value) = params.get(field) {
            args.push(flag.to_owned());
            args.push(value.as_str().unwrap().to_owned());
        }
    }
    let mut command = Command::new(BIN);
    command
        .args(&args)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = {
        let _spawning = spawning();
        command.spawn().unwrap()
    };
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = (&mut stdout).take(4097).read_to_end(&mut bytes);
        bytes
    });
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let bytes = reader.join().unwrap();
    let line = std::str::from_utf8(&bytes)
        .ok()?
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))?;
    Some(serde_json::from_str(line).unwrap())
}

/// Whether CI's step made a private session bus with its own Secret Service
/// (design 0013's PRF-7 C1): `FREEDOM_TEST_SECRET_SERVICE` holds the
/// address of the bus it made, on Linux only. Panics, before any key-store
/// call, if that isn't this process's session bus, or if it is the user's
/// own (under `/run/user/`, or `$XDG_RUNTIME_DIR/bus`): then the user's
/// login keyring would be used. Everywhere else the Secret Service tests
/// return at once, except where `FREEDOM_TEST_SECRET_SERVICE_REQUIRED` is
/// set (CI's Secret Service job): there a missing bus fails, so the job
/// can't pass by skipping them.
pub fn secret_service_bus() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    let Some(made) = std::env::var_os("FREEDOM_TEST_SECRET_SERVICE") else {
        assert!(
            std::env::var_os("FREEDOM_TEST_SECRET_SERVICE_REQUIRED").is_none(),
            "the job requires the private bus, and its step made none"
        );
        return false;
    };
    let made = made.into_string().unwrap();
    let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
    assert_eq!(
        bus.as_deref(),
        Some(made.as_str()),
        "the session bus isn't the one CI's step made"
    );
    assert!(
        !made.contains("/run/user/"),
        "{made} is a user's own session bus"
    );
    if let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR") {
        assert!(
            !made.contains(&format!("{runtime}/bus")),
            "{made} is this user's own session bus"
        );
    }
    // dbus-run-session's own bus: its address carries the daemon's GUID.
    assert!(made.contains("guid="), "{made}: no bus a step started");
    true
}

/// The attributes of Freedom's key-store item `item` in the Secret Service
/// (`keystore::secret_service`'s).
#[cfg(target_os = "linux")]
fn secret_service_attributes(item: &str) -> std::collections::HashMap<&str, &str> {
    std::collections::HashMap::from([("service", "baby.freedom.keystore"), ("item", item)])
}

/// Whether the private bus's Secret Service holds Freedom's item `item`,
/// locked or not, in any collection: asked with secret-service itself, the
/// test's own connection. Only after [`secret_service_bus`].
#[cfg(target_os = "linux")]
pub fn secret_service_holds(item: &str) -> bool {
    secret_service_count(item) > 0
}

/// How many items with Freedom's attributes for `item` the private bus's
/// Secret Service holds.
#[cfg(target_os = "linux")]
pub fn secret_service_count(item: &str) -> usize {
    use secret_service::{EncryptionType, blocking::SecretService};
    let service = SecretService::connect(EncryptionType::Plain).unwrap();
    let found = service
        .search_items(secret_service_attributes(item))
        .unwrap();
    found.unlocked.len() + found.locked.len()
}

/// Removes Freedom's item `item` from the private bus's Secret Service, as
/// a user would by hand.
#[cfg(target_os = "linux")]
pub fn secret_service_remove(item: &str) {
    use secret_service::{EncryptionType, blocking::SecretService};
    let service = SecretService::connect(EncryptionType::Plain).unwrap();
    let found = service
        .search_items(secret_service_attributes(item))
        .unwrap();
    for item in found.unlocked {
        item.delete().unwrap();
    }
    assert!(found.locked.is_empty(), "a locked item");
}

#[cfg(not(target_os = "linux"))]
pub fn secret_service_holds(_item: &str) -> bool {
    unreachable!("no Secret Service here")
}

#[cfg(not(target_os = "linux"))]
pub fn secret_service_count(_item: &str) -> usize {
    unreachable!("no Secret Service here")
}

#[cfg(not(target_os = "linux"))]
pub fn secret_service_remove(_item: &str) {
    unreachable!("no Secret Service here")
}

/// A file the OS won't let the user read, as another program's hold (a
/// scanner's, a backup's) or a permission leaves it: on Unix its mode
/// `000`, on Windows a handle that shares nothing. Readable again once the
/// guard drops.
pub struct Unreadable {
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(windows)]
    _held: std::fs::File,
}

impl Unreadable {
    /// `path` made unreadable; `None` where the user reads it all the same
    /// (root, on Unix).
    pub fn make(path: &Path) -> Option<Unreadable> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(path).is_ok() {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
                return None;
            }
            Some(Unreadable {
                path: path.to_path_buf(),
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // A scanner may hold a file just written for a moment (a
            // sharing violation, as `fc_store::file` waits out on a read):
            // the open waits for it, a few seconds at most.
            const ERROR_SHARING_VIOLATION: i32 = 32;
            let mut tries = 0;
            let held = loop {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(0)
                    .open(path)
                {
                    Ok(held) => break held,
                    Err(error)
                        if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) && tries < 50 =>
                    {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    Err(error) => panic!("{}: {error}", path.display()),
                }
            };
            Some(Unreadable { _held: held })
        }
    }
}

#[cfg(unix)]
impl Drop for Unreadable {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600));
    }
}
