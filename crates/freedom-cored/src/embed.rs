//! The engine in an app's own process (design 0018).
//!
//! iOS lets an app start no process, so the app links this library and runs
//! what `freedom-cored serve` runs, on threads of its own process. The app
//! takes Electron main's place: it speaks the same protocol, frame by frame,
//! and fills in the same caller context.
//!
//! - **The same engine.** [`Engine::open`] runs [`serve::run`] itself. Only
//!   what would change the whole process is left out: hardening, the parent
//!   watch and confinement ([`serve::Host::App`]).
//! - **It ends, the app doesn't.** Whatever ends `serve` ends the engine
//!   only: a frame that breaks the protocol, storage it can't use, a panic.
//!   The vault is wiped as at a process's exit, and [`App::ended`] says why
//!   ([`End`]). The app opens a new engine to go on, which starts locked.
//! - **One writer.** A job past its commit point may outlive the engine,
//!   where on desktop it would have died with the process. It keeps the gate
//!   until it is done ([`crate::gate::Held`]), so the next engine on that
//!   directory waits for it.
//! - **[`App::ended`] is the last call,** so what the calls use can be freed
//!   once it returns ([`Calls`]).
//! - **One engine at a time** in a process: they would share the log.
//! - **A hang can't be killed.** The app has no process to kill, as main
//!   has; the engine's own deadlines are all there is.

use std::cell::Cell;
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fc_keystore::{
    Capabilities, CopyStore, ItemId, KeyStore, KeyStoreError, Label, OldAppStore, OldItem, Place,
    Policy, Reason, Sealed, WrapKey,
};
use fc_protocol::frame::MAX_PAYLOAD;
/// Which key a page's grants are under. The app calls it itself: it is asked
/// for at each message of a page.
pub use fc_swarm_provider::stores::origin::page_key;
use zeroize::Zeroizing;

use crate::copies::Copies;
use crate::exit::Exit;
use crate::keystore::{Keys, unavailable};
use crate::old_wallet::OldApp;
use crate::{app_nodes, log, nodes, serve};

/// How long the engine waits for `core.hello`, as `serve` does (0001).
const HELLO: Duration = Duration::from_secs(10);
/// How long the end of an engine waits for its last log lines.
const LOG_DRAIN: Duration = Duration::from_millis(500);
/// How much [`Engine::send`] queues before it waits for the engine to read.
/// A frame may pass it, so what waits is less than this and one frame.
const QUEUED: usize = MAX_PAYLOAD;
/// The bytes before a frame's payload: its length and its kind.
const HEADER: usize = 5;

/// The profile an engine works on. Every directory is absolute and
/// normalized, as `serve`'s arguments are (design 0017, C1).
#[derive(Debug, Clone)]
pub struct Profile {
    /// The vault and what lies beside it (`--data-dir`).
    pub identity_dir: PathBuf,
    /// The locks, outside `identity_dir` (`--lock-dir`). The gate is a file
    /// in here named after `identity_dir`: whoever works on the stores below
    /// must name the same two directories, always, or nothing keeps two of
    /// them apart.
    pub lock_dir: PathBuf,
    /// The Freedom root (`--grant-root`), which `core.hello` must name.
    pub freedom_root: PathBuf,
    /// The Bee node's directory (`--node-root bee=`).
    pub bee_root: Option<PathBuf>,
    /// The Radicle home (`--node-root radicle=`).
    pub radicle_root: Option<PathBuf>,
}

/// What the engine keeps in the OS's key store, by calls of its own: an app
/// has no helper process, and its own is the one the OS answers (design
/// 0019). Its calls may wait for the user, on the engine's threads.
#[derive(Clone)]
pub struct Stores {
    /// The wrapping keys of the profile's secrets file.
    pub keys: Arc<Keys>,
    /// The backup copies of the user's wallets, whichever profile made them.
    pub copies: Arc<Copies>,
    /// What the app before this core kept there (design 0021).
    pub old_app: Arc<OldApp>,
}

impl Stores {
    /// The iOS Keychain. It answers only in an app: a program without one
    /// has no entitlement for it.
    #[cfg(target_os = "ios")]
    pub fn keychain() -> Stores {
        Stores {
            keys: Arc::new(crate::keystore::ios::Keychain),
            copies: Arc::new(crate::keystore::ios::WalletCopies),
            old_app: Arc::new(crate::keystore::ios::OldItems),
        }
    }

    /// None: every secret that needs one is refused, and what the profile
    /// says is in one stays as it is. No copy can be made or read.
    pub fn none() -> Stores {
        Stores {
            keys: Arc::new(NoKeys),
            copies: Arc::new(NoKeys),
            old_app: Arc::new(NoKeys),
        }
    }
}

/// No key store.
struct NoKeys;

impl KeyStore for NoKeys {
    fn capabilities(&self) -> Capabilities {
        Capabilities::NONE
    }
    fn create(&self, _: Policy, _: &Label) -> Result<(WrapKey, Sealed), KeyStoreError> {
        Err(unavailable("unsupported"))
    }
    fn open(&self, _: &Sealed, _: Option<Reason>) -> Result<WrapKey, KeyStoreError> {
        Err(unavailable("unsupported"))
    }
    fn forget(&self, _: &Sealed) -> Result<(), KeyStoreError> {
        Err(unavailable("unsupported"))
    }
}

impl CopyStore for NoKeys {
    fn add(&self, _: ItemId, _: Place, _: &[u8]) -> Result<(), KeyStoreError> {
        Err(unavailable("unsupported"))
    }
    fn get(&self, _: ItemId, _: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        Err(unavailable("unsupported"))
    }
    fn ids(&self, _: Place) -> Result<Vec<ItemId>, KeyStoreError> {
        Err(unavailable("unsupported"))
    }
    fn remove(&self, _: ItemId, _: Place) -> Result<(), KeyStoreError> {
        Err(unavailable("unsupported"))
    }
}

impl OldAppStore for NoKeys {
    fn get(&self, _: OldItem, _: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        Err(unavailable("unsupported"))
    }
    fn remove(&self, _: OldItem, _: Place) -> Result<(), KeyStoreError> {
        Err(unavailable("unsupported"))
    }
}

/// What the engine calls, each from a thread of its own.
///
/// A call copies what it needs and returns. It never waits, least of all for
/// another thread that may be using the engine: while one runs, the engine
/// can't end. None may panic. One that does ends the engine
/// ([`App::frame`]), or gets no further line ([`App::log`]).
pub trait App: Send + Sync + 'static {
    /// One frame from the engine, in order: its kind and its payload, which
    /// may hold a secret (a recovery phrase on its way to the screen) and is
    /// wiped when this returns. Where the engine's replies have waited for
    /// room behind this for 30 s with none taken, it takes the app for one
    /// that stopped reading, and ends once the call returns.
    fn frame(&self, kind: u8, payload: &[u8]);

    /// One log line: a JSON object, without its newline.
    fn log(&self, line: &str);

    /// The engine has ended: the last call, once every other has returned. A
    /// new engine can be opened from here on, in this call too.
    fn ended(&self, end: End);
}

/// Why an engine ended: `serve`'s exit codes, for an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The app closed it, or `core.shutdown` did.
    Closed,
    /// A bug in the engine.
    Internal,
    /// The profile's storage failed or was refused. Opening again won't
    /// help before that changes.
    Storage,
    /// Something else holds the profile: another process, or an engine that
    /// ended and whose last job hasn't. One that waits for the user ends with
    /// the OS's prompt, which nothing here takes back: open again once it is
    /// gone.
    LockHeld,
    /// The app broke the protocol, sent no `core.hello` in time, or stopped
    /// reading.
    Protocol,
}

impl From<Exit> for End {
    fn from(exit: Exit) -> End {
        match exit {
            Exit::Ok => End::Closed,
            Exit::Storage => End::Storage,
            Exit::LockHeld => End::LockHeld,
            Exit::Protocol => End::Protocol,
            // The last three belong to the program and its confinement: an
            // engine in an app returns none of them.
            Exit::Internal | Exit::Usage | Exit::Refused | Exit::Confinement => End::Internal,
        }
    }
}

/// Why [`Engine::open`] started nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// This process runs an engine already.
    Running,
    /// A directory isn't absolute and normalized.
    Directory,
    /// The thread couldn't be started.
    Thread,
}

/// Why [`Engine::send`] sent nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// The engine has ended or is ending.
    Ended,
    /// No frame has that payload's size.
    Size,
}

pub use crate::secrets::nodes::Node;

/// What a node starts with (design 0020).
#[derive(Debug)]
pub enum NodeStart {
    /// The wallet's key.
    Wallet(NodeKey),
    /// Radicle's of the app before this core (design 0021): the node goes on
    /// with it.
    Kept(NodeKey),
    /// There is no wallet: the identity in the node's own folder.
    Own,
    /// There is one, and its key isn't kept: after the next unlock.
    AfterUnlock,
}

/// A node's key, wiped when it is dropped.
pub struct NodeKey(Zeroizing<[u8; 32]>);

impl NodeKey {
    /// Swarm's secp256k1 key, or Radicle's Ed25519 secret seed. Whoever
    /// copies it wipes the copy.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeKey(<redacted>)")
    }
}

/// Why [`Engine::node_start`] can't say what a node starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeStartError {
    /// `core.hello` hasn't been answered yet.
    NotReady,
    /// The engine has ended.
    Ended,
    /// The key store gives nothing out, as while the phone is locked.
    Unavailable,
    /// The profile can't be read, or what an interrupted write left couldn't
    /// be settled.
    Storage,
}

/// Whether this process runs an engine.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// This process's one engine. Dropped once `serve` has returned.
struct Running;

impl Running {
    fn take() -> Option<Running> {
        // Made only where the place was free: dropping one frees it.
        (!RUNNING.swap(true, Ordering::AcqRel)).then(|| Running)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

/// The app, and whether it may be called. None but the last call begins once
/// the engine is over, and the last one waits for those still running.
struct Calls {
    app: Arc<dyn App>,
    state: Mutex<CallState>,
    returned: Condvar,
}

#[derive(Default)]
struct CallState {
    running: usize,
    over: bool,
}

thread_local! {
    /// Whether this thread is in a call to the app.
    static CALLING: Cell<bool> = const { Cell::new(false) };
}

/// A call to the app that is running.
struct Calling<'a>(&'a Calls);

impl Drop for Calling<'_> {
    fn drop(&mut self) {
        CALLING.set(false);
        let mut state = self.0.state();
        state.running = state.running.saturating_sub(1);
        self.0.returned.notify_all();
    }
}

impl Calls {
    fn new(app: Arc<dyn App>) -> Calls {
        Calls {
            app,
            state: Mutex::default(),
            returned: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, CallState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes `call`, unless the engine is over: then false.
    fn call(&self, call: impl FnOnce(&dyn App)) -> bool {
        let mut state = self.state();
        if state.over {
            return false;
        }
        state.running += 1;
        drop(state);
        CALLING.set(true);
        let _calling = Calling(self);
        call(&*self.app);
        true
    }

    /// No call begins from here on. Returns once those running have ended.
    fn finish(&self) {
        let mut state = self.state();
        state.over = true;
        while state.running > 0 {
            state = self
                .returned
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The last call, after [`Calls::finish`].
    fn ended(&self, end: End) {
        CALLING.set(true);
        // A panic of the app's changes nothing about how the engine ended.
        let _ = catch_unwind(AssertUnwindSafe(|| self.app.ended(end)));
        CALLING.set(false);
    }
}

/// A running engine. Dropping it closes it without waiting.
#[derive(Debug)]
pub struct Engine {
    inlet: Arc<Inlet>,
    nodes: Arc<app_nodes::Slot>,
    thread: Option<JoinHandle<End>>,
}

impl Engine {
    /// Starts the engine on `profile`, over `stores`. It then waits for
    /// `core.hello`, for 10 s. Everything after this, a gate held elsewhere included, is told
    /// by [`App::ended`].
    ///
    /// # Errors
    ///
    /// [`OpenError`], with nothing started and no call to `app`.
    pub fn open(profile: Profile, stores: Stores, app: Arc<dyn App>) -> Result<Engine, OpenError> {
        let started = Instant::now();
        let dirs = [
            Some(&profile.identity_dir),
            Some(&profile.lock_dir),
            Some(&profile.freedom_root),
            profile.bee_root.as_ref(),
            profile.radicle_root.as_ref(),
        ];
        if !dirs
            .into_iter()
            .flatten()
            .all(|dir| crate::journal::normalized_absolute(dir))
        {
            return Err(OpenError::Directory);
        }
        let running = Running::take().ok_or(OpenError::Running)?;
        let inlet = Arc::new(Inlet::default());
        let options = serve::Options {
            data_dir: profile.identity_dir,
            lock_dir: profile.lock_dir,
            hello_timeout: HELLO,
            started,
            grant_root: profile.freedom_root,
            user_data_dir: None,
            node_roots: nodes::NodeRootArgs {
                bee: profile.bee_root,
                radicle: profile.radicle_root,
            },
        };
        let given = Arc::clone(&inlet);
        let nodes = Arc::<app_nodes::Slot>::default();
        let slot = Arc::clone(&nodes);
        let calls = Arc::new(Calls::new(app));
        let thread = std::thread::Builder::new()
            .name("engine".into())
            .spawn(move || {
                let end = run(&options, stores, &given, &calls, slot);
                drop(running);
                calls.ended(end);
                end
            })
            .map_err(|_| OpenError::Thread)?;
        Ok(Engine {
            inlet,
            nodes,
            thread: Some(thread),
        })
    }

    /// Sends one frame. It waits while the engine has read none of the last
    /// mebibyte sent, so never call it on a thread the screen needs, or in
    /// a call the engine makes. [`Engine::stop`] ends the wait.
    ///
    /// The engine checks the frame, not this: one it refuses ends it
    /// ([`End::Protocol`]).
    ///
    /// # Errors
    ///
    /// [`SendError`], with nothing sent.
    pub fn send(&self, kind: u8, payload: &[u8]) -> Result<(), SendError> {
        self.inlet.send(kind, payload)
    }

    /// What `node` starts with now, for the one who starts it (design 0020).
    /// It waits for no job of the engine's, not even one that waits for the
    /// user, but it reads files and asks the key store: not on a thread the
    /// screen needs.
    ///
    /// # Errors
    ///
    /// [`NodeStartError`]. The node isn't started then, on no identity.
    pub fn node_start(&self, node: Node) -> Result<NodeStart, NodeStartError> {
        let nodes = self.nodes.get().map_err(|none| match none {
            app_nodes::NoNodes::Before => NodeStartError::NotReady,
            app_nodes::NoNodes::Ended => NodeStartError::Ended,
        })?;
        let start = nodes.start(node);
        // The key store may have taken its time, and the engine ended: then
        // the profile isn't this one's to speak for any more.
        if self.nodes.get().is_err() {
            return Err(NodeStartError::Ended);
        }
        match start {
            Ok(app_nodes::Start::Wallet(key)) => Ok(NodeStart::Wallet(NodeKey(key))),
            Ok(app_nodes::Start::Old { key, .. }) => Ok(NodeStart::Kept(NodeKey(key))),
            Ok(app_nodes::Start::Own) => Ok(NodeStart::Own),
            Ok(app_nodes::Start::AfterUnlock) => Ok(NodeStart::AfterUnlock),
            Err(error) if error.is_key_store() => Err(NodeStartError::Unavailable),
            Err(_) => Err(NodeStartError::Storage),
        }
    }

    /// Asks the engine to end, as main closing stdin does, and returns at
    /// once. What was sent before is still read. Asking again changes
    /// nothing.
    pub fn stop(&self) {
        self.inlet.close();
    }

    /// [`Engine::stop`], then waits for the end: [`App::ended`] has returned
    /// when this does.
    ///
    /// The engine takes at most 2 s for a job past its commit point and 2 s
    /// for frames already made. Before that it finishes what it is doing:
    /// its start, which waits up to 5 s for a gate held elsewhere, and what
    /// was sent. And it waits for the app's own calls to return.
    ///
    /// In a call the engine makes, it doesn't wait, since the engine waits
    /// for that call: `None`.
    pub fn close(mut self) -> Option<End> {
        self.stop();
        let thread = self.thread.take()?;
        if CALLING.get() {
            return None;
        }
        Some(thread.join().unwrap_or(End::Internal))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Runs `serve` to its end, whatever ends it, and the calls to the app to
/// theirs.
fn run(
    options: &serve::Options,
    stores: Stores,
    inlet: &Arc<Inlet>,
    calls: &Arc<Calls>,
    nodes: Arc<app_nodes::Slot>,
) -> End {
    let lines = Arc::clone(calls);
    let mut taken = true;
    log::init_to(move |line| {
        if !taken {
            return;
        }
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = String::from_utf8_lossy(line);
        // An app that panicked on a line gets no other.
        taken = catch_unwind(AssertUnwindSafe(|| lines.call(|app| app.log(&line)))).is_ok();
    });
    crate::report_flush_failures();
    let host = serve::Host::App {
        input: Box::new(Input {
            inlet: Arc::clone(inlet),
            read: 0,
        }),
        output: Box::new(Output {
            calls: Arc::clone(calls),
            frame: Zeroizing::new(Vec::new()),
        }),
        keys: stores.keys,
        copies: stores.copies,
        old_app: stores.old_app,
        nodes: Arc::clone(&nodes),
    };
    // A panic on the loop's thread drops its state, the vault with it, and
    // revokes its jobs, as a return does. The other threads tell the loop of
    // theirs.
    let end = catch_unwind(AssertUnwindSafe(|| serve::run(options, host)))
        .map_or(End::Internal, End::from);
    // Another engine may have the profile from here on.
    nodes.end();
    // The reader may still wait for a frame, or may never have started.
    inlet.end();
    log::finish(LOG_DRAIN);
    calls.finish();
    end
}

/// The app's frames on their way to the engine's reader: stdin's place, in
/// memory, so what they carry is wiped once read.
#[derive(Debug, Default)]
struct Inlet {
    queue: Mutex<Queue>,
    /// Something to read, or the end.
    readable: Condvar,
    /// Room to send, or the end.
    room: Condvar,
}

#[derive(Default)]
struct Queue {
    frames: VecDeque<Zeroizing<Vec<u8>>>,
    /// The bytes of `frames`.
    bytes: usize,
    closed: bool,
}

impl std::fmt::Debug for Queue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queue")
            .field("frames", &self.frames.len())
            .field("bytes", &self.bytes)
            .field("closed", &self.closed)
            .finish()
    }
}

impl Inlet {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn send(&self, kind: u8, payload: &[u8]) -> Result<(), SendError> {
        let header = header(kind, payload.len()).ok_or(SendError::Size)?;
        let mut queue = self.queue();
        while !queue.closed && queue.bytes >= QUEUED {
            crate::testhooks::send_waits();
            queue = self
                .room
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if queue.closed {
            return Err(SendError::Ended);
        }
        // Copied only now: a sender that waits holds no second copy.
        let mut frame = Zeroizing::new(Vec::with_capacity(HEADER + payload.len()));
        frame.extend_from_slice(&header);
        frame.extend_from_slice(payload);
        queue.bytes = queue.bytes.saturating_add(frame.len());
        queue.frames.push_back(frame);
        self.readable.notify_one();
        Ok(())
    }

    /// The app's end: what was sent is still read, and nothing more is
    /// taken.
    fn close(&self) {
        self.shut(false);
    }

    /// The engine's end: what nothing will read is wiped as well, and at
    /// once, or a sender would find room before it finds the end.
    fn end(&self) {
        self.shut(true);
    }

    fn shut(&self, wipe: bool) {
        let mut queue = self.queue();
        queue.closed = true;
        if wipe {
            queue.frames.clear();
            queue.bytes = 0;
        }
        drop(queue);
        self.readable.notify_all();
        self.room.notify_all();
    }
}

/// A frame's header: the length of what follows it, then its kind (0001).
/// Any kind: the engine's decoder judges it.
fn header(kind: u8, payload: usize) -> Option<[u8; HEADER]> {
    let length = (payload <= MAX_PAYLOAD)
        .then_some(payload)?
        .checked_add(1)?;
    let [a, b, c, d] = u32::try_from(length).ok()?.to_be_bytes();
    Some([a, b, c, d, kind])
}

/// The reader's end of the [`Inlet`].
struct Input {
    inlet: Arc<Inlet>,
    /// How much of the first frame has been read.
    read: usize,
}

impl Read for Input {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let mut queue = self.inlet.queue();
        loop {
            if let Some(frame) = queue.frames.front() {
                let left = frame.get(self.read..).unwrap_or_default();
                let count = left.len().min(buffer.len());
                buffer[..count].copy_from_slice(&left[..count]);
                if count < left.len() {
                    self.read += count;
                    return Ok(count);
                }
                // Read to its end: dropped, which wipes it.
                let length = frame.len();
                self.read = 0;
                queue.frames.pop_front();
                queue.bytes = queue.bytes.saturating_sub(length);
                self.inlet.room.notify_all();
                return Ok(count);
            }
            if queue.closed {
                return Ok(0);
            }
            queue = self
                .inlet
                .readable
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// The writer's end: stdout's place, which hands the app one whole frame at a
/// time.
struct Output {
    calls: Arc<Calls>,
    /// The frame being written, as far as it has come.
    frame: Zeroizing<Vec<u8>>,
}

impl Output {
    /// The length of the frame in hand, once its header is there.
    fn length(&self) -> Option<usize> {
        let (length, _) = self.frame.split_first_chunk::<4>()?;
        usize::try_from(u32::from_be_bytes(*length))
            .ok()?
            .checked_add(4)
    }

    /// Takes from `bytes` what the frame in hand still misses.
    fn take(&mut self, bytes: &[u8], whole: usize) -> usize {
        let count = whole.saturating_sub(self.frame.len()).min(bytes.len());
        // Room for the whole frame at once: growing would leave an unwiped
        // copy behind.
        if self.frame.capacity() < whole {
            let mut grown = Zeroizing::new(Vec::with_capacity(whole));
            grown.extend_from_slice(&self.frame);
            self.frame = grown;
        }
        self.frame.extend_from_slice(&bytes[..count]);
        count
    }
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let whole = self.length().unwrap_or(HEADER);
            let taken = self.take(rest, whole);
            rest = &rest[taken..];
            if self.length() != Some(self.frame.len()) {
                continue;
            }
            let frame = std::mem::replace(&mut self.frame, Zeroizing::new(Vec::new()));
            if let Some((kind, payload)) = frame.get(4..).and_then(<[u8]>::split_first)
                && !self.calls.call(|app| app.frame(*kind, payload))
            {
                return Err(ErrorKind::BrokenPipe.into());
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
