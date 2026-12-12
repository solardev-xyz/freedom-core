//! What the core's freed heap blocks still hold, for the unit tests that
//! show a secret leaves no unwiped copy behind (design 0001, "Secrets in
//! memory"): a Safe session ID
//! (`safe::methods::tests::messages::no_unwiped_copy_of_a_presented_session_id`)
//! and `deriveSharedSecrets`' secrets
//! (`swarm::engine::tests::secrets_tests::no_unwiped_copy_of_shared_secrets`).
//!
//! The unit tests' allocator on Linux is the system's, through
//! `tracking-allocator`, which tells [`Freed`] of each release once
//! tracking is on. Only such a test's child process ([`in_child`]) turns it
//! on ([`start`]); everywhere else each call passes through. The test
//! watches 16-byte pieces of its secrets ([`watch`]), then counts the
//! blocks freed holding one ([`found`]).

/// The binary's one allocator, which the tests share.
#[global_allocator]
static ALLOCATOR: tracking_allocator::Allocator<std::alloc::System> =
    tracking_allocator::Allocator::system();

/// The most pieces watched at once.
const PIECES: usize = 16;

/// What [`Freed`] looks for in each block freed: the pieces watched, the
/// pieces found, and the sizes of the first blocks found holding one.
struct Watch {
    pieces: [[u8; 16]; PIECES],
    len: usize,
    found: usize,
    sizes: [usize; 8],
}

static WATCH: std::sync::Mutex<Watch> = std::sync::Mutex::new(Watch {
    pieces: [[0; 16]; PIECES],
    len: 0,
    found: 0,
    sizes: [0; 8],
});

/// This process's memory (`/proc/self/mem`), opened before anything is
/// watched.
static MEMORY: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();

/// Looks in each block as it is freed for the pieces watched.
struct Freed;

impl tracking_allocator::AllocationTracker for Freed {
    fn allocated(&self, _: usize, _: usize, _: usize, _: tracking_allocator::AllocationGroupId) {}

    /// The block was released just before this call, nothing in between:
    /// its bytes are all still there but the system allocator's links in
    /// its first 16 (the wrapper's header and the object's first 8), which
    /// leave a 32-byte secret's second half. Allocates nothing, which could
    /// reuse the block.
    fn deallocated(
        &self,
        addr: usize,
        size: usize,
        _: usize,
        _: tracking_allocator::AllocationGroupId,
        _: tracking_allocator::AllocationGroupId,
    ) {
        let (Some(memory), Ok(mut watch)) = (MEMORY.get(), WATCH.try_lock()) else {
            return;
        };
        if watch.len == 0 {
            return;
        }
        let found = pieces_in(memory, addr, size, &watch.pieces[..watch.len]);
        if found > 0 {
            let blocks = watch.sizes.iter().take_while(|size| **size > 0).count();
            if let Some(slot) = watch.sizes.get_mut(blocks) {
                *slot = size;
            }
            watch.found += found;
        }
    }
}

/// How often any of `pieces` occurs in the `size` bytes at `addr`, read
/// through `memory` in chunks on the stack.
fn pieces_in(memory: &std::fs::File, addr: usize, size: usize, pieces: &[[u8; 16]]) -> usize {
    use std::os::unix::fs::FileExt as _;
    use zeroize::Zeroize as _;
    let mut chunk = [0u8; 4096];
    let (mut at, end) = (addr as u64, (addr as u64).saturating_add(size as u64));
    let mut found = 0;
    while at < end {
        let want = (end - at).min(chunk.len() as u64) as usize;
        // A mapping released with the block can't be read: nothing of it
        // is left.
        let Ok(got) = memory.read_at(&mut chunk[..want], at) else {
            break;
        };
        if got < 16 {
            break;
        }
        found += chunk[..got]
            .windows(16)
            .filter(|window| pieces.iter().any(|piece| piece.as_slice() == *window))
            .count();
        if at + got as u64 >= end {
            break;
        }
        // Overlapping, so a piece across two chunks is seen once.
        at += (got - 15) as u64;
    }
    chunk.zeroize();
    found
}

/// From now on, each block freed in this process is looked in.
pub(crate) fn start() {
    use tracking_allocator::AllocationRegistry;
    MEMORY
        .set(std::fs::File::open("/proc/self/mem").unwrap())
        .unwrap();
    AllocationRegistry::set_global_tracker(Freed).unwrap();
    AllocationRegistry::enable_tracking();
}

/// Watches for `pieces` too, from now on.
pub(crate) fn watch(pieces: &[[u8; 16]]) {
    let mut watch = WATCH.lock().unwrap();
    let len = watch.len;
    watch.pieces[len..len + pieces.len()].copy_from_slice(pieces);
    watch.len += pieces.len();
}

/// The pieces found since the last call, and the sizes of the blocks.
pub(crate) fn found() -> (usize, [usize; 8]) {
    let mut watch = WATCH.lock().unwrap();
    let found = (watch.found, watch.sizes);
    watch.found = 0;
    watch.sizes = [0; 8];
    found
}

/// Runs the test at `path` (from the crate's root, as the test harness
/// names it) again, alone, in a child process, and checks that it passed
/// there; true in the child.
pub(crate) fn in_child(path: &str) -> bool {
    const CHILD: &str = "FREEDOM_CORED_TEST_RESIDUE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([path, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child failed:\n{stdout}\n{stderr}"
    );
    false
}
