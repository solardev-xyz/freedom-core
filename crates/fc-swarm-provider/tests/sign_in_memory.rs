//! A storage sign-in's message measured by the allocator (design 0015, "The
//! swarm thread's memory"): the machine reserves the message's room
//! ([`sign_in::len`]) before the message exists, so counting it allocates
//! nothing; and [`sign_in::build`] then makes the message in one allocation
//! of exactly that room, with nothing else beside it. For the longest nonce
//! a request's frame can carry, with and without an expiry.
//!
//! The allocator reports every allocation and release to [`Counted`], which
//! counts only this test's thread while it measures.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::alloc::System;
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use fc_swarm_provider::sign_in::{self, SignIn, WebOrigin};
use tracking_allocator::{AllocationGroupId, AllocationRegistry, AllocationTracker, Allocator};

#[global_allocator]
static ALLOC: Allocator<System> = Allocator::system();

thread_local! {
    /// Whether the allocator counts this thread.
    static COUNTED: Cell<bool> = const { Cell::new(false) };
}

/// What the counted thread holds, the most it held, and how many
/// allocations it made, since the last reset.
static HELD: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
struct Counted;

fn counted() -> bool {
    COUNTED.try_with(Cell::get).unwrap_or(false)
}

impl AllocationTracker for Counted {
    fn allocated(&self, _addr: usize, size: usize, _wrapped: usize, _group: AllocationGroupId) {
        if counted() {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            let held = HELD.fetch_add(size, Ordering::Relaxed) + size;
            MOST.fetch_max(held, Ordering::Relaxed);
        }
    }

    fn deallocated(
        &self,
        _addr: usize,
        size: usize,
        _wrapped: usize,
        _source: AllocationGroupId,
        _current: AllocationGroupId,
    ) {
        if counted() {
            HELD.update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                held.saturating_sub(size)
            });
        }
    }
}

/// `f` run on this thread with the count on: its result, how many
/// allocations it made, and the most it held at once.
fn measure<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    static TRACKER: std::sync::Once = std::sync::Once::new();
    TRACKER.call_once(|| {
        AllocationRegistry::set_global_tracker(Counted).unwrap();
        AllocationRegistry::enable_tracking();
    });
    drop(std::hint::black_box(Box::new(0u8)));
    HELD.store(0, Ordering::Relaxed);
    MOST.store(0, Ordering::Relaxed);
    ALLOCATIONS.store(0, Ordering::Relaxed);
    COUNTED.set(true);
    let out = std::hint::black_box(f());
    COUNTED.set(false);
    (
        out,
        ALLOCATIONS.load(Ordering::Relaxed),
        MOST.load(Ordering::Relaxed),
    )
}

#[test]
fn the_room_is_counted_and_the_message_built_in_one_allocation() {
    let near_frame = (1 << 20) - 1024;
    for expiry in [None, Some("2026-11-29T13:05:00.5+01:00")] {
        let parts = SignIn {
            origin: WebOrigin::of("https://storage.example").unwrap(),
            address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".to_owned(),
            nonce: "a".repeat(near_frame),
            issued_at: "2026-11-29T12:00:00Z".to_owned(),
            expiration_time: expiry.map(str::to_owned),
        };
        // Counting the room makes nothing.
        let (len, allocations, most) = measure(|| sign_in::len(&parts));
        assert_eq!((allocations, most), (0, 0), "{expiry:?}");
        assert!(len > near_frame, "{len}");
        // The message: one allocation, exactly the room, nothing beside it.
        let (message, allocations, most) = measure(|| sign_in::build(&parts));
        assert_eq!((allocations, most), (1, len), "{expiry:?}");
        assert_eq!((message.len(), message.capacity()), (len, len));
        assert!(sign_in::read(&message).is_some());
    }
}
