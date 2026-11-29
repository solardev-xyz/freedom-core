//! `swarm.publish`'s list measured by the allocator (design 0015, "A
//! folder's list"): what the machine allocates from the list's reservation
//! until it has read the list whole, or refused it, never passes the
//! list's charge ([`list_charge`]), for the lists that cost most: the
//! longest list of the shortest entries (the most items), the longest list
//! of the longest entries, paths written as escapes, and an entry of 64
//! KiB whose dense array the generic JSON reader parses before its rules
//! refuse it, last in the longest list and alone in a list of its own.
//!
//! The allocator reports every allocation and release to [`Counted`],
//! which counts only the test's thread while it holds [`one_at_a_time`]:
//! the machine runs on that thread, and the harness's own threads aren't
//! in the count. Main's side (the list's text) is made before the count
//! starts; each data frame is made before the one ahead of it is handed
//! over, so two are in flight at once, the whole window the charge covers.
//! What the machine holds of its own (its state and texts, the request's
//! base) is counted too, and the whole stays within the list's charge.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::alloc::System;
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::TestWorld;
use fc_swarm_provider::machine::node::MAX_FRAME;
use fc_swarm_provider::machine::shell::list::{ENTRY_MAX_BYTES, LIST_MAX_BYTES, list_charge};
use fc_swarm_provider::machine::shell::{Shell, ShellCall, ShellMethod, ShellOutcome};
use fc_swarm_provider::machine::{Effect, Event, Need};
use tracking_allocator::{AllocationGroupId, AllocationRegistry, AllocationTracker, Allocator};

#[global_allocator]
static ALLOC: Allocator<System> = Allocator::system();

thread_local! {
    /// Whether the allocator counts this thread ([`one_at_a_time`]).
    static COUNTED: Cell<bool> = const { Cell::new(false) };
}

/// What the counted thread holds, and the most it held since the last
/// reset.
static HELD: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy)]
struct Counted;

fn counted() -> bool {
    COUNTED.try_with(Cell::get).unwrap_or(false)
}

impl AllocationTracker for Counted {
    fn allocated(&self, _addr: usize, size: usize, _wrapped: usize, _group: AllocationGroupId) {
        if counted() {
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

static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct OneAtATime {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl Drop for OneAtATime {
    fn drop(&mut self) {
        COUNTED.set(false);
    }
}

/// Waits for the other tests here, then counts this thread.
fn one_at_a_time() -> OneAtATime {
    static TRACKER: std::sync::Once = std::sync::Once::new();
    let lock = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    TRACKER.call_once(|| {
        AllocationRegistry::set_global_tracker(Counted).unwrap();
        AllocationRegistry::enable_tracking();
    });
    drop(std::hint::black_box(Box::new(0u8)));
    COUNTED.set(true);
    OneAtATime { _lock: lock }
}

/// A list of exactly `bytes` bytes: entries of `path` (written as is in
/// the JSON), then short entries that pad it, then `last` if given.
fn list_of(bytes: usize, path: &str, last: Option<&str>) -> (String, u32) {
    let line = |k: u32, path: &str| format!(r#"{{"path":"{path}","bytes":0,"part":{k}}}"#) + "\n";
    let tail = last.map_or(0, str::len);
    let mut list = String::with_capacity(bytes);
    let mut k = 0u32;
    while list.len() + line(k, path).len() + 1024 + tail <= bytes {
        list.push_str(&line(k, path));
        k += 1;
    }
    loop {
        let room = bytes - list.len() - tail;
        let bare = line(k, "").len();
        if room <= 1000 {
            list.push_str(&line(k, &"b".repeat(room - bare)));
            k += 1;
            break;
        }
        list.push_str(&line(k, &"b".repeat(500 - bare)));
        k += 1;
    }
    if let Some(last) = last {
        list.push_str(last);
    }
    assert_eq!(list.len(), bytes);
    (list, k + 1)
}

/// The list through a publish's machine: the most the thread held past
/// what it held before the list's reservation was answered, and the
/// outcome if the list ended the request.
fn measure(list: &str, part: u32) -> (usize, Option<ShellOutcome>) {
    let params = format!(
        r#"{{"kind":"collection","list":{{"bytes":{},"part":{part}}},"batch":"{}","pin":true,"deferred":true}}"#,
        list.len(),
        "a1".repeat(32)
    );
    let call = ShellCall::parse(ShellMethod::Publish, &fc_json::parse(&params).unwrap()).unwrap();
    let mut world = TestWorld::new(1_767_225_600_000);
    let mut shell = Shell::start(call, &mut world);
    let effects = shell.take_effects();
    let [Effect::Ask(reserve)] = &effects[..] else {
        panic!("{effects:?}")
    };
    assert_eq!(reserve.charge, list_charge(list.len() as u64));
    let reserve = reserve.id;
    drop(effects);
    let hold = one_at_a_time();
    let base = HELD.load(Ordering::Relaxed);
    MOST.store(base, Ordering::Relaxed);
    shell.answer(&mut world, reserve, Event::Reserved);
    let mut effects = shell.take_effects();
    let Some(Effect::Ask(ask)) = effects.pop() else {
        panic!("the list's part")
    };
    assert_eq!(ask.need, Need::Part(part));
    let id = ask.id;
    drop(effects);
    shell.answer(&mut world, id, Event::PartHead(list.len() as u64));
    let mut frames = list.as_bytes().chunks(MAX_FRAME);
    let mut ahead = frames.next().map(<[u8]>::to_vec);
    while let Some(frame) = ahead.take() {
        // The next frame is in flight while this one is read.
        ahead = frames.next().map(<[u8]>::to_vec);
        shell.answer(&mut world, id, Event::Data(frame));
        drop(shell.take_effects());
        if shell.outcome().is_some() {
            break;
        }
    }
    drop(ahead);
    if shell.outcome().is_none() {
        shell.answer(&mut world, id, Event::End);
    }
    let most = MOST.load(Ordering::Relaxed) - base;
    let outcome = shell.outcome().cloned();
    drop(hold);
    drop(shell);
    (most, outcome)
}

#[test]
fn the_list_is_read_within_its_charge() {
    let max = LIST_MAX_BYTES as usize;
    let dense_array = format!(
        r#"{{"path":"a","bytes":0,"part":0,"x":[{}0]}}"#,
        "0,".repeat((ENTRY_MAX_BYTES - 40) / 2)
    ) + "\n";
    assert!(dense_array.len() <= ENTRY_MAX_BYTES);
    // The dense array with entries after it, so the next frame is in
    // flight while it is parsed: `around` bytes in all.
    let dense_between = |around: usize| {
        let tail_len = 2 * MAX_FRAME;
        let (head, part) = list_of(around - dense_array.len() - tail_len, "a", None);
        let (tail, _) = list_of(tail_len, "c", None);
        (format!("{head}{dense_array}{tail}"), part)
    };
    for (what, (list, part), refused) in [
        ("the shortest entries", list_of(max, "a", None), false),
        (
            "the longest entries",
            list_of(max, &"é".repeat((ENTRY_MAX_BYTES - 40) / 2), None),
            false,
        ),
        (
            "escaped paths",
            list_of(max, &r"\ud800é\n".repeat(400), None),
            false,
        ),
        (
            "a dense array refused, last",
            list_of(max, "a", Some(&dense_array)),
            true,
        ),
        (
            "a dense array refused, entries after it",
            dense_between(max),
            true,
        ),
        ("a small list", list_of(4096, "a/b/c.txt", None), false),
        // Where the parse is most of the charge: one entry of 64 KiB, then
        // two frames of short entries.
        (
            "a short list's dense array refused",
            dense_between(dense_array.len() + 2 * MAX_FRAME + 1024),
            true,
        ),
    ] {
        let (most, outcome) = measure(&list, part);
        let charge = list_charge(list.len() as u64);
        assert!(
            most <= charge,
            "{what}: {most} bytes held, past the charge of {charge}"
        );
        match outcome {
            None => assert!(!refused, "{what}: read whole"),
            Some(ShellOutcome::Invalid(_)) => assert!(refused, "{what}"),
            Some(other) => panic!("{what}: {other:?}"),
        }
    }
}
