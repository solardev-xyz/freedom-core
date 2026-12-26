//! T14 (design 0010's 2026-12-03 amendment; the plan's WSB-3): how long the
//! ACL walk of a grant of 100,000 entries, the walk's own bound, takes on
//! the runner, against main's hello deadline of 10 s from spawn. Four
//! walks: a first one cut off halfway (by the test seam, as main's deadline
//! would cut it), and the next, which finishes it, skipping the directories
//! the first finished; one after the grant's mark is taken away, which
//! skips every directory whole; and two with the mark (every later start),
//! which verify the grant's tree, each name opened to read its descriptor:
//! one unbounded, which reads all of it, and one with a start's budget of
//! 6 s, whose verification ends after a second. The times go to the job log
//! and the job summary. Nothing here fails on time: the numbers are the
//! result.
//!
//! A binary of its own, so no other test runs beside it. The test build
//! leaves `fc-service` unoptimized (its dependencies are optimized), so a
//! release build is no slower than this.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::Path;
use std::time::{Duration, Instant};

use fc_service::confine::acl::{
    self, Grant, GrantSid, Hook, MAX_ENTRIES, Stop, WalkOptions, Walked,
};
use fc_sys::sandbox::acl::{ObjectKind, SecurityDescriptor, info, set_kernel_object};

/// 250 directories of 399 files: 100,000 entries, about a Radicle home's
/// shape (git's 256 object directories).
const DIRECTORIES: u64 = 250;
const FILES_EACH: u64 = 399;

/// Main's hello deadline, from spawn (freedom-browser's service client).
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// The relaunched child's walk budget, from its start (`WALK_BUDGET`).
const WALK_BUDGET: Duration = Duration::from_secs(6);

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// `path`'s own DACL alone, as SDDL, or written back through its handle.
fn dacl(path: &Path, write: Option<&str>) -> String {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(7)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)
        .unwrap();
    if let Some(sddl) = write {
        let descriptor = SecurityDescriptor::from_sddl(sddl).unwrap();
        set_kernel_object(file.as_handle(), &descriptor, info::DACL).unwrap();
    }
    SecurityDescriptor::of_handle(file.as_handle(), ObjectKind::File, info::DACL)
        .and_then(|descriptor| descriptor.to_sddl(info::DACL))
        .unwrap()
}

fn timed(grant: &[Grant<'_>]) -> (Walked, Duration) {
    let started = Instant::now();
    let walked = acl::walk(grant);
    (walked, started.elapsed())
}

fn per_entry(time: Duration, entries: u64) -> f64 {
    time.as_secs_f64() * 1e6 / entries as f64
}

/// A hook event: which, how deep (its names from the grant's directory),
/// and when.
type Event = (Hook, usize, Instant);

/// Where a walk's time went, from its hook events: each span from one
/// event to the next, by the event it starts at. `Listing` to the next is a
/// directory's names (its files' work, for a directory of files),
/// `DirectoryWrite` to the next its second listing, `Mark` to the next its
/// own write, `Premark` to the next its pre-mark.
fn spans(events: &[Event], end: Instant) -> Vec<(&'static str, Duration, u64)> {
    let mut sums: Vec<(&'static str, Duration, u64)> =
        ["premark", "listing", "second listing", "mark"]
            .into_iter()
            .map(|name| (name, Duration::ZERO, 0))
            .collect();
    for (at, (hook, depth, when)) in events.iter().enumerate() {
        let next = events.get(at + 1).map_or(end, |(_, _, next)| *next);
        let index = match hook {
            Hook::Premark => 0,
            Hook::Listing if *depth > 0 => 1,
            Hook::DirectoryWrite => 2,
            Hook::Mark => 3,
            _ => continue,
        };
        sums[index].1 += next.saturating_duration_since(*when);
        sums[index].2 += 1;
    }
    sums
}

/// The open, read, write and read back of each file in `dir`, as the walk
/// changes a file: G's entry marked inherited and the label merged in,
/// asking for auto-inheritance. With `premark`, `dir` gets the pre-mark
/// first (G's inherit-only entry and label, marked inherited). The time
/// for the files alone.
fn child_writes(dir: &Path, g: &GrantSid, premark: bool) -> Duration {
    const WRITE_OWNER: u32 = 0x0008_0000;
    const READ_DATA: u32 = 0x0001;
    let merged = |path: &Path, ace: &str, label: &str, flags: u32| {
        let file = OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC | WRITE_OWNER | READ_DATA)
            .share_mode(3)
            .custom_flags(flags)
            .open(path)
            .unwrap();
        let parts = info::DACL | info::LABEL;
        let current = SecurityDescriptor::of_handle(file.as_handle(), ObjectKind::File, parts)
            .and_then(|descriptor| descriptor.to_sddl(parts))
            .unwrap();
        let dacl = current
            .split_once("S:")
            .map_or(current.as_str(), |(dacl, _)| dacl);
        let sddl = format!("{}{ace}S:{label}", dacl.replacen("D:", "D:AR", 1));
        let descriptor = SecurityDescriptor::from_sddl(&sddl).unwrap();
        set_kernel_object(file.as_handle(), &descriptor, parts).unwrap();
        let _ = SecurityDescriptor::of_handle(file.as_handle(), ObjectKind::File, parts)
            .and_then(|descriptor| descriptor.to_sddl(parts))
            .unwrap();
    };
    if premark {
        merged(
            dir,
            &format!("(A;OICIIOID;0x1301df;;;{g})"),
            "(ML;OICIIOID;NW;;;LW)",
            BACKUP_SEMANTICS | OPEN_REPARSE_POINT,
        );
    }
    let files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let started = Instant::now();
    for file in &files {
        merged(
            file,
            &format!("(A;ID;0x1301df;;;{g})"),
            "(ML;ID;NW;;;LW)",
            OPEN_REPARSE_POINT,
        );
    }
    started.elapsed()
}

#[test]
fn a_walk_of_100_000_entries_is_timed() {
    let entries = DIRECTORIES * (FILES_EACH + 1);
    assert_eq!(entries, MAX_ENTRIES);
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    let started = Instant::now();
    for directory in 0..DIRECTORIES {
        let directory = top.join(format!("{directory:02x}"));
        fs::create_dir(&directory).unwrap();
        for file in 0..FILES_EACH {
            fs::write(directory.join(format!("{file:038x}")), b"").unwrap();
        }
    }
    let made = started.elapsed();
    let top_dacl = dacl(&top, None);
    let grant = [Grant {
        path: &top,
        sid: GrantSid::of_path("acl-walk-timing", &top),
    }];

    let half = entries / 2;
    let mut events: Vec<Event> = Vec::new();
    let started = Instant::now();
    let first = acl::walk_with_hook(
        &grant,
        &WalkOptions {
            stop_after: Some(half),
            ..WalkOptions::default()
        },
        &mut |hook, _, names| events.push((hook, names.len(), Instant::now())),
    );
    let first_time = started.elapsed();
    let first_spans = spans(&events, started + first_time);
    assert_eq!(
        first,
        Walked {
            changed: half,
            stopped: Some(Stop::Seam),
            ..Walked::default()
        }
    );
    // Each directory is its files and itself: half the entries finish half
    // the directories, which the next walk skips whole.
    let mut events: Vec<Event> = Vec::new();
    let started = Instant::now();
    let rest = acl::walk_with_hook(&grant, &WalkOptions::default(), &mut |hook, _, names| {
        events.push((hook, names.len(), Instant::now()));
    });
    let rest_time = started.elapsed();
    let rest_spans = spans(&events, started + rest_time);
    assert_eq!(
        rest,
        Walked {
            changed: entries - half + 1,
            skipped: DIRECTORIES / 2,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    // Its mark taken away, through its handle, with `AR` so its `AI`, if
    // any, is kept.
    dacl(&top, Some(&top_dacl.replacen("D:", "D:AR", 1)));
    let (unmarked, unmarked_time) = timed(&grant);
    assert_eq!(
        unmarked,
        Walked {
            changed: 1,
            skipped: DIRECTORIES,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    let (marked, marked_time) = timed(&grant);
    assert_eq!(
        marked,
        Walked {
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    // As a start walks it: its verification ends after a second, its turn
    // left for the next start, and the walk is ready all the same.
    let started = Instant::now();
    let budgeted = acl::walk_with(
        &grant,
        &WalkOptions {
            deadline: Some(started + WALK_BUDGET),
            ..WalkOptions::default()
        },
    );
    let budgeted_time = started.elapsed();
    assert_eq!(
        budgeted,
        Walked {
            skipped: 1,
            turns_left: 1,
            ready: true,
            ..Walked::default()
        }
    );

    let fits = |time: Duration| match HELLO_DEADLINE.checked_sub(time) {
        Some(left) => format!("fits, {:.1} s left", left.as_secs_f64()),
        None => "does NOT fit".to_owned(),
    };
    let mut text = String::from("### ACL walk timing (T14)\n\n");
    text.push_str(
        "| walk | entries written | time | per entry written | against main's 10 s hello deadline |\n",
    );
    text.push_str("|---|---|---|---|---|\n");
    for (walk, written, time) in [
        (
            "first, cut off halfway: half the entries written",
            half,
            first_time,
        ),
        (
            "the next: the other half, then the grant's directory",
            entries - half + 1,
            rest_time,
        ),
        (
            "both: a whole first walk",
            entries + 1,
            first_time + rest_time,
        ),
        (
            "the grant's mark taken away: each directory skipped whole",
            1,
            unmarked_time,
        ),
        (
            "marked: the grant's tree verified, every name",
            0,
            marked_time,
        ),
        (
            "marked, with a start's 6 s budget: verified for a second",
            0,
            budgeted_time,
        ),
    ] {
        text.push_str(&format!(
            "| {walk} | {written} | {} ms | {} | {} |\n",
            time.as_millis(),
            if written == 0 {
                "-".to_owned()
            } else {
                format!("{:.1} µs", per_entry(time, written))
            },
            fits(time)
        ));
    }
    text.push_str(&format!(
        "\nMaking the {entries} entries took {} ms. `fc-service` unoptimized, its dependencies optimized (the test profile).\n",
        made.as_millis()
    ));
    // Where a whole first walk's time went, by the hooks around each
    // directory's steps: its files' work is in its listing.
    text.push_str(
        "\n| whole first walk, by step | directories | time | per file |\n|---|---|---|---|\n",
    );
    for ((name, first, count), (_, rest, more)) in first_spans.iter().zip(&rest_spans) {
        let time = *first + *rest;
        text.push_str(&format!(
            "| {name} | {} | {} ms | {:.1} µs |\n",
            count + more,
            time.as_millis(),
            per_entry(time, DIRECTORIES * FILES_EACH)
        ));
    }
    // A file's write in a directory pre-marked or not: whether the
    // parent's inheritable entry for G makes each child's write cost more.
    let bench = tmp.path().join("bench");
    fs::create_dir(&bench).unwrap();
    let g = GrantSid::of_path("acl-walk-timing-bench", &bench);
    let mut costs = [Duration::ZERO; 2];
    const ROUNDS: u64 = 4;
    for round in 0..ROUNDS {
        for premark in [round % 2 == 0, round % 2 != 0] {
            let dir = bench.join(format!("{round}-{premark}"));
            fs::create_dir(&dir).unwrap();
            for file in 0..FILES_EACH {
                fs::write(dir.join(format!("{file:038x}")), b"").unwrap();
            }
            costs[usize::from(premark)] += child_writes(&dir, &g, premark);
        }
    }
    // Each round writes one directory of each kind: a kind's time covers
    // every round's directory of it.
    let files = ROUNDS * FILES_EACH;
    text.push_str(&format!(
        "\nA file's open, read, write and read back, {files} files each: in a plain directory {:.1} µs, in a pre-marked one {:.1} µs.\n",
        per_entry(costs[0], files),
        per_entry(costs[1], files)
    ));
    let mut stderr = std::io::stderr();
    for line in text.lines() {
        let _ = writeln!(stderr, "acl-walk timing | {line}");
    }
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        let appended = OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .and_then(|mut file| file.write_all(text.as_bytes()));
        if let Err(error) = appended {
            let _ = writeln!(
                stderr,
                "acl-walk timing: the job summary wasn't written: {error}"
            );
        }
    }
}
