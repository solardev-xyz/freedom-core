//! T14 (design 0010's 2026-12-03 amendment; the plan's WSB-3): how long the
//! ACL walk of a grant of 100,000 entries, the walk's own bound, takes on
//! the runner, against main's hello deadline of 10 s from spawn. Three
//! walks: a first one, which changes every entry; one after its mark is
//! taken away, which finds every entry done (a start after a walk cut off
//! at the end); and one with the mark, which reads the grant's directory
//! alone (every later start). The times go to the job log and the job
//! summary. Nothing here fails on time: the numbers are the result.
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

use fc_service::confine::acl::{self, Grant, GrantSid, MAX_ENTRIES, Walked};
use fc_sys::sandbox::acl::{ObjectKind, SecurityDescriptor, info, set_kernel_object};

/// 250 directories of 399 files: 100,000 entries, about a Radicle home's
/// shape (git's 256 object directories).
const DIRECTORIES: u64 = 250;
const FILES_EACH: u64 = 399;

/// Main's hello deadline, from spawn (freedom-browser's service client).
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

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

    let (first, first_time) = timed(&grant);
    assert_eq!(
        first,
        Walked {
            changed: entries + 1,
            finished: true,
            ..Walked::default()
        }
    );
    // Its mark taken away, through its handle, with `AR` so its `AI`, if
    // any, is kept.
    dacl(&top, Some(&top_dacl.replacen("D:", "D:AR", 1)));
    let (resumed, resumed_time) = timed(&grant);
    assert_eq!(
        resumed,
        Walked {
            changed: 1,
            skipped: entries,
            finished: true,
            ..Walked::default()
        }
    );
    let (marked, marked_time) = timed(&grant);
    assert_eq!(
        marked,
        Walked {
            skipped: 1,
            finished: true,
            ..Walked::default()
        }
    );

    let fits = |time: Duration| match HELLO_DEADLINE.checked_sub(time) {
        Some(left) => format!("fits, {:.1} s left", left.as_secs_f64()),
        None => "does NOT fit".to_owned(),
    };
    let mut text = String::from("### ACL walk timing (T14)\n\n");
    text.push_str(
        "| walk | entries read | time | per entry | against main's 10 s hello deadline |\n",
    );
    text.push_str("|---|---|---|---|---|\n");
    for (walk, read, time) in [
        (
            "first: every entry changed, then the grant's directory",
            entries + 1,
            first_time,
        ),
        (
            "resumed: every entry done, the grant's directory changed",
            entries + 1,
            resumed_time,
        ),
        ("marked: the grant's directory alone", 1, marked_time),
    ] {
        text.push_str(&format!(
            "| {walk} | {read} | {} ms | {:.1} µs | {} |\n",
            time.as_millis(),
            per_entry(time, read),
            fits(time)
        ));
    }
    text.push_str(&format!(
        "\nMaking the {entries} entries took {} ms. `fc-service` unoptimized, its dependencies optimized (the test profile).\n",
        made.as_millis()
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
