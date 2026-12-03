//! The ACL walk of the restricted token's grants (design 0010, D4; its
//! 2026-12-03 amendment, T6 and T10; the plan's WSB-3), on a real NTFS
//! directory: every entry's DACL and label read back as SDDL through its own
//! handle, a reparse point's own, never its target's. Windows only; T14's
//! timing is `acl_walk_timing.rs`.

#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fc_service::confine::acl::{self, Grant, GrantSid, Stop, WalkOptions, Walked};
use fc_sys::sandbox::acl::{
    Dacl, Inheritance, ObjectKind, SecurityDescriptor, Update, info, set_kernel_object, set_path,
};
use fc_sys::sandbox::token::Token;

/// The gate namespace G is derived in here.
const NAMESPACE: &str = "acl-walk-test";

/// `READ_CONTROL | WRITE_DAC`, and the flags a directory and a reparse point
/// itself are opened with.
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

fn g_for(dir: &Path) -> GrantSid {
    GrantSid::of_path(NAMESPACE, dir)
}

fn grant(path: &Path) -> Grant<'_> {
    Grant {
        path,
        sid: g_for(path),
    }
}

/// G's entry with `flags`, as Windows writes it.
fn ace(flags: &str, g: &GrantSid) -> String {
    format!("(A;{flags};0x1301df;;;{g})")
}

/// The Low label with `flags`.
fn label(flags: &str) -> String {
    format!("(ML;{flags};NW;;;LW)")
}

/// `path`'s own DACL and label as SDDL: a reparse point's own, not its
/// target's.
fn sddl(path: &Path) -> String {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(7)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    SecurityDescriptor::of_handle(file.as_handle(), ObjectKind::File, info::DACL | info::LABEL)
        .and_then(|descriptor| descriptor.to_sddl(info::DACL | info::LABEL))
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// An entry's DACL and label, parsed from Windows' SDDL: the DACL's flags
/// and entries, and the SACL's label entries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Acl {
    flags: String,
    dacl: Vec<String>,
    labels: Vec<String>,
}

fn parse(sddl: &str) -> Acl {
    let (dacl, sacl) = sddl.split_once("S:").unwrap_or((sddl, ""));
    let dacl = dacl
        .strip_prefix("D:")
        .unwrap_or_else(|| panic!("no DACL: {sddl}"));
    let split = |body: &str| {
        let first = body.find('(').unwrap_or(body.len());
        let entries: Vec<String> = body[first..]
            .split_inclusive(')')
            .map(str::to_owned)
            .collect();
        (body[..first].to_owned(), entries)
    };
    let (flags, dacl) = split(dacl);
    let (_, labels) = split(sacl);
    Acl {
        flags,
        dacl,
        labels,
    }
}

fn acl_of(path: &Path) -> Acl {
    parse(&sddl(path))
}

/// Whether an SDDL entry is marked inherited.
fn inherited(entry: &str) -> bool {
    entry
        .split(';')
        .nth(1)
        .is_some_and(|flags| flags.as_bytes().chunks(2).any(|pair| pair == b"ID"))
}

/// `after` is `before` with G's entry `ace` merged in at `at` and nothing
/// else in the DACL changed, and with `label` as its only label.
fn assert_merged(before: &Acl, after: &Acl, ace: &str, at: usize, label: &str, what: &str) {
    let mut expected = before.dacl.clone();
    expected.insert(at, ace.to_owned());
    assert_eq!(after.dacl, expected, "{what}: {before:?} -> {after:?}");
    assert_eq!(after.flags, before.flags, "{what}");
    assert_eq!(after.labels, [label.to_owned()], "{what}");
}

/// Where a grant's directory's own entry goes: before its first inherited
/// entry, or last.
fn own_place(before: &Acl) -> usize {
    before
        .dacl
        .iter()
        .position(|entry| inherited(entry))
        .unwrap_or(before.dacl.len())
}

/// Makes each of `names` under `root`: a directory for a name ending in `/`,
/// else a file.
fn make(root: &Path, names: &[&str]) {
    for name in names {
        let path = root.join(name.trim_end_matches('/'));
        if name.ends_with('/') {
            fs::create_dir(&path).unwrap();
        } else {
            fs::write(&path, name.as_bytes()).unwrap();
        }
    }
}

/// A junction at `link` to `target` (`mklink /J`, which needs no
/// privilege).
fn junction(link: &Path, target: &Path) {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let output = Command::new(Path::new(&root).join("System32").join("cmd.exe"))
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "mklink /J: {output:?}");
}

/// Sets `path`'s DACL to the protected one `sddl` spells (its parent's
/// entries no longer inherited). Run before anything is made in it.
fn protect(path: &Path, sddl: &str) {
    let descriptor = SecurityDescriptor::from_sddl(sddl).unwrap();
    let Dacl::Acl(dacl) = descriptor.dacl().unwrap() else {
        panic!("no DACL in {sddl}");
    };
    set_path(
        path,
        &Update {
            dacl: Some((dacl, Inheritance::Protected)),
            ..Update::default()
        },
    )
    .unwrap();
}

/// Writes `dacl` (SDDL with a DACL alone) back to `path`'s own DACL,
/// through its handle, so nothing propagates: a grant's directory's mark
/// taken away.
fn restore_dacl(path: &Path, dacl: &str) {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(7)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)
        .unwrap();
    let descriptor = SecurityDescriptor::from_sddl(dacl).unwrap();
    set_kernel_object(file.as_handle(), &descriptor, info::DACL).unwrap();
}

/// This process's user, as an SDDL SID.
fn user() -> String {
    Token::process()
        .unwrap()
        .user()
        .unwrap()
        .to_string_sid()
        .unwrap()
}

/// Every path below `root`, `root` first, in a fixed order.
fn every_path(root: &Path) -> Vec<PathBuf> {
    let mut paths = vec![root.to_path_buf()];
    let mut at = 0;
    while at < paths.len() {
        let path = paths[at].clone();
        at += 1;
        let metadata = fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            let mut names: Vec<PathBuf> = fs::read_dir(&path)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            names.sort();
            paths.extend(names);
        }
    }
    paths
}

fn snapshot(root: &Path) -> Vec<(PathBuf, String)> {
    every_path(root)
        .into_iter()
        .map(|path| {
            let sddl = sddl(&path);
            (path, sddl)
        })
        .collect()
}

/// G's string form is Windows' own: `fc_sys`'s SID prints it, Windows'
/// SDDL conversion parses it back to the same SID, and the string parses
/// back to the same G. `of_path` is `derive` over the path's UTF-16.
#[test]
fn g_prints_and_parses_as_windows_does() {
    let path = Path::new(r"C:\Users\Alice\AppData\Roaming\Freedom\ipfs-data");
    let g = GrantSid::of_path("ipfs", path);
    let units: Vec<u16> = path.as_os_str().to_str().unwrap().encode_utf16().collect();
    assert_eq!(g, GrantSid::derive("ipfs", &units));
    assert_eq!(
        g.to_string(),
        "S-1-9-1179796557-2903053367-4207977533-1046765477-3085910593"
    );
    let sid = g.sid();
    assert!(sid.is_valid());
    let text = sid.to_string_sid().unwrap();
    assert_eq!(text, g.to_string());
    assert_eq!(GrantSid::parse(&text), Some(g));
    let descriptor = SecurityDescriptor::from_sddl(&format!("D:(A;;FA;;;{g})")).unwrap();
    assert_eq!(
        descriptor.to_sddl(info::DACL).unwrap(),
        format!("D:(A;;FA;;;{g})")
    );
    let random = GrantSid::from_random([0x5A; 16]);
    assert_eq!(random.sid().to_string_sid().unwrap(), random.to_string());
}

/// A new, empty directory gains its own entry for G, before its inherited
/// ones, and the Low label, and keeps every entry it had.
#[test]
fn a_new_directory_gains_its_own_entry_and_the_label() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    let before = acl_of(&top);
    assert!(
        before.dacl.iter().any(|entry| inherited(entry)),
        "{before:?}"
    );
    let walked = acl::walk(&[grant(&top)]);
    assert_eq!(
        walked,
        Walked {
            changed: 1,
            finished: true,
            ..Walked::default()
        }
    );
    let g = g_for(&top);
    assert_merged(
        &before,
        &acl_of(&top),
        &ace("OICI", &g),
        own_place(&before),
        &label("OICI"),
        "the grant's directory",
    );
    // What is made in it afterwards inherits both, in the walk's own form,
    // so a later walk finds it done.
    make(&top, &["later/", "later/file"]);
    assert!(acl_of(&top.join("later")).dacl.contains(&ace("OICIID", &g)));
    assert_eq!(acl_of(&top.join("later")).labels, [label("OICIID")]);
    assert!(
        acl_of(&top.join("later").join("file"))
            .dacl
            .contains(&ace("ID", &g))
    );
    assert_eq!(
        acl_of(&top.join("later").join("file")).labels,
        [label("ID")]
    );
    restore_dacl(&top, &format!("D:{}{}", before.flags, before.dacl.concat()));
    assert_eq!(
        acl::walk(&[grant(&top)]),
        Walked {
            changed: 1,
            skipped: 2,
            finished: true,
            ..Walked::default()
        }
    );
}

/// Nested directories and files each gain G's entry marked inherited, and
/// the label, after every entry they had; the grant's directory is written
/// last, after everything below it, and each directory before what it
/// holds.
#[test]
fn nested_entries_gain_the_entry_and_the_grant_s_directory_is_last() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    let names = [
        "a.txt",
        "empty/",
        "sub/",
        "sub/b.txt",
        "sub/deeper/",
        "sub/deeper/c.txt",
    ];
    make(&top, &names);
    let before: Vec<(PathBuf, Acl)> = every_path(&top)
        .into_iter()
        .map(|path| {
            let acl = acl_of(&path);
            (path, acl)
        })
        .collect();
    let g = g_for(&top);

    // Stopped before the last write: everything below has it, the grant's
    // directory not yet.
    let stopped = acl::walk_with(
        &[grant(&top)],
        &WalkOptions {
            stop_after: Some(names.len() as u64),
            ..WalkOptions::default()
        },
    );
    assert_eq!(
        stopped,
        Walked {
            changed: names.len() as u64,
            stopped: Some(Stop::Seam),
            ..Walked::default()
        }
    );
    assert_eq!(acl_of(&top), before[0].1, "the grant's directory, first");
    for (path, acl) in &before[1..] {
        let directory = path.is_dir();
        let flags = if directory { "OICIID" } else { "ID" };
        assert_merged(
            acl,
            &acl_of(path),
            &ace(flags, &g),
            acl.dacl.len(),
            &label(flags),
            &path.display().to_string(),
        );
    }

    let finished = acl::walk(&[grant(&top)]);
    assert_eq!(
        finished,
        Walked {
            changed: 1,
            skipped: names.len() as u64,
            finished: true,
            ..Walked::default()
        }
    );
    assert_merged(
        &before[0].1,
        &acl_of(&top),
        &ace("OICI", &g),
        own_place(&before[0].1),
        &label("OICI"),
        "the grant's directory",
    );

    // Each directory before what it holds: stopped after one write, the
    // directory has it, its file not yet.
    let other = tmp.path().join("other");
    fs::create_dir(&other).unwrap();
    make(&other, &["only/", "only/file"]);
    let file_before = acl_of(&other.join("only").join("file"));
    let one = acl::walk_with(
        &[grant(&other)],
        &WalkOptions {
            stop_after: Some(1),
            ..WalkOptions::default()
        },
    );
    assert_eq!(one.changed, 1);
    assert!(
        acl_of(&other.join("only"))
            .dacl
            .contains(&ace("OICIID", &g_for(&other)))
    );
    assert_eq!(acl_of(&other.join("only").join("file")), file_before);
}

/// A junction to a directory outside the grant, and a hard link to a file
/// outside it, are left as they are: the junction's own descriptor and
/// everything outside read back byte for byte as before. A file whose two
/// names are both inside gains the entry.
#[test]
fn a_junction_and_a_hard_link_out_are_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let (top, outside) = (tmp.path().join("grant"), tmp.path().join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&outside, &["linked", "canary", "inner/", "inner/file"]);
    make(&top, &["own.txt", "sub/", "twice-a"]);
    junction(&top.join("junction"), &outside);
    fs::hard_link(outside.join("linked"), top.join("hardlink")).unwrap();
    fs::hard_link(top.join("twice-a"), top.join("sub").join("twice-b")).unwrap();
    let outside_before = snapshot(&outside);
    let junction_before = sddl(&top.join("junction"));

    let walked = acl::walk(&[grant(&top)]);
    assert_eq!(
        walked,
        Walked {
            // own.txt, sub, the file named twice once, and the grant's
            // directory.
            changed: 4,
            skipped: 2,
            reparse_points: 1,
            linked_outside: 1,
            finished: true,
            ..Walked::default()
        }
    );
    assert_eq!(snapshot(&outside), outside_before, "outside the grant");
    assert_eq!(sddl(&top.join("junction")), junction_before, "the junction");
    let g = g_for(&top);
    for name in ["twice-a", "sub/twice-b", "own.txt"] {
        let acl = acl_of(&top.join(name));
        assert_eq!(
            acl.dacl
                .iter()
                .filter(|entry| **entry == ace("ID", &g))
                .count(),
            1,
            "{name}: {acl:?}"
        );
        assert_eq!(acl.labels, [label("ID")], "{name}");
    }
    assert!(!sddl(&top.join("hardlink")).contains(&g.to_string()));
}

/// A second walk changes nothing: every descriptor reads back as the first
/// left it, and only the grant's directory is read. With its mark taken
/// away, the next walk skips every entry below it and writes it alone.
#[test]
fn a_second_walk_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b/", "b/c", "b/d/", "b/d/e"]);
    let top_before = acl_of(&top);
    let first = acl::walk(&[grant(&top)]);
    assert_eq!(
        first,
        Walked {
            changed: 6,
            finished: true,
            ..Walked::default()
        }
    );
    let walked = snapshot(&top);
    assert_eq!(
        acl::walk(&[grant(&top)]),
        Walked {
            skipped: 1,
            finished: true,
            ..Walked::default()
        }
    );
    assert_eq!(snapshot(&top), walked);

    restore_dacl(
        &top,
        &format!("D:{}{}", top_before.flags, top_before.dacl.concat()),
    );
    assert_eq!(
        acl::walk(&[grant(&top)]),
        Walked {
            changed: 1,
            skipped: 5,
            finished: true,
            ..Walked::default()
        }
    );
    assert_eq!(snapshot(&top), walked);
}

/// A walk stopped halfway keeps what it did; the next one skips that,
/// writes the rest, then the grant's directory.
#[test]
fn a_stopped_walk_resumes_and_finishes() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b/", "b/c", "b/d/", "b/d/e", "f"]);
    let half = acl::walk_with(
        &[grant(&top)],
        &WalkOptions {
            stop_after: Some(3),
            ..WalkOptions::default()
        },
    );
    assert_eq!(
        half,
        Walked {
            changed: 3,
            stopped: Some(Stop::Seam),
            ..Walked::default()
        }
    );
    let after_half = snapshot(&top);
    let done: Vec<&(PathBuf, String)> = after_half
        .iter()
        .filter(|(_, sddl)| sddl.contains(&g_for(&top).to_string()))
        .collect();
    assert_eq!(done.len(), 3, "{after_half:#?}");
    let rest = acl::walk(&[grant(&top)]);
    assert_eq!(
        rest,
        Walked {
            changed: 4,
            skipped: 3,
            finished: true,
            ..Walked::default()
        }
    );
    for (path, sddl_then) in done {
        assert_eq!(&sddl(path), sddl_then, "{}", path.display());
    }
    assert!(
        snapshot(&top)
            .iter()
            .all(|(_, sddl)| sddl.contains(&g_for(&top).to_string()))
    );
}

/// The entries each DACL held are kept, in their order and with its flags:
/// a protected DACL of explicit entries with a deny first, a file's own
/// protected DACL, and inherited ones. An existing label is replaced by
/// Low's.
#[test]
fn existing_entries_are_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    let user = user();
    protect(
        &top,
        &format!("D:PAI(D;OICI;WD;;;BG)(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)"),
    );
    make(&top, &["plain", "own", "sub/", "labelled"]);
    protect(
        &top.join("own"),
        &format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FR;;;BU)"),
    );
    let medium = SecurityDescriptor::from_sddl("S:(ML;;NW;;;ME)").unwrap();
    set_path(
        &top.join("labelled"),
        &Update {
            label: medium.sacl().unwrap(),
            ..Update::default()
        },
    )
    .unwrap();
    let before: Vec<(PathBuf, Acl)> = every_path(&top)
        .into_iter()
        .map(|path| {
            let acl = acl_of(&path);
            (path, acl)
        })
        .collect();
    assert_eq!(acl_of(&top.join("labelled")).labels, ["(ML;;NW;;;ME)"]);

    let walked = acl::walk(&[grant(&top)]);
    assert_eq!(
        walked,
        Walked {
            changed: 5,
            finished: true,
            ..Walked::default()
        }
    );
    let g = g_for(&top);
    let (top_path, top_before) = &before[0];
    assert_eq!(top_before.flags, "PAI");
    assert_merged(
        top_before,
        &acl_of(top_path),
        &ace("OICI", &g),
        top_before.dacl.len(),
        &label("OICI"),
        "the grant's directory",
    );
    for (path, acl) in &before[1..] {
        let flags = if path.is_dir() { "OICIID" } else { "ID" };
        assert_merged(
            acl,
            &acl_of(path),
            &ace(flags, &g),
            acl.dacl.len(),
            &label(flags),
            &path.display().to_string(),
        );
    }
    assert!(acl_of(&top.join("own")).flags.starts_with('P'));
}

/// An entry the walk can't write is refused, and the grant's directory
/// stays unmarked, so the next walk tries again; once it can be written,
/// that walk finishes.
#[test]
fn a_refused_entry_leaves_the_grant_unmarked_until_it_is_fixed() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["ok", "locked"]);
    let user = user();
    // Read and its owner's implicit rights, but no WRITE_OWNER, which the
    // label needs.
    protect(&top.join("locked"), &format!("D:P(A;;FR;;;{user})"));
    let top_before = sddl(&top);

    let walked = acl::walk(&[grant(&top)]);
    assert_eq!(walked.changed, 1, "{walked:?}");
    assert_eq!(walked.refused, 1, "{walked:?}");
    assert!(!walked.finished);
    assert!(walked.refusal.is_some());
    assert_eq!(sddl(&top), top_before, "the grant's directory");

    protect(
        &top.join("locked"),
        &format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)"),
    );
    assert_eq!(
        acl::walk(&[grant(&top)]),
        Walked {
            changed: 2,
            skipped: 1,
            finished: true,
            ..Walked::default()
        }
    );
}

/// Past its entries or its levels the walk stops unfinished, the grant's
/// directory unmarked; at the bound itself it finishes.
#[test]
fn the_bounds_stop_the_walk_unfinished() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    make(
        &top,
        &["l1/", "l1/l2/", "l1/l2/l3/", "l1/l2/l3/file", "other"],
    );
    let top_before = sddl(&top);
    for (options, stop) in [
        (
            WalkOptions {
                max_entries: 4,
                ..WalkOptions::default()
            },
            Stop::Entries,
        ),
        (
            WalkOptions {
                max_levels: 3,
                ..WalkOptions::default()
            },
            Stop::Levels,
        ),
    ] {
        let walked = acl::walk_with(&[grant(&top)], &options);
        assert_eq!(walked.stopped, Some(stop), "{walked:?}");
        assert!(!walked.finished);
        assert_eq!(sddl(&top), top_before);
    }
    let walked = acl::walk_with(
        &[grant(&top)],
        &WalkOptions {
            max_entries: 5,
            max_levels: 4,
            stop_after: None,
        },
    );
    assert!(walked.finished, "{walked:?}");
}

/// Two grants, each with its own G, and a file named once in each: it is
/// inside the grants, so it gains both entries. With one G for both
/// grants, it gains that one once.
#[test]
fn a_file_named_in_two_grants_gains_each_grant_s_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let (one, two) = (tmp.path().join("one"), tmp.path().join("two"));
    fs::create_dir(&one).unwrap();
    fs::create_dir(&two).unwrap();
    make(&one, &["shared"]);
    fs::hard_link(one.join("shared"), two.join("shared")).unwrap();
    let walked = acl::walk(&[grant(&one), grant(&two)]);
    assert_eq!(
        walked,
        Walked {
            changed: 4,
            finished: true,
            ..Walked::default()
        }
    );
    let shared = acl_of(&one.join("shared"));
    assert!(shared.dacl.contains(&ace("ID", &g_for(&one))), "{shared:?}");
    assert!(shared.dacl.contains(&ace("ID", &g_for(&two))), "{shared:?}");

    let (three, four) = (tmp.path().join("three"), tmp.path().join("four"));
    fs::create_dir(&three).unwrap();
    fs::create_dir(&four).unwrap();
    make(&three, &["shared"]);
    fs::hard_link(three.join("shared"), four.join("shared")).unwrap();
    let g = g_for(&three);
    let walked = acl::walk(&[
        Grant {
            path: &three,
            sid: g,
        },
        Grant {
            path: &four,
            sid: g,
        },
    ]);
    assert!(walked.finished, "{walked:?}");
    let shared = acl_of(&four.join("shared"));
    assert_eq!(
        shared
            .dacl
            .iter()
            .filter(|entry| **entry == ace("ID", &g))
            .count(),
        1,
        "{shared:?}"
    );
}
