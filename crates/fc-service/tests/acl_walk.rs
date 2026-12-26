//! The ACL walk of the restricted token's grants (design 0010, D4; its
//! 2026-12-03 amendment, T6 and T10; the plan's WSB-3), on a real NTFS
//! directory: every entry's DACL and label read back as SDDL through its own
//! handle, a reparse point's own, never its target's.
//!
//! Most grants sit in a directory whose DACL is auto-inherited (`AI`), as a
//! user's profile is, so what is made in them has inherited entries; one
//! test also walks the runner's temporary directory, whose entries Windows
//! doesn't mark inherited. Windows only; T14's timing is
//! `acl_walk_timing.rs`.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsHandle as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use fc_service::confine::acl::{self, Grant, GrantSid, Hook, Stop, WalkOptions, Walked};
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

/// G's entry with `flags`, as Windows writes it: `OICIID` on a directory
/// (the grant's own included), `ID` on a file.
fn ace(flags: &str, g: &GrantSid) -> String {
    format!("(A;{flags};0x1301df;;;{g})")
}

/// The Low label with `flags`.
fn label(flags: &str) -> String {
    format!("(ML;{flags};NW;;;LW)")
}

/// The flags of G's entry and label on `path`, by its kind.
fn flags_for(path: &Path) -> &'static str {
    if path.is_dir() { "OICIID" } else { "ID" }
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

/// Every path below `root`, `root` first, in a fixed order, each with its
/// DACL and label.
fn acls(root: &Path) -> Vec<(PathBuf, Acl)> {
    every_path(root)
        .into_iter()
        .map(|path| {
            let acl = acl_of(&path);
            (path, acl)
        })
        .collect()
}

/// `after` is `before` with G's entry `ace` last and nothing else in the
/// DACL changed, its flags (`P`, `AI`) included, and with `label` as its only
/// label.
fn assert_merged(before: &Acl, after: &Acl, ace: &str, label: &str, what: &str) {
    let mut expected = before.dacl.clone();
    expected.push(ace.to_owned());
    assert_eq!(after.dacl, expected, "{what}: {before:?} -> {after:?}");
    assert_eq!(after.flags, before.flags, "{what}: {before:?} -> {after:?}");
    assert_eq!(after.labels, [label.to_owned()], "{what}");
}

/// `after` is `before` pre-marked and not yet marked: every entry it had,
/// as it had it (explicit or inherited, in order), G's inherit-only entry
/// merged last, marked inherited as every entry the walk writes is, its
/// flags kept, and the inherit-only label its only one, as the walk leaves
/// a directory it has listed but whose mark hasn't come. No entry for G
/// that the directory itself is granted by.
fn assert_premarked(before: &Acl, after: &Acl, g: &GrantSid, what: &str) {
    let mut expected = before.dacl.clone();
    expected.push(ace("OICIIOID", g));
    assert_eq!(after.dacl, expected, "{what}: {before:?} -> {after:?}");
    assert_eq!(after.flags, before.flags, "{what}: {before:?} -> {after:?}");
    assert_eq!(after.labels, [label("OICIIOID")], "{what}");
    assert!(!after.dacl.contains(&ace("OICIID", g)), "{what}: {after:?}");
}

/// Writes `sddl`'s DACL to `path` through its handle as given, without
/// asking for auto-inheritance, so its entries stay as written.
fn write_dacl(path: &Path, sddl: &str) {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(7)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)
        .unwrap();
    let descriptor = SecurityDescriptor::from_sddl(sddl).unwrap();
    set_kernel_object(file.as_handle(), &descriptor, info::DACL).unwrap();
}

/// Each of `before`'s paths as `assert_merged` has it, for `g`.
fn assert_all_merged(before: &[(PathBuf, Acl)], g: &GrantSid) {
    for (path, acl) in before {
        let flags = flags_for(path);
        assert_merged(
            acl,
            &acl_of(path),
            &ace(flags, g),
            &label(flags),
            &path.display().to_string(),
        );
    }
}

/// A directory in `tmp` whose DACL is auto-inherited, as a user's profile
/// is: protected, granting SYSTEM, Administrators and the user, so what is
/// made in it inherits those entries, marked inherited.
fn profile_like(tmp: &tempfile::TempDir) -> PathBuf {
    let root = tmp.path().join("profile");
    fs::create_dir(&root).unwrap();
    protect(
        &root,
        &format!(
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})",
            user()
        ),
    );
    root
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

/// Writes `before`'s DACL back to `path`, through its handle, so nothing
/// propagates, and with `AR` so its `AI` is kept: a grant's directory's mark
/// taken away.
fn restore_dacl(path: &Path, before: &Acl) {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(7)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)
        .unwrap();
    let dacl = format!("D:AR{}{}", before.flags, before.dacl.concat());
    let descriptor = SecurityDescriptor::from_sddl(&dacl).unwrap();
    set_kernel_object(file.as_handle(), &descriptor, info::DACL).unwrap();
    assert_eq!(
        (acl_of(path).flags, acl_of(path).dacl),
        (before.flags.clone(), before.dacl.clone())
    );
}

/// Whether this process's token has take-ownership, backup or restore
/// enabled (LUIDs 9, 17, 18): an open with backup semantics, as a directory
/// is opened by its path, then passes the DACL. Some runners' tokens have
/// them enabled; a standard user's never does.
fn privileged() -> bool {
    const ENABLED: u32 = 0x2;
    Token::process()
        .unwrap()
        .privileges()
        .unwrap()
        .iter()
        .any(|privilege| {
            matches!(privilege.luid, 9 | 17 | 18) && privilege.attributes & ENABLED != 0
        })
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

/// Whether `path` has G's entry in its final form, marked inherited: a
/// pre-mark's inherit-only entry isn't it.
fn has_mark(path: &Path, g: &GrantSid) -> bool {
    acl_of(path).dacl.contains(&ace(flags_for(path), g))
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

/// A new, empty directory gains G's entry, last, and the Low label, and
/// keeps every entry it had and its `AI`. What is made in it afterwards
/// inherits both in the walk's own form, which a later walk finds done.
#[test]
fn a_new_directory_gains_the_entry_and_the_label() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    let before = acl_of(&top);
    assert_eq!(before.flags, "AI");
    assert!(!before.dacl.is_empty(), "{before:?}");
    let walked = acl::walk(&[grant(&top)]);
    assert_eq!(
        walked,
        Walked {
            changed: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    let g = g_for(&top);
    assert_merged(
        &before,
        &acl_of(&top),
        &ace("OICIID", &g),
        &label("OICIID"),
        "the grant's directory",
    );
    make(&top, &["later/", "later/file"]);
    let later = acl_of(&top.join("later"));
    assert!(later.dacl.contains(&ace("OICIID", &g)), "{later:?}");
    assert_eq!(later.labels, [label("OICIID")]);
    let file = acl_of(&top.join("later").join("file"));
    assert!(file.dacl.contains(&ace("ID", &g)), "{file:?}");
    assert_eq!(file.labels, [label("ID")]);
    // Its mark taken away: `later` has both, so it is skipped whole.
    restore_dacl(&top, &before);
    assert_eq!(
        acl::walk(&[grant(&top)]),
        Walked {
            changed: 1,
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
}

/// Nested directories and files each gain G's entry, last, and the label,
/// keeping everything they had; each directory is written after what it
/// holds, the grant's directory last, and a later walk skips a written
/// directory whole. The same in the runner's temporary directory, whose
/// entries aren't marked inherited and whose DACLs have no `AI`.
#[test]
fn nested_entries_gain_the_entry_and_the_grant_s_directory_is_last() {
    let tmp = tempfile::tempdir().unwrap();
    let names = [
        "a.txt",
        "empty/",
        "sub/",
        "sub/b.txt",
        "sub/deeper/",
        "sub/deeper/c.txt",
    ];
    let root = profile_like(&tmp);
    for parent in [root.clone(), tmp.path().to_path_buf()] {
        let top = parent.join("grant");
        fs::create_dir(&top).unwrap();
        make(&top, &names);
        let before = acls(&top);
        let g = g_for(&top);

        // Stopped before the last write: everything below has it, the
        // grant's directory only its pre-mark, not yet its mark.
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
            },
            "{}",
            top.display()
        );
        assert_premarked(
            &before[0].1,
            &acl_of(&top),
            &g,
            &format!("{}, first", top.display()),
        );
        assert_all_merged(&before[1..], &g);

        // The next walk reads a.txt, empty and sub, skipping both
        // directories whole, and writes the grant's directory.
        let finished = acl::walk(&[grant(&top)]);
        assert_eq!(
            finished,
            Walked {
                changed: 1,
                skipped: 3,
                ready: true,
                finished: true,
                ..Walked::default()
            }
        );
        assert_all_merged(&before, &g);
    }

    // Each directory after what it holds: stopped after one write, the file
    // has it, its directory only its pre-mark.
    let other = root.join("other");
    fs::create_dir(&other).unwrap();
    make(&other, &["only/", "only/file"]);
    let directory_before = acl_of(&other.join("only"));
    let one = acl::walk_with(
        &[grant(&other)],
        &WalkOptions {
            stop_after: Some(1),
            ..WalkOptions::default()
        },
    );
    assert_eq!(one.changed, 1);
    assert!(
        acl_of(&other.join("only").join("file"))
            .dacl
            .contains(&ace("ID", &g_for(&other)))
    );
    assert_premarked(
        &directory_before,
        &acl_of(&other.join("only")),
        &g_for(&other),
        "only",
    );
}

/// A junction to a directory outside the grant, and a hard link to a file
/// outside it, are left as they are: the junction's own descriptor and
/// everything outside read back byte for byte as before. A file whose two
/// names are both inside gains the entry.
#[test]
fn a_junction_and_a_hard_link_out_are_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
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
    assert_eq!(snapshot(&outside), outside_before, "outside the grant");
    assert_eq!(sddl(&top.join("junction")), junction_before, "the junction");
    assert_eq!(
        walked,
        Walked {
            // own.txt, sub, the file named twice once, and the grant's
            // directory.
            changed: 4,
            skipped: 2,
            reparse_points: 1,
            linked_outside: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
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
/// left it; the marked grant's tree is verified, every descriptor read and
/// none counted. With its mark taken away, the next walk skips what is in
/// it (a directory whole) and writes it alone.
#[test]
fn a_second_walk_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b/", "b/c", "b/d/", "b/d/e"]);
    let top_before = acl_of(&top);
    let first = acl::walk(&[grant(&top)]);
    assert_eq!(
        first,
        Walked {
            changed: 6,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    let walked = snapshot(&top);
    let second = acl::walk(&[grant(&top)]);
    assert_eq!(snapshot(&top), walked, "after the second walk");
    assert_eq!(
        second,
        Walked {
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );

    restore_dacl(&top, &top_before);
    let third = acl::walk(&[grant(&top)]);
    assert_eq!(snapshot(&top), walked, "after the walk without the mark");
    assert_eq!(
        third,
        Walked {
            changed: 1,
            skipped: 2,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
}

/// A walk stopped halfway keeps what it did; the next one skips that,
/// writes the rest, then the grant's directory.
#[test]
fn a_stopped_walk_resumes_and_finishes() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b/", "b/c", "b/d/", "b/d/e", "f"]);
    let g = g_for(&top).to_string();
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
    // Directories it pre-marked hold G's inherit-only entry, not its mark.
    let done: Vec<&(PathBuf, String)> = after_half
        .iter()
        .filter(|(path, _)| has_mark(path, &g_for(&top)))
        .collect();
    assert_eq!(done.len(), 3, "{after_half:#?}");
    let rest = acl::walk(&[grant(&top)]);
    assert_eq!(
        rest,
        Walked {
            changed: 4,
            skipped: 3,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    for (path, sddl_then) in done {
        assert_eq!(&sddl(path), sddl_then, "{}", path.display());
    }
    assert!(snapshot(&top).iter().all(|(_, sddl)| sddl.contains(&g)));
}

/// A walk whose deadline has come (the relaunch's time budget, T14) stops
/// before it writes, unfinished, and changes nothing; the next walk
/// finishes.
#[test]
fn a_walk_past_its_deadline_stops_and_the_next_finishes() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b/", "b/c"]);
    let before = snapshot(&top);
    let stopped = acl::walk_with(
        &[grant(&top)],
        &WalkOptions {
            deadline: Some(std::time::Instant::now()),
            ..WalkOptions::default()
        },
    );
    assert_eq!(
        stopped,
        Walked {
            stopped: Some(Stop::Budget),
            ..Walked::default()
        }
    );
    assert_eq!(snapshot(&top), before);
    let rest = acl::walk(&[grant(&top)]);
    assert_eq!(
        rest,
        Walked {
            changed: 4,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
}

/// The entries each DACL held are kept, in their order and with its flags:
/// a protected DACL of explicit entries with a deny first, a file's own
/// protected DACL, and inherited ones. An existing label is replaced by
/// Low's.
#[test]
fn existing_entries_are_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    let user = user();
    protect(
        &top,
        &format!("D:PAI(D;OICI;WD;;;BG)(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)"),
    );
    make(&top, &["plain", "own", "sub/", "labelled"]);
    protect(
        &top.join("own"),
        &format!("D:PAI(A;;FA;;;{user})(A;;FA;;;SY)(A;;FR;;;BU)"),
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
    let before = acls(&top);
    assert_eq!(before[0].1.flags, "PAI");
    assert_eq!(acl_of(&top.join("own")).flags, "PAI");
    assert_eq!(acl_of(&top.join("labelled")).labels, ["(ML;;NW;;;ME)"]);

    let walked = acl::walk(&[grant(&top)]);
    assert_eq!(
        walked,
        Walked {
            changed: 5,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    assert_all_merged(&before, &g_for(&top));
}

/// An entry the walk can't write is refused, and the grant's directory
/// stays unmarked, so the next walk tries again; once it can be written,
/// that walk finishes. The refusal names the step and the open's own Win32
/// code (5), never a path; so does a grant's directory that can't be
/// written.
#[test]
fn a_refused_entry_leaves_the_grant_unmarked_until_it_is_fixed() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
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
    assert_eq!(
        walked.refusal.as_deref(),
        Some("opening an entry to write its DACL and label: Win32 error 5"),
        "{walked:?}"
    );
    // Pre-marked, as the walk lists it, but not marked.
    assert!(!has_mark(&top, &g_for(&top)), "the grant's directory");
    let _ = top_before;

    protect(
        &top.join("locked"),
        &format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)"),
    );
    assert_eq!(
        acl::walk(&[grant(&top)]),
        Walked {
            changed: 2,
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );

    // A grant's directory is opened by its path, with backup semantics,
    // which a token with backup or restore enabled passes the DACL with.
    let read_only = tmp.path().join("profile").join("read-only");
    fs::create_dir(&read_only).unwrap();
    protect(&read_only, &format!("D:P(A;OICI;FR;;;{user})"));
    if privileged() {
        let _ = writeln!(
            io::stderr(),
            "a_refused_entry: this token has backup, restore or take-ownership enabled, so a read-only grant's directory isn't refused here; that case is skipped"
        );
    } else {
        let walked = acl::walk(&[grant(&read_only)]);
        assert_eq!(
            walked,
            Walked {
                refused: 1,
                refusal: Some("opening an entry to write its DACL and label: Win32 error 5".into()),
                ..Walked::default()
            },
            "privileged: {}",
            privileged()
        );
    }
    protect(
        &read_only,
        &format!("D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)"),
    );
}

/// Past its entries or its levels the walk stops unfinished, the grant's
/// directory unmarked; at the bound itself it finishes.
#[test]
fn the_bounds_stop_the_walk_unfinished() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let names = ["l1/", "l1/l2/", "l1/l2/l3/", "l1/l2/l3/file", "other"];
    for (name, options, stop) in [
        (
            "entries",
            WalkOptions {
                max_entries: 4,
                ..WalkOptions::default()
            },
            Some(Stop::Entries),
        ),
        (
            "levels",
            WalkOptions {
                max_levels: 3,
                ..WalkOptions::default()
            },
            Some(Stop::Levels),
        ),
        (
            "at-the-bounds",
            WalkOptions {
                max_entries: 5,
                max_levels: 4,
                ..WalkOptions::default()
            },
            None,
        ),
    ] {
        let top = root.join(name);
        fs::create_dir(&top).unwrap();
        make(&top, &names);
        let walked = acl::walk_with(&[grant(&top)], &options);
        assert_eq!(walked.stopped, stop, "{name}: {walked:?}");
        assert_eq!(walked.ready, stop.is_none(), "{name}: {walked:?}");
        assert_eq!(has_mark(&top, &g_for(&top)), stop.is_none(), "{name}");
    }
}

/// Two grants, each with its own G, and a file named once in each: it is
/// inside the grants, so it gains both entries. With one G for both
/// grants, it gains that one once.
#[test]
fn a_file_named_in_two_grants_gains_each_grant_s_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (one, two) = (root.join("one"), root.join("two"));
    fs::create_dir(&one).unwrap();
    fs::create_dir(&two).unwrap();
    make(&one, &["shared"]);
    fs::hard_link(one.join("shared"), two.join("shared")).unwrap();
    let walked = acl::walk(&[grant(&one), grant(&two)]);
    assert_eq!(
        walked,
        Walked {
            changed: 4,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    let shared = acl_of(&one.join("shared"));
    assert!(shared.dacl.contains(&ace("ID", &g_for(&one))), "{shared:?}");
    assert!(shared.dacl.contains(&ace("ID", &g_for(&two))), "{shared:?}");

    let (three, four) = (root.join("three"), root.join("four"));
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
    assert!(walked.ready, "{walked:?}");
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

/// Whether any entry below `root` (`root` included) names G in its DACL.
fn entries_with_g(root: &Path, g: &GrantSid) -> Vec<PathBuf> {
    let g = g.to_string();
    snapshot(root)
        .into_iter()
        .filter(|(_, sddl)| sddl.contains(&g))
        .map(|(path, _)| path)
        .collect()
}

/// A directory renamed out of the grant once everything below it is done,
/// just before its own write (the walk's hook): the walk holds every
/// directory on its path open without `FILE_SHARE_DELETE`, so the rename is
/// refused, nothing outside the grant gains G, and the walk finishes.
#[test]
fn a_directory_moved_out_of_the_grant_mid_walk_takes_no_entry_out() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["sub/", "sub/file"]);
    let mut renamed: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, names| {
            if hook == Hook::DirectoryWrite && names == [OsString::from("sub")] && renamed.is_none()
            {
                renamed = Some(fs::rename(top.join("sub"), outside.join("sub")));
            }
        },
    );
    let g = g_for(&top);
    assert_eq!(
        entries_with_g(&outside, &g),
        Vec::<PathBuf>::new(),
        "G outside the grant: {walked:?}, the rename {renamed:?}"
    );
    assert!(
        matches!(renamed, Some(Err(_))),
        "the rename went through: {renamed:?}"
    );
    assert!(walked.ready, "{walked:?}");
    assert_eq!(entries_with_g(&top, &g).len(), 3, "{walked:?}");
}

/// A pending directory (one holding a file with two names) renamed out of
/// the grant and replaced by a fresh directory with a file of its own, just
/// before pass 3 marks it: the walk holds a pending directory open, without
/// `FILE_SHARE_DELETE`, until it marks it, so the swap is refused. A walk
/// that reports finished leaves nothing in the grant without G.
#[test]
fn a_pending_directory_replaced_mid_walk_is_not_marked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["pending/", "pending/twice-a"]);
    fs::hard_link(
        top.join("pending").join("twice-a"),
        top.join("pending").join("twice-b"),
    )
    .unwrap();
    let mut replaced: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, names| {
            if hook == Hook::PendingWrite
                && names == [OsString::from("pending")]
                && replaced.is_none()
            {
                replaced = Some(
                    fs::rename(top.join("pending"), outside.join("pending")).and_then(|()| {
                        fs::create_dir(top.join("pending"))?;
                        fs::write(top.join("pending").join("planted"), b"planted")
                    }),
                );
            }
        },
    );
    let g = g_for(&top);
    if walked.finished {
        let g_text = g.to_string();
        let without: Vec<PathBuf> = every_path(&top)
            .into_iter()
            .filter(|path| !sddl(path).contains(&g_text))
            .collect();
        assert_eq!(
            without,
            Vec::<PathBuf>::new(),
            "finished, with entries in the grant without G: {walked:?}, the swap {replaced:?}"
        );
    }
    assert!(
        matches!(replaced, Some(Err(_))),
        "the swap went through: {replaced:?}"
    );
    assert!(walked.ready, "{walked:?}");
}

/// A file with two names in the grant, the other one renamed out of the
/// grant when pass 2 reaches the file (the walk's hook): the walk holds the
/// file open pinned through each of its names from pass 1 until its write,
/// so the rename is refused, and nothing outside the grant gains G.
#[test]
fn a_name_of_a_linked_file_moved_out_mid_walk_takes_no_entry_out() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["a/", "a/one", "b/"]);
    fs::hard_link(top.join("a").join("one"), top.join("b").join("two")).unwrap();
    let mut moved: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, _| {
            if hook == Hook::Linked && moved.is_none() {
                moved = Some(fs::rename(top.join("b").join("two"), outside.join("two")));
            }
        },
    );
    let g = g_for(&top);
    assert_eq!(
        entries_with_g(&outside, &g),
        Vec::<PathBuf>::new(),
        "G outside the grant: {walked:?}, the rename {moved:?}"
    );
    assert!(
        matches!(moved, Some(Err(_))),
        "the rename went through: {moved:?}"
    );
    assert!(walked.ready, "{walked:?}");
}

/// A file with two names in the grant, given a third outside it just
/// before its write in pass 2 (the walk's hook): sharing can't refuse a new
/// link, so the walk reads the link count again after the write, finds it
/// changed, and writes back the descriptor it read before: nothing outside
/// the grant keeps G, and the walk is unfinished. The next walk counts the
/// name outside and leaves the file alone.
#[test]
fn a_link_made_outside_mid_walk_is_undone() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["a/", "a/one", "b/"]);
    fs::hard_link(top.join("a").join("one"), top.join("b").join("two")).unwrap();
    let file_before = sddl(&top.join("a").join("one"));
    let mut linked: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, _| {
            if hook == Hook::LinkedWrite && linked.is_none() {
                linked = Some(fs::hard_link(
                    top.join("a").join("one"),
                    outside.join("three"),
                ));
            }
        },
    );
    let g = g_for(&top);
    assert!(matches!(linked, Some(Ok(()))), "{linked:?}");
    assert_eq!(
        entries_with_g(&outside, &g),
        Vec::<PathBuf>::new(),
        "G outside the grant: {walked:?}"
    );
    // Its DACL and label as they were (an empty SACL reads back as a NULL
    // one, which holds no label either).
    assert_eq!(
        acl_of(&outside.join("three")),
        parse(&file_before),
        "{walked:?}"
    );
    assert!(!walked.finished, "{walked:?}");
    assert_eq!(walked.refused, 1, "{walked:?}");

    let again = acl::walk(&[grant(&top)]);
    assert!(again.ready, "{again:?}");
    assert_eq!(again.linked_outside, 1, "{again:?}");
    assert_eq!(entries_with_g(&outside, &g), Vec::<PathBuf>::new());
}

/// As above, with an explicit conditional entry on the file whose quoted
/// text spells `NO_ACCESS_CONTROL` and `AR`: the write-back reads only the
/// DACL's flags, so it still writes the DACL back, `AI` included, and
/// nothing outside the grant keeps G.
#[test]
fn a_link_made_outside_mid_walk_is_undone_whatever_its_entries_say() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["a/", "a/one", "b/"]);
    let one = top.join("a").join("one");
    let inherited = acl_of(&one);
    assert!(inherited.flags.contains("AI"), "{inherited:?}");
    let tricky = r#"(XA;;FR;;;WD;((@User.Title == "NO_ACCESS_CONTROL") || (@User.Title == "AR")))"#;
    {
        let file = OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .share_mode(7)
            .open(&one)
            .unwrap();
        let dacl = format!("D:AR{}{tricky}{}", inherited.flags, inherited.dacl.concat());
        let descriptor = SecurityDescriptor::from_sddl(&dacl).unwrap();
        set_kernel_object(file.as_handle(), &descriptor, info::DACL).unwrap();
    }
    fs::hard_link(&one, top.join("b").join("two")).unwrap();
    let file_before = sddl(&one);
    assert!(
        file_before.contains("NO_ACCESS_CONTROL") && file_before.contains("\"AR\""),
        "{file_before}"
    );
    let mut linked: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, _| {
            if hook == Hook::LinkedWrite && linked.is_none() {
                linked = Some(fs::hard_link(&one, outside.join("three")));
            }
        },
    );
    let g = g_for(&top);
    assert!(matches!(linked, Some(Ok(()))), "{linked:?}");
    assert_eq!(
        entries_with_g(&outside, &g),
        Vec::<PathBuf>::new(),
        "G outside the grant: {walked:?}"
    );
    assert_eq!(
        acl_of(&outside.join("three")),
        parse(&file_before),
        "{walked:?}"
    );
    assert!(!walked.finished, "{walked:?}");
    assert_eq!(walked.refused, 1, "{walked:?}");
}

/// A walk 24 levels down, on a thread with a 512 KiB stack, in this
/// unoptimized build: what each level holds while the walk is below it fits
/// in a few KiB. A relaunched service walks on its main thread, whose stack
/// is 1 MiB on Windows, and when fc-sys's listing buffer was built on the
/// stack (64 KiB a level open) the walk overflowed it some ten levels down a
/// Radicle home's storage (the plan's WSB-7).
#[test]
fn a_deep_walk_fits_a_small_stack() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let top = root.join("grant");
    let mut deepest = top.clone();
    for level in 0..24 {
        deepest = deepest.join(format!("{level}"));
    }
    fs::create_dir_all(&deepest).unwrap();
    let leaf = deepest.join("leaf");
    fs::write(&leaf, b"leaf").unwrap();
    let g = g_for(&top);
    let walked = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || acl::walk(&[grant(&top)]))
        .unwrap()
        .join()
        .unwrap();
    assert!(walked.ready, "{walked:?}");
    assert_eq!(walked.refused, 0, "{walked:?}");
    let text = sddl(&leaf);
    assert!(text.contains(&ace("ID", &g)), "{text}");
}

/// Sets the last write time of the directory at `path` to `when`, as a
/// restore that keeps a directory's times does.
fn set_written(path: &Path, when: std::time::SystemTime) {
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    let dir = OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .share_mode(7)
        .custom_flags(BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    dir.set_modified(when).unwrap();
}

/// `path`'s last write time.
fn written(path: &Path) -> std::time::SystemTime {
    fs::metadata(path).unwrap().modified().unwrap()
}

/// Names made while the walk runs, after it listed their directory and
/// before it marked it (the walk's hook, just before `sub`'s write): a file
/// and a directory with a file in `sub`, and a file in the grant's
/// directory, whose listing is under way. Each directory is pre-marked
/// before it is listed, so they inherit G's entry and the label in their
/// final forms; the walk finishes, and the next finds nothing to do.
#[test]
fn names_made_mid_walk_gain_the_entry_in_the_same_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["sub/", "sub/file"]);
    let late = [
        top.join("sub").join("late"),
        top.join("sub").join("later").join("deep"),
        top.join("late"),
    ];
    let mut made: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, names| {
            if hook == Hook::DirectoryWrite && names == [OsString::from("sub")] && made.is_none() {
                made = Some(
                    fs::write(&late[0], b"late")
                        .and_then(|()| fs::create_dir(top.join("sub").join("later")))
                        .and_then(|()| fs::write(&late[1], b"deep"))
                        .and_then(|()| fs::write(&late[2], b"late")),
                );
            }
        },
    );
    assert!(matches!(made, Some(Ok(()))), "{made:?}");
    assert!(walked.ready, "{walked:?}");
    let g = g_for(&top);
    for path in &late {
        let text = sddl(path);
        assert!(text.contains(&ace("ID", &g)), "{}: {text}", path.display());
        assert!(text.contains(&label("ID")), "{}: {text}", path.display());
    }
    let without: Vec<PathBuf> = every_path(&top)
        .into_iter()
        .filter(|path| !has_mark(path, &g))
        .collect();
    assert_eq!(without, Vec::<PathBuf>::new(), "{walked:?}");
    // Every directory's mark dropped its pre-mark's inherit-only entry.
    for path in every_path(&top).into_iter().filter(|path| path.is_dir()) {
        assert!(
            !sddl(&path).contains("OICIIO"),
            "{}: {}",
            path.display(),
            sddl(&path)
        );
    }
    assert_eq!(
        acl::walk(&[grant(&top)]),
        Walked {
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
}

/// A file moved into `sub` (untouched for an hour) from outside the grant
/// after the walk listed `sub` and before its mark keeps its own
/// descriptor, which inherits nothing: the walk lists `sub` again before
/// its mark, finds a name its first listing didn't give, and changes it,
/// whatever `sub`'s last write time says. Once with `sub`'s time as the
/// move left it, once with the old time put back, as a restore that keeps
/// times would.
#[test]
fn a_name_moved_in_mid_walk_gains_the_entry_in_the_same_walk() {
    for keep_time in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = profile_like(&tmp);
        let (top, outside) = (root.join("grant"), root.join("outside"));
        fs::create_dir(&top).unwrap();
        fs::create_dir(&outside).unwrap();
        make(&top, &["sub/", "sub/file"]);
        make(&outside, &["moved"]);
        // Untouched for an hour, as most directories a walk meets are.
        set_written(
            &top.join("sub"),
            std::time::SystemTime::now() - std::time::Duration::from_secs(3600),
        );
        let moved = top.join("sub").join("moved");
        let mut done: Option<io::Result<()>> = None;
        let walked = acl::walk_with_hook(
            &[grant(&top)],
            &WalkOptions::default(),
            &mut |hook, _, names| {
                if hook == Hook::DirectoryWrite
                    && names == [OsString::from("sub")]
                    && done.is_none()
                {
                    let before = written(&top.join("sub"));
                    done = Some(fs::rename(outside.join("moved"), &moved).map(|()| {
                        if keep_time {
                            set_written(&top.join("sub"), before);
                        }
                    }));
                }
            },
        );
        assert!(matches!(done, Some(Ok(()))), "keep {keep_time}: {done:?}");
        assert!(walked.ready, "keep {keep_time}: {walked:?}");
        let g = g_for(&top);
        assert!(has_mark(&moved, &g), "keep {keep_time}: {}", sddl(&moved));
        assert!(has_mark(&top.join("sub"), &g), "keep {keep_time}");
    }
}

/// A directory's mark written but not read back (the test seam fails the
/// read back): the walk writes back what the directory held before, so it
/// isn't taken for marked, and stops unfinished. A name made in it before
/// that write inherited its pre-mark; the next walk marks the directory
/// and finishes, and everything in the grant has G's entry.
#[test]
fn a_mark_not_read_back_is_written_back_and_the_next_walk_marks_it() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["sub/", "sub/file"]);
    let late = top.join("sub").join("late");
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions {
            // `sub/file` is the first write; `sub`'s mark the next.
            fail_readback: Some(1),
            ..WalkOptions::default()
        },
        &mut |hook, _, names| {
            if hook == Hook::DirectoryWrite && names == [OsString::from("sub")] {
                fs::write(&late, b"late").unwrap();
            }
        },
    );
    assert!(!walked.finished, "{walked:?}");
    assert_eq!(walked.changed, 1, "{walked:?}");
    let g = g_for(&top);
    assert!(
        !has_mark(&top.join("sub"), &g),
        "{}",
        sddl(&top.join("sub"))
    );
    assert!(
        sddl(&top.join("sub")).contains("OICIIO"),
        "still pre-marked"
    );
    assert!(!has_mark(&top, &g));
    let again = acl::walk(&[grant(&top)]);
    assert!(again.ready, "{again:?}");
    for path in every_path(&top) {
        assert!(has_mark(&path, &g), "{}: {}", path.display(), sddl(&path));
    }
}

/// A walk stopped (the test seam) at the write of a name moved in during
/// the walk, which only the second listing finds: the stop comes at that
/// write, `sub`'s own never reached (no `Mark` for it), so `sub` is left
/// pre-marked and unmarked, and the next walk changes the name and marks
/// it. Without the second listing the walk would reach `sub`'s mark next,
/// and stop there.
#[test]
fn a_stop_at_a_second_listing_s_write_leaves_the_directory_to_the_next_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["sub/", "sub/file"]);
    make(&outside, &["moved"]);
    let moved = top.join("sub").join("moved");
    let mut marks: Vec<Vec<OsString>> = Vec::new();
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions {
            stop_after: Some(1),
            ..WalkOptions::default()
        },
        &mut |hook, _, names| {
            if hook == Hook::DirectoryWrite && names == [OsString::from("sub")] {
                fs::rename(outside.join("moved"), &moved).unwrap();
            }
            if hook == Hook::Mark {
                marks.push(names.to_vec());
            }
        },
    );
    assert_eq!(walked.stopped, Some(Stop::Seam), "{walked:?}");
    assert_eq!(walked.changed, 1, "{walked:?}");
    assert_eq!(marks, Vec::<Vec<OsString>>::new(), "no mark was next");
    let g = g_for(&top);
    assert!(!has_mark(&moved, &g));
    assert!(!has_mark(&top.join("sub"), &g));
    assert!(
        sddl(&top.join("sub")).contains("OICIIO"),
        "still pre-marked: {}",
        sddl(&top.join("sub"))
    );
    let again = acl::walk(&[grant(&top)]);
    assert!(again.ready, "{again:?}");
    assert!(has_mark(&moved, &g), "{}", sddl(&moved));
    assert!(has_mark(&top.join("sub"), &g));
}

/// The walk's bounds hold for what a second listing finds: a name made in
/// `sub` during the walk at a level past `max_levels` stops the walk
/// (`Levels`), as the first listing would have; and a marked grant's
/// outstanding directory, which its verification finds, counts against the
/// same entries as everything else, so a bound of one stops it at the
/// directory's first name.
#[test]
fn a_second_listing_and_a_heal_keep_the_walk_s_bounds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let top = root.join("levels");
    fs::create_dir(&top).unwrap();
    make(&top, &["sub/"]);
    let moved_from = root.join("from-levels");
    make(&root, &["from-levels"]);
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions {
            max_levels: 1,
            ..WalkOptions::default()
        },
        &mut |hook, _, names| {
            if hook == Hook::DirectoryWrite && names == [OsString::from("sub")] {
                fs::rename(&moved_from, top.join("sub").join("late")).unwrap();
            }
        },
    );
    assert_eq!(walked.stopped, Some(Stop::Levels), "{walked:?}");
    assert!(!walked.finished);

    let top = root.join("entries");
    fs::create_dir(&top).unwrap();
    assert!(acl::walk(&[grant(&top)]).ready);
    let old = root.join("old");
    make(&root, &["old/", "old/file"]);
    fs::rename(&old, top.join("old")).unwrap();
    let walked = acl::walk_with(
        &[grant(&top)],
        &WalkOptions {
            max_entries: 1,
            ..WalkOptions::default()
        },
    );
    assert_eq!(walked.stopped, Some(Stop::Entries), "{walked:?}");
    assert!(!walked.finished);
    assert!(acl::walk(&[grant(&top)]).ready);
}

/// A marked grant into which a directory holding a file with two names,
/// both inside it, was moved before this start (its own descriptor, no G):
/// the verification takes it as pass 1 takes any directory, the file
/// counted and changed in pass 2 and the directory marked in pass 3, so
/// this walk finishes, and the next one too, which counts the file's names
/// again, as a verification counts every file with several names, and
/// finds it done.
#[test]
fn a_marked_grant_s_moved_in_directory_with_a_linked_file_is_healed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["a"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    make(&outside, &["moved/", "moved/one"]);
    fs::hard_link(
        outside.join("moved").join("one"),
        outside.join("moved").join("two"),
    )
    .unwrap();
    fs::rename(outside.join("moved"), top.join("moved")).unwrap();
    let walked = acl::walk(&[grant(&top)]);
    assert!(walked.ready, "{walked:?}");
    assert_eq!(walked.refused, 0, "{walked:?}");
    let g = g_for(&top);
    for name in ["moved", "moved/one", "moved/two"] {
        assert!(
            has_mark(&top.join(name), &g),
            "{name}: {}",
            sddl(&top.join(name))
        );
    }
    let next = acl::walk(&[grant(&top)]);
    assert_eq!(
        next,
        Walked {
            skipped: 2,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
}

/// A marked grant's name another program holds without sharing anything
/// (as a scanner may): the heal reads its descriptor through a handle that
/// asks for no data, which no hold refuses, finds it done, and the walk
/// finishes.
#[test]
fn a_held_name_in_a_marked_grant_doesn_t_stop_the_heal() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["held", "other"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    let held = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(top.join("held"))
        .unwrap();
    let walked = acl::walk(&[grant(&top)]);
    drop(held);
    assert_eq!(
        walked,
        Walked {
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
}

/// A file in a grant's directory an earlier walk marked that lacks G's
/// entry (an earlier walk's gap left it so, or it was moved in with a DACL
/// of its own): the next walk reads the marked directory's names, and gives
/// it G's entry, merged, its DACL otherwise as it was; the rest is left as
/// it is, uncounted.
#[test]
fn a_marked_grant_s_name_without_the_entry_gains_it_at_the_next_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b/", "b/c"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    let late = top.join("late");
    fs::write(&late, b"late").unwrap();
    protect(&late, &format!("D:PAI(A;;FA;;;{})(A;;FA;;;SY)", user()));
    let g = g_for(&top);
    let before = acl_of(&late);
    assert!(!sddl(&late).contains(&g.to_string()), "{before:?}");
    let others: Vec<(PathBuf, String)> = snapshot(&top)
        .into_iter()
        .filter(|(path, _)| *path != late)
        .collect();

    let walked = acl::walk(&[grant(&top)]);
    assert_eq!(
        walked,
        Walked {
            changed: 1,
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    assert_merged(
        &before,
        &acl_of(&late),
        &ace("ID", &g),
        &label("ID"),
        "late",
    );
    for (path, then) in &others {
        assert_eq!(&sddl(path), then, "{}", path.display());
    }
}

/// A directory whose DACL holds only explicit entries and no `AI`, as in
/// the runner's temporary directory: three its parent would give too, a
/// deny and an allow its parent doesn't. Its pre-mark keeps every one of
/// them as written, explicit as explicit and in order, the flags as they
/// were, adding only G's inherit-only entry, marked inherited, and the
/// label; its mark then drops that entry and adds G's own, the rest as it
/// was. Written unmarked, the pre-mark's entry let Windows take the DACL
/// for one to convert, and the entries its parent gives came back marked
/// inherited, after it.
#[test]
fn a_directory_s_own_entries_survive_its_premark_and_mark() {
    let tmp = tempfile::tempdir().unwrap();
    let top = tmp.path().join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a"]);
    let given = acl_of(&top);
    write_dacl(
        &top,
        &format!(
            "D:(D;OICI;FW;;;BG){}(A;OICI;FR;;;BU)",
            given
                .dacl
                .iter()
                .map(|entry| entry.replace(";OICIID;", ";OICI;"))
                .collect::<String>()
        ),
    );
    let before = acl_of(&top);
    assert!(
        before.dacl.iter().all(|entry| !entry.contains("ID;")),
        "explicit only: {before:?}"
    );
    assert!(!before.flags.contains("AI"), "{before:?}");
    assert_eq!(
        before.dacl.first().map(String::as_str),
        Some("(D;OICI;FW;;;BG)")
    );
    assert_eq!(
        before.dacl.last().map(String::as_str),
        Some("(A;OICI;FR;;;BU)")
    );
    let g = g_for(&top);
    let stopped = acl::walk_with(
        &[grant(&top)],
        &WalkOptions {
            stop_after: Some(1),
            ..WalkOptions::default()
        },
    );
    assert_eq!(stopped.stopped, Some(Stop::Seam), "{stopped:?}");
    assert_premarked(&before, &acl_of(&top), &g, "pre-marked");
    let finished = acl::walk(&[grant(&top)]);
    assert!(finished.ready, "{finished:?}");
    assert_merged(
        &before,
        &acl_of(&top),
        &ace("OICIID", &g),
        &label("OICIID"),
        "marked",
    );
}

/// A file moved into `sub` from outside the grant after `sub`'s second
/// listing, just before its mark (the walk's hook at `sub`'s `Mark`), keeps
/// its own descriptor: `sub` is marked over it, and the grant's directory
/// too, so pass 1 never lists `sub` again. The next walk verifies the
/// marked grant at every level, finds the file without G's entry in `sub`,
/// and gives it; the one after finds nothing to do.
#[test]
fn a_name_moved_in_after_the_second_listing_gains_the_entry_at_the_next_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["sub/", "sub/file"]);
    make(&outside, &["moved"]);
    let moved = top.join("sub").join("moved");
    let mut done: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, names| {
            if hook == Hook::Mark && names == [OsString::from("sub")] && done.is_none() {
                done = Some(fs::rename(outside.join("moved"), &moved));
            }
        },
    );
    assert!(matches!(done, Some(Ok(()))), "{done:?}");
    assert!(walked.ready, "{walked:?}");
    let g = g_for(&top);
    assert!(has_mark(&top.join("sub"), &g));
    assert!(has_mark(&top, &g));
    assert!(!has_mark(&moved, &g), "the gap: {}", sddl(&moved));
    let next = acl::walk(&[grant(&top)]);
    assert_eq!(
        next,
        Walked {
            changed: 1,
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    assert!(has_mark(&moved, &g), "{}", sddl(&moved));
    assert_eq!(
        acl::walk(&[grant(&top)]),
        Walked {
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
}

/// A directory made in the grant's directory while the walk lists it
/// inherits G's entry and the label from the pre-mark, in their final
/// forms, and an older file moved into it keeps its own descriptor: the
/// walk takes the directory for done without listing it, and marks the
/// grant. Its entries prove nothing of what it holds: the next walk
/// verifies the marked grant at every level, reads the directory, and
/// gives the file G's entry.
#[test]
fn a_moved_in_file_in_a_directory_made_under_a_premark_gains_the_entry_at_the_next_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["a"]);
    make(&outside, &["old"]);
    let made = top.join("made");
    let old = made.join("old");
    let mut done: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, names| {
            if hook == Hook::Listing && names.is_empty() && done.is_none() {
                done = Some(
                    fs::create_dir(&made).and_then(|()| fs::rename(outside.join("old"), &old)),
                );
            }
        },
    );
    assert!(matches!(done, Some(Ok(()))), "{done:?}");
    assert!(walked.ready, "{walked:?}");
    let g = g_for(&top);
    assert!(has_mark(&made, &g), "inherited: {}", sddl(&made));
    assert!(has_mark(&top, &g));
    assert!(!has_mark(&old, &g), "the gap: {}", sddl(&old));
    let next = acl::walk(&[grant(&top)]);
    assert_eq!(
        next,
        Walked {
            changed: 1,
            skipped: 1,
            ready: true,
            finished: true,
            ..Walked::default()
        }
    );
    assert!(has_mark(&old, &g), "{}", sddl(&old));
}

/// A marked grant's verification has bounds of its own, which end it and
/// not the walk: with `max_entries` of 2 it checks two names of the grant's
/// directory, and the walk finishes; the cursor stream keeps where it
/// stopped, so the next walk checks the next two, the name lacking G's
/// entry among them, and gives it the entry.
#[test]
fn a_verification_ends_at_its_bounds_and_the_next_resumes_there() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b", "c", "d"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    let late = top.join("c-late");
    fs::write(&late, b"late").unwrap();
    protect(&late, &format!("D:PAI(A;;FA;;;{})(A;;FA;;;SY)", user()));
    let g = g_for(&top);
    let options = WalkOptions {
        max_entries: 2,
        cursor: true,
        ..WalkOptions::default()
    };
    // Ready, not finished: its turn stopped at its bounds, the rest left
    // for the next start.
    let only_the_top = Walked {
        skipped: 1,
        turns_left: 1,
        ready: true,
        ..Walked::default()
    };
    assert_eq!(acl::walk_with(&[grant(&top)], &options), only_the_top);
    assert!(!has_mark(&late, &g), "past the bound: {}", sddl(&late));
    assert_eq!(
        acl::walk_with(&[grant(&top)], &options),
        Walked {
            changed: 1,
            ..only_the_top.clone()
        }
    );
    assert!(has_mark(&late, &g), "{}", sddl(&late));
}

/// The cursor, a stream on the first grant's directory (`acl::walk_cursor`
/// spells its path; the walk opens it through its handle): kept while a
/// verification has stopped partway, it adds nothing to the directory's
/// listing, which a service reads as its store; once a walk reads every
/// marked grant to the end, it is removed.
#[test]
fn the_cursor_stream_adds_no_name_and_goes_once_done() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b", "c"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    let names = |dir: &Path| -> Vec<OsString> {
        let mut names: Vec<OsString> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = names(&top);
    let stream = acl::walk_cursor(&top);
    let partway = WalkOptions {
        max_entries: 1,
        cursor: true,
        ..WalkOptions::default()
    };
    assert!(acl::walk_with(&[grant(&top)], &partway).ready);
    assert!(fs::read_to_string(&stream).is_ok(), "kept while partway");
    assert_eq!(names(&top), before);
    let whole = WalkOptions {
        cursor: true,
        ..WalkOptions::default()
    };
    assert!(acl::walk_with(&[grant(&top)], &whole).ready);
    assert!(fs::read_to_string(&stream).is_err(), "gone once done");
    assert_eq!(names(&top), before);
}

/// Two marked grants and a small budget their verification shares: each
/// gets its turn at every walk, from where its last stopped (the cursor
/// stream), so a name lacking G's entry at the end of either is reached in a
/// bounded number of walks, the second grant's as surely as the first's.
#[test]
fn each_marked_grant_gets_a_turn_and_resumes_there() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let tops = [root.join("one"), root.join("two")];
    for top in &tops {
        fs::create_dir(top).unwrap();
        make(top, &["a", "b", "c", "d", "e"]);
        assert!(acl::walk(&[grant(top)]).ready);
        let late = top.join("f");
        fs::write(&late, b"late").unwrap();
        protect(&late, &format!("D:PAI(A;;FA;;;{})(A;;FA;;;SY)", user()));
    }
    let options = WalkOptions {
        max_entries: 4,
        cursor: true,
        ..WalkOptions::default()
    };
    let both = [grant(&tops[0]), grant(&tops[1])];
    let fixed = |top: &Path| has_mark(&top.join("f"), &g_for(top));
    for walk in 0..2 {
        let walked = acl::walk_with(&both, &options);
        assert!(walked.ready, "{walk}: {walked:?}");
        assert!(!fixed(&tops[0]) && !fixed(&tops[1]), "{walk}");
    }
    let third = acl::walk_with(&both, &options);
    assert!(third.ready, "{third:?}");
    assert_eq!(third.changed, 2, "{third:?}");
    assert!(fixed(&tops[0]) && fixed(&tops[1]));
}

/// A file with one name in each of two marked grants, with the first's
/// entry and not the second's (linked after both were marked): the first
/// grant's verification counts its name though it needs nothing, so pass
/// 2 sees both names inside the grants and gives the file the second's
/// entry.
#[test]
fn a_file_named_in_two_marked_grants_gains_the_entry_it_lacks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (one, two) = (root.join("one"), root.join("two"));
    fs::create_dir(&one).unwrap();
    fs::create_dir(&two).unwrap();
    make(&one, &["x"]);
    make(&two, &["other"]);
    assert!(acl::walk(&[grant(&one)]).ready);
    assert!(acl::walk(&[grant(&two)]).ready);
    fs::hard_link(one.join("x"), two.join("y")).unwrap();
    let (g_one, g_two) = (g_for(&one), g_for(&two));
    assert!(has_mark(&one.join("x"), &g_one));
    assert!(!sddl(&two.join("y")).contains(&g_two.to_string()));
    let walked = acl::walk(&[grant(&one), grant(&two)]);
    assert!(walked.ready, "{walked:?}");
    assert_eq!(walked.linked_outside, 0, "{walked:?}");
    let text = sddl(&two.join("y"));
    assert!(text.contains(&ace("ID", &g_one)), "{text}");
    assert!(text.contains(&ace("ID", &g_two)), "{text}");
}

/// A wide unmarked directory, more names than one walk's entries bound: a
/// name an earlier walk finished isn't counted against the bound again, so
/// each walk goes past where the last stopped, and the grant is finished.
#[test]
fn a_wide_unmarked_directory_is_finished_across_walks() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b", "c", "d", "e"]);
    let options = WalkOptions {
        max_entries: 3,
        ..WalkOptions::default()
    };
    let first = acl::walk_with(&[grant(&top)], &options);
    assert_eq!(first.stopped, Some(Stop::Entries), "{first:?}");
    assert_eq!(first.changed, 3, "{first:?}");
    let second = acl::walk_with(&[grant(&top)], &options);
    assert!(second.ready, "{second:?}");
    let g = g_for(&top);
    for path in every_path(&top) {
        assert!(has_mark(&path, &g), "{}: {}", path.display(), sddl(&path));
    }
}

/// A marked directory renamed out of the grant just as its verification is
/// about to repair a name in it (the walk's hook): the verification holds
/// each marked directory it reads open pinned, without
/// `FILE_SHARE_DELETE`, so the rename is refused, nothing outside the grant
/// gains G, and the name is repaired in the grant.
#[test]
fn a_marked_directory_moved_out_during_a_repair_takes_no_entry_out() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["sub/", "sub/file"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    make(&outside, &["moved"]);
    fs::rename(outside.join("moved"), top.join("sub").join("moved")).unwrap();
    let mut renamed: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, names| {
            if hook == Hook::Repair
                && names.first() == Some(&OsString::from("sub"))
                && renamed.is_none()
            {
                renamed = Some(fs::rename(top.join("sub"), outside.join("sub")));
            }
        },
    );
    let g = g_for(&top);
    assert_eq!(
        entries_with_g(&outside, &g),
        Vec::<PathBuf>::new(),
        "G outside the grant: {walked:?}, the rename {renamed:?}"
    );
    assert!(
        matches!(renamed, Some(Err(_))),
        "the rename went through: {renamed:?}"
    );
    assert!(walked.ready, "{walked:?}");
    assert!(has_mark(&top.join("sub").join("moved"), &g));
}

/// In a marked tree, a directory holding a file with two names moved in:
/// the verification takes it as pass 1 does, pending until pass 3, and
/// holds the marked directory it is in open pinned until then, so that
/// directory, renamed out of the grant just before pass 3 marks the
/// pending one (the walk's hook), stays where it is.
#[test]
fn a_marked_tree_s_pending_directory_keeps_its_marked_parent_in_place() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["sub/", "sub/file"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    make(&outside, &["pending/", "pending/twice-a"]);
    fs::hard_link(
        outside.join("pending").join("twice-a"),
        outside.join("pending").join("twice-b"),
    )
    .unwrap();
    fs::rename(outside.join("pending"), top.join("sub").join("pending")).unwrap();
    let mut renamed: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, _| {
            if hook == Hook::PendingWrite && renamed.is_none() {
                renamed = Some(fs::rename(top.join("sub"), outside.join("sub")));
            }
        },
    );
    let g = g_for(&top);
    assert_eq!(
        entries_with_g(&outside, &g),
        Vec::<PathBuf>::new(),
        "G outside the grant: {walked:?}, the rename {renamed:?}"
    );
    assert!(
        matches!(renamed, Some(Err(_))),
        "the rename went through: {renamed:?}"
    );
    assert!(walked.ready, "{walked:?}");
    for name in ["sub/pending", "sub/pending/twice-a", "sub/pending/twice-b"] {
        assert!(
            has_mark(&top.join(name), &g),
            "{name}: {}",
            sddl(&top.join(name))
        );
    }
}

/// A marked grant's healthy directory another program holds without
/// sharing anything (as a scanner may): the verification can't pin it, so
/// it reads it at a later start, and the walk finishes.
#[test]
fn a_held_marked_directory_doesn_t_stop_the_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["sub/", "sub/file", "other"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    let held = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .custom_flags(BACKUP_SEMANTICS)
        .open(top.join("sub"))
        .unwrap();
    let walked = acl::walk(&[grant(&top)]);
    drop(held);
    assert_eq!(
        walked,
        Walked {
            skipped: 1,
            held_skipped: 1,
            ready: true,
            ..Walked::default()
        }
    );
}

/// A directory moved into the grant during pass 2 (the hook at the counted
/// file's turn), holding a file with two names, both inside it and older
/// than the walk: only the grant's second listing, after pass 2, meets it.
/// Its links can't be told from links made during the walk, so it stays
/// unmarked, and the grant's directory with it: the walk is unfinished, and
/// the next one counts the links, changes the file, and marks both.
#[test]
fn a_directory_with_a_linked_file_met_after_pass_2_stays_unmarked_for_the_next_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["x"]);
    fs::hard_link(top.join("x"), top.join("y")).unwrap();
    make(&outside, &["moved/", "moved/one"]);
    fs::hard_link(
        outside.join("moved").join("one"),
        outside.join("moved").join("two"),
    )
    .unwrap();
    let mut done: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, _| {
            if hook == Hook::Linked && done.is_none() {
                done = Some(fs::rename(outside.join("moved"), top.join("moved")));
            }
        },
    );
    assert!(matches!(done, Some(Ok(()))), "{done:?}");
    assert!(!walked.finished, "{walked:?}");
    assert_eq!(walked.refused, 1, "{walked:?}");
    let g = g_for(&top);
    assert!(
        !has_mark(&top.join("moved"), &g),
        "{}",
        sddl(&top.join("moved"))
    );
    assert!(!has_mark(&top, &g));
    let next = acl::walk(&[grant(&top)]);
    assert!(next.ready, "{next:?}");
    assert_eq!(next.refused, 0, "{next:?}");
    for name in ["moved", "moved/one", "moved/two", "x", "y"] {
        assert!(
            has_mark(&top.join(name), &g),
            "{name}: {}",
            sddl(&top.join(name))
        );
    }
    assert!(has_mark(&top, &g));
}

/// A write that doesn't read back, whose write back fails too (the test
/// seams): the entry is refused, with why, so the walk is unfinished and
/// nothing above it is marked; the next walk finishes, and everything in
/// the grant has G's entry.
#[test]
fn a_failed_write_back_is_refused_and_the_next_walk_finishes() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["sub/", "sub/file"]);
    let walked = acl::walk_with(
        &[grant(&top)],
        &WalkOptions {
            fail_readback: Some(0),
            fail_restore: true,
            ..WalkOptions::default()
        },
    );
    assert!(!walked.finished, "{walked:?}");
    assert_eq!((walked.changed, walked.refused), (0, 1), "{walked:?}");
    assert!(
        walked.refusal.as_deref().is_some_and(
            |why| why.starts_with("writing back an entry whose write didn't read back")
        ),
        "{walked:?}"
    );
    let g = g_for(&top);
    assert!(!has_mark(&top.join("sub"), &g));
    assert!(!has_mark(&top, &g));
    let again = acl::walk(&[grant(&top)]);
    assert!(again.ready, "{again:?}");
    for path in every_path(&top) {
        assert!(has_mark(&path, &g), "{}: {}", path.display(), sddl(&path));
    }
}

/// A name lacking G's entry or the label, `protect`ed so, in the grant.
fn late(path: &Path) {
    fs::write(path, b"late").unwrap();
    protect(path, &format!("D:PAI(A;;FA;;;{})(A;;FA;;;SY)", user()));
}

/// A turn stopped inside two nested marked directories: the next walks
/// back through them to its place without checking them again, so its two
/// checks reach the file in the inner one, which lacks G's entry.
#[test]
fn a_resume_walks_back_through_its_place_s_directories_free() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["d1/", "d1/d2/"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    let file = top.join("d1").join("d2").join("f");
    late(&file);
    let g = g_for(&top);
    let options = WalkOptions {
        max_entries: 2,
        cursor: true,
        ..WalkOptions::default()
    };
    assert!(acl::walk_with(&[grant(&top)], &options).ready);
    assert!(!has_mark(&file, &g), "both checks spent on the way in");
    let walked = acl::walk_with(&[grant(&top)], &options);
    assert!(walked.ready, "{walked:?}");
    assert!(has_mark(&file, &g), "{}", sddl(&file));
}

/// Three marked grants and a single check to share: each still gets one,
/// so each grant's turn moves its place on.
#[test]
fn every_marked_grant_gets_at_least_one_check() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let tops = [root.join("one"), root.join("two"), root.join("three")];
    for top in &tops {
        fs::create_dir(top).unwrap();
        make(top, &["a", "b"]);
        assert!(acl::walk(&[grant(top)]).ready);
    }
    let grants = [grant(&tops[0]), grant(&tops[1]), grant(&tops[2])];
    let options = WalkOptions {
        max_entries: 1,
        cursor: true,
        ..WalkOptions::default()
    };
    assert!(acl::walk_with(&grants, &options).ready);
    let kept = fs::read_to_string(acl::walk_cursor(&tops[0])).unwrap();
    for grant in &grants {
        let line = acl::cursor_line(grant, &[std::ffi::OsStr::new("b")]);
        assert!(kept.contains(&line), "{line:?} in {kept:?}");
    }
}

/// With one check a start (`max_entries` 1), the walk's ceiling of names
/// listed is ten: the way back to a turn's place passes the names before
/// it, and a place met on the tenth name listed is still checked, so the
/// eleventh name is the first a turn can't reach. Each of the first ten
/// starts repairs the name it reaches; the eleventh reaches none, says so
/// (`unreached`): ready, served all the same, but not finished.
#[test]
fn the_first_name_a_turn_can_t_reach_is_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["seed"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    fs::remove_file(top.join("seed")).unwrap();
    let names: Vec<PathBuf> = (0..15).map(|n| top.join(format!("n{n:02}"))).collect();
    for name in &names {
        late(name);
    }
    let g = g_for(&top);
    let options = WalkOptions {
        max_entries: 1,
        cursor: true,
        ..WalkOptions::default()
    };
    for (start, name) in names.iter().take(10).enumerate() {
        let walked = acl::walk_with(&[grant(&top)], &options);
        assert!(walked.ready, "{start}: {walked:?}");
        assert_eq!(walked.changed, 1, "{start}: {walked:?}");
        assert!(has_mark(name, &g), "{start}");
    }
    let eleventh = acl::walk_with(&[grant(&top)], &options);
    assert!(eleventh.ready, "served all the same: {eleventh:?}");
    assert!(
        !eleventh.finished,
        "a place out of reach isn't finished: {eleventh:?}"
    );
    assert_eq!(
        (eleventh.changed, eleventh.unreached),
        (0, 1),
        "{eleventh:?}"
    );
    assert!(!has_mark(&names[10], &g));
}

/// A hard-linked pair before an ordinary file, and an entries bound of two:
/// the pair takes both (its names are counted at every start), so the walk
/// stops having changed nothing, and says it isn't resumable as it stands.
#[test]
fn a_walk_its_linked_names_alone_stop_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a1", "b"]);
    fs::hard_link(top.join("a1"), top.join("a2")).unwrap();
    let options = WalkOptions {
        max_entries: 2,
        ..WalkOptions::default()
    };
    for start in 0..2 {
        let walked = acl::walk_with(&[grant(&top)], &options);
        assert_eq!(walked.stopped, Some(Stop::Entries), "{start}: {walked:?}");
        assert_eq!(walked.changed, 0, "{start}: {walked:?}");
        assert!(walked.no_change_at_bound, "{start}: {walked:?}");
    }
}

/// A marked directory at the levels bound that gains a name: its names are
/// past the bound, so the verification can't read them, and the walk stops
/// unfinished (`Levels`), as pass 1 would.
#[test]
fn a_marked_directory_past_the_levels_bound_with_names_stops_the_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a/", "a/b/"]);
    let options = WalkOptions {
        max_levels: 2,
        ..WalkOptions::default()
    };
    assert!(acl::walk_with(&[grant(&top)], &options).ready);
    assert!(
        acl::walk_with(&[grant(&top)], &options).ready,
        "still empty"
    );
    fs::write(top.join("a").join("b").join("deep"), b"deep").unwrap();
    let walked = acl::walk_with(&[grant(&top)], &options);
    assert_eq!(walked.stopped, Some(Stop::Levels), "{walked:?}");
    assert!(!walked.finished);
}

/// A cursor stream case: its name, the stream made from the whole record,
/// and whether the walk follows it.
type StreamCase = (&'static str, fn(&str) -> String, bool);

/// The cursor stream as written by something else: only a whole record (one
/// that ends with its newline) of a grant given is followed, from a stream
/// within its bound. A record pointing at the name lacking G's entry is
/// followed, and that start repairs it; cut off, after garbage, or past the
/// bound, it isn't, and the start begins at the grant's start instead.
#[test]
fn the_cursor_stream_is_followed_only_whole_and_within_its_bound() {
    let line_for = |top: &Path| acl::cursor_line(&grant(top), &[std::ffi::OsStr::new("c")]);
    let cases: [StreamCase; 4] = [
        ("whole", |line| line.to_owned(), true),
        (
            "cut off",
            |line| line.trim_end_matches('\n').to_owned(),
            false,
        ),
        ("garbage", |_| "garbage\n".to_owned(), false),
        (
            "past the bound",
            |line| format!("{line}{}\n", "z".repeat(100_000)),
            false,
        ),
    ];
    for (case, stream, followed) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let top = profile_like(&tmp).join("grant");
        fs::create_dir(&top).unwrap();
        make(&top, &["a", "b", "d"]);
        assert!(acl::walk(&[grant(&top)]).ready);
        let c = top.join("c");
        late(&c);
        fs::write(acl::walk_cursor(&top), stream(&line_for(&top))).unwrap();
        let walked = acl::walk_with(
            &[grant(&top)],
            &WalkOptions {
                max_entries: 1,
                cursor: true,
                ..WalkOptions::default()
            },
        );
        assert!(walked.ready, "{case}: {walked:?}");
        assert_eq!(has_mark(&c, &g_for(&top)), followed, "{case}: {walked:?}");
    }
}

/// A first grant the walk refuses (a file, not a directory): no cursor is
/// read or written, the stream another program left on it untouched; the
/// marked grant after it is verified from its start.
#[test]
fn a_refused_first_grant_keeps_no_cursor() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (bad, top) = (root.join("bad"), root.join("grant"));
    fs::write(&bad, b"a file").unwrap();
    let stream = acl::walk_cursor(&bad);
    fs::write(&stream, b"sentinel").unwrap();
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    let walked = acl::walk_with(
        &[grant(&bad), grant(&top)],
        &WalkOptions {
            max_entries: 1,
            cursor: true,
            ..WalkOptions::default()
        },
    );
    assert_eq!(walked.refused, 1, "{walked:?}");
    assert_eq!(fs::read_to_string(&stream).unwrap(), "sentinel");
    assert!(fs::read_to_string(acl::walk_cursor(&top)).is_err());
}

/// A directory with a refused name and a file with two names below it, the
/// file's other name elsewhere in the grant: the directory is refused, not
/// marked, but the file is pass 2's, so the directory stays held until the
/// walk ends. Moved out of the grant just before pass 2 (the walk's hook),
/// the rename is refused, and nothing outside the grant gains G.
#[test]
fn a_refused_directory_holding_a_counted_link_stays_in_place() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (top, outside) = (root.join("grant"), root.join("outside"));
    fs::create_dir(&top).unwrap();
    fs::create_dir(&outside).unwrap();
    make(&top, &["d/", "d/a-locked", "d/b-one"]);
    fs::hard_link(top.join("d").join("b-one"), top.join("two")).unwrap();
    let user = user();
    protect(
        &top.join("d").join("a-locked"),
        &format!("D:P(A;;FR;;;{user})"),
    );
    // Whether a file open without delete sharing alone keeps its
    // directory's name in place: if so, this test can't tell the held
    // directory from the file's own pin.
    let probe = root.join("probe");
    make(&root, &["probe/", "probe/file"]);
    let pinned = OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2)
        .open(probe.join("file"))
        .unwrap();
    if fs::rename(&probe, root.join("probe-moved")).is_err() {
        let _ = writeln!(
            io::stderr(),
            "a_refused_directory: a file open without delete sharing keeps its directory in place here, so the held directory isn't isolated"
        );
    }
    drop(pinned);
    let mut moved: Option<io::Result<()>> = None;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions::default(),
        &mut |hook, _, _| {
            if hook == Hook::Linked && moved.is_none() {
                moved = Some(fs::rename(top.join("d"), outside.join("d")));
            }
        },
    );
    assert_eq!(walked.refused, 1, "{walked:?}");
    let g = g_for(&top);
    assert_eq!(
        entries_with_g(&outside, &g),
        Vec::<PathBuf>::new(),
        "G outside the grant: {walked:?}, the rename {moved:?}"
    );
    assert!(
        matches!(moved, Some(Err(_))),
        "the rename went through: {moved:?}"
    );
    let locked = if top.join("d").exists() {
        top.join("d").join("a-locked")
    } else {
        outside.join("d").join("a-locked")
    };
    protect(&locked, &format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)"));
}

/// A file with one name in each of two marked grants, the second's behind
/// names its turn doesn't reach this start: its names aren't all counted,
/// so it is skipped, and reported apart from a file shown to have a name
/// outside the grants.
#[test]
fn a_link_a_turn_doesn_t_reach_is_unconfirmed_not_outside() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (one, two) = (root.join("one"), root.join("two"));
    fs::create_dir(&one).unwrap();
    fs::create_dir(&two).unwrap();
    make(&one, &["x"]);
    make(&two, &["a", "b", "c", "d", "e"]);
    assert!(acl::walk(&[grant(&one)]).ready);
    assert!(acl::walk(&[grant(&two)]).ready);
    fs::hard_link(one.join("x"), two.join("y")).unwrap();
    let walked = acl::walk_with(
        &[grant(&one), grant(&two)],
        &WalkOptions {
            max_entries: 2,
            ..WalkOptions::default()
        },
    );
    assert!(walked.ready, "{walked:?}");
    assert!(!walked.finished, "{walked:?}");
    assert_eq!(
        (walked.linked_outside, walked.linked_unconfirmed),
        (0, 1),
        "{walked:?}"
    );
}

/// A cursor kept, then a write of the next that fails: the stream is
/// removed, not left with the older place, and the next start verifies
/// from the grant's start.
#[test]
fn a_cursor_write_that_fails_leaves_no_stream() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b", "c", "d"]);
    assert!(acl::walk(&[grant(&top)]).ready);
    let stream = acl::walk_cursor(&top);
    let partway = WalkOptions {
        max_entries: 1,
        cursor: true,
        ..WalkOptions::default()
    };
    assert!(acl::walk_with(&[grant(&top)], &partway).ready);
    assert!(fs::read_to_string(&stream).is_ok(), "kept while partway");
    let failing = WalkOptions {
        fail_cursor_write: true,
        ..partway
    };
    assert!(acl::walk_with(&[grant(&top)], &failing).ready);
    assert!(fs::read_to_string(&stream).is_err(), "removed");
}

/// Two marked grants that share one G: each keeps a place of its own, so
/// the second, finished, doesn't wipe the first's, and the first's late
/// name is reached on the third start.
#[test]
fn grants_sharing_a_g_keep_places_of_their_own() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let (one, two) = (root.join("one"), root.join("two"));
    fs::create_dir(&one).unwrap();
    fs::create_dir(&two).unwrap();
    make(&one, &["a", "b", "c", "d", "e"]);
    make(&two, &["x"]);
    let g = g_for(&one);
    let both = [Grant { path: &one, sid: g }, Grant { path: &two, sid: g }];
    assert!(acl::walk(&both[..1]).ready);
    assert!(acl::walk(&both[1..]).ready);
    let f = one.join("f");
    late(&f);
    let options = WalkOptions {
        max_entries: 4,
        cursor: true,
        ..WalkOptions::default()
    };
    for start in 0..2 {
        let walked = acl::walk_with(&both, &options);
        assert!(walked.ready, "{start}: {walked:?}");
        assert!(!has_mark(&f, &g), "{start}");
    }
    let third = acl::walk_with(&both, &options);
    assert!(third.ready, "{third:?}");
    assert!(has_mark(&f, &g), "{}", sddl(&f));
}

/// Two healthy files with two names each in a marked grant, and a deadline
/// that passes while pass 2 takes the first: the second is not read past
/// it, and the walk stops unfinished (`Budget`).
#[test]
fn pass_two_stops_at_the_deadline_without_a_write() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a1", "b1"]);
    fs::hard_link(top.join("a1"), top.join("a2")).unwrap();
    fs::hard_link(top.join("b1"), top.join("b2")).unwrap();
    assert!(acl::walk(&[grant(&top)]).ready);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut linked = 0;
    let walked = acl::walk_with_hook(
        &[grant(&top)],
        &WalkOptions {
            deadline: Some(deadline),
            ..WalkOptions::default()
        },
        &mut |hook, _, _| {
            if hook == Hook::Linked {
                linked += 1;
                if linked == 1 {
                    while std::time::Instant::now() <= deadline {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
            }
        },
    );
    assert_eq!(linked, 1, "{walked:?}");
    assert_eq!(walked.stopped, Some(Stop::Budget), "{walked:?}");
    assert!(!walked.finished);
}

/// One check a start, and a marked directory holding a name that lacks G's
/// entry: the first start spends its check on the directory and stops
/// before listing it; the next resumes inside it, from its first name, not
/// at the directory again, and repairs the name.
#[test]
fn a_one_check_turn_resumes_inside_the_directory_it_stopped_at() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["d/"]);
    assert!(acl::walk(&[grant(&top)]).finished);
    let name = top.join("d").join("late");
    late(&name);
    let g = g_for(&top);
    let options = WalkOptions {
        max_entries: 1,
        cursor: true,
        ..WalkOptions::default()
    };
    let first = acl::walk_with(&[grant(&top)], &options);
    assert!(first.ready && !first.finished, "{first:?}");
    assert_eq!(first.turns_left, 1, "{first:?}");
    assert!(!has_mark(&name, &g), "the check went on the directory");
    let second = acl::walk_with(&[grant(&top)], &options);
    assert!(second.ready, "{second:?}");
    assert!(has_mark(&name, &g), "{}", sddl(&name));
}

/// Six marked grants and one check a start: the ceiling is twelve names
/// listed, so each grant's turn lists two and checks one: it takes its first
/// name and stops at its second, the one it sees next, so every grant's
/// place moves on.
#[test]
fn six_grants_with_one_check_each_take_a_name() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let tops: Vec<PathBuf> = (0..6).map(|n| root.join(format!("g{n}"))).collect();
    for top in &tops {
        fs::create_dir(top).unwrap();
        make(top, &["a", "b"]);
        assert!(acl::walk(&[grant(top)]).finished);
    }
    let grants: Vec<Grant<'_>> = tops.iter().map(|top| grant(top)).collect();
    let options = WalkOptions {
        max_entries: 1,
        cursor: true,
        ..WalkOptions::default()
    };
    let walked = acl::walk_with(&grants, &options);
    assert!(walked.ready, "{walked:?}");
    assert_eq!(walked.turns_left, 6, "{walked:?}");
    let kept = fs::read_to_string(acl::walk_cursor(&tops[0])).unwrap();
    for grant in &grants {
        let line = acl::cursor_line(grant, &[std::ffi::OsStr::new("b")]);
        assert!(kept.contains(&line), "{line:?} in {kept:?}");
    }
}

/// Six marked grants, one check a start, each holding `a` and `b`, the
/// first grant's `b` lacking G's entry. The first start's turns each take
/// `a` and stop at `b`. At the next, the ceiling is twelve and the first
/// turn's share two names listed: its way back passes `a` and meets its
/// place on its last name, which it checks all the same, and repairs. Each
/// later turn does the same within its share, so every turn reaches its
/// end, no place is kept, and the walk finishes.
#[test]
fn six_grants_with_one_check_each_reach_their_places_the_next_start() {
    let tmp = tempfile::tempdir().unwrap();
    let root = profile_like(&tmp);
    let tops: Vec<PathBuf> = (0..6).map(|n| root.join(format!("g{n}"))).collect();
    for top in &tops {
        fs::create_dir(top).unwrap();
        make(top, &["a", "b"]);
        assert!(acl::walk(&[grant(top)]).finished);
    }
    let unhealthy = tops[0].join("b");
    fs::remove_file(&unhealthy).unwrap();
    late(&unhealthy);
    let grants: Vec<Grant<'_>> = tops.iter().map(|top| grant(top)).collect();
    let options = WalkOptions {
        max_entries: 1,
        cursor: true,
        ..WalkOptions::default()
    };
    let first = acl::walk_with(&grants, &options);
    assert!(first.ready, "{first:?}");
    assert_eq!((first.changed, first.turns_left), (0, 6), "{first:?}");
    let stream = acl::walk_cursor(&tops[0]);
    let kept = fs::read_to_string(&stream).unwrap();
    for grant in &grants {
        let line = acl::cursor_line(grant, &[std::ffi::OsStr::new("b")]);
        assert!(kept.contains(&line), "{line:?} in {kept:?}");
    }
    let second = acl::walk_with(&grants, &options);
    assert_eq!(
        (second.changed, second.unreached, second.turns_left),
        (1, 0, 0),
        "{second:?}"
    );
    assert!(second.finished, "{second:?}");
    assert!(
        has_mark(&unhealthy, &g_for(&tops[0])),
        "{}",
        sddl(&unhealthy)
    );
    assert!(fs::read_to_string(&stream).is_err(), "no place kept");
}

/// A marked grant whose start's deadline has already come: its turn
/// verifies nothing, so the walk is ready (every grant marked) but not
/// finished, and says a turn was left.
#[test]
fn a_turn_that_verified_nothing_is_not_finished() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["a", "b"]);
    assert!(acl::walk(&[grant(&top)]).finished);
    let walked = acl::walk_with(
        &[grant(&top)],
        &WalkOptions {
            deadline: Some(std::time::Instant::now()),
            ..WalkOptions::default()
        },
    );
    assert_eq!(
        walked,
        Walked {
            skipped: 1,
            turns_left: 1,
            ready: true,
            ..Walked::default()
        }
    );
}

/// An unmarked grant whose subdirectory is already marked with its G, and a
/// file with one name at the grant's root and one in that subdirectory:
/// pass 1 skips the marked subdirectory whole, so the second name isn't
/// counted. The file is skipped, as one with a name outside would be, but
/// reported apart from those: the start didn't read every tree whole, so
/// it isn't finished, though nothing else is left.
#[test]
fn a_link_into_a_skipped_marked_directory_is_unconfirmed() {
    let tmp = tempfile::tempdir().unwrap();
    let top = profile_like(&tmp).join("grant");
    fs::create_dir(&top).unwrap();
    make(&top, &["sub/", "sub/y", "other"]);
    let g = g_for(&top);
    let sub = top.join("sub");
    let marked = Grant { path: &sub, sid: g };
    assert!(
        acl::walk(&[marked]).finished,
        "the subdirectory marked with G"
    );
    fs::hard_link(sub.join("y"), top.join("x")).unwrap();
    let walked = acl::walk(&[grant(&top)]);
    assert!(walked.ready, "{walked:?}");
    assert!(!walked.finished, "a link left unconfirmed: {walked:?}");
    assert_eq!(
        (walked.turns_left, walked.unreached, walked.held_skipped),
        (0, 0, 0),
        "{walked:?}"
    );
    assert_eq!(
        (walked.linked_outside, walked.linked_unconfirmed),
        (0, 1),
        "{walked:?}"
    );
}
