//! Confinement on macOS (design 0010, "macOS"): a Seatbelt profile
//! generated from the policy ([`super::seatbelt`]), self-applied through
//! Seatbelt's private calls (`fc-sys`), each status derived from the
//! sandbox's own checks once it is applied.
//!
//! The entry's re-exec runs the file `proc_pidpath` names, and carries that
//! file's identity in the marker (`<pid>:<dev>:<ino>`): an exec runs a path,
//! not the running image, so the re-executed image checks that it is the
//! same file ([`super::Entry::Replaced`]).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use fc_sys::macos::{self as sys, Filter};

use super::seatbelt::{self, Grants};
use super::{Entry, Invalid, Network, Options, Policy, REEXEC_MARKER, Report, Status};

/// Set by the entry when the re-executed file isn't the one recorded before
/// the exec: `confine` refuses the process.
static REPLACED: AtomicBool = AtomicBool::new(false);

/// The descriptor table.
const FD_TABLE: &str = "/dev/fd";

/// A file's identity: its device and inode.
type Identity = (u64, u64);

fn identity_of(path: &Path) -> std::io::Result<Identity> {
    let metadata = std::fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// The marker this process would set: its id and its file's identity.
fn marker_for(identity: Identity) -> String {
    format!("{}:{}:{}", std::process::id(), identity.0, identity.1)
}

/// What the marker says about this process: not ours (`None`), or ours with
/// the identity recorded before the exec.
fn marked() -> Option<Identity> {
    parse_marker(std::env::var_os(REEXEC_MARKER)?.to_str()?)
}

/// A marker's identity, if it holds exactly this process's id and an
/// identity: any other value is no marker.
fn parse_marker(value: &str) -> Option<Identity> {
    let mut parts = value.split(':');
    let (pid, dev, ino) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || pid != std::process::id().to_string() {
        return None;
    }
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

pub(super) fn clean_entry(exe: Option<&Path>) -> Entry {
    let recorded = marked();
    let reexeced = recorded.is_some();
    if let Some(recorded) = recorded {
        // The re-executed image: the same file as before the exec?
        let same = sys::executable_path()
            .and_then(|path| identity_of(&path))
            .is_ok_and(|now| now == recorded);
        if !same {
            REPLACED.store(true, Ordering::SeqCst);
            return Entry::Replaced;
        }
    }
    let open = match descriptors_above_stderr() {
        Ok(open) => open,
        Err(_) => {
            return Entry::Left {
                reexeced,
                error: None,
            };
        }
    };
    match (open.is_empty(), reexeced) {
        (true, false) => Entry::Clean,
        (true, true) => Entry::Reexeced,
        (false, true) => Entry::Left {
            reexeced,
            error: None,
        },
        (false, false) => Entry::Left {
            reexeced,
            error: Some(reexec(exe, &open)),
        },
    }
}

/// Marks each descriptor in `open` close-on-exec, and executes this
/// process's file again (or `exe`, a test seam) with its arguments and
/// environment, plus the marker with the file's identity. Returns only the
/// error of a re-exec that failed.
fn reexec(exe: Option<&Path>, open: &[i32]) -> std::io::Error {
    use std::os::unix::process::CommandExt;

    let path = match exe {
        Some(exe) => exe.to_path_buf(),
        None => match sys::executable_path() {
            Ok(path) => path,
            Err(error) => return error,
        },
    };
    // The file the exec will run, from a descriptor on it: what the
    // re-executed image compares its own with.
    let identity = match std::fs::File::open(&path).and_then(|file| file.metadata()) {
        Ok(metadata) => (metadata.dev(), metadata.ino()),
        Err(error) => return error,
    };
    for &fd in open {
        let _ = fc_sys::unix::set_cloexec(fd);
    }
    let mut args = std::env::args_os();
    let mut command = std::process::Command::new(&path);
    if let Some(arg0) = args.next() {
        command.arg0(arg0);
    }
    command
        .args(args)
        .env(REEXEC_MARKER, marker_for(identity))
        .exec()
}

/// The descriptors above stderr, from `/dev/fd`, without the listing's own.
/// A table that can't be read is [`Invalid::Unreadable`].
fn descriptors_above_stderr() -> Result<Vec<i32>, Invalid> {
    use std::os::fd::AsRawFd;

    use rustix::fs::{Dir, Mode, OFlags};

    const WHAT: &str = "descriptor table";
    let table = rustix::fs::open(
        FD_TABLE,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Invalid::Unreadable(WHAT))?;
    let own = table.as_raw_fd();
    let mut dir = Dir::new(table).map_err(|_| Invalid::Unreadable(WHAT))?;
    let mut open = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry.map_err(|_| Invalid::Unreadable(WHAT))?;
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        let fd = name
            .to_str()
            .ok()
            .and_then(|name| name.parse::<i32>().ok())
            .ok_or(Invalid::Unreadable(WHAT))?;
        if fd > 2 && fd != own {
            open.push(fd);
        }
    }
    open.sort_unstable();
    Ok(open)
}

/// The lowest descriptor above stderr the policy doesn't register, named by
/// its type from a `stat` of its `/dev/fd` entry, which opens nothing.
fn unregistered_descriptor(registered: &[i32]) -> Result<(), Invalid> {
    use rustix::fs::FileType;

    let Some(fd) = descriptors_above_stderr()?
        .into_iter()
        .find(|fd| !registered.contains(fd))
    else {
        return Ok(());
    };
    let kind = match rustix::fs::stat(format!("{FD_TABLE}/{fd}").as_str())
        .ok()
        .map(|stat| FileType::from_raw_mode(stat.st_mode))
    {
        Some(FileType::Socket) => "socket",
        Some(FileType::Fifo) => "pipe",
        Some(FileType::Directory) => "directory",
        Some(FileType::RegularFile) => "file",
        Some(FileType::CharacterDevice | FileType::BlockDevice) => "device",
        _ => "other",
    };
    Err(Invalid::Descriptor { fd, kind })
}

pub(super) fn confine(policy: &Policy, options: &Options) -> Result<Report, Invalid> {
    if REPLACED.load(Ordering::SeqCst) {
        return Err(Invalid::Replaced);
    }
    let threads = sys::thread_count().map_err(|_| Invalid::Unreadable("thread count"))?;
    if threads != 1 {
        return Err(Invalid::Threads(threads));
    }
    // Seatbelt checks new opens and calls only: a descriptor opened before
    // it stays usable, so only the registered ones cross.
    unregistered_descriptor(&policy.descriptors)?;
    if sys::sandboxed() {
        // An outer sandbox: another can't be applied (D2: blocked, runs).
        return Ok(blocked("the process is in a sandbox already"));
    }
    let grants = grants(policy)?;
    let profile = seatbelt::profile(
        policy.network,
        policy.refer,
        policy.times,
        policy.modes,
        &grants,
    )
    .map_err(Invalid::Rules)?;
    let mut text = profile.text;
    if let Some(extra) = &options.seatbelt_extra {
        text.push_str(extra);
    }
    if options.seatbelt_invalid {
        // Not SBPL: the service's own rules refused.
        text.push_str("(allow no-such-operation\n");
    }
    let text = CString::new(text).map_err(|_| Invalid::Rules("the profile holds a NUL".into()))?;
    let params = profile
        .params
        .into_iter()
        .map(
            |(name, value)| -> Result<(CString, CString), std::ffi::NulError> {
                Ok((CString::new(name)?, CString::new(value)?))
            },
        )
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Invalid::Rules("a parameter holds a NUL".into()))?;
    let borrowed: Vec<(&std::ffi::CStr, &std::ffi::CStr)> = params
        .iter()
        .map(|(name, value)| (name.as_c_str(), value.as_c_str()))
        .collect();
    sys::apply_profile(&text, &borrowed)
        .map_err(|why| Invalid::Rules(format!("Seatbelt refused the profile: {why}")))?;
    Ok(derive(policy, &grants))
}

/// The policy's grants as the profile names them: canonical, since Seatbelt
/// matches resolved paths (`/private/var`, not `/var`). A read-write
/// directory must exist; a read-only one that doesn't is left out.
fn grants(policy: &Policy) -> Result<Grants, Invalid> {
    let mut grants = Grants::default();
    for dir in &policy.read_write {
        let real = std::fs::canonicalize(dir).map_err(|e| {
            Invalid::Rules(format!(
                "a read-write grant can't be resolved: {}",
                e.kind()
            ))
        })?;
        grants.read_write.push(real);
        // Seatbelt asks for metadata on each link the service resolves
        // when it opens the path it was given, a read-write one included
        // (a Radicle home named through a symlink, say).
        for link in crossed_links(dir) {
            if !grants.links.contains(&link) {
                grants.links.push(link);
            }
        }
    }
    let system = super::system_read_only(policy.resolver);
    for path in policy.read_only.iter().chain(&system) {
        let Ok(real) = std::fs::canonicalize(path) else {
            continue;
        };
        let list = if real.is_dir() {
            &mut grants.read_only_dirs
        } else {
            &mut grants.read_only_files
        };
        if !list.contains(&real) {
            list.push(real);
        }
        for link in crossed_links(path) {
            if !grants.links.contains(&link) {
                grants.links.push(link);
            }
        }
    }
    // A directory held open, by the canonical path it was opened at:
    // Seatbelt's rules are by path, so the service checks it again once
    // confined.
    for dir in &policy.read_only_dirs {
        let path = dir.path().to_path_buf();
        if !grants.read_only_dirs.contains(&path) {
            grants.read_only_dirs.push(path);
        }
    }
    Ok(grants)
}

/// The most links one path may cross, as the kernel's `MAXSYMLINKS`.
const MAX_LINKS: usize = 32;

/// The symlinks `path` crosses on its way to where it really lives, each
/// named where it really lives (its directory resolved): `/etc` and
/// `/private/etc/resolv.conf` for `/etc/resolv.conf`. Seatbelt asks for
/// metadata on each link it resolves when the service opens the path it
/// was given. A path that isn't absolute, or crosses more than
/// [`MAX_LINKS`], gives what was found.
fn crossed_links(path: &Path) -> Vec<PathBuf> {
    use std::ffi::OsString;
    use std::path::Component;

    fn names(path: &Path) -> Vec<OsString> {
        path.components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name.to_os_string()),
                Component::ParentDir => Some(OsString::from("..")),
                _ => None,
            })
            .rev()
            .collect()
    }

    let mut links = Vec::new();
    if !path.is_absolute() {
        return links;
    }
    let mut resolved = PathBuf::from("/");
    // What is left to walk, next name last.
    let mut rest = names(path);
    while let Some(name) = rest.pop() {
        if name == ".." {
            resolved.pop();
            continue;
        }
        let next = resolved.join(&name);
        match std::fs::read_link(&next) {
            Ok(target) if links.len() < MAX_LINKS => {
                links.push(next);
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                rest.extend(names(&target));
            }
            _ => resolved = next,
        }
    }
    links
}

/// A report for an outer sandbox: every property `blocked`.
fn blocked(why: &str) -> Report {
    let mut reasons = BTreeMap::new();
    for property in ["files", "exec", "ipc", "network"] {
        reasons.insert(property, why.to_owned());
    }
    Report {
        mechanism: "none".into(),
        files: Status::Blocked,
        exec: Status::Blocked,
        ipc: Status::Blocked,
        network: Status::Blocked,
        gaps: Vec::new(),
        reasons,
        resolution: None,
        mitigations: BTreeMap::new(),
        memory_cap: None,
        walk: None,
    }
}

/// Files that exist on every macOS and lie outside every grant: what the
/// derived `files` status asks the sandbox about.
const OUTSIDE_READ: &std::ffi::CStr = c"/Library/Preferences";
const OUTSIDE_WRITE: &std::ffi::CStr = c"/Library/Caches";
/// A program every macOS has that exits at once: the derived `exec`
/// status's probe.
const EXEC_PROBE: &std::ffi::CStr = c"/usr/bin/true";
/// A Mach service outside the authorized channels: the derived `ipc`
/// status asks about it.
const SOME_SERVICE: &std::ffi::CStr = c"com.apple.pasteboard.1";

/// Each status, from the sandbox's own answers once the profile is applied:
/// `enforced` only where it denies what the property says it must.
fn derive(policy: &Policy, grants: &Grants) -> Report {
    let mut gaps = Vec::new();
    let mut reasons = BTreeMap::new();
    // `enforced` where every check answers a denial; `partial` where one
    // allows, or none answers, with what the sandbox returned.
    let mut status = |property: &'static str, answers: &[Result<bool, i32>]| {
        if answers.iter().all(|answer| *answer == Ok(false)) {
            return Status::Enforced;
        }
        gaps.push(property);
        if !answers.contains(&Ok(true)) {
            let codes: Vec<String> = answers
                .iter()
                .filter_map(|answer| answer.err().map(|code| code.to_string()))
                .collect();
            reasons.insert(
                property,
                format!(
                    "the sandbox's own check didn't answer ({})",
                    codes.join(", ")
                ),
            );
        }
        Status::Partial
    };
    let mut file_checks = vec![
        sys::check(c"file-read-data", Filter::Path(OUTSIDE_READ)),
        sys::check(c"file-write-data", Filter::Path(OUTSIDE_WRITE)),
    ];
    if policy.modes {
        // Modes change in the read-write grants (design 0017, C4), and
        // nowhere else: the `modes` gap below.
        file_checks.push(sys::check(c"file-write-mode", Filter::Path(OUTSIDE_WRITE)));
    } else {
        // Metadata stays unchangeable inside the read-write grant too.
        let dirs: Vec<CString> = grants
            .read_write
            .iter()
            .filter_map(|dir| {
                CString::new(std::os::unix::ffi::OsStrExt::as_bytes(dir.as_os_str())).ok()
            })
            .collect();
        for dir in &dirs {
            file_checks.push(sys::check(c"file-write-mode", Filter::Path(dir)));
        }
    }
    let mut files = status("files", &file_checks);
    // A new process (fork, `posix_spawn`) and an exec in place are two
    // things. The sandbox answers `sandbox_check` for `process-fork`, not
    // for `process-exec` (it returns -1, macOS CI), so the exec is asked of
    // the kernel itself: an exec of a program that exits at once. Refused,
    // the process goes on; allowed, it would become that program and end,
    // so a service that should be confined fails closed.
    let exec = status(
        "exec",
        &[
            sys::check(c"process-fork", Filter::None),
            sys::exec_allowed(EXEC_PROBE),
        ],
    );
    let mut ipc = status(
        "ipc",
        &[sys::check(c"mach-lookup", Filter::GlobalName(SOME_SERVICE))],
    );
    // Seatbelt doesn't mediate KERN_PROCARGS2: another same-user process's
    // arguments and environment stay readable by pid (design 0010,
    // "macOS"). The report never claims more than holds, so `ipc` is
    // `partial`, naming it, until a macOS closes it on evidence.
    if ipc == Status::Enforced {
        ipc = Status::Partial;
    }
    gaps.push("process_args");
    // The profile allows times in the read-write grants (a lock's mtime),
    // and modes there (design 0017, C4).
    let allowed = seatbelt::write_gaps(policy.times, policy.modes);
    if !allowed.is_empty() && files == Status::Enforced {
        gaps.extend(allowed);
        files = Status::Partial;
    }
    // The network rule names the proxy's port (and loopback host) alone:
    // the profile holds no other, and the sandbox can't be asked about an
    // address.
    let network = match policy.network {
        Network::Direct => Status::None,
        Network::Socks5 { .. } | Network::Offline => Status::Enforced,
    };
    Report {
        mechanism: "seatbelt".into(),
        files,
        exec,
        ipc,
        network,
        gaps,
        reasons,
        resolution: None,
        mitigations: BTreeMap::new(),
        memory_cap: None,
        walk: None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn the_marker_is_ours_only_with_our_id_and_an_identity() {
        let ours = marker_for((1, 2));
        assert_eq!(parse_marker(&ours), Some((1, 2)));
        // Linux's form, another id, a longer value: no marker.
        assert_eq!(parse_marker(&std::process::id().to_string()), None);
        assert_eq!(parse_marker("1:2:3"), None);
        assert_eq!(parse_marker(&format!("{ours}:4")), None);
        assert_eq!(parse_marker(&format!("{}:x:2", std::process::id())), None);
    }

    #[test]
    fn this_test_has_no_descriptor_it_cant_name() {
        // The table reads, and every entry is a number.
        assert!(descriptors_above_stderr().is_ok());
    }

    #[test]
    fn grants_resolve_to_where_seatbelt_matches() {
        let dir = tempfile::tempdir().unwrap();
        // A read-write grant named through a symlink, as a Radicle home can be.
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let policy = Policy {
            read_write: vec![alias.clone()],
            read_only: vec![PathBuf::from("/etc/hosts"), PathBuf::from("/nonexistent")],
            read_only_dirs: Vec::new(),
            refer: false,
            min_abi: 1,
            network: Network::Offline,
            resolver: crate::confine::Resolver::None,
            descriptors: Vec::new(),
            interface_index: false,
            times: false,
            symlinks: false,
            modes: false,
            memory_cap: None,
        };
        let grants = grants(&policy).unwrap();
        // The read-write grant is the link's canonical target; macOS's
        // temporary directories live under /private.
        assert_eq!(grants.read_write, [std::fs::canonicalize(&real).unwrap()]);
        assert!(grants.read_write[0].starts_with("/private"));
        assert_eq!(
            grants.read_only_files,
            [PathBuf::from("/private/etc/hosts")]
        );
        assert!(grants.read_only_dirs.is_empty());
        // Every link the read-write path crosses (the alias itself, and /var
        // on the way to a temporary directory) has its metadata granted, and
        // so has /etc, which the read-only path crosses.
        let crossed = crossed_links(&alias);
        assert!(
            crossed.iter().any(|link| link.ends_with("alias")),
            "{crossed:?}"
        );
        for link in &crossed {
            assert!(
                grants.links.contains(link),
                "{link:?} in {:?}",
                grants.links
            );
        }
        assert!(
            grants.links.contains(&PathBuf::from("/etc")),
            "{:?}",
            grants.links
        );
    }

    #[test]
    fn a_service_s_own_resolver_reads_resolv_conf_and_hosts_through_their_links() {
        let policy = Policy {
            read_write: Vec::new(),
            read_only: Vec::new(),
            read_only_dirs: Vec::new(),
            refer: false,
            min_abi: 1,
            network: Network::Direct,
            resolver: crate::confine::Resolver::ResolvConf,
            descriptors: Vec::new(),
            interface_index: false,
            times: false,
            symlinks: false,
            modes: false,
            memory_cap: None,
        };
        let grants = grants(&policy).unwrap();
        for file in ["/etc/resolv.conf", "/etc/hosts"] {
            let Ok(real) = std::fs::canonicalize(file) else {
                continue;
            };
            assert!(grants.read_only_files.contains(&real), "{file}");
            // Every link on the way, so the path as named opens.
            for link in crossed_links(Path::new(file)) {
                assert!(grants.links.contains(&link), "{link:?}");
            }
        }
    }

    #[test]
    fn the_links_a_path_crosses_are_named_where_they_live() {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(real.join("target")).unwrap();
        std::fs::write(real.join("target").join("file"), b"x").unwrap();
        // A relative link to a directory, then an absolute one to a file.
        std::os::unix::fs::symlink("target", real.join("dir")).unwrap();
        std::os::unix::fs::symlink(real.join("dir").join("file"), real.join("leaf")).unwrap();
        let links = crossed_links(&real.join("leaf"));
        assert_eq!(links, [real.join("leaf"), real.join("dir")]);
        // Through the temporary directory's own link (/var), resolved.
        let named = dir.path().join("leaf");
        let through = crossed_links(&named);
        assert!(
            through.ends_with(&[real.join("leaf"), real.join("dir")]),
            "{through:?}"
        );
        // A loop gives up at the kernel's bound.
        std::os::unix::fs::symlink(real.join("loop"), real.join("loop")).unwrap();
        assert_eq!(crossed_links(&real.join("loop")).len(), MAX_LINKS);
    }
}
