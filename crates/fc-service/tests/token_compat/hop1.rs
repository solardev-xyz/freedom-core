//! Hop 1: a stand-in for a service started by a standard user's main
//! (§2a "The hops"). Its token is hop 0's restricted: no restricting SIDs,
//! every group deny-only but Everyone, Users and the logon SID, Medium,
//! bypass traverse alone, the user as default owner.
//!
//! It copies this binary into `bin\`, which only the user, SYSTEM and
//! Administrators read (a per-user install's ACL), then for each of
//! [`plan::RUNS`]: makes the run's directories and the grant's entry for G,
//! the run's token (and B's initial token), a desktop, a job and the
//! attribute list; starts the probe from the copy, suspended; sets B's
//! initial token on its main thread; resumes it; answers its `SYNC` lines
//! with what it sees from outside; and forwards every line to hop 0 on
//! stdout, `RUN <id> ...`. It creates no other process while a probe is
//! being created, so no listed handle leaks into another child.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fc_sys::dpapi;
use fc_sys::sandbox::acl::{
    self, Acl, Dacl, Entry, Inheritance, Mode, ObjectKind, SecurityDescriptor, Update, info,
    inherit,
};
use fc_sys::sandbox::desktop::{self, Desktop, WindowStation};
use fc_sys::sandbox::process::{
    AttributeList, ChildProcesses, Spawn, create_named_pipe, set_inheritable, spawn_suspended,
};
use fc_sys::sandbox::sid::{
    EVERYONE, LOW_INTEGRITY, MEDIUM_INTEGRITY, NULL, RESTRICTED, SYSTEM, Sid, USERS,
};
use fc_sys::sandbox::token::{Duplicate, Group, Thread, Token, access, set_thread_token};
use fc_sys::windows::{Job, Limits, file_id, flags, limit};
use serde_json::json;

use crate::common::{
    self, MAIN_ALLOWLIST, ROLE, ROLE_PROBE, code, env, file_id_text, grant_sid, mask, one_line,
    random_u64, sid_text, status_text,
};
use crate::plan::{Desk, Il, Mech, MechPlan, RUNS, RunPlan, Set, SetPlan, Store};

/// Each run's bound, from its creation (§2a: "Each run has a 60 s
/// watchdog").
const WATCHDOG: Duration = Duration::from_secs(60);
/// P1's: the first line within 10 s, main's hello deadline.
const FIRST_LINE: Duration = Duration::from_secs(10);
/// The exit code the watchdog ends a probe with.
const WATCHDOG_EXIT: u32 = 0xDEAD_0060;

pub fn main() {
    let mut hop = match Hop1::new() {
        Ok(hop) => hop,
        Err(error) => {
            println!("FATAL {}", one_line(&error.to_string()));
            std::process::exit(1);
        }
    };
    for (index, plan) in RUNS.iter().enumerate() {
        hop.execute(index, plan);
    }
    println!("DONE");
    // Best effort: a probe's files may still be closing.
    let _ = fs::remove_dir_all(&hop.base);
    std::process::exit(0);
}

/// `result`, its error's text prefixed with `what` (the code kept in it).
fn context<T>(result: io::Result<T>, what: &str) -> io::Result<T> {
    result.map_err(|error| wrap(&error, what))
}

fn wrap(error: &io::Error, what: &str) -> io::Error {
    io::Error::new(
        error.kind(),
        format!(
            "{what}: {} (code {})",
            one_line(&error.to_string()),
            code(error)
        ),
    )
}

fn other(text: String) -> io::Error {
    io::Error::other(text)
}

/// The ACL a descriptor in SDDL holds, for a write.
fn dacl_of(descriptor: &SecurityDescriptor) -> io::Result<acl::AclRef<'_>> {
    match descriptor.dacl()? {
        Dacl::Acl(acl) => Ok(acl),
        Dacl::Absent | Dacl::Null => Err(other("no DACL".to_owned())),
    }
}

/// Sets `path`'s DACL to the protected one `sddl` spells.
fn protect(path: &Path, sddl: &str) -> io::Result<()> {
    let descriptor = SecurityDescriptor::from_sddl(sddl)?;
    acl::set_path(
        path,
        &Update {
            dacl: Some((dacl_of(&descriptor)?, Inheritance::Protected)),
            ..Update::default()
        },
    )
}

/// `path`'s DACL and label as SDDL, or the error's code.
fn sddl_of(path: &Path) -> String {
    match SecurityDescriptor::of_path(path, info::DACL | info::LABEL)
        .and_then(|descriptor| descriptor.to_sddl(info::DACL | info::LABEL))
    {
        Ok(sddl) => sddl,
        Err(error) => format!("error {}", code(&error)),
    }
}

/// A reparse point's own DACL and label, not its target's.
fn own_sddl_of(path: &Path) -> String {
    let opened = OpenOptions::new()
        .access_mode(mask::READ_CONTROL)
        .share_mode(7)
        .custom_flags(flags::BACKUP_SEMANTICS | flags::OPEN_REPARSE_POINT)
        .open(path);
    match opened.and_then(|file| {
        SecurityDescriptor::of_handle(file.as_handle(), ObjectKind::File, info::DACL | info::LABEL)
            .and_then(|descriptor| descriptor.to_sddl(info::DACL | info::LABEL))
    }) {
        Ok(sddl) => sddl,
        Err(error) => format!("error {}", code(&error)),
    }
}

/// Merges an entry granting `sid` `rights` into the DACL of the object
/// `handle` is open on (a token, a window station), through
/// `SetSecurityInfo`.
fn grant_object(
    handle: BorrowedHandle<'_>,
    kind: ObjectKind,
    sid: &Sid,
    rights: u32,
) -> io::Result<()> {
    let current = SecurityDescriptor::of_handle(handle, kind, info::DACL)?;
    let old = dacl_of(&current)?;
    let merged = Acl::merged(
        Some(old),
        &[Entry {
            sid,
            access: rights,
            mode: Mode::Grant,
            inheritance: 0,
        }],
    )?;
    acl::set_handle(
        handle,
        kind,
        &Update {
            dacl: Some((merged.as_acl(), Inheritance::Unchanged)),
            ..Update::default()
        },
    )
}

/// The lock on `path` as a fresh open sees it: `held`, `free` (taken and let
/// go at once), or the error.
fn lock_state(path: &Path) -> String {
    match OpenOptions::new().read(true).write(true).open(path) {
        Err(error) => format!("error-{}", code(&error)),
        Ok(file) => match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                "free".to_owned()
            }
            Err(TryLockError::WouldBlock) => "held".to_owned(),
            Err(TryLockError::Error(error)) => format!("error-{}", code(&error)),
        },
    }
}

/// A directory junction at `link` to `target` (`mklink /J`, which needs no
/// privilege). Made before any probe of the run is created.
fn junction(link: &Path, target: &Path) -> io::Result<()> {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| OsString::from(r"C:\Windows"));
    let output = Command::new(Path::new(&root).join("System32").join("cmd.exe"))
        .args(["/d", "/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdin(Stdio::null())
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(other(format!(
            "mklink /J: {} {} {}",
            output.status,
            one_line(&String::from_utf8_lossy(&output.stdout)),
            one_line(&String::from_utf8_lossy(&output.stderr)),
        )))
    }
}

/// Hop 1's loopback echo servers (N1, N2), each on a thread of its own for
/// hop 1's life.
struct Servers {
    tcp4: u16,
    tcp6: Option<u16>,
    udp: u16,
}

impl Servers {
    fn start() -> io::Result<Servers> {
        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let tcp4 = v4.local_addr()?.port();
        echo(v4);
        let tcp6 = match TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            Ok(v6) => {
                let port = v6.local_addr()?.port();
                echo(v6);
                Some(port)
            }
            Err(_) => None,
        };
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let udp = socket.local_addr()?.port();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            loop {
                match socket.recv_from(&mut buffer) {
                    Ok((read, from)) => {
                        let _ = socket.send_to(&buffer[..read], from);
                    }
                    // A port-unreachable from an earlier send: go on.
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Ok(Servers { tcp4, tcp6, udp })
    }
}

/// Echoes every connection to `listener`, each on a thread.
fn echo(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut buffer = [0u8; 256];
                loop {
                    match (&stream).read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if (&stream).write_all(&buffer[..read]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
}

struct Hop1 {
    /// The copy of this binary each probe starts from.
    exe: PathBuf,
    base: PathBuf,
    process: Token,
    user: Sid,
    logon: Option<Sid>,
    groups: Vec<Group>,
    servers: Servers,
    github: Option<SocketAddr>,
    dns: Vec<IpAddr>,
    adapters: Vec<String>,
    dpapi: Option<String>,
    store: Store,
}

fn fact(key: &str, value: &str) {
    println!("FACT {key} {}", one_line(value));
}

impl Hop1 {
    fn new() -> io::Result<Hop1> {
        let process = context(Token::process(), "hop 1's own token")?;
        let user = process.user()?;
        let logon = process.logon_sid()?;
        let groups = process.groups()?;
        fact("hop1.user", &sid_text(&user));
        fact(
            "hop1.integrity",
            &process
                .integrity_level()
                .map_or_else(|error| code(&error), |level| sid_text(&level)),
        );
        fact("hop1.elevation", &format!("{:?}", process.elevation()?));
        fact("hop1.restricted", &process.is_restricted()?.to_string());
        fact(
            "hop1.groups",
            &groups
                .iter()
                .map(|group| format!("{}:{:#x}", sid_text(&group.sid), group.attributes))
                .collect::<Vec<_>>()
                .join(" "),
        );
        fact(
            "hop1.privileges",
            &process
                .privileges()?
                .iter()
                .map(|privilege| format!("{}:{:#x}", privilege.luid, privilege.attributes))
                .collect::<Vec<_>>()
                .join(" "),
        );
        fact(
            "hop1.desktop",
            &format!(
                "{}\\{}",
                desktop::process_window_station_name()?.to_string_lossy(),
                desktop::thread_desktop_name()?.to_string_lossy()
            ),
        );

        let base = std::env::temp_dir().join(format!("fc-token-compat-{}", std::process::id()));
        context(fs::create_dir_all(&base), "the base directory")?;
        fact("hop1.base", &base.display().to_string());
        // A per-user install's ACL (no `perMachine` in the NSIS target):
        // the user, SYSTEM and Administrators.
        let bin = base.join("bin");
        context(fs::create_dir(&bin), "bin")?;
        let user_text = sid_text(&user);
        context(
            protect(
                &bin,
                &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user_text})"),
            ),
            "bin's DACL",
        )?;
        let exe = bin.join("token_compat.exe");
        context(
            fs::copy(std::env::current_exe()?, &exe).map(drop),
            "copying the test binary",
        )?;
        fact("hop1.bin", &format!("{} {}", exe.display(), sddl_of(&exe)));

        let servers = context(Servers::start(), "the echo servers")?;
        fact(
            "hop1.servers",
            &format!(
                "tcp4 {} tcp6 {:?} udp {}",
                servers.tcp4, servers.tcp6, servers.udp
            ),
        );
        let github = ("github.com", 443)
            .to_socket_addrs()
            .ok()
            .and_then(|mut addresses| addresses.find(SocketAddr::is_ipv4));
        fact("hop1.github", &format!("{github:?}"));
        let (dns, adapters) = match ipconfig::get_adapters() {
            Ok(list) => {
                let up: Vec<&ipconfig::Adapter> = list
                    .iter()
                    .filter(|adapter| adapter.oper_status() == ipconfig::OperStatus::IfOperStatusUp)
                    .collect();
                let mut dns: Vec<IpAddr> = Vec::new();
                for server in up.iter().flat_map(|adapter| adapter.dns_servers()) {
                    if !dns.contains(server) {
                        dns.push(*server);
                    }
                }
                let names = up
                    .iter()
                    .map(|adapter| adapter.adapter_name().to_owned())
                    .collect();
                (dns, names)
            }
            Err(error) => {
                fact("hop1.ipconfig", &format!("error {error}"));
                (Vec::new(), Vec::new())
            }
        };
        fact("hop1.dns", &format!("{dns:?}"));
        fact("hop1.adapters", &format!("{adapters:?}"));
        let dpapi = match dpapi::protect(b"token-compat canary", b"") {
            Ok(blob) => Some(common::hex(&blob)),
            Err(error) => {
                fact("hop1.dpapi", &format!("{error:?}"));
                None
            }
        };
        Ok(Hop1 {
            exe,
            base,
            process,
            user,
            logon,
            groups,
            servers,
            github,
            dns,
            adapters,
            dpapi,
            store: Store::default(),
        })
    }

    /// Prints a run's line for hop 0, and keeps it for the later runs'
    /// choices.
    fn emit(&mut self, line: String) {
        println!("{line}");
        self.store.feed(&line);
    }

    fn note(&mut self, id: &str, text: &str) {
        self.emit(format!("RUN {id} NOTE {}", one_line(text)));
    }

    /// Every SID in hop 1's token (its user, and every group but the
    /// integrity label), deny-only ones included: C+'s restricting set, and
    /// B's initial token's, with G.
    fn every_sid(&self, g: &Sid) -> Vec<Sid> {
        let mut sids = vec![self.user.clone()];
        for group in self.groups.iter().filter(|group| !group.integrity()) {
            sids.push(group.sid.clone());
        }
        sids.push(g.clone());
        dedupe(sids)
    }

    fn restricting(&self, set: Set, g: &Sid) -> Vec<Sid> {
        let mut sids = match set {
            Set::CPlus => return self.every_sid(g),
            Set::CMinus => return vec![NULL.clone(), g.clone()],
            _ => vec![g.clone(), USERS.clone()],
        };
        if matches!(set, Set::S1 | Set::S2 | Set::S3) {
            sids.push(EVERYONE.clone());
        }
        if matches!(set, Set::S2 | Set::S3) {
            sids.push(RESTRICTED.clone());
        }
        if set == Set::S3
            && let Some(logon) = &self.logon
        {
            sids.push(logon.clone());
        }
        dedupe(sids)
    }

    /// The groups the run's token keeps enabled, beside the user: Everyone
    /// and Users, and under S3 the logon SID (WSB-1a: otherwise it is
    /// deny-only, and restricting to it gains nothing).
    fn enabled(&self, set: Set) -> Vec<Sid> {
        let mut sids = vec![EVERYONE.clone(), USERS.clone()];
        if set == Set::S3
            && let Some(logon) = &self.logon
        {
            sids.push(logon.clone());
        }
        sids
    }

    /// A restricted copy of hop 1's token in T4's shape: `enabled` kept, the
    /// rest deny-only, `restricting`, at `level`, with T4's default DACL
    /// (the user, SYSTEM and G) and its object granting G query and
    /// adjust-default, so the probe can read it back and lower its level.
    fn token(
        &self,
        enabled: &[Sid],
        restricting: &[Sid],
        level: &Sid,
        g: &Sid,
    ) -> io::Result<Token> {
        let enabled: Vec<&Sid> = enabled.iter().collect();
        let restricting: Vec<&Sid> = restricting.iter().collect();
        let token = context(
            self.process.restrict(&enabled, &restricting),
            "CreateRestrictedToken",
        )?;
        context(
            token.set_integrity_level(level),
            "the token's integrity level",
        )?;
        context(token.set_owner(&self.user), "the token's default owner")?;
        let all = |sid| Entry {
            sid,
            access: mask::GENERIC_ALL,
            mode: Mode::Grant,
            inheritance: 0,
        };
        let dacl = Acl::merged(None, &[all(&self.user), all(&SYSTEM), all(g)])?;
        context(
            token.set_default_dacl(dacl.as_acl()),
            "the token's default DACL",
        )?;
        context(
            grant_object(
                token.as_handle(),
                ObjectKind::Kernel,
                g,
                access::QUERY | access::ADJUST_DEFAULT,
            ),
            "G on the token object",
        )?;
        Ok(token)
    }

    fn execute(&mut self, index: usize, plan: &RunPlan) {
        let id = plan.id;
        let mech = match plan.mech {
            MechPlan::Fixed(mech) => mech,
            MechPlan::BIfH5 => {
                if self.store.h5_passed() {
                    Mech::B
                } else {
                    Mech::A
                }
            }
        };
        let set = match plan.set {
            SetPlan::Fixed(set) => set,
            SetPlan::Narrowest => match self.store.narrowest("colibrid") {
                Some((set, _, _)) => set,
                None => {
                    self.note(id, "no candidate set passed the offline checks: S1 used");
                    Set::S1
                }
            },
        };
        let root = self
            .base
            .join(format!("{index:02}-{}", id.replace('+', "plus")));
        let data = root.join("data");
        let g = grant_sid(&data);
        let restricting = self.restricting(set, &g);
        let enabled = self.enabled(set);
        let texts = |sids: &[Sid]| sids.iter().map(sid_text).collect::<Vec<_>>();
        let begin = json!({
            "set": set.name(),
            "il": plan.il.name(),
            "mech": mech.name(),
            "desk": match plan.desk { Desk::Own => "own", Desk::WinSta0 => "WinSta0" },
            "g": sid_text(&g),
            "enabled": texts(&enabled),
            "restricting": texts(&restricting),
            "initial": (mech == Mech::B).then(|| texts(&self.every_sid(&g))),
        });
        self.emit(format!("RUN {id} BEGIN {begin}"));
        let end = match self.prepare(index, plan, mech, &root, &g, &restricting, &enabled) {
            Ok(prepared) => self.run_probe(id, mech, prepared),
            Err(error) => json!({
                "setup": one_line(&error.to_string()),
                "reached": false,
                "child_end": false,
            }),
        };
        self.emit(format!("RUN {id} END {end}"));
        let _ = fs::remove_dir_all(&root);
    }

    /// Everything a run needs before its probe is created (§2a: "Each run's
    /// directories", "The Win32 calls").
    #[allow(clippy::too_many_arguments)]
    fn prepare(
        &mut self,
        index: usize,
        plan: &RunPlan,
        mech: Mech,
        root: &Path,
        g: &Sid,
        restricting: &[Sid],
        enabled: &[Sid],
    ) -> io::Result<Prepared> {
        let id = plan.id;
        let user = sid_text(&self.user);
        let g_text = sid_text(g);
        let (lock, data, outside) = (root.join("lock"), root.join("data"), root.join("outside"));
        context(fs::create_dir_all(&lock), "lock\\")?;
        context(fs::create_dir(&data), "data\\")?;
        context(fs::create_dir(&outside), "outside\\")?;

        // lock\: the user alone. gate.lock is locked by hop 1 under A;
        // gate-file.lock is only open (C3's pattern).
        context(
            protect(&lock, &format!("D:P(A;OICI;FA;;;{user})")),
            "lock\\'s DACL",
        )?;
        let gate_lock_path = lock.join("gate.lock");
        let gate_file_path = lock.join("gate-file.lock");
        let unlisted_path = lock.join("unlisted");
        fs::write(&gate_lock_path, b"")?;
        fs::write(&gate_file_path, b"")?;
        fs::write(&unlisted_path, b"unlisted")?;

        // outside\: the user's by inheritance, with the canary (the user's
        // SID alone) and the file data\ links to.
        let canary = outside.join("canary");
        fs::write(&canary, b"canary")?;
        context(
            protect(&canary, &format!("D:P(A;;FA;;;{user})")),
            "the canary's DACL",
        )?;
        let linked = outside.join("linked");
        fs::write(&linked, b"linked")?;
        let linked_before = outside.join("linked-before");
        fs::write(&linked_before, b"linked-before")?;

        // data\: F0, a subdirectory with a file, a junction to outside\,
        // and a hard link to outside\linked-before; then G's entry (and
        // Low's label), which SetNamedSecurityInfoW propagates to what is
        // there (D6 records what that does to the link). The hard link to
        // outside\linked, K2's, is made after the edit, so outside\linked
        // keeps no entry for G and its own name measures the token.
        fs::write(data.join("F0"), b"F0")?;
        fs::create_dir(data.join("sub"))?;
        fs::write(data.join("sub").join("file"), b"sub")?;
        context(junction(&data.join("junction"), &outside), "the junction")?;
        context(
            fs::hard_link(&linked_before, data.join("hardlink-before")),
            "the hard link made before the edit",
        )?;
        let current = context(
            SecurityDescriptor::of_path(&data, info::DACL),
            "data\\'s DACL",
        )?;
        let merged = Acl::merged(
            Some(dacl_of(&current)?),
            &[Entry {
                sid: g,
                access: mask::GRANT,
                mode: Mode::Grant,
                inheritance: inherit::OBJECT | inherit::CONTAINER,
            }],
        )?;
        let low = plan.il == Il::Low;
        let label = SecurityDescriptor::from_sddl("S:(ML;OICI;NW;;;LW)")?;
        let update = Update {
            owner: None,
            dacl: Some((merged.as_acl(), Inheritance::Unchanged)),
            label: if low { label.sacl()? } else { None },
        };
        context(acl::set_path(&data, &update), "G's entry on data\\")?;
        context(
            fs::hard_link(&linked, data.join("hardlink")),
            "the hard link made after the edit",
        )?;

        // D6: what the propagation did, read back from outside.
        let started = Instant::now();
        let described: Vec<(&str, String)> = vec![
            ("data", sddl_of(&data)),
            ("F0", sddl_of(&data.join("F0"))),
            ("sub/file", sddl_of(&data.join("sub").join("file"))),
            ("junction(own)", own_sddl_of(&data.join("junction"))),
            ("hardlink-before", sddl_of(&data.join("hardlink-before"))),
            ("linked-before", sddl_of(&linked_before)),
            ("hardlink(after)", sddl_of(&data.join("hardlink"))),
            ("outside", sddl_of(&outside)),
            ("linked", sddl_of(&linked)),
            ("canary", sddl_of(&canary)),
        ];
        let granted: Vec<&str> = described
            .iter()
            .filter(|(name, sddl)| {
                matches!(*name, "outside" | "linked" | "canary") && sddl.contains(&g_text)
            })
            .map(|(name, _)| *name)
            .collect();
        let detail = described
            .iter()
            .map(|(name, sddl)| format!("{name}={sddl}"))
            .collect::<Vec<_>>()
            .join(" ");
        self.emit(format!(
            "RUN {id} CHECK D6.sddl info {} granted-outside=[{}] {detail}",
            started.elapsed().as_millis(),
            granted.join(",")
        ));

        // The tokens (T4). Under B the primary starts at Medium, as the
        // initial token must not be above it; the probe lowers it after the
        // revert.
        let start_level = if mech == Mech::A && low {
            &LOW_INTEGRITY
        } else {
            &MEDIUM_INTEGRITY
        };
        let primary = self.token(enabled, restricting, start_level, g)?;
        let impersonation = if mech == Mech::B {
            let initial = self.token(enabled, &self.every_sid(g), &MEDIUM_INTEGRITY, g)?;
            let impersonation = context(
                initial.duplicate(
                    Duplicate::Impersonation,
                    access::IMPERSONATE | access::QUERY | access::READ_CONTROL | access::WRITE_DAC,
                ),
                "the initial token's impersonation copy",
            )?;
            context(
                grant_object(
                    impersonation.as_handle(),
                    ObjectKind::Kernel,
                    g,
                    access::QUERY | access::ADJUST_DEFAULT,
                ),
                "G on the impersonation token",
            )?;
            Some(impersonation)
        } else {
            None
        };

        // The desktop (T8): on a window station of its own, or on WinSta0.
        let desktop_security = SecurityDescriptor::from_sddl(&format!(
            "D:(A;;GA;;;SY)(A;;GA;;;{user})(A;;GA;;;{g_text})"
        ))?;
        let desktop_name = format!("fc-tc-{}-{index:02}", std::process::id());
        let station = match plan.desk {
            Desk::Own => {
                let station = context(
                    WindowStation::create(None, &desktop_security),
                    "CreateWindowStationW",
                )?;
                // The logon session's window station may exist already, with
                // the descriptor it was made with: G's entry is merged in.
                context(
                    grant_object(
                        station.as_handle(),
                        ObjectKind::Window,
                        g,
                        mask::GENERIC_ALL,
                    ),
                    "G on the window station",
                )?;
                station
            }
            Desk::WinSta0 => {
                let wanted = mask::WINSTA_CREATEDESKTOP | mask::WINSTA_READATTRIBUTES;
                match WindowStation::open(
                    OsStr::new("WinSta0"),
                    wanted | mask::READ_CONTROL | mask::WRITE_DAC,
                ) {
                    Ok(station) => {
                        // Both of the token's checks must pass: the normal
                        // one through the user's SID (WinSta0 grants the
                        // logon SID, deny-only in the token), the
                        // restricting one through G.
                        let before = SecurityDescriptor::of_handle(
                            station.as_handle(),
                            ObjectKind::Window,
                            info::DACL,
                        )
                        .and_then(|descriptor| descriptor.to_sddl(info::DACL));
                        let user_sid = self.user.clone();
                        for sid in [&user_sid, g] {
                            if let Err(error) = grant_object(
                                station.as_handle(),
                                ObjectKind::Window,
                                sid,
                                mask::WINSTA_ALL | mask::READ_CONTROL,
                            ) {
                                self.note(
                                    id,
                                    &format!(
                                        "{} not added to WinSta0: {}",
                                        sid_text(sid),
                                        code(&error)
                                    ),
                                );
                            }
                        }
                        let after = SecurityDescriptor::of_handle(
                            station.as_handle(),
                            ObjectKind::Window,
                            info::DACL,
                        )
                        .and_then(|descriptor| descriptor.to_sddl(info::DACL));
                        self.note(
                            id,
                            &format!(
                                "WinSta0 before: {} after: {}",
                                before.unwrap_or_else(|error| code(&error)),
                                after.unwrap_or_else(|error| code(&error))
                            ),
                        );
                        station
                    }
                    Err(error) => {
                        self.note(
                            id,
                            &format!("WinSta0 without WRITE_DAC ({}): G not added", code(&error)),
                        );
                        context(
                            WindowStation::open(OsStr::new("WinSta0"), wanted),
                            "OpenWindowStationW(WinSta0)",
                        )?
                    }
                }
            }
        };
        let entered = context(station.enter(), "SetProcessWindowStation")?;
        let made = Desktop::create(&entered, OsStr::new(&desktop_name), &desktop_security);
        context(entered.restore(), "SetProcessWindowStation back")?;
        let desktop = context(made, "CreateDesktopW")?;
        if low {
            // Chromium lowers its alternate desktop's label to the target's
            // level, which a Low process's start on it needs.
            let label = SecurityDescriptor::from_sddl("S:(ML;;NW;;;LW)")?;
            context(
                acl::set_handle(
                    desktop.as_handle(),
                    ObjectKind::Window,
                    &Update {
                        label: label.sacl()?,
                        ..Update::default()
                    },
                ),
                "the desktop's Low label",
            )?;
        }
        let desktop_path = station.desktop_path(&desktop)?;
        self.note(id, &format!("desktop {}", desktop_path.to_string_lossy()));

        // The handles: stdio, and under A the lock files; one unlisted.
        let (stdin_child, stdin_ours) = io::pipe()?;
        let (stdout_ours, stdout_child) = io::pipe()?;
        let (stderr_ours, stderr_child) = io::pipe()?;
        let (gate_lock, gate_file) = if mech == Mech::A {
            let gate_lock = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&gate_lock_path)?;
            context(
                gate_lock.try_lock().map_err(io::Error::from),
                "locking gate.lock",
            )?;
            let gate_file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&gate_file_path)?;
            (Some(gate_lock), Some(gate_file))
        } else {
            (None, None)
        };
        let unlisted = File::open(&unlisted_path)?;
        let job = context(Job::new(), "the job")?;
        context(
            job.set_limits(Limits {
                flags: limit::KILL_ON_JOB_CLOSE,
                active_processes: 0,
                job_memory: 0,
            }),
            "the job's limits",
        )?;
        let pipe_name = format!(
            r"\\.\pipe\fc-token-compat-{}-{index:02}",
            std::process::id()
        );
        let pipe = context(create_named_pipe(OsStr::new(&pipe_name)), "the named pipe")?;

        // The environment: main's allowlist, then the run's.
        let mut environment: Vec<(OsString, OsString)> = MAIN_ALLOWLIST
            .iter()
            .filter_map(|name| Some((OsString::from(name), std::env::var_os(name)?)))
            .collect();
        let path_text = |path: &Path| path.display().to_string();
        let value_of = |file: &File| file.as_raw_handle().addr().to_string();
        let mut put = |name: &str, value: String| {
            environment.push((OsString::from(name), OsString::from(value)));
        };
        put(ROLE, ROLE_PROBE.to_owned());
        put(env::RUN, id.to_owned());
        put(env::MECH, mech.name().to_owned());
        put(env::IL, plan.il.name().to_owned());
        put(
            env::RESTRICTING,
            restricting
                .iter()
                .map(sid_text)
                .collect::<Vec<_>>()
                .join(","),
        );
        put(env::USER, user.clone());
        put(env::G, g_text.clone());
        put(env::LOCK, path_text(&lock));
        put(env::DATA, path_text(&data));
        put(env::OUTSIDE, path_text(&outside));
        put(env::STATION, station.name()?.to_string_lossy().into_owned());
        put(env::DESKTOP, desktop.name()?.to_string_lossy().into_owned());
        if let (Some(gate_lock), Some(gate_file)) = (&gate_lock, &gate_file) {
            put(env::GATE_LOCK, value_of(gate_lock));
            put(
                env::GATE_LOCK_ID,
                file_id_text(file_id(gate_lock.as_handle())?),
            );
            put(env::GATE_FILE, value_of(gate_file));
        }
        put(env::UNLISTED, value_of(&unlisted));
        put(
            env::UNLISTED_ID,
            file_id_text(file_id(unlisted.as_handle())?),
        );
        put(env::HOP1_PID, std::process::id().to_string());
        put(env::TCP4, self.servers.tcp4.to_string());
        if let Some(port) = self.servers.tcp6 {
            put(env::TCP6, port.to_string());
        }
        put(env::UDP, self.servers.udp.to_string());
        if let Some(github) = self.github {
            put(env::GITHUB, github.to_string());
        }
        put(
            env::DNS,
            self.dns
                .iter()
                .map(IpAddr::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
        put(env::ADAPTERS, self.adapters.join(","));
        put(env::PIPE, pipe_name);
        if let Some(blob) = &self.dpapi {
            put(env::DPAPI, blob.clone());
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            put(env::APPDATA, appdata.to_string_lossy().into_owned());
        }
        put(env::GRANTED, granted.join(","));

        Ok(Prepared {
            primary,
            impersonation,
            data,
            gate_lock_path,
            gate_file_path,
            station,
            desktop,
            desktop_path,
            stdin_child,
            stdin_ours,
            stdout_child,
            stdout_ours,
            stderr_child,
            stderr_ours,
            gate_lock,
            gate_file,
            unlisted,
            job,
            _pipe: pipe,
            environment,
        })
    }

    /// Starts the run's probe and talks to it until it ends (or the
    /// watchdog does); its END line's fields.
    fn run_probe(&mut self, id: &str, mech: Mech, prepared: Prepared) -> serde_json::Value {
        let Prepared {
            primary,
            impersonation,
            data,
            gate_lock_path,
            gate_file_path,
            station,
            desktop,
            desktop_path,
            stdin_child,
            stdin_ours,
            stdout_child,
            stdout_ours,
            stderr_child,
            stderr_ours,
            gate_lock,
            gate_file,
            unlisted,
            job,
            _pipe,
            environment,
        } = prepared;
        let environment: Vec<(&OsStr, &OsStr)> = environment
            .iter()
            .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
            .collect();

        let started = Instant::now();
        let spawned = {
            let mut listed: Vec<BorrowedHandle<'_>> = vec![
                stdin_child.as_handle(),
                stdout_child.as_handle(),
                stderr_child.as_handle(),
            ];
            if let (Some(gate_lock), Some(gate_file)) = (&gate_lock, &gate_file) {
                listed.push(gate_lock.as_handle());
                listed.push(gate_file.as_handle());
            }
            match AttributeList::new(&listed, &[job.as_handle()], ChildProcesses::Restricted) {
                Err(error) => Err(wrap(&error, "the attribute list")),
                Ok(mut attributes) => {
                    // Inheritable but not listed: only the list keeps it in.
                    let marked = set_inheritable(unlisted.as_handle(), true);
                    let spawned = spawn_suspended(
                        &Spawn {
                            token: &primary,
                            program: &self.exe,
                            args: &[],
                            environment: &environment,
                            current_dir: &data,
                            desktop: &desktop_path,
                            stdin: Some(stdin_child.as_handle()),
                            stdout: Some(stdout_child.as_handle()),
                            stderr: Some(stderr_child.as_handle()),
                        },
                        &mut attributes,
                    );
                    let _ = set_inheritable(unlisted.as_handle(), false);
                    marked.and(context(spawned, "CreateProcessAsUserW"))
                }
            }
        };
        drop((stdin_child, stdout_child, stderr_child));
        let child = match spawned {
            Ok(child) => child,
            Err(error) => {
                self.emit(format!(
                    "RUN {id} CHECK P1 fail {} not created: {}",
                    started.elapsed().as_millis(),
                    one_line(&error.to_string())
                ));
                return json!({ "setup": null, "reached": false, "child_end": false, "exit": "none" });
            }
        };
        if let Some(impersonation) = &impersonation {
            let set = set_thread_token(Thread::Other(child.thread()), Some(impersonation));
            let text = match set {
                Ok(()) => "the initial token set on the main thread".to_owned(),
                Err(error) => format!("SetThreadToken failed: {}", code(&error)),
            };
            self.note(id, &text);
        }
        if let Err(error) = child.resume() {
            self.note(id, &format!("ResumeThread failed: {}", code(&error)));
        }

        // The probe's stdout, line by line, and its stderr, kept and
        // relayed to hop 0's log.
        let (lines, received) = mpsc::channel::<Option<String>>();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout_ours).lines() {
                match line {
                    Ok(line) => {
                        if lines.send(Some(line)).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = lines.send(None);
        });
        let errors = Arc::new(Mutex::new(Vec::<String>::new()));
        let kept = Arc::clone(&errors);
        let run_name = id.to_owned();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr_ours).lines().map_while(Result::ok) {
                eprintln!("probe {run_name}: {line}");
                kept.lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(line);
            }
        });

        let deadline = started + WATCHDOG;
        let nonce = random_u64();
        let mut stdin = Some(stdin_ours);
        let mut first_line: Option<Duration> = None;
        let mut out_seen = false;
        let mut child_end = false;
        let mut watchdog = false;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = match received.recv_timeout(left) {
                Ok(Some(line)) => line,
                Ok(None) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    watchdog = true;
                    let _ = child.terminate(WATCHDOG_EXIT);
                    break;
                }
            };
            first_line.get_or_insert_with(|| started.elapsed());
            if line == "HELLO" {
                continue;
            }
            if line == "END" {
                child_end = true;
                continue;
            }
            if let Some(tail) = line.strip_prefix("CHECK ") {
                self.emit(format!("RUN {id} CHECK {tail}"));
                continue;
            }
            if line == format!("H1OUT {nonce}") {
                out_seen = true;
                continue;
            }
            if let Some(tag) = line.strip_prefix("SYNC ") {
                let reply = match tag {
                    "H1" => Some(format!("ping {nonce}")),
                    "H1-seen" => {
                        let wanted = format!("H1ERR {nonce}");
                        let until = Instant::now() + Duration::from_secs(5);
                        let err_seen = loop {
                            let seen = errors
                                .lock()
                                .unwrap_or_else(|poison| poison.into_inner())
                                .contains(&wanted);
                            if seen || Instant::now() >= until {
                                break seen;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        };
                        Some(format!("seen out={out_seen} err={err_seen}"))
                    }
                    "H3-locked" | "H3-released" => Some(lock_state(&gate_file_path)),
                    "H5-locked" | "H5-after" => Some(lock_state(&gate_lock_path)),
                    "EOF" => {
                        // H1: the services' parent-death path on Windows.
                        stdin = None;
                        None
                    }
                    other => Some(format!("unknown {other}")),
                };
                if let (Some(reply), Some(pipe)) = (reply, stdin.as_mut()) {
                    let _ = writeln!(pipe, "{reply}").and_then(|()| pipe.flush());
                }
                continue;
            }
            self.note(id, &format!("unexpected line: {line}"));
        }
        drop(stdin);
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(5));
        if !child.wait(Some(left)).unwrap_or(false) {
            watchdog = true;
            let _ = child.terminate(WATCHDOG_EXIT);
            let _ = child.wait(Some(Duration::from_secs(10)));
        }
        let exit = child
            .exit_code()
            .ok()
            .flatten()
            .map_or_else(|| "none".to_owned(), status_text);
        let p1 = match first_line {
            Some(after) if after <= FIRST_LINE => {
                format!(
                    "pass {} first line after {} ms",
                    after.as_millis(),
                    after.as_millis()
                )
            }
            Some(after) => format!(
                "fail {} first line after {} ms, past 10 s",
                after.as_millis(),
                after.as_millis()
            ),
            None => format!(
                "fail {} no line; exit {exit}",
                started.elapsed().as_millis()
            ),
        };
        self.emit(format!("RUN {id} CHECK P1 {p1}"));
        if mech == Mech::B && impersonation.is_none() {
            self.note(id, "B without an initial token");
        }
        drop((job, desktop, station, gate_lock, gate_file, unlisted));
        json!({
            "setup": null,
            "exit": exit,
            "reached": first_line.is_some(),
            "child_end": child_end,
            "watchdog": watchdog,
        })
    }
}

/// What a run holds until its probe ends.
struct Prepared {
    primary: Token,
    impersonation: Option<Token>,
    data: PathBuf,
    gate_lock_path: PathBuf,
    gate_file_path: PathBuf,
    station: WindowStation,
    desktop: Desktop,
    desktop_path: OsString,
    stdin_child: io::PipeReader,
    stdin_ours: io::PipeWriter,
    stdout_child: io::PipeWriter,
    stdout_ours: io::PipeReader,
    stderr_child: io::PipeWriter,
    stderr_ours: io::PipeReader,
    gate_lock: Option<File>,
    gate_file: Option<File>,
    unlisted: File,
    job: Job,
    _pipe: OwnedHandle,
    environment: Vec<(OsString, OsString)>,
}

/// `sids` with each SID once, in order.
fn dedupe(sids: Vec<Sid>) -> Vec<Sid> {
    let mut seen: Vec<Sid> = Vec::with_capacity(sids.len());
    for sid in sids {
        if !seen.contains(&sid) {
            seen.push(sid);
        }
    }
    seen
}
