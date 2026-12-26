//! The relaunched child's side (the module's "The call"): its read-back at
//! [`super::relaunch`], and its confinement point's six steps.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use fc_sys::sandbox::desktop::{process_window_station_name, thread_desktop_name};
use fc_sys::sandbox::sid::{EVERYONE, LOW_INTEGRITY, MEDIUM_INTEGRITY, SYSTEM, Sid, USERS};
use fc_sys::sandbox::token::{
    self, CHANGE_NOTIFY_PRIVILEGE, ImpersonationLevel, Token, access, ace, group,
};
use serde_json::json;

use super::broker::{restricting_sids, station_sid};
use super::shape::{self, Facts, Known, Want};
use super::{Marker, RelaunchOptions, SidSet, WALK_BUDGET, handles, walk_status};
use crate::confine::acl::{self, Grant, GrantSid, WalkOptions, Walked};
use crate::confine::{Invalid, Options, Policy, Report, job};
use crate::exit::Exit;
use crate::log;

// The pure checks' constants are Windows' own.
const _: () = assert!(shape::ENABLED == group::ENABLED);
const _: () = assert!(shape::DENY_ONLY == group::USE_FOR_DENY_ONLY);
const _: () = assert!(shape::CHANGE_NOTIFY == CHANGE_NOTIFY_PRIVILEGE);
const _: () = assert!(shape::ALLOWED == ace::ALLOWED);

/// A relaunched process, as its read-back found it.
#[derive(Debug)]
pub(crate) struct Relaunched {
    /// Each read-write grant as main passed it, with its G.
    grants: Vec<(PathBuf, GrantSid)>,
    /// The G its own objects name: the first grant's, or its random one.
    own: GrantSid,
    /// Its token's restricting SIDs, as asked for.
    restricting: Vec<Sid>,
    /// `station\desktop`, as its broker made them.
    desktop: OsString,
    /// When its `main` called the relaunch: the walk's budget runs from
    /// here.
    started: Instant,
    /// Whether its confinement point has run, which it does once.
    confined: AtomicBool,
}

/// The child's side of [`super::relaunch`]: returns once its token and
/// desktop read back as asked (the module's "The call"); otherwise logs why
/// and exits 77. `marker` is [`super::MARKER`]'s value.
pub(super) fn start(
    marker: &OsStr,
    namespace: &str,
    read_write: &[&Path],
    set: SidSet,
    options: &RelaunchOptions,
    started: Instant,
) -> Relaunched {
    if let Some(status) = options.loader_status {
        // The D2 seam: as the loader ends a process before `main`.
        std::process::exit(i32::from_ne_bytes(status.to_ne_bytes()));
    }
    match read_back(marker, namespace, read_write, set, started) {
        Ok(relaunched) => relaunched,
        Err(why) => refuse(&why),
    }
}

/// Logs `why` and exits 77 (`confinement`), as Linux's descriptor check
/// refuses a process.
fn refuse(why: &str) -> ! {
    log::error(
        "the relaunched process refuses its own start",
        json!({ "reason": why }),
    );
    std::process::exit(i32::from(Exit::Confinement.code()));
}

/// `step` and `error`'s Win32 code (or its kind, without one): never a path.
fn because(step: &str, error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("{step}: Win32 error {code}"),
        None => format!("{step}: {}", error.kind()),
    }
}

/// The marker, the token and the desktop, read back.
fn read_back(
    marker: &OsStr,
    namespace: &str,
    read_write: &[&Path],
    set: SidSet,
    started: Instant,
) -> Result<Relaunched, String> {
    let marker = marker
        .to_str()
        .and_then(Marker::parse)
        .ok_or("the relaunch marker doesn't parse")?;
    let token =
        Token::open_process(access::QUERY).map_err(|error| because("opening its token", &error))?;
    let primary = facts(&token)?;
    if !primary.restricted {
        return Err("a relaunch marker on an unrestricted token".to_owned());
    }
    if marker.set != set {
        return Err(format!(
            "the marker names {}, and the service asks for {}",
            marker.set.name(),
            set.name()
        ));
    }
    let grants: Vec<(PathBuf, GrantSid)> = read_write
        .iter()
        .map(|path| (path.to_path_buf(), GrantSid::of_path(namespace, path)))
        .collect();
    let own = grants.first().map_or(marker.own, |(_, g)| *g);
    if own != marker.own {
        return Err("the marker's G isn't its first grant's".to_owned());
    }
    let station = station_sid().map_err(|error| because("W", &error))?;
    let sids: Vec<GrantSid> = grants.iter().map(|(_, g)| *g).collect();
    let restricting = restricting_sids(&sids, own, set, &station);
    // Its primary token: T4's shape for the set, at Medium until it lowers
    // itself.
    shape::primary(
        &primary,
        &want(&restricting, &MEDIUM_INTEGRITY, own),
        &known(),
    )?;
    // B's initial token, on its main thread: impersonation, and the source's
    // same access.
    let thread = Token::thread(access::QUERY)
        .map_err(|error| because("OpenThreadToken", &error))?
        .ok_or("its main thread impersonates no initial token")?;
    let level = thread
        .impersonation_level()
        .map_err(|error| because("its initial token's level", &error))?;
    if level != ImpersonationLevel::Impersonation {
        return Err(format!(
            "its initial token is at {level:?}, not impersonation"
        ));
    }
    shape::initial(
        &facts(&thread)?,
        &primary,
        &marker.not_enabled,
        &[own.sid().bytes(), station.bytes()],
        &MEDIUM_INTEGRITY.bytes(),
        &own.sid().bytes(),
        &known(),
    )?;
    let desktop = desktop_path().map_err(|error| because("its desktop's name", &error))?;
    if desktop.to_str() != Some(marker.desktop.as_str()) {
        return Err("its desktop isn't the one its broker made".to_owned());
    }
    Ok(Relaunched {
        grants,
        own,
        restricting,
        desktop,
        started,
        confined: AtomicBool::new(false),
    })
}

/// `station\desktop`, this process's window station and its thread's
/// desktop by name.
fn desktop_path() -> io::Result<OsString> {
    let mut path = process_window_station_name()?;
    path.push("\\");
    path.push(thread_desktop_name()?);
    Ok(path)
}

/// What `token` reads back as, for [`shape`]'s checks.
fn facts(token: &Token) -> Result<Facts, String> {
    Ok(Facts {
        user: token.user().map_err(read("its user"))?.bytes(),
        groups: token
            .groups()
            .map_err(read("its groups"))?
            .into_iter()
            .filter(|group| !group.integrity())
            .map(|group| (group.sid.bytes(), group.attributes))
            .collect(),
        restricted: token.is_restricted().map_err(read("IsTokenRestricted"))?,
        restricting: token
            .restricted_sids()
            .map_err(read("its restricting SIDs"))?
            .into_iter()
            .map(|group| group.sid.bytes())
            .collect(),
        privileges: token
            .privileges()
            .map_err(read("its privileges"))?
            .into_iter()
            .map(|privilege| (privilege.luid, privilege.attributes))
            .collect(),
        level: token
            .integrity_level()
            .map_err(read("its integrity level"))?
            .bytes(),
        default_dacl: token
            .default_dacl()
            .map_err(read("its default DACL"))?
            .map(|entries| {
                entries
                    .into_iter()
                    .map(|entry| (entry.kind, entry.mask, entry.sid.map(|sid| sid.bytes())))
                    .collect()
            }),
    })
}

/// The well-known SIDs the checks name.
fn known() -> Known {
    Known {
        everyone: EVERYONE.bytes(),
        users: USERS.bytes(),
        system: SYSTEM.bytes(),
    }
}

/// T4's shape for `restricting` at `level`, with `own` its process's G.
fn want(restricting: &[Sid], level: &Sid, own: GrantSid) -> Want {
    Want {
        restricting: restricting.iter().map(Sid::bytes).collect(),
        level: level.bytes(),
        own: own.sid().bytes(),
    }
}

/// An error reading `what` of a token, as a reason.
fn read(what: &'static str) -> impl FnOnce(io::Error) -> String {
    move |error| because(what, &error)
}

/// The confinement point of a relaunched process (the module's six steps).
pub(super) fn confine(
    relaunched: &Relaunched,
    policy: &Policy,
    options: &Options,
) -> Result<Report, Invalid> {
    if relaunched.confined.swap(true, Ordering::SeqCst) {
        return Err(Invalid::Rules(
            "a relaunched process confines itself once".to_owned(),
        ));
    }
    // 1. The walk, under the initial token, within its budget from the
    //    process's start (T14). Unfinished, the process exits before it
    //    touches stdio, and its broker serves this start on step 1.
    let grants: Vec<Grant<'_>> = relaunched
        .grants
        .iter()
        .map(|(path, sid)| Grant {
            path: path.as_path(),
            sid: *sid,
        })
        .collect();
    let budget = options.walk_budget.unwrap_or(WALK_BUDGET);
    let walked = acl::walk_with(
        &grants,
        &WalkOptions {
            deadline: relaunched.started.checked_add(budget),
            // The service's own data directory, its first grant, keeps
            // where each marked grant's verification got to.
            cursor: true,
            ..WalkOptions::default()
        },
    );
    // Ready: the restricted token can serve this start. What its
    // verification left for later (a turn's rest, a place out of reach, a
    // held directory) goes in the report, `finished` false.
    if !walked.ready {
        unfinished(&walked);
    }
    // 2. Reverted to its restricted token for good, read back.
    token::revert_to_self().map_err(|error| Invalid::Rules(because("RevertToSelf", &error)))?;
    match Token::thread(access::QUERY) {
        Ok(None) => {}
        Ok(Some(_)) => {
            return Err(Invalid::Rules(
                "its main thread still impersonates after RevertToSelf".to_owned(),
            ));
        }
        Err(error) => {
            return Err(Invalid::Rules(because(
                "OpenThreadToken after RevertToSelf",
                &error,
            )));
        }
    }
    // 3. Its handle table (R5).
    handles::check(&policy.descriptors)?;
    // 4. Low, read back.
    lower(relaunched)?;
    // 5. Step 1, and 6. the report (T11).
    let (job, mitigations) = crate::confine::windows::step1(policy, options)?;
    Ok(job::restricted(
        policy.network,
        policy.memory_cap,
        &job,
        &mitigations,
        walked,
    ))
}

/// A walk that stopped unfinished: logged, with its summary (no path in
/// it), and the process exits with its status ([`super::WALK_TAG`]), which
/// its broker reads.
fn unfinished(walked: &Walked) -> ! {
    log::warn(
        "the ACL walk stopped before every grant was marked: the broker serves this start on step 1, and the next start walks again",
        json!({ "walk": walked }),
    );
    std::process::exit(i32::from_ne_bytes(walk_status(walked).to_ne_bytes()));
}

/// Lowers the process to Low (T5), and reads its token back in full, and its
/// desktop. The read-back opens the token through the process's
/// pseudo-handle, whose rights don't depend on the process object's label,
/// which stays Medium (the amendment's P2): `OpenProcessToken` needs only
/// `PROCESS_QUERY_LIMITED_INFORMATION` of it, the right a Low process keeps
/// on its own process object.
fn lower(relaunched: &Relaunched) -> Result<(), Invalid> {
    let token = Token::open_process(access::QUERY | access::ADJUST_DEFAULT)
        .map_err(|error| Invalid::Rules(because("opening its token to lower it", &error)))?;
    token
        .set_integrity_level(&LOW_INTEGRITY)
        .map_err(|error| Invalid::Rules(because("SetTokenInformation (Low)", &error)))?;
    drop(token);
    let token = Token::open_process(access::QUERY)
        .map_err(|error| Invalid::Rules(because("opening its token again", &error)))?;
    shape::primary(
        &facts(&token).map_err(Invalid::Rules)?,
        &want(&relaunched.restricting, &LOW_INTEGRITY, relaunched.own),
        &known(),
    )
    .map_err(Invalid::Rules)?;
    let desktop =
        desktop_path().map_err(|error| Invalid::Rules(because("its desktop's name", &error)))?;
    if desktop != relaunched.desktop {
        return Err(Invalid::Rules(
            "its desktop isn't the one its broker made".to_owned(),
        ));
    }
    Ok(())
}
