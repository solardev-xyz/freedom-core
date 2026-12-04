//! Hop 0: the CI process (§2a "The hops", "The record"). It logs the
//! runner's facts, starts hop 1 under a token that stands in for a standard
//! user's main, records every run's lines, and fails for §2a's list, and for
//! the amendment's chosen configurations no longer qualifying (WSB-4).
//!
//! The record, on stderr (the job log keeps it): the runner's facts, one
//! `token-compat {...}` line per run and check, then `token-compat verdict
//! {...}`. With `$GITHUB_STEP_SUMMARY` set, a Markdown table (checks by
//! runs) and the verdict are appended to the job summary.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;
use std::sync::mpsc;
use std::time::Duration;

use fc_sys::sandbox::acl::{self, Acl, Entry, Mode, SecurityDescriptor, info};
use fc_sys::sandbox::desktop;
use fc_sys::sandbox::process::{
    AttributeList, ChildProcesses, Spawn, spawn_suspended, volume_information,
};
use fc_sys::sandbox::sid::{EVERYONE, MEDIUM_INTEGRITY, SYSTEM, Sid, USERS};
use fc_sys::sandbox::token::{Duplicate, Token};
use fc_sys::windows::{Job, Limits, flags, limit};
use serde_json::{Value, json};

use crate::common::{ROLE, ROLE_HOP1, code, mask, one_line, sid_text, status_text};
use crate::plan::{RUNS, Store, find};

/// Hop 1's bound: every run's watchdog, and some.
const HOP1_BOUND: Duration = Duration::from_secs(25 * 60);

fn record(kind: &str, value: &Value) {
    eprintln!("token-compat {kind}{value}");
}

pub fn main() {
    let facts = runner_facts();
    record("runner ", &facts);
    let (lines, exit) = match start_hop1() {
        Ok(found) => found,
        Err(error) => {
            eprintln!("token-compat: hop 1 couldn't start: {error}");
            (Vec::new(), "not started".to_owned())
        }
    };
    let mut store = Store::default();
    let mut hop1_facts = Vec::new();
    let mut fatal = None;
    let mut done = false;
    for line in &lines {
        if store.feed(line) {
            continue;
        }
        if let Some(fact) = line.strip_prefix("FACT ") {
            hop1_facts.push(fact.to_owned());
        } else if let Some(text) = line.strip_prefix("FATAL ") {
            fatal = Some(text.to_owned());
        } else if line == "DONE" {
            done = true;
        }
    }

    let rows = store.rows();
    for run in &store.runs {
        if let Some(begin) = &run.begin {
            record("", &json!({ "run": run.id, "begin": begin }));
        }
        for note in &run.notes {
            record("", &json!({ "run": run.id, "note": note }));
        }
        for row in &rows {
            let outcome = store.outcome_of(run, row);
            record(
                "",
                &json!({
                    "run": run.id,
                    "check": row,
                    "result": outcome.result,
                    "control": outcome.control,
                    "ms": outcome.ms,
                    "detail": outcome.detail,
                }),
            );
        }
        if let Some(end) = &run.end {
            record("", &json!({ "run": run.id, "end": end }));
        }
    }

    let planned: Vec<&str> = RUNS.iter().map(|plan| plan.id).collect();
    let mut failures = store.ci_failures(&planned);
    // WSB-4: the chosen configurations must still qualify, and B's H5 pass.
    failures.extend(store.chosen_failures());
    if let Some(fatal) = &fatal {
        failures.insert(0, format!("hop 1 stopped: {fatal}"));
    }
    if !done {
        failures.insert(0, format!("hop 1 didn't finish (exit {exit})"));
    }
    let mut verdict = store.verdict();
    verdict["ci"] = json!(failures);
    record("verdict ", &verdict);
    write_summary(&store, &facts, &hop1_facts, &verdict, &failures);

    if failures.is_empty() {
        eprintln!(
            "token_compat: {} runs recorded; the controls behaved",
            store.runs.len()
        );
    } else {
        for failure in &failures {
            eprintln!("token_compat: FAILED: {failure}");
        }
        std::process::exit(1);
    }
}

/// The runner's facts (§2a: OS build, elevation, IL, session, window
/// station, the temp volume's file system).
fn runner_facts() -> Value {
    let text = |result: io::Result<String>| {
        result.unwrap_or_else(|error| format!("error {}", code(&error)))
    };
    let version =
        windows_registry::LOCAL_MACHINE.open(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let os = match &version {
        Ok(key) => {
            let string = |name: &str| key.get_string(name).unwrap_or_default();
            json!({
                "product": string("ProductName"),
                "edition": string("EditionID"),
                "display_version": string("DisplayVersion"),
                "build": string("CurrentBuild"),
                "ubr": key.get_u32("UBR").ok(),
            })
        }
        Err(error) => json!(format!("error {:#x}", error.code().0)),
    };
    let token = Token::process();
    let token_facts = match &token {
        Ok(token) => json!({
            "user": token.user().map(|sid| sid_text(&sid)).ok(),
            "elevation": token.elevation().map(|elevation| format!("{elevation:?}")).ok(),
            "integrity": token.integrity_level().map(|sid| sid_text(&sid)).ok(),
            "session": token.session_id().ok(),
            "groups": token.groups().map(|groups| groups
                .iter()
                .map(|group| format!("{}:{:#x}", sid_text(&group.sid), group.attributes))
                .collect::<Vec<_>>()).ok(),
            "privileges": token.privileges().map(|list| list.len()).ok(),
        }),
        Err(error) => json!(format!("error {}", code(error))),
    };
    let temp = std::env::temp_dir();
    let volume = OpenOptions::new()
        .read(true)
        .custom_flags(flags::BACKUP_SEMANTICS)
        .open(&temp)
        .and_then(|dir| volume_information(dir.as_handle()))
        .map(|volume| {
            format!(
                "{} persistent_acls={}",
                volume.file_system.to_string_lossy(),
                volume.persistent_acls()
            )
        });
    json!({
        "os": os,
        "token": token_facts,
        "window_station": text(desktop::process_window_station_name().map(|name| name.to_string_lossy().into_owned())),
        "desktop": text(desktop::thread_desktop_name().map(|name| name.to_string_lossy().into_owned())),
        "temp": temp.display().to_string(),
        "temp_volume": text(volume),
    })
}

/// Hop 1's token: hop 0's, restricted with no restricting SIDs, every group
/// deny-only but Everyone, Users and the logon SID, Medium, bypass traverse
/// alone, the user as default owner, a standard user's default DACL (the
/// user and SYSTEM all, the logon SID read and execute), and an object the
/// user may open at Medium.
fn hop1_token() -> io::Result<Token> {
    let process = Token::process()?;
    let user = process.user()?;
    let logon = process.logon_sid()?;
    let mut enabled: Vec<&Sid> = vec![&EVERYONE, &USERS];
    if let Some(logon) = &logon {
        enabled.push(logon);
    }
    let restricted = process.restrict(&enabled, &[])?;
    // A copy this process makes, so its handle has every right, labels
    // included.
    let token = restricted.duplicate(Duplicate::Primary, mask::MAXIMUM_ALLOWED)?;
    token.set_integrity_level(&MEDIUM_INTEGRITY)?;
    token.set_owner(&user)?;
    let entry = |sid, access| Entry {
        sid,
        access,
        mode: Mode::Grant,
        inheritance: 0,
    };
    let mut entries = vec![
        entry(&user, mask::GENERIC_ALL),
        entry(&SYSTEM, mask::GENERIC_ALL),
    ];
    if let Some(logon) = &logon {
        entries.push(entry(logon, mask::GENERIC_READ | mask::GENERIC_EXECUTE));
    }
    token.set_default_dacl(Acl::merged(None, &entries)?.as_acl())?;
    let user_text = sid_text(&user);
    let object = SecurityDescriptor::from_sddl(&format!(
        "D:(A;;GA;;;SY)(A;;GA;;;{user_text})S:(ML;;NW;;;ME)"
    ))?;
    if let Err(error) = acl::set_kernel_object(token.as_handle(), &object, info::DACL | info::LABEL)
    {
        eprintln!(
            "token-compat: hop 1's token object kept its label ({}); DACL only",
            code(&error)
        );
        acl::set_kernel_object(token.as_handle(), &object, info::DACL)?;
    }
    Ok(token)
}

/// Starts hop 1 on this process's desktop, in a job that ends it with this
/// process, and reads its lines until it exits: the lines, and its exit.
fn start_hop1() -> io::Result<(Vec<String>, String)> {
    let token = hop1_token()?;
    let (stdout_ours, stdout_child) = io::pipe()?;
    let (stderr_ours, stderr_child) = io::pipe()?;
    let job = Job::new()?;
    job.set_limits(Limits {
        flags: limit::KILL_ON_JOB_CLOSE,
        active_processes: 0,
        job_memory: 0,
    })?;
    let mut environment: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(name, _)| !name.eq_ignore_ascii_case(ROLE))
        .collect();
    environment.push((ROLE.into(), ROLE_HOP1.into()));
    let environment: Vec<(&std::ffi::OsStr, &std::ffi::OsStr)> = environment
        .iter()
        .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
        .collect();
    let mut desk = desktop::process_window_station_name()?;
    desk.push("\\");
    desk.push(desktop::thread_desktop_name()?);
    let program = std::env::current_exe()?;
    let current_dir = std::env::temp_dir();
    let child = {
        let mut attributes = AttributeList::new(
            &[stdout_child.as_handle(), stderr_child.as_handle()],
            &[job.as_handle()],
            ChildProcesses::Allowed,
        )?;
        spawn_suspended(
            &Spawn {
                token: &token,
                program: &program,
                args: &[],
                environment: &environment,
                current_dir: &current_dir,
                desktop: &desk,
                stdin: None,
                stdout: Some(stdout_child.as_handle()),
                stderr: Some(stderr_child.as_handle()),
            },
            &mut attributes,
        )?
    };
    drop((stdout_child, stderr_child));
    child.resume()?;

    let (send, receive) = mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout_ours).lines().map_while(Result::ok) {
            eprintln!("hop1> {line}");
            if send.send(line).is_err() {
                break;
            }
        }
    });
    let relay = std::thread::spawn(move || {
        for line in BufReader::new(stderr_ours).lines().map_while(Result::ok) {
            eprintln!("hop1: {line}");
        }
    });
    if !child.wait(Some(HOP1_BOUND))? {
        eprintln!("token-compat: hop 1 still running after {HOP1_BOUND:?}: ended");
        let _ = child.terminate(1);
        let _ = child.wait(Some(Duration::from_secs(30)));
    }
    let exit = child
        .exit_code()?
        .map_or_else(|| "none".to_owned(), status_text);
    drop(job);
    let _ = reader.join();
    let _ = relay.join();
    Ok((receive.try_iter().collect(), exit))
}

/// A table cell: the result, short.
fn cell(result: &str) -> String {
    match result {
        "fail" => "**fail**".to_owned(),
        "inconclusive" => "inconcl.".to_owned(),
        "n/a" => "·".to_owned(),
        other => other.replace('|', "/"),
    }
}

fn write_summary(
    store: &Store,
    facts: &Value,
    hop1: &[String],
    verdict: &Value,
    failures: &[String],
) {
    let mut text = String::new();
    text.push_str("## Restricted token compatibility (design 0010 D4, WSB-1c)\n\n");
    text.push_str(&format!("Runner: `{}`\n\n", one_line(&facts.to_string())));
    for fact in hop1.iter().filter(|fact| {
        fact.starts_with("hop1.integrity")
            || fact.starts_with("hop1.desktop")
            || fact.starts_with("hop1.elevation")
    }) {
        text.push_str(&format!("- `{}`\n", one_line(fact)));
    }
    text.push('\n');
    let mut header = String::from("| check |");
    let mut rule = String::from("|---|");
    for run in &store.runs {
        header.push_str(&format!(" {} |", run.id));
        rule.push_str("---|");
    }
    text.push_str(&header);
    text.push('\n');
    text.push_str(&rule);
    text.push('\n');
    for id in store.rows() {
        let what = find(&id).map_or("", |check| check.what);
        let mut row = format!("| {id} {} |", what.replace('|', "/"));
        for run in &store.runs {
            row.push_str(&format!(" {} |", cell(&store.outcome_of(run, &id).result)));
        }
        text.push_str(&row);
        text.push('\n');
    }
    text.push_str("\nRuns: ");
    let configs: Vec<String> = store
        .runs
        .iter()
        .map(|run| {
            let begin = run.begin.clone().unwrap_or(Value::Null);
            format!(
                "{} = {} {} {} ({})",
                run.id,
                begin["set"].as_str().unwrap_or("?"),
                begin["il"].as_str().unwrap_or("?"),
                begin["mech"].as_str().unwrap_or("?"),
                begin["desk"].as_str().unwrap_or("?"),
            )
        })
        .collect();
    text.push_str(&configs.join("; "));
    text.push_str("\n\n**Verdict**\n\n");
    text.push_str(&format!(
        "- mechanism: {} (B-S1's H5: {})\n",
        verdict["mechanism"].as_str().unwrap_or("?"),
        verdict["h5"].as_str().unwrap_or("not run")
    ));
    for kind in crate::plan::KINDS {
        let entry = &verdict["kinds"][kind];
        let mut short: Vec<String> = Vec::new();
        if let Some(runs) = entry["runs"].as_object() {
            for (run, result) in runs {
                if result["result"] != "pass" {
                    short.push(format!(
                        "{run} {} ({})",
                        result["result"].as_str().unwrap_or("?"),
                        result["checks"]
                            .as_array()
                            .map(|checks| checks
                                .iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", "))
                            .unwrap_or_default()
                    ));
                }
            }
        }
        text.push_str(&format!(
            "- {kind}: {}; not qualifying: {}\n",
            entry["configuration"]
                .as_str()
                .unwrap_or("no configuration qualifies"),
            if short.is_empty() {
                "none".to_owned()
            } else {
                short.join("; ")
            }
        ));
    }
    text.push_str("\n**CI**: ");
    if failures.is_empty() {
        text.push_str("the controls behaved; every run complete.\n");
    } else {
        text.push_str("failed\n\n");
        for failure in failures {
            text.push_str(&format!("- {}\n", failure.replace('|', "/")));
        }
    }
    // The same text in the job log, which outlives the summary page.
    for line in text.lines() {
        eprintln!("token-compat summary | {line}");
    }
    let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") else {
        return;
    };
    let appended = OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()));
    if let Err(error) = appended {
        eprintln!("token-compat: the job summary wasn't written: {error}");
    }
}
