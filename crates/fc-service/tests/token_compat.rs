//! The restricted token's compatibility test (design 0010, D4; the plan's
//! WSB-1c, `win-sandbox-plan.md` §2a "WSB-1 in detail"): for each candidate
//! token configuration, whether a service started under it still does what
//! the services need (start-up, its own files, pipes, loopback and outbound
//! network, DNS, NAT64 discovery), and whether the token keeps it away from
//! the user's other files and processes.
//!
//! It records; it confines nothing. Three hops, each this binary:
//!
//! - **Hop 0** is the CI process: the runner's own token, an elevated
//!   administrator (logged). It starts hop 1, records every line, writes the
//!   job summary, and fails for §2a's list: a run whose lines are
//!   incomplete, C+ failing a local check, C− reading the canary or System32,
//!   or K1 or K2 reachable under a candidate. Since the relaunch (WSB-4) it
//!   fails too when a chosen configuration stops qualifying for its process
//!   kinds (S0-L for colibrid and `serve`, S1-L for ipfsd and radicled) or
//!   B-S1's H5 fails. Any other capability failure is the result, not a
//!   failure.
//! - **Hop 1** stands in for a service started by a standard user's main: a
//!   restricted copy of hop 0's token with no restricting SIDs, every group
//!   deny-only but Everyone, Users and the logon SID, Medium, no privilege
//!   but bypass traverse. It copies this binary into a directory only the
//!   user, SYSTEM and Administrators read (a per-user install's ACL), and
//!   starts each run's probe from that copy: under the run's token, on a
//!   desktop of its own, with only the listed handles, in a job.
//! - **The probe** runs the checks and prints one `CHECK` line each.
//!
//! [`plan`] holds the runs, the checks and what their lines decide;
//! [`hop0`], [`hop1`] and [`probe`] the three roles; [`common`] what they
//! share. It compiles to an empty `main` off Windows.

#[cfg(not(windows))]
#[allow(clippy::print_stderr)]
fn main() {
    eprintln!("token_compat: Windows only; nothing to test on this platform");
}

#[cfg(windows)]
fn main() {
    match std::env::var(common::ROLE).as_deref() {
        Ok(common::ROLE_HOP1) => hop1::main(),
        Ok(common::ROLE_PROBE) => probe::main(),
        _ => hop0::main(),
    }
}

#[cfg(windows)]
#[path = "token_compat/common.rs"]
mod common;

#[cfg(windows)]
#[path = "token_compat/plan.rs"]
mod plan;

#[cfg(windows)]
#[path = "token_compat/hop0.rs"]
mod hop0;

#[cfg(windows)]
#[path = "token_compat/hop1.rs"]
mod hop1;

#[cfg(windows)]
#[path = "token_compat/probe.rs"]
mod probe;
