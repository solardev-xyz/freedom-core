//! Windows's report, step 1 (design 0010, "Windows", D4): each status from
//! what the job object and the mitigation policies read back
//! ([`super::windows`] applies them). Derived and tested on every OS, as the
//! Seatbelt profile is generated on every OS.
//!
//! - **`exec`:** with the job in place, `partial`, with the gap
//!   [`PARENT_PROCESS`]. The job refuses every process the service creates
//!   as its own child. But a process created with another process as its
//!   parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`) takes that process's
//!   job, not the service's, and the service runs with the user's own
//!   token, so it can open any of the user's processes to name one, main
//!   included. A restricted token (a later step) closes that.
//! - **`files` and `ipc`:** `unavailable`: they need a restricted token or
//!   AppContainer, a later step.
//! - **`network`:** in `socks5` mode `unavailable`: nothing here names a
//!   port. The service's own gate enforces the policy (0007).
//! - **The mitigations** are reported by name, each `set` only when it read
//!   back with every flag asked for.
//! - **`memory_cap`:** the job's memory limit as read back, where the policy
//!   asks for one; null, with the job's reason, where something outside
//!   refused the job (design 0010, "The memory cap").
//!
//! Under the restricted token's relaunch (design 0010's 2026-12-03
//! amendment, T11), [`restricted`] makes the relaunched process's report
//! from step 1's, and [`fallen_back`] a broker's that serves itself (T12).

use std::collections::BTreeMap;

use super::acl::Walked;
use super::{Mitigation, Network, Report, Status};

/// The gap `exec` leaves with the job in place: a process created with
/// another of the user's processes as its parent.
pub const PARENT_PROCESS: &str = "parent_process";

/// Why `files` and `ipc` are `unavailable` on Windows.
pub const LATER_STEP: &str =
    "needs a restricted token or AppContainer, a later step (design 0010, D4)";

/// Why `network` is `unavailable` on Windows in `socks5` mode.
pub const NO_NETWORK_RULE: &str = "no per-process network rule on Windows without AppContainer; the service's gate enforces the policy";

/// The mechanism a relaunched process reports, its job in place (design
/// 0010's 2026-12-03 amendment, T11); `restricted-token` where something
/// outside refused its job.
pub const RESTRICTED_TOKEN: &str = "restricted-token+job";

/// `files`' gap under the restricted token (T11): whatever grants Users (and
/// Everyone, under S1) stays readable, as does a volume without ACLs.
pub const ACL_GRANTS: &str = "acl_grants";

/// `files`' other gap under the restricted token (T11): attributes and times
/// inside the read-write grants, which G's entry allows
/// (`FILE_WRITE_ATTRIBUTES`, for libgit2's read-only objects: R9, D5).
pub const ATTRIBUTES: &str = "attributes";

/// Why `ipc` stays `unavailable` under the restricted token (T11).
pub const IPC_THROUGH_ACLS: &str = "the restricted token limits local IPC only through each object's ACL: system pipes and RPC that grant Users or Everyone stay reachable, so nothing is claimed (design 0010, D4)";

/// How the job went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobOutcome {
    /// Assigned to the process, and read back: the process is in it, and
    /// its immediate job allows one active process and no breakaway, and
    /// commits at most `job_memory` bytes where the policy has a memory cap.
    Limited { job_memory: Option<u64> },
    /// Something outside refused it: creating the job, or nesting it in the
    /// process's own (an outer job with UI restrictions). Why.
    Blocked(String),
}

/// How one mitigation went: read back with every flag asked for, or
/// missing, with why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MitigationOutcome {
    Set,
    Missing(String),
}

/// The report for `network` and the policy's `memory_cap`, from the job's
/// and each mitigation's outcome.
pub fn report(
    network: Network,
    memory_cap: Option<u64>,
    job: &JobOutcome,
    mitigations: &[(&'static str, MitigationOutcome)],
) -> Report {
    let mut gaps = Vec::new();
    let mut reasons = BTreeMap::new();
    let exec = match job {
        JobOutcome::Limited { .. } => {
            gaps.push(PARENT_PROCESS);
            Status::Partial
        }
        JobOutcome::Blocked(why) => {
            reasons.insert("exec", why.clone());
            Status::Blocked
        }
    };
    let memory_cap = memory_cap.map(|_| match job {
        JobOutcome::Limited { job_memory } => *job_memory,
        JobOutcome::Blocked(why) => {
            reasons.insert("memory_cap", why.clone());
            None
        }
    });
    for property in ["files", "ipc"] {
        reasons.insert(property, LATER_STEP.to_owned());
    }
    let network = match network {
        Network::Direct => Status::None,
        Network::Socks5 { .. } | Network::Offline => {
            reasons.insert("network", NO_NETWORK_RULE.to_owned());
            Status::Unavailable
        }
    };
    let mut applied = BTreeMap::new();
    for (name, outcome) in mitigations {
        let status = match outcome {
            MitigationOutcome::Set => Mitigation::Set,
            MitigationOutcome::Missing(why) => {
                reasons.insert(*name, why.clone());
                Mitigation::Missing
            }
        };
        applied.insert(*name, status);
    }
    Report {
        mechanism: match job {
            JobOutcome::Limited { .. } => "job",
            JobOutcome::Blocked(_) => "none",
        }
        .into(),
        files: Status::Unavailable,
        exec,
        ipc: Status::Unavailable,
        network,
        gaps,
        reasons,
        resolution: None,
        mitigations: applied,
        memory_cap,
        walk: None,
    }
}

/// The report of a process relaunched under the restricted token (T11):
/// step 1's, with `files` `partial` (its gaps [`ACL_GRANTS`] and
/// [`ATTRIBUTES`]), `ipc`'s reason [`IPC_THROUGH_ACLS`], the mechanism
/// [`RESTRICTED_TOKEN`], and the walk's summary, for main's log. Its
/// caller derived it: the token read back restricted and Low, G's entry on
/// every grant (the walk finished), and the desktop its broker made.
pub fn restricted(
    network: Network,
    memory_cap: Option<u64>,
    job: &JobOutcome,
    mitigations: &[(&'static str, MitigationOutcome)],
    walked: Walked,
) -> Report {
    let mut report = report(network, memory_cap, job, mitigations);
    report.mechanism = match job {
        JobOutcome::Limited { .. } => RESTRICTED_TOKEN,
        JobOutcome::Blocked(_) => "restricted-token",
    }
    .into();
    report.files = Status::Partial;
    report.reasons.remove("files");
    report.reasons.insert("ipc", IPC_THROUGH_ACLS.to_owned());
    let mut gaps = vec![ACL_GRANTS, ATTRIBUTES];
    gaps.append(&mut report.gaps);
    report.gaps = gaps;
    report.walk = Some(walked);
    report
}

/// Step 1's `report` for a broker that serves itself (T12): `files` as
/// `status` says (`blocked`, or `unavailable` where the OS lacks an
/// attribute), with `reason`.
pub fn fallen_back(mut report: Report, status: Status, reason: &str) -> Report {
    report.files = status;
    report.reasons.insert("files", reason.to_owned());
    report
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn all_set() -> Vec<(&'static str, MitigationOutcome)> {
        ["dynamic_code", "image_load", "extension_points"]
            .into_iter()
            .map(|name| (name, MitigationOutcome::Set))
            .collect()
    }

    /// The job in place, without a memory limit: `freedom-cored`'s.
    const LIMITED: JobOutcome = JobOutcome::Limited { job_memory: None };

    #[test]
    fn the_job_in_place_is_named_with_its_gap_and_every_mitigation() {
        let report = report(Network::Direct, None, &LIMITED, &all_set());
        assert_eq!(
            report.to_json(),
            json!({
                "mechanism": "job",
                "files": "unavailable",
                "exec": "partial",
                "ipc": "unavailable",
                "network": "none",
                "gaps": ["parent_process"],
                "reasons": { "files": LATER_STEP, "ipc": LATER_STEP },
                "mitigations": {
                    "dynamic_code": "set",
                    "extension_points": "set",
                    "image_load": "set",
                },
            })
        );
    }

    /// The memory cap as the job's limit read back (design 0010, "The
    /// memory cap"); null with the job's reason where something outside
    /// refused the job.
    #[test]
    fn the_memory_cap_is_the_job_s_limit_read_back() {
        let cap = crate::confine::MEMORY_CAP;
        let limited = JobOutcome::Limited {
            job_memory: Some(cap),
        };
        let json = report(Network::Direct, Some(cap), &limited, &all_set()).to_json();
        assert_eq!(json["memory_cap"], json!(2_147_483_648_u64));
        assert!(json["reasons"].get("memory_cap").is_none());
        let refused = JobOutcome::Blocked("nesting refused".into());
        let blocked = report(Network::Direct, Some(cap), &refused, &all_set());
        assert_eq!(blocked.memory_cap, Some(None));
        assert_eq!(blocked.reasons["memory_cap"], "nesting refused");
        assert_eq!(blocked.to_json()["memory_cap"], serde_json::Value::Null);
    }

    #[test]
    fn socks5_has_no_rule_here() {
        let port = Network::Socks5 {
            port: 9050,
            loopback: true,
        };
        for network in [port, Network::Offline] {
            let report = report(network, None, &LIMITED, &all_set());
            assert_eq!(report.network, Status::Unavailable);
            assert_eq!(report.reasons["network"], NO_NETWORK_RULE);
        }
    }

    #[test]
    fn a_refused_job_is_blocked_and_names_no_mechanism() {
        let job = JobOutcome::Blocked("nesting refused".into());
        let report = report(Network::Direct, None, &job, &all_set());
        assert_eq!(report.mechanism, "none");
        assert_eq!(report.exec, Status::Blocked);
        assert_eq!(report.reasons["exec"], "nesting refused");
        assert!(report.gaps.is_empty());
        // The mitigations stand on their own.
        assert!(report.mitigations.values().all(|m| *m == Mitigation::Set));
    }

    /// Under the restricted token (T11): `files` partial with its two gaps
    /// before `exec`'s, `ipc`'s reason the ACLs, the walk's summary in the
    /// JSON, and the rest as step 1's.
    #[test]
    fn the_restricted_token_s_report_names_its_gaps_and_the_walk() {
        let walked = Walked {
            changed: 3,
            ready: true,
            finished: true,
            ..Walked::default()
        };
        let cap = crate::confine::MEMORY_CAP;
        let limited = JobOutcome::Limited {
            job_memory: Some(cap),
        };
        let json = restricted(
            Network::Offline,
            Some(cap),
            &limited,
            &all_set(),
            walked.clone(),
        )
        .to_json();
        assert_eq!(json["mechanism"], "restricted-token+job");
        assert_eq!(json["files"], "partial");
        assert_eq!(json["exec"], "partial");
        assert_eq!(json["ipc"], "unavailable");
        assert_eq!(json["network"], "unavailable");
        assert_eq!(
            json["gaps"],
            json!(["acl_grants", "attributes", "parent_process"])
        );
        assert!(json["reasons"].get("files").is_none());
        assert_eq!(json["reasons"]["ipc"], IPC_THROUGH_ACLS);
        assert_eq!(json["reasons"]["network"], NO_NETWORK_RULE);
        assert_eq!(json["memory_cap"], json!(2_147_483_648_u64));
        assert_eq!(json["walk"]["changed"], 3);
        // What the launch went by, apart from what the walk finished.
        assert_eq!(json["walk"]["ready"], true);
        assert_eq!(json["walk"]["finished"], true);
        assert_eq!(json["mitigations"]["image_load"], "set");
        // Its job refused: no `job` in the mechanism, `exec` blocked.
        let refused = JobOutcome::Blocked("nesting refused".into());
        let report = restricted(Network::Direct, None, &refused, &all_set(), walked);
        assert_eq!(report.mechanism, "restricted-token");
        assert_eq!(report.exec, Status::Blocked);
        assert_eq!(report.gaps, ["acl_grants", "attributes"]);
    }

    /// A broker that serves itself (T12): step 1's report, `files` as the
    /// fallback says, with its reason; no walk.
    #[test]
    fn a_fallback_reports_files_with_its_reason() {
        let step1 = report(Network::Direct, None, &LIMITED, &all_set());
        let json = fallen_back(step1, Status::Blocked, "refused at CreateDesktopW").to_json();
        assert_eq!(json["mechanism"], "job");
        assert_eq!(json["files"], "blocked");
        assert_eq!(json["reasons"]["files"], "refused at CreateDesktopW");
        assert_eq!(json["reasons"]["ipc"], LATER_STEP);
        assert!(json.get("walk").is_none());
    }

    #[test]
    fn a_missing_mitigation_says_why_alone() {
        let mut mitigations = all_set();
        mitigations[1].1 = MitigationOutcome::Missing("unknown policy".into());
        let report = report(Network::Direct, None, &LIMITED, &mitigations);
        assert_eq!(report.mitigations["image_load"], Mitigation::Missing);
        assert_eq!(report.reasons["image_load"], "unknown policy");
        for name in ["dynamic_code", "extension_points"] {
            assert_eq!(report.mitigations[name], Mitigation::Set);
            assert!(!report.reasons.contains_key(name));
        }
        assert_eq!(report.exec, Status::Partial);
    }
}
