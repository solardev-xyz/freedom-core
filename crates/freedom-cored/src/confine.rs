//! `serve`'s, `hold-lock`'s and `recover`'s own confinement (design 0017),
//! with 0010's mechanisms (`fc_service::confine`).
//!
//! - **The order** (0017, "The order in serve"): at entry, `clean_entry`
//!   drops inherited descriptors (one re-exec on Linux and macOS); then the
//!   arguments, the gate and the setup, on the process's only thread, with
//!   log lines written directly; then [`apply`], while the process is still
//!   one thread; only then the logging thread and every other.
//! - **The grant (C2):** read-write on the directories the caller names
//!   ([`policy`]), and nothing else but the system reads `confine` always
//!   grants; no network (no socket of any family), no process, no local
//!   IPC but stdio. The lock directory isn't granted (C3): the gate and the
//!   Radicle gate files cross as descriptors opened before.
//! - **Modes (C4):** a narrowing to owner-only on a descriptor is allowed
//!   (`fchmod` without group, other or special bits, on Linux; in the
//!   read-write grants, on macOS), which is all the vault's, the node
//!   layout's and the intent journal's tightening does once confined.
//! - **D2:** a mechanism the OS lacks, or that something outside refuses,
//!   is reported and the process runs; the report is logged, and `serve`'s
//!   goes back in `core.hello`'s answer. A refusal of the confinement
//!   itself (a second thread, a descriptor it can't account for, rules
//!   refused halfway) is exit 77.
//! - **Windows, `serve` only** (design 0010's D4 and its 2026-12-03
//!   amendment; 0017, "The order in serve", step 1): before anything else,
//!   [`relaunch`] relaunches `serve` under the restricted token, S0 (its
//!   grants' SIDs and Users), one SID per grant ([`relaunch_grants`]). The
//!   relaunched process runs `main` unchanged, on an initial token with
//!   the broker's own access, until [`apply`], where `confine` walks the
//!   grants' ACLs, reverts to the token, checks its handle table, lowers
//!   itself to Low and applies step 1. `hold-lock`, `recover`, the profile
//!   subcommands and the key-store helper aren't relaunched (0010's T13).

use std::path::{Path, PathBuf};

use fc_service::confine::{self, Network, Policy, Report, Resolver, SidSet};

use crate::exit::Exit;
use crate::log;
use crate::nodes::NodeRootArgs;

/// C2's policy: read-write on `read_write`, each of which must exist, and
/// the descriptors opened before `confine` and kept (`descriptors`).
/// Nothing read-only, no rename across directories (`refer`), no symlink
/// made, no file time set, offline, no name resolution, and owner-only
/// mode changes (`modes`).
///
/// A test build adds the directories of the test hooks' files, and `refer`
/// for `FREEDOM_CORED_TEST_SWAP`'s renames
/// ([`crate::testhooks::core_hook_grant`]): nothing without the `testhooks`
/// feature, nor without those variables.
pub fn policy(mut read_write: Vec<PathBuf>, descriptors: Vec<i32>) -> Policy {
    let (hook_dirs, refer) = crate::testhooks::core_hook_grant();
    read_write.extend(hook_dirs);
    Policy {
        read_write,
        read_only: Vec::new(),
        read_only_dirs: Vec::new(),
        refer,
        // `refer` is Landlock's from ABI 2.
        min_abi: if refer { 2 } else { 1 },
        network: Network::Offline,
        resolver: Resolver::None,
        descriptors,
        interface_index: false,
        times: false,
        symlinks: false,
        modes: true,
        memory_cap: None,
    }
}

/// Confines the process to `policy` and logs the report under `confined`;
/// an [`confine::Invalid`] is logged and is exit 77 (`confinement`). A test
/// build may stop a relaunched `serve`'s ACL walk at once
/// ([`crate::testhooks::confine_options`]); otherwise `confine`'s defaults.
pub fn apply(policy: &Policy, confined: &'static str) -> Result<Report, Exit> {
    match confine::confine_with(policy, &crate::testhooks::confine_options()) {
        Ok(report) => {
            log::info(
                confined,
                serde_json::json!({ "confinement": report.to_json() }),
            );
            crate::testhooks::core_confined(&report);
            Ok(report)
        }
        Err(invalid) => {
            log::error(
                "confinement refused the process",
                serde_json::json!({ "reason": invalid.to_string() }),
            );
            Err(Exit::Confinement)
        }
    }
}

/// The gate namespace `serve`'s grant SIDs are derived in (0010's T6):
/// fc-service's profile namespace, as its `acl` module names it for
/// `serve`. `serve`'s own gate (0001's) has none, and the name only has to
/// differ from that of any other process relaunched with one of `serve`'s
/// directories: radicled derives the Radicle home's in `radicle`, so the
/// home gets one G for each. It is fixed: another name would change every
/// G and walk every grant again.
pub const RELAUNCH_NAMESPACE: &str = fc_service::gate::PROFILE_NAMESPACE;

/// `serve`'s read-write grants, as its relaunch under the restricted token
/// takes them (0010's T6: one G each, from the path as main passes it), in
/// the order C2's `read_write` lists them, each once:
/// - the identity directory (`--data-dir`) and the Freedom root
///   (`--grant-root`), as main passes them;
/// - each `--node-root`, Bee's then Radicle's, whether or not it exists
///   yet: the setup makes it before `confine`;
/// - the roots C6's plan names for the records in the identity directory
///   (`journal::planned_roots`, read-only), through the path the gate will
///   resolve it to: none while it doesn't exist;
/// - in a test build, the test hooks' directories
///   ([`crate::testhooks::core_hook_grant`]).
///
/// The broker and the relaunched process each call it before anything
/// else, and must agree: the relaunched process refuses a token whose SIDs
/// aren't its grants' (exit 77). Only a holder of the identity directory's
/// gate changes its records, and main runs none beside `serve`.
///
/// `None` for a relative `--data-dir` or `--lock-dir`: the relaunched
/// process runs in another current directory (its first grant), where a
/// relative path would name another directory. Main passes absolute ones.
pub fn relaunch_grants(
    data_dir: &Path,
    lock_dir: &Path,
    grant_root: &Path,
    node_roots: &NodeRootArgs,
) -> Option<Vec<PathBuf>> {
    if !data_dir.is_absolute() || !lock_dir.is_absolute() {
        return None;
    }
    let mut grants: Vec<PathBuf> = Vec::new();
    let mut add = |path: PathBuf| {
        if !grants.contains(&path) {
            grants.push(path);
        }
    };
    add(data_dir.to_path_buf());
    add(grant_root.to_path_buf());
    for root in [&node_roots.bee, &node_roots.radicle].into_iter().flatten() {
        add(root.clone());
    }
    if let Ok(identity_dir) = std::fs::canonicalize(data_dir) {
        crate::journal::planned_roots(&identity_dir)
            .into_iter()
            .for_each(&mut add);
    }
    crate::testhooks::core_hook_grant()
        .0
        .into_iter()
        .for_each(&mut add);
    Some(grants)
}

/// `serve`'s relaunch under the restricted token, on Windows (0010's D4;
/// 0017, "The order in serve", step 1): fc-service's, with S0 and
/// [`relaunch_grants`], first thing in `main`, before any thread. In the
/// broker it doesn't return, unless it falls back to step 1 (`files`
/// `blocked` or `unavailable` in the report, with why); in the relaunched
/// process it returns once its token reads back. Elsewhere it reads
/// nothing and does nothing. Without its grants (a relative `--data-dir`
/// or `--lock-dir`), `serve` isn't relaunched, and says so.
pub fn relaunch(data_dir: &Path, lock_dir: &Path, grant_root: &Path, node_roots: &NodeRootArgs) {
    if !cfg!(windows) {
        return;
    }
    let Some(grants) = relaunch_grants(data_dir, lock_dir, grant_root, node_roots) else {
        log::warn(
            "a relative --data-dir or --lock-dir: not relaunched under the restricted token",
            serde_json::json!({}),
        );
        return;
    };
    let grants: Vec<&Path> = grants.iter().map(PathBuf::as_path).collect();
    confine::relaunch_with(
        RELAUNCH_NAMESPACE,
        &grants,
        SidSet::S0,
        &crate::testhooks::relaunch_options(),
    );
}

/// How the entry went (fc-service's `clean_entry`), logged as the services
/// log it. Whatever is left, `confine` refuses.
pub fn log_entry(entry: &confine::Entry) {
    match entry {
        confine::Entry::Clean => {}
        confine::Entry::Reexeced => log::info(
            "re-executed once at entry: descriptors were inherited",
            serde_json::json!({}),
        ),
        confine::Entry::Replaced => log::error(
            "re-executed at entry, but not from the file that ran: confinement refuses it",
            serde_json::json!({}),
        ),
        confine::Entry::Left { reexeced, error } => log::error(
            "descriptors inherited at entry are left",
            serde_json::json!({
                "reexeced": reexeced,
                "error": error.as_ref().map(|e| e.kind().to_string()),
            }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The relaunch's grants (0010's T6): the identity directory, the
    /// Freedom root and each node root as main passes them, then what C6's
    /// plan names, each once, in C2's order; none for a relative identity
    /// or lock directory. No test hook's variable is set in a unit test.
    #[test]
    fn the_relaunch_takes_each_grant_once_in_c2s_order() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let freedom = base.join("freedom");
        let identity = freedom.join("identity");
        let locks = base.join("locks");
        let (bee, radicle) = (base.join("bee"), base.join("radicle"));
        let roots = NodeRootArgs {
            bee: Some(bee.clone()),
            radicle: Some(radicle.clone()),
        };
        // No identity directory yet, so no record: the arguments alone.
        let grants = relaunch_grants(&identity, &locks, &freedom, &roots);
        let arguments = vec![identity.clone(), freedom.clone(), bee.clone(), radicle];
        assert_eq!(grants.as_ref(), Some(&arguments));
        // A pending Bee intent's root that exists, beside the arguments:
        // after them. One naming an argument's root adds nothing.
        std::fs::create_dir_all(&identity).unwrap();
        let old = base.join("old-bee");
        std::fs::create_dir(&old).unwrap();
        let intent = |root: &Path| {
            let record = serde_json::json!({ "op_id": "op-old", "node": "bee", "root": root });
            std::fs::write(identity.join(crate::journal::STAGING), record.to_string()).unwrap();
        };
        intent(&old);
        let mut planned = arguments.clone();
        planned.push(old);
        assert_eq!(
            relaunch_grants(&identity, &locks, &freedom, &roots),
            Some(planned)
        );
        std::fs::create_dir(&bee).unwrap();
        intent(&bee);
        assert_eq!(
            relaunch_grants(&identity, &locks, &freedom, &roots),
            Some(arguments)
        );
        // The identity directory given as the Freedom root: once.
        assert_eq!(
            relaunch_grants(&freedom, &locks, &freedom, &NodeRootArgs::default()),
            Some(vec![freedom.clone()])
        );
        let relative = Path::new("relative");
        assert_eq!(relaunch_grants(relative, &locks, &freedom, &roots), None);
        assert_eq!(relaunch_grants(&identity, relative, &freedom, &roots), None);
    }

    /// C2's table, as built: only the directories given (no test hook's
    /// variable is set in a unit test), and every other field fixed.
    #[test]
    fn the_policy_is_c2s() {
        let dirs = vec![PathBuf::from("/a/identity"), PathBuf::from("/a/freedom")];
        assert_eq!(
            policy(dirs.clone(), vec![3, 4]),
            Policy {
                read_write: dirs,
                read_only: Vec::new(),
                read_only_dirs: Vec::new(),
                refer: false,
                min_abi: 1,
                network: Network::Offline,
                resolver: Resolver::None,
                descriptors: vec![3, 4],
                interface_index: false,
                times: false,
                symlinks: false,
                modes: true,
                memory_cap: None,
            }
        );
    }
}
