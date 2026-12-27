//! The libradicle build this binary links, for `rad.hello`'s `libradicle`
//! (design 0008, "Methods"): the version and commit of the crate in
//! `Cargo.lock`, which a test holds to these constants.

/// The libradicle version the pinned commit carries.
pub const LIBRADICLE_VERSION: &str = "0.8.0";
/// The pinned commit: `integration/rust-core` after #55 (libgit2-sys
/// 0.18.9+1.9.8, libgit2's security release 1.9.8: `process_init` accepts
/// libgit2 1.9.8 only, and `tree_held` charges the set of names 1.9.8's tree
/// parse holds while it refuses a tree that names an entry twice; heartwood
/// unchanged), on `integration/rust-core` after #53 (`dial_seed` takes a
/// dropped event subscription as no answer, libradicle #52: heartwood's
/// emitter drops a full subscriber during a fresh node's first gossip burst,
/// and the dial answers from the session's state within its deadline, so
/// `connect_seed_book` no longer counts a seed that connects as failed; never
/// a false success), #54 (serde 1.0.230 and serde_json 1.0.157, libradicle's
/// own lockfile only), #51 (heartwood at
/// 4d348eb2, heartwood #36: a received node announcement's proof of work
/// isn't computed, and a stop preempts the reactor, so a stop in a fresh
/// node's first gossip window is clean, freedom-core #612; and a test that
/// stops a node during a peer's gossip burst within 3 s), #50 (each step of a
/// clone that waits on the node's reactor waits within what is left of the
/// clone's budget: `CLONE_WAIT_LIMIT`, `CANCEL_SLICE`, `Error::CloneBusy`
/// and `NodeWait::clone`), #49 (a seed counts as connected only once its
/// session is) and #48 (a fresh home's empty `preferredSeeds` gets the
/// shipped seed book), on libradicle#47's head (heartwood at b52de82d,
/// heartwood #35's head after its review round 2, which 4d348eb2 carries:
/// the reconcile cache
/// rebuild loads each COB as heartwood's own load does and leaves out what
/// it leaves out, a commit that isn't a change, a change whose signature
/// doesn't verify or whose actions don't apply, a COB with no root, instead
/// of quarantining the repository; it reports what it leaves out of a COB's
/// own history (`cache::LeftOut`), not a commit that isn't a change; what
/// the store fails to read still quarantines, and so does an object a
/// change's parents reach that the store doesn't hold), on
/// `integration/rust-core` after #46's
/// merge (heartwood at 2124367b, heartwood #34: the COB caches' patch and
/// issue counts by status in one pass, with no sort), #45's
/// (`process_init` takes libgit2's owner validation, `OwnerValidation`),
/// #44's (its advisories' policy) and #43's (`Options::inventory`: the
/// inventory mode, set in memory, with no relay under `None`; heartwood at
/// 633bf00f, its inventory mode), with #41
/// (`process_init`: out of memory in libgit2 or SQLite ends the process with
/// exit 71, and `Error::is_out_of_memory`, its backstop), #42 (its
/// dependencies' advisories), #40 (`seeders`, a COB change's announcement
/// and `remove_quarantined`'s unseed waited for within a bound:
/// `seeders_within`, the COB writes' `_within` forms,
/// `remove_quarantined_within`, `Error::is_announce`), #38
/// (heartwood at bef1fc97: a stale seed session redialed), #39 (the node's
/// reactor waited for within a bound: `connected_peers_within`,
/// `unseed_repo_within`, `waiting_on_node`), #35 (the licence files),
/// #34 (heartwood upstream 1.10.3 merged in, and a missing
/// project payload as `Error::NoProject` with the old text), #33 (the import
/// with no node, `import::Import`, and its `Moved` stage), #32
/// (the bounded reads' charges for what libgit2 holds), #31 (R-19: a commit's
/// non-UTF-8 diff decoded lossily, never a panic), #30 (the stop's
/// `Shutdown` outcome), #22 (the host's repository gate), #23 (the hermetic
/// test guard) and #28 (`Options::seeding_policy`).
pub const LIBRADICLE_COMMIT: &str = "612c6d90aa99b6760ae39b542ecd1e6c8d874635";

#[cfg(test)]
mod tests {
    use super::*;

    /// The lockfile's packages named `name`: (version, source).
    fn locked(name: &str) -> Vec<(String, String)> {
        let lock = include_str!("../Cargo.lock");
        let mut found = Vec::new();
        for package in lock.split("[[package]]") {
            let field = |key: &str| {
                package.lines().find_map(|line| {
                    line.strip_prefix(key)
                        .and_then(|rest| rest.strip_prefix(" = \""))
                        .and_then(|rest| rest.strip_suffix('"'))
                        .map(str::to_owned)
                })
            };
            if field("name").as_deref() == Some(name)
                && let Some(version) = field("version")
            {
                found.push((version, field("source").unwrap_or_default()));
            }
        }
        found
    }

    #[test]
    fn the_constants_are_the_lockfiles_pin() {
        assert_eq!(
            locked("libradicle"),
            [(
                LIBRADICLE_VERSION.to_owned(),
                format!(
                    "git+https://github.com/solardev-xyz/libradicle?rev={LIBRADICLE_COMMIT}#{LIBRADICLE_COMMIT}"
                )
            )]
        );
    }

    /// The commits the lockfile resolves `repo`'s packages to.
    fn locked_commits(repo: &str) -> std::collections::BTreeSet<String> {
        let prefix = format!("source = \"git+https://github.com/solardev-xyz/{repo}?rev=");
        include_str!("../Cargo.lock")
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .map(|rest| rest.split(['#', '"']).next().unwrap_or_default().to_owned())
            .collect()
    }

    #[test]
    fn one_heartwood_commit_throughout() {
        // libradicle's, which the service's own `radicle` takes too: two
        // would be two sets of `radicle` types, which don't match.
        let commits = locked_commits("heartwood");
        assert_eq!(commits.len(), 1, "heartwood is locked at {commits:?}");
        let commit = commits.first().cloned().unwrap_or_default();
        let manifest = include_str!("../Cargo.toml");
        assert!(
            manifest.contains(&format!(
                "radicle = {{ git = \"https://github.com/solardev-xyz/heartwood\", rev = \"{commit}\""
            )),
            "the manifest's radicle isn't at {commit}"
        );
        assert_eq!(
            locked_commits("libradicle"),
            [LIBRADICLE_COMMIT.to_owned()].into()
        );
    }

    #[test]
    fn the_manifest_pins_the_same_commit() {
        let manifest = include_str!("../Cargo.toml");
        assert!(manifest.contains(&format!(
            "libradicle = {{ git = \"https://github.com/solardev-xyz/libradicle\", rev = \"{LIBRADICLE_COMMIT}\""
        )));
    }
}
