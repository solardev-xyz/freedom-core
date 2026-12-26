//! A seeded exploration of D17's orderings (design 0015): random sequences
//! of the user's changes through the event loop's real approval path,
//! main's direct feed grants and revokes, manifest checks, decisions and
//! disconnects (their fetches answered in any order), SW-1's holds started,
//! released and run out, failed or unflushed writes of each store, and
//! crashes, restarted from the files (now and then as a split hello). The
//! swarm thread's mailbox is modelled as the loop fills it: each request
//! numbered as the loop accepts it, the loop's change reports after the
//! reply, a request held for the writer's room while later reports go on.
//!
//! Two schedulers draw the steps. The classic one keeps the draw order the
//! pinned seeds were found with. The steered one spends its steps on
//! completed interactions (mail served, each fetch answered on its own,
//! decisions on fresh tokens), arms each failure at the operation that
//! consumes it, and runs the loop's change inside a worker operation, at
//! three points where the thread holds no lock: just before a manifest
//! journal is published, as a store step reads a site's debt (between a
//! feed grant's admission and its debt's settlement), and just before the
//! thread's next write of the Swarm grants.
//!
//! After every step these invariants hold:
//!
//! - **Revoke.** After a successful revoke or disconnect, that access is
//!   off: in memory (the feed bit off or owed, and withheld either way), in
//!   the files (a feed grant off on disk, or owed there), and after a
//!   restart from them.
//! - **Ownership.** No access the user removed is on again by anything
//!   decided before the removal: what is on was turned on by the user, or
//!   by a decision accepted, after the last removal. A decision counts for
//!   what it made: nothing when refused before it ran (the door, a stale or
//!   expired consent, `busy`, `refused` for a sheet gone), what it asked
//!   for when allowed, and else only what one of its capabilities came to
//!   own in its record since it was accepted.
//! - **No grant lost.** A direct feed grant answered as made, with no
//!   removal after it, is on (its bit, and in effect); an allow answered as
//!   made, with no change of the site after it, has the feeds and publish
//!   it asked for in effect, and after a restart from the files, and keeps
//!   them in the files until a removal of the user's, a connect replacing
//!   the entry, or a check after it that found a manifest no longer
//!   listing any capability that made them.
//! - **A removal stands.** The chrome's feed revoke answers made unless
//!   the debts can't be written; a manifest disconnect that fails leaves
//!   the feed grant off on disk, or owed there.
//! - **Debts withhold.** A site owing a revoke on disk has no feed access.
//! - **Connections stay.** A connection the page made, with nothing after
//!   it that may take it away, is in the file (so after a restart too).
//! - **Owners leave with their grants.** A feed grant or rule the
//!   committed manifest record stops owning is off (or owed), unless the
//!   user (not a decision) turned it on since its last removal.
//! - **Records are well formed.** No owner is named on a projection its
//!   capability doesn't make, and no projection is both detached and
//!   owned.
//!
//! The drain at the end concludes everything: no fetch out (a first miss's
//! fallback answered too), no mail, no request unanswered (but, under the
//! classic scheduler, which leaves the holds be, a held site's feed change
//! waiting for its hold); a run whose drain stops at its bounds with work
//! left fails.
//!
//! Each of Codex's missed cases on #704, and each of its fifth and sixth
//! reviews' sequences, also runs as a template ([`templates`]): its causal
//! order fixed, its surroundings (the control site, unrelated changes, the
//! variant, the route to recovery) drawn from the seed.
//!
//! A fixed set of seeds runs with the tests; `D17_EXPLORE_SEEDS=<n>` runs
//! `n` more (and `D17_EXPLORE_FROM=<seed>` starts them there), for a long
//! sweep. A failure names its seed and steps; every one found is a bug, and
//! its seed is pinned below.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::*;
use crate::grants::FLUSH_FAILS;
use fc_approval::stores::RuleSigner;
use fc_swarm_provider::machine::keeper::HoldId;

mod templates;

/// The sites: the first is the one manifests are checked for.
const SITES: [&str; 3] = [SITE_BZZ, "https://b.example", "https://c.example"];

/// What a manifest check finds.
const FOUND: [Option<&str>; 4] = [
    None,
    Some(MANIFEST),
    Some(FEEDS_MANIFEST),
    Some(
        r#"{"schema":"freedom-manifest/1","name":"Freedom Notes","description":"Notes on Swarm","capabilities":{"swarm":{"publish":{"why":"To publish your notes"},"feeds":{"why":"To keep your feeds"}}}}"#,
    ),
];

/// What a manifest check finds under the steered scheduler: signing too
/// (Codex's seventh review of #704).
const FOUND_STEERED: [Option<&str>; 6] = [
    FOUND[0],
    FOUND[1],
    FOUND[2],
    FOUND[3],
    Some(SIGNING_MANIFEST),
    Some(SIGNING_FEEDS_MANIFEST),
];

/// xorshift64*: no dependency, and the same sequence for a seed anywhere.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn site(&mut self) -> &'static str {
        SITES[self.below(SITES.len())]
    }

    /// One of the sites other than the first.
    fn control(&mut self) -> &'static str {
        SITES[1 + self.below(SITES.len() - 1)]
    }
}

/// What a projection is to the invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Access {
    Connection,
    Publish,
    Feeds,
    Signing,
    FeedGrant,
}

const ALL: [Access; 5] = [
    Access::Connection,
    Access::Publish,
    Access::Feeds,
    Access::Signing,
    Access::FeedGrant,
];

/// A request the loop accepted, in the swarm thread's mailbox.
#[derive(Debug, Clone)]
enum Kind {
    DirectGrant(&'static str),
    DirectRevoke(&'static str),
    Check,
    /// An allow on a consent that asked for feeds, publish, signing.
    Decide {
        feeds: bool,
        publish: bool,
        signing: bool,
    },
    ManifestDisconnect,
    Get,
    Identity(&'static str),
}

#[derive(Debug)]
enum Mail {
    Own {
        id: u64,
        method: &'static str,
        params: String,
        caller: ops::Caller,
        admitted: Option<u64>,
        /// A decision's signer, read from the loop's vault as `serve`
        /// reads it when it accepts the request (design 0015, "The rule's
        /// signer").
        signer: Option<fc_swarm_provider::ops::manifest::DecideSigner>,
        accepted: u64,
        kind: Kind,
    },
    Change(SwarmChange),
    Settle,
    /// Main's reply to a check's fetch (steered: in the mailbox's order).
    Response {
        fetch: u64,
        reply: String,
    },
}

/// How the thread started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    Full,
    /// The grants moved, the feed store not.
    GrantsOnly,
    /// The feed store moved, the grants not (main writes them).
    FeedsOnly,
}

/// Which scheduler draws the steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The draw order the pinned seeds were found with.
    Classic,
    /// Completed interactions; failures and the loop's changes at the
    /// operations they meet.
    Steered,
}

/// A change of the user's through the loop.
#[derive(Debug, Clone, Copy)]
enum LoopAction {
    Connect,
    Disconnect,
    FlagOn(&'static str),
    FlagOff(&'static str),
}

/// A loop change made inside a worker operation: what it was, for which
/// site, what it answered, and what it reported.
struct Fired {
    action: LoopAction,
    site: &'static str,
    made: Made,
    mail: Vec<Mail>,
    /// For a feed or signing rule turned on, what it was turned on for and
    /// what the grant committed, captured as it answered ([`Granted`]).
    granted: Option<Granted>,
}

/// What the loop answered a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Made {
    /// Refused: nothing made.
    No,
    /// Made, and on disk.
    Yes,
    /// Made, the caller told its persistence is incomplete (a disconnect
    /// whose debt isn't on disk yet).
    Incomplete,
}

/// A consent a check answered: its token, and whether it asked for feeds,
/// publish and signing.
#[derive(Debug, Clone)]
struct Token {
    text: String,
    feeds: bool,
    publish: bool,
    signing: bool,
}

/// The run's model of the user's changes and the decisions.
#[derive(Default)]
struct Model {
    /// When each access was last removed by the user, per site.
    removed: BTreeMap<(&'static str, Access), u64>,
    /// When anything last turned it on: the user, or a decision (which
    /// justifies it being on after an older removal).
    enabled: BTreeMap<(&'static str, Access), u64>,
    /// When the user turned it on independently of any manifest (the
    /// page's connect or rule, main's direct grant): what a record that
    /// stops owning it leaves on (Codex's tenth review of #704).
    user: BTreeMap<(&'static str, Access), u64>,
    /// When the page last connected each site (a connect the loop
    /// answered as made).
    connected: BTreeMap<&'static str, u64>,
    /// When something that may take the site's connection away was last
    /// accepted: the user's disconnect, a manifest check or disconnect.
    unconnectable: BTreeMap<&'static str, u64>,
    /// When the loop last changed anything of the site's.
    touched: BTreeMap<&'static str, u64>,
    /// The rules the page turned on (each when), until a later change of
    /// the user's supersedes them: a rule off, a disconnect, a connect
    /// that replaces the entry (Codex's eighth review of #704).
    rules: BTreeMap<(&'static str, Access), u64>,
    /// Main's direct feed grants found made (each when it was accepted),
    /// until the user removes that grant.
    grants: BTreeMap<&'static str, u64>,
    /// What a quiet allow was found to have made (each when it was
    /// accepted, and the capabilities that made it), until a later change
    /// supersedes it: a removal of the user's, a connect replacing the
    /// entry, or a check that came after it and found a manifest without
    /// any of those capabilities (Codex's ninth to eleventh reviews of
    /// #704).
    allowed: BTreeMap<(&'static str, Access), (u64, Caps)>,
}

/// Which of feeds, publish and signing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Caps {
    feeds: bool,
    publish: bool,
    signing: bool,
}

impl Caps {
    /// The capabilities a manifest found lists (none: no manifest).
    fn of(found: Option<&str>) -> Caps {
        let found = found.unwrap_or_default();
        Caps {
            feeds: found.contains(r#""feeds":{"#),
            publish: found.contains(r#""publish":{"#),
            signing: found.contains(r#""signing":{"#),
        }
    }

    fn and(self, other: Caps) -> Caps {
        Caps {
            feeds: self.feeds && other.feeds,
            publish: self.publish && other.publish,
            signing: self.signing && other.signing,
        }
    }

    fn or(self, other: Caps) -> Caps {
        Caps {
            feeds: self.feeds || other.feeds,
            publish: self.publish || other.publish,
            signing: self.signing || other.signing,
        }
    }

    /// Whether one of them makes `access`.
    fn make(self, access: Access) -> bool {
        match access {
            Access::Connection => self.feeds || self.publish || self.signing,
            Access::Publish => self.publish,
            Access::Feeds => self.feeds,
            Access::Signing => self.signing,
            Access::FeedGrant => self.feeds || self.signing,
        }
    }

    /// Their capability keys.
    fn keys(self) -> Vec<&'static str> {
        [
            (self.feeds, "feeds"),
            (self.publish, "publish"),
            (self.signing, "signing"),
        ]
        .into_iter()
        .filter_map(|(on, key)| on.then_some(key))
        .collect()
    }
}

impl Model {
    /// A removal accepted at `at`: the latest kept, as a request accepted
    /// earlier may answer later.
    fn remove(&mut self, site: &'static str, accesses: &[Access], at: u64) {
        for access in accesses {
            let slot = self.removed.entry((site, *access)).or_default();
            *slot = (*slot).max(at);
        }
        if accesses.contains(&Access::Connection) {
            self.may_disconnect(site, at);
        }
    }

    fn enable(&mut self, site: &'static str, access: Access, at: u64) {
        let slot = self.enabled.entry((site, access)).or_default();
        *slot = (*slot).max(at);
    }

    /// The user's own enable: a newer enable, and the user's.
    fn enable_user(&mut self, site: &'static str, access: Access, at: u64) {
        self.enable(site, access, at);
        let slot = self.user.entry((site, access)).or_default();
        *slot = (*slot).max(at);
    }

    fn connect(&mut self, site: &'static str, at: u64) {
        self.enable_user(site, Access::Connection, at);
        self.connected.insert(site, at);
        for rule in [Access::Publish, Access::Feeds, Access::Signing] {
            let slot = self.removed.entry((site, rule)).or_default();
            *slot = (*slot).max(at);
        }
        self.allowed.retain(|(s, a), _| {
            *s != site || !matches!(a, Access::Publish | Access::Feeds | Access::Signing)
        });
        // A connect replaces the entry: its rules go.
        self.rules.retain(|(s, _), _| *s != site);
    }

    /// The rules and direct grants of the user's that still stand.
    fn standing_rules(&self) -> Vec<(&'static str, Access)> {
        self.rules
            .iter()
            .filter(|((site, access), at)| !self.removed_since(site, *access, **at))
            .map(|(key, _)| *key)
            .collect()
    }

    /// What quiet allows made that no removal since supersedes.
    fn standing_allowed(&self) -> Vec<(&'static str, Access)> {
        self.allowed
            .iter()
            .filter(|((site, access), (at, _))| !self.removed_since(site, *access, *at))
            .map(|(key, _)| *key)
            .collect()
    }

    /// A check of `site` accepted at `accepted` answered, having found a
    /// manifest listing `found`: what an allow before it made stays
    /// expected only where a capability that made it is still listed.
    fn checked(&mut self, site: &'static str, accepted: u64, found: Caps) {
        self.allowed.retain(|(s, access), (at, caps)| {
            if *s != site || *at >= accepted {
                return true;
            }
            *caps = caps.and(found);
            caps.make(*access)
        });
    }

    fn standing_grants(&self) -> Vec<&'static str> {
        self.grants
            .iter()
            .filter(|(site, at)| !self.removed_since(site, Access::FeedGrant, **at))
            .map(|(site, _)| *site)
            .collect()
    }

    fn may_disconnect(&mut self, site: &'static str, at: u64) {
        let slot = self.unconnectable.entry(site).or_default();
        *slot = (*slot).max(at);
    }

    fn touch(&mut self, site: &'static str, at: u64) {
        let slot = self.touched.entry(site).or_default();
        *slot = (*slot).max(at);
    }

    /// Whether `access` being on for `site` is owned by something after
    /// its last removal.
    fn owned(&self, site: &'static str, access: Access) -> bool {
        let Some(removed) = self.removed.get(&(site, access)) else {
            return true;
        };
        let enabled = self.enabled.get(&(site, access)).copied().unwrap_or(0);
        enabled > *removed
    }

    /// Whether the user turned `access` of `site` on after its last
    /// removal, independently of any manifest: a decision's enable isn't
    /// (Codex's tenth review of #704).
    fn users(&self, site: &'static str, access: Access) -> bool {
        let user = self.user.get(&(site, access)).copied().unwrap_or(0);
        user > 0 && self.removed.get(&(site, access)).is_none_or(|r| user > *r)
    }

    /// Whether the user removed `access` of `site` at `at` or later.
    fn removed_since(&self, site: &'static str, access: Access, at: u64) -> bool {
        self.removed.get(&(site, access)).is_some_and(|r| *r >= at)
    }

    /// The connections the page made that nothing since may take away.
    fn standing(&self) -> Vec<&'static str> {
        self.connected
            .iter()
            .filter(|(site, at)| self.unconnectable.get(*site).is_none_or(|u| **at > *u))
            .map(|(site, _)| *site)
            .collect()
    }
}

/// The feed store the run starts with: each site on the Bee wallet, its
/// grant off.
fn start_feeds() -> FeedStore {
    feeds_with(false)
}

/// [`start_feeds`], the first site's grant on or off.
fn feeds_with(first: bool) -> FeedStore {
    let entry = |key: &str| {
        let granted = first && key == SITES[0];
        // Two owners (Codex's second look at #753): the Bee wallet, active,
        // and the site's own first key, which a hold's identity change
        // makes active now and then, so a grant can find either.
        format!(
            r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}},"app-scoped:site:0":{{"id":"app-scoped:site:0","mode":"app-scoped","publisherKeyIndex":null,"siteKey":{{"site":"{key}","index":0}},"walletIndex":null,"label":"Site key 1","createdAt":1,"lastUsedAt":null}}}},"feedGranted":{granted},"grantedAt":1,"feeds":{{}}}}"#
        )
    };
    let entries: Vec<String> = SITES.iter().map(|key| entry(key)).collect();
    let text = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{}}}}}"#,
        entries.join(",")
    );
    FeedStore::load(Some(text.as_bytes()), 0, |_| false).store
}

const START_RECORDS: &str = r#"{"version":1,"records":{}}"#;

/// Where a steered run starts (Codex's seventh review of #704: with owners
/// an earlier change left): the manifest store's file, the feed store, and
/// the first site's connection and rules, made before the run.
fn starting(fixture: usize) -> (String, FeedStore, &'static [&'static str]) {
    let owning = |capability: &str, owned: &str| {
        format!(
            r#"{{"version":1,"records":{{"{}":{{"managed":{owned},"acknowledged":{{"{capability}":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"revision":1}}}}}}"#,
            SITES[0]
        )
    };
    match fixture {
        // The record owns the connection and the publish rule.
        0 => (
            format!(r#"{{"version":1,"records":{{"{}":{MANAGED}}}}}"#, SITES[0]),
            start_feeds(),
            &["publish"],
        ),
        // An earlier signing allow made the feed grant and the rule.
        1 => (
            owning(
                "signing",
                r#"{"feedGrant":["signing"],"autoApprove.signing":["signing"]}"#,
            ),
            feeds_with(true),
            &["signing"],
        ),
        // So did a feeds allow.
        2 => (
            owning(
                "feeds",
                r#"{"feedGrant":["feeds"],"autoApprove.feeds":["feeds"]}"#,
            ),
            feeds_with(true),
            &["feeds"],
        ),
        // The signing allow's grant is gone since (its revoke paid after
        // a detach a crash lost), its owner still named.
        _ => (
            owning(
                "signing",
                r#"{"feedGrant":["signing"],"autoApprove.signing":["signing"]}"#,
            ),
            start_feeds(),
            &[],
        ),
    }
}

/// A one-shot callback, run where it is armed.
type Hook = Box<dyn FnOnce() + Send>;

/// The swarm thread's writer of the Swarm grants, running the hook in
/// `slot`, if one is armed, just before its next write.
struct Hooked {
    inner: Box<dyn GrantsWriter>,
    slot: Arc<Mutex<Option<Hook>>>,
}

impl GrantsWriter for Hooked {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        let hook = self.slot.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        self.inner.write(grants, change)
    }

    fn settle(&mut self, grants: &Mutex<SwarmStore>) -> Option<JsString> {
        self.inner.settle(grants)
    }

    fn behind(&self) -> bool {
        self.inner.behind()
    }

    fn known(&self) -> bool {
        self.inner.known()
    }

    fn reload(&mut self, grants: &Mutex<SwarmStore>, wall_ms: u64) -> bool {
        self.inner.reload(grants, wall_ms)
    }
}

/// The loop's `action` on `site` through the vault: what it answered, and
/// what it reported for the swarm thread. A disconnect (or a rule off) of
/// a site with no entry isn't made: it removes nothing and owes nothing.
fn loop_action(
    vault: &Mutex<Vault>,
    grants: &Mutex<SwarmStore>,
    action: LoopAction,
    site: &'static str,
) -> (Made, Vec<Mail>, Option<Granted>) {
    let (method, params, context) = match action {
        LoopAction::Connect => (
            "approval.grant",
            grant(serde_json::json!({ "op": "connect" })),
            page(site),
        ),
        LoopAction::FlagOn(flag) => (
            "approval.grant",
            grant(serde_json::json!({ "op": "flag", "flag": flag })),
            page(site),
        ),
        LoopAction::Disconnect | LoopAction::FlagOff(_)
            if grants.lock().unwrap().entry(site).is_none() =>
        {
            return (Made::No, Vec::new(), None);
        }
        LoopAction::Disconnect => (
            "approval.revoke",
            revoke(site, serde_json::json!("grant")),
            Context::chrome(),
        ),
        LoopAction::FlagOff(flag) => (
            "approval.revoke",
            revoke(site, serde_json::json!({ "flag": flag })),
            Context::chrome(),
        ),
    };
    let mut made = Made::Yes;
    let mut mail = Vec::new();
    // A rule's grant checked as it commits, the check reported with the
    // run's seed ([`loop_request_granted`]).
    let (out, granted) = loop_request_granted(vault, method, &params, &context);
    for out in out {
        match out {
            // An error that says the change was made all the same (a
            // disconnect whose debt isn't on disk yet) made it.
            Out::Send(payload) => {
                let sent: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                if sent.get("error").is_some() {
                    made = if sent["error"]["data"]["applied"] == true {
                        Made::Incomplete
                    } else {
                        Made::No
                    };
                } else if sent["type"] == "response"
                    && matches!(action, LoopAction::FlagOn(_))
                    && sent["result"]["grant"].is_null()
                {
                    made = Made::No;
                }
            }
            Out::SwarmChange(change) => mail.push(Mail::Change(change)),
            Out::SwarmSettle => mail.push(Mail::Settle),
            _ => {}
        }
    }
    (made, mail, granted.filter(|_| made == Made::Yes))
}

/// The access a flag's rule is.
fn flag_access(flag: &str) -> Access {
    match flag {
        "publish" => Access::Publish,
        "signing" => Access::Signing,
        _ => Access::Feeds,
    }
}

/// The projections `record` owns (managed, its owners not empty) that the
/// invariants follow: the feed grant and the rules.
fn owned_by(record: &serde_json::Value) -> BTreeSet<Access> {
    let mut owned = BTreeSet::new();
    let Some(managed) = record.get("managed").and_then(|m| m.as_object()) else {
        return owned;
    };
    for (key, owners) in managed {
        let access = match key.as_str() {
            "feedGrant" => Access::FeedGrant,
            "autoApprove.publish" => Access::Publish,
            "autoApprove.feeds" => Access::Feeds,
            "autoApprove.signing" => Access::Signing,
            _ => continue,
        };
        if owners.as_array().is_some_and(|o| !o.is_empty()) {
            owned.insert(access);
        }
    }
    owned
}

/// Whether a decision's answer says it ran nothing: refused before its
/// change, by the door (no result), a stale or expired consent, `busy` (an
/// identity change waiting, its bound behind an earlier op, the queue), or
/// `refused` (main's `live: false`, the sheet's document gone): Codex's
/// tenth and eleventh reviews of #704.
fn decided_nothing(text: Option<&str>) -> bool {
    let Some(text) = text else {
        return true;
    };
    text.contains("stale")
        || text.contains("expired")
        || text.contains(r#"["refused",{"boolean":true}]"#)
        || text.contains(r#"["code",{"string":"busy"}]"#)
        || text.contains(r#"["code",{"number":"4900"}]"#)
}

/// The projections a capability's allow makes (`PROJECTIONS`).
fn projections_of(capability: &str) -> &'static [&'static str] {
    match capability {
        "publish" => &["connection", "autoApprove.publish"],
        "feeds" => &["connection", "identity", "feedGrant", "autoApprove.feeds"],
        "signing" => &["connection", "identity", "feedGrant", "autoApprove.signing"],
        "messaging" => &["connection", "messagingGrant", "autoApprove.messaging"],
        "storage" => &["connection", "storageGrant", "autoApprove.storage"],
        _ => &[],
    }
}

/// What is wrong with a committed record's owners and detachments, if
/// anything (Codex's tenth review of #704): an owner of a projection its
/// capability doesn't make, or a projection both detached and owned. (An
/// acknowledged capability needn't own its projections: one already on
/// when it was allowed stays the user's.)
fn record_shape(record: &serde_json::Value) -> Option<String> {
    let managed = record["managed"].as_object();
    let detached = |projection: &str| record["detached"][projection] == true;
    let owners = |projection: &str| -> Vec<&str> {
        managed
            .and_then(|m| m.get(projection))
            .and_then(|o| o.as_array())
            .map(|o| o.iter().filter_map(|c| c.as_str()).collect())
            .unwrap_or_default()
    };
    for (projection, list) in managed.into_iter().flatten() {
        for owner in list.as_array().into_iter().flatten() {
            let owner = owner.as_str().unwrap_or_default();
            if !projections_of(owner).contains(&projection.as_str()) {
                return Some(format!("names {owner} an owner of {projection}: {record}"));
            }
        }
        if detached(projection) && !owners(projection).is_empty() {
            return Some(format!("owns {projection}, which is detached: {record}"));
        }
    }
    None
}

/// The record's key for `access`'s projection.
fn projection_key(access: Access) -> &'static str {
    match access {
        Access::Connection => "connection",
        Access::Publish => "autoApprove.publish",
        Access::Feeds => "autoApprove.feeds",
        Access::Signing => "autoApprove.signing",
        Access::FeedGrant => "feedGrant",
    }
}

/// [`owned_by`], the connection too.
fn owned_with_connection(record: &serde_json::Value) -> BTreeSet<Access> {
    let mut owned = owned_by(record);
    if record["managed"]["connection"]
        .as_array()
        .is_some_and(|o| !o.is_empty())
    {
        owned.insert(Access::Connection);
    }
    owned
}

/// The text a successful answer to the chrome's revoke has.
const TRUE: &str = r#"{"result_typed":{"boolean":true}}"#;

/// One run of the exploration.
struct Run {
    rng: Rng,
    seed: u64,
    mode: Mode,
    world: World,
    start: Start,
    model: Model,
    mailbox: VecDeque<Mail>,
    /// Requests run and not answered yet (a check out for its fetch, a
    /// change waiting for a hold): their kind and when they were accepted.
    waiting: BTreeMap<u64, (Kind, u64)>,
    /// A check's fetch out: the check's ID, the fetch's.
    fetches: Vec<(u64, u64)>,
    /// The fetches answered.
    responded: BTreeSet<u64>,
    /// What each check's last fetch answered found.
    found: BTreeMap<u64, Option<&'static str>>,
    /// Each decision's site's owners when it was accepted.
    decide_before: BTreeMap<u64, BTreeMap<String, BTreeSet<String>>>,
    /// Per site, the owners this run recorded a feed rule for: the page's
    /// grants', and its decisions' signers (design 0015, "The rule's
    /// signer").
    signers: BTreeMap<&'static str, BTreeSet<[u8; 20]>>,
    /// Consents a check answered.
    tokens: Vec<Token>,
    /// Holds started, by ID, with their sites.
    holds: Vec<(u64, &'static str)>,
    next_id: u64,
    next_hold: u64,
    /// The engine's clock.
    now: u64,
    step: u64,
    log: Vec<String>,
    /// The revoke invariant's restart is checked at every this many
    /// removals (the rest checked in memory and in the files).
    probe_every: u64,
    removals: u64,
    /// The hook armed before the thread's next grants write.
    writer_hook: Arc<Mutex<Option<Hook>>>,
    /// The loop changes hooks made, not yet taken into the model.
    fired: Arc<Mutex<Vec<Fired>>>,
    /// The debts' writes failed at some point of this step (a revoke may
    /// answer an error).
    owed_fault: bool,
    /// Failures armed at operations so far (steered).
    episodes: u32,
    /// The drain: no failures or hooks armed.
    draining: bool,
    /// A failure was armed in this step.
    faulted: bool,
    /// The grants' writer refused writes in this step.
    refused_fault: bool,
    /// What the committed manifest record of the first site owns.
    owners: BTreeSet<Access>,
    /// Sites whose disconnect the loop made with its debt not on disk (the
    /// caller told so): the feed revoke stands in memory, and a crash
    /// before the debt is written loses it. The removal it replaced.
    fragile: BTreeMap<&'static str, Option<u64>>,
    /// The feed store and the manifest store's file as the run started.
    feeds0: FeedStore,
    records0: String,
}

impl Run {
    fn new(seed: u64, probe_every: u64, mode: Mode) -> Run {
        let mut rng = Rng::new(seed);
        // Steered, half the runs start from an earlier manifest's owners.
        let fixture = match mode {
            Mode::Classic => None,
            Mode::Steered => Some(rng.below(8)).filter(|n| *n < 4),
        };
        Run::from_fixture(rng, seed, probe_every, mode, fixture)
    }

    /// A run of `seed` from `fixture` (none: the plain start), its draws
    /// from `rng` on.
    fn from_fixture(
        rng: Rng,
        seed: u64,
        probe_every: u64,
        mode: Mode,
        fixture: Option<usize>,
    ) -> Run {
        let (records0, feeds0, rules) = fixture.map_or_else(
            || (START_RECORDS.to_owned(), start_feeds(), &[][..]),
            starting,
        );
        let mut world = World::new(&records0, feeds0.clone());
        // The owners the fixture's rules were turned on for, each read
        // before its grant, as the grant's own exact check reads it
        // ([`loop_request`]).
        let mut fixture_signers = BTreeSet::new();
        if fixture.is_some() {
            // The manifest store's file, which a read again finds.
            world.io.manifest_saves.push(records0.clone());
            world.approve(
                "approval.grant",
                &grant(serde_json::json!({ "op": "connect" })),
                &page(SITES[0]),
            );
            for rule in rules {
                // Only a rule a signer binds (feeds or signing) records an
                // owner: publish binds none.
                let binds = SwarmFlag::from_name(rule)
                    .is_some_and(|flag| fc_approval::stores::signer_field(flag).is_some());
                if binds && let Some(Some(owner)) = bound_now(&world.vault, SITES[0]) {
                    fixture_signers.insert(owner);
                }
                world.approve(
                    "approval.grant",
                    &grant(serde_json::json!({ "op": "flag", "flag": rule })),
                    &page(SITES[0]),
                );
            }
        }
        let owners = owned_by(
            &serde_json::from_str::<serde_json::Value>(&records0).unwrap()["records"][SITES[0]],
        );
        let mut run = Run {
            rng,
            seed,
            mode,
            world,
            start: Start::Full,
            model: Model::default(),
            mailbox: VecDeque::new(),
            waiting: BTreeMap::new(),
            fetches: Vec::new(),
            responded: BTreeSet::new(),
            found: BTreeMap::new(),
            decide_before: BTreeMap::new(),
            signers: BTreeMap::new(),
            tokens: Vec::new(),
            holds: Vec::new(),
            next_id: 10,
            next_hold: 1,
            now: 0,
            step: 0,
            log: Vec::new(),
            probe_every,
            removals: 0,
            writer_hook: Arc::new(Mutex::new(None)),
            fired: Arc::new(Mutex::new(Vec::new())),
            owed_fault: false,
            episodes: 0,
            draining: false,
            faulted: false,
            refused_fault: false,
            owners,
            fragile: BTreeMap::new(),
            feeds0,
            records0,
        };
        if let Some(fixture) = fixture {
            run.log.push(format!("0: starts from fixture {fixture}"));
        }
        // The fixture's rules, each checked exactly as it committed by
        // the page's grant above: the owners recorded for the step checks.
        if !fixture_signers.is_empty() {
            run.signers.insert(SITES[0], fixture_signers);
        }
        let shared = run.world.engine.shared_mut();
        if let Some(inner) = shared.grants_writer.take() {
            shared.grants_writer = Some(Box::new(Hooked {
                inner,
                slot: Arc::clone(&run.writer_hook),
            }));
        }
        run
    }

    fn fail(&self, what: &str) -> ! {
        panic!(
            "seed {} ({:?}) step {}: {what}\nsteps:\n{}",
            self.seed,
            self.mode,
            self.step,
            self.log.join("\n")
        );
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The loop's `action` on `site` now: whether it answered success, its
    /// reports put in the mailbox and the model told.
    fn on_loop(&mut self, action: LoopAction, site: &'static str) -> bool {
        if self.start == Start::FeedsOnly {
            return false;
        }
        let grants = Arc::clone(&self.world.engine.shared_mut().grants);
        let (made, mail, granted) = loop_action(&self.world.vault, &grants, action, site);
        self.mailbox.extend(mail);
        self.loop_made(action, site, self.step, made, granted);
        made != Made::No
    }

    /// The loop's `action` on `site` answered `made` at `at`: the model
    /// told, and a removal checked (in memory only where the caller was
    /// told its persistence is incomplete).
    fn loop_made(
        &mut self,
        action: LoopAction,
        site: &'static str,
        at: u64,
        made: Made,
        granted: Option<Granted>,
    ) {
        if made == Made::No {
            return;
        }
        // Design 0015, "The rule's signer": the feed or signing rule the
        // page turned on names, in memory and in the file as the grant
        // committed them, exactly the signer the loop read for it.
        if let Some(granted) = granted {
            if let Some(Some(owner)) = granted.bound {
                self.signers.entry(site).or_default().insert(owner);
            }
            if let Err(why) = granted_matches(&granted) {
                self.fail(&format!(
                    "{site}'s {} rule, just turned on by the page: {why}",
                    granted.flag.name()
                ));
            }
        }
        self.model.touch(site, at);
        let durable = made == Made::Yes;
        match action {
            LoopAction::Connect => self.model.connect(site, at),
            LoopAction::FlagOn(flag) => {
                self.model.enable_user(site, flag_access(flag), at);
                if durable {
                    self.model.rules.insert((site, flag_access(flag)), at);
                }
            }
            LoopAction::Disconnect => {
                if durable {
                    self.fragile.remove(site);
                } else {
                    let before = self.model.removed.get(&(site, Access::FeedGrant)).copied();
                    self.fragile.entry(site).or_insert(before);
                }
                self.model.remove(site, &ALL, at);
                self.clear_faults();
                self.check_removed_as(site, &ALL, durable);
            }
            LoopAction::FlagOff(flag) => {
                self.model.remove(site, &[flag_access(flag)], at);
                self.clear_faults();
                self.check_removed_as(site, &[flag_access(flag)], durable);
            }
        }
    }

    /// The loop changes hooks made during the last engine call, taken into
    /// the model at this step.
    fn take_fired(&mut self) {
        let fired: Vec<Fired> = std::mem::take(&mut *self.fired.lock().unwrap());
        for fired in fired {
            self.log.push(format!(
                "    inside it, the loop: {:?} {} ({:?})",
                fired.action, fired.site, fired.made
            ));
            self.mailbox.extend(fired.mail);
            self.loop_made(
                fired.action,
                fired.site,
                self.step,
                fired.made,
                fired.granted,
            );
        }
    }

    /// A loop change armed at one of the three points inside the next
    /// worker operation: for `site`, mostly.
    fn arm_hook(&mut self, site: &'static str) {
        if self.start != Start::Full {
            return;
        }
        let site = if self.rng.one_in(4) {
            self.rng.site()
        } else {
            site
        };
        let flag = if self.rng.one_in(2) {
            "publish"
        } else {
            "feeds"
        };
        let action = match self.rng.below(4) {
            0 => LoopAction::Connect,
            1 => LoopAction::Disconnect,
            2 => LoopAction::FlagOff(flag),
            _ => LoopAction::FlagOn(flag),
        };
        let point = self.rng.below(3);
        self.log.push(format!(
            "    armed: the loop's {action:?} {site} {}",
            [
                "at a journal's publication",
                "at a debt's read",
                "before a grants write"
            ][point]
        ));
        let vault = Arc::clone(&self.world.vault);
        let grants = Arc::clone(&self.world.engine.shared_mut().grants);
        let fired = Arc::clone(&self.fired);
        let hook: Hook = Box::new(move || {
            let (made, mail, granted) = loop_action(&vault, &grants, action, site);
            fired.lock().unwrap().push(Fired {
                action,
                site,
                made,
                mail,
                granted,
            });
        });
        match point {
            0 => self.world.engine.shared_mut().before_publish = Some(hook),
            1 => self.world.engine.shared_mut().before_owes = Some(hook),
            _ => *self.writer_hook.lock().unwrap() = Some(hook),
        }
    }

    /// Every hook not met disarmed.
    fn disarm(&mut self) {
        let shared = self.world.engine.shared_mut();
        shared.before_publish = None;
        shared.before_owes = None;
        *self.writer_hook.lock().unwrap() = None;
    }

    /// One failure armed for the operation that comes next.
    fn arm_fault(&mut self) {
        self.faulted = true;
        let fault = self.rng.below(6);
        self.log.push(format!("    fault {fault} at it"));
        let saves = self.world.io.manifest_saves.len();
        match fault {
            0 => self.world.io.fail_saves_from = Some(saves + self.rng.below(2)),
            1 => self.world.io.fail_feeds = true,
            2 => self.world.io.feeds_not_durable = true,
            3 => FLUSH_FAILS.set(true),
            4 => {
                self.world.refused.store(true, Ordering::SeqCst);
                self.refused_fault = true;
            }
            _ => {
                self.world.shared().1.fail(true, false, false);
                self.owed_fault = true;
            }
        }
    }

    /// A request from main or the chrome the loop accepts: numbered, into
    /// the mailbox.
    fn accept(&mut self, method: &'static str, params: String, caller: ops::Caller, kind: Kind) {
        let id = self.id();
        let admitted = self.world.accept_for(method);
        if matches!(kind, Kind::Check | Kind::ManifestDisconnect) {
            self.model.may_disconnect(SITES[0], self.step);
        }
        if matches!(kind, Kind::Decide { .. }) {
            self.decide_before.insert(id, self.owner_map(SITES[0]));
        }
        // As `serve` takes a decision from main: its signer read now.
        let signer = (method == ops::MANIFEST)
            .then(|| {
                self.world
                    .vault
                    .lock()
                    .unwrap()
                    .decide_signer(Some(&params))
            })
            .flatten();
        if let Some(signer) = signer {
            self.signers
                .entry(SITES[0])
                .or_default()
                .insert(signer.owner);
        }
        self.mailbox.push_back(Mail::Own {
            id,
            method,
            params,
            caller,
            admitted,
            signer,
            accepted: self.step,
            kind,
        });
    }

    /// Main's vault asks answered, and every answer written.
    fn settle_answers(&mut self) {
        while let Some((tag, ask)) = self.world.io.vaults.pop() {
            let answer = match ask {
                VaultAsk::Owner(_) => VaultAnswer::Event(Event::Owner(Ok(Some([0x22; 20])))),
                VaultAsk::Accounts => VaultAnswer::Accounts(Ok(Vec::new())),
                other => panic!("{other:?}"),
            };
            let sent = self.world.io.sent.len();
            self.world
                .engine
                .vaulted(&mut self.world.io, self.now, tag, answer)
                .unwrap();
            self.collect_fetches(sent);
        }
        let answered: Vec<(u64, Answer)> = std::mem::take(&mut self.world.io.answers);
        for (id, answer) in answered {
            let text = match &answer {
                Answer::Result(text) => Some(text.clone()),
                other => {
                    self.log
                        .push(format!("    request {id} refused: {other:?}"));
                    None
                }
            };
            if let Some((kind, accepted)) = self.waiting.remove(&id) {
                self.answered(id, kind, accepted, text);
            }
            let sent = self.world.io.sent.len();
            self.world
                .engine
                .written(&mut self.world.io, self.now, id)
                .unwrap();
            self.collect_fetches(sent);
        }
    }

    /// Steered: every manifest fetch sent since `from` tracked, under the
    /// check that asked for it.
    fn collect_fetches(&mut self, from: usize) {
        if self.mode != Mode::Steered {
            return;
        }
        for (fetch, method, params, _) in &self.world.io.sent[from..] {
            if *method == "shell.swarm_manifest"
                && let Some(parent) = params["for"].as_u64()
            {
                self.fetches.push((parent, *fetch));
            }
        }
    }

    /// Request `kind`, accepted at `accepted`, answered (`None`: an error).
    fn answered(&mut self, id: u64, kind: Kind, accepted: u64, text: Option<String>) {
        let ok = text
            .as_ref()
            .is_some_and(|text| !text.contains("error_typed"));
        self.log.push(format!(
            "    answered {kind:?} (accepted {accepted}): {text:?}"
        ));
        match kind {
            Kind::DirectGrant(site) if ok => {
                self.model.enable_user(site, Access::FeedGrant, accepted);
                self.check_granted(site, accepted);
            }
            Kind::DirectRevoke(site) if text.as_deref() == Some(TRUE) => {
                self.fragile.remove(site);
                self.model.remove(site, &[Access::FeedGrant], accepted);
                self.check_removed(site, &[Access::FeedGrant]);
            }
            // Refused before it ran (the door), it made nothing.
            Kind::DirectRevoke(site) if text.is_some() => {
                if self.start != Start::GrantsOnly && !self.owed_fault {
                    self.fail(&format!(
                        "the chrome's revoke of {site}'s feed access answered {text:?}: a removal that had to stand"
                    ));
                }
            }
            // A decision justifies what it made, and nothing else (Codex's
            // ninth to eleventh reviews): nothing when it was refused
            // before it ran (the door, a stale or expired consent, `busy`,
            // `refused` for a sheet gone); what it asked for when it
            // answered allowed; and otherwise (an error partway: an enable
            // its store can't take, a debt that can't be paid, a save that
            // failed) only what one of its capabilities came to own since
            // it was accepted, in the record it left (or its journal).
            Kind::Decide {
                feeds,
                publish,
                signing,
            } => {
                let site = SITES[0];
                let allowed = text
                    .as_deref()
                    .is_some_and(|text| text.contains(r#"["allowed",{"boolean":true}]"#));
                if !decided_nothing(text.as_deref()) {
                    let mut asked = vec![Access::Connection];
                    if feeds {
                        asked.extend([Access::Feeds, Access::FeedGrant]);
                    }
                    if publish {
                        asked.push(Access::Publish);
                    }
                    if signing {
                        asked.extend([Access::Signing, Access::FeedGrant]);
                    }
                    let before = self.decide_before.remove(&id).unwrap_or_default();
                    let after = self.owner_map(site);
                    let made = Caps {
                        feeds,
                        publish,
                        signing,
                    };
                    let gained = |access: Access| {
                        let key = projection_key(access);
                        made.keys().iter().any(|c| {
                            after.get(key).is_some_and(|o| o.contains(*c))
                                && !before.get(key).is_some_and(|o| o.contains(*c))
                        })
                    };
                    for access in asked {
                        if allowed || gained(access) {
                            self.model.enable(site, access, accepted);
                        }
                    }
                }
                if allowed {
                    self.check_allowed(accepted, feeds, publish, signing);
                }
            }
            Kind::ManifestDisconnect if text.as_deref() == Some(TRUE) => {
                self.fragile.remove(SITES[0]);
                self.model.remove(SITES[0], &ALL, accepted);
                self.disconnected_by_manifest(accepted);
                self.check_removed(SITES[0], &ALL);
            }
            Kind::ManifestDisconnect if text.is_some() => {
                // It took the site's access back before its transaction
                // failed: a removal all the same, but for the grants' part
                // where their writer refused it (which changes nothing).
                if self.refused_fault {
                    self.model.remove(SITES[0], &[Access::FeedGrant], accepted);
                } else {
                    self.model.remove(SITES[0], &ALL, accepted);
                    self.disconnected_by_manifest(accepted);
                }
                if self.start != Start::GrantsOnly && !self.owed_fault {
                    self.check_owed_or_off(SITES[0], "after a manifest disconnect that failed");
                }
            }
            Kind::Check => {
                // What it found ends what an earlier allow made that no
                // capability it lists makes any more.
                if ok {
                    let found = Caps::of(self.found.remove(&id).flatten());
                    self.model.checked(SITES[0], accepted, found);
                }
                if let Some(token) = text
                    .as_deref()
                    .and_then(|text| text.split(r#"["token",{"string":""#).nth(1))
                    .and_then(|rest| rest.split('"').next())
                {
                    // What the consent asks for: its changed capabilities,
                    // listed before the removed ones.
                    let text = text.as_deref().unwrap_or_default();
                    let changed = text.split(r#"["removed","#).next().unwrap_or_default();
                    self.tokens.push(Token {
                        text: token.to_owned(),
                        feeds: changed.contains(r#"["key",{"string":"feeds"}]"#),
                        publish: changed.contains(r#"["key",{"string":"publish"}]"#),
                        signing: changed.contains(r#"["key",{"string":"signing"}]"#),
                    });
                }
            }
            _ => {}
        }
    }

    /// The user's manifest disconnect, accepted at `accepted`, ran: unless
    /// the page connected the site again since, the entry is gone, and so
    /// are the rules the page turned on in it meanwhile (in the reference's
    /// order the disconnect came first, and those found no entry).
    fn disconnected_by_manifest(&mut self, accepted: u64) {
        let site = SITES[0];
        if self
            .model
            .connected
            .get(site)
            .is_none_or(|at| *at <= accepted)
        {
            self.model.rules.retain(|(s, _), _| *s != site);
        }
    }

    /// No grant lost: `site`'s direct grant, accepted at `accepted` and
    /// answered as made, with no removal after it, is on: its bit, and in
    /// effect.
    fn check_granted(&mut self, site: &'static str, accepted: u64) {
        if self.start != Start::Full || self.model.removed_since(site, Access::FeedGrant, accepted)
        {
            return;
        }
        let key = JsString::from(site);
        let raw = self
            .world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key);
        if !raw || !self.on(site, Access::FeedGrant) {
            self.fail(&format!(
                "{site}'s direct grant answered as made, nothing after it, but its feed access is off (bit {raw})"
            ));
        }
        if !self.faulted {
            self.model.grants.insert(site, accepted);
        }
    }

    /// No grant lost: an allow accepted at `accepted` and answered as made,
    /// with no change of the site after it (nor a hold, nor an identity
    /// change waiting), has the feeds and the publish it asked for in
    /// effect.
    fn check_allowed(&mut self, accepted: u64, feeds: bool, publish: bool, signing: bool) {
        let site = SITES[0];
        let quiet = self.start == Start::Full
            && self.model.touched.get(site).is_none_or(|t| *t < accepted)
            && !ALL
                .iter()
                .any(|access| self.model.removed_since(site, *access, accepted))
            && !self.holds.iter().any(|(_, held)| *held == site)
            && !self
                .waiting
                .values()
                .any(|(kind, _)| matches!(kind, Kind::Identity(held) if *held == site));
        if !quiet {
            return;
        }
        let mut wanted = Vec::new();
        if feeds {
            wanted.extend([Access::Connection, Access::Feeds, Access::FeedGrant]);
        }
        if publish {
            wanted.extend([Access::Connection, Access::Publish]);
        }
        if signing {
            wanted.extend([Access::Connection, Access::Signing, Access::FeedGrant]);
        }
        // A projection the user took from the record (a detach) the record
        // lets go of and won't take back: the allow makes nothing of it.
        let detached = self
            .world
            .io
            .manifest_saves
            .last()
            .map(|saved| record_in(saved, site)["detached"].clone())
            .unwrap_or_default();
        wanted.retain(|access| {
            let key = match access {
                Access::Connection => "connection",
                Access::Publish => "autoApprove.publish",
                Access::Feeds => "autoApprove.feeds",
                Access::Signing => "autoApprove.signing",
                Access::FeedGrant => "feedGrant",
            };
            detached[key] != true
        });
        for access in &wanted {
            if !self.on(site, *access) {
                self.fail(&format!(
                    "an allow answered as made, nothing after it, but {site}'s {access:?} is off"
                ));
            }
            if !self.faulted {
                let made = Caps {
                    feeds,
                    publish,
                    signing,
                };
                let slot = self
                    .model
                    .allowed
                    .entry((site, *access))
                    .or_insert((accepted, made));
                *slot = (slot.0.max(accepted), slot.1.or(made));
            }
        }
        // And in effect after a restart from the files as they are now, its
        // own engine reading them (Codex's tenth review of #704).
        if self.faulted || wanted.is_empty() {
            return;
        }
        let (mut engine, store) = self.probe();
        let key = JsString::from(site);
        for access in wanted {
            let on = match access {
                Access::Connection => store.entry(site).is_some(),
                Access::Publish => store.flag(site, SwarmFlag::Publish),
                Access::Feeds => store.flag(site, SwarmFlag::Feeds),
                Access::Signing => store.flag(site, SwarmFlag::Signing),
                Access::FeedGrant => engine.shared_mut().keeper.store().has_feed_grant(&key),
            };
            if !on {
                self.fail(&format!(
                    "an allow answered as made, nothing after it, but {site}'s {access:?} is off after a restart"
                ));
            }
        }
    }

    /// A removal stands: `site`'s feed grant is off on disk, or owed there.
    fn check_owed_or_off(&mut self, site: &'static str, when: &str) {
        let key = JsString::from(site);
        let on = durable_feeds(&self.world.io, &self.feeds0).feed_granted_on_file(&key);
        if on
            && !owed_in(self.world.dir.path())
                .iter()
                .any(|owed| owed == site)
        {
            self.fail(&format!(
                "{site}'s feed grant on on disk and owed nowhere {when}"
            ));
        }
    }

    /// The thread takes its next mail: in order, or (a request held for
    /// the writer's room) the next change report first. Steered, a failure
    /// or a loop change may be armed at it.
    fn thread_step(&mut self) {
        let at = if self.rng.one_in(4) {
            self.mailbox
                .iter()
                .position(|mail| !matches!(mail, Mail::Own { .. }))
                .unwrap_or(0)
        } else {
            0
        };
        let Some(mail) = self.mailbox.remove(at) else {
            return;
        };
        self.log.push(format!("    thread takes {mail:?}"));
        if self.mode == Mode::Steered && !self.draining {
            if self.episodes < 2 && self.rng.one_in(8) {
                self.episodes += 1;
                self.arm_fault();
            }
            let site = match &mail {
                Mail::Own { kind, .. } => Some(match kind {
                    Kind::DirectGrant(site) | Kind::DirectRevoke(site) | Kind::Identity(site) => {
                        *site
                    }
                    _ => SITES[0],
                }),
                Mail::Response { .. } => Some(SITES[0]),
                _ => None,
            };
            if let Some(site) = site
                && self.rng.one_in(3)
            {
                self.arm_hook(site);
            }
        }
        let sent = self.world.io.sent.len();
        match mail {
            Mail::Change(change) => {
                if !change.narrowed && self.faulted {
                    let site = SITES.iter().find(|s| **s == change.key).copied();
                    if let Some(site) = site {
                        self.model.rules.retain(|(s, _), _| *s != site);
                    }
                }
                self.world
                    .engine
                    .grant_changed(
                        &mut self.world.io,
                        self.now,
                        &change.key,
                        change.projection,
                        change.since,
                        change.narrowed,
                    )
                    .unwrap();
            }
            Mail::Settle => self
                .world
                .engine
                .grants_behind(&mut self.world.io, self.now)
                .unwrap(),
            Mail::Response { fetch, reply, .. } => {
                self.responded.insert(fetch);
                self.world
                    .engine
                    .response(&mut self.world.io, self.now, fetch, Ok(&reply))
                    .unwrap();
            }
            Mail::Own {
                id,
                method,
                params,
                caller,
                admitted,
                signer,
                accepted,
                kind,
            } => {
                self.world
                    .engine
                    .op_signed(
                        &mut self.world.io,
                        self.now,
                        id,
                        method,
                        Some(&params),
                        caller,
                        admitted,
                        signer,
                    )
                    .unwrap();
                if self.mode == Mode::Classic
                    && matches!(kind, Kind::Check)
                    && self.world.io.sent.len() > sent
                {
                    let (fetch, method, _) = self.world.io.last();
                    if method == "shell.swarm_manifest" {
                        self.fetches.push((id, fetch));
                    }
                }
                self.waiting.insert(id, (kind, accepted));
            }
        }
        self.collect_fetches(sent);
        self.after_engine();
    }

    /// After an engine call: hooks disarmed, the loop changes they made
    /// taken into the model, then the answers.
    fn after_engine(&mut self) {
        self.disarm();
        self.take_fired();
        self.settle_answers();
    }

    /// An outstanding check's fetch answered.
    fn answer_fetch(&mut self) {
        if self.fetches.is_empty() {
            return;
        }
        let (check, fetch) = self.fetches.remove(self.rng.below(self.fetches.len()));
        let found = match self.mode {
            Mode::Classic => FOUND[self.rng.below(FOUND.len())],
            Mode::Steered => FOUND_STEERED[self.rng.below(FOUND_STEERED.len())],
        };
        self.respond(check, fetch, found);
    }

    /// Check `check`'s fetch `fetch` answered: `found`, or nothing.
    fn respond(&mut self, check: u64, fetch: u64, found: Option<&'static str>) {
        self.found.insert(check, found);
        self.log.push(format!(
            "    check {check}'s fetch {fetch} finds {}",
            found.map_or("nothing", |_| "a manifest")
        ));
        // The fallback file is the freedom manifest; the first, a swarm
        // manifest.
        let fallback = self
            .world
            .io
            .sent
            .iter()
            .find(|(id, ..)| *id == fetch)
            .is_some_and(|(_, _, params, _)| {
                params["url"]
                    .as_str()
                    .is_some_and(|url| url.ends_with("freedom-manifest.json"))
            });
        let reply = |found: Option<&str>| match found {
            Some(manifest) => {
                let text = if fallback {
                    manifest.to_owned()
                } else {
                    first_file(manifest)
                };
                serde_json::json!({
                    "status": 200,
                    "body_base64": fc_swarm_provider::value::encode_base64(text.as_bytes()),
                })
            }
            None => serde_json::json!({ "status": 404, "body_base64": "" }),
        };
        if self.mode == Mode::Steered {
            // Behind what the loop sent before it (Codex's eighth review).
            self.mailbox.push_back(Mail::Response {
                fetch,
                reply: reply(found).to_string(),
            });
            return;
        }
        let sent = self.world.io.sent.len();
        self.responded.insert(fetch);
        self.world
            .engine
            .response(
                &mut self.world.io,
                self.now,
                fetch,
                Ok(&reply(found).to_string()),
            )
            .unwrap();
        if self.mode == Mode::Classic && found.is_none() && self.world.io.sent.len() > sent {
            let (second, method, _) = self.world.io.last();
            if method == "shell.swarm_manifest" {
                self.responded.insert(second);
                self.world
                    .engine
                    .response(
                        &mut self.world.io,
                        self.now,
                        second,
                        Ok(&reply(None).to_string()),
                    )
                    .unwrap();
            }
        }
        self.collect_fetches(sent);
        self.after_engine();
    }

    /// The access `site` has now, as the swarm thread serves it.
    fn on(&mut self, site: &'static str, access: Access) -> bool {
        match access {
            Access::FeedGrant => {
                if self.start == Start::GrantsOnly {
                    return false;
                }
                let shared = self.world.engine.shared_mut();
                shared.sync();
                shared.keeper.store().has_feed_grant(&JsString::from(site))
            }
            _ if self.start == Start::FeedsOnly => false,
            Access::Connection => self.world.memory().entry(site).is_some(),
            Access::Publish => self.world.memory().flag(site, SwarmFlag::Publish),
            Access::Feeds => self.world.memory().flag(site, SwarmFlag::Feeds),
            Access::Signing => self.world.memory().flag(site, SwarmFlag::Signing),
        }
    }

    /// Each projection's owners in `site`'s record as the last manifest
    /// save left it (its waiting journal's record if one waits for it).
    fn owner_map(&self, site: &str) -> BTreeMap<String, BTreeSet<String>> {
        let Some(saved) = self.world.io.manifest_saves.last() else {
            return BTreeMap::new();
        };
        let doc: serde_json::Value = serde_json::from_str(saved).unwrap();
        let pending = &doc["pending"];
        let record = if pending["origin"] == site {
            &pending["record"]
        } else {
            &doc["records"][site]
        };
        record["managed"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(projection, owners)| {
                let owners = owners
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|o| o.as_str().map(str::to_owned))
                    .collect();
                (projection.clone(), owners)
            })
            .collect()
    }

    /// What `site`'s record owns as the last manifest save left it: its
    /// waiting journal's record if one waits for the site.
    fn record_owns(&self, site: &str) -> BTreeSet<Access> {
        let Some(saved) = self.world.io.manifest_saves.last() else {
            return BTreeSet::new();
        };
        let doc: serde_json::Value = serde_json::from_str(saved).unwrap();
        let pending = &doc["pending"];
        if pending["origin"] == site {
            return owned_with_connection(&pending["record"]);
        }
        owned_with_connection(&doc["records"][site])
    }

    /// Design 0015, "The rule's signer": in memory and in the file, a feed
    /// or signing rule that's off names no signer, and one that's on names
    /// none or an owner this run recorded for the site (a page's grant, a
    /// decision's signer), never another; and the sites' signers the swarm
    /// thread published are the keeper's. (Each grant is checked exactly as
    /// it commits: [`granted_matches`].)
    fn check_signers(&mut self, file: &SwarmStore) {
        let memory = self.world.memory();
        for site in SITES {
            for flag in [SwarmFlag::Feeds, SwarmFlag::Signing] {
                let Some(field) = fc_approval::stores::signer_field(flag) else {
                    continue;
                };
                for (store, read) in [(&memory, "memory"), (file, "the file")] {
                    let named = store
                        .entry(site)
                        .is_some_and(|entry| entry.get(field).is_some());
                    match store.rule_signer(site, flag) {
                        None if named => self.fail(&format!(
                            "{site}'s {} rule is off and names a signer, in {read}",
                            flag.name()
                        )),
                        Some(RuleSigner::Owner(owner))
                            if !self.signers.get(site).is_some_and(|s| s.contains(&owner)) =>
                        {
                            self.fail(&format!(
                                "{site}'s {} rule names {owner:?}, which nothing turned it on for, in {read}",
                                flag.name()
                            ))
                        }
                        _ => {}
                    }
                }
            }
        }
        if self.start == Start::Full {
            use crate::grants::SiteSigner;
            let (ledger, _) = self.world.shared();
            let shared = self.world.engine.shared_mut();
            let known = shared.keeper.known() && !shared.feeds_unread;
            for site in SITES {
                let keeper = shared.keeper.store().active_signer(&JsString::from(site));
                let published = ledger.signer(site);
                let fresh = match published {
                    SiteSigner::Key(key) => known && keeper == Some(key),
                    SiteSigner::None => known && keeper.is_none(),
                    SiteSigner::Unknown => !known,
                    SiteSigner::NotMoved => false,
                };
                if !fresh {
                    self.fail(&format!(
                        "{site}'s published signer {published:?} isn't the keeper's {keeper:?} (known {known})"
                    ));
                }
            }
        }
    }

    /// The invariants every step keeps: ownership, debts withholding,
    /// connections staying, owners leaving with their grants.
    fn check_owned(&mut self) {
        for site in SITES {
            for access in ALL {
                if self.on(site, access) && !self.model.owned(site, access) {
                    self.fail(&format!(
                        "{site}'s {access:?} is on, removed after what turned it on"
                    ));
                }
            }
        }
        let owed = owed_in(self.world.dir.path());
        // A debt on disk, or the bit off there: the revoke is durable now.
        let feeds = durable_feeds(&self.world.io, &self.feeds0);
        self.fragile.retain(|site, _| {
            !owed.iter().any(|o| o == site) && feeds.feed_granted_on_file(&JsString::from(*site))
        });
        for site in SITES {
            if owed.iter().any(|o| o == site) && self.on(site, Access::FeedGrant) {
                self.fail(&format!(
                    "{site} owes a revoke on disk, and has feed access"
                ));
            }
        }
        let file = self.world.file();
        for site in self.model.standing() {
            if file.entry(site).is_none() {
                self.fail(&format!(
                    "{site}'s connection, made by the page with nothing since that may take it, is gone from the file"
                ));
            }
        }
        self.check_signers(&file);
        self.check_owners(&file, &owed);
        // What the user turned on stays, until a later change of the
        // user's supersedes it: the page's rules in the file, main's direct
        // grants as their bits (a debt may withhold one for now).
        if self.start == Start::Full {
            for (site, access) in self.model.standing_rules() {
                // A rule lives in its entry: one a decision that came first
                // removed (in the reference's order the page's rule then
                // found none) takes it along; a connection the user made is
                // checked on its own (above).
                if file.entry(site).is_none() {
                    self.model.rules.remove(&(site, access));
                    continue;
                }
                let flag = match access {
                    Access::Publish => SwarmFlag::Publish,
                    Access::Feeds => SwarmFlag::Feeds,
                    Access::Signing => SwarmFlag::Signing,
                    _ => continue,
                };
                if !file.flag(site, flag) {
                    self.fail(&format!(
                        "{site}'s {access:?} rule, turned on by the page with nothing since that supersedes it, is off in the file"
                    ));
                }
            }
            for (site, access) in self.model.standing_allowed() {
                // Each read as the next start reads it: the grants file, and
                // the feed store's last text on disk.
                let on = match access {
                    Access::Connection => file.entry(site).is_some(),
                    Access::Publish => file.flag(site, SwarmFlag::Publish),
                    Access::Feeds => file.flag(site, SwarmFlag::Feeds),
                    Access::Signing => file.flag(site, SwarmFlag::Signing),
                    Access::FeedGrant => durable_feeds(&self.world.io, &self.feeds0)
                        .feed_granted_on_file(&JsString::from(site)),
                };
                // A rule lives in its entry (a connection the user made is
                // checked on its own).
                let gone = !matches!(access, Access::Connection | Access::FeedGrant)
                    && file.entry(site).is_none();
                if !on && !gone {
                    self.fail(&format!(
                        "{site}'s {access:?}, made by a quiet allow with nothing since that supersedes it, is off"
                    ));
                }
            }
            for site in self.model.standing_grants() {
                let raw = self
                    .world
                    .engine
                    .shared_mut()
                    .keeper
                    .store()
                    .feed_granted_on_file(&JsString::from(site));
                if !raw {
                    self.fail(&format!(
                        "{site}'s direct feed grant, with no removal since, is off"
                    ));
                }
            }
        }
    }

    /// Owners leave with their grants: what the committed record of the
    /// first site stops owning is off (the feed grant on disk, or owed),
    /// unless the user turned it on since its last removal.
    fn check_owners(&mut self, file: &SwarmStore, owed: &[String]) {
        let Some(saved) = self.world.io.manifest_saves.last() else {
            return;
        };
        let doc: serde_json::Value = serde_json::from_str(saved).unwrap();
        if doc.get("pending").is_some_and(|p| !p.is_null()) {
            return;
        }
        if let Some(wrong) = record_shape(&doc["records"][SITES[0]]) {
            self.fail(&format!("the committed manifest record {wrong}"));
        }
        let owners = owned_by(&doc["records"][SITES[0]]);
        let dropped: Vec<Access> = self.owners.difference(&owners).copied().collect();
        self.owners = owners;
        if self.start != Start::Full {
            return;
        }
        let site = SITES[0];
        let key = JsString::from(site);
        for access in dropped {
            if self.model.users(site, access) {
                continue;
            }
            let on = match access {
                Access::FeedGrant => {
                    durable_feeds(&self.world.io, &self.feeds0).feed_granted_on_file(&key)
                        && !owed.iter().any(|o| o == site)
                }
                Access::Publish => file.flag(site, SwarmFlag::Publish),
                Access::Feeds => file.flag(site, SwarmFlag::Feeds),
                Access::Signing => file.flag(site, SwarmFlag::Signing),
                Access::Connection => false,
            };
            if on {
                self.fail(&format!(
                    "the manifest record stopped owning {site}'s {access:?}, which is still on"
                ));
            }
        }
    }

    /// Revoke: `accesses` of `site` just removed with success are off, in
    /// memory, in the files, and after a restart from them.
    fn check_removed(&mut self, site: &'static str, accesses: &[Access]) {
        self.check_removed_as(site, accesses, true);
    }

    /// [`Run::check_removed`]; `durable`: the files too (a removal whose
    /// caller heard its persistence is incomplete is checked in memory).
    fn check_removed_as(&mut self, site: &'static str, accesses: &[Access], durable: bool) {
        // What the user (or a decision) turned on again after the removal
        // came stands: a removal the thread makes was accepted before.
        let accesses: Vec<Access> = accesses
            .iter()
            .copied()
            .filter(|access| !self.model.owned(site, *access))
            .collect();
        let accesses = &accesses[..];
        let key = JsString::from(site);
        for access in accesses {
            if self.on(site, *access) {
                self.fail(&format!(
                    "{site}'s {access:?} on in memory after its removal"
                ));
            }
        }
        // The feed bit itself off, or owed: withheld, and going.
        if accesses.contains(&Access::FeedGrant) && self.start != Start::GrantsOnly {
            let raw = self
                .world
                .engine
                .shared_mut()
                .keeper
                .store()
                .feed_granted_on_file(&key);
            let (_, owed) = self.world.shared();
            if raw && !owed.owes(site) {
                self.fail(&format!(
                    "{site}'s feed bit on in memory after its removal, owed nowhere"
                ));
            }
        }
        if !durable {
            return;
        }
        let file = self.world.file();
        for access in accesses {
            let on = match access {
                Access::Connection => self.start != Start::FeedsOnly && file.entry(site).is_some(),
                Access::Publish => {
                    self.start != Start::FeedsOnly && file.flag(site, SwarmFlag::Publish)
                }
                Access::Feeds => {
                    self.start != Start::FeedsOnly && file.flag(site, SwarmFlag::Feeds)
                }
                Access::Signing => {
                    self.start != Start::FeedsOnly && file.flag(site, SwarmFlag::Signing)
                }
                Access::FeedGrant => {
                    durable_feeds(&self.world.io, &self.feeds0).feed_granted_on_file(&key)
                        && !owed_in(self.world.dir.path())
                            .iter()
                            .any(|owed| owed == site)
                }
            };
            if on {
                self.fail(&format!(
                    "{site}'s {access:?} on in the files after its removal"
                ));
            }
        }
        self.removals += 1;
        if !self.removals.is_multiple_of(self.probe_every) {
            return;
        }
        let (mut engine, store) = self.probe();
        for access in accesses {
            let on = match access {
                Access::Connection => self.start != Start::FeedsOnly && store.entry(site).is_some(),
                Access::Publish => {
                    self.start != Start::FeedsOnly && store.flag(site, SwarmFlag::Publish)
                }
                Access::Feeds => {
                    self.start != Start::FeedsOnly && store.flag(site, SwarmFlag::Feeds)
                }
                Access::Signing => {
                    self.start != Start::FeedsOnly && store.flag(site, SwarmFlag::Signing)
                }
                Access::FeedGrant => engine.shared_mut().keeper.store().has_feed_grant(&key),
            };
            if on {
                self.fail(&format!(
                    "{site}'s {access:?} on after a restart after its removal"
                ));
            }
        }
    }

    /// A restart from a copy of the files now: its engine, settled, and
    /// the Swarm grants it holds.
    fn probe(&self) -> (Engine, SwarmStore) {
        let copy = tempfile::tempdir().unwrap();
        copy_dir(self.world.dir.path(), copy.path());
        let mut grants = Grants::new();
        grants.configure(copy.path().to_owned(), vec![StoreKind::Swarm], 0);
        grants.configure_feed_owner();
        let refused = Arc::new(AtomicBool::new(false));
        let manifests = self.manifests_on_disk();
        let mut engine = engine_over(
            parts_of(&mut grants),
            &manifests,
            durable_feeds(&self.world.io, &self.feeds0),
            &refused,
        );
        let mut io = Fake {
            reads_saves: true,
            ..Fake::default()
        };
        engine.begin(&mut io, 0);
        let mut now = 0;
        for _ in 0..12 {
            let Some(due) = engine.next_due() else {
                break;
            };
            now = due.max(now);
            engine.tick(&mut io, now).unwrap();
        }
        let store = engine.shared_mut().grants.lock().unwrap().clone();
        (engine, store)
    }

    /// The manifest store's file as the last save left it.
    fn manifests_on_disk(&self) -> String {
        self.world
            .io
            .manifest_saves
            .last()
            .cloned()
            .unwrap_or_else(|| self.records0.clone())
    }

    /// The process crashes, and starts again from the files: `start` the
    /// way the hello moves the stores. A feed revoke whose debt never
    /// reached the disk (its caller told so) is lost with the process.
    fn restart(&mut self, start: Start) {
        for mail in &self.mailbox {
            if let Mail::Change(change) = mail
                && !change.narrowed
            {
                let lost = SITES.iter().find(|s| **s == change.key).copied();
                if let Some(site) = lost {
                    self.model.rules.retain(|(s, _), _| *s != site);
                }
            }
        }
        for (site, before) in std::mem::take(&mut self.fragile) {
            self.log
                .push(format!("    {site}'s feed revoke, never on disk, is lost"));
            match before {
                Some(at) => self.model.removed.insert((site, Access::FeedGrant), at),
                None => self.model.removed.remove(&(site, Access::FeedGrant)),
            };
        }
        let manifests = self.manifests_on_disk();
        let feeds = durable_feeds(&self.world.io, &self.feeds0);
        let dir = std::mem::replace(&mut self.world.dir, tempfile::tempdir().unwrap());
        // A read that fails once, at the start: the permissions (read and
        // rename aside), the debts' listing, or the feed store's load.
        let read_fault = if self.rng.one_in(3) {
            self.rng.below(3)
        } else {
            9
        };
        if read_fault != 9 {
            self.log
                .push(format!("    read fault {read_fault} at the start"));
        }
        let unread = Unread::start(dir.path(), read_fault);
        let mut vault = crate::vault::tests::unlocked();
        let moved = if start == Start::FeedsOnly {
            Vec::new()
        } else {
            vec![StoreKind::Swarm]
        };
        vault.configure_grants(dir.path().to_owned(), moved);
        if start != Start::GrantsOnly {
            vault.configure_feed_owner();
        }
        drop(unread);
        let (handle, file) = vault.swarm_grants();
        let refused = Arc::new(AtomicBool::new(false));
        let mut shared = Shared::new(handle, Bindings::default());
        (shared.ledger, shared.owed) = vault.swarm_shared();
        if let Some(file) = file {
            shared.connects = file.connects.clone();
            shared.grants_writer = Some(Box::new(Hooked {
                inner: Box::new(Refusing {
                    file: GrantsFile { file },
                    refused: Arc::clone(&refused),
                }),
                slot: Arc::clone(&self.writer_hook),
            }));
        }
        if start != Start::GrantsOnly {
            shared.keeper = Keeper::with_evidence(feeds.clone(), read_fault != 2);
            shared
                .manifests
                .load(
                    &fc_swarm_provider::stores::manifests::FileRead::Bytes(
                        manifests.as_bytes().to_vec(),
                    ),
                    || fc_swarm_provider::stores::manifests::FileRead::Missing,
                )
                .unwrap();
            shared.stores_moved = true;
        }
        shared.manifests_read();
        let mut engine = Engine::new(Bounds::default(), shared, start != Start::FeedsOnly);
        let mut io = Fake {
            reads_saves: true,
            ..Fake::default()
        };
        // What the files held, kept for the next restart's read of them.
        io.feed_texts = self
            .world
            .io
            .feed_texts
            .last()
            .cloned()
            .into_iter()
            .collect();
        io.manifest_saves = self
            .world
            .io
            .manifest_saves
            .last()
            .cloned()
            .into_iter()
            .collect();
        // The feed store not known: what a read again finds, the file's.
        if read_fault == 2 {
            io.reloads = Some(feeds);
        }
        engine.begin(&mut io, self.now);
        self.world = World {
            vault: Arc::new(Mutex::new(vault)),
            engine,
            io,
            dir,
            refused,
        };
        self.start = start;
        self.mailbox.clear();
        self.waiting.clear();
        self.fetches.clear();
        self.responded.clear();
        self.found.clear();
        self.decide_before.clear();
        self.tokens.clear();
        self.holds.clear();
    }

    /// Time passes to `now`: everything due by then run, in order.
    fn pass_to(&mut self, now: u64) {
        self.now = now;
        let sent = self.world.io.sent.len();
        while let Some(due) = self.world.engine.next_due().filter(|due| *due <= self.now) {
            self.world
                .engine
                .tick(&mut self.world.io, due.max(1))
                .unwrap();
            if due == 0 {
                break;
            }
        }
        self.world
            .engine
            .tick(&mut self.world.io, self.now)
            .unwrap();
        self.collect_fetches(sent);
        self.settle_answers();
    }

    /// A signature's hold of `site` starts, and main asks for an identity
    /// of the site's made active (a change the hold defers): its Bee
    /// identity, or, every other hold, its own first key, so the site's
    /// signer changes between two owners over a run.
    fn hold(&mut self, site: &'static str, at: u64) {
        let hold = self.next_hold;
        self.next_hold += 1;
        self.log
            .push(format!("{at}: a signature holds {site} ({hold})"));
        if self.start != Start::GrantsOnly {
            self.world
                .engine
                .shared_mut()
                .keeper
                .hold(HoldId(hold), JsString::from(site));
            self.holds.push((hold, site));
            let params = if hold.is_multiple_of(2) {
                format!(
                    r#"{{"op":"activateIdentity","key":{{"string":"{site}"}},"identity_id":{{"string":"app-scoped:site:0"}}}}"#
                )
            } else {
                format!(
                    r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{site}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
                )
            };
            self.accept(
                ops::IDENTITIES,
                params,
                ops::Caller::Shell,
                Kind::Identity(site),
            );
        }
    }

    /// The hold at `index` ends.
    fn release(&mut self, index: usize, at: u64) {
        let (hold, _) = self.holds.remove(index);
        self.log.push(format!("{at}: hold {hold} ends"));
        let sent = self.world.io.sent.len();
        self.world
            .engine
            .release_hold(&mut self.world.io, HoldId(hold));
        self.world
            .engine
            .room(&mut self.world.io, self.now)
            .unwrap();
        self.collect_fetches(sent);
        self.settle_answers();
    }

    fn direct_grant(&mut self, site: &'static str, at: u64) {
        self.log
            .push(format!("{at}: main grants {site} feed access"));
        let params = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{site}"}}}}"#);
        self.accept(
            ops::IDENTITIES,
            params,
            ops::Caller::Shell,
            Kind::DirectGrant(site),
        );
    }

    fn direct_revoke(&mut self, site: &'static str, at: u64) {
        self.log
            .push(format!("{at}: the user revokes {site}'s feed access"));
        let params = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{site}"}}}}"#);
        self.accept(
            ops::IDENTITIES,
            params,
            ops::Caller::Chrome,
            Kind::DirectRevoke(site),
        );
    }

    fn check(&mut self, at: u64) {
        self.log
            .push(format!("{at}: main checks {}'s manifest", SITES[0]));
        self.accept(
            ops::MANIFEST,
            check_params(),
            ops::Caller::Shell,
            Kind::Check,
        );
    }

    fn decide(&mut self, token: Token, at: u64) {
        // Steered, now and then the sheet's document is gone (main's
        // `live: false`), by the step, so no draw is spent.
        let live = self.mode == Mode::Classic || at % 8 != 5;
        self.log.push(format!(
            "{at}: main allows a manifest{}",
            if live { "" } else { " (its document gone)" }
        ));
        let mut params = decide_params(&token.text);
        if !live {
            params = params.replace(r#""live":{"boolean":true}"#, r#""live":{"boolean":false}"#);
        }
        self.accept(
            ops::MANIFEST,
            params,
            ops::Caller::Shell,
            Kind::Decide {
                feeds: token.feeds,
                publish: token.publish,
                signing: token.signing,
            },
        );
    }

    fn manifest_disconnect(&mut self, at: u64) {
        self.log.push(format!(
            "{at}: the user disconnects {} by its manifest",
            SITES[0]
        ));
        let params = format!(
            r#"{{"op":"disconnect","origin":{{"string":"{}"}}}}"#,
            SITES[0]
        );
        self.accept(
            ops::MANIFEST,
            params,
            ops::Caller::Chrome,
            Kind::ManifestDisconnect,
        );
    }

    fn get(&mut self, site: &'static str, at: u64) {
        self.log
            .push(format!("{at}: main gets {site}'s manifest record"));
        self.accept(
            ops::MANIFEST,
            get_params(site),
            ops::Caller::Shell,
            Kind::Get,
        );
    }

    /// One random step.
    fn step(&mut self) {
        self.step += 1;
        self.owed_fault = false;
        self.faulted = false;
        self.refused_fault = false;
        match self.mode {
            Mode::Classic => self.classic_step(),
            Mode::Steered => self.steered_step(),
        }
        self.clear_faults();
        self.check_owned();
    }

    /// The classic step: its draws in the order the pinned seeds were
    /// found with.
    fn classic_step(&mut self) {
        // A one-shot failure for this step, now and then.
        let fault = if self.rng.one_in(6) {
            self.rng.below(6)
        } else {
            99
        };
        let saves = self.world.io.manifest_saves.len();
        match fault {
            0 => self.world.io.fail_saves_from = Some(saves + self.rng.below(2)),
            1 => self.world.io.fail_feeds = true,
            2 => self.world.io.feeds_not_durable = true,
            3 => FLUSH_FAILS.set(true),
            4 => {
                self.world.refused.store(true, Ordering::SeqCst);
                self.refused_fault = true;
            }
            5 => {
                self.world.shared().1.fail(true, false, false);
                self.owed_fault = true;
            }
            _ => {}
        }
        if fault != 99 {
            self.faulted = true;
            self.log.push(format!("{}: fault {fault}", self.step));
        }
        let choice = self.rng.below(20);
        let site = self.rng.site();
        let at = self.step;
        match choice {
            0 | 1 => {
                self.log.push(format!("{at}: page connects {site}"));
                self.on_loop(LoopAction::Connect, site);
            }
            2 | 3 => {
                self.log.push(format!("{at}: the user disconnects {site}"));
                self.on_loop(LoopAction::Disconnect, site);
            }
            4 => {
                let flag = if self.rng.one_in(2) {
                    "publish"
                } else {
                    "feeds"
                };
                self.log
                    .push(format!("{at}: page turns {site}'s {flag} on"));
                self.on_loop(LoopAction::FlagOn(flag), site);
            }
            5 => {
                let flag = if self.rng.one_in(2) {
                    "publish"
                } else {
                    "feeds"
                };
                self.log
                    .push(format!("{at}: the user turns {site}'s {flag} off"));
                self.on_loop(LoopAction::FlagOff(flag), site);
            }
            6 => self.direct_grant(site, at),
            7 => self.direct_revoke(site, at),
            8 | 9 => self.check(at),
            10 => {
                if let Some(token) = self.tokens.pop() {
                    self.decide(token, at);
                }
            }
            11 => self.manifest_disconnect(at),
            12 => self.get(site, at),
            13 => self.hold(site, at),
            14 => {
                if !self.holds.is_empty() {
                    let index = self.rng.below(self.holds.len());
                    self.release(index, at);
                }
            }
            15 => {
                self.log.push(format!("{at}: time passes"));
                let by = if self.rng.one_in(2) { 1_000 } else { 11_000 };
                self.pass_to(self.now + by);
            }
            16 => {
                self.log.push(format!("{at}: a fetch is answered"));
                self.answer_fetch();
            }
            17 => self.crash(at),
            _ => {
                self.log
                    .push(format!("{at}: the thread takes its next mail"));
                self.thread_step();
            }
        }
    }

    /// A crash, and the next start: now and then a split hello, after
    /// which a full one comes.
    fn crash(&mut self, at: u64) {
        let start = match self.rng.below(8) {
            0 => Start::GrantsOnly,
            1 => Start::FeedsOnly,
            _ => Start::Full,
        };
        let start = if self.start == Start::Full {
            start
        } else {
            Start::Full
        };
        self.log.push(format!("{at}: crash; restart {start:?}"));
        self.clear_faults();
        self.restart(start);
    }

    /// The requests waiting in the mailbox.
    fn queued(&self) -> usize {
        self.mailbox
            .iter()
            .filter(|mail| matches!(mail, Mail::Own { .. }))
            .count()
    }

    /// The site a related action is aimed at: the first, mostly.
    fn aim(&mut self) -> &'static str {
        if self.rng.below(4) < 3 {
            SITES[0]
        } else {
            self.rng.control()
        }
    }

    /// The steered step: per hundred draws, 34 serve the mailbox, 14
    /// answer a fetch, 6 check, 6 decide, 14 are the loop's changes, 6
    /// main's direct grants and revokes, 5 manifest disconnects and gets, 6
    /// holds, 7 time and 2 a crash; a draw with nothing to act on drawn
    /// again, and a backlog of requests served before more come.
    fn steered_step(&mut self) {
        let at = self.step;
        let mut choice = self.rng.below(100);
        if self.queued() > 4 && !self.rng.one_in(4) {
            choice = 0;
        }
        for _ in 0..4 {
            let possible = match choice {
                0..34 => !self.mailbox.is_empty(),
                34..48 => !self.fetches.is_empty(),
                54..60 => !self.tokens.is_empty(),
                _ => true,
            };
            if possible {
                break;
            }
            choice = self.rng.below(100);
        }
        match choice {
            0..34 => {
                self.log
                    .push(format!("{at}: the thread takes its next mail"));
                self.thread_step();
            }
            34..48 => {
                self.log.push(format!("{at}: a fetch is answered"));
                self.answer_fetch();
            }
            48..54 => self.check(at),
            54..60 => {
                // A fresh consent, mostly; now and then an older one.
                if !self.tokens.is_empty() {
                    let index = if self.rng.one_in(6) {
                        self.rng.below(self.tokens.len())
                    } else {
                        self.tokens.len() - 1
                    };
                    let token = self.tokens.remove(index);
                    self.decide(token, at);
                }
            }
            60..74 => {
                let site = self.aim();
                let flag = ["publish", "feeds", "signing"][self.rng.below(3)];
                let action = match self.rng.below(20) {
                    0..7 => LoopAction::Connect,
                    7..11 => LoopAction::Disconnect,
                    11..16 => LoopAction::FlagOn(flag),
                    _ => LoopAction::FlagOff(flag),
                };
                if self.episodes < 2 && self.rng.one_in(8) {
                    self.episodes += 1;
                    let fault = if self.rng.one_in(2) {
                        FLUSH_FAILS.set(true);
                        "its flush fails"
                    } else {
                        self.world.shared().1.fail(true, false, false);
                        self.owed_fault = true;
                        "the debts can't be written"
                    };
                    self.log.push(format!("{at}: fault for the loop: {fault}"));
                }
                self.log.push(format!("{at}: the loop's {action:?} {site}"));
                self.on_loop(action, site);
            }
            74..80 => {
                let site = self.aim();
                if self.rng.below(20) < 11 {
                    self.direct_grant(site, at);
                } else {
                    self.direct_revoke(site, at);
                }
            }
            80..85 => {
                if self.rng.one_in(2) {
                    self.manifest_disconnect(at);
                } else {
                    let site = self.aim();
                    self.get(site, at);
                }
            }
            85..91 => {
                if !self.holds.is_empty() && self.rng.one_in(2) {
                    let index = self.rng.below(self.holds.len());
                    self.release(index, at);
                } else {
                    let site = self.aim();
                    self.hold(site, at);
                }
            }
            91..98 => {
                // Just before, at or just after what is due next; or on.
                let due = self.world.engine.next_due().filter(|due| *due > self.now);
                let to = match (due, self.rng.below(5)) {
                    (Some(due), 0) => due.saturating_sub(1).max(self.now),
                    (Some(due), 1) => due,
                    (Some(due), 2) => due + 1,
                    (_, 3) => self.now + 11_000,
                    _ => self.now + 61_000,
                };
                self.log.push(format!("{at}: time passes to {to}"));
                self.pass_to(to);
            }
            _ => self.crash(at),
        }
    }

    fn clear_faults(&mut self) {
        self.world.io.fail_saves_from = None;
        self.world.io.fail_feeds = false;
        self.world.io.feeds_not_durable = false;
        FLUSH_FAILS.set(false);
        self.world.refused.store(false, Ordering::SeqCst);
        self.world.shared().1.fail(false, false, false);
    }

    /// The mailbox drained and the thread settled; steered, the holds
    /// ended and what is due run too.
    fn drain(&mut self) {
        self.log.push("drain".to_owned());
        self.draining = true;
        self.owed_fault = false;
        for _ in 0..64 {
            if self.mailbox.is_empty() {
                break;
            }
            self.thread_step();
            self.check_owned();
        }
        if self.mode == Mode::Classic {
            while !self.fetches.is_empty() {
                self.answer_fetch();
                self.check_owned();
            }
            // Past the draws the pinned seeds were found with: a check that
            // started behind another op sent its fetch later, where the
            // classic draw doesn't follow it, answered now; and time passes
            // to what is due, as the steered drain lets it. A request
            // waiting behind a detach that waits for its retry (a store's
            // write failed under an armed fault) is answered once the retry
            // runs, or at its own bound: classic seed 2036's `get`.
            for _ in 0..8 {
                let lost = self.lost_fetches();
                if !lost.is_empty() {
                    self.fetches.extend(lost);
                    while !self.fetches.is_empty() {
                        self.answer_fetch();
                        self.check_owned();
                    }
                    continue;
                }
                let Some(due) = self.world.engine.next_due() else {
                    break;
                };
                self.pass_to(due.max(self.now));
                self.check_owned();
            }
            self.finished();
            return;
        }
        while !self.holds.is_empty() {
            self.release(0, self.step);
            self.check_owned();
        }
        // Fetches and the mailbox in turn until both are idle (a first
        // miss sends the fallback, whose reply comes behind it: Codex's
        // ninth review), within a bound.
        for _ in 0..8 {
            if self.fetches.is_empty() && self.mailbox.is_empty() {
                break;
            }
            for _ in 0..16 {
                if self.fetches.is_empty() {
                    break;
                }
                self.answer_fetch();
                self.check_owned();
            }
            for _ in 0..64 {
                if self.mailbox.is_empty() {
                    break;
                }
                self.thread_step();
                self.check_owned();
            }
        }
        for _ in 0..8 {
            let Some(due) = self.world.engine.next_due() else {
                break;
            };
            self.pass_to(due.max(self.now));
            self.check_owned();
        }
        self.finished();
    }

    /// The fetches out for a check waiting that nothing follows.
    fn lost_fetches(&self) -> Vec<(u64, u64)> {
        self.world
            .io
            .sent
            .iter()
            .filter(|(fetch, method, ..)| {
                *method == "shell.swarm_manifest" && !self.responded.contains(fetch)
            })
            .filter_map(|(fetch, _, params, _)| {
                let check = params["for"].as_u64()?;
                matches!(self.waiting.get(&check), Some((Kind::Check, _)))
                    .then_some((check, *fetch))
            })
            .collect()
    }

    /// The drain concluded everything (Codex's tenth and eleventh reviews
    /// of #704): no fetch out (a first miss's fallback answered too), no
    /// mail, and no request unanswered but, classic, a held site's feed
    /// change; or the bounds it stopped at, and what they left.
    fn finished(&self) {
        let mut left = Vec::new();
        if !self.fetches.is_empty() {
            left.push(format!("fetches out {:?}", self.fetches));
        }
        if !self.mailbox.is_empty() {
            left.push(format!("{} mails", self.mailbox.len()));
        }
        // Classic leaves the holds be: only a change of a held site's feed
        // access may wait for one (Codex's eleventh review of #704).
        let held = |site: &str| self.holds.iter().any(|(_, s)| *s == site);
        let waiting: Vec<_> = self
            .waiting
            .iter()
            .filter(|(_, (kind, _))| match kind {
                Kind::Identity(site) | Kind::DirectGrant(site) | Kind::DirectRevoke(site) => {
                    self.mode == Mode::Steered || !held(site)
                }
                _ => true,
            })
            .map(|(id, (kind, _))| format!("{id}: {kind:?}"))
            .collect();
        if !waiting.is_empty() {
            left.push(format!("unanswered {waiting:?}"));
        }
        if !left.is_empty() {
            self.fail(&format!(
                "the drain stopped at its bounds with work left: {}",
                left.join("; ")
            ));
        }
    }
}

/// A read the OS fails while the hello loads the stores, restored as it
/// is dropped: the permission file (its read, and its rename aside), or
/// the debts' listing. Nothing where the platform has no such failure to
/// stage.
struct Unread {
    #[cfg(unix)]
    restore: Vec<(std::path::PathBuf, u32)>,
}

impl Unread {
    fn start(dir: &std::path::Path, fault: usize) -> Unread {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut restore = Vec::new();
            let mut set = |path: std::path::PathBuf, mode: u32| {
                if let Ok(meta) = std::fs::metadata(&path) {
                    restore.push((path.clone(), meta.permissions().mode()));
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                }
            };
            match fault {
                0 => {
                    set(dir.join("swarm-permissions.json"), 0o000);
                    set(dir.to_owned(), 0o555);
                }
                1 => set(dir.join(crate::grants::OWED_REVOKES_DIR), 0o000),
                _ => {}
            }
            Unread { restore }
        }
        #[cfg(not(unix))]
        {
            let _ = (dir, fault);
            Unread {}
        }
    }
}

impl Drop for Unread {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for (path, mode) in self.restore.drain(..).rev() {
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
            }
        }
    }
}

/// One seed's run of `steps` steps, a restart checked at every
/// `probe_every` removals.
fn explore(seed: u64, steps: usize, probe_every: u64, mode: Mode) {
    let mut run = Run::new(seed, probe_every, mode);
    for _ in 0..steps {
        run.step();
    }
    run.drain();
}

/// `jobs` run over a few threads (each its own files, and the fault hooks
/// each thread's own): the first failure's panic carried out.
fn run_all<T: Send + Copy>(jobs: &[T], job: impl Fn(T) + Sync) {
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, 8);
    let job = &job;
    std::thread::scope(|scope| {
        let runs: Vec<_> = (0..threads)
            .map(|n| {
                let chunk: Vec<T> = jobs.iter().copied().skip(n).step_by(threads).collect();
                scope.spawn(move || {
                    for one in chunk {
                        job(one);
                    }
                })
            })
            .collect();
        for run in runs {
            if let Err(panic) = run.join() {
                std::panic::resume_unwind(panic);
            }
        }
    });
}

/// `seeds` explored, `steps` steps each.
fn explore_all(seeds: &[u64], steps: usize, probe_every: u64, mode: Mode) {
    run_all(seeds, |seed| explore(seed, steps, probe_every, mode));
}

/// Seeds a failure was found with, kept as regression cases (classic).
/// 5040, 5514, 7150: an identity change replayed another change's journal,
/// then made its own feed grant in that journal's later order, over the
/// user's disconnect (`explored_a_replay_never_lends_its_order_to_the_change_that_ran_it`).
/// 2036: the classic drain let no time pass, so a `get` waiting behind a
/// disconnect's detach, itself waiting a second for its retry after a feed
/// store write failed, was left unanswered at the drain's bounds: the
/// harness's, not the engine's (`a_get_behind_a_waiting_detach_is_answered_by_its_retry_or_its_bound`).
const PINNED: &[u64] = &[2036, 5040, 5514, 7150];

/// The seeds run with the tests: the pinned ones, a classic sweep, a
/// steered sweep, and the templates.
#[test]
fn d17_orderings_hold_their_invariants() {
    explore_all(PINNED, 96, 1, Mode::Classic);
    let classic: Vec<u64> = (1..=200).collect();
    explore_all(&classic, 32, 3, Mode::Classic);
    let steered: Vec<u64> = (1000..1096).collect();
    explore_all(&steered, 64, 3, Mode::Steered);
    templates::run();
}

/// A longer sweep: `D17_EXPLORE_SEEDS=<n>` seeds from
/// `D17_EXPLORE_FROM` (default 1,000), each `D17_EXPLORE_STEPS` steps
/// (default 96), a restart checked at every removal, under both
/// schedulers (`D17_EXPLORE_MODE=classic` or `steered` for one).
#[test]
fn d17_orderings_hold_their_invariants_in_a_long_sweep() {
    let var = |name: &str| std::env::var(name).ok().and_then(|n| n.parse::<u64>().ok());
    let Some(count) = var("D17_EXPLORE_SEEDS") else {
        return;
    };
    let from = var("D17_EXPLORE_FROM").unwrap_or(1_000);
    let steps = var("D17_EXPLORE_STEPS").map_or(96, |n| usize::try_from(n).unwrap());
    let mode = std::env::var("D17_EXPLORE_MODE").unwrap_or_default();
    let seeds: Vec<u64> = (from..from + count).collect();
    if mode != "steered" {
        explore_all(&seeds, steps, 1, Mode::Classic);
    }
    if mode != "classic" {
        explore_all(&seeds, steps, 1, Mode::Steered);
    }
}

/// Codex's tenth review: the model keeps the user's own enables apart from
/// a decision's. The page connects; a manifest alone allows publish; a
/// check of a manifest that drops publish takes its owner. A publish rule
/// left on then, as a regression would leave it, is caught, as nothing of
/// the user's turned it on; with the rule off, nothing is.
#[test]
fn a_dropped_manifest_owner_with_its_rule_left_on_is_caught() {
    for lingering in [false, true] {
        let mut run = Run::new(1, 1, Mode::Classic);
        let site = SITES[0];
        let check = |run: &mut Run, step: u64, found: &'static str| {
            run.step = step;
            run.check(step);
            run.thread_step();
            let (check, fetch) = run.fetches.pop().expect("the check's fetch");
            run.respond(check, fetch, Some(found));
            run.check_owned();
        };
        run.step = 1;
        assert!(run.on_loop(LoopAction::Connect, site));
        check(&mut run, 2, MANIFEST);
        let token = run.tokens.pop().expect("a consent");
        run.step = 3;
        run.decide(token, 3);
        run.thread_step();
        run.check_owned();
        assert!(run.on(site, Access::Publish), "the allow made publish");
        assert!(run.owners.contains(&Access::Publish));
        check(&mut run, 4, FEEDS_MANIFEST);
        assert!(
            !run.record_owns(site).contains(&Access::Publish),
            "the check took publish's owner"
        );
        assert!(!run.on(site, Access::Publish), "and the rule");
        // The step's own check saw the owner go with the rule off; seen
        // again as a regression would leave it, the rule on.
        run.owners.insert(Access::Publish);
        let mut file = run.world.file();
        if lingering {
            file.set_flag(site, SwarmFlag::Publish, true);
        }
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run.check_owners(&file, &[]);
        }))
        .is_err();
        assert_eq!(caught, lingering, "a rule left on is caught, and only it");
    }
}

/// Codex's tenth review: a decision refused before it ran justifies
/// nothing. An allow behind an earlier check of its site ends `busy` at
/// its bound (the protocol's busy), and one while the site's identity
/// change waits for a hold ends `busy` typed, as a result: the model
/// credits neither with any enable, while an allow that ran is credited
/// with what it asked for, and as no enable of the user's.
#[test]
fn a_decision_refused_busy_justifies_nothing() {
    let site = SITES[0];
    let mut run = Run::new(1, 1, Mode::Classic);
    let refused = |run: &Run| {
        run.log
            .iter()
            .rev()
            .find(|line| line.contains("answered Decide"))
            .is_some_and(|line| line.ends_with("None") || line.contains("busy"))
    };
    run.step = 1;
    assert!(run.on_loop(LoopAction::Connect, site));
    run.step = 2;
    run.check(2);
    run.thread_step();
    let (check, fetch) = run.fetches.pop().expect("the check's fetch");
    run.respond(check, fetch, Some(MANIFEST));
    let token = run.tokens.pop().expect("a consent");
    // A second check, its fetch out; the allow waits behind it.
    run.step = 3;
    run.check(3);
    run.thread_step();
    let (check, fetch) = run.fetches.pop().expect("the second check's fetch");
    run.step = 4;
    run.decide(token, 4);
    run.thread_step();
    assert!(
        run.waiting
            .values()
            .any(|(kind, _)| matches!(kind, Kind::Decide { .. }))
    );
    run.pass_to(run.now + HOLD_WAIT_MS);
    assert!(refused(&run), "busy at its bound: {:#?}", run.log);
    assert_eq!(run.model.enabled.get(&(site, Access::Publish)), None);
    assert_eq!(run.model.enabled.get(&(site, Access::Connection)), Some(&1));
    // The check answers, and asks again; the site's identity change waits
    // for a hold, and the allow is refused `busy`, typed.
    run.respond(check, fetch, Some(MANIFEST));
    let token = run.tokens.pop().expect("a consent again");
    run.step = 5;
    run.hold(site, 5);
    run.thread_step();
    run.step = 6;
    run.decide(token.clone(), 6);
    run.thread_step();
    assert!(
        refused(&run),
        "busy while the identity waits: {:#?}",
        run.log
    );
    assert!(
        run.log
            .iter()
            .any(|line| line.contains(r#"[\"code\",{\"string\":\"busy\"}]"#)),
        "typed: {:#?}",
        run.log
    );
    assert_eq!(run.model.enabled.get(&(site, Access::Publish)), None);
    assert_eq!(run.model.enabled.get(&(site, Access::Connection)), Some(&1));
    // The hold ends; an allow that runs is credited.
    run.release(0, 7);
    run.step = 7;
    run.decide(token, 7);
    run.thread_step();
    assert!(!refused(&run), "{:#?}", run.log);
    assert_eq!(run.model.enabled.get(&(site, Access::Publish)), Some(&7));
    assert_eq!(run.model.user.get(&(site, Access::Publish)), None);
}

/// Which decision answers say it ran nothing (Codex's tenth review).
#[test]
fn a_decision_refused_before_it_ran_is_told_apart() {
    let busy = crate::swarm::wire::error_typed(&Failure::busy());
    assert!(decided_nothing(None));
    assert!(decided_nothing(Some(&busy)), "{busy}");
    assert!(decided_nothing(Some(
        r#"{"error_typed":{"object":[["message",{"string":"Another change of this site's Swarm feed access waits for a signature; try again"}],["code",{"string":"busy"}]]}}"#
    )));
    assert!(decided_nothing(Some(
        r#"{"error_typed":{"object":[["message",{"string":"Manifest consent expired"}]]}}"#
    )));
    assert!(decided_nothing(Some(
        r#"{"error_typed":{"object":[["message",{"string":"Manifest consent is stale"}]]}}"#
    )));
    // Main's `live: false`: the sheet's document gone, the token released.
    assert!(decided_nothing(Some(
        r#"{"result_typed":{"object":[["refused",{"boolean":true}]]}}"#
    )));
    assert!(!decided_nothing(Some(
        r#"{"error_typed":{"object":[["message",{"string":"full"}],["code",{"string":"store_full"}]]}}"#
    )));
    assert!(!decided_nothing(Some(
        r#"{"result_typed":{"object":[["allowed",{"boolean":true}]]}}"#
    )));
}

/// Codex's eleventh review: the drain's report covers every request left
/// unanswered, not only checks: a `Get` waiting with no mail and no fetch
/// fails it, under either scheduler; a held site's feed change waiting in
/// classic, which leaves the holds be, doesn't.
#[test]
fn the_drain_reports_any_request_left_unanswered() {
    for mode in [Mode::Classic, Mode::Steered] {
        let mut run = Run::new(1, 1, mode);
        run.finished();
        run.waiting.insert(99, (Kind::Get, 1));
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run.finished()));
        assert!(caught.is_err(), "{mode:?}: a Get left waiting");
    }
    let mut run = Run::new(1, 1, Mode::Classic);
    run.holds.push((1, SITES[1]));
    run.waiting.insert(99, (Kind::Identity(SITES[1]), 1));
    run.finished();
    run.waiting.insert(100, (Kind::Identity(SITES[2]), 1));
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run.finished()));
    assert!(caught.is_err(), "a site no hold holds");
}

/// Codex's eleventh review: a check after an allow ends what the allow made
/// only where the manifest it found no longer lists a capability that made
/// it; the shared feed grant stays while one of its makers is listed.
#[test]
fn a_check_ends_only_what_its_manifest_no_longer_makes() {
    let site = SITES[0];
    let mut model = Model::default();
    let made = Caps {
        feeds: true,
        publish: false,
        signing: true,
    };
    for access in [
        Access::Connection,
        Access::Feeds,
        Access::Signing,
        Access::FeedGrant,
    ] {
        model.allowed.insert((site, access), (5, made));
    }
    // A check accepted before the allow ends nothing.
    model.checked(site, 4, Caps::default());
    assert_eq!(model.standing_allowed().len(), 4);
    // Signing dropped: its rule goes, the grant and the connection stay.
    model.checked(site, 6, Caps::of(Some(FEEDS_MANIFEST)));
    let standing = model.standing_allowed();
    assert!(!standing.contains(&(site, Access::Signing)), "{standing:?}");
    for access in [Access::Connection, Access::Feeds, Access::FeedGrant] {
        assert!(
            standing.contains(&(site, access)),
            "{access:?}: {standing:?}"
        );
    }
    // Nothing found: the rest goes.
    model.checked(site, 7, Caps::of(None));
    assert!(model.standing_allowed().is_empty());
}

/// Codex's second look at #753, the explorer's negative controls: a grant
/// whose file drops the signer (memory keeping it), whose file holds no
/// field where the grant promised an explicit `null`, or whose stored owner
/// isn't the one the loop read, fails the exact check.
#[test]
fn the_exact_grant_check_catches_a_signer_lost_on_disk() {
    let owner = [0x22; 20];
    let entry = |signer: Option<fc_json::JsValue>| {
        let mut entry = fc_json::parse(
            r#"{"origin":"bzz://x","autoApprove":{"publish":false,"feeds":true,"signing":false}}"#,
        )
        .unwrap();
        if let Some(signer) = signer {
            entry.set(fc_approval::stores::FEEDS_SIGNER, signer);
        }
        Some(entry)
    };
    let owned = || {
        entry(Some(fc_json::JsValue::string(
            fc_approval::stores::signer_text(&owner),
        )))
    };
    let granted = |bound, memory, file| Granted {
        site: "bzz://x".to_owned(),
        flag: SwarmFlag::Feeds,
        bound,
        memory,
        file,
    };
    assert!(granted_matches(&granted(Some(Some(owner)), owned(), owned())).is_ok());
    // The signer dropped on disk alone, or made null there.
    assert!(granted_matches(&granted(Some(Some(owner)), owned(), entry(None))).is_err());
    assert!(
        granted_matches(&granted(
            Some(Some(owner)),
            owned(),
            entry(Some(fc_json::JsValue::Null))
        ))
        .is_err()
    );
    // An explicit null promised, the field absent instead.
    let null = || entry(Some(fc_json::JsValue::Null));
    assert!(granted_matches(&granted(Some(None), null(), null())).is_ok());
    assert!(granted_matches(&granted(Some(None), null(), entry(None))).is_err());
    // Another owner stored.
    assert!(granted_matches(&granted(Some(Some([0x33; 20])), owned(), owned())).is_err());
    // Main writes the feed store: the flag alone.
    assert!(granted_matches(&granted(None, entry(None), entry(None))).is_ok());
}

/// The other control: a regrant over a prior owner records the new owner,
/// in memory and on disk, for either rule, and the exact check tells it
/// from the old one. The site starts on the Bee wallet, then its own first
/// key is made active (the explorer's two-owner fixture).
#[test]
fn a_regrant_over_a_prior_owner_records_the_new_one() {
    for flag in ["feeds", "signing"] {
        let mut world = World::new(START_RECORDS, feeds_with(true));
        world.engine.shared_mut().sync();
        let site = SITES[0];
        let grants = Arc::clone(&world.engine.shared_mut().grants);
        let (made, _, _) = loop_action(&world.vault, &grants, LoopAction::Connect, site);
        assert_eq!(made, Made::Yes);
        let (_, _, first) = loop_action(&world.vault, &grants, LoopAction::FlagOn(flag), site);
        let first = first.expect("granted");
        granted_matches(&first).unwrap();
        let Some(Some(bee)) = first.bound else {
            panic!("{flag}: the Bee wallet's owner");
        };
        let params = format!(
            r#"{{"op":"activateIdentity","key":{{"string":"{site}"}},"identity_id":{{"string":"app-scoped:site:0"}}}}"#
        );
        let admitted = world.accept_for(ops::IDENTITIES);
        world.deliver_as(1, ops::IDENTITIES, &params, admitted, ops::Caller::Shell);
        world.engine.shared_mut().sync();
        let (_, _, again) = loop_action(&world.vault, &grants, LoopAction::FlagOn(flag), site);
        let again = again.expect("granted again");
        granted_matches(&again).unwrap();
        let Some(Some(site_key)) = again.bound else {
            panic!("{flag}: the site key's owner");
        };
        assert_ne!(site_key, bee, "{flag}: two owners");
        // The old owner is told apart from the new one.
        let stale = Granted {
            bound: Some(Some(bee)),
            ..again.clone()
        };
        assert!(granted_matches(&stale).is_err(), "{flag}");
    }
}

/// Codex's fourth look at #753: a fixture's rule that binds no signer
/// records no owner for the step checks. Fixture 0 starts on the Bee
/// wallet and turns on only publish, so the run knows no owner of the
/// site's yet. The site key is then made active, and the page turns feeds
/// and then signing on for it, with no decision. The second save leaving
/// the earlier rule's `feedsSigner` on disk as Bee's owner (memory right;
/// done here to the file as that save left it, before anything else runs)
/// passes both grants' exact checks, each of the flag it turned on, and
/// fails the step's check: Bee's owner is no owner this run recorded for
/// the site. Untouched, the step's check passes.
#[test]
fn a_fixtures_publish_rule_records_no_owner_for_the_step_checks() {
    for tamper in [false, true] {
        let site = SITES[0];
        let mut run = Run::from_fixture(Rng::new(1), 1, 1, Mode::Steered, Some(0));
        assert!(run.signers.is_empty(), "publish binds no signer");
        run.world.engine.shared_mut().sync();
        let Some(Some(bee)) = bound_now(&run.world.vault, site) else {
            panic!("the Bee wallet's owner");
        };
        let params = format!(
            r#"{{"op":"activateIdentity","key":{{"string":"{site}"}},"identity_id":{{"string":"app-scoped:site:0"}}}}"#
        );
        let admitted = run.world.accept_for(ops::IDENTITIES);
        run.world
            .deliver_as(1, ops::IDENTITIES, &params, admitted, ops::Caller::Shell);
        run.world.engine.shared_mut().sync();
        let Some(Some(site_key)) = bound_now(&run.world.vault, site) else {
            panic!("the site key's owner");
        };
        assert_ne!(site_key, bee);
        let grants = Arc::clone(&run.world.engine.shared_mut().grants);
        for flag in ["feeds", "signing"] {
            let (made, _, granted) =
                loop_action(&run.world.vault, &grants, LoopAction::FlagOn(flag), site);
            assert_eq!(made, Made::Yes, "{flag}");
            let granted = granted.expect("granted");
            granted_matches(&granted).unwrap();
            run.loop_made(LoopAction::FlagOn(flag), site, 1, made, Some(granted));
        }
        assert_eq!(
            run.signers.get(site),
            Some(&BTreeSet::from([site_key])),
            "the grants' owner alone"
        );
        if tamper {
            let path = run.world.dir.path().join("swarm-permissions.json");
            let text = std::fs::read_to_string(&path).unwrap();
            let mut file: serde_json::Value = serde_json::from_str(&text).unwrap();
            let mut changed = 0;
            fn feeds_signer_to(value: &mut serde_json::Value, owner: &str, changed: &mut usize) {
                match value {
                    serde_json::Value::Object(map) => {
                        if let Some(signer) = map.get_mut(fc_approval::stores::FEEDS_SIGNER) {
                            *signer = serde_json::Value::String(owner.to_owned());
                            *changed += 1;
                        }
                        for value in map.values_mut() {
                            feeds_signer_to(value, owner, changed);
                        }
                    }
                    serde_json::Value::Array(values) => {
                        for value in values {
                            feeds_signer_to(value, owner, changed);
                        }
                    }
                    _ => {}
                }
            }
            feeds_signer_to(
                &mut file,
                &fc_approval::stores::signer_text(&bee),
                &mut changed,
            );
            assert_eq!(changed, 1, "the one feed rule's signer");
            std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
            assert_eq!(
                run.world.file().rule_signer(site, SwarmFlag::Feeds),
                Some(RuleSigner::Owner(bee)),
                "Bee's owner on disk"
            );
        }
        let file = run.world.file();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run.check_signers(&file);
        }));
        assert_eq!(
            caught.is_err(),
            tamper,
            "Bee's owner is caught, and only it"
        );
    }
}
