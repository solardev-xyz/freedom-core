//! A seeded exploration of D17's orderings (design 0015): random sequences
//! of the user's changes through the event loop's real approval path,
//! main's direct feed grants and revokes, manifest checks, decisions and
//! disconnects (their fetches answered in any order), SW-1's holds started,
//! released and run out, one-shot failed or unflushed writes of each store,
//! and crashes, restarted from the files (now and then as a split hello).
//! The swarm thread's mailbox is modelled as the loop fills it: each
//! request numbered as the loop accepts it, the loop's change reports after
//! the reply, a request held for the writer's room while later reports go
//! on.
//!
//! After every step two invariants hold:
//!
//! - **Revoke.** After a successful revoke or disconnect, that access is
//!   off: in memory, in the files (a feed grant off on disk, or owed there),
//!   and after a restart from them.
//! - **Ownership.** No access the user removed is on again by anything
//!   decided before the removal: what is on was turned on by the user, or
//!   by a decision accepted, after the last removal.
//!
//! A fixed set of seeds runs with the tests; `D17_EXPLORE_SEEDS=<n>` runs
//! `n` more (and `D17_EXPLORE_FROM=<seed>` starts them there), for a long
//! sweep. A failure names its seed and steps; every one found is a bug, and
//! its seed is pinned below.

use std::collections::{BTreeMap, VecDeque};

use super::*;
use crate::grants::FLUSH_FAILS;
use fc_swarm_provider::machine::keeper::HoldId;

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
}

/// What a projection is to the invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Access {
    Connection,
    Publish,
    Feeds,
    FeedGrant,
}

const ALL: [Access; 4] = [
    Access::Connection,
    Access::Publish,
    Access::Feeds,
    Access::FeedGrant,
];

/// A request the loop accepted, in the swarm thread's mailbox.
#[derive(Debug, Clone)]
enum Kind {
    DirectGrant(&'static str),
    DirectRevoke(&'static str),
    Check,
    Decide,
    ManifestDisconnect,
    Get,
    Identity,
}

#[derive(Debug)]
enum Mail {
    Own {
        id: u64,
        method: &'static str,
        params: String,
        caller: ops::Caller,
        admitted: Option<u64>,
        accepted: u64,
        kind: Kind,
    },
    Change(SwarmChange),
    Settle,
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

/// The run's model of the user's changes and the decisions.
#[derive(Default)]
struct Model {
    /// When each access was last removed by the user, per site.
    removed: BTreeMap<(&'static str, Access), u64>,
    /// When the user last turned it on.
    enabled: BTreeMap<(&'static str, Access), u64>,
    /// When the last manifest decision for the site was accepted.
    decided: BTreeMap<&'static str, u64>,
}

impl Model {
    fn remove(&mut self, site: &'static str, accesses: &[Access], at: u64) {
        for access in accesses {
            self.removed.insert((site, *access), at);
        }
    }

    fn enable(&mut self, site: &'static str, access: Access, at: u64) {
        let slot = self.enabled.entry((site, access)).or_default();
        *slot = (*slot).max(at);
    }

    fn decide(&mut self, site: &'static str, at: u64) {
        let slot = self.decided.entry(site).or_default();
        *slot = (*slot).max(at);
    }

    /// Whether `access` being on for `site` is owned by something after
    /// its last removal.
    fn owned(&self, site: &'static str, access: Access) -> bool {
        let Some(removed) = self.removed.get(&(site, access)) else {
            return true;
        };
        let user = self.enabled.get(&(site, access)).copied().unwrap_or(0);
        let decided = self.decided.get(site).copied().unwrap_or(0);
        user.max(decided) > *removed
    }
}

/// The feed store the run starts with: each site on the Bee wallet, its
/// grant off.
fn start_feeds() -> FeedStore {
    let entry = |key: &str| {
        format!(
            r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":false,"grantedAt":1,"feeds":{{}}}}"#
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

/// One run of the exploration.
struct Run {
    rng: Rng,
    seed: u64,
    world: World,
    start: Start,
    model: Model,
    mailbox: VecDeque<Mail>,
    /// Requests run and not answered yet (a check out for its fetch, a
    /// change waiting for a hold): their kind and when they were accepted.
    waiting: BTreeMap<u64, (Kind, u64)>,
    /// A check's fetch out: the check's ID, the fetch's.
    fetches: Vec<(u64, u64)>,
    /// Consent tokens a check answered.
    tokens: Vec<String>,
    /// Holds started, by ID.
    holds: Vec<u64>,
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
}

impl Run {
    fn new(seed: u64, probe_every: u64) -> Run {
        Run {
            rng: Rng::new(seed),
            seed,
            world: World::new(START_RECORDS, start_feeds()),
            start: Start::Full,
            model: Model::default(),
            mailbox: VecDeque::new(),
            waiting: BTreeMap::new(),
            fetches: Vec::new(),
            tokens: Vec::new(),
            holds: Vec::new(),
            next_id: 10,
            next_hold: 1,
            now: 0,
            step: 0,
            log: Vec::new(),
            probe_every,
            removals: 0,
        }
    }

    fn fail(&self, what: &str) -> ! {
        panic!(
            "seed {} step {}: {what}\nsteps:\n{}",
            self.seed,
            self.step,
            self.log.join("\n")
        );
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The loop's request: whether it answered success, and what it
    /// reported for the swarm thread, put in its mailbox.
    fn on_loop(&mut self, method: &str, params: &serde_json::Value, context: &Context) -> bool {
        if self.start == Start::FeedsOnly {
            return false;
        }
        let out = loop_request(&self.world.vault, method, params, context);
        let mut ok = true;
        for out in out {
            match out {
                Out::Send(payload) => {
                    let sent: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                    if sent.get("error").is_some() {
                        ok = false;
                    }
                }
                Out::SwarmChange(change) => self.mailbox.push_back(Mail::Change(change)),
                Out::SwarmSettle => self.mailbox.push_back(Mail::Settle),
                _ => {}
            }
        }
        ok
    }

    /// A request from main or the chrome the loop accepts: numbered, into
    /// the mailbox.
    fn accept(&mut self, method: &'static str, params: String, caller: ops::Caller, kind: Kind) {
        let id = self.id();
        let admitted = self.world.accept_for(method);
        self.mailbox.push_back(Mail::Own {
            id,
            method,
            params,
            caller,
            admitted,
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
            self.world
                .engine
                .vaulted(&mut self.world.io, self.now, tag, answer)
                .unwrap();
        }
        let answered: Vec<(u64, Answer)> = std::mem::take(&mut self.world.io.answers);
        for (id, answer) in answered {
            let text = match &answer {
                Answer::Result(text) => Some(text.clone()),
                _ => None,
            };
            if let Some((kind, accepted)) = self.waiting.remove(&id) {
                self.answered(kind, accepted, text);
            }
            self.world
                .engine
                .written(&mut self.world.io, self.now, id)
                .unwrap();
        }
    }

    /// Request `kind`, accepted at `accepted`, answered (`None`: an error).
    fn answered(&mut self, kind: Kind, accepted: u64, text: Option<String>) {
        let ok = text
            .as_ref()
            .is_some_and(|text| !text.contains("error_typed"));
        self.log.push(format!(
            "    answered {kind:?} (accepted {accepted}): {text:?}"
        ));
        match kind {
            Kind::DirectGrant(site) if ok => self.model.enable(site, Access::FeedGrant, accepted),
            Kind::DirectRevoke(site)
                if text.as_deref() == Some(r#"{"result_typed":{"boolean":true}}"#) =>
            {
                self.model.remove(site, &[Access::FeedGrant], accepted);
                self.check_removed(site, &[Access::FeedGrant]);
            }
            // A decision may have made what it made whatever it answered.
            Kind::Decide => self.model.decide(SITES[0], accepted),
            Kind::ManifestDisconnect
                if text.as_deref() == Some(r#"{"result_typed":{"boolean":true}}"#) =>
            {
                self.model.remove(SITES[0], &ALL, accepted);
                self.check_removed(SITES[0], &ALL);
            }
            Kind::Check => {
                if let Some(token) = text
                    .as_deref()
                    .and_then(|text| text.split(r#"["token",{"string":""#).nth(1))
                    .and_then(|rest| rest.split('"').next())
                {
                    self.tokens.push(token.to_owned());
                }
            }
            _ => {}
        }
    }

    /// The thread takes its next mail: in order, or (a request held for
    /// the writer's room) the next change report first.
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
        match mail {
            Mail::Change(change) => self
                .world
                .engine
                .grant_changed(
                    &mut self.world.io,
                    self.now,
                    &change.key,
                    change.projection,
                    change.since,
                    change.narrowed,
                )
                .unwrap(),
            Mail::Settle => self
                .world
                .engine
                .grants_behind(&mut self.world.io, self.now)
                .unwrap(),
            Mail::Own {
                id,
                method,
                params,
                caller,
                admitted,
                accepted,
                kind,
            } => {
                let sent = self.world.io.sent.len();
                self.world
                    .engine
                    .op_numbered(
                        &mut self.world.io,
                        self.now,
                        id,
                        method,
                        Some(&params),
                        caller,
                        admitted,
                    )
                    .unwrap();
                if matches!(kind, Kind::Check) && self.world.io.sent.len() > sent {
                    let (fetch, method, _) = self.world.io.last();
                    if method == "shell.swarm_manifest" {
                        self.fetches.push((id, fetch));
                    }
                }
                self.waiting.insert(id, (kind, accepted));
            }
        }
        self.settle_answers();
    }

    /// An outstanding check's fetch answered.
    fn answer_fetch(&mut self) {
        if self.fetches.is_empty() {
            return;
        }
        let (check, fetch) = self.fetches.remove(self.rng.below(self.fetches.len()));
        let found = FOUND[self.rng.below(FOUND.len())];
        self.log.push(format!(
            "    check {check}'s fetch finds {}",
            found.map_or("nothing", |_| "a manifest")
        ));
        let reply = |found: Option<&str>| match found {
            Some(manifest) => serde_json::json!({
                "status": 200,
                "body_base64": fc_swarm_provider::value::encode_base64(first_file(manifest).as_bytes()),
            }),
            None => serde_json::json!({ "status": 404, "body_base64": "" }),
        };
        let sent = self.world.io.sent.len();
        self.world
            .engine
            .response(
                &mut self.world.io,
                self.now,
                fetch,
                Ok(&reply(found).to_string()),
            )
            .unwrap();
        if found.is_none() && self.world.io.sent.len() > sent {
            let (second, method, _) = self.world.io.last();
            if method == "shell.swarm_manifest" {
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
        self.settle_answers();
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
        }
    }

    /// Ownership: nothing on that the user removed after what turned it
    /// on.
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
    }

    /// Revoke: `accesses` of `site` just removed with success are off, in
    /// memory, in the files, and after a restart from them.
    fn check_removed(&mut self, site: &'static str, accesses: &[Access]) {
        // What the user (or a decision) turned on again after the removal
        // came stands: a removal the thread makes was accepted before.
        let accesses: Vec<Access> = accesses
            .iter()
            .copied()
            .filter(|access| !self.model.owned(site, *access))
            .collect();
        let accesses = &accesses[..];
        for access in accesses {
            if self.on(site, *access) {
                self.fail(&format!(
                    "{site}'s {access:?} on in memory after its removal"
                ));
            }
        }
        let file = self.world.file();
        let key = JsString::from(site);
        for access in accesses {
            let on = match access {
                Access::Connection => self.start != Start::FeedsOnly && file.entry(site).is_some(),
                Access::Publish => {
                    self.start != Start::FeedsOnly && file.flag(site, SwarmFlag::Publish)
                }
                Access::Feeds => {
                    self.start != Start::FeedsOnly && file.flag(site, SwarmFlag::Feeds)
                }
                Access::FeedGrant => {
                    durable_feeds(&self.world.io, &start_feeds()).feed_granted_on_file(&key)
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
            durable_feeds(&self.world.io, &start_feeds()),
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
            .unwrap_or_else(|| START_RECORDS.to_owned())
    }

    /// The process crashes, and starts again from the files: `start` the
    /// way the hello moves the stores.
    fn restart(&mut self, start: Start) {
        let manifests = self.manifests_on_disk();
        let feeds = durable_feeds(&self.world.io, &start_feeds());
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
            shared.grants_writer = Some(Box::new(Refusing {
                file: GrantsFile { file },
                refused: Arc::clone(&refused),
            }));
        }
        if start != Start::GrantsOnly {
            shared.keeper = Keeper::with_evidence(feeds.clone(), read_fault != 2);
            shared
                .manifests
                .load(Some(manifests.as_bytes()), || None)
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
        self.tokens.clear();
        self.holds.clear();
    }

    /// One random step.
    fn step(&mut self) {
        self.step += 1;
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
            4 => self.world.refused.store(true, Ordering::SeqCst),
            5 => self.world.shared().1.fail(true, false, false),
            _ => {}
        }
        if fault != 99 {
            self.log.push(format!("{}: fault {fault}", self.step));
        }
        let choice = self.rng.below(20);
        let site = self.rng.site();
        let at = self.step;
        match choice {
            0 | 1 => {
                self.log.push(format!("{at}: page connects {site}"));
                let ok = self.on_loop(
                    "approval.grant",
                    &grant(serde_json::json!({ "op": "connect" })),
                    &page(site),
                );
                if ok {
                    self.model.enable(site, Access::Connection, at);
                }
            }
            2 | 3 => {
                self.log.push(format!("{at}: the user disconnects {site}"));
                // A site with no entry: the disconnect removes nothing, and
                // owes nothing (a feed grant main gave it stands).
                let connected = self.on(site, Access::Connection);
                let ok = connected
                    && self.on_loop(
                        "approval.revoke",
                        &revoke(site, serde_json::json!("grant")),
                        &Context::chrome(),
                    );
                if ok {
                    self.model.remove(site, &ALL, at);
                    self.clear_faults();
                    self.check_removed(site, &ALL);
                }
            }
            4 => {
                let flag = if self.rng.one_in(2) {
                    "publish"
                } else {
                    "feeds"
                };
                self.log
                    .push(format!("{at}: page turns {site}'s {flag} on"));
                let ok = self.on_loop(
                    "approval.grant",
                    &grant(serde_json::json!({ "op": "flag", "flag": flag })),
                    &page(site),
                );
                if ok {
                    let access = if flag == "publish" {
                        Access::Publish
                    } else {
                        Access::Feeds
                    };
                    self.model.enable(site, access, at);
                }
            }
            5 => {
                let flag = if self.rng.one_in(2) {
                    "publish"
                } else {
                    "feeds"
                };
                self.log
                    .push(format!("{at}: the user turns {site}'s {flag} off"));
                let connected = self.on(site, Access::Connection);
                let ok = connected
                    && self.on_loop(
                        "approval.revoke",
                        &revoke(site, serde_json::json!({ "flag": flag })),
                        &Context::chrome(),
                    );
                if ok {
                    let access = if flag == "publish" {
                        Access::Publish
                    } else {
                        Access::Feeds
                    };
                    self.model.remove(site, &[access], at);
                    self.clear_faults();
                    self.check_removed(site, &[access]);
                }
            }
            6 => {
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
            7 => {
                self.log
                    .push(format!("{at}: the user revokes {site}'s feed access"));
                let params =
                    format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{site}"}}}}"#);
                self.accept(
                    ops::IDENTITIES,
                    params,
                    ops::Caller::Chrome,
                    Kind::DirectRevoke(site),
                );
            }
            8 | 9 => {
                self.log
                    .push(format!("{at}: main checks {}'s manifest", SITES[0]));
                self.accept(
                    ops::MANIFEST,
                    check_params(),
                    ops::Caller::Shell,
                    Kind::Check,
                );
            }
            10 => {
                if let Some(token) = self.tokens.pop() {
                    self.log.push(format!("{at}: main allows a manifest"));
                    self.accept(
                        ops::MANIFEST,
                        decide_params(&token),
                        ops::Caller::Shell,
                        Kind::Decide,
                    );
                }
            }
            11 => {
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
            12 => {
                self.log
                    .push(format!("{at}: main gets {site}'s manifest record"));
                self.accept(
                    ops::MANIFEST,
                    get_params(site),
                    ops::Caller::Shell,
                    Kind::Get,
                );
            }
            13 => {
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
                    self.holds.push(hold);
                    let params = format!(
                        r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{site}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
                    );
                    self.accept(ops::IDENTITIES, params, ops::Caller::Shell, Kind::Identity);
                }
            }
            14 => {
                if !self.holds.is_empty() {
                    let hold = self.holds.remove(self.rng.below(self.holds.len()));
                    self.log.push(format!("{at}: hold {hold} ends"));
                    self.world
                        .engine
                        .release_hold(&mut self.world.io, HoldId(hold));
                    self.world
                        .engine
                        .room(&mut self.world.io, self.now)
                        .unwrap();
                    self.settle_answers();
                }
            }
            15 => {
                self.log.push(format!("{at}: time passes"));
                self.now += if self.rng.one_in(2) { 1_000 } else { 11_000 };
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
                self.settle_answers();
            }
            16 => {
                self.log.push(format!("{at}: a fetch is answered"));
                self.answer_fetch();
            }
            17 => {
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
            _ => {
                self.log
                    .push(format!("{at}: the thread takes its next mail"));
                self.thread_step();
            }
        }
        self.clear_faults();
        self.check_owned();
    }

    fn clear_faults(&mut self) {
        self.world.io.fail_saves_from = None;
        self.world.io.fail_feeds = false;
        self.world.io.feeds_not_durable = false;
        FLUSH_FAILS.set(false);
        self.world.refused.store(false, Ordering::SeqCst);
        self.world.shared().1.fail(false, false, false);
    }

    /// The mailbox drained and the thread settled.
    fn drain(&mut self) {
        self.log.push("drain".to_owned());
        for _ in 0..64 {
            if self.mailbox.is_empty() {
                break;
            }
            self.thread_step();
            self.check_owned();
        }
        while !self.fetches.is_empty() {
            self.answer_fetch();
            self.check_owned();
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

/// `from`'s files copied into `to`, one level of directories deep.
fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let target = to.join(entry.file_name());
        if path.is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            for inner in std::fs::read_dir(&path).unwrap() {
                let inner = inner.unwrap();
                if inner.path().is_file() {
                    std::fs::copy(inner.path(), target.join(inner.file_name())).unwrap();
                }
            }
        } else if path.is_file() {
            std::fs::copy(&path, &target).unwrap();
        }
    }
}

/// One seed's run of `steps` steps, a restart checked at every
/// `probe_every` removals.
fn explore(seed: u64, steps: usize, probe_every: u64) {
    let mut run = Run::new(seed, probe_every);
    for _ in 0..steps {
        run.step();
    }
    run.drain();
}

/// `seeds` explored over a few threads (each run its own files, and the
/// fault hooks each thread's own), `steps` steps each: the first failure's
/// panic, with its seed, carried out.
fn explore_all(seeds: Vec<u64>, steps: usize, probe_every: u64) {
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, 8);
    let chunks: Vec<Vec<u64>> = (0..threads)
        .map(|n| seeds.iter().copied().skip(n).step_by(threads).collect())
        .collect();
    std::thread::scope(|scope| {
        let runs: Vec<_> = chunks
            .into_iter()
            .map(|chunk| {
                scope.spawn(move || {
                    for seed in chunk {
                        explore(seed, steps, probe_every);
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

/// Seeds a failure was found with, kept as regression cases.
/// 5040, 5514, 7150: an identity change replayed another change's journal,
/// then made its own feed grant in that journal's later order, over the
/// user's disconnect (`explored_a_replay_never_lends_its_order_to_the_change_that_ran_it`).
const PINNED: &[u64] = &[5040, 5514, 7150];

/// The seeds run with the tests: the pinned ones, and a fixed sweep.
#[test]
fn d17_orderings_hold_their_invariants() {
    explore_all(PINNED.to_vec(), 96, 1);
    explore_all((1..=300).collect(), 32, 3);
}

/// A longer sweep: `D17_EXPLORE_SEEDS=<n>` seeds from
/// `D17_EXPLORE_FROM` (default 1,000), each 96 steps, a restart checked
/// at every removal.
#[test]
fn d17_orderings_hold_their_invariants_in_a_long_sweep() {
    let Some(count) = std::env::var("D17_EXPLORE_SEEDS")
        .ok()
        .and_then(|n| n.parse::<u64>().ok())
    else {
        return;
    };
    let from = std::env::var("D17_EXPLORE_FROM")
        .ok()
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(1_000);
    explore_all((from..from + count).collect(), 96, 1);
}
