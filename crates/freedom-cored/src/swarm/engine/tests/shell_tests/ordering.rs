//! D17's order of a user's change of the Swarm grants against the swarm
//! thread's queued work (design 0015): a manifest journal decided before
//! the change and replayed after it, a check whose fetch is out while the
//! store changes, and a crash between a disconnect's journal and its
//! commit. Each runs the event loop's own path (the vault's approvals,
//! writing `swarm-permissions.json` in a temporary directory) and the swarm
//! thread's (the engine, writing the grants to that file), and reads the
//! file back as the next start does.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::approvals::SwarmChange;
use crate::grants::Grants;
use crate::swarm::thread::GrantsFile;
use crate::vault::{Out, Vault};
use fc_approval::stores::StoreKind;
use fc_protocol::message::{CallerKind, Context};
use fc_swarm_provider::machine::keeper::Keeper;
use fc_swarm_provider::stores::feeds::FeedStore;
use fc_swarm_provider::stores::manifests::Capability;

/// The swarm thread's writer of the Swarm grants over their file, whose
/// writes are refused while `refused` is set, changing nothing, as one past
/// the file's bound is.
struct Refusing {
    file: GrantsFile,
    refused: Arc<AtomicBool>,
}

impl GrantsWriter for Refusing {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        if self.refused.load(Ordering::SeqCst) {
            return GrantWritten {
                effect: GrantEffect::Unchanged,
                error: Some(JsString::from("The Swarm grants could not be written")),
            };
        }
        self.file.write(grants, change)
    }

    fn settle(&mut self, grants: &Mutex<SwarmStore>) -> Option<JsString> {
        self.file.settle(grants)
    }

    fn behind(&self) -> bool {
        self.file.behind()
    }
}

/// An engine whose stores have moved, over the event loop's Swarm grants
/// (`handle`, whose file `file` they write), its feed store `feeds` and its
/// manifest store read from `records`, as the swarm thread starts.
fn engine_over(
    handle: Arc<Mutex<SwarmStore>>,
    file: crate::grants::SwarmFile,
    records: &str,
    feeds: FeedStore,
    refused: &Arc<AtomicBool>,
) -> Engine {
    let mut shared = Shared::new(handle, Bindings::default());
    shared.stores_moved = true;
    shared.connects = file.connects.clone();
    shared.watch = file.watch.clone();
    shared.grants_writer = Some(Box::new(Refusing {
        file: GrantsFile { file },
        refused: Arc::clone(refused),
    }));
    shared.keeper = Keeper::new(feeds);
    shared
        .manifests
        .load(Some(records.as_bytes()), || None)
        .unwrap();
    shared.manifests_read();
    Engine::new(Bounds::default(), shared, true)
}

/// The event loop's vault, its Swarm grants moved to a file under `dir`,
/// and the swarm thread's engine over them.
struct World {
    vault: Vault,
    engine: Engine,
    io: Fake,
    dir: tempfile::TempDir,
    /// The engine's grant writes are refused while set.
    refused: Arc<AtomicBool>,
}

impl World {
    fn new(records: &str, feeds: FeedStore) -> World {
        let mut vault = crate::vault::tests::unlocked();
        let dir = tempfile::tempdir().unwrap();
        vault.configure_grants(dir.path().to_owned(), vec![StoreKind::Swarm]);
        let refused = Arc::new(AtomicBool::new(false));
        // The vault's own grants, which the engine shares (D2).
        let (handle, file) = vault.swarm_grants();
        let engine = engine_over(handle, file.unwrap(), records, feeds, &refused);
        World {
            vault,
            engine,
            io: Fake {
                reads_saves: true,
                ..Fake::default()
            },
            dir,
            refused,
        }
    }

    /// `method` through the vault, as the event loop runs it for `context`:
    /// it succeeds; the user's Swarm changes it reports, which the loop
    /// sends the swarm thread after the answer.
    fn approve(
        &mut self,
        method: &str,
        params: &serde_json::Value,
        context: &Context,
    ) -> Vec<SwarmChange> {
        let out = self
            .vault
            .request(1, method, Some(&params.to_string()), context);
        let mut changes = Vec::new();
        for out in out {
            match out {
                Out::Send(payload) => {
                    let sent: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                    assert!(sent.get("error").is_none(), "{method}: {sent}");
                }
                Out::SwarmChange(change) => changes.push(change),
                _ => {}
            }
        }
        changes
    }

    /// The loop's changes, sent to the swarm thread as `serve` sends them.
    fn send(&mut self, changes: Vec<SwarmChange>) {
        for change in changes {
            self.engine
                .grant_changed(
                    &mut self.io,
                    0,
                    &change.key,
                    change.projection,
                    change.since,
                    change.narrowed,
                )
                .unwrap();
        }
    }

    /// Request `id`, `swarm.manifest` `params` from main: its answer's
    /// text, once written.
    fn manifest_op(&mut self, id: u64, params: &str, caller: ops::Caller) -> String {
        self.engine
            .op(&mut self.io, 0, id, ops::MANIFEST, Some(params), caller)
            .unwrap();
        let text = result_of(self.io.answer_of(id));
        self.engine.written(&mut self.io, 0, id).unwrap();
        text
    }

    /// A check of `SITE_BZZ` as request `id`, up to its first file's fetch,
    /// which is out: the fetch's request.
    fn check_out(&mut self, id: u64) -> u64 {
        self.engine
            .op(
                &mut self.io,
                0,
                id,
                ops::MANIFEST,
                Some(&check_params()),
                ops::Caller::Shell,
            )
            .unwrap();
        let (fetch, method, _) = self.io.last();
        assert_eq!(method, "shell.swarm_manifest");
        fetch
    }

    /// Check `id`'s fetch answered: its first file `manifest`, or (`None`)
    /// both files missing. The check's answer's text, once written.
    fn fetched(&mut self, id: u64, fetch: u64, manifest: Option<&str>) -> String {
        let reply = match manifest {
            Some(manifest) => serde_json::json!({
                "status": 200,
                "body_base64": fc_swarm_provider::value::encode_base64(first_file(manifest).as_bytes()),
            }),
            None => serde_json::json!({ "status": 404, "body_base64": "" }),
        };
        self.engine
            .response(&mut self.io, 0, fetch, Ok(&reply.to_string()))
            .unwrap();
        if manifest.is_none() {
            let (second, _, params) = self.io.last();
            assert_eq!(params["url"], format!("{SITE_BZZ}/freedom-manifest.json"));
            self.engine
                .response(&mut self.io, 0, second, Ok(&reply.to_string()))
                .unwrap();
        }
        let text = result_of(self.io.answer_of(id));
        self.engine.written(&mut self.io, 0, id).unwrap();
        text
    }

    /// The Swarm grants in memory, as both threads read them.
    fn memory(&mut self) -> SwarmStore {
        self.engine.shared_mut().grants.lock().unwrap().clone()
    }

    /// `swarm-permissions.json` read as the next start reads it.
    fn file(&self) -> SwarmStore {
        reloaded(self.dir.path())
    }

    /// Whether the manifest store's last save holds a journal.
    fn journal_waits(&self) -> bool {
        self.io
            .manifest_saves
            .last()
            .is_some_and(|text| text.contains(r#""pending""#))
    }
}

/// The Swarm grants as the hello loads `swarm-permissions.json` under
/// `dir`.
fn reloaded(dir: &std::path::Path) -> SwarmStore {
    let mut grants = Grants::new();
    grants.configure(dir.to_owned(), vec![StoreKind::Swarm], 0);
    grants.view::<SwarmStore>(0).into_owned()
}

/// A page of `site`'s context.
fn page(site: &str) -> Context {
    Context {
        caller: CallerKind::Page,
        page: Some(PageContext {
            origin: site.to_owned(),
            top_origin: site.to_owned(),
            frame: 1,
            navigation: 1,
            agent: Some(false),
            transport_key: None,
        }),
    }
}

/// `approval.grant`'s params for a Swarm `change`.
fn grant(change: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "store": "swarm", "change": change })
}

/// `approval.revoke`'s params for `what` of `site`'s Swarm grant.
fn revoke(site: &str, what: serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "store": "swarm", "key": site, "what": what })
}

/// The feed store as its last write left it on disk, or as it started.
fn durable_feeds(io: &Fake, start: &FeedStore) -> FeedStore {
    match io.feed_texts.last() {
        Some(text) => FeedStore::load(Some(text.as_bytes()), 0, |_| false).store,
        None => start.clone(),
    }
}

/// D17, Codex's compound revoke: a manifest's removal of a capability
/// whose grant and rule it manages journals both off, and its first write
/// is refused, so the journal waits, nothing of it made. The page then
/// turns the rule on (the user's own choice, which the event loop writes at
/// once), and the journal is replayed after it: by another site's `get`,
/// or by the rule's own detach. In the reference's order the removal comes
/// first and the user's rule last, so the rule ends on and the grant off.
/// The replay leaves the rule as the user set it: the journal's rule-off
/// is left undone, and the grant's revoke, which turns its rule off with
/// it, puts it back. So for messaging and #1416's storage alike, in memory
/// and in the file the next start reads.
#[test]
fn a_journal_replayed_after_a_users_rule_keeps_the_rule() {
    for capability in [Capability::Messaging, Capability::Storage] {
        for by_get in [true, false] {
            let rule = capability.key();
            let held = |store: &SwarmStore| match capability {
                Capability::Messaging => store.has_messaging(SITE_BZZ),
                _ => store.has_storage(SITE_BZZ),
            };
            let flag = SwarmFlag::from_name(rule).unwrap();
            let projection = if capability == Capability::Messaging {
                "messagingGrant"
            } else {
                "storageGrant"
            };
            let case = format!("{rule}, replayed by another site's get: {by_get}");
            // Connected by hand, the manifest managing the grant and its rule.
            let record = format!(
                r#"{{"managed":{{"{projection}":["{rule}"],"autoApprove.{rule}":["{rule}"]}},"acknowledged":{{"{rule}":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"detached":{{"connection":true}},"revision":1}}"#
            );
            let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{record}}}}}"#);
            let mut world = World::new(&records, FeedStore::empty());
            let site = page(SITE_BZZ);
            world.approve(
                "approval.grant",
                &grant(serde_json::json!({ "op": "connect" })),
                &site,
            );
            world.approve(
                "approval.grant",
                &grant(serde_json::json!({ "op": rule })),
                &site,
            );
            world.approve(
                "approval.grant",
                &grant(serde_json::json!({ "op": "flag", "flag": rule })),
                &site,
            );
            assert!(held(&world.memory()) && world.memory().flag(SITE_BZZ, flag));
            // The manifest no longer asks for it: the check's removal
            // journals the grant off and the rule off; the first write is
            // refused, so the journal waits, nothing of it made.
            world.refused.store(true, Ordering::SeqCst);
            let fetch = world.check_out(1);
            world.fetched(1, fetch, Some(MANIFEST));
            world.refused.store(false, Ordering::SeqCst);
            assert!(world.journal_waits(), "{case}");
            assert!(held(&world.memory()), "{case}");
            // The page turns the rule on.
            let changes = world.approve(
                "approval.grant",
                &grant(serde_json::json!({ "op": "flag", "flag": rule })),
                &site,
            );
            assert_eq!(changes.len(), 1, "{case}");
            if by_get {
                let text =
                    world.manifest_op(2, &get_params("https://b.example"), ops::Caller::Shell);
                assert_eq!(text, r#"{"result_typed":{"null":true}}"#, "{case}");
                assert!(!world.journal_waits(), "replayed: {case}");
            }
            world.send(changes);
            assert!(!world.journal_waits(), "replayed and committed: {case}");
            for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
                assert!(!held(&store), "the removal's revoke, in {read}: {case}");
                assert!(
                    store.flag(SITE_BZZ, flag),
                    "the user's rule, in {read}: {case}"
                );
            }
            let saved: serde_json::Value =
                serde_json::from_str(&saved_record(&world.io, SITE_BZZ).unwrap()).unwrap();
            assert_eq!(
                saved["detached"][format!("autoApprove.{rule}")],
                true,
                "{case}"
            );
        }
    }
}

/// Codex's returning check, its case A: a check of A waits for its fetch;
/// meanwhile B's chrome `disconnect` saves its journal and its first write,
/// the feed store's, fails, so B is answered the failure and the journal
/// waits. The feed store writes again; A's fetch finds no manifest, so its
/// check prunes A's record, a transaction of its own. It replays B's
/// journal first: B's feed grant and connection go, and no journal is left
/// behind.
#[test]
fn a_returning_check_replays_another_sites_journal_first() {
    let b = "https://b.example";
    let feeds = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{b}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#
    );
    let start = FeedStore::load(Some(feeds.as_bytes()), 0, |_| false).store;
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, start.clone());
    for site in [SITE_BZZ, b] {
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(site),
        );
    }
    let fetch = world.check_out(1);
    world.io.fail_feeds = true;
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{b}"}}}}"#);
    let text = world.manifest_op(2, &disconnect, ops::Caller::Chrome);
    assert!(text.contains("disk full"), "B is told: {text}");
    assert!(world.journal_waits());
    world.io.fail_feeds = false;
    let text = world.fetched(1, fetch, None);
    assert!(text.contains(r#"["pruned",{"boolean":true}]"#), "{text}");
    assert!(!world.journal_waits(), "no journal is left behind");
    assert_eq!(saved_record(&world.io, SITE_BZZ), None, "A's record pruned");
    let key = JsString::from(b);
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    assert!(!durable_feeds(&world.io, &start).has_feed_grant(&key));
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(b).is_none(), "B's journal replayed, in {read}");
    }
}

/// Codex's returning check, its case B: a check of a site whose record
/// manages its feed grant waits for its fetch; meanwhile main's
/// `grantFeedAccess` for the site (the user's prompt) detaches the feed
/// grant from the record at once (the record marked, its revision moved
/// on). The fetch brings the same manifest: the check concludes against
/// the record as it stands, so the detach stands, rather than putting back
/// the record it read before the fetch, which a later prune or
/// `use-individual` would read as the manifest's own grant.
#[test]
fn a_returning_check_keeps_a_detach_made_while_its_fetch_was_out() {
    let record = r#"{"managed":{"connection":["feeds"],"identity":["feeds"],"feedGrant":["feeds"],"autoApprove.feeds":["feeds"]},"acknowledged":{"feeds":{"decision":"managed","source":"sheet","decidedAt":1}},"revision":1}"#;
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{record}}}}}"#);
    let mut world = World::new(&records, site_feeds_granted(false));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let fetch = world.check_out(1);
    let grant_feeds = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    world
        .engine
        .op(
            &mut world.io,
            0,
            2,
            ops::IDENTITIES,
            Some(&grant_feeds),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(result_of(world.io.answer_of(2)).contains("result"));
    world.engine.written(&mut world.io, 0, 2).unwrap();
    let detached: serde_json::Value =
        serde_json::from_str(&saved_record(&world.io, SITE_BZZ).unwrap()).unwrap();
    assert_eq!(detached["revision"], 2);
    let text = world.fetched(1, fetch, Some(FEEDS_MANIFEST));
    assert!(text.contains(r#"["kind",{"string":"ready"}]"#), "{text}");
    let saved: serde_json::Value =
        serde_json::from_str(&saved_record(&world.io, SITE_BZZ).unwrap()).unwrap();
    assert!(saved["observed"].is_object(), "the check's save: {saved}");
    assert_eq!(saved["revision"], 2, "{saved}");
    assert_eq!(saved["detached"], serde_json::json!({ "feedGrant": true }));
    assert!(saved["managed"]["feedGrant"].is_null(), "{saved}");
    assert!(feed_granted(&mut world.engine));
}

/// D17's crash between a disconnect's journal and its commit: the user
/// disconnects the site and the page connects it again at once, both on
/// the loop; the disconnect's detach leaves that connect, saves its journal
/// and dies before its commit (here the commit's save fails). The next
/// start loads both files as they stand and replays the journal at its
/// first manifest op (another site's `get`). The journal names no revoke of
/// the connection, the user's own revoke's, so the page's connect, which
/// no order of the loop's protects any more, stands.
#[test]
fn a_disconnects_journal_replayed_at_the_next_start_leaves_a_later_connect() {
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, site_feeds());
    let site = page(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &site);
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.approve("approval.grant", &connect, &site);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    world.send(changes);
    assert!(world.journal_waits(), "the journal saved, not its commit");
    assert!(
        world.memory().entry(SITE_BZZ).is_some(),
        "the page's connect"
    );
    assert!(!feed_granted(&mut world.engine), "taken back");
    // The next start: both stores as their files hold them.
    let journal = world.io.manifest_saves.last().unwrap().clone();
    let feeds = durable_feeds(&world.io, &site_feeds());
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let (handle, file) = (grants.swarm_handle(), grants.swarm_file().unwrap());
    let mut restarted = engine_over(handle, file, &journal, feeds, &refused);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    restarted
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&get_params("https://b.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"null":true}}"#
    );
    let committed = io.manifest_saves.last().unwrap();
    assert!(
        !committed.contains(r#""pending""#),
        "replayed and committed"
    );
    assert!(!committed.contains(SITE_BZZ), "the record went");
    assert!(
        grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some(),
        "the page's connect stands"
    );
    assert!(reloaded(world.dir.path()).entry(SITE_BZZ).is_some());
}

/// D17's crash while a narrowing isn't on disk: an older decision's journal
/// (a feeds manifest allowed, its feed grant's write failed) waits when the
/// user disconnects the site. The disconnect's detach replays it first,
/// then takes back what the site holds, and the feed store's writes fail
/// from the second on, until the process dies. The replay writes none of
/// the older decision's grants over the user's disconnect, so the files the
/// next start reads hold no feed grant: before, the replay wrote the feed
/// grant, the take-back's revoke couldn't be written, and the next start
/// found the grant on.
#[test]
fn a_journal_replayed_by_a_disconnects_detach_writes_none_of_its_older_grants() {
    let start = site_feeds_granted(false);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, start.clone());
    let site = page(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.io.fail_feeds = true;
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    let text = world.manifest_op(2, &decide, ops::Caller::Shell);
    assert!(text.contains("disk full"), "{text}");
    assert!(world.journal_waits());
    world.io.fail_feeds = false;
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.io.fail_feeds_from = Some(world.io.feed_texts.len() + 1);
    world.send(changes);
    assert!(!feed_granted(&mut world.engine));
    // The process dies: the next start reads the files.
    assert!(
        !durable_feeds(&world.io, &start).has_feed_grant(&JsString::from(SITE_BZZ)),
        "no feed grant on disk"
    );
    let file = world.file();
    assert!(file.entry(SITE_BZZ).is_none());
}

/// D17's crash with a journal waiting: the user allows a publish manifest
/// for a connected site, and the decision's journal waits (its rule's write
/// was refused). In the same run the user disconnects the site and the
/// page connects it again, a fresh entry with the rule off, and the
/// process dies before anything replays the journal. The next start reads
/// the files and replays it at its first manifest op: the notes of the
/// user's changes died with the run, so the journal gives nothing back,
/// and the rule stays off, in memory and in the file. Before, the replay
/// turned the rule on in the user's fresh connection.
#[test]
fn a_journal_left_by_a_crash_gives_back_nothing_the_user_took_away() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let site = page(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &site);
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.refused.store(true, Ordering::SeqCst);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    world.manifest_op(2, &decide, ops::Caller::Shell);
    world.refused.store(false, Ordering::SeqCst);
    assert!(world.journal_waits());
    // The crashed run's last changes: the loop writes them, and dies
    // before the swarm thread handles them.
    world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.approve("approval.grant", &connect, &site);
    let publish = |store: &SwarmStore| store.flag(SITE_BZZ, SwarmFlag::Publish);
    assert!(!publish(&world.file()) && world.file().entry(SITE_BZZ).is_some());
    // The next start: both stores as their files hold them.
    let journal = world.io.manifest_saves.last().unwrap().clone();
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let (handle, file) = (grants.swarm_handle(), grants.swarm_file().unwrap());
    let mut restarted = engine_over(handle, file, &journal, FeedStore::empty(), &refused);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    restarted
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&get_params("https://b.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"null":true}}"#
    );
    assert!(
        !io.manifest_saves.last().unwrap().contains(r#""pending""#),
        "replayed and committed"
    );
    let memory = grants.view::<SwarmStore>(0).into_owned();
    for (store, read) in [(memory, "memory"), (reloaded(world.dir.path()), "the file")] {
        assert!(
            store.entry(SITE_BZZ).is_some(),
            "the page's connect, in {read}"
        );
        assert!(!publish(&store), "the rule stays off, in {read}");
    }
}

/// A manifest asking for publish and messaging.
const CHAT_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Chat","description":"Chat on Swarm","capabilities":{"swarm":{"publish":{"why":"To publish your notes"},"messaging":{"why":"To chat"}}}}"#;

/// Codex's replacement connect: the user allows a manifest's publish rule
/// and messaging grant for a connected site, and the decision's journal
/// waits (its first write refused). The page then connects the site again,
/// with no disconnect between: a replacement, its rules and grants off.
/// Another site's ordinary `get` replays the journal: in the reference's
/// order the decision came first and the connect replaced what it made, so
/// nothing of it lands on the new connection, in memory or in the file.
#[test]
fn a_page_connect_replaces_what_a_waiting_journal_would_project() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let site = page(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &site);
    let token = consent_token(&mut world.engine, &mut world.io, CHAT_MANIFEST);
    world.refused.store(true, Ordering::SeqCst);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    world.manifest_op(2, &decide, ops::Caller::Shell);
    world.refused.store(false, Ordering::SeqCst);
    assert!(world.journal_waits());
    assert!(world.approve("approval.grant", &connect, &site).is_empty());
    let text = world.manifest_op(3, &get_params("https://b.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    assert!(!world.journal_waits(), "replayed and committed");
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(
            store.entry(SITE_BZZ).is_some(),
            "the page's connect, in {read}"
        );
        assert!(!store.flag(SITE_BZZ, SwarmFlag::Publish), "in {read}");
        assert!(!store.has_messaging(SITE_BZZ), "in {read}");
        assert!(!store.flag(SITE_BZZ, SwarmFlag::Messaging), "in {read}");
    }
}

/// A feed store of exactly its 16 MiB, `SITE_BZZ` and `b` each holding
/// their feed grant (`true`, whose `false` takes a byte more).
fn feeds_at_the_bound(b: &str) -> FeedStore {
    use fc_swarm_provider::stores::feeds::MAX_FILE_BYTES;
    let site = |key: &str, feeds: &str| {
        format!(
            r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{{feeds}}}}}"#
        )
    };
    let store_of = |filler: usize| {
        let feeds = format!(r#""big":{{"topic":"{}"}}"#, "x".repeat(filler));
        let text = format!(
            r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{},{}}}}}"#,
            site(SITE_BZZ, ""),
            site(b, &feeds)
        );
        FeedStore::load(Some(text.as_bytes()), 0, |_| false).store
    };
    let probe = store_of(0).text().unwrap().len();
    let store = store_of(MAX_FILE_BYTES - probe);
    assert_eq!(store.text().unwrap().len(), MAX_FILE_BYTES);
    store
}

/// Codex's feed store at its bound: a pretty store of exactly 16 MiB grows
/// by a byte when a feed grant's `true` turns `false`. A revoke is never
/// refused for size: the chrome's `revoke-feed-access` is made and
/// answered, and a user's disconnect takes the site's feed grant back
/// through its detach; the file each writes loads again at the next start,
/// with both grants off. Before, the chrome was answered `Swarm feed store
/// is full`, and the take-back's failure was dropped, the grant left on.
#[test]
fn a_feed_store_at_its_bound_still_takes_a_revoke() {
    let b = "https://b.example";
    let start = feeds_at_the_bound(b);
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, start.clone());
    let revoke_feeds = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{b}"}}}}"#);
    world
        .engine
        .op(
            &mut world.io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke_feeds),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(world.io.answer_of(1)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    world.engine.written(&mut world.io, 0, 1).unwrap();
    let site = page(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.send(changes);
    let keeper = world.engine.shared_mut().keeper.store().clone();
    for key in [SITE_BZZ, b] {
        assert!(!keeper.has_feed_grant(&JsString::from(key)), "{key}");
    }
    // The next start reads the file the last write left.
    let dir = tempfile::tempdir().unwrap();
    let text = world.io.feed_texts.last().unwrap();
    assert!(text.len() > fc_swarm_provider::stores::feeds::MAX_FILE_BYTES);
    std::fs::write(
        dir.path().join(fc_swarm_provider::stores::feeds::FILE_NAME),
        text,
    )
    .unwrap();
    let loaded = crate::swarm::stores::load_feeds(dir.path(), 0);
    assert!(loaded == keeper, "loaded as written, not kept aside");
    assert!(loaded != start);
}
