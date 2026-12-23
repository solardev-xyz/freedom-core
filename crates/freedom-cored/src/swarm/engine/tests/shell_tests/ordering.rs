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
/// writes fail while `refused` is set, changing nothing, as one whose
/// temp file can't be written does.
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
                full: false,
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

/// What the swarm thread shares of the event loop's Swarm grants: their
/// handle, their file, and the ledger and the owed revokes (D17).
type Parts = (
    Arc<Mutex<SwarmStore>>,
    crate::grants::SwarmFile,
    (crate::grants::SiteLedger, crate::grants::OwedRevokes),
);

/// `grants`' parts, its feed store moved too.
fn parts_of(grants: &mut Grants) -> Parts {
    grants.configure_feed_owner();
    (
        grants.swarm_handle(),
        grants.swarm_file().unwrap(),
        grants.swarm_shared(),
    )
}

/// A writer of the swarm thread's grants that runs `before` once, just
/// before its next write: the event loop's change that comes between the
/// thread's decision to write and its write.
struct Interleaving {
    inner: Box<dyn GrantsWriter>,
    before: Option<Box<dyn FnOnce() + Send>>,
}

impl GrantsWriter for Interleaving {
    fn write(
        &mut self,
        grants: &Mutex<SwarmStore>,
        change: &mut dyn FnMut(&mut SwarmStore) -> Applied<()>,
    ) -> GrantWritten {
        if let Some(before) = self.before.take() {
            before();
        }
        self.inner.write(grants, change)
    }

    fn settle(&mut self, grants: &Mutex<SwarmStore>) -> Option<JsString> {
        self.inner.settle(grants)
    }

    fn behind(&self) -> bool {
        self.inner.behind()
    }
}

/// An engine whose stores have moved, over the event loop's Swarm grants
/// (`grants`' handle, whose file they write, and the ledger and owed
/// revokes it shares), its feed store `feeds` and its manifest store read
/// from `records`, as the swarm thread starts.
fn engine_over(
    (handle, file, (ledger, owed)): Parts,
    records: &str,
    feeds: FeedStore,
    refused: &Arc<AtomicBool>,
) -> Engine {
    let mut shared = Shared::new(handle, Bindings::default());
    shared.stores_moved = true;
    shared.connects = file.connects.clone();
    shared.ledger = ledger;
    shared.owed = owed;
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
        World::in_dir(tempfile::tempdir().unwrap(), records, feeds)
    }

    /// As [`World::new`], over the files already in `dir`.
    fn in_dir(dir: tempfile::TempDir, records: &str, feeds: FeedStore) -> World {
        let mut vault = crate::vault::tests::unlocked();
        vault.configure_grants(dir.path().to_owned(), vec![StoreKind::Swarm]);
        let refused = Arc::new(AtomicBool::new(false));
        // The vault's own grants, which the engine shares (D2), its feed
        // store moved too.
        vault.configure_feed_owner();
        let (handle, file) = vault.swarm_grants();
        let parts = (handle, file.unwrap(), vault.swarm_shared());
        let engine = engine_over(parts, records, feeds, &refused);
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

    /// `method` through the vault, refused because the site's manifest
    /// journal waits (D17): `busy`, to try again.
    fn refused(&mut self, method: &str, params: &serde_json::Value, context: &Context) {
        self.refused_for(method, params, context, "manifest_journal");
    }

    /// `method` through the vault, refused `busy` for `reason`: the site
    /// is unsettled (D17).
    fn refused_for(
        &mut self,
        method: &str,
        params: &serde_json::Value,
        context: &Context,
        reason: &str,
    ) {
        let out = self
            .vault
            .request(1, method, Some(&params.to_string()), context);
        let refused = out.iter().any(|out| match out {
            Out::Send(payload) => {
                let sent: serde_json::Value = serde_json::from_slice(payload).unwrap();
                sent["error"]["code"] == "busy" && sent["error"]["data"]["reason"] == reason
            }
            _ => false,
        });
        assert!(refused, "{method} {params}: refused for {reason}");
        assert!(!out.iter().any(|out| matches!(out, Out::SwarmChange(_))));
    }

    /// The loop's own revoke of `site`'s publish rule, made, as the event
    /// loop makes it, by the next write of the swarm thread's grants: what
    /// a user's change that comes between a decision and its write does
    /// (D17).
    fn publish_off_before_the_next_thread_write(&mut self, site: &'static str) {
        self.offs_before_the_next_thread_write(site, false);
    }

    /// The loop's own revokes of `site`'s publish rule, and with
    /// `messaging` of its messaging grant (and rule), made as the event
    /// loop makes them by the next write of the swarm thread's grants.
    fn offs_before_the_next_thread_write(&mut self, site: &'static str, messaging: bool) {
        use fc_swarm_provider::stores::manifests::Projection;
        let (handle, file) = self.vault.swarm_grants();
        let (file, (ledger, _)) = (file.unwrap(), self.vault.swarm_shared());
        let before = move || {
            let _ = crate::grants::write_swarm(&handle, &file, |store| {
                store.set_flag(site, SwarmFlag::Publish, false)
            });
            let _locked = handle.lock().unwrap();
            ledger.note(
                site,
                crate::grants::Narrowing::Of(&[Projection::AutoApprove(Capability::Publish)]),
            );
            drop(_locked);
            if messaging {
                let _ = crate::grants::write_swarm(&handle, &file, |store| {
                    store.revoke_messaging(site)
                });
                let _locked = handle.lock().unwrap();
                ledger.note(
                    site,
                    crate::grants::Narrowing::Of(&[
                        Projection::MessagingGrant,
                        Projection::AutoApprove(Capability::Messaging),
                    ]),
                );
            }
        };
        let shared = self.engine.shared_mut();
        let inner = shared.grants_writer.take().unwrap();
        shared.grants_writer = Some(Box::new(Interleaving {
            inner,
            before: Some(Box::new(before)),
        }));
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

/// D17's unsettled site, Codex's compound revoke on #704: a manifest's
/// removal of a capability whose grant and rule it manages journals both
/// off, and its first write is refused, so the journal waits, nothing of it
/// made. While it waits, the site takes no change of a user's that widens:
/// the page's rule on, or the grant given again (the compound revoke's
/// inverse), is refused `busy`, to try again, so neither comes between the
/// journal and its replay. The journal is replayed (by another site's
/// `get`, or by the thread itself 1 s later), and then the page's rule on
/// is made: in the reference's order, the removal first and the rule last,
/// so the grant ends off and the rule on, in memory and in the file the
/// next start reads. So for messaging and #1416's storage alike.
#[test]
fn a_widening_waits_while_its_sites_journal_waits() {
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
            let rule_on = grant(serde_json::json!({ "op": "flag", "flag": rule }));
            world.approve("approval.grant", &rule_on, &site);
            // The manifest no longer asks for it: the check's removal
            // journals the grant off and the rule off; the first write is
            // refused, so the journal waits, nothing of it made.
            world.refused.store(true, Ordering::SeqCst);
            let fetch = world.check_out(1);
            world.fetched(1, fetch, Some(MANIFEST));
            world.refused.store(false, Ordering::SeqCst);
            assert!(world.journal_waits(), "{case}");
            assert!(held(&world.memory()), "{case}");
            world.refused("approval.grant", &rule_on, &site);
            world.refused(
                "approval.grant",
                &grant(serde_json::json!({ "op": rule })),
                &site,
            );
            if by_get {
                let text =
                    world.manifest_op(2, &get_params("https://b.example"), ops::Caller::Shell);
                assert_eq!(text, r#"{"result_typed":{"null":true}}"#, "{case}");
            } else {
                let due = world.engine.next_due().expect("a replay planned");
                world.engine.tick(&mut world.io, due).unwrap();
            }
            assert!(!world.journal_waits(), "replayed and committed: {case}");
            let changes = world.approve("approval.grant", &rule_on, &site);
            assert_eq!(changes.len(), 1, "{case}");
            world.send(changes);
            for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
                assert!(!held(&store), "the removal's revoke, in {read}: {case}");
                assert!(
                    store.flag(SITE_BZZ, flag),
                    "the user's rule, in {read}: {case}"
                );
            }
        }
    }
}

/// D17's ledger (Codex's second review of #704, finding 1): a narrowing is
/// never refused, and an enable is checked against the narrowings of its
/// own projection. While a publish manifest's journal waits (its rule's
/// write refused), the user turns a rule off; at the replay, the decision's
/// publish rule is turned on unless the user's narrowing was of that rule,
/// as in the reference's order (the decision, then the user's change).
#[test]
fn a_replayed_enable_yields_only_to_a_later_narrowing_of_its_projection() {
    for (off, publish) in [("signing", true), ("publish", false)] {
        let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
        let site = page(SITE_BZZ);
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &site,
        );
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "flag", "flag": "signing" })),
            &site,
        );
        let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
        world.refused.store(true, Ordering::SeqCst);
        let decide = format!(
            r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
        );
        world.manifest_op(2, &decide, ops::Caller::Shell);
        world.refused.store(false, Ordering::SeqCst);
        assert!(world.journal_waits());
        let changes = world.approve(
            "approval.revoke",
            &revoke(SITE_BZZ, serde_json::json!({ "flag": off })),
            &Context::chrome(),
        );
        let text = world.manifest_op(3, &get_params("https://b.example"), ops::Caller::Shell);
        assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
        assert!(!world.journal_waits());
        world.send(changes);
        for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
            assert!(store.entry(SITE_BZZ).is_some(), "{off}, in {read}");
            assert_eq!(
                store.flag(SITE_BZZ, SwarmFlag::Signing),
                off != "signing",
                "{off} off, in {read}"
            );
            assert_eq!(
                store.flag(SITE_BZZ, SwarmFlag::Publish),
                publish,
                "{off} off, in {read}"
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
    let mut restarted = engine_over(parts_of(&mut grants), &journal, feeds, &refused);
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
/// for a connected site, and the decision's journal waits (its rule's
/// write was refused after the rule went on in memory). In the same run
/// the user turns the publish rule off (a narrowing, never refused), and
/// the page's connect is refused while the journal waits; then the process
/// dies before anything replays the journal. The next start reads the
/// files and replays the journal at its first manifest op: one this run
/// didn't save gives nothing back, so the rule the user turned off stays
/// off, in memory and in the file.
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
    // The crashed run's last changes: the loop takes the rule off and
    // refuses the connect, and dies before the swarm thread replays the
    // journal.
    world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!({ "flag": "publish" })),
        &Context::chrome(),
    );
    world.refused("approval.grant", &connect, &site);
    assert!(!world.file().flag(SITE_BZZ, SwarmFlag::Publish));
    // The next start: both stores as their files hold them.
    let journal = world.io.manifest_saves.last().unwrap().clone();
    assert!(journal.contains(r#""pending""#));
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut restarted = engine_over(
        parts_of(&mut grants),
        &journal,
        FeedStore::empty(),
        &refused,
    );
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
    let publish = |store: &SwarmStore| store.flag(SITE_BZZ, SwarmFlag::Publish);
    let memory = grants.view::<SwarmStore>(0).into_owned();
    for (store, read) in [(memory, "memory"), (reloaded(world.dir.path()), "the file")] {
        assert!(
            store.entry(SITE_BZZ).is_some(),
            "still connected, in {read}"
        );
        assert!(!publish(&store), "the rule stays off, in {read}");
    }
}

/// A manifest asking for publish and messaging.
const CHAT_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Chat","description":"Chat on Swarm","capabilities":{"swarm":{"publish":{"why":"To publish your notes"},"messaging":{"why":"To chat"}}}}"#;

/// Codex's replacement connect: the user allows a manifest's publish rule
/// and messaging grant for a connected site, and the decision's journal
/// waits (its first write refused). The page's connect of the site (a
/// replacement, its rules and grants off, with no disconnect between) is
/// refused while it waits, so it can't come between the journal and its
/// replay. Another site's ordinary `get` replays the journal; then the
/// page's connect is made, replacing what the decision made, as in the
/// reference's order: nothing of the decision stands on the new
/// connection, in memory or in the file.
#[test]
fn a_page_connect_waits_while_its_sites_journal_waits() {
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
    world.refused("approval.grant", &connect, &site);
    let text = world.manifest_op(3, &get_params("https://b.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    assert!(!world.journal_waits(), "replayed and committed");
    assert!(
        world.memory().flag(SITE_BZZ, SwarmFlag::Publish),
        "replayed whole"
    );
    assert!(world.approve("approval.grant", &connect, &site).is_empty());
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

// --- Codex's seven findings on #704's reordering, under the fail-closed
// design -----------------------------------------------------------------------

/// `SITE_BZZ` on the Bee wallet with its feed grant, and a second identity
/// to switch to (`app-scoped:0`).
fn two_identities() -> FeedStore {
    let feeds = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":1,"origins":{{"{SITE_BZZ}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}},"app-scoped:0":{{"id":"app-scoped:0","mode":"app-scoped","publisherKeyIndex":0,"walletIndex":null,"label":"A","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#
    );
    FeedStore::load(Some(feeds.as_bytes()), 0, |_| false).store
}

/// Request `id`, `swarm.identities` `params` from `caller`, played to its
/// end (its owners from the vault): its answer's text.
fn identities_op(world: &mut World, id: u64, params: &str, caller: ops::Caller) -> String {
    world
        .engine
        .op(&mut world.io, 0, id, ops::IDENTITIES, Some(params), caller)
        .unwrap();
    while let Some((tag, ask)) = world.io.vaults.pop() {
        let answer = match ask {
            VaultAsk::Owner(_) => VaultAnswer::Event(Event::Owner(Ok(Some([0x22; 20])))),
            VaultAsk::Accounts => VaultAnswer::Accounts(Ok(Vec::new())),
            other => panic!("{other:?}"),
        };
        world.engine.vaulted(&mut world.io, 0, tag, answer).unwrap();
    }
    let text = result_of(world.io.answer_of(id));
    world.engine.written(&mut world.io, 0, id).unwrap();
    text
}

/// Codex's finding 1 (a mixed drain at a hold's end undoes a revoke): an
/// allow's journal granting the feed waits; while the site's SOC holds it,
/// main's switch of its identity replays the journal first (the site takes
/// no widening while its journal waits), then waits for the hold; the
/// chrome's revoke is made at once, not queued; the hold's end makes the
/// switch, whose detach finds no journal left. The revoke stands, in memory
/// and on disk.
#[test]
fn finding_1_a_revoke_during_a_hold_is_never_undone_by_a_drain() {
    use fc_swarm_provider::machine::keeper::HoldId;
    let mut world = World::new(r#"{"version":1,"records":{}}"#, two_identities());
    let site = page(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    // The allow's journal, its rule's write refused after its feed grant
    // (already on) was made.
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.refused.store(true, Ordering::SeqCst);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    world.manifest_op(2, &decide, ops::Caller::Shell);
    world.refused.store(false, Ordering::SeqCst);
    assert!(world.journal_waits());
    world
        .engine
        .shared_mut()
        .keeper
        .hold(HoldId(7), JsString::from(SITE_BZZ));
    let switch = format!(
        r#"{{"op":"activateIdentity","key":{{"string":"{SITE_BZZ}"}},"identity_id":{{"string":"app-scoped:0"}}}}"#
    );
    world
        .engine
        .op(
            &mut world.io,
            0,
            3,
            ops::IDENTITIES,
            Some(&switch),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(!world.journal_waits(), "replayed before the switch");
    assert_eq!(world.engine.shared_mut().keeper.deferred(), 1);
    let revoke_feeds =
        format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 4, &revoke_feeds, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    world.engine.release_hold(&mut world.io, HoldId(7));
    world.engine.room(&mut world.io, 0).unwrap();
    while let Some((tag, ask)) = world.io.vaults.pop() {
        let answer = match ask {
            VaultAsk::Owner(_) => VaultAnswer::Event(Event::Owner(Ok(Some([0x22; 20])))),
            VaultAsk::Accounts => VaultAnswer::Accounts(Ok(Vec::new())),
            other => panic!("{other:?}"),
        };
        world.engine.vaulted(&mut world.io, 0, tag, answer).unwrap();
    }
    assert!(result_of(world.io.answer_of(3)).contains("result"));
    let key = JsString::from(SITE_BZZ);
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    assert!(!durable_feeds(&world.io, &two_identities()).has_feed_grant(&key));
}

/// Codex's finding 2 (a vetoed disconnect forgets the page's connection
/// number): the interleaving needs a page's reconnect while a disconnect's
/// journal waits, which the site refuses; once the journal is replayed, the
/// reconnect is made and numbered, and a detach of the user's earlier
/// revoke leaves it.
#[test]
fn finding_2_a_reconnect_waits_for_a_pending_disconnect_journal() {
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, site_feeds());
    let site = page(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &site);
    world.io.fail_feeds = true;
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = world.manifest_op(1, &disconnect, ops::Caller::Chrome);
    assert!(text.contains("disk full"), "{text}");
    world.io.fail_feeds = false;
    assert!(world.journal_waits());
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.refused("approval.grant", &connect, &site);
    let text = world.manifest_op(2, &get_params("https://b.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    assert!(!world.journal_waits());
    assert!(world.approve("approval.grant", &connect, &site).is_empty());
    world.send(changes);
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(
            store.entry(SITE_BZZ).is_some(),
            "the page's reconnect, in {read}"
        );
    }
}

/// Codex's finding 3 (a failed journal save makes an older backup's
/// journal look decided): an allow commits, its journal left in `.bak`; the
/// page connects again, the rule off. A disconnect's journal save then
/// fails (nothing waits, the file as it was), and the file can't be read:
/// the next op reads the backup's old journal, which this process didn't
/// save, so it is replayed for its narrowings alone, and the rule stays off
/// on the page's connection.
#[test]
fn finding_3_an_old_backup_journal_is_never_replayed_whole() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let site = page(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &site);
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    decide_allow(&mut world.engine, &mut world.io, 2, &token);
    let journal = world
        .io
        .manifest_saves
        .iter()
        .rev()
        .find(|text| text.contains(r#""pending""#))
        .unwrap()
        .clone();
    assert!(!world.journal_waits() && world.memory().flag(SITE_BZZ, SwarmFlag::Publish));
    world.approve("approval.grant", &connect, &site);
    assert!(
        !world.memory().flag(SITE_BZZ, SwarmFlag::Publish),
        "replaced"
    );
    world.io.fail_manifests = true;
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = world.manifest_op(3, &disconnect, ops::Caller::Chrome);
    assert!(text.contains("ENOSPC"), "{text}");
    world.io.fail_manifests = false;
    assert!(!world.journal_waits(), "the journal never reached the file");
    world.io.backup = Some(journal);
    world.io.fail_reads = u32::MAX;
    let text = world.manifest_op(4, &get_params("https://b.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(SITE_BZZ).is_some(), "in {read}");
        assert!(
            !store.flag(SITE_BZZ, SwarmFlag::Publish),
            "nothing back, in {read}"
        );
    }
}

/// Codex's finding 4 (a timeout moves an old journal's revoke behind a
/// newer grant): A's removal leaves its feed revoke waiting in a journal
/// (the feed write failed), and a signature holds A. No hold defers a
/// revoke and nothing is queued: main's grant for A replays A's journal
/// first, then is made, last, and stands.
#[test]
fn finding_4_a_later_grant_comes_after_an_older_journals_revoke() {
    use fc_swarm_provider::machine::keeper::HoldId;
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, site_feeds());
    let site = page(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    world.io.fail_feeds = true;
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    world.manifest_op(1, &disconnect, ops::Caller::Chrome);
    world.io.fail_feeds = false;
    assert!(world.journal_waits());
    world
        .engine
        .shared_mut()
        .keeper
        .hold(HoldId(7), JsString::from(SITE_BZZ));
    let grant_feeds = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 2, &grant_feeds, ops::Caller::Shell);
    assert!(text.contains("result"), "{text}");
    assert!(!world.journal_waits(), "replayed first");
    assert_eq!(
        world.engine.shared_mut().keeper.deferred(),
        0,
        "nothing queued"
    );
    let texts = world.io.feed_texts.len();
    world.engine.release_hold(&mut world.io, HoldId(7));
    assert_eq!(
        world.io.feed_texts.len(),
        texts,
        "the hold's end makes nothing"
    );
    let key = JsString::from(SITE_BZZ);
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    assert!(durable_feeds(&world.io, &site_feeds()).has_feed_grant(&key));
}

/// Codex's finding 5 (a repeated narrowing fails silently): no narrowing is
/// made again. While a hold defers a switch of the site (its op cancelled,
/// the change left to the keeper), main's grant is refused, not queued; the
/// chrome's revoke is made once, at once; the hold's end makes the switch
/// alone, and the revoke stands.
#[test]
fn finding_5_no_narrowing_is_made_again() {
    use fc_swarm_provider::machine::keeper::HoldId;
    let mut world = World::new(r#"{"version":1,"records":{}}"#, two_identities());
    world
        .engine
        .shared_mut()
        .keeper
        .hold(HoldId(7), JsString::from(SITE_BZZ));
    let switch = format!(
        r#"{{"op":"activateIdentity","key":{{"string":"{SITE_BZZ}"}},"identity_id":{{"string":"app-scoped:0"}}}}"#
    );
    world
        .engine
        .op(
            &mut world.io,
            0,
            1,
            ops::IDENTITIES,
            Some(&switch),
            ops::Caller::Shell,
        )
        .unwrap();
    world.engine.cancel(&mut world.io, 0, 1).unwrap();
    assert!(world.io.answers.iter().any(|(id, _)| *id == 1));
    let grant_feeds = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 2, &grant_feeds, ops::Caller::Shell);
    assert!(text.contains(r#"["code",{"string":"busy"}]"#), "{text}");
    let revoke_feeds =
        format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 3, &revoke_feeds, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert_eq!(
        world.engine.shared_mut().keeper.deferred(),
        1,
        "the switch alone"
    );
    let texts = world.io.feed_texts.len();
    world.engine.release_hold(&mut world.io, HoldId(7));
    assert_eq!(
        world.io.feed_texts.len(),
        texts + 1,
        "the switch's write alone"
    );
    let key = JsString::from(SITE_BZZ);
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    assert!(!durable_feeds(&world.io, &two_identities()).has_feed_grant(&key));
}

/// The owed revokes on disk, as the next start reads them: each debt's
/// file's site.
fn owed_on_disk(world: &World) -> Vec<String> {
    owed_in(world.dir.path())
}

/// The owed revokes under `root`.
fn owed_in(root: &std::path::Path) -> Vec<String> {
    let dir = root.join(crate::grants::OWED_REVOKES_DIR);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut sites: Vec<String> = entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .map(|path| {
            let file: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(file["version"], 1);
            file["site"].as_str().unwrap().to_owned()
        })
        .collect();
    sites.sort();
    sites
}

/// The next start over `world`'s files, the feed store `feeds` as its file
/// holds it: the owed revokes made as the swarm thread starts. The
/// restarted engine, its I/O, and its grants.
fn restart(world: &World, feeds: FeedStore) -> (Engine, Fake, Grants) {
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(
        parts_of(&mut grants),
        r#"{"version":1,"records":{}}"#,
        feeds,
        &refused,
    );
    let mut io = Fake::default();
    engine.begin(&mut io, 0);
    (engine, io, grants)
}

/// Codex's finding 7 (a crash before the disconnect's detach leaves a feed
/// grant live), the durable marker: the user's disconnect writes "a feed
/// revoke owed" for the site first, then the disconnect, and the detach's
/// take-back of the feed grant, once on disk, takes the marker out. A crash
/// at each step: before the disconnect landed, after it (the page connected
/// again), after the feed revoke (the marker still there), and after the
/// marker went (the user's later feed grant stands).
#[test]
fn finding_7_a_disconnects_owed_feed_revoke_survives_a_crash() {
    let key = JsString::from(SITE_BZZ);
    let site = page(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    let disconnect = revoke(SITE_BZZ, serde_json::json!("grant"));
    // The crash after the marker, before the disconnect landed: the feed
    // grant is revoked at the next start (the user asked to disconnect).
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    world.approve("approval.grant", &connect, &site);
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    grants.configure_feed_owner();
    grants.swarm_owed().owe(SITE_BZZ);
    assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
    let (mut engine, io, _) = restart(&world, site_feeds());
    assert!(!engine.shared_mut().keeper.store().has_feed_grant(&key));
    assert!(!durable_feeds(&io, &site_feeds()).has_feed_grant(&key));
    assert!(owed_on_disk(&world).is_empty(), "paid");
    // The crash after the disconnect, the page connected again, before the
    // detach: the feed grant is revoked at the next start, the page's
    // connection stands.
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    world.approve("approval.grant", &connect, &site);
    let changes = world.approve("approval.revoke", &disconnect, &Context::chrome());
    assert_eq!(changes.len(), 1);
    assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
    world.approve("approval.grant", &connect, &site);
    let (mut engine, io, grants) = restart(&world, site_feeds());
    assert!(!engine.shared_mut().keeper.store().has_feed_grant(&key));
    assert!(!durable_feeds(&io, &site_feeds()).has_feed_grant(&key));
    assert!(grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some());
    assert!(owed_on_disk(&world).is_empty());
    // The detach ran: the feed revoke on disk, then the marker out. A crash
    // between the two finds the grant already off, and only takes the
    // marker out.
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    world.approve("approval.grant", &connect, &site);
    let changes = world.approve("approval.revoke", &disconnect, &Context::chrome());
    world.send(changes);
    assert!(
        owed_on_disk(&world).is_empty(),
        "paid once the revoke is on disk"
    );
    let feeds = durable_feeds(&world.io, &site_feeds());
    assert!(!feeds.has_feed_grant(&key));
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    grants.configure_feed_owner();
    grants.swarm_owed().owe(SITE_BZZ);
    let (_, io, _) = restart(&world, feeds.clone());
    assert!(io.feed_texts.is_empty(), "nothing to revoke");
    assert!(owed_on_disk(&world).is_empty());
    // After the marker went, the user grants feed access again: the next
    // start leaves it.
    let mut granted = feeds;
    let _ = granted.grant_feed_access(&key, fc_swarm_provider::stores::feeds::Source::User);
    let (mut engine, io, _) = restart(&world, granted);
    assert!(engine.shared_mut().keeper.store().has_feed_grant(&key));
    assert!(io.feed_texts.is_empty());
}

/// The persistent size failure (Codex's second review of #704, finding 7,
/// for the feed store): a first-contact feeds manifest allowed for a site
/// with no identity, in a feed store at its bound, its connection's write
/// failing, so its journal waits with an identity it can never make.
/// Another site's disconnect replays it: the connection is made, the
/// enables that don't fit are skipped (logged), and the disconnect goes
/// through, rather than fail behind it as every other manifest change did.
/// The record lets go of what it skipped, so the same manifest asks for
/// consent again; the connection the allow made stands.
#[test]
fn a_journal_whose_widening_doesnt_fit_stops_blocking_others() {
    use fc_swarm_provider::stores::feeds::MAX_FILE_BYTES;
    let b = "https://b.example";
    let entry = |key: &str, feeds: &str| {
        format!(
            r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{{feeds}}}}}"#
        )
    };
    let store_of = |filler: usize| {
        let feeds = format!(r#""big":{{"topic":"{}"}}"#, "x".repeat(filler));
        let text = format!(
            r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{}}}}}"#,
            entry(b, &feeds)
        );
        FeedStore::load(Some(text.as_bytes()), 0, |_| false).store
    };
    let probe = store_of(0).text().unwrap().len();
    let full = store_of(MAX_FILE_BYTES - probe);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, full);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(b),
    );
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let decide = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    );
    world.refused.store(true, Ordering::SeqCst);
    let text = world.manifest_op(2, &decide, ops::Caller::Shell);
    world.refused.store(false, Ordering::SeqCst);
    assert!(text.contains("could not be written"), "{text}");
    assert!(world.journal_waits());
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{b}"}}}}"#);
    let text = world.manifest_op(3, &disconnect, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(!world.journal_waits(), "replayed, what doesn't fit skipped");
    assert!(world.memory().entry(b).is_none());
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&JsString::from(b))
    );
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(
            store.entry(SITE_BZZ).is_some(),
            "the allow's connection, in {read}"
        );
        assert!(
            !store.flag(SITE_BZZ, SwarmFlag::Feeds),
            "nothing more, in {read}"
        );
    }
    let saved = world.io.manifest_saves.last().unwrap();
    let doc: serde_json::Value = serde_json::from_str(saved).unwrap();
    let record = &doc["records"][SITE_BZZ];
    assert!(
        record["acknowledged"].get("feeds").is_none(),
        "asked for again: {record}"
    );
    assert!(record["managed"].get("identity").is_none(), "{record}");
}

/// Codex's "a detach can suppress a different site's journal": A's
/// disconnect's detach waits behind A's check, its fetch out; B connects
/// after A's change, then B's chrome disconnect leaves its journal waiting
/// (its feed write failed). A's check is cancelled and A's detach runs,
/// replaying B's journal first: the loop's connect numbers protect A's own
/// connection alone, so B's journal disconnects B, as B's own change asked.
#[test]
fn a_detach_leaves_only_its_own_sites_later_connection() {
    let b = "https://b.example";
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let feeds = feeds_at_the_bound(b);
    let mut world = World::new(&records, feeds);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    world.check_out(1);
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.approve("approval.grant", &connect, &page(b));
    world.io.fail_feeds = true;
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{b}"}}}}"#);
    let text = world.manifest_op(2, &disconnect, ops::Caller::Chrome);
    assert!(text.contains("disk full"), "{text}");
    world.io.fail_feeds = false;
    assert!(world.journal_waits());
    world.send(changes);
    assert_eq!(world.engine.detaches.len(), 1, "waits for A's check");
    world.engine.cancel(&mut world.io, 0, 1).unwrap();
    assert!(world.engine.detaches.is_empty());
    assert!(!world.journal_waits(), "B's journal replayed");
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(b).is_none(), "B disconnected, in {read}");
        assert!(store.entry(SITE_BZZ).is_none(), "A too, in {read}");
    }
}

// --- Codex's second review of #704 (7565d86) ----------------------------------

/// `decide` `allow` of `token` for `SITE_BZZ`, its text.
fn decide_params(token: &str) -> String {
    format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"allow"}},"live":{{"boolean":true}}}}"#
    )
}

/// Codex's second review, finding 1: an allow's journal is saved and its
/// publish rule written, and only the commit fails, so this process's own
/// journal waits. The replay decides to write the rule; the user's off
/// comes between that and the write (the event loop's revoke, answered as
/// written); the write is checked against it under the same lock, and
/// leaves the rule off. Memory and the file the next start reads both hold
/// it off, before the user's change reaches the swarm thread: no detach
/// repairs it, as none ran.
#[test]
fn second_1_a_replay_never_writes_an_older_grant_over_a_later_off() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let text = world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    world.io.fail_saves_from = None;
    assert!(text.contains("ENOSPC"), "{text}");
    assert!(world.journal_waits());
    assert!(
        world.file().flag(SITE_BZZ, SwarmFlag::Publish),
        "written before the commit"
    );
    // The user turned it off once already: back on by the decision's write.
    world.publish_off_before_the_next_thread_write(SITE_BZZ);
    let text = world.manifest_op(3, &get_params("https://b.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    assert!(!world.journal_waits(), "replayed and committed");
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(SITE_BZZ).is_some(), "in {read}");
        assert!(
            !store.flag(SITE_BZZ, SwarmFlag::Publish),
            "the user's off, in {read}"
        );
    }
}

/// Codex's second review, finding 1, as a decision runs: a decision
/// admitted on the swarm thread (`decide` of a publish-and-messaging
/// manifest), and the user's publish rule off and messaging revoke in the
/// loop before its first write, as a decision queued behind other work
/// meets them. Each enable is checked against them in the step that would
/// write it: neither is turned back on, in memory or in the file, before
/// the user's changes reach the swarm thread, as in the reference's order
/// the decision comes first and the user's changes last.
#[test]
fn second_1_an_older_decision_turns_nothing_back_on() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let site = page(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    let token = consent_token(&mut world.engine, &mut world.io, CHAT_MANIFEST);
    world.offs_before_the_next_thread_write(SITE_BZZ, true);
    let text = world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    assert!(text.contains(r#"["allowed",{"boolean":true}]"#), "{text}");
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(SITE_BZZ).is_some(), "in {read}");
        assert!(!store.flag(SITE_BZZ, SwarmFlag::Publish), "in {read}");
        assert!(!store.has_messaging(SITE_BZZ), "in {read}");
        assert!(!store.flag(SITE_BZZ, SwarmFlag::Messaging), "in {read}");
    }
}

/// Codex's second review, finding 1, a first contact: an allow connects a
/// site and only its commit fails, so its journal waits; the user
/// disconnects the site. The replay never connects it again: the
/// disconnect came after the decision. The site stays disconnected in
/// memory and in the file, before the user's change reaches the swarm
/// thread.
#[test]
fn second_1_a_replay_never_reconnects_a_site_the_user_disconnected() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let text = world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    world.io.fail_saves_from = None;
    assert!(text.contains("ENOSPC"), "{text}");
    assert!(
        world.file().entry(SITE_BZZ).is_some(),
        "connected before the commit"
    );
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    assert_eq!(changes.len(), 1);
    let text = world.manifest_op(3, &get_params("https://b.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    assert!(!world.journal_waits());
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(SITE_BZZ).is_none(), "in {read}");
    }
    world.send(changes);
    assert!(world.memory().entry(SITE_BZZ).is_none());
}

/// Codex's second review, finding 2: while a switch of a site's identity
/// waits for SW-1's hold, the event loop refuses the site's widenings
/// (`busy`, `feed_identity`: a page's rule, connect and messaging grant,
/// main's connect), and a fresh consent's `decide` is refused `busy`; the
/// chrome's feed revoke goes on, and its later grant again by the decision
/// never happens. Once the hold ends, the switch is made and the site takes
/// widenings again. A hold with no deferred change refuses nothing.
#[test]
fn second_2_a_waiting_identity_change_refuses_the_sites_widenings() {
    use fc_swarm_provider::machine::keeper::HoldId;
    let mut world = World::new(r#"{"version":1,"records":{}}"#, two_identities());
    let site = page(SITE_BZZ);
    let key = JsString::from(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    world
        .engine
        .shared_mut()
        .keeper
        .hold(HoldId(7), key.clone());
    world.engine.shared_mut().sync();
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "signing" })),
        &site,
    );
    let switch = format!(
        r#"{{"op":"activateIdentity","key":{{"string":"{SITE_BZZ}"}},"identity_id":{{"string":"app-scoped:0"}}}}"#
    );
    world
        .engine
        .op(
            &mut world.io,
            0,
            3,
            ops::IDENTITIES,
            Some(&switch),
            ops::Caller::Shell,
        )
        .unwrap();
    assert_eq!(world.engine.shared_mut().keeper.deferred(), 1);
    let shell_connect = grant(serde_json::json!({ "op": "connect", "key": SITE_BZZ }));
    for (params, context) in [
        (
            grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
            site.clone(),
        ),
        (grant(serde_json::json!({ "op": "connect" })), site.clone()),
        (
            grant(serde_json::json!({ "op": "messaging" })),
            site.clone(),
        ),
        (shell_connect, Context::shell()),
    ] {
        world.refused_for("approval.grant", &params, &context, "feed_identity");
    }
    let revoke_feeds =
        format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 4, &revoke_feeds, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let text = world.manifest_op(5, &decide_params(&token), ops::Caller::Shell);
    assert!(text.contains(r#"["code",{"string":"busy"}]"#), "{text}");
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    world.engine.release_hold(&mut world.io, HoldId(7));
    world.engine.room(&mut world.io, 0).unwrap();
    while let Some((tag, ask)) = world.io.vaults.pop() {
        let answer = match ask {
            VaultAsk::Owner(_) => VaultAnswer::Event(Event::Owner(Ok(Some([0x22; 20])))),
            VaultAsk::Accounts => VaultAnswer::Accounts(Ok(Vec::new())),
            other => panic!("{other:?}"),
        };
        world.engine.vaulted(&mut world.io, 0, tag, answer).unwrap();
    }
    assert!(result_of(world.io.answer_of(3)).contains("result"));
    assert_eq!(world.engine.shared_mut().keeper.deferred(), 0);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
        &site,
    );
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
}

/// Codex's second review, finding 2's ACT: a page's ACT share widens, so
/// while the site's manifest journal waits it is refused, as its other
/// widenings are; it is made once the journal is replayed.
#[test]
fn second_2_an_act_share_waits_while_its_sites_journal_waits() {
    const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let act = grant(serde_json::json!({ "op": "act", "publisher": format!("02{G_X}") }));
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let site = page(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.refused.store(true, Ordering::SeqCst);
    world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    world.refused.store(false, Ordering::SeqCst);
    assert!(world.journal_waits());
    world.refused("approval.grant", &act, &site);
    world.manifest_op(3, &get_params("https://b.example"), ops::Caller::Shell);
    assert!(!world.journal_waits());
    world.approve("approval.grant", &act, &site);
    assert!(world.memory().has_act(SITE_BZZ, &format!("02{G_X}")));
}

/// Codex's second review, finding 3: a user's disconnect of a site whose
/// detach waits behind the site's check, its fetch out, and the page
/// connects the site again. The old feed grant gives no access on the new
/// connection: the disconnect's owed revoke withholds it at once, and the
/// swarm thread makes it as soon as it hears of the change, in memory and
/// in the file, before the check ends and the detach runs.
#[test]
fn second_3_an_owed_revoke_withholds_feed_access_before_its_detach() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    let site = page(SITE_BZZ);
    let key = JsString::from(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    world.check_out(5);
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
    world.engine.shared_mut().sync();
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key),
        "withheld at once"
    );
    world.send(changes);
    assert_eq!(world.engine.detaches.len(), 1, "waits for the check");
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    let has = format!(r#"{{"op":"hasFeedGrant","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 6, &has, ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"boolean":false}}"#);
    let keeper = &world.engine.shared_mut().keeper;
    assert!(!keeper.store().feed_granted_on_file(&key), "revoked");
    assert!(!durable_feeds(&world.io, &site_feeds()).feed_granted_on_file(&key));
    assert!(owed_on_disk(&world).is_empty(), "paid");
    world.engine.cancel(&mut world.io, 0, 5).unwrap();
    assert!(world.engine.detaches.is_empty());
    assert!(
        world.memory().entry(SITE_BZZ).is_some(),
        "the page's connection"
    );
}

/// Codex's second review, finding 3: the debt is recorded from the entry
/// the disconnect removes, under the store's lock, whoever made it: a
/// connection a manifest's first contact made on the swarm thread, which
/// the loop never saw, owes its feed revoke too. A crash before the detach
/// leaves it on disk, and the next start makes it.
#[test]
fn second_3_a_manifest_made_connection_owes_its_feed_revoke() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    let text = world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    assert!(text.contains(r#"["allowed",{"boolean":true}]"#), "{text}");
    assert!(
        world.memory().entry(SITE_BZZ).is_some(),
        "the manifest's connection"
    );
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    assert_eq!(changes.len(), 1);
    assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
    let (mut engine, io, _) = restart(&world, site_feeds());
    assert!(
        !engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    assert!(!durable_feeds(&io, &site_feeds()).feed_granted_on_file(&key));
    assert!(owed_on_disk(&world).is_empty());
}

/// An engine over `grants` whose stores are as given: the feed store
/// `feeds` (`known`: what its file holds), the manifest store `records`;
/// `moved`: the thread writes the Swarm grants. Its start made.
fn started(grants: &mut Grants, feeds: FeedStore, known: bool, moved: bool) -> (Engine, Fake) {
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(
        parts_of(grants),
        r#"{"version":1,"records":{}}"#,
        feeds,
        &refused,
    );
    let shared = engine.shared_mut();
    shared.keeper = Keeper::with_evidence(shared.keeper.store().clone(), known);
    if !moved {
        shared.grants_writer = None;
    }
    let mut io = Fake::default();
    engine.begin(&mut io, 0);
    (engine, io)
}

/// Codex's second review, finding 4: only the feed store's owner pays a
/// debt, and only on evidence. A disconnect's debt left by a crash; then
/// a start that moves the grants but not the feed store: the thread holds
/// no feed store, so the debt stays on disk, and the loop's disconnects
/// record none (main writes the feed store). A start that moves the feed
/// store but loads it without knowing it is the file's (a load that left
/// the file where it is) pays nothing either. A start that moves the feed
/// store, the grants moved or not, revokes it, and pays it.
#[test]
fn second_4_a_debt_is_paid_only_by_the_feed_stores_owner_on_evidence() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
    let root = world.dir.path().to_owned();
    // The grants moved, the feed store not: nothing owed is read or paid,
    // and nothing new is recorded.
    let mut grants = Grants::new();
    grants.configure(root.clone(), vec![StoreKind::Swarm], 0);
    let shared = grants.swarm_shared();
    let mut engine = engine_over(
        (grants.swarm_handle(), grants.swarm_file().unwrap(), shared),
        r#"{"version":1,"records":{}}"#,
        FeedStore::empty(),
        &Arc::new(AtomicBool::new(false)),
    );
    engine.shared_mut().stores_moved = false;
    engine.begin(&mut Fake::default(), 0);
    assert_eq!(owed_in(&root), [SITE_BZZ], "left on disk");
    grants.connect_swarm("https://b.example", 1).unwrap();
    grants
        .write_swarm(
            "https://b.example",
            crate::grants::Reach::Narrows(crate::grants::Narrowing::All),
            |s| s.revoke("https://b.example"),
        )
        .unwrap();
    assert_eq!(
        owed_in(&root),
        [SITE_BZZ],
        "none recorded for main's feed store"
    );
    // The feed store moved, its load not known to be the file's.
    let mut grants = Grants::new();
    grants.configure(root.clone(), vec![StoreKind::Swarm], 0);
    let (mut engine, io) = started(&mut grants, site_feeds(), false, true);
    assert!(io.feed_texts.is_empty(), "nothing revoked on no evidence");
    assert_eq!(owed_in(&root), [SITE_BZZ]);
    assert!(
        !engine.shared_mut().keeper.store().has_feed_grant(&key),
        "still withheld"
    );
    // The feed store moved and known, the grants not moved: revoked, paid.
    let mut grants = Grants::new();
    grants.configure(root.clone(), Vec::new(), 0);
    grants.configure_feed_owner();
    let refused = Arc::new(AtomicBool::new(false));
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared.keeper = Keeper::new(site_feeds());
    let _ = refused;
    let mut engine = Engine::new(Bounds::default(), shared, false);
    let mut io = Fake::default();
    engine.begin(&mut io, 0);
    assert!(!durable_feeds(&io, &site_feeds()).feed_granted_on_file(&key));
    assert!(owed_in(&root).is_empty(), "paid");
}

/// Codex's second review, finding 4: a feed store whose v1 file's
/// migration can't be written loads empty, the file left where it is: not
/// known to be the file's, so no debt is paid on it.
#[cfg(unix)]
#[test]
fn second_4_a_migration_that_cant_be_written_is_no_evidence() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let v1 = format!(
        r#"{{"version":1,"origins":{{"{SITE_BZZ}":{{"identityMode":"bee-wallet","feedGranted":true,"feeds":{{}}}}}}}}"#
    );
    std::fs::write(dir.path().join("swarm-feeds.json"), v1).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let (store, known) = crate::swarm::stores::load_feeds_known(dir.path(), 0);
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!known);
    assert!(!store.feed_granted_on_file(&JsString::from(SITE_BZZ)));
    let (store, known) = crate::swarm::stores::load_feeds_known(dir.path(), 0);
    assert!(known);
    assert!(
        store.feed_granted_on_file(&JsString::from(SITE_BZZ)),
        "the healthy start's"
    );
}

/// Codex's second review, finding 5: a disconnect whose debt can't be
/// written is made all the same, and its caller hears its persistence is
/// incomplete (`storage`, `applied: true`); the debt is owed in memory, the
/// site's feed access withheld. While the revoke can't be written either,
/// the retry writes the debt once it can. A debt paid whose record can't
/// be removed is stale: the user's grant again waits for its removal
/// (`storage`), and once it is removed the grant is made, and stands
/// across a restart.
#[test]
fn second_5_a_debt_that_isnt_durable_waits_for_its_write() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    let site = page(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    let (_, owed) = world.vault.swarm_shared();
    owed.fail(true, false, false);
    world.io.fail_feeds = true;
    let out = world.vault.request(
        1,
        "approval.revoke",
        Some(&revoke(SITE_BZZ, serde_json::json!("grant")).to_string()),
        &Context::chrome(),
    );
    let mut changes = Vec::new();
    let mut error = None;
    for out in out {
        match out {
            Out::Send(payload) => {
                let sent: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                if sent.get("error").is_some() {
                    error = Some(sent);
                }
            }
            Out::SwarmChange(change) => changes.push(change),
            _ => {}
        }
    }
    let error = error.unwrap();
    assert_eq!(error["error"]["code"], "storage", "{error}");
    assert_eq!(error["error"]["data"]["applied"], true);
    assert_eq!(error["error"]["data"]["reason"], "feed_revoke_owed");
    assert!(world.memory().entry(SITE_BZZ).is_none(), "disconnected");
    assert!(owed_on_disk(&world).is_empty(), "not on disk");
    world.send(changes);
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key),
        "withheld, and revoked in memory"
    );
    assert!(owed_on_disk(&world).is_empty());
    // The retry writes the debt once it can; the revoke's write still fails.
    owed.fail(false, false, false);
    let due = world.engine.next_due().unwrap();
    world.engine.tick(&mut world.io, due).unwrap();
    assert_eq!(owed_on_disk(&world), [SITE_BZZ], "on disk now");
    // The revoke written, the debt paid, its record's removal failing.
    owed.fail(false, false, true);
    world.io.fail_feeds = false;
    while owed_on_disk(&world).len() == 1 && world.engine.shared_mut().keeper.unsettled() {
        let due = world.engine.next_due().unwrap();
        world.engine.tick(&mut world.io, due).unwrap();
    }
    assert!(!durable_feeds(&world.io, &site_feeds()).feed_granted_on_file(&key));
    assert_eq!(owed_on_disk(&world), [SITE_BZZ], "stale");
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    let grant_feeds = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 7, &grant_feeds, ops::Caller::Shell);
    assert!(text.contains(r#"["code",{"string":"storage"}]"#), "{text}");
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    owed.fail(false, false, false);
    let text = identities_op(&mut world, 8, &grant_feeds, ops::Caller::Shell);
    assert!(text.contains("result"), "{text}");
    assert!(owed_on_disk(&world).is_empty());
    let feeds = durable_feeds(&world.io, &site_feeds());
    assert!(feeds.feed_granted_on_file(&key));
    let (mut engine, io, _) = restart(&world, feeds);
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&key),
        "stands"
    );
    assert!(io.feed_texts.is_empty());
}

/// Codex's second review, finding 5: a feed write whose directory flush
/// fails is in place but not durable: no debt is paid on it, and the
/// thread writes the store again until a write is durable, then pays.
#[test]
fn second_5_a_feed_write_that_isnt_durable_pays_nothing() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.io.feeds_not_durable = true;
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.send(changes);
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    assert_eq!(
        owed_on_disk(&world),
        [SITE_BZZ],
        "not paid on a write that may not last"
    );
    let due = world.engine.next_due().unwrap();
    world.io.feeds_not_durable = false;
    world.engine.tick(&mut world.io, due).unwrap();
    assert!(owed_on_disk(&world).is_empty(), "paid once durable");
}

/// Codex's second review, finding 6: a start whose manifest store holds a
/// journal this process can replay plans its replay before any request
/// comes: 1 s later, the journal is replayed, and the site takes widenings
/// again. One whose first owed revoke's feed write fails plans the write.
#[test]
fn second_6_a_start_plans_what_waits_before_any_request() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.refused.store(true, Ordering::SeqCst);
    world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    world.refused.store(false, Ordering::SeqCst);
    let journal = world.io.manifest_saves.last().unwrap().clone();
    assert!(journal.contains(r#""pending""#));
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(
        parts_of(&mut grants),
        &journal,
        FeedStore::empty(),
        &refused,
    );
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    let rule = |grants: &mut Grants| {
        grants.write_swarm(SITE_BZZ, crate::grants::Reach::Widens, |s| {
            s.set_flag(SITE_BZZ, SwarmFlag::Signing, true)
        })
    };
    assert!(matches!(
        rule(&mut grants),
        Err(crate::grants::WriteFailure::Unsettled(_))
    ));
    engine.begin(&mut io, 0);
    assert_eq!(engine.next_due(), Some(1_000), "planned before any request");
    engine.tick(&mut io, 1_000).unwrap();
    assert!(!io.manifest_saves.last().unwrap().contains(r#""pending""#));
    assert!(rule(&mut grants).is_ok(), "widens again");
    // A debt whose revoke's write fails at the start: written 1 s later.
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let mut engine = engine_over(
        parts_of(&mut grants),
        r#"{"version":1,"records":{}}"#,
        site_feeds(),
        &refused,
    );
    let mut io = Fake {
        fail_feeds: true,
        ..Fake::default()
    };
    engine.begin(&mut io, 0);
    assert_eq!(engine.next_due(), Some(1_000));
    io.fail_feeds = false;
    engine.tick(&mut io, 1_000).unwrap();
    assert!(!durable_feeds(&io, &site_feeds()).feed_granted_on_file(&JsString::from(SITE_BZZ)));
    assert!(owed_on_disk(&world).is_empty());
}

/// Codex's second review, finding 6, the other way: a thread that doesn't
/// write the Swarm grants never replays a journal (its projections write
/// them): no replay is planned, a change that would replay it first is
/// refused `storage`, and the journal stays, not committed away.
#[test]
fn second_6_a_thread_without_the_grants_never_replays() {
    let records = format!(
        r#"{{"version":1,"records":{{}},"pending":{{"origin":"{SITE_BZZ}","record":null,"operations":[{{"projection":"feedGrant","enabled":false}},{{"projection":"connection","enabled":false}}]}}}}"#
    );
    let mut grants = Grants::new();
    let dir = tempfile::tempdir().unwrap();
    grants.configure(dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(parts_of(&mut grants), &records, two_identities(), &refused);
    engine.shared_mut().grants_writer = None;
    let mut io = Fake::default();
    engine.begin(&mut io, 0);
    assert_eq!(engine.next_due(), None, "no replay planned");
    let switch = format!(
        r#"{{"op":"activateIdentity","key":{{"string":"{SITE_BZZ}"}},"identity_id":{{"string":"app-scoped:0"}}}}"#
    );
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&switch),
            ops::Caller::Shell,
        )
        .unwrap();
    let text = result_of(io.answer_of(1));
    assert!(text.contains(r#"["code",{"string":"storage"}]"#), "{text}");
    assert!(io.manifest_saves.is_empty(), "nothing committed");
    assert!(engine.shared_mut().manifests.journal_origin().is_some());
}

/// `swarm-permissions.json` of `n` connected sites `s0.example` and on.
fn permissions_of(n: usize) -> String {
    let mut entries = serde_json::Map::new();
    for i in 0..n {
        let site = format!("https://s{i}.example");
        entries.insert(
            site.clone(),
            serde_json::json!({ "origin": site, "connectedAt": 1, "lastUsed": 1,
                "autoApprove": { "publish": false, "feeds": false, "signing": false, "messaging": false, "storage": false } }),
        );
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(entries)).unwrap()
}

/// Codex's second review, finding 7: the Swarm grants hold their 4,096
/// sites. A first contact's allow for another site waits (its first write
/// failing), its connect the file can never take. Another site's
/// disconnect replays it: the connect, and every later enable, skipped,
/// its record letting go of them; the disconnect goes through, on disk.
/// Once there is room, the same manifest asks for consent again.
#[test]
fn second_7_a_full_permission_file_blocks_no_removal() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("swarm-permissions.json"),
        permissions_of(4096),
    )
    .unwrap();
    let mut world = World::in_dir(dir, r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.refused.store(true, Ordering::SeqCst);
    world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    world.refused.store(false, Ordering::SeqCst);
    assert!(world.journal_waits());
    let disconnect = r#"{"op":"disconnect","origin":{"string":"https://s0.example"}}"#;
    let text = world.manifest_op(3, disconnect, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(!world.journal_waits());
    assert!(
        world.file().entry("https://s0.example").is_none(),
        "on disk"
    );
    assert!(world.file().entry(SITE_BZZ).is_none());
    let saved: serde_json::Value =
        serde_json::from_str(world.io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        saved["records"][SITE_BZZ]["acknowledged"]
            .get("publish")
            .is_none()
    );
    world
        .engine
        .op(
            &mut world.io,
            0,
            4,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = world.io.last();
    let text = world.fetched(4, fetch, Some(MANIFEST));
    assert!(
        text.contains(r#"["kind",{"string":"consent"}]"#),
        "asked again: {text}"
    );
}

/// Codex's second review, "compound removal": a manifest that manages the
/// messaging grant alone (its rule the user's): its removal journals the
/// grant's revoke, which turns the rule off with it. While it waits, the
/// page's grant again is refused; once replayed, the grant and its rule are
/// off, and the page's grant again leaves the rule off, as in the
/// reference's order.
#[test]
fn second_a_grant_only_removal_turns_its_rule_off_and_a_regrant_leaves_it() {
    let record = r#"{"managed":{"messagingGrant":["messaging"]},"acknowledged":{"messaging":{"decision":"managed","source":"sheet","decidedAt":1}},"detached":{"connection":true},"revision":1}"#;
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{record}}}}}"#);
    let mut world = World::new(&records, FeedStore::empty());
    let site = page(SITE_BZZ);
    let messaging = grant(serde_json::json!({ "op": "messaging" }));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    world.approve("approval.grant", &messaging, &site);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "messaging" })),
        &site,
    );
    world.refused.store(true, Ordering::SeqCst);
    let fetch = world.check_out(1);
    world.fetched(1, fetch, Some(MANIFEST));
    world.refused.store(false, Ordering::SeqCst);
    assert!(world.journal_waits());
    world.refused("approval.grant", &messaging, &site);
    world.manifest_op(2, &get_params("https://b.example"), ops::Caller::Shell);
    assert!(!world.journal_waits());
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(!store.has_messaging(SITE_BZZ), "in {read}");
        assert!(
            !store.flag(SITE_BZZ, SwarmFlag::Messaging),
            "the rule with it, in {read}"
        );
    }
    world.approve("approval.grant", &messaging, &site);
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.has_messaging(SITE_BZZ), "in {read}");
        assert!(
            !store.flag(SITE_BZZ, SwarmFlag::Messaging),
            "off still, in {read}"
        );
    }
}

/// Codex's second review, "returning checks": a check whose fetch is out
/// while the site's record goes (the chrome's manifest disconnect) answers
/// as a check of a site with none (an eager one's first-contact consent),
/// and writes the old record back nowhere.
#[test]
fn second_a_returning_check_of_a_vanished_record_answers_as_none() {
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, site_feeds());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let fetch = world.check_out(1);
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = world.manifest_op(2, &disconnect, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    let text = world.fetched(1, fetch, Some(MANIFEST));
    assert!(
        text.contains(r#"["isUpdate",{"boolean":false}]"#),
        "a first contact: {text}"
    );
    let saved: serde_json::Value =
        serde_json::from_str(world.io.manifest_saves.last().unwrap()).unwrap();
    let record = &saved["records"][SITE_BZZ];
    assert!(
        record["managed"]
            .as_object()
            .is_none_or(|managed| managed.is_empty()),
        "the old record not written back: {record}"
    );
}

/// Codex's second review, finding 1, for the feed store: a feeds allow's
/// journal waits (its feed grant written, only its commit failing), and
/// the user revokes the site's feed access through `swarm.identities`. The
/// replay's feed grant is checked against that revoke, numbered after the
/// decision, and left undone: the grant stays off, in memory and on disk.
#[test]
fn second_1_a_replay_never_regrants_feed_access_the_user_revoked() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let text = world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    world.io.fail_saves_from = None;
    assert!(text.contains("ENOSPC"), "{text}");
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key),
        "granted"
    );
    let revoke_feeds =
        format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 3, &revoke_feeds, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    let text = world.manifest_op(4, &get_params("https://b.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    assert!(!world.journal_waits());
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    assert!(!durable_feeds(&world.io, &site_feeds_granted(false)).feed_granted_on_file(&key));
}
